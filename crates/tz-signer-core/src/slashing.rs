use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use tz_signer_wire::{
    Bytes48, Decoder, Encoder, InterchangeData, InterchangeSignedAttestation,
    InterchangeSignedBlock, InterchangeValidatorData, Root, WireError,
    MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR, MAX_SLASHING_RECORDS,
};

/// Fixed binary record size per validator in unified export/test snapshots (80 bytes).
pub const SLASHING_RECORD_SIZE: usize = 80;
/// Compact hot-path watermark record size per validator in `tz_signer_swm_v2` (25 bytes).
/// Layout: `flags(1) || highest_block_slot(8 LE) || highest_source_epoch(8 LE) || highest_target_epoch(8 LE)`.
pub const SLASHING_WATERMARK_SIZE: usize = 25;

const SLASHING_DB_MAGIC: [u8; 4] = *b"TZSL";
const SLASHING_DB_VERSION: u8 = 1;

const SDIR_MAGIC: [u8; 4] = *b"TZSD";
const SDIR_VERSION: u8 = 1;

const SWM_MAGIC: [u8; 4] = *b"TZSW";
const SWM_VERSION: u8 = 1;

const FLAG_HAS_BLOCK: u8 = 1 << 0;
const FLAG_HAS_ATT: u8 = 1 << 1;
const FLAG_TOMBSTONE: u8 = 1 << 2;
const ALL_VALID_FLAGS: u8 = FLAG_HAS_BLOCK | FLAG_HAS_ATT | FLAG_TOMBSTONE;

/// EIP-3076 slashing protection violation / error reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashingError {
    /// Proposed block slot `<= highest_block_slot` (potential double proposal or below watermark).
    BlockSlotNotGreaterThanHighest,
    /// Attestation has `source_epoch > target_epoch`, or `source_epoch == target_epoch > 0`.
    InvalidSourceTargetOrder,
    /// Attestation `source_epoch < highest_source_epoch` (potential surrounding vote).
    SourceEpochLessThanHighest,
    /// Attestation `target_epoch <= highest_target_epoch` (potential double vote or surrounded vote).
    TargetEpochNotGreaterThanHighest,
    /// Interchange `genesis_validators_root` does not match locked GVR.
    GenesisValidatorsRootMismatch,
    /// Interchange `interchange_format_version` is not 5.
    UnsupportedInterchangeVersion,
    /// Total validator records (active + tombstones) would exceed `MAX_SLASHING_RECORDS`.
    CapacityExceeded,
    /// Merged interchange entries for a single validator exceeded `MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR`.
    InterchangeLimitExceeded,
    /// Corrupted binary slashing DB / sdir / swm record.
    CorruptedDatabase,
}

impl fmt::Display for SlashingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlashingError::BlockSlotNotGreaterThanHighest => {
                write!(f, "block slot is <= highest signed block slot")
            }
            SlashingError::InvalidSourceTargetOrder => {
                write!(f, "attestation source epoch >= target epoch (non-genesis)")
            }
            SlashingError::SourceEpochLessThanHighest => {
                write!(f, "attestation source epoch < highest signed source epoch")
            }
            SlashingError::TargetEpochNotGreaterThanHighest => {
                write!(f, "attestation target epoch <= highest signed target epoch")
            }
            SlashingError::GenesisValidatorsRootMismatch => {
                write!(f, "interchange genesis_validators_root mismatch")
            }
            SlashingError::UnsupportedInterchangeVersion => {
                write!(
                    f,
                    "unsupported EIP-3076 interchange format version (expected 5)"
                )
            }
            SlashingError::CapacityExceeded => {
                write!(f, "slashing database validator record capacity exceeded")
            }
            SlashingError::InterchangeLimitExceeded => {
                write!(f, "merged interchange entries per validator exceeded limit")
            }
            SlashingError::CorruptedDatabase => write!(f, "corrupted slashing protection database"),
        }
    }
}

/// Per-validator minimal EIP-3076 watermark record.
///
/// Watermarks are strictly monotonic and NEVER deleted even when a key is disabled/removed
/// (`tombstone = true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatorSlashingRecord {
    pub pubkey: Bytes48,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub tombstone: bool,
}

impl ValidatorSlashingRecord {
    pub fn empty(pubkey: Bytes48) -> Self {
        Self {
            pubkey,
            highest_block_slot: None,
            highest_source_epoch: None,
            highest_target_epoch: None,
            tombstone: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.highest_block_slot.is_none()
            && self.highest_source_epoch.is_none()
            && self.highest_target_epoch.is_none()
            && !self.tombstone
    }

    /// Serializes into compact 25-byte hot-path watermark record (`tz_signer_swm_v2`).
    pub fn encode_watermark(&self) -> [u8; SLASHING_WATERMARK_SIZE] {
        let mut out = [0u8; SLASHING_WATERMARK_SIZE];
        let mut flags = 0u8;
        if let Some(slot) = self.highest_block_slot {
            flags |= FLAG_HAS_BLOCK;
            out[1..9].copy_from_slice(&slot.to_le_bytes());
        }
        if let (Some(src), Some(tgt)) = (self.highest_source_epoch, self.highest_target_epoch) {
            flags |= FLAG_HAS_ATT;
            out[9..17].copy_from_slice(&src.to_le_bytes());
            out[17..25].copy_from_slice(&tgt.to_le_bytes());
        }
        if self.tombstone {
            flags |= FLAG_TOMBSTONE;
        }
        out[0] = flags;
        out
    }

    /// Decodes a compact 25-byte hot-path watermark record paired with `pubkey`.
    pub fn decode_watermark(
        pubkey: Bytes48,
        bytes: &[u8; SLASHING_WATERMARK_SIZE],
    ) -> Result<Self, SlashingError> {
        let flags = bytes[0];
        if (flags & !ALL_VALID_FLAGS) != 0 {
            return Err(SlashingError::CorruptedDatabase);
        }
        let highest_block_slot = if (flags & FLAG_HAS_BLOCK) != 0 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[1..9]);
            Some(u64::from_le_bytes(b))
        } else {
            if bytes[1..9].iter().any(|&x| x != 0) {
                return Err(SlashingError::CorruptedDatabase);
            }
            None
        };
        let (highest_source_epoch, highest_target_epoch) = if (flags & FLAG_HAS_ATT) != 0 {
            let mut s = [0u8; 8];
            let mut t = [0u8; 8];
            s.copy_from_slice(&bytes[9..17]);
            t.copy_from_slice(&bytes[17..25]);
            (Some(u64::from_le_bytes(s)), Some(u64::from_le_bytes(t)))
        } else {
            if bytes[9..25].iter().any(|&x| x != 0) {
                return Err(SlashingError::CorruptedDatabase);
            }
            (None, None)
        };
        Ok(Self {
            pubkey,
            highest_block_slot,
            highest_source_epoch,
            highest_target_epoch,
            tombstone: (flags & FLAG_TOMBSTONE) != 0,
        })
    }

    /// Serializes into an 80-byte self-contained record (pubkey + watermarks).
    pub fn encode_fixed(&self) -> [u8; SLASHING_RECORD_SIZE] {
        let mut out = [0u8; SLASHING_RECORD_SIZE];
        let wm = self.encode_watermark();
        out[0..48].copy_from_slice(&self.pubkey);
        out[48] = wm[0];
        out[56..80].copy_from_slice(&wm[1..25]);
        out
    }

    /// Decodes an 80-byte self-contained record.
    pub fn decode_fixed(bytes: &[u8; SLASHING_RECORD_SIZE]) -> Result<Self, SlashingError> {
        let mut pubkey = [0u8; 48];
        pubkey.copy_from_slice(&bytes[0..48]);
        if bytes[49..56].iter().any(|&b| b != 0) {
            return Err(SlashingError::CorruptedDatabase);
        }
        let mut wm = [0u8; SLASHING_WATERMARK_SIZE];
        wm[0] = bytes[48];
        wm[1..25].copy_from_slice(&bytes[56..80]);
        Self::decode_watermark(pubkey, &wm)
    }

    /// Monotonically merges imported watermarks (`max(existing, imported)`). Never lowers watermarks.
    pub fn merge_monotonic(
        &mut self,
        block_slot: Option<u64>,
        source_epoch: Option<u64>,
        target_epoch: Option<u64>,
    ) {
        if let Some(slot) = block_slot {
            self.highest_block_slot = Some(match self.highest_block_slot {
                Some(prev) => prev.max(slot),
                None => slot,
            });
        }
        if let (Some(src), Some(tgt)) = (source_epoch, target_epoch) {
            self.highest_source_epoch = Some(match self.highest_source_epoch {
                Some(prev) => prev.max(src),
                None => src,
            });
            self.highest_target_epoch = Some(match self.highest_target_epoch {
                Some(prev) => prev.max(tgt),
                None => tgt,
            });
        }
    }

    /// EIP-3076 minimal block check; updates `self` ONLY if safe.
    pub fn check_and_update_block(&mut self, slot: u64) -> Result<(), SlashingError> {
        if let Some(highest) = self.highest_block_slot {
            if slot <= highest {
                return Err(SlashingError::BlockSlotNotGreaterThanHighest);
            }
        }
        self.highest_block_slot = Some(slot);
        Ok(())
    }

    /// EIP-3076 minimal attestation check; updates `self` ONLY if safe.
    pub fn check_and_update_attestation(
        &mut self,
        source_epoch: u64,
        target_epoch: u64,
    ) -> Result<(), SlashingError> {
        if source_epoch > target_epoch || (source_epoch == target_epoch && target_epoch > 0) {
            return Err(SlashingError::InvalidSourceTargetOrder);
        }
        if let (Some(hs), Some(ht)) = (self.highest_source_epoch, self.highest_target_epoch) {
            if source_epoch < hs {
                return Err(SlashingError::SourceEpochLessThanHighest);
            }
            if target_epoch <= ht {
                return Err(SlashingError::TargetEpochNotGreaterThanHighest);
            }
        }
        self.highest_source_epoch = Some(match self.highest_source_epoch {
            Some(prev) => prev.max(source_epoch),
            None => source_epoch,
        });
        self.highest_target_epoch = Some(target_epoch);
        Ok(())
    }
}

/// Slashable duty extracted from a validated signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashableDuty {
    Block {
        pubkey: Bytes48,
        slot: u64,
    },
    Attestation {
        pubkey: Bytes48,
        source_epoch: u64,
        target_epoch: u64,
    },
}

/// Staged watermark updates ready for atomic write-ahead commit before releasing signatures.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedSlashingUpdate {
    staged: BTreeMap<Bytes48, ValidatorSlashingRecord>,
}

impl StagedSlashingUpdate {
    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }
}

/// Outcome of importing an EIP-3076 interchange bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterchangeImportResult {
    pub contains_slashable_data: bool,
}

/// Pure `#![no_std]` EIP-3076 Minimal slashing protection database with append-only directory order
/// supporting split RPMB persistence (`tz_signer_sdir_v2` + compact 25B `tz_signer_swm_v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashingDb {
    genesis_validators_root: Root,
    /// Append-only validator pubkey directory order (`tz_signer_sdir_v2`).
    pubkeys: Vec<Bytes48>,
    /// Index lookup from pubkey -> slot index in `pubkeys` / `records`.
    index_by_pubkey: BTreeMap<Bytes48, usize>,
    /// Per-validator minimal watermarks aligned 1:1 with `pubkeys` (`tz_signer_swm_v2`).
    records: Vec<ValidatorSlashingRecord>,
}

impl SlashingDb {
    pub fn new(genesis_validators_root: Root) -> Self {
        Self {
            genesis_validators_root,
            pubkeys: Vec::new(),
            index_by_pubkey: BTreeMap::new(),
            records: Vec::new(),
        }
    }

    pub fn genesis_validators_root(&self) -> &Root {
        &self.genesis_validators_root
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn contains_pubkey(&self, pubkey: &Bytes48) -> bool {
        self.index_by_pubkey.contains_key(pubkey)
    }

    pub fn tombstone_count(&self) -> usize {
        self.records.iter().filter(|r| r.tombstone).count()
    }

    pub fn get(&self, pubkey: &Bytes48) -> Option<&ValidatorSlashingRecord> {
        let &idx = self.index_by_pubkey.get(pubkey)?;
        self.records.get(idx)
    }

    /// Returns `true` if `pubkey` has been durably marked tombstoned (disabled).
    pub fn is_tombstoned(&self, pubkey: &Bytes48) -> bool {
        self.get(pubkey).map(|r| r.tombstone).unwrap_or(false)
    }

    fn get_or_append_index(&mut self, pubkey: Bytes48) -> Result<usize, SlashingError> {
        if let Some(&idx) = self.index_by_pubkey.get(&pubkey) {
            return Ok(idx);
        }
        if self.pubkeys.len() >= MAX_SLASHING_RECORDS {
            return Err(SlashingError::CapacityExceeded);
        }
        let idx = self.pubkeys.len();
        self.pubkeys.push(pubkey);
        self.records.push(ValidatorSlashingRecord::empty(pubkey));
        self.index_by_pubkey.insert(pubkey, idx);
        Ok(idx)
    }

    /// Marks a validator key as disabled/removed while PERMANENTLY preserving its watermarks.
    pub fn mark_tombstone(&mut self, pubkey: Bytes48) -> Result<(), SlashingError> {
        let idx = self.get_or_append_index(pubkey)?;
        self.records[idx].tombstone = true;
        Ok(())
    }

    /// Registers or reactivates a validator key while strictly preserving any existing tombstone watermarks.
    /// Returns `Ok(true)` if a previously unseen pubkey was appended to `sdir`.
    pub fn register_or_reactivate(&mut self, pubkey: Bytes48) -> Result<bool, SlashingError> {
        let was_new = !self.index_by_pubkey.contains_key(&pubkey);
        let idx = self.get_or_append_index(pubkey)?;
        self.records[idx].tombstone = false;
        Ok(was_new)
    }

    /// Checks a batch of slashable duties in order WITHOUT mutating `self`.
    pub fn check_and_stage_batch(
        &self,
        duties: &[Option<SlashableDuty>],
    ) -> (Vec<Result<(), SlashingError>>, StagedSlashingUpdate) {
        let mut outcomes = Vec::with_capacity(duties.len());
        let mut staged: BTreeMap<Bytes48, ValidatorSlashingRecord> = BTreeMap::new();

        for duty_opt in duties {
            let Some(duty) = duty_opt else {
                outcomes.push(Ok(()));
                continue;
            };
            let pubkey = match *duty {
                SlashableDuty::Block { pubkey, .. } => pubkey,
                SlashableDuty::Attestation { pubkey, .. } => pubkey,
            };

            let mut candidate = staged
                .get(&pubkey)
                .copied()
                .or_else(|| self.get(&pubkey).copied())
                .unwrap_or_else(|| ValidatorSlashingRecord::empty(pubkey));

            let res = match *duty {
                SlashableDuty::Block { slot, .. } => candidate.check_and_update_block(slot),
                SlashableDuty::Attestation {
                    source_epoch,
                    target_epoch,
                    ..
                } => candidate.check_and_update_attestation(source_epoch, target_epoch),
            };

            if res.is_ok() {
                staged.insert(pubkey, candidate);
            }
            outcomes.push(res);
        }

        (outcomes, StagedSlashingUpdate { staged })
    }

    /// Convenience single-block check & immediate in-memory apply (used by standalone EIP-3076 tests).
    pub fn check_and_record_block(
        &mut self,
        pubkey: Bytes48,
        slot: u64,
    ) -> Result<(), SlashingError> {
        let (outcomes, staged) =
            self.check_and_stage_batch(&[Some(SlashableDuty::Block { pubkey, slot })]);
        let res = outcomes[0];
        if res.is_ok() {
            self.apply_staged(staged)?;
        }
        res
    }

    /// Convenience single-attestation check & immediate in-memory apply (used by standalone EIP-3076 tests).
    pub fn check_and_record_attestation(
        &mut self,
        pubkey: Bytes48,
        source_epoch: u64,
        target_epoch: u64,
    ) -> Result<(), SlashingError> {
        let (outcomes, staged) = self.check_and_stage_batch(&[Some(SlashableDuty::Attestation {
            pubkey,
            source_epoch,
            target_epoch,
        })]);
        let res = outcomes[0];
        if res.is_ok() {
            self.apply_staged(staged)?;
        }
        res
    }

    /// Applies previously staged updates to in-memory state AFTER RPMB commit succeeds.
    pub fn apply_staged(&mut self, update: StagedSlashingUpdate) -> Result<(), SlashingError> {
        for (pk, rec) in update.staged {
            let idx = self.get_or_append_index(pk)?;
            self.records[idx] = rec;
        }
        Ok(())
    }

    /// Validates and stages an EIP-3076 v5 interchange import WITHOUT mutating `self`.
    pub fn stage_import_interchange(
        &self,
        interchange: &InterchangeData,
    ) -> Result<(InterchangeImportResult, StagedSlashingUpdate), SlashingError> {
        if interchange.format_version != 5 {
            return Err(SlashingError::UnsupportedInterchangeVersion);
        }
        if interchange.genesis_validators_root != self.genesis_validators_root {
            return Err(SlashingError::GenesisValidatorsRootMismatch);
        }

        let mut grouped_blocks: BTreeMap<Bytes48, Vec<InterchangeSignedBlock>> = BTreeMap::new();
        let mut grouped_atts: BTreeMap<Bytes48, Vec<InterchangeSignedAttestation>> =
            BTreeMap::new();
        let mut all_pubkeys: BTreeMap<Bytes48, ()> = BTreeMap::new();
        let mut new_pubkeys_count: usize = 0;

        for entry in &interchange.data {
            if all_pubkeys.insert(entry.pubkey, ()).is_none()
                && !self.index_by_pubkey.contains_key(&entry.pubkey)
            {
                new_pubkeys_count = new_pubkeys_count.saturating_add(1);
                if self.pubkeys.len().saturating_add(new_pubkeys_count) > MAX_SLASHING_RECORDS {
                    return Err(SlashingError::CapacityExceeded);
                }
            }
            let b_vec = grouped_blocks.entry(entry.pubkey).or_default();
            if b_vec.len().saturating_add(entry.signed_blocks.len())
                > MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR
            {
                return Err(SlashingError::InterchangeLimitExceeded);
            }
            b_vec.extend_from_slice(&entry.signed_blocks);

            let a_vec = grouped_atts.entry(entry.pubkey).or_default();
            if a_vec.len().saturating_add(entry.signed_attestations.len())
                > MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR
            {
                return Err(SlashingError::InterchangeLimitExceeded);
            }
            a_vec.extend_from_slice(&entry.signed_attestations);
        }

        let mut contains_slashable_data = false;
        let mut staged: BTreeMap<Bytes48, ValidatorSlashingRecord> = BTreeMap::new();

        for pubkey in all_pubkeys.keys().copied() {
            let mut blocks = grouped_blocks.remove(&pubkey).unwrap_or_default();
            let mut atts = grouped_atts.remove(&pubkey).unwrap_or_default();
            let existing = self.get(&pubkey).copied();

            // 1. O(B log B) block conflict detection.
            if let Some(ex) = existing {
                if let Some(ex_slot) = ex.highest_block_slot {
                    if blocks.iter().any(|b| b.slot <= ex_slot) {
                        contains_slashable_data = true;
                    }
                }
            }
            blocks.sort_unstable_by_key(|b| b.slot);
            let mut bi = 0;
            while bi < blocks.len() {
                let slot = blocks[bi].slot;
                let mut bj = bi + 1;
                while bj < blocks.len() && blocks[bj].slot == slot {
                    bj += 1;
                }
                if bj - bi >= 2 {
                    let first_root = blocks[bi].signing_root;
                    let all_identical_known = match first_root {
                        Some(r0) => blocks[bi + 1..bj]
                            .iter()
                            .all(|b| b.signing_root == Some(r0)),
                        None => false,
                    };
                    if !all_identical_known {
                        contains_slashable_data = true;
                    }
                }
                bi = bj;
            }

            // 2. O(A log A) attestation conflict detection (double votes & exact surround votes).
            for a in &atts {
                if a.source_epoch > a.target_epoch
                    || (a.source_epoch == a.target_epoch && a.target_epoch > 0)
                {
                    contains_slashable_data = true;
                }
                if let Some(ex) = existing {
                    if let (Some(hs), Some(ht)) = (ex.highest_source_epoch, ex.highest_target_epoch)
                    {
                        if a.source_epoch < hs || a.target_epoch <= ht {
                            contains_slashable_data = true;
                        }
                    }
                }
            }
            atts.sort_unstable_by_key(|a| a.target_epoch);
            let mut max_prev_source: Option<u64> = None;
            let mut ai = 0;
            while ai < atts.len() {
                let target = atts[ai].target_epoch;
                let mut aj = ai + 1;
                while aj < atts.len() && atts[aj].target_epoch == target {
                    aj += 1;
                }
                let group = &atts[ai..aj];

                if group.len() >= 2 {
                    let first_root = group[0].signing_root;
                    let all_identical_known = match first_root {
                        Some(r0) => group[1..].iter().all(|a| {
                            a.signing_root == Some(r0) && a.source_epoch == group[0].source_epoch
                        }),
                        None => false,
                    };
                    if !all_identical_known {
                        contains_slashable_data = true;
                    }
                }

                if let Some(prev_max_s) = max_prev_source {
                    if group.iter().any(|a| a.source_epoch < prev_max_s) {
                        contains_slashable_data = true;
                    }
                }

                for a in group {
                    max_prev_source = Some(match max_prev_source {
                        Some(prev) => prev.max(a.source_epoch),
                        None => a.source_epoch,
                    });
                }
                ai = aj;
            }

            // 3. Monotonic max merge with any existing record/tombstone.
            let max_block = blocks.last().map(|b| b.slot);
            let max_source = atts.iter().map(|a| a.source_epoch).max();
            let max_target = atts.last().map(|a| a.target_epoch);

            let mut updated = existing.unwrap_or_else(|| ValidatorSlashingRecord::empty(pubkey));
            updated.merge_monotonic(max_block, max_source, max_target);
            staged.insert(pubkey, updated);
        }

        Ok((
            InterchangeImportResult {
                contains_slashable_data,
            },
            StagedSlashingUpdate { staged },
        ))
    }

    /// Convenience immediate import (used by standalone EIP-3076 tests and `handle_admin`).
    pub fn import_interchange(
        &mut self,
        interchange: &InterchangeData,
    ) -> Result<InterchangeImportResult, SlashingError> {
        let (res, staged) = self.stage_import_interchange(interchange)?;
        self.apply_staged(staged)?;
        Ok(res)
    }

    /// Computes the exact framed wire byte length of `TaResult::Ok(AdminResponse::WatermarksExported(..))`
    /// without allocating or mutating state, enabling pre-commit `ShortBuffer` checks (`RT4-02`).
    pub fn encoded_export_framed_len(&self) -> usize {
        // 5 (TZS1+ver) + 1 (TaResult::Ok) + 1 (AdminResponse tag 6) + 4 (format_ver) + 32 (gvr) + 4 (vec len) = 47
        let mut total = 47usize;
        for rec in &self.records {
            // pubkey(48) + blocks_vec_len(4) + atts_vec_len(4) = 56
            total = total.saturating_add(56);
            if rec.highest_block_slot.is_some() {
                // slot(8) + signing_root Option::None tag(1) = 9
                total = total.saturating_add(9);
            }
            if rec.highest_source_epoch.is_some() && rec.highest_target_epoch.is_some() {
                // source(8) + target(8) + signing_root Option::None tag(1) = 17
                total = total.saturating_add(17);
            }
        }
        total
    }

    /// Exports current minimal watermarks (sorted deterministically by pubkey) as binary EIP-3076 v5.
    pub fn export_interchange(&self) -> InterchangeData {
        let mut data = Vec::with_capacity(self.records.len());
        for &idx in self.index_by_pubkey.values() {
            let rec = &self.records[idx];
            let mut signed_blocks = Vec::new();
            if let Some(slot) = rec.highest_block_slot {
                signed_blocks.push(InterchangeSignedBlock {
                    slot,
                    signing_root: None,
                });
            }
            let mut signed_attestations = Vec::new();
            if let (Some(source_epoch), Some(target_epoch)) =
                (rec.highest_source_epoch, rec.highest_target_epoch)
            {
                signed_attestations.push(InterchangeSignedAttestation {
                    source_epoch,
                    target_epoch,
                    signing_root: None,
                });
            }
            data.push(InterchangeValidatorData {
                pubkey: rec.pubkey,
                signed_blocks,
                signed_attestations,
            });
        }
        InterchangeData {
            format_version: 5,
            genesis_validators_root: self.genesis_validators_root,
            data,
        }
    }

    // -----------------------------------------------------------------------
    // Split RPMB Object Codecs (`tz_signer_sdir_v2` & compact 25B `tz_signer_swm_v2`)
    // -----------------------------------------------------------------------

    /// Encodes the append-only pubkey directory (`tz_signer_sdir_v2`) with trailing SHA-256 tag.
    pub fn encode_dir(&self) -> Vec<u8> {
        let exact_len = 41 + self.pubkeys.len() * 48 + 32;
        let mut enc = Encoder::with_capacity(exact_len);
        enc.write_fixed(&SDIR_MAGIC);
        enc.write_u8(SDIR_VERSION);
        enc.write_fixed(&self.genesis_validators_root);
        let count = u32::try_from(self.pubkeys.len()).unwrap_or(u32::MAX);
        enc.write_u32(count);
        for pk in &self.pubkeys {
            enc.write_fixed(pk);
        }
        let mut out = enc.into_vec();
        let tag = Sha256::digest(&out);
        out.extend_from_slice(&tag);
        out
    }

    /// Encodes the compact 25-byte/validator hot-path watermark table (`tz_signer_swm_v2`)
    /// with an optional staged overlay WITHOUT mutating `self`.
    ///
    /// Fails if any staged pubkey is not already registered in `self.pubkeys` (caller must
    /// register/commit `sdir` first on admin operations; `CMD_SIGN_BATCH` only touches registered keys).
    pub fn encode_watermarks_with_staged(
        &self,
        staged: Option<&StagedSlashingUpdate>,
    ) -> Result<Vec<u8>, SlashingError> {
        if let Some(upd) = staged {
            for pk in upd.staged.keys() {
                if !self.index_by_pubkey.contains_key(pk) {
                    return Err(SlashingError::CorruptedDatabase);
                }
            }
        }
        let exact_len = 41 + self.records.len() * SLASHING_WATERMARK_SIZE + 32;
        let mut enc = Encoder::with_capacity(exact_len);
        enc.write_fixed(&SWM_MAGIC);
        enc.write_u8(SWM_VERSION);
        enc.write_fixed(&self.genesis_validators_root);
        let count = u32::try_from(self.records.len()).unwrap_or(u32::MAX);
        enc.write_u32(count);
        for (i, rec) in self.records.iter().enumerate() {
            let effective = staged
                .and_then(|u| u.staged.get(&self.pubkeys[i]))
                .unwrap_or(rec);
            enc.write_fixed(&effective.encode_watermark());
        }
        let mut out = enc.into_vec();
        let tag = Sha256::digest(&out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Checks whether a persisted `tz_signer_swm_v2` blob contains any non-empty watermark or tombstone.
    /// Used by `SignerEngine::open()` when `vault` is absent so re-init can NEVER wipe recorded watermarks.
    pub fn swm_has_non_empty_watermarks(swm_bytes: &[u8]) -> Result<bool, SlashingError> {
        let (_gvr, raw_wms) = decode_swm_raw(swm_bytes)?;
        for wm in &raw_wms {
            let rec = ValidatorSlashingRecord::decode_watermark([0u8; 48], wm)?;
            if !rec.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Decodes the split `(tz_signer_sdir_v2, tz_signer_swm_v2)` RPMB objects with crash recovery.
    ///
    /// Enforces:
    /// - Valid SHA-256 integrity tags on both objects.
    /// - Exact matching `genesis_validators_root`.
    /// - No duplicate pubkeys in `sdir` and `count <= MAX_SLASHING_RECORDS`.
    /// - `swm.len() <= sdir.len()` (if `swm.len() > sdir.len()`, fails closed with `CorruptedDatabase`;
    ///   if `swm.len() < sdir.len()`, trailing appended pubkeys from an interrupted admin op default to empty).
    pub fn decode_split(sdir_bytes: &[u8], swm_bytes: &[u8]) -> Result<Self, SlashingError> {
        let (dir_gvr, pubkeys) = decode_sdir_raw(sdir_bytes)?;
        let (swm_gvr, raw_wms) = decode_swm_raw(swm_bytes)?;
        if dir_gvr != swm_gvr || raw_wms.len() > pubkeys.len() {
            return Err(SlashingError::CorruptedDatabase);
        }

        let mut index_by_pubkey = BTreeMap::new();
        let mut records = Vec::with_capacity(pubkeys.len());
        for (i, &pk) in pubkeys.iter().enumerate() {
            if index_by_pubkey.insert(pk, i).is_some() {
                return Err(SlashingError::CorruptedDatabase);
            }
            let rec = if let Some(wm) = raw_wms.get(i) {
                ValidatorSlashingRecord::decode_watermark(pk, wm)?
            } else {
                ValidatorSlashingRecord::empty(pk)
            };
            records.push(rec);
        }

        Ok(Self {
            genesis_validators_root: dir_gvr,
            pubkeys,
            index_by_pubkey,
            records,
        })
    }

    // -----------------------------------------------------------------------
    // Self-Contained 80-Byte Snapshot Codec (for standalone tests & diagnostics)
    // -----------------------------------------------------------------------

    /// Encodes the database merged with an optional staged overlay as a self-contained 80B/record blob.
    pub fn encode_with_staged(&self, staged: Option<&StagedSlashingUpdate>) -> Vec<u8> {
        let mut merged: BTreeMap<Bytes48, ValidatorSlashingRecord> = BTreeMap::new();
        for rec in &self.records {
            merged.insert(rec.pubkey, *rec);
        }
        if let Some(upd) = staged {
            for (&pk, &rec) in &upd.staged {
                merged.insert(pk, rec);
            }
        }
        let mut enc = Encoder::with_capacity(41 + merged.len() * SLASHING_RECORD_SIZE);
        enc.write_fixed(&SLASHING_DB_MAGIC);
        enc.write_u8(SLASHING_DB_VERSION);
        enc.write_fixed(&self.genesis_validators_root);
        let count = u32::try_from(merged.len()).unwrap_or(u32::MAX);
        enc.write_u32(count);
        for rec in merged.values() {
            enc.write_fixed(&rec.encode_fixed());
        }
        enc.into_vec()
    }

    /// Decodes a self-contained 80B/record snapshot blob.
    pub fn decode(bytes: &[u8]) -> Result<Self, SlashingError> {
        let mut dec = Decoder::new(bytes);
        let magic = dec
            .read_fixed::<4>()
            .map_err(|_| SlashingError::CorruptedDatabase)?;
        if magic != SLASHING_DB_MAGIC {
            return Err(SlashingError::CorruptedDatabase);
        }
        let ver = dec
            .read_u8()
            .map_err(|_| SlashingError::CorruptedDatabase)?;
        if ver != SLASHING_DB_VERSION {
            return Err(SlashingError::CorruptedDatabase);
        }
        let gvr = dec
            .read_fixed::<32>()
            .map_err(|_| SlashingError::CorruptedDatabase)?;
        let count = dec
            .read_u32()
            .map_err(|_| SlashingError::CorruptedDatabase)? as usize;
        if count > MAX_SLASHING_RECORDS {
            return Err(SlashingError::CorruptedDatabase);
        }
        let expected_bytes = count
            .checked_mul(SLASHING_RECORD_SIZE)
            .ok_or(SlashingError::CorruptedDatabase)?;
        if dec.remaining() != expected_bytes {
            return Err(SlashingError::CorruptedDatabase);
        }
        let mut pubkeys = Vec::with_capacity(count);
        let mut index_by_pubkey = BTreeMap::new();
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            let raw = dec
                .read_fixed::<SLASHING_RECORD_SIZE>()
                .map_err(|_| SlashingError::CorruptedDatabase)?;
            let rec = ValidatorSlashingRecord::decode_fixed(&raw)?;
            if index_by_pubkey.insert(rec.pubkey, i).is_some() {
                return Err(SlashingError::CorruptedDatabase);
            }
            pubkeys.push(rec.pubkey);
            records.push(rec);
        }
        dec.finish()
            .map_err(|_: WireError| SlashingError::CorruptedDatabase)?;
        Ok(Self {
            genesis_validators_root: gvr,
            pubkeys,
            index_by_pubkey,
            records,
        })
    }
}

fn verify_sha256_trailer(bytes: &[u8]) -> Result<&[u8], SlashingError> {
    if bytes.len() < 41 + 32 {
        return Err(SlashingError::CorruptedDatabase);
    }
    let split = bytes.len() - 32;
    let (body, stored_tag) = bytes.split_at(split);
    let computed = Sha256::digest(body);
    if !bool::from(computed.as_slice().ct_eq(stored_tag)) {
        return Err(SlashingError::CorruptedDatabase);
    }
    Ok(body)
}

fn decode_sdir_raw(bytes: &[u8]) -> Result<(Root, Vec<Bytes48>), SlashingError> {
    let body = verify_sha256_trailer(bytes)?;
    let mut dec = Decoder::new(body);
    let magic = dec
        .read_fixed::<4>()
        .map_err(|_| SlashingError::CorruptedDatabase)?;
    if magic != SDIR_MAGIC {
        return Err(SlashingError::CorruptedDatabase);
    }
    let ver = dec
        .read_u8()
        .map_err(|_| SlashingError::CorruptedDatabase)?;
    if ver != SDIR_VERSION {
        return Err(SlashingError::CorruptedDatabase);
    }
    let gvr = dec
        .read_fixed::<32>()
        .map_err(|_| SlashingError::CorruptedDatabase)?;
    let count = dec
        .read_u32()
        .map_err(|_| SlashingError::CorruptedDatabase)? as usize;
    if count > MAX_SLASHING_RECORDS {
        return Err(SlashingError::CorruptedDatabase);
    }
    let expected = count
        .checked_mul(48)
        .ok_or(SlashingError::CorruptedDatabase)?;
    if dec.remaining() != expected {
        return Err(SlashingError::CorruptedDatabase);
    }
    let mut pubkeys = Vec::with_capacity(count);
    for _ in 0..count {
        pubkeys.push(
            dec.read_fixed::<48>()
                .map_err(|_| SlashingError::CorruptedDatabase)?,
        );
    }
    dec.finish()
        .map_err(|_: WireError| SlashingError::CorruptedDatabase)?;
    Ok((gvr, pubkeys))
}

fn decode_swm_raw(
    bytes: &[u8],
) -> Result<(Root, Vec<[u8; SLASHING_WATERMARK_SIZE]>), SlashingError> {
    let body = verify_sha256_trailer(bytes)?;
    let mut dec = Decoder::new(body);
    let magic = dec
        .read_fixed::<4>()
        .map_err(|_| SlashingError::CorruptedDatabase)?;
    if magic != SWM_MAGIC {
        return Err(SlashingError::CorruptedDatabase);
    }
    let ver = dec
        .read_u8()
        .map_err(|_| SlashingError::CorruptedDatabase)?;
    if ver != SWM_VERSION {
        return Err(SlashingError::CorruptedDatabase);
    }
    let gvr = dec
        .read_fixed::<32>()
        .map_err(|_| SlashingError::CorruptedDatabase)?;
    let count = dec
        .read_u32()
        .map_err(|_| SlashingError::CorruptedDatabase)? as usize;
    if count > MAX_SLASHING_RECORDS {
        return Err(SlashingError::CorruptedDatabase);
    }
    let expected = count
        .checked_mul(SLASHING_WATERMARK_SIZE)
        .ok_or(SlashingError::CorruptedDatabase)?;
    if dec.remaining() != expected {
        return Err(SlashingError::CorruptedDatabase);
    }
    let mut wms = Vec::with_capacity(count);
    for _ in 0..count {
        wms.push(
            dec.read_fixed::<SLASHING_WATERMARK_SIZE>()
                .map_err(|_| SlashingError::CorruptedDatabase)?,
        );
    }
    dec.finish()
        .map_err(|_: WireError| SlashingError::CorruptedDatabase)?;
    Ok((gvr, wms))
}
