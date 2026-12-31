//! Fixed 84-byte/validator `tz_signer_swm_v4` binary RPMB codec (`HotLedger`) and shared
//! SHA-256-tagged RPMB object framing used by `vault.rs` & `swm_codec.rs`.
//!
//! Strictly preserves `SWM_V4_RECORD_SIZE = 84 B` and passes through `[24..80)` as
//! `reserved_v4_compat: [u8; 56]` for 100% binary compatibility with existing V4.1 BLS RPMB disks.

use alloc::vec::Vec;
use core::fmt;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_wire::{LeafRegionBounds, Root, MAX_VALIDATOR_SLOTS};

use crate::ledger::bls_eip3076::BlsSlashingRecord;

pub const SWM_V4_RECORD_SIZE: usize = 84;
/// Persistent 3-strike witness failure DPA fuse threshold (retained for V4.1 compat).
pub const DPA_MAX_STRIKES: u8 = 3;

const SWM_V4_MAGIC: [u8; 4] = *b"TZSW";
const SWM_V4_VERSION: u8 = 4;
const TAG_LEN: usize = 32;

const FLAG_HAS_BLS_BLOCK: u16 = 1 << 0;
const FLAG_HAS_BLS_ATT: u16 = 1 << 1;
const FLAG_TOMBSTONE: u16 = 1 << 2;
const FLAG_ACTIVE_BLS: u16 = 1 << 3;
const FLAG_ACTIVE_XMSS: u16 = 1 << 4;
const FLAG_ACTIVE_VRF: u16 = 1 << 5;
const FLAG_PQ_RECOVERY_LOCKED: u16 = 1 << 6;
const ALL_VALID_FLAGS: u16 = FLAG_HAS_BLS_BLOCK
    | FLAG_HAS_BLS_ATT
    | FLAG_TOMBSTONE
    | FLAG_ACTIVE_BLS
    | FLAG_ACTIVE_XMSS
    | FLAG_ACTIVE_VRF
    | FLAG_PQ_RECOVERY_LOCKED;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    InvalidRegionBounds,
    CorruptedLedger,
    CapacityExceeded,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRegionBounds => "overlapping or empty LeafRegionBounds",
            Self::CorruptedLedger => "corrupted swm_v4 hot ledger",
            Self::CapacityExceeded => "hot ledger slot capacity exceeded",
        })
    }
}

/// Validates that all 4 `LeafRegionBounds` are non-empty (`start < end`) and pairwise disjoint.
pub fn validate_region_bounds(bounds: &[LeafRegionBounds; 4]) -> Result<(), LedgerError> {
    for i in 0..4 {
        if bounds[i].start >= bounds[i].end {
            return Err(LedgerError::InvalidRegionBounds);
        }
        for j in (i + 1)..4 {
            if bounds[i].start < bounds[j].end && bounds[j].start < bounds[i].end {
                return Err(LedgerError::InvalidRegionBounds);
            }
        }
    }
    Ok(())
}

/// Seals `magic(4) || ver(1) || payload || SHA-256(header || payload)` for RPMB objects.
pub(crate) fn seal_tagged_object(magic: [u8; 4], ver: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len() + TAG_LEN);
    out.extend_from_slice(&magic);
    out.push(ver);
    out.extend_from_slice(payload);
    out.extend_from_slice(&Sha256::digest(&out));
    out
}

/// Verifies trailing SHA-256 tag (constant-time), magic, and version, returning the inner payload slice.
pub(crate) fn open_tagged_object(bytes: &[u8], magic: [u8; 4], ver: u8) -> Option<&[u8]> {
    if bytes.len() < 5 + TAG_LEN {
        return None;
    }
    let (body, tag) = bytes.split_at(bytes.len() - TAG_LEN);
    if !bool::from(Sha256::digest(body).as_slice().ct_eq(tag))
        || body[..4] != magic
        || body[4] != ver
    {
        return None;
    }
    Some(&body[5..])
}

/// Complete fixed 84-byte per-validator hot mutable state persisted in `tz_signer_swm_v4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotLedgerRecord {
    pub bls: BlsSlashingRecord,
    /// Opaque pass-through bytes `[24..80)` preserving exact 84-byte V4.1 RPMB disk compatibility.
    pub reserved_v4_compat: [u8; 56],
    pub tombstone: bool,
    pub active_bls: bool,
    pub active_xmss: bool,
    pub active_vrf: bool,
    pub pq_recovery_locked: bool,
    pub witness_fail_strikes: u8,
}

impl SlotLedgerRecord {
    pub fn new(bounds: &[LeafRegionBounds; 4], active_bls: bool) -> Self {
        let mut reserved = [0u8; 56];
        // Preserve initial region_2_gen_next (offset 56..60 -> reserved[32..36]) and
        // region_3_bid_next (offset 60..64 -> reserved[36..40]) defaults for V4.1 compat.
        reserved[32..36].copy_from_slice(&bounds[2].start.to_le_bytes());
        reserved[36..40].copy_from_slice(&bounds[3].start.to_le_bytes());
        Self {
            bls: BlsSlashingRecord::default(),
            reserved_v4_compat: reserved,
            tombstone: false,
            active_bls,
            active_xmss: false,
            active_vrf: false,
            pq_recovery_locked: false,
            witness_fail_strikes: 0,
        }
    }

    pub fn is_dpa_locked(&self) -> bool {
        self.witness_fail_strikes >= DPA_MAX_STRIKES
    }

    pub fn reset_dpa_strikes(&mut self) {
        self.witness_fail_strikes = 0;
    }

    /// Returns `true` iff this record has zero consumed watermarks, strikes, tombstone, or legacy state.
    pub fn is_pristine(&self, bounds: &[LeafRegionBounds; 4]) -> bool {
        let expected = Self::new(bounds, self.active_bls);
        self.bls.is_empty()
            && self.reserved_v4_compat == expected.reserved_v4_compat
            && !self.tombstone
            && !self.pq_recovery_locked
            && self.witness_fail_strikes == 0
    }

    /// Returns `true` iff this record is a tombstoned BLS-only interchange placeholder created during
    /// `AdminAction::ImportSlashingInterchange`.
    pub fn is_interchange_placeholder(&self, bounds: &[LeafRegionBounds; 4]) -> bool {
        let expected = Self::new(bounds, true);
        self.tombstone
            && self.active_bls
            && !self.active_xmss
            && !self.active_vrf
            && !self.pq_recovery_locked
            && self.witness_fail_strikes == 0
            && self.reserved_v4_compat == expected.reserved_v4_compat
    }

    /// Computes the highest persisted BLS consensus slot watermark.
    pub fn persisted_high_slot(&self, spe: u64) -> Option<u64> {
        let mut hi: Option<u64> = None;
        let mut bump = |v: u64| {
            hi = Some(hi.map_or(v, |p| p.max(v)));
        };
        if let Some(s) = self.bls.highest_block_slot {
            bump(s);
        }
        if let Some(tgt) = self.bls.highest_target_epoch {
            bump(tgt.saturating_mul(spe));
        }
        hi
    }

    pub fn encode(&self) -> [u8; SWM_V4_RECORD_SIZE] {
        let mut out = [0u8; SWM_V4_RECORD_SIZE];
        let mut flags = 0u16;
        if let (Some(src), Some(tgt)) =
            (self.bls.highest_source_epoch, self.bls.highest_target_epoch)
        {
            flags |= FLAG_HAS_BLS_ATT;
            out[0..8].copy_from_slice(&src.to_le_bytes());
            out[8..16].copy_from_slice(&tgt.to_le_bytes());
        }
        if let Some(slot) = self.bls.highest_block_slot {
            flags |= FLAG_HAS_BLS_BLOCK;
            out[16..24].copy_from_slice(&slot.to_le_bytes());
        }
        out[24..80].copy_from_slice(&self.reserved_v4_compat);
        if self.tombstone {
            flags |= FLAG_TOMBSTONE;
        }
        if self.active_bls {
            flags |= FLAG_ACTIVE_BLS;
        }
        if self.active_xmss {
            flags |= FLAG_ACTIVE_XMSS;
        }
        if self.active_vrf {
            flags |= FLAG_ACTIVE_VRF;
        }
        if self.pq_recovery_locked {
            flags |= FLAG_PQ_RECOVERY_LOCKED;
        }
        out[80..82].copy_from_slice(&flags.to_le_bytes());
        out[82] = self.witness_fail_strikes;
        out
    }

    pub fn decode(b: &[u8; SWM_V4_RECORD_SIZE]) -> Result<Self, LedgerError> {
        let flags = u16::from_le_bytes([b[80], b[81]]);
        if (flags & !ALL_VALID_FLAGS) != 0 || b[83] != 0 {
            return Err(LedgerError::CorruptedLedger);
        }
        let (highest_source_epoch, highest_target_epoch) = if (flags & FLAG_HAS_BLS_ATT) != 0 {
            let source = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let target = u64::from_le_bytes(b[8..16].try_into().unwrap());
            if !crate::valid_vote(source, target) {
                return Err(LedgerError::CorruptedLedger);
            }
            (Some(source), Some(target))
        } else {
            if b[0..16].iter().any(|&x| x != 0) {
                return Err(LedgerError::CorruptedLedger);
            }
            (None, None)
        };
        let highest_block_slot = if (flags & FLAG_HAS_BLS_BLOCK) != 0 {
            Some(u64::from_le_bytes(b[16..24].try_into().unwrap()))
        } else {
            if b[16..24].iter().any(|&x| x != 0) {
                return Err(LedgerError::CorruptedLedger);
            }
            None
        };
        let mut reserved_v4_compat = [0u8; 56];
        reserved_v4_compat.copy_from_slice(&b[24..80]);
        Ok(Self {
            bls: BlsSlashingRecord {
                highest_block_slot,
                highest_source_epoch,
                highest_target_epoch,
            },
            reserved_v4_compat,
            tombstone: (flags & FLAG_TOMBSTONE) != 0,
            active_bls: (flags & FLAG_ACTIVE_BLS) != 0,
            active_xmss: (flags & FLAG_ACTIVE_XMSS) != 0,
            active_vrf: (flags & FLAG_ACTIVE_VRF) != 0,
            pq_recovery_locked: (flags & FLAG_PQ_RECOVERY_LOCKED) != 0,
            witness_fail_strikes: b[82],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotLedger {
    pub gvr: Root,
    pub records: Vec<SlotLedgerRecord>,
}

impl HotLedger {
    pub fn new(gvr: Root) -> Self {
        Self { gvr, records: Vec::new() }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(36 + self.records.len() * SWM_V4_RECORD_SIZE);
        payload.extend_from_slice(&self.gvr);
        payload.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        for r in &self.records {
            payload.extend_from_slice(&r.encode());
        }
        seal_tagged_object(SWM_V4_MAGIC, SWM_V4_VERSION, &payload)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, LedgerError> {
        let payload =
            open_tagged_object(bytes, SWM_V4_MAGIC, SWM_V4_VERSION).ok_or(LedgerError::CorruptedLedger)?;
        if payload.len() < 36 {
            return Err(LedgerError::CorruptedLedger);
        }
        let mut gvr = [0u8; 32];
        gvr.copy_from_slice(&payload[..32]);
        let count = u32::from_le_bytes(payload[32..36].try_into().unwrap()) as usize;
        if count > MAX_VALIDATOR_SLOTS || payload.len() != 36 + count * SWM_V4_RECORD_SIZE {
            return Err(LedgerError::CorruptedLedger);
        }
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            let off = 36 + i * SWM_V4_RECORD_SIZE;
            records.push(SlotLedgerRecord::decode(
                payload[off..off + SWM_V4_RECORD_SIZE].try_into().unwrap(),
            )?);
        }
        Ok(Self { gvr, records })
    }

    /// Anti-reinit guard: detects any consumed watermarks/strikes/reserved state in an orphaned `swm_v4`.
    pub fn has_non_empty_state(bytes: &[u8]) -> Result<bool, LedgerError> {
        let ledger = Self::decode(bytes)?;
        Ok(ledger.records.iter().any(|r| {
            !r.bls.is_empty()
                || r.reserved_v4_compat.iter().any(|&b| b != 0)
                || r.tombstone
                || r.pq_recovery_locked
                || r.witness_fail_strikes > 0
        }))
    }
}
