//! Offline handover and EIP-8559 v6 closed-interval set (`U_base`, max 16 segments).
//! No remote activation or trust in host-provided receipts.

use crate::boot_seal::{compute_revocation_anchor, AnchorV5, BootSealError, ANCHOR_V5_LEN};
use crate::{journal::*, policy::*, storage::*};
use sha2::{Digest, Sha256};

pub const HANDOVER_ATTEST_DOMAIN: &[u8] = b"TZ-EIP8559-HANDOVER-V5";
/// Domain separation prefix binding `transfer_id` to a single replacement board's
/// hardware `DeviceAttestKey` public key (`device_attest_pk`) and a 32-byte fresh nonce.
pub const HANDOVER_TARGET_TRANSFER_ID_DOMAIN: &[u8] = b"TZ-EIP8559-TARGET-V5";
pub const HANDOVER_ATTEST_SCHEMA_VERSION: u8 = 2;
pub const EIP8559_VERSION: u8 = 6;
pub const MAX_CLOSED_SEGMENTS: usize = 16;

/// Computes deterministic target-board-bound 32-byte `transfer_id`:
/// `SHA-256(b"TZ-EIP8559-TARGET-V5" || target_device_pk(32) || target_nonce(32))` (84 B preimage).
/// Rejects all-zero `target_device_pk`, all-zero `target_nonce`, or all-zero output.
/// Full RFC 8032 Ed25519 curve-point & non-small-order checks are enforced in `tz-signer-core`
/// via `validate_ed25519_pk`.
pub fn compute_target_bound_transfer_id(
    target_device_pk: &[u8; 32],
    target_nonce: &[u8; 32],
) -> Result<Hash, HandoverError> {
    if *target_device_pk == [0u8; 32] || *target_nonce == [0u8; 32] {
        return Err(HandoverError::InvalidAttestationInput);
    }
    let mut h = Sha256::new();
    h.update(HANDOVER_TARGET_TRANSFER_ID_DOMAIN);
    h.update(target_device_pk);
    h.update(target_nonce);
    let out: Hash = h.finalize().into();
    if out == [0u8; 32] {
        return Err(HandoverError::InvalidAttestationInput);
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverError {
    UnsupportedVersion,
    GvrMismatch,
    PubkeyMismatch,
    MalformedFfg,
    InvalidInterval,
    SegmentLimitExceeded,
    RollbackRejected,
    InvalidAttestationInput,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Closed {
    ranges: [(u64, u64); MAX_CLOSED_SEGMENTS],
    len: usize,
}

impl Closed {
    pub fn as_slice(&self) -> &[(u64, u64)] {
        &self.ranges[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn contains(&self, leaf: u32) -> bool {
        let x = u64::from(leaf);
        self.as_slice().iter().any(|&(a, b)| a <= x && x < b)
    }

    pub fn insert(&mut self, start: u64, end: u64) -> Option<()> {
        if start >= end || end > END {
            return None;
        }
        let left = self.as_slice().partition_point(|&(_, b)| b < start);
        let right = self.as_slice().partition_point(|&(a, _)| a <= end);
        if left == right {
            if self.len == MAX_CLOSED_SEGMENTS {
                return None;
            }
            self.ranges.copy_within(left..self.len, left + 1);
            self.ranges[left] = (start, end);
            self.len += 1;
        } else {
            self.ranges[left] = (
                start.min(self.ranges[left].0),
                end.max(self.ranges[right - 1].1),
            );
            self.ranges.copy_within(right..self.len, left + 1);
            self.len -= right - left - 1;
            self.ranges[self.len..].fill((0, 0));
        }
        Some(())
    }

    /// Imports inclusive EIP-8559 `[first, last]` intervals, normalizing and coalescing.
    /// Rejects any `first > last` atomically without mutating `self`.
    pub fn import(&mut self, items: &[(u32, u32)]) -> Option<()> {
        let mut next = self.clone();
        for &(a, b) in items {
            if a > b {
                return None;
            }
            next.insert(u64::from(a), u64::from(b) + 1)?;
        }
        *self = next;
        Some(())
    }

    /// Exports canonical half-open `[lo, hi)` segments as EIP-8559 inclusive `[lo, hi - 1]`.
    pub fn export_inclusive(&self) -> ([(u32, u32); MAX_CLOSED_SEGMENTS], usize) {
        let mut out = [(0u32, 0u32); MAX_CLOSED_SEGMENTS];
        for (dst, &(a, b)) in out.iter_mut().zip(self.as_slice().iter()) {
            *dst = (a as u32, (b - 1) as u32);
        }
        (out, self.len)
    }

    /// Monotonic set union (`self ∪ other`) for anti-rollback merges.
    pub fn union(&self, other: &Self) -> Option<Self> {
        let mut merged = self.clone();
        for &(a, b) in other.as_slice() {
            merged.insert(a, b)?;
        }
        Some(merged)
    }

    /// Returns `true` iff every interval in `older` is covered by `self` (anti-rollback check).
    pub fn is_superset_of(&self, older: &Self) -> bool {
        for &(a, b) in older.as_slice() {
            if !self.as_slice().iter().any(|&(x, y)| x <= a && b <= y) {
                return false;
            }
        }
        true
    }

    /// Reconstructs complete `U = base ∪ hot(state, mode)` for handover export.
    pub fn expand_from_state(state: State, mode: Mode, base: &Self) -> Option<Self> {
        let mut out = base.clone();
        match mode {
            Mode::Orbit => {
                if state.next > END {
                    return None;
                }
                if state.next > 0 {
                    out.insert(0, state.next)?;
                }
            }
            Mode::Fixed => {
                if state.general > ATT || state.bid > SLOT || state.mask > 31 {
                    return None;
                }
                if state.general > 0 {
                    out.insert(0, state.general)?;
                }
                if let Some(att_hi) = state.att {
                    if !(ATT..BID).contains(&att_hi) {
                        return None;
                    }
                    out.insert(ATT, att_hi + 1)?;
                }
                if state.bid > BID {
                    out.insert(BID, state.bid)?;
                }
                if let Some(last_slot) = state.slot {
                    // All legal offsets (0..5) of strictly older slots are closed; represent
                    // each slot's occupied offsets explicitly when contiguous or per-offset.
                    if last_slot > 0 {
                        let older_end = SLOT.checked_add(last_slot.checked_mul(8)?)?;
                        out.insert(SLOT, older_end)?;
                    }
                    for k in 0u64..5 {
                        if (state.mask & (1u64 << k)) != 0 {
                            let leaf = (SLOT + k).checked_add(last_slot.checked_mul(8)?)?;
                            out.insert(leaf, leaf + 1)?;
                        }
                    }
                }
            }
        }
        Some(out)
    }

    pub fn orbit(&mut self, start: u64, end: u64) -> Option<(u64, u64)> {
        if start >= end || end > END {
            return None;
        }
        let mut next = start;
        let mut used = 0;
        for &(a, b) in self.as_slice() {
            let l = a.max(start);
            let h = b.min(end);
            if h > l {
                next = h;
                used += h - l;
            }
        }
        if next > start {
            self.insert(start, next)?
        }
        Some((next, next - start - used))
    }

    pub fn encode(&self) -> Cold {
        let mut out = [0; 260];
        out[..4].copy_from_slice(&(self.len as u32).to_le_bytes());
        for (chunk, (a, b)) in out[4..].chunks_exact_mut(16).zip(self.as_slice()) {
            chunk[..8].copy_from_slice(&a.to_le_bytes());
            chunk[8..].copy_from_slice(&b.to_le_bytes());
        }
        out
    }

    pub fn decode(cold: &Cold) -> Option<Self> {
        let n = u32::from_le_bytes(cold[..4].try_into().ok()?) as usize;
        if n > MAX_CLOSED_SEGMENTS || cold[4 + 16 * n..].iter().any(|&b| b != 0) {
            return None;
        }
        let mut ranges = [(0u64, 0u64); MAX_CLOSED_SEGMENTS];
        let mut prev_end: Option<u64> = None;
        for (i, slot) in ranges.iter_mut().take(n).enumerate() {
            let p = 4 + 16 * i;
            let a = u64::from_le_bytes(cold[p..p + 8].try_into().ok()?);
            let b = u64::from_le_bytes(cold[p + 8..p + 16].try_into().ok()?);
            if a >= b || b > END || prev_end.is_some_and(|e| a <= e) {
                return None;
            }
            *slot = (a, b);
            prev_end = Some(b);
        }
        Some(Self { ranges, len: n })
    }
}

/// `#![no_std]` EIP-8559 v6 handover payload carrying closed intervals and shared watermarks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverBundle {
    pub version: u8,
    pub gvr: Hash,
    pub xmss_pk: [u8; 40],
    pub closed: Closed,
    pub highest_block_slot: Option<u64>,
    pub highest_vote: Option<(u64, u64)>,
}

impl HandoverBundle {
    pub fn validate(&self, expected_gvr: &Hash, expected_pk: &[u8; 40]) -> Result<(), HandoverError> {
        if self.version != EIP8559_VERSION {
            return Err(HandoverError::UnsupportedVersion);
        }
        if self.gvr == [0u8; 32] || self.gvr != *expected_gvr {
            return Err(HandoverError::GvrMismatch);
        }
        if self.xmss_pk == [0u8; 40] || self.xmss_pk != *expected_pk {
            return Err(HandoverError::PubkeyMismatch);
        }
        if let Some((src, tgt)) = self.highest_vote {
            if !crate::valid_vote(src, tgt) {
                return Err(HandoverError::MalformedFfg);
            }
        }
        let encoded = self.closed.encode();
        Closed::decode(&encoded).ok_or(HandoverError::InvalidInterval)?;
        Ok(())
    }

    /// Merges this validated bundle into current durable state with strict anti-rollback:
    /// closed intervals take set union and block/FFG watermarks take componentwise maximum.
    pub fn merge_anti_rollback(
        &self,
        expected_gvr: &Hash,
        expected_pk: &[u8; 40],
        current_closed: &Closed,
        current_block: Option<u64>,
        current_vote: Option<(u64, u64)>,
    ) -> Result<(Closed, Option<u64>, Option<(u64, u64)>), HandoverError> {
        self.validate(expected_gvr, expected_pk)?;
        let merged_closed = current_closed
            .union(&self.closed)
            .ok_or(HandoverError::SegmentLimitExceeded)?;
        if !merged_closed.is_superset_of(current_closed) {
            return Err(HandoverError::RollbackRejected);
        }
        let merged_block = match (current_block, self.highest_block_slot) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let merged_vote = match (current_vote, self.highest_vote) {
            (Some((cs, ct)), Some((is, it))) => {
                let s = cs.max(is);
                let t = ct.max(it);
                if !crate::valid_vote(s, t) {
                    return Err(HandoverError::MalformedFfg);
                }
                Some((s, t))
            }
            (Some(c), None) => Some(c),
            (None, Some(i)) => Some(i),
            (None, None) => None,
        };
        Ok((merged_closed, merged_block, merged_vote))
    }
}

/// Canonical input to `compute_handover_attestation_digest` (pure SHA-256, `#![no_std]`).
/// Intentionally omits `slot_id` so the attestation binds cryptographic identity & history only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverAttestationInput<'a> {
    pub frozen: bool,
    pub source_init_id: Hash,
    pub source_anchor_gen: u64,
    pub source_manifest_hash: Hash,
    pub source_device_pk: [u8; 32],
    pub transfer_id: Hash,
    pub genesis_validators_root: Hash,
    pub xmss_pk: [u8; 40],
    pub closed: &'a Closed,
    pub highest_block_slot: Option<u64>,
    pub highest_vote: Option<(u64, u64)>,
    pub revocation_receipt: [u8; ANCHOR_V5_LEN],
}

/// Computes the canonical 32-byte `TZ-EIP8559-HANDOVER-V5` SHA-256 attestation digest
/// (`schema_version = 2`, `32 B` SHA-256 digest) over all 15 frozen handover proof fields
/// (all multi-byte integers big-endian).
pub fn compute_handover_attestation_digest(
    input: &HandoverAttestationInput<'_>,
) -> Result<Hash, HandoverError> {
    if !input.frozen
        || input.source_init_id == [0u8; 32]
        || input.source_anchor_gen < 1
        || input.source_manifest_hash == [0u8; 32]
        || input.source_device_pk == [0u8; 32]
        || input.transfer_id == [0u8; 32]
        || input.revocation_receipt == [0u8; ANCHOR_V5_LEN]
    {
        return Err(HandoverError::InvalidAttestationInput);
    }
    if input.genesis_validators_root == [0u8; 32] {
        return Err(HandoverError::GvrMismatch);
    }
    if input.xmss_pk == [0u8; 40] {
        return Err(HandoverError::PubkeyMismatch);
    }
    if let Some((s, t)) = input.highest_vote {
        if !crate::valid_vote(s, t) {
            return Err(HandoverError::MalformedFfg);
        }
    }
    let encoded_closed = input.closed.encode();
    Closed::decode(&encoded_closed).ok_or(HandoverError::InvalidInterval)?;

    let (inclusive, count) = input.closed.export_inclusive();
    let mut h = Sha256::new();
    h.update(HANDOVER_ATTEST_DOMAIN);
    h.update([HANDOVER_ATTEST_SCHEMA_VERSION]);
    h.update([EIP8559_VERSION]);
    h.update([1u8]);
    h.update(input.source_init_id);
    h.update(input.source_anchor_gen.to_be_bytes());
    h.update(input.source_manifest_hash);
    h.update(input.source_device_pk);
    h.update(input.transfer_id);
    h.update(input.genesis_validators_root);
    h.update(input.xmss_pk);
    h.update((count as u16).to_be_bytes());
    for &(first, last) in &inclusive[..count] {
        h.update(first.to_be_bytes());
        h.update(last.to_be_bytes());
    }
    match input.highest_block_slot {
        None => h.update([0u8]),
        Some(slot) => {
            h.update([1u8]);
            h.update(slot.to_be_bytes());
        }
    }
    match input.highest_vote {
        None => h.update([0u8]),
        Some((src, tgt)) => {
            h.update([1u8]);
            h.update(src.to_be_bytes());
            h.update(tgt.to_be_bytes());
        }
    }
    h.update(input.revocation_receipt);
    Ok(h.finalize().into())
}

/// Computes a permanent 48-byte `gen == 0` `AnchorV5` revocation receipt for handover freeze.
pub fn revocation_receipt(
    init_id: Hash,
    prev_anchor: &AnchorV5,
    transfer_id: Hash,
) -> Result<AnchorV5, BootSealError> {
    compute_revocation_anchor(init_id, prev_anchor, transfer_id)
}

/// Bind the old trusted anchor to an independently authorized transfer digest.
/// The zero generation is permanently unreadable by Journal::recover.
/// The caller must have quiesced every writer before obtaining expected.
pub fn revoke<T: Objects>(j: &mut Journal<T>, expected: Anchor, transfer: Hash) -> Option<Anchor> {
    if transfer == [0; 32] || expected[..8] == [0; 8] {
        return None;
    }
    let mut payload = [0; 112];
    payload[..8].copy_from_slice(b"V5REVOKE");
    payload[8..48].copy_from_slice(&expected);
    payload[48..80].copy_from_slice(&transfer);
    payload[80..].copy_from_slice(&j.binding);
    let mut tombstone = [0; 40];
    tombstone[8..].copy_from_slice(&hash(&payload));
    let current: Anchor = j.io.read(ANCHOR)?;
    if current == tombstone {
        return Some(current);
    }
    if current != expected {
        return None;
    }
    j.recover()?;
    j.io.write(ANCHOR, &tombstone)?;
    (j.io.read(ANCHOR) == Some(tombstone)).then_some(tombstone)
}
