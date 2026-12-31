//! Offline handover, canonical EIP-8559 v6 closed-interval set (`U_base`, max 16 segments),
//! and native `ethereum/EIPs#13059` (`EIP-8559-TARGET-BIND-V1` + `EIP-8559-HANDOVER-V1`)
//! attestation digests (`#![no_std]`, zero `alloc`).

use crate::boot_seal::{compute_revocation_anchor, AnchorV5, BootSealError, ANCHOR_V5_LEN};
use crate::{journal::*, policy::*, storage::*};
use sha2::{Digest, Sha256};

pub const HANDOVER_ATTEST_DOMAIN: &[u8] = b"EIP-8559-HANDOVER-V1";
pub const HANDOVER_TARGET_TRANSFER_ID_DOMAIN: &[u8] = b"EIP-8559-TARGET-BIND-V1";
pub const OPTEE_RPMB_V5_PROFILE: &str = "optee-rpmb-v5";
pub const ATTEST_SCHEMA_VERSION_V1: u8 = 1;
pub const EIP8559_VERSION: u8 = 6;
pub const MAX_CLOSED_SEGMENTS: usize = 16;
pub const MAX_HANDOVER_HISTORY_ENTRIES: usize = 64;

/// Computes canonical `#13059` target-board-bound 32-byte `transfer_id` (91-byte preimage):
/// `SHA-256(b"EIP-8559-TARGET-BIND-V1"(23) || u16_be(32) || target_device_pk(32) || u16_be(32) || target_nonce(32))`.
/// Rejects all-zero `target_device_pk`, all-zero `target_nonce`, or all-zero output.
pub fn compute_target_bound_transfer_id(
    target_device_pk: &[u8; 32],
    target_nonce: &[u8; 32],
) -> Result<Hash, HandoverError> {
    if *target_device_pk == [0u8; 32] || *target_nonce == [0u8; 32] {
        return Err(HandoverError::InvalidAttestationInput);
    }
    let mut h = Sha256::new();
    h.update(HANDOVER_TARGET_TRANSFER_ID_DOMAIN);
    h.update((target_device_pk.len() as u16).to_be_bytes());
    h.update(target_device_pk);
    h.update((target_nonce.len() as u16).to_be_bytes());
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
    NonCanonicalRangeOrder,
    NonCanonicalOverlap,
    NonCanonicalAdjacent,
    TrailingRangeAfterMax,
    SegmentLimitExceeded,
    HistoryLimitExceeded,
    RollbackRejected,
    InvalidAttestationInput,
}

/// Validates `#13059` Layer 1 canonical `used_leaf_ranges` rules:
/// each `[first, last]` has `first <= last`, strictly ascending, disjoint, non-adjacent
/// (`first - prev_last >= 2`, overflow-safe), and no trailing range after `u32::MAX`.
pub fn verify_canonical_used_leaf_ranges(ranges: &[(u32, u32)]) -> Result<(), HandoverError> {
    let mut prev: Option<(u32, u32)> = None;
    for &(first, last) in ranges {
        if first > last { return Err(HandoverError::InvalidInterval); }
        if let Some((prev_first, prev_last)) = prev {
            if prev_last == u32::MAX { return Err(HandoverError::TrailingRangeAfterMax); }
            if first < prev_first { return Err(HandoverError::NonCanonicalRangeOrder); }
            if first <= prev_last { return Err(HandoverError::NonCanonicalOverlap); }
            if (first - prev_last) < 2 { return Err(HandoverError::NonCanonicalAdjacent); }
        }
        prev = Some((first, last));
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Closed {
    ranges: [(u64, u64); MAX_CLOSED_SEGMENTS],
    len: usize,
}

impl Closed {
    pub fn as_slice(&self) -> &[(u64, u64)] { &self.ranges[..self.len] }
    pub fn len(&self) -> usize { self.len }
    pub fn is_empty(&self) -> bool { self.len == 0 }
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

    /// Returns `true` iff every interval in `older` is covered by `self`.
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
            if state.next > END { return None; }
            if state.next > 0 { out.insert(0, state.next)?; }
        }
        Mode::Fixed => {
            if state.general > ATT || state.bid > SLOT || state.mask > 31 { return None; }
            if state.general > 0 { out.insert(0, state.general)?; }
            if let Some(att_hi) = state.att {
                if !(ATT..BID).contains(&att_hi) { return None; }
                out.insert(ATT, att_hi + 1)?;
            }
            if state.bid > BID { out.insert(BID, state.bid)?; }
            if let Some(last_slot) = state.slot {
                if last_slot > 0 { out.insert(SLOT, SLOT.checked_add(last_slot.checked_mul(8)?)?)?; }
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

/// Canonical `#13059` input to `compute_handover_attestation_digest` (pure SHA-256, `#![no_std]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverAttestationInput<'a> {
    pub profile: &'a str,
    pub genesis_validators_root: Hash,
    pub xmss_pk: [u8; 40],
    pub closed: &'a Closed,
    pub signed_blocks: &'a [(u64, Option<Hash>)],
    pub signed_attestations: &'a [(u64, u64, Option<Hash>)],
    pub source_device_pk: [u8; 32],
    pub transfer_id: Option<Hash>,
    pub revocation_receipt: [u8; ANCHOR_V5_LEN],
}

fn sort_dedup_stack<T: Copy + Ord, const N: usize>(items: &[T], buf: &mut [T; N]) -> Result<usize, HandoverError> {
    if items.len() > N {
        return Err(HandoverError::HistoryLimitExceeded);
    }
    let n = items.len();
    buf[..n].copy_from_slice(items);
    buf[..n].sort_unstable();
    let mut w = 0usize;
    for r in 0..n {
        if w == 0 || buf[r] != buf[w - 1] {
            buf[w] = buf[r];
            w += 1;
        }
    }
    Ok(w)
}

/// Computes the canonical 32-byte `#13059` `EIP-8559-HANDOVER-V1` SHA-256 digest (`H_handover`)
/// with `attest_schema_version = 1`, `interchange_format_version = 6`, `source_frozen = 0x01`,
/// sorted/deduplicated `signed_blocks` & `signed_attestations`, and length-prefixed big-endian fields.
pub fn compute_handover_attestation_digest(
    input: &HandoverAttestationInput<'_>,
) -> Result<Hash, HandoverError> {
    if input.profile.is_empty()
        || input.profile.len() > u16::MAX as usize
        || input.source_device_pk == [0u8; 32]
        || input.revocation_receipt == [0u8; ANCHOR_V5_LEN]
        || input.transfer_id == Some([0u8; 32])
    {
        return Err(HandoverError::InvalidAttestationInput);
    }
    if input.genesis_validators_root == [0u8; 32] {
        return Err(HandoverError::GvrMismatch);
    }
    if input.xmss_pk == [0u8; 40] {
        return Err(HandoverError::PubkeyMismatch);
    }
    for &(src, tgt, _) in input.signed_attestations {
        if !crate::valid_vote(src, tgt) {
            return Err(HandoverError::MalformedFfg);
        }
    }
    let encoded_closed = input.closed.encode();
    Closed::decode(&encoded_closed).ok_or(HandoverError::InvalidInterval)?;

    let (inclusive, count) = input.closed.export_inclusive();
    verify_canonical_used_leaf_ranges(&inclusive[..count])?;

    let mut blk_buf = [(0u64, None); MAX_HANDOVER_HISTORY_ENTRIES];
    let blk_len = sort_dedup_stack(input.signed_blocks, &mut blk_buf)?;

    let mut att_buf = [(0u64, 0u64, None); MAX_HANDOVER_HISTORY_ENTRIES];
    let att_len = sort_dedup_stack(input.signed_attestations, &mut att_buf)?;

    let profile_bytes = input.profile.as_bytes();
    let mut h = Sha256::new();
    h.update(HANDOVER_ATTEST_DOMAIN);
    h.update([ATTEST_SCHEMA_VERSION_V1, EIP8559_VERSION, 1u8]);
    h.update((profile_bytes.len() as u16).to_be_bytes());
    h.update(profile_bytes);
    h.update(input.genesis_validators_root);
    h.update((input.xmss_pk.len() as u16).to_be_bytes());
    h.update(input.xmss_pk);
    h.update((count as u32).to_be_bytes());
    for &(first, last) in &inclusive[..count] {
        h.update(first.to_be_bytes());
        h.update(last.to_be_bytes());
    }
    h.update((blk_len as u32).to_be_bytes());
    for &(slot, sroot) in &blk_buf[..blk_len] {
        h.update(slot.to_be_bytes());
        match sroot {
            None => h.update([0u8]),
            Some(r) => { h.update([1u8]); h.update(r); }
        }
    }
    h.update((att_len as u32).to_be_bytes());
    for &(src, tgt, sroot) in &att_buf[..att_len] {
        h.update(src.to_be_bytes());
        h.update(tgt.to_be_bytes());
        match sroot {
            None => h.update([0u8]),
            Some(r) => { h.update([1u8]); h.update(r); }
        }
    }
    h.update((input.source_device_pk.len() as u16).to_be_bytes());
    h.update(input.source_device_pk);
    match input.transfer_id {
        None => h.update([0u8]),
        Some(tid) => { h.update([1u8]); h.update(tid); }
    }
    h.update((input.revocation_receipt.len() as u32).to_be_bytes());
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
