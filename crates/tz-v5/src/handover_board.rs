//! `#![no_std]` Whole-Board Multi-Slot Atomic Freeze attestation digests
//! (`attest_schema_version = 3`, `TZ-EIP8559-SLOT-V6`, `TZ-EIP8559-BOARD-SLOTS-V6`).

use sha2::{Digest, Sha256};

use crate::boot_seal::ANCHOR_V5_LEN;
use crate::handover::{Closed, HandoverError, EIP8559_VERSION, HANDOVER_ATTEST_DOMAIN};
use crate::storage::Hash;
use crate::V5_MAX_VALIDATORS;

pub const HANDOVER_SLOT_V6_DOMAIN: &[u8] = b"TZ-EIP8559-SLOT-V6";
pub const HANDOVER_BOARD_SLOTS_V6_DOMAIN: &[u8] = b"TZ-EIP8559-BOARD-SLOTS-V6";
pub const HANDOVER_ATTEST_SCHEMA_VERSION_V3: u8 = 3;

/// Computes the canonical 32-byte per-slot handover digest for whole-board freeze (`schema = 3`):
/// `SHA-256("TZ-EIP8559-SLOT-V6" || gvr(32) || xmss_pk(40) || interval_count_be(2) ||
///          [first_be(4) || last_be(4)]* || opt_block_be || opt_vote_be)`.
pub fn compute_slot_handover_digest(
    gvr: &Hash,
    xmss_pk: &[u8; 40],
    closed: &Closed,
    highest_block_slot: Option<u64>,
    highest_vote: Option<(u64, u64)>,
) -> Result<Hash, HandoverError> {
    if *gvr == [0u8; 32] {
        return Err(HandoverError::GvrMismatch);
    }
    if *xmss_pk == [0u8; 40] {
        return Err(HandoverError::PubkeyMismatch);
    }
    if let Some((src, tgt)) = highest_vote {
        if !crate::valid_vote(src, tgt) {
            return Err(HandoverError::MalformedFfg);
        }
    }
    let encoded_closed = closed.encode();
    Closed::decode(&encoded_closed).ok_or(HandoverError::InvalidInterval)?;

    let (inclusive, count) = closed.export_inclusive();
    let mut h = Sha256::new();
    h.update(HANDOVER_SLOT_V6_DOMAIN);
    h.update(gvr);
    h.update(xmss_pk);
    h.update((count as u16).to_be_bytes());
    for &(first, last) in &inclusive[..count] {
        h.update(first.to_be_bytes());
        h.update(last.to_be_bytes());
    }
    match highest_block_slot {
        None => h.update([0u8]),
        Some(slot) => {
            h.update([1u8]);
            h.update(slot.to_be_bytes());
        }
    }
    match highest_vote {
        None => h.update([0u8]),
        Some((src, tgt)) => {
            h.update([1u8]);
            h.update(src.to_be_bytes());
            h.update(tgt.to_be_bytes());
        }
    }
    Ok(h.finalize().into())
}

/// Computes the canonical 32-byte whole-board slot commitment over `k` (`1..=48`) ordered slot digests:
/// `SHA-256("TZ-EIP8559-BOARD-SLOTS-V6" || (k as u16)_be || slot_digest_0 || ... || slot_digest_{k-1})`.
pub fn compute_board_slots_hash(slot_digests: &[Hash]) -> Result<Hash, HandoverError> {
    let k = slot_digests.len();
    if k == 0 || k > V5_MAX_VALIDATORS {
        return Err(HandoverError::InvalidAttestationInput);
    }
    let mut h = Sha256::new();
    h.update(HANDOVER_BOARD_SLOTS_V6_DOMAIN);
    h.update((k as u16).to_be_bytes());
    for d in slot_digests {
        if *d == [0u8; 32] {
            return Err(HandoverError::InvalidAttestationInput);
        }
        h.update(d);
    }
    Ok(h.finalize().into())
}

/// Canonical input to `compute_board_handover_attestation_digest` (`attest_schema_version = 3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardHandoverAttestationInput {
    pub source_init_id: Hash,
    pub source_anchor_gen: u64,
    pub source_manifest_hash: Hash,
    pub source_device_pk: [u8; 32],
    pub transfer_id: Hash,
    pub genesis_validators_root: Hash,
    pub slot_count: u16,
    pub board_slots_hash: Hash,
    pub revocation_receipt: [u8; ANCHOR_V5_LEN],
}

/// Computes the canonical 32-byte `TZ-EIP8559-HANDOVER-V5` SHA-256 attestation digest for
/// whole-board atomic freeze (`attest_schema_version = 3`):
/// `SHA-256("TZ-EIP8559-HANDOVER-V5" || 3u8 || 6u8 || 1u8 || source_init_id(32) ||
///          source_anchor_gen_be(8) || source_manifest_hash(32) || source_device_pk(32) ||
///          transfer_id(32) || gvr(32) || (k as u16)_be || board_slots_hash(32) ||
///          revocation_receipt(48))`.
pub fn compute_board_handover_attestation_digest(
    input: &BoardHandoverAttestationInput,
) -> Result<Hash, HandoverError> {
    if input.source_init_id == [0u8; 32]
        || input.source_anchor_gen < 1
        || input.source_manifest_hash == [0u8; 32]
        || input.source_device_pk == [0u8; 32]
        || input.transfer_id == [0u8; 32]
        || input.board_slots_hash == [0u8; 32]
        || input.revocation_receipt == [0u8; ANCHOR_V5_LEN]
        || input.slot_count == 0
        || usize::from(input.slot_count) > V5_MAX_VALIDATORS
    {
        return Err(HandoverError::InvalidAttestationInput);
    }
    if input.genesis_validators_root == [0u8; 32] {
        return Err(HandoverError::GvrMismatch);
    }
    let mut h = Sha256::new();
    h.update(HANDOVER_ATTEST_DOMAIN);
    h.update([HANDOVER_ATTEST_SCHEMA_VERSION_V3]);
    h.update([EIP8559_VERSION]);
    h.update([1u8]);
    h.update(input.source_init_id);
    h.update(input.source_anchor_gen.to_be_bytes());
    h.update(input.source_manifest_hash);
    h.update(input.source_device_pk);
    h.update(input.transfer_id);
    h.update(input.genesis_validators_root);
    h.update(input.slot_count.to_be_bytes());
    h.update(input.board_slots_hash);
    h.update(input.revocation_receipt);
    Ok(h.finalize().into())
}
