//! Panic-free V5 handover-lock state, encrypted validator import, and emergency skip-ahead
//! recovery wire definitions (`#![no_std]`, gated under `experimental-suites`).
//!
//! Zero panicking assertions, slicing, or indexing.

use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::pq::{EpochLease, MAX_ENCRYPTED_KEY_BUNDLE_LEN};
use crate::pq_v25::{
    Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS,
    V5_MAX_VALIDATORS_WIRE,
};
use crate::pq_v25_ext::Eip8559IntervalV25;
use crate::types::{Bytes32, Root};
use crate::TaError;

/// Per-slot V5 handover lock lifecycle state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SlotHandoverStateV25 {
    #[default]
    NativeFresh = 0,
    HandoverLocked = 1,
    UnlockedByTombstone = 2,
    UnlockedByEmergencySkip = 3,
}

/// Decrypted V5 validator secret payload carried inside `ImportValidatorV25::ciphertext`.
/// Scrubbed from RAM on drop; `Debug` always redacts secrets.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct V5KeyImportSecret {
    pub xmss_seed: [u8; 32],
    pub bls_sk: Option<[u8; 32]>,
    pub vrf_seed: Option<[u8; 32]>,
}

impl fmt::Debug for V5KeyImportSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V5KeyImportSecret(<redacted>)")
    }
}

/// Encrypted V5 validator import command (`AdminActionV25::ImportValidator`, discriminant 9).
/// Unconditionally places the imported slot into `HandoverLocked` until unlocked by either
/// a verified EIP-8559 v6 frozen tombstone or an audited `EmergencySkipAheadRecoverV25`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportValidatorV25 {
    pub slot_id: u8,
    pub log_lifetime: u8,
    pub mode: V5Mode,
    pub role: Erc8517Role,
    pub erc8517_account: Option<u32>,
    pub expected_source_device_pk: Option<[u8; 32]>,
    pub ephemeral_x25519_pk: Bytes32,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ENCRYPTED_KEY_BUNDLE_LEN>")]
    pub ciphertext: Vec<u8>,
}

impl ImportValidatorV25 {
    pub fn validate_shape(&self) -> Result<(), TaError> {
        if (self.slot_id as usize) >= V5_MAX_VALIDATORS_WIRE {
            return Err(TaError::CapacityExceeded);
        }
        match self.log_lifetime {
            0..=16 | 32 => {}
            17..=31 => return Err(TaError::CapacityExceeded),
            _ => return Err(TaError::InvalidFrame),
        }
        if self.ephemeral_x25519_pk == [0u8; 32]
            || self.ciphertext.len() < 16
            || self.ciphertext.len() > MAX_ENCRYPTED_KEY_BUNDLE_LEN
        {
            return Err(TaError::InvalidFrame);
        }
        if let Some(pk) = self.expected_source_device_pk {
            if pk == [0u8; 32] {
                return Err(TaError::PolicyViolation);
            }
        }
        Ok(())
    }

    pub const fn is_streaming_ceremony(&self) -> bool {
        self.log_lifetime == 32
    }
}

/// Audited M-of-N emergency skip-ahead recovery (`AdminActionV25::EmergencySkipAheadRecover`,
/// discriminant 10) for permanently destroyed source hardware where no tombstone can be exported.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EmergencySkipAheadRecoverV25 {
    pub slot_id: u8,
    pub recovery_id: Bytes32,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_CLOSED_INTERVALS>")]
    pub skip_closed_intervals: Vec<Eip8559IntervalV25>,
    pub new_lease: EpochLease,
    pub min_block_slot: Option<u64>,
    pub min_source_epoch: Option<u64>,
    pub min_target_epoch: Option<u64>,
}

impl EmergencySkipAheadRecoverV25 {
    pub fn validate_shape(&self) -> Result<(), TaError> {
        if (self.slot_id as usize) >= V5_MAX_VALIDATORS_WIRE
            || self.recovery_id == [0u8; 32]
            || self.skip_closed_intervals.is_empty()
            || self.skip_closed_intervals.len() > V5_MAX_CLOSED_INTERVALS
            || self.new_lease.min_epoch > self.new_lease.max_epoch
        {
            return Err(TaError::PolicyViolation);
        }
        if self.skip_closed_intervals.iter().any(|iv| !iv.is_valid()) {
            return Err(TaError::PolicyViolation);
        }
        Ok(())
    }
}

/// Whole-board multi-slot atomic freeze request (`AdminActionV25::Eip8559FreezeBoard`, discriminant 11).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559BoardFreezeRequestV25 {
    pub target_device_pk: [u8; 32],
    pub target_nonce: Bytes32,
}

/// Per-slot snapshot included inside a `#13059` frozen handover bundle (`attest_schema_version = 1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559BoardFrozenSlotV25 {
    pub slot_id: u8,
    pub role: Erc8517Role,
    pub xmss_pk: LeanXmssV25PublicKey,
    pub mode: V5Mode,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_CLOSED_INTERVALS>")]
    pub closed_intervals: Vec<Eip8559IntervalV25>,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub handover_digest: Bytes32,
    #[serde(with = "crate::codec::fixed_array")]
    pub handover_attestation_sig: [u8; 64],
}

/// Unified single/multi-slot frozen handover response (`#13059` `attest_schema_version = 1`),
/// returned by `AdminActionV25::Eip8559FreezeBoard` and idempotently re-exported by
/// `CMD_GET_FROZEN_BUNDLE_V25` with per-slot Ed25519 signatures over `H_handover[i]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559BoardFreezeResponseV25 {
    pub format_version: u8,
    pub attest_schema_version: u8,
    pub genesis_validators_root: Root,
    pub source_init_id: [u8; 32],
    pub source_device_pk: [u8; 32],
    pub source_anchor_gen: u64,
    pub source_manifest_hash: [u8; 32],
    pub target_device_pk: [u8; 32],
    pub target_nonce: Bytes32,
    pub transfer_id: Bytes32,
    #[serde(with = "crate::codec::fixed_array")]
    pub revocation_receipt: [u8; V5_ANCHOR_LEN],
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub slots: Vec<Eip8559BoardFrozenSlotV25>,
}
