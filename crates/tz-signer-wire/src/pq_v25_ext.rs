//! V5 extension wire commands: upgraded `StatusResponseV25` (with boot state & S-EL0 telemetry),
//! `SignEip8483PopV25`, EIP-8559 export/import handover, lifecycle actions, and `SignV25`.
//!
//! Zero panicking assertions, slicing, or indexing.

use alloc::vec::Vec;
use serde::de::Error as DeError;
use serde::{Deserialize, Serialize};

use crate::admin_auth_v25::AdminPolicyV25;
use crate::codec::WireError;
use crate::commands::PolicyConfig;
use crate::pq::{EpochLease, MAX_ADMIN_SIGNERS};
use crate::pq_v25::{
    opt_exact_upper_path, CeremonyStatusV25, Erc8517Role, LeanXmssV25Message, LeanXmssV25PublicKey,
    LeanXmssV25Signature, V25ConsensusDuty, V5Mode, EIP8483_BUILDER_PQ_DATA_LEN,
    EIP8483_VALIDATOR_PQ_DATA_LEN, V25_PUBLIC_KEY_LEN, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS,
    V5_MAX_VALIDATORS_WIRE,
};
use crate::pq_v25_handover::SlotHandoverStateV25;
use crate::pq_v25_vrf::V25_VRF_ROOT_LEN;
use crate::types::{Bytes32, Bytes48, Root};
use crate::TaError;

pub const V5_MAX_HANDOVER_HISTORY_ENTRIES: usize = 64;

fn deserialize_pq_data<'de, D>(de: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes = crate::bounded::deserialize_vec::<D, u8, EIP8483_VALIDATOR_PQ_DATA_LEN>(de)?;
    if bytes.len() != EIP8483_BUILDER_PQ_DATA_LEN && bytes.len() != EIP8483_VALIDATOR_PQ_DATA_LEN {
        return Err(D::Error::custom(
            "expected EIP-8483 pq_data of exactly 40 bytes (Builder) or 80 bytes (Validator)",
        ));
    }
    Ok(bytes)
}

/// Wire representation of the V5 `open()` disk state (`B0`, `P1..P5`, `T1..T5`, `F1..F4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BootStateV25 {
    B0 = 0,
    P1 = 1,
    P2 = 2,
    P3SwmPending = 3,
    P3ColdPending = 4,
    P4BootSealBPending = 5,
    P4ManifestPending = 6,
    P4AnchorPending = 7,
    P5Sealed = 8,
    T1 = 11,
    T2 = 12,
    T3 = 13,
    T4 = 14,
    T5 = 15,
    F1 = 21,
    F2 = 22,
    F3 = 23,
    F4 = 24,
}

impl BootStateV25 {
    pub const fn is_operational(self) -> bool {
        matches!(self, Self::P5Sealed)
    }

    pub const fn is_hard_stop(self) -> bool {
        matches!(
            self,
            Self::T1
                | Self::T2
                | Self::T3
                | Self::T4
                | Self::T5
                | Self::F1
                | Self::F2
                | Self::F3
                | Self::F4
        )
    }
}

/// Detailed fatal / F4 storage lock reason reported in `StatusResponseV25`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum StorageFaultV25 {
    TornPreparing = 1,
    TornVault = 2,
    TornDirectory = 3,
    TornSwmOrCold = 4,
    TornSealOrManifest = 5,
    MissingPrefix = 6,
    IdentityConflict = 7,
    PostSealCorruptOrRollback = 8,
    RevokedTombstone = 9,
    MixedLegacyV4 = 10,
}

impl StorageFaultV25 {
    pub const fn to_ta_error(self) -> TaError {
        TaError::StorageError
    }
}

/// S-EL0 TA memory & estimated RPMB payload-frame telemetry.
/// Zeroed or absent (`None`) in default production builds; populated in `v25-dev-unlocked`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaTelemetryV25 {
    pub resident_heap_bytes: u64,
    pub peak_heap_bytes: u64,
    pub peak_stack_bytes: u64,
    pub last_batch_est_rpmb_payload_frames: u64,
}

/// Public per-slot summary reported in `StatusResponseV25`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ValidatorSlotSummaryV25 {
    pub slot_id: u8,
    pub mode: V5Mode,
    pub role: Erc8517Role,
    pub erc8517_account: Option<u32>,
    pub xmss_pk: Option<LeanXmssV25PublicKey>,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub vrf_root: Option<[u8; V25_VRF_ROOT_LEN]>,
    pub finalized: bool,
    pub tombstoned: bool,
    pub dpa_strikes: u8,
    pub next_leaf: u64,
    pub handover_state: SlotHandoverStateV25,
    pub expected_source_device_pk: Option<[u8; 32]>,
}

/// Upgraded `CMD_STATUS_V25` response exposing real governance nonce/leaves, V5 boot state,
/// active multi-slot summaries, optional ceremony status, and gated S-EL0 telemetry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StatusResponseV25 {
    pub boot_state: BootStateV25,
    pub storage_fault: Option<StorageFaultV25>,
    pub init_id: Option<[u8; 32]>,
    pub manifest_gen: u64,
    pub v25_admin_nonce: u64,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub admin_xmss_last_leaves: Vec<Option<u32>>,
    pub active_slot_count: u8,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub slots: Vec<ValidatorSlotSummaryV25>,
    pub active_ceremony: Option<CeremonyStatusV25>,
    pub telemetry: Option<TaTelemetryV25>,
    pub device_attest_pk: Option<[u8; 32]>,
    pub import_x25519_pk: Option<[u8; 32]>,
    pub has_import_pq_psk: bool,
}

/// EIP-8483 `pq_data` blob (`80 B` for Validator, `40 B` for Builder) with private storage.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8483PqDataV25(#[serde(deserialize_with = "deserialize_pq_data")] Vec<u8>);

impl Eip8483PqDataV25 {
    pub fn try_from_slice(role: Erc8517Role, slice: &[u8]) -> Result<Self, WireError> {
        if slice.len() != role.expected_pq_data_len() {
            return Err(WireError::CodecError);
        }
        Ok(Self(slice.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn matches_role(&self, role: Erc8517Role) -> bool {
        self.0.len() == role.expected_pq_data_len()
    }

    pub fn try_xmss_pubkey(&self) -> Result<LeanXmssV25PublicKey, WireError> {
        let prefix = self.0.get(..V25_PUBLIC_KEY_LEN).ok_or(WireError::CodecError)?;
        LeanXmssV25PublicKey::try_from_slice(prefix)
    }
}

/// Secure-World EIP-8483 (12/29) Proof-of-Possession signing request.
/// The TA authoritatively selects `role`, `pq_data` (80 B Validator with non-zero `vrf_root` /
/// 40 B Builder), and domain (`VALIDATOR_POP_DOMAIN` / `BUILDER_POP_DOMAIN`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignEip8483PopV25 {
    pub slot_id: u8,
    #[serde(with = "crate::codec::fixed_array")]
    pub bls_pk: Bytes48,
    pub pop_leaf: Option<u32>,
    pub chain_id: u64,
    pub genesis_validators_root: Root,
    #[serde(deserialize_with = "opt_exact_upper_path")]
    pub upper_path: Option<Vec<[u8; 20]>>,
}

impl SignEip8483PopV25 {
    pub fn validate_shape(&self) -> Result<(), TaError> {
        if (self.slot_id as usize) >= V5_MAX_VALIDATORS_WIRE
            || self.chain_id == 0
            || self.genesis_validators_root == [0u8; 32]
            || self.bls_pk == [0u8; 48]
        {
            return Err(TaError::PolicyViolation);
        }
        Ok(())
    }
}

/// Inclusive EIP-8559 `[first, last]` closed leaf interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559IntervalV25 {
    pub first: u32,
    pub last: u32,
}

impl Eip8559IntervalV25 {
    pub const fn is_valid(self) -> bool {
        self.first <= self.last
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559ExportRequestV25 {
    pub slot_id: u8,
    pub freeze_for_handover: bool,
    pub target_device_pk: Option<[u8; 32]>,
    pub target_nonce: Option<Bytes32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559ExportResponseV25 {
    pub format_version: u8,
    pub slot_id: u8,
    pub genesis_validators_root: Root,
    pub xmss_pk: LeanXmssV25PublicKey,
    pub mode: V5Mode,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_CLOSED_INTERVALS>")]
    pub closed_intervals: Vec<Eip8559IntervalV25>,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub frozen: bool,
    /// Permanent 48-byte `gen == 0` `AnchorV5` revocation receipt when `frozen == true`.
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub revocation_receipt: Option<[u8; V5_ANCHOR_LEN]>,
    pub source_init_id: [u8; 32],
    pub source_device_pk: [u8; 32],
    pub source_anchor_gen: Option<u64>,
    pub source_manifest_hash: Option<[u8; 32]>,
    pub transfer_id: Option<Bytes32>,
    pub handover_digest: Option<Bytes32>,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub handover_attestation_sig: Option<[u8; 64]>,
    pub target_device_pk: Option<[u8; 32]>,
    pub target_nonce: Option<Bytes32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559ImportRequestV25 {
    pub format_version: u8,
    pub slot_id: u8,
    pub genesis_validators_root: Root,
    pub xmss_pk: LeanXmssV25PublicKey,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_CLOSED_INTERVALS>")]
    pub closed_intervals: Vec<Eip8559IntervalV25>,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_HANDOVER_HISTORY_ENTRIES>")]
    pub signed_blocks: Vec<(u64, Option<Root>)>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V5_MAX_HANDOVER_HISTORY_ENTRIES>")]
    pub signed_attestations: Vec<(u64, u64, Option<Root>)>,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub source_revocation_receipt: Option<[u8; V5_ANCHOR_LEN]>,
    pub transfer_id: Bytes32,
    pub frozen: bool,
    pub source_init_id: Option<[u8; 32]>,
    pub source_anchor_gen: Option<u64>,
    pub source_manifest_hash: Option<[u8; 32]>,
    pub source_device_pk: Option<[u8; 32]>,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub handover_attestation_sig: Option<[u8; 64]>,
    pub require_verified_tombstone: bool,
    pub target_nonce: Option<Bytes32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Eip8559ImportResponseV25 {
    pub slot_id: u8,
    pub merged_interval_count: u8,
    pub manifest_gen: u64,
    pub unlocked_handover_lock: bool,
    pub verified_tombstone: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DisableValidatorV25 {
    pub slot_id: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResetDpaLockoutV25 {
    pub slot_id: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromoteProductionCeremonyV25 {
    pub slot_id: u8,
}

/// Governance policy, admin-set, lease, and Fixed/Orbit mode rotation payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RotatePolicyV25 {
    pub admin_policy: Option<AdminPolicyV25>,
    pub policy_config: Option<PolicyConfig>,
    pub epoch_lease: Option<EpochLease>,
    pub slot_mode_override: Option<(u8, V5Mode)>,
    pub directory_generation: u64,
}

/// Addresses a validator either by multi-slot index (`0..48`) or canonical 40-byte pubkey.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ValidatorTargetV25 {
    Slot(u8),
    Pubkey(LeanXmssV25PublicKey),
}

/// Single structured signing request (`CMD_SIGN_V25`) with slot/pubkey addressing and optional
/// 22-node `upper_path` witness for `b = 32` production trees.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignV25Request {
    pub target: ValidatorTargetV25,
    pub leaf_index: Option<u32>,
    pub duty: V25ConsensusDuty,
    #[serde(deserialize_with = "opt_exact_upper_path")]
    pub upper_path: Option<Vec<[u8; 20]>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignV25Response {
    pub slot_id: u8,
    pub leaf_index: u32,
    pub signature: LeanXmssV25Signature,
    pub signing_message: LeanXmssV25Message,
}
