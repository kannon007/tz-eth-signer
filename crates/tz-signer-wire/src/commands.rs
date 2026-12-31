use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::batch_wire::*;
use crate::codec::MAX_WIRE_MESSAGE_SIZE;
use crate::pq::{
    EpochLease, LeafRegionBounds, NetworkClass, PqConsensusMode, ValidatorSlotId, XmssWitness,
    MAX_ADMIN_SIGNERS, MAX_ENCRYPTED_KEY_BUNDLE_LEN, MAX_FEE_RECIPIENT_ALLOWLIST,
    MAX_IMPORT_BUNDLES, MAX_SIG_BUFFER_LEN, MAX_VALIDATOR_SLOTS, XMSS_PP_LEN,
};
use crate::types::{
    Bytes20, Bytes32, Bytes48, Bytes64, ForkInfo, InterchangeData, NetworkPreset, Root, Version,
    VoluntaryExit,
};

/// Canonical OP-TEE Trusted Application UUID for `tz-signer-ta`.
pub const TZ_SIGNER_TA_UUID: &str = "7a519e32-1220-49f0-a831-012209abcdef";

// ---------------------------------------------------------------------------
// Canonical OP-TEE SMC Command IDs (V4)
// ---------------------------------------------------------------------------

pub const CMD_INIT: u32 = 0x0001;
pub const CMD_GET_STATUS: u32 = 0x0002;
pub const CMD_GET_PUBKEYS: u32 = 0x0003;
pub const CMD_ADMIN: u32 = 0x0004;
pub const CMD_EXPORT_PUBLIC_LEAVES: u32 = 0x0005;
pub const CMD_DERIVE_R0: u32 = 0x0006;
pub const CMD_SIGN_BATCH: u32 = 0x0007;
pub const CMD_FINALIZE_TREE: u32 = 0x0008;
#[cfg(feature = "experimental-suites")]
pub const CMD_INIT_V25: u32 = 0x0009;
#[cfg(feature = "experimental-suites")]
pub const CMD_ADMIN_V25: u32 = 0x000a;
#[cfg(feature = "experimental-suites")]
pub const CMD_GET_PUBKEYS_V25: u32 = 0x000b;
#[cfg(feature = "experimental-suites")]
pub const CMD_FINALIZE_TREE_V25: u32 = 0x000c;
#[cfg(feature = "experimental-suites")]
pub const CMD_SIGN_BATCH_V25: u32 = 0x000d;
#[cfg(feature = "experimental-suites")]
pub const CMD_GENERATE_VALIDATOR_V25: u32 = 0x000e;
#[cfg(feature = "experimental-suites")]
pub const CMD_STATUS_V25: u32 = 0x000f;
#[cfg(feature = "experimental-suites")]
pub const CMD_FINALIZE_BATCH_V25: u32 = 0x0010;
#[cfg(feature = "experimental-suites")]
pub const CMD_SIGN_V25: u32 = 0x0011;
#[cfg(feature = "experimental-suites")]
pub const CMD_EIP8559_EXPORT_V25: u32 = 0x0012;
#[cfg(feature = "experimental-suites")]
pub const CMD_EIP8559_IMPORT_V25: u32 = 0x0013;
#[cfg(feature = "experimental-suites")]
pub const CMD_EXPORT_LEVEL10_ROOTS_V25: u32 = 0x0014;
#[cfg(feature = "experimental-suites")]
pub const CMD_GET_FROZEN_BUNDLE_V25: u32 = 0x0015;
#[cfg(feature = "experimental-suites")]
pub const CMD_REVEAL_VRF_V25: u32 = 0x0016;
#[cfg(feature = "experimental-suites")]
pub const CMD_EXPORT_VRF_LEVEL10_ROOTS_V25: u32 = 0x0017;

// Domain separation prefixes
pub const ADMIN_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-ADMIN-V4";
pub const ADMIN_DOMAIN_PREFIX_V5: &[u8] = b"TZ-SIGNER-ADMIN-V5";
pub const ADMIN_DOMAIN_PREFIX_V6: &[u8] = b"TZ-SIGNER-ADMIN-V6";
pub const INIT_V25_DOMAIN_PREFIX: &[u8] = b"TZ-INIT-V25";
pub const INIT_ID_V5_DOMAIN_PREFIX: &[u8] = b"TZ-INIT-ID-V5";
pub const DIRECTORY_V5_DOMAIN_PREFIX: &[u8] = b"TZ-DIRECTORY-V5";
pub const REVOKE_V5_DOMAIN_PREFIX: &[u8] = b"TZ-REVOKE-V5";
pub const IMPORT_KEY_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-IMPORT-V4";
pub const IMPORT_KEY_V5_DOMAIN: &[u8] = b"TZ-SIGNER-IMPORT-V5";
pub const BACKUP_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-BACKUP-V4";
pub const EIP8483_POP_DOMAIN: &[u8] = b"EIP-8483-PQ-POP-V1";
pub const EIP8559_V5_HANDOVER_DOMAIN: &[u8] = b"EIP-8559-HANDOVER-V1";
pub const EIP8559_TARGET_BIND_DOMAIN: &[u8] = b"EIP-8559-TARGET-BIND-V1";

// ---------------------------------------------------------------------------
// Unified TA Result & Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaError {
    NotInitialized,
    AlreadyInitialized,
    InvalidFrame,
    UnauthorizedAdmin,
    InvalidAdminNonce,
    UnknownValidator,
    ValidatorDisabled,
    ValidatorPendingRoot,
    ValidatorLockedDpa,
    PolicyViolation,
    LeaseViolation,
    BurstRateExceeded,
    SlashingViolation,
    LeafReuseViolation,
    VrfReplayViolation,
    InvalidWitness,
    CursorMismatch,
    InvalidSignature,
    InvalidScheme,
    StorageError,
    CryptoError,
    CapacityExceeded,
    BatchLimitExceeded,
    ValidatorHandoverLocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaResult<T> {
    Ok(T),
    Err(TaError),
}

impl<T> From<Result<T, TaError>> for TaResult<T> {
    fn from(r: Result<T, TaError>) -> Self {
        match r {
            Ok(v) => TaResult::Ok(v),
            Err(e) => TaResult::Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Governance, Policy & Init
// ---------------------------------------------------------------------------

/// One administrator identity: classical Ed25519 + optional Post-Quantum `leanXMSS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminKey {
    pub ed25519_pk: Bytes32,
    pub xmss_pk: Option<Bytes32>,
}

/// M-of-N governance policy (`1 <= threshold <= signers.len() <= 7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicy {
    pub threshold: u8,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub signers: Vec<AdminKey>,
}

/// One administrator signature over `ADMIN_DOMAIN_PREFIX || gvr || chain_id || network_class || nonce || raw_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSignature {
    pub signer_index: u8,
    #[serde(with = "crate::codec::fixed_array")]
    pub ed25519_sig: Bytes64,
    /// Required (`2,404 B` canonical `leanXMSS` sig with strictly monotonic `leaf_index > last_admin_xmss_leaf[idx]`)
    /// when signer has `xmss_pk`.
    #[serde(deserialize_with = "crate::bounded::deserialize_opt_vec::<_, _, MAX_SIG_BUFFER_LEN>")]
    pub xmss_sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub preset: NetworkPreset,
    pub capella_fork_version: Option<Version>,
    pub allow_any_fee_recipient: bool,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_FEE_RECIPIENT_ALLOWLIST>")]
    pub fee_recipient_allowlist: Vec<Bytes20>,
    pub max_gas_limit: u64,
    pub allow_voluntary_exit: bool,
    pub allow_deposit: bool,
    /// Fail-closed gate for `SigningPayload::BuilderRequestAuth` (Gloas).
    pub allow_builder_request_auth: bool,
    /// Optional beacon chain Unix `genesis_time` (seconds) used to derive `EpochLease` from
    /// `ValidatorRegistration.timestamp`. Required for PQ `ValidatorRegistration`.
    pub genesis_time: Option<u64>,
    pub pq_mode: PqConsensusMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitRequest {
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    pub chain_id: u64,
    pub network_class: NetworkClass,
    pub admin_policy: AdminPolicy,
    pub policy: PolicyConfig,
    pub epoch_lease: EpochLease,
    pub region_bounds: [LeafRegionBounds; 4],
    /// Optional 256-bit post-quantum PSK provisioned locally over `/dev/tee0` (auto-generated if `None`).
    pub pq_psk: Option<Bytes32>,
}

#[cfg(feature = "experimental-suites")]
pub use crate::admin_auth_v25::{AdminCommandEnvelopeV25, InitRequestV25, InitResponseV25};

impl Drop for InitRequest {
    fn drop(&mut self) {
        self.pq_psk.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitResponse {
    pub import_x25519_pk: Bytes32,
    pub admin_set_hash: Root,
    pub has_pq_psk: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub initialized: bool,
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    pub chain_id: u64,
    pub network_class: NetworkClass,
    pub admin_nonce: u64,
    pub admin_set_hash: Root,
    /// Per-admin-signer highest consumed `leanXMSS` leaf index (`None` if unused or Ed25519-only).
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub admin_xmss_last_leaves: Vec<Option<u32>>,
    pub import_x25519_pk: Bytes32,
    pub epoch_lease: EpochLease,
    pub region_bounds: [LeafRegionBounds; 4],
    pub slot_count: u16,
    pub active_slot_count: u16,
    pub locked_dpa_count: u16,
    pub policy: PolicyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorPubkeyInfo {
    pub slot_id: ValidatorSlotId,
    pub scheme_id: u16,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub bls_pk: Option<Bytes48>,
    pub xmss_pk: Option<Bytes32>,
    pub xmss_public_param: Option<[u8; XMSS_PP_LEN]>,
    pub xmss_root_finalized: bool,
    /// 2-slot active + next sealed VRF `(chunk_idx, vrf_root)` window.
    pub vrf_roots: [Option<(u64, Bytes32)>; 2],
    /// Public sequential cursor for Region 2 (`General`: EIP-8483 PoP, exits).
    pub gen_next_leaf: u32,
    /// Public sequential cursor for Region 3 (`BuilderBid`: EIP-7732 bids).
    pub bid_next_leaf: u32,
    /// Highest consumed leaf in Region 0 (`Attestation`) if any, for cold-boot pre-warmer & metrics.
    pub att_high_leaf: Option<u32>,
    /// Highest consumed leaf in Region 1 (`SlotDuty`) if any.
    pub slot_high_leaf: Option<u32>,
    /// Highest revealed VRF slot if any.
    pub vrf_high_slot: Option<u64>,
    pub tombstoned: bool,
    pub dpa_locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetPubkeysResponse {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_SLOTS>")]
    pub validators: Vec<ValidatorPubkeyInfo>,
}

// ---------------------------------------------------------------------------
// CMD_ADMIN Envelope, Actions & Responses
// ---------------------------------------------------------------------------

/// Post-quantum-hardened encrypted import envelope (`HKDF(X25519 || pq_psk)` + ChaCha20-Poly1305).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedKeyBundle {
    pub ephemeral_x25519_pk: Bytes32,
    pub scheme_id: u16,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ENCRYPTED_KEY_BUNDLE_LEN>")]
    pub ciphertext: Vec<u8>,
}

/// Decrypted secret payload carried inside `EncryptedKeyBundle` (scrubbed from RAM on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyImportSecret {
    pub bls_sk: Option<Bytes32>,
    pub xmss_seed: Option<Bytes32>,
    pub xmss_pk: Option<Bytes32>,
    pub vrf_seed: Option<Bytes32>,
    pub vrf_root: Option<Bytes32>,
    pub vrf_chunk_idx: u64,
}

impl core::fmt::Debug for KeyImportSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyImportSecret([REDACTED])")
    }
}

/// Raw-authenticated `CMD_ADMIN` envelope: TA verifies M-of-N signatures over `raw_action`
/// BEFORE decoding `AdminAction` (prevents unauthenticated parser attack surface).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCommandEnvelope {
    pub nonce: u64,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_WIRE_MESSAGE_SIZE>")]
    pub raw_action: Vec<u8>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub signatures: Vec<AdminSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminAction {
    GenerateKey {
        scheme_id: u16,
        with_vrf: bool,
        inline_finalize_top: bool,
    },
    ImportEncryptedKeys {
        #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_IMPORT_BUNDLES>")]
        bundles: Vec<EncryptedKeyBundle>,
    },
    DisableKey {
        slot_id: ValidatorSlotId,
    },
    ExportEncryptedBackup {
        recipient_x25519_pk: Bytes32,
    },
    UpdateEpochLease {
        lease: EpochLease,
    },
    SkipAheadRecover {
        slot_id: ValidatorSlotId,
        new_lease: EpochLease,
        min_att_leaf: Option<u32>,
        min_slot_leaf: Option<u32>,
        min_gen_leaf: Option<u32>,
        min_bid_leaf: Option<u32>,
        min_vrf_slot: Option<u64>,
        reset_dpa_strikes: bool,
    },
    RotateAdminSet {
        new_policy: AdminPolicy,
    },
    UpdatePolicy {
        policy: PolicyConfig,
    },
    SignEip8483Pop {
        slot_id: ValidatorSlotId,
        witness: XmssWitness,
        c_offset: u32,
    },
    SignPreSignedExit {
        slot_id: ValidatorSlotId,
        fork_info: ForkInfo,
        voluntary_exit: VoluntaryExit,
        xmss_witness: Option<(XmssWitness, u32)>,
    },
    ImportSlashingInterchange {
        interchange: InterchangeData,
    },
    ExportSlashingInterchange,
    ResetDpaLockout {
        slot_id: ValidatorSlotId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminResponse {
    KeyGenerated(ValidatorPubkeyInfo),
    KeysImported(
        #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_IMPORT_BUNDLES>")]
        Vec<ValidatorPubkeyInfo>,
    ),
    KeyDisabled {
        slot_id: ValidatorSlotId,
    },
    BackupExported {
        ephemeral_x25519_pk: Bytes32,
        #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_WIRE_MESSAGE_SIZE>")]
        ciphertext: Vec<u8>,
    },
    LeaseUpdated(EpochLease),
    SkipAheadApplied {
        slot_id: ValidatorSlotId,
        new_lease: EpochLease,
    },
    AdminSetRotated {
        admin_set_hash: Root,
    },
    PolicyUpdated,
    Eip8483PopSigned {
        slot_id: ValidatorSlotId,
        pop_digest: Root,
        #[serde(deserialize_with = "crate::bounded::deserialize_opt_vec::<_, _, MAX_SIG_BUFFER_LEN>")]
        bls_signature: Option<Vec<u8>>,
        xmss_leaf_index: u32,
        #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_SIG_BUFFER_LEN>")]
        xmss_signature: Vec<u8>,
    },
    PreSignedExit {
        slot_id: ValidatorSlotId,
        signing_root: Root,
        #[serde(deserialize_with = "crate::bounded::deserialize_opt_vec::<_, _, MAX_SIG_BUFFER_LEN>")]
        bls_signature: Option<Vec<u8>>,
        #[serde(deserialize_with = "crate::bounded::deserialize_opt_u32_bytes::<_, MAX_SIG_BUFFER_LEN>")]
        xmss_signature: Option<(u32, Vec<u8>)>,
    },
    InterchangeImported {
        contains_slashable_data: bool,
    },
    InterchangeExported(InterchangeData),
    DpaLockoutReset {
        slot_id: ValidatorSlotId,
    },
}
