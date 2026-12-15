use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::pq::{
    EpochLease, FinalizeTreeKind, LeafExportKind, LeafRegionBounds, NetworkClass, PqConsensusMode,
    PqDutyPayload, ValidatorSlotId, VrfWitness, XmssLayerSig, XmssWitness, XMSS_N, XMSS_PP_LEN,
};
use crate::types::{
    Bytes20, Bytes32, Bytes48, Bytes64, Bytes96, ForkInfo, InterchangeData, NetworkPreset, Root,
    SigningPayload, Version, VoluntaryExit,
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

// Domain separation prefixes
pub const ADMIN_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-ADMIN-V4";
pub const IMPORT_KEY_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-IMPORT-V4";
pub const BACKUP_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-BACKUP-V4";
pub const EIP8483_POP_DOMAIN: &[u8] = b"EIP-8483-PQ-POP-V1";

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
    InvalidSignature,
    InvalidScheme,
    StorageError,
    CryptoError,
    CapacityExceeded,
    BatchLimitExceeded,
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
    pub signers: Vec<AdminKey>,
}

/// One administrator signature over `ADMIN_DOMAIN_PREFIX || gvr || chain_id || nonce || raw_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSignature {
    pub signer_index: u8,
    #[serde(with = "crate::codec::fixed_array")]
    pub ed25519_sig: Bytes64,
    /// Required (`2,404 B` canonical `leanXMSS` sig with `leaf_index == admin_nonce`) when signer has `xmss_pk`.
    pub xmss_sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub preset: NetworkPreset,
    pub capella_fork_version: Option<Version>,
    pub allow_any_fee_recipient: bool,
    pub fee_recipient_allowlist: Vec<Bytes20>,
    pub max_gas_limit: u64,
    pub allow_voluntary_exit: bool,
    pub allow_deposit: bool,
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
    pub raw_action: Vec<u8>,
    pub signatures: Vec<AdminSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminAction {
    GenerateKey {
        scheme_id: u16,
        with_vrf: bool,
        /// If `true`, compute top-tree root synchronously in-TA (CLI/test convenience);
        /// if `false`, return `PendingRoot` for `< 12 ms` chunked `CMD_FINALIZE_TREE(Top)`.
        inline_finalize_top: bool,
    },
    ImportEncryptedKeys {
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
    KeysImported(Vec<ValidatorPubkeyInfo>),
    KeyDisabled {
        slot_id: ValidatorSlotId,
    },
    BackupExported {
        ephemeral_x25519_pk: Bytes32,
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
        bls_signature: Option<Vec<u8>>,
        xmss_leaf_index: u32,
        xmss_signature: Vec<u8>,
    },
    PreSignedExit {
        slot_id: ValidatorSlotId,
        signing_root: Root,
        bls_signature: Option<Vec<u8>>,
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

// ---------------------------------------------------------------------------
// Pre-Warming, Randomizer Derivation, Tree Finalization & Batch Signing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportLeavesRequest {
    pub slot_id: ValidatorSlotId,
    pub kind: LeafExportKind,
    pub start: u32,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportLeavesResponse {
    pub slot_id: ValidatorSlotId,
    pub kind: LeafExportKind,
    pub start: u32,
    pub count: u32,
    /// `16` for XMSS `Top`/`Bottom`, `32` for `Vrf`.
    pub leaf_size: u8,
    pub leaves_bytes: Vec<u8>,
    /// Present when `count == 1024 && start % 1024 == 0`: height-10 subtree root (`16 B` XMSS / `32 B` VRF).
    pub chunk_root: Option<Vec<u8>>,
    /// Authenticated 32B TA MAC over `(gvr, slot_id, kind, tree_idx, chunk_idx, chunk_root)`.
    pub chunk_mac: Option<Bytes32>,
}

/// Strictly layer-0 randomizer base derivation item (never exposes layer-1 top-tree `c_offset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeriveR0Item {
    pub slot_id: ValidatorSlotId,
    pub leaf_index: u32,
    pub message: Bytes32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeriveR0Request {
    pub items: Vec<DeriveR0Item>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeriveR0Response {
    pub results: Vec<TaResult<[u8; XMSS_N]>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeTreeRequest {
    pub slot_id: ValidatorSlotId,
    pub kind: FinalizeTreeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinalizeTreeResponse {
    TopFinalized {
        xmss_pk: Bytes32,
    },
    BottomSigned {
        tree_idx: u16,
        bottom_root: [u8; XMSS_N],
        top_signature: XmssLayerSig,
    },
    VrfFinalized {
        chunk_idx: u64,
        vrf_root: Bytes32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignBatchItem {
    Bls {
        #[serde(with = "crate::codec::fixed_array")]
        pubkey: Bytes48,
        payload: SigningPayload,
    },
    Xmss {
        slot_id: ValidatorSlotId,
        duty: PqDutyPayload,
        witness: XmssWitness,
        c_offset: u32,
    },
    Vrf {
        slot_id: ValidatorSlotId,
        fork_info: ForkInfo,
        slot: u64,
        witness: VrfWitness,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignBatchRequest {
    pub items: Vec<SignBatchItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignBatchItemResult {
    BlsSignature {
        #[serde(with = "crate::codec::fixed_array")]
        signature: Bytes96,
        signing_root: Root,
    },
    XmssSignature {
        leaf_index: u32,
        signature: Vec<u8>,
        signing_root: Root,
    },
    VrfReveal {
        slot: u64,
        secret: Bytes32,
        output: Bytes32,
    },
    Error(TaError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignBatchResponse {
    pub results: Vec<SignBatchItemResult>,
}
