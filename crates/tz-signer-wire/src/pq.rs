use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// V4.1 Production BLS Scheme Identifier & Limits
// ---------------------------------------------------------------------------

/// Classical BLS12-381 Eth2 PoP validator key.
pub const SCHEME_BLS: u16 = 0x0001;

/// Retained for V4.1 `TZV4` on-disk `PersistedSlot` / `ValidatorPubkeyInfo` field layout compatibility.
pub const XMSS_PP_LEN: usize = 16;

/// Maximum encrypted key bundles in one `AdminAction::ImportEncryptedKeys` command.
pub const MAX_IMPORT_BUNDLES: usize = 64;
/// Maximum ciphertext length of one `EncryptedKeyBundle` (`KeyImportSecret` + AEAD tag).
pub const MAX_ENCRYPTED_KEY_BUNDLE_LEN: usize = 4096;
/// Maximum items per `CMD_SIGN_BATCH` group commit.
pub const MAX_BATCH_SIZE: usize = 64;
/// Variable signature buffer cap (`<= 8 KiB`) for wire signature vectors.
pub const MAX_SIG_BUFFER_LEN: usize = 8192;

/// Maximum M-of-N admin signers.
pub const MAX_ADMIN_SIGNERS: usize = 7;
/// Maximum validator slots tracked in vault/sdir/swm.
pub const MAX_VALIDATOR_SLOTS: usize = 4096;
/// Maximum allowed fee recipients in policy allowlist.
pub const MAX_FEE_RECIPIENT_ALLOWLIST: usize = 64;
/// Maximum merged EIP-3076 interchange entries per validator.
pub const MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR: usize = 4096;

/// Opaque 16-bit slot index into `tz_signer_vault_v4`, `tz_signer_sdir_v4`, and `tz_signer_swm_v4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ValidatorSlotId(pub u16);

/// Immutable network isolation class bound into RPMB vault & AEAD backup AAD (Invariant I4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NetworkClass {
    Testnet = 0,
    Mainnet = 1,
}

/// RPMB-persisted active epoch window bounding clock tampering and failover (Invariant I3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochLease {
    pub min_epoch: u64,
    pub max_epoch: u64,
}

/// Half-open `[start, end)` range retained for V4.1 `TZV4` on-disk `PersistedVault` compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafRegionBounds {
    pub start: u32,
    pub end: u32,
}

impl LeafRegionBounds {
    /// Default pairwise-disjoint 4-region partition retained for V4.1 `InitRequest` / `TZV4` layout compatibility.
    pub const fn default_regions() -> [Self; 4] {
        [
            Self { start: 65_536, end: 1_073_741_824 },
            Self { start: 1_073_741_824, end: 3_221_225_472 },
            Self { start: 0, end: 65_536 },
            Self { start: 3_221_225_472, end: u32::MAX },
        ]
    }
}

/// Pluggable consensus mode enum retained for V4.1 `PolicyConfig` & V5 `PolicyConfig` layout compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PqConsensusMode {
    PqGasper8530 = 0,
    PqOrbit = 1,
}
