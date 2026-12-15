use alloc::boxed::Box;
use serde::{Deserialize, Serialize};

use crate::types::{
    AggregateAndProofV2Data, AttestationData, BeaconBlockHeader, Bytes32, ContributionAndProof,
    ExecutionPayloadBidGloas, ForkInfo, ForkName, SyncCommitteeMessageData, ValidatorRegistration,
    VoluntaryExit,
};

// ---------------------------------------------------------------------------
// V4 Scheme Identifiers & Cryptographic Constants
// ---------------------------------------------------------------------------

/// Classical BLS12-381 Eth2 PoP validator key.
pub const SCHEME_BLS: u16 = 0x0001;
/// Post-Quantum `leanXMSS` (Keccak-256, 2x height-16, w=2, v=58, T=106, ZERO_DIGITS=6).
pub const SCHEME_LEAN_XMSS: u16 = 0x0101;
/// Dual-mode validator holding both BLS12-381 and `leanXMSS` (EIP-8483 -> EIP-8530 transition).
pub const SCHEME_DUAL_BLS_XMSS: u16 = 0x0201;

/// `leanXMSS` digest / node length (`N = 16` bytes = 128 bits).
pub const XMSS_N: usize = 16;
/// `leanXMSS` public parameter length (`16` bytes).
pub const XMSS_PP_LEN: usize = 16;
/// `leanXMSS` WOTS+C chains per one-time key (`V = 58`).
pub const XMSS_V: usize = 58;
/// `leanXMSS` Merkle tree height per layer (`LAYER_HEIGHT = 16`, `65,536` leaves).
pub const XMSS_LAYER_HEIGHT: usize = 16;
/// `leanXMSS` public key size (`merkle_root(16) || public_param(16) = 32` bytes).
pub const XMSS_PUBKEY_LEN: usize = 32;
/// Single-layer `leanXMSS` signature size (`16 + 58*16 + 16*16 = 1,200` bytes).
pub const XMSS_LAYER_SIG_LEN: usize = 1200;
/// Full 2-layer `leanXMSS` signature size (`leaf_index(4) + bottom(1200) + top(1200) = 2,404` bytes).
pub const XMSS_SIG_LEN: usize = 2404;
/// Number of 1,024-leaf chunks in one height-16 tree.
pub const XMSS_CHUNKS_PER_TREE: usize = 64;
/// Leaves exported per aligned pre-warm chunk (`1,024`).
pub const XMSS_LEAVES_PER_CHUNK: u32 = 1024;

/// Merkle-RANDAO VRF tree height (`16` -> `65,536` slots per chunk).
pub const VRF_TREE_HEIGHT: usize = 16;
/// Slots covered by one height-16 VRF tree chunk.
pub const VRF_SLOTS_PER_CHUNK: u64 = 1 << VRF_TREE_HEIGHT;
/// Maximum leaves returned in one `CMD_EXPORT_PUBLIC_LEAVES` call (`<= 1,024`).
pub const MAX_EXPORT_LEAVES: u32 = 1024;
/// Maximum byte length of `ExportLeavesResponse.leaves_bytes` (`1,024 * 32 B = 32 KiB`).
pub const MAX_EXPORT_LEAVES_BYTES: usize = (MAX_EXPORT_LEAVES as usize) * 32;
/// Maximum byte length of `ExportLeavesResponse.chunk_root` (`16 B` XMSS or `32 B` VRF).
pub const MAX_CHUNK_ROOT_LEN: usize = 32;
/// Maximum encrypted key bundles in one `AdminAction::ImportEncryptedKeys` command.
pub const MAX_IMPORT_BUNDLES: usize = 64;
/// Maximum ciphertext length of one `EncryptedKeyBundle` (`KeyImportSecret` + AEAD tag).
pub const MAX_ENCRYPTED_KEY_BUNDLE_LEN: usize = 4096;
/// Maximum items per `CMD_DERIVE_R0` or `CMD_SIGN_BATCH` group commit.
pub const MAX_BATCH_SIZE: usize = 64;
/// Variable signature buffer cap (`<= 8 KiB`) for future PQ parameter sets.
pub const MAX_SIG_BUFFER_LEN: usize = 8192;
/// Maximum `c_offset` accepted from untrusted REE randomizer grinder (`< 2^24`).
pub const MAX_HOST_C_OFFSET: u32 = 1 << 24;
/// Sentinel `c_offset` requesting deterministic in-TA `least_trial` fallback.
pub const C_OFFSET_TA_FALLBACK: u32 = u32::MAX;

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

/// Disjoint `u32` `leanXMSS` leaf regions enforced by Layer 2 `XmssLeafLedger` (Invariant I1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LeafRegionId {
    /// Region 0: Attestation `target_epoch` duties (64-leaf sliding bitmap).
    Attestation = 0,
    /// Region 1: `(slot, type)` duties — blocks, sync committee, aggregates (128-leaf sliding bitmap).
    SlotDuty = 1,
    /// Region 2: General-purpose sequential cursor (leaf 0 = EIP-8483 PoP, exits, preregistrations).
    General = 2,
    /// Region 3: Builder bids sequential cursor (EIP-7732 multi-bid/slot).
    BuilderBid = 3,
}

/// Half-open `[start, end)` `u32` leaf index range assigned to one `LeafRegionId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafRegionBounds {
    pub start: u32,
    pub end: u32,
}

impl LeafRegionBounds {
    /// Default pairwise-disjoint 4-region partition of `[0, 2^32)`:
    /// - `General`: `[0, 65_536)` (1 bottom tree; relative leaf 0 = EIP-8483 PoP)
    /// - `Attestation`: `[65_536, 1_073_741_824)` (~1.07B epochs)
    /// - `SlotDuty`: `[1_073_741_824, 3_221_225_472)` (~2.14B slot-duty leaves)
    /// - `BuilderBid`: `[3_221_225_472, u32::MAX)` (~1.07B builder bids)
    pub const fn default_regions() -> [Self; 4] {
        [
            Self { start: 65_536, end: 1_073_741_824 },
            Self { start: 1_073_741_824, end: 3_221_225_472 },
            Self { start: 0, end: 65_536 },
            Self { start: 3_221_225_472, end: u32::MAX },
        ]
    }
}

/// One layer's `leanXMSS` signature (`1,200` bytes canonical layout).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmssLayerSig {
    pub randomizer: [u8; XMSS_N],
    #[serde(with = "crate::codec::fixed_array")]
    pub chain_values: [[u8; XMSS_N]; XMSS_V],
    pub path: [[u8; XMSS_N]; XMSS_LAYER_HEIGHT],
}

impl XmssLayerSig {
    pub fn to_bytes(&self) -> [u8; XMSS_LAYER_SIG_LEN] {
        let mut out = [0u8; XMSS_LAYER_SIG_LEN];
        out[..16].copy_from_slice(&self.randomizer);
        let mut off = 16;
        for c in &self.chain_values {
            out[off..off + 16].copy_from_slice(c);
            off += 16;
        }
        for p in &self.path {
            out[off..off + 16].copy_from_slice(p);
            off += 16;
        }
        out
    }

    pub fn from_bytes(bytes: &[u8; XMSS_LAYER_SIG_LEN]) -> Self {
        let mut randomizer = [0u8; 16];
        randomizer.copy_from_slice(&bytes[..16]);
        let mut chain_values = [[0u8; 16]; XMSS_V];
        let mut off = 16;
        for c in &mut chain_values {
            c.copy_from_slice(&bytes[off..off + 16]);
            off += 16;
        }
        let mut path = [[0u8; 16]; XMSS_LAYER_HEIGHT];
        for p in &mut path {
            p.copy_from_slice(&bytes[off..off + 16]);
            off += 16;
        }
        Self {
            randomizer,
            chain_values,
            path,
        }
    }
}

/// Host-supplied untrusted Merkle witness for a layer-0 `leanXMSS` signing request (`1,472` bytes).
/// Carries `bottom_root` explicitly so the TA can verify `top_signature` against `pk.merkle_root`
/// FIRST with zero secret-key access (Invariant I5) before touching `seed` for `bottom_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmssWitness {
    pub bottom_root: [u8; XMSS_N],
    pub top_signature: XmssLayerSig,
    pub bottom_path: [[u8; XMSS_N]; XMSS_LAYER_HEIGHT],
}

/// Host-supplied untrusted Merkle branch witness for a height-16 RANDAO VRF reveal (`520` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfWitness {
    pub chunk_idx: u64,
    pub path: [Bytes32; VRF_TREE_HEIGHT],
}

/// Target Merkle tree for `CMD_EXPORT_PUBLIC_LEAVES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafExportKind {
    Top,
    Bottom { tree_idx: u16 },
    Vrf { chunk_idx: u64 },
}

/// Fixed 64-element height-10 XMSS chunk root array (`1,024 B`, exact length enforced at decode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRoots16(
    #[serde(with = "crate::codec::fixed_array")] pub [[u8; XMSS_N]; XMSS_CHUNKS_PER_TREE],
);

/// Fixed 64-element 32-byte array for chunk MACs or VRF chunk roots (`2,048 B`, exact length enforced).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkDigests32(
    #[serde(with = "crate::codec::fixed_array")] pub [Bytes32; XMSS_CHUNKS_PER_TREE],
);

/// Authenticated 64-chunk folding request for `CMD_FINALIZE_TREE` (boxed to keep S-EL0 stack lean).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinalizeTreeKind {
    /// Seals `xmss_pk = (top_root, pp)` in Vault + Sdir from 64 TA-MAC'd height-10 chunks.
    Top {
        chunk_roots: Box<ChunkRoots16>,
        chunk_macs: Box<ChunkDigests32>,
    },
    /// Authenticates `bottom_root` from 64 TA-MAC'd chunks and signs layer-1 `top_sig`
    /// using deterministic in-TA `least_trial` (0 RPMB writes, replay-safe).
    Bottom {
        tree_idx: u16,
        chunk_roots: Box<ChunkRoots16>,
        chunk_macs: Box<ChunkDigests32>,
        top_path: [[u8; XMSS_N]; XMSS_LAYER_HEIGHT],
    },
    /// Seals `(vrf_chunk_idx, vrf_root)` into Vault's 2-slot active+next VRF root window.
    Vrf {
        chunk_idx: u64,
        chunk_roots: Box<ChunkDigests32>,
        chunk_macs: Box<ChunkDigests32>,
    },
}

/// Pluggable PQ consensus fork leaf-mapping adapter (Layer 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PqConsensusMode {
    PqGasper8530 = 0,
    PqOrbit = 1,
}

/// Strongly typed Post-Quantum `leanXMSS` consensus duty payload (ZERO blind signing:
/// every variant hashes full structured SSZ fields inside Secure World).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqDutyPayload {
    Attestation {
        fork_info: ForkInfo,
        attestation: AttestationData,
    },
    BlockProposal {
        fork_info: ForkInfo,
        header: BeaconBlockHeader,
    },
    SyncCommittee {
        fork_info: ForkInfo,
        data: SyncCommitteeMessageData,
    },
    AggregateAndProof {
        fork_info: ForkInfo,
        version: ForkName,
        aggregate_and_proof: Box<AggregateAndProofV2Data>,
    },
    SyncCommitteeContributionAndProof {
        fork_info: ForkInfo,
        contribution_and_proof: Box<ContributionAndProof>,
    },
    BuilderBid {
        fork_info: ForkInfo,
        version: ForkName,
        data: Box<ExecutionPayloadBidGloas>,
    },
    ValidatorRegistration {
        validator_registration: ValidatorRegistration,
    },
    VoluntaryExit {
        fork_info: ForkInfo,
        voluntary_exit: VoluntaryExit,
    },
}

impl PqDutyPayload {
    pub fn fork_info(&self) -> Option<&ForkInfo> {
        match self {
            PqDutyPayload::Attestation { fork_info, .. }
            | PqDutyPayload::BlockProposal { fork_info, .. }
            | PqDutyPayload::SyncCommittee { fork_info, .. }
            | PqDutyPayload::AggregateAndProof { fork_info, .. }
            | PqDutyPayload::SyncCommitteeContributionAndProof { fork_info, .. }
            | PqDutyPayload::BuilderBid { fork_info, .. }
            | PqDutyPayload::VoluntaryExit { fork_info, .. } => Some(fork_info),
            PqDutyPayload::ValidatorRegistration { .. } => None,
        }
    }
}
