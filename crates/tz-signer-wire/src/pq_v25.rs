//! Panic-free experimental `leanXMSS` v0.25 wire primitives (`40 B` PK, `2,264 B` sig, `40 B` msg).
//!
//! All length-invariant types keep their backing buffers private and expose fallible
//! `try_*` constructors and accessors with zero panicking assertions or slicing.

use alloc::boxed::Box;
use alloc::vec::Vec;
use serde::de::Error as DeError;
use serde::{Deserialize, Serialize};

use crate::codec::WireError;
use crate::pq::{ValidatorSlotId, MAX_BATCH_SIZE, MAX_VALIDATOR_SLOTS};
use crate::pq_v25_vrf::{opt_u32_bytes40, vec_u32_bytes40, V25_VRF_ROOT_LEN};

pub const V5_MAX_VALIDATORS_WIRE: usize = 48;
pub const V25_PUBLIC_KEY_LEN: usize = 40;
pub const V25_PUBLIC_PARAM_LEN: usize = 20;
pub const V25_ROOT_LEN: usize = 20;
pub const V25_SIGNATURE_LEN: usize = 2264;
pub const V25_MESSAGE_LEN: usize = 40;
pub const V25_MAX_FINALIZE_BATCH: u16 = 64;
pub const V25_MAX_EXPORT_LEVEL10_ROOTS: usize = 16;
pub const V25_UPPER_PATH_LEN: usize = 22;
pub const EIP8483_VALIDATOR_PQ_DATA_LEN: usize = 80;
pub const EIP8483_BUILDER_PQ_DATA_LEN: usize = 40;
pub const V5_MAX_CLOSED_INTERVALS: usize = 16;
pub const V5_ANCHOR_LEN: usize = 48;

pub(crate) fn exact<'de, D, const N: usize>(de: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes = crate::bounded::deserialize_vec::<D, u8, N>(de)?;
    if bytes.len() != N {
        return Err(D::Error::custom(format_args!("expected exactly {N} bytes")));
    }
    Ok(bytes)
}

pub(crate) fn opt_exact_upper_path<'de, D>(de: D) -> Result<Option<Vec<[u8; 20]>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = crate::bounded::deserialize_opt_vec::<D, [u8; 20], V25_UPPER_PATH_LEN>(de)?;
    if let Some(ref nodes) = opt {
        if nodes.len() != V25_UPPER_PATH_LEN {
            return Err(D::Error::custom("expected exactly 22 upper path nodes"));
        }
    }
    Ok(opt)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum V5Mode {
    Fixed = 1,
    Orbit = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Erc8517Role {
    Validator = 1,
    Builder = 2,
}

impl Erc8517Role {
    pub const fn expected_pq_data_len(self) -> usize {
        match self {
            Erc8517Role::Validator => EIP8483_VALIDATOR_PQ_DATA_LEN,
            Erc8517Role::Builder => EIP8483_BUILDER_PQ_DATA_LEN,
        }
    }
}

/// Exact 40-byte v0.25 signing message with private storage and panic-free accessors.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeanXmssV25Message(
    #[serde(deserialize_with = "exact::<_, V25_MESSAGE_LEN>")] Vec<u8>,
);

impl LeanXmssV25Message {
    pub fn from_bytes(bytes: [u8; V25_MESSAGE_LEN]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, WireError> {
        if slice.len() != V25_MESSAGE_LEN {
            return Err(WireError::CodecError);
        }
        Ok(Self(slice.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn try_to_array(&self) -> Result<[u8; V25_MESSAGE_LEN], WireError> {
        self.0.as_slice().try_into().map_err(|_| WireError::CodecError)
    }
}

/// Exact 40-byte `P(20) || root(20)` v0.25 public key with private storage and panic-free parsers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeanXmssV25PublicKey(
    #[serde(deserialize_with = "exact::<_, V25_PUBLIC_KEY_LEN>")] Vec<u8>,
);

impl LeanXmssV25PublicKey {
    pub fn from_bytes(bytes: [u8; V25_PUBLIC_KEY_LEN]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, WireError> {
        if slice.len() != V25_PUBLIC_KEY_LEN {
            return Err(WireError::CodecError);
        }
        Ok(Self(slice.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn try_to_array(&self) -> Result<[u8; V25_PUBLIC_KEY_LEN], WireError> {
        self.0.as_slice().try_into().map_err(|_| WireError::CodecError)
    }

    pub fn try_public_param(&self) -> Result<[u8; V25_PUBLIC_PARAM_LEN], WireError> {
        if self.0.len() != V25_PUBLIC_KEY_LEN {
            return Err(WireError::CodecError);
        }
        let slice = self.0.get(..V25_PUBLIC_PARAM_LEN).ok_or(WireError::CodecError)?;
        slice.try_into().map_err(|_| WireError::CodecError)
    }

    pub fn try_root(&self) -> Result<[u8; V25_ROOT_LEN], WireError> {
        if self.0.len() != V25_PUBLIC_KEY_LEN {
            return Err(WireError::CodecError);
        }
        let slice = self
            .0
            .get(V25_PUBLIC_PARAM_LEN..V25_PUBLIC_KEY_LEN)
            .ok_or(WireError::CodecError)?;
        slice.try_into().map_err(|_| WireError::CodecError)
    }
}

/// Exact 2,264-byte v0.25 signature (`be_u32(leaf_index) || body`) with private storage.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeanXmssV25Signature(
    #[serde(deserialize_with = "exact::<_, V25_SIGNATURE_LEN>")] Vec<u8>,
);

impl LeanXmssV25Signature {
    pub fn from_bytes(bytes: [u8; V25_SIGNATURE_LEN]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self, WireError> {
        if slice.len() != V25_SIGNATURE_LEN {
            return Err(WireError::CodecError);
        }
        Ok(Self(slice.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn try_to_array(&self) -> Result<[u8; V25_SIGNATURE_LEN], WireError> {
        self.0.as_slice().try_into().map_err(|_| WireError::CodecError)
    }

    pub fn try_leaf_index_be(&self) -> Result<u32, WireError> {
        if self.0.len() != V25_SIGNATURE_LEN {
            return Err(WireError::CodecError);
        }
        let prefix: [u8; 4] = self
            .0
            .get(..4)
            .ok_or(WireError::CodecError)?
            .try_into()
            .map_err(|_| WireError::CodecError)?;
        Ok(u32::from_be_bytes(prefix))
    }
}

/// Experimental v25 registration proof. Leaf index is always derived from the signature bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeanXmssV25Registration {
    pub public_key: LeanXmssV25PublicKey,
    pub proof_of_possession: LeanXmssV25Signature,
}

impl LeanXmssV25Registration {
    pub fn try_leaf_index(&self) -> Result<u32, WireError> {
        self.proof_of_possession.try_leaf_index_be()
    }
}

/// Converged V5 validator key generation request:
/// - `log_lifetime == 32`: full `2^32` streaming ceremony
/// - `log_lifetime in 0..=16`: immediate pruned tree (`2^log_lifetime` leaves)
/// - `log_lifetime in 17..=31`: rejected with `TaError::CapacityExceeded`
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GenerateValidatorRequestV25 {
    pub slot_id: u8,
    pub log_lifetime: u8,
    pub mode: V5Mode,
    pub role: Erc8517Role,
    pub erc8517_account: Option<u32>,
}

impl GenerateValidatorRequestV25 {
    pub const fn validate_shape(&self) -> Result<(), crate::TaError> {
        if (self.slot_id as usize) >= V5_MAX_VALIDATORS_WIRE {
            return Err(crate::TaError::CapacityExceeded);
        }
        match self.log_lifetime {
            0..=16 | 32 => Ok(()),
            17..=31 => Err(crate::TaError::CapacityExceeded),
            _ => Err(crate::TaError::InvalidFrame),
        }
    }

    pub const fn is_streaming_ceremony(&self) -> bool {
        self.log_lifetime == 32
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CeremonyStatusV25 {
    pub slot_id: ValidatorSlotId,
    pub next_chunk: u32,
    pub subchunk_count: u16,
    pub chunk_count: u32,
    pub finalized: bool,
    pub final_root: Option<[u8; 20]>,
    pub xmss_pk: Option<LeanXmssV25PublicKey>,
    pub promoted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FinalizeBatchRequestV25 {
    pub slot_id: ValidatorSlotId,
    pub chunk_index: u32,
    pub start_subchunk: u16,
    pub count: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FinalizeBatchResponseV25 {
    pub committed: u16,
    pub next_chunk: u32,
    pub next_subchunk: u16,
    pub finalized: bool,
    pub xmss_pk: Option<LeanXmssV25PublicKey>,
    pub public_param: [u8; V25_PUBLIC_PARAM_LEN],
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V25_MAX_EXPORT_LEVEL10_ROOTS>")]
    pub level10_roots: Vec<(u32, [u8; V25_ROOT_LEN])>,
    #[serde(with = "vec_u32_bytes40")]
    pub vrf_level10_roots: Vec<(u32, [u8; V25_VRF_ROOT_LEN])>,
    pub error: Option<crate::TaError>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FinalizeTreeRequestV25 {
    pub slot_id: ValidatorSlotId,
    pub chunk_index: u32,
    pub finalize: bool,
    pub subchunk_index: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FinalizeTreeResponseV25 {
    ChunkCommitted {
        next_chunk: u32,
        next_subchunk: u16,
        finalized: bool,
        xmss_pk: Option<LeanXmssV25PublicKey>,
        public_param: [u8; V25_PUBLIC_PARAM_LEN],
        level10_root: Option<(u32, [u8; V25_ROOT_LEN])>,
        #[serde(with = "opt_u32_bytes40")]
        vrf_level10_root: Option<(u32, [u8; V25_VRF_ROOT_LEN])>,
    },
    TopFinalized {
        xmss_pk: LeanXmssV25PublicKey,
        public_param: [u8; V25_PUBLIC_PARAM_LEN],
        level10_root: Option<(u32, [u8; V25_ROOT_LEN])>,
        #[serde(with = "opt_u32_bytes40")]
        vrf_level10_root: Option<(u32, [u8; V25_VRF_ROOT_LEN])>,
    },
    BottomSigned {
        tree_idx: u16,
        bottom_root: [u8; 20],
        top_signature: LeanXmssV25Signature,
    },
}

/// Strictly read-only request for public height-10 (`2^10`-leaf) subtree roots (`CMD_EXPORT_LEVEL10_ROOTS_V25`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportLevel10RootsRequestV25 {
    pub slot_id: u8,
    pub start_subtree: u32,
    pub count: u16,
}

impl ExportLevel10RootsRequestV25 {
    pub const fn validate_shape(&self) -> Result<(), crate::TaError> {
        if (self.slot_id as usize) >= V5_MAX_VALIDATORS_WIRE
            || self.count == 0
            || (self.count as usize) > V25_MAX_EXPORT_LEVEL10_ROOTS
        {
            return Err(crate::TaError::PolicyViolation);
        }
        let max_subtrees = 1u64 << 22;
        if (self.start_subtree as u64).saturating_add(self.count as u64) > max_subtrees {
            return Err(crate::TaError::PolicyViolation);
        }
        Ok(())
    }
}

/// Public height-10 subtree roots returned by `CMD_EXPORT_LEVEL10_ROOTS_V25` (zero secret material).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportLevel10RootsResponseV25 {
    pub slot_id: u8,
    pub public_param: [u8; V25_PUBLIC_PARAM_LEN],
    pub start_subtree: u32,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, V25_MAX_EXPORT_LEVEL10_ROOTS>")]
    pub roots: Vec<[u8; V25_ROOT_LEN]>,
}

/// Structured Ethereum consensus duty signed by the TA over v25 `leanXMSS` (Izar `v1.7.5`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum V25ConsensusDuty {
    Attestation {
        fork_info: crate::ForkInfo,
        attestation: crate::AttestationData,
    },
    BlockProposal {
        fork_info: crate::ForkInfo,
        header: crate::BeaconBlockHeader,
    },
    PayloadAttestation {
        fork_info: crate::ForkInfo,
        data: crate::PayloadAttestationDataGloas,
    },
    ProposerPreferences {
        fork_info: crate::ForkInfo,
        data: crate::ProposerPreferencesGloas,
    },
    ExecutionPayloadEnvelope {
        fork_info: crate::ForkInfo,
        data: Box<crate::ExecutionPayloadEnvelopeV25>,
    },
    BuilderBid {
        fork_info: crate::ForkInfo,
        data: crate::ExecutionPayloadBidGloas,
    },
    VoluntaryExit {
        fork_info: crate::ForkInfo,
        voluntary_exit: crate::VoluntaryExit,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignBatchItemV25 {
    pub slot_id: ValidatorSlotId,
    pub leaf_index: u32,
    pub duty: V25ConsensusDuty,
    #[serde(deserialize_with = "opt_exact_upper_path")]
    pub upper_path: Option<Vec<[u8; 20]>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignBatchRequestV25 {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BATCH_SIZE>")]
    pub items: Vec<SignBatchItemV25>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SignBatchItemResultV25 {
    XmssSignature {
        signature: LeanXmssV25Signature,
        signing_message: LeanXmssV25Message,
    },
    Error(crate::TaError),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignBatchResponseV25 {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BATCH_SIZE>")]
    pub results: Vec<SignBatchItemResultV25>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ValidatorPubkeyInfoV25 {
    pub slot_id: ValidatorSlotId,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub bls_pk: Option<crate::Bytes48>,
    pub xmss_pk: Option<LeanXmssV25PublicKey>,
    #[serde(with = "crate::codec::opt_fixed_bytes")]
    pub vrf_root: Option<[u8; V25_VRF_ROOT_LEN]>,
    pub xmss_root_finalized: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GetPubkeysResponseV25 {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_SLOTS>")]
    pub validators: Vec<ValidatorPubkeyInfoV25>,
}

pub use crate::admin_auth_v25::{
    AdminActionV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25, AdminSignatureV25,
};
