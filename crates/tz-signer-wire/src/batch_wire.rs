//! Pre-warming, randomizer derivation, tree finalization, and crash-atomic batch signing frames.

use alloc::boxed::Box;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::commands::TaError;
use crate::commands::TaResult;
use crate::pq::{
    FinalizeTreeKind, LeafExportKind, PqDutyPayload, ValidatorSlotId, VrfWitness, XmssLayerSig,
    XmssWitness, MAX_BATCH_SIZE, MAX_CHUNK_ROOT_LEN, MAX_EXPORT_LEAVES_BYTES, MAX_SIG_BUFFER_LEN,
    XMSS_N,
};
use crate::types::{Bytes32, Bytes48, Bytes96, ForkInfo, Root, SigningPayload};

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
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_EXPORT_LEAVES_BYTES>")]
    pub leaves_bytes: Vec<u8>,
    /// Present when `count == 1024 && start % 1024 == 0`: height-10 subtree root (`16 B` XMSS / `32 B` VRF).
    #[serde(deserialize_with = "crate::bounded::deserialize_opt_vec::<_, _, MAX_CHUNK_ROOT_LEN>")]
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
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BATCH_SIZE>")]
    pub items: Vec<DeriveR0Item>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeriveR0Response {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BATCH_SIZE>")]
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

/// Boxed payload for `SignBatchItem::Xmss` (eliminating `1.66 KiB` enum bloat).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignBatchXmssItem {
    pub slot_id: ValidatorSlotId,
    pub duty: PqDutyPayload,
    pub witness: XmssWitness,
    pub c_offset: u32,
    /// Optional host-expected leaf index (for sequential `General`/`BuilderBid` cursor skew detection).
    /// Mismatch returns `TaError::CursorMismatch` BEFORE witness verification (0 DPA strikes).
    pub expected_leaf_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignBatchItem {
    Bls {
        #[serde(with = "crate::codec::fixed_array")]
        pubkey: Bytes48,
        payload: SigningPayload,
    },
    Xmss(Box<SignBatchXmssItem>),
    Vrf {
        slot_id: ValidatorSlotId,
        fork_info: ForkInfo,
        slot: u64,
        witness: VrfWitness,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignBatchRequest {
    #[serde(deserialize_with = "crate::bounded::deserialize_sign_batch_items")]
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
        #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_SIG_BUFFER_LEN>")]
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
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BATCH_SIZE>")]
    pub results: Vec<SignBatchItemResult>,
}
