//! Crash-atomic BLS batch signing wire frames (`CMD_SIGN_BATCH`).

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::commands::TaError;
use crate::pq::MAX_BATCH_SIZE;
use crate::types::{Bytes48, Bytes96, Root, SigningPayload};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignBatchItem {
    Bls {
        #[serde(with = "crate::codec::fixed_array")]
        pubkey: Bytes48,
        payload: SigningPayload,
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
    Error(TaError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignBatchResponse {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BATCH_SIZE>")]
    pub results: Vec<SignBatchItemResult>,
}
