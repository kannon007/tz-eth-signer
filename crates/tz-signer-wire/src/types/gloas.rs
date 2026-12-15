use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::types::{Bytes20, Bytes256, Bytes32, Bytes48, Bytes96, Root};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadBidGloas {
    pub parent_block_hash: Bytes32,
    pub parent_block_root: Root,
    pub block_hash: Bytes32,
    pub prev_randao: Bytes32,
    pub fee_recipient: Bytes20,
    pub gas_limit: u64,
    pub builder_index: u64,
    pub slot: u64,
    pub value: u64,
    pub execution_payment: u64,
    #[serde(with = "crate::codec::vec_fixed_bytes")]
    pub blob_kzg_commitments: Vec<Bytes48>,
    pub execution_requests_root: Root,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Bytes20,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadGloas {
    pub parent_hash: Bytes32,
    pub fee_recipient: Bytes20,
    pub state_root: Bytes32,
    pub receipts_root: Bytes32,
    #[serde(with = "crate::codec::fixed_array")]
    pub logs_bloom: Bytes256,
    pub prev_randao: Bytes32,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub base_fee_per_gas: Bytes32,
    pub block_hash: Bytes32,
    pub transactions: Vec<Vec<u8>>,
    pub withdrawals: Vec<Withdrawal>,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub block_access_list: Vec<u8>,
    pub slot_number: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositRequest {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
    pub index: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalRequest {
    pub source_address: Bytes20,
    #[serde(with = "crate::codec::fixed_array")]
    pub validator_pubkey: Bytes48,
    pub amount: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationRequest {
    pub source_address: Bytes20,
    #[serde(with = "crate::codec::fixed_array")]
    pub source_pubkey: Bytes48,
    #[serde(with = "crate::codec::fixed_array")]
    pub target_pubkey: Bytes48,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderDepositRequest {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
    pub withdrawal_credentials: Bytes32,
    pub amount: u64,
    #[serde(with = "crate::codec::fixed_array")]
    pub signature: Bytes96,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderExitRequest {
    pub source_address: Bytes20,
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes48,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequestsGloas {
    pub deposits: Vec<DepositRequest>,
    pub withdrawals: Vec<WithdrawalRequest>,
    pub consolidations: Vec<ConsolidationRequest>,
    pub builder_deposits: Vec<BuilderDepositRequest>,
    pub builder_exits: Vec<BuilderExitRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadEnvelopeGloas {
    pub payload: ExecutionPayloadGloas,
    pub execution_requests: ExecutionRequestsGloas,
    pub builder_index: u64,
    pub beacon_block_root: Root,
    pub parent_beacon_block_root: Root,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadAttestationDataGloas {
    pub beacon_block_root: Root,
    pub slot: u64,
    pub payload_present: bool,
    pub blob_data_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerPreferencesGloas {
    pub dependent_root: Root,
    pub proposal_slot: u64,
    pub validator_index: u64,
    pub fee_recipient: Bytes20,
    pub target_gas_limit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderRequestAuthGloas {
    pub data: Vec<u8>,
    pub slot: u64,
}
