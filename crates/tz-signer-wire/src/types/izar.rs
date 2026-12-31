//! Heze (EIP-8483) and Izar (EIP-8394 / EIP-8530) SSZ wire types (`#![no_std]`, bounded).

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::types::{
    BuilderDepositRequest, BuilderExitRequest, Bytes20, Bytes40, Bytes48, Bytes80,
    ConsolidationRequest, DepositRequest, ExecutionPayloadGloas, ExecutionRequestsGloas, Root,
    WithdrawalRequest, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
    MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD, MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
    MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD, MAX_DEPOSIT_REQUESTS_PER_PAYLOAD,
    MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD, MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD,
    MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorPqRegistrationRequest {
    pub source_address: Bytes20,
    #[serde(with = "crate::codec::fixed_array")]
    pub validator_pubkey: Bytes48,
    #[serde(with = "crate::codec::fixed_array")]
    pub pq_data: Bytes80,
    pub sweep_threshold: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderPqRegistrationRequest {
    pub source_address: Bytes20,
    #[serde(with = "crate::codec::fixed_array")]
    pub builder_pubkey: Bytes48,
    #[serde(with = "crate::codec::fixed_array")]
    pub pq_data: Bytes40,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorDepositRequestIzar {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes40,
    #[serde(with = "crate::codec::fixed_array")]
    pub vrf_root: Bytes40,
    pub execution_address: Bytes20,
    pub max_effective_balance: u64,
    pub amount: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderDepositRequestIzar {
    #[serde(with = "crate::codec::fixed_array")]
    pub pubkey: Bytes40,
    pub execution_address: Bytes20,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequestsHeze {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_DEPOSIT_REQUESTS_PER_PAYLOAD>")]
    pub deposits: Vec<DepositRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD>")]
    pub withdrawals: Vec<WithdrawalRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD>")]
    pub consolidations: Vec<ConsolidationRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD>")]
    pub builder_deposits: Vec<BuilderDepositRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD>")]
    pub builder_exits: Vec<BuilderExitRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD>")]
    pub validator_pq_registrations: Vec<ValidatorPqRegistrationRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD>")]
    pub builder_pq_registrations: Vec<BuilderPqRegistrationRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequestsIzar {
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_DEPOSIT_REQUESTS_PER_PAYLOAD>")]
    pub deposits: Vec<DepositRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD>")]
    pub withdrawals: Vec<WithdrawalRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD>")]
    pub consolidations: Vec<ConsolidationRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD>")]
    pub legacy_builder_deposits: Vec<BuilderDepositRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD>")]
    pub builder_exits: Vec<BuilderExitRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD>")]
    pub validator_pq_registrations: Vec<ValidatorPqRegistrationRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD>")]
    pub builder_pq_registrations: Vec<BuilderPqRegistrationRequest>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD>")]
    pub validator_deposits: Vec<ValidatorDepositRequestIzar>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD>")]
    pub builder_deposits: Vec<BuilderDepositRequestIzar>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionRequestsFork {
    Gloas(ExecutionRequestsGloas),
    Heze(ExecutionRequestsHeze),
    Izar(ExecutionRequestsIzar),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadEnvelopeV25 {
    pub payload: ExecutionPayloadGloas,
    pub execution_requests: ExecutionRequestsFork,
    pub builder_index: u64,
    pub beacon_block_root: Root,
    pub parent_beacon_block_root: Root,
}
