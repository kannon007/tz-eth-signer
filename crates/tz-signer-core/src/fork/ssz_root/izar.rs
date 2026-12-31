//! Heze (EIP-8483) and Izar (EIP-8394 / EIP-8530) SSZ `hash_tree_root` (`#![no_std]`).

use tz_signer_wire::*;

use crate::fork::ssz_root::gloas::{
    hash_tree_root_builder_deposit_request, hash_tree_root_builder_exit_request,
    hash_tree_root_consolidation_request, hash_tree_root_deposit_request,
    hash_tree_root_execution_payload_gloas, hash_tree_root_execution_requests_gloas,
    hash_tree_root_withdrawal_request,
};
use crate::fork::ssz_root::merkle::{
    bytes20_chunk, hash_tree_root_bytes48, hash_tree_root_progressive_list_composite, merkleize,
    merkleize_progressive, mix_in_active_fields, u64_chunk, SszError,
};

#[inline]
pub fn u16_chunk(v: u16) -> Root {
    let mut chunk = [0u8; 32];
    chunk[..2].copy_from_slice(&v.to_le_bytes());
    chunk
}

pub fn hash_tree_root_bytes40(v: &Bytes40) -> Result<Root, SszError> {
    let mut c0 = [0u8; 32];
    let mut c1 = [0u8; 32];
    c0.copy_from_slice(&v[..32]);
    c1[..8].copy_from_slice(&v[32..40]);
    merkleize(&[c0, c1], None)
}

pub fn hash_tree_root_bytes80(v: &Bytes80) -> Result<Root, SszError> {
    let mut c0 = [0u8; 32];
    let mut c1 = [0u8; 32];
    let mut c2 = [0u8; 32];
    c0.copy_from_slice(&v[..32]);
    c1.copy_from_slice(&v[32..64]);
    c2[..16].copy_from_slice(&v[64..80]);
    merkleize(&[c0, c1, c2], None)
}

pub fn hash_tree_root_validator_pq_registration_request(
    r: &ValidatorPqRegistrationRequest,
) -> Result<Root, SszError> {
    merkleize(
        &[
            bytes20_chunk(&r.source_address),
            hash_tree_root_bytes48(&r.validator_pubkey)?,
            hash_tree_root_bytes80(&r.pq_data)?,
            u16_chunk(r.sweep_threshold),
        ],
        None,
    )
}

pub fn hash_tree_root_builder_pq_registration_request(
    r: &BuilderPqRegistrationRequest,
) -> Result<Root, SszError> {
    merkleize(
        &[
            bytes20_chunk(&r.source_address),
            hash_tree_root_bytes48(&r.builder_pubkey)?,
            hash_tree_root_bytes40(&r.pq_data)?,
        ],
        None,
    )
}

pub fn hash_tree_root_validator_deposit_request_izar(
    r: &ValidatorDepositRequestIzar,
) -> Result<Root, SszError> {
    merkleize(
        &[
            hash_tree_root_bytes40(&r.pubkey)?,
            hash_tree_root_bytes40(&r.vrf_root)?,
            bytes20_chunk(&r.execution_address),
            u64_chunk(r.max_effective_balance),
            u64_chunk(r.amount),
        ],
        None,
    )
}

pub fn hash_tree_root_builder_deposit_request_izar(
    r: &BuilderDepositRequestIzar,
) -> Result<Root, SszError> {
    merkleize(
        &[
            hash_tree_root_bytes40(&r.pubkey)?,
            bytes20_chunk(&r.execution_address),
            u64_chunk(r.amount),
        ],
        None,
    )
}

#[inline(never)]
pub fn hash_tree_root_execution_requests_heze(
    req: &ExecutionRequestsHeze,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_progressive_list_composite(&req.deposits, Some(MAX_DEPOSIT_REQUESTS_PER_PAYLOAD), hash_tree_root_deposit_request)?,
        hash_tree_root_progressive_list_composite(&req.withdrawals, Some(MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD), hash_tree_root_withdrawal_request)?,
        hash_tree_root_progressive_list_composite(&req.consolidations, Some(MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD), hash_tree_root_consolidation_request)?,
        hash_tree_root_progressive_list_composite(&req.builder_deposits, Some(MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_deposit_request)?,
        hash_tree_root_progressive_list_composite(&req.builder_exits, Some(MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_exit_request)?,
        hash_tree_root_progressive_list_composite(&req.validator_pq_registrations, Some(MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD), hash_tree_root_validator_pq_registration_request)?,
        hash_tree_root_progressive_list_composite(&req.builder_pq_registrations, Some(MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_pq_registration_request)?,
    ];
    mix_in_active_fields(merkleize_progressive(&fields)?, 7)
}

#[inline(never)]
pub fn hash_tree_root_execution_requests_izar(
    req: &ExecutionRequestsIzar,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_progressive_list_composite(&req.deposits, Some(MAX_DEPOSIT_REQUESTS_PER_PAYLOAD), hash_tree_root_deposit_request)?,
        hash_tree_root_progressive_list_composite(&req.withdrawals, Some(MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD), hash_tree_root_withdrawal_request)?,
        hash_tree_root_progressive_list_composite(&req.consolidations, Some(MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD), hash_tree_root_consolidation_request)?,
        hash_tree_root_progressive_list_composite(&req.legacy_builder_deposits, Some(MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_deposit_request)?,
        hash_tree_root_progressive_list_composite(&req.builder_exits, Some(MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_exit_request)?,
        hash_tree_root_progressive_list_composite(&req.validator_pq_registrations, Some(MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD), hash_tree_root_validator_pq_registration_request)?,
        hash_tree_root_progressive_list_composite(&req.builder_pq_registrations, Some(MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_pq_registration_request)?,
        hash_tree_root_progressive_list_composite(&req.validator_deposits, Some(MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD), hash_tree_root_validator_deposit_request_izar)?,
        hash_tree_root_progressive_list_composite(&req.builder_deposits, Some(MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD), hash_tree_root_builder_deposit_request_izar)?,
    ];
    mix_in_active_fields(merkleize_progressive(&fields)?, 9)
}

pub fn hash_tree_root_execution_requests_fork(
    req: &ExecutionRequestsFork,
) -> Result<Root, SszError> {
    match req {
        ExecutionRequestsFork::Gloas(g) => hash_tree_root_execution_requests_gloas(g),
        ExecutionRequestsFork::Heze(h) => hash_tree_root_execution_requests_heze(h),
        ExecutionRequestsFork::Izar(i) => hash_tree_root_execution_requests_izar(i),
    }
}

#[inline(never)]
pub fn hash_tree_root_execution_payload_envelope_v25(
    env: &ExecutionPayloadEnvelopeV25,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_execution_payload_gloas(&env.payload)?,
        hash_tree_root_execution_requests_fork(&env.execution_requests)?,
        u64_chunk(env.builder_index),
        env.beacon_block_root,
        env.parent_beacon_block_root,
    ];
    mix_in_active_fields(merkleize_progressive(&fields)?, 5)
}
