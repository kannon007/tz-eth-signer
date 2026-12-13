use tz_signer_wire::*;

use crate::ssz_root::merkle::{
    bool_chunk, bytes20_chunk, hash_tree_root_byte_list, hash_tree_root_bytes256,
    hash_tree_root_bytes48, hash_tree_root_bytes96, hash_tree_root_progressive_byte_list,
    hash_tree_root_progressive_list_composite, merkleize, merkleize_progressive,
    mix_in_active_fields, u64_chunk, SszError,
};

#[inline(never)]
pub fn hash_tree_root_execution_payload_bid_gloas(
    bid: &ExecutionPayloadBidGloas,
) -> Result<Root, SszError> {
    let kzg_root = hash_tree_root_progressive_list_composite(
        &bid.blob_kzg_commitments,
        Some(MAX_BLOB_COMMITMENTS_PER_BLOCK),
        hash_tree_root_bytes48,
    )?;
    let fields = [
        bid.parent_block_hash,
        bid.parent_block_root,
        bid.block_hash,
        bid.prev_randao,
        bytes20_chunk(&bid.fee_recipient),
        u64_chunk(bid.gas_limit),
        u64_chunk(bid.builder_index),
        u64_chunk(bid.slot),
        u64_chunk(bid.value),
        u64_chunk(bid.execution_payment),
        kzg_root,
        bid.execution_requests_root,
    ];
    let prog = merkleize_progressive(&fields)?;
    mix_in_active_fields(prog, 12)
}

pub fn hash_tree_root_withdrawal(w: &Withdrawal) -> Result<Root, SszError> {
    let fields = [
        u64_chunk(w.index),
        u64_chunk(w.validator_index),
        bytes20_chunk(&w.address),
        u64_chunk(w.amount),
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_execution_payload_gloas(p: &ExecutionPayloadGloas) -> Result<Root, SszError> {
    let tx_root = hash_tree_root_progressive_list_composite(
        &p.transactions,
        Some(MAX_TRANSACTIONS_PER_PAYLOAD),
        |tx| hash_tree_root_progressive_byte_list(tx.as_slice()),
    )?;
    let withdrawals_root = hash_tree_root_progressive_list_composite(
        &p.withdrawals,
        Some(MAX_WITHDRAWALS_PER_PAYLOAD),
        hash_tree_root_withdrawal,
    )?;
    let bal_root = hash_tree_root_progressive_byte_list(&p.block_access_list)?;
    let fields = [
        p.parent_hash,
        bytes20_chunk(&p.fee_recipient),
        p.state_root,
        p.receipts_root,
        hash_tree_root_bytes256(&p.logs_bloom)?,
        p.prev_randao,
        u64_chunk(p.block_number),
        u64_chunk(p.gas_limit),
        u64_chunk(p.gas_used),
        u64_chunk(p.timestamp),
        hash_tree_root_byte_list(&p.extra_data, MAX_EXTRA_DATA_BYTES)?,
        p.base_fee_per_gas,
        p.block_hash,
        tx_root,
        withdrawals_root,
        u64_chunk(p.blob_gas_used),
        u64_chunk(p.excess_blob_gas),
        bal_root,
        u64_chunk(p.slot_number),
    ];
    let prog = merkleize_progressive(&fields)?;
    mix_in_active_fields(prog, 19)
}

pub fn hash_tree_root_deposit_request(r: &DepositRequest) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_bytes48(&r.pubkey)?,
        r.withdrawal_credentials,
        u64_chunk(r.amount),
        hash_tree_root_bytes96(&r.signature)?,
        u64_chunk(r.index),
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_withdrawal_request(r: &WithdrawalRequest) -> Result<Root, SszError> {
    let fields = [
        bytes20_chunk(&r.source_address),
        hash_tree_root_bytes48(&r.validator_pubkey)?,
        u64_chunk(r.amount),
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_consolidation_request(r: &ConsolidationRequest) -> Result<Root, SszError> {
    let fields = [
        bytes20_chunk(&r.source_address),
        hash_tree_root_bytes48(&r.source_pubkey)?,
        hash_tree_root_bytes48(&r.target_pubkey)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_builder_deposit_request(r: &BuilderDepositRequest) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_bytes48(&r.pubkey)?,
        r.withdrawal_credentials,
        u64_chunk(r.amount),
        hash_tree_root_bytes96(&r.signature)?,
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_builder_exit_request(r: &BuilderExitRequest) -> Result<Root, SszError> {
    let fields = [
        bytes20_chunk(&r.source_address),
        hash_tree_root_bytes48(&r.pubkey)?,
    ];
    merkleize(&fields, None)
}

#[inline(never)]
pub fn hash_tree_root_execution_requests_gloas(
    req: &ExecutionRequestsGloas,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_progressive_list_composite(
            &req.deposits,
            None,
            hash_tree_root_deposit_request,
        )?,
        hash_tree_root_progressive_list_composite(
            &req.withdrawals,
            Some(MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD),
            hash_tree_root_withdrawal_request,
        )?,
        hash_tree_root_progressive_list_composite(
            &req.consolidations,
            Some(MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD),
            hash_tree_root_consolidation_request,
        )?,
        hash_tree_root_progressive_list_composite(
            &req.builder_deposits,
            Some(MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD),
            hash_tree_root_builder_deposit_request,
        )?,
        hash_tree_root_progressive_list_composite(
            &req.builder_exits,
            Some(MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD),
            hash_tree_root_builder_exit_request,
        )?,
    ];
    let prog = merkleize_progressive(&fields)?;
    mix_in_active_fields(prog, 5)
}

#[inline(never)]
pub fn hash_tree_root_execution_payload_envelope_gloas(
    env: &ExecutionPayloadEnvelopeGloas,
) -> Result<Root, SszError> {
    let fields = [
        hash_tree_root_execution_payload_gloas(&env.payload)?,
        hash_tree_root_execution_requests_gloas(&env.execution_requests)?,
        u64_chunk(env.builder_index),
        env.beacon_block_root,
        env.parent_beacon_block_root,
    ];
    let prog = merkleize_progressive(&fields)?;
    mix_in_active_fields(prog, 5)
}

pub fn hash_tree_root_payload_attestation_data_gloas(
    data: &PayloadAttestationDataGloas,
) -> Result<Root, SszError> {
    let fields = [
        data.beacon_block_root,
        u64_chunk(data.slot),
        bool_chunk(data.payload_present),
        bool_chunk(data.blob_data_available),
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_proposer_preferences_gloas(
    prefs: &ProposerPreferencesGloas,
) -> Result<Root, SszError> {
    let fields = [
        prefs.dependent_root,
        u64_chunk(prefs.proposal_slot),
        u64_chunk(prefs.validator_index),
        bytes20_chunk(&prefs.fee_recipient),
        u64_chunk(prefs.target_gas_limit),
    ];
    merkleize(&fields, None)
}

pub fn hash_tree_root_builder_request_auth_gloas(
    auth: &BuilderRequestAuthGloas,
) -> Result<Root, SszError> {
    if auth.data.is_empty() {
        return Err(SszError::EmptyField);
    }
    let data_root = hash_tree_root_byte_list(&auth.data, MAX_BUILDER_AUTH_DATA_SIZE)?;
    merkleize(&[data_root, u64_chunk(auth.slot)], None)
}
