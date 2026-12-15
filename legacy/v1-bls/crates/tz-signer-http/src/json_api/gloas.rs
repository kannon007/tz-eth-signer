use serde_json::Value;
use tz_signer_wire::{
    BuilderDepositRequest, BuilderExitRequest, BuilderRequestAuthGloas, Bytes256,
    ConsolidationRequest, DepositRequest, ExecutionPayloadBidGloas, ExecutionPayloadEnvelopeGloas,
    ExecutionPayloadGloas, ExecutionRequestsGloas, ForkName, PayloadAttestationDataGloas,
    ProposerPreferencesGloas, SigningPayload, Withdrawal, WithdrawalRequest,
};

use super::consensus::parse_fork_info;
use super::primitives::{
    parse_fork_name, parse_hex_bytes, parse_hex_fixed, parse_u256_decimal_le, parse_u64_val,
    req_array, req_bool, req_field, req_obj, req_str, ParseError,
};

fn parse_execution_payload_bid_gloas(
    v: &Value,
    field: &str,
) -> Result<ExecutionPayloadBidGloas, ParseError> {
    let obj = req_obj(v, field)?;
    let raw_blobs = req_array(obj, "blob_kzg_commitments", None)?;
    let mut blob_kzg_commitments = Vec::with_capacity(raw_blobs.len());
    for (i, bv) in raw_blobs.iter().enumerate() {
        let s = bv.as_str().ok_or_else(|| {
            ParseError(format!("{field}.blob_kzg_commitments[{i}] must be string"))
        })?;
        blob_kzg_commitments.push(parse_hex_fixed::<48>(
            s,
            &format!("{field}.blob_kzg_commitments[{i}]"),
        )?);
    }
    Ok(ExecutionPayloadBidGloas {
        parent_block_hash: parse_hex_fixed(
            req_str(obj, "parent_block_hash", None)?,
            &format!("{field}.parent_block_hash"),
        )?,
        parent_block_root: parse_hex_fixed(
            req_str(obj, "parent_block_root", None)?,
            &format!("{field}.parent_block_root"),
        )?,
        block_hash: parse_hex_fixed(
            req_str(obj, "block_hash", None)?,
            &format!("{field}.block_hash"),
        )?,
        prev_randao: parse_hex_fixed(
            req_str(obj, "prev_randao", None)?,
            &format!("{field}.prev_randao"),
        )?,
        fee_recipient: parse_hex_fixed::<20>(
            req_str(obj, "fee_recipient", None)?,
            &format!("{field}.fee_recipient"),
        )?,
        gas_limit: parse_u64_val(
            req_field(obj, "gas_limit", None)?,
            &format!("{field}.gas_limit"),
        )?,
        builder_index: parse_u64_val(
            req_field(obj, "builder_index", None)?,
            &format!("{field}.builder_index"),
        )?,
        slot: parse_u64_val(req_field(obj, "slot", None)?, &format!("{field}.slot"))?,
        value: parse_u64_val(req_field(obj, "value", None)?, &format!("{field}.value"))?,
        execution_payment: parse_u64_val(
            req_field(obj, "execution_payment", None)?,
            &format!("{field}.execution_payment"),
        )?,
        blob_kzg_commitments,
        execution_requests_root: parse_hex_fixed(
            req_str(obj, "execution_requests_root", None)?,
            &format!("{field}.execution_requests_root"),
        )?,
    })
}

fn parse_execution_payload_gloas(
    v: &Value,
    field: &str,
) -> Result<ExecutionPayloadGloas, ParseError> {
    let obj = req_obj(v, field)?;
    let raw_txs = req_array(obj, "transactions", None)?;
    let mut transactions = Vec::with_capacity(raw_txs.len());
    for (i, tv) in raw_txs.iter().enumerate() {
        let s = tv
            .as_str()
            .ok_or_else(|| ParseError(format!("{field}.transactions[{i}] must be string")))?;
        transactions.push(parse_hex_bytes(s, &format!("{field}.transactions[{i}]"))?);
    }

    let raw_withdrawals = req_array(obj, "withdrawals", None)?;
    let mut withdrawals = Vec::with_capacity(raw_withdrawals.len());
    for (i, wv) in raw_withdrawals.iter().enumerate() {
        let wo = req_obj(wv, &format!("{field}.withdrawals[{i}]"))?;
        withdrawals.push(Withdrawal {
            index: parse_u64_val(
                req_field(wo, "index", None)?,
                &format!("{field}.withdrawals[{i}].index"),
            )?,
            validator_index: parse_u64_val(
                req_field(wo, "validator_index", None)?,
                &format!("{field}.withdrawals[{i}].validator_index"),
            )?,
            address: parse_hex_fixed::<20>(
                req_str(wo, "address", None)?,
                &format!("{field}.withdrawals[{i}].address"),
            )?,
            amount: parse_u64_val(
                req_field(wo, "amount", None)?,
                &format!("{field}.withdrawals[{i}].amount"),
            )?,
        });
    }

    Ok(ExecutionPayloadGloas {
        parent_hash: parse_hex_fixed(
            req_str(obj, "parent_hash", None)?,
            &format!("{field}.parent_hash"),
        )?,
        fee_recipient: parse_hex_fixed::<20>(
            req_str(obj, "fee_recipient", None)?,
            &format!("{field}.fee_recipient"),
        )?,
        state_root: parse_hex_fixed(
            req_str(obj, "state_root", None)?,
            &format!("{field}.state_root"),
        )?,
        receipts_root: parse_hex_fixed(
            req_str(obj, "receipts_root", None)?,
            &format!("{field}.receipts_root"),
        )?,
        logs_bloom: parse_hex_fixed::<256>(
            req_str(obj, "logs_bloom", None)?,
            &format!("{field}.logs_bloom"),
        )? as Bytes256,
        prev_randao: parse_hex_fixed(
            req_str(obj, "prev_randao", None)?,
            &format!("{field}.prev_randao"),
        )?,
        block_number: parse_u64_val(
            req_field(obj, "block_number", None)?,
            &format!("{field}.block_number"),
        )?,
        gas_limit: parse_u64_val(
            req_field(obj, "gas_limit", None)?,
            &format!("{field}.gas_limit"),
        )?,
        gas_used: parse_u64_val(
            req_field(obj, "gas_used", None)?,
            &format!("{field}.gas_used"),
        )?,
        timestamp: parse_u64_val(
            req_field(obj, "timestamp", None)?,
            &format!("{field}.timestamp"),
        )?,
        extra_data: parse_hex_bytes(
            req_str(obj, "extra_data", None)?,
            &format!("{field}.extra_data"),
        )?,
        base_fee_per_gas: parse_u256_decimal_le(
            req_field(obj, "base_fee_per_gas", None)?,
            &format!("{field}.base_fee_per_gas"),
        )?,
        block_hash: parse_hex_fixed(
            req_str(obj, "block_hash", None)?,
            &format!("{field}.block_hash"),
        )?,
        transactions,
        withdrawals,
        blob_gas_used: parse_u64_val(
            req_field(obj, "blob_gas_used", None)?,
            &format!("{field}.blob_gas_used"),
        )?,
        excess_blob_gas: parse_u64_val(
            req_field(obj, "excess_blob_gas", None)?,
            &format!("{field}.excess_blob_gas"),
        )?,
        block_access_list: parse_hex_bytes(
            req_str(obj, "block_access_list", None)?,
            &format!("{field}.block_access_list"),
        )?,
        slot_number: parse_u64_val(
            req_field(obj, "slot_number", None)?,
            &format!("{field}.slot_number"),
        )?,
    })
}

fn parse_execution_requests_gloas(
    v: &Value,
    field: &str,
) -> Result<ExecutionRequestsGloas, ParseError> {
    let obj = req_obj(v, field)?;
    let mut deposits = Vec::new();
    for (i, dv) in req_array(obj, "deposits", None)?.iter().enumerate() {
        let do_ = req_obj(dv, &format!("{field}.deposits[{i}]"))?;
        deposits.push(DepositRequest {
            pubkey: parse_hex_fixed(
                req_str(do_, "pubkey", None)?,
                &format!("{field}.deposits[{i}].pubkey"),
            )?,
            withdrawal_credentials: parse_hex_fixed(
                req_str(do_, "withdrawal_credentials", None)?,
                &format!("{field}.deposits[{i}].withdrawal_credentials"),
            )?,
            amount: parse_u64_val(
                req_field(do_, "amount", None)?,
                &format!("{field}.deposits[{i}].amount"),
            )?,
            signature: parse_hex_fixed(
                req_str(do_, "signature", None)?,
                &format!("{field}.deposits[{i}].signature"),
            )?,
            index: parse_u64_val(
                req_field(do_, "index", None)?,
                &format!("{field}.deposits[{i}].index"),
            )?,
        });
    }

    let mut withdrawals = Vec::new();
    for (i, wv) in req_array(obj, "withdrawals", None)?.iter().enumerate() {
        let wo = req_obj(wv, &format!("{field}.withdrawals[{i}]"))?;
        withdrawals.push(WithdrawalRequest {
            source_address: parse_hex_fixed(
                req_str(wo, "source_address", None)?,
                &format!("{field}.withdrawals[{i}].source_address"),
            )?,
            validator_pubkey: parse_hex_fixed(
                req_str(wo, "validator_pubkey", None)?,
                &format!("{field}.withdrawals[{i}].validator_pubkey"),
            )?,
            amount: parse_u64_val(
                req_field(wo, "amount", None)?,
                &format!("{field}.withdrawals[{i}].amount"),
            )?,
        });
    }

    let mut consolidations = Vec::new();
    for (i, cv) in req_array(obj, "consolidations", None)?.iter().enumerate() {
        let co = req_obj(cv, &format!("{field}.consolidations[{i}]"))?;
        consolidations.push(ConsolidationRequest {
            source_address: parse_hex_fixed(
                req_str(co, "source_address", None)?,
                &format!("{field}.consolidations[{i}].source_address"),
            )?,
            source_pubkey: parse_hex_fixed(
                req_str(co, "source_pubkey", None)?,
                &format!("{field}.consolidations[{i}].source_pubkey"),
            )?,
            target_pubkey: parse_hex_fixed(
                req_str(co, "target_pubkey", None)?,
                &format!("{field}.consolidations[{i}].target_pubkey"),
            )?,
        });
    }

    let mut builder_deposits = Vec::new();
    for (i, bv) in req_array(obj, "builder_deposits", None)?.iter().enumerate() {
        let bo = req_obj(bv, &format!("{field}.builder_deposits[{i}]"))?;
        builder_deposits.push(BuilderDepositRequest {
            pubkey: parse_hex_fixed(
                req_str(bo, "pubkey", None)?,
                &format!("{field}.builder_deposits[{i}].pubkey"),
            )?,
            withdrawal_credentials: parse_hex_fixed(
                req_str(bo, "withdrawal_credentials", None)?,
                &format!("{field}.builder_deposits[{i}].withdrawal_credentials"),
            )?,
            amount: parse_u64_val(
                req_field(bo, "amount", None)?,
                &format!("{field}.builder_deposits[{i}].amount"),
            )?,
            signature: parse_hex_fixed(
                req_str(bo, "signature", None)?,
                &format!("{field}.builder_deposits[{i}].signature"),
            )?,
        });
    }

    let mut builder_exits = Vec::new();
    for (i, ev) in req_array(obj, "builder_exits", None)?.iter().enumerate() {
        let eo = req_obj(ev, &format!("{field}.builder_exits[{i}]"))?;
        builder_exits.push(BuilderExitRequest {
            source_address: parse_hex_fixed(
                req_str(eo, "source_address", None)?,
                &format!("{field}.builder_exits[{i}].source_address"),
            )?,
            pubkey: parse_hex_fixed(
                req_str(eo, "pubkey", None)?,
                &format!("{field}.builder_exits[{i}].pubkey"),
            )?,
        });
    }

    Ok(ExecutionRequestsGloas {
        deposits,
        withdrawals,
        consolidations,
        builder_deposits,
        builder_exits,
    })
}

pub(crate) fn parse_execution_payload_bid(
    root: &serde_json::Map<String, Value>,
) -> Result<SigningPayload, ParseError> {
    let fork_info = parse_fork_info(root)?;
    let wrapper = req_obj(
        req_field(root, "execution_payload_bid", None)?,
        "execution_payload_bid",
    )?;
    let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
    if version != ForkName::Gloas {
        return Err(ParseError(
            "EXECUTION_PAYLOAD_BID requires version GLOAS".to_string(),
        ));
    }
    let data = parse_execution_payload_bid_gloas(
        req_field(wrapper, "data", None)?,
        "execution_payload_bid.data",
    )?;
    Ok(SigningPayload::ExecutionPayloadBid {
        fork_info,
        version,
        data: Box::new(data),
    })
}

pub(crate) fn parse_execution_payload_envelope(
    root: &serde_json::Map<String, Value>,
) -> Result<SigningPayload, ParseError> {
    let fork_info = parse_fork_info(root)?;
    let wrapper = req_obj(
        req_field(root, "execution_payload_envelope", None)?,
        "execution_payload_envelope",
    )?;
    let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
    if version != ForkName::Gloas {
        return Err(ParseError(
            "EXECUTION_PAYLOAD_ENVELOPE requires version GLOAS".to_string(),
        ));
    }
    let data_obj = req_obj(
        req_field(wrapper, "data", None)?,
        "execution_payload_envelope.data",
    )?;
    let data = ExecutionPayloadEnvelopeGloas {
        payload: parse_execution_payload_gloas(
            req_field(data_obj, "payload", None)?,
            "execution_payload_envelope.data.payload",
        )?,
        execution_requests: parse_execution_requests_gloas(
            req_field(data_obj, "execution_requests", None)?,
            "execution_payload_envelope.data.execution_requests",
        )?,
        builder_index: parse_u64_val(
            req_field(data_obj, "builder_index", None)?,
            "execution_payload_envelope.data.builder_index",
        )?,
        beacon_block_root: parse_hex_fixed(
            req_str(data_obj, "beacon_block_root", None)?,
            "execution_payload_envelope.data.beacon_block_root",
        )?,
        parent_beacon_block_root: parse_hex_fixed(
            req_str(data_obj, "parent_beacon_block_root", None)?,
            "execution_payload_envelope.data.parent_beacon_block_root",
        )?,
    };
    Ok(SigningPayload::ExecutionPayloadEnvelope {
        fork_info,
        version,
        data: Box::new(data),
    })
}

pub(crate) fn parse_payload_attestation_message(
    root: &serde_json::Map<String, Value>,
) -> Result<SigningPayload, ParseError> {
    let fork_info = parse_fork_info(root)?;
    let wrapper = req_obj(
        req_field(root, "payload_attestation_message", None)?,
        "payload_attestation_message",
    )?;
    let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
    if version != ForkName::Gloas {
        return Err(ParseError(
            "PAYLOAD_ATTESTATION_MESSAGE requires version GLOAS".to_string(),
        ));
    }
    let data_obj = req_obj(
        req_field(wrapper, "data", None)?,
        "payload_attestation_message.data",
    )?;
    let data = PayloadAttestationDataGloas {
        beacon_block_root: parse_hex_fixed(
            req_str(data_obj, "beacon_block_root", None)?,
            "payload_attestation_message.data.beacon_block_root",
        )?,
        slot: parse_u64_val(
            req_field(data_obj, "slot", None)?,
            "payload_attestation_message.data.slot",
        )?,
        payload_present: req_bool(data_obj, "payload_present")?,
        blob_data_available: req_bool(data_obj, "blob_data_available")?,
    };
    Ok(SigningPayload::PayloadAttestationMessage {
        fork_info,
        version,
        data,
    })
}

pub(crate) fn parse_proposer_preferences(
    root: &serde_json::Map<String, Value>,
) -> Result<SigningPayload, ParseError> {
    let fork_info = parse_fork_info(root)?;
    let wrapper = req_obj(
        req_field(root, "proposer_preferences", None)?,
        "proposer_preferences",
    )?;
    let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
    if version != ForkName::Gloas {
        return Err(ParseError(
            "PROPOSER_PREFERENCES requires version GLOAS".to_string(),
        ));
    }
    let data_obj = req_obj(
        req_field(wrapper, "data", None)?,
        "proposer_preferences.data",
    )?;
    let data = ProposerPreferencesGloas {
        dependent_root: parse_hex_fixed(
            req_str(data_obj, "dependent_root", None)?,
            "proposer_preferences.data.dependent_root",
        )?,
        proposal_slot: parse_u64_val(
            req_field(data_obj, "proposal_slot", None)?,
            "proposer_preferences.data.proposal_slot",
        )?,
        validator_index: parse_u64_val(
            req_field(data_obj, "validator_index", None)?,
            "proposer_preferences.data.validator_index",
        )?,
        fee_recipient: parse_hex_fixed::<20>(
            req_str(data_obj, "fee_recipient", None)?,
            "proposer_preferences.data.fee_recipient",
        )?,
        target_gas_limit: parse_u64_val(
            req_field(data_obj, "target_gas_limit", None)?,
            "proposer_preferences.data.target_gas_limit",
        )?,
    };
    Ok(SigningPayload::ProposerPreferences {
        fork_info,
        version,
        data,
    })
}

pub(crate) fn parse_builder_request_auth(
    root: &serde_json::Map<String, Value>,
) -> Result<SigningPayload, ParseError> {
    let wrapper = req_obj(
        req_field(root, "builder_request_auth", None)?,
        "builder_request_auth",
    )?;
    let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
    if version != ForkName::Gloas {
        return Err(ParseError(
            "BUILDER_REQUEST_AUTH requires version GLOAS".to_string(),
        ));
    }
    let data_obj = req_obj(
        req_field(wrapper, "data", None)?,
        "builder_request_auth.data",
    )?;
    let data_bytes = parse_hex_bytes(
        req_str(data_obj, "data", None)?,
        "builder_request_auth.data.data",
    )?;
    if data_bytes.is_empty() {
        return Err(ParseError(
            "builder_request_auth.data.data must be non-empty".to_string(),
        ));
    }
    let data = BuilderRequestAuthGloas {
        data: data_bytes,
        slot: parse_u64_val(
            req_field(data_obj, "slot", None)?,
            "builder_request_auth.data.slot",
        )?,
    };
    Ok(SigningPayload::BuilderRequestAuth { version, data })
}
