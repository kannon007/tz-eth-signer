use serde_json::Value;
use tz_signer_wire::{
    AggregateAndProofElectra, AggregateAndProofPhase0, AttestationData, AttestationElectra,
    AttestationPhase0, AttesterSlashingPhase0, BeaconBlockAltair, BeaconBlockBodyAltair,
    BeaconBlockBodyPhase0, BeaconBlockHeader, BeaconBlockPhase0, Bytes32, Bytes96, Checkpoint,
    Deposit, DepositData, Eth1Data, Fork, ForkInfo, IndexedAttestationPhase0, ProposerSlashing,
    Root, SignedBeaconBlockHeader, SignedVoluntaryExit, SyncAggregate, Version, VoluntaryExit,
    DEPOSIT_PROOF_LEN,
};

use super::primitives::{
    parse_hex_bytes, parse_hex_fixed, parse_u64_val, req_array, req_field, req_obj, req_str,
    ParseError,
};

pub(crate) fn parse_fork_info(
    root: &serde_json::Map<String, Value>,
) -> Result<ForkInfo, ParseError> {
    let fi = req_obj(req_field(root, "fork_info", None)?, "fork_info")?;
    let fork_obj = req_obj(req_field(fi, "fork", None)?, "fork_info.fork")?;
    let previous_version: Version = parse_hex_fixed(
        req_str(fork_obj, "previous_version", Some("previousVersion"))?,
        "fork.previous_version",
    )?;
    let current_version: Version = parse_hex_fixed(
        req_str(fork_obj, "current_version", Some("currentVersion"))?,
        "fork.current_version",
    )?;
    let epoch = parse_u64_val(req_field(fork_obj, "epoch", None)?, "fork.epoch")?;
    let genesis_validators_root: Root = parse_hex_fixed(
        req_str(fi, "genesis_validators_root", Some("genesisValidatorsRoot"))?,
        "fork_info.genesis_validators_root",
    )?;
    Ok(ForkInfo {
        fork: Fork {
            previous_version,
            current_version,
            epoch,
        },
        genesis_validators_root,
    })
}

pub(crate) fn parse_checkpoint(v: &Value, field: &str) -> Result<Checkpoint, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(Checkpoint {
        epoch: parse_u64_val(req_field(obj, "epoch", None)?, &format!("{field}.epoch"))?,
        root: parse_hex_fixed(req_str(obj, "root", None)?, &format!("{field}.root"))?,
    })
}

pub(crate) fn parse_attestation_data(
    v: &Value,
    field: &str,
) -> Result<AttestationData, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(AttestationData {
        slot: parse_u64_val(req_field(obj, "slot", None)?, &format!("{field}.slot"))?,
        index: parse_u64_val(req_field(obj, "index", None)?, &format!("{field}.index"))?,
        beacon_block_root: parse_hex_fixed(
            req_str(obj, "beacon_block_root", Some("beaconBlockRoot"))?,
            &format!("{field}.beacon_block_root"),
        )?,
        source: parse_checkpoint(req_field(obj, "source", None)?, &format!("{field}.source"))?,
        target: parse_checkpoint(req_field(obj, "target", None)?, &format!("{field}.target"))?,
    })
}

pub(crate) fn parse_attestation_phase0(
    v: &Value,
    field: &str,
) -> Result<AttestationPhase0, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(AttestationPhase0 {
        aggregation_bits: parse_hex_bytes(
            req_str(obj, "aggregation_bits", Some("aggregationBits"))?,
            &format!("{field}.aggregation_bits"),
        )?,
        data: parse_attestation_data(req_field(obj, "data", None)?, &format!("{field}.data"))?,
        signature: parse_hex_fixed(
            req_str(obj, "signature", None)?,
            &format!("{field}.signature"),
        )?,
    })
}

pub(crate) fn parse_attestation_electra(
    v: &Value,
    field: &str,
) -> Result<AttestationElectra, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(AttestationElectra {
        aggregation_bits: parse_hex_bytes(
            req_str(obj, "aggregation_bits", Some("aggregationBits"))?,
            &format!("{field}.aggregation_bits"),
        )?,
        data: parse_attestation_data(req_field(obj, "data", None)?, &format!("{field}.data"))?,
        signature: parse_hex_fixed(
            req_str(obj, "signature", None)?,
            &format!("{field}.signature"),
        )?,
        committee_bits: parse_hex_bytes(
            req_str(obj, "committee_bits", Some("committeeBits"))?,
            &format!("{field}.committee_bits"),
        )?,
    })
}

pub(crate) fn parse_aggregate_and_proof_phase0(
    v: &Value,
    field: &str,
) -> Result<AggregateAndProofPhase0, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(AggregateAndProofPhase0 {
        aggregator_index: parse_u64_val(
            req_field(obj, "aggregator_index", Some("aggregatorIndex"))?,
            &format!("{field}.aggregator_index"),
        )?,
        aggregate: parse_attestation_phase0(
            req_field(obj, "aggregate", None)?,
            &format!("{field}.aggregate"),
        )?,
        selection_proof: parse_hex_fixed(
            req_str(obj, "selection_proof", Some("selectionProof"))?,
            &format!("{field}.selection_proof"),
        )?,
    })
}

pub(crate) fn parse_aggregate_and_proof_electra(
    v: &Value,
    field: &str,
) -> Result<AggregateAndProofElectra, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(AggregateAndProofElectra {
        aggregator_index: parse_u64_val(
            req_field(obj, "aggregator_index", Some("aggregatorIndex"))?,
            &format!("{field}.aggregator_index"),
        )?,
        aggregate: parse_attestation_electra(
            req_field(obj, "aggregate", None)?,
            &format!("{field}.aggregate"),
        )?,
        selection_proof: parse_hex_fixed(
            req_str(obj, "selection_proof", Some("selectionProof"))?,
            &format!("{field}.selection_proof"),
        )?,
    })
}

pub(crate) fn parse_block_header(v: &Value, field: &str) -> Result<BeaconBlockHeader, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(BeaconBlockHeader {
        slot: parse_u64_val(req_field(obj, "slot", None)?, &format!("{field}.slot"))?,
        proposer_index: parse_u64_val(
            req_field(obj, "proposer_index", Some("proposerIndex"))?,
            &format!("{field}.proposer_index"),
        )?,
        parent_root: parse_hex_fixed(
            req_str(obj, "parent_root", Some("parentRoot"))?,
            &format!("{field}.parent_root"),
        )?,
        state_root: parse_hex_fixed(
            req_str(obj, "state_root", Some("stateRoot"))?,
            &format!("{field}.state_root"),
        )?,
        body_root: parse_hex_fixed(
            req_str(obj, "body_root", Some("bodyRoot"))?,
            &format!("{field}.body_root"),
        )?,
    })
}

fn parse_signed_block_header(
    v: &Value,
    field: &str,
) -> Result<SignedBeaconBlockHeader, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(SignedBeaconBlockHeader {
        message: parse_block_header(
            req_field(obj, "message", None)?,
            &format!("{field}.message"),
        )?,
        signature: parse_hex_fixed(
            req_str(obj, "signature", None)?,
            &format!("{field}.signature"),
        )?,
    })
}

fn parse_proposer_slashing(v: &Value, field: &str) -> Result<ProposerSlashing, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(ProposerSlashing {
        signed_header_1: parse_signed_block_header(
            req_field(obj, "signed_header_1", Some("signedHeader1"))?,
            &format!("{field}.signed_header_1"),
        )?,
        signed_header_2: parse_signed_block_header(
            req_field(obj, "signed_header_2", Some("signedHeader2"))?,
            &format!("{field}.signed_header_2"),
        )?,
    })
}

fn parse_indexed_attestation(
    v: &Value,
    field: &str,
) -> Result<IndexedAttestationPhase0, ParseError> {
    let obj = req_obj(v, field)?;
    let raw_indices = req_array(obj, "attesting_indices", Some("attestingIndices"))?;
    let mut attesting_indices = Vec::with_capacity(raw_indices.len());
    for (i, iv) in raw_indices.iter().enumerate() {
        attesting_indices.push(parse_u64_val(
            iv,
            &format!("{field}.attesting_indices[{i}]"),
        )?);
    }
    Ok(IndexedAttestationPhase0 {
        attesting_indices,
        data: parse_attestation_data(req_field(obj, "data", None)?, &format!("{field}.data"))?,
        signature: parse_hex_fixed(
            req_str(obj, "signature", None)?,
            &format!("{field}.signature"),
        )?,
    })
}

fn parse_attester_slashing(v: &Value, field: &str) -> Result<AttesterSlashingPhase0, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(AttesterSlashingPhase0 {
        attestation_1: parse_indexed_attestation(
            req_field(obj, "attestation_1", Some("attestation1"))?,
            &format!("{field}.attestation_1"),
        )?,
        attestation_2: parse_indexed_attestation(
            req_field(obj, "attestation_2", Some("attestation2"))?,
            &format!("{field}.attestation_2"),
        )?,
    })
}

fn parse_deposit(v: &Value, field: &str) -> Result<Deposit, ParseError> {
    let obj = req_obj(v, field)?;
    let raw_proof = req_array(obj, "proof", None)?;
    if raw_proof.len() != DEPOSIT_PROOF_LEN {
        return Err(ParseError(format!(
            "{field}.proof must have length {}, got {}",
            DEPOSIT_PROOF_LEN,
            raw_proof.len()
        )));
    }
    let mut proof = [[0u8; 32]; DEPOSIT_PROOF_LEN];
    for (i, pv) in raw_proof.iter().enumerate() {
        let s = pv
            .as_str()
            .ok_or_else(|| ParseError(format!("{field}.proof[{i}] must be string")))?;
        proof[i] = parse_hex_fixed(s, &format!("{field}.proof[{i}]"))?;
    }
    let data_obj = req_obj(req_field(obj, "data", None)?, &format!("{field}.data"))?;
    let data = DepositData {
        pubkey: parse_hex_fixed(
            req_str(data_obj, "pubkey", None)?,
            &format!("{field}.data.pubkey"),
        )?,
        withdrawal_credentials: parse_hex_fixed(
            req_str(
                data_obj,
                "withdrawal_credentials",
                Some("withdrawalCredentials"),
            )?,
            &format!("{field}.data.withdrawal_credentials"),
        )?,
        amount: parse_u64_val(
            req_field(data_obj, "amount", None)?,
            &format!("{field}.data.amount"),
        )?,
        signature: parse_hex_fixed(
            req_str(data_obj, "signature", None)?,
            &format!("{field}.data.signature"),
        )?,
    };
    Ok(Deposit { proof, data })
}

pub(crate) fn parse_voluntary_exit(v: &Value, field: &str) -> Result<VoluntaryExit, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(VoluntaryExit {
        epoch: parse_u64_val(req_field(obj, "epoch", None)?, &format!("{field}.epoch"))?,
        validator_index: parse_u64_val(
            req_field(obj, "validator_index", Some("validatorIndex"))?,
            &format!("{field}.validator_index"),
        )?,
    })
}

fn parse_signed_voluntary_exit(v: &Value, field: &str) -> Result<SignedVoluntaryExit, ParseError> {
    let obj = req_obj(v, field)?;
    Ok(SignedVoluntaryExit {
        message: parse_voluntary_exit(
            req_field(obj, "message", None)?,
            &format!("{field}.message"),
        )?,
        signature: parse_hex_fixed(
            req_str(obj, "signature", None)?,
            &format!("{field}.signature"),
        )?,
    })
}

fn parse_block_body_phase0(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<BeaconBlockBodyPhase0, ParseError> {
    let randao_reveal: Bytes96 = parse_hex_fixed(
        req_str(obj, "randao_reveal", Some("randaoReveal"))?,
        &format!("{field}.randao_reveal"),
    )?;
    let eth1_obj = req_obj(
        req_field(obj, "eth1_data", Some("eth1Data"))?,
        &format!("{field}.eth1_data"),
    )?;
    let eth1_data = Eth1Data {
        deposit_root: parse_hex_fixed(
            req_str(eth1_obj, "deposit_root", Some("depositRoot"))?,
            &format!("{field}.eth1_data.deposit_root"),
        )?,
        deposit_count: parse_u64_val(
            req_field(eth1_obj, "deposit_count", Some("depositCount"))?,
            &format!("{field}.eth1_data.deposit_count"),
        )?,
        block_hash: parse_hex_fixed(
            req_str(eth1_obj, "block_hash", Some("blockHash"))?,
            &format!("{field}.eth1_data.block_hash"),
        )?,
    };
    let graffiti: Bytes32 = parse_hex_fixed(
        req_str(obj, "graffiti", None)?,
        &format!("{field}.graffiti"),
    )?;

    let mut proposer_slashings = Vec::new();
    for (i, item) in req_array(obj, "proposer_slashings", Some("proposerSlashings"))?
        .iter()
        .enumerate()
    {
        proposer_slashings.push(parse_proposer_slashing(
            item,
            &format!("{field}.proposer_slashings[{i}]"),
        )?);
    }

    let mut attester_slashings = Vec::new();
    for (i, item) in req_array(obj, "attester_slashings", Some("attesterSlashings"))?
        .iter()
        .enumerate()
    {
        attester_slashings.push(parse_attester_slashing(
            item,
            &format!("{field}.attester_slashings[{i}]"),
        )?);
    }

    let mut attestations = Vec::new();
    for (i, item) in req_array(obj, "attestations", None)?.iter().enumerate() {
        attestations.push(parse_attestation_phase0(
            item,
            &format!("{field}.attestations[{i}]"),
        )?);
    }

    let mut deposits = Vec::new();
    for (i, item) in req_array(obj, "deposits", None)?.iter().enumerate() {
        deposits.push(parse_deposit(item, &format!("{field}.deposits[{i}]"))?);
    }

    let mut voluntary_exits = Vec::new();
    for (i, item) in req_array(obj, "voluntary_exits", Some("voluntaryExits"))?
        .iter()
        .enumerate()
    {
        voluntary_exits.push(parse_signed_voluntary_exit(
            item,
            &format!("{field}.voluntary_exits[{i}]"),
        )?);
    }

    Ok(BeaconBlockBodyPhase0 {
        randao_reveal,
        eth1_data,
        graffiti,
        proposer_slashings,
        attester_slashings,
        attestations,
        deposits,
        voluntary_exits,
    })
}

pub(crate) fn parse_block_phase0(v: &Value, field: &str) -> Result<BeaconBlockPhase0, ParseError> {
    let obj = req_obj(v, field)?;
    let body_obj = req_obj(req_field(obj, "body", None)?, &format!("{field}.body"))?;
    Ok(BeaconBlockPhase0 {
        slot: parse_u64_val(req_field(obj, "slot", None)?, &format!("{field}.slot"))?,
        proposer_index: parse_u64_val(
            req_field(obj, "proposer_index", Some("proposerIndex"))?,
            &format!("{field}.proposer_index"),
        )?,
        parent_root: parse_hex_fixed(
            req_str(obj, "parent_root", Some("parentRoot"))?,
            &format!("{field}.parent_root"),
        )?,
        state_root: parse_hex_fixed(
            req_str(obj, "state_root", Some("stateRoot"))?,
            &format!("{field}.state_root"),
        )?,
        body: parse_block_body_phase0(body_obj, &format!("{field}.body"))?,
    })
}

pub(crate) fn parse_block_altair(v: &Value, field: &str) -> Result<BeaconBlockAltair, ParseError> {
    let obj = req_obj(v, field)?;
    let body_obj = req_obj(req_field(obj, "body", None)?, &format!("{field}.body"))?;
    let base = parse_block_body_phase0(body_obj, &format!("{field}.body"))?;
    let sa_obj = req_obj(
        req_field(body_obj, "sync_aggregate", Some("syncAggregate"))?,
        &format!("{field}.body.sync_aggregate"),
    )?;
    let sync_aggregate = SyncAggregate {
        sync_committee_bits: parse_hex_bytes(
            req_str(sa_obj, "sync_committee_bits", Some("syncCommitteeBits"))?,
            &format!("{field}.body.sync_aggregate.sync_committee_bits"),
        )?,
        sync_committee_signature: parse_hex_fixed(
            req_str(
                sa_obj,
                "sync_committee_signature",
                Some("syncCommitteeSignature"),
            )?,
            &format!("{field}.body.sync_aggregate.sync_committee_signature"),
        )?,
    };
    Ok(BeaconBlockAltair {
        slot: parse_u64_val(req_field(obj, "slot", None)?, &format!("{field}.slot"))?,
        proposer_index: parse_u64_val(
            req_field(obj, "proposer_index", Some("proposerIndex"))?,
            &format!("{field}.proposer_index"),
        )?,
        parent_root: parse_hex_fixed(
            req_str(obj, "parent_root", Some("parentRoot"))?,
            &format!("{field}.parent_root"),
        )?,
        state_root: parse_hex_fixed(
            req_str(obj, "state_root", Some("stateRoot"))?,
            &format!("{field}.state_root"),
        )?,
        body: BeaconBlockBodyAltair {
            base,
            sync_aggregate,
        },
    })
}
