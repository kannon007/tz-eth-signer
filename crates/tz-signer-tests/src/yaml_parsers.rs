//! Shared YAML deserializers for official `ethereum/consensus-specs` v1.7.0-beta.6
//! and `ethereum/remote-signing-api` v1.4.0 test vectors.

use serde_yaml::Value;
use tz_signer_wire::*;

use crate::{decode_fixed_hex, decode_hex, parse_u256_le};

pub fn y_get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key)
        .unwrap_or_else(|| panic!("missing YAML field '{key}' in {v:?}"))
}

pub fn y_u64(v: &Value, key: &str) -> u64 {
    let f = y_get(v, key);
    if let Some(n) = f.as_u64() {
        n
    } else if let Some(s) = f.as_str() {
        s.parse::<u64>().unwrap_or_else(|e| panic!("invalid u64 '{s}' for '{key}': {e}"))
    } else {
        panic!("expected u64 for '{key}', got {f:?}")
    }
}

pub fn y_bool(v: &Value, key: &str) -> bool {
    y_get(v, key).as_bool().unwrap_or_else(|| panic!("expected bool for '{key}'"))
}

pub fn y_str<'a>(v: &'a Value, key: &str) -> &'a str {
    y_get(v, key).as_str().unwrap_or_else(|| panic!("expected str for '{key}'"))
}

pub fn y_hex(v: &Value, key: &str) -> Vec<u8> {
    decode_hex(y_str(v, key)).unwrap_or_else(|e| panic!("bad hex for '{key}': {e}"))
}

pub fn y_fixed<const N: usize>(v: &Value, key: &str) -> [u8; N] {
    decode_fixed_hex::<N>(y_str(v, key)).unwrap_or_else(|e| panic!("bad fixed<{N}> '{key}': {e}"))
}

pub fn y_u256_le(v: &Value, key: &str) -> [u8; 32] {
    let f = y_get(v, key);
    if let Some(n) = f.as_u64() {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&n.to_le_bytes());
        out
    } else if let Some(s) = f.as_str() {
        parse_u256_le(s).unwrap_or_else(|e| panic!("bad u256 '{key}': {e}"))
    } else {
        panic!("expected u256 for '{key}', got {f:?}")
    }
}

pub fn y_seq<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    y_get(v, key)
        .as_sequence()
        .unwrap_or_else(|| panic!("expected sequence for '{key}'"))
        .as_slice()
}

pub fn parse_checkpoint(v: &Value) -> Checkpoint {
    Checkpoint { epoch: y_u64(v, "epoch"), root: y_fixed::<32>(v, "root") }
}

pub fn parse_attestation_data(v: &Value) -> AttestationData {
    AttestationData {
        slot: y_u64(v, "slot"),
        index: y_u64(v, "index"),
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        source: parse_checkpoint(y_get(v, "source")),
        target: parse_checkpoint(y_get(v, "target")),
    }
}

pub fn parse_attestation_phase0(v: &Value) -> AttestationPhase0 {
    AttestationPhase0 {
        aggregation_bits: y_hex(v, "aggregation_bits"),
        data: parse_attestation_data(y_get(v, "data")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

pub fn parse_attestation_electra(v: &Value) -> AttestationElectra {
    AttestationElectra {
        aggregation_bits: y_hex(v, "aggregation_bits"),
        data: parse_attestation_data(y_get(v, "data")),
        signature: y_fixed::<96>(v, "signature"),
        committee_bits: y_hex(v, "committee_bits"),
    }
}

pub fn parse_aggregate_and_proof_phase0(v: &Value) -> AggregateAndProofPhase0 {
    AggregateAndProofPhase0 {
        aggregator_index: y_u64(v, "aggregator_index"),
        aggregate: parse_attestation_phase0(y_get(v, "aggregate")),
        selection_proof: y_fixed::<96>(v, "selection_proof"),
    }
}

pub fn parse_aggregate_and_proof_electra(v: &Value) -> AggregateAndProofElectra {
    AggregateAndProofElectra {
        aggregator_index: y_u64(v, "aggregator_index"),
        aggregate: parse_attestation_electra(y_get(v, "aggregate")),
        selection_proof: y_fixed::<96>(v, "selection_proof"),
    }
}

pub fn parse_beacon_block_header(v: &Value) -> BeaconBlockHeader {
    BeaconBlockHeader {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposer_index"),
        parent_root: y_fixed::<32>(v, "parent_root"),
        state_root: y_fixed::<32>(v, "state_root"),
        body_root: y_fixed::<32>(v, "body_root"),
    }
}

pub fn parse_signed_beacon_block_header(v: &Value) -> SignedBeaconBlockHeader {
    SignedBeaconBlockHeader {
        message: parse_beacon_block_header(y_get(v, "message")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

pub fn parse_eth1_data(v: &Value) -> Eth1Data {
    Eth1Data {
        deposit_root: y_fixed::<32>(v, "deposit_root"),
        deposit_count: y_u64(v, "deposit_count"),
        block_hash: y_fixed::<32>(v, "block_hash"),
    }
}

pub fn parse_proposer_slashing(v: &Value) -> ProposerSlashing {
    ProposerSlashing {
        signed_header_1: parse_signed_beacon_block_header(y_get(v, "signed_header_1")),
        signed_header_2: parse_signed_beacon_block_header(y_get(v, "signed_header_2")),
    }
}

pub fn parse_indexed_attestation_phase0(v: &Value) -> IndexedAttestationPhase0 {
    let indices = y_seq(v, "attesting_indices")
        .iter()
        .map(|i| i.as_u64().or_else(|| i.as_str().and_then(|s| s.parse().ok())).expect("u64"))
        .collect();
    IndexedAttestationPhase0 {
        attesting_indices: indices,
        data: parse_attestation_data(y_get(v, "data")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

pub fn parse_attester_slashing_phase0(v: &Value) -> AttesterSlashingPhase0 {
    AttesterSlashingPhase0 {
        attestation_1: parse_indexed_attestation_phase0(y_get(v, "attestation_1")),
        attestation_2: parse_indexed_attestation_phase0(y_get(v, "attestation_2")),
    }
}

pub fn parse_deposit_data(v: &Value) -> DepositData {
    DepositData {
        pubkey: y_fixed::<48>(v, "pubkey"),
        withdrawal_credentials: y_fixed::<32>(v, "withdrawal_credentials"),
        amount: y_u64(v, "amount"),
        signature: y_fixed::<96>(v, "signature"),
    }
}

pub fn parse_deposit(v: &Value) -> Deposit {
    let seq = y_seq(v, "proof");
    assert_eq!(seq.len(), DEPOSIT_PROOF_LEN);
    let mut proof = [[0u8; 32]; DEPOSIT_PROOF_LEN];
    for (i, item) in seq.iter().enumerate() {
        proof[i] = decode_fixed_hex::<32>(item.as_str().expect("proof hex")).unwrap();
    }
    Deposit { proof, data: parse_deposit_data(y_get(v, "data")) }
}

pub fn parse_voluntary_exit(v: &Value) -> VoluntaryExit {
    VoluntaryExit { epoch: y_u64(v, "epoch"), validator_index: y_u64(v, "validator_index") }
}

pub fn parse_signed_voluntary_exit(v: &Value) -> SignedVoluntaryExit {
    SignedVoluntaryExit {
        message: parse_voluntary_exit(y_get(v, "message")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

pub fn parse_beacon_block_body_phase0(v: &Value) -> BeaconBlockBodyPhase0 {
    BeaconBlockBodyPhase0 {
        randao_reveal: y_fixed::<96>(v, "randao_reveal"),
        eth1_data: parse_eth1_data(y_get(v, "eth1_data")),
        graffiti: y_fixed::<32>(v, "graffiti"),
        proposer_slashings: y_seq(v, "proposer_slashings").iter().map(parse_proposer_slashing).collect(),
        attester_slashings: y_seq(v, "attester_slashings").iter().map(parse_attester_slashing_phase0).collect(),
        attestations: y_seq(v, "attestations").iter().map(parse_attestation_phase0).collect(),
        deposits: y_seq(v, "deposits").iter().map(parse_deposit).collect(),
        voluntary_exits: y_seq(v, "voluntary_exits").iter().map(parse_signed_voluntary_exit).collect(),
    }
}

pub fn parse_beacon_block_phase0(v: &Value) -> BeaconBlockPhase0 {
    BeaconBlockPhase0 {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposer_index"),
        parent_root: y_fixed::<32>(v, "parent_root"),
        state_root: y_fixed::<32>(v, "state_root"),
        body: parse_beacon_block_body_phase0(y_get(v, "body")),
    }
}

pub fn parse_sync_aggregate(v: &Value) -> SyncAggregate {
    SyncAggregate {
        sync_committee_bits: y_hex(v, "sync_committee_bits"),
        sync_committee_signature: y_fixed::<96>(v, "sync_committee_signature"),
    }
}

pub fn parse_beacon_block_body_altair(v: &Value) -> BeaconBlockBodyAltair {
    BeaconBlockBodyAltair {
        base: parse_beacon_block_body_phase0(v),
        sync_aggregate: parse_sync_aggregate(y_get(v, "sync_aggregate")),
    }
}

pub fn parse_beacon_block_altair(v: &Value) -> BeaconBlockAltair {
    BeaconBlockAltair {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposer_index"),
        parent_root: y_fixed::<32>(v, "parent_root"),
        state_root: y_fixed::<32>(v, "state_root"),
        body: parse_beacon_block_body_altair(y_get(v, "body")),
    }
}

pub fn parse_sync_committee_contribution(v: &Value) -> SyncCommitteeContribution {
    SyncCommitteeContribution {
        slot: y_u64(v, "slot"),
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        subcommittee_index: y_u64(v, "subcommittee_index"),
        aggregation_bits: y_hex(v, "aggregation_bits"),
        signature: y_fixed::<96>(v, "signature"),
    }
}

pub fn parse_contribution_and_proof(v: &Value) -> ContributionAndProof {
    ContributionAndProof {
        aggregator_index: y_u64(v, "aggregator_index"),
        contribution: parse_sync_committee_contribution(y_get(v, "contribution")),
        selection_proof: y_fixed::<96>(v, "selection_proof"),
    }
}

pub fn parse_execution_payload_bid_gloas(v: &Value) -> ExecutionPayloadBidGloas {
    ExecutionPayloadBidGloas {
        parent_block_hash: y_fixed::<32>(v, "parent_block_hash"),
        parent_block_root: y_fixed::<32>(v, "parent_block_root"),
        block_hash: y_fixed::<32>(v, "block_hash"),
        prev_randao: y_fixed::<32>(v, "prev_randao"),
        fee_recipient: y_fixed::<20>(v, "fee_recipient"),
        gas_limit: y_u64(v, "gas_limit"),
        builder_index: y_u64(v, "builder_index"),
        slot: y_u64(v, "slot"),
        value: y_u64(v, "value"),
        execution_payment: y_u64(v, "execution_payment"),
        blob_kzg_commitments: y_seq(v, "blob_kzg_commitments")
            .iter()
            .map(|c| decode_fixed_hex::<48>(c.as_str().expect("kzg hex")).unwrap())
            .collect(),
        execution_requests_root: y_fixed::<32>(v, "execution_requests_root"),
    }
}

pub fn parse_execution_payload_gloas(v: &Value) -> ExecutionPayloadGloas {
    ExecutionPayloadGloas {
        parent_hash: y_fixed::<32>(v, "parent_hash"),
        fee_recipient: y_fixed::<20>(v, "fee_recipient"),
        state_root: y_fixed::<32>(v, "state_root"),
        receipts_root: y_fixed::<32>(v, "receipts_root"),
        logs_bloom: y_fixed::<256>(v, "logs_bloom"),
        prev_randao: y_fixed::<32>(v, "prev_randao"),
        block_number: y_u64(v, "block_number"),
        gas_limit: y_u64(v, "gas_limit"),
        gas_used: y_u64(v, "gas_used"),
        timestamp: y_u64(v, "timestamp"),
        extra_data: y_hex(v, "extra_data"),
        base_fee_per_gas: y_u256_le(v, "base_fee_per_gas"),
        block_hash: y_fixed::<32>(v, "block_hash"),
        transactions: y_seq(v, "transactions")
            .iter()
            .map(|tx| decode_hex(tx.as_str().expect("tx hex")).unwrap())
            .collect(),
        withdrawals: y_seq(v, "withdrawals")
            .iter()
            .map(|w| Withdrawal {
                index: y_u64(w, "index"),
                validator_index: y_u64(w, "validator_index"),
                address: y_fixed::<20>(w, "address"),
                amount: y_u64(w, "amount"),
            })
            .collect(),
        blob_gas_used: y_u64(v, "blob_gas_used"),
        excess_blob_gas: y_u64(v, "excess_blob_gas"),
        block_access_list: y_hex(v, "block_access_list"),
        slot_number: y_u64(v, "slot_number"),
    }
}

pub fn parse_execution_requests_gloas(v: &Value) -> ExecutionRequestsGloas {
    ExecutionRequestsGloas {
        deposits: y_seq(v, "deposits")
            .iter()
            .map(|d| DepositRequest {
                pubkey: y_fixed::<48>(d, "pubkey"),
                withdrawal_credentials: y_fixed::<32>(d, "withdrawal_credentials"),
                amount: y_u64(d, "amount"),
                signature: y_fixed::<96>(d, "signature"),
                index: y_u64(d, "index"),
            })
            .collect(),
        withdrawals: y_seq(v, "withdrawals")
            .iter()
            .map(|w| WithdrawalRequest {
                source_address: y_fixed::<20>(w, "source_address"),
                validator_pubkey: y_fixed::<48>(w, "validator_pubkey"),
                amount: y_u64(w, "amount"),
            })
            .collect(),
        consolidations: y_seq(v, "consolidations")
            .iter()
            .map(|c| ConsolidationRequest {
                source_address: y_fixed::<20>(c, "source_address"),
                source_pubkey: y_fixed::<48>(c, "source_pubkey"),
                target_pubkey: y_fixed::<48>(c, "target_pubkey"),
            })
            .collect(),
        builder_deposits: y_seq(v, "builder_deposits")
            .iter()
            .map(|d| BuilderDepositRequest {
                pubkey: y_fixed::<48>(d, "pubkey"),
                withdrawal_credentials: y_fixed::<32>(d, "withdrawal_credentials"),
                amount: y_u64(d, "amount"),
                signature: y_fixed::<96>(d, "signature"),
            })
            .collect(),
        builder_exits: y_seq(v, "builder_exits")
            .iter()
            .map(|e| BuilderExitRequest {
                source_address: y_fixed::<20>(e, "source_address"),
                pubkey: y_fixed::<48>(e, "pubkey"),
            })
            .collect(),
    }
}

pub fn parse_execution_payload_envelope_gloas(v: &Value) -> ExecutionPayloadEnvelopeGloas {
    ExecutionPayloadEnvelopeGloas {
        payload: parse_execution_payload_gloas(y_get(v, "payload")),
        execution_requests: parse_execution_requests_gloas(y_get(v, "execution_requests")),
        builder_index: y_u64(v, "builder_index"),
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        parent_beacon_block_root: y_fixed::<32>(v, "parent_beacon_block_root"),
    }
}

pub fn parse_payload_attestation_data_gloas(v: &Value) -> PayloadAttestationDataGloas {
    PayloadAttestationDataGloas {
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        slot: y_u64(v, "slot"),
        payload_present: y_bool(v, "payload_present"),
        blob_data_available: y_bool(v, "blob_data_available"),
    }
}

pub fn parse_proposer_preferences_gloas(v: &Value) -> ProposerPreferencesGloas {
    ProposerPreferencesGloas {
        dependent_root: y_fixed::<32>(v, "dependent_root"),
        proposal_slot: y_u64(v, "proposal_slot"),
        validator_index: y_u64(v, "validator_index"),
        fee_recipient: y_fixed::<20>(v, "fee_recipient"),
        target_gas_limit: y_u64(v, "target_gas_limit"),
    }
}
