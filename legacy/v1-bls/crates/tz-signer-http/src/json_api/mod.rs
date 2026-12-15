mod consensus;
mod gloas;
mod primitives;

use serde_json::Value;
use tz_signer_wire::{
    AggregateAndProofV2Data, BlockV2Data, Bytes20, Bytes48, ContributionAndProof,
    DepositSigningData, ForkName, SignRequestItem, SigningPayload, SyncAggregatorSelectionData,
    SyncCommitteeContribution, SyncCommitteeMessageData, ValidatorRegistration,
};

use consensus::{
    parse_aggregate_and_proof_electra, parse_aggregate_and_proof_phase0, parse_attestation_data,
    parse_block_altair, parse_block_header, parse_block_phase0, parse_fork_info,
    parse_voluntary_exit,
};
use gloas::{
    parse_builder_request_auth, parse_execution_payload_bid, parse_execution_payload_envelope,
    parse_payload_attestation_message, parse_proposer_preferences,
};
use primitives::{parse_fork_name, req_field, req_obj, req_str};

pub use primitives::{
    encode_hex_prefixed, parse_hex_bytes, parse_hex_fixed, parse_pubkey_identifier,
    parse_u256_decimal_le, parse_u64_val, prefers_explicit_json, prefers_text_plain, ParseError,
};

/// Translates an untrusted Normal World `POST /api/v1/eth2/sign/{identifier}` JSON body
/// into a canonical binary `SignRequestItem` carrying complete unhashed SSZ fields.
pub fn parse_sign_request_json(
    pubkey: Bytes48,
    body: &[u8],
) -> Result<SignRequestItem, ParseError> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| ParseError(format!("invalid JSON body: {e}")))?;
    let root = req_obj(&val, "root")?;

    let req_type = req_str(root, "type", None)?;

    // Optional `signingRoot` (or `signing_root`) is ONLY passed for tamper/desync verification inside TA.
    let expected_signing_root = match root.get("signingRoot").or_else(|| root.get("signing_root")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(parse_hex_fixed::<32>(s, "signingRoot")?),
        Some(_) => {
            return Err(ParseError(
                "optional 'signingRoot' must be a hex string".to_string(),
            ))
        }
    };

    let payload = match req_type {
        "AGGREGATION_SLOT" => {
            let fork_info = parse_fork_info(root)?;
            let inner = req_obj(
                req_field(root, "aggregation_slot", None)?,
                "aggregation_slot",
            )?;
            let slot = parse_u64_val(req_field(inner, "slot", None)?, "aggregation_slot.slot")?;
            SigningPayload::AggregationSlot { fork_info, slot }
        }
        "AGGREGATE_AND_PROOF" => {
            let fork_info = parse_fork_info(root)?;
            let aggregate_and_proof = parse_aggregate_and_proof_phase0(
                req_field(root, "aggregate_and_proof", None)?,
                "aggregate_and_proof",
            )?;
            SigningPayload::AggregateAndProof {
                fork_info,
                aggregate_and_proof: Box::new(aggregate_and_proof),
            }
        }
        "AGGREGATE_AND_PROOF_V2" => {
            let fork_info = parse_fork_info(root)?;
            let wrapper = req_obj(
                req_field(root, "aggregate_and_proof", None)?,
                "aggregate_and_proof",
            )?;
            let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
            let data_val = req_field(wrapper, "data", None)?;
            let aggregate_and_proof = match version {
                ForkName::Phase0
                | ForkName::Altair
                | ForkName::Bellatrix
                | ForkName::Capella
                | ForkName::Deneb => AggregateAndProofV2Data::Phase0(
                    parse_aggregate_and_proof_phase0(data_val, "aggregate_and_proof.data")?,
                ),
                ForkName::Electra | ForkName::Fulu | ForkName::Gloas => {
                    AggregateAndProofV2Data::Electra(parse_aggregate_and_proof_electra(
                        data_val,
                        "aggregate_and_proof.data",
                    )?)
                }
            };
            SigningPayload::AggregateAndProofV2 {
                fork_info,
                version,
                aggregate_and_proof: Box::new(aggregate_and_proof),
            }
        }
        "ATTESTATION" => {
            let fork_info = parse_fork_info(root)?;
            let attestation =
                parse_attestation_data(req_field(root, "attestation", None)?, "attestation")?;
            SigningPayload::Attestation {
                fork_info,
                attestation,
            }
        }
        "BLOCK" => {
            let fork_info = parse_fork_info(root)?;
            let block = parse_block_phase0(req_field(root, "block", None)?, "block")?;
            SigningPayload::Block {
                fork_info,
                block: Box::new(block),
            }
        }
        "BLOCK_V2" => {
            let fork_info = parse_fork_info(root)?;
            let wrapper = req_obj(
                req_field(root, "beacon_block", Some("beaconBlock"))?,
                "beacon_block",
            )?;
            let version = parse_fork_name(req_str(wrapper, "version", None)?)?;
            let block = match version {
                ForkName::Phase0 => BlockV2Data::Phase0(Box::new(parse_block_phase0(
                    req_field(wrapper, "block", None)?,
                    "beacon_block.block",
                )?)),
                ForkName::Altair => BlockV2Data::Altair(Box::new(parse_block_altair(
                    req_field(wrapper, "block", None)?,
                    "beacon_block.block",
                )?)),
                ForkName::Bellatrix
                | ForkName::Capella
                | ForkName::Deneb
                | ForkName::Electra
                | ForkName::Fulu
                | ForkName::Gloas => BlockV2Data::Header(parse_block_header(
                    req_field(wrapper, "block_header", Some("blockHeader"))?,
                    "beacon_block.block_header",
                )?),
            };
            SigningPayload::BlockV2 {
                fork_info,
                version,
                block,
            }
        }
        "DEPOSIT" => {
            let dep = req_obj(req_field(root, "deposit", None)?, "deposit")?;
            let deposit = DepositSigningData {
                pubkey: parse_hex_fixed(req_str(dep, "pubkey", None)?, "deposit.pubkey")?,
                withdrawal_credentials: parse_hex_fixed(
                    req_str(dep, "withdrawal_credentials", None)?,
                    "deposit.withdrawal_credentials",
                )?,
                amount: parse_u64_val(req_field(dep, "amount", None)?, "deposit.amount")?,
                genesis_fork_version: parse_hex_fixed(
                    req_str(dep, "genesis_fork_version", None)?,
                    "deposit.genesis_fork_version",
                )?,
            };
            SigningPayload::Deposit { deposit }
        }
        "RANDAO_REVEAL" => {
            let fork_info = parse_fork_info(root)?;
            let rr = req_obj(req_field(root, "randao_reveal", None)?, "randao_reveal")?;
            let epoch = parse_u64_val(req_field(rr, "epoch", None)?, "randao_reveal.epoch")?;
            SigningPayload::RandaoReveal { fork_info, epoch }
        }
        "VOLUNTARY_EXIT" => {
            let fork_info = parse_fork_info(root)?;
            let voluntary_exit =
                parse_voluntary_exit(req_field(root, "voluntary_exit", None)?, "voluntary_exit")?;
            SigningPayload::VoluntaryExit {
                fork_info,
                voluntary_exit,
            }
        }
        "SYNC_COMMITTEE_MESSAGE" => {
            let fork_info = parse_fork_info(root)?;
            let scm = req_obj(
                req_field(root, "sync_committee_message", None)?,
                "sync_committee_message",
            )?;
            let sync_committee_message = SyncCommitteeMessageData {
                beacon_block_root: parse_hex_fixed(
                    req_str(scm, "beacon_block_root", None)?,
                    "sync_committee_message.beacon_block_root",
                )?,
                slot: parse_u64_val(req_field(scm, "slot", None)?, "sync_committee_message.slot")?,
            };
            SigningPayload::SyncCommitteeMessage {
                fork_info,
                sync_committee_message,
            }
        }
        "SYNC_COMMITTEE_SELECTION_PROOF" => {
            let fork_info = parse_fork_info(root)?;
            let sasd = req_obj(
                req_field(root, "sync_aggregator_selection_data", None)?,
                "sync_aggregator_selection_data",
            )?;
            let sync_aggregator_selection_data = SyncAggregatorSelectionData {
                slot: parse_u64_val(
                    req_field(sasd, "slot", None)?,
                    "sync_aggregator_selection_data.slot",
                )?,
                subcommittee_index: parse_u64_val(
                    req_field(sasd, "subcommittee_index", None)?,
                    "sync_aggregator_selection_data.subcommittee_index",
                )?,
            };
            SigningPayload::SyncCommitteeSelectionProof {
                fork_info,
                sync_aggregator_selection_data,
            }
        }
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => {
            let fork_info = parse_fork_info(root)?;
            let cap = req_obj(
                req_field(root, "contribution_and_proof", None)?,
                "contribution_and_proof",
            )?;
            let contrib_obj = req_obj(
                req_field(cap, "contribution", None)?,
                "contribution_and_proof.contribution",
            )?;
            let contribution = SyncCommitteeContribution {
                slot: parse_u64_val(req_field(contrib_obj, "slot", None)?, "contribution.slot")?,
                beacon_block_root: parse_hex_fixed(
                    req_str(contrib_obj, "beacon_block_root", None)?,
                    "contribution.beacon_block_root",
                )?,
                subcommittee_index: parse_u64_val(
                    req_field(contrib_obj, "subcommittee_index", None)?,
                    "contribution.subcommittee_index",
                )?,
                aggregation_bits: parse_hex_bytes(
                    req_str(contrib_obj, "aggregation_bits", None)?,
                    "contribution.aggregation_bits",
                )?,
                signature: parse_hex_fixed(
                    req_str(contrib_obj, "signature", None)?,
                    "contribution.signature",
                )?,
            };
            let contribution_and_proof = ContributionAndProof {
                aggregator_index: parse_u64_val(
                    req_field(cap, "aggregator_index", None)?,
                    "contribution_and_proof.aggregator_index",
                )?,
                contribution,
                selection_proof: parse_hex_fixed(
                    req_str(cap, "selection_proof", None)?,
                    "contribution_and_proof.selection_proof",
                )?,
            };
            SigningPayload::SyncCommitteeContributionAndProof {
                fork_info,
                contribution_and_proof: Box::new(contribution_and_proof),
            }
        }
        "VALIDATOR_REGISTRATION" => {
            let vr = req_obj(
                req_field(root, "validator_registration", None)?,
                "validator_registration",
            )?;
            let validator_registration = ValidatorRegistration {
                fee_recipient: parse_hex_fixed::<20>(
                    req_str(vr, "fee_recipient", None)?,
                    "validator_registration.fee_recipient",
                )? as Bytes20,
                gas_limit: parse_u64_val(
                    req_field(vr, "gas_limit", None)?,
                    "validator_registration.gas_limit",
                )?,
                timestamp: parse_u64_val(
                    req_field(vr, "timestamp", None)?,
                    "validator_registration.timestamp",
                )?,
                pubkey: parse_hex_fixed(
                    req_str(vr, "pubkey", None)?,
                    "validator_registration.pubkey",
                )?,
            };
            SigningPayload::ValidatorRegistration {
                validator_registration,
            }
        }
        "EXECUTION_PAYLOAD_BID" => parse_execution_payload_bid(root)?,
        "EXECUTION_PAYLOAD_ENVELOPE" => parse_execution_payload_envelope(root)?,
        "PAYLOAD_ATTESTATION_MESSAGE" => parse_payload_attestation_message(root)?,
        "PROPOSER_PREFERENCES" => parse_proposer_preferences(root)?,
        "BUILDER_REQUEST_AUTH" => parse_builder_request_auth(root)?,
        other => {
            return Err(ParseError(format!(
                "unsupported remote-signing-api request type: {other}"
            )))
        }
    };

    Ok(SignRequestItem {
        pubkey,
        expected_signing_root,
        payload,
    })
}
