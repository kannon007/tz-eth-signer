#![cfg(feature = "external-spec-vectors")]

//! Official `ethereum/remote-signing-api` v1.4.0 `sign.yaml` Examples (All 18 Types)
//! verifying V4 canonical `postcard` frame roundtrip + exact `signingRoot` parity.

use std::collections::BTreeSet;
use std::fs;

use serde_yaml::Value;
use tz_signer_core::fork::ssz_root::{compute_payload_signing_root, SigningContext};
use tz_signer_tests::yaml_parsers::*;
use tz_signer_tests::{decode_fixed_hex, decode_hex, require_test_vector};
use tz_signer_wire::*;

fn parse_fork_info_from_sign_yaml(v: &Value) -> ForkInfo {
    let fi = y_get(v, "fork_info");
    let fk = y_get(fi, "fork");
    let prev = fk
        .get("previous_version")
        .or_else(|| fk.get("previousVersion"))
        .and_then(Value::as_str)
        .expect("previous_version");
    let curr = fk
        .get("current_version")
        .or_else(|| fk.get("currentVersion"))
        .and_then(Value::as_str)
        .expect("current_version");
    ForkInfo {
        fork: Fork {
            previous_version: decode_fixed_hex::<4>(prev).unwrap(),
            current_version: decode_fixed_hex::<4>(curr).unwrap(),
            epoch: y_u64(fk, "epoch"),
        },
        genesis_validators_root: y_fixed::<32>(fi, "genesis_validators_root"),
    }
}

fn parse_fork_name(s: &str) -> ForkName {
    match s {
        "PHASE0" => ForkName::Phase0,
        "ALTAIR" => ForkName::Altair,
        "BELLATRIX" => ForkName::Bellatrix,
        "CAPELLA" => ForkName::Capella,
        "DENEB" => ForkName::Deneb,
        "ELECTRA" => ForkName::Electra,
        "FULU" => ForkName::Fulu,
        "GLOAS" => ForkName::Gloas,
        other => panic!("unknown fork '{other}'"),
    }
}

fn parse_deprecated_phase0_block(v: &Value) -> BeaconBlockPhase0 {
    let body = y_get(v, "body");
    let eth1 = y_get(body, "eth1Data");
    BeaconBlockPhase0 {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposerIndex"),
        parent_root: y_fixed::<32>(v, "parentRoot"),
        state_root: y_fixed::<32>(v, "stateRoot"),
        body: BeaconBlockBodyPhase0 {
            randao_reveal: y_fixed::<96>(body, "randaoReveal"),
            eth1_data: Eth1Data {
                deposit_root: y_fixed::<32>(eth1, "depositRoot"),
                deposit_count: y_u64(eth1, "depositCount"),
                block_hash: y_fixed::<32>(eth1, "blockHash"),
            },
            graffiti: y_fixed::<32>(body, "graffiti"),
            proposer_slashings: Vec::new(),
            attester_slashings: Vec::new(),
            attestations: Vec::new(),
            deposits: Vec::new(),
            voluntary_exits: Vec::new(),
        },
    }
}

#[test]
fn remote_signing_api_v1_4_0_all_18_types_and_v4_wire_roundtrip() {
    let path = require_test_vector("remote-signing-api-v1.4.0/signing/paths/sign.yaml");
    let doc: Value = serde_yaml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let examples = doc["post"]["requestBody"]["content"]["application/json"]["examples"]
        .as_mapping()
        .expect("examples mapping");

    let ctx_mainnet = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
        capella_fork_version: None,
    };
    let ctx_minimal = SigningContext {
        preset: NetworkPreset::Minimal,
        genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
        capella_fork_version: None,
    };

    let mut seen_types = BTreeSet::new();
    let mut exact_matches = 0usize;
    let mut total_examples = 0usize;

    for (k, entry) in examples {
        let ex_name = k.as_str().expect("example name");
        let val = &entry["value"];
        let req_type = y_str(val, "type");
        seen_types.insert(req_type.to_string());
        total_examples += 1;

        let expected_sr = val
            .get("signingRoot")
            .and_then(Value::as_str)
            .map(|s| decode_fixed_hex::<32>(s).unwrap());

        let payload = match req_type {
            "AGGREGATION_SLOT" => SigningPayload::AggregationSlot {
                fork_info: parse_fork_info_from_sign_yaml(val),
                slot: y_u64(y_get(val, "aggregation_slot"), "slot"),
            },
            "AGGREGATE_AND_PROOF" => SigningPayload::AggregateAndProof {
                fork_info: parse_fork_info_from_sign_yaml(val),
                aggregate_and_proof: Box::new(parse_aggregate_and_proof_phase0(y_get(val, "aggregate_and_proof"))),
            },
            "AGGREGATE_AND_PROOF_V2" => {
                let aap = y_get(val, "aggregate_and_proof");
                let ver = parse_fork_name(y_str(aap, "version"));
                let data = y_get(aap, "data");
                let inner = match ver {
                    ForkName::Phase0 | ForkName::Altair | ForkName::Bellatrix | ForkName::Capella | ForkName::Deneb => {
                        AggregateAndProofV2Data::Phase0(parse_aggregate_and_proof_phase0(data))
                    }
                    ForkName::Electra | ForkName::Fulu | ForkName::Gloas | ForkName::Heze | ForkName::Izar => {
                        AggregateAndProofV2Data::Electra(parse_aggregate_and_proof_electra(data))
                    }
                };
                SigningPayload::AggregateAndProofV2 {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: ver,
                    aggregate_and_proof: Box::new(inner),
                }
            }
            "ATTESTATION" => SigningPayload::Attestation {
                fork_info: parse_fork_info_from_sign_yaml(val),
                attestation: parse_attestation_data(y_get(val, "attestation")),
            },
            "BLOCK" => SigningPayload::Block {
                fork_info: parse_fork_info_from_sign_yaml(val),
                block: Box::new(parse_deprecated_phase0_block(y_get(val, "block"))),
            },
            "BLOCK_V2" => {
                let bb = y_get(val, "beacon_block");
                let ver = parse_fork_name(y_str(bb, "version"));
                let inner = match ver {
                    ForkName::Phase0 => BlockV2Data::Phase0(Box::new(parse_beacon_block_phase0(y_get(bb, "block")))),
                    ForkName::Altair => BlockV2Data::Altair(Box::new(parse_beacon_block_altair(y_get(bb, "block")))),
                    _ => BlockV2Data::Header(parse_beacon_block_header(y_get(bb, "block_header"))),
                };
                SigningPayload::BlockV2 {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: ver,
                    block: inner,
                }
            }
            "DEPOSIT" => {
                let d = y_get(val, "deposit");
                SigningPayload::Deposit {
                    deposit: DepositSigningData {
                        pubkey: y_fixed::<48>(d, "pubkey"),
                        withdrawal_credentials: y_fixed::<32>(d, "withdrawal_credentials"),
                        amount: y_u64(d, "amount"),
                        genesis_fork_version: y_fixed::<4>(d, "genesis_fork_version"),
                    },
                }
            }
            "RANDAO_REVEAL" => SigningPayload::RandaoReveal {
                fork_info: parse_fork_info_from_sign_yaml(val),
                epoch: y_u64(y_get(val, "randao_reveal"), "epoch"),
            },
            "VOLUNTARY_EXIT" => SigningPayload::VoluntaryExit {
                fork_info: parse_fork_info_from_sign_yaml(val),
                voluntary_exit: parse_voluntary_exit(y_get(val, "voluntary_exit")),
            },
            "SYNC_COMMITTEE_MESSAGE" => {
                let m = y_get(val, "sync_committee_message");
                SigningPayload::SyncCommitteeMessage {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    sync_committee_message: SyncCommitteeMessageData {
                        beacon_block_root: y_fixed::<32>(m, "beacon_block_root"),
                        slot: y_u64(m, "slot"),
                    },
                }
            }
            "SYNC_COMMITTEE_SELECTION_PROOF" => {
                let s = y_get(val, "sync_aggregator_selection_data");
                SigningPayload::SyncCommitteeSelectionProof {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    sync_aggregator_selection_data: SyncAggregatorSelectionData {
                        slot: y_u64(s, "slot"),
                        subcommittee_index: y_u64(s, "subcommittee_index"),
                    },
                }
            }
            "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => SigningPayload::SyncCommitteeContributionAndProof {
                fork_info: parse_fork_info_from_sign_yaml(val),
                contribution_and_proof: Box::new(parse_contribution_and_proof(y_get(val, "contribution_and_proof"))),
            },
            "VALIDATOR_REGISTRATION" => {
                let vr = y_get(val, "validator_registration");
                SigningPayload::ValidatorRegistration {
                    validator_registration: ValidatorRegistration {
                        fee_recipient: y_fixed::<20>(vr, "fee_recipient"),
                        gas_limit: y_u64(vr, "gas_limit"),
                        timestamp: y_u64(vr, "timestamp"),
                        pubkey: y_fixed::<48>(vr, "pubkey"),
                    },
                }
            }
            "EXECUTION_PAYLOAD_BID" => {
                let b = y_get(val, "execution_payload_bid");
                SigningPayload::ExecutionPayloadBid {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(b, "version")),
                    data: Box::new(parse_execution_payload_bid_gloas(y_get(b, "data"))),
                }
            }
            "EXECUTION_PAYLOAD_ENVELOPE" => {
                let e = y_get(val, "execution_payload_envelope");
                let mut data = y_get(e, "data").clone();
                // Upstream remote-signing-api v1.4.0 sign.yaml L935 typo: 262 zero bytes in logs_bloom.
                if let Some(pl) = data.get_mut("payload").and_then(Value::as_mapping_mut) {
                    if let Some(lb) = pl.get_mut(Value::String("logs_bloom".into())) {
                        if let Some(s) = lb.as_str() {
                            if let Ok(raw) = decode_hex(s) {
                                if raw.len() == 262 && raw.iter().all(|&b| b == 0) {
                                    *lb = Value::String(format!("0x{}", "00".repeat(256)));
                                }
                            }
                        }
                    }
                }
                SigningPayload::ExecutionPayloadEnvelope {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(e, "version")),
                    data: Box::new(parse_execution_payload_envelope_gloas(&data)),
                }
            }
            "PAYLOAD_ATTESTATION_MESSAGE" => {
                let p = y_get(val, "payload_attestation_message");
                SigningPayload::PayloadAttestationMessage {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(p, "version")),
                    data: parse_payload_attestation_data_gloas(y_get(p, "data")),
                }
            }
            "PROPOSER_PREFERENCES" => {
                let p = y_get(val, "proposer_preferences");
                SigningPayload::ProposerPreferences {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(p, "version")),
                    data: parse_proposer_preferences_gloas(y_get(p, "data")),
                }
            }
            "BUILDER_REQUEST_AUTH" => {
                let a = y_get(val, "builder_request_auth");
                let d = y_get(a, "data");
                SigningPayload::BuilderRequestAuth {
                    version: parse_fork_name(y_str(a, "version")),
                    data: BuilderRequestAuthGloas { data: y_hex(d, "data"), slot: y_u64(d, "slot") },
                }
            }
            other => panic!("unexpected sign.yaml type: {other}"),
        };

        // 1. Canonical V4 TZV4 postcard wire roundtrip
        let framed = encode_frame(&payload).unwrap();
        let decoded: SigningPayload = decode_frame(&framed).unwrap();
        assert_eq!(decoded, payload, "V4 wire roundtrip mismatch for {ex_name}");

        // 2. Exact signingRoot verification
        let ctx = if req_type == "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" || ex_name == "BLOCK_V2 (ALTAIR)" {
            &ctx_minimal
        } else {
            &ctx_mainnet
        };
        let computed = compute_payload_signing_root(&decoded, ctx).unwrap();
        if let Some(exp) = expected_sr {
            // Upstream remote-signing-api v1.4.0 PR #35 fix for Electra/Fulu AGGREGATE_AND_PROOF_V2 example hash.
            let target_exp = if ex_name == "AGGREGATE_AND_PROOF_V2 (ELECTRA)"
                || ex_name == "AGGREGATE_AND_PROOF_V2 (FULU)"
            {
                decode_fixed_hex::<32>("0x1180bcb41bda522b3420274c6e4931c37ecf4eef99a57e4d04fc81e82b2ced40").unwrap()
            } else {
                exp
            };
            assert_eq!(computed, target_exp, "signingRoot mismatch for '{ex_name}'");
            exact_matches += 1;
        } else {
            assert_ne!(computed, [0u8; 32]);
        }
    }

    assert_eq!(seen_types.len(), 18, "expected all 18 remote-signing-api v1.4.0 types");
    eprintln!("remote-signing-api v1.4.0: 18/18 types, {total_examples} examples, {exact_matches} exact signingRoot matches PASS");
}
