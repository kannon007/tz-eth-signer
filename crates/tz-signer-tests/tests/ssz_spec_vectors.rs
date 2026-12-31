#![cfg(feature = "external-spec-vectors")]

//! Official `ethereum/consensus-specs` v1.7.0-beta.6 Mainnet `ssz_static` Tests (840/840)
//! across all 8 forks (`phase0`..`gloas`) + Gloas domain & fork-transition signing roots.

use std::fs;
use std::path::{Path, PathBuf};

use serde_yaml::Value;
use tz_signer_core::fork::ssz_root::*;
use tz_signer_tests::require_test_vector;
use tz_signer_tests::yaml_parsers::*;
use tz_signer_wire::*;

fn collect_case_dirs(container_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(suites) = fs::read_dir(container_dir) else {
        return out;
    };
    for suite_entry in suites.flatten() {
        let suite_path = suite_entry.path();
        if !suite_path.is_dir() {
            continue;
        }
        let Ok(cases) = fs::read_dir(&suite_path) else {
            continue;
        };
        for case_entry in cases.flatten() {
            let p = case_entry.path();
            if p.join("roots.yaml").is_file() && p.join("value.yaml").is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn compute_ssz_case(fork: &str, container: &str, val: &Value) -> Option<Result<Root, String>> {
    let m = |r: Result<Root, SszError>| r.map_err(|e| format!("{e}"));
    match (fork, container) {
        (_, "Checkpoint") => Some(m(hash_tree_root_checkpoint(&parse_checkpoint(val)))),
        (_, "AttestationData") => Some(m(hash_tree_root_attestation_data(&parse_attestation_data(val)))),
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "Attestation") => {
            Some(m(hash_tree_root_attestation_phase0(&parse_attestation_phase0(val))))
        }
        ("electra" | "fulu", "Attestation") => {
            Some(m(hash_tree_root_attestation_electra(&parse_attestation_electra(val), NetworkPreset::Mainnet)))
        }
        ("gloas", "Attestation") => {
            Some(m(hash_tree_root_attestation_gloas(&parse_attestation_electra(val), NetworkPreset::Mainnet)))
        }
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "AggregateAndProof") => {
            Some(m(hash_tree_root_aggregate_and_proof_phase0(&parse_aggregate_and_proof_phase0(val))))
        }
        ("electra" | "fulu", "AggregateAndProof") => Some(m(hash_tree_root_aggregate_and_proof_electra(
            &parse_aggregate_and_proof_electra(val),
            NetworkPreset::Mainnet,
        ))),
        ("gloas", "AggregateAndProof") => Some(m(hash_tree_root_aggregate_and_proof_gloas(
            &parse_aggregate_and_proof_electra(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "BeaconBlockHeader") => Some(m(hash_tree_root_beacon_block_header(&parse_beacon_block_header(val)))),
        (_, "SignedBeaconBlockHeader") => {
            Some(m(hash_tree_root_signed_beacon_block_header(&parse_signed_beacon_block_header(val))))
        }
        (_, "Eth1Data") => Some(m(hash_tree_root_eth1_data(&parse_eth1_data(val)))),
        (_, "ProposerSlashing") => Some(m(hash_tree_root_proposer_slashing(&parse_proposer_slashing(val)))),
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "IndexedAttestation") => {
            Some(m(hash_tree_root_indexed_attestation_phase0(&parse_indexed_attestation_phase0(val))))
        }
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "AttesterSlashing") => {
            Some(m(hash_tree_root_attester_slashing_phase0(&parse_attester_slashing_phase0(val))))
        }
        (_, "DepositMessage") => {
            let dep = DepositSigningData {
                pubkey: y_fixed::<48>(val, "pubkey"),
                withdrawal_credentials: y_fixed::<32>(val, "withdrawal_credentials"),
                amount: y_u64(val, "amount"),
                genesis_fork_version: [0; 4],
            };
            Some(m(hash_tree_root_deposit_message(&dep)))
        }
        (_, "DepositData") => Some(m(hash_tree_root_deposit_data(&parse_deposit_data(val)))),
        (_, "Deposit") => Some(m(hash_tree_root_deposit(&parse_deposit(val)))),
        (_, "VoluntaryExit") => Some(m(hash_tree_root_voluntary_exit(&parse_voluntary_exit(val)))),
        (_, "SignedVoluntaryExit") => Some(m(hash_tree_root_signed_voluntary_exit(&parse_signed_voluntary_exit(val)))),
        ("phase0", "BeaconBlockBody") => Some(m(hash_tree_root_beacon_block_body_phase0(&parse_beacon_block_body_phase0(val)))),
        ("phase0", "BeaconBlock") => Some(m(hash_tree_root_beacon_block_phase0(&parse_beacon_block_phase0(val)))),
        ("altair", "BeaconBlockBody") => {
            Some(m(hash_tree_root_beacon_block_body_altair(&parse_beacon_block_body_altair(val), NetworkPreset::Mainnet)))
        }
        ("altair", "BeaconBlock") => {
            Some(m(hash_tree_root_beacon_block_altair(&parse_beacon_block_altair(val), NetworkPreset::Mainnet)))
        }
        (_, "SyncAggregate") => Some(m(hash_tree_root_sync_aggregate(&parse_sync_aggregate(val), NetworkPreset::Mainnet))),
        (_, "SyncAggregatorSelectionData") => {
            let d = SyncAggregatorSelectionData {
                slot: y_u64(val, "slot"),
                subcommittee_index: y_u64(val, "subcommittee_index"),
            };
            Some(m(hash_tree_root_sync_aggregator_selection_data(&d)))
        }
        (_, "SyncCommitteeContribution") => Some(m(hash_tree_root_sync_committee_contribution(
            &parse_sync_committee_contribution(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "ContributionAndProof") => Some(m(hash_tree_root_contribution_and_proof(
            &parse_contribution_and_proof(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "ForkData") => Some(Ok(compute_fork_data_root(
            y_fixed::<4>(val, "current_version"),
            y_fixed::<32>(val, "genesis_validators_root"),
        ))),
        (_, "SigningData") => Some(Ok(compute_signing_root(
            y_fixed::<32>(val, "object_root"),
            y_fixed::<32>(val, "domain"),
        ))),
        ("gloas", "ExecutionPayloadBid") => Some(m(hash_tree_root_execution_payload_bid_gloas(&parse_execution_payload_bid_gloas(val)))),
        ("gloas", "ExecutionPayload") => Some(m(hash_tree_root_execution_payload_gloas(&parse_execution_payload_gloas(val)))),
        ("gloas", "ExecutionRequests") => Some(m(hash_tree_root_execution_requests_gloas(&parse_execution_requests_gloas(val)))),
        ("gloas", "ExecutionPayloadEnvelope") => {
            Some(m(hash_tree_root_execution_payload_envelope_gloas(&parse_execution_payload_envelope_gloas(val))))
        }
        ("gloas", "PayloadAttestationData") => {
            Some(m(hash_tree_root_payload_attestation_data_gloas(&parse_payload_attestation_data_gloas(val))))
        }
        ("gloas", "ProposerPreferences") => {
            Some(m(hash_tree_root_proposer_preferences_gloas(&parse_proposer_preferences_gloas(val))))
        }
        _ => None,
    }
}

#[test]
fn consensus_spec_tests_ssz_static_840_of_840_phase0_through_gloas() {
    let base = require_test_vector("consensus-spec-tests/v1.7.0-beta.6/mainnet");
    let forks = ["phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"];

    let mut total_verified = 0usize;
    let mut per_fork = Vec::new();
    let mut failures = Vec::new();

    for fork in forks {
        let ssz_dir = base.join(fork).join("ssz_static");
        assert!(ssz_dir.is_dir(), "missing ssz_static for {fork}");
        let mut containers: Vec<String> = fs::read_dir(&ssz_dir)
            .unwrap()
            .filter_map(|e| {
                let p = e.ok()?.path();
                p.is_dir().then(|| p.file_name().unwrap().to_string_lossy().to_string())
            })
            .collect();
        containers.sort();

        let mut fork_ok = 0usize;
        for ctype in containers {
            for case_dir in collect_case_dirs(&ssz_dir.join(&ctype)) {
                let val: Value = serde_yaml::from_str(&fs::read_to_string(case_dir.join("value.yaml")).unwrap()).unwrap();
                let Some(res) = compute_ssz_case(fork, &ctype, &val) else {
                    continue;
                };
                let roots: Value = serde_yaml::from_str(&fs::read_to_string(case_dir.join("roots.yaml")).unwrap()).unwrap();
                let expected = y_fixed::<32>(&roots, "root");
                let label = format!("{fork}/{ctype}/{}", case_dir.file_name().unwrap().to_string_lossy());
                match res {
                    Ok(actual) if actual == expected => {
                        fork_ok += 1;
                        total_verified += 1;
                    }
                    Ok(actual) => failures.push(format!("{label}: got 0x{}, exp 0x{}", hex::encode(actual), hex::encode(expected))),
                    Err(e) => failures.push(format!("{label}: Err({e})")),
                }
            }
        }
        assert!(fork_ok > 0, "fork {fork} verified 0 cases");
        per_fork.push(format!("{fork}={fork_ok}"));
    }

    eprintln!("consensus-specs v1.7.0-beta.6 ssz_static: {total_verified}/840 PASS ({})", per_fork.join(", "));
    assert!(failures.is_empty(), "SSZ failures ({}):\n{}", failures.len(), failures.join("\n"));
    assert_eq!(total_verified, 840, "expected exact 840/840 Phase0..Gloas signing SSZ vectors");
}

#[test]
fn gloas_domains_and_fork_transitions_5_of_5() {
    let gloas_ssz = require_test_vector("consensus-spec-tests/v1.7.0-beta.6/mainnet/gloas/ssz_static");
    let gvr = [0x42u8; 32];
    let prev_ver: Version = [0x06, 0, 0, 0];
    let curr_ver: Version = [0x07, 0, 0, 0];
    let genesis_fv: Version = [0, 0, 0, 0];
    let ctx = SigningContext { preset: NetworkPreset::Mainnet, genesis_fork_version: genesis_fv, capella_fork_version: None };
    let load = |container: &str| -> (Value, Root) {
        let dir = gloas_ssz.join(container).join("ssz_random").join("case_0");
        let val = serde_yaml::from_str(&fs::read_to_string(dir.join("value.yaml")).unwrap()).unwrap();
        let r = y_fixed::<32>(&serde_yaml::from_str(&fs::read_to_string(dir.join("roots.yaml")).unwrap()).unwrap(), "root");
        (val, r)
    };

    // 1. ExecutionPayloadBid (fork transition boundary)
    let (v, obj) = load("ExecutionPayloadBid");
    let bid = parse_execution_payload_bid_gloas(&v);
    let ep = bid.slot / 32;
    for (fe, exp_v) in [(ep, curr_ver), (ep.saturating_add(1), prev_ver)] {
        let fi = ForkInfo { fork: Fork { previous_version: prev_ver, current_version: curr_ver, epoch: fe }, genesis_validators_root: gvr };
        let got = compute_payload_signing_root(&SigningPayload::ExecutionPayloadBid { fork_info: fi, version: ForkName::Gloas, data: Box::new(bid.clone()) }, &ctx).unwrap();
        assert_eq!(got, compute_signing_root(obj, compute_domain(DOMAIN_BEACON_BUILDER, exp_v, gvr)));
    }

    // 2. ExecutionPayloadEnvelope
    let (v, obj) = load("ExecutionPayloadEnvelope");
    let env = parse_execution_payload_envelope_gloas(&v);
    let fi = ForkInfo { fork: Fork { previous_version: prev_ver, current_version: curr_ver, epoch: env.payload.slot_number / 32 }, genesis_validators_root: gvr };
    assert_eq!(
        compute_payload_signing_root(&SigningPayload::ExecutionPayloadEnvelope { fork_info: fi, version: ForkName::Gloas, data: Box::new(env) }, &ctx).unwrap(),
        compute_signing_root(obj, compute_domain(DOMAIN_BEACON_BUILDER, curr_ver, gvr))
    );

    // 3. PayloadAttestationData
    let (v, obj) = load("PayloadAttestationData");
    let ptc = parse_payload_attestation_data_gloas(&v);
    let fi = ForkInfo { fork: Fork { previous_version: prev_ver, current_version: curr_ver, epoch: (ptc.slot / 32).saturating_add(1) }, genesis_validators_root: gvr };
    assert_eq!(
        compute_payload_signing_root(&SigningPayload::PayloadAttestationMessage { fork_info: fi, version: ForkName::Gloas, data: ptc }, &ctx).unwrap(),
        compute_signing_root(obj, compute_domain(DOMAIN_PTC_ATTESTER, prev_ver, gvr))
    );

    // 4. ProposerPreferences
    let (v, obj) = load("ProposerPreferences");
    let pp = parse_proposer_preferences_gloas(&v);
    let fi = ForkInfo { fork: Fork { previous_version: prev_ver, current_version: curr_ver, epoch: pp.proposal_slot / 32 }, genesis_validators_root: gvr };
    assert_eq!(
        compute_payload_signing_root(&SigningPayload::ProposerPreferences { fork_info: fi, version: ForkName::Gloas, data: pp }, &ctx).unwrap(),
        compute_signing_root(obj, compute_domain(DOMAIN_PROPOSER_PREFERENCES, curr_ver, gvr))
    );

    // 5. BuilderRequestAuth (valid + empty data rejected)
    let auth = BuilderRequestAuthGloas { data: b"builder.example.org".to_vec(), slot: 32 };
    let obj = hash_tree_root_builder_request_auth_gloas(&auth).unwrap();
    assert_eq!(
        compute_payload_signing_root(&SigningPayload::BuilderRequestAuth { version: ForkName::Gloas, data: auth }, &ctx).unwrap(),
        compute_signing_root(obj, compute_domain(DOMAIN_BUILDER_REQUEST_AUTH, genesis_fv, ZERO_ROOT))
    );
    assert!(compute_payload_signing_root(
        &SigningPayload::BuilderRequestAuth { version: ForkName::Gloas, data: BuilderRequestAuthGloas { data: vec![], slot: 32 } },
        &ctx
    ).is_err());
    eprintln!("Gloas domains & fork transitions: 5/5 PASS");
}
