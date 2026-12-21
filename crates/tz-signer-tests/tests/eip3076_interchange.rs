#![cfg(feature = "legacy-v4-tests")]

//! Official EIP-3076 Slashing Protection Interchange Tests (38/38: zero mocks, zero skips)
//! verifying V4 `bls_eip3076::validate_and_merge_interchange`, fixed 84-byte `swm_v4` binary
//! RPMB roundtrip across steps, and full `SignerEngine` + `FileBackedStorage` enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_core::ledger::bls_eip3076::{
    export_interchange_from_records, validate_and_merge_interchange,
};
use tz_signer_core::ledger::xmss_region::{HotLedger, SlotLedgerRecord, SWM_V4_RECORD_SIZE};
use tz_signer_core::SignerEngine;
use tz_signer_tests::{
    decode_fixed_hex, ed25519_keypair, require_test_vector, sign_admin_v4, DeterministicTestRng,
    FileBackedStorage, TestMonotonicClock,
};
use tz_signer_wire::*;

#[derive(Deserialize)]
struct TestCase {
    name: String,
    genesis_validators_root: String,
    steps: Vec<TestStep>,
}
#[derive(Deserialize)]
struct TestStep {
    should_succeed: bool,
    contains_slashable_data: bool,
    interchange: JsonInterchange,
    blocks: Vec<BlockAttempt>,
    attestations: Vec<AttestationAttempt>,
}
#[derive(Deserialize)]
struct JsonInterchange {
    metadata: JsonMetadata,
    data: Vec<JsonValidatorData>,
}
#[derive(Deserialize)]
struct JsonMetadata {
    interchange_format_version: String,
    genesis_validators_root: String,
}
#[derive(Deserialize)]
struct JsonValidatorData {
    pubkey: String,
    signed_blocks: Vec<JsonSignedBlock>,
    signed_attestations: Vec<JsonSignedAttestation>,
}
#[derive(Deserialize)]
struct JsonSignedBlock {
    slot: String,
    signing_root: Option<String>,
}
#[derive(Deserialize)]
struct JsonSignedAttestation {
    source_epoch: String,
    target_epoch: String,
    signing_root: Option<String>,
}
#[derive(Deserialize)]
struct BlockAttempt {
    pubkey: String,
    slot: String,
    should_succeed: bool,
}
#[derive(Deserialize)]
struct AttestationAttempt {
    pubkey: String,
    source_epoch: String,
    target_epoch: String,
    should_succeed: bool,
}

fn convert_interchange(raw: &JsonInterchange) -> InterchangeData {
    InterchangeData {
        format_version: raw.metadata.interchange_format_version.parse().unwrap(),
        genesis_validators_root: decode_fixed_hex::<32>(&raw.metadata.genesis_validators_root).unwrap(),
        data: raw
            .data
            .iter()
            .map(|v| InterchangeValidatorData {
                pubkey: decode_fixed_hex::<48>(&v.pubkey).unwrap(),
                signed_blocks: v
                    .signed_blocks
                    .iter()
                    .map(|b| InterchangeSignedBlock {
                        slot: b.slot.parse().unwrap(),
                        signing_root: b.signing_root.as_deref().map(|r| decode_fixed_hex::<32>(r).unwrap()),
                    })
                    .collect(),
                signed_attestations: v
                    .signed_attestations
                    .iter()
                    .map(|a| InterchangeSignedAttestation {
                        source_epoch: a.source_epoch.parse().unwrap(),
                        target_epoch: a.target_epoch.parse().unwrap(),
                        signing_root: a.signing_root.as_deref().map(|r| decode_fixed_hex::<32>(r).unwrap()),
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn collect_eip3076_files() -> Vec<PathBuf> {
    let dir = require_test_vector("eip3076");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && p.file_name().and_then(|s| s.to_str()) != Some("schema.json")
            {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    files.sort();
    files
}

#[test]
fn eip3076_all_38_official_interchange_tests_with_swm_v4_roundtrip() {
    let files = collect_eip3076_files();
    assert_eq!(files.len(), 38, "expected exact 38 official EIP-3076 test files");

    let bounds = LeafRegionBounds::default_regions();
    let mut passed = 0usize;
    let mut failures = Vec::new();

    for path in &files {
        let fname = path.file_name().unwrap().to_string_lossy().to_string();
        let tc: TestCase = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let gvr = decode_fixed_hex::<32>(&tc.genesis_validators_root).unwrap();

        let mut index: BTreeMap<Bytes48, usize> = BTreeMap::new();
        let mut ledger = HotLedger::new(gvr);
        let mut case_failed = false;

        for (step_idx, step) in tc.steps.iter().enumerate() {
            let interchange = convert_interchange(&step.interchange);
            let import_res = validate_and_merge_interchange(
                &gvr,
                ledger.records.len(),
                |pk| index.get(pk).map(|&i| ledger.records[i].bls),
                &interchange,
            );

            if !step.should_succeed {
                if import_res.is_ok() {
                    failures.push(format!("{fname} step[{step_idx}]: expected Err, got Ok"));
                    case_failed = true;
                }
                continue;
            }

            let (res, merged) = match import_res {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("{fname} step[{step_idx}]: unexpected Err({e})"));
                    case_failed = true;
                    break;
                }
            };
            if res.contains_slashable_data != step.contains_slashable_data {
                failures.push(format!(
                    "{fname} ({}) step[{step_idx}]: contains_slashable_data exp={}, got={}",
                    tc.name, step.contains_slashable_data, res.contains_slashable_data
                ));
                case_failed = true;
            }
            for (pk, bls_rec) in merged {
                if let Some(&i) = index.get(&pk) {
                    ledger.records[i].bls = bls_rec;
                } else {
                    let i = ledger.records.len();
                    let mut rec = SlotLedgerRecord::new(&bounds, true, false, false);
                    rec.bls = bls_rec;
                    ledger.records.push(rec);
                    index.insert(pk, i);
                }
            }

            // Verify exact 84-byte `swm_v4` binary RPMB encode/decode roundtrip after import.
            let encoded = ledger.encode();
            assert_eq!(encoded.len(), 41 + ledger.records.len() * SWM_V4_RECORD_SIZE + 32);
            ledger = HotLedger::decode(&encoded).expect("swm_v4 decode after import");

            // Check block attempts
            for (bi, blk) in step.blocks.iter().enumerate() {
                let pk = decode_fixed_hex::<48>(&blk.pubkey).unwrap();
                let slot: u64 = blk.slot.parse().unwrap();
                let idx = *index.entry(pk).or_insert_with(|| {
                    let i = ledger.records.len();
                    ledger.records.push(SlotLedgerRecord::new(&bounds, true, false, false));
                    i
                });
                let ok = ledger.records[idx].bls.check_and_update_block(slot).is_ok();
                if ok != blk.should_succeed {
                    failures.push(format!("{fname} step[{step_idx}] block[{bi}] slot={slot}: exp={}, got={ok}", blk.should_succeed));
                    case_failed = true;
                }
            }

            // Check attestation attempts
            for (ai, att) in step.attestations.iter().enumerate() {
                let pk = decode_fixed_hex::<48>(&att.pubkey).unwrap();
                let src: u64 = att.source_epoch.parse().unwrap();
                let tgt: u64 = att.target_epoch.parse().unwrap();
                let idx = *index.entry(pk).or_insert_with(|| {
                    let i = ledger.records.len();
                    ledger.records.push(SlotLedgerRecord::new(&bounds, true, false, false));
                    i
                });
                let ok = ledger.records[idx].bls.check_and_update_attestation(src, tgt).is_ok();
                if ok != att.should_succeed {
                    failures.push(format!("{fname} step[{step_idx}] att[{ai}] ({src}->{tgt}): exp={}, got={ok}", att.should_succeed));
                    case_failed = true;
                }
            }

            // Persist `swm_v4` roundtrip into the next step + verify export canonicality.
            let post = ledger.encode();
            ledger = HotLedger::decode(&post).expect("swm_v4 decode post step");
            let pairs: Vec<_> = index.iter().map(|(&pk, &i)| (pk, ledger.records[i].bls)).collect();
            let exported = export_interchange_from_records(gvr, &pairs);
            assert_eq!(exported.format_version, 5);
            assert_eq!(exported.genesis_validators_root, gvr);
        }
        if !case_failed {
            passed += 1;
        }
    }

    eprintln!("EIP-3076 official interchange suite: {passed}/38 PASS");
    assert!(failures.is_empty(), "EIP-3076 failures ({}):\n{}", failures.len(), failures.join("\n"));
    assert_eq!(passed, 38);
}

#[test]
fn eip3076_interchange_enforced_across_cold_restart_in_v4_engine() {
    let gvr = [0x22u8; 32];
    let chain_id = 1u64;
    let pq_psk = [0x33u8; 32];
    let (ed_sk, ed_pk) = ed25519_keypair([0x44u8; 32]);

    let bls_sk = BlsSecretKey::key_gen(&[0x55u8; 32]).unwrap();
    let bls_pk = bls_sk.public_key().unwrap();

    let mut storage = FileBackedStorage::new_temp("eip3076_e2e");
    storage.keep_on_drop();
    let dir = storage.dir();
    let mut engine = SignerEngine::open(storage, DeterministicTestRng::new([0x11; 32]), TestMonotonicClock::new(1000)).unwrap();

    let init = engine
        .handle_init(&InitRequest {
            genesis_validators_root: gvr,
            genesis_fork_version: [0; 4],
            chain_id,
            network_class: NetworkClass::Mainnet,
            admin_policy: AdminPolicy { threshold: 1, signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: None }] },
            policy: PolicyConfig {
                preset: NetworkPreset::Mainnet,
                capella_fork_version: Some([0x03, 0, 0, 0]),
                allow_any_fee_recipient: false,
                fee_recipient_allowlist: vec![[0xaa; 20]],
                max_gas_limit: 36_000_000,
                allow_voluntary_exit: false,
                allow_deposit: false,
                allow_builder_request_auth: false,
                genesis_time: None,
                pq_mode: PqConsensusMode::PqGasper8530,
            },
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 1000 },
            region_bounds: LeafRegionBounds::default_regions(),
            pq_psk: Some(pq_psk),
        })
        .unwrap();

    // 1. Pre-import EIP-3076 slashing watermarks (block slot 100, att 10->15) BEFORE importing key!
    let ic = InterchangeData {
        format_version: 5,
        genesis_validators_root: gvr,
        data: vec![InterchangeValidatorData {
            pubkey: bls_pk,
            signed_blocks: vec![InterchangeSignedBlock { slot: 100, signing_root: None }],
            signed_attestations: vec![InterchangeSignedAttestation { source_epoch: 10, target_epoch: 15, signing_root: None }],
        }],
    };
    let env1 = sign_admin_v4(&[(0, &ed_sk, None)], &gvr, chain_id, NetworkClass::Mainnet, 1, &AdminAction::ImportSlashingInterchange { interchange: ic });
    assert_eq!(engine.handle_admin(&env1).unwrap(), AdminResponse::InterchangeImported { contains_slashable_data: false });

    // 2. Import encrypted BLS key into the pre-watermarked placeholder slot.
    let secret = KeyImportSecret { bls_sk: Some(*bls_sk.as_secret_bytes()), xmss_seed: None, xmss_pk: None, vrf_seed: None, vrf_root: None, vrf_chunk_idx: 0 };
    let pt = postcard::to_allocvec(&secret).unwrap();
    let (eph_pk, ct) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x66; 32], &init.import_x25519_pk, &pq_psk, &pt, &gvr, chain_id, NetworkClass::Mainnet, 2).unwrap();
    let env2 = sign_admin_v4(&[(0, &ed_sk, None)], &gvr, chain_id, NetworkClass::Mainnet, 2, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk, scheme_id: SCHEME_BLS, ciphertext: ct }],
    });
    engine.handle_admin(&env2).unwrap();

    // 3. Cold restart engine from disk!
    drop(engine);
    let mut engine = SignerEngine::open(FileBackedStorage::reopen_dir(dir, true), DeterministicTestRng::new([0x12; 32]), TestMonotonicClock::new(2000)).unwrap();

    let fi = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0x05, 0, 0, 0], epoch: 0 }, genesis_validators_root: gvr };
    // Slot 100 block MUST fail (slashing violation); slot 101 MUST succeed.
    let hdr = |slot| SigningPayload::BlockV2 {
        fork_info: fi,
        version: ForkName::Electra,
        block: BlockV2Data::Header(BeaconBlockHeader { slot, proposer_index: 1, parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32] }),
    };
    // Surround vote (9 -> 16) MUST fail; safe (10 -> 16) MUST succeed.
    let att = |src, tgt| SigningPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData { slot: tgt * 32, index: 0, beacon_block_root: [4; 32], source: Checkpoint { epoch: src, root: [5; 32] }, target: Checkpoint { epoch: tgt, root: [6; 32] } },
    };

    let resp = engine.handle_sign_batch(&SignBatchRequest {
        items: vec![
            SignBatchItem::Bls { pubkey: bls_pk, payload: hdr(100) },
            SignBatchItem::Bls { pubkey: bls_pk, payload: hdr(101) },
            SignBatchItem::Bls { pubkey: bls_pk, payload: att(9, 16) },
            SignBatchItem::Bls { pubkey: bls_pk, payload: att(10, 16) },
        ],
    }).unwrap();
    assert_eq!(resp.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert!(matches!(resp.results[1], SignBatchItemResult::BlsSignature { .. }));
    assert_eq!(resp.results[2], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert!(matches!(resp.results[3], SignBatchItemResult::BlsSignature { .. }));
}
