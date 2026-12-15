//! Suite 1: Official EIP-3076 Slashing Protection Interchange Tests (38/38).
//!
//! Runs every single official test JSON from
//! `eth-clients/slashing-protection-interchange-tests` (pinned v5.3.0)
//! against real `tz_signer_core::slashing::SlashingDb` including binary
//! RPMB encode/decode persistence between multi-step interchanges.

use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use tz_signer_core::SlashingDb;
use tz_signer_tests::{decode_fixed_hex, require_test_vector};
use tz_signer_wire::{
    InterchangeData, InterchangeSignedAttestation, InterchangeSignedBlock, InterchangeValidatorData,
};

#[derive(Debug, Deserialize)]
struct TestCase {
    name: String,
    genesis_validators_root: String,
    steps: Vec<TestStep>,
}

#[derive(Debug, Deserialize)]
struct TestStep {
    should_succeed: bool,
    contains_slashable_data: bool,
    interchange: JsonInterchange,
    blocks: Vec<BlockAttempt>,
    attestations: Vec<AttestationAttempt>,
}

#[derive(Debug, Deserialize)]
struct JsonInterchange {
    metadata: JsonMetadata,
    data: Vec<JsonValidatorData>,
}

#[derive(Debug, Deserialize)]
struct JsonMetadata {
    interchange_format_version: String,
    genesis_validators_root: String,
}

#[derive(Debug, Deserialize)]
struct JsonValidatorData {
    pubkey: String,
    signed_blocks: Vec<JsonSignedBlock>,
    signed_attestations: Vec<JsonSignedAttestation>,
}

#[derive(Debug, Deserialize)]
struct JsonSignedBlock {
    slot: String,
    signing_root: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JsonSignedAttestation {
    source_epoch: String,
    target_epoch: String,
    signing_root: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BlockAttempt {
    pubkey: String,
    slot: String,
    #[allow(dead_code)]
    signing_root: Option<String>,
    should_succeed: bool,
}

#[derive(Debug, Deserialize)]
struct AttestationAttempt {
    pubkey: String,
    source_epoch: String,
    target_epoch: String,
    #[allow(dead_code)]
    signing_root: Option<String>,
    should_succeed: bool,
}

fn convert_interchange(raw: &JsonInterchange) -> InterchangeData {
    let format_version: u32 = raw
        .metadata
        .interchange_format_version
        .parse()
        .expect("valid interchange_format_version u32");
    let genesis_validators_root =
        decode_fixed_hex::<32>(&raw.metadata.genesis_validators_root).expect("valid GVR");

    let mut data = Vec::with_capacity(raw.data.len());
    for v in &raw.data {
        let pubkey = decode_fixed_hex::<48>(&v.pubkey).expect("valid pubkey");
        let signed_blocks = v
            .signed_blocks
            .iter()
            .map(|b| InterchangeSignedBlock {
                slot: b.slot.parse().expect("valid slot u64"),
                signing_root: b
                    .signing_root
                    .as_deref()
                    .map(|r| decode_fixed_hex::<32>(r).expect("valid block signing_root")),
            })
            .collect();
        let signed_attestations = v
            .signed_attestations
            .iter()
            .map(|a| InterchangeSignedAttestation {
                source_epoch: a.source_epoch.parse().expect("valid source_epoch u64"),
                target_epoch: a.target_epoch.parse().expect("valid target_epoch u64"),
                signing_root: a
                    .signing_root
                    .as_deref()
                    .map(|r| decode_fixed_hex::<32>(r).expect("valid att signing_root")),
            })
            .collect();
        data.push(InterchangeValidatorData {
            pubkey,
            signed_blocks,
            signed_attestations,
        });
    }

    InterchangeData {
        format_version,
        genesis_validators_root,
        data,
    }
}

fn collect_eip3076_files() -> Vec<PathBuf> {
    let dir = require_test_vector("eip3076");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .filter_map(|entry| {
            let p = entry.ok()?.path();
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
fn eip3076_all_38_official_interchange_tests() {
    let files = collect_eip3076_files();
    assert_eq!(
        files.len(),
        38,
        "Expected exact 38 official EIP-3076 test files, found {}",
        files.len()
    );

    let mut passed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for path in &files {
        let fname = path.file_name().unwrap().to_string_lossy().to_string();
        let content =
            fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {fname}: {e}"));
        let tc: TestCase = serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("failed to parse {fname}: {e}"));

        let gvr = decode_fixed_hex::<32>(&tc.genesis_validators_root).expect("valid test GVR");
        let mut db = SlashingDb::new(gvr);
        let mut case_failed = false;

        for (step_idx, step) in tc.steps.iter().enumerate() {
            let interchange = convert_interchange(&step.interchange);
            let import_res = db.import_interchange(&interchange);

            if !step.should_succeed {
                if import_res.is_ok() {
                    failures.push(format!(
                        "{fname} (name={}) step[{step_idx}]: expected import failure (should_succeed=false), got Ok({:?})",
                        tc.name, import_res
                    ));
                    case_failed = true;
                }
                // After an expected import rejection, continue checking next steps per spec.
                continue;
            }

            let res = match import_res {
                Ok(r) => r,
                Err(e) => {
                    failures.push(format!(
                        "{fname} (name={}) step[{step_idx}]: expected import success, got Err({e})",
                        tc.name
                    ));
                    case_failed = true;
                    break;
                }
            };

            // Verify `contains_slashable_data` classification accuracy.
            if res.contains_slashable_data != step.contains_slashable_data {
                failures.push(format!(
                    "{fname} (name={}) step[{step_idx}]: contains_slashable_data mismatch: expected {}, got {}",
                    tc.name, step.contains_slashable_data, res.contains_slashable_data
                ));
                case_failed = true;
            }

            // Verify BOTH monolithic binary codec AND production 3-object split RPMB codec
            // (`tz_signer_sdir_v2` + compact 25B `tz_signer_swm_v2`) roundtrip after import.
            let encoded = db.encode_with_staged(None);
            let decoded_mono = match SlashingDb::decode(&encoded) {
                Ok(decoded) => decoded,
                Err(e) => {
                    failures.push(format!(
                        "{fname} step[{step_idx}]: RPMB binary decode failed after import: {e}"
                    ));
                    case_failed = true;
                    break;
                }
            };
            let sdir_blob = db.encode_dir();
            let swm_blob = match db.encode_watermarks_with_staged(None) {
                Ok(b) => b,
                Err(e) => {
                    failures.push(format!(
                        "{fname} step[{step_idx}]: split swm encode failed after import: {e}"
                    ));
                    case_failed = true;
                    break;
                }
            };
            db = match SlashingDb::decode_split(&sdir_blob, &swm_blob) {
                Ok(decoded) => decoded,
                Err(e) => {
                    failures.push(format!(
                        "{fname} step[{step_idx}]: split RPMB decode_split failed after import: {e}"
                    ));
                    case_failed = true;
                    break;
                }
            };
            if db.export_interchange() != decoded_mono.export_interchange() {
                failures.push(format!(
                    "{fname} step[{step_idx}]: split vs monolithic decode divergence!"
                ));
                case_failed = true;
                break;
            }

            // Verify all post-import block signing attempts (minimal EIP-3076 rules).
            for (b_idx, blk) in step.blocks.iter().enumerate() {
                let pubkey = decode_fixed_hex::<48>(&blk.pubkey).expect("valid block pubkey");
                let slot: u64 = blk.slot.parse().expect("valid block slot");
                let actual = db.check_and_record_block(pubkey, slot).is_ok();
                if actual != blk.should_succeed {
                    failures.push(format!(
                        "{fname} step[{step_idx}] block[{b_idx}] (slot={slot}): expected should_succeed={}, got {actual}",
                        blk.should_succeed
                    ));
                    case_failed = true;
                }
            }

            // Verify all post-import attestation signing attempts (minimal EIP-3076 rules).
            for (a_idx, att) in step.attestations.iter().enumerate() {
                let pubkey = decode_fixed_hex::<48>(&att.pubkey).expect("valid att pubkey");
                let src: u64 = att.source_epoch.parse().expect("valid source_epoch");
                let tgt: u64 = att.target_epoch.parse().expect("valid target_epoch");
                let actual = db.check_and_record_attestation(pubkey, src, tgt).is_ok();
                if actual != att.should_succeed {
                    failures.push(format!(
                        "{fname} step[{step_idx}] att[{a_idx}] ({src}->{tgt}): expected should_succeed={}, got {actual}",
                        att.should_succeed
                    ));
                    case_failed = true;
                }
            }

            // Verify split RPMB (`sdir` + `swm`) roundtrip persists updates into the next step.
            let sdir_post = db.encode_dir();
            let swm_post = db
                .encode_watermarks_with_staged(None)
                .expect("split swm encode must succeed after step updates");
            db = SlashingDb::decode_split(&sdir_post, &swm_post)
                .expect("split RPMB decode_split must succeed after step updates");
        }

        if !case_failed {
            passed += 1;
        }
    }

    eprintln!(
        "EIP-3076 official interchange suite: {passed}/{} PASS",
        files.len()
    );
    assert!(
        failures.is_empty(),
        "EIP-3076 failures ({passed}/38 passed):\n{}",
        failures.join("\n")
    );
    assert_eq!(passed, 38);
}
