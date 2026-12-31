#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Round 3 Wave 1 CLI hardening & default-parameter end-to-end tests:
//! - P1-2A: CLI `--freeze-for-handover` rejects already-disabled (`tombstoned`) target slot BEFORE
//!   sending any export/admin SMC (0 `CMD_EIP8559_EXPORT_V25` calls).
//! - P1-2B: Strict handling of `stderr` `write_all` + `flush` results and double-failure boundary
//!   (`F3(RevokedTombstone)` + `v25-emergency-recover` guidance).
//! - P1-7: End-to-end empty-board default-parameter (`v25-init` default `--max-epoch 100000`)
//!   replacement handover (Flow 1) and emergency skip-ahead recovery (Flow 2).

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use clap::Parser;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tz_admin_cli::cli::Cli;
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_json::{
    parse_eip8559_v6_json, persist_eip8559_export_output,
    persist_eip8559_export_output_with_fallback, FROZEN_HANDOVER_STDERR_BEGIN,
    FROZEN_HANDOVER_STDERR_END,
};
use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25ConsensusDuty};
use tz_signer_wire::pq_v25_ext::{SignV25Request, ValidatorTargetV25};
use tz_signer_wire::{BeaconBlockHeader, Fork, ForkInfo, TaError, CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25};

const GVR_BYTES: [u8; 32] = [0x4b; 32];
const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
const FEE_RECIP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct CountingTransport {
    inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    export_calls: AtomicUsize,
    admin_calls: AtomicUsize,
}

impl CountingTransport {
    fn new(rng_seed: [u8; 32]) -> Self {
        let eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new(rng_seed),
            TestMonotonicClock::new(100_000),
        )
        .unwrap();
        Self {
            inner: InProcessTransport::new(eng),
            export_calls: AtomicUsize::new(0),
            admin_calls: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.export_calls.store(0, Ordering::SeqCst);
        self.admin_calls.store(0, Ordering::SeqCst);
    }
}

impl TeeTransport for CountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        match cmd_id {
            CMD_EIP8559_EXPORT_V25 => {
                self.export_calls.fetch_add(1, Ordering::SeqCst);
            }
            CMD_ADMIN_V25 => {
                self.admin_calls.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
        self.inner.invoke(cmd_id, input_frame)
    }
}

fn run_cli(tr: &dyn TeeTransport, args: &[&str]) -> Result<Value, String> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("tz-admin-cli");
    argv.extend_from_slice(args);
    let parsed = Cli::try_parse_from(&argv)
        .unwrap_or_else(|e| panic!("clap parse failed for {argv:?}: {e}"));
    execute(parsed.command, Some(tr))
}

fn init_default_board(dir: &Path, key_name: &str, log_h: u8, rng_seed: [u8; 32]) -> (CountingTransport, String, Value) {
    let key_path = dir.join(key_name);
    let key_info = generate_v25_admin_keyfile(&key_path, true, log_h, false).unwrap();
    let key_spec = key_info["admin_key_spec"].as_str().unwrap().to_string();
    let signer = format!("0:file:{}", key_path.display());
    let tr = CountingTransport::new(rng_seed);
    let init = run_cli(
        &tr,
        &[
            "v25-init", "--gvr", GVR_HEX, "--v25-admin-key", &key_spec,
            "--fee-recipient", FEE_RECIP, "--signer", &signer, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(init["boot_state"], "P5Sealed");
    let st = run_cli(&tr, &["v25-status", "--tee"]).unwrap();
    (tr, signer, st)
}

fn block_sign_req(slot_id: u8, leaf: u32, block_slot: u64, root_byte: u8) -> SignV25Request {
    SignV25Request {
        target: ValidatorTargetV25::Slot(slot_id),
        leaf_index: Some(leaf),
        duty: V25ConsensusDuty::BlockProposal {
            fork_info: ForkInfo {
                fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
                genesis_validators_root: GVR_BYTES,
            },
            header: BeaconBlockHeader {
                slot: block_slot,
                proposer_index: 0,
                parent_root: [0x11; 32],
                state_root: [0x22; 32],
                body_root: [root_byte; 32],
            },
        },
        upper_path: None,
    }
}

fn sign_and_verify_block(
    tr: &CountingTransport,
    pk_hex: &str,
    slot_id: u8,
    leaf: u32,
    block_slot: u64,
    root_byte: u8,
) {
    let pk_bytes = hex::decode(pk_hex.trim_start_matches("0x")).unwrap();
    let pk = LeanXmssV25PublicKey::try_from_slice(&pk_bytes).unwrap();
    let resp = tr
        .inner
        .with_engine(|e| e.handle_sign_v25(&block_sign_req(slot_id, leaf, block_slot, root_byte)))
        .unwrap();
    assert_eq!(resp.leaf_index, leaf);
    let msg: [u8; 40] = resp.signing_message.try_to_array().unwrap();
    xmss_v25::verify(&pk, &msg, &resp.signature).expect("real leanXMSS v0.25 verify");
}

struct FailOnWrite;
impl Write for FailOnWrite {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated stderr EPIPE"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailOnFlush {
    buf: Vec<u8>,
}
impl Write for FailOnFlush {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("simulated stderr flush I/O error"))
    }
}

#[test]
fn p1_2a_cli_freeze_rejects_disabled_target_slot_before_sending_export_smc() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, signer_arg, _) = init_default_board(tmp.path(), "admin_p12a.json", 4, [0x11; 32]);
    run_cli(
        &tr,
        &[
            "v25-generate", "--slot-id", "0", "--log-lifetime", "4",
            "--signer", &signer_arg, "--tee",
        ],
    )
    .unwrap();
    run_cli(&tr, &["v25-disable", "--slot-id", "0", "--signer", &signer_arg, "--tee"]).unwrap();

    let out_file = tmp.path().join("should_not_freeze.json");
    let out_str = out_file.to_string_lossy().to_string();
    let target_pk = encode_hex_0x(&SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes());
    tr.reset();
    let err = run_cli(
        &tr,
        &[
            "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
            "--target-device-pk", &target_pk, "--out", &out_str, "--signer", &signer_arg, "--tee",
        ],
    )
    .unwrap_err();
    assert!(
        err.contains("disabled") || err.contains("tombstoned"),
        "expected clear disabled-slot rejection, got: {err}"
    );
    assert_eq!(tr.export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tr.admin_calls.load(Ordering::SeqCst), 0);
    assert!(!out_file.exists());
    assert_eq!(run_cli(&tr, &["v25-status", "--tee"]).unwrap()["boot_state"], "P5Sealed");
}

#[test]
fn p1_2b_frozen_export_stderr_fallback_success_write_fail_and_flush_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("frozen.json");
    let sample_json = json!({
        "metadata": {
            "interchange_format_version": "6",
            "genesis_validators_root": GVR_HEX
        },
        "data": [{
            "pubkey": format!("0x{}", "22".repeat(40)),
            "used_leaf_ranges": [{"first": "0", "last": "2"}],
            "signed_blocks": [{"slot": "10"}],
            "signed_attestations": []
        }]
    })
    .to_string();

    // Case 1: File write fails, stderr write_all AND flush succeed.
    let mut ok_stderr = Vec::new();
    let err1 = persist_eip8559_export_output(
        &out_path, &sample_json, true, |_p, _d| Err("simulated disk ENOSPC".into()), &mut ok_stderr,
    )
    .unwrap_err();
    assert!(
        err1.contains("F3(RevokedTombstone)")
            && err1.contains("simulated disk ENOSPC")
            && err1.contains("flushed to stderr")
            && err1.contains(FROZEN_HANDOVER_STDERR_BEGIN)
            && err1.contains(FROZEN_HANDOVER_STDERR_END),
        "err1: {err1}"
    );
    let text = String::from_utf8(ok_stderr).unwrap();
    let s = text.find(FROZEN_HANDOVER_STDERR_BEGIN).unwrap() + FROZEN_HANDOVER_STDERR_BEGIN.len();
    let e = text.find(FROZEN_HANDOVER_STDERR_END).unwrap();
    let extracted = text[s..e].trim();
    assert_eq!(extracted, sample_json);
    assert!(parse_eip8559_v6_json(extracted).is_ok());

    // Case 2: DOUBLE FAILURE — file write fails AND stderr write_all fails.
    let mut bad_write = FailOnWrite;
    let err2 = persist_eip8559_export_output(
        &out_path, &sample_json, true, |_p, _d| Err("simulated disk EIO".into()), &mut bad_write,
    )
    .unwrap_err();
    assert!(
        err2.contains("F3(RevokedTombstone)")
            && err2.contains("simulated disk EIO")
            && err2.contains("simulated stderr EPIPE")
            && err2.contains("v25-emergency-recover"),
        "err2: {err2}"
    );

    // Case 3: DOUBLE FAILURE — file write fails, stderr write_all succeeds, flush fails.
    let mut bad_flush = FailOnFlush { buf: Vec::new() };
    let err3 = persist_eip8559_export_output(
        &out_path, &sample_json, true, |_p, _d| Err("simulated disk EROFS".into()), &mut bad_flush,
    )
    .unwrap_err();
    assert!(!bad_flush.buf.is_empty());
    assert!(
        err3.contains("F3(RevokedTombstone)")
            && err3.contains("simulated disk EROFS")
            && err3.contains("simulated stderr flush I/O error")
            && err3.contains("v25-emergency-recover"),
        "err3: {err3}"
    );

    // Public helper persist_eip8559_export_output_with_fallback surfaces double failure cleanly.
    let mut bad_write2 = FailOnWrite;
    let err4 = persist_eip8559_export_output_with_fallback(tmp.path(), &sample_json, true, &mut bad_write2)
        .unwrap_err();
    assert!(err4.contains("F3(RevokedTombstone)") && err4.contains("v25-emergency-recover"));
}

#[test]
fn p1_7_e2e_empty_board_default_v25_init_normal_handover_and_emergency_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let seed_path = tmp.path().join("validator_seed.hex");
    let vrf_path = tmp.path().join("validator_vrf.hex");
    write_private_file_atomic(&seed_path, encode_hex_0x(&[0x7E; 32]).as_bytes()).unwrap();
    write_private_file_atomic(&vrf_path, encode_hex_0x(&[0x7F; 32]).as_bytes()).unwrap();
    let seed_str = seed_path.to_string_lossy().to_string();
    let vrf_str = vrf_path.to_string_lossy().to_string();
    let zero_pk32 = encode_hex_0x(&[0u8; 32]);

    // --- Board A: default v25-init (--max-epoch 100000), import + unlock + sign leaf 1 + freeze ---
    let (tr_a, signer_a, st_a) = init_default_board(tmp.path(), "admin_a.json", 6, [0xA1; 32]);
    let dev_pk_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
    assert_ne!(dev_pk_a, zero_pk32);
    assert!(st_a["import_x25519_pk"].as_str().is_some());

    let imp_a = run_cli(
        &tr_a,
        &[
            "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
            "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--signer", &signer_a, "--tee",
        ],
    )
    .unwrap();
    let val_pk = imp_a["xmss_pk"].as_str().unwrap().to_string();
    run_cli(
        &tr_a,
        &[
            "v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:2",
            "--min-epoch", "0", "--max-epoch", "100000", "--min-block-slot", "10",
            "--min-source-epoch", "0", "--min-target-epoch", "1",
            "--confirm-dead-board-no-tombstone", "--signer", &signer_a, "--tee",
        ],
    )
    .unwrap();
    sign_and_verify_block(&tr_a, &val_pk, 0, 3, 32, 0x11);

    // --- Flow 1 setup: Init brand-new empty Board B first so Board A binds freeze to dev_pk_b ---
    let (tr_b, signer_b, st_b) = init_default_board(tmp.path(), "admin_b.json", 6, [0xB2; 32]);
    let dev_pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();
    assert_ne!(dev_pk_b, zero_pk32);
    assert_ne!(st_b["import_x25519_pk"].as_str().unwrap(), zero_pk32);
    assert_ne!(dev_pk_b, dev_pk_a);
    assert_eq!(
        tr_b.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().epoch_lease.max_epoch),
        100_000
    );

    let frozen_path = tmp.path().join("board_a_frozen.json");
    let frozen_str = frozen_path.to_string_lossy().to_string();
    let exp_a = run_cli(
        &tr_a,
        &[
            "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
            "--target-device-pk", &dev_pk_b, "--out", &frozen_str, "--signer", &signer_a, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(exp_a["frozen"], true);
    assert_eq!(exp_a["target_device_pk"], dev_pk_b);
    assert_eq!(run_cli(&tr_a, &["v25-status", "--tee"]).unwrap()["boot_state"], "F3");

    let imp_b = run_cli(
        &tr_b,
        &[
            "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
            "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--expected-source-device-pk", &dev_pk_a,
            "--signer", &signer_b, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(imp_b["handover_locked"], true);
    assert_eq!(imp_b["xmss_pk"], val_pk);

    let unlock_b = run_cli(
        &tr_b,
        &[
            "v25-import-eip8559", "--file", &frozen_str, "--require-tombstone",
            "--expected-source-device-pk", &dev_pk_a, "--signer", &signer_b, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(unlock_b["unlocked_handover_lock"], true);
    assert_eq!(unlock_b["verified_tombstone"], true);
    assert_eq!(unlock_b["handover_state"], "UnlockedByTombstone");
    assert_eq!(
        tr_b.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(0, 3, 33, 0x12))),
        Err(TaError::LeafReuseViolation)
    );
    sign_and_verify_block(&tr_b, &val_pk, 0, 4, 33, 0x13);

    // --- Flow 2: Brand-new empty Board C emergency recovery with DEFAULT v25-init params ---
    let (tr_c, signer_c, st_c) = init_default_board(tmp.path(), "admin_c.json", 6, [0xC3; 32]);
    assert_ne!(st_c["import_x25519_pk"].as_str().unwrap(), zero_pk32);
    assert_eq!(
        tr_c.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().epoch_lease.max_epoch),
        100_000
    );

    let imp_c = run_cli(
        &tr_c,
        &[
            "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
            "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--signer", &signer_c, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(imp_c["handover_locked"], true);

    // Board C MUST reject Board A->B's frozen bundle before emergency recovery!
    let err_c = run_cli(
        &tr_c,
        &[
            "v25-import-eip8559", "--file", &frozen_str, "--require-tombstone",
            "--signer", &signer_c, "--tee",
        ],
    )
    .unwrap_err();
    assert!(err_c.contains("target_device_pk mismatch"), "unexpected err: {err_c}");

    let rec_c = run_cli(
        &tr_c,
        &[
            "v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:7",
            "--min-epoch", "5", "--max-epoch", "100000", "--min-block-slot", "159",
            "--min-source-epoch", "3", "--min-target-epoch", "4",
            "--confirm-dead-board-no-tombstone", "--signer", &signer_c, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(rec_c["skipped_leaf_count"], 8);
    assert_eq!(rec_c["new_lease"]["min_epoch"], 5);
    assert_eq!(rec_c["new_lease"]["max_epoch"], 100_000);
    let st_c_post = run_cli(&tr_c, &["v25-status", "--tee"]).unwrap();
    assert_eq!(st_c_post["slots"][0]["handover_state"], "UnlockedByEmergencySkip");
    assert_eq!(
        tr_c.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(0, 7, 160, 0x20))),
        Err(TaError::LeafReuseViolation)
    );
    sign_and_verify_block(&tr_c, &val_pk, 0, 8, 160, 0x21);
    assert!(fs::metadata(&frozen_path).is_ok());
}
