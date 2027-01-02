#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 CLI freeze, stderr-fallback, Builder watermark, and empty-board E2E hardening tests.

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use common::{
    block_sign_req, dummy_targs, export_args, import_args, init_board_opts, init_default_board,
    run_cli, sign_and_verify_block, FailOnFlush, FailOnWrite, GVR_HEX,
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use tz_admin_cli::cli::Command;
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_codec::{
    parse_eip8559_v6_json, persist_eip8559_export_output,
    persist_eip8559_export_output_with_fallback, FROZEN_HANDOVER_STDERR_BEGIN,
    FROZEN_HANDOVER_STDERR_END,
};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_wire::TaError;

fn v6_doc(pk: &str, last: &str, blk: serde_json::Value, att: serde_json::Value) -> String {
    json!({
        "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
        "data": [{ "pubkey": pk, "used_leaf_ranges": [{"first": "0", "last": last}], "signed_blocks": blk, "signed_attestations": att }]
    })
    .to_string()
}

#[test]
fn p1_2_freeze_requires_out_prechecks_writability_and_falls_back_to_stderr() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth, signer, _) = init_board_opts(tmp.path(), "admin0.json", false, 4, [0xC1; 32], 500, true);
    run_cli(Some(&tr), &["v25-generate", "--slot-id", "0", "--log-lifetime", "4", "--erc8517-account", "0", "--signer", &signer, "--tee"]).unwrap();
    let target_pk = encode_hex_0x(&SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes());

    for (bad_out, needle) in [
        (None, "--out"), (Some(tmp.path().to_path_buf()), ""),
        (Some(tmp.path().join("no_such_subdir").join("frozen.json")), ""),
    ] {
        tr.reset();
        let err = execute(Command::V25ExportEip8559(export_args(Some(0), true, Some(target_pk.clone()), None, None, bad_out, &auth)), Some(&tr)).unwrap_err();
        if !needle.is_empty() { assert!(err.contains(needle), "unexpected err: {err}"); }
        assert_eq!(tr.total_calls.load(Ordering::SeqCst), 0);
    }

    let doomed_out = tmp.path().join("becomes_dir_after_freeze.json");
    *tr.sabotage_out_dir_after_export.lock().unwrap() = Some(doomed_out.clone());
    let post_err = execute(Command::V25ExportEip8559(export_args(Some(0), true, Some(target_pk), None, None, Some(doomed_out), &auth)), Some(&tr)).unwrap_err();
    assert!(post_err.contains("already frozen"), "unexpected err: {post_err}");
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!((st["boot_state"].as_str(), st["storage_fault"].as_str()), (Some("F3"), Some("RevokedTombstone")));
}

#[test]
fn p1_2b_frozen_export_stderr_fallback_success_write_fail_and_flush_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("frozen.json");
    let sample_json = v6_doc(&format!("0x{}", hex::encode([0x22u8; 40])), "2", json!([{"slot": "10"}]), json!([]));

    let mut ok_stderr = Vec::new();
    let err1 = persist_eip8559_export_output(&out_path, &sample_json, true, |_, _| Err("simulated disk ENOSPC".into()), &mut ok_stderr).unwrap_err();
    for n in ["F3(RevokedTombstone)", "simulated disk ENOSPC", "flushed to stderr", FROZEN_HANDOVER_STDERR_BEGIN, FROZEN_HANDOVER_STDERR_END] {
        assert!(err1.contains(n), "err1 missing {n}: {err1}");
    }
    let text = String::from_utf8(ok_stderr).unwrap();
    let extracted = text[text.find(FROZEN_HANDOVER_STDERR_BEGIN).unwrap() + FROZEN_HANDOVER_STDERR_BEGIN.len()..text.find(FROZEN_HANDOVER_STDERR_END).unwrap()].trim();
    assert_eq!(extracted, sample_json);
    assert!(parse_eip8559_v6_json(extracted).is_ok());

    let err2 = persist_eip8559_export_output(&out_path, &sample_json, true, |_, _| Err("simulated disk EIO".into()), &mut FailOnWrite).unwrap_err();
    let mut bad_flush = FailOnFlush { buf: Vec::new() };
    let err3 = persist_eip8559_export_output(&out_path, &sample_json, true, |_, _| Err("simulated disk EROFS".into()), &mut bad_flush).unwrap_err();
    assert!(!bad_flush.buf.is_empty());
    for (err, needles) in [
        (&err2, &["F3(RevokedTombstone)", "simulated disk EIO", "simulated stderr EPIPE", "v25-emergency-recover"][..]),
        (&err3, &["F3(RevokedTombstone)", "simulated disk EROFS", "simulated stderr flush I/O error", "v25-emergency-recover"]),
    ] {
        for n in needles { assert!(err.contains(n), "missing {n}: {err}"); }
    }
    let err4 = persist_eip8559_export_output_with_fallback(tmp.path(), &sample_json, true, &mut FailOnWrite).unwrap_err();
    assert!(err4.contains("F3(RevokedTombstone)") && err4.contains("v25-emergency-recover"));
}

#[test]
fn p1_6_cli_builder_watermarks_active_export_and_confirm_signer_stopped_gates() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth, signer, _) = init_board_opts(tmp.path(), "admin0.json", false, 4, [0xC1; 32], 500, true);
    let pk_v = run_cli(Some(&tr), &["v25-generate", "--slot-id", "0", "--log-lifetime", "4", "--role", "validator", "--erc8517-account", "0", "--signer", &signer, "--tee"]).unwrap()["xmss_pk"].as_str().unwrap().to_string();
    let pk_b = run_cli(Some(&tr), &["v25-generate", "--slot-id", "1", "--log-lifetime", "4", "--role", "builder", "--erc8517-account", "1", "--signer", &signer, "--tee"]).unwrap()["xmss_pk"].as_str().unwrap().to_string();

    tr.reset();
    assert!(execute(Command::V25ExportEip8559(export_args(Some(0), false, None, None, None, Some(tmp.path().join("active_v.json")), &auth)), Some(&tr)).is_err());
    assert_eq!(tr.export_calls.load(Ordering::SeqCst), 0);

    let write_doc = |name: &str, pk: &str, blk, att| -> PathBuf {
        let p = tmp.path().join(name);
        fs::write(&p, v6_doc(pk, "1", blk, att)).unwrap();
        p
    };
    let val_file = write_doc("val_merge.json", &pk_v, json!([{"slot": "10"}]), json!([]));
    tr.reset();
    let mut r_stop = import_args(val_file, Some(0), &auth);
    (r_stop.allow_unfrozen_merge, r_stop.require_tombstone) = (true, false);
    assert!(execute(Command::V25ImportEip8559(r_stop.clone()), Some(&tr)).unwrap_err().contains("--confirm-signer-stopped"));
    assert_eq!(tr.import_calls.load(Ordering::SeqCst), 0);
    r_stop.confirm_signer_stopped = true;
    assert_eq!(execute(Command::V25ImportEip8559(r_stop), Some(&tr)).unwrap()["slot_id"], 0);

    for (label, blk, att) in [("blk", json!([{"slot": "5"}]), json!([])), ("att", json!([]), json!([{"source_epoch": "0", "target_epoch": "1"}]))] {
        let p = write_doc(&format!("builder_bad_{label}.json"), &pk_b, blk, att);
        tr.reset();
        let mut r = import_args(p, Some(1), &auth);
        (r.allow_unfrozen_merge, r.require_tombstone, r.confirm_signer_stopped) = (true, false, true);
        assert!(execute(Command::V25ImportEip8559(r), Some(&tr)).unwrap_err().contains("Builder"));
        assert_eq!(tr.import_calls.load(Ordering::SeqCst), 0);
    }

    run_cli(Some(&tr), &["v25-disable", "--slot-id", "1", "--signer", &signer, "--tee"]).unwrap();
    let b_out = tmp.path().join("builder_stopped.json");
    execute(Command::V25ExportEip8559(export_args(Some(1), false, None, None, None, Some(b_out.clone()), &auth)), Some(&tr)).unwrap();
    let parsed_b = parse_eip8559_v6_json(&fs::read_to_string(&b_out).unwrap()).unwrap();
    assert!(parsed_b.entries[0].signed_blocks.is_empty() && parsed_b.entries[0].signed_attestations.is_empty());
}

#[test]
fn p1_2a_cli_freeze_rejects_disabled_target_slot_before_sending_export_smc() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, signer, _) = init_default_board(tmp.path(), "admin_p12a.json", 4, [0x11; 32]);
    run_cli(Some(&tr), &["v25-generate", "--slot-id", "0", "--log-lifetime", "4", "--signer", &signer, "--tee"]).unwrap();
    run_cli(Some(&tr), &["v25-disable", "--slot-id", "0", "--signer", &signer, "--tee"]).unwrap();

    let out_file = tmp.path().join("should_not_freeze.json");
    let out_str = out_file.to_string_lossy().to_string();
    let target_pk = encode_hex_0x(&SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes());
    tr.reset();
    let err = run_cli(Some(&tr), &["v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--target-device-pk", &target_pk, "--out", &out_str, "--signer", &signer, "--tee"]).unwrap_err();
    assert!((err.contains("disabled") || err.contains("tombstoned")) && !out_file.exists());
    assert_eq!((tr.export_calls.load(Ordering::SeqCst), tr.admin_calls.load(Ordering::SeqCst)), (0, 0));
    assert_eq!(run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap()["boot_state"], "P5Sealed");
}

#[test]
fn p1_7_e2e_empty_board_default_v25_init_normal_handover_and_emergency_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let (seed_path, vrf_path) = (tmp.path().join("validator_seed.hex"), tmp.path().join("validator_vrf.hex"));
    write_private_file_atomic(&seed_path, encode_hex_0x(&[0x7E; 32]).as_bytes()).unwrap();
    write_private_file_atomic(&vrf_path, encode_hex_0x(&[0x7F; 32]).as_bytes()).unwrap();
    let (seed_str, vrf_str, zero_pk32) = (seed_path.to_string_lossy().to_string(), vrf_path.to_string_lossy().to_string(), encode_hex_0x(&[0u8; 32]));

    let (tr_a, signer_a, st_a) = init_default_board(tmp.path(), "admin_a.json", 6, [0xA1; 32]);
    let dev_pk_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
    assert!(dev_pk_a != zero_pk32 && st_a["import_x25519_pk"].as_str().is_some());

    let val_pk = run_cli(Some(&tr_a), &["v25-import-validator", "--slot-id", "0", "--log-lifetime", "6", "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--signer", &signer_a, "--tee"]).unwrap()["xmss_pk"].as_str().unwrap().to_string();
    run_cli(Some(&tr_a), &["v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:2", "--min-epoch", "0", "--max-epoch", "100000", "--min-block-slot", "10", "--min-source-epoch", "0", "--min-target-epoch", "1", "--confirm-dead-board-no-tombstone", "--signer", &signer_a, "--tee"]).unwrap();
    sign_and_verify_block(&tr_a, &val_pk, 0, 3, 32, 0x11);

    // Flow 1: Board B normal tombstone handover.
    let (tr_b, signer_b, st_b) = init_default_board(tmp.path(), "admin_b.json", 6, [0xB2; 32]);
    let dev_pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();
    assert!(dev_pk_b != zero_pk32 && dev_pk_b != dev_pk_a && st_b["import_x25519_pk"].as_str().unwrap() != zero_pk32);
    assert_eq!(tr_b.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().epoch_lease.max_epoch), 100_000);

    let frozen_path = tmp.path().join("board_a_frozen.json");
    let frozen_str = frozen_path.to_string_lossy().to_string();
    let exp_a = run_cli(Some(&tr_a), &["v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--target-device-pk", &dev_pk_b, "--out", &frozen_str, "--signer", &signer_a, "--tee"]).unwrap();
    assert_eq!((exp_a["frozen"].as_bool(), exp_a["target_device_pk"].as_str()), (Some(true), Some(dev_pk_b.as_str())));
    assert_eq!(run_cli(Some(&tr_a), &["v25-status", "--tee"]).unwrap()["boot_state"], "F3");

    let imp_b = run_cli(Some(&tr_b), &["v25-import-validator", "--slot-id", "0", "--log-lifetime", "6", "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--expected-source-device-pk", &dev_pk_a, "--signer", &signer_b, "--tee"]).unwrap();
    assert_eq!((imp_b["handover_locked"].as_bool(), imp_b["xmss_pk"].as_str()), (Some(true), Some(val_pk.as_str())));
    let unlock_b = run_cli(Some(&tr_b), &["v25-import-eip8559", "--file", &frozen_str, "--require-tombstone", "--expected-source-device-pk", &dev_pk_a, "--signer", &signer_b, "--tee"]).unwrap();
    assert_eq!((unlock_b["unlocked_handover_lock"].as_bool(), unlock_b["verified_tombstone"].as_bool(), unlock_b["handover_state"].as_str()), (Some(true), Some(true), Some("UnlockedByTombstone")));
    assert_eq!(tr_b.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(0, 3, 33, 0x12))), Err(TaError::LeafReuseViolation));
    sign_and_verify_block(&tr_b, &val_pk, 0, 4, 33, 0x13);

    // Flow 2: Board C rejects A->B frozen bundle, then recovers via emergency skip.
    let (tr_c, signer_c, st_c) = init_default_board(tmp.path(), "admin_c.json", 6, [0xC3; 32]);
    assert_ne!(st_c["import_x25519_pk"].as_str().unwrap(), zero_pk32);
    assert_eq!(tr_c.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().epoch_lease.max_epoch), 100_000);
    assert_eq!(run_cli(Some(&tr_c), &["v25-import-validator", "--slot-id", "0", "--log-lifetime", "6", "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--signer", &signer_c, "--tee"]).unwrap()["handover_locked"], true);
    assert!(run_cli(Some(&tr_c), &["v25-import-eip8559", "--file", &frozen_str, "--require-tombstone", "--signer", &signer_c, "--tee"]).unwrap_err().contains("target_device_pk mismatch"));

    let rec_c = run_cli(Some(&tr_c), &["v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:7", "--min-epoch", "5", "--max-epoch", "100000", "--min-block-slot", "159", "--min-source-epoch", "3", "--min-target-epoch", "4", "--confirm-dead-board-no-tombstone", "--signer", &signer_c, "--tee"]).unwrap();
    assert_eq!((rec_c["skipped_leaf_count"].as_u64(), rec_c["new_lease"]["min_epoch"].as_u64(), rec_c["new_lease"]["max_epoch"].as_u64()), (Some(8), Some(5), Some(100_000)));
    assert_eq!(run_cli(Some(&tr_c), &["v25-status", "--tee"]).unwrap()["slots"][0]["handover_state"], "UnlockedByEmergencySkip");
    assert_eq!(tr_c.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(0, 7, 160, 0x20))), Err(TaError::LeafReuseViolation));
    sign_and_verify_block(&tr_c, &val_pk, 0, 8, 160, 0x21);
    assert!(fs::metadata(&frozen_path).is_ok());
}
