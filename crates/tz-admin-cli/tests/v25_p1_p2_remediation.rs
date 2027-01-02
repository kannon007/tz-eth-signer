#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Regression tests for M1 audit remediation in `tz-admin-cli` (P1-3, P1-4, P2-1, P2-2, P2-5).

mod common;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;

use common::{init_pq_board, run_cli, save_slot_seeds, FailOnWrite};
use serde_json::Value;
use tz_admin_cli::ceremony::load_signer_spec;
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::eip8559_v6_codec::persist_eip8559_export_output;
use tz_admin_cli::v25_admin_journal::{
    reserve_v25_admin_leaves_with_writer, ConfirmLeafJumps, PendingSignerLeaf, V25XmssJournalFile,
};
use tz_admin_cli::v25_admin_signer::{
    generate_v25_admin_keyfile, sign_v25_admin_action_confirmed, v25_journal_path,
};
use tz_admin_cli::v25_witness_builder::{read_tzr5_header, Tzr5Header, TZR5_HEADER_LEN};
use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS};
use tz_signer_core::SignerEngine;
use tz_signer_http::transport::InProcessTransport;
use tz_signer_wire::pq_v25::AdminActionV25;
use tz_signer_wire::pq_v25_ext::DisableValidatorV25;
use tz_signer_wire::{decode_frame, AdminCommandEnvelopeV25, NetworkClass};
use tz_test_support::{DeterministicTestRng, TestMonotonicClock};

#[test]
fn p1_3_multisigner_atomic_jump_precheck_leaves_all_journals_untouched_on_later_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir0, dir1) = (tmp.path().join("signer0"), tmp.path().join("signer1"));
    fs::create_dir_all(&dir0).unwrap();
    fs::create_dir_all(&dir1).unwrap();
    let (k0, k1) = (dir0.join("adm0.json"), dir1.join("adm1.json"));
    generate_v25_admin_keyfile(&k0, true, 6, false).unwrap();
    generate_v25_admin_keyfile(&k1, true, 6, false).unwrap();
    let signers = vec![
        load_signer_spec(&format!("0:file:{}", k0.display())).unwrap(),
        load_signer_spec(&format!("1:file:{}", k1.display())).unwrap(),
    ];
    let (dev_pk, init_id, gvr) = ([0x11; 32], [0x22; 32], [0x4b; 32]);
    let action = AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 });
    let sign = |nonce, ta: &[Option<u32>], conf: &[String]| {
        sign_v25_admin_action_confirmed(&dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, nonce, ta, conf, &action, &signers)
    };

    sign(1, &[None, None], &[]).unwrap();
    let (j0_p, j1_p) = (v25_journal_path(&dir0), v25_journal_path(&dir1));
    let (j0_b, j1_b) = (fs::read_to_string(&j0_p).unwrap(), fs::read_to_string(&j1_p).unwrap());

    for (ta, conf, needle) in [
        ([Some(0), Some(7)], vec![], "--confirm-xmss-leaf-jump 1:8"),
        ([Some(0), Some(7)], vec!["8".into()], "ambiguous"),
        ([Some(6), Some(8)], vec!["0:7".into()], ""),
    ] {
        let err = sign(2, &ta, &conf).unwrap_err();
        if !needle.is_empty() { assert!(err.contains(needle), "unexpected err: {err}"); }
        assert_eq!((fs::read_to_string(&j0_p).unwrap(), fs::read_to_string(&j1_p).unwrap()), (j0_b.clone(), j1_b.clone()));
    }

    let frame = sign(2, &[Some(6), Some(8)], &["0:7".into(), "1:9".into()]).unwrap();
    let env: AdminCommandEnvelopeV25 = decode_frame(&frame).unwrap();
    assert_eq!(
        (env.signatures[0].xmss_sig.as_ref().unwrap().try_leaf_index_be().unwrap(),
         env.signatures[1].xmss_sig.as_ref().unwrap().try_leaf_index_be().unwrap()),
        (7, 9)
    );
}

#[test]
fn p1_4_tzr5_interrupted_tail_bad_header_ahead_cursor_and_post_promotion_rebuild() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, _, signer, _) = init_pq_board(tmp.path(), "adm_tzr5.json", [0x55; 32]);
    run_cli(Some(&tr), &["v25-generate", "--slot-id", "0", "--log-lifetime", "32", "--signer", &signer, "--tee"]).unwrap();

    let roots_path = tmp.path().join("slot0.tzr5");
    let roots_s = roots_path.to_string_lossy().to_string();
    run_cli(Some(&tr), &["v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s, "--batch-size", "4", "--max-batches", "1", "--tee"]).unwrap();
    let hdr = read_tzr5_header(&roots_path).unwrap();
    assert_eq!(hdr.completed_subtrees, 1);

    // 1. Interrupted append auto-recovers by truncating tail and advancing to subtree 2.
    OpenOptions::new().append(true).open(&roots_path).unwrap().write_all(&[0xEE; 13]).unwrap();
    let rec = run_cli(Some(&tr), &["v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s, "--batch-size", "4", "--max-batches", "1", "--tee"]).unwrap();
    assert_eq!((rec["recovered_trailing_bytes"].as_u64(), rec["completed_subtrees"].as_u64(), read_tzr5_header(&roots_path).unwrap().completed_subtrees), (Some(13), Some(2), 2));

    // 2-4. Table-driven .tzr5 negative cases: corrupt header, ahead cursor, truncated prefix.
    let valid_bytes = fs::read(&roots_path).unwrap();
    let mut bad_hdr = valid_bytes.clone();
    bad_hdr[10] ^= 0xFF;
    let mut ahead = Vec::from(Tzr5Header { completed_subtrees: 3, ..hdr }.encode());
    ahead.extend_from_slice(&[0xAB; 60]);
    for (name, bytes, needle) in [
        ("bad_hdr.tzr5", bad_hdr, "checksum"),
        ("ahead.tzr5", ahead, "ahead of TA cursor"),
        ("short.tzr5", valid_bytes[..TZR5_HEADER_LEN + 10].to_vec(), "truncated"),
    ] {
        let p = tmp.path().join(name);
        fs::write(&p, &bytes).unwrap();
        let ps = p.to_string_lossy().to_string();
        let err = run_cli(Some(&tr), &["v25-finalize-tree", "--slot-id", "0", "--roots-file", &ps, "--batch-size", "4", "--max-batches", "1", "--tee"]).unwrap_err();
        assert!(err.contains(needle), "{name}: expected '{needle}' in '{err}'");
    }

    // 5. Post-promotion read-only rebuild on promoted b=32 slot.
    let orig_subtrees = valid_bytes[TZR5_HEADER_LEN..].to_vec();
    let raw_cer = tr.inner.with_engine(|e| {
        e.storage().snapshot_raw(V5_OBJ_CEREMONY_A).or_else(|| e.storage().snapshot_raw(V5_OBJ_CEREMONY_B)).unwrap()
    });
    let mut cer = V25ProductionCeremony::decode(&raw_cer).unwrap();
    cer.next_chunk = V25_PRODUCTION_CHUNKS;
    cer.next_subchunk = 0;
    cer.final_root = Some([0x33; 20]);
    if let Some(ref mut v) = cer.vrf { v.next_batch = 1 << 22; v.final_root = Some([0x77; 40]); }
    cer.gen += 1;
    let enc_cer = cer.encode().unwrap();
    let st_clone = tr.inner.with_engine(|e| {
        let mut s = e.storage().clone();
        s.overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_cer.clone()));
        s.overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_cer));
        s
    });
    let tr_prom = InProcessTransport::new(SignerEngine::open(st_clone, DeterministicTestRng::new([0x56; 32]), TestMonotonicClock::new(100_000)).unwrap());
    run_cli(Some(&tr_prom), &["v25-promote", "--slot-id", "0", "--signer", &signer, "--tee"]).unwrap();

    let rebuilt = tmp.path().join("rebuilt_after_promote.tzr5");
    let rebuilt_s = rebuilt.to_string_lossy().to_string();
    let reb = run_cli(Some(&tr_prom), &["v25-finalize-tree", "--slot-id", "0", "--roots-file", &rebuilt_s, "--end-subchunk", "8", "--tee"]).unwrap();
    assert_eq!((reb["promoted_rebuild"].as_bool(), reb["backfilled_subtrees"].as_u64(), reb["completed_subtrees"].as_u64()), (Some(true), Some(2), Some(2)));
    assert_eq!(&fs::read(&rebuilt).unwrap()[TZR5_HEADER_LEN..], orig_subtrees.as_slice());
}

#[test]
fn p2_1_all_slots_precheck_zero_smc_on_last_slot_mismatch_and_p2_2_reexport_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, _, signer_a, st_a) = init_pq_board(tmp.path(), "adm_a.json", [0x61; 32]);
    let (tr_b, _, signer_b, st_b) = init_pq_board(tmp.path(), "adm_b.json", [0x62; 32]);
    let (dev_a, dev_b) = (st_a["device_attest_pk"].as_str().unwrap().to_string(), st_b["device_attest_pk"].as_str().unwrap().to_string());

    for sid in ["0", "1"] {
        run_cli(Some(&tr_a), &["v25-generate", "--slot-id", sid, "--log-lifetime", "6", "--signer", &signer_a, "--tee"]).unwrap();
    }
    let seeds: Vec<_> = (0..2u8).map(|sid| save_slot_seeds(&tr_a, tmp.path(), sid)).collect();

    // Freeze Board A + verify P2-2 double-failure message prioritizes --reexport-frozen before v25-emergency-recover.
    let frozen_out = tmp.path().join("frozen_a.json");
    let frozen_s = frozen_out.to_string_lossy().to_string();
    run_cli(Some(&tr_a), &["v25-export-eip8559", "--freeze-for-handover", "--target-device-pk", &dev_b, "--out", &frozen_s, "--signer", &signer_a, "--tee"]).unwrap();

    let dbl_err = persist_eip8559_export_output(&frozen_out, "{}", true, |_p, _d| Err("simulated ENOSPC".into()), &mut FailOnWrite).unwrap_err();
    assert!(dbl_err.find("--reexport-frozen").unwrap() < dbl_err.find("v25-emergency-recover").unwrap(), "{dbl_err}");

    let recovered = tmp.path().join("recovered_reexport.json");
    let recovered_s = recovered.to_string_lossy().to_string();
    let w_before = tr_a.inner.with_engine(|e| e.storage().raw_write_counter);
    run_cli(Some(&tr_a), &["v25-export-eip8559", "--reexport-frozen", "--out", &recovered_s, "--tee"]).unwrap();
    assert_eq!(tr_a.inner.with_engine(|e| e.storage().raw_write_counter), w_before);
    assert_eq!(fs::read_to_string(&recovered).unwrap(), fs::read_to_string(&frozen_out).unwrap());

    // P2-1: Missing slot 1 -> --all-slots rejects with 0 import SMCs.
    let imp_slot = |sid: &str, idx: usize| {
        let (sp, vp) = (&seeds[idx].0.to_string_lossy().to_string(), &seeds[idx].1.as_ref().unwrap().to_string_lossy().to_string());
        run_cli(Some(&tr_b), &[
            "v25-import-validator", "--slot-id", sid, "--log-lifetime", "6",
            "--expected-source-device-pk", &dev_a, "--xmss-seed-file", sp, "--vrf-seed-file", vp,
            "--signer", &signer_b, "--tee",
        ]).unwrap();
    };
    imp_slot("0", 0);
    tr_b.reset();
    let err_missing = run_cli(Some(&tr_b), &["v25-import-eip8559", "--file", &recovered_s, "--all-slots", "--require-tombstone", "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee"]).unwrap_err();
    assert!(err_missing.contains("0 slots committed") && tr_b.import_calls.load(Ordering::SeqCst) == 0);

    // Unsorted frozen pubkeys also fails with 0 import SMCs.
    imp_slot("1", 1);
    let mut rev_doc: Value = serde_json::from_str(&fs::read_to_string(&recovered).unwrap()).unwrap();
    rev_doc["data"].as_array_mut().unwrap().reverse();
    let rev_path = tmp.path().join("reversed.json");
    fs::write(&rev_path, serde_json::to_string_pretty(&rev_doc).unwrap()).unwrap();
    let rev_s = rev_path.to_string_lossy().to_string();
    assert!(run_cli(Some(&tr_b), &["v25-import-eip8559", "--file", &rev_s, "--all-slots", "--require-tombstone", "--signer", &signer_b, "--tee"]).unwrap_err().contains("strictly ascending"));
    assert_eq!(tr_b.import_calls.load(Ordering::SeqCst), 0);

    // Mid-batch transport drop on 2nd slot -> partial-completion guidance, then clean resume.
    tr_b.fail_import_on_call.store(2, Ordering::SeqCst);
    let err_mid = run_cli(Some(&tr_b), &["v25-import-eip8559", "--file", &recovered_s, "--all-slots", "--require-tombstone", "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee"]).unwrap_err();
    assert!(err_mid.contains("partially completed") && err_mid.contains("--slot-id"));

    tr_b.fail_import_on_call.store(0, Ordering::SeqCst);
    let resumed = run_cli(Some(&tr_b), &[
        "v25-import-eip8559", "--file", &recovered_s, "--all-slots", "--require-tombstone",
        "--confirm-signer-stopped", "--expect-all-locked-unlocked",
        "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee",
    ]).unwrap();
    assert_eq!(resumed["imported_count"], 2);
}

#[test]
fn p2_5_mid_persist_second_dir_failure_partial_commit_and_ta_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir0, dir1) = (tmp.path().join("a_admin0"), tmp.path().join("b_admin1"));
    fs::create_dir_all(&dir0).unwrap();
    fs::create_dir_all(&dir1).unwrap();
    let (gvr, pk0, pk1) = ([0x4bu8; 32], hex::encode([0xA0u8; 40]), hex::encode([0xB1u8; 40]));
    let mk = |ta0, ta1, msg: &'static [u8; 40]| [
        PendingSignerLeaf { signer_index: 0, key_dir: dir0.clone(), xmss_pk_hex: pk0.clone(), log_lifetime: 6, ta_last_leaf: ta0, message: msg },
        PendingSignerLeaf { signer_index: 1, key_dir: dir1.clone(), xmss_pk_hex: pk1.clone(), log_lifetime: 6, ta_last_leaf: ta1, message: msg },
    ];
    static MSG1: [u8; 40] = [0x11; 40];
    static MSG2: [u8; 40] = [0x22; 40];
    static MSG3: [u8; 40] = [0x33; 40];

    let mut writes = 0usize;
    let err = reserve_v25_admin_leaves_with_writer(
        &mk(None, None, &MSG1), &gvr, 1, &ConfirmLeafJumps::default(),
        |path: &Path, bytes: &[u8]| {
            writes += 1;
            if writes == 2 { return Err("simulated EIO on 2nd journal dir".into()); }
            write_private_file_atomic(path, bytes)
        },
    ).unwrap_err();
    assert!(err.contains("simulated EIO"));
    let j0: V25XmssJournalFile = serde_json::from_str(&fs::read_to_string(v25_journal_path(&dir0)).unwrap()).unwrap();
    assert_eq!(j0.entries[&pk0].last_used_leaf, Some(0));
    assert!(!v25_journal_path(&dir1).exists());

    let res1 = reserve_v25_admin_leaves_with_writer(&mk(None, None, &MSG2), &gvr, 1, &ConfirmLeafJumps::default(), write_private_file_atomic).unwrap();
    assert_eq!((res1[&0], res1[&1]), (1, 0));
    let res2 = reserve_v25_admin_leaves_with_writer(&mk(Some(3), Some(3), &MSG3), &gvr, 1, &ConfirmLeafJumps::default(), write_private_file_atomic).unwrap();
    assert_eq!((res2[&0], res2[&1]), (4, 4));
}
