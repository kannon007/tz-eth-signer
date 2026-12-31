#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Regression tests for M1 audit remediation in `tz-admin-cli`:
//! - P1-3: Multi-signer atomic jump pre-check (if signer #2 rejects, signer #1 journal is byte-for-byte
//!   untouched and 0 signatures are produced; per-signer `--confirm-xmss-leaf-jump idx:leaf` succeeds).
//! - P1-4: `.tzr5` truncated-tail auto-recovery, bad header / truncated prefix / ahead-cursor rejection,
//!   and post-promotion read-only `.tzr5` rebuild on promoted `b=32` slot.
//! - P2-1: `--all-slots` full pre-check rejects missing last-slot mapping, unsorted frozen pubkeys,
//!   or mismatched shared fields with 0 `CMD_EIP8559_IMPORT_V25` SMCs, and mid-batch failure emits
//!   explicit partial-resume guidance.
//! - P2-2: Double-failure freeze persistence error prioritizes `--reexport-frozen` BEFORE
//!   `v25-emergency-recover`, and read-only `--reexport-frozen` recovers the bundle to unlock Board B.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use clap::Parser;
use serde_json::Value;
use tz_admin_cli::ceremony::load_signer_spec;
use tz_admin_cli::cli::Cli;
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_json::persist_eip8559_export_output;
use tz_admin_cli::v25_admin_signer::{
    generate_v25_admin_keyfile, sign_v25_admin_action_confirmed, v25_journal_path,
};
use tz_admin_cli::v25_witness_builder::{read_tzr5_header, Tzr5Header, TZR5_HEADER_LEN};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
use tz_signer_wire::pq_v25::AdminActionV25;
use tz_signer_wire::pq_v25_ext::DisableValidatorV25;
use tz_signer_wire::{decode_frame, AdminCommandEnvelopeV25, NetworkClass, CMD_EIP8559_IMPORT_V25};

const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
const FEE_RECIP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn run_cli(tr: Option<&dyn TeeTransport>, args: &[&str]) -> Result<Value, String> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("tz-admin-cli");
    argv.extend_from_slice(args);
    let parsed = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("clap failed {argv:?}: {e}"));
    execute(parsed.command, tr)
}

struct FailOnWrite;
impl Write for FailOnWrite {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated EPIPE"))
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

struct ImportCountingTransport {
    inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    import_calls: AtomicUsize,
    fail_import_on_call: AtomicUsize, // 0 = never fail, N = fail on Nth import call
}

impl ImportCountingTransport {
    fn new(rng: [u8; 32]) -> Self {
        let eng = SignerEngine::open(
            MemoryStorage::new(), DeterministicTestRng::new(rng), TestMonotonicClock::new(100_000),
        ).unwrap();
        Self {
            inner: InProcessTransport::new(eng),
            import_calls: AtomicUsize::new(0),
            fail_import_on_call: AtomicUsize::new(0),
        }
    }
}

impl TeeTransport for ImportCountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        if cmd_id == CMD_EIP8559_IMPORT_V25 {
            let n = self.import_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_at = self.fail_import_on_call.load(Ordering::SeqCst);
            if fail_at != 0 && n == fail_at {
                return Err(TeeError("simulated transport drop on 2nd slot".into()));
            }
        }
        self.inner.invoke(cmd_id, input_frame)
    }
}

fn init_board(dir: &Path, key_name: &str, rng: [u8; 32]) -> (ImportCountingTransport, String, Value) {
    let kpath = dir.join(key_name);
    let kinfo = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
    let kspec = kinfo["admin_key_spec"].as_str().unwrap().to_string();
    let signer = format!("0:file:{}", kpath.display());
    let tr = ImportCountingTransport::new(rng);
    run_cli(Some(&tr), &[
        "v25-init", "--gvr", GVR_HEX, "--v25-admin-key", &kspec,
        "--fee-recipient", FEE_RECIP, "--signer", &signer, "--tee",
    ]).unwrap();
    let st = run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap();
    (tr, signer, st)
}

#[test]
fn p1_3_multisigner_atomic_jump_precheck_leaves_all_journals_untouched_on_later_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let dir0 = tmp.path().join("signer0");
    let dir1 = tmp.path().join("signer1");
    fs::create_dir_all(&dir0).unwrap();
    fs::create_dir_all(&dir1).unwrap();
    let k0 = dir0.join("adm0.json");
    let k1 = dir1.join("adm1.json");
    generate_v25_admin_keyfile(&k0, true, 6, false).unwrap();
    generate_v25_admin_keyfile(&k1, true, 6, false).unwrap();
    let s0 = load_signer_spec(&format!("0:file:{}", k0.display())).unwrap();
    let s1 = load_signer_spec(&format!("1:file:{}", k1.display())).unwrap();
    let signers = vec![s0, s1];

    let (dev_pk, init_id, gvr) = ([0x11; 32], [0x22; 32], [0x4b; 32]);
    let action = AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 });

    // Initial leaf 0 for both signers succeeds.
    sign_v25_admin_action_confirmed(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 1, &[None, None], &[], &action, &signers,
    ).unwrap();
    let j0_path = v25_journal_path(&dir0);
    let j1_path = v25_journal_path(&dir1);
    let j0_before = fs::read_to_string(&j0_path).unwrap();
    let j1_before = fs::read_to_string(&j1_path).unwrap();

    // Signer 0 has NO jump (ta_last=0 -> ta_next=1 == local_next=1), but Signer 1 jumps to ta_next=8 (> 1+4)!
    // Pre-check MUST reject BEFORE touching Signer 0's journal or Signer 1's journal!
    let err = sign_v25_admin_action_confirmed(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(0), Some(7)], &[], &action, &signers,
    ).unwrap_err();
    assert!(err.contains("--confirm-xmss-leaf-jump 1:8"), "unexpected err: {err}");
    assert_eq!(fs::read_to_string(&j0_path).unwrap(), j0_before, "signer 0 journal must stay untouched");
    assert_eq!(fs::read_to_string(&j1_path).unwrap(), j1_before, "signer 1 journal must stay untouched");

    // Unqualified single confirmation ("8") is rejected as ambiguous for 2 PQ signers.
    let ambig = sign_v25_admin_action_confirmed(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(0), Some(7)], &["8".into()], &action, &signers,
    ).unwrap_err();
    assert!(ambig.contains("ambiguous"), "unexpected err: {ambig}");
    assert_eq!(fs::read_to_string(&j0_path).unwrap(), j0_before);

    // Both signers jump (0 -> ta_next=7, 1 -> ta_next=9): confirming only 0:7 rejects with BOTH journals untouched!
    assert!(sign_v25_admin_action_confirmed(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(6), Some(8)], &["0:7".into()], &action, &signers,
    ).is_err());
    assert_eq!(fs::read_to_string(&j0_path).unwrap(), j0_before);
    assert_eq!(fs::read_to_string(&j1_path).unwrap(), j1_before);

    // Confirming BOTH signers via repeatable per-signer mapping ("0:7", "1:9") succeeds!
    let frame = sign_v25_admin_action_confirmed(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(6), Some(8)],
        &["0:7".into(), "1:9".into()], &action, &signers,
    ).unwrap();
    let env: AdminCommandEnvelopeV25 = decode_frame(&frame).unwrap();
    assert_eq!(env.signatures[0].xmss_sig.as_ref().unwrap().try_leaf_index_be().unwrap(), 7);
    assert_eq!(env.signatures[1].xmss_sig.as_ref().unwrap().try_leaf_index_be().unwrap(), 9);
}

#[test]
fn p1_4_tzr5_interrupted_tail_bad_header_ahead_cursor_and_post_promotion_rebuild() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, signer, _) = init_board(tmp.path(), "adm_tzr5.json", [0x55; 32]);
    run_cli(Some(&tr), &[
        "v25-generate", "--slot-id", "0", "--log-lifetime", "32", "--signer", &signer, "--tee",
    ]).unwrap();

    let roots_path = tmp.path().join("slot0.tzr5");
    let roots_s = roots_path.to_string_lossy().to_string();
    run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s,
        "--batch-size", "4", "--max-batches", "1", "--tee",
    ]).unwrap();
    let hdr = read_tzr5_header(&roots_path).unwrap();
    assert_eq!(hdr.completed_subtrees, 1);

    // 1. Interrupted append (trailing 13 uncommitted bytes after valid header prefix):
    //    auto-recovers by truncating tail cleanly and advances to subtree 2!
    {
        let mut f = OpenOptions::new().append(true).open(&roots_path).unwrap();
        f.write_all(&[0xEE; 13]).unwrap();
    }
    let rec = run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s,
        "--batch-size", "4", "--max-batches", "1", "--tee",
    ]).unwrap();
    assert_eq!(rec["recovered_trailing_bytes"], 13);
    assert_eq!(rec["completed_subtrees"], 2);
    assert_eq!(read_tzr5_header(&roots_path).unwrap().completed_subtrees, 2);

    // 2. Corrupt header checksum rejected!
    let bad_hdr_path = tmp.path().join("bad_hdr.tzr5");
    let mut bad_bytes = fs::read(&roots_path).unwrap();
    bad_bytes[10] ^= 0xFF;
    fs::write(&bad_hdr_path, &bad_bytes).unwrap();
    let bad_hdr_s = bad_hdr_path.to_string_lossy().to_string();
    let err_hdr = run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &bad_hdr_s,
        "--batch-size", "4", "--max-batches", "1", "--tee",
    ]).unwrap_err();
    assert!(err_hdr.contains("checksum"), "unexpected err: {err_hdr}");

    // 3. Ahead cursor (.tzr5 claims 3 subtrees while TA is at 2) rejected!
    let ahead_path = tmp.path().join("ahead.tzr5");
    let ahead_hdr = Tzr5Header { completed_subtrees: 3, ..hdr };
    let mut ahead_bytes = Vec::from(ahead_hdr.encode());
    ahead_bytes.extend_from_slice(&[0xAB; 60]);
    fs::write(&ahead_path, &ahead_bytes).unwrap();
    let ahead_s = ahead_path.to_string_lossy().to_string();
    let err_ahead = run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &ahead_s,
        "--batch-size", "4", "--max-batches", "1", "--tee",
    ]).unwrap_err();
    assert!(err_ahead.contains("ahead of TA cursor"), "unexpected err: {err_ahead}");

    // 4. Truncated committed prefix rejected!
    let short_path = tmp.path().join("short.tzr5");
    fs::write(&short_path, &fs::read(&roots_path).unwrap()[..TZR5_HEADER_LEN + 10]).unwrap();
    let short_s = short_path.to_string_lossy().to_string();
    let err_short = run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &short_s,
        "--batch-size", "4", "--max-batches", "1", "--tee",
    ]).unwrap_err();
    assert!(err_short.contains("truncated"), "unexpected err: {err_short}");

    // 5. Post-promotion read-only rebuild/backfill on promoted b=32 slot!
    let orig_subtrees = fs::read(&roots_path).unwrap()[TZR5_HEADER_LEN..].to_vec();
    let raw_cer = tr.inner.with_engine(|e| {
        e.storage().snapshot_raw(V5_OBJ_CEREMONY_A)
            .or_else(|| e.storage().snapshot_raw(V5_OBJ_CEREMONY_B)).unwrap()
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
    let tr_prom = InProcessTransport::new(
        SignerEngine::open(st_clone, DeterministicTestRng::new([0x56; 32]), TestMonotonicClock::new(100_000)).unwrap(),
    );
    run_cli(Some(&tr_prom), &["v25-promote", "--slot-id", "0", "--signer", &signer, "--tee"]).unwrap();

    let rebuilt = tmp.path().join("rebuilt_after_promote.tzr5");
    let rebuilt_s = rebuilt.to_string_lossy().to_string();
    let reb = run_cli(Some(&tr_prom), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &rebuilt_s,
        "--end-subchunk", "8", "--tee",
    ]).unwrap();
    assert_eq!(reb["promoted_rebuild"], true);
    assert_eq!(reb["backfilled_subtrees"], 2);
    assert_eq!(reb["completed_subtrees"], 2);
    assert_eq!(&fs::read(&rebuilt).unwrap()[TZR5_HEADER_LEN..], orig_subtrees.as_slice());
}

#[test]
fn p2_1_all_slots_precheck_zero_smc_on_last_slot_mismatch_and_p2_2_reexport_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, signer_a, st_a) = init_board(tmp.path(), "adm_a.json", [0x61; 32]);
    let (tr_b, signer_b, st_b) = init_board(tmp.path(), "adm_b.json", [0x62; 32]);
    let dev_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
    let dev_b = st_b["device_attest_pk"].as_str().unwrap().to_string();

    // Provision 2 slots on Board A, save seeds.
    for sid in ["0", "1"] {
        run_cli(Some(&tr_a), &[
            "v25-generate", "--slot-id", sid, "--log-lifetime", "6",
            "--signer", &signer_a, "--tee",
        ]).unwrap();
    }
    let mut seeds = Vec::new();
    tr_a.inner.with_engine(|e| {
        let v = e.v5_store().vault.as_ref().unwrap();
        for sid in 0..2u8 {
            let s = v.slot(sid).unwrap();
            let sp = tmp.path().join(format!("s{sid}.hex"));
            let vp = tmp.path().join(format!("v{sid}.hex"));
            write_private_file_atomic(&sp, encode_hex_0x(&s.xmss_seed.unwrap()).as_bytes()).unwrap();
            write_private_file_atomic(&vp, encode_hex_0x(&s.vrf_seed.unwrap()).as_bytes()).unwrap();
            seeds.push((sp, vp));
        }
    });

    // Freeze Board A -> verify P2-2 double-failure message prioritizes --reexport-frozen BEFORE v25-emergency-recover!
    let frozen_out = tmp.path().join("frozen_a.json");
    let frozen_s = frozen_out.to_string_lossy().to_string();
    run_cli(Some(&tr_a), &[
        "v25-export-eip8559", "--freeze-for-handover", "--target-device-pk", &dev_b,
        "--out", &frozen_s, "--signer", &signer_a, "--tee",
    ]).unwrap();

    let mut bad_stderr = FailOnWrite;
    let dbl_err = persist_eip8559_export_output(
        &frozen_out, "{}", true, |_p, _d| Err("simulated ENOSPC".into()), &mut bad_stderr,
    ).unwrap_err();
    let reexport_pos = dbl_err.find("--reexport-frozen").expect("must mention --reexport-frozen");
    let emerg_pos = dbl_err.find("v25-emergency-recover").expect("must mention v25-emergency-recover");
    assert!(reexport_pos < emerg_pos, "--reexport-frozen must be prioritized before emergency recover: {dbl_err}");

    // Recover read-only via --reexport-frozen (0 signers, 0 RPMB writes)!
    let recovered = tmp.path().join("recovered_reexport.json");
    let recovered_s = recovered.to_string_lossy().to_string();
    let w_before = tr_a.inner.with_engine(|e| e.storage().raw_write_counter);
    run_cli(Some(&tr_a), &[
        "v25-export-eip8559", "--reexport-frozen", "--out", &recovered_s, "--tee",
    ]).unwrap();
    assert_eq!(tr_a.inner.with_engine(|e| e.storage().raw_write_counter), w_before);
    assert_eq!(fs::read_to_string(&recovered).unwrap(), fs::read_to_string(&frozen_out).unwrap());

    // P2-1: Import ONLY slot 0 onto Board B (slot 1 missing!) -> `--all-slots` MUST fail pre-check
    // with 0 CMD_EIP8559_IMPORT_V25 SMCs so slot 0 is NOT partially committed!
    let (s0_s, v0_s) = (seeds[0].0.to_string_lossy().to_string(), seeds[0].1.to_string_lossy().to_string());
    run_cli(Some(&tr_b), &[
        "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
        "--expected-source-device-pk", &dev_a, "--xmss-seed-file", &s0_s, "--vrf-seed-file", &v0_s,
        "--signer", &signer_b, "--tee",
    ]).unwrap();
    tr_b.import_calls.store(0, Ordering::SeqCst);
    let err_missing = run_cli(Some(&tr_b), &[
        "v25-import-eip8559", "--file", &recovered_s, "--all-slots", "--require-tombstone",
        "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee",
    ]).unwrap_err();
    assert!(err_missing.contains("0 slots committed"), "unexpected err: {err_missing}");
    assert_eq!(tr_b.import_calls.load(Ordering::SeqCst), 0, "pre-check must issue 0 import SMCs");

    // Import slot 1 too, then verify unsorted frozen data[] also fails with 0 import SMCs.
    let (s1_s, v1_s) = (seeds[1].0.to_string_lossy().to_string(), seeds[1].1.to_string_lossy().to_string());
    run_cli(Some(&tr_b), &[
        "v25-import-validator", "--slot-id", "1", "--log-lifetime", "6",
        "--expected-source-device-pk", &dev_a, "--xmss-seed-file", &s1_s, "--vrf-seed-file", &v1_s,
        "--signer", &signer_b, "--tee",
    ]).unwrap();
    let mut reversed_doc: Value = serde_json::from_str(&fs::read_to_string(&recovered).unwrap()).unwrap();
    reversed_doc["data"].as_array_mut().unwrap().reverse();
    let rev_path = tmp.path().join("reversed.json");
    fs::write(&rev_path, serde_json::to_string_pretty(&reversed_doc).unwrap()).unwrap();
    let rev_s = rev_path.to_string_lossy().to_string();
    let err_order = run_cli(Some(&tr_b), &[
        "v25-import-eip8559", "--file", &rev_s, "--all-slots", "--require-tombstone",
        "--signer", &signer_b, "--tee",
    ]).unwrap_err();
    assert!(err_order.contains("strictly ascending"), "unexpected err: {err_order}");
    assert_eq!(tr_b.import_calls.load(Ordering::SeqCst), 0);

    // Mid-batch transport drop on 2nd slot emits explicit partial-completion resume guidance,
    // and resuming with `--all-slots --confirm-signer-stopped` completes cleanly!
    tr_b.fail_import_on_call.store(2, Ordering::SeqCst);
    let err_mid = run_cli(Some(&tr_b), &[
        "v25-import-eip8559", "--file", &recovered_s, "--all-slots", "--require-tombstone",
        "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee",
    ]).unwrap_err();
    assert!(err_mid.contains("partially completed") && err_mid.contains("--slot-id"), "err_mid: {err_mid}");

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
    use tz_admin_cli::v25_admin_journal::{
        reserve_v25_admin_leaves_with_writer, ConfirmLeafJumps, PendingSignerLeaf,
        V25XmssJournalFile,
    };

    let tmp = tempfile::tempdir().unwrap();
    let dir0 = tmp.path().join("a_admin0");
    let dir1 = tmp.path().join("b_admin1");
    fs::create_dir_all(&dir0).unwrap();
    fs::create_dir_all(&dir1).unwrap();
    let gvr = [0x4bu8; 32];
    let msg1 = [0x11u8; 40];
    let pk0 = hex::encode([0xA0u8; 40]);
    let pk1 = hex::encode([0xB1u8; 40]);

    fn make_reqs<'a>(
        dir0: &Path, dir1: &Path, pk0: &str, pk1: &str,
        ta0: Option<u32>, ta1: Option<u32>, msg: &'a [u8; 40],
    ) -> [PendingSignerLeaf<'a>; 2] {
        [
            PendingSignerLeaf {
                signer_index: 0, key_dir: dir0.to_path_buf(), xmss_pk_hex: pk0.to_owned(),
                log_lifetime: 6, ta_last_leaf: ta0, message: msg,
            },
            PendingSignerLeaf {
                signer_index: 1, key_dir: dir1.to_path_buf(), xmss_pk_hex: pk1.to_owned(),
                log_lifetime: 6, ta_last_leaf: ta1, message: msg,
            },
        ]
    }

    // Fail persistence on the 2nd directory after the 1st directory has already been atomically written.
    let mut writes = 0usize;
    let err = reserve_v25_admin_leaves_with_writer(
        &make_reqs(&dir0, &dir1, &pk0, &pk1, None, None, &msg1), &gvr, 1, &ConfirmLeafJumps::default(),
        |path, bytes| {
            writes += 1;
            if writes == 2 {
                return Err("simulated EIO on 2nd journal dir".into());
            }
            write_private_file_atomic(path, bytes)
        },
    ).unwrap_err();
    assert!(err.contains("simulated EIO"), "unexpected err: {err}");

    // Partial fail-safe state: dir0 conservatively burned leaf 0 (zero signatures emitted!),
    // while dir1 was never written on disk.
    let j0: V25XmssJournalFile = serde_json::from_str(&fs::read_to_string(v25_journal_path(&dir0)).unwrap()).unwrap();
    assert_eq!(j0.entries[&pk0].last_used_leaf, Some(0));
    assert!(!v25_journal_path(&dir1).exists());

    // Recovery 1 (I/O restored, TA still reports ta_last_leaf = None for both):
    // signer 0 takes fresh leaf 1 (never reuses burned leaf 0), signer 1 takes leaf 0!
    let msg2 = [0x22u8; 40];
    let res1 = reserve_v25_admin_leaves_with_writer(
        &make_reqs(&dir0, &dir1, &pk0, &pk1, None, None, &msg2), &gvr, 1, &ConfirmLeafJumps::default(), write_private_file_atomic,
    ).unwrap();
    assert_eq!((res1[&0], res1[&1]), (1, 0));

    // Recovery 2 (live TA reports ta_last_leaf = Some(3) for both within MAX_AUTO_SYNC_GAP):
    // both signers reconcile cleanly via ta_next = 4 with zero leaf reuse!
    let msg3 = [0x33u8; 40];
    let res2 = reserve_v25_admin_leaves_with_writer(
        &make_reqs(&dir0, &dir1, &pk0, &pk1, Some(3), Some(3), &msg3), &gvr, 1, &ConfirmLeafJumps::default(), write_private_file_atomic,
    ).unwrap();
    assert_eq!((res2[&0], res2[&1]), (4, 4));
}
