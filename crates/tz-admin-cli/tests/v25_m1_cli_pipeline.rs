#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Milestone M1 CLI end-to-end test suite:
//! - Module 1.2: Anti-leaf-poisoning gap > 4 refused (journal untouched) unless
//!   `--confirm-xmss-leaf-jump <ta_next>`; `DEFAULT_V25_ADMIN_LOG_LIFETIME == 10`.
//! - Module 2: `v25-finalize-tree` (`.tzr5` + `--backfill-missing`) + `v25-build-witness`
//!   (offline `--verify-only` + sharded `.tzw5` generation) verified end-to-end.
//! - Module 3: `v25-export-eip8559 --freeze-for-handover` whole-board v3 ->
//!   `--reexport-frozen --out` (no `--signer`, byte-for-byte identical) ->
//!   `v25-import-eip8559 --all-slots --require-tombstone` on Board B unlocks all slots.

use std::fs;
use std::path::Path;

use clap::Parser;
use serde_json::Value;
use tz_admin_cli::ceremony::load_signer_spec;
use tz_admin_cli::cli::Cli;
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::v25_admin_journal::MAX_AUTO_SYNC_GAP;
use tz_admin_cli::v25_admin_signer::{
    generate_v25_admin_keyfile, sign_v25_admin_action, v25_journal_path,
    DEFAULT_V25_ADMIN_LOG_LIFETIME,
};
use tz_admin_cli::v25_witness_builder::{
    read_tzr5_header, Tzr5Header, TZR5_HEADER_LEN, TZR5_MAGIC, TZR5_TOTAL_SUBTREES,
};
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{InProcessTransport, TeeTransport};
use tz_signer_http::v25_witness::{v25_merkle_node, V25WitnessCache};
use tz_signer_wire::pq_v25::{AdminActionV25, LeanXmssV25PublicKey, V25ConsensusDuty};
use tz_signer_wire::pq_v25_ext::{DisableValidatorV25, SignV25Request, ValidatorTargetV25};
use tz_signer_wire::{BeaconBlockHeader, Fork, ForkInfo, NetworkClass, VoluntaryExit};

const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
const FEE_RECIP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn run_cli(tr: Option<&dyn TeeTransport>, args: &[&str]) -> Result<Value, String> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("tz-admin-cli");
    argv.extend_from_slice(args);
    let parsed = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("clap failed {argv:?}: {e}"));
    execute(parsed.command, tr)
}

fn init_board(
    dir: &Path, key_name: &str, rng: [u8; 32],
) -> (InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>, String, Value) {
    let kpath = dir.join(key_name);
    let kinfo = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
    let kspec = kinfo["admin_key_spec"].as_str().unwrap().to_string();
    let signer = format!("0:file:{}", kpath.display());
    let eng = SignerEngine::open(
        MemoryStorage::new(), DeterministicTestRng::new(rng), TestMonotonicClock::new(100_000),
    ).unwrap();
    let tr = InProcessTransport::new(eng);
    run_cli(Some(&tr), &[
        "v25-init", "--gvr", GVR_HEX, "--v25-admin-key", &kspec, "--allow-voluntary-exit",
        "--fee-recipient", FEE_RECIP, "--signer", &signer, "--tee",
    ]).unwrap();
    let st = run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap();
    (tr, signer, st)
}

#[test]
fn m1_2_cli_anti_leaf_poisoning_gap_check_and_default_log_lifetime_10() {
    assert_eq!(DEFAULT_V25_ADMIN_LOG_LIFETIME, 10);
    assert_eq!(MAX_AUTO_SYNC_GAP, 4);

    let tmp = tempfile::tempdir().unwrap();
    let kpath = tmp.path().join("admin_gap.json");
    let _ = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
    let signer = load_signer_spec(&format!("0:file:{}", kpath.display())).unwrap();
    let gvr = [0x4b; 32];
    let dev_pk = [0x11; 32];
    let init_id = [0x22; 32];
    let action = AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 });

    // Leaf 0 succeeds -> journal records last_used_leaf = 0 (local_next = 1).
    sign_v25_admin_action(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 1, &[None], None, &action,
        std::slice::from_ref(&signer),
    )
    .unwrap();
    let jpath = v25_journal_path(tmp.path());
    let j_before = fs::read_to_string(&jpath).unwrap();

    // Malicious REE claims ta_last_leaf = 5 -> ta_next = 6 > local_next (1) + 4 = 5!
    // MUST fail closed WITHOUT touching .xmss-journal.json!
    let err = sign_v25_admin_action(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(5)], None, &action,
        std::slice::from_ref(&signer),
    )
    .unwrap_err();
    assert!(err.contains("--confirm-xmss-leaf-jump 6"), "unexpected err: {err}");
    assert_eq!(fs::read_to_string(&jpath).unwrap(), j_before, "journal must stay untouched");

    // Passing wrong --confirm-xmss-leaf-jump 7 still fails closed.
    assert!(sign_v25_admin_action(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(5)], Some(7), &action,
        std::slice::from_ref(&signer),
    )
    .is_err());

    // Passing exact --confirm-xmss-leaf-jump 6 succeeds!
    sign_v25_admin_action(
        &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 2, &[Some(5)], Some(6), &action,
        std::slice::from_ref(&signer),
    )
    .unwrap();
}

#[test]
fn m2_cli_v25_finalize_tree_backfill_and_offline_witness_builder_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, signer, _) = init_board(tmp.path(), "adm_cer.json", [0x51; 32]);

    // Start b=32 ceremony on slot 0.
    run_cli(
        Some(&tr),
        &[
            "v25-generate", "--slot-id", "0", "--log-lifetime", "32",
            "--signer", &signer, "--tee",
        ],
    )
    .unwrap();

    // Run v25-finalize-tree for 1 batch of 4 subchunks (= 1 complete level-10 subtree 0).
    let roots_path = tmp.path().join("slot0.tzr5");
    let roots_s = roots_path.to_string_lossy().to_string();
    let fin = run_cli(
        Some(&tr),
        &[
            "v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s,
            "--batch-size", "4", "--max-batches", "1", "--tee",
        ],
    )
    .unwrap();
    assert_eq!(fin["batches_run"], 1);
    assert_eq!(fin["completed_subtrees"], 1);
    let hdr = read_tzr5_header(&roots_path).unwrap();
    assert_eq!(hdr.completed_subtrees, 1);

    // Truncate .tzr5 back to 0 subtrees and advance another 4 subchunks (subtree 1) with
    // --backfill-missing=true: CLI must backfill subtree 0 via CMD_EXPORT_LEVEL10_ROOTS_V25!
    let orig_bytes = fs::read(&roots_path).unwrap();
    let subtree0_root: [u8; 20] = orig_bytes[TZR5_HEADER_LEN..TZR5_HEADER_LEN + 20].try_into().unwrap();
    let trunc_hdr = Tzr5Header { completed_subtrees: 0, ..hdr };
    fs::write(&roots_path, trunc_hdr.encode()).unwrap();

    let fin2 = run_cli(
        Some(&tr),
        &[
            "v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s,
            "--batch-size", "4", "--max-batches", "1", "--backfill-missing", "true", "--tee",
        ],
    )
    .unwrap();
    assert_eq!(fin2["backfilled_subtrees"], 1);
    assert_eq!(fin2["completed_subtrees"], 2);
    let after_bytes = fs::read(&roots_path).unwrap();
    assert_eq!(&after_bytes[TZR5_HEADER_LEN..TZR5_HEADER_LEN + 20], &subtree0_root);

    // Offline v25-build-witness: reject incomplete .tzr5 cleanly, then run a REAL full 2^22-subtree
    // offline streaming fold (--verify-only + sharded .tzw5 generation, zero TA interaction) and
    // verify the generated .tzw5 signs a real b=32 leaf verified with lean_xmss_v25::verify!
    let pk_hex = encode_hex_0x(&[0x11; 40]);
    let out_dir = tmp.path().join("witness_out");
    let out_s = out_dir.to_string_lossy().to_string();
    let err = run_cli(
        None,
        &[
            "v25-build-witness", "--roots-file", &roots_s, "--xmss-pk", &pk_hex,
            "--out-dir", &out_s, "--start-subtree", "0", "--count", "1",
        ],
    )
    .unwrap_err();
    assert!(err.contains("incomplete"), "unexpected err: {err}");
    assert_eq!(TZR5_MAGIC, *b"TZR5");

    // Build a complete 2^22-subtree .tzr5 whose subtree 0 is the REAL TA-exported level-10 root
    // of slot 0, fold all 22 upper levels in streaming memory, promote slot 0, and run
    // `v25-build-witness` 100% offline (transport = None)!
    let full_tzr5 = tmp.path().join("slot0_full.tzr5");
    let full_s = full_tzr5.to_string_lossy().to_string();
    let full_hdr = Tzr5Header { slot_id: 0, public_param: hdr.public_param, completed_subtrees: TZR5_TOTAL_SUBTREES };
    {
        use std::io::Write;
        let mut f = fs::File::create(&full_tzr5).unwrap();
        f.write_all(&full_hdr.encode()).unwrap();
        let mut chunk = vec![0x42u8; 65_536 * 20];
        chunk[..20].copy_from_slice(&subtree0_root);
        f.write_all(&chunk).unwrap();
        chunk[..20].fill(0x42u8);
        for _ in 1..(TZR5_TOTAL_SUBTREES / 65_536) {
            f.write_all(&chunk).unwrap();
        }
    }
    // Fold level-32 root in streaming frontier so we know the exact committed Merkle root.
    let mut frontier = [[0u8; 20]; 22];
    let mut computed_root = [0u8; 20];
    for s in 0..TZR5_TOTAL_SUBTREES {
        let mut node = if s == 0 { subtree0_root } else { [0x42u8; 20] };
        let mut idx = s;
        let mut k = 0usize;
        while k < 22 && ((s >> k) & 1) == 1 {
            idx >>= 1;
            k += 1;
            node = v25_merkle_node(&hdr.public_param, 10 + k, idx, &[frontier[k - 1], node]);
        }
        if k == 22 { computed_root = node; } else { frontier[k] = node; }
    }
    let mut pk_bytes = [0u8; 40];
    pk_bytes[..20].copy_from_slice(&hdr.public_param);
    pk_bytes[20..].copy_from_slice(&computed_root);
    let real_pk = LeanXmssV25PublicKey::from_bytes(pk_bytes);
    let real_pk_hex = encode_hex_0x(real_pk.as_bytes());

    // 100% offline --verify-only and .tzw5 generation for subtree 0 (zero TA transport!).
    let vo = run_cli(
        None,
        &["v25-build-witness", "--roots-file", &full_s, "--xmss-pk", &real_pk_hex, "--verify-only"],
    )
    .unwrap();
    assert_eq!(vo["verified"], true);
    let built = run_cli(
        None,
        &[
            "v25-build-witness", "--roots-file", &full_s, "--xmss-pk", &real_pk_hex,
            "--out-dir", &out_s, "--start-subtree", "0", "--count", "1",
        ],
    )
    .unwrap();
    assert_eq!(built["written_count"], 1);

    // Load generated sharded .tzw5 from cache, promote slot 0 with computed_root, and sign leaf 0!
    let cache = V25WitnessCache::new(&out_dir).unwrap();
    let upper = cache.load_verified_upper_path(&real_pk, 0).unwrap();
    let raw_cer = tr.with_engine(|e| {
        e.storage().snapshot_raw(V5_OBJ_CEREMONY_A)
            .or_else(|| e.storage().snapshot_raw(V5_OBJ_CEREMONY_B))
            .unwrap()
    });
    let mut cer = V25ProductionCeremony::decode(&raw_cer).unwrap();
    cer.next_chunk = V25_PRODUCTION_CHUNKS;
    cer.next_subchunk = 0;
    cer.final_root = Some(computed_root);
    if let Some(ref mut v) = cer.vrf {
        v.next_batch = 1 << 22;
        v.final_root = Some([0x77; 40]);
    }
    cer.gen += 1;
    let enc_cer = cer.encode().unwrap();
    let st_clone = tr.with_engine(|e| {
        let mut s = e.storage().clone();
        s.overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_cer.clone()));
        s.overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_cer));
        s
    });
    let tr_prom = InProcessTransport::new(
        SignerEngine::open(st_clone, DeterministicTestRng::new([0x52; 32]), TestMonotonicClock::new(100_000)).unwrap(),
    );
    let prom = run_cli(Some(&tr_prom), &["v25-promote", "--slot-id", "0", "--signer", &signer, "--tee"]).unwrap();
    let bls_pk = prom["bls_pk"].as_str().unwrap().to_string();
    let upper_hex = encode_hex_0x(&upper.iter().flat_map(|n| n.iter().copied()).collect::<Vec<u8>>());
    let pop = run_cli(
        Some(&tr_prom),
        &["v25-sign-pop", "--slot-id", "0", "--pop-leaf", "0", "--bls-pk", &bls_pk, "--upper-path", &upper_hex, "--signer", &signer, "--tee"],
    ).unwrap();
    let pop_sig = pop["signature"].as_str().unwrap().to_string();
    run_cli(
        Some(&tr_prom),
        &["v25-register", "--slot-id", "0", "--xmss-pk", &real_pk_hex, "--bls-pk", &bls_pk, "--proof-of-possession", &pop_sig, "--signer", &signer, "--tee"],
    ).unwrap();
    let sig_resp = tr_prom.with_engine(|e| {
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(real_pk.clone()),
            leaf_index: Some(1),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo {
                    fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
                    genesis_validators_root: [0x4b; 32],
                },
                header: BeaconBlockHeader {
                    slot: 5, proposer_index: 0, parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32],
                },
            },
            upper_path: Some(upper),
        }).unwrap()
    });
    xmss_v25::verify(&real_pk, &sig_resp.signing_message.try_to_array().unwrap(), &sig_resp.signature).unwrap();
}

#[test]
fn m3_cli_whole_board_multislot_freeze_reexport_and_board_b_all_slots_import() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, signer_a, st_a) = init_board(tmp.path(), "adm_a.json", [0x61; 32]);
    let (tr_b, signer_b, st_b) = init_board(tmp.path(), "adm_b.json", [0x62; 32]);
    let dev_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
    let dev_b = st_b["device_attest_pk"].as_str().unwrap().to_string();

    // Provision 3 diverse active slots on Board A: Validator Orbit (0), Builder Orbit (1), Validator Fixed (2).
    let g1_gen = "0x97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
    let roles = [("0", "orbit", "validator"), ("1", "orbit", "builder"), ("2", "fixed", "validator")];
    for (sid, mode, role) in roles {
        let g = run_cli(
            Some(&tr_a),
            &["v25-generate", "--slot-id", sid, "--log-lifetime", "6", "--mode", mode, "--role", role, "--signer", &signer_a, "--tee"],
        ).unwrap();
        let xpk = g["xmss_pk"].as_str().unwrap().to_string();
        let bls = g["bls_pk"].as_str().map(str::to_string);
        let pop_bls = bls.as_deref().unwrap_or(g1_gen);
        let pop = run_cli(Some(&tr_a), &["v25-sign-pop", "--slot-id", sid, "--pop-leaf", "0", "--bls-pk", pop_bls, "--signer", &signer_a, "--tee"]).unwrap();
        let sig = pop["signature"].as_str().unwrap().to_string();
        let mut reg_args = vec!["v25-register", "--slot-id", sid, "--xmss-pk", &xpk, "--proof-of-possession", &sig, "--signer", &signer_a, "--tee"];
        if let Some(ref b) = bls { reg_args.extend_from_slice(&["--bls-pk", b]); }
        run_cli(Some(&tr_a), &reg_args).unwrap();
    }
    let gvr = [0x4b; 32];
    let fk = ForkInfo {
        fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
        genesis_validators_root: gvr,
    };
    tr_a.with_engine(|e| {
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(1),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: fk,
                header: BeaconBlockHeader {
                    slot: 10, proposer_index: 0, parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32],
                },
            },
            upper_path: None,
        }).unwrap();
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(1),
            duty: V25ConsensusDuty::VoluntaryExit {
                fork_info: fk, voluntary_exit: VoluntaryExit { epoch: 1, validator_index: 1 },
            },
            upper_path: None,
        }).unwrap();
    });

    // Save seeds to import onto Board B.
    let (mut seed_files, mut vrf_files, mut val_pks) = (Vec::new(), Vec::new(), Vec::new());
    tr_a.with_engine(|e| {
        let vault = e.v5_store().vault.as_ref().unwrap();
        let sdir = e.v5_store().sdir.as_ref().unwrap();
        for sid in 0..3u8 {
            let slot = vault.slot(sid).unwrap();
            let p = tmp.path().join(format!("seed_{sid}.hex"));
            write_private_file_atomic(&p, encode_hex_0x(&slot.xmss_seed.unwrap()).as_bytes()).unwrap();
            seed_files.push(p);
            vrf_files.push(slot.vrf_seed.map(|vs| {
                let vp = tmp.path().join(format!("vrf_{sid}.hex"));
                write_private_file_atomic(&vp, encode_hex_0x(&vs).as_bytes()).unwrap();
                vp
            }));
            val_pks.push(sdir.entries.iter().find(|x| x.slot_id == sid).unwrap().xmss_pk.clone().unwrap());
        }
    });

    // Whole-board atomic freeze via CLI (omitting --slot-id -> native #13059 attest_schema_version = "1")!
    let frozen_out = tmp.path().join("board_frozen_13059.json");
    let frozen_s = frozen_out.to_string_lossy().to_string();
    let exp = run_cli(
        Some(&tr_a),
        &[
            "v25-export-eip8559", "--freeze-for-handover", "--target-device-pk", &dev_b,
            "--out", &frozen_s, "--signer", &signer_a, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(exp["attest_schema_version"], "1");
    assert_eq!(exp["slot_count"], 3);
    assert_eq!(exp["frozen"], true);

    // F3 idempotent re-export WITHOUT --signer produces byte-for-byte identical JSON!
    let reexp_out = tmp.path().join("board_reexport_v3.json");
    let reexp_s = reexp_out.to_string_lossy().to_string();
    let reexp = run_cli(
        Some(&tr_a),
        &["v25-export-eip8559", "--reexport-frozen", "--out", &reexp_s, "--tee"],
    )
    .unwrap();
    assert_eq!(reexp["reexported"], true);
    assert_eq!(reexp["slot_count"], 3);
    assert_eq!(
        fs::read_to_string(&reexp_out).unwrap(),
        fs::read_to_string(&frozen_out).unwrap(),
        "F3 --reexport-frozen JSON must be byte-for-byte identical to initial freeze output"
    );

    // Import all 3 seeds onto Board B pinned to dev_a, then unlock all 3 with --all-slots!
    for (idx, (sid, mode, role)) in roles.iter().enumerate() {
        let sf = seed_files[idx].to_string_lossy().to_string();
        let vf = vrf_files[idx].as_ref().map(|p| p.to_string_lossy().to_string());
        let mut args = vec![
            "v25-import-validator", "--slot-id", sid, "--log-lifetime", "6", "--mode", mode,
            "--role", role, "--expected-source-device-pk", &dev_a, "--xmss-seed-file", &sf,
            "--signer", &signer_b, "--tee",
        ];
        if let Some(ref v) = vf { args.extend_from_slice(&["--vrf-seed-file", v]); }
        run_cli(Some(&tr_b), &args).unwrap();
    }
    let imp_all = run_cli(
        Some(&tr_b),
        &[
            "v25-import-eip8559", "--file", &reexp_s, "--all-slots", "--require-tombstone",
            "--expect-all-locked-unlocked",
            "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee",
        ],
    )
    .unwrap();
    assert_eq!(imp_all["imported_count"], 3);
    assert_eq!(imp_all["slots"].as_array().unwrap().len(), 3);

    // Verify Board B can immediately sign fresh leaf on slot 0 and verifies cleanly!
    let s0 = tr_b.with_engine(|e| {
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(2),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: fk,
                header: BeaconBlockHeader {
                    slot: 11, proposer_index: 0, parent_root: [1; 32], state_root: [2; 32], body_root: [4; 32],
                },
            },
            upper_path: None,
        })
        .unwrap()
    });
    xmss_v25::verify(
        &LeanXmssV25PublicKey::from_bytes(val_pks[0]),
        &s0.signing_message.try_to_array().unwrap(),
        &s0.signature,
    )
    .unwrap();
}
