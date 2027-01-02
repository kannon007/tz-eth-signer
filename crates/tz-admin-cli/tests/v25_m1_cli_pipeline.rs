#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Milestone M1 & Bug A CLI end-to-end test suite:
//! - Anti-leaf-poisoning gap > 4 refused without `--confirm-xmss-leaf-jump`
//! - Bug A: `b = 32` Validator `.tzr5` + `.tzr5v` (`--batch-size 64`, 16 roots, VRF backfill,
//!   crash tail truncation, Builder rejects `--vrf-roots-file`, `stage_ceremony_at_chunk_4095_tail`
//!   -> promote -> register -> offline `v25-build-witness` emitting `544 B` `.tzw5` + `1,004 B`
//!   `.tzvr5` -> `WitnessCache` -> `CMD_SIGN_V25` + `CMD_REVEAL_VRF_V25`, 0 DPA strikes)
//! - Whole-board multi-slot freeze -> `--reexport-frozen` -> Board B `--all-slots` unlock

mod common;

use std::fs::{self, OpenOptions};
use std::io::Write;

use common::{init_board_opts, init_pq_board, run_cli, save_slot_seeds, GVR_BYTES};
use tz_admin_cli::ceremony::load_signer_spec;
use tz_admin_cli::v25_admin_journal::MAX_AUTO_SYNC_GAP;
use tz_admin_cli::v25_admin_signer::{
    generate_v25_admin_keyfile, sign_v25_admin_action, v25_journal_path,
    DEFAULT_V25_ADMIN_LOG_LIFETIME,
};
use tz_admin_cli::v25_witness_builder::{
    read_tzr5_header, read_tzr5v_header, Level10RootsHeader, TZR5_HEADER_LEN, TZR5_MAGIC,
    TZR5_TOTAL_SUBTREES,
};
use tz_signer_core::crypto::lean_vrf::{vrf_node, vrf_verify};
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::transport::InProcessTransport;
use tz_signer_http::v25_witness::{v25_merkle_node, TZVR5_FILE_LEN, TZW5_FILE_LEN};
use tz_signer_wire::pq_v25::{
    AdminActionV25, Erc8517Role, FinalizeBatchRequestV25, LeanXmssV25PublicKey, V25ConsensusDuty,
    V5Mode,
};
use tz_signer_wire::pq_v25_ext::{DisableValidatorV25, SignV25Request, ValidatorTargetV25};
use tz_signer_wire::pq_v25_vrf::{RevealVrfRequestV25, V25_VRF_ROOT_LEN};
use tz_signer_wire::{BeaconBlockHeader, Fork, ForkInfo, NetworkClass, ValidatorSlotId, VoluntaryExit};
use tz_test_support::{DeterministicTestRng, TestMonotonicClock};

#[test]
fn m1_2_cli_anti_leaf_poisoning_gap_check_and_default_log_lifetime_10() {
    assert_eq!((DEFAULT_V25_ADMIN_LOG_LIFETIME, MAX_AUTO_SYNC_GAP), (10, 4));
    let tmp = tempfile::tempdir().unwrap();
    let kpath = tmp.path().join("admin_gap.json");
    generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
    let signer = load_signer_spec(&format!("0:file:{}", kpath.display())).unwrap();
    let (gvr, dev_pk, init_id) = (GVR_BYTES, [0x11; 32], [0x22; 32]);
    let action = AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 });
    let sign = |nonce, ta, conf| {
        sign_v25_admin_action(
            &dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, nonce, &[ta], conf, &action,
            std::slice::from_ref(&signer),
        )
    };

    sign(1, None, None).unwrap();
    let jpath = v25_journal_path(tmp.path());
    let j_before = fs::read_to_string(&jpath).unwrap();

    // Gap > 4 without confirmation or wrong confirmation leaves journal untouched.
    assert!(sign(2, Some(5), None).unwrap_err().contains("--confirm-xmss-leaf-jump 6"));
    assert_eq!(fs::read_to_string(&jpath).unwrap(), j_before);
    assert!(sign(2, Some(5), Some(7)).is_err());
    sign(2, Some(5), Some(6)).unwrap();
}

#[test]
fn bug_a_b32_validator_dual_tzr5_tzr5v_pipeline_witness_sign_and_vrf_reveal() {
    let tmp = tempfile::tempdir().unwrap();
    // Large max_epoch so subtree 4_194_303 slots (`~4.29e9`, epoch `~1.34e8`) fit in EpochLease.
    let (tr, _, signer, _) = init_board_opts(tmp.path(), "adm_b32.json", true, 6, [0x51; 32], 200_000_000, true);
    run_cli(Some(&tr), &["v25-generate", "--slot-id", "0", "--log-lifetime", "32", "--mode", "fixed", "--role", "validator", "--signer", &signer, "--tee"]).unwrap();

    // 1. 64-subchunk batch -> 16 XMSS roots in .tzr5 + 16 VRF roots in .tzr5v!
    let roots_path = tmp.path().join("slot0.tzr5");
    let vrf_path = tmp.path().join("slot0.tzr5.vrf");
    let roots_s = roots_path.to_string_lossy().to_string();
    let fin1 = run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s,
        "--batch-size", "64", "--max-batches", "1", "--tee",
    ]).unwrap();
    assert_eq!(
        (fin1["batches_run"].as_u64(), fin1["completed_subtrees"].as_u64(), fin1["vrf_completed_subtrees"].as_u64(), fin1["vrf_roots_captured"].as_u64()),
        (Some(1), Some(16), Some(16), Some(16))
    );
    let x_hdr = read_tzr5_header(&roots_path).unwrap();
    let v_hdr = read_tzr5v_header(&vrf_path).unwrap();
    assert_eq!((x_hdr.completed_subtrees, v_hdr.completed_subtrees), (16, 16));
    let orig_x = fs::read(&roots_path).unwrap();
    let orig_v = fs::read(&vrf_path).unwrap();

    // 2. Truncate .tzr5v back to 0 + append 11 crash trailing bytes -> auto-truncate + VRF backfill via CMD_EXPORT_VRF_LEVEL10_ROOTS_V25!
    fs::write(&vrf_path, Level10RootsHeader { completed_subtrees: 0, ..v_hdr }.encode_vrf()).unwrap();
    OpenOptions::new().append(true).open(&vrf_path).unwrap().write_all(&[0xEE; 11]).unwrap();
    let fin2 = run_cli(Some(&tr), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &roots_s,
        "--batch-size", "4", "--max-batches", "1", "--backfill-missing", "true", "--tee",
    ]).unwrap();
    assert_eq!(
        (fin2["vrf_backfilled_subtrees"].as_u64(), fin2["completed_subtrees"].as_u64(), fin2["vrf_completed_subtrees"].as_u64()),
        (Some(16), Some(17), Some(17))
    );
    assert_eq!(fs::metadata(&vrf_path).unwrap().len() as usize, TZR5_HEADER_LEN + 17 * V25_VRF_ROOT_LEN);
    let after_v = fs::read(&vrf_path).unwrap();
    assert_eq!(&after_v[TZR5_HEADER_LEN..TZR5_HEADER_LEN + 16 * V25_VRF_ROOT_LEN], &orig_v[TZR5_HEADER_LEN..]);
    let after_x = fs::read(&roots_path).unwrap();
    assert_eq!(&after_x[TZR5_HEADER_LEN..TZR5_HEADER_LEN + 16 * 20], &orig_x[TZR5_HEADER_LEN..]);

    // 3. Builder slot rejects explicit --vrf-roots-file and runs cleanly without creating .tzr5v.
    let (tr_bld, _, signer_bld, _) = init_pq_board(tmp.path(), "adm_bld.json", [0x53; 32]);
    run_cli(Some(&tr_bld), &["v25-generate", "--slot-id", "0", "--log-lifetime", "32", "--role", "builder", "--signer", &signer_bld, "--tee"]).unwrap();
    let bx_s = tmp.path().join("bld.tzr5").to_string_lossy().to_string();
    let bv_p = tmp.path().join("bld.tzr5.vrf");
    let bv_s = bv_p.to_string_lossy().to_string();
    assert!(run_cli(Some(&tr_bld), &["v25-finalize-tree", "--slot-id", "0", "--roots-file", &bx_s, "--vrf-roots-file", &bv_s, "--batch-size", "4", "--max-batches", "1", "--tee"]).unwrap_err().contains("forbidden for Builder"));
    let ok_b = run_cli(Some(&tr_bld), &["v25-finalize-tree", "--slot-id", "0", "--roots-file", &bx_s, "--batch-size", "4", "--max-batches", "1", "--tee"]).unwrap();
    assert_eq!((ok_b["completed_subtrees"].as_u64(), ok_b["vrf_roots_captured"].as_u64(), ok_b["vrf_roots_file"].is_null(), bv_p.exists()), (Some(1), Some(0), true, false));

    // Reject incomplete .tzr5 cleanly offline.
    let out_dir = tmp.path().join("witness_out");
    let out_s = out_dir.to_string_lossy().to_string();
    assert!(run_cli(None, &["v25-build-witness", "--roots-file", &roots_s, "--xmss-pk", &encode_hex_0x(&[0x11; 40]), "--out-dir", &out_s, "--start-subtree", "0", "--count", "1"]).unwrap_err().contains("incomplete"));
    assert_eq!(TZR5_MAGIC, *b"TZR5");

    // 4. Stage TA ceremony at chunk 4095 subchunk 4092 with exact frontiers matching uniform prefix
    //    leaves [0x42; 20] (XMSS) and [0x53; 40] (VRF), finish last 4 subchunks natively in TA,
    //    promote + register, then offline v25-build-witness BOTH .tzw5 (544 B) + .tzvr5 (1,004 B)!
    let raw_cer = tr.inner.with_engine(|e| {
        e.storage().snapshot_raw(V5_OBJ_CEREMONY_A).or_else(|| e.storage().snapshot_raw(V5_OBJ_CEREMONY_B)).unwrap()
    });
    let orig_cer = V25ProductionCeremony::decode(&raw_cer).unwrap();
    let seed = orig_cer.seed;
    let vrf_seed = orig_cer.vrf.as_ref().unwrap().vrf_seed;
    let pp = lean_xmss_v25::production_public_param(&seed);

    let mut x_frontier = [[0u8; 20]; 22];
    for s in 0..(TZR5_TOTAL_SUBTREES - 1) {
        let mut node = [0x42u8; 20];
        let mut idx = s;
        let mut k = 0usize;
        while k < 22 && ((s >> k) & 1) == 1 {
            idx >>= 1;
            k += 1;
            node = v25_merkle_node(&pp, 10 + k, idx, &[x_frontier[k - 1], node]);
        }
        x_frontier[k] = node;
    }
    let mut v_frontier = [[0u8; V25_VRF_ROOT_LEN]; 22];
    let mut vn = [0x53u8; V25_VRF_ROOT_LEN];
    for slot in &mut v_frontier {
        *slot = vn;
        vn = vrf_node(&vn, &vn);
    }

    let mut staged = V25ProductionCeremony::new(0, V5Mode::Fixed, Erc8517Role::Validator, None, seed, Some(vrf_seed));
    staged.gen = orig_cer.gen + 10;
    staged.next_chunk = 4095;
    staged.next_subchunk = 4092;
    staged.subchunk_frontier[2..12].copy_from_slice(&x_frontier[0..10]);
    staged.chunk_frontier[0..12].copy_from_slice(&x_frontier[10..22]);
    let v_state = staged.vrf.as_mut().unwrap();
    v_state.next_batch = TZR5_TOTAL_SUBTREES - 1;
    v_state.frontier = v_frontier;
    let enc_staged = staged.encode().unwrap();
    let st_clone = tr.inner.with_engine(|e| {
        let mut s = e.storage().clone();
        s.overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_staged.clone()));
        s.overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_staged));
        s
    });
    let tr_fin = InProcessTransport::new(SignerEngine::open(st_clone, DeterministicTestRng::new([0x52; 32]), TestMonotonicClock::new(100_000)).unwrap());
    let done = tr_fin.with_engine(|e| {
        e.handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
            slot_id: ValidatorSlotId(0), chunk_index: 4095, start_subchunk: 4092, count: 4,
        }).unwrap()
    });
    assert!(done.finalized && done.level10_roots.len() == 1 && done.vrf_level10_roots.len() == 1);
    let last_subtree = TZR5_TOTAL_SUBTREES - 1;
    let last_x_l10 = done.level10_roots[0].1;
    let last_v_l10 = done.vrf_level10_roots[0].1;
    let real_pk = done.xmss_pk.unwrap();
    let real_pk_hex = encode_hex_0x(real_pk.as_bytes());

    // Write complete 2^22 .tzr5 and .tzr5v files and verify P2-1:
    // - Before promote (unpromoted finalized ceremony): vrf_offline_fold_verified == false (computed_vrf_root populated)
    // - After promote (active Validator slot with vrf_root): vrf_offline_fold_verified == true
    let full_x = tmp.path().join("full.tzr5");
    let full_v = tmp.path().join("full.tzr5.vrf");
    {
        let mut fx = fs::File::create(&full_x).unwrap();
        fx.write_all(&Level10RootsHeader { slot_id: 0, public_param: pp, completed_subtrees: TZR5_TOTAL_SUBTREES }.encode()).unwrap();
        let mut xchunk = vec![0x42u8; 65_536 * 20];
        for b in 0..(TZR5_TOTAL_SUBTREES / 65_536) {
            if b + 1 == TZR5_TOTAL_SUBTREES / 65_536 { xchunk[65_535 * 20..].copy_from_slice(&last_x_l10); }
            fx.write_all(&xchunk).unwrap();
        }
        let mut fv = fs::File::create(&full_v).unwrap();
        fv.write_all(&Level10RootsHeader { slot_id: 0, public_param: pp, completed_subtrees: TZR5_TOTAL_SUBTREES }.encode_vrf()).unwrap();
        let mut vchunk = vec![0x53u8; 65_536 * V25_VRF_ROOT_LEN];
        for b in 0..(TZR5_TOTAL_SUBTREES / 65_536) {
            if b + 1 == TZR5_TOTAL_SUBTREES / 65_536 { vchunk[65_535 * V25_VRF_ROOT_LEN..].copy_from_slice(&last_v_l10); }
            fv.write_all(&vchunk).unwrap();
        }
    }
    let (fx_s, fv_s, sub_s) = (full_x.to_string_lossy().to_string(), full_v.to_string_lossy().to_string(), last_subtree.to_string());
    let fin_pre_prom = run_cli(Some(&tr_fin), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &fx_s, "--vrf-roots-file", &fv_s, "--tee",
    ]).unwrap();
    assert_eq!(
        (fin_pre_prom["finalized"].as_bool(), fin_pre_prom["offline_fold_verified"].as_bool(), fin_pre_prom["vrf_offline_fold_verified"].as_bool()),
        (Some(true), Some(true), Some(false))
    );

    let prom = run_cli(Some(&tr_fin), &["v25-promote", "--slot-id", "0", "--signer", &signer, "--tee"]).unwrap();
    let bls_pk = prom["bls_pk"].as_str().unwrap().to_string();
    let vrf_root_hex = prom["vrf_root"].as_str().unwrap().to_string();
    let vrf_root: [u8; V25_VRF_ROOT_LEN] = hex::decode(vrf_root_hex.trim_start_matches("0x")).unwrap().try_into().unwrap();
    assert_eq!(fin_pre_prom["computed_vrf_root"].as_str(), Some(vrf_root_hex.as_str()));

    let fin_post_prom = run_cli(Some(&tr_fin), &[
        "v25-finalize-tree", "--slot-id", "0", "--roots-file", &fx_s, "--vrf-roots-file", &fv_s, "--tee",
    ]).unwrap();
    assert_eq!(
        (fin_post_prom["promoted_rebuild"].as_bool(), fin_post_prom["offline_fold_verified"].as_bool(), fin_post_prom["vrf_offline_fold_verified"].as_bool()),
        (Some(true), Some(true), Some(true))
    );

    let vo = run_cli(None, &[
        "v25-build-witness", "--roots-file", &fx_s, "--xmss-pk", &real_pk_hex,
        "--vrf-roots-file", &fv_s, "--vrf-root", &vrf_root_hex, "--verify-only",
    ]).unwrap();
    assert_eq!((vo["verified"].as_bool(), vo["xmss"]["verified"].as_bool(), vo["vrf"]["verified"].as_bool()), (Some(true), Some(true), Some(true)));
    let mut bad_vrf = vrf_root;
    bad_vrf[0] ^= 0x01;
    let bad_vrf_hex = encode_hex_0x(&bad_vrf);
    assert!(run_cli(None, &[
        "v25-build-witness", "--vrf-roots-file", &fv_s, "--vrf-root", &bad_vrf_hex, "--verify-only",
    ]).unwrap_err().contains("vrf_root mismatch"));

    let (x_out_s, v_out_s) = (
        out_dir.join("v25").to_string_lossy().to_string(),
        out_dir.join("v25_vrf").to_string_lossy().to_string(),
    );
    let built = run_cli(None, &[
        "v25-build-witness", "--roots-file", &fx_s, "--xmss-pk", &real_pk_hex, "--out-dir", &x_out_s,
        "--vrf-roots-file", &fv_s, "--vrf-root", &vrf_root_hex, "--vrf-out-dir", &v_out_s,
        "--start-subtree", &sub_s, "--count", "1",
    ]).unwrap();
    assert_eq!((built["xmss"]["written_count"].as_u64(), built["vrf"]["written_count"].as_u64()), (Some(1), Some(1)));

    // Load BOTH 544 B .tzw5 & 1,004 B .tzvr5 via WitnessCache!
    const FIXED_SLOT_BASE: u64 = 32_768 + (1 << 29) + (1 << 30);
    let leaf_pop = last_subtree << 10;
    let leaf_sign = leaf_pop + 8;
    let block_slot = (u64::from(leaf_sign) - FIXED_SLOT_BASE) / 8;
    let wc = WitnessCache::new(&out_dir).unwrap();
    let x_file = wc.v25().sharded_file_path(&real_pk.try_to_array().unwrap(), leaf_sign);
    let v_file = wc.v25_vrf().sharded_file_path(&vrf_root, u64::from(leaf_sign));
    assert_eq!(fs::metadata(&x_file).unwrap().len() as usize, TZW5_FILE_LEN);
    assert_eq!(fs::metadata(&v_file).unwrap().len() as usize, TZVR5_FILE_LEN);
    let x_upper = wc.v25().load_verified_upper_path(&real_pk, leaf_sign).unwrap();
    let v_upper = wc.v25_vrf().load_verified_upper_path(&vrf_root, u64::from(leaf_sign)).unwrap();

    // PoP + Register -> CMD_SIGN_V25 (lean_xmss_v25::verify PASS) + CMD_REVEAL_VRF_V25 (vrf_verify PASS), 0 DPA strikes!
    let upper_hex = encode_hex_0x(&x_upper.iter().flat_map(|n| n.iter().copied()).collect::<Vec<u8>>());
    let pop_leaf_s = leaf_pop.to_string();
    let pop = run_cli(Some(&tr_fin), &[
        "v25-sign-pop", "--slot-id", "0", "--pop-leaf", &pop_leaf_s, "--bls-pk", &bls_pk,
        "--upper-path", &upper_hex, "--signer", &signer, "--tee",
    ]).unwrap();
    let pop_sig = pop["signature"].as_str().unwrap().to_string();
    run_cli(Some(&tr_fin), &[
        "v25-register", "--slot-id", "0", "--xmss-pk", &real_pk_hex, "--bls-pk", &bls_pk,
        "--proof-of-possession", &pop_sig, "--signer", &signer, "--tee",
    ]).unwrap();

    let (b_min, b_max) = ((block_slot / 32).to_string(), (block_slot / 32 + 100).to_string());
    run_cli(Some(&tr_fin), &[
        "v25-rotate-policy", "--min-epoch", &b_min, "--max-epoch", &b_max, "--signer", &signer, "--tee",
    ]).unwrap();
    let sig_resp = tr_fin.with_engine(|e| {
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(real_pk.clone()),
            leaf_index: Some(leaf_sign),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo {
                    fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
                    genesis_validators_root: GVR_BYTES,
                },
                header: BeaconBlockHeader {
                    slot: block_slot, proposer_index: 0,
                    parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32],
                },
            },
            upper_path: Some(x_upper),
        }).unwrap()
    });
    xmss_v25::verify(&real_pk, &sig_resp.signing_message.try_to_array().unwrap(), &sig_resp.signature).unwrap();

    let (v_min, v_max) = ((u64::from(leaf_sign) / 32).to_string(), (u64::from(leaf_sign) / 32 + 100).to_string());
    run_cli(Some(&tr_fin), &[
        "v25-rotate-policy", "--min-epoch", &v_min, "--max-epoch", &v_max, "--signer", &signer, "--tee",
    ]).unwrap();
    let vrf_resp = tr_fin.with_engine(|e| {
        e.handle_reveal_vrf_v25(&RevealVrfRequestV25 {
            target: ValidatorTargetV25::Pubkey(real_pk.clone()),
            slot: u64::from(leaf_sign),
            upper_path: Some(v_upper),
        }).unwrap()
    });
    assert!(vrf_verify(&vrf_root, u64::from(leaf_sign), &vrf_resp.proof.try_to_array().unwrap()).is_some());
    assert_eq!(tr_fin.with_engine(|e| e.handle_status_v25().unwrap().slots[0].dpa_strikes), 0);
}

#[test]
fn m3_cli_whole_board_multislot_freeze_reexport_and_board_b_all_slots_import() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, _, signer_a, st_a) = init_pq_board(tmp.path(), "adm_a.json", [0x61; 32]);
    let (tr_b, _, signer_b, st_b) = init_pq_board(tmp.path(), "adm_b.json", [0x62; 32]);
    let (dev_a, dev_b) = (st_a["device_attest_pk"].as_str().unwrap().to_string(), st_b["device_attest_pk"].as_str().unwrap().to_string());

    let g1_gen = "0x97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
    let roles = [("0", "orbit", "validator"), ("1", "orbit", "builder"), ("2", "fixed", "validator")];
    for (sid, mode, role) in roles {
        let g = run_cli(Some(&tr_a), &["v25-generate", "--slot-id", sid, "--log-lifetime", "6", "--mode", mode, "--role", role, "--signer", &signer_a, "--tee"]).unwrap();
        let xpk = g["xmss_pk"].as_str().unwrap().to_string();
        let bls = g["bls_pk"].as_str().map(str::to_string);
        let pop = run_cli(Some(&tr_a), &["v25-sign-pop", "--slot-id", sid, "--pop-leaf", "0", "--bls-pk", bls.as_deref().unwrap_or(g1_gen), "--signer", &signer_a, "--tee"]).unwrap();
        let sig = pop["signature"].as_str().unwrap().to_string();
        let mut reg = vec!["v25-register", "--slot-id", sid, "--xmss-pk", &xpk, "--proof-of-possession", &sig, "--signer", &signer_a, "--tee"];
        if let Some(ref b) = bls { reg.extend_from_slice(&["--bls-pk", b]); }
        run_cli(Some(&tr_a), &reg).unwrap();
    }
    let fk = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 }, genesis_validators_root: GVR_BYTES };
    tr_a.inner.with_engine(|e| {
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(1),
            duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: BeaconBlockHeader { slot: 10, proposer_index: 0, parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32] } },
            upper_path: None,
        }).unwrap();
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(1),
            duty: V25ConsensusDuty::VoluntaryExit { fork_info: fk, voluntary_exit: VoluntaryExit { epoch: 1, validator_index: 1 } },
            upper_path: None,
        }).unwrap();
    });

    let seeds: Vec<_> = (0..3u8).map(|sid| save_slot_seeds(&tr_a, tmp.path(), sid)).collect();
    let pk0 = tr_a.inner.with_engine(|e| e.v5_store().sdir.as_ref().unwrap().entries[0].xmss_pk.unwrap());

    let frozen_out = tmp.path().join("board_frozen_13059.json");
    let frozen_s = frozen_out.to_string_lossy().to_string();
    let exp = run_cli(Some(&tr_a), &["v25-export-eip8559", "--freeze-for-handover", "--target-device-pk", &dev_b, "--out", &frozen_s, "--signer", &signer_a, "--tee"]).unwrap();
    assert_eq!((exp["attest_schema_version"].as_str(), exp["slot_count"].as_u64(), exp["frozen"].as_bool()), (Some("1"), Some(3), Some(true)));

    let reexp_out = tmp.path().join("board_reexport_v3.json");
    let reexp_s = reexp_out.to_string_lossy().to_string();
    let reexp = run_cli(Some(&tr_a), &["v25-export-eip8559", "--reexport-frozen", "--out", &reexp_s, "--tee"]).unwrap();
    assert_eq!((reexp["reexported"].as_bool(), reexp["slot_count"].as_u64()), (Some(true), Some(3)));
    assert_eq!(fs::read_to_string(&reexp_out).unwrap(), fs::read_to_string(&frozen_out).unwrap());

    for (idx, (sid, mode, role)) in roles.iter().enumerate() {
        let sf = seeds[idx].0.to_string_lossy().to_string();
        let vf = seeds[idx].1.as_ref().map(|p| p.to_string_lossy().to_string());
        let mut args = vec!["v25-import-validator", "--slot-id", sid, "--log-lifetime", "6", "--mode", mode, "--role", role, "--expected-source-device-pk", &dev_a, "--xmss-seed-file", &sf, "--signer", &signer_b, "--tee"];
        if let Some(ref v) = vf { args.extend_from_slice(&["--vrf-seed-file", v]); }
        run_cli(Some(&tr_b), &args).unwrap();
    }
    let imp_all = run_cli(Some(&tr_b), &["v25-import-eip8559", "--file", &reexp_s, "--all-slots", "--require-tombstone", "--expect-all-locked-unlocked", "--expected-source-device-pk", &dev_a, "--signer", &signer_b, "--tee"]).unwrap();
    assert_eq!((imp_all["imported_count"].as_u64(), imp_all["slots"].as_array().unwrap().len()), (Some(3), 3));

    let s0 = tr_b.inner.with_engine(|e| {
        e.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(2),
            duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: BeaconBlockHeader { slot: 11, proposer_index: 0, parent_root: [1; 32], state_root: [2; 32], body_root: [4; 32] } },
            upper_path: None,
        }).unwrap()
    });
    xmss_v25::verify(&LeanXmssV25PublicKey::from_bytes(pk0), &s0.signing_message.try_to_array().unwrap(), &s0.signature).unwrap();
}

#[test]
fn tzr5v_checkpoint_recovery_and_build_witness_flag_validation() {
    use tz_admin_cli::v25_witness_builder::{append_tzr5v_roots, open_or_recover_tzr5v};
    let tmp = tempfile::tempdir().unwrap();
    let pp = [0x3Au8; 20];
    let p = tmp.path().join("slot2.tzr5.vrf");

    let (mut f, mut hdr, rec) = open_or_recover_tzr5v(&p, 2, pp).unwrap();
    assert_eq!((rec, hdr.completed_subtrees), (0, 0));
    // P2-2: pre-validate entire batch before writing — duplicate or gap leaves zero dirty bytes on disk!
    let empty_bytes = fs::read(&p).unwrap();
    assert!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, [0x11; 40]), (0, [0x22; 40])]).is_err());
    assert!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, [0x11; 40]), (2, [0x33; 40])]).is_err());
    assert_eq!((hdr.completed_subtrees, fs::read(&p).unwrap()), (0, empty_bytes));
    assert_eq!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, [0x11; 40]), (1, [0x22; 40])]).unwrap(), 2);
    let committed_bytes = fs::read(&p).unwrap();
    assert_eq!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, [0x11; 40])]).unwrap(), 0);
    assert!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, [0x11; 40]), (0, [0x99; 40])]).is_err());
    assert!(append_tzr5v_roots(&mut f, &mut hdr, &[(2, [0x33; 40]), (4, [0x55; 40])]).is_err());
    assert!(append_tzr5v_roots(&mut f, &mut hdr, &[(3, [0x22; 40])]).is_err());
    assert_eq!((hdr.completed_subtrees, fs::read(&p).unwrap()), (2, committed_bytes));
    drop(f);
    assert_eq!(read_tzr5v_header(&p).unwrap(), Level10RootsHeader { slot_id: 2, public_param: pp, completed_subtrees: 2 });
    assert!(read_tzr5_header(&p).is_err()); // cross-format magic reject

    OpenOptions::new().append(true).open(&p).unwrap().write_all(&[0xEE; 17]).unwrap();
    let (_, h2, rec2) = open_or_recover_tzr5v(&p, 2, pp).unwrap();
    assert_eq!((rec2, h2.completed_subtrees, fs::metadata(&p).unwrap().len()), (17, 2, (TZR5_HEADER_LEN + 80) as u64));
    assert!(open_or_recover_tzr5v(&p, 3, pp).is_err() && open_or_recover_tzr5v(&p, 2, [0x99; 20]).is_err());

    let mut raw = fs::read(&p).unwrap();
    raw[10] ^= 0x01;
    let bad_chk = tmp.path().join("bad_chk.tzr5v");
    fs::write(&bad_chk, &raw).unwrap();
    assert!(open_or_recover_tzr5v(&bad_chk, 2, pp).unwrap_err().contains("checksum"));
    let trunc = tmp.path().join("trunc.tzr5v");
    fs::write(&trunc, &fs::read(&p).unwrap()[..TZR5_HEADER_LEN + 20]).unwrap();
    assert!(open_or_recover_tzr5v(&trunc, 2, pp).unwrap_err().contains("truncated"));

    // v25-build-witness unpaired flags & dual-file slot_id/public_param mismatch fail closed.
    let (xp, vp) = (tmp.path().join("x.tzr5"), tmp.path().join("v.tzr5v"));
    let (xs, vs, hex40) = (xp.to_string_lossy().to_string(), vp.to_string_lossy().to_string(), encode_hex_0x(&[0x11; 40]));
    for (args, needle) in [
        (vec!["v25-build-witness"], "provide"),
        (vec!["v25-build-witness", "--roots-file", &xs], "--xmss-pk"),
        (vec!["v25-build-witness", "--xmss-pk", &hex40], "--roots-file"),
        (vec!["v25-build-witness", "--vrf-roots-file", &vs], "--vrf-root"),
        (vec!["v25-build-witness", "--vrf-root", &hex40], "--vrf-roots-file"),
        (vec!["v25-build-witness", "--roots-file", &xs, "--xmss-pk", &hex40], "--out-dir"),
        (vec!["v25-build-witness", "--vrf-roots-file", &vs, "--vrf-root", &hex40], "--vrf-out-dir"),
    ] {
        assert!(run_cli(None, &args).unwrap_err().contains(needle), "expected {needle} for {args:?}");
    }
    fs::write(&xp, Level10RootsHeader { slot_id: 0, public_param: [0xAA; 20], completed_subtrees: 0 }.encode()).unwrap();
    fs::write(&vp, Level10RootsHeader { slot_id: 1, public_param: [0xAA; 20], completed_subtrees: 0 }.encode_vrf()).unwrap();
    let dual = ["v25-build-witness", "--roots-file", &xs, "--xmss-pk", &hex40, "--vrf-roots-file", &vs, "--vrf-root", &hex40, "--verify-only"];
    assert!(run_cli(None, &dual).unwrap_err().contains("slot_id"));
    fs::write(&vp, Level10RootsHeader { slot_id: 0, public_param: [0xBB; 20], completed_subtrees: 0 }.encode_vrf()).unwrap();
    assert!(run_cli(None, &dual).unwrap_err().contains("public_param"));
}
