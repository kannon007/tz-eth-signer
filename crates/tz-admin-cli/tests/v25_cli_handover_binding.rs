#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 CLI handover schema (`attest_schema_version = "1"`) & target-board-binding tests.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use common::{
    admin_last_leaf, build_handover_doc, export_args, import_args, init_pq_board, run_cli,
    save_slot_seeds, CountingTransport,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tz_admin_cli::cli::Command;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_codec::parse_eip8559_v6_json;
use tz_signer_core::offline_v5::handover::compute_target_bound_transfer_id;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed};

fn gen_val(tr: &CountingTransport, signer: &str, log_h: &str) {
    run_cli(Some(tr), &["v25-generate", "--slot-id", "0", "--log-lifetime", log_h, "--mode", "orbit", "--role", "validator", "--erc8517-account", "0", "--signer", signer, "--tee"]).unwrap();
}

fn import_val(tr: &CountingTransport, signer: &str, pk_a: &str, seed: &Path, vrf: &Path) {
    let (sp, vp) = (seed.to_string_lossy().to_string(), vrf.to_string_lossy().to_string());
    run_cli(Some(tr), &["v25-import-validator", "--slot-id", "0", "--log-lifetime", "6", "--expected-source-device-pk", pk_a, "--xmss-seed-file", &sp, "--vrf-seed-file", &vp, "--signer", signer, "--tee"]).unwrap();
}

#[test]
fn p0_1_attest_schema_version_strict_v2_parser_and_cli_zero_smc_zero_leaf() {
    let src_pk = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
    let tgt_pk = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();
    assert!(parse_eip8559_v6_json(&build_handover_doc(Some(json!("1")), src_pk, tgt_pk).to_string()).is_ok());
    for (label, bad_val) in [
        ("str_0", Some(json!("0"))), ("str_2", Some(json!("2"))), ("int_1", Some(json!(1))),
        ("missing", None), ("null", Some(Value::Null)), ("negative", Some(json!(-1))),
    ] {
        assert!(parse_eip8559_v6_json(&build_handover_doc(bad_val, src_pk, tgt_pk).to_string()).is_err(), "expected err for {label}");
    }

    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, auth_a, s_a, st_a) = init_pq_board(tmp.path(), "adm_a.json", [0x11; 32]);
    let (tr_b, auth_b, s_b, st_b) = init_pq_board(tmp.path(), "adm_b.json", [0x22; 32]);
    let (pk_a, pk_b) = (st_a["device_attest_pk"].as_str().unwrap().to_string(), st_b["device_attest_pk"].as_str().unwrap().to_string());
    gen_val(&tr_a, &s_a, "6");
    let (seed_path, vrf_path) = save_slot_seeds(&tr_a, tmp.path(), 0);
    import_val(&tr_b, &s_b, &pk_a, &seed_path, vrf_path.as_ref().unwrap());

    let out_a = tmp.path().join("frozen_13059.json");
    let exp_res = execute(Command::V25ExportEip8559(export_args(Some(0), true, Some(pk_b), None, None, Some(out_a.clone()), &auth_a)), Some(&tr_a)).unwrap();
    assert_eq!(exp_res["attest_schema_version"], "1");

    let orig_doc: Value = serde_json::from_str(&fs::read_to_string(&out_a).unwrap()).unwrap();
    assert_eq!((orig_doc["data"][0]["handover_attestation"]["attest_schema_version"].as_str(), orig_doc["data"][0]["handover_attestation"]["profile"].as_str()), (Some("1"), Some("optee-rpmb-v5")));

    let leaf_b_before = admin_last_leaf(&tr_b);
    tr_b.reset();
    for (idx, bad_ver) in [Some(json!("0")), Some(json!("2")), Some(json!(1)), Some(Value::Null), None].into_iter().enumerate() {
        let mut mutated = orig_doc.clone();
        let att = mutated["data"][0]["handover_attestation"].as_object_mut().unwrap();
        match bad_ver { Some(v) => { att.insert("attest_schema_version".into(), v); } None => { att.remove("attest_schema_version"); } }
        let fpath = tmp.path().join(format!("bad_schema_{idx}.json"));
        fs::write(&fpath, serde_json::to_string_pretty(&mutated).unwrap()).unwrap();
        let mut req = import_args(fpath, Some(0), &auth_b);
        req.expected_source_device_pk = Some(pk_a.clone());
        assert!(execute(Command::V25ImportEip8559(req), Some(&tr_b)).is_err());
        assert_eq!(tr_b.counts(), (0, 0, 0, 0), "bad schema {idx} must execute 0 SMC");
    }
    assert_eq!(admin_last_leaf(&tr_b), leaf_b_before);
}

#[test]
fn p0_2_target_status_file_guard_positive_negative_and_zero_smc_zero_leaf() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, auth_a, s_a, st_a) = init_pq_board(tmp.path(), "adm_a1.json", [0x31; 32]);
    let (tr_a2, auth_a2, s_a2, _) = init_pq_board(tmp.path(), "adm_a2.json", [0x32; 32]);
    let (_tr_b, _, _, st_b) = init_pq_board(tmp.path(), "adm_b.json", [0x33; 32]);
    let pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();
    gen_val(&tr_a, &s_a, "6");
    gen_val(&tr_a2, &s_a2, "6");

    let write_case = |name: &str, content: &[u8]| -> PathBuf { let p = tmp.path().join(name); fs::write(&p, content).unwrap(); p };
    let valid_b = write_case("board_b_status.json", serde_json::to_string_pretty(&st_b).unwrap().as_bytes());
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&valid_b, fs::Permissions::from_mode(0o644)).unwrap(); }

    let mut bad_pk_1bit = parse_hex_fixed::<32>(&pk_b, "pk_b").unwrap();
    bad_pk_1bit[31] ^= 0x80;
    let pk_b_1bit_diff = encode_hex_0x(&bad_pk_1bit);
    let mut_status = |name: &str, f: fn(&mut Value)| -> PathBuf { let mut v = st_b.clone(); f(&mut v); write_case(name, v.to_string().as_bytes()) };
    let p_dir = tmp.path().join("status_dir");
    fs::create_dir(&p_dir).unwrap();
    let p_self = write_case("self_status.json", st_a.to_string().as_bytes());

    type LocalNegCase<'a> = (bool, Option<String>, Option<PathBuf>, Option<String>, &'a str);
    #[allow(unused_mut)]
    let mut local_neg_cases: Vec<LocalNegCase<'_>> = vec![
        (false, None, Some(valid_b.clone()), None, "forbidden without --freeze-for-handover"),
        (false, Some(pk_b.clone()), None, None, "forbidden without --freeze-for-handover"),
        (false, None, None, Some(encode_hex_0x(&[0x12; 32])), "forbidden without --freeze-for-handover"),
        (true, None, None, None, "requires --target-status-file <path> or --target-device-pk"),
        (true, Some(pk_b_1bit_diff), Some(valid_b.clone()), None, "does not match device_attest_pk"),
        (true, None, Some(mut_status("non_sealed.json", |v| v["boot_state"] = json!("B0"))), None, "P5Sealed"),
        (true, None, Some(mut_status("missing_fault.json", |v| { v.as_object_mut().unwrap().remove("storage_fault"); })), None, "storage_fault"),
        (true, None, Some(mut_status("fault.json", |v| v["storage_fault"] = json!("RevokedTombstone"))), None, "storage_fault"),
        (true, None, Some(mut_status("missing_pk.json", |v| { v.as_object_mut().unwrap().remove("device_attest_pk"); })), None, "device_attest_pk"),
        (true, None, Some(mut_status("bad_pk.json", |v| v["device_attest_pk"] = json!(encode_hex_0x(&[0xFF; 32])))), None, "device_attest_pk"),
        (true, None, Some(mut_status("zero_init.json", |v| v["init_id"] = json!(encode_hex_0x(&[0u8; 32])))), None, "init_id"),
        (true, None, Some(mut_status("bad_init.json", |v| v["init_id"] = json!("0xdeadbeef"))), None, "init_id"),
        (true, None, Some(mut_status("non_str_init.json", |v| v["init_id"] = json!(12345))), None, "init_id"),
        (true, None, Some(write_case("empty.json", b"")), None, "empty"),
        (true, None, Some(write_case("oversize.json", &vec![b' '; 256 * 1024 + 1])), None, "exceeds maximum size"),
        (true, None, Some(write_case("array.json", b"[1,2,3]")), None, "must be an object"),
        (true, None, Some(p_dir), None, "regular file"),
        (true, None, Some(tmp.path().join("missing.json")), None, "stat failed"),
    ];
    #[cfg(unix)]
    { let p_sym = tmp.path().join("status_symlink.json"); std::os::unix::fs::symlink(&valid_b, &p_sym).unwrap(); local_neg_cases.push((true, None, Some(p_sym), None, "symlink")); }

    let leaf_a_before = admin_last_leaf(&tr_a);
    let out_a = tmp.path().join("frozen_a1.json");
    for (freeze, tpk, tsf, tnonce, needle) in local_neg_cases {
        tr_a.reset();
        let err = execute(Command::V25ExportEip8559(export_args(Some(0), freeze, tpk, tsf, tnonce, Some(out_a.clone()), &auth_a)), Some(&tr_a)).unwrap_err();
        assert!(err.contains(needle), "expected '{needle}' in '{err}'");
        assert_eq!(tr_a.counts(), (0, 0, 0, 0), "local preflight '{needle}' must execute 0 SMC");
    }
    assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

    tr_a.reset();
    let self_err = execute(Command::V25ExportEip8559(export_args(Some(0), true, None, Some(p_self), None, Some(out_a.clone()), &auth_a)), Some(&tr_a)).unwrap_err();
    assert!(self_err.contains("self-binding") && tr_a.counts() == (1, 1, 0, 0) && admin_last_leaf(&tr_a) == leaf_a_before);

    for (tr_x, auth_x, tpk_opt, out) in [(&tr_a, &auth_a, None, out_a), (&tr_a2, &auth_a2, Some(pk_b.clone()), tmp.path().join("frozen_a2.json"))] {
        let res = execute(Command::V25ExportEip8559(export_args(Some(0), true, tpk_opt, Some(valid_b.clone()), None, Some(out), auth_x)), Some(tr_x)).unwrap();
        assert_eq!((res["attest_schema_version"].as_str(), res["target_device_pk"].as_str(), res["frozen"].as_bool()), (Some("1"), Some(pk_b.as_str()), Some(true)));
    }
}

#[test]
fn parse_eip8559_v6_json_target_board_binding_negative_matrix() {
    let src_pk = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
    let tgt_pk = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();
    let base = build_handover_doc(Some(json!("1")), src_pk, tgt_pk);
    assert!(parse_eip8559_v6_json(&base.to_string()).is_ok());

    let mut small_id = [0u8; 32];
    small_id[0] = 1;
    let small_8: [u8; 32] = [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a];
    let self_tid = compute_target_bound_transfer_id(&src_pk, &[0x33u8; 32]).unwrap();
    type MutFn = fn(&mut serde_json::Map<String, Value>, [u8; 32], [u8; 32], [u8; 32], [u8; 32]);
    let cases: [(&str, MutFn); 9] = [
        ("missing_target_pk", |o, _, _, _, _| { o.remove("target_device_pk"); }),
        ("missing_target_nonce", |o, _, _, _, _| { o.remove("target_nonce"); }),
        ("zero_target_nonce", |o, _, _, _, _| { o.insert("target_nonce".into(), json!(encode_hex_0x(&[0; 32]))); }),
        ("zero_target_pk", |o, _, _, _, _| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&[0; 32]))); }),
        ("non_canon_target_pk", |o, _, _, _, _| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&[0xFF; 32]))); }),
        ("small_order_1_pk", |o, _, _, s1, _| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&s1))); }),
        ("small_order_8_pk", |o, _, _, _, s8| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&s8))); }),
        ("self_binding_pk", |o, src, tid, _, _| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&src))); o.insert("transfer_id".into(), json!(encode_hex_0x(&tid))); }),
        ("legacy_transfer_id_mismatch", |o, _, _, _, _| { o.insert("transfer_id".into(), json!(encode_hex_0x(&[0x85; 32]))); }),
    ];
    for (label, f) in cases {
        let mut doc = base.clone();
        f(doc["data"][0]["handover_attestation"]["target_binding"].as_object_mut().unwrap(), src_pk, self_tid, small_id, small_8);
        assert!(parse_eip8559_v6_json(&doc.to_string()).is_err(), "expected err for {label}");
    }
    let mut nf = base;
    nf["data"][0]["source_frozen"] = json!(false);
    assert!(parse_eip8559_v6_json(&nf.to_string()).is_err());
}

#[test]
fn export_and_import_cli_prechecks_zero_smc_zero_admin_leaf_and_board_c_block() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, auth_a, s_a, st_a) = init_pq_board(tmp.path(), "admin_a.json", [0x11; 32]);
    let (tr_b, auth_b, s_b, st_b) = init_pq_board(tmp.path(), "admin_b.json", [0x22; 32]);
    let (tr_c, auth_c, s_c, st_c) = init_pq_board(tmp.path(), "admin_c.json", [0x33; 32]);
    let (pk_a, pk_b, pk_c) = (st_a["device_attest_pk"].as_str().unwrap().to_string(), st_b["device_attest_pk"].as_str().unwrap().to_string(), st_c["device_attest_pk"].as_str().unwrap().to_string());
    gen_val(&tr_a, &s_a, "6");
    let (seed_path, vrf_path) = save_slot_seeds(&tr_a, tmp.path(), 0);
    let vrf_path = vrf_path.unwrap();

    let leaf_a_before = admin_last_leaf(&tr_a);
    let out_a = tmp.path().join("frozen_a.json");
    let mut small_id = [0u8; 32];
    small_id[0] = 1;
    tr_a.reset();
    for (freeze, tpk, tnonce) in [
        (true, None, None), (true, Some(encode_hex_0x(&[0u8; 32])), None),
        (true, Some(encode_hex_0x(&[0xFFu8; 32])), None), (true, Some(encode_hex_0x(&small_id)), None),
        (true, Some(pk_b.clone()), Some(encode_hex_0x(&[0u8; 32]))), (true, Some(pk_a.clone()), None),
        (false, Some(pk_b.clone()), None), (false, None, Some(encode_hex_0x(&[0x44u8; 32]))),
    ] {
        assert!(execute(Command::V25ExportEip8559(export_args(Some(0), freeze, tpk, None, tnonce, Some(out_a.clone()), &auth_a)), Some(&tr_a)).is_err());
    }
    assert_eq!((tr_a.export_calls.load(Ordering::SeqCst), admin_last_leaf(&tr_a)), (0, leaf_a_before));

    let (tr_dis, auth_dis, s_dis, _) = init_pq_board(tmp.path(), "admin_dis.json", [0x44; 32]);
    gen_val(&tr_dis, &s_dis, "4");
    run_cli(Some(&tr_dis), &["v25-disable", "--slot-id", "0", "--signer", &s_dis, "--tee"]).unwrap();
    let leaf_dis = admin_last_leaf(&tr_dis);
    tr_dis.reset();
    for (tpk, tnonce) in [(Some(pk_b.clone()), None), (None, Some(encode_hex_0x(&[0x55; 32])))] {
        assert!(execute(Command::V25ExportEip8559(export_args(Some(0), false, tpk, None, tnonce, Some(tmp.path().join("nf.json")), &auth_dis)), Some(&tr_dis)).is_err());
    }
    assert_eq!((tr_dis.export_calls.load(Ordering::SeqCst), admin_last_leaf(&tr_dis)), (0, leaf_dis));

    let exp_ok = execute(Command::V25ExportEip8559(export_args(Some(0), true, Some(pk_b.clone()), None, None, Some(out_a.clone()), &auth_a)), Some(&tr_a)).unwrap();
    assert_eq!(exp_ok["target_device_pk"], pk_b);
    let nonce_bytes = parse_hex_fixed::<32>(exp_ok["target_nonce"].as_str().unwrap(), "nonce").unwrap();
    let pk_b_bytes = parse_hex_fixed::<32>(&pk_b, "pk_b").unwrap();
    assert_eq!(exp_ok["transfer_id"], encode_hex_0x(&compute_target_bound_transfer_id(&pk_b_bytes, &nonce_bytes).unwrap()));

    for (tr_x, s_x) in [(&tr_b, &s_b), (&tr_c, &s_c)] { import_val(tr_x, s_x, &pk_a, &seed_path, &vrf_path); }

    let leaf_c = admin_last_leaf(&tr_c);
    tr_c.reset();
    let tampered_path = tmp.path().join("tampered_for_c.json");
    let mut tampered_doc: Value = serde_json::from_str(&fs::read_to_string(&out_a).unwrap()).unwrap();
    tampered_doc["data"][0]["handover_attestation"]["target_binding"]["target_device_pk"] = json!(pk_c);
    fs::write(&tampered_path, serde_json::to_string_pretty(&tampered_doc).unwrap()).unwrap();
    for (file, needle) in [(out_a.clone(), "target_device_pk mismatch"), (tampered_path, "EIP-8559-TARGET-BIND-V1")] {
        let mut req = import_args(file, Some(0), &auth_c);
        req.expected_source_device_pk = Some(pk_a.clone());
        assert!(execute(Command::V25ImportEip8559(req), Some(&tr_c)).unwrap_err().contains(needle));
    }
    assert_eq!((tr_c.import_calls.load(Ordering::SeqCst), admin_last_leaf(&tr_c)), (0, leaf_c));

    let leaf_b = admin_last_leaf(&tr_b);
    tr_b.reset();
    let mut bad_tid = import_args(out_a.clone(), Some(0), &auth_b);
    bad_tid.transfer_id = Some(encode_hex_0x(&[0x99; 32]));
    bad_tid.expected_source_device_pk = Some(pk_a.clone());
    assert!(execute(Command::V25ImportEip8559(bad_tid), Some(&tr_b)).unwrap_err().contains("--transfer-id"));
    assert_eq!((tr_b.import_calls.load(Ordering::SeqCst), admin_last_leaf(&tr_b)), (0, leaf_b));

    let mut ok_req = import_args(out_a, Some(0), &auth_b);
    ok_req.expected_source_device_pk = Some(pk_a);
    ok_req.expect_all_locked_unlocked = true;
    let imp_b = execute(Command::V25ImportEip8559(ok_req), Some(&tr_b)).unwrap();
    assert_eq!((imp_b["unlocked_handover_lock"].as_bool(), imp_b["verified_tombstone"].as_bool(), imp_b["handover_state"].as_str()), (Some(true), Some(true), Some("UnlockedByTombstone")));
}
