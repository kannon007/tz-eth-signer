#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! `v0.5.0-rc.4` P0-1 (`attest_schema_version == 2` strict rejection of legacy v1/malformed)
//! and P0-2 (`--target-status-file <path>` guard & cross-check) CLI test suite.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::cli_v25::{
    V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25ImportValidatorArgs,
    V25InitArgs,
};
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_json::parse_eip8559_v6_json;
use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::offline_v5::handover::compute_target_bound_transfer_id;
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed};
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport, DEFAULT_TA_UUID};
use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_STATUS_V25};

const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

fn dummy_targs() -> TransportArgs {
    TransportArgs {
        http_url: None, ca_cert: None, client_cert: None, client_key: None,
        tee: false, ta_uuid: DEFAULT_TA_UUID.into(),
    }
}

struct CountingTransport {
    inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    total_calls: AtomicUsize,
    status_calls: AtomicUsize,
    export_calls: AtomicUsize,
    import_calls: AtomicUsize,
}

impl CountingTransport {
    fn new(seed: [u8; 32]) -> Self {
        let eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new(seed),
            TestMonotonicClock::new(100_000),
        )
        .unwrap();
        Self {
            inner: InProcessTransport::new(eng),
            total_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            export_calls: AtomicUsize::new(0),
            import_calls: AtomicUsize::new(0),
        }
    }
    fn reset(&self) {
        self.total_calls.store(0, Ordering::SeqCst);
        self.status_calls.store(0, Ordering::SeqCst);
        self.export_calls.store(0, Ordering::SeqCst);
        self.import_calls.store(0, Ordering::SeqCst);
    }
    fn counts(&self) -> (usize, usize, usize, usize) {
        (
            self.total_calls.load(Ordering::SeqCst),
            self.status_calls.load(Ordering::SeqCst),
            self.export_calls.load(Ordering::SeqCst),
            self.import_calls.load(Ordering::SeqCst),
        )
    }
}

impl TeeTransport for CountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        match cmd_id {
            CMD_STATUS_V25 => { self.status_calls.fetch_add(1, Ordering::SeqCst); }
            CMD_EIP8559_EXPORT_V25 => { self.export_calls.fetch_add(1, Ordering::SeqCst); }
            CMD_EIP8559_IMPORT_V25 => { self.import_calls.fetch_add(1, Ordering::SeqCst); }
            _ => {}
        }
        self.inner.invoke(cmd_id, input_frame)
    }
}

fn init_board(dir: &Path, name: &str, rng: [u8; 32]) -> (CountingTransport, AdminAuthArgs, Value) {
    let kpath = dir.join(name);
    let key = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
    let auth = AdminAuthArgs { signers: vec![format!("0:file:{}", kpath.display())], nonce: None };
    let tr = CountingTransport::new(rng);
    execute(
        Command::V25Init(V25InitArgs {
            gvr: GVR_HEX.into(), gfv: "0x00000000".into(), chain_id: 1, network: "mainnet".into(),
            preset: "mainnet".into(), mode: "orbit".into(), threshold: 1,
            v25_admin_keys: vec![key["admin_key_spec"].as_str().unwrap().into()],
            min_epoch: 0, max_epoch: 500,
            fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            allow_any_fee_recipient: false, max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x03000000".into()), allow_voluntary_exit: true,
            allow_deposit: false, allow_builder_request_auth: false, genesis_time: None,
            stage: "full".into(), expected_init_id: None, pq_psk_file: None, pq_psk_stdin: false,
            auth: auth.clone(), transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    (tr, auth, st)
}

fn admin_last_leaf(tr: &CountingTransport) -> Option<u64> {
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(tr)).unwrap();
    st["admin_xmss_last_leaves"][0].as_u64()
}

fn build_handover_doc(frozen: bool, schema_val: Option<Value>, src_pk: [u8; 32], tgt_pk: [u8; 32]) -> Value {
    let nonce = [0x33u8; 32];
    let tid = compute_target_bound_transfer_id(&tgt_pk, &nonce).unwrap();
    let mut th = serde_json::Map::new();
    if let Some(v) = schema_val {
        th.insert("attest_schema_version".into(), v);
    }
    th.insert("slot_id".into(), json!(0));
    th.insert("mode".into(), json!("orbit"));
    th.insert("frozen".into(), json!(frozen));
    th.insert("source_init_id".into(), json!(encode_hex_0x(&[0x55; 32])));
    th.insert("source_device_pk".into(), json!(encode_hex_0x(&src_pk)));
    if frozen {
        th.insert("source_anchor_gen".into(), json!("5"));
        th.insert("source_manifest_hash".into(), json!(encode_hex_0x(&[0x66; 32])));
        th.insert("target_device_pk".into(), json!(encode_hex_0x(&tgt_pk)));
        th.insert("target_nonce".into(), json!(encode_hex_0x(&nonce)));
        th.insert("transfer_id".into(), json!(encode_hex_0x(&tid)));
        th.insert("revocation_receipt".into(), json!(encode_hex_0x(&[0x77; 48])));
        th.insert("handover_attestation_sig".into(), json!(encode_hex_0x(&[0x88; 64])));
    }
    json!({
        "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
        "data": [{
            "pubkey": encode_hex_0x(&[0x44; 40]),
            "used_leaf_ranges": [{"first": "0", "last": "1"}],
            "signed_blocks": [],
            "signed_attestations": [],
            "tz_handover": Value::Object(th),
        }]
    })
}

#[test]
fn p0_1_attest_schema_version_strict_v2_parser_and_cli_zero_smc_zero_leaf() {
    let src_pk = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
    let tgt_pk = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();

    // Exact schema v2 accepted (both frozen & unfrozen).
    assert!(parse_eip8559_v6_json(&build_handover_doc(true, Some(json!(2)), src_pk, tgt_pk).to_string()).is_ok());
    assert!(parse_eip8559_v6_json(&build_handover_doc(false, Some(json!(2)), src_pk, tgt_pk).to_string()).is_ok());

    // Strict rejections for legacy v1 (frozen & unfrozen), 0, 3, >255, "2", null, missing, -1, 2.0.
    let bad_uints: &[(bool, u64)] = &[(true, 1), (false, 1), (true, 0), (true, 3), (true, 256)];
    for &(frozen, ver) in bad_uints {
        let doc = build_handover_doc(frozen, Some(json!(ver)), src_pk, tgt_pk);
        let err = parse_eip8559_v6_json(&doc.to_string()).unwrap_err();
        assert_eq!(
            err,
            format!("tz_handover.attest_schema_version: unsupported {ver} (expected 2; legacy v1 schema rejected)")
        );
    }
    for (label, bad_val) in [
        ("missing", None),
        ("null", Some(Value::Null)),
        ("string_2", Some(json!("2"))),
        ("negative", Some(json!(-1))),
        ("float_2", Some(json!(2.0))),
    ] {
        let doc = build_handover_doc(true, bad_val, src_pk, tgt_pk);
        let err = parse_eip8559_v6_json(&doc.to_string()).unwrap_err();
        assert!(
            err.starts_with("tz_handover.attest_schema_version:") && err.contains("expected 2; legacy v1 schema rejected"),
            "unexpected err for {label}: {err}"
        );
    }

    // End-to-end CLI v25-import-eip8559: rejected BEFORE SMC & BEFORE admin XMSS leaf consumption!
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, auth_a, st_a) = init_board(tmp.path(), "adm_a.json", [0x11; 32]);
    let (tr_b, auth_b, st_b) = init_board(tmp.path(), "adm_b.json", [0x22; 32]);
    let pk_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
    let pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();

    execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
            erc8517_account: Some(0), auth: auth_a.clone(), transport: dummy_targs(),
        }),
        Some(&tr_a),
    )
    .unwrap();
    let seed = tr_a.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().slot(0).unwrap().xmss_seed.unwrap());
    let seed_path = tmp.path().join("seed.hex");
    write_private_file_atomic(&seed_path, encode_hex_0x(&seed).as_bytes()).unwrap();
    execute(
        Command::V25ImportValidator(V25ImportValidatorArgs {
            slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
            erc8517_account: None, expected_source_device_pk: Some(pk_a.clone()),
            xmss_seed_file: seed_path, bls_sk_file: None, pq_psk_file: None, pq_psk_stdin: false,
            auth: auth_b.clone(), transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();

    let out_a = tmp.path().join("frozen_v2.json");
    let exp_res = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0, freeze_for_handover: true, target_device_pk: Some(pk_b),
            target_status_file: None, target_nonce: None, out: Some(out_a.clone()),
            auth: auth_a, transport: dummy_targs(),
        }),
        Some(&tr_a),
    )
    .unwrap();
    assert_eq!(exp_res["attest_schema_version"], 2);

    let orig_doc: Value = serde_json::from_str(&fs::read_to_string(&out_a).unwrap()).unwrap();
    assert_eq!(orig_doc["data"][0]["tz_handover"]["attest_schema_version"], 2);

    let leaf_b_before = admin_last_leaf(&tr_b);
    tr_b.reset();
    for (idx, bad_ver) in [Some(json!(1)), Some(json!(0)), Some(json!(3)), Some(json!("2")), Some(Value::Null), None]
        .into_iter()
        .enumerate()
    {
        let mut mutated = orig_doc.clone();
        let th = mutated["data"][0]["tz_handover"].as_object_mut().unwrap();
        match bad_ver {
            Some(v) => { th.insert("attest_schema_version".into(), v); }
            None => { th.remove("attest_schema_version"); }
        }
        let fpath = tmp.path().join(format!("bad_schema_{idx}.json"));
        fs::write(&fpath, serde_json::to_string_pretty(&mutated).unwrap()).unwrap();
        let err = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: fpath, slot_id: Some(0), transfer_id: None,
                expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
                require_tombstone: true, confirm_signer_stopped: false,
                auth: auth_b.clone(), transport: dummy_targs(),
            }),
            Some(&tr_b),
        )
        .unwrap_err();
        assert!(err.contains("expected 2; legacy v1 schema rejected"), "unexpected: {err}");
        assert_eq!(tr_b.counts(), (0, 0, 0, 0), "bad schema {idx} must execute 0 SMC");
    }
    assert_eq!(admin_last_leaf(&tr_b), leaf_b_before);
}

#[test]
fn p0_2_target_status_file_guard_positive_negative_and_zero_smc_zero_leaf() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, auth_a, st_a) = init_board(tmp.path(), "adm_a1.json", [0x31; 32]);
    let (tr_a2, auth_a2, _) = init_board(tmp.path(), "adm_a2.json", [0x32; 32]);
    let (_tr_b, _auth_b, st_b) = init_board(tmp.path(), "adm_b.json", [0x33; 32]);
    let pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();

    for (tr_x, auth_x) in [(&tr_a, &auth_a), (&tr_a2, &auth_a2)] {
        execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                erc8517_account: Some(0), auth: auth_x.clone(), transport: dummy_targs(),
            }),
            Some(tr_x),
        )
        .unwrap();
    }

    let valid_b_status = tmp.path().join("board_b_status.json");
    fs::write(&valid_b_status, serde_json::to_string_pretty(&st_b).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 0644 MUST be allowed (not restricted to 0600).
        fs::set_permissions(&valid_b_status, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let write_case = |name: &str, content: &[u8]| -> PathBuf {
        let p = tmp.path().join(name);
        fs::write(&p, content).unwrap();
        p
    };
    // Flip sign bit (byte 31 bit 7): differs by exactly 1 bit and remains a valid canonical Ed25519 point.
    let mut bad_pk_1bit = parse_hex_fixed::<32>(&pk_b, "pk_b").unwrap();
    bad_pk_1bit[31] ^= 0x80;
    let pk_b_1bit_diff = encode_hex_0x(&bad_pk_1bit);

    let mut st_non_sealed = st_b.clone();
    st_non_sealed["boot_state"] = json!("B0");
    let mut st_missing_fault = st_b.clone();
    st_missing_fault.as_object_mut().unwrap().remove("storage_fault");
    let mut st_fault = st_b.clone();
    st_fault["storage_fault"] = json!("RevokedTombstone");
    let mut st_missing_pk = st_b.clone();
    st_missing_pk.as_object_mut().unwrap().remove("device_attest_pk");
    let mut st_bad_pk = st_b.clone();
    st_bad_pk["device_attest_pk"] = json!(encode_hex_0x(&[0xFF; 32]));
    let mut st_zero_init = st_b.clone();
    st_zero_init["init_id"] = json!(encode_hex_0x(&[0u8; 32]));
    let mut st_bad_init = st_b.clone();
    st_bad_init["init_id"] = json!("0xdeadbeef");
    let mut st_non_str_init = st_b.clone();
    st_non_str_init["init_id"] = json!(12345);

    let p_non_sealed = write_case("non_sealed.json", st_non_sealed.to_string().as_bytes());
    let p_missing_fault = write_case("missing_fault.json", st_missing_fault.to_string().as_bytes());
    let p_fault = write_case("fault.json", st_fault.to_string().as_bytes());
    let p_missing_pk = write_case("missing_pk.json", st_missing_pk.to_string().as_bytes());
    let p_bad_pk = write_case("bad_pk.json", st_bad_pk.to_string().as_bytes());
    let p_zero_init = write_case("zero_init.json", st_zero_init.to_string().as_bytes());
    let p_bad_init = write_case("bad_init.json", st_bad_init.to_string().as_bytes());
    let p_non_str_init = write_case("non_str_init.json", st_non_str_init.to_string().as_bytes());
    let p_self = write_case("self_status.json", st_a.to_string().as_bytes());
    let p_empty = write_case("empty.json", b"");
    let p_oversize = write_case("oversize.json", &vec![b' '; 256 * 1024 + 1]);
    let p_non_obj = write_case("array.json", b"[1,2,3]");
    let p_dir = tmp.path().join("status_dir");
    fs::create_dir(&p_dir).unwrap();

    // Locally detectable rejections: MUST execute 0 SMC calls (total == 0) and 0 admin XMSS leaves.
    let local_neg_cases: Vec<(bool, Option<String>, Option<PathBuf>, Option<String>, &str)> = {
        let mut cases = vec![
            (false, None, Some(valid_b_status.clone()), None, "forbidden without --freeze-for-handover"),
            (false, Some(pk_b.clone()), None, None, "forbidden without --freeze-for-handover"),
            (false, None, None, Some(encode_hex_0x(&[0x12; 32])), "forbidden without --freeze-for-handover"),
            (true, None, None, None, "requires --target-status-file <path> or --target-device-pk"),
            (true, Some(pk_b_1bit_diff), Some(valid_b_status.clone()), None, "does not match device_attest_pk"),
            (true, None, Some(p_non_sealed), None, "P5Sealed"),
            (true, None, Some(p_missing_fault), None, "storage_fault"),
            (true, None, Some(p_fault), None, "storage_fault"),
            (true, None, Some(p_missing_pk), None, "device_attest_pk"),
            (true, None, Some(p_bad_pk), None, "device_attest_pk"),
            (true, None, Some(p_zero_init), None, "init_id"),
            (true, None, Some(p_bad_init), None, "init_id"),
            (true, None, Some(p_non_str_init), None, "init_id"),
            (true, None, Some(p_empty), None, "empty"),
            (true, None, Some(p_oversize), None, "exceeds maximum size"),
            (true, None, Some(p_non_obj), None, "must be an object"),
            (true, None, Some(p_dir), None, "regular file"),
            (true, None, Some(tmp.path().join("missing.json")), None, "stat failed"),
        ];
        #[cfg(unix)]
        {
            let p_sym = tmp.path().join("status_symlink.json");
            std::os::unix::fs::symlink(&valid_b_status, &p_sym).unwrap();
            cases.push((true, None, Some(p_sym), None, "symlink"));
        }
        #[cfg(not(unix))]
        {
            cases.shrink_to_fit();
        }
        cases
    };

    let leaf_a_before = admin_last_leaf(&tr_a);
    let out_a = tmp.path().join("frozen_a1.json");
    for (freeze, tpk, tsf, tnonce, needle) in local_neg_cases {
        tr_a.reset();
        let err = execute(
            Command::V25ExportEip8559(V25ExportEip8559Args {
                slot_id: 0, freeze_for_handover: freeze, target_device_pk: tpk,
                target_status_file: tsf, target_nonce: tnonce, out: Some(out_a.clone()),
                auth: auth_a.clone(), transport: dummy_targs(),
            }),
            Some(&tr_a),
        )
        .unwrap_err();
        assert!(err.contains(needle), "expected '{needle}' in '{err}'");
        assert_eq!(tr_a.counts(), (0, 0, 0, 0), "local preflight '{needle}' must execute 0 SMC");
    }
    assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

    // Self-binding rejection: MUST execute exactly 1 read-only CMD_STATUS_V25, 0 export SMC, 0 leaves.
    tr_a.reset();
    let self_err = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0, freeze_for_handover: true, target_device_pk: None,
            target_status_file: Some(p_self), target_nonce: None, out: Some(out_a.clone()),
            auth: auth_a.clone(), transport: dummy_targs(),
        }),
        Some(&tr_a),
    )
    .unwrap_err();
    assert!(self_err.contains("self-binding"), "unexpected self-binding err: {self_err}");
    assert_eq!(tr_a.counts(), (1, 1, 0, 0), "self-binding must perform exactly 1 read-only status SMC");
    assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

    // Positive 1: --target-status-file ONLY (0644 on Unix).
    let res1 = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0, freeze_for_handover: true, target_device_pk: None,
            target_status_file: Some(valid_b_status.clone()), target_nonce: None,
            out: Some(out_a), auth: auth_a, transport: dummy_targs(),
        }),
        Some(&tr_a),
    )
    .unwrap();
    assert_eq!(res1["attest_schema_version"], 2);
    assert_eq!(res1["target_device_pk"], pk_b);
    assert_eq!(res1["frozen"], true);

    // Positive 2: BOTH --target-status-file AND matching --target-device-pk on Board A2.
    let res2 = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: 0, freeze_for_handover: true, target_device_pk: Some(pk_b.clone()),
            target_status_file: Some(valid_b_status), target_nonce: None,
            out: Some(tmp.path().join("frozen_a2.json")), auth: auth_a2, transport: dummy_targs(),
        }),
        Some(&tr_a2),
    )
    .unwrap();
    assert_eq!(res2["attest_schema_version"], 2);
    assert_eq!(res2["target_device_pk"], pk_b);
    assert_eq!(res2["frozen"], true);
}
