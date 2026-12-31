#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Target-board-bound handover (`v0.5.0-rc.3`) CLI & JSON parser tests:
//! - `parse_eip8559_v6_json` negative matrix (missing/zero/invalid/self/mismatch/non-frozen)
//! - `v25-export-eip8559` CLI pre-checks: 0 export SMC & 0 admin XMSS leaf consumed on rejection
//! - `v25-import-eip8559` on Board C & mismatched `--transfer-id`: 0 import SMC & 0 admin leaf consumed
//! - Board B CLI import unlock & verified signing

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::cli_v25::{
    V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25ImportValidatorArgs,
    V25InitArgs, V25SlotAdminArgs,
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
use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25};

const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

fn dummy_targs() -> TransportArgs {
    TransportArgs {
        http_url: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
        tee: false,
        ta_uuid: DEFAULT_TA_UUID.into(),
    }
}

struct CountingTransport {
    inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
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
            export_calls: AtomicUsize::new(0),
            import_calls: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.export_calls.store(0, Ordering::SeqCst);
        self.import_calls.store(0, Ordering::SeqCst);
    }
}

impl TeeTransport for CountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        if cmd_id == CMD_EIP8559_EXPORT_V25 {
            self.export_calls.fetch_add(1, Ordering::SeqCst);
        } else if cmd_id == CMD_EIP8559_IMPORT_V25 {
            self.import_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.invoke(cmd_id, input_frame)
    }
}

fn init_pq_board(dir: &Path, name: &str, rng: [u8; 32]) -> (CountingTransport, AdminAuthArgs, String) {
    let kpath = dir.join(name);
    let key = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
    let auth = AdminAuthArgs {
        signers: vec![format!("0:file:{}", kpath.display())],
        nonce: None,
        confirm_xmss_leaf_jump: Vec::new(),
    };
    let tr = CountingTransport::new(rng);
    execute(
        Command::V25Init(V25InitArgs {
            gvr: GVR_HEX.into(),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            mode: "orbit".into(),
            threshold: 1,
            v25_admin_keys: vec![key["admin_key_spec"].as_str().unwrap().into()],
            min_epoch: 0,
            max_epoch: 500,
            fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            allow_any_fee_recipient: false,
            max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x03000000".into()),
            allow_voluntary_exit: true,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: None,
            stage: "full".into(),
            expected_init_id: None,
            pq_psk_file: None,
            pq_psk_stdin: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    (tr, auth, st["device_attest_pk"].as_str().unwrap().to_string())
}

fn admin_last_leaf(tr: &CountingTransport) -> Option<u64> {
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(tr)).unwrap();
    st["admin_xmss_last_leaves"][0].as_u64()
}

#[test]
fn parse_eip8559_v6_json_target_board_binding_negative_matrix() {
    let src_pk = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
    let tgt_pk = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();
    let nonce = [0x33u8; 32];
    let tid = compute_target_bound_transfer_id(&tgt_pk, &nonce).unwrap();
    let gvr = parse_hex_fixed::<32>(GVR_HEX, "gvr").unwrap();
    let mut closed = tz_signer_core::offline_v5::handover::Closed::default();
    closed.import(&[(0, 1)]).unwrap();
    let receipt = [0x77; 48];
    let h_digest = tz_signer_core::offline_v5::handover::compute_handover_attestation_digest(
        &tz_signer_core::offline_v5::handover::HandoverAttestationInput {
            profile: "optee-rpmb-v5",
            genesis_validators_root: gvr,
            xmss_pk: [0x44; 40],
            closed: &closed,
            signed_blocks: &[],
            signed_attestations: &[],
            source_device_pk: src_pk,
            transfer_id: Some(tid),
            revocation_receipt: receipt,
        },
    )
    .unwrap();
    let base = json!({
        "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
        "data": [{
            "pubkey": encode_hex_0x(&[0x44; 40]),
            "used_leaf_ranges": [{"first": "0", "last": "1"}],
            "signed_blocks": [],
            "signed_attestations": [],
            "source_frozen": true,
            "handover_attestation": {
                "attest_schema_version": "1",
                "profile": "optee-rpmb-v5",
                "source_device_id": encode_hex_0x(&src_pk),
                "target_binding": {
                    "target_device_pk": encode_hex_0x(&tgt_pk),
                    "target_nonce": encode_hex_0x(&nonce),
                    "transfer_id": encode_hex_0x(&tid),
                },
                "revocation_receipt": encode_hex_0x(&receipt),
                "evidence": {
                    "source_init_id": encode_hex_0x(&[0x55; 32]),
                    "source_anchor_gen": "5",
                    "source_manifest_hash": encode_hex_0x(&[0x66; 32]),
                    "handover_digest": encode_hex_0x(&h_digest),
                    "signature": encode_hex_0x(&[0x88; 64]),
                }
            }
        }]
    });
    assert!(parse_eip8559_v6_json(&base.to_string()).is_ok());

    let mut small_id = [0u8; 32];
    small_id[0] = 1;
    let small_8: [u8; 32] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut push_mut = |label: &'static str, f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut v = base.clone();
        f(v["data"][0]["handover_attestation"]["target_binding"].as_object_mut().unwrap());
        cases.push((label, v));
    };
    push_mut("missing_target_pk", &|o| { o.remove("target_device_pk"); });
    push_mut("missing_target_nonce", &|o| { o.remove("target_nonce"); });
    push_mut("zero_target_nonce", &|o| { o.insert("target_nonce".into(), json!(encode_hex_0x(&[0; 32]))); });
    push_mut("zero_target_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&[0; 32]))); });
    push_mut("non_canon_target_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&[0xFF; 32]))); });
    push_mut("small_order_1_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&small_id))); });
    push_mut("small_order_8_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&small_8))); });
    push_mut("self_binding_pk", &|o| {
        let self_tid = compute_target_bound_transfer_id(&src_pk, &nonce).unwrap();
        o.insert("target_device_pk".into(), json!(encode_hex_0x(&src_pk)));
        o.insert("transfer_id".into(), json!(encode_hex_0x(&self_tid)));
    });
    push_mut("legacy_transfer_id_mismatch", &|o| {
        o.insert("transfer_id".into(), json!(encode_hex_0x(&[0x85; 32])));
    });
    for (label, doc) in cases {
        assert!(parse_eip8559_v6_json(&doc.to_string()).is_err(), "expected err for {label}");
    }

    let mut nf = base.clone();
    nf["data"][0]["source_frozen"] = json!(false);
    assert!(parse_eip8559_v6_json(&nf.to_string()).is_err());
}

#[test]
fn export_and_import_cli_prechecks_zero_smc_zero_admin_leaf_and_board_c_block() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr_a, auth_a, pk_a) = init_pq_board(tmp.path(), "admin_a.json", [0x11; 32]);
    let (tr_b, auth_b, pk_b) = init_pq_board(tmp.path(), "admin_b.json", [0x22; 32]);
    let (tr_c, auth_c, pk_c) = init_pq_board(tmp.path(), "admin_c.json", [0x33; 32]);

    execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
            erc8517_account: Some(0), auth: auth_a.clone(), transport: dummy_targs(),
        }),
        Some(&tr_a),
    )
    .unwrap();
    let (seed, vrf_seed) = tr_a.inner.with_engine(|e| {
        let s = e.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
        (s.xmss_seed.unwrap(), s.vrf_seed.unwrap())
    });
    let (seed_path, vrf_path) = (tmp.path().join("val_seed.hex"), tmp.path().join("val_vrf.hex"));
    write_private_file_atomic(&seed_path, encode_hex_0x(&seed).as_bytes()).unwrap();
    write_private_file_atomic(&vrf_path, encode_hex_0x(&vrf_seed).as_bytes()).unwrap();

    // 1. Export CLI pre-checks: 0 export SMC & 0 admin leaf consumed on every invalid input!
    let leaf_a_before = admin_last_leaf(&tr_a);
    let out_a = tmp.path().join("frozen_a.json");
    let mut small_id = [0u8; 32];
    small_id[0] = 1;
    let export_bad_cases = [
        (true, None, None),
        (true, Some(encode_hex_0x(&[0u8; 32])), None),
        (true, Some(encode_hex_0x(&[0xFFu8; 32])), None),
        (true, Some(encode_hex_0x(&small_id)), None),
        (true, Some(pk_b.clone()), Some(encode_hex_0x(&[0u8; 32]))),
        (true, Some(pk_a.clone()), None),
        (false, Some(pk_b.clone()), None),
        (false, None, Some(encode_hex_0x(&[0x44u8; 32]))),
    ];
    let mk_exp = |freeze, tpk, tnonce, out, a: &AdminAuthArgs| V25ExportEip8559Args {
        slot_id: Some(0), freeze_for_handover: freeze, all_active_slots: false, reexport_frozen: false,
        target_device_pk: tpk, target_status_file: None, target_nonce: tnonce, out: Some(out),
        signers: a.signers.clone(), nonce: a.nonce,
        confirm_xmss_leaf_jump: a.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
    };
    tr_a.reset();
    for (freeze, tpk, tnonce) in export_bad_cases {
        assert!(execute(
            Command::V25ExportEip8559(mk_exp(freeze, tpk, tnonce, out_a.clone(), &auth_a)),
            Some(&tr_a),
        )
        .is_err());
    }
    assert_eq!(tr_a.export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

    // Non-frozen with stray --target-device-pk / --target-nonce also rejected on a disabled slot (0 SMC)!
    let (tr_dis, auth_dis, _) = init_pq_board(tmp.path(), "admin_dis.json", [0x44; 32]);
    execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0, log_lifetime: 4, mode: "orbit".into(), role: "validator".into(),
            erc8517_account: Some(0), auth: auth_dis.clone(), transport: dummy_targs(),
        }),
        Some(&tr_dis),
    )
    .unwrap();
    execute(
        Command::V25Disable(V25SlotAdminArgs { slot_id: 0, auth: auth_dis.clone(), transport: dummy_targs() }),
        Some(&tr_dis),
    )
    .unwrap();
    let leaf_dis = admin_last_leaf(&tr_dis);
    tr_dis.reset();
    for (tpk, tnonce) in [(Some(pk_b.clone()), None), (None, Some(encode_hex_0x(&[0x55; 32])))] {
        assert!(execute(
            Command::V25ExportEip8559(mk_exp(false, tpk, tnonce, tmp.path().join("nf.json"), &auth_dis)),
            Some(&tr_dis),
        )
        .is_err());
    }
    assert_eq!(tr_dis.export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(admin_last_leaf(&tr_dis), leaf_dis);

    // 2. Valid Board A -> Board B frozen export emits target_device_pk, target_nonce, derived transfer_id.
    let exp_ok = execute(
        Command::V25ExportEip8559(mk_exp(true, Some(pk_b.clone()), None, out_a.clone(), &auth_a)),
        Some(&tr_a),
    )
    .unwrap();
    assert_eq!(exp_ok["target_device_pk"], pk_b);
    let nonce_bytes = parse_hex_fixed::<32>(exp_ok["target_nonce"].as_str().unwrap(), "nonce").unwrap();
    let pk_b_bytes = parse_hex_fixed::<32>(&pk_b, "pk_b").unwrap();
    let expected_tid = compute_target_bound_transfer_id(&pk_b_bytes, &nonce_bytes).unwrap();
    assert_eq!(exp_ok["transfer_id"], encode_hex_0x(&expected_tid));

    // Import same validator seed into Board B and Board C pinned to pk_a.
    for (tr_x, auth_x) in [(&tr_b, &auth_b), (&tr_c, &auth_c)] {
        execute(
            Command::V25ImportValidator(V25ImportValidatorArgs {
                slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                erc8517_account: None, expected_source_device_pk: Some(pk_a.clone()),
                xmss_seed_file: seed_path.clone(), bls_sk_file: None, vrf_seed_file: Some(vrf_path.clone()),
                pq_psk_file: None, pq_psk_stdin: false, auth: auth_x.clone(), transport: dummy_targs(),
            }),
            Some(tr_x),
        )
        .unwrap();
    }

    // 3. Board C rejects untouched A->B file (CLI target_device_pk pre-check) AND tampered target_device_pk
    //    (parser transfer_id derivation check) with 0 import SMC & 0 admin leaf consumed!
    let leaf_c = admin_last_leaf(&tr_c);
    tr_c.reset();
    let err_c1 = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: out_a.clone(), slot_id: Some(0), all_slots: false, transfer_id: None,
            expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
            require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
            auth: auth_c.clone(), transport: dummy_targs(),
        }),
        Some(&tr_c),
    )
    .unwrap_err();
    assert!(err_c1.contains("target_device_pk mismatch"), "unexpected: {err_c1}");

    let tampered_path = tmp.path().join("tampered_for_c.json");
    let mut tampered_doc: Value = serde_json::from_str(&fs::read_to_string(&out_a).unwrap()).unwrap();
    tampered_doc["data"][0]["handover_attestation"]["target_binding"]["target_device_pk"] = json!(pk_c);
    fs::write(&tampered_path, serde_json::to_string_pretty(&tampered_doc).unwrap()).unwrap();
    let err_c2 = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: tampered_path, slot_id: Some(0), all_slots: false, transfer_id: None,
            expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
            require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
            auth: auth_c, transport: dummy_targs(),
        }),
        Some(&tr_c),
    )
    .unwrap_err();
    assert!(err_c2.contains("EIP-8559-TARGET-BIND-V1"), "unexpected: {err_c2}");
    assert_eq!(tr_c.import_calls.load(Ordering::SeqCst), 0);
    assert_eq!(admin_last_leaf(&tr_c), leaf_c);

    // 4. Board B rejects mismatched --transfer-id in CLI layer (0 import SMC & 0 admin leaf consumed),
    //    then unlocks cleanly when --transfer-id is omitted!
    let leaf_b = admin_last_leaf(&tr_b);
    tr_b.reset();
    let err_tid = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: out_a.clone(), slot_id: Some(0), all_slots: false, transfer_id: Some(encode_hex_0x(&[0x99; 32])),
            expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
            require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
            auth: auth_b.clone(), transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap_err();
    assert!(err_tid.contains("--transfer-id"), "unexpected: {err_tid}");
    assert_eq!(tr_b.import_calls.load(Ordering::SeqCst), 0);
    assert_eq!(admin_last_leaf(&tr_b), leaf_b);

    let imp_b = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: out_a, slot_id: Some(0), all_slots: false, transfer_id: None,
            expected_source_device_pk: Some(pk_a), allow_unfrozen_merge: false,
            require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: true,
            auth: auth_b, transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();
    assert_eq!(imp_b["unlocked_handover_lock"], true);
    assert_eq!(imp_b["verified_tombstone"], true);
    assert_eq!(imp_b["handover_state"], "UnlockedByTombstone");
}
