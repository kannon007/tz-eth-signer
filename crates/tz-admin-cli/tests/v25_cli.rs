#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Zero-mock end-to-end closed-loop tests for all 12 `tz-admin-cli` V5 / v0.25 subcommands
//! against real in-memory `SignerEngine` (`V5CleanSlate`) using hybrid `Ed25519 + leanXMSS v0.25`
//! M-of-N governance, live `v25_admin_nonce`, and live `admin_xmss_last_leaves`.

use std::fs;

use ed25519_dalek::SigningKey;
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::cli_v25::{
    V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25InitArgs, V25RegisterArgs,
    V25RotatePolicyArgs, V25SignPopArgs, V25SlotAdminArgs,
};
use tz_admin_cli::commands::execute;
use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, LeanXmssV25Signature};

const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
const GFV_HEX: &str = "0x00000000";
const CAPELLA_FV_HEX: &str = "0x03000000";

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

fn new_v5_transport(
    seed: u8,
) -> InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock> {
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([seed; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    InProcessTransport::new(eng)
}

fn make_init_args(
    threshold: u8,
    admin_keys: Vec<String>,
    signers: Vec<String>,
    stage: &str,
    expected_init_id: Option<String>,
) -> V25InitArgs {
    V25InitArgs {
        gvr: GVR_HEX.into(),
        gfv: GFV_HEX.into(),
        chain_id: 1,
        network: "mainnet".into(),
        preset: "mainnet".into(),
        mode: "orbit".into(),
        threshold,
        v25_admin_keys: admin_keys,
        min_epoch: 0,
        max_epoch: 10_000,
        fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
        allow_any_fee_recipient: false,
        max_gas_limit: 36_000_000,
        capella_fork_version: Some(CAPELLA_FV_HEX.into()),
        allow_voluntary_exit: false,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        stage: stage.into(),
        expected_init_id,
        pq_psk_file: None,
        pq_psk_stdin: false,
        auth: AdminAuthArgs { signers, nonce: None, confirm_xmss_leaf_jump: Vec::new() },
        transport: dummy_targs(),
    }
}

#[test]
fn v25_cli_full_12_subcommand_closed_loop_with_live_nonce() {
    let tmp = tempfile::tempdir().unwrap();
    let k0_path = tmp.path().join("admin0.json");
    let k1_path = tmp.path().join("admin1.json");
    let k0 = generate_v25_admin_keyfile(&k0_path, true, 6, false).unwrap();
    let k1 = generate_v25_admin_keyfile(&k1_path, true, 6, false).unwrap();

    let admin_keys = vec![
        k0["admin_key_spec"].as_str().unwrap().to_string(),
        k1["admin_key_spec"].as_str().unwrap().to_string(),
    ];
    let signers = vec![
        format!("0:file:{}", k0_path.display()),
        format!("1:file:{}", k1_path.display()),
    ];
    let auth = AdminAuthArgs { signers: signers.clone(), nonce: None, confirm_xmss_leaf_jump: Vec::new() };
    let tr = new_v5_transport(0x33);

    // 0. Fresh disk starts in B0.
    let st0 = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(st0["boot_state"], "B0");
    assert_eq!(st0["v25_admin_nonce"], 0);

    // 1. Clean-slate resumable v25-init: S1Preparing -> resume FullBootstrap with expected_init_id.
    let init_s1 = execute(
        Command::V25Init(make_init_args(2, admin_keys.clone(), signers.clone(), "s1", None)),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(init_s1["boot_state"], "P1");
    let init_id = init_s1["init_id"].as_str().unwrap().to_string();

    let init_full = execute(
        Command::V25Init(make_init_args(2, admin_keys, signers, "full", Some(init_id.clone()))),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(init_full["ok"], true);
    assert_eq!(init_full["boot_state"], "P5Sealed");
    assert_eq!(init_full["init_id"], init_id);

    // 2. v25-status verifies operational state, live nonce = 0, and initial XMSS leaves recorded.
    let st1 = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(st1["boot_state"], "P5Sealed");
    assert_eq!(st1["v25_admin_nonce"], 0);
    assert_eq!(st1["admin_xmss_last_leaves"], serde_json::json!([1, 1]));
    assert!(st1["telemetry"].is_object());

    // 3. v25-generate Validator slot 0 (Orbit, ERC-8517 account 7) & Builder slot 1 (Fixed) using LIVE nonce!
    let gen0 = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0,
            log_lifetime: 4,
            mode: "orbit".into(),
            role: "validator".into(),
            erc8517_account: Some(7),
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(gen0["slot_id"], 0);
    assert_eq!(gen0["v25_admin_nonce"], 1);
    assert_eq!(gen0["ceremony_initialized"], false);
    let bls0_hex = gen0["bls_pk"].as_str().unwrap().to_string();
    let xmss0_hex = gen0["xmss_pk"].as_str().unwrap().to_string();

    let gen1 = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 1,
            log_lifetime: 4,
            mode: "fixed".into(),
            role: "builder".into(),
            erc8517_account: None,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(gen1["slot_id"], 1);
    assert_eq!(gen1["v25_admin_nonce"], 2);
    assert!(gen1["bls_pk"].is_null());

    // 4. v25-pubkeys lists both provisioned slots.
    let pks = execute(Command::V25Pubkeys { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(pks.as_array().unwrap().len(), 2);

    // 5. v25-sign-pop on Validator slot 0 (80 B pq_data, pop_leaf = 2) and Builder slot 1 (40 B pq_data).
    let pop_out = tmp.path().join("pop_s0.json");
    let pop0 = execute(
        Command::V25SignPop(V25SignPopArgs {
            slot_id: 0,
            bls_pk: Some(bls0_hex.clone()),
            pop_leaf: Some(2),
            sweep_threshold: 2048,
            lip46_node_operator_id: None,
            lip46_key_index: None,
            upper_path: None,
            out: Some(pop_out.clone()),
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(pop0["pop_leaf"], 2);
    assert_eq!(pop0["v25_admin_nonce"], 3);
    assert_eq!(pop0["value"], "0");
    assert_eq!(parse_hex_vec(pop0["data"].as_str().unwrap(), "cd").unwrap().len(), 2394);
    assert!(pop_out.exists());
    let pop0_sig_hex = pop0["signature"].as_str().unwrap().to_string();
    let pop0_msg_bytes: [u8; 40] =
        parse_hex_vec(pop0["pop_message"].as_str().unwrap(), "msg").unwrap().try_into().unwrap();
    let xmss0_pk =
        LeanXmssV25PublicKey::try_from_slice(&parse_hex_vec(&xmss0_hex, "pk").unwrap()).unwrap();
    let pop0_sig =
        LeanXmssV25Signature::try_from_slice(&parse_hex_vec(&pop0_sig_hex, "sig").unwrap())
            .unwrap();
    assert!(xmss_v25::verify(&xmss0_pk, &pop0_msg_bytes, &pop0_sig).is_ok());

    // 6. v25-register on slot 0 using the signed PoP signature.
    let reg0 = execute(
        Command::V25Register(V25RegisterArgs {
            slot_id: 0,
            xmss_pk: xmss0_hex.clone(),
            bls_pk: Some(bls0_hex.clone()),
            vrf_root: None,
            proof_of_possession: pop0_sig_hex,
            xmss_root_finalized: true,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(reg0["registered"], true);
    assert_eq!(reg0["pop_leaf"], 2);
    assert_eq!(reg0["v25_admin_nonce"], 4);

    let pop1 = execute(
        Command::V25SignPop(V25SignPopArgs {
            slot_id: 1,
            bls_pk: Some(bls0_hex),
            pop_leaf: None,
            sweep_threshold: 2048,
            lip46_node_operator_id: None,
            lip46_key_index: None,
            upper_path: None,
            out: None,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(pop1["slot_id"], 1);
    assert_eq!(pop1["v25_admin_nonce"], 5);
    assert_eq!(parse_hex_vec(pop1["pq_data"].as_str().unwrap(), "pq").unwrap().len(), 40);
    assert_eq!(parse_hex_vec(pop1["data"].as_str().unwrap(), "cd").unwrap().len(), 2352);

    // 7. v25-rotate-policy: switch slot 0 from Orbit to Fixed + extend EpochLease.
    let rot = execute(
        Command::V25RotatePolicy(V25RotatePolicyArgs {
            slot_id: Some(0),
            mode: Some("fixed".into()),
            min_epoch: Some(10),
            max_epoch: Some(50_000),
            threshold: None,
            v25_admin_keys: Vec::new(),
            preset: None,
            fee_recipients: Vec::new(),
            allow_any_fee_recipient: None,
            max_gas_limit: None,
            capella_fork_version: None,
            allow_voluntary_exit: None,
            allow_deposit: None,
            allow_builder_request_auth: None,
            genesis_time: None,
            directory_generation: None,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(rot["ok"], true);
    assert_eq!(rot["v25_admin_nonce"], 6);

    // 8. v25-disable on slot 1 + 9. v25-reset-dpa on slot 0.
    let dis1 = execute(
        Command::V25Disable(V25SlotAdminArgs {
            slot_id: 1,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(dis1["disabled"], true);
    assert_eq!(dis1["v25_admin_nonce"], 7);

    let r_dpa = execute(
        Command::V25ResetDpa(V25SlotAdminArgs {
            slot_id: 0,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(r_dpa["dpa_lockout_reset"], true);
    assert_eq!(r_dpa["v25_admin_nonce"], 8);

    // 10. v25-export-eip8559 (non-frozen snapshot of slot 1) + 11. v25-import-eip8559 back into disabled slot 1.
    let h1_path = tmp.path().join("handover_s1.json");
    let exp1 = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: Some(1),
            freeze_for_handover: false,
            all_active_slots: false,
            reexport_frozen: false,
            target_device_pk: None,
            target_status_file: None,
            target_nonce: None,
            out: Some(h1_path.clone()),
            signers: auth.signers.clone(),
            nonce: auth.nonce,
            confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(exp1["interchange_format_version"], "6");
    assert_eq!(exp1["frozen"], false);
    assert!(exp1["revocation_receipt"].is_null());
    assert_eq!(exp1["v25_admin_nonce"], 9);

    // Add extra closed interval [0, 3] in canonical EIP-8559 Draft v6 JSON and import into tombstoned slot 1 -> MUST NOT auto-unlock!
    let mut doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&h1_path).unwrap()).unwrap();
    assert_eq!(doc["metadata"]["interchange_format_version"], "6");
    assert!(doc.get("closed_intervals").is_none());
    doc["data"][0]["used_leaf_ranges"] = serde_json::json!([{"first": "0", "last": "3"}]);
    fs::write(&h1_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    let imp1 = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: h1_path,
            slot_id: None,
            all_slots: false,
            transfer_id: None,
            expected_source_device_pk: None,
            allow_unfrozen_merge: true,
            require_tombstone: false,
            confirm_signer_stopped: false,
            expect_all_locked_unlocked: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(imp1["slot_id"], 1);
    assert_eq!(imp1["merged_interval_count"], 1);
    assert_eq!(imp1["tombstoned"], true, "disabled slot must NOT auto-unlock on EIP-8559 import");
    assert_eq!(imp1["v25_admin_nonce"], 10);

    // 10b. v25-export-eip8559 --freeze-for-handover emits 48B revocation_receipt & permanently freezes TA.
    let frozen_path = tmp.path().join("handover_frozen.json");
    let target_pk_hex = encode_hex_0x(&SigningKey::from_bytes(&[0x9A; 32]).verifying_key().to_bytes());
    let exp_frozen = execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: Some(0),
            freeze_for_handover: true,
            all_active_slots: false,
            reexport_frozen: false,
            target_device_pk: Some(target_pk_hex.clone()),
            target_status_file: None,
            target_nonce: None,
            out: Some(frozen_path.clone()),
            signers: auth.signers,
            nonce: auth.nonce,
            confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(exp_frozen["frozen"], true);
    assert_eq!(exp_frozen["target_device_pk"], target_pk_hex);
    assert_eq!(exp_frozen["target_nonce"].as_str().unwrap().len(), 66);
    assert_eq!(exp_frozen["transfer_id"].as_str().unwrap().len(), 66);
    assert_eq!(exp_frozen["v25_admin_nonce"], 11);
    let receipt_hex = exp_frozen["revocation_receipt"].as_str().unwrap();
    assert_eq!(parse_hex_vec(receipt_hex, "receipt").unwrap().len(), 48);
    assert!(frozen_path.exists());

    let st_revoked = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(st_revoked["boot_state"], "F3");
    assert_eq!(st_revoked["storage_fault"], "RevokedTombstone");
}
