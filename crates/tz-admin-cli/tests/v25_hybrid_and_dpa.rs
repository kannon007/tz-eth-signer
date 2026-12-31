#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! End-to-end hybrid PQ admin signer sync with TA `admin_xmss_last_leaves`,
//! bad `upper_path` DPA 3-strike lockout, non-auto-unlock EIP-8559 import, and `v25-reset-dpa`.

use std::fs;

use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::cli_v25::{
    V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25InitArgs, V25PromoteArgs,
    V25SignPopArgs, V25SlotAdminArgs,
};
use tz_admin_cli::commands::execute;
use tz_admin_cli::v25_admin_signer::{generate_v25_admin_keyfile, v25_journal_path};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::{V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS};
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};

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

fn init_single_pq_admin(
    tmp: &tempfile::TempDir,
) -> (
    InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    AdminAuthArgs,
) {
    let k0_path = tmp.path().join("admin0.json");
    let k0 = generate_v25_admin_keyfile(&k0_path, true, 6, false).unwrap();
    let admin_key = k0["admin_key_spec"].as_str().unwrap().to_string();
    let signer = format!("0:file:{}", k0_path.display());
    let auth = AdminAuthArgs {
        signers: vec![signer.clone()],
        nonce: None,
        confirm_xmss_leaf_jump: Vec::new(),
    };
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x66; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let tr = InProcessTransport::new(eng);
    execute(
        Command::V25Init(V25InitArgs {
            gvr: GVR_HEX.into(),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            mode: "orbit".into(),
            threshold: 1,
            v25_admin_keys: vec![admin_key],
            min_epoch: 0,
            max_epoch: 10_000,
            fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            allow_any_fee_recipient: false,
            max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x03000000".into()),
            allow_voluntary_exit: false,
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
    (tr, auth)
}

#[test]
fn hybrid_pq_signer_recovers_after_deleted_local_journal_using_ta_last_leaves() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth) = init_single_pq_admin(&tmp);

    // Generate slot 0 -> TA records leaf 1.
    let gen0 = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 0,
            log_lifetime: 4,
            mode: "orbit".into(),
            role: "builder".into(),
            erc8517_account: None,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(gen0["v25_admin_nonce"], 1);

    // Delete local .xmss-journal.json (simulating operator running from a fresh workstation).
    let jpath = v25_journal_path(tmp.path());
    assert!(jpath.exists());
    fs::remove_file(&jpath).unwrap();

    // Next command fetches live admin_xmss_last_leaves=[Some(1)] from CMD_STATUS_V25 and signs at leaf 2!
    let gen1 = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 1,
            log_lifetime: 4,
            mode: "orbit".into(),
            role: "builder".into(),
            erc8517_account: None,
            auth,
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(gen1["v25_admin_nonce"], 2);
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(st["admin_xmss_last_leaves"], serde_json::json!([2]));
}

#[test]
fn dpa_lockout_not_auto_unlocked_by_eip8559_import_and_reset_by_v25_reset_dpa() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth) = init_single_pq_admin(&tmp);

    // Promote a finalized b = 32 slot 0 so bad upper_path triggers DPA strikes.
    let mut ceremony =
        V25ProductionCeremony::new(0, V5Mode::Orbit, Erc8517Role::Builder, None, [0x99; 32], None);
    ceremony.gen = 1;
    ceremony.next_chunk = V25_PRODUCTION_CHUNKS;
    ceremony.next_subchunk = 0;
    ceremony.final_root = Some([0xCD; 20]);
    let raw_cer = ceremony.encode().unwrap();
    let mut storage = tr.with_engine(|eng| eng.storage().clone());
    storage.write_raw_object(V5_OBJ_CEREMONY_A, &raw_cer).unwrap().unwrap();
    storage.write_raw_object(V5_OBJ_CEREMONY_B, &raw_cer).unwrap().unwrap();
    let reopened = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x66; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let tr2 = InProcessTransport::new(reopened);

    execute(
        Command::V25Promote(V25PromoteArgs {
            slot_id: 0,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr2),
    )
    .unwrap();

    // Send 3 bad 22-node upper_path proofs via v25-sign-pop -> triggers 3-strike DPA lockout.
    let bad_witness_path = tmp.path().join("bad_upper_path.json");
    let bad_nodes: Vec<String> = (0..22).map(|i| encode_hex_0x(&[i as u8; 20])).collect();
    fs::write(&bad_witness_path, serde_json::to_string(&bad_nodes).unwrap()).unwrap();
    let bld_bls = tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&[0x55; 32])
        .unwrap()
        .public_key()
        .unwrap();
    let bld_bls_hex = encode_hex_0x(&bld_bls);
    for strike in 1..=3u64 {
        let err = execute(
            Command::V25SignPop(V25SignPopArgs {
                slot_id: 0,
                bls_pk: Some(bld_bls_hex.clone()),
                pop_leaf: Some(0),
                sweep_threshold: 2048,
                lip46_node_operator_id: None,
                lip46_key_index: None,
                upper_path: Some(format!("@{}", bad_witness_path.display())),
                out: None,
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr2),
        )
        .unwrap_err();
        assert!(err.contains("InvalidWitness"), "strike {strike} unexpected err: {err}");
    }

    let st_locked = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!(st_locked["slots"][0]["dpa_strikes"], 3);
    assert_eq!(st_locked["v25_admin_nonce"], 4);

    // Active (non-tombstoned) DPA-locked slot refuses non-frozen export, and importing EIP-8559
    // with --confirm-signer-stopped MUST keep dpa_strikes == 3!
    let h_path = tmp.path().join("handover_dpa.json");
    assert!(execute(
        Command::V25ExportEip8559(V25ExportEip8559Args {
            slot_id: Some(0),
            freeze_for_handover: false,
            all_active_slots: false,
            reexport_frozen: false,
            target_device_pk: None,
            target_status_file: None,
            target_nonce: None,
            out: Some(h_path.clone()),
            signers: auth.signers.clone(),
            nonce: auth.nonce,
            confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr2),
    )
    .is_err());

    let pk0_hex = st_locked["slots"][0]["xmss_pk"].as_str().unwrap();
    let doc = serde_json::json!({
        "metadata": {
            "interchange_format_version": "6",
            "genesis_validators_root": GVR_HEX
        },
        "data": [{
            "pubkey": pk0_hex,
            "used_leaf_ranges": [{"first": "0", "last": "1"}],
            "signed_blocks": [],
            "signed_attestations": []
        }]
    });
    fs::write(&h_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    let imp = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: h_path,
            slot_id: None,
            all_slots: false,
            transfer_id: None,
            expected_source_device_pk: None,
            allow_unfrozen_merge: true,
            require_tombstone: false,
            confirm_signer_stopped: true,
            expect_all_locked_unlocked: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr2),
    )
    .unwrap();
    assert_eq!(imp["dpa_strikes"], 3, "DPA-locked slot must NOT auto-unlock on EIP-8559 import");

    // Explicit v25-reset-dpa clears dpa_strikes to 0.
    let reset = execute(
        Command::V25ResetDpa(V25SlotAdminArgs {
            slot_id: 0,
            auth,
            transport: dummy_targs(),
        }),
        Some(&tr2),
    )
    .unwrap();
    assert_eq!(reset["dpa_lockout_reset"], true);
    let st_after = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!(st_after["slots"][0]["dpa_strikes"], 0);
}

#[test]
fn v25_cli_ceremony_generate_status_and_promote_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth) = init_single_pq_admin(&tmp);

    // Start b = 32 streaming ceremony on slot 2.
    let gen = execute(
        Command::V25Generate(V25GenerateArgs {
            slot_id: 2,
            log_lifetime: 32,
            mode: "orbit".into(),
            role: "validator".into(),
            erc8517_account: None,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr),
    )
    .unwrap();
    assert_eq!(gen["slot_id"], 2);
    assert_eq!(gen["ceremony_initialized"], true);
    assert_eq!(gen["v25_admin_nonce"], 1);

    // Persist finalized ceremony frontier and reopen SignerEngine cleanly from storage.
    let expected_root = [0xABu8; 20];
    let mut ceremony = V25ProductionCeremony::new(
        2, V5Mode::Orbit, Erc8517Role::Validator, None, [0x77; 32], Some([0x88; 32]),
    );
    ceremony.gen = 2;
    ceremony.next_chunk = V25_PRODUCTION_CHUNKS;
    ceremony.next_subchunk = 0;
    ceremony.final_root = Some(expected_root);
    if let Some(ref mut vrf) = ceremony.vrf {
        vrf.next_batch = 1 << 22;
        vrf.final_root = Some([0xEF; 40]);
    }
    let expected_pk = ceremony.public_key().unwrap();
    let raw_cer = ceremony.encode().unwrap();

    let mut storage = tr.with_engine(|eng| eng.storage().clone());
    storage.write_raw_object(V5_OBJ_CEREMONY_A, &raw_cer).unwrap().unwrap();
    storage.write_raw_object(V5_OBJ_CEREMONY_B, &raw_cer).unwrap().unwrap();
    let reopened = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x66; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let tr2 = InProcessTransport::new(reopened);

    let st_before = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!(st_before["active_ceremony"]["slot_id"], 2);
    assert_eq!(st_before["active_ceremony"]["finalized"], true);
    assert_eq!(st_before["active_ceremony"]["final_root"], encode_hex_0x(&expected_root));
    assert_eq!(st_before["active_ceremony"]["promoted"], false);

    // 12. v25-promote promotes ceremony using live v25_admin_nonce = 2!
    let promoted = execute(
        Command::V25Promote(V25PromoteArgs {
            slot_id: 2,
            auth,
            transport: dummy_targs(),
        }),
        Some(&tr2),
    )
    .unwrap();
    assert_eq!(promoted["slot_id"], 2);
    assert_eq!(promoted["promoted"], true);
    assert_eq!(promoted["v25_admin_nonce"], 2);
    assert_eq!(promoted["xmss_pk"], encode_hex_0x(expected_pk.as_bytes()));

    let st_after = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!(st_after["active_ceremony"]["promoted"], true);
    assert_eq!(st_after["active_slot_count"], 1);
    assert_eq!(st_after["slots"][0]["slot_id"], 2);
}
