#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Hybrid PQ admin signer TA leaf-sync, bad `upper_path` DPA 3-strike lockout,
//! non-auto-unlock EIP-8559 import, `v25-reset-dpa`, and `v25-promote` CLI tests.

mod common;

use std::fs;

use common::{dummy_targs, export_args, import_args, init_board_opts, GVR_HEX};
use tz_admin_cli::cli::Command;
use tz_admin_cli::cli_v25::{
    V25GenerateArgs, V25PromoteArgs, V25SignPopArgs, V25SlotAdminArgs, V25SlotProvisionArgs,
};
use tz_admin_cli::commands::execute;
use tz_admin_cli::v25_admin_signer::v25_journal_path;
use tz_signer_core::ledger::storage::{V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS};
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::InProcessTransport;
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

fn reopen_with_ceremony(
    tr: &common::CountingTransport, ceremony: &V25ProductionCeremony,
) -> InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock> {
    let raw = ceremony.encode().unwrap();
    let mut storage = tr.inner.with_engine(|eng| eng.storage().clone());
    storage.write_raw_object(V5_OBJ_CEREMONY_A, &raw).unwrap().unwrap();
    storage.write_raw_object(V5_OBJ_CEREMONY_B, &raw).unwrap().unwrap();
    InProcessTransport::new(
        SignerEngine::open(storage, DeterministicTestRng::new([0x66; 32]), TestMonotonicClock::new(100_000)).unwrap(),
    )
}

#[test]
fn hybrid_pq_signer_recovers_after_deleted_local_journal_using_ta_last_leaves() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth, _, _) = init_board_opts(tmp.path(), "admin0.json", true, 6, [0x66; 32], 10_000, false);

    let mk_gen = |slot_id| V25GenerateArgs {
        slot: V25SlotProvisionArgs { slot_id, log_lifetime: 4, mode: "orbit".into(), role: "builder".into(), erc8517_account: None },
        auth: auth.clone(), transport: dummy_targs(),
    };
    assert_eq!(execute(Command::V25Generate(mk_gen(0)), Some(&tr)).unwrap()["v25_admin_nonce"], 1);
    let jpath = v25_journal_path(tmp.path());
    assert!(jpath.exists());
    fs::remove_file(&jpath).unwrap();

    // Recovers live admin_xmss_last_leaves=[Some(1)] from CMD_STATUS_V25 and signs at leaf 2.
    assert_eq!(execute(Command::V25Generate(mk_gen(1)), Some(&tr)).unwrap()["v25_admin_nonce"], 2);
    let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
    assert_eq!(st["admin_xmss_last_leaves"], serde_json::json!([2]));
}

#[test]
fn dpa_lockout_not_auto_unlocked_by_eip8559_import_and_reset_by_v25_reset_dpa() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth, _, _) = init_board_opts(tmp.path(), "admin0.json", true, 6, [0x66; 32], 10_000, false);

    let mut cer = V25ProductionCeremony::new(0, V5Mode::Orbit, Erc8517Role::Builder, None, [0x99; 32], None);
    cer.gen = 1;
    cer.next_chunk = V25_PRODUCTION_CHUNKS;
    cer.final_root = Some([0xCD; 20]);
    let tr2 = reopen_with_ceremony(&tr, &cer);

    execute(Command::V25Promote(V25PromoteArgs { slot_id: 0, auth: auth.clone(), transport: dummy_targs() }), Some(&tr2)).unwrap();

    // 3 bad 22-node upper_path proofs via v25-sign-pop -> 3-strike DPA lockout.
    let bad_witness_path = tmp.path().join("bad_upper_path.json");
    let bad_nodes: Vec<String> = (0..22).map(|i| encode_hex_0x(&[i as u8; 20])).collect();
    fs::write(&bad_witness_path, serde_json::to_string(&bad_nodes).unwrap()).unwrap();
    let bld_bls_hex = encode_hex_0x(&tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&[0x55; 32]).unwrap().public_key().unwrap());
    for strike in 1..=3u64 {
        let err = execute(Command::V25SignPop(V25SignPopArgs {
            slot_id: 0, bls_pk: Some(bld_bls_hex.clone()), pop_leaf: Some(0), sweep_threshold: 2048,
            lip46_node_operator_id: None, lip46_key_index: None,
            upper_path: Some(format!("@{}", bad_witness_path.display())), out: None,
            auth: auth.clone(), transport: dummy_targs(),
        }), Some(&tr2)).unwrap_err();
        assert!(err.contains("InvalidWitness"), "strike {strike}: {err}");
    }
    let st_locked = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!((st_locked["slots"][0]["dpa_strikes"].as_u64(), st_locked["v25_admin_nonce"].as_u64()), (Some(3), Some(4)));

    // Active DPA-locked slot refuses non-frozen export, and import preserves dpa_strikes == 3.
    let h_path = tmp.path().join("handover_dpa.json");
    assert!(execute(Command::V25ExportEip8559(export_args(Some(0), false, None, None, None, Some(h_path.clone()), &auth)), Some(&tr2)).is_err());

    fs::write(&h_path, serde_json::to_string_pretty(&serde_json::json!({
        "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
        "data": [{ "pubkey": st_locked["slots"][0]["xmss_pk"].as_str().unwrap(), "used_leaf_ranges": [{"first": "0", "last": "1"}], "signed_blocks": [], "signed_attestations": [] }]
    })).unwrap()).unwrap();
    let mut imp_req = import_args(h_path, None, &auth);
    imp_req.allow_unfrozen_merge = true;
    imp_req.require_tombstone = false;
    imp_req.confirm_signer_stopped = true;
    assert_eq!(execute(Command::V25ImportEip8559(imp_req), Some(&tr2)).unwrap()["dpa_strikes"], 3);

    assert_eq!(execute(Command::V25ResetDpa(V25SlotAdminArgs { slot_id: 0, auth, transport: dummy_targs() }), Some(&tr2)).unwrap()["dpa_lockout_reset"], true);
    assert_eq!(execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap()["slots"][0]["dpa_strikes"], 0);
}

#[test]
fn v25_cli_ceremony_generate_status_and_promote_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let (tr, auth, _, _) = init_board_opts(tmp.path(), "admin0.json", true, 6, [0x66; 32], 10_000, false);

    let gen = execute(Command::V25Generate(V25GenerateArgs {
        slot: V25SlotProvisionArgs { slot_id: 2, log_lifetime: 32, mode: "orbit".into(), role: "validator".into(), erc8517_account: None },
        auth: auth.clone(), transport: dummy_targs(),
    }), Some(&tr)).unwrap();
    assert_eq!((gen["slot_id"].as_u64(), gen["ceremony_initialized"].as_bool(), gen["v25_admin_nonce"].as_u64()), (Some(2), Some(true), Some(1)));

    let expected_root = [0xABu8; 20];
    let mut cer = V25ProductionCeremony::new(2, V5Mode::Orbit, Erc8517Role::Validator, None, [0x77; 32], Some([0x88; 32]));
    cer.gen = 2;
    cer.next_chunk = V25_PRODUCTION_CHUNKS;
    cer.final_root = Some(expected_root);
    if let Some(ref mut vrf) = cer.vrf { vrf.next_batch = 1 << 22; vrf.final_root = Some([0xEF; 40]); }
    let expected_pk = cer.public_key().unwrap();
    let tr2 = reopen_with_ceremony(&tr, &cer);

    let st_b = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!(
        (st_b["active_ceremony"]["slot_id"].as_u64(), st_b["active_ceremony"]["finalized"].as_bool(), st_b["active_ceremony"]["final_root"].as_str(), st_b["active_ceremony"]["promoted"].as_bool()),
        (Some(2), Some(true), Some(encode_hex_0x(&expected_root).as_str()), Some(false))
    );

    let promoted = execute(Command::V25Promote(V25PromoteArgs { slot_id: 2, auth, transport: dummy_targs() }), Some(&tr2)).unwrap();
    assert_eq!(
        (promoted["slot_id"].as_u64(), promoted["promoted"].as_bool(), promoted["v25_admin_nonce"].as_u64(), promoted["xmss_pk"].as_str()),
        (Some(2), Some(true), Some(2), Some(encode_hex_0x(expected_pk.as_bytes()).as_str()))
    );
    let st_a = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr2)).unwrap();
    assert_eq!((st_a["active_ceremony"]["promoted"].as_bool(), st_a["active_slot_count"].as_u64(), st_a["slots"][0]["slot_id"].as_u64()), (Some(true), Some(1), Some(2)));
}
