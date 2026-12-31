#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Canonical EIP-8559 Draft v6 JSON codec, strict validation, real `test-vectors/eip8559/`
//! offline signature/tombstone verification, Board A -> Board B CLI handover lock & unlock,
//! and `v25-import-validator` / `v25-emergency-recover` end-to-end tests.

#[path = "common/v25_eip8559_gen.rs"]
mod v25_eip8559_gen;

use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::cli_v25::{
    V25EmergencyRecoverArgs, V25ImportEip8559Args, V25ImportValidatorArgs, V25InitArgs,
};
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_json::{
    parse_eip8559_v6_json, resolve_eip8559_target, LEGACY_RC1_LAYOUT_ERR,
};
use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::offline_v5::boot_seal::{
    compute_revocation_anchor, AnchorV5, ANCHOR_FLAG_REVOKED,
};
use tz_signer_core::offline_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed};
use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25ConsensusDuty};
use tz_signer_wire::pq_v25_ext::{SignV25Request, ValidatorTargetV25};
use tz_signer_wire::{BeaconBlockHeader, Fork, ForkInfo};
use v25_eip8559_gen::{
    build_real_hoodi_vectors, HOODI_BOARD_B_RNG_SEED, HOODI_CHAIN_ID, HOODI_GFV, HOODI_GVR_HEX,
    HOODI_TARGET_NONCE,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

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

#[test]
fn strict_eip8559_v6_schema_validation_multikey_and_rejections() {
    let pk1 = encode_hex_0x(&[0x11; 40]);
    let pk2 = encode_hex_0x(&[0x22; 40]);
    let multi = json!({
        "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX },
        "data": [
            { "pubkey": pk1, "used_leaf_ranges": [{"first": "0", "last": "2"}], "signed_blocks": [{"slot": "32"}], "signed_attestations": [{"source_epoch": "0", "target_epoch": "1"}] },
            { "pubkey": pk2, "used_leaf_ranges": [{"first": "0", "last": "0"}], "signed_blocks": [], "signed_attestations": [] }
        ]
    });
    let parsed = parse_eip8559_v6_json(&multi.to_string()).unwrap();
    let known = vec![(0, [0x11; 40]), (1, [0x22; 40])];
    assert!(resolve_eip8559_target(&parsed, None, &known).is_err());
    let r1 = resolve_eip8559_target(&parsed, Some(1), &known).unwrap();
    assert_eq!(r1.slot_id, 1);
    assert!(r1.highest_block_slot.is_none() && r1.highest_source_epoch.is_none());

    let legacy = json!({ "format_version": 6, "slot_id": 0, "closed_intervals": [{"first": 0, "last": 1}] });
    assert_eq!(parse_eip8559_v6_json(&legacy.to_string()).unwrap_err(), LEGACY_RC1_LAYOUT_ERR);

    let bad_docs: Vec<Value> = vec![
        json!({ "metadata": { "interchange_format_version": 6, "genesis_validators_root": HOODI_GVR_HEX }, "data": [] }),
        json!({ "metadata": { "interchange_format_version": "06", "genesis_validators_root": HOODI_GVR_HEX }, "data": [] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": 0, "last": "1"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "01", "last": "2"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "+1", "last": "2"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "-1", "last": "2"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "0", "last": "4294967296"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "5", "last": "3"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [], "signed_blocks": [], "signed_attestations": [{"source_epoch": "7", "target_epoch": "7"}]}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [], "signed_blocks": [], "signed_attestations": [{"source_epoch": "8", "target_epoch": "7"}]}] }),
        json!({ "metadata": { "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX }, "data": [{"pubkey": pk1, "used_leaf_ranges": [], "signed_blocks": [], "signed_attestations": [{"source_epoch": "1", "target_epoch": "10"}, {"source_epoch": "2", "target_epoch": "9"}]}] }),
    ];
    for d in bad_docs {
        assert!(parse_eip8559_v6_json(&d.to_string()).is_err(), "expected error for {d}");
    }
}

#[test]
fn real_hoodi_vectors_offline_verify_and_board_b_cli_handover_and_emergency_recover() {
    let vecs = build_real_hoodi_vectors();
    let vec_dir = repo_root().join("test-vectors").join("eip8559");
    let earlier_path = vec_dir.join("earlier_unfrozen_v6.json");
    let frozen_path = vec_dir.join("frozen_handover_v6.json");
    let builder_path = vec_dir.join("builder_stopped_v6.json");
    let multislot_path = vec_dir.join("frozen_multislot_v6.json");

    if std::env::var_os("TZ_REGEN_EIP8559_VECTORS").is_some() {
        fs::create_dir_all(&vec_dir).unwrap();
        fs::write(&earlier_path, &vecs.earlier_json).unwrap();
        fs::write(&frozen_path, &vecs.frozen_json).unwrap();
        fs::write(&builder_path, &vecs.builder_json).unwrap();
        fs::write(&multislot_path, &vecs.multislot_json).unwrap();
    }

    let disk_earlier = fs::read_to_string(&earlier_path).unwrap().replace("\r\n", "\n");
    let disk_frozen = fs::read_to_string(&frozen_path).unwrap().replace("\r\n", "\n");
    let disk_builder = fs::read_to_string(&builder_path).unwrap().replace("\r\n", "\n");
    let disk_multislot = fs::read_to_string(&multislot_path).unwrap().replace("\r\n", "\n");
    assert_eq!(disk_earlier, vecs.earlier_json);
    assert_eq!(disk_frozen, vecs.frozen_json);
    assert_eq!(disk_builder, vecs.builder_json);
    assert_eq!(disk_multislot, vecs.multislot_json);
    assert!(!disk_earlier.contains("tz_handover") && !disk_earlier.contains("closed_intervals"));
    assert!(!disk_frozen.contains("tz_handover") && !disk_frozen.contains("closed_intervals"));
    assert!(!disk_builder.contains("tz_handover") && !disk_builder.contains("closed_intervals"));
    assert!(!disk_multislot.contains("tz_handover") && !disk_multislot.contains("closed_intervals"));
    let p_multi = parse_eip8559_v6_json(&disk_multislot).unwrap();
    assert_eq!(p_multi.entries.len(), 3);
    assert!(p_multi.entries.iter().all(|e| e.source_frozen && e.handover_attestation.is_some()));
    let p_builder = parse_eip8559_v6_json(&disk_builder).unwrap();
    assert!(p_builder.entries[0].signed_blocks.is_empty());
    assert!(p_builder.entries[0].signed_attestations.is_empty());

    // Offline target_id derivation + Ed25519 + tombstone preimage verification on committed #13059 frozen_handover_v6.json!
    let p_frozen = parse_eip8559_v6_json(&disk_frozen).unwrap();
    let e = &p_frozen.entries[0];
    assert!(e.source_frozen);
    let h = e.handover_attestation.as_ref().unwrap();
    assert_eq!(h.source_device_pk, vecs.dev_pk);
    assert_eq!(h.target_device_pk, Some(vecs.target_dev_pk));
    assert_eq!(h.target_nonce, Some(HOODI_TARGET_NONCE));
    assert_eq!(
        h.transfer_id,
        Some(compute_target_bound_transfer_id(&vecs.target_dev_pk, &HOODI_TARGET_NONCE).unwrap())
    );
    let receipt = h.revocation_receipt;
    let anchor = AnchorV5::decode(&receipt).unwrap();
    assert_eq!(anchor.gen, 0);
    assert_eq!(anchor.flags, ANCHOR_FLAG_REVOKED);
    let prev = AnchorV5::active(h.source_anchor_gen, h.source_manifest_hash).unwrap();
    assert_eq!(
        compute_revocation_anchor(h.source_init_id, &prev, h.transfer_id.unwrap()).unwrap().encode().unwrap(),
        receipt
    );
    let mut closed = Closed::default();
    closed.import(&e.used_leaf_ranges.iter().map(|i| (i.first, i.last)).collect::<Vec<_>>()).unwrap();
    let digest = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: &h.profile,
        genesis_validators_root: p_frozen.genesis_validators_root,
        xmss_pk: e.pubkey,
        closed: &closed,
        signed_blocks: &e.signed_blocks,
        signed_attestations: &e.signed_attestations,
        source_device_pk: h.source_device_pk,
        transfer_id: h.transfer_id,
        revocation_receipt: receipt,
    })
    .unwrap();
    assert_eq!(digest, h.handover_digest);
    verify_ed25519_strict(&h.source_device_pk, &digest, &h.signature).unwrap();

    // Board B CLI flow: init with pq_psk_file, v25-import-validator, reject unfrozen, accept frozen!
    let tmp = tempfile::tempdir().unwrap();
    let admin_path = tmp.path().join("admin_b.json");
    let admin_k = tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile(&admin_path, false, 4, false).unwrap();
    let psk_path = tmp.path().join("psk.hex");
    let seed_path = tmp.path().join("seed.hex");
    let bls_path = tmp.path().join("bls.hex");
    let vrf_path = tmp.path().join("vrf.hex");
    tz_admin_cli::client::write_private_file_atomic(&psk_path, encode_hex_0x(&[0x7B; 32]).as_bytes()).unwrap();
    tz_admin_cli::client::write_private_file_atomic(&seed_path, encode_hex_0x(&vecs.seed).as_bytes()).unwrap();
    tz_admin_cli::client::write_private_file_atomic(&bls_path, encode_hex_0x(&vecs.bls_sk).as_bytes()).unwrap();
    tz_admin_cli::client::write_private_file_atomic(&vrf_path, encode_hex_0x(&vecs.vrf_seed).as_bytes()).unwrap();

    let eng_b = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new(HOODI_BOARD_B_RNG_SEED),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let tr_b = InProcessTransport::new(eng_b);
    let auth = AdminAuthArgs {
        signers: vec![format!("0:file:{}", admin_path.display())],
        nonce: None,
        confirm_xmss_leaf_jump: Vec::new(),
    };
    execute(
        Command::V25Init(V25InitArgs {
            gvr: HOODI_GVR_HEX.into(),
            gfv: encode_hex_0x(&HOODI_GFV),
            chain_id: HOODI_CHAIN_ID,
            network: "testnet".into(),
            preset: "mainnet".into(),
            mode: "orbit".into(),
            threshold: 1,
            v25_admin_keys: vec![admin_k["admin_key_spec"].as_str().unwrap().into()],
            min_epoch: 0,
            max_epoch: 500,
            fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            allow_any_fee_recipient: false,
            max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x30000910".into()),
            allow_voluntary_exit: true,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: None,
            stage: "full".into(),
            expected_init_id: None,
            pq_psk_file: Some(psk_path.clone()),
            pq_psk_stdin: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();

    let imp_val = execute(
        Command::V25ImportValidator(V25ImportValidatorArgs {
            slot_id: 2,
            log_lifetime: 6,
            mode: "orbit".into(),
            role: "validator".into(),
            erc8517_account: None,
            expected_source_device_pk: Some(encode_hex_0x(&vecs.dev_pk)),
            xmss_seed_file: seed_path,
            bls_sk_file: Some(bls_path),
            vrf_seed_file: Some(vrf_path),
            pq_psk_file: Some(psk_path.clone()),
            pq_psk_stdin: false,
            auth: auth.clone(),
            transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();
    assert_eq!(imp_val["handover_locked"], true);

    for allow_unfrozen in [false, true] {
        assert!(execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: earlier_path.clone(), slot_id: Some(2), all_slots: false, transfer_id: None,
                expected_source_device_pk: Some(encode_hex_0x(&vecs.dev_pk)),
                allow_unfrozen_merge: allow_unfrozen, require_tombstone: false,
                confirm_signer_stopped: false, expect_all_locked_unlocked: false,
                auth: auth.clone(), transport: dummy_targs(),
            }),
            Some(&tr_b),
        ).is_err());
    }

    let imp_ok = execute(
        Command::V25ImportEip8559(V25ImportEip8559Args {
            file: frozen_path, slot_id: Some(2), all_slots: false, transfer_id: None,
            expected_source_device_pk: Some(encode_hex_0x(&vecs.dev_pk)),
            allow_unfrozen_merge: false, require_tombstone: true,
            confirm_signer_stopped: false, expect_all_locked_unlocked: true,
            auth: auth.clone(), transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();
    assert_eq!(imp_ok["unlocked_handover_lock"], true);
    assert_eq!(imp_ok["verified_tombstone"], true);
    assert_eq!(imp_ok["handover_state"], "UnlockedByTombstone");

    let sig5 = tr_b.with_engine(|eng| {
        let gvr = parse_hex_fixed::<32>(HOODI_GVR_HEX, "gvr").unwrap();
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(2),
            leaf_index: Some(5),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo {
                    fork: Fork { previous_version: HOODI_GFV, current_version: HOODI_GFV, epoch: 0 },
                    genesis_validators_root: gvr,
                },
                header: BeaconBlockHeader {
                    slot: 65,
                    proposer_index: 0,
                    parent_root: [0x11; 32],
                    state_root: [0x22; 32],
                    body_root: [0x55; 32],
                },
            },
            upper_path: None,
        })
        .unwrap()
    });
    assert_eq!(sig5.leaf_index, 5);
    xmss_v25::verify(
        &LeanXmssV25PublicKey::from_bytes(e.pubkey),
        &sig5.signing_message.try_to_array().unwrap(),
        &sig5.signature,
    )
    .unwrap();

    // v25-emergency-recover refuses without --confirm-dead-board-no-tombstone and succeeds with it!
    let seed2_path = tmp.path().join("seed2.hex");
    let vrf2_path = tmp.path().join("vrf2.hex");
    tz_admin_cli::client::write_private_file_atomic(&seed2_path, encode_hex_0x(&[0x9C; 32]).as_bytes()).unwrap();
    tz_admin_cli::client::write_private_file_atomic(&vrf2_path, encode_hex_0x(&[0x9D; 32]).as_bytes()).unwrap();
    execute(
        Command::V25ImportValidator(V25ImportValidatorArgs {
            slot_id: 5, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
            erc8517_account: None, expected_source_device_pk: Some(encode_hex_0x(&vecs.dev_pk)),
            xmss_seed_file: seed2_path, bls_sk_file: None, vrf_seed_file: Some(vrf2_path),
            pq_psk_file: Some(psk_path), pq_psk_stdin: false,
            auth: auth.clone(), transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();
    assert!(execute(
        Command::V25EmergencyRecover(V25EmergencyRecoverArgs {
            slot_id: 5, recovery_id: None, skip_ranges: vec!["0:9".into()],
            min_epoch: 5, max_epoch: 500, min_block_slot: Some(159),
            min_source_epoch: Some(3), min_target_epoch: Some(4),
            confirm_dead_board_no_tombstone: false, auth: auth.clone(), transport: dummy_targs(),
        }),
        Some(&tr_b),
    ).is_err());
    let rec_ok = execute(
        Command::V25EmergencyRecover(V25EmergencyRecoverArgs {
            slot_id: 5, recovery_id: None, skip_ranges: vec!["0:9".into()],
            min_epoch: 5, max_epoch: 500, min_block_slot: Some(159),
            min_source_epoch: Some(3), min_target_epoch: Some(4),
            confirm_dead_board_no_tombstone: true, auth, transport: dummy_targs(),
        }),
        Some(&tr_b),
    )
    .unwrap();
    assert_eq!(rec_ok["skipped_leaf_count"], 10);
}
