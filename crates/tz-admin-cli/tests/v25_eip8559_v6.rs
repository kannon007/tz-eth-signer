#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Canonical EIP-8559 Draft v6 JSON codec, Defect-2 fail-closed frozen export validation,
//! committed `test-vectors/eip8559/` verification, and Board A -> Board B handover E2E tests.

mod common;
#[path = "common/v25_eip8559_gen.rs"]
mod v25_eip8559_gen;

use std::fs;
use std::path::PathBuf;

use common::{dummy_targs, import_args};
use serde_json::json;
use tz_admin_cli::cli::{AdminAuthArgs, Command};
use tz_admin_cli::cli_v25::{
    V25EmergencyRecoverArgs, V25ImportValidatorArgs, V25InitArgs, V25PqPskArgs,
    V25SlotProvisionArgs,
};
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip8559_v6_codec::{
    build_eip8559_v6_document, parse_eip8559_v6_json, resolve_eip8559_target, LEGACY_RC1_LAYOUT_ERR,
};
use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::offline_v5::boot_seal::{compute_revocation_anchor, AnchorV5, ANCHOR_FLAG_REVOKED};
use tz_signer_core::offline_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed};
use tz_signer_http::transport::InProcessTransport;
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25ConsensusDuty, V5Mode};
use tz_signer_wire::pq_v25_ext::{Eip8559ExportResponseV25, SignV25Request, ValidatorTargetV25};
use tz_signer_wire::{BeaconBlockHeader, Fork, ForkInfo};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};
use v25_eip8559_gen::{
    build_real_hoodi_vectors, HOODI_BOARD_B_RNG_SEED, HOODI_CHAIN_ID, HOODI_GFV, HOODI_GVR_HEX,
    HOODI_TARGET_NONCE,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

#[test]
fn strict_eip8559_v6_schema_validation_multikey_and_rejections() {
    let (pk1, pk2) = (encode_hex_0x(&[0x11; 40]), encode_hex_0x(&[0x22; 40]));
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
    assert!(r1.slot_id == 1 && r1.highest_block_slot.is_none() && r1.highest_source_epoch.is_none());

    let legacy = json!({ "format_version": 6, "slot_id": 0, "closed_intervals": [{"first": 0, "last": 1}] });
    assert_eq!(parse_eip8559_v6_json(&legacy.to_string()).unwrap_err(), LEGACY_RC1_LAYOUT_ERR);

    let meta = json!({ "interchange_format_version": "6", "genesis_validators_root": HOODI_GVR_HEX });
    for bad in [
        json!({ "metadata": { "interchange_format_version": 6, "genesis_validators_root": HOODI_GVR_HEX }, "data": [] }),
        json!({ "metadata": { "interchange_format_version": "06", "genesis_validators_root": HOODI_GVR_HEX }, "data": [] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": 0, "last": "1"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "01", "last": "2"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "+1", "last": "2"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "-1", "last": "2"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "0", "last": "4294967296"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [{"first": "5", "last": "3"}], "signed_blocks": [], "signed_attestations": []}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [], "signed_blocks": [], "signed_attestations": [{"source_epoch": "7", "target_epoch": "7"}]}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [], "signed_blocks": [], "signed_attestations": [{"source_epoch": "8", "target_epoch": "7"}]}] }),
        json!({ "metadata": meta, "data": [{"pubkey": pk1, "used_leaf_ranges": [], "signed_blocks": [], "signed_attestations": [{"source_epoch": "1", "target_epoch": "10"}, {"source_epoch": "2", "target_epoch": "9"}]}] }),
    ] {
        assert!(parse_eip8559_v6_json(&bad.to_string()).is_err(), "expected error for {bad}");
    }

    // P2-2: lazy Layer-1/Layer-2 deserialization must preserve exact profile/version/source_frozen errors.
    let nitro_att = json!({ "attest_schema_version": "1", "profile": "aws-nitro-v1", "source_device_id": "0x11", "revocation_receipt": "0x22", "evidence": { "enclave_pcr0": "0x33" } });
    let v2_att = json!({ "attest_schema_version": "2", "profile": "optee-rpmb-v5", "evidence": { "future": true } });
    for (label, frozen, att, expect_sub) in [
        ("multi_profile_nitro", true, nitro_att.clone(), "unsupported handover_attestation.profile 'aws-nitro-v1'"),
        ("unknown_schema_v2", true, v2_att, "UNSUPPORTED_ATTEST_VERSION"),
        ("unfrozen_with_non_optee_att", false, nitro_att, "handover_attestation requires source_frozen == true"),
    ] {
        let doc = json!({ "metadata": meta, "data": [{ "pubkey": pk1, "used_leaf_ranges": [{"first": "0", "last": "0"}], "signed_blocks": [], "signed_attestations": [], "source_frozen": frozen, "handover_attestation": att }] });
        let err = parse_eip8559_v6_json(&doc.to_string()).unwrap_err();
        assert!(err.contains(expect_sub), "[{label}] expected '{expect_sub}', got: {err}");
    }
    let pos05 = fs::read_to_string(repo_root().join("test-vectors/eip8559/pos_05_multi_profile_aws_nitro_mock_envelope.json")).unwrap();
    assert!(parse_eip8559_v6_json(&pos05).unwrap_err().contains("unsupported handover_attestation.profile 'aws-nitro-v1'"));
}

#[test]
fn defect2_build_eip8559_v6_document_rejects_every_missing_or_zero_frozen_field() {
    let base = Eip8559ExportResponseV25 {
        format_version: 6, slot_id: 0, mode: V5Mode::Orbit, genesis_validators_root: [0x11; 32],
        xmss_pk: LeanXmssV25PublicKey::from_bytes([0x22; 40]), closed_intervals: Vec::new(),
        highest_block_slot: None, highest_source_epoch: None, highest_target_epoch: None, frozen: true,
        revocation_receipt: Some([0x33; 48]), source_init_id: [0x44; 32], source_anchor_gen: Some(5),
        source_manifest_hash: Some([0x55; 32]), source_device_pk: [0x66; 32], transfer_id: Some([0x77; 32]),
        target_device_pk: Some([0x88; 32]), target_nonce: Some([0x99; 32]),
        handover_digest: Some([0xAA; 32]), handover_attestation_sig: Some([0xBB; 64]),
    };
    let doc_f = build_eip8559_v6_document(&base).unwrap();
    assert_eq!((doc_f.data[0].source_frozen, doc_f.data[0].handover_attestation.as_ref().unwrap().attest_schema_version.as_str()), (Some(true), "1"));
    let unfrozen = Eip8559ExportResponseV25 {
        frozen: false, target_device_pk: None, target_nonce: None, transfer_id: None, revocation_receipt: None,
        source_anchor_gen: None, source_manifest_hash: None, handover_digest: None, handover_attestation_sig: None,
        ..base.clone()
    };
    let doc_u = build_eip8559_v6_document(&unfrozen).unwrap();
    assert_eq!((doc_u.data[0].source_frozen, doc_u.data[0].handover_attestation.is_none()), (None, true));

    type ExpMut = (&'static str, &'static str, fn(&mut Eip8559ExportResponseV25));
    let cases: [ExpMut; 16] = [
        ("target_device_pk", "None", |r| r.target_device_pk = None), ("target_device_pk", "0", |r| r.target_device_pk = Some([0; 32])),
        ("target_nonce", "None", |r| r.target_nonce = None), ("target_nonce", "0", |r| r.target_nonce = Some([0; 32])),
        ("transfer_id", "None", |r| r.transfer_id = None), ("transfer_id", "0", |r| r.transfer_id = Some([0; 32])),
        ("revocation_receipt", "None", |r| r.revocation_receipt = None), ("revocation_receipt", "0", |r| r.revocation_receipt = Some([0; 48])),
        ("source_anchor_gen", "None", |r| r.source_anchor_gen = None), ("source_anchor_gen", "0", |r| r.source_anchor_gen = Some(0)),
        ("source_manifest_hash", "None", |r| r.source_manifest_hash = None), ("source_manifest_hash", "0", |r| r.source_manifest_hash = Some([0; 32])),
        ("handover_digest", "None", |r| r.handover_digest = None), ("handover_digest", "0", |r| r.handover_digest = Some([0; 32])),
        ("handover_attestation_sig", "None", |r| r.handover_attestation_sig = None), ("handover_attestation_sig", "0", |r| r.handover_attestation_sig = Some([0; 64])),
    ];
    for (field, kind, mutate) in cases {
        let mut bad = base.clone();
        mutate(&mut bad);
        assert_eq!(build_eip8559_v6_document(&bad).unwrap_err(), format!("frozen EIP-8559 export response missing/zero {field}"), "unexpected err for {field}={kind}");
    }
}

#[test]
fn real_hoodi_vectors_offline_verify_and_board_b_cli_handover_and_emergency_recover() {
    let vecs = build_real_hoodi_vectors();
    let vec_dir = repo_root().join("test-vectors").join("eip8559");
    let files = [
        ("earlier_unfrozen_v6.json", &vecs.earlier_json),
        ("frozen_handover_v6.json", &vecs.frozen_json),
        ("builder_stopped_v6.json", &vecs.builder_json),
        ("frozen_multislot_v6.json", &vecs.multislot_json),
    ];
    if std::env::var_os("TZ_REGEN_EIP8559_VECTORS").is_some() {
        fs::create_dir_all(&vec_dir).unwrap();
        for (name, content) in files { fs::write(vec_dir.join(name), content).unwrap(); }
    }
    for (name, expected) in files {
        let disk = fs::read_to_string(vec_dir.join(name)).unwrap().replace("\r\n", "\n");
        assert_eq!(&disk, expected, "mismatch in {name}");
        assert!(!disk.contains("tz_handover") && !disk.contains("closed_intervals"));
    }

    let p_multi = parse_eip8559_v6_json(&vecs.multislot_json).unwrap();
    assert!(p_multi.entries.len() == 3 && p_multi.entries.iter().all(|e| e.source_frozen && e.handover_attestation.is_some()));
    let p_builder = parse_eip8559_v6_json(&vecs.builder_json).unwrap();
    assert!(p_builder.entries[0].signed_blocks.is_empty() && p_builder.entries[0].signed_attestations.is_empty());

    // Offline target_id + Ed25519 + tombstone preimage verification on frozen_handover_v6.json.
    let p_frozen = parse_eip8559_v6_json(&vecs.frozen_json).unwrap();
    let e = &p_frozen.entries[0];
    let h = e.handover_attestation.as_ref().unwrap();
    assert!(e.source_frozen && h.source_device_pk == vecs.dev_pk && h.target_device_pk == Some(vecs.target_dev_pk) && h.target_nonce == Some(HOODI_TARGET_NONCE));
    assert_eq!(h.transfer_id, Some(compute_target_bound_transfer_id(&vecs.target_dev_pk, &HOODI_TARGET_NONCE).unwrap()));
    let anchor = AnchorV5::decode(&h.revocation_receipt).unwrap();
    assert_eq!((anchor.gen, anchor.flags), (0, ANCHOR_FLAG_REVOKED));
    let prev = AnchorV5::active(h.source_anchor_gen, h.source_manifest_hash).unwrap();
    assert_eq!(compute_revocation_anchor(h.source_init_id, &prev, h.transfer_id.unwrap()).unwrap().encode().unwrap(), h.revocation_receipt);
    let mut closed = Closed::default();
    closed.import(&e.used_leaf_ranges.iter().map(|i| (i.first, i.last)).collect::<Vec<_>>()).unwrap();
    let digest = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: &h.profile, genesis_validators_root: p_frozen.genesis_validators_root, xmss_pk: e.pubkey,
        closed: &closed, signed_blocks: &e.signed_blocks, signed_attestations: &e.signed_attestations,
        source_device_pk: h.source_device_pk, transfer_id: h.transfer_id, revocation_receipt: h.revocation_receipt,
    }).unwrap();
    assert_eq!(digest, h.handover_digest);
    verify_ed25519_strict(&h.source_device_pk, &digest, &h.signature).unwrap();

    // Board B CLI flow: init with pq_psk_file, import validator, reject unfrozen, accept frozen, emergency recover.
    let tmp = tempfile::tempdir().unwrap();
    let admin_path = tmp.path().join("admin_b.json");
    let admin_k = generate_v25_admin_keyfile(&admin_path, false, 4, false).unwrap();
    let write_hex = |name: &str, bytes: &[u8]| {
        let p = tmp.path().join(name);
        write_private_file_atomic(&p, encode_hex_0x(bytes).as_bytes()).unwrap();
        p
    };
    let (psk_path, seed_path, bls_path, vrf_path) = (
        write_hex("psk.hex", &[0x7B; 32]), write_hex("seed.hex", &vecs.seed),
        write_hex("bls.hex", &vecs.bls_sk), write_hex("vrf.hex", &vecs.vrf_seed),
    );
    let eng_b = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new(HOODI_BOARD_B_RNG_SEED), TestMonotonicClock::new(100_000)).unwrap();
    let tr_b = InProcessTransport::new(eng_b);
    let auth = AdminAuthArgs { signers: vec![format!("0:file:{}", admin_path.display())], nonce: None, confirm_xmss_leaf_jump: Vec::new() };
    execute(Command::V25Init(V25InitArgs {
        gvr: HOODI_GVR_HEX.into(), gfv: encode_hex_0x(&HOODI_GFV), chain_id: HOODI_CHAIN_ID,
        network: "testnet".into(), preset: "mainnet".into(), mode: "orbit".into(), threshold: 1,
        v25_admin_keys: vec![admin_k["admin_key_spec"].as_str().unwrap().into()],
        min_epoch: 0, max_epoch: 500, fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
        allow_any_fee_recipient: false, max_gas_limit: 36_000_000, capella_fork_version: Some("0x30000910".into()),
        allow_voluntary_exit: true, allow_deposit: false, allow_builder_request_auth: false,
        genesis_time: None, stage: "full".into(), expected_init_id: None,
        pq_psk_args: V25PqPskArgs { pq_psk_file: Some(psk_path.clone()), pq_psk_stdin: false },
        auth: auth.clone(), transport: dummy_targs(),
    }), Some(&tr_b)).unwrap();

    let src_hex = encode_hex_0x(&vecs.dev_pk);
    assert_eq!(execute(Command::V25ImportValidator(V25ImportValidatorArgs {
        slot: V25SlotProvisionArgs { slot_id: 2, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(), erc8517_account: None },
        expected_source_device_pk: Some(src_hex.clone()), xmss_seed_file: seed_path, bls_sk_file: Some(bls_path),
        vrf_seed_file: Some(vrf_path),
        pq_psk_args: V25PqPskArgs { pq_psk_file: Some(psk_path.clone()), pq_psk_stdin: false },
        auth: auth.clone(), transport: dummy_targs(),
    }), Some(&tr_b)).unwrap()["handover_locked"], true);

    for allow_unfrozen in [false, true] {
        let mut r = import_args(vec_dir.join("earlier_unfrozen_v6.json"), Some(2), &auth);
        r.expected_source_device_pk = Some(src_hex.clone());
        r.allow_unfrozen_merge = allow_unfrozen;
        r.require_tombstone = false;
        assert!(execute(Command::V25ImportEip8559(r), Some(&tr_b)).is_err());
    }
    let mut r_ok = import_args(vec_dir.join("frozen_handover_v6.json"), Some(2), &auth);
    r_ok.expected_source_device_pk = Some(src_hex.clone());
    r_ok.expect_all_locked_unlocked = true;
    let imp_ok = execute(Command::V25ImportEip8559(r_ok), Some(&tr_b)).unwrap();
    assert_eq!((imp_ok["unlocked_handover_lock"].as_bool(), imp_ok["verified_tombstone"].as_bool(), imp_ok["handover_state"].as_str()), (Some(true), Some(true), Some("UnlockedByTombstone")));

    let sig5 = tr_b.with_engine(|eng| {
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(2), leaf_index: Some(5), upper_path: None,
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo { fork: Fork { previous_version: HOODI_GFV, current_version: HOODI_GFV, epoch: 0 }, genesis_validators_root: parse_hex_fixed::<32>(HOODI_GVR_HEX, "gvr").unwrap() },
                header: BeaconBlockHeader { slot: 65, proposer_index: 0, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [0x55; 32] },
            },
        }).unwrap()
    });
    assert_eq!(sig5.leaf_index, 5);
    xmss_v25::verify(&LeanXmssV25PublicKey::from_bytes(e.pubkey), &sig5.signing_message.try_to_array().unwrap(), &sig5.signature).unwrap();

    execute(Command::V25ImportValidator(V25ImportValidatorArgs {
        slot: V25SlotProvisionArgs { slot_id: 5, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(), erc8517_account: None },
        expected_source_device_pk: Some(src_hex), xmss_seed_file: write_hex("seed2.hex", &[0x9C; 32]),
        bls_sk_file: None, vrf_seed_file: Some(write_hex("vrf2.hex", &[0x9D; 32])),
        pq_psk_args: V25PqPskArgs { pq_psk_file: Some(psk_path), pq_psk_stdin: false },
        auth: auth.clone(), transport: dummy_targs(),
    }), Some(&tr_b)).unwrap();
    let mk_rec = |confirm| V25EmergencyRecoverArgs {
        slot_id: 5, recovery_id: None, skip_ranges: vec!["0:9".into()], min_epoch: 5, max_epoch: 500,
        min_block_slot: Some(159), min_source_epoch: Some(3), min_target_epoch: Some(4),
        confirm_dead_board_no_tombstone: confirm, auth: auth.clone(), transport: dummy_targs(),
    };
    assert!(execute(Command::V25EmergencyRecover(mk_rec(false)), Some(&tr_b)).is_err());
    assert_eq!(execute(Command::V25EmergencyRecover(mk_rec(true)), Some(&tr_b)).unwrap()["skipped_leaf_count"], 10);
}
