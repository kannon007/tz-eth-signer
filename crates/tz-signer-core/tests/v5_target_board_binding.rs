#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 Target-Board-Bound Handover (`v0.5.0-rc.3`) Zero-Mock Integration Suite:
//! - Export negative checks (0 RPMB writes, board stays `P5Sealed`)
//! - Board C cross-board 3-shot replay attack (0 RPMB writes, slot stays `HandoverLocked`)
//! - Board B import negative checks (0 RPMB writes, slot stays `HandoverLocked`)
//! - Board B positive unlock, leaf signing, `lean_xmss_v25::verify`, and cold-reboot persistence

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_handover.rs"]
mod v25_handover;

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};
use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::v5_types::HandoverAuditRecord;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ImportRequestV25,
    Eip8559IntervalV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::{EpochLease, TaError};
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
use tz_v5::handover::compute_target_bound_transfer_id;
use v25::*;
use v25_handover::{build_import_cmd, export_to_import_req};

fn boot_board(
    rng_seed: [u8; 32],
    admin: &SigningKey,
    lease: EpochLease,
) -> (SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>, BoardCtx) {
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new(rng_seed),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    eng.handle_init_v25(&make_v5_init_req_full(
        admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
    ))
    .unwrap();
    let ctx = board_ctx(&eng);
    (eng, ctx)
}

fn exp_req(
    slot_id: u8,
    freeze_for_handover: bool,
    target_device_pk: Option<[u8; 32]>,
    target_nonce: Option<[u8; 32]>,
) -> Eip8559ExportRequestV25 {
    Eip8559ExportRequestV25 { slot_id, freeze_for_handover, target_device_pk, target_nonce }
}

#[test]
fn export_target_board_binding_negative_checks_zero_rpmb_writes() {
    let admin = SigningKey::from_bytes(&[0x51; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng_a = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_a = board_ctx(&eng_a);
    let pk_a = ctx_a.0;
    let pk_b = SigningKey::from_bytes(&[0x52; 32]).verifying_key().to_bytes();
    assert_ne!(pk_a, pk_b);

    let mut nonce = 0u64;
    gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );

    let valid_nonce = [0x42u8; 32];
    // Non-canonical Ed25519 encodings (y = 2^255 - 1 >= p, y = p = 2^255 - 19).
    let non_canon_ff = [0xFFu8; 32];
    let mut non_canon_p = [0xFFu8; 32];
    non_canon_p[0] = 0xED;
    non_canon_p[31] = 0x7F;
    // Small-order Ed25519 points: identity (order 1) and RFC 8032 order-8 torsion point, plus off-curve point.
    let mut small_order_id = [0u8; 32];
    small_order_id[0] = 1;
    let small_order_8: [u8; 32] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    let off_curve = (2u8..=255)
        .map(|b| { let mut p = [0u8; 32]; p[0] = b; p })
        .find(|p| ed25519_dalek::VerifyingKey::from_bytes(p).is_err())
        .unwrap();

    let active_neg_cases = [
        exp_req(0, true, None, Some(valid_nonce)),
        exp_req(0, true, Some(pk_b), None),
        exp_req(0, true, Some(pk_b), Some([0u8; 32])),
        exp_req(0, true, Some([0u8; 32]), Some(valid_nonce)),
        exp_req(0, true, Some(non_canon_ff), Some(valid_nonce)),
        exp_req(0, true, Some(non_canon_p), Some(valid_nonce)),
        exp_req(0, true, Some(off_curve), Some(valid_nonce)),
        exp_req(0, true, Some(small_order_id), Some(valid_nonce)),
        exp_req(0, true, Some(small_order_8), Some(valid_nonce)),
        exp_req(0, true, Some(pk_a), Some(valid_nonce)),
    ];

    let writes_active = eng_a.storage().raw_write_counter;
    for req in active_neg_cases {
        let f = make_v5_admin_frame(ctx_a, &admin, nonce + 1, &AdminActionV25::Eip8559Export(req));
        assert_eq!(eng_a.handle_eip8559_export_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng_a.storage().raw_write_counter, writes_active);
    assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);

    // Disable slot 0 so non-frozen export would otherwise succeed, then verify stray
    // target_device_pk or target_nonce on non-frozen export fails with 0 RPMB writes.
    nonce += 1;
    eng_a
        .handle_admin_v25(&make_v5_admin_frame(
            ctx_a, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        ))
        .unwrap();

    let writes_disabled = eng_a.storage().raw_write_counter;
    for req in [
        exp_req(0, false, Some(pk_b), None),
        exp_req(0, false, None, Some(valid_nonce)),
        exp_req(0, false, Some(pk_b), Some(valid_nonce)),
    ] {
        let f = make_v5_admin_frame(ctx_a, &admin, nonce + 1, &AdminActionV25::Eip8559Export(req));
        assert_eq!(eng_a.handle_eip8559_export_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng_a.storage().raw_write_counter, writes_disabled);
    assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);
}

#[test]
fn board_c_cross_board_replay_attack_and_board_b_import_negatives_and_cold_reboot_unlock() {
    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // Boot 3 independent boards with distinct RNG seeds -> distinct hardware DeviceAttestKeys.
    let (mut eng_a, ctx_a) = boot_board([0x11; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0x22; 32], &admin, lease);
    let (mut eng_c, ctx_c) = boot_board([0x33; 32], &admin, lease);
    let (pk_a, pk_b, pk_c) = (ctx_a.0, ctx_b.0, ctx_c.0);
    assert_ne!(pk_a, pk_b);
    assert_ne!(pk_a, pk_c);
    assert_ne!(pk_b, pk_c);

    // Board A: generate validator, register, sign leaf 1 on block slot 64.
    let mut nonce_a = 0u64;
    let info_a = gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce_a, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let val_pk = info_a.xmss_pk.clone().unwrap();
    let val_seed = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap().xmss_seed.unwrap();
    let val_bls_sk = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap().bls_sk.unwrap();

    let sig_a = eng_a
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(1),
            duty: make_block_duty(64, 0x64),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(sig_a.leaf_index, 1);

    // Both Board B (slot 3) and Board C (slot 5) import the SAME backup seed anchored to pk_a.
    let mut nonce_b = 1u64;
    let AdminResponseV25::ValidatorGenerated(imp_b) = eng_b
        .handle_admin_v25(&build_import_cmd(
            &eng_b, &admin, nonce_b, 3, 8, V5Mode::Orbit, Erc8517Role::Validator,
            Some(pk_a), val_seed, Some(val_bls_sk), None,
        ))
        .unwrap()
    else { panic!("expected ValidatorGenerated on Board B") };
    assert_eq!(imp_b.xmss_pk.as_ref().unwrap(), &val_pk);

    let nonce_c = 1u64;
    let AdminResponseV25::ValidatorGenerated(imp_c) = eng_c
        .handle_admin_v25(&build_import_cmd(
            &eng_c, &admin, nonce_c, 5, 8, V5Mode::Orbit, Erc8517Role::Validator,
            Some(pk_a), val_seed, Some(val_bls_sk), None,
        ))
        .unwrap()
    else { panic!("expected ValidatorGenerated on Board C") };
    assert_eq!(imp_c.xmss_pk.as_ref().unwrap(), &val_pk);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);
    assert_eq!(eng_c.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);

    // Board A freezes targeting Board B's pk_b + target_nonce.
    let target_nonce = [0x7Eu8; 32];
    let expected_tid_b = compute_target_bound_transfer_id(&pk_b, &target_nonce).unwrap();
    nonce_a += 1;
    let frozen_a = eng_a
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx_a, &admin, nonce_a, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(pk_b), Some(target_nonce))),
        ))
        .unwrap();
    assert!(frozen_a.frozen);
    assert_eq!(frozen_a.target_device_pk, Some(pk_b));
    assert_eq!(frozen_a.target_nonce, Some(target_nonce));
    assert_eq!(frozen_a.transfer_id, Some(expected_tid_b));
    assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::F3);

    // === Board C cross-board 3-shot replay attack ===
    let writes_c_before = eng_c.storage().raw_write_counter;

    // Shot (a): Board C imports untouched frozen bundle meant for Board B -> PolicyViolation.
    let shot_a = export_to_import_req(&frozen_a, 5, true);
    assert_eq!(
        eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_a.clone()),
        )),
        Err(TaError::PolicyViolation)
    );

    // Shot (b): Board C forges transfer_id = H(DOMAIN || pk_c || nonce) keeping original receipt -> PolicyViolation.
    let forged_tid_c = compute_target_bound_transfer_id(&pk_c, &target_nonce).unwrap();
    let mut shot_b = shot_a;
    shot_b.transfer_id = forged_tid_c;
    assert_eq!(
        eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_b.clone()),
        )),
        Err(TaError::PolicyViolation)
    );

    // Shot (c): Board C forges transfer_id(pk_c, nonce) AND recomputes 48B AnchorV5 receipt, keeping original sig -> InvalidSignature.
    let prev_anchor_a = AnchorV5::active(
        frozen_a.source_anchor_gen.unwrap(),
        frozen_a.source_manifest_hash.unwrap(),
    )
    .unwrap();
    let forged_receipt_c =
        compute_revocation_anchor(frozen_a.source_init_id, &prev_anchor_a, forged_tid_c)
            .unwrap()
            .encode()
            .unwrap();
    let mut shot_c = shot_b;
    shot_c.source_revocation_receipt = Some(forged_receipt_c);
    assert_eq!(
        eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_c),
        )),
        Err(TaError::InvalidSignature)
    );

    // Assert Board C had 0 RPMB writes, stayed HandoverLocked, and refuses signing.
    assert_eq!(eng_c.storage().raw_write_counter, writes_c_before);
    assert_eq!(eng_c.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);
    assert_eq!(
        eng_c.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(5), leaf_index: Some(2),
            duty: make_block_duty(65, 0x65), upper_path: None,
        }),
        Err(TaError::ValidatorHandoverLocked)
    );

    // === Board B import negative checks (0 RPMB writes, slot stays HandoverLocked) ===
    let writes_b_before = eng_b.storage().raw_write_counter;
    let valid_b = export_to_import_req(&frozen_a, 3, true);

    let mut missing_nonce = valid_b.clone();
    missing_nonce.target_nonce = None;
    let mut zero_nonce = valid_b.clone();
    zero_nonce.target_nonce = Some([0u8; 32]);
    let mut tampered_nonce = valid_b.clone();
    tampered_nonce.target_nonce.as_mut().unwrap()[0] ^= 0x01;
    let mut tampered_tid = valid_b.clone();
    tampered_tid.transfer_id[0] ^= 0x01;
    let non_frozen_with_nonce = Eip8559ImportRequestV25 {
        format_version: 6, slot_id: 3, genesis_validators_root: GVR, xmss_pk: val_pk.clone(),
        closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
        highest_block_slot: Some(64), highest_source_epoch: None, highest_target_epoch: None,
        source_revocation_receipt: None, transfer_id: [0x91; 32], frozen: false,
        source_init_id: None, source_anchor_gen: None, source_manifest_hash: None,
        source_device_pk: None, handover_attestation_sig: None,
        require_verified_tombstone: false, target_nonce: Some(target_nonce),
        signed_blocks: Vec::new(), signed_attestations: Vec::new(),
    };

    for bad_req in [missing_nonce, zero_nonce, tampered_nonce, tampered_tid, non_frozen_with_nonce.clone()] {
        let f = make_v5_admin_frame(ctx_b, &admin, nonce_b + 1, &AdminActionV25::Eip8559Import(bad_req));
        assert_eq!(eng_b.handle_eip8559_import_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng_b.storage().raw_write_counter, writes_b_before);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);

    // === Board B positive unlock + non-frozen target_nonce rejection + signing + cold reboot ===
    nonce_b += 1;
    let imp_ok = eng_b
        .handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_b, &admin, nonce_b, &AdminActionV25::Eip8559Import(valid_b),
        ))
        .unwrap();
    assert!(imp_ok.unlocked_handover_lock && imp_ok.verified_tombstone);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByTombstone);

    // Non-frozen import carrying target_nonce on an unlocked slot still fails with 0 RPMB writes.
    let writes_after_unlock = eng_b.storage().raw_write_counter;
    assert_eq!(
        eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_b, &admin, nonce_b + 1, &AdminActionV25::Eip8559Import(non_frozen_with_nonce),
        )),
        Err(TaError::PolicyViolation)
    );
    assert_eq!(eng_b.storage().raw_write_counter, writes_after_unlock);

    // Old leaf 1 rejected; next leaf 2 signs and passes lean_xmss_v25::verify.
    assert_eq!(
        eng_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: Some(1),
            duty: make_block_duty(65, 0x65), upper_path: None,
        }),
        Err(TaError::LeafReuseViolation)
    );
    let sig_b2 = eng_b
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: Some(2),
            duty: make_block_duty(65, 0x65), upper_path: None,
        })
        .unwrap();
    assert_eq!(sig_b2.leaf_index, 2);
    xmss_v25::verify(&val_pk, &sig_b2.signing_message.try_to_array().unwrap(), &sig_b2.signature).unwrap();

    // Cold reboot persistence: reopen Board B from persisted bytes, verify audit & sign leaf 3.
    let mut reopened_b = SignerEngine::open(
        eng_b.storage().clone(),
        DeterministicTestRng::new([0x24; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert_eq!(
        reopened_b.handle_status_v25().unwrap().slots[0].handover_state,
        SlotHandoverStateV25::UnlockedByTombstone
    );
    assert!(matches!(
        reopened_b.v5_store().cold.as_ref().unwrap().slot(3).unwrap().handover_audit,
        Some(HandoverAuditRecord::Tombstone { source_device_pk, .. }) if source_device_pk == pk_a
    ));
    assert_eq!(
        reopened_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: Some(2),
            duty: make_block_duty(66, 0x66), upper_path: None,
        }),
        Err(TaError::LeafReuseViolation)
    );
    let sig_b3 = reopened_b
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: Some(3),
            duty: make_block_duty(66, 0x66), upper_path: None,
        })
        .unwrap();
    assert_eq!(sig_b3.leaf_index, 3);
    xmss_v25::verify(&val_pk, &sig_b3.signing_message.try_to_array().unwrap(), &sig_b3.signature).unwrap();
}

#[test]
fn v1_v2_handover_attestation_bidirectional_incompatibility() {
    let admin = SigningKey::from_bytes(&[0x71; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let (mut eng_a, ctx_a) = boot_board([0x41; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0x42; 32], &admin, lease);
    let (pk_a, pk_b) = (ctx_a.0, ctx_b.0);

    let mut nonce_a = 0u64;
    let info_a = gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce_a, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let val_pk = info_a.xmss_pk.clone().unwrap();
    let val_seed = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap().xmss_seed.unwrap();
    let val_bls_sk = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap().bls_sk.unwrap();
    let dev_sk_a = eng_a.v5_store().vault.as_ref().unwrap().device_attest_sk;

    eng_b
        .handle_admin_v25(&build_import_cmd(
            &eng_b, &admin, 1, 2, 8, V5Mode::Orbit, Erc8517Role::Validator,
            Some(pk_a), val_seed, Some(val_bls_sk), None,
        ))
        .unwrap();

    let target_nonce = [0x99u8; 32];
    nonce_a += 1;
    let frozen_a = eng_a
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx_a, &admin, nonce_a, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(pk_b), Some(target_nonce))),
        ))
        .unwrap();

    let legacy_digest = |schema_ver: u8| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"TZ-EIP8559-HANDOVER-V5");
        h.update([schema_ver, 6u8, 1u8]);
        h.update(frozen_a.source_init_id);
        h.update(frozen_a.source_anchor_gen.unwrap().to_be_bytes());
        h.update(frozen_a.source_manifest_hash.unwrap());
        h.update(frozen_a.source_device_pk);
        h.update(frozen_a.transfer_id.unwrap());
        h.update(frozen_a.genesis_validators_root);
        h.update(val_pk.as_bytes());
        h.update((frozen_a.closed_intervals.len() as u16).to_be_bytes());
        for iv in &frozen_a.closed_intervals {
            h.update(iv.first.to_be_bytes());
            h.update(iv.last.to_be_bytes());
        }
        h.update([0u8, 0u8]);
        h.update(frozen_a.revocation_receipt.unwrap());
        h.finalize().into()
    };

    let digest_legacy = legacy_digest(2);
    let digest_13059 = frozen_a.handover_digest.unwrap();
    assert_ne!(digest_legacy, digest_13059);

    // Direction 1: Board A's device_attest_sk signs a legacy TZ-EIP8559-HANDOVER-V5 digest -> Board B
    // rejects with InvalidSignature, 0 RPMB writes, slot stays HandoverLocked.
    let legacy_sig = SigningKey::from_bytes(&dev_sk_a).sign(&digest_legacy).to_bytes();
    let mut legacy_req = export_to_import_req(&frozen_a, 2, true);
    legacy_req.handover_attestation_sig = Some(legacy_sig);
    let writes_b = eng_b.storage().raw_write_counter;
    assert_eq!(
        eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(legacy_req),
        )),
        Err(TaError::InvalidSignature)
    );
    assert_eq!(eng_b.storage().raw_write_counter, writes_b);
    assert_eq!(
        eng_b.handle_status_v25().unwrap().slots[0].handover_state,
        SlotHandoverStateV25::HandoverLocked
    );

    // Direction 2: Board A's real #13059 signature verifies against H_handover and fails against legacy digest.
    let real_sig = frozen_a.handover_attestation_sig.unwrap();
    assert!(verify_ed25519_strict(&pk_a, &digest_13059, &real_sig).is_ok());
    assert!(verify_ed25519_strict(&pk_a, &digest_legacy, &real_sig).is_err());
}
