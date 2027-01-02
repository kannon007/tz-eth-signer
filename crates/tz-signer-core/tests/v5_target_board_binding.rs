#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 Target-Board-Bound Handover Zero-Mock Integration Suite:
//! export negatives, Board C 3-shot replay attack, Board B import negatives & cold-reboot unlock,
//! and legacy-vs-#13059 bidirectional incompatibility.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};
use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::v5_types::HandoverAuditRecord;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_signer_wire::pq_v25_ext::{BootStateV25, DisableValidatorV25, Eip8559IntervalV25};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::{EpochLease, TaError};
use tz_test_support::MemoryStorage;
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
use tz_v5::handover::compute_target_bound_transfer_id;
use v25::*;

#[test]
fn export_target_board_binding_negative_checks_zero_rpmb_writes() {
    let admin = SigningKey::from_bytes(&[0x51; 32]);
    let mut eng_a = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let ctx_a = board_ctx(&eng_a);
    let (pk_a, pk_b) = (ctx_a.0, SigningKey::from_bytes(&[0x52; 32]).verifying_key().to_bytes());
    let mut nonce = 0u64;
    gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0));

    let valid_nonce = [0x42u8; 32];
    let mut non_canon_p = [0xFFu8; 32];
    non_canon_p[0] = 0xED;
    non_canon_p[31] = 0x7F;
    let mut small_id = [0u8; 32];
    small_id[0] = 1;
    let small_8: [u8; 32] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    let off_curve = (2u8..=255).map(|b| { let mut p = [0u8; 32]; p[0] = b; p }).find(|p| ed25519_dalek::VerifyingKey::from_bytes(p).is_err()).unwrap();

    let w_act = eng_a.storage().raw_write_counter;
    for req in [
        exp_req(0, true, None, Some(valid_nonce)),
        exp_req(0, true, Some(pk_b), None),
        exp_req(0, true, Some(pk_b), Some([0; 32])),
        exp_req(0, true, Some([0; 32]), Some(valid_nonce)),
        exp_req(0, true, Some([0xFF; 32]), Some(valid_nonce)),
        exp_req(0, true, Some(non_canon_p), Some(valid_nonce)),
        exp_req(0, true, Some(off_curve), Some(valid_nonce)),
        exp_req(0, true, Some(small_id), Some(valid_nonce)),
        exp_req(0, true, Some(small_8), Some(valid_nonce)),
        exp_req(0, true, Some(pk_a), Some(valid_nonce)),
    ] {
        assert_eq!(eng_a.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, nonce + 1, &AdminActionV25::Eip8559Export(req))), Err(TaError::PolicyViolation));
    }
    assert_eq!((eng_a.storage().raw_write_counter, eng_a.handle_status_v25().unwrap().boot_state), (w_act, BootStateV25::P5Sealed));

    nonce += 1;
    eng_a.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }))).unwrap();
    let w_dis = eng_a.storage().raw_write_counter;
    for req in [exp_req(0, false, Some(pk_b), None), exp_req(0, false, None, Some(valid_nonce)), exp_req(0, false, Some(pk_b), Some(valid_nonce))] {
        assert_eq!(eng_a.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, nonce + 1, &AdminActionV25::Eip8559Export(req))), Err(TaError::PolicyViolation));
    }
    assert_eq!((eng_a.storage().raw_write_counter, eng_a.handle_status_v25().unwrap().boot_state), (w_dis, BootStateV25::P5Sealed));
}

#[test]
fn board_c_cross_board_replay_attack_and_board_b_import_negatives_and_cold_reboot_unlock() {
    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let (mut eng_a, ctx_a) = boot_board([0x11; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0x22; 32], &admin, lease);
    let (mut eng_c, ctx_c) = boot_board([0x33; 32], &admin, lease);
    let (pk_a, pk_b, pk_c) = (ctx_a.0, ctx_b.0, ctx_c.0);
    assert!(pk_a != pk_b && pk_a != pk_c && pk_b != pk_c);

    let mut nonce_a = 0u64;
    let val_pk = gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce_a, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0)).xmss_pk.unwrap();
    let (val_seed, val_bls_sk) = {
        let s = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
        (s.xmss_seed.unwrap(), s.bls_sk.unwrap())
    };
    assert_eq!(eng_a.handle_sign_v25(&sign_req(0, Some(1), make_block_duty(64, 0x64))).unwrap().leaf_index, 1);

    for (eng_x, slot) in [(&mut eng_b, 3u8), (&mut eng_c, 5u8)] {
        let AdminResponseV25::ValidatorGenerated(imp) = eng_x.handle_admin_v25(&build_import_cmd(
            eng_x, &admin, 1, slot, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(pk_a), val_seed, Some(val_bls_sk), None,
        )).unwrap() else { panic!() };
        assert_eq!(imp.xmss_pk.as_ref(), Some(&val_pk));
        assert_eq!(eng_x.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);
    }

    let target_nonce = [0x7Eu8; 32];
    nonce_a += 1;
    let frozen_a = eng_a.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(pk_b), Some(target_nonce))))).unwrap();
    assert_eq!((frozen_a.frozen, frozen_a.target_device_pk, frozen_a.target_nonce, frozen_a.transfer_id), (true, Some(pk_b), Some(target_nonce), Some(compute_target_bound_transfer_id(&pk_b, &target_nonce).unwrap())));
    assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::F3);

    // Board C 3-shot cross-board replay attack -> 0 RPMB writes & stays HandoverLocked.
    let w_c = eng_c.storage().raw_write_counter;
    let shot_a = export_to_import_req(&frozen_a, 5, true);
    let forged_tid_c = compute_target_bound_transfer_id(&pk_c, &target_nonce).unwrap();
    let mut shot_b = shot_a.clone();
    shot_b.transfer_id = forged_tid_c;
    let mut shot_c = shot_b.clone();
    let prev_a = AnchorV5::active(frozen_a.source_anchor_gen.unwrap(), frozen_a.source_manifest_hash.unwrap()).unwrap();
    shot_c.source_revocation_receipt = Some(compute_revocation_anchor(frozen_a.source_init_id, &prev_a, forged_tid_c).unwrap().encode().unwrap());
    for (req, expect) in [(shot_a, TaError::PolicyViolation), (shot_b, TaError::PolicyViolation), (shot_c, TaError::InvalidSignature)] {
        assert_eq!(eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, 2, &AdminActionV25::Eip8559Import(req))), Err(expect));
    }
    assert_eq!((eng_c.storage().raw_write_counter, eng_c.handle_status_v25().unwrap().slots[0].handover_state), (w_c, SlotHandoverStateV25::HandoverLocked));
    assert_eq!(eng_c.handle_sign_v25(&sign_req(5, Some(2), make_block_duty(65, 0x65))), Err(TaError::ValidatorHandoverLocked));

    // Board B import negative matrix -> 0 RPMB writes, then positive unlock + cold reboot!
    let w_b = eng_b.storage().raw_write_counter;
    let valid_b = export_to_import_req(&frozen_a, 3, true);
    let mut non_frozen_with_nonce = plain_import_req(3, GVR, val_pk.clone(), vec![Eip8559IntervalV25 { first: 0, last: 1 }], Some(64), None, None, [0x91; 32]);
    non_frozen_with_nonce.target_nonce = Some(target_nonce);
    let neg_muts: Vec<fn(&mut tz_signer_wire::pq_v25_ext::Eip8559ImportRequestV25)> = vec![
        |r| r.target_nonce = None,
        |r| r.target_nonce = Some([0; 32]),
        |r| r.target_nonce.as_mut().unwrap()[0] ^= 1,
        |r| r.transfer_id[0] ^= 1,
    ];
    for m in neg_muts {
        let mut r = valid_b.clone();
        m(&mut r);
        assert_eq!(eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(r))), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(non_frozen_with_nonce.clone()))), Err(TaError::PolicyViolation));
    assert_eq!((eng_b.storage().raw_write_counter, eng_b.handle_status_v25().unwrap().slots[0].handover_state), (w_b, SlotHandoverStateV25::HandoverLocked));

    let imp_ok = eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(valid_b))).unwrap();
    assert!(imp_ok.unlocked_handover_lock && imp_ok.verified_tombstone);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByTombstone);

    let w_post = eng_b.storage().raw_write_counter;
    assert_eq!(eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 3, &AdminActionV25::Eip8559Import(non_frozen_with_nonce))), Err(TaError::PolicyViolation));
    assert_eq!(eng_b.storage().raw_write_counter, w_post);

    assert_eq!(eng_b.handle_sign_v25(&sign_req(3, Some(1), make_block_duty(65, 0x65))), Err(TaError::LeafReuseViolation));
    let s2 = eng_b.handle_sign_v25(&sign_req(3, Some(2), make_block_duty(65, 0x65))).unwrap();
    xmss_v25::verify(&val_pk, &s2.signing_message.try_to_array().unwrap(), &s2.signature).unwrap();

    let mut re_b = reopen_eng(eng_b.storage().clone(), 0x24);
    assert_eq!(re_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByTombstone);
    assert!(matches!(re_b.v5_store().cold.as_ref().unwrap().slot(3).unwrap().handover_audit, Some(HandoverAuditRecord::Tombstone { source_device_pk, .. }) if source_device_pk == pk_a));
    assert_eq!(re_b.handle_sign_v25(&sign_req(3, Some(2), make_block_duty(66, 0x66))), Err(TaError::LeafReuseViolation));
    let s3 = re_b.handle_sign_v25(&sign_req(3, Some(3), make_block_duty(66, 0x66))).unwrap();
    xmss_v25::verify(&val_pk, &s3.signing_message.try_to_array().unwrap(), &s3.signature).unwrap();
}

#[test]
fn v1_v2_handover_attestation_bidirectional_incompatibility() {
    let admin = SigningKey::from_bytes(&[0x71; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let (mut eng_a, ctx_a) = boot_board([0x41; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0x42; 32], &admin, lease);
    let mut nonce_a = 0u64;
    let val_pk = gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce_a, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0)).xmss_pk.unwrap();
    let (val_seed, val_bls_sk, dev_sk_a) = {
        let v = eng_a.v5_store().vault.as_ref().unwrap();
        let s = v.slot(0).unwrap();
        (s.xmss_seed.unwrap(), s.bls_sk.unwrap(), v.device_attest_sk)
    };
    eng_b.handle_admin_v25(&build_import_cmd(&eng_b, &admin, 1, 2, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(ctx_a.0), val_seed, Some(val_bls_sk), None)).unwrap();
    nonce_a += 1;
    let frozen_a = eng_a.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(ctx_b.0), Some([0x99; 32]))))).unwrap();

    let mut h = Sha256::new();
    h.update(b"TZ-EIP8559-HANDOVER-V5");
    h.update([2u8, 6u8, 1u8]);
    h.update(frozen_a.source_init_id);
    h.update(frozen_a.source_anchor_gen.unwrap().to_be_bytes());
    h.update(frozen_a.source_manifest_hash.unwrap());
    h.update(frozen_a.source_device_pk);
    h.update(frozen_a.transfer_id.unwrap());
    h.update(frozen_a.genesis_validators_root);
    h.update(val_pk.as_bytes());
    h.update((frozen_a.closed_intervals.len() as u16).to_be_bytes());
    for iv in &frozen_a.closed_intervals { h.update(iv.first.to_be_bytes()); h.update(iv.last.to_be_bytes()); }
    h.update([0u8, 0u8]);
    h.update(frozen_a.revocation_receipt.unwrap());
    let digest_legacy: [u8; 32] = h.finalize().into();
    let digest_13059 = frozen_a.handover_digest.unwrap();
    assert_ne!(digest_legacy, digest_13059);

    let mut legacy_req = export_to_import_req(&frozen_a, 2, true);
    legacy_req.handover_attestation_sig = Some(SigningKey::from_bytes(&dev_sk_a).sign(&digest_legacy).to_bytes());
    let w_b = eng_b.storage().raw_write_counter;
    assert_eq!(eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(legacy_req))), Err(TaError::InvalidSignature));
    assert_eq!((eng_b.storage().raw_write_counter, eng_b.handle_status_v25().unwrap().slots[0].handover_state), (w_b, SlotHandoverStateV25::HandoverLocked));

    let real_sig = frozen_a.handover_attestation_sig.unwrap();
    assert!(verify_ed25519_strict(&ctx_a.0, &digest_13059, &real_sig).is_ok());
    assert!(verify_ed25519_strict(&ctx_a.0, &digest_legacy, &real_sig).is_err());
}
