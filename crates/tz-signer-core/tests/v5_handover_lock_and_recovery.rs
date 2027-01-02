#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 Handover Lock, Board A -> Board B Verified Tombstone Unlock, `b = 32` Imported Ceremony,
//! and Audited `EmergencySkipAheadRecoverV25` Integration Suite.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::{V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v5_types::HandoverAuditRecord;
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, FinalizeBatchRequestV25, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    DisableValidatorV25, Eip8559ImportRequestV25, Eip8559IntervalV25, PromoteProductionCeremonyV25,
};
use tz_signer_wire::pq_v25_handover::{EmergencySkipAheadRecoverV25, SlotHandoverStateV25};
use tz_signer_wire::{EpochLease, TaError, ValidatorSlotId};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};
use tz_v5::policy::{ATT, SLOT};
use v25::*;

#[test]
fn board_a_to_board_b_handover_lock_rejections_tombstone_unlock_and_no_auto_unlock() {
    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let (mut eng_a, ctx_a) = boot_board([0x11; 32], &admin, lease);
    let mut nonce_a = 0u64;
    let info_a = gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce_a, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0));
    let (val_pk, val_bls_pk) = (info_a.xmss_pk.unwrap(), info_a.bls_pk.unwrap());
    let (val_seed, val_bls_sk) = {
        let s = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
        (s.xmss_seed.unwrap(), s.bls_sk.unwrap())
    };
    assert_eq!(eng_a.handle_sign_v25(&sign_req(0, Some(1), make_block_duty(64, 0x64))).unwrap().leaf_index, 1);

    let mut eng_b = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x22; 32]), TestMonotonicClock::new(0)).unwrap();
    let psk_b = [0x9D; 32];
    let mut init_b = make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None);
    init_b.pq_psk = Some(psk_b);
    eng_b.handle_init_v25(&init_b).unwrap();
    let ctx_b = board_ctx(&eng_b);

    let mut eng_a_stop = reopen_eng(eng_a.storage().clone(), 0x12);
    eng_a_stop.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a + 1, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }))).unwrap();
    let non_frozen_a = eng_a_stop.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a + 2, &AdminActionV25::Eip8559Export(exp_req(0, false, None, None)))).unwrap();
    nonce_a += 1;
    let frozen_a = eng_a.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(ctx_b.0), Some([0x7A; 32]))))).unwrap();
    assert!(frozen_a.frozen);

    let AdminResponseV25::ValidatorGenerated(imp) = eng_b.handle_admin_v25(&build_import_cmd(
        &eng_b, &admin, 1, 3, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(ctx_a.0), val_seed, Some(val_bls_sk), Some(psk_b),
    )).unwrap() else { panic!() };
    assert_eq!(imp.xmss_pk.as_ref(), Some(&val_pk));
    let b_locked_snap = eng_b.storage().clone();
    let st_b = eng_b.handle_status_v25().unwrap();
    assert_eq!((st_b.slots[0].handover_state, st_b.slots[0].expected_source_device_pk), (SlotHandoverStateV25::HandoverLocked, Some(ctx_a.0)));
    assert_all_5_entrypoints_locked(&mut eng_b, &admin, 1, 3, &val_pk, Some(val_bls_pk));

    // Board B negative tombstone matrix -> 0 RPMB writes & stays HandoverLocked.
    let w0 = eng_b.storage().raw_write_counter;
    let valid_imp = export_to_import_req(&frozen_a, 3, true);
    let mut neg_cases: Vec<(Eip8559ImportRequestV25, TaError)> = vec![(export_to_import_req(&non_frozen_a, 3, false), TaError::PolicyViolation)];
    type ImpMut = (fn(&mut Eip8559ImportRequestV25), TaError);
    let muts: [ImpMut; 6] = [
        (|r| r.closed_intervals = vec![Eip8559IntervalV25 { first: 0, last: 0 }], TaError::InvalidSignature),
        (|r| r.highest_block_slot = Some(63), TaError::InvalidSignature),
        (|r| r.source_anchor_gen = Some(r.source_anchor_gen.unwrap() + 1), TaError::PolicyViolation),
        (|r| r.source_revocation_receipt.as_mut().unwrap()[20] ^= 1, TaError::PolicyViolation),
        (|r| r.source_device_pk = Some(SigningKey::from_bytes(&[0x88; 32]).verifying_key().to_bytes()), TaError::PolicyViolation),
        (|r| r.handover_attestation_sig.as_mut().unwrap()[0] ^= 1, TaError::InvalidSignature),
    ];
    for (m, err) in muts {
        let mut r = valid_imp.clone();
        m(&mut r);
        neg_cases.push((r, err));
    }
    for (req, err) in neg_cases {
        assert_eq!(eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(req))), Err(err));
    }
    assert_eq!((eng_b.storage().raw_write_counter, eng_b.handle_status_v25().unwrap().slots[0].handover_state), (w0, SlotHandoverStateV25::HandoverLocked));

    // Unpinned HandoverLocked slot rejects tombstone unlock.
    let mut eng_unp = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_unp = board_ctx(&eng_unp);
    eng_unp.handle_admin_v25(&build_import_cmd(&eng_unp, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, None, val_seed, None, None)).unwrap();
    assert_eq!(eng_unp.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_unp, &admin, 2, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen_a, 0, true)))), Err(TaError::PolicyViolation));

    // Board B unlocks cleanly, rejects old leaf 1, signs leaf 2, persists Tombstone audit across cold reload.
    let imp_ok = eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(valid_imp))).unwrap();
    assert!(imp_ok.unlocked_handover_lock && imp_ok.verified_tombstone);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByTombstone);
    assert_eq!(eng_b.handle_sign_v25(&sign_req(3, Some(1), make_block_duty(65, 0x65))), Err(TaError::LeafReuseViolation));
    let sig_b = eng_b.handle_sign_v25(&sign_req(3, Some(2), make_block_duty(65, 0x65))).unwrap();
    xmss_v25::verify(&val_pk, &sig_b.signing_message.try_to_array().unwrap(), &sig_b.signature).unwrap();
    let re_b = reopen_eng(eng_b.storage().clone(), 0x23);
    assert!(matches!(re_b.v5_store().cold.as_ref().unwrap().slot(3).unwrap().handover_audit, Some(HandoverAuditRecord::Tombstone { source_device_pk, .. }) if source_device_pk == ctx_a.0));

    // Disabled & 3-strike DPA-locked slots NEVER auto-unlock on valid tombstone import!
    let mut eng_dis = reopen_eng(b_locked_snap.clone(), 0x25);
    eng_dis.handle_admin_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 3 }))).unwrap();
    eng_dis.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 3, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen_a, 3, true)))).unwrap();
    assert_eq!(eng_dis.handle_sign_v25(&sign_req(3, None, make_block_duty(70, 0x70))), Err(TaError::ValidatorDisabled));

    let mut st_dpa = b_locked_snap;
    commit_dpa_strikes(&mut st_dpa, 3, 3);
    let mut eng_dpa = reopen_eng(st_dpa, 0x24);
    eng_dpa.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen_a, 3, true)))).unwrap();
    assert_eq!(eng_dpa.handle_sign_v25(&sign_req(3, None, make_block_duty(70, 0x70))), Err(TaError::ValidatorLockedDpa));
}

#[test]
fn imported_b32_ceremony_and_emergency_skip_ahead_fixed_orbit_and_dpa_guards() {
    let admin = SigningKey::from_bytes(&[0x63; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Fixed, lease);
    let ctx_f = board_ctx(&eng);
    let src_dev = SigningKey::from_bytes(&[0x81; 32]).verifying_key().to_bytes();
    let bls_sk = BlsSecretKey::key_gen(&[0x5B; 32]).unwrap();
    let bls_pk = bls_sk.public_key().unwrap();

    // 1. Imported b=32 Fixed validator -> finish tail -> Promote -> HandoverLocked!
    let seed32 = [0x4D; 32];
    assert_eq!(eng.handle_admin_v25(&build_import_cmd(&eng, &admin, 1, 2, 32, V5Mode::Fixed, Erc8517Role::Validator, Some(src_dev), seed32, Some(*bls_sk.as_secret_bytes()), None)).unwrap(), AdminResponseV25::CeremonyInitialized { slot_id: 2 });
    let (mut cer, _) = stage_ceremony_at_chunk_4095_tail(2, V5Mode::Fixed, Erc8517Role::Validator, seed32);
    cer.handover_locked = true;
    cer.expected_source_device_pk = Some(src_dev);
    cer.imported_bls_sk = Some(*bls_sk.as_secret_bytes());
    let raw = cer.encode().unwrap();
    let mut st = eng.storage().clone();
    st.write_raw_object(V5_OBJ_CEREMONY_A, &raw).unwrap().unwrap();
    st.write_raw_object(V5_OBJ_CEREMONY_B, &raw).unwrap().unwrap();
    let mut eng = reopen_eng(st, 0x64);
    assert!(eng.handle_finalize_batch_v25(&FinalizeBatchRequestV25 { slot_id: ValidatorSlotId(2), chunk_index: 4095, start_subchunk: 4092, count: 4 }).unwrap().finalized);
    let AdminResponseV25::ValidatorGenerated(promoted) = eng.handle_admin_v25(&make_v5_admin_frame(ctx_f, &admin, 2, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 2 }))).unwrap() else { panic!() };
    assert_eq!((promoted.bls_pk, eng.handle_status_v25().unwrap().slots[0].handover_state), (Some(bls_pk), SlotHandoverStateV25::HandoverLocked));
    assert_all_5_entrypoints_locked(&mut eng, &admin, 2, 2, promoted.xmss_pk.as_ref().unwrap(), Some(bls_pk));

    // 2. EmergencySkipAheadRecoverV25 negative matrix on Fixed b=32 (0 RPMB writes), then valid unlock.
    let w0 = eng.storage().raw_write_counter;
    let new_lease = EpochLease { min_epoch: 10, max_epoch: 500 };
    let full_iv = vec![
        Eip8559IntervalV25 { first: 0, last: 9 },
        Eip8559IntervalV25 { first: ATT as u32, last: (ATT + 9) as u32 },
        Eip8559IntervalV25 { first: SLOT as u32, last: (SLOT + 10 * 32 * 8 - 1) as u32 },
    ];
    let mk_r = |id, iv, l, blk, s, t| EmergencySkipAheadRecoverV25 {
        slot_id: 2, recovery_id: [id; 32], skip_closed_intervals: iv, new_lease: l,
        min_block_slot: blk, min_source_epoch: s, min_target_epoch: t,
    };
    for bad in [
        mk_r(1, vec![], new_lease, Some(319), Some(8), Some(9)),
        mk_r(2, full_iv[1..].to_vec(), new_lease, Some(319), Some(8), Some(9)),
        mk_r(3, vec![Eip8559IntervalV25 { first: 0, last: 9 }], new_lease, Some(319), Some(8), Some(9)),
        mk_r(4, full_iv.clone(), new_lease, None, None, None),
        mk_r(5, full_iv.clone(), new_lease, Some(318), Some(8), Some(9)),
        mk_r(6, vec![Eip8559IntervalV25 { first: 0, last: 9 }], EpochLease { min_epoch: 0, max_epoch: 500 }, Some(10), Some(0), Some(1)),
    ] {
        assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx_f, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(bad))), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, w0);
    assert!(matches!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx_f, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(mk_r(0xF1, full_iv, new_lease, Some(319), Some(8), Some(9))))).unwrap(),
        AdminResponseV25::EmergencyRecovered { slot_id: 2, merged_interval_count: 3, .. }
    ));
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByEmergencySkip);

    // 3. Orbit pruned imported slot: reject non-[0,hi), unlock, reject repeat, reload & sign leaf 20.
    let mut eng_orb = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_orb = board_ctx(&eng_orb);
    let AdminResponseV25::ValidatorGenerated(orb_info) = eng_orb.handle_admin_v25(&build_import_cmd(&eng_orb, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0x91; 32], None, None)).unwrap() else { panic!() };
    let orb_pk = orb_info.xmss_pk.unwrap();
    let mk_orb = |id, first, last| EmergencySkipAheadRecoverV25 {
        slot_id: 0, recovery_id: [id; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first, last }],
        new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    };
    assert_eq!(eng_orb.handle_admin_v25(&make_v5_admin_frame(ctx_orb, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(mk_orb(0xA1, 5, 20)))), Err(TaError::PolicyViolation));
    let ok_orb = mk_orb(0xA2, 0, 19);
    assert!(matches!(eng_orb.handle_admin_v25(&make_v5_admin_frame(ctx_orb, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(ok_orb.clone()))).unwrap(), AdminResponseV25::EmergencyRecovered { skipped_leaf_count: 20, .. }));
    assert_eq!(eng_orb.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByEmergencySkip);
    assert_eq!(eng_orb.handle_admin_v25(&make_v5_admin_frame(ctx_orb, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(ok_orb))), Err(TaError::PolicyViolation));
    let mut rel_orb = reopen_eng(eng_orb.storage().clone(), 0x65);
    assert_eq!(rel_orb.v5_store().cold.as_ref().unwrap().slot(0).unwrap().handover_audit, Some(HandoverAuditRecord::EmergencySkipAhead { recovery_id: [0xA2; 32], skipped_leaf_count: 20 }));
    assert_eq!(rel_orb.handle_sign_v25(&sign_req(0, Some(19), make_block_duty(320, 0x32))), Err(TaError::LeafReuseViolation));
    let sig = rel_orb.handle_sign_v25(&sign_req(0, Some(20), make_block_duty(320, 0x32))).unwrap();
    xmss_v25::verify(&orb_pk, &sig.signing_message.try_to_array().unwrap(), &sig.signature).unwrap();

    // 4. Disabled and 3-strike DPA-locked slots reject EmergencySkipAheadRecoverV25.
    let rec_req = mk_orb(0xB1, 0, 9);
    let mut eng_tomb = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_tomb = board_ctx(&eng_tomb);
    eng_tomb.handle_admin_v25(&build_import_cmd(&eng_tomb, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0x92; 32], None, None)).unwrap();
    eng_tomb.handle_admin_v25(&make_v5_admin_frame(ctx_tomb, &admin, 2, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }))).unwrap();
    assert_eq!(eng_tomb.handle_admin_v25(&make_v5_admin_frame(ctx_tomb, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(rec_req.clone()))), Err(TaError::ValidatorDisabled));

    let mut eng_dpa = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_dpa = board_ctx(&eng_dpa);
    eng_dpa.handle_admin_v25(&build_import_cmd(&eng_dpa, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0x93; 32], None, None)).unwrap();
    let mut st_dpa = eng_dpa.storage().clone();
    commit_dpa_strikes(&mut st_dpa, 0, 3);
    assert_eq!(reopen_eng(st_dpa, 0x67).handle_admin_v25(&make_v5_admin_frame(ctx_dpa, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(rec_req))), Err(TaError::ValidatorLockedDpa));
}
