#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 Handover Lock, Board A -> Board B Verified Tombstone Unlock, `b = 32` Imported Ceremony,
//! and Audited `EmergencySkipAheadRecoverV25` Integration Suite (zero mocks).

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_ceremony.rs"]
mod v25_ceremony;
#[path = "common/v25_handover.rs"]
mod v25_handover;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::{V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v5_store::V5CleanSlateStore;
use tz_signer_core::v5_types::HandoverAuditRecord;
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, FinalizeBatchRequestV25, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ImportRequestV25, Eip8559IntervalV25,
    PromoteProductionCeremonyV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{EmergencySkipAheadRecoverV25, SlotHandoverStateV25};
use tz_signer_wire::{EpochLease, TaError, ValidatorSlotId};
use tz_v5::policy::{ATT, SLOT};
use v25::*;
use v25_handover::*;

fn commit_dpa_strikes(storage: &mut MemoryStorage, slot_id: u8, strikes: u8) {
    let mut s = V5CleanSlateStore::open(storage);
    let mut cold = s.cold.as_ref().unwrap().clone();
    cold.slot_mut(slot_id).unwrap().dpa_strikes = strikes;
    s.commit_snapshot(storage, None, None, None, Some(cold)).unwrap();
}

#[test]
fn board_a_to_board_b_handover_lock_rejections_tombstone_unlock_and_no_auto_unlock() {
    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // Board A (RNG 0x11): provision validator, sign leaf 1 on slot 64, export non-frozen & frozen.
    let mut eng_a = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x11; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    eng_a
        .handle_init_v25(&make_v5_init_req_full(
            &admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
        ))
        .unwrap();
    let ctx_a = board_ctx(&eng_a);
    let pk_a_dev = ctx_a.0;
    let mut nonce_a = 0u64;
    let info_a = gen_pop_register_pruned(
        &mut eng_a, &admin, &mut nonce_a, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let val_pk = info_a.xmss_pk.clone().unwrap();
    let val_seed = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap().xmss_seed.unwrap();
    let val_bls_sk = eng_a.v5_store().vault.as_ref().unwrap().slot(0).unwrap().bls_sk.unwrap();
    let val_bls_pk = info_a.bls_pk.unwrap();

    let sig_a = eng_a
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(1),
            duty: make_block_duty(64, 0x64),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(sig_a.leaf_index, 1);

    // Active slot non-frozen export is refused; clone storage, disable slot 0 on clone to obtain
    // a legal stopped non-frozen export for Board B's negative test, then freeze real Board A.
    let mut eng_a_stopped = SignerEngine::open(
        eng_a.storage().clone(),
        DeterministicTestRng::new([0x12; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    eng_a_stopped
        .handle_admin_v25(&make_v5_admin_frame(
            ctx_a,
            &admin,
            nonce_a + 1,
            &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        ))
        .unwrap();
    // Board B (RNG 0x22, with pq_psk): init first so Board A binds freeze to Board B's device_attest_pk!
    let mut eng_b = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x22; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let psk_b = [0x9D; 32];
    let mut init_b = make_v5_init_req_full(
        &admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
    );
    init_b.pq_psk = Some(psk_b);
    eng_b.handle_init_v25(&init_b).unwrap();
    let ctx_b = board_ctx(&eng_b);
    let pk_b_dev = ctx_b.0;

    let non_frozen_a = eng_a_stopped
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx_a,
            &admin,
            nonce_a + 2,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
        ))
        .unwrap();
    nonce_a += 1;
    let frozen_a = eng_a
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx_a,
            &admin,
            nonce_a,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                target_device_pk: Some(pk_b_dev),
                target_nonce: Some([0x7A; 32]),
            }),
        ))
        .unwrap();
    assert!(frozen_a.frozen);

    // Import into Board B slot 3 pinned to Board A -> HandoverLocked.
    let mut nonce_b = 1u64;
    let imp_f = build_import_cmd(
        &eng_b, &admin, nonce_b, 3, 8, V5Mode::Orbit, Erc8517Role::Validator,
        Some(pk_a_dev), val_seed, Some(val_bls_sk), Some(psk_b),
    );
    let AdminResponseV25::ValidatorGenerated(imported_info) = eng_b.handle_admin_v25(&imp_f).unwrap()
    else { panic!("expected ValidatorGenerated") };
    assert_eq!(imported_info.xmss_pk.as_ref().unwrap(), &val_pk);
    let b_locked_snap = eng_b.storage().clone();
    let st_b = eng_b.handle_status_v25().unwrap();
    assert_eq!(st_b.slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);
    assert_eq!(st_b.slots[0].expected_source_device_pk, Some(pk_a_dev));

    assert_all_5_entrypoints_locked(&mut eng_b, &admin, nonce_b, 3, &val_pk, Some(val_bls_pk));

    // All Board B negative tombstone checks reject with 0 RPMB writes & stay HandoverLocked.
    let writes_before = eng_b.storage().raw_write_counter;
    let valid_imp = export_to_import_req(&frozen_a, 3, true);
    let mut shrunk = valid_imp.clone();
    shrunk.closed_intervals = vec![Eip8559IntervalV25 { first: 0, last: 0 }];
    let mut bad_wm = valid_imp.clone();
    bad_wm.highest_block_slot = Some(63);
    let mut bad_gen = valid_imp.clone();
    bad_gen.source_anchor_gen = Some(valid_imp.source_anchor_gen.unwrap() + 1);
    let mut bad_rcpt = valid_imp.clone();
    bad_rcpt.source_revocation_receipt.as_mut().unwrap()[20] ^= 0x01;
    let mut wrong_dev = valid_imp.clone();
    wrong_dev.source_device_pk = Some(SigningKey::from_bytes(&[0x88; 32]).verifying_key().to_bytes());
    let mut flipped_sig = valid_imp.clone();
    flipped_sig.handover_attestation_sig.as_mut().unwrap()[0] ^= 0x01;

    let neg_cases: Vec<(Eip8559ImportRequestV25, TaError)> = vec![
        (export_to_import_req(&non_frozen_a, 3, false), TaError::PolicyViolation),
        (shrunk, TaError::InvalidSignature),
        (bad_wm, TaError::InvalidSignature),
        (bad_gen, TaError::PolicyViolation),
        (bad_rcpt, TaError::PolicyViolation),
        (wrong_dev, TaError::PolicyViolation),
        (flipped_sig, TaError::InvalidSignature),
    ];
    for (req, expected_err) in neg_cases {
        let f = make_v5_admin_frame(ctx_b, &admin, nonce_b + 1, &AdminActionV25::Eip8559Import(req));
        assert_eq!(eng_b.handle_eip8559_import_v25(&f), Err(expected_err));
    }
    assert_eq!(eng_b.storage().raw_write_counter, writes_before);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);

    // Unpinned HandoverLocked slot rejects tombstone unlock!
    let mut eng_unp = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_unp = board_ctx(&eng_unp);
    eng_unp.handle_admin_v25(&build_import_cmd(
        &eng_unp, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, None, val_seed, None, None,
    )).unwrap();
    let f_u = make_v5_admin_frame(ctx_unp, &admin, 2, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen_a, 0, true)));
    assert_eq!(eng_unp.handle_eip8559_import_v25(&f_u), Err(TaError::PolicyViolation));

    // Board B accepts valid frozen tombstone -> UnlockedByTombstone, old leaf rejected, next signs!
    nonce_b += 1;
    let imp_ok = eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx_b, &admin, nonce_b, &AdminActionV25::Eip8559Import(valid_imp),
    )).unwrap();
    assert!(imp_ok.unlocked_handover_lock && imp_ok.verified_tombstone);
    assert_eq!(eng_b.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByTombstone);
    assert_eq!(
        eng_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: Some(1),
            duty: make_block_duty(65, 0x65), upper_path: None,
        }),
        Err(TaError::LeafReuseViolation)
    );
    let sig_b = eng_b.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(3), leaf_index: Some(2),
        duty: make_block_duty(65, 0x65), upper_path: None,
    }).unwrap();
    assert_eq!(sig_b.leaf_index, 2);
    xmss_v25::verify(&val_pk, &sig_b.signing_message.try_to_array().unwrap(), &sig_b.signature).unwrap();

    // Cold reload preserves UnlockedByTombstone + Tombstone audit.
    let reopened_b = SignerEngine::open(
        eng_b.storage().clone(), DeterministicTestRng::new([0x23; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    assert!(matches!(
        reopened_b.v5_store().cold.as_ref().unwrap().slot(3).unwrap().handover_audit,
        Some(HandoverAuditRecord::Tombstone { source_device_pk, .. }) if source_device_pk == pk_a_dev
    ));

    // Disabled AND 3-strike DPA-locked slots importing valid tombstone NEVER auto-unlock!
    let mut eng_dis = SignerEngine::open(
        b_locked_snap.clone(), DeterministicTestRng::new([0x25; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    eng_dis.handle_admin_v25(&make_v5_admin_frame(
        ctx_b, &admin, 2, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 3 }),
    )).unwrap();
    eng_dis.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx_b, &admin, 3, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen_a, 3, true)),
    )).unwrap();
    assert_eq!(
        eng_dis.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: None,
            duty: make_block_duty(70, 0x70), upper_path: None,
        }),
        Err(TaError::ValidatorDisabled)
    );

    let mut st_dpa = b_locked_snap;
    commit_dpa_strikes(&mut st_dpa, 3, 3);
    let mut eng_dpa = SignerEngine::open(
        st_dpa, DeterministicTestRng::new([0x24; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    eng_dpa.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx_b, &admin, 2, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen_a, 3, true)),
    )).unwrap();
    assert_eq!(
        eng_dpa.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(3), leaf_index: None,
            duty: make_block_duty(70, 0x70), upper_path: None,
        }),
        Err(TaError::ValidatorLockedDpa)
    );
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

    // 1. Import b=32 Fixed validator -> ceremony -> finish tail -> Promote -> HandoverLocked!
    let seed32 = [0x4D; 32];
    let imp32 = build_import_cmd(
        &eng, &admin, 1, 2, 32, V5Mode::Fixed, Erc8517Role::Validator,
        Some(src_dev), seed32, Some(*bls_sk.as_secret_bytes()), None,
    );
    assert_eq!(eng.handle_admin_v25(&imp32).unwrap(), AdminResponseV25::CeremonyInitialized { slot_id: 2 });

    let (mut cer, _) =
        v25_ceremony::stage_ceremony_at_chunk_4095_tail(2, V5Mode::Fixed, Erc8517Role::Validator, seed32);
    cer.handover_locked = true;
    cer.expected_source_device_pk = Some(src_dev);
    cer.imported_bls_sk = Some(*bls_sk.as_secret_bytes());
    let raw_cer = cer.encode().unwrap();
    let mut st = eng.storage().clone();
    st.write_raw_object(V5_OBJ_CEREMONY_A, &raw_cer).unwrap().unwrap();
    st.write_raw_object(V5_OBJ_CEREMONY_B, &raw_cer).unwrap().unwrap();
    let mut eng = SignerEngine::open(st, DeterministicTestRng::new([0x64; 32]), TestMonotonicClock::new(0)).unwrap();
    assert!(eng.handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
        slot_id: ValidatorSlotId(2), chunk_index: 4095, start_subchunk: 4092, count: 4,
    }).unwrap().finalized);
    let AdminResponseV25::ValidatorGenerated(promoted) = eng.handle_admin_v25(&make_v5_admin_frame(
        ctx_f, &admin, 2, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 2 }),
    )).unwrap() else { panic!("expected promoted") };
    assert_eq!(promoted.bls_pk, Some(bls_pk));
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::HandoverLocked);
    assert_all_5_entrypoints_locked(&mut eng, &admin, 2, 2, promoted.xmss_pk.as_ref().unwrap(), Some(bls_pk));

    // 2. EmergencySkipAheadRecoverV25 negative checks on Fixed b=32 (0 RPMB writes!), then valid unlock.
    let writes_before = eng.storage().raw_write_counter;
    let new_lease = EpochLease { min_epoch: 10, max_epoch: 500 };
    let full_fixed_intervals = vec![
        Eip8559IntervalV25 { first: 0, last: 9 },
        Eip8559IntervalV25 { first: ATT as u32, last: (ATT + 9) as u32 },
        Eip8559IntervalV25 { first: SLOT as u32, last: (SLOT + 10 * 32 * 8 - 1) as u32 },
    ];
    let bad_recovers = vec![
        EmergencySkipAheadRecoverV25 {
            slot_id: 2, recovery_id: [1; 32], skip_closed_intervals: vec![], new_lease,
            min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
        },
        EmergencySkipAheadRecoverV25 {
            slot_id: 2, recovery_id: [2; 32],
            skip_closed_intervals: full_fixed_intervals[1..].to_vec(),
            new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
        },
        EmergencySkipAheadRecoverV25 {
            slot_id: 2, recovery_id: [3; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 9 }],
            new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
        },
        EmergencySkipAheadRecoverV25 {
            slot_id: 2, recovery_id: [4; 32], skip_closed_intervals: full_fixed_intervals.clone(),
            new_lease, min_block_slot: None, min_source_epoch: None, min_target_epoch: None,
        },
        EmergencySkipAheadRecoverV25 {
            slot_id: 2, recovery_id: [5; 32], skip_closed_intervals: full_fixed_intervals.clone(),
            new_lease, min_block_slot: Some(318), min_source_epoch: Some(8), min_target_epoch: Some(9),
        },
        EmergencySkipAheadRecoverV25 {
            slot_id: 2, recovery_id: [6; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 9 }],
            new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
            min_block_slot: Some(10), min_source_epoch: Some(0), min_target_epoch: Some(1),
        },
    ];
    for r in bad_recovers {
        let f = make_v5_admin_frame(ctx_f, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(r));
        assert_eq!(eng.handle_admin_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, writes_before);

    let ok_fixed = EmergencySkipAheadRecoverV25 {
        slot_id: 2, recovery_id: [0xF1; 32], skip_closed_intervals: full_fixed_intervals,
        new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    };
    assert!(matches!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx_f, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(ok_fixed))).unwrap(),
        AdminResponseV25::EmergencyRecovered { slot_id: 2, merged_interval_count: 3, .. }
    ));
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByEmergencySkip);

    // 3. Orbit pruned imported slot: reject non-[0,hi), succeed with valid skip, reload & sign next leaf!
    let mut eng_orb = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_orb = board_ctx(&eng_orb);
    let AdminResponseV25::ValidatorGenerated(orb_info) = eng_orb.handle_admin_v25(&build_import_cmd(
        &eng_orb, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator,
        Some(src_dev), [0x91; 32], None, None,
    )).unwrap() else { panic!("expected orb import") };
    let orb_pk = orb_info.xmss_pk.unwrap();
    let bad_orb = EmergencySkipAheadRecoverV25 {
        slot_id: 0, recovery_id: [0xA1; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 5, last: 20 }],
        new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    };
    assert_eq!(
        eng_orb.handle_admin_v25(&make_v5_admin_frame(ctx_orb, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(bad_orb))),
        Err(TaError::PolicyViolation)
    );
    let ok_orb = EmergencySkipAheadRecoverV25 {
        slot_id: 0, recovery_id: [0xA2; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 19 }],
        new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    };
    let AdminResponseV25::EmergencyRecovered { skipped_leaf_count, .. } = eng_orb
        .handle_admin_v25(&make_v5_admin_frame(ctx_orb, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(ok_orb.clone())))
        .unwrap()
    else { panic!("expected EmergencyRecovered") };
    assert_eq!(skipped_leaf_count, 20);
    // Non-locked slot rejects emergency recovery.
    assert_eq!(
        eng_orb.handle_admin_v25(&make_v5_admin_frame(ctx_orb, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(ok_orb))),
        Err(TaError::PolicyViolation)
    );
    // Reload cold: audit persisted, skipped leaf 19 rejected, leaf 20 signs & passes lean_xmss_v25::verify!
    let mut rel_orb = SignerEngine::open(
        eng_orb.storage().clone(), DeterministicTestRng::new([0x65; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    assert_eq!(
        rel_orb.v5_store().cold.as_ref().unwrap().slot(0).unwrap().handover_audit,
        Some(HandoverAuditRecord::EmergencySkipAhead { recovery_id: [0xA2; 32], skipped_leaf_count: 20 })
    );
    assert_eq!(
        rel_orb.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(19),
            duty: make_block_duty(320, 0x32), upper_path: None,
        }),
        Err(TaError::LeafReuseViolation)
    );
    let sig = rel_orb.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0), leaf_index: Some(20),
        duty: make_block_duty(320, 0x32), upper_path: None,
    }).unwrap();
    assert_eq!(sig.leaf_index, 20);
    xmss_v25::verify(&orb_pk, &sig.signing_message.try_to_array().unwrap(), &sig.signature).unwrap();

    // 4. Disabled and 3-strike DPA-locked slots reject EmergencySkipAheadRecoverV25!
    let rec_req = EmergencySkipAheadRecoverV25 {
        slot_id: 0, recovery_id: [0xB1; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 9 }],
        new_lease, min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    };
    let mut eng_tomb = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_tomb = board_ctx(&eng_tomb);
    eng_tomb.handle_admin_v25(&build_import_cmd(
        &eng_tomb, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator,
        Some(src_dev), [0x92; 32], None, None,
    )).unwrap();
    eng_tomb.handle_admin_v25(&make_v5_admin_frame(
        ctx_tomb, &admin, 2, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
    )).unwrap();
    assert_eq!(
        eng_tomb.handle_admin_v25(&make_v5_admin_frame(ctx_tomb, &admin, 3, &AdminActionV25::EmergencySkipAheadRecover(rec_req.clone()))),
        Err(TaError::ValidatorDisabled)
    );

    let mut eng_dpa = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx_dpa = board_ctx(&eng_dpa);
    eng_dpa.handle_admin_v25(&build_import_cmd(
        &eng_dpa, &admin, 1, 0, 8, V5Mode::Orbit, Erc8517Role::Validator,
        Some(src_dev), [0x93; 32], None, None,
    )).unwrap();
    let mut st_dpa = eng_dpa.storage().clone();
    commit_dpa_strikes(&mut st_dpa, 0, 3);
    let mut eng_dpa = SignerEngine::open(
        st_dpa, DeterministicTestRng::new([0x67; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    assert_eq!(
        eng_dpa.handle_admin_v25(&make_v5_admin_frame(ctx_dpa, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(rec_req))),
        Err(TaError::ValidatorLockedDpa)
    );
}
