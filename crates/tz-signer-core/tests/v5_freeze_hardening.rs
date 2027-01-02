#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 freeze, F3 refusal matrix, Mode::Fixed cursor, Builder duty isolation, and handover audit hardening tests.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::ledger::storage::{SecureStorage, V5_F4_PROBE_OBJECTS};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{Erc8517Role, SignBatchItemV25, SignBatchRequestV25, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559IntervalV25, ResetDpaLockoutV25, StorageFaultV25,
};
use tz_signer_wire::pq_v25_handover::{EmergencySkipAheadRecoverV25, SlotHandoverStateV25};
use tz_signer_wire::{EpochLease, TaError, ValidatorSlotId};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};
use tz_v5::policy::ATT;
use v25::*;

fn assert_all_ops_refused_f3<S: SecureStorage>(
    eng: &mut SignerEngine<S, DeterministicTestRng, TestMonotonicClock>,
    ctx: BoardCtx, admin: &SigningKey, nonce: u64, expected_fault: StorageFaultV25,
) {
    let st = eng.handle_status_v25().unwrap();
    assert_eq!((st.boot_state, st.storage_fault), (BootStateV25::F3, Some(expected_fault)));
    assert_eq!(eng.handle_sign_v25(&sign_req(0, None, make_block_duty(10, 0x01))), Err(TaError::StorageError));
    assert_eq!(
        eng.handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_block_duty(11, 0x02), upper_path: None }],
        }),
        Err(TaError::StorageError)
    );
    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, admin, nonce + 1, &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }))),
        Err(TaError::StorageError)
    );
}

#[test]
fn p1_1_anchor_write_and_readback_failures_poison_f3_immediately() {
    let admin = SigningKey::from_bytes(&[0xA1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let target_pk = SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes();

    for (mode, expected_fault, expect_cold_revoked) in [
        (AnchorFaultMode::ReadbackIo, StorageFaultV25::RevokedTombstone, true),
        (AnchorFaultMode::ReadbackTampered, StorageFaultV25::RevokedTombstone, true),
        (AnchorFaultMode::Write, StorageFaultV25::PostSealCorruptOrRollback, false),
    ] {
        let mut base = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
        let ctx = board_ctx(&base);
        let mut nonce = 0u64;
        gen_pop_register_pruned(&mut base, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0));
        let mut eng = SignerEngine::open(
            AnchorFaultStorage::new(base.storage().clone(), mode, 1),
            DeterministicTestRng::new([0xA2; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        let f = make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(target_pk), Some([0xD1; 32]))));
        assert_eq!(eng.handle_eip8559_export_v25(&f), Err(TaError::StorageError));
        assert_all_ops_refused_f3(&mut eng, ctx, &admin, nonce + 1, expected_fault);

        let st_re = reopen_eng(eng.storage().inner.clone(), 0xA3).handle_status_v25().unwrap();
        if expect_cold_revoked {
            assert_eq!((st_re.boot_state, st_re.storage_fault), (BootStateV25::F3, Some(StorageFaultV25::RevokedTombstone)));
        } else {
            assert_eq!(st_re.boot_state, BootStateV25::P5Sealed);
        }
    }
}

#[test]
fn p1_2_multi_active_and_zero_active_slot_freeze_gates() {
    let admin = SigningKey::from_bytes(&[0xB1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let target_pk = SigningKey::from_bytes(&[0x79; 32]).verifying_key().to_bytes();

    // Part 1: 2 active slots refuse single-slot freeze until other slot is disabled.
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;
    for slot in [0u8, 1u8] {
        gen_pop_register_pruned(&mut eng, &admin, &mut nonce, slot, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(u32::from(slot)), Some(0));
    }
    let w0 = eng.storage().raw_write_counter;
    assert_eq!(eng.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(target_pk), Some([0x77; 32]))))), Err(TaError::PolicyViolation));
    assert_eq!((eng.storage().raw_write_counter, eng.handle_status_v25().unwrap().boot_state), (w0, BootStateV25::P5Sealed));

    // Disable slot 1; clone to test zero-active-slot freeze, then freeze active slot 0 on original.
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 1 }))).unwrap();
    let mut eng_zero = reopen_eng(eng.storage().clone(), 0xB2);
    eng_zero.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }))).unwrap();
    let w_z = eng_zero.storage().raw_write_counter;
    let snap_z: Vec<_> = V5_F4_PROBE_OBJECTS.iter().map(|&id| (id, eng_zero.storage().snapshot_raw(id))).collect();
    for slot in [0u8, 1u8] {
        assert_eq!(eng_zero.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce + 2, &AdminActionV25::Eip8559Export(exp_req(slot, true, Some(target_pk), Some([0x71 + slot; 32]))))), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng_zero.storage().raw_write_counter, w_z);
    let snap_after: Vec<_> = V5_F4_PROBE_OBJECTS.iter().map(|&id| (id, eng_zero.storage().snapshot_raw(id))).collect();
    assert_eq!(snap_after, snap_z);
    let mut re_z = reopen_eng(eng_zero.storage().clone(), 0xB3);
    assert_eq!((re_z.handle_status_v25().unwrap().boot_state, re_z.handle_status_v25().unwrap().storage_fault), (BootStateV25::P5Sealed, None));
    let nf = re_z.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce + 2, &AdminActionV25::Eip8559Export(exp_req(0, false, None, None)))).unwrap();
    assert!(!nf.frozen && nf.revocation_receipt.is_none());

    // Original board with sole active slot 0 freezes cleanly into F3.
    nonce += 1;
    let ok = eng.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(target_pk), Some([0x78; 32]))))).unwrap();
    assert!(ok.frozen && eng.handle_status_v25().unwrap().boot_state == BootStateV25::F3);
}

#[test]
fn p1_3_mode_fixed_cursor_advances_past_imported_closed_and_att_exhaustion() {
    let admin = SigningKey::from_bytes(&[0xC1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // 1. [0,0] -> leaf 1 (0 rejected); [0,5] -> leaf 6.
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Fixed, lease);
    let ctx1 = board_ctx(&eng);
    let mut n1 = 0u64;
    let pk = gen_pop_register_pruned(&mut eng, &admin, &mut n1, 0, 16, V5Mode::Fixed, Erc8517Role::Validator, Some(0), Some(15)).xmss_pk.unwrap();
    n1 += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx1, &admin, n1, &AdminActionV25::Eip8559Import(plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 0, last: 0 }], None, None, None, [1; 32])))).unwrap();
    assert_eq!(eng.handle_sign_v25(&exit_req(0, Some(0), 1)), Err(TaError::LeafReuseViolation));
    assert_eq!(eng.handle_sign_v25(&exit_req(0, None, 1)).unwrap().leaf_index, 1);
    n1 += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx1, &admin, n1, &AdminActionV25::Eip8559Import(plain_import_req(0, GVR, pk, vec![Eip8559IntervalV25 { first: 0, last: 5 }], None, None, None, [2; 32])))).unwrap();
    eng.clock().advance_ms(400_000);
    assert_eq!(eng.handle_sign_v25(&exit_req(0, None, 2)).unwrap().leaf_index, 6);

    // 2. Sparse [0,0],[2,3] -> leaf 1 then leaf 4; then [0, ATT-1] -> exhausted across cold reboot!
    let mut eng2 = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Fixed, lease);
    let ctx2 = board_ctx(&eng2);
    let mut n2 = 0u64;
    let pk2 = gen_pop_register_pruned(&mut eng2, &admin, &mut n2, 0, 16, V5Mode::Fixed, Erc8517Role::Validator, Some(0), Some(15)).xmss_pk.unwrap();
    n2 += 1;
    eng2.handle_eip8559_import_v25(&make_v5_admin_frame(ctx2, &admin, n2, &AdminActionV25::Eip8559Import(plain_import_req(
        0, GVR, pk2.clone(), vec![Eip8559IntervalV25 { first: 0, last: 0 }, Eip8559IntervalV25 { first: 2, last: 3 }], None, None, None, [3; 32],
    )))).unwrap();
    let l1 = eng2.handle_sign_v25(&exit_req(0, None, 1)).unwrap().leaf_index;
    eng2.clock().advance_ms(400_000);
    assert_eq!((l1, eng2.handle_sign_v25(&exit_req(0, None, 2)).unwrap().leaf_index), (1, 4));
    n2 += 1;
    eng2.handle_eip8559_import_v25(&make_v5_admin_frame(ctx2, &admin, n2, &AdminActionV25::Eip8559Import(plain_import_req(
        0, GVR, pk2, vec![Eip8559IntervalV25 { first: 0, last: (ATT - 1) as u32 }], None, None, None, [4; 32],
    )))).unwrap();
    let mut re = reopen_eng(eng2.storage().clone(), 0xC2);
    assert_eq!(re.handle_status_v25().unwrap().slots[0].next_leaf, ATT);
    assert_eq!(re.handle_sign_v25(&exit_req(0, None, 3)), Err(TaError::LeafReuseViolation));
}

#[test]
fn p1_4_emergency_recover_monotonic_lease_and_per_slot_burst_reset() {
    let admin = SigningKey::from_bytes(&[0xD1; 32]);
    let init_lease = EpochLease { min_epoch: 10, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, init_lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;
    gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0));
    assert_eq!(eng.handle_sign_v25(&sign_req(0, Some(1), make_block_duty(320, 0x10))).unwrap().leaf_index, 1);

    let src_dev = SigningKey::from_bytes(&[0x88; 32]).verifying_key().to_bytes();
    nonce += 1;
    eng.handle_admin_v25(&build_import_cmd(&eng, &admin, nonce, 1, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0xE1; 32], None, None)).unwrap();

    for bad_lease in [EpochLease { min_epoch: 5, max_epoch: 500 }, EpochLease { min_epoch: 10, max_epoch: 200 }] {
        let req = EmergencySkipAheadRecoverV25 {
            slot_id: 1, recovery_id: [0x11; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 12 }],
            new_lease: bad_lease, min_block_slot: Some(320), min_source_epoch: Some(8), min_target_epoch: Some(9),
        };
        assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::EmergencySkipAheadRecover(req))), Err(TaError::PolicyViolation));
        assert_eq!(eng.v5_store().vault.as_ref().unwrap().epoch_lease, init_lease);
    }

    nonce += 1;
    assert!(matches!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 1, recovery_id: [0x12; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 12 }],
            new_lease: EpochLease { min_epoch: 12, max_epoch: 500 },
            min_block_slot: Some(383), min_source_epoch: Some(10), min_target_epoch: Some(11),
        }))).unwrap(),
        AdminResponseV25::EmergencyRecovered { slot_id: 1, .. }
    ));
    assert_eq!(eng.handle_sign_v25(&sign_req(0, Some(2), make_block_duty(400, 0x20))), Err(TaError::BurstRateExceeded));
}

#[test]
fn p1_6_builder_duty_isolation_and_empty_watermarks_on_import_and_recover() {
    let admin = SigningKey::from_bytes(&[0xE1; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;
    let pk = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(0), Some(0)).xmss_pk.unwrap();

    for duty in [make_block_duty(10, 0x11), make_attestation_duty(32, 0, 1)] {
        assert_eq!(eng.handle_sign_v25(&sign_req(0, Some(1), duty)), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].next_leaf, 1);
    assert_eq!(eng.handle_sign_v25(&exit_req(0, Some(1), 1)).unwrap().leaf_index, 1);

    let w0 = eng.storage().raw_write_counter;
    for (blk, src, tgt) in [(Some(10), None, None), (None, Some(0), Some(1))] {
        assert_eq!(eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::Eip8559Import(plain_import_req(
            0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 0, last: 1 }], blk, src, tgt, [0x55; 32],
        )))), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, w0);

    let src_dev = SigningKey::from_bytes(&[0x89; 32]).verifying_key().to_bytes();
    nonce += 1;
    eng.handle_admin_v25(&build_import_cmd(&eng, &admin, nonce, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(src_dev), [0xF1; 32], None, None)).unwrap();
    let w1 = eng.storage().raw_write_counter;
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
        slot_id: 1, recovery_id: [0x22; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 2 }],
        new_lease: EpochLease { min_epoch: 1, max_epoch: 500 }, min_block_slot: Some(31), min_source_epoch: None, min_target_epoch: None,
    }))), Err(TaError::PolicyViolation));
    assert_eq!(eng.storage().raw_write_counter, w1);
}

#[test]
fn p1_2a_valid_frozen_tombstone_from_active_source_never_auto_unlocks_disabled_target() {
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let shared_seed = [0x5B; 32];
    let (mut eng_a, ctx_a) = boot_board([0xA1; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0xB2; 32], &admin, lease);
    assert_ne!(ctx_a.0, ctx_b.0);

    eng_a.handle_admin_v25(&build_import_cmd(&eng_a, &admin, 1, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, None, shared_seed, None, None)).unwrap();
    eng_a.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, 2, &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
        slot_id: 0, recovery_id: [0xA2; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 2 }],
        new_lease: lease, min_block_slot: Some(10), min_source_epoch: Some(0), min_target_epoch: Some(1),
    }))).unwrap();
    assert_eq!(eng_a.handle_sign_v25(&sign_req(0, Some(3), make_block_duty(12, 0x12))).unwrap().leaf_index, 3);
    let frozen = eng_a.handle_eip8559_export_v25(&make_v5_admin_frame(ctx_a, &admin, 3, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(ctx_b.0), Some([0x9C; 32]))))).unwrap();
    assert!(frozen.frozen && frozen.revocation_receipt.is_some() && eng_a.handle_status_v25().unwrap().boot_state == BootStateV25::F3);

    eng_b.handle_admin_v25(&build_import_cmd(&eng_b, &admin, 1, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(ctx_a.0), shared_seed, None, None)).unwrap();
    eng_b.handle_admin_v25(&make_v5_admin_frame(ctx_b, &admin, 2, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }))).unwrap();
    let imp = eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, 3, &AdminActionV25::Eip8559Import(export_to_import_req(&frozen, 0, true)))).unwrap();
    assert!(imp.verified_tombstone && imp.unlocked_handover_lock);
    let st_b = eng_b.handle_status_v25().unwrap();
    assert_eq!((st_b.slots[0].handover_state, st_b.slots[0].tombstoned), (SlotHandoverStateV25::UnlockedByTombstone, true));
    assert_eq!(eng_b.handle_sign_v25(&sign_req(0, Some(4), make_block_duty(13, 0x13))), Err(TaError::ValidatorDisabled));

    let mut re_b = reopen_eng(eng_b.storage().clone(), 0xB3);
    assert!(re_b.handle_status_v25().unwrap().slots[0].tombstoned);
    assert_eq!(re_b.handle_sign_v25(&sign_req(0, Some(2), make_block_duty(14, 0x14))), Err(TaError::ValidatorDisabled));
}
