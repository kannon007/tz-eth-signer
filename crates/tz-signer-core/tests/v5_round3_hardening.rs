#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Round 3 Wave 1 zero-mock hardening suite (P1-2A):
//! - Zero-active-slot (target slot already disabled/tombstoned) `--freeze-for-handover`
//!   returns `Err(TaError::PolicyViolation)` with `0` RPMB writes (storage bytes unchanged)
//!   and board remains `P5Sealed`.
//! - Valid frozen tombstone bundle generated from an active source board imported into a
//!   disabled/tombstoned receiving slot merges state & verifies tombstone but NEVER auto-unlocks.

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_handover.rs"]
mod v25_handover;

use ed25519_dalek::SigningKey;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::V5_F4_PROBE_OBJECTS;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559IntervalV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{EmergencySkipAheadRecoverV25, SlotHandoverStateV25};
use tz_signer_wire::{EpochLease, TaError};
use v25::*;
use v25_handover::{build_import_cmd, export_to_import_req};

fn snapshot_all_v5_objects(storage: &MemoryStorage) -> Vec<(&'static [u8], Option<Vec<u8>>)> {
    V5_F4_PROBE_OBJECTS
        .iter()
        .map(|&id| (id, storage.snapshot_raw(id)))
        .collect()
}

#[test]
fn p1_2a_zero_active_slot_freeze_rejected_zero_rpmb_writes_stays_p5sealed() {
    let admin = SigningKey::from_bytes(&[0x31; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;

    for slot in [0u8, 1u8] {
        gen_pop_register_pruned(
            &mut eng,
            &admin,
            &mut nonce,
            slot,
            4,
            V5Mode::Orbit,
            Erc8517Role::Validator,
            Some(u32::from(slot)),
            Some(0),
        );
    }

    // Disable both slots so the board has ZERO active slots.
    for slot in [0u8, 1u8] {
        nonce += 1;
        eng.handle_admin_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce,
            &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: slot }),
        ))
        .unwrap();
    }

    let writes_before = eng.storage().raw_write_counter;
    let bytes_before = snapshot_all_v5_objects(eng.storage());

    let target_pk = SigningKey::from_bytes(&[0x70; 32]).verifying_key().to_bytes();
    // Attempting --freeze-for-handover on either disabled slot MUST fail with PolicyViolation,
    // perform 0 RPMB writes (storage completely unchanged), and leave board P5Sealed!
    for slot in [0u8, 1u8] {
        let freeze_frame = make_v5_admin_frame(
            ctx,
            &admin,
            nonce + 1,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: slot,
                freeze_for_handover: true,
                target_device_pk: Some(target_pk),
                target_nonce: Some([0x71 + slot; 32]),
            }),
        );
        assert_eq!(eng.handle_eip8559_export_v25(&freeze_frame), Err(TaError::PolicyViolation));
    }

    assert_eq!(eng.storage().raw_write_counter, writes_before);
    assert_eq!(snapshot_all_v5_objects(eng.storage()), bytes_before);
    let st = eng.handle_status_v25().unwrap();
    assert_eq!(st.boot_state, BootStateV25::P5Sealed);
    assert_eq!(st.storage_fault, None);
    assert_eq!(st.v25_admin_nonce, nonce);

    // Cold reopen confirms board remains cleanly P5Sealed (not poisoned or revoked).
    let mut reopened = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x32; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert_eq!(reopened.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);

    // Disabled slot non-frozen export still succeeds.
    nonce += 1;
    let non_frozen = reopened
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
        ))
        .unwrap();
    assert!(!non_frozen.frozen);
    assert!(non_frozen.revocation_receipt.is_none());
}

#[test]
fn p1_2a_valid_frozen_tombstone_from_active_source_never_auto_unlocks_disabled_target() {
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let shared_seed = [0x5B; 32];

    // Source Board A: import shared key into active Slot 0, unlock, sign leaf 1, then freeze active Slot 0!
    let mut eng_a = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0xA1; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let init_a = make_v5_init_req_full(
        &admin,
        None,
        CHAIN_ID,
        V5Mode::Orbit,
        lease,
        InitStageV25::FullBootstrap,
        None,
    );
    eng_a.handle_init_v25(&init_a).unwrap();
    let ctx_a = board_ctx(&eng_a);
    let device_pk_a = ctx_a.0;

    let mut nonce_a = 1u64;
    eng_a
        .handle_admin_v25(&build_import_cmd(
            &eng_a,
            &admin,
            nonce_a,
            0,
            6,
            V5Mode::Orbit,
            Erc8517Role::Validator,
            None,
            shared_seed,
            None,
            None,
        ))
        .unwrap();
    nonce_a += 1;
    assert!(matches!(
        eng_a
            .handle_admin_v25(&make_v5_admin_frame(
                ctx_a,
                &admin,
                nonce_a,
                &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                    slot_id: 0,
                    recovery_id: [0xA2; 32],
                    skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 2 }],
                    new_lease: lease,
                    min_block_slot: Some(10),
                    min_source_epoch: Some(0),
                    min_target_epoch: Some(1),
                }),
            ))
            .unwrap(),
        AdminResponseV25::EmergencyRecovered { slot_id: 0, .. }
    ));
    assert_eq!(
        eng_a
            .handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: Some(3),
                duty: make_block_duty(12, 0x12),
                upper_path: None,
            })
            .unwrap()
            .leaf_index,
        3
    );

    // Receiving Board B (distinct device_attest_pk): init first so Board A binds freeze to device_pk_b!
    let mut eng_b = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0xB2; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let init_b = make_v5_init_req_full(
        &admin,
        None,
        CHAIN_ID,
        V5Mode::Orbit,
        lease,
        InitStageV25::FullBootstrap,
        None,
    );
    eng_b.handle_init_v25(&init_b).unwrap();
    let ctx_b = board_ctx(&eng_b);
    let device_pk_b = ctx_b.0;
    assert_ne!(device_pk_b, device_pk_a);

    nonce_a += 1;
    let frozen_bundle = eng_a
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx_a,
            &admin,
            nonce_a,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                target_device_pk: Some(device_pk_b),
                target_nonce: Some([0x9C; 32]),
            }),
        ))
        .unwrap();
    assert!(frozen_bundle.frozen && frozen_bundle.revocation_receipt.is_some());
    assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::F3);

    // Import same key into Board B Slot 0 pinned to Board A, disable Slot 0 (`tombstoned = true`),
    // then import valid frozen tombstone bundle -> MUST verify tombstone & merge history, yet NEVER
    // auto-unlock disabled Slot 0!

    let mut nonce_b = 1u64;
    eng_b
        .handle_admin_v25(&build_import_cmd(
            &eng_b,
            &admin,
            nonce_b,
            0,
            6,
            V5Mode::Orbit,
            Erc8517Role::Validator,
            Some(device_pk_a),
            shared_seed,
            None,
            None,
        ))
        .unwrap();
    nonce_b += 1;
    eng_b
        .handle_admin_v25(&make_v5_admin_frame(
            ctx_b,
            &admin,
            nonce_b,
            &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        ))
        .unwrap();
    assert!(eng_b.handle_status_v25().unwrap().slots[0].tombstoned);

    nonce_b += 1;
    let imp_req = export_to_import_req(&frozen_bundle, 0, true);
    let imp_resp = eng_b
        .handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx_b,
            &admin,
            nonce_b,
            &AdminActionV25::Eip8559Import(imp_req),
        ))
        .unwrap();
    assert!(imp_resp.verified_tombstone);
    assert!(imp_resp.unlocked_handover_lock);

    let st_b = eng_b.handle_status_v25().unwrap();
    assert_eq!(st_b.slots[0].handover_state, SlotHandoverStateV25::UnlockedByTombstone);
    assert!(st_b.slots[0].tombstoned, "valid frozen tombstone MUST NEVER auto-unlock disabled slot");
    assert_eq!(
        eng_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(4),
            duty: make_block_duty(13, 0x13),
            upper_path: None,
        }),
        Err(TaError::ValidatorDisabled)
    );

    // Cold reopen confirms disabled slot stays permanently tombstoned.
    let mut reopened_b = SignerEngine::open(
        eng_b.storage().clone(),
        DeterministicTestRng::new([0xB3; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert!(reopened_b.handle_status_v25().unwrap().slots[0].tombstoned);
    assert_eq!(
        reopened_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(2),
            duty: make_block_duty(14, 0x14),
            upper_path: None,
        }),
        Err(TaError::ValidatorDisabled)
    );
}
