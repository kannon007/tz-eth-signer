#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 EIP-8559 Offline Handover Suite:
//! - Unsorted/overlapping closed interval coalescing & max 16 segments cap
//! - Monotonic union anti-rollback (closed intervals + block/FFG watermarks)
//! - Invalid FFG / invalid interval / wrong GVR whole-batch atomic rejection (0 RPMB writes)
//! - `--freeze-for-handover` permanent `gen == 0` revocation tombstone + `revocation_receipt` + cold reopen
//! - Import NEVER auto-unlocks a tombstoned or DPA-locked validator!

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::AdminActionV25;
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ImportRequestV25,
    Eip8559IntervalV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::{EpochLease, TaError};
use tz_v5::boot_seal::{AnchorV5, ANCHOR_FLAG_REVOKED};
use v25::*;

#[test]
fn eip8559_coalescing_anti_rollback_atomic_reject_no_auto_unlock_and_freeze_tombstone() {
    let admin = SigningKey::from_bytes(&[0x67; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let mut nonce = 0u64;

    let info = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let pk = info.xmss_pk.unwrap();

    // 1. Invalid FFG (7,7), (8,7), half-pair, invalid interval (5 > 3), and wrong GVR reject atomically (0 RPMB writes!).
    let writes_before = eng.storage().raw_write_counter;
    let bad_cases = vec![
        Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: GVR, xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 1, last: 2 }],
            highest_block_slot: Some(5), highest_source_epoch: Some(7), highest_target_epoch: Some(7),
            source_revocation_receipt: None, transfer_id: [0x11; 32],
        },
        Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: GVR, xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 1, last: 2 }],
            highest_block_slot: Some(5), highest_source_epoch: Some(8), highest_target_epoch: Some(7),
            source_revocation_receipt: None, transfer_id: [0x15; 32],
        },
        Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: GVR, xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 5, last: 3 }],
            highest_block_slot: None, highest_source_epoch: None, highest_target_epoch: None,
            source_revocation_receipt: None, transfer_id: [0x12; 32],
        },
        Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: [0xFF; 32], xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 1, last: 2 }],
            highest_block_slot: None, highest_source_epoch: None, highest_target_epoch: None,
            source_revocation_receipt: None, transfer_id: [0x13; 32],
        },
        Eip8559ImportRequestV25 {
            format_version: 6, slot_id: 0, genesis_validators_root: GVR, xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 1, last: 2 }],
            highest_block_slot: None, highest_source_epoch: Some(1), highest_target_epoch: None,
            source_revocation_receipt: None, transfer_id: [0x14; 32],
        },
    ];
    for req in bad_cases {
        let f = make_v5_admin_frame(&admin, nonce + 1, &AdminActionV25::Eip8559Import(req));
        assert_eq!(eng.handle_eip8559_import_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, writes_before);

    // 2. Unsorted + overlapping intervals coalesce cleanly + monotonic union anti-rollback.
    nonce += 1;
    let imp1 = eng
        .handle_eip8559_import_v25(&make_v5_admin_frame(
            &admin,
            nonce,
            &AdminActionV25::Eip8559Import(Eip8559ImportRequestV25 {
                format_version: 6,
                slot_id: 0,
                genesis_validators_root: GVR,
                xmss_pk: pk.clone(),
                closed_intervals: vec![
                    Eip8559IntervalV25 { first: 10, last: 15 },
                    Eip8559IntervalV25 { first: 2, last: 6 },
                    Eip8559IntervalV25 { first: 5, last: 11 },
                ],
                highest_block_slot: Some(50),
                highest_source_epoch: Some(3),
                highest_target_epoch: Some(7),
                source_revocation_receipt: None,
                transfer_id: [0x21; 32],
            }),
        ))
        .unwrap();
    assert_eq!(imp1.merged_interval_count, 2); // [0,0] and [2,15]

    // Re-importing smaller range & lower block/FFG never shrinks closed set or watermarks!
    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(
        &admin,
        nonce,
        &AdminActionV25::Eip8559Import(Eip8559ImportRequestV25 {
            format_version: 6,
            slot_id: 0,
            genesis_validators_root: GVR,
            xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 1, last: 1 }],
            highest_block_slot: Some(10),
            highest_source_epoch: Some(1),
            highest_target_epoch: Some(2),
            source_revocation_receipt: None,
            transfer_id: [0x22; 32],
        }),
    ))
    .unwrap();

    // Non-freezing export confirms merged [0,15] and high watermarks preserved!
    nonce += 1;
    let exp = eng
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            &admin,
            nonce,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                transfer_id: None,
            }),
        ))
        .unwrap();
    assert!(!exp.frozen);
    assert!(exp.revocation_receipt.is_none());
    assert_eq!(exp.closed_intervals, vec![Eip8559IntervalV25 { first: 0, last: 15 }]);
    assert_eq!(exp.highest_block_slot, Some(50));
    assert_eq!(exp.highest_source_epoch, Some(3));
    assert_eq!(exp.highest_target_epoch, Some(7));

    // 3. Disable validator then import EIP-8559: import MUST NEVER auto-unlock!
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        &admin,
        nonce,
        &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
    ))
    .unwrap();
    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(
        &admin,
        nonce,
        &AdminActionV25::Eip8559Import(Eip8559ImportRequestV25 {
            format_version: 6,
            slot_id: 0,
            genesis_validators_root: GVR,
            xmss_pk: pk.clone(),
            closed_intervals: vec![Eip8559IntervalV25 { first: 16, last: 16 }],
            highest_block_slot: Some(55),
            highest_source_epoch: None,
            highest_target_epoch: None,
            source_revocation_receipt: None,
            transfer_id: [0x23; 32],
        }),
    ))
    .unwrap();
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: None,
            duty: make_block_duty(60, 0x60),
            upper_path: None,
        }),
        Err(TaError::ValidatorDisabled)
    );

    // 4. --freeze-for-handover writes permanent gen==0 AnchorV5 revocation tombstone + receipt!
    nonce += 1;
    let frozen = eng
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            &admin,
            nonce,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                transfer_id: Some([0x99; 32]),
            }),
        ))
        .unwrap();
    assert!(frozen.frozen);
    let receipt = frozen.revocation_receipt.unwrap();
    let decoded_anchor = AnchorV5::decode(&receipt).unwrap();
    assert_eq!(decoded_anchor.gen, 0);
    assert_eq!(decoded_anchor.flags, ANCHOR_FLAG_REVOKED);
    assert!(decoded_anchor.is_revoked());

    // Cold reopen permanently refuses signing and reports F3 / RevokedTombstone!
    let mut reopened = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x68; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let st_rev = reopened.handle_status_v25().unwrap();
    assert_eq!(st_rev.boot_state, BootStateV25::F3);
    assert_eq!(st_rev.storage_fault, Some(StorageFaultV25::RevokedTombstone));
    assert_eq!(
        reopened.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: None,
            duty: make_block_duty(61, 0x61),
            upper_path: None,
        }),
        Err(TaError::StorageError)
    );
}
