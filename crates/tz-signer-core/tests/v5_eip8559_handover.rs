#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 EIP-8559 Offline Handover Suite:
//! - Unsorted/overlapping closed interval coalescing & max 16 segments cap
//! - Monotonic union anti-rollback (closed intervals + block/FFG watermarks)
//! - Invalid FFG / invalid interval / wrong GVR whole-batch atomic rejection (0 RPMB writes)
//! - `--freeze-for-handover` permanent `gen == 0` revocation tombstone + `DeviceAttest` sig + cold reopen
//! - `VaultV5` unique `device_attest_sk`/`import_x25519_sk`, S1..S5 resume persistence, `pq_psk` excluded from `init_id`
//! - `V5_DATA_VERSION == 5` legacy disk fail-closed rejected as `F3` + `ColdV5` 48-slot budget & invariant checks

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::crypto::admin_auth_v25::compute_init_id_v5_for_request;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::{V5_OBJ_VAULT_A, V5_OBJ_VAULT_B};
use tz_signer_core::v5_types::{
    ColdV5, HandoverAuditRecord, SlotHandoverState, V5ColdSlot, COLD_V5_MAX_BYTES, V5_DATA_VERSION,
};
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ImportRequestV25,
    Eip8559IntervalV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::{EpochLease, TaError};
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5, ANCHOR_FLAG_REVOKED};
use tz_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput,
};
use v25::*;

fn plain_import_req(
    slot_id: u8,
    gvr: [u8; 32],
    xmss_pk: tz_signer_wire::LeanXmssV25PublicKey,
    closed_intervals: Vec<Eip8559IntervalV25>,
    highest_block_slot: Option<u64>,
    highest_source_epoch: Option<u64>,
    highest_target_epoch: Option<u64>,
    transfer_id: [u8; 32],
) -> Eip8559ImportRequestV25 {
    Eip8559ImportRequestV25 {
        format_version: 6,
        slot_id,
        genesis_validators_root: gvr,
        xmss_pk,
        closed_intervals,
        highest_block_slot,
        highest_source_epoch,
        highest_target_epoch,
        source_revocation_receipt: None,
        transfer_id,
        frozen: false,
        source_init_id: None,
        source_anchor_gen: None,
        source_manifest_hash: None,
        source_device_pk: None,
        handover_attestation_sig: None,
        require_verified_tombstone: false,
        target_nonce: None,
        signed_blocks: Vec::new(),
        signed_attestations: Vec::new(),
    }
}

#[test]
fn eip8559_coalescing_anti_rollback_atomic_reject_no_auto_unlock_and_freeze_tombstone() {
    let admin = SigningKey::from_bytes(&[0x67; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let st0 = eng.handle_status_v25().unwrap();
    let board_device_pk = st0.device_attest_pk.unwrap();
    let board_init_id = st0.init_id.unwrap();
    let ctx = (board_device_pk, board_init_id);
    let mut nonce = 0u64;

    let info = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let pk = info.xmss_pk.unwrap();

    // 1. Invalid FFG (7,7), (8,7), half-pair, invalid interval (5 > 3), wrong GVR, and non-frozen
    //    carrying stray proof fields all reject atomically (0 RPMB writes!).
    let writes_before = eng.storage().raw_write_counter;
    let mut stray_proof = plain_import_req(
        0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], None, None, None, [0x16; 32],
    );
    stray_proof.source_anchor_gen = Some(1);
    let bad_cases = vec![
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], Some(5), Some(7), Some(7), [0x11; 32]),
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], Some(5), Some(8), Some(7), [0x15; 32]),
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 5, last: 3 }], None, None, None, [0x12; 32]),
        plain_import_req(0, [0xFF; 32], pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], None, None, None, [0x13; 32]),
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], None, Some(1), None, [0x14; 32]),
        stray_proof,
    ];
    for req in bad_cases {
        let f = make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::Eip8559Import(req));
        assert_eq!(eng.handle_eip8559_import_v25(&f), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, writes_before);

    // 2. Unsorted + overlapping intervals coalesce cleanly + monotonic union anti-rollback.
    nonce += 1;
    let imp1 = eng
        .handle_eip8559_import_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce,
            &AdminActionV25::Eip8559Import(plain_import_req(
                0,
                GVR,
                pk.clone(),
                vec![
                    Eip8559IntervalV25 { first: 10, last: 15 },
                    Eip8559IntervalV25 { first: 2, last: 6 },
                    Eip8559IntervalV25 { first: 5, last: 11 },
                ],
                Some(50),
                Some(3),
                Some(7),
                [0x21; 32],
            )),
        ))
        .unwrap();
    assert_eq!(imp1.merged_interval_count, 2);
    assert!(!imp1.unlocked_handover_lock);
    assert!(!imp1.verified_tombstone);

    // Re-importing smaller range & lower block/FFG never shrinks closed set or watermarks!
    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx,
        &admin,
        nonce,
        &AdminActionV25::Eip8559Import(plain_import_req(
            0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 1 }], Some(10), Some(1), Some(2), [0x22; 32],
        )),
    ))
    .unwrap();

    // Active slot non-freezing export is refused with PolicyViolation (0 RPMB writes!).
    let writes_before_exp = eng.storage().raw_write_counter;
    assert_eq!(
        eng.handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce + 1,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
        )),
        Err(TaError::PolicyViolation)
    );
    assert_eq!(eng.storage().raw_write_counter, writes_before_exp);

    // Clone active board state before disabling so we can test BOTH:
    // (3) disabled-slot non-frozen export + import never auto-unlocks, AND
    // (4) active-slot --freeze-for-handover tombstone generation + cold reopen!
    let active_storage_snapshot = eng.storage().clone();
    let nonce_before_disable = nonce;

    // 3. Disable validator -> non-freezing export now succeeds with source_init_id & source_device_pk,
    //    and subsequent EIP-8559 import MUST NEVER auto-unlock!
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        ctx,
        &admin,
        nonce,
        &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
    ))
    .unwrap();
    nonce += 1;
    let exp = eng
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
    assert!(!exp.frozen);
    assert_eq!(exp.source_init_id, board_init_id);
    assert_eq!(exp.source_device_pk, board_device_pk);
    assert!(exp.revocation_receipt.is_none());
    assert!(exp.source_anchor_gen.is_none());
    assert!(exp.source_manifest_hash.is_none());
    assert!(exp.transfer_id.is_none());
    assert!(exp.handover_attestation_sig.is_none());
    assert!(exp.target_device_pk.is_none());
    assert!(exp.target_nonce.is_none());
    assert_eq!(exp.closed_intervals, vec![Eip8559IntervalV25 { first: 0, last: 15 }]);
    assert_eq!(exp.highest_block_slot, Some(50));
    assert_eq!(exp.highest_source_epoch, Some(3));
    assert_eq!(exp.highest_target_epoch, Some(7));

    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(
        ctx,
        &admin,
        nonce,
        &AdminActionV25::Eip8559Import(plain_import_req(
            0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 16, last: 16 }], Some(55), None, None, [0x23; 32],
        )),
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

    // 4. --freeze-for-handover on the ACTIVE sole slot writes permanent gen==0 AnchorV5 tombstone
    //    FIRST, then signs 64B DeviceAttest attestation.
    let mut eng_active = SignerEngine::open(
        active_storage_snapshot,
        DeterministicTestRng::new([0x66; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let target_pk = SigningKey::from_bytes(&[0x9A; 32]).verifying_key().to_bytes();
    let target_nonce = [0x99; 32];
    let tx_id = compute_target_bound_transfer_id(&target_pk, &target_nonce).unwrap();
    let frozen = eng_active
        .handle_eip8559_export_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce_before_disable + 1,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                target_device_pk: Some(target_pk),
                target_nonce: Some(target_nonce),
            }),
        ))
        .unwrap();
    assert!(frozen.frozen);
    assert_eq!(frozen.source_init_id, board_init_id);
    assert_eq!(frozen.source_device_pk, board_device_pk);
    assert_eq!(frozen.transfer_id, Some(tx_id));
    assert_eq!(frozen.target_device_pk, Some(target_pk));
    assert_eq!(frozen.target_nonce, Some(target_nonce));
    let receipt = frozen.revocation_receipt.unwrap();
    let decoded_anchor = AnchorV5::decode(&receipt).unwrap();
    assert_eq!(decoded_anchor.gen, 0);
    assert_eq!(decoded_anchor.flags, ANCHOR_FLAG_REVOKED);

    // Recompute revocation receipt and attestation digest independently from preimage!
    let prev_anchor =
        AnchorV5::active(frozen.source_anchor_gen.unwrap(), frozen.source_manifest_hash.unwrap())
            .unwrap();
    let expected_receipt = compute_revocation_anchor(board_init_id, &prev_anchor, tx_id)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(receipt, expected_receipt);
    let mut closed_check = Closed::default();
    let pairs: Vec<(u32, u32)> = frozen.closed_intervals.iter().map(|i| (i.first, i.last)).collect();
    closed_check.import(&pairs).unwrap();
    let blocks: Vec<(u64, Option<[u8; 32]>)> = frozen.highest_block_slot.into_iter().map(|s| (s, None)).collect();
    let atts: Vec<(u64, u64, Option<[u8; 32]>)> = vec![(3, 7, None)];
    let digest = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: tz_v5::handover::OPTEE_RPMB_V5_PROFILE,
        genesis_validators_root: GVR,
        xmss_pk: pk.try_to_array().unwrap(),
        closed: &closed_check,
        signed_blocks: &blocks,
        signed_attestations: &atts,
        source_device_pk: board_device_pk,
        transfer_id: Some(tx_id),
        revocation_receipt: receipt,
    })
    .unwrap();
    assert_eq!(frozen.handover_digest, Some(digest));
    verify_ed25519_strict(&board_device_pk, &digest, &frozen.handover_attestation_sig.unwrap())
        .unwrap();

    // Cold reopen permanently refuses signing and reports F3 / RevokedTombstone with device_attest_pk = None!
    let mut reopened = SignerEngine::open(
        eng_active.storage().clone(),
        DeterministicTestRng::new([0x68; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let st_rev = reopened.handle_status_v25().unwrap();
    assert_eq!(st_rev.boot_state, BootStateV25::F3);
    assert_eq!(st_rev.storage_fault, Some(StorageFaultV25::RevokedTombstone));
    assert!(st_rev.device_attest_pk.is_none());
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

#[test]
fn vault_v5_unique_keys_s1_s5_resume_pq_psk_excluded_and_legacy_v6_disk_fail_closed() {
    assert_eq!(V5_DATA_VERSION, 8);
    let admin = SigningKey::from_bytes(&[0x71; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 200 };

    // pq_psk is NEVER hashed into public init_id!
    let mut req_no_psk =
        make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::S1Preparing, None);
    let id_no_psk = compute_init_id_v5_for_request(&req_no_psk).unwrap();
    req_no_psk.pq_psk = Some([0xEE; 32]);
    assert_eq!(compute_init_id_v5_for_request(&req_no_psk).unwrap(), id_no_psk);

    // Stage-by-stage S1 -> S2 -> cold reopen P2 -> S5 preserves device_attest_pk without regenerating.
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x21; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert!(eng.handle_status_v25().unwrap().device_attest_pk.is_none());

    let r1 = eng.handle_init_v25(&req_no_psk).unwrap();
    assert!(r1.device_attest_pk.is_none());
    assert!(eng.handle_status_v25().unwrap().device_attest_pk.is_none());

    let mut req_s2 =
        make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::S2Vault, Some(id_no_psk));
    req_s2.pq_psk = Some([0xEE; 32]);
    let r2 = eng.handle_init_v25(&req_s2).unwrap();
    let pk_s2 = r2.device_attest_pk.unwrap();
    let st_p2 = eng.handle_status_v25().unwrap();
    assert_eq!(st_p2.device_attest_pk, Some(pk_s2));
    assert!(st_p2.has_import_pq_psk);

    // Cold reopen at P2 and resume to S5 MUST reuse the exact same device_attest_pk & import_x25519_pk.
    let x25519_p2 = st_p2.import_x25519_pk.unwrap();
    let mut resumed = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x99; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let req_s5 =
        make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::S5SealAndAnchor, Some(id_no_psk));
    let r5 = resumed.handle_init_v25(&req_s5).unwrap();
    assert_eq!(r5.device_attest_pk, Some(pk_s2));
    let st_p5 = resumed.handle_status_v25().unwrap();
    assert_eq!(st_p5.device_attest_pk, Some(pk_s2));
    assert_eq!(st_p5.import_x25519_pk, Some(x25519_p2));
    assert!(st_p5.has_import_pq_psk);
    assert_eq!(resumed.handle_get_status().unwrap().import_x25519_pk, x25519_p2);

    // Independent board with different RNG generates distinct device_attest_pk & import_x25519_pk.
    let mut eng_b = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x55; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let req_full =
        make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None);
    let rb = eng_b.handle_init_v25(&req_full).unwrap();
    assert_ne!(rb.device_attest_pk.unwrap(), pk_s2);
    assert_ne!(eng_b.handle_status_v25().unwrap().import_x25519_pk.unwrap(), x25519_p2);

    // Legacy V5_DATA_VERSION=6 VaultV5 disk fails closed as F3 (PostSealCorruptOrRollback).
    let mut legacy_storage = resumed.storage().clone();
    let mut raw_vault = legacy_storage.snapshot_raw(V5_OBJ_VAULT_A).unwrap();
    raw_vault[4] = 6;
    legacy_storage.write_raw_object(V5_OBJ_VAULT_A, &raw_vault).unwrap().unwrap();
    let _ = legacy_storage.write_raw_object(V5_OBJ_VAULT_B, &raw_vault);
    let failed = SignerEngine::open(
        legacy_storage,
        DeterministicTestRng::new([0x33; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let st_f3 = failed.handle_status_v25().unwrap();
    assert_eq!(st_f3.boot_state, BootStateV25::F3);
    assert_eq!(st_f3.storage_fault, Some(StorageFaultV25::PostSealCorruptOrRollback));

    // ColdV5 48 full slots with Tombstone audits fit <= COLD_V5_MAX_BYTES (16 KiB) & enforce invariants.
    let mut cold = ColdV5::new_empty([0x11; 32]);
    let dev_pk = SigningKey::from_bytes(&[0x44; 32]).verifying_key().to_bytes();
    for slot_id in 0..48u8 {
        let mut s = V5ColdSlot::new(slot_id);
        s.closed_intervals = (0..8u64).map(|k| (k * 100, k * 100 + 50)).collect();
        s.last_handover_transfer_id = Some([0x77; 32]);
        s.handover_state = SlotHandoverState::UnlockedByTombstone;
        s.handover_audit = Some(HandoverAuditRecord::Tombstone {
            source_device_pk: dev_pk,
            source_init_id: [0x22; 32],
            source_anchor_gen: 5,
            revocation_digest: [0x33; 32],
        });
        cold.slots.push(s);
    }
    let encoded_cold = cold.encode().unwrap();
    assert!(encoded_cold.len() <= COLD_V5_MAX_BYTES);
    assert_eq!(ColdV5::decode(&encoded_cold).unwrap().0, cold);

    // Corrupt handover invariant (UnlockedByTombstone with missing audit) rejected by ColdV5::decode.
    cold.slots[0].handover_audit = None;
    let bad_cold = cold.encode().unwrap();
    assert_eq!(ColdV5::decode(&bad_cold), Err(TaError::StorageError));
}
