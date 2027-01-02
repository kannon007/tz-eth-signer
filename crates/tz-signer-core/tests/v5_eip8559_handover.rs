#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 EIP-8559 Offline Handover Suite:
//! interval coalescing, monotonic anti-rollback, atomic reject, freeze tombstone,
//! VaultV5 S1..S5 resume, legacy V6 fail-closed, and ColdV5 48-slot budget/invariants.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::crypto::admin_auth_v25::compute_init_id_v5_for_request;
use tz_signer_core::ledger::storage::{V5_OBJ_VAULT_A, V5_OBJ_VAULT_B};
use tz_signer_core::v5_types::{
    ColdV5, HandoverAuditRecord, SlotHandoverState, V5ColdSlot, COLD_V5_MAX_BYTES, V5_DATA_VERSION,
};
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559IntervalV25, StorageFaultV25,
};
use tz_signer_wire::{EpochLease, TaError};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5, ANCHOR_FLAG_REVOKED};
use tz_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput, OPTEE_RPMB_V5_PROFILE,
};
use v25::*;

#[test]
fn eip8559_coalescing_anti_rollback_atomic_reject_no_auto_unlock_and_freeze_tombstone() {
    let admin = SigningKey::from_bytes(&[0x67; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let ctx = board_ctx(&eng);
    let (dev_pk, init_id) = ctx;
    let mut nonce = 0u64;
    let pk = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 0, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0)).xmss_pk.unwrap();

    // 1. Atomic negative import matrix -> 0 RPMB writes!
    let w0 = eng.storage().raw_write_counter;
    let mut stray = plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], None, None, None, [0x16; 32]);
    stray.source_anchor_gen = Some(1);
    for bad in [
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], Some(5), Some(7), Some(7), [0x11; 32]),
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], Some(5), Some(8), Some(7), [0x15; 32]),
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 5, last: 3 }], None, None, None, [0x12; 32]),
        plain_import_req(0, [0xFF; 32], pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], None, None, None, [0x13; 32]),
        plain_import_req(0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 2 }], None, Some(1), None, [0x14; 32]),
        stray,
    ] {
        assert_eq!(eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::Eip8559Import(bad))), Err(TaError::PolicyViolation));
    }
    assert_eq!(eng.storage().raw_write_counter, w0);

    // 2. Unsorted/overlapping interval coalescing + monotonic union anti-rollback.
    nonce += 1;
    let imp1 = eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::Eip8559Import(plain_import_req(
        0, GVR, pk.clone(),
        vec![Eip8559IntervalV25 { first: 10, last: 15 }, Eip8559IntervalV25 { first: 2, last: 6 }, Eip8559IntervalV25 { first: 5, last: 11 }],
        Some(50), Some(3), Some(7), [0x21; 32],
    )))).unwrap();
    assert_eq!((imp1.merged_interval_count, imp1.unlocked_handover_lock, imp1.verified_tombstone), (2, false, false));

    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::Eip8559Import(plain_import_req(
        0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 1, last: 1 }], Some(10), Some(1), Some(2), [0x22; 32],
    )))).unwrap();

    // Active non-frozen export refused (0 RPMB writes).
    let w_exp = eng.storage().raw_write_counter;
    assert_eq!(eng.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::Eip8559Export(exp_req(0, false, None, None)))), Err(TaError::PolicyViolation));
    assert_eq!(eng.storage().raw_write_counter, w_exp);

    let active_snap = eng.storage().clone();
    let nonce_active = nonce;

    // 3. Disable -> non-frozen export succeeds; subsequent import never auto-unlocks!
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }))).unwrap();
    nonce += 1;
    let exp = eng.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::Eip8559Export(exp_req(0, false, None, None)))).unwrap();
    assert!(!exp.frozen && exp.source_init_id == init_id && exp.source_device_pk == dev_pk);
    assert!(exp.revocation_receipt.is_none() && exp.source_anchor_gen.is_none() && exp.source_manifest_hash.is_none() && exp.transfer_id.is_none() && exp.handover_attestation_sig.is_none() && exp.target_device_pk.is_none() && exp.target_nonce.is_none());
    assert_eq!((exp.closed_intervals, exp.highest_block_slot, exp.highest_source_epoch, exp.highest_target_epoch), (vec![Eip8559IntervalV25 { first: 0, last: 15 }], Some(50), Some(3), Some(7)));

    nonce += 1;
    eng.handle_eip8559_import_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::Eip8559Import(plain_import_req(
        0, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 16, last: 16 }], Some(55), None, None, [0x23; 32],
    )))).unwrap();
    assert_eq!(eng.handle_sign_v25(&sign_req(0, None, make_block_duty(60, 0x60))), Err(TaError::ValidatorDisabled));

    // 4. --freeze-for-handover on active sole slot -> permanent gen==0 AnchorV5 tombstone + DeviceAttest sig + cold reopen F3!
    let mut eng_act = reopen_eng(active_snap, 0x66);
    let (target_pk, target_nonce) = (SigningKey::from_bytes(&[0x9A; 32]).verifying_key().to_bytes(), [0x99; 32]);
    let tx_id = compute_target_bound_transfer_id(&target_pk, &target_nonce).unwrap();
    let frozen = eng_act.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, &admin, nonce_active + 1, &AdminActionV25::Eip8559Export(exp_req(0, true, Some(target_pk), Some(target_nonce))))).unwrap();
    assert_eq!((frozen.frozen, frozen.source_init_id, frozen.source_device_pk, frozen.transfer_id, frozen.target_device_pk, frozen.target_nonce), (true, init_id, dev_pk, Some(tx_id), Some(target_pk), Some(target_nonce)));
    let receipt = frozen.revocation_receipt.unwrap();
    let dec = AnchorV5::decode(&receipt).unwrap();
    assert_eq!((dec.gen, dec.flags), (0, ANCHOR_FLAG_REVOKED));
    let prev = AnchorV5::active(frozen.source_anchor_gen.unwrap(), frozen.source_manifest_hash.unwrap()).unwrap();
    assert_eq!(receipt, compute_revocation_anchor(init_id, &prev, tx_id).unwrap().encode().unwrap());

    let mut closed = Closed::default();
    closed.import(&frozen.closed_intervals.iter().map(|i| (i.first, i.last)).collect::<Vec<_>>()).unwrap();
    let blocks: Vec<_> = frozen.highest_block_slot.into_iter().map(|s| (s, None)).collect();
    let digest = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: OPTEE_RPMB_V5_PROFILE, genesis_validators_root: GVR, xmss_pk: pk.try_to_array().unwrap(),
        closed: &closed, signed_blocks: &blocks, signed_attestations: &[(3, 7, None)],
        source_device_pk: dev_pk, transfer_id: Some(tx_id), revocation_receipt: receipt,
    }).unwrap();
    assert_eq!(frozen.handover_digest, Some(digest));
    verify_ed25519_strict(&dev_pk, &digest, &frozen.handover_attestation_sig.unwrap()).unwrap();

    let mut re = reopen_eng(eng_act.storage().clone(), 0x68);
    let st_rev = re.handle_status_v25().unwrap();
    assert_eq!((st_rev.boot_state, st_rev.storage_fault, st_rev.device_attest_pk), (BootStateV25::F3, Some(StorageFaultV25::RevokedTombstone), None));
    assert_eq!(re.handle_sign_v25(&sign_req(0, None, make_block_duty(61, 0x61))), Err(TaError::StorageError));
}

#[test]
fn vault_v5_unique_keys_s1_s5_resume_pq_psk_excluded_and_legacy_v6_disk_fail_closed() {
    assert_eq!(V5_DATA_VERSION, 8);
    let admin = SigningKey::from_bytes(&[0x71; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 200 };

    let mut req_s1 = make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::S1Preparing, None);
    let id_no_psk = compute_init_id_v5_for_request(&req_s1).unwrap();
    req_s1.pq_psk = Some([0xEE; 32]);
    assert_eq!(compute_init_id_v5_for_request(&req_s1).unwrap(), id_no_psk);

    let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x21; 32]), TestMonotonicClock::new(0)).unwrap();
    assert!(eng.handle_status_v25().unwrap().device_attest_pk.is_none());
    assert!(eng.handle_init_v25(&req_s1).unwrap().device_attest_pk.is_none());

    let mut req_s2 = make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::S2Vault, Some(id_no_psk));
    req_s2.pq_psk = Some([0xEE; 32]);
    let pk_s2 = eng.handle_init_v25(&req_s2).unwrap().device_attest_pk.unwrap();
    let st_p2 = eng.handle_status_v25().unwrap();
    assert_eq!((st_p2.device_attest_pk, st_p2.has_import_pq_psk), (Some(pk_s2), true));
    let x25519_p2 = st_p2.import_x25519_pk.unwrap();

    // Cold reopen at P2 -> S5 preserves exact device_attest_pk & import_x25519_pk.
    let mut resumed = reopen_eng(eng.storage().clone(), 0x99);
    let r5 = resumed.handle_init_v25(&make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::S5SealAndAnchor, Some(id_no_psk))).unwrap();
    let st_p5 = resumed.handle_status_v25().unwrap();
    assert_eq!((r5.device_attest_pk, st_p5.device_attest_pk, st_p5.import_x25519_pk, st_p5.has_import_pq_psk, resumed.handle_get_status().unwrap().import_x25519_pk), (Some(pk_s2), Some(pk_s2), Some(x25519_p2), true, x25519_p2));

    let (eng_b, ctx_b) = boot_board([0x55; 32], &admin, lease);
    assert!(ctx_b.0 != pk_s2 && eng_b.handle_status_v25().unwrap().import_x25519_pk.unwrap() != x25519_p2);

    // Legacy V5_DATA_VERSION=6 VaultV5 fails closed as F3.
    let mut leg_st = resumed.storage().clone();
    let mut raw_v = leg_st.snapshot_raw(V5_OBJ_VAULT_A).unwrap();
    raw_v[4] = 6;
    leg_st.write_raw_object(V5_OBJ_VAULT_A, &raw_v).unwrap().unwrap();
    let _ = leg_st.write_raw_object(V5_OBJ_VAULT_B, &raw_v);
    let st_f3 = reopen_eng(leg_st, 0x33).handle_status_v25().unwrap();
    assert_eq!((st_f3.boot_state, st_f3.storage_fault), (BootStateV25::F3, Some(StorageFaultV25::PostSealCorruptOrRollback)));

    // ColdV5 48 full slots fit <= COLD_V5_MAX_BYTES & reject missing audit invariant.
    let mut cold = ColdV5::new_empty([0x11; 32]);
    let dev_pk = SigningKey::from_bytes(&[0x44; 32]).verifying_key().to_bytes();
    for slot_id in 0..48u8 {
        let mut s = V5ColdSlot::new(slot_id);
        s.closed_intervals = (0..8u64).map(|k| (k * 100, k * 100 + 50)).collect();
        s.last_handover_transfer_id = Some([0x77; 32]);
        s.handover_state = SlotHandoverState::UnlockedByTombstone;
        s.handover_audit = Some(HandoverAuditRecord::Tombstone {
            source_device_pk: dev_pk, source_init_id: [0x22; 32], source_anchor_gen: 5, revocation_digest: [0x33; 32],
        });
        cold.slots.push(s);
    }
    let enc = cold.encode().unwrap();
    assert!(enc.len() <= COLD_V5_MAX_BYTES && ColdV5::decode(&enc).unwrap().0 == cold);
    cold.slots[0].handover_audit = None;
    assert_eq!(ColdV5::decode(&cold.encode().unwrap()), Err(TaError::StorageError));
}
