#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 BootSeal (`S1..S5`), 15+ crash-recovery scenarios (`B0`, `P1..P5`, `T1..T5`, `F1..F4`),
//! two-reopen determinism, zero stale-page fallback, and V4 6-object F4 mutual exclusion tests.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::admin_auth_v25::compute_init_id_v5_for_request;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{
    RawObjectState, StorageSlot, V5_OBJ_ANCHOR, V5_OBJ_BOOT_SEAL_A, V5_OBJ_BOOT_SEAL_B,
    V5_OBJ_COLD_A, V5_OBJ_MANIFEST_A, V5_OBJ_MANIFEST_B, V5_OBJ_SDIR_A, V5_OBJ_SWM_A, V5_OBJ_SWM_B,
    V5_OBJ_VAULT_A,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, InitStageV25};
use tz_signer_wire::pq_v25::{Erc8517Role, GenerateValidatorRequestV25, V5Mode};
use tz_signer_wire::pq_v25_ext::{BootStateV25, SignV25Request, StorageFaultV25, ValidatorTargetV25};
use tz_signer_wire::{EpochLease, TaError};
use tz_v5::boot_seal::{BootSeal, V4_PROBE_OBJECTS};
use v25::*;

fn reopen_twice_assert(
    storage: &MemoryStorage,
    expected_state: BootStateV25,
    expected_fault: Option<StorageFaultV25>,
) -> SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock> {
    let eng1 = SignerEngine::open(
        storage.clone(),
        DeterministicTestRng::new([0x71; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let s1 = eng1.handle_status_v25().unwrap();
    assert_eq!(s1.boot_state, expected_state);
    assert_eq!(s1.storage_fault, expected_fault);

    let eng2 = SignerEngine::open(
        storage.clone(),
        DeterministicTestRng::new([0x72; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let s2 = eng2.handle_status_v25().unwrap();
    assert_eq!(s2.boot_state, expected_state);
    assert_eq!(s2.storage_fault, expected_fault);
    assert_eq!(s1.init_id, s2.init_id);
    assert_eq!(s1.manifest_gen, s2.manifest_gen);
    eng2
}

#[test]
fn f4_v5_unlocked_refuses_all_6_v4_objects_logical_v4_and_legacy_v25_objects() {
    let admin = SigningKey::from_bytes(&[0x11; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    for &v4_id in &V4_PROBE_OBJECTS {
        let mut st = MemoryStorage::new();
        st.overwrite_raw(v4_id, RawObjectState::Present(vec![0xAA; 16]));
        let mut eng = reopen_twice_assert(&st, BootStateV25::F4, Some(StorageFaultV25::MixedLegacyV4));
        let req = make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None);
        assert_eq!(eng.handle_init_v25(&req), Err(TaError::StorageError));
        assert_eq!(eng.handle_get_pubkeys_v25(), Err(TaError::StorageError));
    }

    // Corrupt V4 object or read error also triggers F4.
    let mut corrupt_v4 = MemoryStorage::new();
    corrupt_v4.overwrite_raw(V4_PROBE_OBJECTS[3], RawObjectState::Corrupt);
    reopen_twice_assert(&corrupt_v4, BootStateV25::F4, Some(StorageFaultV25::MixedLegacyV4));

    // Logical V4 slot triggers F4.
    let mut logical_v4 = MemoryStorage::new();
    logical_v4.overwrite_slot_raw(StorageSlot::Vault, Some(vec![1, 2, 3]));
    reopen_twice_assert(&logical_v4, BootStateV25::F4, Some(StorageFaultV25::MixedLegacyV4));

    // Legacy tz5_* / tz_signer_v25_* triggers F4.
    for legacy in [b"tz5_anchor".as_slice(), b"tz_signer_v25_policy".as_slice()] {
        let mut st = MemoryStorage::new();
        st.overwrite_raw(legacy, RawObjectState::Present(vec![9; 8]));
        reopen_twice_assert(&st, BootStateV25::F4, Some(StorageFaultV25::MixedLegacyV4));
    }
}

#[test]
fn boot_seal_stepwise_p1_to_p5_s4_s5_splits_wrong_init_id_and_two_reopens() {
    let admin = SigningKey::from_bytes(&[0x22; 32]);
    let other_admin = SigningKey::from_bytes(&[0x23; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    let base_req = |stage: InitStageV25, expected_id: Option<[u8; 32]>| {
        make_v5_init_req_full(&admin, None, CHAIN_ID, V5Mode::Orbit, lease, stage, expected_id)
    };
    let expected_init_id = compute_init_id_v5_for_request(&base_req(InitStageV25::FullBootstrap, None)).unwrap();
    let wrong_req = make_v5_init_req_full(&other_admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None);

    // B0: factory empty refuses signing/admin.
    let mut eng = reopen_twice_assert(&MemoryStorage::new(), BootStateV25::B0, None);
    assert_eq!(eng.handle_get_pubkeys_v25(), Err(TaError::NotInitialized));
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(0),
            duty: make_block_duty(1, 1),
            upper_path: None,
        }),
        Err(TaError::NotInitialized)
    );

    // S1 -> P1; wrong init_id rejected; reopen twice stays P1.
    let r1 = eng.handle_init_v25(&base_req(InitStageV25::S1Preparing, Some(expected_init_id))).unwrap();
    assert_eq!(r1.boot_state, BootStateV25::P1);
    assert_eq!(r1.init_id, expected_init_id);
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P1, None);
    assert_eq!(eng.handle_init_v25(&wrong_req), Err(TaError::PolicyViolation));

    // S2 -> P2; reopen twice stays P2.
    let r2 = eng.handle_init_v25(&base_req(InitStageV25::S2Vault, Some(expected_init_id))).unwrap();
    assert_eq!(r2.boot_state, BootStateV25::P2);
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P2, None);

    // S3 -> P3SwmPending; reopen twice stays P3SwmPending.
    let r3 = eng.handle_init_v25(&base_req(InitStageV25::S3Directory, Some(expected_init_id))).unwrap();
    assert_eq!(r3.boot_state, BootStateV25::P3SwmPending);
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P3SwmPending, None);

    // S4 split: fail Cold_v5 write after SWM_v5 succeeds -> P3ColdPending!
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_COLD_A.to_vec());
    assert_eq!(
        eng.handle_init_v25(&base_req(InitStageV25::S4SwmAndCold, Some(expected_init_id))),
        Err(TaError::StorageError)
    );
    let swm_writes_before = eng.storage().raw_write_count(V5_OBJ_SWM_A);
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P3ColdPending, None);
    assert_eq!(eng.handle_init_v25(&wrong_req), Err(TaError::PolicyViolation));
    // Resume S4 writes ONLY Cold_v5 (does NOT rewrite SWM_v5!).
    let r4 = eng.handle_init_v25(&base_req(InitStageV25::S4SwmAndCold, Some(expected_init_id))).unwrap();
    assert_eq!(r4.boot_state, BootStateV25::P4BootSealBPending);
    assert_eq!(eng.storage().raw_write_count(V5_OBJ_SWM_A), swm_writes_before);

    // S5 split 1: fail Manifest_v5 after BootSeal_B succeeds -> P4ManifestPending!
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P4BootSealBPending, None);
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_MANIFEST_A.to_vec());
    assert_eq!(
        eng.handle_init_v25(&base_req(InitStageV25::S5SealAndAnchor, Some(expected_init_id))),
        Err(TaError::StorageError)
    );
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P4ManifestPending, None);

    // S5 split 2: fail Anchor_v5 after Manifest_v5 succeeds -> P4AnchorPending!
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
    assert_eq!(
        eng.handle_init_v25(&base_req(InitStageV25::S5SealAndAnchor, Some(expected_init_id))),
        Err(TaError::StorageError)
    );
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P4AnchorPending, None);
    assert_eq!(eng.handle_init_v25(&wrong_req), Err(TaError::PolicyViolation));

    // Final resume commits Anchor_v5 -> P5Sealed; reopen twice stays P5Sealed!
    let r5 = eng.handle_init_v25(&base_req(InitStageV25::S5SealAndAnchor, Some(expected_init_id))).unwrap();
    assert_eq!(r5.boot_state, BootStateV25::P5Sealed);
    let mut eng = reopen_twice_assert(eng.storage(), BootStateV25::P5Sealed, None);
    assert_eq!(eng.handle_init_v25(&base_req(InitStageV25::FullBootstrap, None)), Err(TaError::AlreadyInitialized));
}

#[test]
fn boot_seal_t1_to_t5_and_f1_f2_f3_hard_stops_with_zero_stale_page_fallback() {
    let admin = SigningKey::from_bytes(&[0x33; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // T1: corrupt BootSeal_A alone.
    let mut st = MemoryStorage::new();
    st.overwrite_raw(V5_OBJ_BOOT_SEAL_A, RawObjectState::Present(vec![0xDE; 88]));
    reopen_twice_assert(&st, BootStateV25::T1, Some(StorageFaultV25::TornPreparing));

    // Build a clean P5 snapshot to construct T2..T5, F1, F2, F3 cleanly.
    let eng_p5 = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let full = eng_p5.storage().clone();

    // T2: BootSeal_A valid, Vault_A corrupt.
    let mut t2 = MemoryStorage::new();
    t2.overwrite_raw(V5_OBJ_BOOT_SEAL_A, RawObjectState::Present(full.snapshot_raw(V5_OBJ_BOOT_SEAL_A).unwrap()));
    t2.overwrite_raw(V5_OBJ_VAULT_A, RawObjectState::Corrupt);
    reopen_twice_assert(&t2, BootStateV25::T2, Some(StorageFaultV25::TornVault));

    // T3: BootSeal_A + Vault_A valid, SDir_A corrupt.
    let mut t3 = t2.clone();
    t3.overwrite_raw(V5_OBJ_VAULT_A, RawObjectState::Present(full.snapshot_raw(V5_OBJ_VAULT_A).unwrap()));
    t3.overwrite_raw(V5_OBJ_SDIR_A, RawObjectState::Corrupt);
    reopen_twice_assert(&t3, BootStateV25::T3, Some(StorageFaultV25::TornDirectory));

    // T4: BootSeal_A + Vault_A + SDir_A valid, SWM_A corrupt.
    let mut t4 = t3.clone();
    t4.overwrite_raw(V5_OBJ_SDIR_A, RawObjectState::Present(full.snapshot_raw(V5_OBJ_SDIR_A).unwrap()));
    t4.overwrite_raw(V5_OBJ_SWM_A, RawObjectState::Corrupt);
    reopen_twice_assert(&t4, BootStateV25::T4, Some(StorageFaultV25::TornSwmOrCold));

    // T5: Vault+SDir+SWM+Cold valid, BootSeal_B corrupt (Anchor missing).
    let mut t5 = t4.clone();
    t5.overwrite_raw(V5_OBJ_SWM_A, RawObjectState::Present(full.snapshot_raw(V5_OBJ_SWM_A).unwrap()));
    t5.overwrite_raw(V5_OBJ_COLD_A, RawObjectState::Present(full.snapshot_raw(V5_OBJ_COLD_A).unwrap()));
    t5.overwrite_raw(V5_OBJ_BOOT_SEAL_B, RawObjectState::Corrupt);
    reopen_twice_assert(&t5, BootStateV25::T5, Some(StorageFaultV25::TornSealOrManifest));

    // F1: Vault_A present while BootSeal_A missing.
    let mut f1 = MemoryStorage::new();
    f1.overwrite_raw(V5_OBJ_VAULT_A, RawObjectState::Present(full.snapshot_raw(V5_OBJ_VAULT_A).unwrap()));
    reopen_twice_assert(&f1, BootStateV25::F1, Some(StorageFaultV25::MissingPrefix));

    // F2: BootSeal_A has different init_id than sealed snapshot.
    let mut f2 = full.clone();
    let foreign_seal = BootSeal::preparing([0xEE; 32]).unwrap().encode().unwrap();
    f2.overwrite_raw(V5_OBJ_BOOT_SEAL_A, RawObjectState::Present(foreign_seal.to_vec()));
    reopen_twice_assert(&f2, BootStateV25::F2, Some(StorageFaultV25::IdentityConflict));

    // F3 + ZERO FALLBACK TO STALE PAGES:
    // Advance to gen 2 (writes side B for SWM & Manifest while side A gen 1 remains intact!).
    // Tampering active side B MUST lock as F3 and NEVER fall back to gen 1 side A!
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let gen_frame = make_v5_admin_frame(
        board_ctx(&eng),
        &admin,
        1,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0,
            log_lifetime: 4,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        }),
    );
    eng.handle_admin_v25(&gen_frame).unwrap();
    assert_eq!(eng.handle_status_v25().unwrap().manifest_gen, 2);

    // 1. Tamper active Manifest_B (Manifest_A gen 1 is still intact!) -> F3 hard stop, NO fallback!
    let mut bad_manifest = eng.storage().clone();
    bad_manifest.overwrite_raw(V5_OBJ_MANIFEST_B, RawObjectState::Corrupt);
    let locked1 = reopen_twice_assert(
        &bad_manifest,
        BootStateV25::F3,
        Some(StorageFaultV25::PostSealCorruptOrRollback),
    );
    assert_eq!(locked1.handle_get_pubkeys_v25(), Err(TaError::StorageError));

    // 2. Tamper active SWM_B (SWM_A gen 1 is still intact!) -> F3 hard stop, NO fallback!
    let mut bad_swm = eng.storage().clone();
    bad_swm.overwrite_raw(V5_OBJ_SWM_B, RawObjectState::Corrupt);
    reopen_twice_assert(
        &bad_swm,
        BootStateV25::F3,
        Some(StorageFaultV25::PostSealCorruptOrRollback),
    );

    // 3. Corrupt Anchor_v5 -> F3 hard stop!
    let mut bad_anchor = eng.storage().clone();
    bad_anchor.overwrite_raw(V5_OBJ_ANCHOR, RawObjectState::Corrupt);
    reopen_twice_assert(
        &bad_anchor,
        BootStateV25::F3,
        Some(StorageFaultV25::PostSealCorruptOrRollback),
    );
}
