#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 `b = 32` ceremony signing, pruned `upper_path` DoS resistance, and P0 PoP atomicity tests.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::ledger::{
    pcache_object_id, RawObjectState, V5_OBJ_ANCHOR, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B,
};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, FinalizeBatchRequestV25, FinalizeTreeRequestV25, GenerateValidatorRequestV25,
    LeanXmssV25PublicKey, SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25, V5Mode,
    V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559IntervalV25, PromoteProductionCeremonyV25,
    ResetDpaLockoutV25, SignEip8483PopV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::{EpochLease, TaError, ValidatorSlotId};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};
use v25::*;

fn stage_and_finalize_tail(eng: &mut V5Eng, slot: u8, gen: u64, rng_b: u8) -> (LeanXmssV25PublicKey, Vec<[u8; 20]>) {
    let raw = eng.storage().snapshot_raw(V5_OBJ_CEREMONY_A).or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B)).unwrap();
    let seed = V25ProductionCeremony::decode(&raw).unwrap().seed;
    let (mut staged, upper) = stage_ceremony_at_chunk_4095_tail(slot, V5Mode::Orbit, Erc8517Role::Validator, seed);
    staged.gen = gen;
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(staged.encode().unwrap()));
    *eng = reopen_eng(eng.storage().clone(), rng_b);
    let done = eng.handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
        slot_id: ValidatorSlotId(u16::from(slot)), chunk_index: 4095, start_subchunk: 4092, count: 4,
    }).unwrap();
    assert!(done.finalized && done.committed == 4);
    (done.xmss_pk.unwrap(), upper)
}

#[test]
fn ceremony_promote_power_loss_idempotency_seed_wipe_u32_max_and_dpa_recovery() {
    let admin = SigningKey::from_bytes(&[0x51; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let slot = 3u8;

    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 1, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: slot, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: None,
        }))).unwrap(),
        AdminResponseV25::CeremonyInitialized { slot_id: slot }
    );
    assert_eq!(eng.storage().raw_state(&pcache_object_id(slot)), RawObjectState::Missing);

    eng.handle_finalize_tree_v25(&FinalizeTreeRequestV25 { slot_id: ValidatorSlotId(u16::from(slot)), chunk_index: 0, finalize: false, subchunk_index: Some(0) }).unwrap();
    assert_eq!(eng.handle_finalize_tree_v25(&FinalizeTreeRequestV25 { slot_id: ValidatorSlotId(u16::from(slot)), chunk_index: 0, finalize: false, subchunk_index: None }), Err(TaError::CursorMismatch));

    let (pk, upper_path) = stage_and_finalize_tail(&mut eng, slot, 100, 0x52);

    // Power-loss after Anchor_v5 commits and before Ceremony_v5.seed wipe -> idempotent retry wipes both A/B!
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_CEREMONY_A.to_vec());
    let prom_act = AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: slot });
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 2, &prom_act)), Err(TaError::StorageError));

    let mut eng = reopen_eng(eng.storage().clone(), 0x53);
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &prom_act)).unwrap() else { panic!() };
    assert_eq!(vinfo.xmss_pk.as_ref(), Some(&pk));
    assert_eq!(eng.storage().raw_state(&pcache_object_id(slot)), RawObjectState::Missing);
    for id in [V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B] {
        let w = V25ProductionCeremony::decode(&eng.storage().snapshot_raw(id).unwrap()).unwrap();
        assert!(w.promoted && w.seed == [0u8; 32]);
    }

    // PoP at leaf u32::MAX - 2 + register + EIP-8559 import [0, u32::MAX - 2].
    let pop_leaf = u32::MAX - 2;
    let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } = eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
        slot_id: slot, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(pop_leaf),
        chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: Some(upper_path.clone()),
    }))).unwrap() else { panic!() };
    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 5, &AdminActionV25::RegisterValidator { validator: vinfo, proof_of_possession: pop_sig })).unwrap(),
        AdminResponseV25::ValidatorRegistered { slot_id: slot, pop_leaf }
    );
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 6, &AdminActionV25::Eip8559Import(plain_import_req(
        slot, GVR, pk.clone(), vec![Eip8559IntervalV25 { first: 0, last: u32::MAX - 2 }], None, None, None, [0xAB; 32],
    )))).unwrap();

    // 3-strike DPA lockout on tampered upper_path persists across cold reboot, cleared by ResetDpaLockout.
    let mut bad_path = upper_path.clone();
    bad_path[0][0] ^= 0xFF;
    for strike in 1..=3u8 {
        assert_eq!(eng.handle_sign_v25(&SignV25Request { target: ValidatorTargetV25::Slot(slot), leaf_index: Some(u32::MAX - 1), duty: make_block_duty(10, 0x11), upper_path: Some(bad_path.clone()) }), Err(TaError::InvalidWitness));
        assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, strike);
    }
    let mut eng = reopen_eng(eng.storage().clone(), 0x54);
    assert_eq!(eng.handle_sign_v25(&SignV25Request { target: ValidatorTargetV25::Pubkey(pk.clone()), leaf_index: Some(u32::MAX - 1), duty: make_block_duty(10, 0x11), upper_path: Some(upper_path.clone()) }), Err(TaError::ValidatorLockedDpa));
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 7, &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: slot }))).unwrap(), AdminResponseV25::DpaLockoutReset { slot_id: slot });

    // Sign u32::MAX - 1 and u32::MAX, then confirm exhaustion & DisableValidator tombstone.
    for (leaf, blk_slot) in [(u32::MAX - 1, 10u64), (u32::MAX, 11u64)] {
        let r = eng.handle_sign_v25(&SignV25Request { target: ValidatorTargetV25::Slot(slot), leaf_index: Some(leaf), duty: make_block_duty(blk_slot, 0x77), upper_path: Some(upper_path.clone()) }).unwrap();
        assert_eq!((r.leaf_index, r.signature.try_leaf_index_be().unwrap()), (leaf, leaf));
        xmss_v25::verify(&pk, &r.signing_message.try_to_array().unwrap(), &r.signature).unwrap();
    }
    assert_eq!(
        eng.handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![SignBatchItemV25 { slot_id: ValidatorSlotId(u16::from(slot)), leaf_index: u32::MAX, duty: make_block_duty(12, 0x78), upper_path: Some(upper_path.clone()) }],
        }).unwrap().results[0],
        SignBatchItemResultV25::Error(TaError::LeafReuseViolation)
    );
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 8, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: slot }))).unwrap(), AdminResponseV25::ValidatorDisabled { slot_id: slot });
    assert_eq!(eng.handle_sign_v25(&SignV25Request { target: ValidatorTargetV25::Slot(slot), leaf_index: None, duty: make_block_duty(13, 0x79), upper_path: Some(upper_path) }), Err(TaError::ValidatorDisabled));
}

#[test]
fn pruned_slot_upper_path_rejected_with_zero_dpa_strikes_and_zero_rpmb_writes() {
    let admin = SigningKey::from_bytes(&[0x59; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let mut nonce = 0u64;
    let pk = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(1), None).xmss_pk.unwrap();

    assert_eq!(eng.handle_sign_v25(&exit_req(1, Some(1), 1)).unwrap().leaf_index, 1);
    let w0 = eng.storage().raw_write_counter;
    let bad_upper = Some(vec![[0xA5; 20]; V25_UPPER_PATH_LEN]);
    for _ in 0..3 {
        let mut req = exit_req(1, Some(2), 1);
        req.upper_path = bad_upper.clone();
        assert_eq!(eng.handle_sign_v25(&req), Err(TaError::InvalidWitness));
        assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, 0);
    }
    assert_eq!((eng.storage().raw_write_counter, eng.handle_get_status().unwrap().locked_dpa_count), (w0, 0));

    let ok = eng.handle_sign_v25(&exit_req(1, Some(2), 1)).unwrap();
    assert_eq!(ok.leaf_index, 2);
    xmss_v25::verify(&pk, &ok.signing_message.try_to_array().unwrap(), &ok.signature).unwrap();
}

#[test]
fn security_fix_2_pop_bad_upper_path_consumes_admin_nonce_and_xmss_leaf_atomically() {
    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let ax_seed = [0x62; 32];
    let (ax_pk_raw, ax_cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&ax_seed, 4).unwrap();
    let ax_pk = LeanXmssV25PublicKey::from_bytes(ax_pk_raw.to_bytes());
    let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x63; 32]), TestMonotonicClock::new(0)).unwrap();
    eng.handle_init_v25(&make_v5_init_req_full(&admin, Some((&ax_pk, &ax_seed, &ax_cache, 0)), CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 }, InitStageV25::FullBootstrap, None)).unwrap();
    let ctx = board_ctx(&eng);
    assert_eq!(eng.handle_status_v25().unwrap().admin_xmss_last_leaves, vec![Some(0)]);

    let hyb = |n, l, act: &AdminActionV25| sign_hybrid_admin(ctx, &admin, &ax_seed, &ax_pk, &ax_cache, n, l, act);
    eng.handle_admin_v25(&hyb(1, 1, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 0, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: None,
    }))).unwrap();
    let (_pk, mut bad_upper) = stage_and_finalize_tail(&mut eng, 0, 50, 0x64);
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&hyb(2, 2, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }))).unwrap() else { panic!() };

    bad_upper[0][0] ^= 0xFF;
    let bad_pop = hyb(3, 5, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
        slot_id: 0, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(0xFFFF_FC00),
        chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: Some(bad_upper),
    }));
    assert_eq!(eng.handle_admin_v25(&bad_pop), Err(TaError::InvalidWitness));
    assert_eq!(eng.handle_admin_v25(&bad_pop), Err(TaError::InvalidAdminNonce));

    for st in [eng.handle_status_v25().unwrap(), reopen_eng(eng.storage().clone(), 0x65).handle_status_v25().unwrap()] {
        assert_eq!((st.v25_admin_nonce, st.admin_xmss_last_leaves, st.slots[0].dpa_strikes), (3, vec![Some(5)], 1));
    }
}

#[test]
fn eip8483_validator_80b_builder_40b_arbitrary_pop_leaf_burn_before_sign_and_anti_reuse() {
    let admin = SigningKey::from_bytes(&[0x66; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let ctx = board_ctx(&eng);
    let mut nonce = 1u64;

    let AdminResponseV25::ValidatorGenerated(v_info) = eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(1),
    }))).unwrap() else { panic!() };
    let v_pk = v_info.xmss_pk.clone().unwrap();
    let mut wrong_bls = v_info.bls_pk.unwrap();
    wrong_bls[0] ^= 0xFF;
    let pop_req = |bls_pk| SignEip8483PopV25 { slot_id: 0, bls_pk, pop_leaf: Some(5), chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None };

    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::SignEip8483Pop(pop_req(wrong_bls)))), Err(TaError::PolicyViolation));

    // Anchor_v5 fault aborts BEFORE signing, poisons F3 in RAM, and cold reopen recovers P5Sealed!
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::SignEip8483Pop(pop_req(v_info.bls_pk.unwrap())))), Err(TaError::StorageError));
    let st_p = eng.handle_status_v25().unwrap();
    assert_eq!((st_p.boot_state, st_p.storage_fault), (BootStateV25::F3, Some(StorageFaultV25::PostSealCorruptOrRollback)));
    let mut eng = reopen_eng(eng.storage().clone(), 0x66);
    assert_eq!(eng.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);

    nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { pop_leaf, pq_data, pop_message, signature, .. } = eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::SignEip8483Pop(pop_req(v_info.bls_pk.unwrap())))).unwrap() else { panic!() };
    assert_eq!((pop_leaf, pq_data.as_bytes().len()), (5, 80));
    xmss_v25::verify(&v_pk, &pop_message.try_to_array().unwrap(), &signature).unwrap();
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::RegisterValidator { validator: v_info, proof_of_possession: signature })).unwrap();

    // Burned leaf 5 refused; Orbit leaves skip 5 -> [0, 1, 2, 3, 4, 6].
    assert_eq!(eng.handle_sign_v25(&sign_req(0, Some(5), make_block_duty(1, 1))), Err(TaError::LeafReuseViolation));
    let leaves: Vec<u32> = (1..=6u64).map(|s| { eng.clock().advance_ms(12_000); eng.handle_sign_v25(&sign_req(0, None, make_block_duty(s, s as u8))).unwrap().leaf_index }).collect();
    assert_eq!(leaves, vec![0, 1, 2, 3, 4, 6]);

    // Builder slot 1: bls_pk = None, rejects BlockProposal, signs VoluntaryExit.
    let b_info = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(2), None);
    assert!(b_info.bls_pk.is_none());
    assert_eq!(eng.handle_sign_v25(&sign_req(1, None, make_block_duty(1, 0x20))), Err(TaError::PolicyViolation));
    assert_eq!(eng.handle_sign_v25(&exit_req(1, None, 1)).unwrap().leaf_index, 1);
}
