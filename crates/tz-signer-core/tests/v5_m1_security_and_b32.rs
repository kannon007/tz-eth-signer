#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Milestone M1 zero-mock security & `b = 32` public level-10 root regression suite:
//! - `CMD_SIGN_BATCH_V25` `MAX_DPA_STRIKES_PER_BATCH = 1` short-circuit
//! - `TZ-SIGNER-ADMIN-V6` cross-board replay & legacy V5 rejection; retired admin XMSS watermarks
//! - `IntraBootBurstGuard` capped token bucket, `v5_bls` guards, source-floor fencing, Orbit skip bounds
//! - TA-native `b = 32` `level10_root` capture == `CMD_EXPORT_LEVEL10_ROOTS_V25` (0 RPMB writes)

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};
use tz_signer_core::crypto::admin_auth_v25::compute_admin_signing_digest_v6;
use tz_signer_core::fork::burst::{IntraBootBurstGuard, BOOT_SLOT_ALLOWANCE, MS_PER_ADVANCED_SLOT};
use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, ExportLevel10RootsRequestV25, FinalizeBatchRequestV25, FinalizeTreeRequestV25,
    FinalizeTreeResponseV25, GenerateValidatorRequestV25, LeanXmssV25PublicKey,
    SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8559IntervalV25, PromoteProductionCeremonyV25, RotatePolicyV25, SignEip8483PopV25,
};
use tz_signer_wire::pq_v25_handover::EmergencySkipAheadRecoverV25;
use tz_signer_wire::*;
use tz_test_support::MemoryStorage;
use v25::*;

fn stage_b32_slot(eng: &mut V5Eng, ctx: BoardCtx, admin: &SigningKey, nonce: &mut u64, slot: u8) -> (LeanXmssV25PublicKey, Vec<[u8; 20]>, [u8; 32]) {
    *nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, admin, *nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: slot, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: None,
    }))).unwrap();
    let raw = [V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B].into_iter()
        .filter_map(|id| eng.storage().snapshot_raw(id))
        .max_by_key(|b| V25ProductionCeremony::decode(b).map_or(0, |c| c.gen)).unwrap();
    let seed = V25ProductionCeremony::decode(&raw).unwrap().seed;
    let (mut staged, upper) = stage_ceremony_at_chunk_4095_tail(slot, V5Mode::Orbit, Erc8517Role::Validator, seed);
    staged.gen = 100 + u64::from(slot) * 10;
    let enc = staged.encode().unwrap();
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc.clone()));
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc));
    *eng = reopen_eng(eng.storage().clone(), 0x50 + slot);
    let done = eng.handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
        slot_id: ValidatorSlotId(u16::from(slot)), chunk_index: 4095, start_subchunk: 4092, count: 4,
    }).unwrap();
    assert!(done.finalized && done.level10_roots.len() == 1 && done.level10_roots[0].0 == 4_194_303);
    assert_eq!(done.level10_roots[0].1, lean_xmss_v25::production_level10_root(&seed, 4_194_303).unwrap());
    let pk = done.xmss_pk.unwrap();
    *nonce += 1;
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&make_v5_admin_frame(ctx, admin, *nonce, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: slot }))).unwrap() else { panic!() };
    *nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng.handle_admin_v25(&make_v5_admin_frame(ctx, admin, *nonce, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
        slot_id: slot, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(u32::MAX - 2),
        chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: Some(upper.clone()),
    }))).unwrap() else { panic!() };
    *nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, admin, *nonce, &AdminActionV25::RegisterValidator { validator: vinfo, proof_of_possession: signature })).unwrap();
    (pk, upper, seed)
}

#[test]
fn m1_1_batch_dpa_cap_one_and_m2_export_level10_roots_zero_rpmb_parity() {
    let admin = SigningKey::from_bytes(&[0x11; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;

    let pk0 = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0)).xmss_pk.unwrap();
    let (_pk1, upper1, seed1) = stage_b32_slot(&mut eng, ctx, &admin, &mut nonce, 1);
    let (_pk2, upper2, _seed2) = stage_b32_slot(&mut eng, ctx, &admin, &mut nonce, 2);

    // M2: CMD_EXPORT_LEVEL10_ROOTS_V25 parity & 0 RPMB writes + FinalizeTreeResponseV25 root capture.
    let w0 = eng.storage().raw_write_counter;
    let exp_l10 = eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 { slot_id: 1, start_subtree: 4_194_302, count: 2 }).unwrap();
    assert_eq!((eng.storage().raw_write_counter, exp_l10.roots.len()), (w0, 2));
    for (i, root) in exp_l10.roots.iter().enumerate() {
        let sidx = exp_l10.start_subtree + i as u32;
        assert_eq!(*root, lean_xmss_v25::production_level10_root(&seed1, sidx).unwrap());
    }
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 3, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: None,
    }))).unwrap();
    let mut captured_l10 = None;
    for sc in 0..4u16 {
        let r: FinalizeTreeResponseV25 = eng.handle_finalize_tree_v25(&FinalizeTreeRequestV25 {
            slot_id: ValidatorSlotId(3), chunk_index: 0, finalize: false, subchunk_index: Some(sc),
        }).unwrap();
        if let FinalizeTreeResponseV25::ChunkCommitted { level10_root, .. } = r {
            if sc < 3 { assert!(level10_root.is_none()); } else { captured_l10 = level10_root; }
        }
    }
    let exp_cer = eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 { slot_id: 3, start_subtree: 0, count: 1 }).unwrap();
    assert_eq!(captured_l10, Some((0, exp_cer.roots[0])));

    // M1.1: Batch with valid pruned item + 3 tampered b=32 items caps DPA strikes at 1!
    let (mut bad1, mut bad2) = (upper1.clone(), upper2.clone());
    bad1[0][0] ^= 0xFF;
    bad2[0][0] ^= 0xFF;
    let batch = eng.handle_sign_batch_v25(&SignBatchRequestV25 {
        items: vec![
            SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_block_duty(10, 1), upper_path: None },
            SignBatchItemV25 { slot_id: ValidatorSlotId(1), leaf_index: 0, duty: make_block_duty(10, 2), upper_path: Some(bad1.clone()) },
            SignBatchItemV25 { slot_id: ValidatorSlotId(1), leaf_index: 0, duty: make_block_duty(11, 3), upper_path: Some(bad1) },
            SignBatchItemV25 { slot_id: ValidatorSlotId(2), leaf_index: 0, duty: make_block_duty(10, 4), upper_path: Some(bad2) },
        ],
    }).unwrap();
    match &batch.results[0] {
        SignBatchItemResultV25::XmssSignature { signature, signing_message } => {
            assert_eq!(signature.try_leaf_index_be().unwrap(), 1);
            tz_signer_core::crypto::xmss_v25::verify(&pk0, &signing_message.try_to_array().unwrap(), signature).unwrap();
        }
        other => panic!("expected item 0 signed, got {other:?}"),
    }
    assert_eq!(batch.results[1..], [const { SignBatchItemResultV25::Error(TaError::InvalidWitness) }; 3]);
    let st = eng.handle_status_v25().unwrap();
    assert_eq!(st.slots.iter().find(|s| s.slot_id == 1).unwrap().dpa_strikes, 1);
    assert_eq!(st.slots.iter().find(|s| s.slot_id == 2).unwrap().dpa_strikes, 0);
}

#[test]
fn m1_2_v6_cross_board_admin_replay_legacy_v5_and_retired_admin_xmss_watermarks() {
    let admin = SigningKey::from_bytes(&[0x21; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let (mut eng_a, ctx_a) = boot_board([0xA1; 32], &admin, lease);
    let (mut eng_b, ctx_b) = boot_board([0xB2; 32], &admin, lease);
    assert_ne!(ctx_a.0, ctx_b.0);

    let action = AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: None,
    });
    // 1. Cross-board replay rejected with 0 RPMB writes.
    let w_b = eng_b.storage().raw_write_counter;
    assert_eq!(eng_b.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, 1, &action)), Err(TaError::UnauthorizedAdmin));
    assert_eq!(eng_b.storage().raw_write_counter, w_b);

    // 2. Legacy TZ-SIGNER-ADMIN-V5 domain rejected on Board A.
    let raw = postcard::to_allocvec(&action).unwrap();
    let legacy_dig: Bytes32 = {
        let mut h = Sha256::new();
        h.update(b"TZ-SIGNER-ADMIN-V5");
        h.update(GVR);
        h.update(CHAIN_ID.to_le_bytes());
        h.update([NetworkClass::Mainnet as u8]);
        h.update(1u64.to_le_bytes());
        h.update(&raw);
        h.finalize().into()
    };
    let legacy_env = encode_frame(&AdminCommandEnvelopeV25 {
        nonce: 1, raw_action: raw,
        signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&legacy_dig).to_bytes(), xmss_sig: None }],
    }).unwrap();
    assert_eq!(eng_a.handle_admin_v25(&legacy_env), Err(TaError::UnauthorizedAdmin));

    // 3. Retired admin XMSS watermark persistence: A (leaf 2) -> B -> A refuses leaf 2 replay, accepts leaf 3!
    let (pk_a_r, cache_a) = lean_xmss_v25::generate_from_seed_log_lifetime(&[0x31; 32], 4).unwrap();
    let pk_a = LeanXmssV25PublicKey::from_bytes(pk_a_r.to_bytes());
    let (pk_b_r, cache_b) = lean_xmss_v25::generate_from_seed_log_lifetime(&[0x32; 32], 4).unwrap();
    let pk_b = LeanXmssV25PublicKey::from_bytes(pk_b_r.to_bytes());
    let rot_pol = |xpk: LeanXmssV25PublicKey, dg| AdminActionV25::RotatePolicy(RotatePolicyV25 {
        admin_policy: Some(AdminPolicyV25 { threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: Some(xpk) }] }),
        policy_config: None, epoch_lease: None, slot_mode_override: None, directory_generation: dg,
    });

    eng_a.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, 1, &rot_pol(pk_a.clone(), 2))).unwrap();
    let rot_b_frame = sign_hybrid_admin(ctx_a, &admin, &[0x31; 32], &pk_a, &cache_a, 2, 2, &rot_pol(pk_b.clone(), 3));
    let reused_leaf2_sig = decode_frame::<AdminCommandEnvelopeV25>(&rot_b_frame).unwrap().signatures[0].xmss_sig.clone().unwrap();
    eng_a.handle_admin_v25(&rot_b_frame).unwrap();

    let mut eng_a = reopen_eng(eng_a.storage().clone(), 0xA2);
    eng_a.handle_admin_v25(&sign_hybrid_admin(ctx_a, &admin, &[0x32; 32], &pk_b, &cache_b, 3, 0, &rot_pol(pk_a.clone(), 4))).unwrap();
    assert_eq!(eng_a.handle_status_v25().unwrap().admin_xmss_last_leaves, vec![Some(2)]);

    let raw4 = postcard::to_allocvec(&action).unwrap();
    let dig4 = compute_admin_signing_digest_v6(&ctx_a.0, &ctx_a.1, &GVR, CHAIN_ID, NetworkClass::Mainnet, 4, &raw4);
    let replay_f = encode_frame(&AdminCommandEnvelopeV25 {
        nonce: 4, raw_action: raw4,
        signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&dig4).to_bytes(), xmss_sig: Some(reused_leaf2_sig) }],
    }).unwrap();
    assert_eq!(eng_a.handle_admin_v25(&replay_f), Err(TaError::UnauthorizedAdmin));
    eng_a.handle_admin_v25(&sign_hybrid_admin(ctx_a, &admin, &[0x31; 32], &pk_a, &cache_a, 4, 3, &action)).unwrap();
}

#[test]
fn m1_3_burst_cap_bls_guards_source_floor_fencing_and_orbit_skip_bounds() {
    // 1. IntraBootBurstGuard capped token bucket: 10h idle caps refill at spe (32).
    let (mut burst, spe, sid, ten_h) = (IntraBootBurstGuard::new(), 32u64, ValidatorSlotId(0), 36_000_000u64);
    burst.check(sid, 100, None, 0, spe, false, 0).unwrap();
    burst.commit(sid, 100, None, 0, spe, false, 0);
    burst.check(sid, 101, Some(100), 0, spe, false, 0).unwrap();
    burst.commit(sid, 101, Some(100), 0, spe, false, 0);
    assert_eq!(burst.check(sid, 101 + spe + 1, Some(101), 0, spe, false, ten_h), Err(TaError::BurstRateExceeded));
    burst.check(sid, 101 + spe, Some(101), 0, spe, false, ten_h).unwrap();
    burst.commit(sid, 101 + spe, Some(101), 0, spe, false, ten_h);
    assert_eq!(burst.check(sid, 101 + spe + 1, Some(101 + spe), 0, spe, false, ten_h + MS_PER_ADVANCED_SLOT - 1), Err(TaError::BurstRateExceeded));
    burst.check(sid, 101 + spe + 1, Some(101 + spe), 0, spe, false, ten_h + MS_PER_ADVANCED_SLOT).unwrap();
    assert!(BOOT_SLOT_ALLOWANCE <= spe);

    // 2. Unregistered BLS, source-floor fencing (PQ & BLS), DPA-locked BLS, and Orbit skip bounds.
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 5, max_epoch: 500 });
    let ctx = board_ctx(&eng);
    let mut nonce = 1u64;
    let AdminResponseV25::ValidatorGenerated(unreg) = eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(0),
    }))).unwrap() else { panic!() };
    assert_eq!(eng.handle_sign_batch(&bls_att_batch(unreg.bls_pk.unwrap(), 5, 6, 1)).unwrap().results[0], SignBatchItemResult::Error(TaError::UnknownValidator));

    let bls1 = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 1, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(1), Some(0)).bls_pk.unwrap();
    let w0 = eng.storage().raw_write_counter;
    assert_eq!(eng.handle_sign_v25(&sign_req(1, Some(1), make_attestation_duty(6 * 32, 4, 6))), Err(TaError::LeaseViolation));
    assert_eq!(eng.handle_sign_batch(&bls_att_batch(bls1, 4, 6, 1)).unwrap().results[0], SignBatchItemResult::Error(TaError::LeaseViolation));
    assert_eq!(eng.storage().raw_write_counter, w0);

    let mut st_dpa = eng.storage().clone();
    commit_dpa_strikes(&mut st_dpa, 1, 3);
    assert_eq!(reopen_eng(st_dpa, 0x44).handle_sign_batch(&bls_att_batch(bls1, 5, 6, 1)).unwrap().results[0], SignBatchItemResult::Error(TaError::ValidatorLockedDpa));

    let src_dev = SigningKey::from_bytes(&[0x91; 32]).verifying_key().to_bytes();
    nonce += 1;
    eng.handle_admin_v25(&build_import_cmd(&eng, &admin, nonce, 2, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0x77; 32], None, None)).unwrap();
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
        slot_id: 2, recovery_id: [0x11; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 9 }],
        new_lease: EpochLease { min_epoch: 10, max_epoch: 500 },
        min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    }))), Err(TaError::PolicyViolation));
}
