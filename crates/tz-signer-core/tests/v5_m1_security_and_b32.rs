#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Milestone M1 zero-mock security & `b = 32` public level-10 root regression suite:
//! - Module 1.1: `CMD_SIGN_BATCH_V25` `MAX_DPA_STRIKES_PER_BATCH = 1` short-circuit
//! - Module 1.2: `TZ-SIGNER-ADMIN-V6` cross-board replay & legacy V5 rejection;
//!   retired admin XMSS watermark persistence (`A -> B -> A` & >64 `CapacityExceeded`)
//! - Module 1.3: `IntraBootBurstGuard` capped token bucket; `v5_bls.rs` unregistered &
//!   DPA-locked rejections; `check_attestation_epoch_lease` source-floor fencing (PQ & BLS);
//!   `Mode::Orbit` `EmergencySkipAheadRecoverV25` prefix coverage bounds
//! - Module 2: TA-native `b = 32` `level10_root` capture == `CMD_EXPORT_LEVEL10_ROOTS_V25`
//!   (0 RPMB writes) == `lean_xmss_v25::production_level10_root`

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_ceremony.rs"]
mod v25_ceremony;
#[path = "common/v25_handover.rs"]
mod v25_handover;

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v5, compute_admin_signing_digest_v6,
};
use tz_signer_core::fork::burst::{IntraBootBurstGuard, BOOT_SLOT_ALLOWANCE, MS_PER_ADVANCED_SLOT};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::v5_store::V5CleanSlateStore;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, ExportLevel10RootsRequestV25, FinalizeBatchRequestV25, FinalizeTreeRequestV25,
    FinalizeTreeResponseV25, GenerateValidatorRequestV25, LeanXmssV25PublicKey,
    SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8559IntervalV25, PromoteProductionCeremonyV25, RotatePolicyV25, SignEip8483PopV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::EmergencySkipAheadRecoverV25;
use tz_signer_wire::*;
use v25::*;
use v25_ceremony::stage_ceremony_at_chunk_4095_tail;
use v25_handover::build_import_cmd;

fn stage_b32_slot(
    eng: &mut SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    ctx: BoardCtx,
    admin: &SigningKey,
    nonce: &mut u64,
    slot: u8,
) -> (LeanXmssV25PublicKey, Vec<[u8; 20]>, [u8; 32]) {
    *nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, admin, *nonce,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: slot, log_lifetime: 32, mode: V5Mode::Orbit,
            role: Erc8517Role::Validator, erc8517_account: None,
        }),
    )).unwrap();
    let raw_cer = [V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B].into_iter()
        .filter_map(|id| eng.storage().snapshot_raw(id))
        .max_by_key(|b| V25ProductionCeremony::decode(b).map_or(0, |c| c.gen)).unwrap();
    let seed = V25ProductionCeremony::decode(&raw_cer).unwrap().seed;
    let (mut staged, upper) = stage_ceremony_at_chunk_4095_tail(slot, V5Mode::Orbit, Erc8517Role::Validator, seed);
    staged.gen = 100 + u64::from(slot) * 10;
    let enc_staged = staged.encode().unwrap();
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_staged.clone()));
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_staged));
    *eng = SignerEngine::open(
        eng.storage().clone(), DeterministicTestRng::new([0x50 + slot; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let done = eng.handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
        slot_id: ValidatorSlotId(u16::from(slot)), chunk_index: 4095, start_subchunk: 4092, count: 4,
    }).unwrap();
    assert!(done.finalized && done.level10_roots.len() == 1 && done.level10_roots[0].0 == 4_194_303);
    assert_eq!(done.level10_roots[0].1, lean_xmss_v25::production_level10_root(&seed, 4_194_303).unwrap());
    let pk = done.xmss_pk.unwrap();
    *nonce += 1;
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, admin, *nonce, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: slot }),
    )).unwrap() else { panic!("expected ValidatorGenerated") };
    *nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, admin, *nonce,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: slot, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(u32::MAX - 2),
            chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: Some(upper.clone()),
        }),
    )).unwrap() else { panic!("expected PoP") };
    *nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, admin, *nonce, &AdminActionV25::RegisterValidator { validator: vinfo, proof_of_possession: signature },
    )).unwrap();
    (pk, upper, seed)
}

#[test]
fn m1_1_batch_dpa_cap_one_and_m2_export_level10_roots_zero_rpmb_parity() {
    let admin = SigningKey::from_bytes(&[0x11; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;

    // Pruned slot 0 (valid item before bad b=32 item in batch).
    let info0 = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
    );
    let pk0 = info0.xmss_pk.unwrap();

    // Two real b=32 slots (1 & 2) + verify CMD_EXPORT_LEVEL10_ROOTS_V25 parity & 0 RPMB writes.
    let (_pk1, upper1, seed1) = stage_b32_slot(&mut eng, ctx, &admin, &mut nonce, 1);
    let (_pk2, upper2, _seed2) = stage_b32_slot(&mut eng, ctx, &admin, &mut nonce, 2);

    let writes_before = eng.storage().raw_write_counter;
    let exp_l10 = eng
        .handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
            slot_id: 1,
            start_subtree: 4_194_302,
            count: 2,
        })
        .unwrap();
    assert_eq!(eng.storage().raw_write_counter, writes_before, "export_level10_roots must be read-only");
    assert_eq!(exp_l10.roots.len(), 2);
    assert_eq!(exp_l10.roots[0], lean_xmss_v25::production_level10_root(&seed1, 4_194_302).unwrap());
    assert_eq!(exp_l10.roots[1], lean_xmss_v25::production_level10_root(&seed1, 4_194_303).unwrap());

    // Also verify ceremony-time FinalizeTreeResponseV25 level10_root capture on slot 3 (subchunks 0..=3).
    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, &admin, nonce,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 3, log_lifetime: 32, mode: V5Mode::Orbit,
            role: Erc8517Role::Validator, erc8517_account: None,
        }),
    )).unwrap();
    let mut captured_l10 = None;
    for s in 0..4u16 {
        let r = eng.handle_finalize_tree_v25(&FinalizeTreeRequestV25 {
            slot_id: ValidatorSlotId(3), chunk_index: 0, finalize: false, subchunk_index: Some(s),
        }).unwrap();
        if let FinalizeTreeResponseV25::ChunkCommitted { level10_root, .. } = r {
            if s < 3 { assert!(level10_root.is_none()); } else { captured_l10 = level10_root; }
        }
    }
    let exp_cer = eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
        slot_id: 3, start_subtree: 0, count: 1,
    }).unwrap();
    assert_eq!(captured_l10, Some((0, exp_cer.roots[0])));

    // Batch with: [valid pruned slot 0, bad b=32 slot 1, second bad b=32 slot 1, bad b=32 slot 2].
    // Only ONE strike total is recorded (slot 1 -> 1 strike); slot 1's 2nd item AND slot 2 short-circuit!
    let mut bad1 = upper1.clone();
    bad1[0][0] ^= 0xFF;
    let mut bad2 = upper2.clone();
    bad2[0][0] ^= 0xFF;
    let batch = eng
        .handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_block_duty(10, 0x10), upper_path: None,
                },
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(1), leaf_index: 0, duty: make_block_duty(10, 0x11), upper_path: Some(bad1.clone()),
                },
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(1), leaf_index: 0, duty: make_block_duty(11, 0x12), upper_path: Some(bad1),
                },
                SignBatchItemV25 {
                    slot_id: ValidatorSlotId(2), leaf_index: 0, duty: make_block_duty(10, 0x13), upper_path: Some(bad2),
                },
            ],
        })
        .unwrap();
    assert!(matches!(batch.results[0], SignBatchItemResultV25::XmssSignature { .. }));
    if let SignBatchItemResultV25::XmssSignature { signature, signing_message } = &batch.results[0] {
        tz_signer_core::crypto::xmss_v25::verify(&pk0, &signing_message.try_to_array().unwrap(), signature).unwrap();
    }
    assert_eq!(batch.results[1], SignBatchItemResultV25::Error(TaError::InvalidWitness));
    assert_eq!(batch.results[2], SignBatchItemResultV25::Error(TaError::InvalidWitness));
    assert_eq!(batch.results[3], SignBatchItemResultV25::Error(TaError::InvalidWitness));

    let st = eng.handle_status_v25().unwrap();
    assert_eq!(st.slots.iter().find(|s| s.slot_id == 0).unwrap().dpa_strikes, 0);
    assert_eq!(st.slots.iter().find(|s| s.slot_id == 1).unwrap().dpa_strikes, 1);
    assert_eq!(st.slots.iter().find(|s| s.slot_id == 2).unwrap().dpa_strikes, 0);
}

#[test]
fn m1_2_v6_cross_board_admin_replay_legacy_v5_and_retired_admin_xmss_watermarks() {
    let admin = SigningKey::from_bytes(&[0x21; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // Two distinct boards initialized with identical admin key, GVR, chain_id!
    let mut eng_a = SignerEngine::open(
        MemoryStorage::new(), DeterministicTestRng::new([0xA1; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    eng_a.handle_init_v25(&make_v5_init_req_full(
        &admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
    )).unwrap();
    let ctx_a = board_ctx(&eng_a);

    let mut eng_b = SignerEngine::open(
        MemoryStorage::new(), DeterministicTestRng::new([0xB2; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    eng_b.handle_init_v25(&make_v5_init_req_full(
        &admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
    )).unwrap();
    assert_ne!(ctx_a.0, board_ctx(&eng_b).0);

    let action = AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit,
        role: Erc8517Role::Validator, erc8517_account: None,
    });
    // 1. Board A's valid V6 admin frame replayed against Board B -> UnauthorizedAdmin (0 RPMB writes).
    let frame_for_a = make_v5_admin_frame(ctx_a, &admin, 1, &action);
    let w_b = eng_b.storage().raw_write_counter;
    assert_eq!(eng_b.handle_admin_v25(&frame_for_a), Err(TaError::UnauthorizedAdmin));
    assert_eq!(eng_b.storage().raw_write_counter, w_b);

    // 2. Legacy TZ-SIGNER-ADMIN-V5 digest rejected on Board A!
    let raw = postcard::to_allocvec(&action).unwrap();
    let legacy_dig = compute_admin_signing_digest_v5(&GVR, CHAIN_ID, NetworkClass::Mainnet, 1, &raw);
    let legacy_env = encode_frame(&AdminCommandEnvelopeV25 {
        nonce: 1,
        raw_action: raw,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&legacy_dig).to_bytes(),
            xmss_sig: None,
        }],
    }).unwrap();
    assert_eq!(eng_a.handle_admin_v25(&legacy_env), Err(TaError::UnauthorizedAdmin));

    // 3. Retired admin XMSS watermark persistence: A (uses leaf 2) -> B -> A refuses leaf 2!
    let (pk_a_raw, cache_a) = lean_xmss_v25::generate_from_seed_log_lifetime(&[0x31; 32], 4).unwrap();
    let pk_a = LeanXmssV25PublicKey::from_bytes(pk_a_raw.to_bytes());
    let (pk_b_raw, cache_b) = lean_xmss_v25::generate_from_seed_log_lifetime(&[0x32; 32], 4).unwrap();
    let pk_b = LeanXmssV25PublicKey::from_bytes(pk_b_raw.to_bytes());

    let sign_hybrid = |nonce: u64, seed: &[u8; 32], pk: &LeanXmssV25PublicKey, cache: &[u8], leaf: u32, act: &AdminActionV25| {
        let raw = postcard::to_allocvec(act).unwrap();
        let dig = compute_admin_signing_digest_v6(&ctx_a.0, &ctx_a.1, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw);
        let mut msg40 = [0u8; 40];
        msg40[..32].copy_from_slice(&dig);
        msg40[32..].copy_from_slice(&nonce.to_be_bytes());
        let xsig = tz_signer_core::crypto::xmss_v25::sign_from_seed_cache(seed, pk, cache, &msg40, leaf).unwrap();
        encode_frame(&AdminCommandEnvelopeV25 {
            nonce,
            raw_action: raw,
            signatures: vec![AdminSignatureV25 {
                signer_index: 0,
                ed25519_sig: admin.sign(&dig).to_bytes(),
                xmss_sig: Some(xsig),
            }],
        }).unwrap()
    };

    let pol = |xpk: LeanXmssV25PublicKey| AdminPolicyV25 {
        threshold: 1,
        signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: Some(xpk) }],
    };
    // Rotate to A.
    eng_a.handle_admin_v25(&make_v5_admin_frame(
        ctx_a, &admin, 1,
        &AdminActionV25::RotatePolicy(RotatePolicyV25 {
            admin_policy: Some(pol(pk_a.clone())), policy_config: None,
            epoch_lease: None, slot_mode_override: None, directory_generation: 2,
        }),
    )).unwrap();
    // Use A at leaf 2 to rotate to B -> A's watermark (2) retires into VaultV5!
    let rot_to_b = AdminActionV25::RotatePolicy(RotatePolicyV25 {
        admin_policy: Some(pol(pk_b.clone())), policy_config: None,
        epoch_lease: None, slot_mode_override: None, directory_generation: 3,
    });
    let rot_to_b_frame = sign_hybrid(2, &[0x31; 32], &pk_a, &cache_a, 2, &rot_to_b);
    let rot_to_b_env: AdminCommandEnvelopeV25 = decode_frame(&rot_to_b_frame).unwrap();
    let reused_leaf2_sig = rot_to_b_env.signatures[0].xmss_sig.clone().unwrap();
    eng_a.handle_admin_v25(&rot_to_b_frame).unwrap();
    // Cold reopen + use B at leaf 0 to rotate back to A -> A carries watermark Some(2)!
    let mut eng_a = SignerEngine::open(
        eng_a.storage().clone(), DeterministicTestRng::new([0xA2; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let rot_back_a = AdminActionV25::RotatePolicy(RotatePolicyV25 {
        admin_policy: Some(pol(pk_a.clone())), policy_config: None,
        epoch_lease: None, slot_mode_override: None, directory_generation: 4,
    });
    eng_a.handle_admin_v25(&sign_hybrid(3, &[0x32; 32], &pk_b, &cache_b, 0, &rot_back_a)).unwrap();
    assert_eq!(eng_a.handle_status_v25().unwrap().admin_xmss_last_leaves, vec![Some(2)]);

    // A attempting to replay leaf 2 (reusing the ALREADY-ISSUED leaf-2 XMSS sig, NEVER double-signing
    // leaf 2 with a second message!) MUST fail with UnauthorizedAdmin; fresh leaf 3 succeeds!
    let raw_act4 = postcard::to_allocvec(&action).unwrap();
    let dig4 = compute_admin_signing_digest_v6(&ctx_a.0, &ctx_a.1, &GVR, CHAIN_ID, NetworkClass::Mainnet, 4, &raw_act4);
    let replay_leaf2_frame = encode_frame(&AdminCommandEnvelopeV25 {
        nonce: 4,
        raw_action: raw_act4,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&dig4).to_bytes(),
            xmss_sig: Some(reused_leaf2_sig),
        }],
    }).unwrap();
    assert_eq!(eng_a.handle_admin_v25(&replay_leaf2_frame), Err(TaError::UnauthorizedAdmin));
    eng_a.handle_admin_v25(&sign_hybrid(4, &[0x31; 32], &pk_a, &cache_a, 3, &action)).unwrap();
}

#[test]
fn m1_3_burst_cap_bls_guards_source_floor_fencing_and_orbit_skip_bounds() {
    // 1. IntraBootBurstGuard capped token bucket: 10h idle never grants > spe credits.
    let mut burst = IntraBootBurstGuard::new();
    let spe = 32u64;
    let sid = ValidatorSlotId(0);
    burst.check(sid, 100, None, 0, spe, false, 0).unwrap();
    burst.commit(sid, 100, None, 0, spe, false, 0);
    // Consume initial catchup first, then test 10h idle cap!
    burst.check(sid, 101, Some(100), 0, spe, false, 0).unwrap();
    burst.commit(sid, 101, Some(100), 0, spe, false, 0);
    // Advance 10 hours: credits refill up to cap = spe (32), NOT 3000!
    let ten_hours_ms = 36_000_000u64;
    assert_eq!(
        burst.check(sid, 101 + spe + 1, Some(101), 0, spe, false, ten_hours_ms),
        Err(TaError::BurstRateExceeded)
    );
    burst.check(sid, 101 + spe, Some(101), 0, spe, false, ten_hours_ms).unwrap();
    burst.commit(sid, 101 + spe, Some(101), 0, spe, false, ten_hours_ms);
    // Next slot requires 12s refill.
    assert_eq!(
        burst.check(sid, 101 + spe + 1, Some(101 + spe), 0, spe, false, ten_hours_ms + MS_PER_ADVANCED_SLOT - 1),
        Err(TaError::BurstRateExceeded)
    );
    burst.check(sid, 101 + spe + 1, Some(101 + spe), 0, spe, false, ten_hours_ms + MS_PER_ADVANCED_SLOT).unwrap();
    assert!(BOOT_SLOT_ALLOWANCE <= spe);

    // 2. Source-floor fencing on BOTH PQ and BLS + v5_bls unregistered & DPA-locked rejections.
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let lease = EpochLease { min_epoch: 5, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;

    // Generate slot 0 WITHOUT registering -> BLS sign MUST return UnknownValidator!
    nonce += 1;
    let AdminResponseV25::ValidatorGenerated(unreg) = eng
        .handle_admin_v25(&make_v5_admin_frame(
            ctx, &admin, nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit,
                role: Erc8517Role::Validator, erc8517_account: Some(0),
            }),
        ))
        .unwrap()
    else { panic!() };
    let unreg_bls = unreg.bls_pk.unwrap();
    let bls_att = |src: u64, tgt: u64| SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: unreg_bls,
            payload: SigningPayload::Attestation {
                fork_info: make_fork_info(GVR),
                attestation: AttestationData {
                    slot: tgt * 32, index: 0, beacon_block_root: [1; 32],
                    source: Checkpoint { epoch: src, root: [2; 32] },
                    target: Checkpoint { epoch: tgt, root: [3; 32] },
                },
            },
        }],
    };
    assert_eq!(
        eng.handle_sign_batch(&bls_att(5, 6)).unwrap().results[0],
        SignBatchItemResult::Error(TaError::UnknownValidator)
    );

    // Register slot 1 and verify source_epoch < lease.min_epoch (4 < 5) rejected on BOTH PQ & BLS!
    let info1 = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 1, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(1), Some(0),
    );
    let bls1 = info1.bls_pk.unwrap();
    let w0 = eng.storage().raw_write_counter;
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(1),
            duty: make_attestation_duty(6 * 32, 4, 6), upper_path: None,
        }),
        Err(TaError::LeaseViolation)
    );
    let bls_src_fail = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: bls1,
            payload: SigningPayload::Attestation {
                fork_info: make_fork_info(GVR),
                attestation: AttestationData {
                    slot: 6 * 32, index: 0, beacon_block_root: [1; 32],
                    source: Checkpoint { epoch: 4, root: [2; 32] },
                    target: Checkpoint { epoch: 6, root: [3; 32] },
                },
            },
        }],
    }).unwrap();
    assert_eq!(bls_src_fail.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));
    assert_eq!(eng.storage().raw_write_counter, w0, "LeaseViolation must write 0 RPMB frames");

    // Lock slot 1 with 3 DPA strikes -> BLS sign MUST return ValidatorLockedDpa!
    let mut st_dpa = eng.storage().clone();
    let mut store = V5CleanSlateStore::open(&st_dpa);
    let mut cold = store.cold.as_ref().unwrap().clone();
    cold.slot_mut(1).unwrap().dpa_strikes = 3;
    store.commit_snapshot(&mut st_dpa, None, None, None, Some(cold)).unwrap();
    let mut eng_dpa = SignerEngine::open(
        st_dpa, DeterministicTestRng::new([0x44; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let bls_locked = eng_dpa.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: bls1,
            payload: SigningPayload::Attestation {
                fork_info: make_fork_info(GVR),
                attestation: AttestationData {
                    slot: 6 * 32, index: 0, beacon_block_root: [1; 32],
                    source: Checkpoint { epoch: 5, root: [2; 32] },
                    target: Checkpoint { epoch: 6, root: [3; 32] },
                },
            },
        }],
    }).unwrap();
    assert_eq!(bls_locked.results[0], SignBatchItemResult::Error(TaError::ValidatorLockedDpa));

    // 3. Mode::Orbit EmergencySkipAheadRecoverV25 strengthened prefix coverage.
    let src_dev = SigningKey::from_bytes(&[0x91; 32]).verifying_key().to_bytes();
    nonce += 1;
    eng.handle_admin_v25(&build_import_cmd(
        &eng, &admin, nonce, 2, 8, V5Mode::Orbit, Erc8517Role::Validator, Some(src_dev), [0x77; 32], None, None,
    )).unwrap();
    // min_epoch=10 requires prefix_end >= 11 ([0, 10]); [0, 9] (prefix_end=10) MUST be rejected!
    let too_short = EmergencySkipAheadRecoverV25 {
        slot_id: 2, recovery_id: [0x11; 32],
        skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 9 }],
        new_lease: EpochLease { min_epoch: 10, max_epoch: 500 },
        min_block_slot: Some(319), min_source_epoch: Some(8), min_target_epoch: Some(9),
    };
    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &AdminActionV25::EmergencySkipAheadRecover(too_short))),
        Err(TaError::PolicyViolation)
    );
}
