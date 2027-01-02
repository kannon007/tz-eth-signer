#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 48-slot multi-validator capacity, BLS+PQ coexistence on shared 84 B `TZSW\x05B`,
//! `Fixed`/`Orbit` + `RotatePolicyV25`, external `pcache`, `b=17..31` rejection, and ERC-8517 tests.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::SigningKey;
use tz_signer_core::ledger::{pcache_object_id, RawObjectState, V5_OBJ_VAULT_A, V5_OBJ_VAULT_B};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{BootStateV25, RotatePolicyV25, SignV25Request, ValidatorTargetV25};
use tz_signer_wire::*;
use tz_test_support::MemoryStorage;
use v25::*;

#[test]
fn forty_eight_slots_pcache_outside_vault_and_lifetime_bounds() {
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let ctx = board_ctx(&eng);
    let mk_gen = |slot, b, role, acc| AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: slot, log_lifetime: b, mode: V5Mode::Orbit, role, erc8517_account: acc,
    });

    for (b, expect) in [(17, TaError::CapacityExceeded), (31, TaError::CapacityExceeded), (33, TaError::InvalidFrame)] {
        assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 1, &mk_gen(0, b, Erc8517Role::Validator, None))), Err(expect));
    }

    let mut nonce = 0u64;
    for slot in 0..48u8 {
        nonce += 1;
        let role = if slot % 2 == 0 { Erc8517Role::Validator } else { Erc8517Role::Builder };
        let AdminResponseV25::ValidatorGenerated(info) = eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &mk_gen(slot, 2, role, Some(u32::from(slot))))).unwrap() else { panic!() };
        assert_eq!(info.slot_id, ValidatorSlotId(u16::from(slot)));
        let pc = eng.storage().snapshot_raw(&pcache_object_id(slot)).unwrap();
        assert!(!pc.is_empty() && pc.len() <= 1332);
    }

    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &mk_gen(48, 2, Erc8517Role::Validator, None))), Err(TaError::CapacityExceeded));
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce + 1, &mk_gen(0, 2, Erc8517Role::Validator, None))), Err(TaError::AlreadyInitialized));

    let max_vault = [V5_OBJ_VAULT_A, V5_OBJ_VAULT_B].into_iter().map(|id| eng.storage().snapshot_raw(id).map_or(0, |v| v.len())).max().unwrap();
    assert!(max_vault > 0 && max_vault <= 11 * 1024);
    let st = eng.handle_status_v25().unwrap();
    assert_eq!((st.boot_state, st.active_slot_count, st.slots.len(), st.v25_admin_nonce), (BootStateV25::P5Sealed, 48, 48, nonce));
    assert!(st.telemetry.unwrap().last_batch_est_rpmb_payload_frames > 0);
}

#[test]
fn bls_and_v5_pq_coexist_natively_on_v5_disk_sharing_84b_watermarks() {
    let admin = SigningKey::from_bytes(&[0x42; 32]);
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, EpochLease { min_epoch: 0, max_epoch: 500 });
    let mut nonce = 0u64;
    let info = gen_pop_register_pruned(&mut eng, &admin, &mut nonce, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0));
    let (bls_pk, xmss_pk) = (info.bls_pk.unwrap(), info.xmss_pk.unwrap());
    assert_eq!(eng.handle_get_pubkeys().unwrap().validators[0].bls_pk, Some(bls_pk));

    let bls_blk = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: bls_pk,
            payload: SigningPayload::BlockV2 {
                fork_info: make_fork_info(GVR), version: ForkName::Electra,
                block: BlockV2Data::Header(BeaconBlockHeader { slot: 200, proposer_index: 0, parent_root: [0; 32], state_root: [0; 32], body_root: [1; 32] }),
            },
        }],
    }).unwrap();
    eng.clock().advance_ms(3_000_000);
    let bls_att = eng.handle_sign_batch(&bls_att_batch(bls_pk, 3, 7, 2)).unwrap();
    for res in bls_blk.results.iter().chain(bls_att.results.iter()) {
        let SignBatchItemResult::BlsSignature { signature, signing_root } = res else { panic!("{res:?}") };
        assert!(tz_signer_core::crypto::bls::verify_signing_root(&bls_pk, signing_root, signature));
    }

    // Cold reopen: V5 PQ rejects conflicting block, double vote, surround vote!
    let mut eng = reopen_eng(eng.storage().clone(), 0x55);
    assert_eq!(eng.handle_sign_v25(&SignV25Request { target: ValidatorTargetV25::Pubkey(xmss_pk.clone()), leaf_index: Some(1), duty: make_block_duty(200, 0x99), upper_path: None }), Err(TaError::SlashingViolation));
    for (src, tgt) in [(4, 7), (2, 8)] {
        assert_eq!(eng.handle_sign_v25(&sign_req(0, Some(1), make_attestation_duty(tgt * 32, src, tgt))), Err(TaError::SlashingViolation));
    }

    // Strictly advancing PQ attestation (4->8) succeeds and blocks subsequent BLS double vote!
    eng.clock().advance_ms(400_000);
    let pq_ok = eng.handle_sign_v25(&SignV25Request { target: ValidatorTargetV25::Pubkey(xmss_pk.clone()), leaf_index: None, duty: make_attestation_duty(8 * 32, 4, 8), upper_path: None }).unwrap();
    assert_eq!(pq_ok.leaf_index, 1);
    tz_signer_core::crypto::xmss_v25::verify(&xmss_pk, &pq_ok.signing_message.try_to_array().unwrap(), &pq_ok.signature).unwrap();
    assert_eq!(eng.handle_sign_batch(&bls_att_batch(bls_pk, 4, 8, 9)).unwrap().results[0], SignBatchItemResult::Error(TaError::SlashingViolation));
}

#[test]
fn erc8517_uniqueness_cross_chain_isolation_and_rotate_policy_fixed_orbit_and_xmss_floors() {
    let (admin, admin2) = (SigningKey::from_bytes(&[0x43; 32]), SigningKey::from_bytes(&[0x44; 32]));
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    let mut eng1 = init_v5_engine_with(MemoryStorage::new(), &admin, 1, V5Mode::Orbit, lease);
    let ctx1 = board_ctx(&eng1);
    let mut n1 = 0u64;
    let v_c1 = gen_pop_register_pruned(&mut eng1, &admin, &mut n1, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(7), Some(0));
    assert_eq!(eng1.handle_admin_v25(&make_v5_admin_frame(ctx1, &admin, n1 + 1, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 1, log_lifetime: 4, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(7),
    }))), Err(TaError::PolicyViolation));
    let b_c1 = gen_pop_register_pruned(&mut eng1, &admin, &mut n1, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(7), Some(0));
    assert_ne!(v_c1.xmss_pk, b_c1.xmss_pk);

    let mut eng2 = init_v5_engine_with(MemoryStorage::new(), &admin, 17000, V5Mode::Orbit, lease);
    let AdminResponseV25::ValidatorGenerated(v_c2) = eng2.handle_admin_v25(&make_v5_admin_frame_with_chain(
        board_ctx(&eng2), &admin, 17000, 1, None,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 { slot_id: 0, log_lifetime: 4, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(7) }),
    )).unwrap() else { panic!() };
    assert_ne!(v_c1.xmss_pk, v_c2.xmss_pk);

    // RotatePolicyV25: Fixed <-> Orbit + hybrid PQ admin leaf floor preservation.
    let (ax_pk_r, ax_cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&[0x9A; 32], 3).unwrap();
    let ax_pk = LeanXmssV25PublicKey::from_bytes(ax_pk_r.to_bytes());
    assert_eq!(eng1.handle_sign_v25(&sign_req(0, Some(1), make_block_duty(10, 0xAA))).unwrap().leaf_index, 1);

    n1 += 1;
    assert_eq!(eng1.handle_admin_v25(&make_v5_admin_frame(ctx1, &admin, n1, &AdminActionV25::RotatePolicy(RotatePolicyV25 {
        admin_policy: Some(AdminPolicyV25 { threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: Some(ax_pk.clone()) }] }),
        policy_config: None, epoch_lease: None, slot_mode_override: Some((0, V5Mode::Fixed)), directory_generation: 10,
    }))).unwrap(), AdminResponseV25::PolicyRotated);

    n1 += 1;
    let rot2 = AdminActionV25::RotatePolicy(RotatePolicyV25 {
        admin_policy: Some(AdminPolicyV25 {
            threshold: 1,
            signers: vec![
                AdminKeyV25 { ed25519_pk: admin2.verifying_key().to_bytes(), xmss: None },
                AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: Some(ax_pk.clone()) },
            ],
        }),
        policy_config: None, epoch_lease: None, slot_mode_override: Some((0, V5Mode::Orbit)), directory_generation: 11,
    });
    assert_eq!(eng1.handle_admin_v25(&sign_hybrid_admin(ctx1, &admin, &[0x9A; 32], &ax_pk, &ax_cache, n1, 3, &rot2)).unwrap(), AdminResponseV25::PolicyRotated);
    let st = eng1.handle_status_v25().unwrap();
    assert_eq!((st.admin_xmss_last_leaves, st.v25_admin_nonce), (vec![None, Some(3)], n1));
    assert_eq!(eng1.handle_sign_v25(&sign_req(0, None, make_block_duty(11, 0xBB))).unwrap().leaf_index, 2);
    assert_eq!(eng1.storage().raw_state(&pcache_object_id(47)), RawObjectState::Missing);
}
