#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 48-slot multi-validator capacity, BLS+PQ coexistence on shared 84 B `TZSW\x05B`,
//! `Fixed`/`Orbit` + `RotatePolicyV25`, external `pcache`, `b=17..31` rejection, ERC-8517,
//! and upgraded `CMD_STATUS_V25` telemetry/nonce/leaf tracking.

#[path = "common/v25.rs"]
mod v25;

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::compute_admin_signing_digest_v6;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{pcache_object_id, RawObjectState, V5_OBJ_VAULT_A, V5_OBJ_VAULT_B};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, RotatePolicyV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::*;
use v25::*;

#[test]
fn forty_eight_slots_pcache_outside_vault_and_lifetime_bounds() {
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);

    // Reject b in 17..=31 (CapacityExceeded) and b > 32 (InvalidFrame).
    for (b, expected) in [(17, TaError::CapacityExceeded), (31, TaError::CapacityExceeded), (33, TaError::InvalidFrame)] {
        let f = make_v5_admin_frame(
            ctx,
            &admin,
            1,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 0,
                log_lifetime: b,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: None,
            }),
        );
        assert_eq!(eng.handle_admin_v25(&f), Err(expected));
    }

    // Fill all 48 slots (0..48) using pruned b=2 trees.
    let mut nonce = 0u64;
    for slot in 0..48u8 {
        nonce += 1;
        let f = make_v5_admin_frame(
            ctx,
            &admin,
            nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: slot,
                log_lifetime: 2,
                mode: V5Mode::Orbit,
                role: if slot % 2 == 0 { Erc8517Role::Validator } else { Erc8517Role::Builder },
                erc8517_account: Some(u32::from(slot)),
            }),
        );
        let AdminResponseV25::ValidatorGenerated(info) = eng.handle_admin_v25(&f).unwrap() else {
            panic!("slot {slot}")
        };
        assert_eq!(info.slot_id, ValidatorSlotId(u16::from(slot)));
        // Pruned cache exists ONLY in external tz_signer_v5_pcache_{slot:02} (<= 1.3 KiB).
        let pc = eng.storage().snapshot_raw(&pcache_object_id(slot)).unwrap();
        assert!(!pc.is_empty() && pc.len() <= 1332);
    }

    // Slot 48 rejected with CapacityExceeded; occupied slot 0 rejected with AlreadyInitialized.
    let over = make_v5_admin_frame(
        ctx,
        &admin,
        nonce + 1,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 48,
            log_lifetime: 2,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        }),
    );
    assert_eq!(eng.handle_admin_v25(&over), Err(TaError::CapacityExceeded));

    let dup = make_v5_admin_frame(
        ctx,
        &admin,
        nonce + 1,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0,
            log_lifetime: 2,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        }),
    );
    assert_eq!(eng.handle_admin_v25(&dup), Err(TaError::AlreadyInitialized));

    // Verify Vault_v5 stays compact (~10 KiB max for 48 slots, zero tree_cache!).
    let vault_a = eng.storage().snapshot_raw(V5_OBJ_VAULT_A).map_or(0, |v| v.len());
    let vault_b = eng.storage().snapshot_raw(V5_OBJ_VAULT_B).map_or(0, |v| v.len());
    let max_vault = vault_a.max(vault_b);
    assert!(max_vault > 0 && max_vault <= 11 * 1024, "vault size {max_vault} exceeded ~10 KiB");

    let status = eng.handle_status_v25().unwrap();
    assert_eq!(status.boot_state, BootStateV25::P5Sealed);
    assert_eq!(status.active_slot_count, 48);
    assert_eq!(status.slots.len(), 48);
    assert_eq!(status.v25_admin_nonce, nonce);
    assert!(status.telemetry.unwrap().last_batch_est_rpmb_payload_frames > 0);
}

#[test]
fn bls_and_v5_pq_coexist_natively_on_v5_disk_sharing_84b_watermarks() {
    let admin = SigningKey::from_bytes(&[0x42; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let mut nonce = 0u64;

    // Pure V5 disk: no V4 CMD_INIT; generate Validator slot 0 (gets BOTH BLS12-381 & leanXMSS).
    let info = gen_pop_register_pruned(
        &mut eng,
        &admin,
        &mut nonce,
        0,
        4,
        V5Mode::Orbit,
        Erc8517Role::Validator,
        Some(0),
        Some(0),
    );
    let bls_pk = info.bls_pk.unwrap();
    let xmss_pk = info.xmss_pk.unwrap();
    assert_eq!(eng.handle_get_pubkeys().unwrap().validators[0].bls_pk, Some(bls_pk));

    // 1. Sign BLS block at slot 200, advance clock, and sign attestation (3 -> 7) natively via CMD_SIGN_BATCH.
    let bls_blk = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Bls {
                pubkey: bls_pk,
                payload: SigningPayload::BlockV2 {
                    fork_info: make_fork_info(GVR),
                    version: ForkName::Electra,
                    block: BlockV2Data::Header(BeaconBlockHeader {
                        slot: 200,
                        proposer_index: 0,
                        parent_root: [0; 32],
                        state_root: [0; 32],
                        body_root: [1; 32],
                    }),
                },
            }],
        })
        .unwrap();
    eng.clock().advance_ms(3_000_000);
    let bls_att = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Bls {
                pubkey: bls_pk,
                payload: SigningPayload::Attestation {
                    fork_info: make_fork_info(GVR),
                    attestation: AttestationData {
                        slot: 7 * 32,
                        index: 0,
                        beacon_block_root: [2; 32],
                        source: Checkpoint { epoch: 3, root: [3; 32] },
                        target: Checkpoint { epoch: 7, root: [4; 32] },
                    },
                },
            }],
        })
        .unwrap();
    for res in bls_blk.results.iter().chain(bls_att.results.iter()) {
        match res {
            SignBatchItemResult::BlsSignature { signature, signing_root } => {
                assert!(tz_signer_core::crypto::bls::verify_signing_root(&bls_pk, signing_root, signature));
            }
            other => panic!("expected BLS signature, got {other:?}"),
        }
    }

    // 2. Cold reopen and verify V5 PQ rejects conflicting block (<= 10), double vote (4->7), surround vote (2->8)!
    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x55; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(xmss_pk.clone()),
            leaf_index: Some(1),
            duty: make_block_duty(200, 0x99),
            upper_path: None,
        }),
        Err(TaError::SlashingViolation)
    );
    for (src, tgt) in [(4, 7), (2, 8)] {
        assert_eq!(
            eng.handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: Some(1),
                duty: make_attestation_duty(tgt * 32, src, tgt),
                upper_path: None,
            }),
            Err(TaError::SlashingViolation)
        );
    }

    // 3. Strictly advancing PQ attestation (4->8) succeeds and blocks subsequent BLS double vote (4->8)!
    eng.clock().advance_ms(400_000);
    let pq_ok = eng
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(xmss_pk.clone()),
            leaf_index: None,
            duty: make_attestation_duty(8 * 32, 4, 8),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(pq_ok.leaf_index, 1);
    assert!(tz_signer_core::crypto::xmss_v25::verify(
        &xmss_pk,
        &pq_ok.signing_message.try_to_array().unwrap(),
        &pq_ok.signature
    )
    .is_ok());

    let bls_conflict = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Bls {
                pubkey: bls_pk,
                payload: SigningPayload::Attestation {
                    fork_info: make_fork_info(GVR),
                    attestation: AttestationData {
                        slot: 8 * 32,
                        index: 0,
                        beacon_block_root: [9; 32],
                        source: Checkpoint { epoch: 4, root: [3; 32] },
                        target: Checkpoint { epoch: 8, root: [4; 32] },
                    },
                },
            }],
        })
        .unwrap();
    assert_eq!(bls_conflict.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));
}

#[test]
fn erc8517_uniqueness_cross_chain_isolation_and_rotate_policy_fixed_orbit_and_xmss_floors() {
    let admin = SigningKey::from_bytes(&[0x43; 32]);
    let admin2 = SigningKey::from_bytes(&[0x44; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    // 1. ERC-8517 same-chain collision rejected, different role allowed, cross-chain distinct keys.
    let mut eng1 = init_v5_engine_with(MemoryStorage::new(), &admin, 1, V5Mode::Orbit, lease);
    let ctx1 = board_ctx(&eng1);
    let mut n1 = 0u64;
    let v_chain1 = gen_pop_register_pruned(
        &mut eng1, &admin, &mut n1, 0, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(7), Some(0),
    );
    // Same chain + same role + same account -> PolicyViolation!
    let dup_erc = make_v5_admin_frame(
        ctx1,
        &admin,
        n1 + 1,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 1,
            log_lifetime: 4,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: Some(7),
        }),
    );
    assert_eq!(eng1.handle_admin_v25(&dup_erc), Err(TaError::PolicyViolation));

    // Same chain + different role (Builder) + same account -> distinct key succeeds!
    let b_chain1 = gen_pop_register_pruned(
        &mut eng1, &admin, &mut n1, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(7), Some(0),
    );
    assert_ne!(v_chain1.xmss_pk, b_chain1.xmss_pk);

    // Different chain_id with identical DeterministicTestRng master_seed -> distinct XMSS pubkey!
    let mut eng2 = init_v5_engine_with(MemoryStorage::new(), &admin, 17000, V5Mode::Orbit, lease);
    let f_c2 = make_v5_admin_frame_with_chain(
        board_ctx(&eng2),
        &admin,
        17000,
        1,
        None,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0,
            log_lifetime: 4,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: Some(7),
        }),
    );
    let AdminResponseV25::ValidatorGenerated(v_chain2) = eng2.handle_admin_v25(&f_c2).unwrap() else {
        panic!()
    };
    assert_ne!(v_chain1.xmss_pk, v_chain2.xmss_pk);

    // 2. RotatePolicyV25: Fixed <-> Orbit mode switch preserves burned leaves + admin XMSS leaf floors!
    let (ax_pk_raw, ax_cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&[0x9A; 32], 3).unwrap();
    let ax_pk = LeanXmssV25PublicKey::from_bytes(ax_pk_raw.to_bytes());

    // Sign leaf 1 on slot 0 in Orbit, then rotate slot 0 to Fixed & add PQ admin key.
    let s1 = eng1
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(1),
            duty: make_block_duty(10, 0xAA),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(s1.leaf_index, 1);

    n1 += 1;
    let rot1 = make_v5_admin_frame(
        ctx1,
        &admin,
        n1,
        &AdminActionV25::RotatePolicy(RotatePolicyV25 {
            admin_policy: Some(AdminPolicyV25 {
                threshold: 1,
                signers: vec![AdminKeyV25 {
                    ed25519_pk: admin.verifying_key().to_bytes(),
                    xmss: Some(ax_pk.clone()),
                }],
            }),
            policy_config: None,
            epoch_lease: None,
            slot_mode_override: Some((0, V5Mode::Fixed)),
            directory_generation: 10,
        }),
    );
    assert_eq!(eng1.handle_admin_v25(&rot1).unwrap(), AdminResponseV25::PolicyRotated);

    // In Fixed mode, general leaf 0 and 1 were burned in Orbit -> Exit picks next unused general leaf >= 2 (actually general starts at 0 and 0,1 are closed in ColdV5 -> rejected if general=0 hits closed!).
    // Rotate slot 0 back to Orbit using hybrid PQ admin at leaf 3, and carry admin XMSS key to index 1!
    n1 += 1;
    let rot2_action = AdminActionV25::RotatePolicy(RotatePolicyV25 {
        admin_policy: Some(AdminPolicyV25 {
            threshold: 1,
            signers: vec![
                AdminKeyV25 { ed25519_pk: admin2.verifying_key().to_bytes(), xmss: None },
                AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: Some(ax_pk.clone()) },
            ],
        }),
        policy_config: None,
        epoch_lease: None,
        slot_mode_override: Some((0, V5Mode::Orbit)),
        directory_generation: 11,
    });
    let raw = postcard::to_allocvec(&rot2_action).unwrap();
    let dig = compute_admin_signing_digest_v6(&ctx1.0, &ctx1.1, &GVR, 1, NetworkClass::Mainnet, n1, &raw);
    let mut msg40 = [0u8; 40];
    msg40[..32].copy_from_slice(&dig);
    msg40[32..].copy_from_slice(&n1.to_be_bytes());
    let xsig = tz_signer_core::crypto::xmss_v25::sign_from_seed_cache(&[0x9A; 32], &ax_pk, &ax_cache, &msg40, 3).unwrap();
    let env = AdminCommandEnvelopeV25 {
        nonce: n1,
        raw_action: raw,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&dig).to_bytes(),
            xmss_sig: Some(xsig),
        }],
    };
    assert_eq!(eng1.handle_admin_v25(&encode_frame(&env).unwrap()).unwrap(), AdminResponseV25::PolicyRotated);
    let st = eng1.handle_status_v25().unwrap();
    assert_eq!(st.admin_xmss_last_leaves, vec![None, Some(3)]);
    assert_eq!(st.v25_admin_nonce, n1);

    // Back in Orbit, leaf 0 and 1 remain permanently burned; next leaf is 2!
    let s2 = eng1
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: None,
            duty: make_block_duty(11, 0xBB),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(s2.leaf_index, 2);
    assert_eq!(eng1.storage().raw_state(&pcache_object_id(47)), RawObjectState::Missing);
}
