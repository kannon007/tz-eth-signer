#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 Security Closure & EIP-8483 Suite:
//! - Security Fix #2: `SignEip8483Pop` bad `upper_path` atomically consumes `v25_admin_nonce` +
//!   `admin_xmss_last_leaves` + DPA strike via `Anchor_v5` (replay -> `InvalidAdminNonce`, 0 extra strike!)
//! - EIP-8483: Validator 80 B & Builder 40 B `pq_data`, arbitrary unused `pop_leaf`, burn-before-sign, anti-reuse

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_ceremony.rs"]
mod v25_ceremony;

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::compute_admin_signing_digest_v6;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{
    RawObjectState, V5_OBJ_ANCHOR, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B,
};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminResponseV25, AdminSignatureV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, FinalizeBatchRequestV25, GenerateValidatorRequestV25, LeanXmssV25PublicKey,
    V25ConsensusDuty, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, Eip8483PqDataV25, PromoteProductionCeremonyV25, SignEip8483PopV25, SignV25Request,
    StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::{encode_frame, EpochLease, NetworkClass, TaError, ValidatorSlotId, VoluntaryExit};
use v25::*;
use v25_ceremony::stage_ceremony_at_chunk_4095_tail;

#[test]
fn security_fix_2_pop_bad_upper_path_consumes_admin_nonce_and_xmss_leaf_atomically() {
    let admin = SigningKey::from_bytes(&[0x61; 32]);
    let admin_xmss_seed = [0x62; 32];
    let (ax_pk_raw, ax_cache) =
        lean_xmss_v25::generate_from_seed_log_lifetime(&admin_xmss_seed, 4).unwrap();
    let ax_pk = LeanXmssV25PublicKey::from_bytes(ax_pk_raw.to_bytes());
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x63; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let init_req = make_v5_init_req_full(
        &admin,
        Some((&ax_pk, &admin_xmss_seed, &ax_cache, 0)),
        CHAIN_ID,
        V5Mode::Orbit,
        lease,
        InitStageV25::FullBootstrap,
        None,
    );
    eng.handle_init_v25(&init_req).unwrap();
    let ctx = board_ctx(&eng);
    assert_eq!(eng.handle_status_v25().unwrap().admin_xmss_last_leaves, vec![Some(0)]);

    let sign_hybrid = |nonce: u64, admin_leaf: u32, action: &AdminActionV25| -> Vec<u8> {
        let raw = postcard::to_allocvec(action).unwrap();
        let dig = compute_admin_signing_digest_v6(
            &ctx.0, &ctx.1, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw,
        );
        let mut msg40 = [0u8; 40];
        msg40[..32].copy_from_slice(&dig);
        msg40[32..].copy_from_slice(&nonce.to_be_bytes());
        let xsig = tz_signer_core::crypto::xmss_v25::sign_from_seed_cache(
            &admin_xmss_seed, &ax_pk, &ax_cache, &msg40, admin_leaf,
        )
        .unwrap();
        encode_frame(&AdminCommandEnvelopeV25 {
            nonce,
            raw_action: raw,
            signatures: vec![AdminSignatureV25 {
                signer_index: 0,
                ed25519_sig: admin.sign(&dig).to_bytes(),
                xmss_sig: Some(xsig),
            }],
        })
        .unwrap()
    };

    // Provision a b=32 slot 0 via ceremony tail + promote.
    eng.handle_admin_v25(&sign_hybrid(
        1,
        1,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0,
            log_lifetime: 32,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        }),
    ))
    .unwrap();
    let cer_raw = eng
        .storage()
        .snapshot_raw(V5_OBJ_CEREMONY_A)
        .or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B))
        .unwrap();
    let seed = V25ProductionCeremony::decode(&cer_raw).unwrap().seed;
    let (mut staged, upper_path) =
        stage_ceremony_at_chunk_4095_tail(0, V5Mode::Orbit, Erc8517Role::Validator, seed);
    staged.gen = 50;
    eng.storage_mut()
        .overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(staged.encode().unwrap()));
    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x64; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let done = eng
        .handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
            slot_id: ValidatorSlotId(0),
            chunk_index: 4095,
            start_subchunk: 4092,
            count: 4,
        })
        .unwrap();
    let pk = done.xmss_pk.unwrap();
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng
        .handle_admin_v25(&sign_hybrid(
            2,
            2,
            &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }),
        ))
        .unwrap()
    else {
        panic!()
    };

    // Call SignEip8483Pop at nonce=3, admin_leaf=5 with TAMPERED upper_path!
    let mut bad_upper = upper_path.clone();
    bad_upper[0][0] ^= 0xFF;
    let bad_pop_frame = sign_hybrid(
        3,
        5,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 0,
            role: Erc8517Role::Validator,
            pq_data: make_pq_data(Erc8517Role::Validator, &pk),
            pop_leaf: Some(0xFFFF_FC00),
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
            contract_domain: CONTRACT_DOMAIN,
            bls_pk: vinfo.bls_pk,
            erc8517_account: None,
            upper_path: Some(bad_upper),
        }),
    );
    assert_eq!(eng.handle_admin_v25(&bad_pop_frame), Err(TaError::InvalidWitness));
    let st_after = eng.handle_status_v25().unwrap();
    assert_eq!(st_after.v25_admin_nonce, 3);
    assert_eq!(st_after.admin_xmss_last_leaves, vec![Some(5)]);
    assert_eq!(st_after.slots[0].dpa_strikes, 1);

    // Replaying the IDENTICAL signed admin envelope MUST fail with InvalidAdminNonce and 0 extra strike!
    assert_eq!(eng.handle_admin_v25(&bad_pop_frame), Err(TaError::InvalidAdminNonce));
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, 1);

    // Cold reopen confirms nonce=3, admin_xmss_last_leaves=[Some(5)], and dpa_strikes=1 persisted atomically!
    let reopened = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x65; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let st_re = reopened.handle_status_v25().unwrap();
    assert_eq!(st_re.v25_admin_nonce, 3);
    assert_eq!(st_re.admin_xmss_last_leaves, vec![Some(5)]);
    assert_eq!(st_re.slots[0].dpa_strikes, 1);
}

#[test]
fn eip8483_validator_80b_builder_40b_arbitrary_pop_leaf_burn_before_sign_and_anti_reuse() {
    let admin = SigningKey::from_bytes(&[0x66; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let ctx = board_ctx(&eng);
    let mut nonce = 0u64;

    // 1. Validator slot 0 (80 B pq_data) with arbitrary unused pop_leaf = Some(5).
    nonce += 1;
    let AdminResponseV25::ValidatorGenerated(v_info) = eng
        .handle_admin_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 0,
                log_lifetime: 4,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: Some(1),
            }),
        ))
        .unwrap()
    else {
        panic!()
    };
    let v_pk = v_info.xmss_pk.clone().unwrap();

    // Wrong pq_data length (40 B for Validator) rejected!
    let wrong_len_pq = Eip8483PqDataV25::try_from_slice(Erc8517Role::Builder, v_pk.as_bytes()).unwrap();
    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce + 1,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 0,
                role: Erc8517Role::Validator,
                pq_data: wrong_len_pq,
                pop_leaf: Some(5),
                chain_id: CHAIN_ID,
                genesis_validators_root: GVR,
                contract_domain: CONTRACT_DOMAIN,
                bls_pk: v_info.bls_pk,
                erc8517_account: Some(1),
                upper_path: None,
            }),
        )),
        Err(TaError::PolicyViolation)
    );

    // Fault on Anchor_v5 during SignEip8483Pop aborts BEFORE signing, poisons in-memory F3,
    // and leaves leaf 5 unburned on RPMB; cold reopen recovers intact P5Sealed state!
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
    let pop_v_req = SignEip8483PopV25 {
        slot_id: 0,
        role: Erc8517Role::Validator,
        pq_data: make_pq_data(Erc8517Role::Validator, &v_pk),
        pop_leaf: Some(5),
        chain_id: CHAIN_ID,
        genesis_validators_root: GVR,
        contract_domain: CONTRACT_DOMAIN,
        bls_pk: v_info.bls_pk,
        erc8517_account: Some(1),
        upper_path: None,
    };
    assert_eq!(
        eng.handle_admin_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce + 1,
            &AdminActionV25::SignEip8483Pop(pop_v_req.clone()),
        )),
        Err(TaError::StorageError)
    );
    let st_poisoned = eng.handle_status_v25().unwrap();
    assert_eq!(st_poisoned.boot_state, BootStateV25::F3);
    assert_eq!(st_poisoned.storage_fault, Some(StorageFaultV25::PostSealCorruptOrRollback));
    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x66; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert_eq!(eng.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);

    // Retry succeeds, burns leaf 5 via Anchor_v5, and signs verifiable PoP!
    nonce += 1;
    let AdminResponseV25::Eip8483PopSigned {
        pop_leaf,
        pq_data,
        pop_message,
        signature,
        ..
    } = eng
        .handle_admin_v25(&make_v5_admin_frame(
            ctx,
            &admin,
            nonce,
            &AdminActionV25::SignEip8483Pop(pop_v_req),
        ))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(pop_leaf, 5);
    assert_eq!(pq_data.as_bytes().len(), 80);
    assert!(tz_signer_core::crypto::xmss_v25::verify(
        &v_pk,
        &pop_message.try_to_array().unwrap(),
        &signature
    )
    .is_ok());

    nonce += 1;
    eng.handle_admin_v25(&make_v5_admin_frame(
        ctx,
        &admin,
        nonce,
        &AdminActionV25::RegisterValidator {
            validator: v_info,
            proof_of_possession: signature,
        },
    ))
    .unwrap();

    // Anti-reuse: requesting burned leaf 5 fails; automatic Orbit leaves 0..=4 then skips 5 -> 6!
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0),
            leaf_index: Some(5),
            duty: make_block_duty(1, 0x01),
            upper_path: None,
        }),
        Err(TaError::LeafReuseViolation)
    );
    let mut signed_leaves = Vec::new();
    for s in 1..=6u64 {
        eng.clock().advance_ms(12_000);
        let r = eng
            .handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: None,
                duty: make_block_duty(s, s as u8),
                upper_path: None,
            })
            .unwrap();
        signed_leaves.push(r.leaf_index);
    }
    assert_eq!(signed_leaves, vec![0, 1, 2, 3, 4, 6]);

    // 2. Builder slot 1 (40 B pq_data, bls_pk = None) with automatic pop_leaf = None!
    let b_info = gen_pop_register_pruned(
        &mut eng, &admin, &mut nonce, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(2), None,
    );
    assert!(b_info.bls_pk.is_none());
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1),
            leaf_index: None,
            duty: make_block_duty(1, 0x20),
            upper_path: None,
        }),
        Err(TaError::PolicyViolation)
    );
    let b_sig = eng
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1),
            leaf_index: None,
            duty: V25ConsensusDuty::VoluntaryExit {
                fork_info: make_fork_info(GVR),
                voluntary_exit: VoluntaryExit { epoch: 1, validator_index: 1 },
            },
            upper_path: None,
        })
        .unwrap();
    assert_eq!(b_sig.leaf_index, 1);
}
