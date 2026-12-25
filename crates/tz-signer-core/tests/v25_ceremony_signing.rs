#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! V5 `b = 32` streaming production ceremony tests:
//! - 0 B `pcache`, constant-size `O(log N)` frontier (`<= 580 B`)
//! - Security Fix #1: `PromoteProductionCeremony` power-loss idempotency & seed wipe on A/B sides
//! - `u32::MAX` leaf boundary signing + exhaustion `LeafReuseViolation`
//! - 3-strike DPA lockout -> 4th good witness -> `ValidatorLockedDpa` -> `ResetDpaLockout` -> `DisableValidator`

#[path = "common/v25.rs"]
mod v25;
#[path = "common/v25_ceremony.rs"]
mod v25_ceremony;

use ed25519_dalek::SigningKey;
use v25_ceremony::stage_ceremony_at_chunk_4095_tail;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{
    pcache_object_id, RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B,
};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, FinalizeBatchRequestV25, FinalizeTreeRequestV25, GenerateValidatorRequestV25,
    SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25, V25ConsensusDuty, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    DisableValidatorV25, PromoteProductionCeremonyV25, ResetDpaLockoutV25, SignEip8483PopV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::{EpochLease, TaError, ValidatorSlotId, VoluntaryExit};
use v25::*;

#[test]
fn ceremony_promote_power_loss_idempotency_seed_wipe_u32_max_and_dpa_recovery() {
    let admin = SigningKey::from_bytes(&[0x51; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let slot = 3u8;

    // 1. Start b=32 production ceremony on slot 3 -> 0 B pcache!
    let start_f = make_v5_admin_frame(
        &admin,
        1,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: slot,
            log_lifetime: 32,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
        }),
    );
    assert_eq!(
        eng.handle_admin_v25(&start_f).unwrap(),
        AdminResponseV25::CeremonyInitialized { slot_id: slot }
    );
    assert_eq!(eng.storage().raw_state(&pcache_object_id(slot)), RawObjectState::Missing);

    // Subchunk progress + reject whole-chunk while next_subchunk != 0.
    eng.handle_finalize_tree_v25(&FinalizeTreeRequestV25 {
        slot_id: ValidatorSlotId(u16::from(slot)),
        chunk_index: 0,
        finalize: false,
        subchunk_index: Some(0),
    })
    .unwrap();
    assert_eq!(
        eng.handle_finalize_tree_v25(&FinalizeTreeRequestV25 {
            slot_id: ValidatorSlotId(u16::from(slot)),
            chunk_index: 0,
            finalize: false,
            subchunk_index: None,
        }),
        Err(TaError::CursorMismatch)
    );

    // 2. Stage ceremony at chunk 4095 tail (subchunk 4092) and finalize terminal batch (count=4).
    let raw_cer = eng
        .storage()
        .snapshot_raw(V5_OBJ_CEREMONY_A)
        .or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B))
        .unwrap();
    let seed = V25ProductionCeremony::decode(&raw_cer).unwrap().seed;
    let (mut staged, upper_path) =
        stage_ceremony_at_chunk_4095_tail(slot, V5Mode::Orbit, Erc8517Role::Validator, seed);
    staged.gen = 100;
    eng.storage_mut()
        .overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(staged.encode().unwrap()));

    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x52; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let done = eng
        .handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
            slot_id: ValidatorSlotId(u16::from(slot)),
            chunk_index: 4095,
            start_subchunk: 4092,
            count: 4,
        })
        .unwrap();
    assert!(done.finalized);
    assert_eq!(done.committed, 4);
    let pk = done.xmss_pk.unwrap();

    // 3. Security Fix #1: Power-loss during PromoteProductionCeremony AFTER Anchor_v5 commits
    //    and BEFORE Ceremony_v5.seed wipe completes!
    eng.storage_mut().fail_next_raw_write = Some(V5_OBJ_CEREMONY_A.to_vec());
    let prom_n2 = make_v5_admin_frame(
        &admin,
        2,
        &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: slot }),
    );
    assert_eq!(eng.handle_admin_v25(&prom_n2), Err(TaError::StorageError));

    // Cold reopen: slot is already in Vault/SDir, ceremony still has unwiped seed!
    // Retrying PromoteProductionCeremony at nonce 3 MUST succeed idempotently (NEVER AlreadyInitialized!)
    // and wipe Ceremony_v5.seed on BOTH ceremony_a and ceremony_b!
    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x53; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let prom_n3 = make_v5_admin_frame(
        &admin,
        3,
        &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: slot }),
    );
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&prom_n3).unwrap() else {
        panic!("expected idempotent ValidatorGenerated")
    };
    assert_eq!(vinfo.xmss_pk.as_ref(), Some(&pk));
    assert_eq!(eng.storage().raw_state(&pcache_object_id(slot)), RawObjectState::Missing);

    for cer_id in [V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B] {
        let wiped = V25ProductionCeremony::decode(&eng.storage().snapshot_raw(cer_id).unwrap()).unwrap();
        assert!(wiped.promoted);
        assert_eq!(wiped.seed, [0u8; 32], "ceremony seed must be wiped on both A/B sides");
    }

    // 4. Sign EIP-8483 PoP at leaf u32::MAX - 2 and register slot 3.
    let pop_leaf = u32::MAX - 2;
    let pq_data = make_pq_data(Erc8517Role::Validator, &pk);
    let pop_f = make_v5_admin_frame(
        &admin,
        4,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: slot,
            role: Erc8517Role::Validator,
            pq_data,
            pop_leaf: Some(pop_leaf),
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
            contract_domain: CONTRACT_DOMAIN,
            bls_pk: vinfo.bls_pk,
            erc8517_account: None,
            upper_path: Some(upper_path.clone()),
        }),
    );
    let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } =
        eng.handle_admin_v25(&pop_f).unwrap()
    else {
        panic!("expected Eip8483PopSigned")
    };
    let reg_f = make_v5_admin_frame(
        &admin,
        5,
        &AdminActionV25::RegisterValidator {
            validator: vinfo,
            proof_of_possession: pop_sig,
        },
    );
    assert_eq!(
        eng.handle_admin_v25(&reg_f).unwrap(),
        AdminResponseV25::ValidatorRegistered { slot_id: slot, pop_leaf }
    );

    // Import [0, u32::MAX - 2] via EIP-8559 so Orbit next advances directly to u32::MAX - 1!
    let imp_f = make_v5_admin_frame(
        &admin,
        6,
        &AdminActionV25::Eip8559Import(tz_signer_wire::pq_v25_ext::Eip8559ImportRequestV25 {
            format_version: 6,
            slot_id: slot,
            genesis_validators_root: GVR,
            xmss_pk: pk.clone(),
            closed_intervals: vec![tz_signer_wire::pq_v25_ext::Eip8559IntervalV25 {
                first: 0,
                last: u32::MAX - 2,
            }],
            highest_block_slot: None,
            highest_source_epoch: None,
            highest_target_epoch: None,
            source_revocation_receipt: None,
            transfer_id: [0xAB; 32],
            frozen: false,
            source_init_id: None,
            source_anchor_gen: None,
            source_manifest_hash: None,
            source_device_pk: None,
            handover_attestation_sig: None,
            require_verified_tombstone: false,
            target_nonce: None,
        }),
    );
    eng.handle_admin_v25(&imp_f).unwrap();

    // 5. 3-strike DPA lockout on tampered upper_path -> 4th GOOD witness rejected with ValidatorLockedDpa!
    let mut bad_path = upper_path.clone();
    bad_path[0][0] ^= 0xFF;
    for expected_strike in 1..=3u8 {
        assert_eq!(
            eng.handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(slot),
                leaf_index: Some(u32::MAX - 1),
                duty: make_block_duty(10, 0x11),
                upper_path: Some(bad_path.clone()),
            }),
            Err(TaError::InvalidWitness)
        );
        let st = eng.handle_status_v25().unwrap();
        assert_eq!(st.slots[0].dpa_strikes, expected_strike);
    }

    // Reopen cold: DPA lockout MUST persist across reboot and reject good witness!
    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x54; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(pk.clone()),
            leaf_index: Some(u32::MAX - 1),
            duty: make_block_duty(10, 0x11),
            upper_path: Some(upper_path.clone()),
        }),
        Err(TaError::ValidatorLockedDpa)
    );

    // ResetDpaLockout clears strikes atomically.
    let reset_f = make_v5_admin_frame(
        &admin,
        7,
        &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: slot }),
    );
    assert_eq!(
        eng.handle_admin_v25(&reset_f).unwrap(),
        AdminResponseV25::DpaLockoutReset { slot_id: slot }
    );

    // 6. Sign u32::MAX - 1 and u32::MAX cleanly, then confirm exhaustion returns LeafReuseViolation!
    for (leaf, blk_slot) in [(u32::MAX - 1, 10u64), (u32::MAX, 11u64)] {
        let resp = eng
            .handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(slot),
                leaf_index: Some(leaf),
                duty: make_block_duty(blk_slot, 0x77),
                upper_path: Some(upper_path.clone()),
            })
            .unwrap();
        assert_eq!(resp.leaf_index, leaf);
        assert_eq!(resp.signature.try_leaf_index_be().unwrap(), leaf);
        assert!(tz_signer_core::crypto::xmss_v25::verify(
            &pk,
            &resp.signing_message.try_to_array().unwrap(),
            &resp.signature
        )
        .is_ok());
    }
    let exhausted = eng
        .handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![SignBatchItemV25 {
                slot_id: ValidatorSlotId(u16::from(slot)),
                leaf_index: u32::MAX,
                duty: make_block_duty(12, 0x78),
                upper_path: Some(upper_path.clone()),
            }],
        })
        .unwrap();
    assert_eq!(exhausted.results[0], SignBatchItemResultV25::Error(TaError::LeafReuseViolation));

    // DisableValidator tombstones slot permanently.
    let dis_f = make_v5_admin_frame(
        &admin,
        8,
        &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: slot }),
    );
    assert_eq!(
        eng.handle_admin_v25(&dis_f).unwrap(),
        AdminResponseV25::ValidatorDisabled { slot_id: slot }
    );
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot),
            leaf_index: None,
            duty: make_block_duty(13, 0x79),
            upper_path: Some(upper_path),
        }),
        Err(TaError::ValidatorDisabled)
    );
}

#[test]
fn pruned_slot_3strike_dpa_lockout_persists_and_recovers_via_reset() {
    let admin = SigningKey::from_bytes(&[0x59; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
    let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
    let mut nonce = 0u64;
    let slot = 1u8;

    let info = gen_pop_register_pruned(
        &mut eng,
        &admin,
        &mut nonce,
        slot,
        4,
        V5Mode::Orbit,
        Erc8517Role::Builder,
        Some(1),
        None,
    );
    let pk = info.xmss_pk.unwrap();

    let exit_duty = |epoch: u64| V25ConsensusDuty::VoluntaryExit {
        fork_info: make_fork_info(GVR),
        voluntary_exit: VoluntaryExit { epoch, validator_index: 1 },
    };

    // Legitimate pruned Builder signing (VoluntaryExit, upper_path: None) succeeds with 0 strikes.
    let s1 = eng
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot),
            leaf_index: Some(1),
            duty: exit_duty(1),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(s1.leaf_index, 1);
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, 0);

    // 3 consecutive explicit invalid `upper_path` submissions record strikes 1 -> 2 -> 3.
    let bad_upper = Some(vec![[0xA5; 20]; tz_signer_wire::pq_v25::V25_UPPER_PATH_LEN]);
    for expected in 1..=3u8 {
        assert_eq!(
            eng.handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(slot),
                leaf_index: Some(2),
                duty: exit_duty(1),
                upper_path: bad_upper.clone(),
            }),
            Err(TaError::InvalidWitness)
        );
        assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, expected);
    }

    // Cold reopen confirms DPA lockout persists via Anchor_v5 and rejects 4th valid call.
    let mut eng = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x5A; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, 3);
    assert_eq!(eng.handle_get_status().unwrap().locked_dpa_count, 1);
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot),
            leaf_index: Some(2),
            duty: exit_duty(1),
            upper_path: None,
        }),
        Err(TaError::ValidatorLockedDpa)
    );

    // ResetDpaLockout clears strikes and allows 5th valid sign to succeed & verify.
    nonce += 1;
    let reset_f = make_v5_admin_frame(
        &admin,
        nonce,
        &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: slot }),
    );
    assert_eq!(
        eng.handle_admin_v25(&reset_f).unwrap(),
        AdminResponseV25::DpaLockoutReset { slot_id: slot }
    );
    assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, 0);
    assert_eq!(eng.handle_get_status().unwrap().locked_dpa_count, 0);

    let recovered = eng
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot),
            leaf_index: Some(2),
            duty: exit_duty(1),
            upper_path: None,
        })
        .unwrap();
    assert_eq!(recovered.leaf_index, 2);
    assert!(tz_signer_core::crypto::xmss_v25::verify(
        &pk,
        &recovered.signing_message.try_to_array().unwrap(),
        &recovered.signature
    )
    .is_ok());
}
