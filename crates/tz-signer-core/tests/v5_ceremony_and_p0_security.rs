#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Merged V5 b=32 ceremony signing and P0 security atomicity tests.

#[path = "common/v25.rs"]
mod v25;

mod ceremony_signing {
    use ed25519_dalek::SigningKey;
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
    use super::v25::*;

    #[test]
    fn ceremony_promote_power_loss_idempotency_seed_wipe_u32_max_and_dpa_recovery() {
        let admin = SigningKey::from_bytes(&[0x51; 32]);
        let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
        let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
        let ctx = board_ctx(&eng);
        let slot = 3u8;

        // 1. Start b=32 production ceremony on slot 3 -> 0 B pcache!
        let start_f = make_v5_admin_frame(
            ctx,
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
            ctx,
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
            ctx,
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
        let pop_f = make_v5_admin_frame(
            ctx,
            &admin,
            4,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: slot,
                bls_pk: vinfo.bls_pk.unwrap(),
                pop_leaf: Some(pop_leaf),
                chain_id: CHAIN_ID,
                genesis_validators_root: GVR,
                upper_path: Some(upper_path.clone()),
            }),
        );
        let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } =
            eng.handle_admin_v25(&pop_f).unwrap()
        else {
            panic!("expected Eip8483PopSigned")
        };
        let reg_f = make_v5_admin_frame(
            ctx,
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
            ctx,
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
                signed_blocks: Vec::new(),
                signed_attestations: Vec::new(),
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
            ctx,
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
            ctx,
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
    fn pruned_slot_upper_path_rejected_with_zero_dpa_strikes_and_zero_rpmb_writes() {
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

        // 3 consecutive `upper_path: Some(_)` submissions on a pruned slot MUST fail closed with
        // `InvalidWitness`, 0 DPA strikes, and 0 RPMB writes (no lockout DoS on pruned slots!).
        let writes_before = eng.storage().raw_write_counter;
        let bad_upper = Some(vec![[0xA5; 20]; tz_signer_wire::pq_v25::V25_UPPER_PATH_LEN]);
        for _ in 0..3 {
            assert_eq!(
                eng.handle_sign_v25(&SignV25Request {
                    target: ValidatorTargetV25::Slot(slot),
                    leaf_index: Some(2),
                    duty: exit_duty(1),
                    upper_path: bad_upper.clone(),
                }),
                Err(TaError::InvalidWitness)
            );
            assert_eq!(eng.handle_status_v25().unwrap().slots[0].dpa_strikes, 0);
        }
        assert_eq!(eng.storage().raw_write_counter, writes_before);
        assert_eq!(eng.handle_get_status().unwrap().locked_dpa_count, 0);

        // Immediate valid sign succeeds without ResetDpaLockout and verifies cleanly.
        let ok = eng
            .handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(slot),
                leaf_index: Some(2),
                duty: exit_duty(1),
                upper_path: None,
            })
            .unwrap();
        assert_eq!(ok.leaf_index, 2);
        assert!(tz_signer_core::crypto::xmss_v25::verify(
            &pk,
            &ok.signing_message.try_to_array().unwrap(),
            &ok.signature
        )
        .is_ok());
    }
}

mod p0_security {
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
        BootStateV25, PromoteProductionCeremonyV25, SignEip8483PopV25, SignV25Request,
        StorageFaultV25, ValidatorTargetV25,
    };
    use tz_signer_wire::{encode_frame, EpochLease, NetworkClass, TaError, ValidatorSlotId, VoluntaryExit};
    use super::v25::*;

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
        let _pk = done.xmss_pk.unwrap();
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
                bls_pk: vinfo.bls_pk.unwrap(),
                pop_leaf: Some(0xFFFF_FC00),
                chain_id: CHAIN_ID,
                genesis_validators_root: GVR,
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

        // Mismatched bls_pk for Validator slot is rejected!
        let mut wrong_bls = v_info.bls_pk.unwrap();
        wrong_bls[0] ^= 0xFF;
        assert_eq!(
            eng.handle_admin_v25(&make_v5_admin_frame(
                ctx,
                &admin,
                nonce + 1,
                &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                    slot_id: 0,
                    bls_pk: wrong_bls,
                    pop_leaf: Some(5),
                    chain_id: CHAIN_ID,
                    genesis_validators_root: GVR,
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
            bls_pk: v_info.bls_pk.unwrap(),
            pop_leaf: Some(5),
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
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
}
