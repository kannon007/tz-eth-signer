//! V5 QEMU acceptance Boot 1, F4 refusal, Boot 2 cold-reboot, and Boot 3 revoked phases.

mod boot1 {
    use std::fs;

    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
    use tz_signer_wire::pq_v25::{
        Erc8517Role, ExportLevel10RootsRequestV25, FinalizeBatchRequestV25, FinalizeTreeResponseV25,
        GenerateValidatorRequestV25, SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25,
        V5Mode, V25_UPPER_PATH_LEN,
    };
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, DisableValidatorV25, PromoteProductionCeremonyV25, ResetDpaLockoutV25,
        RotatePolicyV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
    };
    use tz_signer_wire::*;

    use crate::att_data;
    use crate::tee::{admin_keys, make_fork_info, TeeClient};
    use crate::v25_accept::{make_v4_init_req, sign_and_verify_bls_block};
    use crate::v25_accept_v5_common::{
        make_att_duty, make_blk_duty, make_exit_duty, make_hybrid_admin_env_v25,
        make_hybrid_init_v25_req, make_replayed_xmss_admin_env_v25, provision_pruned_slot,
        record_accepted_leaves, verify_pruned_zero_dpa_strike, verify_v25_sig, AdminSigLedger,
        V5AcceptState,
    };
    use crate::v25_accept_v5_ledger::{
        assert_phase_ledger, make_board_a_admins, make_f4_probe_admins, merge_into_global_ledger,
        EXPECTED_BOOT1_SIGS, EXPECTED_F4_PROBE_SIGS,
    };
    use crate::v25_harness::hex_prefixed;

    /// Phase 3a: Boot V5-unlocked TA against an existing V4 RPMB image from Phase 1 and confirm F4
    /// hard stop (`BootStateV25::F4`, `StorageFaultV25::MixedLegacyV4`, all init/admin/sign refused).
    pub fn run_v5_f4_refuse_v4_disk(state_path: &str) {
        let mut tee = TeeClient::open();
        let st = tee.status_v25().expect("CMD_STATUS_V25 must report F4 state");
        assert_eq!(st.boot_state, BootStateV25::F4);
        assert_eq!(st.storage_fault, Some(StorageFaultV25::MixedLegacyV4));

        let mut admins = make_f4_probe_admins();
        let mut probe_ledger = AdminSigLedger::default();
        let init_req = make_hybrid_init_v25_req(
            &mut admins, &[0, 1], V5Mode::Orbit, 20, InitStageV25::FullBootstrap, None, true, &mut probe_ledger,
        );
        assert_eq!(tee.init_v25(&init_req), Err(TaError::StorageError));
        assert_eq!(tee.get_pubkeys_v25(), Err(TaError::StorageError));
        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0), leaf_index: Some(0),
                duty: make_blk_duty(10, 0x01), upper_path: None,
            }),
            Err(TaError::StorageError)
        );
        let dummy_admin = make_hybrid_admin_env_v25(
            &[0x11; 32], &[0x22; 32], &mut admins, &[0, 1], 1, &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }), &mut probe_ledger,
        );
        assert_eq!(tee.admin_v25(&dummy_admin), Err(TaError::StorageError));

        let verified_probe_sigs =
            assert_phase_ledger(&probe_ledger, "v5-f4-refuse-v4-disk", EXPECTED_F4_PROBE_SIGS);
        merge_into_global_ledger(state_path, "v5-f4-refuse-v4-disk", &probe_ledger);
        let payload = serde_json::json!({
            "phase": "v5-f4-refuse-v4-disk",
            "boot_state": format!("{:?}", st.boot_state),
            "storage_fault": format!("{:?}", st.storage_fault),
            "expected_unique_admin_xmss_signatures": EXPECTED_F4_PROBE_SIGS,
            "verified_unique_admin_xmss_signatures": verified_probe_sigs,
            "init_admin_pubkeys_sign_refused_with_storage_error": true
        });
        fs::write(state_path, serde_json::to_vec(&payload).unwrap()).expect("write f4 state");
        println!("{payload}");
    }

    pub fn run_v5_boot1(state_path: &str) {
        let mut tee = TeeClient::open();

        // 1. Fresh B0 disk check + verify legacy V4 CMD_INIT is refused with InvalidScheme.
        let st0 = tee.status_v25().expect("B0 CMD_STATUS_V25");
        assert_eq!(st0.boot_state, BootStateV25::B0);
        assert_eq!(st0.storage_fault, None);
        let v4_admins = admin_keys();
        assert_eq!(
            tee.call::<_, InitResponse>(CMD_INIT, &make_v4_init_req(&v4_admins, 20), 4096),
            Err(TaError::InvalidScheme)
        );

        // 2. Clean-slate stepwise BootSeal S1..S5 with 2-of-3 hybrid PQ (Ed25519 + leanXMSS v0.25).
        let mut admins = make_board_a_admins();
        let mut sig_ledger = AdminSigLedger::default();
        let quorum = [0usize, 1usize];
        let stages = [
            (InitStageV25::S1Preparing, BootStateV25::P1),
            (InitStageV25::S2Vault, BootStateV25::P2),
            (InitStageV25::S3Directory, BootStateV25::P3SwmPending),
            (InitStageV25::S4SwmAndCold, BootStateV25::P4BootSealBPending),
            (InitStageV25::S5SealAndAnchor, BootStateV25::P5Sealed),
        ];
        let mut expected_init_id = None;
        let mut init_leaf0_sig = None;
        for (idx, (stage, expected_bs)) in stages.into_iter().enumerate() {
            let is_last = idx == stages.len() - 1;
            let req = make_hybrid_init_v25_req(
                &mut admins, &quorum, V5Mode::Orbit, 20, stage, expected_init_id, is_last, &mut sig_ledger,
            );
            if is_last {
                init_leaf0_sig = req.admin_signatures[0].xmss_sig.clone();
            }
            let resp = tee.init_v25(&req).expect("stepwise CMD_INIT_V25");
            assert_eq!(resp.boot_state, expected_bs);
            expected_init_id = Some(resp.init_id);
        }
        let dup_init = make_hybrid_init_v25_req(
            &mut admins, &quorum, V5Mode::Orbit, 20, InitStageV25::FullBootstrap, expected_init_id, true, &mut sig_ledger,
        );
        assert_eq!(tee.init_v25(&dup_init), Err(TaError::AlreadyInitialized));

        let mut last_accepted_leaves = vec![Some(0), Some(0), None];
        let st_sealed = tee.status_v25().expect("post-seal CMD_STATUS_V25");
        assert_eq!(st_sealed.boot_state, BootStateV25::P5Sealed);
        assert_eq!(st_sealed.v25_admin_nonce, 0);
        assert_eq!(st_sealed.admin_xmss_last_leaves, last_accepted_leaves);
        let dev_pk_a = st_sealed.device_attest_pk.expect("Board A device_attest_pk");
        let init_id_a = st_sealed.init_id.expect("Board A init_id");
        assert_ne!(dev_pk_a, [0u8; 32]);
        assert_ne!(st_sealed.import_x25519_pk.expect("Board A import_x25519_pk"), [0u8; 32]);

        // 3. Reject admin XMSS leaf replay (leaf 0 <= last 0, reusing init sig — 0 leaf reuse!) & b in 17..=31.
        let replay_env = make_replayed_xmss_admin_env_v25(
            &dev_pk_a, &init_id_a, &mut admins, 0, init_leaf0_sig.expect("init leaf 0 sig"), 1, 1,
            &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }), &mut sig_ledger,
        );
        assert_eq!(tee.admin_v25(&replay_env), Err(TaError::UnauthorizedAdmin));
        for bad_b in [17u8, 31u8] {
            let bad_env = make_hybrid_admin_env_v25(
                &dev_pk_a, &init_id_a, &mut admins, &quorum, 1,
                &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                    slot_id: 0, log_lifetime: bad_b, mode: V5Mode::Orbit,
                    role: Erc8517Role::Validator, erc8517_account: None,
                }),
                &mut sig_ledger,
            );
            assert_eq!(tee.admin_v25(&bad_env), Err(TaError::CapacityExceeded));
        }

        // 4. Slot 0: pruned Validator (b=6, Mode::Orbit, ERC-8517 account 0, explicit pop_leaf=3).
        let mut nonce = 0u64;
        let info0 = provision_pruned_slot(
            &mut tee, &dev_pk_a, &init_id_a, &mut admins, &quorum, &mut nonce, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(3), &mut sig_ledger,
        );
        record_accepted_leaves(&mut last_accepted_leaves, &admins, &quorum);
        let bls_pk0 = info0.bls_pk.expect("Slot 0 BLS pk");
        let xmss_pk0 = info0.xmss_pk.clone().expect("Slot 0 XMSS pk");

        let col_env = make_hybrid_admin_env_v25(
            &dev_pk_a,
            &init_id_a,
            &mut admins,
            &quorum,
            nonce + 1,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 5,
                log_lifetime: 4,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: Some(0),
            }),
            &mut sig_ledger,
        );
        assert_eq!(tee.admin_v25(&col_env), Err(TaError::PolicyViolation));

        // Native BLS + V5 PQ coexistence on Slot 0 sharing 84 B TZSW\x05B watermarks.
        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: Some(3),
                duty: make_blk_duty(224, 0x01),
                upper_path: None,
            }),
            Err(TaError::LeafReuseViolation)
        );
        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: Some(0),
                duty: make_blk_duty(21 * 32, 0x02),
                upper_path: None,
            }),
            Err(TaError::LeaseViolation)
        );
        let att0 = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Pubkey(xmss_pk0.clone()),
                leaf_index: Some(0),
                duty: make_att_duty(7 * 32, 3, 7, 0xaa),
                upper_path: None,
            })
            .expect("Slot 0 PQ attestation leaf 0");
        verify_v25_sig(&xmss_pk0, 0, &att0.signature, &att0.signing_message);

        sign_and_verify_bls_block(&mut tee, bls_pk0, 225, 0xdd);
        let cross_bls: SignBatchResponse = tee
            .call(
                CMD_SIGN_BATCH,
                &SignBatchRequest {
                    items: vec![SignBatchItem::Bls {
                        pubkey: bls_pk0,
                        payload: SigningPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: att_data(7 * 32, 4, 7, 0x99),
                        },
                    }],
                },
                16 * 1024,
            )
            .expect("BLS double-vote against PQ");
        assert_eq!(cross_bls.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));

        let guards = tee
            .sign_v25(&SignBatchRequestV25 {
                items: vec![
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_blk_duty(225, 0xee), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_att_duty(8 * 32, 2, 8, 0xcc), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_blk_duty(544, 0xef), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: u32::MAX, duty: make_blk_duty(226, 0xf0), upper_path: None },
                    SignBatchItemV25 {
                        slot_id: ValidatorSlotId(0),
                        leaf_index: 1,
                        duty: make_blk_duty(226, 0xf1),
                        upper_path: Some(vec![[0u8; 20]; V25_UPPER_PATH_LEN]),
                    },
                ],
            })
            .expect("Slot 0 guard checks");
        assert_eq!(guards.results[0], SignBatchItemResultV25::Error(TaError::SlashingViolation));
        assert_eq!(guards.results[1], SignBatchItemResultV25::Error(TaError::SlashingViolation));
        assert_eq!(guards.results[2], SignBatchItemResultV25::Error(TaError::BurstRateExceeded));
        assert_eq!(guards.results[3], SignBatchItemResultV25::Error(TaError::LeafReuseViolation));
        assert_eq!(guards.results[4], SignBatchItemResultV25::Error(TaError::InvalidWitness));

        // 5. Slot 1: pruned Builder (b=4, Mode::Orbit, ERC-8517 account 1, 40B PoP, duty isolation,
        //    VoluntaryExit signing + 3-strike DPA lockout/recovery, Rotate, Disable).
        let info1 = provision_pruned_slot(
            &mut tee, &dev_pk_a, &init_id_a, &mut admins, &quorum, &mut nonce, 1, 4, V5Mode::Orbit, Erc8517Role::Builder, Some(1), None, &mut sig_ledger,
        );
        record_accepted_leaves(&mut last_accepted_leaves, &admins, &quorum);
        assert!(info1.bls_pk.is_none());
        let xmss_pk1 = info1.xmss_pk.clone().expect("Slot 1 XMSS pk");
        for forbidden_duty in [make_blk_duty(10, 0x51), make_att_duty(32, 0, 1, 0x52)] {
            assert_eq!(
                tee.sign_single_v25(&SignV25Request {
                    target: ValidatorTargetV25::Slot(1),
                    leaf_index: Some(1),
                    duty: forbidden_duty,
                    upper_path: None,
                }),
                Err(TaError::PolicyViolation)
            );
        }
        let st_b1_pre = tee.status_v25().expect("Builder pre-exit status");
        assert_eq!(st_b1_pre.slots.iter().find(|s| s.slot_id == 1).unwrap().next_leaf, 1);

        let b1 = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(1),
                leaf_index: Some(1),
                duty: make_exit_duty(1, 1),
                upper_path: None,
            })
            .expect("Slot 1 Builder VoluntaryExit sign");
        verify_v25_sig(&xmss_pk1, 1, &b1.signature, &b1.signing_message);

        // Module 1.1: pruned slot rejects explicit upper_path with 0 DPA strikes (no lockout DoS)!
        verify_pruned_zero_dpa_strike(&mut tee, 1, &xmss_pk1, 2, make_exit_duty(1, 2));

        nonce += 1;
        let rot_env = make_hybrid_admin_env_v25(
            &dev_pk_a,
            &init_id_a,
            &mut admins,
            &quorum,
            nonce,
            &AdminActionV25::RotatePolicy(RotatePolicyV25 {
                admin_policy: None,
                policy_config: None,
                epoch_lease: None,
                slot_mode_override: Some((1, V5Mode::Fixed)),
                directory_generation: 20,
            }),
            &mut sig_ledger,
        );
        assert_eq!(tee.admin_v25(&rot_env).expect("RotatePolicyV25"), AdminResponseV25::PolicyRotated);
        record_accepted_leaves(&mut last_accepted_leaves, &admins, &quorum);

        nonce += 1;
        let dis_env = make_hybrid_admin_env_v25(
            &dev_pk_a,
            &init_id_a,
            &mut admins,
            &quorum,
            nonce,
            &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 1 }),
            &mut sig_ledger,
        );
        assert_eq!(tee.admin_v25(&dis_env).expect("DisableValidator"), AdminResponseV25::ValidatorDisabled { slot_id: 1 });
        record_accepted_leaves(&mut last_accepted_leaves, &admins, &quorum);
        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(1),
                leaf_index: None,
                duty: make_exit_duty(3, 1),
                upper_path: None,
            }),
            Err(TaError::ValidatorDisabled)
        );

        // 6. Slot 2: pruned Validator (b=4, Mode::Fixed, ERC-8517 account 2, explicit pop_leaf=2, Fixed Exit).
        let info2 = provision_pruned_slot(
            &mut tee, &dev_pk_a, &init_id_a, &mut admins, &quorum, &mut nonce, 2, 4, V5Mode::Fixed, Erc8517Role::Validator, Some(2), Some(2), &mut sig_ledger,
        );
        record_accepted_leaves(&mut last_accepted_leaves, &admins, &quorum);
        let xmss_pk2 = info2.xmss_pk.clone().expect("Slot 2 XMSS pk");
        let fixed_sig = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(2),
                leaf_index: Some(0),
                duty: make_exit_duty(2, 2),
                upper_path: None,
            })
            .expect("Slot 2 Mode::Fixed VoluntaryExit leaf 0");
        verify_v25_sig(&xmss_pk2, 0, &fixed_sig.signature, &fixed_sig.signing_message);
        assert!(matches!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(2),
                leaf_index: Some(0),
                duty: make_exit_duty(3, 2),
                upper_path: None,
            }),
            Err(TaError::CursorMismatch | TaError::LeafReuseViolation)
        ));

        // 7. Slot 3: real b=32 (2^32) streaming ceremony + subchunk/batch commit (subchunks 0..=3 ->
        //    complete level-10 subtree 0) + CMD_EXPORT_LEVEL10_ROOTS_V25 parity + premature promote refusal.
        let cer_slot = 3u8;
        nonce += 1;
        let cer_env = make_hybrid_admin_env_v25(
            &dev_pk_a,
            &init_id_a,
            &mut admins,
            &quorum,
            nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: cer_slot,
                log_lifetime: 32,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: Some(3),
            }),
            &mut sig_ledger,
        );
        assert_eq!(
            tee.generate_validator_v25_cmd(&cer_env).expect("start b=32 ceremony"),
            AdminResponseV25::CeremonyInitialized { slot_id: cer_slot }
        );
        record_accepted_leaves(&mut last_accepted_leaves, &admins, &quorum);
        let sub0 = tee
            .commit_v25_production_subchunk(ValidatorSlotId(u16::from(cer_slot)), 0, 0)
            .expect("CMD_FINALIZE_TREE_V25 subchunk 0");
        assert!(matches!(
            sub0,
            FinalizeTreeResponseV25::ChunkCommitted {
                next_chunk: 0, next_subchunk: 1, finalized: false, xmss_pk: None, level10_root: None, ..
            }
        ));
        let batch = tee
            .finalize_batch_v25(&FinalizeBatchRequestV25 {
                slot_id: ValidatorSlotId(u16::from(cer_slot)), chunk_index: 0, start_subchunk: 1, count: 3,
            })
            .expect("CMD_FINALIZE_BATCH_V25 subchunks 1..=3");
        assert_eq!((batch.committed, batch.next_subchunk, batch.finalized), (3, 4, false));
        assert!(batch.error.is_none() && batch.level10_roots.len() == 1 && batch.level10_roots[0].0 == 0);
        let (cer_l10_root0, cer_pp) = (batch.level10_roots[0].1, batch.public_param);
        let exp_l10 = tee
            .export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
                slot_id: cer_slot, start_subtree: 0, count: 1,
            })
            .expect("CMD_EXPORT_LEVEL10_ROOTS_V25 subtree 0");
        assert_eq!((exp_l10.public_param, exp_l10.roots), (cer_pp, vec![cer_l10_root0]));

        let prem_env = make_hybrid_admin_env_v25(
            &dev_pk_a, &init_id_a, &mut admins, &quorum, nonce + 1,
            &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: cer_slot }),
            &mut sig_ledger,
        );
        assert_eq!(tee.admin_v25(&prem_env), Err(TaError::PolicyViolation));

        let st_end = tee.status_v25().expect("end-of-boot1 status");
        assert_eq!(st_end.v25_admin_nonce, nonce);
        assert_eq!(st_end.admin_xmss_last_leaves, last_accepted_leaves);
        assert_eq!(st_end.slots.len(), 3);
        assert_eq!(st_end.active_slot_count, 2);

        let verified_boot1_sigs = assert_phase_ledger(&sig_ledger, "v5-boot1", EXPECTED_BOOT1_SIGS);
        merge_into_global_ledger(state_path, "v5-boot1", &sig_ledger);
        let persisted = V5AcceptState {
            device_attest_pk: dev_pk_a,
            init_id: init_id_a,
            admins,
            last_accepted_leaves,
            sig_ledger,
            v25_nonce: nonce,
            bls_pk0: bls_pk0.to_vec(),
            xmss_pk0: xmss_pk0.as_bytes().to_vec(),
            xmss_pk1: xmss_pk1.as_bytes().to_vec(),
            xmss_pk2: xmss_pk2.as_bytes().to_vec(),
            ceremony_slot: cer_slot,
            ceremony_subchunks: 4,
            ceremony_l10_root0: cer_l10_root0,
            ceremony_public_param: cer_pp,
        };
        fs::write(state_path, serde_json::to_vec(&persisted).unwrap()).expect("write v5 boot1 state");
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-boot1",
                "boot_seal_s1_to_s5_verified": true,
                "legacy_v4_init_rejected": true,
                "hybrid_pq_admin_nonce": nonce,
                "hybrid_pq_admin_leaves": st_end.admin_xmss_last_leaves,
                "expected_unique_admin_xmss_signatures": EXPECTED_BOOT1_SIGS,
                "verified_unique_admin_xmss_signatures": verified_boot1_sigs,
                "active_slots": st_end.active_slot_count,
                "bls_pq_coexistence_verified": true,
                "erc8517_collision_rejected": true,
                "b17_31_capacity_exceeded": true,
                "u32_max_leaf_rejected": true,
                "pruned_slot_zero_dpa_strike_verified": true,
                "slot2_fixed_mode_exit_verified": true,
                "slot3_b32_ceremony_subchunks": 4,
                "slot3_b32_level10_root0_parity_verified": true,
                "slot3_b32_level10_root0": hex_prefixed(&cer_l10_root0),
                "premature_promote_refused": true,
                "xmss_pk0": hex_prefixed(xmss_pk0.as_bytes())
            })
        );
    }
}

mod boot2 {
    use std::fs;
    use tz_signer_wire::admin_auth_v25::AdminActionV25;
    use tz_signer_wire::pq_v25::{
        ExportLevel10RootsRequestV25, FinalizeBatchRequestV25, LeanXmssV25PublicKey,
        SignBatchItemResultV25, SignBatchItemV25, SignBatchRequestV25,
    };
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, Eip8559ExportRequestV25, Eip8559ImportRequestV25, Eip8559IntervalV25,
        ResetDpaLockoutV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
    };
    use tz_signer_wire::*;
    use crate::tee::{make_fork_info, TeeClient, GVR};
    use crate::v25_accept::sign_and_verify_bls_block;
    use crate::v25_accept_v5_common::{
        make_att_duty, make_blk_duty, make_hybrid_admin_env_v25, record_accepted_leaves,
        transfer_bundle_path, verify_v25_sig, HandoverTransferBundle, V5AcceptState,
    };
    use crate::v25_accept_v5_handover::run_board_a_handover_slot_and_freeze;
    use crate::v25_accept_v5_ledger::{
        assert_phase_ledger, merge_into_global_ledger, EXPECTED_BOOT1_SIGS, EXPECTED_BOOT2_SIGS,
        EXPECTED_BOOT3_REVOKED_SIGS,
    };
    use crate::v25_harness::hex_prefixed;
    pub fn run_v5_boot2(state_path: &str) {
        let mut tee = TeeClient::open();
        let mut st: V5AcceptState =
            serde_json::from_slice(&fs::read(state_path).expect("read v5 boot1 state"))
                .expect("decode v5 boot1 state");
        assert_phase_ledger(&st.sig_ledger, "v5-boot2(loaded-boot1)", EXPECTED_BOOT1_SIGS);
        let bls_pk0: Bytes48 = st.bls_pk0.as_slice().try_into().unwrap();
        let xmss_pk0 = LeanXmssV25PublicKey::try_from_slice(&st.xmss_pk0).unwrap();
        let quorum = [0usize, 2usize]; // Rotate quorum to include admin 2 (leaf 0)!

        // 1. Verify post-reboot P5Sealed status, nonce, hybrid admin leaves, 3 slots & b=32 ceremony.
        let status = tee.status_v25().expect("post-reboot CMD_STATUS_V25");
        assert_eq!(status.boot_state, BootStateV25::P5Sealed);
        assert_eq!(status.storage_fault, None);
        assert_eq!(status.v25_admin_nonce, st.v25_nonce);
        assert_eq!(status.slots.len(), 3);
        assert_eq!(status.active_slot_count, 2);
        assert_eq!(status.admin_xmss_last_leaves, st.last_accepted_leaves);
        let cer = status.active_ceremony.expect("persisted b=32 ceremony");
        assert_eq!(cer.slot_id.0, u16::from(st.ceremony_slot));
        assert_eq!(cer.next_chunk, 0);
        assert_eq!(cer.subchunk_count, st.ceremony_subchunks);
        assert!(!cer.finalized && !cer.promoted);

        let pks_v25 = tee.get_pubkeys_v25().expect("post-reboot CMD_GET_PUBKEYS_V25");
        assert_eq!(pks_v25.validators.len(), 3);
        assert_eq!(pks_v25.validators[0].xmss_pk.as_ref(), Some(&xmss_pk0));

        // 2. Resume Slot 3 b=32 streaming ceremony from RPMB after cold reboot.
        let resumed = tee
            .finalize_batch_v25(&FinalizeBatchRequestV25 {
                slot_id: ValidatorSlotId(u16::from(st.ceremony_slot)),
                chunk_index: 0,
                start_subchunk: st.ceremony_subchunks,
                count: 2,
            })
            .expect("post-reboot b=32 ceremony resume");
        assert_eq!(resumed.committed, 2);
        assert_eq!(resumed.next_subchunk, st.ceremony_subchunks + 2);
        assert!(!resumed.finalized && resumed.error.is_none());
        let l10_re = tee
            .export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
                slot_id: st.ceremony_slot,
                start_subtree: 0,
                count: 1,
            })
            .expect("post-reboot CMD_EXPORT_LEVEL10_ROOTS_V25");
        assert_eq!(l10_re.public_param, st.ceremony_public_param);
        assert_eq!(l10_re.roots, vec![st.ceremony_l10_root0]);

        // 3. Verify Slot 1 tombstone & Slot 0 pre-reboot replays/slashing stay rejected.
        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(1),
                leaf_index: None,
                duty: make_blk_duty(20, 0x11),
                upper_path: None,
            }),
            Err(TaError::ValidatorDisabled)
        );
        let replays = tee
            .sign_v25(&SignBatchRequestV25 {
                items: vec![
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 0, duty: make_blk_duty(226, 0x01), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 3, duty: make_blk_duty(226, 0x02), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_att_duty(7 * 32, 4, 7, 0x03), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_att_duty(8 * 32, 2, 8, 0x04), upper_path: None },
                    SignBatchItemV25 { slot_id: ValidatorSlotId(0), leaf_index: 1, duty: make_blk_duty(225, 0x05), upper_path: None },
                ],
            })
            .expect("post-reboot replay batch");
        assert_eq!(replays.results[0], SignBatchItemResultV25::Error(TaError::LeafReuseViolation));
        assert_eq!(replays.results[1], SignBatchItemResultV25::Error(TaError::LeafReuseViolation));
        assert_eq!(replays.results[2], SignBatchItemResultV25::Error(TaError::SlashingViolation));
        assert_eq!(replays.results[3], SignBatchItemResultV25::Error(TaError::SlashingViolation));
        assert_eq!(replays.results[4], SignBatchItemResultV25::Error(TaError::SlashingViolation));

        // 4. Steady-state advancing V5 PQ attestation (leaf 1, slot 256, 7->8) + real S-EL0 telemetry!
        let adv_pq = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Pubkey(xmss_pk0.clone()),
                leaf_index: Some(1),
                duty: make_att_duty(8 * 32, 7, 8, 0x77),
                upper_path: None,
            })
            .expect("post-reboot advancing V5 PQ attestation");
        verify_v25_sig(&xmss_pk0, 1, &adv_pq.signature, &adv_pq.signing_message);

        let pq_status = tee.status_v25().expect("post-PQ-sign telemetry status");
        let pq_tel = pq_status.telemetry.expect("v25-dev-unlocked telemetry present");
        assert!(pq_tel.resident_heap_bytes > 0 && pq_tel.peak_heap_bytes >= pq_tel.resident_heap_bytes);
        assert!(pq_tel.peak_stack_bytes > 0 && pq_tel.peak_stack_bytes < 65_536);
        assert_eq!(pq_tel.last_batch_est_rpmb_payload_frames, 19);

        // 5. Advancing native BLS block (slot 257) + telemetry snapshot!
        sign_and_verify_bls_block(&mut tee, bls_pk0, 257, 0x88);
        let bls_status = tee.status_v25().expect("post-BLS-sign telemetry status");
        let bls_tel = bls_status.telemetry.expect("telemetry after BLS");
        assert!(bls_tel.peak_stack_bytes > 0 && bls_tel.peak_stack_bytes < 65_536);
        assert_eq!(bls_tel.last_batch_est_rpmb_payload_frames, 19);

        // 6. Live EIP-8559 import (unsorted/overlapping coalescing) + stopped-slot export gate.
        let (dev_a, id_a) = (st.device_attest_pk, st.init_id);
        st.v25_nonce += 1;
        let imp_env = make_hybrid_admin_env_v25(
            &dev_a,
            &id_a,
            &mut st.admins,
            &quorum,
            st.v25_nonce,
            &AdminActionV25::Eip8559Import(Eip8559ImportRequestV25 {
                format_version: 6,
                slot_id: 0,
                genesis_validators_root: GVR,
                xmss_pk: xmss_pk0.clone(),
                closed_intervals: vec![
                    Eip8559IntervalV25 { first: 10, last: 15 },
                    Eip8559IntervalV25 { first: 4, last: 7 },
                    Eip8559IntervalV25 { first: 6, last: 12 },
                ],
                highest_block_slot: Some(260),
                highest_source_epoch: Some(7),
                highest_target_epoch: Some(8),
                source_revocation_receipt: None,
                transfer_id: [0x21; 32],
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
            &mut st.sig_ledger,
        );
        let imp_resp = tee.eip8559_import_v25(&imp_env).expect("CMD_EIP8559_IMPORT_V25");
        record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, &quorum);
        assert_eq!(imp_resp.slot_id, 0);
        assert_eq!(imp_resp.merged_interval_count, 2); // [0,1] and [3,15]

        // Active Slot 0 non-frozen export MUST be rejected with PolicyViolation (0 RPMB writes).
        let active_exp_env = make_hybrid_admin_env_v25(
            &dev_a,
            &id_a,
            &mut st.admins,
            &quorum,
            st.v25_nonce + 1,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
            &mut st.sig_ledger,
        );
        assert_eq!(tee.eip8559_export_v25(&active_exp_env), Err(TaError::PolicyViolation));

        // Disabled Builder Slot 1 non-frozen export succeeds with all 3 watermarks None!
        st.v25_nonce += 1;
        let b1_exp_env = make_hybrid_admin_env_v25(
            &dev_a,
            &id_a,
            &mut st.admins,
            &quorum,
            st.v25_nonce,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 1,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
            &mut st.sig_ledger,
        );
        let b1_exp = tee.eip8559_export_v25(&b1_exp_env).expect("disabled Builder Slot 1 export");
        record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, &quorum);
        assert!(!b1_exp.frozen && b1_exp.revocation_receipt.is_none());
        assert!(
            b1_exp.highest_block_slot.is_none()
                && b1_exp.highest_source_epoch.is_none()
                && b1_exp.highest_target_epoch.is_none()
        );

        // 7. Slot 4 handover flow + live --freeze-for-handover targeting Board B: writes permanent
        // gen==0 AnchorV5 revocation tombstone + signed DeviceAttest bundle persisted for Board C/B.
        let (anchor, receipt, device_attest_pk_a, import_x25519_pk_a, device_attest_pk_b, target_nonce, transfer_id, slot4_pk) =
            run_board_a_handover_slot_and_freeze(&mut tee, &mut st, &quorum, state_path);

        // Immediate post-freeze signing MUST fail closed with StorageError on both Slot 0 & Slot 4.
        for slot_id in [0u8, 4u8] {
            assert_eq!(
                tee.sign_single_v25(&SignV25Request {
                    target: ValidatorTargetV25::Slot(slot_id),
                    leaf_index: None,
                    duty: make_blk_duty(261, 0x99),
                    upper_path: None,
                }),
                Err(TaError::StorageError)
            );
        }

        let verified_boot2_sigs = assert_phase_ledger(&st.sig_ledger, "v5-boot2", EXPECTED_BOOT2_SIGS);
        merge_into_global_ledger(state_path, "v5-boot2", &st.sig_ledger);
        fs::write(state_path, serde_json::to_vec(&st).unwrap()).expect("save state for boot3");
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-boot2",
                "expected_unique_admin_xmss_signatures": EXPECTED_BOOT2_SIGS,
                "verified_unique_admin_xmss_signatures": verified_boot2_sigs,
                "device_attest_pk_a": hex_prefixed(&device_attest_pk_a),
                "import_x25519_pk_a": hex_prefixed(&import_x25519_pk_a),
                "target_device_pk_b": hex_prefixed(&device_attest_pk_b),
                "target_nonce": hex_prefixed(&target_nonce),
                "transfer_id": hex_prefixed(&transfer_id),
                "export_target_negatives_rejected_zero_writes": true,
                "ceremony_resumed_subchunks": resumed.next_subchunk,
                "slot1_tombstone_persisted": true,
                "replays_and_slashing_rejected": true,
                "advancing_pq_leaf": 1,
                "advancing_bls_slot": 257,
                "telemetry_pq_hot_sign": {
                    "resident_heap_bytes": pq_tel.resident_heap_bytes,
                    "peak_heap_bytes": pq_tel.peak_heap_bytes,
                    "peak_stack_bytes": pq_tel.peak_stack_bytes,
                    "last_batch_est_rpmb_payload_frames": pq_tel.last_batch_est_rpmb_payload_frames
                },
                "telemetry_bls_hot_sign": {
                    "resident_heap_bytes": bls_tel.resident_heap_bytes,
                    "peak_heap_bytes": bls_tel.peak_heap_bytes,
                    "peak_stack_bytes": bls_tel.peak_stack_bytes,
                    "last_batch_est_rpmb_payload_frames": bls_tel.last_batch_est_rpmb_payload_frames
                },
                "eip8559_import_merged_intervals": imp_resp.merged_interval_count,
                "slot4_handover_xmss_pk": hex_prefixed(slot4_pk.as_bytes()),
                "eip8559_freeze_anchor_gen": anchor.gen,
                "eip8559_revocation_receipt": hex_prefixed(&receipt),
                "post_freeze_immediate_sign_refused": true
            })
        );
    }

    /// Phase 3d: Cold Reboot 2 after `--freeze-for-handover`: confirms `BootStateV25::F3` /
    /// `StorageFaultV25::RevokedTombstone` and permanent refusal of all signing & admin commands.
    pub fn run_v5_boot3_revoked(state_path: &str) {
        let mut tee = TeeClient::open();
        let mut st: V5AcceptState =
            serde_json::from_slice(&fs::read(state_path).expect("read v5 boot2 state"))
                .expect("decode v5 boot2 state");
        assert_phase_ledger(&st.sig_ledger, "v5-boot3-revoked(loaded-boot2)", EXPECTED_BOOT2_SIGS);
        let bls_pk0: Bytes48 = st.bls_pk0.as_slice().try_into().unwrap();

        let status = tee.status_v25().expect("post-freeze cold-reboot CMD_STATUS_V25");
        assert_eq!(status.boot_state, BootStateV25::F3);
        assert_eq!(status.storage_fault, Some(StorageFaultV25::RevokedTombstone));

        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: None,
                duty: make_blk_duty(262, 0xaa),
                upper_path: None,
            }),
            Err(TaError::StorageError)
        );
        assert_eq!(
            tee.sign_v25(&SignBatchRequestV25 {
                items: vec![SignBatchItemV25 {
                    slot_id: ValidatorSlotId(0),
                    leaf_index: 2,
                    duty: make_blk_duty(262, 0xab),
                    upper_path: None,
                }],
            }),
            Err(TaError::StorageError)
        );
        let bls_err = tee
            .call::<_, SignBatchResponse>(
                CMD_SIGN_BATCH,
                &SignBatchRequest {
                    items: vec![SignBatchItem::Bls {
                        pubkey: bls_pk0,
                        payload: SigningPayload::BlockV2 {
                            fork_info: make_fork_info(),
                            version: ForkName::Electra,
                            block: BlockV2Data::Header(BeaconBlockHeader {
                                slot: 262,
                                proposer_index: 0,
                                parent_root: [0x11; 32],
                                state_root: [0x22; 32],
                                body_root: [0xac; 32],
                            }),
                        },
                    }],
                },
                16 * 1024,
            )
            .expect_err("post-freeze BLS signing must fail with StorageError");
        assert_eq!(bls_err, TaError::StorageError);

        let admin_env = make_hybrid_admin_env_v25(
            &st.device_attest_pk,
            &st.init_id,
            &mut st.admins,
            &[0, 1],
            st.v25_nonce + 1,
            &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: 0 }),
            &mut st.sig_ledger,
        );
        assert_eq!(tee.admin_v25(&admin_env), Err(TaError::StorageError));

        let verified_boot3_sigs =
            assert_phase_ledger(&st.sig_ledger, "v5-boot3-revoked", EXPECTED_BOOT3_REVOKED_SIGS);
        merge_into_global_ledger(state_path, "v5-boot3-revoked", &st.sig_ledger);

        // Unconditionally load, verify, update, and persist Boot 3's recorded Board A signatures into
        // the handover transfer bundle for Board B (missing/corrupt bundle is strictly FATAL).
        let bundle_path = transfer_bundle_path(state_path);
        let raw = fs::read(&bundle_path).unwrap_or_else(|e| {
            panic!(
                "v5-boot3-revoked: FATAL handover transfer bundle '{}' missing or unreadable: {e}",
                bundle_path.display()
            )
        });
        let mut bundle: HandoverTransferBundle = serde_json::from_slice(&raw).unwrap_or_else(|e| {
            panic!(
                "v5-boot3-revoked: FATAL failed to decode handover transfer bundle '{}': {e}",
                bundle_path.display()
            )
        });
        assert_phase_ledger(&bundle.sig_ledger, "v5-boot3-revoked(bundle-in)", EXPECTED_BOOT2_SIGS);
        bundle.sig_ledger = st.sig_ledger.clone();
        assert_phase_ledger(
            &bundle.sig_ledger,
            "v5-boot3-revoked(bundle-out)",
            EXPECTED_BOOT3_REVOKED_SIGS,
        );
        let encoded_bundle =
            serde_json::to_vec(&bundle).expect("encode updated handover transfer bundle");
        fs::write(&bundle_path, encoded_bundle).unwrap_or_else(|e| {
            panic!(
                "v5-boot3-revoked: FATAL failed to persist updated handover transfer bundle '{}': {e}",
                bundle_path.display()
            )
        });

        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-boot3-revoked",
                "cold_reboot_boot_state": format!("{:?}", status.boot_state),
                "cold_reboot_storage_fault": format!("{:?}", status.storage_fault),
                "expected_unique_admin_xmss_signatures": EXPECTED_BOOT3_REVOKED_SIGS,
                "verified_unique_admin_xmss_signatures": verified_boot3_sigs,
                "pq_single_batch_bls_and_admin_permanently_refused": true
            })
        );
    }
}

pub use boot1::{run_v5_boot1, run_v5_f4_refuse_v4_disk};
pub use boot2::{run_v5_boot2, run_v5_boot3_revoked};
