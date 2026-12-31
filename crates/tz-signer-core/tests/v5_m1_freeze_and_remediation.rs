#![cfg(feature = "experimental-suites")]

//! Merged V5 M1 multi-slot freeze and P1/P2 remediation tests.

#[cfg(feature = "v25-dev-unlocked")]
#[path = "common/v25.rs"]
mod v25;

#[cfg(feature = "v25-dev-unlocked")]
mod m1_multislot_freeze {
    use ed25519_dalek::SigningKey;
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::ledger::storage::{V5_OBJ_ANCHOR, V5_OBJ_FREEZE_BUNDLE};
    use tz_signer_core::SignerEngine;
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
    use tz_signer_wire::pq_v25::{Erc8517Role, V25ConsensusDuty, V5Mode};
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, Eip8559ImportRequestV25, SignV25Request, StorageFaultV25, ValidatorTargetV25,
    };
    use tz_signer_wire::pq_v25_handover::{
        Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, SlotHandoverStateV25,
    };
    use tz_signer_wire::{EpochLease, TaError, VoluntaryExit};
    use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
    use tz_v5::handover::{compute_target_bound_transfer_id, ATTEST_SCHEMA_VERSION_V1};
    use super::v25::*;

    fn boot_board(
        rng: [u8; 32],
        admin: &SigningKey,
        lease: EpochLease,
    ) -> (SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>, BoardCtx) {
        let mut eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new(rng),
            TestMonotonicClock::new(0),
        )
        .unwrap();
        eng.handle_init_v25(&make_v5_init_req_full(
            admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
        ))
        .unwrap();
        let ctx = board_ctx(&eng);
        (eng, ctx)
    }

    fn board_slot_to_import_req(
        bundle: &Eip8559BoardFreezeResponseV25,
        slot_idx: usize,
        target_slot_id: u8,
    ) -> Eip8559ImportRequestV25 {
        let s = &bundle.slots[slot_idx];
        Eip8559ImportRequestV25 {
            format_version: bundle.format_version,
            slot_id: target_slot_id,
            genesis_validators_root: bundle.genesis_validators_root,
            xmss_pk: s.xmss_pk.clone(),
            closed_intervals: s.closed_intervals.clone(),
            highest_block_slot: s.highest_block_slot,
            highest_source_epoch: s.highest_source_epoch,
            highest_target_epoch: s.highest_target_epoch,
            source_revocation_receipt: Some(bundle.revocation_receipt),
            transfer_id: bundle.transfer_id,
            frozen: true,
            source_init_id: Some(bundle.source_init_id),
            source_anchor_gen: Some(bundle.source_anchor_gen),
            source_manifest_hash: Some(bundle.source_manifest_hash),
            source_device_pk: Some(bundle.source_device_pk),
            handover_attestation_sig: Some(s.handover_attestation_sig),
            require_verified_tombstone: true,
            target_nonce: Some(bundle.target_nonce),
            signed_blocks: Vec::new(),
            signed_attestations: Vec::new(),
        }
    }

    #[test]
    fn multislot_atomic_freeze_phase_a_crash_f3_reexport_board_c_replay_and_board_b_unlock() {
        let admin = SigningKey::from_bytes(&[0x51; 32]);
        let lease = EpochLease { min_epoch: 0, max_epoch: 500 };

        let (mut eng_a, ctx_a) = boot_board([0x11; 32], &admin, lease);
        let (mut eng_b, ctx_b) = boot_board([0x22; 32], &admin, lease);
        let (mut eng_c, ctx_c) = boot_board([0x33; 32], &admin, lease);

        // Board A: provision 3 diverse active slots (0: Orbit Validator, 1: Orbit Builder, 2: Fixed Validator).
        let mut nonce_a = 0u64;
        let info0 = gen_pop_register_pruned(
            &mut eng_a, &admin, &mut nonce_a, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0),
        );
        let info1 = gen_pop_register_pruned(
            &mut eng_a, &admin, &mut nonce_a, 1, 6, V5Mode::Orbit, Erc8517Role::Builder, Some(1), Some(0),
        );
        let info2 = gen_pop_register_pruned(
            &mut eng_a, &admin, &mut nonce_a, 2, 6, V5Mode::Fixed, Erc8517Role::Validator, Some(2), Some(5),
        );

        // Sign duties on all 3 active slots so each has distinct burned leaves & watermarks.
        eng_a.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(1),
            duty: make_block_duty(64, 0x10), upper_path: None,
        }).unwrap();
        eng_a.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(1),
            duty: V25ConsensusDuty::VoluntaryExit {
                fork_info: make_fork_info(GVR),
                voluntary_exit: VoluntaryExit { epoch: 1, validator_index: 1 },
            },
            upper_path: None,
        }).unwrap();
        eng_a.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(2), leaf_index: Some(0),
            duty: V25ConsensusDuty::VoluntaryExit {
                fork_info: make_fork_info(GVR),
                voluntary_exit: VoluntaryExit { epoch: 2, validator_index: 2 },
            },
            upper_path: None,
        }).unwrap();

        // Capture seeds for backup import onto Board B & Board C.
        let vault_a = eng_a.v5_store().vault.as_ref().unwrap();
        let seeds = [
            (0u8, V5Mode::Orbit, Erc8517Role::Validator, info0.xmss_pk.clone().unwrap(), vault_a.slot(0).unwrap().xmss_seed.unwrap(), vault_a.slot(0).unwrap().bls_sk),
            (1u8, V5Mode::Orbit, Erc8517Role::Builder, info1.xmss_pk.clone().unwrap(), vault_a.slot(1).unwrap().xmss_seed.unwrap(), None),
            (2u8, V5Mode::Fixed, Erc8517Role::Validator, info2.xmss_pk.clone().unwrap(), vault_a.slot(2).unwrap().xmss_seed.unwrap(), vault_a.slot(2).unwrap().bls_sk),
        ];

        // Before freeze, CMD_GET_FROZEN_BUNDLE_V25 MUST be refused with PolicyViolation.
        assert_eq!(eng_a.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

        // Fault 1 (retained): 1st AnchorV5 write fails (admin nonce snapshot commit).
        let mut crashed_st = eng_a.storage().clone();
        crashed_st.fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
        let mut eng_crash = SignerEngine::open(
            crashed_st, DeterministicTestRng::new([0x12; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        let target_nonce = [0x9F; 32];
        let freeze_action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
            target_device_pk: ctx_b.0,
            target_nonce,
        });
        let freeze_frame = make_v5_admin_frame(ctx_a, &admin, nonce_a + 1, &freeze_action);
        assert_eq!(eng_crash.handle_admin_v25(&freeze_frame), Err(TaError::StorageError));
        assert!(
            eng_crash.v5_store().vault.is_none()
                && eng_crash.v5_store().sdir.is_none()
                && eng_crash.v5_store().swm.is_none()
                && eng_crash.v5_store().cold.is_none()
                && eng_crash.v5_store().ceremony.is_none(),
            "poison_f3 on 1st anchor write failure must clear all operational state"
        );
        let eng_reopen_ok = SignerEngine::open(
            eng_crash.storage().clone(), DeterministicTestRng::new([0x13; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        assert_eq!(eng_reopen_ok.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);
        assert_eq!(eng_reopen_ok.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

        // Fault 2 (P1-5 + P1-1): 2nd REVOKED AnchorV5 WRITE failure AFTER Phase A persists TZF2 bundle
        // and commits admin_nonce! Must return StorageError (no sig), wipe RAM, and reopen as P5Sealed
        // with bundle on disk, admin_nonce committed, and CMD_GET_FROZEN_BUNDLE_V25 refused!
        let mut crashed_phb_w = eng_a.storage().clone();
        crashed_phb_w.fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
        crashed_phb_w.fail_next_raw_write_skip = 1; // let 1st anchor write (admin nonce) succeed!
        let mut eng_phb_w = SignerEngine::open(
            crashed_phb_w, DeterministicTestRng::new([0x15; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        assert_eq!(eng_phb_w.handle_admin_v25(&freeze_frame), Err(TaError::StorageError));
        assert!(eng_phb_w.storage().snapshot_raw(V5_OBJ_FREEZE_BUNDLE).is_some(), "Phase A TZF2 bundle must be on disk");
        assert!(
            eng_phb_w.v5_store().vault.is_none()
                && eng_phb_w.v5_store().sdir.is_none()
                && eng_phb_w.v5_store().swm.is_none()
                && eng_phb_w.v5_store().cold.is_none()
                && eng_phb_w.v5_store().ceremony.is_none()
                && eng_phb_w.v5_store().revoked_device_attest_sk.is_none(),
            "Phase B write failure must scrub all RAM secrets"
        );
        let mut reopen_phb_w = SignerEngine::open(
            eng_phb_w.storage().clone(), DeterministicTestRng::new([0x16; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        let st_phb_w = reopen_phb_w.handle_status_v25().unwrap();
        assert_eq!(st_phb_w.boot_state, BootStateV25::P5Sealed);
        assert_eq!(st_phb_w.v25_admin_nonce, nonce_a + 1, "admin nonce must have been committed before Phase B");
        let w_phb_w = reopen_phb_w.storage().raw_write_counter;
        assert_eq!(reopen_phb_w.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));
        assert_eq!(reopen_phb_w.storage().raw_write_counter, w_phb_w, "refused re-export must perform 0 RPMB writes");
        // P2-4b: issuing a real CMD_EIP8559_IMPORT_V25 on reopened P5Sealed board (using unsigned/unrevoked
        // receipt from aborted Phase B) must also be rejected with 0 RPMB writes!
        let dummy_import_req = Eip8559ImportRequestV25 {
            format_version: 6,
            slot_id: 0,
            genesis_validators_root: GVR,
            xmss_pk: seeds[0].3.clone(),
            closed_intervals: vec![tz_signer_wire::pq_v25_ext::Eip8559IntervalV25 { first: 0, last: 0 }],
            highest_block_slot: None,
            highest_source_epoch: None,
            highest_target_epoch: None,
            source_revocation_receipt: Some([0u8; 48]),
            transfer_id: [0u8; 32],
            frozen: true,
            source_init_id: Some(ctx_a.1),
            source_anchor_gen: Some(0),
            source_manifest_hash: Some([0u8; 32]),
            source_device_pk: Some(ctx_a.0),
            handover_attestation_sig: Some([0u8; 64]),
            require_verified_tombstone: true,
            target_nonce: Some(target_nonce),
            signed_blocks: Vec::new(),
            signed_attestations: Vec::new(),
        };
        let dummy_import_frame = make_v5_admin_frame(
            ctx_a, &admin, nonce_a + 2, &AdminActionV25::Eip8559Import(dummy_import_req),
        );
        assert!(
            reopen_phb_w.handle_eip8559_import_v25(&dummy_import_frame).is_err(),
            "real CMD_EIP8559_IMPORT_V25 on reopened P5Sealed board with unverified receipt must fail"
        );
        assert_eq!(
            reopen_phb_w.storage().raw_write_counter,
            w_phb_w,
            "rejected CMD_EIP8559_IMPORT_V25 must perform 0 RPMB writes"
        );

        // Fault 3 (P1-5 + P1-1): 2nd REVOKED AnchorV5 READBACK failure AFTER Phase B writes REVOKED
        // Anchor! Must return StorageError (no sig returned), scrub RAM immediately, and cold reopen
        // into F3(RevokedTombstone) with byte-identical re-export!
        let mut crashed_phb_r = eng_a.storage().clone();
        let anchor_w0 = crashed_phb_r.raw_write_count(V5_OBJ_ANCHOR);
        crashed_phb_r.fail_raw_read_at_write_count = Some((V5_OBJ_ANCHOR.to_vec(), anchor_w0 + 2));
        let mut eng_phb_r = SignerEngine::open(
            crashed_phb_r, DeterministicTestRng::new([0x17; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        assert_eq!(eng_phb_r.handle_admin_v25(&freeze_frame), Err(TaError::StorageError));
        assert!(eng_phb_r.storage().snapshot_raw(V5_OBJ_FREEZE_BUNDLE).is_some(), "Phase A TZF2 bundle must be on disk");
        assert!(
            eng_phb_r.v5_store().vault.is_none()
                && eng_phb_r.v5_store().sdir.is_none()
                && eng_phb_r.v5_store().swm.is_none()
                && eng_phb_r.v5_store().cold.is_none()
                && eng_phb_r.v5_store().ceremony.is_none()
                && eng_phb_r.v5_store().revoked_device_attest_sk.is_none(),
            "Phase B readback failure must scrub all RAM secrets before returning Err"
        );
        let mut phb_r_clean_st = eng_phb_r.storage().clone();
        phb_r_clean_st.fail_raw_read_at_write_count = None;
        let reopen_phb_r = SignerEngine::open(
            phb_r_clean_st, DeterministicTestRng::new([0x18; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        assert_eq!(reopen_phb_r.handle_status_v25().unwrap().boot_state, BootStateV25::F3);
        assert!(reopen_phb_r.v5_store().vault.is_none() && reopen_phb_r.v5_store().revoked_device_attest_sk.is_some());
        let re_from_phb_r = reopen_phb_r.handle_get_frozen_bundle_v25().unwrap();

        // Real whole-board atomic freeze on Board A!
        nonce_a += 1;
        let AdminResponseV25::Eip8559BoardFrozen(bundle) = eng_a
            .handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a, &freeze_action))
            .unwrap()
        else {
            panic!("expected Eip8559BoardFrozen")
        };
        assert_eq!(
            postcard::to_allocvec(&re_from_phb_r).unwrap(),
            postcard::to_allocvec(&bundle).unwrap(),
            "Phase B readback-fail cold reopen must re-export byte-identical frozen bundle"
        );
        assert_eq!(bundle.attest_schema_version, ATTEST_SCHEMA_VERSION_V1);
        assert_eq!(bundle.slots.len(), 3);
        // Slots MUST be canonically sorted by xmss_pk ascending.
        assert!(bundle.slots.windows(2).all(|w| w[0].xmss_pk.as_bytes() < w[1].xmss_pk.as_bytes()));
        assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::F3);
        assert!(eng_a.v5_store().vault.is_none(), "validator seeds must be scrubbed from F3 RAM");

        // Cold reboot Board A in F3: verify vault/sdir absent & CMD_GET_FROZEN_BUNDLE_V25 is
        // strictly read-only (0 RPMB writes) and byte-for-byte identical across multiple calls!
        let reopened_a = SignerEngine::open(
            eng_a.storage().clone(), DeterministicTestRng::new([0x14; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        let st_f3 = reopened_a.handle_status_v25().unwrap();
        assert_eq!(st_f3.boot_state, BootStateV25::F3);
        assert_eq!(st_f3.storage_fault, Some(StorageFaultV25::RevokedTombstone));
        assert!(reopened_a.v5_store().vault.is_none() && reopened_a.v5_store().sdir.is_none());

        let w_f3 = reopened_a.storage().raw_write_counter;
        let re1 = reopened_a.handle_get_frozen_bundle_v25().unwrap();
        let re2 = reopened_a.handle_get_frozen_bundle_v25().unwrap();
        assert_eq!(reopened_a.storage().raw_write_counter, w_f3, "F3 re-export must perform 0 RPMB writes");
        assert_eq!(re1, bundle);
        assert_eq!(re2, bundle);
        assert_eq!(postcard::to_allocvec(&re1).unwrap(), postcard::to_allocvec(&bundle).unwrap());

        // Import all 3 seeds onto Board B and Board C pinned to Board A's device_attest_pk.
        let (mut nonce_b, mut nonce_c) = (0u64, 0u64);
        for (slot_id, mode, role, pk, seed, bls_sk) in &seeds {
            nonce_b += 1;
            let AdminResponseV25::ValidatorGenerated(ib) = eng_b
                .handle_admin_v25(&build_import_cmd(
                    &eng_b, &admin, nonce_b, *slot_id, 6, *mode, *role, Some(ctx_a.0), *seed, *bls_sk, None,
                ))
                .unwrap()
            else { panic!() };
            assert_eq!(ib.xmss_pk.as_ref().unwrap(), pk);

            nonce_c += 1;
            let AdminResponseV25::ValidatorGenerated(ic) = eng_c
                .handle_admin_v25(&build_import_cmd(
                    &eng_c, &admin, nonce_c, *slot_id, 6, *mode, *role, Some(ctx_a.0), *seed, *bls_sk, None,
                ))
                .unwrap()
            else { panic!() };
            assert_eq!(ic.xmss_pk.as_ref().unwrap(), pk);
        }

        // Board C: 3-shot multi-slot #13059 replay attack + cross-board admin replay -> 0 RPMB writes!
        let writes_c = eng_c.storage().raw_write_counter;
        let shot_a = board_slot_to_import_req(&bundle, 0, bundle.slots[0].slot_id);
        assert_eq!(
            eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_a.clone()))),
            Err(TaError::PolicyViolation)
        );
        let forged_tid_c = compute_target_bound_transfer_id(&ctx_c.0, &target_nonce).unwrap();
        let mut shot_b = shot_a;
        shot_b.transfer_id = forged_tid_c;
        assert_eq!(
            eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_b.clone()))),
            Err(TaError::PolicyViolation)
        );
        let prev_anchor_a = AnchorV5::active(bundle.source_anchor_gen, bundle.source_manifest_hash).unwrap();
        let forged_rcpt_c = compute_revocation_anchor(bundle.source_init_id, &prev_anchor_a, forged_tid_c)
            .unwrap().encode().unwrap();
        let mut shot_c = shot_b;
        shot_c.source_revocation_receipt = Some(forged_rcpt_c);
        assert_eq!(
            eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(shot_c))),
            Err(TaError::InvalidSignature)
        );
        // Cross-board TZ-SIGNER-ADMIN-V6 replay (Board A context frame sent to Board C) -> UnauthorizedAdmin!
        assert_eq!(
            eng_c.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_c + 1, &freeze_action)),
            Err(TaError::UnauthorizedAdmin)
        );
        assert_eq!(eng_c.storage().raw_write_counter, writes_c);
        assert!(eng_c.handle_status_v25().unwrap().slots.iter().all(|s| s.handover_state == SlotHandoverStateV25::HandoverLocked));

        // Board B unlocks all 3 slots using the #13059 per-slot signed whole-board bundle!
        for (idx, s) in bundle.slots.iter().enumerate() {
            nonce_b += 1;
            let req = board_slot_to_import_req(&bundle, idx, s.slot_id);
            let resp = eng_b
                .handle_eip8559_import_v25(&make_v5_admin_frame(ctx_b, &admin, nonce_b, &AdminActionV25::Eip8559Import(req)))
                .unwrap();
            assert!(resp.unlocked_handover_lock && resp.verified_tombstone);
        }

        // Cold reboot Board B and verify all 3 unlocked slots sign fresh leaves verified by lean_xmss_v25::verify!
        let mut reopened_b = SignerEngine::open(
            eng_b.storage().clone(), DeterministicTestRng::new([0x24; 32]), TestMonotonicClock::new(0),
        ).unwrap();
        assert!(reopened_b.handle_status_v25().unwrap().slots.iter().all(|s| s.handover_state == SlotHandoverStateV25::UnlockedByTombstone));

        let s0 = reopened_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(2), duty: make_block_duty(65, 0x20), upper_path: None,
        }).unwrap();
        xmss_v25::verify(&seeds[0].3, &s0.signing_message.try_to_array().unwrap(), &s0.signature).unwrap();

        let s1 = reopened_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(2),
            duty: V25ConsensusDuty::VoluntaryExit {
                fork_info: make_fork_info(GVR), voluntary_exit: VoluntaryExit { epoch: 2, validator_index: 1 },
            },
            upper_path: None,
        }).unwrap();
        xmss_v25::verify(&seeds[1].3, &s1.signing_message.try_to_array().unwrap(), &s1.signature).unwrap();

        let s2 = reopened_b.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(2), leaf_index: Some(1),
            duty: V25ConsensusDuty::VoluntaryExit {
                fork_info: make_fork_info(GVR), voluntary_exit: VoluntaryExit { epoch: 3, validator_index: 2 },
            },
            upper_path: None,
        }).unwrap();
        xmss_v25::verify(&seeds[2].3, &s2.signing_message.try_to_array().unwrap(), &s2.signature).unwrap();
    }
}

mod p1_p2_remediation {
    use tz_signer_core::v5_engine::{is_v25_cmd, min_output_capacity_v25};
    #[cfg(feature = "v25-dev-unlocked")]
    use tz_signer_core::v5_engine::V25_UART_LOG_MAX_BOARD_BYTES;
    use tz_signer_wire::*;

    #[test]
    fn p2_6_all_15_v25_commands_capacity_and_slot_boundaries() {
        assert!(!is_v25_cmd(CMD_INIT_V25 - 1));
        assert!(!is_v25_cmd(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 + 1));
        assert_eq!(min_output_capacity_v25(CMD_GET_STATUS, &[], 0), None);

        let all_15: Vec<u32> = (CMD_INIT_V25..=CMD_EXPORT_VRF_LEVEL10_ROOTS_V25).collect();
        assert_eq!(all_15.len(), 15);
        for &cmd in &all_15 {
            assert!(is_v25_cmd(cmd), "0x{cmd:04x} must be recognized as V25 cmd");
            let cap = min_output_capacity_v25(cmd, &[], 0).expect("Some capacity");
            #[cfg(not(feature = "v25-dev-unlocked"))]
            assert_eq!(cap, 64, "locked build 0x{cmd:04x} must return 64");
            #[cfg(feature = "v25-dev-unlocked")]
            assert!(cap >= 64, "unlocked build 0x{cmd:04x} cap={cap}");
        }

        #[cfg(feature = "v25-dev-unlocked")]
        {
            use tz_signer_wire::pq_v25::{
                Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_ANCHOR_LEN, V5_MAX_CLOSED_INTERVALS,
            };
            use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;
            use tz_signer_wire::pq_v25_handover::{
                Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, Eip8559BoardFrozenSlotV25,
            };
            let freeze_action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                target_device_pk: [0x11; 32],
                target_nonce: [0x22; 32],
            });
            let freeze_env = encode_frame(&AdminCommandEnvelopeV25 {
                nonce: 1,
                raw_action: postcard::to_allocvec(&freeze_action).unwrap(),
                signatures: Vec::new(),
            })
            .unwrap();

            for (slots, expected_board_cap) in [
                (0usize, 1536usize),
                (1, 1536),
                (31, 512 + 31 * 640),
                (32, 512 + 32 * 640),
                (48, 512 + 48 * 640),
                (49, 512 + 48 * 640), // clamped to V5_MAX_VALIDATORS_WIRE = 48
            ] {
                let cap_adm = min_output_capacity_v25(CMD_ADMIN_V25, &freeze_env, slots).unwrap();
                let cap_re = min_output_capacity_v25(CMD_GET_FROZEN_BUNDLE_V25, &[], slots).unwrap();
                assert_eq!(cap_adm, expected_board_cap, "ADMIN freeze cap for slots={slots}");
                assert_eq!(cap_re, expected_board_cap, "REEXPORT cap for slots={slots}");
                assert!(cap_adm <= V25_UART_LOG_MAX_BOARD_BYTES, "must stay <= 32 KiB UART log gate");
            }
            assert_eq!(min_output_capacity_v25(CMD_REVEAL_VRF_V25, &[], 0), Some(1536));
            assert_eq!(min_output_capacity_v25(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, &[], 0), Some(1024));
            assert_eq!(min_output_capacity_v25(CMD_EXPORT_LEVEL10_ROOTS_V25, &[], 0), Some(512));
            assert_eq!(min_output_capacity_v25(CMD_STATUS_V25, &[], 48), Some(640 + 48 * 160));
            assert_eq!(min_output_capacity_v25(CMD_STATUS_V25, &[], 49), Some(640 + 48 * 160));
            assert_eq!(min_output_capacity_v25(CMD_GET_PUBKEYS_V25, &[], 48), Some(64 + 48 * 160));

            // Worst-case 48-slot frozen bundle (16 closed intervals per slot) MUST fit both
            // min_output_capacity_v25(..., 48) and the 32 KiB UART log gate!
            let max_intervals: Vec<Eip8559IntervalV25> = (0..V5_MAX_CLOSED_INTERVALS as u32)
                .map(|i| Eip8559IntervalV25 { first: i * 1000, last: i * 1000 + 500 })
                .collect();
            let worst_bundle = Eip8559BoardFreezeResponseV25 {
                format_version: 6,
                attest_schema_version: 1,
                genesis_validators_root: [0x4b; 32],
                source_init_id: [0x11; 32],
                source_device_pk: [0x22; 32],
                source_anchor_gen: u64::MAX,
                source_manifest_hash: [0x33; 32],
                target_device_pk: [0x44; 32],
                target_nonce: [0x55; 32],
                transfer_id: [0x66; 32],
                revocation_receipt: [0x77; V5_ANCHOR_LEN],
                slots: (0..48u8)
                    .map(|sid| Eip8559BoardFrozenSlotV25 {
                        slot_id: sid,
                        role: Erc8517Role::Validator,
                        xmss_pk: LeanXmssV25PublicKey::from_bytes([sid; 40]),
                        mode: V5Mode::Orbit,
                        closed_intervals: max_intervals.clone(),
                        highest_block_slot: Some(u64::MAX),
                        highest_source_epoch: Some(u64::MAX - 1),
                        highest_target_epoch: Some(u64::MAX),
                        handover_digest: [0x88; 32],
                        handover_attestation_sig: [0x99; 64],
                    })
                    .collect(),
            };
            let framed = encode_frame(&TaResult::Ok(AdminResponseV25::Eip8559BoardFrozen(worst_bundle)))
                .unwrap();
            assert!(
                framed.len() <= min_output_capacity_v25(CMD_ADMIN_V25, &freeze_env, 48).unwrap(),
                "worst-case 48-slot framed size {} exceeds min_output_capacity_v25",
                framed.len()
            );
            assert!(
                framed.len() <= V25_UART_LOG_MAX_BOARD_BYTES,
                "worst-case 48-slot framed size {} exceeds 32 KiB UART gate",
                framed.len()
            );
        }
    }

    #[cfg(feature = "v25-dev-unlocked")]
    mod unlocked_tests {
        use ed25519_dalek::SigningKey;
        use tz_signer_core::ledger::storage::test_harness::{
            DeterministicTestRng, MemoryStorage, TestMonotonicClock,
        };
        use tz_signer_core::ledger::storage::V5_OBJ_FREEZE_BUNDLE;
        use tz_signer_core::ledger::RawObjectState;
        use tz_signer_core::SignerEngine;
        use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
        use tz_signer_wire::pq_v25::{Erc8517Role, ExportLevel10RootsRequestV25, V5Mode};
        use tz_signer_wire::pq_v25_ext::{
            BootStateV25, DisableValidatorV25, Eip8559IntervalV25, StorageFaultV25,
        };
        use tz_signer_wire::pq_v25_handover::{
            Eip8559BoardFreezeRequestV25, EmergencySkipAheadRecoverV25, SlotHandoverStateV25,
        };
        use tz_signer_wire::pq_v25_vrf::ExportVrfLevel10RootsRequestV25;
        use tz_signer_wire::{EpochLease, TaError};

        use super::super::v25::*;

        #[test]
        fn p1_2_orbit_builder_recovery_prefix_lower_bound_and_source_bound_zero_epoch() {
            let admin = SigningKey::from_bytes(&[0x61; 32]);
            let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
            let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
            let ctx = board_ctx(&eng);

            // Slot 0: Unpinned Orbit Builder (expected_source_device_pk = None), cur_next = 0.
            eng.handle_admin_v25(&build_import_cmd(
                &eng, &admin, 1, 0, 6, V5Mode::Orbit, Erc8517Role::Builder, None, [0x41; 32], None, None,
            ))
            .unwrap();
            // Slot 1: Source-pinned Orbit Builder (expected_source_device_pk = Some(src_pk)).
            let src_pk = SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes();
            eng.handle_admin_v25(&build_import_cmd(
                &eng, &admin, 2, 1, 6, V5Mode::Orbit, Erc8517Role::Builder, Some(src_pk), [0x42; 32], None, None,
            ))
            .unwrap();

            // 1. Unpinned Builder with min_epoch = 0 and prefix_end = 1 ([0, 0]) -> PolicyViolation & 0 RPMB writes!
            let w0 = eng.storage().raw_write_counter;
            let bad_prefix1 = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                slot_id: 0,
                recovery_id: [0x11; 32],
                skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 0 }],
                new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
                min_block_slot: None,
                min_source_epoch: None,
                min_target_epoch: None,
            });
            assert_eq!(
                eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &bad_prefix1)),
                Err(TaError::PolicyViolation)
            );
            assert_eq!(eng.storage().raw_write_counter, w0, "prefix_end=1 must perform 0 RPMB writes");

            // 2. Unpinned Builder with min_epoch = 0 and prefix_end = 2 ([0, 1]) -> succeeds!
            let ok_prefix2 = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                slot_id: 0,
                recovery_id: [0x12; 32],
                skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
                new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
                min_block_slot: None,
                min_source_epoch: None,
                min_target_epoch: None,
            });
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &ok_prefix2)).unwrap();
            assert_eq!(
                eng.handle_status_v25().unwrap().slots.iter().find(|s| s.slot_id == 0).unwrap().handover_state,
                SlotHandoverStateV25::UnlockedByEmergencySkip
            );

            // 3. Source-pinned Builder with min_epoch = 0 even with prefix_end = 2 -> PolicyViolation & 0 writes!
            let w1 = eng.storage().raw_write_counter;
            let pinned_zero_ep = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                slot_id: 1,
                recovery_id: [0x13; 32],
                skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
                new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
                min_block_slot: None,
                min_source_epoch: None,
                min_target_epoch: None,
            });
            assert_eq!(
                eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &pinned_zero_ep)),
                Err(TaError::PolicyViolation)
            );
            assert_eq!(eng.storage().raw_write_counter, w1);

            // Source-pinned Builder with min_epoch = 1 & prefix_end = 2 ([0, 1]) succeeds.
            let pinned_ep1 = AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                slot_id: 1,
                recovery_id: [0x14; 32],
                skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 1 }],
                new_lease: EpochLease { min_epoch: 1, max_epoch: 500 },
                min_block_slot: None,
                min_source_epoch: None,
                min_target_epoch: None,
            });
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &pinned_ep1)).unwrap();
        }

        #[test]
        fn p2_4_p1_1_p2_6_active_slot_count_tombstones_pruned_rejects_and_corrupt_f3_bundle() {
            let admin = SigningKey::from_bytes(&[0x62; 32]);
            let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
            let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
            let ctx = board_ctx(&eng);
            let mut nonce = 0u64;

            // Provision 3 pruned slots (0, 1, 2), then tombstone slot 1 -> active_slot_count MUST be 2!
            for sid in 0..3u8 {
                gen_pop_register_pruned(
                    &mut eng, &admin, &mut nonce, sid, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(u32::from(sid)), Some(0),
                );
            }
            assert_eq!(eng.handle_status_v25().unwrap().active_slot_count, 3);
            assert_eq!(eng.handle_get_status().unwrap().active_slot_count, 3);

            // P2-6: pruned slots reject CMD_EXPORT_LEVEL10_ROOTS_V25 & CMD_EXPORT_VRF_LEVEL10_ROOTS_V25.
            assert_eq!(
                eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
                    slot_id: 0, start_subtree: 0, count: 1,
                }),
                Err(TaError::PolicyViolation)
            );
            assert_eq!(
                eng.handle_export_vrf_level10_roots_v25(&ExportVrfLevel10RootsRequestV25 {
                    slot_id: 0, start_subtree: 0, count: 1,
                }),
                Err(TaError::PolicyViolation)
            );

            // Tombstone slot 1.
            nonce += 1;
            eng.handle_admin_v25(&make_v5_admin_frame(
                ctx, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 1 }),
            ))
            .unwrap();

            // P2-4: status_v25, compat status, and store.active_slot_count MUST all agree on 2 (not 3)!
            let st25 = eng.handle_status_v25().unwrap();
            let st_compat = eng.handle_get_status().unwrap();
            assert_eq!(st25.slots.len(), 3);
            assert_eq!(st25.active_slot_count, 2);
            assert_eq!(st_compat.slot_count, 3);
            assert_eq!(st_compat.active_slot_count, 2);
            assert_eq!(eng.v5_store().active_slot_count(), 2);

            // P2-6: disabled slot rejected on level-10 export.
            assert_eq!(
                eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 {
                    slot_id: 1, start_subtree: 0, count: 1,
                }),
                Err(TaError::PolicyViolation)
            );

            // Freeze board -> bundle contains exactly 2 active slots (matches active_slot_count == 2)!
            let mut eng_b = SignerEngine::open(
                MemoryStorage::new(), DeterministicTestRng::new([0x72; 32]), TestMonotonicClock::new(0),
            ).unwrap();
            eng_b.handle_init_v25(&make_v5_init_req_full(
                &admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None,
            )).unwrap();
            let target_pk = board_ctx(&eng_b).0;

            nonce += 1;
            let AdminResponseV25::Eip8559BoardFrozen(bundle) = eng
                .handle_admin_v25(&make_v5_admin_frame(
                    ctx, &admin, nonce,
                    &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                        target_device_pk: target_pk, target_nonce: [0x55; 32],
                    }),
                ))
                .unwrap()
            else { panic!("expected Eip8559BoardFrozen") };
            assert_eq!(bundle.slots.len(), 2);
            assert!(!bundle.slots.iter().any(|s| s.slot_id == 1));

            // P1-1 & P2-6: corrupt V5_OBJ_FREEZE_BUNDLE on disk -> cold boot enters F3(RevokedTombstone)
            // with vault=None AND revoked_device_attest_sk=None AND CMD_GET_FROZEN_BUNDLE_V25=StorageError!
            let mut corrupt_st = eng.storage().clone();
            let mut bad_bundle = corrupt_st.snapshot_raw(V5_OBJ_FREEZE_BUNDLE).unwrap();
            bad_bundle[10] ^= 0xFF;
            corrupt_st.overwrite_raw(V5_OBJ_FREEZE_BUNDLE, RawObjectState::Present(bad_bundle));
            let reopen_corrupt = SignerEngine::open(
                corrupt_st, DeterministicTestRng::new([0x73; 32]), TestMonotonicClock::new(0),
            ).unwrap();
            let st_c = reopen_corrupt.handle_status_v25().unwrap();
            assert_eq!(st_c.boot_state, BootStateV25::F3);
            assert_eq!(st_c.storage_fault, Some(StorageFaultV25::RevokedTombstone));
            assert!(reopen_corrupt.v5_store().vault.is_none());
            assert!(reopen_corrupt.v5_store().sdir.is_none());
            assert!(reopen_corrupt.v5_store().revoked_freeze_bundle.is_none());
            assert!(reopen_corrupt.v5_store().revoked_device_attest_sk.is_none());
            assert_eq!(reopen_corrupt.handle_get_frozen_bundle_v25(), Err(TaError::StorageError));
        }

        #[test]
        fn p2_4_admin_xmss_leaf_watermark_isolated_without_double_signing() {
            use ed25519_dalek::Signer;
            use tz_signer_core::crypto::admin_auth_v25::{
                compute_admin_signing_digest_v6, verify_admin_signatures_v25,
            };
            use tz_signer_core::crypto::xmss_v25;
            use tz_signer_core::crypto::CryptoError;
            use tz_signer_wire::admin_auth_v25::{AdminKeyV25, AdminSignatureV25};
            use tz_signer_wire::NetworkClass;

            let admin = SigningKey::from_bytes(&[0x65; 32]);
            let seed = [0x39; 32];
            let (pk_raw, cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&seed, 4).unwrap();
            let pk = tz_signer_wire::pq_v25::LeanXmssV25PublicKey::from_bytes(pk_raw.to_bytes());
            let signers = [AdminKeyV25 {
                ed25519_pk: admin.verifying_key().to_bytes(),
                xmss: Some(pk.clone()),
            }];
            let (dev_pk, init_id, gvr, nonce) = ([0x11; 32], [0x22; 32], [0x4b; 32], 2u64);
            let raw_action = b"isolated-watermark-check";
            let digest = compute_admin_signing_digest_v6(
                &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet, nonce, raw_action,
            );
            let mut msg = [0u8; 40];
            msg[..32].copy_from_slice(&digest);
            msg[32..].copy_from_slice(&nonce.to_be_bytes());
            // Single XMSS signature ever produced on leaf 2 (zero double-signing on any leaf!).
            let sig_leaf2 = xmss_v25::sign_from_seed_cache(&seed, &pk, &cache, &msg, 2).unwrap();
            let sigs = [AdminSignatureV25 {
                signer_index: 0,
                ed25519_sig: admin.sign(&digest).to_bytes(),
                xmss_sig: Some(sig_leaf2),
            }];

            // Positive control: with watermark Some(1), the EXACT envelope verifies 100% valid!
            let (n_ok, leaves_ok) = verify_admin_signatures_v25(
                &signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet,
                1, &[Some(1)], nonce, raw_action, &sigs,
            ).unwrap();
            assert_eq!((n_ok, leaves_ok), (2, vec![Some(2)]));

            // Falsifiable watermark isolation: EXACT same valid envelope & message rejected ONLY
            // because last_xmss_leaves is >= 2 (equal leaf 2 and higher leaf 3).
            assert_eq!(
                verify_admin_signatures_v25(
                    &signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet,
                    1, &[Some(2)], nonce, raw_action, &sigs,
                ),
                Err(CryptoError::UnauthorizedAdmin),
                "leaf == prev_watermark must fail watermark guard even when XMSS signature is valid"
            );
            assert_eq!(
                verify_admin_signatures_v25(
                    &signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet,
                    1, &[Some(3)], nonce, raw_action, &sigs,
                ),
                Err(CryptoError::UnauthorizedAdmin),
                "leaf < prev_watermark must fail watermark guard even when XMSS signature is valid"
            );
        }
    }
}
