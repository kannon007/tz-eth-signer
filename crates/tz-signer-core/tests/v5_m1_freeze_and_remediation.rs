#![cfg(feature = "experimental-suites")]

//! V5 M1 multi-slot freeze, Bug B (`CMD_FINALIZE_BATCH_V25` 2048 B cap), and P1/P2 remediation tests.

#[cfg(feature = "v25-dev-unlocked")]
#[path = "common/v25.rs"]
mod v25;

#[cfg(feature = "v25-dev-unlocked")]
mod m1_multislot_freeze {
    use super::v25::*;
    use ed25519_dalek::SigningKey;
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_core::ledger::storage::{V5_OBJ_ANCHOR, V5_OBJ_FREEZE_BUNDLE};
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
    use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode};
    use tz_signer_wire::pq_v25_ext::{BootStateV25, Eip8559IntervalV25, StorageFaultV25};
    use tz_signer_wire::pq_v25_handover::{Eip8559BoardFreezeRequestV25, SlotHandoverStateV25};
    use tz_signer_wire::{EpochLease, TaError};
    use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
    use tz_v5::handover::{compute_target_bound_transfer_id, ATTEST_SCHEMA_VERSION_V1};

    #[test]
    fn multislot_atomic_freeze_phase_a_crash_f3_reexport_board_c_replay_and_board_b_unlock() {
        let admin = SigningKey::from_bytes(&[0x51; 32]);
        let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
        let (mut eng_a, ctx_a) = boot_board([0x11; 32], &admin, lease);
        let (mut eng_b, ctx_b) = boot_board([0x22; 32], &admin, lease);
        let (mut eng_c, ctx_c) = boot_board([0x33; 32], &admin, lease);

        let mut nonce_a = 0u64;
        let info0 = gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce_a, 0, 6, V5Mode::Orbit, Erc8517Role::Validator, Some(0), Some(0));
        let info1 = gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce_a, 1, 6, V5Mode::Orbit, Erc8517Role::Builder, Some(1), Some(0));
        let info2 = gen_pop_register_pruned(&mut eng_a, &admin, &mut nonce_a, 2, 6, V5Mode::Fixed, Erc8517Role::Validator, Some(2), Some(5));

        eng_a.handle_sign_v25(&sign_req(0, Some(1), make_block_duty(64, 0x10))).unwrap();
        eng_a.handle_sign_v25(&exit_req(1, Some(1), 1)).unwrap();
        eng_a.handle_sign_v25(&exit_req(2, Some(0), 2)).unwrap();

        let vault_a = eng_a.v5_store().vault.as_ref().unwrap();
        let seeds = [
            (0u8, V5Mode::Orbit, Erc8517Role::Validator, info0.xmss_pk.unwrap(), vault_a.slot(0).unwrap().xmss_seed.unwrap(), vault_a.slot(0).unwrap().bls_sk),
            (1u8, V5Mode::Orbit, Erc8517Role::Builder, info1.xmss_pk.unwrap(), vault_a.slot(1).unwrap().xmss_seed.unwrap(), None),
            (2u8, V5Mode::Fixed, Erc8517Role::Validator, info2.xmss_pk.unwrap(), vault_a.slot(2).unwrap().xmss_seed.unwrap(), vault_a.slot(2).unwrap().bls_sk),
        ];
        assert_eq!(eng_a.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

        let target_nonce = [0x9F; 32];
        let freeze_action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
            target_device_pk: ctx_b.0, target_nonce,
        });
        let freeze_frame = make_v5_admin_frame(ctx_a, &admin, nonce_a + 1, &freeze_action);

        let assert_ram_scrubbed = |e: &V5Eng| {
            let s = e.v5_store();
            assert!(s.vault.is_none() && s.sdir.is_none() && s.swm.is_none() && s.cold.is_none() && s.ceremony.is_none() && s.revoked_device_attest_sk.is_none());
        };

        // Fault 1: 1st AnchorV5 write fails (admin nonce snapshot) -> poison RAM, cold reopen P5Sealed.
        let mut st1 = eng_a.storage().clone();
        st1.fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
        let mut eng1 = reopen_eng(st1, 0x12);
        assert_eq!(eng1.handle_admin_v25(&freeze_frame), Err(TaError::StorageError));
        assert_ram_scrubbed(&eng1);
        let re1 = reopen_eng(eng1.storage().clone(), 0x13);
        assert_eq!(re1.handle_status_v25().unwrap().boot_state, BootStateV25::P5Sealed);
        assert_eq!(re1.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

        // Fault 2: 2nd REVOKED AnchorV5 write fails AFTER Phase A TZF2 persist -> scrub RAM, cold reopen P5Sealed,
        // re-export & unverified CMD_EIP8559_IMPORT_V25 refused with 0 RPMB writes.
        let mut st2 = eng_a.storage().clone();
        st2.fail_next_raw_write = Some(V5_OBJ_ANCHOR.to_vec());
        st2.fail_next_raw_write_skip = 1;
        let mut eng2 = reopen_eng(st2, 0x15);
        assert_eq!(eng2.handle_admin_v25(&freeze_frame), Err(TaError::StorageError));
        assert!(eng2.storage().snapshot_raw(V5_OBJ_FREEZE_BUNDLE).is_some());
        assert_ram_scrubbed(&eng2);
        let mut re2 = reopen_eng(eng2.storage().clone(), 0x16);
        let st_re2 = re2.handle_status_v25().unwrap();
        assert_eq!((st_re2.boot_state, st_re2.v25_admin_nonce), (BootStateV25::P5Sealed, nonce_a + 1));
        let w_re2 = re2.storage().raw_write_counter;
        assert_eq!(re2.handle_get_frozen_bundle_v25(), Err(TaError::PolicyViolation));
        let mut dummy_imp = plain_import_req(0, GVR, seeds[0].3.clone(), vec![Eip8559IntervalV25 { first: 0, last: 0 }], None, None, None, [0; 32]);
        dummy_imp.frozen = true;
        dummy_imp.require_verified_tombstone = true;
        dummy_imp.source_revocation_receipt = Some([0; 48]);
        dummy_imp.source_init_id = Some(ctx_a.1);
        dummy_imp.source_anchor_gen = Some(0);
        dummy_imp.source_manifest_hash = Some([0; 32]);
        dummy_imp.source_device_pk = Some(ctx_a.0);
        dummy_imp.handover_attestation_sig = Some([0; 64]);
        dummy_imp.target_nonce = Some(target_nonce);
        assert!(re2.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a + 2, &AdminActionV25::Eip8559Import(dummy_imp))).is_err());
        assert_eq!(re2.storage().raw_write_counter, w_re2);

        // Fault 3: 2nd REVOKED AnchorV5 readback failure -> scrub RAM, cold reopen enters F3 with byte-identical re-export!
        let mut st3 = eng_a.storage().clone();
        let w0 = st3.raw_write_count(V5_OBJ_ANCHOR);
        st3.fail_raw_read_at_write_count = Some((V5_OBJ_ANCHOR.to_vec(), w0 + 2));
        let mut eng3 = reopen_eng(st3, 0x17);
        assert_eq!(eng3.handle_admin_v25(&freeze_frame), Err(TaError::StorageError));
        assert!(eng3.storage().snapshot_raw(V5_OBJ_FREEZE_BUNDLE).is_some());
        assert_ram_scrubbed(&eng3);
        let mut st3_ok = eng3.storage().clone();
        st3_ok.fail_raw_read_at_write_count = None;
        let re3 = reopen_eng(st3_ok, 0x18);
        assert_eq!(re3.handle_status_v25().unwrap().boot_state, BootStateV25::F3);
        assert!(re3.v5_store().vault.is_none() && re3.v5_store().revoked_device_attest_sk.is_some());
        let re_from_phb_r = re3.handle_get_frozen_bundle_v25().unwrap();

        // Real whole-board atomic freeze on Board A.
        nonce_a += 1;
        let AdminResponseV25::Eip8559BoardFrozen(bundle) = eng_a
            .handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_a, &freeze_action))
            .unwrap()
        else { panic!("expected Eip8559BoardFrozen") };
        assert_eq!(postcard::to_allocvec(&re_from_phb_r).unwrap(), postcard::to_allocvec(&bundle).unwrap());
        assert_eq!((bundle.attest_schema_version, bundle.slots.len()), (ATTEST_SCHEMA_VERSION_V1, 3));
        assert!(bundle.slots.windows(2).all(|w| w[0].xmss_pk.as_bytes() < w[1].xmss_pk.as_bytes()));
        assert_eq!(eng_a.handle_status_v25().unwrap().boot_state, BootStateV25::F3);
        assert!(eng_a.v5_store().vault.is_none());

        // Cold reboot Board A in F3: 0-write byte-identical re-export.
        let reopened_a = reopen_eng(eng_a.storage().clone(), 0x14);
        let st_f3 = reopened_a.handle_status_v25().unwrap();
        assert_eq!((st_f3.boot_state, st_f3.storage_fault), (BootStateV25::F3, Some(StorageFaultV25::RevokedTombstone)));
        assert!(reopened_a.v5_store().vault.is_none() && reopened_a.v5_store().sdir.is_none());
        let w_f3 = reopened_a.storage().raw_write_counter;
        assert_eq!(reopened_a.handle_get_frozen_bundle_v25().unwrap(), bundle);
        assert_eq!(reopened_a.handle_get_frozen_bundle_v25().unwrap(), bundle);
        assert_eq!(reopened_a.storage().raw_write_counter, w_f3);

        // Import all 3 seeds onto Board B & Board C pinned to Board A.
        let (mut nonce_b, mut nonce_c) = (0u64, 0u64);
        for (slot_id, mode, role, pk, seed, bls_sk) in &seeds {
            for (eng_x, nx) in [(&mut eng_b, &mut nonce_b), (&mut eng_c, &mut nonce_c)] {
                *nx += 1;
                let AdminResponseV25::ValidatorGenerated(info) = eng_x.handle_admin_v25(&build_import_cmd(
                    eng_x, &admin, *nx, *slot_id, 6, *mode, *role, Some(ctx_a.0), *seed, *bls_sk, None,
                )).unwrap() else { panic!() };
                assert_eq!(info.xmss_pk.as_ref().unwrap(), pk);
            }
        }

        // Board C 3-shot replay + cross-board admin replay -> 0 RPMB writes!
        let w_c = eng_c.storage().raw_write_counter;
        let shot_a = board_slot_to_import_req(&bundle, 0, bundle.slots[0].slot_id);
        let forged_tid_c = compute_target_bound_transfer_id(&ctx_c.0, &target_nonce).unwrap();
        let mut shot_b = shot_a.clone();
        shot_b.transfer_id = forged_tid_c;
        let mut shot_c = shot_b.clone();
        let prev_a = AnchorV5::active(bundle.source_anchor_gen, bundle.source_manifest_hash).unwrap();
        shot_c.source_revocation_receipt = Some(compute_revocation_anchor(bundle.source_init_id, &prev_a, forged_tid_c).unwrap().encode().unwrap());
        for (req, expect) in [(shot_a, TaError::PolicyViolation), (shot_b, TaError::PolicyViolation), (shot_c, TaError::InvalidSignature)] {
            assert_eq!(eng_c.handle_eip8559_import_v25(&make_v5_admin_frame(ctx_c, &admin, nonce_c + 1, &AdminActionV25::Eip8559Import(req))), Err(expect));
        }
        assert_eq!(eng_c.handle_admin_v25(&make_v5_admin_frame(ctx_a, &admin, nonce_c + 1, &freeze_action)), Err(TaError::UnauthorizedAdmin));
        assert_eq!(eng_c.storage().raw_write_counter, w_c);
        assert!(eng_c.handle_status_v25().unwrap().slots.iter().all(|s| s.handover_state == SlotHandoverStateV25::HandoverLocked));

        // Board B unlocks all 3 slots, cold reboots, and signs fresh verified leaves on all 3!
        for (idx, s) in bundle.slots.iter().enumerate() {
            nonce_b += 1;
            let resp = eng_b.handle_eip8559_import_v25(&make_v5_admin_frame(
                ctx_b, &admin, nonce_b, &AdminActionV25::Eip8559Import(board_slot_to_import_req(&bundle, idx, s.slot_id)),
            )).unwrap();
            assert!(resp.unlocked_handover_lock && resp.verified_tombstone);
        }
        let mut reopened_b = reopen_eng(eng_b.storage().clone(), 0x24);
        assert!(reopened_b.handle_status_v25().unwrap().slots.iter().all(|s| s.handover_state == SlotHandoverStateV25::UnlockedByTombstone));
        for (idx, req) in [
            (0, sign_req(0, Some(2), make_block_duty(65, 0x20))),
            (1, exit_req(1, Some(2), 2)),
            (2, exit_req(2, Some(1), 3)),
        ] {
            let s = reopened_b.handle_sign_v25(&req).unwrap();
            xmss_v25::verify(&seeds[idx].3, &s.signing_message.try_to_array().unwrap(), &s.signature).unwrap();
        }
    }
}

mod p1_p2_remediation {
    use tz_signer_core::v5_engine::{
        is_v25_cmd, min_output_capacity_v25, V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES,
    };
    #[cfg(feature = "v25-dev-unlocked")]
    use tz_signer_core::v5_engine::V25_UART_LOG_MAX_BOARD_BYTES;
    use tz_signer_wire::*;

    #[test]
    fn p2_6_and_bug_b_all_15_v25_commands_capacity_and_finalize_batch_2048b_cap() {
        assert!(!is_v25_cmd(CMD_INIT_V25 - 1) && !is_v25_cmd(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 + 1));
        assert_eq!(min_output_capacity_v25(CMD_GET_STATUS, &[], 0), None);
        assert_eq!(V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES, 2048);

        let all_15: Vec<u32> = (CMD_INIT_V25..=CMD_EXPORT_VRF_LEVEL10_ROOTS_V25).collect();
        assert_eq!(all_15.len(), 15);
        for &cmd in &all_15 {
            assert!(is_v25_cmd(cmd));
            let cap = min_output_capacity_v25(cmd, &[], 0).unwrap();
            #[cfg(not(feature = "v25-dev-unlocked"))]
            assert_eq!(cap, 64);
            #[cfg(feature = "v25-dev-unlocked")]
            assert!(cap >= 64);
        }

        #[cfg(feature = "v25-dev-unlocked")]
        {
            use tz_signer_wire::pq_v25::{
                Erc8517Role, FinalizeBatchResponseV25, LeanXmssV25PublicKey, V5Mode, V5_ANCHOR_LEN,
                V5_MAX_CLOSED_INTERVALS,
            };
            use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;
            use tz_signer_wire::pq_v25_handover::{
                Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25,
                Eip8559BoardFrozenSlotV25,
            };

            // Bug B: worst-case 64-subchunk b=32 Validator FinalizeBatchResponseV25 (16 XMSS + 16 VRF
            // roots + xmss_pk = Some + finalized = true) exceeds old 1024 B cap and fits <= 2048 B!
            let cap_fb = min_output_capacity_v25(CMD_FINALIZE_BATCH_V25, &[], 0).unwrap();
            assert_eq!(cap_fb, V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES);
            let worst_fb = FinalizeBatchResponseV25 {
                committed: 64,
                next_chunk: 4096,
                next_subchunk: 0,
                finalized: true,
                xmss_pk: Some(LeanXmssV25PublicKey::from_bytes([0xAA; 40])),
                public_param: [0xAB; 20],
                level10_roots: (0..16u32).map(|i| (4_194_288 + i, [i as u8; 20])).collect(),
                vrf_level10_roots: (0..16u32).map(|i| (4_194_288 + i, [i as u8; 40])).collect(),
                error: None,
            };
            let fb_framed = encode_frame(&TaResult::Ok(worst_fb)).unwrap();
            assert!(
                fb_framed.len() > 1024 && fb_framed.len() <= cap_fb,
                "Bug B: expected 1024 < {} <= {}",
                fb_framed.len(),
                cap_fb
            );

            let freeze_env = encode_frame(&AdminCommandEnvelopeV25 {
                nonce: 1,
                raw_action: postcard::to_allocvec(&AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                    target_device_pk: [0x11; 32], target_nonce: [0x22; 32],
                })).unwrap(),
                signatures: Vec::new(),
            }).unwrap();

            for (slots, expected_cap) in [(0, 1536), (1, 1536), (31, 512 + 31 * 640), (32, 512 + 32 * 640), (48, 512 + 48 * 640), (49, 512 + 48 * 640)] {
                let cap_adm = min_output_capacity_v25(CMD_ADMIN_V25, &freeze_env, slots).unwrap();
                assert_eq!(cap_adm, expected_cap);
                assert_eq!(min_output_capacity_v25(CMD_GET_FROZEN_BUNDLE_V25, &[], slots), Some(expected_cap));
                assert!(cap_adm <= V25_UART_LOG_MAX_BOARD_BYTES);
            }
            for (cmd, slots, expected) in [
                (CMD_REVEAL_VRF_V25, 0, 1536),
                (CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, 0, 1024),
                (CMD_EXPORT_LEVEL10_ROOTS_V25, 0, 512),
                (CMD_STATUS_V25, 48, 640 + 48 * 160),
                (CMD_STATUS_V25, 49, 640 + 48 * 160),
                (CMD_GET_PUBKEYS_V25, 48, 64 + 48 * 160),
            ] {
                assert_eq!(min_output_capacity_v25(cmd, &[], slots), Some(expected));
            }

            let max_iv: Vec<_> = (0..V5_MAX_CLOSED_INTERVALS as u32).map(|i| Eip8559IntervalV25 { first: i * 1000, last: i * 1000 + 500 }).collect();
            let worst_bundle = Eip8559BoardFreezeResponseV25 {
                format_version: 6, attest_schema_version: 1, genesis_validators_root: [0x4b; 32],
                source_init_id: [0x11; 32], source_device_pk: [0x22; 32], source_anchor_gen: u64::MAX,
                source_manifest_hash: [0x33; 32], target_device_pk: [0x44; 32], target_nonce: [0x55; 32],
                transfer_id: [0x66; 32], revocation_receipt: [0x77; V5_ANCHOR_LEN],
                slots: (0..48u8).map(|sid| Eip8559BoardFrozenSlotV25 {
                    slot_id: sid, role: Erc8517Role::Validator, xmss_pk: LeanXmssV25PublicKey::from_bytes([sid; 40]),
                    mode: V5Mode::Orbit, closed_intervals: max_iv.clone(),
                    highest_block_slot: Some(u64::MAX), highest_source_epoch: Some(u64::MAX - 1),
                    highest_target_epoch: Some(u64::MAX), handover_digest: [0x88; 32], handover_attestation_sig: [0x99; 64],
                }).collect(),
            };
            let framed = encode_frame(&TaResult::Ok(AdminResponseV25::Eip8559BoardFrozen(worst_bundle))).unwrap();
            assert!(framed.len() <= min_output_capacity_v25(CMD_ADMIN_V25, &freeze_env, 48).unwrap());
            assert!(framed.len() <= V25_UART_LOG_MAX_BOARD_BYTES);
        }
    }

    #[cfg(feature = "v25-dev-unlocked")]
    mod unlocked_tests {
        use super::super::v25::*;
        use ed25519_dalek::{Signer, SigningKey};
        use tz_signer_core::crypto::admin_auth_v25::{compute_admin_signing_digest_v6, verify_admin_signatures_v25};
        use tz_signer_core::crypto::{xmss_v25, CryptoError};
        use tz_signer_core::ledger::storage::V5_OBJ_FREEZE_BUNDLE;
        use tz_signer_core::ledger::RawObjectState;
        use tz_signer_core::v5_engine::V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES;
        use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminKeyV25, AdminResponseV25, AdminSignatureV25};
        use tz_signer_wire::pq_v25::{
            Erc8517Role, ExportLevel10RootsRequestV25, FinalizeBatchRequestV25,
            GenerateValidatorRequestV25, LeanXmssV25PublicKey, V5Mode,
        };
        use tz_signer_wire::pq_v25_ext::{BootStateV25, DisableValidatorV25, Eip8559IntervalV25, StorageFaultV25};
        use tz_signer_wire::pq_v25_handover::{
            Eip8559BoardFreezeRequestV25, EmergencySkipAheadRecoverV25, SlotHandoverStateV25,
        };
        use tz_signer_wire::pq_v25_vrf::ExportVrfLevel10RootsRequestV25;
        use tz_signer_wire::{encode_frame, EpochLease, NetworkClass, TaError, TaResult, ValidatorSlotId};
        use tz_test_support::MemoryStorage;

        #[test]
        fn bug_b_real_64_subchunk_validator_finalize_batch_fits_within_2048b() {
            let admin = SigningKey::from_bytes(&[0x6A; 32]);
            let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
            let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
            let ctx = board_ctx(&eng);
            eng.handle_admin_v25(&make_v5_admin_frame(
                ctx, &admin, 1,
                &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                    slot_id: 0, log_lifetime: 32, mode: V5Mode::Orbit,
                    role: Erc8517Role::Validator, erc8517_account: None,
                }),
            )).unwrap();
            let resp = eng.handle_finalize_batch_v25(&FinalizeBatchRequestV25 {
                slot_id: ValidatorSlotId(0), chunk_index: 0, start_subchunk: 0, count: 64,
            }).unwrap();
            assert_eq!((resp.committed, resp.level10_roots.len(), resp.vrf_level10_roots.len()), (64, 16, 16));
            let encoded = encode_frame(&TaResult::Ok(resp)).unwrap();
            assert!(encoded.len() > 1024 && encoded.len() <= V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES, "len={}", encoded.len());
        }

        #[test]
        fn p1_2_orbit_builder_recovery_prefix_lower_bound_and_source_bound_zero_epoch() {
            let admin = SigningKey::from_bytes(&[0x61; 32]);
            let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
            let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
            let ctx = board_ctx(&eng);
            let src_pk = SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes();
            eng.handle_admin_v25(&build_import_cmd(&eng, &admin, 1, 0, 6, V5Mode::Orbit, Erc8517Role::Builder, None, [0x41; 32], None, None)).unwrap();
            eng.handle_admin_v25(&build_import_cmd(&eng, &admin, 2, 1, 6, V5Mode::Orbit, Erc8517Role::Builder, Some(src_pk), [0x42; 32], None, None)).unwrap();

            let mk_rec = |slot_id, id_b, last, min_ep| AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                slot_id, recovery_id: [id_b; 32], skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last }],
                new_lease: EpochLease { min_epoch: min_ep, max_epoch: 500 },
                min_block_slot: None, min_source_epoch: None, min_target_epoch: None,
            });
            let w0 = eng.storage().raw_write_counter;
            assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &mk_rec(0, 0x11, 0, 0))), Err(TaError::PolicyViolation));
            assert_eq!(eng.storage().raw_write_counter, w0);
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 3, &mk_rec(0, 0x12, 1, 0))).unwrap();
            assert_eq!(eng.handle_status_v25().unwrap().slots[0].handover_state, SlotHandoverStateV25::UnlockedByEmergencySkip);

            let w1 = eng.storage().raw_write_counter;
            assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &mk_rec(1, 0x13, 1, 0))), Err(TaError::PolicyViolation));
            assert_eq!(eng.storage().raw_write_counter, w1);
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, 4, &mk_rec(1, 0x14, 1, 1))).unwrap();
        }

        #[test]
        fn p2_4_p1_1_p2_6_active_slot_count_tombstones_pruned_rejects_and_corrupt_f3_bundle() {
            let admin = SigningKey::from_bytes(&[0x62; 32]);
            let lease = EpochLease { min_epoch: 0, max_epoch: 500 };
            let mut eng = init_v5_engine_with(MemoryStorage::new(), &admin, CHAIN_ID, V5Mode::Orbit, lease);
            let ctx = board_ctx(&eng);
            let mut nonce = 0u64;
            for sid in 0..3u8 {
                gen_pop_register_pruned(&mut eng, &admin, &mut nonce, sid, 4, V5Mode::Orbit, Erc8517Role::Validator, Some(u32::from(sid)), Some(0));
            }
            assert_eq!((eng.handle_status_v25().unwrap().active_slot_count, eng.handle_get_status().unwrap().active_slot_count), (3, 3));
            assert_eq!(eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 { slot_id: 0, start_subtree: 0, count: 1 }), Err(TaError::PolicyViolation));
            assert_eq!(eng.handle_export_vrf_level10_roots_v25(&ExportVrfLevel10RootsRequestV25 { slot_id: 0, start_subtree: 0, count: 1 }), Err(TaError::PolicyViolation));

            nonce += 1;
            eng.handle_admin_v25(&make_v5_admin_frame(ctx, &admin, nonce, &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 1 }))).unwrap();
            let (st25, st_c) = (eng.handle_status_v25().unwrap(), eng.handle_get_status().unwrap());
            assert_eq!((st25.slots.len(), st25.active_slot_count, st_c.slot_count, st_c.active_slot_count, eng.v5_store().active_slot_count()), (3, 2, 3, 2, 2));
            assert_eq!(eng.handle_export_level10_roots_v25(&ExportLevel10RootsRequestV25 { slot_id: 1, start_subtree: 0, count: 1 }), Err(TaError::PolicyViolation));

            let (_, ctx_b) = boot_board([0x72; 32], &admin, lease);
            nonce += 1;
            let AdminResponseV25::Eip8559BoardFrozen(bundle) = eng.handle_admin_v25(&make_v5_admin_frame(
                ctx, &admin, nonce,
                &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 { target_device_pk: ctx_b.0, target_nonce: [0x55; 32] }),
            )).unwrap() else { panic!() };
            assert!(bundle.slots.len() == 2 && !bundle.slots.iter().any(|s| s.slot_id == 1));

            let mut corrupt_st = eng.storage().clone();
            let mut bad_b = corrupt_st.snapshot_raw(V5_OBJ_FREEZE_BUNDLE).unwrap();
            bad_b[10] ^= 0xFF;
            corrupt_st.overwrite_raw(V5_OBJ_FREEZE_BUNDLE, RawObjectState::Present(bad_b));
            let re = reopen_eng(corrupt_st, 0x73);
            let st_r = re.handle_status_v25().unwrap();
            assert_eq!((st_r.boot_state, st_r.storage_fault), (BootStateV25::F3, Some(StorageFaultV25::RevokedTombstone)));
            assert!(re.v5_store().vault.is_none() && re.v5_store().sdir.is_none() && re.v5_store().revoked_freeze_bundle.is_none() && re.v5_store().revoked_device_attest_sk.is_none());
            assert_eq!(re.handle_get_frozen_bundle_v25(), Err(TaError::StorageError));
        }

        #[test]
        fn p2_4_admin_xmss_leaf_watermark_isolated_without_double_signing() {
            let admin = SigningKey::from_bytes(&[0x65; 32]);
            let seed = [0x39; 32];
            let (pk_raw, cache) = lean_xmss_v25::generate_from_seed_log_lifetime(&seed, 4).unwrap();
            let pk = LeanXmssV25PublicKey::from_bytes(pk_raw.to_bytes());
            let signers = [AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: Some(pk.clone()) }];
            let (dev_pk, init_id, gvr, nonce, raw) = ([0x11; 32], [0x22; 32], [0x4b; 32], 2u64, b"isolated-watermark-check");
            let digest = compute_admin_signing_digest_v6(&dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet, nonce, raw);
            let mut msg = [0u8; 40];
            msg[..32].copy_from_slice(&digest);
            msg[32..].copy_from_slice(&nonce.to_be_bytes());
            let sigs = [AdminSignatureV25 {
                signer_index: 0, ed25519_sig: admin.sign(&digest).to_bytes(),
                xmss_sig: Some(xmss_v25::sign_from_seed_cache(&seed, &pk, &cache, &msg, 2).unwrap()),
            }];
            let verify = |prev| verify_admin_signatures_v25(&signers, 1, &dev_pk, &init_id, &gvr, CHAIN_ID, NetworkClass::Mainnet, 1, &[prev], nonce, raw, &sigs);
            assert_eq!(verify(Some(1)).unwrap(), (2, vec![Some(2)]));
            for bad_prev in [Some(2), Some(3)] {
                assert_eq!(verify(bad_prev), Err(CryptoError::UnauthorizedAdmin));
            }
        }
    }
}
