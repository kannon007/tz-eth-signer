//! V5 QEMU acceptance Phase 3f (M1 multi-slot freeze/re-export) and Phase 3g (M2 interop).

mod multislot_freeze {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Serialize};
    use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
    use tz_signer_wire::commands::IMPORT_KEY_V5_DOMAIN;
    use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode};
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, Eip8559ImportRequestV25, Eip8559IntervalV25, SignV25Request, StorageFaultV25,
        ValidatorTargetV25,
    };
    use tz_signer_wire::pq_v25_handover::{
        Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, EmergencySkipAheadRecoverV25,
        ImportValidatorV25, SlotHandoverStateV25, V5KeyImportSecret,
    };
    use tz_signer_wire::{EpochLease, NetworkClass, TaError};
    use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
    use tz_v5::handover::{compute_target_bound_transfer_id, ATTEST_SCHEMA_VERSION_V1};

    use crate::tee::{TeeClient, CHAIN_ID, GVR};
    use crate::v25_accept_v5_common::{
        bundle_to_13059_json, sign_and_verify_blk, sign_blk_req, slot_handover_state,
    };
    use crate::v25_accept_v5_common::{
        make_exit_duty, make_hybrid_admin_env_v25, make_hybrid_init_v25_req, verify_v25_sig,
        HybridAdmin,
    };
    use crate::v25_accept_v5_ledger::{merge_into_global_ledger, AdminSigLedger};
    use crate::v25_harness::hex_prefixed;

    const MS_PREINIT_FILE: &str = "v5-multislot-board-b-preinit.json";
    const MS_BUNDLE_FILE: &str = "v5-multislot-bundle.json";
    const MS_TARGET_NONCE: [u8; 32] = [0x6E; 32];
    const MS_SLOTS: [(u8, V5Mode, Erc8517Role, [u8; 32]); 3] = [
        (0, V5Mode::Orbit, Erc8517Role::Validator, [0xA0; 32]),
        (1, V5Mode::Orbit, Erc8517Role::Builder, [0xA1; 32]),
        (2, V5Mode::Fixed, Erc8517Role::Validator, [0xA2; 32]),
    ];

    #[derive(Serialize, Deserialize)]
    struct MsBoardBPreinit {
        init_id_b: [u8; 32],
        device_attest_pk_b: [u8; 32],
        import_x25519_pk_b: [u8; 32],
        admins_b: Vec<HybridAdmin>,
    }

    #[derive(Serialize, Deserialize)]
    struct MsBundleState {
        init_id_a: [u8; 32],
        device_attest_pk_a: [u8; 32],
        device_attest_pk_b: [u8; 32],
        admins_a_next_leaves: Vec<u32>,
        ledger_a: AdminSigLedger,
        bundle: Eip8559BoardFreezeResponseV25,
        bundle_wire_bytes: Vec<u8>,
        cross_board_admin_env: tz_signer_wire::AdminCommandEnvelopeV25,
    }

    fn sibling_path(state_path: &str, name: &str) -> PathBuf {
        Path::new(state_path).parent().unwrap_or_else(|| Path::new(".")).join(name)
    }

    fn make_ms_admins(ed_base: u8, xmss_base: u8) -> Vec<HybridAdmin> {
        vec![
            HybridAdmin::generate([ed_base; 32], [xmss_base; 32]),
            HybridAdmin::generate([ed_base + 1; 32], [xmss_base + 1; 32]),
        ]
    }

    #[allow(clippy::too_many_arguments)]
    fn import_ms_slot(
        tee: &mut TeeClient,
        dev_pk: &[u8; 32],
        init_id: &[u8; 32],
        imp_pk: &[u8; 32],
        admins: &mut [HybridAdmin],
        nonce: u64,
        slot_id: u8,
        mode: V5Mode,
        role: Erc8517Role,
        expected_src: Option<[u8; 32]>,
        seed: [u8; 32],
        ledger: &mut AdminSigLedger,
    ) -> LeanXmssV25PublicKey {
        let vrf_seed = (role == Erc8517Role::Validator).then_some([0x80u8.wrapping_add(slot_id); 32]);
        let pt = postcard::to_allocvec(&V5KeyImportSecret { xmss_seed: seed, bls_sk: None, vrf_seed }).unwrap();
        let (eph_pk, ciphertext) = encrypt_pq_envelope(
            IMPORT_KEY_V5_DOMAIN, &[0x55u8.wrapping_add(slot_id); 32], imp_pk, init_id,
            &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce,
        ).expect("encrypt ms import");
        let env = make_hybrid_admin_env_v25(
            dev_pk, init_id, admins, &[0, 1], nonce,
            &AdminActionV25::ImportValidator(ImportValidatorV25 {
                slot_id, log_lifetime: 6, mode, role, erc8517_account: None,
                expected_source_device_pk: expected_src, ephemeral_x25519_pk: eph_pk, ciphertext,
            }),
            ledger,
        );
        let AdminResponseV25::ValidatorGenerated(info) = tee.admin_v25(&env).expect("ms ImportValidator")
        else { panic!("expected ValidatorGenerated") };
        info.xmss_pk.expect("40B xmss_pk")
    }

    fn slot_to_13059_import(bundle: &Eip8559BoardFreezeResponseV25, idx: usize) -> Eip8559ImportRequestV25 {
        let s = &bundle.slots[idx];
        Eip8559ImportRequestV25 {
            format_version: bundle.format_version, slot_id: s.slot_id,
            genesis_validators_root: bundle.genesis_validators_root, xmss_pk: s.xmss_pk.clone(),
            closed_intervals: s.closed_intervals.clone(), highest_block_slot: s.highest_block_slot,
            highest_source_epoch: s.highest_source_epoch, highest_target_epoch: s.highest_target_epoch,
            source_revocation_receipt: Some(bundle.revocation_receipt), transfer_id: bundle.transfer_id,
            frozen: true, source_init_id: Some(bundle.source_init_id),
            source_anchor_gen: Some(bundle.source_anchor_gen),
            source_manifest_hash: Some(bundle.source_manifest_hash),
            source_device_pk: Some(bundle.source_device_pk),
            handover_attestation_sig: Some(s.handover_attestation_sig),
            require_verified_tombstone: true, target_nonce: Some(bundle.target_nonce),
            signed_blocks: Vec::new(), signed_attestations: Vec::new(),
        }
    }

    pub fn run_v5_multislot_board_b_preinit(state_path: &str) {
        let mut tee = TeeClient::open();
        assert_eq!(tee.status_v25().expect("B2 B0").boot_state, BootStateV25::B0);
        let mut admins_b = make_ms_admins(0x41, 0x45);
        let mut ledger = AdminSigLedger::default();
        let req = make_hybrid_init_v25_req(
            &mut admins_b, &[0, 1], V5Mode::Orbit, 500, InitStageV25::FullBootstrap, None, true, &mut ledger,
        );
        assert_eq!(tee.init_v25(&req).expect("B2 init").boot_state, BootStateV25::P5Sealed);
        let global_sigs = merge_into_global_ledger(state_path, "v5-multislot-board-b-preinit", &ledger);
        let st = tee.status_v25().expect("B2 status");
        let pre = MsBoardBPreinit {
            init_id_b: st.init_id.unwrap(), device_attest_pk_b: st.device_attest_pk.unwrap(),
            import_x25519_pk_b: st.import_x25519_pk.unwrap(), admins_b,
        };
        fs::write(sibling_path(state_path, MS_PREINIT_FILE), serde_json::to_vec(&pre).unwrap()).unwrap();
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-multislot-board-b-preinit",
                "device_attest_pk_b": hex_prefixed(&pre.device_attest_pk_b),
                "global_unique_admin_xmss_sigs": global_sigs
            })
        );
    }

    pub fn run_v5_multislot_board_a_freeze(state_path: &str) {
        let pre_b: MsBoardBPreinit =
            serde_json::from_slice(&fs::read(sibling_path(state_path, MS_PREINIT_FILE)).unwrap()).unwrap();
        let mut tee = TeeClient::open();
        assert_eq!(tee.status_v25().expect("A2 B0").boot_state, BootStateV25::B0);
        let mut admins_a = make_ms_admins(0x21, 0x31);
        let mut ledger = AdminSigLedger::default();
        let init_req = make_hybrid_init_v25_req(
            &mut admins_a, &[0, 1], V5Mode::Orbit, 500, InitStageV25::FullBootstrap, None, true, &mut ledger,
        );
        assert_eq!(tee.init_v25(&init_req).expect("A2 init").boot_state, BootStateV25::P5Sealed);
        let st = tee.status_v25().expect("A2 status");
        let (dev_a, id_a, imp_a) = (st.device_attest_pk.unwrap(), st.init_id.unwrap(), st.import_x25519_pk.unwrap());
        assert_eq!(tee.get_frozen_bundle_v25(), Err(TaError::PolicyViolation));

        let mut nonce = 0u64;
        let mut pks = Vec::new();
        for (slot_id, mode, role, seed) in MS_SLOTS {
            nonce += 1;
            let pk = import_ms_slot(
                &mut tee, &dev_a, &id_a, &imp_a, &mut admins_a, nonce, slot_id, mode, role, None, seed, &mut ledger,
            );
            nonce += 1;
            let (min_blk, min_src, min_tgt, skip_hi) = if role == Erc8517Role::Builder {
                (None, None, None, 2u32)
            } else {
                (Some(10), Some(0), Some(1), 2u32)
            };
            let skip_iv = if mode == V5Mode::Fixed {
                vec![Eip8559IntervalV25 { first: 0, last: 2 }]
            } else {
                vec![Eip8559IntervalV25 { first: 0, last: skip_hi }]
            };
            let rec = make_hybrid_admin_env_v25(
                &dev_a, &id_a, &mut admins_a, &[0, 1], nonce,
                &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
                    slot_id, recovery_id: [0xC0 + slot_id; 32], skip_closed_intervals: skip_iv,
                    new_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
                    min_block_slot: min_blk, min_source_epoch: min_src, min_target_epoch: min_tgt,
                }),
                &mut ledger,
            );
            tee.admin_v25(&rec).expect("A2 unlock ms slot");
            pks.push(pk);
        }

        // Sign real duties across all 3 active slots before whole-board freeze.
        sign_and_verify_blk(&mut tee, &pks[0], 0, 3, 20, 0x10);
        let b1 = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(1), leaf_index: Some(3), duty: make_exit_duty(1, 1), upper_path: None,
            })
            .expect("A2 Builder slot 1 sign");
        verify_v25_sig(&pks[1], 3, &b1.signature, &b1.signing_message);
        let f2 = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(2), leaf_index: Some(3), duty: make_exit_duty(2, 2), upper_path: None,
            })
            .expect("A2 Fixed slot 2 sign");
        verify_v25_sig(&pks[2], 3, &f2.signature, &f2.signing_message);

        // Prepare a valid Board-A V6 admin envelope at nonce=4 (for Board C cross-board admin replay test).
        let cross_board_admin_env = make_hybrid_admin_env_v25(
            &dev_a, &id_a, &mut admins_a, &[0, 1], 4,
            &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                target_device_pk: pre_b.device_attest_pk_b, target_nonce: MS_TARGET_NONCE,
            }),
            &mut ledger,
        );

        // Whole-board atomic freeze of all 3 active slots!
        nonce += 1;
        let freeze_env = make_hybrid_admin_env_v25(
            &dev_a, &id_a, &mut admins_a, &[0, 1], nonce,
            &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                target_device_pk: pre_b.device_attest_pk_b, target_nonce: MS_TARGET_NONCE,
            }),
            &mut ledger,
        );
        let AdminResponseV25::Eip8559BoardFrozen(bundle) = tee.admin_v25(&freeze_env).expect("Eip8559FreezeBoard")
        else {
            panic!("expected Eip8559BoardFrozen")
        };
        assert_eq!(bundle.attest_schema_version, ATTEST_SCHEMA_VERSION_V1);
        assert_eq!(bundle.slots.len(), 3);
        assert!(bundle.slots.windows(2).all(|w| w[0].xmss_pk.as_bytes() < w[1].xmss_pk.as_bytes()));
        assert_eq!(tee.status_v25().expect("A2 F3").boot_state, BootStateV25::F3);

        let global_sigs = merge_into_global_ledger(state_path, "v5-multislot-board-a-freeze", &ledger);
        let json_13059 = serde_json::to_string_pretty(&bundle_to_13059_json(&bundle)).unwrap() + "\n";
        fs::write(sibling_path(state_path, "v5-multislot-13059.json"), json_13059.as_bytes()).unwrap();
        let bundle_wire_bytes = postcard::to_allocvec(&bundle).unwrap();
        let saved = MsBundleState {
            init_id_a: id_a, device_attest_pk_a: dev_a, device_attest_pk_b: pre_b.device_attest_pk_b,
            admins_a_next_leaves: admins_a.iter().map(|a| a.next_leaf).collect(),
            ledger_a: ledger, bundle, bundle_wire_bytes, cross_board_admin_env,
        };
        fs::write(sibling_path(state_path, MS_BUNDLE_FILE), serde_json::to_vec(&saved).unwrap()).unwrap();
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-multislot-board-a-freeze", "attest_schema_version": 1,
                "active_slots_frozen": 3, "boot_state": "F3", "global_unique_admin_xmss_sigs": global_sigs
            })
        );
    }

    /// Strictly read-only cold-boot mount check in F3 (calls ONLY CMD_STATUS_V25, ZERO re-exports)
    /// so host verifies mount overhead (0..=1) separately from 1st CMD_GET_FROZEN_BUNDLE_V25 (delta == 0).
    pub fn run_v5_multislot_f3_mount_check() {
        let mut tee = TeeClient::open();
        let st = tee.status_v25().expect("A2 cold reboot F3 mount status");
        assert_eq!(st.boot_state, BootStateV25::F3);
        assert_eq!(st.storage_fault, Some(StorageFaultV25::RevokedTombstone));
        println!(
            "{}",
            serde_json::json!({"phase": "v5-multislot-f3-mount-check", "boot_state": "F3", "reexport_called": false})
        );
    }

    pub fn run_v5_multislot_reexport_f3(state_path: &str) {
        let saved: MsBundleState =
            serde_json::from_slice(&fs::read(sibling_path(state_path, MS_BUNDLE_FILE)).unwrap()).unwrap();
        let mut tee = TeeClient::open();
        let st = tee.status_v25().expect("A2 cold reboot F3 status");
        assert_eq!(st.boot_state, BootStateV25::F3);
        assert_eq!(st.storage_fault, Some(StorageFaultV25::RevokedTombstone));

        let re1 = tee.get_frozen_bundle_v25().expect("F3 CMD_GET_FROZEN_BUNDLE_V25 #1");
        let re2 = tee.get_frozen_bundle_v25().expect("F3 CMD_GET_FROZEN_BUNDLE_V25 #2");
        assert_eq!(postcard::to_allocvec(&re1).unwrap(), saved.bundle_wire_bytes);
        assert_eq!(postcard::to_allocvec(&re2).unwrap(), saved.bundle_wire_bytes);
        assert_eq!(tee.sign_single_v25(&sign_blk_req(0, 4, 21, 0x22)), Err(TaError::StorageError));
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-multislot-reexport-f3",
                "cold_reboot_f3_idempotent_reexport_byte_identical": true,
                "slots_in_bundle": re1.slots.len()
            })
        );
    }

    pub fn run_v5_multislot_board_c_replay(state_path: &str) {
        let saved: MsBundleState =
            serde_json::from_slice(&fs::read(sibling_path(state_path, MS_BUNDLE_FILE)).unwrap()).unwrap();
        let mut tee = TeeClient::open();
        assert_eq!(tee.status_v25().expect("C2 B0").boot_state, BootStateV25::B0);
        // Use SAME admin keys as Board A (0x21/0x31) to prove TZ-SIGNER-ADMIN-V6 hardware binding blocks
        // cross-board admin replay, while allocating a strictly DISJOINT leaf range [32..64) vs A2 [0..32)!
        let mut admins_c = make_ms_admins(0x21, 0x31);
        for (i, a) in admins_c.iter_mut().enumerate() {
            a.next_leaf = saved.admins_a_next_leaves[i].max(32);
        }
        let mut ledger = saved.ledger_a.clone();
        let init_req = make_hybrid_init_v25_req(
            &mut admins_c, &[0, 1], V5Mode::Orbit, 500, InitStageV25::FullBootstrap, None, true, &mut ledger,
        );
        assert_eq!(tee.init_v25(&init_req).expect("C2 init").boot_state, BootStateV25::P5Sealed);
        let st_c = tee.status_v25().expect("C2 status");
        let (dev_c, id_c, imp_c) = (st_c.device_attest_pk.unwrap(), st_c.init_id.unwrap(), st_c.import_x25519_pk.unwrap());
        assert_ne!(dev_c, saved.device_attest_pk_a);
        assert_ne!(dev_c, saved.device_attest_pk_b);

        let mut nonce = 0u64;
        for (slot_id, mode, role, seed) in MS_SLOTS {
            nonce += 1;
            import_ms_slot(
                &mut tee, &dev_c, &id_c, &imp_c, &mut admins_c, nonce, slot_id, mode, role,
                Some(saved.device_attest_pk_a), seed, &mut ledger,
            );
        }
        let gen_before = tee.status_v25().expect("C2 pre-replay").manifest_gen;

        // Cross-board TZ-SIGNER-ADMIN-V6 admin replay (nonce=4, exact same admin keys!) -> UnauthorizedAdmin!
        assert_eq!(tee.admin_v25(&saved.cross_board_admin_env), Err(TaError::UnauthorizedAdmin));

        // Multi-slot #13059 3-shot replay on Board C:
        let shot_a = slot_to_13059_import(&saved.bundle, 0);
        let env_a = make_hybrid_admin_env_v25(
            &dev_c, &id_c, &mut admins_c, &[0, 1], nonce + 1, &AdminActionV25::Eip8559Import(shot_a.clone()), &mut ledger,
        );
        assert_eq!(tee.eip8559_import_v25(&env_a), Err(TaError::PolicyViolation));

        let forged_tid = compute_target_bound_transfer_id(&dev_c, &MS_TARGET_NONCE).unwrap();
        let mut shot_b = shot_a;
        shot_b.transfer_id = forged_tid;
        let env_b = make_hybrid_admin_env_v25(
            &dev_c, &id_c, &mut admins_c, &[0, 1], nonce + 1, &AdminActionV25::Eip8559Import(shot_b.clone()), &mut ledger,
        );
        assert_eq!(tee.eip8559_import_v25(&env_b), Err(TaError::PolicyViolation));

        let prev_a = AnchorV5::active(saved.bundle.source_anchor_gen, saved.bundle.source_manifest_hash).unwrap();
        let forged_rcpt = compute_revocation_anchor(saved.bundle.source_init_id, &prev_a, forged_tid)
            .unwrap().encode().unwrap();
        let mut shot_c = shot_b;
        shot_c.source_revocation_receipt = Some(forged_rcpt);
        let env_c = make_hybrid_admin_env_v25(
            &dev_c, &id_c, &mut admins_c, &[0, 1], nonce + 1, &AdminActionV25::Eip8559Import(shot_c), &mut ledger,
        );
        assert_eq!(tee.eip8559_import_v25(&env_c), Err(TaError::InvalidSignature));

        assert_eq!(tee.status_v25().expect("C2 post-replay").manifest_gen, gen_before);
        for (sid, _, _, _) in MS_SLOTS {
            assert_eq!(slot_handover_state(&mut tee, sid), SlotHandoverStateV25::HandoverLocked);
        }
        let global_sigs = merge_into_global_ledger(state_path, "v5-multislot-board-c-replay", &ledger);
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-multislot-board-c-replay", "cross_board_v6_admin_replay_rejected": true,
                "multislot_v3_3shot_replay_rejected": true, "manifest_gen_unchanged": true,
                "global_unique_admin_xmss_sigs": global_sigs
            })
        );
    }

    pub fn run_v5_multislot_board_b_unlock(state_path: &str) {
        let mut pre_b: MsBoardBPreinit =
            serde_json::from_slice(&fs::read(sibling_path(state_path, MS_PREINIT_FILE)).unwrap()).unwrap();
        let saved: MsBundleState =
            serde_json::from_slice(&fs::read(sibling_path(state_path, MS_BUNDLE_FILE)).unwrap()).unwrap();
        let mut tee = TeeClient::open();
        let mut ledger = AdminSigLedger::default();
        let (dev_b, id_b, imp_b) = (pre_b.device_attest_pk_b, pre_b.init_id_b, pre_b.import_x25519_pk_b);

        let mut nonce = 0u64;
        for (slot_id, mode, role, seed) in MS_SLOTS {
            nonce += 1;
            import_ms_slot(
                &mut tee, &dev_b, &id_b, &imp_b, &mut pre_b.admins_b, nonce, slot_id, mode, role,
                Some(saved.device_attest_pk_a), seed, &mut ledger,
            );
        }
        for idx in 0..saved.bundle.slots.len() {
            nonce += 1;
            let req = slot_to_13059_import(&saved.bundle, idx);
            let env = make_hybrid_admin_env_v25(
                &dev_b, &id_b, &mut pre_b.admins_b, &[0, 1], nonce, &AdminActionV25::Eip8559Import(req), &mut ledger,
            );
            let resp = tee.eip8559_import_v25(&env).expect("B2 #13059 unlock");
            assert!(resp.unlocked_handover_lock && resp.verified_tombstone);
        }
        for (sid, _, _, _) in MS_SLOTS {
            assert_eq!(slot_handover_state(&mut tee, sid), SlotHandoverStateV25::UnlockedByTombstone);
        }
        let global_sigs = merge_into_global_ledger(state_path, "v5-multislot-board-b-unlock", &ledger);
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-multislot-board-b-unlock", "unlocked_slots": 3,
                "global_unique_admin_xmss_sigs": global_sigs
            })
        );
    }

    pub fn run_v5_multislot_board_b_reboot(state_path: &str) {
        let saved: MsBundleState =
            serde_json::from_slice(&fs::read(sibling_path(state_path, MS_BUNDLE_FILE)).unwrap()).unwrap();
        let mut tee = TeeClient::open();
        assert_eq!(tee.status_v25().expect("B2 reboot").boot_state, BootStateV25::P5Sealed);
        let pk_of = |sid: u8| {
            saved.bundle.slots.iter().find(|s| s.slot_id == sid).unwrap().xmss_pk.clone()
        };
        sign_and_verify_blk(&mut tee, &pk_of(0), 0, 4, 21, 0x30);
        let s1 = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(1), leaf_index: Some(4), duty: make_exit_duty(2, 1), upper_path: None,
            })
            .expect("B2 reboot Builder slot 1 sign");
        verify_v25_sig(&pk_of(1), 4, &s1.signature, &s1.signing_message);
        let s2 = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(2), leaf_index: Some(4), duty: make_exit_duty(2, 2), upper_path: None,
            })
            .expect("B2 reboot Fixed slot 2 sign");
        verify_v25_sig(&pk_of(2), 4, &s2.signature, &s2.signing_message);
        println!(
            "{}",
            serde_json::json!({
                "phase": "v5-multislot-board-b-reboot",
                "all_3_slots_signed_verified_after_cold_reboot": true
            })
        );
    }
}

mod m2_interop {
    use std::fs;

    use tz_signer_core::crypto::lean_vrf;
    use tz_signer_core::fork::eip8483::{
        compute_eip8483_pop_message, encode_builder_registration_calldata,
        encode_validator_registration_calldata,
    };
    use tz_signer_core::fork::lip46::{
        decode_lip46_register_pq_material, encode_lip46_register_pq_material, Lip46Registration,
    };
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
    use tz_signer_wire::pq_v25::{
        Erc8517Role, FinalizeBatchRequestV25, GenerateValidatorRequestV25, V25ConsensusDuty, V5Mode,
    };
    use tz_signer_wire::pq_v25_ext::{
        BootStateV25, SignEip8483PopV25, SignV25Request, ValidatorTargetV25,
    };
    use tz_signer_wire::pq_v25_vrf::{ExportVrfLevel10RootsRequestV25, RevealVrfRequestV25};
    use tz_signer_wire::*;

    use crate::tee::{make_fork_info, TeeClient, CHAIN_ID, GVR};
    use crate::v25_accept_v5_common::{
        make_att_duty, make_blk_duty, make_exit_duty, make_hybrid_admin_env_v25,
        make_hybrid_init_v25_req, verify_v25_sig, AdminSigLedger, HybridAdmin, BLS_G1_GEN,
    };
    use crate::v25_accept_v5_ledger::merge_into_global_ledger;
    use crate::v25_harness::hex_prefixed;

    fn sample_envelope(builder_index: u64, slot_number: u64, izar: bool) -> ExecutionPayloadEnvelopeV25 {
        let payload = ExecutionPayloadGloas {
            parent_hash: [0x11; 32],
            fee_recipient: [0xaa; 20],
            state_root: [0x12; 32],
            receipts_root: [0x13; 32],
            logs_bloom: [0u8; 256],
            prev_randao: [0x14; 32],
            block_number: 100,
            gas_limit: 30_000_000,
            gas_used: 1_000_000,
            timestamp: 1_700_000_012,
            extra_data: Vec::new(),
            base_fee_per_gas: [0u8; 32],
            block_hash: [0x15; 32],
            transactions: Vec::new(),
            withdrawals: Vec::new(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Vec::new(),
            slot_number,
        };
        let execution_requests = if izar {
            ExecutionRequestsFork::Izar(ExecutionRequestsIzar {
                deposits: Vec::new(), withdrawals: Vec::new(), consolidations: Vec::new(),
                legacy_builder_deposits: Vec::new(), builder_exits: Vec::new(),
                validator_pq_registrations: Vec::new(), builder_pq_registrations: Vec::new(),
                validator_deposits: Vec::new(), builder_deposits: Vec::new(),
            })
        } else {
            ExecutionRequestsFork::Heze(ExecutionRequestsHeze {
                deposits: Vec::new(), withdrawals: Vec::new(), consolidations: Vec::new(),
                builder_deposits: Vec::new(), builder_exits: Vec::new(),
                validator_pq_registrations: Vec::new(), builder_pq_registrations: Vec::new(),
            })
        };
        ExecutionPayloadEnvelopeV25 {
            payload,
            execution_requests,
            builder_index,
            beacon_block_root: [0x55; 32],
            parent_beacon_block_root: [0x44; 32],
        }
    }

    pub fn run_v5_m2_interop(state_path: &str) {
        let mut tee = TeeClient::open();
        assert_eq!(tee.status_v25().expect("M2 B0").boot_state, BootStateV25::B0);

        let mut admins = vec![
            HybridAdmin::generate([0x91; 32], [0x95; 32]),
            HybridAdmin::generate([0x92; 32], [0x96; 32]),
        ];
        let mut ledger = AdminSigLedger::default();
        let quorum = [0usize, 1usize];

        let init_req = make_hybrid_init_v25_req(
            &mut admins,
            &quorum,
            V5Mode::Orbit,
            500,
            InitStageV25::FullBootstrap,
            None,
            true,
            &mut ledger,
        );
        assert_eq!(tee.init_v25(&init_req).expect("M2 init").boot_state, BootStateV25::P5Sealed);
        let st0 = tee.status_v25().expect("M2 status");
        let (dev_pk, init_id) = (st0.device_attest_pk.unwrap(), st0.init_id.unwrap());
        let mut nonce = 0u64;

        // 1. Provision Validator (slot 0) + Builder (slot 1) with 12/29 EIP-8483 PoP + LIP-46 calldata.
        nonce += 1;
        let AdminResponseV25::ValidatorGenerated(v_info) = tee
            .admin_v25(&make_hybrid_admin_env_v25(
                &dev_pk, &init_id, &mut admins, &quorum, nonce,
                &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                    slot_id: 0, log_lifetime: 6, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(0),
                }),
                &mut ledger,
            ))
            .expect("M2 gen validator")
        else { panic!() };
        let v_pk = v_info.xmss_pk.clone().unwrap();
        let v_bls = v_info.bls_pk.unwrap();
        let v_vrf_root = v_info.vrf_root.expect("Validator internal vrf_root");
        assert_ne!(v_vrf_root, [0u8; 40]);

        nonce += 1;
        let AdminResponseV25::Eip8483PopSigned { pq_data: v_pq, pop_message: v_pm, signature: v_pop_sig, .. } = tee
            .admin_v25(&make_hybrid_admin_env_v25(
                &dev_pk, &init_id, &mut admins, &quorum, nonce,
                &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                    slot_id: 0, bls_pk: v_bls, pop_leaf: Some(0), chain_id: CHAIN_ID,
                    genesis_validators_root: GVR, upper_path: None,
                }),
                &mut ledger,
            ))
            .expect("M2 validator PoP")
        else { panic!() };
        let pq80: [u8; 80] = v_pq.as_bytes().try_into().unwrap();
        assert_eq!(&pq80[..40], v_pk.as_bytes());
        assert_eq!(&pq80[40..80], &v_vrf_root);
        assert_eq!(
            v_pm.as_bytes(),
            &compute_eip8483_pop_message(Erc8517Role::Validator, CHAIN_ID, &v_bls, &v_pk.try_to_array().unwrap())
        );
        verify_v25_sig(&v_pk, 0, &v_pop_sig, &v_pm);
        let sig_arr = v_pop_sig.try_to_array().unwrap();
        let v_cd = encode_validator_registration_calldata(&v_bls, &pq80, 2048, &sig_arr).unwrap();
        assert_eq!(v_cd.len(), 2394);
        let lip46_cd = encode_lip46_register_pq_material(
            77,
            &[Lip46Registration { key_index: 0, pq_data: pq80, signature: sig_arr }],
        ).unwrap();
        assert_eq!(lip46_cd.len(), 2660);
        assert_eq!(decode_lip46_register_pq_material(&lip46_cd).unwrap().node_operator_id, 77);

        nonce += 1;
        tee.admin_v25(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::RegisterValidator { validator: v_info, proof_of_possession: v_pop_sig },
            &mut ledger,
        )).expect("M2 reg validator");

        nonce += 1;
        let AdminResponseV25::ValidatorGenerated(b_info) = tee
            .admin_v25(&make_hybrid_admin_env_v25(
                &dev_pk, &init_id, &mut admins, &quorum, nonce,
                &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                    slot_id: 1, log_lifetime: 6, mode: V5Mode::Orbit, role: Erc8517Role::Builder, erc8517_account: Some(1),
                }),
                &mut ledger,
            ))
            .expect("M2 gen builder")
        else { panic!() };
        assert!(b_info.bls_pk.is_none() && b_info.vrf_root.is_none());
        let b_pk = b_info.xmss_pk.clone().unwrap();

        nonce += 1;
        let AdminResponseV25::Eip8483PopSigned { pq_data: b_pq, pop_message: b_pm, signature: b_pop_sig, .. } = tee
            .admin_v25(&make_hybrid_admin_env_v25(
                &dev_pk, &init_id, &mut admins, &quorum, nonce,
                &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                    slot_id: 1, bls_pk: BLS_G1_GEN, pop_leaf: Some(0), chain_id: CHAIN_ID,
                    genesis_validators_root: GVR, upper_path: None,
                }),
                &mut ledger,
            ))
            .expect("M2 builder PoP")
        else { panic!() };
        let pq40: [u8; 40] = b_pq.as_bytes().try_into().unwrap();
        assert_eq!(&pq40, b_pk.as_bytes());
        verify_v25_sig(&b_pk, 0, &b_pop_sig, &b_pm);
        assert_eq!(
            encode_builder_registration_calldata(&BLS_G1_GEN, &pq40, &b_pop_sig.try_to_array().unwrap()).len(),
            2352
        );

        nonce += 1;
        tee.admin_v25(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::RegisterValidator { validator: b_info, proof_of_possession: b_pop_sig },
            &mut ledger,
        )).expect("M2 reg builder");

        // 2. Sign all 6 Izar consensus duties + VoluntaryExit + cross-role denials!
        let fk = make_fork_info();
        let val_duties = [
            (1u32, make_blk_duty(32, 0x10)),
            (2u32, make_att_duty(32, 0, 1, 0x20)),
            (3u32, V25ConsensusDuty::PayloadAttestation {
                fork_info: fk,
                data: PayloadAttestationDataGloas {
                    beacon_block_root: [0x31; 32], slot: 32, payload_present: true, blob_data_available: true,
                },
            }),
            (4u32, V25ConsensusDuty::ProposerPreferences {
                fork_info: fk,
                data: ProposerPreferencesGloas {
                    dependent_root: [0x41; 32], proposal_slot: 32, validator_index: 0,
                    fee_recipient: [0xaa; 20], target_gas_limit: 30_000_000,
                },
            }),
            (5u32, V25ConsensusDuty::ExecutionPayloadEnvelope {
                fork_info: fk, data: Box::new(sample_envelope(u64::MAX, 32, true)),
            }),
            (6u32, make_exit_duty(1, 0)),
        ];
        for (leaf, duty) in val_duties {
            let r = tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0), leaf_index: Some(leaf), duty, upper_path: None,
            }).expect("M2 validator duty sign");
            assert_eq!(&r.signing_message.as_bytes()[32..40], &[0u8; 8]);
            verify_v25_sig(&v_pk, leaf, &r.signature, &r.signing_message);
        }

        let bld_env_duty = V25ConsensusDuty::ExecutionPayloadEnvelope {
            fork_info: fk, data: Box::new(sample_envelope(7, 32, false)),
        };
        let bid_duty = V25ConsensusDuty::BuilderBid {
            fork_info: fk,
            data: ExecutionPayloadBidGloas {
                parent_block_hash: [0x11; 32], parent_block_root: [0x12; 32], block_hash: [0x13; 32],
                prev_randao: [0x14; 32], fee_recipient: [0xaa; 20], gas_limit: 30_000_000,
                builder_index: 7, slot: 32, value: 100, execution_payment: 0,
                blob_kzg_commitments: Vec::new(), execution_requests_root: [0x15; 32],
            },
        };
        for (leaf, duty) in [(1u32, bld_env_duty.clone()), (2u32, bid_duty.clone()), (3u32, bid_duty.clone())] {
            let r = tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(1), leaf_index: Some(leaf), duty, upper_path: None,
            }).expect("M2 builder duty sign");
            verify_v25_sig(&b_pk, leaf, &r.signature, &r.signing_message);
        }
        assert_eq!(tee.sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(7), duty: bid_duty, upper_path: None,
        }), Err(TaError::PolicyViolation));
        assert_eq!(tee.sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(7), duty: bld_env_duty, upper_path: None,
        }), Err(TaError::PolicyViolation));
        assert_eq!(tee.sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(4), duty: make_blk_duty(33, 0x99), upper_path: None,
        }), Err(TaError::PolicyViolation));

        // 3. CMD_REVEAL_VRF_V25: 0 RPMB writes, 0 XMSS leaf burn, verified by lean_vrf::vrf_verify!
        let pre_vrf = tee.status_v25().expect("pre-VRF status");
        let vrf_resp = tee.reveal_vrf_v25(&RevealVrfRequestV25 {
            target: ValidatorTargetV25::Slot(0), slot: 5, upper_path: None,
        }).expect("CMD_REVEAL_VRF_V25");
        assert_eq!(vrf_resp.slot_id, 0);
        assert_eq!(vrf_resp.slot, 5);
        let proof_arr: [u8; 1320] = vrf_resp.proof.as_bytes().try_into().unwrap();
        assert_eq!(lean_vrf::vrf_verify(&v_vrf_root, 5, &proof_arr), Some(vrf_resp.output));
        let post_vrf = tee.status_v25().expect("post-VRF status");
        assert_eq!(post_vrf.manifest_gen, pre_vrf.manifest_gen);
        assert_eq!(post_vrf.slots[0].next_leaf, pre_vrf.slots[0].next_leaf);
        assert_eq!(tee.reveal_vrf_v25(&RevealVrfRequestV25 {
            target: ValidatorTargetV25::Slot(1), slot: 5, upper_path: None,
        }), Err(TaError::PolicyViolation));

        // 4. b=32 ceremony CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 parity on Slot 2!
        nonce += 1;
        assert_eq!(
            tee.generate_validator_v25_cmd(&make_hybrid_admin_env_v25(
                &dev_pk, &init_id, &mut admins, &quorum, nonce,
                &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                    slot_id: 2, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(2),
                }),
                &mut ledger,
            )).expect("M2 b=32 gen"),
            AdminResponseV25::CeremonyInitialized { slot_id: 2 }
        );
        let batch = tee.finalize_batch_v25(&FinalizeBatchRequestV25 {
            slot_id: ValidatorSlotId(2), chunk_index: 0, start_subchunk: 0, count: 4,
        }).expect("M2 b=32 batch 0..4");
        assert_eq!(batch.vrf_level10_roots.len(), 1);
        let exp_vrf = tee.export_vrf_level10_roots_v25(&ExportVrfLevel10RootsRequestV25 {
            slot_id: 2, start_subtree: 0, count: 1,
        }).expect("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25");
        assert_eq!(exp_vrf.roots, vec![batch.vrf_level10_roots[0].1]);

        let global_sigs = merge_into_global_ledger(state_path, "v5-m2-interop", &ledger);
        let tel = tee.status_v25().expect("M2 final telemetry").telemetry.unwrap();
        let payload = serde_json::json!({
            "phase": "v5-m2-interop",
            "eip8483_validator_calldata_bytes": 2394,
            "eip8483_builder_calldata_bytes": 2352,
            "lip46_calldata_bytes": 2660,
            "all_6_izar_duties_and_exit_verified": true,
            "builder_role_isolation_verified": true,
            "vrf_reveal_1320b_verified": true,
            "vrf_reveal_zero_rpmb_zero_leaf": true,
            "b32_vrf_level10_root0_parity_verified": true,
            "global_unique_admin_xmss_sigs": global_sigs,
            "vrf_root0": hex_prefixed(&v_vrf_root),
            "telemetry": {
                "resident_heap_bytes": tel.resident_heap_bytes,
                "peak_heap_bytes": tel.peak_heap_bytes,
                "peak_stack_bytes": tel.peak_stack_bytes,
                "last_batch_est_rpmb_payload_frames": tel.last_batch_est_rpmb_payload_frames
            }
        });
        fs::write(state_path, serde_json::to_vec(&payload).unwrap()).expect("write m2 state");
        println!("{payload}");
    }
}

pub use m2_interop::run_v5_m2_interop;
pub use multislot_freeze::*;
