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
use crate::v25_accept_v5_helpers::{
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
