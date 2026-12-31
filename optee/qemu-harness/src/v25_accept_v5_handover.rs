use std::fs;

use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
use tz_signer_wire::pq_v25::LeanXmssV25PublicKey;
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8559ExportRequestV25, Eip8559IntervalV25,
};
use tz_signer_wire::pq_v25_handover::{EmergencySkipAheadRecoverV25, SlotHandoverStateV25};
use tz_signer_wire::*;
use tz_v5::boot_seal::{AnchorV5, ANCHOR_FLAG_REVOKED};
use tz_v5::handover::compute_target_bound_transfer_id;

use crate::tee::TeeClient;
use crate::v25_accept_v5_board_c::{
    assert_board_a_export_target_negatives, assert_board_b_import_negatives,
};
use crate::v25_accept_v5_common::{
    board_b_preinit_path, export_to_import_req, make_import_validator_env, sign_and_verify_blk,
    sign_blk_req, slot_handover_state, transfer_bundle_path, BoardBPreinitState, BoardBState,
    HandoverTransferBundle, BOARD_A_HANDOVER_SEED, BOARD_A_HANDOVER_SLOT, BOARD_B_PQ_PSK,
    BOARD_B_SKIP_SLOT_SEED, HANDOVER_TARGET_NONCE,
};
use crate::v25_accept_v5_common::{
    make_hybrid_admin_env_v25, record_accepted_leaves, V5AcceptState,
};
use crate::v25_accept_v5_ledger::{
    assert_disjoint_admin_sets, assert_phase_ledger, EXPECTED_BOARD_B_PREINIT_SIGS,
    EXPECTED_BOARD_C_REPLAY_SIGS, EXPECTED_BOOT2_SIGS, EXPECTED_HANDOVER_SIGS,
    EXPECTED_REBOOT_SIGS,
};
use crate::v25_harness::hex_prefixed;

pub type BoardAFreezeArtifacts = (
    AnchorV5,
    [u8; 48],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    LeanXmssV25PublicKey,
);

/// Board A (Phase 3c tail): loads Board B's pre-initialized `device_attest_pk_b`, provisions
/// handover Slot 4, signs leaves 1 & 2, confirms multi-active-slot `--freeze-for-handover` is
/// refused, disables Slot 0 & Slot 2, verifies target-binding export negatives (0 RPMB writes),
/// then freezes sole active Slot 4 targeting `(device_attest_pk_b, HANDOVER_TARGET_NONCE)`.
pub fn run_board_a_handover_slot_and_freeze(
    tee: &mut TeeClient,
    st: &mut V5AcceptState,
    quorum: &[usize],
    state_path: &str,
) -> BoardAFreezeArtifacts {
    let preinit_b: BoardBPreinitState = serde_json::from_slice(
        &fs::read(board_b_preinit_path(state_path)).expect("read v5-board-b-preinit artifact"),
    )
    .expect("decode v5-board-b-preinit artifact");
    assert_phase_ledger(
        &preinit_b.sig_ledger,
        "v5-boot2(loaded-board-b-preinit)",
        EXPECTED_BOARD_B_PREINIT_SIGS,
    );
    let board_a_admin_ed_pks: Vec<[u8; 32]> = st
        .admins
        .iter()
        .map(|a| a.ed_signing_key().verifying_key().to_bytes())
        .collect();
    let board_a_admin_xmss_pks: Vec<Vec<u8>> = st.admins.iter().map(|a| a.xmss_pk.clone()).collect();
    assert_disjoint_admin_sets(
        "Board A",
        &board_a_admin_ed_pks,
        &board_a_admin_xmss_pks,
        "Board B",
        &preinit_b.admins,
    );
    st.sig_ledger.merge_from(&preinit_b.sig_ledger);

    let status = tee.status_v25().expect("Board A status before handover slot");
    let init_id_a = status.init_id.expect("Board A init_id");
    let device_attest_pk_a = status.device_attest_pk.expect("Board A device_attest_pk");
    let import_x25519_pk_a = status.import_x25519_pk.expect("Board A import_x25519_pk");
    assert_ne!(device_attest_pk_a, [0u8; 32]);
    assert_ne!(import_x25519_pk_a, [0u8; 32]);
    assert_ne!(preinit_b.device_attest_pk_b, device_attest_pk_a);

    st.v25_nonce += 1;
    let imp_env = make_import_validator_env(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce, &import_x25519_pk_a, &init_id_a,
        BOARD_A_HANDOVER_SLOT, None, BOARD_A_HANDOVER_SEED, [0x3A; 32], &mut st.sig_ledger,
    );
    let AdminResponseV25::ValidatorGenerated(info4) =
        tee.admin_v25(&imp_env).expect("Board A ImportValidatorV25 Slot 4")
    else { panic!("expected ValidatorGenerated for Board A Slot 4") };
    record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, quorum);
    let xmss_pk4 = info4.xmss_pk.expect("Slot 4 xmss_pk");
    assert_eq!(slot_handover_state(tee, BOARD_A_HANDOVER_SLOT), SlotHandoverStateV25::HandoverLocked);

    st.v25_nonce += 1;
    let unlock_a = make_hybrid_admin_env_v25(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce,
        &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: BOARD_A_HANDOVER_SLOT, recovery_id: [0xA4; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 2 }],
            new_lease: EpochLease { min_epoch: 0, max_epoch: 20 },
            min_block_slot: Some(99), min_source_epoch: Some(0), min_target_epoch: Some(1),
        }),
        &mut st.sig_ledger,
    );
    assert!(matches!(
        tee.admin_v25(&unlock_a).expect("Board A unlock Slot 4"),
        AdminResponseV25::EmergencyRecovered { slot_id: 4, skipped_leaf_count: 3, .. }
    ));
    record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, quorum);

    sign_and_verify_blk(tee, &xmss_pk4, BOARD_A_HANDOVER_SLOT, 3, 100, 0x41);
    sign_and_verify_blk(tee, &xmss_pk4, BOARD_A_HANDOVER_SLOT, 4, 101, 0x42);

    // P1-2: Multi-active-slot --freeze-for-handover MUST fail with PolicyViolation and stay P5Sealed!
    let multi_freeze_env = make_hybrid_admin_env_v25(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce + 1,
        &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: BOARD_A_HANDOVER_SLOT,
            freeze_for_handover: true,
            target_device_pk: Some(preinit_b.device_attest_pk_b),
            target_nonce: Some(HANDOVER_TARGET_NONCE),
        }),
        &mut st.sig_ledger,
    );
    assert_eq!(tee.eip8559_export_v25(&multi_freeze_env), Err(TaError::PolicyViolation));
    assert_eq!(tee.status_v25().expect("post-rejected-freeze status").boot_state, BootStateV25::P5Sealed);

    // Disable Slot 0 -> verify stopped Slot 0 non-frozen export succeeds with watermarks & intervals.
    st.v25_nonce += 1;
    let dis0 = make_hybrid_admin_env_v25(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce,
        &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        &mut st.sig_ledger,
    );
    assert_eq!(tee.admin_v25(&dis0).expect("DisableValidator Slot 0"), AdminResponseV25::ValidatorDisabled { slot_id: 0 });
    record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, quorum);

    st.v25_nonce += 1;
    let exp0_env = make_hybrid_admin_env_v25(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce,
        &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: 0,
            freeze_for_handover: false,
            target_device_pk: None,
            target_nonce: None,
        }),
        &mut st.sig_ledger,
    );
    let exp0 = tee.eip8559_export_v25(&exp0_env).expect("stopped Slot 0 non-frozen export");
    record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, quorum);
    assert!(!exp0.frozen && exp0.revocation_receipt.is_none());
    assert_eq!(exp0.highest_block_slot, Some(260));
    assert_eq!(exp0.closed_intervals.len(), 2);

    // Disable Slot 2 so Slot 4 is the SOLE remaining active slot.
    st.v25_nonce += 1;
    let dis2 = make_hybrid_admin_env_v25(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce,
        &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 2 }),
        &mut st.sig_ledger,
    );
    assert_eq!(tee.admin_v25(&dis2).expect("DisableValidator Slot 2"), AdminResponseV25::ValidatorDisabled { slot_id: 2 });
    record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, quorum);

    // Run target-board-binding negative export checks on sole-active Slot 4 (0 RPMB writes).
    assert_board_a_export_target_negatives(
        tee, st, quorum, device_attest_pk_a, init_id_a, preinit_b.device_attest_pk_b,
    );

    // Sole active Slot 4 --freeze-for-handover targeting Board B succeeds -> permanent F3!
    let expected_tid_b =
        compute_target_bound_transfer_id(&preinit_b.device_attest_pk_b, &HANDOVER_TARGET_NONCE)
            .expect("compute target-bound transfer_id for Board B");
    st.v25_nonce += 1;
    let freeze_env = make_hybrid_admin_env_v25(
        &device_attest_pk_a, &init_id_a, &mut st.admins, quorum, st.v25_nonce,
        &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id: BOARD_A_HANDOVER_SLOT,
            freeze_for_handover: true,
            target_device_pk: Some(preinit_b.device_attest_pk_b),
            target_nonce: Some(HANDOVER_TARGET_NONCE),
        }),
        &mut st.sig_ledger,
    );
    let frozen_export = tee.eip8559_export_v25(&freeze_env).expect("Board A Slot 4 freeze export");
    record_accepted_leaves(&mut st.last_accepted_leaves, &st.admins, quorum);
    assert!(frozen_export.frozen && frozen_export.handover_attestation_sig.is_some());
    assert_eq!(frozen_export.source_device_pk, device_attest_pk_a);
    assert_eq!(frozen_export.target_device_pk, Some(preinit_b.device_attest_pk_b));
    assert_eq!(frozen_export.target_nonce, Some(HANDOVER_TARGET_NONCE));
    assert_eq!(frozen_export.transfer_id, Some(expected_tid_b));
    assert_eq!(frozen_export.highest_block_slot, Some(101));
    let receipt = frozen_export.revocation_receipt.expect("48B AnchorV5 revocation receipt");
    let anchor = AnchorV5::decode(&receipt).expect("decode AnchorV5 receipt");
    assert_eq!(anchor.gen, 0);
    assert_eq!(anchor.flags, ANCHOR_FLAG_REVOKED);
    assert!(anchor.is_revoked());

    assert_phase_ledger(&st.sig_ledger, "v5-boot2(handover-bundle)", EXPECTED_BOOT2_SIGS);
    let bundle = HandoverTransferBundle {
        device_attest_pk_a,
        import_x25519_pk_a,
        device_attest_pk_b: preinit_b.device_attest_pk_b,
        init_id_b: preinit_b.init_id_b,
        target_nonce: HANDOVER_TARGET_NONCE,
        device_attest_pk_c: None,
        xmss_seed: BOARD_A_HANDOVER_SEED,
        xmss_pk: xmss_pk4.as_bytes().to_vec(),
        frozen_export,
        board_a_admin_ed_pks,
        board_a_admin_xmss_pks,
        board_b_admin_ed_pks: preinit_b.board_b_admin_ed_pks,
        board_b_admin_xmss_pks: preinit_b.board_b_admin_xmss_pks,
        board_c_admin_ed_pks: Vec::new(),
        board_c_admin_xmss_pks: Vec::new(),
        sig_ledger: st.sig_ledger.clone(),
    };
    fs::write(transfer_bundle_path(state_path), serde_json::to_vec(&bundle).unwrap())
        .expect("write Board A->B handover transfer bundle");
    (
        anchor,
        receipt,
        device_attest_pk_a,
        import_x25519_pk_a,
        preinit_b.device_attest_pk_b,
        HANDOVER_TARGET_NONCE,
        expected_tid_b,
        xmss_pk4,
    )
}

/// Phase 3e (Board B resumed from `phase3-replacement-board` without wipe):
/// verifies pre-initialized `device_attest_pk_b`, runs 7 negative import tests (including 4
/// target-binding checks), unlocks Slot 0 with Board A's frozen bundle, and runs Slot 1 skip-ahead.
pub fn run_v5_boot4_handover(state_path: &str) {
    let bundle: HandoverTransferBundle = serde_json::from_slice(
        &fs::read(transfer_bundle_path(state_path)).expect("read handover transfer bundle"),
    )
    .expect("decode handover transfer bundle");
    let preinit_b: BoardBPreinitState = serde_json::from_slice(
        &fs::read(board_b_preinit_path(state_path)).expect("read v5-board-b-preinit artifact"),
    )
    .expect("decode v5-board-b-preinit artifact");
    let slot0_pk = LeanXmssV25PublicKey::try_from_slice(&bundle.xmss_pk).unwrap();
    let mut sig_ledger = bundle.sig_ledger.clone();
    assert_phase_ledger(
        &sig_ledger,
        "v5-boot4-handover(loaded-bundle)",
        EXPECTED_BOARD_C_REPLAY_SIGS,
    );

    let mut tee = TeeClient::open();
    let st_b = tee.status_v25().expect("Board B resumed CMD_STATUS_V25");
    assert_eq!(st_b.boot_state, BootStateV25::P5Sealed);
    assert_eq!(st_b.storage_fault, None);
    assert_eq!(st_b.init_id, Some(preinit_b.init_id_b));
    assert_eq!(st_b.device_attest_pk, Some(preinit_b.device_attest_pk_b));
    assert_eq!(st_b.import_x25519_pk, Some(preinit_b.import_x25519_pk_b));
    assert!(st_b.has_import_pq_psk);
    assert_eq!(st_b.v25_admin_nonce, 0);
    assert_eq!(st_b.admin_xmss_last_leaves, vec![Some(0), Some(0), None]);

    let device_attest_pk_b = preinit_b.device_attest_pk_b;
    let import_x25519_pk_b = preinit_b.import_x25519_pk_b;
    assert_eq!(device_attest_pk_b, bundle.device_attest_pk_b);
    assert_ne!(device_attest_pk_b, bundle.device_attest_pk_a);
    let pk_c = bundle.device_attest_pk_c.expect("Board C replay must run before Board B handover");
    assert_ne!(device_attest_pk_b, pk_c);
    assert_ne!(bundle.device_attest_pk_a, pk_c);

    let mut admins = preinit_b.admins;
    let quorum = [0usize, 1usize];

    // 1. Slot 0: Import pinned to device_attest_pk_A -> HandoverLocked -> 7 negative checks -> unlock.
    let init_id_b = preinit_b.init_id_b;
    let mut nonce = 1u64;
    let imp0 = make_import_validator_env(
        &device_attest_pk_b, &init_id_b, &mut admins, &quorum, nonce, &import_x25519_pk_b, &BOARD_B_PQ_PSK,
        0, Some(bundle.device_attest_pk_a), bundle.xmss_seed, [0x3B; 32], &mut sig_ledger,
    );
    let AdminResponseV25::ValidatorGenerated(info0) =
        tee.admin_v25(&imp0).expect("Board B ImportValidatorV25 Slot 0")
    else { panic!("expected ValidatorGenerated for Board B Slot 0") };
    assert_eq!(info0.xmss_pk.as_ref(), Some(&slot0_pk));
    assert_eq!(slot_handover_state(&mut tee, 0), SlotHandoverStateV25::HandoverLocked);
    assert_eq!(tee.sign_single_v25(&sign_blk_req(0, 5, 102, 0x10)), Err(TaError::ValidatorHandoverLocked));

    assert_board_b_import_negatives(
        &mut tee, &device_attest_pk_b, &init_id_b, &mut admins, &quorum, nonce, &bundle.frozen_export, &mut sig_ledger,
    );

    nonce += 1;
    let valid_tomb = export_to_import_req(&bundle.frozen_export, 0, true);
    let ok_tomb_env = make_hybrid_admin_env_v25(
        &device_attest_pk_b, &init_id_b, &mut admins, &quorum, nonce, &AdminActionV25::Eip8559Import(valid_tomb), &mut sig_ledger,
    );
    let tomb_resp = tee.eip8559_import_v25(&ok_tomb_env).expect("Board B tombstone unlock");
    assert!(tomb_resp.unlocked_handover_lock && tomb_resp.verified_tombstone);
    assert_eq!(slot_handover_state(&mut tee, 0), SlotHandoverStateV25::UnlockedByTombstone);

    for old_leaf in [3u32, 4u32] {
        assert_eq!(tee.sign_single_v25(&sign_blk_req(0, old_leaf, 102, 0x11)), Err(TaError::LeafReuseViolation));
    }
    sign_and_verify_blk(&mut tee, &slot0_pk, 0, 5, 102, 0x12);

    // 2. Slot 1: Import -> HandoverLocked -> reject empty skip -> valid [0, 7] -> leaf 7/8 check.
    nonce += 1;
    let imp1 = make_import_validator_env(
        &device_attest_pk_b, &init_id_b, &mut admins, &quorum, nonce, &import_x25519_pk_b, &BOARD_B_PQ_PSK,
        1, Some(bundle.device_attest_pk_a), BOARD_B_SKIP_SLOT_SEED, [0x3C; 32], &mut sig_ledger,
    );
    let AdminResponseV25::ValidatorGenerated(info1) =
        tee.admin_v25(&imp1).expect("Board B ImportValidatorV25 Slot 1")
    else { panic!("expected ValidatorGenerated for Board B Slot 1") };
    let slot1_pk = info1.xmss_pk.expect("Board B Slot 1 xmss_pk");
    assert_eq!(slot_handover_state(&mut tee, 1), SlotHandoverStateV25::HandoverLocked);

    let skip_lease = EpochLease { min_epoch: 4, max_epoch: 500 };
    let empty_skip = make_hybrid_admin_env_v25(
        &device_attest_pk_b, &init_id_b, &mut admins, &quorum, nonce + 1,
        &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 1, recovery_id: [0xE0; 32], skip_closed_intervals: vec![],
            new_lease: skip_lease, min_block_slot: Some(127), min_source_epoch: Some(2), min_target_epoch: Some(3),
        }),
        &mut sig_ledger,
    );
    assert_eq!(tee.admin_v25(&empty_skip), Err(TaError::PolicyViolation));
    assert_eq!(slot_handover_state(&mut tee, 1), SlotHandoverStateV25::HandoverLocked);

    nonce += 1;
    let valid_skip = make_hybrid_admin_env_v25(
        &device_attest_pk_b, &init_id_b, &mut admins, &quorum, nonce,
        &AdminActionV25::EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25 {
            slot_id: 1, recovery_id: [0xE1; 32],
            skip_closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 7 }],
            new_lease: skip_lease, min_block_slot: Some(127), min_source_epoch: Some(2), min_target_epoch: Some(3),
        }),
        &mut sig_ledger,
    );
    assert!(matches!(
        tee.admin_v25(&valid_skip).expect("Board B Slot 1 valid emergency skip [0,7]"),
        AdminResponseV25::EmergencyRecovered { slot_id: 1, skipped_leaf_count: 8, .. }
    ));
    assert_eq!(slot_handover_state(&mut tee, 1), SlotHandoverStateV25::UnlockedByEmergencySkip);
    assert_eq!(tee.sign_single_v25(&sign_blk_req(1, 7, 128, 0x20)), Err(TaError::LeafReuseViolation));
    sign_and_verify_blk(&mut tee, &slot1_pk, 1, 8, 128, 0x21);

    let unique_sig_count =
        assert_phase_ledger(&sig_ledger, "v5-boot4-handover", EXPECTED_HANDOVER_SIGS);
    let saved = BoardBState {
        device_attest_pk_a: bundle.device_attest_pk_a,
        device_attest_pk_b,
        import_x25519_pk_b,
        slot0_xmss_pk: slot0_pk.as_bytes().to_vec(),
        slot1_xmss_pk: slot1_pk.as_bytes().to_vec(),
        sig_ledger,
    };
    fs::write(state_path, serde_json::to_vec(&saved).unwrap()).expect("write Board B state");
    println!(
        "{}",
        serde_json::json!({
            "phase": "v5-boot4-handover",
            "resumed_preinitialized_board_b": true,
            "device_attest_pk_a": hex_prefixed(&bundle.device_attest_pk_a),
            "device_attest_pk_b": hex_prefixed(&device_attest_pk_b),
            "device_attest_pk_c": hex_prefixed(&pk_c),
            "device_attest_pks_distinct": true,
            "cross_board_admin_leaf_uniqueness_verified": true,
            "expected_unique_admin_xmss_signatures": EXPECTED_HANDOVER_SIGS,
            "verified_unique_admin_xmss_signatures": unique_sig_count,
            "slot0_handover_locked_refused_sign": true,
            "slot0_unfrozen_tampered_and_target_binding_negatives_rejected": true,
            "slot0_unlocked_by_tombstone": true,
            "slot0_old_leaves_rejected": [1, 2],
            "slot0_signed_leaf": 3,
            "slot1_empty_skip_rejected": true,
            "slot1_unlocked_by_emergency_skip": true,
            "slot1_skipped_leaf_rejected": 7,
            "slot1_signed_leaf": 8
        })
    );
}

/// Phase 3e (Board B Cold Reboot): confirms both `UnlockedByTombstone` (Slot 0) and
/// `UnlockedByEmergencySkip` (Slot 1) persist across cold reboot, continue rejecting
/// old/skipped leaves, and sign fresh leaves verified with `lean_xmss_v25::verify`.
pub fn run_v5_boot4_handover_reboot(state_path: &str) {
    let saved: BoardBState =
        serde_json::from_slice(&fs::read(state_path).expect("read Board B state"))
            .expect("decode Board B state");
    assert_eq!(EXPECTED_REBOOT_SIGS, EXPECTED_HANDOVER_SIGS);
    let verified_reboot_sigs =
        assert_phase_ledger(&saved.sig_ledger, "v5-boot4-handover-reboot", EXPECTED_REBOOT_SIGS);
    crate::v25_accept_v5_ledger::merge_into_global_ledger(
        state_path,
        "v5-boot4-handover-reboot",
        &saved.sig_ledger,
    );
    let slot0_pk = LeanXmssV25PublicKey::try_from_slice(&saved.slot0_xmss_pk).unwrap();
    let slot1_pk = LeanXmssV25PublicKey::try_from_slice(&saved.slot1_xmss_pk).unwrap();

    let mut tee = TeeClient::open();
    let st = tee.status_v25().expect("Board B post-reboot CMD_STATUS_V25");
    assert_eq!(st.boot_state, BootStateV25::P5Sealed);
    assert_eq!(st.device_attest_pk, Some(saved.device_attest_pk_b));
    assert_eq!(st.import_x25519_pk, Some(saved.import_x25519_pk_b));
    assert_ne!(saved.device_attest_pk_b, saved.device_attest_pk_a);
    assert_eq!(slot_handover_state(&mut tee, 0), SlotHandoverStateV25::UnlockedByTombstone);
    assert_eq!(slot_handover_state(&mut tee, 1), SlotHandoverStateV25::UnlockedByEmergencySkip);

    for old_leaf in [4u32, 5u32] {
        assert_eq!(tee.sign_single_v25(&sign_blk_req(0, old_leaf, 129, 0x30)), Err(TaError::LeafReuseViolation));
    }
    sign_and_verify_blk(&mut tee, &slot0_pk, 0, 6, 129, 0x31);

    for old_leaf in [7u32, 8u32] {
        assert_eq!(tee.sign_single_v25(&sign_blk_req(1, old_leaf, 130, 0x32)), Err(TaError::LeafReuseViolation));
    }
    sign_and_verify_blk(&mut tee, &slot1_pk, 1, 9, 130, 0x33);

    println!(
        "{}",
        serde_json::json!({
            "phase": "v5-boot4-handover-reboot",
            "cold_reboot_boot_state": format!("{:?}", st.boot_state),
            "device_attest_pk_b": hex_prefixed(&saved.device_attest_pk_b),
            "cross_board_admin_leaf_uniqueness_verified": true,
            "expected_unique_admin_xmss_signatures": EXPECTED_REBOOT_SIGS,
            "verified_unique_admin_xmss_signatures": verified_reboot_sigs,
            "slot0_persisted_state": "UnlockedByTombstone",
            "slot0_old_leaves_rejected": [2, 3],
            "slot0_fresh_leaf_signed": 4,
            "slot1_persisted_state": "UnlockedByEmergencySkip",
            "slot1_old_leaves_rejected": [7, 8],
            "slot1_fresh_leaf_signed": 9
        })
    );
}
