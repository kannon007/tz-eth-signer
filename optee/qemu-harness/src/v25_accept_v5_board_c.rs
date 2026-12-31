use std::fs;

use tz_signer_core::crypto::admin_auth::verify_ed25519_strict;
use tz_signer_core::v5_types::sha256_bytes;
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559IntervalV25,
};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::TaError;
use tz_v5::boot_seal::{compute_revocation_anchor, AnchorV5};
use tz_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput, HANDOVER_ATTEST_DOMAIN, HANDOVER_ATTEST_SCHEMA_VERSION,
};

use crate::tee::TeeClient;
use crate::v25_accept_v5_dto::{
    board_b_preinit_path, export_to_import_req, make_import_validator_env, sign_blk_req,
    slot_handover_state, transfer_bundle_path, BoardBPreinitState, HandoverTransferBundle,
    BOARD_A_HANDOVER_SLOT, BOARD_B_PQ_PSK, BOARD_C_PQ_PSK, HANDOVER_TARGET_NONCE,
};
use crate::v25_accept_v5_helpers::{
    make_hybrid_admin_env_v25, make_hybrid_init_v25_req, HybridAdmin, V5AcceptState,
};
use crate::v25_accept_v5_ledger::{
    assert_disjoint_admin_sets, assert_phase_ledger, make_board_b_admins, make_board_c_admins,
    AdminSigLedger, EXPECTED_BOARD_B_PREINIT_SIGS, EXPECTED_BOARD_C_REPLAY_SIGS,
    EXPECTED_BOOT3_REVOKED_SIGS,
};
use crate::v25_harness::hex_prefixed;

/// Pre-initializes replacement Board B on its isolated empty RPMB (`phase3-replacement-board`)
/// BEFORE Board A freezes so Board A can bind its handover `transfer_id` to Board B's real
/// hardware `device_attest_pk_b`.
pub fn run_v5_board_b_preinit(state_path: &str) {
    let mut tee = TeeClient::open();
    let st0 = tee.status_v25().expect("Board B preinit B0 CMD_STATUS_V25");
    assert_eq!(st0.boot_state, BootStateV25::B0);
    assert_eq!(st0.storage_fault, None);

    let mut admins = make_board_b_admins();
    let mut sig_ledger = AdminSigLedger::default();
    let quorum = [0usize, 1usize];
    let mut init_req = make_hybrid_init_v25_req(
        &mut admins,
        &quorum,
        V5Mode::Orbit,
        500,
        InitStageV25::FullBootstrap,
        None,
        true,
        &mut sig_ledger,
    );
    init_req.pq_psk = Some(BOARD_B_PQ_PSK);
    let init_resp = tee.init_v25(&init_req).expect("Board B preinit CMD_INIT_V25");
    assert_eq!(init_resp.boot_state, BootStateV25::P5Sealed);

    let st_b = tee.status_v25().expect("Board B preinit P5Sealed CMD_STATUS_V25");
    assert_eq!(st_b.boot_state, BootStateV25::P5Sealed);
    assert_eq!(st_b.storage_fault, None);
    assert_eq!(st_b.v25_admin_nonce, 0);
    assert_eq!(st_b.admin_xmss_last_leaves, vec![Some(0), Some(0), None]);
    assert!(st_b.has_import_pq_psk);

    let init_id_b = st_b.init_id.expect("Board B init_id");
    let device_attest_pk_b = st_b.device_attest_pk.expect("Board B device_attest_pk");
    let import_x25519_pk_b = st_b.import_x25519_pk.expect("Board B import_x25519_pk");
    assert_ne!(init_id_b, [0u8; 32]);
    assert_ne!(device_attest_pk_b, [0u8; 32]);
    assert_ne!(import_x25519_pk_b, [0u8; 32]);

    let verified_sigs = assert_phase_ledger(
        &sig_ledger,
        "v5-board-b-preinit",
        EXPECTED_BOARD_B_PREINIT_SIGS,
    );
    let board_b_admin_ed_pks: Vec<[u8; 32]> = admins
        .iter()
        .map(|a| a.ed_signing_key().verifying_key().to_bytes())
        .collect();
    let board_b_admin_xmss_pks: Vec<Vec<u8>> = admins.iter().map(|a| a.xmss_pk.clone()).collect();

    let preinit = BoardBPreinitState {
        init_id_b,
        device_attest_pk_b,
        import_x25519_pk_b,
        admins,
        board_b_admin_ed_pks,
        board_b_admin_xmss_pks,
        sig_ledger,
    };
    fs::write(
        board_b_preinit_path(state_path),
        serde_json::to_vec(&preinit).unwrap(),
    )
    .expect("write v5-board-b-preinit artifact");

    println!(
        "{}",
        serde_json::json!({
            "phase": "v5-board-b-preinit",
            "boot_state": format!("{:?}", st_b.boot_state),
            "init_id_b": hex_prefixed(&init_id_b),
            "device_attest_pk_b": hex_prefixed(&device_attest_pk_b),
            "import_x25519_pk_b": hex_prefixed(&import_x25519_pk_b),
            "has_import_pq_psk": st_b.has_import_pq_psk,
            "expected_unique_admin_xmss_signatures": EXPECTED_BOARD_B_PREINIT_SIGS,
            "verified_unique_admin_xmss_signatures": verified_sigs
        })
    );
}

/// Runs Board A hardware TA export negative tests on sole-active Slot 4 prior to freezing:
/// self-binding, all-zero `target_nonce`, all-zero `target_device_pk`, non-canonical Ed25519
/// `target_device_pk`, and small-order identity `target_device_pk`.
/// Asserts `PolicyViolation`, board remains `P5Sealed`, and `manifest_gen`/`v25_admin_nonce`
/// are unchanged (0 RPMB writes).
pub fn assert_board_a_export_target_negatives(
    tee: &mut TeeClient,
    st: &mut V5AcceptState,
    quorum: &[usize],
    device_attest_pk_a: [u8; 32],
    init_id_a: [u8; 32],
    device_attest_pk_b: [u8; 32],
) {
    let pre = tee.status_v25().expect("Board A status before export negatives");
    assert_eq!(pre.boot_state, BootStateV25::P5Sealed);

    let mut small_order_id = [0u8; 32];
    small_order_id[0] = 1;
    let neg_cases = [
        (Some(device_attest_pk_a), Some(HANDOVER_TARGET_NONCE)),
        (Some(device_attest_pk_b), Some([0u8; 32])),
        (Some([0u8; 32]), Some(HANDOVER_TARGET_NONCE)),
        (Some([0xFF; 32]), Some(HANDOVER_TARGET_NONCE)),
        (Some(small_order_id), Some(HANDOVER_TARGET_NONCE)),
    ];
    for (target_device_pk, target_nonce) in neg_cases {
        let env = make_hybrid_admin_env_v25(
            &device_attest_pk_a,
            &init_id_a,
            &mut st.admins,
            quorum,
            st.v25_nonce + 1,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: BOARD_A_HANDOVER_SLOT,
                freeze_for_handover: true,
                target_device_pk,
                target_nonce,
            }),
            &mut st.sig_ledger,
        );
        assert_eq!(
            tee.eip8559_export_v25(&env),
            Err(TaError::PolicyViolation),
            "Board A negative freeze export must fail closed with PolicyViolation"
        );
    }

    let post = tee.status_v25().expect("Board A status after export negatives");
    assert_eq!(post.boot_state, BootStateV25::P5Sealed);
    assert_eq!(post.manifest_gen, pre.manifest_gen);
    assert_eq!(post.v25_admin_nonce, pre.v25_admin_nonce);
}

/// Runs all 7 Board B Slot 0 negative import tests (unfrozen, bad_sig, bad_rcpt, plus 4
/// target_nonce / transfer_id checks) and asserts `manifest_gen` unchanged & `HandoverLocked`.
#[allow(clippy::too_many_arguments)]
pub fn assert_board_b_import_negatives(
    tee: &mut TeeClient,
    dev_pk_b: &[u8; 32],
    init_id_b: &[u8; 32],
    admins: &mut [HybridAdmin],
    quorum: &[usize],
    nonce: u64,
    frozen_export: &Eip8559ExportResponseV25,
    sig_ledger: &mut AdminSigLedger,
) {
    let manifest_gen_before = tee.status_v25().expect("Board B pre-negative status").manifest_gen;
    let valid_tomb = export_to_import_req(frozen_export, 0, true);

    let mut unfrozen_req = export_to_import_req(frozen_export, 0, false);
    unfrozen_req.frozen = false;
    unfrozen_req.source_init_id = None;
    unfrozen_req.source_anchor_gen = None;
    unfrozen_req.source_manifest_hash = None;
    unfrozen_req.source_device_pk = None;
    unfrozen_req.source_revocation_receipt = None;
    unfrozen_req.handover_attestation_sig = None;
    unfrozen_req.target_nonce = None;
    unfrozen_req.closed_intervals = vec![Eip8559IntervalV25 { first: 0, last: 1 }];

    let mut bad_sig = valid_tomb.clone();
    bad_sig.handover_attestation_sig.as_mut().unwrap()[0] ^= 0x01;
    let mut bad_rcpt = valid_tomb.clone();
    bad_rcpt.source_revocation_receipt.as_mut().unwrap()[20] ^= 0x01;
    let mut missing_nonce = valid_tomb.clone();
    missing_nonce.target_nonce = None;
    let mut zero_nonce = valid_tomb.clone();
    zero_nonce.target_nonce = Some([0u8; 32]);
    let mut tampered_nonce = valid_tomb.clone();
    tampered_nonce.target_nonce.as_mut().unwrap()[0] ^= 0x01;
    let mut tampered_tid = valid_tomb;
    tampered_tid.transfer_id[0] ^= 0x01;

    for (req, expected_err) in [
        (unfrozen_req, TaError::PolicyViolation),
        (bad_sig, TaError::InvalidSignature),
        (bad_rcpt, TaError::PolicyViolation),
        (missing_nonce, TaError::PolicyViolation),
        (zero_nonce, TaError::PolicyViolation),
        (tampered_nonce, TaError::PolicyViolation),
        (tampered_tid, TaError::PolicyViolation),
    ] {
        let env = make_hybrid_admin_env_v25(
            dev_pk_b,
            init_id_b,
            admins,
            quorum,
            nonce + 1,
            &AdminActionV25::Eip8559Import(req),
            sig_ledger,
        );
        assert_eq!(tee.eip8559_import_v25(&env), Err(expected_err));
    }
    assert_eq!(
        tee.status_v25().expect("Board B post-negative status").manifest_gen,
        manifest_gen_before
    );
    assert_eq!(slot_handover_state(tee, 0), SlotHandoverStateV25::HandoverLocked);
}

/// Verifies Board A's real S-EL0 `handover_attestation_sig` passes on `v2` (`[2, 6, 1]`) and fails on `v1` (`[1, 6, 1]`).
fn assert_frozen_attestation_v2_only(exp: &Eip8559ExportResponseV25) {
    assert_eq!(HANDOVER_ATTEST_SCHEMA_VERSION, 2);
    let mut closed = Closed::default();
    let pairs: Vec<(u32, u32)> = exp.closed_intervals.iter().map(|i| (i.first, i.last)).collect();
    closed.import(&pairs).expect("normalize frozen closed intervals");
    let vote = exp.highest_source_epoch.zip(exp.highest_target_epoch);
    let (receipt, sig) = (exp.revocation_receipt.unwrap(), exp.handover_attestation_sig.unwrap());
    let xmss_pk = exp.xmss_pk.try_to_array().expect("40B xmss_pk");
    let digest_v2 = compute_handover_attestation_digest(&HandoverAttestationInput {
        frozen: true, source_init_id: exp.source_init_id,
        source_anchor_gen: exp.source_anchor_gen.unwrap(),
        source_manifest_hash: exp.source_manifest_hash.unwrap(),
        source_device_pk: exp.source_device_pk, transfer_id: exp.transfer_id.unwrap(),
        genesis_validators_root: exp.genesis_validators_root, xmss_pk, closed: &closed,
        highest_block_slot: exp.highest_block_slot, highest_vote: vote, revocation_receipt: receipt,
    })
    .expect("compute v2 attestation digest");
    let build = |ver: u8| -> [u8; 32] {
        let (inc, cnt) = closed.export_inclusive();
        let mut b = Vec::with_capacity(320);
        b.extend_from_slice(HANDOVER_ATTEST_DOMAIN);
        b.extend_from_slice(&[ver, 6u8, 1u8]);
        b.extend_from_slice(&exp.source_init_id);
        b.extend_from_slice(&exp.source_anchor_gen.unwrap().to_be_bytes());
        b.extend_from_slice(&exp.source_manifest_hash.unwrap());
        b.extend_from_slice(&exp.source_device_pk);
        b.extend_from_slice(&exp.transfer_id.unwrap());
        b.extend_from_slice(&exp.genesis_validators_root);
        b.extend_from_slice(&xmss_pk);
        b.extend_from_slice(&(cnt as u16).to_be_bytes());
        for &(lo, hi) in &inc[..cnt] { b.extend_from_slice(&lo.to_be_bytes()); b.extend_from_slice(&hi.to_be_bytes()); }
        match exp.highest_block_slot { None => b.push(0), Some(s) => { b.push(1); b.extend_from_slice(&s.to_be_bytes()); } }
        match vote { None => b.push(0), Some((s, t)) => { b.push(1); b.extend_from_slice(&s.to_be_bytes()); b.extend_from_slice(&t.to_be_bytes()); } }
        b.extend_from_slice(&receipt);
        sha256_bytes(&b)
    };
    assert_eq!(digest_v2, build(2));
    let digest_v1 = build(1);
    assert_ne!(digest_v2, digest_v1);
    assert!(verify_ed25519_strict(&exp.source_device_pk, &digest_v2, &sig).is_ok());
    assert!(verify_ed25519_strict(&exp.source_device_pk, &digest_v1, &sig).is_err());
}

/// Phase 3d->3e (Board C on isolated 4th empty RPMB `phase3-board-c-replay`):
/// proves that a third independent hardware board possessing the same backup seed and Board A's
/// frozen handover bundle meant for Board B CANNOT unlock Slot 0 under any of the 3 replay shots:
/// (a) untouched A->B frozen bundle -> `PolicyViolation`
/// (b) forged `transfer_id(pk_C, nonce)` + original receipt -> `PolicyViolation`
/// (c) forged `transfer_id(pk_C, nonce)` + recomputed 48 B receipt + original sig -> `InvalidSignature`
pub fn run_v5_board_c_replay(state_path: &str) {
    let bundle_path = transfer_bundle_path(state_path);
    let mut bundle: HandoverTransferBundle = serde_json::from_slice(
        &fs::read(&bundle_path).expect("Board C read handover transfer bundle"),
    )
    .expect("Board C decode handover transfer bundle");
    let expected_val_pk = LeanXmssV25PublicKey::try_from_slice(&bundle.xmss_pk).unwrap();
    let mut sig_ledger = bundle.sig_ledger.clone();
    assert_phase_ledger(
        &sig_ledger,
        "v5-board-c-replay(loaded-bundle)",
        EXPECTED_BOOT3_REVOKED_SIGS,
    );
    assert_frozen_attestation_v2_only(&bundle.frozen_export);

    let mut tee = TeeClient::open();
    assert_eq!(
        tee.status_v25().expect("Board C B0 CMD_STATUS_V25").boot_state,
        BootStateV25::B0
    );

    let mut admins = make_board_c_admins();
    assert_disjoint_admin_sets(
        "Board A",
        &bundle.board_a_admin_ed_pks,
        &bundle.board_a_admin_xmss_pks,
        "Board C",
        &admins,
    );
    assert_disjoint_admin_sets(
        "Board B",
        &bundle.board_b_admin_ed_pks,
        &bundle.board_b_admin_xmss_pks,
        "Board C",
        &admins,
    );

    let quorum = [0usize, 1usize];
    let mut init_req = make_hybrid_init_v25_req(
        &mut admins,
        &quorum,
        V5Mode::Orbit,
        500,
        InitStageV25::FullBootstrap,
        None,
        true,
        &mut sig_ledger,
    );
    init_req.pq_psk = Some(BOARD_C_PQ_PSK);
    assert_eq!(
        tee.init_v25(&init_req).expect("Board C CMD_INIT_V25").boot_state,
        BootStateV25::P5Sealed
    );

    let st_c = tee.status_v25().expect("Board C P5Sealed CMD_STATUS_V25");
    let init_id_c = st_c.init_id.expect("Board C init_id");
    let device_attest_pk_c = st_c.device_attest_pk.expect("Board C device_attest_pk");
    let import_x25519_pk_c = st_c.import_x25519_pk.expect("Board C import_x25519_pk");
    assert_ne!(device_attest_pk_c, [0u8; 32]);
    assert_ne!(import_x25519_pk_c, [0u8; 32]);
    assert_ne!(bundle.device_attest_pk_a, bundle.device_attest_pk_b);
    assert_ne!(device_attest_pk_c, bundle.device_attest_pk_a);
    assert_ne!(device_attest_pk_c, bundle.device_attest_pk_b);

    let nonce = 1u64;
    let imp0 = make_import_validator_env(
        &device_attest_pk_c, &init_id_c, &mut admins, &quorum, nonce, &import_x25519_pk_c,
        &BOARD_C_PQ_PSK, 0, Some(bundle.device_attest_pk_a), bundle.xmss_seed, [0x3D; 32],
        &mut sig_ledger,
    );
    let AdminResponseV25::ValidatorGenerated(info0) =
        tee.admin_v25(&imp0).expect("Board C ImportValidatorV25 Slot 0")
    else {
        panic!("expected ValidatorGenerated for Board C Slot 0")
    };
    assert_eq!(info0.xmss_pk.as_ref(), Some(&expected_val_pk));
    assert_eq!(slot_handover_state(&mut tee, 0), SlotHandoverStateV25::HandoverLocked);

    let manifest_gen_before = tee.status_v25().expect("Board C pre-replay status").manifest_gen;

    // Shot (a): untouched Board A->B frozen bundle -> PolicyViolation.
    let shot_a = export_to_import_req(&bundle.frozen_export, 0, true);
    let env_a = make_hybrid_admin_env_v25(
        &device_attest_pk_c, &init_id_c, &mut admins, &quorum, nonce + 1, &AdminActionV25::Eip8559Import(shot_a.clone()), &mut sig_ledger,
    );
    assert_eq!(tee.eip8559_import_v25(&env_a), Err(TaError::PolicyViolation));

    // Shot (b): forged transfer_id(pk_C, target_nonce) + original receipt -> PolicyViolation.
    let forged_tid_c = compute_target_bound_transfer_id(&device_attest_pk_c, &bundle.target_nonce)
        .expect("compute forged Board C transfer_id");
    let mut shot_b = shot_a;
    shot_b.transfer_id = forged_tid_c;
    let env_b = make_hybrid_admin_env_v25(
        &device_attest_pk_c, &init_id_c, &mut admins, &quorum, nonce + 1, &AdminActionV25::Eip8559Import(shot_b.clone()), &mut sig_ledger,
    );
    assert_eq!(tee.eip8559_import_v25(&env_b), Err(TaError::PolicyViolation));

    // Shot (c): forged transfer_id(pk_C, target_nonce) + recomputed forged 48B AnchorV5 receipt +
    // original Board A DeviceAttest signature -> InvalidSignature.
    let prev_anchor_a = AnchorV5::active(
        bundle.frozen_export.source_anchor_gen.expect("source_anchor_gen"),
        bundle.frozen_export.source_manifest_hash.expect("source_manifest_hash"),
    )
    .expect("reconstruct Board A active anchor");
    let forged_receipt_c = compute_revocation_anchor(
        bundle.frozen_export.source_init_id,
        &prev_anchor_a,
        forged_tid_c,
    )
    .expect("compute forged revocation anchor")
    .encode()
    .expect("encode forged 48B receipt");
    let mut shot_c = shot_b;
    shot_c.source_revocation_receipt = Some(forged_receipt_c);
    let env_c = make_hybrid_admin_env_v25(
        &device_attest_pk_c, &init_id_c, &mut admins, &quorum, nonce + 1, &AdminActionV25::Eip8559Import(shot_c), &mut sig_ledger,
    );
    assert_eq!(tee.eip8559_import_v25(&env_c), Err(TaError::InvalidSignature));

    let post_c = tee.status_v25().expect("Board C post-replay status");
    assert_eq!(post_c.manifest_gen, manifest_gen_before);
    assert_eq!(slot_handover_state(&mut tee, 0), SlotHandoverStateV25::HandoverLocked);
    assert_eq!(
        tee.sign_single_v25(&sign_blk_req(0, 3, 102, 0x10)),
        Err(TaError::ValidatorHandoverLocked)
    );

    let verified_sigs =
        assert_phase_ledger(&sig_ledger, "v5-board-c-replay", EXPECTED_BOARD_C_REPLAY_SIGS);

    bundle.device_attest_pk_c = Some(device_attest_pk_c);
    bundle.board_c_admin_ed_pks = admins
        .iter()
        .map(|a| a.ed_signing_key().verifying_key().to_bytes())
        .collect();
    bundle.board_c_admin_xmss_pks = admins.iter().map(|a| a.xmss_pk.clone()).collect();
    bundle.sig_ledger = sig_ledger;
    fs::write(&bundle_path, serde_json::to_vec(&bundle).unwrap())
        .expect("persist updated transfer bundle after Board C replay");

    println!(
        "{}",
        serde_json::json!({
            "phase": "v5-board-c-replay",
            "device_attest_pk_a": hex_prefixed(&bundle.device_attest_pk_a),
            "device_attest_pk_b": hex_prefixed(&bundle.device_attest_pk_b),
            "device_attest_pk_c": hex_prefixed(&device_attest_pk_c),
            "three_board_device_attest_pks_pairwise_distinct": true,
            "three_board_admin_sets_disjoint": true,
            "schema_v2_attestation_verified_and_v1_rejected": true,
            "replay_shot_a_untouched_error": "PolicyViolation",
            "replay_shot_b_forged_transfer_id_error": "PolicyViolation",
            "replay_shot_c_forged_receipt_error": "InvalidSignature",
            "manifest_gen_before": manifest_gen_before,
            "manifest_gen_after": post_c.manifest_gen,
            "slot0_remained_handover_locked": true,
            "leaf3_sign_rejected_handover_locked": true,
            "expected_unique_admin_xmss_signatures": EXPECTED_BOARD_C_REPLAY_SIGS,
            "verified_unique_admin_xmss_signatures": verified_sigs
        })
    );
}
