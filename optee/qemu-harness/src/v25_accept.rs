use std::fs;

use ed25519_dalek::SigningKey;
use optee_teec::ErrorKind;
use tz_signer_core::crypto::bls;
use tz_signer_wire::*;

use crate::tee::{
    admin_keys, make_admin_env, make_fork_info, signing_ctx, TeeClient, CHAIN_ID, FORK_VER, GVR,
    PQ_PSK,
};
use crate::v25_accept_v5::{run_v5_boot1, run_v5_f4_refuse_v4_disk};
use crate::v25_accept_v5_board_c::{run_v5_board_b_preinit, run_v5_board_c_replay};
use crate::v25_accept_v5_boot2::{run_v5_boot2, run_v5_boot3_revoked};
use crate::v25_accept_v5_handover::{run_v5_boot4_handover, run_v5_boot4_handover_reboot};
use crate::v25_accept_v5_m2_interop::run_v5_m2_interop;
use crate::v25_accept_v5_multislot_freeze::{
    run_v5_multislot_board_a_freeze, run_v5_multislot_board_b_preinit,
    run_v5_multislot_board_b_reboot, run_v5_multislot_board_b_unlock,
    run_v5_multislot_board_c_replay, run_v5_multislot_f3_mount_check, run_v5_multislot_reexport_f3,
};
use crate::v25_harness::{default_v25_policy, ALL_V25_CMDS};

pub fn make_v4_init_req(admins: &[SigningKey; 3], max_epoch: u64) -> InitRequest {
    InitRequest {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy {
            threshold: 2,
            signers: admins
                .iter()
                .map(|sk| AdminKey {
                    ed25519_pk: sk.verifying_key().to_bytes(),
                    xmss_pk: None,
                })
                .collect(),
        },
        policy: default_v25_policy(),
        epoch_lease: EpochLease {
            min_epoch: 0,
            max_epoch,
        },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    }
}

pub fn sign_and_verify_bls_block(tee: &mut TeeClient, bls_pk: Bytes48, slot: u64, body_byte: u8) {
    let payload = SigningPayload::BlockV2 {
        fork_info: make_fork_info(),
        version: ForkName::Electra,
        block: BlockV2Data::Header(BeaconBlockHeader {
            slot,
            proposer_index: 0,
            parent_root: [0x11; 32],
            state_root: [0x22; 32],
            body_root: [body_byte; 32],
        }),
    };
    let root = tz_signer_core::fork::compute_payload_signing_root(&payload, &signing_ctx())
        .expect("compute BLS block signing root");
    let resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![SignBatchItem::Bls {
                    pubkey: bls_pk,
                    payload,
                }],
            },
            16 * 1024,
        )
        .expect("CMD_SIGN_BATCH BLS");
    match &resp.results[0] {
        SignBatchItemResult::BlsSignature { signature, .. } => {
            let sig96: Bytes96 = signature.as_slice().try_into().unwrap();
            assert!(
                bls::verify_signing_root(&bls_pk, &root, &sig96),
                "BLS signature must verify cleanly"
            );
        }
        other => panic!("expected BLS signature, got {other:?}"),
    }
}

/// GlobalPlatform `TEE_ERROR_STORAGE_NOT_AVAILABLE` returned by `tz-signer-ta` on F4 disk refusal.
const TEE_ERROR_STORAGE_NOT_AVAILABLE: u32 = 0xF010_0003;

/// Verifies F4 mutual-exclusion refusal when a Default (`""`) or Experimental-locked
/// (`experimental-suites`) TA encounters a V5CleanSlate RPMB image: `TEEC_OpenSession` MUST fail
/// closed with `TEE_ERROR_STORAGE_NOT_AVAILABLE` (`0xF010_0003`).
pub fn run_f4_refuse_v5_disk(phase_label: &str, state_path: Option<&str>) {
    let err = match TeeClient::try_open() {
        Ok(_) => panic!("{phase_label}: V4/exp-locked TA unexpectedly opened a V5CleanSlate RPMB disk!"),
        Err(e) => e,
    };
    assert_eq!(
        err,
        ErrorKind::Unknown(TEE_ERROR_STORAGE_NOT_AVAILABLE),
        "{phase_label}: expected F4 TEE_ERROR_STORAGE_NOT_AVAILABLE (0xF0100003) on V5 disk, got {err:?}"
    );
    let payload = serde_json::json!({
        "phase": phase_label,
        "f4_refused_v5_disk": true,
        "open_session_error": format!("{err:?}")
    });
    if let Some(path) = state_path {
        fs::write(path, serde_json::to_vec(&payload).unwrap()).expect("write f4 state");
    }
    println!("{payload}");
}

/// Probes all 15 `CMD_*_V25` commands (`0x0009..=0x0017`) and asserts exact fail-closed errors:
/// - `default-bls-only`: every `CMD_*_V25` returns `TaError::InvalidFrame`
/// - `experimental-locked`: every `CMD_*_V25` AND legacy PQ entrypoints return `TaError::InvalidScheme`
/// while V4 `CMD_INIT`, `CMD_GET_STATUS`, `CMD_GET_PUBKEYS`, and BLS `CMD_SIGN_BATCH` remain healthy.
pub fn run_v25_p0_gate_check(phase_label: &str, state_path: Option<&str>) {
    let mut tee = TeeClient::open();
    let expected_v25_err = if phase_label == "experimental-locked" {
        TaError::InvalidScheme
    } else {
        TaError::InvalidFrame
    };

    let mut pre_errors = Vec::with_capacity(ALL_V25_CMDS.len());
    for cmd in ALL_V25_CMDS {
        let err = tee.probe_v25_cmd_rejected(cmd);
        assert_eq!(
            err, expected_v25_err,
            "{phase_label}: cmd 0x{cmd:04x} pre-init expected {expected_v25_err:?}, got {err:?}"
        );
        pre_errors.push(format!("0x{cmd:04x}:{err:?}"));
    }

    let admins = admin_keys();
    let quorum = [(0u8, &admins[0]), (2u8, &admins[2])];
    match tee.call::<_, InitResponse>(CMD_INIT, &make_v4_init_req(&admins, 100), 4096) {
        Ok(resp) => assert!(resp.has_pq_psk),
        Err(TaError::AlreadyInitialized) => {}
        Err(e) => panic!("CMD_INIT during gate check failed: {e:?}"),
    }

    let mut status: StatusResponse = tee
        .call_empty(CMD_GET_STATUS, 8192)
        .expect("CMD_GET_STATUS healthy under gated TA");
    assert!(status.initialized);

    let bls_pk = if status.slot_count == 0 {
        let gen_env = make_admin_env(
            &quorum,
            status.admin_nonce + 1,
            &AdminAction::GenerateKey {
                scheme_id: SCHEME_BLS,
                with_vrf: false,
                inline_finalize_top: false,
            },
        );
        status.admin_nonce += 1;
        match tee
            .call::<_, AdminResponse>(CMD_ADMIN, &gen_env, 16 * 1024)
            .expect("BLS GenerateKey under gated TA")
        {
            AdminResponse::KeyGenerated(info) => info.bls_pk.expect("BLS pubkey"),
            other => panic!("expected KeyGenerated, got {other:?}"),
        }
    } else {
        let pks: GetPubkeysResponse = tee
            .call_empty(CMD_GET_PUBKEYS, 16 * 1024)
            .expect("CMD_GET_PUBKEYS under gated TA");
        pks.validators[0].bls_pk.expect("existing BLS pubkey")
    };
    sign_and_verify_bls_block(&mut tee, bls_pk, 10, 0xaa);

    let mut legacy_pq_errors = Vec::new();
    if phase_label == "experimental-locked" {
        let pq_gen = make_admin_env(
            &quorum,
            status.admin_nonce + 1,
            &AdminAction::GenerateKey {
                scheme_id: SCHEME_DUAL_BLS_XMSS,
                with_vrf: false,
                inline_finalize_top: false,
            },
        );
        let e_gen = tee
            .call::<_, AdminResponse>(CMD_ADMIN, &pq_gen, 8192)
            .expect_err("legacy PQ GenerateKey must fail with InvalidScheme");
        assert_eq!(e_gen, TaError::InvalidScheme);
        legacy_pq_errors.push(format!("GenerateKey(DUAL):{e_gen:?}"));

        let e_exp = tee
            .call::<_, ExportLeavesResponse>(
                CMD_EXPORT_PUBLIC_LEAVES,
                &ExportLeavesRequest {
                    slot_id: ValidatorSlotId(0),
                    kind: LeafExportKind::Top,
                    start: 0,
                    count: 1,
                },
                4096,
            )
            .expect_err("CMD_EXPORT_PUBLIC_LEAVES must fail with InvalidScheme");
        assert_eq!(e_exp, TaError::InvalidScheme);
        legacy_pq_errors.push(format!("CMD_EXPORT_PUBLIC_LEAVES:{e_exp:?}"));

        let e_r0 = tee
            .call::<_, DeriveR0Response>(
                CMD_DERIVE_R0,
                &DeriveR0Request {
                    items: vec![DeriveR0Item {
                        slot_id: ValidatorSlotId(0),
                        leaf_index: 0,
                        message: [0u8; 32],
                    }],
                },
                4096,
            )
            .expect_err("CMD_DERIVE_R0 must fail with InvalidScheme");
        assert_eq!(e_r0, TaError::InvalidScheme);
        legacy_pq_errors.push(format!("CMD_DERIVE_R0:{e_r0:?}"));

        let e_fin = tee
            .call::<_, FinalizeTreeResponse>(
                CMD_FINALIZE_TREE,
                &FinalizeTreeRequest {
                    slot_id: ValidatorSlotId(0),
                    kind: FinalizeTreeKind::Vrf {
                        chunk_idx: 0,
                        chunk_roots: Box::new(ChunkDigests32([[0u8; 32]; 64])),
                        chunk_macs: Box::new(ChunkDigests32([[0u8; 32]; 64])),
                    },
                },
                4096,
            )
            .expect_err("CMD_FINALIZE_TREE must fail with InvalidScheme");
        assert_eq!(e_fin, TaError::InvalidScheme);
        legacy_pq_errors.push(format!("CMD_FINALIZE_TREE:{e_fin:?}"));
    }

    let mut post_errors = Vec::with_capacity(ALL_V25_CMDS.len());
    for cmd in ALL_V25_CMDS {
        let err = tee.probe_v25_cmd_rejected(cmd);
        assert_eq!(
            err, expected_v25_err,
            "{phase_label}: cmd 0x{cmd:04x} post-init expected {expected_v25_err:?}, got {err:?}"
        );
        post_errors.push(format!("0x{cmd:04x}:{err:?}"));
    }

    let payload = serde_json::json!({
        "phase": phase_label,
        "v25_cmds_probed": ALL_V25_CMDS.len(),
        "all_v25_cmds_fail_closed": true,
        "pre_init_errors": pre_errors,
        "post_init_errors": post_errors,
        "legacy_pq_errors": legacy_pq_errors,
        "bls_healthy": true
    });
    if let Some(path) = state_path {
        fs::write(path, serde_json::to_vec(&payload).unwrap()).expect("write gate check state");
    }
    println!("{payload}");
}

pub fn parse_and_run_v25_accept(args: &[String]) {
    let usage = || -> ! {
        eprintln!(
            "Usage: {} v25_p0_accept <state.json> --phase <default-bls-only|experimental-locked|f4-refuse-v5-disk-default|f4-refuse-v5-disk-exp|v5-f4-refuse-v4-disk|v5-board-b-preinit|v5-boot1|v5-boot2|v5-boot3-revoked|v5-board-c-replay|v5-boot4-handover|v5-boot4-handover-reboot>",
            args[0]
        );
        std::process::exit(2);
    };
    let (phase, state_path) = match args.get(2).map(String::as_str) {
        Some(path) if args.len() == 5 && args[3] == "--phase" => (args[4].as_str(), path),
        Some(path) if args.len() == 4 && args[3].starts_with("--phase=") => {
            (&args[3]["--phase=".len()..], path)
        }
        _ => usage(),
    };
    match phase {
        "default-bls-only" => run_v25_p0_gate_check("default-bls-only", Some(state_path)),
        "experimental-locked" => run_v25_p0_gate_check("experimental-locked", Some(state_path)),
        "f4-refuse-v5-disk-default" => run_f4_refuse_v5_disk("f4-refuse-v5-disk-default", Some(state_path)),
        "f4-refuse-v5-disk-exp" => run_f4_refuse_v5_disk("f4-refuse-v5-disk-exp", Some(state_path)),
        "v5-f4-refuse-v4-disk" => run_v5_f4_refuse_v4_disk(state_path),
        "v5-board-b-preinit" => run_v5_board_b_preinit(state_path),
        "v5-boot1" | "dev-unlocked-boot1" => run_v5_boot1(state_path),
        "v5-boot2" | "dev-unlocked-boot2" => run_v5_boot2(state_path),
        "v5-boot3-revoked" => run_v5_boot3_revoked(state_path),
        "v5-board-c-replay" => run_v5_board_c_replay(state_path),
        "v5-boot4-handover" => run_v5_boot4_handover(state_path),
        "v5-boot4-handover-reboot" => run_v5_boot4_handover_reboot(state_path),
        "v5-multislot-board-b-preinit" => run_v5_multislot_board_b_preinit(state_path),
        "v5-multislot-board-a-freeze" => run_v5_multislot_board_a_freeze(state_path),
        "v5-multislot-f3-mount-check" => run_v5_multislot_f3_mount_check(),
        "v5-multislot-reexport-f3" => run_v5_multislot_reexport_f3(state_path),
        "v5-multislot-board-c-replay" => run_v5_multislot_board_c_replay(state_path),
        "v5-multislot-board-b-unlock" => run_v5_multislot_board_b_unlock(state_path),
        "v5-multislot-board-b-reboot" => run_v5_multislot_board_b_reboot(state_path),
        "v5-m2-interop" => run_v5_m2_interop(state_path),
        _ => usage(),
    }
}
