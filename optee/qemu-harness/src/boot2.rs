use std::fs;

use optee_teec::ErrorKind;
use tz_signer_core::crypto::vrf;
use tz_signer_wire::*;

use crate::tee::{
    admin_keys, host_grind_c, make_admin_env, make_fork_info, signing_ctx, TeeClient, GVR,
};
use crate::{att_data, PersistedPublicState};

pub fn run_boot2(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    let admins = admin_keys();
    let quorum = [(1u8, &admins[1]), (2u8, &admins[2])];
    let slot0 = ValidatorSlotId(0);
    let bls_pk0: Bytes48 = st.bls_pks[0].as_slice().try_into().unwrap();
    let top_sig_1 = XmssLayerSig::from_bytes(st.top_sig_1.as_slice().try_into().unwrap());

    // 1. Verify status + 48 validators + sticky DPA lockout + A/B shrunk policy survived cold reboot!
    let status: StatusResponse = tee
        .call_empty(CMD_GET_STATUS, 8192)
        .expect("CMD_GET_STATUS");
    assert!(status.initialized);
    assert_eq!(status.slot_count, 48);
    assert_eq!(status.locked_dpa_count, 1);
    assert_eq!(status.admin_nonce, st.admin_nonce);
    assert_eq!(
        status.policy.fee_recipient_allowlist.len(),
        1,
        "A/B vault shrink truncate must survive cold reboot cleanly"
    );

    let duty3 = PqDutyPayload::Attestation {
        fork_info: make_fork_info(),
        attestation: att_data(96, 2, 3, 0xee),
    };
    let locked_resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                    slot_id: slot0,
                    duty: duty3.clone(),
                    witness: XmssWitness {
                        bottom_root: st.bot1_root,
                        top_signature: top_sig_1.clone(),
                        bottom_path: st.bot1_path_3,
                    },
                    c_offset: 0,
                    expected_leaf_index: Some(65_536 + 3),
                }))],
            },
            16 * 1024,
        )
        .expect("post-reboot locked check");
    assert_eq!(
        locked_resp.results[0],
        SignBatchItemResult::Error(TaError::ValidatorLockedDpa)
    );

    // 2. M-of-N ResetDpaLockout unlocks slot 0 WITHOUT burning leaf 65536+3!
    let reset_env = make_admin_env(
        &quorum,
        st.admin_nonce + 1,
        &AdminAction::ResetDpaLockout { slot_id: slot0 },
    );
    let _: AdminResponse = tee
        .call(CMD_ADMIN, &reset_env, 4096)
        .expect("ResetDpaLockout");

    // 3. Post-reboot replay, slashing & C6 CursorMismatch rejections (0 DPA strikes on skew!).
    let replay_resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![
                    // BLS double-vote against pre-reboot (0->1)
                    SignBatchItem::Bls {
                        pubkey: bls_pk0,
                        payload: SigningPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: att_data(63, 0, 1, 0x99),
                        },
                    },
                    // BLS surround-vote (0->5 surrounds pre-reboot 1->2!)
                    SignBatchItem::Bls {
                        pubkey: bls_pk0,
                        payload: SigningPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: att_data(160, 0, 5, 0x77),
                        },
                    },
                    // leanXMSS leaf reuse on pre-reboot leaf 65536+2
                    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                        slot_id: slot0,
                        duty: PqDutyPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: att_data(64, 1, 2, 0x88),
                        },
                        witness: XmssWitness {
                            bottom_root: st.bot1_root,
                            top_signature: top_sig_1.clone(),
                            bottom_path: st.bot1_path_2,
                        },
                        c_offset: 0,
                        expected_leaf_index: Some(65_536 + 2),
                    })),
                    // PQ Gasper FFG surround-vote on unused leaf 65536+4 (0->4 surrounds 1->2!)
                    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                        slot_id: slot0,
                        duty: PqDutyPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: att_data(128, 0, 4, 0x66),
                        },
                        witness: XmssWitness {
                            bottom_root: st.bot1_root,
                            top_signature: top_sig_1.clone(),
                            bottom_path: st.bot1_path_4,
                        },
                        c_offset: 0,
                        expected_leaf_index: Some(65_536 + 4),
                    })),
                    // VRF re-reveal on pre-reboot slot 32
                    SignBatchItem::Vrf {
                        slot_id: slot0,
                        fork_info: make_fork_info(),
                        slot: 32,
                        witness: VrfWitness {
                            chunk_idx: 0,
                            path: st.vrf_path_32,
                        },
                    },
                    // C6 cursor skew check: wrong expected_leaf_index -> CursorMismatch (0 DPA strikes!)
                    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                        slot_id: slot0,
                        duty: duty3.clone(),
                        witness: XmssWitness {
                            bottom_root: st.bot1_root,
                            top_signature: top_sig_1.clone(),
                            bottom_path: st.bot1_path_3,
                        },
                        c_offset: 0,
                        expected_leaf_index: Some(65_536 + 999),
                    })),
                ],
            },
            32 * 1024,
        )
        .expect("post-reboot replay batch");
    assert_eq!(
        replay_resp.results[0],
        SignBatchItemResult::Error(TaError::SlashingViolation)
    );
    assert_eq!(
        replay_resp.results[1],
        SignBatchItemResult::Error(TaError::SlashingViolation)
    );
    assert_eq!(
        replay_resp.results[2],
        SignBatchItemResult::Error(TaError::LeafReuseViolation)
    );
    assert_eq!(
        replay_resp.results[3],
        SignBatchItemResult::Error(TaError::SlashingViolation)
    );
    assert_eq!(
        replay_resp.results[4],
        SignBatchItemResult::Error(TaError::VrfReplayViolation)
    );
    assert_eq!(
        replay_resp.results[5],
        SignBatchItemResult::Error(TaError::CursorMismatch)
    );

    let status_after_skew: StatusResponse = tee.call_empty(CMD_GET_STATUS, 8192).expect("status");
    assert_eq!(
        status_after_skew.locked_dpa_count, 0,
        "CursorMismatch must incur 0 DPA strikes"
    );

    // Verify burned General leaf 0 (EIP-8483 PoP) stays rejected in CMD_DERIVE_R0!
    let r0_burned: DeriveR0Response = tee
        .call(
            CMD_DERIVE_R0,
            &DeriveR0Request {
                items: vec![DeriveR0Item {
                    slot_id: slot0,
                    leaf_index: 0,
                    message: [0xaa; 32],
                }],
            },
            4096,
        )
        .expect("CMD_DERIVE_R0 burned leaf 0");
    assert_eq!(
        r0_burned.results[0],
        TaResult::Err(TaError::LeafReuseViolation)
    );

    // 4. M11 pre-check: undersized p1_out (512 B) on XMSS CMD_SIGN_BATCH MUST fail with
    //    ShortBuffer BEFORE mutating RPMB (leaving leaf 65536+3 unburned)!
    let att3 = att_data(96, 2, 3, 0xee);
    let att3_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation {
            fork_info: make_fork_info(),
            attestation: att3,
        },
        &signing_ctx(),
    )
    .unwrap();
    let att3_leaf = 65_536 + 3;
    let r0_att3: DeriveR0Response = tee
        .call(
            CMD_DERIVE_R0,
            &DeriveR0Request {
                items: vec![DeriveR0Item {
                    slot_id: slot0,
                    leaf_index: att3_leaf,
                    message: att3_root,
                }],
            },
            4096,
        )
        .expect("CMD_DERIVE_R0 att3");
    let base3 = match r0_att3.results[0] {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 att3 err: {e:?}"),
    };
    let c3 = host_grind_c(&st.xmss_pp, att3_leaf, &att3_root, base3);

    let adv_req = SignBatchRequest {
        items: vec![
            SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                slot_id: slot0,
                duty: duty3,
                witness: XmssWitness {
                    bottom_root: st.bot1_root,
                    top_signature: top_sig_1,
                    bottom_path: st.bot1_path_3,
                },
                c_offset: c3,
                expected_leaf_index: Some(att3_leaf),
            })),
            SignBatchItem::Vrf {
                slot_id: slot0,
                fork_info: make_fork_info(),
                slot: 33,
                witness: VrfWitness {
                    chunk_idx: 0,
                    path: st.vrf_path_33,
                },
            },
        ],
    };
    let adv_frame = encode_frame(&adv_req).expect("encode adv_req");
    let short_err = tee
        .invoke_raw_checked(CMD_SIGN_BATCH, &adv_frame, 512)
        .expect_err("512 B p1_out must fail with ShortBuffer before RPMB commit");
    assert_eq!(short_err, ErrorKind::ShortBuffer);

    // 5. Same advancing leanXMSS (target=3, leaf 65536+3, slot 96 <= persisted_hi 65 + 32) + VRF (slot 33) now SUCCEEDS!
    let adv_resp: SignBatchResponse = tee
        .call(CMD_SIGN_BATCH, &adv_req, 32 * 1024)
        .expect("post-reboot advancing sign after ShortBuffer pre-check");
    match &adv_resp.results[0] {
        SignBatchItemResult::XmssSignature {
            leaf_index,
            signature,
            ..
        } => {
            assert_eq!(*leaf_index, att3_leaf);
            let arr: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
            assert!(tz_signer_core::crypto::xmss::verify_signature(
                &st.xmss_pk,
                &att3_root,
                &arr
            ));
        }
        other => panic!("expected post-reboot XmssSignature, got {other:?}"),
    }
    match adv_resp.results[1] {
        SignBatchItemResult::VrfReveal {
            slot,
            secret,
            output,
        } => {
            assert_eq!(slot, 33);
            let leaf = vrf::vrf_leaf(33, &secret);
            assert!(vrf::verify_vrf_branch(
                0,
                33,
                leaf,
                &st.vrf_path_33,
                &st.vrf_root
            ));
            assert_eq!(output, vrf::vrf_output(&GVR, 33, &secret));
        }
        ref other => panic!("expected post-reboot VrfReveal, got {other:?}"),
    }

    println!(
        "{}",
        serde_json::json!({
            "phase": "boot2",
            "post_reboot_slots": status.slot_count,
            "ab_shrunk_policy_persisted": true,
            "sticky_dpa_lockout_verified": true,
            "bls_slashing_rejected": true,
            "pq_ffg_surround_rejected": true,
            "xmss_leaf_reuse_rejected": true,
            "vrf_replay_rejected": true,
            "cursor_mismatch_zero_strikes": true,
            "short_buffer_precheck_no_burn": true,
            "advancing_xmss_upstream_verified": true,
            "advancing_vrf_verified": true
        })
    );
}

/// v5 production mode cold-reboot check. PQ is disabled, so verify the BLS
/// ledger survives a fresh QEMU instance and rejects a previously signed vote.
pub fn run_boot2_bls(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    let status: StatusResponse = tee
        .call_empty(CMD_GET_STATUS, 8192)
        .expect("CMD_GET_STATUS");
    assert!(status.initialized);
    assert_eq!(status.slot_count, 48);
    let admins = admin_keys();
    let quorum = [(0u8, &admins[0]), (2u8, &admins[2])];
    let pq_attempt = make_admin_env(
        &quorum,
        st.admin_nonce + 1,
        &AdminAction::GenerateKey {
            scheme_id: SCHEME_DUAL_BLS_XMSS,
            with_vrf: false,
            inline_finalize_top: false,
        },
    );
    assert_eq!(
        tee.call::<_, AdminResponse>(CMD_ADMIN, &pq_attempt, 8192),
        Err(TaError::InvalidScheme)
    );
    let pk: Bytes48 = st.bls_pks[0].as_slice().try_into().unwrap();
    let replay: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![SignBatchItem::Bls {
                    pubkey: pk,
                    payload: SigningPayload::BlockV2 {
                        fork_info: make_fork_info(),
                        version: ForkName::Electra,
                        block: BlockV2Data::Header(BeaconBlockHeader {
                            slot: 65,
                            proposer_index: 0,
                            parent_root: [0x11; 32],
                            state_root: [0x22; 32],
                            body_root: [0xcc; 32],
                        }),
                    },
                }],
            },
            16 * 1024,
        )
        .expect("BLS replay call");
    assert_eq!(
        replay.results[0],
        SignBatchItemResult::Error(TaError::SlashingViolation)
    );
    println!("{{\"phase\":\"v5_bls_cold_reboot\",\"slot_count\":48,\"replay_rejected\":true,\"pq_policy_rejected\":true}}");
}
