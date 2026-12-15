use std::fs;
use std::time::Instant;

use tz_signer_core::crypto::vrf;
use tz_signer_wire::*;

use crate::tee::{
    admin_keys, host_grind_c, make_admin_env, make_fork_info, signing_ctx, TeeClient, GVR,
};
use crate::{att_data, PersistedPublicState};

pub fn run_group48(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();

    // ONE crash-atomic CMD_SIGN_BATCH across all 48 validators (measures exact swm_v4 RPMB frames!)
    let mut items = Vec::with_capacity(48);
    for (idx, pk_vec) in st.bls_pks.iter().enumerate() {
        let pk: Bytes48 = pk_vec.as_slice().try_into().unwrap();
        let att = if idx == 0 {
            att_data(96, 2, 3, 0xcc)
        } else {
            att_data(32, 0, 1, 0xdd)
        };
        items.push(SignBatchItem::Bls {
            pubkey: pk,
            payload: SigningPayload::Attestation { fork_info: make_fork_info(), attestation: att },
        });
    }
    let t0 = Instant::now();
    let resp: SignBatchResponse = tee
        .call(CMD_SIGN_BATCH, &SignBatchRequest { items }, 128 * 1024)
        .expect("CMD_SIGN_BATCH 48 validators");
    let group48_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(resp.results.len(), 48);
    for (i, r) in resp.results.iter().enumerate() {
        assert!(matches!(r, SignBatchItemResult::BlsSignature { .. }), "val {i} failed: {r:?}");
    }
    println!(
        "{}",
        serde_json::json!({
            "phase": "group48",
            "batch_size": 48,
            "group48_ta_ms": group48_ms
        })
    );
}

pub fn run_dpa_trip(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    let slot0 = ValidatorSlotId(0);
    let top_sig_1 = XmssLayerSig::from_bytes(st.top_sig_1.as_slice().try_into().unwrap());
    let mut bad_path = st.bot1_path_4;
    bad_path[0][0] ^= 0x01;
    // Strict Invariant I5 (#197 #2): bad bottom_path trips sticky 3-strike DPA fuse BEFORE c_offset.
    let duty4 = PqDutyPayload::Attestation {
        fork_info: make_fork_info(),
        attestation: att_data(128, 3, 4, 0xee),
    };
    for strike in 1..=3 {
        let resp: SignBatchResponse = tee
            .call(
                CMD_SIGN_BATCH,
                &SignBatchRequest {
                    items: vec![SignBatchItem::Xmss {
                        slot_id: slot0,
                        duty: duty4.clone(),
                        witness: XmssWitness {
                            bottom_root: st.bot1_root,
                            top_signature: top_sig_1.clone(),
                            bottom_path: bad_path,
                        },
                        c_offset: 0,
                    }],
                },
                16 * 1024,
            )
            .expect("DPA strike call");
        assert_eq!(
            resp.results[0],
            SignBatchItemResult::Error(TaError::InvalidWitness),
            "strike {strike}"
        );
    }
    println!("{}", serde_json::json!({ "phase": "dpa_trip", "strikes": 3, "locked": true }));
}

pub fn run_boot2(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    let admins = admin_keys();
    let quorum = [(1u8, &admins[1]), (2u8, &admins[2])];
    let slot0 = ValidatorSlotId(0);
    let bls_pk0: Bytes48 = st.bls_pks[0].as_slice().try_into().unwrap();
    let top_sig_1 = XmssLayerSig::from_bytes(st.top_sig_1.as_slice().try_into().unwrap());
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&st.xmss_pk);

    // 1. Verify status + 48 validators + sticky DPA lockout survived cold reboot & REE wipe!
    let status: StatusResponse = tee.call_empty(CMD_GET_STATUS, 8192).expect("CMD_GET_STATUS");
    assert!(status.initialized);
    assert_eq!(status.slot_count, 48);
    assert_eq!(status.locked_dpa_count, 1);
    assert_eq!(status.admin_nonce, st.admin_nonce);

    let duty4 = PqDutyPayload::Attestation {
        fork_info: make_fork_info(),
        attestation: att_data(128, 3, 4, 0xee),
    };
    let locked_resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![SignBatchItem::Xmss {
                    slot_id: slot0,
                    duty: duty4.clone(),
                    witness: XmssWitness {
                        bottom_root: st.bot1_root,
                        top_signature: top_sig_1.clone(),
                        bottom_path: st.bot1_path_4,
                    },
                    c_offset: 0,
                }],
            },
            16 * 1024,
        )
        .expect("post-reboot locked check");
    assert_eq!(locked_resp.results[0], SignBatchItemResult::Error(TaError::ValidatorLockedDpa));

    // 2. M-of-N ResetDpaLockout unlocks slot 0 WITHOUT burning leaf 65536+4!
    let reset_env =
        make_admin_env(&quorum, st.admin_nonce + 1, &AdminAction::ResetDpaLockout { slot_id: slot0 });
    let _: AdminResponse = tee.call(CMD_ADMIN, &reset_env, 4096).expect("ResetDpaLockout");

    // 3. Post-reboot replay & slashing rejections across ALL 3 (BLS + leanXMSS + VRF)!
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
                            attestation: att_data(32, 0, 1, 0x99),
                        },
                    },
                    // BLS surround-vote (0->5 surrounds pre-reboot 2->3!)
                    SignBatchItem::Bls {
                        pubkey: bls_pk0,
                        payload: SigningPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: att_data(160, 0, 5, 0x77),
                        },
                    },
                    // leanXMSS leaf reuse on pre-reboot leaf 65536+2
                    SignBatchItem::Xmss {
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
                    },
                    // PQ Gasper FFG surround-vote on unused leaf 65536+4 (0->4 surrounds 2->3!)
                    SignBatchItem::Xmss {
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
                    },
                    // VRF re-reveal on pre-reboot slot 32
                    SignBatchItem::Vrf {
                        slot_id: slot0,
                        fork_info: make_fork_info(),
                        slot: 32,
                        witness: VrfWitness { chunk_idx: 0, path: st.vrf_path_32 },
                    },
                ],
            },
            32 * 1024,
        )
        .expect("post-reboot replay batch");
    assert_eq!(replay_resp.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert_eq!(replay_resp.results[1], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert_eq!(replay_resp.results[2], SignBatchItemResult::Error(TaError::LeafReuseViolation));
    assert_eq!(replay_resp.results[3], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert_eq!(replay_resp.results[4], SignBatchItemResult::Error(TaError::VrfReplayViolation));

    // Also verify burned General leaf 0 (EIP-8483 PoP) stays rejected in CMD_DERIVE_R0!
    let r0_burned: DeriveR0Response = tee
        .call(
            CMD_DERIVE_R0,
            &DeriveR0Request {
                items: vec![DeriveR0Item { slot_id: slot0, leaf_index: 0, message: [0xaa; 32] }],
            },
            4096,
        )
        .expect("CMD_DERIVE_R0 burned leaf 0");
    assert_eq!(r0_burned.results[0], TaResult::Err(TaError::LeafReuseViolation));

    // 4. Advancing post-reboot leanXMSS (target=4, leaf 65536+4) + VRF (slot 33) SUCCEEDS & verifies!
    let att4 = att_data(128, 3, 4, 0xee);
    let att4_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(), attestation: att4 },
        &signing_ctx(),
    )
    .unwrap();
    let att4_leaf = 65_536 + 4;
    let r0_att4: DeriveR0Response = tee
        .call(
            CMD_DERIVE_R0,
            &DeriveR0Request {
                items: vec![DeriveR0Item { slot_id: slot0, leaf_index: att4_leaf, message: att4_root }],
            },
            4096,
        )
        .expect("CMD_DERIVE_R0 att4");
    let base4 = match r0_att4.results[0] {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 att4 err: {e:?}"),
    };
    let c4 = host_grind_c(&st.xmss_pp, att4_leaf, &att4_root, base4);

    let adv_resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![
                    SignBatchItem::Xmss {
                        slot_id: slot0,
                        duty: duty4,
                        witness: XmssWitness {
                            bottom_root: st.bot1_root,
                            top_signature: top_sig_1,
                            bottom_path: st.bot1_path_4,
                        },
                        c_offset: c4,
                    },
                    SignBatchItem::Vrf {
                        slot_id: slot0,
                        fork_info: make_fork_info(),
                        slot: 33,
                        witness: VrfWitness { chunk_idx: 0, path: st.vrf_path_33 },
                    },
                ],
            },
            32 * 1024,
        )
        .expect("post-reboot advancing sign");
    match &adv_resp.results[0] {
        SignBatchItemResult::XmssSignature { leaf_index, signature, .. } => {
            assert_eq!(*leaf_index, att4_leaf);
            let arr: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
            assert!(lean_xmss::verify(
                &upstream_pk,
                &att4_root,
                &lean_xmss::LeanXmssSignature::from_bytes(&arr)
            ));
        }
        other => panic!("expected post-reboot XmssSignature, got {other:?}"),
    }
    match adv_resp.results[1] {
        SignBatchItemResult::VrfReveal { slot, secret, output } => {
            assert_eq!(slot, 33);
            let leaf = vrf::vrf_leaf(33, &secret);
            assert!(vrf::verify_vrf_branch(0, 33, leaf, &st.vrf_path_33, &st.vrf_root));
            assert_eq!(output, vrf::vrf_output(&GVR, 33, &secret));
        }
        ref other => panic!("expected post-reboot VrfReveal, got {other:?}"),
    }

    println!(
        "{}",
        serde_json::json!({
            "phase": "boot2",
            "post_reboot_slots": status.slot_count,
            "sticky_dpa_lockout_verified": true,
            "bls_slashing_rejected": true,
            "pq_ffg_surround_rejected": true,
            "xmss_leaf_reuse_rejected": true,
            "vrf_replay_rejected": true,
            "advancing_xmss_upstream_verified": true,
            "advancing_vrf_verified": true
        })
    );
}
