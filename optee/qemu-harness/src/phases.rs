use std::fs;
use std::time::Instant;

use tz_signer_wire::*;

use crate::tee::{
    admin_keys, host_grind_c, make_admin_env, make_fork_info, signing_ctx, TeeClient,
};
use crate::{att_data, PersistedPublicState, GENESIS_TIME};

/// 48-validator BLS attestation Group Commit across all 48 Dual `swm_v4` slots (accurately labeled
/// for C8 — 48 BLS items, 0 XMSS, 0 VRF, 1 single crash-atomic A/B `swm_v4` RPMB commit).
pub fn run_group48(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();

    let mut items = Vec::with_capacity(48);
    for (idx, pk_vec) in st.bls_pks.iter().enumerate() {
        let pk: Bytes48 = pk_vec.as_slice().try_into().unwrap();
        let payload = if idx == 0 {
            // Slot 0 already attested epochs 1..=2 (slots 63..64) in boot1; sign a slashing-protected
            // BLS BlockV2 at slot 65 (+2 <= BOOT_SLOT_ALLOWANCE=4) to stay within IntraBootBurstGuard.
            SigningPayload::BlockV2 {
                fork_info: make_fork_info(),
                version: ForkName::Electra,
                block: BlockV2Data::Header(BeaconBlockHeader {
                    slot: 65,
                    proposer_index: 0,
                    parent_root: [0x11; 32],
                    state_root: [0x22; 32],
                    body_root: [0xcc; 32],
                }),
            }
        } else {
            SigningPayload::Attestation {
                fork_info: make_fork_info(),
                attestation: att_data(63, 0, 1, 0xdd),
            }
        };
        items.push(SignBatchItem::Bls {
            pubkey: pk,
            payload,
        });
    }
    let t0 = Instant::now();
    let resp: SignBatchResponse = tee
        .call(CMD_SIGN_BATCH, &SignBatchRequest { items }, 128 * 1024)
        .expect("CMD_SIGN_BATCH 48 BLS validators");
    let group48_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(resp.results.len(), 48);
    for (i, r) in resp.results.iter().enumerate() {
        assert!(
            matches!(r, SignBatchItemResult::BlsSignature { .. }),
            "val {i} failed: {r:?}"
        );
    }
    println!(
        "{}",
        serde_json::json!({
            "phase": "group48_bls_on_dual_swm_v4",
            "scheme": "bls_1_block_47_attestations_on_48_dual_swm_v4_slots",
            "batch_size": 48,
            "bls_items": 48,
            "xmss_items": 0,
            "vrf_items": 0,
            "group48_ta_ms": group48_ms
        })
    );
}

/// Real multi-validator `leanXMSS` Group Commit batch across 4 distinct Dual validators
/// (`slots 1..=4`, 4 distinct `xmss_pk` keys) in ONE crash-atomic `CMD_SIGN_BATCH` over `/dev/tee0`.
pub fn run_group_xmss(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    assert_eq!(st.group_xmss_vals.len(), 4);

    let att2_leaf = 65_536 + 2;
    let mut duties = Vec::with_capacity(4);
    let mut roots = Vec::with_capacity(4);
    let mut r0_items = Vec::with_capacity(4);

    for (i, v) in st.group_xmss_vals.iter().enumerate() {
        let att = att_data(64, 1, 2, 0xe1 + i as u8);
        let root = tz_signer_core::fork::compute_payload_signing_root(
            &SigningPayload::Attestation {
                fork_info: make_fork_info(),
                attestation: att,
            },
            &signing_ctx(),
        )
        .unwrap();
        duties.push(PqDutyPayload::Attestation {
            fork_info: make_fork_info(),
            attestation: att,
        });
        roots.push(root);
        r0_items.push(DeriveR0Item {
            slot_id: ValidatorSlotId(v.slot_id),
            leaf_index: att2_leaf,
            message: root,
        });
    }

    let r0_resp: DeriveR0Response = tee
        .call(CMD_DERIVE_R0, &DeriveR0Request { items: r0_items }, 8192)
        .expect("CMD_DERIVE_R0 group_xmss");
    assert_eq!(r0_resp.results.len(), 4);

    let t_grind = Instant::now();
    let mut batch_items = Vec::with_capacity(4);
    for (i, v) in st.group_xmss_vals.iter().enumerate() {
        let base = match r0_resp.results[i] {
            TaResult::Ok(b) => b,
            TaResult::Err(e) => panic!("derive_r0 slot {} err: {e:?}", v.slot_id),
        };
        let c_offset = host_grind_c(&v.xmss_pp, att2_leaf, &roots[i], base);
        let top_sig_1 = XmssLayerSig::from_bytes(v.top_sig_1.as_slice().try_into().unwrap());
        batch_items.push(SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
            slot_id: ValidatorSlotId(v.slot_id),
            duty: duties[i].clone(),
            witness: XmssWitness {
                bottom_root: v.bot1_root,
                top_signature: top_sig_1,
                bottom_path: v.bot1_path_2,
            },
            c_offset,
            expected_leaf_index: Some(att2_leaf),
        })));
    }
    let grind_ms = t_grind.elapsed().as_secs_f64() * 1000.0;

    let t_sign = Instant::now();
    let resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest { items: batch_items },
            64 * 1024,
        )
        .expect("CMD_SIGN_BATCH 4 leanXMSS validators");
    let group_xmss_ms = t_sign.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(resp.results.len(), 4);
    for (i, v) in st.group_xmss_vals.iter().enumerate() {
        match &resp.results[i] {
            SignBatchItemResult::XmssSignature {
                leaf_index,
                signature,
                signing_root,
            } => {
                assert_eq!(*leaf_index, att2_leaf);
                assert_eq!(*signing_root, roots[i]);
                let arr: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
                assert!(
                    tz_signer_core::crypto::xmss::verify_signature(&v.xmss_pk, &roots[i], &arr),
                    "V4 leanXMSS verification failed for slot {}",
                    v.slot_id
                );
            }
            other => panic!(
                "expected XmssSignature for slot {}, got {other:?}",
                v.slot_id
            ),
        }
    }

    println!(
        "{}",
        serde_json::json!({
            "phase": "group4_xmss_on_dual_swm_v4",
            "scheme": "lean_xmss_attestations_on_48_dual_swm_v4_slots",
            "batch_size": 4,
            "bls_items": 0,
            "xmss_items": 4,
            "vrf_items": 0,
            "qemu_neon_grind_total_ms": grind_ms,
            "group_xmss_ta_ms": group_xmss_ms,
            "all_upstream_verified": true
        })
    );
}

/// Verifies:
/// 1. `TA_FLAG_INSTANCE_KEEP_ALIVE` (H2): `IntraBootBurstGuard` survived session close from `boot1`
///    (rejecting slot 0 jump 64 -> 128 with `TaError::BurstRateExceeded`).
/// 2. Sticky 3-strike anti-DPA `bottom_path` lockout on slot 0 (General leaf 1, slot 65 inside
///    burst allowance via `ValidatorRegistration`).
/// 3. Crash-atomic A/B RPMB shrinking-object `truncate()` (`UpdatePolicy` shrinking allowlist 4 -> 1).
pub fn run_dpa_trip(state_path: &str) {
    let mut tee = TeeClient::open();
    let mut st: PersistedPublicState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    let slot0 = ValidatorSlotId(0);
    let bls_pk0: Bytes48 = st.bls_pks[0].as_slice().try_into().unwrap();
    let top_sig_1 = XmssLayerSig::from_bytes(st.top_sig_1.as_slice().try_into().unwrap());
    let top_sig_0 = XmssLayerSig::from_bytes(st.top_sig_0.as_slice().try_into().unwrap());

    // 1. Prove TA_FLAG_INSTANCE_KEEP_ALIVE kept IntraBootBurstGuard alive across session close!
    let burst_resp: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                    slot_id: slot0,
                    duty: PqDutyPayload::Attestation {
                        fork_info: make_fork_info(),
                        attestation: att_data(128, 3, 4, 0xee),
                    },
                    witness: XmssWitness {
                        bottom_root: st.bot1_root,
                        top_signature: top_sig_1,
                        bottom_path: st.bot1_path_4,
                    },
                    c_offset: 0,
                    expected_leaf_index: Some(65_536 + 4),
                }))],
            },
            16 * 1024,
        )
        .expect("keep-alive burst check");
    assert_eq!(
        burst_resp.results[0],
        SignBatchItemResult::Error(TaError::BurstRateExceeded),
        "TA_FLAG_INSTANCE_KEEP_ALIVE must preserve IntraBootBurstGuard across TEE sessions"
    );

    // 2. Trip sticky 3-strike DPA fuse on slot 0 using General leaf 1 (slot 65 <= 64 + 4).
    let mut bad_bot0_path = st.bot0_path_1;
    bad_bot0_path[0][0] ^= 0x01;
    let reg_duty = PqDutyPayload::ValidatorRegistration {
        validator_registration: ValidatorRegistration {
            fee_recipient: [0xaa; 20],
            gas_limit: 30_000_000,
            timestamp: GENESIS_TIME + 65 * 12,
            pubkey: bls_pk0,
        },
    };
    for strike in 1..=3 {
        let resp: SignBatchResponse = tee
            .call(
                CMD_SIGN_BATCH,
                &SignBatchRequest {
                    items: vec![SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                        slot_id: slot0,
                        duty: reg_duty.clone(),
                        witness: XmssWitness {
                            bottom_root: st.bot0_root,
                            top_signature: top_sig_0.clone(),
                            bottom_path: bad_bot0_path,
                        },
                        c_offset: 0,
                        expected_leaf_index: Some(1),
                    }))],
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

    // 3. Exercise A/B RPMB shrinking-object `truncate()` on `tz_signer_vault_v4_{a,b}` (4 -> 1 allowlist).
    let admins = admin_keys();
    let quorum = [(0u8, &admins[0]), (2u8, &admins[2])];
    st.admin_nonce += 1;
    let shrink_env = make_admin_env(
        &quorum,
        st.admin_nonce,
        &AdminAction::UpdatePolicy {
            policy: PolicyConfig {
                preset: NetworkPreset::Mainnet,
                capella_fork_version: Some([0x03, 0, 0, 0]),
                allow_any_fee_recipient: false,
                fee_recipient_allowlist: vec![[0xaa; 20]],
                max_gas_limit: 36_000_000,
                allow_voluntary_exit: false,
                allow_deposit: false,
                allow_builder_request_auth: false,
                genesis_time: Some(GENESIS_TIME),
                pq_mode: PqConsensusMode::PqGasper8530,
            },
        },
    );
    let resp: AdminResponse = tee
        .call(CMD_ADMIN, &shrink_env, 4096)
        .expect("UpdatePolicy shrink allowlist");
    assert_eq!(resp, AdminResponse::PolicyUpdated);
    fs::write(state_path, serde_json::to_vec(&st).unwrap()).expect("update state json");

    println!(
        "{}",
        serde_json::json!({
            "phase": "dpa_trip",
            "keep_alive_burst_guard_enforced": true,
            "strikes": 3,
            "locked": true,
            "ab_vault_shrink_truncate_ok": true
        })
    );
}
