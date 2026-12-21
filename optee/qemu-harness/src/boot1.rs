use std::fs;
use std::time::Instant;

use tz_signer_core::crypto::{bls, vrf, xmss};
use tz_signer_wire::*;

use crate::tee::{
    admin_keys, export_vrf_tree, export_xmss_tree, heap_path_16, heap_path_32, host_grind_c,
    make_admin_env, make_fork_info, signing_ctx, TeeClient, CHAIN_ID, FORK_VER, GVR, PQ_PSK,
};
use crate::{att_data, PersistedPublicState, WarmedXmssVal, GENESIS_TIME};

fn warm_top_and_bot1(
    tee: &mut TeeClient,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
) -> (Bytes32, Vec<[u8; 16]>, Vec<[u8; 16]>, XmssLayerSig, f64) {
    let (top_heap, top_roots, top_macs, top_max_ms) =
        export_xmss_tree(tee, slot_id, LeafExportKind::Top, pp);
    let xmss_pk = match tee
        .call::<_, FinalizeTreeResponse>(
            CMD_FINALIZE_TREE,
            &FinalizeTreeRequest {
                slot_id,
                kind: FinalizeTreeKind::Top {
                    chunk_roots: Box::new(top_roots),
                    chunk_macs: Box::new(top_macs),
                },
            },
            4096,
        )
        .expect("CMD_FINALIZE_TREE(Top)")
    {
        FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk,
        other => panic!("expected TopFinalized, got {other:?}"),
    };

    let (bot1_heap, bot1_roots, bot1_macs, _) =
        export_xmss_tree(tee, slot_id, LeafExportKind::Bottom { tree_idx: 1 }, pp);
    let top_sig_1 = match tee
        .call::<_, FinalizeTreeResponse>(
            CMD_FINALIZE_TREE,
            &FinalizeTreeRequest {
                slot_id,
                kind: FinalizeTreeKind::Bottom {
                    tree_idx: 1,
                    chunk_roots: Box::new(bot1_roots),
                    chunk_macs: Box::new(bot1_macs),
                    top_path: heap_path_16(&top_heap, 1),
                },
            },
            8192,
        )
        .expect("CMD_FINALIZE_TREE(Bottom 1)")
    {
        FinalizeTreeResponse::BottomSigned {
            bottom_root,
            top_signature,
            ..
        } => {
            assert_eq!(bottom_root, bot1_heap[1]);
            top_signature
        }
        other => panic!("expected BottomSigned, got {other:?}"),
    };
    (xmss_pk, top_heap, bot1_heap, top_sig_1, top_max_ms)
}

pub fn run_boot1(state_path: &str) {
    let mut tee = TeeClient::open();
    let admins = admin_keys();
    let quorum = [(0u8, &admins[0]), (2u8, &admins[2])];

    let init_req = InitRequest {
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
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![[0xaa; 20], [0xbb; 20], [0xcc; 20], [0xdd; 20]],
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: Some(GENESIS_TIME),
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        epoch_lease: EpochLease {
            min_epoch: 0,
            max_epoch: 500,
        },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    };
    let init_resp: InitResponse = tee
        .call(CMD_INIT, &init_req, 4096)
        .expect("CMD_INIT over /dev/tee0");
    assert!(init_resp.has_pq_psk);

    let mut nonce = 0u64;
    let mut bls_pks: Vec<Vec<u8>> = Vec::with_capacity(48);
    let mut xmss_pps: Vec<[u8; 16]> = Vec::with_capacity(48);
    for idx in 0..48usize {
        nonce += 1;
        let env = make_admin_env(
            &quorum,
            nonce,
            &AdminAction::GenerateKey {
                scheme_id: if tz_signer_core::production_pq_enabled() {
                    SCHEME_DUAL_BLS_XMSS
                } else {
                    SCHEME_BLS
                },
                with_vrf: tz_signer_core::production_pq_enabled() && idx == 0,
                inline_finalize_top: false,
            },
        );
        let resp: AdminResponse = tee
            .call(CMD_ADMIN, &env, 16 * 1024)
            .expect("CMD_ADMIN GenerateKey");
        let info = match resp {
            AdminResponse::KeyGenerated(i) => i,
            other => panic!("expected KeyGenerated, got {other:?}"),
        };
        assert_eq!(info.slot_id.0 as usize, idx);
        bls_pks.push(info.bls_pk.unwrap().to_vec());
        if let Some(pp) = info.xmss_public_param {
            xmss_pps.push(pp);
        }
    }
    if !tz_signer_core::production_pq_enabled() {
        let smoke_state = PersistedPublicState {
            admin_nonce: nonce,
            bls_pks,
            xmss_pk: [0; 32],
            xmss_pp: [0; 16],
            vrf_root: [0; 32],
            bot0_root: [0; 16],
            top_sig_0: Vec::new(),
            bot0_path_1: [[0; 16]; 16],
            bot1_root: [0; 16],
            top_sig_1: Vec::new(),
            bot1_path_2: [[0; 16]; 16],
            bot1_path_3: [[0; 16]; 16],
            bot1_path_4: [[0; 16]; 16],
            vrf_path_32: [[0; 32]; 16],
            vrf_path_33: [[0; 32]; 16],
            group_xmss_vals: Vec::new(),
        };
        fs::write(state_path, serde_json::to_vec(&smoke_state).unwrap())
            .expect("write v5 smoke state");
        println!(
            "{{\"phase\":\"v5_bls_only_smoke\",\"validators\":48,\"pq_rejected_by_policy\":true}}"
        );
        return;
    }

    let slot0 = ValidatorSlotId(0);
    let bls_pk0: Bytes48 = bls_pks[0].as_slice().try_into().unwrap();
    let slot0_pp = xmss_pps[0];

    let (xmss_pk, top_heap, bot1_heap, top_sig_1, top_max_ms) =
        warm_top_and_bot1(&mut tee, slot0, &slot0_pp);

    let (bot0_heap, bot0_roots, bot0_macs, bot0_max_ms) = export_xmss_tree(
        &mut tee,
        slot0,
        LeafExportKind::Bottom { tree_idx: 0 },
        &slot0_pp,
    );
    let top_sig_0 = match tee
        .call::<_, FinalizeTreeResponse>(
            CMD_FINALIZE_TREE,
            &FinalizeTreeRequest {
                slot_id: slot0,
                kind: FinalizeTreeKind::Bottom {
                    tree_idx: 0,
                    chunk_roots: Box::new(bot0_roots),
                    chunk_macs: Box::new(bot0_macs),
                    top_path: heap_path_16(&top_heap, 0),
                },
            },
            8192,
        )
        .expect("CMD_FINALIZE_TREE(Bottom 0)")
    {
        FinalizeTreeResponse::BottomSigned {
            bottom_root,
            top_signature,
            ..
        } => {
            assert_eq!(bottom_root, bot0_heap[1]);
            top_signature
        }
        other => panic!("expected BottomSigned, got {other:?}"),
    };

    let (vrf_heap, vrf_roots, vrf_macs, vrf_max_ms) = export_vrf_tree(&mut tee, slot0, 0);
    let vrf_root = match tee
        .call::<_, FinalizeTreeResponse>(
            CMD_FINALIZE_TREE,
            &FinalizeTreeRequest {
                slot_id: slot0,
                kind: FinalizeTreeKind::Vrf {
                    chunk_idx: 0,
                    chunk_roots: Box::new(vrf_roots),
                    chunk_macs: Box::new(vrf_macs),
                },
            },
            4096,
        )
        .expect("CMD_FINALIZE_TREE(Vrf 0)")
    {
        FinalizeTreeResponse::VrfFinalized { vrf_root, .. } => vrf_root,
        other => panic!("expected VrfFinalized, got {other:?}"),
    };
    assert_eq!(vrf_root, vrf_heap[1]);

    let mut group_xmss_vals = Vec::with_capacity(4);
    for sid in 1u16..=4 {
        let pp = xmss_pps[usize::from(sid)];
        let (v_pk, _, v_bot1, v_top_sig_1, _) =
            warm_top_and_bot1(&mut tee, ValidatorSlotId(sid), &pp);
        group_xmss_vals.push(WarmedXmssVal {
            slot_id: sid,
            xmss_pk: v_pk,
            xmss_pp: pp,
            bot1_root: v_bot1[1],
            top_sig_1: v_top_sig_1.to_bytes().to_vec(),
            bot1_path_2: heap_path_16(&v_bot1, 2),
        });
    }

    let pop_digest =
        tz_signer_core::fork::compute_eip8483_pop_digest(&GVR, CHAIN_ID, Some(&bls_pk0), &xmss_pk);
    let r0_pop: DeriveR0Response = tee
        .call(
            CMD_DERIVE_R0,
            &DeriveR0Request {
                items: vec![DeriveR0Item {
                    slot_id: slot0,
                    leaf_index: 0,
                    message: pop_digest,
                }],
            },
            4096,
        )
        .expect("CMD_DERIVE_R0 pop");
    let base_pop = match r0_pop.results[0] {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 pop err: {e:?}"),
    };
    let c_pop = host_grind_c(&slot0_pp, 0, &pop_digest, base_pop);
    nonce += 1;
    let pop_env = make_admin_env(
        &quorum,
        nonce,
        &AdminAction::SignEip8483Pop {
            slot_id: slot0,
            witness: XmssWitness {
                bottom_root: bot0_heap[1],
                top_signature: top_sig_0.clone(),
                bottom_path: heap_path_16(&bot0_heap, 0),
            },
            c_offset: c_pop,
        },
    );
    match tee
        .call::<_, AdminResponse>(CMD_ADMIN, &pop_env, 16 * 1024)
        .expect("SignEip8483Pop")
    {
        AdminResponse::Eip8483PopSigned {
            bls_signature,
            xmss_leaf_index,
            xmss_signature,
            ..
        } => {
            assert_eq!(xmss_leaf_index, 0);
            let bls96: Bytes96 = bls_signature.unwrap().try_into().unwrap();
            assert!(bls::verify_signing_root(&bls_pk0, &pop_digest, &bls96));
            let sig_arr: [u8; XMSS_SIG_LEN] = xmss_signature.try_into().unwrap();
            assert!(xmss::verify_signature(&xmss_pk, &pop_digest, &sig_arr));
        }
        other => panic!("expected Eip8483PopSigned, got {other:?}"),
    }

    let bls_att1 = att_data(63, 0, 1, 0xaa);
    let pq_att2 = att_data(64, 1, 2, 0xbb);
    let pq_att2_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation {
            fork_info: make_fork_info(),
            attestation: pq_att2,
        },
        &signing_ctx(),
    )
    .unwrap();
    let att2_leaf = 65_536 + 2;
    let r0_att2: DeriveR0Response = tee
        .call(
            CMD_DERIVE_R0,
            &DeriveR0Request {
                items: vec![DeriveR0Item {
                    slot_id: slot0,
                    leaf_index: att2_leaf,
                    message: pq_att2_root,
                }],
            },
            4096,
        )
        .expect("CMD_DERIVE_R0 att2");
    let base_att2 = match r0_att2.results[0] {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 att2 err: {e:?}"),
    };
    let t_grind = Instant::now();
    let c_att2 = host_grind_c(&slot0_pp, att2_leaf, &pq_att2_root, base_att2);
    let grind_ms = t_grind.elapsed().as_secs_f64() * 1000.0;

    let bot0_path_1 = heap_path_16(&bot0_heap, 1);
    let bot1_path_2 = heap_path_16(&bot1_heap, 2);
    let bot1_path_3 = heap_path_16(&bot1_heap, 3);
    let bot1_path_4 = heap_path_16(&bot1_heap, 4);
    let vrf_path_32 = heap_path_32(&vrf_heap, 32);
    let vrf_path_33 = heap_path_32(&vrf_heap, 33);

    let t_sign = Instant::now();
    let batch: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![
                    SignBatchItem::Bls {
                        pubkey: bls_pk0,
                        payload: SigningPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: bls_att1,
                        },
                    },
                    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                        slot_id: slot0,
                        duty: PqDutyPayload::Attestation {
                            fork_info: make_fork_info(),
                            attestation: pq_att2,
                        },
                        witness: XmssWitness {
                            bottom_root: bot1_heap[1],
                            top_signature: top_sig_1.clone(),
                            bottom_path: bot1_path_2,
                        },
                        c_offset: c_att2,
                        expected_leaf_index: Some(att2_leaf),
                    })),
                    SignBatchItem::Vrf {
                        slot_id: slot0,
                        fork_info: make_fork_info(),
                        slot: 32,
                        witness: VrfWitness {
                            chunk_idx: 0,
                            path: vrf_path_32,
                        },
                    },
                ],
            },
            64 * 1024,
        )
        .expect("CMD_SIGN_BATCH mixed");
    let sign_ta_ms = t_sign.elapsed().as_secs_f64() * 1000.0;
    assert!(matches!(batch.results[0], SignBatchItemResult::BlsSignature { .. }));
    match &batch.results[1] {
        SignBatchItemResult::XmssSignature {
            leaf_index,
            signature,
            signing_root,
        } => {
            assert_eq!(*leaf_index, att2_leaf);
            assert_eq!(*signing_root, pq_att2_root);
            let arr: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
            assert!(xmss::verify_signature(&xmss_pk, &pq_att2_root, &arr));
        }
        other => panic!("expected XmssSignature, got {other:?}"),
    }
    match batch.results[2] {
        SignBatchItemResult::VrfReveal {
            slot,
            secret,
            output,
        } => {
            assert_eq!(slot, 32);
            let leaf = vrf::vrf_leaf(32, &secret);
            assert!(vrf::verify_vrf_branch(0, 32, leaf, &vrf_path_32, &vrf_root));
            assert_eq!(output, vrf::vrf_output(&GVR, 32, &secret));
        }
        ref other => panic!("expected VrfReveal, got {other:?}"),
    }

    let persisted = PersistedPublicState {
        admin_nonce: nonce,
        bls_pks,
        xmss_pk,
        xmss_pp: slot0_pp,
        vrf_root,
        bot0_root: bot0_heap[1],
        top_sig_0: top_sig_0.to_bytes().to_vec(),
        bot0_path_1,
        bot1_root: bot1_heap[1],
        top_sig_1: top_sig_1.to_bytes().to_vec(),
        bot1_path_2,
        bot1_path_3,
        bot1_path_4,
        vrf_path_32,
        vrf_path_33,
        group_xmss_vals,
    };
    fs::write(state_path, serde_json::to_vec(&persisted).unwrap()).expect("write state json");
    println!(
        "{}",
        serde_json::json!({
            "phase": "boot1",
            "validators": 48,
            "warmed_xmss_validators": 5,
            "top_max_chunk_ms": top_max_ms,
            "bot0_max_chunk_ms": bot0_max_ms,
            "vrf_max_chunk_ms": vrf_max_ms,
            "qemu_neon_grind_ms": grind_ms,
            "mixed_batch_ta_ms": sign_ta_ms,
            "c_att2": c_att2,
            "eip8483_pop_verified": true,
            "mixed_bls_xmss_vrf_verified": true
        })
    );
}
