#![cfg(feature = "legacy-v4-tests")]

//! Zero-Mock V4.1 Post-Quantum & Dual-Mode SMC Adversarial Suite (Part 1: SMC, Quorum,
//! `admin_xmss_last_leaves`, `expected_leaf_index`/`CursorMismatch`, `ValidatorRegistration`,
//! PQ Gasper FFG surround-vote safety, burst guard, and cold-reboot replay protection).

use tz_signer_core::crypto::bls::verify_signing_root;
use tz_signer_core::crypto::vrf;
use tz_signer_core::fork::SigningContext;
use tz_signer_core::SignerEngine;
use tz_signer_tests::{
    ed25519_keypair, grind_least_c_striped, sign_admin_v4, vrf_witness_from_heap,
    warm_top_and_bottom, warm_vrf_chunk, DeterministicTestRng, FileBackedStorage,
    TestMonotonicClock,
};
use tz_signer_wire::*;

const GVR: Root = [0xaa; 32];
const CHAIN_ID: u64 = 1;
const PQ_PSK: Bytes32 = [0x77; 32];
const ALLOWED_FEE: Bytes20 = [0xef; 20];
const GENESIS_TIME: u64 = 1_606_824_023;

fn default_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![ALLOWED_FEE],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: Some(GENESIS_TIME),
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

fn dispatch_ok<T: serde::de::DeserializeOwned, Req: serde::Serialize>(
    engine: &mut SignerEngine<FileBackedStorage, DeterministicTestRng, TestMonotonicClock>,
    cmd_id: u32,
    req: &Req,
) -> T {
    let frame = encode_frame(req).expect("encode req");
    let out = engine.dispatch_command(cmd_id, &frame);
    match decode_frame::<TaResult<T>>(&out).expect("decode resp") {
        TaResult::Ok(v) => v,
        TaResult::Err(e) => panic!("cmd 0x{cmd_id:04x} failed unexpectedly: {e:?}"),
    }
}

fn dispatch_res<T: serde::de::DeserializeOwned, Req: serde::Serialize>(
    engine: &mut SignerEngine<FileBackedStorage, DeterministicTestRng, TestMonotonicClock>,
    cmd_id: u32,
    req: &Req,
) -> Result<T, TaError> {
    let frame = encode_frame(req).expect("encode req");
    let out = engine.dispatch_command(cmd_id, &frame);
    match decode_frame::<TaResult<T>>(&out).expect("decode resp") {
        TaResult::Ok(v) => Ok(v),
        TaResult::Err(e) => Err(e),
    }
}

fn xmss_item(
    slot_id: ValidatorSlotId,
    duty: PqDutyPayload,
    witness: XmssWitness,
    c_offset: u32,
    expected_leaf_index: Option<u32>,
) -> SignBatchItem {
    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
        slot_id,
        duty,
        witness,
        c_offset,
        expected_leaf_index,
    }))
}

#[test]
fn v4_full_smc_dispatch_hybrid_quorum_pq_gasper_surround_and_burst_guards() {
    let (ed0_sk, ed0_pk) = ed25519_keypair([0x10; 32]);
    let (ed1_sk, ed1_pk) = ed25519_keypair([0x11; 32]);
    let (_ed2_sk, ed2_pk) = ed25519_keypair([0x12; 32]);
    let (adm0_xsk, adm0_xpk) = lean_xmss::key_gen(&[0x20; 32]);
    let (adm1_xsk, adm1_xpk) = lean_xmss::key_gen(&[0x21; 32]);

    let adm0 = move |digest: &[u8; 32], leaf| lean_xmss::sign(&adm0_xsk, digest, leaf).to_bytes().to_vec();
    let adm1 = move |digest: &[u8; 32], leaf| lean_xmss::sign(&adm1_xsk, digest, leaf).to_bytes().to_vec();
    let mut storage = FileBackedStorage::new_temp("adv_smc");
    storage.keep_on_drop();
    let dir = storage.dir();
    let mut engine = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x01; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();

    // 1. CMD_INIT via canonical TZV4 frame with 2-of-3 Hybrid Ed25519+leanXMSS admin quorum.
    let init_req = InitRequest {
        genesis_validators_root: GVR,
        genesis_fork_version: [0; 4],
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy {
            threshold: 2,
            signers: vec![
                AdminKey { ed25519_pk: ed0_pk, xmss_pk: Some(adm0_xpk.to_bytes()) },
                AdminKey { ed25519_pk: ed1_pk, xmss_pk: Some(adm1_xpk.to_bytes()) },
                AdminKey { ed25519_pk: ed2_pk, xmss_pk: None },
            ],
        },
        policy: default_policy(),
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100 },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    };
    let _init: InitResponse = dispatch_ok(&mut engine, CMD_INIT, &init_req);
    let st0: StatusResponse = dispatch_ok(&mut engine, CMD_GET_STATUS, &());
    assert_eq!(st0.admin_xmss_last_leaves, vec![None, None, None]);

    // 1-of-3 signature MUST be rejected by 2-of-3 policy!
    let gen_act = AdminAction::GenerateKey {
        scheme_id: SCHEME_DUAL_BLS_XMSS,
        with_vrf: true,
        inline_finalize_top: false,
    };
    let bad_quorum = sign_admin_v4(&[(0, &ed0_sk, Some(&adm0))], &GVR, CHAIN_ID, NetworkClass::Mainnet, 1, &gen_act);
    assert_eq!(
        dispatch_res::<AdminResponse, _>(&mut engine, CMD_ADMIN, &bad_quorum),
        Err(TaError::UnauthorizedAdmin)
    );

    // 2-of-3 Hybrid Ed25519+leanXMSS succeeds and advances admin_xmss_last_leaves for signers 0 & 1.
    let ok_quorum = sign_admin_v4(
        &[(0, &ed0_sk, Some(&adm0)), (1, &ed1_sk, Some(&adm1))],
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        1,
        &gen_act,
    );
    let info = match dispatch_ok::<AdminResponse, _>(&mut engine, CMD_ADMIN, &ok_quorum) {
        AdminResponse::KeyGenerated(i) => i,
        other => panic!("unexpected {other:?}"),
    };
    let st1: StatusResponse = dispatch_ok(&mut engine, CMD_GET_STATUS, &());
    assert_eq!(st1.admin_xmss_last_leaves, vec![Some(1), Some(1), None]);

    let slot_id = info.slot_id;
    let bls_pk = info.bls_pk.unwrap();
    let pp = info.xmss_public_param.unwrap();
    let bounds = LeafRegionBounds::default_regions();

    // Warm Top + Attestation bottom (tree_idx=1) + SlotDuty bottom (tree_idx=16384) + VRF chunk 0.
    let att_tree_idx = (bounds[0].start >> 16) as u16;
    let slot_tree_idx = (bounds[1].start >> 16) as u16;
    let (xmss_pk, top_tree, att_tree) = warm_top_and_bottom(&mut engine, slot_id, &pp, att_tree_idx);
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);
    let slot_tree = {
        let mut leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
        let mut roots = [[0u8; 16]; XMSS_CHUNKS_PER_TREE];
        let mut macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
        for c in 0..XMSS_CHUNKS_PER_TREE {
            let resp: ExportLeavesResponse = dispatch_ok(&mut engine, CMD_EXPORT_PUBLIC_LEAVES, &ExportLeavesRequest {
                slot_id, kind: LeafExportKind::Bottom { tree_idx: slot_tree_idx }, start: (c as u32) * 1024, count: 1024,
            });
            for (i, ch) in resp.leaves_bytes.chunks_exact(16).enumerate() {
                leaves[c * 1024 + i].copy_from_slice(ch);
            }
            roots[c].copy_from_slice(resp.chunk_root.as_ref().unwrap());
            macs[c] = resp.chunk_mac.unwrap();
        }
        let top_sig = match dispatch_ok::<FinalizeTreeResponse, _>(&mut engine, CMD_FINALIZE_TREE, &FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx: slot_tree_idx,
                chunk_roots: Box::new(ChunkRoots16(roots)),
                chunk_macs: Box::new(ChunkDigests32(macs)),
                top_path: top_tree.auth_path(usize::from(slot_tree_idx)),
            },
        }) {
            FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
            other => panic!("unexpected {other:?}"),
        };
        let mut t = tz_signer_tests::FlatXmssTree::build_from_leaves(&pp, 0, slot_tree_idx, &leaves);
        t.top_sig = Some(top_sig);
        t
    };
    let (vrf_root, vrf_heap) = warm_vrf_chunk(&mut engine, slot_id, 0);

    // 2. Same-slot multi-duty Group Commit: Attestation + Block + Sync + VRF + BLS + expected_leaf_index!
    let fi = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0x08, 0, 0, 0], epoch: 0 }, genesis_validators_root: GVR };
    let att_5 = PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 160,
            index: 0,
            beacon_block_root: [0x31; 32],
            source: Checkpoint { epoch: 2, root: [0x32; 32] },
            target: Checkpoint { epoch: 5, root: [0x33; 32] },
        },
    };
    let blk_160 = PqDutyPayload::BlockProposal {
        fork_info: fi,
        header: BeaconBlockHeader { slot: 160, proposer_index: 7, parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32] },
    };
    let sync_160 = PqDutyPayload::SyncCommittee {
        fork_info: fi,
        data: SyncCommitteeMessageData { beacon_block_root: [0x44; 32], slot: 160 },
    };

    let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    let ctx = SigningContext { preset: NetworkPreset::Mainnet, genesis_fork_version: [0; 4], capella_fork_version: Some([0x03, 0, 0, 0]) };
    let m_att = tz_signer_core::fork::map_pq_duty(&GVR, &ctx, &default_policy(), &bounds, Some(&bls_pk), &att_5, 0, bounds[3].start).unwrap();
    let m_blk = tz_signer_core::fork::map_pq_duty(&GVR, &ctx, &default_policy(), &bounds, Some(&bls_pk), &blk_160, 0, bounds[3].start).unwrap();
    let m_syn = tz_signer_core::fork::map_pq_duty(&GVR, &ctx, &default_policy(), &bounds, Some(&bls_pk), &sync_160, 0, bounds[3].start).unwrap();

    // 2a. Mismatched expected_leaf_index MUST return CursorMismatch with 0 DPA strikes and 0 swm writes.
    let swm_pre_cm = engine.storage().swm_commits;
    let cm_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![xmss_item(
            slot_id,
            att_5.clone(),
            att_tree.witness_for((m_att.leaf_index & 0xffff) as usize),
            0,
            Some(m_att.leaf_index + 1),
        )],
    });
    assert_eq!(cm_resp.results[0], SignBatchItemResult::Error(TaError::CursorMismatch));
    assert_eq!(engine.storage().swm_commits, swm_pre_cm, "CursorMismatch must incur 0 DPA strikes / 0 RPMB writes");

    let r0: DeriveR0Response = dispatch_ok(&mut engine, CMD_DERIVE_R0, &DeriveR0Request {
        items: vec![
            DeriveR0Item { slot_id, leaf_index: m_att.leaf_index, message: m_att.signing_root },
            DeriveR0Item { slot_id, leaf_index: m_blk.leaf_index, message: m_blk.signing_root },
            DeriveR0Item { slot_id, leaf_index: m_syn.leaf_index, message: m_syn.signing_root },
        ],
    });
    let base_of = |r: &TaResult<[u8; 16]>| match r { TaResult::Ok(b) => *b, TaResult::Err(e) => panic!("{e:?}") };
    let c_att = grind_least_c_striped(&pp, m_att.leaf_index, &m_att.signing_root, base_of(&r0.results[0]), &pool);
    let c_blk = grind_least_c_striped(&pp, m_blk.leaf_index, &m_blk.signing_root, base_of(&r0.results[1]), &pool);
    let c_syn = grind_least_c_striped(&pp, m_syn.leaf_index, &m_syn.signing_root, base_of(&r0.results[2]), &pool);

    let vault_before = engine.storage().vault_commits;
    let swm_before = engine.storage().swm_commits;
    let batch_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![
            xmss_item(slot_id, att_5.clone(), att_tree.witness_for((m_att.leaf_index & 0xffff) as usize), c_att, Some(m_att.leaf_index)),
            xmss_item(slot_id, blk_160.clone(), slot_tree.witness_for((m_blk.leaf_index & 0xffff) as usize), c_blk, Some(m_blk.leaf_index)),
            xmss_item(slot_id, sync_160, slot_tree.witness_for((m_syn.leaf_index & 0xffff) as usize), c_syn, Some(m_syn.leaf_index)),
            SignBatchItem::Vrf { slot_id, fork_info: fi, slot: 160, witness: vrf_witness_from_heap(0, &vrf_heap, 160) },
            SignBatchItem::Bls { pubkey: bls_pk, payload: SigningPayload::RandaoReveal { fork_info: fi, epoch: 5 } },
        ],
    });
    assert_eq!(engine.storage().vault_commits, vault_before, "CMD_SIGN_BATCH must never write Vault");
    assert_eq!(engine.storage().swm_commits, swm_before + 1, "Group Commit must write swm_v4 exactly once");

    // Cross-verify every returned signature against upstream lean_xmss::verify / blst / VRF Merkle!
    for idx in 0..3 {
        match &batch_resp.results[idx] {
            SignBatchItemResult::XmssSignature { signature, signing_root, .. } => {
                let raw: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
                assert!(lean_xmss::verify(&upstream_pk, signing_root, &lean_xmss::LeanXmssSignature::from_bytes(&raw)));
            }
            other => panic!("item {idx} failed: {other:?}"),
        }
    }
    match &batch_resp.results[3] {
        SignBatchItemResult::VrfReveal { slot, secret, output } => {
            assert_eq!(*slot, 160);
            assert_eq!(*output, vrf::vrf_output(&GVR, 160, secret));
            let leaf = vrf::vrf_leaf(160, secret);
            assert!(vrf::verify_vrf_branch(0, 160, leaf, &vrf_witness_from_heap(0, &vrf_heap, 160).path, &vrf_root));
        }
        other => panic!("vrf failed: {other:?}"),
    }
    match &batch_resp.results[4] {
        SignBatchItemResult::BlsSignature { signature, signing_root } => {
            assert!(verify_signing_root(&bls_pk, signing_root, signature));
        }
        other => panic!("bls failed: {other:?}"),
    }

    // 2b. PQ ValidatorRegistration derives epoch strictly from vr.timestamp + policy.genesis_time (no host epoch).
    let vr_expired = PqDutyPayload::ValidatorRegistration {
        validator_registration: ValidatorRegistration {
            fee_recipient: ALLOWED_FEE,
            gas_limit: 30_000_000,
            timestamp: GENESIS_TIME + 200 * 32 * 12, // epoch 200 > max_epoch 100
            pubkey: bls_pk,
        },
    };
    let vr_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![xmss_item(slot_id, vr_expired, att_tree.witness_for(1), 0, None)],
    });
    assert_eq!(vr_resp.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));

    // 3. PQ Gasper FFG surround-vote across DISTINCT target_epoch (1 -> 6 surrounds 2 -> 5!) MUST BE REJECTED!
    engine.clock().advance_ms(400_000);
    let surround_att = PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 192,
            index: 0,
            beacon_block_root: [0x51; 32],
            source: Checkpoint { epoch: 1, root: [0x52; 32] },
            target: Checkpoint { epoch: 6, root: [0x53; 32] },
        },
    };
    let surround_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![xmss_item(slot_id, surround_att, att_tree.witness_for(6), 0, None)],
    });
    assert_eq!(surround_resp.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));

    // 4. Burst-guard bypass attempt via attestation.slot = 0 with high target.epoch = 50 MUST BE REJECTED!
    let fake_slot_att = PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 0,
            index: 0,
            beacon_block_root: [0x61; 32],
            source: Checkpoint { epoch: 5, root: [0x62; 32] },
            target: Checkpoint { epoch: 50, root: [0x63; 32] },
        },
    };
    let bypass_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![xmss_item(slot_id, fake_slot_att, att_tree.witness_for(50), 0, None)],
    });
    assert!(matches!(
        bypass_resp.results[0],
        SignBatchItemResult::Error(TaError::PolicyViolation | TaError::BurstRateExceeded)
    ));

    // 5. Cold reboot from FileBackedStorage: leaf reuse & VRF re-reveal MUST STILL BE REJECTED!
    drop(engine);
    let mut engine = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir, true),
        DeterministicTestRng::new([0x02; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let replay_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![
            xmss_item(slot_id, blk_160, slot_tree.witness_for((m_blk.leaf_index & 0xffff) as usize), c_blk, Some(m_blk.leaf_index)),
            SignBatchItem::Vrf { slot_id, fork_info: fi, slot: 160, witness: vrf_witness_from_heap(0, &vrf_heap, 160) },
        ],
    });
    assert_eq!(replay_resp.results[0], SignBatchItemResult::Error(TaError::LeafReuseViolation));
    assert_eq!(replay_resp.results[1], SignBatchItemResult::Error(TaError::VrfReplayViolation));
}
