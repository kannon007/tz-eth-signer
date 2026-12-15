//! Zero-Mock V4 Post-Quantum & Dual-Mode Adversarial Security Suite.
//! Verifies Invariants I1–I6, upstream `leanEthereum/leanVM` `lean_xmss::verify()` parity through
//! canonical `TZV4` SMC dispatch, PQ Gasper FFG surround-vote safety, I5 DPA ordering, and power-cut recovery.

use std::time::Instant;

use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_core::crypto::bls::{verify_signing_root, BlsSecretKey};
use tz_signer_core::crypto::vrf;
use tz_signer_core::fork::SigningContext;
use tz_signer_core::{SignerEngine, StorageSlot};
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

fn default_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![ALLOWED_FEE],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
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

#[test]
fn v4_full_smc_dispatch_hybrid_quorum_pq_gasper_surround_and_burst_guards() {
    let (ed0_sk, ed0_pk) = ed25519_keypair([0x10; 32]);
    let (ed1_sk, ed1_pk) = ed25519_keypair([0x11; 32]);
    let (_ed2_sk, ed2_pk) = ed25519_keypair([0x12; 32]);
    let (adm0_xsk, adm0_xpk) = lean_xmss::key_gen(&[0x20; 32]);
    let (adm1_xsk, adm1_xpk) = lean_xmss::key_gen(&[0x21; 32]);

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

    // 1-of-3 signature MUST be rejected by 2-of-3 policy!
    let gen_act = AdminAction::GenerateKey {
        scheme_id: SCHEME_DUAL_BLS_XMSS,
        with_vrf: true,
        inline_finalize_top: false,
    };
    let bad_quorum = sign_admin_v4(&[(0, &ed0_sk, Some(&adm0_xsk))], &GVR, CHAIN_ID, NetworkClass::Mainnet, 1, &gen_act);
    assert_eq!(
        dispatch_res::<AdminResponse, _>(&mut engine, CMD_ADMIN, &bad_quorum),
        Err(TaError::UnauthorizedAdmin)
    );

    // 2-of-3 Hybrid Ed25519+leanXMSS succeeds.
    let ok_quorum = sign_admin_v4(
        &[(0, &ed0_sk, Some(&adm0_xsk)), (1, &ed1_sk, Some(&adm1_xsk))],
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
    let slot_id = info.slot_id;
    let bls_pk = info.bls_pk.unwrap();
    let pp = info.xmss_public_param.unwrap();
    let bounds = LeafRegionBounds::default_regions();

    // Warm Top + Attestation bottom tree (tree_idx=1) + SlotDuty bottom tree (tree_idx=16384) + VRF chunk 0.
    let att_tree_idx = (bounds[0].start >> 16) as u16;
    let slot_tree_idx = (bounds[1].start >> 16) as u16;
    let (xmss_pk, top_tree, att_tree) = warm_top_and_bottom(&mut engine, slot_id, &pp, att_tree_idx);
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);
    let (_, slot_tree) = {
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
        (slot_tree_idx, t)
    };
    let (vrf_root, vrf_heap) = warm_vrf_chunk(&mut engine, slot_id, 0);

    // 2. Same-slot multi-duty Group Commit: Attestation(src=2, tgt=5, slot=160) + Block(slot=160) + Sync(slot=160) + VRF(slot=160) + BLS!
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
            SignBatchItem::Xmss { slot_id, duty: att_5.clone(), witness: att_tree.witness_for((m_att.leaf_index & 0xffff) as usize), c_offset: c_att },
            SignBatchItem::Xmss { slot_id, duty: blk_160.clone(), witness: slot_tree.witness_for((m_blk.leaf_index & 0xffff) as usize), c_offset: c_blk },
            SignBatchItem::Xmss { slot_id, duty: sync_160, witness: slot_tree.witness_for((m_syn.leaf_index & 0xffff) as usize), c_offset: c_syn },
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

    // 3. PQ Gasper FFG surround-vote across DISTINCT target_epoch (1 -> 6 surrounds 2 -> 5!) MUST BE REJECTED!
    engine.clock().advance_ms(400_000); // allow slot advancement past burst guard
    let surround_att = PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 192, // epoch 6
            index: 0,
            beacon_block_root: [0x51; 32],
            source: Checkpoint { epoch: 1, root: [0x52; 32] },
            target: Checkpoint { epoch: 6, root: [0x53; 32] },
        },
    };
    let surround_resp: SignBatchResponse = dispatch_ok(&mut engine, CMD_SIGN_BATCH, &SignBatchRequest {
        items: vec![SignBatchItem::Xmss {
            slot_id,
            duty: surround_att,
            witness: att_tree.witness_for(6),
            c_offset: 0,
        }],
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
        items: vec![SignBatchItem::Xmss {
            slot_id,
            duty: fake_slot_att,
            witness: att_tree.witness_for(50),
            c_offset: 0,
        }],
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
            SignBatchItem::Xmss { slot_id, duty: blk_160, witness: slot_tree.witness_for((m_blk.leaf_index & 0xffff) as usize), c_offset: c_blk },
            SignBatchItem::Vrf { slot_id, fork_info: fi, slot: 160, witness: vrf_witness_from_heap(0, &vrf_heap, 160) },
        ],
    });
    assert_eq!(replay_resp.results[0], SignBatchItemResult::Error(TaError::LeafReuseViolation));
    assert_eq!(replay_resp.results[1], SignBatchItemResult::Error(TaError::VrfReplayViolation));
}

#[test]
fn v4_i5_dpa_ordering_3_strike_lockout_and_crash_recovery_import_hardening() {
    let (ed_sk, ed_pk) = ed25519_keypair([0x30; 32]);
    let mut storage = FileBackedStorage::new_temp("adv_dpa_crash");
    storage.keep_on_drop();
    let dir = storage.dir();
    let mut engine = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x31; 32]),
        TestMonotonicClock::new(10_000),
    )
    .unwrap();

    let init = engine
        .handle_init(&InitRequest {
            genesis_validators_root: GVR,
            genesis_fork_version: [0; 4],
            chain_id: CHAIN_ID,
            network_class: NetworkClass::Mainnet,
            admin_policy: AdminPolicy { threshold: 1, signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: None }] },
            policy: default_policy(),
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100 },
            region_bounds: LeafRegionBounds::default_regions(),
            pq_psk: Some(PQ_PSK),
        })
        .unwrap();

    // 1. Power-cut during CMD_ADMIN(GenerateKey): fail Vault write AFTER sdir+swm wrote -> open() MUST recover cleanly!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    let env_gen = sign_admin_v4(
        &[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 1,
        &AdminAction::GenerateKey { scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false },
    );
    assert_eq!(engine.handle_admin(&env_gen), Err(TaError::StorageError));
    drop(engine);

    let mut engine = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir.clone(), false),
        DeterministicTestRng::new([0x32; 32]),
        TestMonotonicClock::new(20_000),
    )
    .expect("power-cut between sdir/swm and vault during GenerateKey must NOT brick SignerEngine::open");
    assert_eq!(engine.handle_get_status().unwrap().slot_count, 0);

    // 2. Generate live dual validator (slot 0) and warm Attestation tree.
    let info = match engine.handle_admin(&env_gen).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        other => panic!("{other:?}"),
    };
    let slot_id = info.slot_id;
    let bls_pk = info.bls_pk.unwrap();
    let pp = info.xmss_public_param.unwrap();
    let bounds = LeafRegionBounds::default_regions();
    let att_tree_idx = (bounds[0].start >> 16) as u16;
    let (_xmss_pk, _top_tree, att_tree) = warm_top_and_bottom(&mut engine, slot_id, &pp, att_tree_idx);

    let fi = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0x08, 0, 0, 0], epoch: 0 }, genesis_validators_root: GVR };
    let att_1 = PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: 32,
            index: 0,
            beacon_block_root: [0x99; 32],
            source: Checkpoint { epoch: 0, root: [0x98; 32] },
            target: Checkpoint { epoch: 1, root: [0x97; 32] },
        },
    };

    // 3. Invariant I5: bad top_sig -> 0 RPMB writes, 0 strikes!
    let mut bad_top = att_tree.witness_for(1);
    bad_top.top_signature.randomizer[0] ^= 0xff;
    let swm_pre = engine.storage().swm_commits;
    let r = engine.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss { slot_id, duty: att_1.clone(), witness: bad_top, c_offset: C_OFFSET_TA_FALLBACK }],
    }).unwrap();
    assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
    assert_eq!(engine.storage().swm_commits, swm_pre, "bad top_sig must perform 0 RPMB writes");

    // 4. Invariant I5: bad bottom_path WITH c_offset == u32::MAX must fail FAST (before 1M-Keccak least_trial) & persist 3 strikes!
    let mut bad_bot = att_tree.witness_for(1);
    bad_bot.bottom_path[0][0] ^= 0x01;
    for strike in 1..=3 {
        let t0 = Instant::now();
        let r = engine.handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Xmss { slot_id, duty: att_1.clone(), witness: bad_bot.clone(), c_offset: C_OFFSET_TA_FALLBACK }],
        }).unwrap();
        assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
        assert!(t0.elapsed().as_millis() < 250, "strike {strike}: bad bottom_path must reject BEFORE in-TA least_trial!");
    }

    // Lockout MUST survive cold restart!
    drop(engine);
    let mut engine = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir.clone(), false),
        DeterministicTestRng::new([0x33; 32]),
        TestMonotonicClock::new(30_000),
    )
    .unwrap();
    let locked_resp = engine.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss { slot_id, duty: att_1.clone(), witness: att_tree.witness_for(1), c_offset: 0 }],
    }).unwrap();
    assert_eq!(locked_resp.results[0], SignBatchItemResult::Error(TaError::ValidatorLockedDpa));

    // M-of-N ResetDpaLockout unlocks slot & leaf 1 was NEVER burned -> still signs!
    let env_reset = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 2, &AdminAction::ResetDpaLockout { slot_id });
    engine.handle_admin(&env_reset).unwrap();

    // Fault-injected swm_v4 write failure releases ZERO signatures!
    engine.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    assert_eq!(
        engine.handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Xmss { slot_id, duty: att_1.clone(), witness: att_tree.witness_for(1), c_offset: C_OFFSET_TA_FALLBACK }],
        }),
        Err(TaError::StorageError)
    );

    // 5. ImportEncryptedKeys with fake xmss_pk & fake vrf_root MUST NOT trust unverified roots!
    let fake_secret = KeyImportSecret {
        bls_sk: Some(*BlsSecretKey::key_gen(&[0xab; 32]).unwrap().as_secret_bytes()),
        xmss_seed: Some([0xbc; 32]),
        xmss_pk: Some([0xde; 32]), // bogus root!
        vrf_seed: Some([0xcd; 32]),
        vrf_root: Some([0xfe; 32]), // bogus vrf_root!
        vrf_chunk_idx: 0,
    };
    let pt = postcard::to_allocvec(&fake_secret).unwrap();
    let (eph_pk, ct) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x71; 32], &init.import_x25519_pk, &PQ_PSK, &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, 3).unwrap();
    let env_imp = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 3, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct }],
    });
    match engine.handle_admin(&env_imp).unwrap() {
        AdminResponse::KeysImported(v) => {
            assert_eq!(v[0].xmss_pk, None, "import must never trust caller-supplied xmss_pk without TA finalization");
            assert_eq!(v[0].vrf_roots, [None, None], "import must never trust caller-supplied vrf_root");
        }
        other => panic!("{other:?}"),
    }

    // 6. DisableKey tombstones slot 0 -> re-importing same BLS key MUST FAIL (never un-tombstone disabled live key)!
    let env_dis = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 4, &AdminAction::DisableKey { slot_id });
    engine.handle_admin(&env_dis).unwrap();
    // Attempt to re-import slot 1's key after disabling slot 1 (we know slot 1's bls_sk!).
    let env_dis1 = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 5, &AdminAction::DisableKey { slot_id: ValidatorSlotId(1) });
    engine.handle_admin(&env_dis1).unwrap();
    let (eph_pk2, ct2) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x72; 32], &init.import_x25519_pk, &PQ_PSK, &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, 6).unwrap();
    let env_reimp = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 6, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk2, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct2 }],
    });
    assert_eq!(engine.handle_admin(&env_reimp), Err(TaError::PolicyViolation));

    // Verify Testnet AAD isolation on encrypted import (Invariant I4).
    let (eph_t, ct_t) = encrypt_pq_envelope(IMPORT_KEY_DOMAIN_PREFIX, &[0x73; 32], &init.import_x25519_pk, &PQ_PSK, &pt, &GVR, CHAIN_ID, NetworkClass::Testnet, 6).unwrap();
    let env_t = sign_admin_v4(&[(0, &ed_sk, None)], &GVR, CHAIN_ID, NetworkClass::Mainnet, 6, &AdminAction::ImportEncryptedKeys {
        bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_t, scheme_id: SCHEME_BLS, ciphertext: ct_t }],
    });
    assert_eq!(engine.handle_admin(&env_t), Err(TaError::CryptoError));
    let _ = bls_pk;
    let _ = std::fs::remove_dir_all(&dir);
}
