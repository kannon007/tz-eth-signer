#![cfg(feature = "legacy-v4-tests")]

//! V4.1 Zero-Mock Security Regression Tests: Crypto, DPA Fuse, Admin XMSS Monotonicity, Cursor Skew (C1, C3, C5, C6, M13, L14).

mod common;
#[path = "common/trees.rs"]
mod trees;

use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use trees::*;
use tz_signer_core::crypto::{admin_auth, bls, keccak_sponge, xmss};
use tz_signer_core::fork::ssz_root::{
    hash_tree_root_execution_payload_gloas, hash_tree_root_execution_requests_gloas, SszError,
};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

fn warm_xmss_slot(
    eng: &mut TestEngine,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
    tree_idx: u16,
) -> (Bytes32, Vec<[u8; 16]>, XmssLayerSig) {
    let (th, tr, tm) = export_xmss_tree(eng, slot_id, LeafExportKind::Top, pp);
    let xmss_pk = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Top { chunk_roots: Box::new(tr), chunk_macs: Box::new(tm) },
        })
        .unwrap()
    {
        FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk,
        _ => panic!("expected TopFinalized"),
    };
    let (bh, br, bm) = export_xmss_tree(eng, slot_id, LeafExportKind::Bottom { tree_idx }, pp);
    let top_sig = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx,
                chunk_roots: Box::new(br),
                chunk_macs: Box::new(bm),
                top_path: heap_path_16(&th, usize::from(tree_idx)),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
        _ => panic!("expected BottomSigned"),
    };
    (xmss_pk, bh, top_sig)
}

#[test]
fn c1_duplicate_xmss_seed_rejected_across_pure_and_dual_imports() {
    let ed_sk = SigningKey::from_bytes(&[0x11; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let status = eng.handle_get_status().unwrap();
    let shared_xmss_seed = [0xaa; 32];

    // 1. Import pure XMSS key with shared_xmss_seed -> OK.
    let s1 = KeyImportSecret {
        bls_sk: None, xmss_seed: Some(shared_xmss_seed), xmss_pk: None,
        vrf_seed: None, vrf_root: None, vrf_chunk_idx: 0,
    };
    let (e1, c1) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x21; 32], &status.import_x25519_pk, &PQ_PSK,
        &postcard::to_allocvec(&s1).unwrap(), &GVR, CHAIN_ID, NetworkClass::Mainnet, 1,
    ).unwrap();
    eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::ImportEncryptedKeys {
            bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: e1, scheme_id: SCHEME_LEAN_XMSS, ciphertext: c1 }],
        },
    )).unwrap();

    // 2. Re-importing same xmss_seed as pure XMSS OR Dual with a distinct BLS key MUST fail (C1)!
    let bls_sk = bls::BlsSecretKey::key_gen(&[0x33; 32]).unwrap();
    let s2 = KeyImportSecret {
        bls_sk: Some(*bls_sk.as_secret_bytes()), xmss_seed: Some(shared_xmss_seed), xmss_pk: None,
        vrf_seed: None, vrf_root: None, vrf_chunk_idx: 0,
    };
    let (e2, c2) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x22; 32], &status.import_x25519_pk, &PQ_PSK,
        &postcard::to_allocvec(&s2).unwrap(), &GVR, CHAIN_ID, NetworkClass::Mainnet, 2,
    ).unwrap();
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, 2, NetworkClass::Mainnet,
            &AdminAction::ImportEncryptedKeys {
                bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: e2, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: c2 }],
            },
        )),
        Err(TaError::PolicyViolation)
    );

    // 3. Same xmss_seed duplicated inside ONE multi-bundle ImportEncryptedKeys MUST also fail atomically!
    let s3 = KeyImportSecret {
        bls_sk: None, xmss_seed: Some([0xbb; 32]), xmss_pk: None,
        vrf_seed: None, vrf_root: None, vrf_chunk_idx: 0,
    };
    let pt3 = postcard::to_allocvec(&s3).unwrap();
    let (e3a, c3a) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x23; 32], &status.import_x25519_pk, &PQ_PSK,
        &pt3, &GVR, CHAIN_ID, NetworkClass::Mainnet, 2,
    ).unwrap();
    let (e3b, c3b) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x24; 32], &status.import_x25519_pk, &PQ_PSK,
        &pt3, &GVR, CHAIN_ID, NetworkClass::Mainnet, 2,
    ).unwrap();
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, 2, NetworkClass::Mainnet,
            &AdminAction::ImportEncryptedKeys {
                bundles: vec![
                    EncryptedKeyBundle { ephemeral_x25519_pk: e3a, scheme_id: SCHEME_LEAN_XMSS, ciphertext: c3a },
                    EncryptedKeyBundle { ephemeral_x25519_pk: e3b, scheme_id: SCHEME_LEAN_XMSS, ciphertext: c3b },
                ],
            },
        )),
        Err(TaError::PolicyViolation)
    );
    assert_eq!(eng.handle_get_pubkeys().unwrap().validators.len(), 1);
}

#[test]
fn c3_chunk_mac_subkey_dpa_strikes_vrf_export_lease_and_r0_cap() {
    // 1. Verify chunk_mac uses derived subkey (NOT raw seed hashed directly with TZ-CHUNK-MAC-V4).
    let seed = [0x44u8; 32];
    let root16 = [0x55u8; 16];
    let mac = xmss::compute_chunk_mac(&seed, &GVR, 0, xmss::CHUNK_KIND_TOP, 0, 0, &root16);
    let mut legacy = keccak_sponge::Keccak256::new();
    legacy.update(b"TZ-CHUNK-MAC-V4").update(&seed).update(&GVR)
        .update(&0u16.to_le_bytes()).update(&[xmss::CHUNK_KIND_TOP])
        .update(&0u64.to_le_bytes()).update(&0u32.to_le_bytes())
        .update(&[16u8]).update(&root16);
    assert_ne!(mac, legacy.finalize(), "chunk_mac MUST use derived subkey, not raw seed");

    let ed_sk = SigningKey::from_bytes(&[0x12; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 10, max_epoch: 500 });
    let info = match eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: true, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let slot_id = info.slot_id;
    let pp = info.xmss_public_param.unwrap();

    // 2. CMD_EXPORT_PUBLIC_LEAVES(Vrf) MUST reject chunks outside EpochLease [10..500] (only chunk 0 intersects!).
    assert_eq!(
        eng.handle_export_public_leaves(&ExportLeavesRequest {
            slot_id, kind: LeafExportKind::Vrf { chunk_idx: 2 }, start: 0, count: 1024,
        }),
        Err(TaError::LeaseViolation)
    );

    // 3. Bad verify_64_macs in FinalizeTreeKind::Top trips sticky RPMB DPA strike (3x -> ValidatorLockedDpa)!
    let bad_roots = Box::new(ChunkRoots16([[0x11; 16]; 64]));
    let bad_macs = Box::new(ChunkDigests32([[0x22; 32]; 64]));
    for _ in 0..3 {
        assert_eq!(
            eng.handle_finalize_tree(&FinalizeTreeRequest {
                slot_id,
                kind: FinalizeTreeKind::Top { chunk_roots: bad_roots.clone(), chunk_macs: bad_macs.clone() },
            }),
            Err(TaError::InvalidWitness)
        );
    }
    assert!(eng.handle_get_pubkeys().unwrap().validators[0].dpa_locked);
    eng.handle_admin(&make_admin_env(&ed_sk, 2, NetworkClass::Mainnet, &AdminAction::ResetDpaLockout { slot_id })).unwrap();

    // Warm valid Top + Bottom(1) (Attestation region).
    let (_, bot1_heap, top_sig_1) = warm_xmss_slot(&mut eng, slot_id, &pp, 1);

    // 4. CMD_DERIVE_R0 bounds: out-of-lease epoch (epoch 5 < min 10, epoch 600 > max 500) -> LeaseViolation;
    //    non-current General/BuilderBid cursor -> LeaseViolation; >4 calls on same leaf -> BurstRateExceeded!
    let r0_oob = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![
            DeriveR0Item { slot_id, leaf_index: 65_536 + 5, message: [1; 32] },
            DeriveR0Item { slot_id, leaf_index: 65_536 + 600, message: [2; 32] },
            DeriveR0Item { slot_id, leaf_index: 10, message: [3; 32] }, // General future leaf > gen_next+1
        ],
    }).unwrap();
    assert_eq!(r0_oob.results[0], TaResult::Err(TaError::LeaseViolation));
    assert_eq!(r0_oob.results[1], TaResult::Err(TaError::LeaseViolation));
    assert_eq!(r0_oob.results[2], TaResult::Err(TaError::LeaseViolation));

    let att10_leaf = 65_536 + 10;
    let mut last_r0 = [0u8; 16];
    for i in 0..4u8 {
        let r = eng.handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id, leaf_index: att10_leaf, message: [i; 32] }],
        }).unwrap();
        match r.results[0] {
            TaResult::Ok(b) => last_r0 = b,
            TaResult::Err(e) => panic!("call {i} should succeed: {e:?}"),
        }
    }
    let r5 = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id, leaf_index: att10_leaf, message: [9; 32] }],
    }).unwrap();
    assert_eq!(r5.results[0], TaResult::Err(TaError::BurstRateExceeded));

    // 5. Invalid c_offset AFTER valid top_sig + valid bottom_path MUST trip sticky RPMB DPA strike (3x -> locked)!
    let att10 = AttestationData {
        slot: 10 * 32, index: 0, beacon_block_root: [0x77; 32],
        source: Checkpoint { epoch: 9, root: [0x11; 32] },
        target: Checkpoint { epoch: 10, root: [0x22; 32] },
    };
    let good_w = XmssWitness { bottom_root: bot1_heap[1], top_signature: top_sig_1, bottom_path: heap_path_16(&bot1_heap, 10) };
    // Compute a valid c_offset for a different message, then pass an invalid c_offset for att10.
    let _valid_other = host_grind_c(&pp, att10_leaf, &[3u8; 32], last_r0);
    let bad_c = 0u32;
    for strike in 1..=3 {
        let resp = eng.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_batch_item(
                slot_id, PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att10 },
                good_w.clone(), bad_c, Some(att10_leaf),
            )],
        }).unwrap();
        assert_eq!(resp.results[0], SignBatchItemResult::Error(TaError::InvalidWitness), "bad c_offset strike {strike}");
    }
    assert!(eng.handle_get_pubkeys().unwrap().validators[0].dpa_locked);
}

#[test]
fn c5_decoupled_admin_xmss_leaves_rotation_and_m13_replay_guard() {
    let ed0 = SigningKey::from_bytes(&[0x51; 32]);
    let (xsk0, xpk0) = lean_xmss::key_gen(&[0x61; 32]);
    let ed1 = SigningKey::from_bytes(&[0x52; 32]);
    let (xsk1, xpk1) = lean_xmss::key_gen(&[0x62; 32]);

    let sign_hybrid = |ed: &SigningKey, xsk: &lean_xmss::LeanXmssExpandedSecretKey, idx: u8, nonce: u64, leaf: u32, act: &AdminAction| {
        let raw_action = postcard::to_allocvec(act).unwrap();
        let digest = admin_auth::compute_admin_signing_digest(&GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw_action);
        AdminCommandEnvelope {
            nonce,
            raw_action,
            signatures: vec![AdminSignature {
                signer_index: idx,
                ed25519_sig: ed.sign(&digest).to_bytes(),
                xmss_sig: Some(lean_xmss::sign(xsk, &digest, leaf).to_bytes().to_vec()),
            }],
        }
    };

    let mut eng = SignerEngine::open(
        MemoryStorage::new(), DeterministicTestRng::new([0x43; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    eng.handle_init(&InitRequest {
        genesis_validators_root: GVR, genesis_fork_version: FORK_VER, chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy {
            threshold: 1,
            signers: vec![AdminKey { ed25519_pk: ed0.verifying_key().to_bytes(), xmss_pk: Some(xpk0.to_bytes()) }],
        },
        policy: default_policy(),
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    }).unwrap();
    assert_eq!(eng.handle_get_status().unwrap().admin_xmss_last_leaves, vec![None]);

    // First attempt at nonce=1, leaf=0 FAILS (invalid lease min > max) -> admin_nonce stays 0, last_leaves stays [None].
    let bad_lease = AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 100, max_epoch: 50 } };
    assert_eq!(eng.handle_admin(&sign_hybrid(&ed0, &xsk0, 0, 1, 0, &bad_lease)), Err(TaError::LeaseViolation));

    // Retrying at SAME admin_nonce=1 with DECOUPLED higher leaf=5 SUCCEEDS (never reuses WOTS+C leaf 0)!
    let gen_act = AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false };
    let info = match eng.handle_admin(&sign_hybrid(&ed0, &xsk0, 0, 1, 5, &gen_act)).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    assert_eq!(eng.handle_get_status().unwrap().admin_xmss_last_leaves, vec![Some(5)]);

    // Reusing leaf <= 5 at nonce=2 MUST fail UnauthorizedAdmin!
    let ok_lease = AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 0, max_epoch: 600 } };
    assert_eq!(eng.handle_admin(&sign_hybrid(&ed0, &xsk0, 0, 2, 5, &ok_lease)), Err(TaError::UnauthorizedAdmin));
    assert_eq!(eng.handle_admin(&sign_hybrid(&ed0, &xsk0, 0, 2, 4, &ok_lease)), Err(TaError::UnauthorizedAdmin));

    // RotateAdminSet carrying over signer 0 (moved to index 1) + adding signer 1 (index 0) at nonce=2, leaf=6:
    let rot_act = AdminAction::RotateAdminSet {
        new_policy: AdminPolicy {
            threshold: 1,
            signers: vec![
                AdminKey { ed25519_pk: ed1.verifying_key().to_bytes(), xmss_pk: Some(xpk1.to_bytes()) },
                AdminKey { ed25519_pk: ed0.verifying_key().to_bytes(), xmss_pk: Some(xpk0.to_bytes()) },
            ],
        },
    };
    eng.handle_admin(&sign_hybrid(&ed0, &xsk0, 0, 2, 6, &rot_act)).unwrap();
    // Carried-over xpk0 retains leaf floor 6; brand-new xpk1 starts at None!
    assert_eq!(eng.handle_get_status().unwrap().admin_xmss_last_leaves, vec![None, Some(6)]);
    assert_eq!(eng.handle_admin(&sign_hybrid(&ed0, &xsk0, 1, 3, 6, &ok_lease)), Err(TaError::UnauthorizedAdmin));

    // M13: Failed SignEip8483Pop bottom_path commits BOTH DPA strike AND admin_nonce=3 + admin_xmss_last_leaves!
    let pp = info.xmss_public_param.unwrap();
    let (_, bot0_heap, top_sig_0) = warm_xmss_slot(&mut eng, info.slot_id, &pp, 0);
    let mut bad_pop_w = XmssWitness { bottom_root: bot0_heap[1], top_signature: top_sig_0, bottom_path: heap_path_16(&bot0_heap, 0) };
    bad_pop_w.bottom_path[0][0] ^= 0xff;
    let bad_pop_env = sign_hybrid(
        &ed1, &xsk1, 0, 3, 0,
        &AdminAction::SignEip8483Pop { slot_id: info.slot_id, witness: bad_pop_w, c_offset: C_OFFSET_TA_FALLBACK },
    );
    assert_eq!(eng.handle_admin(&bad_pop_env), Err(TaError::InvalidWitness));
    assert_eq!(eng.handle_get_status().unwrap().admin_nonce, 3);
    assert_eq!(eng.handle_get_status().unwrap().admin_xmss_last_leaves, vec![Some(0), Some(6)]);
    // Replaying the exact same bad admin envelope MUST fail with InvalidAdminNonce (cannot trip strike 2/3)!
    assert_eq!(eng.handle_admin(&bad_pop_env), Err(TaError::InvalidAdminNonce));
}

#[test]
fn c6_cursor_mismatch_zero_dpa_strikes_and_l14_ephemeral_and_gloas_bounds() {
    let ed_sk = SigningKey::from_bytes(&[0x15; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let status = eng.handle_get_status().unwrap();
    let info = match eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let slot_id = info.slot_id;
    let pp = info.xmss_public_param.unwrap();
    let bid_tree = (LeafRegionBounds::default_regions()[3].start >> 16) as u16;
    let (_, bot_bid_heap, top_sig_bid) = warm_xmss_slot(&mut eng, slot_id, &pp, bid_tree);

    let bid_duty = PqDutyPayload::BuilderBid {
        fork_info: make_fork_info(GVR),
        version: ForkName::Gloas,
        data: Box::new(ExecutionPayloadBidGloas {
            parent_block_hash: [0; 32], parent_block_root: [0; 32], block_hash: [1; 32], prev_randao: [0; 32],
            fee_recipient: [0xaa; 20], gas_limit: 30_000_000, builder_index: 1, slot: 32,
            value: 1, execution_payment: 1, blob_kzg_commitments: vec![], execution_requests_root: [0; 32],
        }),
    };
    // Stale expected_leaf_index (cursor skewed!) returns CursorMismatch with 0 RPMB writes & 0 DPA strikes!
    let mut dummy_w = XmssWitness { bottom_root: bot_bid_heap[1], top_signature: top_sig_bid, bottom_path: heap_path_16(&bot_bid_heap, 0) };
    dummy_w.bottom_path[0][0] ^= 0xff;
    let swm_pre = eng.storage().swm_commits;
    let stale_leaf = LeafRegionBounds::default_regions()[3].start + 1;
    for _ in 0..5 {
        let r = eng.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_batch_item(slot_id, bid_duty.clone(), dummy_w.clone(), 0, Some(stale_leaf))],
        }).unwrap();
        assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::CursorMismatch));
    }
    assert_eq!(eng.storage().swm_commits, swm_pre);
    assert!(!eng.handle_get_pubkeys().unwrap().validators[0].dpa_locked);

    // L14a: Duplicate ephemeral_x25519_pk across bundles in ImportEncryptedKeys MUST fail!
    let s1 = KeyImportSecret { bls_sk: None, xmss_seed: Some([0x81; 32]), xmss_pk: None, vrf_seed: None, vrf_root: None, vrf_chunk_idx: 0 };
    let s2 = KeyImportSecret { bls_sk: None, xmss_seed: Some([0x82; 32]), xmss_pk: None, vrf_seed: None, vrf_root: None, vrf_chunk_idx: 0 };
    let (eph_dup, ct1) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x99; 32], &status.import_x25519_pk, &PQ_PSK,
        &postcard::to_allocvec(&s1).unwrap(), &GVR, CHAIN_ID, NetworkClass::Mainnet, 2,
    ).unwrap();
    let (_, ct2) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x99; 32], &status.import_x25519_pk, &PQ_PSK,
        &postcard::to_allocvec(&s2).unwrap(), &GVR, CHAIN_ID, NetworkClass::Mainnet, 2,
    ).unwrap();
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, 2, NetworkClass::Mainnet,
            &AdminAction::ImportEncryptedKeys {
                bundles: vec![
                    EncryptedKeyBundle { ephemeral_x25519_pk: eph_dup, scheme_id: SCHEME_LEAN_XMSS, ciphertext: ct1 },
                    EncryptedKeyBundle { ephemeral_x25519_pk: eph_dup, scheme_id: SCHEME_LEAN_XMSS, ciphertext: ct2 },
                ],
            },
        )),
        Err(TaError::CryptoError)
    );

    // L14b: ssz_root/gloas.rs enforces MAX_WIRE_TRANSACTIONS_PER_PAYLOAD & MAX_DEPOSIT_REQUESTS_PER_PAYLOAD!
    let bad_pl = ExecutionPayloadGloas {
        parent_hash: [0; 32], fee_recipient: [0; 20], state_root: [0; 32], receipts_root: [0; 32],
        logs_bloom: [0; 256], prev_randao: [0; 32], block_number: 1, gas_limit: 1, gas_used: 0,
        timestamp: 1, extra_data: vec![], base_fee_per_gas: [0; 32], block_hash: [0; 32],
        transactions: vec![vec![]; MAX_WIRE_TRANSACTIONS_PER_PAYLOAD + 1],
        withdrawals: vec![], blob_gas_used: 0, excess_blob_gas: 0, block_access_list: vec![], slot_number: 1,
    };
    assert_eq!(hash_tree_root_execution_payload_gloas(&bad_pl), Err(SszError::LimitExceeded));

    let bad_reqs = ExecutionRequestsGloas {
        deposits: vec![
            DepositRequest { pubkey: [0; 48], withdrawal_credentials: [0; 32], amount: 1, signature: [0; 96], index: 0 };
            MAX_DEPOSIT_REQUESTS_PER_PAYLOAD + 1
        ],
        withdrawals: vec![], consolidations: vec![], builder_deposits: vec![], builder_exits: vec![],
    };
    assert_eq!(hash_tree_root_execution_requests_gloas(&bad_reqs), Err(SszError::LimitExceeded));
}
