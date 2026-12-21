#![cfg(feature = "legacy-v4-tests")]

//! Stage 2 Full Engine Lifecycle, Group Commit, Anti-DPA, 84B swm_v4 Codec, and Disjoint Proptest.

mod common;
#[path = "common/trees.rs"]
mod trees;
#[path = "common/vrf_trees.rs"]
mod vrf_trees;

use common::*;
use trees::*;
use vrf_trees::*;
use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use tz_signer_core::crypto::{admin_auth, bls, vrf};
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, TestMonotonicClock};
use tz_signer_core::ledger::{
    validate_region_bounds, HotLedger, SlotLedgerRecord, StorageSlot, SWM_V4_RECORD_SIZE,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

#[test]
fn full_v4_engine_lifecycle_and_adversarial_security_suite() {
    let ed_sk = SigningKey::from_bytes(&[0x55; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let mut nonce = 0u64;

    // 1. Generate Dual BLS+leanXMSS+VRF validator (PendingRoot -> chunked Top finalize!).
    nonce += 1;
    let info = match eng
        .handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::GenerateKey { scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false },
        ))
        .unwrap()
    {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let slot_id = info.slot_id;
    let bls_pk = info.bls_pk.unwrap();
    let pp = info.xmss_public_param.unwrap();
    assert!(!info.xmss_root_finalized);

    // 2. Export 64 chunks of Top tree and seal xmss_pk via CMD_FINALIZE_TREE(Top).
    let (top_heap, top_roots, top_macs) = export_xmss_tree(&eng, slot_id, LeafExportKind::Top, &pp);
    let xmss_pk = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Top { chunk_roots: Box::new(top_roots), chunk_macs: Box::new(top_macs) },
        })
        .unwrap()
    {
        FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk,
        _ => panic!("expected TopFinalized"),
    };
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);

    // 3. Export & finalize Bottom tree 0 (General) and Bottom tree 1 (Attestation).
    let (bot0_heap, bot0_roots, bot0_macs) =
        export_xmss_tree(&eng, slot_id, LeafExportKind::Bottom { tree_idx: 0 }, &pp);
    let top_sig_0 = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx: 0, chunk_roots: Box::new(bot0_roots), chunk_macs: Box::new(bot0_macs),
                top_path: heap_path_16(&top_heap, 0),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::BottomSigned { bottom_root, top_signature, .. } => {
            assert_eq!(bottom_root, bot0_heap[1]);
            top_signature
        }
        _ => panic!("expected BottomSigned"),
    };

    let (bot1_heap, bot1_roots, bot1_macs) =
        export_xmss_tree(&eng, slot_id, LeafExportKind::Bottom { tree_idx: 1 }, &pp);
    let top_sig_1 = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx: 1, chunk_roots: Box::new(bot1_roots), chunk_macs: Box::new(bot1_macs),
                top_path: heap_path_16(&top_heap, 1),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::BottomSigned { bottom_root, top_signature, .. } => {
            assert_eq!(bottom_root, bot1_heap[1]);
            top_signature
        }
        _ => panic!("expected BottomSigned"),
    };

    // 4. Export & finalize VRF chunk 0 (intersects EpochLease [0..500]); chunk 999 rejected BEFORE touching vrf_seed!
    let (vrf_heap, vrf_roots, vrf_macs) = export_vrf_tree(&eng, slot_id, 0);
    let sealed_vrf_root = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf { chunk_idx: 0, chunk_roots: Box::new(vrf_roots), chunk_macs: Box::new(vrf_macs) },
        })
        .unwrap()
    {
        FinalizeTreeResponse::VrfFinalized { vrf_root, .. } => vrf_root,
        _ => panic!("expected VrfFinalized"),
    };
    assert_eq!(sealed_vrf_root, vrf_heap[1]);
    assert_eq!(
        eng.handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf {
                chunk_idx: 999,
                chunk_roots: Box::new(ChunkDigests32([[0u8; 32]; 64])),
                chunk_macs: Box::new(ChunkDigests32([[0u8; 32]; 64])),
            },
        }),
        Err(TaError::LeaseViolation)
    );

    // 5. Sign EIP-8483 PoP consuming General leaf 0 (verified by BOTH blst AND upstream lean_xmss!).
    let pop_digest = tz_signer_core::fork::compute_eip8483_pop_digest(&GVR, CHAIN_ID, Some(&bls_pk), &xmss_pk);
    let r0_pop = match eng
        .handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: 0, message: pop_digest }] })
        .unwrap().results[0]
    {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 pop failed: {e:?}"),
    };
    let c_pop = host_grind_c(&pp, 0, &pop_digest, r0_pop);
    let pop_witness = XmssWitness { bottom_root: bot0_heap[1], top_signature: top_sig_0, bottom_path: heap_path_16(&bot0_heap, 0) };
    nonce += 1;
    let pop_resp = eng
        .handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::SignEip8483Pop { slot_id, witness: pop_witness, c_offset: c_pop },
        ))
        .unwrap();
    if let AdminResponse::Eip8483PopSigned { bls_signature, xmss_leaf_index, xmss_signature, .. } = pop_resp {
        assert_eq!(xmss_leaf_index, 0);
        let bls_sig_96: Bytes96 = bls_signature.unwrap().try_into().unwrap();
        assert!(bls::verify_signing_root(&bls_pk, &pop_digest, &bls_sig_96));
        let xmss_sig_arr: [u8; XMSS_SIG_LEN] = xmss_signature.try_into().unwrap();
        assert!(lean_xmss::verify(&upstream_pk, &pop_digest, &lean_xmss::LeanXmssSignature::from_bytes(&xmss_sig_arr)));
    } else {
        panic!("expected Eip8483PopSigned");
    }
    assert_eq!(
        eng.handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: 0, message: pop_digest }] })
            .unwrap().results[0],
        TaResult::Err(TaError::LeafReuseViolation)
    );

    // 6. Group Commit: BLS Block (slot 0) + PQ Attestation (epoch 1, leaf 65537) + VRF (slot 32)!
    let att_data = AttestationData {
        slot: 32, index: 0, beacon_block_root: [0x22; 32],
        source: Checkpoint { epoch: 0, root: [0x33; 32] },
        target: Checkpoint { epoch: 1, root: [0x44; 32] },
    };
    let att_duty = PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_data };
    let ctx = tz_signer_core::fork::SigningContext {
        preset: NetworkPreset::Mainnet, genesis_fork_version: FORK_VER, capella_fork_version: Some([0x03, 0, 0, 0]),
    };
    let att_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_data }, &ctx,
    ).unwrap();
    let att_leaf = 65_536 + 1;
    let r0_att = match eng
        .handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: att_leaf, message: att_root }] })
        .unwrap().results[0]
    {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 att failed: {e:?}"),
    };
    let c_att = host_grind_c(&pp, att_leaf, &att_root, r0_att);
    let att_witness = XmssWitness { bottom_root: bot1_heap[1], top_signature: top_sig_1.clone(), bottom_path: heap_path_16(&bot1_heap, 1) };
    let vrf_witness_32 = VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 32) };

    let vault_before = eng.storage().vault_commits;
    let swm_before = eng.storage().swm_commits;
    let batch_resp = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![
                xmss_batch_item(slot_id, att_duty.clone(), att_witness.clone(), c_att, Some(att_leaf)),
                SignBatchItem::Bls {
                    pubkey: bls_pk,
                    payload: SigningPayload::BlockV2 {
                        fork_info: make_fork_info(GVR), version: ForkName::Electra,
                        block: BlockV2Data::Header(BeaconBlockHeader {
                            slot: 0, proposer_index: 1, parent_root: [0; 32], state_root: [0; 32], body_root: [0; 32],
                        }),
                    },
                },
                SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 32, witness: vrf_witness_32.clone() },
            ],
        })
        .unwrap();
    assert_eq!(eng.storage().vault_commits, vault_before);
    assert_eq!(eng.storage().swm_commits, swm_before + 1);
    if let SignBatchItemResult::XmssSignature { leaf_index, ref signature, signing_root } = batch_resp.results[0] {
        assert_eq!(leaf_index, att_leaf);
        assert_eq!(signing_root, att_root);
        let arr: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
        assert!(lean_xmss::verify(&upstream_pk, &att_root, &lean_xmss::LeanXmssSignature::from_bytes(&arr)));
    } else {
        panic!("expected XmssSignature");
    }
    assert!(matches!(batch_resp.results[1], SignBatchItemResult::BlsSignature { .. }));
    if let SignBatchItemResult::VrfReveal { slot, secret, output } = batch_resp.results[2] {
        assert_eq!(slot, 32);
        assert!(vrf::verify_vrf_branch(0, 32, vrf::vrf_leaf(32, &secret), &vrf_witness_32.path, &sealed_vrf_root));
        assert_eq!(output, vrf::vrf_output(&GVR, 32, &secret));
    } else {
        panic!("expected VrfReveal");
    }

    // 7. Replays rejected across ALL 3 (BLS genesis slot 0, XMSS att_leaf, VRF slot 32)!
    let replay = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![
                SignBatchItem::Bls {
                    pubkey: bls_pk,
                    payload: SigningPayload::BlockV2 {
                        fork_info: make_fork_info(GVR), version: ForkName::Electra,
                        block: BlockV2Data::Header(BeaconBlockHeader {
                            slot: 0, proposer_index: 1, parent_root: [1; 32], state_root: [0; 32], body_root: [0; 32],
                        }),
                    },
                },
                xmss_batch_item(slot_id, att_duty, att_witness.clone(), c_att, None),
                SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 32, witness: vrf_witness_32 },
            ],
        })
        .unwrap();
    assert_eq!(replay.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert_eq!(replay.results[1], SignBatchItemResult::Error(TaError::LeafReuseViolation));
    assert_eq!(replay.results[2], SignBatchItemResult::Error(TaError::VrfReplayViolation));

    // 8. EpochLease & Intra-Boot Burst Guard + RPMB fault injection!
    let oob_vrf = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 600 * 32, witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 600 * 32) } }],
    }).unwrap();
    assert_eq!(oob_vrf.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));

    let burst_vrf = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 42, witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 42) } }],
    }).unwrap();
    assert_eq!(burst_vrf.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    eng.clock().advance_ms(60_000);
    let ok_vrf = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 42, witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 42) } }],
    }).unwrap();
    assert!(matches!(ok_vrf.results[0], SignBatchItemResult::VrfReveal { slot: 42, .. }));

    eng.clock().advance_ms(10_000);
    eng.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    assert_eq!(
        eng.handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 43, witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 43) } }],
        }),
        Err(TaError::StorageError)
    );
    let retry_ok = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 43, witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 43) } }],
    }).unwrap();
    assert!(matches!(retry_ok.results[0], SignBatchItemResult::VrfReveal { slot: 43, .. }));

    // 9. Anti-DPA: bad top_sig = 0 strikes/0 RPMB writes; 3 bad bottom_paths = sticky RPMB lockout surviving reload!
    eng.clock().advance_ms(320_000);
    let att2_data = AttestationData {
        slot: 64, index: 0, beacon_block_root: [0x99; 32],
        source: Checkpoint { epoch: 1, root: [0x33; 32] },
        target: Checkpoint { epoch: 2, root: [0x55; 32] },
    };
    let att2_duty = PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att2_data };
    let att2_leaf = 65_536 + 2;
    let mut bad_top = att_witness;
    bad_top.top_signature.randomizer[0] ^= 0xff;
    let swm_pre = eng.storage().swm_commits;
    assert_eq!(
        eng.handle_sign_batch(&SignBatchRequest { items: vec![xmss_batch_item(slot_id, att2_duty.clone(), bad_top, C_OFFSET_TA_FALLBACK, None)] })
            .unwrap().results[0],
        SignBatchItemResult::Error(TaError::InvalidWitness)
    );
    assert_eq!(eng.storage().swm_commits, swm_pre);

    let att2_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att2_data }, &ctx,
    ).unwrap();
    let r0_att2 = match eng
        .handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: att2_leaf, message: att2_root }] })
        .unwrap().results[0]
    {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("{e:?}"),
    };
    let c_att2 = host_grind_c(&pp, att2_leaf, &att2_root, r0_att2);
    let mut bad_bot = XmssWitness { bottom_root: bot1_heap[1], top_signature: top_sig_1.clone(), bottom_path: heap_path_16(&bot1_heap, 2) };
    bad_bot.bottom_path[0][0] ^= 0x01;
    for strike in 1..=3 {
        let r = eng.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_batch_item(slot_id, att2_duty.clone(), bad_bot.clone(), c_att2, None)],
        }).unwrap();
        assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::InvalidWitness), "strike {strike}");
    }

    let mut reloaded = SignerEngine::open(
        eng.storage().clone(), DeterministicTestRng::new([0x99; 32]), TestMonotonicClock::new(100_000),
    ).unwrap();
    assert!(reloaded.handle_get_pubkeys().unwrap().validators[0].dpa_locked);
    let good_w2 = XmssWitness { bottom_root: bot1_heap[1], top_signature: top_sig_1, bottom_path: heap_path_16(&bot1_heap, 2) };
    assert_eq!(
        reloaded.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_batch_item(slot_id, att2_duty.clone(), good_w2.clone(), c_att2, None)],
        }).unwrap().results[0],
        SignBatchItemResult::Error(TaError::ValidatorLockedDpa)
    );

    nonce += 1;
    reloaded.handle_admin(&make_admin_env(&ed_sk, nonce, NetworkClass::Mainnet, &AdminAction::ResetDpaLockout { slot_id })).unwrap();
    let unlocked = reloaded.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(slot_id, att2_duty, good_w2, c_att2, None)],
    }).unwrap();
    assert!(matches!(unlocked.results[0], SignBatchItemResult::XmssSignature { leaf_index, .. } if leaf_index == att2_leaf));

    // 10. ExportEncryptedBackup AAD isolation + SkipAheadRecover + DisableKey + anti-reinit guard!
    let backup_sk = admin_auth::X25519SecretKey::from_bytes(&[0x31; 32]).unwrap();
    nonce += 1;
    let backup_nonce = nonce;
    let (eph_pk, ct) = match reloaded
        .handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::ExportEncryptedBackup { recipient_x25519_pk: backup_sk.public_key() },
        )).unwrap()
    {
        AdminResponse::BackupExported { ephemeral_x25519_pk, ciphertext } => (ephemeral_x25519_pk, ciphertext),
        _ => panic!("expected BackupExported"),
    };
    let pt = backup_sk.decrypt_pq_envelope(BACKUP_DOMAIN_PREFIX, &PQ_PSK, &eph_pk, &ct, &GVR, CHAIN_ID, NetworkClass::Mainnet, backup_nonce).unwrap();
    let restored: Vec<(u16, KeyImportSecret)> = postcard::from_bytes(pt.as_slice()).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].0, SCHEME_DUAL_BLS_XMSS);
    assert!(backup_sk.decrypt_pq_envelope(BACKUP_DOMAIN_PREFIX, &PQ_PSK, &eph_pk, &ct, &GVR, CHAIN_ID, NetworkClass::Testnet, backup_nonce).is_err());

    nonce += 1;
    reloaded.handle_admin(&make_admin_env(&ed_sk, nonce, NetworkClass::Mainnet, &AdminAction::SkipAheadRecover {
        slot_id, new_lease: EpochLease { min_epoch: 100, max_epoch: 2000 },
        min_att_leaf: Some(65_536 + 100), min_slot_leaf: None, min_gen_leaf: None, min_bid_leaf: None,
        min_vrf_slot: Some(3200), reset_dpa_strikes: true,
    })).unwrap();
    assert_eq!(
        reloaded.handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: 65_536 + 50, message: [0xaa; 32] }] })
            .unwrap().results[0],
        TaResult::Err(TaError::LeafReuseViolation)
    );

    nonce += 1;
    reloaded.handle_admin(&make_admin_env(&ed_sk, nonce, NetworkClass::Mainnet, &AdminAction::DisableKey { slot_id })).unwrap();
    assert!(reloaded.handle_get_pubkeys().unwrap().validators[0].tombstoned);
    assert_eq!(
        reloaded.handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: 65_536 + 200, message: [0xbb; 32] }] })
            .unwrap().results[0],
        TaResult::Err(TaError::ValidatorDisabled)
    );

    let mut wiped = reloaded.storage().clone();
    wiped.overwrite_slot_raw(StorageSlot::Vault, None);
    assert_eq!(
        SignerEngine::open(wiped, DeterministicTestRng::new([1; 32]), TestMonotonicClock::new(0)).err(),
        Some(TaError::StorageError)
    );
}

#[test]
fn swm_v4_exact_84_byte_layout_and_tombstone_preservation() {
    let bounds = LeafRegionBounds::default_regions();
    let mut rec = SlotLedgerRecord::new(&bounds, true, true, true);
    assert_eq!(rec.encode().len(), SWM_V4_RECORD_SIZE);
    assert_eq!(SWM_V4_RECORD_SIZE, 84);
    assert_eq!(SlotLedgerRecord::decode(&rec.encode()).unwrap(), rec);

    rec.bls.check_and_update_block(0).unwrap();
    rec.bls.check_and_update_attestation(0, 0).unwrap();
    rec.claim_xmss_leaf(LeafRegionId::Attestation, bounds[0].start + 5, &bounds).unwrap();
    rec.claim_xmss_leaf(LeafRegionId::SlotDuty, bounds[1].start + 100, &bounds).unwrap();
    rec.claim_xmss_leaf(LeafRegionId::General, bounds[2].start, &bounds).unwrap();
    rec.claim_xmss_leaf(LeafRegionId::BuilderBid, bounds[3].start, &bounds).unwrap();
    rec.vrf.claim(0).unwrap();
    rec.tombstone = true;
    rec.witness_fail_strikes = 2;

    let mut ledger = HotLedger::new(GVR);
    ledger.records.push(rec);
    let encoded = ledger.encode();
    assert_eq!(encoded.len(), 41 + 84 + 32);
    assert_eq!(HotLedger::decode(&encoded).unwrap(), ledger);
    let mut tampered = encoded;
    tampered[50] ^= 0x01;
    assert!(HotLedger::decode(&tampered).is_err());
}

proptest! {
    #[test]
    fn proptest_disjoint_regions_never_allow_leaf_reuse(
        a0 in 0u32..1000, len0 in 1u32..256, gap1 in 0u32..100, len1 in 1u32..256,
        gap2 in 0u32..100, len2 in 1u32..64, gap3 in 0u32..100, len3 in 1u32..64,
        ops in prop::collection::vec((0u8..4, 0u32..256), 1..60),
    ) {
        let b0 = LeafRegionBounds { start: a0, end: a0 + len0 };
        let b1 = LeafRegionBounds { start: b0.end + gap1, end: b0.end + gap1 + len1 };
        let b2 = LeafRegionBounds { start: b1.end + gap2, end: b1.end + gap2 + len2 };
        let b3 = LeafRegionBounds { start: b2.end + gap3, end: b2.end + gap3 + len3 };
        let bounds = [b0, b1, b2, b3];
        prop_assert!(validate_region_bounds(&bounds).is_ok());
        let mut rec = SlotLedgerRecord::new(&bounds, false, true, false);
        let mut seen = std::collections::BTreeSet::new();
        for (reg_idx, offset) in ops {
            let region = match reg_idx {
                0 => LeafRegionId::Attestation,
                1 => LeafRegionId::SlotDuty,
                2 => LeafRegionId::General,
                _ => LeafRegionId::BuilderBid,
            };
            let b = bounds[reg_idx as usize];
            let leaf = b.start + (offset % (b.end - b.start));
            if rec.claim_xmss_leaf(region, leaf, &bounds).is_ok() {
                prop_assert!(seen.insert(leaf), "CRITICAL: leaf {leaf} reused!");
            }
        }
    }
}
