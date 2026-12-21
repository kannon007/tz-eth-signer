#![cfg(feature = "legacy-v4-tests")]

//! V4.1 Zero-Mock Security Regression Tests: Ledger Skip-Ahead, Burst Guard, VRF Eviction, BLS Lease, Policy (H1, H2, H3, H6, M12, M13).

mod common;
#[path = "common/trees.rs"]
mod trees;
#[path = "common/vrf_trees.rs"]
mod vrf_trees;

use common::*;
use ed25519_dalek::SigningKey;
use trees::*;
use tz_signer_core::ledger::{SlidingWindow128, SlidingWindow64, VrfWindow64};
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, TestMonotonicClock};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;
use vrf_trees::*;

fn warm_xmss_slot(
    eng: &mut TestEngine,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
    tree_idx: u16,
) -> (Vec<[u8; 16]>, XmssLayerSig) {
    let (th, tr, tm) = export_xmss_tree(eng, slot_id, LeafExportKind::Top, pp);
    eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Top { chunk_roots: Box::new(tr), chunk_macs: Box::new(tm) },
    }).unwrap();
    let (bh, br, bm) = export_xmss_tree(eng, slot_id, LeafExportKind::Bottom { tree_idx }, pp);
    let top_sig = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx, chunk_roots: Box::new(br), chunk_macs: Box::new(bm),
                top_path: heap_path_16(&th, usize::from(tree_idx)),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
        _ => panic!("expected BottomSigned"),
    };
    (bh, top_sig)
}

#[test]
fn h1_skip_ahead_min_closes_lower_unset_bits_below_high_watermark() {
    let b0 = LeafRegionBounds { start: 65_536, end: 1_073_741_824 };
    let mut w64 = SlidingWindow64::default();
    w64.claim(65_600, b0).unwrap();
    // Leaves 65537..65599 are currently unset!
    assert!(!w64.is_used_or_closed(65_580));
    w64.skip_ahead_min(65_590, b0); // floor = 65_589 <= high_leaf (65_600)
    // Every leaf <= 65_589 MUST now be permanently closed, while 65_590..=65_599 stay open!
    assert!(w64.is_used_or_closed(65_589));
    assert!(w64.is_used_or_closed(65_580));
    assert!(w64.is_used_or_closed(65_537));
    assert!(w64.claim(65_589, b0).is_err());
    assert!(!w64.is_used_or_closed(65_590));
    assert!(w64.claim(65_590, b0).is_ok());

    let b1 = LeafRegionBounds { start: 1_073_741_824, end: 3_221_225_472 };
    let mut w128 = SlidingWindow128::default();
    w128.claim(b1.start + 100, b1).unwrap();
    w128.skip_ahead_min(b1.start + 60, b1);
    assert!(w128.is_used_or_closed(b1.start + 59));
    assert!(w128.is_used_or_closed(b1.start + 10));
    assert!(!w128.is_used_or_closed(b1.start + 60));

    let mut vrf = VrfWindow64::default();
    vrf.claim(100).unwrap();
    vrf.skip_ahead_min(80);
    assert!(vrf.claim(79).is_err());
    assert!(vrf.claim(50).is_err());
    assert!(vrf.claim(80).is_ok());
}

#[test]
fn h2_slot_epoch_consistency_anchored_burst_and_seq_rate_limit() {
    let ed_sk = SigningKey::from_bytes(&[0x21; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 1000 });
    let info = match eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: true, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let slot_id = info.slot_id;
    let pp = info.xmss_public_param.unwrap();
    let bounds = LeafRegionBounds::default_regions();
    let bid_tree = (bounds[3].start >> 16) as u16;
    let (bot_bid_heap, top_sig_bid) = warm_xmss_slot(&mut eng, slot_id, &pp, bid_tree);

    let (vrf_heap, vrf_r, vrf_m) = export_vrf_tree(&eng, slot_id, 0);
    eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Vrf { chunk_idx: 0, chunk_roots: Box::new(vrf_r), chunk_macs: Box::new(vrf_m) },
    }).unwrap();

    // 1. Brand-new key anchored to lease.min_epoch=0: jumping straight to slot 600 (> 16*32=512) -> BurstRateExceeded!
    let oob_first = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf {
            slot_id, fork_info: make_fork_info(GVR), slot: 600,
            witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 600) },
        }],
    }).unwrap();
    assert_eq!(oob_first.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // Sign valid slot 32 -> persisted watermark = 32.
    let ok32 = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf {
            slot_id, fork_info: make_fork_info(GVR), slot: 32,
            witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 32) },
        }],
    }).unwrap();
    assert!(matches!(ok32.results[0], SignBatchItemResult::VrfReveal { slot: 32, .. }));

    // 2. Cold reboot: persisted anchor = 32 -> jumping to slot 100 (+68 > spe=32) MUST fail BurstRateExceeded!
    let mut rebooted = SignerEngine::open(
        eng.storage().clone(), DeterministicTestRng::new([0x55; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let jump_after_boot = rebooted.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf {
            slot_id, fork_info: make_fork_info(GVR), slot: 100,
            witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 100) },
        }],
    }).unwrap();
    assert_eq!(jump_after_boot.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // 3. Attestation with slot = u64::MAX MUST fail PolicyViolation (never poisons burst guard!).
    let bad_att = PqDutyPayload::Attestation {
        fork_info: make_fork_info(GVR),
        attestation: AttestationData {
            slot: u64::MAX, index: 0, beacon_block_root: [0; 32],
            source: Checkpoint { epoch: 0, root: [0; 32] },
            target: Checkpoint { epoch: 1, root: [0; 32] },
        },
    };
    let dummy_w = XmssWitness { bottom_root: bot_bid_heap[1], top_signature: top_sig_bid.clone(), bottom_path: heap_path_16(&bot_bid_heap, 0) };
    let max_slot_res = rebooted.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(slot_id, bad_att, dummy_w, 0, None)],
    }).unwrap();
    assert_eq!(max_slot_res.results[0], SignBatchItemResult::Error(TaError::PolicyViolation));

    // 4. Sequential rate limit: repeating BuilderBid at SAME slot=32 drains at most 8, 9th -> BurstRateExceeded!
    let ctx = tz_signer_core::fork::SigningContext {
        preset: NetworkPreset::Mainnet, genesis_fork_version: FORK_VER, capella_fork_version: Some([3, 0, 0, 0]),
    };
    for i in 0..9u32 {
        let bid = PqDutyPayload::BuilderBid {
            fork_info: make_fork_info(GVR),
            version: ForkName::Gloas,
            data: Box::new(ExecutionPayloadBidGloas {
                parent_block_hash: [0; 32], parent_block_root: [0; 32], block_hash: [i as u8; 32], prev_randao: [0; 32],
                fee_recipient: [0xaa; 20], gas_limit: 30_000_000, builder_index: 1, slot: 32,
                value: u64::from(i), execution_payment: 1, blob_kzg_commitments: vec![], execution_requests_root: [0; 32],
            }),
        };
        let leaf = bounds[3].start + i;
        let mapped = tz_signer_core::fork::map_pq_duty(&GVR, &ctx, &default_policy(), &bounds, None, &bid, 0, leaf).unwrap();
        let w = XmssWitness { bottom_root: bot_bid_heap[1], top_signature: top_sig_bid.clone(), bottom_path: heap_path_16(&bot_bid_heap, i as usize) };
        let c = if i < 8 {
            let r0 = match rebooted.handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id, leaf_index: leaf, message: mapped.signing_root }] }).unwrap().results[0] {
                TaResult::Ok(b) => b,
                TaResult::Err(e) => panic!("{e:?}"),
            };
            host_grind_c(&pp, leaf, &mapped.signing_root, r0)
        } else {
            C_OFFSET_TA_FALLBACK
        };
        let resp = rebooted.handle_sign_batch(&SignBatchRequest {
            items: vec![xmss_batch_item(slot_id, bid, w, c, Some(leaf))],
        }).unwrap();
        if i < 8 {
            assert!(matches!(resp.results[0], SignBatchItemResult::XmssSignature { .. }), "bid {i} should pass");
        } else {
            assert_eq!(resp.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));
        }
    }
}

#[test]
fn h3_vrf_root_eviction_blocked_and_m13_lease_overflow_rejected() {
    let ed_sk = SigningKey::from_bytes(&[0x22; 32]);
    // Multi-chunk lease [0..10_000] covers slots 0..320_031 => VRF chunks 0..=4.
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 10_000 });

    // M13: Overflowing EpochLease (max_epoch >= u64::MAX / 32) rejected on UpdateEpochLease!
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, 1, NetworkClass::Mainnet,
            &AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 0, max_epoch: u64::MAX / 32 } },
        )),
        Err(TaError::LeaseViolation)
    );

    let info = match eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_BLS, with_vrf: true, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let slot_id = info.slot_id;

    // 1. Trying to seal chunk 3 FIRST (jumping over active chunk 0) MUST fail LeaseViolation!
    let (_, r3, m3) = export_vrf_tree(&eng, slot_id, 3);
    assert_eq!(
        eng.handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf { chunk_idx: 3, chunk_roots: Box::new(r3.clone()), chunk_macs: Box::new(m3.clone()) },
        }),
        Err(TaError::LeaseViolation)
    );

    // 2. Seal chunk 0 and pre-warm contiguous chunk 1 -> [Some(0), Some(1)].
    let (_, r0, m0) = export_vrf_tree(&eng, slot_id, 0);
    let (h1, r1, m1) = export_vrf_tree(&eng, slot_id, 1);
    let (_, r2, m2) = export_vrf_tree(&eng, slot_id, 2);
    eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id, kind: FinalizeTreeKind::Vrf { chunk_idx: 0, chunk_roots: Box::new(r0), chunk_macs: Box::new(m0) },
    }).unwrap();
    eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id, kind: FinalizeTreeKind::Vrf { chunk_idx: 1, chunk_roots: Box::new(r1), chunk_macs: Box::new(m1) },
    }).unwrap();

    // 3. Attempting to seal chunk 2 while still in chunk 0 MUST fail (cannot evict active chunk 0)!
    assert_eq!(
        eng.handle_finalize_tree(&FinalizeTreeRequest {
            slot_id, kind: FinalizeTreeKind::Vrf { chunk_idx: 2, chunk_roots: Box::new(r2.clone()), chunk_macs: Box::new(m2.clone()) },
        }),
        Err(TaError::LeaseViolation)
    );

    // 4. Advance into chunk 1 via SkipAheadRecover + reveal slot 65_536 -> chunk 2 now seals & shifts [1, 2]!
    eng.handle_admin(&make_admin_env(
        &ed_sk, 2, NetworkClass::Mainnet,
        &AdminAction::SkipAheadRecover {
            slot_id, new_lease: EpochLease { min_epoch: 2048, max_epoch: 10_000 },
            min_att_leaf: None, min_slot_leaf: None, min_gen_leaf: None, min_bid_leaf: None,
            min_vrf_slot: Some(65_536), reset_dpa_strikes: false,
        },
    )).unwrap();
    let rev = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf {
            slot_id, fork_info: make_fork_info(GVR), slot: 65_536,
            witness: VrfWitness { chunk_idx: 1, path: heap_path_32(&h1, 0) },
        }],
    }).unwrap();
    assert!(matches!(rev.results[0], SignBatchItemResult::VrfReveal { slot: 65_536, .. }));
    eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id, kind: FinalizeTreeKind::Vrf { chunk_idx: 2, chunk_roots: Box::new(r2), chunk_macs: Box::new(m2) },
    }).unwrap();
    let vrf_roots = eng.handle_get_pubkeys().unwrap().validators[0].vrf_roots;
    assert_eq!(vrf_roots[0].map(|(c, _)| c), Some(1));
    assert_eq!(vrf_roots[1].map(|(c, _)| c), Some(2));
}

#[test]
fn h6_bls_lease_dual_block_watermark_and_m12_registration_and_builder_auth() {
    let ed_sk = SigningKey::from_bytes(&[0x23; 32]);
    let genesis_time = 1_700_000_000u64;
    let mut pol = default_policy();
    pol.genesis_time = Some(genesis_time);
    let mut eng = init_engine_with_policy(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 }, pol.clone());

    let dual = match eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: false, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let pure_xmss = match eng.handle_admin(&make_admin_env(
        &ed_sk, 2, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let bls_pk = dual.bls_pk.unwrap();
    let bounds = LeafRegionBounds::default_regions();
    let slot_tree_idx = (bounds[1].start >> 16) as u16;
    let (bot_slot_heap, top_sig_slot) = warm_xmss_slot(&mut eng, dual.slot_id, &dual.xmss_public_param.unwrap(), slot_tree_idx);
    let (bot_gen_heap, top_sig_gen) = {
        let pp = dual.xmss_public_param.unwrap();
        let (th, _, _) = export_xmss_tree(&eng, dual.slot_id, LeafExportKind::Top, &pp);
        let (bh, br, bm) = export_xmss_tree(&eng, dual.slot_id, LeafExportKind::Bottom { tree_idx: 0 }, &pp);
        let ts = match eng.handle_finalize_tree(&FinalizeTreeRequest {
            slot_id: dual.slot_id,
            kind: FinalizeTreeKind::Bottom { tree_idx: 0, chunk_roots: Box::new(br), chunk_macs: Box::new(bm), top_path: heap_path_16(&th, 0) },
        }).unwrap() {
            FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
            _ => panic!("expected BottomSigned"),
        };
        (bh, ts)
    };
    let (pure_gen_heap, pure_top_gen) = warm_xmss_slot(&mut eng, pure_xmss.slot_id, &pure_xmss.xmss_public_param.unwrap(), 0);

    // H6a: BLS Attestation target=u64::MAX and Block slot=u64::MAX MUST fail LeaseViolation (never brick PQ)!
    let max_att = SigningPayload::Attestation {
        fork_info: make_fork_info(GVR),
        attestation: AttestationData {
            slot: 600 * 32, index: 0, beacon_block_root: [0; 32],
            source: Checkpoint { epoch: 0, root: [0; 32] },
            target: Checkpoint { epoch: 600, root: [0; 32] },
        },
    };
    let max_blk = SigningPayload::BlockV2 {
        fork_info: make_fork_info(GVR), version: ForkName::Electra,
        block: BlockV2Data::Header(BeaconBlockHeader { slot: u64::MAX, proposer_index: 0, parent_root: [0; 32], state_root: [0; 32], body_root: [0; 32] }),
    };
    let h6a = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![
            SignBatchItem::Bls { pubkey: bls_pk, payload: max_att },
            SignBatchItem::Bls { pubkey: bls_pk, payload: max_blk },
        ],
    }).unwrap();
    assert_eq!(h6a.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));
    assert_eq!(h6a.results[1], SignBatchItemResult::Error(TaError::LeaseViolation));

    // H6b: Dual-mode shared highest_block_slot: BLS Block(32) blocks PQ BlockProposal(32), and PQ Block(64) blocks BLS Block(64)!
    let blk_hdr = |slot| BeaconBlockHeader { slot, proposer_index: 1, parent_root: [1; 32], state_root: [2; 32], body_root: [3; 32] };
    let b32 = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: bls_pk,
            payload: SigningPayload::BlockV2 { fork_info: make_fork_info(GVR), version: ForkName::Electra, block: BlockV2Data::Header(blk_hdr(32)) },
        }],
    }).unwrap();
    assert!(matches!(b32.results[0], SignBatchItemResult::BlsSignature { .. }));

    let pq32_w = XmssWitness { bottom_root: bot_slot_heap[1], top_signature: top_sig_slot.clone(), bottom_path: heap_path_16(&bot_slot_heap, 32 * 4) };
    let pq32 = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            dual.slot_id, PqDutyPayload::BlockProposal { fork_info: make_fork_info(GVR), header: blk_hdr(32) },
            pq32_w, C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert_eq!(pq32.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));

    // Advance Secure World monotonic clock by 1 epoch before signing slot 64 (BLS burst guard active!).
    eng.clock().advance_ms(320_000);
    // Sign PQ BlockProposal(64) -> then BLS Block(64) MUST fail SlashingViolation!
    let pq64_w = XmssWitness { bottom_root: bot_slot_heap[1], top_signature: top_sig_slot, bottom_path: heap_path_16(&bot_slot_heap, 64 * 4) };
    let pq64 = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            dual.slot_id, PqDutyPayload::BlockProposal { fork_info: make_fork_info(GVR), header: blk_hdr(64) },
            pq64_w, C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert!(matches!(pq64.results[0], SignBatchItemResult::XmssSignature { .. }));
    let b64 = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: bls_pk,
            payload: SigningPayload::BlockV2 { fork_info: make_fork_info(GVR), version: ForkName::Electra, block: BlockV2Data::Header(blk_hdr(64)) },
        }],
    }).unwrap();
    assert_eq!(b64.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));

    // M12a: Pure-XMSS slot rejects ValidatorRegistration; Dual slot derives lease from vr.timestamp!
    let make_vr = |ts, pk| PqDutyPayload::ValidatorRegistration {
        validator_registration: ValidatorRegistration { fee_recipient: [0xaa; 20], gas_limit: 30_000_000, timestamp: ts, pubkey: pk },
    };
    let pure_vr = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            pure_xmss.slot_id, make_vr(genesis_time + 64 * 12, [0x99; 48]),
            XmssWitness { bottom_root: pure_gen_heap[1], top_signature: pure_top_gen, bottom_path: heap_path_16(&pure_gen_heap, 1) },
            C_OFFSET_TA_FALLBACK, None,
        )],
    }).unwrap();
    assert_eq!(pure_vr.results[0], SignBatchItemResult::Error(TaError::PolicyViolation));

    let dual_gen_w = XmssWitness { bottom_root: bot_gen_heap[1], top_signature: top_sig_gen, bottom_path: heap_path_16(&bot_gen_heap, 1) };
    // Timestamp outside lease (epoch 600 > 500) -> LeaseViolation!
    let vr_oob = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(dual.slot_id, make_vr(genesis_time + 600 * 32 * 12, bls_pk), dual_gen_w.clone(), C_OFFSET_TA_FALLBACK, None)],
    }).unwrap();
    assert_eq!(vr_oob.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));
    // Timestamp inside lease (slot 64 -> epoch 2) -> SUCCEEDS!
    let vr_ok = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(dual.slot_id, make_vr(genesis_time + 64 * 12, bls_pk), dual_gen_w, C_OFFSET_TA_FALLBACK, Some(1))],
    }).unwrap();
    assert!(matches!(vr_ok.results[0], SignBatchItemResult::XmssSignature { leaf_index: 1, .. }));

    // M12b: BuilderRequestAuth rejected by default (PolicyViolation), gated by PolicyConfig + EpochLease!
    let auth_in = SigningPayload::BuilderRequestAuth { version: ForkName::Gloas, data: BuilderRequestAuthGloas { data: b"relay".to_vec(), slot: 64 } };
    let auth_oob = SigningPayload::BuilderRequestAuth { version: ForkName::Gloas, data: BuilderRequestAuthGloas { data: b"relay".to_vec(), slot: 600 * 32 } };
    let r_denied = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls { pubkey: bls_pk, payload: auth_in.clone() }],
    }).unwrap();
    assert_eq!(r_denied.results[0], SignBatchItemResult::Error(TaError::PolicyViolation));

    pol.allow_builder_request_auth = true;
    eng.handle_admin(&make_admin_env(&ed_sk, 3, NetworkClass::Mainnet, &AdminAction::UpdatePolicy { policy: pol })).unwrap();
    let r_en = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![
            SignBatchItem::Bls { pubkey: bls_pk, payload: auth_oob },
            SignBatchItem::Bls { pubkey: bls_pk, payload: auth_in },
        ],
    }).unwrap();
    assert_eq!(r_en.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));
    assert!(matches!(r_en.results[1], SignBatchItemResult::BlsSignature { .. }));
}
