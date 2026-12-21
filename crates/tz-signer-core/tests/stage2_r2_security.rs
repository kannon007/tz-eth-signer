#![cfg(feature = "legacy-v4-tests")]

//! Round-2 Zero-Mock Security Regression Tests (`#256` HIGH #1, MEDIUM #2, LOW #3):
//! - HIGH #1: BLS `IntraBootBurstGuard` blocks Dual `BlockV2`/`Attestation` lease-max jumps at t=0
//!   and prevents disabling `IntraBootBurstGuard` for PQ/VRF; non-slashing BLS duties commit burst state.
//! - MEDIUM #2: Lazy `r0_counts` pruning (window eviction + `UpdateEpochLease` + `DisableKey`) ensures
//!   8,192+ unsigned stale leaves never brick `CMD_DERIVE_R0`, while still-signable leaves retain 4-call cap.
//! - LOW #3: Capped token bucket for sequential duties prevents unbounded credit accumulation over days of idle uptime.

mod common;
#[path = "common/trees.rs"]
mod trees;
#[path = "common/vrf_trees.rs"]
mod vrf_trees;

use common::*;
use ed25519_dalek::SigningKey;
use trees::*;
use tz_signer_core::engine::MAX_DERIVE_R0_PER_LEAF;
use tz_signer_core::fork::{IntraBootBurstGuard, MS_PER_SEQ_DUTY, SEQ_DUTY_BURST_ALLOWANCE};
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, TestMonotonicClock};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;
use vrf_trees::*;

fn warm_xmss_bottom(
    eng: &mut TestEngine,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
    tree_idx: u16,
    finalize_top: bool,
) -> (Vec<[u8; 16]>, XmssLayerSig) {
    let (th, tr, tm) = export_xmss_tree(eng, slot_id, LeafExportKind::Top, pp);
    if finalize_top {
        eng.handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Top { chunk_roots: Box::new(tr), chunk_macs: Box::new(tm) },
        }).unwrap();
    }
    let (bh, br, bm) = export_xmss_tree(eng, slot_id, LeafExportKind::Bottom { tree_idx }, pp);
    let FinalizeTreeResponse::BottomSigned { top_signature, .. } = eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Bottom {
            tree_idx, chunk_roots: Box::new(br), chunk_macs: Box::new(bm),
            top_path: heap_path_16(&th, usize::from(tree_idx)),
        },
    }).unwrap() else { panic!("expected BottomSigned") };
    (bh, top_signature)
}

fn derive_r0_range(eng: &mut TestEngine, slot_id: ValidatorSlotId, start_leaf: u32, count: u32, msg_byte: u8) {
    let mut done = 0u32;
    while done < count {
        let n = (count - done).min(MAX_BATCH_SIZE as u32);
        let items = (0..n).map(|k| DeriveR0Item {
            slot_id, leaf_index: start_leaf + done + k, message: [msg_byte; 32],
        }).collect();
        let resp = eng.handle_derive_r0(&DeriveR0Request { items }).unwrap();
        assert!(resp.results.iter().all(|r| matches!(r, TaResult::Ok(_))));
        done += n;
    }
}

#[test]
fn r2_h1_bls_block_cannot_jump_to_lease_max_or_bypass_dual_pq_vrf_burst_guard() {
    let ed_sk = SigningKey::from_bytes(&[0x41; 32]);
    let lease = EpochLease { min_epoch: 0, max_epoch: 10_000 };
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, lease);

    let AdminResponse::KeyGenerated(dual) = eng.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false },
    )).unwrap() else { panic!("expected KeyGenerated") };
    let (slot_id, bls_pk) = (dual.slot_id, dual.bls_pk.unwrap());
    let (vrf_heap, vrf_r, vrf_m) = export_vrf_tree(&eng, slot_id, 0);
    eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id, kind: FinalizeTreeKind::Vrf { chunk_idx: 0, chunk_roots: Box::new(vrf_r), chunk_macs: Box::new(vrf_m) },
    }).unwrap();

    // 1. Exploit #256 HIGH #1 (a)+(b) at t=0: BLS BlockV2 at lease_max_slot and BLS Attestation at lease.max_epoch
    //    MUST BOTH fail BurstRateExceeded (cannot brick lease or disable IntraBootBurstGuard for PQ/VRF).
    let lease_max_slot = (lease.max_epoch + 1) * 32 - 1;
    let bls_blk = |slot| SignBatchItem::Bls {
        pubkey: bls_pk,
        payload: SigningPayload::BlockV2 {
            fork_info: make_fork_info(GVR), version: ForkName::Electra,
            block: BlockV2Data::Header(BeaconBlockHeader {
                slot, proposer_index: 0, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [0x33; 32],
            }),
        },
    };
    let exploit = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![
            bls_blk(lease_max_slot),
            SignBatchItem::Bls {
                pubkey: bls_pk,
                payload: SigningPayload::Attestation {
                    fork_info: make_fork_info(GVR),
                    attestation: AttestationData {
                        slot: lease.max_epoch * 32, index: 0, beacon_block_root: [0x44; 32],
                        source: Checkpoint { epoch: 0, root: [0; 32] },
                        target: Checkpoint { epoch: lease.max_epoch, root: [0x44; 32] },
                    },
                },
            },
        ],
    }).unwrap();
    assert_eq!(exploit.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));
    assert_eq!(exploit.results[1], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // 2. Non-slashing BLS duty (SyncCommitteeMessage at slot 32 -> swm_dirty=false) MUST STILL commit burst state!
    let swm_before = eng.storage().swm_commits;
    let sc_ok = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey: bls_pk,
            payload: SigningPayload::SyncCommitteeMessage {
                fork_info: make_fork_info(GVR),
                sync_committee_message: SyncCommitteeMessageData { beacon_block_root: [0x55; 32], slot: 32 },
            },
        }],
    }).unwrap();
    assert!(matches!(sc_ok.results[0], SignBatchItemResult::BlsSignature { .. }));
    assert_eq!(eng.storage().swm_commits, swm_before, "non-slashing BLS duty must not write RPMB");

    // Slot 32 committed into IntraBootBurstGuard -> jumping to slot 40 (+8 > 4) on VRF or BLS MUST fail!
    let jump = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![
            SignBatchItem::Vrf {
                slot_id, fork_info: make_fork_info(GVR), slot: 40,
                witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 40) },
            },
            bls_blk(40),
        ],
    }).unwrap();
    assert_eq!(jump.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));
    assert_eq!(jump.results[1], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // 3. Sign legitimate BLS BlockV2(33), cold-reboot, prove post-reboot Dual BLS BlockV2(lease_max_slot)
    //    AND VRF(100) BOTH fail BurstRateExceeded!
    let b33 = eng.handle_sign_batch(&SignBatchRequest { items: vec![bls_blk(33)] }).unwrap();
    assert!(matches!(b33.results[0], SignBatchItemResult::BlsSignature { .. }));

    let mut rebooted = SignerEngine::open(
        eng.storage().clone(), DeterministicTestRng::new([0x99; 32]), TestMonotonicClock::new(0),
    ).unwrap();
    let post_boot = rebooted.handle_sign_batch(&SignBatchRequest {
        items: vec![
            bls_blk(lease_max_slot),
            SignBatchItem::Vrf {
                slot_id, fork_info: make_fork_info(GVR), slot: 100,
                witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 100) },
            },
        ],
    }).unwrap();
    assert_eq!(post_boot.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));
    assert_eq!(post_boot.results[1], SignBatchItemResult::Error(TaError::BurstRateExceeded));
}

#[test]
fn r2_m2_lazy_and_admin_r0_counts_pruning_never_bricks_derive_r0() {
    let ed_sk = SigningKey::from_bytes(&[0x42; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 300 });
    let mut nonce = 0u64;

    let gen_xmss = |eng: &mut TestEngine, n: &mut u64| {
        *n += 1;
        let AdminResponse::KeyGenerated(info) = eng.handle_admin(&make_admin_env(
            &ed_sk, *n, NetworkClass::Mainnet,
            &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
        )).unwrap() else { panic!("expected KeyGenerated") };
        info
    };

    let v0 = gen_xmss(&mut eng, &mut nonce);
    let v1 = gen_xmss(&mut eng, &mut nonce);
    let bounds = LeafRegionBounds::default_regions();
    let slot_tree = (bounds[1].start >> 16) as u16;
    let (bot_slot_heap, top_sig_slot) = warm_xmss_bottom(&mut eng, v0.slot_id, &v0.xmss_public_param.unwrap(), slot_tree, true);
    let _ = warm_xmss_bottom(&mut eng, v1.slot_id, &v1.xmss_public_param.unwrap(), slot_tree, true);

    // 1. Anchor v0 at slot 0 (SyncCommittee, leaf offset 1), then fill r0_counts to MAX_R0_TRACKED_ENTRIES (8192):
    //    1 still-signable Attestation leaf (epoch 250, hit 4 times) + 8191 unsigned SlotDuty leaves (offsets 2..8193).
    let anchor_leaf = bounds[1].start + 1;
    let anchor_w = XmssWitness {
        bottom_root: bot_slot_heap[1], top_signature: top_sig_slot.clone(),
        bottom_path: heap_path_16(&bot_slot_heap, 1),
    };
    let anchor_res = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            v0.slot_id,
            PqDutyPayload::SyncCommittee {
                fork_info: make_fork_info(GVR),
                data: SyncCommitteeMessageData { beacon_block_root: [0x10; 32], slot: 0 },
            },
            anchor_w, C_OFFSET_TA_FALLBACK, Some(anchor_leaf),
        )],
    }).unwrap();
    assert!(matches!(anchor_res.results[0], SignBatchItemResult::XmssSignature { .. }));

    let att_leaf_keep = bounds[0].start + 250;
    for _ in 0..MAX_DERIVE_R0_PER_LEAF {
        let r = eng.handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id: v0.slot_id, leaf_index: att_leaf_keep, message: [0x11; 32] }],
        }).unwrap();
        assert!(matches!(r.results[0], TaResult::Ok(_)));
    }
    derive_r0_range(&mut eng, v0.slot_id, bounds[1].start + 2, 8191, 0x22);

    // While all 8192 entries remain eligible, an 8193rd entry MUST fail BurstRateExceeded.
    let full_err = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id: v0.slot_id, leaf_index: bounds[1].start + 8200, message: [0x33; 32] }],
    }).unwrap();
    assert_eq!(full_err.results[0], TaResult::Err(TaError::BurstRateExceeded));

    // 2. Advance SlotDuty SlidingWindow128 past leaf 8191 via 1 SyncCommittee duty at slot 2050
    //    (leaf offset 8201 -> evicts leaves < 8073 WITHOUT signing them!).
    eng.clock().advance_ms(2050 * 12_000);
    let sc_leaf = bounds[1].start + 2050 * 4 + 1;
    let sc_w = XmssWitness {
        bottom_root: bot_slot_heap[1], top_signature: top_sig_slot,
        bottom_path: heap_path_16(&bot_slot_heap, (sc_leaf & 0xffff) as usize),
    };
    let sc_res = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![xmss_batch_item(
            v0.slot_id,
            PqDutyPayload::SyncCommittee {
                fork_info: make_fork_info(GVR),
                data: SyncCommitteeMessageData { beacon_block_root: [0x77; 32], slot: 2050 },
            },
            sc_w, C_OFFSET_TA_FALLBACK, Some(sc_leaf),
        )],
    }).unwrap();
    assert!(matches!(sc_res.results[0], SignBatchItemResult::XmssSignature { .. }));

    // Lazy pruning inside handle_derive_r0 MUST reclaim 8,071+ stale closed leaves and succeed!
    let after_lazy = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id: v0.slot_id, leaf_index: bounds[1].start + 8300, message: [0x44; 32] }],
    }).unwrap();
    let TaResult::Ok(r0_base) = after_lazy.results[0] else { panic!("lazy r0 pruning failed") };
    assert!(host_grind_c(&v0.xmss_public_param.unwrap(), bounds[1].start + 8300, &[0x44; 32], r0_base) < C_OFFSET_TA_FALLBACK);

    // Still-signable att_leaf_keep (epoch 250) was NOT pruned -> 5th derive MUST still fail!
    let cap_kept = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id: v0.slot_id, leaf_index: att_leaf_keep, message: [0x55; 32] }],
    }).unwrap();
    assert_eq!(cap_kept.results[0], TaResult::Err(TaError::BurstRateExceeded));

    // 3. DisableKey pruning: refill v0 to cap, DisableKey(v0) -> v1 immediately succeeds!
    let mut extra = 0u32;
    while extra < 8100 {
        let n = (8100 - extra).min(MAX_BATCH_SIZE as u32);
        let items = (0..n).map(|k| DeriveR0Item {
            slot_id: v0.slot_id, leaf_index: bounds[1].start + 8400 + extra + k, message: [0x66; 32],
        }).collect();
        let _ = eng.handle_derive_r0(&DeriveR0Request { items }).unwrap();
        extra += n;
    }
    nonce += 1;
    eng.handle_admin(&make_admin_env(&ed_sk, nonce, NetworkClass::Mainnet, &AdminAction::DisableKey { slot_id: v0.slot_id })).unwrap();
    let v1_ok = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id: v1.slot_id, leaf_index: bounds[1].start + 100, message: [0x77; 32] }],
    }).unwrap();
    assert!(matches!(v1_ok.results[0], TaResult::Ok(_)));

    // 4. UpdateEpochLease pruning: fill 8192 leaves on v1 in epochs 0..64, roll lease to [100..400] -> epoch 100 succeeds!
    derive_r0_range(&mut eng, v1.slot_id, bounds[1].start + 101, 8191, 0x88);
    nonce += 1;
    eng.handle_admin(&make_admin_env(
        &ed_sk, nonce, NetworkClass::Mainnet,
        &AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 100, max_epoch: 400 } },
    )).unwrap();
    let v1_after = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id: v1.slot_id, leaf_index: bounds[0].start + 100, message: [0x99; 32] }],
    }).unwrap();
    assert!(matches!(v1_after.results[0], TaResult::Ok(_)));
}

#[test]
fn r2_l3_sequential_token_bucket_stays_capped_at_8_after_3_days_idle() {
    let mut guard = IntraBootBurstGuard::new();
    let slot_id = ValidatorSlotId(0);
    let spe = 32;

    // Consume 1 initial sequential duty at t=0 -> bucket drops 8 -> 7.
    guard.check(slot_id, 32, None, 0, spe, true, 0).unwrap();
    guard.commit(slot_id, 32, None, 0, true, 0);

    // Advance Secure World clock by 3 full days (259_200_000 ms) of idle uptime!
    let three_days_ms: u64 = 3 * 24 * 60 * 60 * 1_000;
    for i in 0..SEQ_DUTY_BURST_ALLOWANCE {
        guard.check(slot_id, 32, None, 0, spe, true, three_days_ms)
            .unwrap_or_else(|e| panic!("burst duty {i} after 3 days idle should pass: {e:?}"));
        guard.commit(slot_id, 32, None, 0, true, three_days_ms);
    }
    // 9th sequential duty in the same instant MUST fail BurstRateExceeded (NOT accumulated 86,400 credits!).
    assert_eq!(guard.check(slot_id, 32, None, 0, spe, true, three_days_ms), Err(TaError::BurstRateExceeded));

    // Advancing by MS_PER_SEQ_DUTY - 1 ms still fails; advancing full MS_PER_SEQ_DUTY refills +1 token!
    assert_eq!(guard.check(slot_id, 32, None, 0, spe, true, three_days_ms + MS_PER_SEQ_DUTY - 1), Err(TaError::BurstRateExceeded));
    let t_refill = three_days_ms + MS_PER_SEQ_DUTY;
    guard.check(slot_id, 32, None, 0, spe, true, t_refill).unwrap();
    guard.commit(slot_id, 32, None, 0, true, t_refill);
    assert_eq!(guard.check(slot_id, 32, None, 0, spe, true, t_refill), Err(TaError::BurstRateExceeded));
}
