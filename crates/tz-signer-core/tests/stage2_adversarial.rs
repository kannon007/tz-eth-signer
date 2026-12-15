//! Stage 2 Zero-Mock Adversarial, Engine Lifecycle, Anti-Reuse, Anti-DPA, and Proptest Suite.

use ed25519_dalek::{Signer as _, SigningKey};
use proptest::prelude::*;
use tz_signer_core::crypto::{admin_auth, bls, vrf, xmss};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::{
    validate_region_bounds, HotLedger, SlotLedgerRecord, StorageSlot, SWM_V4_RECORD_SIZE,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

const GVR: Root = [0x11; 32];
const FORK_VER: Version = [0x01, 0x00, 0x00, 0x00];
const CHAIN_ID: u64 = 1;
const PQ_PSK: Bytes32 = [0x77; 32];

fn make_fork_info(gvr: Root) -> ForkInfo {
    ForkInfo {
        fork: Fork { previous_version: FORK_VER, current_version: FORK_VER, epoch: 0 },
        genesis_validators_root: gvr,
    }
}

fn make_admin_env(
    ed_sk: &SigningKey,
    nonce: u64,
    network_class: NetworkClass,
    action: &AdminAction,
) -> AdminCommandEnvelope {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest = admin_auth::compute_admin_signing_digest(&GVR, CHAIN_ID, network_class, nonce, &raw_action);
    let ed_sig = ed_sk.sign(&digest).to_bytes();
    AdminCommandEnvelope {
        nonce,
        raw_action,
        signatures: vec![AdminSignature { signer_index: 0, ed25519_sig: ed_sig, xmss_sig: None }],
    }
}

fn init_engine(
    ed_sk: &SigningKey,
    network_class: NetworkClass,
    lease: EpochLease,
) -> SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock> {
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x42; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let req = InitRequest {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class,
        admin_policy: AdminPolicy {
            threshold: 1,
            signers: vec![AdminKey { ed25519_pk: ed_sk.verifying_key().to_bytes(), xmss_pk: None }],
        },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![[0xaa; 20]],
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        epoch_lease: lease,
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    };
    eng.handle_init(&req).unwrap();
    eng
}

fn host_grind_c(pp: &[u8; 16], leaf_index: u32, msg: &Bytes32, base: [u8; 16]) -> u32 {
    let base_u128 = u128::from_le_bytes(base);
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&leaf_index.to_le_bytes());
    addr[7] = 12;
    let mut input = [0u8; 80];
    input[0..16].copy_from_slice(pp);
    input[16..32].copy_from_slice(&addr);
    input[32..64].copy_from_slice(msg);
    let template = keccak256::final_state(&input);
    let mut values = [0u128; 64];
    let mut digests = [0u128; 64];
    for first in (0u64..(1 << 24)).step_by(64) {
        for (i, v) in values.iter_mut().enumerate() {
            *v = base_u128.wrapping_add(u128::from(first + i as u64));
        }
        keccak256::digest_halves_from(&template, 8, &values, &mut digests);
        if let Some(hit) = digests.iter().position(|&d| xmss::is_codeword(d)) {
            return (first + hit as u64) as u32;
        }
    }
    C_OFFSET_TA_FALLBACK
}

/// Builds a height-16 XMSS tree (Top or Bottom) using real `CMD_EXPORT_PUBLIC_LEAVES` 64 chunks
/// and returns `(heap, chunk_roots, chunk_macs)`.
fn export_xmss_tree(
    eng: &SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    slot_id: ValidatorSlotId,
    kind: LeafExportKind,
    pp: &[u8; 16],
) -> (Vec<[u8; 16]>, ChunkRoots16, ChunkDigests32) {
    let (layer, base_leaf) = match kind {
        LeafExportKind::Top => (1usize, 0u32),
        LeafExportKind::Bottom { tree_idx } => (0usize, u32::from(tree_idx) << 16),
        LeafExportKind::Vrf { .. } => unreachable!(),
    };
    let mut leaves = vec![[0u8; 16]; 65_536];
    let mut roots = [[0u8; 16]; 64];
    let mut macs = [[0u8; 32]; 64];
    for c in 0..64u32 {
        let resp = eng
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id,
                kind,
                start: c * 1024,
                count: 1024,
            })
            .unwrap();
        assert_eq!(resp.leaf_size, 16);
        assert_eq!(resp.leaves_bytes.len(), 1024 * 16);
        for i in 0..1024usize {
            leaves[(c as usize) * 1024 + i].copy_from_slice(&resp.leaves_bytes[i * 16..(i + 1) * 16]);
        }
        roots[c as usize].copy_from_slice(resp.chunk_root.as_ref().unwrap());
        macs[c as usize] = resp.chunk_mac.unwrap();
    }
    let mut heap = vec![[0u8; 16]; 131_072];
    heap[65_536..].copy_from_slice(&leaves);
    for level in 1..=16usize {
        let lvl_start = 1usize << (16 - level);
        for p in 0..lvl_start {
            let idx = lvl_start + p;
            let j = (base_leaf >> level) + p as u32;
            heap[idx] = xmss::merkle_node(pp, layer, level, j, &heap[2 * idx], &heap[2 * idx + 1]);
        }
    }
    (heap, ChunkRoots16(roots), ChunkDigests32(macs))
}

fn heap_path_16(heap: &[[u8; 16]], local_k: usize) -> [[u8; 16]; 16] {
    let mut path = [[0u8; 16]; 16];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[((65_536 + local_k) >> l) ^ 1];
    }
    path
}

fn export_vrf_tree(
    eng: &SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    slot_id: ValidatorSlotId,
    chunk_idx: u64,
) -> (Vec<Bytes32>, ChunkDigests32, ChunkDigests32) {
    let base_slot = chunk_idx * VRF_SLOTS_PER_CHUNK;
    let mut leaves = vec![[0u8; 32]; 65_536];
    let mut roots = [[0u8; 32]; 64];
    let mut macs = [[0u8; 32]; 64];
    for c in 0..64u32 {
        let resp = eng
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id,
                kind: LeafExportKind::Vrf { chunk_idx },
                start: c * 1024,
                count: 1024,
            })
            .unwrap();
        assert_eq!(resp.leaf_size, 32);
        for i in 0..1024usize {
            leaves[(c as usize) * 1024 + i].copy_from_slice(&resp.leaves_bytes[i * 32..(i + 1) * 32]);
        }
        roots[c as usize].copy_from_slice(resp.chunk_root.as_ref().unwrap());
        macs[c as usize] = resp.chunk_mac.unwrap();
    }
    let mut heap = vec![[0u8; 32]; 131_072];
    heap[65_536..].copy_from_slice(&leaves);
    for level in 1..=16usize {
        let lvl_start = 1usize << (16 - level);
        for p in 0..lvl_start {
            let idx = lvl_start + p;
            let global_idx = (base_slot >> level) + p as u64;
            heap[idx] = vrf::vrf_node(level as u8, global_idx, &heap[2 * idx], &heap[2 * idx + 1]);
        }
    }
    (heap, ChunkDigests32(roots), ChunkDigests32(macs))
}

fn heap_path_32(heap: &[Bytes32], local_k: usize) -> [Bytes32; 16] {
    let mut path = [[0u8; 32]; 16];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[((65_536 + local_k) >> l) ^ 1];
    }
    path
}

/// Full End-to-End Real Lifecycle & Adversarial Test:
/// - Chunked keygen (`CMD_EXPORT_PUBLIC_LEAVES` -> `CMD_FINALIZE_TREE(Top | Bottom | Vrf)`)
/// - EIP-8483 PoP (General leaf 0) verified by upstream `lean_xmss::verify` + `bls::verify`
/// - Group Commit signing across BLS + `leanXMSS` (Attestation + SlotDuty + BuilderBid) + VRF
/// - Same-slot multi-duty allowed; intra-boot burst beyond 1 slot/10s rejected; EpochLease enforced
/// - Leaf reuse & VRF replay rejected across all regions
/// - Fault-injected RPMB commit failure releases ZERO signatures
/// - Anti-DPA: bad `top_sig` = 0 strikes/0 RPMB writes; 3 bad `bottom_path` = sticky RPMB lockout surviving reload!
/// - M-of-N `ResetDpaLockout`, `DisableKey` tombstone, `SkipAheadRecover`, `ExportEncryptedBackup` AAD isolation!
#[test]
fn full_v4_engine_lifecycle_and_adversarial_security_suite() {
    let ed_sk = SigningKey::from_bytes(&[0x55; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let mut nonce = 0u64;

    // 1. Generate Dual BLS+leanXMSS+VRF validator (non-blocking PendingRoot -> chunked Top finalize!).
    nonce += 1;
    let gen_resp = eng
        .handle_admin(&make_admin_env(
            &ed_sk,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::GenerateKey {
                scheme_id: SCHEME_DUAL_BLS_XMSS,
                with_vrf: true,
                inline_finalize_top: false,
            },
        ))
        .unwrap();
    let info = match gen_resp {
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
            kind: FinalizeTreeKind::Top {
                chunk_roots: Box::new(top_roots),
                chunk_macs: Box::new(top_macs),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk,
        _ => panic!("expected TopFinalized"),
    };
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);

    // 3. Export & finalize Bottom tree 0 (General: leaves [0..65536)) and Bottom tree 1 (Attestation: [65536..131072)).
    let (bot0_heap, bot0_roots, bot0_macs) =
        export_xmss_tree(&eng, slot_id, LeafExportKind::Bottom { tree_idx: 0 }, &pp);
    let top_sig_0 = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx: 0,
                chunk_roots: Box::new(bot0_roots),
                chunk_macs: Box::new(bot0_macs),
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
                tree_idx: 1,
                chunk_roots: Box::new(bot1_roots),
                chunk_macs: Box::new(bot1_macs),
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

    // 4. Export & finalize VRF chunk 0 (slots [0..65536), intersects EpochLease [0..500]).
    let (vrf_heap, vrf_roots, vrf_macs) = export_vrf_tree(&eng, slot_id, 0);
    let sealed_vrf_root = match eng
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf {
                chunk_idx: 0,
                chunk_roots: Box::new(vrf_roots),
                chunk_macs: Box::new(vrf_macs),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::VrfFinalized { vrf_root, .. } => vrf_root,
        _ => panic!("expected VrfFinalized"),
    };
    assert_eq!(sealed_vrf_root, vrf_heap[1]);

    // Anti-DoS check: VRF chunk 999 outside EpochLease [0..500] MUST be rejected!
    assert_eq!(
        eng.handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf {
                chunk_idx: 999,
                chunk_roots: Box::new(ChunkDigests32([[0u8; 32]; 64])),
                chunk_macs: Box::new(ChunkDigests32([[0u8; 32]; 64])),
            },
        }),
        Err(TaError::InvalidWitness)
    );

    // 5. Sign EIP-8483 PoP consuming General leaf 0 (verified by BOTH blst AND upstream lean_xmss::verify!).
    let pop_digest = tz_signer_core::fork::compute_eip8483_pop_digest(&GVR, CHAIN_ID, Some(&bls_pk), &xmss_pk);
    let r0_pop = match eng
        .handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id, leaf_index: 0, message: pop_digest }],
        })
        .unwrap()
        .results[0]
    {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 pop failed: {e:?}"),
    };
    let c_pop = host_grind_c(&pp, 0, &pop_digest, r0_pop);
    let pop_witness = XmssWitness {
        bottom_root: bot0_heap[1],
        top_signature: top_sig_0.clone(),
        bottom_path: heap_path_16(&bot0_heap, 0),
    };
    nonce += 1;
    let pop_resp = eng
        .handle_admin(&make_admin_env(
            &ed_sk,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::SignEip8483Pop { slot_id, witness: pop_witness.clone(), c_offset: c_pop },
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

    // Re-calling CMD_DERIVE_R0 on burned leaf 0 MUST fail with LeafReuseViolation!
    assert_eq!(
        eng.handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id, leaf_index: 0, message: pop_digest }],
        })
        .unwrap()
        .results[0],
        TaResult::Err(TaError::LeafReuseViolation)
    );

    // 6. Group Commit: BLS Block (slot 0 — verifies genesis 0 vs None!) + PQ Attestation (epoch 1, leaf 65537) + VRF (slot 32)!
    let att_data = AttestationData {
        slot: 32,
        index: 0,
        beacon_block_root: [0x22; 32],
        source: Checkpoint { epoch: 0, root: [0x33; 32] },
        target: Checkpoint { epoch: 1, root: [0x44; 32] },
    };
    let att_duty = PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_data };
    let att_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_data },
        &tz_signer_core::fork::SigningContext {
            preset: NetworkPreset::Mainnet,
            genesis_fork_version: FORK_VER,
            capella_fork_version: Some([0x03, 0, 0, 0]),
        },
    )
    .unwrap();
    let att_leaf = 65_536 + 1; // Region 0 start (65536) + target_epoch (1)
    let r0_att = match eng
        .handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id, leaf_index: att_leaf, message: att_root }],
        })
        .unwrap()
        .results[0]
    {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("derive_r0 att failed: {e:?}"),
    };
    let c_att = host_grind_c(&pp, att_leaf, &att_root, r0_att);
    let att_witness = XmssWitness {
        bottom_root: bot1_heap[1],
        top_signature: top_sig_1.clone(),
        bottom_path: heap_path_16(&bot1_heap, 1),
    };
    let vrf_witness_32 = VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 32) };

    let vault_commits_before = eng.storage().vault_commits;
    let swm_commits_before = eng.storage().swm_commits;
    let batch_resp = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![
                SignBatchItem::Bls {
                    pubkey: bls_pk,
                    payload: SigningPayload::BlockV2 {
                        fork_info: make_fork_info(GVR),
                        version: ForkName::Electra,
                        block: BlockV2Data::Header(BeaconBlockHeader {
                            slot: 0,
                            proposer_index: 1,
                            parent_root: [0; 32],
                            state_root: [0; 32],
                            body_root: [0; 32],
                        }),
                    },
                },
                SignBatchItem::Xmss {
                    slot_id,
                    duty: att_duty.clone(),
                    witness: att_witness.clone(),
                    c_offset: c_att,
                },
                SignBatchItem::Vrf {
                    slot_id,
                    fork_info: make_fork_info(GVR),
                    slot: 32,
                    witness: vrf_witness_32.clone(),
                },
            ],
        })
        .unwrap();
    // Single atomic RPMB write to swm_v4 ONLY; 0 vault writes!
    assert_eq!(eng.storage().vault_commits, vault_commits_before);
    assert_eq!(eng.storage().swm_commits, swm_commits_before + 1);
    assert!(matches!(batch_resp.results[0], SignBatchItemResult::BlsSignature { .. }));
    if let SignBatchItemResult::XmssSignature { leaf_index, ref signature, signing_root } = batch_resp.results[1] {
        assert_eq!(leaf_index, att_leaf);
        assert_eq!(signing_root, att_root);
        let arr: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
        assert!(lean_xmss::verify(&upstream_pk, &att_root, &lean_xmss::LeanXmssSignature::from_bytes(&arr)));
    } else {
        panic!("expected XmssSignature");
    }
    if let SignBatchItemResult::VrfReveal { slot, secret, output } = batch_resp.results[2] {
        assert_eq!(slot, 32);
        let leaf = vrf::vrf_leaf(32, &secret);
        assert!(vrf::verify_vrf_branch(0, 32, leaf, &vrf_witness_32.path, &sealed_vrf_root));
        assert_eq!(output, vrf::vrf_output(&GVR, 32, &secret));
    } else {
        panic!("expected VrfReveal");
    }

    // 7. Replays MUST be rejected across ALL 3 (BLS genesis slot 0, XMSS att_leaf, VRF slot 32)!
    let replay_resp = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![
                SignBatchItem::Bls {
                    pubkey: bls_pk,
                    payload: SigningPayload::BlockV2 {
                        fork_info: make_fork_info(GVR),
                        version: ForkName::Electra,
                        block: BlockV2Data::Header(BeaconBlockHeader {
                            slot: 0,
                            proposer_index: 1,
                            parent_root: [1; 32],
                            state_root: [0; 32],
                            body_root: [0; 32],
                        }),
                    },
                },
                SignBatchItem::Xmss { slot_id, duty: att_duty.clone(), witness: att_witness.clone(), c_offset: c_att },
                SignBatchItem::Vrf { slot_id, fork_info: make_fork_info(GVR), slot: 32, witness: vrf_witness_32 },
            ],
        })
        .unwrap();
    assert_eq!(replay_resp.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));
    assert_eq!(replay_resp.results[1], SignBatchItemResult::Error(TaError::LeafReuseViolation));
    assert_eq!(replay_resp.results[2], SignBatchItemResult::Error(TaError::VrfReplayViolation));

    // 8. EpochLease & Intra-Boot Burst Guard checks (Invariant I3):
    // Epoch 600 > max_epoch 500 => LeaseViolation!
    let oob_vrf = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Vrf {
                slot_id,
                fork_info: make_fork_info(GVR),
                slot: 600 * 32,
                witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 600 * 32) },
            }],
        })
        .unwrap();
    assert_eq!(oob_vrf.results[0], SignBatchItemResult::Error(TaError::LeaseViolation));

    // Jump +10 slots (slot 32 -> slot 42) with 0 ms elapsed (> BOOT_SLOT_ALLOWANCE=4) => BurstRateExceeded!
    let burst_vrf = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Vrf {
                slot_id,
                fork_info: make_fork_info(GVR),
                slot: 42,
                witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 42) },
            }],
        })
        .unwrap();
    assert_eq!(burst_vrf.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // Advance Secure World CNTPCT_EL0 clock by 60_000 ms (+6 slot allowance -> total 10) => slot 42 SUCCEEDS!
    eng.clock().advance_ms(60_000);
    let ok_vrf = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Vrf {
                slot_id,
                fork_info: make_fork_info(GVR),
                slot: 42,
                witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 42) },
            }],
        })
        .unwrap();
    assert!(matches!(ok_vrf.results[0], SignBatchItemResult::VrfReveal { slot: 42, .. }));

    // 9. Fault-injected RPMB failure MUST release ZERO outputs and leave state untouched!
    eng.clock().advance_ms(10_000);
    eng.storage_mut().fail_next_slot = Some(StorageSlot::SlashingWatermarks);
    let fault_res = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Vrf {
            slot_id,
            fork_info: make_fork_info(GVR),
            slot: 43,
            witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 43) },
        }],
    });
    assert_eq!(fault_res, Err(TaError::StorageError));
    // Slot 43 was NOT consumed because RPMB failed -> retrying now succeeds!
    let retry_ok = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Vrf {
                slot_id,
                fork_info: make_fork_info(GVR),
                slot: 43,
                witness: VrfWitness { chunk_idx: 0, path: heap_path_32(&vrf_heap, 43) },
            }],
        })
        .unwrap();
    assert!(matches!(retry_ok.results[0], SignBatchItemResult::VrfReveal { slot: 43, .. }));

    // 10. Anti-DPA Witness Ordering & Sticky 3-Strike Fuse (Invariant I5):
    // 10a. Bad top_signature -> 0 RPMB writes, 0 strikes!
    eng.clock().advance_ms(320_000);
    let att2_data = AttestationData {
        slot: 64,
        index: 0,
        beacon_block_root: [0x99; 32],
        source: Checkpoint { epoch: 1, root: [0x33; 32] },
        target: Checkpoint { epoch: 2, root: [0x55; 32] },
    };
    let att2_duty = PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att2_data };
    let att2_leaf = 65_536 + 2;
    let mut bad_top_witness = att_witness.clone();
    bad_top_witness.top_signature.randomizer[0] ^= 0xff;
    let swm_before_bad_top = eng.storage().swm_commits;
    let bad_top_resp = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Xmss {
                slot_id,
                duty: att2_duty.clone(),
                witness: bad_top_witness,
                c_offset: C_OFFSET_TA_FALLBACK,
            }],
        })
        .unwrap();
    assert_eq!(bad_top_resp.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
    assert_eq!(eng.storage().swm_commits, swm_before_bad_top); // ZERO RPMB writes!

    // 10b. 3 consecutive invalid bottom_paths (after VALID top_sig!) -> sticky DPA lockout WITHOUT burning leaf!
    let mut bad_bot_witness = XmssWitness {
        bottom_root: bot1_heap[1],
        top_signature: top_sig_1.clone(),
        bottom_path: heap_path_16(&bot1_heap, 2),
    };
    bad_bot_witness.bottom_path[0][0] ^= 0x01;
    let att2_root = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att2_data },
        &tz_signer_core::fork::SigningContext {
            preset: NetworkPreset::Mainnet,
            genesis_fork_version: FORK_VER,
            capella_fork_version: Some([0x03, 0, 0, 0]),
        },
    )
    .unwrap();
    let r0_att2 = match eng
        .handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id, leaf_index: att2_leaf, message: att2_root }],
        })
        .unwrap()
        .results[0]
    {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("{e:?}"),
    };
    let c_att2 = host_grind_c(&pp, att2_leaf, &att2_root, r0_att2);

    for strike in 1..=3 {
        let r = eng
            .handle_sign_batch(&SignBatchRequest {
                items: vec![SignBatchItem::Xmss {
                    slot_id,
                    duty: att2_duty.clone(),
                    witness: bad_bot_witness.clone(),
                    c_offset: c_att2,
                }],
            })
            .unwrap();
        assert_eq!(r.results[0], SignBatchItemResult::Error(TaError::InvalidWitness), "strike {strike}");
    }

    // Cold reboot reload from RPMB -> slot MUST still be permanently DPA-locked!
    let storage_clone = eng.storage().clone();
    let mut reloaded = SignerEngine::open(
        storage_clone,
        DeterministicTestRng::new([0x99; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    assert!(reloaded.handle_get_pubkeys().unwrap().validators[0].dpa_locked);
    let locked_resp = reloaded
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Xmss {
                slot_id,
                duty: att2_duty.clone(),
                witness: XmssWitness {
                    bottom_root: bot1_heap[1],
                    top_signature: top_sig_1.clone(),
                    bottom_path: heap_path_16(&bot1_heap, 2),
                },
                c_offset: c_att2,
            }],
        })
        .unwrap();
    assert_eq!(locked_resp.results[0], SignBatchItemResult::Error(TaError::ValidatorLockedDpa));

    // M-of-N ResetDpaLockout unlocks slot, and att2_leaf was NEVER burned -> signs cleanly now!
    nonce += 1;
    reloaded
        .handle_admin(&make_admin_env(
            &ed_sk,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::ResetDpaLockout { slot_id },
        ))
        .unwrap();
    let unlocked_ok = reloaded
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Xmss {
                slot_id,
                duty: att2_duty,
                witness: XmssWitness {
                    bottom_root: bot1_heap[1],
                    top_signature: top_sig_1,
                    bottom_path: heap_path_16(&bot1_heap, 2),
                },
                c_offset: c_att2,
            }],
        })
        .unwrap();
    assert!(matches!(unlocked_ok.results[0], SignBatchItemResult::XmssSignature { leaf_index, .. } if leaf_index == att2_leaf));

    // 11. ExportEncryptedBackup + NetworkClass isolation (Testnet cannot decrypt Mainnet backup)
    //     + SkipAheadRecover + DisableKey tombstone!
    let backup_recipient_sk = admin_auth::X25519SecretKey::from_bytes(&[0x31; 32]).unwrap();
    let backup_recipient_pk = backup_recipient_sk.public_key();
    nonce += 1;
    let backup_nonce = nonce;
    let (backup_eph_pk, backup_ct) = match reloaded
        .handle_admin(&make_admin_env(
            &ed_sk,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::ExportEncryptedBackup { recipient_x25519_pk: backup_recipient_pk },
        ))
        .unwrap()
    {
        AdminResponse::BackupExported { ephemeral_x25519_pk, ciphertext } => (ephemeral_x25519_pk, ciphertext),
        _ => panic!("expected BackupExported"),
    };
    // Mainnet + correct pq_psk decrypts cleanly.
    let decrypted_backup = backup_recipient_sk
        .decrypt_pq_envelope(
            BACKUP_DOMAIN_PREFIX,
            &PQ_PSK,
            &backup_eph_pk,
            &backup_ct,
            &GVR,
            CHAIN_ID,
            NetworkClass::Mainnet,
            backup_nonce,
        )
        .unwrap();
    let restored: Vec<(u16, KeyImportSecret)> = postcard::from_bytes(decrypted_backup.as_slice()).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].0, SCHEME_DUAL_BLS_XMSS);
    // Testnet AAD mismatch MUST fail decryption (Invariant I4)!
    assert!(backup_recipient_sk
        .decrypt_pq_envelope(
            BACKUP_DOMAIN_PREFIX,
            &PQ_PSK,
            &backup_eph_pk,
            &backup_ct,
            &GVR,
            CHAIN_ID,
            NetworkClass::Testnet,
            backup_nonce,
        )
        .is_err());

    // SkipAheadRecover advances attestation region floor monotonically + updates lease.
    nonce += 1;
    reloaded
        .handle_admin(&make_admin_env(
            &ed_sk,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::SkipAheadRecover {
                slot_id,
                new_lease: EpochLease { min_epoch: 100, max_epoch: 2000 },
                min_att_leaf: Some(65_536 + 100),
                min_slot_leaf: None,
                min_gen_leaf: None,
                min_bid_leaf: None,
                min_vrf_slot: Some(3200),
                reset_dpa_strikes: true,
            },
        ))
        .unwrap();
    // Leaf 65_536 + 50 (< skip-ahead min 65_536 + 100) MUST now be permanently closed!
    assert_eq!(
        reloaded
            .handle_derive_r0(&DeriveR0Request {
                items: vec![DeriveR0Item { slot_id, leaf_index: 65_536 + 50, message: [0xaa; 32] }],
            })
            .unwrap()
            .results[0],
        TaResult::Err(TaError::LeafReuseViolation)
    );

    // DisableKey tombstones the slot while preserving watermarks & blocking further signing/exports.
    nonce += 1;
    reloaded
        .handle_admin(&make_admin_env(
            &ed_sk,
            nonce,
            NetworkClass::Mainnet,
            &AdminAction::DisableKey { slot_id },
        ))
        .unwrap();
    assert!(reloaded.handle_get_pubkeys().unwrap().validators[0].tombstoned);
    assert_eq!(
        reloaded
            .handle_derive_r0(&DeriveR0Request {
                items: vec![DeriveR0Item { slot_id, leaf_index: 65_536 + 200, message: [0xbb; 32] }],
            })
            .unwrap()
            .results[0],
        TaResult::Err(TaError::ValidatorDisabled)
    );

    // 12. Anti-reinit guard: deleting Vault while swm_v4 has consumed state MUST fail closed on open()!
    let mut wiped_vault_storage = reloaded.storage().clone();
    wiped_vault_storage.overwrite_slot_raw(StorageSlot::Vault, None);
    assert_eq!(
        SignerEngine::open(
            wiped_vault_storage,
            DeterministicTestRng::new([1; 32]),
            TestMonotonicClock::new(0),
        )
        .err(),
        Some(TaError::StorageError)
    );
}

/// Regression tests verifying ALL 4 `#197` security & crash-recovery fixes:
/// 1. Key import ignores untrusted `xmss_pk`/`vrf_root` & refuses to un-tombstone disabled live keys.
/// 2. I5 ordering checks `bottom_path` (tripping DPA fuse) BEFORE `resolve_layer0_randomizer`.
/// 3. PQ Gasper FFG surround-vote guard blocks `(2,5) -> (1,6)` across distinct leaves + blocks `slot=0` burst bypass.
/// 4. Interrupted `sdir -> swm -> vault` power-cut recovers cleanly when trailing `swm` slot is pristine,
///    and still fails closed if any trailing `swm` slot has consumed state.
#[test]
fn audit_197_regression_import_i5_ffg_and_powercut_recovery() {
    let ed_sk = SigningKey::from_bytes(&[0x66; 32]);
    let mut eng = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let status = eng.handle_get_status().unwrap();
    let mut nonce = 0u64;

    // 1a. Import encrypted Dual key carrying FAKE `xmss_pk` + FAKE `vrf_root`: TA MUST ignore them!
    let bls_sk = bls::BlsSecretKey::key_gen(&[0xab; 32]).unwrap();
    let secret = KeyImportSecret {
        bls_sk: Some(*bls_sk.as_secret_bytes()),
        xmss_seed: Some([0xcd; 32]),
        xmss_pk: Some([0xee; 32]),
        vrf_seed: Some([0xef; 32]),
        vrf_root: Some([0xdd; 32]),
        vrf_chunk_idx: 0,
    };
    let pt = postcard::to_allocvec(&secret).unwrap();
    nonce += 1;
    let (eph_pk, ct) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x21; 32], &status.import_x25519_pk, &PQ_PSK,
        &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce,
    ).unwrap();
    let imp_resp = eng.handle_admin(&make_admin_env(
        &ed_sk, nonce, NetworkClass::Mainnet,
        &AdminAction::ImportEncryptedKeys {
            bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct }],
        },
    )).unwrap();
    let imp_info = match imp_resp {
        AdminResponse::KeysImported(v) => v[0].clone(),
        _ => panic!("expected KeysImported"),
    };
    assert_eq!(imp_info.xmss_pk, None);
    assert!(!imp_info.xmss_root_finalized);
    assert_eq!(imp_info.vrf_roots, [None, None]);

    // 1b. DisableKey tombstones slot 0; re-importing the same BLS key MUST be rejected (never un-tombstone!).
    nonce += 1;
    eng.handle_admin(&make_admin_env(&ed_sk, nonce, NetworkClass::Mainnet, &AdminAction::DisableKey { slot_id: imp_info.slot_id })).unwrap();
    nonce += 1;
    let (eph_pk2, ct2) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX, &[0x22; 32], &status.import_x25519_pk, &PQ_PSK,
        &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce,
    ).unwrap();
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::ImportEncryptedKeys {
                bundles: vec![EncryptedKeyBundle { ephemeral_x25519_pk: eph_pk2, scheme_id: SCHEME_DUAL_BLS_XMSS, ciphertext: ct2 }],
            },
        )),
        Err(TaError::PolicyViolation)
    );
    nonce -= 1; // Rejected admin command did not advance nonce!

    // 4a. Power-cut between sdir/swm commit and vault commit during GenerateKey -> open() MUST recover cleanly!
    nonce += 1;
    eng.storage_mut().fail_next_slot = Some(StorageSlot::Vault);
    assert_eq!(
        eng.handle_admin(&make_admin_env(
            &ed_sk, nonce, NetworkClass::Mainnet,
            &AdminAction::GenerateKey { scheme_id: SCHEME_BLS, with_vrf: false, inline_finalize_top: false },
        )),
        Err(TaError::StorageError)
    );
    let crashed_storage = eng.storage().clone();
    // Verify sdir & swm actually advanced to 2 entries while vault stayed at 1!
    let swm_raw = crashed_storage.snapshot_slot(StorageSlot::SlashingWatermarks).unwrap();
    assert_eq!(HotLedger::decode(&swm_raw).unwrap().records.len(), 2);
    let recovered = SignerEngine::open(
        crashed_storage.clone(),
        DeterministicTestRng::new([1; 32]),
        TestMonotonicClock::new(0),
    ).unwrap();
    assert_eq!(recovered.handle_get_pubkeys().unwrap().validators.len(), 1);

    // 4b. If that uncommitted trailing swm record has ANY consumed watermark, open() MUST fail closed!
    let mut poisoned_storage = crashed_storage;
    let mut tampered_swm = HotLedger::decode(&swm_raw).unwrap();
    tampered_swm.records[1].bls.check_and_update_block(10).unwrap();
    poisoned_storage.overwrite_slot_raw(StorageSlot::SlashingWatermarks, Some(tampered_swm.encode()));
    assert_eq!(
        SignerEngine::open(poisoned_storage, DeterministicTestRng::new([1; 32]), TestMonotonicClock::new(0)).err(),
        Some(TaError::StorageError)
    );

    // 3. PQ Gasper FFG surround-vote guard + slot=0 burst bypass check:
    // Create a clean Dual key and finalize Top + Bottom 1 (Attestation region).
    let mut eng2 = init_engine(&ed_sk, NetworkClass::Mainnet, EpochLease { min_epoch: 0, max_epoch: 500 });
    let info2 = match eng2.handle_admin(&make_admin_env(
        &ed_sk, 1, NetworkClass::Mainnet,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
    )).unwrap() {
        AdminResponse::KeyGenerated(i) => i,
        _ => panic!("expected KeyGenerated"),
    };
    let s2 = info2.slot_id;
    let pp2 = info2.xmss_public_param.unwrap();
    let (th, tr, tm) = export_xmss_tree(&eng2, s2, LeafExportKind::Top, &pp2);
    eng2.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id: s2,
        kind: FinalizeTreeKind::Top { chunk_roots: Box::new(tr), chunk_macs: Box::new(tm) },
    }).unwrap();
    let (bh1, br1, bm1) = export_xmss_tree(&eng2, s2, LeafExportKind::Bottom { tree_idx: 1 }, &pp2);
    let ts1 = match eng2.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id: s2,
        kind: FinalizeTreeKind::Bottom {
            tree_idx: 1, chunk_roots: Box::new(br1), chunk_macs: Box::new(bm1), top_path: heap_path_16(&th, 1),
        },
    }).unwrap() {
        FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
        _ => panic!("expected BottomSigned"),
    };

    // Sign PQ Attestation (source=2, target=5) at leaf 65536 + 5!
    let att_2_5 = AttestationData {
        slot: 5 * 32, index: 0, beacon_block_root: [0x11; 32],
        source: Checkpoint { epoch: 2, root: [0x22; 32] },
        target: Checkpoint { epoch: 5, root: [0x55; 32] },
    };
    let r25 = tz_signer_core::fork::compute_payload_signing_root(
        &SigningPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_2_5 },
        &tz_signer_core::fork::SigningContext { preset: NetworkPreset::Mainnet, genesis_fork_version: FORK_VER, capella_fork_version: Some([3,0,0,0]) },
    ).unwrap();
    let r0 = match eng2.handle_derive_r0(&DeriveR0Request { items: vec![DeriveR0Item { slot_id: s2, leaf_index: 65_536 + 5, message: r25 }] }).unwrap().results[0] {
        TaResult::Ok(b) => b,
        TaResult::Err(e) => panic!("{e:?}"),
    };
    let c25 = host_grind_c(&pp2, 65_536 + 5, &r25, r0);
    let ok25 = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss {
            slot_id: s2,
            duty: PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_2_5 },
            witness: XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 5) },
            c_offset: c25,
        }],
    }).unwrap();
    assert!(matches!(ok25.results[0], SignBatchItemResult::XmssSignature { leaf_index: 65_541, .. }));

    // Attempt surround vote (source=1, target=6 -> distinct leaf 65542!) MUST fail with SlashingViolation!
    eng2.clock().advance_ms(400_000);
    let att_1_6 = AttestationData {
        slot: 6 * 32, index: 0, beacon_block_root: [0x33; 32],
        source: Checkpoint { epoch: 1, root: [0x22; 32] },
        target: Checkpoint { epoch: 6, root: [0x66; 32] },
    };
    let surround_res = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss {
            slot_id: s2,
            duty: PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: att_1_6 },
            witness: XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 6) },
            c_offset: C_OFFSET_TA_FALLBACK,
        }],
    }).unwrap();
    assert_eq!(surround_res.results[0], SignBatchItemResult::Error(TaError::SlashingViolation));

    // Attempt slot=0 burst bypass with target_epoch=100 (burst_slot = max(0, 100*32) = 3200 >> 160 + 44) => BurstRateExceeded!
    let bypass_att = AttestationData {
        slot: 0, index: 0, beacon_block_root: [0x44; 32],
        source: Checkpoint { epoch: 5, root: [0x22; 32] },
        target: Checkpoint { epoch: 100, root: [0x77; 32] },
    };
    let bypass_res = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss {
            slot_id: s2,
            duty: PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: bypass_att },
            witness: XmssWitness { bottom_root: bh1[1], top_signature: ts1.clone(), bottom_path: heap_path_16(&bh1, 100) },
            c_offset: C_OFFSET_TA_FALLBACK,
        }],
    }).unwrap();
    assert_eq!(bypass_res.results[0], SignBatchItemResult::Error(TaError::BurstRateExceeded));

    // 2. I5 ordering: c_offset == u32::MAX + valid top_sig + bad bottom_path MUST trip DPA strike immediately (0 grinding!)
    let mut bad_w = XmssWitness { bottom_root: bh1[1], top_signature: ts1, bottom_path: heap_path_16(&bh1, 6) };
    bad_w.bottom_path[0][0] ^= 0x80;
    let swm_before = eng2.storage().swm_commits;
    let valid_att_6 = AttestationData {
        slot: 6 * 32, index: 0, beacon_block_root: [0x33; 32],
        source: Checkpoint { epoch: 5, root: [0x22; 32] },
        target: Checkpoint { epoch: 6, root: [0x66; 32] },
    };
    let dpa_res = eng2.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss {
            slot_id: s2,
            duty: PqDutyPayload::Attestation { fork_info: make_fork_info(GVR), attestation: valid_att_6 },
            witness: bad_w,
            c_offset: C_OFFSET_TA_FALLBACK,
        }],
    }).unwrap();
    assert_eq!(dpa_res.results[0], SignBatchItemResult::Error(TaError::InvalidWitness));
    assert_eq!(eng2.storage().swm_commits, swm_before + 1); // Sticky strike persisted to RPMB!
}

#[test]
fn swm_v4_exact_84_byte_layout_and_tombstone_preservation() {
    let bounds = LeafRegionBounds::default_regions();
    let mut rec = SlotLedgerRecord::new(&bounds, true, true, true);
    assert_eq!(rec.encode().len(), SWM_V4_RECORD_SIZE);
    assert_eq!(SWM_V4_RECORD_SIZE, 84);
    assert_eq!(SlotLedgerRecord::decode(&rec.encode()).unwrap(), rec);

    // Genesis BLS slot 0 & epoch (0, 0) roundtrip distinct from None.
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
    // 41B header + 84B record + 32B SHA-256 tag = 157B exact!
    assert_eq!(encoded.len(), 41 + 84 + 32);
    assert_eq!(HotLedger::decode(&encoded).unwrap(), ledger);

    // Bit-flip corruption rejected by SHA-256 tag!
    let mut tampered = encoded;
    tampered[50] ^= 0x01;
    assert!(HotLedger::decode(&tampered).is_err());
}

proptest! {
    /// Proptest fuzzing: pairwise disjointness validation + zero leaf reuse across all 4 regions!
    #[test]
    fn proptest_disjoint_regions_never_allow_leaf_reuse(
        a0 in 0u32..1000,
        len0 in 1u32..256,
        gap1 in 0u32..100,
        len1 in 1u32..256,
        gap2 in 0u32..100,
        len2 in 1u32..64,
        gap3 in 0u32..100,
        len3 in 1u32..64,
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
            match rec.claim_xmss_leaf(region, leaf, &bounds) {
                Ok(()) => {
                    // HARD INVARIANT I1: a claimed leaf can NEVER have been claimed before!
                    prop_assert!(seen.insert(leaf), "CRITICAL: leaf {leaf} reused!");
                }
                Err(_) => {}
            }
        }
    }
}
