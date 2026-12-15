//! Shared VRF height-16 tree export helpers for Stage 2 tests.

use tz_signer_core::crypto::vrf;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

pub fn export_vrf_tree(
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
            leaves[(c as usize) * 1024 + i]
                .copy_from_slice(&resp.leaves_bytes[i * 32..(i + 1) * 32]);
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

pub fn heap_path_32(heap: &[Bytes32], local_k: usize) -> [Bytes32; 16] {
    let mut path = [[0u8; 32]; 16];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[((65_536 + local_k) >> l) ^ 1];
    }
    path
}
