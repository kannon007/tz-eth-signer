//! Shared XMSS height-16 tree export & randomizer grinding helpers for Stage 2 tests.

use tz_signer_core::crypto::xmss;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

pub fn host_grind_c(pp: &[u8; 16], leaf_index: u32, msg: &Bytes32, base: [u8; 16]) -> u32 {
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

pub fn export_xmss_tree(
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
            leaves[(c as usize) * 1024 + i]
                .copy_from_slice(&resp.leaves_bytes[i * 16..(i + 1) * 16]);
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

pub fn heap_path_16(heap: &[[u8; 16]], local_k: usize) -> [[u8; 16]; 16] {
    let mut path = [[0u8; 16]; 16];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[((65_536 + local_k) >> l) ^ 1];
    }
    path
}
