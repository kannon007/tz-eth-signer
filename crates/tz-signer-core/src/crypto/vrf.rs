//! Height-16 Keccak-256 Merkle-RANDAO VRF (`65,536` slots/chunk, 32-byte digests, 0 heap alloc).

use subtle::ConstantTimeEq;
use tz_signer_wire::{Bytes32, Root, VRF_SLOTS_PER_CHUNK, VRF_TREE_HEIGHT};
use zeroize::Zeroizing;

use crate::crypto::keccak_sponge::Keccak256;

const VRF_SECRET_DOMAIN: &[u8] = b"TZ-VRF-SECRET-V4";
const VRF_LEAF_DOMAIN: &[u8] = b"TZ-VRF-LEAF-V4";
const VRF_NODE_DOMAIN: &[u8] = b"TZ-VRF-NODE-V4";
const VRF_OUTPUT_DOMAIN: &[u8] = b"TZ-VRF-OUTPUT-V4";

/// Derives the 32-byte VRF preimage secret for `(vrf_seed, gvr, slot)` (zeroized on drop).
pub fn vrf_secret(vrf_seed: &Bytes32, gvr: &Root, slot: u64) -> Zeroizing<Bytes32> {
    let mut h = Keccak256::new();
    h.update(VRF_SECRET_DOMAIN)
        .update(vrf_seed)
        .update(gvr)
        .update(&slot.to_le_bytes());
    Zeroizing::new(h.finalize())
}

/// Derives the public 32-byte Merkle leaf commitment for `(slot, secret)`.
pub fn vrf_leaf(slot: u64, secret: &Bytes32) -> Bytes32 {
    let mut h = Keccak256::new();
    h.update(VRF_LEAF_DOMAIN)
        .update(&slot.to_le_bytes())
        .update(secret);
    h.finalize()
}

/// Derives the public leaf commitment directly from `(vrf_seed, gvr, slot)` without leaking `secret`.
pub fn vrf_public_leaf(vrf_seed: &Bytes32, gvr: &Root, slot: u64) -> Bytes32 {
    let secret = vrf_secret(vrf_seed, gvr, slot);
    vrf_leaf(slot, &secret)
}

/// Derives the 32-byte RANDAO output from `(gvr, slot, secret)`.
pub fn vrf_output(gvr: &Root, slot: u64, secret: &Bytes32) -> Bytes32 {
    let mut h = Keccak256::new();
    h.update(VRF_OUTPUT_DOMAIN)
        .update(gvr)
        .update(&slot.to_le_bytes())
        .update(secret);
    h.finalize()
}

/// Internal VRF Merkle parent binding `(level, global_idx, left, right)`.
#[inline]
pub fn vrf_node(level: u8, global_idx: u64, left: &Bytes32, right: &Bytes32) -> Bytes32 {
    let mut h = Keccak256::new();
    h.update(VRF_NODE_DOMAIN)
        .update(&[level])
        .update(&global_idx.to_le_bytes())
        .update(left)
        .update(right);
    h.finalize()
}

/// Verifies a height-16 VRF Merkle branch against `expected_root` with cross-chunk `global_idx = slot >> level`.
pub fn verify_vrf_branch(
    chunk_idx: u64,
    slot: u64,
    leaf: Bytes32,
    path: &[Bytes32; VRF_TREE_HEIGHT],
    expected_root: &Bytes32,
) -> bool {
    if slot / VRF_SLOTS_PER_CHUNK != chunk_idx {
        return false;
    }
    let mut cur = leaf;
    for (z, sibling) in path.iter().enumerate() {
        let level = (z + 1) as u8;
        let (left, right) = if ((slot >> z) & 1) == 0 {
            (&cur, sibling)
        } else {
            (sibling, &cur)
        };
        let global_idx = slot >> level;
        cur = vrf_node(level, global_idx, left, right);
    }
    bool::from(cur.ct_eq(expected_root))
}

/// Zero-allocation streaming height-`height` VRF Merkle root (`544 B` stack frontier).
pub fn fold_vrf_subtree(
    start_level: u8,
    height: usize,
    first_global_index: u64,
    mut next_item: impl FnMut(usize) -> Bytes32,
) -> Bytes32 {
    assert!(height <= VRF_TREE_HEIGHT);
    let count = 1usize << height;
    let mut stack = [[0u8; 32]; VRF_TREE_HEIGHT + 1];
    for i in 0..count {
        let mut cur = next_item(i);
        let mut idx = i;
        let mut rel_lvl = 0usize;
        while (idx & 1) == 1 {
            let left = stack[rel_lvl];
            let abs_level = start_level + (rel_lvl as u8) + 1;
            let global_idx = (first_global_index >> (rel_lvl + 1)) + (idx >> 1) as u64;
            cur = vrf_node(abs_level, global_idx, &left, &cur);
            idx >>= 1;
            rel_lvl += 1;
        }
        stack[rel_lvl] = cur;
    }
    stack[height]
}
