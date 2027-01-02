//! `#![no_std]` `leanVRF` (`eth-xmss-vrf v0.7.0`) implementation backed by `keccak256_v25`
//! streaming SHAKE256 sponge with zero 40 KiB heap allocations.
//!
//! Specification:
//! - `secret batch b`: `SHAKE256("VRF_SECRET" || vrf_seed(32) || LE64(b))` squeezed `1024 × 40 B`
//! - `secret i`: 40 bytes at offset `40 * (i mod 1024)` of batch `floor(i / 1024)`
//! - `leaf i`: `SHAKE256_40("VRF_LEAF" || secret_i(40) || LE64(i))`
//! - `node`: `SHAKE256_40(left(40) || right(40))`
//! - `surrogate`: `SHAKE256_40("VRF_SURROGATE" || vrf_seed(32) || LE64(index) || LE8(level))`
//! - `VRFProof`: `1,320 B` (`s_slot(40) || 32 × 40 B siblings`, bottom-up)

use alloc::vec::Vec;
use keccak256_v25::{keccak_f, wipe, END_BIT, RATE, STATE_LANES};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const VRF_TREE_DEPTH: usize = 32;
pub const VRF_VALUE_LEN: usize = 40;
pub const VRF_PROOF_LEN: usize = VRF_VALUE_LEN * (VRF_TREE_DEPTH + 1);
pub const VRF_BATCH_LOG: u8 = 10;
pub const VRF_BATCH_SIZE: usize = 1 << VRF_BATCH_LOG;
pub const VRF_UPPER_PATH_LEN: usize = 22;
pub const VRF_LEVEL10_CACHE_MAX_LEN: usize = 64 * VRF_VALUE_LEN;

const SHAKE_PAD_FIRST: u8 = 0x1F;
const VRF_SECRET_DOMAIN: &[u8] = b"VRF_SECRET";
const VRF_LEAF_DOMAIN: &[u8] = b"VRF_LEAF";
const VRF_SURROGATE_DOMAIN: &[u8] = b"VRF_SURROGATE";

/// Stack-resident streaming SHAKE256 sponge for single-block inputs (`< 136 B`).
/// Wipes Keccak state on drop.
struct Shake256Stream {
    state: [u64; STATE_LANES],
    offset: usize,
}

impl Drop for Shake256Stream {
    fn drop(&mut self) {
        wipe(&mut self.state);
    }
}

impl Shake256Stream {
    fn new(parts: &[&[u8]]) -> Self {
        let mut state = [0u64; STATE_LANES];
        let mut pos = 0usize;
        for part in parts {
            for &b in *part {
                state[pos / 8] ^= u64::from(b) << (8 * (pos % 8));
                pos += 1;
            }
        }
        state[pos / 8] ^= u64::from(SHAKE_PAD_FIRST) << (8 * (pos % 8));
        state[(RATE / 8) - 1] ^= END_BIT;
        keccak_f(&mut state);
        Self { state, offset: 0 }
    }

    fn squeeze_bytes(&mut self, out: &mut [u8]) {
        let mut dst = 0usize;
        while dst < out.len() {
            if self.offset == RATE {
                keccak_f(&mut self.state);
                self.offset = 0;
            }
            let lane = self.state[self.offset / 8];
            let byte = ((lane >> (8 * (self.offset % 8))) & 0xFF) as u8;
            out[dst] = byte;
            dst += 1;
            self.offset += 1;
        }
    }

    fn skip_bytes(&mut self, mut n: usize) {
        while n > 0 {
            let avail = RATE - self.offset;
            if n < avail {
                self.offset += n;
                return;
            }
            n -= avail;
            keccak_f(&mut self.state);
            self.offset = 0;
        }
    }

    fn next_value(&mut self) -> [u8; VRF_VALUE_LEN] {
        let mut out = [0u8; VRF_VALUE_LEN];
        self.squeeze_bytes(&mut out);
        out
    }
}

fn shake40(parts: &[&[u8]]) -> [u8; VRF_VALUE_LEN] {
    let mut sp = Shake256Stream::new(parts);
    sp.next_value()
}

/// Derives the 40-byte VRF slot secret `s_slot` by streaming `40 * (idx + 1)` bytes from
/// `SHAKE256("VRF_SECRET" || vrf_seed || LE64(slot / 1024))` with O(1) stack memory.
pub fn vrf_slot_secret(vrf_seed: &[u8; 32], slot: u64) -> Zeroizing<[u8; VRF_VALUE_LEN]> {
    let batch = slot >> VRF_BATCH_LOG;
    let idx = (slot as usize) & (VRF_BATCH_SIZE - 1);
    let mut sp = Shake256Stream::new(&[VRF_SECRET_DOMAIN, vrf_seed, &batch.to_le_bytes()]);
    sp.skip_bytes(idx * VRF_VALUE_LEN);
    Zeroizing::new(sp.next_value())
}

pub fn vrf_leaf(secret: &[u8; VRF_VALUE_LEN], slot: u64) -> [u8; VRF_VALUE_LEN] {
    shake40(&[VRF_LEAF_DOMAIN, secret, &slot.to_le_bytes()])
}

pub fn vrf_node(left: &[u8; VRF_VALUE_LEN], right: &[u8; VRF_VALUE_LEN]) -> [u8; VRF_VALUE_LEN] {
    shake40(&[left, right])
}

pub fn vrf_surrogate(vrf_seed: &[u8; 32], level: u8, index: u64) -> [u8; VRF_VALUE_LEN] {
    shake40(&[VRF_SURROGATE_DOMAIN, vrf_seed, &index.to_le_bytes(), &[level]])
}

/// Computes the height-10 Merkle root for the full 1,024-slot batch `batch_index` using O(1)
/// stack memory (one streaming SHAKE256 sponge + 10-node binary Merkle frontier).
pub fn vrf_level10_root(vrf_seed: &[u8; 32], batch_index: u32) -> [u8; VRF_VALUE_LEN] {
    let base_slot = u64::from(batch_index) << VRF_BATCH_LOG;
    let mut sp = Shake256Stream::new(&[
        VRF_SECRET_DOMAIN,
        vrf_seed,
        &u64::from(batch_index).to_le_bytes(),
    ]);
    let mut frontier = [[0u8; VRF_VALUE_LEN]; VRF_BATCH_LOG as usize];
    let mut root = [0u8; VRF_VALUE_LEN];
    for local in 0..VRF_BATCH_SIZE {
        let secret = Zeroizing::new(sp.next_value());
        let mut node = vrf_leaf(&secret, base_slot + (local as u64));
        let mut idx = local;
        for slot in &mut frontier {
            if idx & 1 == 0 {
                *slot = node;
                break;
            }
            node = vrf_node(slot, &node);
            idx >>= 1;
        }
        if local + 1 == VRF_BATCH_SIZE {
            root = node;
        }
    }
    root
}

/// Streams a batch of `count` leaves (`1..=1024`, power of two, height `h <= 10`), returning
/// `(subtree_root, secret_of_target, siblings_0_to_h)`.
fn stream_batch_subtree_and_path(
    vrf_seed: &[u8; 32],
    batch_index: u32,
    height: usize,
    target_local: Option<usize>,
) -> ([u8; VRF_VALUE_LEN], Zeroizing<[u8; VRF_VALUE_LEN]>, [[u8; VRF_VALUE_LEN]; 10]) {
    let count = 1usize << height;
    let base_slot = u64::from(batch_index) << VRF_BATCH_LOG;
    let mut sp = Shake256Stream::new(&[
        VRF_SECRET_DOMAIN,
        vrf_seed,
        &u64::from(batch_index).to_le_bytes(),
    ]);
    let mut frontier = [[0u8; VRF_VALUE_LEN]; 10];
    let mut siblings = [[0u8; VRF_VALUE_LEN]; 10];
    let mut target_secret = Zeroizing::new([0u8; VRF_VALUE_LEN]);
    let mut root = [0u8; VRF_VALUE_LEN];

    for local in 0..count {
        let secret = Zeroizing::new(sp.next_value());
        if target_local == Some(local) {
            *target_secret = *secret;
        }
        let mut node = vrf_leaf(&secret, base_slot + (local as u64));
        let mut idx = local;
        for level in 0..height {
            if let Some(t) = target_local {
                if idx == ((t >> level) ^ 1) {
                    siblings[level] = node;
                }
            }
            if idx & 1 == 0 {
                frontier[level] = node;
                break;
            }
            node = vrf_node(&frontier[level], &node);
            idx >>= 1;
        }
        if local + 1 == count {
            root = node;
        }
    }
    (root, target_secret, siblings)
}

/// Folds `vrf_root` and optional level-10 cache (`11 <= log_lifetime <= 16`) for a pruned
/// `0..=(2^log_lifetime - 1)` VRF key (`0 <= log_lifetime <= 16`).
pub fn vrf_pruned_root_and_l10_cache(
    vrf_seed: &[u8; 32],
    log_lifetime: u8,
) -> Option<([u8; VRF_VALUE_LEN], Vec<u8>)> {
    if log_lifetime > 16 {
        return None;
    }
    let (mut cur, l10_cache) = if log_lifetime <= VRF_BATCH_LOG {
        let (root, _, _) =
            stream_batch_subtree_and_path(vrf_seed, 0, usize::from(log_lifetime), None);
        (root, Vec::new())
    } else {
        let num_batches = 1usize << (log_lifetime - VRF_BATCH_LOG);
        let mut cache = Vec::with_capacity(num_batches * VRF_VALUE_LEN);
        let mut level_nodes = Vec::with_capacity(num_batches);
        for b in 0..num_batches {
            let r = vrf_level10_root(vrf_seed, b as u32);
            cache.extend_from_slice(&r);
            level_nodes.push(r);
        }
        while level_nodes.len() > 1 {
            let mut next = Vec::with_capacity(level_nodes.len() / 2);
            for pair in level_nodes.chunks_exact(2) {
                next.push(vrf_node(&pair[0], &pair[1]));
            }
            level_nodes = next;
        }
        (level_nodes[0], cache)
    };
    for h in log_lifetime..(VRF_TREE_DEPTH as u8) {
        let sib = vrf_surrogate(vrf_seed, h, 1);
        cur = vrf_node(&cur, &sib);
    }
    Some((cur, l10_cache))
}

/// Produces `(output, proof_1320)` for a pruned VRF key (`0 <= log_lifetime <= 16`).
pub fn vrf_prove_pruned(
    vrf_seed: &[u8; 32],
    log_lifetime: u8,
    l10_cache: &[u8],
    slot: u64,
) -> Option<([u8; VRF_VALUE_LEN], [u8; VRF_PROOF_LEN])> {
    if log_lifetime > 16 || slot >= (1u64 << log_lifetime) {
        return None;
    }
    let batch = (slot >> VRF_BATCH_LOG) as u32;
    let local = (slot as usize) & (VRF_BATCH_SIZE - 1);
    let low_h = usize::from(log_lifetime.min(VRF_BATCH_LOG));
    let (_, secret, low_sibs) =
        stream_batch_subtree_and_path(vrf_seed, batch, low_h, Some(local));

    let mut path = [[0u8; VRF_VALUE_LEN]; VRF_TREE_DEPTH];
    path[..low_h].copy_from_slice(&low_sibs[..low_h]);

    if log_lifetime > VRF_BATCH_LOG {
        let num_batches = 1usize << (log_lifetime - VRF_BATCH_LOG);
        if l10_cache.len() != num_batches * VRF_VALUE_LEN {
            return None;
        }
        let mut nodes: Vec<[u8; VRF_VALUE_LEN]> = l10_cache
            .chunks_exact(VRF_VALUE_LEN)
            .map(|c| c.try_into().unwrap())
            .collect();
        let mut idx = batch as usize;
        for slot_node in &mut path[usize::from(VRF_BATCH_LOG)..usize::from(log_lifetime)] {
            *slot_node = nodes[idx ^ 1];
            let mut next = Vec::with_capacity(nodes.len() / 2);
            for pair in nodes.chunks_exact(2) {
                next.push(vrf_node(&pair[0], &pair[1]));
            }
            nodes = next;
            idx >>= 1;
        }
    }
    for (h, slot_node) in path
        .iter_mut()
        .enumerate()
        .take(VRF_TREE_DEPTH)
        .skip(usize::from(log_lifetime))
    {
        *slot_node = vrf_surrogate(vrf_seed, h as u8, 1);
    }

    let mut proof = [0u8; VRF_PROOF_LEN];
    proof[..VRF_VALUE_LEN].copy_from_slice(&*secret);
    for (i, sib) in path.iter().enumerate() {
        let off = VRF_VALUE_LEN * (1 + i);
        proof[off..off + VRF_VALUE_LEN].copy_from_slice(sib);
    }
    Some((*secret, proof))
}

/// Produces `(output, proof_1320)` for a full `b = 32` VRF tree given an untrusted 22-node
/// `upper_path` (levels `10..32`), strictly verifying `climb == *expected_root` BEFORE releasing!
pub fn vrf_prove_with_upper_path(
    vrf_seed: &[u8; 32],
    expected_root: &[u8; VRF_VALUE_LEN],
    slot: u64,
    upper_path: &[[u8; VRF_VALUE_LEN]; VRF_UPPER_PATH_LEN],
) -> Option<([u8; VRF_VALUE_LEN], [u8; VRF_PROOF_LEN])> {
    if slot > u64::from(u32::MAX) {
        return None;
    }
    let batch = (slot >> VRF_BATCH_LOG) as u32;
    let local = (slot as usize) & (VRF_BATCH_SIZE - 1);
    let (l10_root, secret, low_sibs) =
        stream_batch_subtree_and_path(vrf_seed, batch, usize::from(VRF_BATCH_LOG), Some(local));

    let mut cur = l10_root;
    let mut idx = u64::from(batch);
    for sib in upper_path {
        cur = if idx & 1 == 0 {
            vrf_node(&cur, sib)
        } else {
            vrf_node(sib, &cur)
        };
        idx >>= 1;
    }
    if !bool::from(cur.ct_eq(expected_root)) {
        return None;
    }

    let mut proof = [0u8; VRF_PROOF_LEN];
    proof[..VRF_VALUE_LEN].copy_from_slice(&*secret);
    for (i, sib) in low_sibs.iter().enumerate() {
        let off = VRF_VALUE_LEN * (1 + i);
        proof[off..off + VRF_VALUE_LEN].copy_from_slice(sib);
    }
    for (i, sib) in upper_path.iter().enumerate() {
        let off = VRF_VALUE_LEN * (1 + 10 + i);
        proof[off..off + VRF_VALUE_LEN].copy_from_slice(sib);
    }
    Some((*secret, proof))
}

/// Verifies a 1,320-byte `leanVRF` proof for `slot` under `vrf_root`, returning `Some(output)`.
pub fn vrf_verify(
    vrf_root: &[u8; VRF_VALUE_LEN],
    slot: u64,
    proof: &[u8; VRF_PROOF_LEN],
) -> Option<[u8; VRF_VALUE_LEN]> {
    let secret: [u8; VRF_VALUE_LEN] = proof[..VRF_VALUE_LEN].try_into().ok()?;
    let mut cur = vrf_leaf(&secret, slot);
    let mut idx = slot;
    for level in 0..VRF_TREE_DEPTH {
        let off = VRF_VALUE_LEN * (1 + level);
        let sib: &[u8; VRF_VALUE_LEN] = proof[off..off + VRF_VALUE_LEN].try_into().ok()?;
        cur = if idx & 1 == 0 {
            vrf_node(&cur, sib)
        } else {
            vrf_node(sib, &cur)
        };
        idx >>= 1;
    }
    bool::from(cur.ct_eq(vrf_root)).then_some(secret)
}

/// Streaming O(log N) binary Merkle frontier push for `b = 32` VRF ceremony (`2^22` level-10 batches).
/// Returns `Some(final_vrf_root)` on the final batch `batch_index == (1 << 22) - 1`.
pub fn vrf_push_level10_frontier(
    frontier: &mut [[u8; VRF_VALUE_LEN]; VRF_UPPER_PATH_LEN],
    batch_index: u32,
    l10_root: [u8; VRF_VALUE_LEN],
) -> Option<[u8; VRF_VALUE_LEN]> {
    let mut node = l10_root;
    let mut idx = batch_index;
    for slot in frontier.iter_mut() {
        if idx & 1 == 0 {
            *slot = node;
            return None;
        }
        node = vrf_node(slot, &node);
        idx >>= 1;
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn lean_vrf_matches_eth_xmss_vrf_v070_kat_and_rejects() {
        let kat = include_str!("../../../../test-vectors/lean_vrf/known_answer.hex");
        assert_eq!(kat.lines().count(), 4);
        for line in kat.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            let (name, seed, first, last, slot, pk, proof) = (
                p[0],
                <[u8; 32]>::try_from(unhex(p[1])).unwrap(),
                p[2].parse::<u32>().unwrap(),
                p[3].parse::<u32>().unwrap(),
                p[4].parse::<u64>().unwrap(),
                <[u8; 40]>::try_from(unhex(p[5])).unwrap(),
                <[u8; 1320]>::try_from(unhex(p[6])).unwrap(),
            );
            let out = vrf_verify(&pk, slot, &proof).expect(name);
            assert_eq!(out, proof[..40], "{name}");
            assert_eq!(*vrf_slot_secret(&seed, slot), out, "{name}");
            if first == 0 && (u64::from(last) + 1).is_power_of_two() && (u64::from(last) + 1) <= (1 << 16) {
                let b = (u64::from(last) + 1).ilog2() as u8;
                let (calc_root, cache) = vrf_pruned_root_and_l10_cache(&seed, b).unwrap();
                assert_eq!(calc_root, pk, "{name} root");
                let (calc_out, calc_proof) = vrf_prove_pruned(&seed, b, &cache, slot).unwrap();
                assert_eq!((calc_out, calc_proof), (out, proof), "{name} prove");
            }
        }
        let rejects = include_str!("../../../../test-vectors/lean_vrf/known_answer_rejects.hex");
        assert_eq!(rejects.lines().count(), 11);
        for line in rejects.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            let pk: [u8; 40] = unhex(p[1]).try_into().unwrap();
            let slot: u64 = p[2].parse().unwrap();
            let proof: [u8; 1320] = unhex(p[3]).try_into().unwrap();
            assert!(vrf_verify(&pk, slot, &proof).is_none(), "expected reject: {}", p[0]);
        }
    }

    #[test]
    fn lean_vrf_pruned_b11_and_pinned_roots_match_upstream_spec() {
        let seed = keccak256_v25::hash(b"leanxmss vrf test");
        let (r0, c0) = vrf_pruned_root_and_l10_cache(&seed, 0).unwrap();
        assert!(c0.is_empty());
        assert_eq!(r0.as_slice(), unhex("b21394cc8ae2c395cfbb6a4e95b0797eff67b7f9bf9cfb400690aae48cbd52c1584aae4ae3b0e691").as_slice());
        let (r10, c10) = vrf_pruned_root_and_l10_cache(&seed, 10).unwrap();
        assert!(c10.is_empty());
        assert_eq!(r10.as_slice(), unhex("c1ca81441b463b03d6f9ab54e692637c18279265b9bc3ce03f40a63e4c63d347c1db9b425108149f").as_slice());

        let (r11, c11) = vrf_pruned_root_and_l10_cache(&seed, 11).unwrap();
        assert_eq!(c11.len(), 80);
        for slot in [0u64, 1023, 1024, 2047] {
            let (out, proof) = vrf_prove_pruned(&seed, 11, &c11, slot).unwrap();
            assert_eq!(vrf_verify(&r11, slot, &proof), Some(out));
        }
        let (_, proof0) = vrf_prove_pruned(&seed, 11, &c11, 1025).unwrap();
        let mut upper = [[0u8; 40]; 22];
        for (i, dst) in upper.iter_mut().enumerate() {
            dst.copy_from_slice(&proof0[40 * (11 + i)..40 * (12 + i)]);
        }
        let (out_u, proof_u) = vrf_prove_with_upper_path(&seed, &r11, 1025, &upper).unwrap();
        assert_eq!(proof_u, proof0);
        assert_eq!(vrf_verify(&r11, 1025, &proof_u), Some(out_u));
        upper[0][0] ^= 0x01;
        assert!(vrf_prove_with_upper_path(&seed, &r11, 1025, &upper).is_none());
    }
}
