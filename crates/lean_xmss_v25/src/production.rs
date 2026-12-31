//! Production `2^32`-leaf ceremony helpers, `O(log N)` streaming Merkle frontier,
//! and witness-backed upper-path verification and signing (zero 80 MiB heap).

use alloc::vec::Vec;

use crate::*;

/// Number of authentication path nodes stored above [`tree::CACHED_LEVEL`] (`32 - 10 = 22`).
pub const UPPER_PATH_LEN: usize = LOG_LIFETIME - CACHED_LEVEL;
const _: () = assert!(UPPER_PATH_LEN == 22);

/// Production chunks in the full `2^32` tree (`4096` chunks of `2^20` leaves each).
const PRODUCTION_CHUNKS: u32 = 4096;
/// Production subchunks per chunk (`4096` subchunks of `2^8 = 256` leaves each).
const SUBCHUNKS_PER_CHUNK: u32 = 4096;
/// Leaves covered by one production subchunk (`2^8 = 256`).
const SUBCHUNK_LEAVES: u32 = 256;
/// Leaves covered by one production chunk (`2^20 = 1_048_576`).
const CHUNK_LEAVES: u32 = 1 << 20;

/// Derives the production key's single global public parameter `P` over `0..=LeafIndex::MAX`.
pub fn production_public_param(key_seed: &SecretKey) -> PublicParam {
    let (pp, mut sk_prf) = key_values(key_seed, &(0..=LeafIndex::MAX));
    wipe(&mut sk_prf);
    pp
}

/// Iterator over the `1024` level-10 (`2^10`-leaf) subtree ranges inside a production chunk.
/// Terminates cleanly at `u32::MAX` for chunk `4095` without integer overflow.
pub(crate) struct ChunkSubtrees {
    next_first: u32,
    last: u32,
    done: bool,
}

impl ChunkSubtrees {
    pub(crate) fn new(chunk: u32) -> Option<Self> {
        if chunk >= PRODUCTION_CHUNKS {
            return None;
        }
        let first = chunk.checked_mul(CHUNK_LEAVES)?;
        let last = first.checked_add(CHUNK_LEAVES - 1)?;
        Some(Self {
            next_first: first,
            last,
            done: false,
        })
    }
}

impl Iterator for ChunkSubtrees {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        const SUBTREE_LEAVES: u32 = 1 << CACHED_LEVEL;
        if self.done {
            return None;
        }
        let sub_first = self.next_first;
        let sub_last = sub_first.checked_add(SUBTREE_LEAVES - 1)?;
        if sub_last == self.last {
            self.done = true;
        } else {
            self.next_first = sub_last + 1;
        }
        Some((sub_first, sub_last))
    }
}

/// Computes one 256-leaf (`2^8`) level-8 production subchunk root using the production
/// key's single global public parameter. `subchunk` must be in `0..(1 << 24)`.
pub fn production_subchunk_root(key_seed: &SecretKey, subchunk: u32) -> Option<[u8; 20]> {
    let first = subchunk.checked_mul(SUBCHUNK_LEAVES)?;
    let _last = first.checked_add(SUBCHUNK_LEAVES - 1)?;
    let pp = production_public_param(key_seed);
    let base = wots_public_leaves(&pp, key_seed, first, SUBCHUNK_LEAVES as usize);
    let lower = tree::levels(&pp, key_seed, first, 0, 8, base);
    Some(lower[8][0])
}

/// Computes the `micro`-th (`0..4096`) 256-leaf subchunk root of production `chunk` (`0..4096`).
pub fn production_micro_root(key_seed: &SecretKey, chunk: u32, micro: u16) -> Option<[u8; 20]> {
    if chunk >= PRODUCTION_CHUNKS || u32::from(micro) >= SUBCHUNKS_PER_CHUNK {
        return None;
    }
    let sub = chunk
        .checked_mul(SUBCHUNKS_PER_CHUNK)?
        .checked_add(u32::from(micro))?;
    production_subchunk_root(key_seed, sub)
}

/// Folds the 4096 level-8 subchunk roots of production `chunk` (`0..4096`) into its
/// level-20 chunk root, binding the global `ADRS_TREE` node indices at levels `9..=20`.
pub fn fold_production_subchunk_roots(
    key_seed: &SecretKey,
    chunk: u32,
    roots: &[[u8; 20]],
) -> Option<[u8; 20]> {
    if chunk >= PRODUCTION_CHUNKS || roots.len() != SUBCHUNKS_PER_CHUNK as usize {
        return None;
    }
    let pp = production_public_param(key_seed);
    let mut level = roots.to_vec();
    for height in 8..20 {
        let mut next = Vec::with_capacity(level.len() / 2);
        let base = ((u64::from(chunk) << 20) >> (height + 1)) as u32;
        for (i, pair) in level.chunks_exact(2).enumerate() {
            next.push(tree::node(&pp, height + 1, base + i as u32, &[pair[0], pair[1]]));
        }
        level = next;
    }
    level.first().copied()
}

/// Folds the 4096 committed level-20 chunk roots (in ascending chunk order `0..4096`)
/// into the level-32 production Merkle root across levels `21..=32`.
pub fn fold_production_chunk_roots(key_seed: &SecretKey, roots: &[[u8; 20]]) -> Option<[u8; 20]> {
    if roots.len() != PRODUCTION_CHUNKS as usize {
        return None;
    }
    let pp = production_public_param(key_seed);
    let mut level = roots.to_vec();
    for height in 20..32 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for (i, pair) in level.chunks_exact(2).enumerate() {
            next.push(tree::node(&pp, height + 1, i as u32, &[pair[0], pair[1]]));
        }
        level = next;
    }
    level.first().copied()
}

/// Computes a production level-20 chunk root (`chunk` in `0..4096`) using the production
/// key's single global public parameter, keeping Secure World working memory bounded.
pub fn production_chunk_root(key_seed: &SecretKey, chunk: u32) -> Option<[u8; 20]> {
    let subtrees = ChunkSubtrees::new(chunk)?;
    let pp = production_public_param(key_seed);
    let mut level = Vec::with_capacity((CHUNK_LEAVES >> CACHED_LEVEL) as usize);
    for (sub_first, _sub_last) in subtrees {
        let lower = subtree(&pp, key_seed, LOG_LIFETIME as u32, sub_first);
        level.push(lower[CACHED_LEVEL][0]);
    }
    for height in CACHED_LEVEL..20 {
        let mut next = Vec::with_capacity(level.len() / 2);
        let base = ((u64::from(chunk) << 20) >> (height + 1)) as u32;
        for (i, pair) in level.chunks_exact(2).enumerate() {
            next.push(tree::node(&pp, height + 1, base + i as u32, &[pair[0], pair[1]]));
        }
        level = next;
    }
    level.first().copied()
}

/// Computes a single public height-10 (`2^10 = 1,024`-leaf) subtree root for `subtree_index`
/// in `0..(1 << 22)` using the production key's global public parameter `P` (zero secret output).
pub fn production_level10_root(key_seed: &SecretKey, subtree_index: u32) -> Option<[u8; 20]> {
    const MAX_LEVEL10_SUBTREES: u32 = 1 << (LOG_LIFETIME - CACHED_LEVEL);
    if subtree_index >= MAX_LEVEL10_SUBTREES {
        return None;
    }
    let first = subtree_index << CACHED_LEVEL;
    let pp = production_public_param(key_seed);
    let lower = tree::subtree(&pp, key_seed, LOG_LIFETIME as u32, first);
    Some(lower[CACHED_LEVEL][0])
}

/// `O(log N)` streaming binary Merkle frontier over 4096 consecutive nodes (`count` in `0..4096`)
/// starting at `(base_level, global_base_index)`, optionally capturing the intermediate node
/// computed at merge depth `capture_h` (e.g., `capture_h = 2` captures height-10 subtree roots
/// every 4 height-8 micro-subchunks).
///
/// Returns `(chunk_root_at_h12, captured_node_at_capture_h)`.
pub fn push_frontier_node_capture_level(
    pp: &PublicParam,
    frontier: &mut [Digest; 12],
    base_level: usize,
    global_base_index: u32,
    count: u16,
    leaf_node: Digest,
    capture_h: usize,
) -> (Option<Digest>, Option<Digest>) {
    if count >= 4096 {
        return (None, None);
    }
    let mut node = leaf_node;
    let mut idx = global_base_index.wrapping_add(u32::from(count));
    let mut level = base_level;
    let mut h = 0usize;
    let mut captured = (capture_h == 0).then_some(node);
    while h < 12 && ((u32::from(count) >> h) & 1) == 1 {
        let left = frontier[h];
        idx >>= 1;
        level += 1;
        node = tree::node(pp, level, idx, &[left, node]);
        h += 1;
        if h == capture_h {
            captured = Some(node);
        }
    }
    if h == 12 {
        (Some(node), captured)
    } else {
        frontier[h] = node;
        (None, captured)
    }
}

/// `O(log N)` streaming binary Merkle frontier over 4096 consecutive nodes (`count` in `0..4096`)
/// starting at `(base_level, global_base_index)`.
///
/// Returns `Some(root)` at `level = base_level + 12` when `count == 4095`, or `None` while
/// accumulating into `frontier` (or if `count >= 4096`).
pub fn push_frontier_node(
    pp: &PublicParam,
    frontier: &mut [Digest; 12],
    base_level: usize,
    global_base_index: u32,
    count: u16,
    leaf_node: Digest,
) -> Option<Digest> {
    push_frontier_node_capture_level(
        pp,
        frontier,
        base_level,
        global_base_index,
        count,
        leaf_node,
        usize::MAX,
    )
    .0
}

/// Folds a level-[`CACHED_LEVEL`] node up to level 32 through its 22-node `upper_path`.
fn fold_upper_path(
    pp: &PublicParam,
    leaf_index: LeafIndex,
    cached_node: Digest,
    upper_path: &[Digest; UPPER_PATH_LEN],
) -> Digest {
    let mut node = cached_node;
    let mut idx = tree::above(leaf_index, CACHED_LEVEL);
    for (k, &sib) in upper_path.iter().enumerate() {
        let level = CACHED_LEVEL + 1 + k;
        let children = if idx & 1 == 0 { [node, sib] } else { [sib, node] };
        idx >>= 1;
        node = tree::node(pp, level, idx, &children);
    }
    node
}

/// Computes a single WOTS+C public leaf at `leaf_index` with zero heap allocation,
/// wiping the derived WOTS chain secrets immediately after use.
fn wots_single_leaf(pp: &PublicParam, seed: &SecretKey, leaf_index: LeafIndex) -> Digest {
    let mut buf = [[0u8; N]; V];
    wots_secrets(pp, seed, leaf_index, &mut buf);
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = chain(pp, leaf_index, i, 0, CHAIN_LEN - 1, *slot);
    }
    let leaf = wots_pk(pp, leaf_index, &buf);
    wipe(buf.as_flattened_mut());
    leaf
}

/// Verifies a witness-supplied 22-node `upper_path` for `leaf_index` against `public_key`
/// using only the `2^10`-leaf subtree (zero 80 MiB heap, never touches `sk_prf` or `wots_sign`).
///
/// On success, returns the verified 10-node lower Merkle authentication path for `leaf_index`
/// inside its `2^10`-leaf subtree, so callers can assemble the full 32-node auth path and
/// sign via [`sign_from_seed_with_auth_path`] without recomputing the subtree.
pub fn verify_production_upper_path_lower(
    key_seed: &SecretKey,
    public_key: &LeanXmssPublicKey,
    upper_path: &[Digest; UPPER_PATH_LEN],
    leaf_index: LeafIndex,
) -> Option<[Digest; CACHED_LEVEL]> {
    let pp = production_public_param(key_seed);
    if !ct_eq(&pp, &public_key.public_param) {
        return None;
    }
    let lower = tree::subtree(&pp, key_seed, LOG_LIFETIME as u32, leaf_index);
    let root = fold_upper_path(&pp, leaf_index, lower[CACHED_LEVEL][0], upper_path);
    if !ct_eq(&root, &public_key.merkle_root) {
        return None;
    }
    Some(core::array::from_fn(|level| {
        let sib = tree::above(leaf_index, level) ^ 1;
        let first = tree::above(leaf_index, CACHED_LEVEL) << (CACHED_LEVEL - level);
        let offset = (sib - first) as usize;
        lower[level][offset]
    }))
}

/// Verifies a witness-supplied 22-node `upper_path` for `leaf_index` against `public_key`
/// using only the `2^10`-leaf subtree (zero 80 MiB heap, never touches `sk_prf` or `wots_sign`).
pub fn verify_production_upper_path(
    key_seed: &SecretKey,
    public_key: &LeanXmssPublicKey,
    leaf_index: LeafIndex,
    upper_path: &[Digest; UPPER_PATH_LEN],
) -> bool {
    verify_production_upper_path_lower(key_seed, public_key, upper_path, leaf_index).is_some()
}

/// Signs `message` at `leaf_index` in the full `2^32` production tree using only the seed,
/// authentic `public_key`, and a 32-node `auth_path` (e.g. assembled from
/// [`verify_production_upper_path_lower`] and `upper_path`), without recomputing the
/// `2^10`-leaf subtree.
///
/// Fails closed (returns `None` before calling `wots_sign`, always wiping `sk_prf`) if
/// `public_param` mismatches or `auth_path` does not fold the leaf at `leaf_index` to
/// `public_key.merkle_root`.
pub fn sign_from_seed_with_auth_path(
    key_seed: &SecretKey,
    public_key: &LeanXmssPublicKey,
    auth_path: &[Digest; LOG_LIFETIME],
    message: &Message,
    leaf_index: LeafIndex,
) -> Option<LeanXmssSignature> {
    let (pp, mut sk_prf) = key_values(key_seed, &(0..=LeafIndex::MAX));
    let signed = (|| {
        if !ct_eq(&pp, &public_key.public_param) {
            return None;
        }
        let leaf = wots_single_leaf(&pp, key_seed, leaf_index);
        let computed_root = tree::tree_fold(&pp, leaf_index, leaf, auth_path);
        if !ct_eq(&computed_root, &public_key.merkle_root) {
            return None;
        }
        wots_sign(
            &pp,
            &public_key.merkle_root,
            key_seed,
            &sk_prf,
            leaf_index,
            message,
        )
    })();
    wipe(&mut sk_prf);
    let (randomizer, chain_values) = signed?;
    Some(LeanXmssSignature {
        leaf_index,
        randomizer,
        chain_values,
        path: *auth_path,
    })
}

/// Signs `message` at `leaf_index` in the full `2^32` production tree using only the seed,
/// authentic `public_key`, and a witness-supplied 22-node `upper_path`.
///
/// Fails closed (returns `None` before calling `wots_sign`) if `public_param` mismatches or
/// `upper_path` does not authenticate the recomputed level-10 subtree root to `public_key.merkle_root`.
pub fn sign_from_seed_upper_path(
    key_seed: &SecretKey,
    public_key: &LeanXmssPublicKey,
    upper_path: &[Digest; UPPER_PATH_LEN],
    message: &Message,
    leaf_index: LeafIndex,
) -> Option<LeanXmssSignature> {
    let lower_path = verify_production_upper_path_lower(key_seed, public_key, upper_path, leaf_index)?;
    let mut auth_path = [[0u8; N]; LOG_LIFETIME];
    auth_path[..CACHED_LEVEL].copy_from_slice(&lower_path);
    auth_path[CACHED_LEVEL..].copy_from_slice(upper_path);
    sign_from_seed_with_auth_path(key_seed, public_key, &auth_path, message, leaf_index)
}

#[cfg(test)]
#[path = "production_tests.rs"]
mod tests;
