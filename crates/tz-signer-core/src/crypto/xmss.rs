//! Zero-heap-allocation `#![no_std]` `leanXMSS` WOTS+C and Merkle signing core
//! (Keccak-256, 2x height-16, w=2, v=58, T=106; byte-identical to `leanVM/crates/lean_xmss`).

use tz_signer_wire::{
    Bytes32, C_OFFSET_TA_FALLBACK, MAX_HOST_C_OFFSET, XMSS_LAYER_HEIGHT, XMSS_N, XMSS_PP_LEN,
    XMSS_PUBKEY_LEN, XMSS_V,
};
use zeroize::Zeroizing;

use crate::crypto::keccak_sponge::{digest_128_from_final, final_state, Keccak256};
use crate::crypto::CryptoError;

pub use crate::crypto::xmss_verify::{
    compute_chunk_mac, encode_full_signature, layer_root, verify_chunk_mac, verify_signature,
    CHUNK_KIND_BOTTOM, CHUNK_KIND_TOP, CHUNK_KIND_VRF,
};

pub type Digest = [u8; XMSS_N];
pub type PublicParam = [u8; XMSS_PP_LEN];
pub type Randomizer = [u8; XMSS_N];

const SEED_TAG: &[u8] = b"leanXMSS";
const W: usize = 2;
pub(crate) const CHAIN_LEN: usize = 1 << W;
const TARGET_SUM: u32 = 106;
const MAX_RANDOMIZER_TRIALS: u64 = 1 << 32;

const TWEAK_PRF: u8 = 0;
const TWEAK_CHAIN: u8 = 1;
const TWEAK_LEAF: u8 = 2;
const TWEAK_NODE: u8 = 3;
const TWEAK_PARAMETER: u8 = 5;
const TWEAK_RANDOMIZER: u8 = 7;
const TWEAK_MSG: u8 = 12;

const TOP_LAYER_FLAG: u32 = 1 << 23;

#[inline]
pub const fn layer_index(leaf_index: u32, layer: usize) -> u32 {
    ((leaf_index as u64) >> (layer * XMSS_LAYER_HEIGHT)) as u32
}

#[inline]
const fn layer_hi(layer: usize, field: u32) -> u32 {
    field | ((layer as u32) * TOP_LAYER_FLAG)
}

#[inline]
fn encode_address(t: u8, step: u8, hi: u32, lo: u32) -> [u8; 16] {
    debug_assert!(t < 32 && step < 8 && hi < (1 << 24));
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&lo.to_le_bytes());
    out[4..7].copy_from_slice(&hi.to_le_bytes()[..3]);
    out[7] = t | (step << 5);
    out
}

#[inline]
fn truncate_16(digest: [u8; 32]) -> Digest {
    let mut out = [0u8; XMSS_N];
    out.copy_from_slice(&digest[..XMSS_N]);
    out
}

#[inline]
fn th(pp: &PublicParam, t: u8, step: u8, hi: u32, lo: u32, payload: &[u8]) -> Digest {
    let addr = encode_address(t, step, hi, lo);
    let mut h = Keccak256::new();
    h.update(pp).update(&addr).update(payload);
    truncate_16(h.finalize())
}

#[inline]
fn th_pair(pp: &PublicParam, t: u8, hi: u32, lo: u32, seed: &[u8; 32]) -> [Digest; 2] {
    let addr = encode_address(t, 0, hi, lo);
    let mut h = Keccak256::new();
    h.update(pp).update(&addr).update(seed);
    let out = Zeroizing::new(h.finalize());
    let mut a = [0u8; XMSS_N];
    let mut b = [0u8; XMSS_N];
    a.copy_from_slice(&out[..XMSS_N]);
    b.copy_from_slice(&out[XMSS_N..]);
    [a, b]
}

/// Derives the scheme-domain-separated seed `Keccak256("leanXMSS" || key_seed)`.
pub fn scheme_seed(key_seed: &Bytes32) -> Zeroizing<Bytes32> {
    let mut h = Keccak256::new();
    h.update(SEED_TAG).update(key_seed);
    Zeroizing::new(h.finalize())
}

/// Derives the 16-byte public parameter `P` from `scheme_seed`.
pub fn public_param(s_seed: &Bytes32) -> PublicParam {
    th(&[0u8; XMSS_PP_LEN], TWEAK_PARAMETER, 0, 0, 0, s_seed)
}

fn wots_secrets(pp: &PublicParam, s_seed: &Bytes32, layer: usize, e: u32) -> Zeroizing<[Digest; XMSS_V]> {
    let mut secrets = Zeroizing::new([[0u8; XMSS_N]; XMSS_V]);
    let mut t = 0usize;
    while t < XMSS_V / 2 {
        let pair = th_pair(pp, TWEAK_PRF, layer_hi(layer, t as u32), e, s_seed);
        secrets[2 * t] = pair[0];
        secrets[2 * t + 1] = pair[1];
        t += 1;
    }
    secrets
}

/// Advances WOTS chain `i` by `steps` starting from position `start`.
pub fn chain(
    pp: &PublicParam,
    layer: usize,
    e: u32,
    i: usize,
    start: usize,
    steps: usize,
    current: Digest,
) -> Digest {
    debug_assert!(start + steps < CHAIN_LEN);
    let hi = layer_hi(layer, 0);
    let idx_bytes = (i as u128).to_le_bytes();
    let mut payload = Zeroizing::new([0u8; 32]);
    let mut cur = Zeroizing::new(current);
    payload[16..32].copy_from_slice(&idx_bytes);
    for from in start..(start + steps) {
        payload[..16].copy_from_slice(cur.as_slice());
        *cur = th(pp, TWEAK_CHAIN, from as u8, hi, e, payload.as_slice());
    }
    *cur
}

/// Computes the Merkle leaf digest of a one-time key from its `V = 58` chain endpoints (0 heap alloc).
pub fn wots_leaf_hash(pp: &PublicParam, layer: usize, e: u32, ends: &[Digest; XMSS_V]) -> Digest {
    let addr = encode_address(TWEAK_LEAF, 0, layer_hi(layer, 0), e);
    let mut h = Keccak256::new();
    h.update(pp).update(&addr);
    for end in ends {
        h.update(end);
    }
    truncate_16(h.finalize())
}

pub fn wots_public_leaf(pp: &PublicParam, key_seed: &Bytes32, layer: usize, e: u32) -> Digest {
    let s_seed = scheme_seed(key_seed);
    wots_public_leaf_from_scheme_seed(pp, &s_seed, layer, e)
}

pub fn wots_public_leaf_from_scheme_seed(
    pp: &PublicParam,
    s_seed: &Bytes32,
    layer: usize,
    e: u32,
) -> Digest {
    let secrets = wots_secrets(pp, s_seed, layer, e);
    let mut ends = [[0u8; XMSS_N]; XMSS_V];
    for i in 0..XMSS_V {
        ends[i] = chain(pp, layer, e, i, 0, CHAIN_LEN - 1, secrets[i]);
    }
    wots_leaf_hash(pp, layer, e, &ends)
}

#[inline]
pub fn merkle_node(
    pp: &PublicParam,
    layer: usize,
    level: usize,
    j: u32,
    left: &Digest,
    right: &Digest,
) -> Digest {
    let mut pair = [0u8; 32];
    pair[..16].copy_from_slice(left);
    pair[16..32].copy_from_slice(right);
    th(pp, TWEAK_NODE, 0, layer_hi(layer, level as u32), j, &pair)
}

pub fn verify_merkle_path(
    pp: &PublicParam,
    layer: usize,
    e: u32,
    mut current: Digest,
    path: &[Digest; XMSS_LAYER_HEIGHT],
) -> Digest {
    for (z, sibling) in path.iter().enumerate() {
        let (left, right) = if ((e >> z) & 1) == 0 {
            (&current, sibling)
        } else {
            (sibling, &current)
        };
        current = merkle_node(pp, layer, z + 1, e >> (z + 1), left, right);
    }
    current
}

/// Zero-allocation streaming binary Merkle root over `2^height` items using a 272-byte stack frontier.
pub fn fold_xmss_subtree(
    pp: &PublicParam,
    layer: usize,
    start_level: usize,
    height: usize,
    first_node_index: u32,
    mut next_item: impl FnMut(usize) -> Digest,
) -> Digest {
    assert!(height <= XMSS_LAYER_HEIGHT);
    let count = 1usize << height;
    let mut stack = [[0u8; XMSS_N]; XMSS_LAYER_HEIGHT + 1];
    for i in 0..count {
        let mut cur = next_item(i);
        let mut idx = i;
        let mut rel_lvl = 0usize;
        while (idx & 1) == 1 {
            let left = stack[rel_lvl];
            let abs_level = start_level + rel_lvl + 1;
            let node_j = (first_node_index >> (rel_lvl + 1)) + (idx >> 1) as u32;
            cur = merkle_node(pp, layer, abs_level, node_j, &left, &cur);
            idx >>= 1;
            rel_lvl += 1;
        }
        stack[rel_lvl] = cur;
    }
    stack[height]
}

pub fn compute_public_key_inline(key_seed: &Bytes32) -> Bytes32 {
    let s_seed = scheme_seed(key_seed);
    let pp = public_param(&s_seed);
    let root = fold_xmss_subtree(&pp, 1, 0, XMSS_LAYER_HEIGHT, 0, |i| {
        wots_public_leaf_from_scheme_seed(&pp, &s_seed, 1, i as u32)
    });
    encode_pubkey(&root, &pp)
}

#[inline]
pub fn encode_pubkey(merkle_root: &Digest, pp: &PublicParam) -> Bytes32 {
    let mut out = [0u8; XMSS_PUBKEY_LEN];
    out[..16].copy_from_slice(merkle_root);
    out[16..32].copy_from_slice(pp);
    out
}

#[inline]
pub fn split_pubkey(pk: &Bytes32) -> (Digest, PublicParam) {
    let mut root = [0u8; 16];
    let mut pp = [0u8; 16];
    root.copy_from_slice(&pk[..16]);
    pp.copy_from_slice(&pk[16..32]);
    (root, pp)
}

pub fn message_digest(
    pp: &PublicParam,
    layer: usize,
    e: u32,
    randomizer: &Randomizer,
    message: &[u8],
) -> Digest {
    let addr = encode_address(TWEAK_MSG, 0, layer_hi(layer, 0), e);
    let mut h = Keccak256::new();
    h.update(pp).update(&addr).update(message).update(randomizer);
    truncate_16(h.finalize())
}

#[inline]
pub const fn is_codeword(d: u128) -> bool {
    const LOW: u128 = u128::MAX / 3;
    (d >> (W * XMSS_V)) == 0 && (d & LOW).count_ones() + 2 * (d & !LOW).count_ones() == TARGET_SUM
}

pub fn codeword(digest: &Digest) -> Option<[u8; XMSS_V]> {
    let d = u128::from_le_bytes(*digest);
    if !is_codeword(d) {
        return None;
    }
    let mut digits = [0u8; XMSS_V];
    for (i, slot) in digits.iter_mut().enumerate() {
        *slot = ((d >> (W * i)) & ((CHAIN_LEN as u128) - 1)) as u8;
    }
    Some(digits)
}

pub fn derive_r0_from_scheme_seed(
    pp: &PublicParam,
    s_seed: &Bytes32,
    layer: usize,
    e: u32,
    message: &[u8],
) -> u128 {
    let addr = encode_address(TWEAK_RANDOMIZER, 0, layer_hi(layer, 0), e);
    let mut h = Keccak256::new();
    h.update(pp).update(&addr).update(s_seed).update(message);
    let full = h.finalize();
    let mut base = [0u8; 16];
    base.copy_from_slice(&full[..16]);
    u128::from_le_bytes(base)
}

pub fn derive_r0_layer0(pp: &PublicParam, key_seed: &Bytes32, leaf_index: u32, message: &Bytes32) -> [u8; 16] {
    let s_seed = scheme_seed(key_seed);
    derive_r0_from_scheme_seed(pp, &s_seed, 0, leaf_index, message).to_le_bytes()
}

fn least_trial_zero_alloc(
    pp: &PublicParam,
    layer: usize,
    e: u32,
    message: &[u8],
    base: u128,
) -> Option<u64> {
    assert!(message.len() == 16 || message.len() == 32);
    let total_len = 16 + 16 + message.len() + 16;
    let at = total_len - 16;
    let mut input = [0u8; 80];
    input[0..16].copy_from_slice(pp);
    input[16..32].copy_from_slice(&encode_address(TWEAK_MSG, 0, layer_hi(layer, 0), e));
    input[32..32 + message.len()].copy_from_slice(message);
    let template = final_state(&input[..total_len]);
    let at_lane = at / 8;
    for c in 0..MAX_RANDOMIZER_TRIALS {
        let d = digest_128_from_final(&template, at_lane, base.wrapping_add(u128::from(c)));
        if is_codeword(d) {
            return Some(c);
        }
    }
    None
}

/// Validates host `c_offset < 2^24` (or runs deterministic fallback for `u32::MAX`) BEFORE RPMB commit.
pub fn resolve_layer0_randomizer(
    pp: &PublicParam,
    key_seed: &Bytes32,
    leaf_index: u32,
    message: &Bytes32,
    c_offset: u32,
) -> Result<(Randomizer, [u8; XMSS_V]), CryptoError> {
    let s_seed = scheme_seed(key_seed);
    let base = derive_r0_from_scheme_seed(pp, &s_seed, 0, leaf_index, message);
    let c: u64 = if c_offset == C_OFFSET_TA_FALLBACK {
        least_trial_zero_alloc(pp, 0, leaf_index, message, base)
            .ok_or(CryptoError::RandomizerExhausted)?
    } else if c_offset < MAX_HOST_C_OFFSET {
        u64::from(c_offset)
    } else {
        return Err(CryptoError::InvalidRandomizerOffset);
    };
    let randomizer = base.wrapping_add(u128::from(c)).to_le_bytes();
    let digits = codeword(&message_digest(pp, 0, leaf_index, &randomizer, message))
        .ok_or(CryptoError::InvalidRandomizerOffset)?;
    Ok((randomizer, digits))
}

pub fn wots_sign_with_codeword(
    pp: &PublicParam,
    key_seed: &Bytes32,
    layer: usize,
    e: u32,
    digits: &[u8; XMSS_V],
) -> [Digest; XMSS_V] {
    let s_seed = scheme_seed(key_seed);
    let secrets = wots_secrets(pp, &s_seed, layer, e);
    let mut values = [[0u8; XMSS_N]; XMSS_V];
    for i in 0..XMSS_V {
        values[i] = chain(pp, layer, e, i, 0, digits[i] as usize, secrets[i]);
    }
    values
}

/// Deterministic layer-1 WOTS+C signing over an authenticated 16-byte `bottom_root` (no host `c_offset`).
pub fn wots_sign_layer1_deterministic(
    pp: &PublicParam,
    key_seed: &Bytes32,
    tree_idx: u16,
    bottom_root: &Digest,
) -> Result<(Randomizer, [Digest; XMSS_V]), CryptoError> {
    let s_seed = scheme_seed(key_seed);
    let e = u32::from(tree_idx);
    let base = derive_r0_from_scheme_seed(pp, &s_seed, 1, e, bottom_root);
    let c = least_trial_zero_alloc(pp, 1, e, bottom_root, base)
        .ok_or(CryptoError::RandomizerExhausted)?;
    let randomizer = base.wrapping_add(u128::from(c)).to_le_bytes();
    let digits = codeword(&message_digest(pp, 1, e, &randomizer, bottom_root))
        .ok_or(CryptoError::InvalidXmssSignature)?;
    let secrets = wots_secrets(pp, &s_seed, 1, e);
    let mut values = [[0u8; XMSS_N]; XMSS_V];
    for i in 0..XMSS_V {
        values[i] = chain(pp, 1, e, i, 0, digits[i] as usize, secrets[i]);
    }
    Ok((randomizer, values))
}
