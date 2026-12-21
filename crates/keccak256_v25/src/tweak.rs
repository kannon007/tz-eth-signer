//! Tweakable hash helpers, FIPS 205 compressed addresses, pure framing, and Merkle path folding.

use crate::{Hasher, OUT_LEN};

/// Bytes of FIPS 205's compressed address `ADRSc`, the tweak of [`th`].
pub const ADRS_LEN: usize = 22;
/// A compressed address.
pub type Adrs = [u8; ADRS_LEN];

// Address types both schemes use, FIPS 205's numbering.
pub const ADRS_CHAIN: u8 = 0;
pub const ADRS_WOTS_PK: u8 = 1;
pub const ADRS_TREE: u8 = 2;
/// A chain's secret start.
pub const ADRS_WOTS_PRF: u8 = 5;
/// The key derivation's, past FIPS 205's types and each scheme's own.
pub const ADRS_KEYS: u8 = 9;

/// `ADRSc = layer (1) | tree (8) | type (1) | keypair (4) | word2 (4) | word3 (4)`, big endian.
pub fn adrs(layer: usize, tree: u64, typ: u8, keypair: u32, word2: u32, word3: u32) -> Adrs {
    let mut out = [0; ADRS_LEN];
    out[0] = layer as u8;
    out[1..9].copy_from_slice(&tree.to_be_bytes());
    out[9] = typ;
    out[10..14].copy_from_slice(&keypair.to_be_bytes());
    out[14..18].copy_from_slice(&word2.to_be_bytes());
    out[18..22].copy_from_slice(&word3.to_be_bytes());
    out
}

/// The tweakable hash of leanXMSS and leanSPHINCS, `Th(P, A, x) = Truncate_N(Keccak-256(P | A | x))`: `P` the key's
/// `N`-byte public parameter (`PK.seed`), `A` a compressed address and `x` the values concatenated, no padding.
pub fn th<const N: usize>(p: &[u8; N], a: &Adrs, x: &[u8]) -> [u8; N] {
    truncate(Hasher::new().update(p).update(a).update(x).finalize())
}

/// [`th`] over `K` values, concatenated.
pub fn th_digests<const N: usize, const K: usize>(p: &[u8; N], a: &Adrs, values: &[[u8; N]; K]) -> [u8; N] {
    th(p, a, values.as_flattened())
}

/// FIPS 205's pure framing of `context`, `0 | len(context) | context`, in `F = len(context) + 2` bytes.
pub const fn frame<const F: usize>(context: &[u8]) -> [u8; F] {
    assert!(F == context.len() + 2 && context.len() < 256);
    let mut out = [0; F];
    out[1] = context.len() as u8;
    let mut k = 0;
    while k < context.len() {
        out[2 + k] = context[k];
        k += 1;
    }
    out
}

/// `Truncate_N`: an `N`-byte hash value from a Keccak-256 output.
pub fn truncate<const N: usize>(output: [u8; OUT_LEN]) -> [u8; N] {
    output[..N].try_into().unwrap()
}

/// The root that `leaf`, at index `e`, and its authentication `path` reach, `node(z, j, children)` hashing node `j`
/// at height `z`.
pub fn path_fold<const N: usize>(
    leaf: [u8; N],
    e: usize,
    path: &[[u8; N]],
    node: impl Fn(usize, usize, &[[u8; N]; 2]) -> [u8; N],
) -> [u8; N] {
    path.iter().enumerate().fold(leaf, |current, (z, &sibling)| {
        // Bit `z` of `e` says whether the node is the right child.
        let children = if (e >> z) & 1 == 0 {
            [current, sibling]
        } else {
            [sibling, current]
        };
        // Two shifts: `z + 1` can be the width of `e`.
        node(z + 1, (e >> z) >> 1, &children)
    })
}
