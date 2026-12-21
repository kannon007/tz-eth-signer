//! Keys, signing and verification. The secret key holds its tree from [`CACHED_LEVEL`] up and recomputes the levels
//! below for each path.

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use crate::*;

/// A leanXMSS public key: a public parameter and a Merkle root, ordered as its bytes.
// The fields keep this order, not the bytes', so that the pinned verifier's layout stays the one the machine-code
// proofs (`formal/Proofs/lean_sig_asm`) model: hence `Ord` by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeanXmssPublicKey {
    pub(crate) merkle_root: Digest,
    pub(crate) public_param: PublicParam,
}

impl Ord for LeanXmssPublicKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.public_param, self.merkle_root).cmp(&(other.public_param, other.merkle_root))
    }
}

impl PartialOrd for LeanXmssPublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl LeanXmssPublicKey {
    pub fn to_bytes(&self) -> [u8; PUB_KEY_SIZE] {
        let mut out = [0u8; PUB_KEY_SIZE];
        out[..N].copy_from_slice(&self.public_param);
        out[N..].copy_from_slice(&self.merkle_root);
        out
    }

    pub fn from_bytes(bytes: &[u8; PUB_KEY_SIZE]) -> Self {
        Self {
            public_param: bytes[..N].try_into().unwrap(),
            merkle_root: bytes[N..].try_into().unwrap(),
        }
    }
}

/// Pops the first `L` bytes of `rest`.
fn take<const L: usize>(rest: &mut &[u8]) -> [u8; L] {
    let (first, tail) = rest.split_first_chunk().unwrap();
    *rest = tail;
    *first
}

/// A leanXMSS signature, at one leaf index.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeanXmssSignature {
    pub(crate) leaf_index: LeafIndex,
    pub(crate) randomizer: Randomizer,
    pub(crate) chain_values: [Digest; V],
    pub(crate) path: [Digest; LOG_LIFETIME],
}

impl LeanXmssSignature {
    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    /// The [`SIG_SIZE`] bytes of the signature: its 4-byte big-endian leaf index, the randomizer, the chain values,
    /// then the path.
    pub fn to_bytes(&self) -> [u8; SIG_SIZE] {
        let mut out = [0; SIG_SIZE];
        let mut at = 0;
        let parts: [&[u8]; 4] = [
            &self.leaf_index.to_be_bytes(),
            &self.randomizer,
            self.chain_values.as_flattened(),
            self.path.as_flattened(),
        ];
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        debug_assert_eq!(at, SIG_SIZE);
        out
    }

    /// The signature whose bytes are `bytes` ([`Self::to_bytes`]).
    pub fn from_bytes(bytes: &[u8; SIG_SIZE]) -> Self {
        let mut rest = &bytes[..];
        let signature = Self {
            leaf_index: LeafIndex::from_be_bytes(take(&mut rest)),
            randomizer: take(&mut rest),
            chain_values: core::array::from_fn(|_| take(&mut rest)),
            path: core::array::from_fn(|_| take(&mut rest)),
        };
        debug_assert!(rest.is_empty());
        signature
    }
}

/// `0..=2^b - 1`, or `None` if `b > 32`.
pub(crate) fn pruned_leaves(b: u32) -> Option<RangeInclusive<LeafIndex>> {
    (b <= LOG_LIFETIME as u32).then(|| 0..=((1u64 << b) - 1) as LeafIndex)
}

/// A key that signs: its seed, `SK.prf`, its public key and its tree from level 10 up. Dropping it wipes the seed and
/// `SK.prf` (best effort).
#[cfg(feature = "std")]
pub struct LeanXmssExpandedSecretKey {
    key_seed: SecretKey,
    sk_prf: SkPrf,
    public_key: LeanXmssPublicKey,
    tree: Tree,
}

#[cfg(feature = "std")]
impl Drop for LeanXmssExpandedSecretKey {
    fn drop(&mut self) {
        wipe(&mut self.key_seed);
        wipe(&mut self.sk_prf);
    }
}

#[cfg(feature = "std")]
impl core::fmt::Debug for LeanXmssExpandedSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeanXmssExpandedSecretKey")
            .field("public_key", &self.public_key())
            .field("leaf_indices", &self.leaf_indices())
            .finish_non_exhaustive()
    }
}

/// The full key of `key_seed` (`b = 32`) and its public key. Hashes all `2^32` one-time keys on one thread, which is
/// slow and can't be interrupted or resumed: keep the key's cache ([`LeanXmssExpandedSecretKey::cache_to_bytes`]).
#[cfg(feature = "std")]
pub fn key_gen(key_seed: &SecretKey) -> (LeanXmssExpandedSecretKey, LeanXmssPublicKey) {
    let sk = LeanXmssExpandedSecretKey::pruned(key_seed, LOG_LIFETIME as u32).expect("b = 32");
    let pk = sk.public_key;
    (sk, pk)
}

/// Signs `message` at `leaf_index`, deterministically. A leaf index is a one-time key: never sign two different
/// messages at one leaf index of a key.
///
/// # Panics
///
/// When `leaf_index` is outside a pruned key's range. When none of the `2^32` randomizer trials gives a codeword, with
/// probability below `exp(-2^15)`: impossible in practice.
#[cfg(feature = "std")]
pub fn sign(sk: &LeanXmssExpandedSecretKey, message: &Message, leaf_index: LeafIndex) -> LeanXmssSignature {
    assert!(
        sk.leaf_indices().contains(&leaf_index),
        "leaf index {leaf_index} is outside the pruned key's range"
    );
    let (pp, root, seed) = (&sk.public_key.public_param, &sk.public_key.merkle_root, &sk.key_seed);
    let (randomizer, chain_values) =
        wots_sign(pp, root, seed, &sk.sk_prf, leaf_index, message).expect("an admissible encoding");
    LeanXmssSignature {
        leaf_index,
        randomizer,
        chain_values,
        path: sk.tree.path(pp, seed, leaf_index),
    }
}

#[cfg(feature = "std")]
impl LeanXmssExpandedSecretKey {
    /// The key of `key_seed` pruned at `b`. Its tree is built, or loaded from `cached` (a public key and the cached
    /// level's bytes). `None` if `b > 32` or `cached` doesn't match.
    fn new(key_seed: &SecretKey, b: u32, cached: Option<(&LeanXmssPublicKey, &[u8])>) -> Option<Self> {
        let (public_param, mut sk_prf) = key_values(key_seed, &pruned_leaves(b)?);
        let tree = match cached {
            None => Some(Tree::build(&public_param, key_seed, b)),
            // Cheap check first: a wrong seed or `b` gives a wrong public parameter.
            Some((public_key, _)) if public_key.public_param != public_param => None,
            Some((_, cached)) => Tree::load(&public_param, key_seed, b, cached),
        };
        let key = tree.map(|tree| Self {
            key_seed: *key_seed,
            sk_prf,
            public_key: LeanXmssPublicKey {
                merkle_root: tree.root(),
                public_param,
            },
            tree,
        });
        // Only the key, if any, keeps `SK.prf`.
        wipe(&mut sk_prf);
        key
    }

    /// The specification's `keygen S b`: a key with the leaf indices `0..2^b`. `b = 32` is the full key
    /// ([`key_gen`]). Never use one seed with two values of `b`. `None` if `b > 32`.
    pub fn pruned(key_seed: &SecretKey, b: u32) -> Option<Self> {
        Self::new(key_seed, b, None)
    }

    /// The key's leaf indices and one level of its tree, which hold no secret.
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        let leaves = self.leaf_indices();
        let mut out = [leaves.start().to_le_bytes(), leaves.end().to_le_bytes()].concat();
        out.extend(self.tree.cached().as_flattened());
        out
    }

    /// Loads a key from its seed, its public key and the bytes of [`Self::cache_to_bytes`]. `None` if they don't
    /// match.
    ///
    /// `public_key` must come from a trusted place, not from next to the cache: nothing ties its root to the seed, so
    /// a forged root and cache could make the key reuse a one-time key.
    pub fn from_cache_bytes(key_seed: &SecretKey, public_key: &LeanXmssPublicKey, bytes: &[u8]) -> Option<Self> {
        let (first, rest) = bytes.split_first_chunk()?;
        let (last, cached) = rest.split_first_chunk()?;
        let leaves = LeafIndex::from_le_bytes(*first)..=LeafIndex::from_le_bytes(*last);
        // The last leaf index is `2^b - 1`: `b` one bits.
        let b = leaves.end().count_ones();
        if pruned_leaves(b) != Some(leaves) {
            return None;
        }
        Self::new(key_seed, b, Some((public_key, cached))).filter(|sk| sk.public_key == *public_key)
    }

    pub fn public_key(&self) -> LeanXmssPublicKey {
        self.public_key
    }

    /// The leaf indices the key signs at: `0..=2^b - 1`.
    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        pruned_leaves(self.tree.b).expect("a key's b is at most 32")
    }
}

/// Whether `signature` signs `message` under `pk`, at the signature's leaf index.
pub fn verify(pk: &LeanXmssPublicKey, message: &Message, signature: &LeanXmssSignature) -> bool {
    let (pp, root, e) = (&pk.public_param, &pk.merkle_root, signature.leaf_index);
    wots_leaf(pp, root, e, message, &signature.randomizer, &signature.chain_values)
        .is_some_and(|leaf| tree_fold(pp, e, leaf, &signature.path) == *root)
}

/// Signs using only the secret seed, authentic public key, and the serialized cache produced by
/// [`generate_from_seed_log_lifetime`] or [`LeanXmssExpandedSecretKey::cache_to_bytes`].
///
/// Available in `#![no_std]` builds for Secure World callers. Strictly enforces canonical `0..2^b`
/// (`b <= 32`) lifetimes, verifies `public_param` and the Merkle root in constant time before
/// signing, and wipes `SK.prf` unconditionally.
pub fn sign_from_seed_cache(
    key_seed: &SecretKey,
    public_key: &LeanXmssPublicKey,
    cache: &[u8],
    message: &Message,
    leaf_index: LeafIndex,
) -> Option<LeanXmssSignature> {
    let (first, rest) = cache.split_first_chunk()?;
    let (last, cached) = rest.split_first_chunk()?;
    let leaves = LeafIndex::from_le_bytes(*first)..=LeafIndex::from_le_bytes(*last);
    let b = leaves.end().count_ones();
    if pruned_leaves(b) != Some(leaves.clone()) || !leaves.contains(&leaf_index) {
        return None;
    }
    let (public_param, mut sk_prf) = key_values(key_seed, &leaves);
    let signed = (|| {
        if !ct_eq(&public_param, &public_key.public_param) {
            return None;
        }
        let tree = Tree::load(&public_param, key_seed, b, cached)?;
        let root = tree.root();
        if !ct_eq(&root, &public_key.merkle_root) {
            return None;
        }
        let (randomizer, chain_values) = wots_sign(
            &public_param,
            &root,
            key_seed,
            &sk_prf,
            leaf_index,
            message,
        )?;
        Some((tree, randomizer, chain_values))
    })();
    wipe(&mut sk_prf);
    let (tree, randomizer, chain_values) = signed?;
    Some(LeanXmssSignature {
        leaf_index,
        randomizer,
        chain_values,
        path: tree.path(&public_param, key_seed, leaf_index),
    })
}

/// Canonical `#![no_std]` key generation for log-lifetime `b` (`0 <= b <= 32`), strictly covering
/// leaf indices `0..2^b` (`0..=2^b - 1`). Returns `None` if `b > 32`.
///
/// Never use one seed with two distinct values of `b`. The returned cache uses the canonical
/// `[0u32.to_le_bytes(), last.to_le_bytes(), cached_level...]` format accepted by
/// [`sign_from_seed_cache`].
pub fn generate_from_seed_log_lifetime(
    key_seed: &SecretKey,
    b: u8,
) -> Option<(LeanXmssPublicKey, Vec<u8>)> {
    let b_u32 = u32::from(b);
    let leaves = pruned_leaves(b_u32)?;
    let (public_param, mut sk_prf) = key_values(key_seed, &leaves);
    wipe(&mut sk_prf);
    let tree = Tree::build(&public_param, key_seed, b_u32);
    let public_key = LeanXmssPublicKey {
        merkle_root: tree.root(),
        public_param,
    };
    let mut cache = [leaves.start().to_le_bytes(), leaves.end().to_le_bytes()].concat();
    cache.extend_from_slice(tree.cached().as_flattened());
    Some((public_key, cache))
}

#[cfg(test)]
#[path = "scheme_tests.rs"]
mod tests;
