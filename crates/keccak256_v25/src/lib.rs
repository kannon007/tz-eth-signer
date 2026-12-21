//! Ethereum's Keccak-256 (FIPS 202's 256-bit sponge with Keccak's original padding): what the signature schemes
//! hash with, what the zkDSL compiler lays its sponge out by, and the prover's Keccak. Depends on no prover
//! crate.
//!
//! - [`keccak_f`], the Keccak-f\[1600\] permutation, which the VM's `KECCAK` opcode computes and `keccak_gkr`
//!   proves, and [`keccak_f_many`], its batched form; [`first_nonce`], the prover's proof-of-work search over it.
//! - [`hash`] / [`Hasher`], Keccak-256 over bytes, [`hash_many`], its batched form over equal-length inputs, and
//!   [`pad`], a message as its blocks hold it.
//! - [`shake256`], FIPS 202's SHAKE256, with which the signature schemes derive their secrets, [`shake256_many`], its
//!   batched form over one-block inputs, and [`hash_secret`], Keccak-256 of a secret.
//! - [`positions`], the permutation one bit position at a time, as `keccak_gkr` proves it.
//! - [`th`], the tweakable hash of leanXMSS and leanSPHINCS, keyed by FIPS 205's compressed address [`adrs`], and
//!   [`frame`], FIPS 205's pure framing of a context.
//!
//! The batched forms permute [`lanes()`] states at once in vector registers (AVX-512, AVX2 or NEON, the only
//! architecture-specific code here) and are byte-identical to the one-input forms.
//!
//! The state is 25 little-endian 64-bit lanes, lane `x + 5y` holding `A[x, y]`. The first `RATE / 8` lanes are the
//! rate: a message block is XORed into them before each permutation, and the digest is read off the first
//! `OUT_LEN / 8` of them after the last one.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

/// Digest length in bytes. Keccak-256 throughout.
pub const OUT_LEN: usize = 32;
/// A digest, a Merkle node.
pub type Hash = [u8; OUT_LEN];
/// Sponge rate in bytes: `1600 - 2·256` bits.
pub const RATE: usize = 136;
/// Sponge rate in lanes.
const RATE_LANES: usize = RATE / 8;

/// Permutations Keccak-256 spends on an input of `len` bytes: one per block, the last
/// holding the padding.
pub const fn permutations(len: usize) -> usize {
    len / RATE + 1
}

/// Lanes in the state.
pub const STATE_LANES: usize = 25;
/// Rounds per permutation.
pub const ROUNDS: usize = 24;

/// The first bit of Keccak's `10*1` padding, as the byte XORed right after the
/// message. It is the only difference from FIPS 202's 256-bit hash, whose suffix makes it `0x06`.
pub const PAD_FIRST: u8 = 0x01;
/// The last bit of the `10*1` padding, XORed into the rate's last byte.
pub const PAD_LAST: u8 = 0x80;

/// The ι round constants.
pub const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The ρ rotation (left) of lane `x + 5y`.
pub const RHO: [u32; STATE_LANES] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// Where π sends lane `x + 5y`: to lane `y + 5·((2x + 3y) mod 5)`.
pub const PI: [usize; STATE_LANES] = {
    let mut p = [0usize; STATE_LANES];
    let mut i = 0;
    while i < STATE_LANES {
        let (x, y) = (i % 5, i / 5);
        p[i] = y + 5 * ((2 * x + 3 * y) % 5);
        i += 1;
    }
    p
};

/// SHAKE256's domain bits `1111` and the padding's first bit, as the byte XORed right after the message.
const SHAKE_PAD_FIRST: u8 = 0x1F;

/// The padding's last bit as it sits in lane 16, the rate's last lane.
pub const END_BIT: u64 = (PAD_LAST as u64) << 56;

mod lanes;
pub mod positions;
mod tweak;

pub use lanes::{first_nonce, hash_many, hash_many_from_state, hash_many_from_state_uninit, keccak_f_many, lanes};
pub use tweak::{
    ADRS_CHAIN, ADRS_KEYS, ADRS_LEN, ADRS_TREE, ADRS_WOTS_PK, ADRS_WOTS_PRF, Adrs, adrs, frame, path_fold, th,
    th_digests, truncate,
};

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
mod single_avx512;

/// The Keccak-f\[1600\] permutation, in place: 24 rounds of θ, ρ, π, χ and ι. On AVX-512, one state in five vectors.
#[inline]
pub fn keccak_f(a: &mut [u64; STATE_LANES]) {
    cfg_select! {
        all(target_arch = "x86_64", target_feature = "avx512f") => single_avx512::permute(a),
        _ => lanes::permute(a),
    }
}

/// One sponge step: XOR the rate block `block` into `state` and permute.
#[inline]
fn absorb(state: &mut [u64; STATE_LANES], block: &[u64; RATE_LANES]) {
    for (s, b) in state.iter_mut().zip(block) {
        *s ^= b;
    }
    keccak_f(state);
}

/// A full block of message bytes, as rate lanes.
#[inline]
fn block_of(bytes: &[u8; RATE]) -> [u64; RATE_LANES] {
    core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
}

/// The final block: the last `tail.len() < RATE` message bytes, then the padding starting with `first`, as rate
/// lanes.
#[inline]
fn final_block(tail: &[u8], first: u8) -> [u64; RATE_LANES] {
    assert!(tail.len() < RATE, "a final block holds fewer than RATE message bytes");
    let mut bytes = [0u8; RATE];
    bytes[..tail.len()].copy_from_slice(tail);
    bytes[tail.len()] ^= first;
    bytes[RATE - 1] ^= PAD_LAST;
    block_of(&bytes)
}

/// The digest: the first [`OUT_LEN`] bytes of the state.
#[inline]
pub fn digest_of(state: &[u64; STATE_LANES]) -> [u8; OUT_LEN] {
    let mut out = [0u8; OUT_LEN];
    for (chunk, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *chunk = lane.to_le_bytes();
    }
    out
}

/// Streaming [`hash`].
#[derive(Clone)]
pub struct Hasher {
    state: [u64; STATE_LANES],
    buf: [u8; RATE],
    /// Bytes currently in `buf`, in `0..RATE`.
    buf_len: usize,
}

impl Hasher {
    pub fn new() -> Self {
        Self {
            state: [0; STATE_LANES],
            buf: [0; RATE],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) -> &mut Self {
        while !data.is_empty() {
            let take = (RATE - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == RATE {
                absorb(&mut self.state, &block_of(&self.buf));
                self.buf_len = 0;
            }
        }
        self
    }

    pub fn finalize(&self) -> [u8; OUT_LEN] {
        let mut state = self.state;
        absorb(&mut state, &final_block(&self.buf[..self.buf_len], PAD_FIRST));
        digest_of(&state)
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Overwrites `items` with their defaults before the memory is dropped: a seed, a PRF key, or what is derived from
/// them. `black_box` takes the slice as read afterwards, so that the optimizer keeps the fill: the current compiler
/// does (checked in the assembly), but neither `black_box` nor the fence guarantees it. Best effort, too: copies
/// elsewhere on the stack are not reached. `T: Copy`, as nothing is dropped.
pub fn wipe<T: Copy + Default>(items: &mut [T]) {
    items.fill(T::default());
    core::hint::black_box(&mut *items);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// SHAKE256 (FIPS 202) of `parts` concatenated, read to `out.len()` bytes: the sponge over Keccak-f\[1600\] at rate
/// [`RATE`], the byte XORed right after the message `0x1F` in place of Keccak-256's [`PAD_FIRST`]. For secret input:
/// the sponge's buffer and state are wiped after use. Only an input shorter than [`RATE`] bytes is absorbed without an
/// unwiped copy: [`Hasher::update`] copies each full block of a longer one and does not wipe the copy.
pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut state = absorb_secret(parts, SHAKE_PAD_FIRST);
    let mut blocks = out.chunks_mut(RATE).peekable();
    while let Some(block) = blocks.next() {
        squeeze(&state, block);
        if blocks.peek().is_some() {
            keccak_f(&mut state);
        }
    }
    wipe(&mut state);
}

/// [`hash`] of `parts` concatenated, for secret input: the sponge's buffer and state are wiped after use. Only an input
/// shorter than [`RATE`] bytes is absorbed without an unwiped copy: [`Hasher::update`] copies each full block of a
/// longer one and does not wipe the copy.
#[inline]
pub fn hash_secret(parts: &[&[u8]]) -> Hash {
    let mut state = absorb_secret(parts, PAD_FIRST);
    let digest = digest_of(&state);
    wipe(&mut state);
    digest
}

/// The state after absorbing `parts` concatenated and the padding starting with `first`. The sponge's buffer is
/// XORed into the state in place, with no padded copy, and wiped.
#[inline(always)]
fn absorb_secret(parts: &[&[u8]], first: u8) -> [u64; STATE_LANES] {
    let mut hasher = Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    let mut state = hasher.state;
    xor_final_block(&mut state, &hasher.buf[..hasher.buf_len], first);
    wipe(&mut hasher.state);
    wipe(&mut hasher.buf);
    keccak_f(&mut state);
    state
}

/// XORs the final block into `state`'s rate: the last `tail.len() < RATE` message bytes, then the padding starting
/// with `first`. Byte by byte, as [`final_block`]'s padded copy would hold a secret `tail`.
#[inline(always)]
fn xor_final_block(state: &mut [u64; STATE_LANES], tail: &[u8], first: u8) {
    assert!(tail.len() < RATE, "a final block holds fewer than RATE message bytes");
    for (k, byte) in (0..RATE).zip(tail.iter().chain([&first])) {
        state[k / 8] ^= u64::from(*byte) << (8 * (k % 8));
    }
    state[RATE_LANES - 1] ^= END_BIT;
}

/// States [`shake256_many`] permutes at once: a multiple of every backend's lanes, few enough to stay in cache.
const SHAKE_GROUP: usize = 64;

/// [`shake256`] of each `len`-byte input of `data`, `len < RATE`, read to `out_len` bytes each into `out`, in order:
/// `SHAKE_GROUP` states at a time, squeezed in lockstep through [`keccak_f_many`]. For secret input: the states are
/// wiped after use. Writes nothing if `out_len` is 0.
///
/// # Panics
///
/// If `len` is `RATE` or more, or `data` and `out` do not hold the same number of inputs.
pub fn shake256_many(data: &[u8], len: usize, out: &mut [u8], out_len: usize) {
    if out_len == 0 {
        return;
    }
    let n = out.len() / out_len;
    assert_eq!((data.len(), out.len()), (n * len, n * out_len));
    let mut states = [[0; STATE_LANES]; SHAKE_GROUP];
    for (g, out) in out.chunks_mut(SHAKE_GROUP * out_len).enumerate() {
        let states = &mut states[..out.len() / out_len];
        for (i, state) in states.iter_mut().enumerate() {
            *state = [0; STATE_LANES];
            xor_final_block(state, &data[(g * SHAKE_GROUP + i) * len..][..len], SHAKE_PAD_FIRST);
        }
        for at in (0..out_len).step_by(RATE) {
            keccak_f_many(states);
            for (state, out) in states.iter().zip(out.chunks_mut(out_len)) {
                squeeze(state, &mut out[at..out_len.min(at + RATE)]);
            }
        }
    }
    wipe(states.as_flattened_mut());
}

/// The first `block.len() <= RATE` bytes of `state`'s rate, into `block`.
fn squeeze(state: &[u64; STATE_LANES], block: &mut [u8]) {
    let lanes = state.iter().flat_map(|lane| lane.to_le_bytes());
    for (byte, from) in block.iter_mut().zip(lanes) {
        *byte = from;
    }
}

/// Keccak-256 of `data`, Ethereum's `keccak256`: FIPS 202's sponge over Keccak-f\[1600\] with
/// rate [`RATE`] and Keccak's original padding.
pub fn hash(data: &[u8]) -> [u8; OUT_LEN] {
    hash_from_state(data, &[0; STATE_LANES])
}

/// `message` padded as [`hash`] pads it: its bytes, then the padding to the end of the last block.
pub fn pad(message: &[u8]) -> impl Iterator<Item = u8> + use<'_> {
    let (blocks, tail) = message.as_chunks::<RATE>();
    let last = final_block(tail, PAD_FIRST).into_iter().flat_map(u64::to_le_bytes);
    blocks.as_flattened().iter().copied().chain(last)
}

/// A binary Merkle tree's node: the [`hash`] of its two children's digests, left then right.
pub fn hash_pair(left: &[u8; OUT_LEN], right: &[u8; OUT_LEN]) -> [u8; OUT_LEN] {
    let mut pair = [0; 2 * OUT_LEN];
    pair[..OUT_LEN].copy_from_slice(left);
    pair[OUT_LEN..].copy_from_slice(right);
    hash(&pair)
}

/// The state after absorbing `n_blocks` all-zero blocks.
pub fn zero_prefix_state(n_blocks: usize) -> [u64; STATE_LANES] {
    let mut state = [0; STATE_LANES];
    for _ in 0..n_blocks {
        keccak_f(&mut state);
    }
    state
}

/// [`hash`] continued from a sponge state that has absorbed whole blocks (see [`zero_prefix_state`]): `data` is the
/// rest of the message.
fn hash_from_state(data: &[u8], state: &[u64; STATE_LANES]) -> [u8; OUT_LEN] {
    let mut state = *state;
    let (blocks, tail) = data.as_chunks::<RATE>();
    for block in blocks {
        absorb(&mut state, &block_of(block));
    }
    absorb(&mut state, &final_block(tail, PAD_FIRST));
    digest_of(&state)
}

#[cfg(test)]
mod tests;
