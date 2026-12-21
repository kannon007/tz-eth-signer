//! The permutation over any lane type, and the batched entry points that permute several states at once, one vector
//! register per state lane: AVX-512 (eight states), AVX2 (four), NEON on little-endian AArch64 (two, with the SHA3
//! instructions where the CPU has them), or one at a time elsewhere. Every batched function is byte-identical to its
//! one-input form.
//!
//! Each entry point takes the widest backend the CPU runs. With the `std` feature it asks the OS, so a build for the
//! architecture's baseline still uses every backend; without it, the build's target features decide.

use crate::{END_BIT, OUT_LEN, PAD_FIRST, RATE, RATE_LANES, STATE_LANES, hash_from_state, keccak_f};
use core::mem::MaybeUninit;
use core::ops::Range;

mod permute;
pub(crate) use permute::{permute, permute_first_row};

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86;

#[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "neon"))]
mod arm;

/// One state lane across [`Lane::WIDTH`] states. The permutation is written once over this trait.
///
/// A vector backend's methods run its feature's instructions from safe code: only call code generic over one after
/// `cpu_has!` has found that feature, as `dispatch!` does.
pub(crate) trait Lane: Copy {
    const WIDTH: usize;

    /// The lane of every state, from `src`, which holds exactly `WIDTH` words.
    fn load(src: &[u64]) -> Self;
    /// The inverse of [`load`](Self::load).
    fn store(self, dst: &mut [u64]);
    fn splat(x: u64) -> Self;
    fn xor(self, o: Self) -> Self;
    /// Rotate left by `N`, `0 <= N < 64`.
    fn rotl<const N: i32>(self) -> Self;
    /// χ on one lane: `a ^ (!b & c)`.
    fn chi(a: Self, b: Self, c: Self) -> Self;

    #[inline(always)]
    fn xor5(a: Self, b: Self, c: Self, d: Self, e: Self) -> Self {
        a.xor(b).xor(c).xor(d).xor(e)
    }

    /// θ's column effect: `c_prev ^ rotl(c_next, 1)`.
    #[inline(always)]
    fn theta_d(c_prev: Self, c_next: Self) -> Self {
        c_prev.xor(c_next.rotl::<1>())
    }

    /// XOR the `words` little-endian words of every input from byte `at` on into `st[..words]`, input `l` at
    /// `inputs[l * len..]`.
    #[inline(always)]
    fn absorb(st: &mut [Self; STATE_LANES], inputs: &[u8], len: usize, at: usize, words: usize) {
        for (w, lane) in st[..words].iter_mut().enumerate() {
            *lane = lane.xor(gather(|l| {
                u64::from_le_bytes(*inputs[l * len + at + 8 * w..].first_chunk().unwrap())
            }));
        }
    }

    /// Every input's digest, the first [`OUT_LEN`] bytes of its state, input `l`'s at `out[l * OUT_LEN..]`.
    #[inline(always)]
    fn digests(st: &[Self; STATE_LANES], out: &mut [MaybeUninit<u8>]) {
        let mut words = [[0; MAX_WIDTH]; OUT_LEN / 8];
        for (words, &lane) in words.iter_mut().zip(st) {
            *words = scatter(lane);
        }
        for (l, digest) in out.as_chunks_mut::<OUT_LEN>().0.iter_mut().enumerate() {
            for (w, bytes) in digest.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                bytes.write_copy_of_slice(&words[w][l].to_le_bytes());
            }
        }
    }
}

/// The widest [`Lane::WIDTH`].
pub(crate) const MAX_WIDTH: usize = 8;

/// The lane holding `f(l)` in state `l`.
#[inline(always)]
fn gather<S: Lane>(f: impl Fn(usize) -> u64) -> S {
    let mut words = [0; MAX_WIDTH];
    for (l, word) in words[..S::WIDTH].iter_mut().enumerate() {
        *word = f(l);
    }
    S::load(&words[..S::WIDTH])
}

/// Every state a copy of `state`.
#[inline(always)]
fn splat_all<S: Lane>(state: &[u64; STATE_LANES]) -> [S; STATE_LANES] {
    let mut st = [S::splat(0); STATE_LANES];
    for (lane, &x) in st.iter_mut().zip(state) {
        *lane = S::splat(x);
    }
    st
}

/// Every state's word of `lane`, in the first [`Lane::WIDTH`] entries.
#[inline(always)]
fn scatter<S: Lane>(lane: S) -> [u64; MAX_WIDTH] {
    let mut words = [0; MAX_WIDTH];
    lane.store(&mut words[..S::WIDTH]);
    words
}

/// Whether the CPU runs target feature `$f`: the OS's answer with `std`, else whether the build enables it.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_endian = "little", target_feature = "neon")
))]
macro_rules! cpu_has {
    ($f:tt) => {
        cfg_select! {
            all(feature = "std", target_arch = "x86_64") => std::arch::is_x86_feature_detected!($f),
            all(feature = "std", target_arch = "aarch64") => std::arch::is_aarch64_feature_detected!($f),
            _ => cfg!(target_feature = $f),
        }
    };
}

/// `$with::<S>(args)` on the widest backend `S` the CPU runs, inlined into a function compiled with its feature. Only
/// where the architecture's vector registers are in the baseline: a soft-float target (`x86_64-unknown-none`,
/// `aarch64-unknown-none-softfloat`) cannot enable a vector feature on a function, so it hashes one state at a time,
/// as big-endian AArch64 does, whose NEON loads would read the input's bytes as big-endian words. It returns from the
/// calling function, so it is that function's last expression.
macro_rules! dispatch {
    ($with:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)?) => {
        dispatch!(@arch $with, ($($arg: $ty),*), ($($arg),*), ($($ret)?))
    };
    (@arch $with:ident, $params:tt, $args:tt, $ret:tt) => {
        cfg_select! {
            all(target_arch = "x86_64", target_feature = "sse2") => {
                dispatch!(@first $with, $params, $args, $ret; "avx512f" => x86::Avx512, "avx2" => x86::Avx2; u64)
            }
            all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => {
                dispatch!(@first $with, $params, $args, $ret; "sha3" => arm::Neon<true>; arm::Neon<false>)
            }
            _ => $with::<u64> $args,
        }
    };
    (@first $with:ident, $params:tt, $args:tt, $ret:tt; $($f:tt => $S:ty),*; $fallback:ty) => {{
        $(
            if cpu_has!($f) {
                // `$ret` is the return type in parentheses, `()` for none.
                #[allow(unused_parens, clippy::unused_unit)]
                #[target_feature(enable = $f)]
                fn with $params -> $ret {
                    $with::<$S> $args
                }
                // SAFETY: the CPU runs the feature `with` is compiled with.
                return unsafe { with $args };
            }
        )*
        $with::<$fallback> $args
    }};
}

/// How many states the batched entry points permute at once on this CPU. They take any count, and permute the
/// remainder one at a time.
pub fn lanes() -> usize {
    dispatch!(lanes_with() -> usize)
}

#[inline(always)]
fn lanes_with<S: Lane>() -> usize {
    S::WIDTH
}

/// Keccak-f\[1600\] of every state in place.
pub fn keccak_f_many(states: &mut [[u64; STATE_LANES]]) {
    dispatch!(keccak_f_many_with(states: &mut [[u64; STATE_LANES]]))
}

/// [`keccak_f_many`] on backend `S`, [`Lane::WIDTH`] states at a time and the remainder one at a time.
#[inline(always)]
fn keccak_f_many_with<S: Lane>(states: &mut [[u64; STATE_LANES]]) {
    let mut groups = states.chunks_exact_mut(S::WIDTH);
    for group in &mut groups {
        // Register `i` holds lane `i` of every state.
        let mut st = [S::splat(0); STATE_LANES];
        for (i, lane) in st.iter_mut().enumerate() {
            *lane = gather(|l| group[l][i]);
        }
        permute(&mut st);
        for (i, &lane) in st.iter().enumerate() {
            for (state, word) in group.iter_mut().zip(scatter(lane)) {
                state[i] = word;
            }
        }
    }
    groups.into_remainder().iter_mut().for_each(keccak_f);
}

/// The first of `nonces` that, XORed into lane `at` of `template`, leaves lane `out` of the permuted state zero under
/// `mask`.
pub fn first_nonce(template: &[u64; STATE_LANES], at: usize, nonces: Range<u64>, out: usize, mask: u64) -> Option<u64> {
    assert!(
        out < 5,
        "the tested lane is in the first row, all the permutation computes in full"
    );
    dispatch!(
        first_nonce_with(
            template: &[u64; STATE_LANES],
            at: usize,
            nonces: Range<u64>,
            out: usize,
            mask: u64,
        ) -> Option<u64>
    )
}

/// [`first_nonce`] on backend `S`, [`Lane::WIDTH`] nonces at a time.
#[inline(always)]
fn first_nonce_with<S: Lane>(
    template: &[u64; STATE_LANES],
    at: usize,
    nonces: Range<u64>,
    out: usize,
    mask: u64,
) -> Option<u64> {
    let template = splat_all::<S>(template);
    let mut first = nonces.start;
    while first < nonces.end {
        let mut st = template;
        st[at] = st[at].xor(gather(|l| first.wrapping_add(l as u64)));
        permute_first_row(&mut st);
        let n = (nonces.end - first).min(S::WIDTH as u64) as usize;
        if let Some(l) = scatter(st[out])[..n].iter().position(|w| w & mask == 0) {
            return Some(first + l as u64);
        }
        first = first.saturating_add(S::WIDTH as u64);
    }
    None
}

/// Batched Keccak-256 of `data` split into `len`-byte inputs, writing one 32-byte digest per input to `out`.
pub fn hash_many(data: &[u8], len: usize, out: &mut [u8]) {
    hash_many_from_state(data, len, &[0; STATE_LANES], out);
}

/// [`hash_many`] continued from one sponge state shared by every input, which has absorbed whole blocks (see
/// [`zero_prefix_state`](crate::zero_prefix_state)). Byte-identical to hashing each full image.
pub fn hash_many_from_state(data: &[u8], len: usize, state: &[u64; STATE_LANES], out: &mut [u8]) {
    // SAFETY: the hash writes only whole digests, so the bytes stay initialized.
    let out = unsafe { &mut *(out as *mut [u8] as *mut [MaybeUninit<u8>]) };
    hash_many_from_state_uninit(data, len, state, out);
}

/// [`hash_many_from_state`] into bytes not yet written, every one of which it writes.
pub fn hash_many_from_state_uninit(data: &[u8], len: usize, state: &[u64; STATE_LANES], out: &mut [MaybeUninit<u8>]) {
    let n = out.len() / OUT_LEN;
    assert_eq!((data.len(), out.len()), (n * len, n * OUT_LEN));
    dispatch!(hash_many_with(data: &[u8], len: usize, state: &[u64; STATE_LANES], out: &mut [MaybeUninit<u8>]))
}

/// [`hash_many_from_state`] on backend `S`, [`Lane::WIDTH`] inputs at a time and the remainder one at a time.
#[inline(always)]
fn hash_many_with<S: Lane>(data: &[u8], len: usize, state: &[u64; STATE_LANES], out: &mut [MaybeUninit<u8>]) {
    let n = out.len() / OUT_LEN;
    for (g, digests) in out.chunks_exact_mut(S::WIDTH * OUT_LEN).enumerate() {
        hash_group::<S>(&data[g * S::WIDTH * len..][..S::WIDTH * len], len, state, digests);
    }
    for i in n / S::WIDTH * S::WIDTH..n {
        out[i * OUT_LEN..][..OUT_LEN].write_copy_of_slice(&hash_from_state(&data[i * len..][..len], state));
    }
}

/// The digests of [`Lane::WIDTH`] inputs of `len` bytes, input `l` at `inputs[l * len..]`.
#[inline(always)]
fn hash_group<S: Lane>(inputs: &[u8], len: usize, state: &[u64; STATE_LANES], out: &mut [MaybeUninit<u8>]) {
    let mut st = splat_all::<S>(state);
    let (blocks, tail) = (len / RATE, len % RATE);
    for b in 0..blocks {
        S::absorb(&mut st, inputs, len, b * RATE, RATE_LANES);
        permute(&mut st);
    }
    // The final block: the tail's whole words, its last partial word, then the padding, the same in every input.
    let (words, part) = (tail / 8, tail % 8);
    S::absorb(&mut st, inputs, len, blocks * RATE, words);
    if part > 0 {
        let at = blocks * RATE + 8 * words;
        st[words] = st[words].xor(gather(|l| {
            let mut bytes = [0u8; 8];
            bytes[..part].copy_from_slice(&inputs[l * len + at..][..part]);
            u64::from_le_bytes(bytes)
        }));
    }
    st[words] = st[words].xor(S::splat(u64::from(PAD_FIRST) << (8 * part)));
    st[RATE_LANES - 1] = st[RATE_LANES - 1].xor(S::splat(END_BIT));
    permute_first_row(&mut st);
    S::digests(&st, out);
}

#[cfg(test)]
mod tests;
