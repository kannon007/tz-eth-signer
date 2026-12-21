//! Little-endian AArch64 NEON backend (optional ARMv8.2-A SHA3 instructions).

use super::Lane;
use crate::{RATE_LANES, STATE_LANES};
use core::arch::aarch64::*;

/// Two states in a NEON register. With `SHA3`, χ is one `BCAX`, the column parity two `EOR3` and θ's
/// rotate-and-XOR one `RAX1`, so its methods run only once `cpu_has!` has found sha3: inlined into the
/// function `dispatch!` compiles with it, or out of line in tests.
#[derive(Clone, Copy)]
pub(super) struct Neon<const SHA3: bool>(uint64x2_t);

impl<const SHA3: bool> Lane for Neon<SHA3> {
    const WIDTH: usize = 2;

    #[inline(always)]
    fn load(src: &[u64]) -> Self {
        let src: &[u64; 2] = src.try_into().unwrap();
        // SAFETY: `src` is 16 readable bytes, and NEON is in the aarch64 baseline.
        Self(unsafe { vld1q_u64(src.as_ptr()) })
    }
    #[inline(always)]
    fn store(self, dst: &mut [u64]) {
        let dst: &mut [u64; 2] = dst.try_into().unwrap();
        // SAFETY: `dst` is 16 writable bytes, and NEON is in the aarch64 baseline.
        unsafe { vst1q_u64(dst.as_mut_ptr(), self.0) }
    }
    #[inline(always)]
    fn splat(x: u64) -> Self {
        // SAFETY: NEON is in the aarch64 baseline.
        Self(unsafe { vdupq_n_u64(x) })
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        // SAFETY: NEON is in the aarch64 baseline.
        Self(unsafe { veorq_u64(self.0, o.0) })
    }
    #[inline(always)]
    fn rotl<const N: i32>(self) -> Self {
        if N == 0 {
            return self;
        }
        // SAFETY: NEON is in the aarch64 baseline.
        unsafe {
            let l = vshlq_u64(self.0, vdupq_n_s64(N as i64));
            let r = vshlq_u64(self.0, vdupq_n_s64(N as i64 - 64));
            Self(vorrq_u64(l, r))
        }
    }
    #[inline(always)]
    fn chi(a: Self, b: Self, c: Self) -> Self {
        if SHA3 {
            // BCAX(a, c, b) = a ^ (c & !b).
            // SAFETY: sha3 is on (see the type).
            return Self(unsafe { vbcaxq_u64(a.0, c.0, b.0) });
        }
        // SAFETY: NEON is in the aarch64 baseline.
        Self(unsafe { veorq_u64(a.0, vbicq_u64(c.0, b.0)) })
    }
    #[inline(always)]
    fn xor5(a: Self, b: Self, c: Self, d: Self, e: Self) -> Self {
        if SHA3 {
            // SAFETY: sha3 is on (see the type).
            return Self(unsafe { veor3q_u64(veor3q_u64(a.0, b.0, c.0), d.0, e.0) });
        }
        a.xor(b).xor(c).xor(d).xor(e)
    }
    #[inline(always)]
    fn theta_d(c_prev: Self, c_next: Self) -> Self {
        if SHA3 {
            // SAFETY: sha3 is on (see the type).
            return Self(unsafe { vrax1q_u64(c_prev.0, c_next.0) });
        }
        c_prev.xor(c_next.rotl::<1>())
    }
    /// `absorb` on two inputs: two words of each per load, `ZIP1` and `ZIP2` turning the two rows into
    /// two lanes.
    #[inline(always)]
    fn absorb(st: &mut [Self; STATE_LANES], inputs: &[u8], len: usize, at: usize, words: usize) {
        assert!(words <= RATE_LANES && at + 8 * words <= len);
        let (a, b) = (&inputs[at..][..8 * words], &inputs[len + at..][..8 * words]);
        for (p, (x, y)) in a.as_chunks::<16>().0.iter().zip(b.as_chunks::<16>().0).enumerate() {
            // SAFETY: `x` and `y` are 16 readable bytes each, and NEON is in the aarch64 baseline.
            unsafe {
                let (x, y) = (vld1q_u64(x.as_ptr().cast()), vld1q_u64(y.as_ptr().cast()));
                st[2 * p] = Self(veorq_u64(st[2 * p].0, vzip1q_u64(x, y)));
                st[2 * p + 1] = Self(veorq_u64(st[2 * p + 1].0, vzip2q_u64(x, y)));
            }
        }
        if words % 2 == 1 {
            let w = words - 1;
            let word = |input: &[u8]| u64::from_le_bytes(*input[8 * w..].first_chunk().unwrap());
            st[w] = st[w].xor(Self::load(&[word(a), word(b)]));
        }
    }

    /// `digests` on two inputs: `ZIP1` of two digest lanes is two words of the first input, `ZIP2` of
    /// the second.
    #[inline(always)]
    fn digests(st: &[Self; STATE_LANES], out: &mut [core::mem::MaybeUninit<u8>]) {
        // SAFETY: NEON is in the aarch64 baseline.
        let halves = unsafe {
            [
                vzip1q_u64(st[0].0, st[1].0),
                vzip1q_u64(st[2].0, st[3].0),
                vzip2q_u64(st[0].0, st[1].0),
                vzip2q_u64(st[2].0, st[3].0),
            ]
        };
        for (bytes, half) in out.as_chunks_mut::<16>().0.iter_mut().zip(halves) {
            // SAFETY: `bytes` is 16 writable bytes, and NEON is in the aarch64 baseline.
            unsafe { vst1q_u64(bytes.as_mut_ptr().cast(), half) }
        }
    }
}
