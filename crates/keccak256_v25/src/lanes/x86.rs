//! The x86 backends (`Avx2`, `Avx512`). Their methods run only once `cpu_has!` has found their
//! feature: inlined into the function `dispatch!` compiles with it, or out of line in tests.

use super::Lane;
use crate::{RATE_LANES, STATE_LANES};
use core::arch::x86_64::*;

/// Four states in a YMM register. No 64-bit rotate before AVX-512, so a rotation is a shift pair.
#[derive(Clone, Copy)]
pub(super) struct Avx2(__m256i);

impl Lane for Avx2 {
    const WIDTH: usize = 4;

    #[inline(always)]
    fn load(src: &[u64]) -> Self {
        let src: &[u64; 4] = src.try_into().unwrap();
        // SAFETY: avx2 is on (see the module), and `src` is 32 readable bytes.
        Self(unsafe { _mm256_loadu_si256(src.as_ptr().cast()) })
    }
    #[inline(always)]
    fn store(self, dst: &mut [u64]) {
        let dst: &mut [u64; 4] = dst.try_into().unwrap();
        // SAFETY: avx2 is on (see the module), and `dst` is 32 writable bytes.
        unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), self.0) }
    }
    #[inline(always)]
    fn splat(x: u64) -> Self {
        // SAFETY: avx2 is on (see the module).
        Self(unsafe { _mm256_set1_epi64x(x as i64) })
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        // SAFETY: avx2 is on (see the module).
        Self(unsafe { _mm256_xor_si256(self.0, o.0) })
    }
    #[inline(always)]
    fn rotl<const N: i32>(self) -> Self {
        if N == 0 {
            return self;
        }
        // SAFETY: avx2 is on (see the module).
        unsafe {
            let l = if N == 1 {
                _mm256_add_epi64(self.0, self.0)
            } else {
                _mm256_sll_epi64(self.0, _mm_cvtsi32_si128(N))
            };
            let r = _mm256_srl_epi64(self.0, _mm_cvtsi32_si128(64 - N));
            Self(_mm256_or_si256(l, r))
        }
    }
    #[inline(always)]
    fn chi(a: Self, b: Self, c: Self) -> Self {
        // SAFETY: avx2 is on (see the module).
        Self(unsafe { _mm256_xor_si256(a.0, _mm256_andnot_si256(b.0, c.0)) })
    }
}

/// Eight states in a ZMM register, with a native rotate and `vpternlogq` for χ and the column parity.
#[derive(Clone, Copy)]
pub(super) struct Avx512(__m512i);

impl Lane for Avx512 {
    const WIDTH: usize = 8;

    #[inline(always)]
    fn load(src: &[u64]) -> Self {
        let src: &[u64; 8] = src.try_into().unwrap();
        // SAFETY: avx512f is on (see the module), and `src` is 64 readable bytes.
        Self(unsafe { _mm512_loadu_si512(src.as_ptr().cast()) })
    }
    #[inline(always)]
    fn store(self, dst: &mut [u64]) {
        let dst: &mut [u64; 8] = dst.try_into().unwrap();
        // SAFETY: avx512f is on (see the module), and `dst` is 64 writable bytes.
        unsafe { _mm512_storeu_si512(dst.as_mut_ptr().cast(), self.0) }
    }
    #[inline(always)]
    fn splat(x: u64) -> Self {
        // SAFETY: avx512f is on (see the module).
        Self(unsafe { _mm512_set1_epi64(x as i64) })
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        // SAFETY: avx512f is on (see the module).
        Self(unsafe { _mm512_xor_si512(self.0, o.0) })
    }
    #[inline(always)]
    fn rotl<const N: i32>(self) -> Self {
        // SAFETY: avx512f is on (see the module).
        Self(unsafe { _mm512_rol_epi64::<N>(self.0) })
    }
    #[inline(always)]
    fn chi(a: Self, b: Self, c: Self) -> Self {
        // The truth table of `a ^ (!b & c)` over (a, b, c) = (0xF0, 0xCC, 0xAA).
        // SAFETY: avx512f is on (see the module).
        Self(unsafe { _mm512_ternarylogic_epi64::<0xD2>(a.0, b.0, c.0) })
    }
    #[inline(always)]
    fn xor5(a: Self, b: Self, c: Self, d: Self, e: Self) -> Self {
        // SAFETY: avx512f is on (see the module).
        unsafe {
            let t = _mm512_ternarylogic_epi64::<0x96>(a.0, b.0, c.0);
            Self(_mm512_ternarylogic_epi64::<0x96>(t, d.0, e.0))
        }
    }
    /// `absorb` on eight inputs: each input's words in rows of eight, transposed into one register per
    /// word.
    #[inline(always)]
    fn absorb(st: &mut [Self; STATE_LANES], inputs: &[u8], len: usize, at: usize, words: usize) {
        assert!(words <= RATE_LANES && at + 8 * words <= len);
        for g in 0..words.div_ceil(8) {
            let n = (words - 8 * g).min(8);
            // SAFETY: avx512f is on (see the module).
            let mut rows = [unsafe { _mm512_setzero_si512() }; 8];
            for (l, row) in rows.iter_mut().enumerate() {
                let bytes = &inputs[l * len + at + 64 * g..][..8 * n];
                // SAFETY: avx512f is on (see the module), and the mask reads the row's `n` words and no others.
                *row = unsafe { _mm512_maskz_loadu_epi64(((1u32 << n) - 1) as __mmask8, bytes.as_ptr().cast()) };
            }
            for (lane, col) in st[8 * g..8 * g + n].iter_mut().zip(transpose8(rows)) {
                *lane = lane.xor(Avx512(col));
            }
        }
    }

    /// `digests` on eight inputs: the four digest lanes transposed into rows, two inputs' rows per store.
    #[inline(always)]
    fn digests(st: &[Self; STATE_LANES], out: &mut [core::mem::MaybeUninit<u8>]) {
        // SAFETY: avx512f is on (see the module).
        let zero = unsafe { _mm512_setzero_si512() };
        let rows = transpose8([st[0].0, st[1].0, st[2].0, st[3].0, zero, zero, zero, zero]);
        for ([first, second], bytes) in rows.as_chunks::<2>().0.iter().zip(out.as_chunks_mut::<64>().0) {
            // SAFETY: avx512f is on (see the module), and `bytes` is 64 writable bytes.
            unsafe { _mm512_storeu_si512(bytes.as_mut_ptr().cast(), _mm512_shuffle_i64x2::<0x44>(*first, *second)) }
        }
    }
}

/// The 8x8 transpose of 64-bit words: word `j` of row `i` becomes word `i` of row `j`.
#[inline(always)]
fn transpose8(r: [__m512i; 8]) -> [__m512i; 8] {
    // SAFETY: avx512f is on (see the module).
    unsafe {
        // Pairs of words, then 128-bit lane picks to finish.
        let (a0, a1) = (_mm512_unpacklo_epi64(r[0], r[1]), _mm512_unpackhi_epi64(r[0], r[1]));
        let (a2, a3) = (_mm512_unpacklo_epi64(r[2], r[3]), _mm512_unpackhi_epi64(r[2], r[3]));
        let (a4, a5) = (_mm512_unpacklo_epi64(r[4], r[5]), _mm512_unpackhi_epi64(r[4], r[5]));
        let (a6, a7) = (_mm512_unpacklo_epi64(r[6], r[7]), _mm512_unpackhi_epi64(r[6], r[7]));
        let b0 = _mm512_shuffle_i64x2::<0x88>(a0, a2);
        let b1 = _mm512_shuffle_i64x2::<0x88>(a1, a3);
        let b2 = _mm512_shuffle_i64x2::<0xDD>(a0, a2);
        let b3 = _mm512_shuffle_i64x2::<0xDD>(a1, a3);
        let b4 = _mm512_shuffle_i64x2::<0x88>(a4, a6);
        let b5 = _mm512_shuffle_i64x2::<0x88>(a5, a7);
        let b6 = _mm512_shuffle_i64x2::<0xDD>(a4, a6);
        let b7 = _mm512_shuffle_i64x2::<0xDD>(a5, a7);
        [
            _mm512_shuffle_i64x2::<0x88>(b0, b4),
            _mm512_shuffle_i64x2::<0x88>(b1, b5),
            _mm512_shuffle_i64x2::<0x88>(b2, b6),
            _mm512_shuffle_i64x2::<0x88>(b3, b7),
            _mm512_shuffle_i64x2::<0xDD>(b0, b4),
            _mm512_shuffle_i64x2::<0xDD>(b1, b5),
            _mm512_shuffle_i64x2::<0xDD>(b2, b6),
            _mm512_shuffle_i64x2::<0xDD>(b3, b7),
        ]
    }
}
