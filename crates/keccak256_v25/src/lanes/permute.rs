//! Generic Keccak-f[1600] permutation over [`super::Lane`] and the scalar `u64` backend.

use super::Lane;
use crate::{RC, STATE_LANES};

// The permutation's pieces are functions, not closures: `dispatch!` enables a backend's target feature on one function,
// and a closure is a function of its own that LLVM may leave out of line, without the feature, where every vector
// operation becomes a call.

/// The column parities of `a`.
#[inline(always)]
fn parities<S: Lane>(a: &[S; STATE_LANES]) -> [S; 5] {
    [
        S::xor5(a[0], a[5], a[10], a[15], a[20]),
        S::xor5(a[1], a[6], a[11], a[16], a[21]),
        S::xor5(a[2], a[7], a[12], a[17], a[22]),
        S::xor5(a[3], a[8], a[13], a[18], a[23]),
        S::xor5(a[4], a[9], a[14], a[19], a[24]),
    ]
}

/// θ's effect on each column, from the column parities `c`.
#[inline(always)]
fn theta<S: Lane>(c: &[S; 5]) -> [S; 5] {
    let mut d = *c;
    for (x, d) in d.iter_mut().enumerate() {
        *d = S::theta_d(c[(x + 4) % 5], c[(x + 1) % 5]);
    }
    d
}

/// Lane `i` of `a` after θ.
#[inline(always)]
fn t<S: Lane>(a: &[S; STATE_LANES], d: &[S; 5], i: usize) -> S {
    a[i].xor(d[i % 5])
}

/// Output row `y`'s lanes before χ: the lanes π sends there, after θ, each rotated by its ρ. `y` is a constant at every
/// call, so the match folds away.
#[inline(always)]
fn pi_row<S: Lane>(a: &[S; STATE_LANES], d: &[S; 5], y: usize) -> [S; 5] {
    match y {
        0 => [
            t(a, d, 0),
            t(a, d, 6).rotl::<44>(),
            t(a, d, 12).rotl::<43>(),
            t(a, d, 18).rotl::<21>(),
            t(a, d, 24).rotl::<14>(),
        ],
        1 => [
            t(a, d, 3).rotl::<28>(),
            t(a, d, 9).rotl::<20>(),
            t(a, d, 10).rotl::<3>(),
            t(a, d, 16).rotl::<45>(),
            t(a, d, 22).rotl::<61>(),
        ],
        2 => [
            t(a, d, 1).rotl::<1>(),
            t(a, d, 7).rotl::<6>(),
            t(a, d, 13).rotl::<25>(),
            t(a, d, 19).rotl::<8>(),
            t(a, d, 20).rotl::<18>(),
        ],
        3 => [
            t(a, d, 4).rotl::<27>(),
            t(a, d, 5).rotl::<36>(),
            t(a, d, 11).rotl::<10>(),
            t(a, d, 17).rotl::<15>(),
            t(a, d, 23).rotl::<56>(),
        ],
        _ => [
            t(a, d, 2).rotl::<62>(),
            t(a, d, 8).rotl::<55>(),
            t(a, d, 14).rotl::<39>(),
            t(a, d, 15).rotl::<41>(),
            t(a, d, 21).rotl::<2>(),
        ],
    }
}

/// Output row `y` from its lanes before χ (`pi_row`), each rotated by its ρ: χ, ι on row 0, stored into `out` and folded
/// into the column parities `c`.
#[inline(always)]
fn chi_row<S: Lane>(out: &mut [S; STATE_LANES], c: &mut [S; 5], y: usize, [b0, b1, b2, b3, b4]: [S; 5], rc: u64) {
    let mut r = [
        S::chi(b0, b1, b2),
        S::chi(b1, b2, b3),
        S::chi(b2, b3, b4),
        S::chi(b3, b4, b0),
        S::chi(b4, b0, b1),
    ];
    if y == 0 {
        r[0] = r[0].xor(S::splat(rc));
    }
    for x in 0..5 {
        out[5 * y + x] = r[x];
        c[x] = if y == 0 { r[x] } else { c[x].xor(r[x]) };
    }
}

// The x86 rounds go in pairs, one into each state.
#[cfg(target_arch = "x86_64")]
const _: () = assert!(RC.len().is_multiple_of(2));

/// The 24 rounds of θ, ρ, π, χ and ι, on x86. Straight-line, so every rotation is an immediate and every lane a
/// register.
///
/// Each round reads one state and writes the other, a whole output row at a time: its five lanes, rotated by their ρ
/// from where π takes them, then χ, then the row is stored and folded into the next round's column parities. A row
/// at a time keeps about sixteen values live, which fits AVX2's sixteen registers, where forming all twenty-five lanes
/// before χ spills.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn permute<S: Lane>(a: &mut [S; STATE_LANES]) {
    let mut c = parities(a);
    let mut e = *a;
    for &[rc0, rc1] in RC.as_chunks::<2>().0 {
        round::<S, 5>(a, &mut e, &mut c, rc0);
        round::<S, 5>(&e, a, &mut c, rc1);
    }
}

/// [`permute`] where only the first row of the result is read, as a digest, a grind's lane or a challenge reads it:
/// lanes `0..5` come out permuted, the others are left stale. The last round computes that row alone.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn permute_first_row<S: Lane>(a: &mut [S; STATE_LANES]) {
    let mut c = parities(a);
    let mut e = *a;
    for &[rc0, rc1] in RC[..RC.len() - 2].as_chunks::<2>().0 {
        round::<S, 5>(a, &mut e, &mut c, rc0);
        round::<S, 5>(&e, a, &mut c, rc1);
    }
    round::<S, 5>(a, &mut e, &mut c, RC[RC.len() - 2]);
    round::<S, 1>(&e, a, &mut c, RC[RC.len() - 1]);
}

/// One round from `a` into the first `ROWS` rows of `out`, `c` holding the column parities of `a` on entry and, for a
/// whole round, of `out` on exit.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn round<S: Lane, const ROWS: usize>(a: &[S; STATE_LANES], out: &mut [S; STATE_LANES], c: &mut [S; 5], rc: u64) {
    let d = theta(c);
    chi_row(out, c, 0, pi_row(a, &d, 0), rc);
    if ROWS > 1 {
        chi_row(out, c, 1, pi_row(a, &d, 1), rc);
    }
    if ROWS > 2 {
        chi_row(out, c, 2, pi_row(a, &d, 2), rc);
    }
    if ROWS > 3 {
        chi_row(out, c, 3, pi_row(a, &d, 3), rc);
    }
    if ROWS > 4 {
        chi_row(out, c, 4, pi_row(a, &d, 4), rc);
    }
}

/// The 24 rounds of θ, ρ, π, χ and ι, elsewhere. Straight-line, so every rotation is an immediate and every lane a
/// register.
///
/// ρ and π are written by output row, χ takes the rows in turn, and the next round's column parities accumulate from
/// the lanes χ writes, which schedules better than forming every lane before χ and every parity after it. With 32
/// vector registers (NEON) nothing spills, and the x86 form's second state only adds loads and stores.
#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub(crate) fn permute<S: Lane>(a: &mut [S; STATE_LANES]) {
    let mut c = parities(a);
    for &rc in &RC {
        let d = theta(&c);
        let rows = [
            pi_row(a, &d, 0),
            pi_row(a, &d, 1),
            pi_row(a, &d, 2),
            pi_row(a, &d, 3),
            pi_row(a, &d, 4),
        ];
        for (y, &row) in rows.iter().enumerate() {
            chi_row(a, &mut c, y, row, rc);
        }
    }
}

/// The whole [`permute`]: every lane comes out permuted, which covers the first row the callers read.
#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub(crate) fn permute_first_row<S: Lane>(a: &mut [S; STATE_LANES]) {
    permute(a);
}

/// One state: the scalar permutation, and the batched one where no vector backend applies.
impl Lane for u64 {
    const WIDTH: usize = 1;

    #[inline(always)]
    fn load(src: &[u64]) -> Self {
        src[0]
    }
    #[inline(always)]
    fn store(self, dst: &mut [u64]) {
        dst[0] = self;
    }
    #[inline(always)]
    fn splat(x: u64) -> Self {
        x
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        self ^ o
    }
    #[inline(always)]
    fn rotl<const N: i32>(self) -> Self {
        self.rotate_left(N as u32)
    }
    #[inline(always)]
    fn chi(a: Self, b: Self, c: Self) -> Self {
        a ^ (!b & c)
    }
}
