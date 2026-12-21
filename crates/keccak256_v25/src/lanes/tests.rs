//! Backend parity tests for batched Keccak lanes.

use super::*;

/// Every batched entry point on backend `S` against one state at a time: whole groups and a remainder.
fn matches_the_scalar_backend<S: Lane>() {
    let name = core::any::type_name::<S>();
    let w = MAX_WIDTH as u64;
    let template: [u64; STATE_LANES] =
        core::array::from_fn(|i| (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));

    let states: Vec<[u64; STATE_LANES]> = (0..2 * w + 1)
        .map(|l| template.map(|x| x ^ (l << 32)))
        .collect();
    let (mut got, mut want) = (states.clone(), states);
    keccak_f_many_with::<S>(&mut got);
    keccak_f_many_with::<u64>(&mut want);
    assert_eq!(got, want, "{name} keccak_f_many");

    for start in 0..2 * w {
        for end in start..start + 3 * w {
            assert_eq!(
                first_nonce_with::<S>(&template, 4, start..end, 3, 0xf),
                first_nonce_with::<u64>(&template, 4, start..end, 3, 0xf),
                "{name} first_nonce {start}..{end}"
            );
        }
    }

    for len in [0usize, 8, 64, 135, 136, 137, 408] {
        let n = 2 * w as usize + 1;
        let data: Vec<u8> = (0..n * len).map(|i| (i * 31 + len) as u8).collect();
        let mut got = vec![MaybeUninit::uninit(); n * OUT_LEN];
        let mut want = vec![MaybeUninit::uninit(); n * OUT_LEN];
        hash_many_with::<S>(&data, len, &template, &mut got);
        hash_many_with::<u64>(&data, len, &template, &mut want);
        // SAFETY: the hash writes every byte of its output.
        let (got, want) = unsafe { (got.assume_init_ref(), want.assume_init_ref()) };
        assert_eq!(got, want, "{name} hash_many {len}");
    }
}

/// The entry points pick the widest backend the CPU runs, not a narrower one.
#[test]
fn the_widest_backend_runs() {
    let widest = cfg_select! {
        all(target_arch = "x86_64", target_feature = "sse2") => {
            if cpu_has!("avx512f") { 8 } else if cpu_has!("avx2") { 4 } else { 1 }
        }
        all(target_arch = "aarch64", target_endian = "little", target_feature = "neon") => 2,
        _ => 1,
    };
    assert_eq!(lanes(), widest);
}

/// Every backend this CPU runs, each of which the entry points may pick.
#[test]
fn every_backend_matches_the_scalar_one() {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if cpu_has!("avx2") {
            matches_the_scalar_backend::<x86::Avx2>();
        }
        if cpu_has!("avx512f") {
            matches_the_scalar_backend::<x86::Avx512>();
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "neon"))]
    {
        matches_the_scalar_backend::<arm::Neon<false>>();
        if cpu_has!("sha3") {
            matches_the_scalar_backend::<arm::Neon<true>>();
        }
    }
}
