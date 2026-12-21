//! Unit tests for `keccak256_v25` (zero external dependencies: official Ethereum Keccak-256 &
//! NIST FIPS 202 SHAKE256 known-answer vectors plus streaming/batched equivalence).

use super::*;
use lanes::MAX_WIDTH;

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + 3) & 0xff) as u8).collect()
}

/// `wipe` leaves zeros in the buffer it is given, whatever the buffer's type.
#[test]
fn wipe_zeroes() {
    let mut bytes = pattern(300);
    wipe(&mut bytes);
    assert!(bytes.iter().all(|&b| b == 0));
    let mut lanes = [[u64::MAX; STATE_LANES]; 3];
    wipe(&mut lanes);
    assert!(lanes.as_flattened().iter().all(|&l| l == 0));
}

/// Official Ethereum Keccak-256 vectors plus streaming, padded, and `hash_secret` equivalence
/// across block boundaries (`RATE = 136`).
#[test]
fn matches_ethereum_keccak256() {
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        ),
        (
            b"abc",
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        ),
        (
            b"The quick brown fox jumps over the lazy dog",
            "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "45d3b367a6904e6e8d502ee04999a7c27647f91fa845d456525fd352ae3d7371",
        ),
    ];
    for &(input, want_hex) in vectors {
        let want = unhex(want_hex);
        assert_eq!(&hash(input)[..], &want[..]);
        let (a, b) = input.split_at(input.len() / 2);
        assert_eq!(&hash_secret(&[a, &[], b])[..], &want[..]);
    }

    // 136-byte (`RATE`) and 200-byte multi-block consistency across one-shot, streaming, pad, and hash_secret.
    for n in (0..420).chain([1023, 1024, 1025, 4096]) {
        let data = pattern(n);
        let want = hash(&data);
        let (a, b) = data.split_at(n / 3);
        assert_eq!(hash_secret(&[a, &[], b]), want, "{n} bytes in parts, secret");
        let padded: Vec<u8> = pad(&data).collect();
        let (blocks, rest) = padded.as_chunks::<RATE>();
        let mut state = [0; STATE_LANES];
        blocks.iter().for_each(|block| absorb(&mut state, &block_of(block)));
        assert!(rest.is_empty() && digest_of(&state) == want, "{n} bytes padded");
        for split in [1, 37, 136, 137] {
            let mut h = Hasher::new();
            data.chunks(split).for_each(|chunk| {
                h.update(chunk);
            });
            assert_eq!(h.finalize(), want, "{n} bytes in {split}-byte updates");
        }
    }
}

/// Official NIST FIPS 202 SHAKE256 known-answer vectors plus multi-part equivalence across block
/// boundaries.
#[test]
fn matches_shake256() {
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        ),
        (
            b"abc",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
        ),
        (
            b"The quick brown fox jumps over the lazy dog",
            "2f671343d9b2e1604dc9dcf0753e5fe15c7c64a0d283cbbf722d411a0e36f6ca",
        ),
    ];
    for &(input, want_hex) in vectors {
        let want = unhex(want_hex);
        let mut got = vec![0u8; want.len()];
        shake256(&[input], &mut got);
        assert_eq!(got, want);
        // Extended 64-byte XOF prefix must match the 32-byte digest.
        let mut wide = [0u8; 64];
        shake256(&[input], &mut wide);
        assert_eq!(&wide[..32], &want[..]);
    }

    for n in (0..420).chain([1023, 1024, 1025]) {
        let data = pattern(n);
        for len in [0, 1, 18, 50, 135, 136, 137, 272, 1296] {
            let mut one = vec![0; len];
            shake256(&[&data], &mut one);
            let mut split = vec![0; len];
            let (a, b) = data.split_at(n / 3);
            shake256(&[a, &[], b], &mut split);
            assert_eq!(split, one, "{n} bytes in parts to {len}");
        }
    }
}

/// The batched SHAKE256, whole groups and the remainder, to lengths around the output's block boundaries, against
/// the one-input form.
#[test]
fn batched_shake_matches_one_shot() {
    for len in [0, 50, 135] {
        for out_len in [1, 36, 136, 137, 300] {
            for n in [0, 1, SHAKE_GROUP + 1, 2 * SHAKE_GROUP] {
                let data = pattern(n * len);
                let mut got = vec![0; n * out_len];
                shake256_many(&data, len, &mut got, out_len);
                for (i, got) in got.chunks(out_len).enumerate() {
                    let mut want = vec![0; out_len];
                    shake256(&[&data[i * len..][..len]], &mut want);
                    assert_eq!(got, want, "{len} {out_len} {n}");
                }
            }
        }
    }
}

/// The batched hash, whole groups and the remainder, from the zero state and from a zero prefix, against hashing
/// each whole image.
#[test]
fn batched_hash_matches_one_shot() {
    for zero_blocks in [0usize, 1, 3] {
        let state = zero_prefix_state(zero_blocks);
        for len in [0usize, 8, 64, 135, 136, 137, 200, 408, 512] {
            for n in [1, MAX_WIDTH, 2 * MAX_WIDTH + 1] {
                let data: Vec<u8> = (0..n * len).map(|i| (i * 31 + zero_blocks) as u8).collect();
                let mut got = vec![0u8; n * OUT_LEN];
                hash_many_from_state(&data, len, &state, &mut got);
                for i in 0..n {
                    let mut whole = vec![0u8; zero_blocks * RATE];
                    whole.extend_from_slice(&data[i * len..(i + 1) * len]);
                    assert_eq!(
                        &got[i * OUT_LEN..][..OUT_LEN],
                        &hash(&whole)[..],
                        "{zero_blocks} {len} {n}"
                    );
                }
                if zero_blocks == 0 {
                    let mut plain = vec![0u8; n * OUT_LEN];
                    hash_many(&data, len, &mut plain);
                    assert_eq!(plain, got);
                }
            }
        }
    }
}

/// The batched permutation, whole groups and the remainder, against the scalar one.
#[test]
fn keccak_f_many_matches_keccak_f() {
    let states: Vec<[u64; STATE_LANES]> = (0..2 * MAX_WIDTH as u64 + 1)
        .map(|l| core::array::from_fn(|i| (l << 32) ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
        .collect();
    let mut got = states.clone();
    keccak_f_many(&mut got);
    for (mut want, got) in states.into_iter().zip(got) {
        keccak_f(&mut want);
        assert_eq!(got, want);
    }
}

/// The nonce search against permuting each candidate, at every nonce lane a grind uses and the lane its proof of
/// work reads: a first hit at every offset of a batch, ranges ending inside one, and a range up to `u64::MAX`, not
/// of whole batches, with no hit.
#[test]
fn first_nonce_matches_keccak_f() {
    let template: [u64; STATE_LANES] =
        core::array::from_fn(|i| (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let lanes = MAX_WIDTH as u64;
    for at in [0, 4, 8, 12] {
        let pass = |nonce: u64, mask: u64| {
            let mut state = template;
            state[at] ^= nonce;
            keccak_f(&mut state);
            state[3] & mask == 0
        };
        let mut offsets = [false; MAX_WIDTH];
        for start in 0..256 {
            for end in start..start + 3 * lanes {
                let want = (start..end).find(|&nonce| pass(nonce, 0xf));
                assert_eq!(
                    first_nonce(&template, at, start..end, 3, 0xf),
                    want,
                    "{at} {start}..{end}"
                );
                if let Some(hit) = want {
                    offsets[((hit - start) % lanes) as usize] = true;
                }
            }
        }
        assert!(offsets.iter().all(|&hit| hit), "a first hit at every offset of a batch");
        let top = u64::MAX - 3 * lanes - 1..u64::MAX;
        assert_eq!(top.clone().find(|&nonce| pass(nonce, 0xffff)), None);
        assert_eq!(first_nonce(&template, at, top, 3, 0xffff), None);
    }
}

/// A path as long as the index is wide ends at node 0 of its top level.
#[test]
fn path_fold_ends_at_node_zero() {
    let path = [0usize.to_le_bytes(); usize::BITS as usize];
    let top = path_fold(usize::MAX.to_le_bytes(), usize::MAX, &path, |_, j, _| j.to_le_bytes());
    assert_eq!(usize::from_le_bytes(top), 0);
}
