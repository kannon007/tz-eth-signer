//! `bindings-v0.26.0` (`lean-xmss@3b90ffe` `#68` `pruning-160`) vector, endianness,
//! context-separation, canonical-interval, and `test-vectors/MANIFEST.json` SHA-256 tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use lean_xmss_v25::internals::*;
use lean_xmss_v25::*;

fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Self-contained FIPS 180-4 SHA-256 for verifying `test-vectors/MANIFEST.json` without
/// adding any external crate dependencies to `lean_xmss_v25`.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (dst, word) in out.chunks_exact_mut(4).zip(h) {
        dst.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// 1. Upstream `spec.hex` (`b = 0, 1, 2`) verified via both host `pruned` and `#![no_std]`
///    `generate_from_seed_log_lifetime` + `sign_from_seed_cache`.
#[test]
fn upstream_spec_hex_b0_b1_b2_matches_no_std_and_host() {
    let raw = std::fs::read_to_string(repo_root().join("test-vectors/lean_xmss/spec.hex")).unwrap();
    let lines: Vec<Vec<u8>> = raw.lines().skip(1).map(unhex).collect();
    assert_eq!(lines.len(), 5);
    let seed: SecretKey = core::array::from_fn(|i| 0x80 + i as u8);
    let mut caches = Vec::new();
    for b in 0..3u8 {
        let (pk_nostd, cache) = generate_from_seed_log_lifetime(&seed, b).unwrap();
        let sk_host = LeanXmssExpandedSecretKey::pruned(&seed, u32::from(b)).unwrap();
        assert_eq!(pk_nostd.to_bytes()[..], lines[usize::from(b)][..], "no_std b={b}");
        assert_eq!(sk_host.public_key(), pk_nostd, "host vs no_std b={b}");
        assert_eq!(cache, sk_host.cache_to_bytes(), "cache format b={b}");
        caches.push((pk_nostd, cache));
    }
    let message: Message = lines[3][..].try_into().unwrap();
    let (pk2, cache2) = &caches[2];
    let sig = sign_from_seed_cache(&seed, pk2, cache2, &message, 3).unwrap();
    assert_eq!(sig.to_bytes()[..], lines[4][..]);
    assert!(verify(pk2, &message, &sig));
}

/// 2. `known_answer.hex` and `v25_pruned_registration.txt` relocated under `test-vectors/lean_xmss/`.
#[test]
fn relocated_known_answer_and_pruned_registration_verify() {
    let vec_dir = repo_root().join("test-vectors/lean_xmss");

    // known_answer.hex
    let ka_raw = std::fs::read_to_string(vec_dir.join("known_answer.hex")).unwrap();
    let mut ka_lines = ka_raw.lines().map(unhex);
    let ka_pk = LeanXmssPublicKey::from_bytes(&ka_lines.next().unwrap().try_into().unwrap());
    let ka_sig = LeanXmssSignature::from_bytes(&ka_lines.next().unwrap().try_into().unwrap());
    let ka_msg: Message = core::array::from_fn(|i| (7 * i + 3) as u8);
    assert_eq!(ka_sig.leaf_index(), 0xA5C3_7E19);
    assert!(verify(&ka_pk, &ka_msg, &ka_sig));

    // v25_pruned_registration.txt (seed [0x19; 32], b = 1 -> 0..=1, leaf 0, message [0x42; 40])
    let reg_raw = std::fs::read_to_string(vec_dir.join("v25_pruned_registration.txt")).unwrap();
    let mut kv = BTreeMap::new();
    for line in reg_raw.lines().filter(|l| !l.trim().is_empty()) {
        let (k, v) = line.split_once('=').unwrap();
        kv.insert(k.trim(), unhex(v.trim()));
    }
    let reg_pk = LeanXmssPublicKey::from_bytes(&kv["pk"][..].try_into().unwrap());
    let reg_msg: Message = kv["message"][..].try_into().unwrap();
    let reg_sig = LeanXmssSignature::from_bytes(&kv["signature"][..].try_into().unwrap());
    assert!(verify(&reg_pk, &reg_msg, &reg_sig));

    let (gen_pk, cache) = generate_from_seed_log_lifetime(&[0x19u8; SECRET_KEY_LEN], 1).unwrap();
    assert_eq!(gen_pk, reg_pk);
    let gen_sig = sign_from_seed_cache(&[0x19u8; SECRET_KEY_LEN], &gen_pk, &cache, &reg_msg, 0).unwrap();
    assert_eq!(gen_sig.to_bytes(), reg_sig.to_bytes());
}

/// 3. Real sign + verify at leaf index `0x01020304`: big-endian (`01 02 03 04`) accepted vs
///    little-endian (`04 03 02 01`) rejected, plus `P` / `root` swapped rejection.
#[test]
fn leaf_0x01020304_big_endian_accepted_little_endian_and_pk_swap_rejected() {
    let seed: SecretKey = core::array::from_fn(|i| 0x40u8.wrapping_add(i as u8));
    let message: Message = core::array::from_fn(|i| 0xA0u8.wrapping_add(i as u8));
    let leaf_index: LeafIndex = 0x0102_0304;
    let pp = production_public_param(&seed);

    // Compute real level-10 subtree root around 0x01020304 (4 real 256-leaf subchunks = 1024 leaves).
    let base_sub = (leaf_index >> 10) << 2;
    let s: Vec<Digest> = (0..4u32)
        .map(|k| production_subchunk_root(&seed, base_sub + k).unwrap())
        .collect();
    let l9_0 = node(&pp, 9, base_sub >> 1, &[s[0], s[1]]);
    let l9_1 = node(&pp, 9, (base_sub >> 1) + 1, &[s[2], s[3]]);
    let l10_root = node(&pp, 10, base_sub >> 2, &[l9_0, l9_1]);

    // Deterministic 22-node upper path folding l10_root to a valid level-32 Merkle root.
    let upper_path: [Digest; UPPER_PATH_LEN] = core::array::from_fn(|k| {
        keccak256::truncate(keccak256::hash(&[0xEEu8, k as u8, 0x01, 0x02, 0x03, 0x04]))
    });
    let mut root = l10_root;
    let mut idx = leaf_index >> 10;
    for (k, &sib) in upper_path.iter().enumerate() {
        let children = if idx & 1 == 0 { [root, sib] } else { [sib, root] };
        idx >>= 1;
        root = node(&pp, 11 + k, idx, &children);
    }
    let mut pk_bytes = [0u8; PUB_KEY_SIZE];
    pk_bytes[..N].copy_from_slice(&pp);
    pk_bytes[N..].copy_from_slice(&root);
    let pk = LeanXmssPublicKey::from_bytes(&pk_bytes);

    let sig = sign_from_seed_upper_path(&seed, &pk, &upper_path, &message, leaf_index)
        .expect("real upper-path sign at 0x01020304");
    let sig_bytes = sig.to_bytes();
    assert_eq!(&sig_bytes[..4], &[0x01, 0x02, 0x03, 0x04], "big-endian leaf encoding");
    assert!(verify(&pk, &message, &sig), "big-endian 0x01020304 must verify");

    // Little-endian (`04 03 02 01`) MUST be rejected.
    let mut le_sig_bytes = sig_bytes;
    le_sig_bytes[..4].copy_from_slice(&leaf_index.to_le_bytes());
    assert_eq!(&le_sig_bytes[..4], &[0x04, 0x03, 0x02, 0x01]);
    let le_sig = LeanXmssSignature::from_bytes(&le_sig_bytes);
    assert!(!verify(&pk, &message, &le_sig), "little-endian leaf encoding must fail");

    // Swapping `P` and `root` in the 40-byte public key MUST be rejected.
    let mut swapped_pk_bytes = [0u8; PUB_KEY_SIZE];
    swapped_pk_bytes[..N].copy_from_slice(&pk_bytes[N..]);
    swapped_pk_bytes[N..].copy_from_slice(&pk_bytes[..N]);
    assert_ne!(swapped_pk_bytes, pk_bytes);
    let swapped_pk = LeanXmssPublicKey::from_bytes(&swapped_pk_bytes);
    assert!(!verify(&swapped_pk, &message, &sig), "swapped P/root must fail");
}

/// 4. Old/legacy context signatures (valid WOTS+C chains + valid Merkle path forged under non-v1
///    contexts or unframed digests) and `P`/`root` swaps on `spec.hex` MUST be rejected.
#[test]
fn legacy_contexts_and_swapped_pk_are_rejected() {
    assert_eq!(CONTEXT, *b"leanXMSS:160-v1\0\0\0");
    assert_eq!(FRAME[0], 0x00);
    assert_eq!(FRAME[1], 18);

    let seed = [0x33u8; SECRET_KEY_LEN];
    let message = [0x77u8; MESSAGE_LEN];
    let e: LeafIndex = 1;
    let (pk, cache) = generate_from_seed_log_lifetime(&seed, 2).unwrap();
    let valid_sig = sign_from_seed_cache(&seed, &pk, &cache, &message, e).unwrap();
    assert!(verify(&pk, &message, &valid_sig));

    // P / root swapped rejection on pruned key too.
    let pkb = pk.to_bytes();
    let mut swapped = [0u8; PUB_KEY_SIZE];
    swapped[..N].copy_from_slice(&pkb[N..]);
    swapped[N..].copy_from_slice(&pkb[..N]);
    assert!(!verify(&LeanXmssPublicKey::from_bytes(&swapped), &message, &valid_sig));

    // Derive real WOTS chain secrets for leaf `e` so forged legacy-context signatures have real chains.
    let pp = *pk_public_param(&pk);
    let root = *pk_root(&pk);
    let mut raw_secrets = [0u8; V * N];
    keccak256::shake256(&[&pp, &adrs(ADRS_WOTS_PRF, e, 0, 0), &seed], &mut raw_secrets);
    let starts: [Digest; V] = core::array::from_fn(|i| raw_secrets[i * N..(i + 1) * N].try_into().unwrap());

    let legacy_frames: &[&[u8]] = &[
        &keccak256::frame::<20>(b"leanXMSS:128-v1\0\0\0"),
        &keccak256::frame::<20>(b"leanXMSS:160-v0\0\0\0"),
        &keccak256::frame::<20>(b"leanXMSS:v0\0\0\0\0\0\0\0"),
        &[], // unframed legacy digest
    ];

    for &legacy_frame in legacy_frames {
        // Grind a real randomizer producing a TARGET_SUM=160 codeword under the legacy context.
        let mut r = [0u8; RANDOMIZER_LEN];
        let x = loop {
            let mut input = Vec::with_capacity(DIGEST_INPUT_LEN);
            input.extend_from_slice(&r);
            input.extend_from_slice(&pp);
            input.extend_from_slice(&root);
            input.extend_from_slice(legacy_frame);
            input.extend_from_slice(&message);
            input.extend_from_slice(&e.to_be_bytes());
            if let Some(code) = codeword(&keccak256::hash(&input)) {
                break code;
            }
            for byte in r.iter_mut().rev() {
                let (next, overflow) = byte.overflowing_add(1);
                *byte = next;
                if !overflow {
                    break;
                }
            }
        };
        let chain_values: [Digest; V] = core::array::from_fn(|i| chain(&pp, e, i, 0, usize::from(x[i]), starts[i]));
        let mut sig_bytes = valid_sig.to_bytes();
        sig_bytes[4..4 + RANDOMIZER_LEN].copy_from_slice(&r);
        sig_bytes[4 + RANDOMIZER_LEN..4 + RANDOMIZER_LEN + V * N].copy_from_slice(chain_values.as_flattened());
        let legacy_sig = LeanXmssSignature::from_bytes(&sig_bytes);
        assert!(
            !verify(&pk, &message, &legacy_sig),
            "legacy context (frame len {}) must be rejected",
            legacy_frame.len()
        );
    }
}

/// 5. Rejection of `b > 32`, non-canonical `[first, last]` cache intervals, and out-of-range leaves.
#[test]
fn rejects_invalid_log_lifetime_and_non_canonical_intervals() {
    let seed = [0x5Au8; SECRET_KEY_LEN];
    let message = [0x11u8; MESSAGE_LEN];

    for bad_b in [33u8, 34, 64, 128, u8::MAX] {
        assert!(generate_from_seed_log_lifetime(&seed, bad_b).is_none(), "b={bad_b}");
        assert!(LeanXmssExpandedSecretKey::pruned(&seed, u32::from(bad_b)).is_none());
    }
    assert!(LeanXmssExpandedSecretKey::pruned(&seed, u32::MAX).is_none());

    let (pk, cache) = generate_from_seed_log_lifetime(&seed, 2).unwrap();
    assert!(sign_from_seed_cache(&seed, &pk, &cache, &message, 0).is_some());
    assert!(sign_from_seed_cache(&seed, &pk, &cache, &message, 3).is_some());
    assert!(sign_from_seed_cache(&seed, &pk, &cache, &message, 4).is_none(), "leaf >= 2^b");

    let (pk0, cache0) = generate_from_seed_log_lifetime(&seed, 0).unwrap();
    assert!(sign_from_seed_cache(&seed, &pk0, &cache0, &message, 0).is_some());
    assert!(sign_from_seed_cache(&seed, &pk0, &cache0, &message, 1).is_none(), "leaf >= 2^0");

    // Non-canonical intervals in the 8-byte cache header must all be rejected.
    let bad_intervals: &[(u32, u32, u32)] = &[
        (1, 3, 1),
        (2, 3, 2),
        (0, 2, 0),
        (0, 4, 0),
        (0, 0x1FFE, 0),
        (5, 4, 4),
        (3, 0, 0),
        (0x0403_0000, 0x0403_03ff, 0x0403_0000),
        (u32::MAX - 3, u32::MAX, u32::MAX),
    ];
    for &(first, last, leaf) in bad_intervals {
        let mut forged_cache = [first.to_le_bytes(), last.to_le_bytes()].concat();
        forged_cache.extend_from_slice(&cache[8..]);
        assert!(
            sign_from_seed_cache(&seed, &pk, &forged_cache, &message, leaf).is_none(),
            "non-canonical interval {first}..={last} must fail in sign_from_seed_cache"
        );
        assert!(
            LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &pk, &forged_cache).is_none(),
            "non-canonical interval {first}..={last} must fail in from_cache_bytes"
        );
    }
}

/// 6. Verify `test-vectors/MANIFEST.json` SHA-256 digests and byte sizes for all `lean_xmss` vectors
///    and assert byte-for-byte sync with `crates/lean_xmss_v25/tests/lean_xmss/*`.
#[test]
fn manifest_lean_xmss_sha256_digests_and_crate_copies_match() {
    // Self-check FIPS 180-4 SHA-256 against official NIST "abc" vector.
    assert_eq!(
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let root = repo_root();
    let manifest = std::fs::read_to_string(root.join("test-vectors/MANIFEST.json")).unwrap();
    let lean_xmss_pos = manifest.find("\"lean_xmss\"").expect("lean_xmss source in MANIFEST.json");
    let section = &manifest[lean_xmss_pos..];
    assert!(section.contains("\"bindings-v0.26.0\""));
    assert!(section.contains("5693a0f899bf77f02e59c567e88c8ac22302555a"));
    assert!(section.contains("3b90ffe0b12ca3686240cb4024d1c30a3e7bc345"));

    let expected_files = [
        ("spec.hex", true),
        ("known_answer.hex", true),
        ("known_answer_rejects.hex", true),
        ("reference.hex", true),
        ("v25_pruned_registration.txt", false),
    ];

    for (name, mirrored_in_crate) in expected_files {
        let key = format!("\"{name}\"");
        let entry_pos = section.find(&key).unwrap_or_else(|| panic!("missing {name} in MANIFEST.json"));
        let entry = &section[entry_pos..];
        let sha_key = "\"sha256\": \"";
        let sha_start = entry.find(sha_key).unwrap() + sha_key.len();
        let expected_sha = &entry[sha_start..sha_start + 64];

        let bytes_key = "\"bytes\": ";
        let bytes_start = entry.find(bytes_key).unwrap() + bytes_key.len();
        let bytes_end = entry[bytes_start..]
            .find(|c: char| !c.is_ascii_digit())
            .map(|o| bytes_start + o)
            .unwrap();
        let expected_len: usize = entry[bytes_start..bytes_end].parse().unwrap();

        let disk_bytes = std::fs::read(root.join("test-vectors/lean_xmss").join(name)).unwrap();
        assert_eq!(disk_bytes.len(), expected_len, "{name} byte size mismatch");
        assert_eq!(to_hex(&sha256(&disk_bytes)), expected_sha, "{name} sha256 mismatch");

        if mirrored_in_crate {
            let crate_bytes = std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/lean_xmss")
                    .join(name),
            )
            .unwrap();
            assert_eq!(crate_bytes, disk_bytes, "crate copy of {name} drifted from test-vectors/");
        }
    }
}
