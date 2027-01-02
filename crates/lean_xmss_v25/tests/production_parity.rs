//! Zero-mock cryptographic parity tests for P0-2 (production subchunk/chunk folding),
//! P0-8 (`O(log N)` streaming Merkle frontier), and P0-3 (witness-backed `2^32` upper-path
//! verification & signing).

use lean_xmss_v25::internals::*;
use lean_xmss_v25::*;

const KNOWN_LEAF_INDEX: LeafIndex = 0xA5C3_7E19;

fn unhex(hex: &str) -> Vec<u8> {
    let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

fn known_answer() -> (SecretKey, Message, LeanXmssPublicKey, LeanXmssSignature) {
    let mut lines = include_str!("../../../test-vectors/lean_xmss/known_answer.hex").lines().map(unhex);
    let pk = LeanXmssPublicKey::from_bytes(&lines.next().unwrap().try_into().unwrap());
    let sig = LeanXmssSignature::from_bytes(&lines.next().unwrap().try_into().unwrap());
    assert_eq!(sig.leaf_index(), KNOWN_LEAF_INDEX);
    let seed: SecretKey = core::array::from_fn(|i| (37 * i + 11) as u8);
    let msg: Message = core::array::from_fn(|i| (7 * i + 3) as u8);
    (seed, msg, pk, sig)
}

/// Independent spec-level WOTS+C public leaf computation for a single leaf `e`.
fn by_the_rule_leaf(pp: &PublicParam, seed: &SecretKey, e: LeafIndex) -> Digest {
    let mut raw = [0u8; V * N];
    keccak256::shake256(&[pp, &adrs(ADRS_WOTS_PRF, e, 0, 0), seed], &mut raw);
    let ends: [Digest; V] = core::array::from_fn(|i| {
        let start: Digest = raw[i * N..(i + 1) * N].try_into().unwrap();
        chain(pp, e, i, 0, CHAIN_LEN - 1, start)
    });
    wots_pk(pp, e, &ends)
}

/// Independent recursive spec-level Merkle node `(level, j)` in the full `2^32` tree
/// (zero surrogates, zero batching).
fn by_the_rule_node(pp: &PublicParam, seed: &SecretKey, level: usize, j: u32) -> Digest {
    if level == 0 {
        by_the_rule_leaf(pp, seed, j)
    } else {
        let left = by_the_rule_node(pp, seed, level - 1, 2 * j);
        let right = by_the_rule_node(pp, seed, level - 1, 2 * j + 1);
        node(pp, level, j, &[left, right])
    }
}

/// Independent reference fold of `2^levels` nodes starting at `(base_level, global_base_index)`.
fn reference_fold(
    pp: &PublicParam,
    base_level: usize,
    global_base_index: u32,
    mut nodes: Vec<Digest>,
) -> Digest {
    let mut level = base_level;
    let mut base = global_base_index;
    while nodes.len() > 1 {
        level += 1;
        base >>= 1;
        nodes = nodes
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| node(pp, level, base + i as u32, &[pair[0], pair[1]]))
            .collect();
    }
    nodes[0]
}

fn deterministic_digest(domain: u32, idx: u32) -> Digest {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&domain.to_be_bytes());
    buf[4..8].copy_from_slice(&idx.to_be_bytes());
    keccak256::truncate(keccak256::hash(&buf))
}

#[test]
fn subchunk_root_matches_by_the_rule_across_chunks() {
    let seed = [0x3Au8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);
    assert_eq!(pp, key_values(&seed, &(0..=LeafIndex::MAX)).0);

    // Chunks 0, 1, 2047, and 4095 — including the very last subchunk (16_777_215) covering u32::MAX.
    let cases: &[(u32, u16)] = &[
        (0, 0),
        (0, 1),
        (1, 0),
        (2047, 123),
        (4095, 0),
        (4095, 4095),
    ];
    for &(chunk, micro) in cases {
        let sub = (chunk << 12) + u32::from(micro);
        let got = production_subchunk_root(&seed, sub).expect("valid subchunk");
        let via_micro = production_micro_root(&seed, chunk, micro).expect("valid micro");
        let expected = by_the_rule_node(&pp, &seed, 8, sub);
        assert_eq!(got, expected, "subchunk mismatch at chunk={chunk} micro={micro} sub={sub}");
        assert_eq!(via_micro, expected, "micro mismatch at chunk={chunk} micro={micro}");
    }

    // Last subchunk index is exactly (4095 << 12) + 4095 = 16_777_215; 16_777_216 overflows u32.
    assert!(production_subchunk_root(&seed, 1u32 << 24).is_none());
    assert!(production_subchunk_root(&seed, u32::MAX).is_none());
    assert!(production_micro_root(&seed, 4096, 0).is_none());
    assert!(production_micro_root(&seed, 0, 4096).is_none());
}

#[test]
fn frontier_matches_fold_subchunk_roots_and_reference() {
    let seed = [0x91u8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);

    let shared_inputs: Vec<Digest> = (0..4096u32).map(|i| deterministic_digest(0x11, i)).collect();
    let mut roots_by_chunk = Vec::new();

    for chunk in [0u32, 1, 4095] {
        let folded = fold_production_subchunk_roots(&seed, chunk, &shared_inputs).unwrap();
        let expected = reference_fold(&pp, 8, chunk << 12, shared_inputs.clone());
        assert_eq!(folded, expected, "fold_production_subchunk_roots mismatch for chunk {chunk}");

        let mut frontier = [[0u8; N]; 12];
        let mut streamed = None;
        for (count, &leaf) in shared_inputs.iter().enumerate() {
            let res = push_frontier_node(&pp, &mut frontier, 8, chunk << 12, count as u16, leaf);
            if count < 4095 {
                assert!(res.is_none(), "unexpected early completion at count {count}");
            } else {
                streamed = res;
            }
        }
        assert_eq!(streamed.unwrap(), folded, "frontier mismatch for chunk {chunk}");
        roots_by_chunk.push(folded);
    }

    // Identical subchunk digests at distinct chunks MUST fold to distinct level-20 roots
    // because ADRS_TREE binds the global node index (regression check for P0-2).
    assert_ne!(roots_by_chunk[0], roots_by_chunk[1]);
    assert_ne!(roots_by_chunk[0], roots_by_chunk[2]);
    assert_ne!(roots_by_chunk[1], roots_by_chunk[2]);

    // Bounds checks.
    assert!(fold_production_subchunk_roots(&seed, 4096, &shared_inputs).is_none());
    assert!(fold_production_subchunk_roots(&seed, 0, &shared_inputs[..4095]).is_none());
    assert!(fold_production_subchunk_roots(&seed, 0, &[]).is_none());
    let mut frontier = [[0u8; N]; 12];
    assert!(push_frontier_node(&pp, &mut frontier, 8, 0, 4096, [0u8; N]).is_none());

    // Real WOTS subchunk roots streamed into frontier match `by_the_rule` at level 10
    // (4 consecutive subchunks = 1024 real WOTS leaves) for both chunk 0 and chunk 4095.
    for (chunk, start_micro) in [(0u32, 0u16), (4095, 0)] {
        let base_sub = (chunk << 12) + u32::from(start_micro);
        let mut partial = [[0u8; N]; 12];
        for k in 0..4u16 {
            let sub_root = production_subchunk_root(&seed, base_sub + u32::from(k)).unwrap();
            assert!(push_frontier_node(&pp, &mut partial, 8, base_sub, k, sub_root).is_none());
        }
        let expected_l10 = by_the_rule_node(&pp, &seed, 10, base_sub >> 2);
        assert_eq!(partial[2], expected_l10, "real WOTS frontier L10 mismatch chunk={chunk}");
    }
}

#[test]
fn frontier_matches_fold_chunk_roots_and_level_21_to_32_adrs() {
    let seed = [0xC7u8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);
    let chunk_roots: Vec<Digest> = (0..4096u32).map(|i| deterministic_digest(0x20, i)).collect();

    let folded = fold_production_chunk_roots(&seed, &chunk_roots).unwrap();
    let expected = reference_fold(&pp, 20, 0, chunk_roots.clone());
    assert_eq!(folded, expected);

    let mut frontier = [[0u8; N]; 12];
    let mut streamed = None;
    for (count, &chunk_root) in chunk_roots.iter().enumerate() {
        let res = push_frontier_node(&pp, &mut frontier, 20, 0, count as u16, chunk_root);
        if count < 4095 {
            assert!(res.is_none());
        } else {
            streamed = res;
        }
    }
    assert_eq!(streamed.unwrap(), folded);

    // Regression guard: confirm folded root used ADRS_TREE levels 21..=32, NOT buggy 20..=31.
    let buggy_levels_20_to_31 = {
        let mut level = chunk_roots.clone();
        for height in 20..32 {
            level = level
                .chunks_exact(2)
                .enumerate()
                .map(|(i, p)| node(&pp, height, i as u32, &[p[0], p[1]]))
                .collect();
        }
        level[0]
    };
    assert_ne!(folded, buggy_levels_20_to_31);

    // Bounds checks.
    assert!(fold_production_chunk_roots(&seed, &[]).is_none());
    assert!(fold_production_chunk_roots(&seed, &chunk_roots[..4095]).is_none());
    let mut extra = chunk_roots.clone();
    extra.push([0u8; N]);
    assert!(fold_production_chunk_roots(&seed, &extra).is_none());
    assert!(push_frontier_node(&pp, &mut frontier, 20, 0, 4096, [0u8; N]).is_none());
}

#[test]
fn production_chunk_root_bounds_and_u32_max_tail() {
    let seed = [0x55u8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);

    // Out-of-range chunks fail cleanly.
    assert!(production_chunk_root(&seed, 4096).is_none());
    assert!(production_chunk_root(&seed, u32::MAX).is_none());

    // Final 1024 leaves of chunk 4095 (0xFFFF_FC00..=u32::MAX) via 4 real subchunks
    // match `by_the_rule` at level 10, node index 0x003F_FFFF, with zero overflow.
    let tail_sub_base = (4095u32 << 12) + 4092;
    let mut frontier = [[0u8; N]; 12];
    for k in 0..4u16 {
        let sub_root = production_subchunk_root(&seed, tail_sub_base + u32::from(k)).unwrap();
        assert!(push_frontier_node(&pp, &mut frontier, 8, tail_sub_base, k, sub_root).is_none());
    }
    let expected_tail_l10 = by_the_rule_node(&pp, &seed, 10, 0x003F_FFFF);
    assert_eq!(frontier[2], expected_tail_l10);
}

#[test]
fn upper_path_verify_and_sign_matches_known_answer_bit_for_bit() {
    let (seed, message, pk, expected_sig) = known_answer();
    let upper_path: [Digest; UPPER_PATH_LEN] = sig_path(&expected_sig)[10..32].try_into().unwrap();

    // 1. Pre-commit upper-path verification succeeds.
    assert!(verify_production_upper_path(&seed, &pk, KNOWN_LEAF_INDEX, &upper_path));

    // 2. Witness-backed signing reproduces the exact 2264-byte known_answer.hex signature!
    let signed = sign_from_seed_upper_path(&seed, &pk, &upper_path, &message, KNOWN_LEAF_INDEX)
        .expect("valid upper path must sign");
    assert_eq!(signed.to_bytes(), expected_sig.to_bytes());
    assert!(verify(&pk, &message, &signed));

    // 3. Sibling leaf inside the same 1024-leaf subtree shares the same upper_path and signs cleanly.
    let sibling_leaf = KNOWN_LEAF_INDEX ^ 1;
    assert!(verify_production_upper_path(&seed, &pk, sibling_leaf, &upper_path));
    let sibling_sig = sign_from_seed_upper_path(&seed, &pk, &upper_path, &message, sibling_leaf)
        .expect("sibling in same cached subtree must sign");
    assert!(verify(&pk, &message, &sibling_sig));
    assert_ne!(sibling_sig.to_bytes(), expected_sig.to_bytes());

    // 4. Flipping any byte in upper_path (all 22 nodes tested) fails closed for both verify & sign.
    for node_idx in 0..UPPER_PATH_LEN {
        let mut tampered = upper_path;
        tampered[node_idx][node_idx % N] ^= 1;
        assert!(
            !verify_production_upper_path(&seed, &pk, KNOWN_LEAF_INDEX, &tampered),
            "tampered upper_path node {node_idx} must fail verify"
        );
        assert!(
            sign_from_seed_upper_path(&seed, &pk, &tampered, &message, KNOWN_LEAF_INDEX).is_none(),
            "tampered upper_path node {node_idx} must fail sign"
        );
    }

    // 5. Flipping any byte in pk (public_param or merkle_root) fails closed.
    for at in [0, N - 1, N, PUB_KEY_SIZE - 1] {
        let mut pk_bytes = pk.to_bytes();
        pk_bytes[at] ^= 1;
        let bad_pk = LeanXmssPublicKey::from_bytes(&pk_bytes);
        assert!(!verify_production_upper_path(&seed, &bad_pk, KNOWN_LEAF_INDEX, &upper_path));
        assert!(sign_from_seed_upper_path(&seed, &bad_pk, &upper_path, &message, KNOWN_LEAF_INDEX).is_none());
    }

    // 6. Wrong seed fails closed.
    for at in [0, SECRET_KEY_LEN - 1] {
        let mut bad_seed = seed;
        bad_seed[at] ^= 1;
        assert!(!verify_production_upper_path(&bad_seed, &pk, KNOWN_LEAF_INDEX, &upper_path));
        assert!(sign_from_seed_upper_path(&bad_seed, &pk, &upper_path, &message, KNOWN_LEAF_INDEX).is_none());
    }

    // 7. Flipping any leaf_index bit at or above CACHED_LEVEL (10..32) fails closed.
    for bad_leaf in [
        KNOWN_LEAF_INDEX ^ (1 << 10),
        KNOWN_LEAF_INDEX ^ (1 << 15),
        KNOWN_LEAF_INDEX ^ (1 << 20),
        KNOWN_LEAF_INDEX ^ (1 << 31),
        0,
        u32::MAX,
    ] {
        assert!(
            !verify_production_upper_path(&seed, &pk, bad_leaf, &upper_path),
            "wrong leaf_index {bad_leaf:#x} must fail verify"
        );
        assert!(
            sign_from_seed_upper_path(&seed, &pk, &upper_path, &message, bad_leaf).is_none(),
            "wrong leaf_index {bad_leaf:#x} must fail sign"
        );
    }
}

#[test]
fn verify_upper_path_lower_and_sign_with_auth_path_match_known_answer() {
    let (seed, message, pk, expected_sig) = known_answer();
    let expected_path = sig_path(&expected_sig);
    let upper_path: [Digest; UPPER_PATH_LEN] = expected_path[10..32].try_into().unwrap();

    // 1. Returned 10-node lower path matches known_answer.hex bit-for-bit.
    let lower_path = verify_production_upper_path_lower(&seed, &pk, &upper_path, KNOWN_LEAF_INDEX)
        .expect("valid upper_path must return verified 10-node lower path");
    assert_eq!(&lower_path[..], &expected_path[..10]);

    // 2. Assembled 32-node auth_path signs bit-for-bit identically to both
    //    sign_from_seed_upper_path and known_answer.hex.
    let mut auth_path = [[0u8; N]; LOG_LIFETIME];
    auth_path[..10].copy_from_slice(&lower_path);
    auth_path[10..].copy_from_slice(&upper_path);
    let signed_direct =
        sign_from_seed_with_auth_path(&seed, &pk, &auth_path, &message, KNOWN_LEAF_INDEX)
            .expect("valid auth_path must sign");
    let signed_upper =
        sign_from_seed_upper_path(&seed, &pk, &upper_path, &message, KNOWN_LEAF_INDEX)
            .expect("valid upper_path must sign");
    assert_eq!(signed_direct.to_bytes(), signed_upper.to_bytes());
    assert_eq!(signed_direct.to_bytes(), expected_sig.to_bytes());
    assert!(verify(&pk, &message, &signed_direct));

    // 3. Sibling leaf in the same 1024-leaf subtree also matches bit-for-bit.
    let sibling = KNOWN_LEAF_INDEX ^ 1;
    let sib_lower = verify_production_upper_path_lower(&seed, &pk, &upper_path, sibling)
        .expect("sibling lower path must verify");
    let mut sib_auth = [[0u8; N]; LOG_LIFETIME];
    sib_auth[..10].copy_from_slice(&sib_lower);
    sib_auth[10..].copy_from_slice(&upper_path);
    let sib_direct = sign_from_seed_with_auth_path(&seed, &pk, &sib_auth, &message, sibling)
        .expect("sibling direct sign must succeed");
    let sib_upper = sign_from_seed_upper_path(&seed, &pk, &upper_path, &message, sibling)
        .expect("sibling upper sign must succeed");
    assert_eq!(sib_direct.to_bytes(), sib_upper.to_bytes());
    assert!(verify(&pk, &message, &sib_direct));

    // 4. Negative fail-closed checks for both helpers.
    let mut bad_upper = upper_path;
    bad_upper[0][0] ^= 1;
    assert!(verify_production_upper_path_lower(&seed, &pk, &bad_upper, KNOWN_LEAF_INDEX).is_none());

    for level in [0, 9, 10, 31] {
        let mut bad_auth = auth_path;
        bad_auth[level][level % N] ^= 1;
        assert!(
            sign_from_seed_with_auth_path(&seed, &pk, &bad_auth, &message, KNOWN_LEAF_INDEX)
                .is_none(),
            "tampered auth_path level {level} must fail closed"
        );
    }
    let mut bad_pk_bytes = pk.to_bytes();
    bad_pk_bytes[0] ^= 1;
    let bad_pk = LeanXmssPublicKey::from_bytes(&bad_pk_bytes);
    assert!(verify_production_upper_path_lower(&seed, &bad_pk, &upper_path, KNOWN_LEAF_INDEX).is_none());
    assert!(sign_from_seed_with_auth_path(&seed, &bad_pk, &auth_path, &message, KNOWN_LEAF_INDEX).is_none());
    assert!(sign_from_seed_with_auth_path(&seed, &pk, &auth_path, &message, sibling).is_none());
}

#[test]
fn level10_root_capture_matches_production_level10_root_and_spec() {
    let seed = [0x6Bu8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);
    assert!(production_level10_root(&seed, 1u32 << 22).is_none());
    for (chunk, sub_start) in [(0u32, 0u16), (4095u32, 4092u16)] {
        let base_sub = (chunk << 12) + u32::from(sub_start);
        let subtree_idx = base_sub >> 2;
        let mut frontier = [[0u8; N]; 12];
        let mut captured = None;
        for k in 0..4u16 {
            let sub_root = production_subchunk_root(&seed, base_sub + u32::from(k)).unwrap();
            let (full, cap) = push_frontier_node_capture_level(
                &pp,
                &mut frontier,
                8,
                chunk << 12,
                sub_start + k,
                sub_root,
                2,
            );
            assert_eq!(full.is_some(), sub_start + k == 4095);
            if k < 3 {
                assert!(cap.is_none());
            } else {
                captured = cap;
            }
        }
        let direct = production_level10_root(&seed, subtree_idx).unwrap();
        let expected = by_the_rule_node(&pp, &seed, 10, subtree_idx);
        assert_eq!(captured.unwrap(), direct);
        assert_eq!(direct, expected);
    }
}
