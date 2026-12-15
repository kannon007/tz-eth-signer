//! Stage 1 Zero-Mock Upstream Parity Tests:
//! Verifies byte-for-byte parity between `#![no_std]` `tz-signer-core::crypto` and
//! upstream `leanEthereum/leanVM` (`keccak256` & `lean_xmss` rev `283686575c4e81790591d2c6e3ed21c69c0e3bbe`).

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::{admin_auth, bls, keccak_sponge, vrf, xmss};
use tz_signer_wire::{
    AdminKey, AdminPolicy, AdminSignature, NetworkClass, XmssLayerSig, C_OFFSET_TA_FALLBACK,
    IMPORT_KEY_DOMAIN_PREFIX, MAX_HOST_C_OFFSET, VRF_SLOTS_PER_CHUNK, VRF_TREE_HEIGHT,
    XMSS_CHUNKS_PER_TREE, XMSS_LAYER_HEIGHT, XMSS_LEAVES_PER_CHUNK, XMSS_SIG_LEN,
};

/// Deterministic SplitMix64 PRNG for reproducible random test generation (no mocked crypto).
struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn next_bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_exact_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        out
    }
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
}

/// Host-side normal-world randomizer grinder using upstream `keccak256` SIMD (`digest_halves_from`),
/// matching how `tz-signer-http` finds the least `c_offset` for `CMD_SIGN_BATCH`.
fn host_grind_least_c(pp: &[u8; 16], leaf_index: u32, message: &[u8; 32], base_bytes: [u8; 16]) -> u32 {
    let base = u128::from_le_bytes(base_bytes);
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&leaf_index.to_le_bytes());
    addr[7] = 12; // TWEAK_MSG, layer 0, step 0
    let mut input = [0u8; 80];
    input[0..16].copy_from_slice(pp);
    input[16..32].copy_from_slice(&addr);
    input[32..64].copy_from_slice(message);
    let template = keccak256::final_state(&input);
    let mut values = [0u128; 64];
    let mut digests = [0u128; 64];
    for first in (0u64..(1 << 24)).step_by(64) {
        for (i, v) in values.iter_mut().enumerate() {
            *v = base.wrapping_add(u128::from(first + i as u64));
        }
        keccak256::digest_halves_from(&template, 8, &values, &mut digests);
        if let Some(hit) = digests.iter().position(|&d| xmss::is_codeword(d)) {
            return (first + hit as u64) as u32;
        }
    }
    C_OFFSET_TA_FALLBACK
}

#[test]
fn keccak_sponge_matches_upstream_leanvm_keccak256() {
    let mut rng = SplitMix64(0xdead_beef_cafe_0001);
    for len in [0usize, 1, 16, 32, 64, 80, 135, 136, 137, 272, 513] {
        let data: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let expected = keccak256::hash(&data);
        assert_eq!(keccak_sponge::hash(&data), expected, "one-shot len={len}");

        let mut streaming = keccak_sponge::Keccak256::new();
        for chunk in data.chunks(19) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize(), expected, "streaming len={len}");
    }
}

/// Stage 1 Mandatory Gate:
/// 100 real random `(seed, leaf_index, message)` pairs signed via our `#![no_std]` `xmss.rs`
/// (`derive_r0` + host SIMD `c_offset` + chunk-MAC tree folding + `wots_sign_with_codeword`)
/// MUST produce **byte-for-byte identical 2,404B signatures** to upstream `lean_xmss::sign()`
/// and pass BOTH `lean_xmss::verify()` and our `#![no_std]` `xmss::verify_signature()`.
#[test]
fn lean_xmss_100_random_pairs_byte_for_byte_parity_with_upstream() {
    let mut rng = SplitMix64(0x2026_1215_0000_0042);

    let seeds_and_trees: Vec<([u8; 32], [u16; 2], Vec<(usize, [u8; 32])>, Vec<(usize, [u8; 32])>)> = (0..4)
        .map(|_| {
            let seed = rng.next_bytes32();
            let trees = [(rng.next_u32() & 0xffff) as u16, (rng.next_u32() & 0xffff) as u16];
            let p0 = (0..13)
                .map(|_| ((rng.next_u32() & 0xffff) as usize, rng.next_bytes32()))
                .collect();
            let p1 = (0..12)
                .map(|_| ((rng.next_u32() & 0xffff) as usize, rng.next_bytes32()))
                .collect();
            (seed, trees, p0, p1)
        })
        .collect();

    let total_pairs: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = seeds_and_trees
            .iter()
            .enumerate()
            .map(|(seed_idx, (seed, tree_indices, p0, p1))| {
                scope.spawn(move || {
                    let mut local_pairs = 0usize;
                    let (upstream_sk, upstream_pk) = lean_xmss::key_gen(seed);
                    let upstream_pk_bytes = upstream_pk.to_bytes();

                    let s_seed = xmss::scheme_seed(seed);
                    let pp = xmss::public_param(&s_seed);
                    let mut top_leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
                    let mut top_chunk_roots = Vec::with_capacity(XMSS_CHUNKS_PER_TREE);
                    for c in 0..XMSS_CHUNKS_PER_TREE {
                        let start = (c as u32) * XMSS_LEAVES_PER_CHUNK;
                        let root = xmss::fold_xmss_subtree(&pp, 1, 0, 10, start, |i| {
                            let leaf = xmss::wots_public_leaf_from_scheme_seed(&pp, &s_seed, 1, start + i as u32);
                            top_leaves[(start as usize) + i] = leaf;
                            leaf
                        });
                        top_chunk_roots.push(root);
                    }
                    let our_top_root = xmss::fold_xmss_subtree(&pp, 1, 10, 6, 0, |c| top_chunk_roots[c]);
                    let our_pk = xmss::encode_pubkey(&our_top_root, &pp);
                    assert_eq!(our_pk, upstream_pk_bytes, "top pk mismatch for seed {seed_idx}");

                    let mut top_heap = vec![[0u8; 16]; 1 << (XMSS_LAYER_HEIGHT + 1)];
                    top_heap[(1 << XMSS_LAYER_HEIGHT)..].copy_from_slice(&top_leaves);
                    for level in 1..=XMSS_LAYER_HEIGHT {
                        let lvl_start = 1usize << (XMSS_LAYER_HEIGHT - level);
                        for j in 0..lvl_start {
                            let idx = lvl_start + j;
                            top_heap[idx] = xmss::merkle_node(&pp, 1, level, j as u32, &top_heap[2 * idx], &top_heap[2 * idx + 1]);
                        }
                    }
                    assert_eq!(top_heap[1], our_top_root);

                    for (ti_pos, (&tree_idx, pairs)) in tree_indices.iter().zip([p0, p1]).enumerate() {
                        let base_leaf = u32::from(tree_idx) << XMSS_LAYER_HEIGHT;
                        let mut bot_leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
                        let mut bot_chunk_roots = Vec::with_capacity(XMSS_CHUNKS_PER_TREE);
                        for c in 0..XMSS_CHUNKS_PER_TREE {
                            let start = base_leaf + (c as u32) * XMSS_LEAVES_PER_CHUNK;
                            let root = xmss::fold_xmss_subtree(&pp, 0, 0, 10, start, |i| {
                                let leaf = xmss::wots_public_leaf_from_scheme_seed(&pp, &s_seed, 0, start + i as u32);
                                bot_leaves[(c * 1024) + i] = leaf;
                                leaf
                            });
                            bot_chunk_roots.push(root);
                        }
                        let bottom_root = xmss::fold_xmss_subtree(&pp, 0, 10, 6, u32::from(tree_idx) << 6, |c| bot_chunk_roots[c]);

                        let mut bot_heap = vec![[0u8; 16]; 1 << (XMSS_LAYER_HEIGHT + 1)];
                        bot_heap[(1 << XMSS_LAYER_HEIGHT)..].copy_from_slice(&bot_leaves);
                        for level in 1..=XMSS_LAYER_HEIGHT {
                            let lvl_start = 1usize << (XMSS_LAYER_HEIGHT - level);
                            for p in 0..lvl_start {
                                let idx = lvl_start + p;
                                let j = (base_leaf >> level) + p as u32;
                                bot_heap[idx] = xmss::merkle_node(&pp, 0, level, j, &bot_heap[2 * idx], &bot_heap[2 * idx + 1]);
                            }
                        }
                        assert_eq!(bot_heap[1], bottom_root);

                        let mut top_path = [[0u8; 16]; XMSS_LAYER_HEIGHT];
                        for (l, slot) in top_path.iter_mut().enumerate() {
                            let sib = (((1usize << XMSS_LAYER_HEIGHT) + usize::from(tree_idx)) >> l) ^ 1;
                            *slot = top_heap[sib];
                        }
                        let (top_rand, top_chains) =
                            xmss::wots_sign_layer1_deterministic(&pp, seed, tree_idx, &bottom_root).unwrap();
                        let top_sig = XmssLayerSig { randomizer: top_rand, chain_values: top_chains, path: top_path };
                        assert_eq!(xmss::layer_root(&pp, 1, u32::from(tree_idx), &bottom_root, &top_sig), Some(our_top_root));

                        for (pair_i, &(local_k, message)) in pairs.iter().enumerate() {
                            let leaf_index = base_leaf | (local_k as u32);
                            let r0 = xmss::derive_r0_layer0(&pp, seed, leaf_index, &message);
                            let c_offset = if seed_idx == 0 && ti_pos == 0 && pair_i == 0 {
                                C_OFFSET_TA_FALLBACK
                            } else {
                                host_grind_least_c(&pp, leaf_index, &message, r0)
                            };
                            let (bot_rand, digits) =
                                xmss::resolve_layer0_randomizer(&pp, seed, leaf_index, &message, c_offset).unwrap();
                            let bot_chains = xmss::wots_sign_with_codeword(&pp, seed, 0, leaf_index, &digits);
                            let mut bottom_path = [[0u8; 16]; XMSS_LAYER_HEIGHT];
                            for (l, slot) in bottom_path.iter_mut().enumerate() {
                                let sib = (((1usize << XMSS_LAYER_HEIGHT) + local_k) >> l) ^ 1;
                                *slot = bot_heap[sib];
                            }
                            let bottom_sig = XmssLayerSig { randomizer: bot_rand, chain_values: bot_chains, path: bottom_path };
                            let our_sig_bytes = xmss::encode_full_signature(leaf_index, &bottom_sig, &top_sig);
                            assert_eq!(our_sig_bytes.len(), XMSS_SIG_LEN);

                            let upstream_sig = lean_xmss::sign(&upstream_sk, &message, leaf_index);
                            assert_eq!(our_sig_bytes, upstream_sig.to_bytes(), "2404B mismatch seed={seed_idx} leaf={leaf_index}");
                            assert!(lean_xmss::verify(&upstream_pk, &message, &lean_xmss::LeanXmssSignature::from_bytes(&our_sig_bytes)));
                            assert!(xmss::verify_signature(&our_pk, &message, &our_sig_bytes));
                            local_pairs += 1;
                        }
                    }
                    local_pairs
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });

    assert_eq!(total_pairs, 100);

    // Also verify out-of-range c_offset in [2^24, u32::MAX) is strictly rejected!
    let seed = rng.next_bytes32();
    let s_seed = xmss::scheme_seed(&seed);
    let pp = xmss::public_param(&s_seed);
    let msg = rng.next_bytes32();
    assert!(xmss::resolve_layer0_randomizer(&pp, &seed, 7, &msg, MAX_HOST_C_OFFSET).is_err());
    assert!(xmss::resolve_layer0_randomizer(&pp, &seed, 7, &msg, u32::MAX - 1).is_err());
}

#[test]
fn vrf_merkle_chunk_folding_and_branch_verify() {
    let vrf_seed = [0x42u8; 32];
    let gvr = [0x11u8; 32];
    let chunk_idx = 3u64;
    let base_slot = chunk_idx * VRF_SLOTS_PER_CHUNK;

    // Build all 65,536 leaves of chunk 3 via 64 height-10 chunks and verify branch proofs.
    let mut leaves = vec![[0u8; 32]; VRF_SLOTS_PER_CHUNK as usize];
    let mut chunk_roots = Vec::with_capacity(64);
    for c in 0..64u64 {
        let first_slot = base_slot + c * 1024;
        let root = vrf::fold_vrf_subtree(0, 10, first_slot, |i| {
            let leaf = vrf::vrf_public_leaf(&vrf_seed, &gvr, first_slot + i as u64);
            leaves[(c as usize) * 1024 + i] = leaf;
            leaf
        });
        chunk_roots.push(root);
    }
    let vrf_root = vrf::fold_vrf_subtree(10, 6, chunk_idx << 6, |c| chunk_roots[c]);

    // Build binary-heap tree and check 16 random slots across chunk 3.
    let mut heap = vec![[0u8; 32]; 1 << (VRF_TREE_HEIGHT + 1)];
    heap[(1 << VRF_TREE_HEIGHT)..].copy_from_slice(&leaves);
    for level in 1..=VRF_TREE_HEIGHT {
        let lvl_start = 1usize << (VRF_TREE_HEIGHT - level);
        for p in 0..lvl_start {
            let idx = lvl_start + p;
            let global_idx = (base_slot >> level) + p as u64;
            heap[idx] = vrf::vrf_node(level as u8, global_idx, &heap[2 * idx], &heap[2 * idx + 1]);
        }
    }
    assert_eq!(heap[1], vrf_root);

    for local_k in [0usize, 1, 7, 1023, 1024, 32768, 65535] {
        let slot = base_slot + local_k as u64;
        let secret = vrf::vrf_secret(&vrf_seed, &gvr, slot);
        let leaf = vrf::vrf_leaf(slot, &secret);
        let mut path = [[0u8; 32]; VRF_TREE_HEIGHT];
        for (l, s) in path.iter_mut().enumerate() {
            let sib = (((1usize << VRF_TREE_HEIGHT) + local_k) >> l) ^ 1;
            *s = heap[sib];
        }
        assert!(vrf::verify_vrf_branch(chunk_idx, slot, leaf, &path, &vrf_root));
        // Wrong chunk_idx must fail.
        assert!(!vrf::verify_vrf_branch(chunk_idx + 1, slot, leaf, &path, &vrf_root));
        // Mutated sibling must fail.
        let mut bad_path = path;
        bad_path[0][0] ^= 0x01;
        assert!(!vrf::verify_vrf_branch(chunk_idx, slot, leaf, &bad_path, &vrf_root));
    }
}

#[test]
fn hybrid_ed25519_xmss_admin_auth_and_pq_psk_aead() {
    let gvr = [0x99u8; 32];
    let chain_id = 1u64;
    let ed_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let ed_pk = ed_sk.verifying_key().to_bytes();

    // Real upstream leanXMSS admin key!
    let xmss_seed = [0x77u8; 32];
    let (xmss_sk, xmss_pk) = lean_xmss::key_gen(&xmss_seed);
    let policy = AdminPolicy {
        threshold: 1,
        signers: vec![AdminKey {
            ed25519_pk: ed_pk,
            xmss_pk: Some(xmss_pk.to_bytes()),
        }],
    };
    admin_auth::validate_admin_policy(&policy).unwrap();

    let raw_action = b"test-admin-action";
    let nonce = 1u64;
    let digest = admin_auth::compute_admin_signing_digest(
        &gvr,
        chain_id,
        NetworkClass::Mainnet,
        nonce,
        raw_action,
    );
    let ed_sig = ed_sk.sign(&digest).to_bytes();
    let xmss_sig = lean_xmss::sign(&xmss_sk, &digest, nonce as u32).to_bytes().to_vec();

    // Valid hybrid Ed25519 + leanXMSS (decoupled monotonic leaf=1 > None) succeeds.
    let valid_sig = AdminSignature {
        signer_index: 0,
        ed25519_sig: ed_sig,
        xmss_sig: Some(xmss_sig.clone()),
    };
    assert_eq!(
        admin_auth::verify_admin_signatures(
            &policy,
            &gvr,
            chain_id,
            NetworkClass::Mainnet,
            0,
            &[None],
            nonce,
            raw_action,
            &[valid_sig.clone()],
        ),
        Ok((1, vec![Some(1)]))
    );

    // Missing XMSS signature when signer has xmss_pk MUST fail!
    let no_xmss = AdminSignature {
        signer_index: 0,
        ed25519_sig: ed_sig,
        xmss_sig: None,
    };
    assert!(admin_auth::verify_admin_signatures(
        &policy, &gvr, chain_id, NetworkClass::Mainnet, 0, &[None], nonce, raw_action, &[no_xmss]
    )
    .is_err());

    // Decoupled higher leaf_index (e.g. leaf=2 after prior failed attempt at leaf=1, still nonce=1) SUCCEEDS!
    let higher_leaf_sig = lean_xmss::sign(&xmss_sk, &digest, 2).to_bytes().to_vec();
    let ok_higher = AdminSignature {
        signer_index: 0,
        ed25519_sig: ed_sig,
        xmss_sig: Some(higher_leaf_sig),
    };
    assert_eq!(
        admin_auth::verify_admin_signatures(
            &policy, &gvr, chain_id, NetworkClass::Mainnet, 0, &[None], nonce, raw_action, &[ok_higher]
        ),
        Ok((1, vec![Some(2)]))
    );

    // Reusing or regressing leaf_index (leaf <= last_leaf=1) MUST fail!
    assert!(admin_auth::verify_admin_signatures(
        &policy, &gvr, chain_id, NetworkClass::Mainnet, 0, &[Some(1)], nonce, raw_action, &[valid_sig.clone()]
    )
    .is_err());

    // Cross-network (Testnet vs Mainnet) MUST fail!
    assert!(admin_auth::verify_admin_signatures(
        &policy, &gvr, chain_id, NetworkClass::Testnet, 0, &[None], nonce, raw_action, &[valid_sig]
    )
    .is_err());

    // Quantum-safe HKDF(X25519 || pq_psk) AEAD roundtrip + pq_psk / NetworkClass binding.
    let ta_x25519 = admin_auth::X25519SecretKey::from_bytes(&[0x33u8; 32]).unwrap();
    let ta_pk = ta_x25519.public_key();
    let pq_psk = [0x88u8; 32];
    let secret_payload = b"bls+xmss+vrf-secret-bundle";
    let (eph_pk, ct) = admin_auth::encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX,
        &[0x22u8; 32],
        &ta_pk,
        &pq_psk,
        secret_payload,
        &gvr,
        chain_id,
        NetworkClass::Mainnet,
        nonce,
    )
    .unwrap();
    let pt = ta_x25519
        .decrypt_pq_envelope(
            IMPORT_KEY_DOMAIN_PREFIX,
            &pq_psk,
            &eph_pk,
            &ct,
            &gvr,
            chain_id,
            NetworkClass::Mainnet,
            nonce,
        )
        .unwrap();
    assert_eq!(pt.as_slice(), secret_payload);

    // Wrong pq_psk fails (quantum resistance).
    let wrong_psk = [0x89u8; 32];
    assert!(ta_x25519
        .decrypt_pq_envelope(
            IMPORT_KEY_DOMAIN_PREFIX,
            &wrong_psk,
            &eph_pk,
            &ct,
            &gvr,
            chain_id,
            NetworkClass::Mainnet,
            nonce,
        )
        .is_err());

    // Testnet vs Mainnet AAD mismatch fails (Invariant I4).
    assert!(ta_x25519
        .decrypt_pq_envelope(
            IMPORT_KEY_DOMAIN_PREFIX,
            &pq_psk,
            &eph_pk,
            &ct,
            &gvr,
            chain_id,
            NetworkClass::Testnet,
            nonce,
        )
        .is_err());

    // Sanity BLS sign/verify check.
    let bls_sk = bls::BlsSecretKey::key_gen(&[0xab; 32]).unwrap();
    let bls_pk = bls_sk.public_key().unwrap();
    let bls_sig = bls_sk.sign(&gvr).unwrap();
    assert!(bls::verify_signing_root(&bls_pk, &gvr, &bls_sig));
}
