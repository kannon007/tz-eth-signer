use super::*;

fn synthetic_digest(tag: u32, idx: u32) -> Digest {
    let mut out = [0u8; N];
    out[..4].copy_from_slice(&tag.to_be_bytes());
    out[4..8].copy_from_slice(&idx.to_be_bytes());
    keccak256::truncate(keccak256::hash(&out))
}

#[test]
fn fold_chunk_roots_matches_tree_levels_20_to_32() {
    let seed = [0x42u8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);
    let chunk_roots: Vec<Digest> = (0..4096u32).map(|i| synthetic_digest(0xCC, i)).collect();
    let expected = tree::levels(&pp, &seed, 0, 20, 32, chunk_roots.clone());
    let folded = fold_production_chunk_roots(&seed, &chunk_roots).unwrap();
    assert_eq!(folded, expected[12][0]);

    let mut frontier = [[0u8; N]; 12];
    let mut streamed = None;
    for (i, &root) in chunk_roots.iter().enumerate() {
        streamed = push_frontier_node(&pp, &mut frontier, 20, 0, i as u16, root);
        if i < 4095 {
            assert!(streamed.is_none());
        }
    }
    assert_eq!(streamed.unwrap(), expected[12][0]);
}

#[test]
fn fold_subchunk_roots_matches_tree_levels_8_to_20() {
    let seed = [0x24u8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);
    for chunk in [0u32, 1, 2047, 4095] {
        let sub_roots: Vec<Digest> = (0..4096u32).map(|i| synthetic_digest(chunk, i)).collect();
        let expected = tree::levels(&pp, &seed, chunk << 12, 8, 20, sub_roots.clone());
        let folded = fold_production_subchunk_roots(&seed, chunk, &sub_roots).unwrap();
        assert_eq!(folded, expected[12][0], "chunk {chunk}");
    }
}

#[test]
fn chunk_4095_subtrees_terminate_at_u32_max_without_overflow() {
    assert!(ChunkSubtrees::new(4096).is_none());
    assert!(ChunkSubtrees::new(u32::MAX).is_none());
    let ranges: Vec<(u32, u32)> = ChunkSubtrees::new(4095).unwrap().collect();
    assert_eq!(ranges.len(), 1024);
    assert_eq!(ranges[0], (0xFFF0_0000, 0xFFF0_03FF));
    assert_eq!(ranges[1023], (0xFFFF_FC00, u32::MAX));

    // Verify the final 1024-leaf subtree (ending at u32::MAX) equals folding its 4 real subchunks.
    let seed = [0x5Au8; SECRET_KEY_LEN];
    let pp = production_public_param(&seed);
    let tail = tree::subtree(&pp, &seed, LOG_LIFETIME as u32, 0xFFFF_FC00);
    let base_sub = (4095u32 << 12) + 4092;
    let s: Vec<Digest> = (0..4u32)
        .map(|k| production_subchunk_root(&seed, base_sub + k).unwrap())
        .collect();
    let l9_0 = tree::node(&pp, 9, base_sub >> 1, &[s[0], s[1]]);
    let l9_1 = tree::node(&pp, 9, (base_sub >> 1) + 1, &[s[2], s[3]]);
    let l10 = tree::node(&pp, 10, base_sub >> 2, &[l9_0, l9_1]);
    assert_eq!(tail[CACHED_LEVEL][0], l10);
}

#[test]
fn production_fold_and_subchunk_bounds() {
    let seed = [7u8; SECRET_KEY_LEN];
    assert!(fold_production_chunk_roots(&seed, &[]).is_none());
    assert!(fold_production_subchunk_roots(&seed, 0, &[]).is_none());
    assert!(production_subchunk_root(&seed, 1 << 24).is_none());
    assert!(production_subchunk_root(&seed, u32::MAX).is_none());
    assert!(production_chunk_root(&seed, 4096).is_none());
}
