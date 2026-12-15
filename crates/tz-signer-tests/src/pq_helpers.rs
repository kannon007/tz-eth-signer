//! Flat binary-heap `leanXMSS` & VRF witness helpers + upstream `keccak256` SIMD grinders.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Thread-safe `MonotonicClock` for parallel fixture setup in benchmarks.
pub struct AtomicClock(AtomicU64);
impl AtomicClock {
    pub fn new(v: u64) -> Self { Self(AtomicU64::new(v)) }
    pub fn advance_ms(&self, d: u64) { self.0.fetch_add(d, Ordering::Relaxed); }
}
impl MonotonicClock for AtomicClock {
    fn now_ms(&self) -> u64 { self.0.load(Ordering::Relaxed) }
}

/// Parallel chunk export fixture setup (used ONLY for multi-validator benchmark fixtures).
pub fn warm_tree_setup_parallel<S: SecureStorage + Sync, E: EntropySource + Sync>(
    eng: &mut SignerEngine<S, E, AtomicClock>,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
    tree_idx: u16,
    pool: &rayon::ThreadPool,
) -> (Bytes32, FlatXmssTree) {
    let exp = |e: &SignerEngine<S, E, AtomicClock>, kind: LeafExportKind| {
        pool.install(|| {
            (0..XMSS_CHUNKS_PER_TREE).into_par_iter().map(|c| {
                let r = e.handle_export_public_leaves(&ExportLeavesRequest {
                    slot_id, kind, start: (c as u32) * 1024, count: 1024,
                }).unwrap();
                let mut root = [0u8; 16];
                root.copy_from_slice(r.chunk_root.as_ref().unwrap());
                (r.leaves_bytes, root, r.chunk_mac.unwrap())
            }).collect::<Vec<_>>()
        })
    };
    let top_res = exp(eng, LeafExportKind::Top);
    let (mut top_leaves, mut top_roots, mut top_macs) = (vec![[0u8; 16]; 65536], [[0u8; 16]; 64], [[0u8; 32]; 64]);
    for (c, (bytes, root, mac)) in top_res.into_iter().enumerate() {
        for (i, ch) in bytes.chunks_exact(16).enumerate() { top_leaves[c * 1024 + i].copy_from_slice(ch); }
        top_roots[c] = root;
        top_macs[c] = mac;
    }
    let xmss_pk = match eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Top { chunk_roots: Box::new(ChunkRoots16(top_roots)), chunk_macs: Box::new(ChunkDigests32(top_macs)) },
    }).unwrap() { FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk, o => panic!("{o:?}") };
    let top_tree = FlatXmssTree::build_from_leaves(pp, 1, 0, &top_leaves);

    let bot_res = exp(eng, LeafExportKind::Bottom { tree_idx });
    let (mut bot_leaves, mut bot_roots, mut bot_macs) = (vec![[0u8; 16]; 65536], [[0u8; 16]; 64], [[0u8; 32]; 64]);
    for (c, (bytes, root, mac)) in bot_res.into_iter().enumerate() {
        for (i, ch) in bytes.chunks_exact(16).enumerate() { bot_leaves[c * 1024 + i].copy_from_slice(ch); }
        bot_roots[c] = root;
        bot_macs[c] = mac;
    }
    let top_sig = match eng.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Bottom {
            tree_idx, chunk_roots: Box::new(ChunkRoots16(bot_roots)), chunk_macs: Box::new(ChunkDigests32(bot_macs)),
            top_path: top_tree.auth_path(usize::from(tree_idx)),
        },
    }).unwrap() { FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature, o => panic!("{o:?}") };
    let mut bot_tree = FlatXmssTree::build_from_leaves(pp, 0, tree_idx, &bot_leaves);
    bot_tree.top_sig = Some(top_sig);
    (xmss_pk, bot_tree)
}

use rayon::prelude::*;
use tz_signer_core::crypto::{vrf, xmss};
use tz_signer_core::{EntropySource, MonotonicClock, SecureStorage, SignerEngine};
use tz_signer_wire::{
    Bytes32, ChunkDigests32, ChunkRoots16, ExportLeavesRequest, FinalizeTreeKind,
    FinalizeTreeRequest, FinalizeTreeResponse, LeafExportKind, ValidatorSlotId, VrfWitness,
    XmssLayerSig, XmssWitness, C_OFFSET_TA_FALLBACK, VRF_SLOTS_PER_CHUNK, VRF_TREE_HEIGHT,
    XMSS_CHUNKS_PER_TREE, XMSS_LAYER_HEIGHT, XMSS_LEAVES_PER_CHUNK,
};

/// Exact byte length of one flat height-16 binary-heap XMSS witness file (`2,098,360` B).
pub const FLAT_XMSS_FILE_LEN: usize = 4 + 4 + 1200 + (131_072 * 16);

pub struct FlatXmssTree {
    pub tree_idx: u16,
    pub top_sig: Option<XmssLayerSig>,
    pub nodes: Vec<[u8; 16]>,
}

impl FlatXmssTree {
    pub fn build_from_leaves(pp: &[u8; 16], layer: usize, tree_idx: u16, leaves: &[[u8; 16]]) -> Self {
        assert_eq!(leaves.len(), 1 << XMSS_LAYER_HEIGHT);
        let mut nodes = vec![[0u8; 16]; 1 << (XMSS_LAYER_HEIGHT + 1)];
        nodes[(1 << XMSS_LAYER_HEIGHT)..].copy_from_slice(leaves);
        let base_leaf = if layer == 0 { u32::from(tree_idx) << XMSS_LAYER_HEIGHT } else { 0 };
        for level in 1..=XMSS_LAYER_HEIGHT {
            let lvl_start = 1usize << (XMSS_LAYER_HEIGHT - level);
            for p in 0..lvl_start {
                let idx = lvl_start + p;
                let j = (base_leaf >> level) + p as u32;
                nodes[idx] = xmss::merkle_node(pp, layer, level, j, &nodes[2 * idx], &nodes[2 * idx + 1]);
            }
        }
        Self { tree_idx, top_sig: None, nodes }
    }

    pub fn root(&self) -> [u8; 16] {
        self.nodes[1]
    }

    pub fn auth_path(&self, local_k: usize) -> [[u8; 16]; XMSS_LAYER_HEIGHT] {
        let mut path = [[0u8; 16]; XMSS_LAYER_HEIGHT];
        for (l, slot) in path.iter_mut().enumerate() {
            let sib = (((1usize << XMSS_LAYER_HEIGHT) + local_k) >> l) ^ 1;
            *slot = self.nodes[sib];
        }
        path
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        let mut buf = Vec::with_capacity(FLAT_XMSS_FILE_LEN);
        buf.extend_from_slice(b"TZWT");
        buf.extend_from_slice(&u32::from(self.tree_idx).to_le_bytes());
        buf.extend_from_slice(&self.top_sig.as_ref().map(|s| s.to_bytes()).unwrap_or([0u8; 1200]));
        for n in &self.nodes {
            buf.extend_from_slice(n);
        }
        assert_eq!(buf.len(), FLAT_XMSS_FILE_LEN);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &buf)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        fs::rename(&tmp, path)
    }

    pub fn load_disk(path: &Path) -> std::io::Result<Self> {
        let buf = fs::read(path)?;
        assert_eq!(buf.len(), FLAT_XMSS_FILE_LEN);
        assert_eq!(&buf[0..4], b"TZWT");
        let tree_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as u16;
        let top_sig = XmssLayerSig::from_bytes(buf[8..1208].try_into().unwrap());
        let mut nodes = vec![[0u8; 16]; 1 << (XMSS_LAYER_HEIGHT + 1)];
        for (i, chunk) in buf[1208..].chunks_exact(16).enumerate() {
            nodes[i].copy_from_slice(chunk);
        }
        Ok(Self { tree_idx, top_sig: Some(top_sig), nodes })
    }

    pub fn witness_for(&self, local_k: usize) -> XmssWitness {
        XmssWitness {
            bottom_root: self.root(),
            top_signature: self.top_sig.clone().expect("top_sig finalized"),
            bottom_path: self.auth_path(local_k),
        }
    }
}

pub fn warm_top_and_bottom<S: SecureStorage, E: EntropySource, C: MonotonicClock>(
    engine: &mut SignerEngine<S, E, C>,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
    tree_idx: u16,
) -> (Bytes32, FlatXmssTree, FlatXmssTree) {
    let mut top_leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
    let mut top_roots = [[0u8; 16]; XMSS_CHUNKS_PER_TREE];
    let mut top_macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let r = engine
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id,
                kind: LeafExportKind::Top,
                start: (c as u32) * XMSS_LEAVES_PER_CHUNK,
                count: XMSS_LEAVES_PER_CHUNK,
            })
            .expect("export top chunk");
        for (i, ch) in r.leaves_bytes.chunks_exact(16).enumerate() {
            top_leaves[c * 1024 + i].copy_from_slice(ch);
        }
        top_roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        top_macs[c] = r.chunk_mac.unwrap();
    }
    let xmss_pk = match engine
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Top {
                chunk_roots: Box::new(ChunkRoots16(top_roots)),
                chunk_macs: Box::new(ChunkDigests32(top_macs)),
            },
        })
        .expect("finalize top")
    {
        FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk,
        other => panic!("unexpected {other:?}"),
    };
    let top_tree = FlatXmssTree::build_from_leaves(pp, 1, 0, &top_leaves);
    let top_path = top_tree.auth_path(usize::from(tree_idx));

    let mut bot_leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
    let mut bot_roots = [[0u8; 16]; XMSS_CHUNKS_PER_TREE];
    let mut bot_macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let r = engine
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id,
                kind: LeafExportKind::Bottom { tree_idx },
                start: (c as u32) * XMSS_LEAVES_PER_CHUNK,
                count: XMSS_LEAVES_PER_CHUNK,
            })
            .expect("export bottom chunk");
        for (i, ch) in r.leaves_bytes.chunks_exact(16).enumerate() {
            bot_leaves[c * 1024 + i].copy_from_slice(ch);
        }
        bot_roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        bot_macs[c] = r.chunk_mac.unwrap();
    }
    let top_sig = match engine
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx,
                chunk_roots: Box::new(ChunkRoots16(bot_roots)),
                chunk_macs: Box::new(ChunkDigests32(bot_macs)),
                top_path,
            },
        })
        .expect("finalize bottom")
    {
        FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
        other => panic!("unexpected {other:?}"),
    };
    let mut bot_tree = FlatXmssTree::build_from_leaves(pp, 0, tree_idx, &bot_leaves);
    bot_tree.top_sig = Some(top_sig);
    (xmss_pk, top_tree, bot_tree)
}

pub fn warm_vrf_chunk<S: SecureStorage, E: EntropySource, C: MonotonicClock>(
    engine: &mut SignerEngine<S, E, C>,
    slot_id: ValidatorSlotId,
    chunk_idx: u64,
) -> (Bytes32, Vec<Bytes32>) {
    let mut leaves = vec![[0u8; 32]; VRF_SLOTS_PER_CHUNK as usize];
    let mut roots = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    let mut macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let r = engine
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id,
                kind: LeafExportKind::Vrf { chunk_idx },
                start: (c as u32) * XMSS_LEAVES_PER_CHUNK,
                count: XMSS_LEAVES_PER_CHUNK,
            })
            .expect("export vrf chunk");
        for (i, ch) in r.leaves_bytes.chunks_exact(32).enumerate() {
            leaves[c * 1024 + i].copy_from_slice(ch);
        }
        roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        macs[c] = r.chunk_mac.unwrap();
    }
    let vrf_root = match engine
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf {
                chunk_idx,
                chunk_roots: Box::new(ChunkDigests32(roots)),
                chunk_macs: Box::new(ChunkDigests32(macs)),
            },
        })
        .expect("finalize vrf")
    {
        FinalizeTreeResponse::VrfFinalized { vrf_root, .. } => vrf_root,
        other => panic!("unexpected {other:?}"),
    };
    let mut heap = vec![[0u8; 32]; 1 << (VRF_TREE_HEIGHT + 1)];
    heap[(1 << VRF_TREE_HEIGHT)..].copy_from_slice(&leaves);
    let base_slot = chunk_idx * VRF_SLOTS_PER_CHUNK;
    for level in 1..=VRF_TREE_HEIGHT {
        let lvl_start = 1usize << (VRF_TREE_HEIGHT - level);
        for p in 0..lvl_start {
            let idx = lvl_start + p;
            heap[idx] = vrf::vrf_node(level as u8, (base_slot >> level) + p as u64, &heap[2 * idx], &heap[2 * idx + 1]);
        }
    }
    assert_eq!(heap[1], vrf_root);
    (vrf_root, heap)
}

pub fn vrf_witness_from_heap(chunk_idx: u64, heap: &[Bytes32], slot: u64) -> VrfWitness {
    let local_k = (slot % VRF_SLOTS_PER_CHUNK) as usize;
    let mut path = [[0u8; 32]; VRF_TREE_HEIGHT];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[(((1usize << VRF_TREE_HEIGHT) + local_k) >> l) ^ 1];
    }
    VrfWitness { chunk_idx, path }
}

fn layer0_template(pp: &[u8; 16], leaf_index: u32, message: &[u8; 32]) -> [u64; 25] {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&leaf_index.to_le_bytes());
    addr[7] = 12; // TWEAK_MSG, layer 0
    let mut input = [0u8; 80];
    input[0..16].copy_from_slice(pp);
    input[16..32].copy_from_slice(&addr);
    input[32..64].copy_from_slice(message);
    keccak256::final_state(&input)
}

/// Single-threaded upstream `keccak256` SIMD grinder (zero thread-spawn overhead; used inside batch `par_iter`).
pub fn grind_least_c_single(pp: &[u8; 16], leaf_index: u32, message: &[u8; 32], base_bytes: [u8; 16]) -> u32 {
    let base = u128::from_le_bytes(base_bytes);
    let template = layer0_template(pp, leaf_index, message);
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

/// Striped multi-core normal-world `least_trial` grinder using upstream `leanVM` `keccak256` SIMD.
pub fn grind_least_c_striped(
    pp: &[u8; 16],
    leaf_index: u32,
    message: &[u8; 32],
    base_bytes: [u8; 16],
    pool: &rayon::ThreadPool,
) -> u32 {
    if pool.current_num_threads() <= 1 {
        return grind_least_c_single(pp, leaf_index, message, base_bytes);
    }
    let base = u128::from_le_bytes(base_bytes);
    let template = layer0_template(pp, leaf_index, message);
    let threads = pool.current_num_threads();
    let best = AtomicU32::new(C_OFFSET_TA_FALLBACK);
    let found = AtomicBool::new(false);
    const WINDOW: u64 = 1 << 24;
    const STRIPE: u64 = 64;
    const ROUND_SIZE: u64 = 16_384;

    pool.install(|| {
        let mut round_start = 0u64;
        while round_start < WINDOW && !found.load(Ordering::Acquire) {
            let round_end = (round_start + ROUND_SIZE * (threads as u64)).min(WINDOW);
            let n_stripes = (round_end - round_start) / STRIPE;
            (0..n_stripes).into_par_iter().for_each(|s_idx| {
                let first = round_start + s_idx * STRIPE;
                if first >= u64::from(best.load(Ordering::Relaxed)) {
                    return;
                }
                let mut values = [0u128; 64];
                let mut digests = [0u128; 64];
                for (i, v) in values.iter_mut().enumerate() {
                    *v = base.wrapping_add(u128::from(first + i as u64));
                }
                keccak256::digest_halves_from(&template, 8, &values, &mut digests);
                if let Some(hit) = digests.iter().position(|&d| xmss::is_codeword(d)) {
                    best.fetch_min((first + hit as u64) as u32, Ordering::AcqRel);
                    found.store(true, Ordering::Release);
                }
            });
            round_start = round_end;
        }
    });
    best.load(Ordering::Acquire)
}
