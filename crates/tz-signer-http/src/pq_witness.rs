//! Flat `2,098,360`-byte binary-heap height-16 XMSS & VRF Merkle witness cache,
//! crash-atomic `write(.tmp)+sync_all+rename` disk persistence (NO `unsafe mmap`, NO SQLite),
//! and `1,024`-leaf chunked pre-warmer calling `CMD_EXPORT_PUBLIC_LEAVES` + `CMD_FINALIZE_TREE`.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use rayon::prelude::*;
use tz_signer_core::crypto::{vrf, xmss};
use tz_signer_wire::{
    Bytes32, ChunkDigests32, ChunkRoots16, ExportLeavesRequest, ExportLeavesResponse,
    FinalizeTreeKind, FinalizeTreeRequest, FinalizeTreeResponse, LeafExportKind, TaError,
    ValidatorSlotId, VrfWitness, XmssLayerSig, XmssWitness, CMD_EXPORT_PUBLIC_LEAVES,
    CMD_FINALIZE_TREE, VRF_SLOTS_PER_CHUNK, XMSS_CHUNKS_PER_TREE,
    XMSS_LAYER_HEIGHT, XMSS_LAYER_SIG_LEN, XMSS_LEAVES_PER_CHUNK, XMSS_N, XMSS_PP_LEN,
};

pub use crate::grinder::{grind_batch, grind_single_sequential, grind_single_striped, GrindItem};
use crate::transport::{invoke_ta_typed, TeeError, TeeTransport};

pub const XMSS_TREE_MAGIC: [u8; 4] = *b"TZWT";
pub const VRF_TREE_MAGIC: [u8; 4] = *b"TZVR";
pub const HEAP_NODE_COUNT: usize = 1 << (XMSS_LAYER_HEIGHT + 1);
/// `[magic(4) | tree_idx(4) | top_sig(1200) | nodes[0..131072](2,097,152)] = 2,098,360 B`.
pub const XMSS_TREE_FILE_LEN: usize = 4 + 4 + XMSS_LAYER_SIG_LEN + HEAP_NODE_COUNT * XMSS_N;
/// `[magic(4) | chunk_idx(8) | nodes[0..131072](4,194,304)] = 4,194,316 B`.
pub const VRF_TREE_FILE_LEN: usize = 4 + 8 + HEAP_NODE_COUNT * 32;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum WitnessError {
    Io(std::io::Error),
    Tee(TeeError),
    Ta(TaError),
    CorruptFile(String),
    MissingTree(String),
}
impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WitnessError::Io(e) => write!(f, "witness I/O: {e}"),
            WitnessError::Tee(e) => write!(f, "{e}"),
            WitnessError::Ta(e) => write!(f, "TA witness error: {e:?}"),
            WitnessError::CorruptFile(m) => write!(f, "corrupt witness file: {m}"),
            WitnessError::MissingTree(m) => write!(f, "missing witness tree: {m}"),
        }
    }
}
impl std::error::Error for WitnessError {}
impl From<std::io::Error> for WitnessError { fn from(e: std::io::Error) -> Self { Self::Io(e) } }
impl From<TeeError> for WitnessError { fn from(e: TeeError) -> Self { Self::Tee(e) } }

/// Shared parallel bottom-up binary-heap Merkle builder for height-16 XMSS (`N=16`) and VRF (`N=32`).
fn build_heap<const N: usize>(
    leaves: &[[u8; N]],
    hash_pair: impl Fn(usize, usize, &[u8; N], &[u8; N]) -> [u8; N] + Sync,
) -> Vec<[u8; N]> {
    assert_eq!(leaves.len(), 1 << XMSS_LAYER_HEIGHT);
    let mut nodes = vec![[0u8; N]; HEAP_NODE_COUNT];
    nodes[1 << XMSS_LAYER_HEIGHT..].copy_from_slice(leaves);
    for level in 1..=XMSS_LAYER_HEIGHT {
        let lvl_start = 1usize << (XMSS_LAYER_HEIGHT - level);
        let (parents_all, children_all) = nodes.split_at_mut(lvl_start * 2);
        let parents = &mut parents_all[lvl_start..lvl_start * 2];
        let step = |(p, slot): (usize, &mut [u8; N])| {
            *slot = hash_pair(level, p, &children_all[2 * p], &children_all[2 * p + 1]);
        };
        if lvl_start >= 256 {
            parents.par_iter_mut().enumerate().for_each(step);
        } else {
            parents.iter_mut().enumerate().for_each(step);
        }
    }
    nodes
}

fn auth_path_for<const N: usize>(nodes: &[[u8; N]], local_k: usize) -> [[u8; N]; XMSS_LAYER_HEIGHT] {
    let mut path = [[0u8; N]; XMSS_LAYER_HEIGHT];
    for (l, slot) in path.iter_mut().enumerate() {
        *slot = nodes[(((1usize << XMSS_LAYER_HEIGHT) + local_k) >> l) ^ 1];
    }
    path
}

fn decode_nodes<const N: usize>(body: &[u8]) -> Vec<[u8; N]> {
    let mut nodes = vec![[0u8; N]; HEAP_NODE_COUNT];
    for (i, chunk) in body.chunks_exact(N).enumerate() {
        nodes[i].copy_from_slice(chunk);
    }
    nodes
}

/// Flat `2,098,360`-byte binary-heap height-16 `leanXMSS` tree (`Top` or `Bottom(tree_idx)`).
#[derive(Clone)]
pub struct XmssTreeFile {
    pub tree_idx: u32,
    pub top_sig: [u8; XMSS_LAYER_SIG_LEN],
    pub nodes: Vec<[u8; XMSS_N]>,
}

impl XmssTreeFile {
    pub fn build(pp: &[u8; XMSS_PP_LEN], layer: usize, tree_idx: u16, top_sig: [u8; XMSS_LAYER_SIG_LEN], leaves: &[[u8; XMSS_N]]) -> Self {
        let base = if layer == 0 { u32::from(tree_idx) << XMSS_LAYER_HEIGHT } else { 0 };
        let nodes = build_heap(leaves, |lvl, p, l, r| xmss::merkle_node(pp, layer, lvl, (base >> lvl) + p as u32, l, r));
        Self { tree_idx: u32::from(tree_idx), top_sig, nodes }
    }
    #[inline] pub fn root(&self) -> [u8; XMSS_N] { self.nodes[1] }
    pub fn auth_path(&self, local_k: u16) -> [[u8; XMSS_N]; XMSS_LAYER_HEIGHT] { auth_path_for(&self.nodes, usize::from(local_k)) }
    pub fn witness_for_local_leaf(&self, local_k: u16) -> XmssWitness {
        XmssWitness { bottom_root: self.root(), top_signature: XmssLayerSig::from_bytes(&self.top_sig), bottom_path: self.auth_path(local_k) }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(XMSS_TREE_FILE_LEN);
        out.extend_from_slice(&XMSS_TREE_MAGIC);
        out.extend_from_slice(&self.tree_idx.to_le_bytes());
        out.extend_from_slice(&self.top_sig);
        self.nodes.iter().for_each(|n| out.extend_from_slice(n));
        out
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, WitnessError> {
        if b.len() != XMSS_TREE_FILE_LEN || b[0..4] != XMSS_TREE_MAGIC {
            return Err(WitnessError::CorruptFile("invalid TZWT file header or size".into()));
        }
        let mut top_sig = [0u8; XMSS_LAYER_SIG_LEN];
        top_sig.copy_from_slice(&b[8..8 + XMSS_LAYER_SIG_LEN]);
        Ok(Self {
            tree_idx: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            top_sig,
            nodes: decode_nodes(&b[8 + XMSS_LAYER_SIG_LEN..]),
        })
    }
    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> { write_atomic(path, &self.to_bytes()) }
    pub fn load(path: &Path) -> Result<Self, WitnessError> { Self::from_bytes(&fs::read(path)?) }
}

/// Flat `4,194,316`-byte binary-heap height-16 RANDAO VRF chunk tree (`65,536` slots).
#[derive(Clone)]
pub struct VrfTreeFile {
    pub chunk_idx: u64,
    pub nodes: Vec<Bytes32>,
}

impl VrfTreeFile {
    pub fn build(chunk_idx: u64, leaves: &[Bytes32]) -> Self {
        let base_slot = chunk_idx * VRF_SLOTS_PER_CHUNK;
        let nodes = build_heap(leaves, |lvl, p, l, r| vrf::vrf_node(lvl as u8, (base_slot >> lvl) + p as u64, l, r));
        Self { chunk_idx, nodes }
    }
    #[inline] pub fn root(&self) -> Bytes32 { self.nodes[1] }
    pub fn witness_for_slot(&self, slot: u64) -> Result<VrfWitness, WitnessError> {
        if slot / VRF_SLOTS_PER_CHUNK != self.chunk_idx {
            return Err(WitnessError::MissingTree(format!("slot {slot} outside VRF chunk {}", self.chunk_idx)));
        }
        Ok(VrfWitness { chunk_idx: self.chunk_idx, path: auth_path_for(&self.nodes, (slot % VRF_SLOTS_PER_CHUNK) as usize) })
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VRF_TREE_FILE_LEN);
        out.extend_from_slice(&VRF_TREE_MAGIC);
        out.extend_from_slice(&self.chunk_idx.to_le_bytes());
        self.nodes.iter().for_each(|n| out.extend_from_slice(n));
        out
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, WitnessError> {
        if b.len() != VRF_TREE_FILE_LEN || b[0..4] != VRF_TREE_MAGIC {
            return Err(WitnessError::CorruptFile("invalid TZVR file header or size".into()));
        }
        Ok(Self {
            chunk_idx: u64::from_le_bytes(b[4..12].try_into().unwrap()),
            nodes: decode_nodes(&b[12..]),
        })
    }
    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> { write_atomic(path, &self.to_bytes()) }
    pub fn load(path: &Path) -> Result<Self, WitnessError> { Self::from_bytes(&fs::read(path)?) }
}

/// Crash-atomic persistence: `write(.tmp) -> sync_all() -> rename()` (zero `unsafe mmap`).
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), WitnessError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("tree");
    let tmp = path.with_file_name(format!("{base}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        #[cfg(windows)]
        {
            let _ = fs::remove_file(path);
            if fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(WitnessError::Io(e));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum XmssCacheKey { Top(ValidatorSlotId), Bottom(ValidatorSlotId, u16) }

pub struct WitnessCache {
    cache_dir: PathBuf,
    xmss: RwLock<HashMap<XmssCacheKey, Arc<XmssTreeFile>>>,
    vrf: RwLock<HashMap<(ValidatorSlotId, u64), Arc<VrfTreeFile>>>,
    pub mem_hits: AtomicU64,
    pub disk_cold_loads: AtomicU64,
}

impl WitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        let dir = cache_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            cache_dir: dir, xmss: RwLock::new(HashMap::new()), vrf: RwLock::new(HashMap::new()),
            mem_hits: AtomicU64::new(0), disk_cold_loads: AtomicU64::new(0),
        })
    }

    pub fn cache_dir(&self) -> &Path { &self.cache_dir }
    pub fn top_path(&self, slot_id: ValidatorSlotId) -> PathBuf { self.cache_dir.join(format!("slot_{:04}_top.tzwt", slot_id.0)) }
    pub fn bottom_path(&self, slot_id: ValidatorSlotId, tree_idx: u16) -> PathBuf { self.cache_dir.join(format!("slot_{:04}_bot_{:05}.tzwt", slot_id.0, tree_idx)) }
    pub fn vrf_path(&self, slot_id: ValidatorSlotId, chunk_idx: u64) -> PathBuf { self.cache_dir.join(format!("slot_{:04}_vrf_{}.tzvr", slot_id.0, chunk_idx)) }

    pub fn get_top_tree(&self, slot_id: ValidatorSlotId) -> Result<Arc<XmssTreeFile>, WitnessError> {
        let key = XmssCacheKey::Top(slot_id);
        if let Some(t) = self.xmss.read().unwrap().get(&key).cloned() {
            self.mem_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(t);
        }
        let path = self.top_path(slot_id);
        if !path.exists() { return Err(WitnessError::MissingTree(format!("top tree for slot {}", slot_id.0))); }
        let loaded = Arc::new(XmssTreeFile::load(&path)?);
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.xmss.write().unwrap().insert(key, Arc::clone(&loaded));
        Ok(loaded)
    }

    pub fn get_xmss_witness(&self, slot_id: ValidatorSlotId, leaf_index: u32) -> Result<XmssWitness, WitnessError> {
        let (tree_idx, local_k) = ((leaf_index >> XMSS_LAYER_HEIGHT) as u16, (leaf_index & 0xffff) as u16);
        let key = XmssCacheKey::Bottom(slot_id, tree_idx);
        if let Some(t) = self.xmss.read().unwrap().get(&key).cloned() {
            self.mem_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(t.witness_for_local_leaf(local_k));
        }
        let path = self.bottom_path(slot_id, tree_idx);
        if !path.exists() { return Err(WitnessError::MissingTree(format!("bottom tree {tree_idx} for slot {}", slot_id.0))); }
        let loaded = Arc::new(XmssTreeFile::load(&path)?);
        if loaded.tree_idx != u32::from(tree_idx) { return Err(WitnessError::CorruptFile("tree_idx mismatch".into())); }
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        let w = loaded.witness_for_local_leaf(local_k);
        self.xmss.write().unwrap().insert(key, loaded);
        Ok(w)
    }

    pub fn get_vrf_witness(&self, slot_id: ValidatorSlotId, slot: u64) -> Result<VrfWitness, WitnessError> {
        let chunk_idx = slot / VRF_SLOTS_PER_CHUNK;
        let key = (slot_id, chunk_idx);
        if let Some(t) = self.vrf.read().unwrap().get(&key).cloned() {
            self.mem_hits.fetch_add(1, Ordering::Relaxed);
            return t.witness_for_slot(slot);
        }
        let path = self.vrf_path(slot_id, chunk_idx);
        if !path.exists() { return Err(WitnessError::MissingTree(format!("VRF chunk {chunk_idx} for slot {}", slot_id.0))); }
        let loaded = Arc::new(VrfTreeFile::load(&path)?);
        if loaded.chunk_idx != chunk_idx { return Err(WitnessError::CorruptFile("VRF chunk_idx mismatch".into())); }
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        let w = loaded.witness_for_slot(slot)?;
        self.vrf.write().unwrap().insert(key, loaded);
        Ok(w)
    }

    pub fn warm_top_tree(&self, transport: &dyn TeeTransport, slot_id: ValidatorSlotId, pp: &[u8; XMSS_PP_LEN]) -> Result<Bytes32, WitnessError> {
        let (leaves, roots, macs) = export_chunks::<XMSS_N>(transport, slot_id, LeafExportKind::Top)?;
        let tree = XmssTreeFile::build(pp, 1, 0, [0u8; XMSS_LAYER_SIG_LEN], &leaves);
        let req = FinalizeTreeRequest { slot_id, kind: FinalizeTreeKind::Top { chunk_roots: Box::new(ChunkRoots16(roots)), chunk_macs: Box::new(ChunkDigests32(macs)) } };
        let FinalizeTreeResponse::TopFinalized { xmss_pk } = invoke_ta_typed(transport, CMD_FINALIZE_TREE, &req)?.map_err(WitnessError::Ta)? else {
            return Err(WitnessError::CorruptFile("unexpected FinalizeTreeResponse".into()));
        };
        if xmss_pk[..XMSS_N] != tree.root() { return Err(WitnessError::CorruptFile("top root mismatch".into())); }
        tree.save_atomic(&self.top_path(slot_id))?;
        self.xmss.write().unwrap().insert(XmssCacheKey::Top(slot_id), Arc::new(tree));
        Ok(xmss_pk)
    }

    pub fn warm_bottom_tree(&self, transport: &dyn TeeTransport, slot_id: ValidatorSlotId, tree_idx: u16, pp: &[u8; XMSS_PP_LEN]) -> Result<[u8; XMSS_N], WitnessError> {
        let top = self.get_top_tree(slot_id)?;
        let (leaves, roots, macs) = export_chunks::<XMSS_N>(transport, slot_id, LeafExportKind::Bottom { tree_idx })?;
        let req = FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom { tree_idx, chunk_roots: Box::new(ChunkRoots16(roots)), chunk_macs: Box::new(ChunkDigests32(macs)), top_path: top.auth_path(tree_idx) },
        };
        let FinalizeTreeResponse::BottomSigned { bottom_root, top_signature, .. } = invoke_ta_typed(transport, CMD_FINALIZE_TREE, &req)?.map_err(WitnessError::Ta)? else {
            return Err(WitnessError::CorruptFile("unexpected FinalizeTreeResponse".into()));
        };
        let tree = XmssTreeFile::build(pp, 0, tree_idx, top_signature.to_bytes(), &leaves);
        if tree.root() != bottom_root { return Err(WitnessError::CorruptFile("bottom root mismatch".into())); }
        tree.save_atomic(&self.bottom_path(slot_id, tree_idx))?;
        self.xmss.write().unwrap().insert(XmssCacheKey::Bottom(slot_id, tree_idx), Arc::new(tree));
        Ok(bottom_root)
    }

    pub fn warm_vrf_chunk(&self, transport: &dyn TeeTransport, slot_id: ValidatorSlotId, chunk_idx: u64) -> Result<Bytes32, WitnessError> {
        let (leaves, roots, macs) = export_chunks::<32>(transport, slot_id, LeafExportKind::Vrf { chunk_idx })?;
        let tree = VrfTreeFile::build(chunk_idx, &leaves);
        let req = FinalizeTreeRequest { slot_id, kind: FinalizeTreeKind::Vrf { chunk_idx, chunk_roots: Box::new(ChunkDigests32(roots)), chunk_macs: Box::new(ChunkDigests32(macs)) } };
        let FinalizeTreeResponse::VrfFinalized { vrf_root, .. } = invoke_ta_typed(transport, CMD_FINALIZE_TREE, &req)?.map_err(WitnessError::Ta)? else {
            return Err(WitnessError::CorruptFile("unexpected FinalizeTreeResponse".into()));
        };
        if tree.root() != vrf_root { return Err(WitnessError::CorruptFile("VRF root mismatch".into())); }
        tree.save_atomic(&self.vrf_path(slot_id, chunk_idx))?;
        self.vrf.write().unwrap().insert((slot_id, chunk_idx), Arc::new(tree));
        Ok(vrf_root)
    }
}

fn export_chunks<const N: usize>(
    transport: &dyn TeeTransport,
    slot_id: ValidatorSlotId,
    kind: LeafExportKind,
) -> Result<(Vec<[u8; N]>, [[u8; N]; XMSS_CHUNKS_PER_TREE], [Bytes32; XMSS_CHUNKS_PER_TREE]), WitnessError> {
    let mut leaves = vec![[0u8; N]; 1 << XMSS_LAYER_HEIGHT];
    let mut chunk_roots = [[0u8; N]; XMSS_CHUNKS_PER_TREE];
    let mut chunk_macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let req = ExportLeavesRequest { slot_id, kind, start: (c as u32) * XMSS_LEAVES_PER_CHUNK, count: XMSS_LEAVES_PER_CHUNK };
        let resp: ExportLeavesResponse = invoke_ta_typed(transport, CMD_EXPORT_PUBLIC_LEAVES, &req)?.map_err(WitnessError::Ta)?;
        if usize::from(resp.leaf_size) != N || resp.leaves_bytes.len() != (XMSS_LEAVES_PER_CHUNK as usize) * N {
            return Err(WitnessError::CorruptFile("invalid exported leaf size".into()));
        }
        for (i, b) in resp.leaves_bytes.chunks_exact(N).enumerate() {
            leaves[c * (XMSS_LEAVES_PER_CHUNK as usize) + i].copy_from_slice(b);
        }
        let cr = resp.chunk_root.filter(|r| r.len() == N).ok_or_else(|| WitnessError::CorruptFile("missing chunk_root".into()))?;
        chunk_roots[c].copy_from_slice(&cr);
        chunk_macs[c] = resp.chunk_mac.ok_or_else(|| WitnessError::CorruptFile("missing chunk_mac".into()))?;
    }
    Ok((leaves, chunk_roots, chunk_macs))
}
