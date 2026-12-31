//! Authenticated height-16 XMSS & VRF Merkle witness cache with local pre-SMC verification,
//! automatic corruption eviction/unlinking, and cancellable `1,024`-leaf chunked pre-warming.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tz_signer_core::crypto::xmss;
use tz_signer_wire::{
    Bytes32, ChunkDigests32, ChunkRoots16, ExportLeavesRequest, ExportLeavesResponse,
    FinalizeTreeKind, FinalizeTreeRequest, FinalizeTreeResponse, LeafExportKind, ValidatorSlotId,
    VrfWitness, XmssWitness, CMD_EXPORT_PUBLIC_LEAVES, CMD_FINALIZE_TREE, VRF_SLOTS_PER_CHUNK,
    XMSS_CHUNKS_PER_TREE, XMSS_LAYER_HEIGHT, XMSS_LAYER_SIG_LEN, XMSS_LEAVES_PER_CHUNK, XMSS_N,
    XMSS_PP_LEN,
};

pub use crate::grinder::{grind_batch, grind_single_sequential, grind_single_striped, GrindItem};
pub use crate::witness_file::{
    write_atomic, VrfTreeFile, WitnessError, XmssTreeFile, HEAP_NODE_COUNT, VRF_TREE_FILE_LEN,
    VRF_TREE_MAGIC, WITNESS_HEADER_LEN, XMSS_TREE_FILE_LEN, XMSS_TREE_MAGIC,
};
use crate::transport::{invoke_ta_typed, TeeTransport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum XmssCacheKey {
    Top(ValidatorSlotId),
    Bottom(ValidatorSlotId, u16),
}

pub struct WitnessCache {
    cache_dir: PathBuf,
    xmss: RwLock<HashMap<XmssCacheKey, Arc<XmssTreeFile>>>,
    vrf: RwLock<HashMap<(ValidatorSlotId, u64), Arc<VrfTreeFile>>>,
    #[cfg(feature = "experimental-suites")]
    v25: Arc<crate::v25_witness::V25WitnessCache>,
    #[cfg(feature = "experimental-suites")]
    v25_vrf: Arc<crate::v25_vrf_witness::V25VrfWitnessCache>,
    pub mem_hits: AtomicU64,
    pub disk_cold_loads: AtomicU64,
}

impl WitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        let dir = cache_dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(feature = "experimental-suites")]
        let v25 = Arc::new(crate::v25_witness::V25WitnessCache::new(dir.join("v25"))?);
        #[cfg(feature = "experimental-suites")]
        let v25_vrf = Arc::new(crate::v25_vrf_witness::V25VrfWitnessCache::new(dir.join("v25_vrf"))?);
        Ok(Self {
            cache_dir: dir,
            xmss: RwLock::new(HashMap::new()),
            vrf: RwLock::new(HashMap::new()),
            #[cfg(feature = "experimental-suites")]
            v25,
            #[cfg(feature = "experimental-suites")]
            v25_vrf,
            mem_hits: AtomicU64::new(0),
            disk_cold_loads: AtomicU64::new(0),
        })
    }

    pub fn cache_dir(&self) -> &Path { &self.cache_dir }
    #[cfg(feature = "experimental-suites")]
    pub fn v25(&self) -> &Arc<crate::v25_witness::V25WitnessCache> { &self.v25 }
    #[cfg(feature = "experimental-suites")]
    pub fn v25_vrf(&self) -> &Arc<crate::v25_vrf_witness::V25VrfWitnessCache> { &self.v25_vrf }
    pub fn top_path(&self, slot_id: ValidatorSlotId) -> PathBuf {
        self.cache_dir.join(format!("slot_{:04}_top.tzwt", slot_id.0))
    }
    pub fn bottom_path(&self, slot_id: ValidatorSlotId, tree_idx: u16) -> PathBuf {
        self.cache_dir.join(format!("slot_{:04}_bot_{:05}.tzwt", slot_id.0, tree_idx))
    }
    pub fn vrf_path(&self, slot_id: ValidatorSlotId, chunk_idx: u64) -> PathBuf {
        self.cache_dir.join(format!("slot_{:04}_vrf_{}.tzvr", slot_id.0, chunk_idx))
    }

    /// Evicts the top tree from RAM and removes its disk file.
    pub fn evict_top(&self, slot_id: ValidatorSlotId) {
        self.xmss.write().unwrap_or_else(|e| e.into_inner()).remove(&XmssCacheKey::Top(slot_id));
        let _ = fs::remove_file(self.top_path(slot_id));
    }

    /// Evicts a bottom tree from RAM and removes its disk file.
    pub fn evict_bottom(&self, slot_id: ValidatorSlotId, tree_idx: u16) {
        self.xmss
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&XmssCacheKey::Bottom(slot_id, tree_idx));
        let _ = fs::remove_file(self.bottom_path(slot_id, tree_idx));
    }

    /// Evicts a VRF chunk tree from RAM and removes its disk file.
    pub fn evict_vrf(&self, slot_id: ValidatorSlotId, chunk_idx: u64) {
        self.vrf.write().unwrap_or_else(|e| e.into_inner()).remove(&(slot_id, chunk_idx));
        let _ = fs::remove_file(self.vrf_path(slot_id, chunk_idx));
    }

    pub fn get_top_tree(
        &self,
        slot_id: ValidatorSlotId,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<Arc<XmssTreeFile>, WitnessError> {
        let key = XmssCacheKey::Top(slot_id);
        if let Some(t) = self.xmss.read().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
            if t.verify_top_tree(gvr, expected_xmss_pk).is_ok() {
                self.mem_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(t);
            }
            self.evict_top(slot_id);
        }
        let path = self.top_path(slot_id);
        let bytes = read_or_missing(&path, || format!("top tree for slot {}", slot_id.0))?;
        let loaded = match XmssTreeFile::from_bytes(&bytes)
            .and_then(|t| { t.verify_top_tree(gvr, expected_xmss_pk)?; Ok(t) })
        {
            Ok(t) => Arc::new(t),
            Err(e) => {
                self.evict_top(slot_id);
                return Err(e);
            }
        };
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.xmss.write().unwrap_or_else(|e| e.into_inner()).insert(key, Arc::clone(&loaded));
        Ok(loaded)
    }

    /// Verifies disk integrity and TA root binding of the top tree (never trusts `.exists()` alone).
    pub fn verify_top_on_disk(
        &self,
        slot_id: ValidatorSlotId,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<(), WitnessError> {
        let path = self.top_path(slot_id);
        let bytes = read_or_missing(&path, || format!("top tree for slot {}", slot_id.0))?;
        match XmssTreeFile::from_bytes(&bytes).and_then(|t| { t.verify_top_tree(gvr, expected_xmss_pk)?; Ok(t) }) {
            Ok(tree) => {
                self.xmss.write().unwrap_or_else(|e| e.into_inner()).insert(XmssCacheKey::Top(slot_id), Arc::new(tree));
                Ok(())
            }
            Err(e) => {
                self.evict_top(slot_id);
                Err(e)
            }
        }
    }

    /// Verifies disk integrity and TA root/signature binding of a bottom tree (never trusts `.exists()` alone).
    pub fn verify_bottom_on_disk(
        &self,
        slot_id: ValidatorSlotId,
        tree_idx: u16,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<(), WitnessError> {
        let path = self.bottom_path(slot_id, tree_idx);
        let bytes = read_or_missing(&path, || format!("bottom tree {tree_idx} for slot {}", slot_id.0))?;
        let first_leaf = u32::from(tree_idx) << XMSS_LAYER_HEIGHT;
        match XmssTreeFile::from_bytes(&bytes)
            .and_then(|t| { let _ = t.verified_witness(first_leaf, gvr, expected_xmss_pk)?; Ok(t) })
        {
            Ok(tree) => {
                self.xmss
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(XmssCacheKey::Bottom(slot_id, tree_idx), Arc::new(tree));
                Ok(())
            }
            Err(e) => {
                self.evict_bottom(slot_id, tree_idx);
                Err(e)
            }
        }
    }

    /// Verifies disk integrity and TA root binding of a VRF chunk tree (never trusts `.exists()` alone).
    pub fn verify_vrf_on_disk(
        &self,
        slot_id: ValidatorSlotId,
        chunk_idx: u64,
        gvr: &Bytes32,
        expected_vrf_root: &Bytes32,
    ) -> Result<(), WitnessError> {
        let path = self.vrf_path(slot_id, chunk_idx);
        let bytes = read_or_missing(&path, || format!("VRF chunk {chunk_idx} for slot {}", slot_id.0))?;
        let first_slot = chunk_idx.saturating_mul(VRF_SLOTS_PER_CHUNK);
        match VrfTreeFile::from_bytes(&bytes)
            .and_then(|t| { let _ = t.verified_witness(first_slot, gvr, expected_vrf_root)?; Ok(t) })
        {
            Ok(tree) => {
                self.vrf.write().unwrap_or_else(|e| e.into_inner()).insert((slot_id, chunk_idx), Arc::new(tree));
                Ok(())
            }
            Err(e) => {
                self.evict_vrf(slot_id, chunk_idx);
                Err(e)
            }
        }
    }

    /// Loads and cryptographically verifies `XmssWitness` (`gvr`, `xmss_pk`, `top_signature`, `bottom_path`)
    /// BEFORE any SMC call; automatically evicts RAM and unlinks corrupt disk files on failure.
    pub fn get_xmss_witness(
        &self,
        slot_id: ValidatorSlotId,
        leaf_index: u32,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<XmssWitness, WitnessError> {
        let tree_idx = (leaf_index >> XMSS_LAYER_HEIGHT) as u16;
        let key = XmssCacheKey::Bottom(slot_id, tree_idx);
        if let Some(t) = self.xmss.read().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
            match t.verified_witness(leaf_index, gvr, expected_xmss_pk) {
                Ok(w) => {
                    self.mem_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(w);
                }
                Err(_) => self.evict_bottom(slot_id, tree_idx),
            }
        }
        let path = self.bottom_path(slot_id, tree_idx);
        let bytes = read_or_missing(&path, || format!("bottom tree {tree_idx} for slot {}", slot_id.0))?;
        let (loaded, witness) = match XmssTreeFile::from_bytes(&bytes)
            .and_then(|t| { let w = t.verified_witness(leaf_index, gvr, expected_xmss_pk)?; Ok((Arc::new(t), w)) })
        {
            Ok(pair) => pair,
            Err(e) => {
                self.evict_bottom(slot_id, tree_idx);
                return Err(e);
            }
        };
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.xmss.write().unwrap_or_else(|e| e.into_inner()).insert(key, loaded);
        Ok(witness)
    }

    /// Loads and cryptographically verifies `VrfWitness` (`gvr`, `vrf_root`, `vrf_branch`)
    /// BEFORE any SMC call; automatically evicts RAM and unlinks corrupt disk files on failure.
    pub fn get_vrf_witness(
        &self,
        slot_id: ValidatorSlotId,
        slot: u64,
        gvr: &Bytes32,
        expected_vrf_root: &Bytes32,
    ) -> Result<VrfWitness, WitnessError> {
        let chunk_idx = slot / VRF_SLOTS_PER_CHUNK;
        let key = (slot_id, chunk_idx);
        if let Some(t) = self.vrf.read().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
            match t.verified_witness(slot, gvr, expected_vrf_root) {
                Ok(w) => {
                    self.mem_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(w);
                }
                Err(_) => self.evict_vrf(slot_id, chunk_idx),
            }
        }
        let path = self.vrf_path(slot_id, chunk_idx);
        let bytes = read_or_missing(&path, || format!("VRF chunk {chunk_idx} for slot {}", slot_id.0))?;
        let (loaded, witness) = match VrfTreeFile::from_bytes(&bytes)
            .and_then(|t| { let w = t.verified_witness(slot, gvr, expected_vrf_root)?; Ok((Arc::new(t), w)) })
        {
            Ok(pair) => pair,
            Err(e) => {
                self.evict_vrf(slot_id, chunk_idx);
                return Err(e);
            }
        };
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.vrf.write().unwrap_or_else(|e| e.into_inner()).insert(key, loaded);
        Ok(witness)
    }

    pub fn warm_top_tree(
        &self,
        transport: &dyn TeeTransport,
        slot_id: ValidatorSlotId,
        gvr: &Bytes32,
        pp: &[u8; XMSS_PP_LEN],
        cancel: Option<&AtomicBool>,
    ) -> Result<Bytes32, WitnessError> {
        let (leaves, roots, macs) = export_chunks::<XMSS_N>(transport, slot_id, LeafExportKind::Top, cancel)?;
        let mut tree = XmssTreeFile::build(*gvr, [0u8; 32], pp, 1, 0, [0u8; XMSS_LAYER_SIG_LEN], &leaves);
        let req = FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Top {
                chunk_roots: Box::new(ChunkRoots16(roots)),
                chunk_macs: Box::new(ChunkDigests32(macs)),
            },
        };
        let FinalizeTreeResponse::TopFinalized { xmss_pk } =
            invoke_ta_typed(transport, CMD_FINALIZE_TREE, &req)?.map_err(WitnessError::Ta)?
        else {
            return Err(WitnessError::CorruptFile("unexpected FinalizeTreeResponse".into()));
        };
        let (ta_root, ta_pp) = xmss::split_pubkey(&xmss_pk);
        if ta_root != tree.root() || ta_pp != *pp {
            return Err(WitnessError::CorruptFile("top root/pp mismatch".into()));
        }
        tree.expected_root = xmss_pk;
        tree.save_atomic(&self.top_path(slot_id))?;
        self.xmss.write().unwrap_or_else(|e| e.into_inner()).insert(XmssCacheKey::Top(slot_id), Arc::new(tree));
        Ok(xmss_pk)
    }

    pub fn warm_bottom_tree(
        &self,
        transport: &dyn TeeTransport,
        slot_id: ValidatorSlotId,
        tree_idx: u16,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
        cancel: Option<&AtomicBool>,
    ) -> Result<[u8; XMSS_N], WitnessError> {
        let (_, pp) = xmss::split_pubkey(expected_xmss_pk);
        let top = self.get_top_tree(slot_id, gvr, expected_xmss_pk)?;
        let top_path = match top.verified_top_path(tree_idx, gvr, expected_xmss_pk) {
            Ok(p) => p,
            Err(e) => {
                self.evict_top(slot_id);
                return Err(e);
            }
        };
        let (leaves, roots, macs) =
            export_chunks::<XMSS_N>(transport, slot_id, LeafExportKind::Bottom { tree_idx }, cancel)?;
        let req = FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx,
                chunk_roots: Box::new(ChunkRoots16(roots)),
                chunk_macs: Box::new(ChunkDigests32(macs)),
                top_path,
            },
        };
        let FinalizeTreeResponse::BottomSigned { bottom_root, top_signature, .. } =
            invoke_ta_typed(transport, CMD_FINALIZE_TREE, &req)?.map_err(WitnessError::Ta)?
        else {
            return Err(WitnessError::CorruptFile("unexpected FinalizeTreeResponse".into()));
        };
        let tree = XmssTreeFile::build(*gvr, *expected_xmss_pk, &pp, 0, tree_idx, top_signature.to_bytes(), &leaves);
        if tree.root() != bottom_root {
            return Err(WitnessError::CorruptFile("bottom root mismatch".into()));
        }
        tree.verify_bottom_tree(tree_idx, gvr, expected_xmss_pk)?;
        tree.save_atomic(&self.bottom_path(slot_id, tree_idx))?;
        self.xmss
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(XmssCacheKey::Bottom(slot_id, tree_idx), Arc::new(tree));
        Ok(bottom_root)
    }

    pub fn warm_vrf_chunk(
        &self,
        transport: &dyn TeeTransport,
        slot_id: ValidatorSlotId,
        chunk_idx: u64,
        gvr: &Bytes32,
        cancel: Option<&AtomicBool>,
    ) -> Result<Bytes32, WitnessError> {
        let (leaves, roots, macs) =
            export_chunks::<32>(transport, slot_id, LeafExportKind::Vrf { chunk_idx }, cancel)?;
        let mut tree = VrfTreeFile::build(*gvr, chunk_idx, &leaves);
        let req = FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Vrf {
                chunk_idx,
                chunk_roots: Box::new(ChunkDigests32(roots)),
                chunk_macs: Box::new(ChunkDigests32(macs)),
            },
        };
        let FinalizeTreeResponse::VrfFinalized { vrf_root, .. } =
            invoke_ta_typed(transport, CMD_FINALIZE_TREE, &req)?.map_err(WitnessError::Ta)?
        else {
            return Err(WitnessError::CorruptFile("unexpected FinalizeTreeResponse".into()));
        };
        if tree.root() != vrf_root {
            return Err(WitnessError::CorruptFile("VRF root mismatch".into()));
        }
        tree.expected_root = vrf_root;
        tree.save_atomic(&self.vrf_path(slot_id, chunk_idx))?;
        self.vrf.write().unwrap_or_else(|e| e.into_inner()).insert((slot_id, chunk_idx), Arc::new(tree));
        Ok(vrf_root)
    }
}

fn read_or_missing(path: &Path, label: impl FnOnce() -> String) -> Result<Vec<u8>, WitnessError> {
    fs::read(path).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            WitnessError::MissingTree(label())
        } else {
            WitnessError::Io(e)
        }
    })
}

fn export_chunks<const N: usize>(
    transport: &dyn TeeTransport,
    slot_id: ValidatorSlotId,
    kind: LeafExportKind,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<[u8; N]>, [[u8; N]; XMSS_CHUNKS_PER_TREE], [Bytes32; XMSS_CHUNKS_PER_TREE]), WitnessError> {
    let mut leaves = vec![[0u8; N]; 1 << XMSS_LAYER_HEIGHT];
    let mut chunk_roots = [[0u8; N]; XMSS_CHUNKS_PER_TREE];
    let mut chunk_macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    for c in 0..XMSS_CHUNKS_PER_TREE {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(WitnessError::Cancelled);
        }
        let req = ExportLeavesRequest {
            slot_id,
            kind,
            start: (c as u32) * XMSS_LEAVES_PER_CHUNK,
            count: XMSS_LEAVES_PER_CHUNK,
        };
        let resp: ExportLeavesResponse =
            invoke_ta_typed(transport, CMD_EXPORT_PUBLIC_LEAVES, &req)?.map_err(WitnessError::Ta)?;
        if usize::from(resp.leaf_size) != N || resp.leaves_bytes.len() != (XMSS_LEAVES_PER_CHUNK as usize) * N {
            return Err(WitnessError::CorruptFile("invalid exported leaf size".into()));
        }
        for (i, b) in resp.leaves_bytes.chunks_exact(N).enumerate() {
            leaves[c * (XMSS_LEAVES_PER_CHUNK as usize) + i].copy_from_slice(b);
        }
        let cr = resp
            .chunk_root
            .filter(|r| r.len() == N)
            .ok_or_else(|| WitnessError::CorruptFile("missing chunk_root".into()))?;
        chunk_roots[c].copy_from_slice(&cr);
        chunk_macs[c] = resp.chunk_mac.ok_or_else(|| WitnessError::CorruptFile("missing chunk_mac".into()))?;
    }
    Ok((leaves, chunk_roots, chunk_macs))
}
