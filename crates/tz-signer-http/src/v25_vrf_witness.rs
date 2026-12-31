//! Authenticated `.tzvr5` local witness cache for `b = 32` (`2^32`-slot) `leanVRF` keys.
//!
//! # `.tzvr5` Binary Format (exact `1,004` bytes, little-endian integers)
//!
//! | Offset | Size | Field | Description |
//! |---|---|---|---|
//! | `0..4` | `4 B` | `magic` | ASCII `b"TZV5"` |
//! | `4` | `1 B` | `version` | Format version (`1u8`) |
//! | `5..8` | `3 B` | `reserved` | Zero bytes (`[0, 0, 0]`) |
//! | `8..48` | `40 B` | `vrf_root` | Validator `leanVRF` 40-byte Merkle root |
//! | `48..52` | `4 B` | `subtree_index` | `u32` LE (`slot >> 10`, strictly `< 2^22`) |
//! | `52..92` | `40 B` | `level10_root` | Height-10 VRF subtree root covering `1,024` slots |
//! | `92..972` | `880 B` | `upper_path` | 22 sibling digests (`[[u8; 40]; 22]`, levels `10..32`) |
//! | `972..1004` | `32 B` | `sha256` | `SHA-256(bytes[0..972])` verified in constant time |
//!
//! Every load verifies exact length, header metadata, SHA-256 checksum, `vrf_root` binding,
//! subtree index binding, and the upward `vrf_node` Merkle fold (`levels 10..32`) against
//! `vrf_root` BEFORE any `CMD_REVEAL_VRF_V25` SMC is sent. Corrupt entries are evicted from RAM
//! and unlinked from disk immediately with zero SMCs.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::crypto::lean_vrf::vrf_node;
use tz_signer_wire::pq_v25_vrf::{V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN};

use crate::witness_file::{write_atomic, WitnessError};

pub const TZVR5_MAGIC: [u8; 4] = *b"TZV5";
pub const TZVR5_VERSION: u8 = 1;
pub const TZVR5_SUBTREE_SHIFT: u32 = 10;
pub const TZVR5_MAX_SUBTREE_INDEX: u32 = 1 << 22;
pub const TZVR5_BODY_LEN: usize =
    4 + 1 + 3 + V25_VRF_ROOT_LEN + 4 + V25_VRF_ROOT_LEN + V25_VRF_UPPER_PATH_LEN * V25_VRF_ROOT_LEN;
pub const TZVR5_FILE_LEN: usize = TZVR5_BODY_LEN + 32;

/// Folds a height-10 VRF subtree root upward through its 22-node `upper_path` (levels `10..32`).
pub fn fold_vrf_upper_path(
    slot: u64,
    level10_root: [u8; V25_VRF_ROOT_LEN],
    upper_path: &[[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN],
) -> [u8; V25_VRF_ROOT_LEN] {
    let mut node = level10_root;
    let mut idx = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
    for &sib in upper_path {
        node = if idx & 1 == 0 {
            vrf_node(&node, &sib)
        } else {
            vrf_node(&sib, &node)
        };
        idx >>= 1;
    }
    node
}

/// Verifies the upward `vrf_node` fold of `(level10_root, upper_path)` for `slot` against `vrf_root`.
pub fn verify_vrf_upper_path_fold(
    vrf_root: &[u8; V25_VRF_ROOT_LEN],
    slot: u64,
    level10_root: [u8; V25_VRF_ROOT_LEN],
    upper_path: &[[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN],
) -> Result<(), WitnessError> {
    if slot >= (1u64 << 32) {
        return Err(WitnessError::CorruptFile("tzvr5 slot out of 2^32 range".into()));
    }
    let computed = fold_vrf_upper_path(slot, level10_root, upper_path);
    if !bool::from(computed.ct_eq(vrf_root)) {
        return Err(WitnessError::CorruptFile(
            "tzvr5 upward VRF Merkle fold does not match vrf_root".into(),
        ));
    }
    Ok(())
}

/// Authenticated `1,004`-byte `.tzvr5` witness covering one `2^10`-slot VRF subtree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tzvr5WitnessFile {
    pub vrf_root: [u8; V25_VRF_ROOT_LEN],
    pub subtree_index: u32,
    pub level10_root: [u8; V25_VRF_ROOT_LEN],
    pub upper_path: [[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN],
}

impl Tzvr5WitnessFile {
    pub fn new(
        vrf_root: [u8; V25_VRF_ROOT_LEN],
        slot: u64,
        level10_root: [u8; V25_VRF_ROOT_LEN],
        upper_path: [[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN],
    ) -> Result<Self, WitnessError> {
        verify_vrf_upper_path_fold(&vrf_root, slot, level10_root, &upper_path)?;
        Ok(Self {
            vrf_root,
            subtree_index: (slot >> TZVR5_SUBTREE_SHIFT) as u32,
            level10_root,
            upper_path,
        })
    }

    pub fn verify_for(
        &self,
        expected_vrf_root: &[u8; V25_VRF_ROOT_LEN],
        slot: u64,
    ) -> Result<(), WitnessError> {
        if slot >= (1u64 << 32) {
            return Err(WitnessError::CorruptFile("tzvr5 slot out of 2^32 range".into()));
        }
        if !bool::from(self.vrf_root.ct_eq(expected_vrf_root)) {
            return Err(WitnessError::CorruptFile("tzvr5 vrf_root mismatch".into()));
        }
        let expected_subtree = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
        if self.subtree_index != expected_subtree || self.subtree_index >= TZVR5_MAX_SUBTREE_INDEX {
            return Err(WitnessError::CorruptFile("tzvr5 subtree_index mismatch".into()));
        }
        verify_vrf_upper_path_fold(expected_vrf_root, slot, self.level10_root, &self.upper_path)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TZVR5_FILE_LEN);
        out.extend_from_slice(&TZVR5_MAGIC);
        out.push(TZVR5_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.vrf_root);
        out.extend_from_slice(&self.subtree_index.to_le_bytes());
        out.extend_from_slice(&self.level10_root);
        for node in &self.upper_path {
            out.extend_from_slice(node);
        }
        let digest: [u8; 32] = Sha256::digest(&out).into();
        out.extend_from_slice(&digest);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WitnessError> {
        if bytes.len() != TZVR5_FILE_LEN {
            return Err(WitnessError::CorruptFile(format!(
                "invalid tzvr5 length: expected {TZVR5_FILE_LEN}, got {}",
                bytes.len()
            )));
        }
        if bytes[0..4] != TZVR5_MAGIC || bytes[4] != TZVR5_VERSION || bytes[5..8] != [0u8; 3] {
            return Err(WitnessError::CorruptFile("invalid tzvr5 magic/version header".into()));
        }
        let calc_sha: [u8; 32] = Sha256::digest(&bytes[..TZVR5_BODY_LEN]).into();
        if !bool::from(calc_sha.ct_eq(&bytes[TZVR5_BODY_LEN..TZVR5_FILE_LEN])) {
            return Err(WitnessError::CorruptFile("tzvr5 SHA-256 checksum mismatch".into()));
        }
        let mut vrf_root = [0u8; V25_VRF_ROOT_LEN];
        vrf_root.copy_from_slice(&bytes[8..48]);
        let subtree_index = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        if subtree_index >= TZVR5_MAX_SUBTREE_INDEX {
            return Err(WitnessError::CorruptFile("tzvr5 subtree_index out of range".into()));
        }
        let mut level10_root = [0u8; V25_VRF_ROOT_LEN];
        level10_root.copy_from_slice(&bytes[52..92]);
        let mut upper_path = [[0u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN];
        for (i, slot) in upper_path.iter_mut().enumerate() {
            let off = 92 + i * V25_VRF_ROOT_LEN;
            slot.copy_from_slice(&bytes[off..off + V25_VRF_ROOT_LEN]);
        }
        Ok(Self { vrf_root, subtree_index, level10_root, upper_path })
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> {
        write_atomic(path, &self.to_bytes())
    }
}

/// Host-side two-level sharded `.tzvr5` witness cache with SHA-256 + upward fold verification.
pub struct V25VrfWitnessCache {
    cache_dir: PathBuf,
    entries: RwLock<HashMap<([u8; V25_VRF_ROOT_LEN], u32), Arc<Tzvr5WitnessFile>>>,
    known_b32_roots: RwLock<HashSet<[u8; V25_VRF_ROOT_LEN]>>,
    pub mem_hits: AtomicU64,
    pub disk_cold_loads: AtomicU64,
    pub evictions: AtomicU64,
}

impl V25VrfWitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        let dir = cache_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            cache_dir: dir,
            entries: RwLock::new(HashMap::new()),
            known_b32_roots: RwLock::new(HashSet::new()),
            mem_hits: AtomicU64::new(0),
            disk_cold_loads: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    /// Two-level sharded path: `<cache_dir>/<vrf_root_hex>/<b0:02x>/<b1:02x>/<subtree:07>.tzvr5`.
    pub fn sharded_file_path(&self, vrf_root: &[u8; V25_VRF_ROOT_LEN], slot: u64) -> PathBuf {
        let subtree = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
        let b0 = (subtree >> 14) & 0xff;
        let b1 = (subtree >> 6) & 0xff;
        self.cache_dir
            .join(hex::encode(vrf_root))
            .join(format!("{b0:02x}"))
            .join(format!("{b1:02x}"))
            .join(format!("{subtree:07}.tzvr5"))
    }

    pub fn store(&self, file: Tzvr5WitnessFile) -> Result<PathBuf, WitnessError> {
        let first_slot = u64::from(file.subtree_index) << TZVR5_SUBTREE_SHIFT;
        file.verify_for(&file.vrf_root, first_slot)?;
        let path = self.sharded_file_path(&file.vrf_root, first_slot);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        file.save_atomic(&path)?;
        let key = (file.vrf_root, file.subtree_index);
        self.known_b32_roots.write().unwrap_or_else(|e| e.into_inner()).insert(file.vrf_root);
        self.entries.write().unwrap_or_else(|e| e.into_inner()).insert(key, Arc::new(file));
        Ok(path)
    }

    pub fn evict(&self, vrf_root: &[u8; V25_VRF_ROOT_LEN], slot: u64) {
        let subtree = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
        self.entries.write().unwrap_or_else(|e| e.into_inner()).remove(&(*vrf_root, subtree));
        let _ = fs::remove_file(self.sharded_file_path(vrf_root, slot));
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn has_entry_or_known_b32(&self, vrf_root: &[u8; V25_VRF_ROOT_LEN], slot: u64) -> bool {
        let subtree = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
        if self.entries.read().unwrap_or_else(|e| e.into_inner()).contains_key(&(*vrf_root, subtree)) {
            return true;
        }
        if self.known_b32_roots.read().unwrap_or_else(|e| e.into_inner()).contains(vrf_root) {
            return true;
        }
        self.sharded_file_path(vrf_root, slot).exists()
    }

    pub fn load_verified_upper_path(
        &self,
        vrf_root: &[u8; V25_VRF_ROOT_LEN],
        slot: u64,
    ) -> Result<Vec<[u8; V25_VRF_ROOT_LEN]>, WitnessError> {
        let subtree = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
        let key = (*vrf_root, subtree);
        if let Some(cached) = self.entries.read().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
            match cached.verify_for(vrf_root, slot) {
                Ok(()) => {
                    self.mem_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(cached.upper_path.to_vec());
                }
                Err(e) => {
                    self.evict(vrf_root, slot);
                    return Err(e);
                }
            }
        }
        let path = self.sharded_file_path(vrf_root, slot);
        let bytes = fs::read(&path).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                WitnessError::MissingTree(format!("missing .tzvr5 witness for subtree {subtree} (slot {slot})"))
            } else {
                WitnessError::Io(e)
            }
        })?;
        let parsed = match Tzvr5WitnessFile::from_bytes(&bytes).and_then(|f| {
            f.verify_for(vrf_root, slot)?;
            Ok(f)
        }) {
            Ok(f) => f,
            Err(e) => {
                self.evict(vrf_root, slot);
                return Err(e);
            }
        };
        let upper = parsed.upper_path.to_vec();
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.known_b32_roots.write().unwrap_or_else(|e| e.into_inner()).insert(*vrf_root);
        self.entries.write().unwrap_or_else(|e| e.into_inner()).insert(key, Arc::new(parsed));
        Ok(upper)
    }
}
