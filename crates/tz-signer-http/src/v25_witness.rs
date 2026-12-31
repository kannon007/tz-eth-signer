//! Authenticated `.tzw5` local witness cache for `b = 32` (`2^32`-leaf) `leanXMSS` v0.25 keys.
//!
//! # `.tzw5` Binary Format (exact `544` bytes, little-endian integers)
//!
//! | Offset | Size | Field | Description |
//! |---|---|---|---|
//! | `0..4` | `4 B` | `magic` | ASCII `b"TZW5"` |
//! | `4` | `1 B` | `version` | Format version (`1u8`) |
//! | `5..8` | `3 B` | `reserved` | Zero bytes (`[0, 0, 0]`) |
//! | `8..48` | `40 B` | `pubkey` | Validator `LeanXmssV25PublicKey` (`P[20] \|\| root[20]`) |
//! | `48..52` | `4 B` | `subtree_index` | `u32` LE (`leaf_index >> 10`, strictly `< 2^22`) |
//! | `52..72` | `20 B` | `level10_root` | Height-10 subtree root covering `1,024` leaves |
//! | `72..512` | `440 B` | `upper_path` | 22 sibling digests (`[[u8; 20]; 22]`, levels `10..32`) |
//! | `512..544` | `32 B` | `sha256` | `SHA-256(bytes[0..512])` verified in constant time |
//!
//! Every load verifies exact length, header metadata, SHA-256 checksum, validator pubkey binding,
//! subtree index binding, and the upward Merkle fold (`levels 10..32`) against `pubkey.root()`
//! BEFORE any `CMD_SIGN_V25` SMC is sent. Corrupt entries are immediately evicted from RAM and
//! unlinked from disk so zero SMCs and zero DPA strikes occur.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{
    LeanXmssV25PublicKey, V25_PUBLIC_KEY_LEN, V25_PUBLIC_PARAM_LEN, V25_ROOT_LEN,
    V25_UPPER_PATH_LEN,
};

use crate::pq_witness::{write_atomic, WitnessError};

pub const TZW5_MAGIC: [u8; 4] = *b"TZW5";
pub const TZW5_VERSION: u8 = 1;
pub const TZW5_SUBTREE_SHIFT: u32 = 10;
pub const TZW5_MAX_SUBTREE_INDEX: u32 = 1 << 22;
pub const TZW5_BODY_LEN: usize =
    4 + 1 + 3 + V25_PUBLIC_KEY_LEN + 4 + V25_ROOT_LEN + V25_UPPER_PATH_LEN * V25_ROOT_LEN;
pub const TZW5_FILE_LEN: usize = TZW5_BODY_LEN + 32;

const ADRS_TREE_TYPE: u8 = 2;

/// Computes one `lean_xmss_v25` internal Merkle node:
/// `Truncate_20(Keccak256(P(20) || ADRSc(layer=0, tree=0, TREE, kp=0, level, idx)(22) || L(20) || R(20)))`.
pub fn v25_merkle_node(
    pp: &[u8; V25_PUBLIC_PARAM_LEN],
    level: usize,
    idx: u32,
    children: &[[u8; V25_ROOT_LEN]; 2],
) -> [u8; V25_ROOT_LEN] {
    let mut buf = [0u8; V25_PUBLIC_PARAM_LEN + 22 + 2 * V25_ROOT_LEN];
    buf[..20].copy_from_slice(pp);
    buf[29] = ADRS_TREE_TYPE;
    buf[34..38].copy_from_slice(&(level as u32).to_be_bytes());
    buf[38..42].copy_from_slice(&idx.to_be_bytes());
    buf[42..62].copy_from_slice(&children[0]);
    buf[62..82].copy_from_slice(&children[1]);
    let digest = tz_signer_core::crypto::keccak_sponge::hash(&buf);
    let mut out = [0u8; V25_ROOT_LEN];
    out.copy_from_slice(&digest[..V25_ROOT_LEN]);
    out
}

/// Folds a height-10 subtree root upward through its 22-node `upper_path` (levels `10..32`)
/// using canonical `lean_xmss_v25` global node coordinates.
pub fn fold_v25_upper_path(
    pp: &[u8; V25_PUBLIC_PARAM_LEN],
    leaf_index: u32,
    level10_root: [u8; V25_ROOT_LEN],
    upper_path: &[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
) -> [u8; V25_ROOT_LEN] {
    let mut node = level10_root;
    let mut idx = leaf_index >> TZW5_SUBTREE_SHIFT;
    for (k, &sib) in upper_path.iter().enumerate() {
        let level = (TZW5_SUBTREE_SHIFT as usize) + 1 + k;
        let children = if idx & 1 == 0 { [node, sib] } else { [sib, node] };
        idx >>= 1;
        node = v25_merkle_node(pp, level, idx, &children);
    }
    node
}

/// Verifies the upward Merkle fold of `(level10_root, upper_path)` for `leaf_index` against
/// `pk = P || root` in constant time without touching any secret material.
pub fn verify_v25_upper_path_fold(
    pk: &LeanXmssV25PublicKey,
    leaf_index: u32,
    level10_root: [u8; V25_ROOT_LEN],
    upper_path: &[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
) -> Result<(), WitnessError> {
    let pp = pk
        .try_public_param()
        .map_err(|_| WitnessError::CorruptFile("invalid v25 public key parameter".into()))?;
    let expected_root = pk
        .try_root()
        .map_err(|_| WitnessError::CorruptFile("invalid v25 public key root".into()))?;
    let computed = fold_v25_upper_path(&pp, leaf_index, level10_root, upper_path);
    if !bool::from(computed.ct_eq(&expected_root)) {
        return Err(WitnessError::CorruptFile(
            "tzw5 upward Merkle fold does not match validator root".into(),
        ));
    }
    Ok(())
}

/// Authenticated `544`-byte `.tzw5` witness record covering one `2^10`-leaf subtree (`1,024` leaves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tzw5WitnessFile {
    pub pubkey: [u8; V25_PUBLIC_KEY_LEN],
    pub subtree_index: u32,
    pub level10_root: [u8; V25_ROOT_LEN],
    pub upper_path: [[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
}

impl Tzw5WitnessFile {
    /// Constructs a `.tzw5` witness record after verifying its upward Merkle fold against `pk`.
    pub fn new(
        pk: &LeanXmssV25PublicKey,
        leaf_index: u32,
        level10_root: [u8; V25_ROOT_LEN],
        upper_path: [[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
    ) -> Result<Self, WitnessError> {
        verify_v25_upper_path_fold(pk, leaf_index, level10_root, &upper_path)?;
        let pubkey = pk
            .try_to_array()
            .map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        Ok(Self {
            pubkey,
            subtree_index: leaf_index >> TZW5_SUBTREE_SHIFT,
            level10_root,
            upper_path,
        })
    }

    pub fn verify_for(
        &self,
        expected_pk: &LeanXmssV25PublicKey,
        leaf_index: u32,
    ) -> Result<(), WitnessError> {
        let pk_arr = expected_pk
            .try_to_array()
            .map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        if !bool::from(self.pubkey.ct_eq(&pk_arr)) {
            return Err(WitnessError::CorruptFile("tzw5 pubkey mismatch".into()));
        }
        let expected_subtree = leaf_index >> TZW5_SUBTREE_SHIFT;
        if self.subtree_index != expected_subtree || self.subtree_index >= TZW5_MAX_SUBTREE_INDEX {
            return Err(WitnessError::CorruptFile("tzw5 subtree_index mismatch".into()));
        }
        verify_v25_upper_path_fold(expected_pk, leaf_index, self.level10_root, &self.upper_path)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TZW5_FILE_LEN);
        out.extend_from_slice(&TZW5_MAGIC);
        out.push(TZW5_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.pubkey);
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
        if bytes.len() != TZW5_FILE_LEN {
            return Err(WitnessError::CorruptFile(format!(
                "invalid tzw5 length: expected {TZW5_FILE_LEN}, got {}",
                bytes.len()
            )));
        }
        if bytes[0..4] != TZW5_MAGIC || bytes[4] != TZW5_VERSION || bytes[5..8] != [0u8; 3] {
            return Err(WitnessError::CorruptFile("invalid tzw5 magic/version header".into()));
        }
        let body = &bytes[..TZW5_BODY_LEN];
        let stored_sha = &bytes[TZW5_BODY_LEN..TZW5_FILE_LEN];
        let calc_sha: [u8; 32] = Sha256::digest(body).into();
        if !bool::from(calc_sha.ct_eq(stored_sha)) {
            return Err(WitnessError::CorruptFile("tzw5 SHA-256 checksum mismatch".into()));
        }
        let mut pubkey = [0u8; V25_PUBLIC_KEY_LEN];
        pubkey.copy_from_slice(&bytes[8..48]);
        let subtree_index = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        if subtree_index >= TZW5_MAX_SUBTREE_INDEX {
            return Err(WitnessError::CorruptFile("tzw5 subtree_index out of range".into()));
        }
        let mut level10_root = [0u8; V25_ROOT_LEN];
        level10_root.copy_from_slice(&bytes[52..72]);
        let mut upper_path = [[0u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN];
        for (i, slot) in upper_path.iter_mut().enumerate() {
            let off = 72 + i * V25_ROOT_LEN;
            slot.copy_from_slice(&bytes[off..off + V25_ROOT_LEN]);
        }
        Ok(Self { pubkey, subtree_index, level10_root, upper_path })
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> {
        write_atomic(path, &self.to_bytes())
    }
}

/// Host-side `.tzw5` witness cache with SHA-256 + upward Merkle fold verification and auto-eviction.
pub struct V25WitnessCache {
    cache_dir: PathBuf,
    entries: RwLock<HashMap<([u8; V25_PUBLIC_KEY_LEN], u32), Arc<Tzw5WitnessFile>>>,
    known_b32_pubkeys: RwLock<HashSet<[u8; V25_PUBLIC_KEY_LEN]>>,
    pub mem_hits: AtomicU64,
    pub disk_cold_loads: AtomicU64,
    pub evictions: AtomicU64,
}

impl V25WitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        let dir = cache_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            cache_dir: dir,
            entries: RwLock::new(HashMap::new()),
            known_b32_pubkeys: RwLock::new(HashSet::new()),
            mem_hits: AtomicU64::new(0),
            disk_cold_loads: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Canonical two-level sharded `.tzw5` path:
    /// `<cache_dir>/<pk_hex>/<b0:02x>/<b1:02x>/<subtree:07>.tzw5`
    /// where `b0 = (subtree >> 14) & 0xff`, `b1 = (subtree >> 6) & 0xff`.
    pub fn sharded_file_path(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> PathBuf {
        let subtree = leaf_index >> TZW5_SUBTREE_SHIFT;
        let b0 = (subtree >> 14) & 0xff;
        let b1 = (subtree >> 6) & 0xff;
        self.cache_dir
            .join(hex::encode(pubkey))
            .join(format!("{b0:02x}"))
            .join(format!("{b1:02x}"))
            .join(format!("{subtree:07}.tzw5"))
    }

    /// Legacy flat `.tzw5` path (`<cache_dir>/<pk_hex>_<subtree:07>.tzw5`), supported read-only
    /// as a fallback and cleaned on eviction.
    pub fn legacy_flat_file_path(
        &self,
        pubkey: &[u8; V25_PUBLIC_KEY_LEN],
        leaf_index: u32,
    ) -> PathBuf {
        let subtree = leaf_index >> TZW5_SUBTREE_SHIFT;
        self.cache_dir
            .join(format!("{}_{subtree:07}.tzw5", hex::encode(pubkey)))
    }

    pub fn file_path(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> PathBuf {
        self.sharded_file_path(pubkey, leaf_index)
    }

    /// Stores a verified `.tzw5` file atomically on disk (two-level sharded path) and caches it in RAM.
    pub fn store(&self, file: Tzw5WitnessFile) -> Result<PathBuf, WitnessError> {
        let pk = LeanXmssV25PublicKey::from_bytes(file.pubkey);
        let first_leaf = file.subtree_index << TZW5_SUBTREE_SHIFT;
        file.verify_for(&pk, first_leaf)?;
        let path = self.sharded_file_path(&file.pubkey, first_leaf);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        file.save_atomic(&path)?;
        let key = (file.pubkey, file.subtree_index);
        self.known_b32_pubkeys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(file.pubkey);
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, Arc::new(file));
        Ok(path)
    }

    /// Evicts `(pubkey, subtree)` from RAM and unlinks both sharded and legacy flat `.tzw5` files.
    pub fn evict(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) {
        let subtree = leaf_index >> TZW5_SUBTREE_SHIFT;
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(*pubkey, subtree));
        let _ = fs::remove_file(self.sharded_file_path(pubkey, leaf_index));
        let _ = fs::remove_file(self.legacy_flat_file_path(pubkey, leaf_index));
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns `true` if `pubkey` is known to this cache as a `b = 32` validator (RAM or sharded dir on disk).
    pub fn has_known_b32(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN]) -> bool {
        if self.known_b32_pubkeys.read().unwrap_or_else(|e| e.into_inner()).contains(pubkey) {
            return true;
        }
        self.cache_dir.join(hex::encode(pubkey)).is_dir()
    }

    /// Returns `true` if a `.tzw5` cache entry exists in RAM or on disk for `(pubkey, leaf_index)`,
    /// or if `pubkey` is already registered in this cache as a `b = 32` validator.
    pub fn has_entry_or_known_b32(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> bool {
        let subtree = leaf_index >> TZW5_SUBTREE_SHIFT;
        if self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(*pubkey, subtree))
        {
            return true;
        }
        if self
            .known_b32_pubkeys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(pubkey)
        {
            return true;
        }
        self.sharded_file_path(pubkey, leaf_index).exists()
            || self.legacy_flat_file_path(pubkey, leaf_index).exists()
    }

    /// Loads, verifies SHA-256 + upward Merkle fold, and returns the 22-node `upper_path` for
    /// `(pk, leaf_index)`. Prefers canonical two-level sharded path and falls back read-only
    /// to legacy flat path. Evicts and unlinks corrupt entries immediately with zero SMC calls.
    pub fn load_verified_upper_path(
        &self,
        pk: &LeanXmssV25PublicKey,
        leaf_index: u32,
    ) -> Result<Vec<[u8; V25_ROOT_LEN]>, WitnessError> {
        let pk_arr = pk
            .try_to_array()
            .map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        let subtree = leaf_index >> TZW5_SUBTREE_SHIFT;
        let key = (pk_arr, subtree);

        if let Some(cached) = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            match cached.verify_for(pk, leaf_index) {
                Ok(()) => {
                    self.mem_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(cached.upper_path.to_vec());
                }
                Err(e) => {
                    self.evict(&pk_arr, leaf_index);
                    return Err(e);
                }
            }
        }

        let sharded = self.sharded_file_path(&pk_arr, leaf_index);
        let bytes = match fs::read(&sharded) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let legacy = self.legacy_flat_file_path(&pk_arr, leaf_index);
                fs::read(&legacy).map_err(|e2| {
                    if e2.kind() == ErrorKind::NotFound {
                        WitnessError::MissingTree(format!(
                            "missing .tzw5 witness for subtree {subtree} (leaf {leaf_index})"
                        ))
                    } else {
                        WitnessError::Io(e2)
                    }
                })?
            }
            Err(e) => return Err(WitnessError::Io(e)),
        };

        let parsed = match Tzw5WitnessFile::from_bytes(&bytes)
            .and_then(|f| {
                f.verify_for(pk, leaf_index)?;
                Ok(f)
            }) {
            Ok(f) => f,
            Err(e) => {
                self.evict(&pk_arr, leaf_index);
                return Err(e);
            }
        };

        let upper_path = parsed.upper_path.to_vec();
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.known_b32_pubkeys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pk_arr);
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, Arc::new(parsed));
        Ok(upper_path)
    }
}
