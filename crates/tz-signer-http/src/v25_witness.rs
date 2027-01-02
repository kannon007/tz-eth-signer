//! Authenticated `.tzw5` (`544 B`, `leanXMSS` v0.25) and `.tzvr5` (`1,004 B`, `leanVRF`)
//! witness specifications and compatibility wrappers over [`AuthenticatedSubtreeCache`].

use std::ops::Deref;
use std::path::PathBuf;

use subtle::ConstantTimeEq;
use tz_signer_core::crypto::lean_vrf::vrf_node;
use tz_signer_wire::pq_v25::{
    LeanXmssV25PublicKey, V25_PUBLIC_KEY_LEN, V25_PUBLIC_PARAM_LEN, V25_ROOT_LEN,
    V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_vrf::{V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN};

use crate::pq_witness::{
    AuthenticatedSubtreeCache, SubtreeWitnessFile, SubtreeWitnessSpec, WitnessError,
};

pub const TZW5_MAGIC: [u8; 4] = *b"TZW5";
pub const TZW5_VERSION: u8 = 1;
pub const TZW5_SUBTREE_SHIFT: u32 = 10;
pub const TZW5_MAX_SUBTREE_INDEX: u32 = 1 << 22;
pub const TZW5_BODY_LEN: usize = SubtreeWitnessFile::<XmssV25Spec, V25_ROOT_LEN>::BODY_LEN;
pub const TZW5_FILE_LEN: usize = SubtreeWitnessFile::<XmssV25Spec, V25_ROOT_LEN>::FILE_LEN;

pub const TZVR5_MAGIC: [u8; 4] = *b"TZV5";
pub const TZVR5_VERSION: u8 = 1;
pub const TZVR5_SUBTREE_SHIFT: u32 = 10;
pub const TZVR5_MAX_SUBTREE_INDEX: u32 = 1 << 22;
pub const TZVR5_BODY_LEN: usize = SubtreeWitnessFile::<VrfV25Spec, V25_VRF_ROOT_LEN>::BODY_LEN;
pub const TZVR5_FILE_LEN: usize = SubtreeWitnessFile::<VrfV25Spec, V25_VRF_ROOT_LEN>::FILE_LEN;

const ADRS_TREE_TYPE: u8 = 2;

/// Computes one `lean_xmss_v25` internal Merkle node.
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

/// Folds a height-10 XMSS subtree root upward through its 22-node `upper_path` (levels `10..32`).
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

/// Verifies the upward XMSS Merkle fold of `(level10_root, upper_path)` for `leaf_index` against `pk`.
pub fn verify_v25_upper_path_fold(
    pk: &LeanXmssV25PublicKey,
    leaf_index: u32,
    level10_root: [u8; V25_ROOT_LEN],
    upper_path: &[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
) -> Result<(), WitnessError> {
    let pp = pk.try_public_param().map_err(|_| WitnessError::CorruptFile("invalid v25 public key parameter".into()))?;
    let expected_root = pk.try_root().map_err(|_| WitnessError::CorruptFile("invalid v25 public key root".into()))?;
    let computed = fold_v25_upper_path(&pp, leaf_index, level10_root, upper_path);
    if !bool::from(computed.ct_eq(&expected_root)) {
        return Err(WitnessError::CorruptFile("tzw5 upward Merkle fold does not match validator root".into()));
    }
    Ok(())
}

/// Folds a height-10 VRF subtree root upward through its 22-node `upper_path` (levels `10..32`).
pub fn fold_vrf_upper_path(
    slot: u64,
    level10_root: [u8; V25_VRF_ROOT_LEN],
    upper_path: &[[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN],
) -> [u8; V25_VRF_ROOT_LEN] {
    let mut node = level10_root;
    let mut idx = (slot >> TZVR5_SUBTREE_SHIFT) as u32;
    for &sib in upper_path {
        node = if idx & 1 == 0 { vrf_node(&node, &sib) } else { vrf_node(&sib, &node) };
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
        return Err(WitnessError::CorruptFile("tzvr5 upward VRF Merkle fold does not match vrf_root".into()));
    }
    Ok(())
}

/// Zero-sized specification for `544 B` `.tzw5` (`leanXMSS` v0.25) subtree witness files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmssV25Spec;

impl SubtreeWitnessSpec<V25_ROOT_LEN> for XmssV25Spec {
    const MAGIC: [u8; 4] = TZW5_MAGIC;
    const VERSION: u8 = TZW5_VERSION;
    const EXT: &'static str = "tzw5";
    const LEGACY_FLAT_FALLBACK: bool = true;

    fn verify_fold(
        key: &[u8; 40],
        index: u64,
        level10_root: [u8; V25_ROOT_LEN],
        upper_path: &[[u8; V25_ROOT_LEN]; 22],
    ) -> Result<(), WitnessError> {
        let leaf_index = u32::try_from(index)
            .map_err(|_| WitnessError::CorruptFile("tzw5 leaf_index out of u32 range".into()))?;
        verify_v25_upper_path_fold(&LeanXmssV25PublicKey::from_bytes(*key), leaf_index, level10_root, upper_path)
    }
}

/// Zero-sized specification for `1,004 B` `.tzvr5` (`leanVRF`) subtree witness files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrfV25Spec;

impl SubtreeWitnessSpec<V25_VRF_ROOT_LEN> for VrfV25Spec {
    const MAGIC: [u8; 4] = TZVR5_MAGIC;
    const VERSION: u8 = TZVR5_VERSION;
    const EXT: &'static str = "tzvr5";
    const LEGACY_FLAT_FALLBACK: bool = false;

    fn verify_fold(
        key: &[u8; 40],
        index: u64,
        level10_root: [u8; V25_VRF_ROOT_LEN],
        upper_path: &[[u8; V25_VRF_ROOT_LEN]; 22],
    ) -> Result<(), WitnessError> {
        verify_vrf_upper_path_fold(key, index, level10_root, upper_path)
    }
}

pub type Tzvr5WitnessFile = SubtreeWitnessFile<VrfV25Spec, V25_VRF_ROOT_LEN>;
pub type V25VrfWitnessCache = AuthenticatedSubtreeCache<VrfV25Spec, V25_VRF_ROOT_LEN>;

/// Authenticated `544`-byte `.tzw5` witness covering one `2^10`-leaf XMSS subtree (`1,024` leaves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tzw5WitnessFile(pub SubtreeWitnessFile<XmssV25Spec, V25_ROOT_LEN>);

impl Deref for Tzw5WitnessFile {
    type Target = SubtreeWitnessFile<XmssV25Spec, V25_ROOT_LEN>;
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl Tzw5WitnessFile {
    pub fn new(
        pk: &LeanXmssV25PublicKey,
        leaf_index: u32,
        level10_root: [u8; V25_ROOT_LEN],
        upper_path: [[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
    ) -> Result<Self, WitnessError> {
        let pubkey = pk.try_to_array().map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        SubtreeWitnessFile::new(pubkey, u64::from(leaf_index), level10_root, upper_path).map(Self)
    }

    pub fn verify_for(&self, expected_pk: &LeanXmssV25PublicKey, leaf_index: u32) -> Result<(), WitnessError> {
        let pk_arr = expected_pk.try_to_array().map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        self.0.verify_for(&pk_arr, u64::from(leaf_index))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WitnessError> {
        SubtreeWitnessFile::from_bytes(bytes).map(Self)
    }
}

/// Host-side `.tzw5` witness cache with SHA-256 + upward Merkle fold verification and auto-eviction.
pub struct V25WitnessCache(pub AuthenticatedSubtreeCache<XmssV25Spec, V25_ROOT_LEN>);

impl Deref for V25WitnessCache {
    type Target = AuthenticatedSubtreeCache<XmssV25Spec, V25_ROOT_LEN>;
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl V25WitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        AuthenticatedSubtreeCache::new(cache_dir).map(Self)
    }

    pub fn sharded_file_path(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> PathBuf {
        self.0.sharded_file_path(pubkey, u64::from(leaf_index))
    }

    pub fn legacy_flat_file_path(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> PathBuf {
        self.0.legacy_flat_file_path(pubkey, u64::from(leaf_index))
    }

    pub fn file_path(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> PathBuf {
        self.sharded_file_path(pubkey, leaf_index)
    }

    pub fn store(&self, file: Tzw5WitnessFile) -> Result<PathBuf, WitnessError> {
        self.0.store(file.0)
    }

    pub fn evict(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) {
        self.0.evict(pubkey, u64::from(leaf_index));
    }

    pub fn has_entry_or_known_b32(&self, pubkey: &[u8; V25_PUBLIC_KEY_LEN], leaf_index: u32) -> bool {
        self.0.has_entry_or_known_b32(pubkey, u64::from(leaf_index))
    }

    pub fn load_verified_upper_path(
        &self,
        pk: &LeanXmssV25PublicKey,
        leaf_index: u32,
    ) -> Result<Vec<[u8; V25_ROOT_LEN]>, WitnessError> {
        let pk_arr = pk.try_to_array().map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        self.0.load_verified_upper_path(&pk_arr, u64::from(leaf_index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_witness::WitnessCache;
    use std::fs;
    use std::sync::atomic::Ordering;

    #[test]
    fn unified_cache_xmss_and_vrf_roundtrip_metrics_and_eviction() {
        assert_eq!(TZW5_BODY_LEN, 512);
        assert_eq!(TZW5_FILE_LEN, 544);
        assert_eq!(TZVR5_BODY_LEN, 972);
        assert_eq!(TZVR5_FILE_LEN, 1004);

        let tmp = tempfile::tempdir().unwrap();
        let wc = WitnessCache::new(tmp.path()).unwrap();

        // XMSS (.tzw5): store -> RAM hit -> cold load -> legacy fallback -> corrupt eviction.
        let pp = [0x17u8; 20];
        let l10_x = [0x29u8; 20];
        let upper_x = [[0x33u8; 20]; V25_UPPER_PATH_LEN];
        let leaf = (5u32 << 10) + 12;
        let root_x = fold_v25_upper_path(&pp, leaf, l10_x, &upper_x);
        let mut pk_bytes = [0u8; 40];
        pk_bytes[..20].copy_from_slice(&pp);
        pk_bytes[20..].copy_from_slice(&root_x);
        let pk = LeanXmssV25PublicKey::from_bytes(pk_bytes);
        let x_file = Tzw5WitnessFile::new(&pk, leaf, l10_x, upper_x).unwrap();
        assert_eq!(x_file.to_bytes().len(), TZW5_FILE_LEN);
        assert_eq!(Tzw5WitnessFile::from_bytes(&x_file.to_bytes()).unwrap(), x_file);
        let x_path = wc.v25().store(x_file.clone()).unwrap();
        assert_eq!(wc.v25().load_verified_upper_path(&pk, leaf).unwrap().as_slice(), &upper_x);
        assert_eq!(wc.v25().mem_hits.load(Ordering::Relaxed), 1);

        // VRF (.tzvr5): store -> RAM hit -> fresh cache cold load -> no legacy fallback -> corrupt eviction.
        let l10_v = [0x44u8; 40];
        let upper_v = [[0x55u8; 40]; V25_VRF_UPPER_PATH_LEN];
        let slot = (3u64 << 10) + 9;
        let vrf_root = fold_vrf_upper_path(slot, l10_v, &upper_v);
        let v_file = Tzvr5WitnessFile::new(vrf_root, slot, l10_v, upper_v).unwrap();
        assert_eq!(v_file.to_bytes().len(), TZVR5_FILE_LEN);
        assert_eq!(Tzvr5WitnessFile::from_bytes(&v_file.to_bytes()).unwrap(), v_file);
        assert!(Tzvr5WitnessFile::new(vrf_root, 1u64 << 32, l10_v, upper_v).is_err());
        let v_path = wc.v25_vrf().store(v_file.clone()).unwrap();
        assert_eq!(wc.v25_vrf().load_verified_upper_path(&vrf_root, slot).unwrap().as_slice(), &upper_v);
        assert_eq!(wc.v25_vrf().mem_hits.load(Ordering::Relaxed), 1);
        assert_eq!(wc.mem_hits(), 2);

        // Cold loads from a new WitnessCache instance over the same directory.
        let wc2 = WitnessCache::new(tmp.path()).unwrap();
        assert_eq!(wc2.v25().load_verified_upper_path(&pk, leaf).unwrap().as_slice(), &upper_x);
        assert_eq!(wc2.v25_vrf().load_verified_upper_path(&vrf_root, slot).unwrap().as_slice(), &upper_v);
        assert_eq!(wc2.disk_cold_loads(), 2);
        assert_eq!(wc2.mem_hits(), 0);

        // Legacy flat fallback disabled for VRF.
        fs::remove_file(&v_path).unwrap();
        let v_legacy = wc2.v25_vrf().legacy_flat_file_path(&vrf_root, slot);
        fs::write(&v_legacy, v_file.to_bytes()).unwrap();
        let wc3 = WitnessCache::new(tmp.path()).unwrap();
        assert!(matches!(wc3.v25_vrf().load_verified_upper_path(&vrf_root, slot), Err(WitnessError::MissingTree(_))));

        // Corrupt .tzw5 is auto-evicted from disk.
        let mut bad = x_file.to_bytes();
        bad[100] ^= 0xFF;
        fs::write(&x_path, bad).unwrap();
        assert!(wc3.v25().load_verified_upper_path(&pk, leaf).is_err());
        assert!(!x_path.exists());
        assert_eq!(wc3.v25().evictions.load(Ordering::Relaxed), 1);
    }
}
