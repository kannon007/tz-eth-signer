//! Authenticated `.tzw5` (`544 B`, `leanXMSS` v0.25) and `.tzvr5` (`1,004 B`, `leanVRF`)
//! witness specs and wrappers over [`AuthenticatedSubtreeCache`].

use std::ops::Deref;
use std::path::PathBuf;

use subtle::ConstantTimeEq;
use tz_signer_core::crypto::lean_vrf::vrf_node;
use tz_signer_wire::pq_v25::{
    LeanXmssV25PublicKey, V25_PUBLIC_KEY_LEN, V25_PUBLIC_PARAM_LEN, V25_ROOT_LEN, V25_UPPER_PATH_LEN,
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

pub fn fold_v25_upper_path(
    pp: &[u8; V25_PUBLIC_PARAM_LEN],
    leaf_index: u32,
    level10_root: [u8; V25_ROOT_LEN],
    upper_path: &[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
) -> [u8; V25_ROOT_LEN] {
    let mut node = level10_root;
    let mut idx = leaf_index >> TZW5_SUBTREE_SHIFT;
    for (k, &sib) in upper_path.iter().enumerate() {
        let children = if idx & 1 == 0 { [node, sib] } else { [sib, node] };
        idx >>= 1;
        node = v25_merkle_node(pp, (TZW5_SUBTREE_SHIFT as usize) + 1 + k, idx, &children);
    }
    node
}

pub fn verify_v25_upper_path_fold(
    pk: &LeanXmssV25PublicKey,
    leaf_index: u32,
    level10_root: [u8; V25_ROOT_LEN],
    upper_path: &[[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN],
) -> Result<(), WitnessError> {
    let pp = pk.try_public_param().map_err(|_| WitnessError::CorruptFile("invalid v25 public key parameter".into()))?;
    let expected_root = pk.try_root().map_err(|_| WitnessError::CorruptFile("invalid v25 public key root".into()))?;
    if !bool::from(fold_v25_upper_path(&pp, leaf_index, level10_root, upper_path).ct_eq(&expected_root)) {
        return Err(WitnessError::CorruptFile("tzw5 upward Merkle fold does not match validator root".into()));
    }
    Ok(())
}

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

pub fn verify_vrf_upper_path_fold(
    vrf_root: &[u8; V25_VRF_ROOT_LEN],
    slot: u64,
    level10_root: [u8; V25_VRF_ROOT_LEN],
    upper_path: &[[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN],
) -> Result<(), WitnessError> {
    if slot >= (1u64 << 32) {
        return Err(WitnessError::CorruptFile("tzvr5 slot out of 2^32 range".into()));
    }
    if !bool::from(fold_vrf_upper_path(slot, level10_root, upper_path).ct_eq(vrf_root)) {
        return Err(WitnessError::CorruptFile("tzvr5 upward VRF Merkle fold does not match vrf_root".into()));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmssV25Spec;
impl SubtreeWitnessSpec<V25_ROOT_LEN> for XmssV25Spec {
    const MAGIC: [u8; 4] = TZW5_MAGIC;
    const VERSION: u8 = TZW5_VERSION;
    const EXT: &'static str = "tzw5";
    const LEGACY_FLAT_FALLBACK: bool = true;
    fn verify_fold(key: &[u8; 40], index: u64, l10: [u8; V25_ROOT_LEN], up: &[[u8; V25_ROOT_LEN]; 22]) -> Result<(), WitnessError> {
        let leaf = u32::try_from(index).map_err(|_| WitnessError::CorruptFile("tzw5 leaf_index out of u32 range".into()))?;
        verify_v25_upper_path_fold(&LeanXmssV25PublicKey::from_bytes(*key), leaf, l10, up)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrfV25Spec;
impl SubtreeWitnessSpec<V25_VRF_ROOT_LEN> for VrfV25Spec {
    const MAGIC: [u8; 4] = TZVR5_MAGIC;
    const VERSION: u8 = TZVR5_VERSION;
    const EXT: &'static str = "tzvr5";
    const LEGACY_FLAT_FALLBACK: bool = false;
    fn verify_fold(key: &[u8; 40], index: u64, l10: [u8; V25_VRF_ROOT_LEN], up: &[[u8; V25_VRF_ROOT_LEN]; 22]) -> Result<(), WitnessError> {
        verify_vrf_upper_path_fold(key, index, l10, up)
    }
}

pub type Tzvr5WitnessFile = SubtreeWitnessFile<VrfV25Spec, V25_VRF_ROOT_LEN>;
pub type V25VrfWitnessCache = AuthenticatedSubtreeCache<VrfV25Spec, V25_VRF_ROOT_LEN>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tzw5WitnessFile(pub SubtreeWitnessFile<XmssV25Spec, V25_ROOT_LEN>);
impl Deref for Tzw5WitnessFile {
    type Target = SubtreeWitnessFile<XmssV25Spec, V25_ROOT_LEN>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl Tzw5WitnessFile {
    pub fn new(pk: &LeanXmssV25PublicKey, leaf: u32, l10: [u8; V25_ROOT_LEN], up: [[u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN]) -> Result<Self, WitnessError> {
        let key = pk.try_to_array().map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        SubtreeWitnessFile::new(key, u64::from(leaf), l10, up).map(Self)
    }
    pub fn verify_for(&self, pk: &LeanXmssV25PublicKey, leaf: u32) -> Result<(), WitnessError> {
        let key = pk.try_to_array().map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        self.0.verify_for(&key, u64::from(leaf))
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WitnessError> { SubtreeWitnessFile::from_bytes(bytes).map(Self) }
}

pub struct V25WitnessCache(pub AuthenticatedSubtreeCache<XmssV25Spec, V25_ROOT_LEN>);
impl Deref for V25WitnessCache {
    type Target = AuthenticatedSubtreeCache<XmssV25Spec, V25_ROOT_LEN>;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl V25WitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> { AuthenticatedSubtreeCache::new(cache_dir).map(Self) }
    pub fn sharded_file_path(&self, pk: &[u8; V25_PUBLIC_KEY_LEN], leaf: u32) -> PathBuf { self.0.sharded_file_path(pk, u64::from(leaf)) }
    pub fn legacy_flat_file_path(&self, pk: &[u8; V25_PUBLIC_KEY_LEN], leaf: u32) -> PathBuf { self.0.legacy_flat_file_path(pk, u64::from(leaf)) }
    pub fn file_path(&self, pk: &[u8; V25_PUBLIC_KEY_LEN], leaf: u32) -> PathBuf { self.sharded_file_path(pk, leaf) }
    pub fn store(&self, file: Tzw5WitnessFile) -> Result<PathBuf, WitnessError> { self.0.store(file.0) }
    pub fn evict(&self, pk: &[u8; V25_PUBLIC_KEY_LEN], leaf: u32) { self.0.evict(pk, u64::from(leaf)); }
    pub fn has_entry_or_known_b32(&self, pk: &[u8; V25_PUBLIC_KEY_LEN], leaf: u32) -> bool { self.0.has_entry_or_known_b32(pk, u64::from(leaf)) }
    pub fn load_verified_upper_path(&self, pk: &LeanXmssV25PublicKey, leaf: u32) -> Result<Vec<[u8; V25_ROOT_LEN]>, WitnessError> {
        let key = pk.try_to_array().map_err(|_| WitnessError::CorruptFile("invalid v25 pubkey length".into()))?;
        self.0.load_verified_upper_path(&key, u64::from(leaf))
    }
}
