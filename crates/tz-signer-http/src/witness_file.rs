//! Authenticated flat binary-heap `.tzwt`/`.tzvr` witness file codec, local Merkle
//! verification helpers, and crash-atomic `O_EXCL` + parent-dir `fsync` disk persistence.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::crypto::{vrf, xmss};
use tz_signer_wire::{
    Bytes32, TaError, VrfWitness, XmssLayerSig, XmssWitness, VRF_SLOTS_PER_CHUNK,
    XMSS_LAYER_HEIGHT, XMSS_LAYER_SIG_LEN, XMSS_N, XMSS_PP_LEN,
};

pub const XMSS_TREE_MAGIC: [u8; 4] = *b"TZWT";
pub const VRF_TREE_MAGIC: [u8; 4] = *b"TZVR";
pub const HEAP_NODE_COUNT: usize = 1 << (XMSS_LAYER_HEIGHT + 1);
/// Authenticated header: `[magic(4) | gvr(32) | expected_root(32) | sha256(32)] = 100 B`.
pub const WITNESS_HEADER_LEN: usize = 4 + 32 + 32 + 32;
/// `[header(100) | tree_idx(4) | top_sig(1200) | nodes[0..131072](2,097,152)] = 2,098,456 B`.
pub const XMSS_TREE_FILE_LEN: usize =
    WITNESS_HEADER_LEN + 4 + XMSS_LAYER_SIG_LEN + HEAP_NODE_COUNT * XMSS_N;
/// `[header(100) | chunk_idx(8) | nodes[0..131072](4,194,304)] = 4,194,412 B`.
pub const VRF_TREE_FILE_LEN: usize = WITNESS_HEADER_LEN + 8 + HEAP_NODE_COUNT * 32;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum WitnessError {
    Io(std::io::Error),
    Tee(crate::transport::TeeError),
    Ta(TaError),
    CorruptFile(String),
    MissingTree(String),
    Cancelled,
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WitnessError::Io(e) => write!(f, "witness I/O: {e}"),
            WitnessError::Tee(e) => write!(f, "{e}"),
            WitnessError::Ta(e) => write!(f, "TA witness error: {e:?}"),
            WitnessError::CorruptFile(m) => write!(f, "corrupt witness file: {m}"),
            WitnessError::MissingTree(m) => write!(f, "missing witness tree: {m}"),
            WitnessError::Cancelled => write!(f, "witness pre-warm cancelled"),
        }
    }
}
impl std::error::Error for WitnessError {}
impl From<std::io::Error> for WitnessError {
    fn from(e: std::io::Error) -> Self { Self::Io(e) }
}
impl From<crate::transport::TeeError> for WitnessError {
    fn from(e: crate::transport::TeeError) -> Self { Self::Tee(e) }
}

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

fn compute_file_sha256(magic: &[u8; 4], gvr: &Bytes32, expected_root: &Bytes32, body: &[u8]) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(magic);
    h.update(gvr);
    h.update(expected_root);
    h.update(body);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn parse_and_verify_header<'a>(
    bytes: &'a [u8],
    expected_magic: &[u8; 4],
    expected_len: usize,
) -> Result<(Bytes32, Bytes32, &'a [u8]), WitnessError> {
    if bytes.len() != expected_len || &bytes[0..4] != expected_magic {
        return Err(WitnessError::CorruptFile("invalid witness file header or size".into()));
    }
    let mut gvr = [0u8; 32];
    let mut expected_root = [0u8; 32];
    let mut stored_sha = [0u8; 32];
    gvr.copy_from_slice(&bytes[4..36]);
    expected_root.copy_from_slice(&bytes[36..68]);
    stored_sha.copy_from_slice(&bytes[68..100]);
    let body = &bytes[WITNESS_HEADER_LEN..];
    let calc_sha = compute_file_sha256(expected_magic, &gvr, &expected_root, body);
    if !bool::from(calc_sha.ct_eq(&stored_sha)) {
        return Err(WitnessError::CorruptFile("witness file SHA-256 checksum mismatch".into()));
    }
    Ok((gvr, expected_root, body))
}

/// Authenticated `2,098,456`-byte binary-heap height-16 `leanXMSS` tree (`Top` or `Bottom`).
#[derive(Clone)]
pub struct XmssTreeFile {
    pub gvr: Bytes32,
    pub expected_root: Bytes32,
    pub tree_idx: u32,
    pub top_sig: [u8; XMSS_LAYER_SIG_LEN],
    pub nodes: Vec<[u8; XMSS_N]>,
}

impl XmssTreeFile {
    pub fn build(
        gvr: Bytes32,
        expected_root: Bytes32,
        pp: &[u8; XMSS_PP_LEN],
        layer: usize,
        tree_idx: u16,
        top_sig: [u8; XMSS_LAYER_SIG_LEN],
        leaves: &[[u8; XMSS_N]],
    ) -> Self {
        let base = if layer == 0 { u32::from(tree_idx) << XMSS_LAYER_HEIGHT } else { 0 };
        let nodes = build_heap(leaves, |lvl, p, l, r| {
            xmss::merkle_node(pp, layer, lvl, (base >> lvl) + p as u32, l, r)
        });
        Self { gvr, expected_root, tree_idx: u32::from(tree_idx), top_sig, nodes }
    }

    #[inline] pub fn root(&self) -> [u8; XMSS_N] { self.nodes[1] }
    #[inline] pub fn leaf(&self, local_k: u16) -> [u8; XMSS_N] { self.nodes[(1usize << XMSS_LAYER_HEIGHT) + usize::from(local_k)] }
    pub fn auth_path(&self, local_k: u16) -> [[u8; XMSS_N]; XMSS_LAYER_HEIGHT] { auth_path_for(&self.nodes, usize::from(local_k)) }

    pub fn witness_for_local_leaf(&self, local_k: u16) -> XmssWitness {
        XmssWitness {
            bottom_root: self.root(),
            top_signature: XmssLayerSig::from_bytes(&self.top_sig),
            bottom_path: self.auth_path(local_k),
        }
    }

    pub fn verify_top_tree(&self, gvr: &Bytes32, expected_xmss_pk: &Bytes32) -> Result<(), WitnessError> {
        let (top_root, _) = xmss::split_pubkey(expected_xmss_pk);
        if self.gvr != *gvr || self.expected_root != *expected_xmss_pk || self.tree_idx != 0 {
            return Err(WitnessError::CorruptFile("top tree header metadata mismatch".into()));
        }
        if !bool::from(self.root().ct_eq(&top_root)) {
            return Err(WitnessError::CorruptFile("top tree root does not match TA xmss_pk".into()));
        }
        Ok(())
    }

    pub fn verified_top_path(
        &self,
        tree_idx: u16,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<[[u8; XMSS_N]; XMSS_LAYER_HEIGHT], WitnessError> {
        self.verify_top_tree(gvr, expected_xmss_pk)?;
        let (top_root, pp) = xmss::split_pubkey(expected_xmss_pk);
        let path = self.auth_path(tree_idx);
        let derived = xmss::verify_merkle_path(&pp, 1, u32::from(tree_idx), self.leaf(tree_idx), &path);
        if !bool::from(derived.ct_eq(&top_root)) {
            return Err(WitnessError::CorruptFile("top_path Merkle verification failed".into()));
        }
        Ok(path)
    }

    pub fn verify_bottom_tree(
        &self,
        expected_tree_idx: u16,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<(), WitnessError> {
        if self.gvr != *gvr || self.expected_root != *expected_xmss_pk || self.tree_idx != u32::from(expected_tree_idx) {
            return Err(WitnessError::CorruptFile("bottom tree header metadata mismatch".into()));
        }
        let (top_root, pp) = xmss::split_pubkey(expected_xmss_pk);
        let top_sig = XmssLayerSig::from_bytes(&self.top_sig);
        let Some(recovered) = xmss::layer_root(&pp, 1, u32::from(expected_tree_idx), &self.root(), &top_sig) else {
            return Err(WitnessError::CorruptFile("bottom tree top_signature invalid codeword".into()));
        };
        if !bool::from(recovered.ct_eq(&top_root)) {
            return Err(WitnessError::CorruptFile("bottom tree top_signature does not match TA xmss_pk".into()));
        }
        Ok(())
    }

    pub fn verified_witness(
        &self,
        leaf_index: u32,
        gvr: &Bytes32,
        expected_xmss_pk: &Bytes32,
    ) -> Result<XmssWitness, WitnessError> {
        let tree_idx = (leaf_index >> XMSS_LAYER_HEIGHT) as u16;
        let local_k = (leaf_index & 0xffff) as u16;
        self.verify_bottom_tree(tree_idx, gvr, expected_xmss_pk)?;
        let (_, pp) = xmss::split_pubkey(expected_xmss_pk);
        let witness = self.witness_for_local_leaf(local_k);
        let derived = xmss::verify_merkle_path(&pp, 0, leaf_index, self.leaf(local_k), &witness.bottom_path);
        if !bool::from(derived.ct_eq(&witness.bottom_root)) {
            return Err(WitnessError::CorruptFile("bottom_path Merkle verification failed".into()));
        }
        Ok(witness)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(XMSS_TREE_FILE_LEN);
        out.extend_from_slice(&XMSS_TREE_MAGIC);
        out.extend_from_slice(&self.gvr);
        out.extend_from_slice(&self.expected_root);
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&self.tree_idx.to_le_bytes());
        out.extend_from_slice(&self.top_sig);
        self.nodes.iter().for_each(|n| out.extend_from_slice(n));
        let sha = compute_file_sha256(&XMSS_TREE_MAGIC, &self.gvr, &self.expected_root, &out[WITNESS_HEADER_LEN..]);
        out[68..100].copy_from_slice(&sha);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, WitnessError> {
        let (gvr, expected_root, body) = parse_and_verify_header(b, &XMSS_TREE_MAGIC, XMSS_TREE_FILE_LEN)?;
        let tree_idx = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let mut top_sig = [0u8; XMSS_LAYER_SIG_LEN];
        top_sig.copy_from_slice(&body[4..4 + XMSS_LAYER_SIG_LEN]);
        Ok(Self { gvr, expected_root, tree_idx, top_sig, nodes: decode_nodes(&body[4 + XMSS_LAYER_SIG_LEN..]) })
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> { write_atomic(path, &self.to_bytes()) }
    pub fn load(path: &Path) -> Result<Self, WitnessError> { Self::from_bytes(&fs::read(path)?) }
}

/// Authenticated `4,194,412`-byte binary-heap height-16 RANDAO VRF chunk tree (`65,536` slots).
#[derive(Clone)]
pub struct VrfTreeFile {
    pub gvr: Bytes32,
    pub expected_root: Bytes32,
    pub chunk_idx: u64,
    pub nodes: Vec<Bytes32>,
}

impl VrfTreeFile {
    pub fn build(gvr: Bytes32, chunk_idx: u64, leaves: &[Bytes32]) -> Self {
        let base_slot = chunk_idx * VRF_SLOTS_PER_CHUNK;
        let nodes = build_heap(leaves, |lvl, p, l, r| vrf::vrf_node(lvl as u8, (base_slot >> lvl) + p as u64, l, r));
        let expected_root = nodes[1];
        Self { gvr, expected_root, chunk_idx, nodes }
    }

    #[inline] pub fn root(&self) -> Bytes32 { self.nodes[1] }
    #[inline] pub fn leaf(&self, local_slot: usize) -> Bytes32 { self.nodes[(1usize << XMSS_LAYER_HEIGHT) + local_slot] }

    pub fn verify_tree(&self, expected_chunk_idx: u64, gvr: &Bytes32, expected_vrf_root: &Bytes32) -> Result<(), WitnessError> {
        if self.gvr != *gvr || self.chunk_idx != expected_chunk_idx || !bool::from(self.expected_root.ct_eq(expected_vrf_root)) {
            return Err(WitnessError::CorruptFile("VRF tree header metadata mismatch".into()));
        }
        if !bool::from(self.root().ct_eq(expected_vrf_root)) {
            return Err(WitnessError::CorruptFile("VRF tree root does not match TA vrf_root".into()));
        }
        Ok(())
    }

    pub fn verified_witness(
        &self,
        slot: u64,
        gvr: &Bytes32,
        expected_vrf_root: &Bytes32,
    ) -> Result<VrfWitness, WitnessError> {
        let chunk_idx = slot / VRF_SLOTS_PER_CHUNK;
        if chunk_idx != self.chunk_idx {
            return Err(WitnessError::MissingTree(format!("slot {slot} outside VRF chunk {}", self.chunk_idx)));
        }
        self.verify_tree(chunk_idx, gvr, expected_vrf_root)?;
        let local = (slot % VRF_SLOTS_PER_CHUNK) as usize;
        let path = auth_path_for(&self.nodes, local);
        if !vrf::verify_vrf_branch(chunk_idx, slot, self.leaf(local), &path, expected_vrf_root) {
            return Err(WitnessError::CorruptFile("VRF Merkle branch verification failed".into()));
        }
        Ok(VrfWitness { chunk_idx, path })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VRF_TREE_FILE_LEN);
        out.extend_from_slice(&VRF_TREE_MAGIC);
        out.extend_from_slice(&self.gvr);
        out.extend_from_slice(&self.expected_root);
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&self.chunk_idx.to_le_bytes());
        self.nodes.iter().for_each(|n| out.extend_from_slice(n));
        let sha = compute_file_sha256(&VRF_TREE_MAGIC, &self.gvr, &self.expected_root, &out[WITNESS_HEADER_LEN..]);
        out[68..100].copy_from_slice(&sha);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, WitnessError> {
        let (gvr, expected_root, body) = parse_and_verify_header(b, &VRF_TREE_MAGIC, VRF_TREE_FILE_LEN)?;
        let mut idx_b = [0u8; 8];
        idx_b.copy_from_slice(&body[..8]);
        Ok(Self { gvr, expected_root, chunk_idx: u64::from_le_bytes(idx_b), nodes: decode_nodes(&body[8..]) })
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> { write_atomic(path, &self.to_bytes()) }
    pub fn load(path: &Path) -> Result<Self, WitnessError> { Self::from_bytes(&fs::read(path)?) }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}
impl TempFileGuard {
    fn new(path: PathBuf) -> Self { Self { path: Some(path) } }
    fn disarm(&mut self) { self.path = None; }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn random_tmp_path(path: &Path) -> Result<PathBuf, WitnessError> {
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| WitnessError::Io(std::io::Error::other(e.to_string())))?;
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("tree");
    Ok(path.with_file_name(format!("{base}.tmp.{}.{seq}.{}", std::process::id(), hex::encode(rnd))))
}

#[cfg(unix)]
fn fsync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn fsync_parent_dir(_path: &Path) -> std::io::Result<()> { Ok(()) }

fn atomic_replace(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        for attempt in 0..5u8 {
            match fs::rename(tmp, dst) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                    std::thread::sleep(std::time::Duration::from_millis(10 * u64::from(attempt + 1)));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fs::rename(tmp, dst)?;
    fsync_parent_dir(dst)
}

/// Crash-atomic persistence: `O_EXCL` random `.tmp` -> `write_all` -> `sync_all` -> atomic replace + parent-dir `fsync`.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), WitnessError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp = random_tmp_path(path)?;
    let mut guard = TempFileGuard::new(tmp.clone());
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    atomic_replace(&tmp, path)?;
    guard.disarm();
    Ok(())
}
