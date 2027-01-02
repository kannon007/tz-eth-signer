//! Authenticated witness cache directory container (V5 `.tzw5` / `.tzvr5`),
//! generic zero-overhead `AuthenticatedSubtreeCache`, and crash-atomic
//! `O_EXCL` + parent-dir `fsync` disk persistence helper.

#[cfg(feature = "experimental-suites")]
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
#[cfg(feature = "experimental-suites")]
use std::io::ErrorKind;
use std::io::Write;
#[cfg(feature = "experimental-suites")]
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "experimental-suites")]
use std::sync::{Arc, RwLock};

#[cfg(feature = "experimental-suites")]
use sha2::{Digest, Sha256};
#[cfg(feature = "experimental-suites")]
use subtle::ConstantTimeEq;
use tz_signer_wire::TaError;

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

/// Format & upward-Merkle-fold specification for a `2^10`-entry subtree witness file (`2^22` subtrees).
#[cfg(feature = "experimental-suites")]
pub trait SubtreeWitnessSpec<const R: usize>: Copy + Send + Sync + 'static {
    const MAGIC: [u8; 4];
    const VERSION: u8;
    const EXT: &'static str;
    const LEGACY_FLAT_FALLBACK: bool;
    const SUBTREE_SHIFT: u32 = 10;
    const MAX_SUBTREE: u32 = 1 << 22;

    fn verify_fold(
        key: &[u8; 40],
        index: u64,
        level10_root: [u8; R],
        upper_path: &[[u8; R]; 22],
    ) -> Result<(), WitnessError>;
}

/// Authenticated subtree witness record (`BODY_LEN = 52 + 23 * R`, `FILE_LEN = BODY_LEN + 32`).
/// Layout (LE): `magic(4) || version(1) || reserved(3) || key(40) || subtree_index(4) || level10_root(R) || upper_path(22*R) || sha256(32)`.
#[cfg(feature = "experimental-suites")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtreeWitnessFile<S: SubtreeWitnessSpec<R>, const R: usize> {
    pub key: [u8; 40],
    pub subtree_index: u32,
    pub level10_root: [u8; R],
    pub upper_path: [[u8; R]; 22],
    _spec: PhantomData<S>,
}

#[cfg(feature = "experimental-suites")]
impl<S: SubtreeWitnessSpec<R>, const R: usize> SubtreeWitnessFile<S, R> {
    pub const BODY_LEN: usize = 52 + 23 * R;
    pub const FILE_LEN: usize = Self::BODY_LEN + 32;

    pub fn new(
        key: [u8; 40],
        index: u64,
        level10_root: [u8; R],
        upper_path: [[u8; R]; 22],
    ) -> Result<Self, WitnessError> {
        let subtree_u64 = index >> S::SUBTREE_SHIFT;
        if subtree_u64 >= u64::from(S::MAX_SUBTREE) {
            return Err(WitnessError::CorruptFile(format!("{} index out of 2^32 range", S::EXT)));
        }
        S::verify_fold(&key, index, level10_root, &upper_path)?;
        Ok(Self { key, subtree_index: subtree_u64 as u32, level10_root, upper_path, _spec: PhantomData })
    }

    pub fn verify_for(&self, expected_key: &[u8; 40], index: u64) -> Result<(), WitnessError> {
        let subtree_u64 = index >> S::SUBTREE_SHIFT;
        if subtree_u64 >= u64::from(S::MAX_SUBTREE) {
            return Err(WitnessError::CorruptFile(format!("{} index out of 2^32 range", S::EXT)));
        }
        if !bool::from(self.key.ct_eq(expected_key)) {
            return Err(WitnessError::CorruptFile(format!("{} key mismatch", S::EXT)));
        }
        if self.subtree_index != subtree_u64 as u32 || self.subtree_index >= S::MAX_SUBTREE {
            return Err(WitnessError::CorruptFile(format!("{} subtree_index mismatch", S::EXT)));
        }
        S::verify_fold(expected_key, index, self.level10_root, &self.upper_path)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FILE_LEN);
        out.extend_from_slice(&S::MAGIC);
        out.push(S::VERSION);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.key);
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
        if bytes.len() != Self::FILE_LEN {
            return Err(WitnessError::CorruptFile(format!(
                "invalid {} length: expected {}, got {}", S::EXT, Self::FILE_LEN, bytes.len()
            )));
        }
        if bytes[0..4] != S::MAGIC || bytes[4] != S::VERSION || bytes[5..8] != [0u8; 3] {
            return Err(WitnessError::CorruptFile(format!("invalid {} magic/version header", S::EXT)));
        }
        let calc_sha: [u8; 32] = Sha256::digest(&bytes[..Self::BODY_LEN]).into();
        if !bool::from(calc_sha.ct_eq(&bytes[Self::BODY_LEN..Self::FILE_LEN])) {
            return Err(WitnessError::CorruptFile(format!("{} SHA-256 checksum mismatch", S::EXT)));
        }
        let mut key = [0u8; 40];
        key.copy_from_slice(&bytes[8..48]);
        let subtree_index = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        if subtree_index >= S::MAX_SUBTREE {
            return Err(WitnessError::CorruptFile(format!("{} subtree_index out of range", S::EXT)));
        }
        let mut level10_root = [0u8; R];
        level10_root.copy_from_slice(&bytes[52..52 + R]);
        let mut upper_path = [[0u8; R]; 22];
        for (i, slot) in upper_path.iter_mut().enumerate() {
            let off = 52 + R + i * R;
            slot.copy_from_slice(&bytes[off..off + R]);
        }
        Ok(Self { key, subtree_index, level10_root, upper_path, _spec: PhantomData })
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), WitnessError> {
        write_atomic(path, &self.to_bytes())
    }
}

#[cfg(feature = "experimental-suites")]
type SubtreeCacheMap<S, const R: usize> = HashMap<([u8; 40], u32), Arc<SubtreeWitnessFile<S, R>>>;

/// Host-side two-level sharded witness cache with SHA-256 + upward Merkle fold verification
/// and immediate zero-SMC eviction on corruption.
#[cfg(feature = "experimental-suites")]
pub struct AuthenticatedSubtreeCache<S: SubtreeWitnessSpec<R>, const R: usize> {
    cache_dir: PathBuf,
    entries: RwLock<SubtreeCacheMap<S, R>>,
    known_b32_keys: RwLock<HashSet<[u8; 40]>>,
    pub mem_hits: AtomicU64,
    pub disk_cold_loads: AtomicU64,
    pub evictions: AtomicU64,
}

#[cfg(feature = "experimental-suites")]
impl<S: SubtreeWitnessSpec<R>, const R: usize> AuthenticatedSubtreeCache<S, R> {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        let dir = cache_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            cache_dir: dir,
            entries: RwLock::new(HashMap::new()),
            known_b32_keys: RwLock::new(HashSet::new()),
            mem_hits: AtomicU64::new(0),
            disk_cold_loads: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    pub fn cache_dir(&self) -> &Path { &self.cache_dir }

    /// Canonical two-level sharded path: `<cache_dir>/<key_hex>/<b0:02x>/<b1:02x>/<subtree:07>.<EXT>`.
    pub fn sharded_file_path(&self, key: &[u8; 40], index: u64) -> PathBuf {
        let subtree = (index >> S::SUBTREE_SHIFT) as u32;
        let (b0, b1) = ((subtree >> 14) & 0xff, (subtree >> 6) & 0xff);
        self.cache_dir
            .join(hex::encode(key))
            .join(format!("{b0:02x}"))
            .join(format!("{b1:02x}"))
            .join(format!("{subtree:07}.{}", S::EXT))
    }

    /// Legacy flat path (`<cache_dir>/<key_hex>_<subtree:07>.<EXT>`), read-only when `LEGACY_FLAT_FALLBACK`.
    pub fn legacy_flat_file_path(&self, key: &[u8; 40], index: u64) -> PathBuf {
        let subtree = (index >> S::SUBTREE_SHIFT) as u32;
        self.cache_dir.join(format!("{}_{subtree:07}.{}", hex::encode(key), S::EXT))
    }

    pub fn store(&self, file: SubtreeWitnessFile<S, R>) -> Result<PathBuf, WitnessError> {
        let first_index = u64::from(file.subtree_index) << S::SUBTREE_SHIFT;
        file.verify_for(&file.key, first_index)?;
        let path = self.sharded_file_path(&file.key, first_index);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        file.save_atomic(&path)?;
        let cache_key = (file.key, file.subtree_index);
        self.known_b32_keys.write().unwrap_or_else(|e| e.into_inner()).insert(file.key);
        self.entries.write().unwrap_or_else(|e| e.into_inner()).insert(cache_key, Arc::new(file));
        Ok(path)
    }

    pub fn evict(&self, key: &[u8; 40], index: u64) {
        let subtree = (index >> S::SUBTREE_SHIFT) as u32;
        self.entries.write().unwrap_or_else(|e| e.into_inner()).remove(&(*key, subtree));
        let _ = fs::remove_file(self.sharded_file_path(key, index));
        if S::LEGACY_FLAT_FALLBACK {
            let _ = fs::remove_file(self.legacy_flat_file_path(key, index));
        }
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn has_known_b32(&self, key: &[u8; 40]) -> bool {
        self.known_b32_keys.read().unwrap_or_else(|e| e.into_inner()).contains(key)
            || self.cache_dir.join(hex::encode(key)).is_dir()
    }

    pub fn has_entry_or_known_b32(&self, key: &[u8; 40], index: u64) -> bool {
        let subtree = (index >> S::SUBTREE_SHIFT) as u32;
        self.entries.read().unwrap_or_else(|e| e.into_inner()).contains_key(&(*key, subtree))
            || self.known_b32_keys.read().unwrap_or_else(|e| e.into_inner()).contains(key)
            || self.sharded_file_path(key, index).exists()
            || (S::LEGACY_FLAT_FALLBACK && self.legacy_flat_file_path(key, index).exists())
    }

    pub fn load_verified_upper_path(
        &self,
        key: &[u8; 40],
        index: u64,
    ) -> Result<Vec<[u8; R]>, WitnessError> {
        let subtree_u64 = index >> S::SUBTREE_SHIFT;
        if subtree_u64 >= u64::from(S::MAX_SUBTREE) {
            return Err(WitnessError::CorruptFile(format!("{} index out of 2^32 range", S::EXT)));
        }
        let subtree = subtree_u64 as u32;
        let cache_key = (*key, subtree);
        if let Some(cached) = self.entries.read().unwrap_or_else(|e| e.into_inner()).get(&cache_key).cloned() {
            return match cached.verify_for(key, index) {
                Ok(()) => {
                    self.mem_hits.fetch_add(1, Ordering::Relaxed);
                    Ok(cached.upper_path.to_vec())
                }
                Err(e) => {
                    self.evict(key, index);
                    Err(e)
                }
            };
        }
        let missing = || WitnessError::MissingTree(format!(
            "missing .{} witness for subtree {subtree} (index {index})", S::EXT
        ));
        let bytes = match fs::read(self.sharded_file_path(key, index)) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound && S::LEGACY_FLAT_FALLBACK => {
                fs::read(self.legacy_flat_file_path(key, index)).map_err(|e2| {
                    if e2.kind() == ErrorKind::NotFound { missing() } else { WitnessError::Io(e2) }
                })?
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(missing()),
            Err(e) => return Err(WitnessError::Io(e)),
        };
        let parsed = match SubtreeWitnessFile::<S, R>::from_bytes(&bytes)
            .and_then(|f| { f.verify_for(key, index)?; Ok(f) })
        {
            Ok(f) => f,
            Err(e) => {
                self.evict(key, index);
                return Err(e);
            }
        };
        let upper_path = parsed.upper_path.to_vec();
        self.disk_cold_loads.fetch_add(1, Ordering::Relaxed);
        self.known_b32_keys.write().unwrap_or_else(|e| e.into_inner()).insert(*key);
        self.entries.write().unwrap_or_else(|e| e.into_inner()).insert(cache_key, Arc::new(parsed));
        Ok(upper_path)
    }
}

pub struct WitnessCache {
    cache_dir: PathBuf,
    #[cfg(feature = "experimental-suites")]
    v25: Arc<crate::v25_witness::V25WitnessCache>,
    #[cfg(feature = "experimental-suites")]
    v25_vrf: Arc<crate::v25_witness::V25VrfWitnessCache>,
}

impl WitnessCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, WitnessError> {
        let dir = cache_dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(feature = "experimental-suites")]
        let v25 = Arc::new(crate::v25_witness::V25WitnessCache::new(dir.join("v25"))?);
        #[cfg(feature = "experimental-suites")]
        let v25_vrf = Arc::new(crate::v25_witness::V25VrfWitnessCache::new(dir.join("v25_vrf"))?);
        Ok(Self {
            cache_dir: dir,
            #[cfg(feature = "experimental-suites")]
            v25,
            #[cfg(feature = "experimental-suites")]
            v25_vrf,
        })
    }

    pub fn cache_dir(&self) -> &Path { &self.cache_dir }

    /// Aggregated RAM cache hits across active V5 witness caches (`v25 + v25_vrf`; `0` in BLS-only build).
    pub fn mem_hits(&self) -> u64 {
        #[cfg(feature = "experimental-suites")]
        {
            self.v25.mem_hits.load(Ordering::Relaxed)
                .saturating_add(self.v25_vrf.mem_hits.load(Ordering::Relaxed))
        }
        #[cfg(not(feature = "experimental-suites"))]
        { 0 }
    }

    /// Aggregated cold disk loads across active V5 witness caches (`v25 + v25_vrf`; `0` in BLS-only build).
    pub fn disk_cold_loads(&self) -> u64 {
        #[cfg(feature = "experimental-suites")]
        {
            self.v25.disk_cold_loads.load(Ordering::Relaxed)
                .saturating_add(self.v25_vrf.disk_cold_loads.load(Ordering::Relaxed))
        }
        #[cfg(not(feature = "experimental-suites"))]
        { 0 }
    }

    #[cfg(feature = "experimental-suites")]
    pub fn v25(&self) -> &Arc<crate::v25_witness::V25WitnessCache> { &self.v25 }

    #[cfg(feature = "experimental-suites")]
    pub fn v25_vrf(&self) -> &Arc<crate::v25_witness::V25VrfWitnessCache> { &self.v25_vrf }
}

struct TempFileGuard { path: Option<PathBuf> }
impl TempFileGuard {
    fn new(path: PathBuf) -> Self { Self { path: Some(path) } }
    fn disarm(&mut self) { self.path = None; }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() { let _ = fs::remove_file(p); }
    }
}

fn random_tmp_path(path: &Path) -> Result<PathBuf, WitnessError> {
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| WitnessError::Io(std::io::Error::other(e.to_string())))?;
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("witness");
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
    for attempt in 0..5u8 {
        match fs::rename(tmp, dst) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(10 * u64::from(attempt + 1)));
            }
            Err(e) => return Err(e),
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
