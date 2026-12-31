//! Authenticated witness cache directory container (V5 `.tzw5` / `.tzvr5`) and
//! crash-atomic `O_EXCL` + parent-dir `fsync` disk persistence helper.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "experimental-suites")]
use std::sync::Arc;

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
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<crate::transport::TeeError> for WitnessError {
    fn from(e: crate::transport::TeeError) -> Self {
        Self::Tee(e)
    }
}

pub struct WitnessCache {
    cache_dir: PathBuf,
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
        let v25_vrf = Arc::new(crate::v25_vrf_witness::V25VrfWitnessCache::new(
            dir.join("v25_vrf"),
        )?);
        Ok(Self {
            cache_dir: dir,
            #[cfg(feature = "experimental-suites")]
            v25,
            #[cfg(feature = "experimental-suites")]
            v25_vrf,
            mem_hits: AtomicU64::new(0),
            disk_cold_loads: AtomicU64::new(0),
        })
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    #[cfg(feature = "experimental-suites")]
    pub fn v25(&self) -> &Arc<crate::v25_witness::V25WitnessCache> {
        &self.v25
    }

    #[cfg(feature = "experimental-suites")]
    pub fn v25_vrf(&self) -> &Arc<crate::v25_vrf_witness::V25VrfWitnessCache> {
        &self.v25_vrf
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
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
    getrandom::getrandom(&mut rnd)
        .map_err(|e| WitnessError::Io(std::io::Error::other(e.to_string())))?;
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("witness");
    Ok(path.with_file_name(format!(
        "{base}.tmp.{}.{seq}.{}",
        std::process::id(),
        hex::encode(rnd)
    )))
}

#[cfg(unix)]
fn fsync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn fsync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn atomic_replace(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        for attempt in 0..5u8 {
            match fs::rename(tmp, dst) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 4 => {
                    std::thread::sleep(std::time::Duration::from_millis(
                        10 * u64::from(attempt + 1),
                    ));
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
