//! Crash-atomic, OS-locked `.xmss-journal.json` persistence and anti-leaf-poisoning guard
//! for hybrid `Ed25519 + leanXMSS v0.25` V5 admin signers.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tz_signer_wire::{Root, MAX_ADMIN_SIGNERS};

use crate::client::write_private_file_atomic;

/// Maximum automatic forward leaf sync gap (`ta_next - local_next`) permitted without
/// explicit operator confirmation via `--confirm-xmss-leaf-jump <ta_next>` or `<signer_index>:<ta_next>`.
pub const MAX_AUTO_SYNC_GAP: u32 = 4;

const V25_JOURNAL_VERSION: u32 = 5;

/// Parsed `--confirm-xmss-leaf-jump` confirmation set supporting both single-PQ-signer
/// bare `<ta_next>` and multi-signer `<signer_index>:<ta_next>` (repeatable or comma-separated).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfirmLeafJumps {
    pub single: Option<u32>,
    pub per_signer: BTreeMap<u8, u32>,
}

impl ConfirmLeafJumps {
    pub fn from_single(val: Option<u32>) -> Self {
        Self { single: val, per_signer: BTreeMap::new() }
    }

    pub fn parse(specs: &[String]) -> Result<Self, String> {
        let mut out = Self::default();
        for raw in specs {
            for part in raw.split(',') {
                let tok = part.trim();
                if tok.is_empty() {
                    return Err("--confirm-xmss-leaf-jump: empty entry".into());
                }
                if let Some((idx_s, leaf_s)) = tok.split_once(':') {
                    let idx: u8 = idx_s.trim().parse().map_err(|_| {
                        format!("--confirm-xmss-leaf-jump '{tok}': invalid signer_index")
                    })?;
                    if usize::from(idx) >= MAX_ADMIN_SIGNERS {
                        return Err(format!(
                            "--confirm-xmss-leaf-jump '{tok}': signer_index {idx} >= {MAX_ADMIN_SIGNERS}"
                        ));
                    }
                    let leaf: u32 = leaf_s.trim().parse().map_err(|_| {
                        format!("--confirm-xmss-leaf-jump '{tok}': invalid leaf index")
                    })?;
                    if out.per_signer.insert(idx, leaf).is_some() {
                        return Err(format!(
                            "--confirm-xmss-leaf-jump: duplicate confirmation for signer_index {idx}"
                        ));
                    }
                } else {
                    let leaf: u32 = tok.parse().map_err(|_| {
                        format!(
                            "--confirm-xmss-leaf-jump '{tok}': expected <ta_next> or <signer_index>:<ta_next>"
                        )
                    })?;
                    if out.single.replace(leaf).is_some() {
                        return Err(
                            "--confirm-xmss-leaf-jump: multiple unqualified values; use <signer_index>:<ta_next>"
                                .into(),
                        );
                    }
                }
            }
        }
        Ok(out)
    }

    fn resolve_for_signer(&self, signer_index: u8, pq_signer_count: usize) -> Result<Option<u32>, String> {
        if let Some(&v) = self.per_signer.get(&signer_index) {
            return Ok(Some(v));
        }
        if let Some(v) = self.single {
            if pq_signer_count > 1 {
                return Err(format!(
                    "--confirm-xmss-leaf-jump {v} is ambiguous for {pq_signer_count} PQ admin signers; specify --confirm-xmss-leaf-jump <signer_index>:<ta_next> for each jumping signer"
                ));
            }
            return Ok(Some(v));
        }
        Ok(None)
    }
}

/// Per-signer pre-reservation descriptor validated atomically across all PQ signers.
pub struct PendingSignerLeaf<'a> {
    pub signer_index: u8,
    pub key_dir: PathBuf,
    pub xmss_pk_hex: String,
    pub log_lifetime: u8,
    pub ta_last_leaf: Option<u32>,
    pub message: &'a [u8; 40],
}

/// Per-key entry persisted inside `<key_dir>/.xmss-journal.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V25XmssJournalEntry {
    pub xmss_pk_hex: String,
    pub log_lifetime: u8,
    pub gvr_hex: String,
    pub chain_id: u64,
    pub last_used_leaf: Option<u32>,
    pub used_leaves: BTreeMap<u32, String>,
}

/// Multi-key journal file stored at `<key_dir>/.xmss-journal.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V25XmssJournalFile {
    pub version: u32,
    pub entries: BTreeMap<String, V25XmssJournalEntry>,
}

pub fn v25_journal_lock_path(key_dir: &Path) -> PathBuf {
    key_dir.join(".xmss-journal.lock")
}

pub fn v25_journal_path(key_dir: &Path) -> PathBuf {
    key_dir.join(".xmss-journal.json")
}

/// RAII lock guard owning `<key_dir>/.xmss-journal.lock`; closes handle before unlinking.
struct JournalLockGuard {
    lock_path: PathBuf,
    file: Option<File>,
}

impl Drop for JournalLockGuard {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn acquire_v25_journal_lock(key_dir: &Path) -> Result<JournalLockGuard, String> {
    fs::create_dir_all(key_dir)
        .map_err(|e| format!("mkdir '{}': {e}", key_dir.display()))?;
    let lock_path = v25_journal_lock_path(key_dir);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(&lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!(
                "v25 XMSS journal lock conflict: '{}' already exists (concurrent invocation or stale lock)",
                lock_path.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "create v25 XMSS journal lock '{}': {e}",
                lock_path.display()
            ));
        }
    };
    let mut guard = JournalLockGuard { lock_path: lock_path.clone(), file: None };
    file.try_lock().map_err(|e| {
        format!(
            "v25 XMSS journal OS lock conflict '{}': {e}",
            lock_path.display()
        )
    })?;
    let _ = writeln!(file, "pid={}", std::process::id());
    let _ = file.sync_all();
    guard.file = Some(file);
    Ok(guard)
}

fn canonical_lock_dir(key_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(key_dir).map_err(|e| format!("mkdir '{}': {e}", key_dir.display()))?;
    fs::canonicalize(key_dir).or_else(|_| Ok(key_dir.to_path_buf()))
}

fn load_v25_journal(journal_path: &Path) -> Result<V25XmssJournalFile, String> {
    match fs::read_to_string(journal_path) {
        Ok(raw) => {
            let parsed: V25XmssJournalFile = serde_json::from_str(&raw).map_err(|e| {
                format!("corrupt v25 XMSS journal '{}': {e}", journal_path.display())
            })?;
            if parsed.version != V25_JOURNAL_VERSION {
                return Err(format!(
                    "unsupported v25 XMSS journal version {} in '{}'",
                    parsed.version,
                    journal_path.display()
                ));
            }
            Ok(parsed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(V25XmssJournalFile {
            version: V25_JOURNAL_VERSION,
            entries: BTreeMap::new(),
        }),
        Err(e) => Err(format!("read v25 XMSS journal '{}': {e}", journal_path.display())),
    }
}

/// Locks all distinct PQ signer key directories in fixed sorted path order, runs atomic
/// all-or-nothing pre-checks across EVERY signer BEFORE mutating any `.xmss-journal.json` on disk,
/// and then performs fail-safe per-directory atomic file persistence before any signature is produced.
///
/// Cross-directory persistence is fail-safe rather than multi-directory ACID: if persisting a later
/// directory fails after an earlier directory committed, zero signatures are returned and the earlier
/// directory conservatively advances by at most 1 unused leaf while live TA `ta_next` reconciles
/// cleanly on retry without ever reusing an XMSS leaf.
pub(crate) fn reserve_v25_admin_leaves_atomic(
    requests: &[PendingSignerLeaf<'_>],
    gvr: &Root,
    chain_id: u64,
    confirms: &ConfirmLeafJumps,
) -> Result<BTreeMap<u8, u32>, String> {
    reserve_v25_admin_leaves_with_writer(requests, gvr, chain_id, confirms, write_private_file_atomic)
}

/// Core implementation of [`reserve_v25_admin_leaves_atomic`] with injectable per-directory writer
/// for deterministic mid-commit I/O failure testing.
pub fn reserve_v25_admin_leaves_with_writer<F>(
    requests: &[PendingSignerLeaf<'_>],
    gvr: &Root,
    chain_id: u64,
    confirms: &ConfirmLeafJumps,
    mut write_journal: F,
) -> Result<BTreeMap<u8, u32>, String>
where
    F: FnMut(&Path, &[u8]) -> Result<(), String>,
{
    if requests.is_empty() {
        return Ok(BTreeMap::new());
    }
    let pq_count = requests.len();
    let gvr_hex = hex::encode(gvr);

    // 1. Canonicalize & sort distinct key directories so lock acquisition order is globally fixed.
    let mut resolved_dirs: Vec<PathBuf> = Vec::with_capacity(pq_count);
    let mut unique_dirs: Vec<PathBuf> = Vec::new();
    for req in requests {
        let dir = canonical_lock_dir(&req.key_dir)?;
        if !unique_dirs.contains(&dir) {
            unique_dirs.push(dir.clone());
        }
        resolved_dirs.push(dir);
    }
    unique_dirs.sort();

    // Acquire all directory locks in deterministic sorted order.
    let mut _locks = Vec::with_capacity(unique_dirs.len());
    for dir in &unique_dirs {
        _locks.push(acquire_v25_journal_lock(dir)?);
    }

    // Load all distinct journal files into memory (0 disk writes yet).
    let mut journals: BTreeMap<PathBuf, V25XmssJournalFile> = BTreeMap::new();
    for dir in &unique_dirs {
        journals.insert(dir.clone(), load_v25_journal(&v25_journal_path(dir))?);
    }

    // 2. Pre-check & stage ALL signers in deterministic signer_index order (0 disk writes yet).
    let mut order: Vec<usize> = (0..pq_count).collect();
    order.sort_by_key(|&i| requests[i].signer_index);

    let mut reserved: BTreeMap<u8, u32> = BTreeMap::new();
    let mut warnings: Vec<(String, u64, u64, u32)> = Vec::new();
    for i in order {
        let req = &requests[i];
        let dir = &resolved_dirs[i];
        let journal_path = v25_journal_path(dir);
        let journal = journals.get_mut(dir).unwrap();
        let entry = journal
            .entries
            .entry(req.xmss_pk_hex.clone())
            .or_insert_with(|| V25XmssJournalEntry {
                xmss_pk_hex: req.xmss_pk_hex.clone(),
                log_lifetime: req.log_lifetime,
                gvr_hex: gvr_hex.clone(),
                chain_id,
                last_used_leaf: None,
                used_leaves: BTreeMap::new(),
            });
        if entry.xmss_pk_hex != req.xmss_pk_hex || entry.log_lifetime != req.log_lifetime {
            return Err(format!(
                "v25 XMSS journal entry mismatch in '{}' for key {}",
                journal_path.display(),
                req.xmss_pk_hex
            ));
        }
        if entry.gvr_hex != gvr_hex || entry.chain_id != chain_id {
            return Err(format!(
                "refusing to reuse v25 PQ admin key across different (gvr, chain_id) in '{}'",
                journal_path.display()
            ));
        }
        if let Some(&max_recorded) = entry.used_leaves.keys().next_back() {
            if entry.last_used_leaf.is_none_or(|last| last < max_recorded) {
                return Err("corrupt v25 XMSS journal: last_used_leaf < max recorded leaf".into());
            }
        }
        let local_next = match entry.last_used_leaf {
            Some(l) => l.checked_add(1).ok_or("v25 admin XMSS leaf space exhausted")?,
            None => 0,
        };
        let ta_next = match req.ta_last_leaf {
            Some(l) => l.checked_add(1).ok_or("v25 admin XMSS leaf space exhausted")?,
            None => 0,
        };
        if ta_next > local_next.saturating_add(MAX_AUTO_SYNC_GAP) {
            let confirmed = confirms.resolve_for_signer(req.signer_index, pq_count)?;
            if confirmed != Some(ta_next) {
                let gap = ta_next.saturating_sub(local_next);
                let hint = if pq_count > 1 {
                    format!("--confirm-xmss-leaf-jump {}:{ta_next}", req.signer_index)
                } else {
                    format!("--confirm-xmss-leaf-jump {ta_next}")
                };
                return Err(format!(
                    "SECURITY ALERT: signer {} TA reported admin XMSS next leaf {ta_next} jumps {gap} leaves ahead of local journal next leaf {local_next} (max auto-sync gap = {MAX_AUTO_SYNC_GAP}); possible compromised REE leaf-poisoning DoS or stale host journal. Verify TA status out-of-band and re-run with {hint} if intentional",
                    req.signer_index
                ));
            }
        }
        let leaf = local_next.max(ta_next);
        let max_leaves = 1u64 << req.log_lifetime;
        if u64::from(leaf) >= max_leaves {
            return Err(format!(
                "v25 admin XMSS leaf {leaf} exhausted tree capacity (2^{} = {max_leaves})",
                req.log_lifetime
            ));
        }
        if entry.used_leaves.contains_key(&leaf) {
            return Err(format!("refusing to reuse v25 admin XMSS leaf {leaf}"));
        }
        entry.used_leaves.insert(leaf, hex::encode(req.message));
        entry.last_used_leaf = Some(leaf);
        reserved.insert(req.signer_index, leaf);

        let remaining = max_leaves.saturating_sub(u64::from(leaf) + 1);
        if remaining <= (max_leaves / 10).max(16) {
            warnings.push((req.xmss_pk_hex.clone(), remaining, max_leaves, leaf));
        }
    }

    // 3. All signers passed atomic pre-check -> persist each distinct directory fail-safely
    // (atomic temp-file + fsync + rename per directory; zero signatures emitted if any write fails).
    for (dir, journal) in &journals {
        let serialized = serde_json::to_string_pretty(journal)
            .map_err(|e| format!("serialize journal: {e}"))?;
        write_journal(&v25_journal_path(dir), serialized.as_bytes())?;
    }
    for (pk_hex, remaining, max_leaves, leaf) in warnings {
        let _ = writeln!(
            std::io::stderr(),
            "WARNING: v25 PQ admin key {pk_hex} has only {remaining}/{max_leaves} leaves remaining (leaf {leaf} used); schedule admin key rotation via `v25-rotate-policy`"
        );
    }
    Ok(reserved)
}
