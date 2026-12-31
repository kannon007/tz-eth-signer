//! Crash-atomic, OS-locked `.xmss-journal.json` persistence and anti-leaf-poisoning guard
//! for hybrid `Ed25519 + leanXMSS v0.25` V5 admin signers.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tz_signer_wire::Root;

use crate::client::write_private_file_atomic;

/// Maximum automatic forward leaf sync gap (`ta_next - local_next`) permitted without
/// explicit operator confirmation via `--confirm-xmss-leaf-jump <ta_next>`.
pub const MAX_AUTO_SYNC_GAP: u32 = 4;

const V25_JOURNAL_VERSION: u32 = 5;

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

#[allow(clippy::too_many_arguments)]
pub(crate) fn reserve_v25_admin_leaf(
    key_dir: &Path,
    xmss_pk_hex: &str,
    log_lifetime: u8,
    gvr: &Root,
    chain_id: u64,
    ta_last_leaf: Option<u32>,
    confirm_xmss_leaf_jump: Option<u32>,
    message: &[u8; 40],
) -> Result<u32, String> {
    let _lock = acquire_v25_journal_lock(key_dir)?;
    let journal_path = v25_journal_path(key_dir);
    let gvr_hex = hex::encode(gvr);

    let mut journal = match fs::read_to_string(&journal_path) {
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
            parsed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => V25XmssJournalFile {
            version: V25_JOURNAL_VERSION,
            entries: BTreeMap::new(),
        },
        Err(e) => {
            return Err(format!("read v25 XMSS journal '{}': {e}", journal_path.display()));
        }
    };

    let entry = journal
        .entries
        .entry(xmss_pk_hex.to_string())
        .or_insert_with(|| V25XmssJournalEntry {
            xmss_pk_hex: xmss_pk_hex.to_string(),
            log_lifetime,
            gvr_hex: gvr_hex.clone(),
            chain_id,
            last_used_leaf: None,
            used_leaves: BTreeMap::new(),
        });

    if entry.xmss_pk_hex != xmss_pk_hex || entry.log_lifetime != log_lifetime {
        return Err(format!(
            "v25 XMSS journal entry mismatch in '{}' for key {xmss_pk_hex}",
            journal_path.display()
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
    let ta_next = match ta_last_leaf {
        Some(l) => l.checked_add(1).ok_or("v25 admin XMSS leaf space exhausted")?,
        None => 0,
    };
    if ta_next > local_next.saturating_add(MAX_AUTO_SYNC_GAP)
        && confirm_xmss_leaf_jump != Some(ta_next)
    {
        let gap = ta_next.saturating_sub(local_next);
        return Err(format!(
            "SECURITY ALERT: TA reported admin XMSS next leaf {ta_next} jumps {gap} leaves ahead of local journal next leaf {local_next} (max auto-sync gap = {MAX_AUTO_SYNC_GAP}); possible compromised REE leaf-poisoning DoS or stale host journal. Verify TA status out-of-band and re-run with --confirm-xmss-leaf-jump {ta_next} if intentional"
        ));
    }

    let leaf = local_next.max(ta_next);
    let max_leaves = 1u64 << log_lifetime;
    if u64::from(leaf) >= max_leaves {
        return Err(format!(
            "v25 admin XMSS leaf {leaf} exhausted tree capacity (2^{log_lifetime} = {max_leaves})"
        ));
    }
    if entry.used_leaves.contains_key(&leaf) {
        return Err(format!("refusing to reuse v25 admin XMSS leaf {leaf}"));
    }

    entry.used_leaves.insert(leaf, hex::encode(message));
    entry.last_used_leaf = Some(leaf);

    let serialized =
        serde_json::to_string_pretty(&journal).map_err(|e| format!("serialize journal: {e}"))?;
    write_private_file_atomic(&journal_path, serialized.as_bytes())?;

    let remaining = max_leaves.saturating_sub(u64::from(leaf) + 1);
    let warn_threshold = (max_leaves / 10).max(16);
    if remaining <= warn_threshold {
        let _ = writeln!(
            std::io::stderr(),
            "WARNING: v25 PQ admin key {xmss_pk_hex} has only {remaining}/{max_leaves} leaves remaining (leaf {leaf} used); schedule admin key rotation via `v25-rotate-policy`"
        );
    }
    Ok(leaf)
}
