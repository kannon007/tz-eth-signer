//! Hybrid `Ed25519 + leanXMSS v0.25` M-of-N admin signer for V5 governance (`TZ-SIGNER-ADMIN-V5`)
//! and clean-slate `CMD_INIT_V25` self-signatures (`TZ-INIT-ID-V5`).
//!
//! Enforces crash-safe, lock-protected monotonic XMSS leaf journaling using
//! `<key_dir>/.xmss-journal.lock` (atomic `create_new` + OS file lock) and atomic
//! `<key_dir>/.xmss-journal.json` persistence BEFORE producing any XMSS signature.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v5, compute_init_id_v5_for_request, init_v25_xmss_message,
};
use tz_signer_core::crypto::xmss_v25;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_wire::commands::{AdminCommandEnvelopeV25, InitRequestV25};
use tz_signer_wire::pq_v25::{
    AdminActionV25, AdminKeyV25, AdminSignatureV25, LeanXmssV25PublicKey, LeanXmssV25Signature,
    V25_PUBLIC_KEY_LEN,
};
use tz_signer_wire::{encode_frame, NetworkClass, Root, MAX_ADMIN_SIGNERS};
use zeroize::Zeroizing;

use crate::ceremony::{parse_hex_fixed, random_bytes_32, AdminKeyFile, LoadedAdminSigner};
use crate::client::write_private_file_atomic;

/// Default pruned tree log-lifetime (`2^8 = 256` admin signatures) when omitted in `AdminKeyFile`.
pub const DEFAULT_V25_ADMIN_LOG_LIFETIME: u8 = 8;
/// Maximum supported pruned admin XMSS log-lifetime (`2^16` leaves).
pub const MAX_V25_ADMIN_LOG_LIFETIME: u8 = 16;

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

/// Derives a v0.25 `leanXMSS` public key and `Zeroizing` pruned tree cache from a 32-byte seed.
pub fn derive_v25_admin_xmss(
    seed: &[u8; 32],
    log_lifetime: u8,
) -> Result<(LeanXmssV25PublicKey, Zeroizing<Vec<u8>>), String> {
    if log_lifetime > MAX_V25_ADMIN_LOG_LIFETIME {
        return Err(format!(
            "v25 admin xmss_log_lifetime {log_lifetime} > {MAX_V25_ADMIN_LOG_LIFETIME}"
        ));
    }
    let (pk, cache) = lean_xmss_v25::generate_from_seed_log_lifetime(seed, log_lifetime)
        .ok_or_else(|| format!("v25 admin XMSS keygen failed for log_lifetime={log_lifetime}"))?;
    Ok((
        LeanXmssV25PublicKey::from_bytes(pk.to_bytes()),
        Zeroizing::new(cache),
    ))
}

/// Generates a hybrid `Ed25519` (+ optional `leanXMSS v0.25`) admin keyfile atomically (mode 0600).
pub fn generate_v25_admin_keyfile(
    out: &Path,
    pq: bool,
    log_lifetime: u8,
    force: bool,
) -> Result<Value, String> {
    if !force && out.symlink_metadata().is_ok() {
        return Err(format!("refusing to overwrite '{}' without --force", out.display()));
    }
    let ed_seed = random_bytes_32()?;
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let (xmss_seed_hex, xmss_pk_hex, xmss_log_lifetime) = if pq {
        let xs = random_bytes_32()?;
        let (xpk, _cache) = derive_v25_admin_xmss(&xs, log_lifetime)?;
        (
            Some(hex::encode(xs.as_slice())),
            Some(encode_hex_0x(xpk.as_bytes())),
            Some(log_lifetime),
        )
    } else {
        (None, None, None)
    };
    let kf = AdminKeyFile {
        ed25519_seed_hex: hex::encode(ed_seed.as_slice()),
        xmss_seed_hex,
        xmss_log_lifetime,
    };
    let serialized = Zeroizing::new(serde_json::to_string_pretty(&kf).map_err(|e| e.to_string())?);
    write_private_file_atomic(out, serialized.as_bytes())?;
    let ed_hex = encode_hex_0x(&ed_pk);
    let admin_key_spec = match &xmss_pk_hex {
        Some(xpk) => format!("{ed_hex}:{xpk}"),
        None => ed_hex.clone(),
    };
    Ok(json!({
        "ed25519_pk": ed_hex,
        "xmss_pk": xmss_pk_hex,
        "xmss_log_lifetime": xmss_log_lifetime,
        "admin_key_spec": admin_key_spec,
        "key_file": out.display().to_string(),
    }))
}

/// Parses `--v25-admin-key <ed25519_pk_32b_hex>[:<xmss_v25_pk_40b_hex>]` into an `AdminKeyV25`.
pub fn parse_v25_admin_key_spec(spec: &str) -> Result<AdminKeyV25, String> {
    match spec.split_once(':') {
        Some((ed, xmss)) => {
            let xmss_bytes = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(xmss, "v25 admin xmss_pk")?;
            Ok(AdminKeyV25 {
                ed25519_pk: parse_hex_fixed::<32>(ed, "v25 admin ed25519_pk")?,
                xmss: Some(LeanXmssV25PublicKey::from_bytes(xmss_bytes)),
            })
        }
        None => Ok(AdminKeyV25 {
            ed25519_pk: parse_hex_fixed::<32>(spec, "v25 admin ed25519_pk")?,
            xmss: None,
        }),
    }
}

fn validate_v25_signers(signers: &[LoadedAdminSigner]) -> Result<(), String> {
    if signers.is_empty() || signers.len() > MAX_ADMIN_SIGNERS {
        return Err(format!("expected 1..={MAX_ADMIN_SIGNERS} admin signers"));
    }
    let mut seen = HashSet::with_capacity(signers.len());
    for s in signers {
        if usize::from(s.signer_index) >= MAX_ADMIN_SIGNERS {
            return Err(format!("signer_index {} >= {MAX_ADMIN_SIGNERS}", s.signer_index));
        }
        if !seen.insert(s.signer_index) {
            return Err(format!("duplicate admin signer_index {}", s.signer_index));
        }
        if s.xmss_seed.is_some() && s.journal_path.is_none() {
            return Err(format!(
                "PQ admin signer {} must be loaded via file:<path> or @<path> for persistent leaf journaling",
                s.signer_index
            ));
        }
    }
    Ok(())
}

fn signer_key_dir(signer: &LoadedAdminSigner) -> Result<PathBuf, String> {
    let jpath = signer
        .journal_path
        .as_deref()
        .ok_or_else(|| format!("missing file path for PQ admin signer {}", signer.signer_index))?;
    Ok(jpath
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf())
}

fn reserve_v25_admin_leaf(
    key_dir: &Path,
    xmss_pk_hex: &str,
    log_lifetime: u8,
    gvr: &Root,
    chain_id: u64,
    ta_last_leaf: Option<u32>,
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
    Ok(leaf)
}

fn sign_xmss_v25_for_signer(
    signer: &LoadedAdminSigner,
    gvr: &Root,
    chain_id: u64,
    ta_last_leaf: Option<u32>,
    message: &[u8; 40],
) -> Result<Option<LeanXmssV25Signature>, String> {
    let Some(ref xseed) = signer.xmss_seed else {
        return Ok(None);
    };
    let log_lifetime = signer.xmss_log_lifetime.unwrap_or(DEFAULT_V25_ADMIN_LOG_LIFETIME);
    let key_dir = signer_key_dir(signer)?;
    let (pk, cache) = derive_v25_admin_xmss(xseed, log_lifetime)?;
    let xmss_pk_hex = hex::encode(pk.as_bytes());
    let leaf = reserve_v25_admin_leaf(
        &key_dir,
        &xmss_pk_hex,
        log_lifetime,
        gvr,
        chain_id,
        ta_last_leaf,
        message,
    )?;
    let sig = xmss_v25::sign_from_seed_cache(xseed, &pk, cache.as_slice(), message, leaf)
        .map_err(|e| format!("v25 admin XMSS sign failed at leaf {leaf}: {e}"))?;
    xmss_v25::verify(&pk, message, &sig)
        .map_err(|e| format!("v25 admin XMSS local self-verify failed at leaf {leaf}: {e}"))?;
    Ok(Some(sig))
}

/// Populates M-of-N self-signatures over `TZ-INIT-ID-V5` on `req` (Ed25519 + optional v25 XMSS)
/// and returns the computed `init_id`.
pub fn sign_v25_init_request(
    req: &mut InitRequestV25,
    ta_admin_xmss_last_leaves: &[Option<u32>],
    signers: &[LoadedAdminSigner],
) -> Result<[u8; 32], String> {
    validate_v25_signers(signers)?;
    let init_id =
        compute_init_id_v5_for_request(req).map_err(|e| format!("compute init_id_v5: {e}"))?;
    let xmss_msg = init_v25_xmss_message(&init_id);

    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        let ed_sk = SigningKey::from_bytes(&s.ed25519_seed);
        let ed25519_sig = ed_sk.sign(&init_id).to_bytes();
        let ta_last = ta_admin_xmss_last_leaves
            .get(usize::from(s.signer_index))
            .copied()
            .flatten();
        let xmss_sig = sign_xmss_v25_for_signer(
            s,
            &req.genesis_validators_root,
            req.chain_id,
            ta_last,
            &xmss_msg,
        )?;
        signatures.push(AdminSignatureV25 {
            signer_index: s.signer_index,
            ed25519_sig,
            xmss_sig,
        });
    }
    signatures.sort_by_key(|s| s.signer_index);
    req.admin_signatures = signatures;
    Ok(init_id)
}

/// Builds a canonical M-of-N `TZ-SIGNER-ADMIN-V5`-signed `AdminCommandEnvelopeV25` wire frame
/// supporting hybrid `Ed25519 + leanXMSS v0.25` admin keys with atomic persistent journaling.
pub fn sign_v25_admin_action(
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    ta_admin_xmss_last_leaves: &[Option<u32>],
    action: &AdminActionV25,
    signers: &[LoadedAdminSigner],
) -> Result<Vec<u8>, String> {
    validate_v25_signers(signers)?;
    let raw_action =
        postcard::to_allocvec(action).map_err(|e| format!("encode v25 action: {e}"))?;
    let digest = compute_admin_signing_digest_v5(gvr, chain_id, network_class, nonce, &raw_action);
    let mut xmss_msg = [0u8; 40];
    xmss_msg[..32].copy_from_slice(&digest);
    xmss_msg[32..].copy_from_slice(&nonce.to_be_bytes());

    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        let ed_sk = SigningKey::from_bytes(&s.ed25519_seed);
        let ed25519_sig = ed_sk.sign(&digest).to_bytes();
        let ta_last = ta_admin_xmss_last_leaves
            .get(usize::from(s.signer_index))
            .copied()
            .flatten();
        let xmss_sig = sign_xmss_v25_for_signer(s, gvr, chain_id, ta_last, &xmss_msg)?;
        signatures.push(AdminSignatureV25 {
            signer_index: s.signer_index,
            ed25519_sig,
            xmss_sig,
        });
    }
    signatures.sort_by_key(|s| s.signer_index);
    let env = AdminCommandEnvelopeV25 { nonce, raw_action, signatures };
    encode_frame(&env).map_err(|e| format!("encode AdminCommandEnvelopeV25: {e}"))
}
