//! Hybrid `Ed25519 + leanXMSS` M-of-N admin signing with atomic persistent used-leaf journal,
//! `HKDF(X25519 || pq_psk)` AEAD key import/backup envelopes, and strict Beacon API / PQ exit formatting.

use std::collections::{BTreeMap, HashSet};
#[cfg(test)]
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use tz_signer_core::crypto::admin_auth::{
    compute_admin_signing_digest, encrypt_pq_envelope, X25519SecretKey,
};
use tz_signer_wire::{
    encode_frame, AdminAction, AdminCommandEnvelope, AdminKey, AdminSignature, Bytes32, Bytes96,
    EncryptedKeyBundle, KeyImportSecret, NetworkClass, Root, BACKUP_DOMAIN_PREFIX,
    IMPORT_KEY_DOMAIN_PREFIX, MAX_ADMIN_SIGNERS,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::client::{load_secret_string, secret_source_file_path};

/// Local secret admin key file holding Ed25519 seed and optional Post-Quantum `leanXMSS` seed.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AdminKeyFile {
    pub ed25519_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmss_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmss_log_lifetime: Option<u8>,
}

/// Crash-atomic monotonic used-leaf journal persisted beside `AdminKeyFile` BEFORE returning
/// any hybrid PQ admin `leanXMSS` signature so failed/retried commands NEVER reuse a WOTS+C leaf.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminXmssJournal {
    pub version: u32,
    pub xmss_pk_hex: String,
    pub gvr_hex: String,
    pub chain_id: u64,
    pub next_leaf: u32,
    pub last_digest_per_leaf: BTreeMap<u32, String>,
}

/// Loaded in-memory admin signing credentials (scrubbed on drop).
pub struct LoadedAdminSigner {
    pub signer_index: u8,
    pub ed25519_seed: Zeroizing<[u8; 32]>,
    pub xmss_seed: Option<Zeroizing<[u8; 32]>>,
    pub xmss_log_lifetime: Option<u8>,
    pub journal_path: Option<PathBuf>,
}

pub fn journal_path_for_key_file(key_path: &Path) -> PathBuf {
    let mut os = key_path.as_os_str().to_os_string();
    os.push(".xmss-journal.json");
    PathBuf::from(os)
}

pub fn random_bytes_32() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut out = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(out.as_mut()).map_err(|e| format!("CSPRNG failed: {e}"))?;
    Ok(out)
}

pub fn parse_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let s = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
    if s.len() != N * 2 {
        return Err(format!("{label}: expected {N} bytes ({} hex chars), got {}", N * 2, s.len()));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("{label}: invalid hex: {e}"))?;
    Ok(out)
}

/// Parses `--admin-key <ed25519_pk_hex>[:<xmss_pk_hex>]` into an `AdminKey`.
pub fn parse_admin_key_spec(spec: &str) -> Result<AdminKey, String> {
    match spec.split_once(':') {
        Some((ed, xmss)) => Ok(AdminKey {
            ed25519_pk: parse_hex_fixed::<32>(ed, "admin ed25519_pk")?,
            xmss_pk: Some(parse_hex_fixed::<32>(xmss, "admin xmss_pk")?),
        }),
        None => Ok(AdminKey {
            ed25519_pk: parse_hex_fixed::<32>(spec, "admin ed25519_pk")?,
            xmss_pk: None,
        }),
    }
}

/// Loads `--signer <idx>:<secret_src>` where `<secret_src>` holds either a 32B hex Ed25519 seed
/// or a JSON `AdminKeyFile` (`ed25519_seed_hex` + optional `xmss_seed_hex`).
pub fn load_signer_spec(spec: &str) -> Result<LoadedAdminSigner, String> {
    let (idx_s, src) = spec
        .split_once(':')
        .ok_or_else(|| "invalid --signer format (expected <index>:<env:|file:|@|->)".to_string())?;
    let signer_index: u8 = idx_s
        .parse()
        .map_err(|_| format!("invalid signer index '{idx_s}'"))?;
    if usize::from(signer_index) >= MAX_ADMIN_SIGNERS {
        return Err(format!("signer_index {signer_index} >= {MAX_ADMIN_SIGNERS}"));
    }
    let journal_path = secret_source_file_path(src).map(|p| journal_path_for_key_file(&p));
    let text = load_secret_string(src, "signer-key")?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let kf: AdminKeyFile =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid AdminKeyFile JSON: {e}"))?;
        let ed = Zeroizing::new(parse_hex_fixed::<32>(&kf.ed25519_seed_hex, "ed25519_seed_hex")?);
        let xmss = match &kf.xmss_seed_hex {
            Some(s) if !s.is_empty() => Some(Zeroizing::new(parse_hex_fixed::<32>(s, "xmss_seed_hex")?)),
            _ => None,
        };
        Ok(LoadedAdminSigner {
            signer_index,
            ed25519_seed: ed,
            xmss_seed: xmss,
            xmss_log_lifetime: kf.xmss_log_lifetime,
            journal_path,
        })
    } else {
        let ed = Zeroizing::new(parse_hex_fixed::<32>(trimmed, "ed25519_seed")?);
        Ok(LoadedAdminSigner {
            signer_index,
            ed25519_seed: ed,
            xmss_seed: None,
            xmss_log_lifetime: None,
            journal_path,
        })
    }
}

#[cfg(test)]
fn journal_lock_path(journal_path: &Path) -> PathBuf {
    if journal_path.extension().and_then(|e| e.to_str()) == Some("json") {
        journal_path.with_extension("lock")
    } else {
        let mut os = journal_path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }
}

#[cfg(test)]
fn acquire_journal_lock(journal_path: &Path) -> Result<File, String> {
    let lock_path = journal_lock_path(journal_path);
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("open admin XMSS journal lock '{}': {e}", lock_path.display()))?;
    file.lock()
        .map_err(|e| format!("lock admin XMSS journal '{}': {e}", lock_path.display()))?;
    Ok(file)
}

#[cfg(test)]
fn reserve_admin_xmss_leaf(
    journal_path: &Path,
    xmss_pk_hex: &str,
    gvr: &Root,
    chain_id: u64,
    ta_last_leaf: Option<u32>,
    digest: &Root,
) -> Result<u32, String> {
    // Serialize concurrent CLI processes/threads sharing one PQ key file across the entire
    // read -> validate -> reserve -> atomic-replace critical section (prevents WOTS+C leaf reuse).
    let _lock_guard = acquire_journal_lock(journal_path)?;
    let gvr_hex = hex::encode(gvr);
    let ta_floor = match ta_last_leaf {
        Some(last) => last.checked_add(1).ok_or("admin XMSS leaf space exhausted")?,
        None => 1,
    };
    let mut journal = match fs::read_to_string(journal_path) {
        Ok(raw) => {
            let j: AdminXmssJournal = serde_json::from_str(&raw)
                .map_err(|e| format!("corrupt admin XMSS journal '{}': {e}", journal_path.display()))?;
            if j.version != 1 || j.xmss_pk_hex != xmss_pk_hex {
                return Err(format!("admin XMSS journal '{}' does not match signer key", journal_path.display()));
            }
            if j.gvr_hex != gvr_hex || j.chain_id != chain_id {
                return Err(format!(
                    "refusing to reuse admin XMSS key across different (gvr, chain_id) in '{}'",
                    journal_path.display()
                ));
            }
            if let Some(&max_used) = j.last_digest_per_leaf.keys().next_back() {
                if j.next_leaf <= max_used {
                    return Err("corrupt admin XMSS journal: next_leaf <= max recorded leaf".into());
                }
            }
            j
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => AdminXmssJournal {
            version: 1,
            xmss_pk_hex: xmss_pk_hex.to_string(),
            gvr_hex,
            chain_id,
            next_leaf: 1,
            last_digest_per_leaf: BTreeMap::new(),
        },
        Err(e) => return Err(format!("read admin XMSS journal '{}': {e}", journal_path.display())),
    };

    let leaf = journal.next_leaf.max(ta_floor);
    let digest_hex = hex::encode(digest);
    if journal.last_digest_per_leaf.contains_key(&leaf) {
        return Err(format!("refusing to reuse admin XMSS leaf {leaf}"));
    }
    journal.last_digest_per_leaf.insert(leaf, digest_hex);
    journal.next_leaf = leaf.checked_add(1).ok_or("admin XMSS leaf space exhausted")?;
    let serialized = serde_json::to_string_pretty(&journal).map_err(|e| format!("serialize journal: {e}"))?;
    crate::client::write_private_file_atomic(journal_path, serialized.as_bytes())?;
    Ok(leaf)
}

/// Signs an `AdminAction` with 1..=7 hybrid `Ed25519 + leanXMSS` signers, persisting an atomic
/// monotonic used-leaf journal beside each PQ `AdminKeyFile` BEFORE releasing any XMSS signature.
pub fn sign_admin_action(
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    admin_xmss_last_leaves: &[Option<u32>],
    action: &AdminAction,
    signers: &[LoadedAdminSigner],
) -> Result<Vec<u8>, String> {
    if signers.is_empty() || signers.len() > MAX_ADMIN_SIGNERS {
        return Err(format!("expected 1..={MAX_ADMIN_SIGNERS} admin signers"));
    }
    #[cfg(not(test))]
    {
        let _ = admin_xmss_last_leaves;
        if signers.iter().any(|s| s.xmss_seed.is_some()) {
            return Err("legacy hybrid admin signing disabled".into());
        }
    }
    let mut seen_indices = HashSet::with_capacity(signers.len());
    for s in signers {
        if usize::from(s.signer_index) >= MAX_ADMIN_SIGNERS {
            return Err(format!("signer_index {} >= {MAX_ADMIN_SIGNERS}", s.signer_index));
        }
        if !seen_indices.insert(s.signer_index) {
            return Err(format!("duplicate admin signer_index {}", s.signer_index));
        }
        if s.xmss_seed.is_some() && s.journal_path.is_none() {
            return Err(format!(
                "PQ admin signer {} must be loaded via file:<path> or @<path> for persistent leaf journaling",
                s.signer_index
            ));
        }
    }

    let raw_action = postcard::to_allocvec(action).map_err(|e| format!("encode action: {e}"))?;
    let digest = compute_admin_signing_digest(gvr, chain_id, network_class, nonce, &raw_action);

    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        let ed_sk = SigningKey::from_bytes(&s.ed25519_seed);
        let ed25519_sig = ed_sk.sign(&digest).to_bytes();
        #[cfg(not(test))]
        let xmss_sig = None;
        #[cfg(test)]
        let xmss_sig = if let Some(ref xseed) = s.xmss_seed {
            let jpath = s.journal_path.as_deref().ok_or("missing journal path for PQ admin signer")?;
            let (xsk, xpk) = lean_xmss::key_gen(xseed);
            let xpk_hex = hex::encode(xpk.to_bytes());
            let ta_last = admin_xmss_last_leaves.get(usize::from(s.signer_index)).copied().flatten();
            let leaf = reserve_admin_xmss_leaf(jpath, &xpk_hex, gvr, chain_id, ta_last, &digest)?;
            let sig = lean_xmss::sign(&xsk, &digest, leaf).to_bytes().to_vec();
            drop(xsk);
            Some(sig)
        } else {
            None
        };
        signatures.push(AdminSignature {
            signer_index: s.signer_index,
            ed25519_sig,
            xmss_sig,
        });
    }
    signatures.sort_by_key(|s| s.signer_index);
    let env = AdminCommandEnvelope { nonce, raw_action, signatures };
    encode_frame(&env).map_err(|e| format!("encode AdminCommandEnvelope: {e}"))
}

/// Seals a `KeyImportSecret` into a quantum-safe `HKDF(X25519 || pq_psk)` ChaCha20-Poly1305 bundle.
#[allow(clippy::too_many_arguments)]
pub fn seal_key_import_bundle(
    scheme_id: u16,
    secret: &KeyImportSecret,
    ta_import_x25519_pk: &Bytes32,
    pq_psk: &Bytes32,
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    admin_nonce: u64,
) -> Result<EncryptedKeyBundle, String> {
    let plaintext = Zeroizing::new(
        postcard::to_allocvec(secret).map_err(|e| format!("encode KeyImportSecret: {e}"))?,
    );
    let eph_sk = random_bytes_32()?;
    let (ephemeral_x25519_pk, ciphertext) = encrypt_pq_envelope(
        IMPORT_KEY_DOMAIN_PREFIX,
        &eph_sk,
        ta_import_x25519_pk,
        pq_psk,
        &plaintext,
        gvr,
        chain_id,
        network_class,
        admin_nonce,
    )
    .map_err(|e| format!("encrypt import envelope: {e}"))?;
    Ok(EncryptedKeyBundle { ephemeral_x25519_pk, scheme_id, ciphertext })
}

/// Decrypts an `ExportEncryptedBackup` response using the recipient's X25519 SK and `pq_psk`.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_backup_payload(
    recipient_x25519_sk: &Bytes32,
    pq_psk: &Bytes32,
    ephemeral_x25519_pk: &Bytes32,
    ciphertext: &[u8],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    admin_nonce: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let sk = X25519SecretKey::from_bytes(recipient_x25519_sk)
        .map_err(|e| format!("invalid recipient X25519 sk: {e}"))?;
    sk.decrypt_pq_envelope(
        BACKUP_DOMAIN_PREFIX,
        pq_psk,
        ephemeral_x25519_pk,
        ciphertext,
        gvr,
        chain_id,
        network_class,
        admin_nonce,
    )
    .map_err(|e| format!("decrypt backup failed: {e}"))
}

/// Formats strict Ethereum Beacon API / Lido Validator Ejector `SignedVoluntaryExit` JSON (BLS-only).
pub fn format_presigned_exit_json(epoch: u64, validator_index: u64, bls_sig: &Bytes96) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "message": { "epoch": epoch.to_string(), "validator_index": validator_index.to_string() },
        "signature": format!("0x{}", hex::encode(bls_sig)),
    }))
    .unwrap_or_default()
}

/// Formats full pre-signed exit output supporting BLS-only (strict Beacon API), XMSS-only, and Dual schemes.
pub fn format_presigned_exit_file(
    epoch: u64,
    validator_index: u64,
    signing_root: &Root,
    bls_sig: Option<&[u8]>,
    xmss_sig: Option<(u32, &[u8])>,
) -> Result<String, String> {
    match (bls_sig, xmss_sig) {
        (Some(bsig), None) => {
            let fixed: Bytes96 = bsig.try_into().map_err(|_| "invalid BLS signature length")?;
            Ok(format_presigned_exit_json(epoch, validator_index, &fixed))
        }
        (bls_opt, Some((leaf_index, xsig))) => {
            let mut obj = serde_json::json!({
                "message": { "epoch": epoch.to_string(), "validator_index": validator_index.to_string() },
                "signing_root": format!("0x{}", hex::encode(signing_root)),
                "xmss_signature": { "leaf_index": leaf_index, "signature": format!("0x{}", hex::encode(xsig)) },
            });
            if let Some(bsig) = bls_opt {
                obj["signature"] = serde_json::Value::String(format!("0x{}", hex::encode(bsig)));
            }
            serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())
        }
        (None, None) => Err("TA returned neither BLS nor XMSS signature for pre-signed exit".into()),
    }
}
