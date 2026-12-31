//! M-of-N Ed25519 admin signing (V4.1 BLS), shared `AdminKeyFile` / `LoadedAdminSigner` loaders,
//! `HKDF(X25519 || pq_psk)` AEAD key import/backup envelopes, and strict Beacon API exit formatting.

use std::collections::HashSet;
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

/// Local secret admin key file holding Ed25519 seed and optional V5 `leanXMSS` v0.25 seed.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AdminKeyFile {
    pub ed25519_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmss_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmss_log_lifetime: Option<u8>,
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
    let s = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    if s.len() != N * 2 {
        return Err(format!(
            "{label}: expected {N} bytes ({} hex chars), got {}",
            N * 2,
            s.len()
        ));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("{label}: invalid hex: {e}"))?;
    Ok(out)
}

/// Parses `--admin-key <ed25519_pk_hex>` into an `AdminKey` (rejecting legacy V4 PQ suffix).
pub fn parse_admin_key_spec(spec: &str) -> Result<AdminKey, String> {
    if spec.contains(':') {
        return Err("legacy V4 PQ admin key suffix is not supported; pass Ed25519 pubkey hex only".into());
    }
    Ok(AdminKey {
        ed25519_pk: parse_hex_fixed::<32>(spec, "admin ed25519_pk")?,
        xmss_pk: None,
    })
}

/// Loads `--signer <idx>:<secret_src>` where `<secret_src>` holds either a 32B hex Ed25519 seed
/// or a JSON `AdminKeyFile` (`ed25519_seed_hex` + optional V5 `xmss_seed_hex`).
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
            Some(s) if !s.is_empty() => {
                Some(Zeroizing::new(parse_hex_fixed::<32>(s, "xmss_seed_hex")?))
            }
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

/// Signs an `AdminAction` with 1..=7 Ed25519 admin signers for production BLS V4.1 `CMD_ADMIN`.
pub fn sign_admin_action(
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    action: &AdminAction,
    signers: &[LoadedAdminSigner],
) -> Result<Vec<u8>, String> {
    if signers.is_empty() || signers.len() > MAX_ADMIN_SIGNERS {
        return Err(format!("expected 1..={MAX_ADMIN_SIGNERS} admin signers"));
    }
    if signers.iter().any(|s| s.xmss_seed.is_some()) {
        return Err("legacy V4 hybrid admin signing is removed; use Ed25519 for V4.1 BLS or v25-* commands for V5 PQ".into());
    }
    let mut seen_indices = HashSet::with_capacity(signers.len());
    for s in signers {
        if usize::from(s.signer_index) >= MAX_ADMIN_SIGNERS {
            return Err(format!("signer_index {} >= {MAX_ADMIN_SIGNERS}", s.signer_index));
        }
        if !seen_indices.insert(s.signer_index) {
            return Err(format!("duplicate admin signer_index {}", s.signer_index));
        }
    }

    let raw_action = postcard::to_allocvec(action).map_err(|e| format!("encode action: {e}"))?;
    let digest = compute_admin_signing_digest(gvr, chain_id, network_class, nonce, &raw_action);

    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        let ed_sk = SigningKey::from_bytes(&s.ed25519_seed);
        let ed25519_sig = ed_sk.sign(&digest).to_bytes();
        signatures.push(AdminSignature {
            signer_index: s.signer_index,
            ed25519_sig,
            xmss_sig: None,
        });
    }
    signatures.sort_by_key(|s| s.signer_index);
    let env = AdminCommandEnvelope {
        nonce,
        raw_action,
        signatures,
    };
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
    Ok(EncryptedKeyBundle {
        ephemeral_x25519_pk,
        scheme_id,
        ciphertext,
    })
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

/// Formats BLS pre-signed exit output (strict Beacon API JSON).
pub fn format_presigned_exit_file(
    epoch: u64,
    validator_index: u64,
    bls_sig: Option<&[u8]>,
) -> Result<String, String> {
    let bsig = bls_sig.ok_or("TA returned no BLS signature for pre-signed exit")?;
    let fixed: Bytes96 = bsig.try_into().map_err(|_| "invalid BLS signature length")?;
    Ok(format_presigned_exit_json(epoch, validator_index, &fixed))
}
