//! Hybrid `Ed25519 + leanXMSS(leaf=admin_nonce)` M-of-N admin signing,
//! `HKDF(X25519 || pq_psk)` AEAD key import/backup envelopes, and strict Beacon API exit formatting.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tz_signer_core::crypto::admin_auth::{
    compute_admin_signing_digest, encrypt_pq_envelope, X25519SecretKey,
};
use tz_signer_wire::{
    encode_frame, AdminAction, AdminCommandEnvelope, AdminKey, AdminSignature, Bytes32, Bytes96,
    EncryptedKeyBundle, KeyImportSecret, NetworkClass, Root, BACKUP_DOMAIN_PREFIX,
    IMPORT_KEY_DOMAIN_PREFIX, MAX_ADMIN_SIGNERS,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::client::load_secret_string;

/// Local secret admin key file holding Ed25519 seed and optional Post-Quantum `leanXMSS` seed.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AdminKeyFile {
    pub ed25519_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmss_seed_hex: Option<String>,
}

/// Loaded in-memory admin signing credentials (scrubbed on drop).
pub struct LoadedAdminSigner {
    pub signer_index: u8,
    pub ed25519_seed: Zeroizing<[u8; 32]>,
    pub xmss_seed: Option<Zeroizing<[u8; 32]>>,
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
        Ok(LoadedAdminSigner { signer_index, ed25519_seed: ed, xmss_seed: xmss })
    } else {
        let ed = Zeroizing::new(parse_hex_fixed::<32>(trimmed, "ed25519_seed")?);
        Ok(LoadedAdminSigner { signer_index, ed25519_seed: ed, xmss_seed: None })
    }
}

/// Signs an `AdminAction` with 1..=7 hybrid `Ed25519 + leanXMSS(leaf = admin_nonce)` signers
/// and returns the canonical `TZV4`-framed `AdminCommandEnvelope`.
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
    let raw_action = postcard::to_allocvec(action).map_err(|e| format!("encode action: {e}"))?;
    let digest = compute_admin_signing_digest(gvr, chain_id, network_class, nonce, &raw_action);
    let leaf = u32::try_from(nonce).map_err(|_| "admin nonce exceeds u32 for leanXMSS leaf")?;

    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        let ed_sk = SigningKey::from_bytes(&s.ed25519_seed);
        let ed25519_sig = ed_sk.sign(&digest).to_bytes();
        let xmss_sig = if let Some(ref xseed) = s.xmss_seed {
            let xsk = cached_admin_xmss_sk(xseed);
            Some(lean_xmss::sign(&xsk, &digest, leaf).to_bytes().to_vec())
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

/// Formats strict Ethereum Beacon API / Lido Validator Ejector `SignedVoluntaryExit` JSON.
pub fn format_presigned_exit_json(epoch: u64, validator_index: u64, bls_sig: &Bytes96) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "message": { "epoch": epoch.to_string(), "validator_index": validator_index.to_string() },
        "signature": format!("0x{}", hex::encode(bls_sig)),
    }))
    .unwrap_or_default()
}

fn cached_admin_xmss_sk(seed: &Bytes32) -> Arc<lean_xmss::LeanXmssExpandedSecretKey> {
    static CACHE: OnceLock<Mutex<HashMap<Bytes32, Arc<lean_xmss::LeanXmssExpandedSecretKey>>>> =
        OnceLock::new();
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&Sha256::digest(seed));
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(sk) = map.lock().unwrap().get(&fp).cloned() {
        return sk;
    }
    let (sk, _) = lean_xmss::key_gen(seed);
    let arc = Arc::new(sk);
    map.lock().unwrap().insert(fp, Arc::clone(&arc));
    arc
}
