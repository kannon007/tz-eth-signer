//! Hybrid `Ed25519 + leanXMSS v0.25` M-of-N admin signer for V5 governance (`TZ-SIGNER-ADMIN-V6`)
//! and clean-slate `CMD_INIT_V25` self-signatures (`TZ-INIT-ID-V5`).
//!
//! Enforces crash-safe, lock-protected monotonic XMSS leaf journaling using
//! `<key_dir>/.xmss-journal.lock` and atomic `<key_dir>/.xmss-journal.json` persistence
//! BEFORE producing any XMSS signature.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request, init_v25_xmss_message,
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
pub use crate::v25_admin_journal::{
    v25_journal_lock_path, v25_journal_path, V25XmssJournalEntry, V25XmssJournalFile,
    MAX_AUTO_SYNC_GAP,
};
use crate::v25_admin_journal::reserve_v25_admin_leaf;

/// Default pruned tree log-lifetime (`2^10 = 1,024` admin signatures) when omitted in `AdminKeyFile`.
pub const DEFAULT_V25_ADMIN_LOG_LIFETIME: u8 = 10;
/// Maximum supported pruned admin XMSS log-lifetime (`2^16` leaves).
pub const MAX_V25_ADMIN_LOG_LIFETIME: u8 = 16;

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

fn sign_xmss_v25_for_signer(
    signer: &LoadedAdminSigner,
    gvr: &Root,
    chain_id: u64,
    ta_last_leaf: Option<u32>,
    confirm_xmss_leaf_jump: Option<u32>,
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
        confirm_xmss_leaf_jump,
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
    confirm_xmss_leaf_jump: Option<u32>,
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
            confirm_xmss_leaf_jump,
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

/// Builds a canonical M-of-N hardware-bound `TZ-SIGNER-ADMIN-V6`-signed `AdminCommandEnvelopeV25`
/// wire frame supporting hybrid `Ed25519 + leanXMSS v0.25` admin keys with atomic persistent journaling.
#[allow(clippy::too_many_arguments)]
pub fn sign_v25_admin_action(
    device_attest_pk: &[u8; 32],
    init_id: &[u8; 32],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    ta_admin_xmss_last_leaves: &[Option<u32>],
    confirm_xmss_leaf_jump: Option<u32>,
    action: &AdminActionV25,
    signers: &[LoadedAdminSigner],
) -> Result<Vec<u8>, String> {
    if *device_attest_pk == [0u8; 32] || *init_id == [0u8; 32] {
        return Err(
            "refusing to sign TZ-SIGNER-ADMIN-V6 command: TA device_attest_pk or init_id is all-zero"
                .into(),
        );
    }
    validate_v25_signers(signers)?;
    let raw_action =
        postcard::to_allocvec(action).map_err(|e| format!("encode v25 action: {e}"))?;
    let digest = compute_admin_signing_digest_v6(
        device_attest_pk,
        init_id,
        gvr,
        chain_id,
        network_class,
        nonce,
        &raw_action,
    );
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
        let xmss_sig = sign_xmss_v25_for_signer(
            s,
            gvr,
            chain_id,
            ta_last,
            confirm_xmss_leaf_jump,
            &xmss_msg,
        )?;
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
