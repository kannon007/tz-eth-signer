//! Hybrid Post-Quantum Admin Authentication (`Ed25519 + leanXMSS(leaf=admin_nonce)`)
//! and Quantum-Safe Key Import / Backup Envelopes (`HKDF-SHA256(X25519 || pq_psk)` + ChaCha20-Poly1305).

use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    AdminPolicy, AdminSignature, Bytes32, Bytes64, NetworkClass, Root, ADMIN_DOMAIN_PREFIX,
    MAX_ADMIN_SIGNERS, XMSS_SIG_LEN,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{xmss, CryptoError};
#[cfg(feature = "experimental-suites")]
pub use crate::crypto::admin_auth_v25::{
    compute_admin_set_hash_v25, compute_admin_signing_digest_v5, compute_admin_signing_digest_v6,
    compute_init_id_v5_for_request, init_v25_xmss_message, validate_admin_policy_v25,
    verify_admin_envelope_v25, verify_admin_signatures_v25, verify_init_v25_self_signatures,
};

/// Zeroizing TA-resident X25519 static secret paired with post-quantum `pq_psk` (Invariant I2).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey {
    raw: Bytes32,
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SecretKey([REDACTED])")
    }
}

impl X25519SecretKey {
    pub fn from_bytes(bytes: &Bytes32) -> Result<Self, CryptoError> {
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidKeyExchange);
        }
        Ok(Self { raw: *bytes })
    }

    pub fn as_secret_bytes(&self) -> &Bytes32 {
        &self.raw
    }

    pub fn public_key(&self) -> Bytes32 {
        let sk = X25519StaticSecret::from(self.raw);
        X25519PublicKey::from(&sk).to_bytes()
    }

    /// Decrypts a variable-length quantum-safe envelope (`HKDF(X25519 || pq_psk)` + ChaCha20-Poly1305)
    /// bound to `(domain, gvr, chain_id, network_class, admin_nonce, ta_pk, eph_pk)`.
    pub fn decrypt_pq_envelope(
        &self,
        domain: &[u8],
        pq_psk: &Bytes32,
        ephemeral_pk: &Bytes32,
        ciphertext: &[u8],
        gvr: &Root,
        chain_id: u64,
        network_class: NetworkClass,
        admin_nonce: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext.len() < 16 {
            return Err(CryptoError::DecryptionFailed);
        }
        let ta_pk = self.public_key();
        let sk = X25519StaticSecret::from(self.raw);
        let shared = sk.diffie_hellman(&X25519PublicKey::from(*ephemeral_pk));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKeyExchange);
        }
        let (key, nonce, aad) = derive_pq_aead_params(
            domain,
            shared.as_bytes(),
            pq_psk,
            gvr,
            chain_id,
            network_class,
            admin_nonce,
            &ta_pk,
            ephemeral_pk,
        )?;

        let pt_len = ciphertext.len() - 16;
        let mut buf = Zeroizing::new(ciphertext[..pt_len].to_vec());
        let tag = Tag::from_slice(&ciphertext[pt_len..]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce.as_slice()), &aad, buf.as_mut_slice(), tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(buf)
    }
}

/// Encrypts a variable-length secret payload with `HKDF(X25519 || pq_psk)` + ChaCha20-Poly1305.
/// Used both by offline `tz-admin-cli` (for import) and in-TA `ExportEncryptedBackup`.
pub fn encrypt_pq_envelope(
    domain: &[u8],
    ephemeral_sk: &Bytes32,
    recipient_pk: &Bytes32,
    pq_psk: &Bytes32,
    plaintext: &[u8],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    admin_nonce: u64,
) -> Result<(Bytes32, Vec<u8>), CryptoError> {
    if bool::from(ephemeral_sk.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidKeyExchange);
    }
    let eph_sk = X25519StaticSecret::from(*ephemeral_sk);
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let shared = eph_sk.diffie_hellman(&X25519PublicKey::from(*recipient_pk));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKeyExchange);
    }
    let (key, nonce, aad) = derive_pq_aead_params(
        domain,
        shared.as_bytes(),
        pq_psk,
        gvr,
        chain_id,
        network_class,
        admin_nonce,
        recipient_pk,
        &eph_pk,
    )?;

    let mut buf = Zeroizing::new(plaintext.to_vec());
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce.as_slice()), &aad, buf.as_mut_slice())
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut out = Vec::with_capacity(buf.len() + 16);
    out.extend_from_slice(buf.as_slice());
    out.extend_from_slice(tag.as_slice());
    Ok((eph_pk, out))
}

#[allow(clippy::too_many_arguments)]
fn derive_pq_aead_params(
    domain: &[u8],
    x25519_shared: &[u8; 32],
    pq_psk: &Bytes32,
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    admin_nonce: u64,
    recipient_pk: &Bytes32,
    ephemeral_pk: &Bytes32,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>, Vec<u8>), CryptoError> {
    // IKM = X25519_shared (32B) || pq_psk (32B) -> immune to Harvest-Now-Decrypt-Later.
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519_shared);
    ikm[32..64].copy_from_slice(pq_psk);

    let mut salt = [0u8; 105];
    salt[0..32].copy_from_slice(gvr);
    salt[32..40].copy_from_slice(&chain_id.to_le_bytes());
    salt[40] = network_class as u8;
    salt[41..73].copy_from_slice(recipient_pk);
    salt[73..105].copy_from_slice(ephemeral_pk);

    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_slice());
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(domain, okm.as_mut_slice())
        .map_err(|_| CryptoError::InvalidKeyExchange)?;
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);

    let mut aad = Vec::with_capacity(domain.len() + 113);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(gvr);
    aad.extend_from_slice(&chain_id.to_le_bytes());
    aad.push(network_class as u8);
    aad.extend_from_slice(&admin_nonce.to_le_bytes());
    aad.extend_from_slice(recipient_pk);
    aad.extend_from_slice(ephemeral_pk);
    Ok((key, nonce, aad))
}

/// Validates an Ed25519 verifying key (rejects invalid encodings & weak small-order points).
pub fn validate_ed25519_pk(pk: &Bytes32) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::InvalidPolicyConfig)?;
    if vk.is_weak() {
        return Err(CryptoError::InvalidPolicyConfig);
    }
    Ok(())
}

/// Strict RFC 8032 Ed25519 verification (non-malleable, cofactored).
pub fn verify_ed25519_strict(pk: &Bytes32, msg: &[u8], sig: &Bytes64) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::InvalidEd25519Signature)?;
    let s = Ed25519Signature::from_bytes(sig);
    vk.verify_strict(msg, &s)
        .map_err(|_| CryptoError::InvalidEd25519Signature)
}

/// Validates an M-of-N `AdminPolicy` (`1 <= threshold <= N <= 7`, unique non-weak Ed25519 keys,
/// unique non-zero optional `leanXMSS` keys).
pub fn validate_admin_policy(policy: &AdminPolicy) -> Result<(), CryptoError> {
    let n = policy.signers.len();
    if n == 0 || n > MAX_ADMIN_SIGNERS || policy.threshold == 0 || (policy.threshold as usize) > n {
        return Err(CryptoError::InvalidPolicyConfig);
    }
    for i in 0..n {
        validate_ed25519_pk(&policy.signers[i].ed25519_pk)?;
        if let Some(xpk) = &policy.signers[i].xmss_pk {
            if bool::from(xpk.ct_eq(&[0u8; 32])) {
                return Err(CryptoError::InvalidPolicyConfig);
            }
        }
        for j in (i + 1)..n {
            if bool::from(policy.signers[i].ed25519_pk.ct_eq(&policy.signers[j].ed25519_pk)) {
                return Err(CryptoError::InvalidPolicyConfig);
            }
            if let (Some(a), Some(b)) = (&policy.signers[i].xmss_pk, &policy.signers[j].xmss_pk) {
                if bool::from(a.ct_eq(b)) {
                    return Err(CryptoError::InvalidPolicyConfig);
                }
            }
        }
    }
    Ok(())
}

/// Deterministic SHA-256 commitment over `AdminPolicy` for Secure World UART1 attestation.
pub fn compute_admin_set_hash(policy: &AdminPolicy) -> Root {
    let mut h = Sha256::new();
    h.update(b"TZ-ADMIN-SET-V4");
    h.update([policy.threshold, policy.signers.len() as u8]);
    for s in &policy.signers {
        h.update(s.ed25519_pk);
        match &s.xmss_pk {
            Some(xpk) => {
                h.update([1u8]);
                h.update(xpk);
            }
            None => {
                h.update([0u8]);
            }
        }
    }
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Canonical 32-byte `TZ-SIGNER-ADMIN-V4` pre-hash binding `(gvr, chain_id, network_class, nonce, raw_action)`.
pub fn compute_admin_signing_digest(
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    raw_action: &[u8],
) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(ADMIN_DOMAIN_PREFIX);
    h.update(gvr);
    h.update(chain_id.to_le_bytes());
    h.update([network_class as u8]);
    h.update(nonce.to_le_bytes());
    h.update(raw_action);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Verifies an M-of-N `CMD_ADMIN` envelope BEFORE decoding `raw_action`:
/// - Strict monotonic `nonce == stored_nonce + 1` (bound inside the signed envelope digest)
/// - Distinct valid `signer_index` values (`threshold <= count <= N`)
/// - Strict Ed25519 verification for every signer
/// - Mandatory `leanXMSS` verification with decoupled strictly monotonic
///   `leaf_index > last_xmss_leaves[signer_idx]` whenever `signer.xmss_pk.is_some()` (C5)
///
/// Returns `(next_nonce, updated_xmss_last_leaves)` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_admin_signatures(
    policy: &AdminPolicy,
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    stored_nonce: u64,
    last_xmss_leaves: &[Option<u32>],
    nonce: u64,
    raw_action: &[u8],
    signatures: &[AdminSignature],
) -> Result<(u64, Vec<Option<u32>>), CryptoError> {
    let next_nonce = stored_nonce.checked_add(1).ok_or(CryptoError::NonceOverflow)?;
    if nonce != next_nonce {
        return Err(CryptoError::InvalidAdminNonce);
    }
    let threshold = policy.threshold as usize;
    let signer_count = policy.signers.len();
    if last_xmss_leaves.len() != signer_count {
        return Err(CryptoError::InvalidPolicyConfig);
    }
    if signatures.len() < threshold || signatures.len() > signer_count {
        return Err(CryptoError::UnauthorizedAdmin);
    }

    let digest = compute_admin_signing_digest(gvr, chain_id, network_class, nonce, raw_action);
    let mut seen_mask: u8 = 0;
    let mut updated_leaves = last_xmss_leaves.to_vec();

    for sig in signatures {
        let idx = sig.signer_index as usize;
        if idx >= signer_count {
            return Err(CryptoError::UnauthorizedAdmin);
        }
        let bit = 1u8
            .checked_shl(u32::from(sig.signer_index))
            .ok_or(CryptoError::UnauthorizedAdmin)?;
        if (seen_mask & bit) != 0 {
            return Err(CryptoError::UnauthorizedAdmin);
        }
        seen_mask |= bit;

        let admin_key = &policy.signers[idx];
        verify_ed25519_strict(&admin_key.ed25519_pk, &digest, &sig.ed25519_sig)
            .map_err(|_| CryptoError::UnauthorizedAdmin)?;

        if let Some(xmss_pk) = &admin_key.xmss_pk {
            let raw_xmss = sig.xmss_sig.as_deref().ok_or(CryptoError::UnauthorizedAdmin)?;
            if raw_xmss.len() != XMSS_SIG_LEN {
                return Err(CryptoError::UnauthorizedAdmin);
            }
            let mut fixed = [0u8; XMSS_SIG_LEN];
            fixed.copy_from_slice(raw_xmss);
            let sig_leaf = u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
            if let Some(prev_leaf) = last_xmss_leaves[idx] {
                if sig_leaf <= prev_leaf {
                    return Err(CryptoError::UnauthorizedAdmin);
                }
            }
            if !xmss::verify_signature(xmss_pk, &digest, &fixed) {
                return Err(CryptoError::UnauthorizedAdmin);
            }
            updated_leaves[idx] = Some(sig_leaf);
        } else if sig.xmss_sig.is_some() {
            return Err(CryptoError::UnauthorizedAdmin);
        }
    }

    Ok((next_nonce, updated_leaves))
}
