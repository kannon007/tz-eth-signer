#[cfg(any(test, feature = "test-utils"))]
use alloc::vec::Vec;
use core::fmt;

#[cfg(any(test, feature = "test-utils"))]
use blst::min_pk::AggregatePublicKey;
use blst::min_pk::{PublicKey, SecretKey, Signature};
use blst::BLST_ERROR;
use subtle::ConstantTimeEq;
use tz_signer_wire::{Bytes32, Bytes48, Bytes96};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::CryptoError;

/// Ethereum 2.0 Proof-of-Possession BLS12-381 Domain Separation Tag.
pub const ETH2_BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Compressed G2 point at infinity (`0xc0 || 0x00 * 95`).
pub const G2_POINT_AT_INFINITY: Bytes96 = {
    let mut b = [0u8; 96];
    b[0] = 0xc0;
    b
};

/// Zeroizing BLS12-381 validator secret key wrapper (canonical big-endian scalar `< r`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlsSecretKey {
    raw: Bytes32,
}

impl fmt::Debug for BlsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlsSecretKey([REDACTED])")
    }
}

impl BlsSecretKey {
    /// Validates canonical big-endian 32-byte scalar (`1 <= sk < r`).
    pub fn from_bytes(bytes: &Bytes32) -> Result<Self, CryptoError> {
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidSecretKey);
        }
        let sk = Zeroizing::new(SecretKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidSecretKey)?);
        let roundtrip = Zeroizing::new(sk.to_bytes());
        if !bool::from(bytes.as_slice().ct_eq(roundtrip.as_slice())) {
            return Err(CryptoError::InvalidSecretKey);
        }
        Ok(Self { raw: *bytes })
    }

    /// IETF BLS KeyGen (`HKDF-SHA256`) from `>= 32` bytes of entropy.
    pub fn key_gen(ikm: &[u8]) -> Result<Self, CryptoError> {
        if ikm.len() < 32 {
            return Err(CryptoError::InsufficientEntropy);
        }
        let sk = Zeroizing::new(SecretKey::key_gen(ikm, &[]).map_err(|_| CryptoError::InvalidSecretKey)?);
        let raw = Zeroizing::new(sk.to_bytes());
        Self::from_bytes(&raw)
    }

    pub fn as_secret_bytes(&self) -> &Bytes32 {
        &self.raw
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<Bytes32> {
        Zeroizing::new(self.raw)
    }

    pub fn public_key(&self) -> Result<Bytes48, CryptoError> {
        let sk = Zeroizing::new(SecretKey::from_bytes(&self.raw).map_err(|_| CryptoError::InvalidSecretKey)?);
        Ok(sk.sk_to_pk().to_bytes())
    }

    pub fn sign(&self, signing_root: &Bytes32) -> Result<Bytes96, CryptoError> {
        self.sign_message(signing_root)
    }

    pub fn sign_message(&self, msg: &[u8]) -> Result<Bytes96, CryptoError> {
        let sk = Zeroizing::new(SecretKey::from_bytes(&self.raw).map_err(|_| CryptoError::InvalidSecretKey)?);
        Ok(sk.sign(msg, ETH2_BLS_DST, &[]).to_bytes())
    }
}

/// Validates compressed 48-byte G1 pubkey (rejects infinity and non-subgroup points).
pub fn validate_public_key(pubkey: &Bytes48) -> Result<PublicKey, CryptoError> {
    let pk = PublicKey::from_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    pk.validate().map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok(pk)
}

pub fn verify_signing_root(pubkey: &Bytes48, signing_root: &Bytes32, signature: &Bytes96) -> bool {
    verify_message(pubkey, signing_root, signature)
}

pub fn verify_message(pubkey: &Bytes48, msg: &[u8], signature: &Bytes96) -> bool {
    let Ok(pk) = validate_public_key(pubkey) else {
        return false;
    };
    let Ok(sig) = Signature::from_bytes(signature) else {
        return false;
    };
    sig.verify(true, msg, ETH2_BLS_DST, &[], &pk, true) == BLST_ERROR::BLST_SUCCESS
}

/// Ethereum Altair+ `eth_fast_aggregate_verify` (gated to test/host suites to keep TA TCB minimal).
#[cfg(any(test, feature = "test-utils"))]
pub fn eth_fast_aggregate_verify(pubkeys: &[Bytes48], msg: &[u8], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() {
        return *signature == G2_POINT_AT_INFINITY;
    }
    fast_aggregate_verify(pubkeys, msg, signature)
}

#[cfg(any(test, feature = "test-utils"))]
pub fn fast_aggregate_verify(pubkeys: &[Bytes48], msg: &[u8], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() {
        return false;
    }
    let mut parsed = Vec::with_capacity(pubkeys.len());
    for pk_bytes in pubkeys {
        let Ok(pk) = validate_public_key(pk_bytes) else {
            return false;
        };
        parsed.push(pk);
    }
    let pk_refs: Vec<&PublicKey> = parsed.iter().collect();
    let Ok(agg) = AggregatePublicKey::aggregate(&pk_refs, false) else {
        return false;
    };
    let Ok(sig) = Signature::from_bytes(signature) else {
        return false;
    };
    sig.verify(true, msg, ETH2_BLS_DST, &[], &agg.to_public_key(), true) == BLST_ERROR::BLST_SUCCESS
}

#[cfg(any(test, feature = "test-utils"))]
pub fn aggregate_verify(pubkeys: &[Bytes48], msgs: &[&[u8]], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() || pubkeys.len() != msgs.len() {
        return false;
    }
    let mut parsed = Vec::with_capacity(pubkeys.len());
    for pk_bytes in pubkeys {
        let Ok(pk) = validate_public_key(pk_bytes) else {
            return false;
        };
        parsed.push(pk);
    }
    let pk_refs: Vec<&PublicKey> = parsed.iter().collect();
    let Ok(sig) = Signature::from_bytes(signature) else {
        return false;
    };
    sig.aggregate_verify(true, msgs, ETH2_BLS_DST, &pk_refs, true) == BLST_ERROR::BLST_SUCCESS
}
