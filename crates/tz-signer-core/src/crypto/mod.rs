pub mod admin_auth;
#[cfg(feature = "experimental-suites")]
pub mod admin_auth_v25;
pub mod bls;
#[cfg(feature = "experimental-suites")]
pub mod erc8517;
pub mod keccak_sponge;
#[cfg(feature = "experimental-suites")]
pub mod lean_vrf;
pub mod vrf;
pub mod xmss;
pub mod xmss_verify;
#[cfg(feature = "experimental-suites")]
pub mod xmss_v25;

use core::fmt;

/// Cryptographic errors inside `tz-signer-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InsufficientEntropy,
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
    InvalidEd25519Signature,
    InvalidXmssSignature,
    InvalidRandomizerOffset,
    RandomizerExhausted,
    InvalidKeyExchange,
    DecryptionFailed,
    InvalidPolicyConfig,
    InvalidAdminNonce,
    NonceOverflow,
    UnauthorizedAdmin,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InsufficientEntropy => write!(f, "insufficient entropy"),
            CryptoError::InvalidSecretKey => write!(f, "invalid secret key"),
            CryptoError::InvalidPublicKey => write!(f, "invalid public key"),
            CryptoError::InvalidSignature => write!(f, "invalid signature"),
            CryptoError::InvalidEd25519Signature => write!(f, "invalid Ed25519 signature"),
            CryptoError::InvalidXmssSignature => write!(f, "invalid leanXMSS signature"),
            CryptoError::InvalidRandomizerOffset => write!(f, "invalid leanXMSS c_offset"),
            CryptoError::RandomizerExhausted => write!(f, "leanXMSS randomizer search exhausted"),
            CryptoError::InvalidKeyExchange => write!(f, "invalid X25519 key exchange"),
            CryptoError::DecryptionFailed => write!(f, "AEAD decryption failed"),
            CryptoError::InvalidPolicyConfig => write!(f, "invalid admin/policy configuration"),
            CryptoError::InvalidAdminNonce => write!(f, "invalid admin nonce"),
            CryptoError::NonceOverflow => write!(f, "admin nonce overflow"),
            CryptoError::UnauthorizedAdmin => write!(f, "unauthorized admin signature"),
        }
    }
}
