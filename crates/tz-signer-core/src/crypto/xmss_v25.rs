//! Adapter for the pinned `leanXMSS` v0.26.0 (`lean_xmss_v25`) verifier and signer.
//!
//! All wire conversions use panic-free `try_*` constructors and accessors.

use super::CryptoError;
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, LeanXmssV25Signature};

pub const MESSAGE_LEN: usize = lean_xmss_v25::MESSAGE_LEN;

pub fn verify(
    public_key: &LeanXmssV25PublicKey,
    message: &[u8; MESSAGE_LEN],
    signature: &LeanXmssV25Signature,
) -> Result<(), CryptoError> {
    let pk_bytes = public_key
        .try_to_array()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig_bytes = signature
        .try_to_array()
        .map_err(|_| CryptoError::InvalidXmssSignature)?;
    let pk = lean_xmss_v25::LeanXmssPublicKey::from_bytes(&pk_bytes);
    let sig = lean_xmss_v25::LeanXmssSignature::from_bytes(&sig_bytes);
    if lean_xmss_v25::verify(&pk, message, &sig) {
        Ok(())
    } else {
        Err(CryptoError::InvalidXmssSignature)
    }
}

/// Signs `message` at `leaf_index` using an on-demand pruned cache (`b <= 16`).
pub fn sign_from_seed_cache(
    seed: &[u8; 32],
    public_key: &LeanXmssV25PublicKey,
    cache: &[u8],
    message: &[u8; MESSAGE_LEN],
    leaf_index: u32,
) -> Result<LeanXmssV25Signature, CryptoError> {
    let pk_bytes = public_key
        .try_to_array()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let pk = lean_xmss_v25::LeanXmssPublicKey::from_bytes(&pk_bytes);
    let sig = lean_xmss_v25::sign_from_seed_cache(seed, &pk, cache, message, leaf_index)
        .ok_or(CryptoError::InvalidXmssSignature)?;
    LeanXmssV25Signature::try_from_slice(&sig.to_bytes())
        .map_err(|_| CryptoError::InvalidXmssSignature)
}

/// Verifies a witness-supplied 22-node `upper_path` for `leaf_index` in the full
/// `2^32` production tree against `public_key` without touching WOTS secrets,
/// returning the verified 10-node lower auth path for single-pass signing.
pub fn verify_production_upper_path_lower(
    seed: &[u8; 32],
    public_key: &LeanXmssV25PublicKey,
    leaf_index: u32,
    upper_path: &[[u8; 20]; lean_xmss_v25::UPPER_PATH_LEN],
) -> Option<[[u8; 20]; 10]> {
    let pk_bytes = public_key.try_to_array().ok()?;
    let pk = lean_xmss_v25::LeanXmssPublicKey::from_bytes(&pk_bytes);
    lean_xmss_v25::verify_production_upper_path_lower(seed, &pk, upper_path, leaf_index)
}

/// Verifies a witness-supplied 22-node `upper_path` for `leaf_index` in the full
/// `2^32` production tree against `public_key` without touching WOTS secrets.
pub fn verify_production_upper_path(
    seed: &[u8; 32],
    public_key: &LeanXmssV25PublicKey,
    leaf_index: u32,
    upper_path: &[[u8; 20]; lean_xmss_v25::UPPER_PATH_LEN],
) -> bool {
    verify_production_upper_path_lower(seed, public_key, leaf_index, upper_path).is_some()
}

/// Signs `message` at `leaf_index` using a pre-verified 32-node Merkle `auth_path`
/// without recomputing the 1,024-leaf subtree (zero heap during WOTS signing).
pub fn sign_from_seed_with_auth_path(
    seed: &[u8; 32],
    public_key: &LeanXmssV25PublicKey,
    auth_path: &[[u8; 20]; 32],
    message: &[u8; MESSAGE_LEN],
    leaf_index: u32,
) -> Result<LeanXmssV25Signature, CryptoError> {
    let pk_bytes = public_key
        .try_to_array()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let pk = lean_xmss_v25::LeanXmssPublicKey::from_bytes(&pk_bytes);
    let sig = lean_xmss_v25::sign_from_seed_with_auth_path(seed, &pk, auth_path, message, leaf_index)
        .ok_or(CryptoError::InvalidXmssSignature)?;
    LeanXmssV25Signature::try_from_slice(&sig.to_bytes())
        .map_err(|_| CryptoError::InvalidXmssSignature)
}

/// Signs `message` at `leaf_index` in the full `2^32` production tree using the
/// sealed seed, authentic `public_key`, and verified 22-node `upper_path`.
pub fn sign_from_seed_upper_path(
    seed: &[u8; 32],
    public_key: &LeanXmssV25PublicKey,
    upper_path: &[[u8; 20]; lean_xmss_v25::UPPER_PATH_LEN],
    message: &[u8; MESSAGE_LEN],
    leaf_index: u32,
) -> Result<LeanXmssV25Signature, CryptoError> {
    let pk_bytes = public_key
        .try_to_array()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let pk = lean_xmss_v25::LeanXmssPublicKey::from_bytes(&pk_bytes);
    let sig = lean_xmss_v25::sign_from_seed_upper_path(seed, &pk, upper_path, message, leaf_index)
        .ok_or(CryptoError::InvalidXmssSignature)?;
    LeanXmssV25Signature::try_from_slice(&sig.to_bytes())
        .map_err(|_| CryptoError::InvalidXmssSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_lengths_are_rejected_panic_free() {
        assert!(LeanXmssV25PublicKey::try_from_slice(&[0u8; 39]).is_err());
        assert!(LeanXmssV25Signature::try_from_slice(&[0u8; 2263]).is_err());
    }

    #[test]
    fn static_relocated_vector_verifies_through_core_adapter() {
        fn decode_hex(s: &str) -> alloc::vec::Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        let text = include_str!("../../../../test-vectors/lean_xmss/v25_pruned_registration.txt");
        let mut pk = None;
        let mut message = None;
        let mut signature = None;
        for line in text.lines() {
            let (key, value) = line.split_once('=').unwrap();
            match key {
                "pk" => pk = Some(decode_hex(value)),
                "message" => message = Some(decode_hex(value)),
                "signature" => signature = Some(decode_hex(value)),
                _ => panic!("unexpected vector field"),
            }
        }
        let pk = LeanXmssV25PublicKey::try_from_slice(&pk.unwrap()).unwrap();
        let message: [u8; MESSAGE_LEN] = message.unwrap().try_into().unwrap();
        let signature = LeanXmssV25Signature::try_from_slice(&signature.unwrap()).unwrap();
        assert!(verify(&pk, &message, &signature).is_ok());
    }
}
