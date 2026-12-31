//! Panic-free V5 / v0.25 Hybrid Post-Quantum Admin Authentication (`TZ-SIGNER-ADMIN-V6`)
//! and Clean-Slate `CMD_INIT_V25` M-of-N self-signature verification over `TZ-INIT-ID-V5`.

use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_wire::commands::{
    AdminCommandEnvelopeV25, InitRequestV25, ADMIN_DOMAIN_PREFIX_V5, ADMIN_DOMAIN_PREFIX_V6,
};
use tz_signer_wire::pq_v25::{AdminKeyV25, AdminPolicyV25, AdminSignatureV25};
use tz_signer_wire::{Bytes32, NetworkClass, Root, MAX_ADMIN_SIGNERS};

use crate::crypto::admin_auth::{validate_ed25519_pk, verify_ed25519_strict};
use crate::crypto::{xmss_v25, CryptoError};

/// Domain tail for 40-byte admin XMSS message during `CMD_INIT_V25` (`init_id || b"TZINITV5"`).
pub const INIT_V25_XMSS_TAIL: [u8; 8] = *b"TZINITV5";

/// Canonical 40-byte `leanXMSS` message signed by PQ admins over `TZ-INIT-ID-V5`.
pub fn init_v25_xmss_message(init_id: &[u8; 32]) -> [u8; 40] {
    let mut msg = [0u8; 40];
    msg[..32].copy_from_slice(init_id);
    msg[32..40].copy_from_slice(&INIT_V25_XMSS_TAIL);
    msg
}

/// Legacy 32-byte `TZ-SIGNER-ADMIN-V5` pre-hash (retained solely for legacy-domain rejection tests).
pub fn compute_admin_signing_digest_v5(
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    raw_action: &[u8],
) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(ADMIN_DOMAIN_PREFIX_V5);
    h.update(gvr);
    h.update(chain_id.to_le_bytes());
    h.update([network_class as u8]);
    h.update(nonce.to_le_bytes());
    h.update(raw_action);
    h.finalize().into()
}

/// Canonical 32-byte hardware-bound `TZ-SIGNER-ADMIN-V6` pre-hash binding
/// `(device_attest_pk, init_id, gvr, chain_id, network_class, nonce, raw_action)`.
pub fn compute_admin_signing_digest_v6(
    device_attest_pk: &[u8; 32],
    init_id: &[u8; 32],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    nonce: u64,
    raw_action: &[u8],
) -> Bytes32 {
    let mut h = Sha256::new();
    h.update(ADMIN_DOMAIN_PREFIX_V6);
    h.update(device_attest_pk);
    h.update(init_id);
    h.update(gvr);
    h.update(chain_id.to_le_bytes());
    h.update([network_class as u8]);
    h.update(nonce.to_le_bytes());
    h.update(raw_action);
    h.finalize().into()
}

/// Computes canonical `TZ-INIT-ID-V5` digest binding initial config + proposed M-of-N admin pubkeys.
pub fn compute_init_id_v5_for_request(req: &InitRequestV25) -> Result<[u8; 32], CryptoError> {
    let policy_bytes =
        postcard::to_allocvec(&req.policy).map_err(|_| CryptoError::InvalidPolicyConfig)?;
    let admin_bytes =
        postcard::to_allocvec(&req.admin_policy).map_err(|_| CryptoError::InvalidPolicyConfig)?;

    let mut cfg = Vec::with_capacity(96 + policy_bytes.len());
    cfg.extend_from_slice(&req.genesis_validators_root);
    cfg.extend_from_slice(&req.genesis_fork_version);
    cfg.extend_from_slice(&req.chain_id.to_be_bytes());
    cfg.push(req.network_class as u8);
    cfg.extend_from_slice(&req.slots_per_epoch.to_be_bytes());
    cfg.push(req.mode as u8);
    cfg.extend_from_slice(&req.epoch_lease.min_epoch.to_be_bytes());
    cfg.extend_from_slice(&req.epoch_lease.max_epoch.to_be_bytes());
    cfg.extend_from_slice(&policy_bytes);

    Ok(tz_v5::boot_seal::compute_init_id_v5(&cfg, &admin_bytes))
}

/// Computes a 32-byte commitment over `AdminPolicyV25`.
pub fn compute_admin_set_hash_v25(policy: &AdminPolicyV25) -> Root {
    let mut h = Sha256::new();
    h.update(b"TZ-ADMIN-SET-V5");
    h.update([policy.threshold, policy.signers.len() as u8]);
    for s in &policy.signers {
        h.update(s.ed25519_pk);
        match &s.xmss {
            Some(pk) => {
                h.update([1u8]);
                h.update(pk.as_bytes());
            }
            None => h.update([0u8]),
        }
    }
    h.finalize().into()
}

/// Validates a v0.25 M-of-N `AdminPolicyV25` using panic-free checked accessors.
pub fn validate_admin_policy_v25(policy: &AdminPolicyV25) -> Result<(), CryptoError> {
    let n = policy.signers.len();
    if n == 0 || n > MAX_ADMIN_SIGNERS || policy.threshold == 0 || (policy.threshold as usize) > n {
        return Err(CryptoError::InvalidPolicyConfig);
    }
    for i in 0..n {
        validate_ed25519_pk(&policy.signers[i].ed25519_pk)?;
        if let Some(pk) = &policy.signers[i].xmss {
            let pp = pk
                .try_public_param()
                .map_err(|_| CryptoError::InvalidPolicyConfig)?;
            let root = pk
                .try_root()
                .map_err(|_| CryptoError::InvalidPolicyConfig)?;
            if bool::from(pp.ct_eq(&[0u8; 20])) || bool::from(root.ct_eq(&[0u8; 20])) {
                return Err(CryptoError::InvalidPolicyConfig);
            }
        }
        for j in (i + 1)..n {
            if bool::from(
                policy.signers[i]
                    .ed25519_pk
                    .ct_eq(&policy.signers[j].ed25519_pk),
            ) {
                return Err(CryptoError::InvalidPolicyConfig);
            }
            if let (Some(a), Some(b)) = (&policy.signers[i].xmss, &policy.signers[j].xmss) {
                if bool::from(a.as_bytes().ct_eq(b.as_bytes())) {
                    return Err(CryptoError::InvalidPolicyConfig);
                }
            }
        }
    }
    Ok(())
}

/// Verifies M-of-N proposed admin self-signatures over `TZ-INIT-ID-V5` for clean-slate `CMD_INIT_V25`.
/// Returns initial per-signer `admin_xmss_last_leaves` recording any XMSS leaves used at bootstrap.
pub fn verify_init_v25_self_signatures(
    req: &InitRequestV25,
    init_id: &[u8; 32],
) -> Result<Vec<Option<u32>>, CryptoError> {
    validate_admin_policy_v25(&req.admin_policy)?;
    let signers = &req.admin_policy.signers;
    let threshold = usize::from(req.admin_policy.threshold);
    if req.admin_signatures.len() < threshold || req.admin_signatures.len() > signers.len() {
        return Err(CryptoError::UnauthorizedAdmin);
    }
    let xmss_msg = init_v25_xmss_message(init_id);
    let mut seen_mask = 0u8;
    let mut leaves = vec![None; signers.len()];
    for sig in &req.admin_signatures {
        let idx = usize::from(sig.signer_index);
        if idx >= signers.len() || sig.signer_index >= 8 {
            return Err(CryptoError::UnauthorizedAdmin);
        }
        let bit = 1u8 << sig.signer_index;
        if (seen_mask & bit) != 0 {
            return Err(CryptoError::UnauthorizedAdmin);
        }
        seen_mask |= bit;
        verify_ed25519_strict(&signers[idx].ed25519_pk, init_id, &sig.ed25519_sig)
            .map_err(|_| CryptoError::UnauthorizedAdmin)?;
        match (&signers[idx].xmss, &sig.xmss_sig) {
            (Some(pk), Some(xmss_sig)) => {
                let leaf = xmss_sig
                    .try_leaf_index_be()
                    .map_err(|_| CryptoError::UnauthorizedAdmin)?;
                xmss_v25::verify(pk, &xmss_msg, xmss_sig)
                    .map_err(|_| CryptoError::UnauthorizedAdmin)?;
                leaves[idx] = Some(leaf);
            }
            (None, None) => {}
            _ => return Err(CryptoError::UnauthorizedAdmin),
        }
    }
    Ok(leaves)
}

/// Panic-free V5 M-of-N hardware-bound admin authentication over `TZ-SIGNER-ADMIN-V6`.
#[allow(clippy::too_many_arguments)]
pub fn verify_admin_signatures_v25(
    signers: &[AdminKeyV25],
    threshold: u8,
    device_attest_pk: &[u8; 32],
    init_id: &[u8; 32],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    stored_nonce: u64,
    last_xmss_leaves: &[Option<u32>],
    nonce: u64,
    raw_action: &[u8],
    signatures: &[AdminSignatureV25],
) -> Result<(u64, Vec<Option<u32>>), CryptoError> {
    if bool::from(device_attest_pk.ct_eq(&[0u8; 32])) || bool::from(init_id.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidPolicyConfig);
    }
    let next_nonce = stored_nonce
        .checked_add(1)
        .ok_or(CryptoError::NonceOverflow)?;
    if nonce != next_nonce {
        return Err(CryptoError::InvalidAdminNonce);
    }
    if last_xmss_leaves.len() != signers.len() {
        return Err(CryptoError::InvalidPolicyConfig);
    }
    let threshold = threshold as usize;
    if threshold == 0 || signatures.len() < threshold || signatures.len() > signers.len() {
        return Err(CryptoError::UnauthorizedAdmin);
    }
    let digest = compute_admin_signing_digest_v6(
        device_attest_pk,
        init_id,
        gvr,
        chain_id,
        network_class,
        nonce,
        raw_action,
    );
    let mut v25_message = [0u8; 40];
    v25_message[..32].copy_from_slice(&digest);
    v25_message[32..].copy_from_slice(&nonce.to_be_bytes());
    let mut seen_mask = 0u8;
    let mut updated = last_xmss_leaves.to_vec();
    for sig in signatures {
        let idx = sig.signer_index as usize;
        if idx >= signers.len() || sig.signer_index >= 8 {
            return Err(CryptoError::UnauthorizedAdmin);
        }
        let bit = 1u8 << sig.signer_index;
        if seen_mask & bit != 0 {
            return Err(CryptoError::UnauthorizedAdmin);
        }
        seen_mask |= bit;
        verify_ed25519_strict(&signers[idx].ed25519_pk, &digest, &sig.ed25519_sig)
            .map_err(|_| CryptoError::UnauthorizedAdmin)?;
        match (&signers[idx].xmss, &sig.xmss_sig) {
            (Some(pk), Some(xmss_sig)) => {
                let leaf = xmss_sig
                    .try_leaf_index_be()
                    .map_err(|_| CryptoError::UnauthorizedAdmin)?;
                if let Some(prev) = last_xmss_leaves[idx] {
                    if leaf <= prev {
                        return Err(CryptoError::UnauthorizedAdmin);
                    }
                }
                xmss_v25::verify(pk, &v25_message, xmss_sig)
                    .map_err(|_| CryptoError::UnauthorizedAdmin)?;
                updated[idx] = Some(leaf);
            }
            (None, None) => {}
            _ => return Err(CryptoError::UnauthorizedAdmin),
        }
    }
    Ok((next_nonce, updated))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_admin_envelope_v25(
    signers: &[AdminKeyV25],
    threshold: u8,
    device_attest_pk: &[u8; 32],
    init_id: &[u8; 32],
    gvr: &Root,
    chain_id: u64,
    network_class: NetworkClass,
    stored_nonce: u64,
    last_xmss_leaves: &[Option<u32>],
    envelope: &AdminCommandEnvelopeV25,
) -> Result<(u64, Vec<Option<u32>>), CryptoError> {
    verify_admin_signatures_v25(
        signers,
        threshold,
        device_attest_pk,
        init_id,
        gvr,
        chain_id,
        network_class,
        stored_nonce,
        last_xmss_leaves,
        envelope.nonce,
        &envelope.raw_action,
        &envelope.signatures,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tz_signer_wire::pq_v25::LeanXmssV25PublicKey;

    fn pk(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
    }

    #[test]
    fn policy_validation_rejects_bad_keys_duplicates_and_zero_xmss() {
        let zero_ed = AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 { ed25519_pk: [0; 32], xmss: None }],
        };
        assert_eq!(validate_admin_policy_v25(&zero_ed), Err(CryptoError::InvalidPolicyConfig));

        let dup_ed = AdminPolicyV25 {
            threshold: 1,
            signers: vec![
                AdminKeyV25 { ed25519_pk: pk(1), xmss: None },
                AdminKeyV25 { ed25519_pk: pk(1), xmss: None },
            ],
        };
        assert_eq!(validate_admin_policy_v25(&dup_ed), Err(CryptoError::InvalidPolicyConfig));

        let mut zero_pp = [0xAA; 40];
        zero_pp[..20].fill(0);
        let bad_xmss_pp = AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 {
                ed25519_pk: pk(1),
                xmss: Some(LeanXmssV25PublicKey::from_bytes(zero_pp)),
            }],
        };
        assert_eq!(validate_admin_policy_v25(&bad_xmss_pp), Err(CryptoError::InvalidPolicyConfig));

        let mut zero_root = [0xAA; 40];
        zero_root[20..].fill(0);
        let bad_xmss_root = AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 {
                ed25519_pk: pk(1),
                xmss: Some(LeanXmssV25PublicKey::from_bytes(zero_root)),
            }],
        };
        assert_eq!(validate_admin_policy_v25(&bad_xmss_root), Err(CryptoError::InvalidPolicyConfig));
    }

    #[test]
    fn v25_envelope_uses_v6_hardware_bound_domain_and_rejects_v4_v5_and_cross_board_replay() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        let dev_a = pk(41);
        let dev_b = pk(42);
        let init_a = [0x22; 32];
        let action = vec![0x01, 0x02];
        let v4_digest = crate::crypto::admin_auth::compute_admin_signing_digest(
            &[0x11; 32], 1, NetworkClass::Mainnet, 1, &action,
        );
        let v5_digest = compute_admin_signing_digest_v5(
            &[0x11; 32], 1, NetworkClass::Mainnet, 1, &action,
        );
        let v6_digest = compute_admin_signing_digest_v6(
            &dev_a, &init_a, &[0x11; 32], 1, NetworkClass::Mainnet, 1, &action,
        );
        assert_ne!(v4_digest, v6_digest);
        assert_ne!(v5_digest, v6_digest);

        let signers = [AdminKeyV25 { ed25519_pk: pubkey, xmss: None }];
        for legacy in [v4_digest, v5_digest] {
            let env = AdminCommandEnvelopeV25 {
                nonce: 1,
                raw_action: action.clone(),
                signatures: vec![AdminSignatureV25 {
                    signer_index: 0,
                    ed25519_sig: sk.sign(&legacy).to_bytes(),
                    xmss_sig: None,
                }],
            };
            assert_eq!(
                verify_admin_envelope_v25(
                    &signers, 1, &dev_a, &init_a, &[0x11; 32], 1, NetworkClass::Mainnet, 0, &[None], &env
                ),
                Err(CryptoError::UnauthorizedAdmin)
            );
        }

        let v6_env = AdminCommandEnvelopeV25 {
            nonce: 1,
            raw_action: action,
            signatures: vec![AdminSignatureV25 {
                signer_index: 0,
                ed25519_sig: sk.sign(&v6_digest).to_bytes(),
                xmss_sig: None,
            }],
        };
        // Zero device_attest_pk or init_id fails closed with InvalidPolicyConfig.
        assert_eq!(
            verify_admin_envelope_v25(
                &signers, 1, &[0; 32], &init_a, &[0x11; 32], 1, NetworkClass::Mainnet, 0, &[None], &v6_env
            ),
            Err(CryptoError::InvalidPolicyConfig)
        );
        assert_eq!(
            verify_admin_envelope_v25(
                &signers, 1, &dev_a, &[0; 32], &[0x11; 32], 1, NetworkClass::Mainnet, 0, &[None], &v6_env
            ),
            Err(CryptoError::InvalidPolicyConfig)
        );
        // Cross-board replay (Board B device_attest_pk) rejected.
        assert_eq!(
            verify_admin_envelope_v25(
                &signers, 1, &dev_b, &init_a, &[0x11; 32], 1, NetworkClass::Mainnet, 0, &[None], &v6_env
            ),
            Err(CryptoError::UnauthorizedAdmin)
        );
        let (next, leaves) = verify_admin_envelope_v25(
            &signers, 1, &dev_a, &init_a, &[0x11; 32], 1, NetworkClass::Mainnet, 0, &[None], &v6_env,
        )
        .unwrap();
        assert_eq!(next, 1);
        assert_eq!(leaves, vec![None]);
    }
}
