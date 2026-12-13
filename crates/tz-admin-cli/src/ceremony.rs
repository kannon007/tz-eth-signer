use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use tz_signer_core::crypto::verify_ed25519_strict;
use tz_signer_core::policy::{compute_admin_set_hash, compute_admin_signing_digest, PolicyState};
use tz_signer_wire::{
    AdminAction, AdminCommandEnvelope, AdminSignature, Bytes32, Bytes64, NetworkPreset, Root,
    WireDecode, WireEncode, MAX_ADMIN_SIGNERS,
};
use zeroize::Zeroizing;

use crate::secrets::parse_public_hex;

/// Required canonical domain tag for V3 M-of-N air-gapped admin ceremony bundles (`LR-FW-01`).
pub const EXPECTED_BUNDLE_DOMAIN: &str = "TZ-SIGNER-ADMIN-V3";

/// Air-gapped unsigned M-of-N admin ceremony bundle (`TZ-SIGNER-ADMIN-V3`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnsignedAdminBundle {
    pub version: u32,
    pub domain: String,
    pub genesis_validators_root: String,
    pub nonce: u64,
    pub action_summary: String,
    pub raw_action_hex: String,
    pub signing_digest_hex: String,
}

/// One air-gapped co-signer's partial Ed25519 signature artifact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartialAdminSignature {
    pub version: u32,
    pub signer_index: u8,
    pub signer_pubkey_hex: String,
    pub signing_digest_hex: String,
    pub signature_hex: String,
}

/// Renders ALL security-critical fields of a decoded `AdminAction` directly from the canonical
/// binary payload (never trusting unauthenticated JSON summaries — `LR-FW-01` / `FW-02`).
pub fn describe_admin_action(action: &AdminAction) -> String {
    match action {
        AdminAction::GenerateKey => "GenerateKey".to_string(),
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey,
            ciphertext,
        } => format!(
            "ImportEncryptedKey(ephemeral_pubkey=0x{}, ciphertext_prefix=0x{})",
            hex::encode(ephemeral_pubkey),
            hex::encode(&ciphertext[..8])
        ),
        AdminAction::DisableKey { pubkey } => {
            format!("DisableKey(pubkey=0x{})", hex::encode(pubkey))
        }
        AdminAction::UpdatePolicy(cfg) => {
            let preset = match cfg.preset {
                NetworkPreset::Mainnet => "mainnet",
                NetworkPreset::Minimal => "minimal",
            };
            let allowlist: Vec<String> = cfg
                .fee_recipient_allowlist
                .iter()
                .map(|a| format!("0x{}", hex::encode(a)))
                .collect();
            let capella = cfg
                .capella_fork_version
                .map(|v| format!("0x{}", hex::encode(v)))
                .unwrap_or_else(|| "none".to_string());
            format!(
                "UpdatePolicy(preset={preset}, allow_any_fee_recipient={}, fee_recipient_allowlist=[{}], max_gas_limit={}, allow_voluntary_exit={}, allow_deposit={}, capella_fork_version={capella})",
                cfg.allow_any_fee_recipient,
                allowlist.join(","),
                cfg.max_gas_limit,
                cfg.allow_voluntary_exit,
                cfg.allow_deposit,
            )
        }
        AdminAction::ImportSlashingInterchange(ic) => format!(
            "ImportSlashingInterchange(format_version={}, gvr=0x{}, validators={})",
            ic.format_version,
            hex::encode(ic.genesis_validators_root),
            ic.data.len()
        ),
        AdminAction::ExportSlashingWatermarks => "ExportSlashingWatermarks".to_string(),
        AdminAction::RotateAdminSet(p) => {
            let signers: Vec<String> = p
                .signers
                .iter()
                .map(|k| format!("0x{}", hex::encode(k)))
                .collect();
            let admin_set_hash = compute_admin_set_hash(p);
            format!(
                "RotateAdminSet(threshold={}/{}, admin_set_hash=0x{}, signers=[{}])",
                p.threshold,
                p.signers.len(),
                hex::encode(admin_set_hash),
                signers.join(",")
            )
        }
        AdminAction::RotateImportKey => "RotateImportKey".to_string(),
        AdminAction::SignPreSignedExit {
            pubkey,
            epoch,
            validator_index,
            fork_info,
        } => format!(
            "SignPreSignedExit(pubkey=0x{}, epoch={epoch}, validator_index={validator_index}, gvr=0x{}, prev_fork=0x{}, curr_fork=0x{}, fork_epoch={})",
            hex::encode(pubkey),
            hex::encode(fork_info.genesis_validators_root),
            hex::encode(fork_info.fork.previous_version),
            hex::encode(fork_info.fork.current_version),
            fork_info.fork.epoch,
        ),
    }
}

/// Validates and decodes an `UnsignedAdminBundle`, enforcing `version == 3`,
/// `domain == "TZ-SIGNER-ADMIN-V3"`, valid `AdminAction`, and exact V3 SHA-256 digest match.
fn verify_and_decode_bundle(
    bundle: &UnsignedAdminBundle,
) -> Result<(Root, AdminAction, Bytes32), String> {
    if bundle.version != 3 {
        return Err(format!("unsupported bundle version {}", bundle.version));
    }
    if bundle.domain != EXPECTED_BUNDLE_DOMAIN {
        return Err(format!(
            "unsupported bundle domain '{}' (expected '{EXPECTED_BUNDLE_DOMAIN}')",
            bundle.domain
        ));
    }
    let gvr: Root = parse_public_hex(&bundle.genesis_validators_root, "genesis_validators_root")?;
    let raw_action = decode_hex_vec(&bundle.raw_action_hex, "raw_action_hex")?;
    let action = AdminAction::from_bytes(&raw_action)
        .map_err(|e| format!("bundle raw_action_hex is not a valid AdminAction: {e:?}"))?;
    // CR1-04 / CR1-08: Pre-validate admin policy and policy config before offline co-signing.
    match &action {
        AdminAction::RotateAdminSet(new_admin_policy) => {
            PolicyState::validate_admin_policy(new_admin_policy)
                .map_err(|e| format!("bundle RotateAdminSet has invalid admin_policy: {e}"))?;
        }
        AdminAction::UpdatePolicy(new_config) => {
            PolicyState::validate_policy_config(new_config)
                .map_err(|e| format!("bundle UpdatePolicy has invalid policy config: {e}"))?;
        }
        _ => {}
    }
    let computed_digest = compute_admin_signing_digest(&gvr, bundle.nonce, &raw_action);
    let expected_digest: Bytes32 =
        parse_public_hex(&bundle.signing_digest_hex, "signing_digest_hex")?;
    if computed_digest != expected_digest {
        return Err(
            "bundle signing_digest_hex does not match recomputed V3 SHA-256 digest".to_string(),
        );
    }
    Ok((gvr, action, computed_digest))
}

/// Verifies an `UnsignedAdminBundle` and renders a human-auditable summary decoded strictly
/// from `raw_action_hex`, warning loudly if unauthenticated `action_summary` differs (`LR-FW-01`).
pub fn inspect_unsigned_bundle(bundle: &UnsignedAdminBundle) -> Result<String, String> {
    let (gvr, action, digest) = verify_and_decode_bundle(bundle)?;
    let canonical = describe_admin_action(&action);
    let mut out = format!(
        "=== Verified Unsigned Admin Bundle ({EXPECTED_BUNDLE_DOMAIN}) ===\n\
         genesis_validators_root : 0x{}\n\
         admin_nonce             : {}\n\
         signing_digest_v3       : 0x{}\n\
         decoded_action          : {canonical}\n",
        hex::encode(gvr),
        bundle.nonce,
        hex::encode(digest),
    );
    if !bundle.action_summary.is_empty() && bundle.action_summary != canonical {
        out.push_str(&format!(
            "WARNING                 : unauthenticated bundle.action_summary ('{}') differs from decoded_action!\n",
            bundle.action_summary
        ));
    }
    Ok(out)
}

/// Builds an air-gapped unsigned action bundle for offline M-of-N co-signing.
pub fn build_unsigned_bundle(
    gvr: &Root,
    nonce: u64,
    action: &AdminAction,
    _hint_summary: impl Into<String>,
) -> UnsignedAdminBundle {
    let raw_action = action.to_bytes();
    let digest = compute_admin_signing_digest(gvr, nonce, &raw_action);
    UnsignedAdminBundle {
        version: 3,
        domain: EXPECTED_BUNDLE_DOMAIN.to_string(),
        genesis_validators_root: format!("0x{}", hex::encode(gvr)),
        nonce,
        action_summary: describe_admin_action(action),
        raw_action_hex: format!("0x{}", hex::encode(&raw_action)),
        signing_digest_hex: format!("0x{}", hex::encode(digest)),
    }
}

/// Verifies an `UnsignedAdminBundle`'s domain, decoded `AdminAction`, and V3 SHA-256 digest,
/// then produces a signed `PartialAdminSignature` for `signer_index`.
pub fn sign_unsigned_bundle(
    bundle: &UnsignedAdminBundle,
    signer_index: u8,
    admin_seed: &Zeroizing<[u8; 32]>,
) -> Result<PartialAdminSignature, String> {
    if signer_index as usize >= MAX_ADMIN_SIGNERS {
        return Err(format!(
            "signer_index {signer_index} out of range (0..{MAX_ADMIN_SIGNERS})"
        ));
    }
    let (_gvr, _action, computed_digest) = verify_and_decode_bundle(bundle)?;

    let sk = SigningKey::from_bytes(admin_seed);
    let pk = sk.verifying_key().to_bytes();
    let sig = sk.sign(&computed_digest).to_bytes();
    Ok(PartialAdminSignature {
        version: 3,
        signer_index,
        signer_pubkey_hex: format!("0x{}", hex::encode(pk)),
        signing_digest_hex: format!("0x{}", hex::encode(computed_digest)),
        signature_hex: format!("0x{}", hex::encode(sig)),
    })
}

/// Combines an `UnsignedAdminBundle` and `>= 1` verified `PartialAdminSignature`s into a
/// canonical framed `AdminCommandEnvelope` byte buffer (`TZS1 || ver || nonce || sig_count || sigs || raw_action`).
pub fn combine_bundle_and_signatures(
    bundle: &UnsignedAdminBundle,
    partials: &[PartialAdminSignature],
) -> Result<Vec<u8>, String> {
    if partials.is_empty() || partials.len() > MAX_ADMIN_SIGNERS {
        return Err(format!(
            "expected 1..={MAX_ADMIN_SIGNERS} partial signatures, got {}",
            partials.len()
        ));
    }

    let (_gvr, action, digest) = verify_and_decode_bundle(bundle)?;

    let mut seen_mask: u8 = 0;
    let mut seen_pubkeys: Vec<Bytes32> = Vec::with_capacity(partials.len());
    let mut signatures = Vec::with_capacity(partials.len());
    for p in partials {
        if p.version != 3 {
            return Err(format!(
                "unsupported partial signature version {}",
                p.version
            ));
        }
        if p.signer_index as usize >= MAX_ADMIN_SIGNERS {
            return Err(format!(
                "partial signer_index {} out of range",
                p.signer_index
            ));
        }
        let bit = 1u8
            .checked_shl(u32::from(p.signer_index))
            .ok_or_else(|| format!("partial signer_index {} out of range", p.signer_index))?;
        if (seen_mask & bit) != 0 {
            return Err(format!(
                "duplicate partial signature for signer_index {}",
                p.signer_index
            ));
        }
        seen_mask |= bit;

        let p_digest: Bytes32 =
            parse_public_hex(&p.signing_digest_hex, "partial.signing_digest_hex")?;
        if p_digest != digest {
            return Err(format!(
                "partial signature for signer_index {} signs a different digest",
                p.signer_index
            ));
        }
        let pk: Bytes32 = parse_public_hex(&p.signer_pubkey_hex, "partial.signer_pubkey_hex")?;
        if seen_pubkeys.contains(&pk) {
            return Err(format!(
                "duplicate partial signature from the same signer_pubkey (0x{})",
                hex::encode(pk)
            ));
        }
        seen_pubkeys.push(pk);
        let sig: Bytes64 = parse_public_hex(&p.signature_hex, "partial.signature_hex")?;
        verify_ed25519_strict(&pk, &digest, &sig).map_err(|_| {
            format!(
                "partial Ed25519 signature verification failed for signer_index {}",
                p.signer_index
            )
        })?;
        signatures.push(AdminSignature {
            signer_index: p.signer_index,
            signature: sig,
        });
    }

    signatures.sort_by_key(|s| s.signer_index);
    let env = AdminCommandEnvelope {
        nonce: bundle.nonce,
        action,
        signatures,
    };
    Ok(env.to_framed_bytes())
}

/// Directly signs an `AdminAction` with one or more `(signer_index, admin_seed)` pairs and
/// returns the canonical framed `AdminCommandEnvelope` wire bytes.
pub fn sign_admin_action_direct(
    gvr: &Root,
    nonce: u64,
    action: AdminAction,
    signers: &[(u8, Zeroizing<[u8; 32]>)],
) -> Result<Vec<u8>, String> {
    if signers.is_empty() || signers.len() > MAX_ADMIN_SIGNERS {
        return Err(format!(
            "expected 1..={MAX_ADMIN_SIGNERS} signers, got {}",
            signers.len()
        ));
    }
    let raw_action = action.to_bytes();
    let digest = compute_admin_signing_digest(gvr, nonce, &raw_action);
    let mut seen_mask: u8 = 0;
    let mut signatures = Vec::with_capacity(signers.len());
    for (idx, seed) in signers {
        if *idx as usize >= MAX_ADMIN_SIGNERS {
            return Err(format!("signer_index {idx} out of range"));
        }
        let bit = 1u8
            .checked_shl(u32::from(*idx))
            .ok_or_else(|| format!("signer_index {idx} out of range"))?;
        if (seen_mask & bit) != 0 {
            return Err(format!("duplicate signer_index {idx}"));
        }
        seen_mask |= bit;
        let sk = SigningKey::from_bytes(seed);
        signatures.push(AdminSignature {
            signer_index: *idx,
            signature: sk.sign(&digest).to_bytes(),
        });
    }
    signatures.sort_by_key(|s| s.signer_index);
    let env = AdminCommandEnvelope {
        nonce,
        action,
        signatures,
    };
    Ok(env.to_framed_bytes())
}

fn decode_hex_vec(s: &str, label: &str) -> Result<Vec<u8>, String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(stripped).map_err(|e| format!("{label}: invalid hex: {e}"))
}
