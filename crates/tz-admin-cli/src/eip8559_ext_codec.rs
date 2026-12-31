//! Native `ethereum/EIPs#13059` Layer 1/Layer 2 (`optee-rpmb-v5`) handover attestation JSON
//! codec, strict validator, and `H_handover` consistency checker (`attest_schema_version = "1"`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tz_signer_core::offline_v5::handover::{
    compute_handover_attestation_digest, compute_target_bound_transfer_id, Closed,
    HandoverAttestationInput, ATTEST_SCHEMA_VERSION_V1, OPTEE_RPMB_V5_PROFILE,
};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_wire::pq_v25::{V25_PUBLIC_KEY_LEN, V5_ANCHOR_LEN};

use crate::ceremony::parse_hex_fixed;
use crate::eip8559_v6_parse::{parse_strict_u64, req_str, validate_canonical_ed25519_pk};

pub const ERR_DUPLICATE_PUBKEY_FROZEN: &str = "DUPLICATE_PUBKEY_FROZEN";
pub const ERR_UNVERIFIABLE_UNFROZEN_WITH_PIN: &str = "UNVERIFIABLE_UNFROZEN_WITH_PIN";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoverTargetBindingJson {
    pub target_device_pk: String,
    pub target_nonce: String,
    pub transfer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpteeRpmbV5EvidenceJson {
    pub source_init_id: String,
    pub source_anchor_gen: String,
    pub source_manifest_hash: String,
    pub handover_digest: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoverAttestationJson {
    pub attest_schema_version: String,
    pub profile: String,
    pub source_device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_binding: Option<HandoverTargetBindingJson>,
    pub revocation_receipt: String,
    pub evidence: OpteeRpmbV5EvidenceJson,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHandoverAttestation {
    pub profile: String,
    pub source_device_pk: [u8; 32],
    pub target_device_pk: Option<[u8; 32]>,
    pub target_nonce: Option<[u8; 32]>,
    pub transfer_id: Option<[u8; 32]>,
    pub revocation_receipt: [u8; V5_ANCHOR_LEN],
    pub source_init_id: [u8; 32],
    pub source_anchor_gen: u64,
    pub source_manifest_hash: [u8; 32],
    pub handover_digest: [u8; 32],
    pub signature: [u8; 64],
}

#[allow(clippy::too_many_arguments)]
pub fn build_optee_handover_attestation(
    source_device_pk: &[u8; 32],
    target_device_pk: &[u8; 32],
    target_nonce: &[u8; 32],
    transfer_id: &[u8; 32],
    revocation_receipt: &[u8; V5_ANCHOR_LEN],
    source_init_id: &[u8; 32],
    source_anchor_gen: u64,
    source_manifest_hash: &[u8; 32],
    handover_digest: &[u8; 32],
    signature: &[u8; 64],
) -> HandoverAttestationJson {
    HandoverAttestationJson {
        attest_schema_version: ATTEST_SCHEMA_VERSION_V1.to_string(),
        profile: OPTEE_RPMB_V5_PROFILE.to_string(),
        source_device_id: encode_hex_0x(source_device_pk),
        target_binding: Some(HandoverTargetBindingJson {
            target_device_pk: encode_hex_0x(target_device_pk),
            target_nonce: encode_hex_0x(target_nonce),
            transfer_id: encode_hex_0x(transfer_id),
        }),
        revocation_receipt: encode_hex_0x(revocation_receipt),
        evidence: OpteeRpmbV5EvidenceJson {
            source_init_id: encode_hex_0x(source_init_id),
            source_anchor_gen: source_anchor_gen.to_string(),
            source_manifest_hash: encode_hex_0x(source_manifest_hash),
            handover_digest: encode_hex_0x(handover_digest),
            signature: encode_hex_0x(signature),
        },
    }
}

pub fn parse_handover_attestation(val: &Value) -> Result<ParsedHandoverAttestation, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "handover_attestation: must be a JSON object".to_string())?;
    let ver = req_str(obj, "attest_schema_version")?;
    if ver != "1" {
        return Err(format!(
            "UNSUPPORTED_ATTEST_VERSION: handover_attestation.attest_schema_version '{ver}' (expected \"1\")"
        ));
    }
    let profile = req_str(obj, "profile")?;
    if profile != OPTEE_RPMB_V5_PROFILE {
        return Err(format!(
            "unsupported handover_attestation.profile '{profile}' (expected \"{OPTEE_RPMB_V5_PROFILE}\")"
        ));
    }
    let source_device_pk =
        parse_hex_fixed::<32>(req_str(obj, "source_device_id")?, "handover_attestation.source_device_id")?;
    validate_canonical_ed25519_pk(&source_device_pk, "handover_attestation.source_device_id")?;

    let (target_device_pk, target_nonce, transfer_id) = match obj.get("target_binding") {
        None | Some(Value::Null) => (None, None, None),
        Some(tb_val) => {
            let tb = tb_val
                .as_object()
                .ok_or_else(|| "handover_attestation.target_binding must be an object".to_string())?;
            let tpk = parse_hex_fixed::<32>(
                req_str(tb, "target_device_pk")?,
                "handover_attestation.target_binding.target_device_pk",
            )?;
            validate_canonical_ed25519_pk(&tpk, "target_binding.target_device_pk")?;
            if tpk == source_device_pk {
                return Err("target_binding.target_device_pk must not equal source_device_id".into());
            }
            let tnonce = parse_hex_fixed::<32>(
                req_str(tb, "target_nonce")?,
                "handover_attestation.target_binding.target_nonce",
            )?;
            if tnonce == [0u8; 32] {
                return Err("target_binding.target_nonce must not be all-zero".into());
            }
            let tid = parse_hex_fixed::<32>(
                req_str(tb, "transfer_id")?,
                "handover_attestation.target_binding.transfer_id",
            )?;
            let expected_tid = compute_target_bound_transfer_id(&tpk, &tnonce)
                .map_err(|_| "failed to compute EIP-8559-TARGET-BIND-V1 transfer_id".to_string())?;
            if tid != expected_tid {
                return Err(
                    "target_binding.transfer_id does not match SHA-256(EIP-8559-TARGET-BIND-V1 || ...)"
                        .into(),
                );
            }
            (Some(tpk), Some(tnonce), Some(tid))
        }
    };

    let revocation_receipt = parse_hex_fixed::<V5_ANCHOR_LEN>(
        req_str(obj, "revocation_receipt")?,
        "handover_attestation.revocation_receipt",
    )?;
    if revocation_receipt == [0u8; V5_ANCHOR_LEN] {
        return Err("handover_attestation.revocation_receipt must not be all-zero".into());
    }

    let ev = obj
        .get("evidence")
        .and_then(Value::as_object)
        .ok_or_else(|| "handover_attestation.evidence must be an object".to_string())?;
    let source_init_id = parse_hex_fixed::<32>(req_str(ev, "source_init_id")?, "evidence.source_init_id")?;
    let gen_val = ev
        .get("source_anchor_gen")
        .ok_or_else(|| "evidence.source_anchor_gen missing".to_string())?;
    let source_anchor_gen = parse_strict_u64(gen_val, "evidence.source_anchor_gen")?;
    if source_anchor_gen < 1 {
        return Err("evidence.source_anchor_gen must be >= 1".into());
    }
    let source_manifest_hash = parse_hex_fixed::<32>(
        req_str(ev, "source_manifest_hash")?,
        "evidence.source_manifest_hash",
    )?;
    let handover_digest =
        parse_hex_fixed::<32>(req_str(ev, "handover_digest")?, "evidence.handover_digest")?;
    let signature = parse_hex_fixed::<64>(req_str(ev, "signature")?, "evidence.signature")?;
    if source_init_id == [0u8; 32] || source_manifest_hash == [0u8; 32] {
        return Err("evidence: zero source_init_id or source_manifest_hash".into());
    }

    Ok(ParsedHandoverAttestation {
        profile: profile.to_string(),
        source_device_pk,
        target_device_pk,
        target_nonce,
        transfer_id,
        revocation_receipt,
        source_init_id,
        source_anchor_gen,
        source_manifest_hash,
        handover_digest,
        signature,
    })
}

pub fn verify_handover_digest_matches_entry(
    gvr: [u8; 32],
    pubkey: [u8; V25_PUBLIC_KEY_LEN],
    closed: &Closed,
    signed_blocks: &[(u64, Option<[u8; 32]>)],
    signed_attestations: &[(u64, u64, Option<[u8; 32]>)],
    att: &ParsedHandoverAttestation,
) -> Result<(), String> {
    let computed = compute_handover_attestation_digest(&HandoverAttestationInput {
        profile: &att.profile,
        genesis_validators_root: gvr,
        xmss_pk: pubkey,
        closed,
        signed_blocks,
        signed_attestations,
        source_device_pk: att.source_device_pk,
        transfer_id: att.transfer_id,
        revocation_receipt: att.revocation_receipt,
    })
    .map_err(|e| format!("failed to compute #13059 H_handover digest: {e:?}"))?;
    if computed != att.handover_digest {
        return Err(format!(
            "HANDOVER_DIGEST_MISMATCH: evidence.handover_digest {} != computed {}",
            encode_hex_0x(&att.handover_digest),
            encode_hex_0x(&computed)
        ));
    }
    Ok(())
}
