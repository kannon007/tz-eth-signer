use serde::{Deserialize, Serialize};
use tz_signer_wire::{
    Bytes48, Bytes96, InterchangeData, InterchangeSignedAttestation, InterchangeSignedBlock,
    InterchangeValidatorData, Root,
};

use crate::secrets::{parse_public_hex, parse_strict_u32, parse_strict_u64};

#[derive(Debug, Serialize, Deserialize)]
struct JsonInterchange {
    metadata: JsonMetadata,
    data: Vec<JsonValidatorData>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonMetadata {
    interchange_format_version: String,
    genesis_validators_root: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonValidatorData {
    pubkey: String,
    #[serde(default)]
    signed_blocks: Vec<JsonSignedBlock>,
    #[serde(default)]
    signed_attestations: Vec<JsonSignedAttestation>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonSignedBlock {
    slot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_root: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonSignedAttestation {
    source_epoch: String,
    target_epoch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_root: Option<String>,
}

/// Parses a canonical EIP-3076 v5 JSON string into `InterchangeData`.
pub fn parse_eip3076_json(json_str: &str) -> Result<InterchangeData, String> {
    let parsed: JsonInterchange =
        serde_json::from_str(json_str).map_err(|e| format!("invalid EIP-3076 JSON: {e}"))?;
    let format_version = parse_strict_u32(
        &parsed.metadata.interchange_format_version,
        "interchange_format_version",
    )?;
    if format_version != 5 {
        return Err(format!(
            "unsupported EIP-3076 interchange_format_version {format_version} (expected 5)"
        ));
    }
    let genesis_validators_root: Root = parse_public_hex(
        &parsed.metadata.genesis_validators_root,
        "genesis_validators_root",
    )?;
    let mut data = Vec::with_capacity(parsed.data.len());
    for entry in parsed.data {
        let pubkey: Bytes48 = parse_public_hex(&entry.pubkey, "data[].pubkey")?;
        let mut signed_blocks = Vec::with_capacity(entry.signed_blocks.len());
        for b in entry.signed_blocks {
            let slot = parse_strict_u64(&b.slot, "block slot")?;
            let signing_root = match b.signing_root {
                Some(ref s) if !s.is_empty() => Some(parse_public_hex::<32>(s, "signing_root")?),
                _ => None,
            };
            signed_blocks.push(InterchangeSignedBlock { slot, signing_root });
        }
        let mut signed_attestations = Vec::with_capacity(entry.signed_attestations.len());
        for a in entry.signed_attestations {
            let source_epoch = parse_strict_u64(&a.source_epoch, "source_epoch")?;
            let target_epoch = parse_strict_u64(&a.target_epoch, "target_epoch")?;
            let signing_root = match a.signing_root {
                Some(ref s) if !s.is_empty() => Some(parse_public_hex::<32>(s, "signing_root")?),
                _ => None,
            };
            signed_attestations.push(InterchangeSignedAttestation {
                source_epoch,
                target_epoch,
                signing_root,
            });
        }
        data.push(InterchangeValidatorData {
            pubkey,
            signed_blocks,
            signed_attestations,
        });
    }
    Ok(InterchangeData {
        format_version,
        genesis_validators_root,
        data,
    })
}

/// Serializes `InterchangeData` into canonical EIP-3076 v5 JSON.
pub fn format_eip3076_json(interchange: &InterchangeData) -> Result<String, String> {
    let out = JsonInterchange {
        metadata: JsonMetadata {
            interchange_format_version: interchange.format_version.to_string(),
            genesis_validators_root: format!(
                "0x{}",
                hex::encode(interchange.genesis_validators_root)
            ),
        },
        data: interchange
            .data
            .iter()
            .map(|entry| JsonValidatorData {
                pubkey: format!("0x{}", hex::encode(entry.pubkey)),
                signed_blocks: entry
                    .signed_blocks
                    .iter()
                    .map(|b| JsonSignedBlock {
                        slot: b.slot.to_string(),
                        signing_root: b.signing_root.map(|r| format!("0x{}", hex::encode(r))),
                    })
                    .collect(),
                signed_attestations: entry
                    .signed_attestations
                    .iter()
                    .map(|a| JsonSignedAttestation {
                        source_epoch: a.source_epoch.to_string(),
                        target_epoch: a.target_epoch.to_string(),
                        signing_root: a.signing_root.map(|r| format!("0x{}", hex::encode(r))),
                    })
                    .collect(),
            })
            .collect(),
    };
    serde_json::to_string_pretty(&out)
        .map_err(|e| format!("failed to serialize EIP-3076 JSON: {e}"))
}

/// Formats an `AdminResponse::PreSignedExit` into strictly compliant Ethereum Beacon API /
/// Lido Validator Ejector `SignedVoluntaryExit` JSON (`POST /eth/v1/beacon/pool/voluntary_exits`).
///
/// Emits ONLY `{"message":{"epoch":"...","validator_index":"..."},"signature":"0x..."}` with
/// zero extra top-level fields (`LR-FW-02`: Lighthouse `deny_unknown_fields`, Prysm
/// `DisallowUnknownFields`, and Lido `validator-ejector` reject unknown top-level keys).
pub fn format_presigned_exit_json(
    epoch: u64,
    validator_index: u64,
    signature: &Bytes96,
) -> Result<String, String> {
    let val = serde_json::json!({
        "message": {
            "epoch": epoch.to_string(),
            "validator_index": validator_index.to_string(),
        },
        "signature": format!("0x{}", hex::encode(signature)),
    });
    serde_json::to_string_pretty(&val)
        .map_err(|e| format!("failed to serialize SignedVoluntaryExit JSON: {e}"))
}
