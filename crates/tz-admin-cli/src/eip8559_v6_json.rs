//! Canonical `ethereum/EIPs#13059` EIP-8559 Draft v6 JSON interchange types, serializer, and
//! multi-key target resolver (strictly `{metadata, data[]}`, native `source_frozen` +
//! `handover_attestation`, zero legacy `tz_handover`).

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tz_signer_core::offline_v5::handover::{Closed, EIP8559_VERSION};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_wire::pq_v25::{Erc8517Role, V25_PUBLIC_KEY_LEN};
use tz_signer_wire::pq_v25_ext::{Eip8559ExportResponseV25, Eip8559IntervalV25};

pub const FROZEN_HANDOVER_STDERR_BEGIN: &str = "-----BEGIN TZ-EIP8559-V6-FROZEN-HANDOVER-----";
pub const FROZEN_HANDOVER_STDERR_END: &str = "-----END TZ-EIP8559-V6-FROZEN-HANDOVER-----";

pub use crate::commands_v25_freeze::build_eip8559_v6_board_document;
pub use crate::eip8559_ext_codec::{
    build_optee_handover_attestation, HandoverAttestationJson, HandoverTargetBindingJson,
    OpteeRpmbV5EvidenceJson, ParsedHandoverAttestation, ERR_DUPLICATE_PUBKEY_FROZEN,
    ERR_UNVERIFIABLE_UNFROZEN_WITH_PIN,
};
pub use crate::eip8559_v6_parse::{
    parse_eip8559_v6_json, validate_internal_conflicts, LEGACY_RC1_LAYOUT_ERR,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559MetadataV6 {
    pub interchange_format_version: String,
    pub genesis_validators_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559LeafRangeJson {
    pub first: String,
    pub last: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559SignedBlockJson {
    pub slot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559SignedAttestationJson {
    pub source_epoch: String,
    pub target_epoch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559DataItemJson {
    pub pubkey: String,
    pub used_leaf_ranges: Vec<Eip8559LeafRangeJson>,
    pub signed_blocks: Vec<Eip8559SignedBlockJson>,
    pub signed_attestations: Vec<Eip8559SignedAttestationJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_frozen: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover_attestation: Option<HandoverAttestationJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559DocumentV6 {
    pub metadata: Eip8559MetadataV6,
    pub data: Vec<Eip8559DataItemJson>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEip8559Entry {
    pub pubkey: [u8; V25_PUBLIC_KEY_LEN],
    pub used_leaf_ranges: Vec<Eip8559IntervalV25>,
    pub signed_blocks: Vec<(u64, Option<[u8; 32]>)>,
    pub signed_attestations: Vec<(u64, u64, Option<[u8; 32]>)>,
    pub source_frozen: bool,
    pub handover_attestation: Option<ParsedHandoverAttestation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEip8559DocumentV6 {
    pub genesis_validators_root: [u8; 32],
    pub entries: Vec<ParsedEip8559Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEip8559Target {
    pub slot_id: u8,
    pub genesis_validators_root: [u8; 32],
    pub pubkey: [u8; V25_PUBLIC_KEY_LEN],
    pub intervals: Vec<Eip8559IntervalV25>,
    pub signed_blocks: Vec<(u64, Option<[u8; 32]>)>,
    pub signed_attestations: Vec<(u64, u64, Option<[u8; 32]>)>,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub source_frozen: bool,
    pub handover_attestation: Option<ParsedHandoverAttestation>,
}

/// Converts a TA `Eip8559ExportResponseV25` into a native `#13059` EIP-8559 Draft v6 JSON document.
pub fn build_eip8559_v6_document(resp: &Eip8559ExportResponseV25) -> Eip8559DocumentV6 {
    let used_leaf_ranges = resp
        .closed_intervals
        .iter()
        .map(|iv| Eip8559LeafRangeJson { first: iv.first.to_string(), last: iv.last.to_string() })
        .collect();
    let signed_blocks = match resp.highest_block_slot {
        Some(slot) => vec![Eip8559SignedBlockJson { slot: slot.to_string(), signing_root: None }],
        None => Vec::new(),
    };
    let signed_attestations = match (resp.highest_source_epoch, resp.highest_target_epoch) {
        (Some(s), Some(t)) => vec![Eip8559SignedAttestationJson {
            source_epoch: s.to_string(),
            target_epoch: t.to_string(),
            signing_root: None,
        }],
        _ => Vec::new(),
    };
    let (source_frozen, handover_attestation) = if resp.frozen {
        let att = build_optee_handover_attestation(
            &resp.source_device_pk,
            &resp.target_device_pk.unwrap_or([0u8; 32]),
            &resp.target_nonce.unwrap_or([0u8; 32]),
            &resp.transfer_id.unwrap_or([0u8; 32]),
            &resp.revocation_receipt.unwrap_or([0u8; 48]),
            &resp.source_init_id,
            resp.source_anchor_gen.unwrap_or(0),
            &resp.source_manifest_hash.unwrap_or([0u8; 32]),
            &resp.handover_digest.unwrap_or([0u8; 32]),
            &resp.handover_attestation_sig.unwrap_or([0u8; 64]),
        );
        (Some(true), Some(att))
    } else {
        (None, None)
    };
    Eip8559DocumentV6 {
        metadata: Eip8559MetadataV6 {
            interchange_format_version: EIP8559_VERSION.to_string(),
            genesis_validators_root: encode_hex_0x(&resp.genesis_validators_root),
        },
        data: vec![Eip8559DataItemJson {
            pubkey: encode_hex_0x(resp.xmss_pk.as_bytes()),
            used_leaf_ranges,
            signed_blocks,
            signed_attestations,
            source_frozen,
            handover_attestation,
        }],
    }
}

/// Converts a TA `Eip8559ExportResponseV25` into a native `#13059` EIP-8559 v6 document and enforces
/// Builder invariants (empty `signed_blocks` and `signed_attestations`).
pub fn build_eip8559_v6_document_for_role(
    resp: &Eip8559ExportResponseV25,
    role: Erc8517Role,
) -> Result<Eip8559DocumentV6, String> {
    let doc = build_eip8559_v6_document(resp);
    if role == Erc8517Role::Builder
        && (!doc.data[0].signed_blocks.is_empty() || !doc.data[0].signed_attestations.is_empty())
    {
        return Err(
            "Builder EIP-8559 export must have empty signed_blocks and signed_attestations".into(),
        );
    }
    Ok(doc)
}

/// Persists serialized EIP-8559 v6 JSON via `write_fn`. If the TA is already frozen
/// (`frozen == true`) and writing to disk fails, writes and flushes the complete JSON framed
/// by BEGIN/END markers to `err_out`, strictly checking both `write_all` and `flush`.
pub fn persist_eip8559_export_output<W, F>(
    out_path: &Path,
    serialized: &str,
    frozen: bool,
    write_fn: F,
    err_out: &mut W,
) -> Result<(), String>
where
    W: Write,
    F: FnOnce(&Path, &[u8]) -> Result<(), String>,
{
    match write_fn(out_path, serialized.as_bytes()) {
        Ok(()) => Ok(()),
        Err(write_err) => {
            if !frozen {
                return Err(write_err);
            }
            let framed = format!(
                "{FROZEN_HANDOVER_STDERR_BEGIN}\n{serialized}\n{FROZEN_HANDOVER_STDERR_END}\n"
            );
            match err_out.write_all(framed.as_bytes()).and_then(|()| err_out.flush()) {
                Ok(()) => Err(format!(
                    "CRITICAL: source board is already frozen in F3(RevokedTombstone), but writing '{}' failed ({write_err}); complete frozen EIP-8559 v6 JSON was written and flushed to stderr between {FROZEN_HANDOVER_STDERR_BEGIN} and {FROZEN_HANDOVER_STDERR_END} — save it for replacement Board B import",
                    out_path.display()
                )),
                Err(stderr_err) => Err(format!(
                    "CRITICAL DOUBLE FAILURE: source board is ALREADY permanently frozen in F3(RevokedTombstone), writing '{}' failed ({write_err}), AND writing/flushing fallback JSON to stderr ALSO failed ({stderr_err}); FIRST recover the exact frozen bundle read-only (0 RPMB writes, no admin signer required) via `tz-admin-cli v25-export-eip8559 --reexport-frozen --out <writable-path>`; ONLY if the frozen source board is physically destroyed/unreachable, perform last-resort tombstoneless emergency recovery on replacement Board B via `v25-emergency-recover`",
                    out_path.display()
                )),
            }
        }
    }
}

pub fn persist_eip8559_export_output_with_fallback<W: Write>(
    out_path: &Path,
    json_payload: &str,
    frozen: bool,
    fallback_writer: &mut W,
) -> Result<(), String> {
    persist_eip8559_export_output(
        out_path,
        json_payload,
        frozen,
        crate::client::write_private_file_atomic,
        fallback_writer,
    )
}

/// Resolves and merges the target validator entry from a parsed `#13059` EIP-8559 Draft v6 doc.
pub fn resolve_eip8559_target(
    doc: &ParsedEip8559DocumentV6,
    explicit_slot: Option<u8>,
    known_slots: &[(u8, [u8; V25_PUBLIC_KEY_LEN])],
) -> Result<ResolvedEip8559Target, String> {
    if doc.entries.is_empty() {
        return Err("EIP-8559 data[] is empty".into());
    }
    let (slot_id, target_pk) = match explicit_slot {
        Some(sid) => {
            let pk = known_slots
                .iter()
                .find(|(s, _)| *s == sid)
                .map(|(_, pk)| *pk)
                .ok_or_else(|| format!("unknown validator slot_id {sid} on target TA"))?;
            (sid, pk)
        }
        None => {
            let distinct: BTreeSet<[u8; V25_PUBLIC_KEY_LEN]> =
                doc.entries.iter().map(|e| e.pubkey).collect();
            if distinct.len() != 1 {
                return Err(
                    "multi-key EIP-8559 data[] requires explicit --slot-id to select target key"
                        .into(),
                );
            }
            let pk = *distinct.iter().next().unwrap();
            let sid = known_slots
                .iter()
                .find(|(_, spk)| *spk == pk)
                .map(|(s, _)| *s)
                .ok_or_else(|| {
                    format!(
                        "EIP-8559 pubkey {} does not match any slot on target TA",
                        encode_hex_0x(&pk)
                    )
                })?;
            (sid, pk)
        }
    };

    let matching: Vec<&ParsedEip8559Entry> =
        doc.entries.iter().filter(|e| e.pubkey == target_pk).collect();
    if matching.is_empty() {
        return Err(format!(
            "no EIP-8559 data[] entry matches slot {slot_id} pubkey {}",
            encode_hex_0x(&target_pk)
        ));
    }
    let any_frozen = matching.iter().any(|e| e.source_frozen);
    if any_frozen && matching.len() != 1 {
        return Err(format!(
            "{ERR_DUPLICATE_PUBKEY_FROZEN}: frozen EIP-8559 handover file must contain target pubkey exactly once in data[]"
        ));
    }

    let mut all_pairs = Vec::new();
    let mut all_blocks = Vec::new();
    let mut all_atts = Vec::new();
    for m in &matching {
        for iv in &m.used_leaf_ranges {
            all_pairs.push((iv.first, iv.last));
        }
        all_blocks.extend_from_slice(&m.signed_blocks);
        all_atts.extend_from_slice(&m.signed_attestations);
    }
    let mut closed = Closed::default();
    closed.import(&all_pairs).ok_or_else(|| {
        "EIP-8559 used_leaf_ranges exceed 16 canonical segments or invalid".to_string()
    })?;
    let (inclusive, count) = closed.export_inclusive();
    let intervals = inclusive[..count]
        .iter()
        .map(|&(first, last)| Eip8559IntervalV25 { first, last })
        .collect();
    let (highest_block_slot, highest_vote) =
        validate_internal_conflicts(&all_blocks, &all_atts)?;
    let (highest_source_epoch, highest_target_epoch) = match highest_vote {
        Some((s, t)) => (Some(s), Some(t)),
        None => (None, None),
    };
    let (source_frozen, handover_attestation) = if matching.len() == 1 {
        (matching[0].source_frozen, matching[0].handover_attestation.clone())
    } else {
        (false, None)
    };
    Ok(ResolvedEip8559Target {
        slot_id,
        genesis_validators_root: doc.genesis_validators_root,
        pubkey: target_pk,
        intervals,
        signed_blocks: all_blocks,
        signed_attestations: all_atts,
        highest_block_slot,
        highest_source_epoch,
        highest_target_epoch,
        source_frozen,
        handover_attestation,
    })
}
