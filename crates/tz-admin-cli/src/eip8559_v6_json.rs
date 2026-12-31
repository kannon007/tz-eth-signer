//! Canonical EIP-8559 Draft v6 JSON interchange types, serializer, and multi-key target resolver
//! (strictly `{metadata, data[]}`, zero `closed_intervals`).

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tz_signer_core::offline_v5::handover::{
    Closed, EIP8559_VERSION, HANDOVER_ATTEST_SCHEMA_VERSION,
};
use tz_signer_core::offline_v5::handover_board::{
    compute_board_slots_hash, HANDOVER_ATTEST_SCHEMA_VERSION_V3,
};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_wire::pq_v25::{Erc8517Role, V25_PUBLIC_KEY_LEN, V5_ANCHOR_LEN};
use tz_signer_wire::pq_v25_ext::{Eip8559ExportResponseV25, Eip8559IntervalV25};

pub const FROZEN_HANDOVER_STDERR_BEGIN: &str = "-----BEGIN TZ-EIP8559-V6-FROZEN-HANDOVER-----";
pub const FROZEN_HANDOVER_STDERR_END: &str = "-----END TZ-EIP8559-V6-FROZEN-HANDOVER-----";

use crate::commands_v25::format_v5_mode;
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
pub struct TzHandoverExtensionJson {
    pub attest_schema_version: u8,
    pub slot_id: u8,
    pub mode: String,
    pub frozen: bool,
    pub source_init_id: String,
    pub source_device_pk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_anchor_gen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_manifest_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_pk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_receipt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover_attestation_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_slots_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559DataItemJson {
    pub pubkey: String,
    pub used_leaf_ranges: Vec<Eip8559LeafRangeJson>,
    pub signed_blocks: Vec<Eip8559SignedBlockJson>,
    pub signed_attestations: Vec<Eip8559SignedAttestationJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tz_handover: Option<TzHandoverExtensionJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Eip8559DocumentV6 {
    pub metadata: Eip8559MetadataV6,
    pub data: Vec<Eip8559DataItemJson>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTzHandover {
    pub attest_schema_version: u8,
    pub slot_id: u8,
    pub mode: String,
    pub frozen: bool,
    pub source_init_id: [u8; 32],
    pub source_device_pk: [u8; 32],
    pub source_anchor_gen: Option<u64>,
    pub source_manifest_hash: Option<[u8; 32]>,
    pub target_device_pk: Option<[u8; 32]>,
    pub target_nonce: Option<[u8; 32]>,
    pub transfer_id: Option<[u8; 32]>,
    pub revocation_receipt: Option<[u8; V5_ANCHOR_LEN]>,
    pub handover_attestation_sig: Option<[u8; 64]>,
    pub board_slots_hash: Option<[u8; 32]>,
    pub slot_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEip8559Entry {
    pub pubkey: [u8; V25_PUBLIC_KEY_LEN],
    pub used_leaf_ranges: Vec<Eip8559IntervalV25>,
    pub signed_blocks: Vec<(u64, Option<[u8; 32]>)>,
    pub signed_attestations: Vec<(u64, u64, Option<[u8; 32]>)>,
    pub tz_handover: Option<ParsedTzHandover>,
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
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub tz_handover: Option<ParsedTzHandover>,
    pub board_slot_digests: Option<Vec<[u8; 32]>>,
}

/// Converts a TA `Eip8559ExportResponseV25` into a canonical EIP-8559 Draft v6 JSON document.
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
    let tz_handover = TzHandoverExtensionJson {
        attest_schema_version: HANDOVER_ATTEST_SCHEMA_VERSION,
        slot_id: resp.slot_id,
        mode: format_v5_mode(resp.mode).into(),
        frozen: resp.frozen,
        source_init_id: encode_hex_0x(&resp.source_init_id),
        source_device_pk: encode_hex_0x(&resp.source_device_pk),
        source_anchor_gen: resp.frozen.then(|| resp.source_anchor_gen.map(|g| g.to_string())).flatten(),
        source_manifest_hash: resp
            .frozen
            .then(|| resp.source_manifest_hash.map(|h| encode_hex_0x(&h)))
            .flatten(),
        target_device_pk: resp
            .frozen
            .then(|| resp.target_device_pk.map(|pk| encode_hex_0x(&pk)))
            .flatten(),
        target_nonce: resp
            .frozen
            .then(|| resp.target_nonce.map(|n| encode_hex_0x(&n)))
            .flatten(),
        transfer_id: resp.frozen.then(|| resp.transfer_id.map(|t| encode_hex_0x(&t))).flatten(),
        revocation_receipt: resp
            .frozen
            .then(|| resp.revocation_receipt.map(|r| encode_hex_0x(&r)))
            .flatten(),
        handover_attestation_sig: resp
            .frozen
            .then(|| resp.handover_attestation_sig.map(|s| encode_hex_0x(&s)))
            .flatten(),
        board_slots_hash: None,
        slot_digest: None,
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
            tz_handover: Some(tz_handover),
        }],
    }
}

/// Converts a TA `Eip8559ExportResponseV25` into a canonical EIP-8559 Draft v6 JSON document
/// and enforces role invariants (`Builder` exports MUST carry empty `signed_blocks` and
/// `signed_attestations`).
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

pub use crate::commands_v25_freeze::build_eip8559_v6_board_document;

/// Persists serialized EIP-8559 v6 JSON via `write_fn`. If the TA is already frozen
/// (`frozen == true`) and writing to disk fails, writes and flushes the complete JSON
/// framed by BEGIN/END markers to `err_out`, strictly checking both `write_all` and `flush`.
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
            let fallback_res = err_out
                .write_all(framed.as_bytes())
                .and_then(|()| err_out.flush());
            match fallback_res {
                Ok(()) => Err(format!(
                    "CRITICAL: source board is already frozen in F3(RevokedTombstone), but writing '{}' failed ({write_err}); complete frozen EIP-8559 v6 JSON was written and flushed to stderr between {FROZEN_HANDOVER_STDERR_BEGIN} and {FROZEN_HANDOVER_STDERR_END} — save it for replacement Board B import",
                    out_path.display()
                )),
                Err(stderr_err) => Err(format!(
                    "CRITICAL DOUBLE FAILURE: source board is ALREADY permanently frozen in F3(RevokedTombstone), writing '{}' failed ({write_err}), AND writing/flushing fallback JSON to stderr ALSO failed ({stderr_err}); frozen handover bundle could NOT be persisted to disk or stderr — perform tombstoneless emergency recovery on replacement Board B via `v25-emergency-recover` (explicit leaf skip + monotonic lease advance)",
                    out_path.display()
                )),
            }
        }
    }
}

/// Persists serialized EIP-8559 v6 JSON atomically to `out_path`, falling back to
/// `fallback_writer` if `frozen == true` and file persistence fails.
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

/// Resolves and merges the target validator entry from a parsed EIP-8559 Draft v6 document.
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
    let any_frozen = matching
        .iter()
        .any(|e| e.tz_handover.as_ref().is_some_and(|h| h.frozen));
    if any_frozen && matching.len() != 1 {
        return Err(
            "frozen EIP-8559 handover file must contain target pubkey exactly once in data[]"
                .into(),
        );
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
    let tz_handover = if matching.len() == 1 {
        matching[0].tz_handover.clone()
    } else {
        None
    };
    let board_slot_digests = if let Some(ref h) = tz_handover {
        if h.attest_schema_version == HANDOVER_ATTEST_SCHEMA_VERSION_V3 {
            let expected_hash = h.board_slots_hash.ok_or_else(|| {
                "schema v3 tz_handover missing required board_slots_hash".to_string()
            })?;
            let mut digests = Vec::with_capacity(doc.entries.len());
            for (idx, e) in doc.entries.iter().enumerate() {
                let eh = e.tz_handover.as_ref().ok_or_else(|| {
                    format!("schema v3 data[{idx}] missing tz_handover metadata")
                })?;
                if eh.attest_schema_version != HANDOVER_ATTEST_SCHEMA_VERSION_V3
                    || !eh.frozen
                    || eh.board_slots_hash != Some(expected_hash)
                    || eh.transfer_id != h.transfer_id
                    || eh.revocation_receipt != h.revocation_receipt
                    || eh.handover_attestation_sig != h.handover_attestation_sig
                {
                    return Err(format!(
                        "schema v3 data[{idx}] board-level tz_handover mismatch across slots"
                    ));
                }
                digests.push(eh.slot_digest.ok_or_else(|| {
                    format!("schema v3 data[{idx}] missing slot_digest")
                })?);
            }
            let calc = compute_board_slots_hash(&digests)
                .map_err(|e| format!("invalid schema v3 board_slot_digests: {e:?}"))?;
            if calc != expected_hash {
                return Err("schema v3 board_slots_hash does not match slot_digest list".into());
            }
            Some(digests)
        } else {
            None
        }
    } else {
        None
    };
    Ok(ResolvedEip8559Target {
        slot_id,
        genesis_validators_root: doc.genesis_validators_root,
        pubkey: target_pk,
        intervals,
        highest_block_slot,
        highest_source_epoch,
        highest_target_epoch,
        tz_handover,
        board_slot_digests,
    })
}
