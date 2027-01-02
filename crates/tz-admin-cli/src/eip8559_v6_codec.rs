//! Canonical `ethereum/EIPs#13059` EIP-8559 Draft v6 JSON interchange types, serializer, and
//! multi-key target resolver (strictly `{metadata, data[]}`, native `source_frozen` +
//! `handover_attestation`, zero legacy `tz_handover`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tz_signer_core::crypto::admin_auth::validate_ed25519_pk;
use tz_signer_core::offline_v5::handover::{verify_canonical_used_leaf_ranges, Closed, EIP8559_VERSION};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_wire::pq_v25::{Erc8517Role, V25_PUBLIC_KEY_LEN, V5_ANCHOR_LEN};
use tz_signer_wire::pq_v25_ext::{Eip8559ExportResponseV25, Eip8559IntervalV25};

pub const FROZEN_HANDOVER_STDERR_BEGIN: &str = "-----BEGIN TZ-EIP8559-V6-FROZEN-HANDOVER-----";
pub const FROZEN_HANDOVER_STDERR_END: &str = "-----END TZ-EIP8559-V6-FROZEN-HANDOVER-----";

use crate::ceremony::parse_hex_fixed;
pub use crate::commands_v25_freeze::build_eip8559_v6_board_document;
pub use crate::eip8559_ext_codec::{
    build_optee_handover_attestation, HandoverAttestationJson, HandoverTargetBindingJson,
    OpteeRpmbV5EvidenceJson, ParsedHandoverAttestation, ERR_DUPLICATE_PUBKEY_FROZEN,
    parse_handover_attestation, verify_handover_digest_matches_entry,
    ERR_UNVERIFIABLE_UNFROZEN_WITH_PIN,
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

fn require_nonzero_field<const N: usize>(
    val: Option<[u8; N]>,
    field: &str,
) -> Result<[u8; N], String> {
    match val {
        Some(bytes) if bytes != [0u8; N] => Ok(bytes),
        _ => Err(format!("frozen EIP-8559 export response missing/zero {field}")),
    }
}

/// Converts a TA `Eip8559ExportResponseV25` into a native `#13059` EIP-8559 Draft v6 JSON document.
pub fn build_eip8559_v6_document(
    resp: &Eip8559ExportResponseV25,
) -> Result<Eip8559DocumentV6, String> {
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
        let target_device_pk =
            require_nonzero_field::<32>(resp.target_device_pk, "target_device_pk")?;
        let target_nonce = require_nonzero_field::<32>(resp.target_nonce, "target_nonce")?;
        let transfer_id = require_nonzero_field::<32>(resp.transfer_id, "transfer_id")?;
        let revocation_receipt =
            require_nonzero_field::<V5_ANCHOR_LEN>(resp.revocation_receipt, "revocation_receipt")?;
        let source_anchor_gen = match resp.source_anchor_gen {
            Some(g) if g >= 1 => g,
            _ => {
                return Err(
                    "frozen EIP-8559 export response missing/zero source_anchor_gen".into(),
                );
            }
        };
        let source_manifest_hash =
            require_nonzero_field::<32>(resp.source_manifest_hash, "source_manifest_hash")?;
        let handover_digest =
            require_nonzero_field::<32>(resp.handover_digest, "handover_digest")?;
        let handover_attestation_sig = require_nonzero_field::<64>(
            resp.handover_attestation_sig,
            "handover_attestation_sig",
        )?;
        let att = build_optee_handover_attestation(
            &resp.source_device_pk,
            &target_device_pk,
            &target_nonce,
            &transfer_id,
            &revocation_receipt,
            &resp.source_init_id,
            source_anchor_gen,
            &source_manifest_hash,
            &handover_digest,
            &handover_attestation_sig,
        );
        (Some(true), Some(att))
    } else {
        (None, None)
    };
    Ok(Eip8559DocumentV6 {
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
    })
}

/// Converts a TA `Eip8559ExportResponseV25` into a native `#13059` EIP-8559 v6 document and enforces
/// Builder invariants (empty `signed_blocks` and `signed_attestations`).
pub fn build_eip8559_v6_document_for_role(
    resp: &Eip8559ExportResponseV25,
    role: Erc8517Role,
) -> Result<Eip8559DocumentV6, String> {
    let doc = build_eip8559_v6_document(resp)?;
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

pub const LEGACY_RC1_LAYOUT_ERR: &str = "unsupported legacy v0.5.0-rc.1 flat JSON layout; requires canonical EIP-8559 Draft v6 JSON ({metadata, data[]})";

pub(crate) fn validate_canonical_ed25519_pk(pk: &[u8; 32], label: &str) -> Result<(), String> {
    if *pk == [0u8; 32] {
        return Err(format!("{label}: must not be all-zero"));
    }
    validate_ed25519_pk(pk).map_err(|_| format!("{label}: invalid or weak Ed25519 public key"))?;
    let non_canon = (pk[31] & 0x7F) == 0x7F && pk[1..31] == [0xFF; 30] && pk[0] >= 0xED;
    if non_canon {
        return Err(format!("{label}: non-canonical Ed25519 public key encoding (y >= p)"));
    }
    Ok(())
}

fn parse_strict_dec_str<'a>(val: &'a Value, field: &str) -> Result<&'a str, String> {
    let s = val.as_str().ok_or_else(|| format!("{field}: must be a decimal string"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field}: invalid decimal string '{s}'"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(format!("{field}: leading zeros forbidden ('{s}')"));
    }
    Ok(s)
}

fn parse_strict_u32(val: &Value, field: &str) -> Result<u32, String> {
    parse_strict_dec_str(val, field)?
        .parse::<u32>()
        .map_err(|_| format!("{field}: out of u32 range"))
}

pub(crate) fn parse_strict_u64(val: &Value, field: &str) -> Result<u64, String> {
    parse_strict_dec_str(val, field)?
        .parse::<u64>()
        .map_err(|_| format!("{field}: out of u64 range"))
}

pub(crate) fn req_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn opt_hex32(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<[u8; 32]>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_hex_fixed::<32>(s, key)?)),
        Some(_) => Err(format!("{key}: must be a 32-byte hex string")),
    }
}

pub type ConflictWatermarks = (Option<u64>, Option<(u64, u64)>);

pub fn validate_internal_conflicts(
    blocks: &[(u64, Option<[u8; 32]>)],
    atts: &[(u64, u64, Option<[u8; 32]>)],
) -> Result<ConflictWatermarks, String> {
    for (i, &(s1, r1)) in blocks.iter().enumerate() {
        for &(s2, r2) in &blocks[i + 1..] {
            if s1 == s2 && (r1.is_none() || r1 != r2) {
                return Err(format!("EIP-8559 internal conflicting signed_blocks at slot {s1}"));
            }
        }
    }
    for (i, &(src1, tgt1, r1)) in atts.iter().enumerate() {
        for &(src2, tgt2, r2) in &atts[i + 1..] {
            if tgt1 == tgt2 && (src1 != src2 || r1.is_none() || r1 != r2) {
                return Err(format!("EIP-8559 internal double-vote conflict at target_epoch {tgt1}"));
            }
            if (src1 < src2 && tgt2 < tgt1) || (src2 < src1 && tgt1 < tgt2) {
                return Err(format!(
                    "EIP-8559 internal surround-vote conflict: ({src1},{tgt1}) vs ({src2},{tgt2})"
                ));
            }
        }
    }
    let highest_block = blocks.iter().map(|&(s, _)| s).max();
    let highest_vote = if atts.is_empty() {
        None
    } else {
        let max_s = atts.iter().map(|&(s, _, _)| s).max().unwrap_or(0);
        let max_t = atts.iter().map(|&(_, t, _)| t).max().unwrap_or(0);
        if !tz_signer_core::valid_vote(max_s, max_t) {
            return Err(format!("EIP-8559 reduced FFG watermark ({max_s},{max_t}) invalid"));
        }
        Some((max_s, max_t))
    };
    Ok((highest_block, highest_vote))
}

fn parse_entry(gvr: [u8; 32], idx: usize, item: &Value) -> Result<ParsedEip8559Entry, String> {
    let item_obj = item
        .as_object()
        .ok_or_else(|| format!("data[{idx}]: must be an object"))?;
    if item_obj.get("tz_handover").is_some_and(|v| !v.is_null()) {
        return Err(format!(
            "data[{idx}]: legacy private 'tz_handover' extension is unsupported; use native EIP-8559 #13059 source_frozen + handover_attestation"
        ));
    }
    let pubkey = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(
        req_str(item_obj, "pubkey")?,
        &format!("data[{idx}].pubkey"),
    )?;
    if pubkey == [0u8; V25_PUBLIC_KEY_LEN] {
        return Err(format!("data[{idx}].pubkey must not be all-zero"));
    }
    let ranges_arr = item_obj
        .get("used_leaf_ranges")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("data[{idx}].used_leaf_ranges must be an array"))?;
    let mut used_leaf_ranges = Vec::with_capacity(ranges_arr.len());
    let mut pairs = Vec::with_capacity(ranges_arr.len());
    for (ri, r) in ranges_arr.iter().enumerate() {
        let ro = r
            .as_object()
            .ok_or_else(|| format!("data[{idx}].used_leaf_ranges[{ri}] must be an object"))?;
        let first = parse_strict_u32(
            ro.get("first")
                .ok_or_else(|| format!("data[{idx}].used_leaf_ranges[{ri}].first missing"))?,
            "first",
        )?;
        let last = parse_strict_u32(
            ro.get("last")
                .ok_or_else(|| format!("data[{idx}].used_leaf_ranges[{ri}].last missing"))?,
            "last",
        )?;
        if first > last {
            return Err(format!(
                "data[{idx}].used_leaf_ranges[{ri}]: first ({first}) > last ({last})"
            ));
        }
        used_leaf_ranges.push(Eip8559IntervalV25 { first, last });
        pairs.push((first, last));
    }
    let blocks_arr = item_obj
        .get("signed_blocks")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("data[{idx}].signed_blocks must be an array"))?;
    let mut signed_blocks = Vec::with_capacity(blocks_arr.len());
    for (bi, b) in blocks_arr.iter().enumerate() {
        let bo = b
            .as_object()
            .ok_or_else(|| format!("data[{idx}].signed_blocks[{bi}] must be an object"))?;
        let slot = parse_strict_u64(
            bo.get("slot")
                .ok_or_else(|| format!("data[{idx}].signed_blocks[{bi}].slot missing"))?,
            "slot",
        )?;
        signed_blocks.push((slot, opt_hex32(bo, "signing_root")?));
    }
    let atts_arr = item_obj
        .get("signed_attestations")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("data[{idx}].signed_attestations must be an array"))?;
    let mut signed_attestations = Vec::with_capacity(atts_arr.len());
    for (ai, a) in atts_arr.iter().enumerate() {
        let ao = a
            .as_object()
            .ok_or_else(|| format!("data[{idx}].signed_attestations[{ai}] must be an object"))?;
        let src = parse_strict_u64(
            ao.get("source_epoch").ok_or_else(|| {
                format!("data[{idx}].signed_attestations[{ai}].source_epoch missing")
            })?,
            "source_epoch",
        )?;
        let tgt = parse_strict_u64(
            ao.get("target_epoch").ok_or_else(|| {
                format!("data[{idx}].signed_attestations[{ai}].target_epoch missing")
            })?,
            "target_epoch",
        )?;
        if !tz_signer_core::valid_vote(src, tgt) {
            return Err(format!(
                "data[{idx}].signed_attestations[{ai}]: invalid FFG vote ({src}, {tgt})"
            ));
        }
        signed_attestations.push((src, tgt, opt_hex32(ao, "signing_root")?));
    }
    let _ = validate_internal_conflicts(&signed_blocks, &signed_attestations)?;

    let source_frozen = match item_obj.get("source_frozen") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(format!("data[{idx}].source_frozen must be a boolean")),
    };
    let raw_att = item_obj.get("handover_attestation").filter(|v| !v.is_null());
    if source_frozen && raw_att.is_none() {
        return Err(format!(
            "FROZEN_WITHOUT_ATTESTATION: data[{idx}].source_frozen == true requires handover_attestation"
        ));
    }
    if !source_frozen && raw_att.is_some() {
        return Err(format!(
            "data[{idx}].handover_attestation requires source_frozen == true"
        ));
    }
    let handover_attestation = if let Some(att_val) = raw_att {
        verify_canonical_used_leaf_ranges(&pairs)
            .map_err(|e| format!("data[{idx}].used_leaf_ranges non-canonical: {e:?}"))?;
        let parsed_att = parse_handover_attestation(att_val)?;
        let mut closed = Closed::default();
        closed
            .import(&pairs)
            .ok_or_else(|| format!("data[{idx}].used_leaf_ranges exceed 16 canonical segments"))?;
        verify_handover_digest_matches_entry(
            gvr,
            pubkey,
            &closed,
            &signed_blocks,
            &signed_attestations,
            &parsed_att,
        )?;
        Some(parsed_att)
    } else {
        None
    };

    Ok(ParsedEip8559Entry {
        pubkey,
        used_leaf_ranges,
        signed_blocks,
        signed_attestations,
        source_frozen,
        handover_attestation,
    })
}

/// Strictly parses and validates a canonical `ethereum/EIPs#13059` EIP-8559 Draft v6 JSON string.
pub fn parse_eip8559_v6_json(raw: &str) -> Result<ParsedEip8559DocumentV6, String> {
    let root: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "EIP-8559 root must be a JSON object".to_string())?;
    if (!obj.contains_key("metadata") || !obj.contains_key("data"))
        && (obj.contains_key("format_version") || obj.contains_key("closed_intervals"))
    {
        return Err(LEGACY_RC1_LAYOUT_ERR.into());
    }
    let meta = obj
        .get("metadata")
        .and_then(Value::as_object)
        .ok_or_else(|| "EIP-8559 missing 'metadata' object".to_string())?;
    let ver = meta
        .get("interchange_format_version")
        .and_then(Value::as_str)
        .ok_or_else(|| "metadata.interchange_format_version must be string \"6\"".to_string())?;
    if ver != "6" {
        return Err(format!(
            "unsupported EIP-8559 interchange_format_version '{ver}' (expected string \"6\")"
        ));
    }
    let gvr = parse_hex_fixed::<32>(
        req_str(meta, "genesis_validators_root")?,
        "metadata.genesis_validators_root",
    )?;
    if gvr == [0u8; 32] {
        return Err("metadata.genesis_validators_root must not be all-zero".into());
    }
    let data = obj
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| "EIP-8559 missing 'data' array".to_string())?;
    let mut entries = Vec::with_capacity(data.len());
    let mut seen: BTreeMap<[u8; V25_PUBLIC_KEY_LEN], (usize, bool)> = BTreeMap::new();
    for (idx, item) in data.iter().enumerate() {
        let entry = parse_entry(gvr, idx, item)?;
        let e = seen.entry(entry.pubkey).or_insert((0, false));
        e.0 += 1;
        e.1 |= entry.source_frozen;
        if e.0 > 1 && e.1 {
            return Err(format!(
                "{ERR_DUPLICATE_PUBKEY_FROZEN}: duplicate pubkey in data[] with source_frozen == true"
            ));
        }
        entries.push(entry);
    }
    Ok(ParsedEip8559DocumentV6 { genesis_validators_root: gvr, entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V5Mode};

    fn sample_frozen_response() -> Eip8559ExportResponseV25 {
        Eip8559ExportResponseV25 {
            format_version: 6,
            slot_id: 0,
            genesis_validators_root: [0x4B; 32],
            xmss_pk: LeanXmssV25PublicKey::from_bytes([0x22; V25_PUBLIC_KEY_LEN]),
            mode: V5Mode::Orbit,
            closed_intervals: vec![Eip8559IntervalV25 { first: 0, last: 3 }],
            highest_block_slot: Some(12),
            highest_source_epoch: Some(1),
            highest_target_epoch: Some(2),
            frozen: true,
            revocation_receipt: Some([0x33; V5_ANCHOR_LEN]),
            source_init_id: [0x44; 32],
            source_device_pk: [0x55; 32],
            source_anchor_gen: Some(7),
            source_manifest_hash: Some([0x66; 32]),
            transfer_id: Some([0x77; 32]),
            handover_digest: Some([0x88; 32]),
            handover_attestation_sig: Some([0x99; 64]),
            target_device_pk: Some([0xAA; 32]),
            target_nonce: Some([0xBB; 32]),
        }
    }

    #[test]
    fn build_eip8559_v6_document_succeeds_for_unfrozen_and_valid_frozen() {
        let mut unfrozen = sample_frozen_response();
        unfrozen.frozen = false;
        unfrozen.target_device_pk = None;
        unfrozen.target_nonce = None;
        unfrozen.transfer_id = None;
        unfrozen.revocation_receipt = None;
        unfrozen.source_anchor_gen = None;
        unfrozen.source_manifest_hash = None;
        unfrozen.handover_digest = None;
        unfrozen.handover_attestation_sig = None;
        let doc_u = build_eip8559_v6_document(&unfrozen).unwrap();
        assert_eq!(doc_u.data[0].source_frozen, None);
        assert_eq!(doc_u.data[0].handover_attestation, None);

        let frozen = sample_frozen_response();
        let doc_f = build_eip8559_v6_document(&frozen).unwrap();
        assert_eq!(doc_f.data[0].source_frozen, Some(true));
        let att = doc_f.data[0].handover_attestation.as_ref().unwrap();
        assert_eq!(att.attest_schema_version, "1");
        assert_eq!(att.evidence.source_anchor_gen, "7");
    }

    #[test]
    fn build_eip8559_v6_document_rejects_every_missing_or_zero_frozen_field() {
        type FrozenCase = (&'static str, Box<dyn Fn(&mut Eip8559ExportResponseV25)>);
        let mut cases: Vec<FrozenCase> = vec![
            ("target_device_pk", Box::new(|r| r.target_device_pk = None)),
            ("target_device_pk", Box::new(|r| r.target_device_pk = Some([0; 32]))),
            ("target_nonce", Box::new(|r| r.target_nonce = None)),
            ("target_nonce", Box::new(|r| r.target_nonce = Some([0; 32]))),
            ("transfer_id", Box::new(|r| r.transfer_id = None)),
            ("transfer_id", Box::new(|r| r.transfer_id = Some([0; 32]))),
            ("revocation_receipt", Box::new(|r| r.revocation_receipt = None)),
            ("revocation_receipt", Box::new(|r| r.revocation_receipt = Some([0; V5_ANCHOR_LEN]))),
            ("source_anchor_gen", Box::new(|r| r.source_anchor_gen = None)),
            ("source_anchor_gen", Box::new(|r| r.source_anchor_gen = Some(0))),
            ("source_manifest_hash", Box::new(|r| r.source_manifest_hash = None)),
            ("source_manifest_hash", Box::new(|r| r.source_manifest_hash = Some([0; 32]))),
            ("handover_digest", Box::new(|r| r.handover_digest = None)),
            ("handover_digest", Box::new(|r| r.handover_digest = Some([0; 32]))),
            ("handover_attestation_sig", Box::new(|r| r.handover_attestation_sig = None)),
            ("handover_attestation_sig", Box::new(|r| r.handover_attestation_sig = Some([0; 64]))),
        ];
        for (field, mutate) in cases.drain(..) {
            let mut resp = sample_frozen_response();
            mutate(&mut resp);
            let err = build_eip8559_v6_document(&resp).unwrap_err();
            assert_eq!(
                err,
                format!("frozen EIP-8559 export response missing/zero {field}"),
                "unexpected err for {field}"
            );
        }
    }
}
