//! Strict EIP-8559 Draft v6 JSON parser, decimal-string validator, `tz_handover` parser,
//! and internal EIP-3076 double-vote / surround-vote conflict checker.

use serde_json::Value;
use tz_signer_core::crypto::admin_auth::validate_ed25519_pk;
use tz_signer_core::offline_v5::handover::{
    compute_target_bound_transfer_id, HANDOVER_ATTEST_SCHEMA_VERSION,
};
use tz_signer_core::offline_v5::handover_board::HANDOVER_ATTEST_SCHEMA_VERSION_V3;
use tz_signer_wire::pq_v25::{V25_PUBLIC_KEY_LEN, V5_ANCHOR_LEN};
use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;

use crate::ceremony::parse_hex_fixed;
use crate::eip8559_v6_json::{ParsedEip8559DocumentV6, ParsedEip8559Entry, ParsedTzHandover};

pub const LEGACY_RC1_LAYOUT_ERR: &str = "unsupported legacy v0.5.0-rc.1 flat JSON layout; v0.5.0-rc.2+ requires canonical EIP-8559 Draft v6 JSON ({metadata, data[]})";

/// Validates a 32-byte Ed25519 public key strictly (valid curve point, non-small-order, and
/// canonical RFC 8032 `y < 2^255 - 19`), matching `tz-signer-core`'s TA check.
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
    let s = val
        .as_str()
        .ok_or_else(|| format!("{field}: must be a decimal string"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field}: invalid decimal string '{s}'"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(format!("{field}: leading zeros forbidden ('{s}')"));
    }
    Ok(s)
}

fn parse_strict_u32(val: &Value, field: &str) -> Result<u32, String> {
    let s = parse_strict_dec_str(val, field)?;
    s.parse::<u32>()
        .map_err(|_| format!("{field}: out of u32 range ('{s}')"))
}

fn parse_strict_u64(val: &Value, field: &str) -> Result<u64, String> {
    let s = parse_strict_dec_str(val, field)?;
    s.parse::<u64>()
        .map_err(|_| format!("{field}: out of u64 range ('{s}')"))
}

fn req_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str, String> {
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

fn parse_tz_handover(val: &Value) -> Result<ParsedTzHandover, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "tz_handover: must be a JSON object".to_string())?;
    let ver_val = obj.get("attest_schema_version").ok_or_else(|| {
        "tz_handover.attest_schema_version: missing unsigned integer (expected 2 or 3; legacy v1 schema rejected)"
            .to_string()
    })?;
    let Some(ver) = ver_val.as_u64() else {
        return Err(format!(
            "tz_handover.attest_schema_version: unsupported {ver_val} (expected 2 or 3; legacy v1 schema rejected)"
        ));
    };
    if ver != u64::from(HANDOVER_ATTEST_SCHEMA_VERSION)
        && ver != u64::from(HANDOVER_ATTEST_SCHEMA_VERSION_V3)
    {
        return Err(format!(
            "tz_handover.attest_schema_version: unsupported {ver} (expected 2 or 3; legacy v1 schema rejected)"
        ));
    }
    let attest_schema_version = ver as u8;
    let slot_id_u64 = obj
        .get("slot_id")
        .and_then(Value::as_u64)
        .ok_or_else(|| "tz_handover.slot_id: missing u8".to_string())?;
    let slot_id = u8::try_from(slot_id_u64).map_err(|_| "tz_handover.slot_id out of range")?;
    let mode = req_str(obj, "mode")?.to_string();
    if mode != "orbit" && mode != "fixed" {
        return Err(format!("tz_handover.mode: invalid '{mode}'"));
    }
    let frozen = obj
        .get("frozen")
        .and_then(Value::as_bool)
        .ok_or_else(|| "tz_handover.frozen: missing bool".to_string())?;
    let source_init_id = parse_hex_fixed::<32>(req_str(obj, "source_init_id")?, "source_init_id")?;
    let source_device_pk =
        parse_hex_fixed::<32>(req_str(obj, "source_device_pk")?, "source_device_pk")?;
    if source_init_id == [0u8; 32] || source_device_pk == [0u8; 32] {
        return Err("tz_handover: zero source_init_id or source_device_pk".into());
    }
    if !frozen {
        if attest_schema_version == HANDOVER_ATTEST_SCHEMA_VERSION_V3 {
            return Err("tz_handover.attest_schema_version=3 requires frozen == true".into());
        }
        for k in [
            "source_anchor_gen",
            "source_manifest_hash",
            "target_device_pk",
            "target_nonce",
            "transfer_id",
            "revocation_receipt",
            "handover_attestation_sig",
            "board_slots_hash",
            "slot_digest",
        ] {
            if obj.get(k).is_some_and(|v| !v.is_null()) {
                return Err(format!("tz_handover.{k}: forbidden when frozen == false"));
            }
        }
        return Ok(ParsedTzHandover {
            attest_schema_version,
            slot_id,
            mode,
            frozen: false,
            source_init_id,
            source_device_pk,
            source_anchor_gen: None,
            source_manifest_hash: None,
            target_device_pk: None,
            target_nonce: None,
            transfer_id: None,
            revocation_receipt: None,
            handover_attestation_sig: None,
            board_slots_hash: None,
            slot_digest: None,
        });
    }
    let gen_val = obj
        .get("source_anchor_gen")
        .ok_or_else(|| "tz_handover.source_anchor_gen: required when frozen == true".to_string())?;
    let source_anchor_gen = parse_strict_u64(gen_val, "tz_handover.source_anchor_gen")?;
    if source_anchor_gen < 1 {
        return Err("tz_handover.source_anchor_gen: must be >= 1".into());
    }
    let source_manifest_hash =
        parse_hex_fixed::<32>(req_str(obj, "source_manifest_hash")?, "source_manifest_hash")?;
    let target_device_pk = parse_hex_fixed::<32>(
        req_str(obj, "target_device_pk")?,
        "tz_handover.target_device_pk",
    )?;
    validate_canonical_ed25519_pk(&target_device_pk, "tz_handover.target_device_pk")?;
    if target_device_pk == source_device_pk {
        return Err("tz_handover.target_device_pk must not equal source_device_pk".into());
    }
    let target_nonce =
        parse_hex_fixed::<32>(req_str(obj, "target_nonce")?, "tz_handover.target_nonce")?;
    if target_nonce == [0u8; 32] {
        return Err("tz_handover.target_nonce must not be all-zero".into());
    }
    let transfer_id = parse_hex_fixed::<32>(req_str(obj, "transfer_id")?, "transfer_id")?;
    if source_manifest_hash == [0u8; 32] || transfer_id == [0u8; 32] {
        return Err("tz_handover: zero source_manifest_hash or transfer_id".into());
    }
    let expected_transfer_id = compute_target_bound_transfer_id(&target_device_pk, &target_nonce)
        .map_err(|_| "tz_handover: failed to derive target-bound transfer_id".to_string())?;
    if transfer_id != expected_transfer_id {
        return Err(
            "tz_handover.transfer_id does not match SHA-256(TZ-EIP8559-TARGET-V5 || target_device_pk || target_nonce)"
                .into(),
        );
    }
    let revocation_receipt = parse_hex_fixed::<V5_ANCHOR_LEN>(
        req_str(obj, "revocation_receipt")?,
        "revocation_receipt",
    )?;
    let handover_attestation_sig = parse_hex_fixed::<64>(
        req_str(obj, "handover_attestation_sig")?,
        "handover_attestation_sig",
    )?;
    let (board_slots_hash, slot_digest) = if attest_schema_version == HANDOVER_ATTEST_SCHEMA_VERSION_V3
    {
        let bsh = parse_hex_fixed::<32>(
            req_str(obj, "board_slots_hash")?,
            "tz_handover.board_slots_hash",
        )?;
        let sd = parse_hex_fixed::<32>(req_str(obj, "slot_digest")?, "tz_handover.slot_digest")?;
        if bsh == [0u8; 32] || sd == [0u8; 32] {
            return Err("tz_handover: zero board_slots_hash or slot_digest".into());
        }
        (Some(bsh), Some(sd))
    } else {
        for k in ["board_slots_hash", "slot_digest"] {
            if obj.get(k).is_some_and(|v| !v.is_null()) {
                return Err(format!("tz_handover.{k}: forbidden for attest_schema_version=2"));
            }
        }
        (None, None)
    };
    Ok(ParsedTzHandover {
        attest_schema_version,
        slot_id,
        mode,
        frozen: true,
        source_init_id,
        source_device_pk,
        source_anchor_gen: Some(source_anchor_gen),
        source_manifest_hash: Some(source_manifest_hash),
        target_device_pk: Some(target_device_pk),
        target_nonce: Some(target_nonce),
        transfer_id: Some(transfer_id),
        revocation_receipt: Some(revocation_receipt),
        handover_attestation_sig: Some(handover_attestation_sig),
        board_slots_hash,
        slot_digest,
    })
}

pub fn validate_internal_conflicts(
    blocks: &[(u64, Option<[u8; 32]>)],
    atts: &[(u64, u64, Option<[u8; 32]>)],
) -> Result<(Option<u64>, Option<(u64, u64)>), String> {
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

fn parse_entry(idx: usize, item: &Value) -> Result<ParsedEip8559Entry, String> {
    let item_obj = item
        .as_object()
        .ok_or_else(|| format!("data[{idx}]: must be an object"))?;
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
    let tz_handover = match item_obj.get("tz_handover") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_tz_handover(v)?),
    };
    Ok(ParsedEip8559Entry {
        pubkey,
        used_leaf_ranges,
        signed_blocks,
        signed_attestations,
        tz_handover,
    })
}

/// Strictly parses and validates a canonical EIP-8559 Draft v6 JSON string.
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
    for (idx, item) in data.iter().enumerate() {
        entries.push(parse_entry(idx, item)?);
    }
    Ok(ParsedEip8559DocumentV6 { genesis_validators_root: gvr, entries })
}
