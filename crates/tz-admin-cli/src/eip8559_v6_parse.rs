//! Strict `ethereum/EIPs#13059` EIP-8559 Draft v6 JSON parser, canonical range validator,
//! `DUPLICATE_PUBKEY_FROZEN` guard, and internal EIP-3076 conflict checker.

use std::collections::BTreeMap;

use serde_json::Value;
use tz_signer_core::crypto::admin_auth::validate_ed25519_pk;
use tz_signer_core::offline_v5::handover::{verify_canonical_used_leaf_ranges, Closed};
use tz_signer_wire::pq_v25::V25_PUBLIC_KEY_LEN;
use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;

use crate::ceremony::parse_hex_fixed;
use crate::eip8559_ext_codec::{
    parse_handover_attestation, verify_handover_digest_matches_entry, ERR_DUPLICATE_PUBKEY_FROZEN,
};
use crate::eip8559_v6_json::{ParsedEip8559DocumentV6, ParsedEip8559Entry};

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
