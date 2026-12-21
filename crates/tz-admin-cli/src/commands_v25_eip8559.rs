//! V5 EIP-8559 JSON v6 handover subcommand handlers:
//! `v25-export-eip8559` (with optional `--freeze-for-handover` revocation tombstone) and
//! `v25-import-eip8559` (monotonic union anti-rollback, preserving tombstoned/DPA locks).

use std::fs;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{decode_ta_result, TeeTransport};
use tz_signer_wire::pq_v25::{
    AdminActionV25, LeanXmssV25PublicKey, V25_PUBLIC_KEY_LEN, V5_ANCHOR_LEN,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25, Eip8559IntervalV25,
};
use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25};

use crate::ceremony::{parse_hex_fixed, random_bytes_32};
use crate::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args};
use crate::client::write_private_file_atomic;
use crate::commands_v25::{build_v25_admin_frame, fetch_v25_status, format_v5_mode};

pub const EIP8559_JSON_VERSION: u8 = 6;

/// Canonical EIP-8559 JSON v6 handover file written by `v25-export-eip8559` and consumed by
/// `v25-import-eip8559`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Eip8559HandoverFileV6 {
    pub format_version: u8,
    pub slot_id: u8,
    pub genesis_validators_root: String,
    pub xmss_pk: String,
    pub mode: String,
    pub closed_intervals: Vec<Eip8559IntervalV25>,
    pub highest_block_slot: Option<u64>,
    pub highest_source_epoch: Option<u64>,
    pub highest_target_epoch: Option<u64>,
    pub frozen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_receipt: Option<String>,
}

pub(crate) fn run_v25_export_eip8559(
    tr: &dyn TeeTransport,
    args: &V25ExportEip8559Args,
) -> Result<Value, String> {
    let transfer_id = match args.transfer_id.as_deref() {
        Some(hex_str) => Some(parse_hex_fixed::<32>(hex_str, "transfer-id")?),
        None if args.freeze_for_handover => Some(*random_bytes_32()?),
        None => None,
    };
    let req = Eip8559ExportRequestV25 {
        slot_id: args.slot_id,
        freeze_for_handover: args.freeze_for_handover,
        transfer_id,
    };
    let action = AdminActionV25::Eip8559Export(req);
    let (frame, _, _, nonce) = build_v25_admin_frame(tr, &args.auth, &action)?;
    let raw = tr
        .invoke(CMD_EIP8559_EXPORT_V25, &frame)
        .map_err(|e| e.to_string())?;
    let resp = decode_ta_result::<Eip8559ExportResponseV25>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_EIP8559_EXPORT_V25 failed: {e:?}"))?;

    let file_doc = Eip8559HandoverFileV6 {
        format_version: resp.format_version,
        slot_id: resp.slot_id,
        genesis_validators_root: encode_hex_0x(&resp.genesis_validators_root),
        xmss_pk: encode_hex_0x(resp.xmss_pk.as_bytes()),
        mode: format_v5_mode(resp.mode).to_string(),
        closed_intervals: resp.closed_intervals,
        highest_block_slot: resp.highest_block_slot,
        highest_source_epoch: resp.highest_source_epoch,
        highest_target_epoch: resp.highest_target_epoch,
        frozen: resp.frozen,
        transfer_id: transfer_id.map(|t| encode_hex_0x(&t)),
        revocation_receipt: resp.revocation_receipt.map(|r| encode_hex_0x(&r)),
    };

    let serialized =
        serde_json::to_string_pretty(&file_doc).map_err(|e| format!("serialize EIP-8559: {e}"))?;
    if let Some(ref out_path) = args.out {
        write_private_file_atomic(out_path, serialized.as_bytes())?;
    }

    let mut val = serde_json::to_value(&file_doc).map_err(|e| e.to_string())?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("v25_admin_nonce".into(), json!(nonce));
        if let Some(ref p) = args.out {
            obj.insert("out_file".into(), json!(p.display().to_string()));
        }
    }
    Ok(val)
}

pub(crate) fn run_v25_import_eip8559(
    tr: &dyn TeeTransport,
    args: &V25ImportEip8559Args,
) -> Result<Value, String> {
    let raw_json = fs::read_to_string(&args.file)
        .map_err(|e| format!("read EIP-8559 file '{}': {e}", args.file.display()))?;
    let doc: Eip8559HandoverFileV6 = serde_json::from_str(&raw_json)
        .map_err(|e| format!("parse EIP-8559 JSON '{}': {e}", args.file.display()))?;
    if doc.format_version != EIP8559_JSON_VERSION {
        return Err(format!(
            "unsupported EIP-8559 format_version {} (expected {EIP8559_JSON_VERSION})",
            doc.format_version
        ));
    }

    let slot_id = args.slot_id.unwrap_or(doc.slot_id);
    let genesis_validators_root =
        parse_hex_fixed::<32>(&doc.genesis_validators_root, "genesis_validators_root")?;
    let xmss_pk_bytes = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(&doc.xmss_pk, "xmss_pk")?;
    let source_revocation_receipt = doc
        .revocation_receipt
        .as_deref()
        .map(|s| parse_hex_fixed::<V5_ANCHOR_LEN>(s, "revocation_receipt"))
        .transpose()?;
    let transfer_id = match args.transfer_id.as_deref().or(doc.transfer_id.as_deref()) {
        Some(s) => parse_hex_fixed::<32>(s, "transfer_id")?,
        None => *random_bytes_32()?,
    };

    let req = Eip8559ImportRequestV25 {
        format_version: doc.format_version,
        slot_id,
        genesis_validators_root,
        xmss_pk: LeanXmssV25PublicKey::from_bytes(xmss_pk_bytes),
        closed_intervals: doc.closed_intervals,
        highest_block_slot: doc.highest_block_slot,
        highest_source_epoch: doc.highest_source_epoch,
        highest_target_epoch: doc.highest_target_epoch,
        source_revocation_receipt,
        transfer_id,
    };

    let action = AdminActionV25::Eip8559Import(req);
    let (frame, _, _, nonce) = build_v25_admin_frame(tr, &args.auth, &action)?;
    let raw = tr
        .invoke(CMD_EIP8559_IMPORT_V25, &frame)
        .map_err(|e| e.to_string())?;
    let resp = decode_ta_result::<Eip8559ImportResponseV25>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_EIP8559_IMPORT_V25 failed: {e:?}"))?;

    let post_status = fetch_v25_status(tr)?;
    let slot_summary = post_status.slots.iter().find(|s| s.slot_id == resp.slot_id);

    Ok(json!({
        "slot_id": resp.slot_id,
        "merged_interval_count": resp.merged_interval_count,
        "manifest_gen": resp.manifest_gen,
        "tombstoned": slot_summary.map(|s| s.tombstoned),
        "dpa_strikes": slot_summary.map(|s| s.dpa_strikes),
        "v25_admin_nonce": nonce,
    }))
}
