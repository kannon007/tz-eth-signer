//! V5 EIP-8559 Draft v6 JSON handover subcommand handlers:
//! `v25-export-eip8559` (with optional `--freeze-for-handover` revocation tombstone + DeviceAttest)
//! and `v25-import-eip8559` (canonical `{metadata, data[]}` parser, tombstone verification flags).

use std::fs;
use std::io;

use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{decode_ta_result, TeeTransport};
use tz_signer_wire::pq_v25::{
    AdminActionV25, Erc8517Role, LeanXmssV25PublicKey, V25_PUBLIC_KEY_LEN,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25,
};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25};

use crate::ceremony::{parse_hex_fixed, random_bytes_32};
use crate::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args};
use crate::client::{probe_private_file_writable, write_private_file_atomic};
use crate::commands_v25::{build_v25_admin_frame, fetch_v25_status};
use crate::eip8559_v6_json::{
    build_eip8559_v6_document_for_role, parse_eip8559_v6_json, persist_eip8559_export_output,
    resolve_eip8559_target,
};

pub(crate) fn run_v25_export_eip8559(
    tr: &dyn TeeTransport,
    args: &V25ExportEip8559Args,
) -> Result<Value, String> {
    if args.freeze_for_handover && args.out.is_none() {
        return Err(
            "--freeze-for-handover requires --out <path> so the frozen revocation receipt and leaf history are persisted atomically"
                .into(),
        );
    }
    if let Some(ref out_path) = args.out {
        probe_private_file_writable(out_path)?;
    }

    let pre_status = fetch_v25_status(tr)?;
    let target_slot = pre_status
        .slots
        .iter()
        .find(|s| s.slot_id == args.slot_id)
        .ok_or_else(|| format!("unknown validator slot_id {} on TA", args.slot_id))?;
    if !args.freeze_for_handover && !target_slot.tombstoned {
        return Err(format!(
            "refusing non-frozen EIP-8559 export for active slot {}: disable the slot first or use --freeze-for-handover",
            args.slot_id
        ));
    }
    if args.freeze_for_handover && target_slot.tombstoned {
        return Err(format!(
            "refusing --freeze-for-handover for already disabled (tombstoned) slot {}: target slot must be active (use non-frozen export without --freeze-for-handover for disabled slots)",
            args.slot_id
        ));
    }
    if args.freeze_for_handover
        && pre_status
            .slots
            .iter()
            .any(|s| s.slot_id != args.slot_id && !s.tombstoned)
    {
        return Err(format!(
            "refusing --freeze-for-handover for slot {} while other active (non-tombstoned) slots exist; disable other slots first",
            args.slot_id
        ));
    }
    let target_role = target_slot.role;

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

    let doc = build_eip8559_v6_document_for_role(&resp, target_role)?;
    let serialized =
        serde_json::to_string_pretty(&doc).map_err(|e| format!("serialize EIP-8559 v6: {e}"))?;
    if let Some(ref out_path) = args.out {
        persist_eip8559_export_output(
            out_path,
            &serialized,
            resp.frozen,
            write_private_file_atomic,
            &mut io::stderr(),
        )?;
    }

    Ok(json!({
        "interchange_format_version": doc.metadata.interchange_format_version,
        "genesis_validators_root": doc.metadata.genesis_validators_root,
        "slot_id": resp.slot_id,
        "pubkey": encode_hex_0x(resp.xmss_pk.as_bytes()),
        "used_leaf_ranges_count": resp.closed_intervals.len(),
        "frozen": resp.frozen,
        "source_init_id": encode_hex_0x(&resp.source_init_id),
        "source_device_pk": encode_hex_0x(&resp.source_device_pk),
        "source_anchor_gen": resp.source_anchor_gen.map(|g| g.to_string()),
        "source_manifest_hash": resp.source_manifest_hash.map(|h| encode_hex_0x(&h)),
        "transfer_id": resp.transfer_id.map(|t| encode_hex_0x(&t)),
        "revocation_receipt": resp.revocation_receipt.map(|r| encode_hex_0x(&r)),
        "handover_attestation_sig": resp.handover_attestation_sig.map(|s| encode_hex_0x(&s)),
        "out_file": args.out.as_ref().map(|p| p.display().to_string()),
        "v25_admin_nonce": nonce,
    }))
}

pub(crate) fn run_v25_import_eip8559(
    tr: &dyn TeeTransport,
    args: &V25ImportEip8559Args,
) -> Result<Value, String> {
    let raw_json = fs::read_to_string(&args.file)
        .map_err(|e| format!("read EIP-8559 file '{}': {e}", args.file.display()))?;
    let parsed = parse_eip8559_v6_json(&raw_json)?;
    let pre_status = fetch_v25_status(tr)?;

    let mut known_slots: Vec<(u8, [u8; V25_PUBLIC_KEY_LEN])> = Vec::new();
    for s in &pre_status.slots {
        if let Some(ref pk) = s.xmss_pk {
            if let Ok(arr) = pk.try_to_array() {
                known_slots.push((s.slot_id, arr));
            }
        }
    }

    let resolved = resolve_eip8559_target(&parsed, args.slot_id, &known_slots)?;
    let target_slot = pre_status
        .slots
        .iter()
        .find(|s| s.slot_id == resolved.slot_id)
        .ok_or_else(|| format!("unknown validator slot_id {} on target TA", resolved.slot_id))?;
    let frozen = resolved.tz_handover.as_ref().is_some_and(|h| h.frozen);

    if target_slot.role == Erc8517Role::Builder
        && (resolved.highest_block_slot.is_some()
            || resolved.highest_source_epoch.is_some()
            || resolved.highest_target_epoch.is_some()
            || parsed.entries.iter().any(|e| {
                e.pubkey == resolved.pubkey
                    && (!e.signed_blocks.is_empty() || !e.signed_attestations.is_empty())
            }))
    {
        return Err(format!(
            "refusing to import non-empty signed_blocks or signed_attestations into Builder slot {}",
            resolved.slot_id
        ));
    }

    if target_slot.handover_state != SlotHandoverStateV25::HandoverLocked
        && !target_slot.tombstoned
        && !args.confirm_signer_stopped
    {
        return Err(format!(
            "refusing EIP-8559 import into active unlocked slot {} without --confirm-signer-stopped",
            resolved.slot_id
        ));
    }

    if let Some(ref exp_hex) = args.expected_source_device_pk {
        let exp_pk = parse_hex_fixed::<32>(exp_hex, "expected-source-device-pk")?;
        let actual_pk = resolved
            .tz_handover
            .as_ref()
            .map(|h| h.source_device_pk)
            .ok_or_else(|| {
                "file has no tz_handover.source_device_pk matching --expected-source-device-pk"
                    .to_string()
            })?;
        if actual_pk != exp_pk {
            return Err(format!(
                "source_device_pk mismatch: file has {}, expected {}",
                encode_hex_0x(&actual_pk),
                encode_hex_0x(&exp_pk)
            ));
        }
    }

    if !frozen {
        if args.require_tombstone {
            return Err(
                "--require-tombstone requires a frozen EIP-8559 handover file with revocation proof"
                    .into(),
            );
        }
        if !args.allow_unfrozen_merge {
            return Err(
                "refusing to import unfrozen EIP-8559 file without --allow-unfrozen-merge (frozen tombstone required for handover)"
                    .into(),
            );
        }
    }

    let (
        source_init_id,
        source_anchor_gen,
        source_manifest_hash,
        source_device_pk,
        source_revocation_receipt,
        handover_attestation_sig,
        file_transfer_id,
    ) = if frozen {
        let h = resolved.tz_handover.as_ref().unwrap();
        (
            Some(h.source_init_id),
            h.source_anchor_gen,
            h.source_manifest_hash,
            Some(h.source_device_pk),
            h.revocation_receipt,
            h.handover_attestation_sig,
            h.transfer_id,
        )
    } else {
        (None, None, None, None, None, None, None)
    };

    let transfer_id = match args.transfer_id.as_deref() {
        Some(s) => parse_hex_fixed::<32>(s, "transfer-id")?,
        None => match file_transfer_id {
            Some(tid) => tid,
            None => *random_bytes_32()?,
        },
    };

    let req = Eip8559ImportRequestV25 {
        format_version: 6,
        slot_id: resolved.slot_id,
        genesis_validators_root: resolved.genesis_validators_root,
        xmss_pk: LeanXmssV25PublicKey::from_bytes(resolved.pubkey),
        closed_intervals: resolved.intervals,
        highest_block_slot: resolved.highest_block_slot,
        highest_source_epoch: resolved.highest_source_epoch,
        highest_target_epoch: resolved.highest_target_epoch,
        source_revocation_receipt,
        transfer_id,
        frozen,
        source_init_id,
        source_anchor_gen,
        source_manifest_hash,
        source_device_pk,
        handover_attestation_sig,
        require_verified_tombstone: args.require_tombstone,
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
        "unlocked_handover_lock": resp.unlocked_handover_lock,
        "verified_tombstone": resp.verified_tombstone,
        "handover_state": slot_summary.map(|s| format!("{:?}", s.handover_state)),
        "tombstoned": slot_summary.map(|s| s.tombstoned),
        "dpa_strikes": slot_summary.map(|s| s.dpa_strikes),
        "v25_admin_nonce": nonce,
    }))
}
