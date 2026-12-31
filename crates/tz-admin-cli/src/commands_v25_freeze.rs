//! Whole-board multi-slot atomic freeze (`v25-export-eip8559 --freeze-for-handover` without
//! `--slot-id` or with `--all-active-slots`), read-only F3 idempotent re-export
//! (`--reexport-frozen --out <path>`), and multi-slot import (`v25-import-eip8559 --all-slots`).

use std::io;
use std::path::Path;

use serde_json::{json, Value};
use tz_signer_core::offline_v5::handover::{compute_target_bound_transfer_id, EIP8559_VERSION};
use tz_signer_core::offline_v5::handover_board::HANDOVER_ATTEST_SCHEMA_VERSION_V3;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{decode_ta_result, invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::{AdminActionV25, AdminResponseV25, Erc8517Role, V25_PUBLIC_KEY_LEN};
use tz_signer_wire::pq_v25_handover::{
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25,
};
use tz_signer_wire::{CMD_ADMIN_V25, CMD_GET_FROZEN_BUNDLE_V25};

use crate::cli::AdminAuthArgs;
use crate::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args};
use crate::client::{probe_private_file_writable, write_private_file_atomic};
use crate::commands_v25::{build_v25_admin_frame, fetch_v25_status, format_v5_mode};
use crate::commands_v25_eip8559::import_single_resolved_slot;
use crate::eip8559_v6_json::{
    persist_eip8559_export_output, resolve_eip8559_target, Eip8559DataItemJson, Eip8559DocumentV6,
    Eip8559LeafRangeJson, Eip8559MetadataV6, Eip8559SignedAttestationJson, Eip8559SignedBlockJson,
    ParsedEip8559DocumentV6, TzHandoverExtensionJson,
};

/// Converts a whole-board `Eip8559BoardFreezeResponseV25` (`attest_schema_version = 3`) into a
/// canonical EIP-8559 Draft v6 JSON document (`data[]` sorted ascending by `pubkey`).
pub fn build_eip8559_v6_board_document(
    resp: &Eip8559BoardFreezeResponseV25,
) -> Result<Eip8559DocumentV6, String> {
    if resp.slots.is_empty() {
        return Err("whole-board frozen bundle contains 0 slots".into());
    }
    let mut sorted_slots = resp.slots.clone();
    sorted_slots.sort_by(|a, b| a.xmss_pk.as_bytes().cmp(b.xmss_pk.as_bytes()));
    let mut data = Vec::with_capacity(sorted_slots.len());
    for s in &sorted_slots {
        let used_leaf_ranges = s
            .closed_intervals
            .iter()
            .map(|iv| Eip8559LeafRangeJson { first: iv.first.to_string(), last: iv.last.to_string() })
            .collect();
        let signed_blocks = match s.highest_block_slot {
            Some(slot) => vec![Eip8559SignedBlockJson { slot: slot.to_string(), signing_root: None }],
            None => Vec::new(),
        };
        let signed_attestations = match (s.highest_source_epoch, s.highest_target_epoch) {
            (Some(src), Some(tgt)) => vec![Eip8559SignedAttestationJson {
                source_epoch: src.to_string(),
                target_epoch: tgt.to_string(),
                signing_root: None,
            }],
            _ => Vec::new(),
        };
        if s.role == Erc8517Role::Builder
            && (!signed_blocks.is_empty() || !signed_attestations.is_empty())
        {
            return Err(format!(
                "Builder slot {} in whole-board export must have empty signed_blocks and signed_attestations",
                s.slot_id
            ));
        }
        let tz_handover = TzHandoverExtensionJson {
            attest_schema_version: HANDOVER_ATTEST_SCHEMA_VERSION_V3,
            slot_id: s.slot_id,
            mode: format_v5_mode(s.mode).into(),
            frozen: true,
            source_init_id: encode_hex_0x(&resp.source_init_id),
            source_device_pk: encode_hex_0x(&resp.source_device_pk),
            source_anchor_gen: Some(resp.source_anchor_gen.to_string()),
            source_manifest_hash: Some(encode_hex_0x(&resp.source_manifest_hash)),
            target_device_pk: Some(encode_hex_0x(&resp.target_device_pk)),
            target_nonce: Some(encode_hex_0x(&resp.target_nonce)),
            transfer_id: Some(encode_hex_0x(&resp.transfer_id)),
            revocation_receipt: Some(encode_hex_0x(&resp.revocation_receipt)),
            handover_attestation_sig: Some(encode_hex_0x(&resp.handover_attestation_sig)),
            board_slots_hash: Some(encode_hex_0x(&resp.board_slots_hash)),
            slot_digest: Some(encode_hex_0x(&s.slot_digest)),
        };
        data.push(Eip8559DataItemJson {
            pubkey: encode_hex_0x(s.xmss_pk.as_bytes()),
            used_leaf_ranges,
            signed_blocks,
            signed_attestations,
            tz_handover: Some(tz_handover),
        });
    }
    Ok(Eip8559DocumentV6 {
        metadata: Eip8559MetadataV6 {
            interchange_format_version: EIP8559_VERSION.to_string(),
            genesis_validators_root: encode_hex_0x(&resp.genesis_validators_root),
        },
        data,
    })
}

pub(crate) fn export_auth_args(args: &V25ExportEip8559Args) -> Result<AdminAuthArgs, String> {
    if args.signers.is_empty() {
        return Err("at least one --signer is required unless --reexport-frozen is set".into());
    }
    Ok(AdminAuthArgs {
        signers: args.signers.clone(),
        nonce: args.nonce,
        confirm_xmss_leaf_jump: args.confirm_xmss_leaf_jump,
    })
}

pub(crate) fn run_v25_reexport_frozen(
    tr: &dyn TeeTransport,
    args: &V25ExportEip8559Args,
) -> Result<Value, String> {
    if args.freeze_for_handover
        || args.all_active_slots
        || args.slot_id.is_some()
        || args.target_device_pk.is_some()
        || args.target_status_file.is_some()
        || args.target_nonce.is_some()
    {
        return Err(
            "--reexport-frozen cannot be combined with --freeze-for-handover, --all-active-slots, --slot-id, or --target-* flags"
                .into(),
        );
    }
    let out_path = args
        .out
        .as_deref()
        .ok_or_else(|| "--reexport-frozen requires --out <path>".to_string())?;
    probe_private_file_writable(out_path)?;

    let resp: Eip8559BoardFreezeResponseV25 = invoke_ta_empty(tr, CMD_GET_FROZEN_BUNDLE_V25)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_GET_FROZEN_BUNDLE_V25 failed: {e:?}"))?;

    let doc = build_eip8559_v6_board_document(&resp)?;
    let serialized =
        serde_json::to_string_pretty(&doc).map_err(|e| format!("serialize EIP-8559 v6: {e}"))?;
    write_private_file_atomic(out_path, serialized.as_bytes())?;

    Ok(json!({
        "reexported": true,
        "interchange_format_version": doc.metadata.interchange_format_version,
        "attest_schema_version": resp.attest_schema_version,
        "genesis_validators_root": doc.metadata.genesis_validators_root,
        "slot_count": resp.slots.len(),
        "frozen": true,
        "source_init_id": encode_hex_0x(&resp.source_init_id),
        "source_device_pk": encode_hex_0x(&resp.source_device_pk),
        "source_anchor_gen": resp.source_anchor_gen.to_string(),
        "source_manifest_hash": encode_hex_0x(&resp.source_manifest_hash),
        "target_device_pk": encode_hex_0x(&resp.target_device_pk),
        "target_nonce": encode_hex_0x(&resp.target_nonce),
        "transfer_id": encode_hex_0x(&resp.transfer_id),
        "board_slots_hash": encode_hex_0x(&resp.board_slots_hash),
        "revocation_receipt": encode_hex_0x(&resp.revocation_receipt),
        "handover_attestation_sig": encode_hex_0x(&resp.handover_attestation_sig),
        "out_file": out_path.display().to_string(),
    }))
}

pub(crate) fn run_v25_export_board_freeze(
    tr: &dyn TeeTransport,
    args: &V25ExportEip8559Args,
    target_device_pk: [u8; 32],
    target_nonce: [u8; 32],
    out_path: &Path,
) -> Result<Value, String> {
    let auth = export_auth_args(args)?;
    let pre_status = fetch_v25_status(tr)?;
    if pre_status.device_attest_pk == Some(target_device_pk) {
        return Err(
            "refusing --freeze-for-handover: --target-device-pk matches source board device_attest_pk (self-binding forbidden)"
                .into(),
        );
    }
    if !pre_status.slots.iter().any(|s| !s.tombstoned) {
        return Err("refusing whole-board --freeze-for-handover: board has 0 active slots".into());
    }
    if pre_status.active_ceremony.as_ref().is_some_and(|c| !c.promoted) {
        return Err(
            "refusing whole-board --freeze-for-handover while an unpromoted b=32 ceremony is active"
                .into(),
        );
    }

    let action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
        target_device_pk,
        target_nonce,
    });
    let (frame, _, _, nonce) = build_v25_admin_frame(tr, &auth, &action)?;
    let raw = tr.invoke(CMD_ADMIN_V25, &frame).map_err(|e| e.to_string())?;
    let admin_resp = decode_ta_result::<AdminResponseV25>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_ADMIN_V25 Eip8559FreezeBoard failed: {e:?}"))?;
    let AdminResponseV25::Eip8559BoardFrozen(resp) = admin_resp else {
        return Err("unexpected AdminResponseV25 for Eip8559FreezeBoard".into());
    };

    let expected_tid = compute_target_bound_transfer_id(&target_device_pk, &target_nonce)
        .map_err(|e| format!("failed to derive expected target transfer_id: {e:?}"))?;
    if resp.target_device_pk != target_device_pk
        || resp.target_nonce != target_nonce
        || resp.transfer_id != expected_tid
    {
        return Err(
            "TA board freeze response target_device_pk/target_nonce/transfer_id binding mismatch"
                .into(),
        );
    }

    let doc = build_eip8559_v6_board_document(&resp)?;
    let serialized =
        serde_json::to_string_pretty(&doc).map_err(|e| format!("serialize EIP-8559 v6: {e}"))?;
    persist_eip8559_export_output(
        out_path,
        &serialized,
        true,
        write_private_file_atomic,
        &mut io::stderr(),
    )?;

    Ok(json!({
        "interchange_format_version": doc.metadata.interchange_format_version,
        "attest_schema_version": HANDOVER_ATTEST_SCHEMA_VERSION_V3,
        "genesis_validators_root": doc.metadata.genesis_validators_root,
        "slot_count": resp.slots.len(),
        "frozen": true,
        "source_init_id": encode_hex_0x(&resp.source_init_id),
        "source_device_pk": encode_hex_0x(&resp.source_device_pk),
        "source_anchor_gen": resp.source_anchor_gen.to_string(),
        "source_manifest_hash": encode_hex_0x(&resp.source_manifest_hash),
        "target_device_pk": encode_hex_0x(&resp.target_device_pk),
        "target_nonce": encode_hex_0x(&resp.target_nonce),
        "transfer_id": encode_hex_0x(&resp.transfer_id),
        "board_slots_hash": encode_hex_0x(&resp.board_slots_hash),
        "revocation_receipt": encode_hex_0x(&resp.revocation_receipt),
        "handover_attestation_sig": encode_hex_0x(&resp.handover_attestation_sig),
        "out_file": out_path.display().to_string(),
        "v25_admin_nonce": nonce,
    }))
}

pub(crate) fn run_v25_import_all_slots(
    tr: &dyn TeeTransport,
    args: &V25ImportEip8559Args,
    parsed: &ParsedEip8559DocumentV6,
) -> Result<Value, String> {
    if args.slot_id.is_some() {
        return Err("--all-slots cannot be combined with --slot-id".into());
    }
    if parsed.entries.is_empty() {
        return Err("EIP-8559 data[] is empty".into());
    }
    let pre_status = fetch_v25_status(tr)?;
    let mut known_slots: Vec<(u8, [u8; V25_PUBLIC_KEY_LEN])> = Vec::new();
    for s in &pre_status.slots {
        if let Some(ref pk) = s.xmss_pk {
            if let Ok(arr) = pk.try_to_array() {
                known_slots.push((s.slot_id, arr));
            }
        }
    }

    let mut results = Vec::with_capacity(parsed.entries.len());
    let mut next_nonce_override = args.auth.nonce;
    for entry in &parsed.entries {
        let slot_id = known_slots
            .iter()
            .find(|(_, pk)| *pk == entry.pubkey)
            .map(|(sid, _)| *sid)
            .ok_or_else(|| {
                format!(
                    "EIP-8559 pubkey {} does not match any slot on target TA",
                    encode_hex_0x(&entry.pubkey)
                )
            })?;
        let resolved = resolve_eip8559_target(parsed, Some(slot_id), &known_slots)?;
        let res = import_single_resolved_slot(tr, args, parsed, resolved, next_nonce_override)?;
        if let Some(n) = next_nonce_override {
            next_nonce_override = Some(n.checked_add(1).ok_or("admin nonce overflow")?);
        }
        results.push(res);
    }

    Ok(json!({
        "imported_count": results.len(),
        "slots": results,
    }))
}
