//! V5 EIP-8559 Draft v6 JSON handover subcommand handlers:
//! `v25-export-eip8559` (single-slot, whole-board native #13059 EIP-8559 v6
//! `attest_schema_version = "1"`, or F3 `--reexport-frozen`)
//! and `v25-import-eip8559` (canonical `{metadata, data[]}` parser, single-slot or `--all-slots`).

use std::fs;
use std::io;
use std::path::Path;

use serde_json::{json, Value};
use tz_signer_core::offline_v5::handover::{compute_target_bound_transfer_id, ATTEST_SCHEMA_VERSION_V1};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::pq_v25::{AdminActionV25, Erc8517Role, LeanXmssV25PublicKey};
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559ImportResponseV25, StatusResponseV25,
};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25};

use crate::ceremony::{parse_hex_fixed, random_bytes_32};
use crate::cli::AdminAuthArgs;
use crate::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args};
use crate::client::write_private_file_atomic;
use crate::commands_v25::{
    assert_handover_lock_expectation, collect_known_slots, ensure_out_path_writable,
    fetch_v25_status, invoke_v25_admin_cmd, opt_hex, V25AdminContext,
};
use crate::commands_v25_freeze::{
    export_auth_args, run_v25_export_board_freeze, run_v25_import_all_slots, run_v25_reexport_frozen,
};
use crate::commands_v25_query::parse_target_status_file;
use crate::eip8559_v6_codec::{
    build_eip8559_v6_document_for_role, parse_eip8559_v6_json, persist_eip8559_export_output,
    resolve_eip8559_target, validate_canonical_ed25519_pk, Eip8559DocumentV6,
    ParsedEip8559DocumentV6, ResolvedEip8559Target, ERR_UNVERIFIABLE_UNFROZEN_WITH_PIN,
};

fn random_nonzero_bytes_32() -> Result<[u8; 32], String> {
    loop {
        let c = *random_bytes_32()?;
        if c != [0u8; 32] { return Ok(c); }
    }
}

pub(crate) fn reject_self_binding(st: &StatusResponseV25, target_pk: Option<[u8; 32]>) -> Result<(), String> {
    if target_pk.is_some_and(|pk| st.device_attest_pk == Some(pk)) {
        return Err("refusing --freeze-for-handover: --target-device-pk matches source board device_attest_pk (self-binding forbidden)".into());
    }
    Ok(())
}

pub(crate) fn verify_target_binding_response(
    actual_pk: Option<[u8; 32]>, actual_nonce: Option<[u8; 32]>, actual_tid: Option<[u8; 32]>,
    expected_pk: [u8; 32], expected_nonce: [u8; 32], label: &str,
) -> Result<(), String> {
    let expected_tid = compute_target_bound_transfer_id(&expected_pk, &expected_nonce)
        .map_err(|e| format!("failed to derive expected target transfer_id: {e:?}"))?;
    if actual_pk != Some(expected_pk) || actual_nonce != Some(expected_nonce) || actual_tid != Some(expected_tid) {
        return Err(format!("{label} target_device_pk/target_nonce/transfer_id binding mismatch"));
    }
    Ok(())
}

pub(crate) fn write_eip8559_doc(out_path: &Path, doc: &Eip8559DocumentV6, frozen: bool) -> Result<(), String> {
    let serialized = serde_json::to_string_pretty(doc).map_err(|e| format!("serialize EIP-8559 v6: {e}"))?;
    persist_eip8559_export_output(out_path, &serialized, frozen, write_private_file_atomic, &mut io::stderr())
}

type TargetBinding = (Option<[u8; 32]>, Option<[u8; 32]>);

fn parse_target_binding(args: &V25ExportEip8559Args) -> Result<TargetBinding, String> {
    if !args.freeze_for_handover {
        if args.target_device_pk.is_some() || args.target_status_file.is_some() || args.target_nonce.is_some() {
            return Err("--target-device-pk, --target-status-file, and --target-nonce are forbidden without --freeze-for-handover".into());
        }
        return Ok((None, None));
    }
    if args.out.is_none() {
        return Err("--freeze-for-handover requires --out <path> so the frozen revocation receipt and leaf history are persisted atomically".into());
    }
    let from_file = args.target_status_file.as_deref().map(parse_target_status_file).transpose()?;
    let from_cli = args.target_device_pk.as_deref().map(|h| {
        let pk = parse_hex_fixed::<32>(h, "target-device-pk")?;
        validate_canonical_ed25519_pk(&pk, "target-device-pk")?;
        Ok::<_, String>(pk)
    }).transpose()?;
    let target_pk = match (from_file, from_cli) {
        (None, None) => return Err("--freeze-for-handover requires --target-status-file <path> or --target-device-pk <64-hex>".into()),
        (Some(f), Some(c)) if f != c => return Err("--target-device-pk does not match device_attest_pk in --target-status-file".into()),
        (Some(pk), _) | (None, Some(pk)) => pk,
    };
    let nonce = match args.target_nonce.as_deref() {
        Some(hex_str) => {
            let parsed = parse_hex_fixed::<32>(hex_str, "target-nonce")?;
            if parsed == [0u8; 32] { return Err("target-nonce: must not be all-zero".into()); }
            parsed
        }
        None => random_nonzero_bytes_32()?,
    };
    Ok((Some(target_pk), Some(nonce)))
}

pub(crate) fn run_v25_export_eip8559(tr: &dyn TeeTransport, args: &V25ExportEip8559Args) -> Result<Value, String> {
    if args.reexport_frozen { return run_v25_reexport_frozen(tr, args); }
    if args.all_active_slots && !args.freeze_for_handover { return Err("--all-active-slots requires --freeze-for-handover".into()); }
    if args.all_active_slots && args.slot_id.is_some() { return Err("--all-active-slots cannot be combined with --slot-id".into()); }

    let (target_device_pk, target_nonce) = parse_target_binding(args)?;
    ensure_out_path_writable(args.out.as_deref())?;
    if args.freeze_for_handover && (args.all_active_slots || args.slot_id.is_none()) {
        return run_v25_export_board_freeze(tr, args, target_device_pk.unwrap(), target_nonce.unwrap(), args.out.as_deref().unwrap());
    }

    let slot_id = args.slot_id.ok_or("--slot-id is required for non-frozen export (or pass --freeze-for-handover to freeze all active slots)")?;
    let auth = export_auth_args(args)?;
    let pre_status = fetch_v25_status(tr)?;
    reject_self_binding(&pre_status, target_device_pk)?;
    let target_slot = pre_status.slots.iter().find(|s| s.slot_id == slot_id)
        .ok_or_else(|| format!("unknown validator slot_id {slot_id} on TA"))?;
    if !args.freeze_for_handover && !target_slot.tombstoned {
        return Err(format!("refusing non-frozen EIP-8559 export for active slot {slot_id}: disable the slot first or use --freeze-for-handover"));
    }
    if args.freeze_for_handover && target_slot.tombstoned {
        return Err(format!("refusing --freeze-for-handover for already disabled (tombstoned) slot {slot_id}: target slot must be active (use non-frozen export without --freeze-for-handover for disabled slots)"));
    }
    if args.freeze_for_handover && pre_status.slots.iter().any(|s| s.slot_id != slot_id && !s.tombstoned) {
        return Err(format!("refusing single-slot --freeze-for-handover for slot {slot_id} while other active (non-tombstoned) slots exist; disable other slots first or omit --slot-id / pass --all-active-slots for whole-board freeze"));
    }
    let target_role = target_slot.role;

    let action = AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
        slot_id, freeze_for_handover: args.freeze_for_handover, target_device_pk, target_nonce,
    });
    let (resp, nonce) = V25AdminContext::from_status(tr, pre_status, &auth)?
        .invoke::<Eip8559ExportResponseV25>(tr, CMD_EIP8559_EXPORT_V25, "CMD_EIP8559_EXPORT_V25", &auth, &action)?;
    if let (Some(tpk), Some(tnonce)) = (target_device_pk, target_nonce) {
        verify_target_binding_response(resp.target_device_pk, resp.target_nonce, resp.transfer_id, tpk, tnonce, "TA export response")?;
    }
    let doc = build_eip8559_v6_document_for_role(&resp, target_role)?;
    if let Some(ref out_path) = args.out { write_eip8559_doc(out_path, &doc, resp.frozen)?; }

    Ok(json!({
        "interchange_format_version": doc.metadata.interchange_format_version,
        "attest_schema_version": ATTEST_SCHEMA_VERSION_V1.to_string(),
        "genesis_validators_root": doc.metadata.genesis_validators_root,
        "slot_id": resp.slot_id, "pubkey": encode_hex_0x(resp.xmss_pk.as_bytes()),
        "used_leaf_ranges_count": resp.closed_intervals.len(), "frozen": resp.frozen,
        "source_init_id": encode_hex_0x(&resp.source_init_id),
        "source_device_pk": encode_hex_0x(&resp.source_device_pk),
        "source_anchor_gen": resp.source_anchor_gen.map(|g| g.to_string()),
        "source_manifest_hash": opt_hex(resp.source_manifest_hash),
        "target_device_pk": opt_hex(resp.target_device_pk),
        "target_nonce": opt_hex(resp.target_nonce), "transfer_id": opt_hex(resp.transfer_id),
        "handover_digest": opt_hex(resp.handover_digest),
        "revocation_receipt": opt_hex(resp.revocation_receipt),
        "handover_attestation_sig": opt_hex(resp.handover_attestation_sig),
        "out_file": args.out.as_ref().map(|p| p.display().to_string()), "v25_admin_nonce": nonce,
    }))
}

pub(crate) fn run_v25_import_eip8559(tr: &dyn TeeTransport, args: &V25ImportEip8559Args) -> Result<Value, String> {
    let raw_json = fs::read_to_string(&args.file).map_err(|e| format!("read EIP-8559 file '{}': {e}", args.file.display()))?;
    let parsed = parse_eip8559_v6_json(&raw_json)?;
    if args.all_slots { return run_v25_import_all_slots(tr, args, &parsed); }
    let pre_status = fetch_v25_status(tr)?;
    let known_slots = collect_known_slots(&pre_status);
    let resolved = resolve_eip8559_target(&parsed, args.slot_id, &known_slots)?;
    let req = prepare_eip8559_import_request(&pre_status, args, &parsed, resolved)?;
    let out = execute_prepared_eip8559_import(tr, args, req, args.auth.nonce)?;
    assert_handover_lock_expectation(tr, args.expect_all_locked_unlocked)?;
    Ok(out)
}

pub(crate) fn prepare_eip8559_import_request(
    pre_status: &StatusResponseV25, args: &V25ImportEip8559Args,
    parsed: &ParsedEip8559DocumentV6, resolved: ResolvedEip8559Target,
) -> Result<Eip8559ImportRequestV25, String> {
    let target_slot = pre_status.slots.iter().find(|s| s.slot_id == resolved.slot_id)
        .ok_or_else(|| format!("unknown validator slot_id {} on target TA", resolved.slot_id))?;
    let frozen = resolved.source_frozen;
    if target_slot.role == Erc8517Role::Builder
        && (resolved.highest_block_slot.is_some() || resolved.highest_source_epoch.is_some() || resolved.highest_target_epoch.is_some()
            || parsed.entries.iter().any(|e| e.pubkey == resolved.pubkey && (!e.signed_blocks.is_empty() || !e.signed_attestations.is_empty())))
    {
        return Err(format!("refusing to import non-empty signed_blocks or signed_attestations into Builder slot {}", resolved.slot_id));
    }
    if target_slot.handover_state != SlotHandoverStateV25::HandoverLocked && !target_slot.tombstoned && !args.confirm_signer_stopped {
        return Err(format!("refusing EIP-8559 import into active unlocked slot {} without --confirm-signer-stopped", resolved.slot_id));
    }
    if let Some(ref exp_hex) = args.expected_source_device_pk {
        let exp_pk = parse_hex_fixed::<32>(exp_hex, "expected-source-device-pk")?;
        if !frozen {
            return Err(format!("{ERR_UNVERIFIABLE_UNFROZEN_WITH_PIN}: --expected-source-device-pk cannot be satisfied by an unfrozen EIP-8559 file"));
        }
        let actual_pk = resolved.handover_attestation.as_ref().map(|h| h.source_device_pk)
            .ok_or("file has no handover_attestation.source_device_id matching --expected-source-device-pk")?;
        if actual_pk != exp_pk {
            return Err(format!("source_device_id mismatch: file has {}, expected {}", encode_hex_0x(&actual_pk), encode_hex_0x(&exp_pk)));
        }
    }
    if !frozen {
        if args.require_tombstone { return Err("--require-tombstone requires a frozen EIP-8559 handover file with revocation proof".into()); }
        if !args.allow_unfrozen_merge {
            return Err("refusing to import unfrozen EIP-8559 file without --allow-unfrozen-merge (frozen tombstone required for handover)".into());
        }
    }
    let (
        source_init_id, source_anchor_gen, source_manifest_hash, source_device_pk,
        source_revocation_receipt, handover_attestation_sig, transfer_id, target_nonce,
    ) = if frozen {
        let h = resolved.handover_attestation.as_ref().unwrap();
        let file_target_pk = h.target_device_pk.ok_or("frozen EIP-8559 file missing required handover_attestation.target_binding.target_device_pk")?;
        let local_device_pk = pre_status.device_attest_pk.ok_or("target TA did not report device_attest_pk in CMD_STATUS_V25")?;
        if file_target_pk != local_device_pk {
            return Err(format!("target_device_pk mismatch: frozen bundle targets {}, but this board's device_attest_pk is {}", encode_hex_0x(&file_target_pk), encode_hex_0x(&local_device_pk)));
        }
        let expected_tid = h.transfer_id.ok_or("frozen EIP-8559 file missing required handover_attestation.target_binding.transfer_id")?;
        if let Some(s) = args.transfer_id.as_deref() {
            let cli_tid = parse_hex_fixed::<32>(s, "transfer-id")?;
            if cli_tid != expected_tid {
                return Err(format!("--transfer-id {} does not match frozen file transfer_id {}", encode_hex_0x(&cli_tid), encode_hex_0x(&expected_tid)));
            }
        }
        (
            Some(h.source_init_id), Some(h.source_anchor_gen), Some(h.source_manifest_hash),
            Some(h.source_device_pk), Some(h.revocation_receipt), Some(h.signature),
            expected_tid, h.target_nonce,
        )
    } else {
        let tid = match args.transfer_id.as_deref() {
            Some(s) => parse_hex_fixed::<32>(s, "transfer-id")?,
            None => random_nonzero_bytes_32()?,
        };
        (None, None, None, None, None, None, tid, None)
    };
    Ok(Eip8559ImportRequestV25 {
        format_version: 6, slot_id: resolved.slot_id,
        genesis_validators_root: resolved.genesis_validators_root,
        xmss_pk: LeanXmssV25PublicKey::from_bytes(resolved.pubkey),
        closed_intervals: resolved.intervals,
        highest_block_slot: resolved.highest_block_slot,
        highest_source_epoch: resolved.highest_source_epoch,
        highest_target_epoch: resolved.highest_target_epoch,
        source_revocation_receipt, transfer_id, frozen, source_init_id, source_anchor_gen,
        source_manifest_hash, source_device_pk, handover_attestation_sig,
        require_verified_tombstone: args.require_tombstone, target_nonce,
        signed_blocks: resolved.signed_blocks, signed_attestations: resolved.signed_attestations,
    })
}

pub(crate) fn execute_prepared_eip8559_import(
    tr: &dyn TeeTransport, args: &V25ImportEip8559Args,
    req: Eip8559ImportRequestV25, nonce_override: Option<u64>,
) -> Result<Value, String> {
    let auth = AdminAuthArgs {
        signers: args.auth.signers.clone(), nonce: nonce_override,
        confirm_xmss_leaf_jump: args.auth.confirm_xmss_leaf_jump.clone(),
    };
    let (resp, nonce) = invoke_v25_admin_cmd::<Eip8559ImportResponseV25>(
        tr, CMD_EIP8559_IMPORT_V25, "CMD_EIP8559_IMPORT_V25", &auth, &AdminActionV25::Eip8559Import(req),
    )?;
    let post_status = fetch_v25_status(tr)?;
    let slot_summary = post_status.slots.iter().find(|s| s.slot_id == resp.slot_id);
    Ok(json!({
        "slot_id": resp.slot_id, "merged_interval_count": resp.merged_interval_count,
        "manifest_gen": resp.manifest_gen, "unlocked_handover_lock": resp.unlocked_handover_lock,
        "verified_tombstone": resp.verified_tombstone,
        "handover_state": slot_summary.map(|s| format!("{:?}", s.handover_state)),
        "tombstoned": slot_summary.map(|s| s.tombstoned),
        "dpa_strikes": slot_summary.map(|s| s.dpa_strikes), "v25_admin_nonce": nonce,
    }))
}
