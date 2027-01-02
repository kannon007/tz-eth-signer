//! Whole-board multi-slot atomic freeze (`v25-export-eip8559 --freeze-for-handover` without
//! `--slot-id` or with `--all-active-slots`), read-only F3 idempotent re-export
//! (`--reexport-frozen --out <path>`), and multi-slot import (`v25-import-eip8559 --all-slots`),
//! emitting native `ethereum/EIPs#13059` (`attest_schema_version = "1"`, `profile = "optee-rpmb-v5"`).

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{json, Value};
use tz_signer_core::offline_v5::handover::{ATTEST_SCHEMA_VERSION_V1, EIP8559_VERSION};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::{AdminActionV25, AdminResponseV25, Erc8517Role};
use tz_signer_wire::pq_v25_handover::{Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25};
use tz_signer_wire::{CMD_ADMIN_V25, CMD_GET_FROZEN_BUNDLE_V25};

use crate::cli::AdminAuthArgs;
use crate::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args};
use crate::client::write_private_file_atomic;
use crate::commands_v25::{
    assert_handover_lock_expectation, collect_known_slots, ensure_out_path_writable,
    fetch_v25_status, V25AdminContext,
};
use crate::commands_v25_eip8559::{
    execute_prepared_eip8559_import, prepare_eip8559_import_request, reject_self_binding,
    verify_target_binding_response, write_eip8559_doc,
};
use crate::eip8559_ext_codec::build_optee_handover_attestation;
use crate::eip8559_v6_codec::{
    build_eip8559_data_item, resolve_eip8559_target, Eip8559DocumentV6, Eip8559MetadataV6,
    ParsedEip8559DocumentV6,
};

/// Converts a whole-board `Eip8559BoardFreezeResponseV25` into a native `#13059` EIP-8559 v6
/// JSON document (`data[]` sorted ascending by `pubkey`, per-slot `H_handover[i]` signature).
pub fn build_eip8559_v6_board_document(resp: &Eip8559BoardFreezeResponseV25) -> Result<Eip8559DocumentV6, String> {
    if resp.slots.is_empty() { return Err("whole-board frozen bundle contains 0 slots".into()); }
    let mut sorted_slots = resp.slots.clone();
    sorted_slots.sort_by(|a, b| a.xmss_pk.as_bytes().cmp(b.xmss_pk.as_bytes()));
    let mut data = Vec::with_capacity(sorted_slots.len());
    for s in &sorted_slots {
        let att = build_optee_handover_attestation(
            &resp.source_device_pk, &resp.target_device_pk, &resp.target_nonce, &resp.transfer_id,
            &resp.revocation_receipt, &resp.source_init_id, resp.source_anchor_gen,
            &resp.source_manifest_hash, &s.handover_digest, &s.handover_attestation_sig,
        );
        let item = build_eip8559_data_item(
            s.xmss_pk.as_bytes(), &s.closed_intervals, s.highest_block_slot,
            s.highest_source_epoch, s.highest_target_epoch, Some(true), Some(att),
        );
        if s.role == Erc8517Role::Builder && (!item.signed_blocks.is_empty() || !item.signed_attestations.is_empty()) {
            return Err(format!("Builder slot {} in whole-board export must have empty signed_blocks and signed_attestations", s.slot_id));
        }
        data.push(item);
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
    Ok(AdminAuthArgs { signers: args.signers.clone(), nonce: args.nonce, confirm_xmss_leaf_jump: args.confirm_xmss_leaf_jump.clone() })
}

fn format_board_freeze_summary(
    doc: &Eip8559DocumentV6, resp: &Eip8559BoardFreezeResponseV25,
    attest_schema_version: String, out_path: &Path, nonce: Option<u64>,
) -> Value {
    let mut val = json!({
        "interchange_format_version": doc.metadata.interchange_format_version,
        "attest_schema_version": attest_schema_version,
        "genesis_validators_root": doc.metadata.genesis_validators_root,
        "slot_count": resp.slots.len(), "frozen": true,
        "source_init_id": encode_hex_0x(&resp.source_init_id),
        "source_device_pk": encode_hex_0x(&resp.source_device_pk),
        "source_anchor_gen": resp.source_anchor_gen.to_string(),
        "source_manifest_hash": encode_hex_0x(&resp.source_manifest_hash),
        "target_device_pk": encode_hex_0x(&resp.target_device_pk),
        "target_nonce": encode_hex_0x(&resp.target_nonce),
        "transfer_id": encode_hex_0x(&resp.transfer_id),
        "revocation_receipt": encode_hex_0x(&resp.revocation_receipt),
        "out_file": out_path.display().to_string(),
    });
    let obj = val.as_object_mut().unwrap();
    match nonce {
        Some(n) => { obj.insert("v25_admin_nonce".into(), json!(n)); }
        None => { obj.insert("reexported".into(), json!(true)); }
    }
    val
}

pub(crate) fn run_v25_reexport_frozen(tr: &dyn TeeTransport, args: &V25ExportEip8559Args) -> Result<Value, String> {
    if args.freeze_for_handover || args.all_active_slots || args.slot_id.is_some()
        || args.target_device_pk.is_some() || args.target_status_file.is_some() || args.target_nonce.is_some()
    {
        return Err("--reexport-frozen cannot be combined with --freeze-for-handover, --all-active-slots, --slot-id, or --target-* flags".into());
    }
    let out_path = args.out.as_deref().ok_or("--reexport-frozen requires --out <path>")?;
    ensure_out_path_writable(Some(out_path))?;
    let resp: Eip8559BoardFreezeResponseV25 = invoke_ta_empty(tr, CMD_GET_FROZEN_BUNDLE_V25)
        .map_err(|e| e.to_string())?.map_err(|e| format!("CMD_GET_FROZEN_BUNDLE_V25 failed: {e:?}"))?;
    let doc = build_eip8559_v6_board_document(&resp)?;
    let serialized = serde_json::to_string_pretty(&doc).map_err(|e| format!("serialize EIP-8559 v6: {e}"))?;
    write_private_file_atomic(out_path, serialized.as_bytes())?;
    Ok(format_board_freeze_summary(&doc, &resp, resp.attest_schema_version.to_string(), out_path, None))
}

pub(crate) fn run_v25_export_board_freeze(
    tr: &dyn TeeTransport, args: &V25ExportEip8559Args,
    target_device_pk: [u8; 32], target_nonce: [u8; 32], out_path: &Path,
) -> Result<Value, String> {
    let auth = export_auth_args(args)?;
    let pre_status = fetch_v25_status(tr)?;
    reject_self_binding(&pre_status, Some(target_device_pk))?;
    if !pre_status.slots.iter().any(|s| !s.tombstoned) {
        return Err("refusing whole-board --freeze-for-handover: board has 0 active slots".into());
    }
    if pre_status.active_ceremony.as_ref().is_some_and(|c| !c.promoted) {
        return Err("refusing whole-board --freeze-for-handover while an unpromoted b=32 ceremony is active".into());
    }
    let action = AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 { target_device_pk, target_nonce });
    let (admin_resp, nonce) = V25AdminContext::from_status(tr, pre_status, &auth)?
        .invoke::<AdminResponseV25>(tr, CMD_ADMIN_V25, "CMD_ADMIN_V25 Eip8559FreezeBoard", &auth, &action)?;
    let AdminResponseV25::Eip8559BoardFrozen(resp) = admin_resp else {
        return Err("unexpected AdminResponseV25 for Eip8559FreezeBoard".into());
    };
    verify_target_binding_response(
        Some(resp.target_device_pk), Some(resp.target_nonce), Some(resp.transfer_id),
        target_device_pk, target_nonce, "TA board freeze response",
    )?;
    let doc = build_eip8559_v6_board_document(&resp)?;
    write_eip8559_doc(out_path, &doc, true)?;
    Ok(format_board_freeze_summary(&doc, &resp, ATTEST_SCHEMA_VERSION_V1.to_string(), out_path, Some(nonce)))
}

pub(crate) fn run_v25_import_all_slots(
    tr: &dyn TeeTransport, args: &V25ImportEip8559Args, parsed: &ParsedEip8559DocumentV6,
) -> Result<Value, String> {
    if args.slot_id.is_some() { return Err("--all-slots cannot be combined with --slot-id".into()); }
    if parsed.entries.is_empty() { return Err("EIP-8559 data[] is empty".into()); }

    // Whole-batch pre-check BEFORE issuing the 1st TA import SMC:
    // 1. Validate uniform frozen state, strict ascending pubkey order, and identical shared fields.
    let all_frozen = parsed.entries[0].source_frozen;
    if parsed.entries.iter().any(|e| e.source_frozen != all_frozen) {
        return Err("EIP-8559 --all-slots pre-check failed: mixed source_frozen values across data[] entries".into());
    }
    if all_frozen {
        if parsed.entries.windows(2).any(|w| w[0].pubkey >= w[1].pubkey) {
            return Err("EIP-8559 --all-slots pre-check failed: frozen data[] pubkeys must be strictly ascending".into());
        }
        let first_att = parsed.entries[0].handover_attestation.as_ref()
            .ok_or("EIP-8559 --all-slots pre-check failed: missing handover_attestation")?;
        let same_shared = |a: &crate::eip8559_ext_codec::ParsedHandoverAttestation,
                           b: &crate::eip8559_ext_codec::ParsedHandoverAttestation| {
            a.profile == b.profile && a.source_device_pk == b.source_device_pk
                && a.target_device_pk == b.target_device_pk && a.target_nonce == b.target_nonce
                && a.transfer_id == b.transfer_id && a.revocation_receipt == b.revocation_receipt
                && a.source_init_id == b.source_init_id && a.source_anchor_gen == b.source_anchor_gen
                && a.source_manifest_hash == b.source_manifest_hash
        };
        for (i, entry) in parsed.entries.iter().enumerate().skip(1) {
            let att = entry.handover_attestation.as_ref()
                .ok_or_else(|| format!("EIP-8559 --all-slots pre-check failed: data[{i}] missing handover_attestation"))?;
            if !same_shared(att, first_att) {
                return Err(format!("EIP-8559 --all-slots pre-check failed: data[{i}] shared handover_attestation fields differ from data[0]"));
            }
        }
    }
    // 2. Validate admin signer specs & jump confirmations upfront before any SMC.
    let _ = crate::v25_admin_journal::ConfirmLeafJumps::parse(&args.auth.confirm_xmss_leaf_jump)?;
    for s in &args.auth.signers { let _ = crate::ceremony::load_signer_spec(s)?; }

    // 3. Fetch status once and resolve + pre-validate EVERY slot mapping & request before SMC #1.
    let pre_status = fetch_v25_status(tr)?;
    let known_slots = collect_known_slots(&pre_status);
    let mut prepared = Vec::with_capacity(parsed.entries.len());
    let mut seen_slot_ids = BTreeSet::new();
    for (idx, entry) in parsed.entries.iter().enumerate() {
        let slot_id = known_slots.iter().find(|(_, pk)| *pk == entry.pubkey).map(|(sid, _)| *sid).ok_or_else(|| {
            format!("EIP-8559 --all-slots pre-check failed at data[{idx}]: pubkey {} does not match any slot on target TA (0 slots committed)", encode_hex_0x(&entry.pubkey))
        })?;
        if !seen_slot_ids.insert(slot_id) {
            return Err(format!("EIP-8559 --all-slots pre-check failed: duplicate target slot_id {slot_id} (0 slots committed)"));
        }
        let resolved = resolve_eip8559_target(parsed, Some(slot_id), &known_slots)?;
        prepared.push((slot_id, prepare_eip8559_import_request(&pre_status, args, parsed, resolved)?));
    }

    // 4. All entries passed pre-check -> submit TA imports sequentially with explicit partial-resume guidance.
    let (mut results, mut committed_slots, mut next_nonce) = (Vec::with_capacity(prepared.len()), Vec::new(), args.auth.nonce);
    for (slot_id, req) in prepared {
        match execute_prepared_eip8559_import(tr, args, req, next_nonce) {
            Ok(res) => {
                committed_slots.push(slot_id);
                if let Some(n) = next_nonce { next_nonce = Some(n.checked_add(1).ok_or("admin nonce overflow")?); }
                results.push(res);
            }
            Err(err) => {
                if committed_slots.is_empty() { return Err(err); }
                return Err(format!(
                    "EIP-8559 --all-slots partially completed (committed slots={committed_slots:?}) before failing on slot {slot_id}: {err}; resume remaining locked slots individually with `v25-import-eip8559 --file {} --slot-id <id> --require-tombstone` or re-run `--all-slots --confirm-signer-stopped`",
                    args.file.display()
                ));
            }
        }
    }
    assert_handover_lock_expectation(tr, args.expect_all_locked_unlocked)?;
    Ok(json!({ "imported_count": results.len(), "slots": results }))
}
