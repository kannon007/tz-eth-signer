//! Whole-board multi-slot atomic freeze (`v25-export-eip8559 --freeze-for-handover` without
//! `--slot-id` or with `--all-active-slots`), read-only F3 idempotent re-export
//! (`--reexport-frozen --out <path>`), and multi-slot import (`v25-import-eip8559 --all-slots`),
//! emitting native `ethereum/EIPs#13059` (`attest_schema_version = "1"`, `profile = "optee-rpmb-v5"`).

use std::io;
use std::path::Path;

use serde_json::{json, Value};
use tz_signer_core::offline_v5::handover::{
    compute_target_bound_transfer_id, ATTEST_SCHEMA_VERSION_V1, EIP8559_VERSION,
};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{decode_ta_result, invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::{AdminActionV25, AdminResponseV25, Erc8517Role, V25_PUBLIC_KEY_LEN};
use tz_signer_wire::pq_v25_handover::{
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, SlotHandoverStateV25,
};
use tz_signer_wire::{CMD_ADMIN_V25, CMD_GET_FROZEN_BUNDLE_V25};

use crate::cli::AdminAuthArgs;
use crate::cli_v25::{V25ExportEip8559Args, V25ImportEip8559Args};
use crate::client::{probe_private_file_writable, write_private_file_atomic};
use crate::commands_v25::{build_v25_admin_frame, fetch_v25_status};
use crate::commands_v25_eip8559::{execute_prepared_eip8559_import, prepare_eip8559_import_request};
use crate::eip8559_ext_codec::build_optee_handover_attestation;
use crate::eip8559_v6_codec::{
    persist_eip8559_export_output, resolve_eip8559_target, Eip8559DataItemJson, Eip8559DocumentV6,
    Eip8559LeafRangeJson, Eip8559MetadataV6, Eip8559SignedAttestationJson, Eip8559SignedBlockJson,
    ParsedEip8559DocumentV6,
};

/// Converts a whole-board `Eip8559BoardFreezeResponseV25` into a native `#13059` EIP-8559 v6
/// JSON document (`data[]` sorted ascending by `pubkey`, per-slot `H_handover[i]` signature).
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
        let att = build_optee_handover_attestation(
            &resp.source_device_pk,
            &resp.target_device_pk,
            &resp.target_nonce,
            &resp.transfer_id,
            &resp.revocation_receipt,
            &resp.source_init_id,
            resp.source_anchor_gen,
            &resp.source_manifest_hash,
            &s.handover_digest,
            &s.handover_attestation_sig,
        );
        data.push(Eip8559DataItemJson {
            pubkey: encode_hex_0x(s.xmss_pk.as_bytes()),
            used_leaf_ranges,
            signed_blocks,
            signed_attestations,
            source_frozen: Some(true),
            handover_attestation: Some(att),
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
        confirm_xmss_leaf_jump: args.confirm_xmss_leaf_jump.clone(),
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
        "attest_schema_version": resp.attest_schema_version.to_string(),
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
        "revocation_receipt": encode_hex_0x(&resp.revocation_receipt),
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
        "attest_schema_version": ATTEST_SCHEMA_VERSION_V1.to_string(),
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
        "revocation_receipt": encode_hex_0x(&resp.revocation_receipt),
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

    // Whole-batch pre-check BEFORE issuing the 1st TA import SMC:
    // 1. Validate uniform frozen state, strict ascending pubkey order, and identical shared fields.
    let all_frozen = parsed.entries[0].source_frozen;
    if parsed.entries.iter().any(|e| e.source_frozen != all_frozen) {
        return Err(
            "EIP-8559 --all-slots pre-check failed: mixed source_frozen values across data[] entries"
                .into(),
        );
    }
    if all_frozen {
        for w in parsed.entries.windows(2) {
            if w[0].pubkey >= w[1].pubkey {
                return Err(
                    "EIP-8559 --all-slots pre-check failed: frozen data[] pubkeys must be strictly ascending"
                        .into(),
                );
            }
        }
        let first_att = parsed.entries[0]
            .handover_attestation
            .as_ref()
            .ok_or_else(|| "EIP-8559 --all-slots pre-check failed: missing handover_attestation".to_string())?;
        for (i, entry) in parsed.entries.iter().enumerate().skip(1) {
            let att = entry.handover_attestation.as_ref().ok_or_else(|| {
                format!("EIP-8559 --all-slots pre-check failed: data[{i}] missing handover_attestation")
            })?;
            if att.profile != first_att.profile
                || att.source_device_pk != first_att.source_device_pk
                || att.target_device_pk != first_att.target_device_pk
                || att.target_nonce != first_att.target_nonce
                || att.transfer_id != first_att.transfer_id
                || att.revocation_receipt != first_att.revocation_receipt
                || att.source_init_id != first_att.source_init_id
                || att.source_anchor_gen != first_att.source_anchor_gen
                || att.source_manifest_hash != first_att.source_manifest_hash
            {
                return Err(format!(
                    "EIP-8559 --all-slots pre-check failed: data[{i}] shared handover_attestation fields differ from data[0]"
                ));
            }
        }
    }

    // 2. Validate admin signer specs & jump confirmations upfront before any SMC.
    let _ = crate::v25_admin_journal::ConfirmLeafJumps::parse(&args.auth.confirm_xmss_leaf_jump)?;
    for s in &args.auth.signers {
        let _ = crate::ceremony::load_signer_spec(s)?;
    }

    // 3. Fetch status once and resolve + pre-validate EVERY slot mapping & request before SMC #1.
    let pre_status = fetch_v25_status(tr)?;
    let mut known_slots: Vec<(u8, [u8; V25_PUBLIC_KEY_LEN])> = Vec::new();
    for s in &pre_status.slots {
        if let Some(ref pk) = s.xmss_pk {
            if let Ok(arr) = pk.try_to_array() {
                known_slots.push((s.slot_id, arr));
            }
        }
    }
    let mut prepared = Vec::with_capacity(parsed.entries.len());
    let mut seen_slot_ids = std::collections::BTreeSet::new();
    for (idx, entry) in parsed.entries.iter().enumerate() {
        let slot_id = known_slots
            .iter()
            .find(|(_, pk)| *pk == entry.pubkey)
            .map(|(sid, _)| *sid)
            .ok_or_else(|| {
                format!(
                    "EIP-8559 --all-slots pre-check failed at data[{idx}]: pubkey {} does not match any slot on target TA (0 slots committed)",
                    encode_hex_0x(&entry.pubkey)
                )
            })?;
        if !seen_slot_ids.insert(slot_id) {
            return Err(format!(
                "EIP-8559 --all-slots pre-check failed: duplicate target slot_id {slot_id} (0 slots committed)"
            ));
        }
        let resolved = resolve_eip8559_target(parsed, Some(slot_id), &known_slots)?;
        let req = prepare_eip8559_import_request(&pre_status, args, parsed, resolved)?;
        prepared.push((slot_id, req));
    }

    // 4. All entries passed pre-check -> submit TA imports sequentially with explicit partial-resume guidance.
    let mut results = Vec::with_capacity(prepared.len());
    let mut committed_slots: Vec<u8> = Vec::new();
    let mut next_nonce_override = args.auth.nonce;
    for (slot_id, req) in prepared {
        match execute_prepared_eip8559_import(tr, args, req, next_nonce_override) {
            Ok(res) => {
                committed_slots.push(slot_id);
                if let Some(n) = next_nonce_override {
                    next_nonce_override = Some(n.checked_add(1).ok_or("admin nonce overflow")?);
                }
                results.push(res);
            }
            Err(err) => {
                if committed_slots.is_empty() {
                    return Err(err);
                }
                return Err(format!(
                    "EIP-8559 --all-slots partially completed (committed slots={committed_slots:?}) before failing on slot {slot_id}: {err}; resume remaining locked slots individually with `v25-import-eip8559 --file {} --slot-id <id> --require-tombstone` or re-run `--all-slots --confirm-signer-stopped`",
                    args.file.display()
                ));
            }
        }
    }

    if args.expect_all_locked_unlocked {
        let post = fetch_v25_status(tr)?;
        let still_locked: Vec<u8> = post
            .slots
            .iter()
            .filter(|s| s.handover_state == SlotHandoverStateV25::HandoverLocked)
            .map(|s| s.slot_id)
            .collect();
        if !still_locked.is_empty() {
            return Err(format!(
                "--expect-all-locked-unlocked failed: slots {still_locked:?} remain HandoverLocked"
            ));
        }
    }

    Ok(json!({
        "imported_count": results.len(),
        "slots": results,
    }))
}
