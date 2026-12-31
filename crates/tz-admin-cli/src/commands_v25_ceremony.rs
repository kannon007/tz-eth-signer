//! V5 `b = 32` streaming ceremony driver (`v25-finalize-tree`) and offline witness builder
//! (`v25-build-witness`) CLI command handlers.

use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{invoke_ta_typed, TeeTransport};
use tz_signer_http::v25_witness::TZW5_SUBTREE_SHIFT;
use tz_signer_wire::pq_v25::{
    ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25, FinalizeBatchRequestV25,
    FinalizeBatchResponseV25, LeanXmssV25PublicKey, V25_MAX_EXPORT_LEVEL10_ROOTS,
    V25_MAX_FINALIZE_BATCH, V25_PUBLIC_KEY_LEN,
};
use tz_signer_wire::{
    ValidatorSlotId, CMD_EXPORT_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25,
};

use crate::ceremony::parse_hex_fixed;
use crate::cli_v25_ceremony::{V25BuildWitnessArgs, V25FinalizeTreeArgs};
use crate::commands_v25::fetch_v25_status;
use crate::v25_witness_builder::{
    append_tzr5_roots, fold_and_build_witnesses, open_or_recover_tzr5, TZR5_TOTAL_SUBTREES,
};

const SUBCHUNKS_PER_CHUNK: u32 = 4096;
const TOTAL_SUBCHUNKS: u32 = 4096 * 4096;

pub(crate) fn run_v25_finalize_tree(
    tr: &dyn TeeTransport,
    args: &V25FinalizeTreeArgs,
) -> Result<Value, String> {
    if args.batch_size == 0 || args.batch_size > V25_MAX_FINALIZE_BATCH {
        return Err(format!(
            "--batch-size must be in 1..={V25_MAX_FINALIZE_BATCH}, got {}",
            args.batch_size
        ));
    }
    let st = fetch_v25_status(tr)?;
    if !st.boot_state.is_operational() {
        return Err(format!(
            "V5 TA is not operational (boot_state={:?}, storage_fault={:?})",
            st.boot_state, st.storage_fault
        ));
    }

    let promoted_slot = st
        .slots
        .iter()
        .find(|s| s.slot_id == args.slot_id && s.finalized && !s.tombstoned);
    let (mut cur_chunk, mut cur_sub, mut finalized, mut xmss_pk, promoted_rebuild) =
        match st.active_ceremony {
            Some(cer) if cer.slot_id.0 == u16::from(args.slot_id) && !cer.promoted => {
                (cer.next_chunk, cer.subchunk_count, cer.finalized, cer.xmss_pk, false)
            }
            _ => {
                let slot = promoted_slot.ok_or_else(|| {
                    format!(
                        "no active unpromoted b=32 ceremony or active promoted b=32 slot {} on TA",
                        args.slot_id
                    )
                })?;
                (4096u32, 0u16, true, slot.xmss_pk.clone(), true)
            }
        };

    // Fetch public_param via a 1-subtree read-only probe (also validates b=32 for promoted slots).
    let probe: ExportLevel10RootsResponseV25 = invoke_ta_typed(
        tr,
        CMD_EXPORT_LEVEL10_ROOTS_V25,
        &ExportLevel10RootsRequestV25 { slot_id: args.slot_id, start_subtree: 0, count: 1 },
    )
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("CMD_EXPORT_LEVEL10_ROOTS_V25 failed: {e:?}"))?;
    let public_param = probe.public_param;

    let (mut file, mut hdr, recovered_trailing_bytes) =
        open_or_recover_tzr5(&args.roots_file, args.slot_id, public_param)?;

    let ta_completed_subtrees = if promoted_rebuild {
        TZR5_TOTAL_SUBTREES
    } else {
        (cur_chunk << 10) | (u32::from(cur_sub) >> 2)
    };
    if hdr.completed_subtrees > ta_completed_subtrees {
        return Err(format!(
            ".tzr5 '{}' has {} completed_subtrees ahead of TA cursor {} (refusing cursor mismatch)",
            args.roots_file.display(),
            hdr.completed_subtrees,
            ta_completed_subtrees
        ));
    }

    let stop_subchunk = args.end_subchunk.unwrap_or(TOTAL_SUBCHUNKS).min(TOTAL_SUBCHUNKS);
    let backfill_target = if promoted_rebuild {
        (stop_subchunk >> 2).min(TZR5_TOTAL_SUBTREES)
    } else {
        ta_completed_subtrees
    };
    let mut backfilled = 0u32;
    let mut backfill_batches = 0u32;
    if hdr.completed_subtrees < backfill_target {
        if !args.backfill_missing {
            return Err(format!(
                ".tzr5 has {} subtrees but TA is at {} subtrees; re-run with --backfill-missing=true",
                hdr.completed_subtrees, ta_completed_subtrees
            ));
        }
        while hdr.completed_subtrees < backfill_target {
            if promoted_rebuild {
                if let Some(max_b) = args.max_batches {
                    if backfill_batches >= max_b {
                        break;
                    }
                }
            }
            let start = hdr.completed_subtrees;
            let count = (backfill_target - start)
                .min(V25_MAX_EXPORT_LEVEL10_ROOTS as u32) as u16;
            let resp: ExportLevel10RootsResponseV25 = invoke_ta_typed(
                tr,
                CMD_EXPORT_LEVEL10_ROOTS_V25,
                &ExportLevel10RootsRequestV25 {
                    slot_id: args.slot_id,
                    start_subtree: start,
                    count,
                },
            )
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("CMD_EXPORT_LEVEL10_ROOTS_V25 backfill failed: {e:?}"))?;
            if resp.public_param != public_param || resp.roots.len() != usize::from(count) {
                return Err("CMD_EXPORT_LEVEL10_ROOTS_V25 response mismatch".into());
            }
            let pairs: Vec<(u32, [u8; 20])> = resp
                .roots
                .into_iter()
                .enumerate()
                .map(|(i, r)| (start + i as u32, r))
                .collect();
            let added = append_tzr5_roots(&mut file, &mut hdr, &pairs)?;
            backfilled += added as u32;
            backfill_batches += 1;
        }
    }

    let mut batches_run = 0u32;
    let mut subchunks_committed = 0u64;
    let mut roots_captured = 0u64;

    while !finalized {
        if let Some(max_b) = args.max_batches {
            if batches_run >= max_b {
                break;
            }
        }
        let global_cur = cur_chunk
            .saturating_mul(SUBCHUNKS_PER_CHUNK)
            .saturating_add(u32::from(cur_sub));
        if global_cur >= stop_subchunk {
            break;
        }
        let rem = (stop_subchunk - global_cur).min(u32::from(args.batch_size)) as u16;
        let resp: FinalizeBatchResponseV25 = invoke_ta_typed(
            tr,
            CMD_FINALIZE_BATCH_V25,
            &FinalizeBatchRequestV25 {
                slot_id: ValidatorSlotId(u16::from(args.slot_id)),
                chunk_index: cur_chunk,
                start_subchunk: cur_sub,
                count: rem,
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_FINALIZE_BATCH_V25 failed: {e:?}"))?;

        if resp.public_param != public_param {
            return Err("CMD_FINALIZE_BATCH_V25 public_param changed mid-ceremony".into());
        }
        let added = append_tzr5_roots(&mut file, &mut hdr, &resp.level10_roots)?;
        roots_captured += added as u64;
        subchunks_committed += u64::from(resp.committed);
        batches_run += 1;
        cur_chunk = resp.next_chunk;
        cur_sub = resp.next_subchunk;
        finalized = resp.finalized;
        if resp.xmss_pk.is_some() {
            xmss_pk = resp.xmss_pk;
        }
        if let Some(err) = resp.error {
            return Err(format!(
                "CMD_FINALIZE_BATCH_V25 partial error after committing {} subchunks: {err:?}",
                resp.committed
            ));
        }
        if resp.committed == 0 {
            break;
        }
    }

    drop(file);
    let mut offline_verified = false;
    if finalized && (!promoted_rebuild || hdr.completed_subtrees == TZR5_TOTAL_SUBTREES) {
        let pk = xmss_pk
            .as_ref()
            .ok_or("ceremony finalized without xmss_pk")?;
        if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
            return Err(format!(
                "ceremony finalized but .tzr5 has {}/{} subtrees",
                hdr.completed_subtrees, TZR5_TOTAL_SUBTREES
            ));
        }
        let _ = fold_and_build_witnesses(&args.roots_file, pk, None, None, true)?;
        offline_verified = true;
    }

    Ok(json!({
        "slot_id": args.slot_id,
        "roots_file": args.roots_file.display().to_string(),
        "public_param": encode_hex_0x(&public_param),
        "promoted_rebuild": promoted_rebuild,
        "recovered_trailing_bytes": recovered_trailing_bytes,
        "backfilled_subtrees": backfilled,
        "batches_run": batches_run,
        "subchunks_committed": subchunks_committed,
        "roots_captured": roots_captured,
        "completed_subtrees": hdr.completed_subtrees,
        "next_chunk": cur_chunk,
        "next_subchunk": cur_sub,
        "finalized": finalized,
        "offline_fold_verified": offline_verified,
        "xmss_pk": xmss_pk.as_ref().map(|pk| encode_hex_0x(pk.as_bytes())),
    }))
}

pub(crate) fn run_v25_build_witness(args: &V25BuildWitnessArgs) -> Result<Value, String> {
    let pk_arr = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(&args.xmss_pk, "xmss-pk")?;
    let pk = LeanXmssV25PublicKey::from_bytes(pk_arr);

    let range = if args.verify_only {
        None
    } else if args.leaf_start.is_some() || args.leaf_end.is_some() {
        let ls = args.leaf_start.unwrap_or(0);
        let le = args.leaf_end.unwrap_or(ls);
        if ls > le {
            return Err(format!("--leaf-start ({ls}) > --leaf-end ({le})"));
        }
        let start_sub = ls >> TZW5_SUBTREE_SHIFT;
        let end_sub = (le >> TZW5_SUBTREE_SHIFT)
            .checked_add(1)
            .ok_or("subtree end overflow")?;
        Some((start_sub, end_sub))
    } else {
        let count = args.count.ok_or_else(|| {
            "pass --count <N> or --leaf-start/--leaf-end (or use --verify-only)".to_string()
        })?;
        if count == 0 {
            return Err("--count must be >= 1".into());
        }
        let end_sub = args
            .start_subtree
            .checked_add(count)
            .ok_or("start_subtree + count overflow")?;
        Some((args.start_subtree, end_sub))
    };

    fold_and_build_witnesses(
        &args.roots_file,
        &pk,
        args.out_dir.as_deref(),
        range,
        args.verify_only,
    )
}
