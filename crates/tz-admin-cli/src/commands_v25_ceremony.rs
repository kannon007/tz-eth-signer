//! V5 `b = 32` streaming ceremony driver (`v25-finalize-tree`) and offline witness builder
//! (`v25-build-witness`) for XMSS (`.tzr5`/`.tzw5`) and Validator VRF (`.tzr5v`/`.tzvr5`).

use std::fs::File;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{invoke_ta_typed, TeeTransport};
use tz_signer_http::v25_witness::TZW5_SUBTREE_SHIFT;
use tz_signer_wire::pq_v25::{
    ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25, FinalizeBatchRequestV25,
    FinalizeBatchResponseV25, LeanXmssV25PublicKey, V25_MAX_EXPORT_LEVEL10_ROOTS,
    V25_MAX_FINALIZE_BATCH, V25_PUBLIC_KEY_LEN,
};
use tz_signer_wire::pq_v25_vrf::{
    ExportVrfLevel10RootsRequestV25, ExportVrfLevel10RootsResponseV25, V25_VRF_ROOT_LEN,
};
use tz_signer_wire::{
    TaError, ValidatorSlotId, CMD_EXPORT_LEVEL10_ROOTS_V25, CMD_EXPORT_VRF_LEVEL10_ROOTS_V25,
    CMD_FINALIZE_BATCH_V25,
};

use crate::ceremony::parse_hex_fixed;
use crate::cli_v25::{V25BuildWitnessArgs, V25FinalizeTreeArgs};
use crate::commands_v25::fetch_v25_status;
use crate::v25_witness_builder::{
    append_roots, append_tzr5_roots, append_tzr5v_roots, fold_and_build_vrf_witnesses,
    fold_and_build_witnesses, fold_vrf_roots_file, open_or_recover_tzr5, open_or_recover_tzr5v,
    read_tzr5_header, read_tzr5v_header, Level10RootsHeader, TZR5V_MAGIC, TZR5V_VERSION,
    TZR5_MAGIC, TZR5_TOTAL_SUBTREES, TZR5_VERSION,
};

const SUBCHUNKS_PER_CHUNK: u32 = 4096;
const TOTAL_SUBCHUNKS: u32 = 4096 * 4096;

#[derive(Clone, Copy)]
struct BackfillWindow {
    ta_completed_subtrees: u32,
    backfill_target: u32,
    promoted_rebuild: bool,
}

fn default_vrf_roots_path(roots_file: &Path) -> PathBuf {
    let mut os = roots_file.as_os_str().to_os_string();
    os.push(".vrf");
    PathBuf::from(os)
}

fn probe_slot_has_vrf(tr: &dyn TeeTransport, slot_id: u8) -> Result<bool, String> {
    match invoke_ta_typed::<_, ExportVrfLevel10RootsResponseV25>(
        tr, CMD_EXPORT_VRF_LEVEL10_ROOTS_V25,
        &ExportVrfLevel10RootsRequestV25 { slot_id, start_subtree: 0, count: 1 },
    ).map_err(|e| e.to_string())? {
        Ok(_) => Ok(true),
        Err(TaError::PolicyViolation) => Ok(false),
        Err(e) => Err(format!("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 probe failed: {e:?}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn backfill_roots<const R: usize, F>(
    args: &V25FinalizeTreeArgs,
    file: &mut File,
    hdr: &mut Level10RootsHeader,
    magic: [u8; 4],
    version: u8,
    ext: &str,
    win: BackfillWindow,
    mut fetch: F,
) -> Result<u32, String>
where
    F: FnMut(u32, u16) -> Result<Vec<[u8; R]>, String>,
{
    if hdr.completed_subtrees >= win.backfill_target { return Ok(0); }
    if !args.backfill_missing {
        return Err(format!(
            "{ext} has {} subtrees but TA is at {} subtrees; re-run with --backfill-missing=true",
            hdr.completed_subtrees, win.ta_completed_subtrees
        ));
    }
    let (mut backfilled, mut batches) = (0u32, 0u32);
    while hdr.completed_subtrees < win.backfill_target {
        if win.promoted_rebuild && args.max_batches.is_some_and(|m| batches >= m) { break; }
        let start = hdr.completed_subtrees;
        let count = (win.backfill_target - start).min(V25_MAX_EXPORT_LEVEL10_ROOTS as u32) as u16;
        let roots = fetch(start, count)?;
        let pairs: Vec<(u32, [u8; R])> = roots.into_iter().enumerate().map(|(i, r)| (start + i as u32, r)).collect();
        backfilled += append_roots::<R>(file, hdr, magic, version, ext, &pairs)? as u32;
        batches += 1;
    }
    Ok(backfilled)
}

pub(crate) fn run_v25_finalize_tree(tr: &dyn TeeTransport, args: &V25FinalizeTreeArgs) -> Result<Value, String> {
    if args.batch_size == 0 || args.batch_size > V25_MAX_FINALIZE_BATCH {
        return Err(format!("--batch-size must be in 1..={V25_MAX_FINALIZE_BATCH}, got {}", args.batch_size));
    }
    let st = fetch_v25_status(tr)?;
    if !st.boot_state.is_operational() {
        return Err(format!("V5 TA is not operational (boot_state={:?}, storage_fault={:?})", st.boot_state, st.storage_fault));
    }

    let promoted_slot = st.slots.iter().find(|s| s.slot_id == args.slot_id && s.finalized && !s.tombstoned);
    let (mut cur_chunk, mut cur_sub, mut finalized, mut xmss_pk, promoted_rebuild) = match st.active_ceremony {
        Some(cer) if cer.slot_id.0 == u16::from(args.slot_id) && !cer.promoted => {
            (cer.next_chunk, cer.subchunk_count, cer.finalized, cer.xmss_pk, false)
        }
        _ => {
            let slot = promoted_slot.ok_or_else(|| format!("no active unpromoted b=32 ceremony or active promoted b=32 slot {} on TA", args.slot_id))?;
            (4096u32, 0u16, true, slot.xmss_pk.clone(), true)
        }
    };

    let probe: ExportLevel10RootsResponseV25 = invoke_ta_typed(
        tr, CMD_EXPORT_LEVEL10_ROOTS_V25,
        &ExportLevel10RootsRequestV25 { slot_id: args.slot_id, start_subtree: 0, count: 1 },
    ).map_err(|e| e.to_string())?.map_err(|e| format!("CMD_EXPORT_LEVEL10_ROOTS_V25 failed: {e:?}"))?;
    let public_param = probe.public_param;

    let is_validator_vrf = probe_slot_has_vrf(tr, args.slot_id)?;
    if !is_validator_vrf && args.vrf_roots_file.is_some() {
        return Err(format!("--vrf-roots-file is forbidden for Builder slot {} (no leanVRF tree)", args.slot_id));
    }

    let (mut file, mut hdr, recovered_trailing_bytes) = open_or_recover_tzr5(&args.roots_file, args.slot_id, public_param)?;
    let ta_completed_subtrees = if promoted_rebuild { TZR5_TOTAL_SUBTREES } else { (cur_chunk << 10) | (u32::from(cur_sub) >> 2) };
    if hdr.completed_subtrees > ta_completed_subtrees {
        return Err(format!(".tzr5 '{}' has {} completed_subtrees ahead of TA cursor {} (refusing cursor mismatch)", args.roots_file.display(), hdr.completed_subtrees, ta_completed_subtrees));
    }

    let mut vrf_state = if is_validator_vrf {
        let vp = args.vrf_roots_file.clone().unwrap_or_else(|| default_vrf_roots_path(&args.roots_file));
        if vp == args.roots_file { return Err("--vrf-roots-file must not be identical to --roots-file".into()); }
        let (vf, vh, _) = open_or_recover_tzr5v(&vp, args.slot_id, public_param)?;
        if vh.completed_subtrees > ta_completed_subtrees {
            return Err(format!(".tzr5v '{}' has {} completed_subtrees ahead of TA cursor {} (refusing cursor mismatch)", vp.display(), vh.completed_subtrees, ta_completed_subtrees));
        }
        Some((vp, vf, vh))
    } else {
        None
    };

    let stop_subchunk = args.end_subchunk.unwrap_or(TOTAL_SUBCHUNKS).min(TOTAL_SUBCHUNKS);
    let backfill_target = if promoted_rebuild { (stop_subchunk >> 2).min(TZR5_TOTAL_SUBTREES) } else { ta_completed_subtrees };
    let win = BackfillWindow { ta_completed_subtrees, backfill_target, promoted_rebuild };

    let backfilled = backfill_roots::<20, _>(args, &mut file, &mut hdr, TZR5_MAGIC, TZR5_VERSION, ".tzr5", win, |start, count| {
        let r: ExportLevel10RootsResponseV25 = invoke_ta_typed(tr, CMD_EXPORT_LEVEL10_ROOTS_V25, &ExportLevel10RootsRequestV25 { slot_id: args.slot_id, start_subtree: start, count })
            .map_err(|e| e.to_string())?.map_err(|e| format!("CMD_EXPORT_LEVEL10_ROOTS_V25 backfill failed: {e:?}"))?;
        if r.public_param != public_param || r.roots.len() != usize::from(count) { return Err("CMD_EXPORT_LEVEL10_ROOTS_V25 response mismatch".into()); }
        Ok(r.roots)
    })?;
    let vrf_backfilled = if let Some((_, ref mut vf, ref mut vh)) = vrf_state {
        backfill_roots::<V25_VRF_ROOT_LEN, _>(args, vf, vh, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v", win, |start, count| {
            let r: ExportVrfLevel10RootsResponseV25 = invoke_ta_typed(tr, CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, &ExportVrfLevel10RootsRequestV25 { slot_id: args.slot_id, start_subtree: start, count })
                .map_err(|e| e.to_string())?.map_err(|e| format!("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 backfill failed: {e:?}"))?;
            if r.slot_id != args.slot_id || r.start_subtree != start || r.roots.len() != usize::from(count) {
                return Err("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 response mismatch".into());
            }
            Ok(r.roots)
        })?
    } else { 0 };

    let (mut batches_run, mut subchunks_committed, mut roots_captured, mut vrf_roots_captured) = (0u32, 0u64, 0u64, 0u64);
    while !finalized {
        if args.max_batches.is_some_and(|m| batches_run >= m) { break; }
        let global_cur = cur_chunk.saturating_mul(SUBCHUNKS_PER_CHUNK).saturating_add(u32::from(cur_sub));
        if global_cur >= stop_subchunk { break; }
        let rem = (stop_subchunk - global_cur).min(u32::from(args.batch_size)) as u16;
        let resp: FinalizeBatchResponseV25 = invoke_ta_typed(tr, CMD_FINALIZE_BATCH_V25, &FinalizeBatchRequestV25 {
            slot_id: ValidatorSlotId(u16::from(args.slot_id)), chunk_index: cur_chunk, start_subchunk: cur_sub, count: rem,
        }).map_err(|e| e.to_string())?.map_err(|e| format!("CMD_FINALIZE_BATCH_V25 failed: {e:?}"))?;
        if resp.public_param != public_param { return Err("CMD_FINALIZE_BATCH_V25 public_param changed mid-ceremony".into()); }

        if let Some((_, ref mut vf, ref mut vh)) = vrf_state {
            if resp.vrf_level10_roots.len() != resp.level10_roots.len() {
                return Err(format!("CMD_FINALIZE_BATCH_V25 vrf_level10_roots count {} != level10_roots count {}", resp.vrf_level10_roots.len(), resp.level10_roots.len()));
            }
            for ((x_idx, _), (v_idx, _)) in resp.level10_roots.iter().zip(resp.vrf_level10_roots.iter()) {
                if x_idx != v_idx { return Err(format!("CMD_FINALIZE_BATCH_V25 level10_roots index mismatch: xmss={x_idx} != vrf={v_idx}")); }
            }
            roots_captured += append_tzr5_roots(&mut file, &mut hdr, &resp.level10_roots)? as u64;
            vrf_roots_captured += append_tzr5v_roots(vf, vh, &resp.vrf_level10_roots)? as u64;
        } else {
            if !resp.vrf_level10_roots.is_empty() {
                return Err("CMD_FINALIZE_BATCH_V25 unexpectedly returned non-empty vrf_level10_roots for Builder slot".into());
            }
            roots_captured += append_tzr5_roots(&mut file, &mut hdr, &resp.level10_roots)? as u64;
        }

        subchunks_committed += u64::from(resp.committed);
        batches_run += 1;
        cur_chunk = resp.next_chunk;
        cur_sub = resp.next_subchunk;
        finalized = resp.finalized;
        if resp.xmss_pk.is_some() { xmss_pk = resp.xmss_pk; }
        if let Some(err) = resp.error {
            return Err(format!("CMD_FINALIZE_BATCH_V25 partial error after committing {} subchunks: {err:?}", resp.committed));
        }
        if resp.committed == 0 { break; }
    }

    drop(file);
    let vrf_summary = vrf_state.map(|(p, f, h)| { drop(f); (p, h) });

    let mut offline_verified = false;
    if finalized && (!promoted_rebuild || hdr.completed_subtrees == TZR5_TOTAL_SUBTREES) {
        let pk = xmss_pk.as_ref().ok_or("ceremony finalized without xmss_pk")?;
        if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
            return Err(format!("ceremony finalized but .tzr5 has {}/{TZR5_TOTAL_SUBTREES} subtrees", hdr.completed_subtrees));
        }
        let _ = fold_and_build_witnesses(&args.roots_file, pk, None, None, true)?;
        offline_verified = true;
    }

    let (mut vrf_offline_verified, mut computed_vrf_root) = (false, None);
    if let Some((ref vp, ref vh)) = vrf_summary {
        if finalized && (!promoted_rebuild || vh.completed_subtrees == TZR5_TOTAL_SUBTREES) {
            if vh.completed_subtrees != TZR5_TOTAL_SUBTREES {
                return Err(format!("ceremony finalized but .tzr5v has {}/{TZR5_TOTAL_SUBTREES} subtrees", vh.completed_subtrees));
            }
            let expected = match promoted_slot {
                Some(s) => Some(s.vrf_root.ok_or_else(|| format!("promoted Validator slot {} missing vrf_root in CMD_STATUS_V25", args.slot_id))?),
                None => None,
            };
            computed_vrf_root = Some(fold_vrf_roots_file(vp, expected.as_ref())?);
            vrf_offline_verified = expected.is_some();
        }
    }

    Ok(json!({
        "slot_id": args.slot_id,
        "roots_file": args.roots_file.display().to_string(),
        "vrf_roots_file": vrf_summary.as_ref().map(|(p, _)| p.display().to_string()),
        "public_param": encode_hex_0x(&public_param),
        "promoted_rebuild": promoted_rebuild,
        "recovered_trailing_bytes": recovered_trailing_bytes,
        "backfilled_subtrees": backfilled,
        "vrf_backfilled_subtrees": vrf_backfilled,
        "batches_run": batches_run,
        "subchunks_committed": subchunks_committed,
        "roots_captured": roots_captured,
        "vrf_roots_captured": vrf_roots_captured,
        "completed_subtrees": hdr.completed_subtrees,
        "vrf_completed_subtrees": vrf_summary.as_ref().map(|(_, h)| h.completed_subtrees),
        "next_chunk": cur_chunk,
        "next_subchunk": cur_sub,
        "finalized": finalized,
        "offline_fold_verified": offline_verified,
        "vrf_offline_fold_verified": vrf_offline_verified,
        "xmss_pk": xmss_pk.as_ref().map(|pk| encode_hex_0x(pk.as_bytes())),
        "computed_vrf_root": computed_vrf_root.as_ref().map(|r| encode_hex_0x(r)),
    }))
}

pub(crate) fn run_v25_build_witness(args: &V25BuildWitnessArgs) -> Result<Value, String> {
    let xmss_req = match (args.roots_file.as_deref(), args.xmss_pk.as_deref()) {
        (Some(rf), Some(pk)) => Some((rf, pk)),
        (None, None) => None,
        _ => return Err("--roots-file and --xmss-pk must be provided together".into()),
    };
    let vrf_req = match (args.vrf_roots_file.as_deref(), args.vrf_root.as_deref()) {
        (Some(vf), Some(vr)) => Some((vf, vr)),
        (None, None) => None,
        _ => return Err("--vrf-roots-file and --vrf-root must be provided together".into()),
    };
    if xmss_req.is_none() && args.out_dir.is_some() { return Err("--out-dir requires --roots-file and --xmss-pk".into()); }
    if vrf_req.is_none() && args.vrf_out_dir.is_some() { return Err("--vrf-out-dir requires --vrf-roots-file and --vrf-root".into()); }
    if xmss_req.is_none() && vrf_req.is_none() {
        return Err("provide (--roots-file, --xmss-pk) and/or (--vrf-roots-file, --vrf-root)".into());
    }
    if !args.verify_only {
        if xmss_req.is_some() && args.out_dir.is_none() { return Err("--out-dir is required with --roots-file unless --verify-only is set".into()); }
        if vrf_req.is_some() && args.vrf_out_dir.is_none() { return Err("--vrf-out-dir is required with --vrf-roots-file unless --verify-only is set".into()); }
    }

    let range = if args.verify_only {
        None
    } else if args.leaf_start.is_some() || args.leaf_end.is_some() {
        let (ls, le) = (args.leaf_start.unwrap_or(0), args.leaf_end.unwrap_or(args.leaf_start.unwrap_or(0)));
        if ls > le { return Err(format!("--leaf-start ({ls}) > --leaf-end ({le})")); }
        Some((ls >> TZW5_SUBTREE_SHIFT, (le >> TZW5_SUBTREE_SHIFT).checked_add(1).ok_or("subtree end overflow")?))
    } else {
        let count = args.count.ok_or("pass --count <N> or --leaf-start/--leaf-end (or use --verify-only)")?;
        if count == 0 { return Err("--count must be >= 1".into()); }
        Some((args.start_subtree, args.start_subtree.checked_add(count).ok_or("start_subtree + count overflow")?))
    };

    if let (Some((rf, _)), Some((vf, _))) = (xmss_req, vrf_req) {
        let (xh, vh) = (read_tzr5_header(rf)?, read_tzr5v_header(vf)?);
        if xh.slot_id != vh.slot_id { return Err(format!(".tzr5 slot_id {} != .tzr5v slot_id {}", xh.slot_id, vh.slot_id)); }
        if !bool::from(xh.public_param.ct_eq(&vh.public_param)) { return Err(".tzr5 public_param does not match .tzr5v public_param".into()); }
    }

    let xmss_res = match xmss_req {
        Some((rf, pk_hex)) => {
            let pk = LeanXmssV25PublicKey::from_bytes(parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(pk_hex, "xmss-pk")?);
            Some(fold_and_build_witnesses(rf, &pk, args.out_dir.as_deref(), range, args.verify_only)?)
        }
        None => None,
    };
    let vrf_res = match vrf_req {
        Some((vf, vr_hex)) => {
            let vr = parse_hex_fixed::<V25_VRF_ROOT_LEN>(vr_hex, "vrf-root")?;
            Some(fold_and_build_vrf_witnesses(vf, &vr, args.vrf_out_dir.as_deref(), range, args.verify_only)?)
        }
        None => None,
    };
    match (xmss_res, vrf_res) {
        (Some(x), None) => Ok(x),
        (None, Some(v)) => Ok(v),
        (Some(x), Some(v)) => Ok(json!({ "verified": true, "xmss": x, "vrf": v })),
        (None, None) => unreachable!("checked above"),
    }
}
