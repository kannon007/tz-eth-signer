//! V5 `b = 32` streaming ceremony driver (`v25-finalize-tree`) and offline witness builder
//! (`v25-build-witness`) CLI command handlers supporting both XMSS (`.tzr5` / `.tzw5`) and
//! Validator companion VRF (`.tzr5v` / `.tzvr5`) pipelines.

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
    append_tzr5_roots, append_tzr5v_roots, fold_and_build_vrf_witnesses, fold_and_build_witnesses,
    fold_vrf_roots_file, open_or_recover_tzr5, open_or_recover_tzr5v, read_tzr5_header,
    read_tzr5v_header, Level10RootsHeader, TZR5_TOTAL_SUBTREES,
};

const SUBCHUNKS_PER_CHUNK: u32 = 4096;
const TOTAL_SUBCHUNKS: u32 = 4096 * 4096;

struct VrfCheckpointState {
    path: PathBuf,
    file: File,
    hdr: Level10RootsHeader,
}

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
        tr,
        CMD_EXPORT_VRF_LEVEL10_ROOTS_V25,
        &ExportVrfLevel10RootsRequestV25 { slot_id, start_subtree: 0, count: 1 },
    )
    .map_err(|e| e.to_string())?
    {
        Ok(_) => Ok(true),
        Err(TaError::PolicyViolation) => Ok(false),
        Err(e) => Err(format!("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 probe failed: {e:?}")),
    }
}

fn backfill_tzr5(
    tr: &dyn TeeTransport,
    args: &V25FinalizeTreeArgs,
    public_param: [u8; 20],
    file: &mut File,
    hdr: &mut Level10RootsHeader,
    win: BackfillWindow,
) -> Result<u32, String> {
    let mut backfilled = 0u32;
    let mut backfill_batches = 0u32;
    if hdr.completed_subtrees >= win.backfill_target {
        return Ok(0);
    }
    if !args.backfill_missing {
        return Err(format!(
            ".tzr5 has {} subtrees but TA is at {} subtrees; re-run with --backfill-missing=true",
            hdr.completed_subtrees, win.ta_completed_subtrees
        ));
    }
    while hdr.completed_subtrees < win.backfill_target {
        if win.promoted_rebuild {
            if let Some(max_b) = args.max_batches {
                if backfill_batches >= max_b {
                    break;
                }
            }
        }
        let start = hdr.completed_subtrees;
        let count =
            (win.backfill_target - start).min(V25_MAX_EXPORT_LEVEL10_ROOTS as u32) as u16;
        let resp: ExportLevel10RootsResponseV25 = invoke_ta_typed(
            tr,
            CMD_EXPORT_LEVEL10_ROOTS_V25,
            &ExportLevel10RootsRequestV25 { slot_id: args.slot_id, start_subtree: start, count },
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
        let added = append_tzr5_roots(file, hdr, &pairs)?;
        backfilled += added as u32;
        backfill_batches += 1;
    }
    Ok(backfilled)
}

fn backfill_tzr5v(
    tr: &dyn TeeTransport,
    args: &V25FinalizeTreeArgs,
    vrf: &mut VrfCheckpointState,
    win: BackfillWindow,
) -> Result<u32, String> {
    let mut backfilled = 0u32;
    let mut backfill_batches = 0u32;
    if vrf.hdr.completed_subtrees >= win.backfill_target {
        return Ok(0);
    }
    if !args.backfill_missing {
        return Err(format!(
            ".tzr5v has {} subtrees but TA is at {} subtrees; re-run with --backfill-missing=true",
            vrf.hdr.completed_subtrees, win.ta_completed_subtrees
        ));
    }
    while vrf.hdr.completed_subtrees < win.backfill_target {
        if win.promoted_rebuild {
            if let Some(max_b) = args.max_batches {
                if backfill_batches >= max_b {
                    break;
                }
            }
        }
        let start = vrf.hdr.completed_subtrees;
        let count =
            (win.backfill_target - start).min(V25_MAX_EXPORT_LEVEL10_ROOTS as u32) as u16;
        let resp: ExportVrfLevel10RootsResponseV25 = invoke_ta_typed(
            tr,
            CMD_EXPORT_VRF_LEVEL10_ROOTS_V25,
            &ExportVrfLevel10RootsRequestV25 {
                slot_id: args.slot_id,
                start_subtree: start,
                count,
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 backfill failed: {e:?}"))?;
        if resp.slot_id != args.slot_id
            || resp.start_subtree != start
            || resp.roots.len() != usize::from(count)
        {
            return Err("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 response mismatch".into());
        }
        let pairs: Vec<(u32, [u8; V25_VRF_ROOT_LEN])> = resp
            .roots
            .into_iter()
            .enumerate()
            .map(|(i, r)| (start + i as u32, r))
            .collect();
        let added = append_tzr5v_roots(&mut vrf.file, &mut vrf.hdr, &pairs)?;
        backfilled += added as u32;
        backfill_batches += 1;
    }
    Ok(backfilled)
}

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

    // Probe Validator (VRF present) vs Builder (PolicyViolation).
    let is_validator_vrf = probe_slot_has_vrf(tr, args.slot_id)?;
    if !is_validator_vrf && args.vrf_roots_file.is_some() {
        return Err(format!(
            "--vrf-roots-file is forbidden for Builder slot {} (no leanVRF tree)",
            args.slot_id
        ));
    }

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

    let mut vrf_state = if is_validator_vrf {
        let vrf_path = args
            .vrf_roots_file
            .clone()
            .unwrap_or_else(|| default_vrf_roots_path(&args.roots_file));
        if vrf_path == args.roots_file {
            return Err("--vrf-roots-file must not be identical to --roots-file".into());
        }
        let (vrf_file, vrf_hdr, _) = open_or_recover_tzr5v(&vrf_path, args.slot_id, public_param)?;
        if vrf_hdr.completed_subtrees > ta_completed_subtrees {
            return Err(format!(
                ".tzr5v '{}' has {} completed_subtrees ahead of TA cursor {} (refusing cursor mismatch)",
                vrf_path.display(),
                vrf_hdr.completed_subtrees,
                ta_completed_subtrees
            ));
        }
        Some(VrfCheckpointState { path: vrf_path, file: vrf_file, hdr: vrf_hdr })
    } else {
        None
    };

    let stop_subchunk = args.end_subchunk.unwrap_or(TOTAL_SUBCHUNKS).min(TOTAL_SUBCHUNKS);
    let backfill_target = if promoted_rebuild {
        (stop_subchunk >> 2).min(TZR5_TOTAL_SUBTREES)
    } else {
        ta_completed_subtrees
    };

    let win = BackfillWindow { ta_completed_subtrees, backfill_target, promoted_rebuild };
    let backfilled = backfill_tzr5(tr, args, public_param, &mut file, &mut hdr, win)?;
    let vrf_backfilled = if let Some(ref mut vrf) = vrf_state {
        backfill_tzr5v(tr, args, vrf, win)?
    } else {
        0
    };

    let mut batches_run = 0u32;
    let mut subchunks_committed = 0u64;
    let mut roots_captured = 0u64;
    let mut vrf_roots_captured = 0u64;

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

        if let Some(ref mut vrf) = vrf_state {
            if resp.vrf_level10_roots.len() != resp.level10_roots.len() {
                return Err(format!(
                    "CMD_FINALIZE_BATCH_V25 vrf_level10_roots count {} != level10_roots count {}",
                    resp.vrf_level10_roots.len(),
                    resp.level10_roots.len()
                ));
            }
            for ((x_idx, _), (v_idx, _)) in
                resp.level10_roots.iter().zip(resp.vrf_level10_roots.iter())
            {
                if x_idx != v_idx {
                    return Err(format!(
                        "CMD_FINALIZE_BATCH_V25 level10_roots index mismatch: xmss={x_idx} != vrf={v_idx}"
                    ));
                }
            }
            let added = append_tzr5_roots(&mut file, &mut hdr, &resp.level10_roots)?;
            let vrf_added =
                append_tzr5v_roots(&mut vrf.file, &mut vrf.hdr, &resp.vrf_level10_roots)?;
            roots_captured += added as u64;
            vrf_roots_captured += vrf_added as u64;
        } else {
            if !resp.vrf_level10_roots.is_empty() {
                return Err(
                    "CMD_FINALIZE_BATCH_V25 unexpectedly returned non-empty vrf_level10_roots for Builder slot"
                        .into(),
                );
            }
            let added = append_tzr5_roots(&mut file, &mut hdr, &resp.level10_roots)?;
            roots_captured += added as u64;
        }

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
    let vrf_summary = vrf_state.map(|v| {
        let VrfCheckpointState { path, file: vrf_file, hdr: vrf_hdr } = v;
        drop(vrf_file);
        (path, vrf_hdr)
    });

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

    let mut vrf_offline_verified = false;
    let mut computed_vrf_root: Option<[u8; V25_VRF_ROOT_LEN]> = None;
    if let Some((ref vrf_path, ref vrf_hdr)) = vrf_summary {
        if finalized && (!promoted_rebuild || vrf_hdr.completed_subtrees == TZR5_TOTAL_SUBTREES) {
            if vrf_hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
                return Err(format!(
                    "ceremony finalized but .tzr5v has {}/{} subtrees",
                    vrf_hdr.completed_subtrees, TZR5_TOTAL_SUBTREES
                ));
            }
            let expected_vrf_root = match promoted_slot {
                Some(slot) => Some(slot.vrf_root.ok_or_else(|| {
                    format!(
                        "promoted Validator slot {} missing vrf_root in CMD_STATUS_V25",
                        args.slot_id
                    )
                })?),
                None => None,
            };
            let folded = fold_vrf_roots_file(vrf_path, expected_vrf_root.as_ref())?;
            computed_vrf_root = Some(folded);
            vrf_offline_verified = true;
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
        (Some(rf), Some(pk_hex)) => Some((rf, pk_hex)),
        (None, None) => None,
        _ => return Err("--roots-file and --xmss-pk must be provided together".into()),
    };
    let vrf_req = match (args.vrf_roots_file.as_deref(), args.vrf_root.as_deref()) {
        (Some(vf), Some(vr_hex)) => Some((vf, vr_hex)),
        (None, None) => None,
        _ => return Err("--vrf-roots-file and --vrf-root must be provided together".into()),
    };
    if xmss_req.is_none() && args.out_dir.is_some() {
        return Err("--out-dir requires --roots-file and --xmss-pk".into());
    }
    if vrf_req.is_none() && args.vrf_out_dir.is_some() {
        return Err("--vrf-out-dir requires --vrf-roots-file and --vrf-root".into());
    }
    if xmss_req.is_none() && vrf_req.is_none() {
        return Err(
            "provide (--roots-file, --xmss-pk) and/or (--vrf-roots-file, --vrf-root)".into(),
        );
    }
    if !args.verify_only {
        if xmss_req.is_some() && args.out_dir.is_none() {
            return Err("--out-dir is required with --roots-file unless --verify-only is set".into());
        }
        if vrf_req.is_some() && args.vrf_out_dir.is_none() {
            return Err(
                "--vrf-out-dir is required with --vrf-roots-file unless --verify-only is set".into(),
            );
        }
    }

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

    if let (Some((rf, _)), Some((vf, _))) = (xmss_req, vrf_req) {
        let x_hdr = read_tzr5_header(rf)?;
        let v_hdr = read_tzr5v_header(vf)?;
        if x_hdr.slot_id != v_hdr.slot_id {
            return Err(format!(
                ".tzr5 slot_id {} != .tzr5v slot_id {}",
                x_hdr.slot_id, v_hdr.slot_id
            ));
        }
        if !bool::from(x_hdr.public_param.ct_eq(&v_hdr.public_param)) {
            return Err(".tzr5 public_param does not match .tzr5v public_param".into());
        }
    }

    let xmss_res = if let Some((rf, pk_hex)) = xmss_req {
        let pk_arr = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(pk_hex, "xmss-pk")?;
        let pk = LeanXmssV25PublicKey::from_bytes(pk_arr);
        Some(fold_and_build_witnesses(
            rf,
            &pk,
            args.out_dir.as_deref(),
            range,
            args.verify_only,
        )?)
    } else {
        None
    };

    let vrf_res = if let Some((vf, vr_hex)) = vrf_req {
        let vrf_root = parse_hex_fixed::<V25_VRF_ROOT_LEN>(vr_hex, "vrf-root")?;
        Some(fold_and_build_vrf_witnesses(
            vf,
            &vrf_root,
            args.vrf_out_dir.as_deref(),
            range,
            args.verify_only,
        )?)
    } else {
        None
    };

    match (xmss_res, vrf_res) {
        (Some(x), None) => Ok(x),
        (None, Some(v)) => Ok(v),
        (Some(x), Some(v)) => Ok(json!({
            "verified": true,
            "xmss": x,
            "vrf": v,
        })),
        (None, None) => unreachable!("checked above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use crate::v25_witness_builder::{TZR5_HEADER_LEN, TZR5_MAGIC};

    fn empty_build_args() -> V25BuildWitnessArgs {
        V25BuildWitnessArgs {
            roots_file: None,
            xmss_pk: None,
            out_dir: None,
            vrf_roots_file: None,
            vrf_root: None,
            vrf_out_dir: None,
            start_subtree: 0,
            count: Some(1),
            leaf_start: None,
            leaf_end: None,
            verify_only: false,
        }
    }

    #[test]
    fn build_witness_pair_and_dual_header_validation_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let x_path = tmp.path().join("slot0.tzr5");
        let v_path = tmp.path().join("slot0.tzr5.vrf");
        let out_x = tmp.path().join("out_x");
        let out_v = tmp.path().join("out_v");
        let hex40 = encode_hex_0x(&[0x11u8; 40]);

        // Neither group provided.
        assert!(run_v25_build_witness(&empty_build_args()).is_err());

        // Unpaired XMSS flags.
        let mut a = empty_build_args();
        a.roots_file = Some(x_path.clone());
        assert!(run_v25_build_witness(&a).unwrap_err().contains("--xmss-pk"));

        let mut a = empty_build_args();
        a.xmss_pk = Some(hex40.clone());
        assert!(run_v25_build_witness(&a).unwrap_err().contains("--roots-file"));

        // Unpaired VRF flags.
        let mut a = empty_build_args();
        a.vrf_roots_file = Some(v_path.clone());
        assert!(run_v25_build_witness(&a).unwrap_err().contains("--vrf-root"));

        let mut a = empty_build_args();
        a.vrf_root = Some(hex40.clone());
        assert!(run_v25_build_witness(&a).unwrap_err().contains("--vrf-roots-file"));

        // Missing out dirs when !verify_only.
        let mut a = empty_build_args();
        a.roots_file = Some(x_path.clone());
        a.xmss_pk = Some(hex40.clone());
        assert!(run_v25_build_witness(&a).unwrap_err().contains("--out-dir"));

        let mut a = empty_build_args();
        a.vrf_roots_file = Some(v_path.clone());
        a.vrf_root = Some(hex40.clone());
        assert!(run_v25_build_witness(&a).unwrap_err().contains("--vrf-out-dir"));

        // Dual-file cross-header slot_id & public_param mismatch fail closed before folding.
        let hdr_x = Level10RootsHeader {
            slot_id: 0,
            public_param: [0xAA; 20],
            completed_subtrees: 0,
        };
        let hdr_v_bad_slot = Level10RootsHeader {
            slot_id: 1,
            public_param: [0xAA; 20],
            completed_subtrees: 0,
        };
        fs::write(&x_path, hdr_x.encode()).unwrap();
        fs::write(&v_path, hdr_v_bad_slot.encode_vrf()).unwrap();
        let mut dual = empty_build_args();
        dual.roots_file = Some(x_path.clone());
        dual.xmss_pk = Some(hex40.clone());
        dual.out_dir = Some(out_x);
        dual.vrf_roots_file = Some(v_path.clone());
        dual.vrf_root = Some(hex40);
        dual.vrf_out_dir = Some(out_v);
        dual.verify_only = true;
        assert!(run_v25_build_witness(&dual).unwrap_err().contains("slot_id"));

        let hdr_v_bad_pp = Level10RootsHeader {
            slot_id: 0,
            public_param: [0xBB; 20],
            completed_subtrees: 0,
        };
        fs::write(&v_path, hdr_v_bad_pp.encode_vrf()).unwrap();
        assert!(run_v25_build_witness(&dual).unwrap_err().contains("public_param"));
        assert_eq!(TZR5_MAGIC, *b"TZR5");
        assert_eq!(TZR5_HEADER_LEN, 64);
    }

    #[cfg(feature = "v25-dev-unlocked")]
    #[test]
    fn finalize_tree_validator_companion_tzr5v_and_builder_fail_closed() {
        use clap::Parser;
        use tz_signer_core::ledger::storage::test_harness::{
            DeterministicTestRng, MemoryStorage, TestMonotonicClock,
        };
        use tz_signer_core::SignerEngine;
        use tz_signer_http::transport::InProcessTransport;

        use crate::cli::Cli;
        use crate::commands::execute;
        use crate::v25_admin_signer::generate_v25_admin_keyfile;

        const GVR: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
        const FEE: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        fn run_cli(tr: &dyn TeeTransport, args: &[&str]) -> Result<Value, String> {
            let mut argv = vec!["tz-admin-cli"];
            argv.extend_from_slice(args);
            execute(Cli::try_parse_from(&argv).unwrap().command, Some(tr))
        }

        let tmp = tempfile::tempdir().unwrap();
        let make_board = |name: &str, seed: [u8; 32]| {
            let kpath = tmp.path().join(name);
            let kinfo = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
            let kspec = kinfo["admin_key_spec"].as_str().unwrap().to_string();
            let signer = format!("0:file:{}", kpath.display());
            let eng = SignerEngine::open(
                MemoryStorage::new(),
                DeterministicTestRng::new(seed),
                TestMonotonicClock::new(100_000),
            )
            .unwrap();
            let tr = InProcessTransport::new(eng);
            run_cli(&tr, &[
                "v25-init", "--gvr", GVR, "--v25-admin-key", &kspec,
                "--fee-recipient", FEE, "--signer", &signer, "--tee",
            ]).unwrap();
            (tr, signer)
        };

        // 1. Validator b=32 slot: auto-creates <roots_file>.vrf & supports independent backfill.
        let (tr_v, signer_v) = make_board("adm_v.json", [0x71; 32]);
        run_cli(&tr_v, &[
            "v25-generate", "--slot-id", "0", "--log-lifetime", "32",
            "--role", "validator", "--signer", &signer_v, "--tee",
        ]).unwrap();
        let x_path = tmp.path().join("val0.tzr5");
        let v_path = default_vrf_roots_path(&x_path);
        let x_s = x_path.to_string_lossy().to_string();
        let res1 = run_cli(&tr_v, &[
            "v25-finalize-tree", "--slot-id", "0", "--roots-file", &x_s,
            "--batch-size", "4", "--max-batches", "1", "--tee",
        ]).unwrap();
        assert_eq!(res1["completed_subtrees"], 1);
        assert_eq!(res1["vrf_completed_subtrees"], 1);
        assert_eq!(res1["vrf_roots_captured"], 1);
        assert_eq!(res1["vrf_roots_file"], v_path.display().to_string());
        assert!(v_path.exists());
        let v_bytes_orig = fs::read(&v_path).unwrap();
        let v_hdr = read_tzr5v_header(&v_path).unwrap();
        assert_eq!(v_hdr.completed_subtrees, 1);

        // Truncate ONLY .tzr5v back to 0 while .tzr5 remains at 1 -> independent VRF backfill!
        let reset_v_hdr = Level10RootsHeader { completed_subtrees: 0, ..v_hdr };
        fs::write(&v_path, reset_v_hdr.encode_vrf()).unwrap();
        let res2 = run_cli(&tr_v, &[
            "v25-finalize-tree", "--slot-id", "0", "--roots-file", &x_s,
            "--batch-size", "4", "--max-batches", "1", "--tee",
        ]).unwrap();
        assert_eq!(res2["backfilled_subtrees"], 0);
        assert_eq!(res2["vrf_backfilled_subtrees"], 1);
        assert_eq!(res2["completed_subtrees"], 2);
        assert_eq!(res2["vrf_completed_subtrees"], 2);
        let v_bytes_after = fs::read(&v_path).unwrap();
        assert_eq!(
            &v_bytes_after[TZR5_HEADER_LEN..TZR5_HEADER_LEN + V25_VRF_ROOT_LEN],
            &v_bytes_orig[TZR5_HEADER_LEN..TZR5_HEADER_LEN + V25_VRF_ROOT_LEN]
        );

        // 2. Builder b=32 slot: does NOT create .tzr5v and rejects explicit --vrf-roots-file.
        let (tr_b, signer_b) = make_board("adm_b.json", [0x72; 32]);
        run_cli(&tr_b, &[
            "v25-generate", "--slot-id", "0", "--log-lifetime", "32",
            "--role", "builder", "--signer", &signer_b, "--tee",
        ]).unwrap();
        let bx_path = tmp.path().join("bld0.tzr5");
        let bv_path = default_vrf_roots_path(&bx_path);
        let bx_s = bx_path.to_string_lossy().to_string();
        let bv_s = bv_path.to_string_lossy().to_string();

        let err_b = run_cli(&tr_b, &[
            "v25-finalize-tree", "--slot-id", "0", "--roots-file", &bx_s,
            "--vrf-roots-file", &bv_s, "--batch-size", "4", "--max-batches", "1", "--tee",
        ]).unwrap_err();
        assert!(err_b.contains("forbidden for Builder"), "unexpected err: {err_b}");
        assert!(!bv_path.exists());

        let ok_b = run_cli(&tr_b, &[
            "v25-finalize-tree", "--slot-id", "0", "--roots-file", &bx_s,
            "--batch-size", "4", "--max-batches", "1", "--tee",
        ]).unwrap();
        assert_eq!(ok_b["completed_subtrees"], 1);
        assert!(ok_b["vrf_roots_file"].is_null());
        assert!(ok_b["vrf_completed_subtrees"].is_null());
        assert_eq!(ok_b["vrf_roots_captured"], 0);
        assert!(!bv_path.exists());
    }
}
