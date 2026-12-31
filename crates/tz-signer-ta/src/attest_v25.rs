//! Experimental V5 (`0x0009..=0x0017`) pre-commit `p1_out` capacity validation and Secure World
//! UART1 public event attestation.
//!
//! Zero `unsafe`; NEVER logs private keys, seeds, or secrets.

#[cfg(feature = "v25-dev-unlocked")]
use optee_utee::trace_println;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_ext::{Eip8559ExportResponseV25, Eip8559ImportResponseV25};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_handover::Eip8559BoardFreezeResponseV25;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::{
    decode_frame, AdminCommandEnvelopeV25, AdminResponseV25, FinalizeBatchResponseV25,
    FinalizeTreeResponseV25, InitResponseV25, SignBatchRequestV25, TaResult, CMD_ADMIN_V25,
    CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_EXPORT_LEVEL10_ROOTS_V25,
    CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25, CMD_GENERATE_VALIDATOR_V25,
    CMD_GET_FROZEN_BUNDLE_V25, CMD_GET_PUBKEYS_V25, CMD_REVEAL_VRF_V25, CMD_SIGN_BATCH_V25,
    CMD_SIGN_V25, CMD_STATUS_V25, MAX_WIRE_MESSAGE_SIZE,
};
use tz_signer_wire::{CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_INIT_V25};

const fn is_v25_cmd(cmd_id: u32) -> bool {
    matches!(cmd_id, CMD_INIT_V25..=CMD_EXPORT_VRF_LEVEL10_ROOTS_V25)
}

#[cfg(feature = "v25-dev-unlocked")]
fn hex40(bytes: &[u8]) -> Option<[u8; 80]> {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    if bytes.len() != 40 {
        return None;
    }
    let mut out = [0u8; 80];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = LUT[(b >> 4) as usize];
        out[i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    Some(out)
}

#[cfg(feature = "v25-dev-unlocked")]
fn hex32(bytes: &[u8; 32]) -> [u8; 64] {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = LUT[(b >> 4) as usize];
        out[i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    out
}

/// Returns `Some(required_bytes)` for all 15 `CMD_*_V25` commands (`0x0009..=0x0017`) so
/// undersized `p1_out` buffers are rejected BEFORE any mutating command touches RPMB state or
/// burns one-time XMSS leaves.
///
/// In `experimental-suites` locked builds (without `v25-dev-unlocked`), every V5 command fails
/// closed at the front gate with `TaError::InvalidScheme` (~4 B), so `Some(64)` avoids masking
/// `InvalidScheme` behind `ShortBuffer`.
pub fn min_output_capacity_v25(
    cmd_id: u32,
    input_frame: &[u8],
    slot_count: usize,
) -> Option<usize> {
    if !is_v25_cmd(cmd_id) {
        return None;
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    {
        let _ = (input_frame, slot_count);
        Some(64)
    }

    #[cfg(feature = "v25-dev-unlocked")]
    {
        Some(match cmd_id {
            CMD_INIT_V25 | CMD_EIP8559_IMPORT_V25 => 256,
            CMD_ADMIN_V25 => match decode_frame::<AdminCommandEnvelopeV25>(input_frame) {
                Ok(env) => match env.raw_action.first().copied() {
                    // 6: SignEip8483Pop (~2.4 KiB pq_data + pop_message + 2,264 B sig)
                    Some(6) => 3072,
                    // 7: Eip8559Export (~560 B with 16 intervals + 48 B receipt + 64 B DeviceAttest sig)
                    Some(7) => 1536,
                    // 1: GenerateValidator | 2: PromoteProductionCeremony | 9: ImportValidator
                    Some(1 | 2 | 9) => 512,
                    // 11: Eip8559FreezeBoard (whole-board multi-slot #13059 frozen bundle)
                    Some(11) => 512usize
                        .saturating_add(slot_count.saturating_mul(640))
                        .clamp(1536, MAX_WIRE_MESSAGE_SIZE),
                    // 10: EmergencySkipAheadRecover & other compact responses (0, 3, 4, 5, 8)
                    Some(_) => 256,
                    None => 64,
                },
                Err(_) => 64,
            },
            CMD_GENERATE_VALIDATOR_V25 | CMD_FINALIZE_TREE_V25 | CMD_EXPORT_LEVEL10_ROOTS_V25 => 512,
            CMD_FINALIZE_BATCH_V25 | CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => 1024,
            CMD_EIP8559_EXPORT_V25 | CMD_REVEAL_VRF_V25 => 1536,
            CMD_GET_FROZEN_BUNDLE_V25 => 512usize
                .saturating_add(slot_count.saturating_mul(640))
                .clamp(1536, MAX_WIRE_MESSAGE_SIZE),
            CMD_SIGN_V25 => 2560,
            CMD_STATUS_V25 => 640usize
                .saturating_add(slot_count.saturating_mul(128))
                .clamp(640, MAX_WIRE_MESSAGE_SIZE),
            CMD_GET_PUBKEYS_V25 => 64usize
                .saturating_add(slot_count.saturating_mul(128))
                .clamp(256, MAX_WIRE_MESSAGE_SIZE),
            CMD_SIGN_BATCH_V25 => match decode_frame::<SignBatchRequestV25>(input_frame) {
                Ok(req) => 64usize
                    .saturating_add(req.items.len().saturating_mul(2400))
                    .clamp(256, MAX_WIRE_MESSAGE_SIZE),
                Err(_) => 64,
            },
            _ => 64,
        })
    }
}

/// Out-of-band Secure World UART1 public attestation for V5 governance, init, handover, and
/// ceremony commands. Returns `true` if `cmd_id` belongs to the V5 command range.
pub fn log_public_attestation_v25(
    cmd_id: u32,
    _input_framed: &[u8],
    output_framed: &[u8],
) -> bool {
    if !is_v25_cmd(cmd_id) {
        return false;
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    {
        let _ = output_framed;
        true
    }

    #[cfg(feature = "v25-dev-unlocked")]
    {
        match cmd_id {
            CMD_INIT_V25 => {
                if let Ok(TaResult::Ok(resp)) =
                    decode_frame::<TaResult<InitResponseV25>>(output_framed)
                {
                    let init_hex = hex32(&resp.init_id);
                    let hash_hex = hex32(&resp.admin_set_hash);
                    if let (Ok(id_s), Ok(h_s)) = (
                        core::str::from_utf8(&init_hex),
                        core::str::from_utf8(&hash_hex),
                    ) {
                        if let Some(dev_pk) = resp.device_attest_pk {
                            let dev_hex = hex32(&dev_pk);
                            if let Ok(d_s) = core::str::from_utf8(&dev_hex) {
                                trace_println!(
                                    "[tz-signer-ta] CMD_INIT_V25 OK stage={:?} boot_state={:?} init_id=0x{} admin_set_hash=0x{} device_attest_pk=0x{}",
                                    resp.completed_stage,
                                    resp.boot_state,
                                    id_s,
                                    h_s,
                                    d_s
                                );
                            }
                        } else {
                            trace_println!(
                                "[tz-signer-ta] CMD_INIT_V25 OK stage={:?} boot_state={:?} init_id=0x{} admin_set_hash=0x{}",
                                resp.completed_stage,
                                resp.boot_state,
                                id_s,
                                h_s
                            );
                        }
                    }
                }
            }
            CMD_ADMIN_V25 | CMD_GENERATE_VALIDATOR_V25 if output_framed.len() <= 32768 => {
                if let Ok(TaResult::Ok(resp)) =
                    decode_frame::<TaResult<AdminResponseV25>>(output_framed)
                {
                    match resp {
                        AdminResponseV25::PolicyRotated => {
                            trace_println!("[tz-signer-ta] AdminV25 PolicyRotated OK");
                        }
                        AdminResponseV25::ValidatorGenerated(info) => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 ValidatorGenerated OK slot={} xmss_root_finalized={}",
                                info.slot_id.0,
                                info.xmss_root_finalized
                            );
                        }
                        AdminResponseV25::CeremonyInitialized { slot_id } => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 CeremonyInitialized OK slot={}",
                                slot_id
                            );
                        }
                        AdminResponseV25::ValidatorRegistered { slot_id, pop_leaf } => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 ValidatorRegistered OK slot={} pop_leaf={}",
                                slot_id,
                                pop_leaf
                            );
                        }
                        AdminResponseV25::ValidatorDisabled { slot_id } => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 ValidatorDisabled OK slot={}",
                                slot_id
                            );
                        }
                        AdminResponseV25::DpaLockoutReset { slot_id } => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 DpaLockoutReset OK slot={}",
                                slot_id
                            );
                        }
                        AdminResponseV25::Eip8483PopSigned {
                            slot_id,
                            pop_leaf,
                            ..
                        } => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 Eip8483PopSigned OK slot={} pop_leaf={}",
                                slot_id,
                                pop_leaf
                            );
                        }
                        AdminResponseV25::Eip8559Exported(r) => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 Eip8559Exported OK slot={} frozen={} intervals={}",
                                r.slot_id,
                                r.frozen,
                                r.closed_intervals.len()
                            );
                        }
                        AdminResponseV25::Eip8559Imported(r) => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 Eip8559Imported OK slot={} intervals={} manifest_gen={} unlocked={} verified_tombstone={}",
                                r.slot_id,
                                r.merged_interval_count,
                                r.manifest_gen,
                                r.unlocked_handover_lock,
                                r.verified_tombstone
                            );
                        }
                        AdminResponseV25::EmergencyRecovered {
                            slot_id,
                            skipped_leaf_count,
                            merged_interval_count,
                            new_lease,
                            manifest_gen,
                        } => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 EmergencyRecovered OK slot={} skipped_leaves={} intervals={} lease={}..={} manifest_gen={}",
                                slot_id,
                                skipped_leaf_count,
                                merged_interval_count,
                                new_lease.min_epoch,
                                new_lease.max_epoch,
                                manifest_gen
                            );
                        }
                        AdminResponseV25::Eip8559BoardFrozen(r) => {
                            trace_println!(
                                "[tz-signer-ta] AdminV25 Eip8559BoardFrozen OK schema={} slots={} anchor_gen={}",
                                r.attest_schema_version,
                                r.slots.len(),
                                r.source_anchor_gen
                            );
                        }
                    }
                }
            }
            CMD_GET_FROZEN_BUNDLE_V25 if output_framed.len() <= 32768 => {
                if let Ok(TaResult::Ok(r)) =
                    decode_frame::<TaResult<Eip8559BoardFreezeResponseV25>>(output_framed)
                {
                    trace_println!(
                        "[tz-signer-ta] CMD_GET_FROZEN_BUNDLE_V25 OK schema={} slots={} anchor_gen={}",
                        r.attest_schema_version,
                        r.slots.len(),
                        r.source_anchor_gen
                    );
                }
            }
            CMD_EIP8559_EXPORT_V25 if output_framed.len() <= 2048 => {
                if let Ok(TaResult::Ok(r)) =
                    decode_frame::<TaResult<Eip8559ExportResponseV25>>(output_framed)
                {
                    trace_println!(
                        "[tz-signer-ta] CMD_EIP8559_EXPORT_V25 OK slot={} frozen={} intervals={}",
                        r.slot_id,
                        r.frozen,
                        r.closed_intervals.len()
                    );
                }
            }
            CMD_EIP8559_IMPORT_V25 if output_framed.len() <= 512 => {
                if let Ok(TaResult::Ok(r)) =
                    decode_frame::<TaResult<Eip8559ImportResponseV25>>(output_framed)
                {
                    trace_println!(
                        "[tz-signer-ta] CMD_EIP8559_IMPORT_V25 OK slot={} intervals={} manifest_gen={}",
                        r.slot_id,
                        r.merged_interval_count,
                        r.manifest_gen
                    );
                }
            }
            CMD_FINALIZE_TREE_V25 if output_framed.len() <= 512 => {
                if let Ok(TaResult::Ok(resp)) =
                    decode_frame::<TaResult<FinalizeTreeResponseV25>>(output_framed)
                {
                    match resp {
                        FinalizeTreeResponseV25::ChunkCommitted {
                            next_chunk,
                            next_subchunk,
                            finalized,
                            ..
                        } => {
                            trace_println!(
                                "[tz-signer-ta] FinalizeTreeV25 ChunkCommitted next_chunk={} next_subchunk={} finalized={}",
                                next_chunk,
                                next_subchunk,
                                finalized
                            );
                        }
                        FinalizeTreeResponseV25::TopFinalized { xmss_pk, .. } => {
                            if let Some(buf) = hex40(xmss_pk.as_bytes()) {
                                if let Ok(hex) = core::str::from_utf8(&buf) {
                                    trace_println!(
                                        "[tz-signer-ta] FinalizeTreeV25 TopFinalized OK xmss_pk=0x{}",
                                        hex
                                    );
                                }
                            }
                        }
                        FinalizeTreeResponseV25::BottomSigned { .. } => {}
                    }
                }
            }
            CMD_FINALIZE_BATCH_V25 if output_framed.len() <= 1024 => {
                if let Ok(TaResult::Ok(resp)) =
                    decode_frame::<TaResult<FinalizeBatchResponseV25>>(output_framed)
                {
                    if resp.finalized {
                        if let Some(buf) = resp
                            .xmss_pk
                            .as_ref()
                            .and_then(|pk| hex40(pk.as_bytes()))
                        {
                            if let Ok(hex) = core::str::from_utf8(&buf) {
                                trace_println!(
                                    "[tz-signer-ta] FinalizeBatchV25 committed={} next_chunk={} next_subchunk={} finalized={} xmss_pk=0x{} err={:?}",
                                    resp.committed,
                                    resp.next_chunk,
                                    resp.next_subchunk,
                                    resp.finalized,
                                    hex,
                                    resp.error
                                );
                                return true;
                            }
                        }
                    }
                    trace_println!(
                        "[tz-signer-ta] FinalizeBatchV25 committed={} next_chunk={} next_subchunk={} finalized={} err={:?}",
                        resp.committed,
                        resp.next_chunk,
                        resp.next_subchunk,
                        resp.finalized,
                        resp.error
                    );
                }
            }
            _ => {}
        }
        true
    }
}
