//! Experimental V5 (`0x0009..=0x0017`) pre-commit `p1_out` capacity validation and Secure World
//! UART1 public event attestation.
//!
//! Zero `unsafe`; NEVER logs private keys, seeds, or secrets.

#[cfg(feature = "v25-dev-unlocked")]
use crate::attest::{hex_encode, hex_str};
#[cfg(feature = "v25-dev-unlocked")]
use optee_utee::trace_println;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_core::v5_engine::{
    V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES, V25_UART_LOG_MAX_BOARD_BYTES,
};
use tz_signer_core::v5_engine::{is_v25_cmd, min_output_capacity_v25 as core_min_output_capacity_v25};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_ext::{Eip8559ExportResponseV25, Eip8559ImportResponseV25};
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::pq_v25_handover::Eip8559BoardFreezeResponseV25;
#[cfg(feature = "v25-dev-unlocked")]
use tz_signer_wire::{
    decode_frame, AdminResponseV25, FinalizeBatchResponseV25, FinalizeTreeResponseV25,
    InitResponseV25, TaResult, CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25,
    CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25, CMD_GENERATE_VALIDATOR_V25,
    CMD_GET_FROZEN_BUNDLE_V25, CMD_INIT_V25,
};

#[cfg(feature = "v25-dev-unlocked")]
fn log_slot(op: &str, slot_id: u8) {
    trace_println!("[tz-signer-ta] AdminV25 {} OK slot={}", op, slot_id);
}

#[cfg(feature = "v25-dev-unlocked")]
fn log_pop(op: &str, slot_id: u8, pop_leaf: u32) {
    trace_println!("[tz-signer-ta] AdminV25 {} OK slot={} pop_leaf={}", op, slot_id, pop_leaf);
}

#[cfg(feature = "v25-dev-unlocked")]
fn log_export(tag: &str, r: &Eip8559ExportResponseV25) {
    trace_println!(
        "[tz-signer-ta] {} OK slot={} frozen={} intervals={}",
        tag, r.slot_id, r.frozen, r.closed_intervals.len()
    );
}

#[cfg(feature = "v25-dev-unlocked")]
fn log_board_freeze(tag: &str, r: &Eip8559BoardFreezeResponseV25) {
    trace_println!(
        "[tz-signer-ta] {} OK schema={} slots={} anchor_gen={}",
        tag, r.attest_schema_version, r.slots.len(), r.source_anchor_gen
    );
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
    core_min_output_capacity_v25(cmd_id, input_frame, slot_count)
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
                if let Ok(TaResult::Ok(r)) = decode_frame::<TaResult<InitResponseV25>>(output_framed) {
                    let (id, h) = (hex_encode::<32, 64>(&r.init_id), hex_encode::<32, 64>(&r.admin_set_hash));
                    if let Some(dev_pk) = r.device_attest_pk {
                        let d = hex_encode::<32, 64>(&dev_pk);
                        trace_println!(
                            "[tz-signer-ta] CMD_INIT_V25 OK stage={:?} boot_state={:?} init_id=0x{} admin_set_hash=0x{} device_attest_pk=0x{}",
                            r.completed_stage, r.boot_state, hex_str(&id), hex_str(&h), hex_str(&d)
                        );
                    } else {
                        trace_println!(
                            "[tz-signer-ta] CMD_INIT_V25 OK stage={:?} boot_state={:?} init_id=0x{} admin_set_hash=0x{}",
                            r.completed_stage, r.boot_state, hex_str(&id), hex_str(&h)
                        );
                    }
                }
            }
            CMD_ADMIN_V25 | CMD_GENERATE_VALIDATOR_V25
                if output_framed.len() <= V25_UART_LOG_MAX_BOARD_BYTES =>
            {
                if let Ok(TaResult::Ok(resp)) = decode_frame::<TaResult<AdminResponseV25>>(output_framed) {
                    match resp {
                        AdminResponseV25::PolicyRotated => trace_println!("[tz-signer-ta] AdminV25 PolicyRotated OK"),
                        AdminResponseV25::ValidatorGenerated(i) => trace_println!(
                            "[tz-signer-ta] AdminV25 ValidatorGenerated OK slot={} xmss_root_finalized={}",
                            i.slot_id.0, i.xmss_root_finalized
                        ),
                        AdminResponseV25::CeremonyInitialized { slot_id } => log_slot("CeremonyInitialized", slot_id),
                        AdminResponseV25::ValidatorDisabled { slot_id } => log_slot("ValidatorDisabled", slot_id),
                        AdminResponseV25::DpaLockoutReset { slot_id } => log_slot("DpaLockoutReset", slot_id),
                        AdminResponseV25::ValidatorRegistered { slot_id, pop_leaf } => log_pop("ValidatorRegistered", slot_id, pop_leaf),
                        AdminResponseV25::Eip8483PopSigned { slot_id, pop_leaf, .. } => log_pop("Eip8483PopSigned", slot_id, pop_leaf),
                        AdminResponseV25::Eip8559Exported(r) => log_export("AdminV25 Eip8559Exported", &r),
                        AdminResponseV25::Eip8559Imported(r) => trace_println!(
                            "[tz-signer-ta] AdminV25 Eip8559Imported OK slot={} intervals={} manifest_gen={} unlocked={} verified_tombstone={}",
                            r.slot_id, r.merged_interval_count, r.manifest_gen,
                            r.unlocked_handover_lock, r.verified_tombstone
                        ),
                        AdminResponseV25::EmergencyRecovered {
                            slot_id, skipped_leaf_count, merged_interval_count, new_lease, manifest_gen,
                        } => trace_println!(
                            "[tz-signer-ta] AdminV25 EmergencyRecovered OK slot={} skipped_leaves={} intervals={} lease={}..={} manifest_gen={}",
                            slot_id, skipped_leaf_count, merged_interval_count,
                            new_lease.min_epoch, new_lease.max_epoch, manifest_gen
                        ),
                        AdminResponseV25::Eip8559BoardFrozen(r) => log_board_freeze("AdminV25 Eip8559BoardFrozen", &r),
                    }
                }
            }
            CMD_GET_FROZEN_BUNDLE_V25 if output_framed.len() <= V25_UART_LOG_MAX_BOARD_BYTES => {
                if let Ok(TaResult::Ok(r)) = decode_frame::<TaResult<Eip8559BoardFreezeResponseV25>>(output_framed) {
                    log_board_freeze("CMD_GET_FROZEN_BUNDLE_V25", &r);
                }
            }
            CMD_EIP8559_EXPORT_V25 if output_framed.len() <= 2048 => {
                if let Ok(TaResult::Ok(r)) = decode_frame::<TaResult<Eip8559ExportResponseV25>>(output_framed) {
                    log_export("CMD_EIP8559_EXPORT_V25", &r);
                }
            }
            CMD_EIP8559_IMPORT_V25 if output_framed.len() <= 512 => {
                if let Ok(TaResult::Ok(r)) = decode_frame::<TaResult<Eip8559ImportResponseV25>>(output_framed) {
                    trace_println!(
                        "[tz-signer-ta] CMD_EIP8559_IMPORT_V25 OK slot={} intervals={} manifest_gen={}",
                        r.slot_id, r.merged_interval_count, r.manifest_gen
                    );
                }
            }
            CMD_FINALIZE_TREE_V25 if output_framed.len() <= 512 => {
                if let Ok(TaResult::Ok(resp)) = decode_frame::<TaResult<FinalizeTreeResponseV25>>(output_framed) {
                    match resp {
                        FinalizeTreeResponseV25::ChunkCommitted { next_chunk, next_subchunk, finalized, .. } => {
                            trace_println!(
                                "[tz-signer-ta] FinalizeTreeV25 ChunkCommitted next_chunk={} next_subchunk={} finalized={}",
                                next_chunk, next_subchunk, finalized
                            );
                        }
                        FinalizeTreeResponseV25::TopFinalized { xmss_pk, .. } => {
                            if let Ok(arr) = <&[u8; 40]>::try_from(xmss_pk.as_bytes()) {
                                let buf = hex_encode::<40, 80>(arr);
                                trace_println!("[tz-signer-ta] FinalizeTreeV25 TopFinalized OK xmss_pk=0x{}", hex_str(&buf));
                            }
                        }
                        FinalizeTreeResponseV25::BottomSigned { .. } => {}
                    }
                }
            }
            CMD_FINALIZE_BATCH_V25 => {
                if output_framed.len() <= V25_FINALIZE_BATCH_MAX_OUTPUT_BYTES {
                    if let Ok(TaResult::Ok(r)) = decode_frame::<TaResult<FinalizeBatchResponseV25>>(output_framed) {
                        let pk_buf = r.finalized
                            .then_some(r.xmss_pk.as_ref()).flatten()
                            .and_then(|pk| <&[u8; 40]>::try_from(pk.as_bytes()).ok())
                            .map(hex_encode::<40, 80>);
                        if let Some(ref buf) = pk_buf {
                            trace_println!(
                                "[tz-signer-ta] FinalizeBatchV25 committed={} next_chunk={} next_subchunk={} finalized={} vrf_roots={} xmss_pk=0x{} err={:?}",
                                r.committed, r.next_chunk, r.next_subchunk, r.finalized,
                                r.vrf_level10_roots.len(), hex_str(buf), r.error
                            );
                        } else {
                            trace_println!(
                                "[tz-signer-ta] FinalizeBatchV25 committed={} next_chunk={} next_subchunk={} finalized={} vrf_roots={} err={:?}",
                                r.committed, r.next_chunk, r.next_subchunk, r.finalized,
                                r.vrf_level10_roots.len(), r.error
                            );
                        }
                    }
                } else {
                    trace_println!(
                        "[tz-signer-ta] FinalizeBatchV25 WARN output_len={} exceeds UART log cap",
                        output_framed.len()
                    );
                }
            }
            _ => {}
        }
        true
    }
}
