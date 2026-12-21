//! Pre-commit `p1_out` capacity validation (M11) and Secure World UART1 public event attestation.
//!
//! NEVER logs private keys, seeds, `pq_psk`, or VRF secrets.

use optee_utee::trace_println;
use tz_signer_wire::{
    decode_frame, AdminCommandEnvelope, AdminResponse, FinalizeTreeKind, FinalizeTreeRequest,
    FinalizeTreeResponse, InitRequest, InitResponse, SignBatchItem, SignBatchRequest, TaResult,
    CMD_ADMIN, CMD_FINALIZE_TREE, CMD_INIT, CMD_SIGN_BATCH, MAX_WIRE_MESSAGE_SIZE,
};

fn hex32(bytes: &[u8; 32]) -> [u8; 64] {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = LUT[(b >> 4) as usize];
        out[i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    out
}

/// Peeks a postcard unsigned varint (`<= 64`) from a byte slice without full deserialization.
fn peek_small_varint(bytes: &[u8]) -> usize {
    let mut acc: usize = 0;
    let mut shift: u32 = 0;
    for &b in bytes.iter().take(4) {
        acc |= usize::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return acc;
        }
        shift += 7;
    }
    0
}

/// Computes the conservative minimum `p1_out` buffer capacity required BEFORE any mutating
/// command is allowed to touch RPMB state (prevents burning one-time XMSS leaves, EIP-8483 PoP
/// leaf 0, watermarks, or `admin_nonce` when the caller passed an undersized output buffer).
///
/// For `CMD_ADMIN`, inspects ONLY the 1-byte `AdminAction` discriminant in `env.raw_action`
/// (preserving the invariant of zero unauthenticated `AdminAction` deserialization).
pub fn min_output_capacity(cmd_id: u32, input_frame: &[u8], slot_count: usize) -> usize {
    #[cfg(feature = "experimental-suites")]
    if let Some(cap) = crate::attest_v25::min_output_capacity_v25(cmd_id, input_frame, slot_count) {
        return cap;
    }
    match cmd_id {
        CMD_INIT => 256,
        CMD_FINALIZE_TREE => match decode_frame::<FinalizeTreeRequest>(input_frame) {
            Ok(req) => match req.kind {
                FinalizeTreeKind::Bottom { .. } => 2048,
                FinalizeTreeKind::Top { .. } | FinalizeTreeKind::Vrf { .. } => 256,
            },
            Err(_) => 64,
        },
        CMD_SIGN_BATCH => match decode_frame::<SignBatchRequest>(input_frame) {
            Ok(req) => {
                let mut needed: usize = 64;
                for item in &req.items {
                    let per_item = match item {
                        SignBatchItem::Bls { .. } => 256,
                        SignBatchItem::Xmss(_) => 2560,
                        SignBatchItem::Vrf { .. } => 128,
                    };
                    needed = needed.saturating_add(per_item);
                }
                needed.clamp(256, MAX_WIRE_MESSAGE_SIZE)
            }
            Err(_) => 64,
        },
        CMD_ADMIN => match decode_frame::<AdminCommandEnvelope>(input_frame) {
            Ok(env) => match env.raw_action.first().copied() {
                // 0: GenerateKey -> KeyGenerated(ValidatorPubkeyInfo)
                Some(0) => 512,
                // 1: ImportEncryptedKeys -> KeysImported(Vec<ValidatorPubkeyInfo>)
                Some(1) => {
                    let count = peek_small_varint(env.raw_action.get(1..).unwrap_or(&[])).min(64);
                    256usize
                        .saturating_add(count.saturating_mul(256))
                        .clamp(512, MAX_WIRE_MESSAGE_SIZE)
                }
                // 3: ExportEncryptedBackup -> BackupExported { pk, ciphertext(~vault) }
                Some(3) => 3072usize
                    .saturating_add(slot_count.saturating_mul(320))
                    .min(MAX_WIRE_MESSAGE_SIZE),
                // 8: SignEip8483Pop | 9: SignPreSignedExit (~2.6 KiB BLS+XMSS)
                Some(8 | 9) => 3072,
                // 11: ExportSlashingInterchange
                Some(11) => 1024usize
                    .saturating_add(slot_count.saturating_mul(256))
                    .min(MAX_WIRE_MESSAGE_SIZE),
                // 2, 4, 5, 6, 7, 10, 12: compact responses
                Some(_) => 256,
                None => 64,
            },
            Err(_) => 64,
        },
        _ => 0,
    }
}

/// Out-of-band Secure World UART1 attestation of PUBLIC trust-anchor and governance events.
/// Always called after `dispatch_command` returns (even if `p1_out` is too short) so every
/// committed RPMB governance transition is recorded on UART1.
pub fn log_public_attestation(cmd_id: u32, input_framed: &[u8], output_framed: &[u8]) {
    #[cfg(feature = "experimental-suites")]
    if crate::attest_v25::log_public_attestation_v25(cmd_id, input_framed, output_framed) {
        return;
    }
    match cmd_id {
        CMD_INIT => {
            if let Ok(TaResult::Ok(resp)) = decode_frame::<TaResult<InitResponse>>(output_framed) {
                let pk_buf = hex32(&resp.import_x25519_pk);
                let hash_buf = hex32(&resp.admin_set_hash);
                if let (Ok(pk_hex), Ok(hash_hex)) = (
                    core::str::from_utf8(&pk_buf),
                    core::str::from_utf8(&hash_buf),
                ) {
                    if let Ok(req) = decode_frame::<InitRequest>(input_framed) {
                        let gvr_buf = hex32(&req.genesis_validators_root);
                        if let Ok(gvr_hex) = core::str::from_utf8(&gvr_buf) {
                            trace_println!(
                                "[tz-signer-ta] CMD_INIT OK gvr=0x{} chain_id={} class={:?} import_pubkey=0x{} admin_threshold={}/{} admin_set_hash=0x{} pq_psk={}",
                                gvr_hex,
                                req.chain_id,
                                req.network_class,
                                pk_hex,
                                req.admin_policy.threshold,
                                req.admin_policy.signers.len(),
                                hash_hex,
                                resp.has_pq_psk
                            );
                            return;
                        }
                    }
                    trace_println!(
                        "[tz-signer-ta] CMD_INIT OK import_pubkey=0x{} admin_set_hash=0x{}",
                        pk_hex,
                        hash_hex
                    );
                }
            }
        }
        CMD_ADMIN if output_framed.len() <= 4096 => {
            if let Ok(TaResult::Ok(resp)) = decode_frame::<TaResult<AdminResponse>>(output_framed) {
                match resp {
                    AdminResponse::AdminSetRotated { admin_set_hash } => {
                        let buf = hex32(&admin_set_hash);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] RotateAdminSet OK admin_set_hash=0x{}",
                                hex
                            );
                        }
                    }
                    AdminResponse::Eip8483PopSigned {
                        slot_id,
                        pop_digest,
                        xmss_leaf_index,
                        ..
                    } => {
                        let buf = hex32(&pop_digest);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] SignEip8483Pop OK slot={} leaf={} pop_digest=0x{}",
                                slot_id.0,
                                xmss_leaf_index,
                                hex
                            );
                        }
                    }
                    AdminResponse::PreSignedExit { slot_id, signing_root, .. } => {
                        let buf = hex32(&signing_root);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] SignPreSignedExit OK slot={} signing_root=0x{}",
                                slot_id.0,
                                hex
                            );
                        }
                    }
                    AdminResponse::SkipAheadApplied { slot_id, new_lease } => {
                        trace_println!(
                            "[tz-signer-ta] SkipAheadRecover OK slot={} lease=[{},{}]",
                            slot_id.0,
                            new_lease.min_epoch,
                            new_lease.max_epoch
                        );
                    }
                    AdminResponse::KeyDisabled { slot_id } => {
                        trace_println!("[tz-signer-ta] DisableKey OK slot={}", slot_id.0);
                    }
                    AdminResponse::DpaLockoutReset { slot_id } => {
                        trace_println!("[tz-signer-ta] ResetDpaLockout OK slot={}", slot_id.0);
                    }
                    AdminResponse::PolicyUpdated => {
                        trace_println!("[tz-signer-ta] UpdatePolicy OK");
                    }
                    AdminResponse::LeaseUpdated(lease) => {
                        trace_println!(
                            "[tz-signer-ta] UpdateEpochLease OK lease=[{},{}]",
                            lease.min_epoch,
                            lease.max_epoch
                        );
                    }
                    _ => {}
                }
            }
        }
        CMD_FINALIZE_TREE if output_framed.len() <= 256 => {
            if let Ok(TaResult::Ok(resp)) =
                decode_frame::<TaResult<FinalizeTreeResponse>>(output_framed)
            {
                match resp {
                    FinalizeTreeResponse::TopFinalized { xmss_pk } => {
                        let buf = hex32(&xmss_pk);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!("[tz-signer-ta] TopFinalized OK xmss_pk=0x{}", hex);
                        }
                    }
                    FinalizeTreeResponse::VrfFinalized { chunk_idx, vrf_root } => {
                        let buf = hex32(&vrf_root);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] VrfFinalized OK chunk={} vrf_root=0x{}",
                                chunk_idx,
                                hex
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}
