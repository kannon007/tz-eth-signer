//! Read-only V5 / v0.25 status and pubkey CLI handlers (`v25-status`, `v25-pubkeys`),
//! plus strict `--target-status-file` parser for target-board-bound handover export.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::{Erc8517Role, GetPubkeysResponseV25, ValidatorPubkeyInfoV25};
use tz_signer_wire::CMD_GET_PUBKEYS_V25;

use crate::ceremony::parse_hex_fixed;
use crate::commands_v25::{fetch_v25_status, format_v5_mode};
use crate::eip8559_v6_parse::validate_canonical_ed25519_pk;

pub(crate) const MAX_TARGET_STATUS_FILE_BYTES: usize = 256 * 1024;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const O_NOFOLLOW: i32 = 0;

#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4_000;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const O_NONBLOCK: i32 = 0;

/// Strictly reads and validates a replacement board's `v25-status --tee` JSON file and returns
/// its canonical 32-byte Ed25519 `device_attest_pk`.
///
/// Rejects symlinks, directories, FIFOs, device nodes, empty files, files larger than `256 KiB`,
/// non-`P5Sealed` `boot_state`, missing or non-`null` `storage_fault`, invalid/weak/non-canonical
/// `device_attest_pk`, and malformed or all-zero `init_id` (when present and non-`null`).
/// Allows standard readable permissions such as `0644` and `0600`.
pub(crate) fn parse_target_status_file(path: &Path) -> Result<[u8; 32], String> {
    let smeta = fs::symlink_metadata(path)
        .map_err(|e| format!("target-status-file '{}': stat failed: {e}", path.display()))?;
    if smeta.file_type().is_symlink() {
        return Err(format!(
            "target-status-file '{}': symlink is forbidden",
            path.display()
        ));
    }
    if !smeta.file_type().is_file() {
        return Err(format!(
            "target-status-file '{}': must be a regular file (directory/FIFO/device forbidden)",
            path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("target-status-file '{}': open failed: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("target-status-file '{}': fstat failed: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "target-status-file '{}': opened target is not a regular file",
            path.display()
        ));
    }

    let mut buf = Vec::new();
    file.take(MAX_TARGET_STATUS_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("target-status-file '{}': read failed: {e}", path.display()))?;
    if buf.is_empty() {
        return Err(format!(
            "target-status-file '{}': file is empty",
            path.display()
        ));
    }
    if buf.len() > MAX_TARGET_STATUS_FILE_BYTES {
        return Err(format!(
            "target-status-file '{}': exceeds maximum size of {MAX_TARGET_STATUS_FILE_BYTES} bytes",
            path.display()
        ));
    }

    let root: Value = serde_json::from_slice(&buf)
        .map_err(|e| format!("target-status-file '{}': invalid JSON: {e}", path.display()))?;
    let obj = root.as_object().ok_or_else(|| {
        format!(
            "target-status-file '{}': top-level JSON value must be an object",
            path.display()
        )
    })?;

    let boot_state = obj
        .get("boot_state")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "target-status-file '{}': missing or non-string 'boot_state'",
                path.display()
            )
        })?;
    if boot_state != "P5Sealed" {
        return Err(format!(
            "target-status-file '{}': boot_state must be \"P5Sealed\", got \"{boot_state}\"",
            path.display()
        ));
    }

    match obj.get("storage_fault") {
        Some(Value::Null) => {}
        Some(fault) => {
            return Err(format!(
                "target-status-file '{}': storage_fault must be null, got {fault}",
                path.display()
            ));
        }
        None => {
            return Err(format!(
                "target-status-file '{}': missing required field 'storage_fault' (must be null)",
                path.display()
            ));
        }
    }

    if let Some(init_val) = obj.get("init_id") {
        if !init_val.is_null() {
            let init_hex = init_val.as_str().ok_or_else(|| {
                format!(
                    "target-status-file '{}': init_id must be a 32-byte hex string or null",
                    path.display()
                )
            })?;
            let init_id = parse_hex_fixed::<32>(init_hex, "target-status-file.init_id")?;
            if init_id == [0u8; 32] {
                return Err(format!(
                    "target-status-file '{}': init_id must not be all-zero",
                    path.display()
                ));
            }
        }
    }

    let pk_hex = obj
        .get("device_attest_pk")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "target-status-file '{}': missing or non-string 'device_attest_pk'",
                path.display()
            )
        })?;
    let pk = parse_hex_fixed::<32>(pk_hex, "target-status-file.device_attest_pk")?;
    validate_canonical_ed25519_pk(&pk, "target-status-file.device_attest_pk")?;
    Ok(pk)
}

fn format_erc8517_role(r: Erc8517Role) -> &'static str {
    match r {
        Erc8517Role::Validator => "validator",
        Erc8517Role::Builder => "builder",
    }
}

pub(crate) fn format_v25_validator_info(v: &ValidatorPubkeyInfoV25) -> Value {
    json!({
        "slot_id": v.slot_id.0,
        "bls_pk": v.bls_pk.map(|b| encode_hex_0x(&b)),
        "xmss_pk": v.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
        "vrf_root": v.vrf_root.map(|r| encode_hex_0x(&r)),
        "xmss_root_finalized": v.xmss_root_finalized,
    })
}

pub(crate) fn run_v25_status(tr: &dyn TeeTransport) -> Result<Value, String> {
    let st = fetch_v25_status(tr)?;
    let slots: Vec<Value> = st
        .slots
        .iter()
        .map(|s| {
            json!({
                "slot_id": s.slot_id,
                "mode": format_v5_mode(s.mode),
                "role": format_erc8517_role(s.role),
                "erc8517_account": s.erc8517_account,
                "xmss_pk": s.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
                "vrf_root": s.vrf_root.map(|r| encode_hex_0x(&r)),
                "finalized": s.finalized,
                "tombstoned": s.tombstoned,
                "dpa_strikes": s.dpa_strikes,
                "next_leaf": s.next_leaf,
                "handover_state": format!("{:?}", s.handover_state),
                "expected_source_device_pk": s.expected_source_device_pk.map(|pk| encode_hex_0x(&pk)),
            })
        })
        .collect();
    let ceremony = st.active_ceremony.as_ref().map(|c| {
        json!({
            "slot_id": c.slot_id.0,
            "next_chunk": c.next_chunk,
            "subchunk_count": c.subchunk_count,
            "chunk_count": c.chunk_count,
            "finalized": c.finalized,
            "final_root": c.final_root.map(|r| encode_hex_0x(&r)),
            "xmss_pk": c.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
            "promoted": c.promoted,
        })
    });
    let telemetry = st.telemetry.as_ref().map(|t| {
        json!({
            "resident_heap_bytes": t.resident_heap_bytes,
            "peak_heap_bytes": t.peak_heap_bytes,
            "peak_stack_bytes": t.peak_stack_bytes,
            "last_batch_est_rpmb_payload_frames": t.last_batch_est_rpmb_payload_frames,
        })
    });
    Ok(json!({
        "boot_state": format!("{:?}", st.boot_state),
        "storage_fault": st.storage_fault.map(|f| format!("{f:?}")),
        "init_id": st.init_id.map(|id| encode_hex_0x(&id)),
        "manifest_gen": st.manifest_gen,
        "v25_admin_nonce": st.v25_admin_nonce,
        "admin_xmss_last_leaves": st.admin_xmss_last_leaves,
        "active_slot_count": st.active_slot_count,
        "slots": slots,
        "active_ceremony": ceremony,
        "telemetry": telemetry,
        "device_attest_pk": st.device_attest_pk.map(|pk| encode_hex_0x(&pk)),
        "import_x25519_pk": st.import_x25519_pk.map(|pk| encode_hex_0x(&pk)),
        "has_import_pq_psk": st.has_import_pq_psk,
    }))
}

pub(crate) fn run_v25_pubkeys(tr: &dyn TeeTransport) -> Result<Value, String> {
    let resp: GetPubkeysResponseV25 = invoke_ta_empty(tr, CMD_GET_PUBKEYS_V25)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_GET_PUBKEYS_V25 failed: {e:?}"))?;
    let list: Vec<Value> = resp.validators.iter().map(format_v25_validator_info).collect();
    Ok(Value::Array(list))
}
