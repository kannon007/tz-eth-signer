//! Read-only V5 / v0.25 status and pubkey CLI handlers (`v25-status`, `v25-pubkeys`),
//! plus strict `--target-status-file` parser for target-board-bound handover export.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tz_signer_http::transport::{invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::GetPubkeysResponseV25;
use tz_signer_wire::pq_v25_ext::{BootStateV25, StorageFaultV25, TaTelemetryV25};
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::CMD_GET_PUBKEYS_V25;

use crate::ceremony::parse_hex_fixed;
use crate::commands_v25::{
    fetch_v25_status, format_erc8517_role, format_v5_mode, format_validator_pubkey_info, opt_hex,
};
use crate::eip8559_v6_codec::validate_canonical_ed25519_pk;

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

#[derive(Deserialize)]
struct TargetStatusFileDto {
    boot_state: String,
    storage_fault: Value,
    #[serde(default)]
    init_id: Option<Value>,
    device_attest_pk: String,
}

#[derive(Serialize)]
struct V25SlotStatusDto {
    slot_id: u8,
    mode: &'static str,
    role: &'static str,
    erc8517_account: Option<u32>,
    xmss_pk: Option<String>,
    vrf_root: Option<String>,
    finalized: bool,
    tombstoned: bool,
    dpa_strikes: u8,
    next_leaf: u64,
    handover_state: SlotHandoverStateV25,
    expected_source_device_pk: Option<String>,
}

#[derive(Serialize)]
struct V25CeremonyStatusDto {
    slot_id: u16,
    next_chunk: u32,
    subchunk_count: u16,
    chunk_count: u32,
    finalized: bool,
    final_root: Option<String>,
    xmss_pk: Option<String>,
    promoted: bool,
}

#[derive(Serialize)]
struct V25StatusDto {
    boot_state: BootStateV25,
    storage_fault: Option<StorageFaultV25>,
    init_id: Option<String>,
    manifest_gen: u64,
    v25_admin_nonce: u64,
    admin_xmss_last_leaves: Vec<Option<u32>>,
    active_slot_count: u8,
    slots: Vec<V25SlotStatusDto>,
    active_ceremony: Option<V25CeremonyStatusDto>,
    telemetry: Option<TaTelemetryV25>,
    device_attest_pk: Option<String>,
    import_x25519_pk: Option<String>,
    has_import_pq_psk: bool,
}

/// Strictly reads and validates a replacement board's `v25-status --tee` JSON file and returns
/// its canonical 32-byte Ed25519 `device_attest_pk`.
pub(crate) fn parse_target_status_file(path: &Path) -> Result<[u8; 32], String> {
    let err = |msg: String| format!("target-status-file '{}': {msg}", path.display());
    let smeta = fs::symlink_metadata(path).map_err(|e| err(format!("stat failed: {e}")))?;
    if smeta.file_type().is_symlink() { return Err(err("symlink is forbidden".into())); }
    if !smeta.file_type().is_file() {
        return Err(err("must be a regular file (directory/FIFO/device forbidden)".into()));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.custom_flags(O_NOFOLLOW | O_NONBLOCK); }
    let file = opts.open(path).map_err(|e| err(format!("open failed: {e}")))?;
    if !file.metadata().map_err(|e| err(format!("fstat failed: {e}")))?.file_type().is_file() {
        return Err(err("opened target is not a regular file".into()));
    }
    let mut buf = Vec::new();
    file.take(MAX_TARGET_STATUS_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf).map_err(|e| err(format!("read failed: {e}")))?;
    if buf.is_empty() { return Err(err("file is empty".into())); }
    if buf.len() > MAX_TARGET_STATUS_FILE_BYTES {
        return Err(err(format!("exceeds maximum size of {MAX_TARGET_STATUS_FILE_BYTES} bytes")));
    }
    let root: Value = serde_json::from_slice(&buf).map_err(|e| err(format!("invalid JSON: {e}")))?;
    if !root.is_object() { return Err(err("top-level JSON value must be an object".into())); }
    let dto: TargetStatusFileDto = serde_json::from_value(root).map_err(|e| err(format!("invalid schema: {e}")))?;
    if dto.boot_state != "P5Sealed" {
        return Err(err(format!("boot_state must be \"P5Sealed\", got \"{}\"", dto.boot_state)));
    }
    if !dto.storage_fault.is_null() {
        return Err(err(format!("storage_fault must be null, got {}", dto.storage_fault)));
    }
    if let Some(init_val) = dto.init_id.filter(|v| !v.is_null()) {
        let init_hex = init_val.as_str().ok_or_else(|| err("init_id must be a 32-byte hex string or null".into()))?;
        if parse_hex_fixed::<32>(init_hex, "target-status-file.init_id")? == [0u8; 32] {
            return Err(err("init_id must not be all-zero".into()));
        }
    }
    let pk = parse_hex_fixed::<32>(&dto.device_attest_pk, "target-status-file.device_attest_pk")?;
    validate_canonical_ed25519_pk(&pk, "target-status-file.device_attest_pk")?;
    Ok(pk)
}

pub(crate) fn run_v25_status(tr: &dyn TeeTransport) -> Result<Value, String> {
    let st = fetch_v25_status(tr)?;
    let dto = V25StatusDto {
        boot_state: st.boot_state, storage_fault: st.storage_fault,
        init_id: opt_hex(st.init_id), manifest_gen: st.manifest_gen,
        v25_admin_nonce: st.v25_admin_nonce, admin_xmss_last_leaves: st.admin_xmss_last_leaves,
        active_slot_count: st.active_slot_count,
        slots: st.slots.iter().map(|s| V25SlotStatusDto {
            slot_id: s.slot_id, mode: format_v5_mode(s.mode), role: format_erc8517_role(s.role),
            erc8517_account: s.erc8517_account, xmss_pk: opt_hex(s.xmss_pk.as_ref().map(|x| x.as_bytes())),
            vrf_root: opt_hex(s.vrf_root), finalized: s.finalized, tombstoned: s.tombstoned,
            dpa_strikes: s.dpa_strikes, next_leaf: s.next_leaf, handover_state: s.handover_state,
            expected_source_device_pk: opt_hex(s.expected_source_device_pk),
        }).collect(),
        active_ceremony: st.active_ceremony.as_ref().map(|c| V25CeremonyStatusDto {
            slot_id: c.slot_id.0, next_chunk: c.next_chunk, subchunk_count: c.subchunk_count,
            chunk_count: c.chunk_count, finalized: c.finalized, final_root: opt_hex(c.final_root),
            xmss_pk: opt_hex(c.xmss_pk.as_ref().map(|x| x.as_bytes())), promoted: c.promoted,
        }),
        telemetry: st.telemetry, device_attest_pk: opt_hex(st.device_attest_pk),
        import_x25519_pk: opt_hex(st.import_x25519_pk), has_import_pq_psk: st.has_import_pq_psk,
    };
    serde_json::to_value(&dto).map_err(|e| e.to_string())
}

pub(crate) fn run_v25_pubkeys(tr: &dyn TeeTransport) -> Result<Value, String> {
    let resp: GetPubkeysResponseV25 = invoke_ta_empty(tr, CMD_GET_PUBKEYS_V25)
        .map_err(|e| e.to_string())?.map_err(|e| format!("CMD_GET_PUBKEYS_V25 failed: {e:?}"))?;
    Ok(Value::Array(resp.validators.iter().map(|v| format_validator_pubkey_info(v, &[])).collect()))
}
