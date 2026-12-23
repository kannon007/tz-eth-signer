//! Read-only V5 / v0.25 status and pubkey CLI handlers (`v25-status`, `v25-pubkeys`).

use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::{Erc8517Role, GetPubkeysResponseV25, ValidatorPubkeyInfoV25};
use tz_signer_wire::CMD_GET_PUBKEYS_V25;

use crate::commands_v25::{fetch_v25_status, format_v5_mode};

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
            "last_batch_rpmb_write_delta": t.last_batch_rpmb_write_delta,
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
