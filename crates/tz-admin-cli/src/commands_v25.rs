//! Experimental V5 / v0.25 CLI dispatcher and core handlers:
//! `v25-init`, `v25-status`, `v25-pubkeys`, `v25-promote`, and `v25-register`.

use std::fs;

use serde_json::{json, Value};
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
use tz_signer_http::transport::{
    decode_ta_result, invoke_ta_empty, invoke_ta_typed, TeeTransport,
};
use tz_signer_wire::admin_auth_v25::{InitRequestV25, InitResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{
    AdminActionV25, AdminPolicyV25, AdminResponseV25, Erc8517Role, GetPubkeysResponseV25,
    LeanXmssV25PublicKey, LeanXmssV25Signature, V5Mode, ValidatorPubkeyInfoV25, V25_PUBLIC_KEY_LEN,
    V25_SIGNATURE_LEN,
};
use tz_signer_wire::pq_v25_ext::{PromoteProductionCeremonyV25, StatusResponseV25};
use tz_signer_wire::{
    Bytes20, EpochLease, PolicyConfig, PqConsensusMode, StatusResponse, ValidatorSlotId,
    CMD_ADMIN_V25, CMD_GET_PUBKEYS_V25, CMD_GET_STATUS, CMD_INIT_V25, CMD_STATUS_V25,
};

use crate::ceremony::{load_signer_spec, parse_hex_fixed};
use crate::cli::{AdminAuthArgs, Command};
use crate::cli_v25::{V25InitArgs, V25PromoteArgs, V25RegisterArgs};
use crate::commands::{open_if_none, parse_network, parse_preset};
use crate::commands_v25_eip8559::{run_v25_export_eip8559, run_v25_import_eip8559};
use crate::commands_v25_ops::{
    run_v25_disable, run_v25_generate, run_v25_reset_dpa, run_v25_rotate_policy, run_v25_sign_pop,
};
pub use crate::v25_admin_signer::{
    parse_v25_admin_key_spec, sign_v25_admin_action, sign_v25_init_request,
};

pub(crate) fn execute_v25(
    cmd: Command,
    override_transport: Option<&dyn TeeTransport>,
) -> Result<Value, String> {
    match cmd {
        Command::V25Status { transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_status(tr)
        }
        Command::V25Pubkeys { transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_pubkeys(tr)
        }
        Command::V25Init(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_init(tr, &args)
        }
        Command::V25Generate(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_generate(tr, &args)
        }
        Command::V25Promote(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_promote(tr, &args)
        }
        Command::V25Register(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_register(tr, &args)
        }
        Command::V25SignPop(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_sign_pop(tr, &args)
        }
        Command::V25Disable(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_disable(tr, &args)
        }
        Command::V25ResetDpa(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_reset_dpa(tr, &args)
        }
        Command::V25RotatePolicy(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_rotate_policy(tr, &args)
        }
        Command::V25ExportEip8559(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_export_eip8559(tr, &args)
        }
        Command::V25ImportEip8559(args) => {
            let owned = open_if_none(&args.transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_v25_import_eip8559(tr, &args)
        }
        _ => Err("non-v25 command routed to execute_v25".into()),
    }
}

pub(crate) fn fetch_v25_status(tr: &dyn TeeTransport) -> Result<StatusResponseV25, String> {
    invoke_ta_empty::<StatusResponseV25>(tr, CMD_STATUS_V25)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_STATUS_V25 failed: {e:?}"))
}

pub(crate) fn fetch_compat_status(tr: &dyn TeeTransport) -> Result<StatusResponse, String> {
    invoke_ta_empty::<StatusResponse>(tr, CMD_GET_STATUS)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_GET_STATUS failed: {e:?}"))
}

pub(crate) fn build_v25_admin_frame(
    tr: &dyn TeeTransport,
    auth: &AdminAuthArgs,
    action: &AdminActionV25,
) -> Result<(Vec<u8>, StatusResponseV25, StatusResponse, u64), String> {
    let st_v25 = fetch_v25_status(tr)?;
    if !st_v25.boot_state.is_operational() {
        return Err(format!(
            "V5 TA is not operational (boot_state={:?}, storage_fault={:?})",
            st_v25.boot_state, st_v25.storage_fault
        ));
    }
    let nonce = match auth.nonce {
        Some(n) => n,
        None => st_v25
            .v25_admin_nonce
            .checked_add(1)
            .ok_or_else(|| "v25_admin_nonce overflow".to_string())?,
    };
    let compat = fetch_compat_status(tr)?;
    let signers = auth
        .signers
        .iter()
        .map(|s| load_signer_spec(s))
        .collect::<Result<Vec<_>, _>>()?;
    let frame = sign_v25_admin_action(
        &compat.genesis_validators_root,
        compat.chain_id,
        compat.network_class,
        nonce,
        &st_v25.admin_xmss_last_leaves,
        action,
        &signers,
    )?;
    Ok((frame, st_v25, compat, nonce))
}

pub(crate) fn dispatch_v25_admin(
    tr: &dyn TeeTransport,
    auth: &AdminAuthArgs,
    action: &AdminActionV25,
) -> Result<(AdminResponseV25, u64), String> {
    let (frame, _, _, nonce) = build_v25_admin_frame(tr, auth, action)?;
    let raw = tr.invoke(CMD_ADMIN_V25, &frame).map_err(|e| e.to_string())?;
    let resp = decode_ta_result::<AdminResponseV25>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_ADMIN_V25 failed: {e:?}"))?;
    Ok((resp, nonce))
}

pub(crate) fn load_public_hex_bytes(spec: &str, label: &str) -> Result<Vec<u8>, String> {
    let raw = if let Some(path) = spec.strip_prefix("file:").or_else(|| spec.strip_prefix('@')) {
        fs::read_to_string(path).map_err(|e| format!("{label}: read '{path}': {e}"))?
    } else {
        spec.to_string()
    };
    parse_hex_vec(raw.trim(), label).map_err(|e| e.0)
}

pub(crate) fn parse_v5_mode(s: &str) -> Result<V5Mode, String> {
    match s.to_ascii_lowercase().as_str() {
        "fixed" => Ok(V5Mode::Fixed),
        "orbit" => Ok(V5Mode::Orbit),
        _ => Err(format!("invalid --mode '{s}' (fixed|orbit)")),
    }
}

pub(crate) fn format_v5_mode(m: V5Mode) -> &'static str {
    match m {
        V5Mode::Fixed => "fixed",
        V5Mode::Orbit => "orbit",
    }
}

pub(crate) fn parse_erc8517_role(s: &str) -> Result<Erc8517Role, String> {
    match s.to_ascii_lowercase().as_str() {
        "validator" => Ok(Erc8517Role::Validator),
        "builder" => Ok(Erc8517Role::Builder),
        _ => Err(format!("invalid --role '{s}' (validator|builder)")),
    }
}

fn format_erc8517_role(r: Erc8517Role) -> &'static str {
    match r {
        Erc8517Role::Validator => "validator",
        Erc8517Role::Builder => "builder",
    }
}

fn parse_init_stage(s: &str) -> Result<InitStageV25, String> {
    match s.to_ascii_lowercase().as_str() {
        "s1" | "s1preparing" | "preparing" => Ok(InitStageV25::S1Preparing),
        "s2" | "s2vault" | "vault" => Ok(InitStageV25::S2Vault),
        "s3" | "s3directory" | "directory" => Ok(InitStageV25::S3Directory),
        "s4" | "s4swmandcold" | "swm" => Ok(InitStageV25::S4SwmAndCold),
        "s5" | "s5sealandanchor" | "seal" => Ok(InitStageV25::S5SealAndAnchor),
        "full" | "fullbootstrap" => Ok(InitStageV25::FullBootstrap),
        _ => Err(format!("invalid --stage '{s}' (s1|s2|s3|s4|s5|full)")),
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
    }))
}

pub(crate) fn run_v25_pubkeys(tr: &dyn TeeTransport) -> Result<Value, String> {
    let resp: GetPubkeysResponseV25 = invoke_ta_empty(tr, CMD_GET_PUBKEYS_V25)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_GET_PUBKEYS_V25 failed: {e:?}"))?;
    let list: Vec<Value> = resp.validators.iter().map(format_v25_validator_info).collect();
    Ok(Value::Array(list))
}

pub(crate) fn run_v25_init(tr: &dyn TeeTransport, args: &V25InitArgs) -> Result<Value, String> {
    let st_v25 = fetch_v25_status(tr)?;
    let preset = parse_preset(&args.preset)?;
    let mut allowlist = Vec::with_capacity(args.fee_recipients.len());
    for a in &args.fee_recipients {
        allowlist.push(parse_hex_fixed::<20>(a, "fee-recipient")? as Bytes20);
    }
    let v25_signers = args
        .v25_admin_keys
        .iter()
        .map(|s| parse_v25_admin_key_spec(s))
        .collect::<Result<Vec<_>, _>>()?;
    let loaded_signers = args
        .auth
        .signers
        .iter()
        .map(|s| load_signer_spec(s))
        .collect::<Result<Vec<_>, _>>()?;

    let mut req = InitRequestV25 {
        genesis_validators_root: parse_hex_fixed(&args.gvr, "gvr")?,
        genesis_fork_version: parse_hex_fixed(&args.gfv, "gfv")?,
        chain_id: args.chain_id,
        network_class: parse_network(&args.network)?,
        slots_per_epoch: preset.slots_per_epoch(),
        mode: parse_v5_mode(&args.mode)?,
        epoch_lease: EpochLease { min_epoch: args.min_epoch, max_epoch: args.max_epoch },
        admin_policy: AdminPolicyV25 { threshold: args.threshold, signers: v25_signers },
        policy: PolicyConfig {
            preset,
            capella_fork_version: args
                .capella_fork_version
                .as_deref()
                .map(|v| parse_hex_fixed::<4>(v, "capella-fork-version"))
                .transpose()?,
            allow_any_fee_recipient: args.allow_any_fee_recipient,
            fee_recipient_allowlist: allowlist,
            max_gas_limit: args.max_gas_limit,
            allow_voluntary_exit: args.allow_voluntary_exit,
            allow_deposit: args.allow_deposit,
            allow_builder_request_auth: args.allow_builder_request_auth,
            genesis_time: args.genesis_time,
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        stage: parse_init_stage(&args.stage)?,
        expected_init_id: args
            .expected_init_id
            .as_deref()
            .map(|id| parse_hex_fixed::<32>(id, "expected-init-id"))
            .transpose()?,
        admin_signatures: Vec::new(),
    };

    let init_id =
        sign_v25_init_request(&mut req, &st_v25.admin_xmss_last_leaves, &loaded_signers)?;
    let resp: InitResponseV25 = invoke_ta_typed(tr, CMD_INIT_V25, &req)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_INIT_V25 failed: {e:?}"))?;

    Ok(json!({
        "ok": true,
        "init_id": encode_hex_0x(&resp.init_id),
        "computed_init_id": encode_hex_0x(&init_id),
        "completed_stage": format!("{:?}", resp.completed_stage),
        "boot_state": format!("{:?}", resp.boot_state),
        "admin_set_hash": encode_hex_0x(&resp.admin_set_hash),
        "threshold": args.threshold,
        "signers": req.admin_policy.signers.len(),
    }))
}

pub(crate) fn run_v25_promote(
    tr: &dyn TeeTransport,
    args: &V25PromoteArgs,
) -> Result<Value, String> {
    let (resp, nonce) = dispatch_v25_admin(
        tr,
        &args.auth,
        &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 {
            slot_id: args.slot_id,
        }),
    )?;
    let AdminResponseV25::ValidatorGenerated(info) = resp else {
        return Err("unexpected AdminResponseV25".into());
    };
    Ok(json!({
        "slot_id": info.slot_id.0,
        "bls_pk": info.bls_pk.map(|b| encode_hex_0x(&b)),
        "xmss_pk": info.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
        "xmss_root_finalized": info.xmss_root_finalized,
        "promoted": true,
        "v25_admin_nonce": nonce,
    }))
}

pub(crate) fn run_v25_register(
    tr: &dyn TeeTransport,
    args: &V25RegisterArgs,
) -> Result<Value, String> {
    let xmss_arr = parse_hex_fixed::<V25_PUBLIC_KEY_LEN>(&args.xmss_pk, "xmss-pk")?;
    let bls_opt = args
        .bls_pk
        .as_deref()
        .map(|s| parse_hex_fixed::<48>(s, "bls-pk"))
        .transpose()?;
    let pop_bytes = load_public_hex_bytes(&args.proof_of_possession, "proof-of-possession")?;
    let pop_arr: [u8; V25_SIGNATURE_LEN] = pop_bytes.try_into().map_err(|v: Vec<u8>| {
        format!(
            "proof-of-possession: expected {V25_SIGNATURE_LEN} bytes, got {}",
            v.len()
        )
    })?;
    let validator = ValidatorPubkeyInfoV25 {
        slot_id: ValidatorSlotId(u16::from(args.slot_id)),
        bls_pk: bls_opt,
        xmss_pk: Some(LeanXmssV25PublicKey::from_bytes(xmss_arr)),
        xmss_root_finalized: args.xmss_root_finalized,
    };
    let (resp, nonce) = dispatch_v25_admin(
        tr,
        &args.auth,
        &AdminActionV25::RegisterValidator {
            validator,
            proof_of_possession: LeanXmssV25Signature::from_bytes(pop_arr),
        },
    )?;
    let AdminResponseV25::ValidatorRegistered { slot_id, pop_leaf } = resp else {
        return Err("unexpected AdminResponseV25".into());
    };
    Ok(json!({
        "slot_id": slot_id,
        "pop_leaf": pop_leaf,
        "registered": true,
        "v25_admin_nonce": nonce,
    }))
}
