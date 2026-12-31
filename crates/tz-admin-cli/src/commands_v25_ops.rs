//! V5 lifecycle and governance subcommand handlers:
//! `v25-generate`, `v25-sign-pop`, `v25-disable`, `v25-reset-dpa`, and `v25-rotate-policy`.

use std::fs;

use serde_json::{json, Value};
use tz_signer_core::fork::eip8483::{
    encode_builder_registration_calldata, encode_validator_registration_calldata,
    EIP8483_BUILDER_CONTRACT, EIP8483_VALIDATOR_CONTRACT,
};
use tz_signer_core::fork::lip46::{encode_lip46_register_pq_material, Lip46Registration};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{decode_ta_result, invoke_ta_empty, TeeTransport};
use tz_signer_wire::pq_v25::{
    AdminActionV25, AdminPolicyV25, AdminResponseV25, Erc8517Role, GenerateValidatorRequestV25,
    GetPubkeysResponseV25, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{
    DisableValidatorV25, ResetDpaLockoutV25, RotatePolicyV25, SignEip8483PopV25,
};
use tz_signer_wire::{Bytes20, EpochLease, CMD_GENERATE_VALIDATOR_V25, CMD_GET_PUBKEYS_V25};

use crate::ceremony::parse_hex_fixed;
use crate::cli_v25::{V25GenerateArgs, V25RotatePolicyArgs, V25SignPopArgs, V25SlotAdminArgs};
use crate::client::write_private_file_atomic;
use crate::commands::parse_preset;
use crate::commands_v25::{
    build_v25_admin_frame, dispatch_v25_admin, fetch_compat_status, fetch_v25_status,
    load_public_hex_bytes, parse_erc8517_role, parse_v25_admin_key_spec, parse_v5_mode,
};

pub(crate) fn run_v25_generate(
    tr: &dyn TeeTransport,
    args: &V25GenerateArgs,
) -> Result<Value, String> {
    let req = GenerateValidatorRequestV25 {
        slot_id: args.slot_id,
        log_lifetime: args.log_lifetime,
        mode: parse_v5_mode(&args.mode)?,
        role: parse_erc8517_role(&args.role)?,
        erc8517_account: args.erc8517_account,
    };
    req.validate_shape()
        .map_err(|e| format!("invalid generate request: {e:?}"))?;
    let action = AdminActionV25::GenerateValidator(req);
    let (frame, _, _, nonce) = build_v25_admin_frame(tr, &args.auth, &action)?;
    let raw = tr
        .invoke(CMD_GENERATE_VALIDATOR_V25, &frame)
        .map_err(|e| e.to_string())?;
    let resp = decode_ta_result::<AdminResponseV25>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_GENERATE_VALIDATOR_V25 failed: {e:?}"))?;
    match resp {
        AdminResponseV25::ValidatorGenerated(info) => Ok(json!({
            "slot_id": info.slot_id.0,
            "bls_pk": info.bls_pk.map(|b| encode_hex_0x(&b)),
            "xmss_pk": info.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
            "vrf_root": info.vrf_root.map(|r| encode_hex_0x(&r)),
            "xmss_root_finalized": info.xmss_root_finalized,
            "ceremony_initialized": false,
            "v25_admin_nonce": nonce,
        })),
        AdminResponseV25::CeremonyInitialized { slot_id } => Ok(json!({
            "slot_id": slot_id,
            "ceremony_initialized": true,
            "v25_admin_nonce": nonce,
        })),
        _ => Err("unexpected AdminResponseV25 for CMD_GENERATE_VALIDATOR_V25".into()),
    }
}

fn parse_upper_path_spec(spec: &str) -> Result<Vec<[u8; 20]>, String> {
    let raw = if let Some(path) = spec.strip_prefix("file:").or_else(|| spec.strip_prefix('@')) {
        fs::read_to_string(path).map_err(|e| format!("upper-path: read '{path}': {e}"))?
    } else {
        spec.to_string()
    };
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let items: Vec<String> = serde_json::from_str(trimmed)
            .map_err(|e| format!("upper-path JSON array invalid: {e}"))?;
        if items.len() != V25_UPPER_PATH_LEN {
            return Err(format!(
                "upper-path: expected {V25_UPPER_PATH_LEN} nodes, got {}",
                items.len()
            ));
        }
        return items
            .iter()
            .enumerate()
            .map(|(i, s)| parse_hex_fixed::<20>(s, &format!("upper-path[{i}]")))
            .collect();
    }
    let bytes = load_public_hex_bytes(trimmed, "upper-path")?;
    let expected = V25_UPPER_PATH_LEN * 20;
    if bytes.len() != expected {
        return Err(format!(
            "upper-path: expected {expected} bytes ({V25_UPPER_PATH_LEN}x20B), got {}",
            bytes.len()
        ));
    }
    let mut nodes = Vec::with_capacity(V25_UPPER_PATH_LEN);
    for chunk in bytes.chunks_exact(20) {
        let arr: [u8; 20] = chunk.try_into().map_err(|_| "upper-path chunk error")?;
        nodes.push(arr);
    }
    Ok(nodes)
}

pub(crate) fn run_v25_sign_pop(
    tr: &dyn TeeTransport,
    args: &V25SignPopArgs,
) -> Result<Value, String> {
    let st_v25 = fetch_v25_status(tr)?;
    let compat = fetch_compat_status(tr)?;
    let slot = st_v25
        .slots
        .iter()
        .find(|s| s.slot_id == args.slot_id)
        .ok_or_else(|| format!("unknown validator slot_id {}", args.slot_id))?;
    let role = slot.role;

    let lip46_pair = match (args.lip46_node_operator_id, args.lip46_key_index) {
        (Some(no_id), Some(key_idx)) => {
            if role != Erc8517Role::Validator {
                return Err("LIP-46 registration is only supported for Validator slots".into());
            }
            Some((no_id, key_idx))
        }
        (None, None) => None,
        _ => return Err("--lip46-node-operator-id and --lip46-key-index must be paired".into()),
    };
    if role == Erc8517Role::Validator && !(32..=8192).contains(&args.sweep_threshold) {
        return Err(format!(
            "--sweep-threshold must be in 32..=8192, got {}",
            args.sweep_threshold
        ));
    }

    let bls_pk = if let Some(ref s) = args.bls_pk {
        parse_hex_fixed::<48>(s, "bls-pk")?
    } else {
        let pks: GetPubkeysResponseV25 = invoke_ta_empty(tr, CMD_GET_PUBKEYS_V25)
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("CMD_GET_PUBKEYS_V25 failed: {e:?}"))?;
        pks.validators
            .iter()
            .find(|v| v.slot_id.0 == u16::from(args.slot_id))
            .and_then(|v| v.bls_pk)
            .ok_or_else(|| {
                format!("slot {} has no built-in bls_pk; pass --bls-pk <96-hex>", args.slot_id)
            })?
    };
    let upper_path = args.upper_path.as_deref().map(parse_upper_path_spec).transpose()?;

    let req = SignEip8483PopV25 {
        slot_id: args.slot_id,
        bls_pk,
        pop_leaf: args.pop_leaf,
        chain_id: compat.chain_id,
        genesis_validators_root: compat.genesis_validators_root,
        upper_path,
    };
    req.validate_shape().map_err(|e| format!("invalid SignEip8483PopV25: {e:?}"))?;

    let (resp, nonce) = dispatch_v25_admin(tr, &args.auth, &AdminActionV25::SignEip8483Pop(req))?;
    let AdminResponseV25::Eip8483PopSigned { slot_id, pop_leaf, pq_data, pop_message, signature } =
        resp
    else {
        return Err("unexpected AdminResponseV25 for SignEip8483Pop".into());
    };
    let sig_arr = signature.try_to_array().map_err(|_| "invalid signature length")?;
    let (predeploy_to, predeploy_data) = match role {
        Erc8517Role::Validator => {
            let pq80: [u8; 80] = pq_data
                .as_bytes()
                .try_into()
                .map_err(|_| "expected 80 B validator pq_data")?;
            let cd = encode_validator_registration_calldata(
                &bls_pk,
                &pq80,
                args.sweep_threshold,
                &sig_arr,
            )
            .map_err(|e| format!("encode EIP-8483 validator calldata: {e:?}"))?;
            (encode_hex_0x(&EIP8483_VALIDATOR_CONTRACT), cd)
        }
        Erc8517Role::Builder => {
            let pq40: [u8; 40] = pq_data
                .as_bytes()
                .try_into()
                .map_err(|_| "expected 40 B builder pq_data")?;
            let cd = encode_builder_registration_calldata(&bls_pk, &pq40, &sig_arr);
            (encode_hex_0x(&EIP8483_BUILDER_CONTRACT), cd)
        }
    };

    let (tx_to, tx_data, lip46_meta) = if let Some((no_id, key_idx)) = lip46_pair {
        let pq80: [u8; 80] = pq_data.as_bytes().try_into().map_err(|_| "expected 80 B pq_data")?;
        let lip46_cd = encode_lip46_register_pq_material(
            no_id,
            &[Lip46Registration { key_index: key_idx, pq_data: pq80, signature: sig_arr }],
        )
        .map_err(|e| format!("encode LIP-46 calldata: {e:?}"))?;
        (
            None,
            lip46_cd,
            Some(json!({ "node_operator_id": no_id, "key_index": key_idx })),
        )
    } else {
        (Some(predeploy_to.clone()), predeploy_data.clone(), None)
    };

    let mut val = json!({
        "slot_id": slot_id,
        "role": if role == Erc8517Role::Validator { "validator" } else { "builder" },
        "bls_pk": encode_hex_0x(&bls_pk),
        "pop_leaf": pop_leaf,
        "pq_data": encode_hex_0x(pq_data.as_bytes()),
        "pop_message": encode_hex_0x(pop_message.as_bytes()),
        "signature": encode_hex_0x(signature.as_bytes()),
        "to": tx_to,
        "value": "0",
        "data": encode_hex_0x(&tx_data),
        "eip8483_predeploy": {
            "to": predeploy_to,
            "value": "0",
            "data": encode_hex_0x(&predeploy_data),
        },
        "v25_admin_nonce": nonce,
    });
    if let Some(meta) = lip46_meta {
        val.as_object_mut().unwrap().insert("lip46".into(), meta);
    }
    if let Some(ref out_path) = args.out {
        let text = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
        write_private_file_atomic(out_path, text.as_bytes())?;
    }
    Ok(val)
}

pub(crate) fn run_v25_disable(
    tr: &dyn TeeTransport,
    args: &V25SlotAdminArgs,
) -> Result<Value, String> {
    let (resp, nonce) = dispatch_v25_admin(
        tr,
        &args.auth,
        &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: args.slot_id }),
    )?;
    let AdminResponseV25::ValidatorDisabled { slot_id } = resp else {
        return Err("unexpected AdminResponseV25 for DisableValidator".into());
    };
    Ok(json!({
        "slot_id": slot_id,
        "disabled": true,
        "v25_admin_nonce": nonce,
    }))
}

pub(crate) fn run_v25_reset_dpa(
    tr: &dyn TeeTransport,
    args: &V25SlotAdminArgs,
) -> Result<Value, String> {
    let (resp, nonce) = dispatch_v25_admin(
        tr,
        &args.auth,
        &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id: args.slot_id }),
    )?;
    let AdminResponseV25::DpaLockoutReset { slot_id } = resp else {
        return Err("unexpected AdminResponseV25 for ResetDpaLockout".into());
    };
    Ok(json!({
        "slot_id": slot_id,
        "dpa_lockout_reset": true,
        "v25_admin_nonce": nonce,
    }))
}

pub(crate) fn run_v25_rotate_policy(
    tr: &dyn TeeTransport,
    args: &V25RotatePolicyArgs,
) -> Result<Value, String> {
    let st_v25 = fetch_v25_status(tr)?;
    let compat = fetch_compat_status(tr)?;

    let slot_mode_override = match (args.slot_id, args.mode.as_deref()) {
        (Some(sid), Some(m)) => Some((sid, parse_v5_mode(m)?)),
        (None, None) => None,
        _ => return Err("--slot-id and --mode must be provided together".into()),
    };

    let epoch_lease = match (args.min_epoch, args.max_epoch) {
        (Some(min_epoch), Some(max_epoch)) => Some(EpochLease { min_epoch, max_epoch }),
        (None, None) => None,
        _ => return Err("--min-epoch and --max-epoch must be provided together".into()),
    };

    let admin_policy = match (args.threshold, args.v25_admin_keys.is_empty()) {
        (Some(threshold), false) => {
            let signers = args
                .v25_admin_keys
                .iter()
                .map(|s| parse_v25_admin_key_spec(s))
                .collect::<Result<Vec<_>, _>>()?;
            Some(AdminPolicyV25 { threshold, signers })
        }
        (None, true) => None,
        _ => return Err("--threshold and --v25-admin-key must be provided together".into()),
    };

    let has_policy_changes = args.preset.is_some()
        || !args.fee_recipients.is_empty()
        || args.allow_any_fee_recipient.is_some()
        || args.max_gas_limit.is_some()
        || args.capella_fork_version.is_some()
        || args.allow_voluntary_exit.is_some()
        || args.allow_deposit.is_some()
        || args.allow_builder_request_auth.is_some()
        || args.genesis_time.is_some();

    let policy_config = if has_policy_changes {
        let mut pc = compat.policy;
        if let Some(ref p) = args.preset {
            pc.preset = parse_preset(p)?;
        }
        if !args.fee_recipients.is_empty() {
            let mut allowlist = Vec::with_capacity(args.fee_recipients.len());
            for a in &args.fee_recipients {
                allowlist.push(parse_hex_fixed::<20>(a, "fee-recipient")? as Bytes20);
            }
            pc.fee_recipient_allowlist = allowlist;
        }
        if let Some(v) = args.allow_any_fee_recipient {
            pc.allow_any_fee_recipient = v;
        }
        if let Some(v) = args.max_gas_limit {
            pc.max_gas_limit = v;
        }
        if let Some(ref v) = args.capella_fork_version {
            pc.capella_fork_version = Some(parse_hex_fixed::<4>(v, "capella-fork-version")?);
        }
        if let Some(v) = args.allow_voluntary_exit {
            pc.allow_voluntary_exit = v;
        }
        if let Some(v) = args.allow_deposit {
            pc.allow_deposit = v;
        }
        if let Some(v) = args.allow_builder_request_auth {
            pc.allow_builder_request_auth = v;
        }
        if let Some(v) = args.genesis_time {
            pc.genesis_time = Some(v);
        }
        Some(pc)
    } else {
        None
    };

    if slot_mode_override.is_none()
        && epoch_lease.is_none()
        && admin_policy.is_none()
        && policy_config.is_none()
        && args.directory_generation.is_none()
    {
        return Err("v25-rotate-policy requires at least one policy, lease, admin-set, or slot-mode change".into());
    }

    let directory_generation = args
        .directory_generation
        .unwrap_or_else(|| st_v25.manifest_gen.saturating_add(1));

    let req = RotatePolicyV25 {
        admin_policy,
        policy_config,
        epoch_lease,
        slot_mode_override,
        directory_generation,
    };
    let (resp, nonce) = dispatch_v25_admin(tr, &args.auth, &AdminActionV25::RotatePolicy(req))?;
    let AdminResponseV25::PolicyRotated = resp else {
        return Err("unexpected AdminResponseV25 for RotatePolicy".into());
    };
    Ok(json!({
        "ok": true,
        "directory_generation": directory_generation,
        "v25_admin_nonce": nonce,
    }))
}
