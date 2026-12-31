//! Execution dispatcher for all `tz-admin-cli` commands (`init`, `admin-keygen`, `keygen`,
//! `disable-key`, `reset-dpa-lockout`, `import`, `backup`, `update-lease`, `skip-ahead-recover`,
//! `presigned-exit`, `status`, and feature-gated `v25-*`).

use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{
    decode_ta_result, invoke_ta_empty, invoke_ta_typed, TeeTransport,
};
use tz_signer_wire::{
    AdminAction, AdminPolicy, AdminResponse, Bytes20, EpochLease, GetPubkeysResponse, InitRequest,
    InitResponse, LeafRegionBounds, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode,
    StatusResponse, ValidatorPubkeyInfo, ValidatorSlotId, CMD_ADMIN, CMD_GET_PUBKEYS,
    CMD_GET_STATUS, CMD_INIT, SCHEME_BLS,
};

use crate::ceremony::{
    load_signer_spec, parse_admin_key_spec, parse_hex_fixed, sign_admin_action,
};
use crate::cli::{AdminAuthArgs, Command, TransportArgs};
use crate::client::{TlsClientPaths, UreqAdminTransport};
use crate::commands_import::{run_import, ImportSecrets};
use crate::commands_ops::{
    run_admin_keygen, run_backup, run_presigned_exit, run_skip_ahead_recover,
};
#[cfg(feature = "experimental-suites")]
use crate::commands_v25::execute_v25;
use crate::secret_input::load_optional_secret_hex32;

pub fn execute(cmd: Command, override_transport: Option<&dyn TeeTransport>) -> Result<Value, String> {
    match cmd {
        Command::AdminKeygen { out, force } => run_admin_keygen(&out, force),
        Command::Init {
            gvr, gfv, chain_id, network, preset, threshold, admin_keys, min_epoch, max_epoch,
            fee_recipients, allow_any_fee_recipient, max_gas_limit, capella_fork_version,
            pq_psk_file, pq_psk_stdin, allow_unsafe_remote_psk_for_tests, transport,
        } => {
            if (pq_psk_file.is_some() || pq_psk_stdin) && !transport.tee && !allow_unsafe_remote_psk_for_tests {
                return Err(
                    "refusing to transmit --pq-psk-file/--pq-psk-stdin over remote HTTP/TLS (violates Invariant I2); use --tee (/dev/tee0) or omit for in-TA generation".into(),
                );
            }
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let mut allowlist = Vec::with_capacity(fee_recipients.len());
            for a in &fee_recipients {
                allowlist.push(parse_hex_fixed::<20>(a, "fee-recipient")? as Bytes20);
            }
            let signers = admin_keys
                .iter()
                .map(|s| parse_admin_key_spec(s))
                .collect::<Result<Vec<_>, _>>()?;
            let req = InitRequest {
                genesis_validators_root: parse_hex_fixed(&gvr, "gvr")?,
                genesis_fork_version: parse_hex_fixed(&gfv, "gfv")?,
                chain_id,
                network_class: parse_network(&network)?,
                admin_policy: AdminPolicy { threshold, signers },
                policy: PolicyConfig {
                    preset: parse_preset(&preset)?,
                    capella_fork_version: capella_fork_version
                        .as_deref()
                        .map(|v| parse_hex_fixed::<4>(v, "capella-fork-version"))
                        .transpose()?,
                    allow_any_fee_recipient,
                    fee_recipient_allowlist: allowlist,
                    max_gas_limit,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    allow_builder_request_auth: false,
                    genesis_time: None,
                    pq_mode: PqConsensusMode::PqGasper8530,
                },
                epoch_lease: EpochLease { min_epoch, max_epoch },
                region_bounds: LeafRegionBounds::default_regions(),
                pq_psk: load_optional_secret_hex32(pq_psk_file.as_deref(), pq_psk_stdin, "pq-psk")?
                    .map(|z| *z),
            };
            let resp: InitResponse = invoke_ta_typed(tr, CMD_INIT, &req)
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("CMD_INIT failed: {e:?}"))?;
            Ok(json!({
                "ok": true,
                "import_x25519_pk": encode_hex_0x(&resp.import_x25519_pk),
                "admin_set_hash": encode_hex_0x(&resp.admin_set_hash),
                "has_pq_psk": resp.has_pq_psk,
            }))
        }
        Command::Status { transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let (st, pks) = fetch_status_and_pubkeys(tr)?;
            Ok(format_status_value(&st, &pks))
        }
        Command::Keygen { auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let (st, _) = fetch_status_and_pubkeys(tr)?;
            let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
            let resp = dispatch_admin_with_status(
                tr,
                &st,
                nonce,
                &auth,
                &AdminAction::GenerateKey {
                    scheme_id: SCHEME_BLS,
                    with_vrf: false,
                    inline_finalize_top: false,
                },
            )?;
            let AdminResponse::KeyGenerated(info) = resp else {
                return Err("unexpected AdminResponse".into());
            };
            Ok(format_validator_info(&info))
        }
        Command::DisableKey { slot_id, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let resp = dispatch_admin(tr, &auth, &AdminAction::DisableKey { slot_id: ValidatorSlotId(slot_id) })?;
            let AdminResponse::KeyDisabled { slot_id } = resp else {
                return Err("unexpected AdminResponse".into());
            };
            Ok(json!({ "slot_id": slot_id.0, "tombstoned": true }))
        }
        Command::ResetDpaLockout { slot_id, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let resp = dispatch_admin(tr, &auth, &AdminAction::ResetDpaLockout { slot_id: ValidatorSlotId(slot_id) })?;
            let AdminResponse::DpaLockoutReset { slot_id } = resp else {
                return Err("unexpected AdminResponse".into());
            };
            Ok(json!({ "slot_id": slot_id.0, "dpa_lockout_reset": true }))
        }
        Command::Import {
            keystore, password_file, password_stdin, bls_sk_file, backup,
            backup_x25519_sk_file, backup_pq_psk_file, pq_psk_file, pq_psk_stdin,
            auth, transport,
        } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let secrets = ImportSecrets {
                keystore, password_file, password_stdin, bls_sk_file, backup,
                backup_x25519_sk_file, backup_pq_psk_file, pq_psk_file, pq_psk_stdin,
            };
            run_import(tr, secrets, &auth)
        }
        Command::Backup { recipient_x25519_pk, out, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_backup(tr, &recipient_x25519_pk, out.as_deref(), &auth)
        }
        Command::UpdateLease { min_epoch, max_epoch, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let resp = dispatch_admin(
                tr,
                &auth,
                &AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch, max_epoch } },
            )?;
            let AdminResponse::LeaseUpdated(l) = resp else {
                return Err("unexpected AdminResponse".into());
            };
            Ok(json!({ "min_epoch": l.min_epoch, "max_epoch": l.max_epoch }))
        }
        Command::SkipAheadRecover { slot_id, min_epoch, max_epoch, reset_dpa_strikes, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_skip_ahead_recover(tr, slot_id, min_epoch, max_epoch, reset_dpa_strikes, &auth)
        }
        Command::PresignedExit {
            slot_id, epoch, validator_index, prev_fork_version, curr_fork_version,
            fork_epoch, out, auth, transport,
        } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            run_presigned_exit(
                tr, slot_id, epoch, validator_index, prev_fork_version, curr_fork_version,
                fork_epoch, out.as_ref(), &auth,
            )
        }
        #[cfg(feature = "experimental-suites")]
        cmd @ (Command::V25Status { .. }
        | Command::V25Pubkeys { .. }
        | Command::V25Init(_)
        | Command::V25Generate(_)
        | Command::V25Promote(_)
        | Command::V25Register(_)
        | Command::V25SignPop(_)
        | Command::V25Disable(_)
        | Command::V25ResetDpa(_)
        | Command::V25RotatePolicy(_)
        | Command::V25ExportEip8559(_)
        | Command::V25ImportEip8559(_)
        | Command::V25ImportValidator(_)
        | Command::V25EmergencyRecover(_)
        | Command::V25FinalizeTree(_)
        | Command::V25BuildWitness(_)) => execute_v25(cmd, override_transport),
    }
}

pub(crate) fn open_if_none(
    args: &TransportArgs,
    override_tr: Option<&dyn TeeTransport>,
) -> Result<Option<Box<dyn TeeTransport>>, String> {
    if override_tr.is_some() {
        return Ok(None);
    }
    if args.tee && args.http_url.is_some() {
        return Err("specify --tee OR --http-url, not both".into());
    }
    if args.tee {
        #[cfg(all(target_os = "linux", feature = "optee"))]
        {
            return Ok(Some(Box::new(
                tz_signer_http::transport::optee::OpteeTransport::open_uuid(&args.ta_uuid)
                    .map_err(|e| e.to_string())?,
            )));
        }
        #[cfg(not(all(target_os = "linux", feature = "optee")))]
        {
            return Err("--tee requires Linux + `--features optee` (`/dev/tee0`)".into());
        }
    }
    let url = args.http_url.as_deref().ok_or("specify --http-url <url> or --tee")?;
    let tls = TlsClientPaths {
        ca_cert: args.ca_cert.clone(),
        client_cert: args.client_cert.clone(),
        client_key: args.client_key.clone(),
    };
    Ok(Some(Box::new(UreqAdminTransport::new(url, &tls)?)))
}

pub(crate) fn fetch_status_and_pubkeys(
    tr: &dyn TeeTransport,
) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), String> {
    let st: StatusResponse = invoke_ta_empty(tr, CMD_GET_STATUS)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{e:?}"))?;
    let pks: GetPubkeysResponse = if st.initialized {
        invoke_ta_empty(tr, CMD_GET_PUBKEYS)
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{e:?}"))?
    } else {
        GetPubkeysResponse { validators: Vec::new() }
    };
    Ok((st, pks.validators))
}

fn dispatch_admin(
    tr: &dyn TeeTransport,
    auth: &AdminAuthArgs,
    action: &AdminAction,
) -> Result<AdminResponse, String> {
    let (st, _) = fetch_status_and_pubkeys(tr)?;
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    dispatch_admin_with_status(tr, &st, nonce, auth, action)
}

pub(crate) fn dispatch_admin_with_status(
    tr: &dyn TeeTransport,
    st: &StatusResponse,
    nonce: u64,
    auth: &AdminAuthArgs,
    action: &AdminAction,
) -> Result<AdminResponse, String> {
    let signers = auth
        .signers
        .iter()
        .map(|s| load_signer_spec(s))
        .collect::<Result<Vec<_>, _>>()?;
    let frame = sign_admin_action(
        &st.genesis_validators_root,
        st.chain_id,
        st.network_class,
        nonce,
        action,
        &signers,
    )?;
    let raw = tr.invoke(CMD_ADMIN, &frame).map_err(|e| e.to_string())?;
    decode_ta_result::<AdminResponse>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_ADMIN failed: {e:?}"))
}

pub(crate) fn format_validator_info(v: &ValidatorPubkeyInfo) -> Value {
    json!({
        "slot_id": v.slot_id.0,
        "scheme_id": format!("0x{:04x}", v.scheme_id),
        "bls_pk": v.bls_pk.map(|b| encode_hex_0x(&b)),
        "tombstoned": v.tombstoned,
        "dpa_locked": v.dpa_locked,
    })
}

fn format_status_value(st: &StatusResponse, pks: &[ValidatorPubkeyInfo]) -> Value {
    json!({
        "initialized": st.initialized,
        "genesis_validators_root": encode_hex_0x(&st.genesis_validators_root),
        "chain_id": st.chain_id,
        "network_class": format!("{:?}", st.network_class),
        "admin_nonce": st.admin_nonce,
        "admin_set_hash": encode_hex_0x(&st.admin_set_hash),
        "import_x25519_pk": encode_hex_0x(&st.import_x25519_pk),
        "epoch_lease": { "min_epoch": st.epoch_lease.min_epoch, "max_epoch": st.epoch_lease.max_epoch },
        "slot_count": st.slot_count,
        "active_slot_count": st.active_slot_count,
        "locked_dpa_count": st.locked_dpa_count,
        "validators": pks.iter().map(format_validator_info).collect::<Vec<_>>(),
    })
}

pub(crate) fn parse_network(s: &str) -> Result<NetworkClass, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(NetworkClass::Mainnet),
        "testnet" => Ok(NetworkClass::Testnet),
        _ => Err(format!("invalid --network '{s}' (mainnet|testnet)")),
    }
}

pub(crate) fn parse_preset(s: &str) -> Result<NetworkPreset, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(NetworkPreset::Mainnet),
        "minimal" => Ok(NetworkPreset::Minimal),
        _ => Err(format!("invalid --preset '{s}' (mainnet|minimal)")),
    }
}
