//! V5 handover validator import (`v25-import-validator`) and audited emergency skip-ahead
//! recovery (`v25-emergency-recover`) subcommand handlers.

use serde_json::{json, Value};
use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{decode_ta_result, TeeTransport};
use tz_signer_wire::commands::IMPORT_KEY_V5_DOMAIN;
use tz_signer_wire::pq_v25::{AdminActionV25, AdminResponseV25, V5_MAX_CLOSED_INTERVALS};
use tz_signer_wire::pq_v25_ext::Eip8559IntervalV25;
use tz_signer_wire::pq_v25_handover::{
    EmergencySkipAheadRecoverV25, ImportValidatorV25, V5KeyImportSecret,
};
use tz_signer_wire::{EpochLease, CMD_ADMIN_V25};
use zeroize::Zeroizing;

use crate::ceremony::{load_signer_spec, parse_hex_fixed, random_bytes_32};
use crate::cli_v25::{V25EmergencyRecoverArgs, V25ImportValidatorArgs};
use crate::commands_v25::{
    dispatch_v25_admin, fetch_compat_status, fetch_v25_status, parse_erc8517_role, parse_v5_mode,
};
use crate::secret_input::{load_optional_secret_hex32, read_secret_hex32_file};
use crate::v25_admin_signer::sign_v25_admin_action_confirmed;

fn parse_skip_range(spec: &str) -> Result<Eip8559IntervalV25, String> {
    let (a, b) = spec
        .split_once(':')
        .ok_or_else(|| format!("invalid --skip-range '{spec}' (expected FIRST:LAST)"))?;
    let first = a
        .parse::<u32>()
        .map_err(|_| format!("invalid --skip-range start '{a}'"))?;
    let last = b
        .parse::<u32>()
        .map_err(|_| format!("invalid --skip-range end '{b}'"))?;
    if first > last {
        return Err(format!("invalid --skip-range '{spec}': first ({first}) > last ({last})"));
    }
    Ok(Eip8559IntervalV25 { first, last })
}

pub(crate) fn run_v25_import_validator(
    tr: &dyn TeeTransport,
    args: &V25ImportValidatorArgs,
) -> Result<Value, String> {
    let st_v25 = fetch_v25_status(tr)?;
    if !st_v25.boot_state.is_operational() {
        return Err(format!(
            "V5 TA is not operational (boot_state={:?}, storage_fault={:?})",
            st_v25.boot_state, st_v25.storage_fault
        ));
    }
    let import_x25519_pk = st_v25
        .import_x25519_pk
        .ok_or_else(|| "V5 TA did not report import_x25519_pk".to_string())?;
    let device_attest_pk = st_v25
        .device_attest_pk
        .filter(|pk| *pk != [0u8; 32])
        .ok_or_else(|| "V5 TA did not report non-zero device_attest_pk".to_string())?;
    let init_id = st_v25
        .init_id
        .filter(|id| *id != [0u8; 32])
        .ok_or_else(|| "V5 TA did not report non-zero init_id".to_string())?;

    let xmss_seed = read_secret_hex32_file(&args.xmss_seed_file, "xmss-seed")?;
    let bls_sk = args
        .bls_sk_file
        .as_deref()
        .map(|p| read_secret_hex32_file(p, "bls-sk"))
        .transpose()?;
    let vrf_seed = args
        .vrf_seed_file
        .as_deref()
        .map(|p| read_secret_hex32_file(p, "vrf-seed"))
        .transpose()?;
    let pq_psk = load_optional_secret_hex32(
        args.pq_psk_file.as_deref(),
        args.pq_psk_stdin,
        "pq-psk",
    )?;
    if st_v25.has_import_pq_psk && pq_psk.is_none() {
        return Err(
            "TA has import_pq_psk configured; pass --pq-psk-file or --pq-psk-stdin".into(),
        );
    }
    let effective_psk = pq_psk.as_deref().copied().unwrap_or(init_id);

    let expected_source_device_pk = args
        .expected_source_device_pk
        .as_deref()
        .map(|s| parse_hex_fixed::<32>(s, "expected-source-device-pk"))
        .transpose()?;

    let nonce = match args.auth.nonce {
        Some(n) => n,
        None => st_v25
            .v25_admin_nonce
            .checked_add(1)
            .ok_or_else(|| "v25_admin_nonce overflow".to_string())?,
    };
    let compat = fetch_compat_status(tr)?;

    let secret = V5KeyImportSecret {
        xmss_seed: *xmss_seed,
        bls_sk: bls_sk.as_deref().copied(),
        vrf_seed: vrf_seed.as_deref().copied(),
    };
    let plaintext = Zeroizing::new(
        postcard::to_allocvec(&secret).map_err(|e| format!("encode V5KeyImportSecret: {e}"))?,
    );
    let eph_sk = random_bytes_32()?;
    let (ephemeral_x25519_pk, ciphertext) = encrypt_pq_envelope(
        IMPORT_KEY_V5_DOMAIN,
        &eph_sk,
        &import_x25519_pk,
        &effective_psk,
        plaintext.as_slice(),
        &compat.genesis_validators_root,
        compat.chain_id,
        compat.network_class,
        nonce,
    )
    .map_err(|e| format!("encrypt V5KeyImportSecret: {e}"))?;

    let req = ImportValidatorV25 {
        slot_id: args.slot_id,
        log_lifetime: args.log_lifetime,
        mode: parse_v5_mode(&args.mode)?,
        role: parse_erc8517_role(&args.role)?,
        erc8517_account: args.erc8517_account,
        expected_source_device_pk,
        ephemeral_x25519_pk,
        ciphertext,
    };
    req.validate_shape()
        .map_err(|e| format!("invalid ImportValidatorV25: {e:?}"))?;

    let signers = args
        .auth
        .signers
        .iter()
        .map(|s| load_signer_spec(s))
        .collect::<Result<Vec<_>, _>>()?;
    let frame = sign_v25_admin_action_confirmed(
        &device_attest_pk,
        &init_id,
        &compat.genesis_validators_root,
        compat.chain_id,
        compat.network_class,
        nonce,
        &st_v25.admin_xmss_last_leaves,
        &args.auth.confirm_xmss_leaf_jump,
        &AdminActionV25::ImportValidator(req),
        &signers,
    )?;
    let raw = tr.invoke(CMD_ADMIN_V25, &frame).map_err(|e| e.to_string())?;
    let resp = decode_ta_result::<AdminResponseV25>(&raw)
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("CMD_ADMIN_V25 ImportValidator failed: {e:?}"))?;

    match resp {
        AdminResponseV25::ValidatorGenerated(info) => Ok(json!({
            "slot_id": info.slot_id.0,
            "bls_pk": info.bls_pk.map(|b| encode_hex_0x(&b)),
            "xmss_pk": info.xmss_pk.as_ref().map(|x| encode_hex_0x(x.as_bytes())),
            "vrf_root": info.vrf_root.map(|r| encode_hex_0x(&r)),
            "xmss_root_finalized": info.xmss_root_finalized,
            "handover_locked": true,
            "ceremony_initialized": false,
            "v25_admin_nonce": nonce,
        })),
        AdminResponseV25::CeremonyInitialized { slot_id } => Ok(json!({
            "slot_id": slot_id,
            "handover_locked": true,
            "ceremony_initialized": true,
            "v25_admin_nonce": nonce,
        })),
        _ => Err("unexpected AdminResponseV25 for ImportValidator".into()),
    }
}

pub(crate) fn run_v25_emergency_recover(
    tr: &dyn TeeTransport,
    args: &V25EmergencyRecoverArgs,
) -> Result<Value, String> {
    if !args.confirm_dead_board_no_tombstone {
        return Err(
            "refusing emergency skip-ahead recovery without --confirm-dead-board-no-tombstone \
             (NOTE: for Mode::Orbit slots, --skip-range MUST start at 0 and strictly cover every \
             leaf ever signed by the destroyed board plus minimum epoch/target bounds)"
                .into(),
        );
    }
    if args.skip_ranges.is_empty() || args.skip_ranges.len() > V5_MAX_CLOSED_INTERVALS {
        return Err(format!(
            "expected 1..={V5_MAX_CLOSED_INTERVALS} --skip-range entries, got {}",
            args.skip_ranges.len()
        ));
    }
    let skip_closed_intervals = args
        .skip_ranges
        .iter()
        .map(|s| parse_skip_range(s))
        .collect::<Result<Vec<_>, _>>()?;
    let recovery_id = match args.recovery_id.as_deref() {
        Some(hex_str) => parse_hex_fixed::<32>(hex_str, "recovery-id")?,
        None => *random_bytes_32()?,
    };
    let req = EmergencySkipAheadRecoverV25 {
        slot_id: args.slot_id,
        recovery_id,
        skip_closed_intervals,
        new_lease: EpochLease { min_epoch: args.min_epoch, max_epoch: args.max_epoch },
        min_block_slot: args.min_block_slot,
        min_source_epoch: args.min_source_epoch,
        min_target_epoch: args.min_target_epoch,
    };
    req.validate_shape()
        .map_err(|e| format!("invalid EmergencySkipAheadRecoverV25: {e:?}"))?;

    let (resp, nonce) = dispatch_v25_admin(
        tr,
        &args.auth,
        &AdminActionV25::EmergencySkipAheadRecover(req),
    )?;
    let AdminResponseV25::EmergencyRecovered {
        slot_id,
        skipped_leaf_count,
        merged_interval_count,
        new_lease,
        manifest_gen,
    } = resp
    else {
        return Err("unexpected AdminResponseV25 for EmergencySkipAheadRecover".into());
    };
    Ok(json!({
        "slot_id": slot_id,
        "recovery_id": encode_hex_0x(&recovery_id),
        "skipped_leaf_count": skipped_leaf_count,
        "merged_interval_count": merged_interval_count,
        "new_lease": { "min_epoch": new_lease.min_epoch, "max_epoch": new_lease.max_epoch },
        "manifest_gen": manifest_gen,
        "v25_admin_nonce": nonce,
    }))
}
