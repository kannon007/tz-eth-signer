//! Subcommand execution helpers for `backup`, `skip-ahead-recover`,
//! `presigned-exit`, and `admin-keygen`.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::{
    AdminAction, AdminResponse, EpochLease, Fork, ForkInfo, ValidatorSlotId, VoluntaryExit,
};
use zeroize::Zeroizing;

use crate::ceremony::{
    format_presigned_exit_file, parse_hex_fixed, random_bytes_32, AdminKeyFile,
};
use crate::cli::AdminAuthArgs;
use crate::client::write_private_file_atomic;
use crate::commands::{dispatch_admin_with_status, fetch_status_and_pubkeys};

#[derive(Deserialize)]
pub(crate) struct BackupFileJson {
    pub version: u32,
    pub genesis_validators_root: String,
    pub chain_id: u64,
    pub network_class: String,
    pub admin_nonce: u64,
    pub ephemeral_x25519_pk: String,
    pub ciphertext: String,
}

pub(crate) fn run_admin_keygen(out: &Path, force: bool) -> Result<Value, String> {
    if !force && out.symlink_metadata().is_ok() {
        return Err(format!("refusing to overwrite '{}' without --force", out.display()));
    }
    let ed_seed = random_bytes_32()?;
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let kf = AdminKeyFile {
        ed25519_seed_hex: hex::encode(ed_seed.as_slice()),
        xmss_seed_hex: None,
        xmss_log_lifetime: None,
    };
    let serialized = Zeroizing::new(serde_json::to_string_pretty(&kf).map_err(|e| e.to_string())?);
    write_private_file_atomic(out, serialized.as_bytes())?;
    Ok(json!({
        "ed25519_pk": encode_hex_0x(&ed_pk),
        "key_file": out.display().to_string(),
    }))
}

pub(crate) fn run_backup(
    tr: &dyn TeeTransport,
    recipient_x25519_pk: &str,
    out: Option<&Path>,
    auth: &AdminAuthArgs,
) -> Result<Value, String> {
    let (st, _) = fetch_status_and_pubkeys(tr)?;
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let rpk = parse_hex_fixed::<32>(recipient_x25519_pk, "recipient-x25519-pk")?;
    let resp = dispatch_admin_with_status(
        tr, &st, nonce, auth, &AdminAction::ExportEncryptedBackup { recipient_x25519_pk: rpk },
    )?;
    let AdminResponse::BackupExported { ephemeral_x25519_pk, ciphertext } = resp else {
        return Err("unexpected AdminResponse".into());
    };
    let val = json!({
        "version": 4,
        "genesis_validators_root": encode_hex_0x(&st.genesis_validators_root),
        "chain_id": st.chain_id,
        "network_class": format!("{:?}", st.network_class),
        "admin_nonce": nonce,
        "ephemeral_x25519_pk": encode_hex_0x(&ephemeral_x25519_pk),
        "ciphertext": encode_hex_0x(&ciphertext),
    });
    if let Some(p) = out {
        write_private_file_atomic(p, serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?.as_bytes())?;
    }
    Ok(val)
}

pub(crate) fn run_skip_ahead_recover(
    tr: &dyn TeeTransport,
    slot_id: u16,
    min_epoch: u64,
    max_epoch: u64,
    reset_dpa_strikes: bool,
    auth: &AdminAuthArgs,
) -> Result<Value, String> {
    if min_epoch > max_epoch {
        return Err(format!("invalid EpochLease: min_epoch ({min_epoch}) > max_epoch ({max_epoch})"));
    }
    let (st, _) = fetch_status_and_pubkeys(tr)?;
    crate::diag::write_stderr_line_checked(&format!(
        "[tz-admin-cli] WARNING: skip-ahead-recover updates the vault-wide EpochLease [{min_epoch}, {max_epoch}] for ALL slots and does NOT advance BLS EIP-3076 slashing watermarks."
    ))?;
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let action = AdminAction::SkipAheadRecover {
        slot_id: ValidatorSlotId(slot_id),
        new_lease: EpochLease { min_epoch, max_epoch },
        reset_dpa_strikes,
    };
    let resp = dispatch_admin_with_status(tr, &st, nonce, auth, &action)?;
    let AdminResponse::SkipAheadApplied { slot_id, new_lease } = resp else {
        return Err("unexpected AdminResponse".into());
    };
    Ok(json!({ "slot_id": slot_id.0, "min_epoch": new_lease.min_epoch, "max_epoch": new_lease.max_epoch }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_presigned_exit(
    tr: &dyn TeeTransport,
    slot_id: u16,
    epoch: u64,
    validator_index: u64,
    prev_fork_version: Option<String>,
    curr_fork_version: Option<String>,
    fork_epoch: u64,
    out: Option<&PathBuf>,
    auth: &AdminAuthArgs,
) -> Result<Value, String> {
    let (st, pks) = fetch_status_and_pubkeys(tr)?;
    let prev_fv = match prev_fork_version.as_deref() {
        Some(v) => parse_hex_fixed::<4>(v, "prev-fork-version")?,
        None => {
            if st.policy.capella_fork_version.is_none() {
                return Err("TA policy has no capella_fork_version; specify --prev-fork-version and --curr-fork-version explicitly".into());
            }
            st.genesis_fork_version
        }
    };
    let curr_fv = match curr_fork_version.as_deref() {
        Some(v) => parse_hex_fixed::<4>(v, "curr-fork-version")?,
        None => st.policy.capella_fork_version.ok_or(
            "TA policy has no capella_fork_version; specify --prev-fork-version and --curr-fork-version explicitly",
        )?,
    };

    let sid = ValidatorSlotId(slot_id);
    if !pks.iter().any(|v| v.slot_id == sid) {
        return Err("unknown validator slot_id".into());
    }
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let fork_info = ForkInfo {
        fork: Fork { previous_version: prev_fv, current_version: curr_fv, epoch: fork_epoch },
        genesis_validators_root: st.genesis_validators_root,
    };
    let action = AdminAction::SignPreSignedExit {
        slot_id: sid,
        fork_info,
        voluntary_exit: VoluntaryExit { epoch, validator_index },
    };
    let resp = dispatch_admin_with_status(tr, &st, nonce, auth, &action)?;
    let AdminResponse::PreSignedExit { slot_id, signing_root, bls_signature } = resp else {
        return Err("unexpected AdminResponse".into());
    };
    if let Some(p) = out {
        let content = format_presigned_exit_file(epoch, validator_index, bls_signature.as_deref())?;
        write_private_file_atomic(p, content.as_bytes())?;
    }
    Ok(json!({
        "slot_id": slot_id.0,
        "signing_root": encode_hex_0x(&signing_root),
        "bls_signature": bls_signature.as_deref().map(encode_hex_0x),
    }))
}
