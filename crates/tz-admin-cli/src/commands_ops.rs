//! Subcommand execution helpers for `backup`, `warm`, `skip-ahead-recover`,
//! `presigned-exit`, and `admin-keygen`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::{
    AdminAction, AdminResponse, EpochLease, Fork, ForkInfo, LeafRegionBounds, LeafRegionId,
    ValidatorSlotId, VoluntaryExit, C_OFFSET_TA_FALLBACK,
};
use zeroize::Zeroizing;

use crate::ceremony::{
    format_presigned_exit_file, parse_hex_fixed, random_bytes_32, AdminKeyFile,
};
use crate::cli::{AdminAuthArgs, TransportArgs};
use crate::client::write_private_file_atomic;
use crate::commands::{
    dispatch_admin_with_status, fetch_status_and_pubkeys, load_or_warm_witness,
};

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

pub(crate) fn run_admin_keygen(out: &Path, pq: bool, force: bool) -> Result<Value, String> {
    if !force && out.symlink_metadata().is_ok() {
        return Err(format!("refusing to overwrite '{}' without --force", out.display()));
    }
    let ed_seed = random_bytes_32()?;
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    #[cfg(not(test))]
    let (xmss_seed_hex, xmss_pk): (Option<String>, Option<[u8; 32]>) = {
        if pq { return Err("legacy hybrid admin key generation disabled".into()); }
        (None, None)
    };
    #[cfg(test)]
    let (xmss_seed_hex, xmss_pk) = if pq {
        let xs = random_bytes_32()?;
        let (_, xpk) = lean_xmss::key_gen(&xs);
        (Some(hex::encode(xs.as_slice())), Some(xpk.to_bytes()))
    } else {
        (None, None)
    };
    let kf = AdminKeyFile {
        ed25519_seed_hex: hex::encode(ed_seed.as_slice()),
        xmss_seed_hex,
        xmss_log_lifetime: None,
    };
    let serialized = Zeroizing::new(serde_json::to_string_pretty(&kf).map_err(|e| e.to_string())?);
    write_private_file_atomic(out, serialized.as_bytes())?;
    Ok(json!({
        "ed25519_pk": encode_hex_0x(&ed_pk),
        "xmss_pk": xmss_pk.as_ref().map(|x| encode_hex_0x(x)),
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

pub(crate) fn run_warm(
    tr: &dyn TeeTransport,
    slot_id: u16,
    cache_dir: &Path,
    bottom_trees: &[u16],
    vrf_chunks: &[u64],
) -> Result<Value, String> {
    let (st, pks) = fetch_status_and_pubkeys(tr)?;
    let sid = ValidatorSlotId(slot_id);
    let info = pks.iter().find(|v| v.slot_id == sid).ok_or("unknown validator slot_id")?;
    let gvr = st.genesis_validators_root;
    let cache = WitnessCache::new(cache_dir).map_err(|e| e.to_string())?;
    let mut warmed_bots = Vec::new();
    let mut warmed_vrfs = Vec::new();
    let mut final_xmss_pk = info.xmss_pk;

    if let Some(pp) = info.xmss_public_param {
        let top_ok = info.xmss_root_finalized
            && final_xmss_pk.is_some_and(|pk| cache.verify_top_on_disk(sid, &gvr, &pk).is_ok());
        let xmss_pk = if top_ok {
            final_xmss_pk.unwrap()
        } else {
            let pk = cache.warm_top_tree(tr, sid, &gvr, &pp, None).map_err(|e| e.to_string())?;
            final_xmss_pk = Some(pk);
            pk
        };
        let mut seen = HashSet::new();
        for &ti in bottom_trees {
            if !seen.insert(ti) { continue; }
            if cache.verify_bottom_on_disk(sid, ti, &gvr, &xmss_pk).is_err() {
                cache.warm_bottom_tree(tr, sid, ti, &gvr, &xmss_pk, None).map_err(|e| e.to_string())?;
                warmed_bots.push(ti);
            }
        }
    } else if !bottom_trees.is_empty() {
        return Err("validator slot has no XMSS key".into());
    }

    let mut seen_vrf = HashSet::new();
    for &ci in vrf_chunks {
        if !seen_vrf.insert(ci) { continue; }
        let sealed = info.vrf_roots.iter().flatten().find(|(c, _)| *c == ci).map(|(_, r)| *r);
        let vrf_ok = sealed.is_some_and(|r| cache.verify_vrf_on_disk(sid, ci, &gvr, &r).is_ok());
        if !vrf_ok {
            cache.warm_vrf_chunk(tr, sid, ci, &gvr, None).map_err(|e| e.to_string())?;
            warmed_vrfs.push(ci);
        }
    }

    Ok(json!({
        "ok": true,
        "slot_id": slot_id,
        "xmss_pk": final_xmss_pk.map(|x| encode_hex_0x(&x)),
        "warmed_bottom_trees": warmed_bots,
        "warmed_vrf_chunks": warmed_vrfs,
    }))
}

fn validate_region_leaf(flag: &str, val: Option<u32>, bounds: LeafRegionBounds) -> Result<(), String> {
    if let Some(m) = val {
        if m <= bounds.start || m > bounds.end {
            return Err(format!(
                "{flag}={m} is outside valid skip-ahead range ({}..={}); pass an absolute leaf index, not a relative epoch/slot (values <= {} silently no-op in TA)",
                bounds.start + 1,
                bounds.end,
                bounds.start,
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_skip_ahead_recover(
    tr: &dyn TeeTransport,
    slot_id: u16,
    min_epoch: u64,
    max_epoch: u64,
    min_att_leaf: Option<u32>,
    min_slot_leaf: Option<u32>,
    min_gen_leaf: Option<u32>,
    min_bid_leaf: Option<u32>,
    min_vrf_slot: Option<u64>,
    reset_dpa_strikes: bool,
    auth: &AdminAuthArgs,
) -> Result<Value, String> {
    if min_epoch > max_epoch {
        return Err(format!("invalid EpochLease: min_epoch ({min_epoch}) > max_epoch ({max_epoch})"));
    }
    let (st, _) = fetch_status_and_pubkeys(tr)?;
    let b = st.region_bounds;
    validate_region_leaf("--min-att-leaf", min_att_leaf, b[LeafRegionId::Attestation as usize])?;
    validate_region_leaf("--min-slot-leaf", min_slot_leaf, b[LeafRegionId::SlotDuty as usize])?;
    validate_region_leaf("--min-gen-leaf", min_gen_leaf, b[LeafRegionId::General as usize])?;
    validate_region_leaf("--min-bid-leaf", min_bid_leaf, b[LeafRegionId::BuilderBid as usize])?;

    crate::diag::write_stderr_line_best_effort(&format!(
        "[tz-admin-cli] WARNING: skip-ahead-recover updates the vault-wide EpochLease [{min_epoch}, {max_epoch}] for ALL slots and does NOT advance BLS EIP-3076 slashing watermarks."
    ));
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let action = AdminAction::SkipAheadRecover {
        slot_id: ValidatorSlotId(slot_id),
        new_lease: EpochLease { min_epoch, max_epoch },
        min_att_leaf,
        min_slot_leaf,
        min_gen_leaf,
        min_bid_leaf,
        min_vrf_slot,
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
    transport: &TransportArgs,
    slot_id: u16,
    epoch: u64,
    validator_index: u64,
    prev_fork_version: Option<String>,
    curr_fork_version: Option<String>,
    fork_epoch: u64,
    cache_dir: Option<&PathBuf>,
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
    let info = pks.iter().find(|v| v.slot_id == sid).ok_or("unknown validator slot_id")?;
    let xmss_witness = if info.xmss_pk.is_some() || info.xmss_public_param.is_some() {
        let gen_start = st.region_bounds[LeafRegionId::General as usize].start;
        let leaf = info.gen_next_leaf.max(gen_start + 1);
        Some((load_or_warm_witness(tr, transport, cache_dir, &st.genesis_validators_root, info, leaf)?, C_OFFSET_TA_FALLBACK))
    } else {
        None
    };

    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let fork_info = ForkInfo {
        fork: Fork { previous_version: prev_fv, current_version: curr_fv, epoch: fork_epoch },
        genesis_validators_root: st.genesis_validators_root,
    };
    let action = AdminAction::SignPreSignedExit {
        slot_id: sid,
        fork_info,
        voluntary_exit: VoluntaryExit { epoch, validator_index },
        xmss_witness,
    };
    let resp = dispatch_admin_with_status(tr, &st, nonce, auth, &action)?;
    let AdminResponse::PreSignedExit { slot_id, signing_root, bls_signature, xmss_signature } = resp else {
        return Err("unexpected AdminResponse".into());
    };
    if let Some(p) = out {
        let content = format_presigned_exit_file(
            epoch,
            validator_index,
            &signing_root,
            bls_signature.as_deref(),
            xmss_signature.as_ref().map(|(l, s)| (*l, s.as_slice())),
        )?;
        write_private_file_atomic(p, content.as_bytes())?;
    }
    Ok(json!({
        "slot_id": slot_id.0,
        "signing_root": encode_hex_0x(&signing_root),
        "bls_signature": bls_signature.as_deref().map(encode_hex_0x),
        "xmss_signature": xmss_signature.as_ref().map(|(l, s)| json!({"leaf_index": l, "signature": encode_hex_0x(s)})),
    }))
}
