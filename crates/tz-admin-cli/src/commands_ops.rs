//! Subcommand execution helpers for `import` (incl. `--backup` restore), `backup`, `warm`,
//! `skip-ahead-recover`, `presigned-exit`, and `admin-keygen`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::{
    AdminAction, AdminResponse, Bytes32, EpochLease, Fork, ForkInfo, KeyImportSecret,
    LeafRegionBounds, LeafRegionId, NetworkClass, ValidatorSlotId, VoluntaryExit,
    C_OFFSET_TA_FALLBACK, MAX_BATCH_SIZE, SCHEME_BLS, SCHEME_DUAL_BLS_XMSS, SCHEME_LEAN_XMSS,
};
use zeroize::Zeroizing;

use crate::ceremony::{
    decrypt_backup_payload, format_presigned_exit_file, parse_hex_fixed, random_bytes_32,
    seal_key_import_bundle, AdminKeyFile,
};
use crate::cli::{AdminAuthArgs, TransportArgs};
use crate::client::{load_secret_hex32, load_secret_string, write_private_file_atomic};
use crate::commands::{
    dispatch_admin_with_status, fetch_status_and_pubkeys, format_validator_info,
    load_or_warm_witness, parse_network,
};
use crate::eip2335::decrypt_keystore_json;

#[derive(Deserialize)]
struct BackupFileJson {
    version: u32,
    genesis_validators_root: String,
    chain_id: u64,
    network_class: String,
    admin_nonce: u64,
    ephemeral_x25519_pk: String,
    ciphertext: String,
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_import(
    tr: &dyn TeeTransport,
    keystore: Option<PathBuf>,
    password: Option<String>,
    bls_sk: Option<String>,
    xmss_seed: Option<String>,
    vrf_seed: Option<String>,
    vrf_chunk_idx: u64,
    backup: Option<PathBuf>,
    backup_x25519_sk: Option<String>,
    backup_pq_psk: Option<String>,
    pq_psk: String,
    auth: &AdminAuthArgs,
) -> Result<Value, String> {
    let dest_psk = load_secret_hex32(&pq_psk, "pq-psk")?;

    if let Some(backup_path) = backup {
        if keystore.is_some() || bls_sk.is_some() || xmss_seed.is_some() || vrf_seed.is_some() {
            return Err("--backup cannot be combined with --keystore, --bls-sk, --xmss-seed, or --vrf-seed".into());
        }
        let sk_spec = backup_x25519_sk.as_deref().ok_or("--backup requires --backup-x25519-sk <secret_src>")?;
        let recipient_sk = load_secret_hex32(sk_spec, "backup-x25519-sk")?;
        let src_psk = match backup_pq_psk.as_deref() {
            Some(spec) => load_secret_hex32(spec, "backup-pq-psk")?,
            None => dest_psk.clone(),
        };
        let raw_json = fs::read_to_string(&backup_path)
            .map_err(|e| format!("read backup '{}': {e}", backup_path.display()))?;
        let bf: BackupFileJson =
            serde_json::from_str(&raw_json).map_err(|e| format!("parse backup JSON: {e}"))?;
        if bf.version != 4 {
            return Err(format!("unsupported backup version {} (expected 4)", bf.version));
        }
        let (mut st, _) = fetch_status_and_pubkeys(tr)?;
        let bk_gvr = parse_hex_fixed::<32>(&bf.genesis_validators_root, "backup.genesis_validators_root")?;
        let bk_net: NetworkClass = parse_network(&bf.network_class)?;
        if bk_gvr != st.genesis_validators_root || bf.chain_id != st.chain_id || bk_net != st.network_class {
            return Err("backup network/chain lock (gvr, chain_id, network_class) does not match target TA".into());
        }
        let eph_pk = parse_hex_fixed::<32>(&bf.ephemeral_x25519_pk, "backup.ephemeral_x25519_pk")?;
        let ct = parse_hex_vec(&bf.ciphertext, "backup.ciphertext").map_err(|e| e.0)?;
        let pt = decrypt_backup_payload(
            &recipient_sk, &src_psk, &eph_pk, &ct, &bk_gvr, bf.chain_id, bk_net, bf.admin_nonce,
        )?;
        let (entries, rest) = postcard::take_from_bytes::<Vec<(u16, KeyImportSecret)>>(pt.as_slice())
            .map_err(|e| format!("decode decrypted backup payload: {e}"))?;
        if !rest.is_empty() {
            return Err("trailing bytes in decrypted backup payload".into());
        }
        let live: Vec<(u16, KeyImportSecret)> = entries
            .into_iter()
            .filter(|(_, s)| s.bls_sk.is_some() || s.xmss_seed.is_some() || s.vrf_seed.is_some())
            .collect();
        if live.is_empty() {
            return Err("backup contains no restorable validator keys".into());
        }

        let mut all_imported = Vec::with_capacity(live.len());
        let mut next_nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
        for (chunk_idx, chunk) in live.chunks(MAX_BATCH_SIZE).enumerate() {
            if chunk_idx > 0 {
                let (fresh_st, _) = fetch_status_and_pubkeys(tr)?;
                st = fresh_st;
                next_nonce = st.admin_nonce + 1;
            }
            let mut bundles = Vec::with_capacity(chunk.len());
            for (scheme_id, secret) in chunk {
                bundles.push(seal_key_import_bundle(
                    *scheme_id, secret, &st.import_x25519_pk, &dest_psk,
                    &st.genesis_validators_root, st.chain_id, st.network_class, next_nonce,
                )?);
            }
            let resp = dispatch_admin_with_status(
                tr, &st, next_nonce, auth, &AdminAction::ImportEncryptedKeys { bundles },
            )?;
            let AdminResponse::KeysImported(infos) = resp else {
                return Err("unexpected AdminResponse".into());
            };
            all_imported.extend(infos.iter().map(format_validator_info));
        }
        return Ok(json!({ "imported": all_imported, "restored_from_backup": true }));
    }

    let (st, _) = fetch_status_and_pubkeys(tr)?;
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let bls_opt: Option<Zeroizing<Bytes32>> = if let Some(ks_path) = keystore {
        let raw = fs::read_to_string(&ks_path).map_err(|e| format!("read keystore: {e}"))?;
        let pw = load_secret_string(password.as_deref().ok_or("--keystore requires --password <src>")?, "password")?;
        Some(decrypt_keystore_json(&raw, &pw)?.secret_key)
    } else if let Some(spec) = bls_sk {
        let sk = load_secret_hex32(&spec, "bls-sk")?;
        BlsSecretKey::from_bytes(&sk).map_err(|e| format!("invalid BLS sk: {e}"))?;
        Some(sk)
    } else {
        None
    };
    let xmss_opt = xmss_seed.as_deref().map(|s| load_secret_hex32(s, "xmss-seed")).transpose()?;
    let vrf_opt = vrf_seed.as_deref().map(|s| load_secret_hex32(s, "vrf-seed")).transpose()?;
    let scheme_id = match (bls_opt.is_some(), xmss_opt.is_some()) {
        (true, true) => SCHEME_DUAL_BLS_XMSS,
        (true, false) => SCHEME_BLS,
        (false, true) => SCHEME_LEAN_XMSS,
        (false, false) => return Err("import requires --keystore, --bls-sk, --xmss-seed, or --backup".into()),
    };
    let secret = KeyImportSecret {
        bls_sk: bls_opt.as_deref().copied(),
        xmss_seed: xmss_opt.as_deref().copied(),
        xmss_pk: None,
        vrf_seed: vrf_opt.as_deref().copied(),
        vrf_root: None,
        vrf_chunk_idx,
    };
    let bundle = seal_key_import_bundle(
        scheme_id, &secret, &st.import_x25519_pk, &dest_psk,
        &st.genesis_validators_root, st.chain_id, st.network_class, nonce,
    )?;
    let resp = dispatch_admin_with_status(
        tr, &st, nonce, auth, &AdminAction::ImportEncryptedKeys { bundles: vec![bundle] },
    )?;
    let AdminResponse::KeysImported(infos) = resp else {
        return Err("unexpected AdminResponse".into());
    };
    Ok(json!({ "imported": infos.iter().map(format_validator_info).collect::<Vec<_>>() }))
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

    eprintln!(
        "[tz-admin-cli] WARNING: skip-ahead-recover updates the vault-wide EpochLease [{min_epoch}, {max_epoch}] for ALL slots and does NOT advance BLS EIP-3076 slashing watermarks."
    );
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
