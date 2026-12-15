//! Execution handlers for all `tz-admin-cli` commands (`init`, `admin-keygen`, `keygen`,
//! `export-pop`, `import`, `backup`, `update-lease`, `skip-ahead-recover`, `presigned-exit`, `status`).

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_http::api_types::{encode_eip8483_calldata, encode_hex_0x};
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::transport::{
    decode_ta_result, invoke_ta_empty, invoke_ta_typed, TeeTransport,
};
use tz_signer_wire::{
    AdminAction, AdminPolicy, AdminResponse, Bytes20, Bytes32, EpochLease, Fork, ForkInfo,
    GetPubkeysResponse, InitRequest, InitResponse, KeyImportSecret, LeafRegionBounds,
    LeafRegionId, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode, StatusResponse,
    ValidatorPubkeyInfo, ValidatorSlotId, VoluntaryExit, CMD_ADMIN, CMD_GET_PUBKEYS,
    CMD_GET_STATUS, CMD_INIT, C_OFFSET_TA_FALLBACK, SCHEME_BLS, SCHEME_DUAL_BLS_XMSS,
    SCHEME_LEAN_XMSS,
};
use zeroize::Zeroizing;

use crate::ceremony::{
    format_presigned_exit_json, load_signer_spec, parse_admin_key_spec, parse_hex_fixed,
    random_bytes_32, seal_key_import_bundle, sign_admin_action, AdminKeyFile,
};
use crate::cli::{AdminAuthArgs, Command, TransportArgs};
use crate::client::{
    load_secret_hex32, load_secret_string, write_private_file_atomic, TlsClientPaths,
    UreqAdminTransport,
};
use crate::eip2335::decrypt_keystore_json;

pub fn execute(cmd: Command, override_transport: Option<&dyn TeeTransport>) -> Result<Value, String> {
    match cmd {
        Command::AdminKeygen { out, pq, force } => run_admin_keygen(&out, pq, force),
        Command::Init {
            gvr, gfv, chain_id, network, preset, threshold, admin_keys, min_epoch, max_epoch,
            fee_recipients, allow_any_fee_recipient, max_gas_limit, capella_fork_version, pq_psk, transport,
        } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let mut allowlist = Vec::with_capacity(fee_recipients.len());
            for a in &fee_recipients { allowlist.push(parse_hex_fixed::<20>(a, "fee-recipient")? as Bytes20); }
            let signers = admin_keys.iter().map(|s| parse_admin_key_spec(s)).collect::<Result<Vec<_>, _>>()?;
            let req = InitRequest {
                genesis_validators_root: parse_hex_fixed(&gvr, "gvr")?,
                genesis_fork_version: parse_hex_fixed(&gfv, "gfv")?,
                chain_id,
                network_class: parse_network(&network)?,
                admin_policy: AdminPolicy { threshold, signers },
                policy: PolicyConfig {
                    preset: parse_preset(&preset)?,
                    capella_fork_version: capella_fork_version.as_deref().map(|v| parse_hex_fixed::<4>(v, "capella-fork-version")).transpose()?,
                    allow_any_fee_recipient,
                    fee_recipient_allowlist: allowlist,
                    max_gas_limit,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    pq_mode: PqConsensusMode::PqGasper8530,
                },
                epoch_lease: EpochLease { min_epoch, max_epoch },
                region_bounds: LeafRegionBounds::default_regions(),
                pq_psk: pq_psk.as_deref().map(|s| load_secret_hex32(s, "pq-psk").map(|z| *z)).transpose()?,
            };
            let resp: InitResponse = invoke_ta_typed(tr, CMD_INIT, &req)
                .map_err(|e| e.to_string())?.map_err(|e| format!("CMD_INIT failed: {e:?}"))?;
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
        Command::Keygen { scheme, with_vrf, inline_finalize_top, warm_cache_dir, warm_bottom_trees, warm_vrf_chunks, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let scheme_id = parse_scheme(&scheme)?;
            let resp = dispatch_admin(tr, &auth, &AdminAction::GenerateKey { scheme_id, with_vrf, inline_finalize_top })?;
            let AdminResponse::KeyGenerated(mut info) = resp else { return Err("unexpected AdminResponse".into()); };
            if let Some(dir) = warm_cache_dir {
                let cache = WitnessCache::new(&dir).map_err(|e| e.to_string())?;
                if let Some(pp) = info.xmss_public_param {
                    let pk = cache.warm_top_tree(tr, info.slot_id, &pp).map_err(|e| e.to_string())?;
                    info.xmss_pk = Some(pk);
                    info.xmss_root_finalized = true;
                    for ti in warm_bottom_trees {
                        cache.warm_bottom_tree(tr, info.slot_id, ti, &pp).map_err(|e| e.to_string())?;
                    }
                }
                for ci in warm_vrf_chunks {
                    cache.warm_vrf_chunk(tr, info.slot_id, ci).map_err(|e| e.to_string())?;
                }
            }
            Ok(format_validator_info(&info))
        }
        Command::ExportPop { slot_id, cache_dir, out, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let (st, pks) = fetch_status_and_pubkeys(tr)?;
            let sid = ValidatorSlotId(slot_id);
            let info = pks.iter().find(|v| v.slot_id == sid).ok_or("unknown validator slot_id")?;
            let pop_leaf = st.region_bounds[LeafRegionId::General as usize].start;
            let witness = load_or_warm_witness(tr, &transport, cache_dir.as_ref(), info, pop_leaf)?;
            let resp = dispatch_admin(tr, &auth, &AdminAction::SignEip8483Pop { slot_id: sid, witness, c_offset: C_OFFSET_TA_FALLBACK })?;
            let AdminResponse::Eip8483PopSigned { slot_id, pop_digest, bls_signature, xmss_leaf_index, xmss_signature } = resp else {
                return Err("unexpected AdminResponse".into());
            };
            let calldata = encode_eip8483_calldata(&pop_digest, bls_signature.as_deref(), xmss_leaf_index, &xmss_signature);
            let val = json!({
                "slot_id": slot_id.0,
                "pop_digest": encode_hex_0x(&pop_digest),
                "bls_signature": bls_signature.as_deref().map(encode_hex_0x),
                "xmss_leaf_index": xmss_leaf_index,
                "xmss_signature": encode_hex_0x(&xmss_signature),
                "calldata": encode_hex_0x(&calldata),
            });
            if let Some(p) = out { write_private_file_atomic(&p, serde_json::to_string_pretty(&val).unwrap().as_bytes())?; }
            Ok(val)
        }
        Command::Import { keystore, password, bls_sk, xmss_seed, vrf_seed, vrf_chunk_idx, pq_psk, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let (st, _) = fetch_status_and_pubkeys(tr)?;
            let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
            let psk = load_secret_hex32(&pq_psk, "pq-psk")?;
            let bls_opt: Option<Zeroizing<Bytes32>> = if let Some(ks_path) = keystore {
                let raw = fs::read_to_string(&ks_path).map_err(|e| format!("read keystore: {e}"))?;
                let pw = load_secret_string(password.as_deref().ok_or("--keystore requires --password <src>")?, "password")?;
                Some(decrypt_keystore_json(&raw, &pw)?.secret_key)
            } else if let Some(spec) = bls_sk {
                let sk = load_secret_hex32(&spec, "bls-sk")?;
                BlsSecretKey::from_bytes(&sk).map_err(|e| format!("invalid BLS sk: {e}"))?;
                Some(sk)
            } else { None };
            let xmss_opt = xmss_seed.as_deref().map(|s| load_secret_hex32(s, "xmss-seed")).transpose()?;
            let vrf_opt = vrf_seed.as_deref().map(|s| load_secret_hex32(s, "vrf-seed")).transpose()?;
            let scheme_id = match (bls_opt.is_some(), xmss_opt.is_some()) {
                (true, true) => SCHEME_DUAL_BLS_XMSS,
                (true, false) => SCHEME_BLS,
                (false, true) => SCHEME_LEAN_XMSS,
                (false, false) => return Err("import requires --keystore, --bls-sk, or --xmss-seed".into()),
            };
            let secret = KeyImportSecret {
                bls_sk: bls_opt.as_deref().copied(),
                xmss_seed: xmss_opt.as_deref().copied(),
                xmss_pk: None,
                vrf_seed: vrf_opt.as_deref().copied(),
                vrf_root: None,
                vrf_chunk_idx,
            };
            let bundle = seal_key_import_bundle(scheme_id, &secret, &st.import_x25519_pk, &psk, &st.genesis_validators_root, st.chain_id, st.network_class, nonce)?;
            let resp = dispatch_admin(tr, &auth, &AdminAction::ImportEncryptedKeys { bundles: vec![bundle] })?;
            let AdminResponse::KeysImported(infos) = resp else { return Err("unexpected AdminResponse".into()); };
            Ok(json!({ "imported": infos.iter().map(format_validator_info).collect::<Vec<_>>() }))
        }
        Command::Backup { recipient_x25519_pk, out, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let (st, _) = fetch_status_and_pubkeys(tr)?;
            let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
            let rpk = parse_hex_fixed::<32>(&recipient_x25519_pk, "recipient-x25519-pk")?;
            let resp = dispatch_admin(tr, &auth, &AdminAction::ExportEncryptedBackup { recipient_x25519_pk: rpk })?;
            let AdminResponse::BackupExported { ephemeral_x25519_pk, ciphertext } = resp else { return Err("unexpected AdminResponse".into()); };
            let val = json!({
                "version": 4,
                "genesis_validators_root": encode_hex_0x(&st.genesis_validators_root),
                "chain_id": st.chain_id,
                "network_class": format!("{:?}", st.network_class),
                "admin_nonce": nonce,
                "ephemeral_x25519_pk": encode_hex_0x(&ephemeral_x25519_pk),
                "ciphertext": encode_hex_0x(&ciphertext),
            });
            if let Some(p) = out { write_private_file_atomic(&p, serde_json::to_string_pretty(&val).unwrap().as_bytes())?; }
            Ok(val)
        }
        Command::UpdateLease { min_epoch, max_epoch, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let resp = dispatch_admin(tr, &auth, &AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch, max_epoch } })?;
            let AdminResponse::LeaseUpdated(l) = resp else { return Err("unexpected AdminResponse".into()); };
            Ok(json!({ "min_epoch": l.min_epoch, "max_epoch": l.max_epoch }))
        }
        Command::SkipAheadRecover { slot_id, min_epoch, max_epoch, min_att_leaf, min_slot_leaf, min_gen_leaf, min_bid_leaf, min_vrf_slot, reset_dpa_strikes, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let action = AdminAction::SkipAheadRecover {
                slot_id: ValidatorSlotId(slot_id), new_lease: EpochLease { min_epoch, max_epoch },
                min_att_leaf, min_slot_leaf, min_gen_leaf, min_bid_leaf, min_vrf_slot, reset_dpa_strikes,
            };
            let resp = dispatch_admin(tr, &auth, &action)?;
            let AdminResponse::SkipAheadApplied { slot_id, new_lease } = resp else { return Err("unexpected AdminResponse".into()); };
            Ok(json!({ "slot_id": slot_id.0, "min_epoch": new_lease.min_epoch, "max_epoch": new_lease.max_epoch }))
        }
        Command::PresignedExit { slot_id, epoch, validator_index, prev_fork_version, curr_fork_version, fork_epoch, cache_dir, out, auth, transport } => {
            let owned = open_if_none(&transport, override_transport)?;
            let tr = override_transport.unwrap_or_else(|| owned.as_deref().unwrap());
            let (st, pks) = fetch_status_and_pubkeys(tr)?;
            let sid = ValidatorSlotId(slot_id);
            let info = pks.iter().find(|v| v.slot_id == sid).ok_or("unknown validator slot_id")?;
            let xmss_witness = if info.xmss_pk.is_some() {
                let gen_start = st.region_bounds[LeafRegionId::General as usize].start;
                let leaf = info.gen_next_leaf.max(gen_start + 1);
                Some((load_or_warm_witness(tr, &transport, cache_dir.as_ref(), info, leaf)?, C_OFFSET_TA_FALLBACK))
            } else { None };
            let fork_info = ForkInfo {
                fork: Fork { previous_version: parse_hex_fixed(&prev_fork_version, "prev")?, current_version: parse_hex_fixed(&curr_fork_version, "curr")?, epoch: fork_epoch },
                genesis_validators_root: st.genesis_validators_root,
            };
            let action = AdminAction::SignPreSignedExit { slot_id: sid, fork_info, voluntary_exit: VoluntaryExit { epoch, validator_index }, xmss_witness };
            let resp = dispatch_admin(tr, &auth, &action)?;
            let AdminResponse::PreSignedExit { slot_id, signing_root, bls_signature, xmss_signature } = resp else { return Err("unexpected AdminResponse".into()); };
            if let (Some(p), Some(ref bsig)) = (out.as_ref(), bls_signature.as_ref()) {
                if bsig.len() == 96 {
                    let mut fixed = [0u8; 96];
                    fixed.copy_from_slice(bsig);
                    write_private_file_atomic(p, format_presigned_exit_json(epoch, validator_index, &fixed).as_bytes())?;
                }
            }
            Ok(json!({
                "slot_id": slot_id.0,
                "signing_root": encode_hex_0x(&signing_root),
                "bls_signature": bls_signature.as_deref().map(encode_hex_0x),
                "xmss_signature": xmss_signature.as_ref().map(|(l, s)| json!({"leaf_index": l, "signature": encode_hex_0x(s)})),
            }))
        }
    }
}

fn run_admin_keygen(out: &PathBuf, pq: bool, force: bool) -> Result<Value, String> {
    if !force && out.symlink_metadata().is_ok() {
        return Err(format!("refusing to overwrite '{}' without --force", out.display()));
    }
    let ed_seed = random_bytes_32()?;
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let (xmss_seed_hex, xmss_pk) = if pq {
        let xs = random_bytes_32()?;
        let (_, xpk) = lean_xmss::key_gen(&xs);
        (Some(hex::encode(xs.as_slice())), Some(xpk.to_bytes()))
    } else { (None, None) };
    let kf = AdminKeyFile { ed25519_seed_hex: hex::encode(ed_seed.as_slice()), xmss_seed_hex };
    let serialized = Zeroizing::new(serde_json::to_string_pretty(&kf).map_err(|e| e.to_string())?);
    write_private_file_atomic(out, serialized.as_bytes())?;
    Ok(json!({
        "ed25519_pk": encode_hex_0x(&ed_pk),
        "xmss_pk": xmss_pk.as_ref().map(|x| encode_hex_0x(x)),
        "key_file": out.display().to_string(),
    }))
}

fn open_if_none(args: &TransportArgs, override_tr: Option<&dyn TeeTransport>) -> Result<Option<Box<dyn TeeTransport>>, String> {
    if override_tr.is_some() { return Ok(None); }
    if args.tee && args.http_url.is_some() { return Err("specify --tee OR --http-url, not both".into()); }
    if args.tee {
        #[cfg(all(target_os = "linux", feature = "optee"))]
        { return Ok(Some(Box::new(tz_signer_http::transport::optee::OpteeTransport::open_uuid(&args.ta_uuid).map_err(|e| e.to_string())?))); }
        #[cfg(not(all(target_os = "linux", feature = "optee")))]
        { return Err("--tee requires Linux + `--features optee` (`/dev/tee0`)".into()); }
    }
    let url = args.http_url.as_deref().ok_or("specify --http-url <url> or --tee")?;
    let tls = TlsClientPaths { ca_cert: args.ca_cert.clone(), client_cert: args.client_cert.clone(), client_key: args.client_key.clone() };
    Ok(Some(Box::new(UreqAdminTransport::new(url, &tls)?)))
}

fn fetch_status_and_pubkeys(tr: &dyn TeeTransport) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), String> {
    let st: StatusResponse = invoke_ta_empty(tr, CMD_GET_STATUS).map_err(|e| e.to_string())?.map_err(|e| format!("{e:?}"))?;
    let pks: GetPubkeysResponse = if st.initialized {
        invoke_ta_empty(tr, CMD_GET_PUBKEYS).map_err(|e| e.to_string())?.map_err(|e| format!("{e:?}"))?
    } else { GetPubkeysResponse { validators: Vec::new() } };
    Ok((st, pks.validators))
}

fn dispatch_admin(tr: &dyn TeeTransport, auth: &AdminAuthArgs, action: &AdminAction) -> Result<AdminResponse, String> {
    let (st, _) = fetch_status_and_pubkeys(tr)?;
    let nonce = auth.nonce.unwrap_or(st.admin_nonce + 1);
    let signers = auth.signers.iter().map(|s| load_signer_spec(s)).collect::<Result<Vec<_>, _>>()?;
    let frame = sign_admin_action(&st.genesis_validators_root, st.chain_id, st.network_class, nonce, action, &signers)?;
    let raw = tr.invoke(CMD_ADMIN, &frame).map_err(|e| e.to_string())?;
    decode_ta_result::<AdminResponse>(&raw).map_err(|e| e.to_string())?.map_err(|e| format!("CMD_ADMIN failed: {e:?}"))
}

fn load_or_warm_witness(
    tr: &dyn TeeTransport,
    targs: &TransportArgs,
    cache_dir: Option<&PathBuf>,
    info: &ValidatorPubkeyInfo,
    leaf: u32,
) -> Result<tz_signer_wire::XmssWitness, String> {
    if let Some(dir) = cache_dir {
        let cache = WitnessCache::new(dir).map_err(|e| e.to_string())?;
        if let Ok(w) = cache.get_xmss_witness(info.slot_id, leaf) { return Ok(w); }
        let pp = info.xmss_public_param.ok_or("validator has no XMSS key")?;
        if !cache.top_path(info.slot_id).exists() || !info.xmss_root_finalized {
            cache.warm_top_tree(tr, info.slot_id, &pp).map_err(|e| e.to_string())?;
        }
        cache.warm_bottom_tree(tr, info.slot_id, (leaf >> 16) as u16, &pp).map_err(|e| e.to_string())?;
        return cache.get_xmss_witness(info.slot_id, leaf).map_err(|e| e.to_string());
    }
    if let Some(ref url) = targs.http_url {
        let tls = TlsClientPaths { ca_cert: targs.ca_cert.clone(), client_cert: targs.client_cert.clone(), client_key: targs.client_key.clone() };
        return UreqAdminTransport::new(url, &tls)?.fetch_witness(info.slot_id, leaf);
    }
    Err("provide --cache-dir or --http-url to locate XmssWitness".into())
}

fn format_validator_info(v: &ValidatorPubkeyInfo) -> Value {
    json!({
        "slot_id": v.slot_id.0, "scheme_id": format!("0x{:04x}", v.scheme_id),
        "bls_pk": v.bls_pk.map(|b| encode_hex_0x(&b)), "xmss_pk": v.xmss_pk.map(|x| encode_hex_0x(&x)),
        "xmss_root_finalized": v.xmss_root_finalized, "gen_next_leaf": v.gen_next_leaf,
        "bid_next_leaf": v.bid_next_leaf, "tombstoned": v.tombstoned, "dpa_locked": v.dpa_locked,
    })
}

fn format_status_value(st: &StatusResponse, pks: &[ValidatorPubkeyInfo]) -> Value {
    json!({
        "initialized": st.initialized, "genesis_validators_root": encode_hex_0x(&st.genesis_validators_root),
        "chain_id": st.chain_id, "network_class": format!("{:?}", st.network_class),
        "admin_nonce": st.admin_nonce, "admin_set_hash": encode_hex_0x(&st.admin_set_hash),
        "import_x25519_pk": encode_hex_0x(&st.import_x25519_pk),
        "epoch_lease": { "min_epoch": st.epoch_lease.min_epoch, "max_epoch": st.epoch_lease.max_epoch },
        "slot_count": st.slot_count, "active_slot_count": st.active_slot_count,
        "locked_dpa_count": st.locked_dpa_count,
        "validators": pks.iter().map(format_validator_info).collect::<Vec<_>>(),
    })
}

fn parse_network(s: &str) -> Result<NetworkClass, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(NetworkClass::Mainnet), "testnet" => Ok(NetworkClass::Testnet),
        _ => Err(format!("invalid --network '{s}' (mainnet|testnet)")),
    }
}
fn parse_preset(s: &str) -> Result<NetworkPreset, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(NetworkPreset::Mainnet), "minimal" => Ok(NetworkPreset::Minimal),
        _ => Err(format!("invalid --preset '{s}' (mainnet|minimal)")),
    }
}
fn parse_scheme(s: &str) -> Result<u16, String> {
    match s.to_ascii_lowercase().as_str() {
        "bls" => Ok(SCHEME_BLS), "xmss" | "leanxmss" => Ok(SCHEME_LEAN_XMSS),
        "dual" => Ok(SCHEME_DUAL_BLS_XMSS),
        _ => Err(format!("invalid --scheme '{s}' (bls|xmss|dual)")),
    }
}
