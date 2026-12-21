//! Subcommand execution helper for `import` (ERC-2335 BLS keystore, `pq_psk`-wrapped PQ/Dual key
//! bundles, and quantum-safe encrypted vault `--backup` restore).

use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_http::api_types::parse_hex_vec;
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::{
    AdminAction, AdminResponse, Bytes32, KeyImportSecret, NetworkClass, MAX_BATCH_SIZE,
    SCHEME_BLS, SCHEME_DUAL_BLS_XMSS, SCHEME_LEAN_XMSS,
};
use zeroize::Zeroizing;

use crate::ceremony::{decrypt_backup_payload, parse_hex_fixed, seal_key_import_bundle};
use crate::cli::AdminAuthArgs;
use crate::commands::{
    dispatch_admin_with_status, fetch_status_and_pubkeys, format_validator_info, parse_network,
};
use crate::commands_ops::BackupFileJson;
use crate::eip2335::decrypt_keystore_json;
use crate::secret_input::{
    load_optional_secret_hex32, load_optional_secret_string, read_secret_hex32_file,
};

pub(crate) struct ImportSecrets {
    pub keystore: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    pub password_stdin: bool,
    pub bls_sk_file: Option<PathBuf>,
    pub xmss_seed_file: Option<PathBuf>,
    pub vrf_seed_file: Option<PathBuf>,
    pub vrf_chunk_idx: u64,
    pub backup: Option<PathBuf>,
    pub backup_x25519_sk_file: Option<PathBuf>,
    pub backup_pq_psk_file: Option<PathBuf>,
    pub pq_psk_file: Option<PathBuf>,
    pub pq_psk_stdin: bool,
}

pub(crate) fn run_import(
    tr: &dyn TeeTransport,
    s: ImportSecrets,
    auth: &AdminAuthArgs,
) -> Result<Value, String> {
    if s.password_stdin && s.pq_psk_stdin {
        return Err("--password-stdin and --pq-psk-stdin cannot both read from stdin".into());
    }
    let dest_psk = load_optional_secret_hex32(s.pq_psk_file.as_deref(), s.pq_psk_stdin, "pq-psk")?
        .ok_or("import requires --pq-psk-file <path> or --pq-psk-stdin")?;

    if let Some(backup_path) = s.backup {
        if s.keystore.is_some()
            || s.bls_sk_file.is_some()
            || s.xmss_seed_file.is_some()
            || s.vrf_seed_file.is_some()
        {
            return Err(
                "--backup cannot be combined with --keystore, --bls-sk-file, --xmss-seed-file, or --vrf-seed-file"
                    .into(),
            );
        }
        let sk_path = s
            .backup_x25519_sk_file
            .as_deref()
            .ok_or("--backup requires --backup-x25519-sk-file <path>")?;
        let recipient_sk = read_secret_hex32_file(sk_path, "backup-x25519-sk")?;
        let src_psk = match s.backup_pq_psk_file.as_deref() {
            Some(path) => read_secret_hex32_file(path, "backup-pq-psk")?,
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
            .filter(|(_, sec)| sec.bls_sk.is_some() || sec.xmss_seed.is_some() || sec.vrf_seed.is_some())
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
    let bls_opt: Option<Zeroizing<Bytes32>> = if let Some(ks_path) = s.keystore {
        let raw = fs::read_to_string(&ks_path).map_err(|e| format!("read keystore: {e}"))?;
        let pw = load_optional_secret_string(s.password_file.as_deref(), s.password_stdin, "password")?
            .ok_or("--keystore requires --password-file <path> or --password-stdin")?;
        Some(decrypt_keystore_json(&raw, &pw)?.secret_key)
    } else if let Some(sk_path) = s.bls_sk_file {
        let sk = read_secret_hex32_file(&sk_path, "bls-sk")?;
        BlsSecretKey::from_bytes(&sk).map_err(|e| format!("invalid BLS sk: {e}"))?;
        Some(sk)
    } else {
        None
    };
    let xmss_opt = s.xmss_seed_file.as_deref().map(|p| read_secret_hex32_file(p, "xmss-seed")).transpose()?;
    let vrf_opt = s.vrf_seed_file.as_deref().map(|p| read_secret_hex32_file(p, "vrf-seed")).transpose()?;
    let scheme_id = match (bls_opt.is_some(), xmss_opt.is_some()) {
        (true, true) => SCHEME_DUAL_BLS_XMSS,
        (true, false) => SCHEME_BLS,
        (false, true) => SCHEME_LEAN_XMSS,
        (false, false) => return Err("import requires --keystore, --bls-sk-file, --xmss-seed-file, or --backup".into()),
    };
    let secret = KeyImportSecret {
        bls_sk: bls_opt.as_deref().copied(),
        xmss_seed: xmss_opt.as_deref().copied(),
        xmss_pk: None,
        vrf_seed: vrf_opt.as_deref().copied(),
        vrf_root: None,
        vrf_chunk_idx: s.vrf_chunk_idx,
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
