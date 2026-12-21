#![cfg(feature = "legacy-v4-tests")]

//! Zero-Mock End-to-End Integration Tests for `tz-admin-cli` over live mTLS (`ureq` + `rustls`):
//! Covers `admin-keygen --pq`, `init` (with `pq_psk`), `status`, `keygen` (with chunked tree warm),
//! `export-pop` (EIP-8483), `import` (real ERC-2335 v4 keystore + `pq_psk` AEAD), `backup` (decrypt verify),
//! `update-lease`, `skip-ahead-recover`, and `presigned-exit`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_admin_cli::ceremony::{decrypt_backup_payload, parse_hex_fixed};
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
use tz_admin_cli::client::{load_secret_string, write_private_file_atomic};
use tz_admin_cli::commands::execute;
use tz_signer_core::crypto::admin_auth::X25519SecretKey;
use tz_signer_core::crypto::bls::{self, BlsSecretKey};
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage};
use tz_signer_core::{MonotonicClock, SignerEngine};
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{InProcessTransport, TeeTransport, DEFAULT_TA_UUID};
use tz_signer_wire::{Bytes32, Bytes48, Bytes96, NetworkClass, Root};

struct AtomicClock(AtomicU64);
impl MonotonicClock for AtomicClock {
    fn now_ms(&self) -> u64 { self.0.load(Ordering::Relaxed) }
}

fn build_real_erc2335_pbkdf2_keystore(bls_sk: &[u8; 32], password: &str) -> String {
    let salt = [0x12u8; 32];
    let iv = [0x34u8; 16];
    let c = 2048u32;
    let mut dk = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, c, &mut dk).unwrap();
    let mut ct = *bls_sk;
    let mut cipher = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&dk[..16], &iv).unwrap();
    cipher.apply_keystream(&mut ct);
    let mut h = Sha256::new();
    h.update(&dk[16..32]);
    h.update(ct);
    let checksum = h.finalize();
    let pk = BlsSecretKey::from_bytes(bls_sk).unwrap().public_key().unwrap();
    serde_json::json!({
        "crypto": {
            "kdf": { "function": "pbkdf2", "params": { "dklen": 32, "c": c, "prf": "hmac-sha256", "salt": hex::encode(salt) }, "message": "" },
            "checksum": { "function": "sha256", "params": {}, "message": hex::encode(checksum) },
            "cipher": { "function": "aes-128-ctr", "params": { "iv": hex::encode(iv) }, "message": hex::encode(ct) }
        },
        "pubkey": hex::encode(pk),
        "path": "m/12381/3600/0/0/0",
        "uuid": "11111111-2222-3333-4444-555555555555",
        "version": 4
    }).to_string()
}

#[test]
fn raw_cli_argv_secrets_are_rejected() {
    assert!(load_secret_string("deadbeef", "test-secret").is_err());
}

#[tokio::test]
async fn e2e_cli_full_lifecycle_over_live_mtls() {
    let tmp = tempfile::tempdir().unwrap();
    let cert_dir = tmp.path().join("certs");
    fs::create_dir_all(&cert_dir).unwrap();

    // Generate real X.509 mTLS PKI (CA + server + client).
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap().signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = CertificateParams::new(vec!["admin-cli".into()]).unwrap().signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let ca_path = cert_dir.join("ca.pem");
    let cli_cert_path = cert_dir.join("client.pem");
    let cli_key_path = cert_dir.join("client.key");
    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    write_private_file_atomic(&cli_key_path, cli_key.serialize_pem().as_bytes()).unwrap();

    let srv_tls = build_server_config_from_pem(
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
        Some(ca_cert.pem().as_bytes()),
    ).unwrap();

    // Start live mTLS tz-signer-http with real SignerEngine.
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x21; 32]),
        AtomicClock(AtomicU64::new(50_000)),
    ).unwrap();
    let tr: Arc<dyn TeeTransport> = Arc::new(InProcessTransport::new(eng));
    let daemon_cache = tmp.path().join("daemon-cache");
    let sched = GroupCommitScheduler::spawn(tr, Arc::new(WitnessCache::new(&daemon_cache).unwrap()), Duration::ZERO);
    let router = build_router(sched, &HttpServerConfig {
        enable_admin_http: true,
        enable_metrics: true,
        tls_server_config: Some(Arc::clone(&srv_tls)),
        ..HttpServerConfig::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

    let targs = TransportArgs {
        http_url: Some(format!("https://localhost:{}", addr.port())),
        ca_cert: Some(ca_path),
        client_cert: Some(cli_cert_path),
        client_key: Some(cli_key_path),
        tee: false,
        ta_uuid: DEFAULT_TA_UUID.into(),
    };

    // Execute blocking ureq CLI commands on spawn_blocking so tokio runtime keeps serving mTLS!
    let base = tmp.path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        // 1. admin-keygen --pq (Hybrid Ed25519 + leanXMSS admin key!)
        let admin_key_path = base.join("admin0.json");
        let kg = execute(Command::AdminKeygen { out: admin_key_path.clone(), pq: true, force: false }, None).unwrap();
        let ed_pk = kg["ed25519_pk"].as_str().unwrap();
        let xm_pk = kg["xmss_pk"].as_str().unwrap();
        let admin_spec = format!("{ed_pk}:{xm_pk}");
        let signer_spec = format!("0:file:{}", admin_key_path.display());

        // 2. init (with 256-bit pq_psk from 0600 file!)
        let pq_psk = [0x88u8; 32];
        let psk_path = base.join("pq_psk.hex");
        write_private_file_atomic(&psk_path, hex::encode(pq_psk).as_bytes()).unwrap();
        let gvr: Root = [0x4b; 32];
        let init_out = execute(Command::Init {
            gvr: encode_hex_0x(&gvr),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            threshold: 1,
            admin_keys: vec![admin_spec],
            min_epoch: 0,
            max_epoch: 5_000,
            fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
            allow_any_fee_recipient: false,
            max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x03000000".into()),
            pq_psk_file: Some(psk_path.clone()),
            pq_psk_stdin: false,
            allow_unsafe_remote_psk_for_tests: true,
            transport: targs.clone(),
        }, None).unwrap();
        assert_eq!(init_out["ok"], true);
        assert_eq!(init_out["has_pq_psk"], true);

        let auth = || AdminAuthArgs { signers: vec![signer_spec.clone()], nonce: None };

        // 3. keygen --scheme dual --with-vrf + immediate chunked tree warm (Top + Bottom(0) + VRF(0))!
        let cli_cache = base.join("cli-cache");
        let gen = execute(Command::Keygen {
            scheme: "dual".into(),
            with_vrf: true,
            inline_finalize_top: false,
            warm_cache_dir: Some(cli_cache.clone()),
            warm_bottom_trees: vec![0],
            warm_vrf_chunks: vec![0],
            auth: auth(),
            transport: targs.clone(),
        }, None).unwrap();
        assert_eq!(gen["slot_id"], 0);
        assert_eq!(gen["xmss_root_finalized"], true);
        let bls_pk: Bytes48 = parse_hex_fixed(gen["bls_pk"].as_str().unwrap(), "bls_pk").unwrap();
        let xmss_pk: Bytes32 = parse_hex_fixed(gen["xmss_pk"].as_str().unwrap(), "xmss_pk").unwrap();
        let up_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);

        // 4. export-pop (EIP-8483 PoP consuming General leaf 0 + real upstream lean_xmss::verify!)
        let pop_out = base.join("pop.json");
        let pop = execute(Command::ExportPop {
            slot_id: 0,
            cache_dir: Some(cli_cache.clone()),
            out: Some(pop_out.clone()),
            auth: auth(),
            transport: targs.clone(),
        }, None).unwrap();
        assert_eq!(pop["xmss_leaf_index"], 0);
        let pop_digest: Root = parse_hex_fixed(pop["pop_digest"].as_str().unwrap(), "d").unwrap();
        let pop_bls: Bytes96 = parse_hex_fixed(pop["bls_signature"].as_str().unwrap(), "b").unwrap();
        let pop_xmss = parse_hex_vec(pop["xmss_signature"].as_str().unwrap(), "x").unwrap();
        assert!(bls::verify_signing_root(&bls_pk, &pop_digest, &pop_bls));
        assert!(lean_xmss::verify(&up_pk, &pop_digest, &lean_xmss::LeanXmssSignature::from_bytes(&pop_xmss.try_into().unwrap())));
        assert!(pop_out.exists());

        // 5. import real ERC-2335 v4 keystore wrapped with HKDF(X25519 || pq_psk) AEAD!
        let imp_bls_sk = BlsSecretKey::key_gen(&[0x55; 32]).unwrap();
        let imp_bls_pk = imp_bls_sk.public_key().unwrap();
        let ks_path = base.join("keystore.json");
        let pw_path = base.join("pw.txt");
        fs::write(&ks_path, build_real_erc2335_pbkdf2_keystore(imp_bls_sk.as_secret_bytes(), "correct horse")).unwrap();
        write_private_file_atomic(&pw_path, b"correct horse\n").unwrap();
        let imp = execute(Command::Import {
            keystore: Some(ks_path),
            password_file: Some(pw_path),
            password_stdin: false,
            bls_sk_file: None,
            xmss_seed_file: None,
            vrf_seed_file: None,
            vrf_chunk_idx: 0,
            backup: None,
            backup_x25519_sk_file: None,
            backup_pq_psk_file: None,
            pq_psk_file: Some(psk_path),
            pq_psk_stdin: false,
            auth: auth(),
            transport: targs.clone(),
        }, None).unwrap();
        assert_eq!(imp["imported"][0]["bls_pk"], encode_hex_0x(&imp_bls_pk));

        // 6. backup + real PQ-hardened decryption verification!
        let backup_sk = X25519SecretKey::from_bytes(&[0x91; 32]).unwrap();
        let backup_path = base.join("backup.json");
        let bk = execute(Command::Backup {
            recipient_x25519_pk: encode_hex_0x(&backup_sk.public_key()),
            out: Some(backup_path),
            auth: auth(),
            transport: targs.clone(),
        }, None).unwrap();
        let eph_pk: Bytes32 = parse_hex_fixed(bk["ephemeral_x25519_pk"].as_str().unwrap(), "eph").unwrap();
        let ct = parse_hex_vec(bk["ciphertext"].as_str().unwrap(), "ct").unwrap();
        let bk_nonce = bk["admin_nonce"].as_u64().unwrap();
        let pt = decrypt_backup_payload(backup_sk.as_secret_bytes(), &pq_psk, &eph_pk, &ct, &gvr, 1, NetworkClass::Mainnet, bk_nonce).unwrap();
        assert!(!pt.is_empty());
        assert!(decrypt_backup_payload(backup_sk.as_secret_bytes(), &[0x89; 32], &eph_pk, &ct, &gvr, 1, NetworkClass::Mainnet, bk_nonce).is_err());

        // 7. update-lease + skip-ahead-recover!
        let ul = execute(Command::UpdateLease { min_epoch: 10, max_epoch: 20_000, auth: auth(), transport: targs.clone() }, None).unwrap();
        assert_eq!(ul["max_epoch"], 20_000);
        let sa = execute(Command::SkipAheadRecover {
            slot_id: 0, min_epoch: 15, max_epoch: 25_000,
            min_att_leaf: Some(65_600), min_slot_leaf: None, min_gen_leaf: None, min_bid_leaf: None,
            min_vrf_slot: Some(100), reset_dpa_strikes: true, auth: auth(), transport: targs.clone(),
        }, None).unwrap();
        assert_eq!(sa["min_epoch"], 15);

        // 8. presigned-exit (Dual BLS + leanXMSS General leaf 1) + strict Beacon API JSON!
        let exit_out = PathBuf::from(base.join("exit.json"));
        let ex = execute(Command::PresignedExit {
            slot_id: 0, epoch: 100, validator_index: 42,
            prev_fork_version: Some("0x00000000".into()), curr_fork_version: Some("0x03000000".into()), fork_epoch: 0,
            cache_dir: Some(cli_cache), out: Some(exit_out.clone()),
            auth: auth(), transport: targs.clone(),
        }, None).unwrap();
        let ex_root: Root = parse_hex_fixed(ex["signing_root"].as_str().unwrap(), "er").unwrap();
        let ex_xmss = parse_hex_vec(ex["xmss_signature"]["signature"].as_str().unwrap(), "ex").unwrap();
        assert_eq!(ex["xmss_signature"]["leaf_index"], 1);
        assert!(lean_xmss::verify(&up_pk, &ex_root, &lean_xmss::LeanXmssSignature::from_bytes(&ex_xmss.try_into().unwrap())));
        let exit_json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&exit_out).unwrap()).unwrap();
        assert_eq!(exit_json["message"]["epoch"], "100");
        assert_eq!(exit_json["message"]["validator_index"], "42");
        assert_eq!(exit_json["xmss_signature"]["leaf_index"], 1);

        // 9. status check!
        let st = execute(Command::Status { transport: targs }, None).unwrap();
        assert_eq!(st["initialized"], true);
        assert_eq!(st["slot_count"], 2);
        assert_eq!(st["epoch_lease"]["max_epoch"], 25_000);
    }).await.unwrap();

    let _ = tx.send(true);
}
