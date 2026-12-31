//! CLI security regression & official ERC-2335 test vector suite (runs in default builds):
//! - H14: Official `test-vectors/eip2335/{pbkdf2.json,scrypt.json}` with spec NFKD Unicode password
//! - H10: `init --pq-psk-file`/`--pq-psk-stdin` refused without `--tee` (absent test override)
//! - H11/M16: BLS `keygen`, `skip-ahead-recover`, `reset-dpa-lockout`, `disable-key`,
//!   `backup` + `import --backup` restore, and `presigned-exit` explicit fork requirement.

use std::fs;
use std::path::PathBuf;
#[cfg(not(feature = "v25-dev-unlocked"))]
use std::sync::atomic::{AtomicU64, Ordering};

use tz_admin_cli::eip2335::decrypt_keystore_json;

#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_admin_cli::client::write_private_file_atomic;
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_admin_cli::commands::execute;
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_signer_core::crypto::admin_auth::X25519SecretKey;
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage};
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_signer_core::{MonotonicClock, SignerEngine};
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_signer_http::api_types::encode_hex_0x;
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};
#[cfg(not(feature = "v25-dev-unlocked"))]
use tz_signer_wire::Root;

#[cfg(not(feature = "v25-dev-unlocked"))]
struct StaticClock(AtomicU64);
#[cfg(not(feature = "v25-dev-unlocked"))]
impl MonotonicClock for StaticClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(not(feature = "v25-dev-unlocked"))]
fn new_inproc_transport(
    seed_byte: u8,
) -> InProcessTransport<MemoryStorage, DeterministicTestRng, StaticClock> {
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([seed_byte; 32]),
        StaticClock(AtomicU64::new(50_000)),
    )
    .unwrap();
    InProcessTransport::new(eng)
}

#[cfg(not(feature = "v25-dev-unlocked"))]
fn tee_targs() -> TransportArgs {
    TransportArgs {
        http_url: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
        tee: true,
        ta_uuid: DEFAULT_TA_UUID.into(),
    }
}

#[test]
fn h14_official_eip2335_pbkdf2_and_scrypt_vectors_with_nfkd_unicode_password() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vec_dir = manifest.join("../../test-vectors/eip2335");
    // Official ERC-2335 test vector password (NFKD decomposes math fraktur letters to ASCII + key emoji):
    let spec_password = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
    let expected_sk =
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f").unwrap();
    let expected_pk = hex::decode(
        "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
    )
    .unwrap();

    for file in ["pbkdf2.json", "scrypt.json"] {
        let raw = fs::read_to_string(vec_dir.join(file)).expect("read official ERC-2335 vector");
        let dec = decrypt_keystore_json(&raw, spec_password).expect(file);
        assert_eq!(
            dec.secret_key.as_slice(),
            expected_sk.as_slice(),
            "{file} secret key mismatch"
        );
        assert_eq!(
            dec.pubkey.as_slice(),
            expected_pk.as_slice(),
            "{file} pubkey mismatch"
        );
        assert!(
            decrypt_keystore_json(&raw, "wrong-password").is_err(),
            "{file} must reject wrong password"
        );
    }
}

#[cfg(not(feature = "v25-dev-unlocked"))]
#[test]
fn h10_h11_m16_remote_psk_guard_bls_lifecycle_backup_restore_and_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let admin_key = tmp.path().join("admin.json");
    let kg = execute(
        Command::AdminKeygen {
            out: admin_key.clone(),
            force: false,
        },
        None,
    )
    .unwrap();
    let admin_pk = kg["ed25519_pk"].as_str().unwrap().to_string();
    let signer_spec = format!("0:file:{}", admin_key.display());
    let auth = || AdminAuthArgs {
        signers: vec![signer_spec.clone()],
        nonce: None,
        confirm_xmss_leaf_jump: vec![],
    };

    let psk = [0x44u8; 32];
    let psk_path = tmp.path().join("psk.hex");
    write_private_file_atomic(&psk_path, hex::encode(psk).as_bytes()).unwrap();
    let gvr: Root = [0x7c; 32];

    // H10: Remote HTTP init with --pq-psk-file MUST fail unless --tee or explicit test override is set!
    let remote_targs = TransportArgs {
        http_url: Some("https://127.0.0.1:9443".into()),
        ca_cert: None,
        client_cert: None,
        client_key: None,
        tee: false,
        ta_uuid: DEFAULT_TA_UUID.into(),
    };
    let remote_err = execute(
        Command::Init {
            gvr: encode_hex_0x(&gvr),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            threshold: 1,
            admin_keys: vec![admin_pk.clone()],
            min_epoch: 0,
            max_epoch: 5_000,
            fee_recipients: vec![],
            allow_any_fee_recipient: true,
            max_gas_limit: 36_000_000,
            capella_fork_version: None,
            pq_psk_file: Some(psk_path.clone()),
            pq_psk_stdin: false,
            allow_unsafe_remote_psk_for_tests: false,
            transport: remote_targs,
        },
        None,
    );
    assert!(
        remote_err.is_err(),
        "init --pq-psk-file without --tee must be rejected"
    );

    // Initialize local BLS TA (capella_fork_version = None to test M16).
    let tr1 = new_inproc_transport(0x11);
    execute(
        Command::Init {
            gvr: encode_hex_0x(&gvr),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            threshold: 1,
            admin_keys: vec![admin_pk.clone()],
            min_epoch: 0,
            max_epoch: 5_000,
            fee_recipients: vec![],
            allow_any_fee_recipient: true,
            max_gas_limit: 36_000_000,
            capella_fork_version: None,
            pq_psk_file: Some(psk_path.clone()),
            pq_psk_stdin: false,
            allow_unsafe_remote_psk_for_tests: false,
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();

    // Generate BLS key inside Secure World.
    let gen = execute(
        Command::Keygen {
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();
    assert_eq!(gen["scheme_id"], "0x0001");
    assert!(gen["bls_pk"].as_str().unwrap().starts_with("0x"));

    // SkipAheadRecover rejects min_epoch > max_epoch, accepts valid lease.
    assert!(execute(
        Command::SkipAheadRecover {
            slot_id: 0,
            min_epoch: 500,
            max_epoch: 100,
            reset_dpa_strikes: false,
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .is_err());
    let sa = execute(
        Command::SkipAheadRecover {
            slot_id: 0,
            min_epoch: 10,
            max_epoch: 5_000,
            reset_dpa_strikes: true,
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();
    assert_eq!(sa["min_epoch"], 10);

    // M16: PresignedExit with capella_fork_version=None MUST reject omitted fork versions.
    let exit_path = tmp.path().join("bls_exit.json");
    assert!(execute(
        Command::PresignedExit {
            slot_id: 0,
            epoch: 100,
            validator_index: 7,
            prev_fork_version: None,
            curr_fork_version: None,
            fork_epoch: 0,
            out: Some(exit_path.clone()),
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .is_err());

    // M16: With explicit fork versions, writes Beacon API SignedVoluntaryExit JSON.
    execute(
        Command::PresignedExit {
            slot_id: 0,
            epoch: 100,
            validator_index: 7,
            prev_fork_version: Some("0x00000000".into()),
            curr_fork_version: Some("0x03000000".into()),
            fork_epoch: 0,
            out: Some(exit_path.clone()),
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();
    let exit_j: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&exit_path).unwrap()).unwrap();
    assert!(exit_j["signature"].as_str().unwrap().starts_with("0x"));
    assert_eq!(exit_j["message"]["validator_index"], "7");

    // H11: Backup + Restore (`import --backup`) into a brand-new DR TA.
    let backup_sk = X25519SecretKey::from_bytes(&[0x93; 32]).unwrap();
    let backup_sk_path = tmp.path().join("bk_x25519.hex");
    write_private_file_atomic(
        &backup_sk_path,
        hex::encode(backup_sk.as_secret_bytes()).as_bytes(),
    )
    .unwrap();
    let backup_file = tmp.path().join("vault_backup.json");
    execute(
        Command::Backup {
            recipient_x25519_pk: encode_hex_0x(&backup_sk.public_key()),
            out: Some(backup_file.clone()),
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();

    let rdl = execute(
        Command::ResetDpaLockout {
            slot_id: 0,
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();
    assert_eq!(rdl["dpa_lockout_reset"], true);
    let dk = execute(
        Command::DisableKey {
            slot_id: 0,
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr1),
    )
    .unwrap();
    assert_eq!(dk["tombstoned"], true);

    let tr2 = new_inproc_transport(0x22);
    execute(
        Command::Init {
            gvr: encode_hex_0x(&gvr),
            gfv: "0x00000000".into(),
            chain_id: 1,
            network: "mainnet".into(),
            preset: "mainnet".into(),
            threshold: 1,
            admin_keys: vec![admin_pk],
            min_epoch: 0,
            max_epoch: 5_000,
            fee_recipients: vec![],
            allow_any_fee_recipient: true,
            max_gas_limit: 36_000_000,
            capella_fork_version: Some("0x03000000".into()),
            pq_psk_file: Some(psk_path.clone()),
            pq_psk_stdin: false,
            allow_unsafe_remote_psk_for_tests: false,
            transport: tee_targs(),
        },
        Some(&tr2),
    )
    .unwrap();

    let restored = execute(
        Command::Import {
            keystore: None,
            password_file: None,
            password_stdin: false,
            bls_sk_file: None,
            backup: Some(backup_file),
            backup_x25519_sk_file: Some(backup_sk_path),
            backup_pq_psk_file: None,
            pq_psk_file: Some(psk_path),
            pq_psk_stdin: false,
            auth: auth(),
            transport: tee_targs(),
        },
        Some(&tr2),
    )
    .unwrap();
    assert_eq!(restored["restored_from_backup"], true);
    assert_eq!(restored["imported"].as_array().unwrap().len(), 1);
    assert_eq!(restored["imported"][0]["scheme_id"], "0x0001");
}
