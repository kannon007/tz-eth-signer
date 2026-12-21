#![cfg(feature = "legacy-v4-tests")]

//! CLI security regression & official ERC-2335 test vector suite:
//! - H14: Official `test-vectors/eip2335/{pbkdf2.json,scrypt.json}` with spec NFKD Unicode password
//! - H13: `clap` 4 bool flag parsing (`--with-vrf=false`, `--with-vrf=true`, bare `--with-vrf`)
//! - C5: Persistent monotonic admin XMSS leaf journal (zero leaf reuse on failure) & duplicate signer rejection
//! - H10: `init --pq-psk-file`/`--pq-psk-stdin` refused without `--tee` (absent test override)
//! - H11: `skip-ahead-recover` bounds validation, `reset-dpa-lockout`, `warm`, `disable-key`, `import --backup`
//! - M16: `presigned-exit` explicit fork requirement when `capella_fork_version` is `None` + XMSS `--out`

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Parser;
use tz_admin_cli::ceremony::{
    journal_path_for_key_file, load_signer_spec, sign_admin_action, AdminXmssJournal,
    LoadedAdminSigner,
};
use tz_admin_cli::cli::{AdminAuthArgs, Cli, Command, TransportArgs};
use tz_admin_cli::client::write_private_file_atomic;
use tz_admin_cli::commands::execute;
use tz_admin_cli::eip2335::decrypt_keystore_json;
use tz_signer_core::crypto::admin_auth::X25519SecretKey;
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage};
use tz_signer_core::{MonotonicClock, SignerEngine};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};
use tz_signer_wire::{AdminAction, EpochLease, NetworkClass, Root, ValidatorSlotId};
use zeroize::Zeroizing;

struct StaticClock(AtomicU64);
impl MonotonicClock for StaticClock {
    fn now_ms(&self) -> u64 { self.0.load(Ordering::Relaxed) }
}

fn new_inproc_transport(seed_byte: u8) -> InProcessTransport<MemoryStorage, DeterministicTestRng, StaticClock> {
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([seed_byte; 32]),
        StaticClock(AtomicU64::new(50_000)),
    )
    .unwrap();
    InProcessTransport::new(eng)
}

fn tee_targs() -> TransportArgs {
    TransportArgs {
        http_url: None, ca_cert: None, client_cert: None, client_key: None,
        tee: true, ta_uuid: DEFAULT_TA_UUID.into(),
    }
}

#[test]
fn h14_official_eip2335_pbkdf2_and_scrypt_vectors_with_nfkd_unicode_password() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vec_dir = manifest.join("../../test-vectors/eip2335");
    // Official ERC-2335 test vector password (NFKD decomposes math fraktur letters to ASCII + key emoji):
    let spec_password = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
    let expected_sk = hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f").unwrap();
    let expected_pk = hex::decode("9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07").unwrap();

    for file in ["pbkdf2.json", "scrypt.json"] {
        let raw = fs::read_to_string(vec_dir.join(file)).expect("read official ERC-2335 vector");
        let dec = decrypt_keystore_json(&raw, spec_password).expect(file);
        assert_eq!(dec.secret_key.as_slice(), expected_sk.as_slice(), "{file} secret key mismatch");
        assert_eq!(dec.pubkey.as_slice(), expected_pk.as_slice(), "{file} pubkey mismatch");
        assert!(decrypt_keystore_json(&raw, "wrong-password").is_err(), "{file} must reject wrong password");
    }
}

#[test]
fn h13_cli_keygen_with_vrf_bool_flag_parsing() {
    let p_default = Cli::try_parse_from(["tz-admin-cli", "keygen", "--scheme", "bls", "--signer", "0:file:k.json", "--tee"]).unwrap();
    assert!(matches!(p_default.command, Command::Keygen { with_vrf: true, .. }));

    let p_false = Cli::try_parse_from(["tz-admin-cli", "keygen", "--scheme", "bls", "--with-vrf=false", "--signer", "0:file:k.json", "--tee"]).unwrap();
    assert!(matches!(p_false.command, Command::Keygen { with_vrf: false, .. }));

    let p_true = Cli::try_parse_from(["tz-admin-cli", "keygen", "--scheme", "dual", "--with-vrf=true", "--signer", "0:file:k.json", "--tee"]).unwrap();
    assert!(matches!(p_true.command, Command::Keygen { with_vrf: true, .. }));

    let p_bare = Cli::try_parse_from(["tz-admin-cli", "keygen", "--scheme", "dual", "--with-vrf", "--signer", "0:file:k.json", "--tee"]).unwrap();
    assert!(matches!(p_bare.command, Command::Keygen { with_vrf: true, .. }));
}

#[test]
fn c5_admin_xmss_journal_monotone_leaf_no_reuse_and_duplicate_signer_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("admin0.json");
    let kg = execute(Command::AdminKeygen { out: key_path.clone(), pq: true, force: false }, None).unwrap();
    assert!(kg["xmss_pk"].as_str().is_some());

    let signer_spec = format!("0:file:{}", key_path.display());
    let s0 = load_signer_spec(&signer_spec).unwrap();
    let s0_dup = load_signer_spec(&signer_spec).unwrap();
    let gvr: Root = [0x4b; 32];
    let action1 = AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 100, max_epoch: 50 } };

    // Duplicate signer_index MUST be rejected BEFORE signing or writing journal!
    let dup_err = sign_admin_action(&gvr, 1, NetworkClass::Mainnet, 1, &[], &action1, &[s0, s0_dup]);
    assert!(dup_err.is_err());
    let jpath = journal_path_for_key_file(&key_path);
    assert!(!jpath.exists(), "duplicate signer check must fail before creating journal");

    // PQ admin key without journal_path (e.g. env:) MUST be refused!
    let no_journal = LoadedAdminSigner {
        signer_index: 0,
        ed25519_seed: Zeroizing::new([0x11; 32]),
        xmss_seed: Some(Zeroizing::new([0x22; 32])),
        xmss_log_lifetime: None,
        journal_path: None,
    };
    assert!(sign_admin_action(&gvr, 1, NetworkClass::Mainnet, 1, &[], &action1, &[no_journal]).is_err());

    // Sign #1 at nonce=1 (e.g. command later fails in TA -> nonce stays 0): journal records leaf 1 & next_leaf=2!
    let s_a = load_signer_spec(&signer_spec).unwrap();
    let env1 = sign_admin_action(&gvr, 1, NetworkClass::Mainnet, 1, &[], &action1, &[s_a]).unwrap();
    let j1: AdminXmssJournal = serde_json::from_str(&fs::read_to_string(&jpath).unwrap()).unwrap();
    assert_eq!(j1.next_leaf, 2);
    assert!(j1.last_digest_per_leaf.contains_key(&1));

    // Retry with fixed action2 at the SAME nonce=1: MUST advance to leaf 2 (NEVER reuse leaf 1)!
    let action2 = AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 0, max_epoch: 500 } };
    let s_b = load_signer_spec(&signer_spec).unwrap();
    let env2 = sign_admin_action(&gvr, 1, NetworkClass::Mainnet, 1, &[], &action2, &[s_b]).unwrap();
    let j2: AdminXmssJournal = serde_json::from_str(&fs::read_to_string(&jpath).unwrap()).unwrap();
    assert_eq!(j2.next_leaf, 3);
    assert!(j2.last_digest_per_leaf.contains_key(&2));
    assert_ne!(j2.last_digest_per_leaf[&1], j2.last_digest_per_leaf[&2]);

    // Check embedded leaf indices in the encoded envelopes directly!
    let dec1: tz_signer_wire::AdminCommandEnvelope = tz_signer_wire::decode_frame(&env1).unwrap();
    let dec2: tz_signer_wire::AdminCommandEnvelope = tz_signer_wire::decode_frame(&env2).unwrap();
    let leaf1 = u32::from_le_bytes(dec1.signatures[0].xmss_sig.as_ref().unwrap()[..4].try_into().unwrap());
    let leaf2 = u32::from_le_bytes(dec2.signatures[0].xmss_sig.as_ref().unwrap()[..4].try_into().unwrap());
    assert_eq!(leaf1, 1);
    assert_eq!(leaf2, 2);

    // Cross-chain/GVR reuse with the same admin key MUST be refused!
    let s_c = load_signer_spec(&signer_spec).unwrap();
    assert!(sign_admin_action(&[0x99; 32], 1, NetworkClass::Mainnet, 2, &[], &action2, &[s_c]).is_err());

    // Respect TA `admin_xmss_last_leaves` floor if TA is ahead of local journal!
    let s_d = load_signer_spec(&signer_spec).unwrap();
    let env3 = sign_admin_action(&gvr, 1, NetworkClass::Mainnet, 2, &[Some(10)], &action2, &[s_d]).unwrap();
    let dec3: tz_signer_wire::AdminCommandEnvelope = tz_signer_wire::decode_frame(&env3).unwrap();
    let leaf3 = u32::from_le_bytes(dec3.signatures[0].xmss_sig.as_ref().unwrap()[..4].try_into().unwrap());
    assert_eq!(leaf3, 11);

    // End-to-end TA verification of decoupled monotonic admin XMSS leaf after a failed CMD_ADMIN!
    let key2_path = tmp.path().join("admin_e2e.json");
    let kg2 = execute(Command::AdminKeygen { out: key2_path.clone(), pq: true, force: false }, None).unwrap();
    let admin2_spec = format!("{}:{}", kg2["ed25519_pk"].as_str().unwrap(), kg2["xmss_pk"].as_str().unwrap());
    let signer2_spec = format!("0:file:{}", key2_path.display());
    let tr = new_inproc_transport(0x55);
    execute(Command::Init {
        gvr: encode_hex_0x(&gvr), gfv: "0x00000000".into(), chain_id: 1, network: "mainnet".into(),
        preset: "mainnet".into(), threshold: 1, admin_keys: vec![admin2_spec],
        min_epoch: 0, max_epoch: 5_000, fee_recipients: vec![], allow_any_fee_recipient: true,
        max_gas_limit: 36_000_000, capella_fork_version: Some("0x03000000".into()),
        pq_psk_file: None, pq_psk_stdin: false, allow_unsafe_remote_psk_for_tests: false, transport: tee_targs(),
    }, Some(&tr)).unwrap();

    // Command 1 fails in TA (min_epoch > max_epoch) -> consumes leaf 1 in journal, TA admin_nonce stays 0!
    let fail_res = execute(Command::UpdateLease {
        min_epoch: 500, max_epoch: 100,
        auth: AdminAuthArgs { signers: vec![signer2_spec.clone()], nonce: None },
        transport: tee_targs(),
    }, Some(&tr));
    assert!(fail_res.is_err());

    // Retry with valid lease at SAME admin_nonce=1 -> journal uses leaf 2 (NO leaf reuse!), TA accepts!
    let ok_res = execute(Command::UpdateLease {
        min_epoch: 10, max_epoch: 6_000,
        auth: AdminAuthArgs { signers: vec![signer2_spec], nonce: None },
        transport: tee_targs(),
    }, Some(&tr)).unwrap();
    assert_eq!(ok_res["max_epoch"], 6_000);
    let st = execute(Command::Status { transport: tee_targs() }, Some(&tr)).unwrap();
    assert_eq!(st["admin_nonce"], 1);
    assert_eq!(st["admin_xmss_last_leaves"], serde_json::json!([2]));
}

#[test]
fn h10_h11_m16_remote_psk_guard_skip_ahead_bounds_subcommands_backup_restore_and_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let admin_key = tmp.path().join("admin.json");
    let kg = execute(Command::AdminKeygen { out: admin_key.clone(), pq: false, force: false }, None).unwrap();
    let admin_pk = kg["ed25519_pk"].as_str().unwrap().to_string();
    let signer_spec = format!("0:file:{}", admin_key.display());
    let auth = || AdminAuthArgs { signers: vec![signer_spec.clone()], nonce: None };

    let psk = [0x44u8; 32];
    let psk_path = tmp.path().join("psk.hex");
    write_private_file_atomic(&psk_path, hex::encode(psk).as_bytes()).unwrap();
    let gvr: Root = [0x7c; 32];

    // H10: Remote HTTP init with --pq-psk-file MUST fail unless --tee or explicit test override is set!
    let remote_targs = TransportArgs {
        http_url: Some("https://127.0.0.1:9443".into()),
        ca_cert: None, client_cert: None, client_key: None, tee: false, ta_uuid: DEFAULT_TA_UUID.into(),
    };
    let remote_err = execute(Command::Init {
        gvr: encode_hex_0x(&gvr), gfv: "0x00000000".into(), chain_id: 1, network: "mainnet".into(),
        preset: "mainnet".into(), threshold: 1, admin_keys: vec![admin_pk.clone()],
        min_epoch: 0, max_epoch: 5_000, fee_recipients: vec![], allow_any_fee_recipient: true,
        max_gas_limit: 36_000_000, capella_fork_version: None,
        pq_psk_file: Some(psk_path.clone()), pq_psk_stdin: false,
        allow_unsafe_remote_psk_for_tests: false, transport: remote_targs,
    }, None);
    assert!(remote_err.is_err(), "init --pq-psk-file without --tee must be rejected");

    // Initialize local TA (capella_fork_version = None to test M16!).
    let tr1 = new_inproc_transport(0x11);
    execute(Command::Init {
        gvr: encode_hex_0x(&gvr), gfv: "0x00000000".into(), chain_id: 1, network: "mainnet".into(),
        preset: "mainnet".into(), threshold: 1, admin_keys: vec![admin_pk.clone()],
        min_epoch: 0, max_epoch: 5_000, fee_recipients: vec![], allow_any_fee_recipient: true,
        max_gas_limit: 36_000_000, capella_fork_version: None,
        pq_psk_file: Some(psk_path.clone()), pq_psk_stdin: false,
        allow_unsafe_remote_psk_for_tests: false, transport: tee_targs(),
    }, Some(&tr1)).unwrap();

    // Generate pure XMSS key without warming yet, then warm via `warm --slot-id 0`!
    execute(Command::Keygen {
        scheme: "xmss".into(), with_vrf: false, inline_finalize_top: false,
        warm_cache_dir: None, warm_bottom_trees: vec![], warm_vrf_chunks: vec![],
        auth: auth(), transport: tee_targs(),
    }, Some(&tr1)).unwrap();

    let cache_dir = tmp.path().join("cache");
    let w1 = execute(Command::Warm {
        slot_id: 0, cache_dir: cache_dir.clone(), bottom_trees: vec![0, 1], vrf_chunks: vec![],
        transport: tee_targs(),
    }, Some(&tr1)).unwrap();
    assert_eq!(w1["ok"], true);
    assert_eq!(w1["warmed_bottom_trees"], serde_json::json!([0, 1]));

    // Corrupt bottom tree 0 on disk and verify `warm --slot-id 0` repairs it (does NOT skip via `.exists()`)!
    let wc = WitnessCache::new(&cache_dir).unwrap();
    let bot0 = wc.bottom_path(ValidatorSlotId(0), 0);
    let mut raw_bot = fs::read(&bot0).unwrap();
    raw_bot[150] ^= 0xff;
    fs::write(&bot0, &raw_bot).unwrap();
    let w2 = execute(Command::Warm {
        slot_id: 0, cache_dir: cache_dir.clone(), bottom_trees: vec![0], vrf_chunks: vec![],
        transport: tee_targs(),
    }, Some(&tr1)).unwrap();
    assert_eq!(w2["warmed_bottom_trees"], serde_json::json!([0]));

    // H11: SkipAheadRecover rejects out-of-range / relative leaf indices!
    assert!(execute(Command::SkipAheadRecover {
        slot_id: 0, min_epoch: 10, max_epoch: 5_000,
        min_att_leaf: Some(500), min_slot_leaf: None, min_gen_leaf: None, min_bid_leaf: None,
        min_vrf_slot: None, reset_dpa_strikes: false, auth: auth(), transport: tee_targs(),
    }, Some(&tr1)).is_err());
    assert!(execute(Command::SkipAheadRecover {
        slot_id: 0, min_epoch: 10, max_epoch: 5_000,
        min_att_leaf: None, min_slot_leaf: Some(16_000), min_gen_leaf: None, min_bid_leaf: None,
        min_vrf_slot: None, reset_dpa_strikes: false, auth: auth(), transport: tee_targs(),
    }, Some(&tr1)).is_err());

    // M16: PresignedExit with capella_fork_version=None MUST reject omitted fork versions!
    let exit_path = tmp.path().join("xmss_exit.json");
    assert!(execute(Command::PresignedExit {
        slot_id: 0, epoch: 100, validator_index: 7,
        prev_fork_version: None, curr_fork_version: None, fork_epoch: 0,
        cache_dir: Some(cache_dir.clone()), out: Some(exit_path.clone()),
        auth: auth(), transport: tee_targs(),
    }, Some(&tr1)).is_err());

    // M16: With explicit fork versions on pure-XMSS key, `--out` MUST write full JSON with xmss_signature!
    execute(Command::PresignedExit {
        slot_id: 0, epoch: 100, validator_index: 7,
        prev_fork_version: Some("0x00000000".into()), curr_fork_version: Some("0x03000000".into()), fork_epoch: 0,
        cache_dir: Some(cache_dir.clone()), out: Some(exit_path.clone()),
        auth: auth(), transport: tee_targs(),
    }, Some(&tr1)).unwrap();
    let exit_j: serde_json::Value = serde_json::from_str(&fs::read_to_string(&exit_path).unwrap()).unwrap();
    assert!(exit_j["xmss_signature"]["signature"].as_str().unwrap().starts_with("0x"));
    assert_eq!(exit_j["message"]["validator_index"], "7");

    // H11: Backup + Restore (`import --backup`) into a brand-new DR TA!
    let backup_sk = X25519SecretKey::from_bytes(&[0x93; 32]).unwrap();
    let backup_sk_path = tmp.path().join("bk_x25519.hex");
    write_private_file_atomic(&backup_sk_path, hex::encode(backup_sk.as_secret_bytes()).as_bytes()).unwrap();
    let backup_file = tmp.path().join("vault_backup.json");
    execute(Command::Backup {
        recipient_x25519_pk: encode_hex_0x(&backup_sk.public_key()),
        out: Some(backup_file.clone()), auth: auth(), transport: tee_targs(),
    }, Some(&tr1)).unwrap();

    // H11: `reset-dpa-lockout` & `disable-key` subcommands!
    let rdl = execute(Command::ResetDpaLockout { slot_id: 0, auth: auth(), transport: tee_targs() }, Some(&tr1)).unwrap();
    assert_eq!(rdl["dpa_lockout_reset"], true);
    let dk = execute(Command::DisableKey { slot_id: 0, auth: auth(), transport: tee_targs() }, Some(&tr1)).unwrap();
    assert_eq!(dk["tombstoned"], true);

    // Fresh DR TA -> restore from encrypted backup via `import --backup`!
    let tr2 = new_inproc_transport(0x22);
    execute(Command::Init {
        gvr: encode_hex_0x(&gvr), gfv: "0x00000000".into(), chain_id: 1, network: "mainnet".into(),
        preset: "mainnet".into(), threshold: 1, admin_keys: vec![admin_pk],
        min_epoch: 0, max_epoch: 5_000, fee_recipients: vec![], allow_any_fee_recipient: true,
        max_gas_limit: 36_000_000, capella_fork_version: Some("0x03000000".into()),
        pq_psk_file: Some(psk_path.clone()), pq_psk_stdin: false,
        allow_unsafe_remote_psk_for_tests: false, transport: tee_targs(),
    }, Some(&tr2)).unwrap();

    let restored = execute(Command::Import {
        keystore: None, password_file: None, password_stdin: false, bls_sk_file: None,
        xmss_seed_file: None, vrf_seed_file: None, vrf_chunk_idx: 0, backup: Some(backup_file),
        backup_x25519_sk_file: Some(backup_sk_path), backup_pq_psk_file: None,
        pq_psk_file: Some(psk_path), pq_psk_stdin: false, auth: auth(), transport: tee_targs(),
    }, Some(&tr2)).unwrap();
    assert_eq!(restored["restored_from_backup"], true);
    assert_eq!(restored["imported"].as_array().unwrap().len(), 1);
    assert_eq!(restored["imported"][0]["scheme_id"], "0x0101");
}

#[test]
fn r2_h1_concurrent_admin_xmss_signing_never_reuses_leaf() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};

    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("concurrent_admin.json");
    let kg = execute(Command::AdminKeygen { out: key_path.clone(), pq: true, force: false }, None).unwrap();
    let xpk_bytes = hex::decode(kg["xmss_pk"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    let upstream_xpk = lean_xmss::LeanXmssPublicKey::from_bytes(&xpk_bytes.try_into().unwrap());
    let signer_spec = format!("0:file:{}", key_path.display());
    let gvr: Root = [0x6c; 32];

    const THREADS: usize = 8;
    const ITERS: usize = 2;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let bar = Arc::clone(&barrier);
        let spec = signer_spec.clone();
        handles.push(std::thread::spawn(move || {
            let mut local = Vec::with_capacity(ITERS);
            bar.wait();
            for i in 0..ITERS {
                let signer = load_signer_spec(&spec).unwrap();
                let nonce = (t * ITERS + i + 1) as u64;
                let action = AdminAction::UpdateEpochLease {
                    lease: EpochLease { min_epoch: nonce, max_epoch: nonce + 1000 },
                };
                let frame = sign_admin_action(&gvr, 1, NetworkClass::Mainnet, nonce, &[], &action, &[signer])
                    .expect("concurrent sign_admin_action must succeed under journal file lock");
                let env: tz_signer_wire::AdminCommandEnvelope = tz_signer_wire::decode_frame(&frame).unwrap();
                let xsig = env.signatures[0].xmss_sig.as_ref().unwrap();
                let leaf = u32::from_le_bytes(xsig[..4].try_into().unwrap());
                let digest = tz_signer_core::crypto::admin_auth::compute_admin_signing_digest(
                    &gvr, 1, NetworkClass::Mainnet, nonce, &env.raw_action,
                );
                let arr: [u8; tz_signer_wire::XMSS_SIG_LEN] = xsig.as_slice().try_into().unwrap();
                assert!(lean_xmss::verify(&upstream_xpk, &digest, &lean_xmss::LeanXmssSignature::from_bytes(&arr)));
                local.push(leaf);
            }
            local
        }));
    }

    let mut all_leaves = HashSet::with_capacity(THREADS * ITERS);
    for h in handles {
        for leaf in h.join().expect("worker thread panicked") {
            assert!(all_leaves.insert(leaf), "CRITICAL: duplicate WOTS+C admin leaf {leaf}!");
        }
    }
    assert_eq!(all_leaves.len(), THREADS * ITERS);
    for expected in 1..=(THREADS * ITERS) as u32 {
        assert!(all_leaves.contains(&expected), "missing leaf {expected}");
    }
    let jpath = journal_path_for_key_file(&key_path);
    let journal: AdminXmssJournal = serde_json::from_str(&fs::read_to_string(&jpath).unwrap()).unwrap();
    assert_eq!(journal.next_leaf, (THREADS * ITERS) as u32 + 1);
    assert_eq!(journal.last_digest_per_leaf.len(), THREADS * ITERS);
    assert!(jpath.with_extension("lock").exists(), "sibling .xmss-journal.lock must be created");
}
