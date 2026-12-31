#![cfg(feature = "experimental-suites")]

//! Clap CLI parsing coverage for all 12 `v25-*` subcommands, hybrid PQ admin signer unit tests
//! (`.xmss-journal.lock` conflict, atomic `.xmss-journal.json`, TA leaf sync, cross-chain block),
//! and fail-closed gate verification under locked `experimental-suites` builds.

use std::fs;

use clap::Parser;
use tz_admin_cli::ceremony::{load_signer_spec, LoadedAdminSigner};
use tz_admin_cli::cli::{Cli, Command};
use tz_admin_cli::v25_admin_signer::{
    derive_v25_admin_xmss, generate_v25_admin_keyfile, sign_v25_admin_action,
    v25_journal_lock_path, v25_journal_path, V25XmssJournalFile,
};
use tz_signer_core::crypto::admin_auth_v25::compute_admin_signing_digest_v6;
use tz_signer_core::crypto::xmss_v25;
use tz_signer_wire::commands::AdminCommandEnvelopeV25;
use tz_signer_wire::pq_v25::AdminActionV25;
use tz_signer_wire::pq_v25_ext::DisableValidatorV25;
use tz_signer_wire::{decode_frame, NetworkClass, Root};
use zeroize::Zeroizing;

#[test]
fn all_14_v25_subcommands_parse_via_clap() {
    let gvr = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let pk32 = "0x2222222222222222222222222222222222222222222222222222222222222222";
    let pk40 = "0x33333333333333333333333333333333333333333333333333333333333333333333333333333333";

    let cases: &[&[&str]] = &[
        &["tz-admin-cli", "v25-init", "--gvr", gvr, "--v25-admin-key", pk32, "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-status", "--tee"],
        &["tz-admin-cli", "v25-pubkeys", "--tee"],
        &["tz-admin-cli", "v25-promote", "--slot-id", "0", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-register", "--slot-id", "0", "--xmss-pk", pk40, "--proof-of-possession", "@pop.hex", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-generate", "--slot-id", "0", "--log-lifetime", "6", "--mode", "orbit", "--role", "validator", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-sign-pop", "--slot-id", "0", "--sweep-threshold", "2048", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-disable", "--slot-id", "0", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-reset-dpa", "--slot-id", "0", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-rotate-policy", "--slot-id", "0", "--mode", "fixed", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--target-device-pk", pk32, "--target-nonce", gvr, "--out", "frozen.json", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-import-eip8559", "--file", "handover.json", "--require-tombstone", "--confirm-signer-stopped", "--expect-all-locked-unlocked", "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-import-validator", "--slot-id", "0", "--xmss-seed-file", "seed.hex", "--vrf-seed-file", "vrf.hex", "--expected-source-device-pk", pk32, "--signer", "0:file:k.json", "--tee"],
        &["tz-admin-cli", "v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:99", "--min-epoch", "10", "--max-epoch", "500", "--min-block-slot", "319", "--min-source-epoch", "8", "--min-target-epoch", "9", "--confirm-dead-board-no-tombstone", "--signer", "0:file:k.json", "--tee"],
    ];

    assert_eq!(cases.len(), 14);
    // Removed --transfer-id on v25-export-eip8559, removed --role on v25-sign-pop, and forbidden plaintext --vrf-seed must be rejected by clap.
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
        "--transfer-id", gvr, "--out", "frozen.json", "--signer", "0:file:k.json", "--tee",
    ]).is_err());
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "v25-sign-pop", "--slot-id", "0", "--role", "builder",
        "--signer", "0:file:k.json", "--tee",
    ]).is_err());
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "v25-import-validator", "--slot-id", "0", "--xmss-seed-file", "seed.hex",
        "--vrf-seed", gvr, "--signer", "0:file:k.json", "--tee",
    ]).is_err());
    // LIP-46 options parse cleanly on v25-sign-pop.
    assert!(Cli::try_parse_from([
        "tz-admin-cli", "v25-sign-pop", "--slot-id", "0", "--sweep-threshold", "2048",
        "--lip46-node-operator-id", "7", "--lip46-key-index", "3",
        "--signer", "0:file:k.json", "--tee",
    ]).is_ok());
    // --target-status-file parses standalone and jointly with --target-device-pk.
    let parsed_sf = Cli::try_parse_from([
        "tz-admin-cli", "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
        "--target-status-file", "board_b_status.json", "--out", "frozen.json",
        "--signer", "0:file:k.json", "--tee",
    ]).unwrap();
    assert!(matches!(
        parsed_sf.command,
        Command::V25ExportEip8559(ref a)
            if a.target_status_file.as_deref() == Some(std::path::Path::new("board_b_status.json"))
                && a.target_device_pk.is_none()
    ));
    let parsed_both = Cli::try_parse_from([
        "tz-admin-cli", "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
        "--target-status-file", "board_b_status.json", "--target-device-pk", pk32,
        "--out", "frozen.json", "--signer", "0:file:k.json", "--tee",
    ]).unwrap();
    assert!(matches!(
        parsed_both.command,
        Command::V25ExportEip8559(ref a)
            if a.target_status_file.as_deref() == Some(std::path::Path::new("board_b_status.json"))
                && a.target_device_pk.as_deref() == Some(pk32)
    ));
    for argv in cases {
        let parsed = Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed {:?}: {e}", argv));
        assert!(matches!(
            parsed.command,
            Command::V25Init(_)
                | Command::V25Status { .. }
                | Command::V25Pubkeys { .. }
                | Command::V25Promote(_)
                | Command::V25Register(_)
                | Command::V25Generate(_)
                | Command::V25SignPop(_)
                | Command::V25Disable(_)
                | Command::V25ResetDpa(_)
                | Command::V25RotatePolicy(_)
                | Command::V25ExportEip8559(_)
                | Command::V25ImportEip8559(_)
                | Command::V25ImportValidator(_)
                | Command::V25EmergencyRecover(_)
        ));
    }
}

#[test]
fn hybrid_pq_admin_signer_journal_lock_conflict_and_monotonic_advance() {
    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("admin0.json");
    let generated = generate_v25_admin_keyfile(&key_path, true, 4, false).unwrap();
    assert!(generated["xmss_pk"].as_str().is_some());
    assert_eq!(generated["xmss_log_lifetime"], 4);

    let spec = format!("0:file:{}", key_path.display());
    let signer = load_signer_spec(&spec).unwrap();
    let (pk, _) = derive_v25_admin_xmss(signer.xmss_seed.as_ref().unwrap(), 4).unwrap();
    let gvr: Root = [0x4b; 32];
    let dev_pk = [0x61; 32];
    let init_id = [0x62; 32];
    let action = AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 });

    // 1. Pre-existing .xmss-journal.lock MUST fail closed with lock conflict and NOT create journal.
    let lock_path = v25_journal_lock_path(tmp.path());
    fs::write(&lock_path, "pid=99999\n").unwrap();
    let lock_err = sign_v25_admin_action(
        &dev_pk,
        &init_id,
        &gvr,
        1,
        NetworkClass::Mainnet,
        1,
        &[None],
        None,
        &action,
        std::slice::from_ref(&signer),
    )
    .unwrap_err();
    assert!(lock_err.contains("lock conflict"), "unexpected err: {lock_err}");
    assert!(!v25_journal_path(tmp.path()).exists());
    fs::remove_file(&lock_path).unwrap();

    // 2. First signature uses leaf 0, persists .xmss-journal.json, cleans .xmss-journal.lock, and verifies!
    let frame1 = sign_v25_admin_action(
        &dev_pk,
        &init_id,
        &gvr,
        1,
        NetworkClass::Mainnet,
        1,
        &[None],
        None,
        &action,
        std::slice::from_ref(&signer),
    )
    .unwrap();
    assert!(!lock_path.exists(), "lock guard must clean up .xmss-journal.lock");
    let env1: AdminCommandEnvelopeV25 = decode_frame(&frame1).unwrap();
    let sig1 = env1.signatures[0].xmss_sig.as_ref().unwrap();
    assert_eq!(sig1.try_leaf_index_be().unwrap(), 0);
    let d1 = compute_admin_signing_digest_v6(&dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 1, &env1.raw_action);
    let mut m1 = [0u8; 40];
    m1[..32].copy_from_slice(&d1);
    m1[32..].copy_from_slice(&1u64.to_be_bytes());
    assert!(xmss_v25::verify(&pk, &m1, sig1).is_ok());

    // 3. Second signature advances monotonically to leaf 1.
    let frame2 = sign_v25_admin_action(
        &dev_pk,
        &init_id,
        &gvr,
        1,
        NetworkClass::Mainnet,
        2,
        &[Some(0)],
        None,
        &action,
        std::slice::from_ref(&signer),
    )
    .unwrap();
    let env2: AdminCommandEnvelopeV25 = decode_frame(&frame2).unwrap();
    assert_eq!(env2.signatures[0].xmss_sig.as_ref().unwrap().try_leaf_index_be().unwrap(), 1);

    // 4. When TA last leaf is ahead within MAX_AUTO_SYNC_GAP (Some(4) -> next=5, gap=3 <= 4),
    //    signer jumps cleanly to leaf 5.
    let frame3 = sign_v25_admin_action(
        &dev_pk,
        &init_id,
        &gvr,
        1,
        NetworkClass::Mainnet,
        3,
        &[Some(4)],
        None,
        &action,
        std::slice::from_ref(&signer),
    )
    .unwrap();
    let env3: AdminCommandEnvelopeV25 = decode_frame(&frame3).unwrap();
    assert_eq!(env3.signatures[0].xmss_sig.as_ref().unwrap().try_leaf_index_be().unwrap(), 5);

    let j: V25XmssJournalFile =
        serde_json::from_str(&fs::read_to_string(v25_journal_path(tmp.path())).unwrap()).unwrap();
    let entry = j.entries.get(&hex::encode(pk.as_bytes())).unwrap();
    assert_eq!(entry.last_used_leaf, Some(5));
    assert!(entry.used_leaves.contains_key(&0));
    assert!(entry.used_leaves.contains_key(&1));
    assert!(entry.used_leaves.contains_key(&5));

    // 5. Cross-chain reuse with same PQ key MUST be rejected.
    let cross_err = sign_v25_admin_action(
        &dev_pk,
        &init_id,
        &gvr,
        999,
        NetworkClass::Testnet,
        4,
        &[Some(5)],
        None,
        &action,
        std::slice::from_ref(&signer),
    )
    .unwrap_err();
    assert!(cross_err.contains("refusing to reuse"), "unexpected err: {cross_err}");

    // 6. PQ signer without file-backed journal path MUST be rejected.
    let no_file = LoadedAdminSigner {
        signer_index: 0,
        ed25519_seed: Zeroizing::new([0x11; 32]),
        xmss_seed: Some(Zeroizing::new([0x22; 32])),
        xmss_log_lifetime: Some(4),
        journal_path: None,
    };
    assert!(sign_v25_admin_action(&dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 4, &[None], None, &action, &[no_file]).is_err());
}

#[cfg(not(feature = "v25-dev-unlocked"))]
#[test]
fn locked_engine_fails_closed_for_v25_status() {
    use tz_admin_cli::cli::TransportArgs;
    use tz_admin_cli::commands::execute;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::SignerEngine;
    use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};

    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x11; 32]),
        TestMonotonicClock::new(1000),
    )
    .unwrap();
    let tr = InProcessTransport::new(eng);
    let targs = TransportArgs {
        http_url: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
        tee: false,
        ta_uuid: DEFAULT_TA_UUID.into(),
    };
    let err = execute(Command::V25Status { transport: targs }, Some(&tr)).unwrap_err();
    assert!(err.contains("InvalidScheme"), "expected InvalidScheme, got: {err}");
}
