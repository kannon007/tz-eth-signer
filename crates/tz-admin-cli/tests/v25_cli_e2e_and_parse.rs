#![cfg(feature = "experimental-suites")]

//! V5 CLI 12-subcommand closed loop, 14-subcommand clap parse, journal lock, and fail-closed tests.

#[cfg(feature = "v25-dev-unlocked")]
mod common;

#[cfg(feature = "v25-dev-unlocked")]
mod v25_cli_e2e {
    use std::fs;

    use super::common::{run_cli, CountingTransport, CAPELLA_FV_HEX, FEE_RECIP, GFV_HEX, GVR_HEX};
    use ed25519_dalek::SigningKey;
    use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
    use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, LeanXmssV25Signature};

    #[test]
    fn v25_cli_full_12_subcommand_closed_loop_with_live_nonce() {
        let tmp = tempfile::tempdir().unwrap();
        let (k0_p, k1_p) = (tmp.path().join("admin0.json"), tmp.path().join("admin1.json"));
        let k0 = generate_v25_admin_keyfile(&k0_p, true, 6, false).unwrap()["admin_key_spec"].as_str().unwrap().to_string();
        let k1 = generate_v25_admin_keyfile(&k1_p, true, 6, false).unwrap()["admin_key_spec"].as_str().unwrap().to_string();
        let (s0, s1) = (format!("0:file:{}", k0_p.display()), format!("1:file:{}", k1_p.display()));
        let tr = CountingTransport::new([0x33; 32]);
        let run = |extra: &[&str]| {
            let mut argv = extra.to_vec();
            argv.extend_from_slice(&["--signer", &s0, "--signer", &s1, "--tee"]);
            run_cli(Some(&tr), &argv).unwrap()
        };

        let st0 = run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap();
        assert_eq!((st0["boot_state"].as_str(), st0["v25_admin_nonce"].as_u64()), (Some("B0"), Some(0)));

        let init_base = [
            "v25-init", "--gvr", GVR_HEX, "--gfv", GFV_HEX, "--threshold", "2",
            "--v25-admin-key", &k0, "--v25-admin-key", &k1, "--max-epoch", "10000",
            "--fee-recipient", FEE_RECIP, "--max-gas-limit", "36000000", "--capella-fork-version", CAPELLA_FV_HEX,
        ];
        let mut s1_args = init_base.to_vec();
        s1_args.extend_from_slice(&["--stage", "s1"]);
        let init_s1 = run(&s1_args);
        assert_eq!(init_s1["boot_state"], "P1");
        let init_id = init_s1["init_id"].as_str().unwrap().to_string();
        let mut full_args = init_base.to_vec();
        full_args.extend_from_slice(&["--stage", "full", "--expected-init-id", &init_id]);
        let init_full = run(&full_args);
        assert_eq!((init_full["ok"].as_bool(), init_full["boot_state"].as_str(), init_full["init_id"].as_str()), (Some(true), Some("P5Sealed"), Some(init_id.as_str())));

        let st1 = run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap();
        assert_eq!((st1["boot_state"].as_str(), st1["v25_admin_nonce"].as_u64(), &st1["admin_xmss_last_leaves"]), (Some("P5Sealed"), Some(0), &serde_json::json!([1, 1])));
        assert!(st1["telemetry"].is_object());

        let gen0 = run(&["v25-generate", "--slot-id", "0", "--log-lifetime", "4", "--mode", "orbit", "--role", "validator", "--erc8517-account", "7"]);
        assert_eq!((gen0["slot_id"].as_u64(), gen0["v25_admin_nonce"].as_u64(), gen0["ceremony_initialized"].as_bool()), (Some(0), Some(1), Some(false)));
        let (bls0_hex, xmss0_hex) = (gen0["bls_pk"].as_str().unwrap().to_string(), gen0["xmss_pk"].as_str().unwrap().to_string());

        let gen1 = run(&["v25-generate", "--slot-id", "1", "--log-lifetime", "4", "--mode", "fixed", "--role", "builder"]);
        assert_eq!((gen1["slot_id"].as_u64(), gen1["v25_admin_nonce"].as_u64(), gen1["bls_pk"].is_null()), (Some(1), Some(2), true));
        assert_eq!(run_cli(Some(&tr), &["v25-pubkeys", "--tee"]).unwrap().as_array().unwrap().len(), 2);

        let pop_out = tmp.path().join("pop_s0.json");
        let pop_out_s = pop_out.to_string_lossy().to_string();
        let pop0 = run(&["v25-sign-pop", "--slot-id", "0", "--bls-pk", &bls0_hex, "--pop-leaf", "2", "--out", &pop_out_s]);
        assert_eq!((pop0["pop_leaf"].as_u64(), pop0["v25_admin_nonce"].as_u64(), pop0["value"].as_str(), pop_out.exists()), (Some(2), Some(3), Some("0"), true));
        assert_eq!(parse_hex_vec(pop0["data"].as_str().unwrap(), "cd").unwrap().len(), 2394);
        let pop0_sig_hex = pop0["signature"].as_str().unwrap().to_string();
        let pop0_msg: [u8; 40] = parse_hex_vec(pop0["pop_message"].as_str().unwrap(), "msg").unwrap().try_into().unwrap();
        let xmss0_pk = LeanXmssV25PublicKey::try_from_slice(&parse_hex_vec(&xmss0_hex, "pk").unwrap()).unwrap();
        let pop0_sig = LeanXmssV25Signature::try_from_slice(&parse_hex_vec(&pop0_sig_hex, "sig").unwrap()).unwrap();
        assert!(xmss_v25::verify(&xmss0_pk, &pop0_msg, &pop0_sig).is_ok());

        let reg0 = run(&["v25-register", "--slot-id", "0", "--xmss-pk", &xmss0_hex, "--bls-pk", &bls0_hex, "--proof-of-possession", &pop0_sig_hex]);
        assert_eq!((reg0["registered"].as_bool(), reg0["pop_leaf"].as_u64(), reg0["v25_admin_nonce"].as_u64()), (Some(true), Some(2), Some(4)));

        let pop1 = run(&["v25-sign-pop", "--slot-id", "1", "--bls-pk", &bls0_hex]);
        assert_eq!((pop1["slot_id"].as_u64(), pop1["v25_admin_nonce"].as_u64()), (Some(1), Some(5)));
        assert_eq!((parse_hex_vec(pop1["pq_data"].as_str().unwrap(), "pq").unwrap().len(), parse_hex_vec(pop1["data"].as_str().unwrap(), "cd").unwrap().len()), (40, 2352));

        let rot = run(&["v25-rotate-policy", "--slot-id", "0", "--mode", "fixed", "--min-epoch", "10", "--max-epoch", "50000"]);
        let dis1 = run(&["v25-disable", "--slot-id", "1"]);
        let r_dpa = run(&["v25-reset-dpa", "--slot-id", "0"]);
        assert_eq!((rot["ok"].as_bool(), rot["v25_admin_nonce"].as_u64(), dis1["disabled"].as_bool(), dis1["v25_admin_nonce"].as_u64(), r_dpa["dpa_lockout_reset"].as_bool(), r_dpa["v25_admin_nonce"].as_u64()), (Some(true), Some(6), Some(true), Some(7), Some(true), Some(8)));

        let h1_path = tmp.path().join("handover_s1.json");
        let h1_s = h1_path.to_string_lossy().to_string();
        let exp1 = run(&["v25-export-eip8559", "--slot-id", "1", "--out", &h1_s]);
        assert_eq!((exp1["interchange_format_version"].as_str(), exp1["frozen"].as_bool(), exp1["revocation_receipt"].is_null(), exp1["v25_admin_nonce"].as_u64()), (Some("6"), Some(false), true, Some(9)));

        let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&h1_path).unwrap()).unwrap();
        assert!(doc["metadata"]["interchange_format_version"] == "6" && doc.get("closed_intervals").is_none());
        doc["data"][0]["used_leaf_ranges"] = serde_json::json!([{"first": "0", "last": "3"}]);
        fs::write(&h1_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let imp1 = run(&["v25-import-eip8559", "--file", &h1_s, "--allow-unfrozen-merge"]);
        assert_eq!((imp1["slot_id"].as_u64(), imp1["merged_interval_count"].as_u64(), imp1["tombstoned"].as_bool(), imp1["v25_admin_nonce"].as_u64()), (Some(1), Some(1), Some(true), Some(10)));

        let frozen_path = tmp.path().join("handover_frozen.json");
        let frozen_s = frozen_path.to_string_lossy().to_string();
        let target_pk_hex = encode_hex_0x(&SigningKey::from_bytes(&[0x9A; 32]).verifying_key().to_bytes());
        let exp_f = run(&["v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--target-device-pk", &target_pk_hex, "--out", &frozen_s]);
        assert_eq!((exp_f["frozen"].as_bool(), exp_f["target_device_pk"].as_str(), exp_f["v25_admin_nonce"].as_u64(), frozen_path.exists()), (Some(true), Some(target_pk_hex.as_str()), Some(11), true));
        assert_eq!((exp_f["target_nonce"].as_str().unwrap().len(), exp_f["transfer_id"].as_str().unwrap().len(), parse_hex_vec(exp_f["revocation_receipt"].as_str().unwrap(), "receipt").unwrap().len()), (66, 66, 48));
        let st_rev = run_cli(Some(&tr), &["v25-status", "--tee"]).unwrap();
        assert_eq!((st_rev["boot_state"].as_str(), st_rev["storage_fault"].as_str()), (Some("F3"), Some("RevokedTombstone")));
    }
}

mod v25_cli_parse_and_gate {
    use std::fs;
    use std::path::Path;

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

        for argv in [
            &["v25-init", "--gvr", gvr, "--v25-admin-key", pk32, "--signer", "0:file:k.json", "--tee"][..],
            &["v25-status", "--tee"], &["v25-pubkeys", "--tee"],
            &["v25-promote", "--slot-id", "0", "--signer", "0:file:k.json", "--tee"],
            &["v25-register", "--slot-id", "0", "--xmss-pk", pk40, "--proof-of-possession", "@pop.hex", "--signer", "0:file:k.json", "--tee"],
            &["v25-generate", "--slot-id", "0", "--log-lifetime", "6", "--mode", "orbit", "--role", "validator", "--signer", "0:file:k.json", "--tee"],
            &["v25-sign-pop", "--slot-id", "0", "--sweep-threshold", "2048", "--signer", "0:file:k.json", "--tee"],
            &["v25-sign-pop", "--slot-id", "0", "--sweep-threshold", "2048", "--lip46-node-operator-id", "7", "--lip46-key-index", "3", "--signer", "0:file:k.json", "--tee"],
            &["v25-disable", "--slot-id", "0", "--signer", "0:file:k.json", "--tee"],
            &["v25-reset-dpa", "--slot-id", "0", "--signer", "0:file:k.json", "--tee"],
            &["v25-rotate-policy", "--slot-id", "0", "--mode", "fixed", "--signer", "0:file:k.json", "--tee"],
            &["v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--target-device-pk", pk32, "--target-nonce", gvr, "--out", "frozen.json", "--signer", "0:file:k.json", "--tee"],
            &["v25-import-eip8559", "--file", "handover.json", "--require-tombstone", "--confirm-signer-stopped", "--expect-all-locked-unlocked", "--signer", "0:file:k.json", "--tee"],
            &["v25-import-validator", "--slot-id", "0", "--xmss-seed-file", "seed.hex", "--vrf-seed-file", "vrf.hex", "--expected-source-device-pk", pk32, "--signer", "0:file:k.json", "--tee"],
            &["v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:99", "--min-epoch", "10", "--max-epoch", "500", "--min-block-slot", "319", "--min-source-epoch", "8", "--min-target-epoch", "9", "--confirm-dead-board-no-tombstone", "--signer", "0:file:k.json", "--tee"],
        ] {
            let mut full = vec!["tz-admin-cli"];
            full.extend_from_slice(argv);
            let p = Cli::try_parse_from(&full).unwrap_or_else(|e| panic!("failed {argv:?}: {e}"));
            assert!(matches!(p.command, Command::V25Init(_) | Command::V25Status { .. } | Command::V25Pubkeys { .. } | Command::V25Promote(_) | Command::V25Register(_) | Command::V25Generate(_) | Command::V25SignPop(_) | Command::V25Disable(_) | Command::V25ResetDpa(_) | Command::V25RotatePolicy(_) | Command::V25ExportEip8559(_) | Command::V25ImportEip8559(_) | Command::V25ImportValidator(_) | Command::V25EmergencyRecover(_)));
        }

        for bad in [
            &["tz-admin-cli", "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--transfer-id", gvr, "--out", "frozen.json", "--signer", "0:file:k.json", "--tee"][..],
            &["tz-admin-cli", "v25-sign-pop", "--slot-id", "0", "--role", "builder", "--signer", "0:file:k.json", "--tee"],
            &["tz-admin-cli", "v25-import-validator", "--slot-id", "0", "--xmss-seed-file", "seed.hex", "--vrf-seed", gvr, "--signer", "0:file:k.json", "--tee"],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "must reject {bad:?}");
        }

        for (extra, expect_pk) in [(&[][..], None), (&["--target-device-pk", pk32][..], Some(pk32))] {
            let mut argv = vec!["tz-admin-cli", "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover", "--target-status-file", "board_b_status.json", "--out", "frozen.json", "--signer", "0:file:k.json", "--tee"];
            argv.extend_from_slice(extra);
            let p = Cli::try_parse_from(&argv).unwrap();
            assert!(matches!(p.command, Command::V25ExportEip8559(ref a) if a.target_status_file.as_deref() == Some(Path::new("board_b_status.json")) && a.target_device_pk.as_deref() == expect_pk));
        }
    }

    #[test]
    fn hybrid_pq_admin_signer_journal_lock_conflict_and_monotonic_advance() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("admin0.json");
        let generated = generate_v25_admin_keyfile(&key_path, true, 4, false).unwrap();
        assert!(generated["xmss_pk"].as_str().is_some() && generated["xmss_log_lifetime"] == 4);

        let signer = load_signer_spec(&format!("0:file:{}", key_path.display())).unwrap();
        let (pk, _) = derive_v25_admin_xmss(signer.xmss_seed.as_ref().unwrap(), 4).unwrap();
        let (gvr, dev_pk, init_id): (Root, [u8; 32], [u8; 32]) = ([0x4b; 32], [0x61; 32], [0x62; 32]);
        let action = AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 });
        let sign = |cid, nc, nonce, ta_last, s: &[LoadedAdminSigner]| {
            sign_v25_admin_action(&dev_pk, &init_id, &gvr, cid, nc, nonce, &[ta_last], None, &action, s)
        };

        let lock_path = v25_journal_lock_path(tmp.path());
        fs::write(&lock_path, "pid=99999\n").unwrap();
        assert!(sign(1, NetworkClass::Mainnet, 1, None, std::slice::from_ref(&signer)).unwrap_err().contains("lock conflict"));
        assert!(!v25_journal_path(tmp.path()).exists());
        fs::remove_file(&lock_path).unwrap();

        for (nonce, ta_last, expect_leaf) in [(1, None, 0u32), (2, Some(0), 1), (3, Some(4), 5)] {
            let frame = sign(1, NetworkClass::Mainnet, nonce, ta_last, std::slice::from_ref(&signer)).unwrap();
            assert!(!lock_path.exists());
            let env: AdminCommandEnvelopeV25 = decode_frame(&frame).unwrap();
            let sig = env.signatures[0].xmss_sig.as_ref().unwrap();
            assert_eq!(sig.try_leaf_index_be().unwrap(), expect_leaf);
            if nonce == 1 {
                let d = compute_admin_signing_digest_v6(&dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, 1, &env.raw_action);
                let mut m = [0u8; 40];
                (m[..32].copy_from_slice(&d), m[32..].copy_from_slice(&1u64.to_be_bytes()));
                assert!(xmss_v25::verify(&pk, &m, sig).is_ok());
            }
        }
        let j: V25XmssJournalFile = serde_json::from_str(&fs::read_to_string(v25_journal_path(tmp.path())).unwrap()).unwrap();
        let entry = &j.entries[&hex::encode(pk.as_bytes())];
        assert!(entry.last_used_leaf == Some(5) && [0, 1, 5].iter().all(|l| entry.used_leaves.contains_key(l)));

        assert!(sign(999, NetworkClass::Testnet, 4, Some(5), std::slice::from_ref(&signer)).unwrap_err().contains("refusing to reuse"));
        let no_file = LoadedAdminSigner { signer_index: 0, ed25519_seed: Zeroizing::new([0x11; 32]), xmss_seed: Some(Zeroizing::new([0x22; 32])), xmss_log_lifetime: Some(4), journal_path: None };
        assert!(sign(1, NetworkClass::Mainnet, 4, None, &[no_file]).is_err());
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    #[test]
    fn locked_engine_fails_closed_for_v25_status() {
        use tz_admin_cli::cli::TransportArgs;
        use tz_admin_cli::commands::execute;
        use tz_signer_core::SignerEngine;
        use tz_signer_http::transport::{InProcessTransport, DEFAULT_TA_UUID};
        use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

        let tr = InProcessTransport::new(SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x11; 32]), TestMonotonicClock::new(1000)).unwrap());
        let targs = TransportArgs { http_url: None, ca_cert: None, client_cert: None, client_key: None, tee: false, ta_uuid: DEFAULT_TA_UUID.into() };
        assert!(execute(Command::V25Status { transport: targs }, Some(&tr)).unwrap_err().contains("InvalidScheme"));
    }
}
