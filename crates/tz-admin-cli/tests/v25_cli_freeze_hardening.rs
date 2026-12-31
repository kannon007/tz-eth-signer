#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Merged V5 CLI freeze & stderr-fallback hardening tests (Rounds 2 & 3).

mod round2 {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
    use tz_admin_cli::cli_v25::{
        V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25InitArgs, V25SlotAdminArgs,
    };
    use tz_admin_cli::commands::execute;
    use tz_admin_cli::eip8559_v6_json::{
        parse_eip8559_v6_json, persist_eip8559_export_output, FROZEN_HANDOVER_STDERR_BEGIN,
        FROZEN_HANDOVER_STDERR_END,
    };
    use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::SignerEngine;
    use tz_signer_http::api_types::encode_hex_0x;
    use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport, DEFAULT_TA_UUID};
    use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25};

    const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

    fn dummy_targs() -> TransportArgs {
        TransportArgs {
            http_url: None,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            tee: false,
            ta_uuid: DEFAULT_TA_UUID.into(),
        }
    }

    struct CountingTransport<T: TeeTransport> {
        inner: T,
        total_calls: AtomicUsize,
        export_calls: AtomicUsize,
        import_calls: AtomicUsize,
        sabotage_out_dir_after_export: Mutex<Option<PathBuf>>,
    }

    impl<T: TeeTransport> CountingTransport<T> {
        fn new(inner: T) -> Self {
            Self {
                inner,
                total_calls: AtomicUsize::new(0),
                export_calls: AtomicUsize::new(0),
                import_calls: AtomicUsize::new(0),
                sabotage_out_dir_after_export: Mutex::new(None),
            }
        }
        fn reset_counts(&self) {
            self.total_calls.store(0, Ordering::SeqCst);
            self.export_calls.store(0, Ordering::SeqCst);
            self.import_calls.store(0, Ordering::SeqCst);
        }
    }

    impl<T: TeeTransport> TeeTransport for CountingTransport<T> {
        fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
            self.total_calls.fetch_add(1, Ordering::SeqCst);
            if cmd_id == CMD_EIP8559_EXPORT_V25 {
                self.export_calls.fetch_add(1, Ordering::SeqCst);
            } else if cmd_id == CMD_EIP8559_IMPORT_V25 {
                self.import_calls.fetch_add(1, Ordering::SeqCst);
            }
            let resp = self.inner.invoke(cmd_id, input_frame)?;
            if cmd_id == CMD_EIP8559_EXPORT_V25 {
                if let Some(dir_path) = self.sabotage_out_dir_after_export.lock().unwrap().take() {
                    fs::create_dir_all(&dir_path).unwrap();
                }
            }
            Ok(resp)
        }
    }

    fn setup_v5_cli(
        tmp: &tempfile::TempDir,
    ) -> (
        CountingTransport<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>,
        AdminAuthArgs,
    ) {
        let k0_path = tmp.path().join("admin0.json");
        let k0 = generate_v25_admin_keyfile(&k0_path, false, 4, false).unwrap();
        let auth = AdminAuthArgs {
            signers: vec![format!("0:file:{}", k0_path.display())],
            nonce: None,
            confirm_xmss_leaf_jump: Vec::new(),
        };
        let eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new([0xC1; 32]),
            TestMonotonicClock::new(100_000),
        )
        .unwrap();
        let tr = CountingTransport::new(InProcessTransport::new(eng));
        execute(
            Command::V25Init(V25InitArgs {
                gvr: GVR_HEX.into(),
                gfv: "0x00000000".into(),
                chain_id: 1,
                network: "mainnet".into(),
                preset: "mainnet".into(),
                mode: "orbit".into(),
                threshold: 1,
                v25_admin_keys: vec![k0["admin_key_spec"].as_str().unwrap().into()],
                min_epoch: 0,
                max_epoch: 500,
                fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
                allow_any_fee_recipient: false,
                max_gas_limit: 36_000_000,
                capella_fork_version: Some("0x03000000".into()),
                allow_voluntary_exit: true,
                allow_deposit: false,
                allow_builder_request_auth: false,
                genesis_time: None,
                stage: "full".into(),
                expected_init_id: None,
                pq_psk_file: None,
                pq_psk_stdin: false,
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        (tr, auth)
    }

    #[test]
    fn p1_2_freeze_requires_out_prechecks_writability_and_falls_back_to_stderr() {
        let tmp = tempfile::tempdir().unwrap();
        let (tr, auth) = setup_v5_cli(&tmp);

        execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 0,
                log_lifetime: 4,
                mode: "orbit".into(),
                role: "validator".into(),
                erc8517_account: Some(0),
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();

        let target_pk = encode_hex_0x(&SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes());
        let mk_exp = |slot: u8, freeze: bool, tpk: Option<String>, out: Option<PathBuf>, a: &AdminAuthArgs| {
            V25ExportEip8559Args {
                slot_id: Some(slot), freeze_for_handover: freeze, all_active_slots: false, reexport_frozen: false,
                target_device_pk: tpk, target_status_file: None, target_nonce: None, out,
                signers: a.signers.clone(), nonce: a.nonce,
                confirm_xmss_leaf_jump: a.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
            }
        };
        // 1. --freeze-for-handover without --out -> 0 SMC sent!
        tr.reset_counts();
        let err = execute(
            Command::V25ExportEip8559(mk_exp(0, true, Some(target_pk.clone()), None, &auth)),
            Some(&tr),
        )
        .unwrap_err();
        assert!(err.contains("--out"), "unexpected err: {err}");
        assert_eq!(tr.total_calls.load(Ordering::SeqCst), 0);

        // 2. --out pointing to existing directory OR nonexistent parent directory -> 0 SMC sent!
        for bad_out in [
            tmp.path().to_path_buf(),
            tmp.path().join("no_such_subdir").join("frozen.json"),
        ] {
            tr.reset_counts();
            assert!(execute(
                Command::V25ExportEip8559(mk_exp(0, true, Some(target_pk.clone()), Some(bad_out), &auth)),
                Some(&tr),
            )
            .is_err());
            assert_eq!(tr.total_calls.load(Ordering::SeqCst), 0);
        }

        // 3. Direct unit check of persist_eip8559_export_output stderr fallback markers & JSON integrity.
        let sample_json = json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": GVR_HEX
            },
            "data": [{
                "pubkey": format!("0x{}", "11".repeat(40)),
                "used_leaf_ranges": [{"first": "0", "last": "0"}],
                "signed_blocks": [],
                "signed_attestations": []
            }]
        })
        .to_string();
        let mut captured_err = Vec::new();
        let fb_err = persist_eip8559_export_output(
            &tmp.path().join("frozen.json"),
            &sample_json,
            true,
            |_p, _d| Err("simulated ENOSPC".into()),
            &mut captured_err,
        )
        .unwrap_err();
        assert!(fb_err.contains("already frozen"));
        let stderr_text = String::from_utf8(captured_err).unwrap();
        let start_idx = stderr_text.find(FROZEN_HANDOVER_STDERR_BEGIN).unwrap()
            + FROZEN_HANDOVER_STDERR_BEGIN.len();
        let end_idx = stderr_text.find(FROZEN_HANDOVER_STDERR_END).unwrap();
        let extracted = stderr_text[start_idx..end_idx].trim();
        assert_eq!(extracted, sample_json);
        assert!(parse_eip8559_v6_json(extracted).is_ok());

        // 4. End-to-end post-freeze disk write failure: precheck passes, TA freezes to F3, target path
        //    turns into a directory right after SMC so real write_private_file_atomic fails cleanly!
        let doomed_out = tmp.path().join("becomes_dir_after_freeze.json");
        *tr.sabotage_out_dir_after_export.lock().unwrap() = Some(doomed_out.clone());
        let post_err = execute(
            Command::V25ExportEip8559(mk_exp(0, true, Some(target_pk), Some(doomed_out), &auth)),
            Some(&tr),
        )
        .unwrap_err();
        assert!(post_err.contains("already frozen"), "unexpected err: {post_err}");
        let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
        assert_eq!(st["boot_state"], "F3");
        assert_eq!(st["storage_fault"], "RevokedTombstone");
    }

    #[test]
    fn p1_6_cli_builder_watermarks_active_export_and_confirm_signer_stopped_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let (tr, auth) = setup_v5_cli(&tmp);

        let gen_v = execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 0,
                log_lifetime: 4,
                mode: "orbit".into(),
                role: "validator".into(),
                erc8517_account: Some(0),
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        let pk_v = gen_v["xmss_pk"].as_str().unwrap().to_string();

        let gen_b = execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 1,
                log_lifetime: 4,
                mode: "orbit".into(),
                role: "builder".into(),
                erc8517_account: Some(1),
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        let pk_b = gen_b["xmss_pk"].as_str().unwrap().to_string();

        // 1. Active non-frozen export rejected by CLI precheck BEFORE sending CMD_EIP8559_EXPORT_V25!
        tr.reset_counts();
        assert!(execute(
            Command::V25ExportEip8559(V25ExportEip8559Args {
                slot_id: Some(0), freeze_for_handover: false, all_active_slots: false, reexport_frozen: false,
                target_device_pk: None, target_status_file: None, target_nonce: None,
                out: Some(tmp.path().join("active_v.json")),
                signers: auth.signers.clone(), nonce: auth.nonce,
                confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .is_err());
        assert_eq!(tr.export_calls.load(Ordering::SeqCst), 0);

        // 2. Active unlocked Validator slot refuses import without --confirm-signer-stopped (0 import SMC).
        let val_file = tmp.path().join("val_merge.json");
        fs::write(
            &val_file,
            serde_json::to_string_pretty(&json!({
                "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
                "data": [{
                    "pubkey": pk_v,
                    "used_leaf_ranges": [{"first": "0", "last": "1"}],
                    "signed_blocks": [{"slot": "10"}],
                    "signed_attestations": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        tr.reset_counts();
        let err_stop = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: val_file.clone(), slot_id: Some(0), all_slots: false, transfer_id: None,
                expected_source_device_pk: None, allow_unfrozen_merge: true,
                require_tombstone: false, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
                auth: auth.clone(), transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap_err();
        assert!(err_stop.contains("--confirm-signer-stopped"));
        assert_eq!(tr.import_calls.load(Ordering::SeqCst), 0);

        // Succeeds once --confirm-signer-stopped is passed!
        let imp_ok = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: val_file, slot_id: Some(0), all_slots: false, transfer_id: None,
                expected_source_device_pk: None, allow_unfrozen_merge: true,
                require_tombstone: false, confirm_signer_stopped: true, expect_all_locked_unlocked: false,
                auth: auth.clone(), transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        assert_eq!(imp_ok["slot_id"], 0);

        // 3. Builder slot rejects non-empty signed_blocks or signed_attestations on import (0 import SMC).
        for (label, blk, att) in [
            ("blk", json!([{"slot": "5"}]), json!([])),
            ("att", json!([]), json!([{"source_epoch": "0", "target_epoch": "1"}])),
        ] {
            let p = tmp.path().join(format!("builder_bad_{label}.json"));
            fs::write(
                &p,
                serde_json::to_string_pretty(&json!({
                    "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
                    "data": [{
                        "pubkey": pk_b,
                        "used_leaf_ranges": [{"first": "0", "last": "0"}],
                        "signed_blocks": blk,
                        "signed_attestations": att
                    }]
                }))
                .unwrap(),
            )
            .unwrap();
            tr.reset_counts();
            let e = execute(
                Command::V25ImportEip8559(V25ImportEip8559Args {
                    file: p, slot_id: Some(1), all_slots: false, transfer_id: None,
                    expected_source_device_pk: None, allow_unfrozen_merge: true,
                    require_tombstone: false, confirm_signer_stopped: true, expect_all_locked_unlocked: false,
                    auth: auth.clone(), transport: dummy_targs(),
                }),
                Some(&tr),
            )
            .unwrap_err();
            assert!(e.contains("Builder"), "unexpected err: {e}");
            assert_eq!(tr.import_calls.load(Ordering::SeqCst), 0);
        }

        // 4. Disable Builder slot 1 -> export succeeds with empty signed_blocks & signed_attestations!
        execute(
            Command::V25Disable(V25SlotAdminArgs {
                slot_id: 1,
                auth: auth.clone(),
                transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        let b_out = tmp.path().join("builder_stopped.json");
        execute(
            Command::V25ExportEip8559(V25ExportEip8559Args {
                slot_id: Some(1), freeze_for_handover: false, all_active_slots: false, reexport_frozen: false,
                target_device_pk: None, target_status_file: None, target_nonce: None,
                out: Some(b_out.clone()), signers: auth.signers, nonce: auth.nonce,
                confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        let parsed_b = parse_eip8559_v6_json(&fs::read_to_string(&b_out).unwrap()).unwrap();
        assert!(parsed_b.entries[0].signed_blocks.is_empty());
        assert!(parsed_b.entries[0].signed_attestations.is_empty());
    }
}

mod round3 {
    use std::fs;
    use std::io::{self, Write};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use clap::Parser;
    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};
    use tz_admin_cli::cli::Cli;
    use tz_admin_cli::client::write_private_file_atomic;
    use tz_admin_cli::commands::execute;
    use tz_admin_cli::eip8559_v6_json::{
        parse_eip8559_v6_json, persist_eip8559_export_output,
        persist_eip8559_export_output_with_fallback, FROZEN_HANDOVER_STDERR_BEGIN,
        FROZEN_HANDOVER_STDERR_END,
    };
    use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::SignerEngine;
    use tz_signer_http::api_types::encode_hex_0x;
    use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
    use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25ConsensusDuty};
    use tz_signer_wire::pq_v25_ext::{SignV25Request, ValidatorTargetV25};
    use tz_signer_wire::{BeaconBlockHeader, Fork, ForkInfo, TaError, CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25};

    const GVR_BYTES: [u8; 32] = [0x4b; 32];
    const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
    const FEE_RECIP: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct CountingTransport {
        inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
        export_calls: AtomicUsize,
        admin_calls: AtomicUsize,
    }

    impl CountingTransport {
        fn new(rng_seed: [u8; 32]) -> Self {
            let eng = SignerEngine::open(
                MemoryStorage::new(),
                DeterministicTestRng::new(rng_seed),
                TestMonotonicClock::new(100_000),
            )
            .unwrap();
            Self {
                inner: InProcessTransport::new(eng),
                export_calls: AtomicUsize::new(0),
                admin_calls: AtomicUsize::new(0),
            }
        }

        fn reset(&self) {
            self.export_calls.store(0, Ordering::SeqCst);
            self.admin_calls.store(0, Ordering::SeqCst);
        }
    }

    impl TeeTransport for CountingTransport {
        fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
            match cmd_id {
                CMD_EIP8559_EXPORT_V25 => {
                    self.export_calls.fetch_add(1, Ordering::SeqCst);
                }
                CMD_ADMIN_V25 => {
                    self.admin_calls.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            self.inner.invoke(cmd_id, input_frame)
        }
    }

    fn run_cli(tr: &dyn TeeTransport, args: &[&str]) -> Result<Value, String> {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push("tz-admin-cli");
        argv.extend_from_slice(args);
        let parsed = Cli::try_parse_from(&argv)
            .unwrap_or_else(|e| panic!("clap parse failed for {argv:?}: {e}"));
        execute(parsed.command, Some(tr))
    }

    fn init_default_board(dir: &Path, key_name: &str, log_h: u8, rng_seed: [u8; 32]) -> (CountingTransport, String, Value) {
        let key_path = dir.join(key_name);
        let key_info = generate_v25_admin_keyfile(&key_path, true, log_h, false).unwrap();
        let key_spec = key_info["admin_key_spec"].as_str().unwrap().to_string();
        let signer = format!("0:file:{}", key_path.display());
        let tr = CountingTransport::new(rng_seed);
        let init = run_cli(
            &tr,
            &[
                "v25-init", "--gvr", GVR_HEX, "--v25-admin-key", &key_spec,
                "--fee-recipient", FEE_RECIP, "--signer", &signer, "--tee",
            ],
        )
        .unwrap();
        assert_eq!(init["boot_state"], "P5Sealed");
        let st = run_cli(&tr, &["v25-status", "--tee"]).unwrap();
        (tr, signer, st)
    }

    fn block_sign_req(slot_id: u8, leaf: u32, block_slot: u64, root_byte: u8) -> SignV25Request {
        SignV25Request {
            target: ValidatorTargetV25::Slot(slot_id),
            leaf_index: Some(leaf),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo {
                    fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
                    genesis_validators_root: GVR_BYTES,
                },
                header: BeaconBlockHeader {
                    slot: block_slot,
                    proposer_index: 0,
                    parent_root: [0x11; 32],
                    state_root: [0x22; 32],
                    body_root: [root_byte; 32],
                },
            },
            upper_path: None,
        }
    }

    fn sign_and_verify_block(
        tr: &CountingTransport,
        pk_hex: &str,
        slot_id: u8,
        leaf: u32,
        block_slot: u64,
        root_byte: u8,
    ) {
        let pk_bytes = hex::decode(pk_hex.trim_start_matches("0x")).unwrap();
        let pk = LeanXmssV25PublicKey::try_from_slice(&pk_bytes).unwrap();
        let resp = tr
            .inner
            .with_engine(|e| e.handle_sign_v25(&block_sign_req(slot_id, leaf, block_slot, root_byte)))
            .unwrap();
        assert_eq!(resp.leaf_index, leaf);
        let msg: [u8; 40] = resp.signing_message.try_to_array().unwrap();
        xmss_v25::verify(&pk, &msg, &resp.signature).expect("real leanXMSS v0.25 verify");
    }

    struct FailOnWrite;
    impl Write for FailOnWrite {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated stderr EPIPE"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailOnFlush {
        buf: Vec<u8>,
    }
    impl Write for FailOnFlush {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("simulated stderr flush I/O error"))
        }
    }

    #[test]
    fn p1_2a_cli_freeze_rejects_disabled_target_slot_before_sending_export_smc() {
        let tmp = tempfile::tempdir().unwrap();
        let (tr, signer_arg, _) = init_default_board(tmp.path(), "admin_p12a.json", 4, [0x11; 32]);
        run_cli(
            &tr,
            &[
                "v25-generate", "--slot-id", "0", "--log-lifetime", "4",
                "--signer", &signer_arg, "--tee",
            ],
        )
        .unwrap();
        run_cli(&tr, &["v25-disable", "--slot-id", "0", "--signer", &signer_arg, "--tee"]).unwrap();

        let out_file = tmp.path().join("should_not_freeze.json");
        let out_str = out_file.to_string_lossy().to_string();
        let target_pk = encode_hex_0x(&SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes());
        tr.reset();
        let err = run_cli(
            &tr,
            &[
                "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
                "--target-device-pk", &target_pk, "--out", &out_str, "--signer", &signer_arg, "--tee",
            ],
        )
        .unwrap_err();
        assert!(
            err.contains("disabled") || err.contains("tombstoned"),
            "expected clear disabled-slot rejection, got: {err}"
        );
        assert_eq!(tr.export_calls.load(Ordering::SeqCst), 0);
        assert_eq!(tr.admin_calls.load(Ordering::SeqCst), 0);
        assert!(!out_file.exists());
        assert_eq!(run_cli(&tr, &["v25-status", "--tee"]).unwrap()["boot_state"], "P5Sealed");
    }

    #[test]
    fn p1_2b_frozen_export_stderr_fallback_success_write_fail_and_flush_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let out_path = tmp.path().join("frozen.json");
        let sample_json = json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": GVR_HEX
            },
            "data": [{
                "pubkey": format!("0x{}", "22".repeat(40)),
                "used_leaf_ranges": [{"first": "0", "last": "2"}],
                "signed_blocks": [{"slot": "10"}],
                "signed_attestations": []
            }]
        })
        .to_string();

        // Case 1: File write fails, stderr write_all AND flush succeed.
        let mut ok_stderr = Vec::new();
        let err1 = persist_eip8559_export_output(
            &out_path, &sample_json, true, |_p, _d| Err("simulated disk ENOSPC".into()), &mut ok_stderr,
        )
        .unwrap_err();
        assert!(
            err1.contains("F3(RevokedTombstone)")
                && err1.contains("simulated disk ENOSPC")
                && err1.contains("flushed to stderr")
                && err1.contains(FROZEN_HANDOVER_STDERR_BEGIN)
                && err1.contains(FROZEN_HANDOVER_STDERR_END),
            "err1: {err1}"
        );
        let text = String::from_utf8(ok_stderr).unwrap();
        let s = text.find(FROZEN_HANDOVER_STDERR_BEGIN).unwrap() + FROZEN_HANDOVER_STDERR_BEGIN.len();
        let e = text.find(FROZEN_HANDOVER_STDERR_END).unwrap();
        let extracted = text[s..e].trim();
        assert_eq!(extracted, sample_json);
        assert!(parse_eip8559_v6_json(extracted).is_ok());

        // Case 2: DOUBLE FAILURE — file write fails AND stderr write_all fails.
        let mut bad_write = FailOnWrite;
        let err2 = persist_eip8559_export_output(
            &out_path, &sample_json, true, |_p, _d| Err("simulated disk EIO".into()), &mut bad_write,
        )
        .unwrap_err();
        assert!(
            err2.contains("F3(RevokedTombstone)")
                && err2.contains("simulated disk EIO")
                && err2.contains("simulated stderr EPIPE")
                && err2.contains("v25-emergency-recover"),
            "err2: {err2}"
        );

        // Case 3: DOUBLE FAILURE — file write fails, stderr write_all succeeds, flush fails.
        let mut bad_flush = FailOnFlush { buf: Vec::new() };
        let err3 = persist_eip8559_export_output(
            &out_path, &sample_json, true, |_p, _d| Err("simulated disk EROFS".into()), &mut bad_flush,
        )
        .unwrap_err();
        assert!(!bad_flush.buf.is_empty());
        assert!(
            err3.contains("F3(RevokedTombstone)")
                && err3.contains("simulated disk EROFS")
                && err3.contains("simulated stderr flush I/O error")
                && err3.contains("v25-emergency-recover"),
            "err3: {err3}"
        );

        // Public helper persist_eip8559_export_output_with_fallback surfaces double failure cleanly.
        let mut bad_write2 = FailOnWrite;
        let err4 = persist_eip8559_export_output_with_fallback(tmp.path(), &sample_json, true, &mut bad_write2)
            .unwrap_err();
        assert!(err4.contains("F3(RevokedTombstone)") && err4.contains("v25-emergency-recover"));
    }

    #[test]
    fn p1_7_e2e_empty_board_default_v25_init_normal_handover_and_emergency_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let seed_path = tmp.path().join("validator_seed.hex");
        let vrf_path = tmp.path().join("validator_vrf.hex");
        write_private_file_atomic(&seed_path, encode_hex_0x(&[0x7E; 32]).as_bytes()).unwrap();
        write_private_file_atomic(&vrf_path, encode_hex_0x(&[0x7F; 32]).as_bytes()).unwrap();
        let seed_str = seed_path.to_string_lossy().to_string();
        let vrf_str = vrf_path.to_string_lossy().to_string();
        let zero_pk32 = encode_hex_0x(&[0u8; 32]);

        // --- Board A: default v25-init (--max-epoch 100000), import + unlock + sign leaf 1 + freeze ---
        let (tr_a, signer_a, st_a) = init_default_board(tmp.path(), "admin_a.json", 6, [0xA1; 32]);
        let dev_pk_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
        assert_ne!(dev_pk_a, zero_pk32);
        assert!(st_a["import_x25519_pk"].as_str().is_some());

        let imp_a = run_cli(
            &tr_a,
            &[
                "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
                "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--signer", &signer_a, "--tee",
            ],
        )
        .unwrap();
        let val_pk = imp_a["xmss_pk"].as_str().unwrap().to_string();
        run_cli(
            &tr_a,
            &[
                "v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:2",
                "--min-epoch", "0", "--max-epoch", "100000", "--min-block-slot", "10",
                "--min-source-epoch", "0", "--min-target-epoch", "1",
                "--confirm-dead-board-no-tombstone", "--signer", &signer_a, "--tee",
            ],
        )
        .unwrap();
        sign_and_verify_block(&tr_a, &val_pk, 0, 3, 32, 0x11);

        // --- Flow 1 setup: Init brand-new empty Board B first so Board A binds freeze to dev_pk_b ---
        let (tr_b, signer_b, st_b) = init_default_board(tmp.path(), "admin_b.json", 6, [0xB2; 32]);
        let dev_pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();
        assert_ne!(dev_pk_b, zero_pk32);
        assert_ne!(st_b["import_x25519_pk"].as_str().unwrap(), zero_pk32);
        assert_ne!(dev_pk_b, dev_pk_a);
        assert_eq!(
            tr_b.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().epoch_lease.max_epoch),
            100_000
        );

        let frozen_path = tmp.path().join("board_a_frozen.json");
        let frozen_str = frozen_path.to_string_lossy().to_string();
        let exp_a = run_cli(
            &tr_a,
            &[
                "v25-export-eip8559", "--slot-id", "0", "--freeze-for-handover",
                "--target-device-pk", &dev_pk_b, "--out", &frozen_str, "--signer", &signer_a, "--tee",
            ],
        )
        .unwrap();
        assert_eq!(exp_a["frozen"], true);
        assert_eq!(exp_a["target_device_pk"], dev_pk_b);
        assert_eq!(run_cli(&tr_a, &["v25-status", "--tee"]).unwrap()["boot_state"], "F3");

        let imp_b = run_cli(
            &tr_b,
            &[
                "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
                "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--expected-source-device-pk", &dev_pk_a,
                "--signer", &signer_b, "--tee",
            ],
        )
        .unwrap();
        assert_eq!(imp_b["handover_locked"], true);
        assert_eq!(imp_b["xmss_pk"], val_pk);

        let unlock_b = run_cli(
            &tr_b,
            &[
                "v25-import-eip8559", "--file", &frozen_str, "--require-tombstone",
                "--expected-source-device-pk", &dev_pk_a, "--signer", &signer_b, "--tee",
            ],
        )
        .unwrap();
        assert_eq!(unlock_b["unlocked_handover_lock"], true);
        assert_eq!(unlock_b["verified_tombstone"], true);
        assert_eq!(unlock_b["handover_state"], "UnlockedByTombstone");
        assert_eq!(
            tr_b.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(0, 3, 33, 0x12))),
            Err(TaError::LeafReuseViolation)
        );
        sign_and_verify_block(&tr_b, &val_pk, 0, 4, 33, 0x13);

        // --- Flow 2: Brand-new empty Board C emergency recovery with DEFAULT v25-init params ---
        let (tr_c, signer_c, st_c) = init_default_board(tmp.path(), "admin_c.json", 6, [0xC3; 32]);
        assert_ne!(st_c["import_x25519_pk"].as_str().unwrap(), zero_pk32);
        assert_eq!(
            tr_c.inner.with_engine(|e| e.v5_store().vault.as_ref().unwrap().epoch_lease.max_epoch),
            100_000
        );

        let imp_c = run_cli(
            &tr_c,
            &[
                "v25-import-validator", "--slot-id", "0", "--log-lifetime", "6",
                "--xmss-seed-file", &seed_str, "--vrf-seed-file", &vrf_str, "--signer", &signer_c, "--tee",
            ],
        )
        .unwrap();
        assert_eq!(imp_c["handover_locked"], true);

        // Board C MUST reject Board A->B's frozen bundle before emergency recovery!
        let err_c = run_cli(
            &tr_c,
            &[
                "v25-import-eip8559", "--file", &frozen_str, "--require-tombstone",
                "--signer", &signer_c, "--tee",
            ],
        )
        .unwrap_err();
        assert!(err_c.contains("target_device_pk mismatch"), "unexpected err: {err_c}");

        let rec_c = run_cli(
            &tr_c,
            &[
                "v25-emergency-recover", "--slot-id", "0", "--skip-range", "0:7",
                "--min-epoch", "5", "--max-epoch", "100000", "--min-block-slot", "159",
                "--min-source-epoch", "3", "--min-target-epoch", "4",
                "--confirm-dead-board-no-tombstone", "--signer", &signer_c, "--tee",
            ],
        )
        .unwrap();
        assert_eq!(rec_c["skipped_leaf_count"], 8);
        assert_eq!(rec_c["new_lease"]["min_epoch"], 5);
        assert_eq!(rec_c["new_lease"]["max_epoch"], 100_000);
        let st_c_post = run_cli(&tr_c, &["v25-status", "--tee"]).unwrap();
        assert_eq!(st_c_post["slots"][0]["handover_state"], "UnlockedByEmergencySkip");
        assert_eq!(
            tr_c.inner.with_engine(|e| e.handle_sign_v25(&block_sign_req(0, 7, 160, 0x20))),
            Err(TaError::LeafReuseViolation)
        );
        sign_and_verify_block(&tr_c, &val_pk, 0, 8, 160, 0x21);
        assert!(fs::metadata(&frozen_path).is_ok());
    }
}
