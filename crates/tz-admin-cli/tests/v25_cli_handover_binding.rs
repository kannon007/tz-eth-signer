#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Merged V5 CLI handover schema & target-board-binding tests.

mod rc4_handover {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};
    use tz_admin_cli::cli::{AdminAuthArgs, Command, TransportArgs};
    use tz_admin_cli::cli_v25::{
        V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25ImportValidatorArgs,
        V25InitArgs,
    };
    use tz_admin_cli::client::write_private_file_atomic;
    use tz_admin_cli::commands::execute;
    use tz_admin_cli::eip8559_v6_json::parse_eip8559_v6_json;
    use tz_admin_cli::v25_admin_signer::generate_v25_admin_keyfile;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::offline_v5::handover::compute_target_bound_transfer_id;
    use tz_signer_core::SignerEngine;
    use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed};
    use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport, DEFAULT_TA_UUID};
    use tz_signer_wire::{CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_STATUS_V25};

    const GVR_HEX: &str = "0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

    fn dummy_targs() -> TransportArgs {
        TransportArgs {
            http_url: None, ca_cert: None, client_cert: None, client_key: None,
            tee: false, ta_uuid: DEFAULT_TA_UUID.into(),
        }
    }

    struct CountingTransport {
        inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
        total_calls: AtomicUsize,
        status_calls: AtomicUsize,
        export_calls: AtomicUsize,
        import_calls: AtomicUsize,
    }

    impl CountingTransport {
        fn new(seed: [u8; 32]) -> Self {
            let eng = SignerEngine::open(
                MemoryStorage::new(),
                DeterministicTestRng::new(seed),
                TestMonotonicClock::new(100_000),
            )
            .unwrap();
            Self {
                inner: InProcessTransport::new(eng),
                total_calls: AtomicUsize::new(0),
                status_calls: AtomicUsize::new(0),
                export_calls: AtomicUsize::new(0),
                import_calls: AtomicUsize::new(0),
            }
        }
        fn reset(&self) {
            self.total_calls.store(0, Ordering::SeqCst);
            self.status_calls.store(0, Ordering::SeqCst);
            self.export_calls.store(0, Ordering::SeqCst);
            self.import_calls.store(0, Ordering::SeqCst);
        }
        fn counts(&self) -> (usize, usize, usize, usize) {
            (
                self.total_calls.load(Ordering::SeqCst),
                self.status_calls.load(Ordering::SeqCst),
                self.export_calls.load(Ordering::SeqCst),
                self.import_calls.load(Ordering::SeqCst),
            )
        }
    }

    impl TeeTransport for CountingTransport {
        fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
            self.total_calls.fetch_add(1, Ordering::SeqCst);
            match cmd_id {
                CMD_STATUS_V25 => { self.status_calls.fetch_add(1, Ordering::SeqCst); }
                CMD_EIP8559_EXPORT_V25 => { self.export_calls.fetch_add(1, Ordering::SeqCst); }
                CMD_EIP8559_IMPORT_V25 => { self.import_calls.fetch_add(1, Ordering::SeqCst); }
                _ => {}
            }
            self.inner.invoke(cmd_id, input_frame)
        }
    }

    fn init_board(dir: &Path, name: &str, rng: [u8; 32]) -> (CountingTransport, AdminAuthArgs, Value) {
        let kpath = dir.join(name);
        let key = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
        let auth = AdminAuthArgs {
            signers: vec![format!("0:file:{}", kpath.display())],
            nonce: None,
            confirm_xmss_leaf_jump: Vec::new(),
        };
        let tr = CountingTransport::new(rng);
        execute(
            Command::V25Init(V25InitArgs {
                gvr: GVR_HEX.into(), gfv: "0x00000000".into(), chain_id: 1, network: "mainnet".into(),
                preset: "mainnet".into(), mode: "orbit".into(), threshold: 1,
                v25_admin_keys: vec![key["admin_key_spec"].as_str().unwrap().into()],
                min_epoch: 0, max_epoch: 500,
                fee_recipients: vec!["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
                allow_any_fee_recipient: false, max_gas_limit: 36_000_000,
                capella_fork_version: Some("0x03000000".into()), allow_voluntary_exit: true,
                allow_deposit: false, allow_builder_request_auth: false, genesis_time: None,
                stage: "full".into(), expected_init_id: None, pq_psk_file: None, pq_psk_stdin: false,
                auth: auth.clone(), transport: dummy_targs(),
            }),
            Some(&tr),
        )
        .unwrap();
        let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
        (tr, auth, st)
    }

    fn admin_last_leaf(tr: &CountingTransport) -> Option<u64> {
        let st = execute(Command::V25Status { transport: dummy_targs() }, Some(tr)).unwrap();
        st["admin_xmss_last_leaves"][0].as_u64()
    }

    fn build_handover_doc(schema_val: Option<Value>, src_pk: [u8; 32], tgt_pk: [u8; 32]) -> Value {
        let nonce = [0x33u8; 32];
        let tid = compute_target_bound_transfer_id(&tgt_pk, &nonce).unwrap();
        let gvr = tz_signer_http::api_types::parse_hex_fixed::<32>(GVR_HEX, "gvr").unwrap();
        let mut closed = tz_signer_core::offline_v5::handover::Closed::default();
        closed.import(&[(0, 1)]).unwrap();
        let receipt = [0x77; 48];
        let h_digest = tz_signer_core::offline_v5::handover::compute_handover_attestation_digest(
            &tz_signer_core::offline_v5::handover::HandoverAttestationInput {
                profile: "optee-rpmb-v5",
                genesis_validators_root: gvr,
                xmss_pk: [0x44; 40],
                closed: &closed,
                signed_blocks: &[],
                signed_attestations: &[],
                source_device_pk: src_pk,
                transfer_id: Some(tid),
                revocation_receipt: receipt,
            },
        )
        .unwrap();
        let mut att = serde_json::Map::new();
        if let Some(v) = schema_val {
            att.insert("attest_schema_version".into(), v);
        }
        att.insert("profile".into(), json!("optee-rpmb-v5"));
        att.insert("source_device_id".into(), json!(encode_hex_0x(&src_pk)));
        att.insert("target_binding".into(), json!({
            "target_device_pk": encode_hex_0x(&tgt_pk),
            "target_nonce": encode_hex_0x(&nonce),
            "transfer_id": encode_hex_0x(&tid),
        }));
        att.insert("revocation_receipt".into(), json!(encode_hex_0x(&receipt)));
        att.insert("evidence".into(), json!({
            "source_init_id": encode_hex_0x(&[0x55; 32]),
            "source_anchor_gen": "5",
            "source_manifest_hash": encode_hex_0x(&[0x66; 32]),
            "handover_digest": encode_hex_0x(&h_digest),
            "signature": encode_hex_0x(&[0x88; 64]),
        }));
        json!({
            "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
            "data": [{
                "pubkey": encode_hex_0x(&[0x44; 40]),
                "used_leaf_ranges": [{"first": "0", "last": "1"}],
                "signed_blocks": [],
                "signed_attestations": [],
                "source_frozen": true,
                "handover_attestation": Value::Object(att),
            }]
        })
    }

    #[test]
    fn p0_1_attest_schema_version_strict_v2_parser_and_cli_zero_smc_zero_leaf() {
        let src_pk = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
        let tgt_pk = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();

        // Native #13059 schema "1" accepted.
        assert!(parse_eip8559_v6_json(&build_handover_doc(Some(json!("1")), src_pk, tgt_pk).to_string()).is_ok());

        // Strict rejections for "0", "2", 1, null, missing, -1.
        for (label, bad_val) in [
            ("str_0", Some(json!("0"))),
            ("str_2", Some(json!("2"))),
            ("int_1", Some(json!(1))),
            ("missing", None),
            ("null", Some(Value::Null)),
            ("negative", Some(json!(-1))),
        ] {
            let doc = build_handover_doc(bad_val, src_pk, tgt_pk);
            assert!(parse_eip8559_v6_json(&doc.to_string()).is_err(), "expected err for {label}");
        }

        // End-to-end CLI v25-import-eip8559: rejected BEFORE SMC & BEFORE admin XMSS leaf consumption!
        let tmp = tempfile::tempdir().unwrap();
        let (tr_a, auth_a, st_a) = init_board(tmp.path(), "adm_a.json", [0x11; 32]);
        let (tr_b, auth_b, st_b) = init_board(tmp.path(), "adm_b.json", [0x22; 32]);
        let pk_a = st_a["device_attest_pk"].as_str().unwrap().to_string();
        let pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();

        execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                erc8517_account: Some(0), auth: auth_a.clone(), transport: dummy_targs(),
            }),
            Some(&tr_a),
        )
        .unwrap();
        let (seed, vrf_seed) = tr_a.inner.with_engine(|e| {
            let s = e.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
            (s.xmss_seed.unwrap(), s.vrf_seed.unwrap())
        });
        let (seed_path, vrf_path) = (tmp.path().join("seed.hex"), tmp.path().join("vrf.hex"));
        write_private_file_atomic(&seed_path, encode_hex_0x(&seed).as_bytes()).unwrap();
        write_private_file_atomic(&vrf_path, encode_hex_0x(&vrf_seed).as_bytes()).unwrap();
        execute(
            Command::V25ImportValidator(V25ImportValidatorArgs {
                slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                erc8517_account: None, expected_source_device_pk: Some(pk_a.clone()),
                xmss_seed_file: seed_path, bls_sk_file: None, vrf_seed_file: Some(vrf_path),
                pq_psk_file: None, pq_psk_stdin: false,
                auth: auth_b.clone(), transport: dummy_targs(),
            }),
            Some(&tr_b),
        )
        .unwrap();

        let out_a = tmp.path().join("frozen_13059.json");
        let exp_res = execute(
            Command::V25ExportEip8559(V25ExportEip8559Args {
                slot_id: Some(0), freeze_for_handover: true, all_active_slots: false, reexport_frozen: false,
                target_device_pk: Some(pk_b), target_status_file: None, target_nonce: None,
                out: Some(out_a.clone()), signers: auth_a.signers, nonce: auth_a.nonce,
                confirm_xmss_leaf_jump: auth_a.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
            }),
            Some(&tr_a),
        )
        .unwrap();
        assert_eq!(exp_res["attest_schema_version"], "1");

        let orig_doc: Value = serde_json::from_str(&fs::read_to_string(&out_a).unwrap()).unwrap();
        assert_eq!(orig_doc["data"][0]["handover_attestation"]["attest_schema_version"], "1");
        assert_eq!(orig_doc["data"][0]["handover_attestation"]["profile"], "optee-rpmb-v5");

        let leaf_b_before = admin_last_leaf(&tr_b);
        tr_b.reset();
        for (idx, bad_ver) in [Some(json!("0")), Some(json!("2")), Some(json!(1)), Some(Value::Null), None]
            .into_iter()
            .enumerate()
        {
            let mut mutated = orig_doc.clone();
            let att = mutated["data"][0]["handover_attestation"].as_object_mut().unwrap();
            match bad_ver {
                Some(v) => { att.insert("attest_schema_version".into(), v); }
                None => { att.remove("attest_schema_version"); }
            }
            let fpath = tmp.path().join(format!("bad_schema_{idx}.json"));
            fs::write(&fpath, serde_json::to_string_pretty(&mutated).unwrap()).unwrap();
            assert!(execute(
                Command::V25ImportEip8559(V25ImportEip8559Args {
                    file: fpath, slot_id: Some(0), all_slots: false, transfer_id: None,
                    expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
                    require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
                    auth: auth_b.clone(), transport: dummy_targs(),
                }),
                Some(&tr_b),
            ).is_err());
            assert_eq!(tr_b.counts(), (0, 0, 0, 0), "bad schema {idx} must execute 0 SMC");
        }
        assert_eq!(admin_last_leaf(&tr_b), leaf_b_before);
    }

    #[test]
    fn p0_2_target_status_file_guard_positive_negative_and_zero_smc_zero_leaf() {
        let tmp = tempfile::tempdir().unwrap();
        let (tr_a, auth_a, st_a) = init_board(tmp.path(), "adm_a1.json", [0x31; 32]);
        let (tr_a2, auth_a2, _) = init_board(tmp.path(), "adm_a2.json", [0x32; 32]);
        let (_tr_b, _auth_b, st_b) = init_board(tmp.path(), "adm_b.json", [0x33; 32]);
        let pk_b = st_b["device_attest_pk"].as_str().unwrap().to_string();

        for (tr_x, auth_x) in [(&tr_a, &auth_a), (&tr_a2, &auth_a2)] {
            execute(
                Command::V25Generate(V25GenerateArgs {
                    slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                    erc8517_account: Some(0), auth: auth_x.clone(), transport: dummy_targs(),
                }),
                Some(tr_x),
            )
            .unwrap();
        }

        let valid_b_status = tmp.path().join("board_b_status.json");
        fs::write(&valid_b_status, serde_json::to_string_pretty(&st_b).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // 0644 MUST be allowed (not restricted to 0600).
            fs::set_permissions(&valid_b_status, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let write_case = |name: &str, content: &[u8]| -> PathBuf {
            let p = tmp.path().join(name);
            fs::write(&p, content).unwrap();
            p
        };
        // Flip sign bit (byte 31 bit 7): differs by exactly 1 bit and remains a valid canonical Ed25519 point.
        let mut bad_pk_1bit = parse_hex_fixed::<32>(&pk_b, "pk_b").unwrap();
        bad_pk_1bit[31] ^= 0x80;
        let pk_b_1bit_diff = encode_hex_0x(&bad_pk_1bit);

        let mut st_non_sealed = st_b.clone();
        st_non_sealed["boot_state"] = json!("B0");
        let mut st_missing_fault = st_b.clone();
        st_missing_fault.as_object_mut().unwrap().remove("storage_fault");
        let mut st_fault = st_b.clone();
        st_fault["storage_fault"] = json!("RevokedTombstone");
        let mut st_missing_pk = st_b.clone();
        st_missing_pk.as_object_mut().unwrap().remove("device_attest_pk");
        let mut st_bad_pk = st_b.clone();
        st_bad_pk["device_attest_pk"] = json!(encode_hex_0x(&[0xFF; 32]));
        let mut st_zero_init = st_b.clone();
        st_zero_init["init_id"] = json!(encode_hex_0x(&[0u8; 32]));
        let mut st_bad_init = st_b.clone();
        st_bad_init["init_id"] = json!("0xdeadbeef");
        let mut st_non_str_init = st_b.clone();
        st_non_str_init["init_id"] = json!(12345);

        let p_non_sealed = write_case("non_sealed.json", st_non_sealed.to_string().as_bytes());
        let p_missing_fault = write_case("missing_fault.json", st_missing_fault.to_string().as_bytes());
        let p_fault = write_case("fault.json", st_fault.to_string().as_bytes());
        let p_missing_pk = write_case("missing_pk.json", st_missing_pk.to_string().as_bytes());
        let p_bad_pk = write_case("bad_pk.json", st_bad_pk.to_string().as_bytes());
        let p_zero_init = write_case("zero_init.json", st_zero_init.to_string().as_bytes());
        let p_bad_init = write_case("bad_init.json", st_bad_init.to_string().as_bytes());
        let p_non_str_init = write_case("non_str_init.json", st_non_str_init.to_string().as_bytes());
        let p_self = write_case("self_status.json", st_a.to_string().as_bytes());
        let p_empty = write_case("empty.json", b"");
        let p_oversize = write_case("oversize.json", &vec![b' '; 256 * 1024 + 1]);
        let p_non_obj = write_case("array.json", b"[1,2,3]");
        let p_dir = tmp.path().join("status_dir");
        fs::create_dir(&p_dir).unwrap();

        // Locally detectable rejections: MUST execute 0 SMC calls (total == 0) and 0 admin XMSS leaves.
        let local_neg_cases: Vec<(bool, Option<String>, Option<PathBuf>, Option<String>, &str)> = {
            let mut cases = vec![
                (false, None, Some(valid_b_status.clone()), None, "forbidden without --freeze-for-handover"),
                (false, Some(pk_b.clone()), None, None, "forbidden without --freeze-for-handover"),
                (false, None, None, Some(encode_hex_0x(&[0x12; 32])), "forbidden without --freeze-for-handover"),
                (true, None, None, None, "requires --target-status-file <path> or --target-device-pk"),
                (true, Some(pk_b_1bit_diff), Some(valid_b_status.clone()), None, "does not match device_attest_pk"),
                (true, None, Some(p_non_sealed), None, "P5Sealed"),
                (true, None, Some(p_missing_fault), None, "storage_fault"),
                (true, None, Some(p_fault), None, "storage_fault"),
                (true, None, Some(p_missing_pk), None, "device_attest_pk"),
                (true, None, Some(p_bad_pk), None, "device_attest_pk"),
                (true, None, Some(p_zero_init), None, "init_id"),
                (true, None, Some(p_bad_init), None, "init_id"),
                (true, None, Some(p_non_str_init), None, "init_id"),
                (true, None, Some(p_empty), None, "empty"),
                (true, None, Some(p_oversize), None, "exceeds maximum size"),
                (true, None, Some(p_non_obj), None, "must be an object"),
                (true, None, Some(p_dir), None, "regular file"),
                (true, None, Some(tmp.path().join("missing.json")), None, "stat failed"),
            ];
            #[cfg(unix)]
            {
                let p_sym = tmp.path().join("status_symlink.json");
                std::os::unix::fs::symlink(&valid_b_status, &p_sym).unwrap();
                cases.push((true, None, Some(p_sym), None, "symlink"));
            }
            #[cfg(not(unix))]
            {
                cases.shrink_to_fit();
            }
            cases
        };

        let leaf_a_before = admin_last_leaf(&tr_a);
        let out_a = tmp.path().join("frozen_a1.json");
        let mk_exp = |freeze, tpk, tsf, tnonce, out, auth: &AdminAuthArgs| V25ExportEip8559Args {
            slot_id: Some(0), freeze_for_handover: freeze, all_active_slots: false, reexport_frozen: false,
            target_device_pk: tpk, target_status_file: tsf, target_nonce: tnonce, out: Some(out),
            signers: auth.signers.clone(), nonce: auth.nonce,
            confirm_xmss_leaf_jump: auth.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
        };
        for (freeze, tpk, tsf, tnonce, needle) in local_neg_cases {
            tr_a.reset();
            let err = execute(
                Command::V25ExportEip8559(mk_exp(freeze, tpk, tsf, tnonce, out_a.clone(), &auth_a)),
                Some(&tr_a),
            )
            .unwrap_err();
            assert!(err.contains(needle), "expected '{needle}' in '{err}'");
            assert_eq!(tr_a.counts(), (0, 0, 0, 0), "local preflight '{needle}' must execute 0 SMC");
        }
        assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

        // Self-binding rejection: MUST execute exactly 1 read-only CMD_STATUS_V25, 0 export SMC, 0 leaves.
        tr_a.reset();
        let self_err = execute(
            Command::V25ExportEip8559(mk_exp(true, None, Some(p_self), None, out_a.clone(), &auth_a)),
            Some(&tr_a),
        )
        .unwrap_err();
        assert!(self_err.contains("self-binding"), "unexpected self-binding err: {self_err}");
        assert_eq!(tr_a.counts(), (1, 1, 0, 0), "self-binding must perform exactly 1 read-only status SMC");
        assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

        // Positive 1: --target-status-file ONLY (0644 on Unix).
        let res1 = execute(
            Command::V25ExportEip8559(mk_exp(true, None, Some(valid_b_status.clone()), None, out_a, &auth_a)),
            Some(&tr_a),
        )
        .unwrap();
        assert_eq!(res1["attest_schema_version"], "1");
        assert_eq!(res1["target_device_pk"], pk_b);
        assert_eq!(res1["frozen"], true);

        // Positive 2: BOTH --target-status-file AND matching --target-device-pk on Board A2.
        let res2 = execute(
            Command::V25ExportEip8559(mk_exp(
                true, Some(pk_b.clone()), Some(valid_b_status), None, tmp.path().join("frozen_a2.json"), &auth_a2,
            )),
            Some(&tr_a2),
        )
        .unwrap();
        assert_eq!(res2["attest_schema_version"], "1");
        assert_eq!(res2["target_device_pk"], pk_b);
        assert_eq!(res2["frozen"], true);
    }
}

mod target_board_binding {
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};
    use tz_admin_cli::{
        cli::{AdminAuthArgs, Command, TransportArgs},
        cli_v25::{
            V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args, V25ImportValidatorArgs,
            V25InitArgs, V25SlotAdminArgs,
        },
        client::write_private_file_atomic, commands::execute,
        eip8559_v6_codec::parse_eip8559_v6_json, v25_admin_signer::generate_v25_admin_keyfile,
    };
    use tz_signer_core::{
        ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage, TestMonotonicClock},
        offline_v5::handover::compute_target_bound_transfer_id, SignerEngine,
    };
    use tz_signer_http::{
        api_types::{encode_hex_0x, parse_hex_fixed},
        transport::{InProcessTransport, TeeError, TeeTransport, DEFAULT_TA_UUID},
    };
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

    struct CountingTransport {
        inner: InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
        export_calls: AtomicUsize,
        import_calls: AtomicUsize,
    }

    impl CountingTransport {
        fn new(seed: [u8; 32]) -> Self {
            let eng = SignerEngine::open(
                MemoryStorage::new(),
                DeterministicTestRng::new(seed),
                TestMonotonicClock::new(100_000),
            )
            .unwrap();
            Self {
                inner: InProcessTransport::new(eng),
                export_calls: AtomicUsize::new(0),
                import_calls: AtomicUsize::new(0),
            }
        }

        fn reset(&self) {
            self.export_calls.store(0, Ordering::SeqCst);
            self.import_calls.store(0, Ordering::SeqCst);
        }
    }

    impl TeeTransport for CountingTransport {
        fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
            if cmd_id == CMD_EIP8559_EXPORT_V25 {
                self.export_calls.fetch_add(1, Ordering::SeqCst);
            } else if cmd_id == CMD_EIP8559_IMPORT_V25 {
                self.import_calls.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.invoke(cmd_id, input_frame)
        }
    }

    fn init_pq_board(dir: &Path, name: &str, rng: [u8; 32]) -> (CountingTransport, AdminAuthArgs, String) {
        let kpath = dir.join(name);
        let key = generate_v25_admin_keyfile(&kpath, true, 6, false).unwrap();
        let auth = AdminAuthArgs {
            signers: vec![format!("0:file:{}", kpath.display())],
            nonce: None,
            confirm_xmss_leaf_jump: Vec::new(),
        };
        let tr = CountingTransport::new(rng);
        execute(
            Command::V25Init(V25InitArgs {
                gvr: GVR_HEX.into(),
                gfv: "0x00000000".into(),
                chain_id: 1,
                network: "mainnet".into(),
                preset: "mainnet".into(),
                mode: "orbit".into(),
                threshold: 1,
                v25_admin_keys: vec![key["admin_key_spec"].as_str().unwrap().into()],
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
        let st = execute(Command::V25Status { transport: dummy_targs() }, Some(&tr)).unwrap();
        (tr, auth, st["device_attest_pk"].as_str().unwrap().to_string())
    }

    fn admin_last_leaf(tr: &CountingTransport) -> Option<u64> {
        let st = execute(Command::V25Status { transport: dummy_targs() }, Some(tr)).unwrap();
        st["admin_xmss_last_leaves"][0].as_u64()
    }

    #[test]
    fn parse_eip8559_v6_json_target_board_binding_negative_matrix() {
        let src_pk = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
        let tgt_pk = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();
        let nonce = [0x33u8; 32];
        let tid = compute_target_bound_transfer_id(&tgt_pk, &nonce).unwrap();
        let gvr = parse_hex_fixed::<32>(GVR_HEX, "gvr").unwrap();
        let mut closed = tz_signer_core::offline_v5::handover::Closed::default();
        closed.import(&[(0, 1)]).unwrap();
        let receipt = [0x77; 48];
        let h_digest = tz_signer_core::offline_v5::handover::compute_handover_attestation_digest(
            &tz_signer_core::offline_v5::handover::HandoverAttestationInput {
                profile: "optee-rpmb-v5",
                genesis_validators_root: gvr,
                xmss_pk: [0x44; 40],
                closed: &closed,
                signed_blocks: &[],
                signed_attestations: &[],
                source_device_pk: src_pk,
                transfer_id: Some(tid),
                revocation_receipt: receipt,
            },
        )
        .unwrap();
        let base = json!({
            "metadata": { "interchange_format_version": "6", "genesis_validators_root": GVR_HEX },
            "data": [{
                "pubkey": encode_hex_0x(&[0x44; 40]),
                "used_leaf_ranges": [{"first": "0", "last": "1"}],
                "signed_blocks": [],
                "signed_attestations": [],
                "source_frozen": true,
                "handover_attestation": {
                    "attest_schema_version": "1",
                    "profile": "optee-rpmb-v5",
                    "source_device_id": encode_hex_0x(&src_pk),
                    "target_binding": {
                        "target_device_pk": encode_hex_0x(&tgt_pk),
                        "target_nonce": encode_hex_0x(&nonce),
                        "transfer_id": encode_hex_0x(&tid),
                    },
                    "revocation_receipt": encode_hex_0x(&receipt),
                    "evidence": {
                        "source_init_id": encode_hex_0x(&[0x55; 32]),
                        "source_anchor_gen": "5",
                        "source_manifest_hash": encode_hex_0x(&[0x66; 32]),
                        "handover_digest": encode_hex_0x(&h_digest),
                        "signature": encode_hex_0x(&[0x88; 64]),
                    }
                }
            }]
        });
        assert!(parse_eip8559_v6_json(&base.to_string()).is_ok());

        let mut small_id = [0u8; 32];
        small_id[0] = 1;
        let small_8: [u8; 32] = [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
            0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
            0x03, 0x7a,
        ];
        let mut cases: Vec<(&str, Value)> = Vec::new();
        let mut push_mut = |label: &'static str, f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
            let mut v = base.clone();
            f(v["data"][0]["handover_attestation"]["target_binding"].as_object_mut().unwrap());
            cases.push((label, v));
        };
        push_mut("missing_target_pk", &|o| { o.remove("target_device_pk"); });
        push_mut("missing_target_nonce", &|o| { o.remove("target_nonce"); });
        push_mut("zero_target_nonce", &|o| { o.insert("target_nonce".into(), json!(encode_hex_0x(&[0; 32]))); });
        push_mut("zero_target_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&[0; 32]))); });
        push_mut("non_canon_target_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&[0xFF; 32]))); });
        push_mut("small_order_1_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&small_id))); });
        push_mut("small_order_8_pk", &|o| { o.insert("target_device_pk".into(), json!(encode_hex_0x(&small_8))); });
        push_mut("self_binding_pk", &|o| {
            let self_tid = compute_target_bound_transfer_id(&src_pk, &nonce).unwrap();
            o.insert("target_device_pk".into(), json!(encode_hex_0x(&src_pk)));
            o.insert("transfer_id".into(), json!(encode_hex_0x(&self_tid)));
        });
        push_mut("legacy_transfer_id_mismatch", &|o| {
            o.insert("transfer_id".into(), json!(encode_hex_0x(&[0x85; 32])));
        });
        for (label, doc) in cases {
            assert!(parse_eip8559_v6_json(&doc.to_string()).is_err(), "expected err for {label}");
        }

        let mut nf = base.clone();
        nf["data"][0]["source_frozen"] = json!(false);
        assert!(parse_eip8559_v6_json(&nf.to_string()).is_err());
    }

    #[test]
    fn export_and_import_cli_prechecks_zero_smc_zero_admin_leaf_and_board_c_block() {
        let tmp = tempfile::tempdir().unwrap();
        let (tr_a, auth_a, pk_a) = init_pq_board(tmp.path(), "admin_a.json", [0x11; 32]);
        let (tr_b, auth_b, pk_b) = init_pq_board(tmp.path(), "admin_b.json", [0x22; 32]);
        let (tr_c, auth_c, pk_c) = init_pq_board(tmp.path(), "admin_c.json", [0x33; 32]);

        execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                erc8517_account: Some(0), auth: auth_a.clone(), transport: dummy_targs(),
            }),
            Some(&tr_a),
        )
        .unwrap();
        let (seed, vrf_seed) = tr_a.inner.with_engine(|e| {
            let s = e.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
            (s.xmss_seed.unwrap(), s.vrf_seed.unwrap())
        });
        let (seed_path, vrf_path) = (tmp.path().join("val_seed.hex"), tmp.path().join("val_vrf.hex"));
        write_private_file_atomic(&seed_path, encode_hex_0x(&seed).as_bytes()).unwrap();
        write_private_file_atomic(&vrf_path, encode_hex_0x(&vrf_seed).as_bytes()).unwrap();

        // 1. Export CLI pre-checks: 0 export SMC & 0 admin leaf consumed on every invalid input!
        let leaf_a_before = admin_last_leaf(&tr_a);
        let out_a = tmp.path().join("frozen_a.json");
        let mut small_id = [0u8; 32];
        small_id[0] = 1;
        let export_bad_cases = [
            (true, None, None),
            (true, Some(encode_hex_0x(&[0u8; 32])), None),
            (true, Some(encode_hex_0x(&[0xFFu8; 32])), None),
            (true, Some(encode_hex_0x(&small_id)), None),
            (true, Some(pk_b.clone()), Some(encode_hex_0x(&[0u8; 32]))),
            (true, Some(pk_a.clone()), None),
            (false, Some(pk_b.clone()), None),
            (false, None, Some(encode_hex_0x(&[0x44u8; 32]))),
        ];
        let mk_exp = |freeze, tpk, tnonce, out, a: &AdminAuthArgs| V25ExportEip8559Args {
            slot_id: Some(0), freeze_for_handover: freeze, all_active_slots: false, reexport_frozen: false,
            target_device_pk: tpk, target_status_file: None, target_nonce: tnonce, out: Some(out),
            signers: a.signers.clone(), nonce: a.nonce,
            confirm_xmss_leaf_jump: a.confirm_xmss_leaf_jump.clone(), transport: dummy_targs(),
        };
        tr_a.reset();
        for (freeze, tpk, tnonce) in export_bad_cases {
            assert!(execute(
                Command::V25ExportEip8559(mk_exp(freeze, tpk, tnonce, out_a.clone(), &auth_a)),
                Some(&tr_a),
            )
            .is_err());
        }
        assert_eq!(tr_a.export_calls.load(Ordering::SeqCst), 0);
        assert_eq!(admin_last_leaf(&tr_a), leaf_a_before);

        // Non-frozen with stray --target-device-pk / --target-nonce also rejected on a disabled slot (0 SMC)!
        let (tr_dis, auth_dis, _) = init_pq_board(tmp.path(), "admin_dis.json", [0x44; 32]);
        execute(
            Command::V25Generate(V25GenerateArgs {
                slot_id: 0, log_lifetime: 4, mode: "orbit".into(), role: "validator".into(),
                erc8517_account: Some(0), auth: auth_dis.clone(), transport: dummy_targs(),
            }),
            Some(&tr_dis),
        )
        .unwrap();
        execute(
            Command::V25Disable(V25SlotAdminArgs { slot_id: 0, auth: auth_dis.clone(), transport: dummy_targs() }),
            Some(&tr_dis),
        )
        .unwrap();
        let leaf_dis = admin_last_leaf(&tr_dis);
        tr_dis.reset();
        for (tpk, tnonce) in [(Some(pk_b.clone()), None), (None, Some(encode_hex_0x(&[0x55; 32])))] {
            assert!(execute(
                Command::V25ExportEip8559(mk_exp(false, tpk, tnonce, tmp.path().join("nf.json"), &auth_dis)),
                Some(&tr_dis),
            )
            .is_err());
        }
        assert_eq!(tr_dis.export_calls.load(Ordering::SeqCst), 0);
        assert_eq!(admin_last_leaf(&tr_dis), leaf_dis);

        // 2. Valid Board A -> Board B frozen export emits target_device_pk, target_nonce, derived transfer_id.
        let exp_ok = execute(
            Command::V25ExportEip8559(mk_exp(true, Some(pk_b.clone()), None, out_a.clone(), &auth_a)),
            Some(&tr_a),
        )
        .unwrap();
        assert_eq!(exp_ok["target_device_pk"], pk_b);
        let nonce_bytes = parse_hex_fixed::<32>(exp_ok["target_nonce"].as_str().unwrap(), "nonce").unwrap();
        let pk_b_bytes = parse_hex_fixed::<32>(&pk_b, "pk_b").unwrap();
        let expected_tid = compute_target_bound_transfer_id(&pk_b_bytes, &nonce_bytes).unwrap();
        assert_eq!(exp_ok["transfer_id"], encode_hex_0x(&expected_tid));

        // Import same validator seed into Board B and Board C pinned to pk_a.
        for (tr_x, auth_x) in [(&tr_b, &auth_b), (&tr_c, &auth_c)] {
            execute(
                Command::V25ImportValidator(V25ImportValidatorArgs {
                    slot_id: 0, log_lifetime: 6, mode: "orbit".into(), role: "validator".into(),
                    erc8517_account: None, expected_source_device_pk: Some(pk_a.clone()),
                    xmss_seed_file: seed_path.clone(), bls_sk_file: None, vrf_seed_file: Some(vrf_path.clone()),
                    pq_psk_file: None, pq_psk_stdin: false, auth: auth_x.clone(), transport: dummy_targs(),
                }),
                Some(tr_x),
            )
            .unwrap();
        }

        // 3. Board C rejects untouched A->B file (CLI target_device_pk pre-check) AND tampered target_device_pk
        //    (parser transfer_id derivation check) with 0 import SMC & 0 admin leaf consumed!
        let leaf_c = admin_last_leaf(&tr_c);
        tr_c.reset();
        let err_c1 = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: out_a.clone(), slot_id: Some(0), all_slots: false, transfer_id: None,
                expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
                require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
                auth: auth_c.clone(), transport: dummy_targs(),
            }),
            Some(&tr_c),
        )
        .unwrap_err();
        assert!(err_c1.contains("target_device_pk mismatch"), "unexpected: {err_c1}");

        let tampered_path = tmp.path().join("tampered_for_c.json");
        let mut tampered_doc: Value = serde_json::from_str(&fs::read_to_string(&out_a).unwrap()).unwrap();
        tampered_doc["data"][0]["handover_attestation"]["target_binding"]["target_device_pk"] = json!(pk_c);
        fs::write(&tampered_path, serde_json::to_string_pretty(&tampered_doc).unwrap()).unwrap();
        let err_c2 = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: tampered_path, slot_id: Some(0), all_slots: false, transfer_id: None,
                expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
                require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
                auth: auth_c, transport: dummy_targs(),
            }),
            Some(&tr_c),
        )
        .unwrap_err();
        assert!(err_c2.contains("EIP-8559-TARGET-BIND-V1"), "unexpected: {err_c2}");
        assert_eq!(tr_c.import_calls.load(Ordering::SeqCst), 0);
        assert_eq!(admin_last_leaf(&tr_c), leaf_c);

        // 4. Board B rejects mismatched --transfer-id in CLI layer (0 import SMC & 0 admin leaf consumed),
        //    then unlocks cleanly when --transfer-id is omitted!
        let leaf_b = admin_last_leaf(&tr_b);
        tr_b.reset();
        let err_tid = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: out_a.clone(), slot_id: Some(0), all_slots: false, transfer_id: Some(encode_hex_0x(&[0x99; 32])),
                expected_source_device_pk: Some(pk_a.clone()), allow_unfrozen_merge: false,
                require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: false,
                auth: auth_b.clone(), transport: dummy_targs(),
            }),
            Some(&tr_b),
        )
        .unwrap_err();
        assert!(err_tid.contains("--transfer-id"), "unexpected: {err_tid}");
        assert_eq!(tr_b.import_calls.load(Ordering::SeqCst), 0);
        assert_eq!(admin_last_leaf(&tr_b), leaf_b);

        let imp_b = execute(
            Command::V25ImportEip8559(V25ImportEip8559Args {
                file: out_a, slot_id: Some(0), all_slots: false, transfer_id: None,
                expected_source_device_pk: Some(pk_a), allow_unfrozen_merge: false,
                require_tombstone: true, confirm_signer_stopped: false, expect_all_locked_unlocked: true,
                auth: auth_b, transport: dummy_targs(),
            }),
            Some(&tr_b),
        )
        .unwrap();
        assert_eq!(imp_b["unlocked_handover_lock"], true);
        assert_eq!(imp_b["verified_tombstone"], true);
        assert_eq!(imp_b["handover_state"], "UnlockedByTombstone");
    }
}
