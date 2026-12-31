//! Merged CLI subprocess URL redaction & idempotency tests (Rounds 6 & 7).

mod round6 {
    use std::fs;
    use std::io::{pipe, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use ed25519_dalek::{Signature, SigningKey, Verifier};
    use tz_admin_cli::ceremony::AdminKeyFile;
    use tz_admin_cli::client::write_private_file_atomic;
    use tz_admin_cli::diag::{
        format_structured_diag_line, redact_urls_in_text, DIAG_LOG_ENV, DIAG_STDOUT_PREFIX,
        EXIT_CODE_ERROR, EXIT_CODE_STDERR_FAILED, MAX_DIAG_LEN, REDACTED_URL,
    };
    use tz_signer_core::crypto::admin_auth::compute_admin_signing_digest;
    use tz_signer_wire::{
        decode_frame, encode_frame, AdminAction, AdminCommandEnvelope, AdminResponse, EpochLease,
        GetPubkeysResponse, LeafRegionBounds, NetworkClass, NetworkPreset, PolicyConfig,
        PqConsensusMode, StatusResponse, TaResult, ValidatorSlotId,
    };

    const BIN: &str = env!("CARGO_BIN_EXE_tz-admin-cli");
    const FORBIDDEN_URL_LEAKS: &[&str] = &[
        "DemoValue", "DemoFrag", "Demo,Pass", "Demo;Secret", "Pass", "part", "?x=1", ";token", ";tail",
    ];

    fn broken_pipe_writer() -> Stdio {
        let (rx, tx) = pipe().expect("create OS pipe");
        drop(rx);
        Stdio::from(tx)
    }

    fn extract_detail_body(line: &str) -> &str {
        line.trim_end_matches(['\r', '\n'])
            .split_once(" detail=")
            .expect("structured diag line must contain ' detail='")
            .1
    }

    fn r6_url_variants() -> [(&'static str, String, &'static str); 4] {
        let (scheme, user, host, val, frag) = ("example", "user", "audit.example", "DemoValue", "DemoFrag");
        [
            ("v1_semicolon_query_frag", format!("{scheme}://{host}/test?x=1;token={val}#{frag}"), "example://audit.example/test"),
            ("v2_comma_userinfo_query_frag", format!("{scheme}://{user}:Demo,Pass@{host}/test?token={val}#{frag}"), "example://audit.example/test"),
            ("v3_comma_fragment", format!("{scheme}://{host}/test#part,{frag}"), "example://audit.example/test"),
            ("v4_semicolon_userinfo_malformed_host", format!("{scheme}://{user}:Demo;Secret@bad,host;tail?k={val}#{frag}"), REDACTED_URL),
        ]
    }

    fn assert_no_r6_url_leaks(label: &str, channel: &str, text: &str) {
        for forbidden in FORBIDDEN_URL_LEAKS {
            assert!(!text.contains(forbidden), "[{label}/{channel}] leaked '{forbidden}' in: {text}");
        }
    }

    #[test]
    fn p2_1_r6_proc_4_variants_x_3_channels_zero_leak() {
        let tmp = tempfile::tempdir().unwrap();
        for (name, url, expected) in r6_url_variants() {
            let expected_stderr = format!(
                "error: unsupported URL scheme '{expected}' (expected http:// or https://)\n"
            );
            let expected_diag = format!(
                "{DIAG_STDOUT_PREFIX}error_code=cli_runtime_error category=transport detail=unsupported URL scheme '{expected}' (expected http:// or https://)\n"
            );

            // Channel 1: intact stderr -> exit 1, empty stdout, no diag log created.
            let ch1_log = tmp.path().join(format!("{name}_ch1.log"));
            let out1 = Command::new(BIN)
                .args(["status", "--http-url", &url])
                .env(DIAG_LOG_ENV, &ch1_log)
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .output().expect("spawn channel 1");
            assert_eq!(out1.status.code(), Some(EXIT_CODE_ERROR), "{name} ch1 exit");
            let stdout1 = String::from_utf8(out1.stdout).expect("utf8 stdout1");
            let stderr1 = String::from_utf8(out1.stderr).expect("utf8 stderr1");
            assert!(stdout1.is_empty(), "{name} ch1 stdout must be empty: {stdout1}");
            assert_eq!(stderr1, expected_stderr, "{name} ch1 exact stderr");
            assert_no_r6_url_leaks(name, "stderr", &stderr1);
            assert!(!ch1_log.exists(), "{name} ch1 diag log must not exist");

            // Channel 2: broken stderr, no DIAG_LOG_ENV -> exit 3, structured single-line stdout.
            let out2 = Command::new(BIN)
                .args(["status", "--http-url", &url])
                .env_remove(DIAG_LOG_ENV)
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe_writer())
                .output().expect("spawn channel 2");
            assert_eq!(out2.status.code(), Some(EXIT_CODE_STDERR_FAILED), "{name} ch2 exit");
            let stdout2 = String::from_utf8(out2.stdout).expect("utf8 stdout2");
            assert_eq!(stdout2, expected_diag, "{name} ch2 exact stdout");
            assert!(extract_detail_body(&stdout2).len() <= MAX_DIAG_LEN);
            assert_no_r6_url_leaks(name, "stdout", &stdout2);

            // Channel 3: broken stderr + TZ_ADMIN_CLI_DIAG_LOG -> exit 3, diag log matches stdout.
            let ch3_log = tmp.path().join(format!("{name}_ch3.log"));
            let out3 = Command::new(BIN)
                .args(["status", "--http-url", &url])
                .env(DIAG_LOG_ENV, &ch3_log)
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe_writer())
                .output().expect("spawn channel 3");
            assert_eq!(out3.status.code(), Some(EXIT_CODE_STDERR_FAILED), "{name} ch3 exit");
            let stdout3 = String::from_utf8(out3.stdout).expect("utf8 stdout3");
            let logged3 = fs::read_to_string(&ch3_log).expect("ch3 diag log written");
            assert_eq!(stdout3, expected_diag, "{name} ch3 exact stdout");
            assert_eq!(logged3, expected_diag, "{name} ch3 exact diag log");
            assert!(extract_detail_body(&logged3).len() <= MAX_DIAG_LEN);
            assert_no_r6_url_leaks(name, "diag_log", &logged3);
        }
    }

    #[test]
    fn p2_1_r6_redact_unit_matrix_and_ambiguous_userinfo_fail_closed() {
        // Semicolon inside userinfo with numeric port-like prefix must NOT leak `secretuser:8080`.
        let scheme = "example";
        let tricky_userinfo = format!("{scheme}://{}:8080;{}@audit.example/test", "secretuser", "Tok");
        assert_eq!(redact_urls_in_text(&tricky_userinfo), "example://audit.example/test");
        assert_eq!(redact_urls_in_text("example://audit.example/test;token=DemoValue"), "example://audit.example/test");
        assert_eq!(redact_urls_in_text("example://audit.example/test,DemoValue"), REDACTED_URL);
        assert_eq!(redact_urls_in_text("(see https://audit.example/test)."), "(see https://audit.example/test).");
    }

    #[test]
    fn p2_3a_r6_clap_usage_classification_unit_bypasses_recovery_keywords() {
        let clap_msg =
            "error: the following required arguments were not provided:\n  --slot-id <SLOT_ID>\n\nUsage: tz-admin-cli v25-emergency-recover --slot-id <SLOT_ID>";
        let line = format_structured_diag_line(clap_msg, true);
        assert!(line.starts_with(DIAG_STDOUT_PREFIX), "line: {line}");
        assert!(line.contains("error_code=cli_usage_error "), "line: {line}");
        assert!(line.contains("category=cli_usage "), "line: {line}");
        assert!(!line.contains("handover_freeze_persist_failed"), "line: {line}");
        assert!(!line.contains("recovery_required"), "line: {line}");
        assert!(extract_detail_body(&line).len() <= MAX_DIAG_LEN);
    }

    #[cfg(feature = "experimental-suites")]
    #[test]
    fn p2_3a_r6_proc_v25_emergency_recover_missing_args_broken_stderr_exits_2_cli_usage() {
        use tz_admin_cli::diag::EXIT_CODE_USAGE;

        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("r6_clap_usage.log");
        let output = Command::new(BIN)
            .args(["v25-emergency-recover"])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe_writer())
            .output().expect("spawn tz-admin-cli v25-emergency-recover missing args");

        assert_eq!(output.status.code(), Some(EXIT_CODE_USAGE));
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
        assert!(stdout.starts_with(DIAG_STDOUT_PREFIX), "stdout: {stdout}");
        assert!(stdout.contains("error_code=cli_usage_error "), "stdout: {stdout}");
        assert!(stdout.contains("category=cli_usage "), "stdout: {stdout}");
        assert!(!stdout.contains("handover_freeze_persist_failed"), "stdout: {stdout}");
        assert!(!stdout.contains("recovery_required"), "stdout: {stdout}");
        assert!(!stdout.contains("panicked at"), "stdout: {stdout}");
        assert!(extract_detail_body(&stdout).len() <= MAX_DIAG_LEN);
        assert_eq!(fs::read_to_string(&diag_log).expect("diag log written"), stdout);
    }

    struct LoopbackWireServer {
        addr: SocketAddr,
        status_hits: Arc<AtomicUsize>,
        pubkeys_hits: Arc<AtomicUsize>,
        admin_hits: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl LoopbackWireServer {
        fn start(ed_sk: SigningKey) -> Self {
            let gvr = [0xAAu8; 32];
            let chain_id = 17000u64;
            let network_class = NetworkClass::Testnet;
            let status_frame = encode_frame(&TaResult::Ok(StatusResponse {
                initialized: true,
                genesis_validators_root: gvr,
                genesis_fork_version: [0x01, 0x02, 0x03, 0x04],
                chain_id,
                network_class,
                admin_nonce: 1,
                admin_set_hash: [0x11u8; 32],
                admin_xmss_last_leaves: vec![None],
                import_x25519_pk: [0x22u8; 32],
                policy: PolicyConfig {
                    preset: NetworkPreset::Minimal, capella_fork_version: None,
                    allow_any_fee_recipient: true, fee_recipient_allowlist: Vec::new(),
                    max_gas_limit: 60_000_000, allow_voluntary_exit: false, allow_deposit: false,
                    allow_builder_request_auth: false, genesis_time: None,
                    pq_mode: PqConsensusMode::PqGasper8530,
                },
                epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100 },
                region_bounds: LeafRegionBounds::default_regions(),
                slot_count: 1,
                active_slot_count: 1,
                locked_dpa_count: 0,
            })).expect("encode StatusResponse");
            let pubkeys_frame = encode_frame(&TaResult::Ok(GetPubkeysResponse { validators: Vec::new() }))
                .expect("encode GetPubkeysResponse");

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
            let addr = listener.local_addr().unwrap();
            let (status_hits, pubkeys_hits, admin_hits) =
                (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let stop = Arc::new(AtomicBool::new(false));
            let (s_hits, p_hits, a_hits, stop_srv) =
                (Arc::clone(&status_hits), Arc::clone(&pubkeys_hits), Arc::clone(&admin_hits), Arc::clone(&stop));
            let vk = ed_sk.verifying_key();

            let handle = thread::spawn(move || {
                for conn in listener.incoming() {
                    if stop_srv.load(Ordering::SeqCst) { break; }
                    let Ok(mut stream) = conn else { break };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some((method, path, body)) = read_http_request(&mut stream) else { continue };
                    let resp_bytes = match (method.as_str(), path.as_str()) {
                        ("GET", "/api/v1/tz/status") => {
                            s_hits.fetch_add(1, Ordering::SeqCst);
                            status_frame.clone()
                        }
                        ("GET", "/api/v1/tz/pubkeys") => {
                            p_hits.fetch_add(1, Ordering::SeqCst);
                            pubkeys_frame.clone()
                        }
                        ("POST", "/api/v1/tz/admin") => {
                            let env: AdminCommandEnvelope = decode_frame(&body).expect("decode AdminCommandEnvelope");
                            assert_eq!(env.nonce, 2);
                            let digest = compute_admin_signing_digest(&gvr, chain_id, network_class, env.nonce, &env.raw_action);
                            assert_eq!(env.signatures.len(), 1);
                            let sig = Signature::from_bytes(&env.signatures[0].ed25519_sig);
                            vk.verify(&digest, &sig).expect("verify real Ed25519 admin signature");
                            let action: AdminAction = postcard::from_bytes(&env.raw_action).expect("decode AdminAction");
                            let AdminAction::SkipAheadRecover { slot_id, new_lease, .. } = action else {
                                panic!("expected SkipAheadRecover action");
                            };
                            assert_eq!(slot_id, ValidatorSlotId(0));
                            a_hits.fetch_add(1, Ordering::SeqCst);
                            encode_frame(&TaResult::Ok(AdminResponse::SkipAheadApplied { slot_id, new_lease }))
                                .expect("encode SkipAheadApplied")
                        }
                        _ => continue,
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&resp_bytes);
                    let _ = stream.flush();
                }
            });
            Self { addr, status_hits, pubkeys_hits, admin_hits, stop, handle: Some(handle) }
        }
    }

    impl Drop for LoopbackWireServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            if let Some(h) = self.handle.take() { let _ = h.join(); }
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 { return None; }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos; }
            if buf.len() > 64 * 1024 { return None; }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = head.lines();
        let mut parts = lines.next()?.split_whitespace();
        let (method, path) = (parts.next()?.to_string(), parts.next()?.to_string());
        let content_len = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let body_start = header_end + 4;
        let total_needed = body_start + content_len;
        while buf.len() < total_needed {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 { break; }
            buf.extend_from_slice(&tmp[..n]);
        }
        Some((method, path, buf[body_start..buf.len().min(total_needed)].to_vec()))
    }

    fn write_test_admin_key(dir: &Path) -> (SigningKey, String) {
        let ed_seed = [0x42u8; 32];
        let signer_path = dir.join("admin0_ed25519.json");
        let kf = AdminKeyFile { ed25519_seed_hex: hex::encode(ed_seed), xmss_seed_hex: None, xmss_log_lifetime: None };
        write_private_file_atomic(&signer_path, serde_json::to_string(&kf).unwrap().as_bytes())
            .expect("write 0600 admin key");
        (SigningKey::from_bytes(&ed_seed), format!("0:file:{}", signer_path.display()))
    }

    #[test]
    fn p2_3b_r6_proc_skip_ahead_recover_control_intact_stderr_reaches_admin() {
        let tmp = tempfile::tempdir().unwrap();
        let (ed_sk, signer_spec) = write_test_admin_key(tmp.path());
        let srv = LoopbackWireServer::start(ed_sk);
        let url = format!("http://{}", srv.addr);

        let output = Command::new(BIN)
            .args(["skip-ahead-recover", "--slot-id", "0", "--min-epoch", "5", "--max-epoch", "50", "--signer", &signer_spec, "--http-url", &url])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .output().expect("spawn control skip-ahead-recover");

        assert_eq!(output.status.code(), Some(0), "control stderr: {}", String::from_utf8_lossy(&output.stderr));
        assert!(srv.status_hits.load(Ordering::SeqCst) >= 1, "expected /api/v1/tz/status hit");
        assert!(srv.pubkeys_hits.load(Ordering::SeqCst) >= 1, "expected /api/v1/tz/pubkeys hit");
        assert!(srv.admin_hits.load(Ordering::SeqCst) >= 1, "control must dispatch signed CMD_ADMIN");

        let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert!(
            stderr.contains("[tz-admin-cli] WARNING: skip-ahead-recover updates the vault-wide EpochLease [5, 50] for ALL slots and does NOT advance BLS EIP-3076 slashing watermarks."),
            "control stderr missing operator warning: {stderr}"
        );
        let json_out: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON stdout");
        assert_eq!(json_out["slot_id"], 0);
        assert_eq!(json_out["min_epoch"], 5);
        assert_eq!(json_out["max_epoch"], 50);
    }

    #[test]
    fn p2_3b_r6_proc_skip_ahead_recover_broken_stderr_aborts_before_admin_and_exits_3() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("r6_skip_ahead_broken_stderr.log");
        let (ed_sk, signer_spec) = write_test_admin_key(tmp.path());
        let srv = LoopbackWireServer::start(ed_sk);
        let url = format!("http://{}", srv.addr);

        let output = Command::new(BIN)
            .args(["skip-ahead-recover", "--slot-id", "0", "--min-epoch", "5", "--max-epoch", "50", "--signer", &signer_spec, "--http-url", &url])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe_writer())
            .output().expect("spawn broken-stderr skip-ahead-recover");

        assert!(srv.status_hits.load(Ordering::SeqCst) >= 1, "must pass status check before warning");
        assert!(srv.pubkeys_hits.load(Ordering::SeqCst) >= 1, "must pass pubkeys check on initialized vault");
        assert_eq!(srv.admin_hits.load(Ordering::SeqCst), 0, "broken stderr warning MUST abort BEFORE CMD_ADMIN");
        assert_ne!(output.status.code(), Some(101), "must never panic on broken stderr");
        assert_eq!(output.status.code(), Some(EXIT_CODE_STDERR_FAILED));

        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
        assert!(stdout.starts_with(DIAG_STDOUT_PREFIX), "stdout: {stdout}");
        assert!(stdout.contains("error_code=cli_runtime_error "), "stdout: {stdout}");
        assert!(stdout.contains("category=io "), "stdout: {stdout}");
        assert!(stdout.contains("failed to write warning to stderr"), "stdout: {stdout}");
        assert!(!stdout.contains("panicked at"), "stdout: {stdout}");
        assert!(extract_detail_body(&stdout).len() <= MAX_DIAG_LEN);
        assert_eq!(fs::read_to_string(&diag_log).expect("diag log written"), stdout);
    }
}

mod round7 {
    use std::fs;
    use std::io::pipe;
    use std::process::{Command, Stdio};

    use tz_admin_cli::client::{TlsClientPaths, UreqAdminTransport};
    use tz_admin_cli::diag::{
        redact_urls_in_text, sanitize_low_sensitivity_diag, sanitize_url_arg, DIAG_LOG_ENV,
        DIAG_STDOUT_PREFIX, EXIT_CODE_ERROR, EXIT_CODE_STDERR_FAILED, EXIT_CODE_USAGE, MAX_DIAG_LEN,
        REDACTED_URL,
    };

    const BIN: &str = env!("CARGO_BIN_EXE_tz-admin-cli");

    const FORBIDDEN_LEAKS: &[&str] = &[
        "DemoSuffix",
        "DemoValue",
        "DemoFrag",
        "DemoPass",
        "Demo;Secret",
        "bad,host",
        ";tail",
        "?token",
        "?k=",
        "#DemoFrag",
        "<redacted><redacted>",
        "<redacted-url><redacted-url>",
    ];

    fn broken_pipe_writer() -> Stdio {
        let (rx, tx) = pipe().expect("create OS pipe");
        drop(rx);
        Stdio::from(tx)
    }

    fn extract_detail_body(line: &str) -> &str {
        line.trim_end_matches(['\r', '\n'])
            .split_once(" detail=")
            .expect("structured diag line must contain ' detail='")
            .1
    }

    fn assert_no_leaks_or_double_redact(label: &str, channel: &str, text: &str) {
        for forbidden in FORBIDDEN_LEAKS {
            assert!(
                !text.contains(forbidden),
                "[{label}/{channel}] leaked or double-redacted '{forbidden}' in: {text}"
            );
        }
        assert_eq!(
            text.matches(REDACTED_URL).count(),
            1,
            "[{label}/{channel}] expected exactly 1 '{REDACTED_URL}' in: {text}"
        );
    }

    fn r7_http_url_edge_variants() -> [(&'static str, String); 7] {
        let (scheme, user, host, val, frag, suf, pass) = (
            "example",
            "user",
            "audit.example",
            "DemoValue",
            "DemoFrag",
            "DemoSuffix",
            "DemoPass",
        );
        [
            (
                "r7_v1_apostrophe_suffix_query_frag",
                format!("{scheme}://{host}/test'{suf}?token={val}#{frag}"),
            ),
            (
                "r7_v2_apostrophe_path_only",
                format!("{scheme}://{host}/path'{suf}"),
            ),
            (
                "r7_v3_schemeless_query_frag",
                format!("{host}/test?token={val}#{frag}"),
            ),
            (
                "r7_v4_schemeless_userinfo_query_frag",
                format!("{user}:{pass}@{host}/test?token={val}#{frag}"),
            ),
            (
                "r7_v5_digit_scheme_1http",
                format!("1http://{host}/test?token={val}#{frag}"),
            ),
            (
                "r7_v6_digit_scheme_99_userinfo",
                format!("99://{user}:{pass}@{host}/x?k={val}#{frag}"),
            ),
            (
                "r7_v7_malformed_idempotent_single_redacted",
                format!("{scheme}://{user}:Demo;Secret@bad,host;tail?k={val}#{frag}"),
            ),
        ]
    }

    #[test]
    fn p2_1_r7_proc_7_edge_variants_x_3_channels_exact_assert_eq() {
        let tmp = tempfile::tempdir().unwrap();
        let expected_stderr = format!(
            "error: unsupported URL scheme '{REDACTED_URL}' (expected http:// or https://)\n"
        );
        let expected_diag = format!(
            "{DIAG_STDOUT_PREFIX}error_code=cli_runtime_error category=transport detail=unsupported URL scheme '{REDACTED_URL}' (expected http:// or https://)\n"
        );

        for (name, url) in r7_http_url_edge_variants() {
            // Channel 1: intact stderr -> exit 1, empty stdout, exact stderr, no diag log.
            let ch1_log = tmp.path().join(format!("{name}_ch1.log"));
            let out1 = Command::new(BIN)
                .args(["status", "--http-url", &url])
                .env(DIAG_LOG_ENV, &ch1_log)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .expect("spawn channel 1");
            assert_eq!(out1.status.code(), Some(EXIT_CODE_ERROR), "{name} ch1 exit");
            let stdout1 = String::from_utf8(out1.stdout).expect("utf8 stdout1");
            let stderr1 = String::from_utf8(out1.stderr).expect("utf8 stderr1");
            assert!(stdout1.is_empty(), "{name} ch1 stdout must be empty: {stdout1}");
            assert_eq!(stderr1, expected_stderr, "{name} ch1 exact stderr");
            assert_no_leaks_or_double_redact(name, "stderr", &stderr1);
            assert!(!ch1_log.exists(), "{name} ch1 diag log must not exist");

            // Channel 2: broken stderr, no DIAG_LOG_ENV -> exit 3, exact single-line stdout.
            let out2 = Command::new(BIN)
                .args(["status", "--http-url", &url])
                .env_remove(DIAG_LOG_ENV)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(broken_pipe_writer())
                .output()
                .expect("spawn channel 2");
            assert_eq!(out2.status.code(), Some(EXIT_CODE_STDERR_FAILED), "{name} ch2 exit");
            let stdout2 = String::from_utf8(out2.stdout).expect("utf8 stdout2");
            assert_eq!(stdout2, expected_diag, "{name} ch2 exact stdout");
            assert!(extract_detail_body(&stdout2).len() <= MAX_DIAG_LEN);
            assert_no_leaks_or_double_redact(name, "stdout", &stdout2);

            // Channel 3: broken stderr + TZ_ADMIN_CLI_DIAG_LOG -> exit 3, exact diag log.
            let ch3_log = tmp.path().join(format!("{name}_ch3.log"));
            let out3 = Command::new(BIN)
                .args(["status", "--http-url", &url])
                .env(DIAG_LOG_ENV, &ch3_log)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(broken_pipe_writer())
                .output()
                .expect("spawn channel 3");
            assert_eq!(out3.status.code(), Some(EXIT_CODE_STDERR_FAILED), "{name} ch3 exit");
            let stdout3 = String::from_utf8(out3.stdout).expect("utf8 stdout3");
            let logged3 = fs::read_to_string(&ch3_log).expect("ch3 diag log written");
            assert_eq!(stdout3, expected_diag, "{name} ch3 exact stdout");
            assert_eq!(logged3, expected_diag, "{name} ch3 exact diag log");
            assert!(extract_detail_body(&logged3).len() <= MAX_DIAG_LEN);
            assert_no_leaks_or_double_redact(name, "diag_log", &logged3);
        }
    }

    #[test]
    fn p2_1_r7_proc_clap_positional_url_3_channels_exact_assert_eq() {
        let tmp = tempfile::tempdir().unwrap();
        let cases = [
            (
                "clap_https_apostrophe_path",
                format!("https://audit.example/path'{}", "DemoSuffix"),
            ),
            (
                "clap_schemeless_query_frag",
                format!("audit.example/test?token={}#{}", "DemoValue", "DemoFrag"),
            ),
            (
                "clap_digit_scheme_1http",
                format!("1http://audit.example/test?token={}#{}", "DemoValue", "DemoFrag"),
            ),
        ];

        let bin_name = std::path::Path::new(BIN)
            .file_name()
            .and_then(|n| n.to_str())
            .expect("binary filename");
        let expected_stderr = format!(
            "error: unexpected argument '{REDACTED_URL}' found\n\nUsage: {bin_name} status [OPTIONS]\n\nFor more information, try '--help'.\n"
        );
        let expected_diag = format!(
            "{DIAG_STDOUT_PREFIX}error_code=cli_usage_error category=cli_usage detail=error: unexpected argument '{REDACTED_URL}' found Usage: {bin_name} status [OPTIONS] For more information, try '--help'.\n"
        );

        for (name, arg) in cases {
            // Channel 1: intact stderr -> exit 2, exact clap error with <redacted-url>.
            let ch1_log = tmp.path().join(format!("{name}_ch1.log"));
            let out1 = Command::new(BIN)
                .args(["status", &arg])
                .env(DIAG_LOG_ENV, &ch1_log)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .expect("spawn clap ch1");
            assert_eq!(out1.status.code(), Some(EXIT_CODE_USAGE), "{name} ch1 exit");
            let stdout1 = String::from_utf8(out1.stdout).expect("utf8 stdout1");
            let stderr1 = String::from_utf8(out1.stderr).expect("utf8 stderr1");
            assert!(stdout1.is_empty(), "{name} ch1 stdout must be empty");
            assert_eq!(stderr1, expected_stderr, "{name} ch1 exact stderr");
            assert_no_leaks_or_double_redact(name, "stderr", &stderr1);
            assert!(!ch1_log.exists(), "{name} ch1 diag log must not exist");

            // Channel 2: broken stderr, no DIAG_LOG_ENV -> exit 2, exact structured stdout.
            let out2 = Command::new(BIN)
                .args(["status", &arg])
                .env_remove(DIAG_LOG_ENV)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(broken_pipe_writer())
                .output()
                .expect("spawn clap ch2");
            assert_eq!(out2.status.code(), Some(EXIT_CODE_USAGE), "{name} ch2 exit");
            let stdout2 = String::from_utf8(out2.stdout).expect("utf8 stdout2");
            assert_eq!(stdout2, expected_diag, "{name} ch2 exact stdout");
            assert_no_leaks_or_double_redact(name, "stdout", &stdout2);

            // Channel 3: broken stderr + TZ_ADMIN_CLI_DIAG_LOG -> exit 2, exact diag log.
            let ch3_log = tmp.path().join(format!("{name}_ch3.log"));
            let out3 = Command::new(BIN)
                .args(["status", &arg])
                .env(DIAG_LOG_ENV, &ch3_log)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(broken_pipe_writer())
                .output()
                .expect("spawn clap ch3");
            assert_eq!(out3.status.code(), Some(EXIT_CODE_USAGE), "{name} ch3 exit");
            let stdout3 = String::from_utf8(out3.stdout).expect("utf8 stdout3");
            let logged3 = fs::read_to_string(&ch3_log).expect("ch3 diag log written");
            assert_eq!(stdout3, expected_diag, "{name} ch3 exact stdout");
            assert_eq!(logged3, expected_diag, "{name} ch3 exact diag log");
            assert_no_leaks_or_double_redact(name, "diag_log", &logged3);
        }
    }

    #[test]
    fn p2_1_r7_sanitize_url_arg_and_strict_idempotence_unit() {
        // Direct `sanitize_url_arg` checks on apostrophe, schemeless, digit-scheme, whitespace, valid.
        assert_eq!(sanitize_url_arg("https://audit.example/path'DemoSuffix"), REDACTED_URL);
        assert_eq!(
            sanitize_url_arg("example://audit.example/test'DemoSuffix?token=DemoValue#DemoFrag"),
            REDACTED_URL
        );
        assert_eq!(sanitize_url_arg("audit.example/test?token=DemoValue#DemoFrag"), REDACTED_URL);
        assert_eq!(
            sanitize_url_arg("user:DemoPass@audit.example/test?token=DemoValue#DemoFrag"),
            REDACTED_URL
        );
        assert_eq!(sanitize_url_arg("1http://audit.example/test?token=DemoValue#DemoFrag"), REDACTED_URL);
        assert_eq!(
            sanitize_url_arg("99://user:DemoPass@audit.example/x?k=DemoValue#DemoFrag"),
            REDACTED_URL
        );
        assert_eq!(sanitize_url_arg("example://audit.example/test extra?k=v"), REDACTED_URL);
        assert_eq!(sanitize_url_arg(REDACTED_URL), REDACTED_URL);
        let (scheme, user, host, pass, val, frag) =
            ("example", "user", "audit.example", "DemoPass", "DemoValue", "DemoFrag");
        assert_eq!(
            sanitize_url_arg(&format!("https://{user}:{pass}@[::1]:8443/api/v1/tz/status;m=1?k=v#f")),
            "https://[::1]:8443/api/v1/tz/status"
        );

        // `client.rs` single-pass + `diag.rs` second-pass produces zero duplicate `<redacted>`.
        let bad = format!("{scheme}://{user}:Demo;Secret@bad,host;tail?k={val}#{frag}");
        let client_err = UreqAdminTransport::new(&bad, &TlsClientPaths::default())
            .err()
            .expect("unsupported scheme must fail");
        let expected_client_err =
            format!("unsupported URL scheme '{REDACTED_URL}' (expected http:// or https://)");
        assert_eq!(client_err, expected_client_err);
        assert_eq!(redact_urls_in_text(&client_err), expected_client_err);

        // Normal English prose must remain untouched.
        let prose = "continue? check slot #0 and use env:<VAR>, file:<PATH>, @<PATH>, or -";
        assert_eq!(redact_urls_in_text(prose), prose);

        // Strict mathematical idempotence: f(f(s)) == f(s) for ALL corpus strings.
        let hex32 = "0123456789abcdef0123456789abcdef";
        let corpus = [
            REDACTED_URL.to_string(),
            format!("unsupported URL scheme '{REDACTED_URL}' (expected http:// or https://)"),
            format!("unsupported URL scheme '{scheme}://{host}/test'DemoSuffix?token={val}#{frag}' (expected http:// or https://)"),
            format!("error: unexpected argument 'https://{host}/path'DemoSuffix' found"),
            format!("GET https://{host}/path'DemoSuffix: connection refused"),
            format!("{host}/test?token={val}#{frag}"),
            format!("{user}:{pass}@{host}/test?token={val}#{frag}"),
            format!("{user}:{pass}@localhost"),
            format!("alice@{host}/test"),
            format!("{host}/test#{frag}"),
            format!("1http://{host}/test?token={val}#{frag}"),
            format!("99://{user}:{pass}@{host}/x?k={val}#{frag}"),
            format!("<1http://{host}/test?token={val}>"),
            bad,
            format!("{scheme}://{host}/test?x=1;token={val}#{frag}"),
            format!("{scheme}://{user}:Demo,Pass@{host}/test?token={val}#{frag}"),
            format!("{scheme}://{host}/test#part,{frag}"),
            format!("GET https://{host}/{hex32}?token={val}: failed"),
            format!("(see https://{host}/test)."),
            prose.to_string(),
        ];

        for sample in &corpus {
            let r1 = redact_urls_in_text(sample);
            let r2 = redact_urls_in_text(&r1);
            assert_eq!(r2, r1, "redact_urls_in_text not idempotent on: {sample}");
            assert!(!r1.contains("<redacted><redacted>"), "double redacted in: {r1}");
            assert!(!r1.contains("<redacted-url><redacted-url>"), "double redacted-url in: {r1}");

            let d1 = sanitize_low_sensitivity_diag(sample);
            let d2 = sanitize_low_sensitivity_diag(&d1);
            assert_eq!(d2, d1, "sanitize_low_sensitivity_diag not idempotent on: {sample}");
            assert!(d1.len() <= MAX_DIAG_LEN, "diag exceeded {MAX_DIAG_LEN} bytes: {d1}");
        }
    }
}
