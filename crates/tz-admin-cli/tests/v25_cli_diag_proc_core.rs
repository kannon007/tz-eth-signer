//! Merged CLI subprocess diagnostic & broken-stderr channel tests (Rounds 4 & 5).

mod round4 {
    use std::fs;
    use std::io::pipe;
    use std::process::{Command, Stdio};

    use tz_admin_cli::diag::{
        report_error_to_streams, sanitize_low_sensitivity_diag, DIAG_LOG_ENV, DIAG_STDOUT_PREFIX,
        EXIT_CODE_ERROR, EXIT_CODE_STDERR_FAILED, MAX_DIAG_LEN,
    };

    const BIN: &str = env!("CARGO_BIN_EXE_tz-admin-cli");

    fn broken_pipe_writer() -> Stdio {
        let (rx, tx) = pipe().expect("create OS pipe");
        drop(rx);
        Stdio::from(tx)
    }

    #[test]
    fn p1_2b_proc_broken_stderr_exits_3_and_writes_stdout_and_diag_log() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("cli_diag.log");

        // Valid clap args under ALL feature profiles; fails deterministically inside `execute()`
        // with zero network or TEE dependency.
        let output = Command::new(BIN)
            .args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli with broken stderr");

        assert_eq!(
            output.status.code(),
            Some(EXIT_CODE_STDERR_FAILED),
            "broken stderr must exit with code 3, got {:?}",
            output.status.code()
        );
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert!(
            !stdout.contains("panicked at"),
            "stdout must never contain panic text: {stdout}"
        );
        assert!(
            stdout.starts_with(DIAG_STDOUT_PREFIX),
            "stdout must carry low-sensitivity diag prefix: {stdout}"
        );
        assert!(
            stdout.contains("specify --tee OR --http-url, not both"),
            "stdout must contain concise error reason: {stdout}"
        );
        assert_eq!(stdout.lines().count(), 1, "diag output must be single-line");

        let logged = fs::read_to_string(&diag_log).expect("diag log file must be created");
        assert_eq!(logged, stdout, "diag log line must match stdout diag line");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&diag_log).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "diag log must be created with 0600 permissions");
        }
    }

    #[test]
    fn p1_2b_proc_intact_stderr_exits_1_with_empty_stdout_and_no_diag_log() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("unused_diag.log");

        let output = Command::new(BIN)
            .args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn tz-admin-cli with intact stderr");

        assert_eq!(output.status.code(), Some(EXIT_CODE_ERROR));
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
        assert!(stdout.is_empty(), "stdout must remain empty when stderr succeeds: {stdout}");
        assert!(stderr.contains("error: specify --tee OR --http-url, not both"), "stderr: {stderr}");
        assert!(!diag_log.exists(), "diag log must not be written when stderr succeeds");
    }

    #[test]
    fn p1_2b_proc_broken_stderr_and_broken_stdout_still_writes_diag_log_without_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("both_broken_diag.log");

        let status = Command::new(BIN)
            .args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(broken_pipe_writer())
            .stderr(broken_pipe_writer())
            .status()
            .expect("spawn tz-admin-cli with broken stdout and stderr");

        assert_eq!(status.code(), Some(EXIT_CODE_STDERR_FAILED));
        let logged = fs::read_to_string(&diag_log).expect("diag log must still be written");
        assert!(logged.starts_with(DIAG_STDOUT_PREFIX));
        assert!(logged.contains("specify --tee OR --http-url, not both"));
        assert!(!logged.contains("panicked at"));
    }

    #[cfg(feature = "experimental-suites")]
    #[test]
    fn p1_2b_proc_v25_export_freeze_missing_out_broken_stderr_exits_3_and_preserves_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("v25_freeze_diag.log");

        // Valid clap args; fails inside `run_v25_export_eip8559` because `--out` is required for
        // `--freeze-for-handover` (0 network / 0 TEE calls).
        let output = Command::new(BIN)
            .args([
                "v25-export-eip8559",
                "--slot-id",
                "0",
                "--freeze-for-handover",
                "--signer",
                "0:file:dummy.json",
                "--http-url",
                "http://127.0.0.1:1",
            ])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli v25-export-eip8559 with broken stderr");

        assert_eq!(output.status.code(), Some(EXIT_CODE_STDERR_FAILED));
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert!(stdout.starts_with(DIAG_STDOUT_PREFIX), "stdout: {stdout}");
        assert!(
            stdout.contains("--freeze-for-handover requires --out"),
            "expected missing --out error from run(), got: {stdout}"
        );
        assert!(stdout.contains("frozen"), "stdout: {stdout}");
        assert!(!stdout.contains("panicked at"), "stdout: {stdout}");

        let logged = fs::read_to_string(&diag_log).expect("v25 diag log must be written");
        assert_eq!(logged, stdout);
    }

    #[test]
    fn p1_2b_sanitize_low_sensitivity_diag_strips_secrets_and_preserves_recovery_markers() {
        let secret_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let raw_double_failure = format!(
            "CRITICAL DOUBLE FAILURE: source board is ALREADY permanently frozen in \
             F3(RevokedTombstone), writing '/tmp/handover_slot0.json' failed (disk EIO with seed 0x{secret_hex}), \
             AND writing/flushing fallback JSON to stderr ALSO failed (EPIPE);\n\
             -----BEGIN TZ-EIP8559-V6-FROZEN-HANDOVER-----\n\
             {{\"metadata\":{{\"genesis_validators_root\":\"0x{secret_hex}\"}},\"data\":[{{\"secret\":\"{secret_hex}\"}}]}}\n\
             -----END TZ-EIP8559-V6-FROZEN-HANDOVER-----\n\
             extra json {{\"private_seed\":\"0x{secret_hex}\"}} — \
             frozen handover bundle could NOT be persisted to disk or stderr — \
             perform tombstoneless emergency recovery on replacement Board B via `v25-emergency-recover` \
             (explicit leaf skip + monotonic lease advance)"
        );

        let sanitized = sanitize_low_sensitivity_diag(&raw_double_failure);
        assert!(
            sanitized.chars().count() <= MAX_DIAG_LEN,
            "sanitized length {} exceeds {MAX_DIAG_LEN}: {sanitized}",
            sanitized.chars().count()
        );
        assert!(!sanitized.contains('\n') && !sanitized.contains('\r'));
        assert!(!sanitized.contains(secret_hex), "must strip 64-hex secrets: {sanitized}");
        assert!(!sanitized.contains("private_seed"), "must strip raw JSON payload: {sanitized}");
        assert!(!sanitized.contains("genesis_validators_root"), "must strip framed block: {sanitized}");
        assert!(sanitized.contains("CRITICAL DOUBLE FAILURE"), "must keep error category: {sanitized}");
        assert!(sanitized.contains("F3(RevokedTombstone)"), "must keep F3 marker: {sanitized}");
        assert!(sanitized.contains("v25-emergency-recover"), "must keep recovery command: {sanitized}");
        assert!(sanitized.contains("frozen"), "must keep frozen marker: {sanitized}");
        assert!(sanitized.contains("handover"), "must keep handover marker: {sanitized}");

        // Verify `report_error_to_streams` returns EXIT_CODE_ERROR (1) when stderr succeeds and
        // leaves stdout untouched.
        let mut ok_err = Vec::new();
        let mut ok_out = Vec::new();
        let code = report_error_to_streams("simple failure", EXIT_CODE_ERROR, &mut ok_err, &mut ok_out, None);
        assert_eq!(code, EXIT_CODE_ERROR);
        assert_eq!(String::from_utf8(ok_err).unwrap(), "error: simple failure\n");
        assert!(ok_out.is_empty());
    }
}

mod round5 {
    use std::fs;
    use std::io::{pipe, Read, Write};
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use tz_admin_cli::client::{TlsClientPaths, UreqAdminTransport};
    use tz_admin_cli::diag::{
        format_structured_diag_line, is_private_unix_mode, redact_urls_in_text,
        sanitize_low_sensitivity_diag, DIAG_LOG_ENV, DIAG_STDOUT_PREFIX, EXIT_CODE_ERROR,
        EXIT_CODE_STDERR_FAILED, EXIT_CODE_USAGE, MAX_DIAG_LEN, REDACTED_URL,
    };
    use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage};
    use tz_signer_core::{MonotonicClock, SignerEngine};
    use tz_signer_http::transport::{InProcessTransport, TeeTransport};
    use tz_signer_wire::CMD_GET_STATUS;

    const BIN: &str = env!("CARGO_BIN_EXE_tz-admin-cli");

    struct AtomicClock(AtomicU64);
    impl MonotonicClock for AtomicClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn broken_pipe_writer() -> Stdio {
        let (rx, tx) = pipe().expect("create OS pipe");
        drop(rx);
        Stdio::from(tx)
    }

    fn synthetic_sensitive_url() -> String {
        let scheme = "example";
        let user = "user";
        let cred = "DemoPass";
        let host = "audit.example";
        let tok = "DemoValue";
        let frag = "DemoFrag";
        format!("{scheme}://{user}:{cred}@{host}/test?token={tok}#{frag}")
    }

    fn assert_no_url_secrets(channel: &str, text: &str) {
        for forbidden in ["DemoPass", "DemoValue", "DemoFrag", "?token", "#DemoFrag", "user:"] {
            assert!(
                !text.contains(forbidden),
                "{channel} leaked sensitive URL component '{forbidden}': {text}"
            );
        }
    }

    fn extract_detail_body(line: &str) -> &str {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        trimmed
            .split_once(" detail=")
            .expect("structured diag line must contain ' detail='")
            .1
    }

    #[test]
    fn p2_1_proc_channel1_intact_stderr_redacts_url_and_exits_1() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("unused_ch1.log");
        let url = synthetic_sensitive_url();

        let output = Command::new(BIN)
            .args(["status", "--http-url", &url])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn tz-admin-cli channel 1");

        assert_eq!(output.status.code(), Some(EXIT_CODE_ERROR));
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
        assert!(stdout.is_empty(), "stdout must be empty on intact stderr: {stdout}");
        assert!(
            stderr.contains("example://audit.example/test"),
            "stderr should preserve redacted scheme://host/path: {stderr}"
        );
        assert_no_url_secrets("stderr", &stderr);
        assert!(!diag_log.exists(), "diag log must not be created when stderr succeeds");
    }

    #[test]
    fn p2_1_proc_channel2_broken_stderr_stdout_structured_and_redacted() {
        let url = synthetic_sensitive_url();

        let output = Command::new(BIN)
            .args(["status", "--http-url", &url])
            .env_remove(DIAG_LOG_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli channel 2");

        assert_eq!(output.status.code(), Some(EXIT_CODE_STDERR_FAILED));
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert_eq!(stdout.lines().count(), 1, "fallback diag must be single-line: {stdout}");
        assert!(stdout.starts_with(DIAG_STDOUT_PREFIX), "stdout: {stdout}");
        assert!(stdout.contains("error_code=cli_runtime_error "), "stdout: {stdout}");
        assert!(stdout.contains("category=transport "), "stdout: {stdout}");
        assert!(stdout.contains("detail="), "stdout: {stdout}");
        assert!(stdout.contains("example://audit.example/test"), "stdout: {stdout}");
        assert!(extract_detail_body(&stdout).len() <= MAX_DIAG_LEN);
        assert!(!stdout.contains("panicked at"), "stdout: {stdout}");
        assert_no_url_secrets("stdout", &stdout);
    }

    #[test]
    fn p2_1_proc_channel3_broken_stderr_diag_log_structured_and_redacted() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("ch3_diag.log");
        let url = synthetic_sensitive_url();

        let output = Command::new(BIN)
            .args(["status", "--http-url", &url])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli channel 3");

        assert_eq!(output.status.code(), Some(EXIT_CODE_STDERR_FAILED));
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        let logged = fs::read_to_string(&diag_log).expect("diag log must be written");
        assert_eq!(logged, stdout);
        assert!(logged.starts_with(DIAG_STDOUT_PREFIX), "logged: {logged}");
        assert!(logged.contains("error_code=cli_runtime_error "), "logged: {logged}");
        assert!(logged.contains("category=transport "), "logged: {logged}");
        assert!(logged.contains("detail="), "logged: {logged}");
        assert!(logged.contains("example://audit.example/test"), "logged: {logged}");
        assert!(extract_detail_body(&logged).len() <= MAX_DIAG_LEN);
        assert_no_url_secrets("diag_log", &logged);
    }

    #[test]
    fn p2_1_proc_clap_usage_error_broken_stderr_still_exits_2_and_redacts_url() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("clap_usage.log");
        let url = synthetic_sensitive_url();

        let output = Command::new(BIN)
            .args(["status", "--definitely-unknown-flag", &url])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli with clap usage error and broken stderr");

        assert_eq!(
            output.status.code(),
            Some(EXIT_CODE_USAGE),
            "clap usage error must preserve exit code 2 even when stderr is broken"
        );
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert!(stdout.starts_with(DIAG_STDOUT_PREFIX), "stdout: {stdout}");
        assert!(stdout.contains("error_code=cli_usage_error "), "stdout: {stdout}");
        assert!(stdout.contains("category=cli_usage "), "stdout: {stdout}");
        assert!(!stdout.contains("panicked at"), "stdout: {stdout}");
        assert_no_url_secrets("clap_stdout", &stdout);

        let logged = fs::read_to_string(&diag_log).expect("clap usage diag log must be written");
        assert_eq!(logged, stdout);
        assert_no_url_secrets("clap_diag_log", &logged);
    }

    #[test]
    fn p2_1_redact_urls_and_structured_diag_byte_cap_unit() {
        let u = synthetic_sensitive_url();
        assert_eq!(
            redact_urls_in_text(&format!("unsupported URL scheme '{u}'")),
            "unsupported URL scheme 'example://audit.example/test'"
        );
        let err = UreqAdminTransport::new(&u, &TlsClientPaths::default())
            .err()
            .expect("unknown scheme must fail");
        assert!(err.contains("example://audit.example/test"), "err: {err}");
        assert_no_url_secrets("client_err", &err);

        let ipv6_url = format!("https://{}:{}@[::1]:8443/api/v1/tz/status?k=v#f", "alice", "DemoPass");
        assert_eq!(
            redact_urls_in_text(&format!("GET {ipv6_url}: connection refused")),
            "GET https://[::1]:8443/api/v1/tz/status: connection refused"
        );

        let at_in_cred = format!("https://{}:{}@host.example:8443/a/b?x=1#y", "alice", "p@ssword");
        assert_eq!(redact_urls_in_text(&at_in_cred), "https://host.example:8443/a/b");

        let empty_auth = format!("https://{}:{}@", "alice", "DemoPass");
        assert_eq!(redact_urls_in_text(&empty_auth), REDACTED_URL);
        assert_eq!(redact_urls_in_text("https://:8080/path"), REDACTED_URL);
        assert_eq!(
            redact_urls_in_text(&format!("example://{}:{}/path", "user", "DemoPass")),
            REDACTED_URL
        );

        // Multi-byte UTF-8 body (`—` is 3 bytes) must still respect `<= 256` UTF-8 bytes strictly.
        let multibyte = format!(
            "CRITICAL DOUBLE FAILURE {} F3(RevokedTombstone) v25-emergency-recover",
            "—".repeat(120)
        );
        let detail = sanitize_low_sensitivity_diag(&multibyte);
        assert!(
            detail.len() <= MAX_DIAG_LEN,
            "detail UTF-8 byte length {} exceeds {MAX_DIAG_LEN}",
            detail.len()
        );
        assert!(detail.contains("F3(RevokedTombstone)"));
        assert!(detail.contains("v25-emergency-recover"));

        let line = format_structured_diag_line(&multibyte, false);
        assert!(line.starts_with(DIAG_STDOUT_PREFIX));
        assert!(line.contains("error_code=handover_freeze_persist_failed "));
        assert!(line.contains("category=recovery_required "));
        assert!(extract_detail_body(&line).len() <= MAX_DIAG_LEN);
    }

    #[test]
    fn p2_2_is_private_unix_mode_unit() {
        assert!(is_private_unix_mode(0o600));
        assert!(is_private_unix_mode(0o400));
        assert!(is_private_unix_mode(0o100600));
        assert!(!is_private_unix_mode(0o644));
        assert!(!is_private_unix_mode(0o660));
        assert!(!is_private_unix_mode(0o604));
        assert!(!is_private_unix_mode(0o777));
        assert!(!is_private_unix_mode(0o100644));
    }

    #[cfg(unix)]
    #[test]
    fn p2_2_proc_unix_diag_log_enforces_0600_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();

        // Case A: pre-existing 0o644 file must receive 0 bytes.
        let wide_file = tmp.path().join("wide_0644.log");
        let sentinel = "SENTINEL_UNCHANGED\n";
        fs::write(&wide_file, sentinel).unwrap();
        fs::set_permissions(&wide_file, fs::Permissions::from_mode(0o644)).unwrap();
        let out_a = Command::new(BIN)
            .args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &wide_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli with 0644 diag log");
        assert_eq!(out_a.status.code(), Some(EXIT_CODE_STDERR_FAILED));
        assert_eq!(
            fs::read_to_string(&wide_file).unwrap(),
            sentinel,
            "0o644 diag log must remain untouched (0 bytes appended)"
        );

        // Case B: symlink pointing to a 0o600 target must receive 0 bytes.
        let target_file = tmp.path().join("target_0600.log");
        let target_sentinel = "TARGET_UNCHANGED\n";
        fs::write(&target_file, target_sentinel).unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();
        let link_path = tmp.path().join("diag_symlink.log");
        symlink(&target_file, &link_path).unwrap();
        let out_b = Command::new(BIN)
            .args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &link_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli with symlink diag log");
        assert_eq!(out_b.status.code(), Some(EXIT_CODE_STDERR_FAILED));
        assert_eq!(
            fs::read_to_string(&target_file).unwrap(),
            target_sentinel,
            "symlink target must remain untouched (0 bytes appended)"
        );

        // Case C: pre-existing 0o600 regular file IS appended with sanitized diag line.
        let priv_file = tmp.path().join("private_0600.log");
        fs::write(&priv_file, "PRIOR\n").unwrap();
        fs::set_permissions(&priv_file, fs::Permissions::from_mode(0o600)).unwrap();
        let out_c = Command::new(BIN)
            .args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &priv_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli with 0600 diag log");
        assert_eq!(out_c.status.code(), Some(EXIT_CODE_STDERR_FAILED));
        let stdout_c = String::from_utf8(out_c.stdout).expect("utf8 stdout");
        let after_c = fs::read_to_string(&priv_file).unwrap();
        assert_eq!(after_c, format!("PRIOR\n{stdout_c}"));
    }

    #[test]
    fn p2_3_proc_skip_ahead_recover_warning_broken_stderr_no_panic_exits_3() {
        let tmp = tempfile::tempdir().unwrap();
        let diag_log = tmp.path().join("skip_ahead_diag.log");
        let missing_signer = tmp.path().join("missing_admin_key.json");

        // Serve a real `SignerEngine` `CMD_GET_STATUS` frame over loopback HTTP so `skip-ahead-recover`
        // passes `fetch_status_and_pubkeys` and reaches the `commands_ops.rs` warning output BEFORE
        // failing on the missing admin signer key file.
        let eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new([0x21; 32]),
            AtomicClock(AtomicU64::new(50_000)),
        )
        .expect("open real SignerEngine");
        let tr = InProcessTransport::new(eng);
        let status_frame = tr.invoke(CMD_GET_STATUS, &[]).expect("CMD_GET_STATUS frame");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().unwrap();
        let status_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&status_hits);

        let srv_handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("GET /api/v1/tz/status ") {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        status_frame.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&status_frame);
                    let _ = stream.flush();
                }
            }
        });

        let signer_spec = format!("0:file:{}", missing_signer.display());
        let output = Command::new(BIN)
            .args([
                "skip-ahead-recover",
                "--slot-id",
                "0",
                "--min-epoch",
                "1",
                "--max-epoch",
                "10",
                "--signer",
                &signer_spec,
                "--http-url",
                &format!("http://{addr}"),
            ])
            .env(DIAG_LOG_ENV, &diag_log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(broken_pipe_writer())
            .output()
            .expect("spawn tz-admin-cli skip-ahead-recover with broken stderr");

        srv_handle.join().expect("join loopback status server");

        assert_eq!(
            status_hits.load(Ordering::SeqCst),
            1,
            "subprocess must have reached /api/v1/tz/status and the skip-ahead-recover warning path"
        );
        assert_ne!(output.status.code(), Some(101), "must never panic on broken stderr");
        assert_eq!(
            output.status.code(),
            Some(EXIT_CODE_STDERR_FAILED),
            "skip-ahead-recover error under broken stderr must exit with code 3"
        );
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        assert!(stdout.starts_with(DIAG_STDOUT_PREFIX), "stdout: {stdout}");
        assert!(stdout.contains("error_code=cli_runtime_error "), "stdout: {stdout}");
        assert!(stdout.contains("category="), "stdout: {stdout}");
        assert!(stdout.contains("detail="), "stdout: {stdout}");
        assert!(!stdout.contains("panicked at"), "stdout: {stdout}");

        let logged = fs::read_to_string(&diag_log).expect("diag log must be written");
        assert_eq!(logged, stdout);
    }
}
