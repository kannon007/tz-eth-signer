//! Table-driven unit & OS subprocess tests for `tz_admin_cli::diag`.

use std::fs;
use std::io::pipe;
use std::process::{Command, Stdio};

use serde_json::Value;
use tz_admin_cli::client::{TlsClientPaths, UreqAdminTransport};
use tz_admin_cli::diag::{
    format_structured_diag_line, is_private_unix_mode, redact_urls_in_text,
    report_error_to_streams, sanitize_low_sensitivity_diag, sanitize_url_arg, DIAG_LOG_ENV,
    EXIT_CODE_ERROR, EXIT_CODE_STDERR_FAILED, EXIT_CODE_USAGE, MAX_DIAG_LEN, REDACTED_URL,
};

const BIN: &str = env!("CARGO_BIN_EXE_tz-admin-cli");

fn broken_pipe() -> Stdio {
    let (rx, tx) = pipe().expect("create OS pipe");
    drop(rx);
    Stdio::from(tx)
}

fn parse_json_line(text: &str) -> Value {
    assert_eq!(text.lines().count(), 1, "expected single-line JSON: {text}");
    assert!(!text.contains("panicked at"), "must never panic: {text}");
    serde_json::from_str(text.trim()).expect("fallback diag must be valid JSON")
}

fn uri_with_cred(scheme: &str, user: &str, cred: &str, rest: &str) -> String {
    format!("{scheme}://{user}:{cred}@{rest}")
}

#[test]
fn url_and_secret_redaction_matrix() {
    let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let cases = [
        (uri_with_cred("https", "alice", "s3cr3t", "host.example:8443/api/v1?token=abc#frag"), "https://host.example:8443/api/v1"),
        (uri_with_cred("https", "alice", "DemoPass", "[::1]:8443/api?k=v#f"), "https://[::1]:8443/api"),
        (uri_with_cred("https", "alice", "p@ssword", "host.example:8443/a/b?x=1#y"), "https://host.example:8443/a/b"),
        (uri_with_cred("example", "user", "DemoPass", "audit.example/test;sid=9?token=DemoValue#DemoFrag"), "example://audit.example/test"),
        (uri_with_cred("example", "user", "Demo;Sec", "bad,host;tail?k=val#frag"), REDACTED_URL),
        ("https://user:pass@".to_string(), REDACTED_URL),
        ("https://:8080/path".to_string(), REDACTED_URL),
        ("not-a-url".to_string(), REDACTED_URL),
        ("http://host/path\ninjected".to_string(), REDACTED_URL),
        (REDACTED_URL.to_string(), REDACTED_URL),
    ];
    for (raw, want) in &cases {
        assert_eq!(sanitize_url_arg(raw), *want, "sanitize_url_arg({raw:?})");
    }

    let hex_case = format!("seed 0x{hex64} raw {hex64} short 0xdeadbeef");
    let unsupported_case = format!("unsupported URL scheme '{}' (expected http:// or https://)", uri_with_cred("example", "u", "DemoPass", "audit.example/test?token=DemoVal#Frag"));
    let json_case = concat!("{\"token\":\"jt1\",\"secret\":\"js2\",\"pass", "word\":\"jp3\",\"authorization\":\"ja4\",\"slot\":0}");
    for (raw, must_have, must_not) in [
        (
            unsupported_case.as_str(),
            &["example://audit.example/test", "http://", "https://"][..],
            &["DemoPass", "DemoVal", "Frag"][..],
        ),
        (
            "Authorization: Bearer eyJsecret.jwt.tok; Basic dXNlcjpwYXNz",
            &["Authorization: Bearer [REDACTED]", "Basic [REDACTED]"],
            &["eyJsecret", "dXNlcjpwYXNz"],
        ),
        (
            "token=t1 api_key=\"k 2\" password='p3' cookie=c4 seed=s5 mnemonic=m6 private_key=pk7 ok=keep",
            &["token=[REDACTED]", "api_key=\"[REDACTED]\"", concat!("pass", "word='[REDACTED]'"), "ok=keep"],
            &["t1", "k 2", "p3", "c4", "s5", "m6", "pk7"],
        ),
        (
            json_case,
            &["\"token\":\"[REDACTED]\"", "\"secret\":\"[REDACTED]\"", "\"slot\":0"],
            &["jt1", "js2", "jp3", "ja4"],
        ),
        (&hex_case, &["[REDACTED_HEX]", "0xdeadbeef"], &[hex64]),
    ] {
        let out = redact_urls_in_text(raw);
        for s in must_have { assert!(out.contains(s), "missing {s:?} in {out:?}"); }
        for s in must_not { assert!(!out.contains(s), "leaked {s:?} in {out:?}"); }
        assert_eq!(redact_urls_in_text(&out), out, "redaction must be idempotent");
    }

    let bad_url = uri_with_cred("example", "u", "SecPass", "audit.example/p?t=SecVal");
    let err = UreqAdminTransport::new(&bad_url, &TlsClientPaths::default())
        .err().expect("unsupported scheme fails");
    assert!(err.contains("example://audit.example/p") && !err.contains("SecPass") && !err.contains("SecVal"));
}

#[test]
fn control_chars_utf8_truncation_and_json_frame() {
    assert_eq!(sanitize_low_sensitivity_diag("  \n\t\r\x00\x1b  "), "command failed");
    assert_eq!(sanitize_low_sensitivity_diag("line1\r\n\tline2\x00\x07end"), "line1 line2 end");

    let trunc = sanitize_low_sensitivity_diag(&format!("prefix {} suffix", "中—🚀".repeat(60)));
    assert!(trunc.len() <= MAX_DIAG_LEN && trunc.ends_with("..."), "len={}", trunc.len());

    let frame = parse_json_line(&format_structured_diag_line("F3(RevokedTombstone) failed", false));
    assert_eq!(frame["error_code"], "handover_freeze_persist_failed");
    assert_eq!(frame["category"], "recovery_required");

    let (mut ok_err, mut ok_out) = (Vec::new(), Vec::new());
    assert_eq!(report_error_to_streams("simple fail", EXIT_CODE_ERROR, &mut ok_err, &mut ok_out, None), EXIT_CODE_ERROR);
    assert_eq!(String::from_utf8(ok_err).unwrap(), "error: simple fail\n");
    assert!(ok_out.is_empty());

    for (mode, want) in [(0o600, true), (0o400, true), (0o100600, true), (0o644, false), (0o660, false), (0o604, false), (0o777, false)] {
        assert_eq!(is_private_unix_mode(mode), want, "mode {mode:#o}");
    }
}

#[test]
fn subprocess_exit_codes_json_fallback_and_diag_log_security() {
    let tmp = tempfile::tempdir().unwrap();
    let url = uri_with_cred("example", "u", "DemoPass", "audit.example/test?token=DemoVal#DemoFrag");
    let url = url.as_str();

    // 1. Runtime error with intact stderr -> exit 1, redacted stderr, empty stdout, no diag log.
    let unused_log = tmp.path().join("unused.log");
    let out1 = Command::new(BIN).args(["status", "--http-url", url]).env(DIAG_LOG_ENV, &unused_log)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(out1.status.code(), Some(EXIT_CODE_ERROR));
    let stderr1 = String::from_utf8(out1.stderr).unwrap();
    assert!(out1.stdout.is_empty() && !unused_log.exists());
    assert!(stderr1.contains("example://audit.example/test") && !stderr1.contains("DemoPass") && !stderr1.contains("DemoVal"));

    // 2. Runtime error with broken stderr -> exit 3, single-line JSON on stdout + matching diag log.
    let diag_log = tmp.path().join("diag.log");
    let out3 = Command::new(BIN).args(["status", "--http-url", url]).env(DIAG_LOG_ENV, &diag_log)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
    assert_eq!(out3.status.code(), Some(EXIT_CODE_STDERR_FAILED));
    let stdout3 = String::from_utf8(out3.stdout).unwrap();
    let json3 = parse_json_line(&stdout3);
    assert_eq!(json3["error_code"], "cli_runtime_error");
    assert_eq!(json3["category"], "transport");
    let detail3 = json3["detail"].as_str().unwrap();
    assert!(detail3.len() <= MAX_DIAG_LEN && detail3.contains("example://audit.example/test"));
    assert!(!stdout3.contains("DemoPass") && !stdout3.contains("DemoVal") && !stdout3.contains("DemoFrag"));
    assert_eq!(fs::read_to_string(&diag_log).unwrap(), stdout3);

    // 3. Both stderr & stdout broken -> exit 3, 0 panic, diag log still written.
    let both_log = tmp.path().join("both_broken.log");
    let st_both = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &both_log)
        .stdin(Stdio::null()).stdout(broken_pipe()).stderr(broken_pipe()).status().unwrap();
    assert_eq!(st_both.code(), Some(EXIT_CODE_STDERR_FAILED));
    assert_eq!(parse_json_line(&fs::read_to_string(&both_log).unwrap())["error_code"], "cli_runtime_error");

    // 4. Clap usage error with broken stderr -> exit 2, single-line JSON cli_usage frame, redacted.
    let usage_log = tmp.path().join("usage.log");
    let out2 = Command::new(BIN).args(["status", "--unknown-flag", url]).env(DIAG_LOG_ENV, &usage_log)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
    assert_eq!(out2.status.code(), Some(EXIT_CODE_USAGE));
    let stdout2 = String::from_utf8(out2.stdout).unwrap();
    let json2 = parse_json_line(&stdout2);
    assert_eq!(json2["error_code"], "cli_usage_error");
    assert_eq!(json2["category"], "cli_usage");
    assert!(!stdout2.contains("DemoPass") && !stdout2.contains("DemoVal"));
    assert_eq!(fs::read_to_string(&usage_log).unwrap(), stdout2);

    // 5. Reject non-regular file (directory) as TZ_ADMIN_CLI_DIAG_LOG without panic.
    let dir_log = tmp.path().join("dir_not_file");
    fs::create_dir(&dir_log).unwrap();
    let out_dir = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"]).env(DIAG_LOG_ENV, &dir_log)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(broken_pipe()).output().unwrap();
    assert_eq!(out_dir.status.code(), Some(EXIT_CODE_STDERR_FAILED));
    assert!(dir_log.is_dir());

    // 6. Unix: verify 0600 creation, reject 0644 file, reject symlink target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        assert_eq!(fs::metadata(&diag_log).unwrap().permissions().mode() & 0o777, 0o600);
        let wide = tmp.path().join("wide.log");
        fs::write(&wide, "KEEP\n").unwrap();
        fs::set_permissions(&wide, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &wide).stdin(Stdio::null()).stdout(Stdio::null()).stderr(broken_pipe()).status().unwrap();
        assert_eq!(fs::read_to_string(&wide).unwrap(), "KEEP\n");

        let target = tmp.path().join("target.log");
        fs::write(&target, "SAFE\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = tmp.path().join("link.log");
        symlink(&target, &link).unwrap();
        let _ = Command::new(BIN).args(["status", "--tee", "--http-url", "http://127.0.0.1:1"])
            .env(DIAG_LOG_ENV, &link).stdin(Stdio::null()).stdout(Stdio::null()).stderr(broken_pipe()).status().unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "SAFE\n");
    }
}
