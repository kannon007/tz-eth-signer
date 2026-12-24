//! Round 7 Wave 1 (`P2-1` final closure) real OS process-level and unit regression tests
//! for `tz-admin-cli`:
//! - Single canonical idempotent `<redacted-url>` placeholder (ZERO duplicate `<redacted>`).
//! - RFC 3986 apostrophe (`'`), schemeless URLs, digit-leading schemes (`1http://`, `99://`),
//!   and malformed authority/path inputs verified with 3-channel EXACT `assert_eq!` assertions
//!   across `stderr` (Channel 1), `stdout` fallback (Channel 2), and `TZ_ADMIN_CLI_DIAG_LOG`
//!   (Channel 3).
//! - `clap` usage-error 3-channel EXACT `assert_eq!` verification (proving `redact_urls_in_text`
//!   catches apostrophe/schemeless/digit-scheme URLs without `client.rs` running first).
//! - Strict mathematical idempotence (`f(f(s)) == f(s)`) across `sanitize_url_arg`,
//!   `redact_urls_in_text`, and `sanitize_low_sensitivity_diag`.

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
