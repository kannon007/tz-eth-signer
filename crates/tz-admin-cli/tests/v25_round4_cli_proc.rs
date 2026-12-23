//! Round 4 Wave 1 (`P1-2B`) real OS process-level integration tests for `tz-admin-cli`
//! panic-free error reporting and independent low-sensitivity diagnostic channel.
//!
//! Spawns the real compiled `tz-admin-cli` binary with a real OS broken `stderr` pipe
//! (`std::io::pipe()` with closed read end) on both Windows and Linux, asserting:
//! - Zero Rust panics (`code != 101`, no `panicked at`).
//! - Deterministic exit code `3` (`EXIT_CODE_STDERR_FAILED`) on broken `stderr`.
//! - Sanitized single-line diagnostic emitted to `stdout` AND `TZ_ADMIN_CLI_DIAG_LOG` (`0600` Unix).
//! - Intact `stderr` still exits `1` with empty `stdout` and no `TZ_ADMIN_CLI_DIAG_LOG` created.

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
