//! Panic-free CLI error reporting and low-sensitivity structured fallback diagnostics
//! (`P1-2B` / `P2-1` / `P2-2` / `P2-3`).
//!
//! When `stderr` `write_all` or `flush` fails (e.g., broken/closed pipe), emits a single-line
//! structured diagnostic (`tz-admin-cli diag: error_code=<code> category=<cat> detail=<256B>`)
//! to `stdout` and optionally to the private file configured via `TZ_ADMIN_CLI_DIAG_LOG`
//! (rejecting symlinks, non-regular files, group/other-accessible Unix modes, and foreign UIDs),
//! then exits deterministically (`3` for runtime errors, standard `2` for clap usage errors).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub use crate::diag_redact::{
    redact_urls_in_text, sanitize_low_sensitivity_diag, sanitize_url_arg, MAX_DIAG_LEN,
    REDACTED_URL,
};

pub const EXIT_CODE_ERROR: i32 = 1;
pub const EXIT_CODE_USAGE: i32 = 2;
pub const EXIT_CODE_STDERR_FAILED: i32 = 3;
pub const DIAG_LOG_ENV: &str = "TZ_ADMIN_CLI_DIAG_LOG";
pub const DIAG_STDOUT_PREFIX: &str = "tz-admin-cli diag: ";

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const O_NOFOLLOW: i32 = 0;

/// Returns `true` iff Unix mode bits grant zero group or other permissions (`(mode & 0o077) == 0`).
pub fn is_private_unix_mode(mode: u32) -> bool {
    (mode & 0o077) == 0
}

fn classify_runtime_diag(raw: &str) -> (&'static str, &'static str) {
    if raw.contains("F3(RevokedTombstone)") || raw.contains("v25-emergency-recover") {
        return ("handover_freeze_persist_failed", "recovery_required");
    }
    if raw.contains("unsupported URL")
        || raw.contains("HTTP ")
        || raw.contains("GET ")
        || raw.contains("TLS")
        || raw.contains("--ca-cert")
        || raw.contains("--client-cert")
        || raw.contains("--client-key")
    {
        return ("cli_runtime_error", "transport");
    }
    if raw.contains("failed to write")
        || raw.contains("not writable")
        || raw.contains("output directory")
        || raw.contains("output path")
        || raw.contains("output parent")
        || raw.contains("mkdir ")
        || raw.contains("rename ")
        || raw.contains("fsync ")
    {
        return ("cli_runtime_error", "io");
    }
    if raw.contains("requires --")
        || raw.contains("specify ")
        || raw.contains("invalid ")
        || raw.contains("refusing ")
        || raw.contains("outside valid")
        || raw.contains("mismatch")
        || raw.contains("unknown ")
    {
        return ("cli_runtime_error", "validation");
    }
    ("cli_runtime_error", "runtime")
}

/// Formats the fixed low-sensitivity single-line fallback diagnostic record.
///
/// `clap` parse/usage errors (`is_usage_error == true`) bypass runtime keyword classification and
/// always emit `error_code=cli_usage_error category=cli_usage`.
pub fn format_structured_diag_line(err_msg: &str, is_usage_error: bool) -> String {
    let (error_code, category) = if is_usage_error {
        ("cli_usage_error", "cli_usage")
    } else {
        classify_runtime_diag(err_msg)
    };
    let detail = sanitize_low_sensitivity_diag(err_msg);
    format!("{DIAG_STDOUT_PREFIX}error_code={error_code} category={category} detail={detail}\n")
}

fn append_diag_log(path: &Path, line: &str) {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return,
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(O_NOFOLLOW);
    }

    let Ok(mut file) = opts.open(path) else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    if !meta.file_type().is_file() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !is_private_unix_mode(meta.permissions().mode()) {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let proc_uid = fs::metadata("/proc/self").ok().map(|p| p.uid());
            if proc_uid != Some(meta.uid()) {
                return;
            }
        }
    }
    let _ = file.write_all(line.as_bytes()).and_then(|()| file.flush());
}

/// Panic-free checked single-line write to `stderr` (`write_all` + `flush`).
/// Returns `Err` on broken pipe / I/O error instead of panicking or silently continuing.
pub fn write_stderr_line_checked(line: &str) -> Result<(), String> {
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(line.as_bytes())
        .and_then(|()| stderr.write_all(b"\n"))
        .and_then(|()| stderr.flush())
        .map_err(|e| format!("failed to write warning to stderr: {e}"))
}

/// Best-effort, panic-free single-line write to `stderr` (`write_all` + `flush`).
/// Silently ignores broken-pipe / I/O errors so non-fatal operator warnings never panic.
pub fn write_stderr_line_best_effort(line: &str) {
    let _ = write_stderr_line_checked(line);
}

fn emit_fallback_diag<O: Write>(
    err_msg: &str,
    is_usage_error: bool,
    stdout: &mut O,
    diag_log_path: Option<&Path>,
) {
    let diag_line = format_structured_diag_line(err_msg, is_usage_error);
    let _ = stdout
        .write_all(diag_line.as_bytes())
        .and_then(|()| stdout.flush());
    if let Some(path) = diag_log_path {
        if !path.as_os_str().is_empty() {
            append_diag_log(path, &diag_line);
        }
    }
}

/// Writes `error: <redacted_err_msg>\n` to `stderr` and flushes it.
///
/// If both succeed, returns `normal_exit_code`. If either `write_all` or `flush` fails, emits a
/// fixed low-sensitivity structured diagnostic line to `stdout` (ignoring broken pipe) and
/// optionally to `diag_log_path` (`0600` non-symlink owned file on Unix), returning exit code `3`.
pub fn report_error_to_streams<E: Write, O: Write>(
    err_msg: &str,
    normal_exit_code: i32,
    stderr: &mut E,
    stdout: &mut O,
    diag_log_path: Option<&Path>,
) -> i32 {
    let safe_err = redact_urls_in_text(err_msg);
    let full = format!("error: {safe_err}\n");
    if stderr
        .write_all(full.as_bytes())
        .and_then(|()| stderr.flush())
        .is_ok()
    {
        return normal_exit_code;
    }
    emit_fallback_diag(err_msg, false, stdout, diag_log_path);
    EXIT_CODE_STDERR_FAILED
}

/// Panic-free reporter for `clap` usage/parse errors: redacts URLs, writes to `stderr` (falling
/// back to structured diag on broken `stderr`), and ALWAYS preserves `usage_exit_code` (typically `2`).
pub fn report_usage_error_to_streams<E: Write, O: Write>(
    err_msg: &str,
    usage_exit_code: i32,
    stderr: &mut E,
    stdout: &mut O,
    diag_log_path: Option<&Path>,
) -> i32 {
    let safe_err = redact_urls_in_text(err_msg);
    let full = format!("{safe_err}\n");
    if stderr
        .write_all(full.as_bytes())
        .and_then(|()| stderr.flush())
        .is_err()
    {
        emit_fallback_diag(err_msg, true, stdout, diag_log_path);
    }
    usage_exit_code
}

/// Panic-free process-level runtime error reporter using real `stderr`, `stdout`, and
/// `TZ_ADMIN_CLI_DIAG_LOG`. Never panics even if all output pipes are closed.
pub fn report_error_and_exit(err_msg: &str, normal_exit_code: i32) -> ! {
    let diag_path = std::env::var_os(DIAG_LOG_ENV).map(std::path::PathBuf::from);
    let mut stderr = io::stderr().lock();
    let mut stdout = io::stdout().lock();
    let code = report_error_to_streams(
        err_msg,
        normal_exit_code,
        &mut stderr,
        &mut stdout,
        diag_path.as_deref(),
    );
    std::process::exit(code);
}

/// Panic-free process-level `clap` usage error reporter preserving standard exit code (`2`).
pub fn report_usage_error_and_exit(err_msg: &str, usage_exit_code: i32) -> ! {
    let diag_path = std::env::var_os(DIAG_LOG_ENV).map(std::path::PathBuf::from);
    let mut stderr = io::stderr().lock();
    let mut stdout = io::stdout().lock();
    let code = report_usage_error_to_streams(
        err_msg,
        usage_exit_code,
        &mut stderr,
        &mut stdout,
        diag_path.as_deref(),
    );
    std::process::exit(code);
}
