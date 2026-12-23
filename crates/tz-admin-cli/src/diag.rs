//! Panic-free CLI error reporting and low-sensitivity fallback diagnostics (`P1-2B`).
//!
//! When `stderr` `write_all` or `flush` fails (e.g., broken/closed pipe), emits a single-line
//! sanitized diagnostic summary (stripping framed payloads, JSON objects, and `>= 32`-char hex
//! runs while preserving critical recovery markers) to `stdout` and optionally to the private
//! file configured via `TZ_ADMIN_CLI_DIAG_LOG`, then exits deterministically with code `3`.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

pub const EXIT_CODE_ERROR: i32 = 1;
pub const EXIT_CODE_STDERR_FAILED: i32 = 3;
pub const DIAG_LOG_ENV: &str = "TZ_ADMIN_CLI_DIAG_LOG";
pub const DIAG_STDOUT_PREFIX: &str = "tz-admin-cli diag (stderr unavailable): ";
pub const MAX_DIAG_LEN: usize = 256;

const RECOVERY_MARKERS: &[&str] = &[
    "F3(RevokedTombstone)",
    "v25-emergency-recover",
    "frozen",
    "handover",
];

fn strip_framed_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin_idx]);
        out.push_str("[redacted-block]");
        let after_begin = &rest[begin_idx + "-----BEGIN ".len()..];
        if let Some(end_rel) = after_begin.find("-----END ") {
            let after_end_kw = &after_begin[end_rel + "-----END ".len()..];
            if let Some(close_rel) = after_end_kw.find("-----") {
                rest = &after_end_kw[close_rel + "-----".len()..];
                continue;
            }
        }
        // Unterminated framed block: drop the remainder to avoid leaking partial payload.
        return out;
    }
    out.push_str(rest);
    out
}

fn strip_json_objects(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escape = false;

    for ch in input.chars() {
        if depth == 0 {
            if ch == '{' {
                depth = 1;
                in_str = false;
                escape = false;
                out.push_str("[redacted-json]");
            } else {
                out.push(ch);
            }
            continue;
        }
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else {
            match ch {
                '"' => in_str = true,
                '{' => depth = depth.saturating_add(1),
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    out
}

fn strip_long_hex(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 2 <= bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - (i + 2) >= 32 {
                out.push_str("[redacted-hex]");
                i = j;
                continue;
            }
        }
        if bytes[i].is_ascii_hexdigit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - i >= 32 {
                out.push_str("[redacted-hex]");
                i = j;
                continue;
            }
            out.push_str(&input[i..j]);
            i = j;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn collapse_single_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    if out.is_empty() {
        "command failed".to_string()
    } else {
        out
    }
}

fn take_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

/// Produces a concise, single-line (`<= 256` chars), low-sensitivity diagnostic summary.
///
/// Strips framed payloads (`-----BEGIN ...-----`..`-----END ...-----`), raw JSON objects
/// (`{...}`), and hex strings of `>= 32` hex characters while preserving key recovery markers
/// (`F3(RevokedTombstone)`, `v25-emergency-recover`, `frozen`, `handover`) whenever present.
pub fn sanitize_low_sensitivity_diag(raw: &str) -> String {
    let no_blocks = strip_framed_blocks(raw);
    let no_json = strip_json_objects(&no_blocks);
    let no_hex = strip_long_hex(&no_json);
    let clean = collapse_single_line(&no_hex);

    if clean.chars().count() <= MAX_DIAG_LEN {
        return clean;
    }

    let present_markers: Vec<&str> = RECOVERY_MARKERS
        .iter()
        .copied()
        .filter(|m| clean.contains(m))
        .collect();

    let mut suffix = String::new();
    let mut prefix_budget = MAX_DIAG_LEN.saturating_sub(3);
    for _ in 0..=RECOVERY_MARKERS.len() {
        let prefix = take_chars(&clean, prefix_budget);
        let missing: Vec<&str> = present_markers
            .iter()
            .copied()
            .filter(|m| !prefix.contains(m))
            .collect();
        let next_suffix = if missing.is_empty() {
            String::new()
        } else {
            format!(" [markers: {}]", missing.join(", "))
        };
        if next_suffix == suffix {
            let trimmed_prefix = prefix.trim_end();
            return format!("{trimmed_prefix}...{suffix}");
        }
        suffix = next_suffix;
        prefix_budget = MAX_DIAG_LEN.saturating_sub(3 + suffix.chars().count());
    }

    let prefix = take_chars(&clean, prefix_budget).trim_end();
    format!("{prefix}...{suffix}")
}

fn append_diag_log(path: &Path, line: &str) {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut file) = opts.open(path) {
        let _ = file.write_all(line.as_bytes()).and_then(|()| file.flush());
    }
}

/// Writes `error: <err_msg>\n` to `stderr` and flushes it.
///
/// If both succeed, returns `normal_exit_code`. If either `write_all` or `flush` fails, emits a
/// low-sensitivity diagnostic line to `stdout` (ignoring broken pipe) and optionally to
/// `diag_log_path` (`0600` on Unix, ignoring I/O errors), and returns `EXIT_CODE_STDERR_FAILED` (`3`).
pub fn report_error_to_streams<E: Write, O: Write>(
    err_msg: &str,
    normal_exit_code: i32,
    stderr: &mut E,
    stdout: &mut O,
    diag_log_path: Option<&Path>,
) -> i32 {
    let full = format!("error: {err_msg}\n");
    if stderr
        .write_all(full.as_bytes())
        .and_then(|()| stderr.flush())
        .is_ok()
    {
        return normal_exit_code;
    }

    let sanitized = sanitize_low_sensitivity_diag(err_msg);
    let diag_line = format!("{DIAG_STDOUT_PREFIX}{sanitized}\n");
    let _ = stdout
        .write_all(diag_line.as_bytes())
        .and_then(|()| stdout.flush());
    if let Some(path) = diag_log_path {
        if !path.as_os_str().is_empty() {
            append_diag_log(path, &diag_line);
        }
    }
    EXIT_CODE_STDERR_FAILED
}

/// Panic-free process-level error reporter using real `stderr`, `stdout`, and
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
