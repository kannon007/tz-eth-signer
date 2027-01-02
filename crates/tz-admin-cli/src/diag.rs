//! Panic-free CLI diagnostics, `url::Url` + secret redaction, and safe `TZ_ADMIN_CLI_DIAG_LOG`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use url::Url;

pub const EXIT_CODE_ERROR: i32 = 1;
pub const EXIT_CODE_USAGE: i32 = 2;
pub const EXIT_CODE_STDERR_FAILED: i32 = 3;
pub const DIAG_LOG_ENV: &str = "TZ_ADMIN_CLI_DIAG_LOG";
pub const MAX_DIAG_LEN: usize = 256;
pub const REDACTED_URL: &str = "[REDACTED_URL]";

const SENSITIVE_KEYS: &[&str] = &[
    "token", "secret", "password", "passwd", "pwd", "key", "auth",
    "bearer", "cookie", "seed", "mnemonic", "private", "credential",
];

pub fn is_private_unix_mode(mode: u32) -> bool { (mode & 0o077) == 0 }

fn is_sensitive_key(k: &str) -> bool {
    let low = k.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|s| low.contains(s))
}

/// Fail-closed URL sanitizer backed by `url::Url`: strips userinfo, matrix params, query, fragment.
pub fn sanitize_url_arg(raw: &str) -> String {
    if raw.is_empty() || raw == REDACTED_URL || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return REDACTED_URL.to_string();
    }
    let Ok(mut u) = Url::parse(raw) else { return REDACTED_URL.to_string() };
    if u.host_str().is_none_or(|h| h.is_empty() || h.contains([',', ';', '\'', '"']))
        || u.set_username("").is_err() || u.set_password(None).is_err()
    {
        return REDACTED_URL.to_string();
    }
    u.set_query(None);
    u.set_fragment(None);
    if let Some(i) = u.path().find(';') { let p = u.path()[..i].to_owned(); u.set_path(&p); }
    u.to_string()
}

fn redact_urls_only(s: &str) -> String {
    let (b, mut out, mut pos) = (s.as_bytes(), String::with_capacity(s.len()), 0);
    while let Some(rel) = s[pos..].find("://") {
        let (sep, mut start) = (pos + rel, pos + rel);
        while start > pos && (b[start - 1].is_ascii_alphanumeric() || matches!(b[start - 1], b'+' | b'-' | b'.')) { start -= 1; }
        let closer = start.checked_sub(1).and_then(|k| match b[k] { b'"' | b'\'' | b'`' => Some(b[k]), b'(' => Some(b')'), b'<' => Some(b'>'), _ => None });
        let mut end = sep + 3;
        while end < b.len() && !b[end].is_ascii_whitespace() && !matches!(b[end], b'"' | b'`' | b'<' | b'>' | b'{' | b'}') && closer != Some(b[end]) { end += 1; }
        while end > sep + 3 && match b[end - 1] {
            b':' => true,
            b'.' | b',' => !s[start..end].contains(['?', '#', '@']),
            b')' => s[start..end].bytes().filter(|&x| x == b')').count() > s[start..end].bytes().filter(|&x| x == b'(').count(),
            b']' => s[start..end].bytes().filter(|&x| x == b']').count() > s[start..end].bytes().filter(|&x| x == b'[').count(),
            _ => false,
        } { end -= 1; }
        out.push_str(&s[pos..start]);
        let tok = &s[start..end];
        if matches!(tok, "http://" | "https://") { out.push_str(tok); } else { out.push_str(&sanitize_url_arg(tok)); }
        pos = end;
    }
    out.push_str(&s[pos..]);
    out
}

fn emit_redacted_val(s: &str, v: usize, out: &mut String) -> usize {
    let b = s.as_bytes();
    if s[v..].starts_with("[REDACTED]") { out.push_str("[REDACTED]"); return v + 10; }
    if b.get(v).is_some_and(|c| matches!(c, b'"' | b'\'')) {
        let (q, mut j, mut esc) = (b[v], v + 1, false);
        while j < b.len() {
            if esc { esc = false; } else if b[j] == b'\\' { esc = true; } else if b[j] == q { j += 1; break; }
            j += 1;
        }
        out.push(q as char); out.push_str("[REDACTED]"); out.push(q as char);
        return j;
    }
    let mut j = v;
    while j < b.len() && !b[j].is_ascii_whitespace() && !matches!(b[j], b',' | b';' | b'&' | b')' | b']' | b'}' | b'"' | b'\'') { j += 1; }
    out.push_str("[REDACTED]");
    j
}

fn redact_secrets(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), String::with_capacity(s.len()), 0);
    let skip_ws = |mut k: usize| { while k < b.len() && matches!(b[k], b' ' | b'\t') { k += 1; } k };
    while i < b.len() {
        if b[i] == b'"' {
            if let Some(q) = s[i + 1..].find('"').map(|r| i + 1 + r) {
                let c = skip_ws(q + 1);
                if b.get(c) == Some(&b':') && !s[i + 1..q].contains('\n') && is_sensitive_key(&s[i + 1..q]) {
                    let v = skip_ws(c + 1);
                    out.push_str(&s[i..v]);
                    i = emit_redacted_val(s, v, &mut out);
                    continue;
                }
            }
        }
        if i == 0 || !b[i - 1].is_ascii_alphanumeric() {
            if let Some(n) = [6usize, 5].into_iter().find(|&n| {
                b.get(i..i + n).is_some_and(|p| p.eq_ignore_ascii_case(b"bearer") || p.eq_ignore_ascii_case(b"basic"))
                    && b.get(i + n).is_some_and(|c| matches!(c, b' ' | b'\t'))
            }) {
                let v = skip_ws(i + n);
                out.push_str(&s[i..v]);
                i = emit_redacted_val(s, v, &mut out);
                continue;
            }
            let h0 = if b.get(i..i + 2).is_some_and(|p| p.eq_ignore_ascii_case(b"0x")) { i + 2 } else { i };
            let mut h1 = h0;
            while h1 < b.len() && b[h1].is_ascii_hexdigit() { h1 += 1; }
            if h1 - h0 >= 64 { out.push_str("[REDACTED_HEX]"); i = h1; continue; }
            if b[i].is_ascii_alphabetic() || matches!(b[i], b'-' | b'_') {
                let mut k = i;
                while k < b.len() && (b[k].is_ascii_alphanumeric() || matches!(b[k], b'_' | b'-' | b'.')) { k += 1; }
                let eq = b.get(k) == Some(&b'=');
                let col = !s[i..k].starts_with("--") && b.get(k) == Some(&b':') && b.get(k + 1).is_some_and(|c| matches!(c, b' ' | b'\t'));
                if (eq || col) && is_sensitive_key(&s[i..k]) {
                    let v = if col { skip_ws(k + 1) } else { k + 1 };
                    out.push_str(&s[i..v]);
                    if col && (b.get(v..v + 7).is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
                        || b.get(v..v + 6).is_some_and(|p| p.eq_ignore_ascii_case(b"basic "))) { i = v; continue; }
                    i = emit_redacted_val(s, v, &mut out);
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Redacts URLs (`userinfo`, `query`, `fragment`, malformed) and sensitive credentials/hex in text.
pub fn redact_urls_in_text(input: &str) -> String { redact_secrets(&redact_urls_only(input)) }

/// Produces a single-line, redacted diagnostic detail truncated on UTF-8 char boundary (`<= 256 B`).
pub fn sanitize_low_sensitivity_diag(raw: &str) -> String {
    let mut out = String::with_capacity(MAX_DIAG_LEN);
    let mut prev_sp = true;
    for ch in redact_urls_in_text(raw).chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_sp { out.push(' '); prev_sp = true; }
        } else { out.push(ch); prev_sp = false; }
    }
    out.truncate(out.trim_end().len());
    if out.is_empty() { return "command failed".to_string(); }
    if out.len() > MAX_DIAG_LEN {
        let mut end = MAX_DIAG_LEN - 3;
        while end > 0 && !out.is_char_boundary(end) { end -= 1; }
        out.truncate(end);
        out.push_str("...");
    }
    out
}

/// Formats a single-line JSON fallback diagnostic frame (`error_code`, `category`, `detail`).
pub fn format_structured_diag_line(err_msg: &str, is_usage_error: bool) -> String {
    let (error_code, category) = if is_usage_error { ("cli_usage_error", "cli_usage") }
        else if err_msg.contains("F3(RevokedTombstone)") || err_msg.contains("v25-emergency-recover") { ("handover_freeze_persist_failed", "recovery_required") }
        else if err_msg.contains("unsupported URL") || err_msg.contains("HTTP ") || err_msg.contains("TLS") { ("cli_runtime_error", "transport") }
        else { ("cli_runtime_error", "runtime") };
    format!("{}\n", serde_json::json!({ "error_code": error_code, "category": category, "detail": sanitize_low_sensitivity_diag(err_msg) }))
}

fn append_diag_log(path: &Path, line: &str) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => return,
        Err(e) if e.kind() != io::ErrorKind::NotFound => return,
        _ => {}
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100_000;
        #[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
        const O_NOFOLLOW: i32 = 0o400_000;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const O_NOFOLLOW: i32 = 0;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    let Ok(mut f) = opts.open(path) else { return };
    let Ok(meta) = f.metadata() else { return };
    if !meta.file_type().is_file() { return; }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !is_private_unix_mode(meta.permissions().mode()) { return; }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata("/proc/self").ok().map(|p| p.uid()) != Some(meta.uid()) { return; }
        }
    }
    let _ = f.write_all(line.as_bytes()).and_then(|()| f.flush());
}

pub fn write_stderr_line_checked(line: &str) -> Result<(), String> {
    let mut stderr = io::stderr().lock();
    stderr.write_all(line.as_bytes()).and_then(|()| stderr.write_all(b"\n")).and_then(|()| stderr.flush())
        .map_err(|e| format!("failed to write warning to stderr: {e}"))
}

pub fn write_stderr_line_best_effort(line: &str) { let _ = write_stderr_line_checked(line); }

fn emit_fallback<O: Write>(err_msg: &str, is_usage: bool, stdout: &mut O, log: Option<&Path>) {
    let line = format_structured_diag_line(err_msg, is_usage);
    let _ = stdout.write_all(line.as_bytes()).and_then(|()| stdout.flush());
    if let Some(p) = log.filter(|p| !p.as_os_str().is_empty()) { append_diag_log(p, &line); }
}

pub fn report_error_to_streams<E: Write, O: Write>(
    err_msg: &str, normal_exit_code: i32, stderr: &mut E, stdout: &mut O, diag_log_path: Option<&Path>,
) -> i32 {
    let full = format!("error: {}\n", redact_urls_in_text(err_msg));
    if stderr.write_all(full.as_bytes()).and_then(|()| stderr.flush()).is_ok() { return normal_exit_code; }
    emit_fallback(err_msg, false, stdout, diag_log_path);
    EXIT_CODE_STDERR_FAILED
}

pub fn report_usage_error_to_streams<E: Write, O: Write>(
    err_msg: &str, usage_exit_code: i32, stderr: &mut E, stdout: &mut O, diag_log_path: Option<&Path>,
) -> i32 {
    let full = format!("{}\n", redact_urls_in_text(err_msg));
    if stderr.write_all(full.as_bytes()).and_then(|()| stderr.flush()).is_err() {
        emit_fallback(err_msg, true, stdout, diag_log_path);
    }
    usage_exit_code
}

fn report_and_exit(err_msg: &str, code: i32, is_usage: bool) -> ! {
    let log = std::env::var_os(DIAG_LOG_ENV).map(std::path::PathBuf::from);
    let (mut err, mut out) = (io::stderr().lock(), io::stdout().lock());
    let exit = if is_usage {
        report_usage_error_to_streams(err_msg, code, &mut err, &mut out, log.as_deref())
    } else {
        report_error_to_streams(err_msg, code, &mut err, &mut out, log.as_deref())
    };
    std::process::exit(exit);
}

pub fn report_error_and_exit(err_msg: &str, normal_exit_code: i32) -> ! { report_and_exit(err_msg, normal_exit_code, false) }

pub fn report_usage_error_and_exit(err_msg: &str, usage_exit_code: i32) -> ! { report_and_exit(err_msg, usage_exit_code, true) }
