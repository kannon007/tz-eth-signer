//! Panic-free CLI diagnostics, fail-closed `url::Url` + secret redaction, and safe `TZ_ADMIN_CLI_DIAG_LOG`.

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
const RECOVERY_MARKERS: &[&str] = &[
    "F3(RevokedTombstone)", "--reexport-frozen", "v25-emergency-recover", "frozen", "handover",
];
const REDACTED_MARKERS: &[&str] = &[
    REDACTED_URL, "[REDACTED]", "[REDACTED_HEX]", "[REDACTED_BLOCK]", "[REDACTED_JSON]",
];

pub fn is_private_unix_mode(mode: u32) -> bool { (mode & 0o077) == 0 }

fn is_sensitive_key(k: &str) -> bool {
    let low = k.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|s| low.contains(s))
}

fn is_valid_rfc3986_path(path: &str) -> bool {
    path.is_empty()
        || (path.starts_with('/')
            && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~')))
}

/// Fail-closed URL sanitizer backed by `url::Url`: strips userinfo, matrix params, query, fragment.
pub fn sanitize_url_arg(raw: &str) -> String {
    if raw.is_empty() || raw == REDACTED_URL
        || raw.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | '`' | '<' | '>' | '{' | '}' | ','))
    {
        return REDACTED_URL.to_string();
    }
    let Ok(mut u) = Url::parse(raw) else { return REDACTED_URL.to_string() };
    if u.host_str().is_none_or(|h| h.is_empty() || h.contains([',', ';', '\'', '"']))
        || u.set_username("").is_err() || u.set_password(None).is_err()
    {
        return REDACTED_URL.to_string();
    }
    u.set_query(None); u.set_fragment(None);
    if let Some(i) = u.path().find(';') { let p = u.path()[..i].to_owned(); u.set_path(&p); }
    if !is_valid_rfc3986_path(u.path()) { return REDACTED_URL.to_string(); }
    u.to_string()
}

fn peel_trailing_punct(tok: &str) -> (&str, &str) {
    if REDACTED_MARKERS.contains(&tok) { return (tok, ""); }
    if tok.contains(['?', '#', ';', '@']) {
        return tok.strip_suffix(':').map_or((tok, ""), |s| (s, ":"));
    }
    let (b, mut end) = (tok.as_bytes(), tok.len());
    while end > 0 {
        let sl = &tok[..end];
        if REDACTED_MARKERS.contains(&sl) { break; }
        let strip = match b[end - 1] {
            b':' | b'.' | b',' => true,
            b')' => sl.bytes().filter(|&x| x == b')').count() > sl.bytes().filter(|&x| x == b'(').count(),
            b']' => sl.bytes().filter(|&x| x == b']').count() > sl.bytes().filter(|&x| x == b'[').count(),
            b'}' => sl.bytes().filter(|&x| x == b'}').count() > sl.bytes().filter(|&x| x == b'{').count(),
            _ => false,
        };
        if strip { end -= 1; } else { break; }
    }
    tok.split_at(end)
}

fn peel_matched_wrapper(s: &str) -> (&str, &str, &str) {
    if s.len() < 2 || REDACTED_MARKERS.contains(&s) { return ("", s, ""); }
    let b = s.as_bytes();
    let ok = matches!(
        (b[0], b[b.len() - 1]),
        (b'\'', b'\'') | (b'"', b'"') | (b'`', b'`') | (b'(', b')') | (b'[', b']') | (b'{', b'}') | (b'<', b'>')
    );
    if ok { (&s[..1], &s[1..s.len() - 1], &s[s.len() - 1..]) } else { ("", s, "") }
}

fn is_schemeless_sensitive_url(core: &str) -> bool {
    core.split_once('?').is_some_and(|(_, a)| !a.is_empty())
        || core.split_once('#').is_some_and(|(p, a)| !p.is_empty() && !a.is_empty() && p.contains(['/', '.', ':']))
        || core.rsplit_once('@').is_some_and(|(p, a)| !p.is_empty() && (p.contains(':') || a.contains(['.', '/', ':'])))
        || core.split_once(';').is_some_and(|(p, a)| !p.is_empty() && !a.is_empty() && p.contains(['/', '.']))
}

fn redact_urls_only(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), String::with_capacity(s.len()), 0);
    while i < b.len() {
        let (start, ws) = (i, b[i].is_ascii_whitespace());
        while i < b.len() && b[i].is_ascii_whitespace() == ws { i += 1; }
        let tok = &s[start..i];
        if ws { out.push_str(tok); continue; }
        let (body, trail) = peel_trailing_punct(tok);
        let (open, core, close) = peel_matched_wrapper(body);
        if REDACTED_MARKERS.contains(&core) || matches!(core, "http://" | "https://") {
            out.push_str(tok); continue;
        }
        let rep = if core.contains("://") { Some(sanitize_url_arg(core)) }
            else if is_schemeless_sensitive_url(core) { Some(REDACTED_URL.to_string()) }
            else { None };
        match rep {
            Some(san) => { out.push_str(open); out.push_str(&san); out.push_str(close); out.push_str(trail); }
            None => out.push_str(tok),
        }
    }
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

fn redact_secrets(s: &str, min_hex: usize) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), String::with_capacity(s.len()), 0);
    let skip_ws = |mut k: usize| { while k < b.len() && matches!(b[k], b' ' | b'\t') { k += 1; } k };
    let is_scheme = |k: usize| [6usize, 5].into_iter().find(|&n| {
        b.get(k..k + n).is_some_and(|p| p.eq_ignore_ascii_case(b"bearer") || p.eq_ignore_ascii_case(b"basic"))
            && b.get(k + n).is_some_and(|c| matches!(c, b' ' | b'\t'))
    });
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
            if let Some(n) = is_scheme(i) {
                let v = skip_ws(i + n);
                out.push_str(&s[i..v]);
                i = emit_redacted_val(s, v, &mut out);
                continue;
            }
            let h0 = if b.get(i..i + 2).is_some_and(|p| p.eq_ignore_ascii_case(b"0x")) { i + 2 } else { i };
            let mut h1 = h0;
            while h1 < b.len() && b[h1].is_ascii_hexdigit() { h1 += 1; }
            if h1 - h0 >= min_hex { out.push_str("[REDACTED_HEX]"); i = h1; continue; }
            if b[i].is_ascii_alphabetic() || matches!(b[i], b'-' | b'_') {
                let mut k = i;
                while k < b.len() && (b[k].is_ascii_alphanumeric() || matches!(b[k], b'_' | b'-' | b'.')) { k += 1; }
                let eq = b.get(k) == Some(&b'=');
                let col = !s[i..k].starts_with("--") && b.get(k) == Some(&b':') && b.get(k..k + 3) != Some(b"://");
                if (eq || col) && is_sensitive_key(&s[i..k]) {
                    let v = if col { skip_ws(k + 1) } else { k + 1 };
                    if v < b.len() && !matches!(b[v], b'\n' | b'\r') {
                        out.push_str(&s[i..v]);
                        i = if col && is_scheme(v).is_some() { v } else { emit_redacted_val(s, v, &mut out) };
                        continue;
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_framed_blocks(mut rest: &str) -> String {
    let mut out = String::with_capacity(rest.len());
    while let Some(bi) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..bi]);
        out.push_str("[REDACTED_BLOCK]");
        let after = &rest[bi + 11..];
        if let Some(ei) = after.find("-----END ").and_then(|e| after[e + 9..].find("-----").map(|c| e + 9 + c + 5)) {
            rest = &after[ei..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_json_objects(s: &str) -> String {
    let (mut out, mut depth, mut in_str, mut esc) = (String::with_capacity(s.len()), 0usize, false, false);
    for ch in s.chars() {
        if depth == 0 {
            if ch == '{' { depth = 1; in_str = false; esc = false; out.push_str("[REDACTED_JSON]"); } else { out.push(ch); }
        } else if in_str {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_str = false; }
        } else if ch == '"' { in_str = true; }
        else if ch == '{' { depth = depth.saturating_add(1); }
        else if ch == '}' { depth = depth.saturating_sub(1); }
    }
    out
}

fn take_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes { return s; }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    &s[..end]
}

/// Redacts URLs (`userinfo`, `query`, `fragment`, malformed, schemeless) and sensitive credentials/hex in text.
pub fn redact_urls_in_text(input: &str) -> String { redact_secrets(&redact_urls_only(input), 64) }

/// Produces a single-line, redacted diagnostic detail (`<= 256 B`, UTF-8 safe) preserving recovery markers.
pub fn sanitize_low_sensitivity_diag(raw: &str) -> String {
    let scrubbed = redact_secrets(&redact_urls_only(&strip_json_objects(&strip_framed_blocks(raw))), 32);
    let (mut clean, mut prev_sp) = (String::with_capacity(scrubbed.len()), true);
    for ch in scrubbed.chars() {
        if ch.is_control() || ch.is_whitespace() { if !prev_sp { clean.push(' '); prev_sp = true; } }
        else { clean.push(ch); prev_sp = false; }
    }
    clean.truncate(clean.trim_end().len());
    if clean.is_empty() { return "command failed".to_string(); }
    if clean.len() <= MAX_DIAG_LEN { return clean; }
    let present: Vec<&str> = RECOVERY_MARKERS.iter().copied().filter(|m| clean.contains(m)).collect();
    let (mut suffix, mut budget) = (String::new(), MAX_DIAG_LEN - 3);
    for _ in 0..=RECOVERY_MARKERS.len() {
        let prefix = take_utf8_bytes(&clean, budget);
        let missing: Vec<&str> = present.iter().copied().filter(|m| !prefix.contains(m)).collect();
        let next = if missing.is_empty() { String::new() } else { format!(" [markers: {}]", missing.join(", ")) };
        if next == suffix { return format!("{}...{suffix}", prefix.trim_end()); }
        suffix = next;
        budget = MAX_DIAG_LEN.saturating_sub(3 + suffix.len());
    }
    format!("{}...{suffix}", take_utf8_bytes(&clean, budget).trim_end())
}

/// Formats a single-line JSON fallback diagnostic frame (`error_code`, `category`, `detail`).
pub fn format_structured_diag_line(err_msg: &str, is_usage_error: bool) -> String {
    let (error_code, category) = if is_usage_error { ("cli_usage_error", "cli_usage") }
        else if err_msg.contains("F3(RevokedTombstone)") || err_msg.contains("v25-emergency-recover") { ("handover_freeze_persist_failed", "recovery_required") }
        else if err_msg.contains("unsupported URL") || err_msg.contains("HTTP ") || err_msg.contains("TLS") { ("cli_runtime_error", "transport") }
        else if err_msg.contains("failed to write") || err_msg.contains("not writable") || err_msg.contains("output directory") || err_msg.contains("fsync ") { ("cli_runtime_error", "io") }
        else { ("cli_runtime_error", "runtime") };
    format!("{}\n", serde_json::json!({ "error_code": error_code, "category": category, "detail": sanitize_low_sensitivity_diag(err_msg) }))
}

fn append_diag_log(path: &Path, line: &str) {
    if matches!(fs::symlink_metadata(path), Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file())
        || matches!(fs::symlink_metadata(path), Err(e) if e.kind() != io::ErrorKind::NotFound) { return; }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))] const O_NOFOLLOW: i32 = 0o100_000;
        #[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))] const O_NOFOLLOW: i32 = 0o400_000;
        #[cfg(target_os = "macos")] const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))] const O_NOFOLLOW: i32 = 0;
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
        { use std::os::unix::fs::MetadataExt; if fs::metadata("/proc/self").ok().map(|p| p.uid()) != Some(meta.uid()) { return; } }
    }
    let _ = f.write_all(line.as_bytes()).and_then(|()| f.flush());
}

pub fn write_stderr_line_checked(line: &str) -> Result<(), String> {
    let mut stderr = io::stderr().lock();
    stderr.write_all(line.as_bytes()).and_then(|()| stderr.write_all(b"\n")).and_then(|()| stderr.flush())
        .map_err(|e| format!("failed to write warning to stderr: {e}"))
}
pub fn write_stderr_line_best_effort(line: &str) { let _ = write_stderr_line_checked(line); }

fn report_to_streams<E: Write, O: Write>(
    err_msg: &str, code: i32, is_usage: bool, stderr: &mut E, stdout: &mut O, diag_log_path: Option<&Path>,
) -> i32 {
    let full = if is_usage { format!("{}\n", redact_urls_in_text(err_msg)) } else { format!("error: {}\n", redact_urls_in_text(err_msg)) };
    if stderr.write_all(full.as_bytes()).and_then(|()| stderr.flush()).is_ok() { return code; }
    let line = format_structured_diag_line(err_msg, is_usage);
    let _ = stdout.write_all(line.as_bytes()).and_then(|()| stdout.flush());
    if let Some(p) = diag_log_path.filter(|p| !p.as_os_str().is_empty()) { append_diag_log(p, &line); }
    if is_usage { code } else { EXIT_CODE_STDERR_FAILED }
}
pub fn report_error_to_streams<E: Write, O: Write>(m: &str, c: i32, e: &mut E, o: &mut O, p: Option<&Path>) -> i32 { report_to_streams(m, c, false, e, o, p) }
pub fn report_usage_error_to_streams<E: Write, O: Write>(m: &str, c: i32, e: &mut E, o: &mut O, p: Option<&Path>) -> i32 { report_to_streams(m, c, true, e, o, p) }
fn report_and_exit(err_msg: &str, code: i32, is_usage: bool) -> ! {
    let log = std::env::var_os(DIAG_LOG_ENV).map(std::path::PathBuf::from);
    let (mut err, mut out) = (io::stderr().lock(), io::stdout().lock());
    std::process::exit(report_to_streams(err_msg, code, is_usage, &mut err, &mut out, log.as_deref()));
}
pub fn report_error_and_exit(err_msg: &str, normal_exit_code: i32) -> ! { report_and_exit(err_msg, normal_exit_code, false) }
pub fn report_usage_error_and_exit(err_msg: &str, usage_exit_code: i32) -> ! { report_and_exit(err_msg, usage_exit_code, true) }
