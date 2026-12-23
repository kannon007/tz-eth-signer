//! URL credential/query/fragment redaction and low-sensitivity diagnostic detail sanitization.

pub const MAX_DIAG_LEN: usize = 256;

const RECOVERY_MARKERS: &[&str] = &[
    "F3(RevokedTombstone)",
    "v25-emergency-recover",
    "frozen",
    "handover",
];

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_url_stop_char(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(ch, '\'' | '"' | '`' | '<' | '>')
}

fn is_valid_host_port(hp: &str) -> bool {
    if hp.is_empty() {
        return false;
    }
    if let Some(after_open) = hp.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6.is_empty()
            || !ipv6.contains(':')
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        if rest.is_empty() {
            return true;
        }
        let Some(port) = rest.strip_prefix(':') else {
            return false;
        };
        return !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok();
    }
    let (host, port_opt) = match hp.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hp, None),
    };
    if host.is_empty()
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || !host.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    if let Some(port) = port_opt {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
    }
    true
}

fn is_valid_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~'))
}

fn sanitize_single_url(scheme: &str, rest: &str) -> String {
    let redacted = format!("{scheme}://<redacted>");
    let before_qf = match rest.find(['?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    let (authority, raw_path) = match before_qf.find('/') {
        Some(idx) => (&before_qf[..idx], &before_qf[idx..]),
        None => (before_qf, ""),
    };
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if !is_valid_host_port(host_port) {
        return redacted;
    }
    let path = match raw_path.find(';') {
        Some(idx) => &raw_path[..idx],
        None => raw_path,
    };
    if !is_valid_path(path) {
        return redacted;
    }
    format!("{scheme}://{host_port}{path}")
}

/// Redacts embedded credentials (`userinfo@`), query strings (`?...`), matrix params (`;...`),
/// and fragments (`#...`) from every RFC 3986 `scheme://...` URL token in `input`, preserving
/// only `scheme://host[:port]/path` (or `scheme://<redacted>` fail-closed when malformed).
pub fn redact_urls_in_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel_sep) = input[cursor..].find("://") {
        let sep_idx = cursor + rel_sep;
        let mut scheme_start = sep_idx;
        while scheme_start > cursor && is_scheme_char(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        while scheme_start < sep_idx && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }
        if scheme_start == sep_idx {
            out.push_str(&input[cursor..sep_idx + 3]);
            cursor = sep_idx + 3;
            continue;
        }

        out.push_str(&input[cursor..scheme_start]);

        let mut end = sep_idx + 3;
        for (off, ch) in input[sep_idx + 3..].char_indices() {
            if is_url_stop_char(ch) {
                end = sep_idx + 3 + off;
                break;
            }
            end = sep_idx + 3 + off + ch.len_utf8();
        }

        let raw_token = &input[sep_idx + 3..end];
        let has_sensitive_delim = raw_token.contains(['?', '#', ';', '@']);
        let mut trailing_start = end;
        if has_sensitive_delim {
            if trailing_start > sep_idx + 3
                && bytes[trailing_start - 1] == b':'
                && input[end..].starts_with(' ')
            {
                trailing_start -= 1;
            }
        } else {
            while trailing_start > sep_idx + 3 {
                let last = bytes[trailing_start - 1];
                let slice = &input[sep_idx + 3..trailing_start];
                let strip = matches!(last, b':' | b'.' | b')' | b'}')
                    || (last == b']'
                        && slice.bytes().filter(|&b| b == b']').count()
                            > slice.bytes().filter(|&b| b == b'[').count());
                if strip {
                    trailing_start -= 1;
                } else {
                    break;
                }
            }
        }
        let scheme = &input[scheme_start..sep_idx];
        let rest = &input[sep_idx + 3..trailing_start];
        out.push_str(&sanitize_single_url(scheme, rest));
        out.push_str(&input[trailing_start..end]);
        cursor = end;
    }

    out.push_str(&input[cursor..]);
    out
}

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

fn take_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Produces a concise, single-line (`<= 256` UTF-8 bytes), low-sensitivity diagnostic detail body.
///
/// Strips framed payloads, raw `{...}` JSON objects, URL userinfo/query/fragment, and hex runs of
/// `>= 32` chars while preserving key recovery markers (`F3(RevokedTombstone)`,
/// `v25-emergency-recover`, `frozen`, `handover`) whenever present.
pub fn sanitize_low_sensitivity_diag(raw: &str) -> String {
    let no_blocks = strip_framed_blocks(raw);
    let no_json = strip_json_objects(&no_blocks);
    let no_urls = redact_urls_in_text(&no_json);
    let no_hex = strip_long_hex(&no_urls);
    let clean = collapse_single_line(&no_hex);

    if clean.len() <= MAX_DIAG_LEN {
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
        let prefix = take_utf8_bytes(&clean, prefix_budget);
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
        prefix_budget = MAX_DIAG_LEN.saturating_sub(3 + suffix.len());
    }

    let prefix = take_utf8_bytes(&clean, prefix_budget).trim_end();
    format!("{prefix}...{suffix}")
}
