//! URL credential/query/fragment redaction and low-sensitivity diagnostic detail sanitization.

pub const MAX_DIAG_LEN: usize = 256;
pub const REDACTED_URL: &str = "<redacted-url>";

const RECOVERY_MARKERS: &[&str] = &[
    "F3(RevokedTombstone)",
    "v25-emergency-recover",
    "frozen",
    "handover",
];

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_valid_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..].iter().all(|&b| is_scheme_char(b))
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_valid_host_port(hp: &str) -> bool {
    if hp.is_empty() {
        return false;
    }
    if let Some(after_open) = hp.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else { return false };
        if ipv6.is_empty()
            || !ipv6.contains(':')
            || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    let (host, port_opt) = match hp.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hp, None),
    };
    if host.is_empty()
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || !host.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    port_opt.is_none_or(is_valid_port)
}

fn is_valid_path(path: &str) -> bool {
    path.is_empty()
        || (path.starts_with('/')
            && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~')))
}

/// Sanitizes a single user-supplied URL argument fail-closed into either `scheme://host[:port]/path`
/// (stripping userinfo, matrix params, query, and fragment) or the canonical idempotent
/// [`REDACTED_URL`] (`<redacted-url>`) placeholder whenever malformed, schemeless, digit-scheme,
/// apostrophe-bearing, or containing whitespace/control characters.
pub fn sanitize_url_arg(raw: &str) -> String {
    if raw == REDACTED_URL
        || raw.is_empty()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return REDACTED_URL.to_string();
    }
    let Some((scheme, rest)) = raw.split_once("://") else { return REDACTED_URL.to_string() };
    if !is_valid_scheme(scheme) {
        return REDACTED_URL.to_string();
    }
    let before_qf = rest.find(['?', '#']).map_or(rest, |i| &rest[..i]);
    let (authority, raw_path) = before_qf.find('/').map_or((before_qf, ""), |i| before_qf.split_at(i));
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if !is_valid_host_port(host_port) {
        return REDACTED_URL.to_string();
    }
    let path = raw_path.find(';').map_or(raw_path, |i| &raw_path[..i]);
    if !is_valid_path(path) {
        return REDACTED_URL.to_string();
    }
    format!("{scheme}://{host_port}{path}")
}

fn unbalanced_closer(slice: &str, open: u8, close: u8) -> bool {
    slice.bytes().filter(|&b| b == close).count() > slice.bytes().filter(|&b| b == open).count()
}

fn peel_trailing_punct(tok: &str) -> (&str, &str) {
    if tok == REDACTED_URL {
        return (tok, "");
    }
    if tok.contains(['?', '#', ';', '@']) {
        return tok.strip_suffix(':').map_or((tok, ""), |s| (s, ":"));
    }
    let bytes = tok.as_bytes();
    let mut end = bytes.len();
    while end > 0 {
        let slice = &tok[..end];
        if slice == REDACTED_URL || slice == "<redacted>" {
            break;
        }
        let strip = match bytes[end - 1] {
            b':' | b'.' | b',' => true,
            b')' => unbalanced_closer(slice, b'(', b')'),
            b'}' => unbalanced_closer(slice, b'{', b'}'),
            b']' => unbalanced_closer(slice, b'[', b']'),
            _ => false,
        };
        if strip { end -= 1; } else { break; }
    }
    tok.split_at(end)
}

fn peel_matched_wrapper(s: &str) -> (&str, &str, &str) {
    if s.len() < 2 || s == REDACTED_URL || s == "<redacted>" {
        return ("", s, "");
    }
    let b = s.as_bytes();
    let matched = matches!(
        (b[0], b[b.len() - 1]),
        (b'\'', b'\'') | (b'"', b'"') | (b'`', b'`') | (b'(', b')') | (b'[', b']') | (b'<', b'>')
    );
    if matched { (&s[..1], &s[1..s.len() - 1], &s[s.len() - 1..]) } else { ("", s, "") }
}

fn is_schemeless_sensitive_url(core: &str) -> bool {
    if core.split_once('?').is_some_and(|(_, after)| !after.is_empty()) {
        return true;
    }
    if core
        .split_once('#')
        .is_some_and(|(pre, post)| !pre.is_empty() && !post.is_empty() && pre.contains(['/', '.', ':']))
    {
        return true;
    }
    if core
        .rsplit_once('@')
        .is_some_and(|(pre, post)| !pre.is_empty() && (pre.contains(':') || post.contains(['.', '/', ':'])))
    {
        return true;
    }
    core.split_once(';')
        .is_some_and(|(pre, post)| !pre.is_empty() && !post.is_empty() && pre.contains(['/', '.']))
}

fn sanitize_token(tok: &str) -> String {
    let (body, trail) = peel_trailing_punct(tok);
    let (open, core, close) = peel_matched_wrapper(body);
    if core == REDACTED_URL || matches!(core, "http://" | "https://") {
        return tok.to_string();
    }
    let replaced = if core.contains("://") {
        Some(sanitize_url_arg(core))
    } else if is_schemeless_sensitive_url(core) {
        Some(REDACTED_URL.to_string())
    } else {
        None
    };
    match replaced {
        Some(sanitized) if open == "<" && close == ">" && sanitized == REDACTED_URL => {
            format!("{sanitized}{trail}")
        }
        Some(sanitized) => format!("{open}{sanitized}{close}{trail}"),
        None => tok.to_string(),
    }
}

/// Redacts embedded credentials (`userinfo@`), query strings (`?...`), matrix params (`;...`),
/// and fragments (`#...`) from every URL-like token in `input` (including apostrophe-bearing,
/// digit-scheme, malformed, and schemeless URLs), preserving only valid `scheme://host[:port]/path`
/// or the canonical idempotent [`REDACTED_URL`] (`<redacted-url>`) placeholder.
pub fn redact_urls_in_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        let is_ws = bytes[i].is_ascii_whitespace();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() == is_ws {
            i += 1;
        }
        if is_ws {
            out.push_str(&input[start..i]);
        } else {
            out.push_str(&sanitize_token(&input[start..i]));
        }
    }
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
    let no_hex = strip_long_hex(&no_json);
    let no_urls = redact_urls_in_text(&no_hex);
    let clean = collapse_single_line(&no_urls);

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
