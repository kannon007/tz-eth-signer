use std::fs;
use std::io::{self, Read};

use zeroize::{Zeroize, Zeroizing};

/// Generates 32 cryptographically secure random bytes from the OS CSPRNG (`getrandom`).
pub fn random_bytes_32() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut out = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(out.as_mut()).map_err(|e| format!("OS CSPRNG (getrandom) failed: {e}"))?;
    Ok(out)
}

/// Loads a secret UTF-8 string strictly from an out-of-band source (`LR-07`):
/// - `env:<VAR_NAME>`: environment variable
/// - `file:<PATH>` or `@<PATH>`: file contents (trailing `\r`/`\n` trimmed)
/// - `-` or `stdin`: standard input (trailing `\r`/`\n` trimmed)
///
/// Raw secret strings passed directly on CLI `argv` are strictly rejected to prevent
/// leakage into `/proc/<pid>/cmdline`, `ps`, shell history, and audit logs.
pub fn load_secret_string(spec: &str, label: &str) -> Result<Zeroizing<String>, String> {
    let raw = if let Some(var) = spec.strip_prefix("env:") {
        if var.is_empty() {
            return Err(format!("{label}: empty env: variable name"));
        }
        std::env::var(var)
            .map_err(|_| format!("{label}: environment variable '{var}' is not set"))?
    } else if let Some(path) = spec
        .strip_prefix("file:")
        .or_else(|| spec.strip_prefix('@'))
    {
        if path.is_empty() {
            return Err(format!("{label}: empty file path"));
        }
        fs::read_to_string(path)
            .map_err(|e| format!("{label}: failed to read secret file '{path}': {e}"))?
    } else if spec == "-" || spec == "stdin" {
        let mut buf = Zeroizing::new(String::with_capacity(256));
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("{label}: failed to read secret from stdin: {e}"))?;
        let trimmed = buf.trim_end_matches(['\r', '\n']).to_string();
        return Ok(Zeroizing::new(trimmed));
    } else {
        return Err(format!(
            "{label}: raw secrets on CLI argv are forbidden; pass env:<VAR>, file:<PATH>, @<PATH>, or stdin"
        ));
    };

    let mut raw = Zeroizing::new(raw);
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
    raw.zeroize();
    Ok(Zeroizing::new(trimmed))
}

/// Loads a 32-byte hex-encoded secret (Ed25519 admin seed or BLS secret key) strictly from
/// `env:<VAR>`, `file:<PATH>`, `@<PATH>`, or `stdin`, returning a `Zeroizing<[u8; 32]>`.
pub fn load_secret_hex32(spec: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let text = load_secret_string(spec, label)?;
    parse_secret_hex32(text.trim(), label)
}

/// Parses a 32-byte hex string into `Zeroizing<[u8; 32]>`, zeroizing intermediate bytes.
pub fn parse_secret_hex32(hex_str: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let stripped = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    let bytes = Zeroizing::new(hex::decode(stripped).map_err(|_| {
        format!("{label}: invalid 32-byte hex (expected 64 hexadecimal characters)")
    })?);
    if bytes.len() != 32 {
        return Err(format!(
            "{label}: expected 32 bytes (64 hex chars), got {}",
            bytes.len()
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parses a fixed-length public hex value (`0x` optional).
pub fn parse_public_hex<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes = hex::decode(stripped).map_err(|e| format!("{label}: invalid hex: {e}"))?;
    if bytes.len() != N {
        return Err(format!(
            "{label}: expected {N} bytes ({} hex chars), got {}",
            N * 2,
            bytes.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parses a strict unsigned ASCII-digit `u8` (rejects leading `+`, whitespace, etc. — `CR1-08`).
pub fn parse_strict_u8(s: &str, label: &str) -> Result<u8, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u8>()
        .map_err(|_| format!("invalid {label} '{s}'"))
}

/// Parses a strict unsigned ASCII-digit `u32` (rejects leading `+`, whitespace, etc. — `CR1-08`).
pub fn parse_strict_u32(s: &str, label: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u32>()
        .map_err(|_| format!("invalid {label} '{s}'"))
}

/// Parses a strict unsigned ASCII-digit `u64` (rejects leading `+`, whitespace, etc. — `CR1-08`).
pub fn parse_strict_u64(s: &str, label: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} '{s}'"));
    }
    s.parse::<u64>()
        .map_err(|_| format!("invalid {label} '{s}'"))
}

/// Parses `<signer_index>:<secret_spec>` (e.g. `0:env:ADMIN0` or `2:file:/path/key.hex`).
pub fn parse_signer_spec(spec: &str) -> Result<(u8, Zeroizing<[u8; 32]>), String> {
    let (idx_str, secret_spec) = spec
        .split_once(':')
        .ok_or_else(|| "expected --signer <index>:<env:VAR|file:PATH|@PATH|stdin>".to_string())?;
    let idx = parse_strict_u8(idx_str, "signer index")?;
    if idx as usize >= tz_signer_wire::MAX_ADMIN_SIGNERS {
        return Err(format!(
            "signer index {idx} out of range (0..{})",
            tz_signer_wire::MAX_ADMIN_SIGNERS
        ));
    }
    let seed = load_secret_hex32(secret_spec, &format!("signer[{idx}]"))?;
    Ok((idx, seed))
}
