//! Secure file and stdin secret loading helpers for `tz-admin-cli`.
//!
//! All secret material is loaded exclusively from files (with strict Unix `0o077` permission
//! checks) or stdin into `Zeroizing` buffers so secrets never appear in process argv (`ps` /
//! `/proc/<pid>/cmdline`) and are scrubbed from heap memory on drop.

use std::fs;
use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

/// Validates Unix mode bits for a secret file, refusing any group or other access (`mode & 0o077 != 0`).
pub fn validate_secret_file_mode(mode: u32, path_display: &str, label: &str) -> Result<(), String> {
    if (mode & 0o077) != 0 {
        return Err(format!(
            "{label}: secret file '{path_display}' has unsafe permissions 0o{:03o} (group/other access forbidden; set mode 0600)",
            mode & 0o777
        ));
    }
    Ok(())
}

/// Checks that `path` exists and, on Unix, enforces fail-closed owner-only permissions (`mode & 0o077 == 0`).
pub fn check_secret_file_permissions(path: &Path, label: &str) -> Result<(), String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("{label}: stat '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        validate_secret_file_mode(meta.permissions().mode(), &path.display().to_string(), label)?;
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
    Ok(())
}

/// Reads a UTF-8 secret from `path` into `Zeroizing<String>`, enforcing Unix `0o077` permissions
/// and trimming trailing `\r`/`\n` in-place.
pub fn read_secret_file(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    check_secret_file_permissions(path, label)?;
    let mut raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("{label}: read '{}': {e}", path.display()))?,
    );
    trim_trailing_newlines_in_place(&mut raw);
    Ok(raw)
}

/// Reads raw secret bytes from `path` into `Zeroizing<Vec<u8>>`, enforcing Unix `0o077` permissions.
pub fn read_secret_file_bytes(path: &Path, label: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    check_secret_file_permissions(path, label)?;
    let raw = fs::read(path).map_err(|e| format!("{label}: read '{}': {e}", path.display()))?;
    Ok(Zeroizing::new(raw))
}

/// Reads a UTF-8 secret from any `Read` source into `Zeroizing<String>`, trimming trailing `\r`/`\n`.
pub fn read_secret_from_reader<R: Read>(mut reader: R, label: &str) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(String::new());
    reader
        .read_to_string(&mut raw)
        .map_err(|e| format!("{label}: stdin: {e}"))?;
    trim_trailing_newlines_in_place(&mut raw);
    Ok(raw)
}

/// Reads a UTF-8 secret from standard input into `Zeroizing<String>`.
pub fn read_secret_stdin(label: &str) -> Result<Zeroizing<String>, String> {
    read_secret_from_reader(std::io::stdin(), label)
}

/// Decodes a 32-byte hex secret (optional `0x`/`0X` prefix) directly into `Zeroizing<[u8; 32]>`.
pub fn decode_secret_hex32(raw: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.len() != 64 {
        return Err(format!(
            "{label}: expected 32-byte hex (64 chars), got {}",
            stripped.len()
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(stripped, out.as_mut())
        .map_err(|e| format!("{label}: invalid hex: {e}"))?;
    Ok(out)
}

/// Reads a 32-byte hex secret from `path` (with Unix permission enforcement) into `Zeroizing<[u8; 32]>`.
pub fn read_secret_hex32_file(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let text = read_secret_file(path, label)?;
    decode_secret_hex32(&text, label)
}

/// Reads a 32-byte hex secret from stdin into `Zeroizing<[u8; 32]>`.
pub fn read_secret_hex32_stdin(label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let text = read_secret_stdin(label)?;
    decode_secret_hex32(&text, label)
}

/// Loads an optional 32-byte hex secret from either `--<label>-file` or `--<label>-stdin`.
pub fn load_optional_secret_hex32(
    file: Option<&Path>,
    stdin: bool,
    label: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    if file.is_some() && stdin {
        return Err(format!(
            "{label}: specify at most one of --{label}-file or --{label}-stdin"
        ));
    }
    if let Some(p) = file {
        read_secret_hex32_file(p, label).map(Some)
    } else if stdin {
        read_secret_hex32_stdin(label).map(Some)
    } else {
        Ok(None)
    }
}

/// Loads an optional UTF-8 secret string from either `--<label>-file` or `--<label>-stdin`.
pub fn load_optional_secret_string(
    file: Option<&Path>,
    stdin: bool,
    label: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    if file.is_some() && stdin {
        return Err(format!(
            "{label}: specify at most one of --{label}-file or --{label}-stdin"
        ));
    }
    if let Some(p) = file {
        read_secret_file(p, label).map(Some)
    } else if stdin {
        read_secret_stdin(label).map(Some)
    } else {
        Ok(None)
    }
}

fn trim_trailing_newlines_in_place(buf: &mut String) {
    while buf.ends_with(['\r', '\n']) {
        buf.pop();
    }
}
