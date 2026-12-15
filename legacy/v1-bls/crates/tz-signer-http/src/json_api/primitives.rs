use serde_json::Value;
use tz_signer_wire::{Bytes32, Bytes48, ForkName};

#[derive(Debug, Clone)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parses a hex string (with or without `0x`/`0X` prefix) into an exact fixed-size byte array.
pub fn parse_hex_fixed<const N: usize>(s: &str, field: &str) -> Result<[u8; N], ParseError> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if stripped.len() != N * 2 {
        return Err(ParseError(format!(
            "invalid hex length for {field}: expected {} bytes ({} hex chars), got {} chars",
            N,
            N * 2,
            stripped.len()
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(stripped, &mut out)
        .map_err(|e| ParseError(format!("invalid hex for {field}: {e}")))?;
    Ok(out)
}

/// Parses a `0x`-prefixed (or unprefixed) variable-length hex byte string.
pub fn parse_hex_bytes(s: &str, field: &str) -> Result<Vec<u8>, ParseError> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    if stripped.len() & 1 != 0 {
        return Err(ParseError(format!("odd-length hex string for {field}")));
    }
    hex::decode(stripped).map_err(|e| ParseError(format!("invalid hex for {field}: {e}")))
}

/// Parses a BLS public key path parameter (`0x`/`0X`-prefixed or raw 96 hex chars).
pub fn parse_pubkey_identifier(identifier: &str) -> Result<Bytes48, ParseError> {
    parse_hex_fixed::<48>(identifier, "identifier")
}

/// Parses a JSON string or integer into `u64` (spec uses string `"123"`, deprecated BLOCK example has integer `8`).
/// CR2-06: Strictly requires ASCII digits only for string inputs (rejects `"+123"` / whitespace).
pub fn parse_u64_val(v: &Value, field: &str) -> Result<u64, ParseError> {
    match v {
        Value::String(s) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError(format!(
                    "invalid uint64 string for {field}: expected ASCII digits only"
                )));
            }
            s.parse::<u64>()
                .map_err(|e| ParseError(format!("invalid uint64 string for {field}: {e}")))
        }
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| ParseError(format!("invalid uint64 number for {field}"))),
        _ => Err(ParseError(format!("expected string or uint64 for {field}"))),
    }
}

/// Parses a decimal UInt256 string (or integer) into 32-byte little-endian representation.
pub fn parse_u256_decimal_le(v: &Value, field: &str) -> Result<Bytes32, ParseError> {
    let s = match v {
        Value::String(s) => s.as_str(),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                let mut out = [0u8; 32];
                out[..8].copy_from_slice(&u.to_le_bytes());
                return Ok(out);
            }
            return Err(ParseError(format!("invalid uint256 number for {field}")));
        }
        _ => {
            return Err(ParseError(format!(
                "expected uint256 decimal string for {field}"
            )))
        }
    };
    if s.is_empty() {
        return Err(ParseError(format!("empty uint256 string for {field}")));
    }
    let mut limbs = [0u64; 4]; // little-endian limbs
    for ch in s.bytes() {
        if !ch.is_ascii_digit() {
            return Err(ParseError(format!(
                "non-digit character in uint256 for {field}"
            )));
        }
        let digit = (ch - b'0') as u128;
        let mut carry = digit;
        for limb in &mut limbs {
            let acc = (*limb as u128) * 10 + carry;
            *limb = acc as u64;
            carry = acc >> 64;
        }
        if carry != 0 {
            return Err(ParseError(format!("uint256 overflow for {field}")));
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    Ok(out)
}

pub(crate) fn parse_fork_name(s: &str) -> Result<ForkName, ParseError> {
    match s.to_ascii_uppercase().as_str() {
        "PHASE0" => Ok(ForkName::Phase0),
        "ALTAIR" => Ok(ForkName::Altair),
        "BELLATRIX" => Ok(ForkName::Bellatrix),
        "CAPELLA" => Ok(ForkName::Capella),
        "DENEB" => Ok(ForkName::Deneb),
        "ELECTRA" => Ok(ForkName::Electra),
        "FULU" => Ok(ForkName::Fulu),
        "GLOAS" => Ok(ForkName::Gloas),
        other => Err(ParseError(format!("unsupported fork version: {other}"))),
    }
}

pub(crate) fn req_obj<'a>(
    v: &'a Value,
    field: &str,
) -> Result<&'a serde_json::Map<String, Value>, ParseError> {
    v.as_object()
        .ok_or_else(|| ParseError(format!("expected JSON object for {field}")))
}

pub(crate) fn req_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    primary: &str,
    alias: Option<&str>,
) -> Result<&'a Value, ParseError> {
    if let Some(v) = obj.get(primary) {
        return Ok(v);
    }
    if let Some(a) = alias {
        if let Some(v) = obj.get(a) {
            return Ok(v);
        }
    }
    Err(ParseError(format!("missing required field '{primary}'")))
}

pub(crate) fn req_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    primary: &str,
    alias: Option<&str>,
) -> Result<&'a str, ParseError> {
    req_field(obj, primary, alias)?
        .as_str()
        .ok_or_else(|| ParseError(format!("field '{primary}' must be a string")))
}

pub(crate) fn req_bool(
    obj: &serde_json::Map<String, Value>,
    primary: &str,
) -> Result<bool, ParseError> {
    req_field(obj, primary, None)?
        .as_bool()
        .ok_or_else(|| ParseError(format!("field '{primary}' must be a boolean")))
}

pub(crate) fn req_array<'a>(
    obj: &'a serde_json::Map<String, Value>,
    primary: &str,
    alias: Option<&str>,
) -> Result<&'a Vec<Value>, ParseError> {
    req_field(obj, primary, alias)?
        .as_array()
        .ok_or_else(|| ParseError(format!("field '{primary}' must be an array")))
}

/// Formats raw bytes as lowercase `0x`-prefixed hex.
pub fn encode_hex_prefixed(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + bytes.len() * 2);
    s.push_str("0x");
    s.push_str(&hex::encode(bytes));
    s
}

fn parse_accept_qualities(header: &str) -> (f32, f32, f32) {
    let mut json_q: f32 = -1.0;
    let mut plain_q: f32 = -1.0;
    let mut any_q: f32 = -1.0;

    for part in header.split(',') {
        let mut segments = part.trim().split(';');
        let media = match segments.next() {
            Some(m) => m.trim().to_ascii_lowercase(),
            None => continue,
        };
        let mut q: f32 = 1.0;
        for param in segments {
            let p = param.trim();
            if let Some(val) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                // CR2-06: Reject non-finite (`NaN`, `inf`) or out-of-range `q` values (treat as 0.0).
                q = match val.trim().parse::<f32>() {
                    Ok(parsed) if parsed.is_finite() && (0.0..=1.0).contains(&parsed) => parsed,
                    _ => 0.0,
                };
            }
        }
        match media.as_str() {
            "application/json" => json_q = json_q.max(q),
            "text/plain" => plain_q = plain_q.max(q),
            "*/*" => any_q = any_q.max(q),
            "text/*" => plain_q = plain_q.max(q * 0.99),
            _ => {}
        }
    }
    (json_q, plain_q, any_q)
}

/// Accept header negotiation for `POST /api/v1/eth2/sign/{identifier}`.
/// Returns `true` when `text/plain` is strictly preferred over `application/json`,
/// otherwise `false` (`application/json` default per Web3Signer / remote-signing-api v1.4.0).
pub fn prefers_text_plain(accept_header: Option<&str>) -> bool {
    let Some(header) = accept_header else {
        return false;
    };
    let (json_q, plain_q, any_q) = parse_accept_qualities(header);

    if plain_q <= 0.0 {
        return false;
    }
    let effective_json = if json_q >= 0.0 {
        json_q
    } else if any_q >= 0.0 {
        // RFC 9110: specific `text/plain` beats wildcard `*/*` at equal quality.
        any_q * 0.999
    } else {
        -1.0
    };
    plain_q > effective_json
}

/// Accept header negotiation for `/upcheck` (RT-04).
/// ConsenSys Web3Signer defaults to `text/plain; charset=utf-8` body `"OK"`.
/// Returns `true` ONLY when the client explicitly asks for `application/json` with
/// quality strictly higher than `text/plain` (wildcards `*/*` keep `text/plain` default).
pub fn prefers_explicit_json(accept_header: Option<&str>) -> bool {
    let Some(header) = accept_header else {
        return false;
    };
    let (json_q, plain_q, _) = parse_accept_qualities(header);
    json_q > 0.0 && json_q > plain_q
}
