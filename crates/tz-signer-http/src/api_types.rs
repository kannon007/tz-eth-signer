//! Strongly typed `serde` + `serde_json` DTOs for Web3Signer v1.4.0 BLS endpoints
//! (all 18 Phase0..Gloas types) and V4 Post-Quantum (`leanXMSS`, VRF, EIP-8483 PoP) endpoints.

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use tz_signer_wire::{
    Bytes32, Bytes48, ForkInfo, PqDutyPayload, Root, SigningPayload, TaError,
};

use crate::bls_dto::{
    parse_bls_envelope, parse_pq_envelope, ForkInfoDto,
};

#[derive(Debug, Clone)]
pub struct ApiParseError(pub String);

impl std::fmt::Display for ApiParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ApiParseError {}

/// Parses `0x`-prefixed (or unprefixed) hex into exact `[u8; N]`.
pub fn parse_hex_fixed<const N: usize>(s: &str, field: &str) -> Result<[u8; N], ApiParseError> {
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if stripped.len() != N * 2 {
        return Err(ApiParseError(format!(
            "{field}: expected {N} bytes ({} hex chars), got {}",
            N * 2,
            stripped.len()
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(stripped, &mut out)
        .map_err(|e| ApiParseError(format!("{field}: invalid hex: {e}")))?;
    Ok(out)
}

/// Parses `0x`-prefixed (or unprefixed) variable-length hex into `Vec<u8>`.
pub fn parse_hex_vec(s: &str, field: &str) -> Result<Vec<u8>, ApiParseError> {
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    if stripped.len() & 1 != 0 {
        return Err(ApiParseError(format!("{field}: odd hex length")));
    }
    hex::decode(stripped).map_err(|e| ApiParseError(format!("{field}: invalid hex: {e}")))
}

pub fn encode_hex_0x(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    out.push_str(&hex::encode(bytes));
    out
}

pub fn parse_bls_pubkey(id: &str) -> Result<Bytes48, ApiParseError> {
    parse_hex_fixed::<48>(id, "bls_pubkey")
}

pub fn parse_xmss_pubkey(id: &str) -> Result<Bytes32, ApiParseError> {
    parse_hex_fixed::<32>(id, "xmss_pubkey")
}

/// Decoded Web3Signer v1.4.0 BLS signing request.
pub struct ParsedBlsSignRequest {
    pub payload: SigningPayload,
    pub expected_signing_root: Option<Root>,
}

/// Parses `POST /api/v1/eth2/sign/{pubkey}` JSON body into a canonical `SigningPayload`.
pub fn parse_bls_sign_request(body: &[u8]) -> Result<ParsedBlsSignRequest, ApiParseError> {
    parse_bls_envelope(body)
}

/// Decoded PQ `leanXMSS` signing request (`POST /api/v1/pq/sign/{pubkey}`).
pub struct ParsedPqSignRequest {
    pub duty: PqDutyPayload,
    pub expected_signing_root: Option<Root>,
}

/// Parses `POST /api/v1/pq/sign/{pubkey}` JSON body into a canonical `PqDutyPayload`.
pub fn parse_pq_sign_request(body: &[u8]) -> Result<ParsedPqSignRequest, ApiParseError> {
    parse_pq_envelope(body)
}

/// Request DTO for `POST /api/v1/pq/vrf/{pubkey}`.
#[derive(Debug, Deserialize)]
pub struct PqVrfRequestDto {
    pub fork_info: ForkInfoDto,
    #[serde(with = "eth_serde::u64_val")]
    pub slot: u64,
}

impl PqVrfRequestDto {
    pub fn into_parts(self) -> (ForkInfo, u64) {
        (self.fork_info.into(), self.slot)
    }
}

/// Request DTO for `POST /api/v1/pq/pop`: carries a hex-encoded canonical M-of-N signed
/// `TZV4` `AdminCommandEnvelope` frame executing `AdminAction::SignEip8483Pop`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PqPopRequestDto {
    pub admin_envelope_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BlsSignResponseDto {
    pub signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PqSignResponseDto {
    pub signature: String,
    pub leaf_index: u32,
    pub signing_root: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PqVrfResponseDto {
    pub slot: String,
    pub secret: String,
    pub output: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PqPopResponseDto {
    pub slot_id: u16,
    pub pop_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bls_signature: Option<String>,
    pub xmss_leaf_index: u32,
    pub xmss_signature: String,
    pub calldata: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PqPublicKeyEntryDto {
    pub slot_id: u16,
    pub scheme_id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bls_pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xmss_pubkey: Option<String>,
    pub xmss_root_finalized: bool,
    pub vrf_chunks: Vec<VrfChunkSummaryDto>,
    pub dpa_locked: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VrfChunkSummaryDto {
    pub chunk_idx: u64,
    pub vrf_root: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBodyDto {
    pub error: String,
}

/// Maps Secure World `TaError` to canonical Web3Signer / HTTP status codes.
pub const fn ta_error_http_status(err: TaError) -> u16 {
    match err {
        TaError::UnknownValidator => 404,
        TaError::SlashingViolation | TaError::LeafReuseViolation | TaError::VrfReplayViolation => 412,
        TaError::PolicyViolation | TaError::LeaseViolation | TaError::BurstRateExceeded
        | TaError::ValidatorDisabled | TaError::ValidatorLockedDpa
        | TaError::ValidatorHandoverLocked | TaError::UnauthorizedAdmin => 403,
        TaError::InvalidFrame | TaError::InvalidWitness
        | TaError::InvalidScheme | TaError::InvalidAdminNonce | TaError::BatchLimitExceeded => 400,
        TaError::ValidatorPendingRoot | TaError::NotInitialized => 503,
        TaError::AlreadyInitialized | TaError::CursorMismatch => 409,
        TaError::InvalidSignature | TaError::StorageError | TaError::CryptoError
        | TaError::CapacityExceeded => 500,
    }
}

/// Encodes EIP-8483 registration calldata (`registerPQValidator(bytes32,uint32,bytes,bytes)`).
pub fn encode_eip8483_calldata(pop_digest: &Root, bls_sig: Option<&[u8]>, xmss_leaf_index: u32, xmss_sig: &[u8]) -> Vec<u8> {
    let selector = &keccak256::hash(b"registerPQValidator(bytes32,uint32,bytes,bytes)")[..4];
    let bls = bls_sig.unwrap_or(&[]);
    let (bls_pad, xmss_pad) = (bls.len().div_ceil(32) * 32, xmss_sig.len().div_ceil(32) * 32);
    let mut out = Vec::with_capacity(4 + 192 + bls_pad + xmss_pad);
    let push_u64 = |buf: &mut Vec<u8>, v: u64| {
        let mut w = [0u8; 32];
        w[24..32].copy_from_slice(&v.to_be_bytes());
        buf.extend_from_slice(&w);
    };
    out.extend_from_slice(selector);
    out.extend_from_slice(pop_digest);
    push_u64(&mut out, u64::from(xmss_leaf_index));
    push_u64(&mut out, 128);
    push_u64(&mut out, 128 + 32 + bls_pad as u64);
    push_u64(&mut out, bls.len() as u64);
    out.extend_from_slice(bls);
    out.resize(out.len() + (bls_pad - bls.len()), 0);
    push_u64(&mut out, xmss_sig.len() as u64);
    out.extend_from_slice(xmss_sig);
    out.resize(out.len() + (xmss_pad - xmss_sig.len()), 0);
    out
}

// ---------------------------------------------------------------------------
// Accept Header Content Negotiation (RFC 9110 / Web3Signer v1.4.0)
// ---------------------------------------------------------------------------

fn accept_qualities(header: &str) -> (f32, f32, f32) {
    let (mut json_q, mut plain_q, mut any_q) = (-1.0f32, -1.0f32, -1.0f32);
    for part in header.split(',') {
        let mut segs = part.trim().split(';');
        let Some(media) = segs.next().map(|m| m.trim().to_ascii_lowercase()) else {
            continue;
        };
        let mut q = 1.0f32;
        for p in segs {
            if let Some(v) = p.trim().strip_prefix("q=").or_else(|| p.trim().strip_prefix("Q=")) {
                q = match v.trim().parse::<f32>() {
                    Ok(x) if x.is_finite() && (0.0..=1.0).contains(&x) => x,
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

pub fn prefers_text_plain(accept: Option<&str>) -> bool {
    let Some(h) = accept else {
        return false;
    };
    let (json_q, plain_q, any_q) = accept_qualities(h);
    if plain_q <= 0.0 {
        return false;
    }
    let eff_json = if json_q >= 0.0 {
        json_q
    } else if any_q >= 0.0 {
        any_q * 0.999
    } else {
        -1.0
    };
    plain_q > eff_json
}

pub fn prefers_explicit_json(accept: Option<&str>) -> bool {
    let Some(h) = accept else {
        return false;
    };
    let (json_q, plain_q, _) = accept_qualities(h);
    json_q > 0.0 && json_q > plain_q
}

// ---------------------------------------------------------------------------
// Reusable Ethereum JSON Serde Helpers (0x hex, string/int u64, decimal u256)
// ---------------------------------------------------------------------------

pub(crate) mod eth_serde {
    use super::*;

    pub mod hex_fixed {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
            d: D,
        ) -> Result<[u8; N], D::Error> {
            let s = String::deserialize(d)?;
            parse_hex_fixed::<N>(&s, "hex").map_err(de::Error::custom)
        }
    }

    pub mod opt_hex_fixed {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
            d: D,
        ) -> Result<Option<[u8; N]>, D::Error> {
            let opt = Option::<String>::deserialize(d)?;
            match opt {
                None => Ok(None),
                Some(s) => Ok(Some(parse_hex_fixed::<N>(&s, "hex").map_err(de::Error::custom)?)),
            }
        }
    }

    pub mod hex_vec {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            let s = String::deserialize(d)?;
            parse_hex_vec(&s, "hex").map_err(de::Error::custom)
        }
    }

    pub mod vec_hex_vec {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
            let items = Vec::<String>::deserialize(d)?;
            items
                .iter()
                .map(|s| parse_hex_vec(s, "hex[]").map_err(de::Error::custom))
                .collect()
        }
    }

    pub mod vec_hex_fixed {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
            d: D,
        ) -> Result<Vec<[u8; N]>, D::Error> {
            let items = Vec::<String>::deserialize(d)?;
            items
                .iter()
                .map(|s| parse_hex_fixed::<N>(s, "hex[]").map_err(de::Error::custom))
                .collect()
        }
    }

    pub mod array_hex_fixed {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>, const M: usize, const N: usize>(
            d: D,
        ) -> Result<[[u8; N]; M], D::Error> {
            struct ArrVisitor<const M: usize, const N: usize>;
            impl<'de, const M: usize, const N: usize> Visitor<'de> for ArrVisitor<M, N> {
                type Value = [[u8; N]; M];
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "array of {M} hex strings")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = [[0u8; N]; M];
                    for (i, slot) in out.iter_mut().enumerate() {
                        let s: String = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                        *slot = parse_hex_fixed::<N>(&s, "proof").map_err(de::Error::custom)?;
                    }
                    if seq.next_element::<de::IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom(format!("expected exactly {M} elements")));
                    }
                    Ok(out)
                }
            }
            d.deserialize_seq(ArrVisitor::<M, N>)
        }
    }

    pub mod u64_val {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
            struct U64V;
            impl<'de> Visitor<'de> for U64V {
                type Value = u64;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("u64 integer or ASCII decimal string")
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
                    Ok(v)
                }
                fn visit_str<E: de::Error>(self, s: &str) -> Result<u64, E> {
                    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(E::custom("u64 string must contain ASCII digits only"));
                    }
                    s.parse::<u64>().map_err(E::custom)
                }
            }
            d.deserialize_any(U64V)
        }
    }

    pub mod vec_u64_val {
        use super::*;
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct Item(#[serde(with = "super::u64_val")] u64);
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
            Ok(Vec::<Item>::deserialize(d)?.into_iter().map(|i| i.0).collect())
        }
    }

    pub mod u256_dec_le {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes32, D::Error> {
            struct U256V;
            impl<'de> Visitor<'de> for U256V {
                type Value = Bytes32;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("uint256 decimal string or u64")
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> Result<Bytes32, E> {
                    let mut out = [0u8; 32];
                    out[..8].copy_from_slice(&v.to_le_bytes());
                    Ok(out)
                }
                fn visit_str<E: de::Error>(self, s: &str) -> Result<Bytes32, E> {
                    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(E::custom("invalid uint256 decimal string"));
                    }
                    let mut limbs = [0u64; 4];
                    for ch in s.bytes() {
                        let mut carry = u128::from(ch - b'0');
                        for limb in &mut limbs {
                            let acc = u128::from(*limb) * 10 + carry;
                            *limb = acc as u64;
                            carry = acc >> 64;
                        }
                        if carry != 0 {
                            return Err(E::custom("uint256 overflow"));
                        }
                    }
                    let mut out = [0u8; 32];
                    for (i, l) in limbs.iter().enumerate() {
                        out[i * 8..i * 8 + 8].copy_from_slice(&l.to_le_bytes());
                    }
                    Ok(out)
                }
            }
            d.deserialize_any(U256V)
        }
    }
}
