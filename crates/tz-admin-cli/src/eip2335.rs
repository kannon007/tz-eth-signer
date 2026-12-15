//! Official ERC-2335 v4 BLS12-381 keystore decryption (`scrypt` / `pbkdf2` `hmac-sha256`,
//! NFKD password normalization, `aes-128-ctr`, `sha256` checksum, DoS memory bounds).

use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::crypto::bls::BlsSecretKey;
use tz_signer_wire::Bytes48;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

const MAX_SCRYPT_LOG_N: u8 = 22;
const MAX_SCRYPT_R: u32 = 64;
const MAX_SCRYPT_P: u32 = 16;
const MAX_SCRYPT_MEM: u64 = 512 * 1024 * 1024;
const MAX_PBKDF2_ITERS: u32 = 10_000_000;

pub struct DecryptedKeystore {
    pub pubkey: Bytes48,
    pub secret_key: Zeroizing<[u8; 32]>,
    pub uuid: String,
    pub path: String,
}

#[derive(Deserialize)]
struct KeystoreJson {
    crypto: CryptoSec,
    #[serde(default)] pubkey: Option<String>,
    #[serde(default)] path: String,
    #[serde(default)] uuid: String,
    version: u32,
}
#[derive(Deserialize)]
struct CryptoSec { kdf: KdfMod, checksum: ChecksumMod, cipher: CipherMod }
#[derive(Deserialize)]
struct KdfMod { function: String, params: serde_json::Value }
#[derive(Deserialize)]
struct ChecksumMod { function: String, message: String }
#[derive(Deserialize)]
struct CipherMod { function: String, params: CipherParams, message: String }
#[derive(Deserialize)]
struct CipherParams { iv: String }
#[derive(Deserialize)]
struct ScryptParams { dklen: usize, n: u32, r: u32, p: u32, salt: String }
#[derive(Deserialize)]
struct Pbkdf2Params { dklen: usize, c: u32, prf: String, salt: String }

/// Normalizes a password per ERC-2335 (NFKD decomposition, strip C0/DEL/C1 controls, UTF-8).
pub fn normalize_eip2335_password(password: &str) -> Zeroizing<Vec<u8>> {
    let is_ctrl = |ch: char| {
        let cp = ch as u32;
        cp <= 0x1F || cp == 0x7F || (0x80..=0x9F).contains(&cp)
    };
    let exact: usize = password.nfkd().filter(|&c| !is_ctrl(c)).map(char::len_utf8).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(exact));
    let mut enc = Zeroizing::new([0u8; 4]);
    for ch in password.nfkd().filter(|&c| !is_ctrl(c)) {
        out.extend_from_slice(ch.encode_utf8(enc.as_mut_slice()).as_bytes());
    }
    out
}

pub fn decrypt_keystore_json(json: &str, password: &str) -> Result<DecryptedKeystore, String> {
    let ks: KeystoreJson = serde_json::from_str(json).map_err(|e| format!("invalid ERC-2335 JSON: {e}"))?;
    if ks.version != 4 {
        return Err(format!("unsupported ERC-2335 version {} (expected 4)", ks.version));
    }
    if ks.crypto.checksum.function != "sha256" || ks.crypto.cipher.function != "aes-128-ctr" {
        return Err("unsupported ERC-2335 checksum or cipher (expected sha256 + aes-128-ctr)".into());
    }

    let pw = normalize_eip2335_password(password);
    let mut dk = Zeroizing::new([0u8; 32]);
    match ks.crypto.kdf.function.as_str() {
        "scrypt" => {
            let p: ScryptParams = serde_json::from_value(ks.crypto.kdf.params).map_err(|e| format!("scrypt params: {e}"))?;
            if p.dklen != 32 || p.n == 0 || !p.n.is_power_of_two() || p.r == 0 || p.r > MAX_SCRYPT_R || p.p == 0 || p.p > MAX_SCRYPT_P {
                return Err("scrypt parameters out of safe bounds".into());
            }
            let log_n = p.n.trailing_zeros() as u8;
            let mem = 128u64.saturating_mul(u64::from(p.r)).saturating_mul(u64::from(p.n));
            if log_n == 0 || log_n > MAX_SCRYPT_LOG_N || mem > MAX_SCRYPT_MEM {
                return Err("scrypt working memory exceeds 512 MiB limit".into());
            }
            let salt = decode_hex(&p.salt, "scrypt.salt")?;
            let sp = scrypt::Params::new(log_n, p.r, p.p, 32).map_err(|e| format!("scrypt: {e}"))?;
            scrypt::scrypt(&pw, &salt, &sp, dk.as_mut()).map_err(|e| format!("scrypt: {e}"))?;
        }
        "pbkdf2" => {
            let p: Pbkdf2Params = serde_json::from_value(ks.crypto.kdf.params).map_err(|e| format!("pbkdf2 params: {e}"))?;
            if p.dklen != 32 || p.prf != "hmac-sha256" || p.c == 0 || p.c > MAX_PBKDF2_ITERS {
                return Err("pbkdf2 parameters out of safe bounds".into());
            }
            let salt = decode_hex(&p.salt, "pbkdf2.salt")?;
            pbkdf2::<Hmac<Sha256>>(&pw, &salt, p.c, dk.as_mut()).map_err(|e| format!("pbkdf2: {e}"))?;
        }
        other => return Err(format!("unsupported ERC-2335 KDF '{other}'")),
    }

    let cipher_msg = decode_hex(&ks.crypto.cipher.message, "cipher.message")?;
    let expected_sum = decode_hex(&ks.crypto.checksum.message, "checksum.message")?;
    if expected_sum.len() != 32 {
        return Err("checksum.message must be 32 bytes".into());
    }
    let mut h = Sha256::new();
    h.update(&dk[16..32]);
    h.update(&cipher_msg);
    if !bool::from(h.finalize().as_slice().ct_eq(&expected_sum)) {
        return Err("ERC-2335 checksum mismatch (wrong password or corrupt keystore)".into());
    }

    let iv = decode_hex(&ks.crypto.cipher.params.iv, "cipher.iv")?;
    if iv.len() != 16 || cipher_msg.is_empty() || cipher_msg.len() > 32 {
        return Err("invalid ERC-2335 iv or ciphertext length".into());
    }
    let mut pt = Zeroizing::new(cipher_msg);
    Aes128Ctr::new_from_slices(&dk[..16], &iv)
        .map_err(|e| format!("aes-128-ctr: {e}"))?
        .apply_keystream(pt.as_mut());

    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    let pad = 32 - pt.len();
    sk_bytes[pad..].copy_from_slice(&pt);
    pt.zeroize();

    let bls_sk = BlsSecretKey::from_bytes(&sk_bytes).map_err(|e| format!("invalid BLS scalar: {e}"))?;
    let derived_pk = bls_sk.public_key().map_err(|e| format!("BLS pubkey: {e}"))?;
    if let Some(ref pk_hex) = ks.pubkey.filter(|s| !s.is_empty()) {
        let expected_pk = decode_hex(pk_hex, "keystore.pubkey")?;
        if expected_pk.len() != 48 || !bool::from(derived_pk.ct_eq(&expected_pk)) {
            return Err("ERC-2335 pubkey field does not match decrypted BLS secret key".into());
        }
    }
    Ok(DecryptedKeystore { pubkey: derived_pk, secret_key: sk_bytes, uuid: ks.uuid, path: ks.path })
}

fn decode_hex(s: &str, label: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(s).map_err(|e| format!("{label}: invalid hex: {e}"))
}
