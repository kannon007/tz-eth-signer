use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::crypto::BlsSecretKey;
use tz_signer_wire::Bytes48;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

/// Maximum permitted scrypt `N` (`2^22 = 4,194,304`) to prevent memory-exhaustion DoS on malformed keystores.
const MAX_SCRYPT_LOG_N: u8 = 22;
/// Maximum permitted scrypt block size parameter `r` (`RT6-01` / `LR-FW-03` / `FW-03`).
const MAX_SCRYPT_R: u32 = 64;
/// Maximum permitted scrypt parallelization parameter `p` (`RT6-01` / `LR-FW-03` / `FW-03`).
const MAX_SCRYPT_P: u32 = 16;
/// Maximum permitted scrypt working memory `128 * r * N` = 512 MiB (2x headroom over standard N=262144, r=8 = 256 MiB).
const MAX_SCRYPT_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum permitted PBKDF2 iteration count (`10,000,000`).
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Decrypted EIP-2335 BLS12-381 keystore material (secret scalar automatically zeroized on drop).
pub struct DecryptedKeystore {
    pub pubkey: Bytes48,
    pub secret_key: Zeroizing<[u8; 32]>,
    pub uuid: String,
    pub path: String,
}

#[derive(Debug, Deserialize)]
struct KeystoreJson {
    crypto: CryptoSection,
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    uuid: String,
    version: u32,
}

#[derive(Debug, Deserialize)]
struct CryptoSection {
    kdf: KdfModule,
    checksum: ChecksumModule,
    cipher: CipherModule,
}

#[derive(Debug, Deserialize)]
struct KdfModule {
    function: String,
    params: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct ChecksumModule {
    function: String,
    message: String,
}

#[derive(Debug, Deserialize)]
struct CipherModule {
    function: String,
    params: CipherParams,
    message: String,
}

#[derive(Debug, Deserialize)]
struct CipherParams {
    iv: String,
}

#[derive(Debug, Deserialize)]
struct ScryptParamsJson {
    dklen: usize,
    n: u32,
    r: u32,
    p: u32,
    salt: String,
}

#[derive(Debug, Deserialize)]
struct Pbkdf2ParamsJson {
    dklen: usize,
    c: u32,
    prf: String,
    salt: String,
}

/// Normalizes an EIP-2335 keystore password per the official ERC-2335 specification:
/// 1. Convert Unicode string to NFKD decomposition.
/// 2. Remove C0 (`0x00..=0x1F`), `0x7F`, and C1 (`0x80..=0x9F`) control code points.
/// 3. Encode the filtered sequence as UTF-8 bytes inside a `Zeroizing<Vec<u8>>`.
pub fn normalize_eip2335_password(password: &str) -> Zeroizing<Vec<u8>> {
    // CR1-07: Pre-compute exact filtered UTF-8 byte length so Zeroizing<Vec<u8>> allocates
    // ONCE with zero reallocations (preventing orphaned unzeroized heap fragments on NFKD expansion).
    let is_control = |ch: char| {
        let cp = ch as u32;
        cp <= 0x1F || cp == 0x7F || (0x80..=0x9F).contains(&cp)
    };
    let exact_len: usize = password
        .nfkd()
        .filter(|&ch| !is_control(ch))
        .map(char::len_utf8)
        .sum();
    let mut out = Zeroizing::new(Vec::with_capacity(exact_len));
    let mut enc = Zeroizing::new([0u8; 4]);
    for ch in password.nfkd() {
        if is_control(ch) {
            continue;
        }
        let s = ch.encode_utf8(enc.as_mut_slice());
        out.extend_from_slice(s.as_bytes());
    }
    out
}

/// Decrypts an official EIP-2335 v4 keystore JSON (`scrypt` or `pbkdf2` `hmac-sha256`,
/// `aes-128-ctr`, `sha256` checksum), verifies the derived BLS12-381 public key against the
/// keystore `pubkey` field when present, and zeroizes all intermediate key material.
pub fn decrypt_keystore_json(
    keystore_json: &str,
    password: &str,
) -> Result<DecryptedKeystore, String> {
    let ks: KeystoreJson =
        serde_json::from_str(keystore_json).map_err(|e| format!("invalid EIP-2335 JSON: {e}"))?;
    if ks.version != 4 {
        return Err(format!(
            "unsupported EIP-2335 keystore version {} (expected 4)",
            ks.version
        ));
    }
    if ks.crypto.checksum.function != "sha256" {
        return Err(format!(
            "unsupported EIP-2335 checksum function '{}' (expected 'sha256')",
            ks.crypto.checksum.function
        ));
    }
    if ks.crypto.cipher.function != "aes-128-ctr" {
        return Err(format!(
            "unsupported EIP-2335 cipher function '{}' (expected 'aes-128-ctr')",
            ks.crypto.cipher.function
        ));
    }

    let password_bytes = normalize_eip2335_password(password);
    let mut decryption_key = Zeroizing::new([0u8; 32]);

    match ks.crypto.kdf.function.as_str() {
        "scrypt" => {
            let params: ScryptParamsJson = serde_json::from_value(ks.crypto.kdf.params)
                .map_err(|e| format!("invalid scrypt params: {e}"))?;
            if params.dklen != 32 {
                return Err(format!("scrypt dklen must be 32, got {}", params.dklen));
            }
            if params.n == 0 || !params.n.is_power_of_two() {
                return Err(format!("scrypt n must be a power of 2, got {}", params.n));
            }
            let log_n = u8::try_from(params.n.trailing_zeros())
                .map_err(|_| "invalid scrypt n".to_string())?;
            if log_n == 0 || log_n > MAX_SCRYPT_LOG_N {
                return Err(format!(
                    "scrypt log_n {log_n} out of supported range 1..={MAX_SCRYPT_LOG_N}"
                ));
            }
            if params.r == 0 || params.r > MAX_SCRYPT_R {
                return Err(format!(
                    "scrypt r={} out of supported range 1..={MAX_SCRYPT_R}",
                    params.r
                ));
            }
            if params.p == 0 || params.p > MAX_SCRYPT_P {
                return Err(format!(
                    "scrypt p={} out of supported range 1..={MAX_SCRYPT_P}",
                    params.p
                ));
            }
            let scrypt_mem_bytes = 128u64
                .checked_mul(u64::from(params.r))
                .and_then(|v| v.checked_mul(u64::from(params.n)))
                .ok_or_else(|| "scrypt memory calculation overflow".to_string())?;
            if scrypt_mem_bytes > MAX_SCRYPT_MEMORY_BYTES {
                return Err(format!(
                    "scrypt working memory {scrypt_mem_bytes} bytes exceeds {MAX_SCRYPT_MEMORY_BYTES}-byte limit"
                ));
            }
            let salt = decode_hex_flexible(&params.salt, "scrypt.salt")?;
            let scrypt_params = scrypt::Params::new(log_n, params.r, params.p, 32)
                .map_err(|e| format!("invalid scrypt parameters: {e}"))?;
            scrypt::scrypt(
                &password_bytes,
                &salt,
                &scrypt_params,
                decryption_key.as_mut(),
            )
            .map_err(|e| format!("scrypt derivation failed: {e}"))?;
        }
        "pbkdf2" => {
            let params: Pbkdf2ParamsJson = serde_json::from_value(ks.crypto.kdf.params)
                .map_err(|e| format!("invalid pbkdf2 params: {e}"))?;
            if params.dklen != 32 {
                return Err(format!("pbkdf2 dklen must be 32, got {}", params.dklen));
            }
            if params.prf != "hmac-sha256" {
                return Err(format!(
                    "unsupported pbkdf2 prf '{}' (expected 'hmac-sha256')",
                    params.prf
                ));
            }
            if params.c == 0 || params.c > MAX_PBKDF2_ITERATIONS {
                return Err(format!(
                    "pbkdf2 iteration count c={} out of range 1..={MAX_PBKDF2_ITERATIONS}",
                    params.c
                ));
            }
            let salt = decode_hex_flexible(&params.salt, "pbkdf2.salt")?;
            pbkdf2::<Hmac<Sha256>>(&password_bytes, &salt, params.c, decryption_key.as_mut())
                .map_err(|e| format!("pbkdf2 derivation failed: {e}"))?;
        }
        other => {
            return Err(format!(
                "unsupported EIP-2335 KDF function '{other}' (expected 'scrypt' or 'pbkdf2')"
            ));
        }
    }

    let cipher_message = decode_hex_flexible(&ks.crypto.cipher.message, "cipher.message")?;
    let expected_checksum = decode_hex_flexible(&ks.crypto.checksum.message, "checksum.message")?;
    if expected_checksum.len() != 32 {
        return Err(format!(
            "checksum.message must be 32 bytes, got {}",
            expected_checksum.len()
        ));
    }

    // EIP-2335 checksum = SHA256(decryption_key[16..32] || cipher_message).
    let mut hasher = Sha256::new();
    hasher.update(&decryption_key[16..32]);
    hasher.update(&cipher_message);
    let computed_checksum = hasher.finalize();
    if !bool::from(computed_checksum.as_slice().ct_eq(&expected_checksum)) {
        return Err(
            "EIP-2335 keystore checksum verification failed (wrong password or corrupted keystore)"
                .to_string(),
        );
    }

    let iv = decode_hex_flexible(&ks.crypto.cipher.params.iv, "cipher.params.iv")?;
    if iv.len() != 16 {
        return Err(format!(
            "cipher.params.iv must be 16 bytes, got {}",
            iv.len()
        ));
    }
    if cipher_message.is_empty() || cipher_message.len() > 32 {
        return Err(format!(
            "EIP-2335 cipher.message must be 1..=32 bytes, got {}",
            cipher_message.len()
        ));
    }

    let mut plaintext = Zeroizing::new(cipher_message);
    let mut cipher = Aes128Ctr::new_from_slices(&decryption_key[..16], &iv)
        .map_err(|e| format!("AES-128-CTR init failed: {e}"))?;
    cipher.apply_keystream(plaintext.as_mut());

    // EIP-2335 stores big-endian BLS secret scalar (left-pad with leading zeros if < 32 bytes).
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    let pad = 32 - plaintext.len();
    sk_bytes[pad..].copy_from_slice(&plaintext);
    plaintext.zeroize();

    let bls_sk = BlsSecretKey::from_bytes(&sk_bytes)
        .map_err(|e| format!("decrypted EIP-2335 key is not a valid BLS12-381 scalar: {e}"))?;
    let derived_pubkey = bls_sk
        .public_key()
        .map_err(|e| format!("failed to derive BLS12-381 pubkey: {e}"))?;

    if let Some(ref pk_hex) = ks.pubkey {
        if !pk_hex.is_empty() {
            let expected_pk = decode_hex_flexible(pk_hex, "keystore.pubkey")?;
            if expected_pk.len() != 48 || !bool::from(derived_pubkey.ct_eq(&expected_pk)) {
                return Err(
                    "EIP-2335 keystore pubkey field does not match decrypted BLS secret key"
                        .to_string(),
                );
            }
        }
    }

    Ok(DecryptedKeystore {
        pubkey: derived_pubkey,
        secret_key: sk_bytes,
        uuid: ks.uuid,
        path: ks.path,
    })
}

fn decode_hex_flexible(s: &str, label: &str) -> Result<Vec<u8>, String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(stripped).map_err(|e| format!("{label}: invalid hex: {e}"))
}
