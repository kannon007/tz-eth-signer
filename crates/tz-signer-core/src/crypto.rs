use alloc::vec::Vec;
use core::fmt;

use blst::min_pk::{AggregatePublicKey, PublicKey, SecretKey, Signature};
use blst::BLST_ERROR;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use tz_signer_wire::{Bytes32, Bytes48, Bytes64, Bytes96, Root, IMPORT_KEY_DOMAIN_PREFIX};

/// Ethereum 2.0 Proof-of-Possession BLS12-381 Domain Separation Tag.
pub const ETH2_BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Compressed G2 point at infinity (`0xc0 || 0x00 * 95`).
pub const G2_POINT_AT_INFINITY: Bytes96 = {
    let mut b = [0u8; 96];
    b[0] = 0xc0;
    b
};

/// Cryptographic errors returned inside `tz-signer-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// IKM for key generation was shorter than 32 bytes.
    InsufficientEntropy,
    /// BLS secret key was zero or >= BLS12-381 scalar field modulus `r`.
    InvalidSecretKey,
    /// BLS public key bytes failed decoding or subgroup/infinity validation.
    InvalidPublicKey,
    /// BLS signature bytes failed decoding or subgroup validation.
    InvalidSignature,
    /// Ed25519 admin public key or signature was invalid.
    InvalidEd25519Signature,
    /// X25519 key exchange produced a non-contributory / low-order shared secret.
    InvalidKeyExchange,
    /// AEAD decryption/authentication of an encrypted BLS secret key failed.
    DecryptionFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InsufficientEntropy => write!(f, "insufficient entropy for keygen"),
            CryptoError::InvalidSecretKey => write!(f, "invalid BLS12-381 secret key"),
            CryptoError::InvalidPublicKey => write!(f, "invalid BLS12-381 public key"),
            CryptoError::InvalidSignature => write!(f, "invalid BLS12-381 signature"),
            CryptoError::InvalidEd25519Signature => write!(f, "invalid Ed25519 signature"),
            CryptoError::InvalidKeyExchange => write!(f, "non-contributory X25519 key exchange"),
            CryptoError::DecryptionFailed => write!(f, "AEAD encrypted key decryption failed"),
        }
    }
}

/// Zeroizing BLS12-381 validator secret key wrapper.
///
/// Stores canonical big-endian 32-byte scalar material, scrubbed from Secure RAM
/// automatically on drop (`ZeroizeOnDrop`). Never implements `Display` or leaks
/// bytes via `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlsSecretKey {
    raw: Bytes32,
}

impl fmt::Debug for BlsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlsSecretKey([REDACTED])")
    }
}

impl BlsSecretKey {
    /// Parses and strictly validates a canonical big-endian 32-byte BLS12-381 secret key.
    /// Rejects the zero scalar and any non-canonical value `>= r`.
    pub fn from_bytes(bytes: &Bytes32) -> Result<Self, CryptoError> {
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidSecretKey);
        }
        let sk = SecretKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
        // Enforce canonical scalar representation (< curve order r).
        let roundtrip = Zeroizing::new(sk.to_bytes());
        let canonical = bytes.as_slice().ct_eq(roundtrip.as_slice());
        if !bool::from(canonical) {
            return Err(CryptoError::InvalidSecretKey);
        }
        Ok(Self { raw: *bytes })
    }

    /// Generates a BLS12-381 secret key from `>= 32` bytes of CSPRNG input keying material
    /// using the standard IETF BLS KeyGen (`HKDF-SHA256`) construction.
    pub fn key_gen(ikm: &[u8]) -> Result<Self, CryptoError> {
        if ikm.len() < 32 {
            return Err(CryptoError::InsufficientEntropy);
        }
        let sk = SecretKey::key_gen(ikm, &[]).map_err(|_| CryptoError::InvalidSecretKey)?;
        let raw = Zeroizing::new(sk.to_bytes());
        Self::from_bytes(&raw)
    }

    /// Borrows the canonical 32-byte secret key in place with zero stack copies (`CR1-05`).
    pub fn as_secret_bytes(&self) -> &Bytes32 {
        &self.raw
    }

    /// Returns a zeroizing copy of the canonical 32-byte secret key (`CR1-05`).
    pub fn to_secret_bytes(&self) -> Zeroizing<Bytes32> {
        Zeroizing::new(self.raw)
    }

    /// Derives the compressed 48-byte G1 BLS12-381 public key.
    pub fn public_key(&self) -> Result<Bytes48, CryptoError> {
        let sk = SecretKey::from_bytes(&self.raw).map_err(|_| CryptoError::InvalidSecretKey)?;
        let pk = sk.sk_to_pk();
        Ok(pk.to_bytes())
    }

    /// Signs a 32-byte Ethereum SSZ signing root with the Eth2 Proof-of-Possession DST.
    pub fn sign(&self, signing_root: &Bytes32) -> Result<Bytes96, CryptoError> {
        self.sign_message(signing_root)
    }

    /// Signs an arbitrary message byte slice with the Eth2 Proof-of-Possession DST.
    pub fn sign_message(&self, msg: &[u8]) -> Result<Bytes96, CryptoError> {
        let sk = SecretKey::from_bytes(&self.raw).map_err(|_| CryptoError::InvalidSecretKey)?;
        let sig = sk.sign(msg, ETH2_BLS_DST, &[]);
        Ok(sig.to_bytes())
    }
}

/// Zeroizing TA-resident X25519 static transport secret key used to decrypt
/// `AdminAction::ImportEncryptedKey` envelopes strictly inside Secure World (`RT-01`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct X25519ImportSecretKey {
    raw: Bytes32,
}

impl fmt::Debug for X25519ImportSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519ImportSecretKey([REDACTED])")
    }
}

impl X25519ImportSecretKey {
    /// Creates an X25519 import transport secret key from 32 random/persisted bytes.
    /// Rejects all-zero material in constant time (`CR1-05`).
    pub fn from_bytes(bytes: &Bytes32) -> Result<Self, CryptoError> {
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidKeyExchange);
        }
        Ok(Self { raw: *bytes })
    }

    /// Borrows the 32-byte X25519 secret key in place with zero stack copies (`CR1-05`).
    pub fn as_secret_bytes(&self) -> &Bytes32 {
        &self.raw
    }

    /// Returns a zeroizing copy of the 32-byte X25519 secret key (`CR1-05`).
    pub fn to_secret_bytes(&self) -> Zeroizing<Bytes32> {
        Zeroizing::new(self.raw)
    }

    /// Returns the 32-byte X25519 public key advertised in `InitResponse` and `StatusResponse`.
    pub fn public_key(&self) -> Bytes32 {
        let secret = X25519StaticSecret::from(self.raw);
        X25519PublicKey::from(&secret).to_bytes()
    }

    /// Decrypts and authenticates an `ImportEncryptedKey` ciphertext inside Secure World,
    /// returning a validated `BlsSecretKey` and scrubbing all intermediate key/plaintext buffers.
    pub fn decrypt_bls_key(
        &self,
        ephemeral_pubkey: &Bytes32,
        ciphertext: &Bytes48,
        genesis_validators_root: &Root,
        admin_nonce: u64,
    ) -> Result<BlsSecretKey, CryptoError> {
        let ta_pk = self.public_key();
        let static_sk = X25519StaticSecret::from(self.raw);
        let eph_pk = X25519PublicKey::from(*ephemeral_pubkey);
        let shared = static_sk.diffie_hellman(&eph_pk);
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKeyExchange);
        }

        let aead = derive_import_aead_key_and_nonce(
            shared.as_bytes(),
            genesis_validators_root,
            &ta_pk,
            ephemeral_pubkey,
        )?;
        let aad = build_import_aad(
            genesis_validators_root,
            admin_nonce,
            &ta_pk,
            ephemeral_pubkey,
        );

        let mut buf = Zeroizing::new([0u8; 32]);
        buf.copy_from_slice(&ciphertext[..32]);
        let tag = Tag::from_slice(&ciphertext[32..48]);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(aead.key.as_slice()));
        let dec_res = cipher.decrypt_in_place_detached(
            Nonce::from_slice(aead.nonce.as_slice()),
            &aad,
            buf.as_mut_slice(),
            tag,
        );
        drop(aead);

        if dec_res.is_err() {
            return Err(CryptoError::DecryptionFailed);
        }

        BlsSecretKey::from_bytes(&buf)
    }
}

/// Offline helper that encrypts a 32-byte BLS12-381 secret key to the TA's X25519 `import_pubkey`
/// using X25519 + HKDF-SHA256 + ChaCha20-Poly1305 (`TZ-SIGNER-IMPORT-V1`).
///
/// Returns `(ephemeral_pubkey, ciphertext_48)` for `AdminAction::ImportEncryptedKey`.
pub fn encrypt_bls_key_for_import(
    ephemeral_secret: &Bytes32,
    ta_import_pubkey: &Bytes32,
    genesis_validators_root: &Root,
    admin_nonce: u64,
    bls_secret_key: &Bytes32,
) -> Result<(Bytes32, Bytes48), CryptoError> {
    if bool::from(ephemeral_secret.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidKeyExchange);
    }
    let eph_sk = X25519StaticSecret::from(*ephemeral_secret);
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let ta_pk = X25519PublicKey::from(*ta_import_pubkey);
    let shared = eph_sk.diffie_hellman(&ta_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKeyExchange);
    }

    let aead = derive_import_aead_key_and_nonce(
        shared.as_bytes(),
        genesis_validators_root,
        ta_import_pubkey,
        &eph_pk,
    )?;
    let aad = build_import_aad(
        genesis_validators_root,
        admin_nonce,
        ta_import_pubkey,
        &eph_pk,
    );

    let mut buf = Zeroizing::new(*bls_secret_key);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(aead.key.as_slice()));
    let enc_res = cipher.encrypt_in_place_detached(
        Nonce::from_slice(aead.nonce.as_slice()),
        &aad,
        buf.as_mut_slice(),
    );
    drop(aead);

    let tag = enc_res.map_err(|_| CryptoError::DecryptionFailed)?;

    let mut out = [0u8; 48];
    out[..32].copy_from_slice(buf.as_slice());
    out[32..48].copy_from_slice(tag.as_slice());
    Ok((eph_pk, out))
}

struct ImportAeadMaterial {
    key: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<[u8; 12]>,
}

fn derive_import_aead_key_and_nonce(
    shared_secret: &[u8; 32],
    genesis_validators_root: &Root,
    ta_import_pubkey: &Bytes32,
    ephemeral_pubkey: &Bytes32,
) -> Result<ImportAeadMaterial, CryptoError> {
    let mut salt = [0u8; 96];
    salt[0..32].copy_from_slice(genesis_validators_root);
    salt[32..64].copy_from_slice(ta_import_pubkey);
    salt[64..96].copy_from_slice(ephemeral_pubkey);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 44]);
    if hk
        .expand(IMPORT_KEY_DOMAIN_PREFIX, okm.as_mut_slice())
        .is_err()
    {
        return Err(CryptoError::InvalidKeyExchange);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    key.copy_from_slice(&okm[0..32]);
    nonce.copy_from_slice(&okm[32..44]);
    Ok(ImportAeadMaterial { key, nonce })
}

fn build_import_aad(
    genesis_validators_root: &Root,
    admin_nonce: u64,
    ta_import_pubkey: &Bytes32,
    ephemeral_pubkey: &Bytes32,
) -> [u8; 123] {
    // 19 ("TZ-SIGNER-IMPORT-V1") + 32 (gvr) + 8 (nonce) + 32 (ta_pk) + 32 (eph_pk) = 123 bytes.
    let mut aad = [0u8; 123];
    aad[0..19].copy_from_slice(IMPORT_KEY_DOMAIN_PREFIX);
    aad[19..51].copy_from_slice(genesis_validators_root);
    aad[51..59].copy_from_slice(&admin_nonce.to_le_bytes());
    aad[59..91].copy_from_slice(ta_import_pubkey);
    aad[91..123].copy_from_slice(ephemeral_pubkey);
    aad
}

/// Validates and parses a compressed 48-byte G1 public key (rejects infinity and non-subgroup points).
pub fn validate_public_key(pubkey: &Bytes48) -> Result<PublicKey, CryptoError> {
    let pk = PublicKey::from_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    pk.validate().map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok(pk)
}

/// Verifies a BLS12-381 Eth2 POP signature over a 32-byte signing root.
pub fn verify_signing_root(pubkey: &Bytes48, signing_root: &Bytes32, signature: &Bytes96) -> bool {
    verify_message(pubkey, signing_root, signature)
}

/// Verifies a BLS12-381 Eth2 POP signature over an arbitrary message slice.
pub fn verify_message(pubkey: &Bytes48, msg: &[u8], signature: &Bytes96) -> bool {
    let pk = match validate_public_key(pubkey) {
        Ok(pk) => pk,
        Err(_) => return false,
    };
    let sig = match Signature::from_bytes(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    sig.verify(true, msg, ETH2_BLS_DST, &[], &pk, true) == BLST_ERROR::BLST_SUCCESS
}

/// Ethereum `eth_fast_aggregate_verify` (Altair+ consensus spec).
/// Returns `true` when `pubkeys.is_empty()` and `signature == G2_POINT_AT_INFINITY`.
pub fn eth_fast_aggregate_verify(pubkeys: &[Bytes48], msg: &[u8], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() {
        return *signature == G2_POINT_AT_INFINITY;
    }
    fast_aggregate_verify(pubkeys, msg, signature)
}

/// Standard IETF BLS `FastAggregateVerify` (rejects empty pubkey set).
pub fn fast_aggregate_verify(pubkeys: &[Bytes48], msg: &[u8], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() {
        return false;
    }
    let mut parsed = Vec::with_capacity(pubkeys.len());
    for pk_bytes in pubkeys {
        match validate_public_key(pk_bytes) {
            Ok(pk) => parsed.push(pk),
            Err(_) => return false,
        }
    }
    let pk_refs: Vec<&PublicKey> = parsed.iter().collect();
    let agg_pk = match AggregatePublicKey::aggregate(&pk_refs, false) {
        Ok(agg) => agg.to_public_key(),
        Err(_) => return false,
    };
    let sig = match Signature::from_bytes(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    sig.verify(true, msg, ETH2_BLS_DST, &[], &agg_pk, true) == BLST_ERROR::BLST_SUCCESS
}

/// Standard IETF BLS `AggregateVerify` over distinct `(pubkey, message)` pairs.
pub fn aggregate_verify(pubkeys: &[Bytes48], msgs: &[&[u8]], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() || pubkeys.len() != msgs.len() {
        return false;
    }
    let mut parsed = Vec::with_capacity(pubkeys.len());
    for pk_bytes in pubkeys {
        match validate_public_key(pk_bytes) {
            Ok(pk) => parsed.push(pk),
            Err(_) => return false,
        }
    }
    let pk_refs: Vec<&PublicKey> = parsed.iter().collect();
    let sig = match Signature::from_bytes(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    sig.aggregate_verify(true, msgs, ETH2_BLS_DST, &pk_refs, true) == BLST_ERROR::BLST_SUCCESS
}

/// Strictly verifies an Ed25519 signature (RFC 8032 strict / cofactored non-malleable check)
/// used to authenticate `CMD_ADMIN` envelopes inside Secure World.
pub fn verify_ed25519_strict(
    pubkey: &Bytes32,
    message: &[u8],
    signature: &Bytes64,
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| CryptoError::InvalidEd25519Signature)?;
    let sig = Ed25519Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::InvalidEd25519Signature)
}
