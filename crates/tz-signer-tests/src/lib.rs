//! Shared test harness utilities for real, zero-mock verification of `tz-signer-core`
//! and `tz-signer-wire` against pinned official Ethereum test vectors.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey};

pub use tz_signer_core::storage::test_harness::DeterministicTestRng;
use tz_signer_core::{
    compute_admin_action_digest, encrypt_bls_key_for_import, SecureStorage, StorageSlot,
};
use tz_signer_wire::{
    AdminAction, AdminCommandEnvelope, AdminSignature, Bytes32, Bytes48, Bytes64, Root,
};

/// Returns the path to `arm-tz-eth-signer/test-vectors`.
pub fn test_vectors_dir() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .join("test-vectors")
}

/// Returns `<repo>/test-vectors/<rel>`, panicking with an actionable download
/// hint if the upstream test vectors have not been fetched yet on a fresh clone.
pub fn require_test_vector(rel: &str) -> PathBuf {
    let path = test_vectors_dir().join(rel);
    assert!(
        path.exists(),
        "missing official test vectors at '{}' — run `python3 scripts/fetch_vectors.py` \
         from the repository root to download and SHA-256 verify upstream Ethereum test vectors",
        path.display()
    );
    path
}

/// Decodes a `0x`-prefixed (or unprefixed) hex string into raw bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(stripped).map_err(|e| format!("invalid hex '{s}': {e}"))
}

/// Decodes a `0x`-prefixed hex string into a fixed-length byte array `[u8; N]`.
pub fn decode_fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let bytes = decode_hex(s)?;
    if bytes.len() != N {
        return Err(format!(
            "hex length mismatch for '{s}': expected {N} bytes, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decodes a decimal u256 string into a 32-byte little-endian SSZ chunk.
pub fn parse_u256_le(dec: &str) -> Result<[u8; 32], String> {
    let s = dec.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid decimal u256: '{dec}'"));
    }
    let mut val = [0u8; 32];
    for b in s.bytes() {
        let digit = (b - b'0') as u16;
        let mut carry = digit;
        for byte in &mut val {
            let acc = (*byte as u16) * 10 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return Err(format!("u256 overflow for '{dec}'"));
        }
    }
    Ok(val)
}

/// Real 3-object file-backed persistent `SecureStorage` (`RT-03`) storing
/// `tz_signer_vault_v2`, `tz_signer_sdir_v2`, and `tz_signer_swm_v2` as distinct
/// atomic temp+rename files inside a dedicated directory, with per-slot commit
/// counters and crash fault injection.
#[derive(Debug)]
pub struct FileBackedStorage {
    dir: PathBuf,
    pub vault_commits: u64,
    pub sdir_commits: u64,
    pub swm_commits: u64,
    pub fail_next_commit: bool,
    pub fail_next_slot: Option<StorageSlot>,
    cleanup_on_drop: bool,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl FileBackedStorage {
    pub fn new_temp(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("tz_signer_test_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp storage dir");
        Self {
            dir,
            vault_commits: 0,
            sdir_commits: 0,
            swm_commits: 0,
            fail_next_commit: false,
            fail_next_slot: None,
            cleanup_on_drop: true,
        }
    }

    /// Reopens the exact same persisted 3-slot directory (simulating cold TA restart).
    pub fn reopen_dir(dir: PathBuf) -> Self {
        Self {
            dir,
            vault_commits: 0,
            sdir_commits: 0,
            swm_commits: 0,
            fail_next_commit: false,
            fail_next_slot: None,
            cleanup_on_drop: true,
        }
    }

    /// Reopens the exact same persisted 3-slot directory without deleting it on drop
    /// (useful when running multiple failure-injection `SignerEngine::open` probes on one dir).
    pub fn reopen_dir_keep(dir: PathBuf) -> Self {
        Self {
            dir,
            vault_commits: 0,
            sdir_commits: 0,
            swm_commits: 0,
            fail_next_commit: false,
            fail_next_slot: None,
            cleanup_on_drop: false,
        }
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    pub fn slot_path(&self, slot: StorageSlot) -> PathBuf {
        let name = core::str::from_utf8(slot.object_id()).expect("utf8 object id");
        self.dir.join(format!("{name}.bin"))
    }

    pub fn total_commits(&self) -> u64 {
        self.vault_commits + self.sdir_commits + self.swm_commits
    }

    /// Disables automatic deletion on drop so a caller can reopen after cold restart.
    pub fn keep_on_drop(&mut self) {
        self.cleanup_on_drop = false;
    }
}

impl Drop for FileBackedStorage {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

impl SecureStorage for FileBackedStorage {
    type Error = std::io::Error;

    fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, Self::Error> {
        let path = self.slot_path(slot);
        match fs::read(&path) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), Self::Error> {
        if self.fail_next_commit {
            self.fail_next_commit = false;
            return Err(std::io::Error::other("injected storage commit I/O failure"));
        }
        if self.fail_next_slot == Some(slot) {
            self.fail_next_slot = None;
            return Err(std::io::Error::other(format!(
                "injected storage failure on slot {slot:?}"
            )));
        }
        let path = self.slot_path(slot);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, data)?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        fs::rename(&tmp, &path)?;
        match slot {
            StorageSlot::Vault => self.vault_commits += 1,
            StorageSlot::SlashingDir => self.sdir_commits += 1,
            StorageSlot::SlashingWatermarks => self.swm_commits += 1,
        }
        Ok(())
    }
}

/// Builds a real 1-of-1 Ed25519-signed `AdminCommandEnvelope` using the `TZ-SIGNER-ADMIN-V3`
/// SHA-256 pre-hash digest (`signer_index = 0`).
pub fn sign_admin_command(
    signing_key: &SigningKey,
    genesis_validators_root: &Root,
    nonce: u64,
    action: AdminAction,
) -> AdminCommandEnvelope {
    sign_admin_command_multisig(&[(0, signing_key)], genesis_validators_root, nonce, action)
}

/// Builds a real M-of-N Ed25519-signed `AdminCommandEnvelope` using `TZ-SIGNER-ADMIN-V3`.
pub fn sign_admin_command_multisig(
    signers: &[(u8, &SigningKey)],
    genesis_validators_root: &Root,
    nonce: u64,
    action: AdminAction,
) -> AdminCommandEnvelope {
    let digest = compute_admin_action_digest(genesis_validators_root, nonce, &action);
    let signatures = signers
        .iter()
        .map(|&(signer_index, sk)| {
            let signature: Bytes64 = sk.sign(&digest).to_bytes();
            AdminSignature {
                signer_index,
                signature,
            }
        })
        .collect();
    AdminCommandEnvelope {
        nonce,
        action,
        signatures,
    }
}

/// Encrypts a 32-byte BLS12-381 validator secret key to the TA's X25519 `import_pubkey` (`RT-01`)
/// and wraps it in a real 1-of-1 Ed25519-signed `AdminCommandEnvelope`.
pub fn build_encrypted_import_command(
    signing_key: &SigningKey,
    genesis_validators_root: &Root,
    nonce: u64,
    ta_import_pubkey: &Bytes32,
    ephemeral_x25519_sk: &Bytes32,
    bls_secret_key: &Bytes32,
) -> AdminCommandEnvelope {
    build_encrypted_import_command_multisig(
        &[(0, signing_key)],
        genesis_validators_root,
        nonce,
        ta_import_pubkey,
        ephemeral_x25519_sk,
        bls_secret_key,
    )
}

/// Encrypts a 32-byte BLS12-381 validator secret key to `ta_import_pubkey` and signs with M-of-N admins.
pub fn build_encrypted_import_command_multisig(
    signers: &[(u8, &SigningKey)],
    genesis_validators_root: &Root,
    nonce: u64,
    ta_import_pubkey: &Bytes32,
    ephemeral_x25519_sk: &Bytes32,
    bls_secret_key: &Bytes32,
) -> AdminCommandEnvelope {
    let (ephemeral_pubkey, ciphertext): (Bytes32, Bytes48) = encrypt_bls_key_for_import(
        ephemeral_x25519_sk,
        ta_import_pubkey,
        genesis_validators_root,
        nonce,
        bls_secret_key,
    )
    .expect("valid X25519+ChaCha20-Poly1305 encrypted import");
    sign_admin_command_multisig(
        signers,
        genesis_validators_root,
        nonce,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey,
            ciphertext,
        },
    )
}

/// Helper to construct an Ed25519 signing key from a deterministic 32-byte seed.
pub fn ed25519_keypair(seed: Bytes32) -> (SigningKey, Bytes32) {
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    (sk, pk)
}
