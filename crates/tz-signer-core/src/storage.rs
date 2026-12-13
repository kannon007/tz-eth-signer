use alloc::vec::Vec;

use crate::crypto::CryptoError;

/// Persistent RPMB object ID for the cold vault (meta + policy + `admin_nonce` + X25519 import SK + BLS keys).
/// Written ONLY on `CMD_INIT` and `CMD_ADMIN`; NEVER touched or serialized during `CMD_SIGN_BATCH`.
pub const RPMB_OBJ_VAULT: &[u8] = b"tz_signer_vault_v2";
/// Persistent RPMB object ID for the append-only 48-byte validator pubkey directory (`sdir`).
/// Written ONLY when registering a previously unseen validator pubkey.
pub const RPMB_OBJ_SDIR: &[u8] = b"tz_signer_sdir_v2";
/// Persistent RPMB object ID for the hot compact 25-byte/validator slashing watermark table (`swm`).
/// ONLY object written on `CMD_SIGN_BATCH` (~3.27 KiB at 128 validators -> 1 RPMB FS block).
pub const RPMB_OBJ_SWM: &[u8] = b"tz_signer_swm_v2";

/// Crash-safe 3-object RPMB storage partition (`RT-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageSlot {
    /// Cold sealed vault (`RPMB_OBJ_VAULT`).
    Vault,
    /// Append-only pubkey directory (`RPMB_OBJ_SDIR`).
    SlashingDir,
    /// Hot compact 25B/validator slashing watermark table (`RPMB_OBJ_SWM`).
    SlashingWatermarks,
}

impl StorageSlot {
    pub const fn object_id(self) -> &'static [u8] {
        match self {
            StorageSlot::Vault => RPMB_OBJ_VAULT,
            StorageSlot::SlashingDir => RPMB_OBJ_SDIR,
            StorageSlot::SlashingWatermarks => RPMB_OBJ_SWM,
        }
    }
}

/// Abstract persistent Secure Storage trait implemented by `tz-signer-ta`
/// exclusively over OP-TEE `ObjectStorageConstants::PrivateRpmb` (`TEE_STORAGE_PRIVATE_RPMB`).
///
/// Implementations MUST guarantee:
/// - Atomic replacement semantics on `commit_slot` (all-or-nothing durability per object).
/// - Strict anti-rollback persistence (no silent REE filesystem fallback).
/// - Synchronous flush before returning `Ok(())`.
pub trait SecureStorage {
    type Error;

    /// Loads one sealed RPMB object slot, returning `Ok(None)` if not yet created.
    fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, Self::Error>;

    /// Atomically persists one sealed RPMB object slot.
    /// `SignerEngine` NEVER releases any BLS signature unless `commit_slot(SlashingWatermarks, ...)` returns `Ok(())`.
    fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), Self::Error>;
}

/// Abstract cryptographic entropy source implemented by `tz-signer-ta` via `TEE_GenerateRandom`.
pub trait EntropySource {
    fn fill_random(&mut self, dest: &mut [u8]) -> Result<(), CryptoError>;
}

/// In-memory 3-slot `SecureStorage` harness ONLY available for host unit tests and spec test suites
/// (`#[cfg(any(test, feature = "test-utils"))]`). Never compiled into `tz-signer-ta` (`default-features = false`).
#[cfg(any(test, feature = "test-utils"))]
pub mod test_harness {
    use super::{EntropySource, SecureStorage, StorageSlot};
    use crate::crypto::CryptoError;
    use alloc::vec::Vec;
    use sha2::{Digest, Sha256};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MemoryStorageError;

    /// Deterministic 3-slot in-memory storage supporting per-slot fault injection
    /// for fail-closed commit and crash-recovery tests (`RT-03`).
    #[derive(Debug, Default, Clone)]
    pub struct MemoryStorage {
        vault: Option<Vec<u8>>,
        sdir: Option<Vec<u8>>,
        swm: Option<Vec<u8>>,
        pub vault_commits: u64,
        pub sdir_commits: u64,
        pub swm_commits: u64,
        /// Fails the next `commit_slot` call regardless of slot.
        pub fail_next_commit: bool,
        /// Fails the next `commit_slot` targeting a specific `StorageSlot`.
        pub fail_next_slot: Option<StorageSlot>,
        /// When `true`, `load_slot` returns `Err(MemoryStorageError)` (for `RT2-01` reload-failure tests).
        pub fail_load: bool,
    }

    impl MemoryStorage {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn total_commits(&self) -> u64 {
            self.vault_commits
                .saturating_add(self.sdir_commits)
                .saturating_add(self.swm_commits)
        }

        pub fn snapshot_slot(&self, slot: StorageSlot) -> Option<Vec<u8>> {
            match slot {
                StorageSlot::Vault => self.vault.clone(),
                StorageSlot::SlashingDir => self.sdir.clone(),
                StorageSlot::SlashingWatermarks => self.swm.clone(),
            }
        }

        pub fn overwrite_slot_raw(&mut self, slot: StorageSlot, data: Option<Vec<u8>>) {
            match slot {
                StorageSlot::Vault => self.vault = data,
                StorageSlot::SlashingDir => self.sdir = data,
                StorageSlot::SlashingWatermarks => self.swm = data,
            }
        }
    }

    impl SecureStorage for MemoryStorage {
        type Error = MemoryStorageError;

        fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, Self::Error> {
            if self.fail_load {
                return Err(MemoryStorageError);
            }
            Ok(self.snapshot_slot(slot))
        }

        fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), Self::Error> {
            if self.fail_next_commit {
                self.fail_next_commit = false;
                return Err(MemoryStorageError);
            }
            if self.fail_next_slot == Some(slot) {
                self.fail_next_slot = None;
                return Err(MemoryStorageError);
            }
            match slot {
                StorageSlot::Vault => {
                    self.vault = Some(data.to_vec());
                    self.vault_commits = self.vault_commits.saturating_add(1);
                }
                StorageSlot::SlashingDir => {
                    self.sdir = Some(data.to_vec());
                    self.sdir_commits = self.sdir_commits.saturating_add(1);
                }
                StorageSlot::SlashingWatermarks => {
                    self.swm = Some(data.to_vec());
                    self.swm_commits = self.swm_commits.saturating_add(1);
                }
            }
            Ok(())
        }
    }

    /// Deterministic SHA-256 CTR DRBG for reproducible unit/spec tests only.
    pub struct DeterministicTestRng {
        seed: [u8; 32],
        counter: u64,
    }

    impl DeterministicTestRng {
        pub fn new(seed: [u8; 32]) -> Self {
            Self { seed, counter: 0 }
        }
    }

    impl EntropySource for DeterministicTestRng {
        fn fill_random(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
            for chunk in dest.chunks_mut(32) {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_le_bytes());
                self.counter = self.counter.wrapping_add(1);
                let out = h.finalize();
                chunk.copy_from_slice(&out[..chunk.len()]);
            }
            Ok(())
        }
    }
}
