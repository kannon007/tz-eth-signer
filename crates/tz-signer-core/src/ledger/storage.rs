use alloc::vec::Vec;

use crate::crypto::CryptoError;

/// Persistent RPMB object ID for cold vault (`tz_signer_vault_v4`: written ONLY on `CMD_INIT`/`CMD_ADMIN`/`CMD_FINALIZE_TREE(Top|Vrf)`).
pub const RPMB_OBJ_VAULT: &[u8] = b"tz_signer_vault_v4";
/// Persistent RPMB object ID for append-only dual-key directory (`tz_signer_sdir_v4`).
pub const RPMB_OBJ_SDIR: &[u8] = b"tz_signer_sdir_v4";
/// Persistent RPMB object ID for fixed 84B/validator hot ledger (`tz_signer_swm_v4` — ONLY object written on `CMD_SIGN_BATCH`).
pub const RPMB_OBJ_SWM: &[u8] = b"tz_signer_swm_v4";

/// Crash-safe 3-object `PrivateRpmb` partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageSlot {
    Vault,
    SlashingDir,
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

/// Abstract persistent Secure Storage trait implemented by `tz-signer-ta` over `TEE_STORAGE_PRIVATE_RPMB`.
pub trait SecureStorage {
    type Error;

    fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, Self::Error>;
    fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), Self::Error>;
}

/// Abstract cryptographic entropy source implemented by `tz-signer-ta` via `TEE_GenerateRandom`.
pub trait EntropySource {
    fn fill_random(&mut self, dest: &mut [u8]) -> Result<(), CryptoError>;
}

/// Hardware monotonic clock isolated from Linux REE (`TEE_GetSystemTime` / `CNTPCT_EL0` in OP-TEE).
pub trait MonotonicClock {
    /// Returns strictly non-decreasing Secure World boot-relative milliseconds.
    fn now_ms(&self) -> u64;
}

#[cfg(any(test, feature = "test-utils"))]
pub mod test_harness {
    use super::{EntropySource, MonotonicClock, SecureStorage, StorageSlot};
    use crate::crypto::CryptoError;
    use alloc::vec::Vec;
    use core::cell::Cell;
    use sha2::{Digest, Sha256};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MemoryStorageError;

    /// Deterministic 3-slot in-memory storage with per-slot fault injection for crash/fail-closed tests.
    #[derive(Debug, Default, Clone)]
    pub struct MemoryStorage {
        vault: Option<Vec<u8>>,
        sdir: Option<Vec<u8>>,
        swm: Option<Vec<u8>>,
        pub vault_commits: u64,
        pub sdir_commits: u64,
        pub swm_commits: u64,
        pub fail_next_commit: bool,
        pub fail_next_slot: Option<StorageSlot>,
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

    /// Deterministic SHA-256 CTR DRBG for reproducible unit & spec tests.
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

    /// Controllable monotonic millisecond clock for burst-guard tests.
    #[derive(Debug, Default)]
    pub struct TestMonotonicClock {
        ms: Cell<u64>,
    }

    impl TestMonotonicClock {
        pub fn new(start_ms: u64) -> Self {
            Self { ms: Cell::new(start_ms) }
        }

        pub fn advance_ms(&self, delta: u64) {
            self.ms.set(self.ms.get().saturating_add(delta));
        }

        pub fn set_ms(&self, val: u64) {
            self.ms.set(val);
        }
    }

    impl MonotonicClock for TestMonotonicClock {
        fn now_ms(&self) -> u64 {
            self.ms.get()
        }
    }
}
