//! In-memory deterministic `SecureStorage`, DRBG, and monotonic clock for zero-mock tests.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::Cell;
use sha2::{Digest, Sha256};

use super::storage::{EntropySource, MonotonicClock, RawObjectState, SecureStorage, StorageSlot};
use crate::crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStorageError;

/// Deterministic V4 + V5 raw-object in-memory storage with per-slot/per-object fault injection.
#[derive(Debug, Default, Clone)]
pub struct MemoryStorage {
    vault: Option<Vec<u8>>,
    sdir: Option<Vec<u8>>,
    swm: Option<Vec<u8>>,
    raw_objects: BTreeMap<Vec<u8>, RawObjectState>,
    pub vault_commits: u64,
    pub sdir_commits: u64,
    pub swm_commits: u64,
    pub raw_write_counter: u64,
    pub raw_writes_by_id: BTreeMap<Vec<u8>, u64>,
    pub fail_next_commit: bool,
    pub fail_next_slot: Option<StorageSlot>,
    pub fail_load: bool,
    pub fail_next_raw_write: Option<Vec<u8>>,
    /// Number of matching `fail_next_raw_write` writes to let succeed before injecting failure.
    pub fail_next_raw_write_skip: u64,
    pub fail_next_raw_read: Option<Vec<u8>>,
    /// If set, fails `read_raw_object(id)` once `raw_write_count(id) == target_write_count`.
    pub fail_raw_read_at_write_count: Option<(Vec<u8>, u64)>,
    /// If set, corrupts the written bytes on the next write to this object ID (simulating torn flash).
    pub corrupt_on_next_raw_write: Option<Vec<u8>>,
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

    pub fn snapshot_raw(&self, id: &[u8]) -> Option<Vec<u8>> {
        match self.raw_objects.get(id) {
            Some(RawObjectState::Present(b)) => Some(b.clone()),
            _ => None,
        }
    }

    pub fn raw_state(&self, id: &[u8]) -> RawObjectState {
        self.raw_objects
            .get(id)
            .cloned()
            .unwrap_or(RawObjectState::Missing)
    }

    pub fn overwrite_raw(&mut self, id: &[u8], state: RawObjectState) {
        if matches!(state, RawObjectState::Missing) {
            self.raw_objects.remove(id);
        } else {
            self.raw_objects.insert(id.to_vec(), state);
        }
    }

    pub fn raw_write_count(&self, id: &[u8]) -> u64 {
        self.raw_writes_by_id.get(id).copied().unwrap_or(0)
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
        self.raw_write_counter = self.raw_write_counter.saturating_add(1);
        Ok(())
    }

    fn read_raw_object(&self, object_id: &[u8]) -> Result<RawObjectState, Self::Error> {
        if self.fail_load {
            return Err(MemoryStorageError);
        }
        if self
            .fail_next_raw_read
            .as_deref()
            .is_some_and(|target| target == object_id)
        {
            return Err(MemoryStorageError);
        }
        if let Some((ref target, at_count)) = self.fail_raw_read_at_write_count {
            if target.as_slice() == object_id && self.raw_write_count(object_id) == at_count {
                return Err(MemoryStorageError);
            }
        }
        Ok(self.raw_state(object_id))
    }

    fn write_raw_object(
        &mut self,
        object_id: &[u8],
        data: &[u8],
    ) -> Option<Result<(), Self::Error>> {
        if self.fail_next_commit {
            self.fail_next_commit = false;
            return Some(Err(MemoryStorageError));
        }
        if self
            .fail_next_raw_write
            .as_deref()
            .is_some_and(|target| target == object_id)
        {
            if self.fail_next_raw_write_skip > 0 {
                self.fail_next_raw_write_skip -= 1;
            } else {
                self.fail_next_raw_write = None;
                return Some(Err(MemoryStorageError));
            }
        }
        let stored = if self
            .corrupt_on_next_raw_write
            .as_deref()
            .is_some_and(|target| target == object_id)
        {
            self.corrupt_on_next_raw_write = None;
            let mut bad = data.to_vec();
            if let Some(first) = bad.first_mut() {
                *first ^= 0xFF;
            }
            RawObjectState::Present(bad)
        } else {
            RawObjectState::Present(data.to_vec())
        };
        self.raw_objects.insert(object_id.to_vec(), stored);
        self.raw_write_counter = self.raw_write_counter.saturating_add(1);
        *self.raw_writes_by_id.entry(object_id.to_vec()).or_insert(0) += 1;
        Some(Ok(()))
    }

    fn delete_raw_object(&mut self, object_id: &[u8]) -> Option<Result<(), Self::Error>> {
        self.raw_objects.remove(object_id);
        self.raw_write_counter = self.raw_write_counter.saturating_add(1);
        Some(Ok(()))
    }

    fn estimated_rpmb_payload_frames(&self) -> Option<u64> {
        Some(self.raw_write_counter)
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
