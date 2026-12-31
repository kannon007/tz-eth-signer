use alloc::vec::Vec;
use tz_signer_wire::TaError;

use crate::crypto::CryptoError;

/// Persistent RPMB object ID for V4 cold vault (`tz_signer_vault_v4`).
pub const RPMB_OBJ_VAULT: &[u8] = b"tz_signer_vault_v4";
/// Persistent RPMB object ID for V4 append-only dual-key directory (`tz_signer_sdir_v4`).
pub const RPMB_OBJ_SDIR: &[u8] = b"tz_signer_sdir_v4";
/// Persistent RPMB object ID for V4 hot ledger (`tz_signer_swm_v4`).
pub const RPMB_OBJ_SWM: &[u8] = b"tz_signer_swm_v4";

/// V5 RPMB object identifiers (always visible for bidirectional F4 disk mutual exclusion).
pub const V5_OBJ_BOOT_SEAL_A: &[u8] = b"tz_signer_boot_seal_a";
pub const V5_OBJ_BOOT_SEAL_B: &[u8] = b"tz_signer_boot_seal_b";
pub const V5_OBJ_VAULT_A: &[u8] = b"tz_signer_vault_v5_a";
pub const V5_OBJ_VAULT_B: &[u8] = b"tz_signer_vault_v5_b";
pub const V5_OBJ_SDIR_A: &[u8] = b"tz_signer_sdir_v5_a";
pub const V5_OBJ_SDIR_B: &[u8] = b"tz_signer_sdir_v5_b";
pub const V5_OBJ_SWM_A: &[u8] = b"tz_signer_swm_v5_a";
pub const V5_OBJ_SWM_B: &[u8] = b"tz_signer_swm_v5_b";
pub const V5_OBJ_COLD_A: &[u8] = b"tz_signer_cold_v5_a";
pub const V5_OBJ_COLD_B: &[u8] = b"tz_signer_cold_v5_b";
pub const V5_OBJ_MANIFEST_A: &[u8] = b"tz_signer_manifest_v5_a";
pub const V5_OBJ_MANIFEST_B: &[u8] = b"tz_signer_manifest_v5_b";
pub const V5_OBJ_ANCHOR: &[u8] = b"tz_signer_v5_anchor";
pub const V5_OBJ_FREEZE_BUNDLE: &[u8] = b"tz_signer_v5_freeze_bundle";
pub const V5_OBJ_CEREMONY_A: &[u8] = b"tz_signer_v5_ceremony_a";
pub const V5_OBJ_CEREMONY_B: &[u8] = b"tz_signer_v5_ceremony_b";
pub const V5_PCACHE_SLOT_COUNT: u8 = 48;

/// All fixed V5 and legacy `tz5_*` / `tz_signer_v25_*` object keys probed by V4 `open()` (F4).
pub const V5_F4_PROBE_OBJECTS: &[&[u8]] = &[
    V5_OBJ_BOOT_SEAL_A,
    V5_OBJ_BOOT_SEAL_B,
    V5_OBJ_VAULT_A,
    V5_OBJ_VAULT_B,
    V5_OBJ_SDIR_A,
    V5_OBJ_SDIR_B,
    V5_OBJ_SWM_A,
    V5_OBJ_SWM_B,
    V5_OBJ_COLD_A,
    V5_OBJ_COLD_B,
    V5_OBJ_MANIFEST_A,
    V5_OBJ_MANIFEST_B,
    V5_OBJ_ANCHOR,
    V5_OBJ_FREEZE_BUNDLE,
    b"tz_signer_anchor_v5",
    V5_OBJ_CEREMONY_A,
    V5_OBJ_CEREMONY_B,
    b"tz5_anchor",
    b"tz5_permit",
    b"tz5_directory",
    b"tz5_manifest_a",
    b"tz5_manifest_b",
    b"tz5_hot_a",
    b"tz5_hot_b",
    b"tz5_cold_a",
    b"tz5_cold_b",
    b"tz_signer_v25_policy",
    b"tz_signer_v25_policy_a",
    b"tz_signer_v25_policy_b",
    b"tz_signer_v25_registry",
    b"tz_signer_v25_registry_a",
    b"tz_signer_v25_registry_b",
    b"tz_signer_v25_state",
    b"tz_signer_v25_state_a",
    b"tz_signer_v25_state_b",
    b"tz_signer_v25_ceremony",
    b"tz_signer_v25_ceremony_a",
    b"tz_signer_v25_ceremony_b",
];

/// Formats `tz_signer_v5_pcache_{slot_id:02}` into a fixed 22-byte stack array (`#![no_std]`).
pub const fn pcache_object_id(slot_id: u8) -> [u8; 22] {
    let mut out = *b"tz_signer_v5_pcache_00";
    out[20] = b'0' + (slot_id / 10);
    out[21] = b'0' + (slot_id % 10);
    out
}

/// Formats `tz_signer_v5_vrfcache_{slot_id:02}` into a fixed 24-byte stack array (`#![no_std]`).
pub const fn vrfcache_object_id(slot_id: u8) -> [u8; 24] {
    let mut out = *b"tz_signer_v5_vrfcache_00";
    out[22] = b'0' + (slot_id / 10);
    out[23] = b'0' + (slot_id % 10);
    out
}

/// Raw named RPMB object probe result for V5 single-anchor and F4 mutual-exclusion checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawObjectState {
    Missing,
    Present(Vec<u8>),
    Corrupt,
}

/// Crash-safe 3-object V4 `PrivateRpmb` partition.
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

    /// Reads a raw named RPMB object (`Missing`, `Present(bytes)`, or `Corrupt`).
    fn read_raw_object(&self, _object_id: &[u8]) -> Result<RawObjectState, Self::Error> {
        Ok(RawObjectState::Missing)
    }

    /// Writes a raw named RPMB object. Returns `None` if unsupported (fail-closed -> `StorageError`).
    fn write_raw_object(
        &mut self,
        _object_id: &[u8],
        _data: &[u8],
    ) -> Option<Result<(), Self::Error>> {
        None
    }

    /// Deletes a raw named RPMB object if supported.
    fn delete_raw_object(&mut self, _object_id: &[u8]) -> Option<Result<(), Self::Error>> {
        None
    }

    /// Optional software lower-bound estimate of 256-byte RPMB payload frames written
    /// (`ceil(payload_bytes / 256)` per commit; NOT the physical JEDEC hardware write counter).
    fn estimated_rpmb_payload_frames(&self) -> Option<u64> {
        None
    }
}

/// Bidirectional F4 mutual exclusion check for V4 builds (default & experimental-locked):
/// rejects with `TaError::StorageError` if ANY V5 or legacy `tz5_*` / `tz_signer_v25_*` object
/// is present, corrupt, or returns a read error.
pub fn probe_v5_absent<S: SecureStorage>(storage: &S) -> Result<(), TaError> {
    for &id in V5_F4_PROBE_OBJECTS {
        match storage.read_raw_object(id) {
            Ok(RawObjectState::Missing) => {}
            _ => return Err(TaError::StorageError),
        }
    }
    for slot in 0..V5_PCACHE_SLOT_COUNT {
        let id = pcache_object_id(slot);
        match storage.read_raw_object(&id) {
            Ok(RawObjectState::Missing) => {}
            _ => return Err(TaError::StorageError),
        }
        let vid = vrfcache_object_id(slot);
        match storage.read_raw_object(&vid) {
            Ok(RawObjectState::Missing) => {}
            _ => return Err(TaError::StorageError),
        }
    }
    Ok(())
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
pub use crate::ledger::test_storage as test_harness;
