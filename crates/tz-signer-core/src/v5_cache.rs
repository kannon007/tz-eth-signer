//! On-demand `Zeroizing` pruned XMSS (`pcache`) and pruned VRF level-10 (`vrfcache`) RPMB I/O.

use alloc::vec::Vec;
use tz_signer_wire::TaError;
use zeroize::Zeroizing;

use crate::crypto::lean_vrf::VRF_LEVEL10_CACHE_MAX_LEN;
use crate::ledger::storage::{pcache_object_id, vrfcache_object_id, RawObjectState, SecureStorage};
use crate::v25_state::V25_PCACHE_MAX_LEN;
use crate::v5_store::write_and_verify_raw;

pub fn load_pcache<S: SecureStorage>(
    storage: &S,
    slot_id: u8,
) -> Result<Zeroizing<Vec<u8>>, TaError> {
    let id = pcache_object_id(slot_id);
    match storage.read_raw_object(&id) {
        Ok(RawObjectState::Present(raw)) if !raw.is_empty() && raw.len() <= V25_PCACHE_MAX_LEN => {
            Ok(Zeroizing::new(raw))
        }
        _ => Err(TaError::StorageError),
    }
}

pub fn write_pcache<S: SecureStorage>(
    storage: &mut S,
    slot_id: u8,
    cache: &[u8],
) -> Result<(), TaError> {
    if cache.is_empty() || cache.len() > V25_PCACHE_MAX_LEN {
        return Err(TaError::CapacityExceeded);
    }
    let id = pcache_object_id(slot_id);
    write_and_verify_raw(storage, &id, cache)
}

/// Loads the optional pruned VRF level-10 cache (`11 <= b <= 16`) for `slot_id`.
/// For `b <= 10`, returns an empty `Vec` without touching RPMB.
pub fn load_vrfcache<S: SecureStorage>(
    storage: &S,
    slot_id: u8,
    log_lifetime: u8,
) -> Result<Vec<u8>, TaError> {
    if log_lifetime <= 10 {
        return Ok(Vec::new());
    }
    let id = vrfcache_object_id(slot_id);
    match storage.read_raw_object(&id) {
        Ok(RawObjectState::Present(raw))
            if !raw.is_empty() && raw.len() <= VRF_LEVEL10_CACHE_MAX_LEN =>
        {
            Ok(raw)
        }
        _ => Err(TaError::StorageError),
    }
}

/// Persists the pruned VRF level-10 cache (`11 <= b <= 16`) for `slot_id`.
/// No-op when `cache` is empty (`b <= 10`).
pub fn write_vrfcache<S: SecureStorage>(
    storage: &mut S,
    slot_id: u8,
    cache: &[u8],
) -> Result<(), TaError> {
    if cache.is_empty() {
        return Ok(());
    }
    if cache.len() > VRF_LEVEL10_CACHE_MAX_LEN {
        return Err(TaError::CapacityExceeded);
    }
    let id = vrfcache_object_id(slot_id);
    write_and_verify_raw(storage, &id, cache)
}
