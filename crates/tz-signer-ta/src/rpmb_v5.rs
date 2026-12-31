//! V5 multi-object raw `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) I/O & RPMB write-counter
//! telemetry (`#![no_std]`, zero V5 crate dependencies).
//!
//! Always compiled across all 3 TA feature profiles (`""`, `experimental-suites`,
//! `experimental-suites,v25-dev-unlocked`) so V4 and experimental-locked builds can execute real
//! RPMB F4 mutual-exclusion probes via `tz_signer_core::ledger::storage::probe_v5_absent`.
//!
//! ## Estimated RPMB Payload-Frame Telemetry Units
//! `estimated_rpmb_payload_frames()` computes a deterministic software lower-bound estimate of
//! **256-byte RPMB payload frames** committed to `ObjectStorageConstants::PrivateRpmb`
//! (NOT the physical JEDEC eMMC hardware write counter, which also includes OP-TEE FAT/metadata
//! frames and MAC blocks):
//! - Each successful `write_raw_object` / `commit_slot` adds `ceil(data.len() / 256).max(1)`.
//! - Each successful `delete_raw_object` adds `1` metadata-deletion frame.
//!
//! Under V5 Clean-Slate hot signing, one atomic snapshot writes:
//! - `SWM_v5` (`4,105 B` = `17` frames)
//! - `ManifestV5` (`208 B` = `1` frame)
//! - `AnchorV5` (`48 B` = `1` frame)
//! yielding a deterministic single-batch `last_batch_est_rpmb_payload_frames = 19` frames.

use optee_utee::{
    DataFlag, ErrorKind, GenericObject, ObjectStorageConstants, PersistentObject, Whence,
};
use tz_signer_core::RawObjectState;

use crate::rpmb_ab::{ZeroizingBuf, RPMB_IO_CHUNK_BYTES};

/// JEDEC eMMC RPMB payload block size in bytes.
pub const RPMB_FRAME_BYTES: usize = 256;

/// Hard upper bound for any single V5 raw RPMB object (`64 KiB`), comfortably covering:
/// `Cold_v5 <= 16 KiB`, `Vault_v5 ~10 KiB`, `SDir_v5 ~6.4 KiB`, `SWM_v5 = 4,105 B`,
/// `pcache <= 1.3 KiB`, `Ceremony <= 580 B`, `Manifest = 208 B`, `BootSeal = 88 B`, `Anchor = 48 B`.
pub const MAX_RAW_V5_OBJECT_BYTES: usize = 64 * 1024;

pub fn is_corrupt_kind(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::CorruptObject | ErrorKind::CorruptObject2)
}

/// Converts a committed object payload length into a software `ceil(payload / 256)` lower-bound
/// estimate of 256-byte RPMB payload frames (NOT the physical JEDEC hardware write counter).
pub const fn estimated_payload_frames_for_len(len: usize) -> u64 {
    if len == 0 {
        return 1;
    }
    len.div_ceil(RPMB_FRAME_BYTES) as u64
}

pub fn write_all_chunked(
    obj: &mut PersistentObject,
    data: &[u8],
) -> core::result::Result<(), ErrorKind> {
    for chunk in data.chunks(RPMB_IO_CHUNK_BYTES) {
        obj.write(chunk).map_err(|e| e.kind())?;
    }
    Ok(())
}

/// Reads a raw named object from `TEE_STORAGE_PRIVATE_RPMB` without an A/B envelope.
///
/// Maps `TEE_ERROR_ITEM_NOT_FOUND` -> `RawObjectState::Missing`, corrupt/empty/oversized/EOF ->
/// `RawObjectState::Corrupt`, and scrubs temporary scratch buffers via `ZeroizingBuf`.
pub fn read_raw_object_optee(
    object_id: &[u8],
) -> core::result::Result<RawObjectState, ErrorKind> {
    #[cfg(feature = "v25-dev-unlocked")]
    crate::metrics_v5::sample_stack();

    if object_id.is_empty() {
        return Err(ErrorKind::BadParameters);
    }

    let mut obj = match PersistentObject::open(
        ObjectStorageConstants::PrivateRpmb,
        object_id,
        DataFlag::ACCESS_READ,
    ) {
        Ok(o) => o,
        Err(e) if e.kind() == ErrorKind::ItemNotFound => return Ok(RawObjectState::Missing),
        Err(e) if is_corrupt_kind(e.kind()) => return Ok(RawObjectState::Corrupt),
        Err(e) => return Err(e.kind()),
    };

    let expected_size = match obj.info() {
        Ok(info) => info.data_size(),
        Err(e) if is_corrupt_kind(e.kind()) => return Ok(RawObjectState::Corrupt),
        Err(e) => return Err(e.kind()),
    };
    if expected_size == 0 || expected_size > MAX_RAW_V5_OBJECT_BYTES {
        return Ok(RawObjectState::Corrupt);
    }

    let mut data = ZeroizingBuf::with_exact_cap(expected_size).map_err(|_| ErrorKind::OutOfMemory)?;
    let chunk_cap = expected_size.min(RPMB_IO_CHUNK_BYTES);
    let mut scratch = ZeroizingBuf::with_exact_cap(chunk_cap).map_err(|_| ErrorKind::OutOfMemory)?;
    scratch.0.resize(chunk_cap, 0);

    while data.0.len() < expected_size {
        let to_read = (expected_size - data.0.len()).min(chunk_cap);
        let n = match obj.read(&mut scratch.0[..to_read]) {
            Ok(n) => n as usize,
            Err(e) if is_corrupt_kind(e.kind()) => return Ok(RawObjectState::Corrupt),
            Err(e) => return Err(e.kind()),
        };
        if n == 0 {
            return Ok(RawObjectState::Corrupt);
        }
        data.0.extend_from_slice(&scratch.0[..n]);
    }

    Ok(RawObjectState::Present(data.into_inner()))
}

/// Writes or creates a raw named object in `TEE_STORAGE_PRIVATE_RPMB`, strictly propagating
/// `truncate()` errors and advancing `write_counter` by exact 256-byte RPMB frames written.
pub fn write_raw_object_optee(
    object_id: &[u8],
    data: &[u8],
    write_counter: &mut u64,
) -> core::result::Result<(), ErrorKind> {
    #[cfg(feature = "v25-dev-unlocked")]
    crate::metrics_v5::sample_stack();

    if object_id.is_empty() || data.is_empty() {
        return Err(ErrorKind::BadParameters);
    }
    if data.len() > MAX_RAW_V5_OBJECT_BYTES {
        return Err(ErrorKind::ExcessData);
    }

    match PersistentObject::open(
        ObjectStorageConstants::PrivateRpmb,
        object_id,
        DataFlag::ACCESS_READ | DataFlag::ACCESS_WRITE,
    ) {
        Ok(mut obj) => {
            let prev_size = obj.info().map_err(|e| e.kind())?.data_size();
            obj.seek(0, Whence::DataSeekSet).map_err(|e| e.kind())?;
            write_all_chunked(&mut obj, data)?;
            if data.len() < prev_size {
                let new_len = u32::try_from(data.len()).map_err(|_| ErrorKind::ExcessData)?;
                obj.truncate(new_len).map_err(|e| e.kind())?;
            }
        }
        Err(e) if e.kind() == ErrorKind::ItemNotFound || is_corrupt_kind(e.kind()) => {
            let flags = DataFlag::ACCESS_READ
                | DataFlag::ACCESS_WRITE
                | DataFlag::ACCESS_WRITE_META
                | DataFlag::OVERWRITE;
            let first_chunk = data.len().min(RPMB_IO_CHUNK_BYTES);
            let mut obj = PersistentObject::create(
                ObjectStorageConstants::PrivateRpmb,
                object_id,
                flags,
                None,
                &data[..first_chunk],
            )
            .map_err(|e| e.kind())?;
            if first_chunk < data.len() {
                let offset = i32::try_from(first_chunk).map_err(|_| ErrorKind::Overflow)?;
                obj.seek(offset, Whence::DataSeekSet).map_err(|e| e.kind())?;
                write_all_chunked(&mut obj, &data[first_chunk..])?;
            }
        }
        Err(e) => return Err(e.kind()),
    }

    *write_counter = write_counter.saturating_add(estimated_payload_frames_for_len(data.len()));
    Ok(())
}

/// Atomically deletes a raw named object from `TEE_STORAGE_PRIVATE_RPMB` (idempotent if absent).
pub fn delete_raw_object_optee(
    object_id: &[u8],
    write_counter: &mut u64,
) -> core::result::Result<(), ErrorKind> {
    #[cfg(feature = "v25-dev-unlocked")]
    crate::metrics_v5::sample_stack();

    if object_id.is_empty() {
        return Err(ErrorKind::BadParameters);
    }

    match PersistentObject::open(
        ObjectStorageConstants::PrivateRpmb,
        object_id,
        DataFlag::ACCESS_WRITE_META,
    ) {
        Ok(obj) => {
            obj.close_and_delete().map_err(|e| e.kind())?;
            *write_counter = write_counter.saturating_add(1);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::ItemNotFound => Ok(()),
        Err(e) => Err(e.kind()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpmb_frame_accounting_matches_v5_object_sizes() {
        assert_eq!(estimated_payload_frames_for_len(48), 1); // AnchorV5
        assert_eq!(estimated_payload_frames_for_len(88), 1); // BootSeal
        assert_eq!(estimated_payload_frames_for_len(208), 1); // ManifestV5
        assert_eq!(estimated_payload_frames_for_len(580), 3); // V25ProductionCeremony
        assert_eq!(estimated_payload_frames_for_len(4105), 17); // SwmTableV5
        assert_eq!(estimated_payload_frames_for_len(16384), 64); // ColdV5 ceiling
        // Hot-sign single batch = SWM(17) + Manifest(1) + Anchor(1) = 19 frames.
        assert_eq!(
            estimated_payload_frames_for_len(4105)
                + estimated_payload_frames_for_len(208)
                + estimated_payload_frames_for_len(48),
            19
        );
    }
}
