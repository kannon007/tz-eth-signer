//! OP-TEE `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) backend for crash-atomic V4 A/B ping-pong
//! slots and V5 raw multi-object persistence + F4 mutual-exclusion probes.

use alloc::vec::Vec;

use optee_utee::{
    DataFlag, ErrorKind, GenericObject, ObjectStorageConstants, PersistentObject, Whence,
};
use tz_signer_core::{RawObjectState, SecureStorage, StorageSlot};

#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::rpmb_ab::Side;
use crate::rpmb_ab::{
    AbError, AbStorage, RawReadOutcome, RawSlotBackend, ZeroizingBuf, MAX_RPMB_ENVELOPE_BYTES,
    RPMB_IO_CHUNK_BYTES,
};
use crate::rpmb_v5::{
    delete_raw_object_optee, estimated_payload_frames_for_len, is_corrupt_kind,
    read_raw_object_optee, write_all_chunked, write_raw_object_optee,
};

/// Raw OP-TEE persistent-object backend strictly bound to `ObjectStorageConstants::PrivateRpmb`.
pub struct OpteeRpmbBackend {
    estimated_payload_frames_written: u64,
}

impl OpteeRpmbBackend {
    pub const fn new() -> Self {
        Self {
            estimated_payload_frames_written: 0,
        }
    }

    pub const fn estimated_payload_frames_written(&self) -> u64 {
        self.estimated_payload_frames_written
    }

    pub fn read_raw_v5(&self, object_id: &[u8]) -> core::result::Result<RawObjectState, ErrorKind> {
        read_raw_object_optee(object_id)
    }

    pub fn write_raw_v5(
        &mut self,
        object_id: &[u8],
        data: &[u8],
    ) -> core::result::Result<(), ErrorKind> {
        write_raw_object_optee(object_id, data, &mut self.estimated_payload_frames_written)
    }

    pub fn delete_raw_v5(&mut self, object_id: &[u8]) -> core::result::Result<(), ErrorKind> {
        delete_raw_object_optee(object_id, &mut self.estimated_payload_frames_written)
    }
}

impl RawSlotBackend for OpteeRpmbBackend {
    type Error = ErrorKind;

    fn map_ab_error(err: AbError) -> Self::Error {
        match err {
            AbError::ExcessData => ErrorKind::ExcessData,
            AbError::OutOfMemory => ErrorKind::OutOfMemory,
            AbError::CorruptObject => ErrorKind::CorruptObject,
            AbError::Overflow => ErrorKind::Overflow,
        }
    }

    fn read_raw(&self, object_id: &[u8]) -> core::result::Result<RawReadOutcome, Self::Error> {
        #[cfg(feature = "v25-dev-unlocked")]
        crate::metrics_v5::sample_stack();

        let mut obj = match PersistentObject::open(
            ObjectStorageConstants::PrivateRpmb,
            object_id,
            DataFlag::ACCESS_READ,
        ) {
            Ok(o) => o,
            Err(e) if e.kind() == ErrorKind::ItemNotFound => return Ok(RawReadOutcome::Missing),
            Err(e) if is_corrupt_kind(e.kind()) => return Ok(RawReadOutcome::Corrupt),
            Err(e) => return Err(e.kind()),
        };

        let expected_size = match obj.info() {
            Ok(info) => info.data_size(),
            Err(e) if is_corrupt_kind(e.kind()) => return Ok(RawReadOutcome::Corrupt),
            Err(e) => return Err(e.kind()),
        };
        if expected_size == 0 || expected_size > MAX_RPMB_ENVELOPE_BYTES {
            return Ok(RawReadOutcome::Corrupt);
        }

        let mut data = ZeroizingBuf::with_exact_cap(expected_size).map_err(Self::map_ab_error)?;
        let chunk_cap = expected_size.min(RPMB_IO_CHUNK_BYTES);
        let mut scratch = ZeroizingBuf::with_exact_cap(chunk_cap).map_err(Self::map_ab_error)?;
        scratch.0.resize(chunk_cap, 0);

        while data.0.len() < expected_size {
            let to_read = (expected_size - data.0.len()).min(chunk_cap);
            let n = match obj.read(&mut scratch.0[..to_read]) {
                Ok(n) => n as usize,
                Err(e) if is_corrupt_kind(e.kind()) => return Ok(RawReadOutcome::Corrupt),
                Err(e) => return Err(e.kind()),
            };
            if n == 0 {
                return Ok(RawReadOutcome::Corrupt);
            }
            data.0.extend_from_slice(&scratch.0[..n]);
        }
        Ok(RawReadOutcome::Data(data))
    }

    fn write_raw(&mut self, object_id: &[u8], data: &[u8]) -> core::result::Result<(), Self::Error> {
        #[cfg(feature = "v25-dev-unlocked")]
        crate::metrics_v5::sample_stack();

        // Target is ALWAYS the INACTIVE A/B object (`*_a` or `*_b`), leaving the active generation
        // untouched throughout write + truncate.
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
                    // Strictly propagate truncate errors — never discard!
                    obj.truncate(new_len).map_err(|e| e.kind())?;
                }
            }
            Err(e) if e.kind() == ErrorKind::ItemNotFound || is_corrupt_kind(e.kind()) => {
                // Create (or overwrite corrupt inactive side) without touching the active side.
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
                    // GP TEE spec sets data position to 0 after create(initial_data); seek past it.
                    let offset = i32::try_from(first_chunk).map_err(|_| ErrorKind::Overflow)?;
                    obj.seek(offset, Whence::DataSeekSet).map_err(|e| e.kind())?;
                    write_all_chunked(&mut obj, &data[first_chunk..])?;
                }
            }
            Err(e) => return Err(e.kind()),
        }

        self.estimated_payload_frames_written = self
            .estimated_payload_frames_written
            .saturating_add(estimated_payload_frames_for_len(data.len()));
        Ok(())
    }
}

/// `SecureStorage` implementation backed exclusively by `TEE_STORAGE_PRIVATE_RPMB`:
/// - V4 A/B ping-pong slots (`tz_signer_{vault,sdir,swm}_v4_{a,b}`).
/// - Raw named object I/O for V5 multi-object persistence and bidirectional F4 probes.
/// - Deterministic 256-byte RPMB data-frame write counter telemetry.
pub struct RpmbStorage {
    inner: AbStorage<OpteeRpmbBackend>,
}

impl RpmbStorage {
    pub fn new() -> Self {
        Self {
            inner: AbStorage::new(OpteeRpmbBackend::new()),
        }
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    pub fn slot_state(&self, slot: StorageSlot) -> (u64, Option<Side>) {
        self.inner.slot_state(slot)
    }
}

impl SecureStorage for RpmbStorage {
    type Error = ErrorKind;

    fn load_slot(&self, slot: StorageSlot) -> core::result::Result<Option<Vec<u8>>, Self::Error> {
        self.inner.load_slot(slot)
    }

    fn commit_slot(
        &mut self,
        slot: StorageSlot,
        data: &[u8],
    ) -> core::result::Result<(), Self::Error> {
        self.inner.commit_slot(slot, data)
    }

    fn read_raw_object(
        &self,
        object_id: &[u8],
    ) -> core::result::Result<RawObjectState, Self::Error> {
        self.inner.backend().read_raw_v5(object_id)
    }

    fn write_raw_object(
        &mut self,
        object_id: &[u8],
        data: &[u8],
    ) -> Option<core::result::Result<(), Self::Error>> {
        Some(self.inner.backend_mut().write_raw_v5(object_id, data))
    }

    fn delete_raw_object(
        &mut self,
        object_id: &[u8],
    ) -> Option<core::result::Result<(), Self::Error>> {
        Some(self.inner.backend_mut().delete_raw_v5(object_id))
    }

    fn estimated_rpmb_payload_frames(&self) -> Option<u64> {
        Some(self.inner.backend().estimated_payload_frames_written())
    }
}
