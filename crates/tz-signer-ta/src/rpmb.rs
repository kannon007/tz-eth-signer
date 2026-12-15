//! OP-TEE `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) backend for crash-atomic A/B ping-pong
//! `RpmbStorage`.

use alloc::vec::Vec;

use optee_utee::{
    DataFlag, ErrorKind, GenericObject, ObjectStorageConstants, PersistentObject, Whence,
};
use tz_signer_core::{SecureStorage, StorageSlot};

use crate::rpmb_ab::{
    AbError, AbStorage, RawReadOutcome, RawSlotBackend, Side, ZeroizingBuf,
    MAX_RPMB_ENVELOPE_BYTES, RPMB_IO_CHUNK_BYTES,
};

fn is_corrupt_kind(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::CorruptObject | ErrorKind::CorruptObject2)
}

fn write_all_chunked(
    obj: &mut PersistentObject,
    data: &[u8],
) -> core::result::Result<(), ErrorKind> {
    for chunk in data.chunks(RPMB_IO_CHUNK_BYTES) {
        obj.write(chunk).map_err(|e| e.kind())?;
    }
    Ok(())
}

/// Raw OP-TEE persistent-object backend strictly bound to `ObjectStorageConstants::PrivateRpmb`.
pub struct OpteeRpmbBackend;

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
                Ok(())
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
                Ok(())
            }
            Err(e) => Err(e.kind()),
        }
    }
}

/// SecureStorage implementation backed exclusively by crash-atomic A/B `TEE_STORAGE_PRIVATE_RPMB`.
///
/// Persists 3 logical slots across 6 ping-pong RPMB objects:
/// - `tz_signer_vault_v4_{a,b}`: cold chain-locked vault, admin quorum, validator seeds, VRF roots.
/// - `tz_signer_sdir_v4_{a,b}`: append-only dual-key directory.
/// - `tz_signer_swm_v4_{a,b}`: hot fixed `84 B`/validator ledger (ONLY slot written on `CMD_SIGN_BATCH`).
pub struct RpmbStorage {
    inner: AbStorage<OpteeRpmbBackend>,
}

impl RpmbStorage {
    pub fn new() -> Self {
        Self { inner: AbStorage::new(OpteeRpmbBackend) }
    }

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
}
