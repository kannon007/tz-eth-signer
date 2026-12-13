#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use optee_utee::prelude::*;
use optee_utee::{
    DataFlag, ErrorKind, GenericObject, ObjectStorageConstants, PersistentObject, Random, Result,
    Whence,
};
use tz_signer_core::crypto::CryptoError;
use tz_signer_core::engine::SignerEngine;
use tz_signer_core::policy::compute_admin_set_hash;
use tz_signer_core::storage::{EntropySource, SecureStorage, StorageSlot};
use tz_signer_wire::codec::MAX_WIRE_MESSAGE_SIZE;
use tz_signer_wire::{
    AdminResponse, InitRequest, InitResponse, TaResult, WireDecode, CMD_ADMIN, CMD_INIT,
};
use zeroize::Zeroize;

/// Hard upper bound on any single RPMB persistent object read or written by the TA (`RT4-03`).
/// Aligns with Linux `MMC_IOC_MAX_BYTES` (`512 KiB`) and generously exceeds max 4,096-record capacity.
const MAX_RPMB_OBJECT_BYTES: usize = 512 * 1024;
/// Per-call `TEE_ReadObjectData` chunk size (`RT4-03`): 16 KiB stays well below embedded SDHCI
/// `64 KiB` DMA limits and Linux `MMC_IOC_MAX_BYTES`.
const RPMB_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Heap scratch buffer that always zeroizes on drop (including early `?` error returns).
struct ZeroizingBuf(Vec<u8>);

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// SecureStorage backend bound EXCLUSIVELY to `TEE_STORAGE_PRIVATE_RPMB` (`RT-03` 3-object split).
///
/// Manages three crash-consistent RPMB objects:
/// - `tz_signer_vault_v2` (cold: metadata, policy, `admin_nonce`, X25519 import SK, BLS keys)
/// - `tz_signer_sdir_v2` (append-only 48B validator pubkey directory)
/// - `tz_signer_swm_v2` (hot: compact 25B/validator watermarks — ONLY object written on `CMD_SIGN_BATCH`)
///
/// SECURITY INVARIANT:
/// - NEVER uses `ObjectStorageConstants::Private` or `ObjectStorageConstants::PrivateRee`.
/// - If RPMB is unavailable, corrupted, or out of space, returns `Err(...)` and fails closed.
/// - Existing objects are updated in-place (`open + seek(0) + write`, `RT4-01`) for single-FAT-flip
///   crash atomicity without OP-TEE `OVERWRITE` delete-then-rename windows.
struct RpmbStorage;

impl SecureStorage for RpmbStorage {
    type Error = ErrorKind;

    fn load_slot(&self, slot: StorageSlot) -> core::result::Result<Option<Vec<u8>>, Self::Error> {
        match PersistentObject::open(
            ObjectStorageConstants::PrivateRpmb,
            slot.object_id(),
            DataFlag::ACCESS_READ,
        ) {
            Ok(mut obj) => {
                let expected_size = obj.info().map_err(|e| e.kind())?.data_size();
                if expected_size > MAX_RPMB_OBJECT_BYTES {
                    return Err(ErrorKind::ExcessData);
                }
                let mut data = Vec::new();
                if expected_size == 0 {
                    return Ok(Some(data));
                }
                data.try_reserve_exact(expected_size)
                    .map_err(|_| ErrorKind::OutOfMemory)?;

                // RT4-03: Bounded 16 KiB chunked read loop (avoids single giant TEE_ReadObjectData
                // exceeding embedded SDHCI DMA limits) with automatic zeroization on drop.
                let chunk_cap = expected_size.min(RPMB_READ_CHUNK_BYTES);
                let mut scratch = ZeroizingBuf(Vec::new());
                scratch
                    .0
                    .try_reserve_exact(chunk_cap)
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                scratch.0.resize(chunk_cap, 0);

                while data.len() < expected_size {
                    let to_read = (expected_size - data.len()).min(chunk_cap);
                    let n = match obj.read(&mut scratch.0[..to_read]) {
                        Ok(n) => n as usize,
                        Err(e) => {
                            data.zeroize();
                            return Err(e.kind());
                        }
                    };
                    if n == 0 {
                        data.zeroize();
                        return Err(ErrorKind::CorruptObject);
                    }
                    data.extend_from_slice(&scratch.0[..n]);
                }
                Ok(Some(data))
            }
            Err(e) if e.kind() == ErrorKind::ItemNotFound => Ok(None),
            Err(e) => Err(e.kind()),
        }
    }

    fn commit_slot(
        &mut self,
        slot: StorageSlot,
        data: &[u8],
    ) -> core::result::Result<(), Self::Error> {
        if data.len() > MAX_RPMB_OBJECT_BYTES {
            return Err(ErrorKind::ExcessData);
        }

        // RT4-01: Crash-atomic in-place RPMB update for existing objects.
        // OP-TEE 4.11.0 `TEE_CreatePersistentObject(..., OVERWRITE)` deletes the live FAT entry
        // and then renames `.tmp` in two separate RPMB writes, creating a crash window where an
        // existing object could vanish. Opening (`ACCESS_READ | ACCESS_WRITE`), seeking to 0, and
        // calling `write(data)` flips the live FAT entry in a single atomic 256-byte RPMB sector
        // write (also reducing hot-path `swm` RPMB traffic from 19 -> 14 frames/commit).
        // If the object shrank (only possible for self-delimiting `VaultState` after `DisableKey`
        // or policy allowlist contraction), best-effort `truncate` reclaims trailing bytes; even
        // if power drops before `truncate`, `VaultState::decode_vault` parses its exact length.
        match PersistentObject::open(
            ObjectStorageConstants::PrivateRpmb,
            slot.object_id(),
            DataFlag::ACCESS_READ | DataFlag::ACCESS_WRITE,
        ) {
            Ok(mut obj) => {
                let prev_size = obj.info().map_err(|e| e.kind())?.data_size();
                obj.seek(0, Whence::DataSeekSet).map_err(|e| e.kind())?;
                obj.write(data).map_err(|e| e.kind())?;
                if data.len() < prev_size {
                    let _ = obj.truncate(data.len() as u32);
                }
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::ItemNotFound => {
                // First-time creation: object does not exist yet, so `OVERWRITE` skips delete
                // and commits the new object atomically in RPMB.
                let flags = DataFlag::ACCESS_READ
                    | DataFlag::ACCESS_WRITE
                    | DataFlag::ACCESS_WRITE_META
                    | DataFlag::OVERWRITE;

                let _obj = PersistentObject::create(
                    ObjectStorageConstants::PrivateRpmb,
                    slot.object_id(),
                    flags,
                    None,
                    data,
                )
                .map_err(|e| e.kind())?;
                Ok(())
            }
            Err(e) => Err(e.kind()),
        }
    }
}

fn hex32(bytes: &[u8; 32]) -> [u8; 64] {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = LUT[(b >> 4) as usize];
        out[i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    out
}

fn hex48(bytes: &[u8; 48]) -> [u8; 96] {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 96];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = LUT[(b >> 4) as usize];
        out[i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    out
}

/// Out-of-band Secure World UART1 attestation of public trust-anchor keys and Model A DR exits (`LR-07`).
/// Emits ONLY public material (`genesis_validators_root`, X25519 `import_pubkey`, M-of-N admin
/// `threshold` + `admin_set_hash`, and `SignPreSignedExit` audit metadata) directly from S-EL0
/// so operators can cross-check Normal World responses out-of-band.
fn log_public_key_attestation(cmd_id: u32, input_framed: &[u8], output_framed: &[u8]) {
    match cmd_id {
        CMD_INIT => {
            if let Ok(TaResult::Ok(resp)) =
                TaResult::<InitResponse>::from_framed_bytes(output_framed)
            {
                let gvr_buf = hex32(&resp.genesis_validators_root);
                let pk_buf = hex32(&resp.import_pubkey);
                if let (Ok(gvr_hex), Ok(pk_hex)) = (
                    core::str::from_utf8(&gvr_buf),
                    core::str::from_utf8(&pk_buf),
                ) {
                    if let Ok(init_req) = InitRequest::from_framed_bytes(input_framed) {
                        let set_hash = compute_admin_set_hash(&init_req.admin_policy);
                        let hash_buf = hex32(&set_hash);
                        if let Ok(hash_hex) = core::str::from_utf8(&hash_buf) {
                            trace_println!(
                                "[tz-signer-ta] CMD_INIT OK gvr=0x{} import_pubkey=0x{} admin_threshold={}/{} admin_set_hash=0x{}",
                                gvr_hex,
                                pk_hex,
                                init_req.admin_policy.threshold,
                                init_req.admin_policy.signers.len(),
                                hash_hex
                            );
                            return;
                        }
                    }
                    trace_println!(
                        "[tz-signer-ta] CMD_INIT OK gvr=0x{} import_pubkey=0x{}",
                        gvr_hex,
                        pk_hex
                    );
                }
            }
        }
        // Fast O(1) header pre-filter: skip large `WatermarksExported` (tag 6) without decoding.
        // Only decode tiny audit-relevant variants: RotateAdminSet (tag 7), RotateImportKey (tag 8),
        // and SignPreSignedExit (tag 9).
        CMD_ADMIN
            if output_framed.len() >= 7
                && output_framed.len() <= 512
                && output_framed[5] == 0
                && matches!(output_framed[6], 7..=9) =>
        {
            if let Ok(TaResult::Ok(resp)) =
                TaResult::<AdminResponse>::from_framed_bytes(output_framed)
            {
                match resp {
                    AdminResponse::AdminSetRotated(policy) => {
                        let set_hash = compute_admin_set_hash(&policy);
                        let hash_buf = hex32(&set_hash);
                        if let Ok(hash_hex) = core::str::from_utf8(&hash_buf) {
                            trace_println!(
                                "[tz-signer-ta] RotateAdminSet OK admin_threshold={}/{} admin_set_hash=0x{}",
                                policy.threshold,
                                policy.signers.len(),
                                hash_hex
                            );
                        }
                    }
                    AdminResponse::ImportKeyRotated { new_import_pubkey } => {
                        let pk_buf = hex32(&new_import_pubkey);
                        if let Ok(pk_hex) = core::str::from_utf8(&pk_buf) {
                            trace_println!(
                                "[tz-signer-ta] RotateImportKey OK new_import_pubkey=0x{}",
                                pk_hex
                            );
                        }
                    }
                    AdminResponse::PreSignedExit {
                        pubkey,
                        epoch,
                        validator_index,
                        signing_root,
                        ..
                    } => {
                        let pk_buf = hex48(&pubkey);
                        let root_buf = hex32(&signing_root);
                        if let (Ok(pk_hex), Ok(root_hex)) = (
                            core::str::from_utf8(&pk_buf),
                            core::str::from_utf8(&root_buf),
                        ) {
                            trace_println!(
                                "[tz-signer-ta] SignPreSignedExit OK pubkey=0x{} epoch={} validator_index={} signing_root=0x{}",
                                pk_hex,
                                epoch,
                                validator_index,
                                root_hex
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Hardware/TEE CSPRNG backed by OP-TEE `TEE_GenerateRandom`.
struct TeeEntropySource;

impl EntropySource for TeeEntropySource {
    fn fill_random(&mut self, dest: &mut [u8]) -> core::result::Result<(), CryptoError> {
        Random::generate(dest);
        Ok(())
    }
}

/// Re-entrancy guard protecting the single-instance TA engine state.
/// OP-TEE already serializes `TA_FLAG_SINGLE_INSTANCE` (without `TA_FLAG_CONCURRENT`),
/// and this atomic lock enforces Rust aliasing safety even defensively.
struct EngineSlot {
    locked: AtomicBool,
    engine: UnsafeCell<Option<SignerEngine<RpmbStorage>>>,
}

// SAFETY: Access to `engine` is strictly mediated by `EngineSlot::with_engine`,
// which acquires `locked` via Acquire/Release CAS and never hands out overlapping refs.
unsafe impl Sync for EngineSlot {}

static ENGINE_SLOT: EngineSlot = EngineSlot {
    locked: AtomicBool::new(false),
    engine: UnsafeCell::new(None),
};

impl EngineSlot {
    fn with_engine<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut SignerEngine<RpmbStorage>) -> Result<R>,
    {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(ErrorKind::Busy.into());
        }

        struct UnlockGuard<'a>(&'a AtomicBool);
        impl Drop for UnlockGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = UnlockGuard(&self.locked);

        // SAFETY: Exclusive access is guaranteed by the acquired atomic lock above.
        let slot = unsafe { &mut *self.engine.get() };
        if slot.is_none() {
            match SignerEngine::open(RpmbStorage) {
                Ok(eng) => *slot = Some(eng),
                Err(_) => return Err(ErrorKind::StorageNotAvailable.into()),
            }
        }

        match slot.as_mut() {
            Some(eng) => f(eng),
            None => Err(ErrorKind::BadState.into()),
        }
    }

    fn clear(&self) {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: Exclusive access held; dropping SignerEngine zeroizes all BlsSecretKeys
            // and the X25519 import transport secret key.
            unsafe {
                *self.engine.get() = None;
            }
            self.locked.store(false, Ordering::Release);
        }
    }
}

#[ta_create]
fn create() -> Result<()> {
    trace_println!("[tz-signer-ta] TA create (SINGLE_INSTANCE, 3-object PrivateRpmb)");
    Ok(())
}

#[ta_open_session]
fn open_session(_params: &mut ParametersNone) -> Result<()> {
    trace_println!("[tz-signer-ta] open session");
    // Eagerly verify RPMB secure storage accessibility on session open (fail-closed).
    ENGINE_SLOT.with_engine(|_| Ok(()))
}

#[ta_close_session]
fn close_session() {
    trace_println!("[tz-signer-ta] close session");
}

#[ta_destroy]
fn destroy() {
    trace_println!("[tz-signer-ta] destroy — zeroizing in-memory keys");
    ENGINE_SLOT.clear();
}

#[ta_invoke_command]
fn invoke_command(cmd_id: u32, params: &mut ParametersAny<'_>) -> Result<()> {
    let (p0, p1, _, _) = params;
    let p0_in = p0.as_memref_input()?;
    let p1_out = p1.as_memref_output()?;

    // Enforce hard input ceiling BEFORE allocating Secure World heap memory.
    if p0_in.buffer_len() > MAX_WIRE_MESSAGE_SIZE {
        return Err(ErrorKind::ExcessData.into());
    }

    // Anti-TOCTOU invariant (Invariant I6):
    // Copy the entire input buffer out of Normal World Shared Memory into Secure RAM ONCE
    // before decoding, validating, or inspecting any bytes.
    let mut input_secure = p0_in.read_to_vec();

    let result = ENGINE_SLOT.with_engine(|engine| {
        let mut rng = TeeEntropySource;
        // RT4-02: Enforce output buffer capacity BEFORE any RPMB state mutation.
        let output = match engine.dispatch_command_bounded(
            cmd_id,
            &input_secure,
            p1_out.buffer_len(),
            &mut rng,
        ) {
            Ok(out) => out,
            Err(_) => return Err(ErrorKind::ShortBuffer.into()),
        };
        if output.len() > p1_out.buffer_len() {
            return Err(ErrorKind::ShortBuffer.into());
        }
        log_public_key_attestation(cmd_id, &input_secure, &output);
        p1_out.set_output(&output)?;
        Ok(())
    });

    // Defense-in-depth scrub of the Secure RAM command buffer after dispatch.
    input_secure.zeroize();
    result
}

include!(concat!(env!("OUT_DIR"), "/user_ta_header.rs"));
