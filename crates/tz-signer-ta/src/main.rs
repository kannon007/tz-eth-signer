#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use optee_utee::prelude::*;
use optee_utee::{
    DataFlag, ErrorKind, GenericObject, ObjectStorageConstants, PersistentObject, Random, Result,
    Time, Whence,
};
use tz_signer_core::crypto::CryptoError;
use tz_signer_core::{EntropySource, MonotonicClock, SecureStorage, SignerEngine, StorageSlot};
use tz_signer_wire::{
    decode_frame, AdminResponse, FinalizeTreeResponse, InitRequest, InitResponse, TaResult,
    CMD_ADMIN, CMD_FINALIZE_TREE, CMD_INIT, CMD_SIGN_BATCH, MAX_WIRE_MESSAGE_SIZE,
    TZ_SIGNER_TA_UUID,
};
use zeroize::Zeroize;

/// Hard upper bound on any single RPMB persistent object read or written by the TA (`512 KiB`).
const MAX_RPMB_OBJECT_BYTES: usize = 512 * 1024;
/// Bounded `TEE_ReadObjectData` chunk size (`16 KiB`, well under embedded SDHCI DMA limits).
const RPMB_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Compile-time sanity check keeping `build.rs` and `tz-signer-wire` pinned to the same UUID.
const _: () = assert!(TZ_SIGNER_TA_UUID.len() == 36);

/// Heap buffer that always zeroizes on drop (including early error returns).
struct ZeroizingBuf(Vec<u8>);

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// SecureStorage backend bound EXCLUSIVELY to `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`).
///
/// Manages three crash-consistent RPMB objects:
/// - `tz_signer_vault_v4`: cold chain-locked vault, admin quorum, validator seeds, VRF roots.
/// - `tz_signer_sdir_v4`: append-only dual-key directory.
/// - `tz_signer_swm_v4`: hot fixed `84 B`/validator ledger (ONLY object written on `CMD_SIGN_BATCH`).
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

        // Crash-atomic single-sector in-place RPMB update for existing objects (`open+seek(0)+write`).
        // Avoids OP-TEE `DataFlag::OVERWRITE`'s two-write delete-then-rename crash window.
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

/// Hardware/TEE CSPRNG backed by OP-TEE `TEE_GenerateRandom`.
struct TeeEntropySource;

impl EntropySource for TeeEntropySource {
    fn fill_random(&mut self, dest: &mut [u8]) -> core::result::Result<(), CryptoError> {
        Random::generate(dest);
        Ok(())
    }
}

/// Hardware monotonic boot-relative clock backed by OP-TEE `TEE_GetSystemTime` (`CNTPCT_EL0`).
/// Completely isolated from Linux REE wall-clock tampering (Invariant I3).
struct TeeMonotonicClock;

impl MonotonicClock for TeeMonotonicClock {
    fn now_ms(&self) -> u64 {
        let mut t = Time::new();
        t.system_time();
        u64::from(t.seconds)
            .saturating_mul(1_000)
            .saturating_add(u64::from(t.millis))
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

/// Out-of-band Secure World UART1 attestation of PUBLIC trust-anchor and governance events.
/// NEVER logs private keys, seeds, `pq_psk`, or VRF secrets.
fn log_public_attestation(cmd_id: u32, input_framed: &[u8], output_framed: &[u8]) {
    match cmd_id {
        CMD_INIT => {
            if let Ok(TaResult::Ok(resp)) = decode_frame::<TaResult<InitResponse>>(output_framed) {
                let pk_buf = hex32(&resp.import_x25519_pk);
                let hash_buf = hex32(&resp.admin_set_hash);
                if let (Ok(pk_hex), Ok(hash_hex)) = (
                    core::str::from_utf8(&pk_buf),
                    core::str::from_utf8(&hash_buf),
                ) {
                    if let Ok(req) = decode_frame::<InitRequest>(input_framed) {
                        let gvr_buf = hex32(&req.genesis_validators_root);
                        if let Ok(gvr_hex) = core::str::from_utf8(&gvr_buf) {
                            trace_println!(
                                "[tz-signer-ta] CMD_INIT OK gvr=0x{} chain_id={} class={:?} import_pubkey=0x{} admin_threshold={}/{} admin_set_hash=0x{} pq_psk={}",
                                gvr_hex,
                                req.chain_id,
                                req.network_class,
                                pk_hex,
                                req.admin_policy.threshold,
                                req.admin_policy.signers.len(),
                                hash_hex,
                                resp.has_pq_psk
                            );
                            return;
                        }
                    }
                    trace_println!(
                        "[tz-signer-ta] CMD_INIT OK import_pubkey=0x{} admin_set_hash=0x{}",
                        pk_hex,
                        hash_hex
                    );
                }
            }
        }
        CMD_ADMIN if output_framed.len() <= 4096 => {
            if let Ok(TaResult::Ok(resp)) = decode_frame::<TaResult<AdminResponse>>(output_framed) {
                match resp {
                    AdminResponse::AdminSetRotated { admin_set_hash } => {
                        let buf = hex32(&admin_set_hash);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!("[tz-signer-ta] RotateAdminSet OK admin_set_hash=0x{}", hex);
                        }
                    }
                    AdminResponse::Eip8483PopSigned { slot_id, pop_digest, xmss_leaf_index, .. } => {
                        let buf = hex32(&pop_digest);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] SignEip8483Pop OK slot={} leaf={} pop_digest=0x{}",
                                slot_id.0, xmss_leaf_index, hex
                            );
                        }
                    }
                    AdminResponse::PreSignedExit { slot_id, signing_root, .. } => {
                        let buf = hex32(&signing_root);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] SignPreSignedExit OK slot={} signing_root=0x{}",
                                slot_id.0, hex
                            );
                        }
                    }
                    AdminResponse::SkipAheadApplied { slot_id, new_lease } => {
                        trace_println!(
                            "[tz-signer-ta] SkipAheadRecover OK slot={} lease=[{},{}]",
                            slot_id.0, new_lease.min_epoch, new_lease.max_epoch
                        );
                    }
                    AdminResponse::KeyDisabled { slot_id } => {
                        trace_println!("[tz-signer-ta] DisableKey OK slot={}", slot_id.0);
                    }
                    AdminResponse::DpaLockoutReset { slot_id } => {
                        trace_println!("[tz-signer-ta] ResetDpaLockout OK slot={}", slot_id.0);
                    }
                    _ => {}
                }
            }
        }
        CMD_FINALIZE_TREE if output_framed.len() <= 256 => {
            if let Ok(TaResult::Ok(resp)) =
                decode_frame::<TaResult<FinalizeTreeResponse>>(output_framed)
            {
                match resp {
                    FinalizeTreeResponse::TopFinalized { xmss_pk } => {
                        let buf = hex32(&xmss_pk);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!("[tz-signer-ta] TopFinalized OK xmss_pk=0x{}", hex);
                        }
                    }
                    FinalizeTreeResponse::VrfFinalized { chunk_idx, vrf_root } => {
                        let buf = hex32(&vrf_root);
                        if let Ok(hex) = core::str::from_utf8(&buf) {
                            trace_println!(
                                "[tz-signer-ta] VrfFinalized OK chunk={} vrf_root=0x{}",
                                chunk_idx, hex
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

type TaEngine = SignerEngine<RpmbStorage, TeeEntropySource, TeeMonotonicClock>;

/// Re-entrancy guard protecting the single-instance TA engine state.
struct EngineSlot {
    locked: AtomicBool,
    engine: UnsafeCell<Option<TaEngine>>,
}

// SAFETY: Access to `engine` is strictly serialized by OP-TEE `TA_FLAG_SINGLE_INSTANCE`
// (without `TA_FLAG_CONCURRENT`) and defensively gated by the Acquire/Release CAS lock.
unsafe impl Sync for EngineSlot {}

static ENGINE_SLOT: EngineSlot = EngineSlot {
    locked: AtomicBool::new(false),
    engine: UnsafeCell::new(None),
};

impl EngineSlot {
    fn with_engine<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut TaEngine) -> Result<R>,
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
            match SignerEngine::open(RpmbStorage, TeeEntropySource, TeeMonotonicClock) {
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
            // SAFETY: Exclusive access held; dropping SignerEngine zeroizes all secrets in RAM.
            unsafe {
                *self.engine.get() = None;
            }
            self.locked.store(false, Ordering::Release);
        }
    }
}

#[ta_create]
fn create() -> Result<()> {
    trace_println!("[tz-signer-ta] V4 TA create (SINGLE_INSTANCE, BLS+leanXMSS+VRF, PrivateRpmb)");
    Ok(())
}

#[ta_open_session]
fn open_session(_params: &mut ParametersNone) -> Result<()> {
    trace_println!("[tz-signer-ta] open session");
    // Fail-closed: verify RPMB secure storage accessibility immediately on session open.
    ENGINE_SLOT.with_engine(|_| Ok(()))
}

#[ta_close_session]
fn close_session() {
    trace_println!("[tz-signer-ta] close session");
}

#[ta_destroy]
fn destroy() {
    trace_println!("[tz-signer-ta] destroy — zeroizing in-memory secrets");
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
    // Reject obviously undersized output buffers before mutating RPMB state.
    if matches!(cmd_id, CMD_INIT | CMD_ADMIN | CMD_FINALIZE_TREE | CMD_SIGN_BATCH)
        && p1_out.buffer_len() < 256
    {
        return Err(ErrorKind::ShortBuffer.into());
    }

    // Anti-TOCTOU invariant (I6): copy REE shared memory into Secure RAM ONCE before decoding.
    let input_secure = ZeroizingBuf(p0_in.read_to_vec());

    ENGINE_SLOT.with_engine(|engine| {
        let output = ZeroizingBuf(engine.dispatch_command(cmd_id, &input_secure.0));
        if output.0.len() > p1_out.buffer_len() {
            return Err(ErrorKind::ShortBuffer.into());
        }
        log_public_attestation(cmd_id, &input_secure.0, &output.0);
        p1_out.set_output(&output.0)?;
        Ok(())
    })
}

include!(concat!(env!("OUT_DIR"), "/user_ta_header.rs"));
