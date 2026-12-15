#![no_std]
#![no_main]

extern crate alloc;

mod attest;
mod rpmb;
mod rpmb_ab;

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use optee_utee::prelude::*;
use optee_utee::{ErrorKind, Random, Result, Time};
use tz_signer_core::crypto::CryptoError;
use tz_signer_core::{EntropySource, MonotonicClock, SignerEngine, StorageSlot};
use tz_signer_wire::{MAX_WIRE_MESSAGE_SIZE, TZ_SIGNER_TA_UUID};

use crate::rpmb::RpmbStorage;
use crate::rpmb_ab::{Side, ZeroizingBuf};

/// Compile-time sanity check keeping `build.rs` and `tz-signer-wire` pinned to the same UUID.
const _: () = assert!(TZ_SIGNER_TA_UUID.len() == 36);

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

fn side_label(side: Option<Side>) -> &'static str {
    match side {
        Some(s) => s.label(),
        None => "-",
    }
}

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
            match SignerEngine::open(RpmbStorage::new(), TeeEntropySource, TeeMonotonicClock) {
                Ok(eng) => {
                    let (vg, vs) = eng.storage().slot_state(StorageSlot::Vault);
                    let (dg, ds) = eng.storage().slot_state(StorageSlot::SlashingDir);
                    let (wg, ws) = eng.storage().slot_state(StorageSlot::SlashingWatermarks);
                    trace_println!(
                        "[tz-signer-ta] RPMB A/B open: vault=gen:{}({}) sdir=gen:{}({}) swm=gen:{}({})",
                        vg,
                        side_label(vs),
                        dg,
                        side_label(ds),
                        wg,
                        side_label(ws)
                    );
                    *slot = Some(eng);
                }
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

/// Anti-TOCTOU (I6) + OOM-safe (H4/M10) copy of REE shared memory into Secure World RAM.
/// Returns `ErrorKind::OutOfMemory` instead of S-EL0 `panic=abort` on allocation failure,
/// and scrubs the buffer via `ZeroizingBuf` on every exit path.
fn copy_memref_input_fallible(p0_in: &ParameterMemrefInput<'_>) -> Result<ZeroizingBuf> {
    let len = p0_in.buffer_len();
    if len > MAX_WIRE_MESSAGE_SIZE {
        return Err(ErrorKind::ExcessData.into());
    }
    let mut buf = ZeroizingBuf::with_exact_cap(len).map_err(|_| ErrorKind::OutOfMemory)?;
    if len == 0 {
        return Ok(buf);
    }
    buf.0.resize(len, 0);
    let copied = p0_in.read_at(0, &mut buf.0)?;
    if copied != len {
        return Err(ErrorKind::ShortBuffer.into());
    }
    Ok(buf)
}

#[ta_create]
fn create() -> Result<()> {
    trace_println!(
        "[tz-signer-ta] V4 TA create (SINGLE_INSTANCE|KEEP_ALIVE, BLS+leanXMSS+VRF, A/B PrivateRpmb)"
    );
    Ok(())
}

#[ta_open_session]
fn open_session(_params: &mut ParametersNone) -> Result<()> {
    trace_println!("[tz-signer-ta] open session");
    // Fail-closed: verify A/B RPMB secure storage accessibility immediately on session open.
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

    // Anti-TOCTOU invariant (I6) + fallible allocation (H4): copy REE SHM into Secure RAM ONCE.
    let input_secure = copy_memref_input_fallible(p0_in)?;
    let out_cap = p1_out.buffer_len();

    ENGINE_SLOT.with_engine(|engine| {
        let slot_count = engine
            .handle_get_status()
            .map(|s| usize::from(s.slot_count))
            .unwrap_or(0);
        // Reject undersized output buffers BEFORE any mutating command touches RPMB state (M11).
        let required_out = attest::min_output_capacity(cmd_id, &input_secure.0, slot_count);
        if out_cap < required_out {
            return Err(ErrorKind::ShortBuffer.into());
        }

        let output = ZeroizingBuf(engine.dispatch_command(cmd_id, &input_secure.0));
        // Always attest committed public governance events on UART1 even if p1_out were short.
        attest::log_public_attestation(cmd_id, &input_secure.0, &output.0);
        if output.0.len() > out_cap {
            return Err(ErrorKind::ShortBuffer.into());
        }
        p1_out.set_output(&output.0)?;
        Ok(())
    })
}

include!(concat!(env!("OUT_DIR"), "/user_ta_header.rs"));
