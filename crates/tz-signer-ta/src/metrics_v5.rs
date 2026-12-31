//! Real S-EL0 heap & stack telemetry for `v25-dev-unlocked` verification builds (`#![no_std]`).
//!
//! NEVER compiled in default (`TA_FEATURES=""`) or `experimental-suites` locked TA builds.
//!
//! ## Heap Accounting
//! `optee-utee` 0.10.0 defines `#[global_allocator] static ALLOCATOR: LibcAlloc`, which routes
//! every Rust `alloc`/`alloc_zeroed`/`realloc`/`dealloc` through OP-TEE `libutils` C symbols
//! `memalign(align, size)` and `free(ptr)`. On ELF targets (`target_os = "linux"`), `build.rs`
//! passes `-Wl,--wrap=memalign -Wl,--wrap=free` (strictly under `v25-dev-unlocked`) so this module
//! intercepts every Rust heap allocation without conflicting with `optee-utee`'s global allocator.
//! A fixed `.bss` open-addressing table (`4,096` slots = `64 KiB`, zero dynamic allocation)
//! records `(ptr -> size)` so C-originated `free()` calls are safely ignored while live and peak
//! Rust S-EL0 heap bytes are tracked exactly.
//!
//! ## Stack High-Water Accounting
//! `enter_command()` captures the top-level AArch64 `sp` (`mov {}, sp`, portable stack-var
//! fallback off-AArch64) at `open_session` / `invoke_command` entry. `sample_stack()` records
//! `entry_sp - current_sp` inside RPMB I/O, entropy/clock hooks, and every heap allocation inside
//! `tz-signer-core` / `lean_xmss_v25`, reporting genuine S-EL0 stack depth in `TaTelemetryV25`.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tz_signer_wire::pq_v25_ext::{StatusResponseV25, TaTelemetryV25};

static RESIDENT_HEAP_BYTES: AtomicU64 = AtomicU64::new(0);
static PEAK_HEAP_BYTES: AtomicU64 = AtomicU64::new(0);
static ENTRY_SP: AtomicUsize = AtomicUsize::new(0);
static PEAK_STACK_BYTES: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn read_sp() -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let sp: usize;
        // SAFETY: Reading the current AArch64 `sp` register has no side effects.
        unsafe {
            core::arch::asm!(
                "mov {}, sp",
                out(reg) sp,
                options(nomem, nostack, preserves_flags),
            );
        }
        sp
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let marker: u8 = 0;
        core::hint::black_box(&marker as *const u8 as usize)
    }
}

/// Captures the top-level S-EL0 stack pointer at TA session/command entry.
#[inline(never)]
pub fn enter_command() {
    let sp = read_sp();
    let mut prev = ENTRY_SP.load(Ordering::Relaxed);
    while sp > prev {
        match ENTRY_SP.compare_exchange_weak(prev, sp, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

/// Samples current stack depth against `ENTRY_SP` and updates `PEAK_STACK_BYTES`.
#[inline(never)]
pub fn sample_stack() {
    let base = ENTRY_SP.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    let cur = read_sp();
    let used = base.saturating_sub(cur) as u64;
    let mut prev = PEAK_STACK_BYTES.load(Ordering::Relaxed);
    while used > prev {
        match PEAK_STACK_BYTES.compare_exchange_weak(
            prev,
            used,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

/// Returns the current S-EL0 heap & stack telemetry snapshot.
pub fn snapshot() -> TaTelemetryV25 {
    sample_stack();
    TaTelemetryV25 {
        resident_heap_bytes: RESIDENT_HEAP_BYTES.load(Ordering::Relaxed),
        peak_heap_bytes: PEAK_HEAP_BYTES.load(Ordering::Relaxed),
        peak_stack_bytes: PEAK_STACK_BYTES.load(Ordering::Relaxed),
        last_batch_est_rpmb_payload_frames: 0,
    }
}

/// Merges live S-EL0 heap & stack telemetry into `StatusResponseV25`, preserving the
/// `last_batch_est_rpmb_payload_frames` estimated by `tz-signer-core` across RPMB commits.
pub fn populate_telemetry(status: &mut StatusResponseV25) {
    let snap = snapshot();
    let rpmb_delta = status
        .telemetry
        .map_or(0, |t| t.last_batch_est_rpmb_payload_frames);
    status.telemetry = Some(TaTelemetryV25 {
        resident_heap_bytes: snap.resident_heap_bytes,
        peak_heap_bytes: snap.peak_heap_bytes,
        peak_stack_bytes: snap.peak_stack_bytes,
        last_batch_est_rpmb_payload_frames: rpmb_delta,
    });
}

#[cfg(target_os = "linux")]
mod alloc_wrap {
    use core::cell::UnsafeCell;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::{sample_stack, PEAK_HEAP_BYTES, RESIDENT_HEAP_BYTES};

    const TABLE_BITS: u32 = 12;
    const TABLE_CAP: usize = 1 << TABLE_BITS;
    const TABLE_MASK: usize = TABLE_CAP - 1;
    const KEY_EMPTY: usize = 0;
    const KEY_TOMBSTONE: usize = 1;

    struct AllocTable {
        in_hook: AtomicBool,
        entries: UnsafeCell<[(usize, usize); TABLE_CAP]>,
    }

    // SAFETY: OP-TEE TA runs single-instance non-concurrent (`TA_FLAG_SINGLE_INSTANCE` without
    // `TA_FLAG_CONCURRENT`), and `in_hook` guards against any re-entrant access.
    unsafe impl Sync for AllocTable {}

    static TABLE: AllocTable = AllocTable {
        in_hook: AtomicBool::new(false),
        entries: UnsafeCell::new([(0, 0); TABLE_CAP]),
    };

    #[inline(always)]
    fn hash_ptr(addr: usize) -> usize {
        let mix = (addr as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15u64);
        ((mix >> (64 - TABLE_BITS)) as usize) & TABLE_MASK
    }

    fn record_alloc(ptr: usize, size: usize) {
        if ptr <= KEY_TOMBSTONE {
            return;
        }
        if TABLE
            .in_hook
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        // SAFETY: `in_hook` acquired exclusively; TA is single-instance non-concurrent.
        let entries = unsafe { &mut *TABLE.entries.get() };
        let start = hash_ptr(ptr);
        let mut first_tombstone: Option<usize> = None;
        let mut stored = false;
        let mut replaced_prev: Option<usize> = None;

        for step in 0..TABLE_CAP {
            let idx = (start + step) & TABLE_MASK;
            let key = entries[idx].0;
            if key == ptr {
                replaced_prev = Some(entries[idx].1);
                entries[idx].1 = size;
                stored = true;
                break;
            }
            if key == KEY_TOMBSTONE && first_tombstone.is_none() {
                first_tombstone = Some(idx);
            } else if key == KEY_EMPTY {
                let target = first_tombstone.unwrap_or(idx);
                entries[target] = (ptr, size);
                stored = true;
                break;
            }
        }
        if !stored {
            if let Some(target) = first_tombstone {
                entries[target] = (ptr, size);
                stored = true;
            }
        }
        TABLE.in_hook.store(false, Ordering::Release);

        if stored {
            let cur = RESIDENT_HEAP_BYTES.load(Ordering::Relaxed);
            let adjusted = cur
                .saturating_sub(replaced_prev.unwrap_or(0) as u64)
                .saturating_add(size as u64);
            RESIDENT_HEAP_BYTES.store(adjusted, Ordering::Relaxed);
            let peak = PEAK_HEAP_BYTES.load(Ordering::Relaxed);
            if adjusted > peak {
                PEAK_HEAP_BYTES.store(adjusted, Ordering::Relaxed);
            }
        }
    }

    fn record_free(ptr: usize) {
        if ptr <= KEY_TOMBSTONE {
            return;
        }
        if TABLE
            .in_hook
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        // SAFETY: `in_hook` acquired exclusively; TA is single-instance non-concurrent.
        let entries = unsafe { &mut *TABLE.entries.get() };
        let start = hash_ptr(ptr);
        let mut freed_size = 0usize;

        for step in 0..TABLE_CAP {
            let idx = (start + step) & TABLE_MASK;
            let key = entries[idx].0;
            if key == ptr {
                freed_size = entries[idx].1;
                entries[idx] = (KEY_TOMBSTONE, 0);
                break;
            }
            if key == KEY_EMPTY {
                break;
            }
        }
        TABLE.in_hook.store(false, Ordering::Release);

        if freed_size > 0 {
            let cur = RESIDENT_HEAP_BYTES.load(Ordering::Relaxed);
            RESIDENT_HEAP_BYTES.store(cur.saturating_sub(freed_size as u64), Ordering::Relaxed);
        }
    }

    unsafe extern "C" {
        fn __real_memalign(align: usize, size: usize) -> *mut c_void;
        fn __real_free(ptr: *mut c_void);
    }

    /// Linker-wrapped `memalign` (`-Wl,--wrap=memalign`) tracking live & peak S-EL0 heap bytes.
    #[unsafe(no_mangle)]
    #[inline(never)]
    pub unsafe extern "C" fn __wrap_memalign(align: usize, size: usize) -> *mut c_void {
        sample_stack();
        let ptr = __real_memalign(align, size);
        if !ptr.is_null() {
            record_alloc(ptr as usize, size);
        }
        ptr
    }

    /// Linker-wrapped `free` (`-Wl,--wrap=free`) decrementing tracked S-EL0 heap bytes.
    #[unsafe(no_mangle)]
    #[inline(never)]
    pub unsafe extern "C" fn __wrap_free(ptr: *mut c_void) {
        if !ptr.is_null() {
            record_free(ptr as usize);
        }
        __real_free(ptr);
    }

    /// Prevents release LTO from stripping linker-only `__wrap_*` symbols before GNU `ld` runs.
    #[inline(never)]
    pub fn keep_hooks_linked() {
        let wrap_alloc: unsafe extern "C" fn(usize, usize) -> *mut c_void = __wrap_memalign;
        let wrap_free: unsafe extern "C" fn(*mut c_void) = __wrap_free;
        core::hint::black_box((wrap_alloc, wrap_free));
    }
}

/// Keeps S-EL0 allocator wrapper symbols alive under `lto = true` (no-op off ELF/Linux).
pub fn keep_hooks_linked() {
    #[cfg(target_os = "linux")]
    alloc_wrap::keep_hooks_linked();
}
