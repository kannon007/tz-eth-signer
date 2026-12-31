#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod admin;
mod admin_keys;
mod admin_sign;
#[cfg(not(feature = "v25-dev-unlocked"))]
mod batch;
pub mod crypto;
pub mod engine;
#[cfg(not(feature = "v25-dev-unlocked"))]
mod engine_v4;
pub mod fork;
pub mod ledger;
#[cfg(not(feature = "v25-dev-unlocked"))]
mod prewarm;
pub mod vault;

#[cfg(feature = "experimental-suites")]
pub mod v25_duty;
#[cfg(feature = "experimental-suites")]
pub mod v25_state;
#[cfg(feature = "experimental-suites")]
pub mod v5_admin_ops;
#[cfg(feature = "experimental-suites")]
pub mod v5_bls;
#[cfg(feature = "experimental-suites")]
pub mod v5_cache;
#[cfg(feature = "experimental-suites")]
pub mod v5_ceremony;
#[cfg(feature = "experimental-suites")]
pub mod v5_commit;
#[cfg(feature = "experimental-suites")]
pub mod v5_dir_cold;
#[cfg(feature = "experimental-suites")]
pub mod v5_engine;
#[cfg(feature = "experimental-suites")]
pub mod v5_entry;
#[cfg(feature = "experimental-suites")]
pub mod v5_handover;
#[cfg(feature = "experimental-suites")]
pub mod v5_handover_freeze;
#[cfg(feature = "experimental-suites")]
pub mod v5_init;
#[cfg(feature = "experimental-suites")]
pub mod v5_pop;
#[cfg(feature = "experimental-suites")]
pub mod v5_recovery;
#[cfg(feature = "experimental-suites")]
pub mod v5_rotation;
#[cfg(feature = "experimental-suites")]
pub mod v5_sign;
#[cfg(feature = "experimental-suites")]
pub mod v5_slots;
#[cfg(feature = "experimental-suites")]
pub mod v5_store;
#[cfg(feature = "experimental-suites")]
pub mod v5_types;
#[cfg(feature = "experimental-suites")]
pub mod v5_vrf;

pub use engine::SignerEngine;
pub use ledger::storage::{EntropySource, MonotonicClock, RawObjectState, SecureStorage, StorageSlot};

#[cfg(feature = "experimental-suites")]
pub use tz_v5 as offline_v5;

#[cfg(feature = "experimental-suites")]
pub use tz_v5::production_pq_enabled;

#[cfg(not(feature = "experimental-suites"))]
pub const fn production_pq_enabled() -> bool {
    false
}

/// Shared EIP-3076 / V5 FFG vote shape invariant (`source < target` or `(0, 0)`).
#[cfg(feature = "experimental-suites")]
pub const fn valid_vote(source: u64, target: u64) -> bool {
    tz_v5::valid_vote(source, target)
}

#[cfg(not(feature = "experimental-suites"))]
pub const fn valid_vote(source: u64, target: u64) -> bool {
    source < target || (source == 0 && target == 0)
}
