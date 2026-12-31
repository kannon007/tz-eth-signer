#![no_std]
#![forbid(unsafe_code)]

/// Maximum number of V5 validator slots tracked in multi-slot SWM, SDir, and cold state (`0..48`).
pub const V5_MAX_VALIDATORS: usize = 48;

/// No deployment has passed G6. Experiments cannot override this gate.
pub const fn production_pq_enabled() -> bool {
    false
}

/// Shared by BLS ingestion, durable decoding and experimental duty checks.
pub const fn valid_vote(source: u64, target: u64) -> bool {
    source < target || (source == 0 && target == 0)
}

#[cfg(feature = "experimental-suites")]
pub mod admission;
#[cfg(feature = "experimental-suites")]
pub mod boot_classify;
#[cfg(feature = "experimental-suites")]
pub mod boot_seal;
#[cfg(feature = "experimental-suites")]
pub mod handover;
#[cfg(feature = "experimental-suites")]
pub mod handover_board;
#[cfg(feature = "experimental-suites")]
pub mod journal;
#[cfg(feature = "experimental-suites")]
pub mod policy;
#[cfg(feature = "experimental-suites")]
pub mod storage;
#[cfg(feature = "experimental-suites")]
pub mod swm_table;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_gate_remains_closed_and_max_validators_is_48() {
        assert!(!production_pq_enabled());
        assert_eq!(V5_MAX_VALIDATORS, 48);
        assert!(valid_vote(0, 0));
        assert!(valid_vote(3, 7));
        assert!(!valid_vote(7, 7));
        assert!(!valid_vote(8, 7));
    }
}
