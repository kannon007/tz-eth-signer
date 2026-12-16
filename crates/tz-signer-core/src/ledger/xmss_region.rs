//! Consensus-agnostic 4-region `XmssLeafLedger`, 64-slot `VrfWindow`, and 3-strike DPA fuse.

use core::fmt;
use tz_signer_wire::{LeafRegionBounds, LeafRegionId};

use crate::ledger::bls_eip3076::BlsSlashingRecord;
pub use crate::ledger::swm_codec::{HotLedger, SWM_V4_RECORD_SIZE};

/// Persistent 3-strike witness failure DPA fuse threshold (Invariant I5).
pub const DPA_MAX_STRIKES: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    InvalidRegionBounds,
    OutOfRegionBounds,
    LeafReuse,
    VrfReplay,
    DpaLocked,
    CorruptedLedger,
    CapacityExceeded,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRegionBounds => "overlapping or empty LeafRegionBounds",
            Self::OutOfRegionBounds => "leaf index outside assigned LeafRegion",
            Self::LeafReuse => "leanXMSS leaf already consumed or evicted",
            Self::VrfReplay => "VRF slot already revealed or evicted",
            Self::DpaLocked => "slot permanently locked by 3-strike DPA fuse",
            Self::CorruptedLedger => "corrupted swm_v4 hot ledger",
            Self::CapacityExceeded => "hot ledger slot capacity exceeded",
        })
    }
}

/// Validates that all 4 `LeafRegionBounds` are non-empty (`start < end`) and pairwise disjoint.
pub fn validate_region_bounds(bounds: &[LeafRegionBounds; 4]) -> Result<(), LedgerError> {
    for i in 0..4 {
        if bounds[i].start >= bounds[i].end {
            return Err(LedgerError::InvalidRegionBounds);
        }
        for j in (i + 1)..4 {
            if bounds[i].start < bounds[j].end && bounds[j].start < bounds[i].end {
                return Err(LedgerError::InvalidRegionBounds);
            }
        }
    }
    Ok(())
}

macro_rules! impl_leaf_window {
    ($name:ident, $bits:ty, $width:expr) => {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name {
            pub high_leaf: u32,
            pub bitmap: $bits,
        }
        impl $name {
            pub fn is_empty(&self) -> bool { self.bitmap == 0 }
            pub fn is_used_or_closed(&self, leaf: u32) -> bool {
                if self.bitmap == 0 || leaf > self.high_leaf { return false; }
                let diff = self.high_leaf - leaf;
                diff >= $width || (self.bitmap & (1 as $bits << diff)) != 0
            }
            pub fn claim(&mut self, leaf: u32, bounds: LeafRegionBounds) -> Result<(), LedgerError> {
                if leaf < bounds.start || leaf >= bounds.end { return Err(LedgerError::OutOfRegionBounds); }
                if self.bitmap == 0 {
                    self.high_leaf = leaf;
                    self.bitmap = 1;
                    return Ok(());
                }
                if leaf > self.high_leaf {
                    let shift = leaf - self.high_leaf;
                    self.bitmap = if shift >= $width { 1 } else { (self.bitmap << shift) | 1 };
                    self.high_leaf = leaf;
                    return Ok(());
                }
                let diff = self.high_leaf - leaf;
                if diff >= $width || (self.bitmap & (1 as $bits << diff)) != 0 {
                    return Err(LedgerError::LeafReuse);
                }
                self.bitmap |= 1 as $bits << diff;
                Ok(())
            }
            pub fn skip_ahead_min(&mut self, min_leaf: u32, bounds: LeafRegionBounds) {
                if min_leaf <= bounds.start { return; }
                let floor = min_leaf.min(bounds.end).saturating_sub(1);
                if self.bitmap == 0 || floor > self.high_leaf {
                    self.high_leaf = floor;
                    self.bitmap = <$bits>::MAX;
                } else {
                    let diff = self.high_leaf - floor;
                    if diff < $width {
                        self.bitmap |= <$bits>::MAX << diff;
                    }
                }
            }
        }
    };
}

impl_leaf_window!(SlidingWindow64, u64, 64);
impl_leaf_window!(SlidingWindow128, u128, 128);

/// 64-slot VRF reveal anti-re-reveal window (`bitmap == 0` = empty, bit 0 = `high_slot` revealed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VrfWindow64 {
    pub high_slot: u64,
    pub bitmap: u64,
}

impl VrfWindow64 {
    pub fn is_empty(&self) -> bool { self.bitmap == 0 }
    pub fn claim(&mut self, slot: u64) -> Result<(), LedgerError> {
        if self.bitmap == 0 {
            self.high_slot = slot;
            self.bitmap = 1;
            return Ok(());
        }
        if slot > self.high_slot {
            let shift = slot - self.high_slot;
            self.bitmap = if shift >= 64 { 1 } else { (self.bitmap << shift) | 1 };
            self.high_slot = slot;
            return Ok(());
        }
        let diff = self.high_slot - slot;
        if diff >= 64 || (self.bitmap & (1u64 << diff)) != 0 {
            return Err(LedgerError::VrfReplay);
        }
        self.bitmap |= 1u64 << diff;
        Ok(())
    }
    pub fn skip_ahead_min(&mut self, min_slot: u64) {
        if min_slot == 0 { return; }
        let floor = min_slot - 1;
        if self.bitmap == 0 || floor > self.high_slot {
            self.high_slot = floor;
            self.bitmap = u64::MAX;
        } else {
            let diff = self.high_slot - floor;
            if diff < 64 {
                self.bitmap |= u64::MAX << diff;
            }
        }
    }
}

/// Complete fixed 84-byte per-validator hot mutable state persisted in `tz_signer_swm_v4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotLedgerRecord {
    pub bls: BlsSlashingRecord,
    pub region_0_att: SlidingWindow64,
    pub region_1_slot: SlidingWindow128,
    pub region_2_gen_next: u32,
    pub region_3_bid_next: u32,
    pub vrf: VrfWindow64,
    pub tombstone: bool,
    pub active_bls: bool,
    pub active_xmss: bool,
    pub active_vrf: bool,
    /// Set on imported stateful PQ/VRF keys until `SkipAheadRecover` commits explicit unreachable leaf floors.
    pub pq_recovery_locked: bool,
    pub witness_fail_strikes: u8,
}

impl SlotLedgerRecord {
    pub fn new(bounds: &[LeafRegionBounds; 4], active_bls: bool, active_xmss: bool, active_vrf: bool) -> Self {
        Self {
            bls: BlsSlashingRecord::default(),
            region_0_att: SlidingWindow64::default(),
            region_1_slot: SlidingWindow128::default(),
            region_2_gen_next: bounds[LeafRegionId::General as usize].start,
            region_3_bid_next: bounds[LeafRegionId::BuilderBid as usize].start,
            vrf: VrfWindow64::default(),
            tombstone: false,
            active_bls,
            active_xmss,
            active_vrf,
            pq_recovery_locked: false,
            witness_fail_strikes: 0,
        }
    }

    pub fn is_dpa_locked(&self) -> bool { self.witness_fail_strikes >= DPA_MAX_STRIKES }
    pub fn record_witness_failure(&mut self) {
        self.witness_fail_strikes = self.witness_fail_strikes.saturating_add(1).min(DPA_MAX_STRIKES);
    }
    pub fn reset_dpa_strikes(&mut self) { self.witness_fail_strikes = 0; }

    /// Returns `true` iff this record has zero consumed watermarks, leaves, VRF slots, strikes, or tombstone.
    pub fn is_pristine(&self, bounds: &[LeafRegionBounds; 4]) -> bool {
        self.bls.is_empty()
            && self.region_0_att.is_empty()
            && self.region_1_slot.is_empty()
            && self.vrf.is_empty()
            && !self.tombstone
            && self.witness_fail_strikes == 0
            && self.region_2_gen_next == bounds[LeafRegionId::General as usize].start
            && self.region_3_bid_next == bounds[LeafRegionId::BuilderBid as usize].start
    }

    /// Returns `true` iff this record is a tombstoned BLS-only interchange placeholder created during
    /// `AdminAction::ImportSlashingInterchange` (zero PQ/VRF leaves, zero strikes, inactive PQ/VRF).
    pub fn is_interchange_placeholder(&self, bounds: &[LeafRegionBounds; 4]) -> bool {
        self.tombstone
            && self.active_bls
            && !self.active_xmss
            && !self.active_vrf
            && self.region_0_att.is_empty()
            && self.region_1_slot.is_empty()
            && self.vrf.is_empty()
            && !self.pq_recovery_locked
            && self.witness_fail_strikes == 0
            && self.region_2_gen_next == bounds[LeafRegionId::General as usize].start
            && self.region_3_bid_next == bounds[LeafRegionId::BuilderBid as usize].start
    }

    /// Computes the highest persisted consensus slot watermark across BLS, PQ Att/SlotDuty, and VRF.
    pub fn persisted_high_slot(&self, bounds: &[LeafRegionBounds; 4], spe: u64) -> Option<u64> {
        let mut hi: Option<u64> = None;
        let mut bump = |v: u64| { hi = Some(hi.map_or(v, |p| p.max(v))); };
        if let Some(s) = self.bls.highest_block_slot { bump(s); }
        if let Some(tgt) = self.bls.highest_target_epoch { bump(tgt.saturating_mul(spe)); }
        if !self.region_0_att.is_empty() && self.region_0_att.high_leaf >= bounds[0].start {
            bump(u64::from(self.region_0_att.high_leaf - bounds[0].start).saturating_mul(spe));
        }
        if !self.region_1_slot.is_empty() && self.region_1_slot.high_leaf >= bounds[1].start {
            bump(u64::from(self.region_1_slot.high_leaf - bounds[1].start) / 4);
        }
        if !self.vrf.is_empty() { bump(self.vrf.high_slot); }
        hi
    }

    pub fn is_leaf_used_or_closed(&self, leaf: u32, bounds: &[LeafRegionBounds; 4]) -> bool {
        if leaf >= bounds[0].start && leaf < bounds[0].end {
            self.region_0_att.is_used_or_closed(leaf)
        } else if leaf >= bounds[1].start && leaf < bounds[1].end {
            self.region_1_slot.is_used_or_closed(leaf)
        } else if leaf >= bounds[2].start && leaf < bounds[2].end {
            leaf < self.region_2_gen_next
        } else if leaf >= bounds[3].start && leaf < bounds[3].end {
            leaf < self.region_3_bid_next
        } else {
            true
        }
    }

    pub fn claim_xmss_leaf(
        &mut self,
        region: LeafRegionId,
        leaf: u32,
        bounds: &[LeafRegionBounds; 4],
    ) -> Result<(), LedgerError> {
        if self.is_dpa_locked() { return Err(LedgerError::DpaLocked); }
        let b = bounds[region as usize];
        if leaf < b.start || leaf >= b.end { return Err(LedgerError::OutOfRegionBounds); }
        match region {
            LeafRegionId::Attestation => self.region_0_att.claim(leaf, b),
            LeafRegionId::SlotDuty => self.region_1_slot.claim(leaf, b),
            LeafRegionId::General => {
                if leaf < self.region_2_gen_next { return Err(LedgerError::LeafReuse); }
                self.region_2_gen_next = leaf.checked_add(1).unwrap_or(b.end);
                Ok(())
            }
            LeafRegionId::BuilderBid => {
                if leaf < self.region_3_bid_next { return Err(LedgerError::LeafReuse); }
                self.region_3_bid_next = leaf.checked_add(1).unwrap_or(b.end);
                Ok(())
            }
        }
    }
}
