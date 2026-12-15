//! Intra-boot `CNTPCT_EL0` slot-advancement & sequential-duty burst limiter (Invariant I3, H2).

use alloc::collections::BTreeMap;
use tz_signer_wire::{TaError, ValidatorSlotId};

#[derive(Debug, Clone, Copy)]
struct SlotBurstState {
    anchor_slot: u64,
    highest_slot: u64,
    anchor_ms: u64,
    catchup_available: bool,
    seq_last_refill_ms: u64,
    seq_tokens: u64,
}

impl SlotBurstState {
    /// Refills sequential-duty tokens at `+1` per `MS_PER_SEQ_DUTY`, strictly capped at
    /// `SEQ_DUTY_BURST_ALLOWANCE` so idle uptime can never accrue unbounded burst credits.
    fn refilled_seq_tokens(&self, now_ms: u64) -> (u64, u64) {
        if self.seq_tokens >= SEQ_DUTY_BURST_ALLOWANCE {
            return (SEQ_DUTY_BURST_ALLOWANCE, now_ms);
        }
        let elapsed = now_ms.saturating_sub(self.seq_last_refill_ms);
        let added = elapsed / MS_PER_SEQ_DUTY;
        if added == 0 {
            return (self.seq_tokens, self.seq_last_refill_ms);
        }
        let tokens = self.seq_tokens.saturating_add(added).min(SEQ_DUTY_BURST_ALLOWANCE);
        let new_refill_ms = if tokens >= SEQ_DUTY_BURST_ALLOWANCE {
            now_ms
        } else {
            self.seq_last_refill_ms.saturating_add(added.saturating_mul(MS_PER_SEQ_DUTY))
        };
        (tokens, new_refill_ms)
    }
}

#[derive(Debug, Default, Clone)]
pub struct IntraBootBurstGuard {
    per_slot: BTreeMap<ValidatorSlotId, SlotBurstState>,
}

pub const MS_PER_ADVANCED_SLOT: u64 = 10_000;
pub const BOOT_SLOT_ALLOWANCE: u64 = 4;
pub const INITIAL_ONBOARDING_EPOCHS: u64 = 16;
pub const SEQ_DUTY_BURST_ALLOWANCE: u64 = 8;
pub const MS_PER_SEQ_DUTY: u64 = 3_000;

impl IntraBootBurstGuard {
    pub fn new() -> Self { Self::default() }

    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &self,
        slot_id: ValidatorSlotId,
        slot: u64,
        persisted_hi: Option<u64>,
        lease_min_slot: u64,
        spe: u64,
        is_sequential: bool,
        now_ms: u64,
    ) -> Result<(), TaError> {
        if let Some(st) = self.per_slot.get(&slot_id) {
            if is_sequential {
                let (tokens, _) = st.refilled_seq_tokens(now_ms);
                if tokens == 0 {
                    return Err(TaError::BurstRateExceeded);
                }
            }
            if slot <= st.highest_slot { return Ok(()); }
            let allowance = if st.catchup_available { spe } else { BOOT_SLOT_ALLOWANCE };
            let max_adv = allowance.saturating_add(now_ms.saturating_sub(st.anchor_ms) / MS_PER_ADVANCED_SLOT);
            if slot.saturating_sub(st.anchor_slot) > max_adv { Err(TaError::BurstRateExceeded) } else { Ok(()) }
        } else if let Some(p) = persisted_hi {
            let baseline = p.max(lease_min_slot);
            if slot > baseline && slot.saturating_sub(baseline) > spe {
                Err(TaError::BurstRateExceeded)
            } else {
                Ok(())
            }
        } else if slot.saturating_sub(lease_min_slot) > INITIAL_ONBOARDING_EPOCHS.saturating_mul(spe) {
            Err(TaError::BurstRateExceeded)
        } else {
            Ok(())
        }
    }

    pub fn commit(
        &mut self,
        slot_id: ValidatorSlotId,
        slot: u64,
        persisted_hi: Option<u64>,
        lease_min_slot: u64,
        is_sequential: bool,
        now_ms: u64,
    ) {
        if let Some(st) = self.per_slot.get_mut(&slot_id) {
            if slot > st.highest_slot {
                if st.catchup_available {
                    st.anchor_slot = slot;
                    st.highest_slot = slot;
                    st.anchor_ms = now_ms;
                    st.catchup_available = false;
                } else {
                    st.highest_slot = slot;
                }
            }
            if is_sequential {
                let (tokens, new_refill_ms) = st.refilled_seq_tokens(now_ms);
                st.seq_tokens = tokens.saturating_sub(1);
                st.seq_last_refill_ms = new_refill_ms;
            }
        } else {
            let (anchor_slot, highest_slot, catchup_available) = match persisted_hi {
                Some(p) => {
                    let base = p.max(lease_min_slot);
                    if slot <= base { (base, base, true) } else { (slot, slot, false) }
                }
                None => (slot.max(lease_min_slot), slot, false),
            };
            self.per_slot.insert(slot_id, SlotBurstState {
                anchor_slot,
                highest_slot,
                anchor_ms: now_ms,
                catchup_available,
                seq_last_refill_ms: now_ms,
                seq_tokens: if is_sequential {
                    SEQ_DUTY_BURST_ALLOWANCE.saturating_sub(1)
                } else {
                    SEQ_DUTY_BURST_ALLOWANCE
                },
            });
        }
    }

    pub fn reset_slot(&mut self, slot_id: ValidatorSlotId) { self.per_slot.remove(&slot_id); }
    pub fn clear_all(&mut self) { self.per_slot.clear(); }
}
