//! Intra-boot `CNTPCT_EL0` capped token-bucket slot-advancement & sequential-duty burst limiter (Invariant I3, H2).

use alloc::collections::BTreeMap;
use tz_signer_wire::{TaError, ValidatorSlotId};

#[derive(Debug, Clone, Copy)]
struct SlotBurstState {
    highest_slot: u64,
    slot_last_refill_ms: u64,
    slot_credits: u64,
    catchup_available: bool,
    seq_last_refill_ms: u64,
    seq_tokens: u64,
}

impl SlotBurstState {
    #[inline]
    fn slot_cap(spe: u64) -> u64 {
        spe.max(BOOT_SLOT_ALLOWANCE)
    }

    /// Refills slot-advancement credits at `+1` per `MS_PER_ADVANCED_SLOT`, strictly capped at
    /// `spe.max(BOOT_SLOT_ALLOWANCE)` so idle uptime can never accrue unbounded slot jumps.
    fn refilled_slot_credits(&self, spe: u64, now_ms: u64) -> (u64, u64) {
        let cap = Self::slot_cap(spe);
        if self.slot_credits >= cap {
            return (cap, now_ms);
        }
        let elapsed = now_ms.saturating_sub(self.slot_last_refill_ms);
        let added = elapsed / MS_PER_ADVANCED_SLOT;
        if added == 0 {
            return (self.slot_credits, self.slot_last_refill_ms);
        }
        let credits = self.slot_credits.saturating_add(added).min(cap);
        let new_refill_ms = if credits >= cap {
            now_ms
        } else {
            self.slot_last_refill_ms
                .saturating_add(added.saturating_mul(MS_PER_ADVANCED_SLOT))
        };
        (credits, new_refill_ms)
    }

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

pub const MS_PER_ADVANCED_SLOT: u64 = 12_000;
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
            if slot <= st.highest_slot {
                return Ok(());
            }
            let delta = slot.saturating_sub(st.highest_slot);
            if st.catchup_available {
                if delta > SlotBurstState::slot_cap(spe) {
                    return Err(TaError::BurstRateExceeded);
                }
                return Ok(());
            }
            let (credits, _) = st.refilled_slot_credits(spe, now_ms);
            if delta > credits {
                Err(TaError::BurstRateExceeded)
            } else {
                Ok(())
            }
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

    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &mut self,
        slot_id: ValidatorSlotId,
        slot: u64,
        persisted_hi: Option<u64>,
        lease_min_slot: u64,
        spe: u64,
        is_sequential: bool,
        now_ms: u64,
    ) {
        if let Some(st) = self.per_slot.get_mut(&slot_id) {
            if slot > st.highest_slot {
                if st.catchup_available {
                    st.highest_slot = slot;
                    st.slot_last_refill_ms = now_ms;
                    st.slot_credits = BOOT_SLOT_ALLOWANCE.min(SlotBurstState::slot_cap(spe));
                    st.catchup_available = false;
                } else {
                    let delta = slot.saturating_sub(st.highest_slot);
                    let (credits, new_refill_ms) = st.refilled_slot_credits(spe, now_ms);
                    st.slot_credits = credits.saturating_sub(delta);
                    st.slot_last_refill_ms = new_refill_ms;
                    st.highest_slot = slot;
                }
            }
            if is_sequential {
                let (tokens, new_refill_ms) = st.refilled_seq_tokens(now_ms);
                st.seq_tokens = tokens.saturating_sub(1);
                st.seq_last_refill_ms = new_refill_ms;
            }
        } else {
            let (highest_slot, catchup_available) = match persisted_hi {
                Some(p) => {
                    let base = p.max(lease_min_slot);
                    if slot <= base { (base, true) } else { (slot, false) }
                }
                None => (slot.max(lease_min_slot), false),
            };
            self.per_slot.insert(slot_id, SlotBurstState {
                highest_slot,
                slot_last_refill_ms: now_ms,
                slot_credits: BOOT_SLOT_ALLOWANCE.min(SlotBurstState::slot_cap(spe)),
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
