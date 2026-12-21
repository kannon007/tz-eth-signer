//! Multi-slot V5 Slashing Watermark Table (`4,105 B` = `73 B` header + `48 × 84 B` pages).
//!
//! ## Exact Fixed Byte Layout (`SWM_V5_TABLE_LEN = 4,105 B`)
//! - `[0..6)`     magic: `b"TZSW\x05B"` (V5 layout B)
//! - `[6..14)`    gen: `u64` LE (`>= 1`)
//! - `[14..46)`   init_id: `[u8; 32]` (`TZ-INIT-ID-V5` digest, non-zero)
//! - `[46..54)`   directory_gen: `u64` LE (`SDir_v5` generation bound to this SWM)
//! - `[54..60)`   active_slots_bitmap: 48-bit LE mask (bit `i` = slot `i` active)
//! - `[60..66)`   mode_orbit_bitmap: 48-bit LE mask (bit `i` = `Mode::Orbit`, else `Mode::Fixed`)
//! - `[66..67)`   slot_count: `u8` (`0..=48`, MUST equal `active_slots_bitmap` popcount)
//! - `[67..73)`   reserved: `[0u8; 6]` (must be all zero)
//! - `[73..4105)` slots: `48 × 84 B` canonical `Page` entries (inactive slots MUST be all zero)
//!
//! With a 48 B A/B authenticated RPMB envelope, one replica is `4,153 B`, fitting in
//! `ceil(4153 / 256) = 17` RPMB 256-byte data frames (`34` frames for A/B pair).

use crate::policy::{Mode, State};
use crate::storage::{decode, encode, hash, Hash, Page};
use crate::V5_MAX_VALIDATORS;

pub const SWM_V5_MAGIC: [u8; 6] = *b"TZSW\x05B";
pub const SWM_V5_HEADER_LEN: usize = 73;
pub const SWM_V5_PAGE_LEN: usize = 84;
pub const SWM_V5_TABLE_LEN: usize = SWM_V5_HEADER_LEN + V5_MAX_VALIDATORS * SWM_V5_PAGE_LEN;
pub const SWM_V5_RPMB_ENVELOPE_LEN: usize = 48;
pub const SWM_V5_RPMB_FRAME_LEN: usize = 256;
pub const SWM_V5_RPMB_FRAMES: usize =
    (SWM_V5_TABLE_LEN + SWM_V5_RPMB_ENVELOPE_LEN).div_ceil(SWM_V5_RPMB_FRAME_LEN);

const _: () = assert!(SWM_V5_TABLE_LEN == 4_105);
const _: () = assert!(SWM_V5_HEADER_LEN == 73);
const _: () = assert!(SWM_V5_RPMB_FRAMES == 17);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwmTableV5 {
    pub gen: u64,
    pub init_id: Hash,
    pub directory_gen: u64,
    pub slots: [Option<(Mode, State)>; V5_MAX_VALIDATORS],
}

impl SwmTableV5 {
    pub fn new_empty(gen: u64, init_id: Hash, directory_gen: u64) -> Option<Self> {
        if gen == 0 || init_id == [0u8; 32] {
            return None;
        }
        Some(Self { gen, init_id, directory_gen, slots: [None; V5_MAX_VALIDATORS] })
    }

    pub fn slot(&self, slot_id: u8) -> Option<(Mode, State)> {
        self.slots.get(usize::from(slot_id)).copied().flatten()
    }

    pub fn set_slot(&mut self, slot_id: u8, mode: Mode, state: State) -> Option<()> {
        let idx = usize::from(slot_id);
        if idx >= V5_MAX_VALIDATORS {
            return None;
        }
        encode(state, mode)?;
        self.slots[idx] = Some((mode, state));
        Some(())
    }

    pub fn clear_slot(&mut self, slot_id: u8) -> Option<()> {
        let idx = usize::from(slot_id);
        if idx >= V5_MAX_VALIDATORS {
            return None;
        }
        self.slots[idx] = None;
        Some(())
    }

    pub fn active_count(&self) -> u8 {
        self.slots.iter().filter(|s| s.is_some()).count() as u8
    }

    pub fn is_initial_empty(&self) -> bool {
        self.gen == 1 && self.active_count() == 0
    }

    /// Encodes this 48-slot table directly into a caller-provided `4,105 B` buffer (zero heap).
    pub fn encode_into(&self, out: &mut [u8; SWM_V5_TABLE_LEN]) -> Option<()> {
        if self.gen == 0 || self.init_id == [0u8; 32] {
            return None;
        }
        out.fill(0);
        out[..6].copy_from_slice(&SWM_V5_MAGIC);
        out[6..14].copy_from_slice(&self.gen.to_le_bytes());
        out[14..46].copy_from_slice(&self.init_id);
        out[46..54].copy_from_slice(&self.directory_gen.to_le_bytes());

        let mut active_mask: u64 = 0;
        let mut orbit_mask: u64 = 0;
        let mut count: u8 = 0;

        for (i, entry) in self.slots.iter().enumerate() {
            let offset = SWM_V5_HEADER_LEN + i * SWM_V5_PAGE_LEN;
            if let Some((mode, state)) = *entry {
                let page: Page = encode(state, mode)?;
                out[offset..offset + SWM_V5_PAGE_LEN].copy_from_slice(&page);
                active_mask |= 1u64 << i;
                if mode == Mode::Orbit {
                    orbit_mask |= 1u64 << i;
                }
                count += 1;
            }
        }
        out[54..60].copy_from_slice(&active_mask.to_le_bytes()[..6]);
        out[60..66].copy_from_slice(&orbit_mask.to_le_bytes()[..6]);
        out[66] = count;
        Some(())
    }

    pub fn encode(&self) -> Option<[u8; SWM_V5_TABLE_LEN]> {
        let mut buf = [0u8; SWM_V5_TABLE_LEN];
        self.encode_into(&mut buf)?;
        Some(buf)
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() != SWM_V5_TABLE_LEN || raw[..6] != SWM_V5_MAGIC {
            return None;
        }
        let gen = u64::from_le_bytes(raw[6..14].try_into().ok()?);
        let mut init_id = [0u8; 32];
        init_id.copy_from_slice(&raw[14..46]);
        if gen == 0 || init_id == [0u8; 32] {
            return None;
        }
        let directory_gen = u64::from_le_bytes(raw[46..54].try_into().ok()?);
        let active_mask = read_u48_le(&raw[54..60]);
        let orbit_mask = read_u48_le(&raw[60..66]);
        let slot_count = raw[66];
        if raw[67..73].iter().any(|&b| b != 0) {
            return None;
        }
        // Inactive slots must never set orbit mode bits; slot_count must match popcount.
        if (orbit_mask & !active_mask) != 0 || active_mask.count_ones() as u8 != slot_count {
            return None;
        }

        let mut slots = [None; V5_MAX_VALIDATORS];
        for (i, slot) in slots.iter_mut().enumerate() {
            let offset = SWM_V5_HEADER_LEN + i * SWM_V5_PAGE_LEN;
            let page_slice = &raw[offset..offset + SWM_V5_PAGE_LEN];
            let active = (active_mask & (1u64 << i)) != 0;
            if active {
                let page: &Page = page_slice.try_into().ok()?;
                let mode = if (orbit_mask & (1u64 << i)) != 0 {
                    Mode::Orbit
                } else {
                    Mode::Fixed
                };
                *slot = Some((mode, decode(page, mode)?));
            } else if page_slice.iter().any(|&b| b != 0) {
                return None;
            }
        }
        Some(Self { gen, init_id, directory_gen, slots })
    }

    pub fn digest(&self) -> Option<Hash> {
        let mut buf = [0u8; SWM_V5_TABLE_LEN];
        self.encode_into(&mut buf)?;
        Some(hash(&buf))
    }
}

fn read_u48_le(bytes: &[u8]) -> u64 {
    let mut tmp = [0u8; 8];
    tmp[..6].copy_from_slice(bytes);
    u64::from_le_bytes(tmp)
}
