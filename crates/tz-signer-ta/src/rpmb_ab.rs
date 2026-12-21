//! Crash-atomic A/B ping-pong authenticated RPMB storage layer (`#![no_std]`, zero `unsafe`).
//!
//! Envelope layout for every persisted slot (`_a` / `_b`):
//!   `[MAGIC(4)="TZAB" | gen: u64 LE (8) | payload_len: u32 LE (4) | payload | sha256(header || payload)(32)]`
//!
//! Guarantees:
//! - `commit_slot` ALWAYS writes `gen + 1` to the **inactive** side (`_b` when `_a` is active, and
//!   vice versa) and ONLY flips in-memory `(active_side, gen)` AFTER the write + truncate succeed.
//! - Power cut at ANY byte or between `write()` and `truncate()` leaves the previous generation
//!   100% intact and SHA-256-verifiable on reboot.
//! - If BOTH sides exist and fail SHA-256 (or a single existing side is corrupt), fails closed.

use alloc::vec::Vec;
use core::cell::Cell;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::StorageSlot;
use zeroize::Zeroize;

/// Hard upper bound on any single RPMB slot payload (`1.5 MiB`), safely accommodating
/// `MAX_VALIDATOR_SLOTS = 4,096` Dual+VRF slots (~1.17 MiB vault) well within the 12 MiB TA heap.
pub const MAX_RPMB_OBJECT_BYTES: usize = 1536 * 1024;
/// Bounded `TEE_ReadObjectData` / `TEE_WriteObjectData` chunk size (`16 KiB`).
pub const RPMB_IO_CHUNK_BYTES: usize = 16 * 1024;

/// A/B envelope magic (`b"TZAB"`).
pub const RPMB_ENV_MAGIC: [u8; 4] = *b"TZAB";
/// Header size: `magic(4) + gen(8) + payload_len(4) = 16` bytes.
pub const RPMB_ENV_HEADER_LEN: usize = 16;
/// Trailing SHA-256 digest length (`32` bytes).
pub const RPMB_ENV_TAG_LEN: usize = 32;
/// Maximum raw on-RPMB envelope size (`payload + 48 B`).
pub const MAX_RPMB_ENVELOPE_BYTES: usize =
    MAX_RPMB_OBJECT_BYTES + RPMB_ENV_HEADER_LEN + RPMB_ENV_TAG_LEN;

/// Heap buffer that always zeroizes on drop (including early error returns).
pub struct ZeroizingBuf(pub Vec<u8>);

impl ZeroizingBuf {
    pub fn with_exact_cap(cap: usize) -> Result<Self, AbError> {
        let mut v = Vec::new();
        if cap > 0 {
            v.try_reserve_exact(cap).map_err(|_| AbError::OutOfMemory)?;
        }
        Ok(Self(v))
    }

    pub fn into_inner(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbError {
    ExcessData,
    OutOfMemory,
    CorruptObject,
    Overflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

impl Side {
    pub const fn other(self) -> Self {
        match self {
            Side::A => Side::B,
            Side::B => Side::A,
        }
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    pub const fn label(self) -> &'static str {
        match self {
            Side::A => "A",
            Side::B => "B",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct SlotMeta {
    loaded: bool,
    active: Option<Side>,
    gen: u64,
}

pub const fn slot_index(slot: StorageSlot) -> usize {
    match slot {
        StorageSlot::Vault => 0,
        StorageSlot::SlashingDir => 1,
        StorageSlot::SlashingWatermarks => 2,
    }
}

pub const fn slot_object_ids(slot: StorageSlot) -> (&'static [u8], &'static [u8]) {
    match slot {
        StorageSlot::Vault => (b"tz_signer_vault_v4_a", b"tz_signer_vault_v4_b"),
        StorageSlot::SlashingDir => (b"tz_signer_sdir_v4_a", b"tz_signer_sdir_v4_b"),
        StorageSlot::SlashingWatermarks => (b"tz_signer_swm_v4_a", b"tz_signer_swm_v4_b"),
    }
}

/// Seals `[MAGIC(4) | gen: u64 LE | payload_len: u32 LE | payload | sha256(header || payload)]`
/// inside a fallibly-allocated `ZeroizingBuf`.
pub fn seal_envelope(gen: u64, payload: &[u8]) -> Result<ZeroizingBuf, AbError> {
    if gen == 0 {
        return Err(AbError::CorruptObject);
    }
    if payload.len() > MAX_RPMB_OBJECT_BYTES {
        return Err(AbError::ExcessData);
    }
    let payload_len_u32 = u32::try_from(payload.len()).map_err(|_| AbError::ExcessData)?;
    let total = RPMB_ENV_HEADER_LEN
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(RPMB_ENV_TAG_LEN))
        .ok_or(AbError::ExcessData)?;

    let mut buf = ZeroizingBuf::with_exact_cap(total)?;
    buf.0.extend_from_slice(&RPMB_ENV_MAGIC);
    buf.0.extend_from_slice(&gen.to_le_bytes());
    buf.0.extend_from_slice(&payload_len_u32.to_le_bytes());
    buf.0.extend_from_slice(payload);
    let digest = Sha256::digest(&buf.0);
    buf.0.extend_from_slice(&digest);
    Ok(buf)
}

/// Verifies magic, nonzero generation, exact length (detecting torn writes & post-write stale
/// tails), and constant-time SHA-256 digest before returning `(gen, payload)`.
pub fn open_envelope(raw: &[u8]) -> Result<(u64, ZeroizingBuf), AbError> {
    if raw.len() < RPMB_ENV_HEADER_LEN + RPMB_ENV_TAG_LEN || raw.len() > MAX_RPMB_ENVELOPE_BYTES {
        return Err(AbError::CorruptObject);
    }
    if raw[0..4] != RPMB_ENV_MAGIC {
        return Err(AbError::CorruptObject);
    }
    let gen = u64::from_le_bytes([
        raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
    ]);
    if gen == 0 {
        return Err(AbError::CorruptObject);
    }
    let payload_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if payload_len > MAX_RPMB_OBJECT_BYTES {
        return Err(AbError::CorruptObject);
    }
    let expected_total = RPMB_ENV_HEADER_LEN
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(RPMB_ENV_TAG_LEN))
        .ok_or(AbError::CorruptObject)?;
    if raw.len() != expected_total {
        return Err(AbError::CorruptObject);
    }

    let (body, tag) = raw.split_at(RPMB_ENV_HEADER_LEN + payload_len);
    let computed = Sha256::digest(body);
    if !bool::from(computed.as_slice().ct_eq(tag)) {
        return Err(AbError::CorruptObject);
    }

    let mut payload = ZeroizingBuf::with_exact_cap(payload_len)?;
    payload.0.extend_from_slice(&body[RPMB_ENV_HEADER_LEN..]);
    Ok((gen, payload))
}

pub enum RawReadOutcome {
    Missing,
    Corrupt,
    Data(ZeroizingBuf),
}

/// Minimal raw persistent-object I/O interface implemented by OP-TEE `PrivateRpmb` and tests.
pub trait RawSlotBackend {
    type Error: Copy;

    fn read_raw(&self, object_id: &[u8]) -> Result<RawReadOutcome, Self::Error>;
    fn write_raw(&mut self, object_id: &[u8], data: &[u8]) -> Result<(), Self::Error>;
    fn map_ab_error(err: AbError) -> Self::Error;
}

enum ParsedSide {
    Missing,
    Corrupt,
    Valid(u64, ZeroizingBuf),
}

/// Crash-atomic A/B ping-pong controller managing `(vault, sdir, swm)` over `RawSlotBackend`.
pub struct AbStorage<B> {
    backend: B,
    meta: [Cell<SlotMeta>; 3],
}

impl<B: RawSlotBackend> AbStorage<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            meta: [
                Cell::new(SlotMeta::default()),
                Cell::new(SlotMeta::default()),
                Cell::new(SlotMeta::default()),
            ],
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    #[cfg(not(feature = "v25-dev-unlocked"))]
    pub fn slot_state(&self, slot: StorageSlot) -> (u64, Option<Side>) {
        let m = self.meta[slot_index(slot)].get();
        (m.gen, m.active)
    }

    fn read_and_verify(&self, object_id: &[u8]) -> Result<ParsedSide, B::Error> {
        match self.backend.read_raw(object_id)? {
            RawReadOutcome::Missing => Ok(ParsedSide::Missing),
            RawReadOutcome::Corrupt => Ok(ParsedSide::Corrupt),
            RawReadOutcome::Data(raw) => match open_envelope(&raw.0) {
                Ok((gen, payload)) => Ok(ParsedSide::Valid(gen, payload)),
                Err(AbError::OutOfMemory) => Err(B::map_ab_error(AbError::OutOfMemory)),
                Err(_) => Ok(ParsedSide::Corrupt),
            },
        }
    }

    pub fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, B::Error> {
        let (id_a, id_b) = slot_object_ids(slot);
        let side_a = self.read_and_verify(id_a)?;
        let side_b = self.read_and_verify(id_b)?;
        let idx = slot_index(slot);

        match (side_a, side_b) {
            (ParsedSide::Valid(ga, pa), ParsedSide::Valid(gb, pb)) => {
                if ga > gb {
                    self.meta[idx].set(SlotMeta { loaded: true, active: Some(Side::A), gen: ga });
                    drop(pb);
                    Ok(Some(pa.into_inner()))
                } else if gb > ga {
                    self.meta[idx].set(SlotMeta { loaded: true, active: Some(Side::B), gen: gb });
                    drop(pa);
                    Ok(Some(pb.into_inner()))
                } else {
                    Err(B::map_ab_error(AbError::CorruptObject))
                }
            }
            (ParsedSide::Valid(ga, pa), ParsedSide::Missing | ParsedSide::Corrupt) => {
                self.meta[idx].set(SlotMeta { loaded: true, active: Some(Side::A), gen: ga });
                Ok(Some(pa.into_inner()))
            }
            (ParsedSide::Missing | ParsedSide::Corrupt, ParsedSide::Valid(gb, pb)) => {
                self.meta[idx].set(SlotMeta { loaded: true, active: Some(Side::B), gen: gb });
                Ok(Some(pb.into_inner()))
            }
            (ParsedSide::Missing, ParsedSide::Missing) => {
                self.meta[idx].set(SlotMeta { loaded: true, active: None, gen: 0 });
                Ok(None)
            }
            (ParsedSide::Corrupt, ParsedSide::Corrupt)
            | (ParsedSide::Corrupt, ParsedSide::Missing)
            | (ParsedSide::Missing, ParsedSide::Corrupt) => {
                Err(B::map_ab_error(AbError::CorruptObject))
            }
        }
    }

    pub fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), B::Error> {
        if data.len() > MAX_RPMB_OBJECT_BYTES {
            return Err(B::map_ab_error(AbError::ExcessData));
        }
        let idx = slot_index(slot);
        if !self.meta[idx].get().loaded {
            if let Some(prev) = self.load_slot(slot)? {
                let _scrub = ZeroizingBuf(prev);
            }
        }

        let cur = self.meta[idx].get();
        let next_gen = cur.gen.checked_add(1).ok_or_else(|| B::map_ab_error(AbError::Overflow))?;
        let target_side = match cur.active {
            None => Side::A,
            Some(active) => active.other(),
        };
        let (id_a, id_b) = slot_object_ids(slot);
        let target_id = match target_side {
            Side::A => id_a,
            Side::B => id_b,
        };

        let envelope = seal_envelope(next_gen, data).map_err(B::map_ab_error)?;
        // Only advance in-memory (active, gen) AFTER write + truncate fully succeed!
        self.backend.write_raw(target_id, &envelope.0)?;
        self.meta[idx].set(SlotMeta { loaded: true, active: Some(target_side), gen: next_gen });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec;

    #[derive(Default)]
    struct MockBackend {
        objects: BTreeMap<Vec<u8>, Vec<u8>>,
        corrupt_ids: BTreeMap<Vec<u8>, bool>,
        fail_next_write: bool,
        simulate_missing_truncate_tail: bool,
    }

    impl RawSlotBackend for MockBackend {
        type Error = AbError;

        fn read_raw(&self, object_id: &[u8]) -> Result<RawReadOutcome, Self::Error> {
            if self.corrupt_ids.get(object_id).copied().unwrap_or(false) {
                return Ok(RawReadOutcome::Corrupt);
            }
            match self.objects.get(object_id) {
                None => Ok(RawReadOutcome::Missing),
                Some(raw) => {
                    let mut buf = ZeroizingBuf::with_exact_cap(raw.len())?;
                    buf.0.extend_from_slice(raw);
                    Ok(RawReadOutcome::Data(buf))
                }
            }
        }

        fn write_raw(&mut self, object_id: &[u8], data: &[u8]) -> Result<(), Self::Error> {
            if self.fail_next_write {
                self.fail_next_write = false;
                return Err(AbError::CorruptObject);
            }
            if self.simulate_missing_truncate_tail {
                self.simulate_missing_truncate_tail = false;
                let mut torn = data.to_vec();
                torn.extend_from_slice(b"STALE_TAIL_BYTES");
                self.objects.insert(object_id.to_vec(), torn);
                return Err(AbError::CorruptObject);
            }
            self.corrupt_ids.remove(object_id);
            self.objects.insert(object_id.to_vec(), data.to_vec());
            Ok(())
        }

        fn map_ab_error(err: AbError) -> Self::Error {
            err
        }
    }

    #[test]
    fn ping_pong_and_power_cut_recovery() {
        let mut st = AbStorage::new(MockBackend::default());
        assert_eq!(st.load_slot(StorageSlot::Vault).unwrap(), None);

        // Gen 1 -> A, Gen 2 -> B, Gen 3 -> A
        st.commit_slot(StorageSlot::Vault, b"payload-v1-long-data").unwrap();
        assert_eq!(st.slot_state(StorageSlot::Vault), (1, Some(Side::A)));
        st.commit_slot(StorageSlot::Vault, b"payload-v2-longer-data").unwrap();
        assert_eq!(st.slot_state(StorageSlot::Vault), (2, Some(Side::B)));
        st.commit_slot(StorageSlot::Vault, b"payload-v3").unwrap();
        assert_eq!(st.slot_state(StorageSlot::Vault), (3, Some(Side::A)));

        // Power cut between write() and truncate() on inactive side B leaves stale tail.
        st.backend.simulate_missing_truncate_tail = true;
        assert!(st.commit_slot(StorageSlot::Vault, b"v4").is_err());
        // Active side stays A @ gen 3!
        assert_eq!(st.slot_state(StorageSlot::Vault), (3, Some(Side::A)));

        // Simulate cold reboot (fresh AbStorage reading persisted MockBackend).
        let backend = st.backend;
        let mut rebooted = AbStorage::new(backend);
        assert_eq!(rebooted.load_slot(StorageSlot::Vault).unwrap(), Some(b"payload-v3".to_vec()));
        assert_eq!(rebooted.slot_state(StorageSlot::Vault), (3, Some(Side::A)));

        // Next commit overwrites corrupted inactive side B with gen 4 and succeeds.
        rebooted.commit_slot(StorageSlot::Vault, b"v4-ok").unwrap();
        assert_eq!(rebooted.slot_state(StorageSlot::Vault), (4, Some(Side::B)));

        // Mid-write bit flip on active side B? Wait: flip inactive side A -> recovers B gen 4.
        let (id_a, id_b) = slot_object_ids(StorageSlot::Vault);
        rebooted.backend.objects.get_mut(id_a).unwrap()[10] ^= 0xff;
        let mut rebooted2 = AbStorage::new(rebooted.backend);
        assert_eq!(rebooted2.load_slot(StorageSlot::Vault).unwrap(), Some(b"v4-ok".to_vec()));

        // Both sides corrupted -> fails closed!
        rebooted2.backend.objects.get_mut(id_b).unwrap()[5] ^= 0x01;
        let rebooted3 = AbStorage::new(rebooted2.backend);
        assert_eq!(rebooted3.load_slot(StorageSlot::Vault), Err(AbError::CorruptObject));
    }

    #[test]
    fn corrupt_single_side_and_equal_gen_fail_closed() {
        let (id_a, id_b) = slot_object_ids(StorageSlot::SlashingWatermarks);
        let mut b = MockBackend::default();
        b.objects.insert(id_a.to_vec(), vec![0xde, 0xad, 0xbe, 0xef]);
        let st = AbStorage::new(b);
        assert_eq!(st.load_slot(StorageSlot::SlashingWatermarks), Err(AbError::CorruptObject));

        let env = seal_envelope(5, b"same-gen").unwrap();
        let mut b2 = MockBackend::default();
        b2.objects.insert(id_a.to_vec(), env.0.clone());
        b2.objects.insert(id_b.to_vec(), env.0.clone());
        let st2 = AbStorage::new(b2);
        assert_eq!(st2.load_slot(StorageSlot::SlashingWatermarks), Err(AbError::CorruptObject));
    }
}
