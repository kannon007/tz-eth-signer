//! Authenticated V5 Clean-Slate `SDirV5` (~6.4 KiB) and `ColdV5` (`<= 16 KiB`).

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode, V5_MAX_VALIDATORS_WIRE};
use tz_signer_wire::pq_v25_ext::ValidatorTargetV25;
use tz_signer_wire::pq_v25_handover::SlotHandoverStateV25;
use tz_signer_wire::{Bytes48, Root, TaError};
use tz_v5::boot_classify::ObjectMeta;
use tz_v5::handover::{Closed, MAX_CLOSED_SEGMENTS};
use tz_v5::V5_MAX_VALIDATORS;

use crate::crypto::admin_auth::validate_ed25519_pk;
use crate::v5_types::{decode_tagged, encode_tagged, opt_bytes40, sha256_bytes, V5_DATA_VERSION};

pub const SDIR_V5_MAGIC: [u8; 4] = *b"TZD5";
pub const COLD_V5_MAGIC: [u8; 4] = *b"TZC5";
pub const COLD_V5_MAX_BYTES: usize = 16 * 1024;

mod opt_pending_pop_v5 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(val: &Option<(u32, [u8; 40])>, s: S) -> Result<S::Ok, S::Error> {
        val.map(|(leaf, b)| {
            let (mut hi, mut lo) = ([0u8; 32], [0u8; 8]);
            hi.copy_from_slice(&b[..32]);
            lo.copy_from_slice(&b[32..40]);
            (leaf, hi, lo)
        })
        .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<(u32, [u8; 40])>, D::Error> {
        Ok(Option::<(u32, [u8; 32], [u8; 8])>::deserialize(d)?.map(|(leaf, hi, lo)| {
            let mut b = [0u8; 40];
            b[..32].copy_from_slice(&hi);
            b[32..40].copy_from_slice(&lo);
            (leaf, b)
        }))
    }
}

/// Public per-slot directory record persisted in `tz_signer_sdir_v5_{a,b}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct V5SdirEntry {
    pub slot_id: u8,
    pub role: Erc8517Role,
    pub mode: V5Mode,
    #[serde(with = "tz_signer_wire::codec::opt_fixed_bytes")]
    pub bls_pk: Option<Bytes48>,
    #[serde(with = "opt_bytes40")]
    pub xmss_pk: Option<[u8; 40]>,
    #[serde(with = "opt_bytes40")]
    pub vrf_root: Option<[u8; 40]>,
    pub xmss_finalized: bool,
    pub registered: bool,
    pub tombstoned: bool,
    pub erc8517_chain_id: Option<u64>,
    pub erc8517_account: Option<u32>,
    pub log_lifetime: u8,
}

/// Authenticated `tz_signer_sdir_v5_{a,b}` (~6.4 KiB max for 48 slots).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SDirV5 {
    pub version: u8,
    pub gen: u64,
    pub init_id: [u8; 32],
    pub gvr: Root,
    pub chain_id: u64,
    pub directory_gen: u64,
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub entries: Vec<V5SdirEntry>,
}

impl SDirV5 {
    pub fn new_empty(init_id: [u8; 32], gvr: Root, chain_id: u64) -> Self {
        Self {
            version: V5_DATA_VERSION,
            gen: 1,
            init_id,
            gvr,
            chain_id,
            directory_gen: 1,
            entries: Vec::new(),
        }
    }

    pub fn is_initial_state(&self) -> bool {
        self.gen == 1 && self.directory_gen == 1 && self.entries.is_empty()
    }

    pub fn entry(&self, slot_id: u8) -> Option<&V5SdirEntry> {
        self.entries.iter().find(|e| e.slot_id == slot_id)
    }

    pub fn entry_mut(&mut self, slot_id: u8) -> Option<&mut V5SdirEntry> {
        self.entries.iter_mut().find(|e| e.slot_id == slot_id)
    }

    pub fn entry_by_xmss(&self, pk: &LeanXmssV25PublicKey) -> Option<&V5SdirEntry> {
        let arr = pk.try_to_array().ok()?;
        self.entries
            .iter()
            .find(|e| e.xmss_pk.is_some_and(|k| bool::from(k.ct_eq(&arr))))
    }

    pub(crate) fn resolve_target(&self, target: &ValidatorTargetV25) -> Result<u8, TaError> {
        match target {
            ValidatorTargetV25::Slot(id) => Ok(*id),
            ValidatorTargetV25::Pubkey(pk) => {
                Ok(self.entry_by_xmss(pk).ok_or(TaError::UnknownValidator)?.slot_id)
            }
        }
    }

    pub fn has_erc8517_collision(&self, chain_id: u64, role: Erc8517Role, account: u32) -> bool {
        self.entries.iter().any(|e| {
            e.erc8517_chain_id == Some(chain_id)
                && e.role == role
                && e.erc8517_account == Some(account)
        })
    }

    pub fn has_xmss_pk(&self, pk: &[u8; 40]) -> bool {
        self.entries
            .iter()
            .any(|e| e.xmss_pk.is_some_and(|k| bool::from(k.ct_eq(pk))))
    }

    pub fn encode(&self) -> Result<Vec<u8>, TaError> {
        encode_tagged(SDIR_V5_MAGIC, self)
    }

    pub fn decode(raw: &[u8]) -> Result<(Self, ObjectMeta), TaError> {
        let sd: Self = decode_tagged(SDIR_V5_MAGIC, raw)?;
        if sd.version != V5_DATA_VERSION
            || sd.gen == 0
            || sd.directory_gen == 0
            || sd.init_id == [0u8; 32]
            || sd.gvr == [0u8; 32]
            || sd.chain_id == 0
            || sd.entries.len() > V5_MAX_VALIDATORS
        {
            return Err(TaError::StorageError);
        }
        for (i, e) in sd.entries.iter().enumerate() {
            if usize::from(e.slot_id) >= V5_MAX_VALIDATORS {
                return Err(TaError::StorageError);
            }
            match e.role {
                Erc8517Role::Validator if e.xmss_finalized => {
                    if e.vrf_root.is_none_or(|vr| vr == [0u8; 40]) {
                        return Err(TaError::StorageError);
                    }
                }
                Erc8517Role::Builder if e.vrf_root.is_some() => {
                    return Err(TaError::StorageError);
                }
                _ => {}
            }
            for o in &sd.entries[i + 1..] {
                if o.slot_id == e.slot_id {
                    return Err(TaError::StorageError);
                }
                if let (Some(a), Some(b)) = (e.xmss_pk, o.xmss_pk) {
                    if a == b {
                        return Err(TaError::StorageError);
                    }
                }
                if let (Some(ac), Some(aa), Some(bc), Some(ba)) = (
                    e.erc8517_chain_id,
                    e.erc8517_account,
                    o.erc8517_chain_id,
                    o.erc8517_account,
                ) {
                    if ac == bc && e.role == o.role && aa == ba {
                        return Err(TaError::StorageError);
                    }
                }
            }
        }
        let meta = ObjectMeta {
            init_id: sd.init_id,
            gen: sd.gen,
            is_initial_state: sd.is_initial_state(),
            hash: sha256_bytes(raw),
        };
        Ok((sd, meta))
    }
}

/// Persisted per-slot handover lock state in `ColdV5`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SlotHandoverState {
    #[default]
    NativeFresh = 0,
    HandoverLocked = 1,
    UnlockedByTombstone = 2,
    UnlockedByEmergencySkip = 3,
}

impl SlotHandoverState {
    pub const fn to_wire(self) -> SlotHandoverStateV25 {
        match self {
            Self::NativeFresh => SlotHandoverStateV25::NativeFresh,
            Self::HandoverLocked => SlotHandoverStateV25::HandoverLocked,
            Self::UnlockedByTombstone => SlotHandoverStateV25::UnlockedByTombstone,
            Self::UnlockedByEmergencySkip => SlotHandoverStateV25::UnlockedByEmergencySkip,
        }
    }

    pub const fn is_locked(self) -> bool {
        matches!(self, Self::HandoverLocked)
    }
}

/// Persisted handover unlock audit record in `ColdV5`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum HandoverAuditRecord {
    Tombstone {
        source_device_pk: [u8; 32],
        source_init_id: [u8; 32],
        source_anchor_gen: u64,
        revocation_digest: [u8; 32],
    },
    EmergencySkipAhead {
        recovery_id: [u8; 32],
        skipped_leaf_count: u64,
    },
}

/// Per-slot cold state (`U_base` closed intervals, DPA strikes, pending PoP, handover state).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct V5ColdSlot {
    pub slot_id: u8,
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, MAX_CLOSED_SEGMENTS>")]
    pub closed_intervals: Vec<(u64, u64)>,
    pub dpa_strikes: u8,
    pub tombstoned: bool,
    #[serde(with = "opt_pending_pop_v5")]
    pub pending_pop: Option<(u32, [u8; 40])>,
    pub last_handover_transfer_id: Option<[u8; 32]>,
    pub handover_state: SlotHandoverState,
    pub expected_source_device_pk: Option<[u8; 32]>,
    pub handover_audit: Option<HandoverAuditRecord>,
}

impl V5ColdSlot {
    pub fn new(slot_id: u8) -> Self {
        Self {
            slot_id,
            closed_intervals: Vec::new(),
            dpa_strikes: 0,
            tombstoned: false,
            pending_pop: None,
            last_handover_transfer_id: None,
            handover_state: SlotHandoverState::NativeFresh,
            expected_source_device_pk: None,
            handover_audit: None,
        }
    }

    pub fn new_handover_locked(slot_id: u8, expected_source_device_pk: Option<[u8; 32]>) -> Self {
        let mut s = Self::new(slot_id);
        s.handover_state = SlotHandoverState::HandoverLocked;
        s.expected_source_device_pk = expected_source_device_pk;
        s
    }

    pub fn is_handover_locked(&self) -> bool {
        self.handover_state.is_locked()
    }

    pub fn to_closed(&self) -> Result<Closed, TaError> {
        let mut c = Closed::default();
        for &(a, b) in &self.closed_intervals {
            c.insert(a, b).ok_or(TaError::StorageError)?;
        }
        Ok(c)
    }

    pub fn set_closed(&mut self, c: &Closed) {
        self.closed_intervals = c.as_slice().to_vec();
    }

    pub fn is_dpa_locked(&self) -> bool {
        self.dpa_strikes >= crate::v25_state::V25_DPA_MAX_STRIKES
    }
}

/// Validates cold-slot active & unlocked status:
/// `ValidatorDisabled` -> `ValidatorLockedDpa` -> `ValidatorHandoverLocked`.
pub(crate) fn check_cold_active_unlocked(cold_slot: &V5ColdSlot) -> Result<(), TaError> {
    if cold_slot.tombstoned { return Err(TaError::ValidatorDisabled); }
    if cold_slot.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
    if cold_slot.is_handover_locked() { return Err(TaError::ValidatorHandoverLocked); }
    Ok(())
}

/// Validates a PQ slot's directory + cold state in canonical error precedence order.
pub(crate) fn check_pq_slot_ready<C: core::ops::Deref<Target = V5ColdSlot>>(
    entry: &V5SdirEntry,
    cold_slot: Option<C>,
    expect_registered: bool,
) -> Result<C, TaError> {
    if entry.tombstoned { return Err(TaError::ValidatorDisabled); }
    let cold_slot = cold_slot.ok_or(TaError::UnknownValidator)?;
    check_cold_active_unlocked(&cold_slot)?;
    match (expect_registered, entry.registered) {
        (true, false) => return Err(TaError::UnknownValidator),
        (false, true) => return Err(TaError::PolicyViolation),
        _ => {}
    }
    if !entry.xmss_finalized { return Err(TaError::ValidatorPendingRoot); }
    Ok(cold_slot)
}

/// Authenticated `tz_signer_cold_v5_{a,b}` (`<= 16 KiB` for 48 slots).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ColdV5 {
    pub version: u8,
    pub gen: u64,
    pub init_id: [u8; 32],
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub slots: Vec<V5ColdSlot>,
}

impl ColdV5 {
    pub fn new_empty(init_id: [u8; 32]) -> Self {
        Self { version: V5_DATA_VERSION, gen: 1, init_id, slots: Vec::new() }
    }

    pub fn is_initial_state(&self) -> bool {
        self.gen == 1 && self.slots.is_empty()
    }

    pub fn slot(&self, slot_id: u8) -> Option<&V5ColdSlot> {
        self.slots.iter().find(|s| s.slot_id == slot_id)
    }

    pub fn slot_mut(&mut self, slot_id: u8) -> Option<&mut V5ColdSlot> {
        self.slots.iter_mut().find(|s| s.slot_id == slot_id)
    }

    pub fn encode(&self) -> Result<Vec<u8>, TaError> {
        let out = encode_tagged(COLD_V5_MAGIC, self)?;
        if out.len() > COLD_V5_MAX_BYTES {
            return Err(TaError::CapacityExceeded);
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<(Self, ObjectMeta), TaError> {
        if raw.len() > COLD_V5_MAX_BYTES {
            return Err(TaError::StorageError);
        }
        let c: Self = decode_tagged(COLD_V5_MAGIC, raw)?;
        if c.version != V5_DATA_VERSION
            || c.gen == 0
            || c.init_id == [0u8; 32]
            || c.slots.len() > V5_MAX_VALIDATORS
        {
            return Err(TaError::StorageError);
        }
        for (i, s) in c.slots.iter().enumerate() {
            if usize::from(s.slot_id) >= V5_MAX_VALIDATORS {
                return Err(TaError::StorageError);
            }
            let _ = s.to_closed()?;
            Self::validate_handover_invariants(s)?;
            if c.slots[i + 1..].iter().any(|o| o.slot_id == s.slot_id) {
                return Err(TaError::StorageError);
            }
        }
        let meta = ObjectMeta {
            init_id: c.init_id,
            gen: c.gen,
            is_initial_state: c.is_initial_state(),
            hash: sha256_bytes(raw),
        };
        Ok((c, meta))
    }

    fn validate_handover_invariants(s: &V5ColdSlot) -> Result<(), TaError> {
        match s.handover_state {
            SlotHandoverState::NativeFresh => {
                if s.expected_source_device_pk.is_some() || s.handover_audit.is_some() {
                    return Err(TaError::StorageError);
                }
            }
            SlotHandoverState::HandoverLocked => {
                if s.handover_audit.is_some() {
                    return Err(TaError::StorageError);
                }
                if let Some(pk) = s.expected_source_device_pk {
                    validate_ed25519_pk(&pk).map_err(|_| TaError::StorageError)?;
                }
            }
            SlotHandoverState::UnlockedByTombstone => {
                if s.expected_source_device_pk.is_some() {
                    return Err(TaError::StorageError);
                }
                match s.handover_audit {
                    Some(HandoverAuditRecord::Tombstone {
                        source_device_pk,
                        source_init_id,
                        source_anchor_gen,
                        revocation_digest,
                    }) => {
                        if source_init_id == [0u8; 32]
                            || source_anchor_gen < 1
                            || revocation_digest == [0u8; 32]
                        {
                            return Err(TaError::StorageError);
                        }
                        validate_ed25519_pk(&source_device_pk)
                            .map_err(|_| TaError::StorageError)?;
                    }
                    _ => return Err(TaError::StorageError),
                }
            }
            SlotHandoverState::UnlockedByEmergencySkip => {
                if s.expected_source_device_pk.is_some() {
                    return Err(TaError::StorageError);
                }
                match s.handover_audit {
                    Some(HandoverAuditRecord::EmergencySkipAhead {
                        recovery_id,
                        skipped_leaf_count,
                    }) => {
                        if recovery_id == [0u8; 32] || skipped_leaf_count < 1 {
                            return Err(TaError::StorageError);
                        }
                    }
                    _ => return Err(TaError::StorageError),
                }
            }
        }
        Ok(())
    }
}
