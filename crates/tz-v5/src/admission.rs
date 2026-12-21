//! Compiled synthetic admission profile & 48-slot EIP-8483 / ERC-8517 validator directory.
//! No real network or host clock is trusted. Callers must supply authenticated directory
//! and monotonic checkpoint data.

use crate::policy::{shape, Duty, Mode, State};
use crate::storage::Hash;
use crate::V5_MAX_VALIDATORS;
use sha2::{Digest, Sha256};

pub const PROPOSE: u8 = 1;
pub const ATTEST: u8 = 2;
pub const EXIT: u8 = 4;

pub const EIP8483_VALIDATOR_PQ_DATA_LEN: usize = 80;
pub const EIP8483_BUILDER_PQ_DATA_LEN: usize = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Eip8483Role {
    Validator = 1,
    Builder = 2,
}

impl Eip8483Role {
    pub const fn pq_data_len(self) -> usize {
        match self {
            Eip8483Role::Validator => EIP8483_VALIDATOR_PQ_DATA_LEN,
            Eip8483Role::Builder => EIP8483_BUILDER_PQ_DATA_LEN,
        }
    }
}

/// ERC-8517 `(chain_id, role, account)` uniqueness tuple preventing same-chain/same-role
/// account collisions and cross-chain key reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erc8517Record {
    pub chain_id: u64,
    pub role: Eip8483Role,
    pub account: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotAdmission {
    pub slot_id: u8,
    pub xmss_pk: [u8; 40],
    pub role: Eip8483Role,
    pub erc8517: Option<Erc8517Record>,
    pub generation: u64,
    pub roles_mask: u8,
}

/// Multi-slot V5 validator admission directory tracking up to 48 slots (`0..48`),
/// EIP-8483 Validator/Builder `pq_data` rules, and ERC-8517 uniqueness invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorDirectoryV5 {
    pub generation: u64,
    slots: [Option<SlotAdmission>; V5_MAX_VALIDATORS],
}

impl ValidatorDirectoryV5 {
    pub const fn new(generation: u64) -> Self {
        Self { generation, slots: [None; V5_MAX_VALIDATORS] }
    }

    pub fn slot(&self, slot_id: u8) -> Option<&SlotAdmission> {
        self.slots.get(usize::from(slot_id)).and_then(|s| s.as_ref())
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Validates and registers a validator/builder slot, rejecting:
    /// - out-of-range `slot_id >= 48` or occupied slot
    /// - invalid/zero `xmss_pk` or mismatched EIP-8483 `pq_data` length/prefix
    /// - cross-slot / cross-chain `xmss_pk` reuse
    /// - duplicate ERC-8517 `(chain_id, role, account)` tuple
    pub fn register_slot(
        &mut self,
        cfg: &Config,
        slot_id: u8,
        xmss_pk: [u8; 40],
        role: Eip8483Role,
        pq_data: &[u8],
        erc8517: Option<Erc8517Record>,
        roles_mask: u8,
    ) -> Result<(), Denied> {
        let _ = cfg.digest()?;
        let idx = usize::from(slot_id);
        if idx >= V5_MAX_VALIDATORS || self.slots[idx].is_some() {
            return Err(Denied::Directory);
        }
        if roles_mask == 0 || (roles_mask & !cfg.roles) != 0 {
            return Err(Denied::Scope);
        }
        if xmss_pk[..20] == [0u8; 20] || xmss_pk[20..] == [0u8; 20] {
            return Err(Denied::Directory);
        }
        if pq_data.len() != role.pq_data_len() || pq_data[..40] != xmss_pk {
            return Err(Denied::Directory);
        }
        if let Some(rec) = erc8517 {
            if rec.chain_id != cfg.chain || rec.role != role {
                return Err(Denied::Scope);
            }
        }
        for existing in self.slots.iter().flatten() {
            // Never allow same XMSS key material across slots or chains.
            if existing.xmss_pk == xmss_pk {
                return Err(Denied::Directory);
            }
            if let (Some(a), Some(b)) = (existing.erc8517, erc8517) {
                if a == b {
                    return Err(Denied::Directory);
                }
            }
        }
        self.generation = self.generation.checked_add(1).ok_or(Denied::Directory)?;
        self.slots[idx] = Some(SlotAdmission {
            slot_id,
            xmss_pk,
            role,
            erc8517,
            generation: self.generation,
            roles_mask,
        });
        Ok(())
    }

    /// Computes canonical `TZ-DIRECTORY-V5` digest domain-bound to `TZ-INIT-ID-V5` (`cfg.digest()`).
    pub fn directory_digest(&self, cfg: &Config) -> Result<Hash, Denied> {
        let cfg_digest = cfg.digest()?;
        let mut h = Sha256::new();
        h.update(b"TZ-DIRECTORY-V5");
        h.update(cfg_digest);
        h.update(self.generation.to_be_bytes());
        for (i, slot) in self.slots.iter().enumerate() {
            match slot {
                None => h.update([0u8]),
                Some(entry) => {
                    h.update([1u8, i as u8, entry.role as u8, entry.roles_mask]);
                    h.update(entry.xmss_pk);
                    h.update(entry.generation.to_be_bytes());
                    match entry.erc8517 {
                        None => h.update([0u8]),
                        Some(rec) => {
                            h.update([1u8, rec.role as u8]);
                            h.update(rec.chain_id.to_be_bytes());
                            h.update(rec.account.to_be_bytes());
                        }
                    }
                }
            }
        }
        Ok(h.finalize().into())
    }
}

#[derive(Clone, Copy)]
pub struct Config {
    pub gvr: Hash,
    pub chain: u64,
    pub network: u8,
    pub fork: [u8; 4],
    pub first: u64,
    pub until: u64,
    pub slots_per_epoch: u64,
    pub roles: u8,
    pub mode: Mode,
    pub versions: [u8; 4],
    pub admins: Hash,
    pub policy: Hash,
    pub lease: [u64; 2],
}

#[derive(Clone, Copy)]
pub struct Directory {
    pub validator: Hash,
    pub key: Hash,
    pub record: u32,
    pub generation: u64,
    pub roles: u8,
}

#[derive(Clone, Copy)]
pub struct Clock {
    pub authenticated_slot: u64,
    pub durable_floor: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Denied {
    Configuration,
    Directory,
    Time,
    Scope,
    History,
}

impl Config {
    pub fn digest(&self) -> Result<Hash, Denied> {
        if self.gvr == [0; 32]
            || self.chain == 0
            || self.network != 0xfe
            || self.fork == [0; 4]
            || self.first >= self.until
            || self.slots_per_epoch != 32
            || self.roles == 0
            || self.roles & !7 != 0
            || self.versions != [1, 25, 5, 5]
            || self.admins == [0; 32]
            || self.policy == [0; 32]
            || self.lease[0] > self.lease[1]
        {
            return Err(Denied::Configuration);
        }
        let mut h = Sha256::new();
        h.update(b"TZ-INIT-ID-V5");
        h.update(self.gvr);
        h.update(self.chain.to_be_bytes());
        h.update([self.network]);
        h.update(self.fork);
        for v in [
            self.first,
            self.until,
            self.slots_per_epoch,
            self.lease[0],
            self.lease[1],
        ] {
            h.update(v.to_be_bytes())
        }
        h.update([
            self.roles,
            match self.mode {
                Mode::Fixed => 1,
                Mode::Orbit => 2,
            },
        ]);
        h.update(self.versions);
        h.update(self.admins);
        h.update(self.policy);
        Ok(h.finalize().into())
    }

    pub fn init_id(&self) -> Result<[u8; 16], Denied> {
        let mut id = [0; 16];
        id.copy_from_slice(&self.digest()?[..16]);
        Ok(id)
    }

    pub fn binding(&self, d: &Directory) -> Result<Hash, Denied> {
        let cfg = self.digest()?;
        if d.validator == [0; 32]
            || d.key == [0; 32]
            || d.generation == 0
            || d.roles == 0
            || d.roles & !self.roles != 0
        {
            return Err(Denied::Directory);
        }
        let mut h = Sha256::new();
        h.update(b"TZ-DIRECTORY-V5");
        h.update(cfg);
        h.update(d.validator);
        h.update(d.key);
        h.update(d.record.to_be_bytes());
        h.update(d.generation.to_be_bytes());
        h.update([d.roles]);
        Ok(h.finalize().into())
    }

    pub fn check(
        &self,
        d: &Directory,
        sealed: Hash,
        time: Option<Clock>,
        duty: Duty,
        state: State,
    ) -> Result<(), Denied> {
        if self.binding(d)? != sealed {
            return Err(Denied::Directory);
        }
        let clock = time.ok_or(Denied::Time)?;
        let slot = clock.authenticated_slot;
        if slot < clock.durable_floor || slot < self.first || slot >= self.until {
            return Err(Denied::Time);
        }
        let epoch = slot / self.slots_per_epoch;
        if epoch < self.lease[0] || epoch > self.lease[1] {
            return Err(Denied::Scope);
        }
        let role = match duty {
            Duty::Block(s) if s == slot => PROPOSE,
            Duty::Vote(s, t) if t == epoch && shape(s, t) => ATTEST,
            Duty::Exit if self.mode == Mode::Orbit => EXIT,
            _ => return Err(Denied::Scope),
        };
        if d.roles & role == 0 {
            return Err(Denied::Scope);
        }
        let mut staged = state;
        staged.protect(duty).ok_or(Denied::History)
    }
}

impl<T: crate::journal::Objects> crate::journal::Journal<T> {
    /// Runs only under an exclusive writer. The durable time floor is authenticated
    /// separately by the caller and never inferred from historical duties.
    pub fn authorized_reserve(
        &mut self,
        cfg: &Config,
        directory: &Directory,
        clock: Option<Clock>,
        duty: Duty,
        expected: u32,
        coverage: &[(u64, u64)],
    ) -> Result<State, Denied> {
        if cfg.mode != self.mode {
            return Err(Denied::Configuration);
        }
        let (_, s) = self.recover().ok_or(Denied::History)?;
        cfg.check(directory, self.binding, clock, duty, s)?;
        self.reserve(duty, expected, coverage)
            .map_err(|_| Denied::History)
    }
}
