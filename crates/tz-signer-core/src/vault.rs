//! Cold RPMB Vault (`tz_signer_vault_v4`) and Append-Only Dual-Key Directory (`tz_signer_sdir_v4`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    AdminPolicy, Bytes32, Bytes48, EpochLease, LeafRegionBounds, NetworkClass, PolicyConfig, Root,
    TaError, ValidatorPubkeyInfo, ValidatorSlotId, Version, MAX_ADMIN_SIGNERS,
    MAX_FEE_RECIPIENT_ALLOWLIST, MAX_VALIDATOR_SLOTS, SCHEME_BLS, SCHEME_DUAL_BLS_XMSS,
    SCHEME_LEAN_XMSS, VRF_SLOTS_PER_CHUNK, XMSS_PP_LEN,
};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::admin_auth::{compute_admin_set_hash, validate_admin_policy, X25519SecretKey};
use crate::crypto::bls::BlsSecretKey;
use crate::fork::SigningContext;
use crate::ledger::swm_codec::{open_tagged_object, seal_tagged_object};
use crate::ledger::xmss_region::{validate_region_bounds, SlotLedgerRecord};

const VAULT_MAGIC: [u8; 4] = *b"TZV4";
const VAULT_VERSION: u8 = 4;
const SDIR_MAGIC: [u8; 4] = *b"TZSD";
const SDIR_VERSION: u8 = 4;

#[derive(Clone)]
pub struct ValidatorSecretSlot {
    pub slot_id: ValidatorSlotId,
    pub scheme_id: u16,
    pub bls_sk: Option<BlsSecretKey>,
    pub bls_pk: Option<Bytes48>,
    pub xmss_seed: Option<Zeroizing<Bytes32>>,
    pub xmss_public_param: Option<[u8; XMSS_PP_LEN]>,
    pub xmss_pk: Option<Bytes32>,
    pub vrf_seed: Option<Zeroizing<Bytes32>>,
    pub vrf_roots: [Option<(u64, Bytes32)>; 2],
}

impl ValidatorSecretSlot {
    pub fn vrf_root_for_chunk(&self, chunk_idx: u64) -> Option<Bytes32> {
        self.vrf_roots.iter().flatten().find(|(c, _)| *c == chunk_idx).map(|(_, r)| *r)
    }

    pub fn try_seal_vrf_root(
        &mut self,
        chunk_idx: u64,
        root: Bytes32,
        lease: &EpochLease,
        slots_per_epoch: u64,
        vrf_high_slot: Option<u64>,
    ) -> Result<bool, TaError> {
        let (lease_start, _) = vrf_chunk_intersects_lease(chunk_idx, lease, slots_per_epoch)?;
        if let Some(existing) = self.vrf_root_for_chunk(chunk_idx) {
            return if bool::from(existing.ct_eq(&root)) { Ok(false) } else { Err(TaError::PolicyViolation) };
        }
        let active_chunk = vrf_high_slot.map_or(lease_start, |s| s.max(lease_start)) / VRF_SLOTS_PER_CHUNK;
        match (self.vrf_roots[0], self.vrf_roots[1]) {
            (None, None) => {
                if chunk_idx != active_chunk {
                    return Err(TaError::LeaseViolation);
                }
                self.vrf_roots[0] = Some((chunk_idx, root));
            }
            (Some((c0, _)), None) => {
                if active_chunk > c0 {
                    if chunk_idx != active_chunk {
                        return Err(TaError::LeaseViolation);
                    }
                    self.vrf_roots = [Some((chunk_idx, root)), None];
                } else {
                    if c0.checked_add(1) != Some(chunk_idx) {
                        return Err(TaError::LeaseViolation);
                    }
                    self.vrf_roots[1] = Some((chunk_idx, root));
                }
            }
            (Some(_), Some((c1, r1))) => {
                if active_chunk < c1 {
                    return Err(TaError::LeaseViolation);
                }
                if active_chunk == c1 {
                    if c1.checked_add(1) != Some(chunk_idx) {
                        return Err(TaError::LeaseViolation);
                    }
                    self.vrf_roots = [Some((c1, r1)), Some((chunk_idx, root))];
                } else {
                    if chunk_idx != active_chunk {
                        return Err(TaError::LeaseViolation);
                    }
                    self.vrf_roots = [Some((chunk_idx, root)), None];
                }
            }
            (None, Some(_)) => return Err(TaError::StorageError),
        }
        Ok(true)
    }

    pub fn to_pubkey_info(&self, rec: &SlotLedgerRecord) -> ValidatorPubkeyInfo {
        ValidatorPubkeyInfo {
            slot_id: self.slot_id,
            scheme_id: self.scheme_id,
            bls_pk: self.bls_pk,
            xmss_pk: self.xmss_pk,
            xmss_public_param: self.xmss_public_param,
            xmss_root_finalized: self.xmss_pk.is_some(),
            vrf_roots: self.vrf_roots,
            gen_next_leaf: rec.region_2_gen_next,
            bid_next_leaf: rec.region_3_bid_next,
            att_high_leaf: (!rec.region_0_att.is_empty()).then_some(rec.region_0_att.high_leaf),
            slot_high_leaf: (!rec.region_1_slot.is_empty()).then_some(rec.region_1_slot.high_leaf),
            vrf_high_slot: (!rec.vrf.is_empty()).then_some(rec.vrf.high_slot),
            tombstoned: rec.tombstone,
            dpa_locked: rec.is_dpa_locked(),
        }
    }
}

#[derive(Clone)]
pub struct VaultState {
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    pub chain_id: u64,
    pub network_class: NetworkClass,
    pub admin_policy: AdminPolicy,
    pub admin_nonce: u64,
    pub admin_xmss_last_leaves: Vec<Option<u32>>,
    pub import_x25519_sk: X25519SecretKey,
    pub pq_psk: Zeroizing<Bytes32>,
    pub policy: PolicyConfig,
    pub epoch_lease: EpochLease,
    pub region_bounds: [LeafRegionBounds; 4],
    pub slots: Vec<ValidatorSecretSlot>,
    pub bls_index: BTreeMap<Bytes48, ValidatorSlotId>,
    pub xmss_index: BTreeMap<Bytes32, ValidatorSlotId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdirEntry {
    pub slot_id: ValidatorSlotId,
    pub scheme_id: u16,
    #[serde(with = "tz_signer_wire::codec::opt_fixed_bytes")]
    pub bls_pk: Option<Bytes48>,
    pub xmss_pk: Option<Bytes32>,
    pub vrf_roots: [Option<(u64, Bytes32)>; 2],
}

#[derive(Serialize, Deserialize)]
struct PersistedSlot {
    slot_id: ValidatorSlotId,
    scheme_id: u16,
    bls_sk: Option<Bytes32>,
    #[serde(with = "tz_signer_wire::codec::opt_fixed_bytes")]
    bls_pk: Option<Bytes48>,
    xmss_seed: Option<Bytes32>,
    xmss_public_param: Option<[u8; XMSS_PP_LEN]>,
    xmss_pk: Option<Bytes32>,
    vrf_seed: Option<Bytes32>,
    vrf_roots: [Option<(u64, Bytes32)>; 2],
}

impl Drop for PersistedSlot {
    fn drop(&mut self) {
        self.bls_sk.zeroize();
        self.xmss_seed.zeroize();
        self.vrf_seed.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedVault {
    genesis_validators_root: Root,
    genesis_fork_version: Version,
    chain_id: u64,
    network_class: NetworkClass,
    admin_policy: AdminPolicy,
    admin_nonce: u64,
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    admin_xmss_last_leaves: Vec<Option<u32>>,
    import_x25519_sk: Bytes32,
    pq_psk: Bytes32,
    policy: PolicyConfig,
    epoch_lease: EpochLease,
    region_bounds: [LeafRegionBounds; 4],
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_SLOTS>")]
    slots: Vec<PersistedSlot>,
}

impl Drop for PersistedVault {
    fn drop(&mut self) {
        self.import_x25519_sk.zeroize();
        self.pq_psk.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedSdir {
    gvr: Root,
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, MAX_VALIDATOR_SLOTS>")]
    entries: Vec<SdirEntry>,
}

pub fn validate_epoch_lease(lease: &EpochLease, slots_per_epoch: u64) -> Result<(), TaError> {
    if lease.min_epoch > lease.max_epoch {
        return Err(TaError::LeaseViolation);
    }
    lease
        .max_epoch
        .checked_add(1)
        .and_then(|e| e.checked_mul(slots_per_epoch))
        .ok_or(TaError::LeaseViolation)?;
    Ok(())
}

/// Validates that `chunk_idx` intersects `[lease.min_epoch, lease.max_epoch]` using checked arithmetic.
pub fn vrf_chunk_intersects_lease(
    chunk_idx: u64,
    lease: &EpochLease,
    slots_per_epoch: u64,
) -> Result<(u64, u64), TaError> {
    validate_epoch_lease(lease, slots_per_epoch)?;
    let chunk_start = chunk_idx.checked_mul(VRF_SLOTS_PER_CHUNK).ok_or(TaError::LeaseViolation)?;
    let chunk_end = chunk_start.checked_add(VRF_SLOTS_PER_CHUNK - 1).ok_or(TaError::LeaseViolation)?;
    let lease_start = lease.min_epoch.checked_mul(slots_per_epoch).ok_or(TaError::LeaseViolation)?;
    let lease_end = lease
        .max_epoch
        .checked_add(1)
        .and_then(|e| e.checked_mul(slots_per_epoch))
        .and_then(|s| s.checked_sub(1))
        .ok_or(TaError::LeaseViolation)?;
    if chunk_end < lease_start || chunk_start > lease_end {
        return Err(TaError::LeaseViolation);
    }
    Ok((lease_start, lease_end))
}

pub fn validate_scheme_id(scheme_id: u16) -> Result<(), TaError> {
    match scheme_id {
        SCHEME_BLS | SCHEME_LEAN_XMSS | SCHEME_DUAL_BLS_XMSS => Ok(()),
        _ => Err(TaError::InvalidScheme),
    }
}

pub fn validate_policy_config(policy: &PolicyConfig) -> Result<(), TaError> {
    if policy.fee_recipient_allowlist.len() > MAX_FEE_RECIPIENT_ALLOWLIST {
        return Err(TaError::PolicyViolation);
    }
    Ok(())
}

impl VaultState {
    pub fn signing_context(&self) -> SigningContext {
        SigningContext {
            preset: self.policy.preset,
            genesis_fork_version: self.genesis_fork_version,
            capella_fork_version: self.policy.capella_fork_version,
        }
    }

    pub fn admin_set_hash(&self) -> Root { compute_admin_set_hash(&self.admin_policy) }
    pub fn slot(&self, id: ValidatorSlotId) -> Option<&ValidatorSecretSlot> { self.slots.get(usize::from(id.0)) }

    pub fn rebuild_indices(&mut self) -> Result<(), TaError> {
        self.bls_index.clear();
        self.xmss_index.clear();
        for (i, s) in self.slots.iter().enumerate() {
            if usize::from(s.slot_id.0) != i { return Err(TaError::StorageError); }
            if let Some(bpk) = s.bls_pk {
                if self.bls_index.insert(bpk, s.slot_id).is_some() { return Err(TaError::StorageError); }
            }
            if let Some(xpk) = s.xmss_pk {
                if self.xmss_index.insert(xpk, s.slot_id).is_some() { return Err(TaError::StorageError); }
            }
        }
        Ok(())
    }

    pub fn encode_vault(&self) -> Result<Zeroizing<Vec<u8>>, TaError> {
        let slots = self.slots.iter().map(|s| PersistedSlot {
            slot_id: s.slot_id,
            scheme_id: s.scheme_id,
            bls_sk: s.bls_sk.as_ref().map(|k| *k.as_secret_bytes()),
            bls_pk: s.bls_pk,
            xmss_seed: s.xmss_seed.as_ref().map(|k| **k),
            xmss_public_param: s.xmss_public_param,
            xmss_pk: s.xmss_pk,
            vrf_seed: s.vrf_seed.as_ref().map(|k| **k),
            vrf_roots: s.vrf_roots,
        }).collect();
        let pv = PersistedVault {
            genesis_validators_root: self.genesis_validators_root,
            genesis_fork_version: self.genesis_fork_version,
            chain_id: self.chain_id,
            network_class: self.network_class,
            admin_policy: self.admin_policy.clone(),
            admin_nonce: self.admin_nonce,
            admin_xmss_last_leaves: self.admin_xmss_last_leaves.clone(),
            import_x25519_sk: *self.import_x25519_sk.as_secret_bytes(),
            pq_psk: *self.pq_psk,
            policy: self.policy.clone(),
            epoch_lease: self.epoch_lease,
            region_bounds: self.region_bounds,
            slots,
        };
        let body = Zeroizing::new(postcard::to_allocvec(&pv).map_err(|_| TaError::StorageError)?);
        Ok(Zeroizing::new(seal_tagged_object(VAULT_MAGIC, VAULT_VERSION, body.as_slice())))
    }

    pub fn decode_vault(bytes: &[u8]) -> Result<Self, TaError> {
        let payload = open_tagged_object(bytes, VAULT_MAGIC, VAULT_VERSION).ok_or(TaError::StorageError)?;
        let (pv, rest) = postcard::take_from_bytes::<PersistedVault>(payload).map_err(|_| TaError::StorageError)?;
        if !rest.is_empty() || pv.slots.len() > MAX_VALIDATOR_SLOTS { return Err(TaError::StorageError); }
        validate_admin_policy(&pv.admin_policy).map_err(|_| TaError::StorageError)?;
        validate_policy_config(&pv.policy).map_err(|_| TaError::StorageError)?;
        validate_epoch_lease(&pv.epoch_lease, pv.policy.preset.slots_per_epoch())
            .map_err(|_| TaError::StorageError)?;
        validate_region_bounds(&pv.region_bounds).map_err(|_| TaError::StorageError)?;
        if pv.admin_xmss_last_leaves.len() != pv.admin_policy.signers.len() {
            return Err(TaError::StorageError);
        }
        for (s, leaf) in pv.admin_policy.signers.iter().zip(pv.admin_xmss_last_leaves.iter()) {
            if s.xmss_pk.is_none() && leaf.is_some() {
                return Err(TaError::StorageError);
            }
        }
        let import_x25519_sk = X25519SecretKey::from_bytes(&pv.import_x25519_sk).map_err(|_| TaError::StorageError)?;
        let mut slots = Vec::with_capacity(pv.slots.len());
        for ps in &pv.slots {
            let bls_sk = match ps.bls_sk {
                Some(raw) => Some(BlsSecretKey::from_bytes(&raw).map_err(|_| TaError::StorageError)?),
                None => None,
            };
            slots.push(ValidatorSecretSlot {
                slot_id: ps.slot_id,
                scheme_id: ps.scheme_id,
                bls_sk,
                bls_pk: ps.bls_pk,
                xmss_seed: ps.xmss_seed.map(Zeroizing::new),
                xmss_public_param: ps.xmss_public_param,
                xmss_pk: ps.xmss_pk,
                vrf_seed: ps.vrf_seed.map(Zeroizing::new),
                vrf_roots: ps.vrf_roots,
            });
        }
        let mut state = Self {
            genesis_validators_root: pv.genesis_validators_root,
            genesis_fork_version: pv.genesis_fork_version,
            chain_id: pv.chain_id,
            network_class: pv.network_class,
            admin_policy: pv.admin_policy.clone(),
            admin_nonce: pv.admin_nonce,
            admin_xmss_last_leaves: pv.admin_xmss_last_leaves.clone(),
            import_x25519_sk,
            pq_psk: Zeroizing::new(pv.pq_psk),
            policy: pv.policy.clone(),
            epoch_lease: pv.epoch_lease,
            region_bounds: pv.region_bounds,
            slots,
            bls_index: BTreeMap::new(),
            xmss_index: BTreeMap::new(),
        };
        state.rebuild_indices()?;
        Ok(state)
    }

    pub fn encode_sdir(&self) -> Result<Vec<u8>, TaError> {
        let entries = self.slots.iter().map(|s| SdirEntry {
            slot_id: s.slot_id,
            scheme_id: s.scheme_id,
            bls_pk: s.bls_pk,
            xmss_pk: s.xmss_pk,
            vrf_roots: s.vrf_roots,
        }).collect();
        let body = postcard::to_allocvec(&PersistedSdir { gvr: self.genesis_validators_root, entries })
            .map_err(|_| TaError::StorageError)?;
        Ok(seal_tagged_object(SDIR_MAGIC, SDIR_VERSION, &body))
    }

    pub fn decode_sdir(bytes: &[u8]) -> Result<(Root, Vec<SdirEntry>), TaError> {
        let payload = open_tagged_object(bytes, SDIR_MAGIC, SDIR_VERSION).ok_or(TaError::StorageError)?;
        let (ps, rest) = postcard::take_from_bytes::<PersistedSdir>(payload).map_err(|_| TaError::StorageError)?;
        if !rest.is_empty() || ps.entries.len() > MAX_VALIDATOR_SLOTS { return Err(TaError::StorageError); }
        Ok((ps.gvr, ps.entries))
    }
}
