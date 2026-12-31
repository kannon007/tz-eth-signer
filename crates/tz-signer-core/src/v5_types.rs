//! Authenticated V5 Clean-Slate `VaultV5` & shared encoding/mode helpers (`#![no_std]`).

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_wire::pq_v25::{AdminPolicyV25, Erc8517Role, V5Mode, V5_MAX_VALIDATORS_WIRE};
use tz_signer_wire::{
    Bytes48, EpochLease, NetworkClass, PolicyConfig, Root, TaError, Version, MAX_ADMIN_SIGNERS,
};
use tz_v5::boot_classify::ObjectMeta;
use tz_v5::policy::{Mode, State, BID};
use tz_v5::V5_MAX_VALIDATORS;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::v5_dir_cold::{
    ColdV5, HandoverAuditRecord, SDirV5, SlotHandoverState, V5ColdSlot, V5SdirEntry,
    COLD_V5_MAX_BYTES,
};

pub const V5_DATA_VERSION: u8 = 8;
pub const VAULT_V5_MAGIC: [u8; 4] = *b"TZV5";
pub const MAX_RETIRED_ADMIN_XMSS_KEYS: usize = 64;

pub const fn mode_to_tz_v5(mode: V5Mode) -> Mode {
    match mode {
        V5Mode::Fixed => Mode::Fixed,
        V5Mode::Orbit => Mode::Orbit,
    }
}

/// Canonical initial `tz_v5::policy::State` for a newly activated slot under `mode`.
pub fn initial_state_for_mode(mode: Mode) -> State {
    match mode {
        Mode::Fixed => State { bid: BID, ..State::default() },
        Mode::Orbit => State::default(),
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(crate) fn encode_tagged<T: Serialize>(magic: [u8; 4], val: &T) -> Result<Vec<u8>, TaError> {
    let body = postcard::to_allocvec(val).map_err(|_| TaError::StorageError)?;
    let mut out = Vec::with_capacity(5 + body.len() + 32);
    out.extend_from_slice(&magic);
    out.push(V5_DATA_VERSION);
    out.extend_from_slice(&body);
    let tag: [u8; 32] = Sha256::digest(&out).into();
    out.extend_from_slice(&tag);
    Ok(out)
}

pub(crate) fn decode_tagged<T: for<'de> Deserialize<'de>>(
    magic: [u8; 4],
    raw: &[u8],
) -> Result<T, TaError> {
    if raw.len() < 37 || raw[..4] != magic || raw[4] != V5_DATA_VERSION {
        return Err(TaError::StorageError);
    }
    let payload_end = raw.len() - 32;
    let expected: [u8; 32] = Sha256::digest(&raw[..payload_end]).into();
    if !bool::from(expected.ct_eq(&raw[payload_end..])) {
        return Err(TaError::StorageError);
    }
    let (val, rest) =
        postcard::take_from_bytes::<T>(&raw[5..payload_end]).map_err(|_| TaError::StorageError)?;
    if !rest.is_empty() {
        return Err(TaError::StorageError);
    }
    Ok(val)
}

pub(crate) mod opt_bytes40 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(val: &Option<[u8; 40]>, s: S) -> Result<S::Ok, S::Error> {
        val.map(|b| {
            let (mut hi, mut lo) = ([0u8; 32], [0u8; 8]);
            hi.copy_from_slice(&b[..32]);
            lo.copy_from_slice(&b[32..40]);
            (hi, lo)
        })
        .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 40]>, D::Error> {
        Ok(Option::<([u8; 32], [u8; 8])>::deserialize(d)?.map(|(hi, lo)| {
            let mut b = [0u8; 40];
            b[..32].copy_from_slice(&hi);
            b[32..40].copy_from_slice(&lo);
            b
        }))
    }
}

/// Per-slot secret record stored in `VaultV5` (strictly NO `tree_cache`; seeds `ZeroizeOnDrop`).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct V5VaultSlot {
    pub slot_id: u8,
    pub bls_sk: Option<[u8; 32]>,
    #[zeroize(skip)]
    #[serde(with = "tz_signer_wire::codec::opt_fixed_bytes")]
    pub bls_pk: Option<Bytes48>,
    pub xmss_seed: Option<[u8; 32]>,
    #[zeroize(skip)]
    #[serde(with = "opt_bytes40")]
    pub xmss_pk: Option<[u8; 40]>,
    pub vrf_seed: Option<[u8; 32]>,
    #[zeroize(skip)]
    #[serde(with = "opt_bytes40")]
    pub vrf_root: Option<[u8; 40]>,
    pub log_lifetime: u8,
    #[zeroize(skip)]
    pub role: Erc8517Role,
    #[zeroize(skip)]
    pub erc8517_account: Option<u32>,
}

/// Authenticated `tz_signer_vault_v5_{a,b}` (~10 KiB max for 48 slots, NO `tree_cache`).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultV5 {
    pub version: u8,
    pub gen: u64,
    #[zeroize(skip)]
    pub init_id: [u8; 32],
    #[zeroize(skip)]
    pub genesis_validators_root: Root,
    #[zeroize(skip)]
    pub genesis_fork_version: Version,
    #[zeroize(skip)]
    pub chain_id: u64,
    #[zeroize(skip)]
    pub network_class: NetworkClass,
    #[zeroize(skip)]
    pub slots_per_epoch: u64,
    #[zeroize(skip)]
    pub default_mode: V5Mode,
    #[zeroize(skip)]
    pub admin_policy: AdminPolicyV25,
    pub admin_nonce: u64,
    #[zeroize(skip)]
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub admin_xmss_last_leaves: Vec<Option<u32>>,
    #[zeroize(skip)]
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, MAX_RETIRED_ADMIN_XMSS_KEYS>")]
    pub retired_admin_xmss_watermarks: Vec<([u8; 32], u32)>,
    #[zeroize(skip)]
    pub policy_config: PolicyConfig,
    #[zeroize(skip)]
    pub epoch_lease: EpochLease,
    pub master_seed: [u8; 32],
    pub device_attest_sk: [u8; 32],
    pub import_x25519_sk: [u8; 32],
    pub import_pq_psk: Option<[u8; 32]>,
    #[serde(deserialize_with = "tz_signer_wire::bounded::deserialize_vec::<_, _, V5_MAX_VALIDATORS_WIRE>")]
    pub slots: Vec<V5VaultSlot>,
}

impl VaultV5 {
    pub fn device_attest_pk(&self) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&self.device_attest_sk)
            .verifying_key()
            .to_bytes()
    }

    pub fn import_x25519_pk(&self) -> [u8; 32] {
        let sk = x25519_dalek::StaticSecret::from(self.import_x25519_sk);
        x25519_dalek::PublicKey::from(&sk).to_bytes()
    }

    pub fn is_initial_state(&self) -> bool {
        self.gen == 1 && self.admin_nonce == 0 && self.slots.is_empty()
    }

    pub fn slot(&self, slot_id: u8) -> Option<&V5VaultSlot> {
        self.slots.iter().find(|s| s.slot_id == slot_id)
    }

    pub fn slot_by_bls(&self, pk: &Bytes48) -> Option<&V5VaultSlot> {
        self.slots
            .iter()
            .find(|s| s.bls_pk.is_some_and(|b| bool::from(b.ct_eq(pk))))
    }

    pub fn encode(&self) -> Result<Vec<u8>, TaError> {
        encode_tagged(VAULT_V5_MAGIC, self)
    }

    pub fn decode(raw: &[u8]) -> Result<(Self, ObjectMeta), TaError> {
        let v: Self = decode_tagged(VAULT_V5_MAGIC, raw)?;
        if v.version != V5_DATA_VERSION
            || v.gen == 0
            || v.init_id == [0u8; 32]
            || v.genesis_validators_root == [0u8; 32]
            || v.chain_id == 0
            || v.slots_per_epoch == 0
            || v.admin_xmss_last_leaves.len() != v.admin_policy.signers.len()
            || v.retired_admin_xmss_watermarks.len() > MAX_RETIRED_ADMIN_XMSS_KEYS
            || v.slots.len() > V5_MAX_VALIDATORS
            || bool::from(v.device_attest_sk.ct_eq(&[0u8; 32]))
            || bool::from(v.import_x25519_sk.ct_eq(&[0u8; 32]))
        {
            return Err(TaError::StorageError);
        }
        for (i, &(pk_hash, _)) in v.retired_admin_xmss_watermarks.iter().enumerate() {
            if v.retired_admin_xmss_watermarks[i + 1..]
                .iter()
                .any(|&(other, _)| other == pk_hash)
            {
                return Err(TaError::StorageError);
            }
            if v.admin_policy.signers.iter().any(|s| {
                s.xmss
                    .as_ref()
                    .is_some_and(|pk| sha256_bytes(pk.as_bytes()) == pk_hash)
            }) {
                return Err(TaError::StorageError);
            }
        }
        crate::crypto::admin_auth::validate_ed25519_pk(&v.device_attest_pk())
            .map_err(|_| TaError::StorageError)?;
        crate::crypto::admin_auth_v25::validate_admin_policy_v25(&v.admin_policy)
            .map_err(|_| TaError::StorageError)?;
        crate::vault::validate_policy_config(&v.policy_config)
            .map_err(|_| TaError::StorageError)?;
        crate::vault::validate_epoch_lease(&v.epoch_lease, v.slots_per_epoch)
            .map_err(|_| TaError::StorageError)?;
        for (i, s) in v.slots.iter().enumerate() {
            if usize::from(s.slot_id) >= V5_MAX_VALIDATORS {
                return Err(TaError::StorageError);
            }
            match s.role {
                Erc8517Role::Validator => {
                    if s.vrf_seed.is_none_or(|vs| bool::from(vs.ct_eq(&[0u8; 32])))
                        || s.vrf_root.is_none_or(|vr| vr == [0u8; 40])
                    {
                        return Err(TaError::StorageError);
                    }
                }
                Erc8517Role::Builder => {
                    if s.vrf_seed.is_some() || s.vrf_root.is_some() {
                        return Err(TaError::StorageError);
                    }
                }
            }
            if v.slots[i + 1..].iter().any(|o| o.slot_id == s.slot_id) {
                return Err(TaError::StorageError);
            }
        }
        let meta = ObjectMeta {
            init_id: v.init_id,
            gen: v.gen,
            is_initial_state: v.is_initial_state(),
            hash: sha256_bytes(raw),
        };
        Ok((v, meta))
    }

    pub fn signing_context(&self) -> crate::fork::SigningContext {
        crate::fork::SigningContext {
            preset: self.policy_config.preset,
            genesis_fork_version: self.genesis_fork_version,
            capella_fork_version: self.policy_config.capella_fork_version,
        }
    }
}
