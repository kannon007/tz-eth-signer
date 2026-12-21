//! Legacy V4 (`V4LegacyBls`) storage open, initialization, and `CMD_DERIVE_R0` handlers
//! compiled ONLY when `not(feature = "v25-dev-unlocked")`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    DeriveR0Request, DeriveR0Response, InitRequest, InitResponse, TaError, MAX_BATCH_SIZE,
    SCHEME_BLS,
};
use zeroize::Zeroizing;

use crate::crypto::admin_auth::{validate_admin_policy, X25519SecretKey};
use crate::crypto::xmss;
use crate::engine::{is_r0_leaf_eligible, LegacyV4Store, MAX_DERIVE_R0_PER_LEAF};
use crate::fork::pq_consensus::{check_epoch_lease, general_non_pop_leaf, IntraBootBurstGuard};
use crate::ledger::storage::{probe_v5_absent, EntropySource, SecureStorage, StorageSlot};
use crate::ledger::xmss_region::{validate_region_bounds, HotLedger};
use crate::vault::{validate_epoch_lease, validate_policy_config, VaultState};

const MAX_R0_TRACKED_ENTRIES: usize = 8192;

pub(crate) fn open_legacy_v4<S: SecureStorage>(storage: &S) -> Result<LegacyV4Store, TaError> {
    // F4 hard stop: refuse to open V4 if ANY V5 or legacy tz5/v25 object exists.
    probe_v5_absent(storage)?;

    let vault_raw = storage
        .load_slot(StorageSlot::Vault)
        .map_err(|_| TaError::StorageError)?
        .map(Zeroizing::new);
    let sdir_raw = storage
        .load_slot(StorageSlot::SlashingDir)
        .map_err(|_| TaError::StorageError)?;
    let swm_raw = storage
        .load_slot(StorageSlot::SlashingWatermarks)
        .map_err(|_| TaError::StorageError)?;

    let (vault, ledger) = match vault_raw {
        None => {
            if let Some(ref swm) = swm_raw {
                if HotLedger::has_non_empty_state(swm).map_err(|_| TaError::StorageError)? {
                    return Err(TaError::StorageError);
                }
            }
            (None, None)
        }
        Some(vb) => {
            let v = VaultState::decode_vault(vb.as_slice())?;
            let n = v.slots.len();
            let sb = sdir_raw.ok_or(TaError::StorageError)?;
            let (sdir_gvr, sdir_entries) = VaultState::decode_sdir(&sb)?;
            if sdir_gvr != v.genesis_validators_root || sdir_entries.len() < n {
                return Err(TaError::StorageError);
            }
            for (slot, entry) in v.slots.iter().zip(sdir_entries.iter().take(n)) {
                if entry.slot_id != slot.slot_id || entry.bls_pk != slot.bls_pk {
                    return Err(TaError::StorageError);
                }
            }
            let wb = swm_raw.ok_or(TaError::StorageError)?;
            let mut l = HotLedger::decode(&wb).map_err(|_| TaError::StorageError)?;
            if l.gvr != v.genesis_validators_root || l.records.len() < n {
                return Err(TaError::StorageError);
            }
            if l.records.len() > n {
                if sdir_entries.len() < l.records.len() {
                    return Err(TaError::StorageError);
                }
                for (i, rec) in l.records.iter().enumerate().skip(n) {
                    let entry = &sdir_entries[i];
                    if usize::from(entry.slot_id.0) != i {
                        return Err(TaError::StorageError);
                    }
                    let ok_pristine = rec.is_pristine(&v.region_bounds);
                    let ok_interchange = rec.is_interchange_placeholder(&v.region_bounds)
                        && entry.scheme_id == SCHEME_BLS
                        && entry.xmss_pk.is_none()
                        && entry.vrf_roots == [None, None]
                        && entry.bls_pk.is_some_and(|pk| !v.bls_index.contains_key(&pk));
                    if !ok_pristine && !ok_interchange {
                        return Err(TaError::StorageError);
                    }
                }
                l.records.truncate(n);
            }
            (Some(v), Some(l))
        }
    };

    Ok(LegacyV4Store {
        vault,
        ledger,
        burst: IntraBootBurstGuard::new(),
        r0_counts: BTreeMap::new(),
    })
}

pub(crate) fn init_legacy_v4<S: SecureStorage, E: EntropySource>(
    s: &mut LegacyV4Store,
    storage: &mut S,
    entropy: &mut E,
    req: &InitRequest,
) -> Result<InitResponse, TaError> {
    if s.vault.is_some() {
        return Err(TaError::AlreadyInitialized);
    }
    validate_admin_policy(&req.admin_policy).map_err(|_| TaError::PolicyViolation)?;
    validate_policy_config(&req.policy)?;
    validate_region_bounds(&req.region_bounds).map_err(|_| TaError::PolicyViolation)?;
    validate_epoch_lease(&req.epoch_lease, req.policy.preset.slots_per_epoch())?;

    let mut x25519_raw = Zeroizing::new([0u8; 32]);
    entropy
        .fill_random(x25519_raw.as_mut_slice())
        .map_err(|_| TaError::CryptoError)?;
    let import_x25519_sk =
        X25519SecretKey::from_bytes(&x25519_raw).map_err(|_| TaError::CryptoError)?;
    let pq_psk = match req.pq_psk {
        Some(psk) if !bool::from(psk.ct_eq(&[0u8; 32])) => Zeroizing::new(psk),
        Some(_) => return Err(TaError::PolicyViolation),
        None => {
            let mut gen = Zeroizing::new([0u8; 32]);
            entropy
                .fill_random(gen.as_mut_slice())
                .map_err(|_| TaError::CryptoError)?;
            gen
        }
    };

    let vault = VaultState {
        genesis_validators_root: req.genesis_validators_root,
        genesis_fork_version: req.genesis_fork_version,
        chain_id: req.chain_id,
        network_class: req.network_class,
        admin_policy: req.admin_policy.clone(),
        admin_nonce: 0,
        admin_xmss_last_leaves: vec![None; req.admin_policy.signers.len()],
        import_x25519_sk,
        pq_psk,
        policy: req.policy.clone(),
        epoch_lease: req.epoch_lease,
        region_bounds: req.region_bounds,
        slots: Vec::new(),
        bls_index: BTreeMap::new(),
        xmss_index: BTreeMap::new(),
    };
    let ledger = HotLedger::new(req.genesis_validators_root);
    storage
        .commit_slot(StorageSlot::SlashingDir, &vault.encode_sdir()?)
        .map_err(|_| TaError::StorageError)?;
    storage
        .commit_slot(StorageSlot::SlashingWatermarks, &ledger.encode())
        .map_err(|_| TaError::StorageError)?;
    storage
        .commit_slot(StorageSlot::Vault, vault.encode_vault()?.as_slice())
        .map_err(|_| TaError::StorageError)?;

    let resp = InitResponse {
        import_x25519_pk: vault.import_x25519_sk.public_key(),
        admin_set_hash: vault.admin_set_hash(),
        has_pq_psk: true,
    };
    s.vault = Some(vault);
    s.ledger = Some(ledger);
    Ok(resp)
}

pub(crate) fn derive_r0_legacy_v4(
    s: &mut LegacyV4Store,
    req: &DeriveR0Request,
) -> Result<DeriveR0Response, TaError> {
    if !crate::production_pq_enabled() {
        return Err(TaError::InvalidScheme);
    }
    let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
    let l = s.ledger.as_ref().ok_or(TaError::NotInitialized)?;
    if req.items.is_empty() || req.items.len() > MAX_BATCH_SIZE {
        return Err(TaError::BatchLimitExceeded);
    }
    let spe = v.policy.preset.slots_per_epoch();
    let b = &v.region_bounds;
    let r0_counts = &mut s.r0_counts;
    let results = req
        .items
        .iter()
        .map(|item| {
            (|| -> Result<[u8; 16], TaError> {
                let slot = v.slot(item.slot_id).ok_or(TaError::UnknownValidator)?;
                let rec = l
                    .records
                    .get(usize::from(item.slot_id.0))
                    .ok_or(TaError::UnknownValidator)?;
                if rec.tombstone { return Err(TaError::ValidatorDisabled); }
                if rec.pq_recovery_locked { return Err(TaError::PolicyViolation); }
                if rec.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
                if slot.xmss_pk.is_none() { return Err(TaError::ValidatorPendingRoot); }
                if rec.is_leaf_used_or_closed(item.leaf_index, b) {
                    return Err(TaError::LeafReuseViolation);
                }
                let leaf = item.leaf_index;
                if leaf >= b[0].start && leaf < b[0].end {
                    check_epoch_lease(&v.epoch_lease, u64::from(leaf - b[0].start))?;
                } else if leaf >= b[1].start && leaf < b[1].end {
                    check_epoch_lease(&v.epoch_lease, (u64::from(leaf - b[1].start) / 4) / spe)?;
                } else if leaf >= b[2].start && leaf < b[2].end {
                    let non_pop = general_non_pop_leaf(b[2], rec.region_2_gen_next).ok();
                    if leaf != rec.region_2_gen_next && Some(leaf) != non_pop {
                        return Err(TaError::LeaseViolation);
                    }
                } else if leaf >= b[3].start && leaf < b[3].end {
                    if leaf != rec.region_3_bid_next {
                        return Err(TaError::LeaseViolation);
                    }
                } else {
                    return Err(TaError::LeafReuseViolation);
                }
                let seed = slot.xmss_seed.as_ref().ok_or(TaError::InvalidScheme)?;
                let pp = slot.xmss_public_param.ok_or(TaError::InvalidScheme)?;
                let key = (item.slot_id, leaf);
                if let Some(cnt) = r0_counts.get_mut(&key) {
                    if *cnt >= MAX_DERIVE_R0_PER_LEAF {
                        return Err(TaError::BurstRateExceeded);
                    }
                    *cnt += 1;
                } else {
                    if r0_counts.len() >= MAX_R0_TRACKED_ENTRIES {
                        r0_counts.retain(|&(sid, l_idx), _| is_r0_leaf_eligible(v, l, sid, l_idx));
                        if r0_counts.len() >= MAX_R0_TRACKED_ENTRIES {
                            return Err(TaError::BurstRateExceeded);
                        }
                    }
                    r0_counts.insert(key, 1);
                }
                Ok(xmss::derive_r0_layer0(&pp, seed, leaf, &item.message))
            })()
            .into()
        })
        .collect();
    Ok(DeriveR0Response { results })
}
