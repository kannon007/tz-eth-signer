//! Thin Secure World Orchestrator (`SignerEngine`, `< 260` LOC, zero locks, `#![no_std]`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    decode_frame, encode_frame, AdminCommandEnvelope, DeriveR0Request, DeriveR0Response,
    ExportLeavesRequest, ExportLeavesResponse, FinalizeTreeRequest, FinalizeTreeResponse,
    GetPubkeysResponse, InitRequest, InitResponse, SignBatchRequest, SignBatchResponse,
    StatusResponse, TaError, TaResult, ValidatorSlotId, CMD_ADMIN, CMD_DERIVE_R0,
    CMD_EXPORT_PUBLIC_LEAVES, CMD_FINALIZE_TREE, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT,
    CMD_SIGN_BATCH, MAX_BATCH_SIZE, SCHEME_BLS,
};
use zeroize::Zeroizing;

use crate::admin::execute_admin;
use crate::batch::execute_sign_batch;
use crate::crypto::admin_auth::{validate_admin_policy, X25519SecretKey};
use crate::crypto::xmss;
use crate::fork::pq_consensus::{
    check_epoch_lease, general_non_pop_leaf, IntraBootBurstGuard,
};
use crate::ledger::storage::{EntropySource, MonotonicClock, SecureStorage, StorageSlot};
use crate::ledger::xmss_region::{validate_region_bounds, HotLedger};
use crate::prewarm::{execute_export_public_leaves, execute_finalize_tree};
use crate::vault::{validate_epoch_lease, validate_policy_config, VaultState};

/// Per-`(slot, leaf)` `CMD_DERIVE_R0` derivation cap per boot session (blocks infinite chosen-message oracle, C3).
pub const MAX_DERIVE_R0_PER_LEAF: u8 = 4;
/// Upper bound on distinct unburned `(slot, leaf)` entries tracked in S-EL0 RAM.
const MAX_R0_TRACKED_ENTRIES: usize = 8192;

/// Returns `true` iff `(slot_id, leaf)` is still signable (non-tombstoned, finalized XMSS key,
/// unused/open leaf, within active `EpochLease` / sequential cursor). Used for lazy & admin-triggered
/// `r0_counts` pruning so closed/out-of-lease/tombstoned leaves never exhaust `MAX_R0_TRACKED_ENTRIES`
/// without ever resetting the per-leaf derivation cap on any still-signable leaf.
pub(crate) fn is_r0_leaf_eligible(
    v: &VaultState,
    l: &HotLedger,
    slot_id: ValidatorSlotId,
    leaf: u32,
) -> bool {
    let Some(slot) = v.slot(slot_id) else { return false; };
    let Some(rec) = l.records.get(usize::from(slot_id.0)) else { return false; };
    if rec.tombstone || rec.pq_recovery_locked || slot.xmss_pk.is_none() || slot.xmss_seed.is_none() {
        return false;
    }
    let b = &v.region_bounds;
    if rec.is_leaf_used_or_closed(leaf, b) {
        return false;
    }
    let spe = v.policy.preset.slots_per_epoch();
    if leaf >= b[0].start && leaf < b[0].end {
        check_epoch_lease(&v.epoch_lease, u64::from(leaf - b[0].start)).is_ok()
    } else if leaf >= b[1].start && leaf < b[1].end {
        let slot_num = u64::from(leaf - b[1].start) / 4;
        check_epoch_lease(&v.epoch_lease, slot_num / spe).is_ok()
    } else if leaf >= b[2].start && leaf < b[2].end {
        let non_pop = general_non_pop_leaf(b[2], rec.region_2_gen_next).ok();
        leaf == rec.region_2_gen_next || Some(leaf) == non_pop
    } else if leaf >= b[3].start && leaf < b[3].end {
        leaf == rec.region_3_bid_next
    } else {
        false
    }
}

/// Single-instance dual-mode (BLS12-381 + `leanXMSS` + VRF) Secure World signing engine.
pub struct SignerEngine<S: SecureStorage, E: EntropySource, C: MonotonicClock> {
    storage: S,
    entropy: E,
    clock: C,
    vault: Option<VaultState>,
    ledger: Option<HotLedger>,
    burst: IntraBootBurstGuard,
    r0_counts: BTreeMap<(ValidatorSlotId, u32), u8>,
}

impl<S: SecureStorage, E: EntropySource, C: MonotonicClock> SignerEngine<S, E, C> {
    /// Opens the engine from 3-slot `SecureStorage`, recovering cleanly from interrupted
    /// `sdir -> swm -> vault` admin commits (`#197` #4) while failing closed on any consumed trailing state.
    pub fn open(storage: S, entropy: E, clock: C) -> Result<Self, TaError> {
        // M10: Immediately wrap plaintext vault bytes in Zeroizing so early errors still scrub RAM.
        let vault_raw = storage
            .load_slot(StorageSlot::Vault)
            .map_err(|_| TaError::StorageError)?
            .map(Zeroizing::new);
        let sdir_raw = storage.load_slot(StorageSlot::SlashingDir).map_err(|_| TaError::StorageError)?;
        let swm_raw = storage.load_slot(StorageSlot::SlashingWatermarks).map_err(|_| TaError::StorageError)?;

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
                // Verify committed prefix 0..n matches vault slots identically.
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
                // Power-cut recovery (#197 #4 + H5): truncate uncommitted trailing swm records ONLY if
                // either pristine (interrupted GenerateKey/Import) OR a matching tombstoned BLS-only
                // placeholder from an interrupted `ImportSlashingInterchange`.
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

        Ok(Self {
            storage,
            entropy,
            clock,
            vault,
            ledger,
            burst: IntraBootBurstGuard::new(),
            r0_counts: BTreeMap::new(),
        })
    }

    pub fn is_initialized(&self) -> bool { self.vault.is_some() }
    pub fn storage(&self) -> &S { &self.storage }
    pub fn storage_mut(&mut self) -> &mut S { &mut self.storage }
    pub fn clock(&self) -> &C { &self.clock }

    pub fn dispatch_command(&mut self, cmd_id: u32, input_frame: &[u8]) -> Vec<u8> {
        match cmd_id {
            CMD_INIT => Self::wrap_res(decode_frame::<InitRequest>(input_frame).map_err(|_| TaError::InvalidFrame).and_then(|r| self.handle_init(&r))),
            CMD_GET_STATUS => Self::wrap_res(self.handle_get_status()),
            CMD_GET_PUBKEYS => Self::wrap_res(self.handle_get_pubkeys()),
            CMD_ADMIN => Self::wrap_res(decode_frame::<AdminCommandEnvelope>(input_frame).map_err(|_| TaError::InvalidFrame).and_then(|e| self.handle_admin(&e))),
            CMD_EXPORT_PUBLIC_LEAVES => Self::wrap_res(decode_frame::<ExportLeavesRequest>(input_frame).map_err(|_| TaError::InvalidFrame).and_then(|r| self.handle_export_public_leaves(&r))),
            CMD_DERIVE_R0 => Self::wrap_res(decode_frame::<DeriveR0Request>(input_frame).map_err(|_| TaError::InvalidFrame).and_then(|r| self.handle_derive_r0(&r))),
            CMD_SIGN_BATCH => Self::wrap_res(decode_frame::<SignBatchRequest>(input_frame).map_err(|_| TaError::InvalidFrame).and_then(|r| self.handle_sign_batch(&r))),
            CMD_FINALIZE_TREE => Self::wrap_res(decode_frame::<FinalizeTreeRequest>(input_frame).map_err(|_| TaError::InvalidFrame).and_then(|r| self.handle_finalize_tree(&r))),
            _ => Self::wrap_res::<()>(Err(TaError::InvalidFrame)),
        }
    }

    fn wrap_res<T: serde::Serialize>(res: Result<T, TaError>) -> Vec<u8> {
        let ta_res: TaResult<T> = res.into();
        encode_frame(&ta_res).unwrap_or_else(|_| encode_frame(&TaResult::<()>::Err(TaError::InvalidFrame)).unwrap_or_default())
    }

    pub fn handle_init(&mut self, req: &InitRequest) -> Result<InitResponse, TaError> {
        if self.vault.is_some() { return Err(TaError::AlreadyInitialized); }
        validate_admin_policy(&req.admin_policy).map_err(|_| TaError::PolicyViolation)?;
        validate_policy_config(&req.policy)?;
        validate_region_bounds(&req.region_bounds).map_err(|_| TaError::PolicyViolation)?;
        validate_epoch_lease(&req.epoch_lease, req.policy.preset.slots_per_epoch())?;

        let mut x25519_raw = Zeroizing::new([0u8; 32]);
        self.entropy.fill_random(x25519_raw.as_mut_slice()).map_err(|_| TaError::CryptoError)?;
        let import_x25519_sk = X25519SecretKey::from_bytes(&x25519_raw).map_err(|_| TaError::CryptoError)?;
        let pq_psk = match req.pq_psk {
            Some(psk) if !bool::from(psk.ct_eq(&[0u8; 32])) => Zeroizing::new(psk),
            Some(_) => return Err(TaError::PolicyViolation),
            None => {
                let mut gen = Zeroizing::new([0u8; 32]);
                self.entropy.fill_random(gen.as_mut_slice()).map_err(|_| TaError::CryptoError)?;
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
        self.storage.commit_slot(StorageSlot::SlashingDir, &vault.encode_sdir()?).map_err(|_| TaError::StorageError)?;
        self.storage.commit_slot(StorageSlot::SlashingWatermarks, &ledger.encode()).map_err(|_| TaError::StorageError)?;
        self.storage.commit_slot(StorageSlot::Vault, vault.encode_vault()?.as_slice()).map_err(|_| TaError::StorageError)?;

        let resp = InitResponse {
            import_x25519_pk: vault.import_x25519_sk.public_key(),
            admin_set_hash: vault.admin_set_hash(),
            has_pq_psk: true,
        };
        self.vault = Some(vault);
        self.ledger = Some(ledger);
        Ok(resp)
    }

    pub fn handle_get_status(&self) -> Result<StatusResponse, TaError> {
        let v = self.vault.as_ref().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_ref().ok_or(TaError::NotInitialized)?;
        Ok(StatusResponse {
            initialized: true,
            genesis_validators_root: v.genesis_validators_root,
            genesis_fork_version: v.genesis_fork_version,
            chain_id: v.chain_id,
            network_class: v.network_class,
            admin_nonce: v.admin_nonce,
            admin_set_hash: v.admin_set_hash(),
            admin_xmss_last_leaves: v.admin_xmss_last_leaves.clone(),
            import_x25519_pk: v.import_x25519_sk.public_key(),
            epoch_lease: v.epoch_lease,
            region_bounds: v.region_bounds,
            slot_count: v.slots.len() as u16,
            active_slot_count: l.records.iter().filter(|r| !r.tombstone).count() as u16,
            locked_dpa_count: l.records.iter().filter(|r| r.is_dpa_locked()).count() as u16,
            policy: v.policy.clone(),
        })
    }

    pub fn handle_get_pubkeys(&self) -> Result<GetPubkeysResponse, TaError> {
        let v = self.vault.as_ref().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_ref().ok_or(TaError::NotInitialized)?;
        Ok(GetPubkeysResponse {
            validators: v.slots.iter().zip(l.records.iter()).map(|(s, r)| s.to_pubkey_info(r)).collect(),
        })
    }

    pub fn handle_admin(&mut self, env: &AdminCommandEnvelope) -> Result<tz_signer_wire::AdminResponse, TaError> {
        let v = self.vault.as_mut().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_mut().ok_or(TaError::NotInitialized)?;
        execute_admin(v, l, &mut self.burst, &mut self.r0_counts, &mut self.storage, &mut self.entropy, env)
    }

    pub fn handle_export_public_leaves(&self, req: &ExportLeavesRequest) -> Result<ExportLeavesResponse, TaError> {
        let v = self.vault.as_ref().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_ref().ok_or(TaError::NotInitialized)?;
        execute_export_public_leaves(v, l, req)
    }

    pub fn handle_derive_r0(&mut self, req: &DeriveR0Request) -> Result<DeriveR0Response, TaError> {
        let v = self.vault.as_ref().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_ref().ok_or(TaError::NotInitialized)?;
        if req.items.is_empty() || req.items.len() > MAX_BATCH_SIZE {
            return Err(TaError::BatchLimitExceeded);
        }
        let spe = v.policy.preset.slots_per_epoch();
        let b = &v.region_bounds;
        let r0_counts = &mut self.r0_counts;
        let results = req.items.iter().map(|item| {
            (|| -> Result<[u8; 16], TaError> {
                let slot = v.slot(item.slot_id).ok_or(TaError::UnknownValidator)?;
                let rec = l.records.get(usize::from(item.slot_id.0)).ok_or(TaError::UnknownValidator)?;
                if rec.tombstone { return Err(TaError::ValidatorDisabled); }
                if rec.pq_recovery_locked { return Err(TaError::PolicyViolation); }
                if rec.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
                if slot.xmss_pk.is_none() { return Err(TaError::ValidatorPendingRoot); }
                if rec.is_leaf_used_or_closed(item.leaf_index, b) {
                    return Err(TaError::LeafReuseViolation);
                }
                // C3: Bind CMD_DERIVE_R0 to EpochLease / active sequential cursor.
                let leaf = item.leaf_index;
                if leaf >= b[0].start && leaf < b[0].end {
                    check_epoch_lease(&v.epoch_lease, u64::from(leaf - b[0].start))?;
                } else if leaf >= b[1].start && leaf < b[1].end {
                    let slot_num = u64::from(leaf - b[1].start) / 4;
                    check_epoch_lease(&v.epoch_lease, slot_num / spe)?;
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
                // C3: Enforce bounded per-leaf derivation cap (blocks infinite chosen-message oracle).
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
            })().into()
        }).collect();
        Ok(DeriveR0Response { results })
    }

    pub fn handle_finalize_tree(&mut self, req: &FinalizeTreeRequest) -> Result<FinalizeTreeResponse, TaError> {
        let v = self.vault.as_mut().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_mut().ok_or(TaError::NotInitialized)?;
        execute_finalize_tree(v, l, &mut self.storage, req)
    }

    pub fn handle_sign_batch(&mut self, req: &SignBatchRequest) -> Result<SignBatchResponse, TaError> {
        let v = self.vault.as_ref().ok_or(TaError::NotInitialized)?;
        let l = self.ledger.as_mut().ok_or(TaError::NotInitialized)?;
        let now_ms = self.clock.now_ms();
        execute_sign_batch(v, l, &mut self.burst, &mut self.r0_counts, &mut self.storage, req, now_ms)
    }
}
