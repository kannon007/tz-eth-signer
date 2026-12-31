//! Thin Secure World Orchestrator (`SignerEngine`, zero locks, `#![no_std]`).
//!
//! Compile-time isolated `EngineStore`:
//! - Default (`""`): ONLY `LegacyV4` (`V4LegacyBls`) with F4 V5-absence probe; 0 bytes of V5.
//! - Experimental-locked (`experimental-suites` without `v25-dev-unlocked`): `LegacyV4` + F4 probe;
//!   all `CMD_*_V25` and legacy PQ entrypoints fail closed with `TaError::InvalidScheme`.
//! - V5-unlocked (`experimental-suites,v25-dev-unlocked`): ONLY `V5CleanSlate` with V4 6-object F4
//!   hard stop, `BootSeal` `S1..S5`, single-anchor `Anchor_v5`, 48-slot PQ+BLS coexistence.

#[cfg(not(feature = "v25-dev-unlocked"))]
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use tz_signer_wire::{
    decode_frame, encode_frame, AdminCommandEnvelope, DeriveR0Request, DeriveR0Response,
    ExportLeavesRequest, ExportLeavesResponse, FinalizeTreeRequest, FinalizeTreeResponse,
    GetPubkeysResponse, InitRequest, InitResponse, SignBatchRequest, SignBatchResponse,
    StatusResponse, TaError, TaResult, ValidatorSlotId, CMD_ADMIN, CMD_DERIVE_R0,
    CMD_EXPORT_PUBLIC_LEAVES, CMD_FINALIZE_TREE, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT,
    CMD_SIGN_BATCH,
};

#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::admin::execute_admin;
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::batch::execute_sign_batch;
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::engine_v4::{derive_r0_legacy_v4, init_legacy_v4, open_legacy_v4};
use crate::fork::pq_consensus::{check_epoch_lease, general_non_pop_leaf};
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::fork::pq_consensus::IntraBootBurstGuard;
use crate::ledger::storage::{EntropySource, MonotonicClock, SecureStorage};
use crate::ledger::xmss_region::HotLedger;
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::prewarm::{execute_export_public_leaves, execute_finalize_tree};
use crate::vault::VaultState;

/// Per-`(slot, leaf)` `CMD_DERIVE_R0` derivation cap per boot session (blocks infinite chosen-message oracle, C3).
pub const MAX_DERIVE_R0_PER_LEAF: u8 = 4;

/// Returns `true` iff `(slot_id, leaf)` is still signable in legacy V4.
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

#[cfg(not(feature = "v25-dev-unlocked"))]
pub(crate) struct LegacyV4Store {
    pub(crate) vault: Option<VaultState>,
    pub(crate) ledger: Option<HotLedger>,
    pub(crate) burst: IntraBootBurstGuard,
    pub(crate) r0_counts: BTreeMap<(ValidatorSlotId, u32), u8>,
}

#[cfg(not(feature = "v25-dev-unlocked"))]
pub(crate) enum EngineStore {
    LegacyV4(LegacyV4Store),
}

#[cfg(feature = "v25-dev-unlocked")]
pub(crate) enum EngineStore {
    V5CleanSlate(alloc::boxed::Box<crate::v5_store::V5CleanSlateStore>),
}

/// Single-instance Secure World signing engine with compile-time isolated `EngineStore`.
pub struct SignerEngine<S: SecureStorage, E: EntropySource, C: MonotonicClock> {
    pub(crate) storage: S,
    pub(crate) entropy: E,
    pub(crate) clock: C,
    pub(crate) store: EngineStore,
}

impl<S: SecureStorage, E: EntropySource, C: MonotonicClock> SignerEngine<S, E, C> {
    #[cfg(not(feature = "v25-dev-unlocked"))]
    pub fn open(storage: S, entropy: E, clock: C) -> Result<Self, TaError> {
        let store = open_legacy_v4(&storage)?;
        Ok(Self { storage, entropy, clock, store: EngineStore::LegacyV4(store) })
    }

    #[cfg(feature = "v25-dev-unlocked")]
    pub fn open(storage: S, entropy: E, clock: C) -> Result<Self, TaError> {
        let v5 = crate::v5_store::V5CleanSlateStore::open(&storage);
        Ok(Self {
            storage,
            entropy,
            clock,
            store: EngineStore::V5CleanSlate(alloc::boxed::Box::new(v5)),
        })
    }

    pub fn is_initialized(&self) -> bool {
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            let EngineStore::LegacyV4(ref s) = self.store;
            s.vault.is_some()
        }
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let EngineStore::V5CleanSlate(ref s) = self.store;
            s.classification.is_operational()
        }
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    pub fn clock(&self) -> &C {
        &self.clock
    }

    pub fn dispatch_command(&mut self, cmd_id: u32, input_frame: &[u8]) -> Vec<u8> {
        match cmd_id {
            CMD_INIT => Self::wrap_res(
                decode_frame::<InitRequest>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_init(&r)),
            ),
            CMD_GET_STATUS => Self::wrap_res(self.handle_get_status()),
            CMD_GET_PUBKEYS => Self::wrap_res(self.handle_get_pubkeys()),
            CMD_ADMIN => Self::wrap_res(
                decode_frame::<AdminCommandEnvelope>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|e| self.handle_admin(&e)),
            ),
            CMD_EXPORT_PUBLIC_LEAVES => Self::wrap_res(
                decode_frame::<ExportLeavesRequest>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_export_public_leaves(&r)),
            ),
            CMD_DERIVE_R0 => Self::wrap_res(
                decode_frame::<DeriveR0Request>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_derive_r0(&r)),
            ),
            CMD_SIGN_BATCH => Self::wrap_res(
                decode_frame::<SignBatchRequest>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_sign_batch(&r)),
            ),
            CMD_FINALIZE_TREE => Self::wrap_res(
                decode_frame::<FinalizeTreeRequest>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_finalize_tree(&r)),
            ),
            #[cfg(feature = "experimental-suites")]
            tz_signer_wire::CMD_INIT_V25..=tz_signer_wire::CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => {
                self.dispatch_v25_command(cmd_id, input_frame)
            }
            _ => Self::wrap_res::<()>(Err(TaError::InvalidFrame)),
        }
    }

    pub(crate) fn wrap_res<T: serde::Serialize>(res: Result<T, TaError>) -> Vec<u8> {
        let ta_res: TaResult<T> = res.into();
        encode_frame(&ta_res).unwrap_or_else(|_| {
            encode_frame(&TaResult::<()>::Err(TaError::InvalidFrame)).unwrap_or_default()
        })
    }

    pub fn handle_init(&mut self, req: &InitRequest) -> Result<InitResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let _ = req;
            Err(TaError::InvalidScheme)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            let EngineStore::LegacyV4(ref mut s) = self.store;
            init_legacy_v4(s, &mut self.storage, &mut self.entropy, req)
        }
    }

    pub fn handle_get_status(&self) -> Result<StatusResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            self.handle_v4_compat_status_on_v5()
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            let EngineStore::LegacyV4(ref s) = self.store;
            let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_ref().ok_or(TaError::NotInitialized)?;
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
    }

    pub fn handle_get_pubkeys(&self) -> Result<GetPubkeysResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let EngineStore::V5CleanSlate(ref s) = self.store;
            crate::v5_slots::get_pubkeys_v4_compat_v5(s)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            let EngineStore::LegacyV4(ref s) = self.store;
            let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_ref().ok_or(TaError::NotInitialized)?;
            let validators = v
                .slots
                .iter()
                .zip(l.records.iter())
                .map(|(slot, rec)| slot.to_pubkey_info(rec))
                .collect();
            Ok(GetPubkeysResponse { validators })
        }
    }

    pub fn handle_admin(
        &mut self,
        env: &AdminCommandEnvelope,
    ) -> Result<tz_signer_wire::AdminResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let _ = env;
            Err(TaError::InvalidScheme)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            let EngineStore::LegacyV4(ref mut s) = self.store;
            let v = s.vault.as_mut().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_mut().ok_or(TaError::NotInitialized)?;
            execute_admin(
                v,
                l,
                &mut s.burst,
                &mut s.r0_counts,
                &mut self.storage,
                &mut self.entropy,
                env,
            )
        }
    }

    pub fn handle_export_public_leaves(
        &self,
        req: &ExportLeavesRequest,
    ) -> Result<ExportLeavesResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let _ = req;
            Err(TaError::InvalidScheme)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            if !crate::production_pq_enabled() {
                return Err(TaError::InvalidScheme);
            }
            let EngineStore::LegacyV4(ref s) = self.store;
            let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_ref().ok_or(TaError::NotInitialized)?;
            execute_export_public_leaves(v, l, req)
        }
    }

    pub fn handle_derive_r0(&mut self, req: &DeriveR0Request) -> Result<DeriveR0Response, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let _ = req;
            Err(TaError::InvalidScheme)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            let EngineStore::LegacyV4(ref mut s) = self.store;
            derive_r0_legacy_v4(s, req)
        }
    }

    pub fn handle_finalize_tree(
        &mut self,
        req: &FinalizeTreeRequest,
    ) -> Result<FinalizeTreeResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let _ = req;
            Err(TaError::InvalidScheme)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            if !crate::production_pq_enabled() {
                return Err(TaError::InvalidScheme);
            }
            let EngineStore::LegacyV4(ref mut s) = self.store;
            let v = s.vault.as_mut().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_mut().ok_or(TaError::NotInitialized)?;
            execute_finalize_tree(v, l, &mut self.storage, req)
        }
    }

    pub fn handle_sign_batch(
        &mut self,
        req: &SignBatchRequest,
    ) -> Result<SignBatchResponse, TaError> {
        #[cfg(feature = "v25-dev-unlocked")]
        {
            let now_ms = self.clock.now_ms();
            let EngineStore::V5CleanSlate(ref mut s) = self.store;
            crate::v5_sign::execute_bls_batch_on_v5(s, &mut self.storage, req, now_ms)
        }
        #[cfg(not(feature = "v25-dev-unlocked"))]
        {
            if !crate::production_pq_enabled()
                && req
                    .items
                    .iter()
                    .any(|item| !matches!(item, tz_signer_wire::SignBatchItem::Bls { .. }))
            {
                return Err(TaError::InvalidScheme);
            }
            let EngineStore::LegacyV4(ref mut s) = self.store;
            let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_mut().ok_or(TaError::NotInitialized)?;
            let now_ms = self.clock.now_ms();
            execute_sign_batch(
                v,
                l,
                &mut s.burst,
                &mut s.r0_counts,
                &mut self.storage,
                req,
                now_ms,
            )
        }
    }
}
