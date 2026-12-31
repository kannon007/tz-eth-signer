//! Thin Secure World Orchestrator (`SignerEngine`, zero locks, `#![no_std]`).
//!
//! Compile-time isolated `EngineStore`:
//! - Default (`""`): ONLY `LegacyV4` (`V4LegacyBls`) with F4 V5-absence probe; 0 bytes of V5.
//! - Experimental-locked (`experimental-suites` without `v25-dev-unlocked`): `LegacyV4` + F4 probe;
//!   all 15 `CMD_*_V25` fail closed with `TaError::InvalidScheme`.
//! - V5-unlocked (`experimental-suites,v25-dev-unlocked`): ONLY `V5CleanSlate` with V4 6-object F4
//!   hard stop, `BootSeal` `S1..S5`, single-anchor `Anchor_v5`, 48-slot PQ+BLS coexistence.

use alloc::vec::Vec;
use tz_signer_wire::{
    decode_frame, encode_frame, AdminCommandEnvelope, GetPubkeysResponse, InitRequest,
    InitResponse, SignBatchRequest, SignBatchResponse, StatusResponse, TaError, TaResult,
    CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH,
};

#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::admin::execute_admin;
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::batch::execute_sign_batch;
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::engine_v4::{init_legacy_v4, open_legacy_v4};
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::fork::pq_consensus::IntraBootBurstGuard;
use crate::ledger::storage::{EntropySource, MonotonicClock, SecureStorage};
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::ledger::HotLedger;
#[cfg(not(feature = "v25-dev-unlocked"))]
use crate::vault::VaultState;

#[cfg(not(feature = "v25-dev-unlocked"))]
pub(crate) struct LegacyV4Store {
    pub(crate) vault: Option<VaultState>,
    pub(crate) ledger: Option<HotLedger>,
    pub(crate) burst: IntraBootBurstGuard,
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
        Ok(Self {
            storage,
            entropy,
            clock,
            store: EngineStore::LegacyV4(store),
        })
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
            CMD_SIGN_BATCH => Self::wrap_res(
                decode_frame::<SignBatchRequest>(input_frame)
                    .map_err(|_| TaError::InvalidFrame)
                    .and_then(|r| self.handle_sign_batch(&r)),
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
            execute_admin(v, l, &mut s.burst, &mut self.storage, &mut self.entropy, env)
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
            let EngineStore::LegacyV4(ref mut s) = self.store;
            let v = s.vault.as_ref().ok_or(TaError::NotInitialized)?;
            let l = s.ledger.as_mut().ok_or(TaError::NotInitialized)?;
            let now_ms = self.clock.now_ms();
            execute_sign_batch(v, l, &mut s.burst, &mut self.storage, req, now_ms)
        }
    }
}
