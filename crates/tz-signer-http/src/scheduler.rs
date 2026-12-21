//! Self-clocking `GroupCommitScheduler` (`1..=64` items):
//! public scheduling API, metadata cache with `meta_dirty` tracking, and SMC gating.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tz_signer_wire::{
    Bytes32, Bytes48, Bytes96, ForkInfo, GetPubkeysResponse, PqDutyPayload, Root, SigningPayload,
    StatusResponse, TaError, ValidatorPubkeyInfo, ValidatorSlotId, XmssWitness, CMD_ADMIN,
    CMD_FINALIZE_TREE, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, XMSS_LAYER_HEIGHT,
};
use zeroize::Zeroizing;

use crate::pq_witness::{WitnessCache, WitnessError};
use crate::scheduler_batch::{PendingSign, Reply, MAX_CURSOR_SKEW_RETRIES, MAX_WITNESS_SELF_HEAL_RETRIES};
use crate::scheduler_warm::{warm_validator_trees_impl, GatedChunkTransport, WarmCoordinator};
use crate::transport::{invoke_ta_empty, invoke_ta_typed, TeeError, TeeTransport};

#[derive(Debug)]
pub enum ScheduleError {
    Ta(TaError),
    Tee(TeeError),
    Witness(WitnessError),
    SigningRootMismatch,
    ChannelClosed,
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScheduleError::Ta(e) => write!(f, "TA error: {e:?}"),
            ScheduleError::Tee(e) => write!(f, "{e}"),
            ScheduleError::Witness(e) => write!(f, "{e}"),
            ScheduleError::SigningRootMismatch => write!(f, "signingRoot mismatch"),
            ScheduleError::ChannelClosed => write!(f, "scheduler shut down"),
        }
    }
}
impl std::error::Error for ScheduleError {}

#[derive(Debug, Clone)]
pub enum SignOutcome {
    Bls { signature: Bytes96, signing_root: Root },
    Xmss { leaf_index: u32, signature: Vec<u8>, signing_root: Root },
    Vrf { slot: u64, secret: Bytes32, output: Bytes32 },
}

#[derive(Default)]
pub struct SchedulerMetrics {
    pub bls_signed: AtomicU64,
    pub xmss_signed: AtomicU64,
    pub vrf_revealed: AtomicU64,
    pub batches_committed: AtomicU64,
    pub batch_items_total: AtomicU64,
    pub grind_micros_total: AtomicU64,
    pub ta_errors: AtomicU64,
}

#[derive(Default)]
pub(crate) struct CachedMeta {
    pub status: Option<StatusResponse>,
    pub slots: HashMap<ValidatorSlotId, ValidatorPubkeyInfo>,
    pub by_xmss: HashMap<Bytes32, ValidatorSlotId>,
}

pub struct GroupCommitScheduler {
    pub(crate) transport: Arc<dyn TeeTransport>,
    pub(crate) smc_gate: Arc<AsyncMutex<()>>,
    pub(crate) witness: Arc<WitnessCache>,
    pub(crate) warm: WarmCoordinator,
    pub(crate) meta: Arc<RwLock<CachedMeta>>,
    pub(crate) meta_dirty: AtomicBool,
    pub(crate) metrics: Arc<SchedulerMetrics>,
    tx: mpsc::Sender<PendingSign>,
    stop_tx: watch::Sender<bool>,
}

impl GroupCommitScheduler {
    pub fn spawn(transport: Arc<dyn TeeTransport>, witness: Arc<WitnessCache>, coalesce: Duration) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(512);
        let (stop_tx, stop_rx) = watch::channel(false);
        let sched = Arc::new(Self {
            transport,
            smc_gate: Arc::new(AsyncMutex::new(())),
            witness,
            warm: WarmCoordinator::default(),
            meta: Arc::new(RwLock::new(CachedMeta::default())),
            meta_dirty: AtomicBool::new(true),
            metrics: Arc::new(SchedulerMetrics::default()),
            tx,
            stop_tx,
        });
        let worker = Arc::clone(&sched);
        tokio::spawn(async move { worker.batch_loop(rx, stop_rx, coalesce).await });
        sched
    }

    pub fn shutdown(&self) { let _ = self.stop_tx.send(true); }
    pub fn is_closed(&self) -> bool { self.tx.is_closed() }
    pub fn witness_cache(&self) -> &Arc<WitnessCache> { &self.witness }
    pub fn metrics(&self) -> &Arc<SchedulerMetrics> { &self.metrics }
    pub fn transport(&self) -> &Arc<dyn TeeTransport> { &self.transport }
    pub(crate) fn warm_coordinator(&self) -> &WarmCoordinator { &self.warm }
    pub(crate) fn make_gated_transport(&self, cancel: Option<Arc<AtomicBool>>) -> GatedChunkTransport {
        GatedChunkTransport { transport: Arc::clone(&self.transport), gate: Arc::clone(&self.smc_gate), cancel }
    }

    async fn refresh_metadata_with_gate_held(&self) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), ScheduleError> {
        let t = Arc::clone(&self.transport);
        let res = tokio::task::spawn_blocking(move || -> Result<_, ScheduleError> {
            let st: StatusResponse = invoke_ta_empty(t.as_ref(), CMD_GET_STATUS)
                .map_err(ScheduleError::Tee)?.map_err(ScheduleError::Ta)?;
            let pks: GetPubkeysResponse = if st.initialized {
                invoke_ta_empty(t.as_ref(), CMD_GET_PUBKEYS)
                    .map_err(ScheduleError::Tee)?.map_err(ScheduleError::Ta)?
            } else {
                GetPubkeysResponse { validators: Vec::new() }
            };
            Ok((st, pks.validators))
        }).await.map_err(|_| ScheduleError::ChannelClosed)?;

        match res {
            Ok((st, pks)) => {
                let mut g = self.meta.write().unwrap_or_else(|e| e.into_inner());
                g.status = Some(st.clone());
                g.slots.clear();
                g.by_xmss.clear();
                for v in &pks {
                    if let Some(xpk) = v.xmss_pk { g.by_xmss.insert(xpk, v.slot_id); }
                    g.slots.insert(v.slot_id, v.clone());
                }
                self.meta_dirty.store(false, Ordering::Release);
                Ok((st, pks))
            }
            Err(e) => {
                self.meta_dirty.store(true, Ordering::Release);
                Err(e)
            }
        }
    }

    pub async fn refresh_metadata(&self) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), ScheduleError> {
        let _g = self.smc_gate.lock().await;
        self.refresh_metadata_with_gate_held().await
    }

    pub async fn try_refresh_metadata(&self) -> bool {
        if self.refresh_metadata().await.is_err() {
            self.meta_dirty.store(true, Ordering::Release);
            false
        } else {
            true
        }
    }

    pub async fn get_status(&self) -> Result<StatusResponse, ScheduleError> { Ok(self.refresh_metadata().await?.0) }
    pub async fn get_pubkeys(&self) -> Result<Vec<ValidatorPubkeyInfo>, ScheduleError> { Ok(self.refresh_metadata().await?.1) }

    pub async fn invoke_raw(&self, cmd_id: u32, frame: Vec<u8>) -> Result<Vec<u8>, TeeError> {
        self.invoke_raw_zeroized(cmd_id, Zeroizing::new(frame)).await
    }

    pub async fn invoke_raw_zeroized(&self, cmd_id: u32, frame: Zeroizing<Vec<u8>>) -> Result<Vec<u8>, TeeError> {
        let _g = self.smc_gate.lock().await;
        let t = Arc::clone(&self.transport);
        let out = tokio::task::spawn_blocking(move || t.invoke(cmd_id, frame.as_slice()))
            .await.map_err(|e| TeeError(format!("blocking task failed: {e}")))??;
        if matches!(cmd_id, CMD_INIT | CMD_ADMIN | CMD_FINALIZE_TREE) {
            let _ = self.refresh_metadata_with_gate_held().await;
        }
        Ok(out)
    }

    pub async fn sign_bls(&self, pubkey: Bytes48, payload: SigningPayload, expected: Option<Root>) -> Result<SignOutcome, ScheduleError> {
        self.enqueue(|reply| PendingSign::Bls { pubkey, payload, expected, reply }).await
    }
    pub async fn sign_xmss(&self, xmss_pk: Bytes32, duty: PqDutyPayload, expected: Option<Root>) -> Result<SignOutcome, ScheduleError> {
        if !tz_signer_core::production_pq_enabled() {
            return Err(ScheduleError::Ta(TaError::InvalidScheme));
        }
        self.enqueue(|reply| PendingSign::Xmss {
            xmss_pk, duty, expected,
            witness_retries: MAX_WITNESS_SELF_HEAL_RETRIES,
            cursor_retries: MAX_CURSOR_SKEW_RETRIES,
            reply,
        }).await
    }
    pub async fn reveal_vrf(&self, xmss_pk: Bytes32, fork_info: ForkInfo, slot: u64) -> Result<SignOutcome, ScheduleError> {
        if !tz_signer_core::production_pq_enabled() {
            return Err(ScheduleError::Ta(TaError::InvalidScheme));
        }
        self.enqueue(|reply| PendingSign::Vrf {
            xmss_pk, fork_info, slot, witness_retries: MAX_WITNESS_SELF_HEAL_RETRIES, reply,
        }).await
    }

    async fn enqueue(&self, make: impl FnOnce(Reply) -> PendingSign) -> Result<SignOutcome, ScheduleError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(make(tx)).await.map_err(|_| ScheduleError::ChannelClosed)?;
        rx.await.map_err(|_| ScheduleError::ChannelClosed)?
    }

    pub async fn warm_validator_trees(&self, slot_id: ValidatorSlotId, bottom_trees: &[u16], vrf_chunks: &[u64]) -> Result<(), ScheduleError> {
        if !tz_signer_core::production_pq_enabled() {
            return Err(ScheduleError::Ta(TaError::InvalidScheme));
        }
        warm_validator_trees_impl(self, slot_id, bottom_trees, vrf_chunks, None).await
    }

    pub async fn warm_validator_trees_cancellable(
        &self,
        slot_id: ValidatorSlotId,
        bottom_trees: &[u16],
        vrf_chunks: &[u64],
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(), ScheduleError> {
        if !tz_signer_core::production_pq_enabled() {
            return Err(ScheduleError::Ta(TaError::InvalidScheme));
        }
        warm_validator_trees_impl(self, slot_id, bottom_trees, vrf_chunks, cancel).await
    }

    /// Returns a cryptographically verified `XmssWitness` (self-healing once on corrupt disk file).
    pub async fn get_verified_xmss_witness(&self, slot_id: ValidatorSlotId, leaf_index: u32) -> Result<XmssWitness, ScheduleError> {
        if !tz_signer_core::production_pq_enabled() {
            return Err(ScheduleError::Ta(TaError::InvalidScheme));
        }
        if self.meta_dirty.load(Ordering::Acquire) || self.meta.read().unwrap_or_else(|e| e.into_inner()).status.is_none() {
            let _ = self.refresh_metadata().await?;
        }
        let lookup = || -> Option<(Bytes32, Bytes32)> {
            let g = self.meta.read().unwrap_or_else(|e| e.into_inner());
            let gvr = g.status.as_ref()?.genesis_validators_root;
            let pk = g.slots.get(&slot_id)?.xmss_pk?;
            Some((gvr, pk))
        };
        let (gvr, xmss_pk) = match lookup() {
            Some(pair) => pair,
            None => {
                let _ = self.refresh_metadata().await?;
                lookup().ok_or(ScheduleError::Ta(TaError::UnknownValidator))?
            }
        };
        match self.witness.get_xmss_witness(slot_id, leaf_index, &gvr, &xmss_pk) {
            Ok(w) => Ok(w),
            Err(WitnessError::CorruptFile(_)) => {
                let tree_idx = (leaf_index >> XMSS_LAYER_HEIGHT) as u16;
                self.warm_validator_trees(slot_id, &[tree_idx], &[]).await?;
                self.witness.get_xmss_witness(slot_id, leaf_index, &gvr, &xmss_pk).map_err(ScheduleError::Witness)
            }
            Err(e) => Err(ScheduleError::Witness(e)),
        }
    }

    pub(crate) async fn call_ta_typed<Req, Resp>(&self, cmd_id: u32, req: Req) -> Result<Resp, ScheduleError>
    where
        Req: serde::Serialize + Send + 'static,
        Resp: serde::de::DeserializeOwned + Send + 'static,
    {
        let _g = self.smc_gate.lock().await;
        let t = Arc::clone(&self.transport);
        tokio::task::spawn_blocking(move || invoke_ta_typed::<Req, Resp>(t.as_ref(), cmd_id, &req))
            .await.map_err(|_| ScheduleError::ChannelClosed)?
            .map_err(ScheduleError::Tee)?
            .map_err(ScheduleError::Ta)
    }
}
