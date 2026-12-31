//! Self-clocking BLS `GroupCommitScheduler` (`1..=64` items):
//! coalescing batch execution, metadata cache with `meta_dirty` tracking, and SMC gating.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tz_signer_core::fork::{compute_payload_signing_root, SigningContext};
use tz_signer_wire::{
    Bytes48, Bytes96, GetPubkeysResponse, Root, SignBatchItem, SignBatchItemResult,
    SignBatchRequest, SignBatchResponse, SigningPayload, StatusResponse, TaError,
    ValidatorPubkeyInfo, ValidatorSlotId, CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT,
    CMD_SIGN_BATCH, MAX_BATCH_SIZE,
};
use zeroize::Zeroizing;

use crate::pq_witness::{WitnessCache, WitnessError};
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
}

#[derive(Default)]
pub struct SchedulerMetrics {
    pub bls_signed: AtomicU64,
    pub batches_committed: AtomicU64,
    pub batch_items_total: AtomicU64,
    pub ta_errors: AtomicU64,
}

#[derive(Default)]
struct CachedMeta {
    status: Option<StatusResponse>,
    slots: HashMap<ValidatorSlotId, ValidatorPubkeyInfo>,
}

type Reply = oneshot::Sender<Result<SignOutcome, ScheduleError>>;

struct PendingBlsSign {
    pubkey: Bytes48,
    payload: SigningPayload,
    expected: Option<Root>,
    reply: Reply,
}

impl PendingBlsSign {
    fn is_abandoned(&self) -> bool {
        self.reply.is_closed()
    }
}

pub struct GroupCommitScheduler {
    transport: Arc<dyn TeeTransport>,
    smc_gate: Arc<AsyncMutex<()>>,
    witness: Arc<WitnessCache>,
    meta: Arc<RwLock<CachedMeta>>,
    meta_dirty: AtomicBool,
    metrics: Arc<SchedulerMetrics>,
    tx: mpsc::Sender<PendingBlsSign>,
    stop_tx: watch::Sender<bool>,
}

impl GroupCommitScheduler {
    pub fn spawn(
        transport: Arc<dyn TeeTransport>,
        witness: Arc<WitnessCache>,
        coalesce: Duration,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(512);
        let (stop_tx, stop_rx) = watch::channel(false);
        let sched = Arc::new(Self {
            transport,
            smc_gate: Arc::new(AsyncMutex::new(())),
            witness,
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

    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn witness_cache(&self) -> &Arc<WitnessCache> {
        &self.witness
    }

    pub fn metrics(&self) -> &Arc<SchedulerMetrics> {
        &self.metrics
    }

    pub fn transport(&self) -> &Arc<dyn TeeTransport> {
        &self.transport
    }

    async fn refresh_metadata_with_gate_held(
        &self,
    ) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), ScheduleError> {
        let t = Arc::clone(&self.transport);
        let res = tokio::task::spawn_blocking(move || -> Result<_, ScheduleError> {
            let st: StatusResponse = invoke_ta_empty(t.as_ref(), CMD_GET_STATUS)
                .map_err(ScheduleError::Tee)?
                .map_err(ScheduleError::Ta)?;
            let pks: GetPubkeysResponse = if st.initialized {
                invoke_ta_empty(t.as_ref(), CMD_GET_PUBKEYS)
                    .map_err(ScheduleError::Tee)?
                    .map_err(ScheduleError::Ta)?
            } else {
                GetPubkeysResponse { validators: Vec::new() }
            };
            Ok((st, pks.validators))
        })
        .await
        .map_err(|_| ScheduleError::ChannelClosed)?;

        match res {
            Ok((st, pks)) => {
                let mut g = self.meta.write().unwrap_or_else(|e| e.into_inner());
                g.status = Some(st.clone());
                g.slots.clear();
                for v in &pks {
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

    pub async fn refresh_metadata(
        &self,
    ) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), ScheduleError> {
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

    pub async fn get_status(&self) -> Result<StatusResponse, ScheduleError> {
        Ok(self.refresh_metadata().await?.0)
    }

    pub async fn get_pubkeys(&self) -> Result<Vec<ValidatorPubkeyInfo>, ScheduleError> {
        Ok(self.refresh_metadata().await?.1)
    }

    pub async fn invoke_raw(&self, cmd_id: u32, frame: Vec<u8>) -> Result<Vec<u8>, TeeError> {
        self.invoke_raw_zeroized(cmd_id, Zeroizing::new(frame)).await
    }

    pub async fn invoke_raw_zeroized(
        &self,
        cmd_id: u32,
        frame: Zeroizing<Vec<u8>>,
    ) -> Result<Vec<u8>, TeeError> {
        let _g = self.smc_gate.lock().await;
        let t = Arc::clone(&self.transport);
        let out = tokio::task::spawn_blocking(move || t.invoke(cmd_id, frame.as_slice()))
            .await
            .map_err(|e| TeeError(format!("blocking task failed: {e}")))??;
        if matches!(cmd_id, CMD_INIT | CMD_ADMIN) {
            let _ = self.refresh_metadata_with_gate_held().await;
        }
        Ok(out)
    }

    pub async fn sign_bls(
        &self,
        pubkey: Bytes48,
        payload: SigningPayload,
        expected: Option<Root>,
    ) -> Result<SignOutcome, ScheduleError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(PendingBlsSign {
                pubkey,
                payload,
                expected,
                reply: tx,
            })
            .await
            .map_err(|_| ScheduleError::ChannelClosed)?;
        rx.await.map_err(|_| ScheduleError::ChannelClosed)?
    }

    async fn call_ta_typed<Req, Resp>(&self, cmd_id: u32, req: Req) -> Result<Resp, ScheduleError>
    where
        Req: serde::Serialize + Send + 'static,
        Resp: serde::de::DeserializeOwned + Send + 'static,
    {
        let _g = self.smc_gate.lock().await;
        let t = Arc::clone(&self.transport);
        tokio::task::spawn_blocking(move || invoke_ta_typed::<Req, Resp>(t.as_ref(), cmd_id, &req))
            .await
            .map_err(|_| ScheduleError::ChannelClosed)?
            .map_err(ScheduleError::Tee)?
            .map_err(ScheduleError::Ta)
    }

    async fn batch_loop(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<PendingBlsSign>,
        mut stop_rx: watch::Receiver<bool>,
        coalesce: Duration,
    ) {
        loop {
            let first = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                    continue;
                }
                item = rx.recv() => match item {
                    Some(i) => i,
                    None => break,
                }
            };
            let mut batch = Vec::with_capacity(MAX_BATCH_SIZE);
            if !first.is_abandoned() {
                batch.push(first);
            }
            if !coalesce.is_zero() {
                let deadline = tokio::time::Instant::now() + coalesce;
                while batch.len() < MAX_BATCH_SIZE {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(item)) => {
                            if !item.is_abandoned() {
                                batch.push(item);
                            }
                        }
                        _ => break,
                    }
                }
            } else {
                while batch.len() < MAX_BATCH_SIZE {
                    match rx.try_recv() {
                        Ok(item) => {
                            if !item.is_abandoned() {
                                batch.push(item);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            if !batch.is_empty() {
                self.process_batch(batch).await;
            }
        }
    }

    async fn process_batch(&self, batch: Vec<PendingBlsSign>) {
        if self.meta_dirty.load(Ordering::Acquire)
            || self
                .meta
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .status
                .is_none()
        {
            let _ = self.try_refresh_metadata().await;
        }
        let status = self
            .meta
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone();
        let Some(status) = status else {
            for item in batch {
                let _ = item.reply.send(Err(ScheduleError::Ta(TaError::NotInitialized)));
            }
            return;
        };
        let ctx = SigningContext {
            preset: status.policy.preset,
            genesis_fork_version: status.genesis_fork_version,
            capella_fork_version: status.policy.capella_fork_version,
        };
        let mut wire_items: Vec<SignBatchItem> = Vec::with_capacity(batch.len());
        let mut replies: Vec<Reply> = Vec::with_capacity(batch.len());

        for item in batch {
            if item.is_abandoned() {
                continue;
            }
            if item
                .expected
                .is_some_and(|exp| compute_payload_signing_root(&item.payload, &ctx).ok() != Some(exp))
            {
                let _ = item.reply.send(Err(ScheduleError::SigningRootMismatch));
                continue;
            }
            wire_items.push(SignBatchItem::Bls {
                pubkey: item.pubkey,
                payload: item.payload,
            });
            replies.push(item.reply);
        }

        if wire_items.is_empty() {
            return;
        }

        let count = wire_items.len() as u64;
        match self
            .call_ta_typed::<SignBatchRequest, SignBatchResponse>(
                CMD_SIGN_BATCH,
                SignBatchRequest { items: wire_items },
            )
            .await
        {
            Ok(resp) if resp.results.len() == replies.len() => {
                self.metrics.batches_committed.fetch_add(1, Ordering::Relaxed);
                self.metrics.batch_items_total.fetch_add(count, Ordering::Relaxed);
                for (reply, r) in replies.into_iter().zip(resp.results) {
                    match r {
                        SignBatchItemResult::BlsSignature {
                            signature,
                            signing_root,
                        } => {
                            self.metrics.bls_signed.fetch_add(1, Ordering::Relaxed);
                            let _ = reply.send(Ok(SignOutcome::Bls {
                                signature,
                                signing_root,
                            }));
                        }
                        SignBatchItemResult::Error(e) => {
                            self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                            let _ = reply.send(Err(ScheduleError::Ta(e)));
                        }
                    }
                }
            }
            Ok(_) => {
                for reply in replies {
                    let _ = reply.send(Err(ScheduleError::Ta(TaError::InvalidFrame)));
                }
            }
            Err(ScheduleError::Ta(te)) => {
                self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                for reply in replies {
                    let _ = reply.send(Err(ScheduleError::Ta(te)));
                }
            }
            Err(e) => {
                let msg = e.to_string();
                for reply in replies {
                    let _ = reply.send(Err(ScheduleError::Tee(TeeError(msg.clone()))));
                }
            }
        }
    }
}
