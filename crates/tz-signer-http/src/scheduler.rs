//! Self-clocking `GroupCommitScheduler` (`1..=64` items):
//! `CMD_DERIVE_R0` -> parallel `rayon` grind -> single atomic `CMD_SIGN_BATCH`,
//! plus FIFO-fair per-chunk SMC gating for non-blocking background pre-warming.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tz_signer_core::fork::{compute_payload_signing_root, map_pq_duty, SigningContext};
use tz_signer_wire::{
    Bytes32, Bytes48, Bytes96, DeriveR0Item, DeriveR0Request, DeriveR0Response, ForkInfo,
    GetPubkeysResponse, LeafRegionId, PqDutyPayload, Root, SignBatchItem, SignBatchItemResult,
    SignBatchRequest, SignBatchResponse, SigningPayload, StatusResponse, TaError, TaResult,
    ValidatorPubkeyInfo, ValidatorSlotId, XmssWitness, CMD_ADMIN, CMD_DERIVE_R0, CMD_FINALIZE_TREE,
    CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH, C_OFFSET_TA_FALLBACK,
    MAX_BATCH_SIZE, XMSS_N, XMSS_PP_LEN,
};

use crate::grinder::{grind_batch, GrindItem};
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
    Xmss { leaf_index: u32, signature: Vec<u8>, signing_root: Root },
    Vrf { slot: u64, secret: Bytes32, output: Bytes32 },
}

type Reply = oneshot::Sender<Result<SignOutcome, ScheduleError>>;

enum PendingSign {
    Bls { pubkey: Bytes48, payload: SigningPayload, expected: Option<Root>, reply: Reply },
    Xmss { xmss_pk: Bytes32, duty: PqDutyPayload, expected: Option<Root>, reply: Reply },
    Vrf { xmss_pk: Bytes32, fork_info: ForkInfo, slot: u64, reply: Reply },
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
struct CachedMeta {
    status: Option<StatusResponse>,
    slots: HashMap<ValidatorSlotId, ValidatorPubkeyInfo>,
    by_xmss: HashMap<Bytes32, ValidatorSlotId>,
}

struct PreparedXmss {
    slot_id: ValidatorSlotId,
    pp: [u8; XMSS_PP_LEN],
    leaf_index: u32,
    signing_root: Root,
    region: LeafRegionId,
    duty: PqDutyPayload,
    witness: XmssWitness,
    reply: Reply,
}

pub struct GroupCommitScheduler {
    transport: Arc<dyn TeeTransport>,
    smc_gate: Arc<AsyncMutex<()>>,
    witness: Arc<WitnessCache>,
    meta: Arc<RwLock<CachedMeta>>,
    metrics: Arc<SchedulerMetrics>,
    tx: mpsc::Sender<PendingSign>,
}

impl GroupCommitScheduler {
    pub fn spawn(transport: Arc<dyn TeeTransport>, witness: Arc<WitnessCache>, coalesce: Duration) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(512);
        let sched = Arc::new(Self {
            transport, smc_gate: Arc::new(AsyncMutex::new(())), witness,
            meta: Arc::new(RwLock::new(CachedMeta::default())),
            metrics: Arc::new(SchedulerMetrics::default()), tx,
        });
        let worker = Arc::clone(&sched);
        tokio::spawn(async move { worker.batch_loop(rx, coalesce).await });
        sched
    }

    pub fn witness_cache(&self) -> &Arc<WitnessCache> { &self.witness }
    pub fn metrics(&self) -> &Arc<SchedulerMetrics> { &self.metrics }
    pub fn transport(&self) -> &Arc<dyn TeeTransport> { &self.transport }

    pub async fn refresh_metadata(&self) -> Result<(StatusResponse, Vec<ValidatorPubkeyInfo>), ScheduleError> {
        let _g = self.smc_gate.lock().await;
        let t = Arc::clone(&self.transport);
        let (st, pks) = tokio::task::spawn_blocking(move || -> Result<_, ScheduleError> {
            let st: StatusResponse = invoke_ta_empty(t.as_ref(), CMD_GET_STATUS)
                .map_err(ScheduleError::Tee)?.map_err(ScheduleError::Ta)?;
            let pks: GetPubkeysResponse = if st.initialized {
                invoke_ta_empty(t.as_ref(), CMD_GET_PUBKEYS)
                    .map_err(ScheduleError::Tee)?.map_err(ScheduleError::Ta)?
            } else {
                GetPubkeysResponse { validators: Vec::new() }
            };
            Ok((st, pks.validators))
        }).await.map_err(|_| ScheduleError::ChannelClosed)??;

        let mut g = self.meta.write().unwrap();
        g.status = Some(st.clone());
        g.slots.clear();
        g.by_xmss.clear();
        for v in &pks {
            if let Some(xpk) = v.xmss_pk { g.by_xmss.insert(xpk, v.slot_id); }
            g.slots.insert(v.slot_id, v.clone());
        }
        Ok((st, pks))
    }

    pub async fn get_status(&self) -> Result<StatusResponse, ScheduleError> {
        Ok(self.refresh_metadata().await?.0)
    }
    pub async fn get_pubkeys(&self) -> Result<Vec<ValidatorPubkeyInfo>, ScheduleError> {
        Ok(self.refresh_metadata().await?.1)
    }

    pub async fn invoke_raw(&self, cmd_id: u32, frame: Vec<u8>) -> Result<Vec<u8>, TeeError> {
        let _g = self.smc_gate.lock().await;
        let t = Arc::clone(&self.transport);
        let out = tokio::task::spawn_blocking(move || t.invoke(cmd_id, &frame))
            .await.map_err(|e| TeeError(format!("blocking task failed: {e}")))??;
        drop(_g);
        if matches!(cmd_id, CMD_INIT | CMD_ADMIN | CMD_FINALIZE_TREE) {
            let _ = self.refresh_metadata().await;
        }
        Ok(out)
    }

    pub async fn sign_bls(&self, pubkey: Bytes48, payload: SigningPayload, expected: Option<Root>) -> Result<SignOutcome, ScheduleError> {
        self.enqueue(|reply| PendingSign::Bls { pubkey, payload, expected, reply }).await
    }
    pub async fn sign_xmss(&self, xmss_pk: Bytes32, duty: PqDutyPayload, expected: Option<Root>) -> Result<SignOutcome, ScheduleError> {
        self.enqueue(|reply| PendingSign::Xmss { xmss_pk, duty, expected, reply }).await
    }
    pub async fn reveal_vrf(&self, xmss_pk: Bytes32, fork_info: ForkInfo, slot: u64) -> Result<SignOutcome, ScheduleError> {
        self.enqueue(|reply| PendingSign::Vrf { xmss_pk, fork_info, slot, reply }).await
    }

    async fn enqueue(&self, make: impl FnOnce(Reply) -> PendingSign) -> Result<SignOutcome, ScheduleError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(make(tx)).await.map_err(|_| ScheduleError::ChannelClosed)?;
        rx.await.map_err(|_| ScheduleError::ChannelClosed)?
    }

    /// Non-blocking chunked pre-warmer: acquires `smc_gate` per 1,024-leaf chunk and yields
    /// between chunks so live signing batches interleave cleanly (`< 12 ms` jitter).
    pub async fn warm_validator_trees(&self, slot_id: ValidatorSlotId, bottom_trees: &[u16], vrf_chunks: &[u64]) -> Result<(), ScheduleError> {
        let (_, pks) = self.refresh_metadata().await?;
        let info = pks.into_iter().find(|v| v.slot_id == slot_id).ok_or(ScheduleError::Ta(TaError::UnknownValidator))?;
        let pp = info.xmss_public_param;
        let gated = GatedChunkTransport { transport: Arc::clone(&self.transport), gate: Arc::clone(&self.smc_gate) };
        let witness = Arc::clone(&self.witness);
        let need_top = !witness.top_path(slot_id).exists() || !info.xmss_root_finalized;
        let (bots, vrfs) = (bottom_trees.to_vec(), vrf_chunks.to_vec());

        tokio::task::spawn_blocking(move || -> Result<(), ScheduleError> {
            if let Some(pp) = pp {
                if need_top { witness.warm_top_tree(&gated, slot_id, &pp).map_err(ScheduleError::Witness)?; }
                for ti in bots {
                    if !witness.bottom_path(slot_id, ti).exists() {
                        witness.warm_bottom_tree(&gated, slot_id, ti, &pp).map_err(ScheduleError::Witness)?;
                    }
                }
            } else if !bots.is_empty() {
                return Err(ScheduleError::Ta(TaError::InvalidScheme));
            }
            for ci in vrfs {
                if !witness.vrf_path(slot_id, ci).exists() {
                    witness.warm_vrf_chunk(&gated, slot_id, ci).map_err(ScheduleError::Witness)?;
                }
            }
            Ok(())
        }).await.map_err(|_| ScheduleError::ChannelClosed)??;

        let _ = self.refresh_metadata().await;
        Ok(())
    }

    async fn batch_loop(self: Arc<Self>, mut rx: mpsc::Receiver<PendingSign>, coalesce: Duration) {
        while let Some(first) = rx.recv().await {
            let mut batch = Vec::with_capacity(MAX_BATCH_SIZE);
            batch.push(first);
            if !coalesce.is_zero() {
                let deadline = tokio::time::Instant::now() + coalesce;
                while batch.len() < MAX_BATCH_SIZE {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(item)) => batch.push(item),
                        _ => break,
                    }
                }
            } else {
                while batch.len() < MAX_BATCH_SIZE {
                    if let Ok(item) = rx.try_recv() { batch.push(item); } else { break; }
                }
            }
            let mut next = batch;
            while !next.is_empty() {
                next = self.process_batch(next).await;
            }
        }
    }

    async fn process_batch(&self, batch: Vec<PendingSign>) -> Vec<PendingSign> {
        if self.meta.read().unwrap().status.is_none() {
            let _ = self.refresh_metadata().await;
        }
        let (status, slot_map, by_xmss) = {
            let g = self.meta.read().unwrap();
            (g.status.clone(), g.slots.clone(), g.by_xmss.clone())
        };
        let Some(status) = status else {
            batch.into_iter().for_each(|i| reply_err(i, ScheduleError::Ta(TaError::NotInitialized)));
            return Vec::new();
        };
        let ctx = SigningContext {
            preset: status.policy.preset,
            genesis_fork_version: status.genesis_fork_version,
            capella_fork_version: status.policy.capella_fork_version,
        };
        let mut wire_items: Vec<(SignBatchItem, Reply)> = Vec::new();
        let mut xmss_items: Vec<PreparedXmss> = Vec::new();
        let mut deferred: Vec<PendingSign> = Vec::new();
        let mut seen_seq: HashSet<(ValidatorSlotId, LeafRegionId)> = HashSet::new();
        let mut need_refresh = false;

        for item in batch {
            match item {
                PendingSign::Bls { pubkey, payload, expected, reply } => {
                    if expected.is_some_and(|exp| compute_payload_signing_root(&payload, &ctx).ok() != Some(exp)) {
                        let _ = reply.send(Err(ScheduleError::SigningRootMismatch));
                        continue;
                    }
                    wire_items.push((SignBatchItem::Bls { pubkey, payload }, reply));
                }
                PendingSign::Vrf { xmss_pk, fork_info, slot, reply } => {
                    let Some(&slot_id) = by_xmss.get(&xmss_pk) else {
                        let _ = reply.send(Err(ScheduleError::Ta(TaError::UnknownValidator)));
                        continue;
                    };
                    match self.witness.get_vrf_witness(slot_id, slot) {
                        Ok(witness) => wire_items.push((SignBatchItem::Vrf { slot_id, fork_info, slot, witness }, reply)),
                        Err(e) => { let _ = reply.send(Err(ScheduleError::Witness(e))); }
                    }
                }
                PendingSign::Xmss { xmss_pk, duty, expected, reply } => {
                    let Some(&slot_id) = by_xmss.get(&xmss_pk) else {
                        let _ = reply.send(Err(ScheduleError::Ta(TaError::UnknownValidator)));
                        continue;
                    };
                    let Some(info) = slot_map.get(&slot_id) else {
                        let _ = reply.send(Err(ScheduleError::Ta(TaError::UnknownValidator)));
                        continue;
                    };
                    let Some(pp) = info.xmss_public_param else {
                        let _ = reply.send(Err(ScheduleError::Ta(TaError::InvalidScheme)));
                        continue;
                    };
                    let mapped = match map_pq_duty(
                        &status.genesis_validators_root, &ctx, &status.policy, &status.region_bounds,
                        info.bls_pk.as_ref(), &duty, info.gen_next_leaf, info.bid_next_leaf,
                    ) {
                        Ok(m) => m,
                        Err(e) => { let _ = reply.send(Err(ScheduleError::Ta(e))); continue; }
                    };
                    // Allow at most 1 sequential-cursor (`General` / `BuilderBid`) item per slot per batch
                    // so a failure in item 0 can never desync item 1's witness and trigger a spurious DPA strike.
                    if matches!(mapped.region, LeafRegionId::General | LeafRegionId::BuilderBid) {
                        if !seen_seq.insert((slot_id, mapped.region)) {
                            deferred.push(PendingSign::Xmss { xmss_pk, duty, expected, reply });
                            continue;
                        }
                        need_refresh = true;
                    }
                    if expected.is_some_and(|exp| mapped.signing_root != exp) {
                        let _ = reply.send(Err(ScheduleError::SigningRootMismatch));
                        continue;
                    }
                    let witness = match self.witness.get_xmss_witness(slot_id, mapped.leaf_index) {
                        Ok(w) => w,
                        Err(e) => { let _ = reply.send(Err(ScheduleError::Witness(e))); continue; }
                    };
                    xmss_items.push(PreparedXmss {
                        slot_id, pp, leaf_index: mapped.leaf_index, signing_root: mapped.signing_root,
                        region: mapped.region, duty, witness, reply,
                    });
                }
            }
        }

        // Step 1: Batch CMD_DERIVE_R0 (per-item TaResult isolation) -> Step 2: rayon parallel grind.
        let ready = self.derive_and_grind(xmss_items, &mut need_refresh).await;
        for (prep, c_offset) in ready {
            wire_items.push((
                SignBatchItem::Xmss { slot_id: prep.slot_id, duty: prep.duty, witness: prep.witness, c_offset },
                prep.reply,
            ));
        }
        if wire_items.is_empty() {
            if need_refresh { let _ = self.refresh_metadata().await; }
            return deferred;
        }

        // Step 3: Single crash-atomic CMD_SIGN_BATCH.
        let (items, replies): (Vec<_>, Vec<_>) = wire_items.into_iter().unzip();
        let count = items.len() as u64;
        match self.call_ta_typed::<SignBatchRequest, SignBatchResponse>(CMD_SIGN_BATCH, SignBatchRequest { items }).await {
            Ok(resp) if resp.results.len() == replies.len() => {
                self.metrics.batches_committed.fetch_add(1, Ordering::Relaxed);
                self.metrics.batch_items_total.fetch_add(count, Ordering::Relaxed);
                for (reply, r) in replies.into_iter().zip(resp.results) {
                    let out = match r {
                        SignBatchItemResult::BlsSignature { signature, signing_root } => { self.metrics.bls_signed.fetch_add(1, Ordering::Relaxed); Ok(SignOutcome::Bls { signature, signing_root }) }
                        SignBatchItemResult::XmssSignature { leaf_index, signature, signing_root } => { self.metrics.xmss_signed.fetch_add(1, Ordering::Relaxed); Ok(SignOutcome::Xmss { leaf_index, signature, signing_root }) }
                        SignBatchItemResult::VrfReveal { slot, secret, output } => { self.metrics.vrf_revealed.fetch_add(1, Ordering::Relaxed); Ok(SignOutcome::Vrf { slot, secret, output }) }
                        SignBatchItemResult::Error(e) => { self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed); Err(ScheduleError::Ta(e)) }
                    };
                    let _ = reply.send(out);
                }
            }
            Ok(_) => replies.into_iter().for_each(|r| { let _ = r.send(Err(ScheduleError::Ta(TaError::InvalidFrame))); }),
            Err(ScheduleError::Ta(te)) => {
                self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                replies.into_iter().for_each(|r| { let _ = r.send(Err(ScheduleError::Ta(te))); });
            }
            Err(e) => {
                let msg = e.to_string();
                replies.into_iter().for_each(|r| { let _ = r.send(Err(ScheduleError::Tee(TeeError(msg.clone())))); });
            }
        }
        if need_refresh { let _ = self.refresh_metadata().await; }
        deferred
    }

    async fn derive_and_grind(&self, xmss_items: Vec<PreparedXmss>, need_refresh: &mut bool) -> Vec<(PreparedXmss, u32)> {
        if xmss_items.is_empty() { return Vec::new(); }
        let req = DeriveR0Request {
            items: xmss_items.iter().map(|x| DeriveR0Item { slot_id: x.slot_id, leaf_index: x.leaf_index, message: x.signing_root }).collect(),
        };
        let resp = match self.call_ta_typed::<DeriveR0Request, DeriveR0Response>(CMD_DERIVE_R0, req).await {
            Ok(r) if r.results.len() == xmss_items.len() => r,
            Ok(_) => {
                for x in xmss_items { let _ = x.reply.send(Err(ScheduleError::Ta(TaError::InvalidFrame))); }
                return Vec::new();
            }
            Err(e) => {
                if let ScheduleError::Ta(te) = e {
                    self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                    for x in xmss_items { let _ = x.reply.send(Err(ScheduleError::Ta(te))); }
                } else {
                    let msg = e.to_string();
                    for x in xmss_items { let _ = x.reply.send(Err(ScheduleError::Tee(TeeError(msg.clone())))); }
                }
                return Vec::new();
            }
        };
        let mut ready: Vec<(PreparedXmss, [u8; XMSS_N])> = Vec::new();
        for (prep, res) in xmss_items.into_iter().zip(resp.results) {
            match res {
                TaResult::Ok(base) => ready.push((prep, base)),
                TaResult::Err(e) => {
                    self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                    if matches!(prep.region, LeafRegionId::General | LeafRegionId::BuilderBid) { *need_refresh = true; }
                    let _ = prep.reply.send(Err(ScheduleError::Ta(e)));
                }
            }
        }
        if ready.is_empty() { return Vec::new(); }
        let inputs: Vec<GrindItem> = ready.iter().map(|(p, base)| GrindItem {
            pp: p.pp, leaf_index: p.leaf_index, message: p.signing_root, r0_base: *base,
        }).collect();
        let t0 = Instant::now();
        let offsets = tokio::task::spawn_blocking(move || grind_batch(&inputs))
            .await.unwrap_or_else(|_| vec![C_OFFSET_TA_FALLBACK; ready.len()]);
        self.metrics.grind_micros_total.fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
        ready.into_iter().zip(offsets).map(|((p, _), c)| (p, c)).collect()
    }

    async fn call_ta_typed<Req, Resp>(&self, cmd_id: u32, req: Req) -> Result<Resp, ScheduleError>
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

fn reply_err(item: PendingSign, err: ScheduleError) {
    match item {
        PendingSign::Bls { reply, .. } | PendingSign::Xmss { reply, .. } | PendingSign::Vrf { reply, .. } => {
            let _ = reply.send(Err(err));
        }
    }
}

struct GatedChunkTransport {
    transport: Arc<dyn TeeTransport>,
    gate: Arc<AsyncMutex<()>>,
}
impl TeeTransport for GatedChunkTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        let _g = self.gate.blocking_lock();
        let out = self.transport.invoke(cmd_id, input_frame);
        drop(_g);
        std::thread::yield_now();
        out
    }
}
