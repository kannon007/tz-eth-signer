//! Batch execution engine for `GroupCommitScheduler`: HoL-free deferred coalescing,
//! abandoned-request filtering, pre-SMC witness verification + bounded self-healing,
//! `CMD_DERIVE_R0` -> parallel `rayon` grind -> atomic `CMD_SIGN_BATCH`, and cursor-skew retry.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};
use tz_signer_core::fork::{compute_payload_signing_root, map_pq_duty, SigningContext};
use tz_signer_wire::{
    Bytes32, Bytes48, DeriveR0Item, DeriveR0Request, DeriveR0Response, ForkInfo, LeafRegionId,
    PqDutyPayload, Root, SignBatchItem, SignBatchItemResult, SignBatchRequest, SignBatchResponse,
    SignBatchXmssItem, SigningPayload, TaError, TaResult, ValidatorSlotId, XmssWitness,
    CMD_DERIVE_R0, CMD_SIGN_BATCH, C_OFFSET_TA_FALLBACK, MAX_BATCH_SIZE, VRF_SLOTS_PER_CHUNK,
    XMSS_LAYER_HEIGHT, XMSS_N, XMSS_PP_LEN,
};

use crate::grinder::{grind_batch, GrindItem};
use crate::pq_witness::WitnessError;
use crate::scheduler::{GroupCommitScheduler, ScheduleError, SignOutcome};
use crate::transport::TeeError;

pub(crate) const MAX_WITNESS_SELF_HEAL_RETRIES: u8 = 1;
pub(crate) const MAX_CURSOR_SKEW_RETRIES: u8 = 2;

pub(crate) type Reply = oneshot::Sender<Result<SignOutcome, ScheduleError>>;

pub(crate) enum PendingSign {
    Bls { pubkey: Bytes48, payload: SigningPayload, expected: Option<Root>, reply: Reply },
    Xmss { xmss_pk: Bytes32, duty: PqDutyPayload, expected: Option<Root>, witness_retries: u8, cursor_retries: u8, reply: Reply },
    Vrf { xmss_pk: Bytes32, fork_info: ForkInfo, slot: u64, witness_retries: u8, reply: Reply },
}

impl PendingSign {
    fn is_abandoned(&self) -> bool {
        match self {
            PendingSign::Bls { reply, .. } | PendingSign::Xmss { reply, .. } | PendingSign::Vrf { reply, .. } => reply.is_closed(),
        }
    }
}

enum SubmittedMeta {
    Bls { reply: Reply },
    Xmss { xmss_pk: Bytes32, slot_id: ValidatorSlotId, leaf_index: u32, duty: PqDutyPayload, expected: Option<Root>, witness_retries: u8, cursor_retries: u8, reply: Reply },
    Vrf { xmss_pk: Bytes32, slot_id: ValidatorSlotId, fork_info: ForkInfo, slot: u64, witness_retries: u8, reply: Reply },
}

impl SubmittedMeta {
    fn is_abandoned(&self) -> bool {
        match self {
            SubmittedMeta::Bls { reply } | SubmittedMeta::Xmss { reply, .. } | SubmittedMeta::Vrf { reply, .. } => reply.is_closed(),
        }
    }
    fn send_result(self, res: Result<SignOutcome, ScheduleError>) {
        match self {
            SubmittedMeta::Bls { reply } | SubmittedMeta::Xmss { reply, .. } | SubmittedMeta::Vrf { reply, .. } => { let _ = reply.send(res); }
        }
    }
}

struct PreparedXmss {
    xmss_pk: Bytes32,
    slot_id: ValidatorSlotId,
    pp: [u8; XMSS_PP_LEN],
    leaf_index: u32,
    signing_root: Root,
    region: LeafRegionId,
    duty: PqDutyPayload,
    expected: Option<Root>,
    witness: XmssWitness,
    witness_retries: u8,
    cursor_retries: u8,
    reply: Reply,
}

impl GroupCommitScheduler {
    pub(crate) async fn batch_loop(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<PendingSign>,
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
            if !first.is_abandoned() { batch.push(first); }
            if !coalesce.is_zero() {
                let deadline = tokio::time::Instant::now() + coalesce;
                while batch.len() < MAX_BATCH_SIZE {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(item)) => if !item.is_abandoned() { batch.push(item); },
                        _ => break,
                    }
                }
            } else {
                while batch.len() < MAX_BATCH_SIZE {
                    match rx.try_recv() {
                        Ok(item) => if !item.is_abandoned() { batch.push(item); },
                        Err(_) => break,
                    }
                }
            }
            let mut next = batch;
            while !next.is_empty() {
                while next.len() < MAX_BATCH_SIZE {
                    match rx.try_recv() {
                        Ok(item) => if !item.is_abandoned() { next.push(item); },
                        Err(_) => break,
                    }
                }
                next = self.process_batch(next).await;
            }
        }
    }

    async fn process_batch(&self, batch: Vec<PendingSign>) -> Vec<PendingSign> {
        let mut refreshed = false;
        if self.meta_dirty.load(Ordering::Acquire) || self.meta.read().unwrap_or_else(|e| e.into_inner()).status.is_none() {
            refreshed = self.try_refresh_metadata().await;
        }
        let has_xmss_miss = {
            let g = self.meta.read().unwrap_or_else(|e| e.into_inner());
            batch.iter().any(|item| match item {
                PendingSign::Xmss { xmss_pk, .. } | PendingSign::Vrf { xmss_pk, .. } => !g.by_xmss.contains_key(xmss_pk),
                PendingSign::Bls { .. } => false,
            })
        };
        if has_xmss_miss && !refreshed {
            let _ = self.try_refresh_metadata().await;
        }
        let (status, slot_map, by_xmss) = {
            let g = self.meta.read().unwrap_or_else(|e| e.into_inner());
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
        let gvr = status.genesis_validators_root;
        let mut wire_items: Vec<(SignBatchItem, SubmittedMeta)> = Vec::new();
        let mut xmss_items: Vec<PreparedXmss> = Vec::new();
        let mut deferred: Vec<PendingSign> = Vec::new();
        let mut seen_seq: HashSet<(ValidatorSlotId, LeafRegionId)> = HashSet::new();
        let mut rewarm_bottoms: HashSet<(ValidatorSlotId, u16)> = HashSet::new();
        let mut rewarm_vrfs: HashSet<(ValidatorSlotId, u64)> = HashSet::new();
        let mut need_refresh = false;

        for item in batch {
            if item.is_abandoned() { continue; }
            match item {
                PendingSign::Bls { pubkey, payload, expected, reply } => {
                    if expected.is_some_and(|exp| compute_payload_signing_root(&payload, &ctx).ok() != Some(exp)) {
                        let _ = reply.send(Err(ScheduleError::SigningRootMismatch));
                        continue;
                    }
                    wire_items.push((SignBatchItem::Bls { pubkey, payload }, SubmittedMeta::Bls { reply }));
                }
                PendingSign::Vrf { xmss_pk, fork_info, slot, witness_retries, reply } => {
                    let Some(&slot_id) = by_xmss.get(&xmss_pk) else {
                        let _ = reply.send(Err(ScheduleError::Ta(TaError::UnknownValidator)));
                        continue;
                    };
                    let Some(info) = slot_map.get(&slot_id) else {
                        let _ = reply.send(Err(ScheduleError::Ta(TaError::UnknownValidator)));
                        continue;
                    };
                    let chunk_idx = slot / VRF_SLOTS_PER_CHUNK;
                    let Some(vrf_root) = info.vrf_roots.iter().flatten().find(|(c, _)| *c == chunk_idx).map(|(_, r)| *r) else {
                        let _ = reply.send(Err(ScheduleError::Witness(WitnessError::MissingTree(format!("VRF chunk {chunk_idx} not sealed for slot {}", slot_id.0)))));
                        continue;
                    };
                    match self.witness.get_vrf_witness(slot_id, slot, &gvr, &vrf_root) {
                        Ok(witness) => wire_items.push((
                            SignBatchItem::Vrf { slot_id, fork_info, slot, witness },
                            SubmittedMeta::Vrf { xmss_pk, slot_id, fork_info, slot, witness_retries, reply },
                        )),
                        Err(e @ (WitnessError::CorruptFile(_) | WitnessError::MissingTree(_)))
                            if witness_retries > 0
                                && (matches!(e, WitnessError::CorruptFile(_)) || rewarm_vrfs.contains(&(slot_id, chunk_idx))) =>
                        {
                            rewarm_vrfs.insert((slot_id, chunk_idx));
                            deferred.push(PendingSign::Vrf { xmss_pk, fork_info, slot, witness_retries: witness_retries - 1, reply });
                        }
                        Err(e) => { let _ = reply.send(Err(ScheduleError::Witness(e))); }
                    }
                }
                PendingSign::Xmss { xmss_pk, duty, expected, witness_retries, cursor_retries, reply } => {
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
                        &gvr, &ctx, &status.policy, &status.region_bounds,
                        info.bls_pk.as_ref(), &duty, info.gen_next_leaf, info.bid_next_leaf,
                    ) {
                        Ok(m) => m,
                        Err(e) => { let _ = reply.send(Err(ScheduleError::Ta(e))); continue; }
                    };
                    if matches!(mapped.region, LeafRegionId::General | LeafRegionId::BuilderBid) {
                        if !seen_seq.insert((slot_id, mapped.region)) {
                            deferred.push(PendingSign::Xmss { xmss_pk, duty, expected, witness_retries, cursor_retries, reply });
                            continue;
                        }
                        need_refresh = true;
                    }
                    if expected.is_some_and(|exp| mapped.signing_root != exp) {
                        let _ = reply.send(Err(ScheduleError::SigningRootMismatch));
                        continue;
                    }
                    match self.witness.get_xmss_witness(slot_id, mapped.leaf_index, &gvr, &xmss_pk) {
                        Ok(witness) => xmss_items.push(PreparedXmss {
                            xmss_pk, slot_id, pp, leaf_index: mapped.leaf_index, signing_root: mapped.signing_root,
                            region: mapped.region, duty, expected, witness, witness_retries, cursor_retries, reply,
                        }),
                        Err(e @ (WitnessError::CorruptFile(_) | WitnessError::MissingTree(_)))
                            if witness_retries > 0
                                && (matches!(e, WitnessError::CorruptFile(_))
                                    || rewarm_bottoms.contains(&(slot_id, (mapped.leaf_index >> XMSS_LAYER_HEIGHT) as u16))) =>
                        {
                            rewarm_bottoms.insert((slot_id, (mapped.leaf_index >> XMSS_LAYER_HEIGHT) as u16));
                            deferred.push(PendingSign::Xmss { xmss_pk, duty, expected, witness_retries: witness_retries - 1, cursor_retries, reply });
                        }
                        Err(e) => { let _ = reply.send(Err(ScheduleError::Witness(e))); }
                    }
                }
            }
        }

        let ready = self.derive_and_grind(xmss_items, &mut need_refresh, &mut deferred).await;
        for (prep, c_offset) in ready {
            if prep.reply.is_closed() { continue; }
            let duty_for_retry = prep.duty.clone();
            wire_items.push((
                SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                    slot_id: prep.slot_id,
                    duty: prep.duty,
                    witness: prep.witness,
                    c_offset,
                    expected_leaf_index: Some(prep.leaf_index),
                })),
                SubmittedMeta::Xmss {
                    xmss_pk: prep.xmss_pk, slot_id: prep.slot_id, leaf_index: prep.leaf_index,
                    duty: duty_for_retry, expected: prep.expected,
                    witness_retries: prep.witness_retries, cursor_retries: prep.cursor_retries, reply: prep.reply,
                },
            ));
        }

        wire_items.retain(|(_, m)| !m.is_abandoned());
        if !wire_items.is_empty() {
            let (items, metas): (Vec<_>, Vec<_>) = wire_items.into_iter().unzip();
            let count = items.len() as u64;
            match self.call_ta_typed::<SignBatchRequest, SignBatchResponse>(CMD_SIGN_BATCH, SignBatchRequest { items }).await {
                Ok(resp) if resp.results.len() == metas.len() => {
                    self.metrics.batches_committed.fetch_add(1, Ordering::Relaxed);
                    self.metrics.batch_items_total.fetch_add(count, Ordering::Relaxed);
                    for (meta, r) in metas.into_iter().zip(resp.results) {
                        match r {
                            SignBatchItemResult::BlsSignature { signature, signing_root } => {
                                self.metrics.bls_signed.fetch_add(1, Ordering::Relaxed);
                                meta.send_result(Ok(SignOutcome::Bls { signature, signing_root }));
                            }
                            SignBatchItemResult::XmssSignature { leaf_index, signature, signing_root } => {
                                self.metrics.xmss_signed.fetch_add(1, Ordering::Relaxed);
                                meta.send_result(Ok(SignOutcome::Xmss { leaf_index, signature, signing_root }));
                            }
                            SignBatchItemResult::VrfReveal { slot, secret, output } => {
                                self.metrics.vrf_revealed.fetch_add(1, Ordering::Relaxed);
                                meta.send_result(Ok(SignOutcome::Vrf { slot, secret, output }));
                            }
                            SignBatchItemResult::Error(TaError::CursorMismatch) => {
                                need_refresh = true;
                                self.handle_cursor_mismatch(meta, &mut deferred);
                            }
                            SignBatchItemResult::Error(TaError::InvalidWitness) => {
                                self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                                self.handle_invalid_witness(meta, &mut rewarm_bottoms, &mut rewarm_vrfs, &mut deferred);
                            }
                            SignBatchItemResult::Error(e) => {
                                self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                                meta.send_result(Err(ScheduleError::Ta(e)));
                            }
                        }
                    }
                }
                Ok(_) => metas.into_iter().for_each(|m| m.send_result(Err(ScheduleError::Ta(TaError::InvalidFrame)))),
                Err(ScheduleError::Ta(te)) => {
                    self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                    metas.into_iter().for_each(|m| m.send_result(Err(ScheduleError::Ta(te))));
                }
                Err(e) => {
                    let msg = e.to_string();
                    metas.into_iter().for_each(|m| m.send_result(Err(ScheduleError::Tee(TeeError(msg.clone())))));
                }
            }
        }

        for (slot_id, tree_idx) in rewarm_bottoms {
            let _ = self.warm_validator_trees(slot_id, &[tree_idx], &[]).await;
        }
        for (slot_id, chunk_idx) in rewarm_vrfs {
            let _ = self.warm_validator_trees(slot_id, &[], &[chunk_idx]).await;
        }
        if need_refresh { let _ = self.try_refresh_metadata().await; }
        deferred
    }

    fn handle_cursor_mismatch(&self, meta: SubmittedMeta, deferred: &mut Vec<PendingSign>) {
        match meta {
            SubmittedMeta::Xmss { xmss_pk, duty, expected, witness_retries, cursor_retries, reply, .. }
                if cursor_retries > 0 && !reply.is_closed() =>
            {
                deferred.push(PendingSign::Xmss {
                    xmss_pk, duty, expected, witness_retries, cursor_retries: cursor_retries - 1, reply,
                });
            }
            other => {
                self.metrics.ta_errors.fetch_add(1, Ordering::Relaxed);
                other.send_result(Err(ScheduleError::Ta(TaError::CursorMismatch)));
            }
        }
    }

    fn handle_invalid_witness(
        &self,
        meta: SubmittedMeta,
        rewarm_bottoms: &mut HashSet<(ValidatorSlotId, u16)>,
        rewarm_vrfs: &mut HashSet<(ValidatorSlotId, u64)>,
        deferred: &mut Vec<PendingSign>,
    ) {
        match meta {
            SubmittedMeta::Xmss { xmss_pk, slot_id, leaf_index, duty, expected, witness_retries, cursor_retries, reply } => {
                let tree_idx = (leaf_index >> XMSS_LAYER_HEIGHT) as u16;
                self.witness.evict_bottom(slot_id, tree_idx);
                if witness_retries > 0 && !reply.is_closed() {
                    rewarm_bottoms.insert((slot_id, tree_idx));
                    deferred.push(PendingSign::Xmss { xmss_pk, duty, expected, witness_retries: witness_retries - 1, cursor_retries, reply });
                } else {
                    let _ = reply.send(Err(ScheduleError::Ta(TaError::InvalidWitness)));
                }
            }
            SubmittedMeta::Vrf { xmss_pk, slot_id, fork_info, slot, witness_retries, reply } => {
                let chunk_idx = slot / VRF_SLOTS_PER_CHUNK;
                self.witness.evict_vrf(slot_id, chunk_idx);
                if witness_retries > 0 && !reply.is_closed() {
                    rewarm_vrfs.insert((slot_id, chunk_idx));
                    deferred.push(PendingSign::Vrf { xmss_pk, fork_info, slot, witness_retries: witness_retries - 1, reply });
                } else {
                    let _ = reply.send(Err(ScheduleError::Ta(TaError::InvalidWitness)));
                }
            }
            SubmittedMeta::Bls { reply } => { let _ = reply.send(Err(ScheduleError::Ta(TaError::InvalidWitness))); }
        }
    }

    async fn derive_and_grind(
        &self,
        mut xmss_items: Vec<PreparedXmss>,
        need_refresh: &mut bool,
        deferred: &mut Vec<PendingSign>,
    ) -> Vec<(PreparedXmss, u32)> {
        xmss_items.retain(|x| !x.reply.is_closed());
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
            if prep.reply.is_closed() { continue; }
            match res {
                TaResult::Ok(base) => ready.push((prep, base)),
                TaResult::Err(TaError::LeafReuseViolation)
                    if matches!(prep.region, LeafRegionId::General | LeafRegionId::BuilderBid) && prep.cursor_retries > 0 =>
                {
                    *need_refresh = true;
                    deferred.push(PendingSign::Xmss {
                        xmss_pk: prep.xmss_pk, duty: prep.duty, expected: prep.expected,
                        witness_retries: prep.witness_retries, cursor_retries: prep.cursor_retries - 1, reply: prep.reply,
                    });
                }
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
}

fn reply_err(item: PendingSign, err: ScheduleError) {
    match item {
        PendingSign::Bls { reply, .. } | PendingSign::Xmss { reply, .. } | PendingSign::Vrf { reply, .. } => {
            let _ = reply.send(Err(err));
        }
    }
}
