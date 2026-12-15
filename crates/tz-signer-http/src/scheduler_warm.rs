//! Deduplicated, cancellable, integrity-verified witness pre-warming & self-healing coordinator.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::Mutex as AsyncMutex;
use tz_signer_wire::{TaError, ValidatorSlotId};

use crate::pq_witness::WitnessError;
use crate::scheduler::{GroupCommitScheduler, ScheduleError};
use crate::transport::{TeeError, TeeTransport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WarmTarget {
    Top(ValidatorSlotId),
    Bottom(ValidatorSlotId, u16),
    Vrf(ValidatorSlotId, u64),
}

#[derive(Default)]
pub(crate) struct WarmCoordinator {
    locks: Mutex<HashMap<WarmTarget, Weak<AsyncMutex<()>>>>,
}

impl WarmCoordinator {
    fn lock_for(&self, target: WarmTarget) -> Arc<AsyncMutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 256 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(existing) = map.get(&target).and_then(Weak::upgrade) {
            return existing;
        }
        let arc = Arc::new(AsyncMutex::new(()));
        map.insert(target, Arc::downgrade(&arc));
        arc
    }
}

pub(crate) struct GatedChunkTransport {
    pub transport: Arc<dyn TeeTransport>,
    pub gate: Arc<AsyncMutex<()>>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl TeeTransport for GatedChunkTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        if self.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(TeeError("pre-warm cancelled".into()));
        }
        let _g = self.gate.blocking_lock();
        let out = self.transport.invoke(cmd_id, input_frame);
        drop(_g);
        std::thread::yield_now();
        out
    }
}

fn check_cancelled(cancel: &Option<Arc<AtomicBool>>) -> Result<(), ScheduleError> {
    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(ScheduleError::Witness(WitnessError::Cancelled));
    }
    Ok(())
}

/// Deduplicated, cancellable chunked pre-warmer that verifies disk file integrity & TA root
/// bindings (NEVER `.exists()` alone) and automatically repairs corrupted/stale witness files.
pub(crate) async fn warm_validator_trees_impl(
    sched: &GroupCommitScheduler,
    slot_id: ValidatorSlotId,
    bottom_trees: &[u16],
    vrf_chunks: &[u64],
    cancel: Option<Arc<AtomicBool>>,
) -> Result<(), ScheduleError> {
    check_cancelled(&cancel)?;
    let (status, pks) = sched.refresh_metadata().await?;
    let info = pks
        .into_iter()
        .find(|v| v.slot_id == slot_id)
        .ok_or(ScheduleError::Ta(TaError::UnknownValidator))?;
    let gvr = status.genesis_validators_root;

    if let Some(pp) = info.xmss_public_param {
        let mut xmss_pk = ensure_valid_top_tree(sched, slot_id, gvr, pp, info.xmss_pk, info.xmss_root_finalized, &cancel).await?;

        let mut seen_bots = HashSet::new();
        for &ti in bottom_trees {
            if !seen_bots.insert(ti) { continue; }
            check_cancelled(&cancel)?;
            let lock = sched.warm_coordinator().lock_for(WarmTarget::Bottom(slot_id, ti));
            let _guard = lock.lock().await;
            check_cancelled(&cancel)?;

            if sched.witness_cache().verify_bottom_on_disk(slot_id, ti, &gvr, &xmss_pk).is_ok() {
                continue;
            }
            let res = run_warm_bottom(sched, slot_id, ti, gvr, xmss_pk, cancel.clone()).await;
            match res {
                Ok(()) => {}
                Err(ScheduleError::Witness(WitnessError::CorruptFile(_))) => {
                    // Top tree may have been corrupted on disk; repair top tree once and retry bottom.
                    sched.witness_cache().evict_top(slot_id);
                    xmss_pk = ensure_valid_top_tree(sched, slot_id, gvr, pp, Some(xmss_pk), false, &cancel).await?;
                    run_warm_bottom(sched, slot_id, ti, gvr, xmss_pk, cancel.clone()).await?;
                }
                Err(e) => return Err(e),
            }
        }
    } else if !bottom_trees.is_empty() {
        return Err(ScheduleError::Ta(TaError::InvalidScheme));
    }

    let mut seen_vrfs = HashSet::new();
    for &ci in vrf_chunks {
        if !seen_vrfs.insert(ci) { continue; }
        check_cancelled(&cancel)?;
        let lock = sched.warm_coordinator().lock_for(WarmTarget::Vrf(slot_id, ci));
        let _guard = lock.lock().await;
        check_cancelled(&cancel)?;

        let sealed_root = info.vrf_roots.iter().flatten().find(|(c, _)| *c == ci).map(|(_, r)| *r);
        if let Some(root) = sealed_root {
            if sched.witness_cache().verify_vrf_on_disk(slot_id, ci, &gvr, &root).is_ok() {
                continue;
            }
        }
        let gated = sched.make_gated_transport(cancel.clone());
        let witness = Arc::clone(sched.witness_cache());
        let cancel_bg = cancel.clone();
        tokio::task::spawn_blocking(move || {
            witness
                .warm_vrf_chunk(&gated, slot_id, ci, &gvr, cancel_bg.as_deref())
                .map(|_| ())
                .map_err(ScheduleError::Witness)
        })
        .await
        .map_err(|_| ScheduleError::ChannelClosed)??;
    }

    sched.try_refresh_metadata().await;
    Ok(())
}

async fn ensure_valid_top_tree(
    sched: &GroupCommitScheduler,
    slot_id: ValidatorSlotId,
    gvr: [u8; 32],
    pp: [u8; 16],
    existing_pk: Option<[u8; 32]>,
    root_finalized: bool,
    cancel: &Option<Arc<AtomicBool>>,
) -> Result<[u8; 32], ScheduleError> {
    check_cancelled(cancel)?;
    let lock = sched.warm_coordinator().lock_for(WarmTarget::Top(slot_id));
    let _guard = lock.lock().await;
    check_cancelled(cancel)?;

    if root_finalized {
        if let Some(pk) = existing_pk {
            if sched.witness_cache().verify_top_on_disk(slot_id, &gvr, &pk).is_ok() {
                return Ok(pk);
            }
        }
    }
    let gated = sched.make_gated_transport(cancel.clone());
    let witness = Arc::clone(sched.witness_cache());
    let cancel_bg = cancel.clone();
    tokio::task::spawn_blocking(move || {
        witness
            .warm_top_tree(&gated, slot_id, &gvr, &pp, cancel_bg.as_deref())
            .map_err(ScheduleError::Witness)
    })
    .await
    .map_err(|_| ScheduleError::ChannelClosed)?
}

async fn run_warm_bottom(
    sched: &GroupCommitScheduler,
    slot_id: ValidatorSlotId,
    tree_idx: u16,
    gvr: [u8; 32],
    xmss_pk: [u8; 32],
    cancel: Option<Arc<AtomicBool>>,
) -> Result<(), ScheduleError> {
    let gated = sched.make_gated_transport(cancel.clone());
    let witness = Arc::clone(sched.witness_cache());
    tokio::task::spawn_blocking(move || {
        witness
            .warm_bottom_tree(&gated, slot_id, tree_idx, &gvr, &xmss_pk, cancel.as_deref())
            .map(|_| ())
            .map_err(ScheduleError::Witness)
    })
    .await
    .map_err(|_| ScheduleError::ChannelClosed)?
}
