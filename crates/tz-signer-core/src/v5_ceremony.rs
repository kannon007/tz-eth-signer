//! V5 streaming `2^32`-leaf production ceremony progression (`CMD_FINALIZE_TREE_V25`, `CMD_FINALIZE_BATCH_V25`).

use tz_signer_wire::pq_v25::{
    FinalizeBatchRequestV25, FinalizeBatchResponseV25, FinalizeTreeRequestV25,
    FinalizeTreeResponseV25, LeanXmssV25PublicKey, V25_MAX_FINALIZE_BATCH,
};
use tz_signer_wire::TaError;

use crate::ledger::storage::SecureStorage;
use crate::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS, V25_SUBCHUNKS_PER_CHUNK};
use crate::v5_store::V5CleanSlateStore;

fn ceremony_pk(store: &V5CleanSlateStore, c: &V25ProductionCeremony) -> Option<LeanXmssV25PublicKey> {
    if c.promoted {
        store
            .sdir
            .as_ref()
            .and_then(|sd| sd.entry(c.slot_u8()))
            .and_then(|e| e.xmss_pk)
            .map(LeanXmssV25PublicKey::from_bytes)
    } else {
        c.public_key()
    }
}

pub fn execute_finalize_tree_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    req: &FinalizeTreeRequestV25,
) -> Result<FinalizeTreeResponseV25, TaError> {
    store.require_operational()?;
    let ceremony = store.ceremony.as_ref().ok_or(TaError::NotInitialized)?;
    if ceremony.slot_id != req.slot_id {
        return Err(TaError::PolicyViolation);
    }
    if ceremony.final_root.is_some() && req.finalize {
        let xmss_pk = ceremony_pk(store, ceremony).ok_or(TaError::PolicyViolation)?;
        return Ok(FinalizeTreeResponseV25::TopFinalized { xmss_pk });
    }
    let mut staged = ceremony.clone();
    if let Some(subchunk) = req.subchunk_index {
        staged.apply_subchunk(req.chunk_index, subchunk)?;
    } else {
        staged.apply_chunk(req.chunk_index)?;
    }
    if req.finalize && staged.final_root.is_none() {
        return Err(TaError::PolicyViolation);
    }
    let resp = if let Some(xmss_pk) = staged.public_key() {
        FinalizeTreeResponseV25::TopFinalized { xmss_pk }
    } else {
        FinalizeTreeResponseV25::ChunkCommitted {
            next_chunk: staged.next_chunk,
            next_subchunk: staged.next_subchunk,
            finalized: false,
            xmss_pk: None,
        }
    };
    store.save_ceremony(storage, staged)?;
    Ok(resp)
}

pub fn execute_finalize_batch_v5<S: SecureStorage>(
    store: &mut V5CleanSlateStore,
    storage: &mut S,
    req: &FinalizeBatchRequestV25,
) -> Result<FinalizeBatchResponseV25, TaError> {
    store.require_operational()?;
    if req.count == 0 || req.count > V25_MAX_FINALIZE_BATCH {
        return Err(TaError::PolicyViolation);
    }
    let ceremony = store.ceremony.as_ref().ok_or(TaError::NotInitialized)?;
    if ceremony.slot_id != req.slot_id {
        return Err(TaError::PolicyViolation);
    }
    if ceremony.final_root.is_some()
        || req.chunk_index != ceremony.next_chunk
        || req.chunk_index >= V25_PRODUCTION_CHUNKS
        || req.start_subchunk != ceremony.next_subchunk
        || req.start_subchunk >= V25_SUBCHUNKS_PER_CHUNK
    {
        return Err(TaError::CursorMismatch);
    }
    let mut staged = ceremony.clone();
    let mut applied = 0u16;
    let mut partial_err: Option<TaError> = None;
    for _ in 0..req.count {
        if staged.final_root.is_some() {
            break;
        }
        let cur_chunk = staged.next_chunk;
        let cur_sub = staged.next_subchunk;
        match staged.apply_subchunk(cur_chunk, cur_sub) {
            Ok(_) => applied += 1,
            Err(e) => {
                partial_err = Some(e);
                break;
            }
        }
    }
    let mut committed = 0u16;
    if applied > 0 {
        match store.save_ceremony(storage, staged) {
            Ok(()) => committed = applied,
            Err(e) => partial_err = Some(e),
        }
    }
    let cur = store.ceremony.as_ref().ok_or(TaError::StorageError)?;
    Ok(FinalizeBatchResponseV25 {
        committed,
        next_chunk: cur.next_chunk,
        next_subchunk: cur.next_subchunk,
        finalized: cur.final_root.is_some(),
        xmss_pk: ceremony_pk(store, cur),
        error: partial_err,
    })
}
