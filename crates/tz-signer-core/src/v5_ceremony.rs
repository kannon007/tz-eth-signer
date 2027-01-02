//! V5 streaming `2^32`-leaf production ceremony progression (`CMD_FINALIZE_TREE_V25`,
//! `CMD_FINALIZE_BATCH_V25`) and strictly read-only public level-10 subtree root export
//! (`CMD_EXPORT_LEVEL10_ROOTS_V25`).

use alloc::vec::Vec;
use tz_signer_wire::pq_v25::{
    ExportLevel10RootsRequestV25, ExportLevel10RootsResponseV25, FinalizeBatchRequestV25,
    FinalizeBatchResponseV25, FinalizeTreeRequestV25, FinalizeTreeResponseV25,
    V25_MAX_FINALIZE_BATCH,
};
use tz_signer_wire::TaError;

use crate::ledger::storage::SecureStorage;
use crate::v25_state::{V25ProductionCeremony, V25_PRODUCTION_CHUNKS, V25_SUBCHUNKS_PER_CHUNK};
use crate::v5_store::V5CleanSlateStore;

fn ceremony_public_param(store: &V5CleanSlateStore, c: &V25ProductionCeremony) -> Result<[u8; 20], TaError> {
    if c.promoted {
        let pk = store.ceremony_pk(c).ok_or(TaError::PolicyViolation)?;
        pk.try_public_param().map_err(|_| TaError::CryptoError)
    } else {
        Ok(c.public_param())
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
        let xmss_pk = store.ceremony_pk(ceremony).ok_or(TaError::PolicyViolation)?;
        let public_param = xmss_pk.try_public_param().map_err(|_| TaError::CryptoError)?;
        return Ok(FinalizeTreeResponseV25::TopFinalized {
            xmss_pk,
            public_param,
            level10_root: None,
            vrf_level10_root: None,
        });
    }
    let mut staged = ceremony.clone();
    let public_param = staged.public_param();
    let (level10_root, vrf_level10_root) = if let Some(subchunk) = req.subchunk_index {
        let step = staged.apply_subchunk(req.chunk_index, subchunk)?;
        (step.xmss_level10, step.vrf_level10)
    } else {
        staged.apply_chunk(req.chunk_index)?;
        (None, None)
    };
    if req.finalize && staged.final_root.is_none() {
        return Err(TaError::PolicyViolation);
    }
    let resp = if let Some(xmss_pk) = staged.public_key() {
        FinalizeTreeResponseV25::TopFinalized {
            xmss_pk,
            public_param,
            level10_root,
            vrf_level10_root,
        }
    } else {
        FinalizeTreeResponseV25::ChunkCommitted {
            next_chunk: staged.next_chunk,
            next_subchunk: staged.next_subchunk,
            finalized: false,
            xmss_pk: None,
            public_param,
            level10_root,
            vrf_level10_root,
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
    let public_param = staged.public_param();
    let mut applied = 0u16;
    let mut level10_roots = Vec::new();
    let mut vrf_level10_roots = Vec::new();
    let mut partial_err: Option<TaError> = None;
    for _ in 0..req.count {
        if staged.final_root.is_some() {
            break;
        }
        let cur_chunk = staged.next_chunk;
        let cur_sub = staged.next_subchunk;
        match staged.apply_subchunk(cur_chunk, cur_sub) {
            Ok(step) => {
                applied += 1;
                if let Some(pair) = step.xmss_level10 {
                    level10_roots.push(pair);
                }
                if let Some(pair) = step.vrf_level10 {
                    vrf_level10_roots.push(pair);
                }
            }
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
            Err(e) => {
                level10_roots.clear();
                vrf_level10_roots.clear();
                partial_err = Some(e);
            }
        }
    }
    let cur = store.ceremony.as_ref().ok_or(TaError::StorageError)?;
    let resp_pp = ceremony_public_param(store, cur).unwrap_or(public_param);
    Ok(FinalizeBatchResponseV25 {
        committed,
        next_chunk: cur.next_chunk,
        next_subchunk: cur.next_subchunk,
        finalized: cur.final_root.is_some(),
        xmss_pk: store.ceremony_pk(cur),
        public_param: resp_pp,
        level10_roots,
        vrf_level10_roots,
        error: partial_err,
    })
}

pub(crate) fn resolve_b32_export_seed(
    store: &V5CleanSlateStore,
    slot_id: u8,
    for_vrf: bool,
) -> Result<[u8; 32], TaError> {
    let (vault, sdir, _, _) = store.operational_refs()?;
    if let Some(vslot) = vault.slot(slot_id) {
        if vslot.log_lifetime != 32
            || (for_vrf && vslot.role != tz_signer_wire::pq_v25::Erc8517Role::Validator)
        {
            return Err(TaError::PolicyViolation);
        }
        if sdir.entry(slot_id).is_some_and(|e| e.tombstoned) {
            return Err(TaError::ValidatorDisabled);
        }
        return if for_vrf { vslot.vrf_seed } else { vslot.xmss_seed }
            .ok_or(TaError::InvalidScheme);
    }
    let Some(cer) = store.ceremony.as_ref() else {
        return Err(TaError::UnknownValidator);
    };
    if cer.slot_u8() != slot_id || cer.promoted {
        return Err(TaError::UnknownValidator);
    }
    if for_vrf {
        if cer.role != tz_signer_wire::pq_v25::Erc8517Role::Validator {
            return Err(TaError::PolicyViolation);
        }
        Ok(cer.vrf.as_ref().ok_or(TaError::InvalidScheme)?.vrf_seed)
    } else {
        Ok(cer.seed)
    }
}

/// Strictly read-only export of `1..=16` public height-10 (`2^10`-leaf) subtree roots
/// for an active `b = 32` ceremony or promoted `b = 32` validator slot.
/// Zero RPMB writes; emits zero secret material.
pub fn execute_export_level10_roots_v5(
    store: &V5CleanSlateStore,
    req: &ExportLevel10RootsRequestV25,
) -> Result<ExportLevel10RootsResponseV25, TaError> {
    store.require_operational()?;
    req.validate_shape()?;
    let seed = resolve_b32_export_seed(store, req.slot_id, false)?;

    let public_param = lean_xmss_v25::production_public_param(&seed);
    let mut roots = Vec::with_capacity(usize::from(req.count));
    for i in 0..u32::from(req.count) {
        let subtree_idx = req.start_subtree.checked_add(i).ok_or(TaError::PolicyViolation)?;
        roots.push(lean_xmss_v25::production_level10_root(&seed, subtree_idx).ok_or(TaError::CryptoError)?);
    }
    Ok(ExportLevel10RootsResponseV25 {
        slot_id: req.slot_id,
        public_param,
        start_subtree: req.start_subtree,
        roots,
    })
}
