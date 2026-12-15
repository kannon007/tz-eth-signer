//! Stateless Public Leaf Export (`CMD_EXPORT_PUBLIC_LEAVES`) and Authenticated 64-Chunk
//! Tree Finalization (`CMD_FINALIZE_TREE`: Top seal, replay-safe Bottom `top_sig`, 2-slot VRF seal).

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    Bytes32, ExportLeavesRequest, ExportLeavesResponse, FinalizeTreeKind, FinalizeTreeRequest,
    FinalizeTreeResponse, LeafExportKind, TaError, XmssLayerSig, MAX_EXPORT_LEAVES,
    VRF_SLOTS_PER_CHUNK, XMSS_CHUNKS_PER_TREE, XMSS_LAYER_HEIGHT, XMSS_LEAVES_PER_CHUNK,
};

use crate::crypto::{vrf, xmss};
use crate::ledger::storage::{SecureStorage, StorageSlot};
use crate::ledger::xmss_region::HotLedger;
use crate::vault::{vrf_chunk_intersects_lease, VaultState};

fn record_dpa_strike_and_commit<S: SecureStorage>(
    l: &mut HotLedger,
    idx: usize,
    storage: &mut S,
) -> Result<(), TaError> {
    let mut staged_l = l.clone();
    staged_l.records[idx].record_witness_failure();
    storage
        .commit_slot(StorageSlot::SlashingWatermarks, &staged_l.encode())
        .map_err(|_| TaError::StorageError)?;
    *l = staged_l;
    Ok(())
}

fn verify_64_macs<const N: usize>(
    seed: &Bytes32,
    gvr: &Bytes32,
    slot_id: u16,
    kind_tag: u8,
    tree_idx: u64,
    roots: &[[u8; N]; XMSS_CHUNKS_PER_TREE],
    macs: &[Bytes32; XMSS_CHUNKS_PER_TREE],
) -> Result<(), TaError> {
    for c in 0..XMSS_CHUNKS_PER_TREE {
        if !xmss::verify_chunk_mac(seed, gvr, slot_id, kind_tag, tree_idx, c as u32, &roots[c], &macs[c]) {
            return Err(TaError::InvalidWitness);
        }
    }
    Ok(())
}

pub(crate) fn execute_export_public_leaves(
    v: &VaultState,
    l: &HotLedger,
    req: &ExportLeavesRequest,
) -> Result<ExportLeavesResponse, TaError> {
    if req.count == 0 || req.count > MAX_EXPORT_LEAVES {
        return Err(TaError::BatchLimitExceeded);
    }
    if req.start.checked_add(req.count).is_none_or(|end| end > (1u32 << XMSS_LAYER_HEIGHT)) {
        return Err(TaError::InvalidFrame);
    }
    let idx = usize::from(req.slot_id.0);
    let slot = v.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
    let rec = l.records.get(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone { return Err(TaError::ValidatorDisabled); }
    if rec.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
    let aligned = req.count == XMSS_LEAVES_PER_CHUNK && (req.start % XMSS_LEAVES_PER_CHUNK) == 0;
    let chunk_idx = req.start / XMSS_LEAVES_PER_CHUNK;

    match req.kind {
        LeafExportKind::Top | LeafExportKind::Bottom { .. } => {
            let seed = slot.xmss_seed.as_ref().ok_or(TaError::InvalidScheme)?;
            let pp = slot.xmss_public_param.ok_or(TaError::InvalidScheme)?;
            let s_seed = xmss::scheme_seed(seed);
            let (layer, base_leaf, kind_tag, tree_idx_u64) = match req.kind {
                LeafExportKind::Top => (1usize, 0u32, xmss::CHUNK_KIND_TOP, 0u64),
                LeafExportKind::Bottom { tree_idx } => {
                    (0usize, u32::from(tree_idx) << XMSS_LAYER_HEIGHT, xmss::CHUNK_KIND_BOTTOM, u64::from(tree_idx))
                }
                LeafExportKind::Vrf { .. } => unreachable!(),
            };
            let first = base_leaf + req.start;
            let mut leaves_bytes = Vec::with_capacity((req.count as usize) * 16);
            let mut next_leaf = |i: usize| {
                let leaf = xmss::wots_public_leaf_from_scheme_seed(&pp, &s_seed, layer, first + i as u32);
                leaves_bytes.extend_from_slice(&leaf);
                leaf
            };
            let (chunk_root, chunk_mac) = if aligned {
                let root = xmss::fold_xmss_subtree(&pp, layer, 0, 10, first, next_leaf);
                let mac = xmss::compute_chunk_mac(seed, &v.genesis_validators_root, req.slot_id.0, kind_tag, tree_idx_u64, chunk_idx, &root);
                (Some(root.to_vec()), Some(mac))
            } else {
                for i in 0..req.count as usize { next_leaf(i); }
                (None, None)
            };
            Ok(ExportLeavesResponse {
                slot_id: req.slot_id, kind: req.kind, start: req.start, count: req.count,
                leaf_size: 16, leaves_bytes, chunk_root, chunk_mac,
            })
        }
        LeafExportKind::Vrf { chunk_idx: vrf_chunk } => {
            // C3: Bound VRF public leaf export strictly to active EpochLease before touching `vrf_seed`.
            let spe = v.policy.preset.slots_per_epoch();
            vrf_chunk_intersects_lease(vrf_chunk, &v.epoch_lease, spe)?;
            let vrf_seed = slot.vrf_seed.as_ref().ok_or(TaError::InvalidScheme)?;
            let first = vrf_chunk.checked_mul(VRF_SLOTS_PER_CHUNK).ok_or(TaError::InvalidFrame)? + u64::from(req.start);
            let mut leaves_bytes = Vec::with_capacity((req.count as usize) * 32);
            let mut next_leaf = |i: usize| {
                let leaf = vrf::vrf_public_leaf(vrf_seed, &v.genesis_validators_root, first + i as u64);
                leaves_bytes.extend_from_slice(&leaf);
                leaf
            };
            let (chunk_root, chunk_mac) = if aligned {
                let root = vrf::fold_vrf_subtree(0, 10, first, next_leaf);
                let mac = xmss::compute_chunk_mac(vrf_seed, &v.genesis_validators_root, req.slot_id.0, xmss::CHUNK_KIND_VRF, vrf_chunk, chunk_idx, &root);
                (Some(root.to_vec()), Some(mac))
            } else {
                for i in 0..req.count as usize { next_leaf(i); }
                (None, None)
            };
            Ok(ExportLeavesResponse {
                slot_id: req.slot_id, kind: req.kind, start: req.start, count: req.count,
                leaf_size: 32, leaves_bytes, chunk_root, chunk_mac,
            })
        }
    }
}

pub(crate) fn execute_finalize_tree<S: SecureStorage>(
    v: &mut VaultState,
    l: &mut HotLedger,
    storage: &mut S,
    req: &FinalizeTreeRequest,
) -> Result<FinalizeTreeResponse, TaError> {
    let idx = usize::from(req.slot_id.0);
    let rec = l.records.get(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone { return Err(TaError::ValidatorDisabled); }
    if rec.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
    let gvr = v.genesis_validators_root;

    match &req.kind {
        FinalizeTreeKind::Top { chunk_roots, chunk_macs } => {
            let slot = v.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
            if let Some(existing_pk) = slot.xmss_pk {
                return Ok(FinalizeTreeResponse::TopFinalized { xmss_pk: existing_pk });
            }
            let seed = slot.xmss_seed.as_ref().ok_or(TaError::InvalidScheme)?;
            let pp = slot.xmss_public_param.ok_or(TaError::InvalidScheme)?;
            if verify_64_macs(seed, &gvr, req.slot_id.0, xmss::CHUNK_KIND_TOP, 0, &chunk_roots.0, &chunk_macs.0).is_err() {
                record_dpa_strike_and_commit(l, idx, storage)?;
                return Err(TaError::InvalidWitness);
            }
            let top_root = xmss::fold_xmss_subtree(&pp, 1, 10, 6, 0, |c| chunk_roots.0[c]);
            let xmss_pk = xmss::encode_pubkey(&top_root, &pp);
            let mut staged = v.clone();
            // C1: Never seal duplicate xmss_pk into two slots!
            if staged.xmss_index.contains_key(&xmss_pk) {
                return Err(TaError::PolicyViolation);
            }
            staged.slots[idx].xmss_pk = Some(xmss_pk);
            staged.xmss_index.insert(xmss_pk, req.slot_id);
            storage.commit_slot(StorageSlot::SlashingDir, &staged.encode_sdir()?).map_err(|_| TaError::StorageError)?;
            storage.commit_slot(StorageSlot::Vault, staged.encode_vault()?.as_slice()).map_err(|_| TaError::StorageError)?;
            *v = staged;
            Ok(FinalizeTreeResponse::TopFinalized { xmss_pk })
        }
        FinalizeTreeKind::Bottom { tree_idx, chunk_roots, chunk_macs, top_path } => {
            let slot = v.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
            let xmss_pk = slot.xmss_pk.ok_or(TaError::ValidatorPendingRoot)?;
            let seed = slot.xmss_seed.as_ref().ok_or(TaError::InvalidScheme)?;
            let (merkle_root, pp) = xmss::split_pubkey(&xmss_pk);
            if verify_64_macs(seed, &gvr, req.slot_id.0, xmss::CHUNK_KIND_BOTTOM, u64::from(*tree_idx), &chunk_roots.0, &chunk_macs.0).is_err() {
                record_dpa_strike_and_commit(l, idx, storage)?;
                return Err(TaError::InvalidWitness);
            }
            let top_leaf = xmss::wots_public_leaf(&pp, seed, 1, u32::from(*tree_idx));
            if !bool::from(xmss::verify_merkle_path(&pp, 1, u32::from(*tree_idx), top_leaf, top_path).ct_eq(&merkle_root)) {
                record_dpa_strike_and_commit(l, idx, storage)?;
                return Err(TaError::InvalidWitness);
            }
            let bottom_root = xmss::fold_xmss_subtree(&pp, 0, 10, 6, u32::from(*tree_idx) << 6, |c| chunk_roots.0[c]);
            let (randomizer, chain_values) =
                xmss::wots_sign_layer1_deterministic(&pp, seed, *tree_idx, &bottom_root)
                    .map_err(|_| TaError::CryptoError)?;
            let top_signature = XmssLayerSig { randomizer, chain_values, path: *top_path };
            if xmss::layer_root(&pp, 1, u32::from(*tree_idx), &bottom_root, &top_signature) != Some(merkle_root) {
                return Err(TaError::InvalidSignature);
            }
            Ok(FinalizeTreeResponse::BottomSigned { tree_idx: *tree_idx, bottom_root, top_signature })
        }
        FinalizeTreeKind::Vrf { chunk_idx, chunk_roots, chunk_macs } => {
            let slot = v.slot(req.slot_id).ok_or(TaError::UnknownValidator)?;
            let vrf_seed = slot.vrf_seed.as_ref().ok_or(TaError::InvalidScheme)?;
            let spe = v.policy.preset.slots_per_epoch();
            let lease = v.epoch_lease;
            // Reject out-of-lease chunks BEFORE touching `vrf_seed` (0 secrets, 0 strikes).
            vrf_chunk_intersects_lease(*chunk_idx, &lease, spe)?;
            if verify_64_macs(vrf_seed, &gvr, req.slot_id.0, xmss::CHUNK_KIND_VRF, *chunk_idx, &chunk_roots.0, &chunk_macs.0).is_err() {
                record_dpa_strike_and_commit(l, idx, storage)?;
                return Err(TaError::InvalidWitness);
            }
            let vrf_root = vrf::fold_vrf_subtree(10, 6, *chunk_idx << 6, |c| chunk_roots.0[c]);
            let vrf_high_slot = (!l.records[idx].vrf.is_empty()).then_some(l.records[idx].vrf.high_slot);
            let mut staged = v.clone();
            if staged.slots[idx].try_seal_vrf_root(*chunk_idx, vrf_root, &lease, spe, vrf_high_slot)? {
                storage.commit_slot(StorageSlot::SlashingDir, &staged.encode_sdir()?).map_err(|_| TaError::StorageError)?;
                storage.commit_slot(StorageSlot::Vault, staged.encode_vault()?.as_slice()).map_err(|_| TaError::StorageError)?;
                *v = staged;
            }
            Ok(FinalizeTreeResponse::VrfFinalized { chunk_idx: *chunk_idx, vrf_root })
        }
    }
}
