//! Shared Invariant I5 `leanXMSS` Witness Verification + Signing Helpers and
//! Admin-Authorized Ceremonial Signing (`SignEip8483Pop`, `SignPreSignedExit`).

use alloc::collections::BTreeMap;
use subtle::ConstantTimeEq;
use tz_signer_wire::{
    AdminResponse, Bytes32, ForkInfo, LeafRegionId, TaError, ValidatorSlotId, VoluntaryExit,
    XmssLayerSig, XmssWitness, C_OFFSET_TA_FALLBACK, MAX_HOST_C_OFFSET, XMSS_SIG_LEN, XMSS_V,
};

use crate::admin::commit_staged;
use crate::crypto::xmss;
use crate::fork::eip8483::{compute_eip8483_pop_digest, eip8483_pop_leaf_index};
use crate::fork::pq_consensus::general_non_pop_leaf;
use crate::fork::ssz_root::{
    compute_domain, compute_fork_version, compute_signing_root, hash_tree_root_voluntary_exit,
    DOMAIN_VOLUNTARY_EXIT,
};
use crate::ledger::storage::SecureStorage;
use crate::ledger::xmss_region::{HotLedger, SlotLedgerRecord};
use crate::vault::VaultState;

/// Strict Invariant I5 pre-commit XMSS witness & randomizer verification (`#197` #2):
/// 1. Check `c_offset` range (`< 2^24 || == u32::MAX`) — ZERO secrets touched.
/// 2. Verify `witness.top_signature` over `witness.bottom_root` vs `pk.merkle_root` — ZERO secrets, 0 strikes.
/// 3. Verify `witness.bottom_path` vs verified `bottom_root` — trips sticky RPMB 3-strike DPA fuse on failure!
/// 4. ONLY AFTER `bottom_path` passes, call `resolve_layer0_randomizer` (blocks DoS & zero-strike DPA!).
///
/// Returns `Ok((randomizer, codeword_digits))` or `Err((error, dpa_strike_recorded))`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_xmss_witness_and_resolve(
    xmss_pk: &Bytes32,
    xmss_seed: &Bytes32,
    leaf_index: u32,
    signing_root: &Bytes32,
    witness: &XmssWitness,
    c_offset: u32,
    rec: &mut SlotLedgerRecord,
) -> Result<([u8; 16], [u8; XMSS_V]), (TaError, bool)> {
    // 1. Range-check c_offset before touching any crypto/secrets.
    if c_offset >= MAX_HOST_C_OFFSET && c_offset != C_OFFSET_TA_FALLBACK {
        return Err((TaError::InvalidWitness, false));
    }
    let (merkle_root, pp) = xmss::split_pubkey(xmss_pk);
    let tree_idx = xmss::layer_index(leaf_index, 1);

    // 2. Verify top_signature against pk.merkle_root FIRST (zero secret access, zero strikes).
    let Some(recovered_top) =
        xmss::layer_root(&pp, 1, tree_idx, &witness.bottom_root, &witness.top_signature)
    else {
        return Err((TaError::InvalidWitness, false));
    };
    if !bool::from(recovered_top.ct_eq(&merkle_root)) {
        return Err((TaError::InvalidWitness, false));
    }

    // 3. Verify bottom_path against authentic bottom_root BEFORE resolving randomizer (3-strike fuse!).
    let pub_leaf = xmss::wots_public_leaf(&pp, xmss_seed, 0, leaf_index);
    let computed_bot = xmss::verify_merkle_path(&pp, 0, leaf_index, pub_leaf, &witness.bottom_path);
    if !bool::from(computed_bot.ct_eq(&witness.bottom_root)) {
        rec.record_witness_failure();
        return Err((TaError::InvalidWitness, true));
    }

    // 4. Resolve and validate randomizer codeword (only reached after valid top_sig + bottom_path).
    // C3: Failed codeword after bottom_path has already touched `xmss_seed` MUST trip a persistent DPA strike!
    match xmss::resolve_layer0_randomizer(&pp, xmss_seed, leaf_index, signing_root, c_offset) {
        Ok(ok) => Ok(ok),
        Err(_) => {
            rec.record_witness_failure();
            Err((TaError::InvalidWitness, true))
        }
    }
}

/// Computes WOTS+C chains, assembles full 2,404B `leanXMSS` signature, and self-verifies before release.
pub(crate) fn sign_and_self_verify_xmss(
    xmss_pk: &Bytes32,
    xmss_seed: &Bytes32,
    leaf_index: u32,
    signing_root: &Bytes32,
    randomizer: [u8; 16],
    digits: &[u8; XMSS_V],
    witness: &XmssWitness,
) -> Result<[u8; XMSS_SIG_LEN], TaError> {
    let (_, pp) = xmss::split_pubkey(xmss_pk);
    let chains = xmss::wots_sign_with_codeword(&pp, xmss_seed, 0, leaf_index, digits);
    let bottom = XmssLayerSig { randomizer, chain_values: chains, path: witness.bottom_path };
    let full = xmss::encode_full_signature(leaf_index, &bottom, &witness.top_signature);
    if !xmss::verify_signature(xmss_pk, signing_root, &full) {
        return Err(TaError::InvalidSignature);
    }
    Ok(full)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_sign_eip8483_pop<S: SecureStorage>(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    r0_counts: &mut BTreeMap<(ValidatorSlotId, u32), u8>,
    storage: &mut S,
    staged_vault: VaultState,
    mut staged_ledger: HotLedger,
    slot_id: ValidatorSlotId,
    witness: &XmssWitness,
    c_offset: u32,
) -> Result<AdminResponse, TaError> {
    let idx = usize::from(slot_id.0);
    let slot = staged_vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let rec = staged_ledger.records.get_mut(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone { return Err(TaError::ValidatorDisabled); }
    if rec.pq_recovery_locked { return Err(TaError::PolicyViolation); }
    if rec.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
    let xmss_pk = slot.xmss_pk.ok_or(TaError::ValidatorPendingRoot)?;
    let xmss_seed = slot.xmss_seed.as_ref().ok_or(TaError::InvalidScheme)?;

    let pop_digest = compute_eip8483_pop_digest(
        &staged_vault.genesis_validators_root,
        staged_vault.chain_id,
        slot.bls_pk.as_ref(),
        &xmss_pk,
    );
    let leaf_index = eip8483_pop_leaf_index(&staged_vault.region_bounds);
    if rec.region_2_gen_next > leaf_index {
        return Err(TaError::LeafReuseViolation);
    }

    let (bot_rand, digits) = match verify_xmss_witness_and_resolve(
        &xmss_pk, xmss_seed, leaf_index, &pop_digest, witness, c_offset, rec,
    ) {
        Ok(ok) => ok,
        Err((e, strike)) => {
            if strike {
                // M13: Commit BOTH DPA strike AND consumed admin_nonce/admin_xmss_last_leaves
                // so a single bad admin envelope cannot be replayed 3x!
                commit_staged(&staged_vault, &staged_ledger, storage, false, true)?;
                *vault = staged_vault;
                *ledger = staged_ledger;
            }
            return Err(e);
        }
    };

    rec.claim_xmss_leaf(LeafRegionId::General, leaf_index, &staged_vault.region_bounds)
        .map_err(|_| TaError::LeafReuseViolation)?;
    commit_staged(&staged_vault, &staged_ledger, storage, false, true)?;
    *vault = staged_vault;
    *ledger = staged_ledger;
    r0_counts.remove(&(slot_id, leaf_index));

    let slot_ref = vault.slot(slot_id).unwrap();
    let full_xmss = sign_and_self_verify_xmss(
        &xmss_pk, slot_ref.xmss_seed.as_ref().unwrap(), leaf_index, &pop_digest, bot_rand, &digits, witness,
    )?;
    let bls_signature = match &slot_ref.bls_sk {
        Some(sk) => Some(sk.sign(&pop_digest).map_err(|_| TaError::CryptoError)?.to_vec()),
        None => None,
    };
    Ok(AdminResponse::Eip8483PopSigned {
        slot_id,
        pop_digest,
        bls_signature,
        xmss_leaf_index: leaf_index,
        xmss_signature: full_xmss.to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_sign_presigned_exit<S: SecureStorage>(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    r0_counts: &mut BTreeMap<(ValidatorSlotId, u32), u8>,
    storage: &mut S,
    staged_vault: VaultState,
    mut staged_ledger: HotLedger,
    slot_id: ValidatorSlotId,
    fork_info: &ForkInfo,
    voluntary_exit: &VoluntaryExit,
    xmss_witness: Option<&(XmssWitness, u32)>,
) -> Result<AdminResponse, TaError> {
    if !bool::from(fork_info.genesis_validators_root.ct_eq(&staged_vault.genesis_validators_root)) {
        return Err(TaError::PolicyViolation);
    }
    let idx = usize::from(slot_id.0);
    let slot = staged_vault.slot(slot_id).ok_or(TaError::UnknownValidator)?;
    let rec = staged_ledger.records.get_mut(idx).ok_or(TaError::UnknownValidator)?;
    if rec.tombstone { return Err(TaError::ValidatorDisabled); }

    let ctx = staged_vault.signing_context();
    let fv = ctx.capella_fork_version.unwrap_or_else(|| compute_fork_version(&fork_info.fork, voluntary_exit.epoch));
    let domain = compute_domain(DOMAIN_VOLUNTARY_EXIT, fv, fork_info.genesis_validators_root);
    let signing_root = compute_signing_root(
        hash_tree_root_voluntary_exit(voluntary_exit).map_err(|_| TaError::InvalidFrame)?,
        domain,
    );

    let mut xmss_plan = None;
    let mut dirty_swm = false;
    if let Some((witness, c_offset)) = xmss_witness {
        if rec.pq_recovery_locked { return Err(TaError::PolicyViolation); }
        if rec.is_dpa_locked() { return Err(TaError::ValidatorLockedDpa); }
        let xmss_pk = slot.xmss_pk.ok_or(TaError::ValidatorPendingRoot)?;
        let xmss_seed = slot.xmss_seed.as_ref().ok_or(TaError::InvalidScheme)?;
        let leaf_index = general_non_pop_leaf(staged_vault.region_bounds[2], rec.region_2_gen_next)?;
        let (bot_rand, digits) = match verify_xmss_witness_and_resolve(
            &xmss_pk, xmss_seed, leaf_index, &signing_root, witness, *c_offset, rec,
        ) {
            Ok(ok) => ok,
            Err((e, strike)) => {
                if strike {
                    // M13: Persist BOTH DPA strike AND consumed admin_nonce/admin_xmss_last_leaves.
                    commit_staged(&staged_vault, &staged_ledger, storage, false, true)?;
                    *vault = staged_vault;
                    *ledger = staged_ledger;
                }
                return Err(e);
            }
        };
        rec.claim_xmss_leaf(LeafRegionId::General, leaf_index, &staged_vault.region_bounds)
            .map_err(|_| TaError::LeafReuseViolation)?;
        dirty_swm = true;
        xmss_plan = Some((xmss_pk, leaf_index, bot_rand, digits, witness.clone()));
    }

    commit_staged(&staged_vault, &staged_ledger, storage, false, dirty_swm)?;
    *vault = staged_vault;
    if dirty_swm { *ledger = staged_ledger; }
    if let Some((_, leaf_index, _, _, _)) = &xmss_plan {
        r0_counts.remove(&(slot_id, *leaf_index));
    }

    let slot_ref = vault.slot(slot_id).unwrap();
    let bls_signature = match &slot_ref.bls_sk {
        Some(sk) => Some(sk.sign(&signing_root).map_err(|_| TaError::CryptoError)?.to_vec()),
        None => None,
    };
    let xmss_signature = match xmss_plan {
        Some((xmss_pk, leaf_index, bot_rand, digits, witness)) => {
            let full = sign_and_self_verify_xmss(
                &xmss_pk, slot_ref.xmss_seed.as_ref().unwrap(), leaf_index, &signing_root, bot_rand, &digits, &witness,
            )?;
            Some((leaf_index, full.to_vec()))
        }
        None => None,
    };
    Ok(AdminResponse::PreSignedExit { slot_id, signing_root, bls_signature, xmss_signature })
}
