//! In-TA Key Generation and Quantum-Safe Encrypted Key Import Helpers.
//! Security (#197 #1): Imported keys NEVER trust unverified `xmss_pk` / `vrf_root` (must be sealed
//! via `CMD_FINALIZE_TREE` 64-chunk MACs) and NEVER un-tombstone a previously disabled live key.

use subtle::ConstantTimeEq;
use tz_signer_wire::{
    KeyImportSecret, TaError, ValidatorPubkeyInfo, ValidatorSlotId, MAX_VALIDATOR_SLOTS,
    SCHEME_BLS, SCHEME_DUAL_BLS_XMSS, SCHEME_LEAN_XMSS,
};
use zeroize::Zeroizing;

use crate::crypto::bls::BlsSecretKey;
use crate::crypto::xmss;
use crate::ledger::storage::EntropySource;
use crate::ledger::xmss_region::{HotLedger, SlotLedgerRecord};
use crate::vault::{ValidatorSecretSlot, VaultState};

pub(crate) fn stage_generate_key<E: EntropySource>(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    entropy: &mut E,
    scheme_id: u16,
    with_vrf: bool,
    inline_finalize_top: bool,
) -> Result<ValidatorPubkeyInfo, TaError> {
    if vault.slots.len() >= MAX_VALIDATOR_SLOTS { return Err(TaError::CapacityExceeded); }
    let slot_id = ValidatorSlotId(vault.slots.len() as u16);
    let want_bls = scheme_id == SCHEME_BLS || scheme_id == SCHEME_DUAL_BLS_XMSS;
    let want_xmss = scheme_id == SCHEME_LEAN_XMSS || scheme_id == SCHEME_DUAL_BLS_XMSS;

    let (bls_sk, bls_pk) = if want_bls {
        let mut ikm = Zeroizing::new([0u8; 32]);
        entropy.fill_random(ikm.as_mut_slice()).map_err(|_| TaError::CryptoError)?;
        let sk = BlsSecretKey::key_gen(ikm.as_slice()).map_err(|_| TaError::CryptoError)?;
        let pk = sk.public_key().map_err(|_| TaError::CryptoError)?;
        if vault.bls_index.contains_key(&pk) {
            return Err(TaError::PolicyViolation);
        }
        (Some(sk), Some(pk))
    } else {
        (None, None)
    };

    let (xmss_seed, xmss_public_param, xmss_pk) = if want_xmss {
        let mut seed = Zeroizing::new([0u8; 32]);
        entropy.fill_random(seed.as_mut_slice()).map_err(|_| TaError::CryptoError)?;
        let pp = xmss::public_param(&xmss::scheme_seed(&seed));
        if vault.slots.iter().any(|s| {
            s.xmss_seed.as_ref().is_some_and(|ex| bool::from(ex.ct_eq(seed.as_slice())))
                || s.xmss_public_param.is_some_and(|ex_pp| bool::from(ex_pp.ct_eq(&pp)))
        }) {
            return Err(TaError::PolicyViolation);
        }
        let pk = inline_finalize_top.then(|| xmss::compute_public_key_inline(&seed));
        if pk.is_some_and(|xpk| vault.xmss_index.contains_key(&xpk)) {
            return Err(TaError::PolicyViolation);
        }
        (Some(seed), Some(pp), pk)
    } else {
        (None, None, None)
    };

    let vrf_seed = if with_vrf {
        let mut seed = Zeroizing::new([0u8; 32]);
        entropy.fill_random(seed.as_mut_slice()).map_err(|_| TaError::CryptoError)?;
        Some(seed)
    } else {
        None
    };

    let slot = ValidatorSecretSlot {
        slot_id, scheme_id, bls_sk, bls_pk, xmss_seed, xmss_public_param, xmss_pk, vrf_seed,
        vrf_roots: [None, None],
    };
    let rec = SlotLedgerRecord::new(&vault.region_bounds, want_bls, want_xmss, with_vrf);
    let info = slot.to_pubkey_info(&rec);
    if let Some(bpk) = slot.bls_pk { vault.bls_index.insert(bpk, slot_id); }
    if let Some(xpk) = slot.xmss_pk { vault.xmss_index.insert(xpk, slot_id); }
    vault.slots.push(slot);
    ledger.records.push(rec);
    Ok(info)
}

pub(crate) fn stage_import_key(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    scheme_id: u16,
    secret: &KeyImportSecret,
) -> Result<ValidatorPubkeyInfo, TaError> {
    let want_bls = scheme_id == SCHEME_BLS || scheme_id == SCHEME_DUAL_BLS_XMSS;
    let want_xmss = scheme_id == SCHEME_LEAN_XMSS || scheme_id == SCHEME_DUAL_BLS_XMSS;

    let (bls_sk, bls_pk) = if want_bls {
        let sk = BlsSecretKey::from_bytes(&secret.bls_sk.ok_or(TaError::InvalidScheme)?)
            .map_err(|_| TaError::CryptoError)?;
        let pk = sk.public_key().map_err(|_| TaError::CryptoError)?;
        (Some(sk), Some(pk))
    } else {
        (None, None)
    };

    // Never trust unverified `secret.xmss_pk` or `secret.vrf_root`; TA seals authentic roots via CMD_FINALIZE_TREE.
    // C1: Strictly deduplicate `xmss_seed` AND `xmss_public_param` across ALL existing slots to prevent
    // cross-slot XMSS leaf reuse and reboot `rebuild_indices()` bricking.
    let (xmss_seed, xmss_public_param) = if want_xmss {
        let seed = Zeroizing::new(secret.xmss_seed.ok_or(TaError::InvalidScheme)?);
        let pp = xmss::public_param(&xmss::scheme_seed(&seed));
        for existing in &vault.slots {
            if existing.xmss_seed.as_ref().is_some_and(|ex| bool::from(ex.ct_eq(seed.as_slice())))
                || existing.xmss_public_param.is_some_and(|ex_pp| bool::from(ex_pp.ct_eq(&pp)))
            {
                return Err(TaError::PolicyViolation);
            }
        }
        (Some(seed), Some(pp))
    } else {
        (None, None)
    };
    let vrf_seed = secret.vrf_seed.map(Zeroizing::new);

    // Only attach secrets to an interchange-only watermark placeholder (NEVER un-tombstone a disabled live key!).
    if let Some(bpk) = bls_pk {
        if let Some(&existing_id) = vault.bls_index.get(&bpk) {
            let idx = usize::from(existing_id.0);
            let ex = &mut vault.slots[idx];
            let is_placeholder = ex.bls_sk.is_none() && ex.xmss_seed.is_none() && ex.vrf_seed.is_none();
            if !is_placeholder {
                return Err(TaError::PolicyViolation);
            }
            ex.scheme_id = scheme_id;
            ex.bls_sk = bls_sk;
            ex.xmss_seed = xmss_seed;
            ex.xmss_public_param = xmss_public_param;
            ex.xmss_pk = None;
            ex.vrf_seed = vrf_seed;
            ex.vrf_roots = [None, None];
            let rec = &mut ledger.records[idx];
            rec.tombstone = false;
            rec.active_bls = want_bls;
            rec.active_xmss = want_xmss;
            rec.active_vrf = ex.vrf_seed.is_some();
            // Imported stateful PQ/VRF secrets start signing-locked until SkipAheadRecover commits unreachable floors.
            rec.pq_recovery_locked = want_xmss || ex.vrf_seed.is_some();
            return Ok(ex.to_pubkey_info(rec));
        }
    }

    if vault.slots.len() >= MAX_VALIDATOR_SLOTS { return Err(TaError::CapacityExceeded); }
    let slot_id = ValidatorSlotId(vault.slots.len() as u16);
    let slot = ValidatorSecretSlot {
        slot_id, scheme_id, bls_sk, bls_pk, xmss_seed, xmss_public_param, xmss_pk: None,
        vrf_seed, vrf_roots: [None, None],
    };
    let mut rec = SlotLedgerRecord::new(&vault.region_bounds, want_bls, want_xmss, slot.vrf_seed.is_some());
    // Imported stateful PQ/VRF secrets start signing-locked until SkipAheadRecover commits unreachable floors.
    rec.pq_recovery_locked = want_xmss || slot.vrf_seed.is_some();
    let info = slot.to_pubkey_info(&rec);
    if let Some(bpk) = slot.bls_pk { vault.bls_index.insert(bpk, slot_id); }
    vault.slots.push(slot);
    ledger.records.push(rec);
    Ok(info)
}
