//! In-TA BLS Key Generation and Quantum-Safe Encrypted Key Import Helpers.
//! Security: Imported keys NEVER un-tombstone a previously disabled live key.

use tz_signer_wire::{
    KeyImportSecret, TaError, ValidatorPubkeyInfo, ValidatorSlotId, MAX_VALIDATOR_SLOTS,
    SCHEME_BLS,
};
use zeroize::Zeroizing;

use crate::crypto::bls::BlsSecretKey;
use crate::ledger::storage::EntropySource;
use crate::ledger::swm_codec::{HotLedger, SlotLedgerRecord};
use crate::vault::{ValidatorSecretSlot, VaultState};

pub(crate) fn stage_generate_key<E: EntropySource>(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    entropy: &mut E,
) -> Result<ValidatorPubkeyInfo, TaError> {
    if vault.slots.len() >= MAX_VALIDATOR_SLOTS {
        return Err(TaError::CapacityExceeded);
    }
    let slot_id = ValidatorSlotId(vault.slots.len() as u16);

    let mut ikm = Zeroizing::new([0u8; 32]);
    entropy
        .fill_random(ikm.as_mut_slice())
        .map_err(|_| TaError::CryptoError)?;
    let sk = BlsSecretKey::key_gen(ikm.as_slice()).map_err(|_| TaError::CryptoError)?;
    let pk = sk.public_key().map_err(|_| TaError::CryptoError)?;
    if vault.bls_index.contains_key(&pk) {
        return Err(TaError::PolicyViolation);
    }

    let slot = ValidatorSecretSlot {
        slot_id,
        scheme_id: SCHEME_BLS,
        bls_sk: Some(sk),
        bls_pk: Some(pk),
        xmss_seed: None,
        xmss_public_param: None,
        xmss_pk: None,
        vrf_seed: None,
        vrf_roots: [None, None],
    };
    let rec = SlotLedgerRecord::new(&vault.region_bounds, true);
    let info = slot.to_pubkey_info(&rec);
    vault.bls_index.insert(pk, slot_id);
    vault.slots.push(slot);
    ledger.records.push(rec);
    Ok(info)
}

pub(crate) fn stage_import_key(
    vault: &mut VaultState,
    ledger: &mut HotLedger,
    secret: &KeyImportSecret,
) -> Result<ValidatorPubkeyInfo, TaError> {
    let sk = BlsSecretKey::from_bytes(&secret.bls_sk.ok_or(TaError::InvalidScheme)?)
        .map_err(|_| TaError::CryptoError)?;
    let pk = sk.public_key().map_err(|_| TaError::CryptoError)?;

    // Only attach secrets to an interchange-only watermark placeholder (NEVER un-tombstone a disabled live key!).
    if let Some(&existing_id) = vault.bls_index.get(&pk) {
        let idx = usize::from(existing_id.0);
        let ex = &mut vault.slots[idx];
        let is_placeholder =
            ex.bls_sk.is_none() && ex.xmss_seed.is_none() && ex.vrf_seed.is_none();
        if !is_placeholder {
            return Err(TaError::PolicyViolation);
        }
        ex.scheme_id = SCHEME_BLS;
        ex.bls_sk = Some(sk);
        ex.xmss_seed = None;
        ex.xmss_public_param = None;
        ex.xmss_pk = None;
        ex.vrf_seed = None;
        ex.vrf_roots = [None, None];
        let rec = &mut ledger.records[idx];
        rec.tombstone = false;
        rec.active_bls = true;
        rec.active_xmss = false;
        rec.active_vrf = false;
        rec.pq_recovery_locked = false;
        return Ok(ex.to_pubkey_info(rec));
    }

    if vault.slots.len() >= MAX_VALIDATOR_SLOTS {
        return Err(TaError::CapacityExceeded);
    }
    let slot_id = ValidatorSlotId(vault.slots.len() as u16);
    let slot = ValidatorSecretSlot {
        slot_id,
        scheme_id: SCHEME_BLS,
        bls_sk: Some(sk),
        bls_pk: Some(pk),
        xmss_seed: None,
        xmss_public_param: None,
        xmss_pk: None,
        vrf_seed: None,
        vrf_roots: [None, None],
    };
    let rec = SlotLedgerRecord::new(&vault.region_bounds, true);
    let info = slot.to_pubkey_info(&rec);
    vault.bls_index.insert(pk, slot_id);
    vault.slots.push(slot);
    ledger.records.push(rec);
    Ok(info)
}
