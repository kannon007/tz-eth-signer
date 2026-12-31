#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Shared helpers for V5 handover-lock, tombstone unlock, and emergency skip-ahead tests.

use ed25519_dalek::SigningKey;
use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::AdminActionV25;
use tz_signer_wire::commands::IMPORT_KEY_V5_DOMAIN;
use tz_signer_wire::pq_v25::{
    Erc8517Role, LeanXmssV25PublicKey, SignBatchItemResultV25, SignBatchItemV25,
    SignBatchRequestV25, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25, SignEip8483PopV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{ImportValidatorV25, V5KeyImportSecret};
use tz_signer_wire::{
    AttestationData, Checkpoint, NetworkClass, SignBatchItem, SignBatchItemResult,
    SignBatchRequest, SigningPayload, TaError, ValidatorSlotId,
};

use crate::v25::*;

#[allow(clippy::too_many_arguments)]
pub fn build_import_cmd(
    eng: &SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    admin: &SigningKey,
    nonce: u64,
    slot_id: u8,
    log_lifetime: u8,
    mode: V5Mode,
    role: Erc8517Role,
    expected_source_device_pk: Option<[u8; 32]>,
    xmss_seed: [u8; 32],
    bls_sk: Option<[u8; 32]>,
    pq_psk_override: Option<[u8; 32]>,
) -> Vec<u8> {
    let st = eng.handle_status_v25().unwrap();
    let import_pk = st.import_x25519_pk.unwrap();
    let psk = pq_psk_override.unwrap_or_else(|| st.init_id.unwrap());
    let vrf_seed = (role == Erc8517Role::Validator).then_some([0x7E; 32]);
    let pt = postcard::to_allocvec(&V5KeyImportSecret { xmss_seed, bls_sk, vrf_seed }).unwrap();
    let (eph_pk, ciphertext) = encrypt_pq_envelope(
        IMPORT_KEY_V5_DOMAIN,
        &[0x3C; 32],
        &import_pk,
        &psk,
        &pt,
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
    )
    .unwrap();
    make_v5_admin_frame(
        board_ctx(eng),
        admin,
        nonce,
        &AdminActionV25::ImportValidator(ImportValidatorV25 {
            slot_id,
            log_lifetime,
            mode,
            role,
            erc8517_account: None,
            expected_source_device_pk,
            ephemeral_x25519_pk: eph_pk,
            ciphertext,
        }),
    )
}

#[allow(dead_code)]
pub fn export_to_import_req(
    exp: &Eip8559ExportResponseV25,
    target_slot_id: u8,
    require_verified_tombstone: bool,
) -> Eip8559ImportRequestV25 {
    Eip8559ImportRequestV25 {
        format_version: exp.format_version,
        slot_id: target_slot_id,
        genesis_validators_root: exp.genesis_validators_root,
        xmss_pk: exp.xmss_pk.clone(),
        closed_intervals: exp.closed_intervals.clone(),
        highest_block_slot: exp.highest_block_slot,
        highest_source_epoch: exp.highest_source_epoch,
        highest_target_epoch: exp.highest_target_epoch,
        source_revocation_receipt: exp.revocation_receipt,
        transfer_id: exp.transfer_id.unwrap_or([0xA1; 32]),
        frozen: exp.frozen,
        source_init_id: exp.frozen.then_some(exp.source_init_id),
        source_anchor_gen: exp.source_anchor_gen,
        source_manifest_hash: exp.source_manifest_hash,
        source_device_pk: exp.frozen.then_some(exp.source_device_pk),
        handover_attestation_sig: exp.handover_attestation_sig,
        require_verified_tombstone,
        target_nonce: exp.target_nonce,
        signed_blocks: Vec::new(),
        signed_attestations: Vec::new(),
    }
}

#[allow(dead_code)]
pub fn assert_all_5_entrypoints_locked(
    eng: &mut SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    admin: &SigningKey,
    nonce: u64,
    slot_id: u8,
    xmss_pk: &LeanXmssV25PublicKey,
    bls_pk: Option<[u8; 48]>,
) {
    let writes_before = eng.storage().raw_write_counter;
    assert_eq!(
        eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot_id),
            leaf_index: None,
            duty: make_block_duty(10, 0x10),
            upper_path: None,
        }),
        Err(TaError::ValidatorHandoverLocked)
    );
    let batch_pq = eng
        .handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![SignBatchItemV25 {
                slot_id: ValidatorSlotId(u16::from(slot_id)),
                leaf_index: 0,
                duty: make_block_duty(10, 0x10),
                upper_path: None,
            }],
        })
        .unwrap();
    assert_eq!(
        batch_pq.results,
        vec![SignBatchItemResultV25::Error(TaError::ValidatorHandoverLocked)]
    );
    if let Some(bpk) = bls_pk {
        let batch_bls = eng
            .handle_sign_batch(&SignBatchRequest {
                items: vec![SignBatchItem::Bls {
                    pubkey: bpk,
                    payload: SigningPayload::Attestation {
                        fork_info: make_fork_info(GVR),
                        attestation: AttestationData {
                            slot: 32,
                            index: 0,
                            beacon_block_root: [1; 32],
                            source: Checkpoint { epoch: 0, root: [2; 32] },
                            target: Checkpoint { epoch: 1, root: [3; 32] },
                        },
                    },
                }],
            })
            .unwrap();
        assert_eq!(
            batch_bls.results,
            vec![SignBatchItemResult::Error(TaError::ValidatorHandoverLocked)]
        );
    }
    let ctx = board_ctx(eng);
    let _ = xmss_pk;
    let pop_f = make_v5_admin_frame(
        ctx,
        admin,
        nonce + 1,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id,
            bls_pk: bls_pk.unwrap_or_else(|| valid_test_bls_pk(slot_id.wrapping_add(21))),
            pop_leaf: Some(0),
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
            upper_path: None,
        }),
    );
    assert_eq!(eng.handle_admin_v25(&pop_f), Err(TaError::ValidatorHandoverLocked));
    let exp_f = make_v5_admin_frame(
        ctx,
        admin,
        nonce + 1,
        &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
            slot_id,
            freeze_for_handover: false,
            target_device_pk: None,
            target_nonce: None,
        }),
    );
    assert_eq!(eng.handle_eip8559_export_v25(&exp_f), Err(TaError::ValidatorHandoverLocked));
    assert_eq!(eng.storage().raw_write_counter, writes_before);
}
