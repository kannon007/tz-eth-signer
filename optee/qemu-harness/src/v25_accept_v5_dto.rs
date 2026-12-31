use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_wire::admin_auth_v25::AdminActionV25;
use tz_signer_wire::commands::IMPORT_KEY_V5_DOMAIN;
use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    Eip8559ExportResponseV25, Eip8559ImportRequestV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{
    ImportValidatorV25, SlotHandoverStateV25, V5KeyImportSecret,
};
use tz_signer_wire::*;

use crate::tee::{TeeClient, CHAIN_ID, GVR};
use crate::v25_accept_v5_helpers::{
    make_blk_duty, make_hybrid_admin_env_v25, verify_v25_sig, HybridAdmin,
};
use crate::v25_accept_v5_ledger::AdminSigLedger;

const BOARD_B_PREINIT_FILE: &str = "v5-board-b-preinit.json";
const HANDOVER_TRANSFER_FILE: &str = "v5-handover-transfer.json";

pub const BOARD_A_HANDOVER_SLOT: u8 = 4;
pub const BOARD_A_HANDOVER_SEED: [u8; 32] = [0x44; 32];
pub const BOARD_B_SKIP_SLOT_SEED: [u8; 32] = [0x55; 32];
pub const BOARD_B_PQ_PSK: [u8; 32] = [0x9D; 32];
pub const BOARD_C_PQ_PSK: [u8; 32] = [0x9E; 32];
pub const HANDOVER_TARGET_NONCE: [u8; 32] = [0x7E; 32];

#[derive(Serialize, Deserialize)]
pub struct BoardBPreinitState {
    pub init_id_b: [u8; 32],
    pub device_attest_pk_b: [u8; 32],
    pub import_x25519_pk_b: [u8; 32],
    pub admins: Vec<HybridAdmin>,
    pub board_b_admin_ed_pks: Vec<[u8; 32]>,
    pub board_b_admin_xmss_pks: Vec<Vec<u8>>,
    pub sig_ledger: AdminSigLedger,
}

#[derive(Serialize, Deserialize)]
pub struct HandoverTransferBundle {
    pub device_attest_pk_a: [u8; 32],
    pub import_x25519_pk_a: [u8; 32],
    pub device_attest_pk_b: [u8; 32],
    pub init_id_b: [u8; 32],
    pub target_nonce: [u8; 32],
    pub device_attest_pk_c: Option<[u8; 32]>,
    pub xmss_seed: [u8; 32],
    pub xmss_pk: Vec<u8>,
    pub frozen_export: Eip8559ExportResponseV25,
    pub board_a_admin_ed_pks: Vec<[u8; 32]>,
    pub board_a_admin_xmss_pks: Vec<Vec<u8>>,
    pub board_b_admin_ed_pks: Vec<[u8; 32]>,
    pub board_b_admin_xmss_pks: Vec<Vec<u8>>,
    pub board_c_admin_ed_pks: Vec<[u8; 32]>,
    pub board_c_admin_xmss_pks: Vec<Vec<u8>>,
    pub sig_ledger: AdminSigLedger,
}

#[derive(Serialize, Deserialize)]
pub struct BoardBState {
    pub device_attest_pk_a: [u8; 32],
    pub device_attest_pk_b: [u8; 32],
    pub import_x25519_pk_b: [u8; 32],
    pub slot0_xmss_pk: Vec<u8>,
    pub slot1_xmss_pk: Vec<u8>,
    pub sig_ledger: AdminSigLedger,
}

pub fn board_b_preinit_path(state_path: &str) -> PathBuf {
    Path::new(state_path)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(BOARD_B_PREINIT_FILE)
}

pub fn transfer_bundle_path(state_path: &str) -> PathBuf {
    Path::new(state_path)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(HANDOVER_TRANSFER_FILE)
}

pub fn sign_blk_req(slot_id: u8, leaf: u32, block_slot: u64, root_byte: u8) -> SignV25Request {
    SignV25Request {
        target: ValidatorTargetV25::Slot(slot_id),
        leaf_index: Some(leaf),
        duty: make_blk_duty(block_slot, root_byte),
        upper_path: None,
    }
}

pub fn sign_and_verify_blk(
    tee: &mut TeeClient,
    pk: &LeanXmssV25PublicKey,
    slot_id: u8,
    leaf: u32,
    block_slot: u64,
    root_byte: u8,
) {
    let resp = tee
        .sign_single_v25(&sign_blk_req(slot_id, leaf, block_slot, root_byte))
        .unwrap_or_else(|e| panic!("slot {slot_id} leaf {leaf} sign failed: {e:?}"));
    verify_v25_sig(pk, leaf, &resp.signature, &resp.signing_message);
}

#[allow(clippy::too_many_arguments)]
pub fn make_import_validator_env(
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admins: &mut [HybridAdmin],
    quorum: &[usize],
    nonce: u64,
    import_x25519_pk: &[u8; 32],
    pq_psk: &[u8; 32],
    slot_id: u8,
    expected_source_device_pk: Option<[u8; 32]>,
    xmss_seed: [u8; 32],
    eph_seed: [u8; 32],
    ledger: &mut AdminSigLedger,
) -> AdminCommandEnvelopeV25 {
    let pt = postcard::to_allocvec(&V5KeyImportSecret { xmss_seed, bls_sk: None })
        .expect("encode secret");
    let (eph_pk, ciphertext) = encrypt_pq_envelope(
        IMPORT_KEY_V5_DOMAIN,
        &eph_seed,
        import_x25519_pk,
        pq_psk,
        &pt,
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
    )
    .expect("encrypt ImportValidatorV25 envelope");
    make_hybrid_admin_env_v25(
        dev_pk,
        init_id,
        admins,
        quorum,
        nonce,
        &AdminActionV25::ImportValidator(ImportValidatorV25 {
            slot_id,
            log_lifetime: 6,
            mode: V5Mode::Orbit,
            role: Erc8517Role::Validator,
            erc8517_account: None,
            expected_source_device_pk,
            ephemeral_x25519_pk: eph_pk,
            ciphertext,
        }),
        ledger,
    )
}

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
        board_slot_digests: None,
    }
}

pub fn slot_handover_state(tee: &mut TeeClient, slot_id: u8) -> SlotHandoverStateV25 {
    tee.status_v25()
        .expect("CMD_STATUS_V25")
        .slots
        .iter()
        .find(|s| s.slot_id == slot_id)
        .expect("slot present in CMD_STATUS_V25")
        .handover_state
}
