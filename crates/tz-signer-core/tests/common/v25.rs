#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
#![allow(dead_code)]

//! Shared zero-mock V5 Clean-Slate core test helpers.

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request, init_v25_xmss_message,
};
use tz_signer_core::ledger::storage::V5_OBJ_ANCHOR;
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::v5_store::V5CleanSlateStore;
use tz_signer_core::{RawObjectState, SecureStorage, SignerEngine, StorageSlot};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, LeanXmssV25Signature,
    V25ConsensusDuty, V5Mode, ValidatorPubkeyInfoV25,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8483PqDataV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25, Eip8559ImportRequestV25,
    Eip8559IntervalV25, SignEip8483PopV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{
    Eip8559BoardFreezeResponseV25, ImportValidatorV25, V5KeyImportSecret,
};
use tz_signer_wire::*;
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

pub const GVR: Root = [0x11; 32];
pub const FORK_VER: Version = [0x01, 0x00, 0x00, 0x00];
pub const CHAIN_ID: u64 = 1;
pub type BoardCtx = ([u8; 32], [u8; 32]);
pub type V5Eng = SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>;

pub fn make_fork_info(gvr: Root) -> ForkInfo {
    ForkInfo { fork: Fork { previous_version: FORK_VER, current_version: FORK_VER, epoch: 0 }, genesis_validators_root: gvr }
}

pub fn default_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet, capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false, fee_recipient_allowlist: vec![[0xaa; 20]],
        max_gas_limit: 36_000_000, allow_voluntary_exit: true, allow_deposit: false,
        allow_builder_request_auth: false, genesis_time: None, pq_mode: PqConsensusMode::PqGasper8530,
    }
}

pub fn make_v5_init_req_full(
    admin: &SigningKey,
    admin_xmss: Option<(&LeanXmssV25PublicKey, &[u8; 32], &[u8], u32)>,
    chain_id: u64,
    mode: V5Mode,
    lease: EpochLease,
    stage: InitStageV25,
    expected_init_id: Option<[u8; 32]>,
) -> InitRequestV25 {
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR, genesis_fork_version: FORK_VER, chain_id,
        network_class: NetworkClass::Mainnet, slots_per_epoch: 32, mode, epoch_lease: lease,
        admin_policy: AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 {
                ed25519_pk: admin.verifying_key().to_bytes(),
                xmss: admin_xmss.map(|(pk, _, _, _)| pk.clone()),
            }],
        },
        policy: default_policy(), stage, expected_init_id, admin_signatures: Vec::new(), pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).unwrap();
    let xmss_sig = admin_xmss.map(|(pk, seed, cache, leaf)| {
        tz_signer_core::crypto::xmss_v25::sign_from_seed_cache(seed, pk, cache, &init_v25_xmss_message(&init_id), leaf).unwrap()
    });
    req.admin_signatures.push(AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&init_id).to_bytes(), xmss_sig });
    req
}

pub fn init_v5_engine_with(
    storage: MemoryStorage, admin: &SigningKey, chain_id: u64, mode: V5Mode, lease: EpochLease,
) -> V5Eng {
    let mut eng = SignerEngine::open(storage, DeterministicTestRng::new([0x42; 32]), TestMonotonicClock::new(0)).unwrap();
    eng.handle_init_v25(&make_v5_init_req_full(admin, None, chain_id, mode, lease, InitStageV25::FullBootstrap, None)).unwrap();
    eng
}

pub fn boot_board(rng_seed: [u8; 32], admin: &SigningKey, lease: EpochLease) -> (V5Eng, BoardCtx) {
    let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new(rng_seed), TestMonotonicClock::new(0)).unwrap();
    eng.handle_init_v25(&make_v5_init_req_full(admin, None, CHAIN_ID, V5Mode::Orbit, lease, InitStageV25::FullBootstrap, None)).unwrap();
    let ctx = board_ctx(&eng);
    (eng, ctx)
}

pub fn reopen_eng(storage: MemoryStorage, rng_byte: u8) -> V5Eng {
    SignerEngine::open(storage, DeterministicTestRng::new([rng_byte; 32]), TestMonotonicClock::new(0)).unwrap()
}

pub fn board_ctx<S: SecureStorage>(eng: &SignerEngine<S, DeterministicTestRng, TestMonotonicClock>) -> BoardCtx {
    let st = eng.handle_status_v25().unwrap();
    (st.device_attest_pk.unwrap(), st.init_id.unwrap())
}

pub fn make_v5_admin_frame_with_chain(
    ctx: BoardCtx, admin: &SigningKey, chain_id: u64, nonce: u64,
    xmss_sig: Option<LeanXmssV25Signature>, action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest = compute_admin_signing_digest_v6(&ctx.0, &ctx.1, &GVR, chain_id, NetworkClass::Mainnet, nonce, &raw_action);
    encode_frame(&AdminCommandEnvelopeV25 {
        nonce, raw_action,
        signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&digest).to_bytes(), xmss_sig }],
    }).unwrap()
}

pub fn make_v5_admin_frame(ctx: BoardCtx, admin: &SigningKey, nonce: u64, action: &AdminActionV25) -> Vec<u8> {
    make_v5_admin_frame_with_chain(ctx, admin, CHAIN_ID, nonce, None, action)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_hybrid_admin(
    ctx: BoardCtx, admin: &SigningKey, seed: &[u8; 32], pk: &LeanXmssV25PublicKey,
    cache: &[u8], nonce: u64, leaf: u32, action: &AdminActionV25,
) -> Vec<u8> {
    let raw = postcard::to_allocvec(action).unwrap();
    let dig = compute_admin_signing_digest_v6(&ctx.0, &ctx.1, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw);
    let mut msg40 = [0u8; 40];
    msg40[..32].copy_from_slice(&dig);
    msg40[32..].copy_from_slice(&nonce.to_be_bytes());
    let xsig = tz_signer_core::crypto::xmss_v25::sign_from_seed_cache(seed, pk, cache, &msg40, leaf).unwrap();
    encode_frame(&AdminCommandEnvelopeV25 {
        nonce, raw_action: raw,
        signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&dig).to_bytes(), xmss_sig: Some(xsig) }],
    }).unwrap()
}

pub fn valid_test_bls_pk(seed_byte: u8) -> [u8; 48] {
    let mut sk = [seed_byte; 32];
    sk[0] |= 1;
    tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&sk).unwrap().public_key().unwrap()
}

pub fn make_pq_data(role: Erc8517Role, pk: &LeanXmssV25PublicKey) -> Eip8483PqDataV25 {
    let mut bytes = pk.as_bytes().to_vec();
    if role == Erc8517Role::Validator { bytes.extend_from_slice(&[0xD1; 40]); }
    Eip8483PqDataV25::try_from_slice(role, &bytes).unwrap()
}

#[allow(clippy::too_many_arguments)]
pub fn gen_pop_register_pruned<S: SecureStorage>(
    eng: &mut SignerEngine<S, DeterministicTestRng, TestMonotonicClock>,
    admin: &SigningKey, nonce: &mut u64, slot_id: u8, log_lifetime: u8,
    mode: V5Mode, role: Erc8517Role, erc8517_account: Option<u32>, pop_leaf: Option<u32>,
) -> ValidatorPubkeyInfoV25 {
    let ctx = board_ctx(eng);
    *nonce += 1;
    let AdminResponseV25::ValidatorGenerated(info) = eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, admin, *nonce,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 { slot_id, log_lifetime, mode, role, erc8517_account }),
    )).unwrap() else { panic!("expected ValidatorGenerated") };
    let bls_pk = info.bls_pk.unwrap_or_else(|| valid_test_bls_pk(slot_id.wrapping_add(11)));
    *nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng.handle_admin_v25(&make_v5_admin_frame(
        ctx, admin, *nonce,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id, bls_pk, pop_leaf, chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
        }),
    )).unwrap() else { panic!("expected Eip8483PopSigned") };
    *nonce += 1;
    assert!(matches!(
        eng.handle_admin_v25(&make_v5_admin_frame(
            ctx, admin, *nonce,
            &AdminActionV25::RegisterValidator { validator: info.clone(), proof_of_possession: signature },
        )).unwrap(),
        AdminResponseV25::ValidatorRegistered { slot_id: s, .. } if s == slot_id
    ));
    info
}

pub fn make_attestation_duty(slot: u64, source: u64, target: u64) -> V25ConsensusDuty {
    V25ConsensusDuty::Attestation {
        fork_info: make_fork_info(GVR),
        attestation: AttestationData {
            slot, index: 0, beacon_block_root: [0x22; 32],
            source: Checkpoint { epoch: source, root: [0x33; 32] },
            target: Checkpoint { epoch: target, root: [0x44; 32] },
        },
    }
}

pub fn make_block_duty(block_slot: u64, root_byte: u8) -> V25ConsensusDuty {
    V25ConsensusDuty::BlockProposal {
        fork_info: make_fork_info(GVR),
        header: BeaconBlockHeader {
            slot: block_slot, proposer_index: 0, parent_root: [0x11; 32],
            state_root: [0x22; 32], body_root: [root_byte; 32],
        },
    }
}

pub fn exit_req(slot_id: u8, leaf_index: Option<u32>, epoch: u64) -> SignV25Request {
    SignV25Request {
        target: ValidatorTargetV25::Slot(slot_id), leaf_index, upper_path: None,
        duty: V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(GVR),
            voluntary_exit: VoluntaryExit { epoch, validator_index: 0 },
        },
    }
}

pub fn sign_req(slot_id: u8, leaf_index: Option<u32>, duty: V25ConsensusDuty) -> SignV25Request {
    SignV25Request { target: ValidatorTargetV25::Slot(slot_id), leaf_index, duty, upper_path: None }
}

pub fn exp_req(
    slot_id: u8, freeze_for_handover: bool, target_device_pk: Option<[u8; 32]>, target_nonce: Option<[u8; 32]>,
) -> Eip8559ExportRequestV25 {
    Eip8559ExportRequestV25 { slot_id, freeze_for_handover, target_device_pk, target_nonce }
}

#[allow(clippy::too_many_arguments)]
pub fn plain_import_req(
    slot_id: u8, gvr: [u8; 32], xmss_pk: LeanXmssV25PublicKey,
    closed_intervals: Vec<Eip8559IntervalV25>, blk: Option<u64>, src: Option<u64>, tgt: Option<u64>,
    transfer_id: [u8; 32],
) -> Eip8559ImportRequestV25 {
    Eip8559ImportRequestV25 {
        format_version: 6, slot_id, genesis_validators_root: gvr, xmss_pk, closed_intervals,
        highest_block_slot: blk, highest_source_epoch: src, highest_target_epoch: tgt,
        source_revocation_receipt: None, transfer_id, frozen: false, source_init_id: None,
        source_anchor_gen: None, source_manifest_hash: None, source_device_pk: None,
        handover_attestation_sig: None, require_verified_tombstone: false, target_nonce: None,
        signed_blocks: Vec::new(), signed_attestations: Vec::new(),
    }
}

pub fn bls_att_batch(pubkey: [u8; 48], src: u64, tgt: u64, root_b: u8) -> SignBatchRequest {
    SignBatchRequest {
        items: vec![SignBatchItem::Bls {
            pubkey,
            payload: SigningPayload::Attestation {
                fork_info: make_fork_info(GVR),
                attestation: AttestationData {
                    slot: tgt * 32, index: 0, beacon_block_root: [root_b; 32],
                    source: Checkpoint { epoch: src, root: [2; 32] },
                    target: Checkpoint { epoch: tgt, root: [3; 32] },
                },
            },
        }],
    }
}

pub fn commit_dpa_strikes(storage: &mut MemoryStorage, slot_id: u8, strikes: u8) {
    let mut s = V5CleanSlateStore::open(storage);
    let mut cold = s.cold.as_ref().unwrap().clone();
    cold.slot_mut(slot_id).unwrap().dpa_strikes = strikes;
    s.commit_snapshot(storage, None, None, None, Some(cold)).unwrap();
}

pub fn stage_ceremony_at_chunk_4095_tail(
    slot_id: u8, mode: V5Mode, role: Erc8517Role, seed: [u8; 32],
) -> (V25ProductionCeremony, Vec<[u8; 20]>) {
    let pp = lean_xmss_v25::production_public_param(&seed);
    let vrf_seed = (role == Erc8517Role::Validator).then_some([0x9Du8; 32]);
    let mut cer = V25ProductionCeremony::new(slot_id, mode, role, None, seed, vrf_seed);
    if let Some(ref mut vrf) = cer.vrf {
        for (i, slot) in vrf.frontier.iter_mut().enumerate() { slot[0] = 0xD0; slot[1] = i as u8; }
        vrf.next_batch = 4_194_303;
    }
    for c in 0..4095u16 {
        let mut node = [0u8; 20];
        node[0] = 0xC0;
        node[18..20].copy_from_slice(&c.to_be_bytes());
        assert!(lean_xmss_v25::push_frontier_node(&pp, &mut cer.chunk_frontier, 20, 0, c, node).is_none());
    }
    cer.next_chunk = 4095;
    for s in 0..4092u16 {
        let mut node = [0u8; 20];
        node[0] = 0x5B;
        node[18..20].copy_from_slice(&s.to_be_bytes());
        assert!(lean_xmss_v25::push_frontier_node(&pp, &mut cer.subchunk_frontier, 8, 4095u32 << 12, s, node).is_none());
    }
    cer.next_subchunk = 4092;
    let mut upper_path = Vec::with_capacity(V25_UPPER_PATH_LEN);
    upper_path.extend_from_slice(&cer.subchunk_frontier[2..12]);
    upper_path.extend_from_slice(&cer.chunk_frontier[0..12]);
    assert_eq!(upper_path.len(), V25_UPPER_PATH_LEN);
    (cer, upper_path)
}

#[allow(clippy::too_many_arguments)]
pub fn build_import_cmd(
    eng: &V5Eng, admin: &SigningKey, nonce: u64, slot_id: u8, log_lifetime: u8,
    mode: V5Mode, role: Erc8517Role, expected_source_device_pk: Option<[u8; 32]>,
    xmss_seed: [u8; 32], bls_sk: Option<[u8; 32]>, pq_psk_override: Option<[u8; 32]>,
) -> Vec<u8> {
    let st = eng.handle_status_v25().unwrap();
    let psk = pq_psk_override.unwrap_or_else(|| st.init_id.unwrap());
    let vrf_seed = (role == Erc8517Role::Validator).then_some([0x7E; 32]);
    let pt = postcard::to_allocvec(&V5KeyImportSecret { xmss_seed, bls_sk, vrf_seed }).unwrap();
    let (eph_pk, ciphertext) = encrypt_pq_envelope(
        IMPORT_KEY_V5_DOMAIN, &[0x3C; 32], &st.import_x25519_pk.unwrap(), &psk, &pt, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce,
    ).unwrap();
    make_v5_admin_frame(
        board_ctx(eng), admin, nonce,
        &AdminActionV25::ImportValidator(ImportValidatorV25 {
            slot_id, log_lifetime, mode, role, erc8517_account: None,
            expected_source_device_pk, ephemeral_x25519_pk: eph_pk, ciphertext,
        }),
    )
}

pub fn export_to_import_req(
    exp: &Eip8559ExportResponseV25, target_slot_id: u8, require_verified_tombstone: bool,
) -> Eip8559ImportRequestV25 {
    Eip8559ImportRequestV25 {
        format_version: exp.format_version, slot_id: target_slot_id,
        genesis_validators_root: exp.genesis_validators_root, xmss_pk: exp.xmss_pk.clone(),
        closed_intervals: exp.closed_intervals.clone(), highest_block_slot: exp.highest_block_slot,
        highest_source_epoch: exp.highest_source_epoch, highest_target_epoch: exp.highest_target_epoch,
        source_revocation_receipt: exp.revocation_receipt, transfer_id: exp.transfer_id.unwrap_or([0xA1; 32]),
        frozen: exp.frozen, source_init_id: exp.frozen.then_some(exp.source_init_id),
        source_anchor_gen: exp.source_anchor_gen, source_manifest_hash: exp.source_manifest_hash,
        source_device_pk: exp.frozen.then_some(exp.source_device_pk),
        handover_attestation_sig: exp.handover_attestation_sig, require_verified_tombstone,
        target_nonce: exp.target_nonce, signed_blocks: Vec::new(), signed_attestations: Vec::new(),
    }
}

pub fn board_slot_to_import_req(
    b: &Eip8559BoardFreezeResponseV25, slot_idx: usize, target_slot_id: u8,
) -> Eip8559ImportRequestV25 {
    let s = &b.slots[slot_idx];
    Eip8559ImportRequestV25 {
        format_version: b.format_version, slot_id: target_slot_id,
        genesis_validators_root: b.genesis_validators_root, xmss_pk: s.xmss_pk.clone(),
        closed_intervals: s.closed_intervals.clone(), highest_block_slot: s.highest_block_slot,
        highest_source_epoch: s.highest_source_epoch, highest_target_epoch: s.highest_target_epoch,
        source_revocation_receipt: Some(b.revocation_receipt), transfer_id: b.transfer_id, frozen: true,
        source_init_id: Some(b.source_init_id), source_anchor_gen: Some(b.source_anchor_gen),
        source_manifest_hash: Some(b.source_manifest_hash), source_device_pk: Some(b.source_device_pk),
        handover_attestation_sig: Some(s.handover_attestation_sig), require_verified_tombstone: true,
        target_nonce: Some(b.target_nonce), signed_blocks: Vec::new(), signed_attestations: Vec::new(),
    }
}

pub fn assert_all_5_entrypoints_locked(
    eng: &mut V5Eng, admin: &SigningKey, nonce: u64, slot_id: u8,
    _xmss_pk: &LeanXmssV25PublicKey, bls_pk: Option<[u8; 48]>,
) {
    let w0 = eng.storage().raw_write_counter;
    assert_eq!(eng.handle_sign_v25(&sign_req(slot_id, None, make_block_duty(10, 0x10))), Err(TaError::ValidatorHandoverLocked));
    assert_eq!(
        eng.handle_sign_batch_v25(&SignBatchRequestV25 {
            items: vec![SignBatchItemV25 { slot_id: ValidatorSlotId(u16::from(slot_id)), leaf_index: 0, duty: make_block_duty(10, 0x10), upper_path: None }],
        }).unwrap().results,
        vec![SignBatchItemResultV25::Error(TaError::ValidatorHandoverLocked)]
    );
    if let Some(bpk) = bls_pk {
        assert_eq!(eng.handle_sign_batch(&bls_att_batch(bpk, 0, 1, 1)).unwrap().results, vec![SignBatchItemResult::Error(TaError::ValidatorHandoverLocked)]);
    }
    let ctx = board_ctx(eng);
    assert_eq!(eng.handle_admin_v25(&make_v5_admin_frame(ctx, admin, nonce + 1, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
        slot_id, bls_pk: bls_pk.unwrap_or_else(|| valid_test_bls_pk(slot_id.wrapping_add(21))),
        pop_leaf: Some(0), chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
    }))), Err(TaError::ValidatorHandoverLocked));
    assert_eq!(eng.handle_eip8559_export_v25(&make_v5_admin_frame(ctx, admin, nonce + 1, &AdminActionV25::Eip8559Export(exp_req(slot_id, false, None, None)))), Err(TaError::ValidatorHandoverLocked));
    assert_eq!(eng.storage().raw_write_counter, w0);
}

#[derive(Clone, Copy)]
pub enum AnchorFaultMode { Write, ReadbackIo, ReadbackTampered }

#[derive(Clone)]
pub struct AnchorFaultStorage {
    pub inner: MemoryStorage,
    mode: AnchorFaultMode,
    skip_anchor_writes: usize,
    armed: bool,
    tripped_readback: bool,
}

impl AnchorFaultStorage {
    pub fn new(inner: MemoryStorage, mode: AnchorFaultMode, skip_anchor_writes: usize) -> Self {
        Self { inner, mode, skip_anchor_writes, armed: true, tripped_readback: false }
    }
}

impl SecureStorage for AnchorFaultStorage {
    type Error = ();
    fn load_slot(&self, slot: StorageSlot) -> Result<Option<Vec<u8>>, ()> { self.inner.load_slot(slot).map_err(|_| ()) }
    fn commit_slot(&mut self, slot: StorageSlot, data: &[u8]) -> Result<(), ()> { self.inner.commit_slot(slot, data).map_err(|_| ()) }
    fn read_raw_object(&self, id: &[u8]) -> Result<RawObjectState, ()> {
        if self.tripped_readback && id == V5_OBJ_ANCHOR {
            return match self.mode {
                AnchorFaultMode::ReadbackIo => Err(()),
                AnchorFaultMode::ReadbackTampered => {
                    let RawObjectState::Present(mut b) = self.inner.read_raw_object(id).map_err(|_| ())? else { return Err(()); };
                    b[0] ^= 0xFF;
                    Ok(RawObjectState::Present(b))
                }
                AnchorFaultMode::Write => self.inner.read_raw_object(id).map_err(|_| ()),
            };
        }
        self.inner.read_raw_object(id).map_err(|_| ())
    }
    fn write_raw_object(&mut self, id: &[u8], data: &[u8]) -> Option<Result<(), ()>> {
        if self.armed && id == V5_OBJ_ANCHOR {
            if self.skip_anchor_writes > 0 {
                self.skip_anchor_writes -= 1;
                return self.inner.write_raw_object(id, data).map(|r| r.map_err(|_| ()));
            }
            self.armed = false;
            return match self.mode {
                AnchorFaultMode::Write => Some(Err(())),
                AnchorFaultMode::ReadbackIo | AnchorFaultMode::ReadbackTampered => {
                    let res = self.inner.write_raw_object(id, data).map(|r| r.map_err(|_| ()));
                    self.tripped_readback = true;
                    res
                }
            };
        }
        self.inner.write_raw_object(id, data).map(|r| r.map_err(|_| ()))
    }
    fn estimated_rpmb_payload_frames(&self) -> Option<u64> { self.inner.estimated_rpmb_payload_frames() }
}
