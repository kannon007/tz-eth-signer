#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
#![allow(dead_code)]

//! Shared zero-mock V5 Clean-Slate core test helpers (`<= 200` lines).

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request, init_v25_xmss_message,
};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, LeanXmssV25Signature,
    V25ConsensusDuty, V5Mode, ValidatorPubkeyInfoV25,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8483PqDataV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25,
    Eip8559ImportRequestV25, SignEip8483PopV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::{ImportValidatorV25, V5KeyImportSecret};
use tz_signer_wire::*;

pub const GVR: Root = [0x11; 32];
pub const FORK_VER: Version = [0x01, 0x00, 0x00, 0x00];
pub const CHAIN_ID: u64 = 1;

pub fn make_fork_info(gvr: Root) -> ForkInfo {
    ForkInfo {
        fork: Fork {
            previous_version: FORK_VER,
            current_version: FORK_VER,
            epoch: 0,
        },
        genesis_validators_root: gvr,
    }
}

pub fn default_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![[0xaa; 20]],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: true,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        pq_mode: PqConsensusMode::PqGasper8530,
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
    let policy = default_policy();
    let admin_policy = AdminPolicyV25 {
        threshold: 1,
        signers: vec![AdminKeyV25 {
            ed25519_pk: admin.verifying_key().to_bytes(),
            xmss: admin_xmss.map(|(pk, _, _, _)| pk.clone()),
        }],
    };
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id,
        network_class: NetworkClass::Mainnet,
        slots_per_epoch: 32,
        mode,
        epoch_lease: lease,
        admin_policy,
        policy,
        stage,
        expected_init_id,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).unwrap();
    let xmss_sig = admin_xmss.map(|(pk, seed, cache, leaf)| {
        let msg = init_v25_xmss_message(&init_id);
        tz_signer_core::crypto::xmss_v25::sign_from_seed_cache(seed, pk, cache, &msg, leaf).unwrap()
    });
    req.admin_signatures.push(AdminSignatureV25 {
        signer_index: 0,
        ed25519_sig: admin.sign(&init_id).to_bytes(),
        xmss_sig,
    });
    req
}

#[allow(dead_code)]
pub fn init_v5_engine_with(
    storage: MemoryStorage,
    admin: &SigningKey,
    chain_id: u64,
    mode: V5Mode,
    lease: EpochLease,
) -> SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock> {
    let mut eng = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x42; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let req = make_v5_init_req_full(
        admin,
        None,
        chain_id,
        mode,
        lease,
        InitStageV25::FullBootstrap,
        None,
    );
    eng.handle_init_v25(&req).unwrap();
    eng
}

pub type BoardCtx = ([u8; 32], [u8; 32]);

#[allow(dead_code)]
pub fn board_ctx<S: SecureStorage>(
    eng: &SignerEngine<S, DeterministicTestRng, TestMonotonicClock>,
) -> BoardCtx {
    let st = eng.handle_status_v25().unwrap();
    (st.device_attest_pk.unwrap(), st.init_id.unwrap())
}

pub fn make_v5_admin_frame_with_chain(
    ctx: BoardCtx,
    admin: &SigningKey,
    chain_id: u64,
    nonce: u64,
    xmss_sig: Option<LeanXmssV25Signature>,
    action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest = compute_admin_signing_digest_v6(
        &ctx.0,
        &ctx.1,
        &GVR,
        chain_id,
        NetworkClass::Mainnet,
        nonce,
        &raw_action,
    );
    let env = AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&digest).to_bytes(),
            xmss_sig,
        }],
    };
    encode_frame(&env).unwrap()
}

pub fn make_v5_admin_frame(
    ctx: BoardCtx,
    admin: &SigningKey,
    nonce: u64,
    action: &AdminActionV25,
) -> Vec<u8> {
    make_v5_admin_frame_with_chain(ctx, admin, CHAIN_ID, nonce, None, action)
}

#[allow(dead_code)]
pub fn valid_test_bls_pk(seed_byte: u8) -> [u8; 48] {
    let mut sk = [seed_byte; 32];
    sk[0] |= 1;
    tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&sk)
        .expect("valid test bls sk")
        .public_key()
        .expect("valid test bls pk")
}

#[allow(dead_code)]
pub fn make_pq_data(role: Erc8517Role, pk: &LeanXmssV25PublicKey) -> Eip8483PqDataV25 {
    let mut bytes = pk.as_bytes().to_vec();
    if role == Erc8517Role::Validator {
        bytes.extend_from_slice(&[0xD1; 40]);
    }
    Eip8483PqDataV25::try_from_slice(role, &bytes).unwrap()
}

#[allow(dead_code, clippy::too_many_arguments)]
pub fn gen_pop_register_pruned<S: SecureStorage>(
    eng: &mut SignerEngine<S, DeterministicTestRng, TestMonotonicClock>,
    admin: &SigningKey,
    nonce: &mut u64,
    slot_id: u8,
    log_lifetime: u8,
    mode: V5Mode,
    role: Erc8517Role,
    erc8517_account: Option<u32>,
    pop_leaf: Option<u32>,
) -> ValidatorPubkeyInfoV25 {
    let ctx = board_ctx(eng);
    *nonce += 1;
    let gen_frame = make_v5_admin_frame(
        ctx,
        admin,
        *nonce,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id,
            log_lifetime,
            mode,
            role,
            erc8517_account,
        }),
    );
    let AdminResponseV25::ValidatorGenerated(info) = eng.handle_admin_v25(&gen_frame).unwrap()
    else {
        panic!("expected ValidatorGenerated")
    };
    let bls_pk = info.bls_pk.unwrap_or_else(|| valid_test_bls_pk(slot_id.wrapping_add(11)));

    *nonce += 1;
    let pop_frame = make_v5_admin_frame(
        ctx,
        admin,
        *nonce,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id,
            bls_pk,
            pop_leaf,
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
            upper_path: None,
        }),
    );
    let AdminResponseV25::Eip8483PopSigned { signature, .. } =
        eng.handle_admin_v25(&pop_frame).unwrap()
    else {
        panic!("expected Eip8483PopSigned")
    };

    *nonce += 1;
    let reg_frame = make_v5_admin_frame(
        ctx,
        admin,
        *nonce,
        &AdminActionV25::RegisterValidator {
            validator: info.clone(),
            proof_of_possession: signature,
        },
    );
    assert!(matches!(
        eng.handle_admin_v25(&reg_frame).unwrap(),
        AdminResponseV25::ValidatorRegistered { slot_id: s, .. } if s == slot_id
    ));
    info
}

#[allow(dead_code)]
pub fn make_attestation_duty(slot: u64, source: u64, target: u64) -> V25ConsensusDuty {
    V25ConsensusDuty::Attestation {
        fork_info: make_fork_info(GVR),
        attestation: AttestationData {
            slot,
            index: 0,
            beacon_block_root: [0x22; 32],
            source: Checkpoint { epoch: source, root: [0x33; 32] },
            target: Checkpoint { epoch: target, root: [0x44; 32] },
        },
    }
}

pub fn make_block_duty(block_slot: u64, root_byte: u8) -> V25ConsensusDuty {
    V25ConsensusDuty::BlockProposal {
        fork_info: make_fork_info(GVR),
        header: BeaconBlockHeader {
            slot: block_slot,
            proposer_index: 0,
            parent_root: [0x11; 32],
            state_root: [0x22; 32],
            body_root: [root_byte; 32],
        },
    }
}

pub fn stage_ceremony_at_chunk_4095_tail(
    slot_id: u8,
    mode: V5Mode,
    role: Erc8517Role,
    seed: [u8; 32],
) -> (V25ProductionCeremony, Vec<[u8; 20]>) {
    let pp = lean_xmss_v25::production_public_param(&seed);
    let vrf_seed = (role == Erc8517Role::Validator).then_some([0x9Du8; 32]);
    let mut ceremony = V25ProductionCeremony::new(slot_id, mode, role, None, seed, vrf_seed);
    if let Some(ref mut vrf) = ceremony.vrf {
        // batch = 4_194_303 = (1<<22)-1 has all 22 bits set, so all 22 frontier slots are occupied.
        for (i, slot) in vrf.frontier.iter_mut().enumerate() {
            slot[0] = 0xD0;
            slot[1] = i as u8;
        }
        vrf.next_batch = 4_194_303;
    }
    for c in 0..4095u16 {
        let mut node = [0u8; 20];
        node[0] = 0xC0;
        node[18..20].copy_from_slice(&c.to_be_bytes());
        assert!(lean_xmss_v25::push_frontier_node(
            &pp,
            &mut ceremony.chunk_frontier,
            20,
            0,
            c,
            node,
        )
        .is_none());
    }
    ceremony.next_chunk = 4095;
    for s in 0..4092u16 {
        let mut node = [0u8; 20];
        node[0] = 0x5B;
        node[18..20].copy_from_slice(&s.to_be_bytes());
        assert!(lean_xmss_v25::push_frontier_node(
            &pp,
            &mut ceremony.subchunk_frontier,
            8,
            4095u32 << 12,
            s,
            node,
        )
        .is_none());
    }
    ceremony.next_subchunk = 4092;
    let mut upper_path = Vec::with_capacity(V25_UPPER_PATH_LEN);
    upper_path.extend_from_slice(&ceremony.subchunk_frontier[2..12]);
    upper_path.extend_from_slice(&ceremony.chunk_frontier[0..12]);
    assert_eq!(upper_path.len(), V25_UPPER_PATH_LEN);
    (ceremony, upper_path)
}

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
