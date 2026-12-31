#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Shared zero-mock V5 Clean-Slate core test helpers (`<= 200` lines).

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request, init_v25_xmss_message,
};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::{SecureStorage, SignerEngine};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, LeanXmssV25Signature,
    V25ConsensusDuty, V5Mode, ValidatorPubkeyInfoV25,
};
use tz_signer_wire::pq_v25_ext::{Eip8483PqDataV25, SignEip8483PopV25};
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
