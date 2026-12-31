#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Deterministic public-test-key generator for canonical Hoodi EIP-8559 Draft v6 vectors:
//! - `earlier_unfrozen_v6.json` (Validator stopped-slot non-frozen export at leaf 2)
//! - `frozen_handover_v6.json` (same Validator sole active slot frozen export at leaf 4)
//! - `builder_stopped_v6.json` (Builder stopped-slot non-frozen export with empty block/att arrays)

use ed25519_dalek::{Signer as _, SigningKey};
use tz_admin_cli::eip8559_v6_json::{
    build_eip8559_v6_board_document, build_eip8559_v6_document, build_eip8559_v6_document_for_role,
};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::parse_hex_fixed;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, V25ConsensusDuty, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25, SignEip8483PopV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::Eip8559BoardFreezeRequestV25;
use tz_signer_wire::{
    encode_frame, AttestationData, BeaconBlockHeader, Checkpoint, EpochLease, Fork, ForkInfo,
    NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode, Root, Version, VoluntaryExit,
};

pub const HOODI_GVR_HEX: &str =
    "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f";
pub const HOODI_CHAIN_ID: u64 = 560_048;
pub const HOODI_GFV: Version = [0x10, 0x00, 0x09, 0x10];
pub const HOODI_BOARD_B_RNG_SEED: [u8; 32] = [0x77; 32];
pub const HOODI_TARGET_NONCE: [u8; 32] = [0x85; 32];

pub struct RealHoodiVectors {
    pub earlier_json: String,
    pub frozen_json: String,
    pub builder_json: String,
    pub multislot_json: String,
    pub seed: [u8; 32],
    pub bls_sk: [u8; 32],
    pub vrf_seed: [u8; 32],
    pub dev_pk: [u8; 32],
    pub target_dev_pk: [u8; 32],
}

fn valid_builder_bls_pk(slot_id: u8) -> [u8; 48] {
    let mut sk = [0x61u8.wrapping_add(slot_id); 32];
    sk[0] |= 1;
    tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&sk)
        .unwrap()
        .public_key()
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn sign_admin_raw(
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admin: &SigningKey,
    gvr: &Root,
    chain_id: u64,
    net: NetworkClass,
    nonce: u64,
    action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest =
        compute_admin_signing_digest_v6(dev_pk, init_id, gvr, chain_id, net, nonce, &raw_action);
    encode_frame(&AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&digest).to_bytes(),
            xmss_sig: None,
        }],
    })
    .unwrap()
}

fn init_hoodi_engine(
    rng_seed: [u8; 32],
    admin: &SigningKey,
    gvr: Root,
) -> (
    SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    [u8; 32],
    [u8; 32],
) {
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new(rng_seed),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let mut init = InitRequestV25 {
        genesis_validators_root: gvr,
        genesis_fork_version: HOODI_GFV,
        chain_id: HOODI_CHAIN_ID,
        network_class: NetworkClass::Testnet,
        slots_per_epoch: 32,
        mode: V5Mode::Orbit,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
        admin_policy: AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 {
                ed25519_pk: admin.verifying_key().to_bytes(),
                xmss: None,
            }],
        },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some([0x30, 0x00, 0x09, 0x10]),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![[0xaa; 20]],
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: true,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: None,
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        stage: InitStageV25::FullBootstrap,
        expected_init_id: None,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&init).unwrap();
    init.admin_signatures.push(AdminSignatureV25 {
        signer_index: 0,
        ed25519_sig: admin.sign(&init_id).to_bytes(),
        xmss_sig: None,
    });
    let dev_pk = eng.handle_init_v25(&init).unwrap().device_attest_pk.unwrap();
    (eng, dev_pk, init_id)
}

#[allow(clippy::too_many_arguments)]
fn provision_slot(
    eng: &mut SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admin: &SigningKey,
    gvr: Root,
    nonce: &mut u64,
    slot_id: u8,
    mode: V5Mode,
    role: Erc8517Role,
) {
    *nonce += 1;
    let AdminResponseV25::ValidatorGenerated(info) = eng
        .handle_admin_v25(&sign_admin_raw(
            dev_pk, init_id, admin, &gvr, HOODI_CHAIN_ID, NetworkClass::Testnet, *nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id, log_lifetime: 6, mode, role, erc8517_account: Some(u32::from(slot_id)),
            }),
        ))
        .unwrap()
    else { panic!("expected ValidatorGenerated") };
    let bls_pk = info.bls_pk.unwrap_or_else(|| valid_builder_bls_pk(slot_id));
    *nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } = eng
        .handle_admin_v25(&sign_admin_raw(
            dev_pk, init_id, admin, &gvr, HOODI_CHAIN_ID, NetworkClass::Testnet, *nonce,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id, bls_pk, pop_leaf: Some(0), chain_id: HOODI_CHAIN_ID,
                genesis_validators_root: gvr, upper_path: None,
            }),
        ))
        .unwrap()
    else { panic!("expected PoP") };
    *nonce += 1;
    eng.handle_admin_v25(&sign_admin_raw(
        dev_pk, init_id, admin, &gvr, HOODI_CHAIN_ID, NetworkClass::Testnet, *nonce,
        &AdminActionV25::RegisterValidator { validator: info, proof_of_possession: pop_sig },
    ))
    .unwrap();
}

fn provision_slot0(
    eng: &mut SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>,
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admin: &SigningKey,
    gvr: Root,
    role: Erc8517Role,
) {
    let mut n = 0u64;
    provision_slot(eng, dev_pk, init_id, admin, gvr, &mut n, 0, V5Mode::Orbit, role);
}

/// Deterministic public-test-key generator producing Validator earlier/frozen and Builder vectors.
pub fn build_real_hoodi_vectors() -> RealHoodiVectors {
    let gvr = parse_hex_fixed::<32>(HOODI_GVR_HEX, "hoodi_gvr").unwrap();
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let (mut eng, dev_pk, init_id) = init_hoodi_engine([0x59; 32], &admin, gvr);
    provision_slot0(&mut eng, &dev_pk, &init_id, &admin, gvr, Erc8517Role::Validator);

    let fk = ForkInfo {
        fork: Fork { previous_version: HOODI_GFV, current_version: HOODI_GFV, epoch: 0 },
        genesis_validators_root: gvr,
    };
    let mk_hdr = |slot: u64, body_b: u8| BeaconBlockHeader {
        slot,
        proposer_index: 0,
        parent_root: [0x11; 32],
        state_root: [0x22; 32],
        body_root: [body_b; 32],
    };
    eng.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0),
        leaf_index: Some(1),
        duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: mk_hdr(32, 0x20) },
        upper_path: None,
    })
    .unwrap();
    eng.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0),
        leaf_index: Some(2),
        duty: V25ConsensusDuty::Attestation {
            fork_info: fk,
            attestation: AttestationData {
                slot: 32,
                index: 0,
                beacon_block_root: [0x21; 32],
                source: Checkpoint { epoch: 0, root: [0x22; 32] },
                target: Checkpoint { epoch: 1, root: [0x23; 32] },
            },
        },
        upper_path: None,
    })
    .unwrap();

    // Clone MemoryStorage at leaf-2 state, explicitly disable slot 0, and export legally stopped!
    let mut eng_earlier = SignerEngine::open(
        eng.storage().clone(),
        DeterministicTestRng::new([0x5B; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    eng_earlier
        .handle_admin_v25(&sign_admin_raw(
            &dev_pk,
            &init_id,
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            4,
            &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        ))
        .unwrap();
    let earlier_resp: Eip8559ExportResponseV25 = eng_earlier
        .handle_eip8559_export_v25(&sign_admin_raw(
            &dev_pk,
            &init_id,
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            5,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
        ))
        .unwrap();

    // Deterministic replacement Board B device_attest_pk bound into frozen_handover_v6.json.
    let (_, target_dev_pk, _) = init_hoodi_engine(HOODI_BOARD_B_RNG_SEED, &admin, gvr);

    // Advance monotonic clock past 1 epoch (384s) before signing slot 64 & att (1 -> 2), then freeze.
    eng.clock().advance_ms(400_000);
    eng.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0),
        leaf_index: Some(3),
        duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: mk_hdr(64, 0x40) },
        upper_path: None,
    })
    .unwrap();
    eng.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0),
        leaf_index: Some(4),
        duty: V25ConsensusDuty::Attestation {
            fork_info: fk,
            attestation: AttestationData {
                slot: 64,
                index: 0,
                beacon_block_root: [0x41; 32],
                source: Checkpoint { epoch: 1, root: [0x42; 32] },
                target: Checkpoint { epoch: 2, root: [0x43; 32] },
            },
        },
        upper_path: None,
    })
    .unwrap();
    let (seed, bls_sk, vrf_seed) = {
        let vslot = eng.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
        (vslot.xmss_seed.unwrap(), vslot.bls_sk.unwrap(), vslot.vrf_seed.unwrap())
    };
    let frozen_resp: Eip8559ExportResponseV25 = eng
        .handle_eip8559_export_v25(&sign_admin_raw(
            &dev_pk,
            &init_id,
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            4,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                target_device_pk: Some(target_dev_pk),
                target_nonce: Some(HOODI_TARGET_NONCE),
            }),
        ))
        .unwrap();

    // Builder stopped-slot vector: PoP leaf 0 + 2 VoluntaryExit leaves (1, 2), empty blocks/atts.
    let (mut eng_b, dev_pk_b, init_id_b) = init_hoodi_engine([0x5A; 32], &admin, gvr);
    provision_slot0(&mut eng_b, &dev_pk_b, &init_id_b, &admin, gvr, Erc8517Role::Builder);
    for (leaf, epoch) in [(1u32, 1u64), (2u32, 2u64)] {
        if leaf > 1 {
            eng_b.clock().advance_ms(400_000);
        }
        eng_b
            .handle_sign_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(0),
                leaf_index: Some(leaf),
                duty: V25ConsensusDuty::VoluntaryExit {
                    fork_info: fk,
                    voluntary_exit: VoluntaryExit { epoch, validator_index: 1 },
                },
                upper_path: None,
            })
            .unwrap();
    }
    eng_b
        .handle_admin_v25(&sign_admin_raw(
            &dev_pk_b,
            &init_id_b,
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            4,
            &AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }),
        ))
        .unwrap();
    let builder_resp: Eip8559ExportResponseV25 = eng_b
        .handle_eip8559_export_v25(&sign_admin_raw(
            &dev_pk_b,
            &init_id_b,
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            5,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                target_device_pk: None,
                target_nonce: None,
            }),
        ))
        .unwrap();

    // Multi-slot whole-board frozen #13059 vector (Orbit Validator + Orbit Builder + Fixed Validator).
    let (mut eng_m, dev_pk_m, init_id_m) = init_hoodi_engine([0x5C; 32], &admin, gvr);
    let mut nm = 0u64;
    provision_slot(&mut eng_m, &dev_pk_m, &init_id_m, &admin, gvr, &mut nm, 0, V5Mode::Orbit, Erc8517Role::Validator);
    provision_slot(&mut eng_m, &dev_pk_m, &init_id_m, &admin, gvr, &mut nm, 1, V5Mode::Orbit, Erc8517Role::Builder);
    provision_slot(&mut eng_m, &dev_pk_m, &init_id_m, &admin, gvr, &mut nm, 2, V5Mode::Fixed, Erc8517Role::Validator);
    eng_m.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0), leaf_index: Some(1),
        duty: V25ConsensusDuty::BlockProposal { fork_info: fk, header: mk_hdr(32, 0x20) }, upper_path: None,
    }).unwrap();
    eng_m.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(1), leaf_index: Some(1),
        duty: V25ConsensusDuty::VoluntaryExit { fork_info: fk, voluntary_exit: VoluntaryExit { epoch: 1, validator_index: 1 } },
        upper_path: None,
    }).unwrap();
    nm += 1;
    let AdminResponseV25::Eip8559BoardFrozen(board_resp) = eng_m
        .handle_admin_v25(&sign_admin_raw(
            &dev_pk_m, &init_id_m, &admin, &gvr, HOODI_CHAIN_ID, NetworkClass::Testnet, nm,
            &AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
                target_device_pk: target_dev_pk, target_nonce: HOODI_TARGET_NONCE,
            }),
        ))
        .unwrap()
    else { panic!("expected Eip8559BoardFrozen") };
    let multislot_doc = build_eip8559_v6_board_document(&board_resp).unwrap();
    let multislot_json = serde_json::to_string_pretty(&multislot_doc).unwrap() + "\n";

    let earlier_json =
        serde_json::to_string_pretty(&build_eip8559_v6_document(&earlier_resp)).unwrap() + "\n";
    let frozen_json =
        serde_json::to_string_pretty(&build_eip8559_v6_document(&frozen_resp)).unwrap() + "\n";
    let builder_doc =
        build_eip8559_v6_document_for_role(&builder_resp, Erc8517Role::Builder).unwrap();
    let builder_json = serde_json::to_string_pretty(&builder_doc).unwrap() + "\n";
    RealHoodiVectors {
        earlier_json,
        frozen_json,
        builder_json,
        multislot_json,
        seed,
        bls_sk,
        vrf_seed,
        dev_pk,
        target_dev_pk,
    }
}
