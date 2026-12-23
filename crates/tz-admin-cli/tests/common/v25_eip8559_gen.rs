#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Deterministic public-test-key generator for canonical Hoodi EIP-8559 Draft v6 vectors.

use ed25519_dalek::{Signer as _, SigningKey};
use tz_admin_cli::eip8559_v6_json::build_eip8559_v6_document;
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v5, compute_init_id_v5_for_request,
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
    Eip8483PqDataV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25, SignEip8483PopV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::{
    encode_frame, AttestationData, Checkpoint, EpochLease, Fork, ForkInfo, NetworkClass,
    NetworkPreset, PolicyConfig, PqConsensusMode, Root, Version,
};

pub const HOODI_GVR_HEX: &str =
    "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f";
pub const HOODI_CHAIN_ID: u64 = 560_048;
pub const HOODI_GFV: Version = [0x10, 0x00, 0x09, 0x10];

fn sign_admin_raw(
    admin: &SigningKey,
    gvr: &Root,
    chain_id: u64,
    net: NetworkClass,
    nonce: u64,
    action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest = compute_admin_signing_digest_v5(gvr, chain_id, net, nonce, &raw_action);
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

/// Deterministic public-test-key generator producing `(earlier_json, frozen_json, seed, bls_sk, dev_pk)`.
pub fn build_real_hoodi_vectors() -> (String, String, [u8; 32], [u8; 32], [u8; 32]) {
    let gvr = parse_hex_fixed::<32>(HOODI_GVR_HEX, "hoodi_gvr").unwrap();
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x59; 32]),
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

    let AdminResponseV25::ValidatorGenerated(info) = eng
        .handle_admin_v25(&sign_admin_raw(
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            1,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 0,
                log_lifetime: 6,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: Some(0),
            }),
        ))
        .unwrap()
    else {
        panic!("expected ValidatorGenerated")
    };
    let pk = info.xmss_pk.clone().unwrap();
    let mut pq_bytes = pk.as_bytes().to_vec();
    pq_bytes.extend_from_slice(&[0xD1; 40]);
    let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } = eng
        .handle_admin_v25(&sign_admin_raw(
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            2,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 0,
                role: Erc8517Role::Validator,
                pq_data: Eip8483PqDataV25::try_from_slice(Erc8517Role::Validator, &pq_bytes)
                    .unwrap(),
                pop_leaf: Some(0),
                chain_id: HOODI_CHAIN_ID,
                genesis_validators_root: gvr,
                contract_domain: [0x5A; 32],
                bls_pk: info.bls_pk,
                erc8517_account: Some(0),
                upper_path: None,
            }),
        ))
        .unwrap()
    else {
        panic!("expected PoP")
    };
    eng.handle_admin_v25(&sign_admin_raw(
        &admin,
        &gvr,
        HOODI_CHAIN_ID,
        NetworkClass::Testnet,
        3,
        &AdminActionV25::RegisterValidator { validator: info, proof_of_possession: pop_sig },
    ))
    .unwrap();

    let fk = ForkInfo {
        fork: Fork { previous_version: HOODI_GFV, current_version: HOODI_GFV, epoch: 0 },
        genesis_validators_root: gvr,
    };
    eng.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0),
        leaf_index: Some(1),
        duty: V25ConsensusDuty::BlockProposal { fork_info: fk, block_slot: 32, block_root: [0x20; 32] },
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
    let earlier_resp: Eip8559ExportResponseV25 = eng
        .handle_eip8559_export_v25(&sign_admin_raw(
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            4,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: false,
                transfer_id: None,
            }),
        ))
        .unwrap();

    // Advance monotonic clock past 1 epoch (384s) before signing slot 64 & att (1 -> 2).
    eng.clock().advance_ms(400_000);
    eng.handle_sign_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0),
        leaf_index: Some(3),
        duty: V25ConsensusDuty::BlockProposal { fork_info: fk, block_slot: 64, block_root: [0x40; 32] },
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
    let frozen_resp: Eip8559ExportResponseV25 = eng
        .handle_eip8559_export_v25(&sign_admin_raw(
            &admin,
            &gvr,
            HOODI_CHAIN_ID,
            NetworkClass::Testnet,
            5,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                transfer_id: Some([0x85; 32]),
            }),
        ))
        .unwrap();

    let vslot = eng.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
    let earlier_json =
        serde_json::to_string_pretty(&build_eip8559_v6_document(&earlier_resp)).unwrap() + "\n";
    let frozen_json =
        serde_json::to_string_pretty(&build_eip8559_v6_document(&frozen_resp)).unwrap() + "\n";
    (earlier_json, frozen_json, vslot.xmss_seed.unwrap(), vslot.bls_sk.unwrap(), dev_pk)
}
