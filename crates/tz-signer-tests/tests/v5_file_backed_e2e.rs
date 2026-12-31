#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! End-to-end real filesystem (`FileBackedStorage`) V5 Clean-Slate cold-reboot verification.

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_core::SignerEngine;
use tz_signer_tests::{DeterministicTestRng, FileBackedStorage, TestMonotonicClock};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, V25ConsensusDuty, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, Eip8483PqDataV25, Eip8559ExportRequestV25, SignEip8483PopV25, SignV25Request,
    StorageFaultV25, ValidatorTargetV25,
};
use tz_signer_wire::*;

const GVR: Root = [0x22; 32];
const FORK_VER: Version = [0x01, 0, 0, 0];
const CHAIN_ID: u64 = 1;

fn sign_admin(
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    admin: &SigningKey,
    nonce: u64,
    action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let dig = compute_admin_signing_digest_v6(
        dev_pk, init_id, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw_action,
    );
    encode_frame(&AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: admin.sign(&dig).to_bytes(),
            xmss_sig: None,
        }],
    })
    .unwrap()
}

#[test]
fn file_backed_v5_bootstrap_sign_cold_reboot_and_freeze_tombstone() {
    let admin = SigningKey::from_bytes(&[0x77; 32]);
    let mut storage = FileBackedStorage::new_temp("v5_e2e");
    storage.keep_on_drop();
    let dir = storage.dir();

    let mut eng = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x88; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let mut init = InitRequestV25 {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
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
            capella_fork_version: Some([3, 0, 0, 0]),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![],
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
    let init_resp = eng.handle_init_v25(&init).unwrap();
    assert_eq!(init_resp.boot_state, BootStateV25::P5Sealed);
    let dev_pk = init_resp.device_attest_pk.unwrap();

    let AdminResponseV25::ValidatorGenerated(info) = eng
        .handle_admin_v25(&sign_admin(
            &dev_pk,
            &init_id,
            &admin,
            1,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 0,
                log_lifetime: 4,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: Some(0),
            }),
        ))
        .unwrap()
    else {
        panic!()
    };
    let pk = info.xmss_pk.clone().unwrap();
    let mut pq_bytes = pk.as_bytes().to_vec();
    pq_bytes.extend_from_slice(&[0x55; 40]);
    let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng
        .handle_admin_v25(&sign_admin(
            &dev_pk,
            &init_id,
            &admin,
            2,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 0,
                role: Erc8517Role::Validator,
                pq_data: Eip8483PqDataV25::try_from_slice(Erc8517Role::Validator, &pq_bytes).unwrap(),
                pop_leaf: Some(0),
                chain_id: CHAIN_ID,
                genesis_validators_root: GVR,
                contract_domain: [0x33; 32],
                bls_pk: info.bls_pk,
                erc8517_account: Some(0),
                upper_path: None,
            }),
        ))
        .unwrap()
    else {
        panic!()
    };
    eng.handle_admin_v25(&sign_admin(
        &dev_pk,
        &init_id,
        &admin,
        3,
        &AdminActionV25::RegisterValidator {
            validator: info,
            proof_of_possession: signature,
        },
    ))
    .unwrap();
    drop(eng);

    // Cold reopen from real disk directory, sign block, then freeze-for-handover!
    let mut eng = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir.clone(), false),
        DeterministicTestRng::new([0x89; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let sig = eng
        .handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Pubkey(pk.clone()),
            leaf_index: Some(1),
            duty: V25ConsensusDuty::BlockProposal {
                fork_info: ForkInfo {
                    fork: Fork {
                        previous_version: FORK_VER,
                        current_version: FORK_VER,
                        epoch: 0,
                    },
                    genesis_validators_root: GVR,
                },
                header: BeaconBlockHeader {
                    slot: 4,
                    proposer_index: 0,
                    parent_root: [0x11; 32],
                    state_root: [0x22; 32],
                    body_root: [0xAA; 32],
                },
            },
            upper_path: None,
        })
        .unwrap();
    assert_eq!(sig.leaf_index, 1);

    let target_pk = SigningKey::from_bytes(&[0xBC; 32]).verifying_key().to_bytes();
    let frozen = eng
        .handle_eip8559_export_v25(&sign_admin(
            &dev_pk,
            &init_id,
            &admin,
            4,
            &AdminActionV25::Eip8559Export(Eip8559ExportRequestV25 {
                slot_id: 0,
                freeze_for_handover: true,
                target_device_pk: Some(target_pk),
                target_nonce: Some([0xBB; 32]),
            }),
        ))
        .unwrap();
    assert!(frozen.frozen && frozen.revocation_receipt.is_some());
    drop(eng);

    // Final cold reopen cleans up temp dir on drop and confirms permanent F3 RevokedTombstone!
    let reopened = SignerEngine::open(
        FileBackedStorage::reopen_dir(dir, true),
        DeterministicTestRng::new([0x8A; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let st = reopened.handle_status_v25().unwrap();
    assert_eq!(st.boot_state, BootStateV25::F3);
    assert_eq!(st.storage_fault, Some(StorageFaultV25::RevokedTombstone));
}
