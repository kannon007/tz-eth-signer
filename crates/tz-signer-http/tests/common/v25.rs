#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
#![allow(dead_code)]

//! Shared V5 Clean-Slate test helpers for `tz-signer-http` integration tests.

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminSignatureV25,
    InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode};
use tz_signer_wire::pq_v25_ext::Eip8483PqDataV25;
use tz_signer_wire::{
    encode_frame, EpochLease, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode,
};

use super::{CAPELLA_FV, CHAIN_ID, FEE_RECIPIENT, GFV, GVR};

pub fn test_v5_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some(CAPELLA_FV),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![FEE_RECIPIENT],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: true,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

pub fn make_v5_init_request(admin: &SigningKey) -> ([u8; 32], InitRequestV25) {
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR,
        genesis_fork_version: GFV,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        slots_per_epoch: 32,
        mode: V5Mode::Orbit,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 10_000 },
        admin_policy: AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 {
                ed25519_pk: admin.verifying_key().to_bytes(),
                xmss: None,
            }],
        },
        policy: test_v5_policy(),
        stage: InitStageV25::FullBootstrap,
        expected_init_id: None,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).unwrap();
    req.admin_signatures.push(AdminSignatureV25 {
        signer_index: 0,
        ed25519_sig: admin.sign(&init_id).to_bytes(),
        xmss_sig: None,
    });
    (init_id, req)
}

pub fn sign_v5_admin(
    dev_pk: &[u8; 32],
    init_id: &[u8; 32],
    sk: &SigningKey,
    nonce: u64,
    action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest = compute_admin_signing_digest_v6(
        dev_pk,
        init_id,
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
        &raw_action,
    );
    let env = AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: sk.sign(&digest).to_bytes(),
            xmss_sig: None,
        }],
    };
    encode_frame(&env).unwrap()
}

pub fn make_v5_pq_data(role: Erc8517Role, pk: &LeanXmssV25PublicKey) -> Eip8483PqDataV25 {
    let mut bytes = pk.as_bytes().to_vec();
    if role == Erc8517Role::Validator {
        bytes.extend_from_slice(&[0xD1; 40]);
    }
    Eip8483PqDataV25::try_from_slice(role, &bytes).unwrap()
}
