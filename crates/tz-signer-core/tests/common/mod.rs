//! Core shared helpers used by every `tz-signer-core` Stage 2 / V4.1 integration test.

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth;
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::*;

pub const GVR: Root = [0x11; 32];
pub const FORK_VER: Version = [0x01, 0x00, 0x00, 0x00];
pub const CHAIN_ID: u64 = 1;
pub const PQ_PSK: Bytes32 = [0x77; 32];

pub type TestEngine = SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>;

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

pub fn make_admin_env(
    ed_sk: &SigningKey,
    nonce: u64,
    network_class: NetworkClass,
    action: &AdminAction,
) -> AdminCommandEnvelope {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest =
        admin_auth::compute_admin_signing_digest(&GVR, CHAIN_ID, network_class, nonce, &raw_action);
    let ed_sig = ed_sk.sign(&digest).to_bytes();
    AdminCommandEnvelope {
        nonce,
        raw_action,
        signatures: vec![AdminSignature {
            signer_index: 0,
            ed25519_sig: ed_sig,
            xmss_sig: None,
        }],
    }
}

pub fn default_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![[0xaa; 20]],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

pub fn init_engine_with_policy(
    ed_sk: &SigningKey,
    network_class: NetworkClass,
    lease: EpochLease,
    policy: PolicyConfig,
) -> TestEngine {
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x42; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let req = InitRequest {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class,
        admin_policy: AdminPolicy {
            threshold: 1,
            signers: vec![AdminKey {
                ed25519_pk: ed_sk.verifying_key().to_bytes(),
                xmss_pk: None,
            }],
        },
        policy,
        epoch_lease: lease,
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    };
    eng.handle_init(&req).unwrap();
    eng
}

pub fn init_engine(
    ed_sk: &SigningKey,
    network_class: NetworkClass,
    lease: EpochLease,
) -> TestEngine {
    init_engine_with_policy(ed_sk, network_class, lease, default_policy())
}

pub fn xmss_batch_item(
    slot_id: ValidatorSlotId,
    duty: PqDutyPayload,
    witness: XmssWitness,
    c_offset: u32,
    expected_leaf_index: Option<u32>,
) -> SignBatchItem {
    SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
        slot_id,
        duty,
        witness,
        c_offset,
        expected_leaf_index,
    }))
}
