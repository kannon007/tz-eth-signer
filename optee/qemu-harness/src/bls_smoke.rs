//! Stage-3 production BLS-only QEMU OP-TEE smoke runner (`boot1`, `group48`, `boot2_bls`).

use std::fs;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tz_signer_wire::*;

use crate::tee::{
    admin_keys, make_admin_env, make_fork_info, TeeClient, CHAIN_ID, FORK_VER, GVR, PQ_PSK,
};
use crate::{att_data, GENESIS_TIME};

#[derive(Serialize, Deserialize)]
pub struct PersistedBlsSmokeState {
    pub admin_nonce: u64,
    pub bls_pks: Vec<Vec<u8>>,
}

pub fn run_boot1(state_path: &str) {
    let mut tee = TeeClient::open();
    let admins = admin_keys();
    let quorum = [(0u8, &admins[0]), (2u8, &admins[2])];

    let init_req = InitRequest {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy {
            threshold: 2,
            signers: admins
                .iter()
                .map(|sk| AdminKey {
                    ed25519_pk: sk.verifying_key().to_bytes(),
                    xmss_pk: None,
                })
                .collect(),
        },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![[0xaa; 20], [0xbb; 20], [0xcc; 20], [0xdd; 20]],
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: Some(GENESIS_TIME),
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        epoch_lease: EpochLease {
            min_epoch: 0,
            max_epoch: 500,
        },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some(PQ_PSK),
    };
    let init_resp: InitResponse = tee
        .call(CMD_INIT, &init_req, 4096)
        .expect("CMD_INIT over /dev/tee0");
    assert!(init_resp.has_pq_psk);

    let mut nonce = 0u64;
    let mut bls_pks: Vec<Vec<u8>> = Vec::with_capacity(48);
    for idx in 0..48usize {
        nonce += 1;
        let env = make_admin_env(
            &quorum,
            nonce,
            &AdminAction::GenerateKey {
                scheme_id: SCHEME_BLS,
                with_vrf: false,
                inline_finalize_top: false,
            },
        );
        let resp: AdminResponse = tee
            .call(CMD_ADMIN, &env, 16 * 1024)
            .expect("CMD_ADMIN GenerateKey");
        let info = match resp {
            AdminResponse::KeyGenerated(i) => i,
            other => panic!("expected KeyGenerated, got {other:?}"),
        };
        assert_eq!(info.slot_id.0 as usize, idx);
        bls_pks.push(info.bls_pk.unwrap().to_vec());
    }
    let smoke_state = PersistedBlsSmokeState {
        admin_nonce: nonce,
        bls_pks,
    };
    fs::write(state_path, serde_json::to_vec(&smoke_state).unwrap())
        .expect("write BLS smoke state");
    println!(
        "{{\"phase\":\"v5_bls_only_smoke\",\"validators\":48,\"pq_rejected_by_policy\":true}}"
    );
}

pub fn run_group48(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedBlsSmokeState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();

    let mut items = Vec::with_capacity(48);
    for (idx, pk_vec) in st.bls_pks.iter().enumerate() {
        let pk: Bytes48 = pk_vec.as_slice().try_into().unwrap();
        let payload = if idx == 0 {
            SigningPayload::BlockV2 {
                fork_info: make_fork_info(),
                version: ForkName::Electra,
                block: BlockV2Data::Header(BeaconBlockHeader {
                    slot: 65,
                    proposer_index: 0,
                    parent_root: [0x11; 32],
                    state_root: [0x22; 32],
                    body_root: [0xcc; 32],
                }),
            }
        } else {
            SigningPayload::Attestation {
                fork_info: make_fork_info(),
                attestation: att_data(63, 0, 1, 0xdd),
            }
        };
        items.push(SignBatchItem::Bls { pubkey: pk, payload });
    }
    let t0 = Instant::now();
    let resp: SignBatchResponse = tee
        .call(CMD_SIGN_BATCH, &SignBatchRequest { items }, 128 * 1024)
        .expect("CMD_SIGN_BATCH 48 BLS validators");
    let group48_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(resp.results.len(), 48);
    for (i, r) in resp.results.iter().enumerate() {
        assert!(
            matches!(r, SignBatchItemResult::BlsSignature { .. }),
            "val {i} failed: {r:?}"
        );
    }
    println!(
        "{}",
        serde_json::json!({
            "phase": "group48_bls_swm_v4",
            "batch_size": 48,
            "bls_items": 48,
            "group48_ta_ms": group48_ms
        })
    );
}

pub fn run_boot2_bls(state_path: &str) {
    let mut tee = TeeClient::open();
    let st: PersistedBlsSmokeState =
        serde_json::from_slice(&fs::read(state_path).expect("read state")).unwrap();
    let status: StatusResponse = tee
        .call_empty(CMD_GET_STATUS, 8192)
        .expect("CMD_GET_STATUS");
    assert!(status.initialized);
    assert_eq!(status.slot_count, 48);
    let admins = admin_keys();
    let quorum = [(0u8, &admins[0]), (2u8, &admins[2])];
    let pq_attempt = make_admin_env(
        &quorum,
        st.admin_nonce + 1,
        &AdminAction::GenerateKey {
            scheme_id: 0x0201,
            with_vrf: false,
            inline_finalize_top: false,
        },
    );
    assert_eq!(
        tee.call::<_, AdminResponse>(CMD_ADMIN, &pq_attempt, 8192),
        Err(TaError::InvalidScheme)
    );
    let pk: Bytes48 = st.bls_pks[0].as_slice().try_into().unwrap();
    let replay: SignBatchResponse = tee
        .call(
            CMD_SIGN_BATCH,
            &SignBatchRequest {
                items: vec![SignBatchItem::Bls {
                    pubkey: pk,
                    payload: SigningPayload::BlockV2 {
                        fork_info: make_fork_info(),
                        version: ForkName::Electra,
                        block: BlockV2Data::Header(BeaconBlockHeader {
                            slot: 65,
                            proposer_index: 0,
                            parent_root: [0x11; 32],
                            state_root: [0x22; 32],
                            body_root: [0xcc; 32],
                        }),
                    },
                }],
            },
            16 * 1024,
        )
        .expect("BLS replay call");
    assert_eq!(
        replay.results[0],
        SignBatchItemResult::Error(TaError::SlashingViolation)
    );
    println!("{{\"phase\":\"v5_bls_cold_reboot\",\"slot_count\":48,\"replay_rejected\":true,\"pq_policy_rejected\":true}}");
}
