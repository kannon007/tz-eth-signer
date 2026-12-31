#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Zero-mock end-to-end tests for the standard Web3Signer / Lodestar Remote Signing API:
//! - `GET /api/v1/eth2/publicKeys?scheme=bls|leanxmss` (+ unknown scheme `400` + disabled `404`)
//! - `POST /api/v1/eth2/sign/{40B_pubkey}` across all 6 Izar consensus duties + `VOLUNTARY_EXIT` + `PQ_VRF_PROOF`
//! - `POST /api/v1/v25/vrf/{40B_pubkey}`
//! - Strict Validator vs Builder role matrix, `signingRoot` cross-verification, dual `Accept` headers
//! - `b = 32` automatic leaf prediction + `.tzw5` / `.tzvr5` local witness load & zero-SMC corrupt eviction

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_core::crypto::{lean_vrf, xmss_v25};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::ledger::storage::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, HttpServerConfig};
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
use tz_signer_http::v25_vrf_witness::{fold_vrf_upper_path, Tzvr5WitnessFile};
use tz_signer_http::v25_witness::{fold_v25_upper_path, Tzw5WitnessFile};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25Signature, V5Mode,
    V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{PromoteProductionCeremonyV25, SignEip8483PopV25};
use tz_signer_wire::{
    encode_frame, EpochLease, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode,
};

const GVR: [u8; 32] = [0x11; 32];
const FORK_VER: [u8; 4] = [0x09, 0x00, 0x00, 0x00];
const CHAIN_ID: u64 = 1;

struct CountingTransport<T> {
    inner: T,
    calls: AtomicU64,
}
impl<T: TeeTransport> TeeTransport for CountingTransport<T> {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.invoke(cmd_id, input_frame)
    }
}

async fn http_req(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    accept: &str,
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: {accept}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8(buf).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let ct = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
        .map(|l| l.split_once(':').unwrap().1.trim().to_string())
        .unwrap_or_default();
    (status, ct, resp_body.to_string())
}

fn sign_adm(dev_pk: &[u8; 32], init_id: &[u8; 32], admin: &SigningKey, nonce: u64, act: &AdminActionV25) -> Vec<u8> {
    let raw = postcard::to_allocvec(act).unwrap();
    let d = compute_admin_signing_digest_v6(dev_pk, init_id, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw);
    encode_frame(&AdminCommandEnvelopeV25 {
        nonce, raw_action: raw,
        signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&d).to_bytes(), xmss_sig: None }],
    }).unwrap()
}

fn valid_bls_pk(seed_b: u8) -> [u8; 48] {
    let mut sk = [seed_b; 32];
    sk[0] |= 1;
    tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&sk).unwrap().public_key().unwrap()
}

fn fork_info_json() -> Value {
    json!({
        "fork": {
            "previous_version": encode_hex_0x(&FORK_VER),
            "current_version": encode_hex_0x(&FORK_VER),
            "epoch": "0"
        },
        "genesis_validators_root": encode_hex_0x(&GVR)
    })
}

fn sample_envelope_json(builder_index: &str, version: &str) -> Value {
    let zero32 = encode_hex_0x(&[0u8; 32]);
    let zero20 = encode_hex_0x(&[0xaa; 20]);
    let zero256 = encode_hex_0x(&[0u8; 256]);
    let reqs = match version {
        "GLOAS" => json!({ "deposits": [], "withdrawals": [], "consolidations": [], "builder_deposits": [], "builder_exits": [] }),
        "HEZE" => json!({ "deposits": [], "withdrawals": [], "consolidations": [], "builder_deposits": [], "builder_exits": [], "validator_pq_registrations": [], "builder_pq_registrations": [] }),
        _ => json!({ "deposits": [], "withdrawals": [], "consolidations": [], "legacy_builder_deposits": [], "builder_exits": [], "validator_pq_registrations": [], "builder_pq_registrations": [], "validator_deposits": [], "builder_deposits": [] }),
    };
    json!({
        "type": "EXECUTION_PAYLOAD_ENVELOPE",
        "fork_info": fork_info_json(),
        "execution_payload_envelope": {
            "version": version,
            "data": {
                "payload": {
                    "parent_hash": zero32, "fee_recipient": zero20, "state_root": zero32,
                    "receipts_root": zero32, "logs_bloom": zero256, "prev_randao": zero32,
                    "block_number": "10", "gas_limit": "30000000", "gas_used": "1000000",
                    "timestamp": "1700000000", "extra_data": "0x", "base_fee_per_gas": "1000000000",
                    "block_hash": encode_hex_0x(&[0x77; 32]), "transactions": [], "withdrawals": [],
                    "blob_gas_used": "0", "excess_blob_gas": "0", "block_access_list": "0x",
                    "slot_number": "32"
                },
                "execution_requests": reqs,
                "builder_index": builder_index,
                "beacon_block_root": encode_hex_0x(&[0x55; 32]),
                "parent_beacon_block_root": encode_hex_0x(&[0x44; 32])
            }
        }
    })
}

fn unhex_sig(s: &str) -> LeanXmssV25Signature {
    let b = hex::decode(s.trim_start_matches("0x")).unwrap();
    LeanXmssV25Signature::try_from_slice(&b).unwrap()
}

#[tokio::test]
async fn remote_api_all_6_izar_duties_vrf_role_matrix_accept_and_b32_auto_witness() {
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x42; 32]),
        TestMonotonicClock::new(100_000),
    ).unwrap();
    let mut init = InitRequestV25 {
        genesis_validators_root: GVR, genesis_fork_version: FORK_VER, chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet, slots_per_epoch: 32, mode: V5Mode::Orbit,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
        admin_policy: AdminPolicyV25 { threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: None }] },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet, capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: false, fee_recipient_allowlist: vec![[0xaa; 20]],
            max_gas_limit: 36_000_000, allow_voluntary_exit: true, allow_deposit: false,
            allow_builder_request_auth: false, genesis_time: None, pq_mode: PqConsensusMode::PqGasper8530,
        },
        stage: InitStageV25::FullBootstrap, expected_init_id: None, admin_signatures: Vec::new(), pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&init).unwrap();
    init.admin_signatures.push(AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&init_id).to_bytes(), xmss_sig: None });
    let dev_pk = eng.handle_init_v25(&init).unwrap().device_attest_pk.unwrap();

    // Slot 0: Validator (b=6), Slot 1: Builder (b=6)
    let mut nonce = 0u64;
    let mut prov = |eng: &mut SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>, sid: u8, role: Erc8517Role| {
        nonce += 1;
        let AdminResponseV25::ValidatorGenerated(info) = eng.handle_admin_v25(&sign_adm(
            &dev_pk, &init_id, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: sid, log_lifetime: 6, mode: V5Mode::Orbit, role, erc8517_account: Some(u32::from(sid)),
            }),
        )).unwrap() else { panic!() };
        let bls = info.bls_pk.unwrap_or_else(|| valid_bls_pk(sid + 10));
        nonce += 1;
        let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng.handle_admin_v25(&sign_adm(
            &dev_pk, &init_id, &admin, nonce, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: sid, bls_pk: bls, pop_leaf: Some(0), chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
            }),
        )).unwrap() else { panic!() };
        nonce += 1;
        eng.handle_admin_v25(&sign_adm(
            &dev_pk, &init_id, &admin, nonce, &AdminActionV25::RegisterValidator { validator: info.clone(), proof_of_possession: signature },
        )).unwrap();
        info
    };
    let val_info = prov(&mut eng, 0, Erc8517Role::Validator);
    let bld_info = prov(&mut eng, 1, Erc8517Role::Builder);
    let val_pk = val_info.xmss_pk.clone().unwrap();
    let val_vrf_root = val_info.vrf_root.unwrap();
    let bld_pk = bld_info.xmss_pk.clone().unwrap();

    // Slot 2: Real b=32 Validator (subtree 0) with authentic .tzw5 and .tzvr5 witnesses!
    nonce += 1;
    eng.handle_admin_v25(&sign_adm(
        &dev_pk, &init_id, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 2, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(2),
        }),
    )).unwrap();
    let raw_cer = eng
        .storage()
        .snapshot_raw(V5_OBJ_CEREMONY_A)
        .or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B))
        .unwrap();
    let cer0 = V25ProductionCeremony::decode(&raw_cer).unwrap();
    let (seed32, vrf_seed32) = (cer0.seed, cer0.vrf.as_ref().unwrap().vrf_seed);
    let mut cer = V25ProductionCeremony::new(2, V5Mode::Orbit, Erc8517Role::Validator, Some(2), seed32, Some(vrf_seed32));
    for s in 0..4u16 {
        assert!(cer.apply_subchunk(0, s).unwrap().chunk_or_final_root.is_none());
    }
    let l10_xmss = cer.subchunk_frontier[2];
    let l10_vrf = lean_vrf::vrf_level10_root(&vrf_seed32, 0);
    let pp = cer.public_param();
    let mut upper_xmss = [[0u8; 20]; V25_UPPER_PATH_LEN];
    let mut upper_vrf = [[0u8; 40]; 22];
    for i in 0..22 {
        upper_xmss[i][0] = 0xA0 + i as u8;
        upper_vrf[i][0] = 0xB0 + i as u8;
    }
    let final_xmss_root = fold_v25_upper_path(&pp, 0, l10_xmss, &upper_xmss);
    let final_vrf_root = fold_vrf_upper_path(0, l10_vrf, &upper_vrf);
    cer.next_chunk = 4096;
    cer.next_subchunk = 0;
    cer.final_root = Some(final_xmss_root);
    cer.vrf.as_mut().unwrap().next_batch = 1 << 22;
    cer.vrf.as_mut().unwrap().final_root = Some(final_vrf_root);
    cer.gen = 100;
    let enc_cer = cer.encode().unwrap();
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_cer.clone()));
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_cer));
    let mut eng = SignerEngine::open(eng.storage().clone(), DeterministicTestRng::new([0x43; 32]), TestMonotonicClock::new(100_000)).unwrap();
    nonce += 1;
    let AdminResponseV25::ValidatorGenerated(b32_info) = eng.handle_admin_v25(&sign_adm(
        &dev_pk, &init_id, &admin, nonce, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 2 }),
    )).unwrap() else { panic!() };
    let b32_pk = b32_info.xmss_pk.clone().unwrap();
    nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature: b32_pop, .. } = eng.handle_admin_v25(&sign_adm(
        &dev_pk, &init_id, &admin, nonce, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 2, bls_pk: b32_info.bls_pk.unwrap(), pop_leaf: Some(0), chain_id: CHAIN_ID,
            genesis_validators_root: GVR, upper_path: Some(upper_xmss.to_vec()),
        }),
    )).unwrap() else { panic!() };
    nonce += 1;
    eng.handle_admin_v25(&sign_adm(
        &dev_pk, &init_id, &admin, nonce, &AdminActionV25::RegisterValidator { validator: b32_info, proof_of_possession: b32_pop },
    )).unwrap();

    let cache_dir = std::env::temp_dir().join(format!("tz_m2_remote_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    let cache = Arc::new(WitnessCache::new(&cache_dir).unwrap());
    cache.v25().store(Tzw5WitnessFile::new(&b32_pk, 0, l10_xmss, upper_xmss).unwrap()).unwrap();
    cache.v25_vrf().store(Tzvr5WitnessFile::new(final_vrf_root, 0, l10_vrf, upper_vrf).unwrap()).unwrap();

    let transport = Arc::new(CountingTransport { inner: InProcessTransport::new(eng), calls: AtomicU64::new(0) });
    let sched = GroupCommitScheduler::spawn(Arc::clone(&transport) as Arc<dyn TeeTransport>, Arc::clone(&cache), Duration::from_millis(2));

    // Closed-by-default check: scheme=leanxmss MUST return 404 when enable_v25_dev_routes == false!
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(closed_listener, build_router(sched, &HttpServerConfig::default())).await.unwrap(); });
    let (st_closed, _, _) = http_req(closed_addr, "GET", "/api/v1/eth2/publicKeys?scheme=leanxmss", "application/json", None).await;
    assert_eq!(st_closed, 404);

    // Enabled router for full Remote Signing API test!
    let sched2 = GroupCommitScheduler::spawn(Arc::clone(&transport) as Arc<dyn TeeTransport>, Arc::clone(&cache), Duration::from_millis(2));
    let mut cfg = HttpServerConfig::default();
    cfg.enable_v25_dev_routes = true;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(sched2, &cfg)).await.unwrap(); });

    // 1. GET /api/v1/eth2/publicKeys?scheme=bls|leanxmss|invalid
    let (st, _, body) = http_req(addr, "GET", "/api/v1/eth2/publicKeys?scheme=leanxmss", "application/json", None).await;
    assert_eq!(st, 200);
    let pks: Vec<String> = serde_json::from_str(&body).unwrap();
    assert_eq!(pks.len(), 3);
    assert!(pks.iter().all(|p| p.len() == 82));
    let (st_bad, _, _) = http_req(addr, "GET", "/api/v1/eth2/publicKeys?scheme=unknown", "application/json", None).await;
    assert_eq!(st_bad, 400);

    let val_path = format!("/api/v1/eth2/sign/{}", encode_hex_0x(val_pk.as_bytes()));
    let bld_path = format!("/api/v1/eth2/sign/{}", encode_hex_0x(bld_pk.as_bytes()));
    let b32_path = format!("/api/v1/eth2/sign/{}", encode_hex_0x(b32_pk.as_bytes()));

    // 2. All 6 Izar consensus duties + VOLUNTARY_EXIT + PQ_VRF_PROOF!
    let block_req = json!({
        "type": "BLOCK_V2", "fork_info": fork_info_json(),
        "beacon_block": { "block_header": { "slot": "32", "proposer_index": "0",
            "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]), "body_root": encode_hex_0x(&[0x33; 32]) } }
    });
    let mut dump_duties: Vec<Value> = Vec::new();
    let (st, ct, text_sig) = http_req(addr, "POST", &val_path, "text/plain", Some(&block_req.to_string())).await;
    assert_eq!(st, 200);
    assert!(ct.starts_with("text/plain"));
    assert_eq!(unhex_sig(&text_sig).as_bytes().len(), 2264);
    dump_duties.push(json!({ "role": "validator", "pubkey": encode_hex_0x(val_pk.as_bytes()), "request": block_req, "response": { "signature": text_sig.trim() } }));

    // signingRoot mismatch rejected 400 with 0 leaf burn!
    let mut bad_sr = block_req.clone();
    bad_sr["signingRoot"] = json!(encode_hex_0x(&[0xFF; 32]));
    let (st_sr, _, _) = http_req(addr, "POST", &val_path, "application/json", Some(&bad_sr.to_string())).await;
    assert_eq!(st_sr, 400);

    // ATTESTATION, PAYLOAD_ATTESTATION_MESSAGE, PROPOSER_PREFERENCES, self-built EXECUTION_PAYLOAD_ENVELOPE (Izar)
    for req_json in [
        json!({ "type": "ATTESTATION", "fork_info": fork_info_json(), "attestation": {
            "slot": "32", "index": "0", "beacon_block_root": encode_hex_0x(&[0x21; 32]),
            "source": { "epoch": "0", "root": encode_hex_0x(&[0x22; 32]) },
            "target": { "epoch": "1", "root": encode_hex_0x(&[0x23; 32]) }
        }}),
        json!({ "type": "PAYLOAD_ATTESTATION_MESSAGE", "fork_info": fork_info_json(), "payload_attestation_message": {
            "version": "IZAR", "data": { "beacon_block_root": encode_hex_0x(&[0x31; 32]), "slot": "32", "payload_present": true, "blob_data_available": true }
        }}),
        json!({ "type": "PROPOSER_PREFERENCES", "fork_info": fork_info_json(), "proposer_preferences": {
            "version": "IZAR", "data": { "dependent_root": encode_hex_0x(&[0x41; 32]), "proposal_slot": "32", "validator_index": "0",
                "fee_recipient": encode_hex_0x(&[0xaa; 20]), "target_gas_limit": "30000000" }
        }}),
        sample_envelope_json(&u64::MAX.to_string(), "IZAR"),
        json!({ "type": "VOLUNTARY_EXIT", "fork_info": fork_info_json(), "voluntary_exit": { "epoch": "1", "validator_index": "0" }}),
    ] {
        let (st, _, b) = http_req(addr, "POST", &val_path, "application/json", Some(&req_json.to_string())).await;
        assert_eq!(st, 200, "Validator duty failed: {b}");
        let v: Value = serde_json::from_str(&b).unwrap();
        let msg: [u8; 40] = hex::decode(v["signing_message"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
        assert_eq!(&msg[32..40], &[0u8; 8]);
        xmss_v25::verify(&val_pk, &msg, &unhex_sig(v["signature"].as_str().unwrap())).unwrap();
        dump_duties.push(json!({ "role": "validator", "pubkey": encode_hex_0x(val_pk.as_bytes()), "request": req_json, "response": v }));
    }

    // Builder role matrix: allowed on EXECUTION_PAYLOAD_ENVELOPE (builder_index=7) & multi-bid EXECUTION_PAYLOAD_BID; forbidden on Validator duties!
    let bld_env_req = sample_envelope_json("7", "HEZE");
    let (st_b_env, _, b_env) = http_req(addr, "POST", &bld_path, "application/json", Some(&bld_env_req.to_string())).await;
    assert_eq!(st_b_env, 200, "Builder envelope failed: {b_env}");
    dump_duties.push(json!({ "role": "builder", "pubkey": encode_hex_0x(bld_pk.as_bytes()), "request": bld_env_req, "response": serde_json::from_str::<Value>(&b_env).unwrap() }));
    let bid_req = json!({
        "type": "EXECUTION_PAYLOAD_BID", "fork_info": fork_info_json(),
        "execution_payload_bid": { "version": "IZAR", "data": {
            "parent_block_hash": encode_hex_0x(&[0x11; 32]), "parent_block_root": encode_hex_0x(&[0x12; 32]),
            "block_hash": encode_hex_0x(&[0x13; 32]), "prev_randao": encode_hex_0x(&[0x14; 32]),
            "fee_recipient": encode_hex_0x(&[0xaa; 20]), "gas_limit": "30000000", "builder_index": "7",
            "slot": "32", "value": "100", "execution_payment": "0", "blob_kzg_commitments": [],
            "execution_requests_root": encode_hex_0x(&[0x15; 32])
        }}
    });
    let (st_b1, _, b1) = http_req(addr, "POST", &bld_path, "application/json", Some(&bid_req.to_string())).await;
    let (st_b2, _, b2) = http_req(addr, "POST", &bld_path, "application/json", Some(&bid_req.to_string())).await;
    assert_eq!((st_b1, st_b2), (200, 200));
    let b1_v: Value = serde_json::from_str(&b1).unwrap();
    assert_ne!(b1_v["leaf_index"], serde_json::from_str::<Value>(&b2).unwrap()["leaf_index"]);
    dump_duties.push(json!({ "role": "builder", "pubkey": encode_hex_0x(bld_pk.as_bytes()), "request": bid_req, "response": b1_v }));

    // Cross-role rejections!
    assert_eq!(http_req(addr, "POST", &bld_path, "application/json", Some(&block_req.to_string())).await.0, 403);
    assert_eq!(http_req(addr, "POST", &val_path, "application/json", Some(&bid_req.to_string())).await.0, 403);
    assert_eq!(http_req(addr, "POST", &val_path, "application/json", Some(&sample_envelope_json("7", "IZAR").to_string())).await.0, 403);

    // 3. PQ_VRF_PROOF via both /api/v1/eth2/sign/{pk} and /api/v1/v25/vrf/{pk} (Builder rejected!)
    let vrf_req = json!({ "type": "PQ_VRF_PROOF", "slot": "5" });
    let (st_vrf, _, vrf_body) = http_req(addr, "POST", &val_path, "application/json", Some(&vrf_req.to_string())).await;
    assert_eq!(st_vrf, 200, "VRF failed: {vrf_body}");
    let vj: Value = serde_json::from_str(&vrf_body).unwrap();
    assert!(vj.get("signature").is_none(), "VRF JSON response must not duplicate proof into signature");
    let proof: [u8; 1320] = hex::decode(vj["proof"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    let out: [u8; 40] = hex::decode(vj["output"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    assert_eq!(lean_vrf::vrf_verify(&val_vrf_root, 5, &proof), Some(out));
    let (st_vrf2, _, _) = http_req(addr, "POST", &format!("/api/v1/v25/vrf/{}", encode_hex_0x(val_pk.as_bytes())), "text/plain", Some(r#"{"slot":"5"}"#)).await;
    assert_eq!(st_vrf2, 200);
    assert_eq!(http_req(addr, "POST", &bld_path, "application/json", Some(&vrf_req.to_string())).await.0, 403);

    // 4. b=32 auto leaf prediction + .tzw5/.tzvr5 auto-resolution + corrupt eviction (503, 0 SMC)!
    let (st_b32, _, b32_body) = http_req(addr, "POST", &b32_path, "application/json", Some(&block_req.to_string())).await;
    assert_eq!(st_b32, 200, "b=32 auto-leaf sign failed: {b32_body}");
    assert_eq!(serde_json::from_str::<Value>(&b32_body).unwrap()["leaf_index"], 1);
    let (st_b32_vrf, _, b32_vrf_body) = http_req(addr, "POST", &b32_path, "application/json", Some(&vrf_req.to_string())).await;
    assert_eq!(st_b32_vrf, 200, "b=32 VRF auto-.tzvr5 failed: {b32_vrf_body}");
    let p32: [u8; 1320] = hex::decode(serde_json::from_str::<Value>(&b32_vrf_body).unwrap()["proof"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    assert!(lean_vrf::vrf_verify(&final_vrf_root, 5, &p32).is_some());

    // Corrupt .tzw5 on disk (evict RAM first) -> 503 with 0 CMD_SIGN_V25 SMCs!
    let pk32_arr = b32_pk.try_to_array().unwrap();
    let w_path = cache.v25().sharded_file_path(&pk32_arr, 0);
    let mut bad_bytes = std::fs::read(&w_path).unwrap();
    bad_bytes[100] ^= 0xFF;
    cache.v25().evict(&pk32_arr, 0);
    std::fs::write(&w_path, &bad_bytes).unwrap();
    let calls_before = transport.calls.load(Ordering::SeqCst);
    let (st_corrupt, _, _) = http_req(addr, "POST", &b32_path, "application/json", Some(&json!({
        "type": "BLOCK_V2", "fork_info": fork_info_json(), "leaf_index": 2,
        "beacon_block": { "block_header": { "slot": "33", "proposer_index": "0",
            "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]), "body_root": encode_hex_0x(&[0x34; 32]) } }
    }).to_string())).await;
    assert_eq!(st_corrupt, 503);
    assert_eq!(transport.calls.load(Ordering::SeqCst), calls_before, "corrupt .tzw5 must make 0 SMCs");
    assert!(!w_path.exists(), "corrupt .tzw5 must be auto-evicted from disk");
    if let Ok(dump_path) = std::env::var("TZ_DUMP_IZAR_INTEROP_JSON") {
        let out_doc = json!({
            "duties": dump_duties,
            "vrf_cases": [
                { "slot": 5u64, "vrf_root": encode_hex_0x(&val_vrf_root), "response": vj },
                { "slot": 5u64, "vrf_root": encode_hex_0x(&final_vrf_root), "response": serde_json::from_str::<Value>(&b32_vrf_body).unwrap() },
            ]
        });
        std::fs::write(dump_path, serde_json::to_string_pretty(&out_doc).unwrap()).unwrap();
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
}
