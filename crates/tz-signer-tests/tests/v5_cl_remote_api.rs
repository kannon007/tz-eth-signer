#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Zero-mock E2E tests for the standard Web3Signer / Lodestar Remote Signing API:
//! `publicKeys?scheme=bls|leanxmss`, all 6 Izar duties + `VOLUNTARY_EXIT` + `PQ_VRF_PROOF`,
//! role matrix, Defect 3 `slot_id` enforcement, dual `Accept` headers, and `b = 32` auto-witness.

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
use tz_signer_core::ledger::storage::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, HttpServerConfig};
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
use tz_signer_http::v25_witness::{
    fold_v25_upper_path, fold_vrf_upper_path, Tzvr5WitnessFile, Tzw5WitnessFile,
};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25Signature, V5Mode, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{PromoteProductionCeremonyV25, SignEip8483PopV25};
use tz_signer_wire::{
    encode_frame, EpochLease, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode,
    CMD_REVEAL_VRF_V25,
};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

const GVR: [u8; 32] = [0x11; 32];
const FORK_VER: [u8; 4] = [0x09, 0x00, 0x00, 0x00];
const CHAIN_ID: u64 = 1;

struct CountingTransport<T> { inner: T, calls: AtomicU64, vrf_calls: AtomicU64 }
impl<T: TeeTransport> TeeTransport for CountingTransport<T> {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if cmd_id == CMD_REVEAL_VRF_V25 { self.vrf_calls.fetch_add(1, Ordering::SeqCst); }
        self.inner.invoke(cmd_id, input_frame)
    }
}

async fn http_req(addr: std::net::SocketAddr, method: &str, path: &str, accept: &str, body: Option<&str>) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: {accept}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len());
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8(buf).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let ct = head.lines().find(|l| l.to_ascii_lowercase().starts_with("content-type:")).map(|l| l.split_once(':').unwrap().1.trim().to_string()).unwrap_or_default();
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

fn fork_info_json() -> Value {
    json!({ "fork": { "previous_version": encode_hex_0x(&FORK_VER), "current_version": encode_hex_0x(&FORK_VER), "epoch": "0" }, "genesis_validators_root": encode_hex_0x(&GVR) })
}

fn sample_envelope_json(builder_index: &str, version: &str) -> Value {
    let (z32, z20, z256) = (encode_hex_0x(&[0u8; 32]), encode_hex_0x(&[0xaa; 20]), encode_hex_0x(&[0u8; 256]));
    let reqs = match version {
        "GLOAS" => json!({ "deposits": [], "withdrawals": [], "consolidations": [], "builder_deposits": [], "builder_exits": [] }),
        "HEZE" => json!({ "deposits": [], "withdrawals": [], "consolidations": [], "builder_deposits": [], "builder_exits": [], "validator_pq_registrations": [], "builder_pq_registrations": [] }),
        _ => json!({ "deposits": [], "withdrawals": [], "consolidations": [], "legacy_builder_deposits": [], "builder_exits": [], "validator_pq_registrations": [], "builder_pq_registrations": [], "validator_deposits": [], "builder_deposits": [] }),
    };
    json!({
        "type": "EXECUTION_PAYLOAD_ENVELOPE", "fork_info": fork_info_json(),
        "execution_payload_envelope": { "version": version, "data": {
            "payload": {
                "parent_hash": z32, "fee_recipient": z20, "state_root": z32, "receipts_root": z32,
                "logs_bloom": z256, "prev_randao": z32, "block_number": "10", "gas_limit": "30000000",
                "gas_used": "1000000", "timestamp": "1700000000", "extra_data": "0x", "base_fee_per_gas": "1000000000",
                "block_hash": encode_hex_0x(&[0x77; 32]), "transactions": [], "withdrawals": [],
                "blob_gas_used": "0", "excess_blob_gas": "0", "block_access_list": "0x", "slot_number": "32"
            },
            "execution_requests": reqs, "builder_index": builder_index,
            "beacon_block_root": encode_hex_0x(&[0x55; 32]), "parent_beacon_block_root": encode_hex_0x(&[0x44; 32])
        }}
    })
}

fn unhex_sig(s: &str) -> LeanXmssV25Signature {
    LeanXmssV25Signature::try_from_slice(&hex::decode(s.trim_start_matches("0x")).unwrap()).unwrap()
}

#[tokio::test]
async fn remote_api_all_6_izar_duties_vrf_role_matrix_accept_and_b32_auto_witness() {
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new([0x42; 32]), TestMonotonicClock::new(100_000)).unwrap();
    let mut init = InitRequestV25 {
        genesis_validators_root: GVR, genesis_fork_version: FORK_VER, chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet, slots_per_epoch: 32, mode: V5Mode::Orbit,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
        admin_policy: AdminPolicyV25 { threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: None }] },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet, capella_fork_version: Some([0x03, 0, 0, 0]), allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![[0xaa; 20]], max_gas_limit: 36_000_000, allow_voluntary_exit: true,
            allow_deposit: false, allow_builder_request_auth: false, genesis_time: None, pq_mode: PqConsensusMode::PqGasper8530,
        },
        stage: InitStageV25::FullBootstrap, expected_init_id: None, admin_signatures: Vec::new(), pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&init).unwrap();
    init.admin_signatures.push(AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&init_id).to_bytes(), xmss_sig: None });
    let dev_pk = eng.handle_init_v25(&init).unwrap().device_attest_pk.unwrap();

    let mut nonce = 0u64;
    let mut prov = |e: &mut SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>, sid: u8, role: Erc8517Role| {
        nonce += 1;
        let AdminResponseV25::ValidatorGenerated(info) = e.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: sid, log_lifetime: 6, mode: V5Mode::Orbit, role, erc8517_account: Some(u32::from(sid)),
        }))).unwrap() else { panic!() };
        let bls = info.bls_pk.unwrap_or_else(|| { let mut sk = [sid + 10; 32]; sk[0] |= 1; tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&sk).unwrap().public_key().unwrap() });
        nonce += 1;
        let AdminResponseV25::Eip8483PopSigned { signature, .. } = e.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: sid, bls_pk: bls, pop_leaf: Some(0), chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
        }))).unwrap() else { panic!() };
        nonce += 1;
        e.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::RegisterValidator { validator: info.clone(), proof_of_possession: signature })).unwrap();
        info
    };
    let val_info = prov(&mut eng, 0, Erc8517Role::Validator);
    let bld_info = prov(&mut eng, 1, Erc8517Role::Builder);
    let (val_pk, val_vrf_root, bld_pk) = (val_info.xmss_pk.unwrap(), val_info.vrf_root.unwrap(), bld_info.xmss_pk.unwrap());

    // Slot 2: Real b=32 Validator (subtree 0) with authentic .tzw5 & .tzvr5 witnesses.
    nonce += 1;
    eng.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: 2, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(2),
    }))).unwrap();
    let cer0 = V25ProductionCeremony::decode(&eng.storage().snapshot_raw(V5_OBJ_CEREMONY_A).or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B)).unwrap()).unwrap();
    let (seed32, vrf_seed32) = (cer0.seed, cer0.vrf.as_ref().unwrap().vrf_seed);
    let mut cer = V25ProductionCeremony::new(2, V5Mode::Orbit, Erc8517Role::Validator, Some(2), seed32, Some(vrf_seed32));
    for s in 0..4u16 { assert!(cer.apply_subchunk(0, s).unwrap().chunk_or_final_root.is_none()); }
    let (l10_xmss, l10_vrf, pp) = (cer.subchunk_frontier[2], lean_vrf::vrf_level10_root(&vrf_seed32, 0), cer.public_param());
    let (mut upper_xmss, mut upper_vrf) = ([[0u8; 20]; V25_UPPER_PATH_LEN], [[0u8; 40]; 22]);
    for i in 0..22 { upper_xmss[i][0] = 0xA0 + i as u8; upper_vrf[i][0] = 0xB0 + i as u8; }
    let final_vrf_root = fold_vrf_upper_path(0, l10_vrf, &upper_vrf);
    cer.next_chunk = 4096; cer.next_subchunk = 0; cer.final_root = Some(fold_v25_upper_path(&pp, 0, l10_xmss, &upper_xmss));
    cer.vrf.as_mut().unwrap().next_batch = 1 << 22; cer.vrf.as_mut().unwrap().final_root = Some(final_vrf_root); cer.gen = 100;
    let enc_cer = cer.encode().unwrap();
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_A, RawObjectState::Present(enc_cer.clone()));
    eng.storage_mut().overwrite_raw(V5_OBJ_CEREMONY_B, RawObjectState::Present(enc_cer));
    let mut eng = SignerEngine::open(eng.storage().clone(), DeterministicTestRng::new([0x43; 32]), TestMonotonicClock::new(100_000)).unwrap();
    nonce += 1;
    let AdminResponseV25::ValidatorGenerated(b32_info) = eng.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 2 }))).unwrap() else { panic!() };
    let b32_pk = b32_info.xmss_pk.clone().unwrap();
    nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature: b32_pop, .. } = eng.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
        slot_id: 2, bls_pk: b32_info.bls_pk.unwrap(), pop_leaf: Some(0), chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: Some(upper_xmss.to_vec()),
    }))).unwrap() else { panic!() };
    nonce += 1;
    eng.handle_admin_v25(&sign_adm(&dev_pk, &init_id, &admin, nonce, &AdminActionV25::RegisterValidator { validator: b32_info, proof_of_possession: b32_pop })).unwrap();

    let cache_dir = std::env::temp_dir().join(format!("tz_m2_remote_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    let cache = Arc::new(WitnessCache::new(&cache_dir).unwrap());
    cache.v25().store(Tzw5WitnessFile::new(&b32_pk, 0, l10_xmss, upper_xmss).unwrap()).unwrap();
    cache.v25_vrf().store(Tzvr5WitnessFile::new(final_vrf_root, 0, l10_vrf, upper_vrf).unwrap()).unwrap();

    let transport = Arc::new(CountingTransport { inner: InProcessTransport::new(eng), calls: AtomicU64::new(0), vrf_calls: AtomicU64::new(0) });
    let closed_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_l.local_addr().unwrap();
    let sched_c = GroupCommitScheduler::spawn(Arc::clone(&transport) as Arc<dyn TeeTransport>, Arc::clone(&cache), Duration::from_millis(2));
    tokio::spawn(async move { axum::serve(closed_l, build_router(sched_c, &HttpServerConfig::default())).await.unwrap(); });
    assert_eq!(http_req(closed_addr, "GET", "/api/v1/eth2/publicKeys?scheme=leanxmss", "application/json", None).await.0, 404);

    let cfg = HttpServerConfig { enable_v25_dev_routes: true, ..HttpServerConfig::default() };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sched = GroupCommitScheduler::spawn(Arc::clone(&transport) as Arc<dyn TeeTransport>, Arc::clone(&cache), Duration::from_millis(2));
    tokio::spawn(async move { axum::serve(listener, build_router(sched, &cfg)).await.unwrap(); });

    // 1. publicKeys scheme query
    let (st, _, body) = http_req(addr, "GET", "/api/v1/eth2/publicKeys?scheme=leanxmss", "application/json", None).await;
    let pks: Vec<String> = serde_json::from_str(&body).unwrap();
    assert!(st == 200 && pks.len() == 3 && pks.iter().all(|p| p.len() == 82));
    assert_eq!(http_req(addr, "GET", "/api/v1/eth2/publicKeys?scheme=unknown", "application/json", None).await.0, 400);

    let (val_hex, bld_hex, b32_hex) = (encode_hex_0x(val_pk.as_bytes()), encode_hex_0x(bld_pk.as_bytes()), encode_hex_0x(b32_pk.as_bytes()));
    let (val_path, bld_path, b32_path) = (format!("/api/v1/eth2/sign/{val_hex}"), format!("/api/v1/eth2/sign/{bld_hex}"), format!("/api/v1/eth2/sign/{b32_hex}"));

    // 2. All 6 Izar duties + VOLUNTARY_EXIT + role isolation matrix + signingRoot mismatch.
    let block_req = json!({
        "type": "BLOCK_V2", "fork_info": fork_info_json(),
        "beacon_block": { "block_header": { "slot": "32", "proposer_index": "0",
            "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]), "body_root": encode_hex_0x(&[0x33; 32]) } }
    });
    let mut dump_duties: Vec<Value> = Vec::new();
    let (st, ct, text_sig) = http_req(addr, "POST", &val_path, "text/plain", Some(&block_req.to_string())).await;
    assert!(st == 200 && ct.starts_with("text/plain") && unhex_sig(&text_sig).as_bytes().len() == 2264);
    dump_duties.push(json!({ "role": "validator", "pubkey": val_hex, "request": block_req, "response": { "signature": text_sig.trim() } }));

    let mut bad_sr = block_req.clone();
    bad_sr["signingRoot"] = json!(encode_hex_0x(&[0xFF; 32]));
    assert_eq!(http_req(addr, "POST", &val_path, "application/json", Some(&bad_sr.to_string())).await.0, 400);

    for req_json in [
        json!({ "type": "ATTESTATION", "fork_info": fork_info_json(), "attestation": {
            "slot": "32", "index": "0", "beacon_block_root": encode_hex_0x(&[0x21; 32]),
            "source": { "epoch": "0", "root": encode_hex_0x(&[0x22; 32]) }, "target": { "epoch": "1", "root": encode_hex_0x(&[0x23; 32]) }
        }}),
        json!({ "type": "PAYLOAD_ATTESTATION_MESSAGE", "fork_info": fork_info_json(), "payload_attestation_message": {
            "version": "IZAR", "data": { "beacon_block_root": encode_hex_0x(&[0x31; 32]), "slot": "32", "payload_present": true, "blob_data_available": true }
        }}),
        json!({ "type": "PROPOSER_PREFERENCES", "fork_info": fork_info_json(), "proposer_preferences": {
            "version": "IZAR", "data": { "dependent_root": encode_hex_0x(&[0x41; 32]), "proposal_slot": "32", "validator_index": "0", "fee_recipient": encode_hex_0x(&[0xaa; 20]), "target_gas_limit": "30000000" }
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
        dump_duties.push(json!({ "role": "validator", "pubkey": val_hex, "request": req_json, "response": v }));
    }

    let bld_env_req = sample_envelope_json("7", "HEZE");
    let (st_b_env, _, b_env) = http_req(addr, "POST", &bld_path, "application/json", Some(&bld_env_req.to_string())).await;
    assert_eq!(st_b_env, 200);
    dump_duties.push(json!({ "role": "builder", "pubkey": bld_hex, "request": bld_env_req, "response": serde_json::from_str::<Value>(&b_env).unwrap() }));
    let bid_req = json!({
        "type": "EXECUTION_PAYLOAD_BID", "fork_info": fork_info_json(),
        "execution_payload_bid": { "version": "IZAR", "data": {
            "parent_block_hash": encode_hex_0x(&[0x11; 32]), "parent_block_root": encode_hex_0x(&[0x12; 32]),
            "block_hash": encode_hex_0x(&[0x13; 32]), "prev_randao": encode_hex_0x(&[0x14; 32]),
            "fee_recipient": encode_hex_0x(&[0xaa; 20]), "gas_limit": "30000000", "builder_index": "7",
            "slot": "32", "value": "100", "execution_payment": "0", "blob_kzg_commitments": [], "execution_requests_root": encode_hex_0x(&[0x15; 32])
        }}
    });
    let (st_b1, _, b1) = http_req(addr, "POST", &bld_path, "application/json", Some(&bid_req.to_string())).await;
    let (st_b2, _, b2) = http_req(addr, "POST", &bld_path, "application/json", Some(&bid_req.to_string())).await;
    let b1_v: Value = serde_json::from_str(&b1).unwrap();
    assert!(st_b1 == 200 && st_b2 == 200 && b1_v["leaf_index"] != serde_json::from_str::<Value>(&b2).unwrap()["leaf_index"]);
    dump_duties.push(json!({ "role": "builder", "pubkey": bld_hex, "request": bid_req, "response": b1_v }));

    for (path, req) in [(&bld_path, &block_req), (&val_path, &bid_req), (&val_path, &sample_envelope_json("7", "IZAR"))] {
        assert_eq!(http_req(addr, "POST", path, "application/json", Some(&req.to_string())).await.0, 403);
    }

    // 3. PQ_VRF_PROOF + Defect 3 slot_id enforcement on BOTH /eth2/sign/{pk} and /v25/vrf/{pk} + Builder 403.
    let vrf_req = json!({ "type": "PQ_VRF_PROOF", "slot": "5" });
    let (st_vrf, _, vrf_body) = http_req(addr, "POST", &val_path, "application/json", Some(&vrf_req.to_string())).await;
    assert_eq!(st_vrf, 200);
    let vj: Value = serde_json::from_str(&vrf_body).unwrap();
    assert!(vj.get("signature").is_none());
    let proof: [u8; 1320] = hex::decode(vj["proof"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    let out: [u8; 40] = hex::decode(vj["output"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    assert_eq!(lean_vrf::vrf_verify(&val_vrf_root, 5, &proof), Some(out));

    let vrf_direct = format!("/api/v1/v25/vrf/{val_hex}");
    assert_eq!(http_req(addr, "POST", &vrf_direct, "text/plain", Some(r#"{"slot":"5"}"#)).await.0, 200);
    assert_eq!(http_req(addr, "POST", &bld_path, "application/json", Some(&vrf_req.to_string())).await.0, 403);
    for (url, ok_body, bad_body) in [
        (&val_path, r#"{"type":"PQ_VRF_PROOF","slot":"5","slot_id":0}"#, r#"{"type":"PQ_VRF_PROOF","slot":"5","slot_id":1}"#),
        (&vrf_direct, r#"{"slot":"5","slot_id":0}"#, r#"{"slot":"5","slot_id":1}"#),
    ] {
        let vc = transport.vrf_calls.load(Ordering::SeqCst);
        assert_eq!(http_req(addr, "POST", url, "application/json", Some(bad_body)).await.0, 400);
        assert_eq!(transport.vrf_calls.load(Ordering::SeqCst), vc, "mismatched VRF slot_id must issue 0 CMD_REVEAL_VRF_V25 SMC");
        assert_eq!(http_req(addr, "POST", url, "application/json", Some(ok_body)).await.0, 200);
    }

    // 4. b=32 auto leaf prediction + .tzw5/.tzvr5 + corrupt eviction (503, 0 SMC).
    let (st_b32, _, b32_body) = http_req(addr, "POST", &b32_path, "application/json", Some(&block_req.to_string())).await;
    assert!(st_b32 == 200 && serde_json::from_str::<Value>(&b32_body).unwrap()["leaf_index"] == 1);
    let (st_b32_vrf, _, b32_vrf_body) = http_req(addr, "POST", &b32_path, "application/json", Some(&vrf_req.to_string())).await;
    assert_eq!(st_b32_vrf, 200);
    let p32: [u8; 1320] = hex::decode(serde_json::from_str::<Value>(&b32_vrf_body).unwrap()["proof"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
    assert!(lean_vrf::vrf_verify(&final_vrf_root, 5, &p32).is_some());

    let pk32_arr = b32_pk.try_to_array().unwrap();
    let w_path = cache.v25().sharded_file_path(&pk32_arr, 0);
    let mut bad_bytes = std::fs::read(&w_path).unwrap();
    bad_bytes[100] ^= 0xFF;
    cache.v25().evict(&pk32_arr, 0);
    std::fs::write(&w_path, &bad_bytes).unwrap();
    let c0 = transport.calls.load(Ordering::SeqCst);
    let (st_corrupt, _, _) = http_req(addr, "POST", &b32_path, "application/json", Some(&json!({
        "type": "BLOCK_V2", "fork_info": fork_info_json(), "leaf_index": 2,
        "beacon_block": { "block_header": { "slot": "33", "proposer_index": "0",
            "parent_root": encode_hex_0x(&[0x11; 32]), "state_root": encode_hex_0x(&[0x22; 32]), "body_root": encode_hex_0x(&[0x34; 32]) } }
    }).to_string())).await;
    assert!(st_corrupt == 503 && transport.calls.load(Ordering::SeqCst) == c0 && !w_path.exists());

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
