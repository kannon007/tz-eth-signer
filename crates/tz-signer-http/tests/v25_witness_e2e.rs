#![cfg(feature = "experimental-suites")]

//! `.tzw5` `2^32` local witness cache & V25 JSON signing end-to-end tests:
//! - Exact 544 B `.tzw5` codec, SHA-256 integrity, upward Merkle fold verification, and auto-eviction
//! - Real `b = 32` `2^32`-leaf ceremony + `.tzw5` signing via `POST /api/v1/v25/sign/{pubkey}`
//! - Corrupted `.tzw5` (flipped byte / tampered SHA-256 / bad Merkle sibling / truncated)
//!   intercepted locally -> evicted from disk & RAM -> **0 SMC calls** and **0 DPA strikes**!

mod common;

use std::fs;
use std::sync::atomic::Ordering;

use sha2::{Digest, Sha256};
use tz_signer_http::v25_witness::{
    fold_v25_upper_path, Tzw5WitnessFile, V25WitnessCache, TZW5_BODY_LEN, TZW5_FILE_LEN,
};
use tz_signer_wire::pq_v25::{LeanXmssV25PublicKey, V25_UPPER_PATH_LEN};

#[test]
fn tzw5_codec_integrity_and_eviction_on_corruption() {
    let pp = [0x17u8; 20];
    let level10_root = [0x29u8; 20];
    let mut upper_path = [[0u8; 20]; V25_UPPER_PATH_LEN];
    for (i, node) in upper_path.iter_mut().enumerate() {
        node[0] = (i as u8).wrapping_add(1);
        node[19] = 0xEE;
    }
    let leaf_index = (7u32 << 10) + 42;
    let root = fold_v25_upper_path(&pp, leaf_index, level10_root, &upper_path);
    let mut pk_bytes = [0u8; 40];
    pk_bytes[..20].copy_from_slice(&pp);
    pk_bytes[20..].copy_from_slice(&root);
    let pk = LeanXmssV25PublicKey::from_bytes(pk_bytes);

    let file = Tzw5WitnessFile::new(&pk, leaf_index, level10_root, upper_path).unwrap();
    let encoded = file.to_bytes();
    assert_eq!(encoded.len(), TZW5_FILE_LEN);
    let decoded = Tzw5WitnessFile::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, file);
    assert!(decoded.verify_for(&pk, leaf_index).is_ok());

    assert!(Tzw5WitnessFile::from_bytes(&encoded[..TZW5_FILE_LEN - 1]).is_err());

    let mut flipped = encoded.clone();
    flipped[100] ^= 0x01;
    assert!(Tzw5WitnessFile::from_bytes(&flipped).is_err());

    let mut bad_merkle = encoded.clone();
    bad_merkle[72] ^= 0x80;
    let new_sha: [u8; 32] = Sha256::digest(&bad_merkle[..TZW5_BODY_LEN]).into();
    bad_merkle[TZW5_BODY_LEN..].copy_from_slice(&new_sha);
    let parsed_bad = Tzw5WitnessFile::from_bytes(&bad_merkle).unwrap();
    assert!(parsed_bad.verify_for(&pk, leaf_index).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let cache1 = V25WitnessCache::new(tmp.path()).unwrap();
    let path = cache1.store(file).unwrap();
    assert!(path.exists());
    // Canonical two-level sharded layout: <pk_hex>/<b0>/<b1>/<subtree:07>.tzw5
    let rel = path.strip_prefix(tmp.path()).unwrap();
    assert_eq!(rel.components().count(), 4);

    let cache2 = V25WitnessCache::new(tmp.path()).unwrap();
    let loaded = cache2.load_verified_upper_path(&pk, leaf_index).unwrap();
    assert_eq!(loaded.as_slice(), &upper_path);
    assert_eq!(cache2.disk_cold_loads.load(Ordering::Relaxed), 1);

    // Read-only legacy flat fallback works when sharded file is absent.
    fs::remove_file(&path).unwrap();
    let legacy_path = cache2.legacy_flat_file_path(&pk.try_to_array().unwrap(), leaf_index);
    fs::write(&legacy_path, &encoded).unwrap();
    let cache_leg = V25WitnessCache::new(tmp.path()).unwrap();
    assert_eq!(cache_leg.load_verified_upper_path(&pk, leaf_index).unwrap().as_slice(), &upper_path);
    cache_leg.evict(&pk.try_to_array().unwrap(), leaf_index);
    assert!(!legacy_path.exists());

    fs::write(&path, &bad_merkle).unwrap();
    let cache3 = V25WitnessCache::new(tmp.path()).unwrap();
    assert!(cache3.load_verified_upper_path(&pk, leaf_index).is_err());
    assert!(!path.exists(), "corrupt .tzw5 file must be evicted/unlinked from disk");
    assert_eq!(cache3.evictions.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "v25-dev-unlocked")]
mod b32_http_e2e {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::time::Duration;

    use common::v25::{make_v5_init_request, make_v5_pq_data, sign_v5_admin};
    use common::{
        build_client_tls, fork_info_json, generate_mtls_fixture, mtls_request_h1, CHAIN_ID, GVR,
    };
    use ed25519_dalek::SigningKey;
    use hyper::{Method, StatusCode};
    use serde_json::{json, Value};
    use tokio::net::TcpListener;
    use tokio::sync::watch;
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_core::ledger::storage::test_harness::{
        DeterministicTestRng, MemoryStorage, TestMonotonicClock,
    };
    use tz_signer_core::ledger::{RawObjectState, V5_OBJ_CEREMONY_A, V5_OBJ_CEREMONY_B};
    use tz_signer_core::v25_state::V25ProductionCeremony;
    use tz_signer_core::SignerEngine;
    use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec};
    use tz_signer_http::pq_witness::WitnessCache;
    use tz_signer_http::scheduler::GroupCommitScheduler;
    use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
    use tz_signer_http::tls::build_server_config_from_pem;
    use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25};
    use tz_signer_wire::pq_v25::{
        Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25Signature, V5Mode,
    };
    use tz_signer_wire::pq_v25_ext::{PromoteProductionCeremonyV25, SignEip8483PopV25};

    struct CountingTransport {
        inner: Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>,
        calls: Arc<AtomicUsize>,
    }

    impl TeeTransport for CountingTransport {
        fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.invoke(cmd_id, input_frame)
        }
    }

    fn build_real_b32_subtree0_ceremony(
        slot_id: u8,
        seed: [u8; 32],
    ) -> (V25ProductionCeremony, [u8; 20], [[u8; 20]; V25_UPPER_PATH_LEN]) {
        let mut cer =
            V25ProductionCeremony::new(slot_id, V5Mode::Orbit, Erc8517Role::Validator, None, seed);
        for s in 0..4u16 {
            assert!(cer.apply_subchunk(0, s).unwrap().0.is_none());
        }
        let level10_root = cer.subchunk_frontier[2];
        cer.final_root = Some([0u8; 20]);
        let pp = cer.public_key().unwrap().try_public_param().unwrap();
        cer.final_root = None;

        let mut upper_path = [[0u8; 20]; V25_UPPER_PATH_LEN];
        for (k, slot) in upper_path.iter_mut().enumerate() {
            slot[0] = 0xA0 + (k as u8);
            slot[19] = (k as u8).wrapping_mul(7).wrapping_add(1);
        }
        let final_root = fold_v25_upper_path(&pp, 0, level10_root, &upper_path);
        cer.next_chunk = 4096;
        cer.next_subchunk = 0;
        cer.final_root = Some(final_root);
        cer.gen = 100;
        (cer, level10_root, upper_path)
    }

    #[tokio::test]
    async fn b32_tzw5_valid_sign_and_corrupt_witness_zero_smc_zero_dpa_strikes() {
        let admin = SigningKey::from_bytes(&[0x61; 32]);
        let mut eng = SignerEngine::open(
            MemoryStorage::new(),
            DeterministicTestRng::new([0x44; 32]),
            TestMonotonicClock::new(100_000),
        )
        .unwrap();
        let (init_id, init_req) = make_v5_init_request(&admin);
        let dev_pk = eng.handle_init_v25(&init_req).unwrap().device_attest_pk.unwrap();

        let gen_f = sign_v5_admin(&dev_pk, &init_id, &admin, 1, &AdminActionV25::GenerateValidator(
            GenerateValidatorRequestV25 {
                slot_id: 0, log_lifetime: 32, mode: V5Mode::Orbit,
                role: Erc8517Role::Validator, erc8517_account: None,
            },
        ));
        assert_eq!(
            eng.handle_admin_v25(&gen_f).unwrap(),
            AdminResponseV25::CeremonyInitialized { slot_id: 0 }
        );
        let raw_cer = eng
            .storage()
            .snapshot_raw(V5_OBJ_CEREMONY_A)
            .or_else(|| eng.storage().snapshot_raw(V5_OBJ_CEREMONY_B))
            .unwrap();
        let seed = V25ProductionCeremony::decode(&raw_cer).unwrap().seed;
        let (final_cer, level10_root, upper_path) = build_real_b32_subtree0_ceremony(0, seed);
        eng.storage_mut().overwrite_raw(
            V5_OBJ_CEREMONY_A,
            RawObjectState::Present(final_cer.encode().unwrap()),
        );
        let mut eng = SignerEngine::open(
            eng.storage().clone(),
            DeterministicTestRng::new([0x45; 32]),
            TestMonotonicClock::new(100_000),
        )
        .unwrap();

        let prom_f = sign_v5_admin(
            &dev_pk,
            &init_id,
            &admin,
            2,
            &AdminActionV25::PromoteProductionCeremony(PromoteProductionCeremonyV25 { slot_id: 0 }),
        );
        let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&prom_f).unwrap()
        else { panic!("expected ValidatorGenerated") };
        let pk = vinfo.xmss_pk.clone().unwrap();

        let pop_f = sign_v5_admin(&dev_pk, &init_id, &admin, 3, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 0,
            role: Erc8517Role::Validator,
            pq_data: make_v5_pq_data(Erc8517Role::Validator, &pk),
            pop_leaf: Some(0),
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
            contract_domain: [0x5A; 32],
            bls_pk: vinfo.bls_pk,
            erc8517_account: None,
            upper_path: Some(upper_path.to_vec()),
        }));
        let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } =
            eng.handle_admin_v25(&pop_f).unwrap()
        else { panic!("expected Eip8483PopSigned") };
        let reg_f = sign_v5_admin(&dev_pk, &init_id, &admin, 4, &AdminActionV25::RegisterValidator {
            validator: vinfo,
            proof_of_possession: pop_sig,
        });
        assert_eq!(
            eng.handle_admin_v25(&reg_f).unwrap(),
            AdminResponseV25::ValidatorRegistered { slot_id: 0, pop_leaf: 0 }
        );

        let inner_tr = Arc::new(InProcessTransport::new(eng));
        let smc_calls = Arc::new(AtomicUsize::new(0));
        let counting_tr: Arc<dyn TeeTransport> = Arc::new(CountingTransport {
            inner: Arc::clone(&inner_tr),
            calls: Arc::clone(&smc_calls),
        });

        let tmp = tempfile::tempdir().unwrap();
        let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
        let tzw5 = Tzw5WitnessFile::new(&pk, 1, level10_root, upper_path).unwrap();
        let tzw5_path = witness.v25().store(tzw5.clone()).unwrap();

        let fix = generate_mtls_fixture();
        let srv_tls = build_server_config_from_pem(
            &fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem),
        ).unwrap();
        let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
        let sched = GroupCommitScheduler::spawn(counting_tr, Arc::clone(&witness), Duration::ZERO);
        let router = build_router(sched, &HttpServerConfig {
            enable_admin_http: false,
            enable_metrics: false,
            tls_server_config: Some(Arc::clone(&srv_tls)),
            enable_v25_dev_routes: true,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

        let sign_url = format!("/api/v1/v25/sign/{}", encode_hex_0x(pk.as_bytes()));

        // 1. Valid b=32 signing using .tzw5 local witness cache (leaf 1).
        let mk_hdr = |slot: &str, body_b: u8| json!({
            "slot": slot, "proposer_index": "0",
            "parent_root": encode_hex_0x(&[0x11; 32]),
            "state_root": encode_hex_0x(&[0x22; 32]),
            "body_root": encode_hex_0x(&[body_b; 32]),
        });
        let req1 = serde_json::to_vec(&json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": mk_hdr("10", 0x55), "leaf_index": 1
        })).unwrap();
        let (st, body) = mtls_request_h1(
            addr, Arc::clone(&h1_tls), Method::POST, &sign_url, req1, "application/json",
        ).await;
        assert_eq!(st, StatusCode::OK, "valid b=32 .tzw5 sign failed: {}", String::from_utf8_lossy(&body));
        let rj: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(rj["leaf_index"], 1);
        let sig = LeanXmssV25Signature::try_from_slice(
            &parse_hex_vec(rj["signature"].as_str().unwrap(), "sig").unwrap(),
        ).unwrap();
        let msg: [u8; 40] = parse_hex_vec(rj["signing_message"].as_str().unwrap(), "msg")
            .unwrap()
            .try_into()
            .unwrap();
        assert!(xmss_v25::verify(&pk, &msg, &sig).is_ok());
        assert_eq!(smc_calls.load(Ordering::SeqCst), 1);

        // 2. Corrupt .tzw5 (flipped byte, tampered SHA-256, bad Merkle sibling with valid SHA-256):
        //    Each intercepted locally -> evicted from disk -> 503 -> 0 SMC calls & 0 DPA strikes!
        let valid_bytes = tzw5.to_bytes();
        let pk_arr = pk.try_to_array().unwrap();
        let corruptions: Vec<(&str, Vec<u8>)> = vec![
            ("flipped_byte", { let mut b = valid_bytes.clone(); b[120] ^= 0x04; b }),
            ("tampered_sha256", { let mut b = valid_bytes.clone(); b[TZW5_FILE_LEN - 1] ^= 0xFF; b }),
            ("bad_merkle_sibling_rehashed", {
                let mut b = valid_bytes.clone();
                b[72] ^= 0x40;
                let sha: [u8; 32] = Sha256::digest(&b[..TZW5_BODY_LEN]).into();
                b[TZW5_BODY_LEN..].copy_from_slice(&sha);
                b
            }),
        ];

        let req2 = serde_json::to_vec(&json!({
            "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
            "block_header": mk_hdr("11", 0x66), "leaf_index": 2
        })).unwrap();

        for (label, bad_bytes) in corruptions {
            witness.v25().evict(&pk_arr, 2);
            fs::write(&tzw5_path, &bad_bytes).unwrap();
            let calls_before = smc_calls.load(Ordering::SeqCst);
            let evicts_before = witness.v25().evictions.load(Ordering::Relaxed);

            let (st_err, _) = mtls_request_h1(
                addr, Arc::clone(&h1_tls), Method::POST, &sign_url, req2.clone(), "application/json",
            ).await;
            assert_eq!(st_err, StatusCode::SERVICE_UNAVAILABLE, "{label}: must fail locally with 503");
            assert_eq!(smc_calls.load(Ordering::SeqCst), calls_before, "{label}: 0 SMC calls allowed");
            assert!(!tzw5_path.exists(), "{label}: corrupt .tzw5 must be evicted/unlinked");
            assert!(witness.v25().evictions.load(Ordering::Relaxed) > evicts_before);
        }

        let dpa_strikes = inner_tr.with_engine(|e| e.handle_status_v25().unwrap().slots[0].dpa_strikes);
        assert_eq!(dpa_strikes, 0, "corrupt .tzw5 must cause ZERO DPA strikes");
        let _ = tx.send(true);
    }
}
