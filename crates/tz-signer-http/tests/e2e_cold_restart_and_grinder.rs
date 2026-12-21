#![cfg(feature = "legacy-v4-tests")]

//! Cold-restart instant first-signature verification from authenticated disk witness cache
//! and striped vs sequential randomizer grinder parity tests.

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::{Method, StatusCode};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_core::crypto::xmss;
use tz_signer_core::ledger::storage::test_harness::DeterministicTestRng;
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed, parse_hex_vec};
use tz_signer_http::grinder::{grind_single_sequential, grind_single_striped};
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{InProcessTransport, TeeTransport};
use tz_signer_wire::*;

use common::{
    att_json, build_client_tls, generate_mtls_fixture, make_initialized_transport, mtls_request_h2,
    AtomicClock, HybridAdmin,
};

#[tokio::test]
async fn cold_restart_instant_first_signature_from_disk_cache() {
    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);
    let admin = HybridAdmin::new([0x41; 32], [0x51; 32]);
    let tmp = tempfile::tempdir().unwrap();

    // --- Boot #1: Keygen, warm Bottom(1) to disk, sign epoch 10, capture persisted RPMB snapshot ---
    let (persisted_storage, xmss_pk_hex, upstream_pk) = {
        let tr = make_initialized_transport(&admin);
        let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
        let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::clone(&witness), Duration::ZERO);
        let env = admin.sign_envelope(1, &AdminAction::GenerateKey {
            scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false,
        });
        let raw = sched.invoke_raw(CMD_ADMIN, env).await.unwrap();
        assert!(matches!(decode_frame::<TaResult<AdminResponse>>(&raw).unwrap(), TaResult::Ok(AdminResponse::KeyGenerated(_))));
        sched.warm_validator_trees(ValidatorSlotId(0), &[1], &[]).await.unwrap();
        let pks = sched.get_pubkeys().await.unwrap();
        let xpk = pks[0].xmss_pk.unwrap();
        let xpk_hex = encode_hex_0x(&xpk);

        let router = build_router(sched, &HttpServerConfig { enable_admin_http: false, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default() });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let srv_tls_boot1 = Arc::clone(&srv_tls);
        tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls_boot1), rx).await; });

        let (st, _) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &format!("/api/v1/pq/sign/{xpk_hex}"), att_json(320, 9, 10, 0xaa)).await;
        assert_eq!(st, StatusCode::OK);
        let _ = tx.send(true);
        let snap = tr.with_engine(|e| e.storage().clone());
        (snap, xpk_hex, lean_xmss::LeanXmssPublicKey::from_bytes(&xpk))
    };

    // --- Boot #2 (FULL COLD RESTART): fresh SignerEngine + fresh empty-RAM WitnessCache + fresh server ---
    let cold_start = Instant::now();
    let cold_eng = SignerEngine::open(
        persisted_storage,
        DeterministicTestRng::new([0x99; 32]),
        AtomicClock::new(100_000),
    ).unwrap();
    let cold_tr = Arc::new(InProcessTransport::new(cold_eng));
    let cold_witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let cold_sched = GroupCommitScheduler::spawn(cold_tr, Arc::clone(&cold_witness), Duration::ZERO);
    let cold_router = build_router(cold_sched, &HttpServerConfig { enable_admin_http: false, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default() });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, cold_router, Some(srv_tls), rx).await; });

    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &format!("/api/v1/pq/sign/{xmss_pk_hex}"), att_json(352, 10, 11, 0xcc)).await;
    let elapsed = cold_start.elapsed();
    assert_eq!(st, StatusCode::OK);
    let j: Value = serde_json::from_slice(&b).unwrap();
    let sr: Root = parse_hex_fixed(j["signing_root"].as_str().unwrap(), "sr").unwrap();
    let sig = parse_hex_vec(j["signature"].as_str().unwrap(), "sig").unwrap();
    assert!(lean_xmss::verify(&upstream_pk, &sr, &lean_xmss::LeanXmssSignature::from_bytes(&sig.try_into().unwrap())));
    assert_eq!(cold_witness.disk_cold_loads.load(Ordering::Relaxed), 1, "must cold-load once from flat disk cache");
    assert!(elapsed < Duration::from_secs(5), "cold-restart first sig too slow: {elapsed:?}");

    let (st, _) = mtls_request_h2(addr, h2_tls, Method::POST, &format!("/api/v1/pq/sign/{xmss_pk_hex}"), att_json(320, 9, 10, 0xdd)).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let _ = tx.send(true);
}

#[test]
fn striped_grinder_matches_sequential_minimal_c_offset() {
    let seed = [0x66u8; 32];
    let s_seed = xmss::scheme_seed(&seed);
    let pp = xmss::public_param(&s_seed);
    for i in 0..8u32 {
        let mut msg = [0u8; 32];
        msg[0] = i as u8;
        msg[31] = (i * 17) as u8;
        let r0 = xmss::derive_r0_layer0(&pp, &seed, 65_536 + i, &msg);
        let seq = grind_single_sequential(&pp, 65_536 + i, &msg, r0);
        let striped = grind_single_striped(&pp, 65_536 + i, &msg, r0);
        assert_eq!(striped, seq, "striped grinder MUST find identical minimum c_offset at i={i}");
        assert!(striped < MAX_HOST_C_OFFSET);
    }
}
