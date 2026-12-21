#![cfg(feature = "legacy-v4-tests")]

//! Live mTLS HTTP/1.1 & HTTP/2 end-to-end tests: BLS, leanXMSS, VRF, EIP-8483 PoP,
//! bind-policy validation, slashing/leaf-reuse/VRF-replay `412`, policy `403`, and concurrent batching.

mod common;

use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tz_signer_core::crypto::{bls, vrf};
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed, parse_hex_vec};
use tz_signer_http::pq_witness::{WitnessCache, VRF_TREE_FILE_LEN, XMSS_TREE_FILE_LEN};
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::{build_server_config_from_pem, validate_bind_policy};
use tz_signer_http::transport::TeeTransport;
use tz_signer_wire::*;

use common::{
    att_json, build_client_tls, fork_info_json, generate_mtls_fixture, make_initialized_transport,
    mtls_request_h1, mtls_request_h2, HybridAdmin, GVR,
};

#[tokio::test]
async fn mtls_rejects_unauthenticated_and_enforces_bind_policy() {
    assert!(validate_bind_policy("0.0.0.0:9000", false, false).is_err());
    let local_addrs = validate_bind_policy("127.0.0.1:9000", false, false).unwrap();
    assert_eq!(local_addrs.len(), 1);
    assert!(local_addrs[0].ip().is_loopback());
    let remote_addrs = validate_bind_policy("0.0.0.0:9443", true, false).unwrap();
    assert_eq!(remote_addrs.len(), 1);

    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let admin = HybridAdmin::new([0x11; 32], [0x22; 32]);
    let tr = make_initialized_transport(&admin);
    let kg = admin.sign_envelope(1, &AdminAction::GenerateKey { scheme_id: SCHEME_BLS, with_vrf: false, inline_finalize_top: false });
    let _ = tr.invoke(CMD_ADMIN, &kg).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::new(WitnessCache::new(tmp.path()).unwrap()), Duration::ZERO);
    let router = build_router(sched, &HttpServerConfig { enable_admin_http: false, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default() });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

    let no_cert_tls = build_client_tls(&fix, false, vec![b"http/1.1".to_vec()]);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let unauth_res = async {
        let conn = TlsConnector::from(no_cert_tls).connect(ServerName::try_from("localhost").unwrap(), tcp).await?;
        let (mut sender, h1) = hyper::client::conn::http1::handshake(TokioIo::new(conn)).await.map_err(std::io::Error::other)?;
        tokio::spawn(async move { let _ = h1.await; });
        let req = Request::builder().uri("/upcheck").header("host", "localhost").body(Full::new(Bytes::new())).unwrap();
        sender.send_request(req).await.map_err(std::io::Error::other)
    }.await;
    assert!(unauth_res.is_err(), "mTLS MUST reject client without trusted cert");

    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let (st1, b1) = mtls_request_h1(addr, h1_tls, Method::GET, "/upcheck", vec![], "text/plain").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(b1, b"OK");

    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);
    let (st2, b2) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::GET, "/upcheck", vec![]).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(b2, b"OK");

    let disable_env = admin.sign_envelope(2, &AdminAction::DisableKey { slot_id: ValidatorSlotId(0) });
    let bad_pop = serde_json::to_vec(&json!({ "admin_envelope_hex": encode_hex_0x(&disable_env) })).unwrap();
    let (st_bad, _) = mtls_request_h2(addr, h2_tls, Method::POST, "/api/v1/pq/pop", bad_pop).await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST, "/api/v1/pq/pop must reject non-SignEip8483Pop envelopes");
    let st_raw = tr.invoke(CMD_GET_STATUS, &[]).unwrap();
    let TaResult::Ok(st_after) = decode_frame::<TaResult<StatusResponse>>(&st_raw).unwrap() else { panic!("status") };
    assert_eq!(st_after.admin_nonce, 1);
    assert_eq!(st_after.active_slot_count, 1);

    let _ = tx.send(true);
}

#[tokio::test]
async fn e2e_mtls_bls_xmss_vrf_pop_and_concurrent_batch() {
    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let admin = HybridAdmin::new([0x12; 32], [0x23; 32]);
    let tr = make_initialized_transport(&admin);
    let tmp = tempfile::tempdir().unwrap();
    let witness = Arc::new(WitnessCache::new(tmp.path()).unwrap());
    let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::clone(&witness), Duration::from_millis(2));
    let router = build_router(Arc::clone(&sched), &HttpServerConfig { enable_admin_http: true, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)), ..HttpServerConfig::default() });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);

    let keygen_env = admin.sign_envelope(1, &AdminAction::GenerateKey {
        scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false,
    });
    let (st, raw) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, "/api/v1/tz/admin", keygen_env, "application/octet-stream").await;
    assert_eq!(st, StatusCode::OK);
    let TaResult::Ok(AdminResponse::KeyGenerated(vinfo)) = decode_frame(&raw).unwrap() else { panic!("expected KeyGenerated") };
    let bls_pk = vinfo.bls_pk.unwrap();

    let slot_tree_idx = (LeafRegionBounds::default_regions()[LeafRegionId::SlotDuty as usize].start >> 16) as u16;
    let warm_body = serde_json::to_vec(&json!({ "bottom_trees": [0, 1, slot_tree_idx], "vrf_chunks": [0] })).unwrap();
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, "/api/v1/tz/warm/0", warm_body, "application/json").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(std::fs::metadata(witness.bottom_path(ValidatorSlotId(0), 1)).unwrap().len() as usize, XMSS_TREE_FILE_LEN);
    assert_eq!(std::fs::metadata(witness.vrf_path(ValidatorSlotId(0), 0)).unwrap().len() as usize, VRF_TREE_FILE_LEN);

    let (st, b) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::GET, "/api/v1/eth2/publicKeys", vec![], "application/json").await;
    assert_eq!(st, StatusCode::OK);
    let bls_pks: Vec<String> = serde_json::from_slice(&b).unwrap();
    assert_eq!(bls_pks, vec![encode_hex_0x(&bls_pk)]);

    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::GET, "/api/v1/pq/publicKeys", vec![]).await;
    assert_eq!(st, StatusCode::OK);
    let pq_list: Vec<Value> = serde_json::from_slice(&b).unwrap();
    let xmss_pk_hex = pq_list[0]["xmss_pubkey"].as_str().unwrap().to_string();
    let xmss_pk_bytes: Bytes32 = parse_hex_fixed(&xmss_pk_hex, "xmss_pk").unwrap();
    let upstream_pk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk_bytes);
    let vrf_root_bytes: Bytes32 = parse_hex_fixed(pq_list[0]["vrf_chunks"][0]["vrf_root"].as_str().unwrap(), "vrf_root").unwrap();

    let pop_witness = witness.get_xmss_witness(ValidatorSlotId(0), 0, &GVR, &xmss_pk_bytes).unwrap();
    let pop_env = admin.sign_envelope(2, &AdminAction::SignEip8483Pop {
        slot_id: ValidatorSlotId(0), witness: pop_witness, c_offset: C_OFFSET_TA_FALLBACK,
    });
    let pop_req = serde_json::to_vec(&json!({ "admin_envelope_hex": encode_hex_0x(&pop_env) })).unwrap();
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, "/api/v1/pq/pop", pop_req).await;
    assert_eq!(st, StatusCode::OK);
    let pop_json: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(pop_json["xmss_leaf_index"], 0);
    let pop_digest: Root = parse_hex_fixed(pop_json["pop_digest"].as_str().unwrap(), "pop_digest").unwrap();
    let pop_bls_sig: Bytes96 = parse_hex_fixed(pop_json["bls_signature"].as_str().unwrap(), "pop_bls").unwrap();
    let pop_xmss_sig = parse_hex_vec(pop_json["xmss_signature"].as_str().unwrap(), "pop_xmss").unwrap();
    assert!(bls::verify_signing_root(&bls_pk, &pop_digest, &pop_bls_sig));
    assert!(lean_xmss::verify(&upstream_pk, &pop_digest, &lean_xmss::LeanXmssSignature::from_bytes(&pop_xmss_sig.try_into().unwrap())));
    assert!(pop_json["calldata"].as_str().unwrap().starts_with("0x"));

    let bls_path = format!("/api/v1/eth2/sign/{}", encode_hex_0x(&bls_pk));
    let (st, b) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, att_json(320, 9, 10, 0xaa), "application/json").await;
    assert_eq!(st, StatusCode::OK);
    let sig_json: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(parse_hex_vec(sig_json["signature"].as_str().unwrap(), "bls_sig").unwrap().len(), 96);
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, att_json(320, 9, 10, 0xbb), "application/json").await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);
    let bad_reg = serde_json::to_vec(&json!({
        "type": "VALIDATOR_REGISTRATION",
        "validator_registration": { "fee_recipient": encode_hex_0x(&[0xbb; 20]), "gas_limit": "30000000", "timestamp": "1700000000", "pubkey": encode_hex_0x(&bls_pk) }
    })).unwrap();
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, bad_reg, "application/json").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let bad_sr = serde_json::to_vec(&json!({
        "type": "RANDAO_REVEAL", "signingRoot": encode_hex_0x(&[0xff; 32]),
        "fork_info": fork_info_json(), "randao_reveal": { "epoch": "10" }
    })).unwrap();
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, bad_sr, "application/json").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let pq_path = format!("/api/v1/pq/sign/{xmss_pk_hex}");
    tr.with_engine(|e| e.clock().advance(500_000));
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &pq_path, att_json(352, 10, 11, 0xaa)).await;
    assert_eq!(st, StatusCode::OK);
    let pq_resp: Value = serde_json::from_slice(&b).unwrap();
    let pq_root: Root = parse_hex_fixed(pq_resp["signing_root"].as_str().unwrap(), "sr").unwrap();
    let pq_sig = parse_hex_vec(pq_resp["signature"].as_str().unwrap(), "pq_sig").unwrap();
    assert!(lean_xmss::verify(&upstream_pk, &pq_root, &lean_xmss::LeanXmssSignature::from_bytes(&pq_sig.try_into().unwrap())));
    let (st, _) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &pq_path, att_json(352, 10, 11, 0xbb)).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let vrf_path = format!("/api/v1/pq/vrf/{xmss_pk_hex}");
    let vrf_body = serde_json::to_vec(&json!({ "fork_info": fork_info_json(), "slot": "42" })).unwrap();
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &vrf_path, vrf_body.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let vj: Value = serde_json::from_slice(&b).unwrap();
    let secret: Bytes32 = parse_hex_fixed(vj["secret"].as_str().unwrap(), "secret").unwrap();
    let output: Bytes32 = parse_hex_fixed(vj["output"].as_str().unwrap(), "output").unwrap();
    assert_eq!(output, vrf::vrf_output(&GVR, 42, &secret));
    let w_vrf = witness.get_vrf_witness(ValidatorSlotId(0), 42, &GVR, &vrf_root_bytes).unwrap();
    assert!(vrf::verify_vrf_branch(0, 42, vrf::vrf_leaf(42, &secret), &w_vrf.path, &vrf_root_bytes));
    let (st, _) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &vrf_path, vrf_body).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    tr.with_engine(|e| e.clock().advance(2_000_000));
    let blk_body = serde_json::to_vec(&json!({
        "type": "BLOCK_PROPOSAL", "fork_info": fork_info_json(),
        "block_header": { "slot": "384", "proposer_index": "0", "parent_root": encode_hex_0x(&[0x10; 32]), "state_root": encode_hex_0x(&[0x20; 32]), "body_root": encode_hex_0x(&[0x30; 32]) }
    })).unwrap();
    let sync_body = serde_json::to_vec(&json!({
        "type": "SYNC_COMMITTEE_MESSAGE", "fork_info": fork_info_json(),
        "sync_committee_message": { "beacon_block_root": encode_hex_0x(&[0x40; 32]), "slot": "384" }
    })).unwrap();
    let vrf_384 = serde_json::to_vec(&json!({ "fork_info": fork_info_json(), "slot": "384" })).unwrap();
    let f_att = tokio::spawn(mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, pq_path.clone(), att_json(384, 11, 12, 0x12)));
    let f_blk = tokio::spawn(mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, pq_path.clone(), blk_body));
    let f_syn = tokio::spawn(mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, pq_path.clone(), sync_body));
    let f_vrf = tokio::spawn(mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, vrf_path.clone(), vrf_384));
    for f in [f_att, f_blk, f_syn] {
        let (st, b) = f.await.unwrap();
        assert_eq!(st, StatusCode::OK);
        let j: Value = serde_json::from_slice(&b).unwrap();
        let sr: Root = parse_hex_fixed(j["signing_root"].as_str().unwrap(), "sr").unwrap();
        let sig = parse_hex_vec(j["signature"].as_str().unwrap(), "sig").unwrap();
        assert!(lean_xmss::verify(&upstream_pk, &sr, &lean_xmss::LeanXmssSignature::from_bytes(&sig.try_into().unwrap())));
    }
    let (st_vrf, _) = f_vrf.await.unwrap();
    assert_eq!(st_vrf, StatusCode::OK);

    let (st, mbytes) = mtls_request_h1(addr, h1_tls, Method::GET, "/metrics", vec![], "text/plain").await;
    assert_eq!(st, StatusCode::OK);
    let mtxt = String::from_utf8(mbytes).unwrap();
    assert!(mtxt.contains("tz_signer_bls_signed_total 1"));
    assert!(mtxt.contains("tz_signer_xmss_signed_total 4"));
    assert!(mtxt.contains("tz_signer_vrf_revealed_total 2"));

    let _ = tx.send(true);
}
