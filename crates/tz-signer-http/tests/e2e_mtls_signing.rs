//! Default-profile live mTLS HTTP/1.1 & HTTP/2 end-to-end BLS signing & HTTP security tests:
//! - Bind policy validation, unauthenticated mTLS rejection, HTTP/1.1 + HTTP/2 BLS signing
//! - Slashing 412, policy 403, signingRoot mismatch 400
//! - Removed legacy `/api/v1/pq/publicKeys` returns 404
//! - `--enable-metrics=false` returns 404 even when `--enable-admin-http=true`
//! - Pre-auth TLS handshake semaphore isolation, graceful shutdown drain, `/upcheck` 503 after stop,
//!   and `HttpDaemonArgs` bool flag parsing.

#![cfg(not(feature = "v25-dev-unlocked"))]

mod common;

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use clap::Parser;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio_rustls::TlsConnector;
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_vec, ta_error_http_status};
use tz_signer_http::cli::HttpDaemonArgs;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{
    build_admin_router, build_router, serve_listener, serve_listener_with_limits, HttpServerConfig,
    ServerLimits,
};
use tz_signer_http::tls::{build_server_config_from_pem, validate_bind_policy};
use tz_signer_http::transport::{is_read_only_cmd, output_capacity_for_cmd, TeeError, TeeTransport};
use tz_signer_wire::*;

use common::{
    att_json, build_client_tls, fork_info_json, generate_mtls_fixture, make_initialized_transport,
    mtls_request_h1, mtls_request_h2, Ed25519Admin,
};

#[tokio::test]
async fn bls_mtls_h1_h2_signing_slashing_policy_metrics_404_and_removed_pq_404() {
    assert!(validate_bind_policy("0.0.0.0:9000", false, false).is_err());
    let local_addrs = validate_bind_policy("127.0.0.1:9000", false, false).unwrap();
    assert_eq!(local_addrs.len(), 1);
    assert!(local_addrs[0].ip().is_loopback());
    let remote_addrs = validate_bind_policy("0.0.0.0:9443", true, false).unwrap();
    assert_eq!(remote_addrs.len(), 1);

    let fix = generate_mtls_fixture();
    let srv_tls =
        build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem))
            .unwrap();
    let admin = Ed25519Admin::new([0x11; 32]);
    let tr = make_initialized_transport(&admin);
    let kg = admin.sign_envelope(
        1,
        &AdminAction::GenerateKey {
            scheme_id: SCHEME_BLS,
            with_vrf: false,
            inline_finalize_top: false,
        },
    );
    let raw_kg = tr.invoke(CMD_ADMIN, &kg).unwrap();
    let TaResult::Ok(AdminResponse::KeyGenerated(vinfo)) = decode_frame(&raw_kg).unwrap() else {
        panic!("expected KeyGenerated");
    };
    let bls_pk = vinfo.bls_pk.unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(
        Arc::clone(&tr) as Arc<dyn TeeTransport>,
        Arc::new(WitnessCache::new(tmp.path()).unwrap()),
        Duration::from_millis(2),
    );
    #[allow(clippy::needless_update)]
    let router = build_router(
        Arc::clone(&sched),
        &HttpServerConfig {
            enable_admin_http: false,
            enable_metrics: true,
            tls_server_config: Some(Arc::clone(&srv_tls)),
            ..HttpServerConfig::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, Some(srv_tls), rx).await;
    });

    // Unauthenticated TLS client MUST be rejected.
    let no_cert_tls = build_client_tls(&fix, false, vec![b"http/1.1".to_vec()]);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let unauth_res = async {
        let conn = TlsConnector::from(no_cert_tls)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await?;
        let (mut sender, h1) = hyper::client::conn::http1::handshake(TokioIo::new(conn))
            .await
            .map_err(std::io::Error::other)?;
        tokio::spawn(async move {
            let _ = h1.await;
        });
        let req = Request::builder()
            .uri("/upcheck")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.map_err(std::io::Error::other)
    }
    .await;
    assert!(unauth_res.is_err(), "mTLS MUST reject client without trusted cert");

    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);

    let (st1, b1) =
        mtls_request_h1(addr, Arc::clone(&h1_tls), Method::GET, "/upcheck", vec![], "text/plain")
            .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(b1, b"OK");

    // Removed legacy V4 PQ endpoint MUST return 404.
    let (st_pq, _) = mtls_request_h2(
        addr,
        Arc::clone(&h2_tls),
        Method::GET,
        "/api/v1/pq/publicKeys",
        vec![],
    )
    .await;
    assert_eq!(st_pq, StatusCode::NOT_FOUND);

    // BLS publicKeys & HTTP/1.1 + HTTP/2 signing + slashing 412 + policy 403 + bad signingRoot 400.
    let (st_pks, b_pks) = mtls_request_h1(
        addr,
        Arc::clone(&h1_tls),
        Method::GET,
        "/api/v1/eth2/publicKeys",
        vec![],
        "application/json",
    )
    .await;
    assert_eq!(st_pks, StatusCode::OK);
    let bls_pks: Vec<String> = serde_json::from_slice(&b_pks).unwrap();
    assert_eq!(bls_pks, vec![encode_hex_0x(&bls_pk)]);

    let bls_path = format!("/api/v1/eth2/sign/{}", encode_hex_0x(&bls_pk));
    let (st_sig1, b_sig1) = mtls_request_h1(
        addr,
        Arc::clone(&h1_tls),
        Method::POST,
        &bls_path,
        att_json(320, 9, 10, 0xaa),
        "application/json",
    )
    .await;
    assert_eq!(st_sig1, StatusCode::OK);
    let sig_json: Value = serde_json::from_slice(&b_sig1).unwrap();
    assert_eq!(
        parse_hex_vec(sig_json["signature"].as_str().unwrap(), "bls_sig")
            .unwrap()
            .len(),
        96
    );

    // HTTP/2 advancing attestation succeeds.
    tr.with_engine(|e| e.clock().advance(500_000));
    let (st_sig2, b_sig2) = mtls_request_h2(
        addr,
        Arc::clone(&h2_tls),
        Method::POST,
        &bls_path,
        att_json(352, 10, 11, 0xbb),
    )
    .await;
    assert_eq!(st_sig2, StatusCode::OK);
    let sig_json2: Value = serde_json::from_slice(&b_sig2).unwrap();
    assert_eq!(
        parse_hex_vec(sig_json2["signature"].as_str().unwrap(), "bls_sig")
            .unwrap()
            .len(),
        96
    );

    // Double vote -> 412 Precondition Failed.
    let (st_slash, _) = mtls_request_h1(
        addr,
        Arc::clone(&h1_tls),
        Method::POST,
        &bls_path,
        att_json(320, 9, 10, 0xcc),
        "application/json",
    )
    .await;
    assert_eq!(st_slash, StatusCode::PRECONDITION_FAILED);

    // Disallowed fee recipient -> 403 Forbidden.
    let bad_reg = serde_json::to_vec(&json!({
        "type": "VALIDATOR_REGISTRATION",
        "validator_registration": {
            "fee_recipient": encode_hex_0x(&[0xbb; 20]),
            "gas_limit": "30000000",
            "timestamp": "1700000000",
            "pubkey": encode_hex_0x(&bls_pk)
        }
    }))
    .unwrap();
    let (st_forbid, _) = mtls_request_h1(
        addr,
        Arc::clone(&h1_tls),
        Method::POST,
        &bls_path,
        bad_reg,
        "application/json",
    )
    .await;
    assert_eq!(st_forbid, StatusCode::FORBIDDEN);

    // Mismatched signingRoot -> 400 Bad Request.
    let bad_sr = serde_json::to_vec(&json!({
        "type": "RANDAO_REVEAL",
        "signingRoot": encode_hex_0x(&[0xff; 32]),
        "fork_info": fork_info_json(),
        "randao_reveal": { "epoch": "10" }
    }))
    .unwrap();
    let (st_bad_sr, _) = mtls_request_h1(
        addr,
        Arc::clone(&h1_tls),
        Method::POST,
        &bls_path,
        bad_sr,
        "application/json",
    )
    .await;
    assert_eq!(st_bad_sr, StatusCode::BAD_REQUEST);

    let (st_m, mbytes) =
        mtls_request_h1(addr, h1_tls, Method::GET, "/metrics", vec![], "text/plain").await;
    assert_eq!(st_m, StatusCode::OK);
    let mtxt = String::from_utf8(mbytes).unwrap();
    assert!(mtxt.contains("tz_signer_bls_signed_total 2"));

    let _ = tx.send(true);
}

#[tokio::test]
async fn enable_metrics_false_returns_404_and_upcheck_503_after_shutdown() {
    let fix = generate_mtls_fixture();
    let srv_tls =
        build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem))
            .unwrap();
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let admin = Ed25519Admin::new([0x81; 32]);
    let tr = make_initialized_transport(&admin);
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(
        tr as Arc<dyn TeeTransport>,
        Arc::new(WitnessCache::new(tmp.path()).unwrap()),
        Duration::ZERO,
    );
    #[allow(clippy::needless_update)]
    let router = build_router(
        Arc::clone(&sched),
        &HttpServerConfig {
            enable_admin_http: true,
            enable_metrics: false,
            tls_server_config: Some(Arc::clone(&srv_tls)),
            ..HttpServerConfig::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, Some(srv_tls), rx).await;
    });

    let (st_metrics, _) =
        mtls_request_h1(addr, Arc::clone(&h1_tls), Method::GET, "/metrics", vec![], "text/plain")
            .await;
    assert_eq!(st_metrics, StatusCode::NOT_FOUND);

    sched.shutdown();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(sched.is_closed());
    let (st_down, _) =
        mtls_request_h1(addr, h1_tls, Method::GET, "/upcheck", vec![], "text/plain").await;
    assert_eq!(st_down, StatusCode::SERVICE_UNAVAILABLE);

    let _ = tx.send(true);
}

struct GateAdminReplyTransport {
    inner: Arc<dyn TeeTransport>,
    committed: Arc<Notify>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl TeeTransport for GateAdminReplyTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        let out = self.inner.invoke(cmd_id, input_frame);
        if cmd_id == CMD_ADMIN {
            self.committed.notify_one();
            let (lock, cvar) = &*self.release;
            let mut released = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*released {
                released = cvar.wait(released).unwrap_or_else(|e| e.into_inner());
            }
        }
        out
    }
}

#[tokio::test]
async fn pre_auth_tls_isolation_graceful_drain_and_cli_bool_flags() {
    assert_eq!(output_capacity_for_cmd(CMD_GET_PUBKEYS), MAX_WIRE_MESSAGE_SIZE);
    assert!(is_read_only_cmd(CMD_GET_PUBKEYS));
    assert!(is_read_only_cmd(CMD_GET_STATUS));
    assert!(!is_read_only_cmd(CMD_SIGN_BATCH));
    assert!(!is_read_only_cmd(CMD_ADMIN));
    assert!(!is_read_only_cmd(CMD_INIT));
    assert_eq!(ta_error_http_status(TaError::InvalidSignature), 500);
    assert_eq!(ta_error_http_status(TaError::ValidatorHandoverLocked), 403);

    let d0 = HttpDaemonArgs::try_parse_from(["tz-signer-http"]).unwrap();
    assert!(d0.enable_metrics && !d0.enable_admin_http);
    let d1 = HttpDaemonArgs::try_parse_from([
        "tz-signer-http",
        "--enable-metrics=false",
        "--enable-admin-http=false",
    ])
    .unwrap();
    assert!(!d1.enable_metrics && !d1.enable_admin_http);
    let d2 =
        HttpDaemonArgs::try_parse_from(["tz-signer-http", "--enable-metrics", "--enable-admin-http"])
            .unwrap();
    assert!(d2.enable_metrics && d2.enable_admin_http);

    let fix = generate_mtls_fixture();
    let srv_tls =
        build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem))
            .unwrap();
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let admin = Ed25519Admin::new([0x51; 32]);
    let committed = Arc::new(Notify::new());
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let tr: Arc<dyn TeeTransport> = Arc::new(GateAdminReplyTransport {
        inner: make_initialized_transport(&admin) as Arc<dyn TeeTransport>,
        committed: Arc::clone(&committed),
        release: Arc::clone(&release),
    });
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(
        tr,
        Arc::new(WitnessCache::new(tmp.path()).unwrap()),
        Duration::ZERO,
    );
    #[allow(clippy::needless_update)]
    let router = build_admin_router(
        sched,
        &HttpServerConfig {
            enable_admin_http: true,
            enable_metrics: true,
            tls_server_config: Some(Arc::clone(&srv_tls)),
            ..HttpServerConfig::default()
        },
    );
    let limits = ServerLimits {
        max_conns: 2,
        max_tls_handshakes: 4,
        tls_handshake_timeout: Duration::from_millis(600),
        graceful_drain_timeout: Duration::from_secs(5),
        ..ServerLimits::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_handle =
        tokio::spawn(async move { serve_listener_with_limits(listener, router, Some(srv_tls), rx, limits).await });

    let _stalled_1 = TcpStream::connect(addr).await.unwrap();
    let _stalled_2 = TcpStream::connect(addr).await.unwrap();
    let _stalled_3 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let (st_ok, _) = mtls_request_h1(
        addr,
        Arc::clone(&h1_tls),
        Method::GET,
        "/api/v1/tz/status",
        vec![],
        "application/octet-stream",
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    let kg_env = admin.sign_envelope(
        1,
        &AdminAction::GenerateKey {
            scheme_id: SCHEME_BLS,
            with_vrf: false,
            inline_finalize_top: false,
        },
    );
    let inflight = tokio::spawn(mtls_request_h1(
        addr,
        h1_tls,
        Method::POST,
        "/api/v1/tz/admin",
        kg_env,
        "application/octet-stream",
    ));
    committed.notified().await;
    let _ = tx.send(true);
    tokio::time::sleep(Duration::from_millis(20)).await;
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
    }
    let (st_inflight, _) = inflight.await.unwrap();
    assert_eq!(st_inflight, StatusCode::OK);
    srv_handle.await.unwrap().unwrap();
}
