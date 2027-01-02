//! P2-3 Dual-Tier Admin mTLS Security Boundary Integration Tests (runs in ALL builds):
//! 1. `--bind` (`build_router`) returns 404 on ALL `/api/v1/tz/*` routes.
//! 2. Plaintext `--enable-admin-http` on `127.0.0.1` / `[::1]` fails closed at startup
//!    even with `--allow-insecure-remote-http`.
//! 3. Same CA path, canonical alias, copied identical CA PEM bytes, or overlapping CA bundle
//!    for `--tls-admin-client-ca` vs `--tls-client-ca` fails closed at startup, plus bind collisions.
//! 4. Real live mTLS handshake isolation: Admin client cert succeeds on `--admin-bind` and is
//!    rejected on `--bind`; Consensus client cert succeeds on `--bind` and is rejected on `--admin-bind`.

mod common;

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tz_test_support::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::admin_tls::{
    ensure_distinct_ca_pems, validate_and_build_admin_listener, AdminTlsPolicyInput,
};
use tz_signer_http::cli::HttpDaemonArgs;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{
    build_admin_router, build_router, serve_listener, HttpServerConfig,
};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{InProcessTransport, TeeTransport};

use common::{build_client_tls_from_pems, generate_dual_tier_mtls_fixture, mtls_request_h1};

async fn try_mtls_get(addr: SocketAddr, tls: Arc<rustls::ClientConfig>, path: &str) -> Result<StatusCode, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| format!("tcp: {e}"))?;
    let conn = TlsConnector::from(tls)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    let (mut sender, h1) = hyper::client::conn::http1::handshake(TokioIo::new(conn))
        .await
        .map_err(|e| format!("h1: {e}"))?;
    tokio::spawn(async move {
        let _ = h1.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("req: {e}"))?;
    let st = resp.status();
    let _ = resp.into_body().collect().await.map_err(|e| format!("body: {e}"))?;
    Ok(st)
}

#[test]
fn p2_3_plaintext_admin_http_and_ca_or_bind_collisions_fail_closed() {
    let fix = generate_dual_tier_mtls_fixture();
    let tmp = tempfile::tempdir().unwrap();
    let cert_p = tmp.path().join("server.pem");
    let key_p = tmp.path().join("server.key");
    let cons_ca_p = tmp.path().join("consensus-ca.pem");
    let cons_ca_copy_p = tmp.path().join("consensus-ca-copy.pem");
    let admin_ca_p = tmp.path().join("admin-ca.pem");
    let combined_ca_p = tmp.path().join("combined-ca.pem");

    fs::write(&cert_p, &fix.server_cert_pem).unwrap();
    fs::write(&key_p, &fix.server_key_pem).unwrap();
    fs::write(&cons_ca_p, &fix.consensus_ca_pem).unwrap();
    fs::write(&cons_ca_copy_p, &fix.consensus_ca_pem).unwrap();
    fs::write(&admin_ca_p, &fix.admin_ca_pem).unwrap();
    let mut combined = fix.admin_ca_pem.clone();
    combined.extend_from_slice(&fix.consensus_ca_pem);
    fs::write(&combined_ca_p, &combined).unwrap();

    let cons_addrs: Vec<SocketAddr> = vec!["127.0.0.1:9000".parse().unwrap()];

    // 1. Plaintext admin on 127.0.0.1 & [::1] MUST fail closed even with allow_insecure_remote_http=true!
    for admin_bind in ["127.0.0.1:9443", "[::1]:9443"] {
        for allow_insecure in [false, true] {
            let res = validate_and_build_admin_listener(&AdminTlsPolicyInput {
                consensus_bind: "127.0.0.1:9000",
                consensus_addrs: &cons_addrs,
                admin_bind,
                tls_cert: None,
                tls_key: None,
                consensus_client_ca: None,
                admin_client_ca: None,
                allow_insecure_remote_http: allow_insecure,
            });
            assert!(res.is_err(), "plaintext admin on {admin_bind} (allow_insecure={allow_insecure}) must fail");

            // Server TLS without --tls-admin-client-ca MUST also fail closed!
            let res_no_ca = validate_and_build_admin_listener(&AdminTlsPolicyInput {
                consensus_bind: "127.0.0.1:9000",
                consensus_addrs: &cons_addrs,
                admin_bind,
                tls_cert: Some(&cert_p),
                tls_key: Some(&key_p),
                consensus_client_ca: Some(&cons_ca_p),
                admin_client_ca: None,
                allow_insecure_remote_http: allow_insecure,
            });
            assert!(res_no_ca.is_err(), "admin without --tls-admin-client-ca must fail");
        }
    }

    // 2. Same CA path -> rejected.
    let same_path = validate_and_build_admin_listener(&AdminTlsPolicyInput {
        consensus_bind: "127.0.0.1:9000",
        consensus_addrs: &cons_addrs,
        admin_bind: "127.0.0.1:9443",
        tls_cert: Some(&cert_p),
        tls_key: Some(&key_p),
        consensus_client_ca: Some(&cons_ca_p),
        admin_client_ca: Some(&cons_ca_p),
        allow_insecure_remote_http: false,
    });
    assert!(same_path.is_err(), "identical CA path must be rejected");

    // 3. Relative/canonical alias to the same CA file -> rejected.
    let sub = tmp.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let alias_path = sub.join("..").join("consensus-ca.pem");
    let alias_res = validate_and_build_admin_listener(&AdminTlsPolicyInput {
        consensus_bind: "127.0.0.1:9000",
        consensus_addrs: &cons_addrs,
        admin_bind: "127.0.0.1:9443",
        tls_cert: Some(&cert_p),
        tls_key: Some(&key_p),
        consensus_client_ca: Some(&cons_ca_p),
        admin_client_ca: Some(&alias_path),
        allow_insecure_remote_http: false,
    });
    assert!(alias_res.is_err(), "canonical alias to consensus CA must be rejected");

    // 4. Copied identical CA PEM bytes at a different file path -> rejected!
    let copied_res = validate_and_build_admin_listener(&AdminTlsPolicyInput {
        consensus_bind: "127.0.0.1:9000",
        consensus_addrs: &cons_addrs,
        admin_bind: "127.0.0.1:9443",
        tls_cert: Some(&cert_p),
        tls_key: Some(&key_p),
        consensus_client_ca: Some(&cons_ca_p),
        admin_client_ca: Some(&cons_ca_copy_p),
        allow_insecure_remote_http: false,
    });
    assert!(copied_res.is_err(), "copied identical consensus CA PEM bytes must be rejected");

    // 5. Overlapping multi-cert bundle containing consensus CA -> rejected!
    let bundle_res = validate_and_build_admin_listener(&AdminTlsPolicyInput {
        consensus_bind: "127.0.0.1:9000",
        consensus_addrs: &cons_addrs,
        admin_bind: "127.0.0.1:9443",
        tls_cert: Some(&cert_p),
        tls_key: Some(&key_p),
        consensus_client_ca: Some(&cons_ca_p),
        admin_client_ca: Some(&combined_ca_p),
        allow_insecure_remote_http: false,
    });
    assert!(bundle_res.is_err(), "admin CA bundle overlapping consensus CA must be rejected");

    // 6. Bind address collision (--admin-bind == --bind or 0.0.0.0:9000 vs 127.0.0.1:9000) -> rejected!
    for colliding_bind in ["127.0.0.1:9000", "0.0.0.0:9000"] {
        let collide = validate_and_build_admin_listener(&AdminTlsPolicyInput {
            consensus_bind: "127.0.0.1:9000",
            consensus_addrs: &cons_addrs,
            admin_bind: colliding_bind,
            tls_cert: Some(&cert_p),
            tls_key: Some(&key_p),
            consensus_client_ca: Some(&cons_ca_p),
            admin_client_ca: Some(&admin_ca_p),
            allow_insecure_remote_http: false,
        });
        assert!(collide.is_err(), "colliding admin bind {colliding_bind} must be rejected");
    }

    // 7. Distinct CA PEMs & distinct bind -> succeeds!
    assert!(ensure_distinct_ca_pems(&fix.consensus_ca_pem, &fix.admin_ca_pem).is_ok());
    let ok = validate_and_build_admin_listener(&AdminTlsPolicyInput {
        consensus_bind: "127.0.0.1:9000",
        consensus_addrs: &cons_addrs,
        admin_bind: "127.0.0.1:9443",
        tls_cert: Some(&cert_p),
        tls_key: Some(&key_p),
        consensus_client_ca: Some(&cons_ca_p),
        admin_client_ca: Some(&admin_ca_p),
        allow_insecure_remote_http: false,
    });
    assert!(ok.is_ok(), "distinct admin CA and bind must succeed: {:?}", ok.err());
}

#[tokio::test]
async fn p2_3_live_dual_tier_mtls_isolation_and_bind_404_on_tz_routes() {
    let fix = generate_dual_tier_mtls_fixture();
    let cons_srv_tls = build_server_config_from_pem(
        &fix.server_cert_pem,
        &fix.server_key_pem,
        Some(&fix.consensus_ca_pem),
    )
    .unwrap();
    let admin_srv_tls = build_server_config_from_pem(
        &fix.server_cert_pem,
        &fix.server_key_pem,
        Some(&fix.admin_ca_pem),
    )
    .unwrap();

    let cons_client_tls = build_client_tls_from_pems(
        &fix.server_ca_pem,
        &fix.consensus_client_cert_pem,
        &fix.consensus_client_key_pem,
        vec![b"http/1.1".to_vec()],
    );
    let admin_client_tls = build_client_tls_from_pems(
        &fix.server_ca_pem,
        &fix.admin_client_cert_pem,
        &fix.admin_client_key_pem,
        vec![b"http/1.1".to_vec()],
    );

    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x21; 32]),
        TestMonotonicClock::new(0),
    )
    .unwrap();
    let tr = Arc::new(InProcessTransport::new(eng));
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(
        tr as Arc<dyn TeeTransport>,
        Arc::new(WitnessCache::new(tmp.path()).unwrap()),
        Duration::ZERO,
    );

    #[allow(clippy::needless_update)]
    let cfg = HttpServerConfig {
        enable_admin_http: true,
        enable_metrics: true,
        tls_server_config: Some(Arc::clone(&cons_srv_tls)),
        ..HttpServerConfig::default()
    };
    let cons_router = build_router(Arc::clone(&sched), &cfg);
    let admin_router = build_admin_router(sched, &cfg);

    let cons_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cons_addr = cons_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let (tx, rx) = watch::channel(false);
    let rx_admin = rx.clone();
    tokio::spawn(async move {
        let _ = serve_listener(cons_listener, cons_router, Some(cons_srv_tls), rx).await;
    });
    tokio::spawn(async move {
        let _ = serve_listener(admin_listener, admin_router, Some(admin_srv_tls), rx_admin).await;
    });

    // 1. Consensus client cert succeeds on --bind (/upcheck -> 200) and gets 404 on ALL /api/v1/tz/*!
    let (st_up, body) = mtls_request_h1(
        cons_addr,
        Arc::clone(&cons_client_tls),
        Method::GET,
        "/upcheck",
        vec![],
        "text/plain",
    )
    .await;
    assert_eq!(st_up, StatusCode::OK);
    assert_eq!(body, b"OK");

    for (method, path) in [
        (Method::GET, "/api/v1/tz/status"),
        (Method::GET, "/api/v1/tz/pubkeys"),
        (Method::POST, "/api/v1/tz/init"),
        (Method::POST, "/api/v1/tz/admin"),
        (Method::GET, "/api/v1/tz/v25/status"),
        (Method::POST, "/api/v1/tz/v25/init"),
        (Method::POST, "/api/v1/tz/v25/sign"),
        (Method::POST, "/api/v1/tz/v25/eip8559/export"),
        (Method::POST, "/api/v1/tz/v25/eip8559/import"),
    ] {
        let (st, _) = mtls_request_h1(
            cons_addr,
            Arc::clone(&cons_client_tls),
            method,
            path,
            vec![],
            "application/octet-stream",
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "--bind MUST return 404 on {path}");
    }

    // 2. Consensus client cert MUST be rejected at TLS handshake on --admin-bind!
    let cons_on_admin = try_mtls_get(admin_addr, Arc::clone(&cons_client_tls), "/api/v1/tz/status").await;
    assert!(
        cons_on_admin.is_err(),
        "consensus client cert MUST fail TLS handshake on --admin-bind, got {cons_on_admin:?}"
    );

    // 3. Admin client cert MUST be rejected at TLS handshake on --bind!
    let admin_on_cons = try_mtls_get(cons_addr, Arc::clone(&admin_client_tls), "/upcheck").await;
    assert!(
        admin_on_cons.is_err(),
        "admin client cert MUST fail TLS handshake on --bind, got {admin_on_cons:?}"
    );

    // 4. Admin client cert succeeds on --admin-bind (/api/v1/tz/status -> 200 OK)!
    let (st_adm, _) = mtls_request_h1(
        admin_addr,
        admin_client_tls,
        Method::GET,
        "/api/v1/tz/status",
        vec![],
        "application/octet-stream",
    )
    .await;
    assert_eq!(st_adm, StatusCode::OK);

    let _ = tx.send(true);
}

#[test]
fn cli_admin_and_v25_dev_flag_defaults() {
    let args = HttpDaemonArgs::try_parse_from(["tz-signer-http"]).unwrap();
    assert_eq!(args.admin_bind, "127.0.0.1:9443");
    assert!(args.tls_admin_client_ca.is_none());
    assert!(!args.enable_admin_http);
    #[cfg(feature = "experimental-suites")]
    assert!(!args.enable_v25_dev_routes);

    #[cfg(feature = "experimental-suites")]
    {
        let on = HttpDaemonArgs::try_parse_from([
            "tz-signer-http",
            "--enable-v25-dev-routes",
            "--admin-bind",
            "127.0.0.1:9555",
            "--tls-admin-client-ca",
            "admin-ca.pem",
        ])
        .unwrap();
        assert!(on.enable_v25_dev_routes);
        assert_eq!(on.admin_bind, "127.0.0.1:9555");
        assert_eq!(on.tls_admin_client_ca.unwrap().to_str(), Some("admin-ca.pem"));
    }
}
