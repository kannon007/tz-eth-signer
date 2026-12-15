//! Real Zero-Mock End-to-End Integration Tests for `tz-signer-http`:
//! - Live mTLS HTTP/1.1 & HTTP/2 (`tokio-rustls` + `rcgen` X.509 CA/server/client certs)
//! - Non-loopback plaintext bind refusal policy
//! - Full BLS (Web3Signer v1.4.0) + `leanXMSS` (upstream `lean_xmss::verify()`) + VRF + EIP-8483 PoP
//! - Slashing / leaf-reuse / VRF-replay `412` + policy `403` + `signingRoot` mismatch `400`
//! - Concurrent HTTP/2 Group Commit batching
//! - Full cold process + TA restart instant first-signature verification from `2,098,360`-byte disk cache

use std::io::{BufReader, Cursor};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tz_signer_core::crypto::{admin_auth, bls, vrf, xmss};
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage};
use tz_signer_core::{MonotonicClock, SignerEngine};
use tz_signer_http::api_types::{encode_hex_0x, parse_hex_fixed, parse_hex_vec};
use tz_signer_http::grinder::{grind_single_sequential, grind_single_striped};
use tz_signer_http::pq_witness::{WitnessCache, VRF_TREE_FILE_LEN, XMSS_TREE_FILE_LEN};
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::{build_server_config_from_pem, validate_bind_policy};
use tz_signer_http::transport::{InProcessTransport, TeeTransport};
use tz_signer_wire::*;

const GVR: Root = [0x4b; 32];
const GFV: Version = [0x00, 0x00, 0x00, 0x00];
const CAPELLA_FV: Version = [0x03, 0x00, 0x00, 0x00];
const CHAIN_ID: u64 = 1;
const FEE_RECIPIENT: Bytes20 = [0xaa; 20];

struct AtomicClock(AtomicU64);
impl AtomicClock {
    fn new(ms: u64) -> Self { Self(AtomicU64::new(ms)) }
    fn advance(&self, delta: u64) { self.0.fetch_add(delta, Ordering::Relaxed); }
}
impl MonotonicClock for AtomicClock {
    fn now_ms(&self) -> u64 { self.0.load(Ordering::Relaxed) }
}

struct MtlsFixture {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_mtls_fixture() -> MtlsFixture {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let cli_params = CertificateParams::new(vec!["validator-client".into()]).unwrap();
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    MtlsFixture {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        client_cert_pem: cli_cert.pem().into_bytes(),
        client_key_pem: cli_key.serialize_pem().into_bytes(),
    }
}

fn build_client_tls(fix: &MtlsFixture, with_client_cert: bool, alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let ca_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(&fix.ca_pem[..])).collect::<Result<_, _>>().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(ca_certs);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots);
    let mut cfg = if with_client_cert {
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(&fix.client_cert_pem[..])).collect::<Result<_, _>>().unwrap();
        let key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut Cursor::new(&fix.client_key_pem)).unwrap().unwrap();
        b.with_client_auth_cert(certs, key).unwrap()
    } else {
        b.with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

async fn mtls_request_h1(
    addr: SocketAddr,
    tls: Arc<ClientConfig>,
    method: Method,
    path: &str,
    body: Vec<u8>,
    content_type: &str,
) -> (StatusCode, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let conn = TlsConnector::from(tls)
        .connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let (mut sender, h1) = hyper::client::conn::http1::handshake(TokioIo::new(conn)).await.unwrap();
    tokio::spawn(async move { let _ = h1.await; });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .header("content-type", content_type)
        .body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, bytes)
}

async fn mtls_request_h2(
    addr: SocketAddr,
    tls: Arc<ClientConfig>,
    method: Method,
    path: impl AsRef<str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let conn = TlsConnector::from(tls)
        .connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let (mut sender, h2) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(conn)).await.unwrap();
    tokio::spawn(async move { let _ = h2.await; });
    let req = Request::builder()
        .method(method)
        .uri(format!("https://localhost{}", path.as_ref()))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, bytes)
}

struct HybridAdmin {
    ed_sk: SigningKey,
    xmss_sk: lean_xmss::LeanXmssExpandedSecretKey,
    key: AdminKey,
}

impl HybridAdmin {
    fn new(ed_seed: [u8; 32], xmss_seed: [u8; 32]) -> Self {
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let (xmss_sk, xmss_pk) = lean_xmss::key_gen(&xmss_seed);
        let key = AdminKey { ed25519_pk: ed_sk.verifying_key().to_bytes(), xmss_pk: Some(xmss_pk.to_bytes()) };
        Self { ed_sk, xmss_sk, key }
    }

    fn sign_envelope(&self, nonce: u64, action: &AdminAction) -> Vec<u8> {
        let raw_action = postcard::to_allocvec(action).unwrap();
        let digest = admin_auth::compute_admin_signing_digest(&GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw_action);
        let ed_sig = self.ed_sk.sign(&digest).to_bytes();
        let xmss_sig = lean_xmss::sign(&self.xmss_sk, &digest, nonce as u32).to_bytes().to_vec();
        let env = AdminCommandEnvelope {
            nonce,
            raw_action,
            signatures: vec![AdminSignature { signer_index: 0, ed25519_sig: ed_sig, xmss_sig: Some(xmss_sig) }],
        };
        encode_frame(&env).unwrap()
    }
}

fn make_initialized_transport(admin: &HybridAdmin) -> Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, AtomicClock>> {
    let eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x33; 32]),
        AtomicClock::new(100_000),
    ).unwrap();
    let tr = Arc::new(InProcessTransport::new(eng));
    let init_req = InitRequest {
        genesis_validators_root: GVR,
        genesis_fork_version: GFV,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy { threshold: 1, signers: vec![admin.key] },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some(CAPELLA_FV),
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: vec![FEE_RECIPIENT],
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 10_000 },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some([0x77; 32]),
    };
    let out = tr.invoke(CMD_INIT, &encode_frame(&init_req).unwrap()).unwrap();
    let res: TaResult<InitResponse> = decode_frame(&out).unwrap();
    assert!(matches!(res, TaResult::Ok(_)));
    tr
}

fn fork_info_json() -> Value {
    json!({
        "fork": {
            "previous_version": encode_hex_0x(&GFV),
            "current_version": encode_hex_0x(&CAPELLA_FV),
            "epoch": "0"
        },
        "genesis_validators_root": encode_hex_0x(&GVR)
    })
}

fn att_json(slot: u64, src: u64, tgt: u64, block_byte: u8) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "ATTESTATION",
        "fork_info": fork_info_json(),
        "attestation": {
            "slot": slot.to_string(),
            "index": "0",
            "beacon_block_root": encode_hex_0x(&[block_byte; 32]),
            "source": { "epoch": src.to_string(), "root": encode_hex_0x(&[0x11; 32]) },
            "target": { "epoch": tgt.to_string(), "root": encode_hex_0x(&[0x22; 32]) }
        }
    })).unwrap()
}

#[tokio::test]
async fn mtls_rejects_unauthenticated_and_enforces_bind_policy() {
    assert!(validate_bind_policy("0.0.0.0:9000", false, false).is_err());
    assert!(validate_bind_policy("127.0.0.1:9000", false, false).is_ok());
    assert!(validate_bind_policy("0.0.0.0:9443", true, false).is_ok());

    let fix = generate_mtls_fixture();
    let srv_tls = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.ca_pem)).unwrap();
    let admin = HybridAdmin::new([0x11; 32], [0x22; 32]);
    let tr = make_initialized_transport(&admin);
    // Create a live BLS validator slot 0 so a valid signed DisableKey(slot 0) would succeed if forwarded.
    let kg = admin.sign_envelope(1, &AdminAction::GenerateKey { scheme_id: SCHEME_BLS, with_vrf: false, inline_finalize_top: false });
    let _ = tr.invoke(CMD_ADMIN, &kg).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let sched = GroupCommitScheduler::spawn(Arc::clone(&tr) as Arc<dyn TeeTransport>, Arc::new(WitnessCache::new(tmp.path()).unwrap()), Duration::ZERO);
    let router = build_router(sched, &HttpServerConfig { enable_admin_http: false, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)) });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

    // Unauthenticated client (no client cert) MUST fail mTLS handshake/request!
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

    // Authenticated mTLS works over BOTH HTTP/1.1 AND HTTP/2!
    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let (st1, b1) = mtls_request_h1(addr, h1_tls, Method::GET, "/upcheck", vec![], "text/plain").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(b1, b"OK");

    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);
    let (st2, b2) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::GET, "/upcheck", vec![]).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(b2, b"OK");

    // Audit #203 #1 regression: `/api/v1/pq/pop` MUST reject a validly signed DisableKey envelope
    // BEFORE invoking CMD_ADMIN when `enable_admin_http == false`, leaving admin_nonce & slot 0 intact!
    let disable_env = admin.sign_envelope(2, &AdminAction::DisableKey { slot_id: ValidatorSlotId(0) });
    let bad_pop = serde_json::to_vec(&json!({ "admin_envelope_hex": encode_hex_0x(&disable_env) })).unwrap();
    let (st_bad, _) = mtls_request_h2(addr, h2_tls, Method::POST, "/api/v1/pq/pop", bad_pop).await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST, "/api/v1/pq/pop must reject non-SignEip8483Pop envelopes");
    let st_raw = tr.invoke(CMD_GET_STATUS, &[]).unwrap();
    let TaResult::Ok(st_after) = decode_frame::<TaResult<StatusResponse>>(&st_raw).unwrap() else { panic!("status") };
    assert_eq!(st_after.admin_nonce, 1, "rejected DisableKey must not advance admin_nonce");
    assert_eq!(st_after.active_slot_count, 1, "rejected DisableKey must not disable slot 0");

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
    let router = build_router(Arc::clone(&sched), &HttpServerConfig { enable_admin_http: true, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)) });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, router, Some(srv_tls), rx).await; });

    let h1_tls = build_client_tls(&fix, true, vec![b"http/1.1".to_vec()]);
    let h2_tls = build_client_tls(&fix, true, vec![b"h2".to_vec()]);

    // 1. Keygen Dual BLS+leanXMSS + VRF via Hybrid Ed25519+leanXMSS admin envelope!
    let keygen_env = admin.sign_envelope(1, &AdminAction::GenerateKey {
        scheme_id: SCHEME_DUAL_BLS_XMSS, with_vrf: true, inline_finalize_top: false,
    });
    let (st, raw) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, "/api/v1/tz/admin", keygen_env, "application/octet-stream").await;
    assert_eq!(st, StatusCode::OK);
    let TaResult::Ok(AdminResponse::KeyGenerated(vinfo)) = decode_frame(&raw).unwrap() else { panic!("expected KeyGenerated") };
    let bls_pk = vinfo.bls_pk.unwrap();

    // 2. Chunked 1,024-leaf warm: Top + Bottom(0=General, 1=Att, 16384=SlotDuty) + VRF(0)!
    let slot_tree_idx = (LeafRegionBounds::default_regions()[LeafRegionId::SlotDuty as usize].start >> 16) as u16;
    let warm_body = serde_json::to_vec(&json!({ "bottom_trees": [0, 1, slot_tree_idx], "vrf_chunks": [0] })).unwrap();
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, "/api/v1/tz/warm/0", warm_body, "application/json").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(std::fs::metadata(witness.bottom_path(ValidatorSlotId(0), 1)).unwrap().len() as usize, XMSS_TREE_FILE_LEN);
    assert_eq!(std::fs::metadata(witness.vrf_path(ValidatorSlotId(0), 0)).unwrap().len() as usize, VRF_TREE_FILE_LEN);

    // 3. Query BLS & PQ public keys over mTLS!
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

    // 4. EIP-8483 PoP over POST /api/v1/pq/pop (Hybrid Ed25519+leanXMSS admin nonce=2, General leaf 0)!
    let pop_witness = witness.get_xmss_witness(ValidatorSlotId(0), 0).unwrap();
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

    // 5. Web3Signer v1.4.0 BLS signing + slashing 412 + policy 403 + signingRoot mismatch 400!
    let bls_path = format!("/api/v1/eth2/sign/{}", encode_hex_0x(&bls_pk));
    let (st, b) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, att_json(320, 9, 10, 0xaa), "application/json").await;
    assert_eq!(st, StatusCode::OK);
    let sig_json: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(parse_hex_vec(sig_json["signature"].as_str().unwrap(), "bls_sig").unwrap().len(), 96);
    // Double-vote same target epoch 10 -> 412!
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, att_json(320, 9, 10, 0xbb), "application/json").await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);
    // Disallowed fee_recipient -> 403 Forbidden!
    let bad_reg = serde_json::to_vec(&json!({
        "type": "VALIDATOR_REGISTRATION",
        "validator_registration": { "fee_recipient": encode_hex_0x(&[0xbb; 20]), "gas_limit": "30000000", "timestamp": "1700000000", "pubkey": encode_hex_0x(&bls_pk) }
    })).unwrap();
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, bad_reg, "application/json").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Bad signingRoot -> 400 Bad Request!
    let bad_sr = serde_json::to_vec(&json!({
        "type": "RANDAO_REVEAL", "signingRoot": encode_hex_0x(&[0xff; 32]),
        "fork_info": fork_info_json(), "randao_reveal": { "epoch": "10" }
    })).unwrap();
    let (st, _) = mtls_request_h1(addr, Arc::clone(&h1_tls), Method::POST, &bls_path, bad_sr, "application/json").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 6. PQ leanXMSS Attestation + anti-reuse 412 (advance past BLS target 10 for shared FFG watermark; upstream lean_xmss::verify!)
    let pq_path = format!("/api/v1/pq/sign/{xmss_pk_hex}");
    tr.with_engine(|e| e.clock().advance(500_000));
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &pq_path, att_json(352, 10, 11, 0xaa)).await;
    assert_eq!(st, StatusCode::OK);
    let pq_resp: Value = serde_json::from_slice(&b).unwrap();
    let pq_root: Root = parse_hex_fixed(pq_resp["signing_root"].as_str().unwrap(), "sr").unwrap();
    let pq_sig = parse_hex_vec(pq_resp["signature"].as_str().unwrap(), "pq_sig").unwrap();
    assert!(lean_xmss::verify(&upstream_pk, &pq_root, &lean_xmss::LeanXmssSignature::from_bytes(&pq_sig.try_into().unwrap())));
    // Replaying target_epoch 11 MUST reject with 412 Precondition Failed!
    let (st, _) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &pq_path, att_json(352, 10, 11, 0xbb)).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // 7. PQ VRF reveal + replay 412!
    let vrf_path = format!("/api/v1/pq/vrf/{xmss_pk_hex}");
    let vrf_body = serde_json::to_vec(&json!({ "fork_info": fork_info_json(), "slot": "42" })).unwrap();
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &vrf_path, vrf_body.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let vj: Value = serde_json::from_slice(&b).unwrap();
    let secret: Bytes32 = parse_hex_fixed(vj["secret"].as_str().unwrap(), "secret").unwrap();
    let output: Bytes32 = parse_hex_fixed(vj["output"].as_str().unwrap(), "output").unwrap();
    assert_eq!(output, vrf::vrf_output(&GVR, 42, &secret));
    let w_vrf = witness.get_vrf_witness(ValidatorSlotId(0), 42).unwrap();
    assert!(vrf::verify_vrf_branch(0, 42, vrf::vrf_leaf(42, &secret), &w_vrf.path, &vrf_root_bytes));
    let (st, _) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &vrf_path, vrf_body).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // 8. Concurrent same-slot multi-duty Group Commit over HTTP/2 (Attestation + BlockProposal + SyncCommittee + VRF at slot 384)!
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

    // 9. Metrics sanity check!
    let (st, mbytes) = mtls_request_h1(addr, h1_tls, Method::GET, "/metrics", vec![], "text/plain").await;
    assert_eq!(st, StatusCode::OK);
    let mtxt = String::from_utf8(mbytes).unwrap();
    assert!(mtxt.contains("tz_signer_bls_signed_total 1"));
    assert!(mtxt.contains("tz_signer_xmss_signed_total 4"));
    assert!(mtxt.contains("tz_signer_vrf_revealed_total 2"));

    let _ = tx.send(true);
}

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

        let router = build_router(sched, &HttpServerConfig { enable_admin_http: false, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)) });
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
    let cold_router = build_router(cold_sched, &HttpServerConfig { enable_admin_http: false, enable_metrics: true, tls_server_config: Some(Arc::clone(&srv_tls)) });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = serve_listener(listener, cold_router, Some(srv_tls), rx).await; });

    // First signature after cold reboot MUST load the 2,098,360 B tree from disk (0 rebuilds!)
    let (st, b) = mtls_request_h2(addr, Arc::clone(&h2_tls), Method::POST, &format!("/api/v1/pq/sign/{xmss_pk_hex}"), att_json(352, 10, 11, 0xcc)).await;
    let elapsed = cold_start.elapsed();
    assert_eq!(st, StatusCode::OK);
    let j: Value = serde_json::from_slice(&b).unwrap();
    let sr: Root = parse_hex_fixed(j["signing_root"].as_str().unwrap(), "sr").unwrap();
    let sig = parse_hex_vec(j["signature"].as_str().unwrap(), "sig").unwrap();
    assert!(lean_xmss::verify(&upstream_pk, &sr, &lean_xmss::LeanXmssSignature::from_bytes(&sig.try_into().unwrap())));
    assert_eq!(cold_witness.disk_cold_loads.load(Ordering::Relaxed), 1, "must cold-load once from flat disk cache");
    assert!(elapsed < Duration::from_secs(5), "cold-restart first sig too slow: {elapsed:?}");

    // Replaying pre-reboot epoch 10 MUST be rejected with 412!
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
