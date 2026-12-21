//! Shared zero-mock fixtures for `tz-signer-http` integration tests.
#![allow(dead_code)]

#[cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
pub mod v25;

use std::io::{BufReader, Cursor};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tz_signer_core::crypto::admin_auth;
use tz_signer_core::ledger::storage::test_harness::{DeterministicTestRng, MemoryStorage};
use tz_signer_core::{MonotonicClock, SignerEngine};
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::transport::{InProcessTransport, TeeTransport};
use tz_signer_wire::*;

pub const GVR: Root = [0x4b; 32];
pub const GFV: Version = [0x00, 0x00, 0x00, 0x00];
pub const CAPELLA_FV: Version = [0x03, 0x00, 0x00, 0x00];
pub const CHAIN_ID: u64 = 1;
pub const FEE_RECIPIENT: Bytes20 = [0xaa; 20];

pub struct AtomicClock(AtomicU64);
impl AtomicClock {
    pub fn new(ms: u64) -> Self { Self(AtomicU64::new(ms)) }
    pub fn advance(&self, delta: u64) { self.0.fetch_add(delta, Ordering::Relaxed); }
}
impl MonotonicClock for AtomicClock {
    fn now_ms(&self) -> u64 { self.0.load(Ordering::Relaxed) }
}

pub struct MtlsFixture {
    pub ca_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
}

pub fn generate_mtls_fixture() -> MtlsFixture {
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

pub fn build_client_tls(fix: &MtlsFixture, with_client_cert: bool, alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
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

pub async fn mtls_request_h1(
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

pub async fn mtls_request_h2(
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

pub struct HybridAdmin {
    ed_sk: SigningKey,
    xmss_sk: lean_xmss::LeanXmssExpandedSecretKey,
    pub key: AdminKey,
}

impl HybridAdmin {
    pub fn new(ed_seed: [u8; 32], xmss_seed: [u8; 32]) -> Self {
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let (xmss_sk, xmss_pk) = lean_xmss::key_gen(&xmss_seed);
        let key = AdminKey { ed25519_pk: ed_sk.verifying_key().to_bytes(), xmss_pk: Some(xmss_pk.to_bytes()) };
        Self { ed_sk, xmss_sk, key }
    }

    pub fn sign_envelope(&self, nonce: u64, action: &AdminAction) -> Vec<u8> {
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

pub fn make_initialized_transport(admin: &HybridAdmin) -> Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, AtomicClock>> {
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
            allow_builder_request_auth: false,
            genesis_time: None,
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

pub struct DualTierMtlsFixture {
    pub server_ca_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub consensus_ca_pem: Vec<u8>,
    pub consensus_client_cert_pem: Vec<u8>,
    pub consensus_client_key_pem: Vec<u8>,
    pub admin_ca_pem: Vec<u8>,
    pub admin_client_cert_pem: Vec<u8>,
    pub admin_client_key_pem: Vec<u8>,
}

fn generate_ephemeral_ca(cn: &str) -> (rcgen::Certificate, KeyPair) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn);
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    (ca_cert, ca_key)
}

pub fn generate_dual_tier_mtls_fixture() -> DualTierMtlsFixture {
    let (srv_ca, srv_ca_key) = generate_ephemeral_ca("tz-server-ca");
    let srv_params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &srv_ca, &srv_ca_key).unwrap();

    let (cons_ca, cons_ca_key) = generate_ephemeral_ca("tz-consensus-client-ca");
    let cons_params = CertificateParams::new(vec!["consensus-validator".into()]).unwrap();
    let cons_key = KeyPair::generate().unwrap();
    let cons_cert = cons_params.signed_by(&cons_key, &cons_ca, &cons_ca_key).unwrap();

    let (adm_ca, adm_ca_key) = generate_ephemeral_ca("tz-admin-client-ca");
    let adm_params = CertificateParams::new(vec!["tz-admin-operator".into()]).unwrap();
    let adm_key = KeyPair::generate().unwrap();
    let adm_cert = adm_params.signed_by(&adm_key, &adm_ca, &adm_ca_key).unwrap();

    DualTierMtlsFixture {
        server_ca_pem: srv_ca.pem().into_bytes(),
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        consensus_ca_pem: cons_ca.pem().into_bytes(),
        consensus_client_cert_pem: cons_cert.pem().into_bytes(),
        consensus_client_key_pem: cons_key.serialize_pem().into_bytes(),
        admin_ca_pem: adm_ca.pem().into_bytes(),
        admin_client_cert_pem: adm_cert.pem().into_bytes(),
        admin_client_key_pem: adm_key.serialize_pem().into_bytes(),
    }
}

pub fn build_client_tls_from_pems(
    server_ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    alpn: Vec<Vec<u8>>,
) -> Arc<ClientConfig> {
    let ca_certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(server_ca_pem)).collect::<Result<_, _>>().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(ca_certs);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(client_cert_pem)).collect::<Result<_, _>>().unwrap();
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut Cursor::new(client_key_pem)).unwrap().unwrap();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key).unwrap();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

pub fn fork_info_json() -> Value {
    json!({
        "fork": {
            "previous_version": encode_hex_0x(&GFV),
            "current_version": encode_hex_0x(&CAPELLA_FV),
            "epoch": "0"
        },
        "genesis_validators_root": encode_hex_0x(&GVR)
    })
}

pub fn att_json(slot: u64, src: u64, tgt: u64, block_byte: u8) -> Vec<u8> {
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
