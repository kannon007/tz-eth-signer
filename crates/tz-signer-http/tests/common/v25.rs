#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]
#![allow(dead_code)]

//! Shared V5 Clean-Slate test helpers for `tz-signer-http` integration tests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use rustls::ClientConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_core::crypto::lean_vrf;
use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_core::SignerEngine;
use tz_signer_http::pq_witness::WitnessCache;
use tz_signer_http::scheduler::GroupCommitScheduler;
use tz_signer_http::server::{build_admin_router, build_router, serve_listener, HttpServerConfig};
use tz_signer_http::tls::build_server_config_from_pem;
use tz_signer_http::transport::{InProcessTransport, TeeError, TeeTransport};
use tz_signer_http::v25_witness::{fold_v25_upper_path, fold_vrf_upper_path};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, V5Mode, ValidatorPubkeyInfoV25,
    V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{Eip8483PqDataV25, SignEip8483PopV25};
use tz_signer_wire::{
    encode_frame, EpochLease, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode,
    CMD_REVEAL_VRF_V25, CMD_SIGN_V25,
};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

use super::{
    build_client_tls_from_pems, generate_dual_tier_mtls_fixture, CAPELLA_FV, CHAIN_ID,
    FEE_RECIPIENT, GFV, GVR,
};

pub type V5HttpEngine = SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>;

pub struct CountingTransport {
    pub inner: Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>,
    pub total_calls: AtomicUsize,
    pub sign_v25_calls: AtomicUsize,
    pub reveal_vrf_calls: AtomicUsize,
}

impl CountingTransport {
    pub fn new(inner: Arc<InProcessTransport<MemoryStorage, DeterministicTestRng, TestMonotonicClock>>) -> Self {
        Self {
            inner,
            total_calls: AtomicUsize::new(0),
            sign_v25_calls: AtomicUsize::new(0),
            reveal_vrf_calls: AtomicUsize::new(0),
        }
    }
}

impl TeeTransport for CountingTransport {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        match cmd_id {
            CMD_SIGN_V25 => { self.sign_v25_calls.fetch_add(1, Ordering::SeqCst); }
            CMD_REVEAL_VRF_V25 => { self.reveal_vrf_calls.fetch_add(1, Ordering::SeqCst); }
            _ => {}
        }
        self.inner.invoke(cmd_id, input_frame)
    }
}

pub fn test_v5_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet, capella_fork_version: Some(CAPELLA_FV),
        allow_any_fee_recipient: false, fee_recipient_allowlist: vec![FEE_RECIPIENT],
        max_gas_limit: 36_000_000, allow_voluntary_exit: true, allow_deposit: false,
        allow_builder_request_auth: false, genesis_time: None, pq_mode: PqConsensusMode::PqGasper8530,
    }
}

pub fn make_v5_init_request(admin: &SigningKey) -> ([u8; 32], InitRequestV25) {
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR, genesis_fork_version: GFV, chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet, slots_per_epoch: 32, mode: V5Mode::Orbit,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 10_000 },
        admin_policy: AdminPolicyV25 {
            threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: None }],
        },
        policy: test_v5_policy(), stage: InitStageV25::FullBootstrap,
        expected_init_id: None, admin_signatures: Vec::new(), pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).unwrap();
    req.admin_signatures.push(AdminSignatureV25 {
        signer_index: 0, ed25519_sig: admin.sign(&init_id).to_bytes(), xmss_sig: None,
    });
    (init_id, req)
}

pub fn sign_v5_admin(
    dev_pk: &[u8; 32], init_id: &[u8; 32], sk: &SigningKey, nonce: u64, action: &AdminActionV25,
) -> Vec<u8> {
    let raw_action = postcard::to_allocvec(action).unwrap();
    let digest = compute_admin_signing_digest_v6(dev_pk, init_id, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw_action);
    encode_frame(&AdminCommandEnvelopeV25 {
        nonce, raw_action,
        signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: sk.sign(&digest).to_bytes(), xmss_sig: None }],
    }).unwrap()
}

pub fn make_v5_pq_data(role: Erc8517Role, pk: &LeanXmssV25PublicKey) -> Eip8483PqDataV25 {
    let mut bytes = pk.as_bytes().to_vec();
    if role == Erc8517Role::Validator { bytes.extend_from_slice(&[0xD1; 40]); }
    Eip8483PqDataV25::try_from_slice(role, &bytes).unwrap()
}

pub fn provision_pruned_validator(
    eng: &mut V5HttpEngine, dev_pk: &[u8; 32], init_id: &[u8; 32],
    admin: &SigningKey, nonce: &mut u64, slot: u8,
) -> ValidatorPubkeyInfoV25 {
    *nonce += 1;
    let AdminResponseV25::ValidatorGenerated(vinfo) = eng.handle_admin_v25(&sign_v5_admin(
        dev_pk, init_id, admin, *nonce,
        &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: slot, log_lifetime: 4, mode: V5Mode::Orbit,
            role: Erc8517Role::Validator, erc8517_account: Some(u32::from(slot)),
        }),
    )).unwrap() else { panic!() };
    *nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { signature, .. } = eng.handle_admin_v25(&sign_v5_admin(
        dev_pk, init_id, admin, *nonce,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: slot, bls_pk: vinfo.bls_pk.unwrap(), pop_leaf: Some(0),
            chain_id: CHAIN_ID, genesis_validators_root: GVR, upper_path: None,
        }),
    )).unwrap() else { panic!() };
    *nonce += 1;
    eng.handle_admin_v25(&sign_v5_admin(
        dev_pk, init_id, admin, *nonce,
        &AdminActionV25::RegisterValidator { validator: vinfo.clone(), proof_of_possession: signature },
    )).unwrap();
    vinfo
}

pub struct B32Subtree0Fixture {
    pub ceremony: V25ProductionCeremony,
    pub level10_xmss: [u8; 20],
    pub upper_xmss: [[u8; 20]; V25_UPPER_PATH_LEN],
    pub level10_vrf: [u8; 40],
    pub upper_vrf: [[u8; 40]; 22],
    pub final_vrf_root: [u8; 40],
}

pub fn build_real_b32_subtree0_ceremony(slot_id: u8, seed: [u8; 32], vrf_seed: [u8; 32]) -> B32Subtree0Fixture {
    let mut cer = V25ProductionCeremony::new(slot_id, V5Mode::Orbit, Erc8517Role::Validator, None, seed, Some(vrf_seed));
    for s in 0..4u16 {
        assert!(cer.apply_subchunk(0, s).unwrap().chunk_or_final_root.is_none());
    }
    let level10_xmss = cer.subchunk_frontier[2];
    let level10_vrf = lean_vrf::vrf_level10_root(&vrf_seed, 0);
    cer.final_root = Some([0u8; 20]);
    let pp = cer.public_key().unwrap().try_public_param().unwrap();

    let mut upper_xmss = [[0u8; 20]; V25_UPPER_PATH_LEN];
    let mut upper_vrf = [[0u8; 40]; 22];
    for k in 0..22 {
        upper_xmss[k][0] = 0xA0 + (k as u8);
        upper_xmss[k][19] = (k as u8).wrapping_mul(7).wrapping_add(1);
        upper_vrf[k][0] = 0xB0 + (k as u8);
    }
    let final_xmss_root = fold_v25_upper_path(&pp, 0, level10_xmss, &upper_xmss);
    let final_vrf_root = fold_vrf_upper_path(0, level10_vrf, &upper_vrf);
    cer.next_chunk = 4096;
    cer.next_subchunk = 0;
    cer.final_root = Some(final_xmss_root);
    if let Some(ref mut vrf) = cer.vrf {
        vrf.next_batch = 1 << 22;
        vrf.final_root = Some(final_vrf_root);
    }
    cer.gen = 100;
    B32Subtree0Fixture { ceremony: cer, level10_xmss, upper_xmss, level10_vrf, upper_vrf, final_vrf_root }
}

pub async fn spawn_dual_tier_v25_servers(
    tr: Arc<dyn TeeTransport>, witness: Arc<WitnessCache>, enable_metrics: bool, enable_v25_dev_routes: bool,
) -> (SocketAddr, SocketAddr, Arc<ClientConfig>, Arc<ClientConfig>, watch::Sender<bool>) {
    let fix = generate_dual_tier_mtls_fixture();
    let cons_srv = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.consensus_ca_pem)).unwrap();
    let admin_srv = build_server_config_from_pem(&fix.server_cert_pem, &fix.server_key_pem, Some(&fix.admin_ca_pem)).unwrap();
    let cons_cli = build_client_tls_from_pems(&fix.server_ca_pem, &fix.consensus_client_cert_pem, &fix.consensus_client_key_pem, vec![b"http/1.1".to_vec()]);
    let admin_cli = build_client_tls_from_pems(&fix.server_ca_pem, &fix.admin_client_cert_pem, &fix.admin_client_key_pem, vec![b"http/1.1".to_vec()]);
    let sched = GroupCommitScheduler::spawn(tr, witness, Duration::ZERO);
    let cfg = HttpServerConfig { enable_admin_http: true, enable_metrics, tls_server_config: Some(Arc::clone(&cons_srv)), enable_v25_dev_routes };
    let (cons_r, admin_r) = (build_router(Arc::clone(&sched), &cfg), build_admin_router(sched, &cfg));
    let (cons_l, admin_l) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), TcpListener::bind("127.0.0.1:0").await.unwrap());
    let (cons_addr, admin_addr) = (cons_l.local_addr().unwrap(), admin_l.local_addr().unwrap());
    let (tx, rx) = watch::channel(false);
    let rx2 = rx.clone();
    tokio::spawn(async move { let _ = serve_listener(cons_l, cons_r, Some(cons_srv), rx).await; });
    tokio::spawn(async move { let _ = serve_listener(admin_l, admin_r, Some(admin_srv), rx2).await; });
    (cons_addr, admin_addr, cons_cli, admin_cli, tx)
}
