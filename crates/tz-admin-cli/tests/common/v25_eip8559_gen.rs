#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Deterministic public-test-key generator for canonical Hoodi EIP-8559 Draft v6 vectors.

use ed25519_dalek::{Signer as _, SigningKey};
use tz_admin_cli::eip8559_v6_codec::{
    build_eip8559_v6_board_document, build_eip8559_v6_document, build_eip8559_v6_document_for_role,
};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_core::SignerEngine;
use tz_signer_http::api_types::parse_hex_fixed;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{Erc8517Role, GenerateValidatorRequestV25, V25ConsensusDuty, V5Mode};
use tz_signer_wire::pq_v25_ext::{
    DisableValidatorV25, Eip8559ExportRequestV25, Eip8559ExportResponseV25, SignEip8483PopV25,
    SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_handover::Eip8559BoardFreezeRequestV25;
use tz_signer_wire::{
    encode_frame, AttestationData, BeaconBlockHeader, Checkpoint, EpochLease, Fork, ForkInfo,
    NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode, Root, Version, VoluntaryExit,
};
use tz_test_support::{DeterministicTestRng, MemoryStorage, TestMonotonicClock};

pub const HOODI_GVR_HEX: &str = "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f";
pub const HOODI_CHAIN_ID: u64 = 560_048;
pub const HOODI_GFV: Version = [0x10, 0x00, 0x09, 0x10];
pub const HOODI_BOARD_B_RNG_SEED: [u8; 32] = [0x77; 32];
pub const HOODI_TARGET_NONCE: [u8; 32] = [0x85; 32];

pub struct RealHoodiVectors {
    pub earlier_json: String,
    pub frozen_json: String,
    pub builder_json: String,
    pub multislot_json: String,
    pub seed: [u8; 32],
    pub bls_sk: [u8; 32],
    pub vrf_seed: [u8; 32],
    pub dev_pk: [u8; 32],
    pub target_dev_pk: [u8; 32],
}

type Eng = SignerEngine<MemoryStorage, DeterministicTestRng, TestMonotonicClock>;

struct Board {
    eng: Eng,
    dev_pk: [u8; 32],
    init_id: [u8; 32],
    admin: SigningKey,
    gvr: Root,
    nonce: u64,
}

impl Board {
    fn new(rng_seed: [u8; 32], admin: SigningKey, gvr: Root) -> Self {
        let mut eng = SignerEngine::open(MemoryStorage::new(), DeterministicTestRng::new(rng_seed), TestMonotonicClock::new(100_000)).unwrap();
        let mut init = InitRequestV25 {
            genesis_validators_root: gvr, genesis_fork_version: HOODI_GFV, chain_id: HOODI_CHAIN_ID,
            network_class: NetworkClass::Testnet, slots_per_epoch: 32, mode: V5Mode::Orbit,
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
            admin_policy: AdminPolicyV25 {
                threshold: 1, signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: None }],
            },
            policy: PolicyConfig {
                preset: NetworkPreset::Mainnet, capella_fork_version: Some([0x30, 0x00, 0x09, 0x10]),
                allow_any_fee_recipient: false, fee_recipient_allowlist: vec![[0xaa; 20]], max_gas_limit: 36_000_000,
                allow_voluntary_exit: true, allow_deposit: false, allow_builder_request_auth: false,
                genesis_time: None, pq_mode: PqConsensusMode::PqGasper8530,
            },
            stage: InitStageV25::FullBootstrap, expected_init_id: None, admin_signatures: Vec::new(), pq_psk: None,
        };
        let init_id = compute_init_id_v5_for_request(&init).unwrap();
        init.admin_signatures.push(AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&init_id).to_bytes(), xmss_sig: None });
        let dev_pk = eng.handle_init_v25(&init).unwrap().device_attest_pk.unwrap();
        Self { eng, dev_pk, init_id, admin, gvr, nonce: 0 }
    }

    fn sign_cmd(&mut self, action: &AdminActionV25) -> Vec<u8> {
        self.nonce += 1;
        let raw_action = postcard::to_allocvec(action).unwrap();
        let digest = compute_admin_signing_digest_v6(&self.dev_pk, &self.init_id, &self.gvr, HOODI_CHAIN_ID, NetworkClass::Testnet, self.nonce, &raw_action);
        encode_frame(&AdminCommandEnvelopeV25 {
            nonce: self.nonce, raw_action,
            signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: self.admin.sign(&digest).to_bytes(), xmss_sig: None }],
        }).unwrap()
    }

    fn admin(&mut self, action: &AdminActionV25) -> AdminResponseV25 {
        let f = self.sign_cmd(action);
        self.eng.handle_admin_v25(&f).unwrap()
    }

    fn export(&mut self, req: Eip8559ExportRequestV25) -> Eip8559ExportResponseV25 {
        let f = self.sign_cmd(&AdminActionV25::Eip8559Export(req));
        self.eng.handle_eip8559_export_v25(&f).unwrap()
    }

    fn provision(&mut self, slot_id: u8, mode: V5Mode, role: Erc8517Role) {
        let AdminResponseV25::ValidatorGenerated(info) = self.admin(&AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id, log_lifetime: 6, mode, role, erc8517_account: Some(u32::from(slot_id)),
        })) else { panic!("expected ValidatorGenerated") };
        let bls_pk = info.bls_pk.unwrap_or_else(|| {
            let mut sk = [0x61u8.wrapping_add(slot_id); 32];
            sk[0] |= 1;
            tz_signer_core::crypto::bls::BlsSecretKey::from_bytes(&sk).unwrap().public_key().unwrap()
        });
        let AdminResponseV25::Eip8483PopSigned { signature: pop_sig, .. } = self.admin(&AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id, bls_pk, pop_leaf: Some(0), chain_id: HOODI_CHAIN_ID, genesis_validators_root: self.gvr, upper_path: None,
        })) else { panic!("expected PoP") };
        self.admin(&AdminActionV25::RegisterValidator { validator: info, proof_of_possession: pop_sig });
    }

    fn sign_duty(&mut self, slot_id: u8, leaf: u32, duty: V25ConsensusDuty) {
        self.eng.handle_sign_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot_id), leaf_index: Some(leaf), duty, upper_path: None,
        }).unwrap();
    }
}

pub fn build_real_hoodi_vectors() -> RealHoodiVectors {
    let gvr = parse_hex_fixed::<32>(HOODI_GVR_HEX, "hoodi_gvr").unwrap();
    let admin = SigningKey::from_bytes(&[0x41; 32]);
    let fk = ForkInfo { fork: Fork { previous_version: HOODI_GFV, current_version: HOODI_GFV, epoch: 0 }, genesis_validators_root: gvr };
    let blk = |slot, b| V25ConsensusDuty::BlockProposal {
        fork_info: fk, header: BeaconBlockHeader { slot, proposer_index: 0, parent_root: [0x11; 32], state_root: [0x22; 32], body_root: [b; 32] },
    };
    let att = |slot, src, tgt, b| V25ConsensusDuty::Attestation {
        fork_info: fk, attestation: AttestationData {
            slot, index: 0, beacon_block_root: [b; 32],
            source: Checkpoint { epoch: src, root: [b + 1; 32] }, target: Checkpoint { epoch: tgt, root: [b + 2; 32] },
        },
    };
    let exit = |epoch| V25ConsensusDuty::VoluntaryExit { fork_info: fk, voluntary_exit: VoluntaryExit { epoch, validator_index: 1 } };

    // 1. Validator earlier (disabled at leaf 2) + frozen (leaf 4, bound to Board B).
    let mut b = Board::new([0x59; 32], admin.clone(), gvr);
    b.provision(0, V5Mode::Orbit, Erc8517Role::Validator);
    b.sign_duty(0, 1, blk(32, 0x20));
    b.sign_duty(0, 2, att(32, 0, 1, 0x21));

    let mut b_early = Board {
        eng: SignerEngine::open(b.eng.storage().clone(), DeterministicTestRng::new([0x5B; 32]), TestMonotonicClock::new(100_000)).unwrap(),
        dev_pk: b.dev_pk, init_id: b.init_id, admin: admin.clone(), gvr, nonce: b.nonce,
    };
    b_early.admin(&AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }));
    let earlier_resp = b_early.export(Eip8559ExportRequestV25 { slot_id: 0, freeze_for_handover: false, target_device_pk: None, target_nonce: None });

    let target_dev_pk = Board::new(HOODI_BOARD_B_RNG_SEED, admin.clone(), gvr).dev_pk;
    b.eng.clock().advance_ms(400_000);
    b.sign_duty(0, 3, blk(64, 0x40));
    b.sign_duty(0, 4, att(64, 1, 2, 0x41));
    let (seed, bls_sk, vrf_seed) = {
        let s = b.eng.v5_store().vault.as_ref().unwrap().slot(0).unwrap();
        (s.xmss_seed.unwrap(), s.bls_sk.unwrap(), s.vrf_seed.unwrap())
    };
    let frozen_resp = b.export(Eip8559ExportRequestV25 {
        slot_id: 0, freeze_for_handover: true, target_device_pk: Some(target_dev_pk), target_nonce: Some(HOODI_TARGET_NONCE),
    });

    // 2. Builder stopped-slot vector.
    let mut b_bld = Board::new([0x5A; 32], admin.clone(), gvr);
    b_bld.provision(0, V5Mode::Orbit, Erc8517Role::Builder);
    b_bld.sign_duty(0, 1, exit(1));
    b_bld.eng.clock().advance_ms(400_000);
    b_bld.sign_duty(0, 2, exit(2));
    b_bld.admin(&AdminActionV25::DisableValidator(DisableValidatorV25 { slot_id: 0 }));
    let builder_resp = b_bld.export(Eip8559ExportRequestV25 { slot_id: 0, freeze_for_handover: false, target_device_pk: None, target_nonce: None });

    // 3. Multi-slot whole-board frozen #13059 vector.
    let mut b_m = Board::new([0x5C; 32], admin, gvr);
    b_m.provision(0, V5Mode::Orbit, Erc8517Role::Validator);
    b_m.provision(1, V5Mode::Orbit, Erc8517Role::Builder);
    b_m.provision(2, V5Mode::Fixed, Erc8517Role::Validator);
    b_m.sign_duty(0, 1, blk(32, 0x20));
    b_m.sign_duty(1, 1, exit(1));
    let AdminResponseV25::Eip8559BoardFrozen(board_resp) = b_m.admin(&AdminActionV25::Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25 {
        target_device_pk: target_dev_pk, target_nonce: HOODI_TARGET_NONCE,
    })) else { panic!("expected Eip8559BoardFrozen") };

    let to_pretty = |v: &tz_admin_cli::eip8559_v6_codec::Eip8559DocumentV6| {
        serde_json::to_string_pretty(v).unwrap() + "\n"
    };
    RealHoodiVectors {
        earlier_json: to_pretty(&build_eip8559_v6_document(&earlier_resp).unwrap()),
        frozen_json: to_pretty(&build_eip8559_v6_document(&frozen_resp).unwrap()),
        builder_json: to_pretty(&build_eip8559_v6_document_for_role(&builder_resp, Erc8517Role::Builder).unwrap()),
        multislot_json: to_pretty(&build_eip8559_v6_board_document(&board_resp).unwrap()),
        seed, bls_sk, vrf_seed, dev_pk: b.dev_pk, target_dev_pk,
    }
}
