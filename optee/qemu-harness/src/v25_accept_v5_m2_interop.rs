//! Phase 3g: Live ARMv8 OP-TEE `4.11.0` M2 Interop Verification:
//! - Validator (slot 0) + Builder (slot 1) with internal `vrf_root` + 12/29 EIP-8483 PoP + LIP-46 calldata
//! - All 6 Izar consensus duties + `VoluntaryExit` + strict Validator/Builder role matrix
//! - `CMD_REVEAL_VRF_V25` (0 RPMB writes / 0 leaf burn, 1,320 B proof verified by `lean_vrf::vrf_verify`)
//! - `b = 32` ceremony `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` parity

use std::fs;

use tz_signer_core::crypto::lean_vrf;
use tz_signer_core::fork::eip8483::{
    compute_eip8483_pop_message, encode_builder_registration_calldata,
    encode_validator_registration_calldata,
};
use tz_signer_core::fork::lip46::{
    decode_lip46_register_pq_material, encode_lip46_register_pq_material, Lip46Registration,
};
use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminResponseV25, InitStageV25};
use tz_signer_wire::pq_v25::{
    Erc8517Role, FinalizeBatchRequestV25, GenerateValidatorRequestV25, V25ConsensusDuty, V5Mode,
};
use tz_signer_wire::pq_v25_ext::{
    BootStateV25, SignEip8483PopV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::pq_v25_vrf::{ExportVrfLevel10RootsRequestV25, RevealVrfRequestV25};
use tz_signer_wire::*;

use crate::tee::{make_fork_info, TeeClient, CHAIN_ID, GVR};
use crate::v25_accept_v5_helpers::{
    make_att_duty, make_blk_duty, make_exit_duty, make_hybrid_admin_env_v25,
    make_hybrid_init_v25_req, verify_v25_sig, AdminSigLedger, HybridAdmin, BLS_G1_GEN,
};
use crate::v25_accept_v5_ledger::merge_into_global_ledger;
use crate::v25_harness::hex_prefixed;

fn sample_envelope(builder_index: u64, slot_number: u64, izar: bool) -> ExecutionPayloadEnvelopeV25 {
    let payload = ExecutionPayloadGloas {
        parent_hash: [0x11; 32],
        fee_recipient: [0xaa; 20],
        state_root: [0x12; 32],
        receipts_root: [0x13; 32],
        logs_bloom: [0u8; 256],
        prev_randao: [0x14; 32],
        block_number: 100,
        gas_limit: 30_000_000,
        gas_used: 1_000_000,
        timestamp: 1_700_000_012,
        extra_data: Vec::new(),
        base_fee_per_gas: [0u8; 32],
        block_hash: [0x15; 32],
        transactions: Vec::new(),
        withdrawals: Vec::new(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        block_access_list: Vec::new(),
        slot_number,
    };
    let execution_requests = if izar {
        ExecutionRequestsFork::Izar(ExecutionRequestsIzar {
            deposits: Vec::new(), withdrawals: Vec::new(), consolidations: Vec::new(),
            legacy_builder_deposits: Vec::new(), builder_exits: Vec::new(),
            validator_pq_registrations: Vec::new(), builder_pq_registrations: Vec::new(),
            validator_deposits: Vec::new(), builder_deposits: Vec::new(),
        })
    } else {
        ExecutionRequestsFork::Heze(ExecutionRequestsHeze {
            deposits: Vec::new(), withdrawals: Vec::new(), consolidations: Vec::new(),
            builder_deposits: Vec::new(), builder_exits: Vec::new(),
            validator_pq_registrations: Vec::new(), builder_pq_registrations: Vec::new(),
        })
    };
    ExecutionPayloadEnvelopeV25 {
        payload,
        execution_requests,
        builder_index,
        beacon_block_root: [0x55; 32],
        parent_beacon_block_root: [0x44; 32],
    }
}

pub fn run_v5_m2_interop(state_path: &str) {
    let mut tee = TeeClient::open();
    assert_eq!(tee.status_v25().expect("M2 B0").boot_state, BootStateV25::B0);

    let mut admins = vec![
        HybridAdmin::generate([0x91; 32], [0x95; 32]),
        HybridAdmin::generate([0x92; 32], [0x96; 32]),
    ];
    let mut ledger = AdminSigLedger::default();
    let quorum = [0usize, 1usize];

    let init_req = make_hybrid_init_v25_req(
        &mut admins,
        &quorum,
        V5Mode::Orbit,
        500,
        InitStageV25::FullBootstrap,
        None,
        true,
        &mut ledger,
    );
    assert_eq!(tee.init_v25(&init_req).expect("M2 init").boot_state, BootStateV25::P5Sealed);
    let st0 = tee.status_v25().expect("M2 status");
    let (dev_pk, init_id) = (st0.device_attest_pk.unwrap(), st0.init_id.unwrap());
    let mut nonce = 0u64;

    // 1. Provision Validator (slot 0) + Builder (slot 1) with 12/29 EIP-8483 PoP + LIP-46 calldata.
    nonce += 1;
    let AdminResponseV25::ValidatorGenerated(v_info) = tee
        .admin_v25(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 0, log_lifetime: 6, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(0),
            }),
            &mut ledger,
        ))
        .expect("M2 gen validator")
    else { panic!() };
    let v_pk = v_info.xmss_pk.clone().unwrap();
    let v_bls = v_info.bls_pk.unwrap();
    let v_vrf_root = v_info.vrf_root.expect("Validator internal vrf_root");
    assert_ne!(v_vrf_root, [0u8; 40]);

    nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { pq_data: v_pq, pop_message: v_pm, signature: v_pop_sig, .. } = tee
        .admin_v25(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 0, bls_pk: v_bls, pop_leaf: Some(0), chain_id: CHAIN_ID,
                genesis_validators_root: GVR, upper_path: None,
            }),
            &mut ledger,
        ))
        .expect("M2 validator PoP")
    else { panic!() };
    let pq80: [u8; 80] = v_pq.as_bytes().try_into().unwrap();
    assert_eq!(&pq80[..40], v_pk.as_bytes());
    assert_eq!(&pq80[40..80], &v_vrf_root);
    assert_eq!(
        v_pm.as_bytes(),
        &compute_eip8483_pop_message(Erc8517Role::Validator, CHAIN_ID, &v_bls, &v_pk.try_to_array().unwrap())
    );
    verify_v25_sig(&v_pk, 0, &v_pop_sig, &v_pm);
    let sig_arr = v_pop_sig.try_to_array().unwrap();
    let v_cd = encode_validator_registration_calldata(&v_bls, &pq80, 2048, &sig_arr).unwrap();
    assert_eq!(v_cd.len(), 2394);
    let lip46_cd = encode_lip46_register_pq_material(
        77,
        &[Lip46Registration { key_index: 0, pq_data: pq80, signature: sig_arr }],
    ).unwrap();
    assert_eq!(lip46_cd.len(), 2660);
    assert_eq!(decode_lip46_register_pq_material(&lip46_cd).unwrap().node_operator_id, 77);

    nonce += 1;
    tee.admin_v25(&make_hybrid_admin_env_v25(
        &dev_pk, &init_id, &mut admins, &quorum, nonce,
        &AdminActionV25::RegisterValidator { validator: v_info, proof_of_possession: v_pop_sig },
        &mut ledger,
    )).expect("M2 reg validator");

    nonce += 1;
    let AdminResponseV25::ValidatorGenerated(b_info) = tee
        .admin_v25(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 1, log_lifetime: 6, mode: V5Mode::Orbit, role: Erc8517Role::Builder, erc8517_account: Some(1),
            }),
            &mut ledger,
        ))
        .expect("M2 gen builder")
    else { panic!() };
    assert!(b_info.bls_pk.is_none() && b_info.vrf_root.is_none());
    let b_pk = b_info.xmss_pk.clone().unwrap();

    nonce += 1;
    let AdminResponseV25::Eip8483PopSigned { pq_data: b_pq, pop_message: b_pm, signature: b_pop_sig, .. } = tee
        .admin_v25(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id: 1, bls_pk: BLS_G1_GEN, pop_leaf: Some(0), chain_id: CHAIN_ID,
                genesis_validators_root: GVR, upper_path: None,
            }),
            &mut ledger,
        ))
        .expect("M2 builder PoP")
    else { panic!() };
    let pq40: [u8; 40] = b_pq.as_bytes().try_into().unwrap();
    assert_eq!(&pq40, b_pk.as_bytes());
    verify_v25_sig(&b_pk, 0, &b_pop_sig, &b_pm);
    assert_eq!(
        encode_builder_registration_calldata(&BLS_G1_GEN, &pq40, &b_pop_sig.try_to_array().unwrap()).len(),
        2352
    );

    nonce += 1;
    tee.admin_v25(&make_hybrid_admin_env_v25(
        &dev_pk, &init_id, &mut admins, &quorum, nonce,
        &AdminActionV25::RegisterValidator { validator: b_info, proof_of_possession: b_pop_sig },
        &mut ledger,
    )).expect("M2 reg builder");

    // 2. Sign all 6 Izar consensus duties + VoluntaryExit + cross-role denials!
    let fk = make_fork_info();
    let val_duties = [
        (1u32, make_blk_duty(32, 0x10)),
        (2u32, make_att_duty(32, 0, 1, 0x20)),
        (3u32, V25ConsensusDuty::PayloadAttestation {
            fork_info: fk,
            data: PayloadAttestationDataGloas {
                beacon_block_root: [0x31; 32], slot: 32, payload_present: true, blob_data_available: true,
            },
        }),
        (4u32, V25ConsensusDuty::ProposerPreferences {
            fork_info: fk,
            data: ProposerPreferencesGloas {
                dependent_root: [0x41; 32], proposal_slot: 32, validator_index: 0,
                fee_recipient: [0xaa; 20], target_gas_limit: 30_000_000,
            },
        }),
        (5u32, V25ConsensusDuty::ExecutionPayloadEnvelope {
            fork_info: fk, data: Box::new(sample_envelope(u64::MAX, 32, true)),
        }),
        (6u32, make_exit_duty(1, 0)),
    ];
    for (leaf, duty) in val_duties {
        let r = tee.sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(0), leaf_index: Some(leaf), duty, upper_path: None,
        }).expect("M2 validator duty sign");
        assert_eq!(&r.signing_message.as_bytes()[32..40], &[0u8; 8]);
        verify_v25_sig(&v_pk, leaf, &r.signature, &r.signing_message);
    }

    let bld_env_duty = V25ConsensusDuty::ExecutionPayloadEnvelope {
        fork_info: fk, data: Box::new(sample_envelope(7, 32, false)),
    };
    let bid_duty = V25ConsensusDuty::BuilderBid {
        fork_info: fk,
        data: ExecutionPayloadBidGloas {
            parent_block_hash: [0x11; 32], parent_block_root: [0x12; 32], block_hash: [0x13; 32],
            prev_randao: [0x14; 32], fee_recipient: [0xaa; 20], gas_limit: 30_000_000,
            builder_index: 7, slot: 32, value: 100, execution_payment: 0,
            blob_kzg_commitments: Vec::new(), execution_requests_root: [0x15; 32],
        },
    };
    for (leaf, duty) in [(1u32, bld_env_duty.clone()), (2u32, bid_duty.clone()), (3u32, bid_duty.clone())] {
        let r = tee.sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(1), leaf_index: Some(leaf), duty, upper_path: None,
        }).expect("M2 builder duty sign");
        verify_v25_sig(&b_pk, leaf, &r.signature, &r.signing_message);
    }
    assert_eq!(tee.sign_single_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0), leaf_index: Some(7), duty: bid_duty, upper_path: None,
    }), Err(TaError::PolicyViolation));
    assert_eq!(tee.sign_single_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(0), leaf_index: Some(7), duty: bld_env_duty, upper_path: None,
    }), Err(TaError::PolicyViolation));
    assert_eq!(tee.sign_single_v25(&SignV25Request {
        target: ValidatorTargetV25::Slot(1), leaf_index: Some(4), duty: make_blk_duty(33, 0x99), upper_path: None,
    }), Err(TaError::PolicyViolation));

    // 3. CMD_REVEAL_VRF_V25: 0 RPMB writes, 0 XMSS leaf burn, verified by lean_vrf::vrf_verify!
    let pre_vrf = tee.status_v25().expect("pre-VRF status");
    let vrf_resp = tee.reveal_vrf_v25(&RevealVrfRequestV25 {
        target: ValidatorTargetV25::Slot(0), slot: 5, upper_path: None,
    }).expect("CMD_REVEAL_VRF_V25");
    assert_eq!(vrf_resp.slot_id, 0);
    assert_eq!(vrf_resp.slot, 5);
    let proof_arr: [u8; 1320] = vrf_resp.proof.as_bytes().try_into().unwrap();
    assert_eq!(lean_vrf::vrf_verify(&v_vrf_root, 5, &proof_arr), Some(vrf_resp.output));
    let post_vrf = tee.status_v25().expect("post-VRF status");
    assert_eq!(post_vrf.manifest_gen, pre_vrf.manifest_gen);
    assert_eq!(post_vrf.slots[0].next_leaf, pre_vrf.slots[0].next_leaf);
    assert_eq!(tee.reveal_vrf_v25(&RevealVrfRequestV25 {
        target: ValidatorTargetV25::Slot(1), slot: 5, upper_path: None,
    }), Err(TaError::PolicyViolation));

    // 4. b=32 ceremony CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 parity on Slot 2!
    nonce += 1;
    assert_eq!(
        tee.generate_validator_v25_cmd(&make_hybrid_admin_env_v25(
            &dev_pk, &init_id, &mut admins, &quorum, nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id: 2, log_lifetime: 32, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(2),
            }),
            &mut ledger,
        )).expect("M2 b=32 gen"),
        AdminResponseV25::CeremonyInitialized { slot_id: 2 }
    );
    let batch = tee.finalize_batch_v25(&FinalizeBatchRequestV25 {
        slot_id: ValidatorSlotId(2), chunk_index: 0, start_subchunk: 0, count: 4,
    }).expect("M2 b=32 batch 0..4");
    assert_eq!(batch.vrf_level10_roots.len(), 1);
    let exp_vrf = tee.export_vrf_level10_roots_v25(&ExportVrfLevel10RootsRequestV25 {
        slot_id: 2, start_subtree: 0, count: 1,
    }).expect("CMD_EXPORT_VRF_LEVEL10_ROOTS_V25");
    assert_eq!(exp_vrf.roots, vec![batch.vrf_level10_roots[0].1]);

    let global_sigs = merge_into_global_ledger(state_path, "v5-m2-interop", &ledger);
    let tel = tee.status_v25().expect("M2 final telemetry").telemetry.unwrap();
    let payload = serde_json::json!({
        "phase": "v5-m2-interop",
        "eip8483_validator_calldata_bytes": 2394,
        "eip8483_builder_calldata_bytes": 2352,
        "lip46_calldata_bytes": 2660,
        "all_6_izar_duties_and_exit_verified": true,
        "builder_role_isolation_verified": true,
        "vrf_reveal_1320b_verified": true,
        "vrf_reveal_zero_rpmb_zero_leaf": true,
        "b32_vrf_level10_root0_parity_verified": true,
        "global_unique_admin_xmss_sigs": global_sigs,
        "vrf_root0": hex_prefixed(&v_vrf_root),
        "telemetry": {
            "resident_heap_bytes": tel.resident_heap_bytes,
            "peak_heap_bytes": tel.peak_heap_bytes,
            "peak_stack_bytes": tel.peak_stack_bytes,
            "last_batch_est_rpmb_payload_frames": tel.last_batch_est_rpmb_payload_frames
        }
    });
    fs::write(state_path, serde_json::to_vec(&payload).unwrap()).expect("write m2 state");
    println!("{payload}");
}
