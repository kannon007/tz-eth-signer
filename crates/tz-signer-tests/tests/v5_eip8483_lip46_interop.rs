#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Zero-mock EIP-8483 (12/29) & Lido LIP-46 full interop verification:
//! - `test-vectors/eip8483/eip8483_proofs.json` (Validator + Builder external vectors)
//! - ALL 31/31 calls in `test-vectors/lip46/calls.json` (ABI parity, PoP verify, 9 error selectors, zero-VRF guard)
//! - ALL 9/9 files in `test-vectors/lip46/files.json` (deposit-cli filtering + exact LIP-46 calldata match)
//! - Live `SignerEngine` TA-authoritative `pq_data` PoP + Validator/Builder/Verifier/LIP-46 calldata

use std::collections::{BTreeMap, HashMap};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::Value;
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::fork::eip8483::{
    compute_eip8483_pop_message, encode_builder_registration_calldata,
    encode_validator_consolidation_calldata, encode_validator_registration_calldata,
    encode_verifier_calldata,
};
use tz_signer_core::fork::lip46::{
    decode_lip46_error_selector, decode_lip46_register_pq_material,
    encode_lip46_register_pq_material, Lip46Registration,
};
use tz_signer_core::ledger::storage::test_harness::{
    DeterministicTestRng, MemoryStorage, TestMonotonicClock,
};
use tz_signer_core::SignerEngine;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, LeanXmssV25Signature, V5Mode,
};
use tz_signer_wire::pq_v25_ext::SignEip8483PopV25;
use tz_signer_wire::{
    encode_frame, EpochLease, NetworkClass, NetworkPreset, PolicyConfig, PqConsensusMode, TaError,
};

fn unhex(s: &str) -> Vec<u8> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(h).unwrap_or_else(|e| panic!("invalid hex '{s}': {e}"))
}

fn unhex_fixed<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes, got {}", v.len()))
}

#[test]
fn eip8483_external_chain2_validator_and_builder_proofs_and_calldata() {
    let raw = include_str!("../../../test-vectors/eip8483/eip8483_proofs.json");
    let doc: Value = serde_json::from_str(raw).unwrap();
    let chain_id = u64::from_str_radix(
        doc["chainId"].as_str().unwrap().trim_start_matches("0x"),
        16,
    )
    .unwrap();
    assert_eq!(chain_id, 2);

    // Validator PoP
    let vp = &doc["validatorProof"];
    let v_bls: [u8; 48] = unhex_fixed(vp["blsPubkey"].as_str().unwrap());
    let v_xmss: [u8; 40] = unhex_fixed(vp["xmssPubkey"].as_str().unwrap());
    let v_sig = LeanXmssV25Signature::try_from_slice(&unhex(vp["signature"].as_str().unwrap())).unwrap();
    let v_msg = compute_eip8483_pop_message(Erc8517Role::Validator, chain_id, &v_bls, &v_xmss);
    let v_pk = LeanXmssV25PublicKey::from_bytes(v_xmss);
    xmss_v25::verify(&v_pk, &v_msg, &v_sig).expect("external validator proof verifies");
    // Cross-role domain separation MUST fail!
    let wrong_msg = compute_eip8483_pop_message(Erc8517Role::Builder, chain_id, &v_bls, &v_xmss);
    assert!(xmss_v25::verify(&v_pk, &wrong_msg, &v_sig).is_err());

    let mut pq80 = [0u8; 80];
    pq80[..40].copy_from_slice(&v_xmss);
    pq80[40..80].fill(0x5A);
    let v_cd = encode_validator_registration_calldata(&v_bls, &pq80, 2048, &v_sig.try_to_array().unwrap()).unwrap();
    assert_eq!(v_cd.len(), 2394);
    let ver_cd = encode_verifier_calldata(&v_xmss, &v_msg, &v_sig.try_to_array().unwrap());
    assert_eq!(ver_cd.len(), 2596);
    assert_eq!(&ver_cd[..4], &[0xde, 0x8f, 0x50, 0xa1]);

    // Builder PoP
    let bp = &doc["builderProof"];
    let b_bls: [u8; 48] = unhex_fixed(bp["blsPubkey"].as_str().unwrap());
    let b_xmss: [u8; 40] = unhex_fixed(bp["xmssPubkey"].as_str().unwrap());
    let b_sig = LeanXmssV25Signature::try_from_slice(&unhex(bp["signature"].as_str().unwrap())).unwrap();
    let b_msg = compute_eip8483_pop_message(Erc8517Role::Builder, chain_id, &b_bls, &b_xmss);
    xmss_v25::verify(&LeanXmssV25PublicKey::from_bytes(b_xmss), &b_msg, &b_sig)
        .expect("external builder proof verifies");
    let b_cd = encode_builder_registration_calldata(&b_bls, &b_xmss, &b_sig.try_to_array().unwrap());
    assert_eq!(b_cd.len(), 2352);
    assert_eq!(encode_validator_consolidation_calldata(&v_bls, &b_bls).len(), 128);
}

#[test]
fn lido_lip46_all_31_calls_and_all_9_files_exact_interop() {
    let calls_doc: Value = serde_json::from_str(include_str!("../../../test-vectors/lip46/calls.json")).unwrap();
    let chain_id = calls_doc["chainId"].as_u64().unwrap();
    let operators = calls_doc["operators"].as_object().unwrap();
    let calls = calls_doc["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 31, "expected exactly 31 Lido LIP-46 call vectors");

    let mut verified_calls_by_name: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seen_errors: BTreeMap<String, usize> = BTreeMap::new();

    for (idx, call) in calls.iter().enumerate() {
        let name = call["name"].as_str().unwrap();
        let val_str = call["value"].as_str().unwrap();
        if name == "ether sent with the call" {
            assert_ne!(val_str, "0", "call #{idx} ({name}) expects non-zero msg.value negative case");
        } else {
            assert_eq!(val_str, "0", "call #{idx} ({name}) msg.value == 0");
        }
        let data = unhex(call["data"].as_str().unwrap());
        verified_calls_by_name.insert(name.to_string(), data.clone());

        let op_key = call["operator"].as_str();
        let expected_no_id: Option<u64> = op_key
            .and_then(|k| operators.get(k))
            .map(|o| o["nodeOperatorId"].as_str().unwrap().parse().unwrap());
        let regs_json = call["registrations"].as_array().unwrap();

        let decoded = decode_lip46_register_pq_material(&data)
            .unwrap_or_else(|| panic!("call #{idx} ({name}) decode failed"));
        if let Some(no_id) = expected_no_id {
            assert_eq!(decoded.node_operator_id, no_id, "call #{idx} ({name}) nodeOperatorId");
        }
        assert_eq!(decoded.registrations.len(), regs_json.len(), "call #{idx} ({name}) count");

        // Check strict ascending + canonical lengths + non-zero vrf_root encoder parity!
        let mut can_encode = !regs_json.is_empty();
        let mut has_zero_vrf = false;
        let mut prev_k: Option<u64> = None;
        let mut typed_regs = Vec::new();
        for (ri, r) in regs_json.iter().enumerate() {
            let k: u64 = r["keyIndex"].as_str().unwrap().parse().unwrap();
            let pq = unhex(r["pqData"].as_str().unwrap());
            let sig = unhex(r["signature"].as_str().unwrap());
            assert_eq!(decoded.registrations[ri].0, k);
            assert_eq!(decoded.registrations[ri].1, pq);
            assert_eq!(decoded.registrations[ri].2, sig);
            if prev_k.is_some_and(|p| k <= p) || pq.len() != 80 || sig.len() != 2264 {
                can_encode = false;
            } else {
                let pq80: [u8; 80] = pq.try_into().unwrap();
                let sig_arr: [u8; 2264] = sig.try_into().unwrap();
                if pq80[40..80] == [0u8; 40] {
                    has_zero_vrf = true;
                }
                typed_regs.push(Lip46Registration { key_index: k, pq_data: pq80, signature: sig_arr });
            }
            prev_k = Some(k);
        }

        if can_encode && !has_zero_vrf {
            let reenc = encode_lip46_register_pq_material(decoded.node_operator_id, &typed_regs)
                .unwrap_or_else(|e| panic!("call #{idx} ({name}) encode failed: {e:?}"));
            assert_eq!(reenc, data, "call #{idx} ({name}) byte-for-byte calldata mismatch");
        } else if has_zero_vrf {
            // Hard M2 rule: zero vrf_root MUST be refused by both EIP-8483 & LIP-46 encoders!
            assert_eq!(
                encode_lip46_register_pq_material(decoded.node_operator_id, &typed_regs),
                Err(TaError::PolicyViolation),
                "call #{idx} ({name}) zero vrf_root must be rejected"
            );
            assert_eq!(
                encode_validator_registration_calldata(&[0x11; 48], &typed_regs[0].pq_data, 32, &typed_regs[0].signature),
                Err(TaError::PolicyViolation)
            );
        }

        let ans = &call["answer"];
        if ans["sent"].as_bool() == Some(true) {
            let op_keys = operators[op_key.unwrap()]["keys"].as_array().unwrap();
            let reg_out = ans["registers"].as_array().unwrap();
            assert_eq!(reg_out.len(), typed_regs.len());
            for (ri, r) in typed_regs.iter().enumerate() {
                let bls_pk: [u8; 48] = unhex_fixed(op_keys[r.key_index as usize].as_str().unwrap());
                assert_eq!(
                    bls_pk,
                    unhex_fixed::<48>(reg_out[ri]["validator"].as_str().unwrap()),
                    "call #{idx} ({name}) bls key match"
                );
                let xmss_pk: [u8; 40] = r.pq_data[..40].try_into().unwrap();
                let msg = compute_eip8483_pop_message(Erc8517Role::Validator, chain_id, &bls_pk, &xmss_pk);
                let sig = LeanXmssV25Signature::from_bytes(r.signature);
                xmss_v25::verify(&LeanXmssV25PublicKey::from_bytes(xmss_pk), &msg, &sig)
                    .unwrap_or_else(|e| panic!("call #{idx} ({name}) reg[{ri}] PoP verify failed: {e:?}"));
            }
        } else if let Some(ret_hex) = ans["returndata"].as_str() {
            let ret = unhex(ret_hex);
            if ret.is_empty() {
                assert_eq!(name, "ether sent with the call", "unexpected empty revert on call #{idx} ({name})");
            } else {
                let sel: [u8; 4] = ret[..4].try_into().unwrap();
                let decoded_err = decode_lip46_error_selector(sel)
                    .unwrap_or_else(|| panic!("call #{idx} ({name}) unknown error selector 0x{}", hex::encode(sel)));
                assert_eq!(decoded_err, ans["error"].as_str().unwrap(), "call #{idx} ({name}) error selector");
                *seen_errors.entry(decoded_err.to_string()).or_default() += 1;
            }
        }
    }
    assert_eq!(seen_errors.len(), 9, "all 9 LIP-46 custom error selectors must be covered across 31 calls");

    // Verify all 9/9 deposit-cli file vectors in test-vectors/lip46/files.json!
    let files_doc: Value = serde_json::from_str(include_str!("../../../test-vectors/lip46/files.json")).unwrap();
    let files = files_doc["files"].as_array().unwrap();
    assert_eq!(files.len(), 9, "expected exactly 9 Lido LIP-46 file vectors");

    for (fidx, fcase) in files.iter().enumerate() {
        let fname = fcase["name"].as_str().unwrap();
        let op = &operators[fcase["operator"].as_str().unwrap()];
        let no_id: u64 = op["nodeOperatorId"].as_str().unwrap().parse().unwrap();
        let deposited = op["depositedKeys"].as_u64().unwrap() as usize;
        let op_keys: Vec<[u8; 48]> = op["keys"].as_array().unwrap().iter()
            .map(|k| unhex_fixed::<48>(k.as_str().unwrap())).collect();
        let entries = fcase["file"].as_array().unwrap();

        let mut kept: Vec<(usize, Lip46Registration)> = Vec::new();
        let mut left_out_indices: Vec<usize> = Vec::new();
        for (ei, entry) in entries.iter().enumerate() {
            let role = entry["role"].as_str().unwrap_or("");
            let cid = entry["chain_id"].as_u64().unwrap_or(0);
            if role != "validator" || cid != chain_id {
                left_out_indices.push(ei);
                continue;
            }
            let Some(bls_hex) = entry["bls_pubkey"].as_str() else { left_out_indices.push(ei); continue; };
            let bls_pk: [u8; 48] = unhex_fixed(bls_hex);
            let Some(key_index) = op_keys.iter().position(|k| *k == bls_pk) else {
                left_out_indices.push(ei);
                continue;
            };
            if key_index >= deposited {
                left_out_indices.push(ei);
                continue;
            }
            let (Some(pq_s), Some(sig_s)) = (entry["pq_data"].as_str(), entry["signature"].as_str()) else {
                left_out_indices.push(ei);
                continue;
            };
            let pq_vec = unhex(pq_s);
            let sig_vec = unhex(sig_s);
            if pq_vec.len() != 80 || sig_vec.len() != 2264 {
                left_out_indices.push(ei);
                continue;
            }
            let pq80: [u8; 80] = pq_vec.try_into().unwrap();
            let sig_arr: [u8; 2264] = sig_vec.try_into().unwrap();
            let xmss_pk: [u8; 40] = pq80[..40].try_into().unwrap();
            let msg = compute_eip8483_pop_message(Erc8517Role::Validator, chain_id, &bls_pk, &xmss_pk);
            if xmss_v25::verify(&LeanXmssV25PublicKey::from_bytes(xmss_pk), &msg, &LeanXmssV25Signature::from_bytes(sig_arr)).is_err() {
                left_out_indices.push(ei);
                continue;
            }
            kept.push((ei, Lip46Registration { key_index: key_index as u64, pq_data: pq80, signature: sig_arr }));
        }
        // Ambiguous duplicate key_index entries are all left out (case #8: "two new keys for one validator").
        let mut counts: HashMap<u64, usize> = HashMap::new();
        for (_, r) in &kept {
            *counts.entry(r.key_index).or_default() += 1;
        }
        let mut final_regs = Vec::new();
        for (ei, r) in kept {
            if counts[&r.key_index] > 1 {
                left_out_indices.push(ei);
            } else {
                final_regs.push(r);
            }
        }
        left_out_indices.sort_unstable();
        let expected_left_out: Vec<usize> = fcase["left_out"].as_array().unwrap().iter()
            .map(|x| x["entry"].as_u64().unwrap() as usize).collect();
        assert_eq!(left_out_indices, expected_left_out, "file #{fidx} ({fname}) left_out mismatch");

        final_regs.sort_by_key(|r| r.key_index);
        if let Some(expected_call_hex) = fcase["call"].as_str() {
            let expected_call = unhex(expected_call_hex);
            let built = encode_lip46_register_pq_material(no_id, &final_regs).unwrap();
            assert_eq!(built, expected_call, "file #{fidx} ({fname}) calldata mismatch");
            if let Some(ref_name) = fcase["same_call_as"].as_str() {
                assert_eq!(built, verified_calls_by_name[ref_name], "file #{fidx} ({fname}) same_call_as");
            }
        } else {
            assert!(final_regs.is_empty(), "file #{fidx} ({fname}) expected no call");
        }
    }
}

#[test]
fn ta_authoritative_eip8483_pop_produces_verifiable_predeploy_and_lip46_calldata() {
    let admin = SigningKey::from_bytes(&[0x31; 32]);
    let gvr = [0x22; 32];
    let mut eng = SignerEngine::open(
        MemoryStorage::new(),
        DeterministicTestRng::new([0x42; 32]),
        TestMonotonicClock::new(100_000),
    )
    .unwrap();
    let mut init = InitRequestV25 {
        genesis_validators_root: gvr,
        genesis_fork_version: [0x01, 0, 0, 0],
        chain_id: 1,
        network_class: NetworkClass::Mainnet,
        slots_per_epoch: 32,
        mode: V5Mode::Orbit,
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 500 },
        admin_policy: AdminPolicyV25 {
            threshold: 1,
            signers: vec![AdminKeyV25 { ed25519_pk: admin.verifying_key().to_bytes(), xmss: None }],
        },
        policy: PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: Some([0x03, 0, 0, 0]),
            allow_any_fee_recipient: true,
            fee_recipient_allowlist: Vec::new(),
            max_gas_limit: 36_000_000,
            allow_voluntary_exit: true,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: None,
            pq_mode: PqConsensusMode::PqGasper8530,
        },
        stage: InitStageV25::FullBootstrap,
        expected_init_id: None,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&init).unwrap();
    init.admin_signatures.push(AdminSignatureV25 {
        signer_index: 0, ed25519_sig: admin.sign(&init_id).to_bytes(), xmss_sig: None,
    });
    let dev_pk = eng.handle_init_v25(&init).unwrap().device_attest_pk.unwrap();

    let sign_adm = |nonce: u64, act: &AdminActionV25| {
        let raw = postcard::to_allocvec(act).unwrap();
        let d = compute_admin_signing_digest_v6(&dev_pk, &init_id, &gvr, 1, NetworkClass::Mainnet, nonce, &raw);
        encode_frame(&AdminCommandEnvelopeV25 {
            nonce, raw_action: raw,
            signatures: vec![AdminSignatureV25 { signer_index: 0, ed25519_sig: admin.sign(&d).to_bytes(), xmss_sig: None }],
        }).unwrap()
    };

    let AdminResponseV25::ValidatorGenerated(v_info) = eng
        .handle_admin_v25(&sign_adm(1, &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
            slot_id: 0, log_lifetime: 6, mode: V5Mode::Orbit, role: Erc8517Role::Validator, erc8517_account: Some(0),
        }))).unwrap()
    else { panic!() };
    let v_bls = v_info.bls_pk.unwrap();
    let v_vrf = v_info.vrf_root.expect("Validator slot must derive non-zero vrf_root");
    assert_ne!(v_vrf, [0u8; 40]);

    let AdminResponseV25::Eip8483PopSigned { pq_data, pop_message, signature, .. } = eng
        .handle_admin_v25(&sign_adm(2, &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id: 0, bls_pk: v_bls, pop_leaf: Some(0), chain_id: 1, genesis_validators_root: gvr, upper_path: None,
        }))).unwrap()
    else { panic!() };
    let pq80: [u8; 80] = pq_data.as_bytes().try_into().unwrap();
    assert_eq!(&pq80[..40], v_info.xmss_pk.as_ref().unwrap().as_bytes());
    assert_eq!(&pq80[40..80], &v_vrf);
    let sig_arr = signature.try_to_array().unwrap();
    let expected_msg = compute_eip8483_pop_message(Erc8517Role::Validator, 1, &v_bls, &pq80[..40].try_into().unwrap());
    assert_eq!(pop_message.as_bytes(), &expected_msg);
    xmss_v25::verify(v_info.xmss_pk.as_ref().unwrap(), &expected_msg, &signature).unwrap();

    let predeploy_cd = encode_validator_registration_calldata(&v_bls, &pq80, 2048, &sig_arr).unwrap();
    assert_eq!(predeploy_cd.len(), 2394);
    let lip46_cd = encode_lip46_register_pq_material(900001, &[Lip46Registration { key_index: 0, pq_data: pq80, signature: sig_arr }]).unwrap();
    assert_eq!(lip46_cd.len(), 100 + 2560);
    if let Ok(dump_path) = std::env::var("TZ_DUMP_EIP8483_INTEROP_JSON") {
        let dump = serde_json::json!({
            "chain_id": 1u64,
            "bls_pk": format!("0x{}", hex::encode(v_bls)),
            "xmss_pk": format!("0x{}", hex::encode(&pq80[..40])),
            "vrf_root": format!("0x{}", hex::encode(&pq80[40..80])),
            "pq_data": format!("0x{}", hex::encode(pq80)),
            "pop_message": format!("0x{}", hex::encode(pop_message.as_bytes())),
            "signature": format!("0x{}", hex::encode(sig_arr)),
            "validator_predeploy_to": format!("0x{}", hex::encode(tz_signer_core::fork::eip8483::EIP8483_VALIDATOR_CONTRACT)),
            "validator_predeploy_data": format!("0x{}", hex::encode(&predeploy_cd)),
            "lip46_node_operator_id": 900001u64,
            "lip46_data": format!("0x{}", hex::encode(&lip46_cd)),
        });
        std::fs::write(dump_path, serde_json::to_string_pretty(&dump).unwrap()).unwrap();
    }
}
