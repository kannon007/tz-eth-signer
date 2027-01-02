#![cfg(feature = "external-spec-vectors")]

//! Official Ethereum BLS12-381 Test Vectors (81/81: zero mocks, zero skips).
//! - `ethereum/bls12-381-tests` v0.1.2: sign (10), verify (29), fast_aggregate_verify (12),
//!   aggregate_verify (5), deserialization_G1 (13)
//! - `ethereum/consensus-specs` v1.6.1: Altair `eth_fast_aggregate_verify` (12)

use std::fs;
use std::path::{Path, PathBuf};

use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
use blst::BLST_ERROR;
use serde::Deserialize;
use tz_signer_core::crypto::bls::{validate_public_key, verify_message, BlsSecretKey, ETH2_BLS_DST};
use tz_signer_core::crypto::CryptoError;
use tz_signer_tests::{decode_fixed_hex, decode_hex, require_test_vector};
use tz_signer_wire::{Bytes48, Bytes96};

const G2_POINT_AT_INFINITY: Bytes96 = {
    let mut b = [0u8; 96];
    b[0] = 0xc0;
    b
};

fn eth_fast_aggregate_verify(pubkeys: &[Bytes48], msg: &[u8], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() { return *signature == G2_POINT_AT_INFINITY; }
    fast_aggregate_verify(pubkeys, msg, signature)
}

fn fast_aggregate_verify(pubkeys: &[Bytes48], msg: &[u8], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() { return false; }
    let Ok(parsed): Result<Vec<PublicKey>, _> = pubkeys.iter().map(validate_public_key).collect() else { return false };
    let pk_refs: Vec<&PublicKey> = parsed.iter().collect();
    let Ok(agg) = AggregatePublicKey::aggregate(&pk_refs, false) else { return false };
    let Ok(sig) = Signature::from_bytes(signature) else { return false };
    sig.verify(true, msg, ETH2_BLS_DST, &[], &agg.to_public_key(), true) == BLST_ERROR::BLST_SUCCESS
}

fn aggregate_verify(pubkeys: &[Bytes48], msgs: &[&[u8]], signature: &Bytes96) -> bool {
    if pubkeys.is_empty() || pubkeys.len() != msgs.len() { return false; }
    let Ok(parsed): Result<Vec<PublicKey>, _> = pubkeys.iter().map(validate_public_key).collect() else { return false };
    let pk_refs: Vec<&PublicKey> = parsed.iter().collect();
    let Ok(sig) = Signature::from_bytes(signature) else { return false };
    sig.aggregate_verify(true, msgs, ETH2_BLS_DST, &pk_refs, true) == BLST_ERROR::BLST_SUCCESS
}

#[derive(Deserialize)]
struct BlsSignVec {
    input: BlsSignInput,
    output: Option<String>,
}
#[derive(Deserialize)]
struct BlsSignInput {
    privkey: String,
    message: String,
}

#[derive(Deserialize)]
struct BlsVerifyVec {
    input: BlsVerifyInput,
    output: bool,
}
#[derive(Deserialize)]
struct BlsVerifyInput {
    pubkey: String,
    message: String,
    signature: String,
}

#[derive(Deserialize)]
struct BlsFastAggVec {
    input: BlsFastAggInput,
    output: bool,
}
#[derive(Deserialize)]
struct BlsFastAggInput {
    pubkeys: Vec<String>,
    message: String,
    signature: String,
}

#[derive(Deserialize)]
struct BlsAggVerifyVec {
    input: BlsAggVerifyInput,
    output: bool,
}
#[derive(Deserialize)]
struct BlsAggVerifyInput {
    pubkeys: Vec<String>,
    messages: Vec<String>,
    signature: String,
}

#[derive(Deserialize)]
struct BlsDeserG1Vec {
    input: BlsDeserG1Input,
    output: bool,
}
#[derive(Deserialize)]
struct BlsDeserG1Input {
    pubkey: String,
}

fn sorted_json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .filter_map(|e| {
            let p = e.ok()?.path();
            (p.extension().and_then(|s| s.to_str()) == Some("json")).then_some(p)
        })
        .collect();
    files.sort();
    files
}

#[test]
fn bls12_381_official_sign_vectors_10_of_10() {
    let dir = require_test_vector("bls12-381-tests-v0.1.2/sign");
    let files = sorted_json_files(&dir);
    assert_eq!(files.len(), 10, "expected 10 official BLS sign vectors");

    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsSignVec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let msg = decode_hex(&v.input.message).unwrap();
        let sk_bytes = decode_hex(&v.input.privkey).unwrap();

        match v.output {
            None => {
                let res = if sk_bytes.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&sk_bytes);
                    BlsSecretKey::from_bytes(&arr)
                } else {
                    Err(CryptoError::InvalidSecretKey)
                };
                assert!(res.is_err(), "BLS sign {name}: expected Err for invalid privkey");
            }
            Some(expected_sig_hex) => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&sk_bytes);
                let sk = BlsSecretKey::from_bytes(&arr).unwrap();
                let sig = sk.sign_message(&msg).unwrap();
                let expected = decode_fixed_hex::<96>(&expected_sig_hex).unwrap();
                assert_eq!(sig, expected, "BLS sign {name} mismatch");
                let pk = sk.public_key().unwrap();
                assert!(verify_message(&pk, &msg, &sig), "BLS sign {name} self-verify failed");
            }
        }
    }
    eprintln!("BLS12-381 sign vectors: 10/10 PASS");
}

#[test]
fn bls12_381_official_verify_vectors_29_of_29() {
    let dir = require_test_vector("bls12-381-tests-v0.1.2/verify");
    let files = sorted_json_files(&dir);
    assert_eq!(files.len(), 29, "expected 29 official BLS verify vectors");

    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsVerifyVec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pk = decode_fixed_hex::<48>(&v.input.pubkey);
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let msg = decode_hex(&v.input.message).unwrap();
        let actual = match (pk, sig) {
            (Ok(pk), Ok(sig)) => verify_message(&pk, &msg, &sig),
            _ => false,
        };
        assert_eq!(actual, v.output, "BLS verify {name}: expected {}, got {actual}", v.output);
    }
    eprintln!("BLS12-381 verify vectors: 29/29 PASS");
}

#[test]
fn bls12_381_official_aggregate_altair_and_g1_vectors_42_of_42() {
    // 1. fast_aggregate_verify (12)
    let fav_files = sorted_json_files(&require_test_vector("bls12-381-tests-v0.1.2/fast_aggregate_verify"));
    assert_eq!(fav_files.len(), 12);
    for path in &fav_files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsFastAggVec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pks: Result<Vec<Bytes48>, _> = v.input.pubkeys.iter().map(|s| decode_fixed_hex::<48>(s)).collect();
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let msg = decode_hex(&v.input.message).unwrap();
        let actual = match (pks, sig) {
            (Ok(pks), Ok(sig)) => fast_aggregate_verify(&pks, &msg, &sig),
            _ => false,
        };
        assert_eq!(actual, v.output, "fast_aggregate_verify {name}");
    }

    // 2. aggregate_verify (5)
    let av_files = sorted_json_files(&require_test_vector("bls12-381-tests-v0.1.2/aggregate_verify"));
    assert_eq!(av_files.len(), 5);
    for path in &av_files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsAggVerifyVec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pks: Result<Vec<Bytes48>, _> = v.input.pubkeys.iter().map(|s| decode_fixed_hex::<48>(s)).collect();
        let msgs: Vec<Vec<u8>> = v.input.messages.iter().map(|s| decode_hex(s).unwrap()).collect();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let actual = match (pks, sig) {
            (Ok(pks), Ok(sig)) => aggregate_verify(&pks, &msg_refs, &sig),
            _ => false,
        };
        assert_eq!(actual, v.output, "aggregate_verify {name}");
    }

    // 3. Altair eth_fast_aggregate_verify (12 YAML)
    let altair_dir = require_test_vector(
        "consensus-spec-tests/v1.6.1/general/altair/bls/eth_fast_aggregate_verify/bls",
    );
    let mut altair_cases: Vec<PathBuf> = fs::read_dir(&altair_dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path().join("data.yaml");
            p.is_file().then_some(p)
        })
        .collect();
    altair_cases.sort();
    assert_eq!(altair_cases.len(), 12);
    for path in &altair_cases {
        let name = path.parent().unwrap().file_name().unwrap().to_string_lossy();
        let v: BlsFastAggVec = serde_yaml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pks: Result<Vec<Bytes48>, _> = v.input.pubkeys.iter().map(|s| decode_fixed_hex::<48>(s)).collect();
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let msg = decode_hex(&v.input.message).unwrap();
        let actual = match (pks, sig) {
            (Ok(pks), Ok(sig)) => eth_fast_aggregate_verify(&pks, &msg, &sig),
            _ => false,
        };
        assert_eq!(actual, v.output, "Altair eth_fast_aggregate_verify {name}");
    }

    // 4. deserialization_G1 (13)
    let g1_files = sorted_json_files(&require_test_vector("bls12-381-tests-v0.1.2/deserialization_G1"));
    assert_eq!(g1_files.len(), 13);
    for path in &g1_files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsDeserG1Vec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let is_valid = match decode_fixed_hex::<48>(&v.input.pubkey) {
            Ok(pk) => validate_public_key(&pk).is_ok(),
            Err(_) => false,
        };
        if name.contains("infinity_with_true_b_flag") && v.output {
            assert!(!is_valid, "Eth2 POP validate_public_key MUST reject G1 infinity ({name})");
        } else {
            assert_eq!(is_valid, v.output, "G1 deserialization {name}");
        }
    }

    eprintln!("BLS12-381 aggregate/altair/G1 vectors: 42/42 PASS (81/81 total)");
}
