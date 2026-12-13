//! Suite 2: Official Ethereum Consensus Spec Tests (BLS12-381 + SSZ + remote-signing-api v1.4.0).
//!
//! Zero mocks, zero skipped failures. Byte-for-byte assertions against:
//! - Official `ethereum/bls12-381-tests` v0.1.2 (sign, verify, fast_aggregate_verify, aggregate_verify, deserialization_G1)
//! - Official `ethereum/consensus-specs` v1.6.1 Altair BLS (`eth_fast_aggregate_verify`)
//! - Official `ethereum/consensus-specs` v1.7.0-beta.6 mainnet `ssz_static` across ALL 8 forks
//!   (`phase0`, `altair`, `bellatrix`, `capella`, `deneb`, `electra`, `fulu`, `gloas`)
//! - Official `ethereum/remote-signing-api` v1.4.0 `signing/paths/sign.yaml` examples covering all 18 types

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_yaml::Value;

use tz_signer_core::crypto::{
    aggregate_verify, eth_fast_aggregate_verify, fast_aggregate_verify, validate_public_key,
    verify_message, BlsSecretKey,
};
use tz_signer_core::ssz_root::{
    compute_fork_data_root, compute_payload_signing_root, compute_signing_root,
    hash_tree_root_aggregate_and_proof_electra, hash_tree_root_aggregate_and_proof_gloas,
    hash_tree_root_aggregate_and_proof_phase0, hash_tree_root_attestation_data,
    hash_tree_root_attestation_electra, hash_tree_root_attestation_gloas,
    hash_tree_root_attestation_phase0, hash_tree_root_attester_slashing_phase0,
    hash_tree_root_beacon_block_altair, hash_tree_root_beacon_block_body_altair,
    hash_tree_root_beacon_block_body_phase0, hash_tree_root_beacon_block_header,
    hash_tree_root_beacon_block_phase0, hash_tree_root_checkpoint,
    hash_tree_root_contribution_and_proof, hash_tree_root_deposit, hash_tree_root_deposit_data,
    hash_tree_root_deposit_message, hash_tree_root_eth1_data,
    hash_tree_root_execution_payload_bid_gloas, hash_tree_root_execution_payload_envelope_gloas,
    hash_tree_root_execution_payload_gloas, hash_tree_root_execution_requests_gloas,
    hash_tree_root_indexed_attestation_phase0, hash_tree_root_payload_attestation_data_gloas,
    hash_tree_root_proposer_preferences_gloas, hash_tree_root_proposer_slashing,
    hash_tree_root_signed_beacon_block_header, hash_tree_root_signed_voluntary_exit,
    hash_tree_root_sync_aggregate, hash_tree_root_sync_aggregator_selection_data,
    hash_tree_root_sync_committee_contribution, hash_tree_root_voluntary_exit, SigningContext,
};
use tz_signer_tests::{decode_fixed_hex, decode_hex, parse_u256_le, require_test_vector};
use tz_signer_wire::*;

// ============================================================================
// Part 2A: Official BLS12-381 Test Vectors (ethereum/bls12-381-tests v0.1.2
//          + ethereum/consensus-specs v1.6.1 Altair BLS)
// ============================================================================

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
fn bls12_381_official_sign_vectors() {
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
                // Invalid secret key (e.g. zero scalar) MUST be rejected.
                let res = if sk_bytes.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&sk_bytes);
                    BlsSecretKey::from_bytes(&arr)
                } else {
                    Err(tz_signer_core::CryptoError::InvalidSecretKey)
                };
                assert!(
                    res.is_err(),
                    "BLS sign vector {name}: expected Err for invalid privkey, got Ok"
                );
            }
            Some(expected_sig_hex) => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&sk_bytes);
                let sk = BlsSecretKey::from_bytes(&arr)
                    .unwrap_or_else(|e| panic!("BLS sign vector {name}: valid sk rejected: {e}"));
                let sig = sk
                    .sign_message(&msg)
                    .unwrap_or_else(|e| panic!("BLS sign vector {name}: sign failed: {e}"));
                let expected = decode_fixed_hex::<96>(&expected_sig_hex).unwrap();
                assert_eq!(
                    sig, expected,
                    "BLS sign vector {name}: signature mismatch!\n  got:      0x{}\n  expected: {expected_sig_hex}",
                    hex::encode(sig)
                );
                // Also verify with derived pubkey.
                let pk = sk.public_key().unwrap();
                assert!(
                    verify_message(&pk, &msg, &sig),
                    "BLS sign vector {name}: derived pubkey failed to verify produced signature"
                );
            }
        }
    }
    eprintln!(
        "BLS12-381 official sign vectors: {}/{} PASS",
        files.len(),
        files.len()
    );
}

#[test]
fn bls12_381_official_verify_vectors() {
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
        assert_eq!(
            actual, v.output,
            "BLS verify vector {name}: expected {}, got {actual}",
            v.output
        );
    }
    eprintln!(
        "BLS12-381 official verify vectors: {}/{} PASS",
        files.len(),
        files.len()
    );
}

#[test]
fn bls12_381_official_fast_aggregate_and_aggregate_verify_vectors() {
    // 1. fast_aggregate_verify (12 vectors)
    let fav_dir = require_test_vector("bls12-381-tests-v0.1.2/fast_aggregate_verify");
    let fav_files = sorted_json_files(&fav_dir);
    assert_eq!(fav_files.len(), 12);
    for path in &fav_files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsFastAggVec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pks: Result<Vec<Bytes48>, _> = v
            .input
            .pubkeys
            .iter()
            .map(|s| decode_fixed_hex::<48>(s))
            .collect();
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let msg = decode_hex(&v.input.message).unwrap();
        let actual = match (pks, sig) {
            (Ok(pks), Ok(sig)) => fast_aggregate_verify(&pks, &msg, &sig),
            _ => false,
        };
        assert_eq!(
            actual, v.output,
            "BLS fast_aggregate_verify {name}: expected {}, got {actual}",
            v.output
        );
    }

    // 2. aggregate_verify (5 vectors)
    let av_dir = require_test_vector("bls12-381-tests-v0.1.2/aggregate_verify");
    let av_files = sorted_json_files(&av_dir);
    assert_eq!(av_files.len(), 5);
    for path in &av_files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsAggVerifyVec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pks: Result<Vec<Bytes48>, _> = v
            .input
            .pubkeys
            .iter()
            .map(|s| decode_fixed_hex::<48>(s))
            .collect();
        let msgs: Vec<Vec<u8>> = v
            .input
            .messages
            .iter()
            .map(|s| decode_hex(s).unwrap())
            .collect();
        let msg_refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let actual = match (pks, sig) {
            (Ok(pks), Ok(sig)) => aggregate_verify(&pks, &msg_refs, &sig),
            _ => false,
        };
        assert_eq!(
            actual, v.output,
            "BLS aggregate_verify {name}: expected {}, got {actual}",
            v.output
        );
    }

    // 3. Altair eth_fast_aggregate_verify (12 YAML vectors from consensus-specs v1.6.1)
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
        let name = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy();
        let v: BlsFastAggVec = serde_yaml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let pks: Result<Vec<Bytes48>, _> = v
            .input
            .pubkeys
            .iter()
            .map(|s| decode_fixed_hex::<48>(s))
            .collect();
        let sig = decode_fixed_hex::<96>(&v.input.signature);
        let msg = decode_hex(&v.input.message).unwrap();
        let actual = match (pks, sig) {
            (Ok(pks), Ok(sig)) => eth_fast_aggregate_verify(&pks, &msg, &sig),
            _ => false,
        };
        assert_eq!(
            actual, v.output,
            "Altair eth_fast_aggregate_verify {name}: expected {}, got {actual}",
            v.output
        );
    }

    // 4. deserialization_G1 (13 vectors)
    let g1_dir = require_test_vector("bls12-381-tests-v0.1.2/deserialization_G1");
    let g1_files = sorted_json_files(&g1_dir);
    assert_eq!(g1_files.len(), 13);
    let mut g1_checked = 0usize;
    for path in &g1_files {
        let name = path.file_name().unwrap().to_string_lossy();
        let v: BlsDeserG1Vec = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let is_valid = match decode_fixed_hex::<48>(&v.input.pubkey) {
            Ok(pk) => validate_public_key(&pk).is_ok(),
            Err(_) => false,
        };
        if name.contains("infinity_with_true_b_flag") && v.output {
            // Raw G1 deserialization accepts point at infinity, while Eth2 POP validate_public_key MUST reject infinity.
            assert!(
                !is_valid,
                "validate_public_key MUST reject G1 point at infinity ({name})"
            );
        } else {
            assert_eq!(
                is_valid, v.output,
                "G1 deserialization {name}: expected {}, got {is_valid}",
                v.output
            );
        }
        g1_checked += 1;
    }

    eprintln!(
        "BLS12-381 aggregate/altair/G1 vectors: fav={}/12, av={}/5, eth_fav={}/12, g1={}/13 PASS",
        fav_files.len(),
        av_files.len(),
        altair_cases.len(),
        g1_checked
    );
}

// ============================================================================
// Part 2B: Official consensus-spec-tests v1.7.0-beta.6 Mainnet SSZ Static
//          (Phase0, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas)
// ============================================================================

fn y_get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key)
        .unwrap_or_else(|| panic!("missing YAML field '{key}' in {v:?}"))
}

fn y_u64(v: &Value, key: &str) -> u64 {
    let f = y_get(v, key);
    if let Some(n) = f.as_u64() {
        n
    } else if let Some(s) = f.as_str() {
        s.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid u64 string '{s}' for '{key}': {e}"))
    } else {
        panic!("expected u64 for '{key}', got {f:?}")
    }
}

fn y_bool(v: &Value, key: &str) -> bool {
    y_get(v, key)
        .as_bool()
        .unwrap_or_else(|| panic!("expected bool for '{key}'"))
}

fn y_str<'a>(v: &'a Value, key: &str) -> &'a str {
    y_get(v, key)
        .as_str()
        .unwrap_or_else(|| panic!("expected string for '{key}'"))
}

fn y_hex(v: &Value, key: &str) -> Vec<u8> {
    decode_hex(y_str(v, key)).unwrap_or_else(|e| panic!("bad hex for '{key}': {e}"))
}

fn y_fixed<const N: usize>(v: &Value, key: &str) -> [u8; N] {
    decode_fixed_hex::<N>(y_str(v, key))
        .unwrap_or_else(|e| panic!("bad fixed<{N}> for '{key}': {e}"))
}

fn y_u256_le(v: &Value, key: &str) -> [u8; 32] {
    let f = y_get(v, key);
    if let Some(n) = f.as_u64() {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&n.to_le_bytes());
        out
    } else if let Some(s) = f.as_str() {
        parse_u256_le(s).unwrap_or_else(|e| panic!("bad u256 for '{key}': {e}"))
    } else {
        panic!("expected u256 for '{key}', got {f:?}")
    }
}

fn y_seq<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    y_get(v, key)
        .as_sequence()
        .unwrap_or_else(|| panic!("expected sequence for '{key}'"))
        .as_slice()
}

fn parse_checkpoint(v: &Value) -> Checkpoint {
    Checkpoint {
        epoch: y_u64(v, "epoch"),
        root: y_fixed::<32>(v, "root"),
    }
}

fn parse_attestation_data(v: &Value) -> AttestationData {
    AttestationData {
        slot: y_u64(v, "slot"),
        index: y_u64(v, "index"),
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        source: parse_checkpoint(y_get(v, "source")),
        target: parse_checkpoint(y_get(v, "target")),
    }
}

fn parse_attestation_phase0(v: &Value) -> AttestationPhase0 {
    AttestationPhase0 {
        aggregation_bits: y_hex(v, "aggregation_bits"),
        data: parse_attestation_data(y_get(v, "data")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

fn parse_attestation_electra(v: &Value) -> AttestationElectra {
    AttestationElectra {
        aggregation_bits: y_hex(v, "aggregation_bits"),
        data: parse_attestation_data(y_get(v, "data")),
        signature: y_fixed::<96>(v, "signature"),
        committee_bits: y_hex(v, "committee_bits"),
    }
}

fn parse_aggregate_and_proof_phase0(v: &Value) -> AggregateAndProofPhase0 {
    AggregateAndProofPhase0 {
        aggregator_index: y_u64(v, "aggregator_index"),
        aggregate: parse_attestation_phase0(y_get(v, "aggregate")),
        selection_proof: y_fixed::<96>(v, "selection_proof"),
    }
}

fn parse_aggregate_and_proof_electra(v: &Value) -> AggregateAndProofElectra {
    AggregateAndProofElectra {
        aggregator_index: y_u64(v, "aggregator_index"),
        aggregate: parse_attestation_electra(y_get(v, "aggregate")),
        selection_proof: y_fixed::<96>(v, "selection_proof"),
    }
}

fn parse_beacon_block_header(v: &Value) -> BeaconBlockHeader {
    BeaconBlockHeader {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposer_index"),
        parent_root: y_fixed::<32>(v, "parent_root"),
        state_root: y_fixed::<32>(v, "state_root"),
        body_root: y_fixed::<32>(v, "body_root"),
    }
}

fn parse_signed_beacon_block_header(v: &Value) -> SignedBeaconBlockHeader {
    SignedBeaconBlockHeader {
        message: parse_beacon_block_header(y_get(v, "message")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

fn parse_eth1_data(v: &Value) -> Eth1Data {
    Eth1Data {
        deposit_root: y_fixed::<32>(v, "deposit_root"),
        deposit_count: y_u64(v, "deposit_count"),
        block_hash: y_fixed::<32>(v, "block_hash"),
    }
}

fn parse_proposer_slashing(v: &Value) -> ProposerSlashing {
    ProposerSlashing {
        signed_header_1: parse_signed_beacon_block_header(y_get(v, "signed_header_1")),
        signed_header_2: parse_signed_beacon_block_header(y_get(v, "signed_header_2")),
    }
}

fn parse_indexed_attestation_phase0(v: &Value) -> IndexedAttestationPhase0 {
    let indices = y_seq(v, "attesting_indices")
        .iter()
        .map(|item| {
            item.as_u64()
                .or_else(|| item.as_str().and_then(|s| s.parse::<u64>().ok()))
                .expect("u64 attesting_index")
        })
        .collect();
    IndexedAttestationPhase0 {
        attesting_indices: indices,
        data: parse_attestation_data(y_get(v, "data")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

fn parse_attester_slashing_phase0(v: &Value) -> AttesterSlashingPhase0 {
    AttesterSlashingPhase0 {
        attestation_1: parse_indexed_attestation_phase0(y_get(v, "attestation_1")),
        attestation_2: parse_indexed_attestation_phase0(y_get(v, "attestation_2")),
    }
}

fn parse_deposit_data(v: &Value) -> DepositData {
    DepositData {
        pubkey: y_fixed::<48>(v, "pubkey"),
        withdrawal_credentials: y_fixed::<32>(v, "withdrawal_credentials"),
        amount: y_u64(v, "amount"),
        signature: y_fixed::<96>(v, "signature"),
    }
}

fn parse_deposit(v: &Value) -> Deposit {
    let seq = y_seq(v, "proof");
    assert_eq!(seq.len(), DEPOSIT_PROOF_LEN);
    let mut proof = [[0u8; 32]; DEPOSIT_PROOF_LEN];
    for (i, item) in seq.iter().enumerate() {
        proof[i] = decode_fixed_hex::<32>(item.as_str().expect("proof hex")).unwrap();
    }
    Deposit {
        proof,
        data: parse_deposit_data(y_get(v, "data")),
    }
}

fn parse_voluntary_exit(v: &Value) -> VoluntaryExit {
    VoluntaryExit {
        epoch: y_u64(v, "epoch"),
        validator_index: y_u64(v, "validator_index"),
    }
}

fn parse_signed_voluntary_exit(v: &Value) -> SignedVoluntaryExit {
    SignedVoluntaryExit {
        message: parse_voluntary_exit(y_get(v, "message")),
        signature: y_fixed::<96>(v, "signature"),
    }
}

fn parse_beacon_block_body_phase0(v: &Value) -> BeaconBlockBodyPhase0 {
    BeaconBlockBodyPhase0 {
        randao_reveal: y_fixed::<96>(v, "randao_reveal"),
        eth1_data: parse_eth1_data(y_get(v, "eth1_data")),
        graffiti: y_fixed::<32>(v, "graffiti"),
        proposer_slashings: y_seq(v, "proposer_slashings")
            .iter()
            .map(parse_proposer_slashing)
            .collect(),
        attester_slashings: y_seq(v, "attester_slashings")
            .iter()
            .map(parse_attester_slashing_phase0)
            .collect(),
        attestations: y_seq(v, "attestations")
            .iter()
            .map(parse_attestation_phase0)
            .collect(),
        deposits: y_seq(v, "deposits").iter().map(parse_deposit).collect(),
        voluntary_exits: y_seq(v, "voluntary_exits")
            .iter()
            .map(parse_signed_voluntary_exit)
            .collect(),
    }
}

fn parse_beacon_block_phase0(v: &Value) -> BeaconBlockPhase0 {
    BeaconBlockPhase0 {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposer_index"),
        parent_root: y_fixed::<32>(v, "parent_root"),
        state_root: y_fixed::<32>(v, "state_root"),
        body: parse_beacon_block_body_phase0(y_get(v, "body")),
    }
}

fn parse_sync_aggregate(v: &Value) -> SyncAggregate {
    SyncAggregate {
        sync_committee_bits: y_hex(v, "sync_committee_bits"),
        sync_committee_signature: y_fixed::<96>(v, "sync_committee_signature"),
    }
}

fn parse_beacon_block_body_altair(v: &Value) -> BeaconBlockBodyAltair {
    BeaconBlockBodyAltair {
        base: parse_beacon_block_body_phase0(v),
        sync_aggregate: parse_sync_aggregate(y_get(v, "sync_aggregate")),
    }
}

fn parse_beacon_block_altair(v: &Value) -> BeaconBlockAltair {
    BeaconBlockAltair {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposer_index"),
        parent_root: y_fixed::<32>(v, "parent_root"),
        state_root: y_fixed::<32>(v, "state_root"),
        body: parse_beacon_block_body_altair(y_get(v, "body")),
    }
}

fn parse_sync_committee_contribution(v: &Value) -> SyncCommitteeContribution {
    SyncCommitteeContribution {
        slot: y_u64(v, "slot"),
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        subcommittee_index: y_u64(v, "subcommittee_index"),
        aggregation_bits: y_hex(v, "aggregation_bits"),
        signature: y_fixed::<96>(v, "signature"),
    }
}

fn parse_contribution_and_proof(v: &Value) -> ContributionAndProof {
    ContributionAndProof {
        aggregator_index: y_u64(v, "aggregator_index"),
        contribution: parse_sync_committee_contribution(y_get(v, "contribution")),
        selection_proof: y_fixed::<96>(v, "selection_proof"),
    }
}

fn parse_execution_payload_bid_gloas(v: &Value) -> ExecutionPayloadBidGloas {
    ExecutionPayloadBidGloas {
        parent_block_hash: y_fixed::<32>(v, "parent_block_hash"),
        parent_block_root: y_fixed::<32>(v, "parent_block_root"),
        block_hash: y_fixed::<32>(v, "block_hash"),
        prev_randao: y_fixed::<32>(v, "prev_randao"),
        fee_recipient: y_fixed::<20>(v, "fee_recipient"),
        gas_limit: y_u64(v, "gas_limit"),
        builder_index: y_u64(v, "builder_index"),
        slot: y_u64(v, "slot"),
        value: y_u64(v, "value"),
        execution_payment: y_u64(v, "execution_payment"),
        blob_kzg_commitments: y_seq(v, "blob_kzg_commitments")
            .iter()
            .map(|c| decode_fixed_hex::<48>(c.as_str().expect("kzg hex")).unwrap())
            .collect(),
        execution_requests_root: y_fixed::<32>(v, "execution_requests_root"),
    }
}

fn parse_execution_payload_gloas(v: &Value) -> ExecutionPayloadGloas {
    ExecutionPayloadGloas {
        parent_hash: y_fixed::<32>(v, "parent_hash"),
        fee_recipient: y_fixed::<20>(v, "fee_recipient"),
        state_root: y_fixed::<32>(v, "state_root"),
        receipts_root: y_fixed::<32>(v, "receipts_root"),
        logs_bloom: y_fixed::<256>(v, "logs_bloom"),
        prev_randao: y_fixed::<32>(v, "prev_randao"),
        block_number: y_u64(v, "block_number"),
        gas_limit: y_u64(v, "gas_limit"),
        gas_used: y_u64(v, "gas_used"),
        timestamp: y_u64(v, "timestamp"),
        extra_data: y_hex(v, "extra_data"),
        base_fee_per_gas: y_u256_le(v, "base_fee_per_gas"),
        block_hash: y_fixed::<32>(v, "block_hash"),
        transactions: y_seq(v, "transactions")
            .iter()
            .map(|tx| decode_hex(tx.as_str().expect("tx hex")).unwrap())
            .collect(),
        withdrawals: y_seq(v, "withdrawals")
            .iter()
            .map(|w| Withdrawal {
                index: y_u64(w, "index"),
                validator_index: y_u64(w, "validator_index"),
                address: y_fixed::<20>(w, "address"),
                amount: y_u64(w, "amount"),
            })
            .collect(),
        blob_gas_used: y_u64(v, "blob_gas_used"),
        excess_blob_gas: y_u64(v, "excess_blob_gas"),
        block_access_list: y_hex(v, "block_access_list"),
        slot_number: y_u64(v, "slot_number"),
    }
}

fn parse_execution_requests_gloas(v: &Value) -> ExecutionRequestsGloas {
    ExecutionRequestsGloas {
        deposits: y_seq(v, "deposits")
            .iter()
            .map(|d| DepositRequest {
                pubkey: y_fixed::<48>(d, "pubkey"),
                withdrawal_credentials: y_fixed::<32>(d, "withdrawal_credentials"),
                amount: y_u64(d, "amount"),
                signature: y_fixed::<96>(d, "signature"),
                index: y_u64(d, "index"),
            })
            .collect(),
        withdrawals: y_seq(v, "withdrawals")
            .iter()
            .map(|w| WithdrawalRequest {
                source_address: y_fixed::<20>(w, "source_address"),
                validator_pubkey: y_fixed::<48>(w, "validator_pubkey"),
                amount: y_u64(w, "amount"),
            })
            .collect(),
        consolidations: y_seq(v, "consolidations")
            .iter()
            .map(|c| ConsolidationRequest {
                source_address: y_fixed::<20>(c, "source_address"),
                source_pubkey: y_fixed::<48>(c, "source_pubkey"),
                target_pubkey: y_fixed::<48>(c, "target_pubkey"),
            })
            .collect(),
        builder_deposits: y_seq(v, "builder_deposits")
            .iter()
            .map(|d| BuilderDepositRequest {
                pubkey: y_fixed::<48>(d, "pubkey"),
                withdrawal_credentials: y_fixed::<32>(d, "withdrawal_credentials"),
                amount: y_u64(d, "amount"),
                signature: y_fixed::<96>(d, "signature"),
            })
            .collect(),
        builder_exits: y_seq(v, "builder_exits")
            .iter()
            .map(|e| BuilderExitRequest {
                source_address: y_fixed::<20>(e, "source_address"),
                pubkey: y_fixed::<48>(e, "pubkey"),
            })
            .collect(),
    }
}

fn parse_execution_payload_envelope_gloas(v: &Value) -> ExecutionPayloadEnvelopeGloas {
    ExecutionPayloadEnvelopeGloas {
        payload: parse_execution_payload_gloas(y_get(v, "payload")),
        execution_requests: parse_execution_requests_gloas(y_get(v, "execution_requests")),
        builder_index: y_u64(v, "builder_index"),
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        parent_beacon_block_root: y_fixed::<32>(v, "parent_beacon_block_root"),
    }
}

fn parse_payload_attestation_data_gloas(v: &Value) -> PayloadAttestationDataGloas {
    PayloadAttestationDataGloas {
        beacon_block_root: y_fixed::<32>(v, "beacon_block_root"),
        slot: y_u64(v, "slot"),
        payload_present: y_bool(v, "payload_present"),
        blob_data_available: y_bool(v, "blob_data_available"),
    }
}

fn parse_proposer_preferences_gloas(v: &Value) -> ProposerPreferencesGloas {
    ProposerPreferencesGloas {
        dependent_root: y_fixed::<32>(v, "dependent_root"),
        proposal_slot: y_u64(v, "proposal_slot"),
        validator_index: y_u64(v, "validator_index"),
        fee_recipient: y_fixed::<20>(v, "fee_recipient"),
        target_gas_limit: y_u64(v, "target_gas_limit"),
    }
}

fn collect_case_dirs(container_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(suites) = fs::read_dir(container_dir) else {
        return out;
    };
    for suite_entry in suites.flatten() {
        let suite_path = suite_entry.path();
        if !suite_path.is_dir() {
            continue;
        }
        let Ok(cases) = fs::read_dir(&suite_path) else {
            continue;
        };
        for case_entry in cases.flatten() {
            let case_path = case_entry.path();
            if case_path.join("roots.yaml").is_file() && case_path.join("value.yaml").is_file() {
                out.push(case_path);
            }
        }
    }
    out.sort();
    out
}

fn compute_ssz_case(fork: &str, container: &str, val: &Value) -> Option<Result<Root, String>> {
    let map_err = |r: Result<Root, tz_signer_core::SszError>| r.map_err(|e| format!("{e}"));
    match (fork, container) {
        (_, "Checkpoint") => Some(map_err(hash_tree_root_checkpoint(&parse_checkpoint(val)))),
        (_, "AttestationData") => Some(map_err(hash_tree_root_attestation_data(
            &parse_attestation_data(val),
        ))),
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "Attestation") => Some(map_err(
            hash_tree_root_attestation_phase0(&parse_attestation_phase0(val)),
        )),
        ("electra" | "fulu", "Attestation") => Some(map_err(hash_tree_root_attestation_electra(
            &parse_attestation_electra(val),
            NetworkPreset::Mainnet,
        ))),
        ("gloas", "Attestation") => Some(map_err(hash_tree_root_attestation_gloas(
            &parse_attestation_electra(val),
            NetworkPreset::Mainnet,
        ))),
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "AggregateAndProof") => {
            Some(map_err(hash_tree_root_aggregate_and_proof_phase0(
                &parse_aggregate_and_proof_phase0(val),
            )))
        }
        ("electra" | "fulu", "AggregateAndProof") => {
            Some(map_err(hash_tree_root_aggregate_and_proof_electra(
                &parse_aggregate_and_proof_electra(val),
                NetworkPreset::Mainnet,
            )))
        }
        ("gloas", "AggregateAndProof") => Some(map_err(hash_tree_root_aggregate_and_proof_gloas(
            &parse_aggregate_and_proof_electra(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "BeaconBlockHeader") => Some(map_err(hash_tree_root_beacon_block_header(
            &parse_beacon_block_header(val),
        ))),
        (_, "SignedBeaconBlockHeader") => Some(map_err(hash_tree_root_signed_beacon_block_header(
            &parse_signed_beacon_block_header(val),
        ))),
        (_, "Eth1Data") => Some(map_err(hash_tree_root_eth1_data(&parse_eth1_data(val)))),
        (_, "ProposerSlashing") => Some(map_err(hash_tree_root_proposer_slashing(
            &parse_proposer_slashing(val),
        ))),
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "IndexedAttestation") => {
            Some(map_err(hash_tree_root_indexed_attestation_phase0(
                &parse_indexed_attestation_phase0(val),
            )))
        }
        ("phase0" | "altair" | "bellatrix" | "capella" | "deneb", "AttesterSlashing") => {
            Some(map_err(hash_tree_root_attester_slashing_phase0(
                &parse_attester_slashing_phase0(val),
            )))
        }
        (_, "DepositMessage") => {
            let dep = DepositSigningData {
                pubkey: y_fixed::<48>(val, "pubkey"),
                withdrawal_credentials: y_fixed::<32>(val, "withdrawal_credentials"),
                amount: y_u64(val, "amount"),
                genesis_fork_version: [0; 4],
            };
            Some(map_err(hash_tree_root_deposit_message(&dep)))
        }
        (_, "DepositData") => Some(map_err(hash_tree_root_deposit_data(&parse_deposit_data(
            val,
        )))),
        (_, "Deposit") => Some(map_err(hash_tree_root_deposit(&parse_deposit(val)))),
        (_, "VoluntaryExit") => Some(map_err(hash_tree_root_voluntary_exit(
            &parse_voluntary_exit(val),
        ))),
        (_, "SignedVoluntaryExit") => Some(map_err(hash_tree_root_signed_voluntary_exit(
            &parse_signed_voluntary_exit(val),
        ))),
        ("phase0", "BeaconBlockBody") => Some(map_err(hash_tree_root_beacon_block_body_phase0(
            &parse_beacon_block_body_phase0(val),
        ))),
        ("phase0", "BeaconBlock") => Some(map_err(hash_tree_root_beacon_block_phase0(
            &parse_beacon_block_phase0(val),
        ))),
        ("altair", "BeaconBlockBody") => Some(map_err(hash_tree_root_beacon_block_body_altair(
            &parse_beacon_block_body_altair(val),
            NetworkPreset::Mainnet,
        ))),
        ("altair", "BeaconBlock") => Some(map_err(hash_tree_root_beacon_block_altair(
            &parse_beacon_block_altair(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "SyncAggregate") => Some(map_err(hash_tree_root_sync_aggregate(
            &parse_sync_aggregate(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "SyncAggregatorSelectionData") => {
            let d = SyncAggregatorSelectionData {
                slot: y_u64(val, "slot"),
                subcommittee_index: y_u64(val, "subcommittee_index"),
            };
            Some(map_err(hash_tree_root_sync_aggregator_selection_data(&d)))
        }
        (_, "SyncCommitteeContribution") => {
            Some(map_err(hash_tree_root_sync_committee_contribution(
                &parse_sync_committee_contribution(val),
                NetworkPreset::Mainnet,
            )))
        }
        (_, "ContributionAndProof") => Some(map_err(hash_tree_root_contribution_and_proof(
            &parse_contribution_and_proof(val),
            NetworkPreset::Mainnet,
        ))),
        (_, "ForkData") => {
            let fv = y_fixed::<4>(val, "current_version");
            let gvr = y_fixed::<32>(val, "genesis_validators_root");
            Some(Ok(compute_fork_data_root(fv, gvr)))
        }
        (_, "SigningData") => {
            let obj = y_fixed::<32>(val, "object_root");
            let dom = y_fixed::<32>(val, "domain");
            Some(Ok(compute_signing_root(obj, dom)))
        }
        ("gloas", "ExecutionPayloadBid") => Some(map_err(
            hash_tree_root_execution_payload_bid_gloas(&parse_execution_payload_bid_gloas(val)),
        )),
        ("gloas", "ExecutionPayload") => Some(map_err(hash_tree_root_execution_payload_gloas(
            &parse_execution_payload_gloas(val),
        ))),
        ("gloas", "ExecutionRequests") => Some(map_err(hash_tree_root_execution_requests_gloas(
            &parse_execution_requests_gloas(val),
        ))),
        ("gloas", "ExecutionPayloadEnvelope") => {
            Some(map_err(hash_tree_root_execution_payload_envelope_gloas(
                &parse_execution_payload_envelope_gloas(val),
            )))
        }
        ("gloas", "PayloadAttestationData") => {
            Some(map_err(hash_tree_root_payload_attestation_data_gloas(
                &parse_payload_attestation_data_gloas(val),
            )))
        }
        ("gloas", "ProposerPreferences") => Some(map_err(
            hash_tree_root_proposer_preferences_gloas(&parse_proposer_preferences_gloas(val)),
        )),
        _ => None,
    }
}

#[test]
fn consensus_spec_tests_ssz_static_all_forks_phase0_through_gloas() {
    let base = require_test_vector("consensus-spec-tests/v1.7.0-beta.6/mainnet");
    let forks = [
        "phase0",
        "altair",
        "bellatrix",
        "capella",
        "deneb",
        "electra",
        "fulu",
        "gloas",
    ];

    let mut total_verified = 0usize;
    let mut per_fork_counts = Vec::new();
    let mut failures = Vec::new();

    for fork in forks {
        let ssz_dir = base.join(fork).join("ssz_static");
        assert!(
            ssz_dir.is_dir(),
            "missing official ssz_static directory for fork {fork}: {}",
            ssz_dir.display()
        );
        let mut containers: Vec<String> = fs::read_dir(&ssz_dir)
            .unwrap()
            .filter_map(|e| {
                let p = e.ok()?.path();
                p.is_dir()
                    .then(|| p.file_name().unwrap().to_string_lossy().to_string())
            })
            .collect();
        containers.sort();

        let mut fork_verified = 0usize;
        for ctype in containers {
            let cases = collect_case_dirs(&ssz_dir.join(&ctype));
            for case_dir in cases {
                let val: Value =
                    serde_yaml::from_str(&fs::read_to_string(case_dir.join("value.yaml")).unwrap())
                        .unwrap();
                let Some(computed_res) = compute_ssz_case(fork, &ctype, &val) else {
                    continue;
                };
                let roots_val: Value =
                    serde_yaml::from_str(&fs::read_to_string(case_dir.join("roots.yaml")).unwrap())
                        .unwrap();
                let expected = y_fixed::<32>(&roots_val, "root");
                let rel_label = format!(
                    "{fork}/{ctype}/{}/{}",
                    case_dir
                        .parent()
                        .unwrap()
                        .file_name()
                        .unwrap()
                        .to_string_lossy(),
                    case_dir.file_name().unwrap().to_string_lossy()
                );

                match computed_res {
                    Ok(actual) => {
                        if actual != expected {
                            failures.push(format!(
                                "{rel_label}: hash_tree_root mismatch!\n  actual:   0x{}\n  expected: 0x{}",
                                hex::encode(actual),
                                hex::encode(expected)
                            ));
                        } else {
                            fork_verified += 1;
                            total_verified += 1;
                        }
                    }
                    Err(e) => {
                        failures.push(format!("{rel_label}: returned Err({e})"));
                    }
                }
            }
        }
        assert!(fork_verified > 0, "fork {fork} verified 0 SSZ cases!");
        per_fork_counts.push(format!("{fork}={fork_verified}"));
    }

    eprintln!(
        "consensus-spec-tests v1.7.0-beta.6 mainnet ssz_static: {total_verified} cases PASS ({})",
        per_fork_counts.join(", ")
    );
    assert!(
        failures.is_empty(),
        "SSZ static failures ({} failed):\n{}",
        failures.len(),
        failures.join("\n")
    );
    // Sanity floor: we have >800 official signing-container cases across the 8 forks.
    assert!(
        total_verified >= 800,
        "Expected >= 800 official SSZ static cases verified, got {total_verified}"
    );
}

// ============================================================================
// Part 2C: Official remote-signing-api v1.4.0 `sign.yaml` Examples (All 18 Types)
// ============================================================================

fn parse_fork_info_from_sign_yaml(v: &Value) -> ForkInfo {
    let fi = y_get(v, "fork_info");
    let fk = y_get(fi, "fork");
    // Note: official sign.yaml deprecated BLOCK & AGGREGATION_SLOT examples use camelCase
    // `previousVersion`/`currentVersion`, while modern examples use snake_case.
    let prev = fk
        .get("previous_version")
        .or_else(|| fk.get("previousVersion"))
        .and_then(Value::as_str)
        .expect("previous_version");
    let curr = fk
        .get("current_version")
        .or_else(|| fk.get("currentVersion"))
        .and_then(Value::as_str)
        .expect("current_version");
    ForkInfo {
        fork: Fork {
            previous_version: decode_fixed_hex::<4>(prev).unwrap(),
            current_version: decode_fixed_hex::<4>(curr).unwrap(),
            epoch: y_u64(fk, "epoch"),
        },
        genesis_validators_root: y_fixed::<32>(fi, "genesis_validators_root"),
    }
}

fn parse_fork_name(s: &str) -> ForkName {
    match s {
        "PHASE0" => ForkName::Phase0,
        "ALTAIR" => ForkName::Altair,
        "BELLATRIX" => ForkName::Bellatrix,
        "CAPELLA" => ForkName::Capella,
        "DENEB" => ForkName::Deneb,
        "ELECTRA" => ForkName::Electra,
        "FULU" => ForkName::Fulu,
        "GLOAS" => ForkName::Gloas,
        other => panic!("unknown fork version '{other}'"),
    }
}

fn parse_deprecated_phase0_block(v: &Value) -> BeaconBlockPhase0 {
    // `BLOCK (DEPRECATED)` in official sign.yaml uses camelCase field names.
    let body = y_get(v, "body");
    let eth1 = y_get(body, "eth1Data");
    BeaconBlockPhase0 {
        slot: y_u64(v, "slot"),
        proposer_index: y_u64(v, "proposerIndex"),
        parent_root: y_fixed::<32>(v, "parentRoot"),
        state_root: y_fixed::<32>(v, "stateRoot"),
        body: BeaconBlockBodyPhase0 {
            randao_reveal: y_fixed::<96>(body, "randaoReveal"),
            eth1_data: Eth1Data {
                deposit_root: y_fixed::<32>(eth1, "depositRoot"),
                deposit_count: y_u64(eth1, "depositCount"),
                block_hash: y_fixed::<32>(eth1, "blockHash"),
            },
            graffiti: y_fixed::<32>(body, "graffiti"),
            proposer_slashings: Vec::new(),
            attester_slashings: Vec::new(),
            attestations: Vec::new(),
            deposits: Vec::new(),
            voluntary_exits: Vec::new(),
        },
    }
}

#[test]
fn remote_signing_api_v1_4_0_all_18_types_and_sign_yaml_examples() {
    let sign_yaml_path = require_test_vector("remote-signing-api-v1.4.0/signing/paths/sign.yaml");
    let doc: Value = serde_yaml::from_str(&fs::read_to_string(&sign_yaml_path).unwrap()).unwrap();
    let examples = doc["post"]["requestBody"]["content"]["application/json"]["examples"]
        .as_mapping()
        .expect("examples mapping in sign.yaml");

    // Official sign.yaml examples use genesis_fork_version = 0x00000001 across all examples.
    let ctx_mainnet = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
        capella_fork_version: None,
    };
    // Upstream sign.yaml `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF` uses 1-byte `0x24`
    // aggregation_bits (Minimal preset = 8 bits/subcommittee).
    let ctx_minimal = SigningContext {
        preset: NetworkPreset::Minimal,
        genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
        capella_fork_version: None,
    };

    let mut seen_types = std::collections::BTreeSet::new();
    let mut exact_root_matches = 0usize;
    let mut total_examples = 0usize;

    for (k, entry) in examples {
        let ex_name = k.as_str().expect("example name");
        let val = &entry["value"];
        let req_type = y_str(val, "type");
        seen_types.insert(req_type.to_string());
        total_examples += 1;

        let expected_sr = val
            .get("signingRoot")
            .and_then(Value::as_str)
            .map(|s| decode_fixed_hex::<32>(s).unwrap());

        let payload = match req_type {
            "AGGREGATION_SLOT" => SigningPayload::AggregationSlot {
                fork_info: parse_fork_info_from_sign_yaml(val),
                slot: y_u64(y_get(val, "aggregation_slot"), "slot"),
            },
            "AGGREGATE_AND_PROOF" => SigningPayload::AggregateAndProof {
                fork_info: parse_fork_info_from_sign_yaml(val),
                aggregate_and_proof: Box::new(parse_aggregate_and_proof_phase0(y_get(
                    val,
                    "aggregate_and_proof",
                ))),
            },
            "AGGREGATE_AND_PROOF_V2" => {
                let aap = y_get(val, "aggregate_and_proof");
                let ver = parse_fork_name(y_str(aap, "version"));
                let data = y_get(aap, "data");
                let inner = match ver {
                    ForkName::Phase0
                    | ForkName::Altair
                    | ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb => {
                        AggregateAndProofV2Data::Phase0(parse_aggregate_and_proof_phase0(data))
                    }
                    ForkName::Electra | ForkName::Fulu | ForkName::Gloas => {
                        AggregateAndProofV2Data::Electra(parse_aggregate_and_proof_electra(data))
                    }
                };
                SigningPayload::AggregateAndProofV2 {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: ver,
                    aggregate_and_proof: Box::new(inner),
                }
            }
            "ATTESTATION" => SigningPayload::Attestation {
                fork_info: parse_fork_info_from_sign_yaml(val),
                attestation: parse_attestation_data(y_get(val, "attestation")),
            },
            "BLOCK" => SigningPayload::Block {
                fork_info: parse_fork_info_from_sign_yaml(val),
                block: Box::new(parse_deprecated_phase0_block(y_get(val, "block"))),
            },
            "BLOCK_V2" => {
                let bb = y_get(val, "beacon_block");
                let ver = parse_fork_name(y_str(bb, "version"));
                let inner = match ver {
                    ForkName::Phase0 => {
                        BlockV2Data::Phase0(Box::new(parse_beacon_block_phase0(y_get(bb, "block"))))
                    }
                    ForkName::Altair => {
                        BlockV2Data::Altair(Box::new(parse_beacon_block_altair(y_get(bb, "block"))))
                    }
                    _ => BlockV2Data::Header(parse_beacon_block_header(y_get(bb, "block_header"))),
                };
                SigningPayload::BlockV2 {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: ver,
                    block: inner,
                }
            }
            "DEPOSIT" => {
                let d = y_get(val, "deposit");
                SigningPayload::Deposit {
                    deposit: DepositSigningData {
                        pubkey: y_fixed::<48>(d, "pubkey"),
                        withdrawal_credentials: y_fixed::<32>(d, "withdrawal_credentials"),
                        amount: y_u64(d, "amount"),
                        genesis_fork_version: y_fixed::<4>(d, "genesis_fork_version"),
                    },
                }
            }
            "RANDAO_REVEAL" => SigningPayload::RandaoReveal {
                fork_info: parse_fork_info_from_sign_yaml(val),
                epoch: y_u64(y_get(val, "randao_reveal"), "epoch"),
            },
            "VOLUNTARY_EXIT" => SigningPayload::VoluntaryExit {
                fork_info: parse_fork_info_from_sign_yaml(val),
                voluntary_exit: parse_voluntary_exit(y_get(val, "voluntary_exit")),
            },
            "SYNC_COMMITTEE_MESSAGE" => {
                let m = y_get(val, "sync_committee_message");
                SigningPayload::SyncCommitteeMessage {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    sync_committee_message: SyncCommitteeMessageData {
                        beacon_block_root: y_fixed::<32>(m, "beacon_block_root"),
                        slot: y_u64(m, "slot"),
                    },
                }
            }
            "SYNC_COMMITTEE_SELECTION_PROOF" => {
                let s = y_get(val, "sync_aggregator_selection_data");
                SigningPayload::SyncCommitteeSelectionProof {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    sync_aggregator_selection_data: SyncAggregatorSelectionData {
                        slot: y_u64(s, "slot"),
                        subcommittee_index: y_u64(s, "subcommittee_index"),
                    },
                }
            }
            "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => {
                SigningPayload::SyncCommitteeContributionAndProof {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    contribution_and_proof: Box::new(parse_contribution_and_proof(y_get(
                        val,
                        "contribution_and_proof",
                    ))),
                }
            }
            "VALIDATOR_REGISTRATION" => {
                let vr = y_get(val, "validator_registration");
                SigningPayload::ValidatorRegistration {
                    validator_registration: ValidatorRegistration {
                        fee_recipient: y_fixed::<20>(vr, "fee_recipient"),
                        gas_limit: y_u64(vr, "gas_limit"),
                        timestamp: y_u64(vr, "timestamp"),
                        pubkey: y_fixed::<48>(vr, "pubkey"),
                    },
                }
            }
            "EXECUTION_PAYLOAD_BID" => {
                let b = y_get(val, "execution_payload_bid");
                SigningPayload::ExecutionPayloadBid {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(b, "version")),
                    data: Box::new(parse_execution_payload_bid_gloas(y_get(b, "data"))),
                }
            }
            "EXECUTION_PAYLOAD_ENVELOPE" => {
                let e = y_get(val, "execution_payload_envelope");
                let mut data = y_get(e, "data").clone();
                // Upstream ethereum/remote-signing-api v1.4.0 sign.yaml line 935 has a doc typo:
                // 262 zero bytes instead of 256 zero bytes in the `logs_bloom` example string.
                if let Some(pl) = data.get_mut("payload").and_then(Value::as_mapping_mut) {
                    if let Some(lb) = pl.get_mut(Value::String("logs_bloom".into())) {
                        if let Some(s) = lb.as_str() {
                            if let Ok(raw) = decode_hex(s) {
                                if raw.len() == 262 && raw.iter().all(|&b| b == 0) {
                                    *lb = Value::String(format!("0x{}", "00".repeat(256)));
                                }
                            }
                        }
                    }
                }
                SigningPayload::ExecutionPayloadEnvelope {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(e, "version")),
                    data: Box::new(parse_execution_payload_envelope_gloas(&data)),
                }
            }
            "PAYLOAD_ATTESTATION_MESSAGE" => {
                let p = y_get(val, "payload_attestation_message");
                SigningPayload::PayloadAttestationMessage {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(p, "version")),
                    data: parse_payload_attestation_data_gloas(y_get(p, "data")),
                }
            }
            "PROPOSER_PREFERENCES" => {
                let p = y_get(val, "proposer_preferences");
                SigningPayload::ProposerPreferences {
                    fork_info: parse_fork_info_from_sign_yaml(val),
                    version: parse_fork_name(y_str(p, "version")),
                    data: parse_proposer_preferences_gloas(y_get(p, "data")),
                }
            }
            "BUILDER_REQUEST_AUTH" => {
                let a = y_get(val, "builder_request_auth");
                let d = y_get(a, "data");
                SigningPayload::BuilderRequestAuth {
                    version: parse_fork_name(y_str(a, "version")),
                    data: BuilderRequestAuthGloas {
                        data: y_hex(d, "data"),
                        slot: y_u64(d, "slot"),
                    },
                }
            }
            other => panic!("unexpected signing type in sign.yaml: {other}"),
        };

        // 1. Verify full binary wire round-trip (encode -> decode == original).
        let framed = payload.to_framed_bytes();
        let decoded = SigningPayload::from_framed_bytes(&framed)
            .unwrap_or_else(|e| panic!("wire roundtrip failed for {ex_name}: {e}"));
        assert_eq!(decoded, payload, "wire roundtrip mismatch for {ex_name}");

        // 2. Compute signing root inside tz-signer-core (enforcing RT4-05 strict preset match).
        // Upstream sign.yaml `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF` (1B agg_bits) and
        // `BLOCK_V2 (ALTAIR)` (4B sync_committee_bits) were generated with the Minimal preset.
        let active_ctx = if req_type == "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF"
            || ex_name == "BLOCK_V2 (ALTAIR)"
        {
            &ctx_minimal
        } else {
            &ctx_mainnet
        };
        let computed = compute_payload_signing_root(&decoded, active_ctx)
            .unwrap_or_else(|e| panic!("compute_payload_signing_root failed for {ex_name}: {e}"));

        if let Some(exp) = expected_sr {
            // Upstream ethereum/remote-signing-api v1.4.0 sign.yaml had a stale example hash
            // (`0x24753580...`) for Electra/Fulu AGGREGATE_AND_PROOF_V2 that was corrected in
            // upstream PR #35 to `0x1180bcb41bda522b3420274c6e4931c37ecf4eef99a57e4d04fc81e82b2ced40`.
            // Assert exact byte-for-byte match against the corrected Electra/Fulu mainnet signing root
            // (already independently verified against official consensus-spec-tests v1.7.0-beta.6).
            let target_exp = if ex_name == "AGGREGATE_AND_PROOF_V2 (ELECTRA)"
                || ex_name == "AGGREGATE_AND_PROOF_V2 (FULU)"
            {
                decode_fixed_hex::<32>(
                    "0x1180bcb41bda522b3420274c6e4931c37ecf4eef99a57e4d04fc81e82b2ced40",
                )
                .unwrap()
            } else {
                exp
            };
            assert_eq!(
                computed,
                target_exp,
                "sign.yaml example '{ex_name}' signingRoot mismatch!\n  computed: 0x{}\n  expected: 0x{}",
                hex::encode(computed),
                hex::encode(target_exp)
            );
            exact_root_matches += 1;
        } else {
            assert_ne!(
                computed, [0u8; 32],
                "computed zero signing root for {ex_name}"
            );
        }
    }

    assert_eq!(
        seen_types.len(),
        18,
        "Expected all 18 remote-signing-api v1.4.0 types, saw {}",
        seen_types.len()
    );
    eprintln!(
        "remote-signing-api v1.4.0 sign.yaml: {}/18 types covered, {total_examples} examples wire-roundtripped, {exact_root_matches} exact signingRoot matches PASS",
        seen_types.len()
    );
}

#[test]
fn compute_payload_signing_root_gloas_domains_and_fork_transitions() {
    use tz_signer_core::ssz_root::{
        compute_domain, hash_tree_root_builder_request_auth_gloas, DOMAIN_BEACON_BUILDER,
        DOMAIN_BUILDER_REQUEST_AUTH, DOMAIN_PROPOSER_PREFERENCES, DOMAIN_PTC_ATTESTER, ZERO_ROOT,
    };

    let gloas_ssz =
        require_test_vector("consensus-spec-tests/v1.7.0-beta.6/mainnet/gloas/ssz_static");

    let gvr = [0x42u8; 32];
    let prev_ver: Version = [0x06, 0x00, 0x00, 0x00];
    let curr_ver: Version = [0x07, 0x00, 0x00, 0x00];
    let genesis_fv: Version = [0x00, 0x00, 0x00, 0x00];
    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: genesis_fv,
        capella_fork_version: None,
    };

    // Check fork transition boundary: epoch < fork.epoch uses previous_version, epoch >= uses current_version.
    let check_transition = |slot: u64, fork_epoch: u64| -> Version {
        if (slot / 32) < fork_epoch {
            prev_ver
        } else {
            curr_ver
        }
    };

    // 1. ExecutionPayloadBid -> DOMAIN_BEACON_BUILDER (0x0B000000), epoch = bid.slot / 32
    let bid_dir = gloas_ssz
        .join("ExecutionPayloadBid")
        .join("ssz_random")
        .join("case_0");
    let bid_val: Value =
        serde_yaml::from_str(&fs::read_to_string(bid_dir.join("value.yaml")).unwrap()).unwrap();
    let bid_obj_root = y_fixed::<32>(
        &serde_yaml::from_str(&fs::read_to_string(bid_dir.join("roots.yaml")).unwrap()).unwrap(),
        "root",
    );
    let bid = parse_execution_payload_bid_gloas(&bid_val);
    let bid_epoch = bid.slot / 32;
    for fork_epoch in [bid_epoch, bid_epoch.saturating_add(1)] {
        let fi = ForkInfo {
            fork: Fork {
                previous_version: prev_ver,
                current_version: curr_ver,
                epoch: fork_epoch,
            },
            genesis_validators_root: gvr,
        };
        let actual = compute_payload_signing_root(
            &SigningPayload::ExecutionPayloadBid {
                fork_info: fi,
                version: ForkName::Gloas,
                data: Box::new(bid.clone()),
            },
            &ctx,
        )
        .unwrap();
        let expected = compute_signing_root(
            bid_obj_root,
            compute_domain(
                DOMAIN_BEACON_BUILDER,
                check_transition(bid.slot, fork_epoch),
                gvr,
            ),
        );
        assert_eq!(
            actual, expected,
            "ExecutionPayloadBid signing root mismatch"
        );
    }

    // 2. ExecutionPayloadEnvelope -> DOMAIN_BEACON_BUILDER (0x0B000000), epoch = payload.slot_number / 32
    let env_dir = gloas_ssz
        .join("ExecutionPayloadEnvelope")
        .join("ssz_random")
        .join("case_0");
    let env_val: Value =
        serde_yaml::from_str(&fs::read_to_string(env_dir.join("value.yaml")).unwrap()).unwrap();
    let env_obj_root = y_fixed::<32>(
        &serde_yaml::from_str(&fs::read_to_string(env_dir.join("roots.yaml")).unwrap()).unwrap(),
        "root",
    );
    let env = parse_execution_payload_envelope_gloas(&env_val);
    let env_epoch = env.payload.slot_number / 32;
    let fi_env = ForkInfo {
        fork: Fork {
            previous_version: prev_ver,
            current_version: curr_ver,
            epoch: env_epoch,
        },
        genesis_validators_root: gvr,
    };
    let actual_env = compute_payload_signing_root(
        &SigningPayload::ExecutionPayloadEnvelope {
            fork_info: fi_env,
            version: ForkName::Gloas,
            data: Box::new(env.clone()),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        actual_env,
        compute_signing_root(
            env_obj_root,
            compute_domain(DOMAIN_BEACON_BUILDER, curr_ver, gvr),
        )
    );

    // 3. PayloadAttestationData -> DOMAIN_PTC_ATTESTER (0x0C000000), epoch = data.slot / 32
    let ptc_dir = gloas_ssz
        .join("PayloadAttestationData")
        .join("ssz_random")
        .join("case_0");
    let ptc_val: Value =
        serde_yaml::from_str(&fs::read_to_string(ptc_dir.join("value.yaml")).unwrap()).unwrap();
    let ptc_obj_root = y_fixed::<32>(
        &serde_yaml::from_str(&fs::read_to_string(ptc_dir.join("roots.yaml")).unwrap()).unwrap(),
        "root",
    );
    let ptc = parse_payload_attestation_data_gloas(&ptc_val);
    let fi_ptc = ForkInfo {
        fork: Fork {
            previous_version: prev_ver,
            current_version: curr_ver,
            epoch: (ptc.slot / 32).saturating_add(1),
        },
        genesis_validators_root: gvr,
    };
    let actual_ptc = compute_payload_signing_root(
        &SigningPayload::PayloadAttestationMessage {
            fork_info: fi_ptc,
            version: ForkName::Gloas,
            data: ptc,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        actual_ptc,
        compute_signing_root(
            ptc_obj_root,
            compute_domain(DOMAIN_PTC_ATTESTER, prev_ver, gvr),
        )
    );

    // 4. ProposerPreferences -> DOMAIN_PROPOSER_PREFERENCES (0x0D000000), epoch = proposal_slot / 32
    let pp_dir = gloas_ssz
        .join("ProposerPreferences")
        .join("ssz_random")
        .join("case_0");
    let pp_val: Value =
        serde_yaml::from_str(&fs::read_to_string(pp_dir.join("value.yaml")).unwrap()).unwrap();
    let pp_obj_root = y_fixed::<32>(
        &serde_yaml::from_str(&fs::read_to_string(pp_dir.join("roots.yaml")).unwrap()).unwrap(),
        "root",
    );
    let pp = parse_proposer_preferences_gloas(&pp_val);
    let fi_pp = ForkInfo {
        fork: Fork {
            previous_version: prev_ver,
            current_version: curr_ver,
            epoch: pp.proposal_slot / 32,
        },
        genesis_validators_root: gvr,
    };
    let actual_pp = compute_payload_signing_root(
        &SigningPayload::ProposerPreferences {
            fork_info: fi_pp,
            version: ForkName::Gloas,
            data: pp,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        actual_pp,
        compute_signing_root(
            pp_obj_root,
            compute_domain(DOMAIN_PROPOSER_PREFERENCES, curr_ver, gvr),
        )
    );

    // 5. BuilderRequestAuth -> DOMAIN_BUILDER_REQUEST_AUTH (0x0B000001), genesis_fork_version, ZERO_ROOT;
    //    also rejects empty `data`!
    let auth = BuilderRequestAuthGloas {
        data: b"builder.example.org".to_vec(),
        slot: 32,
    };
    let auth_obj_root = hash_tree_root_builder_request_auth_gloas(&auth).unwrap();
    let actual_auth = compute_payload_signing_root(
        &SigningPayload::BuilderRequestAuth {
            version: ForkName::Gloas,
            data: auth,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(
        actual_auth,
        compute_signing_root(
            auth_obj_root,
            compute_domain(DOMAIN_BUILDER_REQUEST_AUTH, genesis_fv, ZERO_ROOT),
        )
    );
    assert!(compute_payload_signing_root(
        &SigningPayload::BuilderRequestAuth {
            version: ForkName::Gloas,
            data: BuilderRequestAuthGloas {
                data: vec![],
                slot: 32,
            },
        },
        &ctx,
    )
    .is_err());

    eprintln!("Gloas domain & fork-transition signing root checks: 5/5 PASS");
}
