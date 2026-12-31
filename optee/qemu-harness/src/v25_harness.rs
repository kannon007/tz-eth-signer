use std::fs;
use std::time::Instant;

use ed25519_dalek::{Signer as _, SigningKey};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v6, compute_init_id_v5_for_request,
};
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    CeremonyStatusV25, Erc8517Role, FinalizeBatchRequestV25, FinalizeTreeResponseV25,
    GenerateValidatorRequestV25, V5Mode,
};
use tz_signer_wire::*;

use crate::tee::{TeeClient, CHAIN_ID, FORK_VER, GVR};
use crate::GENESIS_TIME;

pub const ALL_V25_CMDS: [u32; 15] = [
    CMD_INIT_V25,
    CMD_ADMIN_V25,
    CMD_GET_PUBKEYS_V25,
    CMD_FINALIZE_TREE_V25,
    CMD_SIGN_BATCH_V25,
    CMD_GENERATE_VALIDATOR_V25,
    CMD_STATUS_V25,
    CMD_FINALIZE_BATCH_V25,
    CMD_SIGN_V25,
    CMD_EIP8559_EXPORT_V25,
    CMD_EIP8559_IMPORT_V25,
    CMD_EXPORT_LEVEL10_ROOTS_V25,
    CMD_GET_FROZEN_BUNDLE_V25,
    CMD_REVEAL_VRF_V25,
    CMD_EXPORT_VRF_LEVEL10_ROOTS_V25,
];

pub fn hex_prefixed(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn default_v25_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: false,
        fee_recipient_allowlist: vec![[0xaa; 20]],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: true,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: Some(GENESIS_TIME),
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

pub fn extract_slot_id(tail: &[String]) -> (Vec<&str>, Option<u16>) {
    let mut positional = Vec::new();
    let mut slot_id = None;
    let mut i = 0usize;
    while i < tail.len() {
        let arg = tail[i].as_str();
        if arg == "--slot-id" {
            let val = tail
                .get(i + 1)
                .unwrap_or_else(|| panic!("--slot-id requires a u16 argument"));
            slot_id = Some(val.parse::<u16>().expect("invalid --slot-id u16"));
            i += 2;
        } else if let Some(rest) = arg.strip_prefix("--slot-id=") {
            slot_id = Some(rest.parse::<u16>().expect("invalid --slot-id u16"));
            i += 1;
        } else {
            positional.push(arg);
            i += 1;
        }
    }
    (positional, slot_id)
}

fn active_ceremony(tee: &mut TeeClient) -> Result<CeremonyStatusV25, TaError> {
    let st = tee.status_v25()?;
    st.active_ceremony.ok_or(TaError::NotInitialized)
}

fn ensure_production_ceremony(tee: &mut TeeClient, slot: ValidatorSlotId) {
    if active_ceremony(tee).is_ok() {
        return;
    }
    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let admin_policy = AdminPolicyV25 {
        threshold: 1,
        signers: vec![AdminKeyV25 {
            ed25519_pk: sk.verifying_key().to_bytes(),
            xmss: None,
        }],
    };
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        slots_per_epoch: 32,
        mode: V5Mode::Orbit,
        epoch_lease: EpochLease {
            min_epoch: 0,
            max_epoch: 500,
        },
        admin_policy,
        policy: default_v25_policy(),
        stage: InitStageV25::FullBootstrap,
        expected_init_id: None,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).expect("init_id");
    req.admin_signatures.push(AdminSignatureV25 {
        signer_index: 0,
        ed25519_sig: sk.sign(&init_id).to_bytes(),
        xmss_sig: None,
    });
    match tee.init_v25(&req) {
        Ok(_) | Err(TaError::AlreadyInitialized) => {}
        Err(e) => panic!("CMD_INIT_V25 before ceremony failed: {e:?}"),
    }
    let st = tee.status_v25().expect("status_v25");
    let dev_pk = st.device_attest_pk.expect("device_attest_pk");
    let st_init_id = st.init_id.expect("init_id");
    let nonce = st.v25_admin_nonce + 1;
    let action = AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
        slot_id: slot.0 as u8,
        log_lifetime: 32,
        mode: V5Mode::Orbit,
        role: Erc8517Role::Validator,
        erc8517_account: None,
    });
    let raw_action = postcard::to_allocvec(&action).unwrap();
    let digest = compute_admin_signing_digest_v6(
        &dev_pk, &st_init_id, &GVR, CHAIN_ID, NetworkClass::Mainnet, nonce, &raw_action,
    );
    let env = AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures: vec![AdminSignatureV25 {
            signer_index: 0,
            ed25519_sig: sk.sign(&digest).to_bytes(),
            xmss_sig: None,
        }],
    };
    match tee.generate_validator_v25_cmd(&env) {
        Ok(AdminResponseV25::CeremonyInitialized { .. }) | Err(TaError::AlreadyInitialized) => {}
        other => panic!("v25 production ceremony init failed: {other:?}"),
    }
}

fn unpack_finalize_resp(resp: &FinalizeTreeResponseV25) -> (bool, Option<String>) {
    match resp {
        FinalizeTreeResponseV25::ChunkCommitted {
            finalized, xmss_pk, ..
        } => (*finalized, xmss_pk.as_ref().map(|k| hex_prefixed(k.as_bytes()))),
        FinalizeTreeResponseV25::TopFinalized { xmss_pk, .. } => {
            (true, Some(hex_prefixed(xmss_pk.as_bytes())))
        }
        FinalizeTreeResponseV25::BottomSigned { .. } => (false, None),
    }
}

pub fn run_v25_status() {
    let mut tee = TeeClient::open();
    let s = active_ceremony(&mut tee).expect("v25 status");
    println!(
        "{}",
        serde_json::json!({
            "phase": "v25_status",
            "slot_id": s.slot_id.0,
            "next_chunk": s.next_chunk,
            "subchunk_count": s.subchunk_count,
            "chunk_count": s.chunk_count,
            "finalized": s.finalized,
            "final_root": s.final_root.map(|r| hex_prefixed(&r)),
            "xmss_pk": s.xmss_pk.as_ref().map(|pk| hex_prefixed(pk.as_bytes())),
            "promoted": s.promoted
        })
    );
}

pub fn run_v25_production_chunk(state_path: &str, chunk: u32, explicit_slot: Option<u16>) {
    let mut tee = TeeClient::open();
    let slot = explicit_slot
        .map(ValidatorSlotId)
        .unwrap_or_else(|| active_ceremony(&mut tee).map(|s| s.slot_id).unwrap_or(ValidatorSlotId(0)));
    if chunk == 0 {
        ensure_production_ceremony(&mut tee, slot);
    }
    let resp = tee
        .commit_v25_production_chunk(slot, chunk, chunk == 4095)
        .expect("secure-world production chunk commit");
    let (finalized, xmss_pk) = unpack_finalize_resp(&resp);
    let payload = serde_json::json!({
        "phase": "v25_production_chunk",
        "slot_id": slot.0,
        "chunk": chunk,
        "finalized": finalized,
        "xmss_pk": xmss_pk,
    });
    fs::write(state_path, serde_json::to_vec(&payload).unwrap()).expect("write chunk state");
    println!("{payload}");
}

pub fn run_v25_production_subchunk(
    state_path: &str,
    chunk: u32,
    subchunk: u16,
    explicit_slot: Option<u16>,
) {
    let mut tee = TeeClient::open();
    let slot = explicit_slot
        .map(ValidatorSlotId)
        .unwrap_or_else(|| active_ceremony(&mut tee).map(|s| s.slot_id).unwrap_or(ValidatorSlotId(0)));
    if chunk == 0 && subchunk == 0 {
        ensure_production_ceremony(&mut tee, slot);
    }
    let resp = tee
        .commit_v25_production_subchunk(slot, chunk, subchunk)
        .expect("secure-world production subchunk commit");
    let (finalized, xmss_pk) = unpack_finalize_resp(&resp);
    let payload = serde_json::json!({
        "phase": "v25_production_subchunk",
        "slot_id": slot.0,
        "chunk": chunk,
        "subchunk": subchunk,
        "finalized": finalized,
        "xmss_pk": xmss_pk,
    });
    fs::write(state_path, serde_json::to_vec(&payload).unwrap()).expect("write subchunk state");
    println!("{payload}");
}

pub fn run_v25_production_batch(
    state_path: &str,
    explicit_cursor: Option<(u32, u16)>,
    count: u16,
    explicit_slot: Option<u16>,
) {
    let mut tee = TeeClient::open();
    let (slot, chunk, start_subchunk) = match explicit_cursor {
        Some((chunk, start_subchunk)) => {
            let slot = explicit_slot
                .map(ValidatorSlotId)
                .unwrap_or_else(|| active_ceremony(&mut tee).map(|s| s.slot_id).unwrap_or(ValidatorSlotId(0)));
            (slot, chunk, start_subchunk)
        }
        None => {
            let s = active_ceremony(&mut tee).expect("v25 status before batch");
            let slot = explicit_slot.map(ValidatorSlotId).unwrap_or(s.slot_id);
            (slot, s.next_chunk, s.subchunk_count)
        }
    };
    let t0 = Instant::now();
    let resp = tee
        .finalize_batch_v25(&FinalizeBatchRequestV25 {
            slot_id: slot,
            chunk_index: chunk,
            start_subchunk,
            count,
        })
        .expect("secure-world production batch commit");
    let payload = serde_json::json!({
        "phase": "v25_production_batch",
        "slot_id": slot.0,
        "start_chunk": chunk,
        "start_subchunk": start_subchunk,
        "requested": count,
        "committed": resp.committed,
        "next_chunk": resp.next_chunk,
        "next_subchunk": resp.next_subchunk,
        "finalized": resp.finalized,
        "xmss_pk": resp.xmss_pk.as_ref().map(|pk| hex_prefixed(pk.as_bytes())),
        "error": resp.error.map(|e| format!("{e:?}")),
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1000.0,
    });
    fs::write(state_path, serde_json::to_vec(&payload).unwrap()).expect("write batch state");
    println!("{payload}");
    if resp.error.is_some() {
        std::process::exit(1);
    }
}

pub fn parse_and_run_v25_batch(args: &[String]) {
    if args.len() < 4 {
        eprintln!(
            "Usage: {} v25_production_batch <state.json> [<chunk> <start_subchunk>] <count> [--slot-id <u16>]",
            args[0]
        );
        std::process::exit(2);
    }
    let state_path = &args[2];
    let (pos, slot_id) = extract_slot_id(&args[3..]);
    match pos.as_slice() {
        [count_s] => {
            let count: u16 = count_s.parse().expect("count 1..=64");
            run_v25_production_batch(state_path, None, count, slot_id);
        }
        [chunk_s, sub_s, count_s] => {
            let chunk: u32 = chunk_s.parse().expect("chunk 0..4095");
            let start_subchunk: u16 = sub_s.parse().expect("subchunk 0..4095");
            let count: u16 = count_s.parse().expect("count 1..=64");
            run_v25_production_batch(state_path, Some((chunk, start_subchunk)), count, slot_id);
        }
        _ => std::process::exit(2),
    }
}
