mod boot1;
mod boot2;
mod phases;
mod tee;
#[cfg(feature = "experimental-suites")]
mod v25_accept;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_board_c;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_boot2;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_dto;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_handover;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_helpers;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_ledger;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_m2_interop;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_multislot_freeze;
#[cfg(feature = "experimental-suites")]
mod v25_harness;

use serde::{Deserialize, Serialize};
use tz_signer_wire::*;

pub const GENESIS_TIME: u64 = 1_700_000_000;

#[derive(Serialize, Deserialize)]
pub struct WarmedXmssVal {
    pub slot_id: u16,
    pub xmss_pk: Bytes32,
    pub xmss_pp: [u8; 16],
    pub bot1_root: [u8; 16],
    pub top_sig_1: Vec<u8>,
    pub bot1_path_2: [[u8; 16]; 16],
}

#[derive(Serialize, Deserialize)]
pub struct PersistedPublicState {
    pub admin_nonce: u64,
    pub bls_pks: Vec<Vec<u8>>,
    pub xmss_pk: Bytes32,
    pub xmss_pp: [u8; 16],
    pub vrf_root: [u8; 32],
    pub bot0_root: [u8; 16],
    pub top_sig_0: Vec<u8>,
    pub bot0_path_1: [[u8; 16]; 16],
    pub bot1_root: [u8; 16],
    pub top_sig_1: Vec<u8>,
    pub bot1_path_2: [[u8; 16]; 16],
    pub bot1_path_3: [[u8; 16]; 16],
    pub bot1_path_4: [[u8; 16]; 16],
    pub vrf_path_32: [[u8; 32]; 16],
    pub vrf_path_33: [[u8; 32]; 16],
    pub group_xmss_vals: Vec<WarmedXmssVal>,
}

pub fn att_data(slot: u64, src: u64, tgt: u64, root_byte: u8) -> AttestationData {
    AttestationData {
        slot,
        index: 0,
        beacon_block_root: [root_byte; 32],
        source: Checkpoint {
            epoch: src,
            root: [0x33; 32],
        },
        target: Checkpoint {
            epoch: tgt,
            root: [root_byte; 32],
        },
    }
}

fn usage(bin: &str) -> ! {
    eprintln!(
        "Usage: {bin} <boot1|group48|group_xmss|dpa_trip|boot2|boot2_bls|v25_status|v25_production_chunk|v25_production_subchunk|v25_production_batch|v25_p0_gate_check|v25_p0_accept> [args...]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args
        .get(1)
        .map(String::as_str)
        .unwrap_or_else(|| usage(&args[0]));
    match cmd {
        "boot1" if args.len() == 3 => boot1::run_boot1(&args[2]),
        "group48" if args.len() == 3 => phases::run_group48(&args[2]),
        "group_xmss" if args.len() == 3 => phases::run_group_xmss(&args[2]),
        "dpa_trip" if args.len() == 3 => phases::run_dpa_trip(&args[2]),
        "boot2" if args.len() == 3 => boot2::run_boot2(&args[2]),
        "boot2_bls" if args.len() == 3 => boot2::run_boot2_bls(&args[2]),
        #[cfg(feature = "experimental-suites")]
        "v25_status" => v25_harness::run_v25_status(),
        #[cfg(feature = "experimental-suites")]
        "v25_production_chunk" if args.len() >= 4 => {
            let (pos, slot_id) = v25_harness::extract_slot_id(&args[3..]);
            let [chunk_s] = pos.as_slice() else {
                usage(&args[0])
            };
            let chunk: u32 = chunk_s.parse().expect("chunk index 0..4095");
            v25_harness::run_v25_production_chunk(&args[2], chunk, slot_id);
        }
        #[cfg(feature = "experimental-suites")]
        "v25_production_subchunk" if args.len() >= 4 => {
            let (pos, slot_id) = v25_harness::extract_slot_id(&args[3..]);
            let [packed_s] = pos.as_slice() else {
                usage(&args[0])
            };
            let packed: u32 = packed_s.parse().expect("packed chunk*4096+subchunk");
            v25_harness::run_v25_production_subchunk(
                &args[2],
                packed / 4096,
                (packed % 4096) as u16,
                slot_id,
            );
        }
        #[cfg(feature = "experimental-suites")]
        "v25_production_batch" => v25_harness::parse_and_run_v25_batch(&args),
        #[cfg(feature = "experimental-suites")]
        "v25_p0_gate_check" => {
            let state_path = args.get(2).map(String::as_str);
            v25_accept::run_v25_p0_gate_check("v25_p0_gate_check", state_path);
        }
        #[cfg(feature = "experimental-suites")]
        "v25_p0_accept" => v25_accept::parse_and_run_v25_accept(&args),
        _ => usage(&args[0]),
    }
}
