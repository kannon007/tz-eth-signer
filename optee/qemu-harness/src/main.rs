mod bls_smoke;
mod tee;
#[cfg(feature = "experimental-suites")]
mod v25_accept;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_board_c;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_common;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_handover;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_ledger;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_lifecycle;
#[cfg(feature = "experimental-suites")]
mod v25_accept_v5_m1_m2;
#[cfg(feature = "experimental-suites")]
mod v25_harness;

use tz_signer_wire::*;

pub const GENESIS_TIME: u64 = 1_700_000_000;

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
        "Usage: {bin} <boot1|group48|boot2_bls|v25_status|v25_production_chunk|v25_production_subchunk|v25_production_batch|v25_p0_gate_check|v25_p0_accept> [args...]"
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
        "boot1" if args.len() == 3 => bls_smoke::run_boot1(&args[2]),
        "group48" if args.len() == 3 => bls_smoke::run_group48(&args[2]),
        "boot2_bls" if args.len() == 3 => bls_smoke::run_boot2_bls(&args[2]),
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
