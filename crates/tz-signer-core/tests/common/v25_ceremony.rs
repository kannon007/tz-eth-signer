#![cfg(all(feature = "experimental-suites", feature = "v25-dev-unlocked"))]

//! Shared ceremony staging helper for `b = 32` tail-chunk tests.

use tz_signer_core::v25_state::V25ProductionCeremony;
use tz_signer_wire::pq_v25::{Erc8517Role, V5Mode, V25_UPPER_PATH_LEN};

pub fn stage_ceremony_at_chunk_4095_tail(
    slot_id: u8,
    mode: V5Mode,
    role: Erc8517Role,
    seed: [u8; 32],
) -> (V25ProductionCeremony, Vec<[u8; 20]>) {
    let pp = lean_xmss_v25::production_public_param(&seed);
    let vrf_seed = (role == Erc8517Role::Validator).then_some([0x9Du8; 32]);
    let mut ceremony = V25ProductionCeremony::new(slot_id, mode, role, None, seed, vrf_seed);
    if let Some(ref mut vrf) = ceremony.vrf {
        // batch = 4_194_303 = (1<<22)-1 has all 22 bits set, so all 22 frontier slots are occupied.
        for (i, slot) in vrf.frontier.iter_mut().enumerate() {
            slot[0] = 0xD0;
            slot[1] = i as u8;
        }
        vrf.next_batch = 4_194_303;
    }
    for c in 0..4095u16 {
        let mut node = [0u8; 20];
        node[0] = 0xC0;
        node[18..20].copy_from_slice(&c.to_be_bytes());
        assert!(lean_xmss_v25::push_frontier_node(
            &pp,
            &mut ceremony.chunk_frontier,
            20,
            0,
            c,
            node,
        )
        .is_none());
    }
    ceremony.next_chunk = 4095;
    for s in 0..4092u16 {
        let mut node = [0u8; 20];
        node[0] = 0x5B;
        node[18..20].copy_from_slice(&s.to_be_bytes());
        assert!(lean_xmss_v25::push_frontier_node(
            &pp,
            &mut ceremony.subchunk_frontier,
            8,
            4095u32 << 12,
            s,
            node,
        )
        .is_none());
    }
    ceremony.next_subchunk = 4092;
    let mut upper_path = Vec::with_capacity(V25_UPPER_PATH_LEN);
    upper_path.extend_from_slice(&ceremony.subchunk_frontier[2..12]);
    upper_path.extend_from_slice(&ceremony.chunk_frontier[0..12]);
    assert_eq!(upper_path.len(), V25_UPPER_PATH_LEN);
    (ceremony, upper_path)
}
