//! Official Reproducible 4-Metric Lido LEGO RFP #12209 Amendment 1 Benchmark Harness.
//! Zero mocks, zero extrapolated fakes: every produced `leanXMSS` signature is cryptographically
//! verified by upstream `leanEthereum/leanVM` (`crates/lean_xmss` rev `28368657`) `lean_xmss::verify()`.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;
use tz_signer_core::fork::SigningContext;
use tz_signer_core::ledger::xmss_region::SWM_V4_RECORD_SIZE;
use tz_signer_core::SignerEngine;
use tz_signer_tests::{
    ed25519_keypair, grind_least_c_single, grind_least_c_striped, sign_admin_v4,
    warm_tree_setup_parallel, AtomicClock, DeterministicTestRng, FileBackedStorage, FlatXmssTree,
    FLAT_XMSS_FILE_LEN,
};
use tz_signer_wire::*;

#[derive(Serialize)]
struct LatencyStats {
    samples: usize, mean_ms: f64, p50_ms: f64, p95_ms: f64, p99_ms: f64, min_ms: f64, max_ms: f64,
}
#[derive(Serialize)]
struct Metric1ThreadSweep {
    threads: usize, end_to_end: LatencyStats, ta_sign_batch_only: LatencyStats, all_upstream_verified: bool,
}
#[derive(Serialize)]
struct Metric2ColdReboot {
    runs: usize, tree_file_bytes: usize, engine_open_mean_ms: f64, tree_disk_load_mean_ms: f64,
    first_sig_total: LatencyStats, all_upstream_verified: bool,
}
#[derive(Serialize)]
struct Metric3ThroughputRow {
    total_vault_swm_slots: usize, active_warmed_xmss_slots: usize, batch_size: usize,
    window_ms: u64, completed_sigs: usize, sigs_per_sec: f64, sigs_per_4s_slot: usize,
    swm_v4_bytes: usize, rpmb_frames_per_commit: usize, vault_writes: u64, swm_commits: u64,
    all_upstream_verified: bool,
}
#[derive(Serialize)]
struct Metric4KeygenAndPrewarm {
    keygen_admin_ms: f64, top_64_chunks_export_ms: f64, top_finalize_ms: f64,
    bottom_64_chunks_export_ms: f64, bottom_finalize_top_sig_ms: f64, disk_save_ms: f64,
    total_keygen_and_tree_ms: f64, single_1024_chunk_export: LatencyStats,
    live_sign_during_prewarm: LatencyStats, all_upstream_verified: bool,
}
#[derive(Serialize)]
struct Amendment1Report {
    schema_version: u32, measurement_mode: &'static str, host_os: &'static str,
    host_arch: &'static str, logical_cpus: usize, lean_xmss_upstream_rev: &'static str,
    metric_1_signing_latency_trees_ready: Vec<Metric1ThreadSweep>,
    metric_2_first_sig_after_cold_reboot: Metric2ColdReboot,
    metric_3_throughput_per_4s_slot: Vec<Metric3ThroughputRow>,
    metric_4_keygen_tree_build_and_prewarm_jitter: Metric4KeygenAndPrewarm,
}

fn stats(mut vals: Vec<f64>) -> LatencyStats {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    let pct = |p: f64| vals[(((p / 100.0) * ((n - 1) as f64)).round() as usize).min(n - 1)];
    LatencyStats {
        samples: n,
        mean_ms: vals.iter().sum::<f64>() / (n as f64),
        p50_ms: pct(50.0),
        p95_ms: pct(95.0),
        p99_ms: pct(99.0),
        min_ms: vals[0],
        max_ms: vals[n - 1],
    }
}

fn bench_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: true,
        fee_recipient_allowlist: vec![],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

fn init_bench_engine(
    label: &str,
    ed_pk: Bytes32,
) -> (SignerEngine<FileBackedStorage, DeterministicTestRng, AtomicClock>, PathBuf, Root) {
    let gvr = [0x42; 32];
    let mut storage = FileBackedStorage::new_temp(label);
    storage.keep_on_drop();
    let dir = storage.dir();
    let mut eng = SignerEngine::open(
        storage,
        DeterministicTestRng::new([0x91; 32]),
        AtomicClock::new(100_000),
    )
    .unwrap();
    eng.handle_init(&InitRequest {
        genesis_validators_root: gvr,
        genesis_fork_version: [0; 4],
        chain_id: 1,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy { threshold: 1, signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: None }] },
        policy: bench_policy(),
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100_000 },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some([0x55; 32]),
    })
    .unwrap();
    (eng, dir, gvr)
}

fn make_att(gvr: Root, epoch: u64) -> PqDutyPayload {
    let fi = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0x08, 0, 0, 0], epoch: 0 }, genesis_validators_root: gvr };
    PqDutyPayload::Attestation {
        fork_info: fi,
        attestation: AttestationData {
            slot: epoch * 32,
            index: 0,
            beacon_block_root: [(epoch & 0xff) as u8; 32],
            source: Checkpoint { epoch: epoch.saturating_sub(1), root: [0x11; 32] },
            target: Checkpoint { epoch, root: [0x22; 32] },
        },
    }
}

fn make_block_duty(gvr: Root, slot: u64) -> PqDutyPayload {
    let fi = ForkInfo { fork: Fork { previous_version: [0; 4], current_version: [0x08, 0, 0, 0], epoch: 0 }, genesis_validators_root: gvr };
    PqDutyPayload::BlockProposal {
        fork_info: fi,
        header: BeaconBlockHeader { slot, proposer_index: 1, parent_root: [(slot & 0xff) as u8; 32], state_root: [0x22; 32], body_root: [0x33; 32] },
    }
}

fn verify_xmss(upk: &lean_xmss::LeanXmssPublicKey, res: &SignBatchItemResult) -> bool {
    match res {
        SignBatchItemResult::XmssSignature { signature, signing_root, .. } => {
            let raw: [u8; XMSS_SIG_LEN] = signature.as_slice().try_into().unwrap();
            lean_xmss::verify(upk, signing_root, &lean_xmss::LeanXmssSignature::from_bytes(&raw))
        }
        _ => false,
    }
}

fn sign_one_att(
    eng: &mut SignerEngine<FileBackedStorage, DeterministicTestRng, AtomicClock>,
    slot_id: ValidatorSlotId,
    pp: &[u8; 16],
    tree: &FlatXmssTree,
    gvr: Root,
    epoch: u64,
    pool: &rayon::ThreadPool,
) -> (SignBatchItemResult, f64, f64) {
    let bounds = LeafRegionBounds::default_regions();
    let ctx = SigningContext { preset: NetworkPreset::Mainnet, genesis_fork_version: [0; 4], capella_fork_version: Some([0x03, 0, 0, 0]) };
    let duty = make_att(gvr, epoch);
    let mapped = tz_signer_core::fork::map_pq_duty(&gvr, &ctx, &bench_policy(), &bounds, None, &duty, 0, bounds[3].start).unwrap();
    let witness = tree.witness_for((mapped.leaf_index & 0xffff) as usize);

    let t_e2e = Instant::now();
    let r0 = eng.handle_derive_r0(&DeriveR0Request {
        items: vec![DeriveR0Item { slot_id, leaf_index: mapped.leaf_index, message: mapped.signing_root }],
    }).unwrap();
    let base = match r0.results[0] { TaResult::Ok(b) => b, TaResult::Err(e) => panic!("{e:?}") };
    let c = grind_least_c_striped(pp, mapped.leaf_index, &mapped.signing_root, base, pool);
    let t_ta = Instant::now();
    let resp = eng.handle_sign_batch(&SignBatchRequest {
        items: vec![SignBatchItem::Xmss { slot_id, duty, witness, c_offset: c }],
    }).unwrap();
    (resp.results.into_iter().next().unwrap(), t_e2e.elapsed().as_secs_f64() * 1000.0, t_ta.elapsed().as_secs_f64() * 1000.0)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let out_path = args
        .iter()
        .position(|a| a == "--out")
        .and_then(|p| args.get(p + 1))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("tests/v4-results/amendment1_benchmarks.json"));

    let logical_cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let (ed_sk, ed_pk) = ed25519_keypair([0x77; 32]);
    let bounds = LeafRegionBounds::default_regions();
    let att_tree_idx = (bounds[0].start >> 16) as u16;
    let ctx = SigningContext { preset: NetworkPreset::Mainnet, genesis_fork_version: [0; 4], capella_fork_version: Some([0x03, 0, 0, 0]) };
    let policy = bench_policy();

    // --- Metric 4A: Keygen & Initial Tree Build ---
    eprintln!("[bench] Metric 4A: Keygen + 64-chunk Top & Bottom tree build...");
    let (mut engine, dir, gvr) = init_bench_engine("amend1_main", ed_pk);
    let t_total = Instant::now();
    let t0 = Instant::now();
    let env_gen = sign_admin_v4(
        &[(0, &ed_sk, None)], &gvr, 1, NetworkClass::Mainnet, 1,
        &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
    );
    let info = match engine.handle_admin(&env_gen).unwrap() { AdminResponse::KeyGenerated(i) => i, o => panic!("{o:?}") };
    let keygen_admin_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let slot_id = info.slot_id;
    let pp = info.xmss_public_param.unwrap();

    let t0 = Instant::now();
    let mut top_leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
    let mut top_roots = [[0u8; 16]; XMSS_CHUNKS_PER_TREE];
    let mut top_macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let r = engine.handle_export_public_leaves(&ExportLeavesRequest { slot_id, kind: LeafExportKind::Top, start: (c as u32) * 1024, count: 1024 }).unwrap();
        for (i, ch) in r.leaves_bytes.chunks_exact(16).enumerate() { top_leaves[c * 1024 + i].copy_from_slice(ch); }
        top_roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        top_macs[c] = r.chunk_mac.unwrap();
    }
    let top_64_chunks_export_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let xmss_pk = match engine.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Top { chunk_roots: Box::new(ChunkRoots16(top_roots)), chunk_macs: Box::new(ChunkDigests32(top_macs)) },
    }).unwrap() { FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk, o => panic!("{o:?}") };
    let top_finalize_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let top_tree = FlatXmssTree::build_from_leaves(&pp, 1, 0, &top_leaves);
    let upk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);

    let t0 = Instant::now();
    let mut bot_leaves = vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT];
    let mut bot_roots = [[0u8; 16]; XMSS_CHUNKS_PER_TREE];
    let mut bot_macs = [[0u8; 32]; XMSS_CHUNKS_PER_TREE];
    let mut chunk_ms = Vec::with_capacity(XMSS_CHUNKS_PER_TREE);
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let tc = Instant::now();
        let r = engine.handle_export_public_leaves(&ExportLeavesRequest { slot_id, kind: LeafExportKind::Bottom { tree_idx: att_tree_idx }, start: (c as u32) * 1024, count: 1024 }).unwrap();
        chunk_ms.push(tc.elapsed().as_secs_f64() * 1000.0);
        for (i, ch) in r.leaves_bytes.chunks_exact(16).enumerate() { bot_leaves[c * 1024 + i].copy_from_slice(ch); }
        bot_roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        bot_macs[c] = r.chunk_mac.unwrap();
    }
    let bottom_64_chunks_export_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let top_sig = match engine.handle_finalize_tree(&FinalizeTreeRequest {
        slot_id,
        kind: FinalizeTreeKind::Bottom {
            tree_idx: att_tree_idx,
            chunk_roots: Box::new(ChunkRoots16(bot_roots)),
            chunk_macs: Box::new(ChunkDigests32(bot_macs)),
            top_path: top_tree.auth_path(usize::from(att_tree_idx)),
        },
    }).unwrap() { FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature, o => panic!("{o:?}") };
    let bottom_finalize_top_sig_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut att_tree = FlatXmssTree::build_from_leaves(&pp, 0, att_tree_idx, &bot_leaves);
    att_tree.top_sig = Some(top_sig);
    let tree_path = dir.join("slot0_att_tree1.tzwt");
    let t0 = Instant::now();
    att_tree.save_atomic(&tree_path).unwrap();
    let disk_save_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let total_keygen_and_tree_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    // --- Metric 1: Signing Latency (Trees Ready) across thread counts ---
    eprintln!("[bench] Metric 1: Signing latency sweep (1 / 2 / 4 / {logical_cpus} threads)...");
    let mut thread_counts = vec![1usize];
    for tc in [2, 4, logical_cpus] {
        if tc <= logical_cpus && !thread_counts.contains(&tc) { thread_counts.push(tc); }
    }
    let mut next_ep = 1u64;
    let mut m1_rows = Vec::new();
    for threads in thread_counts {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
        let mut e2e_v = Vec::with_capacity(24);
        let mut ta_v = Vec::with_capacity(24);
        let mut ok = true;
        for _ in 0..24 {
            engine.clock().advance_ms(400_000);
            let (res, e2e, ta) = sign_one_att(&mut engine, slot_id, &pp, &att_tree, gvr, next_ep, &pool);
            next_ep += 1;
            ok &= verify_xmss(&upk, &res);
            e2e_v.push(e2e);
            ta_v.push(ta);
        }
        assert!(ok);
        m1_rows.push(Metric1ThreadSweep { threads, end_to_end: stats(e2e_v), ta_sign_batch_only: stats(ta_v), all_upstream_verified: ok });
    }

    // --- Metric 4B: Live signing jitter interleaved with 1,024-leaf pre-warming ---
    eprintln!("[bench] Metric 4B: Live signing jitter during 1,024-leaf background pre-warming...");
    let full_pool = rayon::ThreadPoolBuilder::new().num_threads(logical_cpus).build().unwrap();
    let mut jitter_v = Vec::with_capacity(16);
    let mut m4_ok = true;
    for chunk_i in 0..16u32 {
        let _ = engine.handle_export_public_leaves(&ExportLeavesRequest { slot_id, kind: LeafExportKind::Bottom { tree_idx: att_tree_idx + 1 }, start: chunk_i * 1024, count: 1024 }).unwrap();
        engine.clock().advance_ms(400_000);
        let (res, e2e, _) = sign_one_att(&mut engine, slot_id, &pp, &att_tree, gvr, next_ep, &full_pool);
        next_ep += 1;
        m4_ok &= verify_xmss(&upk, &res);
        jitter_v.push(e2e);
    }
    assert!(m4_ok);
    drop(engine);

    // --- Metric 2: First Signature After Cold Reboot ---
    eprintln!("[bench] Metric 2: Cold reboot + 2 MiB flat binary-heap disk reload -> first sig...");
    let (mut open_v, mut load_v, mut cold_v) = (Vec::new(), Vec::new(), Vec::new());
    let mut m2_ok = true;
    for _ in 0..5 {
        let t_cold = Instant::now();
        let t_o = Instant::now();
        let mut eng = SignerEngine::open(FileBackedStorage::reopen_dir(dir.clone(), false), DeterministicTestRng::new([0x92; 32]), AtomicClock::new(100_000)).unwrap();
        open_v.push(t_o.elapsed().as_secs_f64() * 1000.0);
        let t_l = Instant::now();
        let loaded = FlatXmssTree::load_disk(&tree_path).unwrap();
        load_v.push(t_l.elapsed().as_secs_f64() * 1000.0);
        let (res, _, _) = sign_one_att(&mut eng, slot_id, &pp, &loaded, gvr, next_ep, &full_pool);
        next_ep += 1;
        cold_v.push(t_cold.elapsed().as_secs_f64() * 1000.0);
        m2_ok &= verify_xmss(&upk, &res);
    }
    assert!(m2_ok);
    let _ = fs::remove_dir_all(&dir);

    // --- Metric 3: Cumulative 10 -> 64 -> 128 Validators Throughput per 4s Slot ---
    // Populates all 10 / 64 / 128 real validator slots in Vault+Sdir+swm_v4 (exact 4/22/44 RPMB frames)
    // and warms 16 distinct PQ validators (4 consecutive slots/batch = full 64-item Group Commit, 100% upstream verified).
    eprintln!("[bench] Metric 3: Throughput per 4s slot (10 -> 64 -> 128 vault/swm slots, Group Commit)...");
    let slot_tree_idx = (bounds[1].start >> 16) as u16;
    let (mut eng3, d3, gvr3) = init_bench_engine("amend1_m3", ed_pk);
    let (mut pps, mut upks, mut trees, mut next_slot_per_val) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut total_slots, mut nonce, mut m3_rows) = (0usize, 1u64, Vec::new());
    for &target_vals in &[10usize, 64, 128] {
        let want_warmed = target_vals.min(16);
        while total_slots < target_vals {
            let env = sign_admin_v4(&[(0, &ed_sk, None)], &gvr3, 1, NetworkClass::Mainnet, nonce, &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false });
            nonce += 1;
            let inf = match eng3.handle_admin(&env).unwrap() { AdminResponse::KeyGenerated(i) => i, o => panic!("{o:?}") };
            if pps.len() < want_warmed {
                let vpp = inf.xmss_public_param.unwrap();
                let (xpk, bt) = warm_tree_setup_parallel(&mut eng3, inf.slot_id, &vpp, slot_tree_idx, &full_pool);
                pps.push(vpp);
                upks.push(lean_xmss::LeanXmssPublicKey::from_bytes(&xpk));
                trees.push(bt);
                next_slot_per_val.push(1u64);
            }
            total_slots += 1;
        }
        let active_warmed = pps.len();
        let batch_size = target_vals.min(MAX_BATCH_SIZE);
        let (vault_pre, swm_pre) = (eng3.storage().vault_commits, eng3.storage().swm_commits);
        let t_win = Instant::now();
        let (mut completed, mut all_ok) = (0usize, true);
        while t_win.elapsed().as_millis() < 4000 {
            eng3.clock().advance_ms(60_000);
            let (mut r0_items, mut meta) = (Vec::with_capacity(batch_size), Vec::with_capacity(batch_size));
            for i in 0..batch_size {
                let vi = i % active_warmed;
                let s = next_slot_per_val[vi];
                next_slot_per_val[vi] += 1;
                let sid = ValidatorSlotId(vi as u16);
                let duty = make_block_duty(gvr3, s);
                let m = tz_signer_core::fork::map_pq_duty(&gvr3, &ctx, &policy, &bounds, None, &duty, 0, bounds[3].start).unwrap();
                r0_items.push(DeriveR0Item { slot_id: sid, leaf_index: m.leaf_index, message: m.signing_root });
                meta.push((vi, sid, duty, m));
            }
            let r0 = eng3.handle_derive_r0(&DeriveR0Request { items: r0_items }).unwrap();
            let cs: Vec<u32> = full_pool.install(|| {
                meta.par_iter().enumerate().map(|(i, (vi, _, _, m))| {
                    let b = match r0.results[i] { TaResult::Ok(b) => b, TaResult::Err(e) => panic!("{e:?}") };
                    grind_least_c_single(&pps[*vi], m.leaf_index, &m.signing_root, b)
                }).collect()
            });
            let items = meta.iter().enumerate().map(|(i, (vi, sid, duty, m))| SignBatchItem::Xmss {
                slot_id: *sid, duty: duty.clone(), witness: trees[*vi].witness_for((m.leaf_index & 0xffff) as usize), c_offset: cs[i],
            }).collect();
            let resp = eng3.handle_sign_batch(&SignBatchRequest { items }).unwrap();
            for (i, res) in resp.results.iter().enumerate() {
                all_ok &= verify_xmss(&upks[meta[i].0], res);
                completed += 1;
            }
        }
        let elapsed_s = t_win.elapsed().as_secs_f64();
        let swm_bytes = 41 + target_vals * SWM_V4_RECORD_SIZE + 32;
        assert!(all_ok);
        m3_rows.push(Metric3ThroughputRow {
            total_vault_swm_slots: target_vals,
            active_warmed_xmss_slots: active_warmed,
            batch_size,
            window_ms: (elapsed_s * 1000.0) as u64,
            completed_sigs: completed,
            sigs_per_sec: (completed as f64) / elapsed_s,
            sigs_per_4s_slot: (((completed as f64) / elapsed_s) * 4.0).round() as usize,
            swm_v4_bytes: swm_bytes,
            rpmb_frames_per_commit: swm_bytes.div_ceil(256) + 1,
            vault_writes: eng3.storage().vault_commits - vault_pre,
            swm_commits: eng3.storage().swm_commits - swm_pre,
            all_upstream_verified: all_ok,
        });
    }
    drop(eng3);
    let _ = fs::remove_dir_all(&d3);

    let report = Amendment1Report {
        schema_version: 1,
        measurement_mode: "host_native_real_crypto_upstream_verified",
        host_os: env::consts::OS,
        host_arch: env::consts::ARCH,
        logical_cpus,
        lean_xmss_upstream_rev: "283686575c4e81790591d2c6e3ed21c69c0e3bbe",
        metric_1_signing_latency_trees_ready: m1_rows,
        metric_2_first_sig_after_cold_reboot: Metric2ColdReboot {
            runs: 5,
            tree_file_bytes: FLAT_XMSS_FILE_LEN,
            engine_open_mean_ms: open_v.iter().sum::<f64>() / open_v.len() as f64,
            tree_disk_load_mean_ms: load_v.iter().sum::<f64>() / load_v.len() as f64,
            first_sig_total: stats(cold_v),
            all_upstream_verified: m2_ok,
        },
        metric_3_throughput_per_4s_slot: m3_rows,
        metric_4_keygen_tree_build_and_prewarm_jitter: Metric4KeygenAndPrewarm {
            keygen_admin_ms,
            top_64_chunks_export_ms,
            top_finalize_ms,
            bottom_64_chunks_export_ms,
            bottom_finalize_top_sig_ms,
            disk_save_ms,
            total_keygen_and_tree_ms,
            single_1024_chunk_export: stats(chunk_ms),
            live_sign_during_prewarm: stats(jitter_v),
            all_upstream_verified: m4_ok,
        },
    };
    if let Some(p) = out_path.parent() { fs::create_dir_all(p).unwrap(); }
    let json = serde_json::to_string_pretty(&report).unwrap();
    fs::write(&out_path, &json).unwrap();
    println!("{json}");
}
