//! Official Reproducible 4-Metric Lido LEGO RFP #12209 Amendment 1 Benchmark Harness (V4.1).
//! Zero mocks, zero extrapolated `>4s` fakes: every produced `leanXMSS` signature is cryptographically
//! verified by upstream `leanEthereum/leanVM` (`crates/lean_xmss` rev `28368657`) `lean_xmss::verify()`.
//!
//! Usage:
//!   RUSTFLAGS="-C target-cpu=native" cargo +1.96.0 run --release -p tz-signer-tests \
//!     --bin bench_amendment1 -- --profile native_avx2 --merge tests/v4-results/amendment1_benchmarks.json

use std::env;
use std::fs;
use std::sync::Arc;
use std::time::Instant;

use tz_signer_core::SignerEngine;
use tz_signer_http::pq_witness::{WitnessCache, XmssTreeFile, XMSS_TREE_FILE_LEN};
use tz_signer_tests::bench_report::{
    detect_simd_feature, latency_stats, write_schema_v2, Amendment1ProfileReport, BenchCliArgs,
    Metric1ThreadSweep, Metric2ReopenCachedFs, Metric4KeygenAndPrewarm, LEAN_XMSS_UPSTREAM_REV,
};
use tz_signer_tests::bench_runners::{
    init_bench_engine, run_concurrent_metric_4b, run_metric_3_window, sign_one_att, verify_xmss_res,
};
use tz_signer_tests::{
    ed25519_keypair, sign_admin_v4, warm_tree_setup_parallel, AtomicClock, DeterministicTestRng,
    FileBackedStorage,
};
use tz_signer_wire::*;

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    let cli = BenchCliArgs::parse(&raw_args);
    let logical_cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let (ed_sk, ed_pk) = ed25519_keypair([0x77; 32]);
    let bounds = LeafRegionBounds::default_regions();
    let att_tree_idx = (bounds[0].start >> 16) as u16;

    // --- Metric 4A: Keygen & Authenticated Initial Tree Build ---
    eprintln!("[bench:{}] Metric 4A: Keygen + 64-chunk Top & Bottom authenticated tree build...", cli.profile);
    let (mut engine, clock, dir, gvr) = init_bench_engine("amend1_main", ed_pk);
    let witness_cache = Arc::new(WitnessCache::new(dir.join("witness")).unwrap());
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
    let (mut top_leaves, mut top_roots, mut top_macs) = (
        vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT],
        [[0u8; 16]; XMSS_CHUNKS_PER_TREE],
        [[0u8; 32]; XMSS_CHUNKS_PER_TREE],
    );
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let r = engine
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id, kind: LeafExportKind::Top, start: (c as u32) * 1024, count: 1024,
            })
            .unwrap();
        for (i, ch) in r.leaves_bytes.chunks_exact(16).enumerate() { top_leaves[c * 1024 + i].copy_from_slice(ch); }
        top_roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        top_macs[c] = r.chunk_mac.unwrap();
    }
    let top_64_chunks_export_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let xmss_pk = match engine
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Top {
                chunk_roots: Box::new(ChunkRoots16(top_roots)),
                chunk_macs: Box::new(ChunkDigests32(top_macs)),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::TopFinalized { xmss_pk } => xmss_pk,
        o => panic!("{o:?}"),
    };
    let top_finalize_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let top_tree = XmssTreeFile::build(gvr, xmss_pk, &pp, 1, 0, [0u8; XMSS_LAYER_SIG_LEN], &top_leaves);
    top_tree.save_atomic(&witness_cache.top_path(slot_id)).unwrap();
    let upk = lean_xmss::LeanXmssPublicKey::from_bytes(&xmss_pk);

    let t0 = Instant::now();
    let (mut bot_leaves, mut bot_roots, mut bot_macs) = (
        vec![[0u8; 16]; 1 << XMSS_LAYER_HEIGHT],
        [[0u8; 16]; XMSS_CHUNKS_PER_TREE],
        [[0u8; 32]; XMSS_CHUNKS_PER_TREE],
    );
    let mut chunk_ms = Vec::with_capacity(XMSS_CHUNKS_PER_TREE);
    for c in 0..XMSS_CHUNKS_PER_TREE {
        let tc = Instant::now();
        let r = engine
            .handle_export_public_leaves(&ExportLeavesRequest {
                slot_id, kind: LeafExportKind::Bottom { tree_idx: att_tree_idx }, start: (c as u32) * 1024, count: 1024,
            })
            .unwrap();
        chunk_ms.push(tc.elapsed().as_secs_f64() * 1000.0);
        for (i, ch) in r.leaves_bytes.chunks_exact(16).enumerate() { bot_leaves[c * 1024 + i].copy_from_slice(ch); }
        bot_roots[c].copy_from_slice(r.chunk_root.as_ref().unwrap());
        bot_macs[c] = r.chunk_mac.unwrap();
    }
    let bottom_64_chunks_export_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let top_sig = match engine
        .handle_finalize_tree(&FinalizeTreeRequest {
            slot_id,
            kind: FinalizeTreeKind::Bottom {
                tree_idx: att_tree_idx,
                chunk_roots: Box::new(ChunkRoots16(bot_roots)),
                chunk_macs: Box::new(ChunkDigests32(bot_macs)),
                top_path: top_tree.auth_path(att_tree_idx),
            },
        })
        .unwrap()
    {
        FinalizeTreeResponse::BottomSigned { top_signature, .. } => top_signature,
        o => panic!("{o:?}"),
    };
    let bottom_finalize_top_sig_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let att_tree = XmssTreeFile::build(gvr, xmss_pk, &pp, 0, att_tree_idx, top_sig.to_bytes(), &bot_leaves);
    let tree_path = witness_cache.bottom_path(slot_id, att_tree_idx);
    let t0 = Instant::now();
    att_tree.save_atomic(&tree_path).unwrap();
    let disk_save_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let total_keygen_and_tree_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    // --- Metric 1: Signing Latency (Trees Ready) across thread counts ---
    eprintln!("[bench:{}] Metric 1: Signing latency sweep (1 / 2 / 4 / {logical_cpus} threads)...", cli.profile);
    let mut thread_counts = vec![1usize];
    for tc in [2, 4, logical_cpus] {
        if tc <= logical_cpus && !thread_counts.contains(&tc) { thread_counts.push(tc); }
    }
    let mut next_ep = 1u64;
    let mut m1_rows = Vec::new();
    for threads in thread_counts {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
        let (mut e2e_v, mut ta_v, mut ok) = (Vec::with_capacity(24), Vec::with_capacity(24), true);
        for _ in 0..24 {
            clock.advance_ms(400_000);
            let (res, e2e, ta) = sign_one_att(&mut engine, slot_id, gvr, &xmss_pk, &pp, &att_tree, next_ep, &pool);
            next_ep += 1;
            ok &= verify_xmss_res(&upk, &res);
            e2e_v.push(e2e);
            ta_v.push(ta);
        }
        assert!(ok);
        m1_rows.push(Metric1ThreadSweep {
            threads,
            end_to_end: latency_stats(e2e_v),
            ta_sign_batch_only: latency_stats(ta_v),
            all_upstream_verified: ok,
        });
    }

    // --- Metric 4B (C7): True Concurrent Live Signing During Pre-warming via GroupCommitScheduler ---
    eprintln!("[bench:{}] Metric 4B: TRUE CONCURRENT live signing vs 1,024-leaf pre-warming via GroupCommitScheduler/smc_gate...", cli.profile);
    let (jitter_v, all_overlapped, m4_ok) = run_concurrent_metric_4b(
        engine, clock, witness_cache, slot_id, gvr, xmss_pk, &upk, att_tree_idx + 1, &mut next_ep,
    );
    assert!(m4_ok && all_overlapped, "concurrent Metric 4B failed verification or overlap check");

    // --- Metric 2 (M10): In-Process Reopen + Cached-FS Authenticated .tzwt Load ---
    eprintln!("[bench:{}] Metric 2: In-process reopen + cached-FS authenticated 2 MiB .tzwt load -> first sig...", cli.profile);
    let full_pool = rayon::ThreadPoolBuilder::new().num_threads(logical_cpus).build().unwrap();
    let (mut open_v, mut load_v, mut cold_v, mut m2_ok) = (Vec::new(), Vec::new(), Vec::new(), true);
    for _ in 0..5 {
        let t_cold = Instant::now();
        let t_o = Instant::now();
        let mut eng = SignerEngine::open(
            FileBackedStorage::reopen_dir(dir.clone(), false),
            DeterministicTestRng::new([0x92; 32]),
            AtomicClock::new(100_000),
        )
        .unwrap();
        open_v.push(t_o.elapsed().as_secs_f64() * 1000.0);
        let t_l = Instant::now();
        let loaded = XmssTreeFile::load(&tree_path).unwrap();
        loaded.verify_bottom_tree(att_tree_idx, &gvr, &xmss_pk).unwrap();
        load_v.push(t_l.elapsed().as_secs_f64() * 1000.0);
        let (res, _, _) = sign_one_att(&mut eng, slot_id, gvr, &xmss_pk, &pp, &loaded, next_ep, &full_pool);
        next_ep += 1;
        cold_v.push(t_cold.elapsed().as_secs_f64() * 1000.0);
        m2_ok &= verify_xmss_res(&upk, &res);
    }
    assert!(m2_ok);
    let _ = fs::remove_dir_all(&dir);

    // --- Metric 3 (C8): Honest 10 -> 64 -> 128 Validators Throughput per 4s Slot ---
    eprintln!("[bench:{}] Metric 3: Honest 10 -> 64 -> 128 Attestation throughput (ALL slots warmed, zero >4s extrapolation)...", cli.profile);
    let (mut eng3, _clk3, d3, gvr3) = init_bench_engine("amend1_m3", ed_pk);
    let (mut pps, mut upks, mut trees, mut next_ep_per_val) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut total_slots, mut nonce, mut m3_rows) = (0usize, 1u64, Vec::new());
    for &target_vals in &[10usize, 64, 128] {
        let want_warmed = cli.max_warm_slots.map(|m| target_vals.min(m)).unwrap_or(target_vals);
        while total_slots < target_vals {
            let env = sign_admin_v4(
                &[(0, &ed_sk, None)], &gvr3, 1, NetworkClass::Mainnet, nonce,
                &AdminAction::GenerateKey { scheme_id: SCHEME_LEAN_XMSS, with_vrf: false, inline_finalize_top: false },
            );
            nonce += 1;
            let inf = match eng3.handle_admin(&env).unwrap() { AdminResponse::KeyGenerated(i) => i, o => panic!("{o:?}") };
            if pps.len() < want_warmed {
                let vpp = inf.xmss_public_param.unwrap();
                let (xpk, bt) = warm_tree_setup_parallel(&mut eng3, inf.slot_id, &vpp, att_tree_idx, &full_pool);
                pps.push(vpp);
                upks.push(lean_xmss::LeanXmssPublicKey::from_bytes(&xpk));
                trees.push(bt);
                next_ep_per_val.push(1u64);
            }
            total_slots += 1;
            if total_slots % 16 == 0 || total_slots == target_vals {
                eprintln!("[bench:{}]   warmed {}/{target_vals} Attestation XMSS trees...", cli.profile, pps.len());
            }
        }
        let batch_size = target_vals.min(MAX_BATCH_SIZE);
        let row = run_metric_3_window(
            &mut eng3, gvr3, target_vals, pps.len(), batch_size, &pps, &upks, &trees, &mut next_ep_per_val, &full_pool,
        );
        let hit_zero = row.completed_within_4s == 0 && batch_size > 16;
        m3_rows.push(row);
        if hit_zero {
            let sub_row = run_metric_3_window(
                &mut eng3, gvr3, target_vals, pps.len(), 16, &pps, &upks, &trees, &mut next_ep_per_val, &full_pool,
            );
            m3_rows.push(sub_row);
        }
    }
    drop(eng3);
    let _ = fs::remove_dir_all(&d3);

    let profile_report = Amendment1ProfileReport {
        profile_name: cli.profile.clone(),
        measurement_mode: "host_native_real_crypto_upstream_verified".into(),
        simd_target_feature: detect_simd_feature().into(),
        host_os: env::consts::OS.into(),
        host_arch: env::consts::ARCH.into(),
        logical_cpus,
        lean_xmss_upstream_rev: LEAN_XMSS_UPSTREAM_REV.into(),
        metric_1_signing_latency_trees_ready: m1_rows,
        metric_2_in_process_reopen_cached_fs: Metric2ReopenCachedFs {
            measurement_kind: "in_process_reopen_cached_fs".into(),
            contrast_note: "In-process SignerEngine::open + OS page-cache authenticated .tzwt reload (no OS/TA cold boot or mTLS handshake); see v4_mtls_qemu_report.json for genuine cold QEMU OP-TEE reboot.".into(),
            runs: 5,
            tree_file_bytes: XMSS_TREE_FILE_LEN,
            engine_open_mean_ms: open_v.iter().sum::<f64>() / open_v.len() as f64,
            tree_disk_load_and_verify_mean_ms: load_v.iter().sum::<f64>() / load_v.len() as f64,
            first_sig_total: latency_stats(cold_v),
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
            single_1024_chunk_export: latency_stats(chunk_ms),
            prewarm_concurrency_mode: "group_commit_scheduler_smc_gate_concurrent".into(),
            all_samples_overlapped_prewarm: all_overlapped,
            live_sign_during_prewarm: latency_stats(jitter_v),
            all_upstream_verified: m4_ok,
        },
    };
    let json = write_schema_v2(&cli.out_path, cli.merge_path.as_deref(), &cli.profile, profile_report)
        .expect("write schema v2 report");
    println!("{json}");
}
