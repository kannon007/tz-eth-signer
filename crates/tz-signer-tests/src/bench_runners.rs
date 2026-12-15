//! Shared zero-mock benchmark execution helpers for `bench_amendment1` (Metric 1, 2, 3, and
//! C7 true concurrent `GroupCommitScheduler`/`smc_gate` Metric 4B).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use tz_signer_core::fork::SigningContext;
use tz_signer_core::{SignerEngine, StorageSlot};
use tz_signer_http::pq_witness::{WitnessCache, XmssTreeFile};
use tz_signer_http::scheduler::{GroupCommitScheduler, SignOutcome};
use tz_signer_http::transport::InProcessTransport;
use tz_signer_wire::*;

use crate::bench_report::Metric3ThroughputRow;
use crate::{
    grind_least_c_single, grind_least_c_striped, AtomicClock, DeterministicTestRng,
    FileBackedStorage, FlatXmssTree,
};

pub fn bench_policy() -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        capella_fork_version: Some([0x03, 0, 0, 0]),
        allow_any_fee_recipient: true,
        fee_recipient_allowlist: vec![],
        max_gas_limit: 36_000_000,
        allow_voluntary_exit: false,
        allow_deposit: false,
        allow_builder_request_auth: false,
        genesis_time: None,
        pq_mode: PqConsensusMode::PqGasper8530,
    }
}

pub fn init_bench_engine(
    label: &str,
    ed_pk: Bytes32,
) -> (
    SignerEngine<FileBackedStorage, DeterministicTestRng, AtomicClock>,
    AtomicClock,
    PathBuf,
    Root,
) {
    let gvr = [0x42; 32];
    let mut storage = FileBackedStorage::new_temp(label);
    storage.keep_on_drop();
    let dir = storage.dir();
    let clock = AtomicClock::new(100_000);
    let mut eng =
        SignerEngine::open(storage, DeterministicTestRng::new([0x91; 32]), clock.clone()).unwrap();
    eng.handle_init(&InitRequest {
        genesis_validators_root: gvr,
        genesis_fork_version: [0; 4],
        chain_id: 1,
        network_class: NetworkClass::Mainnet,
        admin_policy: AdminPolicy {
            threshold: 1,
            signers: vec![AdminKey { ed25519_pk: ed_pk, xmss_pk: None }],
        },
        policy: bench_policy(),
        epoch_lease: EpochLease { min_epoch: 0, max_epoch: 100_000 },
        region_bounds: LeafRegionBounds::default_regions(),
        pq_psk: Some([0x55; 32]),
    })
    .unwrap();
    (eng, clock, dir, gvr)
}

pub fn make_att(gvr: Root, epoch: u64) -> PqDutyPayload {
    let fi = ForkInfo {
        fork: Fork { previous_version: [0; 4], current_version: [0x08, 0, 0, 0], epoch: 0 },
        genesis_validators_root: gvr,
    };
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

pub fn verify_xmss_bytes(upk: &lean_xmss::LeanXmssPublicKey, sig: &[u8], signing_root: &Root) -> bool {
    let Ok(raw) = <[u8; XMSS_SIG_LEN]>::try_from(sig) else { return false };
    lean_xmss::verify(upk, signing_root, &lean_xmss::LeanXmssSignature::from_bytes(&raw))
}

pub fn verify_xmss_res(upk: &lean_xmss::LeanXmssPublicKey, res: &SignBatchItemResult) -> bool {
    match res {
        SignBatchItemResult::XmssSignature { signature, signing_root, .. } => {
            verify_xmss_bytes(upk, signature, signing_root)
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sign_one_att(
    eng: &mut SignerEngine<FileBackedStorage, DeterministicTestRng, AtomicClock>,
    slot_id: ValidatorSlotId,
    gvr: Root,
    xmss_pk: &Bytes32,
    pp: &[u8; 16],
    tree: &XmssTreeFile,
    epoch: u64,
    pool: &rayon::ThreadPool,
) -> (SignBatchItemResult, f64, f64) {
    let bounds = LeafRegionBounds::default_regions();
    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: [0; 4],
        capella_fork_version: Some([0x03, 0, 0, 0]),
    };
    let duty = make_att(gvr, epoch);
    let mapped = tz_signer_core::fork::map_pq_duty(
        &gvr, &ctx, &bench_policy(), &bounds, None, &duty, 0, bounds[3].start,
    )
    .unwrap();
    let witness = tree.verified_witness(mapped.leaf_index, &gvr, xmss_pk).expect("local Merkle witness check");

    let t_e2e = Instant::now();
    let r0 = eng
        .handle_derive_r0(&DeriveR0Request {
            items: vec![DeriveR0Item { slot_id, leaf_index: mapped.leaf_index, message: mapped.signing_root }],
        })
        .unwrap();
    let base = match r0.results[0] { TaResult::Ok(b) => b, TaResult::Err(e) => panic!("{e:?}") };
    let c = grind_least_c_striped(pp, mapped.leaf_index, &mapped.signing_root, base, pool);
    let t_ta = Instant::now();
    let resp = eng
        .handle_sign_batch(&SignBatchRequest {
            items: vec![SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                slot_id,
                duty,
                witness,
                c_offset: c,
                expected_leaf_index: Some(mapped.leaf_index),
            }))],
        })
        .unwrap();
    (
        resp.results.into_iter().next().unwrap(),
        t_e2e.elapsed().as_secs_f64() * 1000.0,
        t_ta.elapsed().as_secs_f64() * 1000.0,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_metric_3_window(
    eng: &mut SignerEngine<FileBackedStorage, DeterministicTestRng, AtomicClock>,
    gvr: Root,
    target_vals: usize,
    active_warmed: usize,
    batch_size: usize,
    pps: &[[u8; 16]],
    upks: &[lean_xmss::LeanXmssPublicKey],
    trees: &[FlatXmssTree],
    next_ep_per_val: &mut [u64],
    pool: &rayon::ThreadPool,
) -> Metric3ThroughputRow {
    let bounds = LeafRegionBounds::default_regions();
    let ctx = SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: [0; 4],
        capella_fork_version: Some([0x03, 0, 0, 0]),
    };
    let policy = bench_policy();
    let (vault_pre, swm_pre) = (eng.storage().vault_commits, eng.storage().swm_commits);
    let t_win = Instant::now();
    let (mut total_completed, mut completed_within_4s, mut commits_within_4s) = (0usize, 0usize, 0usize);
    let (mut last_within_4s_ms, mut cursor, mut all_ok) = (0u64, 0usize, true);

    while t_win.elapsed().as_millis() < 4000 {
        eng.clock().advance_ms(400_000);
        let (mut r0_items, mut meta) = (Vec::with_capacity(batch_size), Vec::with_capacity(batch_size));
        for _ in 0..batch_size {
            let vi = cursor % active_warmed;
            cursor += 1;
            let ep = next_ep_per_val[vi];
            next_ep_per_val[vi] += 1;
            let sid = ValidatorSlotId(vi as u16);
            let duty = make_att(gvr, ep);
            let m = tz_signer_core::fork::map_pq_duty(
                &gvr, &ctx, &policy, &bounds, None, &duty, 0, bounds[3].start,
            )
            .unwrap();
            r0_items.push(DeriveR0Item { slot_id: sid, leaf_index: m.leaf_index, message: m.signing_root });
            meta.push((vi, sid, duty, m));
        }
        let r0 = eng.handle_derive_r0(&DeriveR0Request { items: r0_items }).unwrap();
        let cs: Vec<u32> = pool.install(|| {
            meta.par_iter()
                .enumerate()
                .map(|(i, (vi, _, _, m))| {
                    let b = match r0.results[i] { TaResult::Ok(b) => b, TaResult::Err(e) => panic!("{e:?}") };
                    grind_least_c_single(&pps[*vi], m.leaf_index, &m.signing_root, b)
                })
                .collect()
        });
        let items = meta
            .iter()
            .enumerate()
            .map(|(i, (vi, sid, duty, m))| {
                SignBatchItem::Xmss(Box::new(SignBatchXmssItem {
                    slot_id: *sid,
                    duty: duty.clone(),
                    witness: trees[*vi].witness_for((m.leaf_index & 0xffff) as usize),
                    c_offset: cs[i],
                    expected_leaf_index: Some(m.leaf_index),
                }))
            })
            .collect();
        let resp = eng.handle_sign_batch(&SignBatchRequest { items }).unwrap();
        let elapsed_ms = t_win.elapsed().as_millis() as u64;
        for (i, res) in resp.results.iter().enumerate() {
            all_ok &= verify_xmss_res(&upks[meta[i].0], res);
        }
        total_completed += batch_size;
        if elapsed_ms <= 4000 {
            completed_within_4s += batch_size;
            commits_within_4s += 1;
            last_within_4s_ms = elapsed_ms;
        }
    }
    let total_elapsed_s = t_win.elapsed().as_secs_f64();
    let total_elapsed_ms = (total_elapsed_s * 1000.0) as u64;
    let swm_bytes = fs::metadata(eng.storage().slot_path(StorageSlot::SlashingWatermarks))
        .map(|m| m.len() as usize)
        .unwrap();
    assert!(all_ok);
    Metric3ThroughputRow {
        storage_mode: "in_process_file_backed".into(),
        duty_type: "Attestation".into(),
        rpmb_frame_estimate_method: "formula_ceil_bytes_div_256_plus_1".into(),
        total_vault_swm_slots: target_vals,
        active_warmed_xmss_slots: active_warmed,
        batch_size,
        target_window_ms: 4000,
        completed_within_4s,
        commits_within_4s,
        window_ms: if commits_within_4s > 0 { last_within_4s_ms } else { total_elapsed_ms },
        total_completed_sigs: total_completed,
        total_elapsed_ms,
        sustained_sigs_per_sec: (total_completed as f64) / total_elapsed_s,
        swm_v4_bytes: swm_bytes,
        rpmb_frames_per_commit_formula: swm_bytes.div_ceil(256) + 1,
        vault_writes: eng.storage().vault_commits - vault_pre,
        swm_commits: eng.storage().swm_commits - swm_pre,
        all_upstream_verified: all_ok,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_concurrent_metric_4b(
    engine: SignerEngine<FileBackedStorage, DeterministicTestRng, AtomicClock>,
    clock: AtomicClock,
    witness_cache: Arc<WitnessCache>,
    slot_id: ValidatorSlotId,
    gvr: Root,
    xmss_pk: Bytes32,
    upk: &lean_xmss::LeanXmssPublicKey,
    start_tree_idx: u16,
    next_ep: &mut u64,
) -> (Vec<f64>, bool, bool) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let transport = Arc::new(InProcessTransport::new(engine));
        let sched = GroupCommitScheduler::spawn(transport, witness_cache, Duration::ZERO);
        sched.refresh_metadata().await.unwrap();

        let prewarm_active = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let bg_sched = Arc::clone(&sched);
        let bg_active = Arc::clone(&prewarm_active);
        let bg_cancel = Arc::clone(&cancel);
        let bg_handle = tokio::spawn(async move {
            bg_active.store(true, Ordering::Release);
            let mut ti = start_tree_idx;
            while !bg_cancel.load(Ordering::Acquire) {
                let _ = bg_sched
                    .warm_validator_trees_cancellable(slot_id, &[ti], &[], Some(Arc::clone(&bg_cancel)))
                    .await;
                ti = ti.saturating_add(1);
            }
            bg_active.store(false, Ordering::Release);
        });

        while !prewarm_active.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;

        let mut jitter_v = Vec::with_capacity(16);
        let (mut all_ok, mut all_overlapped) = (true, true);
        for i in 0..16usize {
            let phase_ms = ((i * 19 + 11) % 73) as u64;
            tokio::time::sleep(Duration::from_millis(phase_ms)).await;
            clock.advance_ms(400_000);
            let duty = make_att(gvr, *next_ep);
            *next_ep += 1;
            all_overlapped &= prewarm_active.load(Ordering::Acquire);
            let t0 = Instant::now();
            let outcome = sched.sign_xmss(xmss_pk, duty, None).await.expect("concurrent sign_xmss");
            jitter_v.push(t0.elapsed().as_secs_f64() * 1000.0);
            match outcome {
                SignOutcome::Xmss { signature, signing_root, .. } => {
                    all_ok &= verify_xmss_bytes(upk, &signature, &signing_root);
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        cancel.store(true, Ordering::Release);
        let _ = bg_handle.await;
        sched.shutdown();
        (jitter_v, all_overlapped, all_ok)
    })
}
