//! Schema v2 report types, statistics, CLI argument parsing (`--profile`, `--merge`, `--out`),
//! and atomic profile-merging persistence for `bench_amendment1` (fixes C7, C8, M10).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const LEAN_XMSS_UPSTREAM_REV: &str = "283686575c4e81790591d2c6e3ed21c69c0e3bbe";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric1ThreadSweep {
    pub threads: usize,
    pub end_to_end: LatencyStats,
    pub ta_sign_batch_only: LatencyStats,
    pub all_upstream_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric2ReopenCachedFs {
    pub measurement_kind: String,
    pub contrast_note: String,
    pub runs: usize,
    pub tree_file_bytes: usize,
    pub engine_open_mean_ms: f64,
    pub tree_disk_load_and_verify_mean_ms: f64,
    pub first_sig_total: LatencyStats,
    pub all_upstream_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric3ThroughputRow {
    pub storage_mode: String,
    pub duty_type: String,
    pub rpmb_frame_estimate_method: String,
    pub total_vault_swm_slots: usize,
    pub active_warmed_xmss_slots: usize,
    pub batch_size: usize,
    pub target_window_ms: u64,
    pub completed_within_4s: usize,
    pub commits_within_4s: usize,
    pub window_ms: u64,
    pub total_completed_sigs: usize,
    pub total_elapsed_ms: u64,
    pub sustained_sigs_per_sec: f64,
    pub swm_v4_bytes: usize,
    pub rpmb_frames_per_commit_formula: usize,
    pub vault_writes: u64,
    pub swm_commits: u64,
    pub all_upstream_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric4KeygenAndPrewarm {
    pub keygen_admin_ms: f64,
    pub top_64_chunks_export_ms: f64,
    pub top_finalize_ms: f64,
    pub bottom_64_chunks_export_ms: f64,
    pub bottom_finalize_top_sig_ms: f64,
    pub disk_save_ms: f64,
    pub total_keygen_and_tree_ms: f64,
    pub single_1024_chunk_export: LatencyStats,
    pub prewarm_concurrency_mode: String,
    pub all_samples_overlapped_prewarm: bool,
    pub live_sign_during_prewarm: LatencyStats,
    pub all_upstream_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Amendment1ProfileReport {
    pub profile_name: String,
    pub measurement_mode: String,
    pub simd_target_feature: String,
    pub host_os: String,
    pub host_arch: String,
    pub logical_cpus: usize,
    pub lean_xmss_upstream_rev: String,
    pub metric_1_signing_latency_trees_ready: Vec<Metric1ThreadSweep>,
    pub metric_2_in_process_reopen_cached_fs: Metric2ReopenCachedFs,
    pub metric_3_throughput_per_4s_slot: Vec<Metric3ThroughputRow>,
    pub metric_4_keygen_tree_build_and_prewarm_jitter: Metric4KeygenAndPrewarm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Amendment1SchemaV2 {
    pub schema_version: u32,
    pub lean_xmss_upstream_rev: String,
    pub profiles: BTreeMap<String, Amendment1ProfileReport>,
}

pub struct BenchCliArgs {
    pub profile: String,
    pub out_path: PathBuf,
    pub merge_path: Option<PathBuf>,
    pub max_warm_slots: Option<usize>,
}

impl BenchCliArgs {
    pub fn parse(args: &[String]) -> Self {
        let mut profile = None;
        let mut out_path = None;
        let mut merge_path = None;
        let mut max_warm_slots = None;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--profile" => {
                    profile = args.get(i + 1).cloned();
                    i += 2;
                }
                "--out" => {
                    out_path = args.get(i + 1).map(PathBuf::from);
                    i += 2;
                }
                "--merge" => {
                    merge_path = args.get(i + 1).map(PathBuf::from);
                    i += 2;
                }
                "--max-warm-slots" => {
                    max_warm_slots = args.get(i + 1).and_then(|v| v.parse::<usize>().ok());
                    i += 2;
                }
                other => panic!("unknown bench_amendment1 argument: '{other}'"),
            }
        }
        let default_profile = if cfg!(target_feature = "avx2") {
            "native_avx2".to_string()
        } else {
            "baseline_scalar".to_string()
        };
        let final_out = out_path
            .or_else(|| merge_path.clone())
            .unwrap_or_else(|| PathBuf::from("tests/v4-results/amendment1_benchmarks.json"));
        Self {
            profile: profile.unwrap_or(default_profile),
            out_path: final_out,
            merge_path,
            max_warm_slots,
        }
    }
}

pub fn latency_stats(mut vals: Vec<f64>) -> LatencyStats {
    assert!(!vals.is_empty(), "latency_stats requires >= 1 sample");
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

pub fn detect_simd_feature() -> &'static str {
    #[cfg(target_feature = "avx512f")]
    { "avx512f" }
    #[cfg(all(not(target_feature = "avx512f"), target_feature = "avx2"))]
    { "avx2" }
    #[cfg(all(not(target_feature = "avx512f"), not(target_feature = "avx2"), target_feature = "neon"))]
    { "neon" }
    #[cfg(all(not(target_feature = "avx512f"), not(target_feature = "avx2"), not(target_feature = "neon")))]
    { "scalar" }
}

pub fn write_schema_v2(
    out_path: &Path,
    merge_path: Option<&Path>,
    profile_name: &str,
    profile: Amendment1ProfileReport,
) -> std::io::Result<String> {
    let mut doc = if let Some(mp) = merge_path.filter(|p| p.exists()) {
        let existing = fs::read_to_string(mp)?;
        let parsed: Amendment1SchemaV2 = serde_json::from_str(&existing)
            .map_err(|e| std::io::Error::other(format!("failed to parse {}: {e}", mp.display())))?;
        if parsed.schema_version != 2 {
            return Err(std::io::Error::other(format!(
                "refusing to merge into schema_version={} (expected 2)",
                parsed.schema_version
            )));
        }
        parsed
    } else {
        Amendment1SchemaV2 {
            schema_version: 2,
            lean_xmss_upstream_rev: LEAN_XMSS_UPSTREAM_REV.to_string(),
            profiles: BTreeMap::new(),
        }
    };
    doc.lean_xmss_upstream_rev = LEAN_XMSS_UPSTREAM_REV.to_string();
    doc.profiles.insert(profile_name.to_string(), profile);

    if let Some(p) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(p)?;
    }
    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| std::io::Error::other(format!("serialize schema v2 failed: {e}")))?;
    let tmp = out_path.with_extension("json.tmp");
    fs::write(&tmp, format!("{json}\n"))?;
    #[cfg(windows)]
    if out_path.exists() {
        let _ = fs::remove_file(out_path);
    }
    fs::rename(&tmp, out_path)?;
    Ok(json)
}
