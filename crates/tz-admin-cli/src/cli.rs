//! `clap` derive CLI argument and subcommand definitions for `tz-admin-cli`.

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand};
use tz_signer_http::transport::DEFAULT_TA_UUID;

#[derive(Debug, Parser)]
#[command(name = "tz-admin-cli", version, about = "V4 TrustZone Post-Quantum Signer Admin CLI")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Args)]
pub struct TransportArgs {
    #[arg(long)]
    pub http_url: Option<String>,
    #[arg(long)]
    pub ca_cert: Option<PathBuf>,
    #[arg(long)]
    pub client_cert: Option<PathBuf>,
    #[arg(long)]
    pub client_key: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    pub tee: bool,
    #[arg(long, default_value = DEFAULT_TA_UUID)]
    pub ta_uuid: String,
}

#[derive(Debug, Clone, Args)]
pub struct AdminAuthArgs {
    #[arg(long = "signer", required = true)]
    pub signers: Vec<String>,
    #[arg(long)]
    pub nonce: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate Ed25519 + optional Post-Quantum leanXMSS admin keypair (mode 0600).
    AdminKeygen {
        #[arg(long)] out: PathBuf,
        #[arg(long, default_value_t = false)] pq: bool,
        #[arg(long, default_value_t = false)] force: bool,
    },
    /// One-time TA initialization (immutable chain lock, M-of-N admin set, EpochLease, optional /dev/tee0 pq_psk).
    Init {
        #[arg(long)] gvr: String,
        #[arg(long)] gfv: String,
        #[arg(long, default_value_t = 1)] chain_id: u64,
        #[arg(long, default_value = "mainnet")] network: String,
        #[arg(long, default_value = "mainnet")] preset: String,
        #[arg(long, default_value_t = 1)] threshold: u8,
        #[arg(long = "admin-key", required = true)] admin_keys: Vec<String>,
        #[arg(long, default_value_t = 0)] min_epoch: u64,
        #[arg(long, default_value_t = 100_000)] max_epoch: u64,
        #[arg(long = "fee-recipient")] fee_recipients: Vec<String>,
        #[arg(long, default_value_t = false)] allow_any_fee_recipient: bool,
        #[arg(long, default_value_t = 60_000_000)] max_gas_limit: u64,
        #[arg(long)] capella_fork_version: Option<String>,
        #[arg(long)] pq_psk: Option<String>,
        /// Unsafe test-only override allowing `--pq-psk` without `--tee` (NEVER use in production).
        #[arg(long, default_value_t = false)] allow_unsafe_remote_psk_for_tests: bool,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Generate a validator key inside Secure World + optional chunked witness pre-warming & finalization.
    Keygen {
        #[arg(long, default_value = "dual")] scheme: String,
        #[arg(
            long,
            default_value_t = true,
            default_missing_value = "true",
            num_args = 0..=1,
            action = ArgAction::Set
        )]
        with_vrf: bool,
        #[arg(long, default_value_t = false)] inline_finalize_top: bool,
        #[arg(long)] warm_cache_dir: Option<PathBuf>,
        #[arg(long = "warm-bottom-tree")] warm_bottom_trees: Vec<u16>,
        #[arg(long = "warm-vrf-chunk")] warm_vrf_chunks: Vec<u64>,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Pre-warm and verify authenticated `.tzwt`/`.tzvr` witness trees for an existing validator slot.
    Warm {
        #[arg(long)] slot_id: u16,
        #[arg(long)] cache_dir: PathBuf,
        #[arg(long = "bottom-tree")] bottom_trees: Vec<u16>,
        #[arg(long = "vrf-chunk")] vrf_chunks: Vec<u64>,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Permanently tombstone (disable) a validator slot in RPMB.
    DisableKey {
        #[arg(long)] slot_id: u16,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Reset a validator slot's sticky 3-strike DPA witness-failure lockout.
    ResetDpaLockout {
        #[arg(long)] slot_id: u16,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Sign EIP-8483 PoP (General leaf 0) and emit registration JSON + ABI calldata.
    ExportPop {
        #[arg(long)] slot_id: u16,
        #[arg(long)] cache_dir: Option<PathBuf>,
        #[arg(long)] out: Option<PathBuf>,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Import ERC-2335 BLS keystore, pq_psk-wrapped PQ/Dual key bundle, or restore encrypted vault `--backup`.
    Import {
        #[arg(long)] keystore: Option<PathBuf>,
        #[arg(long)] password: Option<String>,
        #[arg(long)] bls_sk: Option<String>,
        #[arg(long)] xmss_seed: Option<String>,
        #[arg(long)] vrf_seed: Option<String>,
        #[arg(long, default_value_t = 0)] vrf_chunk_idx: u64,
        #[arg(long)] backup: Option<PathBuf>,
        #[arg(long)] backup_x25519_sk: Option<String>,
        #[arg(long)] backup_pq_psk: Option<String>,
        #[arg(long)] pq_psk: String,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Export quantum-safe encrypted vault backup (`HKDF(X25519 || pq_psk)` AEAD).
    Backup {
        #[arg(long)] recipient_x25519_pk: String,
        #[arg(long)] out: Option<PathBuf>,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Update RPMB EpochLease `[min_epoch, max_epoch]`.
    UpdateLease {
        #[arg(long)] min_epoch: u64,
        #[arg(long)] max_epoch: u64,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Cold-board skip-ahead disaster recovery and optional 3-strike DPA lockout reset.
    SkipAheadRecover {
        #[arg(long)] slot_id: u16,
        #[arg(long)] min_epoch: u64,
        #[arg(long)] max_epoch: u64,
        #[arg(long)] min_att_leaf: Option<u32>,
        #[arg(long)] min_slot_leaf: Option<u32>,
        #[arg(long)] min_gen_leaf: Option<u32>,
        #[arg(long)] min_bid_leaf: Option<u32>,
        #[arg(long)] min_vrf_slot: Option<u64>,
        #[arg(long, default_value_t = false)] reset_dpa_strikes: bool,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Sign EIP-7044 pre-signed voluntary exit (BLS + optional PQ leanXMSS General cursor).
    PresignedExit {
        #[arg(long)] slot_id: u16,
        #[arg(long)] epoch: u64,
        #[arg(long)] validator_index: u64,
        #[arg(long)] prev_fork_version: Option<String>,
        #[arg(long)] curr_fork_version: Option<String>,
        #[arg(long, default_value_t = 0)] fork_epoch: u64,
        #[arg(long)] cache_dir: Option<PathBuf>,
        #[arg(long)] out: Option<PathBuf>,
        #[command(flatten)] auth: AdminAuthArgs,
        #[command(flatten)] transport: TransportArgs,
    },
    /// Query read-only Secure World status, EpochLease, region bounds, and validator slots.
    Status {
        #[command(flatten)] transport: TransportArgs,
    },
}
