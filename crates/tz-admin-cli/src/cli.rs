//! `clap` derive CLI argument and subcommand definitions for `tz-admin-cli`.

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand};
use tz_signer_http::transport::DEFAULT_TA_UUID;

#[cfg(feature = "experimental-suites")]
use crate::cli_v25::{
    V25EmergencyRecoverArgs, V25ExportEip8559Args, V25GenerateArgs, V25ImportEip8559Args,
    V25ImportValidatorArgs, V25InitArgs, V25PromoteArgs, V25RegisterArgs, V25RotatePolicyArgs,
    V25SignPopArgs, V25SlotAdminArgs,
};
#[cfg(feature = "experimental-suites")]
use crate::cli_v25_ceremony::{V25BuildWitnessArgs, V25FinalizeTreeArgs};

#[derive(Debug, Parser)]
#[command(name = "tz-admin-cli", version, about = "TrustZone Ethereum Signer Admin CLI (default BLS-only; V5 Clean-Slate PQ feature-gated)")]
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
    /// Explicit confirmation of the next XMSS admin leaf index when TA-reported `ta_next`
    /// jumps by more than `MAX_AUTO_SYNC_GAP` (4) ahead of local `.xmss-journal.json`.
    /// Accepts `<ta_next>` (single PQ signer) or repeatable `<signer_index>:<ta_next>`.
    #[arg(long = "confirm-xmss-leaf-jump")]
    pub confirm_xmss_leaf_jump: Vec<String>,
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
        #[arg(long)] pq_psk_file: Option<PathBuf>,
        #[arg(long, default_value_t = false, conflicts_with = "pq_psk_file")] pq_psk_stdin: bool,
        /// Unsafe test-only override allowing `--pq-psk-file`/`--pq-psk-stdin` without `--tee` (NEVER use in production).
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
        #[arg(long)] password_file: Option<PathBuf>,
        #[arg(long, default_value_t = false, conflicts_with = "password_file")] password_stdin: bool,
        #[arg(long)] bls_sk_file: Option<PathBuf>,
        #[arg(long)] xmss_seed_file: Option<PathBuf>,
        #[arg(long)] vrf_seed_file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)] vrf_chunk_idx: u64,
        #[arg(long)] backup: Option<PathBuf>,
        #[arg(long)] backup_x25519_sk_file: Option<PathBuf>,
        #[arg(long)] backup_pq_psk_file: Option<PathBuf>,
        #[arg(long, required_unless_present = "pq_psk_stdin", conflicts_with = "pq_psk_stdin")]
        pq_psk_file: Option<PathBuf>,
        #[arg(long, default_value_t = false, conflicts_with_all = ["pq_psk_file", "password_stdin"])]
        pq_psk_stdin: bool,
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
    /// Query experimental v0.25 boot state, governance nonce/leaves, 48-slot status, ceremony, and telemetry.
    #[cfg(feature = "experimental-suites")]
    V25Status {
        #[command(flatten)] transport: TransportArgs,
    },
    /// Query experimental v0.25 48-slot validator public keys.
    #[cfg(feature = "experimental-suites")]
    V25Pubkeys {
        #[command(flatten)] transport: TransportArgs,
    },
    /// Clean-slate V5 `CMD_INIT_V25` bootstrap or S1..S5 stage resume (self-signed over `TZ-INIT-ID-V5`).
    #[cfg(feature = "experimental-suites")]
    V25Init(V25InitArgs),
    /// Provision a V5 validator slot (`log_lifetime` 0..=16 pruned or 32 streaming ceremony).
    #[cfg(feature = "experimental-suites")]
    V25Generate(V25GenerateArgs),
    /// Promote a finalized v0.25 2^32 production ceremony into active signing state.
    #[cfg(feature = "experimental-suites")]
    V25Promote(V25PromoteArgs),
    /// Register a v0.25 validator public key with a domain-bound EIP-8483 proof of possession.
    #[cfg(feature = "experimental-suites")]
    V25Register(V25RegisterArgs),
    /// Sign Secure-World EIP-8483 Proof-of-Possession (Validator 80 B / Builder 40 B `pq_data`).
    #[cfg(feature = "experimental-suites")]
    V25SignPop(V25SignPopArgs),
    /// Permanently tombstone (disable) a V5 validator slot.
    #[cfg(feature = "experimental-suites")]
    V25Disable(V25SlotAdminArgs),
    /// Reset a V5 validator slot sticky 3-strike DPA lockout counter.
    #[cfg(feature = "experimental-suites")]
    V25ResetDpa(V25SlotAdminArgs),
    /// Rotate V5 governance admin policy, consensus policy, EpochLease, or Fixed/Orbit slot mode.
    #[cfg(feature = "experimental-suites")]
    V25RotatePolicy(V25RotatePolicyArgs),
    /// Export EIP-8559 v6 slashing/leaf handover file (with optional permanent `--freeze-for-handover`).
    #[cfg(feature = "experimental-suites")]
    V25ExportEip8559(V25ExportEip8559Args),
    /// Import EIP-8559 v6 handover file with monotonic union anti-rollback (never auto-unlocks disabled/DPA slots).
    #[cfg(feature = "experimental-suites")]
    V25ImportEip8559(V25ImportEip8559Args),
    /// Import an encrypted V5 validator key (unconditionally starts HandoverLocked until tombstone or recovery).
    #[cfg(feature = "experimental-suites")]
    V25ImportValidator(V25ImportValidatorArgs),
    /// Audited M-of-N emergency skip-ahead recovery for a HandoverLocked slot when the source board is destroyed.
    #[cfg(feature = "experimental-suites")]
    V25EmergencyRecover(V25EmergencyRecoverArgs),
    /// Drive a resumable b=32 production ceremony while capturing public level-10 roots into a `.tzr5` file.
    #[cfg(feature = "experimental-suites")]
    V25FinalizeTree(V25FinalizeTreeArgs),
    /// Offline zero-secret `.tzw5` witness builder folding a `.tzr5` file against validator `xmss_pk`.
    #[cfg(feature = "experimental-suites")]
    V25BuildWitness(V25BuildWitnessArgs),
}
