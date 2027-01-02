//! `clap` derive argument structs for all 14 experimental V5 / v0.25 `tz-admin-cli` subcommands.

use std::path::PathBuf;

use clap::{ArgAction, Args};

use crate::cli::{AdminAuthArgs, TransportArgs};

#[derive(Debug, Clone, Args)]
pub struct V25InitArgs {
    #[arg(long)]
    pub gvr: String,
    #[arg(long, default_value = "0x00000000")]
    pub gfv: String,
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    #[arg(long, default_value = "mainnet")]
    pub network: String,
    #[arg(long, default_value = "mainnet")]
    pub preset: String,
    #[arg(long, default_value = "orbit")]
    pub mode: String,
    #[arg(long, default_value_t = 1)]
    pub threshold: u8,
    #[arg(long = "v25-admin-key", required = true)]
    pub v25_admin_keys: Vec<String>,
    #[arg(long, default_value_t = 0)]
    pub min_epoch: u64,
    #[arg(long, default_value_t = 100_000)]
    pub max_epoch: u64,
    #[arg(long = "fee-recipient")]
    pub fee_recipients: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub allow_any_fee_recipient: bool,
    #[arg(long, default_value_t = 60_000_000)]
    pub max_gas_limit: u64,
    #[arg(long)]
    pub capella_fork_version: Option<String>,
    #[arg(long, default_value_t = false)]
    pub allow_voluntary_exit: bool,
    #[arg(long, default_value_t = false)]
    pub allow_deposit: bool,
    #[arg(long, default_value_t = false)]
    pub allow_builder_request_auth: bool,
    #[arg(long)]
    pub genesis_time: Option<u64>,
    /// Resumable S1..S5 stage (`s1|s2|s3|s4|s5|full`).
    #[arg(long, default_value = "full")]
    pub stage: String,
    /// Optional `TZ-INIT-ID-V5` hex digest checked when resuming `P1..P4`.
    #[arg(long)]
    pub expected_init_id: Option<String>,
    /// Optional 0600 file containing 32-byte hex post-quantum PSK for `v25-import-validator`.
    #[arg(long)]
    pub pq_psk_file: Option<PathBuf>,
    /// Read optional 32-byte hex post-quantum PSK from stdin (mutually exclusive with `--pq-psk-file`).
    #[arg(long, default_value_t = false, conflicts_with = "pq_psk_file")]
    pub pq_psk_stdin: bool,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25GenerateArgs {
    #[arg(long)]
    pub slot_id: u8,
    #[arg(long, default_value_t = 8)]
    pub log_lifetime: u8,
    #[arg(long, default_value = "orbit")]
    pub mode: String,
    #[arg(long, default_value = "validator")]
    pub role: String,
    #[arg(long)]
    pub erc8517_account: Option<u32>,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25PromoteArgs {
    #[arg(long)]
    pub slot_id: u8,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25RegisterArgs {
    #[arg(long)]
    pub slot_id: u8,
    #[arg(long)]
    pub xmss_pk: String,
    #[arg(long)]
    pub bls_pk: Option<String>,
    #[arg(long)]
    pub vrf_root: Option<String>,
    #[arg(long)]
    pub proof_of_possession: String,
    #[arg(
        long,
        default_value_t = true,
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    pub xmss_root_finalized: bool,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25SignPopArgs {
    #[arg(long)]
    pub slot_id: u8,
    /// Optional 48-byte BLS pubkey (`0x...`; auto-loaded for Validator slots if omitted, required for Builder slots).
    #[arg(long)]
    pub bls_pk: Option<String>,
    #[arg(long)]
    pub pop_leaf: Option<u32>,
    /// Validator sweep threshold for EIP-8483 12/29 predeploy calldata (`32..=8192`, default `2048`).
    #[arg(long, default_value_t = 2048)]
    pub sweep_threshold: u16,
    /// Optional Lido LIP-46 `nodeOperatorId` (must be paired with `--lip46-key-index`).
    #[arg(long)]
    pub lip46_node_operator_id: Option<u64>,
    /// Optional Lido LIP-46 `keyIndex` (must be paired with `--lip46-node-operator-id`).
    #[arg(long)]
    pub lip46_key_index: Option<u64>,
    /// Optional 22-node witness for `b = 32` (`@file`/`file:path` JSON array or 440 B hex).
    #[arg(long)]
    pub upper_path: Option<String>,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25SlotAdminArgs {
    #[arg(long)]
    pub slot_id: u8,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25RotatePolicyArgs {
    #[arg(long)]
    pub slot_id: Option<u8>,
    #[arg(long)]
    pub mode: Option<String>,
    #[arg(long)]
    pub min_epoch: Option<u64>,
    #[arg(long)]
    pub max_epoch: Option<u64>,
    #[arg(long)]
    pub threshold: Option<u8>,
    #[arg(long = "v25-admin-key")]
    pub v25_admin_keys: Vec<String>,
    #[arg(long)]
    pub preset: Option<String>,
    #[arg(long = "fee-recipient")]
    pub fee_recipients: Vec<String>,
    #[arg(long)]
    pub allow_any_fee_recipient: Option<bool>,
    #[arg(long)]
    pub max_gas_limit: Option<u64>,
    #[arg(long)]
    pub capella_fork_version: Option<String>,
    #[arg(long)]
    pub allow_voluntary_exit: Option<bool>,
    #[arg(long)]
    pub allow_deposit: Option<bool>,
    #[arg(long)]
    pub allow_builder_request_auth: Option<bool>,
    #[arg(long)]
    pub genesis_time: Option<u64>,
    #[arg(long)]
    pub directory_generation: Option<u64>,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25ExportEip8559Args {
    /// Target validator slot ID (omit or pass `--all-active-slots` with `--freeze-for-handover`
    /// for whole-board atomic freeze; forbidden with `--reexport-frozen`).
    #[arg(long)]
    pub slot_id: Option<u8>,
    #[arg(long, default_value_t = false)]
    pub freeze_for_handover: bool,
    /// Freeze ALL active (`!tombstoned`) slots atomically in one native #13059 EIP-8559 v6
    /// (`attest_schema_version = "1"`) bundle.
    #[arg(long, default_value_t = false)]
    pub all_active_slots: bool,
    /// Read-only F3 idempotent re-export of a previously persisted whole-board frozen bundle
    /// (`CMD_GET_FROZEN_BUNDLE_V25`, requires `--out <path>`, requires NO `--signer`).
    #[arg(long, default_value_t = false)]
    pub reexport_frozen: bool,
    /// Target replacement board 32-byte Ed25519 `device_attest_pk` (`0x...` or 64 hex; allowed with `--freeze-for-handover`, forbidden otherwise).
    #[arg(long)]
    pub target_device_pk: Option<String>,
    /// Target replacement board `v25-status --tee` JSON file (`boot_state == "P5Sealed"`, `storage_fault == null`, canonical `device_attest_pk`; allowed with `--freeze-for-handover`, forbidden otherwise).
    #[arg(long)]
    pub target_status_file: Option<PathBuf>,
    /// Optional 32-byte non-zero handover nonce (`0x...` or 64 hex; defaults to CSPRNG when `--freeze-for-handover`, forbidden otherwise).
    #[arg(long)]
    pub target_nonce: Option<String>,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long = "signer")]
    pub signers: Vec<String>,
    #[arg(long)]
    pub nonce: Option<u64>,
    #[arg(long = "confirm-xmss-leaf-jump")]
    pub confirm_xmss_leaf_jump: Vec<String>,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25ImportEip8559Args {
    #[arg(long)]
    pub file: PathBuf,
    #[arg(long)]
    pub slot_id: Option<u8>,
    /// Import all validator entries present in a whole-board native #13059 EIP-8559 v6
    /// (`attest_schema_version = "1"`) JSON file.
    #[arg(long, default_value_t = false)]
    pub all_slots: bool,
    #[arg(long)]
    pub transfer_id: Option<String>,
    /// Optional expected 32-byte source board `device_attest_pk` (`0x...`) pre-checked before SMC.
    #[arg(long)]
    pub expected_source_device_pk: Option<String>,
    /// Explicitly allow importing an unfrozen standard EIP-8559 file into an already-unlocked slot.
    #[arg(long, default_value_t = false)]
    pub allow_unfrozen_merge: bool,
    /// Require a cryptographically verified frozen revocation tombstone (`req.require_verified_tombstone = true`).
    #[arg(long, default_value_t = false)]
    pub require_tombstone: bool,
    /// Explicit operator confirmation that the signer is stopped before importing into an active unlocked slot.
    #[arg(long, default_value_t = false)]
    pub confirm_signer_stopped: bool,
    /// Verify after import that ZERO slots remain in `HandoverLocked` state on the target TA.
    #[arg(long, default_value_t = false)]
    pub expect_all_locked_unlocked: bool,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25ImportValidatorArgs {
    #[arg(long)]
    pub slot_id: u8,
    #[arg(long, default_value_t = 8)]
    pub log_lifetime: u8,
    #[arg(long, default_value = "orbit")]
    pub mode: String,
    #[arg(long, default_value = "validator")]
    pub role: String,
    #[arg(long)]
    pub erc8517_account: Option<u32>,
    /// Optional pinned source board `device_attest_pk` (`0x...32B`) required for tombstone unlock.
    #[arg(long)]
    pub expected_source_device_pk: Option<String>,
    /// Required 0600 file containing 32-byte hex `leanXMSS` seed.
    #[arg(long)]
    pub xmss_seed_file: PathBuf,
    /// Optional 0600 file containing 32-byte hex BLS secret key (Validator role only).
    #[arg(long)]
    pub bls_sk_file: Option<PathBuf>,
    /// Optional 0600 file containing 32-byte hex `leanVRF` seed (Validator role only; zero plaintext CLI flag).
    #[arg(long)]
    pub vrf_seed_file: Option<PathBuf>,
    /// Optional 0600 file containing 32-byte hex import PQ PSK (required when TA `has_import_pq_psk == true`).
    #[arg(long)]
    pub pq_psk_file: Option<PathBuf>,
    /// Read 32-byte hex import PQ PSK from stdin (mutually exclusive with `--pq-psk-file`).
    #[arg(long, default_value_t = false, conflicts_with = "pq_psk_file")]
    pub pq_psk_stdin: bool,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25EmergencyRecoverArgs {
    #[arg(long)]
    pub slot_id: u8,
    /// Optional 32-byte hex recovery audit ID (generated randomly if omitted).
    #[arg(long)]
    pub recovery_id: Option<String>,
    /// Repeatable inclusive leaf range `FIRST:LAST` to burn (`1..=16` ranges).
    #[arg(long = "skip-range", required = true)]
    pub skip_ranges: Vec<String>,
    #[arg(long)]
    pub min_epoch: u64,
    #[arg(long)]
    pub max_epoch: u64,
    #[arg(long)]
    pub min_block_slot: Option<u64>,
    #[arg(long)]
    pub min_source_epoch: Option<u64>,
    #[arg(long)]
    pub min_target_epoch: Option<u64>,
    /// Explicit safety confirmation that the old board is permanently destroyed with no tombstone.
    #[arg(long, default_value_t = false)]
    pub confirm_dead_board_no_tombstone: bool,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25FinalizeTreeArgs {
    #[arg(long)]
    pub slot_id: u8,
    /// Authenticated `.tzr5` public level-10 roots checkpoint file (64 B header + 20 B * subtrees).
    #[arg(long)]
    pub roots_file: PathBuf,
    /// Optional companion `.tzr5v` VRF level-10 roots checkpoint file (64 B header + 40 B * subtrees;
    /// defaults to `<roots_file>.vrf` for Validator slots, forbidden for Builder slots).
    #[arg(long)]
    pub vrf_roots_file: Option<PathBuf>,
    /// Number of 256-leaf subchunks per `CMD_FINALIZE_BATCH_V25` call (`1..=64`, default `64`).
    #[arg(long, default_value_t = 64)]
    pub batch_size: u16,
    /// Optional cap on the number of `CMD_FINALIZE_BATCH_V25` calls executed in this invocation.
    #[arg(long)]
    pub max_batches: Option<u32>,
    /// Optional global subchunk stop cursor (`chunk * 4096 + subchunk`, exclusive).
    #[arg(long)]
    pub end_subchunk: Option<u32>,
    /// Automatically call read-only `CMD_EXPORT_LEVEL10_ROOTS_V25` / `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25`
    /// to backfill missing `.tzr5` / `.tzr5v` level-10 roots when the TA ceremony cursor is ahead
    /// of the local checkpoint (default `true`).
    #[arg(
        long,
        default_value_t = true,
        default_missing_value = "true",
        num_args = 0..=1,
        action = ArgAction::Set
    )]
    pub backfill_missing: bool,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25BuildWitnessArgs {
    /// Complete `.tzr5` public level-10 roots file (`64 + 2^22 * 20 = 83,886,144 B`).
    #[arg(long)]
    pub roots_file: Option<PathBuf>,
    /// Validator 40-byte `leanXMSS` v0.25 public key (`0x...80-hex`, `P || root`).
    #[arg(long)]
    pub xmss_pk: Option<String>,
    /// Output `.tzw5` witness cache root directory (writes two-level sharded `<pk>/<b0>/<b1>/<subtree>.tzw5`).
    #[arg(long)]
    pub out_dir: Option<PathBuf>,
    /// Complete `.tzr5v` public VRF level-10 roots file (`64 + 2^22 * 40 = 167,772,224 B`).
    #[arg(long)]
    pub vrf_roots_file: Option<PathBuf>,
    /// Validator 40-byte `leanVRF` Merkle root (`0x...80-hex`).
    #[arg(long)]
    pub vrf_root: Option<String>,
    /// Output `.tzvr5` VRF witness cache root directory (writes two-level sharded `<vrf_root>/<b0>/<b1>/<subtree>.tzvr5`).
    #[arg(long)]
    pub vrf_out_dir: Option<PathBuf>,
    /// Starting height-10 subtree index (`0..2^22`, default `0`).
    #[arg(long, default_value_t = 0)]
    pub start_subtree: u32,
    /// Number of consecutive height-10 subtrees (`1,024` leaves each) to materialize as witness files.
    #[arg(long)]
    pub count: Option<u32>,
    /// Optional inclusive starting leaf index (maps to `leaf_start >> 10`).
    #[arg(long)]
    pub leaf_start: Option<u32>,
    /// Optional inclusive ending leaf index (maps to `leaf_end >> 10`).
    #[arg(long)]
    pub leaf_end: Option<u32>,
    /// Offline-verify that `.tzr5` / `.tzr5v` fold to their expected roots without writing witness files.
    #[arg(long, default_value_t = false)]
    pub verify_only: bool,
}
