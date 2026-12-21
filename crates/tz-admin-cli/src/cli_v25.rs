//! `clap` derive argument structs for all 12 experimental V5 / v0.25 `tz-admin-cli` subcommands.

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
    #[arg(long, default_value = "validator")]
    pub role: String,
    /// Optional 80 B (Validator) or 40 B (Builder) hex or `@file`/`file:path` `pq_data`.
    #[arg(long)]
    pub pq_data: Option<String>,
    #[arg(long)]
    pub pop_leaf: Option<u32>,
    #[arg(
        long,
        default_value = "0x0000000000000000000000000000000000000000000000000000000000000000"
    )]
    pub contract_domain: String,
    #[arg(long)]
    pub bls_pk: Option<String>,
    #[arg(long)]
    pub erc8517_account: Option<u32>,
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
    #[arg(long)]
    pub slot_id: u8,
    #[arg(long, default_value_t = false)]
    pub freeze_for_handover: bool,
    #[arg(long)]
    pub transfer_id: Option<String>,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}

#[derive(Debug, Clone, Args)]
pub struct V25ImportEip8559Args {
    #[arg(long)]
    pub file: PathBuf,
    #[arg(long)]
    pub slot_id: Option<u8>,
    #[arg(long)]
    pub transfer_id: Option<String>,
    #[command(flatten)]
    pub auth: AdminAuthArgs,
    #[command(flatten)]
    pub transport: TransportArgs,
}
