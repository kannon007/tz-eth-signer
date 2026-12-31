//! `clap` derive argument structs for `b = 32` streaming ceremony finalization (`v25-finalize-tree`)
//! and 100% offline zero-secret `.tzw5` witness generation (`v25-build-witness`).

use std::path::PathBuf;

use clap::{ArgAction, Args};

use crate::cli::TransportArgs;

#[derive(Debug, Clone, Args)]
pub struct V25FinalizeTreeArgs {
    #[arg(long)]
    pub slot_id: u8,
    /// Authenticated `.tzr5` public level-10 roots checkpoint file (64 B header + 20 B * subtrees).
    #[arg(long)]
    pub roots_file: PathBuf,
    /// Number of 256-leaf subchunks per `CMD_FINALIZE_BATCH_V25` call (`1..=64`, default `64`).
    #[arg(long, default_value_t = 64)]
    pub batch_size: u16,
    /// Optional cap on the number of `CMD_FINALIZE_BATCH_V25` calls executed in this invocation.
    #[arg(long)]
    pub max_batches: Option<u32>,
    /// Optional global subchunk stop cursor (`chunk * 4096 + subchunk`, exclusive).
    #[arg(long)]
    pub end_subchunk: Option<u32>,
    /// Automatically call read-only `CMD_EXPORT_LEVEL10_ROOTS_V25` to backfill missing `.tzr5`
    /// level-10 roots when the TA ceremony cursor is ahead of the local checkpoint (default `true`).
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
    pub roots_file: PathBuf,
    /// Validator 40-byte `leanXMSS` v0.25 public key (`0x...80-hex`, `P || root`).
    #[arg(long)]
    pub xmss_pk: String,
    /// Output `.tzw5` witness cache root directory (writes two-level sharded `<pk>/<b0>/<b1>/<subtree>.tzw5`).
    #[arg(long)]
    pub out_dir: Option<PathBuf>,
    /// Starting height-10 subtree index (`0..2^22`, default `0`).
    #[arg(long, default_value_t = 0)]
    pub start_subtree: u32,
    /// Number of consecutive height-10 subtrees (`1,024` leaves each) to materialize as `.tzw5` files.
    #[arg(long)]
    pub count: Option<u32>,
    /// Optional inclusive starting leaf index (maps to `leaf_start >> 10`).
    #[arg(long)]
    pub leaf_start: Option<u32>,
    /// Optional inclusive ending leaf index (maps to `leaf_end >> 10`).
    #[arg(long)]
    pub leaf_end: Option<u32>,
    /// Offline-verify that `.tzr5` folds to `xmss_pk.root()` without writing any `.tzw5` files.
    #[arg(long, default_value_t = false)]
    pub verify_only: bool,
}
