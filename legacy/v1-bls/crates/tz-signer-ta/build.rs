use optee_utee_build::{Error, TaConfig};

/// Canonical UUID for `tz-signer-ta` (must match `tz-signer-http::transport::TZ_SIGNER_TA_UUID`).
const TA_UUID: &str = "7a519e32-1220-49f0-a831-012209abcdef";

/// GlobalPlatform / OP-TEE TA header flags:
/// - `TA_FLAG_SINGLE_INSTANCE` (1 << 2): exactly one TA instance exists in Secure World.
/// - `TA_FLAG_MULTI_SESSION`   (1 << 3): allows tz-signer-http and an admin CLI to hold sessions
///   against the single instance while OP-TEE strictly serializes all invocations.
/// - `TA_FLAG_CONCURRENT`      (1 << 8): DELIBERATELY OMITTED to prevent concurrent races on
///   EIP-3076 slashing watermarks.
const TA_FLAG_SINGLE_INSTANCE: u32 = 1 << 2;
const TA_FLAG_MULTI_SESSION: u32 = 1 << 3;

fn main() -> Result<(), Error> {
    let ta_config = TaConfig::new_default_with_cargo_env(TA_UUID)?
        .ta_flags(TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION)
        // 256 KiB S-EL0 stack gives wide headroom above blst's 45 KiB scratch + worst-case
        // BeaconBlockBody* SSZ hashing frames (caught 64 KiB guard-page hit on BLOCK_V2 ALTAIR).
        .ta_stack_size(256 * 1024)
        // B-01: 12 MiB heap accommodates peak usage (4 MiB REE copy-in + 2 MiB wire decode budget
        // + ~0.5 MiB sealed state + ~0.5 MiB output buffer = ~7 MiB) with wide safety margin
        // inside 47 MiB TZDRAM.
        .ta_data_size(12 * 1024 * 1024);
    optee_utee_build::build(ta_config)
}
