use optee_utee_build::{Error, TaConfig};

/// Canonical UUID for `tz-signer-ta` (must match `tz_signer_wire::TZ_SIGNER_TA_UUID`).
const TA_UUID: &str = "7a519e32-1220-49f0-a831-012209abcdef";

/// GlobalPlatform / OP-TEE TA header flags:
/// - `TA_FLAG_SINGLE_INSTANCE`     (1 << 2): single TA instance in Secure World.
/// - `TA_FLAG_MULTI_SESSION`       (1 << 3): allows daemon + local `/dev/tee0` CLI sessions while
///   OP-TEE strictly serializes every invocation.
/// - `TA_FLAG_INSTANCE_KEEP_ALIVE` (1 << 4): keeps the single TA instance resident across session
///   close/reopen so a compromised REE cannot reset `IntraBootBurstGuard` or per-boot derivation
///   caps by cycling `/dev/tee0` sessions.
/// - `TA_FLAG_CONCURRENT`          (1 << 8): DELIBERATELY OMITTED to eliminate shared-state races
///   on BLS EIP-3076 watermarks, `leanXMSS` leaf regions, and VRF reveal bitmaps.
const TA_FLAG_SINGLE_INSTANCE: u32 = 1 << 2;
const TA_FLAG_MULTI_SESSION: u32 = 1 << 3;
const TA_FLAG_INSTANCE_KEEP_ALIVE: u32 = 1 << 4;

fn emit_ld_arg(arg: &str) {
    let raw_ld = std::env::var("RUSTC_LINKER")
        .map(|l| l.ends_with("ld") || l.ends_with("ld.bfd"))
        .unwrap_or(false);
    if raw_ld {
        println!("cargo:rustc-link-arg={arg}");
    } else {
        println!("cargo:rustc-link-arg=-Wl,{arg}");
    }
}

fn main() -> Result<(), Error> {
    println!("cargo:rerun-if-env-changed=RUSTC_LINKER");
    let ta_config = TaConfig::new_default_with_cargo_env(TA_UUID)?
        .ta_flags(TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE)
        // 256 KiB S-EL0 stack: comfortable headroom above blst (45 KiB scratch), V5 48-slot
        // SwmTableV5 staging, and bounded-RAM 2^32 upper_path leanXMSS signing (< 40 KiB).
        .ta_stack_size(256 * 1024)
        // 12 MiB heap inside 47 MiB TZDRAM: covers <= 2 MiB REE copy-in, postcard decode,
        // 48-slot V5 Vault/SDir/Cold (~35 KiB resident), and 64-item XMSS batch responses (~154 KiB).
        .ta_data_size(12 * 1024 * 1024);
    optee_utee_build::build(ta_config)?;

    // S-EL0 heap telemetry wrappers are ONLY linked in `v25-dev-unlocked` ELF TA builds.
    // Default (`TA_FEATURES=""`) and `experimental-suites` locked builds emit zero wrap flags.
    let v25_unlocked = std::env::var_os("CARGO_FEATURE_V25_DEV_UNLOCKED").is_some();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if v25_unlocked && target_os == "linux" {
        emit_ld_arg("--wrap=memalign");
        emit_ld_arg("--wrap=free");
    }

    Ok(())
}
