#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

use ed25519_dalek::SigningKey;
use tz_admin_cli::ceremony::{
    build_unsigned_bundle, combine_bundle_and_signatures, inspect_unsigned_bundle,
    sign_admin_action_direct, sign_unsigned_bundle, PartialAdminSignature, UnsignedAdminBundle,
};
use tz_admin_cli::eip2335::decrypt_keystore_json;
use tz_admin_cli::interchange::{
    format_eip3076_json, format_presigned_exit_json, parse_eip3076_json,
};
use tz_admin_cli::secrets::{
    load_secret_hex32, load_secret_string, parse_public_hex, parse_signer_spec, parse_strict_u64,
    parse_strict_u8, random_bytes_32,
};
use tz_admin_cli::transport::{HttpAdminClient, HttpTlsConfig, TaTransport};
use tz_signer_core::crypto::{encrypt_bls_key_for_import, BlsSecretKey};
use tz_signer_core::policy::{compute_admin_set_hash, PolicyState};
use tz_signer_wire::{
    AdminAction, AdminPolicy, AdminResponse, Bytes20, Bytes32, Bytes48, Fork, ForkInfo,
    GetPubkeysResponse, InitRequest, InitResponse, NetworkPreset, PolicyConfig, Root,
    StatusResponse, TaErrorCode, TaResult, Version, WireDecode, WireEncode, CMD_ADMIN,
    CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, MAX_FEE_RECIPIENT_ALLOWLIST,
};
use zeroize::Zeroizing;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_usage();
        process::exit(0);
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("tz-admin-cli {}", env!("CARGO_PKG_VERSION"));
        process::exit(0);
    }
    if args[0] == "help" {
        if let Some(sub) = args.get(1) {
            if let Err(err) = print_subcommand_help(sub) {
                eprintln!("error: {err}");
                process::exit(1);
            }
        } else {
            print_usage();
        }
        process::exit(0);
    }
    if let Err(err) = run(&args[0], &args[1..]) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn print_usage() {
    println!(
        "tz-admin-cli {} — Offline M-of-N admin ceremony, EIP-2335, mTLS & OP-TEE /dev/tee0 CLI

Global Transport Options (for dispatch subcommands):
  --http-url <http(s)://host:port>   Dispatch command via tz-signer-http
  --ca-cert <pem>                    Pin TLS CA certificate (required for https://)
  --client-cert <pem>                mTLS client certificate chain
  --client-key <pem>                 mTLS client private key
  --tee                              Dispatch directly to local OP-TEE TA via /dev/tee0 (requires --features optee)
  --ta-uuid <uuid>                   Override OP-TEE TA UUID (default: {})

Secret Input Policy (raw secrets on CLI argv are strictly forbidden):
  Every secret flag accepts ONLY: env:<VAR>, file:<PATH>, @<PATH>, or - / stdin

Subcommands (run `tz-admin-cli <subcommand> --help` for details and examples):
  admin-keygen --out <path> [--force]
  pubkey --admin-seed <src>
  status [--http-url <url> | --tee]
  pubkeys [--http-url <url> | --tee]
  init --gvr <hex32> --gfv <hex4> --threshold <M> --admin-pubkey <hex32>...
       [--preset mainnet|minimal] [--fee-recipient <hex20>...] [--allow-any-fee-recipient]
       [--max-gas-limit <u64>] [--allow-voluntary-exit] [--allow-deposit]
       [--capella-fork-version <hex4>] [--http-url <url> | --tee]
  keygen --gvr <hex32> --nonce <u64> [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  import-encrypted --gvr <hex32> --nonce <u64> --ta-import-pubkey <hex32> --bls-sk <src>
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  import-eip2335 --gvr <hex32> --nonce <u64> --ta-import-pubkey <hex32>
       --keystore <path> --password <src> [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  disable-key --gvr <hex32> --nonce <u64> --pubkey <hex48>
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  update-policy --gvr <hex32> --nonce <u64> [policy flags]
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  rotate-admin-set --gvr <hex32> --nonce <u64> --threshold <M> --admin-pubkey <hex32>...
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  rotate-import-key --gvr <hex32> --nonce <u64>
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  export-slashing --gvr <hex32> --nonce <u64> [--json-out <path>]
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  import-slashing --gvr <hex32> --nonce <u64> --interchange <path>
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  sign-presigned-exit --gvr <hex32> --nonce <u64> --pubkey <hex48> --epoch <u64>
       --validator-index <u64> [--prev-fork-version <hex4>] [--curr-fork-version <hex4>]
       [--fork-epoch <u64>] [--json-out <path>] [--signer <idx>:<src>... | --unsigned-out <path>] [transport]
  inspect-bundle --bundle <path>
  sign-bundle --bundle <path> --signer-index <idx> --admin-seed <src> [--out <path>]
  combine-sigs --bundle <path> --sig <path>... [--json-out <path>] [transport]",
        env!("CARGO_PKG_VERSION"),
        tz_signer_wire::TZ_SIGNER_TA_UUID
    );
}

fn subcommand_help_text(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "admin-keygen" => {
            "Usage: tz-admin-cli admin-keygen --out <path> [--force]\n\n\
Generate a fresh 32-byte Ed25519 admin seed using the OS CSPRNG, write it atomically with\n\
mode 0600 (refusing to overwrite an existing file unless --force is passed), and print\n\
{\"pubkey\": \"0x...\", \"seed_file\": \"<path>\"} on stdout (never printing the secret seed).\n\n\
Example:\n  tz-admin-cli admin-keygen --out ./admin0.seed"
        }
        "pubkey" => {
            "Usage: tz-admin-cli pubkey --admin-seed <src>\n\n\
Derive the 32-byte Ed25519 verifying key from an existing admin seed (env:<VAR>, file:<PATH>, @<PATH>, stdin).\n\n\
Example:\n  tz-admin-cli pubkey --admin-seed file:./admin0.seed"
        }
        "status" => {
            "Usage: tz-admin-cli status [--tee [--ta-uuid <uuid>] | --http-url <url> [--ca-cert <pem> --client-cert <pem> --client-key <pem>]]\n\n\
Query read-only TA status (initialized, GVR, import_pubkey, admin_nonce, admin_set_hash, policy).\n\n\
Example:\n  tz-admin-cli status --tee"
        }
        "pubkeys" => {
            "Usage: tz-admin-cli pubkeys [--tee [--ta-uuid <uuid>] | --http-url <url> [TLS flags]]\n\n\
List active (non-tombstoned) BLS12-381 validator public keys stored inside Secure World.\n\n\
Example:\n  tz-admin-cli pubkeys --tee"
        }
        "init" => {
            "Usage: tz-admin-cli init --gvr <hex32> --gfv <hex4> [--threshold <M>] --admin-pubkey <hex32>...\n\
       [--preset mainnet|minimal] [--fee-recipient <hex20>...] [--allow-any-fee-recipient]\n\
       [--max-gas-limit <u64>] [--allow-voluntary-exit] [--allow-deposit]\n\
       [--capella-fork-version <hex4>] [--tee | --http-url <url> [TLS flags]]\n\n\
One-time initialization of the OP-TEE TA vault and locked policy. Explicit --threshold is\n\
required when configuring >1 --admin-pubkey signers. Defaults: preset=mainnet,\n\
max-gas-limit=60000000, allow-voluntary-exit=false, allow-deposit=false.\n\n\
Example:\n  tz-admin-cli init --gvr 0x4b363db9... --gfv 0x00000000 --capella-fork-version 0x03000000 \\\n    --threshold 2 --admin-pubkey 0x<pk0> --admin-pubkey 0x<pk1> --admin-pubkey 0x<pk2> \\\n    --fee-recipient 0x<addr> --tee"
        }
        "keygen" => {
            "Usage: tz-admin-cli keygen --gvr <hex32> --nonce <u64>\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Generate a new BLS12-381 validator key strictly inside Secure World via TEE_GenerateRandom.\n\n\
Example:\n  tz-admin-cli keygen --gvr 0x4b363db9... --nonce 1 --unsigned-out keygen.bundle.json"
        }
        "import-encrypted" => {
            "Usage: tz-admin-cli import-encrypted --gvr <hex32> --nonce <u64> --ta-import-pubkey <hex32> --bls-sk <src>\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Seal a raw 32-byte BLS12-381 secret key to the TA's X25519 import_pubkey (AEAD) and import it.\n\n\
Example:\n  tz-admin-cli import-encrypted --gvr 0x... --nonce 1 --ta-import-pubkey 0x... --bls-sk file:val.hex --unsigned-out imp.json"
        }
        "import-eip2335" => {
            "Usage: tz-admin-cli import-eip2335 --gvr <hex32> --nonce <u64> --ta-import-pubkey <hex32>\n\
       --keystore <path> --password <src> [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Decrypt an official EIP-2335 v4 keystore (scrypt/pbkdf2) offline, immediately seal the BLS\n\
scalar to the TA's X25519 import_pubkey, and emit an unsigned bundle or signed command.\n\n\
Example:\n  tz-admin-cli import-eip2335 --gvr 0x... --nonce 1 --ta-import-pubkey 0x... --keystore keystore.json --password file:pw.txt --unsigned-out imp.json"
        }
        "disable-key" => {
            "Usage: tz-admin-cli disable-key --gvr <hex32> --nonce <u64> --pubkey <hex48>\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Remove a validator secret key from Secure World while permanently retaining its EIP-3076 slashing tombstone.\n\n\
Example:\n  tz-admin-cli disable-key --gvr 0x... --nonce 2 --pubkey 0x... --unsigned-out disable.json"
        }
        "update-policy" => {
            "Usage: tz-admin-cli update-policy --gvr <hex32> --nonce <u64>\n\
       [--preset mainnet|minimal] [--fee-recipient <hex20>...] [--allow-any-fee-recipient]\n\
       [--max-gas-limit <u64>] [--allow-voluntary-exit] [--allow-deposit]\n\
       [--capella-fork-version <hex4>] [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
NOTE: update-policy atomically replaces the ENTIRE locked policy configuration. Re-specify\n\
ALL desired flags (e.g. --fee-recipient, --capella-fork-version, --max-gas-limit) so no\n\
existing allowlist or EIP-7044 Capella fork version is unintentionally cleared.\n\n\
Example:\n  tz-admin-cli update-policy --gvr 0x... --nonce 3 --fee-recipient 0x... --max-gas-limit 36000000 --capella-fork-version 0x03000000 --unsigned-out pol.json"
        }
        "rotate-admin-set" => {
            "Usage: tz-admin-cli rotate-admin-set --gvr <hex32> --nonce <u64> --threshold <M> --admin-pubkey <hex32>...\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Atomically rotate the M-of-N Ed25519 admin multisig signer set (1 <= M <= N <= 7).\n\n\
Example:\n  tz-admin-cli rotate-admin-set --gvr 0x... --nonce 4 --threshold 2 --admin-pubkey 0x<pk0> --admin-pubkey 0x<pk1> --admin-pubkey 0x<pk2> --unsigned-out rot.json"
        }
        "rotate-import-key" => {
            "Usage: tz-admin-cli rotate-import-key --gvr <hex32> --nonce <u64>\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Rotate the TA's internal X25519 key-import transport keypair inside Secure World.\n\n\
Example:\n  tz-admin-cli rotate-import-key --gvr 0x... --nonce 5 --unsigned-out rot_imp.json"
        }
        "export-slashing" => {
            "Usage: tz-admin-cli export-slashing --gvr <hex32> --nonce <u64> [--json-out <path>]\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [transport]\n\n\
Export canonical EIP-3076 v5 slashing protection interchange JSON from Secure World RPMB.\n\n\
Example:\n  tz-admin-cli export-slashing --gvr 0x... --nonce 6 --signer 0:file:a0.seed --signer 1:file:a1.seed --tee --json-out slashing_export.json"
        }
        "import-slashing" => {
            "Usage: tz-admin-cli import-slashing --gvr <hex32> --nonce <u64> --interchange <path>\n\
       [--signer <idx>:<src>... | --unsigned-out <path>] [--json-out <path>] [transport]\n\n\
Monotonically merge an EIP-3076 v5 slashing protection JSON file into Secure World RPMB.\n\n\
Example:\n  tz-admin-cli import-slashing --gvr 0x... --nonce 2 --interchange slashing.json --unsigned-out imp_slashing.json"
        }
        "sign-presigned-exit" => {
            "Usage: tz-admin-cli sign-presigned-exit --gvr <hex32> --nonce <u64> --pubkey <hex48> --epoch <u64>\n\
       --validator-index <u64> [--prev-fork-version <hex4>] [--curr-fork-version <hex4>]\n\
       [--fork-epoch <u64>] [--json-out <path>] [--signer <idx>:<src>... | --unsigned-out <path>] [transport]\n\n\
Sign an EIP-7044 pre-signed voluntary exit via M-of-N admin quorum while keeping HTTP\n\
VOLUNTARY_EXIT permanently disabled. Fork flags are optional (default 0x00000000 / 0) because\n\
the TA mandates and pins its sealed Capella fork version. Emits strict Beacon API /\n\
Lido Validator Ejector SignedVoluntaryExit JSON (mode 0600 when --json-out is used).\n\n\
Example:\n  tz-admin-cli sign-presigned-exit --gvr 0x... --nonce 7 --pubkey 0x... --epoch 269568 --validator-index 12345 --unsigned-out exit.bundle.json"
        }
        "inspect-bundle" => {
            "Usage: tz-admin-cli inspect-bundle --bundle <path>\n\n\
Verify an unsigned ceremony bundle's V3 domain and digest and display all decoded action fields.\n\n\
Example:\n  tz-admin-cli inspect-bundle --bundle keygen.bundle.json"
        }
        "sign-bundle" => {
            "Usage: tz-admin-cli sign-bundle --bundle <path> --signer-index <idx> --admin-seed <src> [--out <path>]\n\n\
Verify and print decoded bundle fields to stderr, then sign with one offline co-signer key.\n\n\
Example:\n  tz-admin-cli sign-bundle --bundle keygen.bundle.json --signer-index 0 --admin-seed file:admin0.seed --out sig0.json"
        }
        "combine-sigs" => {
            "Usage: tz-admin-cli combine-sigs --bundle <path> --sig <path>... [--json-out <path>] [transport]\n\n\
Combine verified M-of-N partial signatures with the bundle and dispatch over --tee or --http-url.\n\n\
Example:\n  tz-admin-cli combine-sigs --bundle keygen.bundle.json --sig sig0.json --sig sig1.json --tee"
        }
        _ => return None,
    })
}

fn print_subcommand_help(cmd: &str) -> Result<(), String> {
    match subcommand_help_text(cmd) {
        Some(text) => {
            println!("{text}");
            Ok(())
        }
        None => Err(format!("unknown subcommand '{cmd}' (run --help)")),
    }
}

fn format_ta_error(context: &str, code: TaErrorCode) -> String {
    let hint = match code {
        TaErrorCode::NotInitialized => {
            "run `tz-admin-cli init` first to initialize the TA vault and policy"
        }
        TaErrorCode::AlreadyInitialized => {
            "TA vault is already initialized; use `update-policy` or `rotate-admin-set` to mutate"
        }
        TaErrorCode::InvalidAdminNonce => {
            "check `tz-admin-cli status` and pass `--nonce <admin_nonce + 1>`"
        }
        TaErrorCode::UnauthorizedAdmin => {
            "verify `--gvr`, `--signer-index`, admin seed keys, and quorum >= admin_threshold"
        }
        TaErrorCode::InvalidPolicy => {
            "verify policy flags (for `sign-presigned-exit`, ensure `--capella-fork-version` is pinned in TA policy)"
        }
        TaErrorCode::KeyNotFound => {
            "validator public key is absent or already disabled; check `tz-admin-cli pubkeys`"
        }
        TaErrorCode::KeyCapacityExceeded => {
            "maximum validator or slashing record capacity reached for this TA build"
        }
        TaErrorCode::InvalidKeyMaterial => {
            "check `--ta-import-pubkey` matches `status.import_pubkey`, `--nonce` matches, and BLS key is canonical"
        }
        TaErrorCode::GenesisValidatorsRootMismatch => {
            "payload or interchange `genesis_validators_root` does not match the TA's locked GVR"
        }
        TaErrorCode::UnsupportedInterchangeVersion => {
            "EIP-3076 interchange file must have `interchange_format_version` == \"5\""
        }
        TaErrorCode::StorageFailure => {
            "OP-TEE RPMB storage commit or integrity check failed; inspect Secure World UART logs"
        }
        TaErrorCode::WireDecodeFailed => {
            "binary wire payload rejected by TA decoder (check payload bounds and CLI/TA version)"
        }
        TaErrorCode::InternalError => {
            "unexpected internal error inside Secure World TA; inspect UART logs"
        }
    };
    format!("{context}: {code:?} ({hint})")
}

fn warn_policy_footguns(cmd_name: &str, policy: &PolicyConfig) {
    if !policy.allow_any_fee_recipient && policy.fee_recipient_allowlist.is_empty() {
        eprintln!(
            "WARNING ({cmd_name}): fee_recipient_allowlist is empty and --allow-any-fee-recipient is false; MEV-Boost/builder registrations will be rejected with HTTP 403."
        );
    }
    if policy.capella_fork_version.is_none() {
        eprintln!(
            "WARNING ({cmd_name}): --capella-fork-version is unset; offline sign-presigned-exit will be rejected until EIP-7044 Capella fork version is pinned."
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptsMode {
    TransportOnly,
    TransportAndJsonOut,
    FullAdmin,
}

#[derive(Default)]
struct DispatchOpts {
    http_url: Option<String>,
    tls: HttpTlsConfig,
    use_tee: bool,
    ta_uuid: Option<String>,
    unsigned_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
    signers: Vec<(u8, Zeroizing<[u8; 32]>)>,
}

impl DispatchOpts {
    fn try_parse_common(
        &mut self,
        args: &[String],
        i: &mut usize,
        mode: OptsMode,
    ) -> Result<bool, String> {
        match args[*i].as_str() {
            "--http-url" => {
                self.http_url = Some(next_arg(args, i, "--http-url")?);
                Ok(true)
            }
            "--ca-cert" => {
                self.tls.ca_cert_path = Some(PathBuf::from(next_arg(args, i, "--ca-cert")?));
                Ok(true)
            }
            "--client-cert" => {
                self.tls.client_cert_path =
                    Some(PathBuf::from(next_arg(args, i, "--client-cert")?));
                Ok(true)
            }
            "--client-key" => {
                self.tls.client_key_path = Some(PathBuf::from(next_arg(args, i, "--client-key")?));
                Ok(true)
            }
            "--tee" => {
                self.use_tee = true;
                *i += 1;
                Ok(true)
            }
            "--ta-uuid" => {
                self.ta_uuid = Some(next_arg(args, i, "--ta-uuid")?);
                Ok(true)
            }
            "--unsigned-out" if mode == OptsMode::FullAdmin => {
                self.unsigned_out = Some(PathBuf::from(next_arg(args, i, "--unsigned-out")?));
                Ok(true)
            }
            "--json-out" if mode != OptsMode::TransportOnly => {
                self.json_out = Some(PathBuf::from(next_arg(args, i, "--json-out")?));
                Ok(true)
            }
            "--signer" if mode == OptsMode::FullAdmin => {
                let spec = next_arg(args, i, "--signer")?;
                self.signers.push(parse_signer_spec(&spec)?);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn has_transport(&self) -> bool {
        self.http_url.is_some() || self.use_tee
    }

    fn open_transport(&self) -> Result<Box<dyn TaTransport>, String> {
        if self.use_tee && self.http_url.is_some() {
            return Err("specify either --tee or --http-url, not both".to_string());
        }
        if self.use_tee {
            #[cfg(feature = "optee")]
            {
                let t = match &self.ta_uuid {
                    Some(u) => tz_admin_cli::transport::optee::OpteeDirectTransport::open_uuid(u)?,
                    None => tz_admin_cli::transport::optee::OpteeDirectTransport::open_default()?,
                };
                Ok(Box::new(t))
            }
            #[cfg(not(feature = "optee"))]
            {
                Err(
                    "--tee requires compiling tz-admin-cli with --features optee on an OP-TEE Linux host"
                        .to_string(),
                )
            }
        } else if let Some(ref url) = self.http_url {
            Ok(Box::new(HttpAdminClient::new(url, &self.tls)?))
        } else {
            Err("no transport specified (--http-url or --tee)".to_string())
        }
    }
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    if *i + 1 >= args.len() {
        return Err(format!("missing value for {flag}"));
    }
    let val = args[*i + 1].clone();
    *i += 2;
    Ok(val)
}

fn run(cmd: &str, args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return print_subcommand_help(cmd);
    }
    match cmd {
        "admin-keygen" => cmd_admin_keygen(args),
        "pubkey" => cmd_pubkey(args),
        "status" => cmd_status(args),
        "pubkeys" => cmd_pubkeys(args),
        "init" => cmd_init(args),
        "keygen" => cmd_admin_simple(args, "keygen", |_, _| Ok(AdminAction::GenerateKey)),
        "rotate-import-key" => cmd_admin_simple(args, "rotate-import-key", |_, _| {
            Ok(AdminAction::RotateImportKey)
        }),
        "export-slashing" => cmd_admin_simple(args, "export-slashing", |_, _| {
            Ok(AdminAction::ExportSlashingWatermarks)
        }),
        "import-encrypted" => cmd_import_encrypted(args),
        "import-eip2335" => cmd_import_eip2335(args),
        "disable-key" => cmd_disable_key(args),
        "update-policy" => cmd_update_policy(args),
        "rotate-admin-set" => cmd_rotate_admin_set(args),
        "import-slashing" => cmd_import_slashing(args),
        "sign-presigned-exit" => cmd_sign_presigned_exit(args),
        "inspect-bundle" => cmd_inspect_bundle(args),
        "sign-bundle" => cmd_sign_bundle(args),
        "combine-sigs" => cmd_combine_sigs(args),
        other => Err(format!("unknown subcommand '{other}' (run --help)")),
    }
}

fn cmd_admin_keygen(args: &[String]) -> Result<(), String> {
    let mut out_path: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => out_path = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            "--force" => {
                force = true;
                i += 1;
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let path = out_path.ok_or_else(|| "missing --out <path>".to_string())?;
    // CR3-02: Use symlink_metadata() so dangling symlinks are never overwritten without --force.
    if !force && path.symlink_metadata().is_ok() {
        return Err(format!(
            "refusing to overwrite existing admin seed file '{}' (pass --force to overwrite)",
            path.display()
        ));
    }
    let seed = random_bytes_32()?;
    let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    // CR3-01: Encode hex directly into a fixed Zeroizing stack buffer (zero unzeroized heap String).
    let mut seed_hex = Zeroizing::new([0u8; 65]);
    hex::encode_to_slice(seed.as_slice(), &mut seed_hex[..64])
        .map_err(|e| format!("failed to hex-encode admin seed: {e}"))?;
    seed_hex[64] = b'\n';
    write_private_file_atomic(&path, seed_hex.as_slice())?;
    drop(seed_hex);
    drop(seed);
    let out = serde_json::json!({
        "pubkey": format!("0x{}", hex::encode(pk)),
        "seed_file": path.display().to_string(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_pubkey(args: &[String]) -> Result<(), String> {
    let mut seed_spec: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--admin-seed" => seed_spec = Some(next_arg(args, &mut i, "--admin-seed")?),
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let spec = seed_spec.ok_or_else(|| "missing --admin-seed <src>".to_string())?;
    let seed = load_secret_hex32(&spec, "admin-seed")?;
    let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    println!("0x{}", hex::encode(pk));
    Ok(())
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if !opts.try_parse_common(args, &mut i, OptsMode::TransportOnly)? {
            return Err(format!("unexpected flag '{}'", args[i]));
        }
    }
    if opts.use_tee && opts.http_url.is_some() {
        return Err("specify either --tee or --http-url, not both".to_string());
    }
    if opts.use_tee {
        let mut transport = opts.open_transport()?;
        let resp_bytes = transport.invoke_framed(CMD_GET_STATUS, &[])?;
        let resp = TaResult::<StatusResponse>::from_framed_bytes(&resp_bytes)
            .map_err(|e| format!("decode StatusResponse failed: {e:?}"))?;
        match resp {
            TaResult::Ok(st) => {
                let json = format_status_json(&st)?;
                println!("{json}");
                Ok(())
            }
            TaResult::Err(code) => Err(format_ta_error("TA CMD_GET_STATUS error", code)),
        }
    } else if let Some(ref url) = opts.http_url {
        let client = HttpAdminClient::new(url, &opts.tls)?;
        println!("{}", client.get_status_json()?);
        Ok(())
    } else {
        Err("status requires --http-url <url> or --tee".to_string())
    }
}

fn cmd_pubkeys(args: &[String]) -> Result<(), String> {
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if !opts.try_parse_common(args, &mut i, OptsMode::TransportOnly)? {
            return Err(format!("unexpected flag '{}'", args[i]));
        }
    }
    if opts.use_tee && opts.http_url.is_some() {
        return Err("specify either --tee or --http-url, not both".to_string());
    }
    if opts.use_tee {
        let mut transport = opts.open_transport()?;
        let resp_bytes = transport.invoke_framed(CMD_GET_PUBKEYS, &[])?;
        let resp = TaResult::<GetPubkeysResponse>::from_framed_bytes(&resp_bytes)
            .map_err(|e| format!("decode GetPubkeysResponse failed: {e:?}"))?;
        match resp {
            TaResult::Ok(pks) => {
                let hexes: Vec<String> = pks
                    .pubkeys
                    .iter()
                    .map(|k| format!("0x{}", hex::encode(k)))
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&hexes).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            TaResult::Err(code) => Err(format_ta_error("TA CMD_GET_PUBKEYS error", code)),
        }
    } else if let Some(ref url) = opts.http_url {
        let client = HttpAdminClient::new(url, &opts.tls)?;
        println!("{}", client.get_pubkeys_json()?);
        Ok(())
    } else {
        Err("pubkeys requires --http-url <url> or --tee".to_string())
    }
}

fn parse_policy_flags(
    args: &[String],
    i: &mut usize,
    policy: &mut PolicyConfig,
) -> Result<bool, String> {
    match args[*i].as_str() {
        "--preset" => {
            let v = next_arg(args, i, "--preset")?;
            policy.preset = match v.to_ascii_lowercase().as_str() {
                "mainnet" => NetworkPreset::Mainnet,
                "minimal" => NetworkPreset::Minimal,
                _ => {
                    return Err(format!(
                        "invalid --preset '{v}' (expected mainnet or minimal)"
                    ))
                }
            };
            Ok(true)
        }
        "--fee-recipient" => {
            if policy.fee_recipient_allowlist.len() >= MAX_FEE_RECIPIENT_ALLOWLIST {
                return Err(format!(
                    "--fee-recipient allowlist exceeds maximum {MAX_FEE_RECIPIENT_ALLOWLIST} entries"
                ));
            }
            let v = next_arg(args, i, "--fee-recipient")?;
            let addr: Bytes20 = parse_public_hex(&v, "fee-recipient")?;
            policy.fee_recipient_allowlist.push(addr);
            Ok(true)
        }
        "--allow-any-fee-recipient" => {
            policy.allow_any_fee_recipient = true;
            *i += 1;
            Ok(true)
        }
        "--max-gas-limit" => {
            let v = next_arg(args, i, "--max-gas-limit")?;
            policy.max_gas_limit = parse_strict_u64(&v, "--max-gas-limit")?;
            Ok(true)
        }
        "--allow-voluntary-exit" => {
            policy.allow_voluntary_exit = true;
            *i += 1;
            Ok(true)
        }
        "--allow-deposit" => {
            policy.allow_deposit = true;
            *i += 1;
            Ok(true)
        }
        "--capella-fork-version" => {
            let v = next_arg(args, i, "--capella-fork-version")?;
            policy.capella_fork_version = Some(parse_public_hex::<4>(&v, "capella-fork-version")?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut gfv: Option<Version> = None;
    let mut threshold: Option<u8> = None;
    let mut signers: Vec<Bytes32> = Vec::new();
    let mut policy = PolicyConfig::default();
    let mut opts = DispatchOpts::default();

    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::TransportOnly)?
            || parse_policy_flags(args, &mut i, &mut policy)?
        {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--gfv" => gfv = Some(parse_public_hex(&next_arg(args, &mut i, "--gfv")?, "gfv")?),
            "--threshold" => {
                threshold = Some(parse_strict_u8(
                    &next_arg(args, &mut i, "--threshold")?,
                    "--threshold",
                )?);
            }
            "--admin-pubkey" => {
                signers.push(parse_public_hex(
                    &next_arg(args, &mut i, "--admin-pubkey")?,
                    "admin-pubkey",
                )?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }

    let threshold = match threshold {
        Some(t) => t,
        None if signers.len() > 1 => {
            return Err(
                "explicit --threshold <M> is required when configuring multiple --admin-pubkey signers"
                    .to_string(),
            );
        }
        None => 1,
    };

    PolicyState::validate_policy_config(&policy)
        .map_err(|e| format!("invalid initial_policy: {e}"))?;
    warn_policy_footguns("init", &policy);
    let req = InitRequest {
        genesis_validators_root: gvr.ok_or_else(|| "missing --gvr".to_string())?,
        genesis_fork_version: gfv.ok_or_else(|| "missing --gfv".to_string())?,
        admin_policy: AdminPolicy { threshold, signers },
        initial_policy: policy,
    };
    PolicyState::validate_admin_policy(&req.admin_policy)
        .map_err(|e| format!("invalid admin_policy: {e}"))?;
    let admin_set_hash = compute_admin_set_hash(&req.admin_policy);

    let framed = req.to_framed_bytes();
    if opts.has_transport() {
        let mut transport = opts.open_transport()?;
        let resp_bytes = transport.invoke_framed(CMD_INIT, &framed)?;
        let resp = TaResult::<InitResponse>::from_framed_bytes(&resp_bytes)
            .map_err(|e| format!("decode InitResponse failed: {e:?}"))?;
        match resp {
            TaResult::Ok(r) => {
                let out = serde_json::json!({
                    "ok": true,
                    "genesis_validators_root": format!("0x{}", hex::encode(r.genesis_validators_root)),
                    "admin_nonce": r.admin_nonce,
                    "admin_set_hash": format!("0x{}", hex::encode(admin_set_hash)),
                    "import_pubkey": format!("0x{}", hex::encode(r.import_pubkey)),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            TaResult::Err(code) => Err(format_ta_error("TA CMD_INIT error", code)),
        }
    } else {
        println!("{}", hex::encode(framed));
        Ok(())
    }
}

fn cmd_admin_simple<F>(args: &[String], summary: &str, build_action: F) -> Result<(), String>
where
    F: FnOnce(&Root, u64) -> Result<AdminAction, String>,
{
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let action = build_action(&gvr, nonce)?;
    finalize_admin_action(&gvr, nonce, action, summary, &opts)
}

fn cmd_import_encrypted(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut ta_import_pk: Option<Bytes32> = None;
    let mut bls_sk_spec: Option<String> = None;
    let mut opts = DispatchOpts::default();

    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            "--ta-import-pubkey" => {
                ta_import_pk = Some(parse_public_hex(
                    &next_arg(args, &mut i, "--ta-import-pubkey")?,
                    "ta-import-pubkey",
                )?);
            }
            "--bls-sk" => bls_sk_spec = Some(next_arg(args, &mut i, "--bls-sk")?),
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let ta_pk = ta_import_pk.ok_or_else(|| "missing --ta-import-pubkey".to_string())?;
    let bls_sk = load_secret_hex32(
        &bls_sk_spec.ok_or_else(|| "missing --bls-sk <src>".to_string())?,
        "bls-sk",
    )?;
    // CR1-08: Pre-validate canonical BLS12-381 scalar locally before offline M-of-N sealing.
    let validated_bls = BlsSecretKey::from_bytes(&bls_sk)
        .map_err(|e| format!("invalid BLS12-381 secret key: {e}"))?;
    drop(validated_bls);
    let eph_sk = random_bytes_32()?;
    let (ephemeral_pubkey, ciphertext) =
        encrypt_bls_key_for_import(&eph_sk, &ta_pk, &gvr, nonce, &bls_sk)
            .map_err(|e| format!("X25519+ChaCha20-Poly1305 encryption failed: {e}"))?;
    drop(bls_sk);
    drop(eph_sk);

    finalize_admin_action(
        &gvr,
        nonce,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey,
            ciphertext,
        },
        "import-encrypted",
        &opts,
    )
}

fn cmd_import_eip2335(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut ta_import_pk: Option<Bytes32> = None;
    let mut keystore_path: Option<PathBuf> = None;
    let mut password_spec: Option<String> = None;
    let mut opts = DispatchOpts::default();

    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            "--ta-import-pubkey" => {
                ta_import_pk = Some(parse_public_hex(
                    &next_arg(args, &mut i, "--ta-import-pubkey")?,
                    "ta-import-pubkey",
                )?);
            }
            "--keystore" => {
                keystore_path = Some(PathBuf::from(next_arg(args, &mut i, "--keystore")?));
            }
            "--password" => password_spec = Some(next_arg(args, &mut i, "--password")?),
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let ta_pk = ta_import_pk.ok_or_else(|| "missing --ta-import-pubkey".to_string())?;
    let ks_path = keystore_path.ok_or_else(|| "missing --keystore <path>".to_string())?;
    let pw = load_secret_string(
        &password_spec.ok_or_else(|| "missing --password <src>".to_string())?,
        "keystore-password",
    )?;
    let ks_json = fs::read_to_string(&ks_path)
        .map_err(|e| format!("failed to read keystore '{}': {e}", ks_path.display()))?;
    let decrypted = decrypt_keystore_json(&ks_json, &pw)?;
    drop(pw);

    let eph_sk = random_bytes_32()?;
    let (ephemeral_pubkey, ciphertext) =
        encrypt_bls_key_for_import(&eph_sk, &ta_pk, &gvr, nonce, &decrypted.secret_key)
            .map_err(|e| format!("X25519+ChaCha20-Poly1305 encryption failed: {e}"))?;
    let summary = format!("import-eip2335:0x{}", hex::encode(decrypted.pubkey));
    drop(decrypted);
    drop(eph_sk);

    finalize_admin_action(
        &gvr,
        nonce,
        AdminAction::ImportEncryptedKey {
            ephemeral_pubkey,
            ciphertext,
        },
        &summary,
        &opts,
    )
}

fn cmd_disable_key(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut pubkey: Option<Bytes48> = None;
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            "--pubkey" => {
                pubkey = Some(parse_public_hex(
                    &next_arg(args, &mut i, "--pubkey")?,
                    "pubkey",
                )?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let pk = pubkey.ok_or_else(|| "missing --pubkey".to_string())?;
    finalize_admin_action(
        &gvr,
        nonce,
        AdminAction::DisableKey { pubkey: pk },
        &format!("disable-key:0x{}", hex::encode(pk)),
        &opts,
    )
}

fn cmd_update_policy(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut policy = PolicyConfig::default();
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)?
            || parse_policy_flags(args, &mut i, &mut policy)?
        {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    PolicyState::validate_policy_config(&policy).map_err(|e| format!("invalid policy: {e}"))?;
    warn_policy_footguns("update-policy", &policy);
    finalize_admin_action(
        &gvr,
        nonce,
        AdminAction::UpdatePolicy(policy),
        "update-policy",
        &opts,
    )
}

fn cmd_rotate_admin_set(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut threshold: Option<u8> = None;
    let mut signers: Vec<Bytes32> = Vec::new();
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            "--threshold" => {
                threshold = Some(parse_strict_u8(
                    &next_arg(args, &mut i, "--threshold")?,
                    "--threshold",
                )?);
            }
            "--admin-pubkey" => {
                signers.push(parse_public_hex(
                    &next_arg(args, &mut i, "--admin-pubkey")?,
                    "admin-pubkey",
                )?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let threshold = threshold.ok_or_else(|| "missing required --threshold <M>".to_string())?;
    let new_policy = AdminPolicy { threshold, signers };
    PolicyState::validate_admin_policy(&new_policy)
        .map_err(|e| format!("invalid new admin policy: {e}"))?;
    let summary = format!(
        "rotate-admin-set:{}-of-{}",
        new_policy.threshold,
        new_policy.signers.len()
    );
    finalize_admin_action(
        &gvr,
        nonce,
        AdminAction::RotateAdminSet(new_policy),
        &summary,
        &opts,
    )
}

fn cmd_import_slashing(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut interchange_path: Option<PathBuf> = None;
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            "--interchange" => {
                interchange_path = Some(PathBuf::from(next_arg(args, &mut i, "--interchange")?));
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let path = interchange_path.ok_or_else(|| "missing --interchange <path>".to_string())?;
    let json = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read interchange '{}': {e}", path.display()))?;
    let data = parse_eip3076_json(&json)?;
    if data.genesis_validators_root != gvr {
        return Err(format!(
            "interchange genesis_validators_root (0x{}) does not match --gvr (0x{})",
            hex::encode(data.genesis_validators_root),
            hex::encode(gvr)
        ));
    }
    finalize_admin_action(
        &gvr,
        nonce,
        AdminAction::ImportSlashingInterchange(data),
        "import-slashing",
        &opts,
    )
}

fn cmd_sign_presigned_exit(args: &[String]) -> Result<(), String> {
    let mut gvr: Option<Root> = None;
    let mut nonce: Option<u64> = None;
    let mut pubkey: Option<Bytes48> = None;
    let mut epoch: Option<u64> = None;
    let mut validator_index: Option<u64> = None;
    let mut prev_fv: Option<Version> = None;
    let mut curr_fv: Option<Version> = None;
    let mut fork_epoch: Option<u64> = None;
    let mut opts = DispatchOpts::default();

    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::FullAdmin)? {
            continue;
        }
        match args[i].as_str() {
            "--gvr" => gvr = Some(parse_public_hex(&next_arg(args, &mut i, "--gvr")?, "gvr")?),
            "--nonce" => {
                nonce = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--nonce")?,
                    "--nonce",
                )?);
            }
            "--pubkey" => {
                pubkey = Some(parse_public_hex(
                    &next_arg(args, &mut i, "--pubkey")?,
                    "pubkey",
                )?);
            }
            "--epoch" => {
                epoch = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--epoch")?,
                    "--epoch",
                )?);
            }
            "--validator-index" => {
                validator_index = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--validator-index")?,
                    "--validator-index",
                )?);
            }
            "--prev-fork-version" => {
                prev_fv = Some(parse_public_hex(
                    &next_arg(args, &mut i, "--prev-fork-version")?,
                    "prev-fork-version",
                )?);
            }
            "--curr-fork-version" => {
                curr_fv = Some(parse_public_hex(
                    &next_arg(args, &mut i, "--curr-fork-version")?,
                    "curr-fork-version",
                )?);
            }
            "--fork-epoch" => {
                fork_epoch = Some(parse_strict_u64(
                    &next_arg(args, &mut i, "--fork-epoch")?,
                    "--fork-epoch",
                )?);
            }
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let gvr = gvr.ok_or_else(|| "missing --gvr".to_string())?;
    let nonce = nonce.ok_or_else(|| "missing --nonce".to_string())?;
    let pubkey = pubkey.ok_or_else(|| "missing --pubkey".to_string())?;
    let epoch = epoch.ok_or_else(|| "missing --epoch".to_string())?;
    let validator_index = validator_index.ok_or_else(|| "missing --validator-index".to_string())?;
    let previous_version = prev_fv.unwrap_or([0u8; 4]);
    let current_version = curr_fv.unwrap_or([0u8; 4]);
    let fork_epoch = fork_epoch.unwrap_or(0);

    let action = AdminAction::SignPreSignedExit {
        pubkey,
        epoch,
        validator_index,
        fork_info: ForkInfo {
            fork: Fork {
                previous_version,
                current_version,
                epoch: fork_epoch,
            },
            genesis_validators_root: gvr,
        },
    };
    finalize_admin_action(
        &gvr,
        nonce,
        action,
        &format!("sign-presigned-exit:val={validator_index},epoch={epoch}"),
        &opts,
    )
}

fn cmd_inspect_bundle(args: &[String]) -> Result<(), String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle_path = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read bundle '{}': {e}", path.display()))?;
    let bundle: UnsignedAdminBundle =
        serde_json::from_str(&raw).map_err(|e| format!("invalid bundle JSON: {e}"))?;
    let report = inspect_unsigned_bundle(&bundle)?;
    print!("{report}");
    Ok(())
}

fn cmd_sign_bundle(args: &[String]) -> Result<(), String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut signer_index: Option<u8> = None;
    let mut seed_spec: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle_path = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--signer-index" => {
                signer_index = Some(parse_strict_u8(
                    &next_arg(args, &mut i, "--signer-index")?,
                    "--signer-index",
                )?);
            }
            "--admin-seed" => seed_spec = Some(next_arg(args, &mut i, "--admin-seed")?),
            "--out" => out_path = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    let idx = signer_index.ok_or_else(|| "missing --signer-index <idx>".to_string())?;
    let seed = load_secret_hex32(
        &seed_spec.ok_or_else(|| "missing --admin-seed <src>".to_string())?,
        "admin-seed",
    )?;
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read bundle '{}': {e}", path.display()))?;
    let bundle: UnsignedAdminBundle =
        serde_json::from_str(&raw).map_err(|e| format!("invalid bundle JSON: {e}"))?;
    // LR-FW-01 / FW-02: Always verify domain + decode canonical raw_action_hex and render all
    // security-critical fields on stderr (never trusting unauthenticated action_summary).
    let audit = inspect_unsigned_bundle(&bundle)?;
    eprint!("{audit}");
    let partial = sign_unsigned_bundle(&bundle, idx, &seed)?;
    let out_json = serde_json::to_string_pretty(&partial).map_err(|e| e.to_string())?;
    if let Some(p) = out_path {
        write_private_file_atomic(&p, format!("{out_json}\n").as_bytes())?;
    } else {
        println!("{out_json}");
    }
    Ok(())
}

fn cmd_combine_sigs(args: &[String]) -> Result<(), String> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut sig_paths: Vec<PathBuf> = Vec::new();
    let mut opts = DispatchOpts::default();
    let mut i = 0;
    while i < args.len() {
        if opts.try_parse_common(args, &mut i, OptsMode::TransportAndJsonOut)? {
            continue;
        }
        match args[i].as_str() {
            "--bundle" => bundle_path = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--sig" => sig_paths.push(PathBuf::from(next_arg(args, &mut i, "--sig")?)),
            other => return Err(format!("unexpected flag '{other}'")),
        }
    }
    let path = bundle_path.ok_or_else(|| "missing --bundle <path>".to_string())?;
    if sig_paths.is_empty() {
        return Err("missing at least one --sig <path>".to_string());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read bundle '{}': {e}", path.display()))?;
    let bundle: UnsignedAdminBundle =
        serde_json::from_str(&raw).map_err(|e| format!("invalid bundle JSON: {e}"))?;
    let mut partials = Vec::with_capacity(sig_paths.len());
    for sp in &sig_paths {
        let s_raw = fs::read_to_string(sp)
            .map_err(|e| format!("failed to read partial sig '{}': {e}", sp.display()))?;
        let p: PartialAdminSignature = serde_json::from_str(&s_raw)
            .map_err(|e| format!("invalid partial sig JSON '{}': {e}", sp.display()))?;
        partials.push(p);
    }
    let framed = combine_bundle_and_signatures(&bundle, &partials)?;
    dispatch_or_print_admin(&framed, &opts)
}

fn finalize_admin_action(
    gvr: &Root,
    nonce: u64,
    action: AdminAction,
    summary: &str,
    opts: &DispatchOpts,
) -> Result<(), String> {
    if let Some(ref out_path) = opts.unsigned_out {
        if !opts.signers.is_empty() || opts.has_transport() {
            return Err(
                "--unsigned-out cannot be combined with --signer or --http-url/--tee".to_string(),
            );
        }
        let bundle = build_unsigned_bundle(gvr, nonce, &action, summary);
        let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
        write_private_file_atomic(out_path, format!("{json}\n").as_bytes())?;
        println!("{json}");
        return Ok(());
    }
    if opts.signers.is_empty() {
        return Err(
            "provide either --unsigned-out <path> (air-gapped ceremony) or >=1 --signer <idx>:<src>"
                .to_string(),
        );
    }
    let framed = sign_admin_action_direct(gvr, nonce, action, &opts.signers)?;
    dispatch_or_print_admin(&framed, opts)
}

fn dispatch_or_print_admin(framed: &[u8], opts: &DispatchOpts) -> Result<(), String> {
    if !opts.has_transport() {
        println!("{}", hex::encode(framed));
        return Ok(());
    }
    let mut transport = opts.open_transport()?;
    let resp_bytes = transport.invoke_framed(CMD_ADMIN, framed)?;
    let resp = TaResult::<AdminResponse>::from_framed_bytes(&resp_bytes)
        .map_err(|e| format!("decode AdminResponse failed: {e:?}"))?;
    match resp {
        TaResult::Err(code) => Err(format_ta_error("TA CMD_ADMIN error", code)),
        TaResult::Ok(ar) => {
            let output_json = match ar {
                AdminResponse::KeyGenerated { pubkey } => serde_json::to_string_pretty(
                    &serde_json::json!({ "action": "KeyGenerated", "pubkey": format!("0x{}", hex::encode(pubkey)) }),
                )
                .map_err(|e| e.to_string())?,
                AdminResponse::KeyImported { pubkey } => serde_json::to_string_pretty(
                    &serde_json::json!({ "action": "KeyImported", "pubkey": format!("0x{}", hex::encode(pubkey)) }),
                )
                .map_err(|e| e.to_string())?,
                AdminResponse::KeyDisabled { pubkey } => serde_json::to_string_pretty(
                    &serde_json::json!({ "action": "KeyDisabled", "pubkey": format!("0x{}", hex::encode(pubkey)) }),
                )
                .map_err(|e| e.to_string())?,
                AdminResponse::PolicyUpdated => {
                    serde_json::to_string_pretty(&serde_json::json!({ "action": "PolicyUpdated" }))
                        .map_err(|e| e.to_string())?
                }
                AdminResponse::InterchangeImported {
                    contains_slashable_data,
                } => serde_json::to_string_pretty(&serde_json::json!({
                    "action": "InterchangeImported",
                    "contains_slashable_data": contains_slashable_data,
                }))
                .map_err(|e| e.to_string())?,
                AdminResponse::WatermarksExported(data) => format_eip3076_json(&data)?,
                AdminResponse::AdminSetRotated(policy) => serde_json::to_string_pretty(
                    &serde_json::json!({
                        "action": "AdminSetRotated",
                        "threshold": policy.threshold,
                        "admin_set_hash": format!("0x{}", hex::encode(compute_admin_set_hash(&policy))),
                        "signers": policy.signers.iter().map(|k| format!("0x{}", hex::encode(k))).collect::<Vec<_>>(),
                    }),
                )
                .map_err(|e| e.to_string())?,
                AdminResponse::ImportKeyRotated { new_import_pubkey } => {
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": "ImportKeyRotated",
                        "new_import_pubkey": format!("0x{}", hex::encode(new_import_pubkey)),
                    }))
                    .map_err(|e| e.to_string())?
                }
                AdminResponse::PreSignedExit {
                    pubkey,
                    epoch,
                    validator_index,
                    signing_root,
                    signature,
                } => {
                    // LR-FW-02 / RT6-06: Log audit identifiers on stderr only; emit strictly
                    // Beacon API / Lido Validator Ejector SignedVoluntaryExit JSON on stdout/file.
                    eprintln!(
                        "[tz-admin-cli] PreSignedExit OK pubkey=0x{} signing_root=0x{}",
                        hex::encode(pubkey),
                        hex::encode(signing_root)
                    );
                    format_presigned_exit_json(epoch, validator_index, &signature)?
                }
            };
            if let Some(ref p) = opts.json_out {
                write_private_file_atomic(p, format!("{output_json}\n").as_bytes())?;
            }
            println!("{output_json}");
            Ok(())
        }
    }
}

/// Atomically writes sensitive CLI artifacts (`SignedVoluntaryExit` bearer JSON, slashing exports,
/// ceremony bundles, partial signatures) to a newly created sibling temporary file with strict
/// owner-only `0600` permissions on Unix (`O_EXCL` prevents following symlinks), flushes + fsyncs,
/// and atomically renames over `path` (`CR1-03`).
fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("invalid output file path '{}'", path.display()))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let rand = random_bytes_32()?;
    let tmp_name = format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        hex::encode(&rand[..8])
    );
    let tmp_path = parent.join(tmp_name);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;

    let write_res = (|| -> Result<(), String> {
        file.write_all(data)
            .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace '{}' from '{}': {e}",
            path.display(),
            tmp_path.display()
        ));
    }
    Ok(())
}

fn format_status_json(st: &StatusResponse) -> Result<String, String> {
    let preset = match st.policy.preset {
        NetworkPreset::Mainnet => "mainnet",
        NetworkPreset::Minimal => "minimal",
    };
    let admin_set_hash = st.initialized.then(|| {
        let policy = AdminPolicy {
            threshold: st.admin_threshold,
            signers: st.admin_pubkeys.clone(),
        };
        format!("0x{}", hex::encode(compute_admin_set_hash(&policy)))
    });
    let val = serde_json::json!({
        "initialized": st.initialized,
        "genesis_validators_root": format!("0x{}", hex::encode(st.genesis_validators_root)),
        "genesis_fork_version": format!("0x{}", hex::encode(st.genesis_fork_version)),
        "import_pubkey": format!("0x{}", hex::encode(st.import_pubkey)),
        "admin_nonce": st.admin_nonce,
        "admin_threshold": st.admin_threshold,
        "admin_set_hash": admin_set_hash,
        "admin_pubkeys": st.admin_pubkeys.iter().map(|k| format!("0x{}", hex::encode(k))).collect::<Vec<_>>(),
        "active_key_count": st.active_key_count,
        "tombstone_count": st.tombstone_count,
        "policy": {
            "preset": preset,
            "fee_recipient_allowlist": st.policy.fee_recipient_allowlist.iter().map(|a| format!("0x{}", hex::encode(a))).collect::<Vec<_>>(),
            "allow_any_fee_recipient": st.policy.allow_any_fee_recipient,
            "max_gas_limit": st.policy.max_gas_limit,
            "allow_voluntary_exit": st.policy.allow_voluntary_exit,
            "allow_deposit": st.policy.allow_deposit,
            "capella_fork_version": st.policy.capella_fork_version.map(|v| format!("0x{}", hex::encode(v))),
        }
    });
    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
}

#[cfg(test)]
mod cli_flag_tests {
    use super::*;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rejects_implicit_threshold_downgrade_and_conflicting_transports() {
        let gvr = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let gfv = "0x10000910";
        let pk1 = format!(
            "0x{}",
            hex::encode(
                SigningKey::from_bytes(&[1u8; 32])
                    .verifying_key()
                    .to_bytes()
            )
        );
        let pk2 = format!(
            "0x{}",
            hex::encode(
                SigningKey::from_bytes(&[2u8; 32])
                    .verifying_key()
                    .to_bytes()
            )
        );

        // 1. `init` with 2 signers and NO `--threshold` MUST fail (`RT6-07`)
        let err_init = cmd_init(&sv(&[
            "--gvr",
            gvr,
            "--gfv",
            gfv,
            "--admin-pubkey",
            &pk1,
            "--admin-pubkey",
            &pk2,
        ]))
        .unwrap_err();
        assert!(err_init.contains("--threshold"), "unexpected: {err_init}");

        // 2. `rotate-admin-set` without `--threshold` MUST fail (`RT6-07`)
        let err_rot = cmd_rotate_admin_set(&sv(&[
            "--gvr",
            gvr,
            "--nonce",
            "1",
            "--admin-pubkey",
            &pk1,
            "--unsigned-out",
            "unused.json",
        ]))
        .unwrap_err();
        assert!(err_rot.contains("--threshold"), "unexpected: {err_rot}");

        // 3. `status` and `pubkeys` MUST reject `--tee` + `--http-url` together (`RT6-07`)
        let err_st =
            cmd_status(&sv(&["--tee", "--http-url", "http://127.0.0.1:9000"])).unwrap_err();
        assert!(err_st.contains("not both"), "unexpected: {err_st}");
        let err_pk =
            cmd_pubkeys(&sv(&["--tee", "--http-url", "http://127.0.0.1:9000"])).unwrap_err();
        assert!(err_pk.contains("not both"), "unexpected: {err_pk}");

        // 4. CR1-08: Disallowed flags MUST be rejected instead of silently ignored.
        assert!(cmd_status(&sv(&[
            "--json-out",
            "out.json",
            "--http-url",
            "http://127.0.0.1:9000"
        ]))
        .is_err());
        assert!(cmd_pubkeys(&sv(&["--signer", "0:env:UNUSED"])).is_err());
        assert!(cmd_init(&sv(&[
            "--gvr",
            gvr,
            "--gfv",
            gfv,
            "--admin-pubkey",
            &pk1,
            "--json-out",
            "out.json"
        ]))
        .is_err());
        assert!(cmd_combine_sigs(&sv(&[
            "--bundle",
            "b.json",
            "--sig",
            "s.json",
            "--unsigned-out",
            "u.json"
        ]))
        .is_err());

        // 5. CR1-08: Strict ASCII-digit integer flags reject signed `+1`.
        assert!(cmd_init(&sv(&[
            "--gvr",
            gvr,
            "--gfv",
            gfv,
            "--threshold",
            "+1",
            "--admin-pubkey",
            &pk1
        ]))
        .is_err());
        assert!(
            cmd_admin_simple(&sv(&["--gvr", gvr, "--nonce", "+1"]), "keygen", |_, _| Ok(
                AdminAction::GenerateKey
            ))
            .is_err()
        );

        // 6. CR1-04: > MAX_FEE_RECIPIENT_ALLOWLIST (64) `--fee-recipient` flags rejected early.
        let mut fr_args = vec![
            "--gvr".to_string(),
            gvr.to_string(),
            "--gfv".to_string(),
            gfv.to_string(),
            "--admin-pubkey".to_string(),
            pk1.clone(),
        ];
        for idx in 0..=MAX_FEE_RECIPIENT_ALLOWLIST {
            fr_args.push("--fee-recipient".to_string());
            fr_args.push(format!("0x{:040x}", idx + 1));
        }
        assert!(cmd_init(&fr_args).is_err());

        // 7. CR1-03: Atomic private file write creates file cleanly (and 0600 on Unix) with zero temp leftovers.
        let tmp_dir =
            std::env::temp_dir().join(format!("tz_admin_priv_write_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let target = tmp_dir.join("presigned_exit.json");
        write_private_file_atomic(&target, b"{\"ok\":true}\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":true}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "private artifact must be mode 0600");
        }
        // Overwrite existing file cleanly and verify no stale `.tmp` sibling remains.
        write_private_file_atomic(&target, b"{\"ok\":2}\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":2}\n");
        let entries: Vec<_> = fs::read_dir(&tmp_dir).unwrap().collect();
        assert_eq!(entries.len(), 1, "no temporary sibling file should remain");
        let _ = fs::remove_dir_all(&tmp_dir);

        // 8. CR1-08: Pre-flight validation rejects invalid zero BLS key on import-encrypted and GVR mismatch on import-slashing.
        let tmp_dir2 =
            std::env::temp_dir().join(format!("tz_admin_preflight_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir2);
        let zero_sk_path = tmp_dir2.join("zero.hex");
        fs::write(&zero_sk_path, "0".repeat(64)).unwrap();
        let err_zero = cmd_import_encrypted(&sv(&[
            "--gvr",
            gvr,
            "--nonce",
            "1",
            "--ta-import-pubkey",
            &pk1,
            "--bls-sk",
            &format!("file:{}", zero_sk_path.display()),
            "--unsigned-out",
            &tmp_dir2.join("u.json").display().to_string(),
        ]))
        .unwrap_err();
        assert!(
            err_zero.contains("invalid BLS12-381 secret key"),
            "unexpected: {err_zero}"
        );

        let ic_path = tmp_dir2.join("ic.json");
        fs::write(
            &ic_path,
            r#"{"metadata":{"interchange_format_version":"5","genesis_validators_root":"0x2222222222222222222222222222222222222222222222222222222222222222"},"data":[]}"#,
        )
        .unwrap();
        let err_gvr = cmd_import_slashing(&sv(&[
            "--gvr",
            gvr,
            "--nonce",
            "1",
            "--interchange",
            &ic_path.display().to_string(),
            "--unsigned-out",
            &tmp_dir2.join("ic_u.json").display().to_string(),
        ]))
        .unwrap_err();
        assert!(
            err_gvr.contains("does not match --gvr"),
            "unexpected: {err_gvr}"
        );
        let _ = fs::remove_dir_all(&tmp_dir2);
    }

    #[test]
    fn ux_admin_keygen_help_optional_exit_and_status_hash_tests() {
        let tmp_dir =
            std::env::temp_dir().join(format!("tz_admin_ux_tests_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);

        // UX-01: admin-keygen creates 0600 64-char hex seed, refuses overwrite without --force,
        // and overwrites cleanly with --force.
        let seed_path = tmp_dir.join("admin0.seed");
        cmd_admin_keygen(&sv(&["--out", &seed_path.display().to_string()])).unwrap();
        let seed1 = load_secret_hex32(&format!("file:{}", seed_path.display()), "admin0").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&seed_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let err_exists =
            cmd_admin_keygen(&sv(&["--out", &seed_path.display().to_string()])).unwrap_err();
        assert!(err_exists.contains("--force"), "unexpected: {err_exists}");
        cmd_admin_keygen(&sv(&["--out", &seed_path.display().to_string(), "--force"])).unwrap();
        let seed2 = load_secret_hex32(&format!("file:{}", seed_path.display()), "admin0").unwrap();
        assert_ne!(seed1.as_slice(), seed2.as_slice());

        // UX-05: status JSON includes exact admin_set_hash matching compute_admin_set_hash.
        let pk1 = SigningKey::from_bytes(&seed1).verifying_key().to_bytes();
        let pk2 = SigningKey::from_bytes(&seed2).verifying_key().to_bytes();
        let st = StatusResponse {
            initialized: true,
            genesis_validators_root: [0x11; 32],
            genesis_fork_version: [0, 0, 0, 1],
            admin_nonce: 3,
            admin_threshold: 2,
            admin_pubkeys: vec![pk1, pk2],
            import_pubkey: [0x22; 32],
            active_key_count: 1,
            tombstone_count: 0,
            policy: PolicyConfig::default(),
        };
        let expected_hash = format!(
            "0x{}",
            hex::encode(compute_admin_set_hash(&AdminPolicy {
                threshold: 2,
                signers: vec![pk1, pk2],
            }))
        );
        let st_json: serde_json::Value =
            serde_json::from_str(&format_status_json(&st).unwrap()).unwrap();
        assert_eq!(
            st_json["admin_set_hash"].as_str(),
            Some(expected_hash.as_str())
        );

        // UX-06: Every subcommand supports --help / -h cleanly (exit Ok), no internal (LR-07) jargon,
        // and TA error formatter includes actionable hints.
        for sub in [
            "admin-keygen",
            "pubkey",
            "status",
            "pubkeys",
            "init",
            "keygen",
            "import-encrypted",
            "import-eip2335",
            "disable-key",
            "update-policy",
            "rotate-admin-set",
            "rotate-import-key",
            "export-slashing",
            "import-slashing",
            "sign-presigned-exit",
            "inspect-bundle",
            "sign-bundle",
            "combine-sigs",
        ] {
            assert!(run(sub, &sv(&["--help"])).is_ok(), "{sub} --help failed");
            assert!(run(sub, &sv(&["-h"])).is_ok(), "{sub} -h failed");
        }
        assert!(subcommand_help_text("update-policy")
            .unwrap()
            .contains("replaces the ENTIRE"));
        assert!(!load_secret_string("raw-secret", "pw")
            .unwrap_err()
            .contains("LR-07"));
        assert!(format_ta_error("CMD_ADMIN", TaErrorCode::InvalidAdminNonce)
            .contains("admin_nonce + 1"));
        assert!(format_ta_error("CMD_ADMIN", TaErrorCode::InvalidPolicy)
            .contains("--capella-fork-version"));

        // UX-07: sign-presigned-exit works WITHOUT --prev-fork-version / --curr-fork-version / --fork-epoch!
        let exit_bundle_path = tmp_dir.join("exit.bundle.json");
        cmd_sign_presigned_exit(&sv(&[
            "--gvr",
            "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
            "--nonce",
            "7",
            "--pubkey",
            &format!("0x{}", "aa".repeat(48)),
            "--epoch",
            "269568",
            "--validator-index",
            "12345",
            "--unsigned-out",
            &exit_bundle_path.display().to_string(),
        ]))
        .unwrap();
        let raw_bundle = fs::read_to_string(&exit_bundle_path).unwrap();
        let bundle: UnsignedAdminBundle = serde_json::from_str(&raw_bundle).unwrap();
        let report = inspect_unsigned_bundle(&bundle).unwrap();
        assert!(report.contains("SignPreSignedExit("), "{report}");
        assert!(report.contains("prev_fork=0x00000000"), "{report}");
        assert!(report.contains("fork_epoch=0"), "{report}");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
