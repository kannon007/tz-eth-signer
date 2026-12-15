//! CLI helper used by `scripts/e2e_qemu_verify.py` and operators for:
//!  - Encoding real framed `tz-signer-wire` `CMD_INIT` / `CMD_ADMIN` v2 (`TZ-SIGNER-ADMIN-V2`
//!    SHA-256 pre-hash + Ed25519) binary payloads.
//!  - Encrypting BLS12-381 validator secret keys offline via X25519 + HKDF-SHA256 +
//!    ChaCha20-Poly1305 (`RT-01` `ImportEncryptedKey`, OS CSPRNG ephemeral keys per `LR-07`,
//!    zero plaintext transit).
//!  - Loading all secret keys strictly from `env:<VAR>`, `file:<PATH>` / `@<PATH>`, or `-` (stdin)
//!    so raw private keys NEVER appear in process `argv` / shell history (`LR-07`).
//!  - Key rotation (`RotateAdminKey`, `RotateImportKey`, `LR-09`) and `allow_deposit` policy (`LR-03`).
//!  - Encoding/decoding canonical EIP-3076 v5 slashing protection JSON (`RT-05`).
//!  - Independently verifying real BLS12-381 Eth2 POP signatures returned by `tz-signer-ta`
//!    inside QEMU ARMv8 OP-TEE via `tz-signer-core::verify_signing_root` (`blst`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process;

use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::json;
use tz_signer_core::ssz_root::{
    compute_domain, compute_signing_root, hash_tree_root_deposit_data,
    hash_tree_root_deposit_message, DOMAIN_DEPOSIT, ZERO_ROOT,
};
use tz_signer_core::{
    compute_admin_action_digest, encrypt_bls_key_for_import, verify_signing_root, BlsSecretKey,
};
use tz_signer_tests::decode_fixed_hex;
use tz_signer_wire::*;
use zeroize::Zeroize;

fn usage() -> ! {
    eprintln!(
        "Usage (all <*_secret_ref> arguments MUST be `env:<VAR>`, `file:<PATH>`, `@<PATH>`, or `-` [stdin]):\n\
         \x20 tz_wire_tool admin-pubkey <admin_seed_ref>\n\
         \x20 tz_wire_tool init <gvr_hex32> <gfv_hex4> <admin_seed_ref> <fee_recipient_hex20> <max_gas_u64> <allow_exit_bool> <allow_deposit_bool> [capella_fv_hex4]\n\
         \x20 tz_wire_tool admin-genkey <gvr_hex32> <admin_seed_ref> <nonce_u64>\n\
         \x20 tz_wire_tool admin-import-key-encrypted <gvr_hex32> <admin_seed_ref> <nonce_u64> <ta_import_pk_hex32> <bls_sk_ref> [eph_sk_ref]\n\
         \x20 tz_wire_tool admin-update-policy <gvr_hex32> <admin_seed_ref> <nonce_u64> <fee_recipient_hex20> <max_gas_u64> <allow_exit_bool> <allow_deposit_bool> [capella_fv_hex4]\n\
         \x20 tz_wire_tool admin-disable <gvr_hex32> <admin_seed_ref> <nonce_u64> <pubkey_hex48>\n\
         \x20 tz_wire_tool admin-export-watermarks <gvr_hex32> <admin_seed_ref> <nonce_u64>\n\
         \x20 tz_wire_tool admin-import-interchange <gvr_hex32> <admin_seed_ref> <nonce_u64> <eip3076_json_path>\n\
         \x20 tz_wire_tool admin-rotate-admin-key <gvr_hex32> <admin_seed_ref> <nonce_u64> <new_admin_pk_hex32>\n\
         \x20 tz_wire_tool admin-rotate-admin-set <gvr_hex32> <admin_seed_ref> <nonce_u64> <threshold_u8> <pk0,pk1,...>\n\
         \x20 tz_wire_tool admin-rotate-import-key <gvr_hex32> <admin_seed_ref> <nonce_u64>\n\
         \x20 tz_wire_tool admin-sign-presigned-exit <gvr_hex32> <admin_seed_ref> <nonce_u64> <pubkey_hex48> <epoch_u64> <val_idx_u64> <prev_fv_hex4> <curr_fv_hex4> <fork_epoch_u64>\n\
         \x20 tz_wire_tool decode-init   (reads framed bytes from stdin, prints JSON)\n\
         \x20 tz_wire_tool decode-admin  (reads framed bytes from stdin, prints JSON incl. EIP-3076 v5)\n\
         \x20 tz_wire_tool verify-bls <pubkey_hex48> <signing_root_hex32> <sig_hex96>\n\
         \x20 tz_wire_tool verify-bls-batch  (reads JSON array of [pk, root, sig] from stdin)\n\
         \x20 tz_wire_tool devnet-deposits <count_usize> <gfv_hex4> <deposit_json_out> <secrets_json_out>"
    );
    process::exit(2);
}

/// Loads a 32-byte secret strictly from an environment variable (`env:VAR`), file (`file:PATH` or
/// `@PATH`), or stdin (`-`), refusing raw secret hex on CLI `argv` to prevent `/proc/cmdline`
/// and shell-history leaks (`LR-07`).
fn load_secret_hex32(spec: &str, label: &str) -> Bytes32 {
    let mut raw_text = if let Some(var) = spec.strip_prefix("env:") {
        env::var(var).unwrap_or_else(|e| {
            eprintln!("error: failed to read {label} from env var '{var}': {e}");
            process::exit(2);
        })
    } else if let Some(path) = spec
        .strip_prefix("file:")
        .or_else(|| spec.strip_prefix('@'))
    {
        fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("error: failed to read {label} from file '{path}': {e}");
            process::exit(2);
        })
    } else if spec == "-" {
        let mut s = String::new();
        io::stdin().read_to_string(&mut s).unwrap_or_else(|e| {
            eprintln!("error: failed to read {label} from stdin: {e}");
            process::exit(2);
        });
        s
    } else {
        eprintln!(
            "error: refusing raw {label} on CLI argv (LR-07 secret hygiene); \
             pass `env:<VAR>`, `file:<PATH>`, `@<PATH>`, or `-` (stdin)"
        );
        process::exit(2);
    };

    let res = decode_fixed_hex::<32>(raw_text.trim()).unwrap_or_else(|e| {
        raw_text.zeroize();
        eprintln!("error: invalid 32-byte hex for {label}: {e}");
        process::exit(2);
    });
    raw_text.zeroize();
    res
}

fn generate_os_ephemeral_sk() -> Bytes32 {
    let mut eph = [0u8; 32];
    for _ in 0..8 {
        if let Err(e) = getrandom::getrandom(&mut eph) {
            eph.zeroize();
            eprintln!("error: OS CSPRNG failure generating ephemeral X25519 key: {e}");
            process::exit(1);
        }
        if eph.iter().any(|&b| b != 0) {
            return eph;
        }
    }
    eph.zeroize();
    eprintln!("error: OS CSPRNG returned all-zero key");
    process::exit(1);
}

#[derive(Deserialize)]
struct Eip3076Json {
    metadata: Eip3076Metadata,
    data: Vec<Eip3076Validator>,
}

#[derive(Deserialize)]
struct Eip3076Metadata {
    interchange_format_version: String,
    genesis_validators_root: String,
}

#[derive(Deserialize)]
struct Eip3076Validator {
    pubkey: String,
    signed_blocks: Vec<Eip3076Block>,
    signed_attestations: Vec<Eip3076Attestation>,
}

#[derive(Deserialize)]
struct Eip3076Block {
    slot: String,
    signing_root: Option<String>,
}

#[derive(Deserialize)]
struct Eip3076Attestation {
    source_epoch: String,
    target_epoch: String,
    signing_root: Option<String>,
}

fn parse_eip3076_file(path: &str) -> InterchangeData {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"));
    let doc: Eip3076Json =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid EIP-3076 JSON {path}: {e}"));
    let format_version: u32 = doc
        .metadata
        .interchange_format_version
        .parse()
        .expect("valid interchange_format_version u32");
    let genesis_validators_root =
        decode_fixed_hex::<32>(&doc.metadata.genesis_validators_root).expect("valid GVR");
    let data = doc
        .data
        .iter()
        .map(|v| InterchangeValidatorData {
            pubkey: decode_fixed_hex::<48>(&v.pubkey).expect("valid pubkey"),
            signed_blocks: v
                .signed_blocks
                .iter()
                .map(|b| InterchangeSignedBlock {
                    slot: b.slot.parse().expect("valid block slot"),
                    signing_root: b
                        .signing_root
                        .as_deref()
                        .map(|r| decode_fixed_hex::<32>(r).expect("valid signing_root")),
                })
                .collect(),
            signed_attestations: v
                .signed_attestations
                .iter()
                .map(|a| InterchangeSignedAttestation {
                    source_epoch: a.source_epoch.parse().expect("valid source_epoch"),
                    target_epoch: a.target_epoch.parse().expect("valid target_epoch"),
                    signing_root: a
                        .signing_root
                        .as_deref()
                        .map(|r| decode_fixed_hex::<32>(r).expect("valid signing_root")),
                })
                .collect(),
        })
        .collect();
    InterchangeData {
        format_version,
        genesis_validators_root,
        data,
    }
}

fn interchange_to_eip3076_json(ic: &InterchangeData) -> serde_json::Value {
    let validators: Vec<serde_json::Value> = ic
        .data
        .iter()
        .map(|v| {
            let blocks: Vec<serde_json::Value> = v
                .signed_blocks
                .iter()
                .map(|b| match b.signing_root {
                    Some(r) => json!({
                        "slot": b.slot.to_string(),
                        "signing_root": format!("0x{}", hex::encode(r)),
                    }),
                    None => json!({ "slot": b.slot.to_string() }),
                })
                .collect();
            let atts: Vec<serde_json::Value> = v
                .signed_attestations
                .iter()
                .map(|a| match a.signing_root {
                    Some(r) => json!({
                        "source_epoch": a.source_epoch.to_string(),
                        "target_epoch": a.target_epoch.to_string(),
                        "signing_root": format!("0x{}", hex::encode(r)),
                    }),
                    None => json!({
                        "source_epoch": a.source_epoch.to_string(),
                        "target_epoch": a.target_epoch.to_string(),
                    }),
                })
                .collect();
            json!({
                "pubkey": format!("0x{}", hex::encode(v.pubkey)),
                "signed_blocks": blocks,
                "signed_attestations": atts,
            })
        })
        .collect();
    json!({
        "metadata": {
            "interchange_format_version": ic.format_version.to_string(),
            "genesis_validators_root": format!("0x{}", hex::encode(ic.genesis_validators_root)),
        },
        "data": validators,
    })
}

fn build_policy(
    fee_hex: &str,
    max_gas: &str,
    allow_exit: &str,
    allow_deposit: &str,
    capella_hex: Option<&str>,
) -> PolicyConfig {
    PolicyConfig {
        preset: NetworkPreset::Mainnet,
        fee_recipient_allowlist: vec![decode_fixed_hex::<20>(fee_hex).expect("fee_recipient")],
        allow_any_fee_recipient: false,
        max_gas_limit: max_gas.parse().expect("max_gas u64"),
        allow_voluntary_exit: allow_exit.parse().expect("allow_exit bool"),
        allow_deposit: allow_deposit.parse().expect("allow_deposit bool"),
        capella_fork_version: capella_hex.map(|s| decode_fixed_hex::<4>(s).expect("capella fv")),
    }
}

fn sign_admin(seed_ref: &str, gvr_hex: &str, nonce: u64, action: AdminAction) -> Vec<u8> {
    let mut seed = load_secret_hex32(seed_ref, "admin_seed");
    let gvr = decode_fixed_hex::<32>(gvr_hex).expect("gvr");
    let sk = SigningKey::from_bytes(&seed);
    seed.zeroize();
    let digest = compute_admin_action_digest(&gvr, nonce, &action);
    let sig = sk.sign(&digest).to_bytes();
    AdminCommandEnvelope {
        nonce,
        action,
        signatures: vec![AdminSignature {
            signer_index: 0,
            signature: sig,
        }],
    }
    .to_framed_bytes()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }

    match args[1].as_str() {
        "admin-pubkey" => {
            if args.len() != 3 {
                usage();
            }
            let mut seed = load_secret_hex32(&args[2], "admin_seed");
            let sk = SigningKey::from_bytes(&seed);
            seed.zeroize();
            let pk = sk.verifying_key().to_bytes();
            println!("0x{}", hex::encode(pk));
        }
        "init" => {
            if args.len() < 9 || args.len() > 10 {
                usage();
            }
            let gvr = decode_fixed_hex::<32>(&args[2]).expect("gvr");
            let gfv = decode_fixed_hex::<4>(&args[3]).expect("gfv");
            let mut seed = load_secret_hex32(&args[4], "admin_seed");
            let sk = SigningKey::from_bytes(&seed);
            seed.zeroize();
            let admin_pk = sk.verifying_key().to_bytes();
            let policy = build_policy(
                &args[5],
                &args[6],
                &args[7],
                &args[8],
                args.get(9).map(String::as_str),
            );
            let framed = InitRequest {
                genesis_validators_root: gvr,
                genesis_fork_version: gfv,
                admin_policy: AdminPolicy::single(admin_pk),
                initial_policy: policy,
            }
            .to_framed_bytes();
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-genkey" => {
            if args.len() != 5 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let framed = sign_admin(&args[3], &args[2], nonce, AdminAction::GenerateKey);
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-import-key-encrypted" => {
            if args.len() < 7 || args.len() > 8 {
                usage();
            }
            let gvr = decode_fixed_hex::<32>(&args[2]).expect("gvr");
            let nonce: u64 = args[4].parse().expect("nonce");
            let ta_import_pk = decode_fixed_hex::<32>(&args[5]).expect("ta_import_pk");
            let mut bls_sk = load_secret_hex32(&args[6], "bls_sk");
            let mut eph_sk = match args.get(7) {
                Some(r) => load_secret_hex32(r, "eph_sk"),
                None => generate_os_ephemeral_sk(),
            };
            let enc_res = encrypt_bls_key_for_import(&eph_sk, &ta_import_pk, &gvr, nonce, &bls_sk);
            bls_sk.zeroize();
            eph_sk.zeroize();
            let (ephemeral_pubkey, ciphertext) =
                enc_res.expect("X25519+ChaCha20-Poly1305 encryption failed");
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::ImportEncryptedKey {
                    ephemeral_pubkey,
                    ciphertext,
                },
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-update-policy" => {
            if args.len() < 9 || args.len() > 10 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let policy = build_policy(
                &args[5],
                &args[6],
                &args[7],
                &args[8],
                args.get(9).map(String::as_str),
            );
            let framed = sign_admin(&args[3], &args[2], nonce, AdminAction::UpdatePolicy(policy));
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-disable" => {
            if args.len() != 6 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let pubkey = decode_fixed_hex::<48>(&args[5]).expect("pubkey");
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::DisableKey { pubkey },
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-export-watermarks" => {
            if args.len() != 5 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::ExportSlashingWatermarks,
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-import-interchange" => {
            if args.len() != 6 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let interchange = parse_eip3076_file(&args[5]);
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::ImportSlashingInterchange(interchange),
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-rotate-admin-key" => {
            if args.len() != 6 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let new_admin_pubkey = decode_fixed_hex::<32>(&args[5]).expect("new_admin_pubkey");
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::RotateAdminSet(AdminPolicy::single(new_admin_pubkey)),
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-rotate-admin-set" => {
            if args.len() != 7 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let threshold: u8 = args[5].parse().expect("threshold");
            let signers: Vec<Bytes32> = args[6]
                .split(',')
                .map(|s| decode_fixed_hex::<32>(s.trim()).expect("admin signer pk"))
                .collect();
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::RotateAdminSet(AdminPolicy { threshold, signers }),
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-rotate-import-key" => {
            if args.len() != 5 {
                usage();
            }
            let nonce: u64 = args[4].parse().expect("nonce");
            let framed = sign_admin(&args[3], &args[2], nonce, AdminAction::RotateImportKey);
            io::stdout().write_all(&framed).unwrap();
        }
        "admin-sign-presigned-exit" => {
            if args.len() != 11 {
                usage();
            }
            let gvr = decode_fixed_hex::<32>(&args[2]).expect("gvr");
            let nonce: u64 = args[4].parse().expect("nonce");
            let pubkey = decode_fixed_hex::<48>(&args[5]).expect("pubkey");
            let epoch: u64 = args[6].parse().expect("epoch");
            let validator_index: u64 = args[7].parse().expect("validator_index");
            let previous_version = decode_fixed_hex::<4>(&args[8]).expect("prev_fv");
            let current_version = decode_fixed_hex::<4>(&args[9]).expect("curr_fv");
            let fork_epoch: u64 = args[10].parse().expect("fork_epoch");
            let framed = sign_admin(
                &args[3],
                &args[2],
                nonce,
                AdminAction::SignPreSignedExit {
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
                },
            );
            io::stdout().write_all(&framed).unwrap();
        }
        "decode-init" => {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).unwrap();
            let res: TaResult<InitResponse> =
                TaResult::from_framed_bytes(&buf).expect("decode InitResponse");
            let out = match res {
                TaResult::Ok(r) => json!({
                    "ok": true,
                    "genesis_validators_root": format!("0x{}", hex::encode(r.genesis_validators_root)),
                    "admin_nonce": r.admin_nonce,
                    "import_pubkey": format!("0x{}", hex::encode(r.import_pubkey)),
                }),
                TaResult::Err(e) => json!({ "ok": false, "error": format!("{e:?}") }),
            };
            println!("{out}");
        }
        "decode-admin" => {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).unwrap();
            let res: TaResult<AdminResponse> =
                TaResult::from_framed_bytes(&buf).expect("decode AdminResponse");
            let out = match res {
                TaResult::Ok(r) => match r {
                    AdminResponse::KeyGenerated { pubkey } => json!({
                        "ok": true,
                        "kind": "KeyGenerated",
                        "pubkey": format!("0x{}", hex::encode(pubkey))
                    }),
                    AdminResponse::KeyImported { pubkey } => json!({
                        "ok": true,
                        "kind": "KeyImported",
                        "pubkey": format!("0x{}", hex::encode(pubkey))
                    }),
                    AdminResponse::KeyDisabled { pubkey } => json!({
                        "ok": true,
                        "kind": "KeyDisabled",
                        "pubkey": format!("0x{}", hex::encode(pubkey))
                    }),
                    AdminResponse::PolicyUpdated => json!({ "ok": true, "kind": "PolicyUpdated" }),
                    AdminResponse::InterchangeImported {
                        contains_slashable_data,
                    } => json!({
                        "ok": true,
                        "kind": "InterchangeImported",
                        "contains_slashable_data": contains_slashable_data
                    }),
                    AdminResponse::WatermarksExported(d) => json!({
                        "ok": true,
                        "kind": "WatermarksExported",
                        "validators": d.data.len(),
                        "interchange": interchange_to_eip3076_json(&d),
                    }),
                    AdminResponse::AdminSetRotated(policy) => {
                        let pks: Vec<String> = policy
                            .signers
                            .iter()
                            .map(|k| format!("0x{}", hex::encode(k)))
                            .collect();
                        json!({
                            "ok": true,
                            "kind": "AdminSetRotated",
                            "threshold": policy.threshold,
                            "admin_pubkeys": pks,
                            "new_admin_pubkey": pks.first().cloned().unwrap_or_default(),
                        })
                    }
                    AdminResponse::ImportKeyRotated { new_import_pubkey } => json!({
                        "ok": true,
                        "kind": "ImportKeyRotated",
                        "new_import_pubkey": format!("0x{}", hex::encode(new_import_pubkey)),
                    }),
                    AdminResponse::PreSignedExit {
                        pubkey,
                        epoch,
                        validator_index,
                        signing_root,
                        signature,
                    } => json!({
                        "ok": true,
                        "kind": "PreSignedExit",
                        "pubkey": format!("0x{}", hex::encode(pubkey)),
                        "epoch": epoch.to_string(),
                        "validator_index": validator_index.to_string(),
                        "signing_root": format!("0x{}", hex::encode(signing_root)),
                        "signature": format!("0x{}", hex::encode(signature)),
                    }),
                },
                TaResult::Err(e) => json!({ "ok": false, "error": format!("{e:?}") }),
            };
            println!("{out}");
        }
        "verify-bls" => {
            if args.len() != 5 {
                usage();
            }
            let pk = decode_fixed_hex::<48>(&args[2]).expect("pubkey");
            let root = decode_fixed_hex::<32>(&args[3]).expect("root");
            let sig = decode_fixed_hex::<96>(&args[4]).expect("sig");
            if verify_signing_root(&pk, &root, &sig) {
                println!("OK");
            } else {
                eprintln!("INVALID_BLS_SIGNATURE");
                process::exit(1);
            }
        }
        "verify-bls-batch" => {
            let mut input = String::new();
            io::stdin().read_to_string(&mut input).unwrap();
            let items: Vec<[String; 3]> =
                serde_json::from_str(&input).expect("json array of [pk, root, sig]");
            let mut failed = 0usize;
            for (i, [pk_s, root_s, sig_s]) in items.iter().enumerate() {
                let pk = decode_fixed_hex::<48>(pk_s).expect("pubkey");
                let root = decode_fixed_hex::<32>(root_s).expect("root");
                let sig = decode_fixed_hex::<96>(sig_s).expect("sig");
                if !verify_signing_root(&pk, &root, &sig) {
                    eprintln!("FAILED index {i}: pk={pk_s}");
                    failed += 1;
                }
            }
            if failed > 0 {
                process::exit(1);
            }
            println!("{{\"verified\": {}, \"failed\": 0}}", items.len());
        }
        "devnet-deposits" => {
            if args.len() != 6 {
                usage();
            }
            let count: usize = args[2].parse().expect("count");
            let gfv = decode_fixed_hex::<4>(&args[3]).expect("gfv");
            let deposit_out = &args[4];
            let secrets_out = &args[5];

            let mut deposits = Vec::with_capacity(count);
            let mut secrets = Vec::with_capacity(count);
            let mut withdrawal_credentials = [0u8; 32];
            withdrawal_credentials[0] = 0x01; // Eth1 execution withdrawal credentials prefix
            withdrawal_credentials[12..32].copy_from_slice(
                &decode_fixed_hex::<20>("0x6fdfab408c56b6105a76eff5c0435d09fc6ed7a9").unwrap(),
            );
            let amount: u64 = 32_000_000_000;
            let domain = compute_domain(DOMAIN_DEPOSIT, gfv, ZERO_ROOT);

            for i in 0..count {
                let mut ikm = [0u8; 64];
                if let Err(e) = getrandom::getrandom(&mut ikm) {
                    ikm.zeroize();
                    eprintln!("error: OS CSPRNG failed: {e}");
                    process::exit(1);
                }
                let sk = BlsSecretKey::key_gen(&ikm).expect("BLS keygen");
                ikm.zeroize();
                let pk = sk.public_key().expect("BLS pubkey");
                let sk_raw = sk.to_secret_bytes();

                let dep_msg = DepositSigningData {
                    pubkey: pk,
                    withdrawal_credentials,
                    amount,
                    genesis_fork_version: gfv,
                };
                let msg_root = hash_tree_root_deposit_message(&dep_msg).expect("dep msg root");
                let sr = compute_signing_root(msg_root, domain);
                let sig = sk.sign(&sr).expect("BLS deposit sign");
                let dep_data = DepositData {
                    pubkey: pk,
                    withdrawal_credentials,
                    amount,
                    signature: sig,
                };
                let data_root = hash_tree_root_deposit_data(&dep_data).expect("dep data root");

                deposits.push(json!({
                    "pubkey": hex::encode(pk),
                    "withdrawal_credentials": hex::encode(withdrawal_credentials),
                    "amount": amount,
                    "signature": hex::encode(sig),
                    "deposit_message_root": hex::encode(msg_root),
                    "deposit_data_root": hex::encode(data_root),
                    "fork_version": hex::encode(gfv),
                    "network_name": "tz-signer-devnet",
                    "deposit_cli_version": "2.7.0",
                }));
                secrets.push(json!({
                    "index": i,
                    "pubkey": format!("0x{}", hex::encode(pk)),
                    "secret_key": format!("0x{}", hex::encode(sk_raw.as_slice())),
                }));
                drop(sk_raw);
            }

            fs::write(
                deposit_out,
                serde_json::to_string_pretty(&deposits).unwrap(),
            )
            .expect("write deposit_data.json");
            fs::write(secrets_out, serde_json::to_string_pretty(&secrets).unwrap())
                .expect("write secrets.json");
            println!("{{\"generated\": {count}}}");
        }
        _ => usage(),
    }
}
