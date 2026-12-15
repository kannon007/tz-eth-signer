# DEPRECATED: Phase-0 BLS-Only Codebase (`legacy/v1-bls/`)

> [!CAUTION]
> **STATUS: DEPRECATED — SCHEDULED FOR COMPLETE DELETION**
>
> Everything inside `legacy/v1-bls/` belongs to the superseded **Phase-0 BLS-only architecture (`v0.1.0-phase0`)**, which became obsolete following **Lido LEGO RFP #12209 Amendment 1** (mandatory post-quantum `leanXMSS` + VRF + BLS dual-mode).
>
> - **DO NOT** add features, bug fixes, or PQ support inside `legacy/v1-bls/`.
> - **DO NOT** copy hand-rolled Normal World infrastructure from here into the new V4 `crates/` workspace.
> - **DELETION GATE**: This entire `legacy/` directory MUST be permanently deleted (`git rm -rf legacy/`) in **Stage 6 (Legacy Deletion & Final Cutover)** of [`docs/AI_DEV_PLAN_V4.md`](../../docs/AI_DEV_PLAN_V4.md) as soon as the clean-slate V4 workspace passes 100% BLS + `leanXMSS` + VRF + QEMU RPMB verification.

## Component Disposition Manifest

| Legacy File / Crate | Disposition | V4 Replacement (see `docs/ARCHITECTURE_V4.md`) |
| :--- | :--- | :--- |
| `crates/tz-signer-wire/` (`3,355` LOC manual codec) | **DELETE** | Fresh `crates/tz-signer-wire/` using `postcard` + `serde` (`#![no_std]`) |
| `crates/tz-signer-http/src/http_server.rs` (`1,455` LOC raw TCP HTTP) | **DELETE** | Fresh `crates/tz-signer-http/` using `axum` + `hyper` + `tokio-rustls` |
| `crates/tz-signer-http/src/json_api/` (`1,525` LOC manual JSON) | **DELETE** | Typed `serde` + `serde_json` structs |
| `crates/tz-admin-cli/` (`4,140` LOC manual CLI + raw socket client) | **DELETE** | Fresh `crates/tz-admin-cli/` using `clap` (derive) + `serde_json` + `ureq` (`rustls`) + `rayon` |
| `crates/tz-signer-core/src/engine.rs` (`1,135` LOC BLS-only god-file) | **DELETE** | Clean modular V4 `tz-signer-core` (`vault.rs`, `admin.rs`, `engine.rs`, `pq_xmss.rs`, `pq_ledger.rs`, `pq_fork.rs`) |
| `crates/tz-signer-core/src/slashing.rs` (`swm_v2` BLS-only watermarks) | **PORT LOGIC, THEN DELETE** | Port EIP-3076 minimal rule logic (`38/38` verified) into V4 `ledger/bls.rs` alongside `LeafRegion` (`swm_v3`) |
| `crates/tz-signer-core/src/ssz_root/*` (`1,475` LOC zero-dep `#![no_std]` SSZ) | **PORT INTACT, THEN DELETE** | Port into V4 `tz-signer-core/src/ssz_root/` (preserves `840/840` `consensus-specs` zero-dep `#![no_std]` TCB) |
| `crates/tz-signer-ta/src/main.rs` (`open+seek(0)+write()` RPMB commit) | **PORT PATTERN, THEN DELETE** | Port single-sector crash-atomic `PrivateRpmb` storage adapter into clean V4 `crates/tz-signer-ta/` |
| `crates/tz-signer-tests/` | **PORT VECTORS & ADVERSARIAL CASES, THEN DELETE** | Clean V4 verification suite (`BLS 840+38+81` + `leanVM` `leanXMSS` cross-check + VRF + QEMU RPMB rollback + 4 official benchmarks) |
