# `formal/` — TLA+ / TLC Formal Verification for V5 Clean-Slate & Target-Board-Bound Handover

Bounded exhaustive state-space models of the `tz-eth-signer` V5 Clean-Slate Secure World state machine and multi-board target-bound handover protocol (`attest_schema_version = 2`, `TZ-EIP8559-TARGET-V5`), checked with TLA+ TLC (`tla2tools.jar v1.7.4`, SHA-256 pinned).

## 1. Modeling Scope

- **`V5SingleBoard.tla` / `V5SingleBoard.cfg`** (`FaultMode = "None"`):
  - Stepwise `BootSeal` `S1..S5` (`B0 -> P1 -> P2 -> P3 -> P4 -> P5Sealed`)
  - Single-anchor atomic A/B commit protocol (stage inactive `SWM_v5` + `ManifestV5`, then flip `AnchorV5` **before** WOTS+C signing)
  - Arbitrary power loss & cold-reboot recovery via `classify_disk` (`V5CleanSlateStore::open`)
  - Permanent `gen == 0` `ANCHOR_FLAG_REVOKED` handover freeze (`F3(RevokedTombstone)`) & write-error `poison_f3`
  - Monotonic `AnchorV5` generation tracking (`maxCommittedGen`) & anti-rollback verification (`NoRollbackToStaleGen`)
  - Verified invariants: `TypeOK`, `NoLeafReuse`, `NoUnsealedOperationalSign`, `RevokedIsPermanent`, `NoRollbackToStaleGen`
- **`V5Handover.tla` / `V5Handover.cfg`** (`FaultMode = "None"`):
  - 4 independent hardware boards (`BoardA`, `BoardB`, `BoardC_v2`, `BoardC_v1`) sharing the same backup validator seed
  - Board A write-ahead permanent `F3(RevokedTombstone)` commit + readback verification before `DeviceAttest` `v2` (`[2, 6, 1]`) signing
  - Target-board-bound `TZ-EIP8559-TARGET-V5` unlock on `BoardB` (`UnlockedByTombstone`)
  - 3-way cross-board replay & tamper probes (`UntouchedReplay`, `ForgedTransferId`, `ForgedReceipt`) plus `v1` downgrade (`V1Downgrade`) against `BoardC_v2` / `BoardC_v1`
  - Dead-board / mistyped-target-key M-of-N `EmergencySkipAheadRecoverV25` (`UnlockedByEmergencySkip`) after Board A is confirmed `F3Revoked`
  - Verified invariants: `TypeOK`, `NoCrossBoardLeafReuse`, `SingleTargetTombstoneUnlock`, `NoSigningWhileHandoverLocked`, `ReadbackFailNeverSignsAttestation`
- **4 Planted-Fault Negative Controls (`formal/faults/`)**:
  - `Fault1_SignBeforeAnchor.cfg` -> proves TLC catches `NoLeafReuse` (`exit 12`) if signing precedes `AnchorV5` persistence
  - `Fault2_ReadbackFailStillSigns.cfg` -> proves TLC catches `ReadbackFailNeverSignsAttestation` (`exit 12`) if Board A signs after anchor readback failure
  - `Fault3_SkipTargetOrV1Downgrade.cfg` -> proves TLC catches `NoCrossBoardLeafReuse` (`exit 12`) if target-board binding or `v2` schema verification is bypassed
  - `Fault4_UnlockLockedWithoutTombstone.cfg` -> proves TLC catches `NoSigningWhileHandoverLocked` (`exit 12`) if a `HandoverLocked` board signs without verified unlock

## 2. 1-to-1 Rust Source Mapping

| TLA+ Model & Action / Invariant | Rust Source Anchor |
| :--- | :--- |
| `V5SingleBoard::BootStep`, `PowerLossCrash` (`classify_disk`) | [`crates/tz-v5/src/boot_classify.rs`](../crates/tz-v5/src/boot_classify.rs), [`crates/tz-signer-core/src/v5_store.rs`](../crates/tz-signer-core/src/v5_store.rs) (`V5CleanSlateStore::open`) |
| `V5SingleBoard::StageCommit`, `CommitAnchorAndSign` (`NoLeafReuse`) | [`crates/tz-signer-core/src/v5_commit.rs`](../crates/tz-signer-core/src/v5_commit.rs) (`commit_snapshot`), [`crates/tz-signer-core/src/v5_sign.rs`](../crates/tz-signer-core/src/v5_sign.rs) |
| `V5SingleBoard::FreezeRevoke`, `FreezeWriteErrorPoison` (`RevokedIsPermanent`) | [`crates/tz-v5/src/boot_seal.rs`](../crates/tz-v5/src/boot_seal.rs) (`AnchorV5`), [`crates/tz-signer-core/src/v5_commit.rs`](../crates/tz-signer-core/src/v5_commit.rs) (`poison_f3`, `commit_revocation_anchor`) |
| `V5Handover::BoardAFreezeSuccess`, `BoardAFreezeReadbackFail` (`ReadbackFailNeverSignsAttestation`) | [`crates/tz-signer-core/src/v5_handover.rs`](../crates/tz-signer-core/src/v5_handover.rs) (`execute_eip8559_export_v5`), [`crates/tz-signer-core/src/v5_commit.rs`](../crates/tz-signer-core/src/v5_commit.rs) (`commit_revocation_anchor`) |
| `V5Handover::BoardBUnlockByTombstone`, `BoardCTamperOrDowngrade` (`NoCrossBoardLeafReuse`, `SingleTargetTombstoneUnlock`) | [`crates/tz-v5/src/handover.rs`](../crates/tz-v5/src/handover.rs) (`HANDOVER_ATTEST_SCHEMA_VERSION = 2`, `compute_target_bound_transfer_id`, `compute_handover_attestation_digest`), [`crates/tz-signer-core/src/v5_handover.rs`](../crates/tz-signer-core/src/v5_handover.rs) (`verify_frozen_tombstone_proof`, `execute_eip8559_import_v5`) |
| `V5Handover::BoardBSkipAheadRecover`, `NoSigningWhileHandoverLocked` | [`crates/tz-signer-core/src/v5_recovery.rs`](../crates/tz-signer-core/src/v5_recovery.rs) (`execute_import_validator_v5`, `execute_emergency_skip_ahead_v5`), [`crates/tz-signer-core/src/v5_sign.rs`](../crates/tz-signer-core/src/v5_sign.rs) |

## 3. Trusted Assumptions & Scope Boundaries

1. **Cryptographic primitives are idealized**: SHA-256 collision resistance, Ed25519 EUF-CMA unforgeability (`DeviceAttestKey`), and `leanXMSS` v0.25 one-time WOTS+C security are assumed; concrete cryptography is verified separately via upstream `bindings-v0.26.0` vectors and zero-mock Rust / QEMU suites.
2. **RPMB single-object atomicity**: Hardware eMMC RPMB authenticated writes (`AnchorV5`, `48 B` / 1 frame) are modeled as atomic with monotonic hardware write counter; physical silicon eMMC durability and bus-level fault injection are outside symbolic TLC scope.
3. **Emergency skip-ahead operational precondition**: `BoardBSkipAheadRecover` models the operator precondition enforced by `--confirm-dead-board-no-tombstone` (Board A is confirmed permanently dead/frozen `F3Revoked` and `--skip-range` covers all leaves Board A could have signed).
4. **Bounded finite-state abstraction**: Leaf indices (`MaxLeaf`) and anchor generations (`MaxGen`) are bounded to small finite ranges for exhaustive TLC exploration; structural induction over the monotonic cursor/interval algebra is backed by `tz-v5` unit & property tests.

## 4. Reproduction

Requires Java 17+ (CI uses Temurin 21), `curl`, and `sha256sum` (or `shasum` / `python3`):

```bash
# Downloads & SHA-256-verifies tla2tools.jar v1.7.4 into ~/.cache/tz-v5-formal (never inside repo)
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/check.sh
```

## 5. License

Dual-licensed under `MIT OR Apache-2.0`, matching the root repository.
