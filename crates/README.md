# `crates/` — Clean-Slate V4 Dual-Mode Workspace (BLS12-381 + `leanXMSS` + VRF)

This directory holds **exclusively** the new V4 clean-slate Rust workspace defined in:
- [`docs/ARCHITECTURE_V4.md`](../docs/ARCHITECTURE_V4.md)
- [`docs/AI_DEV_PLAN_V4.md`](../docs/AI_DEV_PLAN_V4.md)

Legacy Phase-0 BLS-only crates have been quarantined in [`legacy/v1-bls/`](../legacy/v1-bls/DEPRECATED.md) and are scheduled for complete deletion once V4 reaches full verification parity.

Do not place hand-rolled HTTP parsers, hand-rolled JSON lexers, manual binary `write_u64` codecs, or legacy `swm_v2` structures in this directory.
