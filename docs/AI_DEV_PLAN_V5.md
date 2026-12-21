# Clean-Slate V5 执行与验收里程碑记录

本文件追踪 `feat/v5-clean-slate` 分支（基线 `4d4047d` 之上 Commits 1–10）的 Clean-Slate V5 实现与 G1–G6 验收状态。

## 1. Commits 1–10 交付清单

- [x] **Commit 1 (`79f0fc5`)**：同步 `lean_xmss_v25` & `keccak256_v25` 至 `leanEthereum/leanVM` `bindings-v0.26.0`（`5693a0f899bf77f02e59c567e88c8ac22302555a`）/ `ethereum/lean-xmss`（`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`，`#68` `pruning-160`），迁移并锁定 5 组向量于 `test-vectors/MANIFEST.json`。
- [x] **Commit 2 (`c339820`)**：实现 `tz-v5` 48 槽核心（`BootSeal` `88 B`、`ManifestV5` `208 B`、`AnchorV5` `48 B`、`SwmTableV5` `4,105 B`、`classify_disk` `B0/P1..P5/T1..T5/F1..F4`）及无 panic 的 v25 线协议（`0` `assert_eq!`）。
- [x] **Commit 3 (`a295b19`)**：在 `tz-signer-core` 集成编译隔离的 `EngineStore`（`LegacyV4` vs `V5CleanSlate`）、双向 F4 互斥、`ERC-8517`、`EIP-8483`（`80 B` Validator / `40 B` Builder + 任意 `pop_leaf` + 签前燃烧）、`EIP-8559` 反回滚导入与永久撤权墓碑、断电幂等 `PromoteProductionCeremony` 种子清零、坏 `upper_path` 原子提交 nonce+leaf+DPA 计数。
- [x] **Commit 4 (`d6f508a`)**：在 `tz-signer-ta` 实现 `rpmb_v5.rs` 多对象 RPMB 存储、`metrics_v5.rs` 真实 S-EL0 堆/栈遥测，移除原型目录 `offline-v5/` 与 `tools/`。
- [x] **Commit 5 (`e96c479`)**：在 `tz-signer-http` 落地 P2-3 严格 `--bind` / `--admin-bind` 独立 CA mTLS 隔离、`544 B` `.tzw5` 本地验真与自动驱逐缓存、`--enable-v25-dev-routes` 门控路由。
- [x] **Commit 6 (`8c21bcb`)**：在 `tz-admin-cli` 实现混合 `Ed25519 + leanXMSS v0.25` 治理签名（`.xmss-journal.lock` + 原子 `.xmss-journal.json`）、实时 `CMD_STATUS_V25` `v25_admin_nonce` 与 `admin_xmss_last_leaves`（`crates/tz-admin-cli/src/**` `0` `unwrap_or(1)` 退避）及全部 12 个 `v25-*` 子命令。
- [x] **Commit 7 (`b8f37c3`)**：将 `optee/qemu-harness` 中 `keccak256_v25` 改为可选依赖（满足默认构建 G1 隔离），完成隔离 3 阶段 ARMv8 OP-TEE QEMU 全量验收及 `11/11` supervisor 测试。
- [x] **Commit 8 (`e7c0dba`)**：新增 `.github/workflows/v5-ci.yml`，扩展 `scripts/v5_audit.ps1` 与 `scripts/v5_gate.ps1`，统一对齐全部 V5 架构、规范与验收文档。
- [x] **Commits 9–10（审阅收口）**：全面移除 CLI 明文密钥参数（改用 `Zeroizing` `0600` `--*-file`/`--*-stdin`）、加固 `codec.rs`/`bounded.rs` 防 OOM 反序列化与 `tz-signer-tests` 依赖门控、规范 `.gitattributes` 纯 LF 脚本与无外部 `leanVM` 的单行 Docker 4 产物构建、在 QEMU Phase 3b 实机验证 3-strike DPA 锁死与 `ResetDpaLockout` 恢复，并在 CI 中直连 `v5_audit.ps1` + `v5_gate.ps1` 及便携零密钥扫描。

## 2. G1–G6 门禁状态

| 门禁 | 状态 | 实证摘要 |
|---|---|---|
| **G1 构建隔离** | **PASS** | `scripts/v5_audit.ps1` 校验全部 8 棵依赖树；单行无外部 `leanVM` 默认生产 4 产物 AArch64 交叉编译通过（`TA_FEATURES=""`，TA `632,216 B`）；默认产品/TA/harness 零 V5/v25 依赖。 |
| **G2 密码互验与遥测** | **PASS** | `bindings-v0.26.0` 5 组向量 SHA-256 锁定校验；实机 S-EL0 实测 `resident_heap=10,296 B`、`peak_heap=100,281 B`、`peak_stack=44,224 B`、`rpmb_delta=19 frames`。 |
| **G3 职责与治理** | **PASS** | 48 槽 `Fixed`/`Orbit`、BLS+PQ 共存共享水位、`ERC-8517`、`EIP-8483`、2-of-3 混合 PQ 治理、P2-3 双层 mTLS、实机 3-strike DPA 锁死/重置恢复全量通过。 |
| **G4 存储与断电** | **PASS** | 双向 F4 互斥（Phase 3a/1b/2b）、分步 `BootSeal S1..S5`、两次真冷重启（`write_counter=56 -> 517 -> 604`）与 `b=32` 流式续跑实证通过。 |
| **G5 交接与撤权** | **PASS** | `EIP-8559` 实机导入/导出及 `--freeze-for-handover` 永久 `F3(RevokedTombstone)` 跨冷重启通过；`b=32` 尾部及 `u32::MAX` 路径按无后门边界在同源零 Mock 套件实证。 |
| **G6 生产启用** | **CLOSED** | `tz_v5::production_pq_enabled() == false`，默认 `TA_FEATURES=""`，保持纯 BLS 生产发布直至目标网络规范冻结与硬件耐久复核完成。 |

## 3. 可重复验证入口

```powershell
# 1. G1 依赖树、fail-closed 门控、零遗留符号与向量完整性审计
powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_audit.ps1

# 2. 全仓卫生（<=450 行/零 dead_code/零 ignore）、#![no_std] 与 3 档特性全量测试门禁
powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_gate.ps1
```

```bash
# 3. Ceremony supervisor 壳层测试 (11/11)
bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh

# 4. 隔离 3 阶段 ARMv8 OP-TEE QEMU 全量验收（不触碰生产容器与生产 RPMB）
CONTAINER_NAME=arm-tz-v5-accept WORK_ROOT=/tmp/tz-v5-accept \
  bash ./optee/scripts/verify_v5_p0_qemu.sh \
  --isolated-rpmb /tmp/tz-v5-accept/isolated-rpmb/rpmb_state.bin \
  --allow-reset-isolated
```
