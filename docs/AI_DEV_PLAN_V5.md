# Clean-Slate V5 执行与验收里程碑记录

本文件追踪 Clean-Slate V5（基线 `4d4047d` 之上 Commits 1–10 及 `v0.5.0-rc.2` Round 1 / Round 2 / Round 3 / Round 4 交接与安全加固提交）的实现与 G1–G6 验收状态。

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
- [x] **`v0.5.0-rc.2` Round 1 & Round 2 加固（`de4ff69`..`1f891af`）**：落地 `V5_DATA_VERSION = 6`、`DeviceAttestKey` 原子先墓碑后签名交接、`HandoverLocked` 5 入口拒签、独立 M-of-N `EmergencySkipAheadRecoverV25`、规范 EIP-8559 Draft v6 `{metadata, data[]}` JSON 与 Hoodi 3 组向量（含 `builder_stopped_v6.json`，经 `leafcheck.py` 交叉校验），并闭环 Round 2 全部 7 项 P1 与 3 项 P2（`poison_f3` 写锚失败闭锁、单活槽整板冻结边界、`--freeze-for-handover` 强制 `--out` + stderr 兜底、单调 `EpochLease` + 槽级突发重置、QEMU 唯一管理员 XMSS 叶号、Builder 职责隔离与非冻结导出门控、提交范围 `git diff --check`、完整替代板操作手册与全仓文档同步）。
- [x] **`v0.5.0-rc.2` Round 3 加固（`172227f`）**：闭环 Round 3 全部 3 项 P1 与 1 项 P2 — `P1-2A` 禁止冻结已墓碑化目标槽/零活槽板（TA + CLI 双重拒冻），`P1-2B` 严格检查 `stderr` 兜底 `write_all` + `flush` 并在双失败时显式指示 `v25-emergency-recover`，`P1-5` 跨板独立管理员密钥与全链路唯一管理员 XMSS 叶号账本，`P1-7` 空板默认参数宿主级端到端 CLI 测试（`--max-epoch 100000`）+ `.tzw5` 事实纠偏，`P2-1` 提交范围 `git diff --check` 回归测试套件。
- [x] **`v0.5.0-rc.2` Round 4 加固（`99157d9`）**：闭环 Round 4 最终收口项 — `P1-2B` 进程级无 panic `stderr` 故障诊断通道（`diag.rs` / `main.rs`，`stdout` + `0600` `TZ_ADMIN_CLI_DIAG_LOG` 低敏单行诊断 + 退出码 `3`，经 `v25_round4_cli_proc` 真实 OS 子进程 `4 + 5 + 5` 项测试在 Windows & Ubuntu 实证），`P2-1` 无 `-BaseRefOverride` 实跑 `GITHUB_BASE_REF` 范围校验回归（`5/5` 场景），`P2-2` 全部 6 个 QEMU 阶段致命管理员 XMSS 签名账本硬断言（`4/39/59/61/79/79`），以及 `docs/OPERATOR_GUIDE.md` `v25-status`/HTTP `503` vs `400`/测试层边界精准校准；全仓 `221` 个 `.rs` 文件（最大 `448` 行）、`209` 项测试全绿。

## 2. G1–G6 门禁状态

| 门禁 | 状态 | 实证摘要 |
|---|---|---|
| **G1 构建隔离** | **PASS** | `scripts/v5_audit.ps1` 校验全部 8 棵依赖树；双次独立无外部 `leanVM` 默认生产 4 产物 AArch64 交叉编译逐字节一致（`TA_FEATURES=""`，TA stripped ELF `627,536 B`，`tz-qemu-harness` `791,376 B`，`tz-signer-http` `5,190,032 B`，`tz-admin-cli` `3,610,720 B`，SHA-256 `5cc1e091...`）；默认产品/TA/harness 零 V5/v25/`DeviceAttest` 依赖与符号；`REQUIRE_PROD_TA_SIGN_KEY=1` 3 类负例均 `exit 2`。 |
| **G2 密码互验与遥测** | **PASS** | `bindings-v0.26.0` 5 组向量 SHA-256 锁定校验；实机 S-EL0 实测 `resident_heap=11,160 B`、`peak_heap=101,017 B`、`peak_stack=44,912 B`（`< 64 KiB` 目标，`20,624 B` 余量）、`rpmb_delta=19 frames`。 |
| **G3 职责与治理** | **PASS** | 48 槽 `Fixed`/`Orbit`、BLS+PQ 共存共享水位、Builder 职责隔离、`ERC-8517`、`EIP-8483`、2-of-3 混合 PQ 治理（跨板独立管理员密钥与 P2-2 致命跨阶段管理员 XMSS 账本断言 `4/39/59/61/79/79`）、P2-3 双层 mTLS、实机 3-strike DPA 锁死/重置恢复全量通过。 |
| **G4 存储与断电** | **PASS** | 双向 F4 互斥（Phase 3a/1b/2b）、分步 `BootSeal S1..S5`、`V5_DATA_VERSION = 6`、多次真冷重启（Phase 3a `56`；Phase 3b..3d `0 -> 517 -> 738`；Phase 3e Board B `0 -> 274`，冷重启后 `315`）与 `b=32` 流式续跑实证通过。 |
| **G5 交接与撤权** | **PASS** | QEMU Phase 3c/3d/3e 实机验通单活槽 `--freeze-for-handover` 永久 `F3(RevokedTombstone)` -> Board B `HandoverLocked` -> `UnlockedByTombstone` & `UnlockedByEmergencySkip` 跨冷重启；`test-vectors/eip8559/` 3 组向量经 `leafcheck.py` 交叉校验；`b=32` 尾部及 `u32::MAX` 路径按无后门边界在同源零 Mock 套件实证。 |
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
