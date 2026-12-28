# Clean-Slate V5 执行与验收里程碑记录

本文件追踪 Clean-Slate V5（基线 `4d4047d` 之上 Commits 1–10、`v0.5.0-rc.2` Round 1–7 加固提交 `fad1791`、`v0.5.0-rc.3` 目标板硬件绑定交接 PR #13 `d8a8967` 及 `v0.5.0-rc.4` Schema v2 / `--target-status-file` / TLA+ 形式化 CI 提交）的实现与 G1–G6 验收状态。

## 1. Commits 1–10 交付清单

- [x] **Commit 1 (`79f0fc5`)**：同步 `lean_xmss_v25` & `keccak256_v25` 至 `leanEthereum/leanVM` `bindings-v0.26.0`（`5693a0f899bf77f02e59c567e88c8ac22302555a`）/ `ethereum/lean-xmss`（`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`，`#68` `pruning-160`），迁移并锁定 5 组向量于 `test-vectors/MANIFEST.json`。
- [x] **Commit 2 (`c339820`)**：实现 `tz-v5` 48 槽核心（`BootSeal` `88 B`、`ManifestV5` `208 B`、`AnchorV5` `48 B`、`SwmTableV5` `4,105 B`、`classify_disk` `B0/P1..P5/T1..T5/F1..F4`）及无 panic 的 v25 线协议（`0` `assert_eq!`）。
- [x] **Commit 3 (`a295b19`)**：在 `tz-signer-core` 集成编译隔离的 `EngineStore`（`LegacyV4` vs `V5CleanSlate`）、双向 F4 互斥、`ERC-8517`、`EIP-8483`（`80 B` Validator / `40 B` Builder + 任意 `pop_leaf` + 签前燃烧）、`EIP-8559` 反回滚导入与永久撤权墓碑、断电幂等 `PromoteProductionCeremony` 种子清零、坏 `upper_path` 原子提交 nonce+leaf+DPA 计数。
- [x] **Commit 4 (`d6f508a`)**：在 `tz-signer-ta` 实现 `rpmb_v5.rs` 多对象 RPMB 存储、`metrics_v5.rs` 真实 S-EL0 堆/栈遥测，移除原型目录 `offline-v5/` 与 `tools/`。
- [x] **Commit 5 (`e96c479`)**：在 `tz-signer-http` 落地 P2-3 严格 `--bind` / `--admin-bind` 独立 CA mTLS 隔离、`544 B` `.tzw5` 本地验真与自动驱逐缓存、`--enable-v25-dev-routes` 门控路由。
- [x] **Commit 6 (`8c21bcb`)**：在 `tz-admin-cli` 实现混合 `Ed25519 + leanXMSS v0.25` 治理签名（`.xmss-journal.lock` + 原子 `.xmss-journal.json`）、实时 `CMD_STATUS_V25` `v25_admin_nonce` 与 `admin_xmss_last_leaves`（`crates/tz-admin-cli/src/**` `0` `unwrap_or(1)` 退避）及全部 12 个 `v25-*` 子命令。
- [x] **Commit 7 (`b8f37c3`)**：将 `optee/qemu-harness` 中 `keccak256_v25` 改为可选依赖（满足默认构建 G1 隔离），完成隔离 3 阶段 ARMv8 OP-TEE QEMU 全量验收及 `11/11` supervisor 测试。
- [x] **Commit 8 (`e7c0dba`)**：新增 `.github/workflows/v5-ci.yml`，扩展 `scripts/v5_audit.ps1` 与 `scripts/v5_gate.ps1`，统一对齐全部 V5 架构、规范与验收文档。
- [x] **Commits 9–10（审阅收口）**：全面移除 CLI 明文密钥参数（改用 `Zeroizing` `0600` `--*-file`/`--*-stdin`）、加固 `codec.rs`/`bounded.rs` 防 OOM 反序列化与 `tz-signer-tests` 依赖门控、规范 `.gitattributes` 纯 LF 脚本与无外部 `leanVM` 的单行 Docker 4 产物构建、在 QEMU Phase 3b 现场验证 3-strike DPA 锁死与 `ResetDpaLockout` 恢复，并在 CI 中直连 `v5_audit.ps1` + `v5_gate.ps1` 及便携零密钥扫描。
- [x] **`v0.5.0-rc.2` Round 1 & Round 2 加固（`de4ff69`..`1f891af`）**：落地 `V5_DATA_VERSION = 6`、`DeviceAttestKey` 原子先墓碑后签名交接、`HandoverLocked` 5 入口拒签、独立 M-of-N `EmergencySkipAheadRecoverV25`、规范 EIP-8559 Draft v6 `{metadata, data[]}` JSON 与 Hoodi 3 组向量（含 `builder_stopped_v6.json`，经 `leafcheck.py` 交叉校验），并闭环 Round 2 全部 7 项 P1 与 3 项 P2（`poison_f3` 写锚失败闭锁、单活槽整板冻结边界、`--freeze-for-handover` 强制 `--out` + stderr 兜底、单调 `EpochLease` + 槽级突发重置、QEMU 唯一管理员 XMSS 叶号、Builder 职责隔离与非冻结导出门控、提交范围 `git diff --check`、完整替代板操作手册与全仓文档同步）。
- [x] **`v0.5.0-rc.2` Round 3 加固（`172227f`）**：闭环 Round 3 全部 3 项 P1 与 1 项 P2 — `P1-2A` 禁止冻结已墓碑化目标槽/零活槽板（TA + CLI 双重拒冻），`P1-2B` 严格检查 `stderr` 兜底 `write_all` + `flush` 并在双失败时显式指示 `v25-emergency-recover`，`P1-5` 跨板独立管理员密钥与全链路唯一管理员 XMSS 叶号账本，`P1-7` 空板默认参数宿主级端到端 CLI 测试（`--max-epoch 100000`）+ `.tzw5` 事实纠偏，`P2-1` 提交范围 `git diff --check` 回归测试套件。
- [x] **`v0.5.0-rc.2` Round 4 加固（`99157d9`）**：闭环 Round 4 收口项 — `P1-2B` 进程级无 panic `stderr` 故障诊断通道（`diag.rs` / `main.rs`），`P2-1` 无 `-BaseRefOverride` 实跑 `GITHUB_BASE_REF` 范围校验回归（`5/5` 场景），`P2-2` 全部 6 个 QEMU 阶段致命管理员 XMSS 签名账本硬断言（`4/39/59/61/79/79`），以及 `docs/OPERATOR_GUIDE.md` `v25-status`/HTTP `503` vs `400`/测试层边界校准。
- [x] **`v0.5.0-rc.2` Round 5 加固（`be59ccd`，PR #10）**：仅触碰 `crates/tz-admin-cli/` 7 个文件 + 文档闭环 4 项 P2 — `P2-1` 三通道 URL 凭据/查询/片段脱敏（`diag_redact.rs`、`client.rs`、`diag.rs` 剥离 `userinfo@`/`?query`/`#fragment`）+ `clap` 参数解析错误无 panic 保持退出码 `2`；`P2-2` `TZ_ADMIN_CLI_DIAG_LOG` 权限/符号链接校验（**`0600` 仅属主私有权限允许追加**，组/其他可访问权限如 **`0644`** [`(mode & 0o077) != 0`] 与符号链接被拒写且追加 `0` 字节；Unix `#[cfg(unix)]` 强制 `O_NOFOLLOW`、`is_file()` 与 `(mode & 0o077) == 0`，Linux `#[cfg(target_os = "linux")]` 额外校验属主 UID 匹配 `/proc/self` UID，非 Unix Windows 拒写符号链接与非普通文件 `!is_symlink() && is_file()`）；`P2-3` `skip-ahead-recover` 断 `stderr` 无 panic（`crates/tz-admin-cli/src/` 零 `eprint`/`eprintln`）及文档精确边界（退出码 `3` 仅针对命令执行 `run()`/`execute()` 返回 `Err` 且 `stderr` 写/刷失败；`256` UTF-8 字节仅限脱敏 `detail` 正文不含固定前缀与字段名）；`P2-4` 全仓口径精准化（区分 QEMU ARMv8 OP-TEE `4.11.0` 文件模拟 RPMB `RPMB_EMU=1` 与物理硬件 eMMC RPMB、三盘独立 `write_counter`、零命中正则范围与进程测试拆分）。
- [x] **`v0.5.0-rc.2` Round 6 加固（`2ad808f`，PR #11）**：仅触碰 `crates/tz-admin-cli/` 6 个代码文件 + 文档闭环 3 项 P2 — `P2-1` 无 `;`/`,` 停止符的 fail-closed RFC 3986 三通道 URL 脱敏（经 4 变体 × 3 通道 = 12 次子进程实测）；`P2-3A` 独立 `clap` 参数解析分类（`error_code=cli_usage_error category=cli_usage`，退出码 `2`，即使帮助文本含 `v25-emergency-recover` 亦不误标为 `handover_freeze_persist_failed`/`recovery_required`）；`P2-3B` `commands_ops.rs` `skip-ahead-recover` `stderr` 警告改用 `write_stderr_line_checked` 并在断 `stderr` 时于发送 `CMD_ADMIN` 前中止（`0` panic、`0` `CMD_ADMIN`、退出码 `3`），由成对正常/断 `stderr` 真实子进程实测验证。
- [x] **`v0.5.0-rc.2` Round 7 加固（`fad1791`，PR #12）**：仅触碰 `crates/tz-admin-cli/` 6 个文件闭环最终 `P2-1` 幂等 `<redacted-url>` URL 脱敏与三通道精确 `assert_eq!` 断言。
- [x] **`v0.5.0-rc.3` 目标板硬件绑定交接（Wave 1 `d849c9f` + Wave 2 `ba3b1f4` + Wave 3A `7473ba89` + Wave 3B 纯文档同步）**：
  - **Wave 1 (`d849c9f`)**：在 `tz-v5` 新增 `HANDOVER_TARGET_TRANSFER_ID_DOMAIN = b"TZ-EIP8559-TARGET-V5"` 与 `compute_target_bound_transfer_id(target_device_pk, target_nonce)`（`#[cfg(feature = "experimental-suites")]`，默认构建零泄露），在 `tz-signer-wire` 升级导出/导入线协议（导出携带 `target_device_pk` + `target_nonce`，导入刻意仅带 `target_nonce` 省略 `target_device_pk`），在 `tz-signer-core` 执行 TA 内 RFC 8032 规范 `y < p` + 非小阶 `validate_ed25519_pk`、非自绑定与 `local_device_pk` 目标绑定校验（`32 B` SHA-256 摘要（`TZ-EIP8559-HANDOVER-V5`，`attest_schema_version = 2`）+ `64 B` Ed25519 签名 + `48 B` `AnchorV5` 墓碑，`V5_DATA_VERSION = 6`、`TaError 0..=23` 保持不变），并新增 `v5_target_board_binding.rs` 单元/核心测试。
  - **Wave 2 (`ba3b1f4`)**：在 `tz-admin-cli` 以 `--target-device-pk` + 可选 `--target-nonce` 替换 `v25-export-eip8559 --transfer-id`，落地发送 SMC 前置校验与 EIP-8559 Draft v6 JSON `tz_handover` `target_device_pk`/`target_nonce` 字段，更新 Hoodi `frozen_handover_v6.json` 及独立 Python 3 验真脚本（`leafcheck.py` 4 组 `0/0/0/1`），新增 `v25_target_board_binding_cli.rs`。
  - **Wave 3A (`7473ba89`) & PR #13 (`d8a8967`)**：版本升至 `0.5.0-rc.3`（`lean_xmss_v25`/`keccak256_v25` 维持 `0.1.0`），在 `optee/qemu-harness` 与 `verify_v5_p0_qemu.sh` 落地 Board B 预初始化（`v5-board-b-preinit`）、第三块 Board C 三连硬件重放拒收（`v5-board-c-replay`）与无擦除续跑 Board B（`resume_phase_rpmb`）验收，实测 QEMU ARMv8 OP-TEE `4.11.0` 全流程通过。
- [x] **`v0.5.0-rc.4` Schema v2、`--target-status-file` 守卫与 TLA+/TLC 形式化 CI（Wave 1 `532690e` + Wave 2 验收与文档同步）**：
  - **Wave 1 (`532690e`)**：升版 `HANDOVER_ATTEST_SCHEMA_VERSION = 2`（`crates/tz-v5/src/handover.rs`），在 `tz-admin-cli` 严格拒收 `v1`/非 `v2` 并新增 `--target-status-file <path>` 预检门控（常规非符号链接文件 `<= 256 KiB`、`O_NOFOLLOW|O_NONBLOCK`、`boot_state == "P5Sealed"`、必选 `storage_fault == null`、规范 Ed25519 公钥、可选 `init_id`［省略或 `null` 允许，非 `null` 时须为合法非全零 32 字节 hex］、双通道校验，本地预检零 SMC/零管理叶消耗、自绑定保护仅 1 次只读 `CMD_STATUS_V25` 后即中止且零导出 SMC/零管理叶/零写入），新增 [`formal/`](../formal/README.md) TLA+/TLC 模型（`V5SingleBoard.tla`、`V5Handover.tla`、4 组注入故障 `formal/faults/`、SHA-256 锁定 `formal/check.sh`）及 `linux-formal-tlc` CI 任务（5/5 CI），在 QEMU `v25_accept_v5_board_c.rs` 新增 `assert_frozen_attestation_v2_only`，并将各 crate 版本升至 `0.5.0-rc.4`（`lean_xmss_v25`/`keccak256_v25` 维持 `0.1.0`）。
  - **Wave 2（隔离 QEMU、双次 `:ro` 4 产物构建与 5/5 CI）**：实测 `formal/check.sh` 6/6 通过（`V5SingleBoard` `81` 独立状态 / `183` 生成状态、`V5Handover` `402` 独立状态 / `1,508` 生成状态、`4/4` 注入故障 `exit 12`）；实测 QEMU ARMv8 OP-TEE `4.11.0` 全阶段通过（`550s` / `9m10s`，`exit 0`，`"schema_v2_attestation_verified_and_v1_rejected": true`，三板 `AdminSigLedger` `107/107`，4 块隔离模拟 RPMB 盘）；双次 `:ro` 隔离 4 产物构建 100% 逐字节确定性复现（`212s` / `188s`，`diff_bytes_outside_sig=0`，`TOTAL_LEAKAGE_HITS=0`，`REQUIRE_PROD_TA_SIGN_KEY=1` 3 负例 `exit 2`）；`229` 个非 vendored `.rs` 文件（最大 `448` 行）、`319` 个已跟踪文件、`18` 篇文档（`61` 链接、`0` 断链）、Windows `265` / Unix `268` 项测试全绿。

## 2. G1–G6 门禁状态

| 门禁 | 状态 | 实证摘要 |
|---|---|---|
| **G1 构建隔离** | **PASS** | `scripts/v5_audit.ps1` 校验全部 8 棵依赖树；双次独立 `:ro` 无外部 `leanVM` 默认生产 4 产物 AArch64 交叉编译逐字节一致（`TA_FEATURES=""`，`212s` / `188s`，`0` 网络拉取，TA `ta_shdr_digest` `61a44b0d28893e653afc920ba8e4a936bc686796c0b3f1a02e2536a975f244ea`，TA stripped ELF `627,536 B` `eebba0ce380a8108d1b26ae05bbd3f962c5ec3da273332b0813ceb3c02807b85`，`ta_nosig_sha256` `74bfc22063305c2cee5bbf4c5dd3bad46be7ae2288eabe2da188dfcb2ff24926`，`tz-qemu-harness` `791,376 B` `fc7b334c637702d8e1fb1a789d61ecfb9c136574658cb005b60a511fd284ee25`，`tz-signer-http` `5,190,032 B` `593dc6c076fae93e702a8bc1808fb667ebe77208565da5d1162a47cf018e3948`，`tz-admin-cli` `3,610,720 B` `3c0306c947854f964a905f73e6f255f221da19e6b56923c710d91191b3f32f57`）；默认产品/TA/harness 对 V5 实验符号正则 `tz-v5\|tz_v5\|lean_xmss_v25\|keccak256_v25\|DeviceAttest\|device_attest\|TZ-EIP8559-TARGET-V5` 零依赖、零构建日志命中、零 `strings`/`readelf -aW` 命中；`REQUIRE_PROD_TA_SIGN_KEY=1` 3 类负例均 `exit 2`。 |
| **G2 密码互验与遥测** | **PASS** | `bindings-v0.26.0` 5 组向量 SHA-256 锁定校验；QEMU ARMv8 OP-TEE `4.11.0`（文件模拟 RPMB `RPMB_EMU=1`）S-EL0 实测 `resident_heap=11,160 B`、`peak_heap=101,017 B`、`peak_stack=45,024 B`（`< 64 KiB` 目标，`20,512 B` 余量）、`rpmb_delta=19 frames`。 |
| **G3 职责与治理** | **PASS** | 48 槽 `Fixed`/`Orbit`、BLS+PQ 共存共享水位、Builder 职责隔离、`ERC-8517`、`EIP-8483`、2-of-3 混合 PQ 治理（三板互不相交独立管理员密钥与 P2-2 致命跨阶段管理员 XMSS 账本断言 `4/2/39/71/73/83/107/107`）、P2-3 双层 mTLS、QEMU Phase 3b 3-strike DPA 锁死/重置恢复全量通过。 |
| **G4 存储与断电** | **PASS** | 在 QEMU ARMv8 OP-TEE `4.11.0` 文件模拟 RPMB（`RPMB_EMU=1`，`optee/Dockerfile:71, 106`，区别于物理硬件 eMMC RPMB）实证双向 F4 互斥（Phase 3a/1b/2b）、分步 `BootSeal S1..S5`、`V5_DATA_VERSION = 6`、四块独立隔离盘冷重启与无擦除续跑（Phase 3a 旧 V4 盘 `56 -> 57`；Board A V5 盘 `0 -> 517 -> 738 -> 739`；Board C V5 盘 `0 -> 145`；Board B 替代 V5 盘 `0 -> 84 -> 275 -> 316`）与 `b=32` 流式续跑；`formal/V5SingleBoard.tla` 穷举 `81` 独立状态验证全部 5 项安全不变量。 |
| **G5 交接与撤权** | **PASS** | QEMU Phase 3b-pre/3c/3d/3d-c/3e 现场验通 Board B 预初始化 -> Board A 单活槽目标绑定 `--freeze-for-handover --target-device-pk <pk_B>` 永久 `F3(RevokedTombstone)` -> Board C `v2`-only 验签（`"schema_v2_attestation_verified_and_v1_rejected": true`）与三连硬件重放拒收（`PolicyViolation`/`PolicyViolation`/`InvalidSignature`，`manifest_gen 2 -> 2`）-> 无擦除续跑 Board B `UnlockedByTombstone` & `UnlockedByEmergencySkip` 跨冷重启；`formal/V5Handover.tla` 穷举 `402` 独立状态 + 4 组注入故障反例 `exit 12`；`test-vectors/eip8559/` 3 组向量经独立 Python 3 验真脚本与 `leafcheck.py` 交叉校验；`b=32` 尾部及 `u32::MAX` 路径按无后门边界在同源零 Mock 套件实证。 |
| **G6 生产启用** | **CLOSED** | `tz_v5::production_pq_enabled() == false`，默认 `TA_FEATURES=""`，保持纯 BLS 生产发布直至目标网络规范冻结与硬件耐久复核完成。 |

## 3. 可重复验证入口

```powershell
# 1. G1 依赖树、fail-closed 门控、零 V5 实验/遗留符号与向量完整性审计
powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_audit.ps1

# 2. 全仓卫生（<=450 行/零 dead_code/零 ignore）、#![no_std] 与 3 档特性全量测试门禁
powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_gate.ps1
```

```bash
# 3. Formal TLA+ / TLC 验证（2 正向模型 + 4 注入故障反例）
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/check.sh

# 4. Ceremony supervisor 壳层测试 (11/11)
bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh

# 5. 隔离 3 阶段 ARMv8 OP-TEE QEMU 全量验收（不触碰生产容器与生产 RPMB）
CONTAINER_NAME=arm-tz-v5-accept WORK_ROOT=/tmp/tz-v5-accept \
  bash ./optee/scripts/verify_v5_p0_qemu.sh \
  --isolated-rpmb /tmp/tz-v5-accept/isolated-rpmb/rpmb_state.bin \
  --allow-reset-isolated
```
