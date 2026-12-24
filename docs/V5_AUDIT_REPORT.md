# V5 Clean-Slate 验收证据索引

本文件记录 `v0.5.0-rc.2` 候选版本（在 `v0.5.0-rc.1` 基础上新增 `V5_DATA_VERSION = 6`、`DeviceAttestKey` 原子墓碑交接、`HandoverLocked` 5 入口拒签、独立 M-of-N `EmergencySkipAheadRecoverV25`、Round 2（7 P1 + 3 P2）、Round 3（3 P1 + 1 P2）、Round 4（`P1-2B` 进程级无 panic `stderr` 故障诊断通道 + `P2-1` `GITHUB_BASE_REF` 范围校验 + `P2-2` QEMU 管理员 XMSS 账本硬断言）、Round 5（`P2-1` 三通道 URL 脱敏与 `clap` 退出码 `2` + `P2-2` Unix/Linux/非 Unix `TZ_ADMIN_CLI_DIAG_LOG` 权限/UID/符号链接校验 + `P2-3` `skip-ahead-recover` 断 `stderr` 无 panic 与文档精度 + `P2-4` 全仓口径精准化，合入 `be59ccd` PR #10）、Round 6（`P2-1` 无 `;`/`,` 停止符的 fail-closed RFC 3986 三通道 URL 脱敏、`P2-3A` 独立 `clap` `cli_usage` 退出码 `2` 分类不误标为恢复错误、`P2-3B` `skip-ahead-recover` `write_stderr_line_checked` 断 `stderr` 在发 `CMD_ADMIN` 前中止，合入 `2ad808f` PR #11）与 Round 7（`P2-1` 单一数学幂等占位符 `<redacted-url>` 消除双重脱敏重复占位符、`sanitize_url_arg` + 空白分词 `redact_urls_in_text` 覆盖 RFC 3986 单引号 `'` / 无协议头 URL / 数字开头协议头 `1http://`/`99://`、三通道精确 `assert_eq!` 断言，冻结代码提交 `21210d9a`）加固及规范 EIP-8559 Draft v6 JSON）已实证取得的证据与明确的物理/发布边界。G6 生产启用门控继续维持关闭（`tz_v5::production_pq_enabled() == false`）。

---

## G1 构建隔离与默认生产零泄露（PASS）

- **工具链与门禁**：Rust `1.96.0` + `RUSTFLAGS="-D warnings"`；可重复验证入口为 `scripts/v5_audit.ps1`、`scripts/v5_gate.ps1`（覆盖 3 档特性 `--workspace --all-targets --locked`）及 GitHub Actions 工作流 `.github/workflows/v5-ci.yml`（Windows `pwsh` 直接执行 `v5_audit.ps1` + `v5_gate.ps1`，Linux 执行全量 G1/测试/supervisor/dry-run 与自包含便携零密钥零路径扫描）。
- **8 棵依赖树 G1 实证**（`scripts/v5_audit.ps1` 逐树断言，临时日志写入 `$env:TEMP` 不污染工作区）：
  - 默认 workspace crate（`tz-signer-core`、`tz-signer-wire`、`tz-signer-http`、`tz-admin-cli`）：`0` `tz-v5`、`0` `lean_xmss_v25`、`0` `keccak256_v25`、`0` `test-utils`。
  - 默认 `tz-signer-ta`（`TA_FEATURES=""`）：`0` `tz-v5`、`0` `lean_xmss_v25`、`0` `keccak256_v25`、`0` `tokio/serde_json/axum/rayon/test-utils/std`。
  - 实验 `tz-signer-ta`（`experimental-suites` 及 `experimental-suites,v25-dev-unlocked`）：正向包含 `tz-v5`、`lean_xmss_v25`、`keccak256_v25`，且 `0` `tokio/serde_json/axum/rayon/test-utils/std`。
  - 默认 `optee/qemu-harness`：`0` `tz-v5`、`0` `lean_xmss_v25`、`0` `keccak256_v25`。
- **源码可复现参考构建（Source-Reproducible Reference Build：`0.5.0-rc.2` V5 默认 BLS-only 配置 `TA_FEATURES=""`、`HARNESS_FEATURES=""`，`TA_VERSION=1`，`SOURCE_DATE_EPOCH=1700000000`，由 OP-TEE `default_ta.pem` 开发签名 — 严禁用于生产部署）**（单行可复现命令，无需外部 `leanVM` 检出，`.gitattributes` 保证纯 LF，双次独立隔离目录构建完成后已彻底清理）：
  - **三项生产发布阻断声明**：(a) `v0.5.0-rc.2` 采用**纯源码发布策略**（`assets = []`，绝不发布任何 `default_ta.pem` 签名的 `.ta` 或二进制附件）；(b) 下表校验和仅用于验证源码可复现编译出的裸 ELF 载荷（`ta_elf_sha256` / `ta_nosig_sha256` / `ta_shdr_digest`）与主机二进制一致性；(c) 任何生产部署必须离线配置硬件保护的 `TA_SIGN_KEY`（配合 `REQUIRE_PROD_TA_SIGN_KEY=1`，未设、指向 `default_ta.pem` 或指向字节相同的伪装开发密钥均实测以 `exit 2` 阻断）并关闭 `CFG_RPMB_TESTKEY` / `CFG_RPMB_WRITE_KEY` 重新签名。
  ```bash
  OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh
  ```
  - `ta/7a519e32-1220-49f0-a831-012209abcdef.ta`（`628,120` B，参考开发签名 — 严禁生产部署；`optee/scripts/build_ta_and_http.sh` 保留 OP-TEE `sign_encrypt.py` 的 `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` / `0x70414930` 每次签名 32B 随机盐，因此仅 512 字节 RSA-4096 签名字段 `[52..564)` 每次重签合法变化，其余全部 `627,608` 字节经连续两次独立构建实测 100% 逐字节可复现，`diff_bytes_outside_sig = 0`）：
    - 确定性 SHDR `digest`（`SHA-256(shdr[0..20] || shdr_bootstrap_ta[564..584] || elf[584..])`）：`0d47fb51e3bcfb6fb80e56997c3af1634a5571f86b135f2b1bce39e45f54987d`
    - 确定性 stripped ELF 载荷（`[584..628120)`，`627,536` B）：`5ee4d21e3e8e26f48c4b5f99e3e6a7dee9c5bba99d28355741b9eab6e6eeb86c`（去签名全文件 `[0..52) || [564..628120)` 共 `627,608` B SHA-256：`cd3ef2c819eeefef23a77eb4881692f97358cad6fc50df0776cc68bbe9ee4114`）
    - 已签 `.ta` RSASSA-PSS 随机盐行为：每次由 `sign_encrypt.py` 重签时仅 512 字节 RSA-4096 签名字段 `[52..564)` 合法变化，双次构建在签名字段之外全部 `627,608` 字节实测 `diff_bytes_outside_sig = 0`（严禁部署 `default_ta.pem` 签名产物）。
    - 独立单行复核命令（对任意新签 `.ta` 提取并校验确定性 SHDR `digest` 与 stripped ELF SHA-256）：
      ```bash
      python3 -c 'import hashlib,pathlib,struct,sys,uuid; d=pathlib.Path(sys.argv[1]).read_bytes(); m,t,n,a,hs,ss=struct.unpack("<IIIIHH",d[:20]); s,e=20+hs,20+hs+ss; bs,elf=d[e:e+20],d[e+20:]; dig=hashlib.sha256(d[:20]+bs+elf).digest(); ver=struct.unpack("<I",bs[16:20])[0]; assert m==0x4f545348 and t==1 and hs==32 and len(elf)==n and d[20:s]==dig; print(f"uuid={uuid.UUID(bytes=bs[:16])} ver={ver} algo=0x{a:08x} sig=[{s}..{e}) ({ss}B) shdr_digest={dig.hex()} elf_sha256={hashlib.sha256(elf).hexdigest()} elf_bytes={n} nosig_sha256={hashlib.sha256(d[:s]+d[e:]).hexdigest()} ta_bytes={len(d)}")' <path/to/7a519e32-1220-49f0-a831-012209abcdef.ta>
      ```
  - `bin/tz-qemu-harness`（`791,376` B）: SHA-256 `45c5a89b04ecf2d7f282456947efddce94c0286f8b8d4f75c8448cece2a2a16b`（`HARNESS_FEATURES=""` 默认 BLS-only，双次构建 100% 逐字节一致）
  - `bin/tz-signer-http`（`5,190,032` B）: SHA-256 `9e9c160a17cc2a562dab31bf6370a28d17ac78cecbc445d9a5a4de79f493de8c`（双次构建 100% 逐字节一致）
  - `bin/tz-admin-cli`（`3,610,720` B）: SHA-256 `aafe883cb8cfda1f5fa83f41d3f8ed3d925838c0d9f4963891cc48436b3fd009`（双次 `:ro` 隔离构建 `273s` / `253s`，`0` 网络拉取，100% 逐字节一致）
  - 以上 `0` 命中证明明确限定于 V5 实验符号/字符串模式 `tz-v5|tz_v5|lean_xmss_v25|keccak256_v25|DeviceAttest|device_attest`：完整默认构建日志及全部 4 产物经 `strings` 与 `aarch64-linux-gnu-readelf -aW`（容器与宿主双侧）核查对该模式均为严格 **0 命中**。所有隔离构建均在独立临时目录执行并在采集完整校验和后彻底删除，不触碰任何已有部署环境或持久化 RPMB 状态。

---

## G2 密码学互验与 S-EL0 资源实测（PASS）

- **上游精确锁定**：`lean_xmss_v25` 与 `keccak256_v25` 已同步至 `leanEthereum/leanVM` tag `bindings-v0.26.0`（`5693a0f899bf77f02e59c567e88c8ac22302555a`）/ `ethereum/lean-xmss`（`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`，PR `#68` `pruning-160`）。
- **5 组上游向量校验**：`test-vectors/MANIFEST.json` 锁定并校验 `test-vectors/lean_xmss/{spec.hex,known_answer.hex,known_answer_rejects.hex,reference.hex,v25_pruned_registration.txt}` 全部字节数与 SHA-256；规范 EIP-8559 Draft v6 Hoodi 交接向量（`test-vectors/eip8559/{frozen_handover_v6.json,earlier_unfrozen_v6.json,builder_stopped_v6.json}`）经 `leafcheck.py --json` 实测单文件退出码 `0`/`0`/`0`、目录比较退出码 `1`（精确 `1` 条 `old_history`）。
- **真实 AArch64 OP-TEE S-EL0 遥测**（`v0.5.0-rc.2` Phase 3c 实测，`12 MiB` heap / `256 KiB` stack，`--wrap=memalign`/`--wrap=free` + AArch64 `sp` 高水位）：
  - `resident_heap_bytes`: **`11,160` B**（`10.90 KiB`，`< 0.09%` of `12 MiB`）
  - `peak_heap_bytes`: **`101,017` B**（`98.65 KiB`，`< 0.81%` of `12 MiB`）
  - `peak_stack_bytes`: **`44,912` B**（`43.86 KiB`，`17.1%` of `256 KiB`，距 `64 KiB` 目标余量 `20,624 B`）
  - `last_batch_rpmb_write_delta`（PQ `CMD_SIGN_V25` 与 BLS `CMD_SIGN_BATCH` 均为）：**`19` frames**（`SWM_v5` `4,105 B` = `17` + `ManifestV5` `208 B` = `1` + `AnchorV5` `48 B` = `1`）

---

## G3–G5 隔离 QEMU ARMv8 OP-TEE Phase 1a..3e 验收（PASS）

在 QEMU ARMv8 运行真实 OP-TEE OS `4.11.0` S-EL0 TA 调用（`/dev/tee0`、`CFG_RPMB_FS=y`、`CFG_REE_FS=n`、**基于文件模拟 RPMB `RPMB_EMU=1`，见 `optee/Dockerfile:71, 106` — 明确区别于物理硅片 / 物理硬件 eMMC RPMB**）直接由仓内执行隔离 Phase 1a..3e + 双向 F4 全量验收（`verify_v5_p0_qemu.sh --isolated-rpmb <isolated-rpmb-file>`，耗时 `358s` / `5m58s`，退出码 `0`，零临时源码副本拷贝、零 TA/core 后门；该轮实测采集自 Round 4 `99157d94`，Round 5–7 仅改动 `crates/tz-admin-cli/` + 文档，对 TA/core/wire/http/QEMU harness 零修改，因此 Round 5–7 未重跑 QEMU；物理硅片 eMMC RPMB 仍属宿主/QEMU CI 范围之外）：

- **Phase 1a（V5 默认 BLS-only TA `TA_FEATURES=""`，`627,536 B` ELF）**：11/11 `CMD_*_V25` 全部返回 `InvalidFrame`，默认 BLS 签名健康（独立旧 V4 模拟 RPMB 盘 `write_counter = 56`）。
- **Phase 2a（实验锁定 TA `experimental-suites`，`631,632 B` ELF）**：11/11 `CMD_*_V25` + 4 个旧 PQ 入口全部返回 `InvalidScheme`，默认 BLS 签名健康。
- **Phase 3a（F4 双向互斥，dev-unlocked TA `750,176 B` ELF 对 Phase 1a 旧 V4 盘 `write_counter = 56 -> 57`）**：立即硬停 `MixedLegacyV4`，所有 init/admin/pubkeys/sign 均返回 `StorageError`；P2-2 致命管理员 XMSS 账本断言 `v5-f4-refuse-v4-disk`：**`4/4`**。
- **Phase 3b（纯净 V5 `B0` Boot 1，独立 Board A V5 盘起始 `write_counter = 0`）**：拒 V4 `CMD_INIT`（`InvalidScheme`）；分步 `BootSeal S1..S5`（`P1 -> P2 -> P3SwmPending -> P4BootSealBPending -> P5Sealed`）2-of-3 混合 PQ 治理（`b=6` 每消息唯一单调管理员 XMSS 叶号、`v25_admin_nonce=13`、`admin_xmss_last_leaves=[17, 18, null]`，叶号重放返回 `UnauthorizedAdmin`；P2-2 致命账本断言 `v5-boot1`：**`39/39`**）；`b=17..31` 返回 `CapacityExceeded`；`ERC-8517` 路径冲突返回 `PolicyViolation`；4 槽并存（Slot 0 `b=6` `Mode::Orbit` + 80 B PoP `pop_leaf=3` + 原生 BLS+PQ 共存 + 拒 `u32::MAX`；Slot 1 `b=4` Builder + 40 B PoP + Builder 职责隔离拒签 `BlockProposal`/`Attestation` 返回 `PolicyViolation` 零烧叶并签发验真 `VoluntaryExit` + `RotatePolicyV25` + **实测 3 次 DPA 锁死 `dpa_strikes==3` / 第 4 次合法请求拒返 `ValidatorLockedDpa` -> M-of-N `ResetDpaLockout` -> 第 5 次合法 XMSS 签发验真 `"live_3strike_dpa_lockout_and_reset_recovery_verified": true`** + `DisableValidator` 墓碑；Slot 2 `b=4` `Mode::Fixed` + `VoluntaryExit`；Slot 3 `b=32` 流式仪式 subchunks `0..2` + 提前 promote 被拒）。
- **Phase 3c（Board A 冷重启 1 -> Boot 2，`write_counter: 0 -> 517`）**：Slot 3 `b=32` 从 RPMB 续跑（`subchunks 3..=4 -> next_subchunk=5`）；Slot 1 墓碑与罚没重放持久保留；采集稳态 S-EL0 遥测；暴露 Board A `device_attest_pk_a`（`0xbc5364d9...1853`）与 `import_x25519_pk_a`；实测 `CMD_EIP8559_IMPORT_V25`、活跃槽非冻结导出拒返 `PolicyViolation`、停用 Builder Slot 1 零水位导出、停用 Slot 0 非冻结导出、多活槽 `--freeze-for-handover` 拒返 `PolicyViolation` -> 停用 Slot 0 & 2 -> 单活槽 Slot 4 `--freeze-for-handover`（`AnchorV5.gen==0`、`ANCHOR_FLAG_REVOKED` 及 64B Ed25519 `DeviceAttest` 证明），冻结后立刻拒签（`StorageError`；P2-2 致命账本断言 `v5-boot2`：**`59/59`**）。
- **Phase 3d（Board A 冷重启 2 -> Boot 3 Revoked，`write_counter: 517 -> 738`）**：`boot_state="F3"`、`storage_fault="Some(RevokedTombstone)"`，PQ/BLS/管理永久拒签；P2-2 致命账本断言 `v5-boot3-revoked`：**`61/61`**。
- **Phase 3e（替代板 Board B 第三块独立空盘 RPMB + 冷重启，`write_counter: 0 -> 274 -> 315`）**：使用与 Board A 完全不相交的独立管理员 Ed25519 + leanXMSS 密钥集并执行 P2-2 致命跨板管理员 XMSS 叶号唯一性账本断言（`"cross_board_admin_leaf_uniqueness_verified": true`，`v5-boot4-handover`：**`79/79`**，`v5-boot4-handover-reboot`：**`79/79`**）；生成独立 `device_attest_pk_b`（`0x1fffc386...941c` `!= device_attest_pk_a`）；`ImportValidatorV25` 启动即处于 `HandoverLocked` 并拒签；拒收未冻结包与篡改包；Board A 合法墓碑解锁 Slot 0（`UnlockedByTombstone`），拒签旧叶 `[1, 2]` 并成功签发验真叶 `3`；Slot 1 拒空跳过区间，通过 `[0, 7]` `EmergencySkipAheadRecoverV25` 解锁（`UnlockedByEmergencySkip`），拒签叶 `7` 并成功签发验真叶 `8`；Board B 冷重启后持久保持 `P5Sealed`、`UnlockedByTombstone`（拒 `[2, 3]`、签 `4`）与 `UnlockedByEmergencySkip`（拒 `[7, 8]`、签 `9`）。
- **Phase 1b & 2b（反向 F4 拒开）**：默认 TA 与实验锁定 TA 面对 V5 生产态模拟 RPMB（Board A `write_counter=517` 快照）均在会话打开阶段返回 `TEE_ERROR_STORAGE_NOT_AVAILABLE`（`0xF0100003`）。
- **三块独立隔离模拟 RPMB 盘 `write_counter` 明细**：(1) Phase 3a 旧 V4 盘 `56`（F4 探测 `-> 57`）；(2) Board A V5 盘（Phase 3b -> 3c -> 3d）`0 -> 517 -> 738`；(3) Board B 替代 V5 盘（Phase 3e -> 冷重启）`0 -> 274 -> 315`。

### 诚实的物理与测试层边界说明

- **`b = 32` 全树仪式物理边界**：在 QEMU TCG 软件模拟中跑完 `b = 32` 全树 `16,777,216` 个 subchunk（`2^32` 个 WOTS+C 叶）需要数天，且 TA/core 刻意保留**零 dev/test 后门**（无种子导出、无仪式快进）。QEMU 现场实证覆盖 `b = 32` 流式 subchunk `0..=4` + 冷重启续跑 + 提前 promote 拒签 + Slot 1 3-strike DPA 锁死与 `ResetDpaLockout` 恢复；而 `b = 32` chunk-4095 尾部自动终结 -> `PromoteProductionCeremony` 种子清零与断电幂等 -> 22 节点 `upper_path` 签名 -> `u32::MAX` 末叶签名，均在 `tz-signer-core`（`v25_ceremony_signing`、`v25_p0_security`）、`tz-signer-http`（`v25_witness_e2e`）和 `tz-admin-cli`（`v25_hybrid_and_dpa`）中对完全相同的 `SignerEngine`/HTTP/CLI 代码完成零 Mock 验证。
- **宿主测试 vs 真实 OS 子进程测试 vs QEMU OP-TEE 边界**：`v25_round3_cli` 在宿主内存层验证空板默认参数交接、紧急恢复与**硬件冻结后双失败**（写盘失败 + `stderr` 写/刷失败 -> `F3(RevokedTombstone)` + `v25-emergency-recover`）故障注入（`tz-admin-cli` -> `SignerEngine` + `MemoryStorage`）；`v25_round4_cli_proc.rs`、`v25_round5_cli_proc.rs`、`v25_round6_cli_proc.rs` 与 `v25_round7_cli_proc.rs` 在 Windows 与 Ubuntu 真实 OS 子进程层及配套进程内单测中验证断 `stderr` 回退、无 `;`/`,` 停止符的 fail-closed RFC 3986 三通道 URL 脱敏（`sanitize_url_arg` + 空白分词 `redact_urls_in_text` 统一收敛至单一数学幂等占位符 `<redacted-url>`，覆盖单引号 `'`、无协议头 URL 与数字开头协议头 `1http://`/`99://`，以精确 `assert_eq!` 覆盖 `v25_round6_cli_proc.rs` 4 变体 × 3 通道 = 12 次子进程及 `v25_round7_cli_proc.rs` 7 组 `--http-url` 边界变体 × 3 通道 = 21 次子进程 + 3 组 `clap` 用法错误变体 × 3 通道 = 9 次子进程）、独立 `clap` `cli_usage` 退出码 `2` 分类（不误标为恢复错误）、`skip-ahead-recover` 成对控制/断 `stderr` 子进程验证（断 `stderr` 在发 `CMD_ADMIN` 前中止、零 panic、退出码 `3`）以及 `TZ_ADMIN_CLI_DIAG_LOG` 权限与符号链接边界（**`0o600` 仅属主私有文件允许追加**，而组/其他可访问权限如 **`0o644`** [`(mode & 0o077) != 0`] 与**符号链接**被拒写且追加 `0` 字节；Unix `#[cfg(unix)]` 强制 `O_NOFOLLOW`、`is_file()` 与 `(mode & 0o077) == 0`，Linux `#[cfg(target_os = "linux")]` 额外校验属主 UID 匹配 `/proc/self` UID，非 Unix Windows 拒写符号链接与非普通文件 `!is_symlink() && is_file()`）：`v25_round4_cli_proc.rs` 默认 `4` [`3` 子进程（`2` 断 `stderr`、`1` 正常 `stderr`）+ `1` 单测]、`experimental-suites`/`v25-dev-unlocked` `5` [`4` 子进程（`3` 断 `stderr`、`1` 正常 `stderr`）+ `1` 单测]；`v25_round5_cli_proc.rs` Windows `7` [`5` 子进程（`4` 断 `stderr`、`1` 正常 `stderr`）+ `2` 单测]、Unix/Linux `8` [`6` 子进程（`5` 断 `stderr` 含 `#[cfg(unix)]` 拒写 `0o644`/symlink 且允许 `0o600` 实测、`1` 正常 `stderr`）+ `2` 单测]；`v25_round6_cli_proc.rs` 默认 `5` [`3` 子进程（`1` 组精确 `assert_eq!` 4 变体 × 3 通道 = 12 次子进程含 `8` 断/`4` 正常 `stderr` + `1` 断 `stderr` `skip-ahead-recover` + `1` 正常 `stderr` 对照）+ `2` 单测]、`experimental-suites`/`v25-dev-unlocked` `6` [`4` 子进程（增加断 `stderr` `v25-emergency-recover` 缺参 `clap` 退出码 `2` `cli_usage` 子进程实测）+ `2` 单测]；`v25_round7_cli_proc.rs` 三档特性均 `3/3/3` [`2` 子进程（7 组 `--http-url` 边界变体 × 3 通道 = 21 次精确 `assert_eq!` 子进程 + 3 组 `clap` 用法错误变体 × 3 通道 = 9 次精确 `assert_eq!` 子进程）+ `1` 数学幂等与 `sanitize_url_arg` 单测]；四套件合计默认 `19` Win / `20` Unix（`13`/`14` 子进程 + `6` 单测）、实验/开发 `21` Win / `22` Unix（`15`/`16` 子进程 + `6` 单测）；QEMU ARMv8 运行真实 OP-TEE OS `4.11.0` S-EL0 TA 调用（基于文件模拟 RPMB `RPMB_EMU=1`，见 `optee/Dockerfile:71, 106` — 明确区别于物理硅片 / 物理硬件 eMMC RPMB）端到端行为由隔离 QEMU 验收套件（`optee/scripts/verify_v5_p0_qemu.sh` Phase `1a..3e` + 双向 F4，采集自 Round 4 `99157d94`）实证。

---

## G6 发布门控与安全卫生

- **G6 保持关闭**：在目标以太坊共识网络冻结分叉表、EIP-8483 合约字节码、`leanXMSS` 参数套件及物理硬件实机/耐久复核前，`tz_v5::production_pq_enabled()` 保持 `false`，默认生产 TA 保持 `TA_FEATURES=""`（纯 BLS）。
- **代码卫生与零明文凭据**：全部 `225` 个 `.rs` 文件 `<= 450` 行（最大 `448` 行），`src/` 零 `allow(dead_code)`，全仓零 `#[ignore]`，`crates/tz-admin-cli/src/` 零 `eprint`/`eprintln`，宿主全量测试 Windows `256` 通过 / `0` 失败（Unix/Linux 3 档特性 `259` 通过，含 `#[cfg(unix)]` P2-2 测试），`crates/tz-admin-cli/src/cli.rs` 零明文密钥 CLI 参数（全部替换为 `Zeroizing` `0600` `--*-file`/`--*-stdin`），`crates/tz-admin-cli/src/**` 零 `unwrap_or(1)` 退避，`codec.rs`/`bounded.rs` 全有界防 OOM 反序列化，提交范围 `git diff --check`（含 P2-1 `5/5` 临时仓回归测试，覆盖无 `-BaseRefOverride` 实跑 honoring `GITHUB_BASE_REF`）退出码 `0`，`17` 篇仓库文档 `44` 条站内链接 `0` 断链；仓库自包含的便携式 CI 零密钥/零个人路径扫描器（`.github/workflows/v5-ci.yml`）在全部 `305` 个已跟踪文件上报告 **`0` 未豁免命中**（`4/4` 哈希锚定 ERC-2335 豁免全部校验通过）；外部正则密钥扫描器（`external regex secret scanner`）在 `4d4047d..HEAD` 变更文件中报告 **`0` 命中**，全仓扫描仅对下表 4 处公开 ERC-2335 基线条目产生已知误报并已正式登记豁免。详细逐项报告见 [`audit/v5_validation_report.md`](../audit/v5_validation_report.md) 与 [`audit/v5_gap_report.md`](../audit/v5_gap_report.md)。

### 外部正则密钥扫描器误报正式豁免表（External Regex Secret Scanner False-Positive Waiver Table）

以下 4 项基线误报及上游不可变规范链接排除项均以内容哈希强绑定于机读清单 [`audit/scanner_waivers.json`](../audit/scanner_waivers.json)，由 `.github/workflows/v5-ci.yml` 与 `scripts/v5_audit.ps1` 同步执行 fail-closed 核验。

| # | 仓库相对路径与精确行号 | 命中原因与非真实凭据实证 | 不可修改理由 | 本仓 CI 核验与豁免状态 |
|---|---|---|---|---|
| 1 | `crates/tz-admin-cli/src/eip2335.rs:25` | Rust `DecryptedKeystore` 结构体字段 `secret_key` 的类型声明（类型为 `Zeroizing<[u8; 32]>`），触发通用键值正则，不含任何明文密钥或字面量凭据。 | ERC-2335 解密结构体零清零内存类型定义，支撑官方 ERC-2335 测试向量的零 Mock 解密校验，修改字段/类型将破坏既有 API 与类型契约。 | `.github/workflows/v5-ci.yml` 便携零密钥扫描 **`0` 命中**；外部正则扫描器正式豁免。 |
| 2 | `crates/tz-admin-cli/src/eip2335.rs:139` | Rust `DecryptedKeystore` 结构体初始化将字段 `secret_key` 绑定至运行时局部变量 `sk_bytes`（`Zeroizing<[u8; 32]>`），触发通用键值正则，不含任何硬编码密钥。 | ERC-2335 解密返回语句，直接服务于官方 ERC-2335 规范测试向量的零 Mock 校验逻辑。 | `.github/workflows/v5-ci.yml` 便携零密钥扫描 **`0` 命中**；外部正则扫描器正式豁免。 |
| 3 | `test-vectors/eip2335/erc-2335.md:210` | 以太坊官方公开 ERC-2335 规范 scrypt 测试向量中的 `Encoded Password` 十六进制示例（`0x7465737470617373776f7264f09f9491`，NFKD 编码公开示例口令），非任何真实凭据。 | 上游不可变规范文件，受 `test-vectors/MANIFEST.json` SHA-256 `c2eb0c9d06c403d73885299b33ae040fba1b71b5d8797ab3f6eac312ac216097` 锚定（`ethereum/ercs@be307c948f28897adb8f25afcc253c2c909de35d`），禁止篡改。 | `.github/workflows/v5-ci.yml` 便携零密钥扫描 **`0` 命中**；外部正则扫描器正式豁免。 |
| 4 | `test-vectors/eip2335/erc-2335.md:251` | 以太坊官方公开 ERC-2335 规范 PBKDF2 测试向量中的 `Encoded Password` 十六进制示例（`0x7465737470617373776f7264f09f9491`，NFKD 编码公开示例口令），非任何真实凭据。 | 上游不可变规范文件，受 `test-vectors/MANIFEST.json` SHA-256 `c2eb0c9d06c403d73885299b33ae040fba1b71b5d8797ab3f6eac312ac216097` 锚定（`ethereum/ercs@be307c948f28897adb8f25afcc253c2c909de35d`），禁止篡改。 | `.github/workflows/v5-ci.yml` 便携零密钥扫描 **`0` 命中**；外部正则扫描器正式豁免。 |
