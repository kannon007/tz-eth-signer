# V5 Clean-Slate 验收证据索引

本文件记录 `v0.5.0-rc.1` Pre-Release（V5 Clean-Slate 分支合入 `main`）已实证取得的证据与明确的物理/发布边界。G6 生产启用门控继续维持关闭（`tz_v5::production_pq_enabled() == false`）。

---

## G1 构建隔离与默认生产零泄露（PASS）

- **工具链与门禁**：Rust `1.96.0` + `RUSTFLAGS="-D warnings"`；可重复验证入口为 `scripts/v5_audit.ps1`、`scripts/v5_gate.ps1`（覆盖 3 档特性 `--workspace --all-targets --locked`）及 GitHub Actions 工作流 `.github/workflows/v5-ci.yml`（Windows `pwsh` 直接执行 `v5_audit.ps1` + `v5_gate.ps1`，Linux 执行全量 G1/测试/supervisor/dry-run 与自包含便携零密钥零路径扫描）。
- **8 棵依赖树 G1 实证**（`scripts/v5_audit.ps1` 逐树断言，临时日志写入 `$env:TEMP` 不污染工作区）：
  - 默认 workspace crate（`tz-signer-core`、`tz-signer-wire`、`tz-signer-http`、`tz-admin-cli`）：`0` `tz-v5`、`0` `lean_xmss_v25`、`0` `keccak256_v25`、`0` `test-utils`。
  - 默认 `tz-signer-ta`（`TA_FEATURES=""`）：`0` `tz-v5`、`0` `lean_xmss_v25`、`0` `keccak256_v25`、`0` `tokio/serde_json/axum/rayon/test-utils/std`。
  - 实验 `tz-signer-ta`（`experimental-suites` 及 `experimental-suites,v25-dev-unlocked`）：正向包含 `tz-v5`、`lean_xmss_v25`、`keccak256_v25`，且 `0` `tokio/serde_json/axum/rayon/test-utils/std`。
  - 默认 `optee/qemu-harness`：`0` `tz-v5`、`0` `lean_xmss_v25`、`0` `keccak256_v25`。
- **隔离 4 产物默认生产 AArch64 交叉编译（`v0.5.0-rc.1` 双次独立构建逐字节复验）**（单行可复现命令，无需外部 `leanVM` 检出，`.gitattributes` 保证纯 LF 可直接于 Linux/WSL 仓内运行，临时构建目录完成后已彻底清理）：
  ```bash
  OUT_DIR=/tmp/tz-v5-rc1-build/out BUILD_DIR=/tmp/tz-v5-rc1-build/work TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh
  ```
  - `ta/7a519e32-1220-49f0-a831-012209abcdef.ta`（`632,216` B；`optee/scripts/build_ta_and_http.sh` 保留 OP-TEE `sign_encrypt.py` 的 `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` / `0x70414930` 每次签名 32B 随机盐，因此仅 512 字节 RSA-4096 签名字段 `[52..564)` 每次重签合法变化，其余全部 `631,704` 字节经连续两次独立构建实测 100% 逐字节可复现，`diff_bytes_outside_sig = 0`）：
    - 确定性 SHDR `digest`（`SHA-256(shdr[0..20] || shdr_bootstrap_ta[564..584] || elf[584..])`）：`2ad7be7eccb8ee4db0abe74c187fb0c2e02e5d16412a874232f7b50f2e8a1714`
    - 确定性 stripped ELF 载荷（`[584..632216)`，`631,632` B）：`6fccecaaf0e533e1034abae89dfcb8fa2958dc6b9d9356fce20b3bdaeb0cfabb`（去签名全文件 `[0..52) || [564..632216)` 共 `631,704` B SHA-256：`f53dc2a88a7f1e16c00b00bb4ce9fd671d79257e4ac9a6679bbe78fdcb36e0d1`）
    - 已签 `.ta` 双次构建样本观测 SHA-256（随 RSASSA-PSS 随机盐合法变化）：Build 1 `b79a568a6e8d76c1d5a51b1051f01b148c9ee73a380732df5a8a52cae0f8f0ee` / Build 2 `c3642023d50d3ba233442605b8e7223d47fc4e1c3f2c2627c7414d17dd0ba646`
    - 独立单行复核命令（对任意新签 `.ta` 提取并校验确定性 SHDR `digest` 与 stripped ELF SHA-256）：
      ```bash
      python3 -c 'import hashlib,pathlib,struct,sys,uuid; d=pathlib.Path(sys.argv[1]).read_bytes(); m,t,n,a,hs,ss=struct.unpack("<IIIIHH",d[:20]); s,e=20+hs,20+hs+ss; bs,elf=d[e:e+20],d[e+20:]; dig=hashlib.sha256(d[:20]+bs+elf).digest(); ver=struct.unpack("<I",bs[16:20])[0]; assert m==0x4f545348 and t==1 and hs==32 and len(elf)==n and d[20:s]==dig; print(f"uuid={uuid.UUID(bytes=bs[:16])} ver={ver} algo=0x{a:08x} sig=[{s}..{e}) ({ss}B) shdr_digest={dig.hex()} elf_sha256={hashlib.sha256(elf).hexdigest()} elf_bytes={n} nosig_sha256={hashlib.sha256(d[:s]+d[e:]).hexdigest()} ta_bytes={len(d)}")' <path/to/7a519e32-1220-49f0-a831-012209abcdef.ta>
      ```
  - `bin/tz-qemu-harness`: `1,250,128` B, SHA-256 `ab531b7696d49de65755fd452ea1bc29e7ddce76e9e75241e51231eccfc6c4f2`（双次构建 100% 逐字节一致）
  - `bin/tz-signer-http`: `5,190,032` B, SHA-256 `76ca60e102ef7bbf5dbb8a3919e880d80af1faba12f85d32d6f4c72457e66e6f`（双次构建 100% 逐字节一致）
  - `bin/tz-admin-cli`: `3,610,720` B, SHA-256 `173d1d242d50854e5b4eaef7e0d0af70c61feb974b75ebe97c9eedacab9d748d`（双次构建 100% 逐字节一致）
  - 所有隔离构建均在独立临时目录执行并在采集完整校验和后彻底删除，不触碰任何已有部署环境或持久化 RPMB 状态。

---

## G2 密码学互验与 S-EL0 资源实测（PASS）

- **上游精确锁定**：`lean_xmss_v25` 与 `keccak256_v25` 已同步至 `leanEthereum/leanVM` tag `bindings-v0.26.0`（`5693a0f899bf77f02e59c567e88c8ac22302555a`）/ `ethereum/lean-xmss`（`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`，PR `#68` `pruning-160`）。
- **5 组上游向量校验**：`test-vectors/MANIFEST.json` 锁定并校验 `test-vectors/lean_xmss/{spec.hex,known_answer.hex,known_answer_rejects.hex,reference.hex,v25_pruned_registration.txt}` 全部字节数与 SHA-256。
- **真实 AArch64 OP-TEE S-EL0 遥测**（Phase 3c 实测，`12 MiB` heap / `256 KiB` stack，`--wrap=memalign`/`--wrap=free` + AArch64 `sp` 高水位）：
  - `resident_heap_bytes`: **`10,296` B**（`10.05 KiB`，`< 0.09%` of `12 MiB`）
  - `peak_heap_bytes`: **`100,281` B**（`97.93 KiB`，`< 0.80%` of `12 MiB`）
  - `peak_stack_bytes`: **`44,224` B**（`43.19 KiB`，`16.9%` of `256 KiB`）
  - `last_batch_rpmb_write_delta`（PQ `CMD_SIGN_V25` 与 BLS `CMD_SIGN_BATCH` 均为）：**`19` frames**（`SWM_v5` `4,105 B` = `17` + `ManifestV5` `208 B` = `1` + `AnchorV5` `48 B` = `1`）

---

## G3–G5 实机 QEMU ARMv8 OP-TEE 3 阶段隔离验收（PASS）

在真实 QEMU ARMv8 + OP-TEE `4.11.0`（`CFG_RPMB_FS=y`、`CFG_REE_FS=n`、`/dev/tee0`）直接由 WSL 仓内执行隔离 3 阶段全量验收（`verify_v5_p0_qemu.sh --isolated-rpmb ... --allow-reset-isolated`，耗时 `4m32s`，退出码 `0`，零 `/tmp` 拷贝、零 TA/core 后门）：

- **Phase 1a（默认生产 TA `TA_FEATURES=""`，618 KiB）**：11/11 `CMD_*_V25` 全部返回 `InvalidFrame`，V4 BLS 健康（`write_counter=56`）。
- **Phase 2a（实验锁定 TA `experimental-suites`，614 KiB）**：11/11 `CMD_*_V25` + 4 个旧 PQ 入口全部返回 `InvalidScheme`，V4 BLS 健康。
- **Phase 3a（F4 双向互斥，dev-unlocked TA `682 KiB` 对 Phase 1a V4 RPMB `write_counter=56`）**：立即硬停 `MixedLegacyV4`，所有 init/admin/pubkeys/sign 均返回 `StorageError`。
- **Phase 3b（纯净 V5 `B0` Boot 1）**：拒 V4 `CMD_INIT`（`InvalidScheme`）；分步 `BootSeal S1..S5`（`P1 -> P2 -> P3SwmPending -> P4BootSealBPending -> P5Sealed`）2-of-3 混合 PQ 治理（`v25_admin_nonce=13`、`admin_xmss_last_leaves=[13, 13, null]`）；`b=17..31` 返回 `CapacityExceeded`；`ERC-8517` 路径冲突返回 `PolicyViolation`；4 槽并存（Slot 0 `b=6` `Mode::Orbit` + 80 B PoP `pop_leaf=3` + 原生 BLS+PQ 共存 + 拒 `u32::MAX`；Slot 1 `b=4` Builder + 40 B PoP + `RotatePolicyV25` + **实机 3 次 DPA 锁死 `dpa_strikes==3` / 第 4 次合法请求拒返 `ValidatorLockedDpa` -> M-of-N `ResetDpaLockout` -> 第 5 次合法 XMSS 签发验真 `"live_3strike_dpa_lockout_and_reset_recovery_verified": true`** + `DisableValidator` 墓碑；Slot 2 `b=4` `Mode::Fixed` + `VoluntaryExit`；Slot 3 `b=32` 流式仪式 subchunks `0..2` + 提前 promote 被拒）。
- **Phase 3c（冷重启 1 -> Boot 2，`write_counter=517`）**：Slot 3 `b=32` 从 RPMB 续跑（`subchunks 3..=4 -> next_subchunk=5`）；Slot 1 墓碑与罚没重放持久保留；采集稳态 S-EL0 遥测；实测 `CMD_EIP8559_IMPORT_V25`、非冻结导出与 `--freeze-for-handover`（`AnchorV5.gen==0`、`ANCHOR_FLAG_REVOKED`、回执 `0x545a414e00000000000000004ca47e289b619d1edc7f14121f76ed829395766c3526df793fe9467d97ca937701000000`），冻结后立刻拒签。
- **Phase 3d（冷重启 2 -> Boot 3 Revoked，`write_counter=604`）**：`boot_state="F3"`、`storage_fault="Some(RevokedTombstone)"`，PQ/BLS/管理永久拒签。
- **Phase 1b & 2b（反向 F4 拒开）**：默认 TA 与实验锁定 TA 面对 V5 生产态 RPMB（`write_counter=517`）均在会话打开阶段返回 `TEE_ERROR_STORAGE_NOT_AVAILABLE`（`0xF0100003`）。

### 诚实的物理边界说明

在 QEMU TCG 软件模拟中跑完 `b = 32` 全树 `16,777,216` 个 subchunk（`2^32` 个 WOTS+C 叶）需要数天，且 TA/core 刻意保留**零 dev/test 后门**（无种子导出、无仪式快进）。QEMU 现场实证覆盖 `b = 32` 流式 subchunk `0..=4` + 冷重启续跑 + 提前 promote 拒签 + Slot 1 实机 3-strike DPA 锁死与 `ResetDpaLockout` 恢复；而 `b = 32` chunk-4095 尾部自动终结 -> `PromoteProductionCeremony` 种子清零与断电幂等 -> 22 节点 `upper_path` 签名 -> `u32::MAX` 末叶签名，均在 `tz-signer-core`（`v25_ceremony_signing`、`v25_p0_security`）、`tz-signer-http`（`v25_witness_e2e`）和 `tz-admin-cli`（`v25_hybrid_and_dpa`）中对完全相同的 `SignerEngine`/HTTP/CLI 代码完成零 Mock 验证。

---

## G6 发布门控与安全卫生

- **G6 保持关闭**：在目标以太坊共识网络冻结分叉表、EIP-8483 合约字节码、`leanXMSS` 参数套件及物理硬件实机/耐久复核前，`tz_v5::production_pq_enabled()` 保持 `false`，默认生产 TA 保持 `TA_FEATURES=""`（纯 BLS）。
- **代码卫生与零明文凭据**：全部非 vendored `.rs` 文件 `<= 450` 行，`src/` 零 `allow(dead_code)`，全仓零 `#[ignore]`，`crates/tz-admin-cli/src/cli.rs` 零明文密钥 CLI 参数（全部替换为 `Zeroizing` `0600` `--*-file`/`--*-stdin`），`crates/tz-admin-cli/src/**` 零 `unwrap_or(1)` 退避，`codec.rs`/`bounded.rs` 全有界防 OOM 反序列化，`git diff --check 4d4047d..HEAD` 退出码 `0`；`secret_audit.py` 在 `4d4047d..HEAD` 全部变更文件中报告 **`0` 命中**；`secret_audit.py` 原始全仓扫描退出码为 `1`，其唯一原因为 `4` 条未触碰的 V4 基线正则误报（`crates/tz-admin-cli/src/eip2335.rs:25,139` 与 `test-vectors/eip2335/erc-2335.md:210,251`）；仓库自包含的便携 CI 扫描器（`.github/workflows/v5-ci.yml`）在全部已跟踪文件上报告 **`0` 命中**。详细逐项报告见 [`audit/v5_validation_report.md`](../audit/v5_validation_report.md) 与 [`audit/v5_gap_report.md`](../audit/v5_gap_report.md)。
