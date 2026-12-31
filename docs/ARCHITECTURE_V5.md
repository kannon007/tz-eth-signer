# ARM TrustZone Ethereum Signer V5 长期架构

2026-12-31 · Clean-Slate V5（`v0.6.0-dev` M1+M2 对齐版）· 含 15 条 `CMD_*_V25`、`V5_DATA_VERSION = 8`、`V25_CEREMONY_VERSION = 7`、12/29 `EIP-8483` + `leanVRF` + Lido `LIP-46`、Izar 6 共识职责、原生 `EIP-8559 #13059`（`EIP-8559-TARGET-BIND-V1` 91 B / `EIP-8559-HANDOVER-V1`、`attest_schema_version = "1"` `optee-rpmb-v5`）单/多槽统一冻结与 `TZ-SIGNER-ADMIN-V6`

**决策**　保留 V5 默认 BLS-only 生产配置（`TA_FEATURES=""`，`HARNESS_FEATURES=""`，G1 零泄露）。V5 Clean-Slate 48 槽引擎（`tz-v5` + `leanXMSS` v0.25/`bindings-v0.26.0` + `leanVRF` `eth-xmss-vrf v0.7.0` + `BootSeal`/`ManifestV5`/`AnchorV5`/`SwmTableV5`/`FreezeBundleRecordV5` + `V5_DATA_VERSION = 8` 原生 `#13059` 单/多槽统一硬件绑定 `DeviceAttestKey` 墓碑交接与独立紧急恢复 + `ERC-8517` SLIP-0010 + 12/29 `EIP-8483`/Lido `LIP-46` + Izar 6 共识职责 + P2-3 双层 mTLS + `TZ-SIGNER-ADMIN-V6` 混合 PQ 治理）已完成实现并通过宿主全量门禁、8/8 TLA+/TLC 形式化校验与隔离 QEMU ARMv8 OP-TEE `4.11.0`（基于文件模拟 RPMB `RPMB_EMU=1`，见 `optee/Dockerfile:71, 106`，区别于物理硬件 eMMC RPMB）Phase 1a..3g + 双向 F4 验收（G1–G5）。生产 PQ 默认关闭（`tz_v5::production_pq_enabled() == false`）。取消 v3 的全顺序选叶：固定叶必须精确命中，允许自由选择时才使用顺序游标；单钥单写者，无法证明历史完整就停签；目标网络、映射和套件未共同冻结（G6）前禁止签真实生产职责。

[执行记录](archive/AI_DEV_PLAN_V5.md)、[P0 修复与协议规范](archive/V5_P0_REMEDIATION_SPEC.md)、[验收证据索引](archive/V5_AUDIT_REPORT.md) 与 [QEMU 验收报告](../audit/v5_validation_report.md) 记录已验证构建、遥测与 QEMU 证据。

## 1　锁定证据，分别决定兼容性

|一手依据|决定与限制|
|---|---|
|[EIP-8530 Draft · Keys and Signatures](https://eips.ethereum.org/EIPS/eip-8530#keys-and-signatures)|多数消息按 slot/type，attestation 按 target epoch，bid 可在专用区同槽多签，退出和预注册等用通用区。验证者拒绝越权叶。RANDAO 的 VRF 揭示独立处理。|
|[consensus-specs PQ 固定快照 a4d16c5](https://github.com/ethereum/consensus-specs/blob/a4d16c5be5e8bf8c5a3fb323ee1cb0293efecb1c/specs/_features/pq/beacon-chain.md)|保留区 G=2^15、证明区 A=2^29、出价区 B=2^30，依次排布。证明叶 G+target，槽叶 G+A+B+8×slot+offset。提议、聚合证明、PTC、提议偏好、载荷信封偏移依次 0…4。仅供快照测试，未列类型不能自行补号。|
|[EIP-8558 Orbit Draft](https://eips.ethereum.org/EIPS/eip-8558)|共识接受任意叶，签名者保证新鲜。退出、预注册也消耗叶。|
|[EIP-8483 12/29 注册 & Lido LIP-46](https://eips.ethereum.org/EIPS/eip-8483)|双域常量 `VALIDATOR_POP_DOMAIN` / `BUILDER_POP_DOMAIN`，`preimage (152 B) = pop_domain(32) \|\| u256_be(chain_id)(32) \|\| bls_pk(48) \|\| xmss_pk(40)` -> `message (40 B) = keccak256(preimage)(32) \|\| 0x00*8`。TA 内部 100% 权威组装 `pq_data`（Validator `80 B = xmss_pk(40) \|\| vrf_root(40)` 拒零 `vrf_root` / Builder `40 B = xmss_pk(40)`），通过 `AnchorV5` 预烧任意未用 `pop_leaf`；CLI 输出 12/29 无选择器预部署 calldata（Validator `2,394 B` / Merge `128 B` / Builder `2,352 B` / Verifier `2,596 B`）与 Lido `LIP-46` `0x8ea88df2`（31/31 向量 + `leafcheck 0.6.0`）。|
|[EIP-8559 Draft v6 / `#13059`](https://eips.ethereum.org/EIPS/eip-8559)|原生 `#13059` `{metadata, data[]}` JSON（`interchange_format_version: "6"`，`source_frozen: true`，`handover_attestation` 含 `attest_schema_version: "1"` 与 `profile: "optee-rpmb-v5"`，零私有 `tz_handover`/`closed_intervals`，显式拒收旧 schema `2` 与 `rc.1` 扁平格式；由 `scripts/verify_eip8559_ext.py` 与 `leafcheck 0.6.0` 双重验真）。闭区间 `[first, last]` 单调并集防回滚，绝不自动解锁墓碑或 DPA 锁定槽位；单/多槽统一整板冻结（`k = 1..=48`）在 TA 内以 `SHA-256(b"EIP-8559-TARGET-BIND-V1" \|\| 0x00 \|\| 0x0001 \|\| target_device_pk \|\| target_nonce)`（`91 B`）派生 `transfer_id`，Phase A 写未签 `TZF2` bundle -> Phase B 原子写永久 `gen == 0` 撤权锚进入 `F3` -> Phase C / `CMD_GET_FROZEN_BUNDLE_V25` 逐槽以 `DeviceAttestKey` 确定性签发 `EIP-8559-HANDOVER-V1` `64 B` Ed25519 证明。|
|[ERC-8517 派生 & leanVRF](../crates/tz-signer-core/src/crypto/erc8517.rs)|上游标准 SLIP-0010 `HMAC-SHA512(b"Ethereum PQ seed", master)` -> `m/5326'/3600'/chain_id'/role'/account'`（`Validator->0, Builder->1`），派生 `xmss_seed = HMAC-SHA256(acct, "leanXMSS key\x01")` 与 `vrf_seed = HMAC-SHA256(acct, "VRF key\x01")`（`Zeroizing` 清零），目录层禁止重复派生；`leanVRF`（`eth-xmss-vrf v0.7.0`）提供 `#![no_std]` 流式 SHAKE256 `40 B` `vrf_root` 与 `1,320 B` `VRFProof`（`CMD_REVEAL_VRF_V25` `0x0016` / `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` `0x0017`）。|
|[leanVM bindings-v0.26.0 / 5693a0f](https://github.com/leanEthereum/leanVM/commit/5693a0f899bf77f02e59c567e88c8ac22302555a) · [lean-xmss 3b90ffe (`#68` `pruning-160`)](https://github.com/ethereum/lean-xmss/commit/3b90ffe0b12ca3686240cb4024d1c30a3e7bc345)|`P \|\| root` 共 `40 B`，签名 `2,264 B = 4 + (1+80+32)×20`，内嵌大端 `u32` 叶号；5 组上游向量已锁定并校验于 `test-vectors/MANIFEST.json`（`test-vectors/lean_xmss/`）。|
|[ethereum/pm #2342 议程](https://github.com/ethereum/pm/issues/2342)|devnet 协议仍在演进，不能在目标网冻结前将快照、注册合约与实验参数拼为生产配置。|

## 2　最小可信边界

固定编译表加穷举枚举，禁止主机上传公式或动态加载密码实现。三条版本轴独立演进。

- **DutyProfile**：固定 `genesis_validators_root`（GVR）、`chain_id`、网络类别、fork 生效区间、每 epoch 槽数 `spe`、职责白名单、域、消息序列化和 `Mode`（`Fixed`/`Orbit`）。
- **SuiteId**：固定密钥派生、参数、context、哈希、签名格式、大端叶序、验签向量及上游提交（`bindings-v0.26.0` / `3b90ffe`）。长度相等不授权。`WireVersion` 单独协商命令封包，禁用未知组合和隐式降级。
- **StorageVersion**：V5 Clean-Slate（`V5_DATA_VERSION = 8`、`V25_CEREMONY_VERSION = 7`，对旧版 `v5/v6/v7` 盘 fail-closed 拒载）由 `BootSeal`（`88 B`）、`Vault_v5`（含每板独立 `DeviceAttestKey` Ed25519、`import_x25519_sk`、可选 `import_pq_psk`、Validator `vrf_seed`/`vrf_root` 与退役管理员 XMSS 水位）、`SDir_v5`、`SwmTableV5`（`4,105 B`）、`Cold_v5`（含 `SlotHandoverState` 与 `HandoverAuditRecord`）、`FreezeBundleRecordV5`（`TZF2`）、`ManifestV5`（`208 B`）与 `AnchorV5`（`48 B`）组成，与 V4 六对象实行双向 F4 互斥，严禁就地升级。

Normal World（`tz-signer-http`、`tz-admin-cli`）负责传输、P2-3 双层 `--bind` / `--admin-bind` 独立 CA mTLS 隔离、限流、`544 B` `.tzw5` / `.tzvr5` 本地 SHA-256 + 上行 Merkle 验真缓存及标准 Web3Signer/Lodestar 远程签名接口（`GET /api/v1/eth2/publicKeys?scheme=bls|leanxmss`、`POST /api/v1/eth2/sign/{identifier}`）。TA 内的 `tz-signer-core` 重新解码结构化 `V25ConsensusDuty`（覆盖全部 6 大 Izar 共识职责 + `VoluntaryExit`），核验授权、角色权限矩阵（Validator vs Builder）、链、fork、策略、租约、时间边界及签名域，内部精确计算 `40 B = compute_signing_root(obj, domain) || [0u8; 8]`、叶号、防罚没水位并验 `upper_path` 到已封公钥。拒绝任意摘要裸签。TA 独占种子、派生、签名、VRF 揭示、持久提交及输出门。

## 3　分配和防罚没必须同时通过

1. 先取规范允许集合 `Allowed(duty)`。`Fixed` 模式固定集合恰有一叶，按规范全局坐标 checked 计算，先验偏移、溢出与范围，再查授权覆盖，绝不对窗口取模、平移或改用空闲叶。
2. `Fixed` 模式 R0 证明按 target 严格递增，R1 仅保留最高槽及该槽已用类型位；R2 通用和 R3 bid 各按专用区 `next` 顺取，越界即耗尽。
3. `Orbit` 模式 `Allowed` 为全域，本地在授权覆盖内维护全钥 `u64` 单调游标 `next`（可达 `2^32`），所有消息共享，时间水位独立更新。`EIP-8483` PoP 允许任意未用 `pop_leaf`，签前即写入 `U` 永久燃烧。
4. 以稳定验证者槽位和密钥身份维护全局已关闭集合 `U = U_base ∪ hot(state, mode)`，拒绝同路径 `ERC-8517` 重复登记。TA 对自产签名强制重验 `xmss_v25::verify` 并核对大端叶号。
5. 按 GVR 和稳定验证者槽位持久共享 Block、FFG 历史（仅允许 `source < target` 或 `(0, 0)`，拒绝 `(7, 7)`、`(8, 7)`）。BLS 与 PQ 共存并共享防罚没水位，旧钥墓碑不可复活。

## 4　`SwmTableV5`（`4,105 B` = `73 B` + `48×84 B`）与持久提交

已实现为 `TZSW\x05B`（`crates/tz-v5/src/swm_table.rs`），盘内小端，与签名字节大端叶号独立。每个活跃验证者占 `84 B` 热记录（48 槽上限 = `4,032 B` + `73 B` 头 = `4,105 B`）：

|偏移|字节|语义|
|---|---:|---|
|[0,24)|24|共享最高 `source`、`target`、`block`，各 `u64`，`flags` 指示存在|
|[24,36)|12|`Fixed` R0 最高关闭叶 `u32` 和 `u64` 位图；`Orbit` 全零|
|[36,44)|8|`Fixed` 为最高已处理槽偏移掩码 `u64`；`Orbit` 为全钥 `next: u64`（可表示 `2^32`）|
|[44,52)|8|最高已提交槽职责 `slot`（`bit7` 指示存在，槽 0 合法）|
|[52,56)|4|保留零|
|[56,64)|8|`Fixed` 通用、bid 各 `u32` `next`；`Orbit` 全零|
|[64,80)|16|VRF `high_slot` 与 `bitmap` 各 `u64`|
|[80,82)|2|标志位（Block、Att、墓碑、active BLS/XMSS/VRF、恢复锁、`HAS_SLOT_DUTY`）|
|[82,84)|2|见证 DPA 失败计数 `0…3`，尾字节零；达 3 锁定待管理复核（`ResetDpaLockout`）|

**跨版本关闭集与实测 RPMB 写放大**　冷状态 `Cold_v5` 保存每槽规范化半开区间 `U_base`（`<= 16` 段）、`pending_pop`、`dpa_strikes`、`tombstoned` 与交接 `transfer_id`。签名热提交单次原子写入 `SWM_v5`（`4,105 B` = `17` 帧）+ `ManifestV5`（`208 B` = `1` 帧）+ `AnchorV5`（`48 B` = `1` 帧）= **实测 `19` 个 256 B RPMB 数据帧**（PQ `CMD_SIGN_V25` 与 BLS `CMD_SIGN_BATCH` 完全一致）。

**实测 AArch64 OP-TEE S-EL0 内存占用**（`v0.5.0-rc.3` QEMU Phase 3c 现场遥测，`12 MiB` 堆 / `256 KiB` 栈，`WOTS_LEAF_CHUNK = 8` 分块重构）：
- `resident_heap_bytes`: **`11,160` B**（`10.90 KiB`，`< 0.09%` of `12 MiB`）
- `peak_heap_bytes`: **`101,017` B**（`98.65 KiB`，`< 0.81%` of `12 MiB`）
- `peak_stack_bytes`: **`45,024` B**（`43.97 KiB`，`17.2%` of `256 KiB`，`< 64 KiB` 目标留有 `20,512 B` 余量）

**签名事务**　单实例串行化管理与签名。整批在影子状态逐项校验与占位（严格角色权限矩阵：Validator 允许 `BlockProposal` / `Attestation` / `PayloadAttestation` / `ProposerPreferences` / 自建块 `ExecutionPayloadEnvelope(u64::MAX)` / `VoluntaryExit` / `CMD_REVEAL_VRF_V25`，Builder 仅允许非自建 `ExecutionPayloadEnvelope`、`BuilderBid` 顺序多出价、`VoluntaryExit` 与 `40 B` PoP，越权均返回 `PolicyViolation` 零烧叶），先写非活动页并回读，再经 `ManifestV5` + 单对象 `AnchorV5` 原子提交（若写锚或回读失败立即 `poison_f3` 闭锁并清零内存密钥，杜绝脏状态续签），确认持久后才执行 WOTS+C 链签名并自验输出。提交前失败可重试原叶；提交后断电或丢应答永久烧叶；最新代损坏或回退立即硬停 `F3`，绝不回退旧页。

## 5　初始化、双向 F4 互斥与交接恢复

- **双向 F4 互斥**：V5 `open()` 先探测 V4 六对象（`tz_signer_{vault,sdir,swm}_v4_{a,b}`），任一存在或损坏即 `F4(MixedLegacyV4)` 硬停；V4/实验锁定 TA 亦探测全部 V5 对象，存在即拒开（`TEE_ERROR_STORAGE_NOT_AVAILABLE` / `0xF0100003`）。
- **分步 `BootSeal S1..S5`、`DeviceAttestKey` 与 15 场景分类**：`init_id` 由 `TZ-INIT-ID-V5` 绑定初始链配置与 M-of-N 管理员公钥并由提议管理员自签；`S2` 通过硬件 RNG 生成并封装板级 `DeviceAttestKey`（Ed25519，仅公钥通过 `CMD_INIT_V25`/`CMD_STATUS_V25` 暴露，私钥永不离境）、`import_x25519_sk` 与可选 `import_pq_psk`；`classify_disk` 确定性归类 `B0`、`P1..P4`（仅允许同 `init_id` 续建）、`P5Sealed`、`T1..T5`、`F1..F4`。
- **原生 `EIP-8559 #13059` 单/多槽统一设备证明交接、无条件交接锁与独立紧急恢复**：
  - **单/多槽统一原子整板冻结（`k = 1..=48`）与 F3 零写重导**：`Eip8559FreezeBoard`（`--freeze-for-handover`）已原生统一支持 `1..=48` 个活跃槽整板原子冻结（按 `xmss_pk` 升序规范化），不再要求先手动停用其余活跃槽。TA 在 S-EL0 内完成 Phase A 持久化未签 `FreezeBundleRecordV5`（`TZF2`）-> Phase B 落盘回读永久 `AnchorV5(gen == 0, ANCHOR_FLAG_REVOKED, transfer_id)` 并进入 `F3(RevokedTombstone)`（任一写锚/回读失败均触发 `poison_f3` 彻底清零 `vault`/`sdir`/`swm`/`cold`/`ceremony`）-> Phase C 逐槽确定性 Ed25519 签发 `EIP-8559-HANDOVER-V1` 证明；冷重启进入 `F3` 后，`CMD_GET_FROZEN_BUNDLE_V25`（`--reexport-frozen`）以 `0` RPMB 写入幂等重导逐字节一致的 `#13059` 包。CLI 落盘与 `stderr` 双失败时**优先提示只读 `--reexport-frozen`**（仅当源板永久损毁时方提示 `v25-emergency-recover`）；非冻结导出仅允许在已停用（`tombstoned`）槽位执行，向已解锁活跃槽合并导入强制 `--confirm-signer-stopped`。全部 CLI 子命令继续维持 `diag.rs`/`diag_redact.rs` fail-closed 三通道 RFC 3986 URL 脱敏与断 `stderr` 无 panic 退出码 `3`/`2` 契约。
  - **新板无条件 `HandoverLocked`**：经 `ImportValidatorV25` 导入的槽位无条件处于 `SlotHandoverState::HandoverLocked`，全部签发、导出与 VRF 入口均以 `TaError::ValidatorHandoverLocked`（HTTP `403`）fail-closed 拒签。
  - **目标板硬件绑定 `#13059` 墓碑解锁（封堵 Board C 四连重放）vs 独立 M-of-N 紧急跳叶恢复**：冻结导出在 S-EL0 内校验 `target_nonce != 0`、RFC 8032 规范 `validate_ed25519_pk` 及非自绑定后，权威派生 `transfer_id = SHA-256(b"EIP-8559-TARGET-BIND-V1" || 0x00 || 0x0001 || target_device_pk || target_nonce)`（`91 B`）；替代板 TA 始终以自身 S-EL0 硬件 `local_device_pk` 重算并核验 `transfer_id`、48 B 撤权锚原像、`EIP-8559-HANDOVER-V1` 每槽签名与单调并集防回滚后转入 `UnlockedByTombstone`，彻底封堵任意第三块 Board C 的四连重放。硬件绑定治理域 `TZ-SIGNER-ADMIN-V6` 已落地，将 `(device_attest_pk, init_id, gvr, chain_id, network_class, nonce, raw_action)` 全部纳入每条 V5 管理摘要并持久保存退役管理员 XMSS 水位；仅当原板永久损毁无墓碑时，方可通过 M-of-N `EmergencySkipAheadRecoverV25`（CLI 强制 `--confirm-dead-board-no-tombstone`）写入规范跳叶前缀与单调 `EpochLease`/水位转入 `UnlockedByEmergencySkip`，两条路径均永不自动解锁墓碑槽或 3-strike DPA 锁定槽。

## 6　`b = 32` 流式仪式、`O(log N)` 前沿与 `.tzw5` 见证缓存

- 槽位生成支持 `log_lifetime in 0..=16`（即时剪枝树）与 `log_lifetime == 32`（`2^32` 流式仪式）；`17..=31` 返回 `CapacityExceeded`。
- `V25ProductionCeremony` 使用定长 `O(log N)` 双层前沿（`12×20 B` subchunk + `12×20 B` chunk，`<= 580 B`，`<= 3` RPMB 数据帧），batch=64 完成全树仅需 `< 2.6M` 帧（`< 0.06%` `u32::MAX`）。
- 完成后自动终结并暴露 `final_root` / `xmss_pk`；`PromoteProductionCeremony` 断电幂等清零仪式种子并转入无缓存 `b = 32` 槽位；签名时由主机 `.tzw5`（`544 B`）提供 22 节点 `upper_path`，TA 分块重构高度 10 子树并验根到已封公钥，失败计入 3 次 DPA 熔断。

## 7　准入与反审清单（G1–G6 当前状态）

- **G1 构建隔离 — PASS**：Rust `1.96.0` + `RUSTFLAGS=-D warnings`；`scripts/v5_audit.ps1`、`scripts/v5_gate.ps1` 与 `.github/workflows/v5-ci.yml` 校验全部 8 棵依赖树（默认产品与默认 TA/harness 零 V5/v25 依赖；实验 TA `#![no_std]` 无 host/std 依赖）；4 产物默认生产 AArch64 交叉编译通过。
- **G2 密码互验与遥测 — PASS**：锁定 `bindings-v0.26.0` / `3b90ffe`，5 组向量 `MANIFEST.json` 校验通过，`v0.5.0-rc.3` QEMU OP-TEE S-EL0 实测 `11,160 B` 常驻堆、`101,017 B` 峰值堆、`45,024 B` 峰值栈（`< 64 KiB` 目标，`20,512 B` 余量）、`19` 帧/批。
- **G3 职责与治理 — PASS**：`Fixed`/`Orbit` 48 槽、BLS+PQ 共存共享水位、`ERC-8517`、`EIP-8483`（Validator 80 B / Builder 40 B）、2-of-3 混合 PQ 治理（三板互不相交独立管理员密钥与 P2-2 致命跨阶段管理员 XMSS 账本断言 `4/2/39/71/73/83/107/107`）、P2-3 双层 mTLS 与 QEMU Phase 3b 现场 3-strike DPA 锁死/重置恢复均已通过验收。
- **G4 存储与断电 — PASS**：`BootSeal S1..S5`、`V5_DATA_VERSION = 8`、`V25_CEREMONY_VERSION = 7`、双向 F4 互斥、`SwmTableV5` 4,105 B、多块独立模拟 RPMB 盘（含冷重启、`F3` 零写重导 `delta == 0` 严格校验与无擦除续跑）及 `V25ProductionCeremony` 断点续跑均已实证。
- **G5 交接与撤权 — PASS**：QEMU Phase 3b-pre..3g 现场验通单/多槽统一整板冻结 -> 冷重启 `F3` 零写 `CMD_GET_FROZEN_BUNDLE_V25` 重导 -> `scripts/verify_eip8559_ext.py`（严格 3 pin）+ `leafcheck 0.6.0` 双重验真 -> Board C 四连重放拒收 -> Board B `UnlockedByTombstone` & `UnlockedByEmergencySkip` 跨冷重启 -> Phase 3g 12/29 `EIP-8483` + `LIP-46` + Izar 6 共识职责 + `CMD_REVEAL_VRF_V25` + `b=32` VRF L10 互操作；`formal/check.sh` 8/8 TLC 全绿（`V5SingleBoard` `209` 状态、`V5Handover` `11,970` 状态、6 组植入故障反例 `exit 12`）。
- **G6 发布门控 — 保持关闭**：待目标以太坊网络冻结分叉表、EIP-8483 合约字节码、最终 `leanXMSS` 参数套件及物理硬件实机/耐久独立复验后，方评估开放 `production_pq_enabled()`。
