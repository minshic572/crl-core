# Legacy 兼容面说明

状态：公开架构说明，帮助外部贡献者区分当前主路径与历史兼容面。权威产品边界仍以
`PRODUCT-SCOPE.md` / `CORE-DOMAIN-MODEL.md` 为准；历史数据与记录不删除。

**退役状态（2026-12-27）**：legacy `verify-artifact` / fixed-policy 已完成正式退役 Phase 0
启动与 Phase 2 实现（见 `docs/LEGACY-RETIREMENT.md`）。当前行为：新 `verify-artifact` /
`sign-evidence` 请求返回 `410 operation_type_retired`；v2 配置含退役类型 fail-closed
（`operation_type_retired`）；全部 fixed-policy 新写入路径已停止；历史记录只读保留；
`verify-evidence` 仍是当前逐证据验证权威。原 Phase 3 已并入
[OS0.2](TASKS-0.1-stabilization-and-publication.md#os0-开源前代码精简与可读性治理)，现行兼容窗口不变。

**OS0 切换范围**：新版可从空库重建全部实验数据，不要求兼容旧库。下表描述现行行为，
不要求新版继续保留仅服务旧数据的实现。新版运行中产生的历史记录仍须保留并可追溯。

## 1. 当前主路径（新集成请使用）

- 配置：`config_version: 2`（v2）是当前主路径，Tier 2 补全由顶层 `operations` 决定，
  默认全关。仅支持 v2 配置，已移除 `verify-artifact`/`sign-evidence`；
  旧配置含退役类型会以稳定 `operation_type_retired` fail-closed（配置断代，不做
  parse-ignore），迁移时删除对应类型即可。
- 证据可信：逐证据验证 `verify-evidence`（external bundle 与
  `crl-observation-manifest`）；CRL 观测通过精确 Signer/Verifier 的 manifest 签名与单条
  验证。
- 信任单位：单条证据；`verify-evidence` 是成员验证记录的唯一来源。manifest 签名成功不
  自动把成员标为 `verified`。
- 观察确认：标准 OCI `tags/list` + tag→digest 的 Tier 0 确认；Provider 枚举仅作可选发现。

## 2. 保留的 legacy 兼容面

| 兼容面 | 现状 | 使用建议 |
| --- | --- | --- |
| v1 配置 | 已移除，无版本配置启动失败 | 按 v2 示例重新配置 |
| `verify-artifact` 与 fixed-policy Trust Policy | 生命周期退役：API 返回 `410 operation_type_retired`，Worker/queue/planner/importer 不再产生 fixed-policy 写入；历史 `verification_records(fixed-policy)` 数据只读保留，Trust 页面与 `/api/v1/trust/artifacts` 已移除（GET/HEAD 404、POST 405） | 新流程使用逐证据 `verify-evidence`；不要依赖 fixed-policy 新写入或旧 Trust 页面 |
| legacy Verifier `/v1/verify` 与旧 Trust Policy 四件套 | 兼容窗口内请求/响应/`/healthz`/`trustPolicyDigest` 冻结；产品调用已归零（legacy discovery/Worker 不再调用）；`attest-crl-observation` 不调用 | 新功能使用 Verifier `/v1/verify-evidence`；`/v1/verify` 停用前须满足[全部条件](LEGACY-RETIREMENT.md#os02) |
| 旧操作签名 | D5 新基线不建 `operation_signature_records`，操作详情保留 `signature: null` | 旧库独立保留，当前签名使用 `signed_manifest_objects` |
| legacy batch snapshot | 历史终态 Batch 只读保留，无新执行或重算 | 不参与当前 gap/manifest 当前性判定 |
| Application O2 路径名（`authority/path`） | 可读、可分配、可删除；不可新建；简单逻辑名是当前新建形态；配置顶层 `applications` 键已移除（未知键 fail-closed） | 新管理面使用简单名；O2 仅兼容历史数据/配置 |
| OCI cosign `.att`/`.sig` legacy fallback | 旧定时发现路径已移除。通用 OCI v2 绑定不使用该 fallback | 不作为当前发现与信任的必需条件 |
| legacy batch 补全（`artifact-evidence-batches`） | planner schema 已升级 v2，仅生成三段受支持子步骤（SBOM/漏洞扫描/attest），不再产生 `verify-artifact` step/key；旧 plan digest 新建返回 `409 batch_plan_changed`；历史终态 Batch 只读/同键读保持；切流前要求零活跃/未物化 legacy Batch（含零 Step 父 Batch） | 新流程以显式单项 Operation 与逐证据验证为准 |
| Policy 页面与 `/api/v1/policy/*` 路由 | Policy 导航/页面与 `/api/v1/policy/decisions` 调用已移除；旧 `/api/v1/policy/*` 返回稳定 404/405 | 不作为 Assessment 数据源；需要 Policy/Trust 结论时使用独立读取面 |
| Trust 页面与 `/api/v1/trust/artifacts` | Trust 导航/页面、Evidence 完成面板中的 legacy history 入口及 `/api/v1/trust/artifacts` 已移除；该路由 GET/HEAD 返回 404、POST 返回 405；历史 `verification_records` 数据不删除 | 当前逐证据验证看 Artifact 的 Evidence completion / `verify-evidence`；不要依赖旧 Trust 列表 |
| legacy discovery / importer | 原始发现与导入仍可用但不自动 `/v1/verify`、不自动 verified、不写 fixed-policy；新 Evidence 为 `discovered_unverified`；含旧验证声明（`verification_entry`/`status=verified`/fixed-policy 字段）的 importer 载荷在任何首次副作用前整包 `legacy_verification_retired`；历史行与历史 Link/Build/Origin 只读保留 | 新验证走显式 `verify-evidence`；不要把旧校验声明打包进 importer |

## 3. 不变量与迁移原则

- **历史保留**：Artifact、Evidence、Verification、Operation、TagObservation 与范围纳入
  历史不删除；legacy 记录可以继续被只读查询，但不作为当前可信依据。历史 Link/Build/
  Origin/验证历史不因原始再发现被覆盖或删除。
- **不双写新信任**：新验证路径只写逐证据记录；`attest-crl-observation` 只产生签名对象
  与 manifest 记录，不自动写成员验证记录；保留已有供应商签名记录的读取。旧定时任务不再执行供应商签名验证。
- **legacy 不扩展**：不在 legacy `verify-artifact`、fixed-policy 或 v1-only 路径上新增
  产品能力；修复历史读取兼容问题可以继续小步进行。
- **退役路线**：0.1 已完成 UI/文档层标注与入口收口；2026-12-27 启动 Phase 0，并已按
  冻结合同完成 Phase 2 实现（配置断代、410 gate、停止全部 fixed-policy 写者、planner v2、
  Policy UI 移除与历史只读保留）；清理进度统一见 OS0.2。公开兼容说明记录 v2
  配置断代与同 `/api/v1` 前缀的 Operation 生命周期退役例外（见 `docs/COMPATIBILITY.md`）。

## 4. 代码边界（模块级）

以下入口是 legacy 兼容面的显式边界，只修复历史读取兼容问题，不扩展新能力：

| 边界 | 模块/入口 | 约束 |
| --- | --- | --- |
| 配置加载 | `crl/config.py`、`crl/config_v2.py` | 仅 v2。入口统一读取、校验和计算摘要 |
| 同步与发现 | `crl/worker.py` | 独立命令和旧定时同步已移除。保留源码轮询、Scope 内 OCI 状态刷新、按需 Sync Evidence 和批量补全 |
| 单源 OCI 同步与证据发现 | `crl/legacy_022_single_source.py` | Worker 通过 `run_generic_oci_single_source_discovery` 导入镜像和标签，再按单源计划发现证据。文件名及返回值中的 022 为历史标识。 |
| `verify-artifact` / fixed-policy | `crl/api.py`、`crl/worker.py`、`crl/operations/queue.py`、`crl/artifact_evidence_batch_planner.py` | 新请求/入队拒绝，Worker 不执行；Planner v2 不含 legacy step；历史只读；新流程只使用 `verify-evidence` |
| 服务端 `/v1/verify`、`/v1/sign` | `trust-services/verifier_service.py`、`trust-services/signer_service.py` | 保留旧 HTTP 接口。旧部署脚本及其令牌探针已移除。D3 移除了 Python 客户端的 `VerifierClient.verify` 和 `SignerClient.sign`。直接导入旧方法的调用方需要按逐证据和 Manifest 请求格式改用 `verify_evidence`、`sign_manifest` |
| `/scope` 选择台 | `crl/api.py`（挂载）、`crl/scope_config_operator.py`（请求处理） | 仅保留 8090 内 `/scope` 模块；独立监听入口已退役 |
| legacy Policy / fixed-policy 投影 | D4 已删除旧 Policy 事实加载和决策链；Trust 页面与 `/api/v1/trust/artifacts` 已移除 | 历史 `verification_records` 数据保留；Assessment 不输出策略结论 |
| OCI cosign `.att`/`.sig` fallback | v1/legacy 发现兼容路径 | 通用 OCI v2 不依赖该 fallback；不作为新信任路径的前提 |
