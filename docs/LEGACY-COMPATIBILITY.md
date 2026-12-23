# Legacy 兼容面说明

状态：公开架构说明，帮助外部贡献者区分当前主路径与历史兼容面。权威产品边界仍以
`PRODUCT-SCOPE.md` / `CORE-DOMAIN-MODEL.md` 为准；历史数据与记录不删除。

## 1. 当前主路径（新集成请使用）

- 配置：`config_version: 2`（v2）是当前主路径，Tier 2 补全由顶层 `operations` 决定，
  默认全关。
- 证据可信：逐证据验证 `verify-evidence`（external bundle 与
  `crl-observation-manifest`）；CRL 观测通过精确 Signer/Verifier 的 manifest 签名与单条
  验证。
- 信任单位：单条证据；`verify-evidence` 是成员验证记录的唯一来源。manifest 签名成功不
  自动把成员标为 `verified`。
- 观察确认：标准 OCI `tags/list` + tag→digest 的 Tier 0 确认；Provider 枚举仅作可选发现。

## 2. 保留的 legacy 兼容面

| 兼容面 | 现状 | 使用建议 |
| --- | --- | --- |
| v1 配置（无 `config_version`） | 保留，语义不变；`crl.config` 入口仍在 | 新部署使用 v2；v1 仅兼容 |
| `verify-artifact` 与 fixed-policy Trust Policy | API/Worker/队列/批量 planner 仍保留兼容执行，写 artifact 级 `verification_records`（`verification_kind='fixed-policy'`）；Evidence completion UI 已不再展示该入口；Trust UI 明确标注 fixed-policy 记录为 legacy 历史 | 新流程使用逐证据 `verify-evidence`；不要把 fixed-policy 记录当作当前单条证据结论 |
| legacy Verifier `/v1/verify` 与旧 Trust Policy 四件套 | 仅由 legacy 路径触达；`attest-crl-observation` 已不再调用 | 不要在新功能中依赖；精确 manifest 验证走 Verifier `/v1/verify-evidence` |
| 历史 `operation_signature_records` / legacy batch snapshot | 仅作历史保留，不参与当前 gap/manifest 当前性判定 | 只读审计历史；旧记录不删除 |
| Application O2 路径名（`authority/path`） | 可读、可分配、可删除；不可新建；简单逻辑名是当前新建形态；配置 `applications[]` 接受但忽略并告警 | 新管理面使用简单名；O2 仅兼容历史数据/配置 |
| OCI cosign `.att`/`.sig` legacy fallback | 保留在 legacy/v1 兼容路径与契约中；通用 OCI v2 绑定不依赖该 fallback | 不作为当前发现与信任的必需条件 |
| legacy batch 补全（`artifact-evidence-batches`） | 仍保留既有兼容行为与历史投影；其中 `verify-artifact` 步骤属于上述 legacy 面 | 新流程以显式单项 Operation 与逐证据验证为准 |
| Policy 页面与 `/api/v1/policy/*` 路由 | 当前实现中属于待对齐的遗留投影：UI 仍引用 `/api/v1/policy/decisions`，但当前 API dispatch 未接线对应处理分支；`crl/policy.py` 仍使用旧证据状态/fixed-policy 记录 | 不要将其作为统一 Assessment API；后续设计将决定重接或下线 |

## 3. 不变量与迁移原则

- **历史保留**：Artifact、Evidence、Verification、Operation、TagObservation 与范围纳入
  历史不删除；legacy 记录可以继续被只读查询，但不作为当前可信依据。
- **不双写新信任**：新验证路径只写逐证据记录；`attest-crl-observation` 只产生签名对象
  与 manifest 记录，不自动写成员验证记录。
- **legacy 不扩展**：不在 legacy `verify-artifact`、fixed-policy 或 v1-only 路径上新增
  产品能力；修复历史读取兼容问题可以继续小步进行。
- **退役路线**：0.1 已完成 UI/文档层标注与入口收口（Evidence completion 不再展示
  legacy 操作；Trust 历史明确标注）；正式退役 planner/API/config 兼容面需单独的语义
  设计与审计，并保持历史数据可读。

## 4. 代码边界（模块级）

以下入口是 legacy 兼容面的显式边界，只修复历史读取兼容问题，不扩展新能力：

| 边界 | 模块/入口 | 约束 |
| --- | --- | --- |
| v1 配置加载 | `crl/config.py`、`crl/config_facade.py` | 语义不变；新部署与新增配置只走 `crl/config_v2.py` |
| v1 同步 CLI | `crl/sync.py` | 保留命令与输出合同；新范围写入只由 Worker Operation 完成 |
| 历史 022 单源持久化桥接 | `crl/legacy_022_single_source.py` | 仅保留单源兼容入口；不扩展为通用多源持久化 |
| `verify-artifact` / fixed-policy | `crl/api.py`、`crl/worker.py`、`crl/operations/queue.py`、`crl/artifact_evidence_batch_planner.py` | API/Worker/队列兼容读写保留；UI 不再暴露入口；新流程只使用 `verify-evidence` |
| legacy Verifier `/v1/verify` | `crl/verifier_client.py`（legacy 方法） | 精确验证只走 `/v1/verify-evidence`；不向 legacy 方法增加新语义 |
| `/scope` 选择台 | `crl/api.py`（挂载）、`crl/scope_config_operator.py`（兼容桩） | 仅保留 8090 内 `/scope` 模块；独立监听入口已退役 |
| legacy Policy / fixed-policy 投影 | `crl/policy.py`、`crl/api.py` 中对应只读路由/投影 | 作为历史投影保留；不扩展为下阶段 Assessment API |
| OCI cosign `.att`/`.sig` fallback | v1/legacy 发现兼容路径 | 通用 OCI v2 不依赖该 fallback；不作为新信任路径的前提 |
