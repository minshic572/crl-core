# 兼容性规则

状态：面向贡献者与下游消费者的公开兼容性说明；产品边界仍以 `PRODUCT-SCOPE.md` /
`CORE-DOMAIN-MODEL.md` 为准。

## 1. 总体原则

- 稳定身份（规范 Repository URI、完整 Commit SHA、完整 OCI Digest、内容 SHA-256）与
  历史记录不因升级而删除或改写。
- 兼容性优先：新增字段、类型、Migration 与配置项采用追加方式；改变既有语义、删除字段或
  删除历史读取能力必须作为独立的设计/版本边界处理。
- Secret 边界不随兼容扩展放宽：Secret 只经固定环境选择器读取，不进入配置文档、数据库、
  API、日志、异常或测试 Fixture。

## 2. Schema 与 Migration

- `migrations/001_crl_core_baseline_v2.sql` 是 crl-core 的空库最小 schema 基线；后续 Migration
  （当前 `002`–`005`）按版本顺序追加，每个 Migration 与其 `schema_migrations` 记录在同一事务
  提交，并在启动时校验已应用 Migration 的 SHA-256 校验和。
- OS0.2 D5 从新空库基线中移除了旧签名表。原 `001_crl_core_baseline` 库不支持原地升级。
  备份并保留原数据目录，使用独立空目录重新同步，禁止改写迁移记录或与旧库共用对象存储。
- 新 Migration 只能增量扩展或重建表以放宽约束，同时保留既有行与身份；不得删除历史记录，
  不得引入 `deleted`/revision/seal/activation/`snapshot_seq` 语义。
- 支持从当前 crl-core 基线版本按序升级；检测到其它迁移谱系（归档 CRL lineage）时
  fail-closed 拒绝启动。升级前应完成数据库与对象存储备份；升级后应验证备份恢复可读。

## 3. API（`/api/v1`）

- `/api/v1/*` 为当前稳定 API 前缀；返回 JSON 兼容扩展采用追加字段，不静默改变既有字段
  类型或含义。破坏性变更必须使用新的 API 版本前缀并保留历史读取能力。
- 错误响应固定为 `{"error":{"code","message","requestId"}}`；稳定错误码使用小写
  `snake_case`，HTTP 状态映射保持稳定；新增错误码与 Operation 类型是兼容扩展。
- 只读 API 不触发同步、补全、签名或验证；HTTP 写面只创建 Operation，实际执行与范围写入
  由 Worker 完成（`/scope` 的只读 Provider inventory/resolve 为具名有界例外）。
- 已退役或未接线的遗留路由返回稳定的 404/405，不得被解释为新接口成功（见
  `docs/LEGACY-COMPATIBILITY.md`）。
- **Operation 生命周期退役例外（同一 `/api/v1` 前缀）**：`verify-artifact` 与
  `sign-evidence` 已退役。`POST /api/v1/operations` 在认证、Content-Type、大小限制、
  JSON 对象与 `operationType` 基础格式校验通过后，对这两个类型在 v2 与全局 operations
  开启/关闭态一律返回 `410`，错误码固定为 `operation_type_retired`、message 固定指向
  `verify-evidence`，不回显输入、不读取 target/scope/业务配置/幂等存储，不创建
  Operation/Event/Verification/对象，不重放历史幂等响应。非退役类型在全局 operations
  关闭时仍为 `503 operations_disabled`；v2 管理 Operation 独立豁免保持；未知/畸形后续
  target 字段按既有后置校验返回 `400`。历史终态 legacy Operation/Event 只读保留，内部
  队列创建入口独立拒绝退役类型并零写入。
- **v1 关闭态 gate 顺序变化（具名兼容差异）**：v1 下 `POST /api/v1/operations` 不再在
  请求框架校验之前提前返回 `503 operations_disabled`；缺少/错误 Admin Token、错误
  Content-Type、超大请求体、坏 JSON 与基础 `operationType` 格式错误现在保持框架原码
  （401/403/415/413/400），合法非退役请求才落 `503 operations_disabled`，合法退役请求
  一律先落 `410 operation_type_retired`。
- **Trust 只读模块移除**：Trust 导航/页面、Evidence completion 中的 legacy fixed-policy
  history 入口与 `GET|HEAD /api/v1/trust/artifacts` 已移除；该路径 GET/HEAD 返回 404，
  POST 返回 405。历史 `verification_records(fixed-policy)` 数据不删除，但不再通过该接口
  展示；当前验证状态使用 Artifact Assessment 与 `verify-evidence` 读取面。

## 4. 配置 v2

- 所有运行入口只接受整数 `config_version: 2`，无版本文档和混合配置均拒绝加载。
- 有效 Operation 类型集合已
  移除 `verify-artifact` 与 `sign-evidence`；任一旧配置仍列出这两个类型时 fail-closed，
  稳定错误 `operation_type_retired`（固定类型名，无 Secret/路径/配置回显），不做
  parse-ignore。迁移须从旧配置删除退役类型。
  合法配置保留原有依赖校验。如 `verify-evidence` 仍需
  `verifier.verifier_url`，`attest-crl-observation` 仍需 `signing.enabled=true`；不再仅
  因退役类型要求 verifier/signer token 或 URL。示例配置与测试夹具已同步重写。
- v2 文档校验是严格白名单校验：未知键、非法 Origin/URL/枚举/凭据形态 fail-closed；
  `operations` 缺省时 Tier 2 能力默认关闭。
- 配置文档只承载非秘密结构；凭据通过 `bearer_env` / `basic_env` / `none` 与固定环境选择器
  解析。废弃字段（如 `applications[]`）只保留有界告警语义，不复活或隐式写入。
- 新配置字段必须同时更新 schema 校验、示例配置与文档；删除既有配置键需按版本兼容规则处理。

## 5. Capability 与 Adapter

- v2 Adapter 实现标识（如 `builtin.github.v1`、`builtin.gitea.v1`、
  `builtin.oci-distribution.v1`、`builtin.harbor.v1`）由
  `crl/adapters/v2_capability_matrix.py` 声明稳定 kinds/capabilities；能力扩展采用追加声明。
- Provider 私有字段、Capability 或枚举不得成为核心 Evidence/Verification/API 正确性的
  隐式前提；添加新的 Provider 适配器不得改变核心身份或授权规则。
- 未知实现标识、未知 Capability 或未声明字段均 fail-closed。

## 6. 历史数据与只读消费

- Artifact、Evidence、Verification、Operation、TagObservation、SourceArtifactLink、
  Origin 与范围纳入历史只追加，不删除；`unknown` 不等于 `absent`，验证失败/执行错误不得
  伪装为成功或“零发现”。
- 下游只依赖 `/api/v1` 只读 API/稳定文档，不读取 SQLite 或对象存储内部布局。
- legacy `verify-artifact`/fixed-policy、`.att`/`.sig` fallback 等兼容面的
  退役条件与边界见 `docs/LEGACY-COMPATIBILITY.md` 与 `docs/LEGACY-RETIREMENT.md`；在明确
  的新版本边界前保持可读兼容。Phase 2 已停止 `verify-artifact`/`sign-evidence` 新请求与
  全部 fixed-policy 新写入：新原始 Evidence 为 `discovered_unverified`，含旧验证声明的
  importer 包在任何首次副作用前以 `legacy_verification_retired` 整包拒绝，历史
  fixed-policy/签名/Link/Build/Origin 记录只读保留，`verify-evidence` 仍是当前逐证据
  权威；planner schema v2 不再产生 legacy step，新创建携带旧 plan digest 返回
  `409 batch_plan_changed`，历史终态 Batch 只读。

## 7. ArtifactAssessment 版本化只读接口

- `b1-artifact-assessment-v1` 保持有效；`b2-artifact-assessment-v1` 是当前稳定下游消费
  合同（声明兼容扩展：`actions.items`、证据分页与批量摘要）。版本关系与消费边界见
  `docs/ARTIFACT-ASSESSMENT-API.md`。
- Assessment 只读：`GET|HEAD /api/v1/artifacts/{artifactId}/assessment` 与
  `/api/v1/artifact-assessment-summaries` 不创建 Operation、不触发扫描/签名/验证/补全，
  不承担部署放行责任。
- 同版本内响应键集/枚举/排序/分页/错误语义封闭稳定；新增字段、动作或改变语义须声明新的
  命名合同版本并保留旧版本读取断言；破坏性传输变更另升 API 前缀。
- Assessment **不包含 Policy/Trust 结论或 `policyDigest`**（2026-12-27 用户决议）；下游
  不得从 `gaps`/`actions`/`legacy` 推断 Policy 接受或部署授权。
- 历史 `fixed-policy` / `verify-artifact` 记录数据只读保留，不作为当前逐证据信任依据；
  Trust 页面与 `/api/v1/trust/artifacts` 已移除；Phase 2 退役实现与阶段见
  `docs/LEGACY-RETIREMENT.md`。
