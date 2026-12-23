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

- `migrations/001_crl_core_baseline.sql` 是 crl-core 的空库最小 schema 基线；后续 Migration
  （当前 `002`–`005`）按版本顺序追加，每个 Migration 与其 `schema_migrations` 记录在同一事务
  提交，并在启动时校验已应用 Migration 的 SHA-256 校验和。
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

## 4. 配置（v1 与 v2）

- `config_version: 2` 是主路径；无 `config_version` 的 v1 文档保留既有兼容语义，不新增
  能力。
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
- legacy `verify-artifact`/fixed-policy、v1 配置/同步、`.att`/`.sig` fallback 等兼容面的
  退役条件与边界见 `docs/LEGACY-COMPATIBILITY.md`；在明确的新版本边界前保持可读兼容。
