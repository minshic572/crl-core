# crl-core

CRL Core —— 多源软件供应链安全证据管理平台的最小核心实现。

crl-core 从空库初始化，使用全新的最小 schema 基线，并以 `scope_repositories`（仓库级规范
Repository URI 授权集合）作为唯一范围权威。它负责多源 Evidence 发现、原始对象保存、规范身份、
验证、关联、缺口、受控补全和只读 API/UI。

Gitea、Harbor、Runner、Trivy Server、`supply-chain-actions` 和测试应用属于 Provider extension、
可选能力或本地集成环境，不是核心模型的隐式前提。GitHub Attestations、Admission、部署授权和
运行时安全不在核心范围内。

## 快速开始

```bash
python3.11 -c "import crl.api"        # 入口可导入
python3.11 -m crl.api --help          # 只读 API/UI（loopback PoC）
python3.11 -m crl.worker --help       # Operation Worker
python3.11 -m unittest discover -s tests -v
```

数据库从空库迁移：

```python
import sqlite3
from crl import database
conn = sqlite3.connect("data/crl.db")
database.migrate(conn)
```

crl-core **不提供**从归档 CRL 数据库的升级路径；检测到其它迁移谱系时 fail-closed 拒绝启动。

## 配置与运行身份

- `CRL_CONFIG`：配置 JSON 路径（默认 `config.json`）。v1 与 v2 文档由同一入口自动判别。
- `CRL_DATA_DIR`：数据库与对象存储根目录（默认取配置文件的 `runtime.data_dir`）。
- `CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED`：启用仓库纳入
  （`sync-repository-selection`）Operation 的启动门。**默认不设置 = 关闭（fail-closed）**；
  仅当值严格等于 `1` 时，v2 配置下的 Worker 与 API 才允许认领/创建纳入 Operation。
  （该变量此前名为 `CRL_REPOSITORY_SCOPE_OPERATIONS_ENABLED`，仅更名、语义不变。）
- `CRL_ADMIN_TOKEN`：v2 **JSON 写 API**（`/api/v1/operations`、
  `/api/v1/artifact-evidence-batches*`）创建 Operation 所需的 Admin Token。启用上述门后，
  缺失或空值一律 fail-closed 拒绝创建。选择台 `/scope` 的 confirm 沿用原有 loopback +
  精确 Host/Origin + CSRF 门，不消费该 Token（该行为是独立选择台的既有语义，范围写入仍
  只由 Worker 完成）。

选择台（原独立 8081 服务）现并入 8090：`python3.11 -m crl.api --config <v2>.json` 在
`/scope` 前缀提供选择台页面，`/api/v1/*` 与静态 UI 不变。`python -m crl.scope_config_operator`
仅保留为不监听、不 bind 的兼容桩（非零退出）。

```bash
CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED=1 CRL_ADMIN_TOKEN=... \
  python3.11 -m crl.worker --config config.v2.json --run-once
```

### 配置主路径

**配置 v2 是当前主路径**：新部署应从 `config_version: 2` 文档开始，并在其中用顶层
`operations` 块声明 Tier 2 补全开关、端点与上限（默认全关）。v1 文档（无
`config_version`）保留为兼容路径，语义与行为不变，不是主路径，也不在本阶段弃用。

`operations` 块只承载非秘密结构：`allowed_operation_types`、`allow_tool_operations`、
`tool.trivy_server_url`、`verifier.verifier_url`、`signing.*` 与
`artifact_evidence_batches.*`。补全端点必须是服务端固定 base URL：HTTPS 必需，明文
HTTP 仅允许字面 loopback（`127.0.0.1` / `::1`），固定服务 path 前缀合法。Token 只从固定
环境选择器读取（`CRL_SIGNER_TOKEN`、`CRL_VERIFIER_TOKEN`、`TRIVY_SERVER_TOKEN`、
`CRL_ADMIN_TOKEN`），文档、样例、日志与 Fixture 中不得出现其值。

示例：`config.v2.developer-alpha.example.json` 给出 `operations` 的**关闭态**，
`config.v2.operations.example.json` 给出**开启态**（工具/端点/verifier）。

#### `applications`（application 身份与昵称）

application 是分组标签，不是信任主键或授权条件；授权仍只由 `scope_repositories` 的精确
Repository URI 决定。v2 的稳定 key 为 `default` 或
`<规范 registry authority>/<repository path 前缀>`（合法 IPv6 authority 使用方括号，例如
`[2001:db8::1]:5080/a`），最长 512 字符；authority 委托现有 canonical OCI/origin 规范化，
不另写 IPv4/IPv6/DNS 词法。

`applications[]` 只是预声明种子，不属于 scope 纳入输入：`/scope` 选择台不提供
application/昵称输入、不做闭集，scope 纳入的 target 与 `scope_repositories.application`
固定为 `default`；该行由既有 Worker 在范围纳入成功的同一事务内按需创建或复用（id 由 slug
稳定派生，既有 `display_name` 不覆盖）。昵称 `display_name` 仍用于非 scope 路径（导入/API），
仅在首次创建时生效，不唯一、不参与身份或授权，重复导入不覆盖既有昵称。根节点固定为
`default`。

#### `operations.trusted_upstreams`（verify-upstream）

可信上游声明固定在 `operations` 块内，默认全关；条目只有六个原始字段：
`id`/`registry`/`allow_http`/`require_digest_match`/`auth_realm_origin`/
`repository_inference`。`auth_realm_origin` 是 v2 的**原始**字段名（归一化内部键仍为
`token_realm_origin`，与 v1 归一化形状一致）；`repository_inference` 只接受
`{"mode": "strip-harbor-project"}`。v2 无逐仓库收窄面：任一已声明的可信注册表对**所有在
scope 内**的 Artifact 可选，但上游配置**不是**授权条件——授权仍只由 `scope_repositories`
决定。

- **条件门（单向）**：列出 `verify-upstream` 时必须存在 ≥1 条 `trusted_upstreams` 条目，
  否则文档校验拒绝；有条目但未列出 `verify-upstream` 时条目惰性存在、不拒绝文档。
- **`repositoryPath` 在 v2 必填**：`verify-upstream` POST 必须由客户端显式提交非空
  `repositoryPath`；缺失、空串或纯空白 → 稳定 `400 repository_path_required`，零 Operation、
  零网络、零副作用。eligibility 的 `defaultRepositoryPath` 只是零授权 UI 建议，服务端**不得**
  据此自动补齐路径。
- registry/scheme/token realm/header/credential 与 digest 全部只来自服务端固定配置与
  Artifact；客户端不能提供或改写。Secret 不进入样例、日志、异常、数据库或 API。

## 文档

- `PRODUCT-SCOPE.md` / `CORE-DOMAIN-MODEL.md`：产品与领域合同。
- `AGENTS.md`：工程边界、编码规范、测试与交付规则。
