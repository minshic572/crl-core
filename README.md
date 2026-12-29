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

### 配置与运行入口

| 入口 | 支持配置 | 用途 |
| --- | --- | --- |
| `crl.api` | v2 | UI、只读查询和受控操作入队。配置版本与 HTTP 路径 `/api/v1` 独立。 |
| `crl.worker --loop` | v2 | 执行队列。v2 还按 900 秒周期轮询已配置的 Gitea/GitHub 源仓库，单次运行与恢复模式不触发此轮询。 |

两个入口都要求整数 `config_version: 2`。迁移时按示例重建 adapters、targets 和 operations，不能只添加版本号。

独立的 `crl.sync` 和 `crl.evidence` 命令已退役。使用 `/scope` 纳管仓库，在 Artifacts 页面通过 Sync Evidence 发现已有证据，或多选镜像预览并提交批量补全任务。Worker 负责执行，验证使用 `verify-evidence`。

数据库从空库迁移：

```python
from crl import database

with database.open_connection("data/crl.db") as conn:
    database.migrate(conn)
```

当前版本使用 `001_crl_core_baseline_v2` 空库基线。旧版 `001_crl_core_baseline` 和归档 CRL 库均会拒绝启动。
切换前备份数据库与对象存储，使用新的空数据目录重新同步。回退时使用旧版本与原数据目录。

## 配置与运行身份

- `CRL_CONFIG` 指定配置 JSON 路径，默认 `config.json`。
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
`/scope` 前缀提供选择台页面，`/api/v1/*` 与静态 UI 不变。

```bash
CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED=1 CRL_ADMIN_TOKEN=... \
  python3.11 -m crl.worker --config config.v2.json --run-once
```

### 配置主路径

Worker 保留两项周期任务。启动 `--loop` 后，首次源码轮询等待 15 分钟，覆盖已配置的 Gitea 和 GitHub 仓库。Scope 内活跃 OCI 仓库的状态刷新周期为 60 分钟，Worker 优先处理队列。重启后重新计时。

旧定时同步已移除。升级时请删除 `runtime` 下的 `background_sync_interval_seconds`、`harbor_inventory_enabled`、`allow_cosign_legacy_fallback` 和 `crl_signer_identities`。保留这些字段会导致启动校验失败，即使值为 0 或 false。

旧任务不再定时导入 Harbor 清单、遍历全部镜像发现证据或自动验证供应商签名。选择台仍可按需查询仓库清单。OCI 状态刷新不会触发全量证据发现。

v2 API 只监听回环地址。容器需要访问宿主机 API 时，请单独配置受控转发。工具、签名和验证服务须提供符合 v2 要求的 HTTPS 端点，后台任务须单独启动 Worker。

`operations.trusted_vendors` 配置供应商公钥，要求唯一注册表来源。
`operations.gitea_dispatch` 的仓库须匹配 Gitea 源目标，启用后由 Worker 读取 `GITEA_DISPATCH_TOKEN`。
`scan-source` 和 `trusted-build` 还需列入 `allowed_operation_types`。

`operations` 块只承载非秘密结构：`allowed_operation_types`、`allow_tool_operations`、
`tool.trivy_server_url`、`verifier.verifier_url`、`signing.*` 与
`artifact_evidence_batches.*`。补全端点必须是服务端固定 base URL：HTTPS 必需，明文
HTTP 仅允许字面 loopback（`127.0.0.1` / `::1`），固定服务 path 前缀合法。Token 只从固定
环境选择器读取（`CRL_SIGNER_TOKEN`、`CRL_VERIFIER_TOKEN`、`TRIVY_SERVER_TOKEN`、
`CRL_ADMIN_TOKEN`），文档、样例、日志与 Fixture 中不得出现其值。

示例：`config.v2.developer-alpha.example.json` 给出 `operations` 的**关闭态**，
`config.v2.operations.example.json` 给出**开启态**（工具/端点/verifier）。

**退役操作**。配置中的
`allowed_operation_types` 不再接受 `verify-artifact` 与 `sign-evidence`；旧配置若仍
包含任一退役类型，加载时 fail-closed，返回稳定错误 `operation_type_retired`（仅固定
类型名，不回显 Secret/路径/配置），不做 parse-ignore。迁移时从旧配置删除这两个类型。`verify-evidence`、`attest-crl-observation`、
`verify-upstream` 与 vendor-signature 路径不变；`verify-artifact`/`sign-evidence` 请求现在
返回 `410 operation_type_retired`，不执行、不落库、不重放历史幂等键。历史 fixed-policy
验证/签名/Link/Build/Origin/Operation/Event/Batch 只读保留；当前逐证据可信判断使用
`verify-evidence`（见 `docs/PER-EVIDENCE-READ-MODEL-PROVENANCE.md` 与 Artifacts 面板）。
Policy UI 与 `/api/v1/policy/decisions` 调用已移除；旧 `/api/v1/policy/*` 保持 404/405。
兼容与切流前置细节见 `docs/COMPATIBILITY.md`、`docs/LEGACY-COMPATIBILITY.md`、
`docs/LEGACY-RETIREMENT.md` 与 `docs/TIER2-COMPLETION-LOCAL-RUNBOOK.md`。

#### `applications`（Application 逻辑分组）

application 是分组标签，不是信任主键或授权条件；授权仍只由 `scope_repositories` 的精确
Repository URI 决定。新 Application 只用简单逻辑名（`[A-Za-z0-9][A-Za-z0-9._-]*`，1–128
字符，按字面唯一、不可改名、无昵称）；`default` 为系统保留项，不可创建/删除/改名。
旧 O2 形态（`authority/path`，含 `/`）作为 legacy 可读、可分配、可删除，但不能新建。

配置文件不接受顶层 `applications` 键：v2 严格白名单校验将其作为未知键 fail-closed。
Application 只通过 UI 与 `/api/v1/operations` 管理 Operation 创建和管理。配置文档
`targets[].application` 只能写 `default` 或运行中已存在的 slug；目标缺失 application 时
fail-closed，不隐式建行。选择请求（`sync-repository-selection`）
的 `targets[].application` 接受简单名与 O2 兼容引用；Worker 在成功事务中写入
`scope_repositories.application`，缺失的 `applications` 行在同一事务内按需创建。`/scope`
选择台自身仍固定提交 `default`，不接收 application 输入。

创建/删除 Application、修改 Repository 归属与 active/inactive 都只能通过四类管理
Operation（`create-application`、`delete-application`、
`assign-repository-application`、`set-repository-status`）入队，由 Worker 在事务内执行。
删除非 `default` Application 会把 `scope_repositories`、`artifacts`、`evidence_records`、
`repositories` 的引用在同一 Worker 事务迁到 `default`，并保留 Operation 台账。
管理写面在 v2 **恒可用**，只受 Admin Token、显式 `Idempotency-Key` 与请求形状约束；它不经
`operations.allowed_operation_types` 开关，在 `operations` 缺省/为空时仍可创建和执行，把
管理类型写入该列表属非法配置。

`GET /api/v1/applications` 返回 `system`/`legacy`/`scopeRepositoryCount`，兼容字段
`displayName` 固定等于 slug（deprecated）。`GET /api/v1/repositories` 只读投影
`scope_repositories`，支持 `uri`（精确）、`path`（子串）、`application`（精确 slug）与
`status` 筛选，默认 `limit=200`（1–200），`offset` 0–10000，不读取 `limits.page_size`/
`max_pages`。

Repository 的 `inactive` 状态不移除 scope 行：Tier 0 周期观察跳过；新的 Tier 1/2
（sync-evidence/follow、批量子 Operation 与操作资格面）以 `repository_inactive` 拒绝；
已运行中的 Operation 继续到终态；重新 `active` 即恢复；重新纳入不隐式激活。inactive 仓的
artifacts/evidence 仍由既有读 API 返回。

#### `operations.trusted_upstreams`（verify-upstream）

可信上游声明固定在 `operations` 块内，默认全关；条目只有六个原始字段：
`id`/`registry`/`allow_http`/`require_digest_match`/`auth_realm_origin`/
`repository_inference`。`auth_realm_origin` 是 v2 的**原始**字段名（归一化内部键仍为
`token_realm_origin`）；`repository_inference` 只接受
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
- `docs/ARCHITECTURE.md`：公开架构概览与核心不变量。
- `docs/TERMINOLOGY.md`：公开术语表与读面口径说明。
- `docs/LEGACY-COMPATIBILITY.md`：当前主路径与 legacy 兼容面的边界（已链接正式退役记录）。
- `docs/LEGACY-RETIREMENT.md`：legacy `verify-artifact` / fixed-policy 正式退役记录（Phase 2 实现已按冻结合同落地）。
- `docs/COMPATIBILITY.md`：Schema、API、配置、Capability 与错误码的版本兼容规则。
- `docs/ARTIFACT-ASSESSMENT-API.md`：ArtifactAssessment 稳定、版本化只读下游消费接口。
- `docs/RELEASE.md`：发布制品 SBOM、Provenance、签名与可复核 Digest 流程。
- `PER-EVIDENCE-READ-MODEL-PROVENANCE.md`：逐证据读模型字段归属与 golden 基线。
- `docs/TIER2-COMPLETION-LOCAL-RUNBOOK.md`：本地 Tier 2 补全运行手册。
- `AGENTS.md`：工程边界、编码规范、测试与交付规则。

## 贡献、安全与许可证

- 许可证：Apache License 2.0，见 `LICENSE`。
- 贡献流程与 DCO 署名要求：见 `CONTRIBUTING.md`。
- 漏洞报告：请通过 GitHub Security Advisories 私密报告，见 `SECURITY.md`。

## 当前能力边界（简述）

- 已具备：Scope 纳管与 `/scope` 选择台、Gitea/GitHub 源码与构建同步、Harbor/通用 OCI
  发现与解析、原始 Evidence 内容寻址保存、逐证据验证、CRL 观测补全（SBOM/漏洞扫描）、
  CRL 观测清单精确签名/验证、缺口与只读 API/UI。
- 尚未实现或不属于核心：VEX 与漏洞适用性、SBOM 组件/PURL 反向影响分析、自动重新
  评估、单一可信评分、Admission/Promotion/部署放行、多实例规模化。详见
  `PRODUCT-SCOPE.md` 与 `docs/ARCHITECTURE.md`。
