# 架构概览

状态：面向贡献者的公开架构说明；产品与领域的权威合同仍是 `PRODUCT-SCOPE.md` 与
`CORE-DOMAIN-MODEL.md`。

首次参与开发可先阅读[开发者指南](DEVELOPER-GUIDE.md)，从一次证据同步跟踪 API、Worker 和 Core。

## 1. 定位

crl-core 是 CyberResilienceLaboratory（CRL）的最小核心实现：围绕不可变软件 Subject
汇聚多来源的证据（SBOM、漏洞报告、Provenance、签名/attestation 等），提供证据发现、
原始内容保存、验证、关联、缺口分析与受控补全，并通过只读 API/UI 供下游消费。

CRL 不替代代码托管、CI、Registry 或运行时平台，也不负责部署准入或发布阻断。

## 2. 逻辑数据流

```text
Scope（scope_repositories：唯一授权权威）
        │
        ▼
Provider / Adapter（Gitea、GitHub、Harbor、通用 OCI Distribution）
        │
        ├── 源码/构建事实：Repository → Revision(Commit SHA) → BuildRun
        └── OCI 事实：Repository URI → TagObservation / Artifact(Digest)
        │
        ▼
Evidence（原始内容对象 + EvidenceRecord 索引）
        │
        ├── 逐证据验证（verify-evidence / CRL Observation Manifest）
        ├── 关联（SourceArtifactLink、Origin）
        └── Evidence Gap / Profile（只读投影）
        │
        ▼
受控补全（Tier 2：显式 Operation，由 Worker 执行 Syft/Trivy/Signer/Verifier）
        │
        ▼
ArtifactAssessment 只读投影 → API → Web UI / 下游消费者
```

## 3. 核心不变量

- **事实与投影分离**：原始 Evidence 对象是事实；SQLite 表、搜索索引、Evidence Profile
  和 UI 都是可重建投影。
- **稳定身份**：Repository URI、完整 Commit SHA、完整 OCI Digest、内容 SHA-256；
  Tag、Branch、Commit 前缀、Provider 私有 ID 不作为身份或授权键。
- **唯一范围权威**：仓库级 `scope_repositories` 是授权唯一判据；纳入不等于信任。
- **写路径分离**：HTTP 请求线程只解析、校验、入队 Operation；同步、扫描、签名、
  验证等长任务与业务写入由 Worker 执行（`/scope` 只读 inventory/resolve 是有界例外，
  范围写入仍只由 Worker 完成）。
- **Provider 观察只读**：Base URL、Origin、Credential、Header 与重定向策略只来自
  服务端固定配置；客户端不可覆盖。
- **永不删除历史**：Artifact、Evidence、Observation、Tag 观测、范围纳入历史不删除；
  不使用 `deleted`/revision/seal/快照序号语义。
- **状态分离**：在范围内、被观察到、发现 Evidence、Evidence 验证通过、Trust Policy
  接受、Operation 成功、下游放行互不推导；`unknown` ≠ `absent`。
- **确认与发现分离**：范围内已知仓库用标准 OCI `tags/list` + tag→digest 确认；
  注册表未知仓库的 Provider 枚举只是可选只读发现来源。
- **Secret 边界**：Secret 不进入样例、日志、异常、SQLite、API、Fixture 或 Git diff。

## 4. 主要目录与组件

| 路径 | 职责 |
| --- | --- |
| `crl/api.py` | 启动、路由与请求处理器装配、响应与时限、验证材料下载、静态资源、v2 选择台挂载 |
| `crl/api_catalog.py` | 应用、仓库、修订、制品与构建列表，同步状态和数据质量 |
| `crl/api_artifacts.py` | 制品详情、来源、关联、组件、漏洞、操作资格与范围查询 |
| `crl/api_evidence.py`、`crl/api_provenance.py` | 证据列表与详情、Provenance 查询及原文读取 |
| `crl/api_operations.py` | Operation 创建、批量预览与创建、取消、令牌和入队时限校验 |
| `crl/api_config.py`、`crl/api_queries.py` | API 的 v2 配置视图、共享只读查询辅助函数 |
| `crl/api_presentation.py` | API 纯只读展示/投影构造辅助（自 `api.py` 提取，不做授权、写库或读取配置） |
| `crl/api_validation.py` | API 请求校验、规范查询与错误原语（自 `api.py` 提取） |
| `crl/api_read_handlers.py` | API 只读 handler（operations、worker status、artifact evidence batches，自 `api.py` 提取） |
| `crl/api_management.py` | 管理 Operation API 校验与入队辅助（自 `api.py` 提取） |
| `crl/worker.py` | Operation 认领/租约/执行与终态事务；补全、扫描、签名、验证等写路径 |
| `crl/worker_management.py` | 管理 Operation 终态事务应用辅助（自 `worker.py` 提取，保持分支、SQL 与错误码） |
| `crl/worker_results.py` | Worker 纯结果/失败载荷清洗与有界编码辅助（自 `worker.py` 提取） |
| `crl/worker_runtime.py` | Worker Origin 权威、环境 Secret 解析与文件锁辅助（自 `worker.py` 提取） |
| `crl/worker_terminal.py` | Worker 终态事务内记录写入辅助（自 `_execute` 提取，保持顺序与 SQL） |
| `crl/operations/` | 队列、CRL Observation Manifest、Signer/Verifier 客户端等 |
| `crl/evidence_types.py` | Core 共享的证据类型标识、显示名称和基础观测必需项。签名、验证与评估分别限定适用类型 |
| `crl/assessment/` | ArtifactAssessment 只读投影、补全建议、批量摘要与 HTTP 接入 |
| `crl/collectors/` | Gitea/Harbor/OCI 的采集、解析与命名解析 |
| `crl/adapters/` | Adapter/Capability 合同与装配 |
| `crl/evidence_importer.py`、`crl/normalized_imports.py` | 证据与源码/构建投影导入、关联写入 |
| `crl/per_evidence_verification.py` | 逐证据验证读模型（external bundle、manifest、成员、gap 投影） |
| `crl/scope_repositories.py` | `scope_repositories` 唯一写入器（仅 Worker 成功事务内调用） |
| `crl/static/app.js`、`app-core.js` | 页面装配、导航、会话和请求，通用格式化与校验 |
| `crl/static/app-catalog.js`、`app-artifacts.js` | 应用与仓库管理、修订与构建，制品列表和摘要 |
| `crl/static/app-completion.js`、`app-batch.js` | 单制品证据补全与验证，批量选择、预览和轮询 |
| `crl/static/app-origins.js`、`app-reports.js` | 来源路径、可信供应商，同步状态、数据质量、证据、信任和源码关联 |
| `migrations/` | 顺序、带校验和的 SQLite 基线 Migration |
| `trust-services/` | 本地/示例 Signer 与 Verifier 服务（不是核心正确性的隐式依赖） |
| `tests/` | 脱敏 Fixture、假 HTTP/OCI 服务与回归测试 |

增加端点时，在对应的 `api_*.py` 里实现处理逻辑，由 `api.py` 注册路由及允许的方法。新模块同步更新导入闭包和语义扫描。移动鉴权或配置读取时，故障注入测试要指向实际执行模块。

页面脚本按 `index.html` 顺序加载。各模块通过工厂接收依赖，状态保留在各自闭包内。跨页面调用通过 `app.js` 装配的 `pages` 接口完成。新增脚本需同步更新 HTML、API 静态资源清单和路由、`test_api.py` 与 `test_semantic_residue.py`。前端测试按 HTML 的实际顺序加载脚本。

### 4.1 四个模块与代码归属

按职责划分，沿用现有目录和进程。下表按路径匹配，路径相对于 `crl/`。归属表示修改时由哪一侧牵头，不授予运行权限。

| 模块 | 负责的文件 | 责任与依赖 |
| --- | --- | --- |
| Web UI | `static/` | 展示、导航、确认及请求生命周期。通过 HTTP 消费 API，不能据展示状态自行授权 |
| API | `api.py`、`api_*.py`、`assessment/http.py`、`scope_config_{operator,inventory,pages,render}.py` | 路由、身份与输入校验、只读查询、入队和静态资源发布。可导入 Core |
| Worker | `worker.py`、`worker_*.py`、`github_source_sync.py`、`operations/{dispatch_client,signer_client,tool_handlers,trusted_build_result,upstream_verifier}.py` | 认领、租约、执行、执行前复核和终态事务。可导入 Core |
| Core | 其余生产 Python 模块及仓库根目录的 `migrations/` | 领域规则及共享基础设施，包括配置、存储、队列、适配器和读模型。不能反向导入 API 或 Worker |

API 与 Worker 不互相导入，跨进程通过 Operation 和持久化事实协作。Core 是代码归属，不是独立服务。按调用点区分以下共享能力。

- `assessment/` 只有 `http.py` 属于 API。证据判定、动作资格、批量摘要和分页都由 Core 维护。Web UI 与下游消费者共用 B2 合同。
- `operations/queue.py` 和批量协调器由两端使用。API 创建请求、读取状态和受理取消，Worker 执行调度与终态写入。共用模块不表示 API 可以执行任务。
- `scope_config_session.py` 的会话类型也由采集器使用。`/scope` 的服务端页面归 API，受限的只读 Provider 请求沿用 §3。范围写入只由 Worker 完成。
- v2 的源码轮询和范围内 OCI 状态刷新均由 Worker 循环执行。API 不启动后台同步线程。

### 4.2 跨模块合同与协作

| 变更面 | 权威来源与实现入口 | 需一起核对 |
| --- | --- | --- |
| HTTP 与展示 | [Assessment API](ARTIFACT-ASSESSMENT-API.md)、[B2 合同](contracts/artifact-assessment/b2-final-contract.json)、`api.py` 路由与静态资源清单 | API 与 Web UI 核对字段、错误、分页、兼容性和资源路径 |
| Operation | `operations/queue.py` 的 `create_operation`、`claim_next`、`finish_operation` 及 `worker.py` 执行分派 | API、Core 与 Worker 核对类型、目标、幂等、租约及终态 |
| 补全 | `assessment/actions.py`、`operation_eligibility.py`、`artifact_evidence_batch_planner.py` | 区分单制品建议、兼容参数和批量计划。变更共同规则时用同一场景检查各自语义，保留执行时校验 |
| 配置 | `config.load_startup_config`、`config_v2.py`、`config_facade.py` | 两个进程各在启动时读取一次。修改配置字段要检查两端配置视图和消费清单 |
| 数据与身份 | [领域模型](../CORE-DOMAIN-MODEL.md)、`migrations/`、`database.py`、`scope_repositories.py` | Core 与读写双方核对稳定身份、授权、事务及历史兼容 |

并行开发时按表分配文件。涉及共享文件或合同，先在任务中列明变更字段、调用方与回归用例，由一人合并共享改动，消费方分别验证。模块内重构无需协调无关模块。新增跨边界调用使用明确的公共入口，避免直接依赖其他模块的私有实现。

运行 `python3.11 -m unittest tests.test_import_closure.ModuleBoundaryTests` 可检查 Python 静态导入，包括函数内导入。项目内部禁止通配符导入，避免隐藏跨模块依赖。新增模块先确定归属，更新本表和测试中相应的路径规则。动态导入、运行时副作用与浏览器行为不在此检查范围内，分别通过评审、行为测试和 HTTP 合同测试验证。

## 5. 验证与信任模型

当前信任单位为**单条证据**。`verify-evidence` 是成员 `verified` / `rejected` /
`execution_error` 记录的唯一来源：

- 外部证据通过 `external-bundle` 请求验证；
- CRL 生成的观测证据（SBOM 与漏洞报告）通过签名后的
  `crl-observation-manifest` 覆盖，单条验证 manifest 后只更新目标成员的验证记录；
- 当前 `attest-crl-observation` 只负责 CRL 观测清单签名与对象落库，不做 legacy
  `/v1/verify` 调用，也不自动 fan-out 成员验证记录；
- 当前 CRL 观测清单要求同时存在可读的 SBOM 与漏洞报告观测证据（缺失时返回
  `incomplete_crl_observation_evidence`）；
- 签名、身份、策略与 basis 的精确要求由服务端配置固定，失败按状态保留历史。

legacy artifact 级 `fixed-policy` 验证记录、旧 batch 投影等兼容面保留为历史事实，
不再作为当前逐证据可信依据；详见 `docs/LEGACY-COMPATIBILITY.md`。

Artifact 列表/详情中的 Evidence Level 是只读展示分类，不是 Policy 结论，也不授予放行。
L0–L2 保持原语义；L3 要求存在当前 active verified `platform-built` 路径，并且当前
Assessment 事实满足：CRL 观测完整、Manifest 为当前且 verified、当前成员非空且全部经当前
逐证据验证为 verified。历史 fixed-policy 记录与旧 batch 结果不满足 L3。

读取等级时，平台路径须关联同一制品的已验证 Source Link 和成功的来源操作。
SLSA 路径还须匹配当前验证配置下最新的验证操作，并可读取摘要、声明与镜像主体均匹配的原件。
独立有效的 trusted-build-result 路径不依赖 SLSA 原件。路径不满足条件时按其余有效路径和证据
计算等级。该检查不改写历史或持久化的来源状态。

### SLSA Provenance 与构建关联

发现阶段只写入候选 Source Link。Worker 在 `verify-evidence` 终态事务中调用
`crl/precise_source_links.py`，按当前验证配置和原始签名对象，核对该条证据的仓库、
完整 Commit、镜像摘要及构建身份。仅已解析到 Revision 的候选可提升为 verified。
新版证明通过 `created_by_operation_id`、Evidence ID 和 Artifact ID 关联逐证据验证记录，
旧表外键 `verification_record_id` 留空。其他证据不会继承验证结果。

完整构建身份可生成 BuildRun 并关联制品。没有 CI 执行信息时，构建状态保留为
`unknown`。再次验证失去有效证明时，撤销该条当前关联及对应来源路径，保留历史。
既有候选或后补的 Revision 需要重新验证对应 Provenance 才能触发关联更新。

## 6. 当前能力边界

已具备：Scope 纳管与 `/scope` 读取/确认、Gitea/GitHub 源码与构建同步、Harbor/OCI
发现与解析、原始 Evidence 内容寻址保存、逐证据验证、CRL 观测补全（SBOM/漏洞扫描）、
CRL 观测清单精确签名/验证、缺口与只读 API/UI。

不属于当前核心或尚未实现：VEX 与漏洞适用性一等模型、SBOM 组件/PURL 反向影响查询、
自动重新评估队列、单一可信评分、部署准入/Promotion、Kubernetes/Registry Enforcement、
多实例/分布式规模化。路线与边界见 `PRODUCT-SCOPE.md`、`CORE-DOMAIN-MODEL.md` 及
`README.md`。
