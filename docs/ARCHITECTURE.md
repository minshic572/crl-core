# 架构概览

状态：面向贡献者的公开架构说明；产品与领域的权威合同仍是 `PRODUCT-SCOPE.md` 与
`CORE-DOMAIN-MODEL.md`。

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
只读 API / UI（以及未来的只读 Assessment 投影）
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
| `crl/api.py` | 只读 API 与静态 UI 服务；v2 下同时挂载 `/scope` 选择台；HTTP 写面只入队 Operation |
| `crl/api_presentation.py` | API 纯只读展示/投影构造辅助（自 `api.py` 提取，不做授权、写库或读取配置） |
| `crl/api_validation.py` | API 请求校验、规范查询与错误原语（自 `api.py` 提取） |
| `crl/api_read_handlers.py` | API 只读 handler（operations、worker status、artifact evidence batches，自 `api.py` 提取） |
| `crl/api_management.py` | 管理 Operation API 校验与入队辅助（自 `api.py` 提取） |
| `crl/worker.py` | Operation 认领/租约/执行与终态事务；补全、扫描、签名、验证等写路径 |
| `crl/worker_management.py` | 管理 Operation 终态事务应用辅助（自 `worker.py` 提取，保持分支、SQL 与错误码） |
| `crl/worker_results.py` | Worker 纯结果/失败载荷清洗与有界编码辅助（自 `worker.py` 提取） |
| `crl/worker_runtime.py` | Worker Origin 权威、环境 Secret 解析与文件锁辅助（自 `worker.py` 提取） |
| `crl/worker_terminal.py` | Worker 终态事务内记录写入辅助（自 `_execute` 提取，保持顺序与 SQL） |
| `crl/operations/` | 队列、资格/计划、CRL Observation Manifest、Signer/Verifier 客户端等 |
| `crl/collectors/` | Gitea/Harbor/OCI 的采集、解析与命名解析 |
| `crl/adapters/` | Adapter/Capability 合同与装配 |
| `crl/evidence_importer.py`、`crl/normalized_imports.py` | 证据与源码/构建投影导入、关联写入 |
| `crl/per_evidence_verification.py` | 逐证据验证读模型（external bundle、manifest、成员、gap 投影） |
| `crl/scope_repositories.py` | `scope_repositories` 唯一写入器（仅 Worker 成功事务内调用） |
| `crl/static/` | 静态单页 UI（`index.html`、`app-core.js`、`app.js`、`styles.css`） |
| `migrations/` | 顺序、带校验和的 SQLite 基线 Migration |
| `trust-services/` | 本地/示例 Signer 与 Verifier 服务（不是核心正确性的隐式依赖） |
| `tests/` | 脱敏 Fixture、假 HTTP/OCI 服务与回归测试 |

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

## 6. 当前能力边界

已具备：Scope 纳管与 `/scope` 读取/确认、Gitea/GitHub 源码与构建同步、Harbor/OCI
发现与解析、原始 Evidence 内容寻址保存、逐证据验证、CRL 观测补全（SBOM/漏洞扫描）、
CRL 观测清单精确签名/验证、缺口与只读 API/UI。

不属于当前核心或尚未实现：VEX 与漏洞适用性一等模型、SBOM 组件/PURL 反向影响查询、
自动重新评估队列、单一可信评分、部署准入/Promotion、Kubernetes/Registry Enforcement、
多实例/分布式规模化。路线与边界见 `PRODUCT-SCOPE.md`、`CORE-DOMAIN-MODEL.md` 及
`README.md`。
