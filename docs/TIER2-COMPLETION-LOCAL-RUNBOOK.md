# Tier 2 补全后端本地运行手册（runbook）

状态：操作手册。本文件描述如何在**本地**为配置 v2 的 crl-core 恢复并运行
Tier 2 补全后端（Trivy / Syft / Signer / Verifier），以及 `verify-upstream`
的上游声明方式。它**不**改变产品合同；产品边界仍以 `PRODUCT-SCOPE.md` 与
`CORE-DOMAIN-MODEL.md` 为准。

## 1. 背景

crl-core 只提供补全的合同与 Worker 执行框架，**不内建** Trivy Server、
Signer、Verifier 服务。配置 v2 的 `operations` 块默认全关；因此开箱状态下
补全类型在 API/UI 一律 `operation_type_disabled`。要让补全可用，必须同时：

1. 在 `operations` 块声明允许的补全类型与端点（非秘密结构）；
2. 在服务端提供对应后端服务；
3. 通过固定环境选择器注入 Worker-only secret（值永不进入文档/日志/DB）。

补全类型与其后端依赖：

| 操作类型 | 依赖 |
| --- | --- |
| `generate-artifact-sbom` | `syft` CLI（Worker 主机） |
| `scan-artifact-vulnerabilities` | `trivy` CLI + Trivy Server（`operations.tool.trivy_server_url`） |
| `attest-crl-observation` | Signer 服务（`operations.signing.signer_url`，需 `signing.enabled=true`） |
| `verify-evidence` | Verifier 服务（`operations.verifier.verifier_url`；逐证据 external bundle / signed manifest 验证） |
| `verify-upstream` | ≥1 条 `operations.trusted_upstreams`（无本地服务） |
| `complete-artifact-evidence-batch` | `artifact_evidence_batches.enabled=true` + 上述子操作可用 |

> Legacy 退役（2026-12-27，Phase 2）：`verify-artifact` 与 `sign-evidence` 已从有效类型集合
> 移除；旧配置含它们会 fail-closed（`operation_type_retired`）。API 对这两个类型返回
> `410 operation_type_retired`，Worker/queue/planner/CLI/importer 不再写 fixed-policy。
> legacy discovery 只做原始发现/导入（新 Evidence 为 `discovered_unverified`）；CLI
> `--verify-only` 以 `evidence_verify_only_retired` 非零退出且零副作用；含旧验证声明的
> importer 载荷整包 `legacy_verification_retired` 零写；历史记录只读保留。旧 Verifier
> `/v1/verify` 兼容窗口内冻结但产品调用为零；逐证据验证与 attest 仍走 Verifier
> `/v1/verify-evidence`。

## 2. 组件与端点（本地默认）

| 组件 | 形态 | 端点 | 说明 |
| --- | --- | --- | --- |
| Trivy Server | 容器 `crl-trivy-server`（`aquasec/trivy:<ver>`，`server --listen 0.0.0.0:4954 --token <TRIVY_SERVER_TOKEN>`） | `127.0.0.1:4954` | 漏洞库首次启动自动下载 |
| Trivy CLI | 主机 `brew install trivy`（版本与 Server 对齐） | — | Worker 子进程 `trivy image --server …` |
| Syft CLI | 主机 `brew install syft` | — | Worker 子进程生成 CycloneDX SBOM |
| Signer | 容器 `crl-signer`（`python:3.11-slim` + cosign，见 §3） | `127.0.0.1:4960` | `POST /v1/sign`，Bearer `SIGNER_TOKEN` |
| Verifier | 容器 `crl-verifier`（同镜像） | `127.0.0.1:4961` | `POST /v1/verify`，Bearer `VERIFIER_TOKEN` |
| API / Worker | 主机进程 | `127.0.0.1:8090` | `python3.11 -m crl.api` / `-m crl.worker` |

Signer/Verifier 复用仓库 `trust-services/{signer,verifier}_service.py` 与
对应 entrypoint（只读挂载），**不修改**仓库代码。

## 3. cosign 版本与 HTTP registry（关键坑）

本地 OCI registry（如 zot）以**明文 HTTP**提供服务，而 Artifact 的规范
Repository URI 固定为 `host:port` 形式（身份/授权键，不可改写为 `localhost`）。
cosign 对 HTTP registry 的兼容存在版本差异：

- **必须使用 cosign v3.1.2**（本 lab 固定版本），并设置 `COSIGN_EXPERIMENTAL=1`；
- 仅设 `--allow-http-registry` 在 cosign v3.0.x 下对 `sign` **不生效**
  （`verify` 却生效），会报
  `Get "https://…/v2/": http: server gave HTTP response to HTTPS client`；
- `--registry-referrers-mode=oci-1-1` 经 `COSIGN_REGISTRY_REFERRERS_MODE=oci-1-1`
  传入（服务代码不显式带该 flag）。

镜像构建（多阶段，仅取 cosign 二进制）：

```dockerfile
FROM gcr.io/projectsigstore/cosign:v3.1.2 AS cosign
FROM python:3.11-slim
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
RUN cosign version
```

容器环境需包含：`COSIGN_EXPERIMENTAL=1`、`COSIGN_REGISTRY_REFERRERS_MODE=oci-1-1`、
`DOCKER_CONFIG=<writable>`、`HARBOR_REGISTRY=<registry host:port>`，
并由 entrypoint 用 `HARBOR_USERNAME`/`HARBOR_PASSWORD` 写 docker config。

## 4. 信任材料

Signer 需要 cosign 私钥；Verifier 需要公钥 + Trust Policy。均为**本地、非提交**
材料，放在仓库外目录（例如 `<local-dir>/tier2/trust/`，`cosign.key` 权限 `0600`）：

- 生成密钥对（`COSIGN_PASSWORD` 仅存于本地 env 文件，勿提交/勿回显）：
  `cosign generate-key-pair`；
- `trust-policy.json` 形状见 `trust-services/trust-example/trust-policy.example.json`
  （`publicKeyPath`/`allowedImagePrefixes`/`requiredAttestations`/`allowHttpRegistry`/
  `ignoreTransparencyLog`）。

**最小 lab 策略**：crl-core 自身只产生 `crl-observation-manifest` attestation，
因此本地策略的 `requiredAttestations` 锚定
`https://cyberresilience.local/attestations/crl-observation-manifest/v1`，
`allowedImagePrefixes` 为本地 registry origin（如 `zot.crlab:5080/`）。
生产策略会额外要求 CI 产生的 image-sbom / build-provenance /
image-vulnerability / evidence-manifest 四件套。

## 5. 配置（`operations` 块，非秘密）

```json
"operations": {
  "allowed_operation_types": [
    "generate-artifact-sbom", "scan-artifact-vulnerabilities",
    "attest-crl-observation", "verify-evidence", "verify-upstream",
    "complete-artifact-evidence-batch"
  ],
  "allow_tool_operations": true,
  "tool": { "trivy_server_url": "http://127.0.0.1:4954" },
  "verifier": { "verifier_url": "http://127.0.0.1:4961" },
  "signing": {
    "enabled": true, "signer_id": "crl-signer",
    "signer_url": "http://127.0.0.1:4960"
  },
  "artifact_evidence_batches": { "enabled": true, "max_active_child_operations": 10 },
  "trusted_upstreams": [
    {
      "id": "dockerhub-v1", "registry": "registry-1.docker.io",
      "allow_http": false, "require_digest_match": true,
      "auth_realm_origin": "https://auth.docker.io",
      "repository_inference": { "mode": "strip-harbor-project" }
    }
  ]
}
```

条件门（文档校验，fail-closed）：列 `verify-upstream` 需 ≥1 条
`trusted_upstreams`；列 `attest-crl-observation` 需 `signing.enabled=true`；
`signing.enabled=true` 需 `signer_id` 与非空 `signer_url`；
`artifact_evidence_batches.enabled=true` 需列 `complete-artifact-evidence-batch`。

## 6. 环境选择器（只写变量名，值不入库）

Worker/API 只从固定选择器读取：

- `TRIVY_SERVER_TOKEN` → 传给 trivy 子进程的 `TRIVY_TOKEN`
- `CRL_SIGNER_TOKEN`、`CRL_VERIFIER_TOKEN`
- `CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED=1`（Worker 启动门）与 `CRL_ADMIN_TOKEN`

Secret 存放在仓库外本地 env 文件（`0600`），运行前注入：
`set -a; . <local-dir>/.env; set +a`。crl-core **不自动加载** `.env`。

## 7. 网络与代理

Worker 进程的 OCI transport 使用 Python `urllib`，在 macOS 上**不会**继承系统
代理；访问公网上游注册表（Docker Hub / quay.io）需显式设置
`HTTP_PROXY`/`HTTPS_PROXY`（含小写变体），并用 `NO_PROXY` 排除本地 registry
与 loopback（如 `zot.crlab,127.0.0.1,localhost`），否则本地 registry 请求与
trivy/syft 子进程会被错误地送入代理。

## 8. 验证

1. 端点健康：`curl -fsS http://127.0.0.1:4954/healthz`、
   `…:4960/healthz`、`…:4961/healthz`。
2. 资格面：`GET /api/v1/artifacts/{id}/operation-eligibility`，确认目标类型
   `eligible=true`（`reasonCode` 不再是 `operation_type_disabled`）。
3. 逐类执行：`POST /api/v1/operations`（`X-CRL-Admin-Token`），跟踪到
   `succeeded`：
   - `generate-artifact-sbom` / `scan-artifact-vulnerabilities` →
     `crlSbomObservation` / `crlVulnerabilityObservation` 变 `available`；
   - `attest-crl-observation` → 签名并推送 CRL 观测清单 attestation；
   - `verify-evidence` → 显式逐证据验证（external bundle 或 signed
     `crl-observation-manifest`），结果写入 `evidence_verification_records`，是当前逐证据
     验证权威；legacy `verify-artifact`/`sign-evidence` 请求返回 `410 operation_type_retired`；
   - `verify-upstream`（POST 必须显式提交非空 `repositoryPath`）→
     `upstreamOriginVerification` 变 `verified`，`originClass` 变 `upstream-mirrored`。
4. 批量：`POST /api/v1/artifact-evidence-batches/preview` 取 `planDigest`，
   再 `POST /api/v1/artifact-evidence-batches`（`Idempotency-Key`），
   批状态应收敛到 `succeeded`。新 planner schema v2 只生成受支持子步骤（SBOM/漏洞扫描/
   attest，refresh 为三段）；不再生成 `verify-artifact` step/key；携带旧 plan digest 的新建
   请求返回 `409 batch_plan_changed` 零写；历史终态 Batch 只读/同键读保持。

## 8.1 切流前置（legacy fixed-policy 退役）

切流前先**停止并隔离全部旧 API/Worker/CLI/后台写者**（确认无进程仍在写队列/Operation/
Batch），然后只对数据库做**只读**检查；任一计数非零则不切流，先按旧版本/明确运维流程处理
并重新检查，隔离保持到切流完成：

```sql
-- 1) 退役 Operation 必须零 queued/running
SELECT COUNT(*) FROM operations
WHERE operation_type IN ('verify-artifact', 'sign-evidence')
  AND status IN ('queued', 'running');

-- 2) legacy Batch 必须零活跃/可继续/未物化（含零 Step 父 Batch）；
--    终态历史 Batch（succeeded/completed_with_failures/blocked/cancelled/failed）允许保留
SELECT COUNT(*) FROM artifact_evidence_batches
WHERE status IN ('queued', 'planning', 'running', 'cancelling');
```

检查通过后再重写 v1/v2 配置（删除 `verify-artifact`/`sign-evidence`，否则加载 fail-closed
`operation_type_retired`）并部署新版本。新版本不提供退役 Operation/Batch 的 drain、sweep、
cancel、stale 或活动 Batch 重算机制。Policy UI 已移除；旧 `/api/v1/policy/*` 保持 404/405；
历史 fixed-policy/签名/Operation/Event/Batch 只读保留。

## 9. 约束与注意

- 本手册涉及 Worker/网络/凭据面，按 `AGENTS.md` 属高风险变更（T3）；
  信任材料与 secret 一律留在仓库外，绝不提交、绝不回显。
- `verify-upstream` 是**注册表级 + 客户端提交 `repositoryPath`**：服务端
  **不**据 eligibility 的 `defaultRepositoryPath` 自动补齐；上游配置**不是**
  授权条件（授权仍只由 `scope_repositories` 决定）。
- 上游 digest 比对只对真实存在于该上游仓库的 artifact 才有意义；本地独有
  镜像会得到 `execution_error`（401/403/网络，未做信任决策）或 `rejected`
  （404/摘要不符），二者语义不同，不可混同。
- 未配置上游、或上游不可达时，`verify-upstream` 不是"失效"，而是
  稳定的 `upstream_not_configured` / `execution_error`。
- Signer 的 `ALLOWED_IMAGE_PREFIX` 与 Verifier Trust Policy 的
  `allowedImagePrefixes` 必须由服务端固定配置覆盖目标 Registry Origin（例如
  `harbor.crl:5080/` 或通用 OCI 的 `127.0.0.1:5001/`）；未覆盖时 `attest-crl-observation`
  以稳定的 Signer 拒绝失败，不会把未签名对象记作完成。
