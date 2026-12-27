# 任务清单：0.1 稳定化、公开发布与后续路线

状态：**当前工作清单（2026-12-27 已按实际交付更新）**。日期：2026-12-27。
基线 HEAD：`0add9437cf05b7d1fa7be3da3e1fde2f21ed4e0f`（已 Push 到 `origin/main`）。
权威顺序：用户要求 > `AGENTS.md`/安全规则 > `PRODUCT-SCOPE.md`/`CORE-DOMAIN-MODEL.md` > 本清单。
本清单综合产品评估报告与本会话已确认的 5 步计划整理；勾选进度时同步更新本文件。

## 0. 已完成

- [x] 冻结当时工作树并核对全量基线：`python3.13` unittest 既有 6F+1E；`python3.11` 基线一致（并行端口干扰已用顺序重跑排除）；pytest 既有 5F。
- [x] 两批修改拆分提交并推送：
  - `62bf8ad fix(oci): advertise manifest media types in tag resolution`
  - `91785e6 feat(evidence): simplify per-evidence verification UI and bound refresh polling`
- [x] P1 Assessment 相关交付已拆分提交并 Push 到 `origin/main`（`91479a4` 起，最新
  `0add943`）：
  - `91479a4 feat: unify artifact assessment across the read API and UI`
  - `693d08b fix(assessment): allow native source record ids in sourceKey`
  - `17cab5f fix(operations): allow 24 MiB verify-evidence request bodies`
  - `0add943 feat(ui): restore evidence completion UI on unified assessment`
- [x] 本地证据记录：`docs/review-handoffs/v0.1-crl-core-worktree-freeze-and-push-20261223.md`（被 Git 忽略）。
- [x] 未跟踪项保持未动：`.obsidian/`、5 份既有设计/任务草案。

## 1. 完成定义与执行约束

- 0.1 优先：小步、局部、行为保持；架构优化与 bug 修复分开提交。
- 每次准备派发编码/审计、提交、推送、重启本地服务或修改本地容器/配置前，先给用户简短 gate report 并等待明确批准。
- 语义未冻结的变更按 Track 1（设计 → 设计审计 → 实现合同 → 实现审计）；有界机械修复可 Track 2/3，独立实现审计可按任务由用户明确豁免。
- 测试证据按 `docs/TEST-EVIDENCE-STANDARD.md` 与 `AGENTS.md` 协作 profile 执行；Secret 不进入样例、日志、数据库、API、Fixture、报告或 Git diff。
- 除用户明确指示外，不提交、Push、创建分支/PR，不清理未跟踪文件。

## 2. P0 — 0.1 稳定化与公开 GitHub 就绪

### 2.1 清零或显式隔离既有基线失败

状态：已完成并收口（旧基线失败已清零，后续 P1 变更已有定向双版本与独立审计证据）。

- [x] **裁决 legacy attribution 失败**（用户确认：简单名是受支持应用形态、O2 路径名仅兼容）
  - `tests/test_build_data_integrity.py` 改为 `test_simple_application_selection_writes_attribution`：简单名 `target` 选择成功并写入 attribution；legacy 退役后该测试断言未验证候选 Link 与 scope/application 投影，历史 verified Link/Build/Origin 读面由独立历史夹具保留。
  - 移除误导性的 `is_legacy_application_key`，统一使用 `is_simple_application_slug`；同步更新 `tests/test_application_repository_modules.py` 断言。
  - README 澄清：配置文档 `targets[].application` 仍只能引用 `default` 或已存在 slug；选择请求接受简单名与 O2 兼容引用并由 Worker 在成功事务内按需建行；`/scope` 选择台仍固定 `default`。
  - 定向双版本（3.11/3.13）273 项除既有 `test_ce_app_import_keeps_nickname` ERROR 外通过；本地改动待提交。
- [x] 修复 `tests/test_application_identity.py::test_ce_app_import_keeps_nickname`：按当前 `_import_source_tx(conn, batch, origin_target_key, origin_collector, data_quality_issues)` 签名补齐参数与 `source.quality=()`。
- [x] 对齐 `tests/test_scope_config_operator.py` 的 `test_ce_form_fieldset_not_widened` 与 `test_bulk_bad_line_refuses_whole_batch`：根因是 `tests/test_phase4_startup_preflight.py` 通过 `os.environ.update` 永久泄漏短 secret 环境变量（`"t"` 等），导致 `_redact_secret_values` 将整段 Reason 置为 `[redacted]`；改为 per-test `mock.patch.dict` 并在清理时恢复，原断言保持不变。
- [x] `tests/test_semantic_residue.py`：`application_not_found` 是当前管理 Operation 的活跃稳定错误码（API/queue/worker/app.js 与测试均依赖），已从 retired Phase G tokens 清单移除并显式注释，不再算语义残留。
- [x] 双版本全量复跑：unittest 3.11/3.13 各 2059 tests OK；pytest 2078 passed；既有 6F+1E / 5F 基线失败已清零（日志 `/private/tmp/crl-core-full-after-baseline-fixes-20261223/`，本地改动仍未提交）。

### 2.2 UI/读模型口径收敛

状态：已完成；原 UI/读模型口径已随后续 P1/B2 统一 Assessment 与 Evidence completion UI 复用收口（见 §3.1/§3.2）。

- [x] `evidence.candidateCount` 与 External evidence 过滤：0.1 曾仅改 UI；后续 R6/B2 已改为 Evidence 区直接展示 B2 `evidence.items` 并退役旧 producer 过滤/隐藏计数，`candidateCount` 仍是含 CRL 成员与外部候选的逻辑全集；后端读模型/golden 未改。
- [x] SBOM-only manifest：维持当前必须同时存在可用 SBOM 与漏洞观测（缺失返回 `incomplete_crl_observation_evidence`）；未放宽为非空观测集合。
- [x] legacy `verify-artifact` / fixed-policy Trust：0.1 做 UI/文档 L0 标注与入口移除（见 §2.2）；2026-12-27 正式退役已启动 Phase 0 并完成 Phase 2 实现（`docs/LEGACY-RETIREMENT.md`）：新请求 410、配置断代、全部 fixed-policy 写者停止、planner v2、Policy UI 移除与历史只读保留。
- [x] 定向双版本（3.11/3.13）UI/API/phase5 相关 152 项测试通过（日志 `/private/tmp/crl-core-ui-decisions-20261223/`）。

### 2.3 公开 GitHub 基础设施

状态：已完成并已提交入库；公开仓库准备文件与 CI 工作流已存在。

- [x] 增加 `LICENSE`（Apache-2.0）。
- [x] 增加 `CONTRIBUTING.md`（含 DCO `Signed-off-by` 约定）、`SECURITY.md`（GitHub Security Advisories 私密报告）、Issue/PR 模板（`.github/ISSUE_TEMPLATE/`、`pull_request_template.md`）。
- [x] 增加 `.github/workflows/ci.yml`：Python 3.11/3.13 unittest、Python 3.11 pytest、双版本 compileall/JS syntax 检查。
- [x] 新增公开文档：`docs/ARCHITECTURE.md`、`docs/TERMINOLOGY.md`、`docs/LEGACY-COMPATIBILITY.md`；README 增加文档、许可证、贡献、安全与当前能力边界说明。
- [x] 公开前检查：本次新增文件无 Secret、本地配置或未脱敏输出。

### 2.4 行为保持的模块化拆分

状态：已完成并已提交入库（行为保持模块化拆分；后续 P1 变更按独立提交推进）。

- [x] 先拆 `crl/static/app.js`（纯提取/分模块，行为保持）：新增 `crl/static/app-core.js` 承载纯展示/文案/规则/校验辅助，`app.js` 保留 DOM/状态/事件控制器；静态 preload/路由/测试 harness/语义残留冻结集合同步；双版本定向 334 项持续通过。
- [x] 拆 `crl/worker.py`（优先拆分/提取 `_execute` 等长函数）：新增 `crl/worker_results.py`（结果/失败载荷清洗、有界编码、selection 结果构造、manifest/verification/upstream 载荷构造与严格解析、attestation 终态/失败渲染与 verifier 拒绝文案）、`crl/worker_terminal.py`（终态事务记录/来源链接/上游来源写入）、`crl/worker_management.py`（管理 Operation 终态事务应用）与 `crl/worker_runtime.py`（Origin 权威、环境 Secret、文件锁）；`_execute` 抽出 `_dispatch_claimed_operation` 并复用上述辅助；`worker.py` 以原名称重导出，导入闭包/共享校验器合同同步；双版本定向测试持续通过。
- [x] 拆 `crl/api.py`（优先拆分/提取长 handler 与路由注册）：已完成纯展示/读模型辅助提取——新增 `crl/api_presentation.py` 承载安全外链校验、Provenance/CRL Observation/Origin/Upstream 展示构造、漏洞与 SBOM 组件提取、严重度与许可证解析、operation public request 投影、AEB 视图与 fail-closed decision 包装；新增 `crl/api_validation.py` 承载 `_HttpError`、查询/ID/URI 校验、JSON 解析辅助、target 状态门与 error status 映射；新增 `crl/api_read_handlers.py` 承载 operations 列表/详情/事件、worker status 与 AEB 列表/详情/项等只读 handler；新增 `crl/api_management.py` 承载管理 Operation API 校验与入队辅助；`api.py` 以原名称重导出，导入闭包冻结集合同步；双版本定向 471 项通过；token/config 保护 handler 保留在 api.py 以维持冻结源码合同。
- [x] 将 legacy 兼容层收拢到清晰边界并标注；不顺手删除历史语义：`docs/LEGACY-COMPATIBILITY.md` 增加模块级边界表；`crl/config.py`、`crl/sync.py`、`crl/verifier_client.py` 补充 legacy 边界说明；未删除或改变任何历史语义。

### 2.5 公开 Beta 验收门

状态：本次验收完成（2026-12-24，HEAD `a821f68`）；证据见 `docs/review-handoffs/v0.1-public-beta-acceptance-20261224.md`。

- [x] 按产品成功标准完成两套真实组合验证：Gitea+Harbor（真实 Gitea/Harbor，83 revisions、Harbor tag→digest、Tier 2 SBOM/漏洞、attest/verify-evidence）与 GitHub+通用 OCI（真实 GitHub API `octocat/Hello-World`、Zot 多平台 OCI index、匿名 Source sync、Tier 2/attest/verify-evidence）；均通过同一核心合同。
- [x] 完成发布制品 SBOM、Provenance、签名与可复核 Digest 流程验证：候选取自 `a821f68` 的 `git archive` 归档；CycloneDX SBOM、SLSA v1 Provenance、SHA256SUMS 校验、cosign sign-blob/verify-blob 通过；新增 `docs/RELEASE.md`（自动发布流水线与生产密钥托管留后续发布工程）。
- [x] 验证备份恢复与升级路径，关闭生产发布阻断项：在线 SQLite backup + 对象目录恢复后计数/对象/API detail 一致（新端口 18091 启动 200）；001→005 升级保留旧行、状态补 active、二次 migrate 无重复；未发现功能阻断项。
- [x] 核对公开文档、API 与实现一致，产品成功标准逐项有证据：README 命令/示例配置/静态契约/legacy 404 路由核对；新增 `docs/COMPATIBILITY.md` 补足 Schema/API/配置/Capability/错误码兼容规则；运行手册补充 Signer/Verifier allowlist 边界；证据见验收记录。

## 3. P1 — 语义统一、可信证据报告与下游接口（已收口）

### 3.1 只读 Assessment 投影与 Policy 边界

状态：**已完成并收口**。设计与实现经 R9/B1/B2/C/D/E 设计链、I1–I5 独立实现审计以及
2026-12-26/27 的 UI 复用、sourceKey 原生 ID、24 MiB verify-evidence 请求体修复审计；
浏览器验收通过。实际实现为独立 Assessment 模块（`crl/assessment/`）与版本化合同资产
`docs/contracts/artifact-assessment/`。

- [x] 统一只读 `ArtifactAssessment` 投影已实现：`GET|HEAD /api/v1/artifacts/{artifactId}/assessment`，
  引用 `evidenceId`、逐证据验证状态/时间、`attemptId`、`evaluatedAt`、Manifest/Members/
  Observations/Gaps/Origins/Legacy/Actions，事实按身份与维度独立派生，不造单一可信评分。
- [x] 多维语义以现行 B2 合同落地为 `scope`、`evidence`、`manifest`、`members`、
  `observations`、`gaps`、`origins`、`legacy`、`actions`；不暴露原始内部诊断或 Policy 结论。
- [x] **用户裁决（2026-12-27）：接受 Assessment 不包含 Policy/PolicyDigest 结论**。
  `policyDigest`/`policyDecision`/`trustDecision`/`trusted` 不作为 Assessment 字段或可推断
  维度；下游如需 Policy/Trust 结论须使用独立读取面。见 `docs/ARTIFACT-ASSESSMENT-API.md` §3。
- [x] 不使用新的验证权威，不与 `verify-evidence` 成员 `verified/rejected/execution_error`
  记录冲突；不自动触发扫描、验证或补全，实际写入仅由显式 Tier 2 Operation 门控。
- [x] 保留 legacy fixed-policy Trust / `verify-artifact` 过渡标注；**正式退役已于 2026-12-26/27
  完成 Phase 0、设计冻结与 Phase 2 实现**（`docs/LEGACY-RETIREMENT.md`）：配置 v1/v2 含
  退役类型 fail-closed，新请求 410，全部 fixed-policy 写者停止，历史数据与旧 HTTP/golden
  只读保留；独立实现审计另行记录。
- [x] 面向结果的验收表、具名反例、独立审计与浏览器验收证据已记录在本地
  `docs/review-handoffs/`（被 Git 忽略）；本清单 §6 的剩余裁决项已消项。

### 3.2 单制品可信证据报告

状态：**功能面已交付**（以 Evidence completion 只读面板形态）。

- [x] 基于统一只读投影提供单制品只读证据报告：Evidence/Members/Manifest/Observations/
  Gaps/Origins/Legacy 状态、验证证据标识、可补全四动作与可追溯依据；SLSA 补充行通过既有
  Provenance 只读接口呈现，Operation 结果与采集状态分离。
- [x] 入口、禁用态、错误反馈与旧页面交互已恢复并接入统一 Assessment/B2/C/D 接口；
  不承担部署放行；无独立导出报告/PDF 端点（如未来需要，另立 Track 1 设计）。
- [x] 对应评估报告最终建议第 3 项。

### 3.3 稳定、版本化的下游消费接口

状态：**已收口（文档/合同口径，不新增运行语义）**。

- [x] 建立版本化 Assessment 只读接口说明 `docs/ARTIFACT-ASSESSMENT-API.md`：
  `b1-artifact-assessment-v1` 保持有效，`b2-artifact-assessment-v1` 为当前稳定消费版本；
  明确 `/api/v1` 端点、分页响应头游标、封闭 schema、兼容扩展/新命名版本/API 前缀/弃用
  保留规则、只读与不承担部署放行责任边界。
- [x] `docs/COMPATIBILITY.md` §7 已补充 Assessment 版本化消费与 Policy 排除规则；README
  文档索引已链接该接口说明与正式退役记录。
- [x] 下游仅依赖 `/api/v1` 只读接口与稳定合同资产，不读取 SQLite/对象存储内部布局；
  既有旧 HTTP/golden 与历史数据保留。
- [x] 对应评估报告最终建议第 5 项。

## 4. P2 — 公开 Beta 后 / 独立设计

- [ ] **Evidence Quality 与 SBOM 质量模型**：与“证据存在/验证通过”三分离，检查格式、身份、Subject 绑定、依赖完整性、覆盖范围等。
- [ ] **SBOM 组件关系与反向影响分析**：PURL/组件/依赖/基础镜像投影，支持按组件或 CVE 查询受影响制品与应用；需独立 schema 设计（对应评估报告最终建议第 4 项）。
- [ ] **VEX 作为独立一等证据**：漏洞适用性、CVSS/EPSS/KEV、修复版本、供应商声明；保留原始扫描结果，不覆盖历史；重新评估仍受显式 Operation 门控。
- [ ] **信任材料管理增强**：OIDC Issuer/Keyless、Builder 身份约束、信任根版本、密钥轮换、离线验证材料、透明日志证明。
- [ ] **平台自身可信性与运维**：对象完整性周期检查、对象存储与数据库对账、备份恢复后验证、角色权限分离、独立审计与 CRL 自身发布制品签名。
- [ ] **规模化演进**：按真实数据量与并发需求再评估 PostgreSQL、对象存储服务、消息队列或多实例调度。

## 5. 明确暂缓/不做

- 不自研漏洞扫描器或密码算法，继续复用成熟工具与标准（Syft/Trivy/cosign 等）。
- 不引入单一“可信/可信评分”标签，不承担 Kubernetes Admission、Registry Enforcement 或部署阻断。
- 不通过补全证据推断原始构建者、构建环境等不可恢复事实。
- 0.1 期间不推进分布式架构、图数据库或大规模增加 Provider 数量；只有出现第二个真实实现时才增加核心抽象。

## 6. 待用户裁决/确认清单

- [x] legacy attribution 测试：已裁决为测试前提过时；简单名受支持、O2 仅兼容（见 §2.1）。
- [x] 既有基线失败：全部修复，双版本全量 unittest 2059 项 OK、pytest 2078 passed（见 §2.1）。
- [x] `evidence.candidateCount` 口径：0.1 仅修 UI 展示与标签，后端读模型不变（见 §2.2）。
- [x] SBOM-only manifest：0.1 维持双证据现状（见 §2.2）。
- [x] legacy `verify-artifact` / fixed-policy Trust：0.1 做 UI/文档 L0 标注与入口移除（见 §2.2）；正式退役已完成 Phase 0 与 Phase 2 实现（`docs/LEGACY-RETIREMENT.md`），历史只读保留。
- [x] 公开仓库 `LICENSE` 类型，以及是否接受 CI 覆盖范围：`LICENSE` 为 Apache-2.0；CI 工作流已存在并覆盖双版本 unittest、pytest、compileall 与 JS 语法检查。
- [x] 3.1 Assessment 设计的范围与是否允许用户豁免对应独立审计：已完成 R9/B1/B2 设计链与独立审计，无需豁免；现行 B2 合同已取代原清单中的 Policy/多维字段表述。
- [x] Assessment 是否包含 Policy/PolicyDigest 结论：**不包含**（2026-12-27 用户决议；见 `docs/ARTIFACT-ASSESSMENT-API.md` §3）。
- [x] legacy fixed-policy / `verify-artifact` 正式退役：已完成 Phase 0 启动、冻结设计与 Phase 2 实现（见 `docs/LEGACY-RETIREMENT.md`）；Phase 3 清理待条件满足。
- [x] §3.3 下游消费接口版本化收口：已完成 `docs/ARTIFACT-ASSESSMENT-API.md` 与 `docs/COMPATIBILITY.md` §7。
