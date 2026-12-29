# legacy `verify-artifact` / fixed-policy 退役记录

状态：**Phase 2 实现已按冻结合同落地（2026-12-27），待独立实现审计**。本文记录退役范围、
过渡约束、阶段与已实现的 Phase 2 行为；历史数据与记录不删除、不重写。原 Phase 3 已并入
[OS0.2](TASKS-0.1-stabilization-and-publication.md#os0-开源前代码精简与可读性治理)，清理尚未实施。

## 1. 决议与目标

用户确认接受 ArtifactAssessment 不包含 Policy/PolicyTrust 结论（不包含 `policyDigest`），
并要求启动 legacy fixed-policy Trust / `verify-artifact` 的正式退役。

退役目标：

- 停止把 `verify-artifact` 与 `fixed-policy` 作为可新建、可执行的新信任作者；
- 移除 Evidence completion / planner 等入口对 `verify-artifact` 的依赖，统一使用
  `verify-evidence`（external bundle 与 signed `crl-observation-manifest`）；
- 保留所有历史记录、旧 Operation、旧固定策略事实的只读可追溯性，不删除数据，不重写历史；
- 明确旧 Verifier `/v1/verify` 与旧 Trust Policy 兼容面的停用边界；
- 不让 Assessment 输出 Policy/Trust 结论或把历史 fixed-policy 记录伪装成当前逐证据结论。

## 2. 当前遗留面清单（Phase 0 基线，见 §4 Phase 2 现状）

Phase 0 启动时（HEAD `0add943`，工作树另含本地文档改动）的基线清单如下；Phase 2 落地后
除历史只读面外，新请求/新写入均已停止（详见 §4）：

| 面 | 当前存在位置/形态 | 现状 |
| --- | --- | --- |
| `verify-artifact` Operation 类型 | `crl/api.py`、`crl/operations/queue.py`、`crl/worker.py`、`crl/operation_eligibility.py`、`crl/evidence_level.py` 等 | API `410 operation_type_retired`、queue 拒绝、Worker 不执行；历史读面保留 |
| fixed-policy 验证记录 | `verification_records` 中 `verification_kind='fixed-policy'`；原 Trust 历史读取面 | 历史数据只读保留；全部 fixed-policy 新写入已停止；Trust 页面与 `/api/v1/trust/artifacts` 已移除（GET/HEAD 404、POST 405） |
| legacy batch planner/coordinator | `crl/artifact_evidence_batch_planner.py`、`crl/artifact_evidence_batch_coordinator.py` | planner v2 无 legacy step/key；旧 planDigest 新建 409；历史终态 Batch 只读 |
| 服务端 `/v1/verify`、`/v1/sign` 与旧 Trust Policy 四件套 | `trust-services/` | 保留服务端兼容接口和健康检查。旧部署脚本及其令牌探针已移除 |
| legacy 历史投影/旧 golden | `crl/api.py` 旧只读路由、`docs/LEGACY-COMPATIBILITY.md` 列出的兼容面 | 只读历史与旧 HTTP/golden 基线仍保留，不删除 |
| Policy 页面/路由 | `/api/v1/policy/*` 相关旧投影 | Policy UI 与 `/api/v1/policy/decisions` 调用已移除；旧路由 404/405 |

## 3. 不可变约束（所有后续阶段适用）

- 不删除 Artifact、Evidence、Verification、Operation、Event、TagObservation、Origin、
  范围历史或旧固定策略记录；
- D5 新基线移除旧操作签名表，原库独立保留。历史 `verification_records` 可继续只读查询，但不作为
  当前逐证据可信依据；
- 不双写新信任：新路径只写逐证据记录；`attest-crl-observation` 不自动 fan-out 成员记录；
- Assessment 不新增 Policy/Trust 结论字段，不把 `fixed-policy` 历史记录转换为当前
  `verify-evidence` 结果；
- 公共 API/Schema/合同变更必须有版本边界和兼容说明；不得静默改变旧 HTTP/golden 基线；
- Secret、本地配置、数据库与对象存储不在本设计/文档阶段改动。

## 4. 建议退役阶段（待 Track 1 设计与独立审计冻结）

### Phase 0 — 正式启动与基线（当前）
- 记录用户决议、范围、现状清单与门控；
- 不改运行行为，保持兼容窗口与历史可读；
- 产出第一轮设计审计输入。

### Phase 1 — 退役设计（Track 1，已完成冻结）
实现合同冻结了 Q1–Q6：新请求 `410 operation_type_retired`、切流前置条件、v2 配置断代、
停止全部 fixed-policy 写者、planner v2/历史 Batch、Policy UI/旧路由与 Assessment/历史边界。
参考实现合同 `docs/review-handoffs/legacy-fixed-policy-verify-artifact-retirement-implementation-contract.md`
（本地 handoff，被 Git 忽略）。

### Phase 2 — 实现与兼容窗口（已实现）
已按冻结合同落地：

- **Gate/API**：`POST /api/v1/operations` 在认证、Content-Type、大小、JSON/基础
  `operationType` 校验后对 `verify-artifact`/`sign-evidence` 一律返回
  `410 operation_type_retired`（固定 message 指向 `verify-evidence`，零写、零外呼、不重放
  历史幂等键）；非退役类型关闭态仍 503，v2 管理分支豁免保留；内部队列独立拒绝零写入。
  v1 关闭态框架错误优先于 503 的顺序变化已在 `docs/COMPATIBILITY.md` 具名说明。
- **配置断代**：仅支持 v2 格式，移除两个退役类型；旧配置 fail-closed 稳定错误
  `operation_type_retired`；不再仅为退役类型要求 verifier/signer token/url；示例/测试/
  文档已重写。
- **写者停止**：Worker 不执行两个 handler；legacy discovery 不自动 `/v1/verify`、不自动
  verified、不写 fixed-policy；独立发现命令已退役。
  importer 新 Evidence 为 `discovered_unverified`、历史同身份再发现不改写
  受保护值、含旧验证声明在任何首次副作用前整包 `legacy_verification_retired` 零写；
  selection 新 Link 为未验证候选、历史 verified Link/Build/Origin 只读保留。
- **Planner/Batch**：schema v2 无 legacy step/key；旧 planDigest 新建返回
  `409 batch_plan_changed` 零写；历史终态 Batch 只读/同键读保持，无新执行；Refresh 保持
  三段受支持步骤成功条件。
- **UI 与 Assessment**：Policy 导航/页面/`/api/v1/policy/decisions` 调用移除，旧
  `/api/v1/policy/*` 保持 404/405；原 Trust 页面、Evidence 历史入口与
  `/api/v1/trust/artifacts` 已移除（历史数据保留，不再展示）；Assessment b1/b2/四动作、
  `verify-evidence`/attest/vendor 路径不变，历史 fixed-policy 不提升当前计数或
  `latestVerifiedObservedAt`，不输出 Policy/Trust/policyDigest。
- **切流前置**：仍要求先隔离旧写者并只读确认零 `queued/running` 退役 Operation 与零活跃/
  可继续/未物化 legacy Batch（含零 Step 父 Batch）；终态历史 Batch 允许。只读检查 SQL 与
  操作步骤见 `docs/TIER2-COMPLETION-LOCAL-RUNBOOK.md`。新版本不提供 drain/sweep/cancel/
  stale/活动 Batch 重算机制。

### OS0.2

原 Phase 3 的代码清理统一纳入[OS0.2](TASKS-0.1-stabilization-and-publication.md#os0-开源前代码精简与可读性治理)，不再独立调度。本节仅记录兼容约束。

旧 Verifier `/v1/verify` 须同时满足以下条件才可停用：Phase 2 已发布、产品调用归零、
用户批准兼容窗口结束、历史读面不依赖该接口。停用前核查外部消费者，记录核查结果。
计划合并不代表兼容窗口已结束。

Phase 2 的历史只读承诺描述当前版本行为。OS0 允许整个实验库重建，无需迁移旧 Operation、
旧验证结果或其他历史行。仅为读取这些旧数据保留的代码默认清理。新版仍须支持自身产生的
历史记录查询和审计。旧接口的外部依赖按上文单独核查。

## 5. 已冻结实现裁决点

以下问题已由 Phase 2 实现合同冻结并落地：

- `verify-artifact` / `sign-evidence` 新请求：认证与基础请求框架校验后返回
  `410 operation_type_retired`，固定 message 指向 `verify-evidence`，零写/零外呼/不重放；
- 在途 legacy Operation：采用切流前置隔离与只读检查；新版本不提供 drain/sweep/cancel/
  stale 或活动 Batch 重算机制；
- legacy batch 含旧步骤/digest：新 planner schema v2 不再产生旧 step；旧 plan digest 新建
  返回 `409 batch_plan_changed`；历史终态 Batch 只读/同键读保持；
- 旧 `/api/v1/policy/*` 保持稳定 404/405；Policy UI 移除；Trust 页面与 `/api/v1/trust/artifacts` 已移除（历史数据保留）；D4 已删除旧 Policy 决策链；
- 旧 Verifier `/v1/verify` 兼容窗口内保持冻结，产品调用归零，停用条件见 [OS0.2](#os02)；
- 仅支持 v2 配置，含退役类型 fail-closed（`operation_type_retired`），同 `/api/v1`
  前缀的 Operation 生命周期退役例外已写入 `docs/COMPATIBILITY.md`。

## 6. 关联文档

- `docs/LEGACY-COMPATIBILITY.md`：当前 legacy 边界、兼容窗口与代码模块清单；
- `docs/ARTIFACT-ASSESSMENT-API.md`：Assessment 的 Policy 边界与不承担放行责任；
- `docs/COMPATIBILITY.md`：API/Schema/配置兼容规则；
- `docs/TASKS-0.1-stabilization-and-publication.md`：任务清单与决议记录。
