# OS0.1 开源前代码清理清单

基线 [0136d14](https://github.com/minshic572/crl-core/commit/0136d14)，已补充本地未提交的 L3 改动复核。本清单记录盘点时的依赖与估算，实施进度见[总计划](TASKS-0.1-stabilization-and-publication.md#os0-开源前代码精简与可读性治理)。以下按一个开发者含定向测试估算，不含外部协调、部署或 OS0.5 全量验收。

D1、D2 只涉及内部实现及测试，不改 UI、数据库或外部服务。清库许可只解决数据迁移成本，不能证明旧代码没有现行消费者。

## 删除清单

| 编号 | 位置与依据 | 影响及验收 | 人日 |
| --- | --- | --- | --- |
| D1 | `crl/operations/evidence_set.py` 全文件 490 行。仓内未发现其他模块导入、调用 `select_evidence_set` 或 `build_signer_request` | 删除旧集合选择器。保留逐证据集合计算及 Manifest 签名。检查导入闭包、签名和逐证据回归 | 0.25–0.5 |
| D2 | `crl/worker.py` 的 `_handle_verify_artifact`、`_handle_sign_evidence`、`_build_sign_evidence_terminal` 和 `_verifier_rejected_message` 及 `worker_results.py` 中仅被其调用的消息构造函数。无生产调用，前两项仅有测试直接访问。清理 `worker_terminal.py:178`、`operations/__init__.py` 过期说明 | 将 `test_legacy_retirement.py:714` 附近的私有方法断言改为入口拒绝和不可调度断言。保留 410、零写入、零外呼、旧配置拒绝和 importer 防线 | 0.25–0.5 |
| D3 | `crl/verifier_client.py` 的 `verify`、`crl/operations/signer_client.py` 的 `sign` 及专属辅助。仓内和本地部署脚本未发现直接消费者，不能排除第三方直接导入 | 客户端只允许精确 POST。迁移身份、重定向和非 200 反例，材料读取测试从传输层检查零外呼。服务端和探针见 H1 | 0.5–1 |
| D4（已完成） | `crl/api_presentation.py:861` 的 `_fail_closed_decision`、`crl/policy.py` 旧事实加载和决策链。未见产品调用，固定策略隔离测试仍直接使用。未找到现行 Policy 编辑器 | OS0.3 已随 v1 配置一起移除摘要计算与规则校验。保留 `api.py` 方法限制，按 `test_legacy_retirement.py:1966` 核对 GET/HEAD 404、POST 405。迁移隔离反例后删独占测试 | 0.5–1 |
| D5（已完成） | 新空库基线移除 `operation_signature_records` 及索引、详情查询、GC 引用和专用 Fixture | 旧库拒绝混用。已验证操作详情 `signature: null`、历史签名对象保护、孤儿清理和迁移校验 | 1–2 |
| D6（已完成） | 删除旧批量尝试、成员回退和 Assessment 批量标记解析，保留签名请求校验 | 单条验证与精确签名独立计数。已核对单条、批量、分页、UI 空态与历史合同，未改数据库 | 0.5–1 |

## 保留清单

| 位置 | 现行依赖与验证要求 |
| --- | --- |
| `crl/precise_source_links.py`、`evidence_importer.py`、`origin_paths.py` | SLSA 经 Worker 关联 Build、Revision、Artifact。空库纳管后验证、重复同步、再次验证和拒绝降级。保留 `test_precise_source_links.py`、`test_build_data_integrity.py` |
| `verification_records` 的 vendor 分支和 `vendor_signature_verifications` | `migrations/001*:234,565` 与 `evidence_importer.py:1913` 仍有外键和写入。不得因样本库为空整表删除 |
| `signed_manifest_objects`、`evidence_verification_records`、`artifact_evidence_batch_*`、`Worker._persist_signing_request` | 现行签名、验证、任务恢复与批量补全依赖。保留新库运行期历史及追溯 |
| `legacy_022_single_source.py`、`config_facade.py`、OCI fallback | Worker 按需加载单源 OCI 导入和证据发现模块。OS0.4 按职责重命名内部类，保留模块路径、持久化标识与错误码。API 和批量任务仍检查配置字段。 |
| `validation.py`、`operations/queue.py:1294`、`worker_terminal.py` | 退役类型入口拒绝和禁止旧写入仍是安全约束。保留 `/api/v1` 与 8090 选择台。8081 兼容桩已在 OS0.3 移除。 |

## 暂缓清单

| 编号 | 阻碍和解除条件 | 估算 |
| --- | --- | --- |
| H1 | 旧容器部署脚本及其令牌探针已移除。保留服务端 `/v1/sign` 与 `/v1/verify`。核对外部消费者并满足[停用条件](LEGACY-RETIREMENT.md#os02)后再改 `trust-services/` | 待核实 |
| H2 | **L3 的 fixed-policy 依赖已解除，旧查询仍有其他消费者。** `api_artifacts.py` 的验证状态筛选、`api_evidence.py` 和 `api_provenance.py` 的历史展示仍查旧表。`operation_eligibility.py` 还计算旧 gap 和退役动作，`api_artifacts.py` 再覆盖 gap。先确定筛选、空态及动作返回约定，再删旧查询和专属约束。历史 Link 外键与 vendor 外键分开核查。L3 不再是这项清理的前置条件 | 1–2 人日，另计合同决策 |
| H3（OS0.3 已完成） | API 与 Worker 统一使用 v2，独立同步和发现命令已退役。已移除 v1 加载器与 8081 启动桩 | 保留 8090 选择台与 HTTP /api/v1。O2 仍由 application_identity 与 scope_config_session 消费 |

前端复核范围包括 `crl/static/app-completion.js:635–697` 的历史入口、`app-reports.js:156,232,361` 的签名及验证展示、`app-origins.js:296` 的验证引用和 `app-catalog.js:180` 的旧名称标记。保留仍可产生的字段、空态和现有 UI。仅旧库能触发的内容随对应后端项清理。

## L3 复核补记

- 保留 `crl/evidence_level.py:compute_evidence_level` 和 `crl/assessment/__init__.py:evidence_level_l3_satisfied`。列表与详情均传入验证配置和对象存储。L3 要求有效且已验证的 platform-built 路径、完整 CRL 观测、当前已验证的 Manifest，以及非空且全部已验证的当前成员。L3 仅用于展示，不决定放行。
- 本地 8090 共 43 件制品，L0/L1/L2/L3 分别为 33/6/3/1。唯一 L3 为 `target-v3-cicd`（摘要前缀 `f8424604457f`），列表与详情一致。观测完整，Manifest 为 current/verified，成员 2/2 通过，fixed-policy 记录为 0。Python 3.11、3.13 各通过 93 项定向测试，含旧策略不能提级、过期清单、缺失对象、部分成员验证及 HTTP 一致性。保留这些反例。
- **来源有效性已修复并只读复测**。SLSA 路径必须绑定当前配置下的已验证操作及可读、摘要与主体匹配的原件。用同一制品依次模拟正常、缺失、损坏、恢复，等级为 L3 → L1 → L1 → L3，数据库零写入。独立有效的 trusted-build-result 仍可支持 L3，仅有有效外部路径时回落 L2。修复后 Python 3.11 和 3.13 各通过 139 项定向回归。

## 核对依据

- 在上述提交上检索仓内 Python 调用、路由、配置、部署脚本、前端和测试引用。仓外消费者未核实。未将名称含 legacy、测试专用引用或样本零行单独作为删除依据。
- 初次盘点时本地只读样本有 15 条逐证据验证、10 个签名对象、1 个批次；两张旧表均为 0 行。两条 Source Link 中 SLSA 通过验证操作关联，另一条未验证。L3 新判据的实测结果见上节。
- 实施时按项先保留反例，再做删除。OS0.5 在独立空库验证原始证据重新发现、逐证据验证、Build 关联、重复执行、Tag 漂移及重启，以及双版本回归和 UI 对照。
