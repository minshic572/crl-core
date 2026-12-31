# CRL Core 开发者指南

第一次改代码，建议从一个能跑通的测试开始。本文按开发任务导航，完整文件归属见[架构概览 §4](ARCHITECTURE.md#4-主要目录与组件)，实际接入镜像库见[Registry 接入指南](REGISTRY-ONBOARDING.md)。

独立开发本地分析模块可从 [Bandit 任务书](contracts/bandit/README.md) 开始。只需 Python 标准库即可运行合成样例，无需启动 CRL。

## 先跑通一次证据同步

在仓库根目录使用 Python 3.11 或 3.13。下面的测试使用临时数据库和本机模拟仓库，需要允许本机回环端口，无需真实 Harbor、凭据或常驻 Worker。

```bash
python3.11 -m unittest -v tests.test_artifact_sync_evidence.SyncEvidenceClosedLoopTests.test_api_enqueue_then_worker_imports_without_tier0_rerun
```

看到 `OK` 后，打开[这条测试](../tests/test_artifact_sync_evidence.py)，对照下文的写路径。想看页面可按 [README 快速开始](../README.md#快速开始)启动空库。前端是普通 HTML、CSS 和 JavaScript，无需打包。前端测试需要 Node.js，完整环境见[贡献说明](../CONTRIBUTING.md#development-setup)。

## 先判断改动属于哪一层

浏览器访问 API，API 和 Worker 是两个独立的 Python 进程。两者都使用 Core 代码，通过 SQLite 中的 Operation 和持久化事实协作。Core 无需单独启动。

```text
浏览器 ── HTTP ──▶ API ── 只读查询 ──▶ SQLite / 原始证据对象
                   │                         ▲
                  入队                       保存结果
                   ▼                         │
              Operation 队列 ── 认领 ──▶ Worker ──▶ Registry / 代码库 / 工具
```

| 改动 | 从这里开始 | 边界 |
| --- | --- | --- |
| 页面、交互、请求状态 | [static/app.js](../crl/static/app.js) 装配各页面，具体逻辑在 `app-*.js` | 通过 HTTP 使用后端结论。按钮可用性不能代替服务端校验 |
| 路由、输入、查询、入队 | [api.py](../crl/api.py) 注册路由，`api_*.py` 按业务拆分 | 请求线程不执行扫描、签名或同步。仅 `/scope` 可对选定适配器做受限只读查询 |
| 任务执行、定时刷新、业务写入 | [worker.py](../crl/worker.py) 调度，`worker_*.py` 处理运行环境、结果及终态 | 执行前重新校验，提交时检查租约。范围纳入只在成功事务内写入 |
| 身份、评估、存储、适配器 | [assessment](../crl/assessment/)、[adapters](../crl/adapters/)、[operations/queue.py](../crl/operations/queue.py)、[database.py](../crl/database.py) | Core 不反向导入 API 或 Worker。API 和 Worker 也不相互导入 |

目录不完全等同于模块。比如 `assessment/http.py` 属于 API，`operations/queue.py` 属于 Core，`operations/tool_handlers.py` 属于 Worker。新增文件后运行静态依赖检查：

```bash
python3.11 -m unittest -v tests.test_import_closure.ModuleBoundaryTests
```

## 跟踪两条常用路径

### 写路径：点击 Sync evidence 后发生什么

1. [app-completion.js](../crl/static/app-completion.js) 的 `submitSyncEvidence` 发出 `POST /api/v1/artifacts/{artifactId}/sync-evidence`。
2. [api_operations.py](../crl/api_operations.py) 的 `_artifact_sync_evidence` 检查令牌和目标，从 `scope_repositories` 取得适配器和 Application，按幂等键入队。**入口是单个镜像，重新发现的范围是该镜像所属仓库**。查队列时搜索 `sync-repository-selection`，它复用了该类型的 follow 请求。
3. [queue.py](../crl/operations/queue.py) 的 `claim_next` 负责认领。在 [worker.py](../crl/worker.py) 依次查找 `_execute`、`_dispatch_claimed_operation` 和 `_handle_sync_repository_selection`，跟踪采集、导入和终态。
4. 用 Operation ID 对照 [api_read_handlers.py](../crl/api_read_handlers.py) 的 `_operation_detail` 和 `_operation_events`。任务成功只说明同步完成。要调查证据是否通过验证，继续看读路径。

排查时先定位在哪一步停止。没有 Operation 就查请求和范围；长期排队就查 Worker、开关和数据目录；成功却没新增证据就查仓库原件、发现结果与幂等去重。不要把真实凭据或原始响应贴进 Issue。

### 读路径：Artifact 的评估结果从哪里来

以 `GET /api/v1/artifacts/{artifactId}/assessment` 为例，在 [assessment/http.py](../crl/assessment/http.py) 的 `_load_detail` 中顺序查看：

| 现象 | 定位入口 |
| --- | --- |
| 原件存在，评估却缺少输入 | [facts.load_facts](../crl/assessment/facts.py) 读取记录、原件及绑定关系 |
| 最新记录与页面状态不符 | [state.evaluate](../crl/assessment/state.py) 判定单项状态，[aggregate.aggregate](../crl/assessment/aggregate.py) 汇总 |
| 状态正确，动作建议不符 | [b1.serialize](../crl/assessment/b1.py) 生成供动作判断使用的详情，[actions.project_actions](../crl/assessment/actions.py) 生成建议 |
| 详情正确，列表摘要不符 | 对照 [batch.py](../crl/assessment/batch.py)、[pagination.py](../crl/assessment/pagination.py) 和 [app-artifacts.js](../crl/static/app-artifacts.js) |

先比较 HTTP 响应和页面显示。若响应已错，在 Core 增加对应场景的回归测试。若只有页面错误，检查渲染、请求身份和刷新时机。保留 `unknown` 与 `absent` 的区别，不能因最新验证失败就回退显示旧的成功记录。

## 如何扩展

### 给仓库列表加一个只读字段

1. 从 [api_catalog.py](../crl/api_catalog.py) 的 `CatalogEndpoints._repositories` 查看查询和响应。已有字段只需展示时，直接改 [app-catalog.js](../crl/static/app-catalog.js)。
2. 确需增加响应字段时，先约定字段类型、缺失值和旧客户端行为。保持查询只读，覆盖空值、过滤与分页。若涉及评估结果，复用 [ArtifactAssessment API](ARTIFACT-ASSESSMENT-API.md)。
3. 在 [仓库模块测试](../tests/test_application_repository_modules.py) 中检查返回值。新增页面脚本时同步更新 `index.html` 加载顺序、`api.py` 静态资源清单与路由，以及 `test_api.py` 和 `test_semantic_residue.py`。重启 API 以加载更新后的静态资源。

### 接入一种新的 Provider

先判断现有适配器是否够用。新增一个符合现有 OCI 接口的地址通常只改 [v2 配置](REGISTRY-ONBOARDING.md)。需要支持新协议时，可沿现有 GitHub 实现阅读：

1. 在 [contracts.py](../crl/adapters/contracts.py) 和 [能力矩阵](../crl/adapters/v2_capability_matrix.py) 核对接口与能力，只声明实际支持的操作。仓库枚举与证据采集是两种能力。
2. 在 [config_v2.py](../crl/config_v2.py) 校验配置，在 [config_v2_assembly.py](../crl/config_v2_assembly.py) 和对应工厂装配。参考 [build_github_binding](../crl/adapters/github_v2_factory.py)。地址和凭据来源由服务端固定。
3. 将私有响应解析留在适配器或 [collectors](../crl/collectors/)，向 Core 传递规范身份。参考 [github_source_sync.py](../crl/github_source_sync.py) 查找 Worker 的消费位置。不要用 Provider 私有 ID、Tag 或短 SHA 作授权键。
4. 用脱敏样本和模拟服务覆盖成功、无权限、分页中断和异常响应。确认失败不会被当作空清单，也不会扩大管理范围。新增模块需检查导入闭包及语义扫描。

### 增加一种需要 Worker 执行的补全操作

先画清楚该操作的目标、输入、幂等键、允许条件和终态。可搜索 `verify-evidence` 对照现有实现。

- **配置与入队**：核对 `config_v2.py` 的 `V2_OPERATION_TYPES`、`api_config.py`、`api_operations.py` 和 `operations/queue.py`。验证目标、令牌和重复请求，拒绝时不产生业务写入。
- **执行**：在 Worker 分派并复核范围、仓库状态及依赖。外部调用放在执行端，检查超时、租约丢失和重试。终态记录与业务结果保持一致。
- **消费**：核对 `assessment/actions.py`、`operation_eligibility.py` 和页面。支持批量时再检查 `artifact_evidence_batch_planner.py` 与 `artifact_evidence_batch_coordinator.py`。预览不能替代执行时检查。

## 选择回归测试

从仓库根目录运行 `python3.11 -m unittest -v 模块名`，也可用 Python 3.13。按改动选择下列模块。

| 改动 | 测试模块 |
| --- | --- |
| 入队、越界拒绝、重复请求和 Worker 导入 | `tests.test_artifact_sync_evidence` |
| 评估详情、摘要和页面刷新 | `tests.test_assessment_http`、`tests.test_assessment_batch`、`tests.test_assessment_ui_reuse` |
| 适配器合同和能力声明 | `tests.test_adapter_contracts`、`tests.test_v2_capability_matrix` |
| 新文件、导入和退役路径 | `tests.test_import_closure`、`tests.test_semantic_residue` |

跨模块协作时，先在 Issue 或 PR 写出一个成功示例、一个拒绝示例和各自预期的状态变化。由一人合并共享路由或合同，其余贡献者分别验证消费端。提交前按[贡献说明](../CONTRIBUTING.md)记录测试结果并完成 DCO 署名。
