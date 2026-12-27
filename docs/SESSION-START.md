# 新会话入口

状态：当前权威入口。本文件只维护**稳定的阅读路由、权威顺序与维护规则**；易变的实现状态不在
此处复制，统一读取下方“权威来源”。

## 1. 一句话定位

crl-core 是 CyberResilienceLaboratory（CRL）的**最小核心**实现：多源软件供应链安全证据管理
平台。它从空库初始化，使用全新的最小 schema 基线，以仓库级 `scope_repositories` 作为唯一
授权范围权威，提供证据发现、保存、验证、关联、缺口、受控补全和只读 API/UI。

产品边界、验证模型与不可变工程边界以 `AGENTS.md`、`PRODUCT-SCOPE.md`、`CORE-DOMAIN-MODEL.md`
为准；运行身份、配置主路径与当前实现细节以 `README.md` 与 Git HEAD 为准。

## 2. 权威来源（本文件不复制其内容）

| 关注点 | 权威来源 |
| --- | --- |
| 工程边界、编码规范、测试与交付 | `AGENTS.md`（含「协作 profile」绑定值） |
| 产品范围、补全与外部平台边界 | `PRODUCT-SCOPE.md` |
| 领域对象、身份规则、状态分离 | `CORE-DOMAIN-MODEL.md` |
| 运行身份、配置主路径、当前实现 | `README.md` 与 Git HEAD |
| 协作框架（角色、路由、测试层、交接） | `docs/MODEL-COLLABORATION.md` |
| 设计文档标准 | `docs/DESIGN-DOC-STANDARD.md` |
| 项目实证与历史叙述 | `docs/COLLABORATION-CASE-STUDIES.md` |
| 当前本地协作证据 | `docs/review-handoffs/`（被 `.gitignore` 忽略） |

## 3. 新会话最小阅读集

任何任务默认只需完整阅读：

1. 根目录 `AGENTS.md`；
2. 本文件；
3. 当前任务明确指定的合同或设计。

不要再默认通读全部历史设计或全部 handoff；按任务追加阅读见下。

## 4. 按任务追加阅读

| 任务 | 追加阅读 |
| --- | --- |
| 跨模块变更或并行开发 | [架构与代码归属](ARCHITECTURE.md#41-四个模块与代码归属)、§4.2 合同与协作 |
| 改产品范围或公共 API | `PRODUCT-SCOPE.md`、`CORE-DOMAIN-MODEL.md` |
| 改 Provider、网络、Adapter/Capability | `README.md` 的配置与运行身份、相关 Provider 设计 |
| 改 Migration/Worker/高风险闭环 | 当前详细合同、`AGENTS.md` 的测试规则 |
| 安排编码/审计模型或选择测试 | `MODEL-COLLABORATION.md`、`AGENTS.md` 的「协作 profile」、对应 `review-handoffs/*-task.json` |
| 仅查历史决策 | Git 历史；不要默认通读归档 handoff |

## 5. 不可变工程边界

- 标准原始证据是事实；SQLite/UI/存在性分类是可重建投影。
- 稳定身份使用 Repository URI、完整 Commit SHA、完整 OCI Digest 和内容 SHA-256；Tag、Branch、
  Commit 前缀和 Provider 私有 ID 永不作身份或授权键。
- 唯一范围权威是仓库级 `scope_repositories`；唯一写入者是 Worker，且只在纳入 Operation 的
  成功事务内写入。
- 观察、授权、发现合法证据、验证通过、Policy 接受、Operation 成功、下游放行互不推导；
  `unknown` ≠ `absent`。
- HTTP 请求线程只解析、校验、入队 Operation；同步、扫描、Shell、签名、验证、长任务只由 Worker
  执行，白名单参数数组、`shell=False`。有界例外：8090 的 `/scope` 选择台在请求线程内、仅对
  服务端固定且显式选中的 Registry/OCI 适配器执行只读 Provider inventory/resolve；范围写入仍
  只由 Worker 完成，不泛化为「普通 API 请求可联网/长任务」。
- 来源标识、凭据、Header 与重定向策略只来自服务端固定配置；Secret 不进入样例、日志、异常、
  数据库、API、Fixture、CLI JSON 或 Git diff。
- 未经明确任务授权，不修改或启动本地集成环境组件。

## 6. 文档权威顺序

发生冲突时按以下顺序处理：

1. 当前任务的明确用户要求；
2. `AGENTS.md` 与项目安全规则（含「协作 profile」给出的绑定参数）；
3. 当前已批准的产品/设计合同；
4. 通用协作框架（`MODEL-COLLABORATION.md`、`DESIGN-DOC-STANDARD.md`、`templates/`）；
5. `*-task.json`；
6. 当前实现/审计报告。

当框架留参数位（权威全量矩阵、典型变更举例、取证约定、当前阶段绑定）而 profile 给出绑定值时，
**profile 值对本项目权威**；profile 未覆盖处框架规则直接适用。此顺序不改变框架 §7 的非追溯边界。

## 7. 模型间协作

设计、实现、测试和审计结果通过 `docs/review-handoffs/` 的 Markdown/JSON 文件交接，规则与模板见
`docs/MODEL-COLLABORATION.md`；给设计模型提交任务时必须附带 `docs/DESIGN-DOC-STANDARD.md`。
角色提示词只给出角色、任务 ID、输入文件和输出文件，不复制详细合同或全量测试清单。正式产品/
架构决策仍必须回写受版本控制文档。

当用户指定当前会话为 orchestrator，且 designer、coder、auditor 在各自独立 Terminal 中由用户手工
调度时，orchestrator 只负责检查 handoff、判断路由，并向用户给出“发送给哪个角色、发送什么最小
提示词”，不通过内置 sub-agent/agent 工具直接调用或模拟这三个角色。
