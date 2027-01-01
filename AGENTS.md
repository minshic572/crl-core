# crl-core 项目级说明

crl-core 是 CyberResilienceLaboratory（CRL）的**最小核心**实现：多源软件供应链安全证据
管理平台的证据发现、保存、验证、关联、缺口、受控补全与只读 API/UI。它从空库初始化，
使用全新的最小 schema 基线，并以 `scope_repositories` 作为唯一授权范围权威。

产品合同以本仓库两份文件为准：

- `PRODUCT-SCOPE.md`：产品定位、核心能力、补全与外部平台边界、核心/扩展/环境、Policy 边界、
  管理范围与资产发现责任、多源含义、成功标准。
- `CORE-DOMAIN-MODEL.md`：模型原则、核心对象、身份规则、状态分离、核心与 Adapter 数据边界、
  扩展规则。

## 变更原则

1. **保持 UI 交互稳定。** 优先复用现有页面、导航和操作流程。需要较大调整时，先说明方案和用户影响，取得用户明确批准后再实施。
2. **保持现有功能稳定。** 尽量保留现有功能及其行为。需要调整、删除功能或改变 API 语义、验证规则、可信等级判定时，先说明影响并取得用户明确批准。通过回归测试核对一致性。
3. **同步优化代码结构。** 在本次改动范围内明确模块职责，复用已有能力，减少重复和耦合，避免核心文件持续膨胀、过度抽象与无关重构。验收时同时检查功能和结构。
4. **不为历史测试数据增加兼容负担。** 当前实例数据来自测试仓库，可从空库按新版重建。保留现有功能，不为旧测试数据额外维护迁移、双读双写或回退分支。版本切换时单独安排重建，程序运行中仍保留历史和审计记录，不自动清库。

## 不可变工程边界

- 标准原始 Evidence 是事实；SQLite/UI/存在性分类是可重建投影。
- 稳定身份使用 Repository URI、完整 Commit SHA、完整 OCI Digest 和内容 SHA-256。
  Tag、Branch、Commit 前缀和 Provider 私有 ID 永不作身份或授权键。
- **唯一范围权威**：仓库级 `scope_repositories`（规范 Repository URI 唯一键）。唯一写入者 =
  Worker，且只在 Scope 纳入 Operation 的成功事务内写入；HTTP 请求线程不写范围。
- **授权单一判据**：任何 Tier 1/Tier 2 操作的可执行性只由目标的规范 Repository URI 是否在
  `scope_repositories` 中决定。Harbor 项目纳管、Provider 私有分组、inventory、application
  映射、project prefix 以及冻结配置 target 都**不是**授权条件。
- **永不删除历史**：Artifact、Evidence、Observation、tag 观测记录、范围纳入历史都不删除；
  无 `deleted` 语义；无 revision/seal/activation/`snapshot_seq`/删除门/因果单调权威快照。
- **观察与授权分离**：是否在范围内、是否观察到、是否发现合法 Evidence、是否验证通过、
  是否被 Trust Policy 接受、Operation 是否成功、下游是否放行，互不推导；`unknown` ≠ `absent`。
- **确认与发现分离**：确认（范围内已知仓库 = 标准 OCI `tags/list` + tag→digest 闭环）属 Tier 0；
  发现（注册表内未知仓库 = Provider 原生枚举）只作可选只读来源，不参与授权与确认。
- **写路径**：HTTP 请求线程只解析、校验、入队 Operation；同步、扫描、Shell、签名、验证、长任务
  只由 Worker 执行，白名单参数数组、`shell=False`。**有界例外**：8090 的 `/scope` 选择台在
  HTTP 请求线程内、仅对服务端固定的、显式选中的 Registry/OCI 适配器执行只读 Provider
  inventory/resolve（Tier 0/确认型只读）；范围写入仍只由 Worker 完成，绝不泛化为「普通 API
  请求可联网/长任务」。
- **Provider 观察只读**：Base URL/Origin/Credential/Header/重定向只来自服务端固定配置，客户端
  不可覆盖。
- **Secret 边界**：Secret 不进入样例、日志、异常、SQLite、API、Fixture、CLI JSON 或 Git diff。

## 目标与入口

- 唯一配置格式为 v2（`config_version: 2`）。拒绝无版本、混合配置及其他版本，禁止回退到 v1。
  Tier 2 补全由顶层 `operations` 声明，默认全关。
- 运行入口为 `python -m crl.api` 和 `python -m crl.worker`。同步和证据发现由 Worker 执行，独立同步 CLI 和旧定时同步已退役。仅保留 Scope 内 OCI 周期刷新。源码从制品 Provenance 溯源，按需取源。首次构建及外部工作流触发由 CI/CD 负责。
- 8090 单一监听提供 `/api/v1/*` 和 `/scope`，移除独立 8081 启动桩。HTTP 版本独立于配置版本。
- crl-core **不携带** `crl.legacy_config_report`：该工具用于从归档 A 遗留配置/数据库迁移
  的报告，而 crl-core 明确拒绝 A lineage，故在 crl-core 无对象；B9 的"保留"由 A 归档满足。

## 目录

| 路径 | 作用 |
| --- | --- |
| `crl/` | CRL Core 与 Provider 实现 |
| `crl/adapters/` | Adapter/Capability 合同与装配 |
| `crl/collectors/` | Gitea/Harbor Parser/Client；OCI 命名解析 |
| `migrations/` | 顺序、带校验和的 SQLite 基线 Migration |
| `tests/` | 脱敏 Fixture、假 HTTP/OCI 服务和回归测试 |

## 编码规范

- Python 最低源码兼容 3.11，权威目标 3.13；使用类型提示、短函数和显式失败语义。
- SQLite 使用参数化 SQL；每个工作单元独立连接；事务、Lease 和外部投影有明确原子边界。
- 新输入必须验证类型、长度、数量、URI/Origin、Digest、Commit、Media Type 和控制字符。
- “最近记录”必须按同一行确定性排序，不能拼接分别计算的 `MAX(time)` 与 `MAX(id)`。
- 不添加任何注释，除非确有解释必要；与相邻代码风格一致。

## 测试

测试证据与先失败后修复规则见 `docs/TEST-EVIDENCE-STANDARD.md`；逐证据读模型字段归属与 golden 基线变更规则见 `docs/PER-EVIDENCE-READ-MODEL-PROVENANCE.md`。

```bash
python3.11 -m unittest discover -s tests -v
python3.13 -m unittest discover -s tests -v
python3.11 -m compileall -q crl tests
python3.13 -m compileall -q crl tests
node --check crl/static/app-core.js && node --check crl/static/app.js
git diff --check
```

## Git 与交付

- 一次变更只处理一个明确目标；提交前检查 `git status --short`、`git diff`、`git diff --cached`。
- 不提交生成文件、运行状态、Secret、本地配置、临时脚本或未脱敏输出。
- 未经用户明确要求，不提交、不 Push、不创建 PR。

## 协作 profile（crl-core 绑定值）

本仓库采用 `docs/MODEL-COLLABORATION.md` 的通用协作框架；本 profile 只承载该框架委托的**绑定值**，
不新增框架未授权的规则。会话入口与权威顺序见 `docs/SESSION-START.md`，设计标准见
`docs/DESIGN-DOC-STANDARD.md`，实证与历史见 `docs/COLLABORATION-CASE-STUDIES.md`。

1. **S4 权威全量矩阵**（框架 §4.1 / §4.2；T4 或明确扩大时执行）：

```bash
python3.11 -m unittest discover -s tests -v
python3.13 -m unittest discover -s tests -v
python3.11 -W error::ResourceWarning -m unittest discover -s tests -v
python3.13 -X tracemalloc=10 -W always::ResourceWarning -m unittest discover -s tests -v
python3.11 -m pytest -q -rs
python3.11 -m compileall -q crl tests
python3.13 -m compileall -q crl tests
node --check crl/static/app-core.js && node --check crl/static/app.js
git diff --check
```

2. **框架 §3「典型变更」在本仓库的形态**：T1 局部纯逻辑（`crl/collectors/` 解析器、校验器、
   不可变模型）；T2 组件行为（Importer、API handler、状态投影、前端 `app.js`）；T3 跨边界高
   风险（Migration、Worker/网络/凭据、密码学与签名验证、Adapter/Capability、跨源
   Evidence/Origin 身份闭环）。
3. **框架 §4.3 取证约定**：长测试首次执行启用 `pipefail` 并用 `tee` 把完整输出保存到
   `/private/tmp`；`unittest` 全量使用 `-v`，`pytest` 使用 `-rs`；从同一日志提取跳过项名称、
   原因与有界 traceback，并在 `*-test-evidence.json` 记录脱敏摘要、数量、耗时、退出状态与必要
   日志 SHA-256。
4. **当前阶段 → 风险等级绑定**：核心已收口、无进行中的阶段设计；新增/修订产品合同、安全边界、
   schema/Migration、公共 API、依赖或生产写/网络面按 T3（影响面较小时可 T1/T2），纯文档/导航
   按 T0，完整阶段收口或发布候选按 T4。T 标签不机械决定最终 S 集合。
5. **框架 §4.10 实现审计分工**：取证去重、停止扩跑与放行口径以框架 §4.3（证据引用、实现审计取证
   去重与停止规则）与 §4.10.1（尝试绕过覆盖门、PASS 须具名证伪尝试）为准，本 profile 不复述。本仓库
   只绑定值：审计方的独立取证使用 `python3.11` 与 `python3.13` 双版本定向命令（形态见本文件「测试」
   小节与 §1 矩阵的定向子集）；编码模型已执行并记录的定向/全量证据可直接引用，不原样复跑。
6. **指引**：产品合同见 `PRODUCT-SCOPE.md` 与 `CORE-DOMAIN-MODEL.md`；运行身份与配置主路径见
   `README.md`；历史与实证见 `docs/COLLABORATION-CASE-STUDIES.md`；当前本地协作证据在
   `docs/review-handoffs/`（被忽略）。
