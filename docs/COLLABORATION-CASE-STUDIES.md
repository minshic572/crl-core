# 协作实证与历史案例（crl-core）

状态：项目案例集。**不随通用框架分发，也不被框架当作必读或规则来源**；删除本文件后
`docs/MODEL-COLLABORATION.md` 仍完整、可分发。本文件承载从 CyberResilienceLaboratory（A）迁移
协作框架时外移的实证、历史与阶段叙述，供 crl-core 后续会话理解规则由来。

## 1. 设计碎片化实证（原框架 §4.7）

`current design` 定期合并规则直接来自 DSR-5 的实证：R1 `superseded_before_audit`、R2/R3 FAIL、
R4 PASS 之后，同一特性出现多份相互继承/取代的设计修订与多轮文档整改，修订链与哈希链持续
膨胀，而产品纵向价值不变。这属于**设计语义碎片化**，而不是普通实现整改；因此普通实现审计的
FAIL→PASS、实现整改或同合同 remediation 不触发设计合并。

## 2. 哈希级联实证（原框架 §4.8）

交接与哈希精简规则直接来自 DSR-4/DSR-5 的实证：单条 finding 的合同修订也要绑定 8–21 个上游
哈希，且每一轮修订都引发全链哈希级联。该实证支撑了 `primary_sources`（逐项校验、建议 ≤ 8）+
基线 commit、历史链作为 `read_only_context` 的约定。

## 3. P1 阶段到风险等级的映射（原框架 §7）

迁移前项目（A）在 P1 阶段曾按如下方式应用 T0–T4：

- P1-A：T1/T2，合同、装配骨架和依赖守卫；定向测试；
- P1-B：T3，Gitea Adapter/Importer 生产切换；定向双版本与 Source/Origin 邻接回归；
- P1-C：T3，Harbor/OCI 网络、事务和 Observation 隔离；定向双版本和相关闭环；
- P1-D：T3，Evidence TargetSource/Discovery Engine；定向双版本和 Evidence/Scope 闭环；
- P1-E：T4，由审计模型在最终稳定代码上独立运行一次完整权威矩阵。

该映射同时是“T 标签不机械决定最终验证集合”的历史注脚：T3 阶段日常运行定向双版本与受影响
闭环，只有 T4 才运行一次完整权威矩阵。crl-core 当前阶段的绑定值见 `AGENTS.md` 的「协作 profile」。

## 4. M1 手工验收教训

以下教训来自 v0.1-crl-core 的 M1 真实环境手工验收（见归档 handoff `v0.1-crl-core-m1-verification-findings-r1.md`、
`v0.1-crl-core-collaboration-cutover-r1.md`）：

1. **端到端触发缺失**：Tier 0 观察模块与单测齐全，但生产 `worker.py` 从不调用，单测直接调用
   函数因此全绿；只有手工端到端验收（只读查库 + 代码检索）发现“存在性恒为 unknown”。
   教训：模块、门与测试齐全不等于端到端路径被触发，自动化审计必须验证触发点。
2. **静态枚举 vs 运行时承载**：v2 worker facade 缺接口导致批量协调器崩溃后，连续四轮静态 AST
   枚举对抗都能被别名、`attrgetter`/`functools.partial`/`object.__getattribute__`/`config.get`
   等间接写法绕过。最终裁定停止在静态枚举上对抗，改为**运行时 load-bearing 门**（使用 facade
   前动态断言其提供全部被引用属性，缺失即 fail-closed），静态门降级为 advisory，并显式登记残余。
   这直接形成通用框架 §4.10.3 的“派生优于枚举、运行时承载、残余显式、停止条件”。
3. **诊断 secret 卫生**：协调器兜底 `except Exception` 曾无痕吞掉异常，且脱敏器在 `Digest`
   参数、多参数与 `=` 两侧空白等形态下从四个出口泄漏 nonce/response。教训：诊断工具必须
   **先脱敏后截断**、覆盖全部出口、按形态通用脱敏且自身永不抛错（通用框架 §4.10.3）。

## 5. §4.14 交叉复核判定记录

- **2026-09-17 · v2 补全整改定向复审**：触发通用框架 §4.10.2 的“门控/secret”与“PASS 依赖集合
  穷尽”条件，由**发现 F-H1/F-H2 的模型**执行定向复审（PASS），并在报告中逐项覆盖按项覆盖的
  具名集合。
- **orchestrator 裁定**：不再另安排第三方全量复核——首个模型在该工件上已显示覆盖更弱（漏掉
  第三个 selector），第三方复核在此为低价值；以复审携带的**逐项覆盖表**作为完备性控制，并
  记录“为何未触发完整复核”。

## 6. 本次 hub 迁移与生效记录

- 协作中枢在 M1 正式收口后由 A（CyberResilienceLaboratory）切换到 crl-core：
  `AGENTS.md`、`docs/SESSION-START.md`、`docs/review-handoffs/` 的**相对路径与文件名不变**，
  通过“角色会话在 crl-core 工作目录启动”使提示词解析到本仓库。
- 通用框架由 A 的 `docs/MODEL-COLLABORATION.md` 拆为三层：通用框架
  （`docs/MODEL-COLLABORATION.md`）、项目 profile（`AGENTS.md`「协作 profile」）、案例集（本文件）。
- handoff 迁移按内容快照冻结集合身份（确定性枚举 + 逐文件 sha256 + manifest 摘要），复制而非
  移动；A（`../CyberResilienceLaboratory`）转为**只读归档**：本迁移不写 A，保留其完整历史、handoff
  与本地集成环境，不再作为协作入口。
- **生效点 = A 内容快照摘要 + crl-core 目标 commit `abc672b71a1e6cbb18b3cad27cc51ecf16c33900`**。
  快照摘要、计数、排除/增补与逐文件哈希保存在 `docs/review-handoffs/` 的迁移证据中。A commit
  仅作辅助上下文：A 的 `docs/review-handoffs/` 被 Git 忽略，不能标识来源集合。

## 7. 设计教训：不一致的安全围栏（2026-09-20）

背景：D1 手工验收时发现，上游传输层「内容(manifest)请求隐式遵循环境代理、令牌(realm)请求被显式写死
禁代理」的不一致导致失败与误判（完整记录见 `docs/review-handoffs/v0.1-crl-core-upstream-proxy-alignment-decision-r1.md`）。

1. **不连贯的安全围栏无效。** 只在一半路径生效的"保护"不构成保证——内容路径始终允许环境代理，因此
   "不使用宿主/环境代理凭据"的意图**从未成立**，只带来虚假安全感。
2. **"这里放、那里不放"增加复杂度与迷茫。** 一条策略要么**全局统一**、要么**显式参数化**；若确有理由
   只在某处生效，必须**显式声明理由并一致体现**。选择性执行只有对应**真实不同的信任等级/边界**时才正当；
   本案例的两条路径并无此区别，故只是复杂度。
3. **边界归属**：网络是否走代理属**部署/环境边界**，系统应对代理**中立**（遵循标准环境代理变量）；若某
   部署要禁止，应**显式、统一地**禁止，而非默认写死、更非局部写死。

关联：通用框架 §4.11（finding 分类：产品代码优先）与本案例同源——都在避免"形式化、不一致的工程约束"。

- **实现期基线 commit（历史保留）**：`44110a67befbb9225c504d1bab5a34f1fe271268`。这是实现会话启动时
  的 crl-core HEAD，被当时冻结的 `v0.1-crl-core-hub-migration-implementation.md` 与
  `v0.1-crl-core-hub-migration-audit-r1.md` 按当时事实记为生效点。orchestrator 路由裁定 R1 核明：承载
  本次迁移的实际提交是 `abc672b71a1e6cbb18b3cad27cc51ecf16c33900`（等于 B HEAD，
  `docs(collaboration): switch hub to crl-core with project-independent framework`，
  `.gitignore` + `AGENTS.md` + `docs/*` + `templates`，946 insertions / 0 deletions），故生效点更正为
  `abc672b`。原 `44110a6` 作为**实现期基线**保留于新增字段，不删除历史；已冻结的实现/审计报告不原地改写。

## 8. 设计教训：归一化接缝必须投喂畸形输入（2026-09-23）

背景：通用 OCI catalog 枚举（`v0.1-crl-core-oci-catalog-enumeration`）引入了**唯一有界只读注册表读取
接缝**，其职责之一是把不可信的 provider 响应头（`Link`）归一化为安全的分页目标。实现审计与交叉复核
均通过产品/安全验证（双版本测试、7 个停用对照、真实 Zot/Harbor 双源复跑），但**交叉复核**（换模型）
发现一个实现审计遗漏的产品 bug：畸形 `Link`（`:notaport`/`:99999`/未闭合 IPv6 `http://[::1/…`）在
接缝的 `next_target` 触发未捕获 `ValueError`，使 `/scope` 返回 500 而非冻结的 `inventory_partial`，
并整体丢弃首屏已读候选。

1. **教训：当存在一条用于归一化不可信输入的接缝/围栏时，审计必须向它投喂畸形/敌意输入，而不只是
   它自己的良构替身。** 第一次实现审计的 reader 级反例多使用**自实现的进程内 seam**（InProcessSeam），
   于是**真实接缝的非快乐路径**基本不在证伪集合内；漏洞恰落在这条缝隙上。
2. **教训：交叉复核的元审计问题（“第一次审计的证伪集合漏了什么”）是发现此类盲区的有效手段。**
   本 bug 不是靠“再跑一遍同样测试”发现，而是靠另一模型主动追问“第一次没试过什么”。这印证通用框架
   §4.10.2-B 对高后果变更安排对抗式交叉复核的价值。
3. **教训：验证面要覆盖“输入来自不可信方的解析边界”，而非仅业务逻辑分支。** 归一化接缝、解析器、
   协议头处理属于同类——它们的存在意义就是抵御畸形输入，因此其测试主体应是**畸形输入集合**，
   而非良构路径的枚举。
4. **边界（本案例未越界）**：该 bug 属健壮性/合同一致性问题，非安全缺陷——修复保持 fail-closed
   （session 不变、零 Operation/范围写、无凭据外泄）。有界修复（接缝内把解析包入 `try/except
   ValueError → None` + 一个具名反例与停用对照）即闭合，无需返回设计。

关联：通用框架 §4.10.3（运行时承载、残余显式）、§4.11（finding 分类：产品代码优先）、案例 §7
（不一致的安全围栏）与本案例同源——都在强调“围栏/接缝必须被真实地、完整地验证”。
