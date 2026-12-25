# ArtifactAssessment W4/B2 终版公共合同集成

## 范围与交付

终版版本标识为 `b2-artifact-assessment-v1`，基于 `b1-artifact-assessment-v1` 声明兼容扩展，引用 `w3-c-actions-v1` 与 `w3-d-batch-v1`。本任务只新增独立命名的终版合同工件与离线测试，不修改 B1、C、D 既有文件或旧 golden。

交付工件为 `b2-final-detail.schema.json`、`b2-final-batch.schema.json`、`b2-final-contract.json`、`b2-final-examples.json` 及本说明。测试入口为 `tests/contracts/test_artifact_assessment_b2_contract.py`，四个 JSON 由纯函数 `build_assets()` 重建，调度器按稳定缩进与排序写出。

## 非目标

不实现产品代码、端点、持久化、Worker、Operation 或 UI；不运行真实 HTTP、数据库或性能测试；不依赖 I/E 或产品实现输出；不以 projection golden 替代旧 HTTP 基线；不新增递归扩展、第二套真值、共享游标密钥或配置；不把 `cause=up_to_date` 解释为可信或放行；不在 B2 内静默裁决 C/D 语义缺口。

## 兼容矩阵

| 面 | B1 | B2 终版 |
| --- | --- | --- |
| 版本 | `b1-artifact-assessment-v1` 保持有效 | `b2-artifact-assessment-v1` 独立版本 |
| actions | 仅空对象 | `items` 恰四项 C 动作且闭集 |
| 详情证据 | 原 B1 响应形状 | 增加 D 证据分页边界，单页至多 100 |
| 批量摘要 | 无 | D 批量响应与严格叶子摘要 |
| 错误信封 | B1 原值 | 继承 B1，并接入 D 固定错误表 |
| 身份 | `art-` 加 64 位小写十六进制 | 不变 |
| 证据/尝试标识 | `evidenceId`/`attemptId` 独立 `$defs`，保留旧 3–64 短 ID，新增精确 `ev-`/`op-` 加 64 位小写十六进制 | 引用 B1，不重定义 |

B1 空 actions 实例不会被静默重解释为 B2；B2 四项 actions 实例也不通过 B1 Schema。B2 通过引用本地 B1 原语复用相关定义（包括 `evidenceId` 与 `attemptId` 的独立 `$defs` 及前瞻模式），并以声明扩展接入 C actions 与 D 批量及分页规则。

## 真理源与固定哈希

只使用可跟踪的合同文件：`detail.schema.json`、`contract.json`、`example.json`、`error.json`、`actions.json`、`batch.json`。上述六个文件的固定 SHA-256 固定在 `b2-final-contract.json` 的 `sourceHashes` 字段中，并在测试执行前后校验。文档不依赖 review-handoffs、产品输出或动态投影。

## 核心边界与不变量

- 只增不改：B2 只写入独立终版工件与离线测试资产；B1 的 I1 标识更新由上游合同处理，B2 通过引用继承，相关固定哈希由调度器机械联动。
- C 动作集成：详情 `actions.items` 固定顺序为 generate-artifact-sbom、scan-artifact-vulnerabilities、attest-crl-observation、verify-upstream；每项恰含六个声明键，`inFlight` 仅含 `id`、`status`，动作作用域内 `id` 长 3 至 67；禁止旧动作 verify-artifact 进入新动作或新活动投影；活动优先、门控顺序、fillable 独立性、cause 优先级与 legacy 隔离按 C。
- D 批量摘要：`GET|HEAD /api/v1/artifact-assessment-summaries` 仅接受 1 至 20 次 `artifactId` 原始参数，先做结构、次数与参数名校验，再做 ID 值校验；去重后按 ID 升序；可用项与不可用项为封闭联合；全部可用项共享单一 `evaluatedAt`；整批快照不可建立时返回 503 且无 `items`；`scope` 三态只报告不过滤。
- D 详情分页：`GET|HEAD /api/v1/artifacts/{artifactId}/assessment` 的 `evidenceLimit` 为规范十进制，默认 50、允许 1 至 100；`evidenceCursor` 单值且为 220 字符不透明令牌，形态为独立前缀加 215 个 base64url 字符；排序先 predicate（sbom 先于 vuln）再 evidenceId 升序；证据逻辑上限 4096、成员一次完整返回且上限 64、`evidence.truncated=false`；后续游标仅经响应头返回，末页不发该头且游标不入响应体。
- 游标校验顺序：请求语法、游标形态、keyId 与完整性、集合、制品、到期、页长与快照上下文、位置；测试密钥仅属离线夹具，非生产用途。
- 快照指纹：覆盖完整逻辑事实并包含终版 actions，排除 `evaluatedAt`、`evidence.items`、`evidence.truncated` 与分页参数；仅求值时间变化或仅被首门遮蔽且未改变 actions 的资格门控变化不改变指纹，actions 实际变化返回 409 `context_mismatch`。
- 闭集与失败关闭：响应对象均拒绝额外键，错误不返回 items、摘要、游标或页数据；HEAD 与 GET 使用相同状态与错误；摘要是终版详情的严格叶子子集。
- 脱敏：公开工件、示例、错误与测试报告不包含合成 canary、凭据、授权头值、用户信息、堆栈、内部路径或原始游标。

## 端点、参数、上限与错误

详情与批量均支持 `GET` 与 `HEAD`。详情查询参数仅 `evidenceLimit`、`evidenceCursor`；批量仅 `artifactId`。状态与固定消息由 `b2-final-contract.json` 及 D 错误表声明；结构或次数错误为 400 `invalid_assessment_request`，参数范围错误为 400 `out_of_range`，游标相关错误按 D 顺序映射，制品不存在或不可读统一为 404 `artifact_not_found`，整批不可用为 503 `assessment_unavailable`，逻辑投影越界为 500 `invalid_assessment_projection`。`invalid_assessment_projection` 在批量响应中仅作为单项不可用错误，不得部分返回越界事实。

## 验证与阶段门

离线验证覆盖四 JSON 原字节重建、固定来源哈希、真实 Draft 2020-12 本地引用校验、B1 与 B2 双向隔离、C 动作与作用域及 legacy 矩阵、D 批量与分页边界、游标绑定及错误顺序、C×D 组合、4096/4097 与 64/65 上限、跨仓隔离、别名前提、静态脱敏和来源分离，共十六项具名反例。

- 离线验证使用说明：按 B1 `detail.schema.json` 的 `$id`（`https://contracts.example.invalid/artifact-assessment/detail.schema.json`）在本地 registry 注册该文件，禁远程解析；双版本测试命令：`python3.11 -m unittest tests.contracts.test_artifact_assessment_b2_contract`、`python3.13 -m unittest tests.contracts.test_artifact_assessment_b2_contract`。
- EG-B2-0 前置冻结：确认 W2/B1 与 W3/C、D 双 PASS，输入哈希与任务声明一致。
- EG-B2-1 独立设计审计：单独给出设计范围、语义、兼容与阶段门 PASS；不与机器验证互相替代。
- EG-B2-2 独立机器合同验证：离线测试全绿、正反例和十六项反例命中、两次重建一致、来源哈希不变。
- EG-B2-3 交接关闭：前两门均 PASS 才可交接。

## 延迟运行期项与失败路由

真实 HTTP 响应、旧 HTTP 独立基线、运行期零业务写入、无 Operation/事件创建、无外呼、无新持久化、进程内游标密钥生命周期、批量单次聚合无 N+1 及性能预算均标记为 `NOT_VERIFIED`，由后续实现或集成门单独验证；本任务不宣称上述运行期性质已通过。

集成或验证工件缺陷回 B2；C 动作或 legacy 隔离缺陷回 C；D 批量、分页、游标或上限缺陷回 D；A 核心语义缺陷回 A。无新增待裁语义，不以 I/E 或旧接口反向补写终版规则。
