# ArtifactAssessment 只读下游消费接口

E4.4 直接更新 B2/B3 接口，路径不变。客户端须同步升级，单个 `manifest` 和 `gaps.manifest` 字段已移除。

- 详情的 `manifests` 与缺口的 `gaps.manifests` 以 `sbom`、`vuln`、`application` 分组。各组可独立返回签名任务 `inFlight`。逐证据缺口使用 `perEvidenceGap.manifests`。
- 制品签名投影使用 `crlObservationAttestations`。补全资格的 `gaps.crlObservationAttestations` 分列两组基础观测。
- 手动提交 `attest-crl-observation` 必须带顶层 `observationGroup`，值为 `sbom` 或 `vuln`。服务端按组冻结当前成员。应用分析由生成流程自动签名。
- L3 要求来源条件满足，两组基础观测完整且各自签名与成员验证通过。应用分析独立展示，不影响 L3。


状态：P1 §3.3 收口文档（2026-12-27）；当前稳定合同版本 `b2-artifact-assessment-v1`，基于
`b1-artifact-assessment-v1` 的声明兼容扩展。实现与资产边界以
`docs/contracts/artifact-assessment/` 与 `docs/COMPATIBILITY.md` 为准。

## 1. 定位与责任边界

ArtifactAssessment 是面向单制品的**只读派生投影**，用于下游系统、CLI 与 UI 消费统一的事实、
缺口、来源与动作建议：

- 只读：`GET`/`HEAD`，不创建 Operation，不触发扫描、签名、验证、补全或外部网络调用；
- 不承担部署放行、Admission、Promotion 或 Registry Enforcement 职责；
- 不产生新的证据或验证权威；逐证据验证事实仍只来自 `verify-evidence` 记录；
- 不输出单一“可信评分”或 Policy/Trust 结论（见 §3）。

## 2. 稳定端点

| 端点 | 方法 | 用途 |
| --- | --- | --- |
| `/api/v1/artifacts/{artifactId}/assessment` | `GET`、`HEAD` | 单制品 Assessment 详情；证据集合按页返回 |
| `/api/v1/artifact-assessment-summaries` | `GET`、`HEAD` | 1–20 个制品的批量只读摘要 |

详情查询参数与分页：

- 仅接受 `evidenceLimit`（规范十进制 1–100，默认 50）与 `evidenceCursor`；
- 后续游标只经响应头 `X-Assessment-Evidence-Next-Cursor` 返回；最后一页不发该响应头，
  游标不进入响应体；
- 客户端不得构造、解析或持久化游标；仅将其原样用于同源详情 `GET` 的 `evidenceCursor`
  查询参数；不得放入页面地址、深链、history、DOM、存储、日志或错误输出；
- 下游应把 `evidence.items` 视为有界页，把 `candidateCount`、六类 `counts` 与
  `evidence.truncated` 视为逻辑全集/计数，不以分页切片改写计数；
- 批量端点只接受 `artifactId` 原始参数 1–20 次；去重后按 ID 升序返回可用项与不可用项的
  封闭联合，不按 `scope` 过滤。

应用代码审计证据的独立只读缺口投影（不改变 b2 详情合同）：

| 端点 | 方法 | 用途 |
| --- | --- | --- |
| `/api/v1/artifacts/{artifactId}/application-analysis-gap` | `GET`、`HEAD` | 按 `application` 观测组返回当前应用代码审计证据缺口 `gap`（状态、六类计数、非 verified 引用），只读零写入 |

响应中的 `member` 返回当前应用证据的逐证据验证行，无当前成员时为 `null`。验证沿用管理员授权的 `verification-request` 和 `verify-evidence`。同一响应中的 `action` 提供 `analyze-artifact-application` 的 `qualified`、`suggested`、`cause`、`platform` 和 `inFlight`。`platform=null` 表示由 Worker 执行时解析，单凭此字段不能判断动作不可用。资格由服务端计算，保留原 assessment 四项动作合同。执行使用现有 `POST /api/v1/operations`、管理员令牌及 Idempotency-Key，target 仅含 kind=ociArtifact、artifactId、repositoryUri、digest。客户端不能提供平台、工具路径或分析报告。签名任务独立入队，分析成功不代表成员验证通过。详见[启用条件](APPLICATION-ANALYSIS-EVIDENCE.md#单制品补全)。

Artifacts 列表 `GET /api/v1/artifacts` 对有可读摘要的制品附加 `applicationAnalysis`。按制品主体取最新 CRL 本地应用观测，显示平台、报告覆盖状态、已检查数、应检查数和已检查范围内发现数。缺项时不回退历史报告，不推导验证或信任状态。

应用代码审计 Evidence 的只读内容投影
`/api/v1/evidence/{evidenceId}/application-analysis`（`GET`、`HEAD`，零写入）返回脱敏原件字段；
`files` 条目在存在绑定匹配的派生文件索引时附带可选 `path`（镜像内相对路径），否则只返回文件
代号。路径不进入签名原件、`summary_json`、日志或错误，也不影响验证、L3 与 Assessment。

错误响应固定为 `{"error":{"code","message","requestId"}}`，稳定错误码、状态与消息映射以
`docs/contracts/artifact-assessment/b2-final-contract.json`、`error.json` 与 B2 集成为准；
失败不返回部分 Assessment 或部分分页。

## 3. Policy / Trust 边界（已接受）

用户已于 2026-12-27 明确接受：**Assessment 不包含 Policy/Trust 结论，也不把 `policyDigest`
作为 Assessment 字段或独立维度**。

- `policyDecision`、`policyResult`、`trustDecision`、`trusted`、`policyDigest` 等不得被
  消费方从 Assessment 推断，也不得要求 API 追加为 B2 字段；
- `gaps`/`manifests`/`legacy`/`actions` 只表达可观察证据/缺口/历史标记与动作资格，不是
  Policy 接受或部署授权；
- 需要 Policy/Trust 结论的下游必须使用各自独立、显式合同的 Policy/Trust 读取面；
- 历史 fixed-policy Trust 记录只读保留并在 `legacy` 边界下作为历史事实，不能被当作当前
  逐证据验证结论；其退役流程见 `docs/LEGACY-RETIREMENT.md`。

## 4. 投影维度

当前合同以以下独立维度表达事实，不合并为单一分数：

- `artifactId`、`repositoryUri`、`digest`、`evaluatedAt`、`scope`：身份、范围与评估时间；
- `evidence`：逐证据状态、来源、计数与时间；`unknown` ≠ `absent`；
- `manifests`、`members`：CRL 观测 Manifest/成员状态；Manifest 签名有效不自动推导成员验证；
- `observations`：CRL SBOM/漏洞观测可用性；
- `gaps`：evidence(sbom/vuln)、manifests、upstream、vendor 缺口；
- `origins`：来源组状态与可追溯引用；
- `legacy`：历史标记，不进入当前状态/计数/动作；
- `actions`：B2/C 固定四动作 `generate-artifact-sbom`、
  `scan-artifact-vulnerabilities`、`attest-crl-observation`、`verify-upstream`，字段闭集
  `actionType/qualified/suggested/fillable/cause/inFlight`；动作只是建议/资格投影，实际
  写入仍由 Tier 2 显式 Operation 门控。`verify-artifact` 不进入新动作。

## 5. 合同版本与兼容规则

| 合同版本 | 状态 | 说明 |
| --- | --- | --- |
| `b1-artifact-assessment-v1` | 保持有效 | 基础详情合同；不与 `b2` 静默互相重解释 |
| `b2-artifact-assessment-v1` | **当前稳定消费版本** | 声明兼容扩展：`actions.items`、证据分页、批量摘要（引用 C/D 合同） |

- 下游必须按命名合同版本消费，并以 `docs/contracts/artifact-assessment/` 下冻结 schema/
  示例/错误资产作为形状校验来源；
- 在同一命名版本内，响应键集、枚举、排序、计数口径、分页头与错误语义保持封闭稳定；
  不允许静默新增字段、改变历史字段含义或放宽拒绝规则；
- 兼容扩展必须声明新的命名合同版本（例如后续 `b3-artifact-assessment-v1`），明确继承
  关系、旧版本读取断言不回归，并以新增而非重解释的方式发布；本版新增不改变 `/api/v1`
  前缀；
- 破坏性传输/路径变更需新 API 前缀或独立版本边界，并保留历史读取能力；
- 旧版本合同资产、旧 HTTP 基线、旧 golden 与历史数据不因新版本发布而删除或改写；
- 弃用必须先在公开文档中给出替代合同版本与迁移说明，并保留兼容窗口；不得静默移除；
- `/api/v1` 其余端点与 Operation 兼容规则见 `docs/COMPATIBILITY.md`；legacy 退役不改变
  Assessment 的只读与不承担放行责任的边界。

## 6. 验收与下游使用建议

下游可依赖本文件、B2 冻结合同资产和 `docs/COMPATIBILITY.md`；不应读取 SQLite、对象存储
布局或前端派生状态作为接口。验收至少覆盖：

- 详情/批量端点只读零写入、分页游标仅经同源续页查询参数传输、越界/409/非法游标错误稳定；
- 逐证据/成员/Manifest/缺口/来源状态与 `evaluatedAt` 直接来自 B2 投影，客户端不重算；
- 四动作闭集、旧 `verify-artifact` 不出现、`legacy` 不改变当前计数；
- 同版本封闭 schema 正反例及新版本兼容扩展保留旧版本断言的回归；
- 不将 gaps/actions/legacy 解释为 Policy/部署授权。

## 7. B3 单制品详情扩展

补全页在 `GET /api/v1/artifacts/{artifactId}/assessment` 的每一页请求中发送
`X-Assessment-Version: b3-artifact-assessment-v1`。成功时响应回显版本，并按该头区分缓存。
缺省仍返回 B2。未知或重复版本返回 400。切换版本须从第一页读取，跨版本续页返回 409。
[B3 详情 schema](contracts/artifact-assessment/b3-detail.schema.json) 继承 B2 的动作、分页上限和错误语义。

- `evidence.items[].predicate` 增加 `provenance`（SLSA Provenance v1）。按 SBOM、漏洞、Provenance 排序，各类内按证据 ID 排序。总数、分状态计数、最近观测时间及缺口都基于完整集合。
- `gaps.evidence.provenance` 必返。无记录为 `missing`。可读但未验证为 `unverified`。按当前外部逐证据验证依据计算，依据失效或对象不可用时不能沿用旧的 verified。沿用已有冲突规则，已验证和被拒绝并存为 `mixed`，已验证和未验证并存仍为 `verified`，保留未验证计数与引用。
- 验签结果与发现状态、主源码识别、下游策略分开。Provenance 不加入 CRL 观测、签名成员或 L3 条件。批量摘要仍按 B2 计数，不能拿它与 B3 详情总数直接比较。

单条有效验签时，`gaps.evidence.provenance` 示例为

```json
{
  "status": "verified",
  "counts": {"verified": 1, "unverified": 0, "rejected": 0, "execution_error": 0, "unknown": 0, "not_covered": 0},
  "nonVerifiedRefs": [],
  "nonVerifiedTruncated": false
}
```

### 验证材料提示

B3 当前页的 `evidence.items[]` 和应用分析缺口接口的非空 `member` 可带
`materialIssue`。补全页据此禁用该行的 Verify、Re-verify 或 Retry，保留评估结果和时间。

| 值 | 含义与下一步 |
| --- | --- |
| `manifest_object_missing` | 当前分组没有对应签名记录或对象。对缺签的 SBOM 或漏洞观测执行 Attest CRL observations，无须等待另一组。应用分析组等待自动签名，失败后重新运行 Analyze application code (Bandit)。 |
| `manifest_member_not_current` | 该记录已不属于当前签名集合，选择同类型的最新观测。 |
| `evidence_object_missing` | 外部证据的签名包缺失，确认上游已发布后执行 Sync evidence。 |

提示使用与验证材料接口相同的成员选择、集合摘要及最新签名记录规则。基础组与应用组互不代替。
对象是否存在按请求时检查，提示不参与游标指纹、缺口计数或信任判断。字段缺省只表示预检未发现上述阻断。
无需先验证 Manifest。点击后仍由验证材料接口检查内容、绑定和执行条件，Worker 执行实际验签。
