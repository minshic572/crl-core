# ArtifactAssessment W2/B1 合同资产

本目录包含单制品只读详情合同、合法完整样例、稳定错误样例、元信息与说明；向量、校验器和测试位于仓库对应目录并共同验证这些资产。

## 文件

- `detail.schema.json`：JSON Schema draft 2020-12，根对象为一个完整制品详情。所有共享定义位于根 `$defs`，`$ref` 只指向 `#/$defs/<name>`，没有外部引用或带兄弟约束的引用。
- `example.json`：`B1-FULL-CURRENT` 合法完整夹具，两个当前 CRL 成员（一个 `sbom`、一个 `vuln`）；状态、计数、时间、引用与摘要均固定。
- `error.json`：非法 `artifactId` 的稳定错误信封样例。
- `contract.json`：版本、黄金基线 pin、旧 HTTP 来源分离声明、静态摘要子集、禁止公开字段名、只读 `actions` 槽、分页共享边界声明和核心错误码/消息映射。

## 不透明分页共享边界约定

- 分页令牌由服务端签发，客户端不构造、不解析、不拼接。
- 令牌绑定 `artifactId`、集合（`collection`）与上下文（`context`）；篡改（`tampered`）、失效/过期（`expired`）、上下文不匹配（`context_mismatch`）、集合不匹配（`collection_mismatch`）、跨 Artifact（`cross_artifact`）、非法游标（`invalid_cursor`）与越界（`out_of_range`）均返回稳定错误，不泄露内部状态。
- 排序采用确定性排序，并以稳定 ID 决胜。
- 逻辑计数、可见计数与截断标志相互独立，截断不覆盖逻辑计数；截断只用于 evidence 证据集合分页。
- members 全量保留并一次有界返回，与 evidence 分页解耦；拒绝 partial members 与截断成员，不静默截断（超过成员上限属于非法投影）。
- 该约定不冻结 W3 的 `limit`/`offset`/游标格式与参数，也不定义运行时实现。

## 详情根与身份

根必填且闭合的键为：`artifactId`、`repositoryUri`、`digest`、`evaluatedAt`、`scope`、`evidence`、`manifest`、`members`、`observations`、`gaps`、`origins`、`legacy`、`actions`。没有其他顶层字段，所有对象均 `additionalProperties: false`。

- `artifactId` 是 `art-` 加 64 位小写十六进制，仅用于寻址。
- `repositoryUri` 是规范小写 `oci://` 仓库 URI，不含标签、摘要后缀、查询、片段或凭据。
- `digest` 是完整 `sha256:` 摘要。顶层没有 `digestHex`；裸十六进制形式仅作为 `$defs/digestHex` 共享原语。
- 时间统一为 UTC 毫秒格式 `YYYY-MM-DDTHH:MM:SS.sssZ`；无值使用 `null`。

## 共享原语

`$defs` 统一提供 `artifactId`、`digest`、`digestHex`、`sha256`、`repositoryUri`、`timestamp`、`nullableTimestamp`、`id`、`nullableId`、`evidenceId`、`attemptId`、`sourceKey`、状态枚举、计数集和完整错误信封 `error`。下游片段应引用这些定义，不复制或重定义格式。`digest` 表示 OCI 清单摘要，`sha256` 表示内容摘要，两者共享规范前缀形式，但语义字段不同。

`id`/`nullableId` 保持原 3–64 位短标识不变，`requestId`、`legacy.summaryRef`、`origin.ref` 等非目标字段继续引用它们。`evidenceId` 仅用于 `evidence.items[].evidenceId`、`members.items[].evidenceId` 与 `gaps.evidence.*.nonVerifiedRefs[]`，接受原 3–64 位短标识或精确的 `ev-` 加 64 位小写十六进制；`attemptId` 仅用于 `evidence.items[].attemptId`、`members.items[].attemptId` 与 `manifest.attemptId`，接受原 3–64 位短标识、精确的 `op-` 加 64 位小写十六进制或 `null`。两种新类型均以独立 `$defs` 和前瞻约束旧分支，不接受截短、跨类型前缀、65–67 位任意放宽或换行；B2 直接引用 B1 的这些定义。

## 三维结果与最小 section

- `evidence`：逐证据结果。包含 `items`、逻辑 `verifiedCount`、`candidateCount`、六类 `counts`、`latestObservedAt`、`latestVerifiedObservedAt` 与独立 `truncated`。`latestVerifiedObservedAt` 是合并为 `verified` 的身份中最大的观察时间，不是验证时间。
- `manifest`：只暴露单一整体状态、当前性、稳定原因、来源类别、保留的 `attemptId` 与 `verifiedAt`；不暴露 projection basis 或双来源明细。
- `members`：当前规范成员集，含 `items`、`memberCount`、`verifiedCount`。最多 64 个成员并有界一次返回；超过上限属于非法投影，不静默截断。
- `observations`：恰有两个必需观察类（`sbom`、`vuln`），状态为 `available`、`missing` 或 `invalid`，带有限原因类别；两者均可用时 `complete` 为真。
- `gaps`：`evidence.sbom` 与 `evidence.vuln` 只汇总逐证据结果；`upstream`、`vendor`、`manifest` 为轻量映射。证据冲突引用（`evidenceId`）最多列出 64 条，`nonVerifiedTruncated` 独立于逻辑计数。
- `origins`：单一标量聚合状态、逻辑组数、截断标志与有界组列表；不暴露八类计数表、完整优先级、决胜规则或截断细分。
- `legacy`：仅四个最小历史标记，不进入当前状态、计数、时间或动作。
- `actions`：B1 中只允许空对象 `{}`，不含资格、推荐、原因码、门控、`fillableBy`、`up_to_date` 或旧资格策略。

## 静态摘要子集

`contract.json` 的 `summary` 只列详情根键，并且是严格子集：`artifactId`、`repositoryUri`、`digest`、`evaluatedAt`、`scope`、`evidence`、`manifest`、`members`、`legacy`。它仅用于 W2 证明“摘要字段共享自详情、同义别名或独立字段会被拒绝”的检查能力，不是 W3 的 D 实际批量摘要；实际摘要与分页参数由 D 在其合同中冻结。

## 禁止字段与边界

`contract.json` 的 `forbidden` 是实例键名清单，作用于 B1 详情、静态摘要和错误实例，不作用于 `$defs` 名称本身（例如 `$defs/digestHex` 是共享原语，而实例键 `digestHex` 被禁止）。清单排除内部诊断全集、双来源明细、成员序列化身份、复杂 origins 聚合、C 的动作资格/推荐/原因/门控/`fillableBy`/`up_to_date`、D 的 `limit`/`offset`/游标/批量与性能字段、内部存储标识以及旧 tag/branch/commit 前缀。C/D 片段不在本目录定义，须在自己的合同中引用 B1 原语并声明扩展，不得放宽 B1 闭集。

## 旧基线与来源分离

旧 projection golden 固定为只读 pin：`tests/fixtures/per_evidence_read_model_golden.json`，SHA-256 为 `32a080eed21b6970eba67ad522c9932b0f7453b4a3502b563bcd331b13ee2034`。本任务不创建或改写旧 HTTP 响应。`legacyHttp` 为 `null`，表示未交付独立、可定位的旧 HTTP 冻结输入；此时只验证来源分离，并拒绝用旧 projection golden 或当前制品输出替代旧 HTTP 冻结输入。真实旧 HTTP 字节与逐字段比较留给后续阶段。

## 错误与限制

错误信封固定为 `{"error":{"code","message","requestId"}}`，代码是小写 snake_case，`requestId` 使用共享稳定 ID 格式，`message` 只能取 `$defs/errorMessage` 的固定安全词表。`contract.json` 给出核心错误码到消息的一一映射；失败不携带部分 Assessment。`error.json` 演示非法 ID 的稳定错误。

本目录不定义运行时端点、数据库或持久化行为，不提供 W3 的实际 C/D 片段，也不替代独立测试或审计证据。HTTP 只声明只读 `GET` 与 `HEAD`：二者对同一资源返回相同状态码，`HEAD` 不返回响应体；这不是 HTTP 服务实现。

## 双版本验证

- 旧版：`check_all` 以只读方式读取 `tests/fixtures/per_evidence_read_model_golden.json`，按原始字节计算 SHA-256 并与 `bc.GOLDEN_SHA256` 比较；读取失败归因为 `legacy_golden:unreadable`，内容不符归因为 `legacy_golden:sha256`。
- 新版：`vectors.json` 经 `bv.check_vectors` 逐变体断言和固定 SHA-256 校验，并由行按 `id` 重新排序重建 `scenarios` 与 golden 文档；完整场景再由 `derive_full` 生成实例并通过 `detail.schema.json`。

## Builder CLI

在仓库根目录执行（不安装额外依赖）：

```sh
python -B -m tests.b1_builder
python -B -m tests.b1_builder --golden path/to/golden.json
python -B -m tests.b1_builder --emit out/
```

无参数时只读核对合同资产、向量、旧 projection golden 与完整场景详情，不写文件；`--golden` 额外核对候选 golden；`--emit` 重建并写出 `golden.json` 与 `details/*.json`。写出前对同一份待写出详情完成完整校验（种子身份、逐证据与成员各自 verified 全集/计数、Schema/示例与公开安全扫描），任何校验失败均非零退出且零写出，不重新生成、不丢弃失败，也不写出未验证或不完整记录。独立进程生成使用 `-B`/`PYTHONDONTWRITEBYTECODE=1`，不得写 `__pycache__` 或 `.pyc`。

## 来源、种子与限制

冻结的 `vectors.json` 是唯一来源；golden 的 `sourceSha256` 来自其规范 JSON，`sha256` 来自重建的 `scenarios`。builder 不接收随机种子，manifest `attemptId` 后缀由行 `id` 哈希确定，输出与 `PYTHONHASHSEED` 无关（测试以两个 seed 核对字节一致）。

仅完整 `FULL` 场景生成详情并逐项校验；派生结果中的秒级 UTC 时间规范为 `SS.000Z`，冻结向量不被改写。其余 81 个向量是非完整抽象 facts，不能反推为真实详情，仍由 `bv.check_vectors`、固定 SHA 和重建的 `scenarios` 验证，不使用猜测性回退。旧 HTTP 冻结字节未交付（`legacyHttp` 为 `null`），旧 projection golden 仅作为只读哈希基线。
