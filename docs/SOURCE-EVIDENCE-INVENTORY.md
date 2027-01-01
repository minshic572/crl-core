# 源码溯源与审计接入盘点

基线为 A5 提交 `670a2af`。本文记录现状和建议，未改变产品合同、权限、数据库或 UI。

**建议先补齐制品到源码的可核对路径，再接入第一份绑定具体源码版本的审计报告。** 已有 SLSA Provenance 可作为溯源原件。Source Link 是从证据提取的关联，Build 是构建记录，二者不能代替原件。源码审计报告回答特定提交检查了什么，不能直接证明镜像包含相关代码或受影响。

## 现有能力与缺口

| 模块 | 已具备 | 接入前需要解决 |
| --- | --- | --- |
| [Provenance](../crl/provenance.py) | 校验 SLSA v1 结构与主体，提供列表、详情和 Statement 读取，外部签名可逐证据验证 | [提取器](../crl/dsse_parser.py)会把符合条件的 resolvedDependencies 项转为候选。依赖仓库也可能带 gitCommit，签名有效无法单独确定主源码。需要有依据的角色判定，歧义时停止自动选择 |
| [Build](../crl/evidence_importer.py) | 从制品 Provenance 关联 Revision。已验证的来源可补建运行记录，缺少有效的运行标识或 attempt 时不虚构记录，Revision 冲突时拒绝归属 | invocationId 仅支持有限格式。来源已验证与 CI 成功分开表达。不要把完整 CI 历史作为源码溯源前置条件 |
| [Source Link](../crl/api_artifacts.py) | 按完整 Commit 或 Digest 双向查询，可附仓库过滤。[Worker](../crl/precise_source_links.py)核对 SLSA 原件、主体、提交和当前验证，在验证失效时可撤销关联的已验证状态 | 关联依赖库内仓库和 Revision。需验证晚到的 Revision 能否恢复关联。[返回结构](../crl/api_presentation.py)未公开逐证据验证的任务引用。列表按存储状态返回，不能单凭它授权源码读取或判定当前可信 |
| 源码审计 | 已有 [SourceRevision 身份](../CORE-DOMAIN-MODEL.md#sourcerevision)、内容寻址存储、受控执行和签验能力 | [证据表](../migrations/001_crl_core_baseline_v2.sql)要求 artifact_id 且 subject_kind 仅接受 ociArtifact。当前执行与评估也依赖镜像主体。不能把 Commit 填进镜像 Digest 或复制报告冒充镜像证据 |

### 本地只读抽查

44 个制品、83 个 Revision、1 份 SLSA Provenance、1 个 Build、2 条 Source Link。按完整 Commit 和 Digest 查询均得到同一对关联，指向同一仓库、提交和制品。SLSA 已验证，Evidence Manifest 未验证。Build 与 Revision、制品匹配，状态为 unknown，缺少运行时间、工作流名称和结论。样本只覆盖一条构建链，不能推断其他仓库的覆盖率。

已验证关联的 verificationRecordId 为空，库中 created_by_operation_id 可以关联到同一 Evidence 的已验证尝试。建议明确展示验证依据及尝试引用，保留两种 ID 各自的含义。复核时核对当前验证依据、原件和主体，不能只看历史成功记录。

## E3、E4 的取舍

1. **先做 P1.1，只读溯源。** 用现有数据及合成反例核对一个制品的来源候选、主源码判定依据、完整提交、验证尝试和可选 Build。缺 Revision、仅有依赖、多来源冲突、验证失效时给出原因。限定 OCI 仓库和完整 Digest，禁止按返回顺序猜选。此步不拉源码、不引入新签名类型。
2. **P1.2–P1.3 按需访问。** 保留服务端固定来源、凭据及授权策略。已退出预置源码 targets、周期同步和外部工作流派发。
3. **E3、P1.4 与 E4。** 按制品管理报告，将实际分析版本和溯源依据纳入签名。外部报告保留原始主体。仅围绕首个源码报告提取重复的签验、评估和展示逻辑。详见[整体安排](EXTENSIBLE-EVIDENCE-ANALYSIS.md#p1-源码溯源与审计)。

## P1.1 只读溯源接口

`GET /api/v1/artifacts/{artifactId}/source-trace`，支持 HEAD，不接受查询参数。按制品 ID 读取规范仓库 URI 和完整摘要，在同一只读数据库事务中查询。制品不存在返回 404。沿用现有 Provenance 接口的展示，不改变旧字段含义。

[实现](../crl/source_trace.py)按当前验证配置选择外部签名验证尝试，核对成功任务、签名包、Statement 字节摘要和精确 OCI 主体。只有通过核对的 SLSA 声明可以提供候选。允许的来源取自 Gitea 的 API/UI Origin 和 GitHub 的 UI Origin，仓库路径限定为常规 ASCII 路径段，不根据同名仓库猜测别名。此处只解析声明，不访问 Git，不要求预先存在源码 target、Revision 或 Build。

| status | 含义 |
| --- | --- |
| missing | 该制品没有 SLSA v1 记录 |
| basis_unavailable | 缺少完整的服务端验证依据 |
| unverified | 没有可用的已验证声明，具体尝试状态见 verifications |
| no_git_dependency | 已验证声明中没有声明 gitCommit 的依赖 |
| single_candidate | 可核对的 Git 依赖只有一个仓库与提交组合，仍未确认主源码角色 |
| ambiguous | 存在多个仓库或提交组合，均列出，不自动择一 |
| incomplete | 校验异常、原件或主体不一致、来源无法接受等，返回项只能用于诊断 |
| limit_exceeded | SLSA 记录或候选超过 200 条，不从截断结果中选取来源 |

`verifications` 给出证据 ID、验证状态和任务 ID。每个 `candidates` 项包含仓库 URI、完整 Commit、角色 resolvedDependency、证据 ID、Statement SHA-256、验证任务及时间。相同依赖在同一声明内去重，跨声明保留各自依据。候选不授予读取源码的权限。

本地 Revision 以仓库 URI 和完整 Commit 精确匹配，晚到后再次查询即可关联。只有当前验证任务对应的 Source Link 和构建归属标记也匹配时才返回 buildRunId。两项都允许为空。接口不补写关联、不改变 L3。旧 Provenance 读面仍有 fixed-policy 字段，不能用其替代这里的逐证据验证结果。

当前样本只有一个 Git 依赖，构建上下文为相对路径，未见足以独立确认主源码角色的字段。不能把 sourceTree 当成 Commit SHA。

## P1.1.1 主源码识别规则

**范围。** 识别某个制品构建时明确指定的应用源码仓库和提交。本节是 P1.1.3 的设计依据，P1.1 现有接口和状态保持不变。识别过程只读，不取源、不改变 Source Link、Build、L3 或 UI。依据 [SLSA 构建定义](https://slsa.dev/spec/v1.2/build-provenance) 中的输入与依赖映射，主源码角色由具体构建类型约定。

### 判定顺序

1. **核对依据。** 沿用 P1.1 的当前验证、原件及精确制品绑定。只对服务端认可的签名身份、构建者和 buildType 组合应用角色规则。原件中的 builder.id 自述不能建立信任。验证失效后重新计算，不沿用旧结论。
2. **在同一份声明内匹配。** 首期仅支持 CRL Docker Buildx v2。由构建端核对实际 checkout，签名声明明确主仓库。按该版本约定将仓库 URI 与 resolvedDependencies 精确匹配，取 digest.gitCommit 的完整 40 或 64 位小写十六进制值。相同仓库和提交去重。其他仓库的依赖不参与该仓库的提交选择。禁止跨声明拼接仓库和提交，禁止使用名称、顺序、分支、Tag、工作目录或 sourceTree 猜测。
3. **合并结论。** 同一制品的有效主源码声明须指向同一仓库和提交。保留各自的证据 ID、Statement 摘要和当前验证任务引用。主仓库缺少对应依赖、匹配多个提交、有效声明互相冲突或输入不完整时不输出已确认主源码。不得用最新一条覆盖冲突。派生自同一原件的 Build 和 Source Link 不构成独立佐证。缺少本地 Revision 或 Build 不阻止判定。
4. **独立授权。** 只有当前主源码为 verified 才可进入 P1.2 的授权检查。来源确认本身不授予下载权限。Worker 在取源前须重新校验依据和服务端授权。

### 状态语义

P1.1 的 status 描述依赖候选集合。下表描述主源码角色，不替换原状态。存在多个依赖时，明确的主仓库仍可能唯一。只有一个依赖时，也可能仅为构建脚本。

| 主源码结论 | 条件 |
| --- | --- |
| verified | 当前可信的角色声明唯一指向一个仓库和提交，且无冲突 |
| candidate | 有有效 Git 候选，但没有受支持的主源码声明，或存在歧义、冲突。保留候选及原因，不选主源码 |
| 无结论 | 无有效候选，或 P1.1 为 incomplete、limit_exceeded、basis_unavailable 等无法可靠判断的状态。沿用原原因，不从局部结果选择 |
| declared（预留） | 将来若支持人工声明，单独记录，不能覆盖冲突、提升验证状态或自动触发取源。首期不实现 |

### 验收样例

以下是 P1.1.3 的合成输入。基准 F 为同一制品、当前验证通过且构建者受认可的自有 v2 声明，明确主仓库 A。A、B 分别为固定来源下的 app、tools 仓库，a、b 分别为 40 个 a、40 个 b 组成的完整提交。默认依赖为 A@a 和 B@b。各行独立改变基准。

| 断言 | 夹具或输入 | 期望值 | 真理源 |
| --- | --- | --- | --- |
| 明确主仓库 | F，颠倒依赖顺序，无本地 Build 或 Revision | P1.1 ambiguous，主源码 verified A@a | 规则 2、3 |
| 单依赖误判 | v1 仅 B@b，Build 从该原件派生 | single_candidate，主源码 candidate | 规则 2、3 |
| 重复依赖 | F 再加 A@a | verified A@a | 规则 2 |
| 同仓多提交 | F 再加 A@b | candidate，无选中提交 | 规则 3 |
| 缺失匹配 | F 仅留下 B@b | candidate，不选 B | 规则 2 |
| 跨声明冲突 | F 加另一份有效声明指定 B@b | candidate，不按时间择一 | 规则 3 |
| 构建者不受认可 | F 签名有效，构建者不在角色规则认可范围 | candidate，不确认主源码 | 规则 1 |
| 验证失效 | F 最新验证为 rejected，无其他原件 | unverified，无主源码 | 规则 1 |
| 零副作用 | F，未授权读取源码 | 角色仍为 verified，Git 请求、入队、数据库写入均为 0 | 规则 4 |

**P1.1.2 已完成[自有构建声明规范](contracts/docker-buildx-v2/README.md)。** 实际受信任的签名身份与构建者组合需在部署环境确认。独立构建记录、其他来源证明和人工确认的接入留待真实样本出现后决定。

## P1.1.3 主源码解析

**正式收口。** verified 表示管理员认可的签发者和构建者对主源码作出了经验证的一致声明。实际构建过程及声明真实性由外部生产方负责，详见[责任边界](../PRODUCT-SCOPE.md#外部证据生产方与-crl-的责任)。本地 Gitea CI/CD 只是联调样例。

`GET /api/v1/artifacts/{artifactId}/source-trace` 保留原有候选列表及顶层状态，新增 `primarySource`。例如应用仓库与工具仓库同时存在时，顶层仍为 `ambiguous`，主源码可以是 `verified`。

- `verified` 返回 `repositoryUri`、`commitSha` 和支持该结论的 `evidenceIds`，可按候选的 `evidenceId` 回查。每份声明必须在自己的依赖中匹配主仓库和唯一完整提交。
- `candidate` 仅返回状态和原因。没有适用的可信声明为 `no_trusted_declaration`，声明格式错误为 `invalid_declaration`，依赖不匹配为 `source_mismatch`，身份冲突为 `conflicting_sources`。
- 无候选或输入不完整时返回 `null`，原因见顶层状态。

**启用条件。** 在 v2 服务端配置的 `operations.verifier.trusted_buildx_v2_builder_id` 填写与自有流水线 `runDetails.builder.id` 完全一致的规范 HTTPS URI。默认省略，不信任任何构建者。管理员结合签发方保障决定是否授信。CRL 仍检查当前策略、签名身份、公钥和信任锚。v1 和通用声明只提供候选。

解析复用当前逐证据验证结果，不写库、不入队、不访问 Git，也不授予源码读取权限或改变 L3。Python 3.11、3.13 定向测试各 445 项通过。本机临时 API 只读复核 44 个制品，43 个 missing，1 个 single_candidate 仍为候选。后续[真实 v2 隔离联调](contracts/docker-buildx-v2/README.md#5-隔离联调)已通过，未开启常驻实例的构建者信任。

## P1.2 按需取源

**P1.2.1 内部入口。** Worker.read_source_archive 只接收 artifact_id。每次调用使用新的只读事务，检查制品仓库的 Scope 并重新计算当前主源码。失效、冲突或只有候选时不发请求。读取前结束事务。

仅当声明来源唯一匹配服务端 Gitea Adapter 的 UI 或 API Origin，且该 Adapter 显式设置 `allow_source_archive: true` 时，才允许取源。默认关闭。该开关覆盖该 Adapter 凭据可读的仓库，启用时应使用最小权限只读凭据。匿名模式仅能读取公开仓库。OCI Scope 不变，预置源码 targets 不参与授权。

[读取实现](../crl/worker_source.py)只向固定 API Origin 请求 owner/repository 对应的完整提交 ZIP，复用现有超时、响应大小和禁止重定向限制。要求 ZIP 尾部 Git 提交注释完全匹配，缺失或不符即拒绝，不回退到分支或标签。此检查依赖来源服务诚实返回归档，不能独立证明每个文件的内容。返回内存字节，不解压、不执行、不落库。

**内部验收。** Python 3.11 和 3.13 定向测试各 283 项通过。使用独立数据库、合成验证记录和临时回环服务，从 Worker 入口读取联调分支提交生成的真实 Git ZIP，48,028 字节、39 个条目，返回字节完全一致。

### P1.2.2 Gitea 取源联调

Python 3.11 和 3.13 均通过。沿用[真实构建的镜像和签名原件](contracts/docker-buildx-v2/README.md#5-隔离联调)，按当前策略核对四项验证依据，调用逐证据验签函数复验。临时数据库中的验证任务记录与 Scope 由测试夹具建立。仅在隔离配置中启用测试构建者与归档读取，不使用预置源码 targets。

Worker.read_source_archive 按完整提交 `9d1d6f2679e5b0706ff1bba8b5afc21513b58de4` 读取 Gitea 私有仓库 `admin/target-v3-cicd`。ZIP 共 49,322 字节，40 个条目。提交注释完全匹配。去掉 Gitea 外层目录后，30 个文件的相对路径及内容 SHA-256 均与本地同提交 git archive 一致。逐文件比对仅用于本次验收。

| 反例 | 实测结果 |
| --- | --- |
| 制品仓库不在 Scope | out_of_scope，未请求归档 |
| 未开启源码读取 | source_access_denied，未请求归档 |
| 未授信测试构建者 | source_unverified，未请求归档 |
| 匿名访问私有仓库 | Gitea 返回 HTTP 404，Worker 返回 source_read_failed |
| 将真实父提交归档替换为本次请求的返回值 | archive_mismatch，拒绝错版 |

最后一项由测试在客户端返回处注入父提交归档。常驻实例的配置、数据库与 UI 不变。此项验收覆盖 Worker 内部调用，未新增用户任务入口，也不代表可以直接移除现有源码同步。

## P1.3 退出预置源码范围

**P1.3.4 已完成。** 当前行为见本节末尾。以下盘点及 P1.3.2、P1.3.3 说明记录分阶段改造时的状态。

### 实测影响

本机配置副本移除两项 source_repository 后，v2 校验通过，Worker 源码调度目标从 2 变为 0。本机未启用工作流派发，不能据此推断其他部署也能直接删。只读统计得到 44 个制品、37 个 Scope 仓库、1 个源码仓库、83 个 Revision、1 个 Build、2 条 Source Link。两条关联只引用 1 个不同的 Revision。其余 82 条不会随停同步消失，但仅靠当前关联无法在空库恢复这部分列表。

使用内存库分别保留和移除匹配的仓库及 Revision，保持签名验证夹具、提交与构建运行标识匹配。两版 Python 结果一致。

| 声明 | 本地仓库和 Revision | primarySource | Source Link | Build |
| --- | --- | --- | --- | --- |
| 通用 SLSA | 有 | candidate | verified | 有 |
| 通用 SLSA | 无 | candidate | not_verified | 无 |
| 受信 Buildx v2 | 有 | verified | verified | 有 |
| 受信 Buildx v2 | 无 | verified | not_verified | 无 |

缺行时原因为 `unresolvable_source_commit`。在其余 L3 条件固定满足、没有其他来源路径的夹具中，两类声明均从 L3 变为 L1。这只说明平台构建路径受影响，不能推断所有实际制品都会降级。Python 3.11 和 3.13 分别通过 135 项现有定向测试，覆盖派发配置、逐证据关联、源码调度与构建完整性。

### 依赖与移除顺序

1. **P1.3.2 先接续关联。** [当前导入](../crl/normalized_imports.py)负责写入仓库及版本。[逐证据关联](../crl/precise_source_links.py)内连接这两张表。建议在 Worker 当前验证成功且原件、主体、来源及完整提交匹配后，先幂等补齐缺失的仓库与版本，再在同一事务内复用现有对账、Build、Origin 和数据质量处理。用仓库 URI、仓库加完整提交去重。已有应用归属冲突或缺少明确归属时不覆盖、不猜测。新仓库仅在应用归属明确时创建。保留已采集的 ref、时间和运行状态，缺失时不伪造。无有效运行标识不造 Build。不在验证事务内联网。
2. **保持关联语义。** 普通依赖的现有关联与主源码角色分别判断。禁止将所有历史链接改成必须有 verified 主源码，也禁止把依赖自动提升为主源码或授予下载权限。核对 Gitea 的 API/UI Origin 差异和 GitHub 路径。[Worker](../crl/worker.py) 当前对账只传 Gitea UI Origin，原源码同步 对 Gitea 使用 API Origin。不能仅凭同名仓库合并身份。P1.2 的 Gitea 取源不替代 GitHub 元数据采集。
3. **P1.3.3 解开派发配置（原计划）。** 改造前派发校验要求每个配置项唯一匹配同一 Gitea Adapter、应用、owner 和仓库的源码 target。移除该匹配前，改用现有 gitea_dispatch 显式清单和服务端应用校验，保留唯一 Adapter、固定 workflow/ref、[入队](../crl/operations/queue.py)及执行时仓库、应用、Revision 和提交复核。scan-source、trusted-build 不能从 Provenance 自动取得派发权限。无制品的首次构建仍需独立的 Revision 来源，未接续前保留相关采集。
4. **P1.3.4 经确认后清理。** [版本与构建列表](../crl/api_catalog.py)还展示未产出制品的提交、失败运行及 CI 状态。若要求覆盖不变，保留独立采集，暂不彻底删除。若同意收窄为制品关联视图，先确认无制品派发场景，再移除 Worker 的源码轮询、游标、退避及调度分支，清理源码 target 解析、专用装配和无人调用的采集入口。同步更新配置示例、开发指南、调度及导入边界测试。保留 OCI targets、Tier 0 刷新、Operation 调度、来源 Adapter、凭据、历史记录和仍有调用者的导入逻辑。不增加旧配置迁移层。

**移除验收。** 空库无源码 target 时，重复同步及验证不得重复建行。覆盖普通声明与 v2、先验证后补齐、验证失效、同仓多提交、跨应用冲突、无运行标识、派发允许与拒绝。核对 Revisions、Builds、Source Link、Origin、L3、同步状态和告警。验证 OCI 刷新与操作队列不饥饿。若仍要求独立版本或 CI 覆盖，须补齐对应的数据来源后再删调度。

### P1.3.2 验证后补齐源码关联

**当时仍保留周期同步。** 上表描述改造前行为。现在 [Worker](../crl/worker.py) 在逐证据验证结束时重新检查 OCI Scope，在同一事务内[对账](../crl/precise_source_links.py)。使用发现阶段已有的 SLSA 链接，核对当前验证、制品、签名原件、仓库 URI、完整提交和运行标识。发现与对账复用溯源的来源列表，包含 Gitea API/UI 和 GitHub UI Origin。不同 URI 不自动合并。

| 当前数据 | 行为 |
| --- | --- |
| 本地仓库和 Revision 已存在 | 复用原关联规则，不要求声明额外具备主源码角色 |
| 仓库已有、同一应用、缺失 Revision | 对同一声明中该仓库唯一的有效提交补齐 Revision，普通 SLSA 也可用 |
| 仓库不存在 | 仅在当前证据支持 verified 主源码且制品已归属应用时，创建对应主仓库和 Revision。额外依赖不据此创建仓库 |
| 缺少归属、归属冲突、来源匹配不唯一或同仓多提交 | 不补建，不覆盖已有归属 |
| 运行标识不完整 | 不虚构 Build。已有运行与其他版本冲突时沿用原拒绝归因规则 |

补齐沿用同步的稳定 ID。缺少的 ref、提交时间保留为空，推导的 Build 状态为 unknown。后续正常同步可以补充元数据。验证失效撤销当前关联，保留历史。该过程不访问 Git，不读取源码包，不改变取源或派发权限。发现时的历史质量告警不批量清除。

**验证。** Python 3.11 和 3.13 各通过 347 项定向测试，含多依赖、跨应用拒绝、晚到的同步、回滚、重复验证与失效。另以[真实签名原件](contracts/docker-buildx-v2/README.md#5-隔离联调)离线复验，用独立数据库和模拟任务记录调用 Worker 的验证收尾入口。源码 targets 为空，仓库和版本表起初为空。未入 Scope 时无写入，纳入后两次验证均只保留一个仓库、版本、Build 和构建制品映射。模拟拒绝后活动来源路径清零。未变更常驻实例。

**仍需同步的场景。** 没有受信主源码声明且本地未知的仓库、未产出制品的版本、CI 运行详情及首次派发的版本来源尚未由此路径覆盖。P1.3.3 继续处理派发解耦。

### P1.3.3 派发与源码同步解耦（历史方案，已被 P1.3.4 取代）

当时的配置校验只读取显式清单和 Adapter。保留唯一 Gitea Adapter、仓库去重、应用标识与路径段校验。即使 targets 为空，API 与 Worker 启动时仍检查已启用清单中的应用。系统默认应用沿用既有例外。

[入队](../crl/operations/queue.py)按规范仓库 URI 和应用匹配派发清单，并校验 Gitea Provider、Revision ID 和完整提交。[Worker](../crl/worker.py)派发前按持久化请求复核同一版本及当前归属，按配置选择工作流和 ref。保留 use_revision_ref 行为。未新增数据库字段、UI 或网络入口。

已有 Revision 可来自周期采集或 P1.3.2 的制品关联。没有 Revision 时拒绝派发，不按分支猜提交，不隐式取源。无制品首次构建仍由现有采集提供版本，P1.3.4 清理前需先决定该场景及独立 CI 记录的接续方式。

**验收。** Python 3.11 和 3.13 各通过 455 项定向测试。使用空 targets 配置、临时数据库和模拟 Gitea 客户端，两种操作均选择预期工作流及 ref。缺失版本、未列入清单、应用不匹配、提交不一致时拒绝入队。入队后应用归属或版本 ID 变化时 Worker 阻止派发。未触发真实 CI。

### P1.3.4 制品驱动的源码关联

首次构建、后续构建及源码扫描由外部 CI/CD 触发。CRL 不再派发工作流或周期拉取源码版本及 CI 运行。没有关联制品的提交和运行不再主动采集。历史数据和查询保留。Worker 仍优先处理队列，并刷新 Scope 内 OCI 状态。

沿用 P1.3.2 的关联约束和 P1.2 的按需取源许可。升级前按[配置指南](CONFIGURATION.md#从预置源码仓库配置升级)清除退役配置。
