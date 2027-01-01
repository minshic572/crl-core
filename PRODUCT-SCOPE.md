# 产品范围与边界

状态：crl-core 产品合同。

## 1. 产品定位

CRL 是一个多源软件供应链安全证据管理平台。它围绕不可变软件 Subject 汇聚来自不同 Producer
和 Provider 的证据，在不替代代码托管、CI、Registry 或运行时平台的前提下，提供证据发现、
保存、验证、关联、缺口分析、受控补全和只读消费能力。

产品目标不是"安装更多扫描器"，而是回答并证明：

- 这个 Commit 产生了哪些 Artifact；
- 这个 OCI Digest 来自哪里；
- 有哪些标准证据，原始内容是否完整；
- 谁生成、谁签署、使用什么 Trust Policy 验证；
- 哪些证据缺失、过期、被拒绝或执行失败；
- 下游如何只凭不可变身份稳定读取这些事实。

## 2. 核心能力

### 2.1 多源发现与同步

- 从代码托管、CI/Attestation API、OCI Registry、Evidence Store 发现证据及关联元数据。
- 只对服务器配置显式授权的 Repository 范围执行证据管理；Provider 返回的新 Repository
  不得自行扩大该范围。
- 范围权威是仓库级授权集合（`scope_repositories`，概念对象 `OciRepositoryScope`），
  稳定身份为规范 registry origin + 规范 repository path。授权粒度是**精确 Repository**；
  Tag 只是动态别名，不是授权键。
- 范围授权**不以 Harbor 项目纳管、Provider 私有分组、inventory 清单或任何 Provider 私有 ID
  为前提**。
- 可以纳入任意合法规范 Repository URI，只要对应 adapter 存在；"先观察再纳入"是常规路径，
  但不是硬前置。
- 对范围内仓库，Tier 0 用标准 OCI `GET /v2/<name>/tags/list` 确认存在并解析 tag→digest；
  Provider 原生枚举只是可选的"发现未知仓库"来源，不参与授权与确认。
- 保留标准原始内容、Envelope、Descriptor 和来源审计；同类证据按 Producer 并列保留，
  不互相覆盖。
- 存在性为 `last_seen_at` + `present` / `absent` / `unknown`；**永不删除历史数据**；
  不提供可靠的删除判定；不使用 revision / seal / activation / snapshot_seq / 删除门语义。
- Tag 观测以只追加、不删除的记录保留（仓库、tag、digest、观测时间、来源 run、
  complete/partial）。

### 2.2 验证与关联

- 验证类型、大小、Schema、Media Type、内容 SHA-256 和 Subject；原始 media type 必须
  诚实保存和展示，`unsupported`/`unverified`/`missing`/`not-applicable` 不得记为验证
  成功（"宽接入、严信任"）。
- 验证签名、签名身份、Trust Anchor/Policy、时效和撤销/失效状态。
- 建立 Commit、Build、OCI Index/Manifest、Evidence 和 Verification 的可信关系。
- 明确区分 `verified`、`not_verified`、`rejected`、`execution_error` 和不可用状态。

### 2.3 证据缺口与补全

- 根据服务端权威 Evidence Profile 计算缺口和可执行性。
- 支持只检测、平台本地生成和通过 Provider 调度三种模式。
- Tier 2 补全是产品的一部分，**永远由显式 Operation 门控**；纳入范围绝不自动触发补全。
- 补全目标必须是服务端解析出的不可变 Subject；客户端不得传任意工具参数或目标 URL。
- 新证据必须重新经过统一摄入和验证，Operation 成功不直接等于 Evidence 可信。

### 2.4 只读消费

- 按 Commit、Repository、OCI Digest、Artifact ID 和 Evidence ID 查询。
- 提供原始 Evidence、结构化摘要、来源、验证、质量、缺口和关联信息。
- 下游只使用 API/SDK，不读取 SQLite 或对象存储内部文件。
- 读接口不触发同步、补全、签名、验证、晋级或外部网络调用。

### 2.5 Tier 分离与观察

- Tier 0 观察、Tier 1 Evidence discovery、Tier 2 completion 三者分离，顺序固定。
- operator 只产出候选/创建 Operation，不执行 discovery，不在 HTTP 请求线程写范围。
- 纳入 Operation 成功后由 Worker 自动探测一次（Tier 0）。
- 三层都不改变"纳入不等于信任"：观察到 tag/digest 不产生信任结论。

### 2.6 Signer 与自身证据责任

- 因为 crl-core 具备 Tier 2 证据补全能力，就必须对自己生成的证据负责。
- crl-core 发布面声明 Signer 为组成部分：由独立 Signer 对 CRL 生成的观测做 attestation。
- 签名审计不重写原始 Evidence 状态；CRL Observation Attestation 不等于 Provenance。

### 2.7 Scope 配置辅助

- 管理员显式选择精确 Repository 并创建 Operation；Worker 在成功事务中写入范围权威；
  HTTP 请求线程不得直接改范围。
- application 是分组标签，不是授权条件。scope 纳入的 target 与
  `scope_repositories.application` 固定为 `default`，选择台不提供 application/昵称输入、
  不做闭集；`default` 由既有 Worker 在同一成功事务内按需创建或复用，不创建其他 application。
- Application/Repository 管理只通过 `/api/v1/operations` 的四类管理 Operation 入队，由
  Worker 执行：创建/删除 Application、修改 Repository 归属、设置 Repository
  `active`/`inactive`。新 Application 用简单逻辑名（唯一、不可改名、无昵称）；`default`
  系统保留；旧 O2 名可读/可分配/可删除但不能新建。删除 Application 会把
  `scope_repositories`、`artifacts`、`evidence_records`、`repositories` 的引用在同一
  Worker 事务迁到 `default`，失败整体回滚。
- 配置不接受顶层 `applications` 键（未知键 fail-closed）；Application 只通过 UI 与管理
  Operation 创建和管理。`targets[].application` 只能引用 `default` 或运行时已存在的
  slug，缺失时 fail-closed。
- v2 管理写面只受 Admin Token 与显式 `Idempotency-Key` 约束，在 `operations` 缺省/为空时
  仍可用；管理类型不属于 Tier 2 允许列表，写入 `allowed_operation_types` 属非法配置。v1
  读面不变，管理写返回稳定 `503 operations_disabled`。
- Repository `inactive` 仍在 scope：Tier 0 跳过，新 Tier 1/2 以 `repository_inactive`
  拒绝，已运行 Operation 跑完，可重新激活；仍由既有读 API 返回其 artifacts/evidence。
- 选择台是 8090 Web 平面的 `/scope` 模块（由 `python -m crl.api` 提供），与只读 API 共用
  单一监听；独立 8081 监听外壳已退役。选择台的只读 Provider inventory/resolve 是请求线程
  内具名有界例外，确认仍只入队 Operation。
- 候选不代表可信，不自动扩大运行时范围。
- 可选的"发现未知仓库"界面只读 Provider inventory（中性化为 `observed_repositories`），
  其发现结果不参与授权与确认。

## 3. "补全"与外部平台边界

CRL 可以生成或编排 Evidence，但不负责增强外部平台自身的证据生产能力。

属于产品范围：

- CRL Worker 对不可变 OCI Digest 执行 Syft/Trivy；
- CRL 对固定 Commit 获取只读源码快照后运行允许的分析器；
- 通过配置好的 Completion Provider 请求外部 CI 执行固定任务；
- 摄入用户或外部系统已经产生的 Evidence；
- 签署 CRL 自身生成的 Observation Manifest，并独立验证。

不属于核心范围：

- 安装或管理 CI Runner；
- 修改仓库工作流、分支保护、CODEOWNERS 或状态检查；
- 维护通用 `supply-chain-actions`；
- 为 Registry 增加扫描、SBOM 或签名能力；
- 构建应用软件或决定应用发布流程。

`supply-chain-actions`、Runner 镜像和测试应用是实验环境/集成示例，可以独立发布，但不得成为
CRL Core 的构建、运行或正确性依赖。

## 4. 核心、扩展和环境

| 分类 | 内容 |
| --- | --- |
| Core | 规范身份、原始 Evidence、对象存储、验证、关联、缺口、Operation、只读 API/UI、Signer（CRL 自身观测 attestation） |
| Operator tooling | 并入 8090 Web 平面的 `/scope` 选择台模块、Repository 候选、配置生成与人工评审辅助 |
| Built-in provider | Gitea、GitHub、通用 OCI Distribution、Harbor 的采集和传输实现 |
| Optional capability | 本地 Syft/Trivy、Harbor 原生摘要 |
| Provider extension | Harbor Project/Policy 管理（非 Core 授权前提）、Provider 深链、可选发现来源 `observed_repositories` |
| Example/integration | Gitea/Harbor Compose、Runner、Trivy Server、`supply-chain-actions`、测试应用 |
| Downstream | Promotion、Admission、部署授权、Runtime Security、Cyber-Resilience |

### 外部证据生产方与 CRL 的责任

CRL 从已有制品追溯源码，不派发外部构建或源码扫描，不轮询独立提交及 CI 运行。首次构建由外部 CI/CD 触发。

源码仓库及其 CI/CD 对外部 Provenance 的内容真实性、实际构建输入和签发权限负责。外部 SBOM、漏洞清单等同样由各自生产方负责。本地 Gitea 流水线仅供开发和联调，部署 CRL 无需运行该流水线。CRL Worker 对自身生成的观测继续承担采集与签发责任。

CRL 按管理员配置核验签名身份、原件完整性、制品绑定、声明结构和内部一致性。主源码 verified 表示通过这些检查的受信来源声明，不能证明 CRL 独立重建了构建过程，也不授予取源权限。下游系统自行决定采信与放行。

## 5. Policy 边界

核心允许实现 Evidence Trust/Assessment：某组证据是否完整、有效、满足指定验证规则。

Repository 被纳入管理只表示它及其不可变 Subject 接受观察和评估，不表示 Repository、
Tag 或 Artifact 可信。可信结论必须绑定到具体不可变 Subject、Evidence Set 和 Trust Policy；
不得把整个 Repository 标记为永久可信，也不得把"已摄入"或"已观察"解释为验证成功。

以下能力不属于当前核心产品合同：

- 将 observe 结论解释为发布授权；
- Candidate/Trusted/Quarantine 自动晋级；
- Kubernetes Admission；
- Registry Enforcement；
- 应用部署或运行时阻断。

这些能力未来可由独立 Enforcement Adapter 或下游系统消费 CRL 的只读结论实现。现有
`promotionAllowed=false` 语义继续保持。

生产环境的镜像准入由下游 Admission、Promotion 或部署策略决定，不属于 CRL Core。CRL 只
提供只读 Evidence、Verification 和 Assessment 事实，不直接允许、拒绝或阻断部署。

## 6. 管理范围与资产发现责任

- CRL 不承诺发现服务器配置范围之外的 Repository、Artifact 或其风险。范围外资产发现、
  Registry 卫生和异常监控由 Registry 及其安全运营责任方或其他资产发现系统承担。
- 对范围内的不可变 Subject，CRL 可以发现证据缺失、验证拒绝、Subject/Digest/来源绑定不一致、
  格式不支持、执行失败或不满足指定 Evidence/Trust Policy；这些结论不得在没有相应扫描证据和
  明确策略时被表述为"已判定恶意镜像"。
- 范围授权粒度为精确 Repository（规范 Repository URI）；Tag 只是动态别名，自动纳入不跨
  Repository，也不产生信任结论。管理员明确选择精确 Repository 后，CRL 持续跟踪该 Repository
  当前和未来的全部 tags 并把 tag 解析到完整 digest。
- 存在性为 `last_seen_at` + `present` / `absent` / `unknown`；**永不删除历史数据**；不提供
  可靠的删除判定；不使用 revision / seal / activation / snapshot_seq / 删除门语义。
- Tier 0 观察、Tier 1 discovery、Tier 2 completion 必须分离，不能因 Repository 纳入而无界
  自动执行补全；Tier 2 永远显式 Operation 门控。
- 配置辅助工具可以只读浏览 Provider inventory 并生成候选 desired state，但候选结果必须经过
  人工审批，并在 Worker 成功写入范围权威后才成为管理范围。
- Harbor 库存在 crl-core 中性化为 `observed_repositories`，仅作可选发现来源；全库 inventory、
  动态前缀自动纳入和范围外 Observation 是否建设仍需独立设计。

## 7. 多源含义

"多源"不是简单支持多个 Base URL，而是同时满足：

- 多 Provider：Gitea、GitHub、GitLab；Harbor、GHCR、通用 OCI Registry 等；
- 多 Evidence Source：Repository Attestation API、OCI Referrers、对象存储、离线导入；
- 多 Producer：平台扫描器、CI Builder、Registry 原生服务、第三方供应商；
- 多格式：in-toto、DSSE、SLSA、CycloneDX、SPDX、SARIF、Trivy JSON、VEX；
- 多信任域：平台签名、上游签名、供应商签名和未签名 Observation 并列存在。

首发 adapter 集合为 Harbor + generic OCI + Gitea + GitHub。任何一个 Provider 的私有字段、
能力或 UI 都不能成为核心 Evidence 正确性的隐式前提。

## 8. 产品成功标准

达到 GitHub Public Beta 至少需要：

1. Gitea+Harbor 与 GitHub+通用 OCI 两套真实组合通过同一核心合同；
2. 禁用全部 Provider-specific 管理扩展后，核心采集、验证和只读 API 仍可运行；
3. 给定 Commit 或 OCI Digest 可以查询完整来源、Evidence、Verification 和缺口；
4. 缺失证据不会被伪装为可信，执行错误不会被伪装为"零发现"；
5. 核心 Schema、API、配置、Capability 和错误码有版本兼容规则；
6. 发布制品带 SBOM、Provenance、签名和可复核 Digest；
7. 生产发布阻断项已关闭，备份恢复和升级路径经过验证；
8. 仓库级范围权威可用；范围内仓库存在性三态稳定；历史数据不因观察失败或 Provider 删除而丢失。

---
