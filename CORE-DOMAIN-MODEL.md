# 核心领域模型

状态：crl-core 产品合同。

## 1. 模型原则

CRL 核心模型表达软件 Subject、标准 Evidence、可信关联和验证事实。Provider API 响应、
Harbor/Gitea 私有 ID、Tag、页面链接和扫描摘要只是来源数据或显示信息。

标准原始 Evidence 是事实层；SQLite、搜索结果、Evidence Profile 和 UI 是可重建投影。

## 2. 核心对象

### Application

人类可读的逻辑软件系统，用于组织 Repository 和 Artifact。Application 不是信任主键。
新 Application 的稳定 key 是简单逻辑名（`[A-Za-z0-9][A-Za-z0-9._-]*`，1–128 字符，按字面
唯一、不可改名、无昵称）；`default` 是系统保留项，不可创建/删除/改名。旧 O2 形态 key
（`authority/path`）作为 legacy 保留，可读、可分配、可删除但不能新建。key 只是分组标签，
不参与授权、Artifact 身份或信任判断。删除非 default Application 会把 scope、Artifact、
Evidence 与源码仓引用迁移到 `default`；配置不接受顶层 `applications` 键，Application
只由 UI 与管理 Operation 创建和管理。

### SourceRepository

使用规范 Repository URI 标识源码位置。Provider 私有 repository ID 只能作为 Adapter 外部引用。
SourceRepository 出现在显式管理范围内只表示 CRL 获准对其 Subject 执行相应观察和评估，
不是信任结论。

### OciRepositoryScope

OCI 侧 Repository 级授权对象，与 `SourceRepository`（源码位置）分离定义，不得复用其名。
稳定身份为规范 registry origin + 规范 repository path（大小写敏感精确）。它出现在管理范围
只表示 CRL 获准持续观察该 Repository 的 tags 并解析 digest，不是信任结论。Tag 只是其下的
动态别名，不是授权键。Scope 行另有生命周期状态 `active`/`inactive`：`inactive` 不移除
scope 成员资格，只跳过 Tier 0 并拒绝新的 Tier 1/2；已运行 Operation 跑完，可重新激活，
既有 artifacts/evidence 读可见性不变。

### RepositoryExistence

Repository 与其中对象的可观察存在性分类，由 `last_seen_at` 与三态 `present` / `absent` /
`unknown` 表达：

- `present`：出现在该 Repository 最近一次成功观察结果中；
- `absent`：此后确实有过一次成功观察，且该结果不含它；
- `unknown`：从未观察或无可用基线。

它不提供删除判定，不含 `deleted` 语义。对象级与 Repository 级"从未观察"的精确定义由
schema 基线冻结；在本模型中 `unknown` 统一表示"从未观察或无可用基线"。

### TagObservation（只追加）

Repository 下 tag→digest 的观测记录，只追加、不删除，包含仓库、tag、digest、观测时间、
来源 run 与 complete/partial。当前 tag→digest 集合是可重建投影；观察历史不产生信任结论。
它不得引入 snapshot_seq、删除门或因果单调权威快照语义。

### SourceRevision

由 Repository URI + 完整 Commit SHA 标识。Branch、Ref 和作者时间是可变或显示属性。

### BuildRun

表达 CI Provider、Run/Job/Attempt 与 SourceRevision 的关系。只有可信 Provenance 或受控构建
结果才能把 BuildRun 与 Artifact 关联。

### Artifact

由规范 OCI Repository URI + 完整 Digest 标识。OCI Index 与平台 Manifest 是不同 Subject；
Tag 只是别名。未来可扩展非 OCI Artifact，但不能把可移动名称当作身份。原始 media type
必须诚实保存和展示，不得改写或冒充；Artifact 格式解析能力与 Evidence/Verification
能力独立声明，成功摄入不等于通过验证或获得信任结论（"宽接入、严信任"）。

### RawEvidenceObject

内容寻址保存的原始 Statement、Bundle、SBOM、扫描报告或 Descriptor。核心属性包括内容
SHA-256、Media Type、大小和存储 URI。

### EvidenceRecord

Raw Evidence 的最小索引，回答 Subject、Predicate Type、Producer、Envelope、Discovery
Method、内容位置和观察时间。它不替代原始 Evidence。

### ProviderObservation

来自 Provider 的摘要或存在性事实，例如 Harbor 漏洞摘要、Accessory、Tag 和 Registry
Presence。Observation 可以用于导航和数据质量，但未经标准化与验证不得冒充 Evidence。

### VerificationRecord

一次独立验证的结果，必须记录验证类型、Verifier、Trust Anchor/Policy Digest、目标身份、
时间和稳定状态。固定策略验证与 Vendor Signature 验证不得混合。

### SourceArtifactLink

Commit 与 Artifact Digest 的关系。`verified` 只能来自受信任 Provenance、Evidence Manifest
或经过完整交叉校验的构建结果；显示 hint 不得升级为 verified。

### ArtifactOrigin / OriginPath

表达 `platform-built`、上游 Registry presence、供应商签名等来源路径。Origin 是可解释的
验证投影，不是 Policy Allow 或部署授权。

### EvidenceProfile

对某一不可变 Subject 在指定时间和规则下的 Evidence 完整性投影。它必须说明缺失、过期、
无效、被拒绝、执行错误和不可补全项，且可由原始事实重新计算。

### Operation / Batch

所有写操作、补全、验证或同步请求的异步审计单位。Operation 成功表示执行合同完成，不自动
表示生成的 Evidence 已验证。Batch 只编排既有单项 Operation。

### CrlObservationAttestation

CRL 对自身生成的观测用独立 Signer 生成的 attestation。它是发布面组成部分；签名审计不重写
原始 Evidence 状态，也不等于 Provenance。

## 3. 身份规则

| 对象 | 稳定身份 |
| --- | --- |
| SourceRepository | 规范 Repository URI |
| OciRepositoryScope | 规范 registry origin + 规范 repository path |
| TagObservation | Repository URI + tag + digest + 观测时间 + 来源 run（只追加） |
| SourceRevision | Repository URI + 完整 Commit SHA |
| BuildRun | Provider + Repository URI + Run ID + Attempt |
| OCI Artifact | OCI Repository URI + `sha256:<64hex>` + 可选平台 |
| Raw Evidence | 内容 SHA-256 |
| EvidenceRecord | Subject + Predicate + Producer + Statement SHA-256 |
| Verification | 验证类型 + 目标 + Trust Anchor + 时间/记录 ID |
| Operation | CRL 生成的随机稳定 ID + 幂等请求摘要 |

不得使用 Tag、Branch、Commit 前缀、Workflow 名称或 Provider 私有 ID 代替上述身份。

## 4. 状态分离

以下问题必须分别回答：

1. Subject 是否位于当前显式授权的仓库级管理范围；
2. 是否观察到 Provider 数据；
3. 是否发现格式正确的 Evidence；
4. Evidence Subject 和内容是否一致；
5. 密码学验证是否成功；
6. Trust Policy 是否接受签名身份；
7. Evidence Profile 是否完整、新鲜；
8. Operation 是否成功执行；
9. 下游是否允许发布或部署。

一个状态不能隐式推导另一个状态。尤其：

- Accessory 存在不等于 Evidence verified；
- 位于管理范围不等于 Repository 或 Artifact 可信；
- 签名存在不等于签名可信；
- Verifier execution error 不等于 rejected；
- CRL Observation Attestation 不等于 Provenance；
- Evidence 完整不等于部署授权；
- `allow` 的观察结论不等于 Promotion；
- `unsupported`、`unverified`、`missing`、`not-applicable` 不得记为验证成功；
- 存在性 `unknown` 不等于 `absent`；从未观察不等于已删除。

## 5. 核心与 Adapter 数据边界

Adapter 负责把 Provider 响应转换为规范候选对象，并保留必要的外部引用。Core 负责：

- 规范身份与类型验证；
- 原始对象摘要和持久化；
- Subject、Predicate 和签名验证；
- 去重、关联、状态投影和 API；
- 不依赖 Provider 名称的 Evidence Profile。

Provider-specific 字段不得进入核心唯一键、跨对象外键、公共枚举或策略判断。若公共 API 需要
暴露外部信息，应放入明确的 `provider`/`externalLink` 扩展对象，并经过 Origin 校验。

Adapter 的 Base URL、Origin、Credential selector、Header 和重定向策略只来自服务端固定配置，
客户端不可覆盖；Provider 原生枚举只能作为可选发现来源，不得参与授权或确认。

## 6. 扩展规则

新增 Subject、Evidence 格式或 Provider 时：

- 优先复用标准 URI、Digest、Predicate 和 Media Type；
- 原始格式保持不变，投影只增加最小稳定字段；
- 未知 Predicate 可以保存和审计，但不能伪装成已理解的 Evidence 类型；
- Schema 新字段必须向后兼容或显式升级版本；
- 第二个实现出现前不为假想差异增加核心抽象。
