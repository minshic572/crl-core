# 术语表

状态：面向贡献者的公开术语说明；与 `CORE-DOMAIN-MODEL.md` / `PRODUCT-SCOPE.md` 冲突时以
合同为准。

## 身份与范围

| 术语 | 含义 |
| --- | --- |
| Subject | 被证据描述或验证的不可变对象，如 Commit、OCI Digest 或 Artifact |
| Artifact | 由规范 OCI Repository URI + 完整 Digest 标识的制品；Tag 只是别名 |
| Repository URI | 规范 `oci://<authority>/<path>` 形式的仓库身份 |
| SourceRevision | Repository URI + 完整 Commit SHA；Branch/Ref 只是可变显示属性 |
| Scope / `scope_repositories` | 仓库级授权集合，唯一授权权威；纳入管理不等于信任 |
| `unknown` / `absent` / `present` | Repository/对象存在性三态；`unknown` ≠ `absent` |
| Confirmation | Tier 0 对范围内已知仓库的标准 OCI `tags/list` + tag→digest 确认 |
| Discovery | 对注册表未知仓库的 Provider 原生枚举，仅作可选只读发现来源 |

## 证据与验证

| 术语 | 含义 |
| --- | --- |
| RawEvidenceObject | 内容寻址保存的原始 Statement/Bundle/SBOM/报告/Descriptor（SHA-256） |
| EvidenceRecord | 原始 Evidence 的最小索引：Subject、Predicate、Producer、发现方式、内容位置与观测时间 |
| Producer | 生成证据的责任主体（例如扫描器、CI Builder、Registry 或 `crl-observation`） |
| Provider | 提供数据来源的平台（Gitea、GitHub、Harbor、通用 OCI Registry 等） |
| Observation / ProviderObservation | Provider 摘要或 CRL 观测事实；未经标准化/验证不冒充 Evidence |
| CRL Observation | CRL 生成的观测证据（当前为 CycloneDX SBOM 与漏洞报告，producer=`crl-observation`） |
| CRL Observation Manifest | CRL 对当前观测证据集合生成并签名的清单；当前覆盖 SBOM + 漏洞两类观测 |
| Attestation | 对清单或证据的签名声明；CRL Observation Attestation 不等于 Build Provenance |
| Per-evidence Verification | 以单条证据为信任单位的验证；`verify-evidence` 写 `verified`/`rejected`/`execution_error` 记录 |
| External bundle | 对非 CRL 生成的外部证据执行逐证据验证的请求类型 |
| fixed-policy verification | 历史上 artifact 级、由 legacy Verifier `/v1/verify` 产生的固定策略记录；现为兼容/历史面 |
| Trust Policy | 描述验证要求与信任锚的策略；当前逐证据路径使用精确 Signer/Verifier/策略 basis |
| Evidence Gap / Profile | 对不可变 Subject 在指定规则下缺失、无效、拒绝、执行错误、过期与可补全项的只读投影 |
| Origin / SourceArtifactLink | Artifact 来源路径与 Commit↔Digest 关系；仅经可信证据/交叉校验升级为 verified |

## 运行与操作

| 术语 | 含义 |
| --- | --- |
| Operation | 所有写操作、补全、验证或同步请求的异步审计单位；成功不自动表示生成的 Evidence 已验证 |
| Tier 0 / Tier 1 / Tier 2 | 观察确认 / 证据发现 / 受控补全；Tier 2 必须由显式 Operation 门控 |
| Batch | 只编排既有单项 Operation 的批量执行单位 |
| Worker | 唯一执行 Operation、扫描、签名、验证与业务写入的角色 |
| `/scope` 选择台 | 8090 下的 Scope 配置辅助模块；只读 inventory/resolve 在请求线程有界执行，确认只入队 Operation |
| Application | Repository 的逻辑分组标签（当前简单名，legacy O2 路径名兼容）；不参与授权或信任 |
| Assessment | 对证据/验证/策略事实的只读、多维、可追溯投影；本仓库当前未提供统一最终 Assessment API |

## 读面口径说明

- `evidence.candidateCount` 是后端 external evidence 候选身份数；当前包含 CRL 观测证据行，
  UI 会在 External evidence 中隐藏与成员重复的 CRL 观测候选并明确提示，CRL 观测成员仍显示在
  Members 区域。
- `verifiedEvidenceCount` / `verifiedEvidenceSetDigest` 是当前逐证据身份集合的聚合；manifest
  verified 与成员逐条 verified 分开表达，不互相冒充。
- 任何单一字段/状态都不能跨层推导下游放行；`promotionAllowed=false` 表示 CRL 核心不授予
  部署/晋级授权。
