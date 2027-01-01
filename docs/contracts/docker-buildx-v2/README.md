# CRL Docker Buildx v2 主源码声明

P1.1.2 定义自有 CI/CD 的签发规则。适用于从一个应用仓库的干净检出构建并推送 OCI 制品的受控作业。其他 Git 依赖可以参与构建。多主仓库拼装、无法追溯的本地上下文不适用。隔离联调见[实测记录](#5-隔离联调)。本规范不授予取源权限。

[完整样例](statement.json)是未签名的合成 Statement。构建类型标识为 `https://cyberresilience.local/buildtypes/docker-buildx/v2`。v2 属于 CRL 构建模板版本，沿用 [SLSA Provenance v1](https://slsa.dev/spec/v1.2/build-provenance)。in-toto 外层沿用 CRL 解析器支持的 Statement v1 和 v0.1，样例采用 v1，实测 Cosign 3.1.2 输出 v0.1。保留 v1 原件和既有验证语义；不得通过替换 buildType 把旧声明升级为 v2。

## 1. 谁提供哪些数据

| 字段 | 签发要求 |
| --- | --- |
| `externalParameters.source.repository` | 必填。主应用仓库的规范 HTTP(S) URI，须与平台确认的 checkout 来源一致。按服务端已配置来源和 [P1.1 路径规则](../../../crl/source_trace.py) 校验。去掉末尾斜杠和 Git 的 .git 后缀，拒绝凭据、查询串、片段及路径跳转。禁止按同名仓库猜测别名 |
| `source.ref` | 仅在调用方指定分支或标签时记录完整 ref，供追溯触发输入。精确提交以实际检出为准 |
| `externalParameters.context`、`dockerfile`、`platforms` | 必填。前两项相对主仓库根目录，context 可为点号。路径解析后必须留在同一快照中。平台为非空、无重复的实际请求列表，格式 os/arch 或 os/arch/variant |
| `resolvedDependencies` | 主仓库恰好一项，uri 与 source.repository 逐字一致，digest.gitCommit 为实测的完整 40 或 64 位小写十六进制提交。其他仓库按各自实际版本单独记录，数组无顺序语义。输出前合并完全相同的依赖 |
| `subject` | 每份声明只绑定本次推送的一个对象。name 为 registry/路径，不带 oci://、Tag 或 Digest，digest.sha256 为 64 位小写十六进制。索引与平台清单分别绑定 |
| `runDetails` | builder.id 由受控平台固定。可用时 metadata.invocationId 使用真实 runId/正整数重试序号；信息不全时省略，不猜测 attempt |
| `internalParameters` | 可省略。可记录 sourceTree、dockerfileSha256 等平台实测信息，不参与主源码定位 |

首期 externalParameters 只支持表中输入。扩展输入需先定义构建语义，不能静默丢弃影响构建的参数。不得写入密钥、原始环境变量或含凭据的远端地址。

## 2. 签发步骤

1. 受控作业从平台事件和受信任的 checkout 步骤取得仓库与本次确切提交。核对 checkout 的真实来源和 `HEAD^{commit}`，包括实际构建合并提交的情形。不能单靠工作区可改写的 remote、流水线变量或事后查询分支头。
2. 从该提交准备隔离、不可被后续步骤修改的构建快照，确认上下文和 Dockerfile 来自该快照。排除未跟踪、被忽略或构建前被改写的额外输入。无法排除时停止签发。固定其他构建输入，例如样例中工具仓库的提交。
3. 将该上下文、Dockerfile 和平台列表交给受控 Buildx 作业，推送至指定 OCI 仓库。从本次成功的推送结果读取根摘要，并按摘要核对目标仓库中的对象。不得通过重新解析 Tag 补填摘要。
4. 平台在同一次运行中组装声明，按第 1 节核对唯一主仓库依赖、提交与输出。任何不一致、缺项或输入无法核实均不签发、不发布 v2，并报告原因。受控签名步骤只签核对过的 Statement，沿用现有可验证的外部 Bundle 发布路径。业务代码不可提交任意待签内容。

## 3. 消费端信任边界

P1.1.3 先复用[当前逐证据验证依据](../../../crl/per_evidence_verification.py)，再检查服务端明确允许的签名身份、builder.id 和 buildType 组合。身份来自当前验证结果的 signerId 和 publicKeySha256，策略摘要与信任锚须仍匹配。样例 builder.id 仅作示范，不默认受信。若多个不受控作业可使用同一签名身份自行填写 builder.id，该身份不得用于主源码确认。

只在同一已验证 Statement 内按主仓库精确匹配提交。按 [P1.1.1](../../SOURCE-EVIDENCE-INVENTORY.md#p111-主源码识别规则) 处理重复、冲突和验证失效。未识别模板或未获角色授权时保留合格候选。签名验证通过不代表取得代码读取权限。

## 4. 验收样例

以下为新增合成夹具。F 使用 [statement.json](statement.json)，假设平台确认的主仓库为 team/app，实际提交为 40 个 a，推送摘要为 64 个 1，来源为 https://git.example。每行独立改变 F。拒签表示新 v2 签名数和发布数均为 0。

| 断言 | 夹具或输入 | 期望值 | 真理源 |
| --- | --- | --- | --- |
| 主仓库在第二项 | F，工具依赖在前 | 签发 1 份，主仓库 team/app，提交为 40 个 a | §1、§2 |
| checkout 错仓 | 实际检出 team/tools，声明仍为 team/app | 拒签 | §2.1 |
| checkout 错版 | 实际 HEAD 为 40 个 b，声明仍为 40 个 a | 拒签 | §2.1 |
| 上下文被替换 | 提交未变，构建前替换 Dockerfile | 拒签 | §2.2 |
| 主仓库无匹配 | 删除第二项依赖 | 拒签 | §1 |
| 同仓多提交 | 增加 team/app 对应 40 个 b 的依赖 | 拒签 | §1 |
| 输出漂移 | 本次推送摘要为 64 个 2，声明沿用 64 个 1 | 拒签 | §2.3 |
| 角色越权 | 签名有效，服务端未允许该 signer 与 builder 组合 | 仅 candidate，无 Git 请求 | §3 |

## 5. 隔离联调

本机 Gitea 的两个仓库均使用测试分支 `crl-v2-lrg917`，主分支保持不变。测试模板限定了本次输入和输出，仅用于复现，不直接合并。

| 核对项 | 实测值 |
| --- | --- |
| platform/supply-chain-actions | `e4e16f5d5574519e5c0b550a1e3c33530486e0b0` |
| admin/target-v3-cicd | `9d1d6f2679e5b0706ff1bba8b5afc21513b58de4` |
| Gitea | Run 165，Task 167，检出、应用检查、构建签发、输出均成功 |
| Harbor | `harbor.crl:5080/target-v3-cicd/provenance-v2-lrg917`，linux/arm64，仅标签 `sha-9d1d6f2679e5` |
| 镜像 | `sha256:3baffa837f54ad42a04faf69558305725b00831d3306f9c84d5a0f6b1895dbd8` |
| Provenance Bundle | `sha256:aba89a92c210127651065021f9f3930ce476658e4259d59419350dc642117edf` |
| 测试 builder.id | `https://cyberresilience.local/builders/gitea/isolated-lrg917` |

按镜像摘要验签，并核对 Harbor 原始 Bundle 与验签结果中的 DSSE 内容一致。CRL 验证服务的逐证据验签函数离线通过，策略摘要、签名身份、公钥 SPKI 摘要和信任锚与本机配置一致。沿用本地公钥模式，未验证透明日志。运行记录、源码提交、镜像 revision、Git 树与 Dockerfile 摘要核对通过。

原件通过 CRL 的依赖提取和主源码解析。修复前仅因外层 v0.1 返回 invalid_declaration。修复后，默认返回 candidate，隔离回放显式指定测试构建者后返回 verified，命中上表的应用提交。未把测试仓库纳入常驻实例 Scope，未通过常驻 Worker 写入验证记录。

**外部生产方责任。** 本次作业可向签名服务提交 predicate。当前服务对请求集合及证据清单的检查无法独立证明主仓库的来源。签名权限隔离由外部 CI/CD 维护者负责。管理员决定是否信任该组合，默认关闭。此项不阻断 P1.1.3 收口。
