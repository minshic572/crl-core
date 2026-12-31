# A1.5 应用代码分析证据

[专项路线](EXTENSIBLE-EVIDENCE-ANALYSIS.md#p0-制品应用代码审计) · [样本](ARTIFACT-ANALYSIS-SAMPLES.md) · [工具比较](ARTIFACT-ANALYSIS-TOOL-SELECTION.md)

**首期本地采用 Bandit，回答实际交付的 Python 应用源码中有哪些值得复核的风险用法，以及检查覆盖了哪些文件。** 结果不证明漏洞可利用或制品安全。Syft 和 Trivy 继续分别承担 SBOM 生成和组件漏洞扫描。Bandit 作为本地参考实现，可独立开发和测试。

本文约定分析报告的含义和后续实现验收条件。A1.6 只约定本地模块接口和独立验收方式，远程调用与二次复核不在本期范围。不修改现有 API、数据库、UI、签验规则或 L3。

## 选型与范围

A1.4 使用 Bandit 1.9.4 与 Semgrep CE 1.190.0 加 11 条本地规则。三份业务制品共 42 个候选文件，按内容去重为 30 份。两工具各产生 19 条发现，按工具内文件内容、行号和类别去重后各 14 条。按实验复核标签，其中低危有效 5 条、误报 7 条、待确认 2 条。结果只代表这组样本，无法估计召回率。

三份业务样本单次运行时间合计约 0.66 秒和 2.75 秒，峰值 RSS 分别为 36–47 和 196–211 MiB。Bandit 自带规则且能报告本次语法失败，维护成本更低。它对合成负例也给出 3 条提示，须保留复核环节。Semgrep 留作多语言或自定义规则有明确增量时的备选。

- 输入限定已授权仓库、不可变摘要和实际平台的合并文件系统。只静态读取显式选中的应用 Python 源文件，包含共享代码。依赖、标准库和字节码分别记作排除项。归属不明的文件记录限制，不推断为自研。
- 选择清单在解析前冻结。无法读取、超限、语法错误或未实际处理的目标不能从分母中消失。A1.2 的 42 个可解析文件是回归基准，生产环境须另核对全部候选。无法完成识别时不能声称无适用输入。
- 固定工具、规则与选择策略版本。工具运行不导入应用、不执行制品代码、不接受镜像自带配置。所有安全级别及置信度的发现均保留，另记忽略和排除策略。禁止将源码发送给外部模型。

## 报告语义

| 层次 | 必要信息及约束 |
| --- | --- |
| 主体 | 规范 OCI 仓库 URI、完整根摘要、平台、实际扫描的 Manifest 摘要。索引须核对子清单关系，单镜像两摘要相同 |
| 来源 | 生产者、实际工具与版本、规则及配置摘要、选择策略、起止时间。生产者由 CRL 按执行路径及认证身份核对，不能只信报告自述 |
| 覆盖 | 选择清单摘要、应检查数、送检数、成功检查数、出错数、跳过数、排除及限制。清单关联文件代号、内容摘要和逐文件状态，保留可核对的受控引用 |
| 发现 | 工具规则 ID、工具原始严重度与置信度、文件代号、起止行。可附 CWE。不同制品分别保留引用，不能只按起始行合并跨工具发现 |
| 复核（后续） | 通过报告摘要和发现引用关联意见，保留工具原判。本期 Provider 无需输出复核结论 |

本地由 Worker 生成脱敏 Statement，以它作为可保存和签名的原件。工具临时 JSON 可能含源码，禁止直接入库、入日志或作为附件。只允许白名单字段，排除源码、匹配原文、任意消息、绝对路径和凭据。外部生产者须在签名前满足保存要求，不合规原件拒收。

沿用[领域模型](../CORE-DOMAIN-MODEL.md#rawevidenceobject)的内容寻址和证据身份。仅 CRL 自产且发现方式匹配的观测进入 E2 本地应用组。远程结果保留独立生产者和原件，另行验证来源及主体，不能借用 CRL 签名。相同字段、相同谓词或任务完成都不授予可信状态。新报告不自动成为基础组必需项。

## 结果判断与验收

执行状态、覆盖状态和发现列表独立。以下为分析语义，不新增 Operation 枚举。覆盖完整仅指声明范围。正常完成且有发现仍属成功，结合工具退出语义、有效报告与文件清单判定。

| 用例 | 期望结果 |
| --- | --- |
| 识别完成，无适用文件 | 工具未执行，覆盖不适用，发现数未知。记录选择原因，不能显示零风险 |
| 应检查 2 个文件，均送检且成功，发现列表为空 | 完整覆盖，允许显示“检查范围内零发现” |
| 应检查 2 个文件，均列为已扫描，1 个解析错误 | 部分覆盖，成功 1、错误 1。保留另一文件的发现，不能报完整 |
| 应检查 3 个文件，1 个成功、1 个读取失败、1 个超限 | 送检 1 个，覆盖 1/3，出错 1、跳过 1 |
| 识别不充分，未选中任何文件 | 不启动工具，覆盖未知，不能判为不适用 |
| 全部目标失败或跳过 | 覆盖为零，说明原因，不能用空列表表示已完成检查 |
| 工具超时、报告损坏或清单不可核对 | 记录失败，覆盖未知，发现数未知。不生成成功报告，不把旧结果当成本次结果 |
| 已有发现或待确认事项 | 保留全部工具发现。待确认不计作已证实，不要求实现复核流程 |
| 仓库、摘要、平台、签名身份不匹配或引用越界 | 拒绝作为当前有效证据，不替换其他来源的报告 |
| 独立测试 | 使用合成工作区和清单，无需网络、数据库或模型即可验证 Provider。基础组、L3、现有补全与 UI 保持原行为 |

核心按冻结清单分两步核对。

1. 应检查集合 `required_ids` 是覆盖分母。送检集合 `selected_ids` 是其中可交给工具的子集。仅对送检集合核对 Provider 返回值，出错优先于工具的已扫描标记。应检查但未送检的文件由核心按逐文件原因补记，读取失败计出错，超限计跳过。每个代号只计一次。清单中的未送检总数包含这些项，不能再从覆盖分母扣除。
2. 可对账时，成功、出错、跳过互斥，合计等于应检查数。只有应检查数大于零、全部成功且 `scope_limitations` 为空才是完整覆盖。应检查集合为空时，只有确认识别完成且无范围限制才为不适用，否则覆盖未知。失败或不适用时不要把未知发现数编码成 0。

清单保留入口缺失、未能解析启动命令等识别限制，即使通过常规目录找到了其他文件。所有未知归属均留痕，只有归属未知的非空、受支持 Python 源码候选影响本期覆盖。

### 本地结果入口

在准备好的工作区中调用 `assess_bandit`。核心对已核对摘要的送检副本用 Worker Python 独立解析 AST，不执行应用代码。解析进程与扫描共享截止时间。解析失败计入错误，文件头读取失败的应检查项阻止完整覆盖。解析器版本与应用目标版本可能不同，解析失败只说明本次检查受限。

`coverage.status` 取 `complete`、`partial`、`zero`、`not_applicable` 或 `unknown`。只有 `complete` 且 `findings == []` 才能宣称声明范围内零发现。部分覆盖的空列表仅描述成功检查的子集。无成功检查时发现为 null。无法对账时只返回失败原因和未知覆盖。排除计数只包含应检查集合之外的文件。

### A4.4 生成边界

Worker 内部入口 `generate_bandit_evidence` 在同一个 `prepare_image` 上下文中识别、选择、检查和生成。调用者不能传入独立报告或指定子清单。沿用 in-toto Statement v1 主体格式，`name` 为规范 OCI URI 去掉 `oci://`，`digest.sha256` 为根摘要的十六进制值。实际平台及扫描清单写入 predicate。时间覆盖本地检查，使用 UTC。

仅正常完成且至少成功检查一个文件时返回未签名 Statement 的 UTF-8 字节和对应 SHA-256。其余情况保留执行状态、覆盖与错误，准备阶段异常沿用工作区错误语义。逐文件列表仅包含应检查项，读取失败时内容摘要为 null。代号按冻结清单解释，可按同一不可变镜像和选择策略重建并核对清单摘要。生成结果另附受控文件索引，与 Statement 分离，不进入原件字节或摘要。A4.4 不写数据库或对象库，不授予验证状态。

### A4.5 重试与追溯

- 每次调用重新校验 Scope、拉取不可变输入并建立独立工作区。超时、报告无效或取消授权后不能沿用上一次成功原件。调用方决定何时重试，A4 没有新增自动重试或持久化任务。
- 相同输入、工具、配置和起止时间应产生相同字节。真实重跑保留本次时间，原件摘要可以不同。比较复跑结果时单独核对时间，再比较其余内容。重复的工具发现按原顺序保留。
- 追溯时先核对原件 SHA-256，再按主体仓库和根摘要重新准备指定平台，核对子清单摘要。按记录的策略重建清单并匹配 `coverage.manifestSha256` 后，才能用发现中的文件代号定位清单条目，核对文件内容摘要、检查状态和行号。文件代号仅在对应清单内有效。只改排除文件也会影响清单摘要。
- 追溯依赖原镜像仍可读取及相应版本的选择策略可用。原件不包含文件路径、源码或工具原始输出。缺少输入或摘要不符时无法完成复核，不能改用同名 Tag 的最新镜像。A5.2 起分析层可另附受控文件索引作为独立派生元数据绑定 Evidence；签名原件本身仍不包含路径。

### A5.1–A5.2 Worker 内部录入

`Worker.analyze_and_record_application` 使用服务端的 v2 文档、凭据解析器、工作目录和受控工具路径。只在 Worker 内调用，不能把可执行文件路径开放为 HTTP 或任务参数。调用方传入制品身份和目标平台，不能提交预制的 AnalysisOutcome、报告或子清单。单独调用 A4 生成入口仍只返回内存结果。

Worker 在授权检查后打开一次镜像工作区。A4 从该工作区冻结选择清单，按文件代号核对 Provider 输出，并从同一份规范化结果生成原件、摘要信息和内容哈希。Worker 用任务主体及实际解析的镜像核对生成记录，检查原件字节和对象库读回结果，事务内再检查授权、当前成员并排入应用组签名任务。正常情况下仅扫描一次。受信任的生成代码和服务端工具配置属于本地边界，这条路径不能用于接收外部生产者报告。

A5.2 起，分析层随生成结果返回受控文件索引（文件代号、规范化镜像内相对路径和内容摘要，仅覆盖原件发布的应检查文件），与签名原件分离。Worker 在写入 Evidence 的同一事务内将索引写入 `application_analysis_file_index`，按 `evidence_id`、`statement_sha256`、`coverage.manifestSha256` 及原件 `files`（代号、摘要）核对绑定，不一致时回滚。索引不改变 Statement 字节或摘要，不进入 `summary_json`、日志、错误或工具原始输出，不参与签名、验证、L3、Assessment Gap 或可信判定。Evidence 内容读取仅在绑定完全匹配时返回可选 `path`，否则仍只显示文件代号。

签名任务成功后，在 Evidence completion 的逐证据列表中找到 predicate 为 `application` 的当前成员，点击 **Verify**。验证材料按该成员所属的应用观测组获取。验证成功后可通过 **Re-verify** 再次验证。历史成员不使用当前签名清单，默认组和 L3 不变。

### 单制品补全

在 Artifacts → Evidence completion → Evidence completion operations 中，漏洞扫描之后显示 **Analyze application code (Bandit)**。沿用 Run、再次运行、任务状态轮询和完成后刷新。缺少报告时推荐执行。存在报告时可重新分析，历史原件保留。任务成功表示原件已记录并已安排独立签名；签名和成员验证状态分别计算。批量补全不触发此操作。

启用条件：

- 应用迁移 007，扩展 operations 类型并保留原队列。API 和 Worker 使用同一份 v2 配置。在现有 `operations.allowed_operation_types` 中添加 `analyze-artifact-application`，同时启用 `attest-crl-observation`、`allow_tool_operations`、签名和验证服务。保留原有类型。新操作默认关闭。
- Worker 环境安装 Bandit 1.9.4，默认使用 `/usr/local/bin/bandit`。可由部署者用 `CRL_BANDIT_EXECUTABLE` 指定受控绝对路径，确保工具运行环境和网络隔离符合 A4 要求。API 不探测 Worker 文件系统。
- 使用管理员令牌，目标仓库须在有效 Scope 内。分析期间失去任务租约时禁止提交证据和签名任务。
- Worker 按根摘要读取 OCI 元数据。单镜像从 Image Config 确认平台，并校验已有的平台信息。索引排除明确标注为 `vnd.docker.reference.type=attestation-manifest` 的证明清单，仅接受唯一可确定平台的子镜像，并核对子清单与配置。未标注的未知平台不能直接忽略。多个候选返回 `analysis_platform_ambiguous`，无法确定时返回 `analysis_platform_unknown`，不猜测宿主机平台。

## 脱敏示例

合成的本地报告内容示意，摘要均为示例值。展示部分覆盖时保留一条工具发现，不包含签名、传输字段或复核意见。

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "registry.example.org/team/service",
      "digest": {
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      }
    }
  ],
  "predicateType": "https://cyberresilience.local/attestations/application-analysis/v1",
  "predicate": {
    "platform": "linux/arm64",
    "manifestDigest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "producer": "crl-observation",
    "tool": {
      "name": "bandit",
      "version": "1.9.4"
    },
    "rulesAndConfigSha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "selectionPolicy": "python-application-v1",
    "startedAt": "2026-01-01T00:00:00Z",
    "finishedAt": "2026-01-01T00:00:02Z",
    "execution": "completed",
    "coverage": {
      "status": "partial",
      "manifestSha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "required": 2,
      "selected": 2,
      "checked": 1,
      "errors": 1,
      "skipped": 0,
      "excluded": {
        "python_bytecode": 1
      },
      "limitations": [
        {
          "file": "F2",
          "reason": "parse_error"
        }
      ]
    },
    "findings": [
      {
        "ruleId": "B110",
        "severity": "LOW",
        "confidence": "HIGH",
        "file": "F1",
        "startLine": 12,
        "endLine": 13
      }
    ],
    "files": [
      {
        "file": "F1",
        "status": "checked",
        "sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
      },
      {
        "file": "F2",
        "status": "error",
        "sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
      }
    ]
  }
}
```
