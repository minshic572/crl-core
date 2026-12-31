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
| 覆盖 | 选择清单摘要、选中数、成功检查数、出错数、跳过数、排除及限制。清单关联文件代号、内容摘要和逐文件状态，保留可核对的受控引用 |
| 发现 | 工具规则 ID、工具原始严重度与置信度、文件代号、起止行。可附 CWE。不同制品分别保留引用，不能只按起始行合并跨工具发现 |
| 复核（后续） | 通过报告摘要和发现引用关联意见，保留工具原判。本期 Provider 无需输出复核结论 |

本地由 Worker 生成脱敏 Statement，以它作为可保存和签名的原件。工具临时 JSON 可能含源码，禁止直接入库、入日志或作为附件。只允许白名单字段，排除源码、匹配原文、任意消息、绝对路径和凭据。外部生产者须在签名前满足保存要求，不合规原件拒收。

沿用[领域模型](../CORE-DOMAIN-MODEL.md#rawevidenceobject)的内容寻址和证据身份。仅 CRL 自产且发现方式匹配的观测进入 E2 本地应用组。远程结果保留独立生产者和原件，另行验证来源及主体，不能借用 CRL 签名。相同字段、相同谓词或任务完成都不授予可信状态。新报告不自动成为基础组必需项。

## 结果判断与验收

执行状态、覆盖状态和发现列表独立。以下为分析语义，不新增 Operation 枚举。覆盖完整仅指声明范围。正常完成且有发现仍属成功，结合工具退出语义、有效报告与文件清单判定。

| 用例 | 期望结果 |
| --- | --- |
| 识别完成，无适用文件 | 工具未执行，覆盖不适用，发现数未知。记录选择原因，不能显示零风险 |
| 选择 2 个文件，均成功，发现列表为空 | 完整覆盖，允许显示“检查范围内零发现” |
| 选择 2 个文件，均列为已扫描，1 个解析错误 | 部分覆盖，成功 1、错误 1。保留另一文件的发现，不能报完整 |
| 全部目标失败或跳过 | 覆盖为零，说明原因，不能用空列表表示已完成检查 |
| 工具超时、报告损坏或清单不可核对 | 记录失败，覆盖未知，发现数未知。不生成成功报告，不把旧结果当成本次结果 |
| 已有发现或待确认事项 | 保留全部工具发现。待确认不计作已证实，不要求实现复核流程 |
| 仓库、摘要、平台、签名身份不匹配或引用越界 | 拒绝作为当前有效证据，不替换其他来源的报告 |
| 独立测试 | 使用合成工作区和清单，无需网络、数据库或模型即可验证 Provider。基础组、L3、现有补全与 UI 保持原行为 |

按文件逐项核对，成功、出错、跳过互斥且合计等于选中数，出错优先于工具的已扫描标记。只有清单一致、选中数大于零、全部成功且无影响范围的遗漏才能声明完整覆盖。失败或不适用时不要把未知发现数编码成 0。

## 脱敏示例

合成的本地报告内容示意，摘要均为示例值。展示部分覆盖时保留一条工具发现，不包含签名、传输字段或复核意见。

```json
{
  "predicateType": "https://cyberresilience.local/attestations/application-analysis/v1",
  "subject": {
    "repositoryUri": "oci://registry.example.org/team/service",
    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "platform": "linux/arm64",
    "manifestDigest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "producer": "crl-observation",
  "tool": {"name": "bandit", "version": "1.9.4"},
  "rulesAndConfigSha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "selectionPolicy": "python-application-v1",
  "startedAt": "2026-01-01T00:00:00Z",
  "finishedAt": "2026-01-01T00:00:02Z",
  "execution": "completed",
  "coverage": {
    "status": "partial",
    "manifestSha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "selected": 2, "checked": 1, "errors": 1, "skipped": 0,
    "excluded": {"bytecode": 1},
    "limitations": [{"file": "F2", "reason": "parse_error"}]
  },
  "findings": [
    {"ruleId": "B110", "severity": "LOW", "confidence": "HIGH", "file": "F1", "startLine": 12, "endLine": 13}
  ]
}
```
