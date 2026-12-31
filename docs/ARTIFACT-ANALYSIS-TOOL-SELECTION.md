# A1.3 制品应用代码分析工具初选

[专项计划](EXTENSIBLE-EVIDENCE-ANALYSIS.md#p0-制品应用代码审计) · [七个样本与取样限制](ARTIFACT-ANALYSIS-SAMPLES.md)

**A1.4 对比 Bandit 和 Semgrep CE，首期只接入一种。** 首先回答镜像实际交付的 Python 代码中，哪些位置出现值得人工复核的风险用法。Bandit 提供 Python 基线，Semgrep CE 验证自定义规则的增量价值。若两者效果接近，优先 Bandit。最终决定留到 A1.5。

## 比较依据

三个业务样本在应用目录中分别有 13、9、20 个可解析 Python 文件。42 是按制品统计的文件数，共享代码可能重复。现有 [Syft 和 Trivy 调用](../crl/operations/tool_handlers.py) 已覆盖 CycloneDX 物料清单和组件漏洞汇总，尚未提供这些文件的源码级检查结果。

| 工具 | 对当前样本的作用 | 接入成本与限制 | 本轮取舍 |
| --- | --- | --- | --- |
| [Bandit](https://github.com/PyCQA/bandit) | 内置插件检查 Python 语法树，可按规则、位置、严重度和置信度复核 | 仅覆盖 Python。Apache-2.0。默认 [JSON 报告](https://bandit.readthedocs.io/en/latest/formatters/json.html) 可含源码片段 | 作为开箱可用的基线，验证常见风险用法 |
| [Semgrep CE](https://docs.semgrep.dev/semgrep-ce-languages) | 可编写本地规则，后续可扩展到其他语言 | 需要维护规则来源、版本和测试。跨文件数据流属于商业扩展，不计入 CE 能力 | 用可公开交付的本地规则验证能否增加有效发现或减少误报 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 用目录模式检查交付文件中疑似泄露的密钥，无需 Git 历史 | 与 Trivy 密钥检查可能重叠。输出可能包含敏感匹配内容 | 延后，独立评估密钥泄露检测需求 |
| [Trivy](https://www.trivy.dev/docs/latest/guide/scanner/secret/) | 沿用现有组件漏洞路径，另有密钥扫描能力 | 当前 CRL 只汇总漏洞，无法由摘要判断密钥扫描实际覆盖 | 保留原行为，不作为 Python 源码检查候选 |

**公开发布约束。** Semgrep CE 引擎采用 LGPL 2.1，官方维护的规则另有使用限制，第三方规则沿用各自来源许可。实验采用自编或已确认可随项目分发的规则，登记来源、许可和摘要。不能仅凭引擎开源就把官方规则集打入发行包。[Semgrep 许可说明](https://docs.semgrep.dev/licensing)

**现有覆盖的核实边界。** CRL 的 Trivy 参数未显式指定扫描器。官方文档说明密钥扫描默认开启，在[客户端/服务端模式](https://trivy.dev/docs/dev/guide/references/modes/client-server/)下由客户端执行。尚未检查本机实际报告内容。后续若评估 Gitleaks，先用无真实凭据的对照样本核对 Trivy 覆盖及报告脱敏，不能把无漏洞等同于无泄露。

## A1.4 实验与 A1.5 决策

1. **固定输入。** 两工具使用相同平台、摘要和应用文件清单，分别核对 13、9、20 个文件的处理状态。服务 B 的 10 个字节码文件不重复计入。平台 API 保留共享目录。Python 基础镜像用于检验筛选，应用文件为零时标记无适用输入。Dashboard、nginx 和 Hubble 后端暂不纳入 Python 工具评分。
2. **控制执行。** 隔离工具环境，固定版本、插件及规则摘要。扫描时禁网，只使用受控配置，不加载镜像自带的工具配置或插件。Semgrep 使用本地规则、关闭指标和版本检查，Bandit 使用显式文件清单。核对工具自行忽略、跳过和解析失败的文件。[Semgrep CLI](https://docs.semgrep.dev/cli-reference) · [Bandit CLI](https://bandit.readthedocs.io/en/latest/man/bandit.html)
3. **同题比较。** 先检查两工具都覆盖的风险类别，再单列专有规则的发现。为共同类别准备不含真实业务数据的正负样本。按文件、位置和风险类型去重，人工标记有效、误报、待确认。记录漏掉的已知样本、实际覆盖、耗时、峰值内存和报告体积。真实样本缺少完整真值，不能据发现总数推算召回率。
4. **证据边界。** 模拟超时、不可解析文件与空输入，分别验证失败、部分覆盖、无适用输入和完整检查零发现。原始输出仅在隔离环境内处理。记录工具、规则标识、相对路径、行号、覆盖和状态，排除源码、匹配原文及凭据。脱敏摘要与原始输出分开标识。
5. **选用条件。** 无法离线运行、无法核对文件覆盖、报告无法安全留存或规则分发条件不清的候选暂不接入。两者均满足时，若 Semgrep CE 能稳定补充重要有效发现或降低复核成本，且规则可持续维护，则选它。效果相近时选 Bandit，避免提前承担规则维护成本。两者均未满足时记录缺口，暂缓接入。

本轮只做文档与代码复核。未安装工具、未运行源码扫描，未改变现有补全、签验、评估、L3 或 UI。
