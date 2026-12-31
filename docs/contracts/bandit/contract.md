# Bandit 本地最小接口

[任务书](README.md) · [合成用例](check.py) · [A4.2 执行适配合同](execution.md)

仅规定同一 Worker 任务内的 Python 调用。以 A1.4 实测的 Bandit 1.9.4 为基准。每次调用只对应一份制品、一个平台和一份冻结清单。

```python
from collections.abc import Callable

RunBandit = Callable[[tuple[str, ...]], tuple[int, dict, tuple[str, ...]]]

def analyze(file_ids: tuple[str, ...], *, run_bandit: RunBandit) -> dict:
    ...
```

## 输入与执行边界

- `file_ids` 是本次任务内唯一的文件代号元组。每项完整匹配 ASCII `F[1-9][0-9]{0,8}`，无重复。无效输入直接返回 `invalid_input`。只有核心确认无适用输入时才传空元组。识别失败由核心记录，不能传空冒充。无效或空输入均不得调用执行器。
- 其余情况按原顺序调用一次 `run_bandit(file_ids)`，不得重试、删减或添加文件。贡献者定义版本探测、工具参数、规则与报告映射。核心只接受原清单，绑定已审阅的工具与参数白名单，控制进程和资源。代号不是权限凭证。核心保留真实相对路径以免重命名影响工具规则。
- 执行器返回 `(exit_code, report, skipped_ids)`。核心限制输出大小并提供精确路径映射回调。Bandit 执行适配模块负责解析 JSON、调用映射并拒绝冲突。只把合法清单内的文件名替换成代号，路径冲突或未知路径必须报错。下文是映射后的内存数据，禁止原样持久化。
- `report` 必须包含对象 `metrics` 和列表 `errors`、`results`。metrics 的文件键对应对象，保留键 `_totals` 忽略。errors 逐项取 `filename`，不解析自由文本。执行器明确未处理的文件列入 `skipped_ids`，格式同输入。缺失不能自行推断为跳过。
- 退出码只允许整数 0（无发现）和 1（有发现），与 results 不一致按报告无效处理。其他整数表示工具执行失败。这里的退出约定只适用于当前执行配置，不能套用给其他工具。

## 返回格式

只返回以下四个键。示例输入为 `("F1", "F2")`，两文件均有 metrics，F2 同时出现于 errors，F1 有一条发现。

```json
{
  "execution": "completed",
  "error": null,
  "files": {"F1": "checked", "F2": "error"},
  "findings": [
    {"file": "F1", "ruleId": "B110", "severity": "LOW", "confidence": "HIGH", "startLine": 12, "endLine": 13}
  ]
}
```

| 情形 | execution | error | files | findings |
| --- | --- | --- | --- | --- |
| 已确认空清单 | not_run | null | 空对象 | null |
| 有可核对报告 | completed | null | 按输入顺序返回全部代号 | 至少一项 checked 时为数组，否则 null |
| 输入非法 | failed | invalid_input | null | null |
| 执行器 TimeoutError | failed | timeout | null | null |
| 其他 OSError 或异常退出码 | failed | tool_error | null | null |
| 执行器 ValueError、结构错误、退出码与发现冲突或文件无法对账 | failed | invalid_report | null | null |

先校验输入，再处理调用和退出码，最后核对报告。执行器只用表中约定的异常。禁止回显异常、日志、原始报告、文件路径、源码、任意消息或附加字段。

**逐文件核对。** 出现在 errors 的文件为 `error`，即使也有 metrics。其余有 metrics 的文件为 `checked`，明确跳过的为 `skipped`。跳过与前两者冲突、未知代号、缺项或重复跳过均使整份报告无效。同一文件多条错误仅计一个文件。发现只能引用 checked 文件。错误和跳过均留在分母内。核心独立检查解析和选择限制，不能仅凭 metrics 认定完整覆盖。

**发现映射。** 按 results 顺序逐条保留，不去重、不筛除低危。仅复制下表信息。类型不符或任何一条无效，整份结果为 `invalid_report`。数字字段拒绝布尔值。

| Bandit 输入 | 输出 | 限制 |
| --- | --- | --- |
| filename | file | 已核对代号 |
| test_id | ruleId | 完整匹配 ASCII `B[0-9]{3}` |
| issue_severity、issue_confidence | severity、confidence | 各自为 LOW、MEDIUM、HIGH 或 UNDEFINED |
| line_number | startLine | 正整数 |
| line_range | endLine | 缺失或空数组时取 startLine，否则取非空正整数数组最大值且不得小于 startLine |

**核心汇总。** 仅核心装配 A1.5 证据，补齐主体、生产者、清单摘要、版本、时间和限制。Provider 只对送检集合 `selected_ids` 逐项返回结果。核心以 `required_ids` 为分母，补记未送检的读取失败和超限项。应检查集合非空而送检集合为空时不调用 Provider，可对账时覆盖为零。两者都为空时，只有识别完成且无范围限制才能判为不适用。识别不充分或执行失败时覆盖未知。详细汇总口径由核心仓库的 `docs/APPLICATION-ANALYSIS-EVIDENCE.md` 维护。可对账结果按逐文件状态计数，全部未检查为零覆盖，部分成功为部分覆盖，全部成功且无范围遗漏才是完整覆盖。只有完整覆盖且发现数组为空才可报告“检查范围内零发现”。部分覆盖时空数组只说明已检查部分无发现。文件级 error 不自动细分为语法错误，具体原因只取核心独立核实的固定原因码。
