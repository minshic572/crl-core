# A4.2 Bandit 执行适配合同

保留 [analyze 合同](contract.md) 和已验收的 bandit_provider.py。独立项目只新增 bandit_executor.py、单元测试与交付说明。只依赖 Python 3.11/3.13 标准库。模块在受信任的 Worker 进程内运行，须经代码审查。不得访问文件系统、网络、环境变量、进程、CRL 或第三方包，不记录输出。无需安装 Bandit。

## 模块导出

```python
from collections.abc import Callable

Execute = Callable[[tuple[str, ...], tuple[str, ...]], tuple[int, bytes]]
ResolveFile = Callable[[str], str]

TOOL_VERSION = "1.9.4"
VERSION_ARGS = ("--version",)
SCAN_ARGS = ("-f", "json", "--")
RULES_PROFILE = "bandit-default-v1"

def run_bandit(file_ids: tuple[str, ...], *, execute: Execute,
               resolve_file: ResolveFile) -> tuple[int, dict, tuple[str, ...]]:
    ...
```

上述常量是贡献者提出并经核心审阅的首期固定配置。使用安装包内置默认规则及默认 nosec 行为，不加载制品配置，不筛除低危。真实联调时核对命令、版本输出、规则环境与忽略策略。配置变化需要重新审阅。核心绑定绝对程序路径和批准的参数，保存版本、规则配置摘要与执行范围。版本文本和配置名称本身不能证明实际安装包完整性。

## 调用顺序

1. 由 `analyze` 校验非空文件代号。核心只在存在送检目标时创建一次会话，把两个回调交给适配模块。空清单不探测版本、不启动进程。
2. 调用一次 `execute(VERSION_ARGS, ())`。仅接受退出码 0、UTF-8 首行完整匹配 `bandit 1.9.4`，可有后续解释器版本行。失败、版本不符或无效文本抛出不含原文的 `OSError`，不继续。
3. 调用一次 `execute(SCAN_ARGS, file_ids)`，原元组、原顺序。禁止重试、拼路径、指定程序或追加参数。核心在参数后追加以 `input/` 开头的相对文件名，按原目录结构暂存送检文件，校验长度和摘要。回调返回整数退出码和有界 stdout 字节串，不提供 stderr。非 0、1 的扫描退出码直接返回 `(code, {}, ())`，交由 analyze 判定工具失败。
4. 对 0、1 的输出做严格 UTF-8、JSON 对象及结构校验。拒绝重复 JSON 键、非有限数、递归超限和类型错误，统一抛固定 `ValueError`。使用 `resolve_file(name)` 把 metrics 文件键、errors 和 results 中的 filename 映射为代号。核心只接受精确的 `input/原路径` 或一个前导 `./`，拒绝未知路径。禁止自行截取 basename、合并路径或猜测归属。两个 metrics 键映射到同一代号必须拒绝。同一文件可有多条错误或发现。
5. 返回 `(code, report, ())`。本期显式送检全部文件，禁止把缺项推断为 skipped。report 只含 metrics、errors、results。忽略 metrics 的 _totals，对其余值先验证是对象，再替换成空对象。errors 每项仅保留 filename。results 逐项仅保留 filename、test_id、issue_severity、issue_confidence、line_number 及原有的 line_range。适配器返回前须按最小合同校验规则编号、等级、行号和行号数组，拒绝字段中夹带的自由文本或嵌套对象。analyze 独立复核取值，处理状态冲突、缺项及退出码一致性。禁止返回原始路径、源码、自由文本、命令或异常详情。
6. 核心回调的 TimeoutError、OSError、ValueError 保持类型。适配器自身转换错误时用固定错误码并抑制原始异常展示。不捕获 BaseException。核心负责超时、输出和空间上限、进程组与工作区清理。回调只在会话内有效，原始 stdout 仅用于本次转换。

## 接线与验收

```python
from functools import partial

callback = partial(run_bandit, execute=execute, resolve_file=resolve_file)
result = analyze(file_ids, run_bandit=callback)
```

从独立项目根目录运行 `python3.11 -I -B a4.2/check_execution.py ./bandit_executor.py`，并用 3.13 重复。保留原 check.py 与独立单测。新增反例至少覆盖版本异常、回调超时、扫描异常退出、重复键、映射冲突、未知路径、缺项、语法错误、附加敏感字段和同位置多条发现。验收脚本只做接口冒烟测试。交付时说明真实联调待核对项，不改核心仓库。

## 核心联调验收

[核心绑定](../../../crl/analysis/bandit_binding.py)从 Worker 侧接收受信任的绝对程序路径，在一次工作区会话内执行版本探测和扫描。无送检目标返回 None，不启动工具。调用方必须保留原清单和范围限制，留给 A4.3 判断覆盖。程序路径不得取自制品、HTTP 或 Provider。

- GPT-6.2 Sol medium 首轮静态审计发现返回字段值未经校验、重复路径测试被未知路径错误提前截断。修正版在返回前校验各字段。测试使用两个有效别名映射到同一代号，删除冲突检查时该用例单独失败。修正版复审通过。核心仓库收录的执行适配器 SHA-256 为 `c2e2f7b7604c9f06822f650f3448928534c2914edaec64935f5b8444f018b58e`。
- 以独立 Python 3.13 环境安装 Bandit 1.9.4，核对 42 个 bandit.plugins 和 2 个 bandit.blacklists 入口均由该版本提供。固定配置按工具名、版本、规则配置名、扫描参数、内置默认规则与 nosec 策略的排序紧凑 JSON 计算 SHA-256，结果为 `b86342228c2b469cf1bbc58a72f410ac30d41c8c724afa8406835c881ae11805`。此值不证明安装文件或第三方插件完整性。
- [绑定测试](../../../tests/test_analysis_bandit_binding.py)在禁网环境验证真实版本首行、退出码 0/1、同名不同目录、空格路径、语法错误、默认 nosec、字段脱敏、超限及清理。真实输出使用 ./input/ 前缀，语法错误项同时出现在 metrics 和 errors，按 error 处理。超时映射使用模拟回调，超时杀进程使用实际合成子进程。未对真实业务制品运行工具。
- 复验时，在已隔离的测试环境中将 CRL_TEST_BANDIT 设为受信任的 Bandit 1.9.4 绝对路径，执行下列命令，并以 Python 3.13 重复。此变量仅供测试。未设置时跳过两个真实 CLI 用例。

```bash
python3.11 -B -m unittest -v tests.test_analysis_bandit_executor tests.test_analysis_bandit_provider tests.test_analysis_bandit_binding tests.test_analysis_runtime
```
