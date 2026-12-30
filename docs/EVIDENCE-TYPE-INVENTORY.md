# E1 证据类型耦合点盘点

基线 `ac4056b`，首轮静态追踪、隔离反例和定向回归。对应[研发方向](EXTENSIBLE-EVIDENCE-ANALYSIS.md)。以下结论针对 CRL 自产观测扩展，外部 Provenance、上游声明和供应商验证各有独立语义。

**首要问题是“可签名”与“每次必须签齐”共用同一集合。** 直接加入第三种类型，会让只有 SBOM 和漏洞报告的制品无法按原路径生成新 Manifest。另一个风险是多个工具产出同类型报告时，现有选择器每类只取一条。需要先确定成员选择和覆盖规则。

## 沿一次新增报告追踪

路径相对仓库根目录，行号按盘点基线。表中“保留”表示应保留该处的专属语义。

| 环节 | 代码依据 | 影响及建议 |
| --- | --- | --- |
| 任务入口 | `crl/config_v2.py:146`、`crl/operations/queue.py`、`migrations/005_per_evidence_verification.sql:43` | 配置、队列和数据库均限制操作类型。保留显式授权。新增操作名要评估增量迁移，不能只注册工具或修改旧迁移 |
| 分析执行 | `crl/worker.py:4927,5075`、`crl/operations/tool_handlers.py` | 平台解析、工具执行、对象写入和观测构造分布在多处。先提取重复的生命周期逻辑，保留各工具输入限制和 SBOM 损坏隔离 |
| 存储与身份 | `crl/evidence_importer.py:1735`、`migrations/001_crl_core_baseline_v2.sql:166–214` | predicate 是文本，现有构造器固定 OCI 主体和 CRL 来源。同一制品下 statement 摘要唯一。先核对相同字节、不同工具或类型的去重语义。Revision 不能直接作为该表主体 |
| 类型识别 | `crl/dsse_parser.py:34`、`crl/per_evidence_verification.py:68,928,1600` | 外部解析识别、逐证据查询和自产观测集合不同。逐证据查询还支持 SLSA。可共享类型标识，不能把三份集合取并集后通用放行 |
| 签名前选择 | `crl/operations/crl_observation_manifest.py:42,182,286–310` | 同一常量控制允许和必需。先拆分语义，保留确定性选取、对象存在性、摘要校验和原有两项必需条件 |
| 签名及验证 | `trust-services/signer_service.py:485`、`trust-services/verifier_service.py:351–407`、`crl/api.py:1324` | 服务端按成员身份与摘要处理，API 材料读取另有类型门。保留主体绑定、集合校验与成员上限。尚未实测第三类型的签验互通 |
| 当前性与等级 | `crl/assessment/state.py:13,194–205,1353`、`crl/assessment/__init__.py:109–122` | 固定两类和顺序。L3 的评估条件还要求当前 Manifest 已验证、观测完整、成员非空且全部已验证。可选成员进入同一集合可能改变当前性和等级 |
| 详情与摘要 | `crl/assessment/aggregate.py:358`、`b1.py:145,191,214–222,258`、`batch.py:493`（后两者同目录） | 缺口字段、枚举、顺序和摘要校验共享既有合同。保持 B1/B2 和 golden，新增维度先确定版本边界，不能仅修改序列化循环 |
| 建议与批量 | `crl/assessment/actions.py:10,81,210`、`crl/operation_eligibility.py:594`、`crl/artifact_evidence_batch_planner.py:317` | 动作、资格、批量依赖均有专属规则。注册类型不自动开启扫描、批量执行或重新签名 |
| UI | `crl/static/app-completion.js:191,207,612,1379` | 页面校验、缺口展示和成员位置映射依赖原合同。新增类型按稳定标识展示，保留旧响应校验和未知类型处理 |

注意两个不同的摘要用途。签名前选择的幂等摘要见 `compute_crl_observation_evidence_set_sha256`，成员集合校验见 `assessment/state.py::_set_digest` 和 Verifier。不能仅因名称相似就统一输入或替换算法。

## 已复现的反例 E1-01

从仓库根目录执行。使用现有测试夹具、临时库和进程内替换，不改产品代码，不调用签名服务。

```bash
python3.11 -B - <<'PY'
from unittest.mock import patch
from tests import test_assessment_core as t
from crl.operations import crl_observation_manifest as m

case = t.AssessmentCoreTests()
try:
    case.setUp()
    case._full_current()
    def select():
        return m.select_crl_observation_evidence(
            case.conn, case.store, artifact_id=t.ARTIFACT_ID,
            repository_uri=t.REPOSITORY, digest_hex=t.DIGEST_HEX)
    items, error, failures = select()
    assert len(items) == 2 and error is None and not failures
    expanded = m.CRL_OBSERVATION_PREDICATES | {"https://example.org/app-analysis/v1"}
    with patch.object(m, "CRL_OBSERVATION_PREDICATES", expanded):
        items, error, failures = select()
        assert items is None and error == "incomplete_crl_observation_evidence"
        assert len(failures) == 1
finally:
    case.doCleanups()
PY
```

Python 3.11 和 3.13 均复现。这是对直接扩集合方案的反例，当前双类型行为符合既有要求。两个版本另各通过 130 项定向测试，覆盖 `tests.test_assessment_core`、`test_assessment_http`、`test_assessment_ui_reuse`、`test_evidence_level`、`test_b1_contract`、`test_assessment_actions`、`test_assessment_batch`。

## E1-02 签名方案对照（隔离原型已验证）

| 断言 | 夹具或输入 | 期望值 | 真理源 |
| --- | --- | --- | --- |
| 注册可选类型不扩大必需集合 | E1-01 现有两份报告，新类型仅注册 | 选中 2 项，错误为空，原集合摘要不变 | 原选择器与幂等摘要基线 |
| 仍须拒绝缺失必需项 | 新夹具，只有 SBOM 和应用分析，无漏洞报告 | `incomplete_crl_observation_evidence`，签名调用 0 次 | 原选择器双类型要求 |
| 旧签名不覆盖新成员 | 新夹具，原两项已签，再加入一份未签报告 | 新报告不获 `verified`，历史签名原件不变 | 逐证据主体与成员绑定 |
| 等级和旧读面无回归 | 原 L3 成功夹具与 B1/B2 golden，仅注册可选类型 | L3 保持，旧响应与原 golden 一致 | `tests/test_evidence_level.py`、[评估合同](ARTIFACT-ASSESSMENT-API.md) |

### 建议采用 B，保持两个固定集合

原有基础集合继续要求 SBOM 和漏洞报告。应用审计报告使用独立集合，首版只含一种新类型。两组复用同一套签名、验证、存储与任务设施。**L3 继续表达原有条件，不能用来推断应用审计已完成。** 当下游需要完整交付证明时，可同时列出两组签名引用和各自覆盖时间，不能宣称二者已由同一签名共同覆盖。

A 的优势是一次签名能证明同一时点选定的全部成员。若未来需要一份原子交付快照，可以重新考虑 A。当前应用审计可选，规则和报告独立更新，维持已有证据的有效覆盖更有价值。

### 对照方法与实测

基于 `tests/test_per_evidence_phase5_attestation.py` 的临时库、临时密钥、本机 Signer、Verifier 和真实 Cosign。使用同一测试制品、已验证的 platform-built 夹具及同样两版模拟应用报告。先签验基础两项至 L3，再新增、更新应用报告各一次。每次先检查旧签名覆盖，再签 Manifest，最后逐项验证。Python 3.11、3.13 结果一致。

仅在测试进程切换成员选择和类型映射，使用现有 Worker 执行夹具创建的 Operation。A 在报告存在时选择三项，B 单独选择应用报告，另用原双项读面复核基础组。没有实现并发分组路由或新 API。下表为实测，不是上线后的保证。

| 场景 | A 合并集合 | B 独立集合 |
| --- | --- | --- |
| 新增或更新报告，尚未签名 | 新集合与旧签名不匹配，三项均为 unknown，夹具 L3 → L1 | 新报告没有可用验证材料，基础组仍为 L3 |
| 仅签验 Manifest | current，三项仍为 unknown，L1 | 应用组 current，成员仍为 unknown，基础组 L3 |
| 对本次全部成员逐项验证 | 三项 verified，恢复 L3 | 应用报告 verified，基础组 L3 |
| 累计签名 / 验证服务调用 | 3 / 11 | 3 / 7 |
| 同一签名请求重放 | 复用原对象，新增签名 0 次 | 同左 |
| 同一请求 ID 改用第二版报告 | 409 signing_request_conflict | 同左 |

验证调用包含每次签名后的 Manifest 验证。基础签验为 3 次，此后每版 A 需要 4 次、B 需要 2 次。该差异按本次逐成员操作统计，不代表耗时比例。若三份报告同时首次签发，按相同流程推算 A 只需一次签名，B 需要两次。两种方案都保留了三份历史签名对象。缺少漏洞报告时，基础组返回 `incomplete_crl_observation_evidence`，未请求签名服务。

### 旧接口与等级的限制

- 恢复原双项选择后，两组实验的原 B1 详情、HTTP 详情与批量摘要均保持基线内容（排除请求 ID 和评估时间），基础验证材料可读取。旧逻辑不会展示第三种证据。该结果只覆盖本夹具，未全量重跑 golden。
- 负对照中，直接让旧接口消费三项集合或单项应用集合，详情均返回 HTTP 500。旧序列化器限制枚举及观测数量。把应用组单独当作基础组计算等级，即使应用已验证，也只得到 L1。**B 必须分组读取，不能用应用组覆盖现有全局当前集合。**
- 实验里的 L1 是该夹具的回落值。旧签名对象仍可读取，失去的是对变化后集合的当前覆盖。历史验签结论不应改写。

### E2 最小范围

1. 服务端固定基础组和应用组，按类型映射唯一分组，拒绝未知类型、空组和混组。基础组签名内容及旧摘要算法保持不变。组别必须能由已签内容确定，不信任客户端自报标签。
2. 选择、入队快照、幂等、终态复核和当前性按组处理。优先核查 `assessment/state.py` 的 `latest_man` 和 `latest_precise` 回退路径。增加基础组无历史、应用先签、跨组旧记录、同组更新竞态和失败重试反例。独立报告不得替代基础成员。
3. 原 B1/B2、L3 和批量补全继续使用基础组。通过显式版本化的读面提供应用审计状态、覆盖和报告引用。验证详情与摘要一致后再决定是否需要迁移。暂不建立动态分组框架。
