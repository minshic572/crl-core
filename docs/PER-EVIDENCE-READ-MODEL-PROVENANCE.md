# 逐证据读模型字段归属（compute_per_evidence_gap provenance）

本文记录 `crl.per_evidence_verification.compute_per_evidence_gap` 的字段来源。
D6 移除旧批量成员回退，保留单条验证、精确签名和对象空态。§7 字段清单由测试直接解析。

## E4.4 分组合同

默认详情返回 `manifests.sbom`、`manifests.vuln`、`manifests.application`。下文的 `manifest.*` 规则分别应用于各组。每组只读取本组签名、成员和验证尝试。组内计算完成后按上述顺序合并成员再分页，外部证据只计一次。签名验证数和已验证成员数分别求和，无验证时为 0。显式单组内部调用只返回对应组。应用分析参与逐证据展示，不改变 L3。

## 1. 输入与入口条件

`compute_per_evidence_gap(conn, artifact_id, *, basis=None, object_store=None, limit=200,
offset=0)` 先计算：

- `members`：`crl_observation_members(conn, artifact_id)`。来源为 CRL observation 成员：
  `evidence_records` 中同时满足 `artifact_id = artifact_id`、
  `subject_uri = artifacts.repository_uri`、`subject_digest_hex = artifacts.digest_hex`、
  `producer_id='crl-observation'`、`discovery_method='crl_observation'`、
  `predicate_type` 属于 `CRL_OBSERVATION_PREDICATES`（CycloneDX 与 cosign vuln）的行；
  先要求 `artifacts` 行存在，否则返回空集合。每个 predicate 按
  `last_seen_at DESC, observed_at DESC, id DESC` 取最新一条，再按
  `(predicate_type, statement_sha256)` 去重保留首条，按
  `(producer_id, predicate_type, statement_sha256)` 升序规范化，最多 256 个成员。成员不来自
  历史记录。
- `set_digest`：`members` 非空时为 `compute_set_digest_v1(members)`，否则 `None`；同时
  `setDigestVersion` 仅在 `set_digest` 非空时为 `v1`。
- `current_basis`：`complete_basis(basis)`；仅四元组全部为非空字符串时可用，否则为 `None`
  （包括 `basis=None`、部分字段、任意字段空/非字符串）。
- `single_attempts`：`load_manifest_attempts`。来源为 `operations` 中
  `operation_type='verify-evidence'`、`target_kind='evidence'`、`target_id=artifact_id`，
  且 `request_json.target.evidenceId` 存在、对应 `evidence_records` 行存在、
  `verificationRequest.kind='crl-observation-manifest'` 且请求元数据可解析的操作行；
  `set_digest`/版本来自 `manifestVerificationSnapshot`（可解析时），`basis` 来自
  `expectedBasis`（四元组全为非空字符串时），状态与 `errorCode`/`manifestStatus` 来自
  operation 行及 `result_json`；`record` 为该 operation 下 `attempt_scope='single'`、
  `kind='crl-observation-manifest'` 的最新 `evidence_verification_records` 行（按 operation
  `created_at,id` 后 record `created_at,id` 排序），无记录时为 `None`。
- `candidates`：`single_attempts` 中满足
  `basis == current_basis`（且 `current_basis` 非空）、`set_digest == 当前 set_digest`、
  `set_digest_version='v1'` 的当前候选。
- `single_driven = bool(candidates)`：存在当前 single manifest 候选。**优先级：**
  `single_driven` 分支（A，当前候选）高于 `single_attempts` 且 basis 不可用分支（B），仅在
  两者都不成立时检查精确签名（P），最后按当前对象是否存在投影（C）。
- `object_row` / `any_object`：`latest_signed_manifest_object(conn, artifact_id, set_digest)`；
  `set_digest` 为空时恒为 `None`，否则取 `signed_manifest_objects` 中匹配 artifact、当前
  `set_digest`、`set_digest_version='v1'`，按 `created_at DESC, id DESC` 最新的 signed manifest
  object 行。
- 旧批量操作及其成员记录不参与当前状态、计数、时间或分母。Worker 仍校验签名请求快照。
- `precise_attempts`（Phase 5）：`operations` 中 `operation_type='attest-crl-observation'`、
  `target_kind='ociArtifact'`、`target_id=artifact_id`，且 `result_json` 带
  `preciseAttestation=true` 的有效结果，损坏结果按失败语义处理。
  P 分支仅在 A、B 均不成立时进入。
  该分支按当前 artifact/subject、当前成员集合 setDigest v1、当前 precise basis 与当前可读
  `signed_manifest_objects` 行投影 manifest 槽：可读且内容派生一致的当前成功 precise 对象 →
  `verified`；无当前精确对象 → `missing` 或 `execution_error`；集合/basis 改变 → 非当前；
  signer 拒绝与 precise manifest 拒绝/执行错误分别映射为 `rejected`/`execution_error`。
  精确签名仅验证清单，无法单独为成员提供验证结论。
  `manifest.memberVerifiedCount=0`、`evidence.manifestVerifiedCount` 可计 1、
  `evidence.manifestMemberVerifiedCount=0`，外部证据仍可独立贡献验证计数和时间。

## 2. manifest 槽与尝试归属（manifest.*）

分支优先级严格为：**A. `single_driven` → B. `single_attempts` 非空且
`current_basis is None` → P. `precise_driven` → C. 当前对象或空态**。

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `manifest.status` | single manifest attempt / precise attest / signed manifest object / CRL observation members | **A**：取当前 `candidates` 中 `(created_at, operation_id)` 最新的 attempt（artifact 级最新，不是目标级）。`queued/running`→`pending`→槽 `unknown`；`succeeded` 且 `manifestStatus='verified'`→`verified`，`succeeded` 其他（含未识别非空 `manifestStatus`）→`unknown`；`failed/blocked/cancelled` 且 `manifestStatus='rejected'` 且 `error_code='verifier_rejected'`→`rejected`，其余失败→`execution_error`；其他状态→`unknown`。**B**：`unknown`（不读历史成员，不回退旧 verified；`currentAttemptId`/`currentAttemptStatus` 均为 `None`）。**P**：可用为 verified，缺失或过期为 missing，拒绝为 rejected，无效或执行失败为 execution_error。**C**：有当前对象为 not_covered，否则 missing。 |
| `manifest.setDigest` | CRL observation members | `members` 非空为 `compute_set_digest_v1(members)`，否则 `None`；不取 attempt 固定 setDigest 覆盖当前集合。 |
| `manifest.setDigestVersion` | CRL observation members | `setDigest` 非空时 `'v1'`，否则 `None`。 |
| `manifest.signatureObjectSha256` | 单条记录或当前对象 | A 优先取记录，否则取当前对象，校验降级时清空。B 取当前对象。P 仅在 available 时取签名对象。C 为空。 |
| `manifest.currentAttemptId` | 操作 ID | A 取制品级最新当前候选，P 取精确投影当前操作。其余为空。 |
| `manifest.currentAttemptStatus` | 同一操作 | 与 ID 同行，无当前操作时为空。 |
| `manifest.memberCount` | CRL observation members | `len(members)`，尚未分页，不受 `limit`/`offset` 影响。 |
| `manifest.memberVerifiedCount` | 未分页成员 | 仅计成员状态为 verified 的行。 |
| `manifest.denominator` | 当前操作或对象 | A 为 1。B、C 有当前对象为 1。P 有当前精确尝试或当前对象为 1。其余为 0。 |

## 3. members.*（成员分页与成员行）

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `members.items` | CRL observation members | 先构造全部未分页成员行，再按分页参数切片 `member_rows[offset:offset + limit]`；只切 `items`，不改 `total`/`denominator` 与 `manifest`/`evidence` 计数。 |
| `members.limit` | 分页参数 | 原样回显调用方 `limit`（默认 200）。 |
| `members.offset` | 分页参数 | 原样回显调用方 `offset`（默认 0）。 |
| `members.total` | CRL observation members | 未分页成员行总数 `len(member_rows)`，与 `members.denominator` 相同。 |
| `members.denominator` | CRL observation members | 当前 signed 成员集合去重身份数 `len(member_rows)`；分页不改分母，历史记录不改分母。 |

`members.items[*]` 每个元素对应一个当前 CRL observation 成员：

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `memberIdentity` | CRL observation member | `member_identity(producer_id, predicate_type, statement_sha256)` 的规范 JSON 字符串。 |
| `producerId` | CRL observation member | 成员行 `producer_id`。 |
| `predicateType` | CRL observation member | 成员行 `predicate_type`。 |
| `statementSha256` | CRL observation member | 成员行 `statement_sha256`。 |
| `evidenceId` | evidence_records | 按 artifact、`producer_id`、`predicate_type`、`statement_sha256` 查 `evidence_records`，按 `last_seen_at DESC, observed_at DESC, id DESC` 最新行的 `id`；无匹配行时 `None`。 |
| `status` | single manifest attempt / manifest 槽默认 | **A (`single_driven`)**：若 `target_attempts`（当前 `candidates` 按 evidenceId 取目标级最新）有该 `evidenceId`，用 `manifest_target_status`：`outcome=verified` 且目标身份 `(predicate_type, producer_id, statement_sha256)` 在当前成员集合且 record 存在且 `record.status='verified'` → `verified`；`outcome=verified` 但目标不在集合→`not_covered`，在集合但 record 缺失/非 verified→`unknown`；`outcome=rejected`→`not_covered`；其他→`unknown`。无该目标当前候选时用 `member_default`（`manifest_default_target_status`：槽 `verified/unknown/execution_error/missing`→`unknown`，槽 `rejected/not_covered`→`not_covered`）。**B** 为 unknown。**P** 采用槽默认值。**C** 有当前对象为 not_covered，无对象或该目标仅有历史单条尝试为 unknown。 |
| `observedAt` | evidence_records | 上述匹配 evidence 行的 `observed_at`；无匹配行时 `None`。 |
| `setDigest` | 成员 record / 当前成员集合 | 成员有 record 时取 `record.set_digest`，否则取当前 `manifest.setDigest`（即当前成员集合摘要，可能为 `None`）。 |
| `signatureObjectSha256` | 成员 record / 当前对象 sha | 成员有 record 时取 `record.signature_object_sha256`，否则取当前 `current_object_sha`（可能为 `None`）。 |
| `verifiedAt` | 成员 record | 成员有 record 时取 `record.verified_at`，否则 `None`。 |
| `errorCode` | 成员 record | 成员有 record 时取 `record.error_code`，否则 `None`。 |

**成员 record 归属：** 在 A 中，目标级最新当前 single 候选的 `attempt.record` 不仅决定该成员的
`status`，也同时提供 `setDigest`、`signatureObjectSha256`、`verifiedAt`、`errorCode` 四个
record 字段（`attempt` 存在但 `record is None` 时回退为当前 `setDigest`/`current_object_sha`/
 `None`/`None`）。其余分支没有成员记录。验证对象不可读、绑定不匹配时不得提升成员为 verified。

制品级最新尝试决定清单状态，每个 evidenceId 的最新当前尝试决定对应成员状态。
排序使用同一行的 `created_at, operation_id`。存在历史单条尝试但当前依据不可用时，
即使存在对象也保持 unknown。分页只影响返回行，不影响已验证身份、分母和时间。

## 4. evidence.*（external evidence 当前性、计数与摘要）

`evidence.items` 来源为 `compute_external_currentness`：`evidence_records` 中 artifact 全部
`predicate_type IN SUPPORTED_PREDICATES`（CycloneDX、cosign vuln、SLSA provenance）的行，按
`(subject_uri, subject_digest_hex, predicate_type, producer_id, statement_sha256)` 升序，每个
身份 `(subject = subject_uri@sha256:subject_digest_hex, predicate_type, producer_id,
statement_sha256)` 取首行。

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `evidence.items` | external evidence 行 / external attempt / evidence_verification_records | 每个 external evidence 身份一个 slot，字段见下表。 |
| `evidence.basisAvailable` | external currentness | `current_basis`（`complete_basis(basis)`）非空为 `true`，否则 `false`。 |
| `evidence.candidateCount` | external evidence 行 | `len(items)`，即 external evidence 身份数，不受分页影响。 |
| `evidence.verifiedEvidenceCount` | external verified slots +（仅 single_driven）manifest verified 成员 | `verified_identities` 集合大小。集合先取 `evidence.items` 中 `status='verified'` 的外部身份；**仅 `single_driven`** 时再把 `members.items` 未分页行中 `status='verified'` 且 artifact 行存在（`artifact_subject` 非空）的身份 `(artifact_subject, predicateType, producerId, statementSha256)` 并入；同一身份去重。 |
| `evidence.verifiedEvidenceSetDigest` | 同上身份集合 | `identity_set_digest(verified_identities)`：对去重排序后的身份元组列表做规范 JSON 的 SHA-256；空集合固定为 `[]` 的 SHA-256 `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`。 |
| `evidence.verifiedEvidenceSetDigestVersion` | external currentness 常量 | 固定 `'v1'`。 |
| `evidence.manifestVerifiedCount` | manifest 槽 | `manifest.status == 'verified'` 为 1，否则 0。 |
| `evidence.manifestMemberVerifiedCount` | 成员遍历 / Phase 2/5 | 存在任意 `single_attempts` 或 `precise_driven` 时为未分页成员 `status='verified'` 数（与 `manifest.memberVerifiedCount` 同源；Phase 5 精确 attest 恒为 0），否则（没有单条尝试且未进入精确签名分支）为 `null`。 |
| `evidence.manifestMemberCount` | CRL observation members | `len(members)`，未分页，不受 `limit`/`offset` 影响。 |

`evidence.items[*]` 字段：

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `evidenceId` | evidence_records | 该身份在确定性排序中的首行 `id`。 |
| `identity` | evidence_records | `[subject_uri@sha256:subject_digest_hex, predicate_type, producer_id, statement_sha256]`。 |
| `subject` | evidence_records | `identity[0]`，即 `subject_uri@sha256:subject_digest_hex`。 |
| `predicateType` | evidence_records | `identity[1]`。 |
| `producer` | evidence_records | `identity[2]`。 |
| `statementSha256` | evidence_records | `identity[3]`。 |
| `status` | external attempt + operation 行 + evidence record object 可读性 | 在 `load_external_attempts` 中取 operation 行（`verify-evidence`、`target_kind='evidence'`、`target_id=artifact_id`），跳过 `verificationRequest.kind='crl-observation-manifest'` 的请求；`expectedBasis` 四元组完整时得到 basis。每个 operation 的候选记录只取 `attempt_scope='single'`、`kind='external-bundle'` 的 `evidence_verification_records`，按 operation `created_at,id` 与 record `created_at,id` 升序后反序取首个 `_record_basis(record) == attempt.basis` 的行。仅保留 `attempt.basis == external current_basis` 的尝试；每个身份取 `(created_at, operation_id)` 最新的 attempt；无 attempt 时：current basis 可用→`unverified`，不可用→`unknown`。有 attempt 时由 `_slot_for_attempt` 决定：record 缺失→`unknown`；record.status 非 `verified/rejected/execution_error`→`unknown`；`execution_error`→`execution_error`（不看对象可读性，保留 record）；`verified/rejected` 需 `_object_readable`：`envelope_storage_uri` 为字符串且以 `objects://sha256/` 开头，后缀移除全部 `/` 后必须是 64 位小写 hex；**仅在 expected SHA（`envelope_sha256`）存在（非 `None`）时**强制该 URI 摘要等于 `envelope_sha256`，expected SHA 为 `None` 时不比较；`object_store is None` 时通过该 URI/digest 校验即返回 true；store 非 None 时 `store.get(digest)` 捕获 `ValueError`/`OSError` 失败，要求返回字节非 `None`、`sha256(raw)==digest` 且 `expected_size is None or len(raw)==expected_size`；不通过→`unknown`，通过→保持 `verified/rejected`。 |
| `observedAt` | evidence_records + upstream_origin_declarations + vendor_signature_verifications | 同一身份集合内每行取 `max(observed_at, 该行 subject_digest 对应 "sha256:<digest>" 的 upstream declared_at 列表, 该行 producer_id 对应 vendor last_seen_at 列表)`，再跨同身份行取最大；无非空时间时 `None`。 |
| `verifiedAt` | evidence_verification_records | `_slot_for_attempt` 返回的 `record.verified_at`；slot record 为 `None` 时 `None`。 |
| `attemptScope` | evidence_verification_records | slot record 的 `attempt_scope`；slot record 为 `None` 时 `None`。 |
| `kind` | evidence_verification_records | slot record 的 `kind`；slot record 为 `None` 时 `None`。 |
| `setDigest` | evidence_verification_records | slot record 的 `set_digest`；slot record 为 `None` 时 `None`。 |
| `currentAttemptId` | operation 行 | 匹配当前 basis 的最新 external attempt 的 `operation_id`（即使 slot record 为 `None` 或被清空也保留）；无 attempt 时 `None`。 |
| `signatureObjectSha256` | evidence_verification_records | slot record 的 `signature_object_sha256`；slot record 为 `None` 时 `None`。 |
| `precisePolicyDigest` | evidence_verification_records | slot record 的 `precise_policy_digest`；slot record 为 `None` 时 `None`。 |
| `signerId` | evidence_verification_records | slot record 的 `signer_id`；slot record 为 `None` 时 `None`。 |
| `publicKeySha256` | evidence_verification_records | slot record 的 `public_key_sha256`；slot record 为 `None` 时 `None`。 |
| `trustAnchorDigest` | evidence_verification_records | slot record 的 `trust_anchor_digest`；slot record 为 `None` 时 `None`。 |
| `errorCode` | evidence_verification_records | slot record 的 `error_code`；slot record 为 `None` 时 `None`。 |

**external record 清空语义：** 上表十个 record 字段（`verifiedAt`、`attemptScope`、`kind`、
`setDigest`、`signatureObjectSha256`、`precisePolicyDigest`、`signerId`、`publicKeySha256`、
`trustAnchorDigest`、`errorCode`）全部取 `_slot_for_attempt` 返回的 slot record，而不是原始
`attempt.record`。当 `attempt.record` 不存在、`attempt.record.status` 不在
`verified/rejected/execution_error`、或 `verified/rejected` 对象不可读时，`_slot_for_attempt`
返回 `record=None`，上述十个 record 字段全部被主动清空为 `None`（即使数据库中存在 raw
record）；只有 `currentAttemptId` 仍保留尝试的 `operation_id`。`execution_error` 保留 record
及十个字段，不检查对象可读性。`_object_readable` 对 storage URI 后缀先执行 `.replace("/",
"")` 移除斜杠后再做 64 位 hex 校验，因此允许斜杠分隔的后缀路径；仅当 expected SHA
（`envelope_sha256`）存在（非 `None`）时才强制该 URI 摘要等于 `envelope_sha256`；
`object_store is None` 时在前缀与 digest 校验后即返回 true。

## 5. origins、originAggregate 与 latest*

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `origins` | external evidence slots + artifact_origin_paths + upstream_origin_declarations | 候选来自两部分：① 每个 `evidence.items` slot 生成 `originKey = producer 或 "unknown-local"`、`status = slot.status`、`observedAt = slot.observedAt`、`candidateId = slot.evidenceId`；② 独立 origin：`artifact_origin_paths`（artifact 行按 `last_seen_at DESC, id DESC`）生成 `originKey="<path_type>:<source_record_id>"`、`status=row.status`、`observedAt=COALESCE(last_verified_at,last_seen_at)`、`candidateId=row.id`；`upstream_origin_declarations`（artifact 行按 `declared_at DESC, id DESC`）生成 `originKey="upstream:<upstream_id>"`、`status=verification_status`、`observedAt=COALESCE(verified_at,declared_at)`、`candidateId=row.id`。按 `originKey` 分组，取 `(time or "", candidateId)` 最大的候选（时间为空按空串），按 `originKey` 升序输出 `{originKey, status: origin_status([candidate.status]), observedAt, candidateId}`；`origin_status` 对单状态映射：`verified→origin_verified`、`rejected→origin_rejected`、`execution_error→origin_execution_error`、`unverified/not_covered/not_verified→origin_unverified`、`unknown→origin_unknown`、其他→`not_applicable`、空→`missing`。 |
| `originAggregate` | 全部 origin 候选原始状态（去重前） | `origin_aggregate_status` 对全部候选（external slots + 两类独立 origin）的原始 status 先用 `if value` **跳过空/falsy 状态**，再对每个非空状态经 `origin_status([value])` 映射，按固定优先级 `origin_verified > origin_mixed > origin_rejected > origin_execution_error > origin_unverified > origin_unknown > not_applicable > missing` 取首个出现值；空状态不产生候选优先级项，全部状态为空或候选为空时为 `missing`。注意它不读取 `origins` 去重后的每 key 结果。`origins` 的 `aggregate_origins` 不跳过候选，逐 `originKey` 按 `(time or "", candidateId)` 取最新后对 `[candidate.status]` 调用 `origin_status`（空串/None 状态落 `not_applicable`，只有空候选列表才得到空 `origins`）。`origin_status` 的完整映射为：`values=={"verified"}→origin_verified`，含 `verified` 的其他组合→`origin_mixed`，含 `rejected`→`origin_rejected`，含 `execution_error`→`origin_execution_error`，含 `unverified/not_covered/not_verified`→`origin_unverified`，含 `unknown`→`origin_unknown`，否则 `not_applicable`，空→`missing`；本输出中 `origins` 与 `originAggregate` 每次调用只传入单个状态，故 `origin_mixed` 不会实际出现。 |
| `latestVerifiedObservedAt` | external verified slots +（仅 single_driven）manifest verified 成员 | 先取 external currentness 中 `status='verified'` slot 的最大 `observedAt`。**仅 `single_driven`** 时遍历未分页成员行，对 `status='verified'`、`observedAt` 为非空字符串且 `artifact_subject` 非空（即 `artifacts` 行存在，`repository_uri@sha256:digest_hex` 可构造）的成员，若时间大于当前值则推进（字符串最大）；`artifact_subject` 为 `None` 时跳过成员（既不并入 verified 身份集合也不推进时间）。仅有签名对象时不推进，保持 external 结果（无 external verified 时为 `None`）。 |
| `latestObservedAt` | external evidence slots | 仅取 external currentness 所有 `evidence.items` 的最大 `observedAt`（不论状态），不包含 manifest 成员观测时间；无 external evidence 行时为 `None`。 |

## 6. 场景与夹具构造方式（golden 覆盖）

历史合同固定的 `per_evidence_read_model_golden.json` 继续只读保留。
当前 `tests/fixtures/per_evidence_single_golden.json` 使用提交 `0136d14` 的
`compute_per_evidence_gap` 在 `build_fixture` 构造的同一套夹具 DB/对象目录上生成，覆盖以下
最小场景。夹具固定 ID/时间/digest 与字节内容，**并非全部经生产写入 helper 构造**；实际
构造方式如下：

- `applications` / `artifacts`：确定性 SQL seed，固定 `app`/`art`、Repository URI、
  `sha256` digest 与 ISO 创建时间。
- `sync-repository-selection` 范围 Operation `op-scope`：确定性 SQL seed，固定 ISO
  `created_at`/`queued_at`/`updated_at`，`target_kind='ociRepository'`、
  `target_uri='selection'`、`target_digest`/`target_id` 为空，`request_json` 为真实形状
  `{"operationType":"sync-repository-selection","target":{"kind":"ociRepository","uri":"selection"},"request":{"schema":"crl-repository-selection-sync-v1","adapterId":"oci.default","targets":[{"repository":"team/r","tags":["latest"],"digests":[],"application":"app"}]}}`；
  `targets[0].repository` 是 adapter 下相对仓库路径 `team/r`（与 artifact 的 Repository URI
  `oci://h/team/r` 对应），经生产 `crl.operations.queue.normalize_selection_request` 校验通过，
  并被 `test_fixture_requests_are_valid_under_production_parsers` 断言。范围行经生产 writer
  helper `record_managed_repositories` 写入 `scope_repositories`（固定 `managed_at`、
  `source_operation_id='op-scope'`）。
- `evidence_records`：确定性 SQL seed；每条 evidence 的 statement 与 DSSE envelope 字节由
  `evidence_id`/predicate/producer/observed_at 确定性构造，经真实 `ObjectStore.put` 写入
  对象目录；行内 `statement_sha256`、`envelope_sha256`、`statement_size_bytes`、
  `envelope_size_bytes` 与 `objects://sha256/<digest>` URI 均由实际写入字节计算，完全一致。
  CRL observation 成员使用 `producer_id='crl-observation'`、`discovery_method='crl_observation'`；
  external 样例保存真实可读 envelope 字节供 `_object_readable` 校验。
- `signed_manifest_objects`：真实 manifest bundle 字节写入 `ObjectStore` 后经生产
  `pev.insert_signed_manifest_object` 写入，对象 SHA、size、URI、manifest/setDigest 与 bundle
  实际内容一致。夹具简化：`created_by_operation` 使用夹具范围 Operation `'op-scope'` 而不是
  实际签发 Operation；`public_key_sha256` 使用合成值 `'k'`；bundle payload 是专供投影读取的
  合成**无签名**载荷（无 signature 字段），manifest predicate 仅含 `evidence`，不含生产
  builder 的 `schemaVersion`/`subject`/`observedAt`/`configDigest`；这些简化不影响对象
  SHA/size/URI/manifestSha/setDigest 与存储字节和成员重算值的一致性。
- 清单验证采用每个目标独立的 `verify-evidence` 操作，使用真实请求元数据、固定依据、
  `manifestVerificationSnapshot` 与可读对象。分页场景为两次独立验证。
  详情和资格 HTTP 对照由独立提交 `714e44a` 的处理器在相同场景生成。
- `verify-evidence` external operation：确定性 SQL seed，固定 ISO 时间；`request_json` 含
  `operationType`、`target`、由真实外部 bundle 字节经 `pev.validate_external_request` /
  `pev.external_request_metadata` 生成的 `verificationRequest` 以及 `expectedBasis`；
  `test_fixture_requests_are_valid_under_production_parsers` 会对持久化 metadata 用真实
  envelope 字节调用 `pev.build_external_request`、`pev.validate_external_request`、
  `pev.external_request_metadata` 与 `pev.validate_request_against_target` 复核。
- 夹具测试使用 `parse_manifest_request_metadata` 与 `parse_manifest_snapshot` 核对对象和集合摘要，
  同时验证范围选择拒绝完整 URI。
- `evidence_verification_records`：经生产 `pev.append_verification_record` 写入，使用真实
  `ManifestMember.identity`、真实对象 SHA、固定 `verified_at`/`created_at`。

| 场景 | 关键读模型结果 |
| --- | --- |
| `single_verified` | 清单和目标成员均 verified，验证身份数 1。 |
| `single_pending` | running，清单和成员均 unknown。 |
| `single_rejected` | 清单 rejected，成员 not_covered。 |
| `single_verified_with_external` | 单条与外部验证各贡献一个身份。 |
| `object_only` | 有当前对象，无验证尝试，清单 not_covered，分母 1。 |
| `empty` | 无对象、尝试和成员，清单 missing，分母 0。 |
| `single_basis_unavailable` | 依据不可用，清单和成员均 unknown。 |
| `pagination` | 两成员独立验证通过，仅返回 1 行，完整验证计数为 2。 |

## 7. 冻结字段路径清单

以下区块是机器可解析的冻结输出键路径集：每行一个路径，`[]` 表示列表元素字段。
`tests/test_per_evidence_read_model_golden.py` 直接读取本区块并与运行输出键路径集合比较；
新增、删除或改名任一字段必须同步更新本区块、§1–§5 字段归属表和静态 golden 基线。测试模块
同时冻结 `REQUIRED_TEST_METHODS`（含本字段清单测试、常驻移除/新增对照、存在门自身及全部
golden/元数据/夹具有效性测试名），由 `test_required_controls_present` 断言这些方法存在且
可调用；删除任一必需测试方法会使正常模块发现失败。

```text
origins
origins[].originKey
origins[].status
origins[].observedAt
origins[].candidateId
originAggregate
manifests
manifests.sbom
manifests.sbom.status
manifests.sbom.setDigest
manifests.sbom.setDigestVersion
manifests.sbom.signatureObjectSha256
manifests.sbom.currentAttemptId
manifests.sbom.currentAttemptStatus
manifests.sbom.memberCount
manifests.sbom.memberVerifiedCount
manifests.sbom.denominator
manifests.vuln
manifests.vuln.status
manifests.vuln.setDigest
manifests.vuln.setDigestVersion
manifests.vuln.signatureObjectSha256
manifests.vuln.currentAttemptId
manifests.vuln.currentAttemptStatus
manifests.vuln.memberCount
manifests.vuln.memberVerifiedCount
manifests.vuln.denominator
manifests.application
manifests.application.status
manifests.application.setDigest
manifests.application.setDigestVersion
manifests.application.signatureObjectSha256
manifests.application.currentAttemptId
manifests.application.currentAttemptStatus
manifests.application.memberCount
manifests.application.memberVerifiedCount
manifests.application.denominator
members
members.items
members.items[].memberIdentity
members.items[].producerId
members.items[].predicateType
members.items[].statementSha256
members.items[].evidenceId
members.items[].status
members.items[].observedAt
members.items[].setDigest
members.items[].signatureObjectSha256
members.items[].verifiedAt
members.items[].errorCode
members.limit
members.offset
members.total
members.denominator
evidence
evidence.items
evidence.items[].evidenceId
evidence.items[].identity
evidence.items[].subject
evidence.items[].predicateType
evidence.items[].producer
evidence.items[].statementSha256
evidence.items[].status
evidence.items[].observedAt
evidence.items[].verifiedAt
evidence.items[].attemptScope
evidence.items[].kind
evidence.items[].setDigest
evidence.items[].currentAttemptId
evidence.items[].signatureObjectSha256
evidence.items[].precisePolicyDigest
evidence.items[].signerId
evidence.items[].publicKeySha256
evidence.items[].trustAnchorDigest
evidence.items[].errorCode
evidence.basisAvailable
evidence.candidateCount
evidence.verifiedEvidenceCount
evidence.verifiedEvidenceSetDigest
evidence.verifiedEvidenceSetDigestVersion
evidence.manifestVerifiedCount
evidence.manifestMemberVerifiedCount
evidence.manifestMemberCount
latestVerifiedObservedAt
latestObservedAt
```

## 8. 变更规则

任何读模型输出字段（增/删/改名/重排）或字段语义/来源/优先级/条件变化，都必须在同一次变更
中同步更新：本文件字段归属表与 §7 冻结字段路径清单、`tests/test_per_evidence_read_model_golden.py`
的字段清单对照、`REQUIRED_TEST_METHODS`/存在门与常驻对照测试，以及
`tests/fixtures/per_evidence_read_model_golden.json` golden 基线（golden 必须按
`docs/TEST-EVIDENCE-STANDARD.md` 的来源规则重新生成并保存证据）。只改实现不改本表与 golden，
或只改 golden 不改本表，均视为不一致变更。
