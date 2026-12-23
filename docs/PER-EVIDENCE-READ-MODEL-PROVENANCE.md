# 逐证据读模型字段归属（compute_per_evidence_gap provenance）

状态：当前实现字段归属表。对象为 `crl.per_evidence_verification.compute_per_evidence_gap`
的完整返回值；实现基线为 `4d931ba`，值基线 golden 由 `eaa8540`（Phase 2 之前）生成并已在
`tests/test_per_evidence_read_model_golden.py` 固定。本表描述现有可观察输出，不改变任何
产品语义。文末 §7 的冻结字段路径清单由测试直接解析并与运行输出比较。

## 1. 输入与三个入口条件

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
  两者都不成立时进入 batch 回退分支（C）。
- `object_row` / `any_object`：`latest_signed_manifest_object(conn, artifact_id, set_digest)`；
  `set_digest` 为空时恒为 `None`，否则取 `signed_manifest_objects` 中匹配 artifact、当前
  `set_digest`、`set_digest_version='v1'`，按 `created_at DESC, id DESC` 最新的 signed manifest
  object 行。
- `batch_attempts`：`load_batch_attempts`，仅在 C 分支加载。来源为 `operations` 中
  `operation_type='attest-crl-observation'`、`target_kind='ociArtifact'`、
  `target_id=artifact_id` 的操作行；snapshot 解析优先级固定为
  `request_json.manifestSnapshot` → `request_json.target.manifestSnapshot` →
  `result_json.manifestSnapshot` → `result_json.target.manifestSnapshot`，取第一个可解析为
  完整 `BatchSnapshot` 的候选（解析失败/缺字段的候选跳过继续下一位置；`request_json` 先于
  `result_json`，每份 JSON 顶层先于 `target`）。每条 attempt 含固定 `set_digest`、固定 basis、
  operation 状态、`result_object_sha256` 与 `result_json.manifestStatus`（仅当为字符串时）。
- `current_batch_attempt`：`latest_attempt(batch_attempts, set_digest, current_basis or
  (None, None, None, None))`；要求固定 `set_digest` 等于当前 `set_digest` 且固定 basis 等于
  current basis，按 `(created_at, operation_id)` 最新。`current_basis is None` 时传入全 `None`
  元组，不会匹配任何合法 batch snapshot。
- `precise_attempts`（Phase 5）：`operations` 中 `operation_type='attest-crl-observation'`、
  `target_kind='ociArtifact'`、`target_id=artifact_id`，且 `result_json` 带
  `preciseAttestation=true` 的操作行；legacy batch 行（`manifestSnapshot` 或缺少 precise 标记）
  只保留为历史，不进入当前精确投影。`precise_driven` 分支仅在既非 `single_driven`、
  也非「存在 single 历史且 current basis 不可用」时进入，且优先于 legacy batch 回退分支。
  该分支按当前 artifact/subject、当前成员集合 setDigest v1、当前 precise basis 与当前可读
  `signed_manifest_objects` 行投影 manifest 槽：可读且内容派生一致的当前成功 precise 对象 →
  `verified`；无当前精确对象 → `missing` 或 `execution_error`；集合/basis 改变 → 非当前；
  signer 拒绝与 precise manifest 拒绝/执行错误分别映射为 `rejected`/`execution_error`。
  `precise_driven` 不读取 legacy batch 成员记录，不把 manifest verified 计入成员 verified：
  `manifest.memberVerifiedCount=0`、`evidence.manifestVerifiedCount` 可计 1、
  `evidence.verifiedEvidenceCount=0`、`evidence.manifestMemberVerifiedCount=0`、
  `latestVerifiedObservedAt` 仅由 external/single 记录推进。旧 batch golden 场景保持原语义。

## 2. manifest 槽与尝试归属（manifest.*）

分支优先级严格为：**A. `single_driven` → B. `single_attempts` 非空且
`current_basis is None` → P. `precise_driven`（Phase 5 精确 attest 行存在）→ C. batch 回退**。

| 字段 | 来源 | 条件与优先级 |
| --- | --- | --- |
| `manifest.status` | single manifest attempt / batch attempt / signed manifest object / CRL observation members | **A**：取当前 `candidates` 中 `(created_at, operation_id)` 最新的 attempt（artifact 级最新，不是目标级）。`queued/running`→`pending`→槽 `unknown`；`succeeded` 且 `manifestStatus='verified'`→`verified`，`succeeded` 其他（含未识别非空 `manifestStatus`）→`unknown`；`failed/blocked/cancelled` 且 `manifestStatus='rejected'` 且 `error_code='verifier_rejected'`→`rejected`，其余失败→`execution_error`；其他状态→`unknown`。**B**：`unknown`（不读历史成员，不回退旧 verified；`currentAttemptId`/`currentAttemptStatus` 均为 `None`）。**C**：有 `current_batch_attempt` 时先按当前 batch 指定对象可读性：对象不可读→`unknown`；可读时 `mapped_status` 优先取非空字符串 `result_json.manifestStatus`（**未识别的非空 `manifestStatus` 在 `batch_slot` 默认映射为 `(unknown, unknown)`**），为空/缺失时按 operation 状态映射 `queued/running→pending`、`succeeded→verified`、`failed/blocked/cancelled→failed`、其他→`pending`；再映射：`verified→verified`、`rejected→rejected`、`execution_error→execution_error`、`pending→unknown`、`failed→execution_error`。无匹配的当前 batch attempt（`current_batch_attempt is None`）时：有当前 signed object（`any_object`）→`not_covered`；有成员无对象→`missing`；无成员无对象（空）→`missing`。 |
| `manifest.setDigest` | CRL observation members | `members` 非空为 `compute_set_digest_v1(members)`，否则 `None`；不取 attempt 固定 setDigest 覆盖当前集合。 |
| `manifest.setDigestVersion` | CRL observation members | `setDigest` 非空时 `'v1'`，否则 `None`。 |
| `manifest.signatureObjectSha256` | single manifest attempt record / signed manifest object / batch attempt result object | **A**：最新当前候选有 `record` 时取 `record.signature_object_sha256`；否则 `any_object` 时取当前 signed object 行的 `signature_object_sha256`；否则 `None`。**B**：`any_object` 时直接取 object 行 `signature_object_sha256`（不重新做可读性检查），否则 `None`。**C**：有 `current_batch_attempt` 时取 `result_object_sha256`，并通过 `signed_manifest_objects`（artifact + `signature_object_sha256`，`created_at DESC, id DESC` 最新行）调用 `_readable(object_store, storage_uri)` 检查后才写入，否则 `None`：① `storage_uri` 必须为非空字符串且以 `objects://sha256/` 开头；② `object_store is None` 时仅凭①即返回 `True`（不校验后缀/digest）；③ `object_store` 存在时把后缀中的 `/` 全部移除得到 digest，必须为 64 位小写十六进制，`object_store.get(digest)` 捕获 `ValueError` 后返回失败，且只要求返回对象非 `None`（不校验对象 SHA-256 或长度）。无当前 batch attempt 时恒为 `None`（即使存在 `any_object`）。 |
| `manifest.currentAttemptId` | single manifest attempt / batch attempt operation 行 | **A**：artifact 级最新当前候选的 `operation_id`。**B**：`None`。**C**：`current_batch_attempt.operation_id`，无当前 batch attempt 时 `None`。 |
| `manifest.currentAttemptStatus` | single manifest attempt / batch attempt operation 行 | **A**：artifact 级最新当前候选的 `status`（如 `queued`/`running`/`succeeded`/`failed`）。**B**：`None`。**C**：`current_batch_attempt.status`，无当前 batch attempt 时 `None`。 |
| `manifest.memberCount` | CRL observation members | `len(members)`，尚未分页，不受 `limit`/`offset` 影响。 |
| `manifest.memberVerifiedCount` | 成员遍历结果 / manifest 槽 | Phase 2 新增字段。存在任意 `single_attempts`（即使只是旧 basis/setDigest 历史）或 `precise_driven` 时，为未分页成员遍历中 `status='verified'` 的行数（Phase 5 精确 attest 恒为 0）；`single_attempts` 为空且非 `precise_driven`（纯 batch/对象/空夹具）时，为 `1 if manifest.status == 'verified' else 0`（batch verified 单成员与多成员都为 1；pending/rejected/object_only/basis 不可用为 0）。 |
| `manifest.denominator` | 当前对象 / 当前 single 候选 / batch attempt 计数 | **A**：`1 if (any_object or candidates) else 0`；`single_driven` 非空故恒为 1。**B**：`1 if (any_object or batch_attempt_count) else 0`，B 分支不加载 batch attempts，`batch_attempt_count=0`，故仅 `any_object` 贡献 1；basis 不可用的旧 single 历史在无对象时为 `unknown/0`，有当前对象时为 `unknown/1`。**C**：`1 if (any_object or batch_attempt_count) else 0`，其中 `batch_attempt_count = len(batch_attempts)` 为全部可解析 snapshot 的 batch attempt 数，即使其 basis/setDigest 已过期也计入；因此 C 中可解析但不匹配当前条件的 batch attempt 且无对象时，有成员为 `missing/1`（成员默认 `unknown`），无成员无对象时也为 `missing/1`（`batch_attempt_count=1`）。**只有在没有匹配的当前 batch attempt（`current_batch_attempt is None`）的前提下**，C 的槽/分母才使用对象/成员默认：存在当前 signed object → `not_covered/1`；有成员无对象且无 parseable batch attempt → `missing/0`；无成员无对象且无 batch attempt → `missing/0`。若 C 存在匹配的当前 batch attempt（固定 basis/setDigest 等于 current，按 `(created_at, operation_id)` 最新），槽与分母改按该 attempt 的对象可读性/状态映射，不再无条件为 `not_covered/1`：例如 batch verified 且对象可读 → 槽 `verified`、分母 1、`currentAttemptId` 为该 batch operation，即使同时存在当前对象与旧 setDigest 历史 single 尝试；具名对照 `tests/test_per_evidence_verification_phase2.py:test_manifest_batch_verified_survives_old_set_single` 实际读得 `verified/1`。`batch_attempt_count` 未计入 `single_attempts` 历史。 |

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
| `status` | single manifest attempt / batch attempt record / manifest 槽默认 | **A (`single_driven`)**：若 `target_attempts`（当前 `candidates` 按 evidenceId 取目标级最新）有该 `evidenceId`，用 `manifest_target_status`：`outcome=verified` 且目标身份 `(predicate_type, producer_id, statement_sha256)` 在当前成员集合且 record 存在且 `record.status='verified'` → `verified`；`outcome=verified` 但目标不在集合→`not_covered`，在集合但 record 缺失/非 verified→`unknown`；`outcome=rejected`→`not_covered`；其他→`unknown`。无该目标当前候选时用 `member_default`（`manifest_default_target_status`：槽 `verified/unknown/execution_error/missing`→`unknown`，槽 `rejected/not_covered`→`not_covered`）。**非 A**：仅当 `current_object_sha` 非空且允许成员历史时，按 `member_identity`、`signature_object_sha256=current_object_sha`、`attempt_scope='batch'` 取最新 `evidence_verification_records` 行（排序 operation `created_at DESC, id DESC`、record `created_at DESC, id DESC`）；只读 `attempt_scope='batch'`，不读 `single` 记录。有 record 取 `record.status`；无 record 时若存在 `single_attempts` 且该 `evidenceId` 在全部 single manifest attempts 的 `all_target_attempts` 中→`unknown`（历史/非当前 single 尝试使目标不为默认值）；否则 `member_default`：C 无匹配当前 batch attempt 且有当前 signed object 时 `not_covered`；C 有匹配当前 batch attempt 时按该 batch 的槽默认（batch verified `unknown`、batch rejected `not_covered`、batch pending/execution_error `unknown`），若成员另有匹配 batch record 则取该 record 的 `status` 与字段（优先于历史 single 的 `unknown` 默认）；无对象且有成员 `unknown`、空 `missing`。**B 分支（`single_attempts` 非空且 basis 不可用）**：`member_history_allowed=False`，`current_object_sha` 不参与成员记录读取，故不读历史成员记录；所有成员状态为 `unknown`（B 的 `member_default=unknown`）。 |
| `observedAt` | evidence_records | 上述匹配 evidence 行的 `observed_at`；无匹配行时 `None`。 |
| `setDigest` | 成员 record / 当前成员集合 | 成员有 record 时取 `record.set_digest`，否则取当前 `manifest.setDigest`（即当前成员集合摘要，可能为 `None`）。 |
| `signatureObjectSha256` | 成员 record / 当前对象 sha | 成员有 record 时取 `record.signature_object_sha256`，否则取当前 `current_object_sha`（可能为 `None`）。 |
| `verifiedAt` | 成员 record | 成员有 record 时取 `record.verified_at`，否则 `None`。 |
| `errorCode` | 成员 record | 成员有 record 时取 `record.error_code`，否则 `None`。 |

**成员 record 归属：** 在 A 中，目标级最新当前 single 候选的 `attempt.record` 不仅决定该成员的
`status`，也同时提供 `setDigest`、`signatureObjectSha256`、`verifiedAt`、`errorCode` 四个
record 字段（`attempt` 存在但 `record is None` 时回退为当前 `setDigest`/`current_object_sha`/
`None`/`None`）；非 A 中最新的匹配 batch record 同样同时提供 `status` 与这四个 record 字段。
目标级 latest 不只是 status 的来源。

**Phase 2 成员规则汇总：**

1. batch 回退成员读取只使用 `attempt_scope='batch'` 的 `evidence_verification_records`，并受
   当前 `current_object_sha` 与 `signature_object_sha256` 匹配约束；较新的 `single` 历史行不能
   夺取 batch 成员的状态、`verifiedAt`、集合摘要或对象 SHA。
2. 成员到 `verified` 身份的并集以及 `latestVerifiedObservedAt` 的成员观测时间推进**仅在
   `single_driven` 分支执行**；batch-only 不把 batch verified 成员计入
   `verifiedEvidenceCount`/`verifiedEvidenceSetDigest`/`latestVerifiedObservedAt`。
3. batch-only 的 `verifiedEvidenceCount`、`verifiedEvidenceSetDigest`、
   `latestVerifiedObservedAt` 与 Phase 2 之前基线（`eaa8540`，即读模型既有 HEAD 行为）一致：
   仅由 external evidence 当前性聚合得出。
4. `current basis` 不可用且存在 `single_attempts` 时，`member_history_allowed=False`，成员不读
   历史成员记录；manifest 槽与目标均为 `unknown`，不把已执行历史提升为当前 `verified`。
   此时成员行 `setDigest` 仍回退为当前 `set_digest`；B 在 `any_object` 时仍设置
   `current_object_sha = object_row.signature_object_sha256`，故成员行
   `signatureObjectSha256` 仍会回显当前对象 SHA，`verifiedAt`/`errorCode` 为 `None`。
5. 仅历史 single 尝试的槽/分母结果取决于 basis 与 C 分支输入：**current basis 可用**时落 C。
   在**没有匹配的当前 batch attempt（`current_batch_attempt is None`）的前提下**：无当前对象
   且无 parseable batch attempt → `missing/0`；存在当前 signed object → `not_covered/1`；
   存在可解析但不匹配的 batch attempt（无对象、有成员）→ `missing/1`。若 C **存在匹配的当前
   batch attempt**（固定 basis/setDigest 等于 current），槽与分母按该 batch attempt 映射（例如
   batch verified → 槽 `verified`、分母 1），成员在当前 `current_object_sha` 下若有匹配的
   batch record 则取该 record 的 `status`/`setDigest`/`signatureObjectSha256`/`verifiedAt`/
   `errorCode`，并优先于历史 single 的 `unknown` 默认值；具名对照
   `tests/test_per_evidence_verification_phase2.py:test_manifest_batch_verified_survives_old_set_single`
   中 batch verified、旧 setDigest 历史 single 与当前对象共存时实际为槽 `verified`、分母 1、
   `currentAttemptId='op-batch-verified'`、成员 `verified`。**current basis 不可用**时落 B，
   无对象→`unknown/0`，有对象→`unknown/1`。成员默认按分支：C **无匹配当前 batch attempt**且
   存在当前对象时，历史 single 未针对的当前成员为 `not_covered`（被历史 single 针对的目标
   才是 `unknown`）；存在匹配 batch record 时 batch record 优先于该历史 single 默认；B 下
   全部成员为 `unknown`。
6. manifest 槽、`currentAttemptId`/`currentAttemptStatus` 均按 artifact 级最新当前候选/当前
   batch attempt 归属，不按目标级最新；目标级 latest 仅决定 `members.items[*].status` 及其
   record 提供的 `setDigest`/`signatureObjectSha256`/`verifiedAt`/`errorCode` 四个字段。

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
| `evidence.verifiedEvidenceCount` | external verified slots +（仅 single_driven）manifest verified 成员 | `verified_identities` 集合大小。集合先取 `evidence.items` 中 `status='verified'` 的外部身份；**仅 `single_driven`** 时再把 `members.items` 未分页行中 `status='verified'` 且 artifact 行存在（`artifact_subject` 非空）的身份 `(artifact_subject, predicateType, producerId, statementSha256)` 并入；同一身份去重。batch-only 不并入 batch 成员。 |
| `evidence.verifiedEvidenceSetDigest` | 同上身份集合 | `identity_set_digest(verified_identities)`：对去重排序后的身份元组列表做规范 JSON 的 SHA-256；空集合固定为 `[]` 的 SHA-256 `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`。 |
| `evidence.verifiedEvidenceSetDigestVersion` | external currentness 常量 | 固定 `'v1'`。 |
| `evidence.manifestVerifiedCount` | manifest 槽 | `manifest.status == 'verified'` 为 1，否则 0。 |
| `evidence.manifestMemberVerifiedCount` | 成员遍历 / Phase 2/5 | 存在任意 `single_attempts` 或 `precise_driven` 时为未分页成员 `status='verified'` 数（与 `manifest.memberVerifiedCount` 同源；Phase 5 精确 attest 恒为 0），否则（纯 batch/object/empty/basis 不可用且无 single attempt）为 `null`。 |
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
| `latestVerifiedObservedAt` | external verified slots +（仅 single_driven）manifest verified 成员 | 先取 external currentness 中 `status='verified'` slot 的最大 `observedAt`。**仅 `single_driven`** 时遍历未分页成员行，对 `status='verified'`、`observedAt` 为非空字符串且 `artifact_subject` 非空（即 `artifacts` 行存在，`repository_uri@sha256:digest_hex` 可构造）的成员，若时间大于当前值则推进（字符串最大）；`artifact_subject` 为 `None` 时跳过成员（既不并入 verified 身份集合也不推进时间）。batch-only 不推进，保持 external 结果（无 external verified 时为 `None`）。 |
| `latestObservedAt` | external evidence slots | 仅取 external currentness 所有 `evidence.items` 的最大 `observedAt`（不论状态），不包含 manifest 成员观测时间；无 external evidence 行时为 `None`。 |

## 6. 场景与夹具构造方式（golden 覆盖）

`tests/fixtures/per_evidence_read_model_golden.json` 由 `eaa8540` 的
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
- `attest-crl-observation` batch operation：确定性 SQL seed，固定 ISO 时间，真实形状
  `request_json` 含 `operationType`、`target`、`manifestSnapshot`（有结果对象时含
  `resultObjectSha256`）；夹具简化：终态 `result_json` 仅含 `manifestStatus`（无则 `NULL`），
  不包含生产终态还会保留的 `manifestSnapshot`，snapshot 只出现在 `request_json` 顶层；
  `result_object_sha256` 与对象行一致。
- `verify-evidence` external operation：确定性 SQL seed，固定 ISO 时间；`request_json` 含
  `operationType`、`target`、由真实外部 bundle 字节经 `pev.validate_external_request` /
  `pev.external_request_metadata` 生成的 `verificationRequest` 以及 `expectedBasis`；
  `test_fixture_requests_are_valid_under_production_parsers` 会对持久化 metadata 用真实
  envelope 字节调用 `pev.build_external_request`、`pev.validate_external_request`、
  `pev.external_request_metadata` 与 `pev.validate_request_against_target` 复核。
- 夹具有效性测试还对所有 `attest-crl-observation` 夹具 `manifestSnapshot` 调用生产
  `pev.parse_batch_snapshot`，并在内存中将 scope 的 `repository` 改回完整 URI 断言生产
  `normalize_selection_request` 拒绝，防止夹具再次偏离生产输入合同。
- `evidence_verification_records`：经生产 `pev.append_verification_record` 写入，使用真实
  `ManifestMember.identity`、真实对象 SHA、固定 `verified_at`/`created_at`。

| 场景 | 关键读模型结果 |
| --- | --- |
| `batch_verified` | batch verified、对象可读、单成员、**无独立 external 样例**（CRL 成员仍会形成 `evidence.items` 中的 `unverified` 候选，并进入 `origins` 的 `origin_unverified` 候选）：槽 `verified`、`manifest.memberVerifiedCount=1`、`manifestMemberVerifiedCount=null`、`verifiedEvidenceCount=0`、`manifestMemberCount=1`。 |
| `batch_pending` | 当前 batch `running`、对象可读：槽 `unknown`、成员默认 `unknown`、`currentAttemptId` 指向无 manifestStatus 的当前 attempt。 |
| `batch_rejected` | batch `manifestStatus='rejected'`：槽 `rejected`、成员默认 `not_covered`。 |
| `batch_verified_with_external` | batch verified + external verified：external 进入 verified 身份计数 1 与摘要/时间；batch member 不并入 `verifiedEvidenceCount`/`latestVerifiedObservedAt`。 |
| `object_only` | 有 signed_manifest_objects、无 batch/single 尝试：槽 `not_covered`、分母 1、`signatureObjectSha256=null`（无当前 batch attempt）。 |
| `empty` | 无对象、无尝试、无成员：槽 `missing`、分母 0、`members.total=0`、空身份摘要。 |
| `batch_basis_unavailable` | batch verified 夹具以 `basis=None` 读取：batch snapshot basis 不匹配且无 single_attempts（不进入 B，落 C），无 current attempt；对象存在→槽 `not_covered`、分母 1；external `basisAvailable=false`、external slot `unknown`。 |
| `pagination` | 2 成员、`limit=1, offset=0`：`items` 只返回 1 行；`members.total=2`、`members.denominator=2`、`manifest.memberCount=2`、`evidence.manifestMemberCount=2` 不随分页变化。 |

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
manifest
manifest.status
manifest.setDigest
manifest.setDigestVersion
manifest.signatureObjectSha256
manifest.currentAttemptId
manifest.currentAttemptStatus
manifest.memberCount
manifest.memberVerifiedCount
manifest.denominator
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
