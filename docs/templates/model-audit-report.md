# Audit report: `<task-id>`

## Inputs and independence

- Task file:
- Routing track (1/2/3), semantics_frozen and contract-contradiction carve-out if used:
- Current design:
- Implementation report:
- Coding test evidence:
- Base/current commit:
- Primary sources verified (hash match):
- Read-only context (referenced, not re-hashed):
- Independently selected minimal test sets and rationale (risk tier vs evidence, §3):

## Findings

List findings by severity (blocking / major / minor / informational). Each finding includes file/line, evidence, impact, remediation and required
regression. Write `No findings` when applicable.

## Structural conclusions

- Scope compliance:
- Dependency direction:
- Correctness/security invariants:
- Compatibility and transaction boundaries:
- Test quality and possible false positives:

## Product vertical path verification

- success_path evidence status:
- critical_failure_path evidence status:
- zero_side_effect_assertions evidence status:

## Independent test evidence

- Handoff evidence JSON:
- Commands/results:
- Doc/design audit verification (read-only by default; authorized minimal runtime experiments must be no-product-write, no-external-side-effect and scope-declared):
- Implementation audit verification (the auditor independently runs representative product tests and high-value counterexamples, not merely re-reading the coder's evidence; S4 only under the established expansion conditions):
- Reused hash-consistent evidence:
- Tests not run and reason:
- Expansion triggers encountered:

## Named falsification attempts

- Describe the counterexamples/experiments actually attempted and where each was rejected or accepted
  (required for any PASS; "checked the list" is not sufficient).

## Proportionality and non-retroactivity

- Verification proportionate to the core conclusion (no forensic escalation of the harness/log/ledger):
- Changes to already-issued tasks, prior audit conclusions or product code: none (non-retroactive, §7)

## Exit gates and verdict

- Exit gate results (including product_vertical_path evidence status):
- Coordination cost (audit rounds, findings per round, rework ratio, hash bindings):
- Remaining unproven risks:
- Verdict: passed / passed-after-remediation / failed
