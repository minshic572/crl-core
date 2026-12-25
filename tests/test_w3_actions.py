from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
B1_DIR = ROOT / "docs" / "contracts" / "artifact-assessment"
ACTIONS_PATH = B1_DIR / "actions.json"
SCHEMA_PATH = B1_DIR / "detail.schema.json"
B1_CONTRACT_PATH = B1_DIR / "contract.json"


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


ACTIONS_CONTRACT = load_json(ACTIONS_PATH)
B1_SCHEMA = load_json(SCHEMA_PATH)
B1_CONTRACT = load_json(B1_CONTRACT_PATH)
ACTIONS_RAW = ACTIONS_PATH.read_text(encoding="utf-8")

GEN = "generate-artifact-sbom"
SCAN = "scan-artifact-vulnerabilities"
ATTEST = "attest-crl-observation"
UPSTREAM = "verify-upstream"
ACTIONS: tuple[str, ...] = (GEN, SCAN, ATTEST, UPSTREAM)
LEGACY_ACTIONS: tuple[str, ...] = (GEN, SCAN, ATTEST, "verify-artifact", UPSTREAM)

GATE_ORDER: dict[str, tuple[str, ...]] = {
    GEN: (
        "operations_disabled",
        "operation_type_disabled",
        "tool_operations_disabled",
        "target_not_allowed",
    ),
    SCAN: (
        "operations_disabled",
        "operation_type_disabled",
        "tool_operations_disabled",
        "target_not_allowed",
    ),
    ATTEST: (
        "operations_disabled",
        "operation_type_disabled",
        "signing_disabled",
        "target_not_allowed",
        "incomplete_crl_observation_evidence",
    ),
    UPSTREAM: (
        "operations_disabled",
        "operation_type_disabled",
        "target_not_allowed",
        "upstream_not_configured",
        "upstream_target_not_allowed",
        "upstream_not_applicable",
    ),
}
CAUSE_VALUES = {
    "operation_already_active",
    "operations_disabled",
    "operation_type_disabled",
    "tool_operations_disabled",
    "signing_disabled",
    "target_not_allowed",
    "incomplete_crl_observation_evidence",
    "upstream_not_configured",
    "upstream_target_not_allowed",
    "upstream_not_applicable",
    "evidence_missing",
    "up_to_date",
}
ITEM_KEYS = {"actionType", "fillable", "qualified", "suggested", "cause", "inFlight"}
INFLIGHT_KEYS = {"id", "status"}
INFLIGHT_STATUSES = {"queued", "running"}
PROJECTION_KEYS = {"actions", "items"} | ITEM_KEYS | INFLIGHT_KEYS
ID_PATTERN = r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$"
ID_RE = re.compile(ID_PATTERN)
ID_MAX_LENGTH = 67
PROTECTED_UPSTREAM_REASONS = {"protected_origin_class", "protected_source"}
CANARY = "W3-CANARY-9f4c2b-DO-NOT-EMIT"
REDACTION_PATTERNS = (
    CANARY,
    "user:pass@",
    "Bearer ",
    "Traceback",
    "/srv/internal",
    "https://",
    "http://",
)


def default_config(**updates: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "opsEnabled": True,
        "permittedTypes": list(ACTIONS),
        "toolOperations": True,
        "signingEnabled": True,
        "upstreamConfigured": True,
        "selectorMatches": True,
    }
    cfg.update(updates)
    return cfg


def complete_gaps() -> dict[str, Any]:
    return {
        "sbomObservation": {"status": "available"},
        "vulnObservation": {"status": "available"},
        "attestation": {"status": "available", "observationsComplete": True},
        "upstream": {"status": "verified", "reason": None},
    }


def missing_gaps() -> dict[str, Any]:
    return {
        "sbomObservation": {"status": "missing"},
        "vulnObservation": {"status": "missing"},
        "attestation": {"status": "missing", "observationsComplete": False},
        "upstream": {"status": "missing", "reason": None},
    }


def make_scenario(
    *,
    cfg: dict[str, Any] | None = None,
    scope_status: str = "active",
    gaps: dict[str, Any] | None = None,
    active: list[dict[str, Any]] | None = None,
    legacy_allow: bool = False,
) -> dict[str, Any]:
    return {
        "scope": {
            "status": scope_status,
            "source": "scope_repositories",
            "legacyAllowlistMatch": legacy_allow,
        },
        "config": cfg if cfg is not None else default_config(),
        "gaps": gaps if gaps is not None else complete_gaps(),
        "active": active or [],
    }


def in_flight_for(sc: dict[str, Any], action: str) -> dict[str, str] | None:
    rows = [
        row
        for row in sc["active"]
        if row.get("artifactId") == "subject"
        and row.get("actionType") == action
        and row.get("status") in INFLIGHT_STATUSES
    ]
    if not rows:
        return None
    latest = max(rows, key=lambda row: (row["createdAt"], row["id"]))
    return {"id": latest["id"], "status": latest["status"]}


def fillable_for(sc: dict[str, Any], action: str) -> bool:
    gaps = sc["gaps"]
    if action == GEN:
        return gaps["sbomObservation"]["status"] in {"missing", "invalid"}
    if action == SCAN:
        return gaps["vulnObservation"]["status"] in {"missing", "invalid"}
    if action == ATTEST:
        att = gaps["attestation"]
        return bool(att["observationsComplete"]) and att["status"] in {
            "missing",
            "invalid",
            "rejected",
            "execution_error",
            "stale",
        }
    up = gaps["upstream"]
    return (
        up["status"] in {"missing", "rejected", "execution_error"}
        and up.get("reason") not in PROTECTED_UPSTREAM_REASONS
    )


def step_failed(step: str, action: str, sc: dict[str, Any]) -> bool:
    cfg = sc["config"]
    gaps = sc["gaps"]
    if step == "operations_disabled":
        return not cfg["opsEnabled"]
    if step == "operation_type_disabled":
        return action not in cfg["permittedTypes"]
    if step == "tool_operations_disabled":
        return not cfg["toolOperations"]
    if step == "signing_disabled":
        return not cfg["signingEnabled"]
    if step == "target_not_allowed":
        return sc["scope"]["status"] != "active"
    if step == "incomplete_crl_observation_evidence":
        return not gaps["attestation"]["observationsComplete"]
    if step == "upstream_not_configured":
        return not cfg["upstreamConfigured"]
    if step == "upstream_target_not_allowed":
        return not cfg["selectorMatches"]
    if step == "upstream_not_applicable":
        return gaps["upstream"].get("reason") in PROTECTED_UPSTREAM_REASONS
    raise ValueError(f"unknown gate step: {step}")


def gate_failure(sc: dict[str, Any], action: str) -> str | None:
    for step in GATE_ORDER[action]:
        if step_failed(step, action, sc):
            return step
    return None


def evaluate_item(sc: dict[str, Any], action: str) -> dict[str, Any]:
    active = in_flight_for(sc, action)
    fillable = fillable_for(sc, action)
    if active is not None:
        qualified, suggested, cause = False, False, "operation_already_active"
    else:
        failure = gate_failure(sc, action)
        if failure is not None:
            qualified, suggested, cause = False, False, failure
        else:
            qualified = True
            suggested = fillable
            cause = "evidence_missing" if suggested else "up_to_date"
    return {
        "actionType": action,
        "fillable": fillable,
        "qualified": qualified,
        "suggested": suggested,
        "cause": cause,
        "inFlight": active,
    }


def evaluate_scenario(sc: dict[str, Any]) -> list[dict[str, Any]]:
    return [evaluate_item(sc, action) for action in ACTIONS]


def failing_scenario(action: str, steps: set[str]) -> dict[str, Any]:
    cfg = default_config()
    gaps = complete_gaps()
    scope_status = "active"
    legacy_allow = False
    if "operations_disabled" in steps:
        cfg["opsEnabled"] = False
    if "operation_type_disabled" in steps:
        cfg["permittedTypes"] = [item for item in ACTIONS if item != action]
    if "tool_operations_disabled" in steps:
        cfg["toolOperations"] = False
    if "signing_disabled" in steps:
        cfg["signingEnabled"] = False
    if "target_not_allowed" in steps:
        scope_status = "inactive"
        legacy_allow = True
    if "incomplete_crl_observation_evidence" in steps:
        gaps["attestation"]["observationsComplete"] = False
    if "upstream_not_configured" in steps:
        cfg["upstreamConfigured"] = False
    if "upstream_target_not_allowed" in steps:
        cfg["selectorMatches"] = False
    if "upstream_not_applicable" in steps:
        gaps["upstream"] = {
            "status": "not_applicable",
            "reason": "protected_origin_class",
        }
    return make_scenario(
        cfg=cfg,
        scope_status=scope_status,
        gaps=gaps,
        legacy_allow=legacy_allow,
    )


def inflight_errors(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"{where}: expected object or null"]
    errors: list[str] = []
    if set(value) != INFLIGHT_KEYS:
        errors.append(f"{where}: keys")
    if value.get("status") not in INFLIGHT_STATUSES:
        errors.append(f"{where}: status")
    ident = value.get("id")
    if (
        not isinstance(ident, str)
        or not 3 <= len(ident) <= ID_MAX_LENGTH
        or ID_RE.fullmatch(ident) is None
    ):
        errors.append(f"{where}: id")
    return errors


def projection_errors(actions: Any) -> list[str]:
    if not isinstance(actions, dict):
        return ["actions: expected object"]
    errors: list[str] = []
    if set(actions) != {"items"}:
        errors.append("actions: keys")
    items = actions.get("items")
    if not isinstance(items, list) or len(items) != 4:
        errors.append("actions.items: expected four items")
        return errors
    for index, action in enumerate(ACTIONS):
        item = items[index]
        where = f"items[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{where}: expected object")
            continue
        if set(item) != ITEM_KEYS:
            errors.append(f"{where}: keys")
        if item.get("actionType") != action:
            errors.append(f"{where}: actionType order")
        for key in ("fillable", "qualified", "suggested"):
            if type(item.get(key)) is not bool:
                errors.append(f"{where}.{key}: expected boolean")
        if item.get("cause") not in CAUSE_VALUES:
            errors.append(f"{where}.cause: value")
        errors.extend(inflight_errors(item.get("inFlight"), f"{where}.inFlight"))
    return errors


def wrapped_projection_errors(fragment: Any) -> list[str]:
    if not isinstance(fragment, dict) or set(fragment) != {"actions"}:
        return ["fragment: expected only actions"]
    return projection_errors(fragment["actions"])


def forbidden_keys_in(node: Any, forbidden: set[str]) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key in forbidden:
                found.add(key)
            found |= forbidden_keys_in(value, forbidden)
    elif isinstance(node, list):
        for value in node:
            found |= forbidden_keys_in(value, forbidden)
    return found


def redaction_errors(node: Any) -> list[str]:
    text = json.dumps(node, ensure_ascii=False, sort_keys=True)
    return [pattern for pattern in REDACTION_PATTERNS if pattern in text]


def contract_errors(c: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    def want(condition: bool, message: str) -> None:
        if not condition:
            errors.append(message)

    want(c.get("id") == "artifact-assessment-actions", "id")
    want(c.get("version") == "w3-c-actions-v1", "version")
    want(c.get("status") == "offline-frozen-contract", "status")
    want(
        c.get("extends")
        == {
            "contractVersion": "b1-artifact-assessment-v1",
            "schemaFile": "detail.schema.json",
            "container": "actions",
            "mode": "b2-declared-extension",
            "b1Modified": False,
        },
        "extends",
    )
    want(c.get("actions") == list(ACTIONS), "actions")
    ext = c.get("extension", {})
    want(ext.get("container") == "actions", "extension.container")
    want(ext.get("itemsField") == "items", "extension.itemsField")
    want(
        ext.get("itemKeys")
        == ["actionType", "fillable", "qualified", "suggested", "cause", "inFlight"],
        "extension.itemKeys",
    )
    want(ext.get("itemCount") == 4, "extension.itemCount")
    want(ext.get("additionalProperties") is False, "extension.additionalProperties")
    flight = ext.get("inFlight", {})
    want(flight.get("nullable") is True, "inFlight.nullable")
    want(flight.get("objectKeys") == ["id", "status"], "inFlight.objectKeys")
    want(flight.get("statuses") == ["queued", "running"], "inFlight.statuses")
    want(flight.get("idPattern") == ID_PATTERN, "inFlight.idPattern")
    want(flight.get("idMinLength") == 3, "inFlight.idMinLength")
    want(flight.get("idMaxLength") == ID_MAX_LENGTH, "inFlight.idMaxLength")
    want(flight.get("additionalProperties") is False, "inFlight.additionalProperties")

    fields = c.get("fields", {})
    want(fields.get("actionType", {}).get("values") == list(ACTIONS), "fields.actionType")
    for key in ("fillable", "qualified", "suggested"):
        want(fields.get(key, {}).get("type") == "boolean", f"fields.{key}.type")
    cause = fields.get("cause", {})
    want(
        set(cause.get("values", [])) == CAUSE_VALUES
        and len(cause.get("values", [])) == len(CAUSE_VALUES),
        "fields.cause.values",
    )
    want(cause.get("suggestedValue") == "evidence_missing", "fields.cause.suggestedValue")
    want(cause.get("satisfiedValue") == "up_to_date", "fields.cause.satisfiedValue")
    flight_field = fields.get("inFlight", {})
    want(flight_field.get("objectKeys") == ["id", "status"], "fields.inFlight.keys")
    want(flight_field.get("statuses") == ["queued", "running"], "fields.inFlight.statuses")
    want(flight_field.get("projection") == ["id", "status"], "fields.inFlight.projection")

    want(
        c.get("bounds")
        == {
            "itemsExact": 4,
            "itemKeysExact": 6,
            "inFlightKeysExact": 2,
            "inFlightStatusCount": 2,
            "actionTypeCount": 4,
            "causeCount": 12,
            "itemAdditionalProperties": False,
            "inFlightAdditionalProperties": False,
            "scopeAuthorities": ["scope_repositories"],
            "legacyExactAllowlistFallback": False,
            "legacyOnlyActionExcluded": True,
        },
        "bounds",
    )
    want(
        c.get("inFlightSelection")
        == {
            "sameArtifact": True,
            "sameActionType": True,
            "statusesIn": ["queued", "running"],
            "latestOrder": ["createdAt:desc", "id:desc"],
            "filterByScope": False,
            "filterBySwitches": False,
            "includeLegacyActionTypes": False,
            "returnedProjection": ["id", "status"],
            "visibleWhenOutOfScope": True,
        },
        "inFlightSelection",
    )
    want(
        c.get("gateOrder") == {key: list(value) for key, value in GATE_ORDER.items()},
        "gateOrder",
    )
    want(
        c.get("gateEvaluation")
        == {
            "firstFailureWins": True,
            "fallback": False,
            "activePrecedesAll": True,
            "resultOnFailure": {"qualified": False, "suggested": False},
        },
        "gateEvaluation",
    )
    want(
        c.get("fillableRules")
        == {
            "independentOf": [
                "opsEnabled",
                "permittedTypes",
                "toolOperations",
                "signingEnabled",
                "scope",
                "inFlight",
            ],
            "byAction": {
                GEN: {"source": "sbomObservation", "statusIn": ["missing", "invalid"]},
                SCAN: {"source": "vulnObservation", "statusIn": ["missing", "invalid"]},
                ATTEST: {
                    "source": "attestation",
                    "statusIn": [
                        "missing",
                        "invalid",
                        "rejected",
                        "execution_error",
                        "stale",
                    ],
                    "requiresObservationsComplete": True,
                },
                UPSTREAM: {
                    "source": "upstream",
                    "statusIn": ["missing", "rejected", "execution_error"],
                    "reasonNotIn": ["protected_origin_class", "protected_source"],
                    "notApplicableIsFalse": True,
                },
            },
        },
        "fillableRules",
    )
    want(
        c.get("resultRules")
        == {
            "activeFirst": True,
            "qualified": "no inFlight and no hard gate failure",
            "suggested": "qualified and fillable",
            "causePrecedence": [
                "operation_already_active",
                "first_failed_hard_gate",
                "evidence_missing",
                "up_to_date",
            ],
            "recommendedCause": "evidence_missing",
            "satisfiedCause": "up_to_date",
            "gateFailureNeverFallsBack": True,
            "satisfiedNotMean": [
                "verified",
                "trusted",
                "policy_accepted",
                "authorized",
                "released",
            ],
        },
        "resultRules",
    )
    want(
        c.get("scopeRules")
        == {
            "authority": "server-managed-scope-only",
            "source": "scope_repositories",
            "invalidScopeGate": "target_not_allowed",
            "legacyExactAllowlistFallback": False,
            "hideOutOfScopeInFlight": False,
            "crossRepositoryDisclosure": False,
            "legacyFactMutation": False,
        },
        "scopeRules",
    )
    want(
        c.get("legacyIsolation")
        == {
            "legacyActionOrder": list(LEGACY_ACTIONS),
            "newActionOrder": list(ACTIONS),
            "legacyOnlyActions": ["verify-artifact"],
            "legacyActiveEntersInFlight": False,
            "legacyVerificationAffectsNewSuggested": False,
            "legacyEndpointAndGoldenUnchanged": True,
            "legacyFixedPolicyRecommendationForNew": False,
            "separateBaselineOnly": True,
        },
        "legacyIsolation",
    )
    want(
        c.get("redaction")
        == {
            "staticProjectionOnly": True,
            "prohibitedValueClasses": [
                "secret",
                "registry_token",
                "authorization_header",
                "upstream_userinfo",
                "stack_trace",
                "internal_path",
                "canary",
                "policy_conclusion",
                "trust_conclusion",
                "release_conclusion",
            ],
            "onlyProjectedKeys": [
                "actions",
                "items",
                "actionType",
                "fillable",
                "qualified",
                "suggested",
                "cause",
                "inFlight",
                "id",
                "status",
            ],
            "runtimeZeroWriteAndNoOutboundDeferredTo": ["I2", "W4"],
            "w3DoesNotClaimRuntimeReadOnlyPass": True,
        },
        "redaction",
    )
    want(
        c.get("references")
        == {
            "schema": "docs/contracts/artifact-assessment/detail.schema.json",
            "contract": "docs/contracts/artifact-assessment/contract.json",
            "design": "docs/review-handoffs/artifact-assessment-actions-design.md",
        },
        "references",
    )
    return errors


def get_samples() -> dict[str, dict[str, Any]]:
    return {sample["id"]: sample for sample in ACTIONS_CONTRACT["syntheticSamples"]}


def items_map(sample: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["actionType"]: item for item in sample["expected"]["items"]}


def item_state(item: dict[str, Any]) -> tuple[Any, ...]:
    return (
        item["fillable"],
        item["qualified"],
        item["suggested"],
        item["cause"],
        item["inFlight"],
    )


def expected_legacy_rows() -> list[dict[str, Any]]:
    return [
        {
            "operationType": GEN,
            "eligible": True,
            "recommended": True,
            "reasonCode": "evidence_missing",
            "activeOperation": None,
        },
        {
            "operationType": SCAN,
            "eligible": True,
            "recommended": True,
            "reasonCode": "evidence_missing",
            "activeOperation": None,
        },
        {
            "operationType": ATTEST,
            "eligible": False,
            "recommended": False,
            "reasonCode": "incomplete_crl_observation_evidence",
            "activeOperation": None,
        },
        {
            "operationType": "verify-artifact",
            "eligible": False,
            "recommended": False,
            "reasonCode": "operation_already_active",
            "activeOperation": {
                "id": "op-legacy-verify-1",
                "operationType": "verify-artifact",
                "status": "running",
                "createdAt": "2026-01-01T00:00:05.000Z",
                "updatedAt": "2026-01-01T00:00:06.000Z",
                "links": {"self": "/api/v1/operations/op-legacy-verify-1"},
            },
        },
        {
            "operationType": UPSTREAM,
            "eligible": True,
            "recommended": True,
            "reasonCode": "evidence_missing",
            "activeOperation": None,
        },
    ]


def provenance_errors(
    provenance: dict[str, Any], b1_contract: dict[str, Any]
) -> list[str]:
    errors: list[str] = []
    if provenance.get("accepted") is not True:
        errors.append("accepted")
    if provenance.get("source") != "independent_synthetic_legacy_http":
        errors.append("source")
    if provenance.get("sameBaseAsB1") is not True:
        errors.append("sameBaseAsB1")
    if provenance.get("realHttpClaimed") is not False:
        errors.append("realHttpClaimed")
    if set(provenance.get("rejectedSources", [])) != set(
        b1_contract["legacyHttpForbiddenSubstitutes"]
    ):
        errors.append("rejectedSources")
    return errors


def baseline_errors(baseline: dict[str, Any], b1_contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if baseline.get("fixture") != "C-SYN-BASELINE":
        errors.append("fixture")
    if baseline.get("sampleRef") != "C-SYN-LEGACY":
        errors.append("sampleRef")
    legacy = baseline.get("legacySystem", {})
    field_order = legacy.get("fieldOrder")
    if field_order != [
        "operationType",
        "eligible",
        "recommended",
        "reasonCode",
        "activeOperation",
    ]:
        errors.append("fieldOrder")
    rows = legacy.get("rows")
    if not isinstance(rows, list) or len(rows) != 5:
        errors.append("rows")
    else:
        reconstructed = [
            dict(zip(field_order or [], row)) if isinstance(row, list) else row
            for row in rows
        ]
        if reconstructed != expected_legacy_rows():
            errors.append("legacy values")
    new_system = baseline.get("newSystem", {})
    if new_system.get("actionNames") != list(ACTIONS):
        errors.append("new actionNames")
    errors.extend(
        provenance_errors(baseline.get("provenance", {}), b1_contract)
    )
    return errors


class ActionContractTests(unittest.TestCase):
    def test_contract_declarations(self) -> None:
        self.assertEqual([], contract_errors(ACTIONS_CONTRACT))

    def test_contract_mutations_are_rejected(self) -> None:
        mutations: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
            (
                "gate order",
                lambda c: c["gateOrder"][GEN].reverse(),
            ),
            (
                "action order",
                lambda c: c["actions"].reverse(),
            ),
            (
                "independent fillable",
                lambda c: c["fillableRules"]["independentOf"].remove("scope"),
            ),
            (
                "legacy allowlist fallback",
                lambda c: c["scopeRules"].__setitem__(
                    "legacyExactAllowlistFallback", True
                ),
            ),
            (
                "legacy active isolation",
                lambda c: c["legacyIsolation"].__setitem__(
                    "legacyActiveEntersInFlight", True
                ),
            ),
            (
                "legacy action reintroduced",
                lambda c: c["fields"]["actionType"]["values"].append(
                    "verify-artifact"
                ),
            ),
            (
                "inflight status widened",
                lambda c: c["extension"]["inFlight"]["statuses"].append("completed"),
            ),
            (
                "active priority disabled",
                lambda c: c["resultRules"].__setitem__("activeFirst", False),
            ),
            (
                "cause removed",
                lambda c: c["fields"]["cause"]["values"].remove("up_to_date"),
            ),
            (
                "bounds widened",
                lambda c: c["bounds"].__setitem__("itemKeysExact", 7),
            ),
            (
                "projection key widened",
                lambda c: c["redaction"]["onlyProjectedKeys"].append("debug"),
            ),
            (
                "scope source replaced",
                lambda c: c["scopeRules"].__setitem__("source", "legacy-exact"),
            ),
        ]
        for name, mutate in mutations:
            with self.subTest(name=name):
                changed = copy.deepcopy(ACTIONS_CONTRACT)
                mutate(changed)
                self.assertNotEqual([], contract_errors(changed))


class ActionSampleTests(unittest.TestCase):
    def test_inflight_id_accepts_real_queue_shape_and_rejects_overlimit(self) -> None:
        max_id = "op-" + "a" * 64
        self.assertEqual(67, len(max_id))
        self.assertEqual(
            [],
            inflight_errors({"id": max_id, "status": "queued"}, "inFlight"),
        )
        overlimit = max_id + "a"
        self.assertNotEqual(
            [],
            inflight_errors({"id": overlimit, "status": "queued"}, "inFlight"),
        )
        items = copy.deepcopy(get_samples()["C-SYN-COMPLETE"]["expected"]["items"])
        items[0]["inFlight"] = {"id": overlimit, "status": "queued"}
        self.assertNotEqual([], projection_errors({"items": items}))
        active_oos = get_samples()["C-SYN-ACTIVE-OOS"]
        active_id = active_oos["expected"]["items"][0]["inFlight"]["id"]
        self.assertEqual(67, len(active_id))
        self.assertRegex(active_id, r"^op-[0-9a-f]{64}$")

    def test_b1_protected_source_reason_is_equivalent_to_legacy_reason(self) -> None:
        sample = get_samples()["C-SYN-UP-PROTECT"]
        legacy = copy.deepcopy(sample["scenario"])
        self.assertEqual(
            "protected_origin_class", legacy["gaps"]["upstream"]["reason"]
        )
        b1_scenario = copy.deepcopy(legacy)
        b1_scenario["gaps"]["upstream"]["reason"] = "protected_source"
        expected_upstream = items_map(sample)[UPSTREAM]
        for reason, scenario in (
            ("protected_origin_class", legacy),
            ("protected_source", b1_scenario),
        ):
            with self.subTest(reason=reason):
                item = evaluate_item(scenario, UPSTREAM)
                self.assertEqual(expected_upstream, item)
                self.assertEqual("upstream_not_applicable", item["cause"])
                self.assertFalse(item["qualified"])
                self.assertFalse(item["suggested"])
                self.assertFalse(item["fillable"])

    def test_required_samples_exist(self) -> None:
        samples = get_samples()
        required = {
            "C-SYN-COMPLETE",
            "C-SYN-MISSING",
            "C-SYN-OPS-OFF",
            "C-SYN-ATT-SIGN",
            "C-SYN-ATT-SCOPE",
            "C-SYN-UP-TARGET",
            "C-SYN-UP-PROTECT",
            "C-SYN-ACTIVE-OOS",
            "C-SYN-LEGACY",
            "C-SYN-STALE",
            "C-SYN-KEYS",
            "C-SYN-SECRET",
        }
        self.assertLessEqual(required, set(samples))
        self.assertEqual("C-SYN-BASELINE", ACTIONS_CONTRACT["baseline"]["fixture"])

    def test_behavior_samples_match_independent_oracle(self) -> None:
        for sample in ACTIONS_CONTRACT["syntheticSamples"]:
            if "scenario" not in sample:
                continue
            with self.subTest(sample=sample["id"]):
                self.assertEqual({"items"}, set(sample["expected"]))
                self.assertEqual(
                    evaluate_scenario(sample["scenario"]),
                    sample["expected"]["items"],
                )
                fragment = {"actions": {"items": sample["expected"]["items"]}}
                self.assertEqual([], wrapped_projection_errors(fragment))

    def test_all_projected_samples_are_closed_and_clean(self) -> None:
        forbidden = set(B1_CONTRACT["forbidden"])
        for sample in ACTIONS_CONTRACT["syntheticSamples"]:
            if "scenario" not in sample:
                continue
            with self.subTest(sample=sample["id"]):
                fragment = {"actions": {"items": sample["expected"]["items"]}}
                self.assertEqual([], wrapped_projection_errors(fragment))
                self.assertEqual(set(), forbidden_keys_in(fragment, forbidden))
                self.assertEqual([], redaction_errors(fragment))

    def test_acceptance_table_core_points(self) -> None:
        samples = get_samples()

        complete = items_map(samples["C-SYN-COMPLETE"])
        for action in ACTIONS:
            self.assertEqual(
                (False, True, False, "up_to_date", None),
                item_state(complete[action]),
            )

        missing = items_map(samples["C-SYN-MISSING"])
        for action in (GEN, SCAN, UPSTREAM):
            self.assertEqual(
                (True, True, True, "evidence_missing", None),
                item_state(missing[action]),
            )
        self.assertEqual(
            (
                False,
                False,
                False,
                "incomplete_crl_observation_evidence",
                None,
            ),
            item_state(missing[ATTEST]),
        )

        ops_off = items_map(samples["C-SYN-OPS-OFF"])
        for action in (GEN, SCAN, UPSTREAM):
            self.assertEqual(
                (True, False, False, "operations_disabled", None),
                item_state(ops_off[action]),
            )
        self.assertEqual(
            (False, False, False, "operations_disabled", None),
            item_state(ops_off[ATTEST]),
        )

        att_sign = items_map(samples["C-SYN-ATT-SIGN"])
        self.assertEqual(
            (False, False, False, "signing_disabled", None),
            item_state(att_sign[ATTEST]),
        )
        att_scope = items_map(samples["C-SYN-ATT-SCOPE"])
        self.assertEqual(
            (False, False, False, "target_not_allowed", None),
            item_state(att_scope[ATTEST]),
        )

        up_target = items_map(samples["C-SYN-UP-TARGET"])
        self.assertEqual(
            (False, False, False, "upstream_target_not_allowed", None),
            item_state(up_target[UPSTREAM]),
        )
        up_protect = items_map(samples["C-SYN-UP-PROTECT"])
        self.assertEqual(
            (False, False, False, "upstream_not_applicable", None),
            item_state(up_protect[UPSTREAM]),
        )

        active_oos = items_map(samples["C-SYN-ACTIVE-OOS"])
        self.assertEqual(
            (
                True,
                False,
                False,
                "operation_already_active",
                {"id": "op-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "status": "queued"},
            ),
            item_state(active_oos[GEN]),
        )
        self.assertEqual(
            (True, False, False, "target_not_allowed", None),
            item_state(active_oos[SCAN]),
        )

        stale = items_map(samples["C-SYN-STALE"])
        self.assertEqual(
            (True, True, True, "evidence_missing", None),
            item_state(stale[ATTEST]),
        )

        legacy = samples["C-SYN-LEGACY"]
        legacy_items = legacy["expected"]["items"]
        self.assertEqual(list(ACTIONS), [item["actionType"] for item in legacy_items])
        self.assertNotIn("verify-artifact", [item["actionType"] for item in legacy_items])
        self.assertNotIn("op-legacy-verify-1", json.dumps(legacy_items))
        for action in (GEN, SCAN, UPSTREAM):
            self.assertEqual(
                (True, True, True, "evidence_missing", None),
                item_state(items_map(legacy)[action]),
            )
        self.assertEqual(
            (
                False,
                False,
                False,
                "incomplete_crl_observation_evidence",
                None,
            ),
            item_state(items_map(legacy)[ATTEST]),
        )

        active_priority = items_map(samples["C-SYN-ACTIVE-PRIORITY"])
        self.assertEqual(
            (
                True,
                False,
                False,
                "operation_already_active",
                {"id": "op-sbom-5", "status": "running"},
            ),
            item_state(active_priority[GEN]),
        )
        self.assertEqual(
            (True, False, False, "operations_disabled", None),
            item_state(active_priority[SCAN]),
        )

    def test_fillable_rules_and_independence(self) -> None:
        base_gaps = {
            "sbomObservation": {"status": "missing"},
            "vulnObservation": {"status": "missing"},
            "attestation": {"status": "stale", "observationsComplete": True},
            "upstream": {"status": "missing", "reason": None},
        }
        base = make_scenario(gaps=copy.deepcopy(base_gaps))
        for action in ACTIONS:
            self.assertTrue(fillable_for(base, action))

        variants: list[dict[str, Any]] = []
        cfg = default_config()
        cfg["opsEnabled"] = False
        variants.append(make_scenario(cfg=cfg, gaps=copy.deepcopy(base_gaps)))
        cfg = default_config()
        cfg["permittedTypes"] = []
        variants.append(make_scenario(cfg=cfg, gaps=copy.deepcopy(base_gaps)))
        cfg = default_config()
        cfg["toolOperations"] = False
        variants.append(make_scenario(cfg=cfg, gaps=copy.deepcopy(base_gaps)))
        cfg = default_config()
        cfg["signingEnabled"] = False
        variants.append(make_scenario(cfg=cfg, gaps=copy.deepcopy(base_gaps)))
        variants.append(
            make_scenario(
                scope_status="inactive",
                legacy_allow=True,
                gaps=copy.deepcopy(base_gaps),
            )
        )
        for variant in variants:
            for action in ACTIONS:
                self.assertTrue(fillable_for(variant, action))

        for action in ACTIONS:
            active = [
                {
                    "artifactId": "subject",
                    "actionType": action,
                    "status": "queued",
                    "id": "op-active-1",
                    "createdAt": "2026-01-01T00:00:01.000Z",
                }
            ]
            sc = make_scenario(gaps=copy.deepcopy(base_gaps), active=active)
            item = evaluate_item(sc, action)
            self.assertTrue(item["fillable"])
            self.assertFalse(item["qualified"])
            self.assertFalse(item["suggested"])
            self.assertEqual("operation_already_active", item["cause"])

        gaps = complete_gaps()
        for status in (
            "available",
            "missing",
            "invalid",
            "verified",
            "rejected",
            "execution_error",
            "not_applicable",
            "stale",
            "unknown",
        ):
            gaps["sbomObservation"] = {"status": status}
            gaps["vulnObservation"] = {"status": status}
            sc = make_scenario(gaps=copy.deepcopy(gaps))
            expected = status in {"missing", "invalid"}
            self.assertEqual(expected, fillable_for(sc, GEN))
            self.assertEqual(expected, fillable_for(sc, SCAN))

        for observations_complete in (True, False):
            for status in (
                "available",
                "missing",
                "invalid",
                "rejected",
                "execution_error",
                "stale",
                "verified",
                "unknown",
                "not_covered",
            ):
                gaps["attestation"] = {
                    "status": status,
                    "observationsComplete": observations_complete,
                }
                sc = make_scenario(gaps=copy.deepcopy(gaps))
                expected = observations_complete and status in {
                    "missing",
                    "invalid",
                    "rejected",
                    "execution_error",
                    "stale",
                }
                self.assertEqual(expected, fillable_for(sc, ATTEST))

        for status in (
            "verified",
            "rejected",
            "execution_error",
            "missing",
            "not_applicable",
            "available",
        ):
            for reason in (
                None,
                "protected_origin_class",
                "protected_source",
                "not_configured",
            ):
                gaps["upstream"] = {"status": status, "reason": reason}
                sc = make_scenario(gaps=copy.deepcopy(gaps))
                expected = (
                    status in {"missing", "rejected", "execution_error"}
                    and reason not in PROTECTED_UPSTREAM_REASONS
                )
                self.assertEqual(expected, fillable_for(sc, UPSTREAM))

    def test_every_gate_pair_uses_first_failure(self) -> None:
        for action, order in GATE_ORDER.items():
            for step in order:
                with self.subTest(action=action, pair=(step,)):
                    item = evaluate_item(failing_scenario(action, {step}), action)
                    self.assertEqual(step, item["cause"])
                    self.assertFalse(item["qualified"])
                    self.assertFalse(item["suggested"])
            for left in range(len(order)):
                for right in range(left + 1, len(order)):
                    steps = {order[left], order[right]}
                    with self.subTest(action=action, pair=(order[left], order[right])):
                        item = evaluate_item(failing_scenario(action, steps), action)
                        self.assertEqual(order[left], item["cause"])
                        self.assertFalse(item["qualified"])

    def test_scope_rejects_legacy_allowlist_and_keeps_scoped_target(self) -> None:
        gaps = missing_gaps()
        gaps["attestation"]["observationsComplete"] = True
        rejected = make_scenario(
            scope_status="inactive",
            legacy_allow=True,
            gaps=copy.deepcopy(gaps),
        )
        for action in ACTIONS:
            item = evaluate_item(rejected, action)
            self.assertEqual("target_not_allowed", item["cause"])
            self.assertFalse(item["qualified"])
            self.assertFalse(item["suggested"])
            self.assertTrue(item["fillable"])

        scoped = make_scenario(
            scope_status="active",
            legacy_allow=False,
            gaps=copy.deepcopy(gaps),
        )
        for action in ACTIONS:
            item = evaluate_item(scoped, action)
            self.assertEqual("evidence_missing", item["cause"])
            self.assertTrue(item["qualified"])
            self.assertTrue(item["suggested"])

    def test_inflight_latest_and_isolation(self) -> None:
        active = [
            {
                "artifactId": "subject",
                "actionType": GEN,
                "status": "queued",
                "id": "op-a",
                "createdAt": "2026-01-01T00:00:01.000Z",
            },
            {
                "artifactId": "subject",
                "actionType": GEN,
                "status": "running",
                "id": "op-b",
                "createdAt": "2026-01-01T00:00:02.000Z",
            },
            {
                "artifactId": "subject",
                "actionType": GEN,
                "status": "completed",
                "id": "op-z",
                "createdAt": "2026-01-01T00:00:09.000Z",
            },
            {
                "artifactId": "other",
                "actionType": GEN,
                "status": "running",
                "id": "op-c",
                "createdAt": "2026-01-01T00:00:08.000Z",
            },
            {
                "artifactId": "subject",
                "actionType": "verify-artifact",
                "status": "running",
                "id": "op-d",
                "createdAt": "2026-01-01T00:00:07.000Z",
            },
            {
                "artifactId": "subject",
                "actionType": SCAN,
                "status": "running",
                "id": "op-e",
                "createdAt": "2026-01-01T00:00:03.000Z",
            },
        ]
        sc = make_scenario(active=active)
        self.assertEqual({"id": "op-b", "status": "running"}, in_flight_for(sc, GEN))
        self.assertEqual({"id": "op-e", "status": "running"}, in_flight_for(sc, SCAN))
        self.assertIsNone(in_flight_for(sc, ATTEST))
        self.assertIsNone(in_flight_for(sc, UPSTREAM))

        tie = copy.deepcopy(active)
        tie.append(
            {
                "artifactId": "subject",
                "actionType": GEN,
                "status": "queued",
                "id": "op-y",
                "createdAt": "2026-01-01T00:00:02.000Z",
            }
        )
        self.assertEqual(
            {"id": "op-y", "status": "queued"},
            in_flight_for(make_scenario(active=tie), GEN),
        )


class KeyAndRedactionTests(unittest.TestCase):
    def test_c_keys_are_disjoint_and_contract_is_clean(self) -> None:
        forbidden = set(B1_CONTRACT["forbidden"])
        self.assertEqual(set(), PROJECTION_KEYS & forbidden)
        self.assertEqual(set(), forbidden_keys_in(ACTIONS_CONTRACT, forbidden))
        sample = get_samples()["C-SYN-KEYS"]
        self.assertEqual(PROJECTION_KEYS, set(sample["instanceKeys"]))
        self.assertEqual("C-SYN-COMPLETE", sample["cleanFragmentFrom"])
        injections = {
            (entry["key"], entry["target"]) for entry in sample["negativeInjections"]
        }
        for key, target in (
            ("eligibility", "item"),
            ("recommendation", "item"),
            ("up_to_date", "item"),
            ("activeOperations", "root"),
            ("fillableBy", "item"),
            ("reasonCode", "item"),
        ):
            self.assertIn((key, target), injections)
        probe = sample["valueProbe"]
        self.assertEqual("cause", probe["key"])
        self.assertEqual("up_to_date", probe["value"])
        self.assertTrue(probe["accepted"])

    def test_all_forbidden_keys_are_rejected_in_every_c_location(self) -> None:
        forbidden = set(B1_CONTRACT["forbidden"])
        clean = copy.deepcopy(get_samples()["C-SYN-COMPLETE"]["expected"]["items"])
        clean_actions = {"items": clean}
        self.assertEqual([], projection_errors(clean_actions))
        self.assertTrue(clean_actions["items"][0]["cause"] == "up_to_date")

        for entry in get_samples()["C-SYN-KEYS"]["negativeInjections"]:
            key = entry["key"]
            target = entry["target"]
            bad = copy.deepcopy(clean_actions)
            if target == "root":
                bad[key] = True
            else:
                bad["items"][0][key] = True
            with self.subTest(contractInjection=(key, target)):
                self.assertNotEqual([], projection_errors(bad))

        for key in sorted(forbidden):
            for target in ("root", "item", "inFlight"):
                bad = copy.deepcopy(clean_actions)
                if target == "root":
                    bad[key] = True
                elif target == "item":
                    bad["items"][0][key] = True
                else:
                    bad["items"][0]["inFlight"] = {
                        "id": "op-1",
                        "status": "queued",
                        key: True,
                    }
                with self.subTest(key=key, target=target):
                    self.assertNotEqual([], projection_errors(bad))

        invalid_cause = copy.deepcopy(clean_actions)
        invalid_cause["items"][0]["cause"] = "eligibility"
        self.assertNotEqual([], projection_errors(invalid_cause))

    def test_static_contract_and_projection_redaction(self) -> None:
        for pattern in REDACTION_PATTERNS:
            self.assertNotIn(pattern, ACTIONS_RAW)
        samples = get_samples()
        scenario = copy.deepcopy(samples["C-SYN-COMPLETE"]["scenario"])
        scenario["config"]["registryToken"] = CANARY
        scenario["config"]["authorization"] = "Bearer " + CANARY
        scenario["config"]["upstreamUrl"] = (
            "https://user:pass@example.invalid/team/app"
        )
        scenario["config"]["failureStack"] = (
            "Traceback (most recent call last) /srv/internal/secret.db"
        )
        items = evaluate_scenario(scenario)
        fragment = {"actions": {"items": items}}
        self.assertEqual([], wrapped_projection_errors(fragment))
        self.assertEqual([], redaction_errors(fragment))
        encoded = json.dumps(fragment, sort_keys=True)
        for value in (
            CANARY,
            "example.invalid",
            "Bearer ",
            "Traceback",
            "/srv/internal",
        ):
            self.assertNotIn(value, encoded)

        leaked = copy.deepcopy(fragment)
        leaked["actions"]["items"][0]["cause"] = "evidence_missing " + CANARY
        self.assertTrue(redaction_errors(leaked))

        extra = copy.deepcopy(fragment)
        extra["actions"]["items"][0]["inFlight"] = {
            "id": "op-1",
            "status": "queued",
            "detail": "Bearer " + CANARY,
        }
        self.assertNotEqual([], wrapped_projection_errors(extra))
        self.assertTrue(redaction_errors(extra))

        for sample in ACTIONS_CONTRACT["syntheticSamples"]:
            if "scenario" not in sample:
                continue
            text = json.dumps(sample["expected"]["items"], sort_keys=True)
            for word in ("trusted", "policy_accepted", "authorized", "released"):
                self.assertNotIn(word, text)
        self.assertEqual(
            ["I2", "W4"],
            ACTIONS_CONTRACT["redaction"]["runtimeZeroWriteAndNoOutboundDeferredTo"],
        )
        self.assertTrue(ACTIONS_CONTRACT["redaction"]["w3DoesNotClaimRuntimeReadOnlyPass"])


class BaselineAndIsolationTests(unittest.TestCase):
    def test_b1_legacy_policy_is_untouched(self) -> None:
        self.assertIsNone(B1_CONTRACT["legacyHttp"])
        self.assertEqual(
            "independent-frozen-input-required-or-source-separation-only",
            B1_CONTRACT["legacyHttpPolicy"],
        )
        self.assertEqual(
            ["projection_golden", "current_assessment_output"],
            B1_CONTRACT["legacyHttpForbiddenSubstitutes"],
        )

    def test_separated_synthetic_baseline_and_new_fragment(self) -> None:
        baseline = ACTIONS_CONTRACT["baseline"]
        self.assertEqual([], baseline_errors(baseline, B1_CONTRACT))
        rows = [
            dict(zip(baseline["legacySystem"]["fieldOrder"], row))
            for row in baseline["legacySystem"]["rows"]
        ]
        self.assertEqual(list(LEGACY_ACTIONS), [row["operationType"] for row in rows])
        self.assertEqual(expected_legacy_rows(), rows)

        new_items = get_samples()["C-SYN-LEGACY"]["expected"]["items"]
        self.assertEqual(list(ACTIONS), [item["actionType"] for item in new_items])
        self.assertNotIn("verify-artifact", [item["actionType"] for item in new_items])
        self.assertNotEqual(list(LEGACY_ACTIONS), [item["actionType"] for item in new_items])

        with_legacy = copy.deepcopy(get_samples()["C-SYN-LEGACY"]["scenario"])
        without_legacy = copy.deepcopy(with_legacy)
        without_legacy["active"] = [
            row
            for row in without_legacy["active"]
            if row["actionType"] != "verify-artifact"
        ]
        without_legacy["legacyFixedPolicy"] = "missing"
        self.assertEqual(
            evaluate_scenario(without_legacy),
            evaluate_scenario(with_legacy),
        )

    def test_baseline_substitution_and_claim_mutations_rejected(self) -> None:
        base = copy.deepcopy(ACTIONS_CONTRACT["baseline"])
        self.assertEqual([], baseline_errors(base, B1_CONTRACT))

        for substitute in B1_CONTRACT["legacyHttpForbiddenSubstitutes"]:
            changed = copy.deepcopy(base)
            changed["provenance"]["source"] = substitute
            with self.subTest(substitute=substitute):
                self.assertNotEqual([], provenance_errors(changed["provenance"], B1_CONTRACT))

        changed = copy.deepcopy(base)
        changed["provenance"]["realHttpClaimed"] = True
        self.assertNotEqual([], baseline_errors(changed, B1_CONTRACT))

        changed = copy.deepcopy(base)
        changed["provenance"]["sameBaseAsB1"] = False
        self.assertNotEqual([], baseline_errors(changed, B1_CONTRACT))

        changed = copy.deepcopy(base)
        changed["provenance"]["rejectedSources"].remove("projection_golden")
        self.assertNotEqual([], baseline_errors(changed, B1_CONTRACT))

        changed = copy.deepcopy(base)
        changed["legacySystem"]["rows"].pop()
        self.assertNotEqual([], baseline_errors(changed, B1_CONTRACT))

        changed = copy.deepcopy(base)
        verify_index = next(
            index
            for index, row in enumerate(changed["legacySystem"]["rows"])
            if row[0] == "verify-artifact"
        )
        changed["legacySystem"]["rows"][verify_index] = [
            "generate-artifact-sbom",
            True,
            False,
            "up_to_date",
            None,
        ]
        self.assertNotEqual([], baseline_errors(changed, B1_CONTRACT))

        changed = copy.deepcopy(base)
        changed["newSystem"]["actionNames"].append("verify-artifact")
        self.assertNotEqual([], baseline_errors(changed, B1_CONTRACT))


class DetailAndPaginationTests(unittest.TestCase):
    def test_real_detail_schema_and_sample_strict_subset(self) -> None:
        self.assertEqual("b1-artifact-assessment-v1", B1_CONTRACT["contractVersion"])
        self.assertEqual("detail.schema.json", B1_CONTRACT["schemaFile"])
        self.assertEqual("empty-object-only-in-b1", B1_CONTRACT["actionsMode"])
        self.assertEqual("actions", B1_CONTRACT["actionsKey"])
        self.assertEqual("instance-keys", B1_CONTRACT["forbiddenScope"])
        self.assertEqual(
            B1_CONTRACT["contractVersion"],
            ACTIONS_CONTRACT["extends"]["contractVersion"],
        )
        self.assertEqual(
            B1_CONTRACT["schemaFile"],
            ACTIONS_CONTRACT["extends"]["schemaFile"],
        )
        self.assertFalse(ACTIONS_CONTRACT["extends"]["b1Modified"])

        properties = set(B1_SCHEMA["properties"])
        required = set(B1_SCHEMA["required"])
        self.assertEqual(properties, required)
        self.assertEqual(13, len(properties))

        actions_def = B1_SCHEMA["$defs"]["actions"]
        self.assertEqual({}, actions_def["properties"])
        self.assertIs(False, actions_def["additionalProperties"])
        self.assertEqual({"$ref": "#/$defs/actions"}, B1_SCHEMA["properties"]["actions"])


if __name__ == "__main__":
    unittest.main()
