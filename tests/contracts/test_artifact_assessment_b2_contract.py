from __future__ import annotations
import copy
import hashlib
import json
import re
import unittest
from pathlib import Path
from typing import Any

from tests import test_w3_actions as c, test_w3_batch as d, b1_contract as b1

ROOT = Path(__file__).resolve().parents[2]
B2_DIR = ROOT / "docs" / "contracts" / "artifact-assessment"
B2 = "b2-artifact-assessment-v1"
DETAIL = "b2-final-detail.schema.json"
BATCH = "b2-final-batch.schema.json"
CONTRACT = "b2-final-contract.json"
EXAMPLES = "b2-final-examples.json"
B2_JSON = (DETAIL, BATCH, CONTRACT, EXAMPLES)
B2_DOC = B2_DIR / "b2-final-integration.md"
B1_DETAIL = "docs/contracts/artifact-assessment/detail.schema.json"
B1_CONTRACT = "docs/contracts/artifact-assessment/contract.json"
B1_EXAMPLE = "docs/contracts/artifact-assessment/example.json"
B1_ERROR = "docs/contracts/artifact-assessment/error.json"
ACTIONS_SRC = "docs/contracts/artifact-assessment/actions.json"
BATCH_SRC = "docs/contracts/artifact-assessment/batch.json"
SEED = "B2-FIXED-20261220"
SOURCE_HASHES = {
    B1_DETAIL: "6e278d5c98fe015414cdd4b3f889487da84a8ece3a6eafe12657e05710e35351",
    B1_CONTRACT: "f10899f774885f6d5dd9fc4511443fb1c8e2cab880e6d011c74d80fd5c804b75",
    B1_EXAMPLE: "02abcec865dedb3b1606a03874a445c64b4d6c179cbcafe9548184acc32adeb5",
    B1_ERROR: "5a580a5efb6923e89524caa834225f0835ff703277cebee2b2cff59c39ed1471",
    ACTIONS_SRC: "ab508837b3f9e7fd6a0a67fc86c50a6ae02297c7b3d1abd10dea2e26a6494a11",
    BATCH_SRC: "6fa2469445e1eddaffd904ab394e93df8915413b26c508a80f5fd7e0a383c119",
}


def alias(name: str) -> str:
    return "art-" + hashlib.sha256(f"{SEED}|{name}".encode()).hexdigest()


Z = alias("Z")
W = alias("W")


def project_leaves(detail: dict[str, Any], leaf_paths: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for path in leaf_paths:
        src: Any = detail
        dst = out
        parts = path.split(".")
        for i, key in enumerate(parts):
            src = src[key]
            if i == len(parts) - 1:
                dst[key] = copy.deepcopy(src)
            else:
                dst = dst.setdefault(key, {})
    return out


def build_detail_schema() -> dict[str, Any]:
    act = c.ACTIONS_CONTRACT
    ext = act["extension"]
    flight = ext["inFlight"]
    lim = d.BATCH["limits"]
    dp = d.BATCH["detailPagination"]
    cause_values = list(act["fields"]["cause"]["values"])

    def action_item(action: str) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "actionType": {"const": action},
                "fillable": {"type": "boolean"},
                "qualified": {"type": "boolean"},
                "suggested": {"type": "boolean"},
                "cause": {"$ref": "#/$defs/cause"},
                "inFlight": {"$ref": "#/$defs/inFlight"},
            },
            "required": list(ext["itemKeys"]),
            "additionalProperties": False,
        }

    boundary = {
        "evidenceLimitDefault": dp["evidenceLimit"]["default"],
        "evidenceLimitMin": dp["evidenceLimit"]["min"],
        "evidenceLimitMax": dp["evidenceLimit"]["max"],
        "evidenceTotalMax": lim["evidenceTotalMax"],
        "membersMax": lim["membersMax"],
        "cursorTotalLength": lim["cursorTotalLength"],
        "nextHeader": dp["nextHeader"],
        "cursorInBody": dp["cursorInBody"],
    }
    defs = {
        "actions": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": ext["itemCount"],
                    "maxItems": ext["itemCount"],
                    "prefixItems": [action_item(a) for a in c.ACTIONS],
                    "items": False,
                }
            },
            "required": ["items"],
            "additionalProperties": False,
        },
        "cause": {"type": "string", "enum": cause_values},
        "inFlight": {
            "type": ["object", "null"],
            "properties": {
                "id": {
                    "type": "string",
                    "pattern": flight["idPattern"],
                    "minLength": flight["idMinLength"],
                    "maxLength": flight["idMaxLength"],
                },
                "status": {"type": "string", "enum": list(flight["statuses"])},
            },
            "required": list(flight["objectKeys"]),
            "additionalProperties": False,
        },
        "evidence": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "maxItems": lim["evidenceLimitMax"],
                    "items": {"$ref": "detail.schema.json#/$defs/evidenceItem"},
                },
                "verifiedCount": {"$ref": "detail.schema.json#/$defs/evidence/properties/verifiedCount"},
                "candidateCount": {"$ref": "detail.schema.json#/$defs/evidence/properties/candidateCount"},
                "counts": {"$ref": "detail.schema.json#/$defs/statusCounts"},
                "latestObservedAt": {"$ref": "detail.schema.json#/$defs/evidence/properties/latestObservedAt"},
                "latestVerifiedObservedAt": {
                    "$ref": "detail.schema.json#/$defs/evidence/properties/latestVerifiedObservedAt"
                },
                "truncated": {"$ref": "detail.schema.json#/$defs/evidence/properties/truncated"},
            },
            "required": list(d.SCHEMA["$defs"]["evidence"]["required"]),
            "additionalProperties": False,
        },
        "pageRequest": {
            "type": "object",
            "properties": {
                "evidenceLimit": {"type": "string", "pattern": "^(?:[1-9]|[1-9][0-9]|100)$"},
                "evidenceCursor": {
                    "type": "string",
                    "pattern": d.BATCH["cursor"]["shape"]["pattern"],
                    "minLength": lim["cursorTotalLength"],
                    "maxLength": lim["cursorTotalLength"],
                },
            },
            "additionalProperties": False,
        },
        "pageBoundary": {
            "type": "object",
            "properties": {k: {"const": v} for k, v in boundary.items()},
            "required": list(boundary),
            "additionalProperties": False,
        },
        "error": {"$ref": "detail.schema.json#/$defs/error"},
    }
    core_refs = {
        "artifactId": "artifactId",
        "repositoryUri": "repositoryUri",
        "digest": "digest",
        "evaluatedAt": "timestamp",
        "scope": "scope",
        "manifests": "manifests",
        "members": "members",
        "observations": "observations",
        "gaps": "gaps",
        "origins": "origins",
        "legacy": "legacy",
    }
    props = {k: {"$ref": f"detail.schema.json#/$defs/{v}"} for k, v in core_refs.items()}
    props["evidence"] = {"$ref": "#/$defs/evidence"}
    props["actions"] = {"$ref": "#/$defs/actions"}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://contracts.example.invalid/artifact-assessment/b2-final-detail.schema.json",
        "title": "ArtifactAssessment B2 final single-artifact detail",
        "description": "Closed B2 detail response extending B1 primitives with C actions.items and D evidence pagination bounds.",
        "type": "object",
        "$defs": defs,
        "properties": props,
        "required": list(d.SCHEMA["required"]),
        "additionalProperties": False,
    }


def build_batch_schema() -> dict[str, Any]:
    bs = d.BATCH["batchSummary"]
    messages = d.BATCH["errors"]["messages"]

    def item_error_branch(code: str) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "code": {"const": code},
                "message": {"const": messages[code]},
                "requestId": {"$ref": "detail.schema.json#/$defs/id"},
            },
            "required": list(bs["itemErrorKeys"]),
            "additionalProperties": False,
        }

    defs = {
        "summaryEvidence": {
            "type": "object",
            "properties": {
                "verifiedCount": {"$ref": "detail.schema.json#/$defs/evidence/properties/verifiedCount"},
                "candidateCount": {"$ref": "detail.schema.json#/$defs/evidence/properties/candidateCount"},
                "counts": {"$ref": "detail.schema.json#/$defs/statusCounts"},
                "latestObservedAt": {"$ref": "detail.schema.json#/$defs/evidence/properties/latestObservedAt"},
                "latestVerifiedObservedAt": {
                    "$ref": "detail.schema.json#/$defs/evidence/properties/latestVerifiedObservedAt"
                },
            },
            "required": [
                k for k in d.SCHEMA["$defs"]["evidence"]["required"] if k not in ("items", "truncated")
            ],
            "additionalProperties": False,
        },
        "summaryMembers": {
            "type": "object",
            "properties": {
                "memberCount": {"$ref": "detail.schema.json#/$defs/members/properties/memberCount"},
                "verifiedCount": {"$ref": "detail.schema.json#/$defs/members/properties/verifiedCount"},
            },
            "required": ["memberCount", "verifiedCount"],
            "additionalProperties": False,
        },
        "summary": {
            "type": "object",
            "properties": {
                "artifactId": {"$ref": "detail.schema.json#/$defs/artifactId"},
                "repositoryUri": {"$ref": "detail.schema.json#/$defs/repositoryUri"},
                "digest": {"$ref": "detail.schema.json#/$defs/digest"},
                "evaluatedAt": {"$ref": "detail.schema.json#/$defs/timestamp"},
                "scope": {"$ref": "detail.schema.json#/$defs/scope"},
                "evidence": {"$ref": "#/$defs/summaryEvidence"},
                "manifests": {"$ref": "detail.schema.json#/$defs/manifests"},
                "members": {"$ref": "#/$defs/summaryMembers"},
                "legacy": {"$ref": "detail.schema.json#/$defs/legacy"},
            },
            "required": list(bs["rootKeys"]),
            "additionalProperties": False,
        },
        "availableItem": {
            "type": "object",
            "properties": {
                "artifactId": {"$ref": "detail.schema.json#/$defs/artifactId"},
                "status": {"const": "available"},
                "summary": {"$ref": "#/$defs/summary"},
            },
            "required": list(bs["availableItemKeys"]),
            "additionalProperties": False,
        },
        "unavailableItem": {
            "type": "object",
            "properties": {
                "artifactId": {"$ref": "detail.schema.json#/$defs/artifactId"},
                "status": {"const": "unavailable"},
                "error": {"$ref": "#/$defs/itemError"},
            },
            "required": list(bs["unavailableItemKeys"]),
            "additionalProperties": False,
        },
        "itemError": {"oneOf": [item_error_branch(code) for code in bs["itemErrorCodes"]]},
        "error": {"$ref": "detail.schema.json#/$defs/error"},
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://contracts.example.invalid/artifact-assessment/b2-final-batch.schema.json",
        "title": "ArtifactAssessment B2 batch summary response",
        "description": "Closed batch response union with a summary strictly limited to the D leaf-path list.",
        "type": "object",
        "$defs": defs,
        "properties": {
            "items": {
                "type": "array",
                "minItems": bs["rawOccurrences"]["min"],
                "maxItems": bs["rawOccurrences"]["max"],
                "items": {
                    "oneOf": [
                        {"$ref": "#/$defs/availableItem"},
                        {"$ref": "#/$defs/unavailableItem"},
                    ]
                },
            }
        },
        "required": list(bs["responseKeys"]),
        "additionalProperties": False,
    }


def build_contract() -> dict[str, Any]:
    base = d.BASE
    db = d.BATCH
    bs, dp, cur = db["batchSummary"], db["detailPagination"], db["cursor"]
    lim, err = db["limits"], db["errors"]
    act = c.ACTIONS_CONTRACT
    ext, iso = act["extension"], act["legacyIsolation"]
    runtime_claims = {
        "http": "NOT_VERIFIED",
        "zeroWrite": "NOT_VERIFIED",
        "noOutbound": "NOT_VERIFIED",
        "noNewPersistence": "NOT_VERIFIED",
        "cursorKeyLifecycle": "NOT_VERIFIED",
        "noNPlusOne": "NOT_VERIFIED",
        "performance": "NOT_VERIFIED",
    }
    return {
        "version": B2,
        "contractVersion": B2,
        "status": "offline-frozen-contract",
        "extends": {
            "contractVersion": base["contractVersion"],
            "mode": "declared-compatible-extension",
            "b1Modified": False,
            "silentReinterpretation": False,
            "c": act["version"],
            "d": db["contractVersion"],
        },
        "compatibility": {
            "b1": {
                "version": base["contractVersion"],
                "unchanged": True,
                "actions": "empty-object-only",
                "reinterpretedAsB2": False,
            },
            "b2": {
                "version": B2,
                "extends": base["contractVersion"],
                "additions": ["actions.items", "detail-pagination", "batch-summary"],
                "cVersion": act["version"],
                "dVersion": db["contractVersion"],
                "otherCoreUnchanged": True,
            },
        },
        "references": {
            "b1": {
                "contractVersion": base["contractVersion"],
                "schema": B1_DETAIL,
                "contract": B1_CONTRACT,
                "example": B1_EXAMPLE,
                "error": B1_ERROR,
                "actionsContract": ACTIONS_SRC,
            },
            "c": {
                "version": act["version"],
                "source": ACTIONS_SRC,
                "actions": act["actions"],
                "extension": ext,
                "gateOrder": act["gateOrder"],
                "gateEvaluation": act["gateEvaluation"],
                "legacyIsolation": iso,
            },
            "d": {"version": db["contractVersion"], "source": BATCH_SRC, "limits": lim},
        },
        "sourceHashes": SOURCE_HASHES,
        "artifacts": {
            "detailSchema": f"docs/contracts/artifact-assessment/{DETAIL}",
            "batchSchema": f"docs/contracts/artifact-assessment/{BATCH}",
            "contract": f"docs/contracts/artifact-assessment/{CONTRACT}",
            "examples": f"docs/contracts/artifact-assessment/{EXAMPLES}",
        },
        "detail": {
            "method": dp["method"],
            "path": dp["path"],
            "queryKeys": dp["queryKeys"],
            "evidenceLimit": dp["evidenceLimit"],
            "evidenceCursor": {
                "min": dp["evidenceCursor"]["min"],
                "max": dp["evidenceCursor"]["max"],
                "singleOpaqueToken": dp["evidenceCursor"]["singleOpaqueToken"],
                "shape": cur["shape"],
            },
            "order": dp["order"],
            "pageOffsetStart": dp["pageOffsetStart"],
            "nextHeader": dp["nextHeader"],
            "cursorInBody": dp["cursorInBody"],
            "membersComplete": dp["membersComplete"],
            "evidenceTruncated": dp["evidenceTruncated"],
            "caps": dp["caps"],
            "stableAcrossPages": dp["stableAcrossPages"],
            "contextChange": dp["contextChange"],
            "position": dp["position"],
            "actions": {
                "container": ext["container"],
                "itemsField": ext["itemsField"],
                "itemOrder": act["actions"],
                "itemKeys": ext["itemKeys"],
                "itemCount": ext["itemCount"],
                "inFlight": ext["inFlight"],
                "legacyOnlyActions": iso["legacyOnlyActions"],
            },
            "cursor": {
                "shape": cur["shape"],
                "payloadLayout": cur["payloadLayout"],
                "hmac": cur["hmac"],
                "key": cur["key"],
                "expiry": cur["expiry"],
                "validationOrder": cur["validationOrder"],
                "snapshotFingerprint": cur["snapshotFingerprint"],
            },
            "limits": lim,
        },
        "batch": {**bs, "version": db["contractVersion"], "limits": lim},
        "errors": {
            "status": err["status"],
            "messages": err["messages"],
            "coreMessagesFrozenFromBase": err["frozenCoreMessagesFromBase"],
        },
        "forbidden": {
            "detailInstanceKeys": base["forbidden"],
            "summaryKeys": sorted(set(base["forbidden"]) | set(bs["forbiddenKeys"])),
            "summaryLeafPaths": bs["forbiddenLeafPaths"],
            "legacyActionTypes": iso["legacyOnlyActions"],
            "baselineSubstitutes": base["legacyHttpForbiddenSubstitutes"],
        },
        "redaction": {
            "mode": "static-public-value-scan",
            "deniedValueClasses": [
                "credential",
                "canary",
                "auth-header",
                "userinfo",
                "stack-trace",
                "internal-path",
                "raw-cursor",
            ],
            "runtimeReportCheck": "NOT_VERIFIED",
        },
        "verification": {
            "scope": "offline-contract-only",
            "runtimeClaims": runtime_claims,
            "doesNotClaim": [
                "real-http",
                "runtime-zero-write",
                "no-outbound",
                "no-new-persistence",
                "cursor-key-lifecycle",
                "no-n-plus-one",
                "performance-budget",
            ],
            "independentOf": [
                "I",
                "E",
                "product-implementation",
                "projection-golden",
                "dynamic-output",
            ],
            "legacyHttpPolicy": base["legacyHttpPolicy"],
            "legacyHttpForbiddenSubstitutes": base["legacyHttpForbiddenSubstitutes"],
            "designAudit": "SEPARATE_GATE",
            "machineValidation": "SEPARATE_GATE",
        },
        "stageGates": {
            "prerequisites": ["W2/B1", "W3/C", "W3/D"],
            "designAudit": "EG-B2-1",
            "machineValidation": "EG-B2-2",
            "handoff": "EG-B2-3",
        },
    }


def build_examples() -> dict[str, Any]:
    detail = copy.deepcopy(d.EXAMPLE)
    detail["artifactId"] = Z
    upstream_fact = copy.deepcopy(detail["gaps"]["upstream"])
    scenario = c.make_scenario()
    scenario["config"]["upstreamConfigured"] = False
    scenario["gaps"]["upstream"] = copy.deepcopy(upstream_fact)
    detail["actions"] = {"items": c.evaluate_scenario(scenario)}
    summary = project_leaves(detail, list(d.BATCH["batchSummary"]["leafPaths"]))
    batch = {"items": [{"artifactId": Z, "status": "available", "summary": summary}]}
    return {
        "version": B2,
        "sourceRefs": {
            "b1Example": {"path": B1_EXAMPLE, "sha256": SOURCE_HASHES[B1_EXAMPLE]},
            "cComplete": {
                "path": ACTIONS_SRC,
                "sample": "C-SYN-COMPLETE",
                "role": "template-only",
            },
            "dBatch": {"path": BATCH_SRC},
        },
        "frozenOverrides": {
            "config.upstreamConfigured": {
                "value": False,
                "source": {"path": B1_EXAMPLE, "field": "gaps.upstream.reason"},
            },
            "gaps.upstream": {
                "value": copy.deepcopy(upstream_fact),
                "source": {"path": B1_EXAMPLE, "field": "gaps.upstream"},
            },
        },
        "fixture": {"id": "B2-FIXED", "seed": SEED, "aliases": {"Z": Z, "W": W}},
        "detail": detail,
        "batch": batch,
    }


def build_assets() -> dict[str, dict[str, Any]]:
    assets = {
        DETAIL: build_detail_schema(),
        BATCH: build_batch_schema(),
        CONTRACT: build_contract(),
        EXAMPLES: build_examples(),
    }
    return copy.deepcopy(assets)


def hash_errors(overrides: dict[str, bytes] | None = None) -> list[str]:
    out: list[str] = []
    for rel, expected in SOURCE_HASHES.items():
        data = overrides[rel] if overrides and rel in overrides else (ROOT / rel).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            out.append(rel)
    return out


def json_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(json_eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(json_eq(x, y) for x, y in zip(a, b))
    return a == b


def type_ok(value: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(type_ok(value, item) for item in expected)
    checks = {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "boolean": isinstance(value, bool),
        "null": value is None,
        "integer": isinstance(value, int) and not isinstance(value, bool),
    }
    return checks.get(expected, False)


def resolve_ref(
    ref: str, registry: dict[str, dict[str, Any]], root: dict[str, Any], fname: str
) -> tuple[dict[str, Any], dict[str, Any], str]:
    file_part, _, fragment = ref.partition("#")
    if file_part:
        target_root, target_name = registry[file_part], file_part
    else:
        target_root, target_name = root, fname
    node: Any = target_root
    if fragment:
        if not fragment.startswith("/"):
            raise KeyError(ref)
        for part in fragment[1:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            node = node[int(key)] if isinstance(node, list) else node[key]
    return node, target_root, target_name


def schema_errors(
    instance: Any,
    schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
    *,
    root: dict[str, Any] | None = None,
    fname: str = "_",
    path: str = "$",
) -> list[str]:
    root = schema if root is None else root
    if "$ref" in schema:
        target, target_root, target_name = resolve_ref(schema["$ref"], registry, root, fname)
        errors = schema_errors(
            instance, target, registry, root=target_root, fname=target_name, path=path
        )
        siblings = {k: v for k, v in schema.items() if k != "$ref"}
        if siblings:
            errors += schema_errors(instance, siblings, registry, root=root, fname=fname, path=path)
        return errors
    errors: list[str] = []
    if "type" in schema and not type_ok(instance, schema["type"]):
        errors.append(f"{path}:type")
    if "const" in schema and not json_eq(instance, schema["const"]):
        errors.append(f"{path}:const")
    if "enum" in schema and not any(json_eq(instance, value) for value in schema["enum"]):
        errors.append(f"{path}:enum")
    if "oneOf" in schema:
        branch_errors = [
            schema_errors(instance, sub, registry, root=root, fname=fname, path=path)
            for sub in schema["oneOf"]
        ]
        passed = sum(not errs for errs in branch_errors)
        if passed != 1:
            errors.append(f"{path}:oneOf")
            if passed == 0:
                for errs in branch_errors:
                    errors.extend(errs)
    if isinstance(instance, str):
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}:pattern")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}:minLength")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}:maxLength")
    if isinstance(instance, int) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}:minimum")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}:maximum")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}:minItems")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}:maxItems")
        prefix = schema.get("prefixItems", [])
        for index, sub in enumerate(prefix[: len(instance)]):
            errors += schema_errors(
                instance[index], sub, registry, root=root, fname=fname, path=f"{path}[{index}]"
            )
        if "items" in schema:
            item_schema = schema["items"]
            start = len(prefix)
            if item_schema is False:
                if len(instance) > start:
                    errors.append(f"{path}:items")
            elif isinstance(item_schema, dict):
                for index in range(start, len(instance)):
                    errors += schema_errors(
                        instance[index],
                        item_schema,
                        registry,
                        root=root,
                        fname=fname,
                        path=f"{path}[{index}]",
                    )
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}:missing:{key}")
        props = schema.get("properties", {})
        for key, value in instance.items():
            if key in props:
                errors += schema_errors(
                    value, props[key], registry, root=root, fname=fname, path=f"{path}.{key}"
                )
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}:extra:{key}")
    return errors


def b1_ok(schema: dict[str, Any], instance: Any) -> bool:
    result = b1.validate_instance(schema, instance)
    if isinstance(result, bool):
        return result
    if result is None:
        return True
    if isinstance(result, str):
        return result == ""
    if isinstance(result, dict):
        if "valid" in result:
            return bool(result["valid"]) and not result.get("errors")
        if "errors" in result:
            return not result["errors"]
        return not result
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], bool):
        return result[0] and not result[1]
    return len(result) == 0 if hasattr(result, "__len__") else bool(result)


def leaves(node: Any, prefix: str = "") -> set[str]:
    if isinstance(node, dict):
        out: set[str] = set()
        for key, value in node.items():
            out |= leaves(value, f"{prefix}.{key}" if prefix else key)
        return out
    return {prefix}


def keys_in(node: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            out.add(key)
            out |= keys_in(value)
    elif isinstance(node, list):
        for value in node:
            out |= keys_in(value)
    return out


def at_path(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        cur = cur[part]
    return cur


def drop_path(obj: Any, path: str) -> None:
    parts = path.split(".")
    cur = obj
    for part in parts[:-1]:
        cur = cur[part]
    del cur[parts[-1]]


def put_path(obj: Any, path: str, value: Any) -> None:
    parts = path.split(".")
    cur = obj
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = copy.deepcopy(value)


SENSITIVE_PATTERNS = (
    ("canary", re.compile(re.escape(d.CANARY))),
    ("auth-header", re.compile(r"Authorization\s*:\s*[^\s\"']+", re.I)),
    ("bearer", re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("userinfo", re.compile(r"://[^/\s:@\"']+:[^/\s@\"']+@")),
    ("stack", re.compile(r"Traceback \(most recent call last\)")),
    ("internal-path", re.compile(r"/(?:srv|private|home|var)/[A-Za-z0-9._/-]+")),
    ("raw-cursor", re.compile(r"evc1\.[A-Za-z0-9_-]{215}")),
)


def sensitive_hits(text: str) -> list[str]:
    return [label for label, pattern in SENSITIVE_PATTERNS if pattern.search(text)]


def action_semantic_errors(detail: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    items = detail.get("actions", {}).get("items", [])
    by_type = {
        item.get("actionType"): item
        for item in items
        if isinstance(item, dict) and isinstance(item.get("actionType"), str)
    }
    upstream = detail.get("gaps", {}).get("upstream", {})
    if upstream == {"status": "not_applicable", "reason": "not_configured"}:
        item = by_type.get(c.UPSTREAM)
        if item is None:
            return ["verify-upstream:missing"]
        if item.get("fillable") is not False:
            errors.append("verify-upstream:fillable")
        if item.get("qualified") is not False:
            errors.append("verify-upstream:qualified")
        if item.get("suggested") is not False:
            errors.append("verify-upstream:suggested")
        if item.get("cause") != "upstream_not_configured":
            errors.append("verify-upstream:cause")
    return errors


ASSETS = build_assets()


class B2ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets = {name: json.loads((B2_DIR / name).read_text(encoding="utf-8")) for name in B2_JSON}
        cls.detail_schema = cls.assets[DETAIL]
        cls.batch_schema = cls.assets[BATCH]
        cls.contract = cls.assets[CONTRACT]
        cls.ex = cls.assets[EXAMPLES]
        cls.reg = {DETAIL: cls.detail_schema, BATCH: cls.batch_schema, "detail.schema.json": d.SCHEMA}
        cls.leafs = list(d.BATCH["batchSummary"]["leafPaths"])
        cls.complete = next(
            s for s in c.ACTIONS_CONTRACT["syntheticSamples"] if s["id"] == "C-SYN-COMPLETE"
        )
        cls.actions = cls.ex["detail"]["actions"]["items"]

    def vdetail(self, obj: Any) -> list[str]:
        return schema_errors(obj, self.detail_schema, self.reg, root=self.detail_schema, fname=DETAIL)

    def vbatch(self, obj: Any) -> list[str]:
        return schema_errors(obj, self.batch_schema, self.reg, root=self.batch_schema, fname=BATCH)

    def detail_from(self, actions: list[dict[str, Any]] | None = None, **updates: Any) -> dict[str, Any]:
        obj = copy.deepcopy(self.ex["detail"])
        if actions is not None:
            obj["actions"] = {"items": copy.deepcopy(actions)}
        for key, value in updates.items():
            obj[key] = copy.deepcopy(value)
        return obj

    def summary_item(self, detail: dict[str, Any]) -> dict[str, Any]:
        return {
            "artifactId": detail["artifactId"],
            "status": "available",
            "summary": project_leaves(detail, self.leafs),
        }

    def test_assets_rebuild_sources_and_schemas(self) -> None:
        self.assertEqual(set(ASSETS), set(B2_JSON))
        for name in B2_JSON:
            self.assertTrue(name.startswith("b2-final-"))
            self.assertIsInstance(ASSETS[name], dict)
            raw = (B2_DIR / name).read_bytes()
            expected = (
                json.dumps(ASSETS[name], ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            self.assertEqual(raw, expected, name)
            self.assertEqual(json.loads(raw.decode("utf-8")), ASSETS[name])
        self.assertEqual(build_assets(), ASSETS)
        self.assertEqual(hash_errors(), [])
        self.assertEqual(self.contract["sourceHashes"], SOURCE_HASHES)
        self.assertEqual(self.contract["version"], B2)
        self.assertEqual(self.contract["extends"]["contractVersion"], d.BASE["contractVersion"])
        self.assertEqual(self.contract["extends"]["c"], c.ACTIONS_CONTRACT["version"])
        self.assertEqual(self.contract["extends"]["d"], d.BATCH["contractVersion"])
        self.assertTrue(b1_ok(d.SCHEMA, d.EXAMPLE))
        for schema in (self.detail_schema, self.batch_schema):
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertTrue(schema["$id"].startswith("https://contracts.example.invalid/artifact-assessment/b2-final-"))
        self.assertNotEqual(self.detail_schema["$id"], self.batch_schema["$id"])
        self.assertEqual(self.vdetail(self.ex["detail"]), [])
        self.assertEqual(self.vbatch(self.ex["batch"]), [])
        self.assertEqual(d.check_batch(self.ex["batch"], [Z]), [])
        summary = self.ex["batch"]["items"][0]["summary"]
        self.assertEqual(summary, d.project_summary(self.ex["detail"]))
        self.assertEqual(summary, project_leaves(self.ex["detail"], self.leafs))
        lim, dp = d.BATCH["limits"], d.BATCH["detailPagination"]
        boundary = {
            "evidenceLimitDefault": dp["evidenceLimit"]["default"],
            "evidenceLimitMin": dp["evidenceLimit"]["min"],
            "evidenceLimitMax": dp["evidenceLimit"]["max"],
            "evidenceTotalMax": lim["evidenceTotalMax"],
            "membersMax": lim["membersMax"],
            "cursorTotalLength": lim["cursorTotalLength"],
            "nextHeader": dp["nextHeader"],
            "cursorInBody": dp["cursorInBody"],
        }
        bschema = self.detail_schema["$defs"]["pageBoundary"]
        self.assertEqual(
            schema_errors(boundary, bschema, self.reg, root=self.detail_schema, fname=DETAIL), []
        )
        self.assertTrue(
            schema_errors(dict(boundary, cursorInBody=True), bschema, self.reg, root=self.detail_schema, fname=DETAIL)
        )

    def test_ce_b2_b1_mutate(self) -> None:
        self.assertIn(B1_DETAIL, hash_errors({B1_DETAIL: b"{}"}))
        self.assertEqual(hash_errors(), [])
        self.assertTrue(b1_ok(d.SCHEMA, d.EXAMPLE))
        self.assertTrue(schema_errors(self.ex["detail"], d.SCHEMA, self.reg, root=d.SCHEMA, fname="detail.schema.json"))
        errors = self.vdetail(d.EXAMPLE)
        self.assertTrue(any("actions" in e for e in errors))
        self.assertEqual(d.BASE["contractVersion"], "b1-artifact-assessment-v1")
        self.assertEqual(d.BASE["actionsMode"], "empty-object-only-in-b1")
        self.assertFalse(
            set(ASSETS)
            & {"detail.schema.json", "contract.json", "example.json", "error.json", "actions.json", "batch.json"}
        )

    def test_ce_b2_action_surface(self) -> None:
        base = copy.deepcopy(self.complete["expected"]["items"])
        self.assertEqual(len(base), 4)
        self.assertTrue(all(item["cause"] == "up_to_date" for item in base))
        self.assertTrue(
            all(
                item["qualified"]
                and not item["fillable"]
                and not item["suggested"]
                and item["inFlight"] is None
                for item in base
            )
        )
        self.assertEqual(self.vdetail(self.detail_from(base)), [])
        expected_b2 = [
            {
                "actionType": c.GEN,
                "fillable": False,
                "qualified": True,
                "suggested": False,
                "cause": "up_to_date",
                "inFlight": None,
            },
            {
                "actionType": c.SCAN,
                "fillable": False,
                "qualified": True,
                "suggested": False,
                "cause": "up_to_date",
                "inFlight": None,
            },
            {
                "actionType": c.ATTEST,
                "fillable": False,
                "qualified": True,
                "suggested": False,
                "cause": "up_to_date",
                "inFlight": None,
            },
            {
                "actionType": c.UPSTREAM,
                "fillable": False,
                "qualified": False,
                "suggested": False,
                "cause": "upstream_not_configured",
                "inFlight": None,
            },
        ]
        self.assertEqual(self.actions, expected_b2)
        self.assertEqual(self.actions[:3], base[:3])
        self.assertNotEqual(self.actions[3], base[3])
        preserved = copy.deepcopy(d.EXAMPLE)
        preserved["artifactId"] = Z
        preserved["actions"] = {"items": copy.deepcopy(expected_b2)}
        self.assertEqual(self.ex["detail"], preserved)
        self.assertEqual(
            self.ex["detail"]["gaps"]["upstream"],
            {"status": "not_applicable", "reason": "not_configured"},
        )
        self.assertEqual(
            self.ex["frozenOverrides"]["gaps.upstream"]["value"],
            self.ex["detail"]["gaps"]["upstream"],
        )
        self.assertEqual(
            self.ex["frozenOverrides"]["config.upstreamConfigured"]["value"], False
        )
        self.assertEqual(self.ex["sourceRefs"]["cComplete"]["role"], "template-only")
        self.assertEqual(self.vdetail(self.detail_from()), [])
        self.assertEqual(action_semantic_errors(self.ex["detail"]), [])
        contradictory = self.detail_from(copy.deepcopy(base))
        self.assertEqual(self.vdetail(contradictory), [])
        self.assertIn("verify-upstream:qualified", action_semantic_errors(contradictory))
        self.assertIn("verify-upstream:cause", action_semantic_errors(contradictory))
        swap = copy.deepcopy(base)
        swap[0], swap[1] = swap[1], swap[0]
        legacy = copy.deepcopy(base)
        legacy[0]["actionType"] = "verify-artifact"
        mutations = [base[:-1], base + [copy.deepcopy(base[0])], swap, legacy]
        for key in ("eligibility", "recommendation", "up_to_date", "fillableBy"):
            mutated = copy.deepcopy(base)
            mutated[0][key] = True
            mutations.append(mutated)
        for mutated in mutations:
            self.assertTrue(self.vdetail(self.detail_from(mutated)))
        extra = self.detail_from()
        extra["actions"]["fillableBy"] = []
        self.assertTrue(self.vdetail(extra))
        for action, steps in c.GATE_ORDER.items():
            for step in steps:
                items = c.evaluate_scenario(c.failing_scenario(action, {step}))
                self.assertEqual(self.vdetail(self.detail_from(items)), [], f"{action}:{step}")
        missing = c.evaluate_scenario(c.make_scenario(gaps=c.missing_gaps()))
        self.assertEqual(self.vdetail(self.detail_from(missing)), [])

    def test_ce_b2_action_id_bound(self) -> None:
        flight_id = "op-" + "a" * 64
        self.assertEqual(len(flight_id), 67)
        row = {
            "artifactId": "subject",
            "actionType": c.GEN,
            "status": "running",
            "createdAt": "2026-12-20T12:00:00.000Z",
            "id": flight_id,
        }
        items = c.evaluate_scenario(c.make_scenario(active=[row]))
        self.assertEqual(items[0]["inFlight"], {"id": flight_id, "status": "running"})
        self.assertEqual(self.vdetail(self.detail_from(items)), [])
        bad_id = "op-" + "a" * 65
        row2 = dict(row, id=bad_id)
        items2 = c.evaluate_scenario(c.make_scenario(active=[row2]))
        self.assertTrue(self.vdetail(self.detail_from(items2)))
        self.assertEqual(d.SCHEMA["$defs"]["id"]["maxLength"], 64)
        ref = {"$ref": "detail.schema.json#/$defs/id"}
        self.assertTrue(schema_errors(flight_id, ref, self.reg, root=ref, fname="_"))
        self.assertTrue(hash_errors({B1_DETAIL: b'{"modified":true}'}))

    def test_ce_b2_action_scope_legacy(self) -> None:
        flight_id = "op-scope-visible"
        row = {
            "artifactId": "subject",
            "actionType": c.GEN,
            "status": "running",
            "createdAt": "2026-12-20T12:00:00.000Z",
            "id": flight_id,
        }
        scoped = c.make_scenario(scope_status="not_in_scope", active=[row])
        items = c.evaluate_scenario(scoped)
        self.assertEqual(items[0]["inFlight"], {"id": flight_id, "status": "running"})
        self.assertEqual(items[0]["cause"], "operation_already_active")
        self.assertFalse(items[0]["qualified"])
        self.assertFalse(items[0]["suggested"])
        self.assertEqual(self.vdetail(self.detail_from(items)), [])
        active_first = c.evaluate_scenario(
            c.make_scenario(cfg=c.default_config(opsEnabled=False), active=[row])
        )
        self.assertEqual(active_first[0]["cause"], "operation_already_active")
        self.assertEqual(self.vdetail(self.detail_from(active_first)), [])
        allowlist = c.evaluate_scenario(c.failing_scenario(c.GEN, {"target_not_allowed"}))
        self.assertEqual(allowlist[0]["cause"], "target_not_allowed")
        self.assertFalse(allowlist[0]["qualified"])
        self.assertEqual(self.vdetail(self.detail_from(allowlist)), [])
        legacy_row = {
            "artifactId": "subject",
            "actionType": "verify-artifact",
            "status": "running",
            "createdAt": "2026-12-20T12:00:00.000Z",
            "id": "op-legacy-1",
        }
        legacy_ignored = c.evaluate_scenario(c.make_scenario(active=[legacy_row]))
        self.assertEqual(legacy_ignored, self.complete["expected"]["items"])
        self.assertTrue(all(item["inFlight"] is None for item in legacy_ignored))
        self.assertNotIn("verify-artifact", json.dumps({"actions": {"items": legacy_ignored}}))
        independent = c.evaluate_scenario(
            c.make_scenario(cfg=c.default_config(opsEnabled=False), gaps=c.missing_gaps())
        )
        self.assertTrue(independent[0]["fillable"])
        self.assertEqual(independent[0]["cause"], "operations_disabled")
        self.assertFalse(independent[0]["qualified"])
        self.assertEqual(self.vdetail(self.detail_from(independent)), [])

    def test_ce_b2_summary_extra(self) -> None:
        detail = self.ex["detail"]
        summary = self.ex["batch"]["items"][0]["summary"]
        self.assertEqual(leaves(summary), set(self.leafs))
        self.assertEqual(summary, d.project_summary(detail))
        for path in self.leafs:
            self.assertEqual(at_path(summary, path), at_path(detail, path))
        self.assertTrue(set(summary) < set(detail))
        for key in ("actions", "observations", "gaps", "origins"):
            self.assertNotIn(key, summary)
        forbidden = set(d.BASE["forbidden"]) | set(d.BATCH["batchSummary"]["forbiddenKeys"])
        self.assertFalse(keys_in(summary) & forbidden)

        def response(value: dict[str, Any]) -> dict[str, Any]:
            return {"items": [{"artifactId": Z, "status": "available", "summary": value}]}

        for path in self.leafs:
            bad = copy.deepcopy(summary)
            drop_path(bad, path)
            self.assertTrue(self.vbatch(response(bad)), path)
        for path in d.BATCH["batchSummary"]["forbiddenLeafPaths"]:
            bad = copy.deepcopy(summary)
            put_path(bad, path, True if path.endswith("truncated") else [])
            self.assertIn(path, leaves(bad))
            self.assertTrue(self.vbatch(response(bad)), path)

    def test_ce_b2_batch_order_scope(self) -> None:
        parsed = d.parse_batch([("artifactId", Z), ("artifactId", W), ("artifactId", Z)])
        self.assertEqual(parsed["status"], 200)
        self.assertEqual(parsed["ids"], sorted([Z, W]))
        self.assertEqual(parsed["raw"], 3)
        for count in (1, 20):
            self.assertEqual(d.parse_batch([("artifactId", Z)] * count)["status"], 200)
        self.assertEqual(
            d.parse_batch([("artifactId", Z)] * 21), d.error_result("invalid_assessment_request")
        )
        zd = self.detail_from()
        wd = self.detail_from(artifactId=W)
        expected = sorted([Z, W])
        ordered = sorted([wd, zd], key=lambda item: item["artifactId"])
        resp = {"items": [self.summary_item(item) for item in ordered]}
        self.assertEqual(self.vbatch(resp), [])
        self.assertEqual([item["artifactId"] for item in resp["items"]], expected)
        self.assertEqual(d.check_batch(resp, expected), [])
        self.assertEqual(len({item["summary"]["evaluatedAt"] for item in resp["items"]}), 1)
        wd2 = copy.deepcopy(wd)
        wd2["evaluatedAt"] = "2026-12-21T12:00:00.000Z"
        resp_bad = {
            "items": [
                self.summary_item(item)
                for item in sorted([wd2, zd], key=lambda item: item["artifactId"])
            ]
        }
        self.assertIn("evaluated-at", d.check_batch(resp_bad, expected))
        for status in ("active", "inactive", "not_in_scope"):
            item = self.summary_item(self.detail_from(scope={"status": status}))
            one = {"items": [item]}
            self.assertEqual(self.vbatch(one), [])
            self.assertEqual(item["summary"]["scope"]["status"], status)
            self.assertEqual(d.check_batch(one, [Z]), [])

    def test_ce_b2_batch_fail_partial(self) -> None:
        available = self.summary_item(self.ex["detail"])
        unavailable = {
            "artifactId": W,
            "status": "unavailable",
            "error": d.item_error("artifact_not_found"),
        }
        expected = sorted([Z, W])
        resp = {"items": sorted([available, unavailable], key=lambda item: item["artifactId"])}
        self.assertEqual(self.vbatch(resp), [])
        self.assertEqual(d.check_batch(resp, expected), [])
        self.assertEqual(d.STATUS["artifact_not_found"], 404)
        bad = copy.deepcopy(resp)
        for item in bad["items"]:
            if item["status"] == "unavailable":
                item.pop("error")
        self.assertTrue(self.vbatch(bad))
        self.assertEqual(self.contract["batch"]["failure"], d.BATCH["batchSummary"]["failure"])
        envelope = d.error_envelope("assessment_unavailable")
        self.assertEqual(d.error_result("assessment_unavailable")["status"], 503)
        self.assertEqual(d.check_envelope(envelope, "assessment_unavailable"), [])
        err_schema = self.batch_schema["$defs"]["error"]
        self.assertEqual(
            schema_errors(envelope, err_schema, self.reg, root=self.batch_schema, fname=BATCH), []
        )
        self.assertNotIn("items", envelope)
        partial = copy.deepcopy(envelope)
        partial["items"] = [available]
        self.assertTrue(self.vbatch(partial))
        self.assertTrue(d.check_envelope(partial, "assessment_unavailable"))

    def test_ce_b2_cursor_shape(self) -> None:
        token = d.make_cursor(art=Z, offset=100)
        self.assertEqual(len(token), 220)
        request_schema = self.detail_schema["$defs"]["pageRequest"]

        def vrequest(value: dict[str, Any]) -> list[str]:
            return schema_errors(
                value, request_schema, self.reg, root=self.detail_schema, fname=DETAIL
            )

        self.assertEqual(vrequest({"evidenceLimit": "1"}), [])
        self.assertEqual(vrequest({"evidenceLimit": "100"}), [])
        self.assertTrue(vrequest({"evidenceLimit": "01"}))
        self.assertTrue(vrequest({"evidenceLimit": "101"}))
        self.assertEqual(vrequest({"evidenceCursor": token}), [])
        self.assertTrue(vrequest({"evidenceCursor": token + "A"}))
        self.assertEqual(self.contract["detail"]["cursor"]["shape"], d.BATCH["cursor"]["shape"])
        self.assertEqual(
            self.contract["detail"]["nextHeader"], d.BATCH["detailPagination"]["nextHeader"]
        )
        self.assertFalse(self.contract["detail"]["cursorInBody"])
        keys = {d.KEY_ID: d.KEY}
        now = d.CUR["issuedAt"] + 1
        fp = bytes.fromhex(d.CUR["snapshotFingerprintHex"])

        def classify(value: str) -> dict[str, Any]:
            return d.classify(
                value,
                path_id=Z,
                keys=keys,
                now_ms=now,
                limit=100,
                total=250,
                snapshot=fp,
            )

        ok = classify(token)
        self.assertEqual(ok["status"], 200)
        self.assertNotIn(token, json.dumps(ok))
        self.assertNotIn("evidenceCursor", ok)
        self.assertNotIn("items", ok)
        bad_tokens = [token + "A", token[:-1] + "!", "", token[:-1] + "B"]
        for bad in bad_tokens:
            result = classify(bad)
            self.assertEqual(result, d.error_result("invalid_cursor"))
            if bad:
                self.assertNotIn(bad, json.dumps(result))
            self.assertNotIn("items", result)
        body = self.detail_from()
        body["evidenceCursor"] = token
        self.assertTrue(self.vdetail(body))
        duplicates = [
            [("evidenceCursor", token), ("evidenceCursor", token)],
            [("evidenceLimit", "1"), ("evidenceLimit", "2")],
            [("unknown", "1")],
        ]
        for pairs in duplicates:
            self.assertEqual(d.parse_detail(pairs), d.error_result("invalid_assessment_request"))

    def test_ce_b2_cursor_bind_order(self) -> None:
        keys = {d.KEY_ID: d.KEY}
        now = d.CUR["issuedAt"] + 1
        fp = bytes.fromhex(d.CUR["snapshotFingerprintHex"])

        def call(token: str, **overrides: Any) -> dict[str, Any]:
            args: dict[str, Any] = {
                "path_id": Z,
                "keys": keys,
                "now_ms": now,
                "limit": 100,
                "total": 250,
                "snapshot": fp,
            }
            args.update(overrides)
            return d.classify(token, **args)

        valid = d.make_cursor(art=Z, offset=100)
        self.assertEqual(call(valid)["status"], 200)
        self.assertEqual(
            call(d.make_cursor(art=Z, key_id=b"\x02" * 8, collection=2)),
            d.error_result("invalid_cursor"),
        )
        self.assertEqual(
            call(d.make_cursor(art=Z, key=b"\x03" * 32, key_id=d.KEY_ID, collection=2)),
            d.error_result("tampered"),
        )
        self.assertEqual(
            call(d.make_cursor(art=Z, collection=2)), d.error_result("collection_mismatch")
        )
        self.assertEqual(
            call(d.make_cursor(art=W, collection=2)), d.error_result("collection_mismatch")
        )
        issued = d.CUR["issuedAt"]
        self.assertEqual(
            call(d.make_cursor(art=W, issued=issued), now_ms=issued + 600000),
            d.error_result("cross_artifact"),
        )
        expiring = d.make_cursor(art=Z, issued=issued)
        self.assertEqual(
            call(expiring, now_ms=issued + 600000), d.error_result("expired")
        )
        self.assertEqual(call(expiring, now_ms=issued + 599999)["status"], 200)
        self.assertEqual(
            call(expiring, now_ms=issued + 600000, limit=50), d.error_result("expired")
        )
        self.assertEqual(call(valid, limit=50), d.error_result("context_mismatch"))
        self.assertEqual(
            call(valid, snapshot=hashlib.sha256(b"alternative").digest()),
            d.error_result("context_mismatch"),
        )
        for offset in (0, 250):
            self.assertEqual(
                call(d.make_cursor(art=Z, offset=offset)), d.error_result("out_of_range")
            )
        self.assertEqual(
            call(
                d.make_cursor(art=Z, offset=0),
                snapshot=hashlib.sha256(b"alternative").digest(),
            ),
            d.error_result("context_mismatch"),
        )
        self.assertEqual(
            call(d.make_cursor(art=Z, offset=0), limit=50),
            d.error_result("context_mismatch"),
        )

    def test_ce_b2_page_snapshot_combo(self) -> None:
        full = d.detail_for(
            Z, d.make_evidence(250), members=d.members_obj(d.make_members(64))
        )
        full["actions"] = {"items": copy.deepcopy(self.actions)}
        facts = full["evidence"]["items"]
        fp = d.fingerprint(full, facts)
        pages100 = d.pages(full, 100)
        self.assertEqual([len(page["evidence"]["items"]) for page, _ in pages100], [100, 100, 50])
        self.assertEqual([has_next for _, has_next in pages100], [True, True, False])
        seen: list[str] = []
        for page, _ in pages100:
            self.assertEqual(self.vdetail(page), [])
            self.assertNotIn("evidenceCursor", page)
            seen += [item["evidenceId"] for item in page["evidence"]["items"]]
            self.assertEqual(page["evidence"]["candidateCount"], 250)
            self.assertEqual(page["evidence"]["verifiedCount"], 250)
            self.assertEqual(page["evidence"]["truncated"], False)
            self.assertEqual(page["evidence"]["counts"], full["evidence"]["counts"])
            self.assertEqual(page["evaluatedAt"], full["evaluatedAt"])
            for key in ("manifests", "members", "origins", "legacy", "actions"):
                self.assertEqual(page[key], full[key])
        self.assertEqual(seen, [item["evidenceId"] for item in d.ordered(facts)])
        self.assertEqual(len(set(seen)), 250)
        self.assertEqual(d.fingerprint(pages100[1][0], facts), fp)
        keys = {d.KEY_ID: d.KEY}
        now = d.CUR["issuedAt"] + 1
        alt_items = c.evaluate_scenario(
            c.make_scenario(cfg=c.default_config(toolOperations=False))
        )
        alt = copy.deepcopy(full)
        alt["actions"] = {"items": alt_items}
        fp_alt = d.fingerprint(alt, alt["evidence"]["items"])
        self.assertNotEqual(fp_alt, fp)
        token = d.make_cursor(
            art=Z, fp=bytes.fromhex(fp), offset=100, limit=100, evaluated=d.CUR["evaluatedAt"]
        )
        changed = d.classify(
            token,
            path_id=Z,
            keys=keys,
            now_ms=now,
            limit=100,
            total=250,
            snapshot=bytes.fromhex(fp_alt),
        )
        self.assertEqual(changed, d.error_result("context_mismatch"))
        masked_a = c.evaluate_scenario(
            c.make_scenario(cfg=c.default_config(opsEnabled=False, toolOperations=True))
        )
        masked_b = c.evaluate_scenario(
            c.make_scenario(cfg=c.default_config(opsEnabled=False, toolOperations=False))
        )
        self.assertEqual(masked_a, masked_b)
        full_a = copy.deepcopy(full)
        full_a["actions"] = {"items": masked_a}
        full_b = copy.deepcopy(full)
        full_b["actions"] = {"items": masked_b}
        fp_a = d.fingerprint(full_a, full_a["evidence"]["items"])
        fp_b = d.fingerprint(full_b, full_b["evidence"]["items"])
        self.assertEqual(fp_a, fp_b)
        masked_token = d.make_cursor(
            art=Z, fp=bytes.fromhex(fp_a), offset=100, limit=100, evaluated=d.CUR["evaluatedAt"]
        )
        masked_result = d.classify(
            masked_token,
            path_id=Z,
            keys=keys,
            now_ms=now,
            limit=100,
            total=250,
            snapshot=bytes.fromhex(fp_b),
        )
        self.assertEqual(masked_result["status"], 200)
        later = copy.deepcopy(full)
        later["evaluatedAt"] = "2026-12-21T00:00:00.000Z"
        fp_later = d.fingerprint(later, later["evidence"]["items"])
        self.assertEqual(fp_later, fp)
        later_result = d.classify(
            token,
            path_id=Z,
            keys=keys,
            now_ms=now,
            limit=100,
            total=250,
            snapshot=bytes.fromhex(fp_later),
        )
        self.assertEqual(later_result["status"], 200)
        self.assertEqual(later_result["evaluatedAtMs"], d.CUR["evaluatedAt"])
        pages1 = d.pages(full, 1)
        self.assertEqual(len(pages1), 250)
        for page, _ in pages1:
            self.assertEqual(len(page["evidence"]["items"]), 1)
            self.assertEqual(len(page["members"]["items"]), 64)
            self.assertEqual(page["members"]["memberCount"], 64)
            self.assertEqual(page["members"]["verifiedCount"], 64)
            self.assertEqual(self.vdetail(page), [])

    def test_ce_b2_error_precedence(self) -> None:
        missing = "art-" + "0" * 64
        self.assertIsNotNone(d.ART_RE.fullmatch(missing))
        self.assertEqual(d.parse_batch([("artifactId", missing)])["status"], 200)
        bad_limit = d.parse_detail([("evidenceLimit", "101")])
        self.assertEqual(bad_limit, d.error_result("out_of_range"))
        good_limit = d.parse_detail([("evidenceLimit", "1")])
        self.assertEqual(good_limit["status"], 200)
        self.assertEqual(good_limit["limit"], 1)
        self.assertEqual(d.error_result("artifact_not_found")["status"], 404)
        self.assertEqual(
            d.parse_detail([("evidenceLimit", "01")]),
            d.error_result("invalid_assessment_request"),
        )
        self.assertEqual(
            d.parse_detail([("evidenceLimit", "0")]), d.error_result("out_of_range")
        )
        self.assertEqual(d.parse_detail([("evidenceLimit", "100")])["limit"], 100)
        self.assertIsNone(d.ART_RE.fullmatch("art-A"))
        self.assertEqual(
            d.parse_batch([("artifactId", "art-A")]), d.error_result("invalid_artifact_id")
        )
        for code in ("out_of_range", "invalid_assessment_request", "invalid_artifact_id", "artifact_not_found"):
            envelope = d.error_envelope(code)
            self.assertEqual(d.check_envelope(envelope, code), [])
            self.assertEqual(sensitive_hits(json.dumps(envelope, ensure_ascii=False)), [])
        leak = d.error_envelope("invalid_assessment_request")
        leak["error"]["message"] = d.CANARY
        self.assertTrue(d.check_envelope(leak, "invalid_assessment_request"))
        self.assertIn("canary", sensitive_hits(json.dumps(leak)))
        partial = d.error_envelope("out_of_range")
        partial["items"] = []
        self.assertTrue(d.check_envelope(partial, "out_of_range"))

    def test_ce_b2_caps(self) -> None:
        full4096 = d.detail_for(
            Z, d.make_evidence(4096), members=d.members_obj(d.make_members(64))
        )
        full4096["actions"] = {"items": copy.deepcopy(self.actions)}
        page = copy.deepcopy(full4096)
        page["evidence"]["items"] = d.ordered(full4096["evidence"]["items"])[:100]
        self.assertEqual(self.vdetail(page), [])
        bad4097 = d.detail_for(Z, d.make_evidence(4097))
        bad4097["actions"] = {"items": copy.deepcopy(self.actions)}
        errors = self.vdetail(bad4097)
        self.assertTrue(any("candidateCount" in error for error in errors))
        self.assertTrue(d.check_projection(bad4097))
        bad_members = d.detail_for(
            Z, d.make_evidence(2), members=d.members_obj(d.make_members(65))
        )
        bad_members["actions"] = {"items": copy.deepcopy(self.actions)}
        member_errors = self.vdetail(bad_members)
        self.assertTrue(any("memberCount" in error for error in member_errors))
        self.assertTrue(d.check_projection(bad_members))
        bad_summary = project_leaves(bad_members, self.leafs)
        batch_resp = {
            "items": [{"artifactId": Z, "status": "available", "summary": bad_summary}]
        }
        summary_errors = self.vbatch(batch_resp)
        self.assertTrue(any("memberCount" in error for error in summary_errors))
        self.assertEqual(d.STATUS["invalid_assessment_projection"], 500)
        envelope = d.error_envelope("invalid_assessment_projection")
        self.assertEqual(d.check_envelope(envelope, "invalid_assessment_projection"), [])
        batch_cap = {
            "items": [
                {
                    "artifactId": Z,
                    "status": "unavailable",
                    "error": d.item_error("invalid_assessment_projection"),
                }
            ]
        }
        self.assertEqual(self.vbatch(batch_cap), [])
        self.assertEqual(d.check_batch(batch_cap, [Z]), [])

    def test_ce_b2_cross_repo(self) -> None:
        repo_z = d.EXAMPLE["repositoryUri"]
        repo_w = "oci://registry.example.test/team/other-repo"
        digest = d.EXAMPLE["digest"]
        z_detail = d.detail_for(
            Z,
            d.make_evidence(2, prefix="z"),
            repo=repo_z,
            digest=digest,
            evaluated="2026-12-20T12:00:00.000Z",
        )
        w_detail = d.detail_for(
            W,
            d.make_evidence(3, prefix="w"),
            repo=repo_w,
            digest=digest,
            evaluated="2026-12-20T12:05:00.000Z",
        )
        z_detail["actions"] = {"items": copy.deepcopy(self.actions)}
        w_detail["actions"] = {"items": copy.deepcopy(self.actions)}
        self.assertEqual(z_detail["digest"], w_detail["digest"])
        self.assertNotEqual(z_detail["repositoryUri"], w_detail["repositoryUri"])
        self.assertEqual(self.vdetail(z_detail), [])
        self.assertEqual(self.vdetail(w_detail), [])
        sz = project_leaves(z_detail, self.leafs)
        sw = project_leaves(w_detail, self.leafs)
        self.assertEqual(sz, d.project_summary(z_detail))
        self.assertEqual(sw, d.project_summary(w_detail))
        self.assertEqual(sz["evidence"]["candidateCount"], 2)
        self.assertEqual(sw["evidence"]["candidateCount"], 3)
        resp = {"items": [{"artifactId": Z, "status": "available", "summary": sz}]}
        self.assertEqual(self.vbatch(resp), [])
        self.assertEqual(d.check_batch(resp, [Z]), [])
        self.assertNotIn(W, json.dumps(resp))
        self.assertNotIn(W, json.dumps(sz))
        z_page = d.pages(z_detail, 100)[0][0]
        self.assertEqual(self.vdetail(z_page), [])
        self.assertTrue(all(item["evidenceId"].startswith("z-") for item in z_page["evidence"]["items"]))
        self.assertFalse(any(item["evidenceId"].startswith("w-") for item in z_page["evidence"]["items"]))
        substituted = {"items": [{"artifactId": Z, "status": "available", "summary": sw}]}
        self.assertIn("summary-id", d.check_batch(substituted, [Z]))

    def test_ce_b2_fixture_alias(self) -> None:
        expected_z = "art-" + hashlib.sha256(b"B2-FIXED-20261220|Z").hexdigest()
        expected_w = "art-" + hashlib.sha256(b"B2-FIXED-20261220|W").hexdigest()
        self.assertEqual(self.ex["fixture"]["aliases"], {"Z": expected_z, "W": expected_w})
        self.assertEqual((Z, W), (expected_z, expected_w))
        for artifact_id in (Z, W):
            self.assertIsNotNone(d.ART_RE.fullmatch(artifact_id))
            self.assertEqual(len(artifact_id), 68)
        for invalid in ("art-A", "art-B"):
            self.assertIsNone(d.ART_RE.fullmatch(invalid))
        self.assertEqual(
            d.parse_batch([("artifactId", "art-A")]), d.error_result("invalid_artifact_id")
        )
        premise = copy.deepcopy(d.MEMBER_PREMISE_FROZEN)
        self.assertEqual(premise["count"], 64)
        backing = d.member_backing(premise, Z)
        members = d.members_from_backing(backing, Z)
        self.assertEqual(d.check_member_premise(premise, backing, members, Z), [])
        self.assertEqual((members["memberCount"], members["verifiedCount"]), (64, 64))
        detail = d.detail_for(Z, d.make_evidence(2), members=members)
        detail["actions"] = {"items": copy.deepcopy(self.actions)}
        self.assertEqual(self.vdetail(detail), [])
        unreadable = copy.deepcopy(backing)
        unreadable[0]["object"]["readable"] = False
        unreadable_members = d.members_from_backing(unreadable, Z)
        self.assertEqual(unreadable_members["verifiedCount"], 63)
        self.assertTrue(d.check_member_premise(premise, unreadable, unreadable_members, Z))
        wrong_binding = copy.deepcopy(backing)
        wrong_binding[1]["binding"]["artifactId"] = W
        wrong_members = d.members_from_backing(wrong_binding, Z)
        self.assertEqual(wrong_members["verifiedCount"], 63)
        self.assertTrue(d.check_member_premise(premise, wrong_binding, wrong_members, Z))

    def test_ce_b2_redaction(self) -> None:
        self.assertTrue(B2_DOC.exists())
        paths = [B2_DIR / name for name in B2_JSON] + [B2_DOC]
        for path in paths:
            self.assertEqual(sensitive_hits(path.read_text(encoding="utf-8")), [], path.name)
        for code in d.STATUS:
            envelope = d.error_envelope(code)
            self.assertEqual(sensitive_hits(json.dumps(envelope, ensure_ascii=False)), [], code)
            self.assertEqual(d.check_envelope(envelope, code), [], code)
        self.assertIn("canary", sensitive_hits(d.CANARY))
        self.assertIn("auth-header", sensitive_hits("Authorization: Basic abc"))
        self.assertIn("bearer", sensitive_hits("Bearer abcdefgh12345678"))
        self.assertIn("userinfo", sensitive_hits("oci://user:pass@registry.example.test/repo"))
        self.assertIn("stack", sensitive_hits("Traceback (most recent call last)"))
        self.assertIn("internal-path", sensitive_hits("/srv/internal/object"))
        self.assertIn("raw-cursor", sensitive_hits(d.make_cursor(art=Z, offset=100)))

    def test_ce_b2_baseline_runtime(self) -> None:
        verification = self.contract["verification"]
        claims = verification["runtimeClaims"]
        self.assertEqual(
            set(claims),
            {
                "http",
                "zeroWrite",
                "noOutbound",
                "noNewPersistence",
                "cursorKeyLifecycle",
                "noNPlusOne",
                "performance",
            },
        )
        self.assertEqual(set(claims.values()), {"NOT_VERIFIED"})
        self.assertEqual(
            set(verification["doesNotClaim"]),
            {
                "real-http",
                "runtime-zero-write",
                "no-outbound",
                "no-new-persistence",
                "cursor-key-lifecycle",
                "no-n-plus-one",
                "performance-budget",
            },
        )
        self.assertEqual(verification["legacyHttpPolicy"], d.BASE["legacyHttpPolicy"])
        self.assertEqual(
            verification["legacyHttpForbiddenSubstitutes"],
            d.BASE["legacyHttpForbiddenSubstitutes"],
        )
        baseline = c.ACTIONS_CONTRACT["baseline"]
        provenance = baseline["provenance"]
        self.assertTrue(provenance["accepted"])
        self.assertEqual(provenance["source"], "independent_synthetic_legacy_http")
        self.assertFalse(provenance["realHttpClaimed"])
        self.assertEqual(
            provenance["rejectedSources"], verification["legacyHttpForbiddenSubstitutes"]
        )
        for forbidden in ("projection_golden", "current_assessment_output"):
            self.assertIn(forbidden, verification["legacyHttpForbiddenSubstitutes"])
        rows = baseline["legacySystem"]["rows"]
        self.assertEqual([row[0] for row in rows], list(c.LEGACY_ACTIONS))
        self.assertIn("verify-artifact", [row[0] for row in rows])
        new_actions = baseline["newSystem"]["actionNames"]
        self.assertEqual(new_actions, list(c.ACTIONS))
        self.assertNotIn("verify-artifact", new_actions)
        self.assertEqual(
            {Path(path).name for path in self.contract["sourceHashes"]},
            {"detail.schema.json", "contract.json", "example.json", "error.json", "actions.json", "batch.json"},
        )


if __name__ == "__main__":
    unittest.main()
