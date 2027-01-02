"""Offline contract checker for the B1 artifact-assessment assets."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

SCHEMA_SHA256 = "305128115766648159481ef5acce53625ba16778edcfdce70bd408d0e5b5b971"
EXAMPLE_SHA256 = "7061f733cd0aa8cef3004394e9ffcf4ab3df6f1b4956892766ecb54a44fa6c29"
CONTRACT_SHA256 = "ed6742bba0c39a771cfeaae90f8e0091523ac2be5cf017b4f8d104ee8322ebb1"
ERROR_SHA256 = "26b598014af0b86845139467c085027f4ab4d7355e79da6218b7cbcf0dd5695a"

GOLDEN_SHA256 = "32a080eed21b6970eba67ad522c9932b0f7453b4a3502b563bcd331b13ee2034"
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
PAGINATION_ALLOWED_FIELDS = frozenset(
    (
        "version",
        "issuedBy",
        "clientConstructsTokens",
        "bindings",
        "stableErrors",
        "ordering",
        "members",
        "independentFrom",
        "freezesW3Parameters",
    )
)
PAGINATION_BINDINGS = ("artifactId", "collection", "context")
PAGINATION_STABLE_ERRORS = (
    "invalid_cursor",
    "tampered",
    "cross_artifact",
    "context_mismatch",
    "collection_mismatch",
    "expired",
    "out_of_range",
)
PAGINATION_MEMBERS = {
    "boundedSingleResponse": True,
    "allMembersReturned": True,
    "partialMembersRejected": True,
    "truncatedMembersRejected": True,
}
PAGINATION_W3_PARAM_KEYS = frozenset(
    (
        "limit",
        "offset",
        "cursor",
        "cursortoken",
        "cursortokenformat",
        "cursorformat",
        "batch",
        "page",
        "pagesize",
        "perpage",
        "maxlimit",
    )
)

ASSET_FILES = (
    ("schema", "detail.schema.json"),
    ("example", "example.json"),
    ("error", "error.json"),
    ("contract", "contract.json"),
)

ROOT_KEYS = (
    "artifactId",
    "repositoryUri",
    "digest",
    "evaluatedAt",
    "scope",
    "evidence",
    "manifests",
    "members",
    "observations",
    "gaps",
    "origins",
    "legacy",
    "actions",
)

JSON_TYPES = frozenset(
    ("object", "array", "string", "number", "integer", "boolean", "null")
)

ANNOTATION_KEYWORDS = frozenset(("$schema", "$id", "title", "description"))
CONSTRAINT_KEYWORDS = frozenset(
    (
        "$defs",
        "$ref",
        "type",
        "enum",
        "const",
        "pattern",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "minItems",
        "maxItems",
        "items",
        "properties",
        "required",
        "additionalProperties",
    )
)
ALLOWED_KEYWORDS = ANNOTATION_KEYWORDS | CONSTRAINT_KEYWORDS
EMPTY_NODE_CONSTRAINTS = CONSTRAINT_KEYWORDS - frozenset(("$defs",))

MAX_SCHEMA_DEPTH = 64
MAX_INSTANCE_DEPTH = 128

REF_RE = re.compile(r"^#/\$defs/([A-Za-z0-9_.-]+)$")
ARTIFACT_ID_RE = re.compile(r"^art-[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$")
OCI_URI_RE = re.compile(
    r"^oci://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?"
    r"(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)+$"
)
SNAKE_CASE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

SECRET_KEY_NAMES = frozenset(
    (
        "authorization",
        "proxyauthorization",
        "secret",
        "clientsecret",
        "password",
        "passwd",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "privatekey",
        "apikey",
        "stack",
        "stacktrace",
        "traceback",
        "rawresponse",
        "providerresponse",
        "sql",
    )
)
CANARY_STRONG_RE = re.compile(
    r"(?i)\bcanary[-_:][A-Za-z0-9._-]{3,}\b|\bB1[-_]?CANARY\b|"
    r"\bCANARY_[A-Za-z0-9_]+\b"
)
CANARY_WORD_RE = re.compile(r"(?i)\bcanary\b")
USERINFO_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]*@")
AUTHORIZATION_RE = re.compile(
    r"(?i)\bauthorization\s*[:=]|\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"\bbasic\s+[A-Za-z0-9+/=]{8,}"
)
STACK_TRACE_RE = re.compile(
    r"Traceback \(most recent call last\)|(?:^|\n)\s+at [\w.$<>]+\(|"
    r"File \"[^\"]+\", line \d+"
)
INTERNAL_PATH_RE = re.compile(
    r"(?i)(?:objects://|file://|(?:^|[\s\"'=(])/(?:var|srv|home|Users|private|tmp|etc|opt|root)/)"
)
SQL_RE = re.compile(
    r"(?is)\bselect\s+.+\s+from\b|\binsert\s+into\b|"
    r"\bupdate\s+[A-Za-z_][A-Za-z0-9_]*\s+set\b|\bdelete\s+from\b"
)


def failure(
    code: str, path: str, message: str, asset: str | None = None
) -> dict[str, str]:
    item = {"code": code, "path": path, "message": message}
    if asset is not None:
        item["asset"] = asset
    return item


class AssetError(Exception):
    def __init__(self, item: dict[str, str]):
        super().__init__(item["code"])
        self.failure = item


class _DuplicateKeyError(Exception):
    pass


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError()
        result[key] = value
    return result


def parse_json_text(text: str, asset: str = "asset.json") -> Any:
    if not isinstance(text, str):
        raise AssetError(
            failure("ASSET_PARSE_ERROR", "$", "Asset text is not a string.", asset)
        )
    try:
        return json.loads(
            text,
            object_pairs_hook=_pairs_hook,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError:
        raise AssetError(
            failure(
                "ASSET_DUPLICATE_KEY",
                "$",
                "Asset contains a duplicate JSON object key.",
                asset,
            )
        ) from None
    except (json.JSONDecodeError, ValueError):
        raise AssetError(
            failure("ASSET_PARSE_ERROR", "$", "Asset is not valid JSON.", asset)
        ) from None


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _default_asset_dir() -> Path:
    return (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "contracts"
        / "artifact-assessment"
    )


def load_asset_documents(
    base_dir: str | Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    directory = Path(base_dir) if base_dir is not None else _default_asset_dir()
    docs: dict[str, Any] = {key: None for key, _name in ASSET_FILES}
    failures: list[dict[str, str]] = []
    for key, name in ASSET_FILES:
        path = directory / name
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            failures.append(
                failure(
                    "ASSET_READ_ERROR",
                    "$",
                    "Asset file cannot be read as UTF-8 text.",
                    name,
                )
            )
            continue
        try:
            docs[key] = parse_json_text(text, name)
        except AssetError as exc:
            failures.append(exc.failure)
    return docs, failures


def check_asset_pins(docs: dict[str, Any]) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    specs = (
        ("schema", SCHEMA_SHA256, "SCHEMA_PIN_MISMATCH", "detail.schema.json"),
        ("example", EXAMPLE_SHA256, "EXAMPLE_PIN_MISMATCH", "example.json"),
        ("contract", CONTRACT_SHA256, "CONTRACT_PIN_MISMATCH", "contract.json"),
        ("error", ERROR_SHA256, "ERROR_PIN_MISMATCH", "error.json"),
    )
    for key, pin, code, name in specs:
        if not isinstance(docs, dict) or docs.get(key) is None:
            continue
        actual = canonical_sha256(docs[key])
        if actual != pin:
            failures.append(
                failure(
                    code,
                    "$",
                    "Asset canonical JSON SHA-256 does not match the frozen pin.",
                    name,
                )
            )
    return failures


def _path_key(path: str, key: str) -> str:
    return f"{path}.{key}"


def _path_index(path: str, index: int) -> str:
    return f"{path}[{index}]"


def _is_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _matches_type(value: Any, type_name: str) -> bool:
    if type_name == "null":
        return value is None
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "number":
        return _is_number(value)
    if type_name == "integer":
        if isinstance(value, bool):
            return False
        if isinstance(value, int):
            return True
        return isinstance(value, float) and math.isfinite(value) and value.is_integer()
    return False


def _declared_types(node: dict[str, Any]) -> list[str] | None:
    value = node.get("type")
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if _is_number(left) and _is_number(right):
        return left == right
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    if left is None or right is None:
        return left is None and right is None
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right)
        )
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left) != set(right):
            return False
        return all(_json_equal(left[key], right[key]) for key in left)
    return False


def _lookup_ref(ref: Any, root: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(ref, str):
        return None
    match = REF_RE.fullmatch(ref)
    if match is None:
        return None
    defs = root.get("$defs")
    if not isinstance(defs, dict):
        return None
    target = defs.get(match.group(1))
    return target if isinstance(target, dict) else None


def resolve_schema_node(node: Any, root: dict[str, Any]) -> Any:
    seen: set[str] = set()
    current = node
    while isinstance(current, dict) and "$ref" in current:
        ref = current.get("$ref")
        if not isinstance(ref, str) or ref in seen:
            return None
        seen.add(ref)
        target = _lookup_ref(ref, root)
        if target is None:
            return None
        current = target
    return current


def _validate_pattern(
    pattern: str, node_path: str, failures: list[dict[str, str]]
) -> None:
    try:
        re.compile(pattern)
    except re.error:
        failures.append(
            failure(
                "SCHEMA_PATTERN_INVALID",
                node_path,
                "Schema pattern is not a valid regular expression.",
            )
        )


def check_schema_subset(schema: Any) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    if not isinstance(schema, dict):
        return [failure("SCHEMA_NOT_OBJECT", "$", "Schema root must be a JSON object.")]

    defs_value = schema.get("$defs")
    defs_map = defs_value if isinstance(defs_value, dict) else {}

    def walk(node: Any, path: str, is_root: bool, depth: int) -> None:
        if depth > MAX_SCHEMA_DEPTH:
            failures.append(
                failure(
                    "SCHEMA_DEPTH_LIMIT",
                    path,
                    "Schema nesting exceeds the bounded depth.",
                )
            )
            return
        if not isinstance(node, dict):
            failures.append(
                failure("SCHEMA_NOT_OBJECT", path, "Schema node must be a JSON object.")
            )
            return

        for keyword in sorted(node):
            if keyword not in ALLOWED_KEYWORDS:
                failures.append(
                    failure(
                        "SCHEMA_KEYWORD_UNKNOWN",
                        path,
                        "Schema uses a keyword outside the frozen subset.",
                    )
                )

        if "$schema" in node:
            if not is_root:
                failures.append(
                    failure(
                        "SCHEMA_SCHEMA_NOT_ROOT",
                        path,
                        "$schema is only allowed at the schema root.",
                    )
                )
            if node.get("$schema") != DRAFT_2020_12:
                failures.append(
                    failure(
                        "SCHEMA_SCHEMA_URI_INVALID",
                        path,
                        "Schema must declare draft 2020-12.",
                    )
                )

        if "$id" in node:
            value = node.get("$id")
            if (
                not isinstance(value, str)
                or not value
                or CONTROL_RE.search(value)
                or any(ch.isspace() for ch in value)
            ):
                failures.append(
                    failure(
                        "SCHEMA_ID_INVALID",
                        path,
                        "Schema $id must be a URI-reference string.",
                    )
                )

        for annotation in ("title", "description"):
            if annotation in node and not isinstance(node.get(annotation), str):
                failures.append(
                    failure(
                        "SCHEMA_ANNOTATION_INVALID",
                        path,
                        "Schema annotation must be a string.",
                    )
                )

        if "$defs" in node:
            if not is_root:
                failures.append(
                    failure(
                        "SCHEMA_DEFS_NOT_ROOT",
                        path,
                        "$defs is only allowed at the schema root.",
                    )
                )
            elif not isinstance(node.get("$defs"), dict) or not node.get("$defs"):
                failures.append(
                    failure(
                        "SCHEMA_DEFS_INVALID",
                        path,
                        "$defs must be a non-empty object at the root.",
                    )
                )
            else:
                for name in sorted(node["$defs"]):
                    if not isinstance(name, str) or not name or CONTROL_RE.search(name):
                        failures.append(
                            failure(
                                "SCHEMA_DEF_NAME_INVALID",
                                path,
                                "Definition names must be non-empty strings.",
                            )
                        )
                        continue
                    walk(node["$defs"][name], f"{path}.$defs.{name}", False, depth + 1)

        if "$ref" in node:
            ref = node.get("$ref")
            siblings = sorted(set(node) - {"$ref", "title", "description"})
            if siblings:
                failures.append(
                    failure(
                        "SCHEMA_REF_SIBLING_CONSTRAINT",
                        path,
                        "A $ref node may only have non-constraint annotation siblings.",
                    )
                )
            if not isinstance(ref, str) or REF_RE.fullmatch(ref) is None:
                failures.append(
                    failure(
                        "SCHEMA_REF_INVALID", path, "$ref must target #/$defs/<name>."
                    )
                )
            else:
                match = REF_RE.fullmatch(ref)
                if match is not None and match.group(1) not in defs_map:
                    failures.append(
                        failure(
                            "SCHEMA_REF_UNRESOLVED",
                            path,
                            "$ref target is not defined in root $defs.",
                        )
                    )

        if "type" in node:
            type_value = node.get("type")
            type_names: list[str] | None = None
            if isinstance(type_value, str):
                type_names = [type_value]
            elif isinstance(type_value, list) and type_value:
                type_names = list(type_value)
            if (
                type_names is None
                or any(
                    not isinstance(item, str) or item not in JSON_TYPES
                    for item in type_names
                )
                or len(set(type_names)) != len(type_names)
            ):
                failures.append(
                    failure(
                        "SCHEMA_TYPE_INVALID",
                        path,
                        "Schema type must be a known type or unique type list.",
                    )
                )

        if "enum" in node:
            enum_value = node.get("enum")
            if not isinstance(enum_value, list):
                failures.append(
                    failure(
                        "SCHEMA_ENUM_INVALID", path, "Schema enum must be an array."
                    )
                )
            elif not enum_value:
                failures.append(
                    failure("SCHEMA_ENUM_EMPTY", path, "Schema enum must not be empty.")
                )
            else:
                for index, item in enumerate(enum_value):
                    for other in enum_value[index + 1 :]:
                        if _json_equal(item, other):
                            failures.append(
                                failure(
                                    "SCHEMA_ENUM_DUPLICATE",
                                    path,
                                    "Schema enum values must be unique.",
                                )
                            )
                            break

        if "pattern" in node:
            pattern = node.get("pattern")
            if not isinstance(pattern, str):
                failures.append(
                    failure(
                        "SCHEMA_PATTERN_INVALID",
                        path,
                        "Schema pattern must be a string.",
                    )
                )
            else:
                _validate_pattern(pattern, path, failures)

        for keyword in ("minLength", "maxLength", "minItems", "maxItems"):
            if keyword in node and not _is_nonneg_int(node.get(keyword)):
                failures.append(
                    failure(
                        "SCHEMA_BOUND_INVALID",
                        path,
                        "Schema size bound must be a non-negative integer.",
                    )
                )

        for low, high in (("minLength", "maxLength"), ("minItems", "maxItems")):
            if low in node and high in node:
                low_value = node.get(low)
                high_value = node.get(high)
                if (
                    _is_nonneg_int(low_value)
                    and _is_nonneg_int(high_value)
                    and low_value > high_value
                ):
                    failures.append(
                        failure(
                            "SCHEMA_BOUNDS_ORDER",
                            path,
                            "Schema minimum bound exceeds maximum bound.",
                        )
                    )

        for keyword in ("minimum", "maximum"):
            if keyword in node and not _is_number(node.get(keyword)):
                failures.append(
                    failure(
                        "SCHEMA_NUMERIC_BOUND_INVALID",
                        path,
                        "Schema numeric bound must be finite.",
                    )
                )

        if "minimum" in node and "maximum" in node:
            minimum = node.get("minimum")
            maximum = node.get("maximum")
            if _is_number(minimum) and _is_number(maximum) and minimum > maximum:
                failures.append(
                    failure(
                        "SCHEMA_NUMERIC_BOUNDS_ORDER",
                        path,
                        "Schema minimum exceeds maximum.",
                    )
                )

        if "items" in node:
            item_schema = node.get("items")
            if not isinstance(item_schema, dict):
                failures.append(
                    failure(
                        "SCHEMA_ITEMS_INVALID",
                        path,
                        "Schema items must be a schema object.",
                    )
                )
            else:
                walk(item_schema, f"{path}.items", False, depth + 1)

        properties_value = node.get("properties")
        if "properties" in node and not isinstance(properties_value, dict):
            failures.append(
                failure(
                    "SCHEMA_PROPERTIES_INVALID",
                    path,
                    "Schema properties must be an object.",
                )
            )

        properties = properties_value if isinstance(properties_value, dict) else {}
        for name in sorted(properties):
            if not isinstance(name, str) or not name or CONTROL_RE.search(name):
                failures.append(
                    failure(
                        "SCHEMA_PROPERTY_NAME_INVALID",
                        path,
                        "Property names must be bounded strings.",
                    )
                )
                continue
            walk(properties[name], f"{path}.properties.{name}", False, depth + 1)

        if "required" in node:
            required_value = node.get("required")
            if not isinstance(required_value, list) or any(
                not isinstance(name, str) or not name for name in required_value
            ):
                failures.append(
                    failure(
                        "SCHEMA_REQUIRED_INVALID",
                        path,
                        "Schema required must be a list of property names.",
                    )
                )
            else:
                if len(set(required_value)) != len(required_value):
                    failures.append(
                        failure(
                            "SCHEMA_REQUIRED_DUPLICATE",
                            path,
                            "Schema required names must be unique.",
                        )
                    )
                for name in required_value:
                    if name not in properties:
                        failures.append(
                            failure(
                                "SCHEMA_REQUIRED_UNDEFINED",
                                path,
                                "Each required name must be declared in properties.",
                            )
                        )

        if (
            "additionalProperties" in node
            and node.get("additionalProperties") is not False
        ):
            failures.append(
                failure(
                    "SCHEMA_ADDITIONAL_PROPERTIES_NOT_FALSE",
                    path,
                    "additionalProperties may only be the literal false.",
                )
            )

        if not any(keyword in node for keyword in EMPTY_NODE_CONSTRAINTS):
            failures.append(
                failure(
                    "SCHEMA_EMPTY_NODE",
                    path,
                    "Schema node must contain a validation constraint.",
                )
            )

    walk(schema, "$", True, 0)
    return failures


def check_schema_structure(schema: Any) -> list[dict[str, str]]:
    failures = check_schema_subset(schema)
    if not isinstance(schema, dict):
        return failures

    if "$schema" not in schema:
        failures.append(
            failure(
                "SCHEMA_SCHEMA_MISSING",
                "$",
                "Schema must declare the draft 2020-12 dialect.",
            )
        )

    if schema.get("type") != "object":
        failures.append(
            failure("SCHEMA_ROOT_TYPE", "$", "Schema root type must be object.")
        )

    properties = schema.get("properties")
    expected = set(ROOT_KEYS)
    if not isinstance(properties, dict) or set(properties) != expected:
        failures.append(
            failure(
                "SCHEMA_ROOT_PROPERTIES_MISMATCH",
                "$",
                "Schema root properties must match the frozen public detail field set.",
            )
        )

    required = schema.get("required")
    if (
        not isinstance(required, list)
        or len(set(required)) != len(required)
        or set(required) != expected
    ):
        failures.append(
            failure(
                "SCHEMA_ROOT_REQUIRED_MISMATCH",
                "$",
                "All frozen top-level detail fields must be required with no extra names.",
            )
        )

    defs = schema.get("$defs")
    if not isinstance(defs, dict) or "error" not in defs:
        failures.append(
            failure(
                "SCHEMA_ERROR_DEF_MISSING",
                "$",
                "Root $defs must define the error envelope.",
            )
        )

    def walk_constraints(node: Any, path: str, depth: int) -> None:
        if depth > MAX_SCHEMA_DEPTH or not isinstance(node, dict):
            return
        types = _declared_types(node)
        if types is not None:
            if "object" in types and node.get("additionalProperties") is not False:
                failures.append(
                    failure(
                        "SCHEMA_OBJECT_NOT_CLOSED",
                        path,
                        "Every object schema must set additionalProperties to false.",
                    )
                )
            if "string" in types and not any(
                keyword in node for keyword in ("enum", "const", "pattern")
            ):
                failures.append(
                    failure(
                        "SCHEMA_STRING_UNCONSTRAINED",
                        path,
                        "Every string schema must be closed by enum, const, or pattern.",
                    )
                )
        properties_node = node.get("properties")
        if isinstance(properties_node, dict):
            for name in sorted(properties_node):
                walk_constraints(
                    properties_node[name],
                    f"{path}.properties.{name}",
                    depth + 1,
                )
        defs_node = node.get("$defs")
        if isinstance(defs_node, dict):
            for name in sorted(defs_node):
                walk_constraints(defs_node[name], f"{path}.$defs.{name}", depth + 1)
        if isinstance(node.get("items"), dict):
            walk_constraints(node["items"], f"{path}.items", depth + 1)

    walk_constraints(schema, "$", 0)
    return failures


def _validate(
    root: dict[str, Any],
    node: Any,
    instance: Any,
    path: str,
    depth: int,
    active: frozenset[tuple[str, int]],
) -> list[dict[str, str]]:
    if depth > MAX_INSTANCE_DEPTH:
        return [
            failure(
                "INSTANCE_DEPTH_LIMIT",
                path,
                "Instance nesting exceeds the bounded depth.",
            )
        ]
    if not isinstance(node, dict):
        return []

    if "$ref" in node:
        ref = node.get("$ref")
        target = _lookup_ref(ref, root)
        if target is None or not isinstance(ref, str):
            return [
                failure(
                    "SCHEMA_REF_UNRESOLVED",
                    path,
                    "Schema reference cannot be resolved.",
                )
            ]
        key = (ref, id(instance))
        if key in active:
            return [
                failure(
                    "INSTANCE_RECURSION_LIMIT",
                    path,
                    "Schema reference recursion is unbounded.",
                )
            ]
        return _validate(root, target, instance, path, depth + 1, active.union((key,)))

    failures: list[dict[str, str]] = []
    types = _declared_types(node)
    if "type" in node:
        if types is None or not any(_matches_type(instance, name) for name in types):
            return [
                failure(
                    "INSTANCE_TYPE", path, "Instance does not match the declared type."
                )
            ]

    if "enum" in node and isinstance(node.get("enum"), list):
        if not any(_json_equal(instance, item) for item in node["enum"]):
            failures.append(
                failure("INSTANCE_ENUM", path, "Value is not in the closed enum.")
            )

    if "const" in node and not _json_equal(instance, node.get("const")):
        failures.append(
            failure("INSTANCE_CONST", path, "Value does not equal the declared const.")
        )

    if isinstance(instance, str):
        pattern = node.get("pattern")
        if isinstance(pattern, str):
            try:
                matched = re.search(pattern, instance) is not None
            except re.error:
                matched = False
            if not matched:
                failures.append(
                    failure(
                        "INSTANCE_PATTERN",
                        path,
                        "String does not match the declared pattern.",
                    )
                )
        minimum_length = node.get("minLength")
        maximum_length = node.get("maxLength")
        if _is_nonneg_int(minimum_length) and len(instance) < minimum_length:
            failures.append(
                failure(
                    "INSTANCE_MIN_LENGTH", path, "String is shorter than minLength."
                )
            )
        if _is_nonneg_int(maximum_length) and len(instance) > maximum_length:
            failures.append(
                failure("INSTANCE_MAX_LENGTH", path, "String is longer than maxLength.")
            )

    if _is_number(instance):
        minimum = node.get("minimum")
        maximum = node.get("maximum")
        if _is_number(minimum) and instance < minimum:
            failures.append(
                failure("INSTANCE_MINIMUM", path, "Number is below the minimum.")
            )
        if _is_number(maximum) and instance > maximum:
            failures.append(
                failure("INSTANCE_MAXIMUM", path, "Number exceeds the maximum.")
            )

    if isinstance(instance, list):
        minimum_items = node.get("minItems")
        maximum_items = node.get("maxItems")
        if _is_nonneg_int(minimum_items) and len(instance) < minimum_items:
            failures.append(
                failure("INSTANCE_MIN_ITEMS", path, "Array has fewer than minItems.")
            )
        if _is_nonneg_int(maximum_items) and len(instance) > maximum_items:
            failures.append(
                failure("INSTANCE_MAX_ITEMS", path, "Array has more than maxItems.")
            )
        item_schema = node.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(instance):
                failures.extend(
                    _validate(
                        root,
                        item_schema,
                        item,
                        _path_index(path, index),
                        depth + 1,
                        active,
                    )
                )

    if isinstance(instance, dict):
        for key in instance:
            if not isinstance(key, str):
                failures.append(
                    failure(
                        "INSTANCE_NON_STRING_KEY", path, "Object keys must be strings."
                    )
                )
        properties = node.get("properties")
        prop_map = properties if isinstance(properties, dict) else {}
        required = node.get("required")
        if isinstance(required, list):
            for name in required:
                if isinstance(name, str) and name not in instance:
                    failures.append(
                        failure(
                            "INSTANCE_REQUIRED",
                            _path_key(path, name),
                            "Required property is missing.",
                        )
                    )
        for name in sorted(key for key in instance if isinstance(key, str)):
            child_path = _path_key(path, name)
            if name in prop_map and isinstance(prop_map[name], dict):
                failures.extend(
                    _validate(
                        root,
                        prop_map[name],
                        instance[name],
                        child_path,
                        depth + 1,
                        active,
                    )
                )
            elif node.get("additionalProperties") is False:
                failures.append(
                    failure(
                        "INSTANCE_ADDITIONAL_PROPERTY",
                        child_path,
                        "Property is not declared by the schema.",
                    )
                )

    return failures


def _validate_document(
    schema: Any, subschema: Any, instance: Any
) -> list[dict[str, str]]:
    if not isinstance(schema, dict) or not isinstance(subschema, dict):
        return []
    return _validate(schema, subschema, instance, "$", 0, frozenset())


def validate_instance(
    schema: Any, instance: Any, path: str = "$"
) -> list[dict[str, str]]:
    schema_failures = check_schema_subset(schema)
    if schema_failures:
        return schema_failures
    return _validate(schema, schema, instance, path, 0, frozenset())


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or UTC_RE.fullmatch(value) is None:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        return None
    return parsed


def _scan_text(
    text: str,
    path: str,
    asset: str | None,
    canary_words: bool,
) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    if CANARY_STRONG_RE.search(text) or (canary_words and CANARY_WORD_RE.search(text)):
        failures.append(
            failure(
                "SECURITY_CANARY",
                path,
                "Public data contains a synthetic canary marker.",
                asset,
            )
        )
    if USERINFO_RE.search(text):
        failures.append(
            failure("SECURITY_USERINFO", path, "Public URI contains userinfo.", asset)
        )
    if AUTHORIZATION_RE.search(text):
        failures.append(
            failure(
                "SECURITY_AUTHORIZATION",
                path,
                "Public data contains authorization material.",
                asset,
            )
        )
    if STACK_TRACE_RE.search(text):
        failures.append(
            failure(
                "SECURITY_STACK_TRACE",
                path,
                "Public data contains a stack trace.",
                asset,
            )
        )
    if INTERNAL_PATH_RE.search(text):
        failures.append(
            failure(
                "SECURITY_INTERNAL_PATH",
                path,
                "Public data contains an internal storage path.",
                asset,
            )
        )
    if SQL_RE.search(text):
        failures.append(
            failure(
                "SECURITY_SQL",
                path,
                "Public data contains SQL table or query details.",
                asset,
            )
        )
    return failures


def _normalised_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def check_public_security(
    value: Any,
    asset: str | None = None,
    *,
    canary_words: bool = True,
) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []

    def walk(current: Any, path: str, depth: int) -> None:
        if depth > MAX_INSTANCE_DEPTH:
            failures.append(
                failure(
                    "SECURITY_DEPTH_LIMIT",
                    path,
                    "Public value depth is bounded.",
                    asset,
                )
            )
            return
        if isinstance(current, dict):
            for key in sorted(current, key=lambda item: str(item)):
                key_text = key if isinstance(key, str) else str(key)
                child_path = _path_key(path, key_text)
                if isinstance(key, str):
                    if _normalised_key(key) in SECRET_KEY_NAMES:
                        failures.append(
                            failure(
                                "SECURITY_FORBIDDEN_KEY",
                                child_path,
                                "Public data contains a forbidden sensitive key.",
                                asset,
                            )
                        )
                    failures.extend(_scan_text(key, child_path, asset, False))
                walk(current[key], child_path, depth + 1)
        elif isinstance(current, list):
            for index, item in enumerate(current):
                walk(item, _path_index(path, index), depth + 1)
        elif isinstance(current, str):
            failures.extend(_scan_text(current, path, asset, canary_words))

    walk(value, "$", 0)
    return failures


def _check_forbidden_fields(
    example: Any,
    contract: Any,
    schema: Any,
) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    forbidden_value = contract.get("forbidden") if isinstance(contract, dict) else None
    forbidden = (
        [item for item in forbidden_value if isinstance(item, str)]
        if isinstance(forbidden_value, list)
        else []
    )
    if not forbidden:
        return failures

    if isinstance(schema, dict):
        root_properties = schema.get("properties")
        if isinstance(root_properties, dict):
            for name in forbidden:
                if name in root_properties:
                    failures.append(
                        failure(
                            "SCHEMA_FORBIDDEN_PROPERTY",
                            _path_key("$.properties", name),
                            "A forbidden public field appears in root schema properties.",
                            "detail.schema.json",
                        )
                    )

    forbidden_set = set(forbidden)

    def scan(value: Any, path: str, depth: int) -> None:
        if depth > MAX_INSTANCE_DEPTH:
            return
        if isinstance(value, dict):
            for key in sorted(value, key=lambda item: str(item)):
                key_text = key if isinstance(key, str) else str(key)
                child_path = _path_key(path, key_text)
                if key_text in forbidden_set:
                    failures.append(
                        failure(
                            "EXAMPLE_FORBIDDEN_FIELD",
                            child_path,
                            "Example contains a field forbidden by the public contract.",
                            "example.json",
                        )
                    )
                scan(value[key], child_path, depth + 1)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                scan(item, _path_index(path, index), depth + 1)

    scan(example, "$", 0)
    return failures


def _check_example_semantics(example: Any, contract: Any) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []

    def add(code: str, path: str, message: str) -> None:
        failures.append(failure(code, path, message, "example.json"))

    if not isinstance(example, dict):
        add("EXAMPLE_ROOT_TYPE", "$", "Example root must be an object.")
        return failures

    if set(example) != set(ROOT_KEYS):
        add(
            "EXAMPLE_ROOT_KEYS_MISMATCH",
            "$",
            "Example root keys must match the frozen public detail field set.",
        )

    if example.get("actions") != {}:
        add(
            "EXAMPLE_ACTIONS_NOT_EMPTY",
            "$.actions",
            "The core example actions slot must be an empty object.",
        )

    if "digestHex" in example:
        add(
            "EXAMPLE_TOP_LEVEL_DIGEST_HEX",
            "$.digestHex",
            "digestHex must not appear at the top level.",
        )

    artifact_id = example.get("artifactId")
    if (
        not isinstance(artifact_id, str)
        or ARTIFACT_ID_RE.fullmatch(artifact_id) is None
    ):
        add(
            "EXAMPLE_ARTIFACT_ID_INVALID",
            "$.artifactId",
            "artifactId must be art- followed by 64 lowercase hex digits.",
        )

    repository_uri = example.get("repositoryUri")
    if (
        not isinstance(repository_uri, str)
        or OCI_URI_RE.fullmatch(repository_uri) is None
    ):
        add(
            "EXAMPLE_REPOSITORY_URI_INVALID",
            "$.repositoryUri",
            "repositoryUri must be a canonical oci:// repository URI.",
        )

    def scan_fields(value: Any, path: str, depth: int) -> None:
        if depth > MAX_INSTANCE_DEPTH:
            return
        if isinstance(value, dict):
            for key in sorted(value, key=lambda item: str(item)):
                child_path = _path_key(path, key)
                child = value[key]
                if isinstance(key, str) and (key.endswith("At") or key.endswith("_at")):
                    if child is not None and _parse_utc(child) is None:
                        add(
                            "EXAMPLE_TIME_INVALID",
                            child_path,
                            "Timestamp must be a real UTC RFC 3339 value.",
                        )
                if (
                    key == "digest"
                    and isinstance(child, str)
                    and DIGEST_RE.fullmatch(child) is None
                ):
                    add(
                        "EXAMPLE_DIGEST_INVALID",
                        child_path,
                        "digest must be sha256:<64 lowercase hex>.",
                    )
                if (
                    key == "digestHex"
                    and isinstance(child, str)
                    and DIGEST_HEX_RE.fullmatch(child) is None
                ):
                    add(
                        "EXAMPLE_DIGEST_HEX_INVALID",
                        child_path,
                        "digestHex must be 64 lowercase hex digits.",
                    )
                if (
                    key == "sha256"
                    and isinstance(child, str)
                    and DIGEST_HEX_RE.fullmatch(child) is None
                ):
                    add(
                        "EXAMPLE_SHA256_INVALID",
                        child_path,
                        "sha256 must be 64 lowercase hex digits.",
                    )
                scan_fields(child, child_path, depth + 1)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                scan_fields(item, _path_index(path, index), depth + 1)

    scan_fields(example, "$", 0)

    evidence = example.get("evidence")
    if not isinstance(evidence, dict):
        add("EXAMPLE_EVIDENCE_SHAPE", "$.evidence", "evidence must be an object.")
    else:
        for required_key in (
            "items",
            "verifiedCount",
            "latestObservedAt",
            "latestVerifiedObservedAt",
            "candidateCount",
        ):
            if required_key not in evidence:
                add(
                    "EXAMPLE_EVIDENCE_SHAPE",
                    _path_key("$.evidence", required_key),
                    "evidence is missing a required structural key.",
                )
        items = evidence.get("items")
        verified = evidence.get("verifiedCount")
        candidate_count = evidence.get("candidateCount")
        if not isinstance(items, list):
            add(
                "EXAMPLE_EVIDENCE_SHAPE",
                "$.evidence.items",
                "evidence.items must be an array.",
            )
            items = []
        if not _is_nonneg_int(verified):
            add(
                "EXAMPLE_COUNT_INCONSISTENT",
                "$.evidence.verifiedCount",
                "verifiedCount must be a non-negative integer.",
            )
        if not _is_nonneg_int(candidate_count):
            add(
                "EXAMPLE_COUNT_INCONSISTENT",
                "$.evidence.candidateCount",
                "candidateCount must be a non-negative integer.",
            )
        if _is_nonneg_int(verified):
            if _is_nonneg_int(candidate_count) and verified > candidate_count:
                add(
                    "EXAMPLE_COUNT_INCONSISTENT",
                    "$.evidence.verifiedCount",
                    "verifiedCount exceeds candidateCount.",
                )
            if verified > len(items):
                add(
                    "EXAMPLE_COUNT_INCONSISTENT",
                    "$.evidence.verifiedCount",
                    "verifiedCount exceeds evidence item count.",
                )
        observed = evidence.get("latestObservedAt")
        verified_observed = evidence.get("latestVerifiedObservedAt")
        if verified_observed is not None and observed is None:
            add(
                "EXAMPLE_TIME_ORDER_INVALID",
                "$.evidence.latestVerifiedObservedAt",
                "latestVerifiedObservedAt cannot exist without latestObservedAt.",
            )
        elif isinstance(observed, str) and isinstance(verified_observed, str):
            parsed_observed = _parse_utc(observed)
            parsed_verified = _parse_utc(verified_observed)
            if (
                parsed_observed is not None
                and parsed_verified is not None
                and parsed_verified > parsed_observed
            ):
                add(
                    "EXAMPLE_TIME_ORDER_INVALID",
                    "$.evidence.latestVerifiedObservedAt",
                    "latestVerifiedObservedAt cannot be later than latestObservedAt.",
                )

    members = example.get("members")
    if not isinstance(members, dict):
        add("EXAMPLE_MEMBERS_SHAPE", "$.members", "members must be an object.")
    else:
        if "items" not in members:
            add(
                "EXAMPLE_MEMBERS_SHAPE", "$.members.items", "members.items is required."
            )
        if "verifiedCount" not in members:
            add(
                "EXAMPLE_MEMBERS_SHAPE",
                "$.members.verifiedCount",
                "members.verifiedCount is required.",
            )
        member_items = members.get("items")
        member_verified = members.get("verifiedCount")
        if not isinstance(member_items, list):
            add(
                "EXAMPLE_MEMBERS_SHAPE",
                "$.members.items",
                "members.items must be an array.",
            )
            member_items = []
        if not _is_nonneg_int(member_verified):
            add(
                "EXAMPLE_COUNT_INCONSISTENT",
                "$.members.verifiedCount",
                "members.verifiedCount must be a non-negative integer.",
            )
        if len(member_items) != 2:
            add(
                "EXAMPLE_MEMBER_COUNT_INVALID",
                "$.members.items",
                "The frozen FULL-CURRENT example has exactly two members.",
            )
        if _is_nonneg_int(member_verified):
            if member_verified > len(member_items):
                add(
                    "EXAMPLE_COUNT_INCONSISTENT",
                    "$.members.verifiedCount",
                    "members.verifiedCount exceeds member count.",
                )
            if member_verified != 2:
                add(
                    "EXAMPLE_MEMBERS_NOT_FULLY_VERIFIED",
                    "$.members.verifiedCount",
                    "The frozen FULL-CURRENT example has both members verified.",
                )

    if not isinstance(contract, dict):
        add(
            "EXAMPLE_CONTRACT_MISSING",
            "$",
            "Contract metadata is required to judge the example.",
        )
    return failures


def _error_envelope_schema(schema: Any) -> Any:
    if not isinstance(schema, dict):
        return None
    defs = schema.get("$defs")
    if not isinstance(defs, dict) or "error" not in defs:
        return None
    return resolve_schema_node(defs.get("error"), schema)


def _error_message_schema(schema: Any) -> Any:
    envelope = _error_envelope_schema(schema)
    if not isinstance(envelope, dict):
        return None
    envelope_properties = envelope.get("properties")
    if not isinstance(envelope_properties, dict):
        return None
    body = resolve_schema_node(envelope_properties.get("error"), schema)
    if not isinstance(body, dict):
        return None
    body_properties = body.get("properties")
    if not isinstance(body_properties, dict):
        return None
    return resolve_schema_node(body_properties.get("message"), schema)


def _error_message_values(schema: Any) -> list[Any] | None:
    node = _error_message_schema(schema)
    if not isinstance(node, dict):
        return None
    enum_value = node.get("enum")
    return enum_value if isinstance(enum_value, list) else None


def _check_error_schema_constraints(schema: Any) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    message_schema = _error_message_schema(schema)
    if not isinstance(message_schema, dict):
        failures.append(
            failure(
                "ERROR_SCHEMA_SHAPE",
                "$.$defs.error",
                "Error schema must contain a closed envelope with an error.message definition.",
                "detail.schema.json",
            )
        )
        return failures
    enum_value = message_schema.get("enum")
    if not isinstance(enum_value, list) or not enum_value:
        failures.append(
            failure(
                "ERROR_MESSAGE_ENUM_MISSING",
                "$.$defs.error.properties.error.properties.message",
                "Error message must be constrained by a non-empty safe vocabulary enum.",
                "detail.schema.json",
            )
        )
        return failures
    for item in enum_value:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > 512
            or CONTROL_RE.search(item)
        ):
            failures.append(
                failure(
                    "ERROR_MESSAGE_ENUM_UNSAFE",
                    "$.$defs.error.properties.error.properties.message",
                    "Each whitelisted error message must be a bounded printable string.",
                    "detail.schema.json",
                )
            )
            break
    return failures


def _check_error_document(schema: Any, error_doc: Any) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    envelope = _error_envelope_schema(schema)
    if isinstance(envelope, dict):
        failures.extend(_validate_document(schema, envelope, error_doc))

    def add(code: str, path: str, message: str) -> None:
        failures.append(failure(code, path, message, "error.json"))

    if not isinstance(error_doc, dict):
        add(
            "ERROR_ENVELOPE_INVALID",
            "$",
            "Error document must be the closed error envelope.",
        )
        return failures

    if set(error_doc) != {"error"}:
        add(
            "ERROR_ENVELOPE_INVALID",
            "$",
            "Error envelope must contain only the error member.",
        )
    body = error_doc.get("error")
    if not isinstance(body, dict) or set(body) != {"code", "message", "requestId"}:
        add(
            "ERROR_ENVELOPE_INVALID",
            "$.error",
            "Error body must contain exactly code, message, and requestId.",
        )
    if isinstance(body, dict):
        code = body.get("code")
        if not isinstance(code, str) or SNAKE_CASE_RE.fullmatch(code) is None:
            add(
                "ERROR_CODE_INVALID",
                "$.error.code",
                "Error code must be stable lower snake_case.",
            )
        message = body.get("message")
        allowed = _error_message_values(schema)
        if allowed is not None and message not in allowed:
            add(
                "ERROR_MESSAGE_NOT_ALLOWED",
                "$.error.message",
                "Error message is outside the safe vocabulary.",
            )
        if (
            not isinstance(message, str)
            or not message
            or len(message) > 512
            or CONTROL_RE.search(message)
        ):
            add(
                "ERROR_MESSAGE_UNSAFE",
                "$.error.message",
                "Error message must be bounded and control-character free.",
            )
        request_id = body.get("requestId")
        if (
            not isinstance(request_id, str)
            or not request_id
            or len(request_id) > 256
            or CONTROL_RE.search(request_id)
            or any(ch.isspace() for ch in request_id)
        ):
            add(
                "ERROR_REQUEST_ID_INVALID",
                "$.error.requestId",
                "requestId must be a bounded non-empty identifier.",
            )
    return failures


def _check_error_schema_obligations(
    schema: Any, error_doc: Any
) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    envelope = _error_envelope_schema(schema)
    if not isinstance(envelope, dict) or not isinstance(error_doc, dict):
        return failures
    body = error_doc.get("error")
    if not isinstance(body, dict):
        return failures

    def add(code: str, path: str, message: str) -> None:
        failures.append(failure(code, path, message, "detail.schema.json"))

    def accepted(candidate: Any) -> bool:
        return not _validate_document(schema, envelope, candidate)

    removed_outer = copy.deepcopy(error_doc)
    removed_outer.pop("error", None)
    if accepted(removed_outer):
        add(
            "ERROR_SCHEMA_REQUIRED_WEAK",
            "$.$defs.error.required",
            "Error envelope schema accepts a document without the error member.",
        )

    for name in ("code", "message", "requestId"):
        candidate = copy.deepcopy(error_doc)
        body_copy = candidate.get("error")
        if isinstance(body_copy, dict):
            body_copy.pop(name, None)
            if accepted(candidate):
                add(
                    "ERROR_SCHEMA_REQUIRED_WEAK",
                    "$.$defs.error.properties.error.required",
                    "Error body schema accepts a document missing a required stable field.",
                )

    outer_extra = copy.deepcopy(error_doc)
    outer_extra["assessment"] = {}
    if accepted(outer_extra):
        add(
            "ERROR_SCHEMA_OPEN",
            "$.$defs.error",
            "Error envelope schema accepts an undeclared top-level member.",
        )

    inner_extra = copy.deepcopy(error_doc)
    inner_body = inner_extra.get("error")
    if isinstance(inner_body, dict):
        inner_body["assessment"] = {}
        if accepted(inner_extra):
            add(
                "ERROR_SCHEMA_OPEN",
                "$.$defs.error.properties.error",
                "Error body schema accepts an undeclared member or partial result.",
            )

    bad_code = copy.deepcopy(error_doc)
    bad_code_body = bad_code.get("error")
    if isinstance(bad_code_body, dict):
        bad_code_body["code"] = "Invalid-Code"
        if accepted(bad_code):
            add(
                "ERROR_SCHEMA_CODE_UNCONSTRAINED",
                "$.$defs.error.properties.error.properties.code",
                "Error code schema accepts a non-snake_case value.",
            )

    bad_message = copy.deepcopy(error_doc)
    bad_message_body = bad_message.get("error")
    if isinstance(bad_message_body, dict):
        bad_message_body["message"] = "__unexpected_message__"
        if accepted(bad_message):
            add(
                "ERROR_SCHEMA_MESSAGE_UNCONSTRAINED",
                "$.$defs.error.properties.error.properties.message",
                "Error message schema accepts a value outside the safe vocabulary.",
            )

    bad_request = copy.deepcopy(error_doc)
    bad_request_body = bad_request.get("error")
    if isinstance(bad_request_body, dict):
        bad_request_body["requestId"] = "bad\nrequest"
        if accepted(bad_request):
            add(
                "ERROR_SCHEMA_REQUEST_ID_UNCONSTRAINED",
                "$.$defs.error.properties.error.properties.requestId",
                "Error requestId schema accepts control characters.",
            )
    return failures


def _check_pagination_boundary(contract: Any) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    if not isinstance(contract, dict):
        return failures

    def add(code: str, path: str, message: str) -> None:
        failures.append(failure(code, path, message, "contract.json"))

    decl = contract.get("paginationBoundary")
    if not isinstance(decl, dict):
        add(
            "CONTRACT_PAGINATION_BOUNDARY_MISSING",
            "$.paginationBoundary",
            "The pagination boundary declaration must be present.",
        )
        return failures
    for key in sorted(set(decl) - PAGINATION_ALLOWED_FIELDS, key=str):
        add(
            "CONTRACT_PAGINATION_FIELD_UNKNOWN",
            _path_key("$.paginationBoundary", key),
            "The pagination boundary declaration contains an unfrozen field.",
        )

    def scan_params(value: Any, path: str, depth: int) -> None:
        if depth > MAX_INSTANCE_DEPTH:
            return
        if isinstance(value, dict):
            for key in sorted(value, key=lambda item: str(item)):
                key_text = key if isinstance(key, str) else str(key)
                child_path = _path_key(path, key_text)
                if _normalised_key(key_text) in PAGINATION_W3_PARAM_KEYS:
                    add(
                        "CONTRACT_PAGINATION_W3_PARAMETER_PRESENT",
                        child_path,
                        "The pagination boundary must not freeze W3 parameters.",
                    )
                scan_params(value[key], child_path, depth + 1)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                scan_params(item, _path_index(path, index), depth + 1)

    scan_params(decl, "$.paginationBoundary", 0)
    if decl.get("version") != 1:
        add(
            "CONTRACT_PAGINATION_VERSION_INVALID",
            "$.paginationBoundary.version",
            "The pagination boundary declaration version must be 1.",
        )
    if decl.get("issuedBy") != "server":
        add(
            "CONTRACT_PAGINATION_ISSUER_INVALID",
            "$.paginationBoundary.issuedBy",
            "Pagination tokens must be issued only by the server.",
        )
    if decl.get("clientConstructsTokens") is not False:
        add(
            "CONTRACT_PAGINATION_CLIENT_CONSTRUCT",
            "$.paginationBoundary.clientConstructsTokens",
            "Clients must not construct or parse pagination tokens.",
        )
    bindings = decl.get("bindings")
    if (
        not isinstance(bindings, list)
        or any(not isinstance(item, str) for item in bindings)
        or len(bindings) != len(set(bindings))
        or set(bindings) != set(PAGINATION_BINDINGS)
    ):
        add(
            "CONTRACT_PAGINATION_BINDING_INVALID",
            "$.paginationBoundary.bindings",
            "Pagination tokens must bind artifactId, collection, and context.",
        )
    stable = decl.get("stableErrors")
    if (
        not isinstance(stable, list)
        or any(not isinstance(item, str) or not item for item in stable)
        or len(stable) != len(set(stable))
        or not set(PAGINATION_STABLE_ERRORS) <= set(stable)
    ):
        add(
            "CONTRACT_PAGINATION_STABLE_ERRORS_INVALID",
            "$.paginationBoundary.stableErrors",
            "Pagination rejection categories must remain closed and complete.",
        )
    if decl.get("ordering") != {"deterministic": True, "tieBreaker": "id"}:
        add(
            "CONTRACT_PAGINATION_ORDERING_INVALID",
            "$.paginationBoundary.ordering",
            "Pagination ordering must be deterministic with stable ID tie-break.",
        )
    if decl.get("members") != PAGINATION_MEMBERS:
        add(
            "CONTRACT_PAGINATION_MEMBERS_INVALID",
            "$.paginationBoundary.members",
            "Members must be returned fully and boundedly without partial or truncated results.",
        )
    if decl.get("independentFrom") != ["evidencePagination"]:
        add(
            "CONTRACT_PAGINATION_INDEPENDENCE_INVALID",
            "$.paginationBoundary.independentFrom",
            "Member return must remain independent from evidence pagination.",
        )
    if decl.get("freezesW3Parameters") is not False:
        add(
            "CONTRACT_PAGINATION_W3_PARAMETERS_FROZEN",
            "$.paginationBoundary.freezesW3Parameters",
            "The B1 pagination boundary must not freeze W3 parameters.",
        )
    return failures


def _check_contract_metadata(contract: Any, schema: Any) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    if not isinstance(contract, dict):
        return [
            failure(
                "CONTRACT_NOT_OBJECT",
                "$",
                "Contract metadata must be a JSON object.",
                "contract.json",
            )
        ]

    def add(code: str, path: str, message: str) -> None:
        failures.append(failure(code, path, message, "contract.json"))

    required_keys = ("goldenSha256", "legacyHttp", "summary", "forbidden", "actionsKey")
    for key in required_keys:
        if key not in contract:
            add(
                "CONTRACT_FIELD_MISSING",
                _path_key("$", key),
                "Required contract metadata field is missing.",
            )

    if "goldenSha256" in contract:
        if contract.get("goldenSha256") != GOLDEN_SHA256:
            add(
                "CONTRACT_GOLDEN_SHA_MISMATCH",
                "$.goldenSha256",
                "goldenSha256 must equal the frozen legacy projection golden pin.",
            )

    if "legacyHttp" in contract and contract.get("legacyHttp") is not None:
        add(
            "CONTRACT_LEGACY_HTTP_DECLARED",
            "$.legacyHttp",
            "No independent legacy HTTP frozen input is declared in W2/B1.",
        )

    summary = contract.get("summary")
    if not isinstance(summary, list) or any(
        not isinstance(item, str) for item in summary
    ):
        add(
            "CONTRACT_SUMMARY_MISMATCH",
            "$.summary",
            "summary must be a list of detail root field names.",
        )
    else:
        if not summary:
            add("CONTRACT_SUMMARY_MISMATCH", "$.summary", "summary must not be empty.")
        if len(set(summary)) != len(summary):
            add(
                "CONTRACT_SUMMARY_MISMATCH",
                "$.summary",
                "summary must not contain duplicate field names.",
            )
        if not set(summary) < set(ROOT_KEYS):
            add(
                "CONTRACT_SUMMARY_MISMATCH",
                "$.summary",
                "summary must be a strict subset of the frozen root field set.",
            )
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            if not set(ROOT_KEYS) <= set(schema["properties"]):
                add(
                    "CONTRACT_SUMMARY_MISMATCH",
                    "$.summary",
                    "every static sample key must exist in the schema root properties.",
                )

    forbidden = contract.get("forbidden")
    if not isinstance(forbidden, list):
        add(
            "CONTRACT_FORBIDDEN_INVALID",
            "$.forbidden",
            "forbidden must be a list of field names.",
        )
    elif not forbidden:
        add(
            "CONTRACT_FORBIDDEN_EMPTY",
            "$.forbidden",
            "forbidden field list must not be empty.",
        )
    else:
        seen: set[str] = set()
        for index, item in enumerate(forbidden):
            if (
                not isinstance(item, str)
                or not item
                or CONTROL_RE.search(item)
                or any(ch.isspace() for ch in item)
            ):
                add(
                    "CONTRACT_FORBIDDEN_INVALID",
                    _path_index("$.forbidden", index),
                    "forbidden entries must be non-empty field-name strings.",
                )
                continue
            if item in seen:
                add(
                    "CONTRACT_FORBIDDEN_DUPLICATE",
                    _path_index("$.forbidden", index),
                    "forbidden entries must be unique.",
                )
            seen.add(item)

    if contract.get("actionsKey") != "actions":
        add(
            "CONTRACT_ACTIONS_KEY_MISMATCH",
            "$.actionsKey",
            "actionsKey must be the frozen string actions.",
        )

    if isinstance(schema, dict):
        root_properties = schema.get("properties")
        actions_node = (
            root_properties.get("actions")
            if isinstance(root_properties, dict)
            else None
        )
        if not isinstance(actions_node, dict):
            add(
                "SCHEMA_ACTIONS_NOT_EMPTY_OBJECT",
                "$.properties.actions",
                "Schema must declare the actions extension slot as a closed object.",
            )
        else:
            empty_failures = _validate_document(schema, actions_node, {})
            nonempty_failures = _validate_document(
                schema, actions_node, {"unexpected": True}
            )
            if empty_failures or not nonempty_failures:
                add(
                    "SCHEMA_ACTIONS_NOT_EMPTY_OBJECT",
                    "$.properties.actions",
                    "actions schema must accept only an empty object.",
                )
    failures.extend(_check_pagination_boundary(contract))
    return failures


def check_example_document(
    schema: Any, example: Any, contract: Any
) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    if isinstance(schema, dict):
        failures.extend(_validate_document(schema, schema, example))
    failures.extend(_check_example_semantics(example, contract))
    failures.extend(_check_forbidden_fields(example, contract, schema))
    return failures


def check_contract_contents(
    schema: Any,
    example: Any,
    error_doc: Any,
    contract: Any,
) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    failures.extend(check_schema_structure(schema))
    failures.extend(check_example_document(schema, example, contract))
    failures.extend(_check_contract_metadata(contract, schema))
    failures.extend(_check_error_schema_constraints(schema))
    failures.extend(_check_error_document(schema, error_doc))
    failures.extend(_check_error_schema_obligations(schema, error_doc))
    failures.extend(check_public_security(example, "example.json"))
    failures.extend(check_public_security(error_doc, "error.json"))
    failures.extend(
        check_public_security(schema, "detail.schema.json", canary_words=False)
    )
    return failures


def check_contract_assets(
    base_dir: str | Path | None = None,
    *,
    verify_pins: bool = True,
) -> list[dict[str, str]]:
    docs, failures = load_asset_documents(base_dir)
    if verify_pins:
        failures.extend(check_asset_pins(docs))
    if all(docs.get(key) is not None for key, _name in ASSET_FILES):
        failures.extend(
            check_contract_contents(
                docs["schema"],
                docs["example"],
                docs["error"],
                docs["contract"],
            )
        )
    return failures


def main() -> int:
    failures = check_contract_assets()
    for item in failures:
        print(
            json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
