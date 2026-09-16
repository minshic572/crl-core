"""
Shared, pure policy validation (Phase G3 extraction from ``crl.config``).

This module is the SINGLE production implementation of Policy Bundle / Rule
validation.  It is used by:

- ``crl.config`` — the legacy top-level ``policy`` section (adapted to
  ``ConfigError``);
- Phase G3 Project Profile / Repository Override Operation payloads;
- the Phase G3 read-back re-validation of stored ``rules_json`` /
  ``rule_overrides_json`` / ``additional_rules_json``.

The validator is pure: no network, no database, no environment reads and no
time dependence.  It supports exactly the Phase F rule kinds
(``predicate``, ``origin``, ``crl_observation_attestation``, ``verification``)
and preserves every Phase F semantic (unknown fields, types, bool-as-int,
lengths, enums, full ``https://`` predicate URIs, control characters,
secret-like values, duplicate rule IDs, a maximum of 100 rules).

Returned structures are always freshly built dicts/lists — no mutable caller
references are retained.  Rules are returned in stable rule-ID order so the
DB persistence and the digest computation never depend on input order.

Input problems raise :class:`PolicyValidationError` with stable, bounded
messages; secret-like values are never echoed into the exception text.
"""

from __future__ import annotations

import json
from typing import Any

# ---------------------------------------------------------------------------
# Public error type
# ---------------------------------------------------------------------------


class PolicyValidationError(ValueError):
    """A malformed policy bundle / rule / override payload."""


# ---------------------------------------------------------------------------
# Allowed values (identical semantics to Phase F)
# ---------------------------------------------------------------------------

POLICY_MODES = frozenset({"observe", "enforce"})
POLICY_RULE_KINDS = frozenset({
    "predicate",
    "origin",
    "crl_observation_attestation",
    "verification",
})
POLICY_RULE_OUTCOMES = frozenset({"deny", "needs_approval", "unknown"})
POLICY_VALID_STATUSES = frozenset({
    "verified",
    "rejected",
    "execution_error",
    "discovered_unverified",
})
POLICY_VALID_SIGNATURE_PROFILES = frozenset({
    "crl-signed",
    "upstream-signed",
    "unsigned",
    "not-applicable",
})
POLICY_VALID_ORIGIN_CLASSES = frozenset({
    "platform-built",
    "upstream-mirrored",
    "external-imported",
    "manual-imported",
    "unknown-local",
})
POLICY_VALID_ORIGIN_STATUSES = frozenset({
    "verified",
    "rejected",
    "execution_error",
    "not_verified",
    "not_applicable",
})
POLICY_VALID_DISCOVERY_METHODS = frozenset({
    "oci_referrers",
    "cosign_legacy",
    "crl_observation",
})
CRL_ATTESTATION_VALID_STATUSES = frozenset({
    "verified_after_sign",
    "already_signed",
    "rejected",
    "execution_error",
    "verification_failed_after_sign",
})

# Known rule keys — everything else is rejected as a typo or misplaced secret.
POLICY_RULE_KNOWN_KEYS = frozenset({
    "id",
    "description",
    "kind",
    "predicate_type",
    "status",
    "producer_id",
    "signature_profile",
    "discovery_method",
    "origin_class",
    "origin_verification_status",
    "on_missing",
})

# Secret-like key/value patterns that must never appear in a rule or reason.
_SECRET_KEY_PATTERNS = frozenset({
    "token",
    "password",
    "secret",
    "authorization",
    "cookie",
    "bearer_token",
    "access_token",
})

# Bounds.
MAX_BUNDLE_ID_LEN = 128
MAX_RULE_ID_LEN = 64
MAX_DESCRIPTION_LEN = 512
MAX_PREDICATE_TYPE_LEN = 512
MAX_RULE_STRING_FIELD_LEN = 128
MAX_RULES = 100
MAX_REASON_LEN = 512

DEFAULT_BUNDLE_ID = "crl-policy-observability-v1"
DEFAULT_MODE = "observe"
DEFAULT_ON_MISSING = "deny"
DEFAULT_STATUS = "verified"


# ---------------------------------------------------------------------------
# Canonical JSON (ensure_ascii=False, sort_keys=True, compact separators)
# ---------------------------------------------------------------------------


def canonical_json(obj: Any) -> str:
    """Compact, stable, ASCII-safe JSON used for DB persistence and digests."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _raise(path: str, message: str) -> None:
    raise PolicyValidationError(f"{path}: {message}")


def _reject_secret_like(path: str, key: str, value: str) -> None:
    """Reject a value that looks like an inline secret.

    Phase F compatibility: the secret-like scan only applies to ACCEPTED rule
    string values longer than 20 characters (exactly the pre-G3
    ``config.py`` behaviour).  Short identifiers such as a rule ID
    ``token-check`` must not be rejected.
    """
    if len(value) <= 20:
        return
    lowered = value.lower()
    for pattern in _SECRET_KEY_PATTERNS:
        if pattern in lowered:
            _raise(
                path,
                f"{key} appears to contain a secret value — use env vars, "
                f"not inline values",
            )


def _reject_secret_like_any_length(path: str, key: str, value: str) -> None:
    """Reject a secret-like value at ANY length (used for G3 fields such as
    the Override ``reason``, which are new in G3 and not bound by the legacy
    Phase F len>20 threshold)."""
    lowered = value.lower()
    for pattern in _SECRET_KEY_PATTERNS:
        if pattern in lowered:
            _raise(
                path,
                f"{key} appears to contain a secret value — use env vars, "
                f"not inline values",
            )


def _legacy_require_str(
    rule: dict[str, Any], key: str, *, path: str,
) -> str:
    """Legacy Phase F required-string semantics (pre-G3 ``config._require_str``).

    Returns the value stripped of leading/trailing whitespace.  Pre-G3
    accepted and normalised whitespace-padded required strings (rule ID,
    kind, predicate_type, origin_class); leading/trailing whitespace is NOT a
    rejection here.  Length/control/secret checks are applied per-field by
    the caller, exactly as the pre-G3 code did.
    """
    val = rule.get(key)
    if val is None:
        _raise(path, f"{key} is required")
    if not isinstance(val, str):
        _raise(path, f"{key} must be a string, got {type(val).__name__}")
    stripped = val.strip()
    if not stripped:
        _raise(path, f"{key} must not be empty")
    return stripped


def _legacy_optional_string(
    rule: dict[str, Any], key: str, *, max_len: int, path: str,
) -> str:
    """Legacy Phase F optional-string semantics (pre-G3 ``config.py``).

    The value is used RAW (not stripped) exactly as pre-G3 stored it: only
    ``not isinstance(str) or not value`` (so whitespace-only is accepted) and
    ``len(value) > max_len`` are enforced here; enum membership and the
    secret-like scan are applied by the caller/loop.
    """
    value = rule[key]
    if not isinstance(value, str) or not value:
        _raise(path, f"{key} must be a non-empty string")
    if len(value) > max_len:
        _raise(path, f"{key} exceeds maximum length of {max_len}")
    return value


def _strict_override_rule_id(
    rule: dict[str, Any], key: str, *, path: str,
) -> str:
    """Strict rule-ID validation for the G3 Repository Override wrapper.

    Unlike the legacy Phase F rule path, the raw ``ruleOverrides[].ruleId`` is
    a G3-only field: it must be the single canonical spelling — type str,
    1-64 chars, no control characters, no leading/trailing whitespace and no
    secret-like value (len > 20).  Errors are bounded and never echo the raw
    value.
    """
    value = rule.get(key)
    if value is None:
        _raise(path, f"{key} is required")
    if not isinstance(value, str):
        _raise(path, f"{key} must be a string, got {type(value).__name__}")
    stripped = value.strip()
    if not stripped:
        _raise(path, f"{key} must not be empty")
    if len(stripped) > MAX_RULE_ID_LEN:
        _raise(path, f"{key} exceeds maximum length of {MAX_RULE_ID_LEN}")
    if any(ord(ch) < 0x20 for ch in stripped):
        _raise(path, f"{key} contains control characters")
    if stripped != value:
        _raise(path, f"{key} must not have leading or trailing whitespace")
    _reject_secret_like(path, key, stripped)
    return stripped


# ---------------------------------------------------------------------------
# Rule validation
# ---------------------------------------------------------------------------


def validate_rule(rule_raw: Any, *, path_prefix: str = "policy") -> dict[str, Any]:
    """Validate and normalise one full Phase F rule.

    This is a faithful port of the pre-G3 ``config._validate_policy_config``
    per-rule logic so the legacy config path keeps its exact accept/reject and
    normalisation semantics:

    - required strings (``id``, ``kind``, ``predicate_type``,
      ``origin_class``) are stripped and returned (pre-G3 ``_require_str``);
    - optional strings (``producer_id``, ``signature_profile``,
      ``discovery_method``, ``status``, ``origin_verification_status``,
      ``on_missing``, ``description``) keep their pre-G3 raw behaviour;
    - the secret-like scan only applies to accepted rule string values longer
      than 20 characters.

    Returns a fresh canonical rule dict (sorted later by rule ID).  Raises
    :class:`PolicyValidationError` for any non-conforming input.  Secret-like
    values are rejected and never echoed in the exception.
    """
    if not isinstance(rule_raw, dict):
        _raise(path_prefix, "each rule must be an object")
    for key in rule_raw:
        if key not in POLICY_RULE_KNOWN_KEYS:
            _raise(path_prefix, f"unknown rule field '{key}' — typo or secret")

    rule_id = _legacy_require_str(rule_raw, "id", path=path_prefix)
    if not 1 <= len(rule_id) <= MAX_RULE_ID_LEN:
        _raise(path_prefix, f"id must be 1-{MAX_RULE_ID_LEN} characters")

    kind = _legacy_require_str(rule_raw, "kind", path=path_prefix)
    if kind not in POLICY_RULE_KINDS:
        _raise(path_prefix, f"kind must be one of {sorted(POLICY_RULE_KINDS)}")

    description = rule_raw.get("description", "")
    if not isinstance(description, str):
        _raise(path_prefix, "description must be a string")
    if len(description) > MAX_DESCRIPTION_LEN:
        _raise(path_prefix, f"description must not exceed {MAX_DESCRIPTION_LEN} characters")
    if any(ord(ch) < 32 and ch not in " \t" for ch in description):
        _raise(path_prefix, "description contains control characters")

    on_missing = rule_raw.get("on_missing", DEFAULT_ON_MISSING)
    if not isinstance(on_missing, str):
        _raise(path_prefix, "on_missing must be a string")
    if on_missing not in POLICY_RULE_OUTCOMES:
        _raise(path_prefix, f"on_missing must be one of {sorted(POLICY_RULE_OUTCOMES)}")

    parsed: dict[str, Any] = {
        "id": rule_id,
        "description": description,
        "kind": kind,
        "on_missing": on_missing,
    }

    if kind == "predicate":
        predicate_type = _legacy_require_str(
            rule_raw, "predicate_type", path=path_prefix,
        )
        if not predicate_type.startswith("https://"):
            _raise(path_prefix, "predicate_type must be a full https:// URI")
        if len(predicate_type) > MAX_PREDICATE_TYPE_LEN:
            _raise(path_prefix, f"predicate_type exceeds maximum length of {MAX_PREDICATE_TYPE_LEN}")
        parsed["predicate_type"] = predicate_type
        status = rule_raw.get("status", DEFAULT_STATUS)
        if not isinstance(status, str) or status not in POLICY_VALID_STATUSES:
            _raise(path_prefix, f"status must be one of {sorted(POLICY_VALID_STATUSES)}")
        parsed["status"] = status
        for fname in ("producer_id", "signature_profile", "discovery_method"):
            if fname in rule_raw and rule_raw[fname] is not None:
                value = _legacy_optional_string(
                    rule_raw, fname, max_len=MAX_RULE_STRING_FIELD_LEN,
                    path=path_prefix,
                )
                if fname == "signature_profile" and value not in POLICY_VALID_SIGNATURE_PROFILES:
                    _raise(
                        path_prefix,
                        f"signature_profile must be one of "
                        f"{sorted(POLICY_VALID_SIGNATURE_PROFILES)}",
                    )
                if fname == "discovery_method" and value not in POLICY_VALID_DISCOVERY_METHODS:
                    _raise(
                        path_prefix,
                        f"discovery_method must be one of "
                        f"{sorted(POLICY_VALID_DISCOVERY_METHODS)}",
                    )
                parsed[fname] = value
    elif kind == "origin":
        origin_class = _legacy_require_str(
            rule_raw, "origin_class", path=path_prefix,
        )
        if origin_class not in POLICY_VALID_ORIGIN_CLASSES:
            _raise(
                path_prefix,
                f"origin_class must be one of {sorted(POLICY_VALID_ORIGIN_CLASSES)}",
            )
        parsed["origin_class"] = origin_class
        if "origin_verification_status" in rule_raw and rule_raw["origin_verification_status"] is not None:
            status = rule_raw["origin_verification_status"]
            if status not in POLICY_VALID_ORIGIN_STATUSES:
                _raise(
                    path_prefix,
                    f"origin_verification_status must be one of "
                    f"{sorted(POLICY_VALID_ORIGIN_STATUSES)}",
                )
            parsed["origin_verification_status"] = status
    elif kind == "crl_observation_attestation":
        if "status" in rule_raw and rule_raw["status"] is not None:
            status = rule_raw["status"]
            if status not in CRL_ATTESTATION_VALID_STATUSES:
                _raise(
                    path_prefix,
                    "status must be a CRL observation attestation status",
                )
            parsed["status"] = status
    elif kind == "verification":
        status = rule_raw.get("status", DEFAULT_STATUS)
        if not isinstance(status, str) or status not in POLICY_VALID_STATUSES:
            _raise(path_prefix, f"status must be one of {sorted(POLICY_VALID_STATUSES)}")
        parsed["status"] = status
    else:
        _raise(path_prefix, f"unsupported rule kind '{kind}'")

    # Secret scan on every accepted string value (Phase F behaviour): only
    # lengths > 20 are scanned, exactly like pre-G3.
    for key, value in parsed.items():
        if isinstance(value, str) and len(value) > 20:
            _reject_secret_like(path_prefix, key, value)

    return parsed


def validate_and_normalize_rules(
    rules_raw: Any, *, path_prefix: str = "policy",
) -> list[dict[str, Any]]:
    """Validate a full Phase F rule array; return canonical rules sorted by ID."""
    if not isinstance(rules_raw, list):
        _raise(path_prefix, "rules must be a list")
    if len(rules_raw) > MAX_RULES:
        _raise(path_prefix, f"rules must not exceed {MAX_RULES} entries")

    parsed: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for i, rule_raw in enumerate(rules_raw):
        rule = validate_rule(rule_raw, path_prefix=f"{path_prefix}.rules[{i}]")
        if rule["id"] in seen_ids:
            _raise(path_prefix, "duplicate rule id")
        seen_ids.add(rule["id"])
        parsed.append(rule)

    parsed.sort(key=lambda r: r["id"])
    return parsed


def validate_and_normalize_bundle(
    bundle_id: Any,
    mode: Any,
    rules_raw: Any,
    *,
    path_prefix: str = "policy",
) -> dict[str, Any]:
    """Validate ``bundle_id + mode + rules``; return a normalised bundle dict.

    The returned dict is ``{"bundle_id": ..., "mode": ..., "rules": [...]}``
    with rules in stable rule-ID order.  An empty ``rules`` array is legal;
    the Policy Engine still returns ``unknown`` (never allow) for it.
    """
    if bundle_id is None:
        bundle_id = DEFAULT_BUNDLE_ID
    if not isinstance(bundle_id, str):
        _raise(path_prefix, "bundle_id must be a string")
    if not 1 <= len(bundle_id) <= MAX_BUNDLE_ID_LEN:
        _raise(path_prefix, f"bundle_id must be 1-{MAX_BUNDLE_ID_LEN} characters")
    if any(ord(ch) < 32 for ch in bundle_id):
        _raise(path_prefix, "bundle_id contains control characters")
    # Phase F compatibility: the pre-G3 config validator did NOT apply the
    # secret-like scan to bundle_id — keep that accept/reject set unchanged.

    if mode is None:
        mode = DEFAULT_MODE
    if not isinstance(mode, str):
        _raise(path_prefix, "mode must be a string")
    if mode not in POLICY_MODES:
        _raise(path_prefix, f"mode must be one of {sorted(POLICY_MODES)}")

    rules = validate_and_normalize_rules(rules_raw, path_prefix=path_prefix)
    return {"bundle_id": bundle_id, "mode": mode, "rules": rules}


# ---------------------------------------------------------------------------
# Repository Override validation
# ---------------------------------------------------------------------------


def validate_reason(reason: Any, *, path_prefix: str = "request") -> str:
    """Validate the required override ``reason`` (1-512, no control chars,
    no secret-like value).

    ``reason`` is a G3-only field: it is NOT bound by the legacy Phase F
    len>20 secret-scan threshold.  The strict any-length secret scan applies
    so a short value such as ``token=abc123`` is rejected.  The value is
    never echoed in an error message.
    """
    if not isinstance(reason, str):
        _raise(path_prefix, "reason must be a string")
    stripped = reason.strip()
    if not stripped:
        _raise(path_prefix, "reason must not be empty")
    if stripped != reason:
        _raise(path_prefix, "reason must not have leading or trailing whitespace")
    if len(stripped) > MAX_REASON_LEN:
        _raise(path_prefix, f"reason must not exceed {MAX_REASON_LEN} characters")
    if any(ord(ch) < 0x20 for ch in stripped):
        _raise(path_prefix, "reason contains control characters")
    _reject_secret_like_any_length(path_prefix, "reason", stripped)
    return stripped


def validate_and_normalize_override(
    *,
    inherit: Any,
    rule_overrides_raw: Any,
    additional_rules_raw: Any,
    base_rules: list[dict[str, Any]] | None = None,
    path_prefix: str = "request",
) -> dict[str, Any]:
    """Validate and normalise a Repository Override payload.

    ``base_rules`` is the validated, normalized rule list of the Project
    Profile that the override inherits from.  When ``base_rules`` is ``None``
    the pure structural checks run (used for the idempotency comparison,
    which must not depend on mutable database state); the Project-Profile
    reference/uniqueness/limit checks are skipped.  The DB-backed callers
    always supply the re-loaded base rules so the reference checks are
    enforced before anything is stored.

    Rules enforced:
    - ``inherit`` must be the JSON boolean ``true`` (``false``/``0``/``1``
      rejected);
    - ``ruleOverrides`` items are exactly ``{"ruleId": ..., "rule": {...}}``;
    - ``ruleId`` must equal the inner rule's id;
    - rule IDs in ``ruleOverrides`` must be unique;
    - ``additionalRules`` are full Phase F rules whose IDs are unique and do
      not collide with ruleOverride IDs;
    - with ``base_rules``: every ``ruleId`` must exist in the base rules, the
      additional IDs must not collide with base IDs, and the effective merged
      rule count must not exceed 100;
    - ``ruleOverrides`` and ``additionalRules`` must not both be empty.

    Returns a fresh dict ``{"inherit": True, "rule_overrides": [...],
    "additional_rules": [...]}`` with arrays in stable rule-ID order.
    """
    if type(inherit) is not bool:
        _raise(path_prefix, "inherit must be a boolean")
    if inherit is not True:
        _raise(path_prefix, "inherit must be exactly true in this phase")

    base_ids: set[str] = (
        {r["id"] for r in base_rules} if base_rules is not None else set()
    )

    if not isinstance(rule_overrides_raw, list):
        _raise(path_prefix, "ruleOverrides must be a list")
    if not isinstance(additional_rules_raw, list):
        _raise(path_prefix, "additionalRules must be a list")

    if not rule_overrides_raw and not additional_rules_raw:
        _raise(
            path_prefix,
            "an override must provide ruleOverrides and/or additionalRules",
        )

    parsed_overrides: list[dict[str, Any]] = []
    seen_override_ids: set[str] = set()
    for i, item in enumerate(rule_overrides_raw):
        if not isinstance(item, dict):
            _raise(path_prefix, f"ruleOverrides[{i}] must be an object")
        for key in item:
            if key not in ("ruleId", "rule"):
                _raise(path_prefix, f"unknown ruleOverrides[{i}].{key}")
        # Validate the RAW ruleId strictly (type, 1-64, control characters,
        # leading/trailing whitespace, established secret rules) BEFORE any
        # base lookup or mismatch comparison.  The raw value is never echoed
        # in an error message.  This is the G3-only strict path — the core
        # rule validator keeps its legacy Phase F strip semantics.
        rule_id = _strict_override_rule_id(
            {"ruleId": item.get("ruleId")}, "ruleId",
            path=f"{path_prefix}.ruleOverrides[{i}].ruleId",
        )
        if base_rules is not None and rule_id not in base_ids:
            _raise(
                path_prefix,
                f"ruleOverrides[{i}].ruleId does not exist in the project profile",
            )
        if rule_id in seen_override_ids:
            _raise(path_prefix, f"ruleOverrides[{i}].ruleId is duplicated")
        rule = validate_rule(
            item.get("rule"), path_prefix=f"{path_prefix}.ruleOverrides[{i}].rule",
        )
        if rule["id"] != rule_id:
            _raise(
                path_prefix,
                f"ruleOverrides[{i}].rule.id must equal ruleId",
            )
        seen_override_ids.add(rule_id)
        parsed_overrides.append({"ruleId": rule_id, "rule": rule})

    parsed_overrides.sort(key=lambda item: item["ruleId"])

    additional = validate_and_normalize_rules(
        additional_rules_raw, path_prefix=path_prefix,
    )
    seen_additional_ids: set[str] = set()
    for rule in additional:
        rule_id = rule["id"]
        if base_rules is not None and rule_id in base_ids:
            _raise(path_prefix, "additional rule id collides with the project profile")
        if rule_id in seen_override_ids:
            _raise(path_prefix, "additional rule id collides with a rule override")
        if rule_id in seen_additional_ids:
            _raise(path_prefix, "additional rule id is duplicated")
        seen_additional_ids.add(rule_id)

    if base_rules is not None:
        effective_count = len(base_ids | seen_override_ids | seen_additional_ids)
        if effective_count > MAX_RULES:
            _raise(
                path_prefix,
                f"effective merged rules must not exceed {MAX_RULES}",
            )

    return {
        "inherit": True,
        "rule_overrides": parsed_overrides,
        "additional_rules": additional,
    }
