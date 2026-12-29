"""Trusted vendor public key validation and configuration digest."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import ConfigError
from .spki import (
    DEFAULT_ALGORITHM_OIDS,
    OID_ED25519,
    SpkiBoundaryError,
    extract_public_key_der,
    public_key_sha256,
    spki_algorithm_oid,
)

_ALLOWED_VENDOR_ALGORITHM_OIDS = set(DEFAULT_ALGORITHM_OIDS) | {OID_ED25519}

_TRUSTED_VENDOR_KNOWN_KEYS = frozenset({
    "id",
    "display_name",
    "keys",
    "public_key",
    "public_key_sha256",
    "not_before",
    "not_after",
})

_TRUSTED_VENDOR_KEY_KNOWN_KEYS = frozenset({
    "key_id",
    "public_key",
    "public_key_sha256",
    "not_before",
    "not_after",
})

_MAX_VENDORS = 32
_MAX_KEYS_PER_VENDOR = 8
_MAX_TOTAL_VENDOR_KEYS = 128
_MAX_VENDOR_DISPLAY_NAME = 80

_SHA256_FULL_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SIGNER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _require_str(obj: dict[str, Any], key: str) -> str:
    val = obj.get(key)
    if val is None:
        raise ConfigError(f"missing required key '{key}'")
    if not isinstance(val, str):
        raise ConfigError(f"'{key}' must be a string, got {type(val).__name__}")
    stripped = val.strip()
    if not stripped:
        raise ConfigError(f"'{key}' must not be empty")
    return stripped


def _validate_vendor_display_name(value: Any, field_path: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{field_path} must be a string")
    stripped = value.strip()
    if not stripped:
        raise ConfigError(f"{field_path} must not be empty")
    if len(stripped) > _MAX_VENDOR_DISPLAY_NAME:
        raise ConfigError(
            f"{field_path} must not exceed {_MAX_VENDOR_DISPLAY_NAME} "
            "characters"
        )
    if any(ord(ch) < 0x20 for ch in stripped):
        raise ConfigError(f"{field_path} must not contain control characters")
    return stripped


def _validate_vendor_key_date(value: Any, field_path: str) -> str | None:
    """Validate a UTC RFC3339 second-precision date or None (unbounded)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{field_path} must be a string or null")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ConfigError(f"{field_path} must be a UTC RFC3339 timestamp")
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) != timedelta(0):
        raise ConfigError(f"{field_path} must be a UTC RFC3339 timestamp")
    if parsed.microsecond != 0:
        raise ConfigError(
            f"{field_path} must have second precision (no fractional seconds)"
        )
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_public_key_digest(value: Any, field_path: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{field_path} must be a string")
    if not _SHA256_FULL_RE.fullmatch(value):
        raise ConfigError(
            f"{field_path} must be a lowercase 'sha256:<64hex>'"
        )
    return value


def _normalize_vendor_key(
    raw_key: dict[str, Any],
    *,
    field_path: str,
    seen_key_ids: set[str],
) -> dict[str, Any]:
    """Validate and normalise one trusted-vendor public key."""
    key_id = raw_key.get("key_id", "default")
    if not isinstance(key_id, str) or not _SIGNER_ID_RE.match(key_id):
        raise ConfigError(
            f"{field_path}.key_id must be 1-64 characters matching "
            f"[A-Za-z0-9._-]"
        )
    if key_id in seen_key_ids:
        raise ConfigError(f"{field_path}.key_id '{key_id}' is duplicated")
    seen_key_ids.add(key_id)

    pem = _require_str(raw_key, "public_key")
    if len(pem.encode("utf-8")) > 16 * 1024:
        raise ConfigError(f"{field_path}.public_key exceeds 16 KiB")
    try:
        der = extract_public_key_der(pem)
        oid = spki_algorithm_oid(
            der, allowed_oids=set(_ALLOWED_VENDOR_ALGORITHM_OIDS))
        digest = public_key_sha256(der)
    except SpkiBoundaryError as exc:
        raise ConfigError(f"{field_path}.public_key: {exc}") from None

    declared = _validate_public_key_digest(
        raw_key.get("public_key_sha256"),
        f"{field_path}.public_key_sha256",
    )
    if declared != digest:
        raise ConfigError(
            f"{field_path}.public_key_sha256 does not match the DER digest "
            f"of the public key"
        )

    not_before = _validate_vendor_key_date(
        raw_key.get("not_before"), f"{field_path}.not_before")
    not_after = _validate_vendor_key_date(
        raw_key.get("not_after"), f"{field_path}.not_after")
    if (not_before is not None and not_after is not None
            and not_before >= not_after):
        raise ConfigError(
            f"{field_path}: not_before must be earlier than not_after"
        )

    return {
        "key_id": key_id,
        "public_key": pem,
        "public_key_sha256": digest,
        "not_before": not_before,
        "not_after": not_after,
        "algorithm": oid,
    }


def validate_trusted_vendors(raw: Any) -> list[dict[str, Any]]:
    """Validate and normalise a trusted_vendors list.

    ``None``/absent means an empty list (feature disabled).  Accepts either
    the recommended ``keys[]`` shape or the single-key compatibility shape;
    both never together.  Enforces vendor/key ID grammar, display name,
    1-8 keys per vendor and <=128 total, single ``BEGIN PUBLIC KEY`` PEM,
    DER boundary + algorithm allowlist, exact declared digest, globally
    unique digest and UTC validity windows.
    """
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ConfigError("'trusted_vendors' must be a list")
    if len(raw) > _MAX_VENDORS:
        raise ConfigError(
            f"'trusted_vendors' must not exceed {_MAX_VENDORS} entries")

    parsed_vendors: list[dict[str, Any]] = []
    seen_vendor_ids: set[str] = set()
    seen_digests: set[str] = set()
    total_keys = 0

    for i, vendor in enumerate(raw):
        if not isinstance(vendor, dict):
            raise ConfigError(f"trusted_vendors[{i}] must be an object")
        for key in vendor:
            if key not in _TRUSTED_VENDOR_KNOWN_KEYS:
                raise ConfigError(
                    f"unknown field 'trusted_vendors[{i}].{key}'"
                )

        vid = _require_str(vendor, "id")
        if not _SIGNER_ID_RE.match(vid):
            raise ConfigError(
                "trusted_vendors.id must be 1-64 characters "
                "matching [A-Za-z0-9._-]"
            )
        if vid in seen_vendor_ids:
            raise ConfigError(f"trusted_vendors[{i}].id '{vid}' is duplicated")
        seen_vendor_ids.add(vid)

        display_name = _validate_vendor_display_name(
            vendor.get("display_name", ""),
            f"trusted_vendors[{i}].display_name",
        )

        has_single = ("public_key" in vendor or "public_key_sha256" in vendor
                      or "not_before" in vendor or "not_after" in vendor)
        has_keys = "keys" in vendor
        if has_single and has_keys:
            raise ConfigError(
                f"trusted_vendors[{i}]: single-key fields and keys[] must "
                f"not be mixed"
            )
        if not has_single and not has_keys:
            raise ConfigError(
                f"trusted_vendors[{i}] requires 'keys' or the single-key "
                f"'public_key' fields"
            )

        if has_single:
            raw_keys: list[dict[str, Any]] = [{
                "key_id": "default",
                "public_key": vendor.get("public_key", ""),
                "public_key_sha256": vendor.get("public_key_sha256", ""),
                "not_before": vendor.get("not_before"),
                "not_after": vendor.get("not_after"),
            }]
        else:
            keys_raw = vendor.get("keys")
            if not isinstance(keys_raw, list):
                raise ConfigError(f"trusted_vendors[{i}].keys must be a list")
            if not keys_raw or len(keys_raw) > _MAX_KEYS_PER_VENDOR:
                raise ConfigError(
                    f"trusted_vendors[{i}].keys must contain 1-"
                    f"{_MAX_KEYS_PER_VENDOR} entries"
                )
            raw_keys = []
            for j, key_obj in enumerate(keys_raw):
                if not isinstance(key_obj, dict):
                    raise ConfigError(
                        f"trusted_vendors[{i}].keys[{j}] must be an object")
                for key in key_obj:
                    if key not in _TRUSTED_VENDOR_KEY_KNOWN_KEYS:
                        raise ConfigError(
                            f"unknown field "
                            f"'trusted_vendors[{i}].keys[{j}].{key}'"
                        )
                raw_keys.append(key_obj)

        seen_key_ids: set[str] = set()
        keys: list[dict[str, Any]] = []
        for j, raw_key in enumerate(raw_keys):
            key = _normalize_vendor_key(
                raw_key,
                field_path=f"trusted_vendors[{i}].keys[{j}]"
                if has_keys else f"trusted_vendors[{i}]",
                seen_key_ids=seen_key_ids,
            )
            if key["public_key_sha256"] in seen_digests:
                raise ConfigError(
                    f"trusted_vendors[{i}]: public key digest "
                    f"'{key['public_key_sha256']}' is already used by another "
                    f"vendor/key"
                )
            seen_digests.add(key["public_key_sha256"])
            keys.append(key)

        total_keys += len(keys)
        if total_keys > _MAX_TOTAL_VENDOR_KEYS:
            raise ConfigError(
                f"'trusted_vendors' must not exceed {_MAX_TOTAL_VENDOR_KEYS} "
                f"total keys"
            )

        parsed_vendors.append({
            "id": vid,
            "display_name": display_name,
            "keys": keys,
        })

    return parsed_vendors


def trusted_vendors_config_sha256(vendors: list[dict[str, Any]]) -> str:
    """Canonical fingerprint of the validated trusted_vendors list.

    Deliberately excludes ``display_name`` and PEM text: only vendor/key IDs,
    the DER digest, validity windows and algorithm OID participate.
    """
    payload = {
        "vendors": [
            {
                "id": vendor["id"],
                "keys": [
                    {
                        "key_id": key["key_id"],
                        "public_key_sha256": key["public_key_sha256"],
                        "not_before": key["not_before"],
                        "not_after": key["not_after"],
                        "algorithm": key["algorithm"],
                    }
                    for key in vendor["keys"]
                ],
            }
            for vendor in vendors
        ]
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
