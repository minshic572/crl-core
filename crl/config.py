"""
Configuration loading and strict validation.

Legacy v1 compatibility path: retained with its existing semantics; v2
configuration (``config_version: 2``) is the primary path.

Loads non-sensitive settings from a JSON config file and merges
sensitive settings from environment variables.  Every field is
validated — the library raises ``ConfigError``; only ``main()``
decides to exit.

Slice 3: adds ``sync`` section with application allowlists and
bounded pagination/retry settings.

Slice 4: adds ``evidence`` section with OCI repository allowlists,
Verifier configuration, and size/timeout limits.

Slice 6: adds ``operations.signing`` section for sign-evidence, expands
allowed_operation_types max from 5 to 6, and adds signing configuration
validation with cross-checks against allowlist and env vars.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .spki import (
    DEFAULT_ALGORITHM_OIDS,
    OID_ED25519,
    SpkiBoundaryError,
    extract_public_key_der,
    public_key_sha256,
    spki_algorithm_oid,
)
from .shared import (
    validate_external_link_href,
)
from .validation import (
    ERR_OPERATION_TYPE_RETIRED as _ERR_OPERATION_TYPE_RETIRED,
    RETIRED_OPERATION_TYPES as _RETIRED_OPERATION_TYPES,
)
from .upstream_config import (
    _SECRET_KEY_PATTERNS,
    resolve_fixed_harbor_origin,
    validate_trusted_upstreams,
)

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ConfigError(ValueError):
    """Configuration validation failure."""


# ---------------------------------------------------------------------------
# Known JSON keys — everything else is rejected as a typo or misplaced secret.
# ---------------------------------------------------------------------------

_KNOWN_KEYS = frozenset({
    "data_dir",
    "listen_host",
    "listen_port",
    "gitea_base_url",
    "harbor_base_url",
    "signer_url",
    "verifier_url",
    "trivy_server_url",
    "sync_interval_seconds",
    "request_timeout_seconds",
    "max_body_bytes",
    "max_object_bytes",
    "operation_timeout_seconds",
    "sync",
    "evidence",
    "operations",
    "trusted_upstreams",
    "trusted_vendors",
    "policy",
    # Phase 2: registry-level (user-declared) upstream feature gate.  Defaults
    # to off; production configs MUST NOT enable it until the Phase 3 Worker
    # digest-verification contract is closed.
    "user_declared_upstreams_enabled",
})

# Known keys inside the "sync" object.
_SYNC_KNOWN_KEYS = frozenset({
    "page_size",
    "max_pages",
    "max_response_bytes",
    "max_attempts",
    "retry_base_seconds",
    "retry_max_seconds",
    "applications",
    "harbor_inventory",
})

# Known keys inside sync.harbor_inventory (Phase G1 — read-only inventory).
_HARBOR_INVENTORY_KNOWN_KEYS = frozenset({
    "enabled",
    "max_projects",
    "max_repositories_per_project",
})

# Known keys inside the "evidence" object.
_EVIDENCE_KNOWN_KEYS = frozenset({
    "enabled",
    "max_referrers_pages",
    "max_referrers_per_page",
    "max_manifest_bytes",
    "max_blob_bytes",
    "max_total_blob_bytes_per_artifact",
    "max_evidence_per_artifact",
    "allow_cosign_legacy_fallback",
    "verifier_timeout_seconds",
    "oci_repositories",
    "harbor_registry",
    "crl_signer_identities",
    "vendor_cosign_timeout_seconds",
})

# Known keys inside each evidence.oci_repositories[] entry.
_EVIDENCE_REPO_KNOWN_KEYS = frozenset({
    "registry_base_url",
    "registry_origin",
    "repository",
    "application_slug",
    "allow_http",
    "auth",
})

# Known keys inside evidence.harbor_registry (Phase G6 — fixed internal Harbor
# registry/auth template).  Only registry/auth fields are accepted; per-repo
# entries are gone.  The repository/application are resolved dynamically from
# the managed Harbor Project scope in SQLite.
_EVIDENCE_HARBOR_REGISTRY_KNOWN_KEYS = frozenset({
    "registry_base_url",
    "registry_origin",
    "allow_http",
    "auth",
})

# Known keys inside evidence.oci_repositories[].auth.
_EVIDENCE_AUTH_KNOWN_KEYS = frozenset({
    "type",
    "username_env",
    "password_env",
    "token_env",
})

# Allowed subject_kind values for external links.
_VALID_SUBJECT_KINDS = frozenset({"repository", "revision", "buildRun", "artifact"})
# Allowed rel values.
_VALID_LINK_RELS = frozenset({"provider-ui", "repository-ui"})

# Allowed auth types for OCI registries.
_VALID_OCI_AUTH_TYPES = frozenset({"none", "basic", "bearer_static_env"})

# Valid evidence states
_VALID_EVIDENCE_STATES = frozenset({
    "unknown", "has_evidence", "no_evidence", "capability_missing",
})

# Valid referrers capability states
_VALID_REFERRERS_CAPABILITIES = frozenset({
    "unknown", "supported", "missing", "error",
})

# Valid legacy fallback states
_VALID_LEGACY_FALLBACK_STATES = frozenset({
    "not_attempted", "disabled", "succeeded", "not_found", "failed",
})

# ---- Slice 5: operations known keys ----

_OPERATIONS_KNOWN_KEYS = frozenset({
    "enabled",
    "worker_id",
    "lease_seconds",
    "heartbeat_interval_seconds",
    "stale_running_after_seconds",
    "max_attempts",
    "max_events_per_operation",
    "max_event_message_bytes",
    "max_result_json_bytes",
    "tool_timeout_seconds",
    "tool_output_max_bytes",
    "allow_tool_operations",
    "allowed_operation_types",
    "gitea_dispatch",
    "signing",
    "artifact_evidence_batches",
})

_OPERATIONS_BATCH_KNOWN_KEYS = frozenset({
    "enabled",
    "max_active_child_operations",
})

_OPERATIONS_GITEA_DISPATCH_KNOWN_KEYS = frozenset({
    "enabled",
    "timeout_seconds",
    "repositories",
})

_OPERATIONS_GITEA_DISPATCH_REPO_KNOWN_KEYS = frozenset({
    "application_slug",
    "owner",
    "repository",
    "source_security_workflow",
    "trusted_build_workflow",
    "ref",
    "use_revision_ref",
})

# ---- Slice 6: signing known keys ----

_OPERATIONS_SIGNING_KNOWN_KEYS = frozenset({
    "enabled",
    "signer_id",
    "timeout_seconds",
    "max_request_bytes",
    "max_response_bytes",
    "require_verified_before_signing",
})

# ---- Phase F: policy known keys ----

_POLICY_KNOWN_KEYS = frozenset({
    "bundle_id",
    "mode",
    "rules",
})

# The actual bundle/rule validation semantics (modes, kinds, outcomes,
# statuses, signature profiles, origin classes/statuses, discovery methods,
# rule known keys) moved to the shared pure module crl.policy_validation in
# Phase G3 so the legacy config and the database Project Profile / Repository
# Override paths use exactly the same validator.

# ---- Phase B: trusted upstream known keys ----

_TRUSTED_UPSTREAM_KNOWN_KEYS = frozenset({
    "id",
    "registry",
    "allow_http",
    "repository",
    "allowed_target_repositories",
    "require_digest_match",
    "token_realm_origin",
    "repository_inference",
})

# ---- Phase 1: trusted vendors (offline signature verification) ------------

# Effective algorithm allowlist.  ECDSA P-256 and RSA PKCS#1 are the Phase 1
# baseline.  Ed25519 is ENABLED because the fixed Cosign 3.1.2 compatibility
# probe passed: ``cosign verify-blob --key <ed25519.pub>`` returned
# "Verified OK" (see control-plane/cosign_probe/).  Caveat recorded in the
# probe report: an artifact-level Ed25519 fixture could not be generated
# because ``cosign 3.1.2 sign`` fails with an imported Ed25519 key, so Phase 4
# must re-confirm Ed25519 on a real vendor fixture before the four-format
# allowlist consumes it.  Do not widen this set without re-running the
# per-algorithm probe.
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

_VALID_OPERATION_TYPES = frozenset({
    "scan-source",
    "trusted-build",
    "scan-image",
    "generate-image-sbom",
    "verify-upstream",
    # Phase D — CRL Observation Evidence generation.
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    # Phase E — CRL Observation Attestation.
    "attest-crl-observation",
    # Artifact Evidence Batch Completion — parent batch Operation.  Only
    # enqueued by the batch API (never by a client loop of single Operations);
    # the Worker coordinator materialises the batch and windows child
    # Operations.
    # Operations (existing) plus per-evidence verification.
    "complete-artifact-evidence-batch",
    "verify-evidence",
})

_WORKER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


# ---------------------------------------------------------------------------
# Validation helpers (raise ConfigError, never call sys.exit)
# ---------------------------------------------------------------------------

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


def _require_int(obj: dict[str, Any], key: str, lo: int, hi: int) -> int:
    """Require an integer.  Rejects bool (which is a subclass of int in
    Python) and float (which would be silently truncated by int())."""
    val = obj.get(key)
    if val is None:
        raise ConfigError(f"missing required key '{key}'")
    if isinstance(val, bool):
        raise ConfigError(f"'{key}' must be an integer, got bool")
    if not isinstance(val, int):
        raise ConfigError(f"'{key}' must be an integer, got {type(val).__name__}")
    if val < lo or val > hi:
        raise ConfigError(f"'{key}' must be {lo}-{hi}, got {val}")
    return val


def _validate_url(raw: str) -> str:
    """Validate an http/https URL using urlsplit and explicit field checks.

    Allowed:
      - scheme http or https
      - non-empty hostname (IPv4, IPv6 literal, or DNS name)
      - optional explicit port
      - optional path (no restriction at this layer)

    Rejected:
      - userinfo (username:password@)
      - query string
      - fragment
      - control characters anywhere
    """
    if not isinstance(raw, str):
        raise ConfigError(f"URL must be a string, got {type(raw).__name__}")

    # Reject control characters early — urlsplit may normalise some of them.
    if any(ord(ch) < 0x20 for ch in raw):
        raise ConfigError("URL contains control characters")

    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ConfigError("URL has an invalid host or port") from exc

    if parsed.scheme not in ("http", "https"):
        raise ConfigError(
            f"URL scheme must be http or https, got '{parsed.scheme}'"
        )

    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("URL must not contain userinfo (username:password@)")

    if not parsed.hostname:
        raise ConfigError("URL must include a hostname")

    # Validate port range (already parsed above in the try/except block).
    if port is not None and (port < 1 or port > 65535):
        raise ConfigError(f"URL port out of range: {port}")

    if parsed.query:
        raise ConfigError("URL must not contain a query string")

    if parsed.fragment:
        raise ConfigError("URL must not contain a fragment")

    return raw


def _validate_path_segment(value: str, field_path: str) -> str:
    """Validate a single path segment: non-empty, no control chars, no slashes."""
    if not isinstance(value, str):
        raise ConfigError(f"{field_path} must be a string, got {type(value).__name__}")
    stripped = value.strip()
    if not stripped:
        raise ConfigError(f"{field_path} must not be empty")
    if "/" in stripped or "\\" in stripped:
        raise ConfigError(f"{field_path} must not contain path separators")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise ConfigError(f"{field_path} contains control characters")
    if len(stripped) > 128:
        raise ConfigError(f"{field_path} exceeds maximum length of 128")
    return stripped


def _validate_oci_repository_path(value: str, field_path: str) -> str:
    """Validate an OCI repository path that may contain '/'.

    Each segment must be non-empty, no control chars, no \\. No '.', '..' segments.
    """
    if not isinstance(value, str):
        raise ConfigError(f"{field_path} must be a string")
    stripped = value.strip()
    if not stripped:
        raise ConfigError(f"{field_path} must not be empty")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise ConfigError(f"{field_path} contains control characters")
    segments = stripped.split("/")
    for seg in segments:
        if not seg or len(seg) > 128:
            raise ConfigError(
                f"{field_path}: each path segment must be 1-128 characters"
            )
        if "\\" in seg:
            raise ConfigError(
                f"{field_path}: segments must not contain backslashes"
            )
        if seg in (".", ".."):
            raise ConfigError(
                f"{field_path}: path must not contain '.' or '..' segments"
            )
    if len(stripped) > 512:
        raise ConfigError(f"{field_path} exceeds maximum length of 512")
    return stripped


def _validate_gitea_repository_item(item: dict[str, Any], index: int) -> dict[str, str]:
    """Validate a single Gitea repository entry in the allowlist."""
    if not isinstance(item, dict):
        raise ConfigError(
            f"sync.applications.gitea_repositories[{index}] must be an object"
        )
    owner = _validate_path_segment(
        item.get("owner", ""),
        f"sync.applications.gitea_repositories[{index}].owner",
    )
    repo = _validate_path_segment(
        item.get("repository", ""),
        f"sync.applications.gitea_repositories[{index}].repository",
    )
    # Reject unknown fields.
    for key in item:
        if key not in ("owner", "repository"):
            raise ConfigError(
                f"unknown field 'sync.applications.gitea_repositories[{index}].{key}'"
            )
    return {"owner": owner, "repository": repo}


def _validate_harbor_repository_item(item: dict[str, Any], index: int) -> dict[str, str]:
    """Validate a single Harbor repository entry in the allowlist."""
    if not isinstance(item, dict):
        raise ConfigError(
            f"sync.applications.harbor_repositories[{index}] must be an object"
        )
    project = _validate_path_segment(
        item.get("project", ""),
        f"sync.applications.harbor_repositories[{index}].project",
    )
    repo = _validate_oci_repository_path(
        item.get("repository", ""),
        f"sync.applications.harbor_repositories[{index}].repository",
    )
    web_url = item.get("web_url", "")
    if web_url:
        _validate_url(web_url)
    # Reject unknown fields.
    for key in item:
        if key not in ("project", "repository", "web_url"):
            raise ConfigError(
                f"unknown field 'sync.applications.harbor_repositories[{index}].{key}'"
            )
    return {"project": project, "repository": repo, "web_url": web_url}


def _validate_sync_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise the 'sync' section."""
    sync_raw = raw.get("sync")
    if not isinstance(sync_raw, dict):
        raise ConfigError("'sync' must be an object")

    # Reject unknown keys.
    for key in sync_raw:
        if key not in _SYNC_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key 'sync.{key}' — typo or secret "
                f"should not be in JSON"
            )

    page_size = _require_int(sync_raw, "page_size", 1, 100)
    max_pages = _require_int(sync_raw, "max_pages", 1, 1000)
    max_response_bytes = _require_int(sync_raw, "max_response_bytes", 1024, 16 * 1024 * 1024)
    max_attempts = _require_int(sync_raw, "max_attempts", 1, 5)
    retry_base_seconds = _require_int(sync_raw, "retry_base_seconds", 0, 10)
    retry_max_seconds = _require_int(sync_raw, "retry_max_seconds", 1, 60)

    applications = sync_raw.get("applications")
    if not isinstance(applications, list):
        raise ConfigError("sync.applications must be a list")
    if not applications:
        raise ConfigError("sync.applications must not be empty")
    if len(applications) > 100:
        raise ConfigError("sync.applications must not exceed 100 entries")

    slugs: set[str] = set()
    gitea_targets: set[str] = set()
    harbor_targets: set[str] = set()
    parsed_apps: list[dict[str, Any]] = []

    for i, app in enumerate(applications):
        if not isinstance(app, dict):
            raise ConfigError(
                f"sync.applications[{i}] must be an object"
            )
        _slug = _require_str(app, "slug")
        _validate_path_segment(_slug, f"sync.applications[{i}].slug")
        if _slug in slugs:
            raise ConfigError(
                f"sync.applications[{i}].slug '{_slug}' is duplicated"
            )
        slugs.add(_slug)

        _name = _require_str(app, "display_name")

        gitea_repos = app.get("gitea_repositories", [])
        if not isinstance(gitea_repos, list):
            raise ConfigError(
                f"sync.applications[{i}].gitea_repositories must be a list"
            )
        if len(gitea_repos) > 100:
            raise ConfigError(
                f"sync.applications[{i}].gitea_repositories must not exceed 100"
            )

        harbor_repos = app.get("harbor_repositories", [])
        if not isinstance(harbor_repos, list):
            raise ConfigError(
                f"sync.applications[{i}].harbor_repositories must be a list"
            )
        if len(harbor_repos) > 100:
            raise ConfigError(
                f"sync.applications[{i}].harbor_repositories must not exceed 100"
            )

        valid_gitea = [
            _validate_gitea_repository_item(r, j)
            for j, r in enumerate(gitea_repos)
        ]
        valid_harbor = [
            _validate_harbor_repository_item(r, j)
            for j, r in enumerate(harbor_repos)
        ]

        # Cross-application uniqueness of targets.
        for gr in valid_gitea:
            key = f"gitea:{gr['owner']}/{gr['repository']}"
            if key in gitea_targets:
                raise ConfigError(
                    f"Gitea target '{key}' is mapped to multiple applications"
                )
            gitea_targets.add(key)
        for hr in valid_harbor:
            key = f"harbor:{hr['project']}/{hr['repository']}"
            if key in harbor_targets:
                raise ConfigError(
                    f"Harbor target '{key}' is mapped to multiple applications"
                )
            harbor_targets.add(key)

        # Reject unknown fields in application.
        for key in app:
            if key not in ("slug", "display_name", "gitea_repositories", "harbor_repositories"):
                raise ConfigError(
                    f"unknown field 'sync.applications[{i}].{key}'"
                )

        parsed_apps.append({
            "slug": _slug,
            "display_name": _name,
            "gitea_repositories": valid_gitea,
            "harbor_repositories": valid_harbor,
        })

    return {
        "page_size": page_size,
        "max_pages": max_pages,
        "max_response_bytes": max_response_bytes,
        "max_attempts": max_attempts,
        "retry_base_seconds": retry_base_seconds,
        "retry_max_seconds": retry_max_seconds,
        "applications": parsed_apps,
        "harbor_inventory": _validate_harbor_inventory_config(sync_raw),
    }


def _require_bool(obj: dict[str, Any], key: str, default: bool) -> bool:
    """Require a boolean, rejecting truthy ints/floats/strings.

    Existing configs predating a key use ``default``; a present value must be
    a real Python bool so ``1``/``"true"`` are rejected instead of silently
    coerced.
    """
    val = obj.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ConfigError(f"'{key}' must be a boolean, got {type(val).__name__}")
    return val


def _validate_harbor_inventory_config(sync_raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise the ``sync.harbor_inventory`` section — Phase G1.

    If the key is entirely absent, returns a disabled default so configs that
    predate Phase G1 keep working with inventory sync switched off.  When
    present it must be an object with only the known keys, and ``enabled``
    must be a real boolean (rejecting ``1``/``"true"``).
    """
    hi_raw = sync_raw.get("harbor_inventory")
    if hi_raw is None:
        return {
            "enabled": False,
            "max_projects": 1000,
            "max_repositories_per_project": 1000,
        }

    if not isinstance(hi_raw, dict):
        raise ConfigError("sync.harbor_inventory must be an object")

    for key in hi_raw:
        if key not in _HARBOR_INVENTORY_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key 'sync.harbor_inventory.{key}' — typo "
                f"or secret should not be in JSON"
            )

    enabled = _require_bool(hi_raw, "enabled", False)
    max_projects = _require_int(
        hi_raw, "max_projects", 1, 10000,
    )
    max_repositories_per_project = _require_int(
        hi_raw, "max_repositories_per_project", 1, 10000,
    )

    return {
        "enabled": enabled,
        "max_projects": max_projects,
        "max_repositories_per_project": max_repositories_per_project,
    }


def _validate_harbor_registry_template(
    raw: Any,
    harbor_origin: str,
) -> dict[str, Any] | None:
    """Validate and normalise ``evidence.harbor_registry`` (Phase G6).

    The fixed internal Harbor registry/auth template carries ONLY registry/auth
    fields — no repository, project, application, URL override or Header.  The
    contract (docs/review-handoffs/phase-g6-implementation-contract.md §4):

    - ``registry_origin`` must EXACTLY equal the server-fixed
      ``Config.harbor_origin`` and ``registry_base_url`` must be the same
      origin as it;
    - ``allow_http`` must be a real boolean and must be ``true`` when the base
      URL scheme is ``http``;
    - the auth block only supports the existing fixed types and environment
      variable names; secret values never enter JSON;
    - unknown fields, wrong types, inline secrets, bad scheme/port and
      userinfo/query/fragment/control characters fail with a fixed sanitized
      ``ConfigError`` that never echoes a possibly secret unknown key.

    Returns ``None`` when the template is absent.
    """
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError("evidence.harbor_registry must be an object")

    for key in raw:
        if key not in _EVIDENCE_HARBOR_REGISTRY_KNOWN_KEYS:
            # The unknown key is never echoed — a value smuggled into an
            # unknown key must not leak back into an error message.
            raise ConfigError(
                "evidence.harbor_registry contains an unknown field"
            )

    registry_base_url = _validate_url(
        _require_str(raw, "registry_base_url")
    )
    registry_origin = _validate_url(
        _require_str(raw, "registry_origin")
    )

    b_parsed = urlsplit(registry_base_url)
    o_parsed = urlsplit(registry_origin)
    b_origin = f"{b_parsed.scheme}://{b_parsed.hostname}"
    if b_parsed.port is not None:
        b_origin += f":{b_parsed.port}"
    o_origin = f"{o_parsed.scheme}://{o_parsed.hostname}"
    if o_parsed.port is not None:
        o_origin += f":{o_parsed.port}"
    if b_origin != o_origin:
        raise ConfigError(
            "evidence.harbor_registry: registry_base_url and "
            "registry_origin must have the same origin"
        )
    if b_parsed.query or b_parsed.fragment:
        raise ConfigError(
            "evidence.harbor_registry.registry_base_url must not contain "
            "query or fragment"
        )

    # The registry origin must be the server-fixed Harbor origin exactly.
    if o_origin != harbor_origin:
        raise ConfigError(
            "evidence.harbor_registry.registry_origin must equal the "
            "server-fixed harbor origin"
        )

    allow_http = _require_bool(raw, "allow_http", False)
    if not allow_http and b_parsed.scheme == "http":
        raise ConfigError(
            "evidence.harbor_registry: allow_http must be true for HTTP "
            "registry_base_url"
        )

    auth_raw = raw.get("auth", {})
    if not isinstance(auth_raw, dict):
        raise ConfigError("evidence.harbor_registry.auth must be an object")
    for key in auth_raw:
        if key not in _EVIDENCE_AUTH_KNOWN_KEYS:
            # Phase G6-R5: the unknown key is never echoed — a secret value
            # smuggled into the key name must not leak back into the error.
            raise ConfigError(
                "evidence.harbor_registry.auth contains an unknown field"
            )

    auth_type = auth_raw.get("type", "none")
    if not isinstance(auth_type, str) or not auth_type.strip():
        raise ConfigError(
            "evidence.harbor_registry.auth.type must be a string"
        )
    if any(ord(ch) < 0x20 for ch in auth_type):
        raise ConfigError(
            "evidence.harbor_registry.auth.type contains control characters"
        )
    if len(auth_type) > 64:
        raise ConfigError(
            "evidence.harbor_registry.auth.type exceeds 64 characters"
        )
    if auth_type not in _VALID_OCI_AUTH_TYPES:
        raise ConfigError(
            f"evidence.harbor_registry.auth.type must be one of "
            f"{sorted(_VALID_OCI_AUTH_TYPES)}"
        )

    username_env = _validate_env_selector(
        auth_raw.get("username_env", ""),
        "evidence.harbor_registry.auth.username_env",
    )
    password_env = _validate_env_selector(
        auth_raw.get("password_env", ""),
        "evidence.harbor_registry.auth.password_env",
    )
    token_env = _validate_env_selector(
        auth_raw.get("token_env", ""),
        "evidence.harbor_registry.auth.token_env",
    )

    # Phase G6-R5: each auth type only allows the selector(s) it needs; a stale
    # or extra selector (e.g. token_env on basic, or any selector on none) is
    # rejected instead of silently ignored.
    if auth_type == "basic":
        if not username_env or not password_env:
            raise ConfigError(
                "evidence.harbor_registry: auth.type=basic requires "
                "username_env and password_env"
            )
        if token_env:
            raise ConfigError(
                "evidence.harbor_registry: auth.type=basic must not set "
                "token_env"
            )
    elif auth_type == "bearer_static_env":
        if not token_env:
            raise ConfigError(
                "evidence.harbor_registry: auth.type=bearer_static_env "
                "requires token_env"
            )
        if username_env or password_env:
            raise ConfigError(
                "evidence.harbor_registry: auth.type=bearer_static_env must "
                "not set username_env or password_env"
            )
    else:  # none
        if username_env or password_env or token_env:
            raise ConfigError(
                "evidence.harbor_registry: auth.type=none must not set any "
                "env selector"
            )

    # Secret-like values must never be inlined in JSON (the env var names are
    # fine; the values are not).  An unknown key is never echoed, so a value
    # smuggled into an unknown key cannot leak either.  The auth selectors are
    # canonical env-var NAMES (already validated by _validate_env_selector) —
    # legitimate names such as ``OCI_REGISTRY_PASSWORD`` contain the word
    # "password" and must not be mistaken for inline secrets.
    for key in raw:
        val = raw.get(key)
        if isinstance(val, str):
            val_lower = val.lower()
            for pattern in _SECRET_KEY_PATTERNS:
                if pattern in val_lower and len(val) > 20:
                    raise ConfigError(
                        "evidence.harbor_registry appears to contain a "
                        "secret value — use env vars, not inline values"
                    )

    return {
        "registry_base_url": registry_base_url,
        "registry_origin": registry_origin,
        "allow_http": allow_http,
        "auth_type": auth_type,
        "username_env": username_env,
        "password_env": password_env,
        "token_env": token_env,
    }


_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")


def _validate_env_selector(value: Any, field_path: str) -> str:
    """Validate a canonical environment-variable-name selector (Phase G6-R5).

    Must be a bounded, control-character-free string matching the canonical env
    var name grammar; ints/lists/bools are rejected (they would crash later
    ``os.environ.get`` calls).  Returns the normalized name (or ``""`` when the
    selector is absent).
    """
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        raise ConfigError(
            f"{field_path} must be a string environment variable name"
        )
    stripped = value.strip()
    if not stripped:
        raise ConfigError(f"{field_path} must not be empty")
    if len(stripped) > 256:
        raise ConfigError(f"{field_path} exceeds 256 characters")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise ConfigError(f"{field_path} contains control characters")
    if not _ENV_NAME_RE.match(stripped):
        raise ConfigError(
            f"{field_path} must be a canonical environment variable name"
        )
    return stripped


def _validate_evidence_config(
    raw: dict[str, Any],
    harbor_origin: str,
) -> dict[str, Any]:
    """Validate and normalise the 'evidence' section — Slice 4 / Phase G6.

    If the 'evidence' key is entirely absent from the config, returns
    a disabled default so the system gracefully degrades.

    Phase G6 convergence:
    - ``evidence.harbor_registry`` is the fixed registry/auth template for the
      internal Harbor evidence path;
    - ``evidence.oci_repositories`` stays strictly validated for legacy configs
      (the migration report reads them) but is no longer consumed by the
      production evidence path;
    - ``evidence.enabled=true`` without a valid template fails closed
      (run the migration report first; a legacy entry is never used silently);
    - a template plus a legacy per-repo entry for the SAME internal Harbor
      origin is a dual-credential conflict and fails closed.
    """
    evidence_raw = raw.get("evidence")
    if evidence_raw is None:
        # Config file predates Slice 4 — evidence discovery is disabled.
        return {
            "enabled": False,
            "max_referrers_pages": 20,
            "max_referrers_per_page": 100,
            "max_manifest_bytes": 1_048_576,
            "max_blob_bytes": 16_777_216,
            "max_total_blob_bytes_per_artifact": 67_108_864,
            "max_evidence_per_artifact": 50,
            "allow_cosign_legacy_fallback": True,
            "verifier_timeout_seconds": 30,
            "oci_repositories": [],
            "harbor_registry": None,
            "crl_signer_identities": [],
            "vendor_cosign_timeout_seconds": 30,
        }

    # Reject unknown keys.
    for key in evidence_raw:
        if key not in _EVIDENCE_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key 'evidence.{key}' — typo or secret "
                f"should not be in JSON"
            )

    # Phase G6-R5: a REAL boolean is required — "false" must not become true.
    enabled = _require_bool(evidence_raw, "enabled", True)

    max_referrers_pages = _require_int(
        evidence_raw, "max_referrers_pages", 1, 100,
    )
    max_referrers_per_page = _require_int(
        evidence_raw, "max_referrers_per_page", 1, 100,
    )
    max_manifest_bytes = _require_int(
        evidence_raw, "max_manifest_bytes", 4096, 4 * 1024 * 1024,
    )
    max_blob_bytes = _require_int(
        evidence_raw, "max_blob_bytes", 4096, 64 * 1024 * 1024,
    )
    max_total_blob_bytes_per_artifact = _require_int(
        evidence_raw, "max_total_blob_bytes_per_artifact",
        4096, 256 * 1024 * 1024,
    )
    max_evidence_per_artifact = _require_int(
        evidence_raw, "max_evidence_per_artifact", 1, 200,
    )
    allow_cosign_legacy_fallback = bool(
        evidence_raw.get("allow_cosign_legacy_fallback", True)
    )
    verifier_timeout_seconds = _require_int(
        evidence_raw, "verifier_timeout_seconds", 1, 120,
    )

    # Cross-validation: max_total_blob_bytes_per_artifact >= max_blob_bytes.
    if max_total_blob_bytes_per_artifact < max_blob_bytes:
        raise ConfigError(
            "max_total_blob_bytes_per_artifact must be >= max_blob_bytes"
        )

    # Validate oci_repositories (legacy per-repo entries — Phase G6 keeps them
    # strictly validated for the migration report but the production evidence
    # path no longer consumes them).
    oci_repositories_raw = evidence_raw.get("oci_repositories", [])
    if not isinstance(oci_repositories_raw, list):
        raise ConfigError("evidence.oci_repositories must be a list")
    if len(oci_repositories_raw) > 100:
        raise ConfigError("evidence.oci_repositories must not exceed 100 entries")

    oci_repos: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()

    for i, entry in enumerate(oci_repositories_raw):
        if not isinstance(entry, dict):
            raise ConfigError(
                f"evidence.oci_repositories[{i}] must be an object"
            )

        # Reject unknown fields.
        for key in entry:
            if key not in _EVIDENCE_REPO_KNOWN_KEYS:
                raise ConfigError(
                    f"unknown field 'evidence.oci_repositories[{i}].{key}'"
                )

        registry_base_url = _validate_url(
            _require_str(entry, "registry_base_url")
        )
        registry_origin = _validate_url(
            _require_str(entry, "registry_origin")
        )

        # registry_base_url and registry_origin must be same origin.
        b_parsed = urlsplit(registry_base_url)
        o_parsed = urlsplit(registry_origin)
        b_origin = f"{b_parsed.scheme}://{b_parsed.hostname}"
        if b_parsed.port is not None:
            b_origin += f":{b_parsed.port}"
        o_origin = f"{o_parsed.scheme}://{o_parsed.hostname}"
        if o_parsed.port is not None:
            o_origin += f":{o_parsed.port}"
        if b_origin != o_origin:
            raise ConfigError(
                f"evidence.oci_repositories[{i}]: registry_base_url and "
                f"registry_origin must have the same origin"
            )

        # registry_base_url may have sub-path but no query/fragment/userinfo.
        if b_parsed.query or b_parsed.fragment:
            raise ConfigError(
                f"evidence.oci_repositories[{i}].registry_base_url "
                f"must not contain query or fragment"
            )

        repository = _validate_oci_repository_path(
            entry.get("repository", ""),
            f"evidence.oci_repositories[{i}].repository",
        )
        application_slug = _validate_path_segment(
            entry.get("application_slug", ""),
            f"evidence.oci_repositories[{i}].application_slug",
        )
        allow_http = bool(entry.get("allow_http", False))

        if not allow_http and b_parsed.scheme == "http":
            raise ConfigError(
                f"evidence.oci_repositories[{i}]: allow_http must be true "
                f"for HTTP registry_base_url"
            )

        # Auth block.
        auth_raw = entry.get("auth", {})
        if not isinstance(auth_raw, dict):
            raise ConfigError(
                f"evidence.oci_repositories[{i}].auth must be an object"
            )
        for key in auth_raw:
            if key not in _EVIDENCE_AUTH_KNOWN_KEYS:
                raise ConfigError(
                    f"unknown field 'evidence.oci_repositories[{i}].auth.{key}'"
                )

        auth_type = auth_raw.get("type", "none")
        if auth_type not in _VALID_OCI_AUTH_TYPES:
            raise ConfigError(
                f"evidence.oci_repositories[{i}].auth.type must be one of "
                f"{sorted(_VALID_OCI_AUTH_TYPES)}"
            )

        username_env = auth_raw.get("username_env", "")
        password_env = auth_raw.get("password_env", "")
        token_env = auth_raw.get("token_env", "")

        if auth_type == "basic":
            if not username_env or not password_env:
                raise ConfigError(
                    f"evidence.oci_repositories[{i}]: auth.type=basic requires "
                    f"username_env and password_env"
                )
        if auth_type == "bearer_static_env":
            if not token_env:
                raise ConfigError(
                    f"evidence.oci_repositories[{i}]: auth.type=bearer_static_env "
                    f"requires token_env"
                )

        # Check for secret-like values in JSON (the env var names are fine,
        # actual values must not appear).
        for key in entry:
            val = entry.get(key)
            if isinstance(val, str):
                val_lower = val.lower()
                for pattern in _SECRET_KEY_PATTERNS:
                    if pattern in val_lower and len(val) > 20:
                        raise ConfigError(
                            f"evidence.oci_repositories[{i}].{key} appears to "
                            f"contain a secret value — use env vars, not inline "
                            f"values"
                        )

        pair = (registry_origin, repository)
        if pair in seen_pairs:
            raise ConfigError(
                f"evidence.oci_repositories[{i}]: duplicate "
                f"(registry_origin, repository) pair"
            )
        seen_pairs.add(pair)

        oci_repos.append({
            "registry_base_url": registry_base_url,
            "registry_origin": registry_origin,
            "repository": repository,
            "application_slug": application_slug,
            "allow_http": allow_http,
            "auth_type": auth_type,
            "username_env": username_env,
            "password_env": password_env,
            "token_env": token_env,
        })

    crl_signer_identities = _validate_crl_signer_identities(
        evidence_raw.get("crl_signer_identities", [])
    )

    # Phase G6: the fixed internal Harbor registry/auth template.  A legacy
    # per-repo entry for the SAME internal Harbor origin plus the template is a
    # dual-credential/dual-target conflict and must fail closed.
    harbor_registry = _validate_harbor_registry_template(
        evidence_raw.get("harbor_registry"), harbor_origin,
    )
    if harbor_registry is not None:
        for entry in oci_repos:
            if entry["registry_origin"] == harbor_origin:
                raise ConfigError(
                    "evidence.oci_repositories must not duplicate the "
                    "internal Harbor registry template — legacy per-repo "
                    "entries are only read by the migration report"
                )

    # Production internal Harbor Evidence requires the fixed template.  A
    # legacy per-repo entry is never silently reused as the evidence source.
    if enabled and harbor_registry is None:
        raise ConfigError(
            "evidence.harbor_registry is required when evidence.enabled=true "
            "— run the legacy-config migration report first and converge to "
            "the fixed registry template"
        )

    # External-Origin Phase 4: Cosign invocation timeout for offline vendor
    # signature verification (design §12, 5..120s).  The binary is NOT
    # configurable: the production path is fixed to the checksum-pinned
    # /usr/local/bin/cosign inside the worker image (P1-1, design §5.1/§5.4).
    vendor_cosign_timeout_raw = evidence_raw.get("vendor_cosign_timeout_seconds")
    if vendor_cosign_timeout_raw is None:
        vendor_cosign_timeout_seconds = 30
    elif isinstance(vendor_cosign_timeout_raw, bool) or not isinstance(
            vendor_cosign_timeout_raw, int):
        raise ConfigError(
            "evidence.vendor_cosign_timeout_seconds must be an integer")
    elif not (5 <= vendor_cosign_timeout_raw <= 120):
        raise ConfigError(
            "evidence.vendor_cosign_timeout_seconds must be 5-120")
    else:
        vendor_cosign_timeout_seconds = vendor_cosign_timeout_raw

    return {
        "enabled": enabled,
        "max_referrers_pages": max_referrers_pages,
        "max_referrers_per_page": max_referrers_per_page,
        "max_manifest_bytes": max_manifest_bytes,
        "max_blob_bytes": max_blob_bytes,
        "max_total_blob_bytes_per_artifact": max_total_blob_bytes_per_artifact,
        "max_evidence_per_artifact": max_evidence_per_artifact,
        "allow_cosign_legacy_fallback": allow_cosign_legacy_fallback,
        "verifier_timeout_seconds": verifier_timeout_seconds,
        "oci_repositories": oci_repos,
        "harbor_registry": harbor_registry,
        "crl_signer_identities": crl_signer_identities,
        "vendor_cosign_timeout_seconds": vendor_cosign_timeout_seconds,
    }


def _validate_crl_signer_identities(raw: Any) -> list[str]:
    """Validate ``evidence.crl_signer_identities`` — Phase C.

    A fixed, server-owned allowlist of signing identities that the CRL
    (and its trusted-build Signer) uses to sign evidence envelopes.  These
    are public material — base64 ``publicKey.hint`` values, certificate
    identities, or DSSE keyids — never secrets.

    Each entry must be a non-empty printable string without control
    characters.  Entries are deduplicated and capped so the allowlist stays
    a bounded, auditable list (matching the classifier's O(1) membership
    lookup).  An absent key defaults to an empty list, which means no
    evidence can ever classify as ``crl-signed``.
    """
    if not isinstance(raw, list):
        raise ConfigError("evidence.crl_signer_identities must be a list")
    if len(raw) > 64:
        raise ConfigError("evidence.crl_signer_identities must not exceed 64 entries")

    seen: set[str] = set()
    normalized: list[str] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, str):
            raise ConfigError(
                f"evidence.crl_signer_identities[{i}] must be a string"
            )
        value = entry.strip()
        if not value:
            raise ConfigError(
                f"evidence.crl_signer_identities[{i}] must not be empty"
            )
        if len(value) > 512:
            raise ConfigError(
                f"evidence.crl_signer_identities[{i}] exceeds 512 characters"
            )
        if any(ord(ch) < 0x20 for ch in value):
            raise ConfigError(
                f"evidence.crl_signer_identities[{i}] contains control characters"
            )
        if value not in seen:
            seen.add(value)
            normalized.append(value)
    return normalized


# ---- Slice 6: signing config validation -----------------------------------

_SIGNER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Fixed predicate mapping — not configurable.
_SIGNER_REQUIRED_PREDICATES = frozenset({
    "https://cyclonedx.org/bom",
    "https://slsa.dev/provenance/v1",
    "https://cosign.sigstore.dev/attestation/vuln/v1",
    "https://cyberresilience.local/attestations/evidence-manifest/v1",
})

_SIGNER_PREDICATE_TO_NAME = {
    "https://cyclonedx.org/bom": "image-sbom",
    "https://slsa.dev/provenance/v1": "build-provenance",
    "https://cosign.sigstore.dev/attestation/vuln/v1": "image-vulnerability",
    "https://cyberresilience.local/attestations/evidence-manifest/v1": "evidence-manifest",
}

_SIGNER_PREDICATE_TO_TYPE = {
    "https://cyclonedx.org/bom": "cyclonedx",
    "https://slsa.dev/provenance/v1": "slsaprovenance1",
    "https://cosign.sigstore.dev/attestation/vuln/v1": "vuln",
    "https://cyberresilience.local/attestations/evidence-manifest/v1":
        "https://cyberresilience.local/attestations/evidence-manifest/v1",
}

_ERR_SIGNING_DISABLED = "signing_disabled"
_ERR_SIGNING_DISABLED_BUT_OPERATION_ALLOWED = "signing_disabled_but_operation_allowed"
_ERR_SIGNER_TOKEN_REQUIRED = "signer_token_required"
_ERR_SIGNER_CONFIG_INVALID = "signer_config_invalid"
_ERR_SIGNING_REQUIRES_VERIFIED = "signing_requires_verified_evidence"


def _validate_signing_config(
    signing_raw: dict[str, Any] | None,
    signing_operation_allowed: bool,
) -> dict[str, Any]:
    """Validate and normalise the 'operations.signing' section — Slice 6/Phase E.

    If 'signing' is absent, returns a disabled default.
    """
    if signing_raw is None:
        if signing_operation_allowed:
            raise ConfigError(_ERR_SIGNING_DISABLED_BUT_OPERATION_ALLOWED)
        return {
            "enabled": False,
            "signer_id": "",
            "timeout_seconds": 180,
            "max_request_bytes": 2_097_152,
            "max_response_bytes": 65536,
            "require_verified_before_signing": True,
        }

    if not isinstance(signing_raw, dict):
        raise ConfigError("'operations.signing' must be an object")

    # Reject unknown keys.
    for key in signing_raw:
        if key not in _OPERATIONS_SIGNING_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key 'operations.signing.{key}' — typo or secret "
                f"should not be in JSON"
            )

    enabled = bool(signing_raw.get("enabled", False))

    if enabled:
        signer_id = _require_str(signing_raw, "signer_id")
        if not _SIGNER_ID_RE.match(signer_id):
            raise ConfigError(
                "operations.signing.signer_id must be 1-64 characters "
                "matching [A-Za-z0-9._-]"
            )
        timeout_seconds = _require_int(signing_raw, "timeout_seconds", 10, 300)
        max_request_bytes = _require_int(signing_raw, "max_request_bytes", 4096, 20_971_520)
        max_response_bytes = _require_int(signing_raw, "max_response_bytes", 1024, 1_048_576)
    else:
        signer_id = signing_raw.get("signer_id", "")
        timeout_seconds = signing_raw.get("timeout_seconds", 180)
        max_request_bytes = signing_raw.get("max_request_bytes", 2_097_152)
        max_response_bytes = signing_raw.get("max_response_bytes", 65536)

    # require_verified_before_signing: Slice 6 must be true.
    require_verified_before_signing = bool(
        signing_raw.get("require_verified_before_signing", True)
    )
    if not require_verified_before_signing:
        raise ConfigError(_ERR_SIGNING_REQUIRES_VERIFIED)

    # Cross-validation: a signing operation allowed but signing disabled.
    if signing_operation_allowed and not enabled:
        raise ConfigError(_ERR_SIGNING_DISABLED_BUT_OPERATION_ALLOWED)

    return {
        "enabled": enabled,
        "signer_id": signer_id,
        "timeout_seconds": timeout_seconds,
        "max_request_bytes": max_request_bytes,
        "max_response_bytes": max_response_bytes,
        "require_verified_before_signing": require_verified_before_signing,
    }


# ---- Phase B: trusted upstream config validation ---------------------------
def _validate_trusted_upstreams_config(
    raw: dict[str, Any],
    harbor_origin: str,
) -> list[dict[str, Any]]:
    """Validate and normalise the top-level 'trusted_upstreams' section.

    Phase B rule: every configured target repository must be an exact,
    canonical ``oci://`` URI under the server-fixed Harbor origin (Phase G6 —
    the target list no longer depends on the deprecated ``sync`` list, but a
    static list alone never authorizes an Artifact; the Operation creation /
    Worker / terminal state still require the effective managed scope).
    Upstream identities are fixed in the server config file — the client can
    never supply an upstream URL, header, repository or credential.  Only
    ``require_digest_match=true`` is supported.

    Phase 1 (docs/design/verify-upstream-registry-repository-input.md §3.3):
    two derived modes, never an explicit writable ``mode`` field:

    - ``mode="fixed"``: ``repository`` is present and must pass the shared
      upstream repository validator.  ``allowed_target_repositories`` is
      required and must be non-empty (unchanged legacy behaviour).
    - ``mode="user-declared"``: ``repository`` is absent; the client will
      provide a strictly validated ``repositoryPath``.  The optional targets
      list is a pure range-narrower and may be empty.

    A registry-level empty-target entry widens the trust anchor to every
    current/future managed Artifact and must only be created by an explicit,
    reviewed admin config change — never by a migration, converter or default.
    """
    return validate_trusted_upstreams(
        raw.get("trusted_upstreams"),
        allowed_keys=_TRUSTED_UPSTREAM_KNOWN_KEYS,
        rename_map={},
        realm_key="token_realm_origin",
        allow_fixed=True,
        allow_targets=True,
        harbor_origin=harbor_origin,
        field_prefix="trusted_upstreams",
        error=ConfigError,
    )


# ---- Phase 1: trusted vendors config validation ----------------------------
#
# ``trusted_vendors[]`` (docs/design/trusted-vendor-offline-signature-
# verification.md §4) holds static offline trust anchors.  Keys are public
# material (never secrets), yet the whole section is fail-closed: any unknown
# key, malformed PEM, digest mismatch, duplicate digest, invalid date or
# unsupported algorithm aborts loading.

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
    """Validate and normalise one trusted-vendor public key.

    Returns the key with its DER-boundary-checked algorithm OID and the
    DER-derived ``public_key_sha256``.  The declared digest must exactly equal
    the DER digest; the global duplicate-digest check is applied by the caller.
    """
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
        oid = spki_algorithm_oid(der, allowed_oids=set(_ALLOWED_VENDOR_ALGORITHM_OIDS))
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


def _validate_trusted_vendors_config(
    raw: dict[str, Any],
) -> list[dict[str, Any]]:
    """Validate and normalise the top-level 'trusted_vendors' section.

    Absent → empty (feature disabled).  Accepts either the recommended
    ``keys[]`` shape or the single-key compatibility shape; both never
    together.  Enforces every §4.4 constraint: vendor/key ID grammar, display
    name, 1-8 keys per vendor and ≤128 total, single ``BEGIN PUBLIC KEY`` PEM,
    DER boundary + algorithm allowlist, exact declared digest, global unique
    digest and UTC validity windows.
    """
    tv_raw = raw.get("trusted_vendors")
    if tv_raw is None:
        return []
    if not isinstance(tv_raw, list):
        raise ConfigError("'trusted_vendors' must be a list")
    if len(tv_raw) > _MAX_VENDORS:
        raise ConfigError(
            f"'trusted_vendors' must not exceed {_MAX_VENDORS} entries")

    parsed_vendors: list[dict[str, Any]] = []
    seen_vendor_ids: set[str] = set()
    seen_digests: set[str] = set()
    total_keys = 0

    for i, vendor in enumerate(tv_raw):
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


def _trusted_vendors_config_sha256(
    vendors: list[dict[str, Any]],
) -> str:
    """Canonical fingerprint of the whole ``trusted_vendors`` section.

    Deliberately excludes ``display_name`` and PEM text (design §4.4): only
    vendor/key IDs, the DER digest, validity windows and the boundary-parsed
    algorithm OID participate, so the fingerprint is stable and never embeds
    key material.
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


# ---- Phase F: policy config validation -------------------------------------

def _validate_policy_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise the top-level 'policy' section (Phase F).

    The bundle is declarative and read-only.  Only structural, non-secret
    fields are accepted; a secret-looking value in any rule field is
    rejected, and no credentials ever participate in the bundle digest.

    Since Phase G3 the actual rule/bundle validation lives in the shared pure
    module :mod:`crl.policy_validation`, which is also used for DB Project
    Profile / Repository Override payloads — the legacy config and the
    database policy path use exactly the same validator.  Failures are
    adapted to ``ConfigError``; the config interface, default bundle and
    error safety boundary are unchanged.
    """
    from .policy_validation import (
        PolicyValidationError,
        validate_and_normalize_bundle,
    )

    pol_raw = raw.get("policy")
    if pol_raw is None:
        return {
            "bundle_id": "crl-policy-observability-v1",
            "mode": "observe",
            "rules": [],
        }
    if not isinstance(pol_raw, dict):
        raise ConfigError("'policy' must be an object")

    for key in pol_raw:
        if key not in _POLICY_KNOWN_KEYS:
            raise ConfigError(
                f"unknown policy key '{key}' — typo or secret "
                f"should not be in JSON"
            )

    try:
        normalized = validate_and_normalize_bundle(
            pol_raw.get("bundle_id", "crl-policy-observability-v1"),
            pol_raw.get("mode", "observe"),
            pol_raw.get("rules", []),
            path_prefix="policy",
        )
    except PolicyValidationError as exc:
        raise ConfigError(str(exc)) from None

    return {
        "bundle_id": normalized["bundle_id"],
        "mode": normalized["mode"],
        "rules": normalized["rules"],
    }


# ---- Slice 5: operations config validation ---------------------------------

def _validate_operations_config(
    raw: dict[str, Any],
    sync_applications: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate and normalise the 'operations' section — Slice 5.

    If 'operations' is absent, returns a disabled config so the system
    gracefully degrades.
    """
    operations_raw = raw.get("operations")
    if operations_raw is None:
        return {
            "enabled": False,
            "worker_id": "",
            "lease_seconds": 300,
            "heartbeat_interval_seconds": 30,
            "stale_running_after_seconds": 900,
            "max_attempts": 1,
            "max_events_per_operation": 200,
            "max_event_message_bytes": 2048,
            "max_result_json_bytes": 65536,
            "tool_timeout_seconds": 900,
            "tool_output_max_bytes": 16_777_216,
            "allow_tool_operations": False,
            "allowed_operation_types": [],
            "gitea_dispatch": {
                "enabled": False,
                "timeout_seconds": 30,
                "repositories": [],
            },
            "signing": {
                "enabled": False,
                "signer_id": "",
                "timeout_seconds": 180,
                "max_request_bytes": 2_097_152,
                "max_response_bytes": 65536,
                "require_verified_before_signing": True,
            },
            "artifact_evidence_batches": {
                "enabled": False,
                "max_active_child_operations": 10,
            },
        }

    if not isinstance(operations_raw, dict):
        raise ConfigError("'operations' must be an object")

    # Reject unknown keys.
    for key in operations_raw:
        if key not in _OPERATIONS_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key 'operations.{key}' — typo or secret "
                f"should not be in JSON"
            )

    enabled = bool(operations_raw.get("enabled", False))

    worker_id = _require_str(operations_raw, "worker_id")
    if not _WORKER_ID_RE.match(worker_id):
        raise ConfigError(
            "operations.worker_id must be 1-64 characters matching [A-Za-z0-9._-]"
        )

    lease_seconds = _require_int(operations_raw, "lease_seconds", 30, 3600)
    heartbeat_interval_seconds = _require_int(
        operations_raw, "heartbeat_interval_seconds", 5, 300,
    )
    stale_running_after_seconds = _require_int(
        operations_raw, "stale_running_after_seconds", 60, 86400,
    )
    max_attempts = _require_int(operations_raw, "max_attempts", 1, 1)
    max_events_per_operation = _require_int(
        operations_raw, "max_events_per_operation", 10, 1000,
    )
    max_event_message_bytes = _require_int(
        operations_raw, "max_event_message_bytes", 128, 8192,
    )
    max_result_json_bytes = _require_int(
        operations_raw, "max_result_json_bytes", 4096, 262144,
    )
    tool_timeout_seconds = _require_int(
        operations_raw, "tool_timeout_seconds", 10, 3600,
    )
    tool_output_max_bytes = _require_int(
        operations_raw, "tool_output_max_bytes", 4096, 134_217_728,
    )

    # Cross-validations.
    if heartbeat_interval_seconds >= lease_seconds:
        raise ConfigError(
            "operations.heartbeat_interval_seconds must be less than "
            "operations.lease_seconds"
        )
    if stale_running_after_seconds < lease_seconds:
        raise ConfigError(
            "operations.stale_running_after_seconds must be >= "
            "operations.lease_seconds"
        )
    if max_attempts != 1:
        raise ConfigError(
            "Slice 5 only supports max_attempts=1"
        )

    allow_tool_operations = bool(
        operations_raw.get("allow_tool_operations", False)
    )

    # Allowed operation types.
    allowed_operation_types_raw = operations_raw.get(
        "allowed_operation_types", []
    )
    if not isinstance(allowed_operation_types_raw, list):
        raise ConfigError(
            "operations.allowed_operation_types must be a list"
        )
    for ot in allowed_operation_types_raw:
        if isinstance(ot, str) and ot in _RETIRED_OPERATION_TYPES:
            raise ConfigError(f"{_ERR_OPERATION_TYPE_RETIRED}: {ot}")
    if len(allowed_operation_types_raw) < 1 or len(allowed_operation_types_raw) > 12:
        raise ConfigError(
            "operations.allowed_operation_types must have 1-12 entries"
        )

    allowed_operation_types: list[str] = []
    for i, ot in enumerate(allowed_operation_types_raw):
        if not isinstance(ot, str):
            raise ConfigError(
                f"operations.allowed_operation_types[{i}] must be a string"
            )
        if ot in _RETIRED_OPERATION_TYPES:
            raise ConfigError(f"{_ERR_OPERATION_TYPE_RETIRED}: {ot}")
        if ot not in _VALID_OPERATION_TYPES:
            raise ConfigError(
                f"operations.allowed_operation_types[{i}]: "
                f"unknown operation type '{ot}'"
            )
        if ot in allowed_operation_types:
            raise ConfigError(
                f"operations.allowed_operation_types[{i}]: "
                f"duplicate type '{ot}'"
            )
        allowed_operation_types.append(ot)

    # ---- Gitea dispatch ---------------------------------------------------
    gitea_dispatch_raw = operations_raw.get("gitea_dispatch")
    if not isinstance(gitea_dispatch_raw, dict):
        raise ConfigError("operations.gitea_dispatch must be an object")

    # Reject unknown keys.
    for key in gitea_dispatch_raw:
        if key not in _OPERATIONS_GITEA_DISPATCH_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key 'operations.gitea_dispatch.{key}'"
            )

    gd_enabled = bool(gitea_dispatch_raw.get("enabled", False))
    gd_timeout_seconds = _require_int(
        gitea_dispatch_raw, "timeout_seconds", 5, 300,
    )

    gd_repos_raw = gitea_dispatch_raw.get("repositories", [])
    if not isinstance(gd_repos_raw, list):
        raise ConfigError(
            "operations.gitea_dispatch.repositories must be a list"
        )
    if len(gd_repos_raw) > 100:
        raise ConfigError(
            "operations.gitea_dispatch.repositories must not exceed 100"
        )

    # Build set of (owner, repository) from sync applications.
    valid_gitea_pairs: set[tuple[str, str]] = set()
    for app in sync_applications:
        for gr in app.get("gitea_repositories", []):
            valid_gitea_pairs.add((gr["owner"], gr["repository"]))

    gd_repos: list[dict[str, Any]] = []
    seen_repo_keys: set[tuple[str, str]] = set()
    for i, repo in enumerate(gd_repos_raw):
        if not isinstance(repo, dict):
            raise ConfigError(
                f"operations.gitea_dispatch.repositories[{i}] must be an object"
            )
        # Reject unknown fields.
        for key in repo:
            if key not in _OPERATIONS_GITEA_DISPATCH_REPO_KNOWN_KEYS:
                raise ConfigError(
                    f"unknown field "
                    f"'operations.gitea_dispatch.repositories[{i}].{key}'"
                )

        app_slug = _validate_path_segment(
            _require_str(repo, "application_slug"),
            f"operations.gitea_dispatch.repositories[{i}].application_slug",
        )
        owner = _validate_path_segment(
            _require_str(repo, "owner"),
            f"operations.gitea_dispatch.repositories[{i}].owner",
        )
        repository = _validate_path_segment(
            _require_str(repo, "repository"),
            f"operations.gitea_dispatch.repositories[{i}].repository",
        )

        # Must map to a sync application Gitea target.
        pair = (owner, repository)
        if pair not in valid_gitea_pairs:
            raise ConfigError(
                f"operations.gitea_dispatch.repositories[{i}]: "
                f"({owner}/{repository}) is not in sync.applications"
            )

        seen_key = (owner, repository)
        if seen_key in seen_repo_keys:
            raise ConfigError(
                f"operations.gitea_dispatch.repositories[{i}]: "
                f"duplicate ({owner}/{repository})"
            )
        seen_repo_keys.add(seen_key)

        source_security_workflow = _validate_path_segment(
            _require_str(repo, "source_security_workflow"),
            f"operations.gitea_dispatch.repositories[{i}].source_security_workflow",
        )
        trusted_build_workflow = _validate_path_segment(
            _require_str(repo, "trusted_build_workflow"),
            f"operations.gitea_dispatch.repositories[{i}].trusted_build_workflow",
        )
        ref = _validate_path_segment(
            _require_str(repo, "ref"),
            f"operations.gitea_dispatch.repositories[{i}].ref",
        )
        use_revision_ref = bool(repo.get("use_revision_ref", False))

        gd_repos.append({
            "application_slug": app_slug,
            "owner": owner,
            "repository": repository,
            "source_security_workflow": source_security_workflow,
            "trusted_build_workflow": trusted_build_workflow,
            "ref": ref,
            "use_revision_ref": use_revision_ref,
        })

    # ---- Secret value scan on gitea_dispatch repos -----------------------
    for i, repo in enumerate(gd_repos):
        for key in ("ref", "source_security_workflow", "trusted_build_workflow",
                     "owner", "repository", "application_slug"):
            val = repo.get(key, "")
            if isinstance(val, str) and len(val) > 20:
                val_lower = val.lower()
                for pattern in _SECRET_KEY_PATTERNS:
                    if pattern in val_lower:
                        raise ConfigError(
                            f"operations.gitea_dispatch.repositories[{i}].{key} "
                            f"appears to contain a secret value"
                        )

    # ---- Signing (Slice 6 / Phase E) ---------------------------------------
    # attest-crl-observation (Phase E) calls the independent Signer, so it
    # being allowed requires the operations.signing section to be enabled and
    # valid.
    signing_raw = operations_raw.get("signing")
    signing_op_allowed = (
        "attest-crl-observation" in allowed_operation_types
    )
    signing_cfg = _validate_signing_config(signing_raw, signing_op_allowed)

    # ---- Artifact Evidence Batch Completion ------------------------------
    batch_raw = operations_raw.get("artifact_evidence_batches")
    batch_cfg = _validate_artifact_evidence_batches_config(
        batch_raw, allowed_operation_types)

    return {
        "enabled": enabled,
        "worker_id": worker_id,
        "lease_seconds": lease_seconds,
        "heartbeat_interval_seconds": heartbeat_interval_seconds,
        "stale_running_after_seconds": stale_running_after_seconds,
        "max_attempts": max_attempts,
        "max_events_per_operation": max_events_per_operation,
        "max_event_message_bytes": max_event_message_bytes,
        "max_result_json_bytes": max_result_json_bytes,
        "tool_timeout_seconds": tool_timeout_seconds,
        "tool_output_max_bytes": tool_output_max_bytes,
        "allow_tool_operations": allow_tool_operations,
        "allowed_operation_types": allowed_operation_types,
        "gitea_dispatch": {
            "enabled": gd_enabled,
            "timeout_seconds": gd_timeout_seconds,
            "repositories": gd_repos,
        },
        "signing": signing_cfg,
        "artifact_evidence_batches": batch_cfg,
    }


def _validate_artifact_evidence_batches_config(
    raw: dict[str, Any] | None,
    allowed_operation_types: list[str],
) -> dict[str, Any]:
    """Validate the ``operations.artifact_evidence_batches`` block.

    Defaults to disabled.  When enabled, the parent Operation type
    ``complete-artifact-evidence-batch`` must be explicitly present in
    ``allowed_operation_types`` (design §11) — the batch API never implicitly
    grants write permission.  ``max_active_child_operations`` bounds the
    number of queued/running child Operations the coordinator may keep in the
    window (1–20, default 10); the Worker is still serial, the window only
    prevents unbounded queue growth.
    """
    if raw is None:
        return {
            "enabled": False,
            "max_active_child_operations": 10,
        }
    if not isinstance(raw, dict):
        raise ConfigError(
            "operations.artifact_evidence_batches must be an object"
        )
    for key in raw:
        if key not in _OPERATIONS_BATCH_KNOWN_KEYS:
            raise ConfigError(
                f"unknown config key "
                f"'operations.artifact_evidence_batches.{key}'"
            )
    enabled = _require_bool(raw, "enabled", False)
    if "max_active_child_operations" not in raw:
        max_active_child_operations = 10
    else:
        max_active_child_operations = _require_int(
            raw, "max_active_child_operations", 1, 20,
        )
    if enabled and "complete-artifact-evidence-batch" not in (
            allowed_operation_types):
        raise ConfigError(
            "operations.artifact_evidence_batches.enabled requires "
            "complete-artifact-evidence-batch in "
            "operations.allowed_operation_types"
        )
    return {
        "enabled": enabled,
        "max_active_child_operations": max_active_child_operations,
    }


# P1-B remediation (audit P2-1): the implementation moved to the
# Provider-neutral ``crl.shared`` module so importers no longer need the
# configuration implementation; re-exported here for compatibility.


def _build_gitea_origin(base_url: str) -> str:
    """Extract origin from Gitea base URL."""
    parsed = urlsplit(base_url)
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port is not None:
        origin += f":{parsed.port}"
    return origin


def _build_harbor_origin(base_url: str) -> str:
    """Extract origin from Harbor base URL."""
    parsed = urlsplit(base_url)
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port is not None:
        origin += f":{parsed.port}"
    return origin


# ---------------------------------------------------------------------------
# Configuration object
# ---------------------------------------------------------------------------

class Config:
    """Validated application configuration."""

    __slots__ = (
        "config_dir",
        "data_dir",
        "listen_host",
        "listen_port",
        "gitea_base_url",
        "harbor_base_url",
        "signer_url",
        "verifier_url",
        "trivy_server_url",
        "sync_interval_seconds",
        "request_timeout_seconds",
        "max_body_bytes",
        "max_object_bytes",
        "operation_timeout_seconds",
        "admin_token",
        "gitea_read_token",
        "gitea_dispatch_token",
        "harbor_username",
        "harbor_password",
        "signer_token",
        "verifier_token",
        "trivy_server_token",
        # Slice 3 sync config.
        "sync_page_size",
        "sync_max_pages",
        "sync_max_response_bytes",
        "sync_max_attempts",
        "sync_retry_base_seconds",
        "sync_retry_max_seconds",
        "sync_applications",
        "sync_gitea_targets",
        "sync_harbor_targets",
        # Phase G1 Harbor inventory config.
        "harbor_inventory_enabled",
        "harbor_inventory_max_projects",
        "harbor_inventory_max_repositories_per_project",
        # Slice 4 evidence config.
        "evidence_enabled",
        "evidence_max_referrers_pages",
        "evidence_max_referrers_per_page",
        "evidence_max_manifest_bytes",
        "evidence_max_blob_bytes",
        "evidence_max_total_blob_bytes_per_artifact",
        "evidence_max_evidence_per_artifact",
        "evidence_allow_cosign_legacy_fallback",
        "evidence_verifier_timeout_seconds",
        "evidence_oci_repositories",
        "evidence_harbor_registry",
        "evidence_crl_signer_identities",
        "evidence_vendor_cosign_timeout_seconds",
        # Phase G6 legacy-config deprecated surface (read-only, sanitized).
        "legacy_harbor_repository_count",
        "legacy_evidence_repository_count",
        "legacy_policy_configured",
        # Slice 4 env-only secrets.
        "oci_registry_username",
        "oci_registry_password",
        "oci_registry_bearer_token",
        "crl_verifier_token_env",
        # Slice 5 operations config.
        "ops_enabled",
        "ops_worker_id",
        "ops_lease_seconds",
        "ops_heartbeat_interval_seconds",
        "ops_stale_running_after_seconds",
        "ops_max_attempts",
        "ops_max_events_per_operation",
        "ops_max_event_message_bytes",
        "ops_max_result_json_bytes",
        "ops_tool_timeout_seconds",
        "ops_tool_output_max_bytes",
        "ops_allow_tool_operations",
        "ops_allowed_operation_types",
        "ops_gitea_dispatch_enabled",
        "ops_gitea_dispatch_timeout_seconds",
        "ops_gitea_dispatch_repositories",
        # Slice 6 signing config.
        "ops_signing_enabled",
        "ops_signing_signer_id",
        "ops_signing_timeout_seconds",
        "ops_signing_max_request_bytes",
        "ops_signing_max_response_bytes",
        "ops_signing_require_verified_before_signing",
        # Artifact Evidence Batch Completion.
        "ops_artifact_evidence_batches_enabled",
        "ops_artifact_evidence_batches_max_active_child_operations",
        # Phase B trusted upstream config.
        "trusted_upstreams",
        # Phase 2 registry-level user-declared upstream feature gate (default off).
        "user_declared_upstreams_enabled",
        # Phase 1 trusted vendor trust anchors.
        "trusted_vendors",
        "trusted_vendors_config_sha256",
        # Phase F policy config.
        "policy_bundle_id",
        "policy_mode",
        "policy_rules",
    )

    def __init__(self, config_path: str | None = None):
        if config_path is None:
            config_path = os.environ.get("CRL_CONFIG", "config.json")

        # Resolve the config directory for relative path resolution.
        self.config_dir = str(Path(config_path).resolve().parent)

        # ---- file config (non-sensitive) ---------------------------------
        try:
            with open(config_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except FileNotFoundError:
            raise ConfigError(f"config file not found: {config_path}")
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {config_path}: {exc}")

        self._validate_raw_document(raw)

    @classmethod
    def from_raw_document(cls, config_path: str, raw: dict) -> "Config":
        """Validate an already-read raw v1 document against *config_path*.

        A narrow loading seam so a single document read can be classified and
        routed without re-opening the file (P1-07).  ``config_path`` is used
        only to resolve relative paths against its directory; the raw document
        content is validated here.
        """
        self = cls.__new__(cls)
        self.config_dir = str(Path(config_path).resolve().parent)
        self._validate_raw_document(raw)
        return self

    def _validate_raw_document(self, raw: dict) -> None:
        if not isinstance(raw, dict):
            raise ConfigError("config file must contain a JSON object")

        # Reject unknown keys.
        for key in raw:
            if key not in _KNOWN_KEYS:
                raise ConfigError(
                    f"unknown config key '{key}' — typo or secret "
                    f"should not be in JSON"
                )

        self.listen_host = _require_str(raw, "listen_host")
        self.listen_port = _require_int(raw, "listen_port", 1, 65535)

        # Resolve relative data_dir against the config file directory.
        raw_data_dir = _require_str(raw, "data_dir")
        data_path = Path(raw_data_dir)
        if not data_path.is_absolute():
            data_path = Path(self.config_dir) / data_path
        self.data_dir = str(data_path.resolve())

        self.gitea_base_url = _validate_url(_require_str(raw, "gitea_base_url"))
        self.harbor_base_url = _validate_url(_require_str(raw, "harbor_base_url"))
        self.signer_url = _validate_url(_require_str(raw, "signer_url"))
        self.verifier_url = _validate_url(_require_str(raw, "verifier_url"))
        self.trivy_server_url = _validate_url(_require_str(raw, "trivy_server_url"))

        self.sync_interval_seconds = _require_int(raw, "sync_interval_seconds", 1, 86400)
        self.request_timeout_seconds = _require_int(raw, "request_timeout_seconds", 1, 300)
        self.max_body_bytes = _require_int(raw, "max_body_bytes", 1024, 100 * 1024 * 1024)
        self.max_object_bytes = _require_int(raw, "max_object_bytes", 1024, 1024 * 1024 * 1024)
        self.operation_timeout_seconds = _require_int(raw, "operation_timeout_seconds", 1, 86400)

        # ---- Slice 3 sync config -----------------------------------------
        sync_cfg = _validate_sync_config(raw)
        self.sync_page_size = sync_cfg["page_size"]
        self.sync_max_pages = sync_cfg["max_pages"]
        self.sync_max_response_bytes = sync_cfg["max_response_bytes"]
        self.sync_max_attempts = sync_cfg["max_attempts"]
        self.sync_retry_base_seconds = sync_cfg["retry_base_seconds"]
        self.sync_retry_max_seconds = sync_cfg["retry_max_seconds"]
        self.sync_applications = sync_cfg["applications"]

        # Phase G1 Harbor inventory config.
        self.harbor_inventory_enabled = sync_cfg["harbor_inventory"]["enabled"]
        self.harbor_inventory_max_projects = sync_cfg["harbor_inventory"]["max_projects"]
        self.harbor_inventory_max_repositories_per_project = (
            sync_cfg["harbor_inventory"]["max_repositories_per_project"]
        )

        # Precompute target keys.
        gitea_targets: dict[str, dict[str, Any]] = {}
        harbor_targets: dict[str, dict[str, Any]] = {}
        for app in self.sync_applications:
            for gr in app["gitea_repositories"]:
                key = f"gitea:{gr['owner']}/{gr['repository']}"
                gitea_targets[key] = {
                    "owner": gr["owner"],
                    "repository": gr["repository"],
                    "app_slug": app["slug"],
                    "app_display_name": app["display_name"],
                }
            for hr in app["harbor_repositories"]:
                key = f"harbor:{hr['project']}/{hr['repository']}"
                harbor_targets[key] = {
                    "project": hr["project"],
                    "repository": hr["repository"],
                    "web_url": hr.get("web_url", ""),
                    "app_slug": app["slug"],
                    "app_display_name": app["display_name"],
                }
        self.sync_gitea_targets = gitea_targets
        self.sync_harbor_targets = harbor_targets

        # Phase G6: stable deprecated legacy-config surface.  These are
        # read-only counts/status for the migration report and a single generic
        # CLI warning — never URIs, credentials, env var values or raw JSON.
        self.legacy_harbor_repository_count = sum(
            len(app["harbor_repositories"]) for app in self.sync_applications
        )
        self.legacy_evidence_repository_count = 0
        self.legacy_policy_configured = "policy" in raw

        # ---- Phase B trusted upstream config ------------------------------
        # Each allowed_target_repository must be a canonical URI under the
        # fixed Harbor origin (Phase G6 — no longer derived from the legacy
        # sync list, but never authorizes an Artifact on its own).
        self.trusted_upstreams = _validate_trusted_upstreams_config(
            raw, self.harbor_origin,
        )

        # ---- Phase 2: registry user-declared feature gate ----------------
        # Defaults OFF.  The design (trusted-vendor-offline-signature-
        # verification.md §15 阶段 2/3) requires the client-declared repository
        # path contract to stay disabled by default and in every production
        # config until the Phase 3 Worker digest-verification contract is
        # closed.  An absent key is off; only an explicit, reviewed admin
        # change may set it to true (and only after Phase 3 exit).
        self.user_declared_upstreams_enabled = _require_bool(
            raw, "user_declared_upstreams_enabled", False,
        )

        # ---- Phase 1: trusted vendors (offline trust anchors) ------------
        # Public key material is not secret, but the section is still
        # fail-closed.  An empty list disables vendor verification; the
        # fingerprint participates in later verification-record identities.
        self.trusted_vendors = _validate_trusted_vendors_config(raw)
        self.trusted_vendors_config_sha256 = _trusted_vendors_config_sha256(
            self.trusted_vendors
        )

        # ---- Slice 4 evidence config --------------------------------------
        evidence_cfg = _validate_evidence_config(raw, self.harbor_origin)
        self.evidence_enabled = evidence_cfg["enabled"]
        self.evidence_max_referrers_pages = evidence_cfg["max_referrers_pages"]
        self.evidence_max_referrers_per_page = evidence_cfg["max_referrers_per_page"]
        self.evidence_max_manifest_bytes = evidence_cfg["max_manifest_bytes"]
        self.evidence_max_blob_bytes = evidence_cfg["max_blob_bytes"]
        self.evidence_max_total_blob_bytes_per_artifact = evidence_cfg["max_total_blob_bytes_per_artifact"]
        self.evidence_max_evidence_per_artifact = evidence_cfg["max_evidence_per_artifact"]
        self.evidence_allow_cosign_legacy_fallback = evidence_cfg["allow_cosign_legacy_fallback"]
        self.evidence_verifier_timeout_seconds = evidence_cfg["verifier_timeout_seconds"]
        self.evidence_oci_repositories = evidence_cfg["oci_repositories"]
        self.evidence_harbor_registry = evidence_cfg["harbor_registry"]
        self.evidence_crl_signer_identities = frozenset(
            evidence_cfg["crl_signer_identities"]
        )
        self.evidence_vendor_cosign_timeout_seconds = evidence_cfg[
            "vendor_cosign_timeout_seconds"
        ]
        self.legacy_evidence_repository_count = len(
            self.evidence_oci_repositories
        )

        # ---- Slice 5 operations config ------------------------------------
        ops_cfg = _validate_operations_config(raw, self.sync_applications)
        self.ops_enabled = ops_cfg["enabled"]
        self.ops_worker_id = ops_cfg["worker_id"]
        self.ops_lease_seconds = ops_cfg["lease_seconds"]
        self.ops_heartbeat_interval_seconds = ops_cfg["heartbeat_interval_seconds"]
        self.ops_stale_running_after_seconds = ops_cfg["stale_running_after_seconds"]
        self.ops_max_attempts = ops_cfg["max_attempts"]
        self.ops_max_events_per_operation = ops_cfg["max_events_per_operation"]
        self.ops_max_event_message_bytes = ops_cfg["max_event_message_bytes"]
        self.ops_max_result_json_bytes = ops_cfg["max_result_json_bytes"]
        self.ops_tool_timeout_seconds = ops_cfg["tool_timeout_seconds"]
        self.ops_tool_output_max_bytes = ops_cfg["tool_output_max_bytes"]
        self.ops_allow_tool_operations = ops_cfg["allow_tool_operations"]
        self.ops_allowed_operation_types = ops_cfg["allowed_operation_types"]
        self.ops_gitea_dispatch_enabled = ops_cfg["gitea_dispatch"]["enabled"]
        self.ops_gitea_dispatch_timeout_seconds = ops_cfg["gitea_dispatch"]["timeout_seconds"]
        self.ops_gitea_dispatch_repositories = ops_cfg["gitea_dispatch"]["repositories"]

        # ---- Slice 6 signing config ----------------------------------------
        self.ops_signing_enabled = ops_cfg["signing"]["enabled"]
        self.ops_signing_signer_id = ops_cfg["signing"]["signer_id"]
        self.ops_signing_timeout_seconds = ops_cfg["signing"]["timeout_seconds"]
        self.ops_signing_max_request_bytes = ops_cfg["signing"]["max_request_bytes"]
        self.ops_signing_max_response_bytes = ops_cfg["signing"]["max_response_bytes"]
        self.ops_signing_require_verified_before_signing = ops_cfg["signing"]["require_verified_before_signing"]

        # ---- Artifact Evidence Batch Completion ---------------------------
        self.ops_artifact_evidence_batches_enabled = ops_cfg[
            "artifact_evidence_batches"]["enabled"]
        self.ops_artifact_evidence_batches_max_active_child_operations = ops_cfg[
            "artifact_evidence_batches"]["max_active_child_operations"]
        # ---- Phase F policy config ------------------------------------------
        policy_cfg = _validate_policy_config(raw)
        self.policy_bundle_id = policy_cfg["bundle_id"]
        self.policy_mode = policy_cfg["mode"]
        self.policy_rules = policy_cfg["rules"]

        # ---- environment variables (sensitive) ---------------------------
        self.admin_token = os.environ.get("CRL_ADMIN_TOKEN", "")
        self.gitea_read_token = os.environ.get("GITEA_READ_TOKEN", "")
        self.gitea_dispatch_token = os.environ.get("GITEA_DISPATCH_TOKEN", "")
        self.harbor_username = os.environ.get("HARBOR_USERNAME", "")
        self.harbor_password = os.environ.get("HARBOR_PASSWORD", "")
        self.signer_token = os.environ.get("CRL_SIGNER_TOKEN", "")
        self.verifier_token = os.environ.get("CRL_VERIFIER_TOKEN", "")
        self.trivy_server_token = os.environ.get("TRIVY_SERVER_TOKEN", "")

        # Slice 4 OCI registry credentials.
        self.oci_registry_username = os.environ.get("OCI_REGISTRY_USERNAME", "")
        self.oci_registry_password = os.environ.get("OCI_REGISTRY_PASSWORD", "")
        self.oci_registry_bearer_token = os.environ.get("OCI_REGISTRY_BEARER_TOKEN", "")
        self.crl_verifier_token_env = os.environ.get("CRL_VERIFIER_TOKEN", "")

    @property
    def db_path(self) -> str:
        """Path to the SQLite database file inside data_dir."""
        return str(Path(self.data_dir) / "crl.db")

    @property
    def objects_dir(self) -> str:
        """Path to the content-addressed object store."""
        return str(Path(self.data_dir) / "objects")

    @property
    def sync_lock_path(self) -> str:
        """Path to the sync file lock."""
        return str(Path(self.data_dir) / "sync.lock")

    @property
    def evidence_lock_path(self) -> str:
        """Path to the evidence discovery file lock."""
        return str(Path(self.data_dir) / "evidence.lock")

    @property
    def worker_lock_path(self) -> str:
        """Path to the worker file lock."""
        return str(Path(self.data_dir) / "worker.lock")

    @property
    def gitea_origin(self) -> str:
        """Gitea origin for external link validation."""
        return _build_gitea_origin(self.gitea_base_url)

    @property
    def harbor_origin(self) -> str:
        """Harbor origin for external link validation."""
        return _build_harbor_origin(self.harbor_base_url)

    @property
    def evidence_vendor_registry_authority(self) -> str:
        """Host[:port] authority of the server-fixed Harbor origin.

        The offline vendor verification adapter (crl.vendor_verifier) only
        ever verifies against this exact authority (design §5.4).
        """
        parsed = urlsplit(self.harbor_origin)
        authority = f"{parsed.hostname}"
        if parsed.port is not None:
            authority += f":{parsed.port}"
        return authority

    def get_oci_repo_config(self, registry_origin: str, repository: str) -> dict[str, Any] | None:
        """Return the OCI repository config entry for a given origin/repository pair."""
        for entry in self.evidence_oci_repositories:
            if entry["registry_origin"] == registry_origin and entry["repository"] == repository:
                return entry
        return None

    def ops_operation_type_allowed(self, operation_type: str) -> bool:
        """Check if an operation type is currently allowed."""
        if not self.ops_enabled:
            return False
        return operation_type in self.ops_allowed_operation_types

    def policy_bundle(self) -> dict[str, Any]:
        """Return the validated policy bundle as a plain dict.

        Phase F: the bundle is declarative and contains no secrets.  It is
        used by the read-only Policy Engine to compute decisions.
        """
        return {
            "bundle_id": self.policy_bundle_id,
            "mode": self.policy_mode,
            "rules": self.policy_rules,
        }

    def policy_bundle_digest(self) -> str:
        """SHA-256 over the canonical policy bundle payload."""
        from .policy import policy_bundle_digest

        return policy_bundle_digest(
            self.policy_bundle_id, self.policy_mode, self.policy_rules
        )

    def ops_observation_config_digest(self) -> str:
        """SHA-256 over the non-secret settings that shape a Phase D Observation.

        Phase D records this digest on each generated evidence row so the
        exact scanner configuration that produced an Observation is reusable.
        Phase G6-R8: the digest expresses SCAN CONFIGURATION, not an
        authorization snapshot — it includes the fixed Harbor Origin, the
        fixed registry template's non-secret projection (never env-name values)
        and the tool settings, and it deliberately EXCLUDES the deprecated
        ``sync.applications[].harbor_repositories`` allowlist (editing that
        read-only sync list must never invalidate managed Artifact Observation
        sets).  Credentials never enter the digest.
        """
        import hashlib
        import json as _json

        payload = {
            "harbor_origin": self.harbor_origin,
            "harbor_base_url": self.harbor_base_url,
            "trivy_server_url": self.trivy_server_url,
            "tool_timeout_seconds": self.ops_tool_timeout_seconds,
            "tool_output_max_bytes": self.ops_tool_output_max_bytes,
        }
        tpl = self.evidence_harbor_registry
        if tpl is not None:
            payload["registry_template"] = {
                "registry_base_url": tpl["registry_base_url"],
                "registry_origin": tpl["registry_origin"],
                "allow_http": tpl["allow_http"],
                "auth_type": tpl["auth_type"],
            }
        raw = _json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def ops_signing_allowed(self) -> bool:
        """Retained compatibility query; sign-evidence is retired."""
        return False

    def ops_crl_observation_attestation_allowed(self) -> bool:
        """Check if attest-crl-observation is allowed and signing is enabled.

        Phase E: attest-crl-observation calls the independent Signer, so it is
        only creatable when the signing section is enabled.  It does not
        require allow_tool_operations (no local tool subprocess).
        """
        if not self.ops_enabled:
            return False
        if "attest-crl-observation" not in self.ops_allowed_operation_types:
            return False
        return self.ops_signing_enabled

    def ops_artifact_evidence_batches_allowed(self) -> bool:
        """Check if Artifact Evidence Batch Operations may be created.

        The batch feature is gated twice: the ``operations.artifact_evidence_
        batches.enabled`` flag AND the explicit parent Operation type in
        ``allowed_operation_types`` (the config validator already requires
        both when enabled; this method is the runtime guard for the API and
        the Worker).
        """
        if not self.ops_enabled:
            return False
        if not self.ops_artifact_evidence_batches_enabled:
            return False
        return (
            "complete-artifact-evidence-batch"
            in self.ops_allowed_operation_types
        )

    def ops_refresh_crl_evidence_gate_open(self) -> bool:
        """True when ``refresh-crl-evidence`` can plan its fixed four Steps.

        Refresh regenerates every CRL Observation and then attests + verifies,
        so it requires the tool Operations AND signing to be fully open;
        otherwise the whole batch preview is blocked and can never be a
        half-finished "force refresh" (design §11).
        """
        return (
            self.ops_allow_tool_operations
            and self.ops_signing_enabled
            and all(
                ot in self.ops_allowed_operation_types
                for ot in (
                    "generate-artifact-sbom",
                    "scan-artifact-vulnerabilities",
                    "attest-crl-observation",
                )
            )
        )

    def ops_gitea_dispatch_repo_for(
        self, owner: str, repository: str
    ) -> dict[str, Any] | None:
        """Return the Gitea dispatch config entry for an owner/repository pair."""
        if not self.ops_gitea_dispatch_enabled:
            return None
        for entry in self.ops_gitea_dispatch_repositories:
            if entry["owner"] == owner and entry["repository"] == repository:
                return entry
        return None

    def oci_repository_allowlist(self) -> set[str]:
        """Return the configured allowlist of canonical OCI repository URIs.

        Phase G6 deprecation: this projection of the legacy
        ``sync.applications[].harbor_repositories`` list is retained only for
        the read-only migration report and backward-compatible reporting.  It
        is no longer an authorization boundary for Operations, Evidence,
        trusted-build or Policy — production authorization comes exclusively
        from the current effective managed Harbor Project scope in SQLite.
        """
        from .shared import oci_repository_uri

        allowed: set[str] = set()
        for target in self.sync_harbor_targets.values():
            allowed.add(
                oci_repository_uri(
                    self.harbor_base_url,
                    f"{target['project']}/{target['repository']}",
                )
            )
        return allowed

    def legacy_config_deprecated_status(self) -> dict[str, Any]:
        """Return a stable, sanitized deprecated-config status snapshot.

        Safe to expose to the CLI / UI: only non-sensitive counts and flags,
        never URIs, credentials, environment variable values or raw JSON.
        """
        return {
            "deprecated": {
                "harborRepositoryCount": self.legacy_harbor_repository_count,
                "evidenceRepositoryCount": self.legacy_evidence_repository_count,
                "topLevelPolicyConfigured": self.legacy_policy_configured,
            },
            "message": (
                "sync.applications[].harbor_repositories and "
                "evidence.oci_repositories are deprecated; migrate to the "
                "managed Harbor Project scope and the fixed "
                "evidence.harbor_registry template"
            ),
        }

    def trusted_upstream_by_id(self, policy_id: str) -> dict[str, Any] | None:
        """Return the trusted upstream entry whose id equals *policy_id*.

        The id is the only client-supplied selector — it resolves to a
        server-fixed upstream identity.  Unknown ids return None; the caller
        must treat that as a configuration error, never as "verify against
        anything".
        """
        for entry in self.trusted_upstreams:
            if entry["id"] == policy_id:
                return entry
        return None

    def trusted_upstreams_for_repository(
        self, repository_uri: str
    ) -> list[dict[str, Any]]:
        """Return trusted upstream entries that allow *repository_uri*.

        Only exact canonical matches count — a substring or prefix match never
        selects an upstream.  This method keeps the legacy fixed-only selector
        semantics: a ``user-declared`` (registry-level) entry is never returned
        here.  The Phase 2 eligibility contract uses
        ``trusted_upstream_options_for_repository`` instead, which adds
        user-declared entries only when the feature gate is enabled.
        """
        return [
            entry for entry in self.trusted_upstreams
            if entry.get("mode") == "fixed"
            and repository_uri in entry["allowed_target_repositories"]
        ]

    def trusted_upstream_declared_mode_enabled(self) -> bool:
        """True when the registry-level user-declared path contract is open.

        Phase 2: the eligibility options, the POST ``repositoryPath`` contract
        and the UI input path become selectable/editable when this is true,
        while the Worker (Phase 3 digest verification) still fails closed.
        Defaults to False and MUST remain off in every production config until
        the Phase 3 exit gate is closed (trusted-vendor-offline-signature-
        verification.md §15 阶段 2/3).
        """
        return self.user_declared_upstreams_enabled

    def trusted_upstream_options_for_repository(
        self, repository_uri: str,
    ) -> list[dict[str, Any]]:
        """Return the upstream entries selectable for *repository_uri*.

        This is the eligibility contract's selector source (design §7.1):

        - fixed entries: exact ``allowed_target_repositories`` hit (unchanged
          legacy semantics);
        - user-declared entries: only when the Phase 2 feature gate is enabled
          AND the optional targets list is empty or exactly contains the
          repository (the targets list is a pure range-narrower, never an
          authorization expansion).

        When the gate is off this returns exactly the legacy fixed-only set —
        a registry-level entry can never widen today's scope (Phase 1 guard).
        """
        if self.trusted_upstream_declared_mode_enabled():
            selected: list[dict[str, Any]] = []
            for entry in self.trusted_upstreams:
                if entry.get("mode") == "fixed":
                    if repository_uri in entry["allowed_target_repositories"]:
                        selected.append(entry)
                    continue
                targets = entry.get("allowed_target_repositories", [])
                if not targets or repository_uri in targets:
                    selected.append(entry)
            return selected
        return self.trusted_upstreams_for_repository(repository_uri)

    def trusted_upstream_base_url(self, entry: dict[str, Any]) -> str:
        """Build the fixed base URL for a trusted upstream registry.

        The scheme is server-fixed: ``https`` unless ``allow_http`` is set in
        the config (loopback PoC registries).  The client can never influence
        the URL, headers or credentials.
        """
        scheme = "http" if entry.get("allow_http") else "https"
        return f"{scheme}://{entry['registry']}"

    def local_registry_origin_for_repository(
        self, repository_uri: str,
    ) -> str | None:
        """Return the local registry origin for one Artifact Repository URI.

        v1 has a single fixed Harbor origin: the equivalent U1 resolver returns
        that origin only on an exact authority match, else ``None`` (the
        callers then treat the inference as unavailable).  This is
        byte-for-byte equivalent to the legacy direct authority gate inside
        ``infer_upstream_repository_default``.
        """
        return resolve_fixed_harbor_origin(repository_uri, self.harbor_origin)

    def configured_source_origins(self) -> dict[str, str]:
        """Opaque server-configured source-to-origin mapping.

        Used by the read API for external-link compatibility validation: keys
        are the provider namespace values persisted in the ``repositories`` /
        ``build_runs`` projection, values are the exact configured Origins.
        Core never branches on ``provider == 'gitea'`` / ``'harbor'`` equality
        for external-link trust — it looks the namespace up in this fixed
        mapping (P1-D invariant).
        """
        mapping: dict[str, str] = {}
        if self.gitea_origin:
            mapping["gitea"] = self.gitea_origin
        if self.harbor_origin:
            mapping["harbor"] = self.harbor_origin
        return mapping

    def resolve_oci_credentials(self, entry: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
        """Resolve username, password, bearer_token for an OCI repo config entry."""
        auth_type = entry["auth_type"]
        username: str | None = None
        password: str | None = None
        bearer: str | None = None

        if auth_type == "basic":
            username = os.environ.get(entry["username_env"], "")
            password = os.environ.get(entry["password_env"], "")
            if not username:
                # Fall back to Harbor creds.
                username = self.harbor_username
                password = self.harbor_password
        elif auth_type == "bearer_static_env":
            bearer = os.environ.get(entry["token_env"], "")
            if not bearer:
                bearer = self.oci_registry_bearer_token
        elif auth_type == "none":
            pass

        return username, password, bearer


_MAX_STARTUP_CONFIG_BYTES = 134217728


def load_startup_config(path: str | None) -> tuple[Any, str, dict[str, Any]]:
    """Read the config file exactly once, bounded, and classify it.

    Returns ``(config, raw_config_sha256, raw_document)`` where ``config`` is
    either the legacy :class:`~crl.config.Config` or an immutable
    :class:`~crl.config_v2.ValidatedConfigDocument`, and ``raw_document`` is
    the same parsed JSON object the classification consumed.  Every consumer
    (API, Worker, mounted ``/scope`` console) shares this one read; none
    re-reads or re-validates.  The SHA-256 is over exactly the bytes read and
    is the DSR-2 bootstrap raw-config witness for configuration v2 documents.
    """
    from .config_v2 import (
        ConfigV2Error,
        detect_config_version,
        validate_and_build_config_v2,
    )

    if path is None:
        path = os.environ.get("CRL_CONFIG", "config.json")
    try:
        with open(path, "rb") as fh:
            data = fh.read(_MAX_STARTUP_CONFIG_BYTES + 1)
    except OSError:
        raise ConfigError("config file not found or unreadable") from None
    if len(data) > _MAX_STARTUP_CONFIG_BYTES:
        raise ConfigError("config file exceeds the startup size bound")
    raw_sha = hashlib.sha256(data).hexdigest()
    try:
        text = data.decode("utf-8")
        raw = json.loads(text)
    except (UnicodeDecodeError, ValueError):
        raise ConfigError("config is not valid UTF-8 JSON") from None
    try:
        kind = detect_config_version(raw)
    except ConfigV2Error as exc:
        raise ConfigError(str(exc)) from None
    if kind == "v2":
        try:
            doc = validate_and_build_config_v2(raw)
        except ConfigV2Error as exc:
            raise ConfigError(str(exc)) from None
        return doc, raw_sha, raw
    return Config.from_raw_document(path, raw), raw_sha, raw


def load_config(config_path: str | None = None) -> Config:
    """Load and validate configuration.

    Returns a Config instance or raises ConfigError on any validation failure.
    """
    return Config(config_path)


# Re-export signing predicate constants for other modules.
SIGNER_REQUIRED_PREDICATES = _SIGNER_REQUIRED_PREDICATES
SIGNER_PREDICATE_TO_NAME = _SIGNER_PREDICATE_TO_NAME
SIGNER_PREDICATE_TO_TYPE = _SIGNER_PREDICATE_TO_TYPE
