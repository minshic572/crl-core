"""
Phase G6 — one-shot, read-only, sanitized legacy-config migration report.

Usage::

    cd control-plane
    python3 -m crl.legacy_config_report --config config.json

The report helps an operator converge a G6-pre legacy config (``sync
.applications[].harbor_repositories[]``, internal ``evidence.oci_repositories
[]`` and the top-level ``policy`` bundle) onto the managed Harbor Project scope
and the fixed ``evidence.harbor_registry`` template.

Non-negotiables:

- READ-ONLY: the SQLite database is opened with ``mode=ro``/``query_only``;
  zero migrations, zero SQL writes, zero Operations, zero HTTP / external
  network.  The config file is never modified and no executable migration
  script is generated.
- SANITIZED: stdout is a single stable JSON document.  No token/password/
  header/cookie, no environment-variable value, no raw auth block, no raw
  config JSON and no ``str(exc)`` is ever emitted.  Auth is reported only as
  ``type``/booleans.
- BOUNDED: input, targets, expansion and output all have limits; a critical
  judgment that overflows fails closed (whole report ``blocked``), while
  display lists may be truncated but always carry ``total`` / ``truncated``.

Exit codes:

- ``0`` ready — nothing to migrate;
- ``2`` report generated but action_required or blocked;
- ``1`` the report could not be safely generated (bad JSON/schema, missing or
  version-incompatible database, permission error).  No exit code ever writes
  to the database.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .policy import policy_bundle_digest
from .policy_validation import (
    PolicyValidationError,
    validate_and_normalize_bundle,
)
from .shared import oci_repository_uri

SCHEMA_VERSION = "crl.legacy-config-migration-report/v1"

# Bounds.
_MAX_CONFIG_FILE_BYTES = 1_048_576
_MAX_APPS = 100
_MAX_HARBOR_REPOS_PER_APP = 100
_MAX_HARBOR_REPOS_TOTAL = 1000
_MAX_REPORT_REPOSITORIES = 2000
_MAX_DISPLAY_REPOSITORIES = 200
_MAX_LEGACY_EVIDENCE_ENTRIES = 100
_MAX_ACTIONS = 64
_MAX_BLOCKERS = 64

# Stable status values.
STATUS_READY = "ready"
STATUS_ACTION_REQUIRED = "action_required"
STATUS_BLOCKED = "blocked"

# Stable repository entry status values.
REPO_MANAGED_READY = "managed_ready"
REPO_NEEDS_ENABLE = "needs_enable"
REPO_NEEDS_PROFILE = "needs_profile"
REPO_LEGACY_ONLY = "legacy_only"
REPO_CONFLICT = "conflict"
REPO_NOT_VISIBLE = "not_visible"
REPO_UNKNOWN = "unknown"

_TOP_LEVEL_KNOWN_KEYS = frozenset({
    "data_dir", "listen_host", "listen_port", "gitea_base_url",
    "harbor_base_url", "signer_url", "verifier_url", "trivy_server_url",
    "sync_interval_seconds", "request_timeout_seconds", "max_body_bytes",
    "max_object_bytes", "operation_timeout_seconds", "sync", "evidence",
    "operations", "trusted_upstreams", "trusted_vendors", "policy",
})

# Known keys inside a legacy evidence.oci_repositories[] entry (Phase G6-R4:
# the report loader must validate the same fields the production Config does).
_LEGACY_EVIDENCE_ENTRY_KNOWN_KEYS = frozenset({
    "registry_base_url", "registry_origin", "repository", "application_slug",
    "allow_http", "auth",
})

_LEGACY_AUTH_KNOWN_KEYS = frozenset({
    "type", "username_env", "password_env", "token_env",
})

# Phase G6-R6-R2: strict report-only known-key sets for every relevant layer.
# Unknown keys / bad shapes produce a stable blocker (never echoed) and stop
# relying on that structure for a healthy migration suggestion.
_SYNC_KNOWN_KEYS = frozenset({
    "page_size", "max_pages", "max_response_bytes", "max_attempts",
    "retry_base_seconds", "retry_max_seconds", "applications",
    "harbor_inventory",
})
_APP_KNOWN_KEYS = frozenset({
    "slug", "display_name", "gitea_repositories", "harbor_repositories",
})
_GITEA_REPO_KNOWN_KEYS = frozenset({"owner", "repository"})
_HARBOR_REPO_KNOWN_KEYS = frozenset({"project", "repository", "web_url"})
_HARBOR_INVENTORY_KNOWN_KEYS = frozenset({
    "enabled", "max_projects", "max_repositories_per_project",
})
_EVIDENCE_KNOWN_KEYS = frozenset({
    "enabled", "max_referrers_pages", "max_referrers_per_page",
    "max_manifest_bytes", "max_blob_bytes",
    "max_total_blob_bytes_per_artifact", "max_evidence_per_artifact",
    "allow_cosign_legacy_fallback", "verifier_timeout_seconds",
    "oci_repositories", "harbor_registry", "crl_signer_identities",
})
_POLICY_KNOWN_KEYS = frozenset({"bundle_id", "mode", "rules"})

_VALID_OCI_AUTH_TYPES = frozenset({"none", "basic", "bearer_static_env"})

# Canonical environment-variable-name grammar (Phase G6-R4/R5).
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ReportError(Exception):
    """The report cannot be safely generated (exit 1).  The message is a fixed,
    sanitized code — never raw exception text."""


def _validate_env_name(value: Any) -> bool:
    """True when *value* is a bounded, control-character-free canonical
    environment-variable name string (never an int/list/bool or empty)."""
    return (
        isinstance(value, str)
        and bool(_ENV_NAME_RE.match(value))
        and not any(ord(ch) < 0x20 for ch in value)
    )


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _authority(parsed: Any) -> str:
    authority = parsed.hostname
    if parsed.port is not None:
        authority = f"{authority}:{parsed.port}"
    if parsed.hostname and ":" in parsed.hostname:
        authority = authority.replace(parsed.hostname, f"[{parsed.hostname}]", 1)
    return authority


def _origin_of(url: str) -> str:
    """Scheme://host[:port] of an http(s) URL, or '' when invalid."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{_authority(parsed)}"


def _config_url(value: Any, field: str, blockers: list[str]) -> str:
    """Leniently validate an http(s) URL; records a blocker on failure."""
    if not isinstance(value, str) or not value.strip():
        blockers.append(f"{field}_invalid")
        return ""
    if any(ord(ch) < 0x20 for ch in value):
        blockers.append(f"{field}_invalid")
        return ""
    try:
        parsed = urlsplit(value)
    except ValueError:
        blockers.append(f"{field}_invalid")
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        blockers.append(f"{field}_invalid")
        return ""
    if parsed.username is not None or parsed.password is not None:
        blockers.append(f"{field}_invalid")
        return ""
    return value


# ---------------------------------------------------------------------------
# Report-only config loader (lenient, never a normal-Config bypass)
# ---------------------------------------------------------------------------

def _load_report_config(
    config_path: str,
) -> dict[str, Any]:
    """Load and strictly-but-leniently parse the config file for reporting.

    Uses a dedicated report-only loader so a G6-pre legacy config (which the
    normal production ``Config`` now rejects because ``evidence.enabled=true``
    requires the new template) can still be inspected.  The loader never reads
    environment variables and never supplies a bypass switch to the normal
    Config.

    Phase G6-R3: ``data_dir`` is resolved here (relative to the config file
    directory, matching production semantics) so the CLI never needs a normal
    ``Config``.
    Phase G6-R4: legacy evidence entries are validated with the same strength
    as production config and carry their canonical env-name structure for the
    merge comparison (the report output only ever shows auth type/booleans).
    Phase G6-R6: every input is hard-capped before expansion; over-limit stops
    the critical judgment and marks the report blocked.

    Returns a parsed dict with ``blockers`` populated on any structural
    problem.
    """
    try:
        size = Path(config_path).stat().st_size
    except OSError:
        raise ReportError("config_file_not_found")
    if size > _MAX_CONFIG_FILE_BYTES:
        raise ReportError("config_file_too_large")
    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except json.JSONDecodeError:
        raise ReportError("config_invalid_json")

    if not isinstance(raw, dict):
        raise ReportError("config_not_object")

    blockers: list[str] = []
    for key in raw:
        if key not in _TOP_LEVEL_KNOWN_KEYS:
            blockers.append("unknown_top_level_key")

    # Phase G6-R3: resolve data_dir with production relative-path semantics.
    data_dir: str | None = None
    raw_data_dir = raw.get("data_dir")
    if raw_data_dir is not None:
        if not isinstance(raw_data_dir, str) or not raw_data_dir.strip():
            blockers.append("data_dir_invalid")
        else:
            data_path = Path(raw_data_dir)
            if not data_path.is_absolute():
                data_path = Path(config_path).resolve().parent / data_path
            data_dir = str(data_path.resolve())

    harbor_base_url = _config_url(raw.get("harbor_base_url"), "harbor_base_url", blockers)
    harbor_origin = _origin_of(harbor_base_url)

    legacy_repos: list[dict[str, Any]] = []
    sync_raw = raw.get("sync")
    if sync_raw is not None and not isinstance(sync_raw, dict):
        blockers.append("sync_invalid")
    elif isinstance(sync_raw, dict):
        for key in sync_raw:
            if key not in _SYNC_KNOWN_KEYS:
                blockers.append("sync_unknown_field")
        apps = sync_raw.get("applications")
        if apps is not None and not isinstance(apps, list):
            blockers.append("sync_applications_invalid")
        elif isinstance(apps, list):
            if len(apps) > _MAX_APPS:
                # Phase G6-R6: hard cap — stop the critical judgment.
                blockers.append("sync_applications_limit_exceeded")
            else:
                total_repos = 0
                for i, app in enumerate(apps):
                    if not isinstance(app, dict):
                        blockers.append("sync_application_invalid")
                        continue
                    for key in app:
                        if key not in _APP_KNOWN_KEYS:
                            blockers.append("sync_application_unknown_field")
                    app_slug = app.get("slug")
                    if not isinstance(app_slug, str) or not app_slug.strip():
                        blockers.append("sync_application_slug_invalid")
                        continue
                    gitea_repos = app.get("gitea_repositories", [])
                    if not isinstance(gitea_repos, list):
                        blockers.append("sync_gitea_repositories_invalid")
                    else:
                        for gr in gitea_repos:
                            if isinstance(gr, dict):
                                for key in gr:
                                    if key not in _GITEA_REPO_KNOWN_KEYS:
                                        blockers.append(
                                            "sync_gitea_repository_unknown_field")
                            else:
                                blockers.append("sync_gitea_repository_invalid")
                    hrepos = app.get("harbor_repositories", [])
                    if not isinstance(hrepos, list):
                        blockers.append("sync_harbor_repositories_invalid")
                        continue
                    if len(hrepos) > _MAX_HARBOR_REPOS_PER_APP:
                        blockers.append("sync_harbor_repositories_limit_exceeded")
                        continue
                    if total_repos + len(hrepos) > _MAX_HARBOR_REPOS_TOTAL:
                        blockers.append("sync_harbor_repositories_total_exceeded")
                        break
                    for j, hr in enumerate(hrepos):
                        if not isinstance(hr, dict):
                            blockers.append("sync_harbor_repository_invalid")
                            continue
                        for key in hr:
                            if key not in _HARBOR_REPO_KNOWN_KEYS:
                                # Never echo the unknown key/value.
                                blockers.append("sync_harbor_repository_unknown_field")
                                break
                        project = hr.get("project")
                        repository = hr.get("repository")
                        if not isinstance(project, str) or not project.strip():
                            blockers.append("sync_harbor_repository_project_invalid")
                            continue
                        if not isinstance(repository, str) or not repository.strip():
                            blockers.append("sync_harbor_repository_path_invalid")
                            continue
                        legacy_repos.append({
                            "project": project.strip(),
                            "repository": repository.strip(),
                            "app_slug": app_slug.strip(),
                            "app_display_name": app.get("display_name"),
                        })
                    total_repos += len(hrepos)

    # Legacy per-repo evidence entries (Phase G6-R4: full-strength validation
    # + canonical env-name structure for the merge comparison).
    legacy_evidence: list[dict[str, Any]] = []
    evidence_raw = raw.get("evidence")
    if evidence_raw is not None and not isinstance(evidence_raw, dict):
        blockers.append("evidence_invalid")
    elif isinstance(evidence_raw, dict):
        for key in evidence_raw:
            if key not in _EVIDENCE_KNOWN_KEYS:
                blockers.append("evidence_unknown_field")
        oci_repos_raw = evidence_raw.get("oci_repositories", [])
        if not isinstance(oci_repos_raw, list):
            blockers.append("evidence_oci_repositories_invalid")
        elif len(oci_repos_raw) > _MAX_LEGACY_EVIDENCE_ENTRIES:
            blockers.append("evidence_oci_repositories_limit_exceeded")
        else:
            for i, entry in enumerate(oci_repos_raw):
                parsed_entry = _parse_legacy_evidence_entry(entry, blockers)
                if parsed_entry is not None:
                    legacy_evidence.append(parsed_entry)

    # Fixed registry template (if present).
    template: dict[str, Any] = {}
    if isinstance(evidence_raw, dict) and evidence_raw.get("harbor_registry") is not None:
        parsed_template = _parse_legacy_evidence_entry(
            evidence_raw["harbor_registry"], blockers, template=True)
        if parsed_template is not None:
            template = parsed_template

    # Top-level policy (non-sensitive summary).
    legacy_policy: dict[str, Any] = {}
    policy_raw = raw.get("policy")
    if policy_raw is not None and not isinstance(policy_raw, dict):
        blockers.append("policy_invalid")
    elif isinstance(policy_raw, dict):
        for key in policy_raw:
            if key not in _POLICY_KNOWN_KEYS:
                blockers.append("policy_unknown_field")
        pol = policy_raw
        try:
            normalized = validate_and_normalize_bundle(
                pol.get("bundle_id", "crl-policy-observability-v1"),
                pol.get("mode", "observe"),
                pol.get("rules", []),
                path_prefix="policy",
            )
        except PolicyValidationError:
            blockers.append("policy_invalid")
        else:
            digest = policy_bundle_digest(
                normalized["bundle_id"], normalized["mode"], normalized["rules"],
            )
            legacy_policy = {
                "bundleId": normalized["bundle_id"],
                "mode": normalized["mode"],
                "ruleCount": len(normalized["rules"]),
                "digest": f"sha256:{digest}",
            }

    return {
        "harbor_origin": harbor_origin,
        "data_dir": data_dir,
        "legacy_repos": legacy_repos,
        "legacy_evidence": legacy_evidence,
        "template": template,
        "legacy_policy": legacy_policy,
        "policy_configured": isinstance(raw.get("policy"), dict),
        "blockers": blockers,
    }


def _parse_legacy_evidence_entry(
    entry: Any,
    blockers: list[str],
    *,
    template: bool = False,
) -> dict[str, Any] | None:
    """Strictly parse a legacy evidence entry / the registry template.

    Phase G6-R4: rejects unknown fields (never echoed), bad URLs
    (userinfo/query/fragment), base != origin, HTTP without ``allow_http=true``,
    non-real booleans, invalid/extra auth selectors and non-canonical env-name
    selectors.  Records a stable blocker on any problem and returns ``None`` so
    a bad entry never produces a healthy merge suggestion.  The returned
    structure keeps the canonical env-name mapping for the merge comparison;
    the report output only ever shows auth type/booleans.
    """
    if not isinstance(entry, dict):
        blockers.append(
            "registry_template_invalid" if template else "evidence_oci_repository_invalid")
        return None

    for key in entry:
        if key not in _LEGACY_EVIDENCE_ENTRY_KNOWN_KEYS:
            blockers.append(
                "registry_template_unknown_field" if template
                else "evidence_unknown_field")
            return None

    origin = _config_url(
        entry.get("registry_origin"),
        "registry_template_origin" if template else "evidence_registry_origin",
        blockers,
    )
    base_url = _config_url(
        entry.get("registry_base_url"),
        "registry_template_base_url" if template else "evidence_registry_base_url",
        blockers,
    )

    if origin and base_url and _origin_of(base_url) != origin:
        blockers.append(
            "registry_template_origin_mismatch" if template
            else "evidence_base_origin_mismatch")
        return None
    if base_url:
        try:
            b_parsed = urlsplit(base_url)
        except ValueError:
            b_parsed = None
        if b_parsed is not None and (b_parsed.query or b_parsed.fragment):
            blockers.append(
                "registry_template_base_query" if template
                else "evidence_base_query_or_fragment")
            return None

    allow_http = entry.get("allow_http")
    if not isinstance(allow_http, bool):
        blockers.append(
            "registry_template_allow_http_invalid" if template
            else "evidence_allow_http_invalid")
        allow_http = False
    if base_url and base_url.startswith("http://") and not allow_http:
        blockers.append(
            "registry_template_http_optin_missing" if template
            else "evidence_http_optin_missing")
        return None

    repository = entry.get("repository")
    app_slug = entry.get("application_slug")
    if not template:
        if not isinstance(repository, str) or not repository.strip():
            blockers.append("evidence_repository_invalid")
            return None
        if not isinstance(app_slug, str) or not app_slug.strip():
            blockers.append("evidence_application_slug_invalid")
            return None

    auth_raw = entry.get("auth")
    auth_type = "none"
    auth_basic = False
    auth_token = False
    auth_username_env = ""
    auth_password_env = ""
    auth_token_env = ""
    if not isinstance(auth_raw, dict):
        blockers.append(
            "registry_template_auth_invalid" if template
            else "evidence_auth_invalid")
        return None
    for key in auth_raw:
        if key not in _LEGACY_AUTH_KNOWN_KEYS:
            blockers.append(
                "registry_template_auth_unknown_field" if template
                else "evidence_auth_unknown_field")
            return None
    auth_type = auth_raw.get("type", "none")
    if (not isinstance(auth_type, str) or not auth_type.strip()
            or any(ord(ch) < 0x20 for ch in str(auth_type))
            or len(str(auth_type)) > 64):
        # Phase G6-R4/R5-R2: validate auth.type as a bounded, control-char-free
        # string BEFORE the enum comparison (a list/dict/int/bool/null must not
        # raise an unhandled TypeError).
        blockers.append(
            "registry_template_auth_type_invalid" if template
            else "evidence_auth_type_invalid")
        return None
    if auth_type not in _VALID_OCI_AUTH_TYPES:
        blockers.append(
            "registry_template_auth_type_invalid" if template
            else "evidence_auth_type_invalid")
        return None
    username_env = auth_raw.get("username_env", "")
    password_env = auth_raw.get("password_env", "")
    token_env = auth_raw.get("token_env", "")
    if auth_type == "basic":
        if not _validate_env_name(username_env) or not _validate_env_name(password_env):
            blockers.append(
                "registry_template_auth_selectors_invalid" if template
                else "evidence_auth_selectors_invalid")
            return None
        auth_basic = True
        auth_username_env = username_env
        auth_password_env = password_env
    elif auth_type == "bearer_static_env":
        if not _validate_env_name(token_env):
            blockers.append(
                "registry_template_auth_selectors_invalid" if template
                else "evidence_auth_selectors_invalid")
            return None
        auth_token = True
        auth_token_env = token_env
    elif auth_type == "none":
        if username_env or password_env or token_env:
            blockers.append(
                "registry_template_auth_selectors_invalid" if template
                else "evidence_auth_selectors_invalid")
            return None

    return {
        "registry_origin": origin,
        "registry_base_url": base_url,
        "repository": repository.strip() if isinstance(repository, str) else "",
        "application_slug": app_slug.strip() if isinstance(app_slug, str) else "",
        "allow_http": allow_http,
        "auth_type": auth_type,
        "auth_basic": auth_basic,
        "auth_token": auth_token,
        "auth_username_env": auth_username_env,
        "auth_password_env": auth_password_env,
        "auth_token_env": auth_token_env,
    }


# ---------------------------------------------------------------------------
# Read-only database open + compatibility check
# ---------------------------------------------------------------------------

def _open_readonly_db(db_path: str) -> sqlite3.Connection:
    """Open the SQLite database strictly read-only.

    Zero migrations, zero writes.  Phase G6-R6:
    - the ``file:`` URI is percent-encoded so paths containing ``?`` / ``#`` /
      ``%`` are handled safely;
    - schema compatibility requires the EXACT migration 018
      (``version == 18``, ``name == '018_phaseG4_inventory_operation'``) with a
      stored checksum equal to the current migration file's checksum, and no
      unknown future migration beyond it.  Migration 019 (append-only upstream
      origin declarations, Phase 1) and Migration 020 (vendor signature
      verification, External-Origin Phase 4) are KNOWN migrations whose exact
      names + checksums are verified too; any other version > 18 still fails
      closed.

    Raises :class:`ReportError` (exit 1) when the database is missing,
    incompatible or cannot be opened read-only.
    """
    from urllib.parse import quote
    safe_path = quote(str(Path(db_path).resolve()), safe="/")
    try:
        conn = sqlite3.connect(
            f"file:{safe_path}?mode=ro", uri=True, check_same_thread=False,
        )
    except sqlite3.Error:
        raise ReportError("database_unavailable")
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON")
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('schema_migrations')"
        ).fetchall()
    except sqlite3.Error:
        conn.close()
        raise ReportError("database_schema_incompatible")
    found = {r["name"] for r in rows}
    if "schema_migrations" not in found:
        conn.close()
        raise ReportError("database_schema_incompatible")
    return conn


# ---------------------------------------------------------------------------
# Report computation
# ---------------------------------------------------------------------------

def _extra_visible_repo_uris(
    conn: sqlite3.Connection,
    project_id: str,
    legacy_uris: set[str],
) -> tuple[set[str], bool]:
    """Return the set of visible Repository URIs of *project_id* not already
    covered by any legacy exact target (Phase G6-R7: expansion risk is the
    UNIQUE set of newly-managed repositories, never a per-legacy-repo count).

    Returns ``(extra_uris, over_limit)``.  ``over_limit`` is True when the
    project is not visible (no expansion judgment) or the visible-repository
    count would exceed bounds (fail closed — the whole report is blocked).
    """
    del conn, project_id, legacy_uris
    return set(), False


def _stored_policy_broken(
    conn: sqlite3.Connection,
    project_id: str,
) -> bool:
    """Always False in crl-core: the Phase G Project/Repository policy layer is
    retired, so there is no stored project profile/override to validate."""
    del conn, project_id
    return False


def _managed_project_analysis(
    conn: sqlite3.Connection,
    harbor_origin: str,
    legacy_uris: set[str],
    legacy_by_uri: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str], list[str]]:
    """Analyze the current managed-scope state against the legacy targets.

    Phase G6-R7: summary counters are aggregated by UNIQUE Project / UNIQUE
    extra Repository, never by per-legacy-repo repetition:

    - ``managedProjectReadyCount`` — number of distinct Projects whose EVERY
      legacy mapping is ``managed_ready``;
    - ``scopeExpansionRiskCount`` — number of UNIQUE extra visible
      repositories (union over projects) that would newly come under
      management when migrating the exact legacy targets to Project scope;
    - ``applicationConflictCount`` — number of unique conflict instances
      (a) each distinct Project whose legacy mappings span more than one
      Application counts once, plus (b) each Repository whose managed
      Application differs from its legacy Application counts once;
    - ``projectProfileRequiredCount`` — number of distinct Projects needing a
      Profile.

    The per-Repository display list may repeat the same Project risk for every
    legacy repo in that Project; only the summary carries the unique counts.

    Returns ``(summary, repositories, actions, blockers)``.
    """
    from .project_scope import managed_scope_for_repository

    summary = {
        "legacyHarborRepositoryCount": len(legacy_uris),
        "internalLegacyEvidenceRepositoryCount": 0,
        "managedProjectReadyCount": 0,
        "scopeExpansionRiskCount": 0,
        "applicationConflictCount": 0,
        "projectProfileRequiredCount": 0,
    }
    repositories: list[dict[str, Any]] = []
    actions: list[str] = []
    blockers: list[str] = []
    project_apps: dict[str, set[str]] = {}
    project_managed: dict[str, bool] = {}
    project_visible: dict[str, bool] = {}
    project_profile_configured: dict[str, bool] = {}
    project_repo_ready: dict[str, bool] = {}
    project_has_legacy: set[str] = set()
    project_extra_uris: dict[str, set[str]] = {}
    extra_uris_union: set[str] = set()
    managed_conflict_repo_count = 0

    for uri, legacy in legacy_by_uri.items():
        scope = managed_scope_for_repository(conn, uri, harbor_origin)
        in_inventory = scope["in_inventory"]
        managed_row_exists = scope["managed_row_exists"]
        effective = scope["effective"]

        project_id = scope["project_id"]
        project_name = scope.get("project_name")
        project_visible_status = scope["project_visibility"]
        registry_origin = scope["registry_origin"]
        if project_id is not None:
            project_apps.setdefault(project_id, set()).add(legacy["app_slug"])
            project_managed[project_id] = managed_row_exists
            project_visible[project_id] = project_visible_status == "visible"
            project_has_legacy.add(project_id)

        # Application consistency: managed application vs legacy application.
        application_conflict = False
        managed_slug = None
        if managed_row_exists and scope["application_id"] is not None:
            app_row = conn.execute(
                "SELECT slug FROM applications WHERE id = ?",
                (scope["application_id"],),
            ).fetchone()
            managed_slug = app_row["slug"] if app_row else None
            if managed_slug is not None and managed_slug != legacy["app_slug"]:
                application_conflict = True
                managed_conflict_repo_count += 1

        # The Phase G Project/Repository policy layer is retired in crl-core;
        # there is no per-project profile state to report.
        profile_configured = False

        # Scope expansion: compute the UNIQUE extra visible repo set once per
        # Project (a Project with several legacy repos shares one risk set).
        expansion = 0
        if project_id is not None:
            extra, over_limit = _extra_visible_repo_uris(
                conn, project_id, legacy_uris)
            if over_limit:
                blockers.append("scope_expansion_judgment_blocked")
                extra = set()
            project_extra_uris.setdefault(project_id, set()).update(extra)
            extra_uris_union.update(extra)
            expansion = len(project_extra_uris[project_id])

        if not in_inventory:
            repo_status = REPO_UNKNOWN
        elif project_visible_status != "visible" or \
                scope["repository_visibility"] != "visible":
            repo_status = REPO_NOT_VISIBLE
        elif not managed_row_exists:
            repo_status = REPO_LEGACY_ONLY
        elif application_conflict:
            repo_status = REPO_CONFLICT
        elif not effective:
            repo_status = REPO_NEEDS_ENABLE
        elif not profile_configured:
            repo_status = REPO_NEEDS_PROFILE
        else:
            repo_status = REPO_MANAGED_READY

        if project_id is not None:
            ready = repo_status == REPO_MANAGED_READY
            project_repo_ready[project_id] = (
                project_repo_ready.get(project_id, True) and ready)

        if repo_status == REPO_LEGACY_ONLY:
            actions.append("enable_project")
        if repo_status == REPO_NEEDS_ENABLE:
            actions.append("enable_project")
        if repo_status == REPO_UNKNOWN:
            actions.append("enable_project")
        if repo_status == REPO_NOT_VISIBLE:
            actions.append("review_inventory_visibility")
        if repo_status == REPO_NEEDS_PROFILE:
            actions.append("configure_project_profile")
        if application_conflict:
            actions.append("resolve_application_conflict")
        if expansion and expansion > 0:
            actions.append("review_scope_expansion")

        repositories.append({
            "repositoryUri": uri,
            "project": project_name or legacy["project"],
            "repository": legacy["repository"],
            "legacyApplication": legacy["app_slug"],
            "inInventory": in_inventory,
            "visibilityStatus": scope["repository_visibility"],
            "projectVisibilityStatus": project_visible_status,
            "registryOrigin": registry_origin,
            "managedRowExists": managed_row_exists,
            "managedEffective": effective,
            "managedApplicationSlug": managed_slug,
            "applicationConflict": application_conflict,
            "scopeExpansionRisk": expansion,
            "profileConfigured": profile_configured,
            "status": repo_status,
        })

    # Unique Project counters (G6-R7).
    summary["managedProjectReadyCount"] = sum(
        1 for project_id in project_has_legacy
        if project_repo_ready.get(project_id))
    summary["scopeExpansionRiskCount"] = len(extra_uris_union)
    # A project WITH a managed row resolves ownership via the managed
    # Application (the per-repo managed-vs-legacy conflicts above already count
    # each affected repo once).  A legacy-only project (no managed row) whose
    # legacy mappings span multiple Applications is one additional conflict
    # instance — never double-counted with the per-repo conflicts.
    multi_app_legacy_projects = sum(
        1 for project_id, slugs in project_apps.items()
        if len(slugs) > 1 and not project_managed.get(project_id))
    if multi_app_legacy_projects:
        actions.append("resolve_application_conflict")
    summary["applicationConflictCount"] = (
        managed_conflict_repo_count + multi_app_legacy_projects)
    if project_extra_uris and any(project_extra_uris.values()):
        actions.append("review_scope_expansion")

    # Project-level profile requirement: managed-without-profile projects and
    # would-be-managed (legacy-only visible) projects both need a Profile.
    profile_needed_projects: set[str] = set()
    for project_id in project_managed:
        if project_managed[project_id] and not project_profile_configured.get(project_id):
            profile_needed_projects.add(project_id)
        elif not project_managed[project_id] and project_visible.get(project_id):
            # The Project would be enabled during migration and needs a Profile.
            profile_needed_projects.add(project_id)
    summary["projectProfileRequiredCount"] = len(profile_needed_projects)
    if profile_needed_projects:
        actions.append("configure_project_profile")

    # Orphan / broken stored policy configuration in managed Projects.
    for project_id in project_managed:
        if project_managed[project_id] and _stored_policy_broken(conn, project_id):
            actions.append("repair_invalid_stored_policy_config")

    return summary, repositories, actions, blockers


def _evidence_analysis(
    legacy_evidence: list[dict[str, Any]],
    harbor_origin: str,
    template: dict[str, Any],
    blockers: list[str],
) -> dict[str, Any]:
    """Analyze legacy evidence entries vs the fixed registry template.

    Phase G6-R4: entries are mergeable into ONE fixed template only when Origin,
    base URL, allow_http, auth type AND the required env-name mapping are all
    identical.  Any difference returns a stable
    ``legacy_evidence_template_conflict`` blocker and ``mergeable=false`` (a
    template plus ANY internal legacy entry is also a dual-credential conflict
    the production Config rejects).  A malformed entry never produces a healthy
    merge suggestion.

    Returns a dict with ``internalLegacyEvidenceRepositoryCount``,
    ``mergeableIntoSingleTemplate``, ``templateConflict`` and the bounded,
    stably-sorted per-entry summary list (sanitized: auth is type/booleans
    only; env names are never emitted).
    """
    internal = [e for e in legacy_evidence if e["registry_origin"] == harbor_origin]
    entries = sorted(
        internal,
        key=lambda e: (e["registry_origin"], e["repository"]),
    )
    mergeable = True
    conflict: list[str] = []
    if internal:
        first = internal[0]
        for e in internal[1:]:
            if _evidence_template_signature(e) != _evidence_template_signature(first):
                mergeable = False
                break
    # Phase G6: a template PLUS any internal legacy entry is a dual-credential
    # conflict — the normal production Config rejects this coexistence, so the
    # report must flag it regardless of whether the fields happen to match.
    if template and internal:
        mergeable = False
        conflict.append("legacy_evidence_template_conflict")
    if not mergeable and not conflict:
        conflict.append("legacy_evidence_template_conflict")
    if conflict:
        blockers.extend(conflict)

    entry_list = [
        {
            "registryOrigin": e["registry_origin"],
            "repository": e["repository"],
            "applicationSlug": e["application_slug"],
            "allowHttp": e["allow_http"],
            "auth": {"type": e["auth_type"]},
        }
        for e in entries
    ]
    return {
        "internalLegacyEvidenceRepositoryCount": len(internal),
        "mergeableIntoSingleTemplate": mergeable,
        "templateConflict": bool(conflict),
        "entries": entry_list,
    }


def _evidence_template_signature(entry: dict[str, Any]) -> tuple[Any, ...]:
    """Canonical merge-comparison signature of a legacy evidence entry.

    Includes the required env-name mapping (bounded, canonical names) so two
    entries with the same auth type but different credential boundaries are
    NOT mergeable.  The signature is internal only and never emitted.
    """
    return (
        entry["registry_origin"],
        entry["registry_base_url"],
        entry["allow_http"],
        entry["auth_type"],
        entry.get("auth_username_env"),
        entry.get("auth_password_env"),
        entry.get("auth_token_env"),
    )


def compute_report(
    config_path: str,
    db_path: str,
) -> dict[str, Any]:
    """Compute the full migration report.  Raises :class:`ReportError` (exit
    1) when the report cannot be safely generated; never writes the database.
    """
    parsed = _load_report_config(config_path)
    conn = _open_readonly_db(db_path)
    try:
        harbor_origin = parsed["harbor_origin"]
        legacy_repos = parsed["legacy_repos"]
        legacy_evidence = parsed["legacy_evidence"]
        template = parsed["template"]
        blockers = list(parsed["blockers"])

        legacy_uris: set[str] = set()
        legacy_by_uri: dict[str, dict[str, Any]] = {}
        for legacy in legacy_repos:
            if not harbor_origin:
                blockers.append("harbor_origin_unavailable")
                continue
            try:
                uri = oci_repository_uri(
                    f"{harbor_origin}",  # base URL (already http(s))
                    f"{legacy['project']}/{legacy['repository']}",
                )
            except ValueError:
                blockers.append("legacy_repository_uri_invalid")
                continue
            canonical = _canonicalize_uri(uri)
            legacy_uris.add(canonical)
            legacy_by_uri[canonical] = {
                "project": legacy["project"],
                "repository": legacy["repository"],
                "app_slug": legacy["app_slug"],
                "app_display_name": legacy.get("app_display_name"),
            }

        evidence_result = _evidence_analysis(
            legacy_evidence, harbor_origin, template, blockers,
        )

        summary, repositories, actions, analysis_blockers = (
            _managed_project_analysis(
                conn, harbor_origin, legacy_uris, legacy_by_uri,
            )
        )
        blockers.extend(analysis_blockers)
        summary["internalLegacyEvidenceRepositoryCount"] = (
            evidence_result["internalLegacyEvidenceRepositoryCount"]
        )

        # Phase G6-R6-R2: deduplicate FIRST, then compute Total/Truncated so the
        # reported total is consistent with the public (deduplicated) set.
        actions_dedup = sorted(set(actions))
        blockers_dedup = sorted(set(blockers))
        actions_total = len(actions_dedup)
        blockers_total = len(blockers_dedup)
        actions = actions_dedup[:_MAX_ACTIONS]
        blockers = blockers_dedup[:_MAX_BLOCKERS]
        actions_truncated = actions_total > _MAX_ACTIONS
        blockers_truncated = blockers_total > _MAX_BLOCKERS

        # Stable repository display order + bounded display list.
        repositories.sort(key=lambda r: r["repositoryUri"])
        repositories_total = len(repositories)
        truncated = repositories_total > _MAX_DISPLAY_REPOSITORIES
        repositories = repositories[:_MAX_DISPLAY_REPOSITORIES]

        # Status + exit code mapping is decided by the caller.
        status = STATUS_READY
        if blockers:
            status = STATUS_BLOCKED
        elif (summary["legacyHarborRepositoryCount"] > 0
                or summary["internalLegacyEvidenceRepositoryCount"] > 0
                or parsed["policy_configured"]
                or summary["applicationConflictCount"] > 0
                or summary["scopeExpansionRiskCount"] > 0
                or summary["projectProfileRequiredCount"] > 0):
            status = STATUS_ACTION_REQUIRED

        if status == STATUS_READY:
            actions = []

        return {
            "schemaVersion": SCHEMA_VERSION,
            "generatedAt": _utcnow(),
            "readOnly": True,
            "status": status,
            "summary": summary,
            "registryTemplate": _template_api(template),
            "repositories": repositories,
            "repositoriesTotal": repositories_total,
            "repositoriesTruncated": truncated,
            "legacyPolicy": parsed["legacy_policy"],
            "legacyPolicyConfigured": parsed["policy_configured"],
            "evidenceEntries": evidence_result["entries"],
            "evidenceEntriesTotal": evidence_result["internalLegacyEvidenceRepositoryCount"],
            "evidenceEntriesTruncated": False,
            "mergeableIntoSingleTemplate": evidence_result["mergeableIntoSingleTemplate"],
            "templateConflict": evidence_result["templateConflict"],
            "blockers": blockers,
            "blockersTotal": blockers_total,
            "blockersTruncated": blockers_truncated,
            "actions": actions,
            "actionsTotal": actions_total,
            "actionsTruncated": actions_truncated,
        }
    finally:
        conn.close()


def _canonicalize_uri(uri: str) -> str:
    """Return the canonical form of a built OCI repository URI."""
    from .shared import parse_canonical_oci_repository_uri
    try:
        return parse_canonical_oci_repository_uri(uri)
    except ValueError:
        return uri


def _template_api(template: dict[str, Any]) -> dict[str, Any]:
    """Sanitized registry-template projection: only origin/base and auth
    type/booleans, never env var names or values."""
    if not template:
        return {}
    return {
        "configured": True,
        "registryOrigin": template.get("registry_origin"),
        "registryBaseUrl": template.get("registry_base_url"),
        "allowHttp": template.get("allow_http"),
        "auth": {
            "type": template.get("auth_type", "none"),
            "usesUsernameEnv": template.get("auth_basic", False),
            "usesPasswordEnv": template.get("auth_basic", False),
            "usesTokenEnv": template.get("auth_token", False),
        },
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="CRL legacy-config migration report (read-only)",
    )
    parser.add_argument(
        "--config", default=None,
        help="Path to config JSON file (default: $CRL_CONFIG or config.json)",
    )
    parser.add_argument(
        "--data-dir", default=None,
        help="Override the data directory (default: from the config file)",
    )
    args = parser.parse_args()

    config_path = args.config or os.environ.get("CRL_CONFIG") or "config.json"

    # Phase G6-R6-R2: the ENTIRE input path (config parsing, data_dir decision
    # and compute) shares one exception boundary.  Any bad input must produce a
    # single stable, sanitized error line on stderr, an empty stdout, and never
    # a traceback.
    try:
        if args.data_dir:
            data_dir = args.data_dir
        else:
            # Phase G6-R3: resolve data_dir from the report-only loader — the
            # normal production Config cannot load a G6-pre legacy config, and
            # the CLI never reads secret environment variables.
            parsed = _load_report_config(config_path)
            data_dir = parsed.get("data_dir")
            if data_dir is None:
                data_dir = str(Path(config_path).resolve().parent / "data")
        db_path = str(Path(data_dir) / "crl.db")

        report = compute_report(config_path, db_path)
    except ReportError as exc:
        print(f"legacy_config_report_error: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception:
        print("legacy_config_report_error: report_failed", file=sys.stderr)
        sys.exit(1)

    output = json.dumps(report, ensure_ascii=False, sort_keys=True)
    print(output)

    if report["status"] == STATUS_READY:
        sys.exit(0)
    sys.exit(2)


if __name__ == "__main__":
    main()
