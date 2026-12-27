"""
Operation Queue — database access functions for Slice 5.

Provides:
- create_operation: single-transaction idempotent creation
- claim_next: atomic claim of the earliest queued operation
- heartbeat: extend lease on a running operation
- finish_operation: terminal state transition with results
- cancel_operation: cancel a queued operation
- recover_stale: mark expired running operations as failed

All functions use independent connections and parameterized SQL.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
from collections.abc import Mapping
from typing import Any

from ..shared import (
    UpstreamRepositoryPathError,
    json_str,
    stable_id,
    utcnow,
    validate_upstream_repository_path,
)
from ..application_identity import (
    ApplicationIdentityError,
    normalize_application_key,
    normalize_application_reference,
    normalize_display_name,
    normalize_simple_application_slug,
)
from ..scope_repositories import (
    ScopePersistenceError,
    scope_repository_uri,
)
from ..validation import (
    ERR_OPERATION_TYPE_RETIRED,
    RETIRED_OPERATION_TYPES,
    validate_sha256_digest,
    validate_sha256_digest_hex,
    validate_commit_sha,
    validate_non_empty_identifier,
)

# ---------------------------------------------------------------------------
# Stable ID prefixes
# ---------------------------------------------------------------------------

_OP_PREFIX = "op"
_EVENT_PREFIX = "evt"  # auto-increment; not usually called from outside
_DISPATCH_PREFIX = "dsp"
_RESULT_OBJ_PREFIX = "ro"
_WORKER_RUN_PREFIX = "wr"

# ---------------------------------------------------------------------------
# Operation type / target kind validation
# ---------------------------------------------------------------------------

_VALID_OPERATION_TYPES = frozenset({
    "scan-source", "trusted-build",
    "scan-image", "generate-image-sbom",
    "verify-upstream",
    # CRL Observation Evidence generation.
    "generate-artifact-sbom", "scan-artifact-vulnerabilities",
    # CRL Observation Attestation.
    "attest-crl-observation",
    # Artifact Evidence Batch Completion — parent batch Operation created by
    # the batch API; the Worker coordinator materialises and windows the child
    # Operations.
    "complete-artifact-evidence-batch",
    # v0.1 Slice 1 — enqueue a user repository selection for the Worker to
    # sync through the existing generic OCI discovery engine.
    "sync-repository-selection",
    # Application / Repository management (v2 basic management write surface).
    "create-application", "delete-application",
    "assign-repository-application", "set-repository-status",
    # Per-evidence verification (external bundle / internal manifest).
    "verify-evidence",
})

_VALID_TARGET_KINDS = frozenset({
    "ociArtifact", "sourceRevision", "ociRepository", "artifactSelection",
    "application", "evidence",
})

MANAGEMENT_OPERATION_TYPES: frozenset[str] = frozenset({
    "create-application", "delete-application",
    "assign-repository-application", "set-repository-status",
})
# Source Operations never carry an OCI Repository authorization target.
SOURCE_OPERATION_TYPES: frozenset[str] = frozenset({
    "scan-source", "trusted-build",
})
APPLICATION_TARGET_KIND = "application"
REPOSITORY_STATUS_VALUES: frozenset[str] = frozenset({"active", "inactive"})

# v0.1 Slice 1 — repository-selection sync Operation family.
SELECTION_OPERATION_TYPES: frozenset[str] = frozenset({
    "sync-repository-selection",
})
SELECTION_OPERATION_TYPE = "sync-repository-selection"
SELECTION_TARGET_KIND = "ociRepository"
SELECTION_TARGET_URI = "selection"
SELECTION_REQUEST_SCHEMA = "crl-repository-selection-sync-v1"

# Frozen request bounds (v0.1 Slice 1 §4).  Exact field sets only; no
# credential/origin/url/header field is ever accepted.
SELECTION_TARGETS_MAX = 256
SELECTION_TAGS_PER_TARGET_MAX = 200
SELECTION_DIGESTS_PER_TARGET_MAX = 64
SELECTION_REPOSITORY_MAX_LEN = 512
SELECTION_ADAPTER_ID_MAX_LEN = 128
SELECTION_REQUEST_MAX_BYTES = 262144

# Stable Repository ID: ``hr-<64 hex>`` (Phase G1).
_REPOSITORY_ID_RE = re.compile(r"^hr-[0-9a-f]{64}$")

# ---------------------------------------------------------------------------
# Error codes
# ---------------------------------------------------------------------------

ERR_OPERATIONS_DISABLED = "operations_disabled"
ERR_OPERATION_TYPE_DISABLED = "operation_type_disabled"
ERR_INVALID_IDEMPOTENCY_KEY = "invalid_idempotency_key"
ERR_INVALID_TARGET = "invalid_target"
# v0.1 Slice 1 F01 — the selection adapter must exist in the validated server
# document and declare EVIDENCE_SOURCE_COLLECT at creation time.
ERR_INVALID_SELECTION_ADAPTER = "invalid_selection_adapter"
ERR_TARGET_NOT_ALLOWED = "target_not_allowed"
ERR_TARGET_NOT_FOUND = "target_not_found"
ERR_IDEMPOTENCY_CONFLICT = "idempotency_conflict"
ERR_OPERATION_ALREADY_RUNNING = "operation_already_running"
ERR_OPERATION_ALREADY_FINISHED = "operation_already_finished"
ERR_OPERATION_NOT_FOUND = "operation_not_found"
ERR_REQUEST_TOO_LARGE = "request_too_large"
ERR_UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
ERR_ADMIN_TOKEN_REQUIRED = "admin_token_required"
ERR_ADMIN_TOKEN_INVALID = "admin_token_invalid"
ERR_SIGNING_DISABLED = "signing_disabled"
ERR_SIGNER_NOT_CONFIGURED = "signer_not_configured"
ERR_INCOMPLETE_EVIDENCE_SET = "incomplete_evidence_set"
ERR_EVIDENCE_NOT_VERIFIED = "evidence_not_verified"
ERR_UPSTREAM_NOT_CONFIGURED = "upstream_not_configured"
ERR_UPSTREAM_TARGET_NOT_ALLOWED = "upstream_target_not_allowed"
# Phase 1: a registry-level (user-declared) upstream entry is config-normalized
# but the client-declared path contract is opened only by Phase 2/3.  Selecting
# such an entry with only the legacy upstreamId must fail closed.
ERR_UPSTREAM_DECLARED_MODE_DISABLED = "upstream_declared_mode_disabled"
# Phase 2: a client-supplied repositoryPath that overrides a fixed entry's
# configured repository (or a path that drifts from it at creation).
ERR_UPSTREAM_FIXED_REPOSITORY_MISMATCH = "upstream_fixed_repository_mismatch"
ERR_EVIDENCE_SUBJECT_MISMATCH = "evidence_subject_mismatch"
# Application / Repository management.
ERR_INVALID_APPLICATION_SLUG = "invalid_application_slug"
ERR_APPLICATION_EXISTS = "application_exists"
ERR_APPLICATION_NOT_FOUND = "application_not_found"
ERR_APPLICATION_RESERVED = "application_reserved"
ERR_REPOSITORY_NOT_FOUND = "repository_not_found"
ERR_INVALID_REPOSITORY_STATUS = "invalid_repository_status"
ERR_REPOSITORY_INACTIVE = "repository_inactive"
ERR_OPERATION_IN_PROGRESS = "operation_in_progress"

# Maximum idempotency key length.
_MAX_IDEMPOTENCY_KEY_LEN = 256

# SHA-256 hex digest definition.
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGEST_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Operation creation
# ---------------------------------------------------------------------------

def _validate_idempotency_key(key: str) -> str:
    """Validate an idempotency key: non-empty, max 256 chars, no control chars."""
    if not isinstance(key, str):
        raise ValueError(ERR_INVALID_IDEMPOTENCY_KEY + ": must be a string")
    stripped = key.strip()
    if not stripped:
        raise ValueError(ERR_INVALID_IDEMPOTENCY_KEY + ": must not be empty")
    if len(stripped) > _MAX_IDEMPOTENCY_KEY_LEN:
        raise ValueError(
            ERR_INVALID_IDEMPOTENCY_KEY
            + f": exceeds maximum length of {_MAX_IDEMPOTENCY_KEY_LEN}"
        )
    for ch in stripped:
        if ord(ch) < 0x20:
            raise ValueError(
                ERR_INVALID_IDEMPOTENCY_KEY + ": contains control characters"
            )
    return stripped


def _compose_idempotency_key(
    operation_type: str, target_kind: str, target_uri: str,
    target_digest: str | None, user_key: str | None,
    seed_extra: str | None = None,
) -> str:
    """Compose the effective idempotency key.

    If user_key is provided, it is used directly.  Otherwise, a content-based
    key is derived from the request fields.  *seed_extra* (Phase 2: the
    upstream selector + final repository path) is folded into the content key
    so two auto-keyed verify-upstream requests for different selectors or
    paths never spuriously collide on the same identity.
    """
    if user_key is not None:
        return _validate_idempotency_key(user_key)
    seed = f"{operation_type}|{target_kind}|{target_uri}|{target_digest or ''}"
    if seed_extra:
        seed += f"|{seed_extra}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"auto-{digest[:32]}"


def _validate_target(
    conn: sqlite3.Connection,
    operation_type: str,
    target_kind: str,
    target: dict[str, Any],
    sync_gitea_targets: set[str],
) -> dict[str, Any]:
    """Validate a target against the database and configuration.

    Returns a dict with validated fields for writing to operations.
    Raises ValueError on validation failure.
    """
    if target_kind not in _VALID_TARGET_KINDS:
        raise ValueError(f"{ERR_INVALID_TARGET}: unknown target kind '{target_kind}'")

    if operation_type in ("scan-image", "generate-image-sbom",
                          "verify-upstream",
                          "generate-artifact-sbom", "scan-artifact-vulnerabilities",
                          "attest-crl-observation"):
        if target_kind != "ociArtifact":
            raise ValueError(
                f"{ERR_INVALID_TARGET}: {operation_type} requires target.kind=ociArtifact"
            )

        artifact_id = target.get("artifactId", "")
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            raise ValueError(f"{ERR_INVALID_TARGET}: artifactId is required")
        artifact_id = artifact_id.strip()

        repository_uri = target.get("repositoryUri", "")
        if not isinstance(repository_uri, str) or not repository_uri.strip():
            raise ValueError(f"{ERR_INVALID_TARGET}: repositoryUri is required")
        repository_uri = repository_uri.strip()

        digest = target.get("digest", "")
        if not isinstance(digest, str) or not digest.strip():
            raise ValueError(f"{ERR_INVALID_TARGET}: digest is required")
        digest = digest.strip()

        try:
            validate_sha256_digest(digest)
        except ValueError as exc:
            raise ValueError(f"{ERR_INVALID_TARGET}: {exc}")

        digest_hex = digest[7:]

        # Verify Artifact identity + current scope using the shared read-only
        # runtime preflight (W3).  The Artifact must exist, its stable ID /
        # canonical Repository URI / ``sha256`` digest must match the claimed
        # target EXACTLY (no substring/prefix), and its canonical Repository
        # URI must be a member of ``scope_repositories`` — otherwise
        # ``target_not_allowed`` and no Operation is created.
        from ..artifact_runtime import (
            ERR_INVALID_ARTIFACT_PROJECTION,
            ERR_TARGET_NOT_ALLOWED,
            ERR_TARGET_NOT_FOUND,
            ArtifactRuntimeError,
            revalidate_artifact_runtime,
        )
        try:
            revalidate_artifact_runtime(
                conn,
                artifact_id=artifact_id,
                claimed_repository_uri=repository_uri,
                claimed_digest_algorithm="sha256",
                claimed_digest_hex=digest_hex,
            )
        except ArtifactRuntimeError as exc:
            code = exc.code
            if code == ERR_TARGET_NOT_FOUND:
                raise ValueError(
                    f"{ERR_TARGET_NOT_FOUND}: artifact not found or does not "
                    f"match the claimed identity") from None
            if code == ERR_INVALID_ARTIFACT_PROJECTION:
                raise ValueError(
                    f"{ERR_INVALID_ARTIFACT_PROJECTION}: artifact identity is "
                    f"not canonical") from None
            if code == ERR_TARGET_NOT_ALLOWED:
                raise ValueError(
                    f"{ERR_TARGET_NOT_ALLOWED}: repository is not in the "
                    f"authoritative scope_repositories") from None
            raise ValueError(
                f"{code}: operation target is not currently allowed") from None

        return {
            "target_kind": target_kind,
            "target_uri": repository_uri,
            "target_digest": digest,
            "target_id": artifact_id,
        }

    elif operation_type == "verify-evidence":
        if target_kind != "evidence":
            raise ValueError(
                f"{ERR_INVALID_TARGET}: verify-evidence requires target.kind=evidence"
            )
        artifact_id = target.get("artifactId", "")
        evidence_id = target.get("evidenceId", "")
        repository_uri = target.get("repositoryUri", "")
        digest = target.get("digest", "")
        for name, value in (
            ("artifactId", artifact_id),
            ("evidenceId", evidence_id),
            ("repositoryUri", repository_uri),
            ("digest", digest),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{ERR_INVALID_TARGET}: {name} is required")
        artifact_id = artifact_id.strip()
        evidence_id = evidence_id.strip()
        repository_uri = repository_uri.strip()
        digest = digest.strip()
        try:
            validate_sha256_digest(digest)
        except ValueError as exc:
            raise ValueError(f"{ERR_INVALID_TARGET}: {exc}")
        digest_hex = digest[7:]
        row = conn.execute(
            "SELECT e.id, e.artifact_id, e.statement_sha256, "
            "       a.repository_uri AS artifact_repository_uri, "
            "       a.digest_hex AS artifact_digest_hex "
            "FROM evidence_records e "
            "JOIN artifacts a ON a.id = e.artifact_id "
            "WHERE e.id = ?",
            (evidence_id,),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"{ERR_TARGET_NOT_FOUND}: evidence {evidence_id} not found")
        if row["artifact_id"] != artifact_id:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: evidence does not belong to artifact")
        if row["artifact_repository_uri"] != repository_uri:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: repositoryUri does not match artifact")
        if row["statement_sha256"] != digest_hex:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: digest does not match evidence statement")
        from ..artifact_runtime import (
            ERR_INVALID_ARTIFACT_PROJECTION,
            ERR_TARGET_NOT_ALLOWED,
            ERR_TARGET_NOT_FOUND,
            ArtifactRuntimeError,
            revalidate_artifact_runtime,
        )
        try:
            revalidate_artifact_runtime(
                conn,
                artifact_id=artifact_id,
                claimed_repository_uri=repository_uri,
                claimed_digest_algorithm="sha256",
                claimed_digest_hex=row["artifact_digest_hex"],
            )
        except ArtifactRuntimeError as exc:
            code = exc.code
            if code == ERR_TARGET_NOT_FOUND:
                raise ValueError(
                    f"{ERR_TARGET_NOT_FOUND}: artifact not found") from None
            if code == ERR_INVALID_ARTIFACT_PROJECTION:
                raise ValueError(
                    f"{ERR_INVALID_ARTIFACT_PROJECTION}: artifact identity is "
                    f"not canonical") from None
            if code == ERR_TARGET_NOT_ALLOWED:
                raise ValueError(
                    f"{ERR_TARGET_NOT_ALLOWED}: repository is not in the "
                    f"authoritative scope_repositories") from None
            raise ValueError(
                f"{code}: operation target is not currently allowed") from None
        return {
            "target_kind": target_kind,
            "target_uri": repository_uri,
            "target_digest": digest,
            "target_id": artifact_id,
        }

    elif operation_type in ("scan-source", "trusted-build"):
        if target_kind != "sourceRevision":
            raise ValueError(
                f"{ERR_INVALID_TARGET}: {operation_type} requires target.kind=sourceRevision"
            )

        revision_id = target.get("revisionId", "")
        if not isinstance(revision_id, str) or not revision_id.strip():
            raise ValueError(f"{ERR_INVALID_TARGET}: revisionId is required")
        revision_id = revision_id.strip()

        repository_uri = target.get("repositoryUri", "")
        if not isinstance(repository_uri, str) or not repository_uri.strip():
            raise ValueError(f"{ERR_INVALID_TARGET}: repositoryUri is required")
        repository_uri = repository_uri.strip()

        commit_sha = target.get("commitSha", "")
        if not isinstance(commit_sha, str) or not commit_sha.strip():
            raise ValueError(f"{ERR_INVALID_TARGET}: commitSha is required")
        commit_sha = commit_sha.strip()

        try:
            validate_commit_sha(commit_sha)
        except ValueError as exc:
            raise ValueError(f"{ERR_INVALID_TARGET}: {exc}")

        # Verify revision exists and matches.
        row = conn.execute(
            "SELECT sr.id, sr.commit_sha, r.canonical_uri "
            "FROM source_revisions sr "
            "JOIN repositories r ON r.id = sr.repository_id "
            "WHERE sr.id = ?",
            (revision_id,),
        ).fetchone()

        if row is None:
            raise ValueError(
                f"{ERR_TARGET_NOT_FOUND}: revision {revision_id} not found"
            )
        if row["commit_sha"] != commit_sha:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: commitSha does not match revision"
            )
        if row["canonical_uri"] != repository_uri:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: repositoryUri does not match revision"
            )

        # Build (owner, repo) key for dispatch lookup.
        # The repository_uri is like 'http://gitea.example/admin/target-v3-cicd.git'
        path_parts = repository_uri.rstrip(".git").rstrip("/").split("/")
        if len(path_parts) < 2:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: cannot derive owner/repo from repository URI"
            )
        owner = path_parts[-2]
        repo_name = path_parts[-1]
        gitea_key = f"gitea:{owner}/{repo_name}"
        if gitea_key not in sync_gitea_targets:
            raise ValueError(
                f"{ERR_TARGET_NOT_ALLOWED}: repository not in sync gitea targets"
            )

        return {
            "target_kind": target_kind,
            "target_uri": repository_uri,
            "target_digest": commit_sha,
            "target_id": None,  # sourceRevision uses None target_id
        }

    raise ValueError(f"{ERR_INVALID_TARGET}: unsupported combination")


# ---------------------------------------------------------------------------
# v0.1 Slice 1 — repository-selection request validation
# ---------------------------------------------------------------------------

_SELECTION_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,255}$")
_SELECTION_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SELECTION_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def is_repository_stable_id(repository_id: str) -> bool:
    """True when *repository_id* matches the canonical Repository ID."""
    return isinstance(repository_id, str) and bool(
        _REPOSITORY_ID_RE.match(repository_id)
    )


def _normalize_selection_repository(repository: Any) -> str:
    """Validate one repository path for a repository-selection request.

    Mirrors the frozen config-v2 segment rules; the Worker re-validates the
    same shape before any network work.
    """
    if not isinstance(repository, str) or not repository \
            or len(repository) > SELECTION_REPOSITORY_MAX_LEN:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: repository must be a "
            f"1..{SELECTION_REPOSITORY_MAX_LEN}-char string"
        )
    segments = repository.split("/")
    if not 1 <= len(segments) <= 8:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: repository must have 1..8 segments")
    for segment in segments:
        if not _SELECTION_SEGMENT_RE.match(segment):
            raise ValueError(
                f"{ERR_INVALID_TARGET}: repository segment is invalid")
        if any(part in ("", ".", "..") for part in segment.split(".")):
            raise ValueError(
                f"{ERR_INVALID_TARGET}: repository segment is invalid")
    return repository


def _normalize_selection_tag(tag: Any) -> str:
    if not isinstance(tag, str) or not _SELECTION_TAG_RE.match(tag):
        raise ValueError(f"{ERR_INVALID_TARGET}: tag is invalid")
    return tag


def _normalize_selection_application(application: Any) -> str:
    try:
        return normalize_application_reference(application)
    except ApplicationIdentityError:
        raise ValueError(f"{ERR_INVALID_TARGET}: application is invalid") from None


def _normalize_selection_display_name(value: Any) -> str | None:
    try:
        return normalize_display_name(value)
    except ApplicationIdentityError:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: displayName is invalid") from None


def _normalize_selection_adapter_id(adapter_id: Any) -> str:
    if not isinstance(adapter_id, str) or not adapter_id \
            or len(adapter_id) > SELECTION_ADAPTER_ID_MAX_LEN \
            or not _SELECTION_IDENTIFIER_RE.match(adapter_id):
        raise ValueError(f"{ERR_INVALID_TARGET}: adapterId is invalid")
    return adapter_id


def _pure_normalize_selection_request(request: Any) -> dict[str, Any]:
    """Pure structural normalization of a repository-selection request.

    The typed request (v0.1 Slice 1 §4) is exactly
    ``{schema, adapterId, targets:[{repository,tags,digests,application,
    followRepositoryTags?}]}``.  Unknown fields, a wrong schema, empty/over-limit
    selectors and any credential/origin/url/header field are rejected.  A
    target is either an explicit selector set (at least one tag or digest) or a
    follow target (``followRepositoryTags=true`` with empty tags/digests).  Each
    canonical Repository URI may appear at most once per request, regardless of
    ``application`` (a duplicate is rejected fail-closed).
    Returns the canonical (sorted, deduplicated) form used for the idempotency
    identity and stored ``request_json``.  ``followRepositoryTags`` is written
    ONLY when true so an explicit target's canonical form is byte-identical to
    the pre-follow contract.  The adapter's existence/collectability is checked
    against server config by the creation caller and re-checked by the Worker.
    """
    if not isinstance(request, dict):
        raise ValueError(
            f"{ERR_INVALID_TARGET}: request must be an object for "
            f"{SELECTION_OPERATION_TYPE}")
    for key in request:
        if key not in ("schema", "adapterId", "targets"):
            raise ValueError(
                f"{ERR_INVALID_TARGET}: unknown request field '{key}'")
    if request.get("schema") != SELECTION_REQUEST_SCHEMA:
        raise ValueError(f"{ERR_INVALID_TARGET}: invalid request schema")
    adapter_id = _normalize_selection_adapter_id(request.get("adapterId"))
    raw_targets = request.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: targets must be a non-empty list")
    if len(raw_targets) > SELECTION_TARGETS_MAX:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: too many targets "
            f"(max {SELECTION_TARGETS_MAX})")
    canonical_targets: list[dict[str, Any]] = []
    # B2: one request may name each canonical Repository URI at most once,
    # regardless of application.  The adapterId pins the registry origin, so
    # the normalized repository path is the canonical Repository URI identity
    # within a request; a duplicate is a fail-closed 400 with zero writes.
    seen_repositories: set[str] = set()
    application_display_names: dict[str, str] = {}
    for entry in raw_targets:
        if not isinstance(entry, dict):
            raise ValueError(f"{ERR_INVALID_TARGET}: target must be an object")
        for key in entry:
            if key not in ("repository", "tags", "digests", "application",
                           "followRepositoryTags", "displayName"):
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: unknown target field '{key}'")
        repository = _normalize_selection_repository(entry.get("repository"))
        tags_raw = entry.get("tags", [])
        digests_raw = entry.get("digests", [])
        if not isinstance(tags_raw, list) or not isinstance(digests_raw, list):
            raise ValueError(
                f"{ERR_INVALID_TARGET}: tags/digests must be lists")
        if len(tags_raw) > SELECTION_TAGS_PER_TARGET_MAX \
                or len(digests_raw) > SELECTION_DIGESTS_PER_TARGET_MAX:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: too many tags/digests per target")
        tags = tuple(sorted({_normalize_selection_tag(t) for t in tags_raw}))
        digests_list: list[str] = []
        for raw_digest in digests_raw:
            try:
                digests_list.append(validate_sha256_digest(raw_digest))
            except ValueError:
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: digest is invalid") from None
        digests = tuple(sorted(set(digests_list)))
        follow_raw = entry.get("followRepositoryTags", False)
        if not isinstance(follow_raw, bool):
            raise ValueError(
                f"{ERR_INVALID_TARGET}: followRepositoryTags must be a boolean")
        if follow_raw:
            if tags or digests:
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: followRepositoryTags requires "
                    f"empty tags and digests")
        elif not tags and not digests:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: a target must select a tag or digest")
        if repository in seen_repositories:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: repository appears more than once "
                f"in the request")
        seen_repositories.add(repository)
        application = _normalize_selection_application(
            entry.get("application"))
        display_name = _normalize_selection_display_name(
            entry.get("displayName"))
        if display_name is not None:
            previous = application_display_names.get(application)
            if previous is not None and previous != display_name:
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: one application carries "
                    f"conflicting display names")
            application_display_names[application] = display_name
        canonical_entry: dict[str, Any] = {
            "repository": repository,
            "tags": list(tags),
            "digests": list(digests),
            "application": application,
        }
        if display_name is not None:
            canonical_entry["displayName"] = display_name
        if follow_raw:
            canonical_entry["followRepositoryTags"] = True
        canonical_targets.append(canonical_entry)
    canonical_targets.sort(
        key=lambda t: (t["repository"], t["application"]))
    canonical = {
        "schema": SELECTION_REQUEST_SCHEMA,
        "adapterId": adapter_id,
        "targets": canonical_targets,
    }
    if len(json.dumps(canonical, sort_keys=True).encode("utf-8")) \
            > SELECTION_REQUEST_MAX_BYTES:
        raise ValueError(f"{ERR_INVALID_TARGET}: request exceeds size limit")
    return canonical


def normalize_selection_request(request: Any) -> dict[str, Any]:
    """Public wrapper for the pure repository-selection request normalizer.

    The Worker re-validates the stored request through exactly this function
    before any network work, so the creation and execution contracts cannot
    drift.
    """
    return _pure_normalize_selection_request(request)


def require_collectable_selection_adapter(
    selection_document: Any, adapter_id: str,
) -> None:
    """Fail closed unless *adapter_id* is a configured collect OCI adapter.

    The selection Operation is created only against the immutable validated
    server document: the adapter must exist, be an OCI adapter and declare
    ``EVIDENCE_SOURCE_COLLECT``.  No credential/origin/url/header input is
    consulted — the document carries selector names only.  A missing document
    is itself a fail-closed rejection, so no caller can enqueue a selection
    Operation without server-configured adapter facts.
    """
    if selection_document is None:
        raise ValueError(
            f"{ERR_INVALID_SELECTION_ADAPTER}: validated server "
            f"configuration is required to authorise the selection adapter")
    adapters = getattr(selection_document, "adapter_by_id", None)
    adapter = adapters.get(adapter_id) if adapters is not None else None
    if adapter is None or getattr(adapter, "kind", None) != "oci":
        raise ValueError(
            f"{ERR_INVALID_SELECTION_ADAPTER}: adapterId is not a configured "
            f"OCI adapter")
    from ..adapters.v2_capability_matrix import (
        Capability,
        v2_declares_capability,
    )

    if not v2_declares_capability(
            adapter.implementation, Capability.EVIDENCE_SOURCE_COLLECT):
        raise ValueError(
            f"{ERR_INVALID_SELECTION_ADAPTER}: adapterId does not declare "
            f"evidence_source_collect")


def _validate_selection_target(
    operation_type: str,
    target_kind: str,
    target: dict[str, Any],
    canonical_request: dict[str, Any],
) -> dict[str, Any]:
    """Validate the fixed target tuple of a repository-selection Operation."""
    if operation_type != SELECTION_OPERATION_TYPE:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: unsupported selection target")
    if target_kind != SELECTION_TARGET_KIND:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: {SELECTION_OPERATION_TYPE} requires "
            f"target.kind={SELECTION_TARGET_KIND}")
    if set(target) != {"kind", "uri"}:
        raise ValueError(f"{ERR_INVALID_TARGET}: invalid selection target")
    if target.get("uri") != SELECTION_TARGET_URI:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: {SELECTION_OPERATION_TYPE} requires "
            f"target.uri={SELECTION_TARGET_URI}")
    return {
        "target_kind": SELECTION_TARGET_KIND,
        "target_uri": SELECTION_TARGET_URI,
        "target_digest": None,
        "target_id": None,
        "request": canonical_request,
    }


def is_management_operation_type(operation_type: str) -> bool:
    return operation_type in MANAGEMENT_OPERATION_TYPES


def _is_application_reference(value: Any) -> bool:
    """True for a simple slug or a legacy O2 (authority/path) key."""
    if not isinstance(value, str) or not value:
        return False
    try:
        normalize_application_reference(value)
    except ApplicationIdentityError:
        return False
    return True


def _application_row(
    conn: sqlite3.Connection, slug: str,
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT id, slug, created_at FROM applications WHERE slug = ?",
        (slug,),
    ).fetchone()


def ensure_default_application(conn: sqlite3.Connection, now: str) -> str:
    """Idempotently ensure the system ``default`` row exists; return its id."""
    row = _application_row(conn, "default")
    if row is not None:
        return row["id"]
    default_id = stable_id("app", "default")
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES (?, 'default', 'default', ?) ON CONFLICT(slug) DO NOTHING",
        (default_id, now),
    )
    return default_id


def _pending_management(
    conn: sqlite3.Connection, *, target_kind: str, target_uri: str,
) -> bool:
    placeholders = ",".join("?" for _ in MANAGEMENT_OPERATION_TYPES)
    row = conn.execute(
        "SELECT 1 FROM operations WHERE status IN ('queued','running') "
        "AND target_kind = ? AND target_uri = ? "
        f"AND operation_type IN ({placeholders}) LIMIT 1",
        (target_kind, target_uri, *sorted(MANAGEMENT_OPERATION_TYPES)),
    ).fetchone()
    return row is not None


def _pending_delete_application(
    conn: sqlite3.Connection, slug: str,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM operations WHERE status IN ('queued','running') "
        "AND operation_type = 'delete-application' AND target_uri = ? LIMIT 1",
        (slug,),
    ).fetchone()
    return row is not None


def _affected_repository_uris(
    conn: sqlite3.Connection, app_slug: str,
) -> set[str]:
    rows = conn.execute(
        "SELECT repository_uri FROM scope_repositories WHERE application = ? "
        "UNION SELECT repository_uri FROM artifacts WHERE application_id IN "
        "(SELECT id FROM applications WHERE slug = ?) "
        "UNION SELECT canonical_uri FROM repositories WHERE application_id IN "
        "(SELECT id FROM applications WHERE slug = ?)",
        (app_slug, app_slug, app_slug),
    ).fetchall()
    return {row[0] for row in rows if row[0]}


def _non_management_conflict(
    conn: sqlite3.Connection,
    *,
    app_slug: str | None = None,
    repository_uri: str | None = None,
) -> bool:
    """Fail-closed detection of a queued/running non-management Operation.

    A batch parent is treated as affecting every application/repository: its
    stored child selection cannot be proven disjoint from the requested
    management write.  Selection Operations are inspected through their
    request JSON (repository paths and application slug).
    """
    uris: set[str] = set()
    needles: set[str] = set()
    if repository_uri is not None:
        uris.add(repository_uri)
    if app_slug is not None:
        needles.add(app_slug)
        uris.update(_affected_repository_uris(conn, app_slug))
    for uri in uris:
        needles.add(uri)
        path = uri.split("://", 1)[-1].partition("/")[2]
        if path:
            needles.add(path)
    placeholders = ",".join("?" for _ in MANAGEMENT_OPERATION_TYPES)
    rows = conn.execute(
        "SELECT target_uri, request_json, operation_type FROM operations "
        "WHERE status IN ('queued','running') "
        f"AND operation_type NOT IN ({placeholders})",
        tuple(sorted(MANAGEMENT_OPERATION_TYPES)),
    ).fetchall()
    for row in rows:
        if row["operation_type"] == "complete-artifact-evidence-batch":
            return True
        if row["target_uri"] in uris:
            return True
        request_json = row["request_json"] or ""
        if any(needle and needle in request_json for needle in needles):
            return True
    return False


def _assign_state_matches(
    conn: sqlite3.Connection, repository_uri: str, application_id: str,
    application_slug: str,
) -> bool:
    scope = conn.execute(
        "SELECT application FROM scope_repositories WHERE repository_uri = ?",
        (repository_uri,),
    ).fetchone()
    if scope is None or scope["application"] != application_slug:
        return False
    bad_artifacts = conn.execute(
        "SELECT 1 FROM artifacts WHERE repository_uri = ? "
        "AND (application_id IS NULL OR application_id <> ?) LIMIT 1",
        (repository_uri, application_id),
    ).fetchone()
    if bad_artifacts is not None:
        return False
    bad_evidence = conn.execute(
        "SELECT 1 FROM evidence_records e "
        "JOIN artifacts a ON a.id = e.artifact_id "
        "WHERE a.repository_uri = ? "
        "AND (e.application_id IS NULL OR e.application_id <> ?) LIMIT 1",
        (repository_uri, application_id),
    ).fetchone()
    return bad_evidence is None


def _application_slug_for_id(
    conn: sqlite3.Connection, application_id: str,
) -> str | None:
    row = conn.execute(
        "SELECT slug FROM applications WHERE id = ?", (application_id,),
    ).fetchone()
    return None if row is None else row["slug"]


def _resolve_management_create(
    conn: sqlite3.Connection, target: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    if set(target) != {"kind", "slug"}:
        raise ValueError(f"{ERR_INVALID_TARGET}: invalid application target")
    if target.get("kind") != APPLICATION_TARGET_KIND:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: create-application requires "
            f"target.kind={APPLICATION_TARGET_KIND}")
    try:
        slug = normalize_simple_application_slug(target.get("slug"))
    except ApplicationIdentityError:
        raise ValueError(
            f"{ERR_INVALID_APPLICATION_SLUG}: invalid application slug"
        ) from None
    if slug.lower() == "default":
        raise ValueError(
            f"{ERR_APPLICATION_RESERVED}: the default application is reserved")
    return {"kind": APPLICATION_TARGET_KIND, "slug": slug}, slug


def _resolve_management_delete(
    target: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    if set(target) != {"kind", "slug"}:
        raise ValueError(f"{ERR_INVALID_TARGET}: invalid application target")
    if target.get("kind") != APPLICATION_TARGET_KIND:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: delete-application requires "
            f"target.kind={APPLICATION_TARGET_KIND}")
    slug = target.get("slug")
    if not _is_application_reference(slug):
        raise ValueError(
            f"{ERR_INVALID_APPLICATION_SLUG}: invalid application slug")
    if slug == "default":
        raise ValueError(
            f"{ERR_APPLICATION_RESERVED}: the default application is reserved")
    return {"kind": APPLICATION_TARGET_KIND, "slug": slug}, slug


def _resolve_management_repository(
    target: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    if set(target) != {"kind", "uri"}:
        raise ValueError(f"{ERR_INVALID_TARGET}: invalid repository target")
    if target.get("kind") != "ociRepository":
        raise ValueError(
            f"{ERR_INVALID_TARGET}: repository operation requires "
            f"target.kind=ociRepository")
    from ..shared import parse_canonical_oci_repository_uri
    try:
        uri = parse_canonical_oci_repository_uri(target.get("uri", ""))
    except ValueError as exc:
        raise ValueError(f"{ERR_INVALID_TARGET}: invalid repository uri: {exc}")
    return {"kind": "ociRepository", "uri": uri}, uri


def _scope_row(
    conn: sqlite3.Connection, repository_uri: str,
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT repository_uri, adapter_id, application, managed_at, status "
        "FROM scope_repositories WHERE repository_uri = ?",
        (repository_uri,),
    ).fetchone()


def _management_operation_dict(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "operationType": row["operation_type"],
        "targetKind": row["target_kind"],
        "targetUri": row["target_uri"],
        "targetDigest": row["target_digest"],
        "status": row["status"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
        "links": {"self": f"/api/v1/operations/{row['id']}"},
    }


def create_management_operation(
    conn: sqlite3.Connection,
    *,
    operation_type: str,
    target: dict[str, Any],
    requested_by: str,
    idempotency_key: str,
    application: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Create one Application/Repository management Operation atomically.

    The caller owns the surrounding ``BEGIN IMMEDIATE`` transaction.  Replay is
    resolved before any mutable state validation; mutable state, pending
    management Operations, delete dependencies and the no-op decision are all
    re-read inside this same transaction.  Management availability is never
    derived from the Tier-2 allow-list.
    """
    if operation_type not in MANAGEMENT_OPERATION_TYPES:
        raise ValueError(f"unknown management operation type: {operation_type}")
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise ValueError(
            f"{ERR_INVALID_IDEMPOTENCY_KEY}: an explicit idempotency key is "
            f"required")
    effective_key = _validate_idempotency_key(idempotency_key)

    canonical_target: dict[str, Any]
    internal: dict[str, Any] = {}
    if operation_type == "create-application":
        canonical_target, _slug = _resolve_management_create(conn, target)
    elif operation_type == "delete-application":
        canonical_target, _slug = _resolve_management_delete(target)
    elif operation_type == "assign-repository-application":
        canonical_target, _uri = _resolve_management_repository(target)
        if not _is_application_reference(application):
            raise ValueError(
                f"{ERR_INVALID_APPLICATION_SLUG}: invalid application slug")
    elif operation_type == "set-repository-status":
        canonical_target, _uri = _resolve_management_repository(target)
        if status not in REPOSITORY_STATUS_VALUES:
            raise ValueError(
                f"{ERR_INVALID_REPOSITORY_STATUS}: invalid repository status")
    else:  # pragma: no cover - closed set above
        raise ValueError("unknown management operation type")

    existing = conn.execute(
        "SELECT * FROM operations WHERE idempotency_key = ?",
        (effective_key,),
    ).fetchone()
    if existing is not None:
        try:
            stored = json.loads(existing["request_json"])
        except (json.JSONDecodeError, TypeError):
            stored = {}
        if (stored.get("operationType") != operation_type
                or stored.get("target") != canonical_target
                or stored.get("application") != application
                or stored.get("status") != status):
            raise ValueError(
                f"{ERR_IDEMPOTENCY_CONFLICT}: different request body for "
                f"the same idempotency key")
        return {"operation": _management_operation_dict(existing),
                "created": False, "noop": False}

    changed = True
    now = utcnow()
    if operation_type == "create-application":
        slug = canonical_target["slug"]
        if _application_row(conn, slug) is not None:
            raise ValueError(
                f"{ERR_APPLICATION_EXISTS}: application already exists")
    elif operation_type == "delete-application":
        slug = canonical_target["slug"]
        row = _application_row(conn, slug)
        if row is None:
            raise ValueError(
                f"{ERR_APPLICATION_NOT_FOUND}: application not found")
        if _non_management_conflict(conn, app_slug=slug):
            raise ValueError(
                f"{ERR_OPERATION_IN_PROGRESS}: a non-management operation "
                f"affects this application")
        internal["applicationCreatedAt"] = row["created_at"]
    elif operation_type == "assign-repository-application":
        uri = canonical_target["uri"]
        scope = _scope_row(conn, uri)
        if scope is None:
            raise ValueError(
                f"{ERR_REPOSITORY_NOT_FOUND}: repository not in scope")
        app_row = _application_row(conn, application)
        if app_row is None and application != "default":
            raise ValueError(
                f"{ERR_APPLICATION_NOT_FOUND}: application not found")
        if _non_management_conflict(conn, repository_uri=uri):
            raise ValueError(
                f"{ERR_OPERATION_IN_PROGRESS}: a non-management operation "
                f"affects this repository")
        if app_row is not None:
            internal["applicationCreatedAt"] = app_row["created_at"]
        if not _pending_management(
                conn, target_kind="ociRepository", target_uri=uri) \
                and not _pending_delete_application(conn, application):
            app_id = (app_row["id"] if app_row is not None
                      else stable_id("app", "default"))
            if _assign_state_matches(conn, uri, app_id, application):
                changed = False
    else:
        uri = canonical_target["uri"]
        scope = _scope_row(conn, uri)
        if scope is None:
            raise ValueError(
                f"{ERR_REPOSITORY_NOT_FOUND}: repository not in scope")
        app_slug = scope["application"]
        app_row = _application_row(conn, app_slug)
        if app_row is None and app_slug != "default":
            raise ValueError(
                f"{ERR_APPLICATION_NOT_FOUND}: application not found")
        if app_row is not None:
            internal["applicationCreatedAt"] = app_row["created_at"]
        internal["applicationSlug"] = app_slug
        if not _pending_management(
                conn, target_kind="ociRepository", target_uri=uri) \
                and not _pending_delete_application(conn, app_slug) \
                and scope["status"] == status:
            changed = False

    if not changed:
        return {"operation": None, "created": False, "noop": True}

    request_payload: dict[str, Any] = {
        "operationType": operation_type,
        "target": canonical_target,
    }
    if application is not None:
        request_payload["application"] = application
    if status is not None:
        request_payload["status"] = status
    request_payload.update(internal)
    request_json = json.dumps(
        request_payload, ensure_ascii=False, sort_keys=True)
    target_kind = (APPLICATION_TARGET_KIND
                   if canonical_target["kind"] == APPLICATION_TARGET_KIND
                   else "ociRepository")
    target_uri = (canonical_target.get("slug")
                  if target_kind == APPLICATION_TARGET_KIND
                  else canonical_target["uri"])
    op_id = stable_id(_OP_PREFIX, f"{effective_key}|{now}")
    conn.execute(
        """
        INSERT INTO operations (
            id, operation_type, target_kind, target_uri, target_digest,
            target_id, request_json, requested_by, idempotency_key,
            status, attempt_count, max_attempts,
            created_at, queued_at, updated_at
        ) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?, 'queued', 0, 1, ?, ?, ?)
        """,
        (op_id, operation_type, target_kind, target_uri, request_json,
         requested_by, effective_key, now, now, now),
    )
    conn.execute(
        """
        INSERT INTO operation_events (
            operation_id, sequence, event_type, status, message,
            details_json, created_at
        ) VALUES (?, 1, 'created', 'queued', 'operation created', '{}', ?)
        """,
        (op_id, now),
    )
    row = conn.execute(
        "SELECT * FROM operations WHERE id = ?", (op_id,),
    ).fetchone()
    return {"operation": _management_operation_dict(row),
            "created": True, "noop": False}


def _selection_guard_repository_uris(
    validated: dict[str, Any], selection_document: Any,
) -> list[str]:
    """Canonical Repository URIs of one canonical selection request."""
    request = validated.get("request") or {}
    adapter_by_id = getattr(selection_document, "adapter_by_id", None)
    adapter = (adapter_by_id.get(request.get("adapterId"))
               if isinstance(adapter_by_id, Mapping) else None)
    origin = getattr(adapter, "registry_origin", None)
    if not isinstance(origin, str) or not origin:
        return []
    uris: list[str] = []
    for entry in request.get("targets", []):
        if not isinstance(entry, dict):
            continue
        try:
            uris.append(scope_repository_uri(
                origin, entry.get("repository")))
        except (ScopePersistenceError, TypeError):
            continue
    return uris


def _guard_repository_uris(
    conn: sqlite3.Connection,
    operation_type: str,
    validated: dict[str, Any],
    selection_document: Any,
) -> list[str]:
    """Resolve the canonical Repository URIs a creation must be checked on.

    Management and source Operations are exempt.  OCI Artifact targets resolve
    through the authoritative ``artifacts.repository_uri`` by ``target_id``;
    ``ociRepository`` targets use the canonical ``target_uri``; selection
    requests resolve every repository through the server-fixed adapter origin.
    An unresolvable target yields no URI (the existing per-entry checks stay
    authoritative) and is never a false rejection.
    """
    if operation_type in MANAGEMENT_OPERATION_TYPES \
            or operation_type in SOURCE_OPERATION_TYPES:
        return []
    if operation_type == SELECTION_OPERATION_TYPE:
        return _selection_guard_repository_uris(
            validated, selection_document)
    target_kind = validated.get("target_kind")
    if target_kind in ("sourceRevision", APPLICATION_TARGET_KIND):
        return []
    uris: list[str] = []
    target_id = validated.get("target_id")
    if isinstance(target_id, str) and target_id:
        row = conn.execute(
            "SELECT repository_uri FROM artifacts WHERE id = ?",
            (target_id,),
        ).fetchone()
        if row is not None:
            repository_uri = row["repository_uri"]
            if isinstance(repository_uri, str) and repository_uri:
                uris.append(repository_uri)
    if not uris:
        target_uri = validated.get("target_uri")
        if isinstance(target_uri, str) and target_uri.startswith("oci://"):
            from ..shared import parse_canonical_oci_repository_uri
            try:
                uris.append(parse_canonical_oci_repository_uri(target_uri))
            except ValueError:
                pass
    return uris


def _reject_inactive_operation_target(
    conn: sqlite3.Connection,
    operation_type: str,
    validated: dict[str, Any],
    selection_document: Any,
) -> None:
    """Shared creation boundary: an inactive repository accepts no new work.

    Runs inside the caller's creation transaction, after target validation and
    after the idempotency replay return, before any Operation/event INSERT.
    Management and source Operations are exempt; already queued/running rows
    are never touched.
    """
    uris = _guard_repository_uris(
        conn, operation_type, validated, selection_document)
    unique = tuple(sorted(set(uris)))
    if not unique:
        return
    placeholders = ",".join("?" for _ in unique)
    row = conn.execute(
        "SELECT 1 FROM scope_repositories WHERE status = 'inactive' "
        f"AND repository_uri IN ({placeholders}) LIMIT 1",
        unique,
    ).fetchone()
    if row is not None:
        raise ValueError(
            f"{ERR_REPOSITORY_INACTIVE}: the repository is inactive")


def create_operation(
    conn: sqlite3.Connection,
    *,
    operation_type: str,
    target: dict[str, Any],
    requested_by: str,
    idempotency_key: str | None,
    ops_config: dict[str, Any],
    result_object_sha256: str | None = None,
    upstream_id: str | None = None,
    repository_path: str | None = None,
    selection_request: dict[str, Any] | None = None,
    selection_document: Any = None,
    batch_snapshot: dict[str, Any] | None = None,
    expected_basis: dict[str, Any] | None = None,
    verification_request: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create an idempotent Operation in a single transaction.

    Args:
        conn: An open SQLite connection (caller manages transaction).
        operation_type: One of the valid operation types.
        target: The target dict with kind, artifactId/revisionId, etc.
        requested_by: Human-readable requester identifier.
        idempotency_key: Client-supplied key, or None to auto-derive.
        ops_config: The operations config dict from the Config object.
        result_object_sha256: Optional trusted-build result object digest
            (64 lowercase hex).  Stored in request_json so the Worker can
            read the exact object it must validate before writing a
            source_artifact_links row.  Never a trust anchor by itself.
        upstream_id: Optional trusted-upstream policy id (Phase B).  Stored
            in request_json so the Worker resolves the exact server-fixed
            upstream identity; it is a config selector, never an arbitrary URL.
        repository_path: Phase 2 — the client-declared upstream repository
            path (``verify-upstream`` only).  For a ``user-declared`` entry it
            is required and passes the shared repository validator with the
            entry's configured registry; for a ``fixed`` entry it must be
            absent or exactly equal to the configured repository.  The final
            canonical path is stored in ``request_json`` and participates in
            the idempotency body identity.
        selection_request: v0.1 Slice 1 — the typed ``request`` object of a
            sync-repository-selection operation (schema / adapterId / targets,
            no credential/origin/url/header).  Normalised purely BEFORE the
            idempotency lookup; the Worker re-validates it against current
            server config before running the generic OCI discovery engine.
        selection_document: v0.1 Slice 1 — the immutable validated v2 server
            document used to authorise ``selection_request.adapterId``.  It is
            REQUIRED for a sync-repository-selection operation: a missing
            document, an unknown adapter, a non-OCI adapter or an adapter that
            does not declare ``EVIDENCE_SOURCE_COLLECT`` fails closed before the
            idempotency lookup / INSERT with zero Operation writes.

    Returns:
        Dict with the operation record and whether it was created or
        already existed.
    """
    # Reject retired operation types before any idempotency lookup or write.
    if operation_type in RETIRED_OPERATION_TYPES:
        raise ValueError(f"{ERR_OPERATION_TYPE_RETIRED}: {operation_type}")

    # Validate operation type.
    if operation_type not in _VALID_OPERATION_TYPES:
        raise ValueError(f"unknown operation type: {operation_type}")

    # The repository-selection sync Operation requires its typed request.
    if operation_type == SELECTION_OPERATION_TYPE:
        if selection_request is None:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: request is required for "
                f"{SELECTION_OPERATION_TYPE}"
            )

    # v0.1 Slice 1: the selection request is normalised purely (no DB state)
    # and the adapter is validated against the immutable server document
    # BEFORE the idempotency lookup / INSERT (F01).  The Worker re-checks it as
    # defense in depth.
    canonical_selection_request: dict[str, Any] | None = None
    if operation_type == SELECTION_OPERATION_TYPE:
        canonical_selection_request = _pure_normalize_selection_request(
            selection_request)
        require_collectable_selection_adapter(
            selection_document, canonical_selection_request["adapterId"])

    # Validate optional trusted-build result object digest.
    if result_object_sha256 is not None:
        try:
            validate_sha256_digest_hex(result_object_sha256)
        except ValueError as exc:
            raise ValueError(f"{ERR_INVALID_TARGET}: {exc}")

    # Validate optional trusted-upstream policy id.
    if upstream_id is not None:
        if not isinstance(upstream_id, str):
            raise ValueError(f"{ERR_INVALID_TARGET}: upstreamId must be a string")
        stripped_upstream = upstream_id.strip()
        if not stripped_upstream:
            raise ValueError(f"{ERR_INVALID_TARGET}: upstreamId must not be empty")
        if len(stripped_upstream) > 128:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: upstreamId exceeds maximum length of 128"
            )
        for ch in stripped_upstream:
            if ord(ch) < 0x20:
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: upstreamId contains control characters"
                )
        upstream_id = stripped_upstream
    else:
        if operation_type == "verify-upstream":
            raise ValueError(
                f"{ERR_INVALID_TARGET}: verify-upstream requires upstreamId"
            )

    batch_snapshot_payload: dict[str, str] | None = None
    parsed_batch_snapshot = None
    if operation_type == "attest-crl-observation":
        from ..per_evidence_verification import (
            PerEvidenceRequestError,
            parse_batch_snapshot,
        )
        if batch_snapshot is not None:
            try:
                parsed_batch_snapshot = parse_batch_snapshot(batch_snapshot)
                batch_snapshot_payload = parsed_batch_snapshot.to_json()
            except PerEvidenceRequestError as exc:
                raise ValueError(f"{exc.code}: {exc}") from None
    elif batch_snapshot is not None:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: manifestSnapshot is only accepted for "
            f"attest-crl-observation"
        )

    verification_payload: dict[str, Any] | None = None
    stored_basis: dict[str, str] | None = None
    manifest_declared = False
    if operation_type == "verify-evidence":
        from ..per_evidence_verification import (
            MANIFEST_KIND,
            PerEvidenceRequestError,
            complete_basis,
            external_request_metadata,
            manifest_request_metadata,
            validate_request,
        )
        if not isinstance(verification_request, dict):
            raise ValueError(
                f"{ERR_INVALID_TARGET}: verify-evidence requires request")
        try:
            verified_request, _raw_object = validate_request(
                verification_request)
        except PerEvidenceRequestError as exc:
            raise ValueError(f"{exc.code}: {exc}") from None
        values = complete_basis(expected_basis)
        if values is not None:
            stored_basis = {
                "precisePolicyDigest": values[0],
                "signerId": values[1],
                "publicKeySha256": values[2],
                "trustAnchorDigest": values[3],
            }
        if verified_request.kind == MANIFEST_KIND:
            verification_payload = manifest_request_metadata(verified_request)
            manifest_declared = True
        else:
            verification_payload = external_request_metadata(verified_request)
    elif verification_request is not None:
        raise ValueError(
            f"{ERR_INVALID_TARGET}: request is only accepted for "
            f"verify-evidence"
        )

    # Phase 2: repositoryPath is a verify-upstream-only selector.  Reject it
    # for every other operation type so a stray field can never be smuggled
    # into a different request body.
    if repository_path is not None and operation_type != "verify-upstream":
        raise ValueError(
            f"{ERR_INVALID_TARGET}: repositoryPath is only accepted for "
            f"verify-upstream"
        )

    # Phase 2 (design §7.2): resolve the trusted upstream entry and compute
    # the final canonical repository path BEFORE the idempotency identity so
    # the auto key and the conflict comparison both include upstreamId +
    # repositoryPath.  The registry is only ever resolved from server config;
    # the client path can never change the registry, scheme, token realm,
    # header or credential.
    upstream_entry: dict[str, Any] | None = None
    final_repository_path: str | None = None
    if operation_type == "verify-upstream":
        trusted_upstreams = ops_config.get("trusted_upstreams", [])
        for entry in trusted_upstreams:
            if entry.get("id") == upstream_id:
                upstream_entry = entry
                break
        if upstream_entry is None:
            raise ValueError(
                f"{ERR_UPSTREAM_NOT_CONFIGURED}: trusted upstream "
                f"'{upstream_id}' is not configured"
            )
        declared_gate = bool(
            ops_config.get("user_declared_upstreams_enabled", False))
        if upstream_entry.get("mode") == "user-declared" and not declared_gate:
            raise ValueError(
                f"{ERR_UPSTREAM_DECLARED_MODE_DISABLED}: trusted upstream "
                f"'{upstream_id}' is a registry-level user-declared entry "
                f"whose client path is not enabled yet"
            )
        if upstream_entry.get("mode") == "user-declared":
            if repository_path is None or repository_path == "":
                raise ValueError(
                    "repository_path_required: verify-upstream requires a "
                    "repositoryPath for a user-declared upstream"
                )
            try:
                final_repository_path = validate_upstream_repository_path(
                    repository_path,
                    configured_registry=upstream_entry["registry"],
                )
            except UpstreamRepositoryPathError as exc:
                raise ValueError(f"{exc.code}: {exc}") from None
        else:
            configured = upstream_entry.get("repository")
            # Only ``None`` means "field absent" (design §7.2): any provided
            # string — including an explicit ``""`` — must equal the
            # configured path RAW.  An empty string is never silently repaired
            # into the configured path.
            if repository_path is not None:
                if repository_path != configured:
                    raise ValueError(
                        f"{ERR_UPSTREAM_FIXED_REPOSITORY_MISMATCH}: "
                        f"repositoryPath must exactly equal the configured "
                        f"fixed repository"
                    )
            final_repository_path = configured

    target_kind = target.get("kind", "")
    if target_kind not in _VALID_TARGET_KINDS:
        raise ValueError(f"{ERR_INVALID_TARGET}: unknown target kind '{target_kind}'")

    # Phase G2/G3: canonicalize the target FIRST so the idempotency identity,
    # the conflict comparison and the stored request_json all use the canonical
    # payload (never the raw client spelling, e.g. host case or percent-encoding
    # variants).  Two spellings that normalise to the same identity are the same
    # idempotent request.
    canonical_target = target
    if operation_type == SELECTION_OPERATION_TYPE:
        # v0.1 Slice 1: the selection target is a fixed sentinel tuple, never
        # an OCI repository URI, so it bypasses the URI parser entirely.  The
        # RAW client tuple is validated before it is canonicalised (a stray
        # kind/uri can never be silently repaired).
        if set(target) != {"kind", "uri"} \
                or target.get("kind") != SELECTION_TARGET_KIND \
                or target.get("uri") != SELECTION_TARGET_URI:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: invalid selection target tuple")
        canonical_target = {"kind": SELECTION_TARGET_KIND,
                            "uri": SELECTION_TARGET_URI}
    elif target_kind == "ociRepository":
        for key in target:
            if key not in ("kind", "uri"):
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: unknown target field '{key}'"
                )
        from ..shared import parse_canonical_oci_repository_uri
        try:
            canonical_uri = parse_canonical_oci_repository_uri(
                target.get("uri", "")
            )
        except ValueError as exc:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: invalid repository uri: {exc}")
        canonical_target = {"kind": "ociRepository", "uri": canonical_uri}
    elif target_kind == "evidence":
        allowed = {"kind", "artifactId", "evidenceId", "repositoryUri", "digest"}
        for key in target:
            if key not in allowed:
                raise ValueError(
                    f"{ERR_INVALID_TARGET}: unknown target field '{key}'"
                )
        from ..shared import parse_canonical_oci_repository_uri
        try:
            canonical_uri = parse_canonical_oci_repository_uri(
                target.get("repositoryUri", "")
            )
        except ValueError as exc:
            raise ValueError(
                f"{ERR_INVALID_TARGET}: invalid repository uri: {exc}")
        canonical_target = {
            "kind": "evidence",
            "artifactId": target.get("artifactId"),
            "evidenceId": target.get("evidenceId"),
            "repositoryUri": canonical_uri,
            "digest": target.get("digest"),
        }
    # Build the idempotency key first (before target validation so we
    # can check for conflicts).  For the selection sentinel the identity is
    # the canonical URI in target.uri.
    if target_kind in ("ociRepository",):
        key_uri = canonical_target["uri"]
        key_digest: str | None = None
    else:
        key_uri = canonical_target.get("repositoryUri",
                                        canonical_target.get("artifactId",
                                            canonical_target.get("revisionId", "")))
        key_digest = canonical_target.get("digest",
                                          canonical_target.get("commitSha"))
    # Phase 2: the auto idempotency identity for verify-upstream includes the
    # upstream selector and the final repository path so two different
    # selectors/paths never share an auto key (design §7.2).
    seed_extra = None
    if operation_type == "verify-upstream" and final_repository_path is not None:
        seed_extra = f"{upstream_id}|{final_repository_path}"
    elif operation_type == "verify-evidence":
        seed_extra = canonical_target.get("evidenceId")
    effective_key = _compose_idempotency_key(
        operation_type, target_kind, key_uri, key_digest,
        idempotency_key, seed_extra=seed_extra,
    )

    # Check if this idempotency key already exists.
    existing = conn.execute(
        "SELECT id, operation_type, target_kind, target_uri, target_digest, "
        "status, created_at, updated_at, request_json "
        "FROM operations WHERE idempotency_key = ?",
        (effective_key,),
    ).fetchone()

    if existing is not None:
        # Verify the request matches what was already stored.
        try:
            stored_request = json.loads(existing["request_json"])
        except (json.JSONDecodeError, TypeError):
            stored_request = {}

        stored_target = stored_request.get("target", {})
        new_target_uri = canonical_target.get("repositoryUri", "")
        new_target_digest = canonical_target.get("digest",
                                                 canonical_target.get("commitSha", ""))
        if target_kind in ("ociRepository",):
            new_target_uri = canonical_target["uri"]
            new_target_digest = None

        # Phase G3/G4: the canonical (pure-normalised) request payload is what
        # is compared — never the raw client spelling.
        new_request = (
            canonical_selection_request
            if operation_type == SELECTION_OPERATION_TYPE
            else None
        )

        # Compare every key field so that the same idempotency key with
        # a different digest or artifactId returns 409 instead of silently
        # returning the old operation.
        # Phase 2: the stored upstream selector AND the final repository path
        # are part of the body identity — the same key with a different
        # upstream or path is a 409.  A legacy Phase 1 operation stored no
        # repositoryPath; the current (mutable) config must NEVER be used to
        # guess what path that history actually used — the fixed repository may
        # have drifted since.  Such a row therefore cannot prove the same Phase
        # 2 body identity and always conflicts: fail closed, never reuse.
        stored_upstream_path = stored_request.get("repositoryPath")
        if (stored_request.get("operationType") != operation_type
                or stored_target.get("kind") != target_kind
                or stored_target.get("repositoryUri",
                    stored_target.get("artifactId",
                        stored_target.get("revisionId", ""))) != canonical_target.get("repositoryUri",
                            canonical_target.get("artifactId",
                                canonical_target.get("revisionId", "")))
                or stored_target.get("uri") != canonical_target.get("uri")
                or stored_target.get("digest") != canonical_target.get("digest")
                or stored_target.get("artifactId") != canonical_target.get("artifactId")
                or stored_target.get("commitSha") != canonical_target.get("commitSha")
                or stored_target.get("revisionId") != canonical_target.get("revisionId")
                or stored_target.get("evidenceId") != canonical_target.get("evidenceId")
                or stored_request.get("resultObjectSha256") != result_object_sha256
                or stored_request.get("upstreamId") != upstream_id
                or stored_request.get("manifestSnapshot") \
                    != batch_snapshot_payload
                or (operation_type == "verify-evidence"
                    and (stored_request.get("verificationRequest")
                         != verification_payload
                         or stored_request.get("expectedBasis")
                         != stored_basis))
                or (operation_type == "verify-upstream"
                    and stored_upstream_path != final_repository_path)
                or stored_request.get("request") != new_request):
            raise ValueError(
                f"{ERR_IDEMPOTENCY_CONFLICT}: different request body for "
                f"the same idempotency key"
            )

        return {
            "operation": {
                "id": existing["id"],
                "operationType": existing["operation_type"],
                "targetKind": existing["target_kind"],
                "targetUri": existing["target_uri"],
                "targetDigest": existing["target_digest"],
                "status": existing["status"],
                "createdAt": existing["created_at"],
                "updatedAt": existing["updated_at"],
                "links": {"self": f"/api/v1/operations/{existing['id']}"},
            },
            "created": False,
        }

    # Validate target.
    gitea_targets: set[str] = set()
    for app in ops_config.get("sync_applications", []):
        for gr in app.get("gitea_repositories", []):
            gitea_targets.add(f"gitea:{gr['owner']}/{gr['repository']}")

    if operation_type == SELECTION_OPERATION_TYPE:
        validated = _validate_selection_target(
            operation_type, target_kind, canonical_target,
            canonical_selection_request,
        )
    else:
        validated = _validate_target(
            conn, operation_type, target_kind, canonical_target,
            gitea_targets,
        )

    # Shared Tier 1/2 creation gate: any resolved canonical Repository URI that
    # is now inactive rejects this new Operation before INSERT.  Replays of an
    # existing key returned above are never rolled back.
    _reject_inactive_operation_target(
        conn, operation_type, validated, selection_document)

    # Phase 2 F1: the manifest execution snapshot is frozen inside this
    # creation transaction from the server-side signed member set (the same
    # member filter the signer path uses).  A client declaration that does not
    # exactly equal the frozen setDigest/v1 is rejected with zero Operation
    # writes; the declaration is never persisted as the snapshot.
    manifest_snapshot_payload: dict[str, str] | None = None
    if manifest_declared:
        from ..per_evidence_verification import (
            PerEvidenceRequestError,
            derive_manifest_snapshot,
        )
        try:
            manifest_snapshot_payload = derive_manifest_snapshot(
                conn, validated["target_id"])
        except PerEvidenceRequestError as exc:
            raise ValueError(f"{exc.code}: {exc}") from None
        declared_manifest = verification_payload["manifest"]
        if (declared_manifest["setDigest"]
                != manifest_snapshot_payload["setDigest"]
                or declared_manifest["setDigestVersion"]
                != manifest_snapshot_payload["setDigestVersion"]):
            raise ValueError(
                "manifest_snapshot_declared_mismatch: request setDigest does "
                "not match the current server-side signed set")

    if operation_type == "attest-crl-observation":
        from ..per_evidence_verification import (
            PerEvidenceRequestError,
            complete_basis,
            validate_batch_snapshot_current,
        )
        if complete_basis(expected_basis) is not None:
            try:
                validate_batch_snapshot_current(
                    conn, validated["target_id"], parsed_batch_snapshot,
                    expected_basis)
            except PerEvidenceRequestError as exc:
                raise ValueError(f"{exc.code}: {exc}") from None

    # Phase B/2: verify-upstream requires the configured trusted upstream to
    # explicitly allow the target repository (the optional targets list is a
    # pure range-narrower — empty for user-declared means "any managed
    # Artifact", non-empty requires an exact hit).  The upstream entry and the
    # final repository path were resolved earlier, before the idempotency
    # identity; only the target binding is re-checked here against the
    # validated Artifact URI.
    if operation_type == "verify-upstream":
        if upstream_entry.get("mode") == "fixed":
            if validated["target_uri"] not in upstream_entry.get(
                "allowed_target_repositories", []
            ):
                raise ValueError(
                    f"{ERR_UPSTREAM_TARGET_NOT_ALLOWED}: repository "
                    f"{validated['target_uri']} is not allowed for upstream "
                    f"'{upstream_id}'"
                )
        else:
            targets = upstream_entry.get("allowed_target_repositories", [])
            if targets and validated["target_uri"] not in targets:
                raise ValueError(
                    f"{ERR_UPSTREAM_TARGET_NOT_ALLOWED}: repository "
                    f"{validated['target_uri']} is not allowed for upstream "
                    f"'{upstream_id}'"
                )

    # Phase 2 (design §7.2/§11): the G5 active-operation gate must hold inside
    # the creation transaction — a second verify-upstream for the same
    # Artifact must not be queued while one is already queued/running.  The
    # same-key replay path above already returned the original Operation, so
    # any request reaching here is a genuinely different key/payload and must
    # not create an overlapping row.  This check runs on the same write
    # connection/lock as the INSERT below; an eligibility snapshot or UI guard
    # is never a substitute.
    if operation_type == "verify-upstream":
        active = conn.execute(
            "SELECT id FROM operations "
            "WHERE operation_type = ? AND target_id = ? "
            "AND status IN ('queued', 'running') LIMIT 1",
            (operation_type, validated["target_id"]),
        ).fetchone()
        if active is not None:
            raise ValueError(
                f"{ERR_OPERATION_ALREADY_RUNNING}: a verify-upstream "
                f"operation for this artifact is already queued or running"
            )

    # Generate operation ID.
    now = utcnow()
    op_seed = f"{effective_key}|{now}"
    op_id = stable_id(_OP_PREFIX, op_seed)

    # Build request_json (without secrets).  The canonical target is stored so
    # the idempotency comparison and the Worker see the same normalized URI.
    request_payload: dict[str, Any] = {
        "operationType": operation_type,
        "target": canonical_target,
    }
    if result_object_sha256 is not None:
        request_payload["resultObjectSha256"] = result_object_sha256
    if upstream_id is not None:
        request_payload["upstreamId"] = upstream_id
    if operation_type == "verify-upstream" and final_repository_path is not None:
        # The final canonical path — the Worker's Phase 3 contract reads
        # exactly this value and never re-derives it from client input.
        request_payload["repositoryPath"] = final_repository_path
    if operation_type == SELECTION_OPERATION_TYPE:
        # The canonical, non-secret repository-selection request.
        request_payload["request"] = validated["request"]
    if batch_snapshot_payload is not None:
        request_payload["manifestSnapshot"] = batch_snapshot_payload
    if verification_payload is not None:
        request_payload["verificationRequest"] = verification_payload
        request_payload["expectedBasis"] = stored_basis
    if manifest_snapshot_payload is not None:
        request_payload["manifestVerificationSnapshot"] = (
            manifest_snapshot_payload)
    request_json = json.dumps(request_payload, ensure_ascii=False, sort_keys=True)

    # Insert operation.
    conn.execute(
        """
        INSERT INTO operations (
            id, operation_type, target_kind, target_uri, target_digest,
            target_id, request_json, requested_by, idempotency_key,
            status, attempt_count, max_attempts,
            created_at, queued_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, 1, ?, ?, ?)
        """,
        (
            op_id, operation_type, validated["target_kind"],
            validated["target_uri"], validated["target_digest"],
            validated["target_id"], request_json, requested_by,
            effective_key, now, now, now,
        ),
    )

    # Insert initial event (sequence=1).
    created_details: dict[str, Any] = {}
    if batch_snapshot_payload is not None:
        created_details["manifestSnapshot"] = batch_snapshot_payload
    conn.execute(
        """
        INSERT INTO operation_events (
            operation_id, sequence, event_type, status, message,
            details_json, created_at
        ) VALUES (?, 1, 'created', 'queued', 'operation created', ?, ?)
        """,
        (op_id, json.dumps(created_details, ensure_ascii=False,
                           sort_keys=True), now),
    )

    return {
        "operation": {
            "id": op_id,
            "operationType": operation_type,
            "targetKind": validated["target_kind"],
            "targetUri": validated["target_uri"],
            "targetDigest": validated["target_digest"],
            "status": "queued",
            "createdAt": now,
            "updatedAt": now,
            "links": {"self": f"/api/v1/operations/{op_id}"},
        },
        "created": True,
    }


# ---------------------------------------------------------------------------
# Claim
# ---------------------------------------------------------------------------

def _family_predicate(family: str) -> tuple[str, tuple]:
    """Return the closed operation-family SQL predicate and its parameters.

    crl-core has a single Worker family: every valid Operation type is
    claimable.  The predicate is closed (no caller can supply an arbitrary
    SQL fragment).
    """
    if family not in ("legacy",):
        raise ValueError("invalid worker family")
    return "1 = 1", ()


def claim_next(
    conn: sqlite3.Connection,
    worker_id: str,
    lease_seconds: int,
    operation_id: str | None = None,
    family: str = "legacy",
    claimable_types: frozenset[str] | None = None,
) -> dict[str, Any] | None:
    """Atomically claim the earliest queued (or a specific) operation.

    Uses a conditional UPDATE to avoid the TOCTOU gap.  SQLite does not
    support SELECT FOR UPDATE, so we use a single UPDATE with WHERE and
    check rowcount.

    Args:
        conn: Open SQLite connection.
        worker_id: The worker claiming the operation.
        lease_seconds: Lease duration in seconds.
        operation_id: If not None, only claim this specific operation.
        family: Closed worker-family selector (only ``legacy``).

    Returns:
        Dict with operation and lease_token, or None if no claimable
        operation was found.
    """
    predicate, predicate_params = _family_predicate(family)
    now = utcnow()
    lease_token = secrets.token_hex(32)
    mgmt_placeholders = ",".join("?" for _ in MANAGEMENT_OPERATION_TYPES)
    mgmt_params = tuple(sorted(MANAGEMENT_OPERATION_TYPES))
    type_sql = ""
    type_params: tuple[str, ...] = ()
    if claimable_types is not None:
        closed = tuple(sorted(claimable_types))
        type_sql = " AND operation_type IN (" + ",".join("?" for _ in closed) + ")"
        type_params = closed
    # Compute lease expiry in SQL (UTC ISO 8601).
    conn.execute("BEGIN IMMEDIATE")
    try:
        running_management = conn.execute(
            "SELECT 1 FROM operations WHERE status = 'running' "
            f"AND operation_type IN ({mgmt_placeholders}) LIMIT 1",
            mgmt_params,
        ).fetchone()
        if operation_id is not None:
            row = conn.execute(
                f"SELECT id, operation_type, status, created_at FROM operations "
                f"WHERE id = ? AND (status = 'queued' OR ("
                f"status = 'running' AND operation_type = 'attest-crl-observation' "
                f"AND lease_expires_at IS NOT NULL AND lease_expires_at < ? "
                f"AND request_json LIKE '%\"signingRequestId\"%') OR ("
                f"status = 'running' AND operation_type = 'verify-evidence' "
                f"AND lease_expires_at IS NOT NULL AND lease_expires_at < ?)) "
                f"AND {predicate}{type_sql}",
                (operation_id, now, now, *predicate_params, *type_params),
            ).fetchone()
            if row is None:
                conn.rollback()
                return None
            if row["operation_type"] in MANAGEMENT_OPERATION_TYPES:
                if running_management is not None:
                    conn.rollback()
                    return None
                earlier = conn.execute(
                    "SELECT 1 FROM operations WHERE status = 'queued' "
                    f"AND operation_type IN ({mgmt_placeholders}) "
                    "AND (created_at < ? OR (created_at = ? AND id < ?)) "
                    "LIMIT 1",
                    (*mgmt_params, row["created_at"], row["created_at"],
                     row["id"]),
                ).fetchone()
                if earlier is not None:
                    conn.rollback()
                    return None
            target_id = row["id"]
            target_type = row["operation_type"]
            recovered = row["status"] == "running"
        else:
            row = None
            if running_management is None:
                row = conn.execute(
                    f"SELECT id, operation_type, status FROM operations "
                    f"WHERE status = 'queued' AND {predicate} "
                    f"AND operation_type IN ({mgmt_placeholders})"
                    f"{type_sql} "
                    f"ORDER BY created_at ASC, id ASC LIMIT 1",
                    (*predicate_params, *mgmt_params, *type_params),
                ).fetchone()
            if row is None:
                row = conn.execute(
                    f"SELECT id, operation_type, status FROM operations "
                    f"WHERE status = 'queued' AND {predicate} "
                    f"AND operation_type NOT IN ({mgmt_placeholders})"
                    f"{type_sql} "
                    f"ORDER BY created_at ASC, id ASC LIMIT 1",
                    (*predicate_params, *mgmt_params, *type_params),
                ).fetchone()
            if row is None:
                row = conn.execute(
                    f"SELECT id, operation_type, status FROM operations "
                    f"WHERE status = 'running' "
                    f"AND operation_type = 'attest-crl-observation' "
                    f"AND lease_expires_at IS NOT NULL AND lease_expires_at < ? "
                    f"AND request_json LIKE '%\"signingRequestId\"%' "
                    f"AND {predicate}{type_sql} "
                    f"ORDER BY created_at ASC, id ASC LIMIT 1",
                    (now, *predicate_params, *type_params),
                ).fetchone()
            if row is None:
                row = conn.execute(
                    f"SELECT id, operation_type, status FROM operations "
                    f"WHERE status = 'running' "
                    f"AND operation_type = 'verify-evidence' "
                    f"AND lease_expires_at IS NOT NULL AND lease_expires_at < ? "
                    f"AND {predicate}{type_sql} "
                    f"ORDER BY created_at ASC, id ASC LIMIT 1",
                    (now, *predicate_params, *type_params),
                ).fetchone()
            if row is None:
                conn.rollback()
                return None
            target_id = row["id"]
            target_type = row["operation_type"]
            recovered = row["status"] == "running"

        # Compute lease_expires_at in SQL using datetime() function.
        result = conn.execute(
            """
            UPDATE operations
            SET status = 'running',
                attempt_count = attempt_count
                    + CASE WHEN status = 'queued' THEN 1 ELSE 0 END,
                worker_id = ?,
                lease_token = ?,
                lease_expires_at = datetime(?, '+' || ? || ' seconds'),
                heartbeat_at = ?,
                started_at = COALESCE(started_at, ?),
                updated_at = ?
            WHERE id = ? AND (status = 'queued' OR (
                status = 'running' AND operation_type = 'attest-crl-observation'
                AND lease_expires_at IS NOT NULL AND lease_expires_at < ?
                AND request_json LIKE '%"signingRequestId"%') OR (
                status = 'running' AND operation_type = 'verify-evidence'
                AND lease_expires_at IS NOT NULL AND lease_expires_at < ?))
            """,
            (worker_id, lease_token, now, lease_seconds, now, now, now,
             target_id, now, now),
        )

        if result.rowcount != 1:
            conn.rollback()
            return None

        # Read back the lease_expires_at.
        updated = conn.execute(
            "SELECT id, operation_type, target_kind, target_uri, "
            "target_digest, target_id, attempt_count, lease_expires_at, "
            "started_at FROM operations WHERE id = ?",
            (target_id,),
        ).fetchone()

        # F4: the first-claim/recovery eligibility decision MUST happen inside
        # the SAME transaction that just acquired the lease.  A rejection is
        # written by the lease holder as the Operation terminal state (zero
        # Verifier calls, zero per-evidence rows); the claim never commits an
        # eligible-looking lease that a later connection would have to judge.
        precommit_error = None
        if updated["operation_type"] == "verify-evidence":
            scope = conn.execute(
                "SELECT status FROM scope_repositories "
                "WHERE repository_uri = ?",
                (updated["target_uri"],),
            ).fetchone()
            if scope is None:
                precommit_error = "repository_not_in_scope"
            elif not recovered and scope["status"] != "active":
                precommit_error = "repository_inactive"
            if precommit_error is not None:
                finish_operation(
                    conn,
                    target_id,
                    lease_token,
                    "failed",
                    error_code=precommit_error,
                    error_message=(
                        "verification target is not eligible at claim time"),
                    event_message=(
                        f"verify-evidence claim rejected: {precommit_error}"),
                )
                conn.commit()
                return {
                    "id": updated["id"],
                    "operation_type": updated["operation_type"],
                    "target_kind": updated["target_kind"],
                    "target_uri": updated["target_uri"],
                    "target_digest": updated["target_digest"],
                    "target_id": updated["target_id"],
                    "attempt_count": updated["attempt_count"],
                    "recovered": recovered,
                    "lease_token": lease_token,
                    "lease_expires_at": updated["lease_expires_at"],
                    "started_at": updated["started_at"],
                    "precommit_error": precommit_error,
                }

        # Compute next sequence.
        max_seq = conn.execute(
            "SELECT COALESCE(MAX(sequence), 0) as mx "
            "FROM operation_events WHERE operation_id = ?",
            (target_id,),
        ).fetchone()["mx"]
        next_seq = max_seq + 1

        claimed_details = json.dumps({"worker_id": worker_id})
        conn.execute(
            """INSERT INTO operation_events
               (operation_id, sequence, event_type, status, message,
                details_json, created_at)
               VALUES (?, ?, 'claimed', 'running', 'operation claimed by worker',
                       ?, ?)""",
            (target_id, next_seq, claimed_details, now),
        )

        conn.commit()
        return {
            "id": updated["id"],
            "operation_type": updated["operation_type"],
            "target_kind": updated["target_kind"],
            "target_uri": updated["target_uri"],
            "target_digest": updated["target_digest"],
            "target_id": updated["target_id"],
            "attempt_count": updated["attempt_count"],
            "recovered": recovered,
            "lease_token": lease_token,
            "lease_expires_at": updated["lease_expires_at"],
            "started_at": updated["started_at"],
        }
    except Exception:
        conn.rollback()
        raise


# ---------------------------------------------------------------------------
# Heartbeat
# ---------------------------------------------------------------------------

def heartbeat(
    conn: sqlite3.Connection,
    operation_id: str,
    lease_token: str,
    lease_seconds: int,
) -> bool:
    """Extend the lease on a running operation.

    Returns True if the heartbeat succeeded (rowcount == 1).
    Returns False if the lease is stale or operation is not running.
    """
    now = utcnow()
    conn.execute("BEGIN IMMEDIATE")
    try:
        result = conn.execute(
            """
            UPDATE operations
            SET heartbeat_at = ?,
                lease_expires_at = datetime(?, '+' || ? || ' seconds'),
                updated_at = ?
            WHERE id = ? AND lease_token = ? AND status = 'running'
            """,
            (now, now, lease_seconds, now, operation_id, lease_token),
        )
        ok = result.rowcount == 1
        if ok:
            # Add a heartbeat event (sequence).
            max_seq = conn.execute(
                "SELECT COALESCE(MAX(sequence), 0) as mx "
                "FROM operation_events WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()["mx"]
            conn.execute(
                """INSERT INTO operation_events
                   (operation_id, sequence, event_type, status, message,
                    details_json, created_at)
                   VALUES (?, ?, 'heartbeat', 'running', 'worker heartbeat',
                           '{}', ?)""",
                (operation_id, max_seq + 1, now),
            )
            conn.commit()
        else:
            conn.rollback()
        return ok
    except Exception:
        conn.rollback()
        raise


# ---------------------------------------------------------------------------
# Finish (terminal state)
# ---------------------------------------------------------------------------

def finish_operation(
    conn: sqlite3.Connection,
    operation_id: str,
    lease_token: str,
    status: str,
    *,
    error_code: str | None = None,
    error_message: str | None = None,
    status_reason: str | None = None,
    result_json: str | None = None,
    result_object_uri: str | None = None,
    result_object_sha256: str | None = None,
    event_type: str = "status_changed",
    event_message: str = "",
    event_details_json: str | None = None,
) -> bool:
    """Transition an operation to a terminal state.

    Valid terminal states: succeeded, failed, blocked.

    This MUST be done in a transaction together with any
    verification_records, operation_dispatch_records, or
    operation_result_objects writes.  The caller manages the transaction.

    Returns True on success, False if lease check failed.
    """
    now = utcnow()

    result = conn.execute(
        """
        UPDATE operations
        SET status = ?,
            status_reason = ?,
            error_code = ?,
            error_message = ?,
            result_json = ?,
            result_object_uri = ?,
            result_object_sha256 = ?,
            finished_at = ?,
            updated_at = ?,
            lease_token = NULL,
            lease_expires_at = NULL
        WHERE id = ? AND lease_token = ? AND status = 'running'
          AND lease_token IS NOT NULL AND lease_token != ''
          AND worker_id IS NOT NULL AND worker_id != ''
          AND lease_expires_at IS NOT NULL AND lease_expires_at != ''
          AND datetime(lease_expires_at) > datetime(?)
        """,
        (
            status, status_reason, error_code, error_message,
            result_json, result_object_uri, result_object_sha256,
            now, now, operation_id, lease_token, now,
        ),
    )

    if result.rowcount != 1:
        return False

    # Add terminal event.
    max_seq = conn.execute(
        "SELECT COALESCE(MAX(sequence), 0) as mx "
        "FROM operation_events WHERE operation_id = ?",
        (operation_id,),
    ).fetchone()["mx"]
    next_seq = max_seq + 1

    event_details = event_details_json or "{}"

    conn.execute(
        """INSERT INTO operation_events
           (operation_id, sequence, event_type, status, message,
            details_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (operation_id, next_seq, event_type, status,
         event_message[:2048], event_details, now),
    )

    # Add a status_changed event.
    conn.execute(
        """INSERT INTO operation_events
           (operation_id, sequence, event_type, status, message,
            details_json, created_at)
           VALUES (?, ?, 'status_changed', ?, ?, '{}', ?)""",
        (operation_id, next_seq + 1, status,
         f"operation transitioned to {status}", now),
    )

    return True


# ---------------------------------------------------------------------------
# Cancel
# ---------------------------------------------------------------------------

def cancel_operation(conn: sqlite3.Connection, operation_id: str) -> dict[str, Any]:
    """Cancel a queued operation.

    Returns (success, error_code, error_message).
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT status FROM operations WHERE id = ?",
            (operation_id,),
        ).fetchone()

        if row is None:
            conn.rollback()
            return {"success": False, "code": ERR_OPERATION_NOT_FOUND,
                    "message": "operation not found"}

        if row["status"] == "running":
            conn.rollback()
            return {"success": False, "code": ERR_OPERATION_ALREADY_RUNNING,
                    "message": "operation is already running"}
        if row["status"] in ("succeeded", "failed", "cancelled", "blocked"):
            conn.rollback()
            return {"success": False, "code": ERR_OPERATION_ALREADY_FINISHED,
                    "message": "operation is already in a terminal state"}

        now = utcnow()
        result = conn.execute(
            """UPDATE operations
               SET status = 'cancelled',
                   status_reason = 'cancelled_by_admin',
                   finished_at = ?, updated_at = ?
               WHERE id = ? AND status = 'queued'""",
            (now, now, operation_id),
        )
        if result.rowcount != 1:
            conn.rollback()
            return {"success": False, "code": ERR_OPERATION_ALREADY_RUNNING,
                    "message": "operation was claimed between read and cancel"}

        # Add cancel event.
        max_seq = conn.execute(
            "SELECT COALESCE(MAX(sequence), 0) as mx "
            "FROM operation_events WHERE operation_id = ?",
            (operation_id,),
        ).fetchone()["mx"]

        conn.execute(
            """INSERT INTO operation_events
               (operation_id, sequence, event_type, status, message,
                details_json, created_at)
               VALUES (?, ?, 'cancelled', 'cancelled', 'operation cancelled by user',
                       '{}', ?)""",
            (operation_id, max_seq + 1, now),
        )
        conn.execute(
            """INSERT INTO operation_events
               (operation_id, sequence, event_type, status, message,
                details_json, created_at)
               VALUES (?, ?, 'status_changed', 'cancelled', 'operation transitioned to cancelled',
                       '{}', ?)""",
            (operation_id, max_seq + 2, now),
        )

        conn.commit()
        return {"success": True, "code": None, "message": "operation cancelled"}
    except Exception:
        conn.rollback()
        raise


# ---------------------------------------------------------------------------
# Stale recovery
# ---------------------------------------------------------------------------

def recover_stale(conn: sqlite3.Connection, stale_running_after_seconds: int) -> list[str]:
    """Mark expired running operations as failed.

    Recovers running operations whose lease has expired.
    The *stale_running_after_seconds* parameter acts as a safety margin:
    operations whose lease has been expired for longer than this value
    are recovered.  Because the lease itself has the intended duration,
    the recovery window only starts after the lease is already expired.

    Returns the list of operation IDs that were recovered.
    """
    now = utcnow()
    conn.execute("BEGIN IMMEDIATE")
    try:
        # Recover operations whose lease has expired.  The
        # stale_running_after_seconds is an additional grace period
        # beyond the lease expiry to avoid recovering operations
        # during a transient clock skew or network blip.
        rows = conn.execute(
            """
            SELECT id FROM operations
            WHERE status = 'running'
              AND lease_expires_at < datetime(?, '-' || ? || ' seconds')
              AND NOT (
                operation_type = 'attest-crl-observation'
                AND request_json LIKE '%"signingRequestId"%'
              )
              AND operation_type <> 'verify-evidence'
            """,
            (now, stale_running_after_seconds),
        ).fetchall()

        recovered_ids = [r["id"] for r in rows]

        if recovered_ids:
            placeholders = ",".join("?" for _ in recovered_ids)
            # No rollback after this — the UPDATE already ran.
            conn.execute(
                f"""UPDATE operations
                    SET status = 'failed',
                        error_code = 'worker_lease_expired',
                        error_message = 'operation worker lease expired',
                        finished_at = ?,
                        updated_at = ?,
                        lease_token = NULL,
                        lease_expires_at = NULL
                    WHERE id IN ({placeholders})
                      AND status = 'running'""",
                (now, now, *recovered_ids),
            )

            for op_id in recovered_ids:
                max_seq = conn.execute(
                    "SELECT COALESCE(MAX(sequence), 0) as mx "
                    "FROM operation_events WHERE operation_id = ?",
                    (op_id,),
                ).fetchone()["mx"]
                conn.execute(
                    """INSERT INTO operation_events
                       (operation_id, sequence, event_type, status, message,
                        details_json, created_at)
                       VALUES (?, ?, 'failed', 'failed',
                               'operation worker lease expired', '{}', ?)""",
                    (op_id, max_seq + 1, now),
                )

        conn.commit()
        return recovered_ids
    except Exception:
        conn.rollback()
        raise


# ---------------------------------------------------------------------------
# Worker run
# ---------------------------------------------------------------------------

def start_worker_run(
    conn: sqlite3.Connection, worker_id: str,
) -> str:
    """Record the start of a worker run. Returns the worker_run id."""
    now = utcnow()
    run_id = stable_id(_WORKER_RUN_PREFIX, f"{worker_id}|{now}")
    conn.execute(
        """INSERT INTO worker_runs (id, worker_id, started_at, status)
           VALUES (?, ?, ?, 'running')""",
        (run_id, worker_id, now),
    )
    return run_id


def stop_worker_run(
    conn: sqlite3.Connection,
    run_id: str,
    status: str = "stopped",
    error_code: str | None = None,
    error_message: str | None = None,
    claimed: int = 0,
    succeeded: int = 0,
    failed: int = 0,
    blocked: int = 0,
) -> None:
    """Stop a worker run with final counts."""
    now = utcnow()
    conn.execute(
        """UPDATE worker_runs
           SET stopped_at = ?, status = ?, error_code = ?, error_message = ?,
               claimed_count = ?, succeeded_count = ?, failed_count = ?,
               blocked_count = ?
           WHERE id = ?""",
        (now, status, error_code, error_message, claimed, succeeded,
         failed, blocked, run_id),
    )


# ---------------------------------------------------------------------------
# Insert dispatch record
# ---------------------------------------------------------------------------

def insert_dispatch_record(
    conn: sqlite3.Connection,
    *,
    operation_id: str,
    repository_id: str,
    workflow_id: str,
    ref: str,
    commit_sha: str,
    request_json: str,
    status: str,
    external_run_id: str | None = None,
    external_url: str | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    response_summary_json: str = "{}",
) -> str:
    """Insert an operation_dispatch_record.

    Uses a stable ID derived from operation_id, provider, workflow_id,
    and request_sha256 so it's idempotent.
    """
    now = utcnow()
    request_sha256 = hashlib.sha256(request_json.encode("utf-8")).hexdigest()
    dispatch_id = stable_id(
        _DISPATCH_PREFIX,
        f"{operation_id}|gitea|{workflow_id}|{request_sha256}",
    )

    conn.execute(
        """INSERT OR IGNORE INTO operation_dispatch_records
           (id, operation_id, provider, repository_id, workflow_id, ref,
            commit_sha, request_sha256, status, external_run_id,
            external_url, dispatched_at, error_code, error_message,
            response_summary_json)
           VALUES (?, ?, 'gitea', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            dispatch_id, operation_id, repository_id, workflow_id, ref,
            commit_sha, request_sha256, status, external_run_id,
            external_url, now, error_code, error_message,
            response_summary_json,
        ),
    )
    return dispatch_id


# ---------------------------------------------------------------------------
# Insert result object
# ---------------------------------------------------------------------------

def insert_result_object(
    conn: sqlite3.Connection,
    *,
    operation_id: str,
    artifact_id: str | None,
    result_kind: str,
    media_type: str,
    sha256_hex: str,
    size_bytes: int,
    storage_uri: str,
    summary_json: str,
) -> str:
    """Insert an operation_result_object."""
    now = utcnow()
    ro_id = stable_id(
        _RESULT_OBJ_PREFIX,
        f"{operation_id}|{result_kind}|{sha256_hex}",
    )
    conn.execute(
        """INSERT OR IGNORE INTO operation_result_objects
           (id, operation_id, artifact_id, result_kind, media_type,
            sha256, size_bytes, storage_uri, created_at, summary_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            ro_id, operation_id, artifact_id, result_kind, media_type,
            sha256_hex, size_bytes, storage_uri, now, summary_json,
        ),
    )
    return ro_id


# ---------------------------------------------------------------------------
# Event count check
# ---------------------------------------------------------------------------

def get_event_count(conn: sqlite3.Connection, operation_id: str) -> int:
    """Return the current event count for an operation."""
    row = conn.execute(
        "SELECT COUNT(*) as n FROM operation_events WHERE operation_id = ?",
        (operation_id,),
    ).fetchone()
    return row["n"] if row else 0
