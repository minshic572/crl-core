"""
Trusted-build result object contract and source-link writer (Link-D).

Link-D (docs/design/commit-digest-bidirectional-link.md §4.3): the Worker's
``trusted-build`` operation terminal writes a ``source_artifact_links`` row with
``link_source='trusted-build-result'`` and ``link_status='verified'`` — but only
when the operation's structured result object (referenced by
``request_json.resultObjectSha256``) carries the complete field set, survives
object-store SHA-256 verification, and passes every DB/config cross-check.

Non-negotiables enforced here:

- The result object digest is fixed by the operation request; the Worker never
  fabricates, guesses, or polls for a digest.
- No Tag / ``latest`` / ``sha-<prefix>`` / commit-prefix / workflow-name /
  provider-private-ID inference ever produces a verified link.
- ``commit_sha`` must be the operation's target commit; ``source_repository_uri``
  must be the operation's target repository; the result's ``request_sha256``
  must match the operation's dispatch record (proving the result corresponds to
  the exact dispatch this Worker issued).
- The digest must be a full ``sha256:<64-lowercase-hex>`` (never a tag).
- The artifact repository must be a canonical ``oci://...`` URI under the
  fixed Harbor origin that currently belongs to an effective managed Project,
  with the managed Application equal to the source Application (Phase G6); an
  unmanaged / off-scope repository must never create an artifact or a verified
  / ``platform-built`` origin.
- A verified link requires the target commit to exist in ``source_revisions``;
  a missing revision is a projection gap (``unresolvable_source_commit``), never
  a reason to mint a link.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from ..shared import stable_id, utcnow
from ..project_scope import ERR_MANAGED_PROJECT_APPLICATION_CONFLICT

# The operation_result_objects.result_kind used for the trusted-build result.
TRUSTED_BUILD_RESULT_KIND = "trusted-build-result"

# Structured result object schema identifier.
RESULT_SCHEMA = "cybersupplychain/trusted-build-result/v1"

# source_artifact_links.link_source for this path.
TRUSTED_BUILD_LINK_SOURCE = "trusted-build-result"

_FULL_HEX = set("0123456789abcdef")

_COMMIT_LENGTHS = (40, 64)
_DIGEST_LENGTHS = (64,)


def _is_full_hex(value: object, lengths: tuple[int, ...]) -> bool:
    return (
        isinstance(value, str)
        and len(value) in lengths
        and all(ch in _FULL_HEX for ch in value)
    )


def _normalize_oci_repository_uri(value: object) -> str | None:
    """Validate an OCI repository URI and return its canonical form.

    Requires the canonical ``oci://<authority>/<project>/<repository>`` shape
    with at least two path segments, no userinfo, no query/fragment, no control
    characters, and allowlist-safe lowercase segment names.  Returns ``None``
    for anything else.  The authority/path are rebuilt exactly, so a non-canonical
    form never passes and never matches the configured allowlist.
    """
    if not isinstance(value, str) or not value:
        return None
    if any(ord(ch) < 0x20 for ch in value):
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme != "oci":
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None
    if parsed.query or parsed.fragment:
        return None
    path = parsed.path
    if not path.startswith("/") or "//" in path:
        return None
    segments = [seg for seg in path.split("/") if seg != ""]
    if len(segments) < 2:
        return None
    for seg in segments:
        if seg in (".", ".."):
            return None
        if not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", seg):
            return None
    try:
        if parsed.port is not None and (parsed.port < 1 or parsed.port > 65535):
            return None
    except ValueError:
        return None
    return f"oci://{parsed.netloc}/{path.lstrip('/')}"


def _normalize_git_uri(raw: object) -> str | None:
    """Validate a Git repository URI and return its canonical form.

    Mirrors ``dsse_parser._normalize_source_uri`` (http/https, no userinfo, no
    query/fragment/control characters) and strips a trailing ``.git`` so the
    result matches ``repositories.canonical_uri``.  The origin allowlist is
    enforced separately by the Worker via the fixed operation target URI — this
    function only performs structure validation.
    """
    if not isinstance(raw, str) or not raw:
        return None
    if any(ord(ch) < 0x20 for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None
    if parsed.port is not None and (parsed.port < 1 or parsed.port > 65535):
        return None
    if parsed.query or parsed.fragment:
        return None

    origin = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port is not None:
        origin += f":{parsed.port}"

    path = parsed.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return f"{origin}{path}"


def parse_trusted_build_result(
    data: bytes,
) -> tuple[dict[str, object] | None, list[tuple[str, str]]]:
    """Parse and strictly validate a trusted-build result object.

    Returns ``(candidate, errors)``.  ``candidate`` is a normalized dict with
    keys ``source_repository_uri``, ``commit_sha``, ``artifact_repository_uri``,
    ``digest_hex``, ``provider``, ``external_run_id``, ``attempt``,
    ``request_sha256`` plus optional ``workflow_id`` / ``workflow_name`` /
    ``produced_at``.  On any validation failure ``candidate`` is ``None`` and
    ``errors`` carries ``(issue_code, message)`` tuples.
    """
    errors: list[tuple[str, str]] = []

    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, [("invalid_result_json",
                       "result object is not valid JSON")]

    if not isinstance(obj, dict):
        return None, [("invalid_result_json",
                       "result object must be a JSON object")]

    schema = obj.get("schema")
    if schema is None:
        errors.append(("missing_result_schema",
                       "schema is required"))
    elif schema != RESULT_SCHEMA:
        errors.append(("unsupported_result_schema",
                       f"unsupported schema: {schema}"))

    raw_source_uri = obj.get("source_repository_uri")
    source_repository_uri = _normalize_git_uri(raw_source_uri)
    if source_repository_uri is None:
        errors.append(("invalid_source_repository_uri",
                       "source_repository_uri must be an http(s) git URI "
                       "without userinfo"))

    commit_sha = obj.get("commit_sha")
    if not _is_full_hex(commit_sha, _COMMIT_LENGTHS):
        errors.append(("invalid_commit_sha",
                       "commit_sha must be a full 40 or 64 hex SHA"))

    artifact_repository_uri = _normalize_oci_repository_uri(
        obj.get("artifact_repository_uri")
    )
    if artifact_repository_uri is None:
        errors.append(("invalid_artifact_repository_uri",
                       "artifact_repository_uri must be an oci:// repository "
                       "URI without userinfo"))

    digest_hex = obj.get("digest_hex")
    if digest_hex is None:
        digest_full = obj.get("digest")
        if isinstance(digest_full, str) and digest_full.startswith("sha256:"):
            digest_hex = digest_full[7:]
    if not _is_full_hex(digest_hex, _DIGEST_LENGTHS):
        errors.append(("invalid_digest_hex",
                       "digest must be a full 64 hex sha256, not a tag or prefix"))

    provider = obj.get("provider")
    if provider != "gitea":
        errors.append(("invalid_provider", "provider must be 'gitea'"))

    external_run_id = obj.get("external_run_id")
    if not isinstance(external_run_id, str) or not external_run_id:
        errors.append(("missing_result_field", "external_run_id is required"))

    attempt = obj.get("attempt")
    if not isinstance(attempt, int) or attempt < 1:
        errors.append(("invalid_attempt",
                       "attempt must be a positive integer"))

    request_sha256 = obj.get("request_sha256")
    if not _is_full_hex(request_sha256, _DIGEST_LENGTHS):
        errors.append(("invalid_request_sha256",
                       "request_sha256 must be a full 64 hex sha256"))

    if errors:
        return None, errors

    candidate: dict[str, object] = {
        "source_repository_uri": source_repository_uri,
        "commit_sha": commit_sha,
        "artifact_repository_uri": artifact_repository_uri,
        "digest_hex": digest_hex,
        "provider": provider,
        "external_run_id": external_run_id,
        "attempt": attempt,
        "request_sha256": request_sha256,
        "workflow_id": obj.get("workflow_id")
        if isinstance(obj.get("workflow_id"), str) else None,
        "workflow_name": obj.get("workflow_name")
        if isinstance(obj.get("workflow_name"), str) else None,
        "produced_at": obj.get("produced_at")
        if isinstance(obj.get("produced_at"), str) else None,
    }
    return candidate, errors


# ---------------------------------------------------------------------------
# Data-quality issue accumulation (worker path)
# ---------------------------------------------------------------------------

def _append_dq(
    dq_entries: list[dict[str, object]],
    target_key: str,
    issue_code: str,
    external_ref: object,
    message: str,
) -> None:
    """Append a source_artifact_link data-quality issue for the trusted-build path."""
    ref = external_ref if isinstance(external_ref, str) and external_ref else None
    dq_entries.append({
        "collector": "trusted-build",
        "target_key": target_key,
        "resource_kind": "source_artifact_link",
        "external_ref": ref,
        "issue_code": issue_code,
        "message": message[:1024],
    })


def _not_written(reason: str) -> dict[str, object]:
    return {"written": False, "link_id": None, "artifact_id": None,
            "reason": reason}


def _confirm_or_create_artifact(
    conn,
    *,
    repository_uri: str,
    digest_hex: str,
    managed_application_id: str,
) -> tuple[str | None, str | None]:
    """Confirm an existing Artifact for the immutable identity or create one.

    Must run inside the caller's terminal transaction.  Returns
    ``(artifact_id, None)`` on success or ``(None, failure_code)`` on a
    fail-closed Application conflict.

    Phase G6-R2 contract (see ``write_trusted_build_source_link`` step 7):
    an existing row (same canonical Repository + full sha256, platform-null)
    with a non-empty ``application_id`` different from the managed/source
    Application is ``managed_project_application_conflict`` and is never
    modified.  The generic ``_upsert_artifact_id`` (which re-assigns
    ``application_id`` via ``COALESCE``) is deliberately NOT used here.
    """
    existing = conn.execute(
        "SELECT id, application_id FROM artifacts "
        "WHERE repository_uri = ? AND digest_algorithm = 'sha256' "
        "AND digest_hex = ? AND platform_os IS NULL AND platform_arch IS NULL",
        (repository_uri, digest_hex),
    ).fetchone()
    if existing is not None:
        current_app = existing["application_id"]
        if current_app is not None and current_app != managed_application_id:
            return None, ERR_MANAGED_PROJECT_APPLICATION_CONFLICT
        if current_app != managed_application_id:
            # Bind a NULL application_id once to the managed Application.
            conn.execute(
                "UPDATE artifacts SET application_id = ? WHERE id = ?",
                (managed_application_id, existing["id"]),
            )
        return existing["id"], None

    from ..models import Artifact
    art = Artifact(
        id=stable_id("art", f"{repository_uri}:sha256:{digest_hex}"),
        repository_uri=repository_uri,
        digest_algorithm="sha256",
        digest_hex=digest_hex,
        artifact_kind="ociImage",
        application_id=managed_application_id,
    )
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, media_type, artifact_kind, "
        "platform_os, platform_arch, size_bytes) "
        "VALUES (?, ?, ?, 'sha256', ?, NULL, 'ociImage', NULL, NULL, NULL)",
        (art.id, art.application_id, art.repository_uri, art.digest_hex),
    )
    return art.id, None


# ---------------------------------------------------------------------------
# Verified link writer (runs inside the Worker's terminal transaction)
# ---------------------------------------------------------------------------

def write_trusted_build_source_link(
    conn,
    *,
    operation_id: str,
    target_uri: str,
    target_digest: str,
    candidate: dict[str, object],
    dq_entries: list[dict[str, object]],
    harbor_origin: str,
    now: str | None = None,
) -> dict[str, object]:
    """Write a verified ``trusted-build-result`` source link for one operation.

    Must be called inside the caller's transaction (the Worker's terminal
    transaction).  Returns ``{written, link_id, artifact_id, reason}``.

    A verified link is written only when *every* cross-check passes:

    - the result commit equals the operation target commit;
    - the result source repository equals the operation target repository and
      resolves to a known repository row;
    - the target commit resolves to a ``source_revisions`` row (a missing
      revision is a projection gap, not a verified link);
    - the result binds to the operation's dispatched dispatch record
      (``request_sha256``, commit, external run, repository);
    - the artifact repository URI is a canonical ``oci://...`` URI under the
      fixed Harbor origin, belongs to a current effective managed Project on
      the SAME connection, and the managed Application equals the source
      Application (Phase G6 — the legacy OCI allowlist no longer authorizes a
      verified link or a ``platform-built`` origin).

    On any failure no link is written; a stable data-quality issue
    (``resource_kind='source_artifact_link'``) is appended to *dq_entries* and
    ``reason`` names the failure code.  Idempotent: re-running with the same
    candidate refreshes the existing row (no duplicates, no downgrade).
    """
    from ..evidence_importer import _upsert_link_row
    from ..imports import assign_platform_built_origin_from_source_link

    if now is None:
        now = utcnow()

    target_key = str(candidate["source_repository_uri"])

    # 1. The result commit must be the operation's target commit.
    if candidate["commit_sha"] != target_digest:
        _append_dq(
            dq_entries, target_key, "commit_mismatch",
            str(candidate["commit_sha"])[:19],
            "result commit does not match the operation target commit",
        )
        return _not_written("commit_mismatch")

    # 2. The result source repository must be the operation's target repository.
    if candidate["source_repository_uri"] != target_uri:
        _append_dq(
            dq_entries, target_key, "source_repository_mismatch",
            candidate["source_repository_uri"],
            "result source repository does not match the operation target repository",
        )
        return _not_written("source_repository_mismatch")

    repo_row = conn.execute(
        "SELECT id, application_id FROM repositories WHERE canonical_uri = ?",
        (target_uri,),
    ).fetchone()
    if repo_row is None:
        _append_dq(
            dq_entries, target_key, "unresolvable_source_repository",
            target_uri,
            "source repository not found in repositories",
        )
        return _not_written("unresolvable_source_repository")

    # 3. The target commit must exist in source_revisions.  A missing revision
    #    is a projection gap — never a reason to mint a verified link.
    rev_row = conn.execute(
        "SELECT id FROM source_revisions "
        "WHERE repository_id = ? AND commit_sha = ?",
        (repo_row["id"], candidate["commit_sha"]),
    ).fetchone()
    if rev_row is None:
        _append_dq(
            dq_entries, target_key, "unresolvable_source_commit",
            str(candidate["commit_sha"])[:19],
            "target commit not found in source_revisions",
        )
        return _not_written("unresolvable_source_commit")
    source_revision_id: str | None = rev_row["id"]

    # 4. The result must bind to the dispatch record this operation issued.
    dr = conn.execute(
        "SELECT id, workflow_id, commit_sha, request_sha256, external_run_id, "
        "repository_id FROM operation_dispatch_records "
        "WHERE operation_id = ? AND status = 'dispatched' "
        "ORDER BY dispatched_at DESC, id DESC LIMIT 1",
        (operation_id,),
    ).fetchone()
    if dr is None:
        _append_dq(
            dq_entries, target_key, "no_dispatch_record",
            operation_id,
            "operation has no dispatched dispatch record",
        )
        return _not_written("no_dispatch_record")
    if dr["request_sha256"] != candidate["request_sha256"]:
        _append_dq(
            dq_entries, target_key, "request_sha256_mismatch",
            str(candidate["request_sha256"])[:19],
            "result request_sha256 does not match the operation dispatch request",
        )
        return _not_written("request_sha256_mismatch")
    if dr["commit_sha"] != candidate["commit_sha"]:
        _append_dq(
            dq_entries, target_key, "dispatch_commit_mismatch",
            str(candidate["commit_sha"])[:19],
            "result commit does not match the operation dispatch commit",
        )
        return _not_written("dispatch_commit_mismatch")
    if dr["external_run_id"] and dr["external_run_id"] != candidate["external_run_id"]:
        _append_dq(
            dq_entries, target_key, "external_run_mismatch",
            str(candidate["external_run_id"]),
            "result external_run_id does not match the operation dispatch run",
        )
        return _not_written("external_run_mismatch")
    if dr["repository_id"] != repo_row["id"]:
        _append_dq(
            dq_entries, target_key, "source_repository_mismatch",
            target_uri,
            "dispatch repository does not match the result source repository",
        )
        return _not_written("source_repository_mismatch")

    # 5. The artifact repository must be a canonical oci:// URI under the fixed
    #    Harbor origin and currently belong to an effective managed Project,
    #    resolved on the SAME connection (the Worker's terminal transaction).
    #    Phase G6: the legacy OCI allowlist no longer authorizes a verified
    #    link or a platform-built origin — only the current managed scope does.
    #    Anything else must never create an artifact, a BuildRun, a marker or a
    #    verified / platform-built origin.
    artifact_repository_uri = _normalize_oci_repository_uri(
        candidate["artifact_repository_uri"]
    )
    if artifact_repository_uri is None:
        _append_dq(
            dq_entries, target_key, "invalid_artifact_repository_uri",
            candidate["artifact_repository_uri"],
            "artifact repository is not a valid oci:// URI",
        )
        return _not_written("invalid_artifact_repository_uri")

    # 6. Resolve the existing trusted-build-result Link by its stable identity
    #    BEFORE creating a BuildRun or touching the Link/marker.  The incoming
    #    result's own run identity must be complete and the one shared
    #    attribution predicate must accept the full existing relationship.
    from ..evidence_importer import (
        _append_build_dq,
        _find_build_run_id,
        _source_link_id,
        build_attribution_matches,
        load_build_attribution,
    )

    incoming_provider = candidate["provider"]
    incoming_run_id = candidate["external_run_id"]
    incoming_attempt = candidate["attempt"]
    incoming_digest_hex = str(candidate["digest_hex"])
    identity_complete = (
        isinstance(incoming_provider, str) and bool(incoming_provider)
        and isinstance(incoming_run_id, str) and bool(incoming_run_id)
        and isinstance(incoming_attempt, int)
        and not isinstance(incoming_attempt, bool)
        and incoming_attempt >= 1
        and isinstance(source_revision_id, str) and bool(source_revision_id)
    )
    link_id = _source_link_id(
        candidate["source_repository_uri"], candidate["commit_sha"],
        artifact_repository_uri, incoming_digest_hex,
        TRUSTED_BUILD_LINK_SOURCE,
    )
    existing_link = conn.execute(
        "SELECT build_run_id, provider, external_run_id, attempt, "
        "       source_revision_id, artifact_id FROM source_artifact_links "
        "WHERE id = ?",
        (link_id,),
    ).fetchone()
    existing_has_attribution = (
        existing_link is not None
        and (
            existing_link["build_run_id"] is not None
            or existing_link["provider"] is not None
            or existing_link["external_run_id"] is not None
            or existing_link["attempt"] is not None
        )
    )
    conflict = False
    if not identity_complete:
        if not existing_has_attribution:
            return _not_written("incomplete_run_identity")
        conflict = True
    elif existing_has_attribution:
        incoming_build_run_id = _find_build_run_id(
            conn,
            repository_id=repo_row["id"],
            provider=incoming_provider,
            external_run_id=incoming_run_id,
            attempt=incoming_attempt,
        )
        if incoming_build_run_id is None:
            conflict = True
        else:
            loaded = load_build_attribution(conn, link_id)
            expected = {
                "link_id": link_id,
                "link_source": TRUSTED_BUILD_LINK_SOURCE,
                "source_repository_uri": candidate["source_repository_uri"],
                "commit_sha": candidate["commit_sha"],
                "artifact_id": existing_link["artifact_id"],
                "artifact_repository_uri": artifact_repository_uri,
                "digest_hex": incoming_digest_hex,
                "digest_algorithm": "sha256",
                "build_run_id": incoming_build_run_id,
                "build_run_repository_id": repo_row["id"],
                "provider": incoming_provider,
                "external_run_id": incoming_run_id,
                "attempt": incoming_attempt,
                "revision_id": source_revision_id,
                "revision_repository_id": repo_row["id"],
                "revision_commit_sha": candidate["commit_sha"],
            }
            if loaded is None or not build_attribution_matches(
                link=loaded["link"],
                build_run=loaded["build_run"],
                revision=loaded["revision"],
                artifact=loaded["artifact"],
                canonical_repository_uri=loaded["canonical_repository_uri"],
                expected=expected,
            ):
                conflict = True
    if conflict:
        _append_build_dq(
            dq_entries, target_key, "build_run_attribution_conflict",
            str(incoming_run_id or "")[:64],
            "trusted-build result run identity conflicts with the durable "
            "Link attribution",
            collector="trusted-build",
        )
        return _not_written("build_run_attribution_conflict")

    from ..project_scope import managed_scope_for_repository

    # W3: the single authorization predicate is membership of the Artifact's
    # canonical Repository URI in ``scope_repositories``.
    scope = managed_scope_for_repository(conn, artifact_repository_uri)
    if not scope["in_inventory"]:
        _append_dq(
            dq_entries, target_key, "artifact_repository_not_allowed",
            artifact_repository_uri,
            "artifact repository is not in the authoritative scope",
        )
        return _not_written("artifact_repository_not_allowed")

    # 8. Confirm-or-create the artifact by its immutable identity (repo + full
    #    sha256 + platform-null).  Phase G6-R2: an existing row whose
    #    application_id is non-empty and different from the managed/source
    #    Application must fail closed — the generic ``_upsert_artifact_id``
    #    (which re-assigns ``application_id``) must never run on this path.
    #    Contract:
    #      - existing row, same Application  -> reuse (no write);
    #      - existing row, NULL Application  -> bind once to the managed
    #        Application (documented: the first verified trusted-build link
    #        fixes the ownership of a legacy/unknown Artifact);
    #      - existing row, different Application -> fail closed
    #        ``managed_project_application_conflict`` (zero modification, zero
    #        link/origin/backfill);
    #      - no row -> create a new Artifact bound to the managed Application.
    digest_hex = str(candidate["digest_hex"])
    artifact_id, artifact_failure = _confirm_or_create_artifact(
        conn,
        repository_uri=artifact_repository_uri,
        digest_hex=digest_hex,
        managed_application_id=repo_row["application_id"],
    )
    if artifact_failure is not None:
        _append_dq(
            dq_entries, target_key, artifact_failure,
            artifact_repository_uri,
            "existing artifact belongs to a different application",
        )
        return _not_written(artifact_failure)

    # 9. Verified BuildRun attribution only after every artifact URI/scope/
    #    Application check passed.  A rejected result leaves no BuildRun or
    #    marker behind.
    from ..evidence_importer import _ensure_verified_build_run

    build_run_id = _ensure_verified_build_run(
        conn,
        repository_id=repo_row["id"],
        provider=str(candidate["provider"]),
        external_run_id=candidate["external_run_id"],
        attempt=candidate["attempt"],
        revision_id=source_revision_id,
        dq_entries=dq_entries,
        dq_target_key=target_key,
        dq_collector="trusted-build",
    )

    # 10. Idempotent verified link upsert.
    cand_dict: dict[str, object] = {
        "source_repository_uri": candidate["source_repository_uri"],
        "commit_sha": candidate["commit_sha"],
        "link_source": TRUSTED_BUILD_LINK_SOURCE,
        "external_run_id": candidate["external_run_id"],
        "attempt": candidate["attempt"],
    }
    link_id = _upsert_link_row(
        conn, cand_dict, artifact_id, artifact_repository_uri, digest_hex,
        source_revision_id=source_revision_id,
        build_run_id=build_run_id,
        provider=str(candidate["provider"]),
        link_status="verified",
        link_reason=None,
        evidence_id=None,
        verification_record_id=None,
        now=now,
        created_by_operation_id=operation_id,
    )
    from ..evidence_importer import (
        _record_attribution_inconsistent,
        _write_build_artifact_marker,
    )
    _write_build_artifact_marker(conn, link_id)
    _record_attribution_inconsistent(
        conn, link_id, dq_entries, target_key)

    # 11. Link-C: keep artifact_origins consistent with the verified link.
    assign_platform_built_origin_from_source_link(
        conn, artifact_id,
        operation_id=operation_id,
        data_quality_issues=dq_entries,
        target_key=target_key,
    )

    # 11b. External-Origin Phase 6: mirror the verified source link into the
    # platform-built path and recompute the current origin projection from the
    # active verified paths (design §8.4/§8.5).  The writer's own ``now`` is
    # passed through so the origin switch uses the SAME terminal-event time as
    # the link write (R3 P1-2B) — never a fresh wall clock read inside
    # recompute.
    from ..origin_paths import recompute_current_origin
    recompute_current_origin(
        conn, artifact_id,
        data_quality_issues=dq_entries,
        target_key=target_key,
        now=now,
    )

    return {"written": True, "link_id": link_id, "artifact_id": artifact_id,
            "reason": None}
