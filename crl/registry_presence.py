"""
Tier 0 registry presence — the W2 observation model (§3.2).

This module is the single production implementation of:

* the **baseline-advancing** observation closed loop (standard OCI
  ``GET /v2/<name>/tags/list`` plus a complete per-tag manifest→digest
  resolution, media-type / size / digest checked, one-level index expansion);
* the two-level ``present`` / ``absent`` / ``unknown`` classification
  (Repository level and object level);
* the deterministic ``latest_baseline`` selection.

Hard invariants (design P1–P4):

* ``absent`` only ever comes from an affirmative result: a complete closed
  loop, or an authoritative ``404 / NAME_UNKNOWN``.  A partial result, an
  auth/authorization failure, any other 4xx/5xx, a timeout, a page/size limit,
  or a failed tag→digest resolution (invalid media type, digest mismatch,
  index/child failure) NEVER advances the baseline and NEVER produces
  ``absent``.
* ``unknown`` ≠ ``absent``: a Repository with no usable baseline classifies
  ``unknown`` at both levels.
* ``latest_baseline`` is selected from a single observation record by a
  deterministic total order on the same row (``observed_at`` DESC, stable
  monotonic ``seq`` DESC) — never by stitching ``MAX(time)`` and ``MAX(id)``.
* Observations are append-only and never deleted; there is no monotonic
  snapshot sequence, deletion gate or causally-monotonic snapshot.
"""

from __future__ import annotations

import secrets
import sqlite3
from typing import Any, Protocol

from .collectors.oci_named_resolve import OCI_REPOSITORY_NOT_FOUND
from .oci_manifest_resolution import (
    OciManifestResolutionError,
    expand_index_children,
    resolve_manifest_response,
)
from .shared import parse_canonical_oci_repository_uri, stable_id

# ---------------------------------------------------------------------------
# Stable vocabulary
# ---------------------------------------------------------------------------

COMPLETENESS_COMPLETE = "complete"
COMPLETENESS_PARTIAL = "partial"

DETAIL_AUTHORITATIVE_ABSENT = "authoritative_absent"

PRESENT = "present"
ABSENT = "absent"
UNKNOWN = "unknown"

# The neutral "not a baseline-advancing observation" detail codes.
DETAIL_MANIFEST_FETCH_FAILED = "manifest_fetch_failed"
DETAIL_INVALID_MEDIA_TYPE = "invalid_media_type"
DETAIL_MANIFEST_TOO_LARGE = "manifest_too_large"
DETAIL_DIGEST_MISMATCH = "digest_mismatch"
DETAIL_INDEX_CHILD_FAILED = "index_child_failed"
DETAIL_TAGS_LIST_FAILED = "tags_list_failed"
DETAIL_TAGS_LIST_PARTIAL = "tags_list_partial"

_MAX_TAGS_PER_OBSERVATION = 200
_MAX_INDEX_CHILDREN = 64


class ObservationManifestError(Exception):
    """A manifest fetch/validation failure with a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class ObservationSource(Protocol):
    """The bounded read-only surface a Tier 0 observation consumes."""

    def list_tags(
        self, repository: str,
    ) -> tuple[tuple[str, ...], bool, str | None]:
        ...

    def read_manifest(self, repository: str, reference: str) -> Any:
        ...


# ---------------------------------------------------------------------------
# Pure classification
# ---------------------------------------------------------------------------

def repository_presence(baseline: Any) -> str:
    """Repository-level classification from the latest baseline row."""
    if baseline is None:
        return UNKNOWN
    return ABSENT if baseline["detail_code"] == DETAIL_AUTHORITATIVE_ABSENT \
        else PRESENT


def _normalize_digest(digest: str) -> str:
    if not isinstance(digest, str):
        return ""
    return digest if digest.startswith("sha256:") else f"sha256:{digest}"


def object_presence(
    baseline: Any, observed_set: dict[str, str], digest: str,
) -> str:
    """Object-level classification for a digest under the latest baseline.

    The observed set stores full ``sha256:<64hex>`` digests; a caller may pass
    either the full form or the bare 64-char hex.
    """
    if baseline is None:
        return UNKNOWN
    if baseline["detail_code"] == DETAIL_AUTHORITATIVE_ABSENT:
        return ABSENT
    return PRESENT if _normalize_digest(digest) in set(observed_set.values()) \
        else ABSENT


# ---------------------------------------------------------------------------
# Read helpers (deterministic latest baseline)
# ---------------------------------------------------------------------------

def latest_baseline(
    conn: sqlite3.Connection, repository_uri: str,
) -> Any:
    """Return exactly one baseline-advancing observation row, or None.

    The order key is on a single row: ``observed_at`` DESC then the stable
    monotonic ``seq`` DESC — never separately computed maxima.
    """
    return conn.execute(
        "SELECT seq, id, repository_uri, adapter_id, observed_at, "
        "completeness, baseline_advancing, detail_code, source_operation_id, "
        "source_run_id FROM repository_observations "
        "WHERE repository_uri = ? AND baseline_advancing = 1 "
        "ORDER BY observed_at DESC, seq DESC LIMIT 1",
        (repository_uri,),
    ).fetchone()


def latest_observed_set(
    conn: sqlite3.Connection, repository_uri: str,
) -> dict[str, str]:
    """Return the tag→digest set resolved by the latest baseline."""
    baseline = latest_baseline(conn, repository_uri)
    if baseline is None:
        return {}
    if baseline["detail_code"] == DETAIL_AUTHORITATIVE_ABSENT:
        return {}
    rows = conn.execute(
        "SELECT tag, digest FROM tag_observations "
        "WHERE repository_uri = ? AND source_run_id = ? "
        "ORDER BY tag ASC, seq DESC",
        (repository_uri, baseline["id"]),
    ).fetchall()
    observed: dict[str, str] = {}
    for row in rows:
        observed.setdefault(row["tag"], row["digest"])
    return observed


def repository_last_sync_start(
    conn: sqlite3.Connection,
    repository_uris: list[str],
) -> dict[str, str | None]:
    """Map each canonical Repository URI → its most recent baseline-advancing
    observation time (or None when there is no usable baseline).

    Kept under the historical name so the API and batch planner share the one
    observation model.  Only baseline-advancing observations count; a partial
    observation is never a baseline.
    """
    result: dict[str, str | None] = {uri: None for uri in repository_uris}
    if not repository_uris:
        return result
    placeholders = ",".join("?" * len(repository_uris))
    rows = conn.execute(
        "SELECT repository_uri, MAX(observed_at) AS last_observed "
        "FROM repository_observations "
        "WHERE baseline_advancing = 1 AND repository_uri IN (%s) "
        "GROUP BY repository_uri" % placeholders,
        tuple(repository_uris),
    ).fetchall()
    for row in rows:
        if row["repository_uri"] in result:
            result[row["repository_uri"]] = row["last_observed"]
    return result


def registry_presence(
    last_seen_at: str | None,
    last_sync_started_at: str | None,
) -> str:
    """Classify one object from its stored observation times.

    ``last_sync_started_at`` is the latest baseline-advancing observation time
    for the Repository (None = no usable baseline).  ``last_seen_at`` is when
    the object was last part of a baseline (None = never part of a baseline).
    Never judged on timing alone: with no baseline the result is ``unknown``.
    """
    if last_sync_started_at is None:
        return UNKNOWN
    if last_seen_at is None:
        return ABSENT
    if last_seen_at >= last_sync_started_at:
        return PRESENT
    return ABSENT


def latest_baselines(
    conn: sqlite3.Connection, repository_uris: list[str],
) -> dict[str, Any]:
    """Map each canonical Repository URI → its latest baseline row (or None).

    The row is selected by the same single-row total order as
    :func:`latest_baseline` (``observed_at`` DESC, stable ``seq`` DESC), so a
    read-only projection can inspect the authoritative baseline's
    ``detail_code`` in one query without stitching separate maxima.
    """
    result: dict[str, Any] = {uri: None for uri in repository_uris}
    if not repository_uris:
        return result
    placeholders = ",".join("?" * len(repository_uris))
    rows = conn.execute(
        "SELECT repository_uri, observed_at, detail_code, seq "
        "FROM repository_observations "
        "WHERE baseline_advancing = 1 AND repository_uri IN (%s) "
        "ORDER BY repository_uri ASC, observed_at DESC, seq DESC"
        % placeholders,
        tuple(repository_uris),
    ).fetchall()
    for row in rows:
        uri = row["repository_uri"]
        if uri in result and result[uri] is None:
            result[uri] = row
    return result


def registry_presence_from_baseline(
    last_seen_at: str | None, baseline: Any,
) -> str:
    """Classify one object from its Repository's latest authoritative baseline.

    An ``authoritative_absent`` baseline is an affirmative absence and overrides
    the timing rule (so it can never be inverted to ``present`` by a later
    ``last_seen_at``).  Otherwise the time rule applies:
    ``last_seen_at >= baseline.observed_at -> present``, no baseline ->
    ``unknown``, ``last_seen_at < baseline.observed_at`` or ``NULL`` -> ``absent``.
    """
    if baseline is None:
        return UNKNOWN
    if baseline["detail_code"] == DETAIL_AUTHORITATIVE_ABSENT:
        return ABSENT
    return registry_presence(last_seen_at, baseline["observed_at"])


def artifact_registry_presence(
    conn: sqlite3.Connection, artifact_row: Any,
) -> str:
    """The read-only API projection classification for one Artifact row.

    Reuses the authoritative baseline ``detail_code`` (never inverting a
    definitive ``authoritative_absent`` to ``present``) plus the Artifact's
    stored ``last_seen_at``.  The Repository URI is matched exactly on the row's
    canonical value; a malformed row fails closed as ``unknown``.
    """
    try:
        repo_uri = artifact_row["repository_uri"]
        last_seen = artifact_row["last_seen_at"]
    except (KeyError, TypeError):
        return UNKNOWN
    if not isinstance(repo_uri, str):
        return UNKNOWN
    return registry_presence_from_baseline(
        last_seen, latest_baseline(conn, repo_uri))



def artifact_presence(conn: sqlite3.Connection, artifact_row: Any) -> str:
    """Classify one Artifact row from the authoritative observation model.

    The digest is judged against the Repository's latest baseline observation
    set; the Repository URI and digest come from the row itself.  Any
    malformed stored identity fails closed as ``unknown``.
    """
    try:
        repo_uri = artifact_row["repository_uri"]
        digest_hex = artifact_row["digest_hex"]
    except (KeyError, TypeError):
        return UNKNOWN
    if not isinstance(repo_uri, str) or not isinstance(digest_hex, str):
        return UNKNOWN
    baseline = latest_baseline(conn, repo_uri)
    if baseline is None:
        return UNKNOWN
    if baseline["detail_code"] == DETAIL_AUTHORITATIVE_ABSENT:
        return ABSENT
    observed = latest_observed_set(conn, repo_uri)
    return object_presence(baseline, observed, digest_hex)


# ---------------------------------------------------------------------------
# Writer (append-only; caller owns the transaction)
# ---------------------------------------------------------------------------

def _sid(prefix: str, *parts: str) -> str:
    return stable_id(prefix, "\x1f".join(parts))


def _append_repository_observation(
    conn: sqlite3.Connection,
    *,
    repository_uri: str,
    adapter_id: str,
    observed_at: str,
    completeness: str,
    baseline_advancing: bool,
    detail_code: str | None,
    source_operation_id: str | None,
    source_run_id: str | None,
) -> str:
    observation_id = stable_id("rob", secrets.token_hex(16))
    conn.execute(
        "INSERT INTO repository_observations ("
        "id, repository_uri, adapter_id, observed_at, completeness, "
        "baseline_advancing, detail_code, source_operation_id, source_run_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (observation_id, repository_uri, adapter_id, observed_at,
         completeness, 1 if baseline_advancing else 0, detail_code,
         source_operation_id, source_run_id),
    )
    return observation_id


def _append_tag_observation(
    conn: sqlite3.Connection,
    *,
    observation_id: str,
    repository_uri: str,
    tag: str,
    digest: str,
    observed_at: str,
    source_operation_id: str | None,
) -> None:
    conn.execute(
        "INSERT INTO tag_observations ("
        "id, repository_uri, tag, digest, observed_at, source_operation_id, "
        "source_run_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (_sid("tob", repository_uri, tag, digest, observation_id),
         repository_uri, tag, digest, observed_at, source_operation_id,
         observation_id),
    )


# ---------------------------------------------------------------------------
# The closed-loop observation
# ---------------------------------------------------------------------------

def observe_repository(
    conn: sqlite3.Connection,
    *,
    repository_uri: str,
    adapter_id: str,
    source: ObservationSource,
    observed_at: str,
    source_operation_id: str | None = None,
    include_index_children: bool = True,
    max_index_children: int = _MAX_INDEX_CHILDREN,
    max_tags: int = _MAX_TAGS_PER_OBSERVATION,
) -> dict[str, Any]:
    """Run one Tier 0 observation of *repository_uri* and record the fact.

    Returns a bounded, sanitized summary.  The caller owns the transaction;
    rows are appended and never updated or deleted.
    """
    canonical = parse_canonical_oci_repository_uri(repository_uri)
    path = canonical[len("oci://"):].partition("/")[2]

    def _record(completeness: str, advancing: bool, detail: str | None) -> dict[str, Any]:
        observation_id = _append_repository_observation(
            conn,
            repository_uri=canonical,
            adapter_id=adapter_id,
            observed_at=observed_at,
            completeness=completeness,
            baseline_advancing=advancing,
            detail_code=detail,
            source_operation_id=source_operation_id,
            source_run_id=_sid("run", canonical, observed_at, detail or ""),
        )
        return {
            "repository_uri": canonical,
            "completeness": completeness,
            "baseline_advancing": advancing,
            "authoritative_absent": detail == DETAIL_AUTHORITATIVE_ABSENT,
            "detail_code": detail,
            "observation_id": observation_id,
            "tag_count": 0,
        }

    tags, complete, error = source.list_tags(path)

    # Authoritative not-found is an affirmative conclusion: Repository absent.
    if error == OCI_REPOSITORY_NOT_FOUND and not complete:
        return _record(COMPLETENESS_COMPLETE, True, DETAIL_AUTHORITATIVE_ABSENT)

    if error is not None or not complete:
        detail = DETAIL_TAGS_LIST_FAILED if error is not None \
            else DETAIL_TAGS_LIST_PARTIAL
        return _record(COMPLETENESS_PARTIAL, False, detail)

    if len(tags) > max_tags:
        return _record(COMPLETENESS_PARTIAL, False, DETAIL_TAGS_LIST_PARTIAL)

    resolved: dict[str, str] = {}
    for tag in tags:
        digest, detail = _resolve_one(
            source, path, tag, include_index_children, max_index_children,
        )
        if digest is None:
            return _record(COMPLETENESS_PARTIAL, False, detail)
        resolved[tag] = digest

    # The complete tag→digest closed loop succeeded.
    summary = _record(COMPLETENESS_COMPLETE, True, None)
    observation_id = summary["observation_id"]
    for tag in sorted(resolved):
        _append_tag_observation(
            conn,
            observation_id=observation_id,
            repository_uri=canonical,
            tag=tag,
            digest=resolved[tag],
            observed_at=observed_at,
            source_operation_id=source_operation_id,
        )
    summary["tag_count"] = len(resolved)
    summary["observed_set"] = resolved
    return summary


def _resolve_one(
    source: ObservationSource,
    path: str,
    tag: str,
    include_index_children: bool,
    max_index_children: int,
) -> tuple[str | None, str]:
    """Resolve one tag to a verified digest, or a stable partial detail."""
    try:
        resolved = source.read_manifest(path, tag)
    except ObservationManifestError as exc:
        return None, _manifest_detail(exc.code)
    except OciManifestResolutionError as exc:
        return None, _manifest_detail(exc.code)
    except Exception:
        return None, DETAIL_MANIFEST_FETCH_FAILED

    if getattr(resolved, "kind", "manifest") == "index":
        try:
            expansion = expand_index_children(
                resolved.document,
                include_children=include_index_children,
                max_children=max_index_children,
            )
        except OciManifestResolutionError:
            return None, DETAIL_INDEX_CHILD_FAILED
        if expansion.problems or expansion.truncated:
            return None, DETAIL_INDEX_CHILD_FAILED
        for child in expansion.children:
            try:
                child_obj = source.read_manifest(path, child.digest)
            except (ObservationManifestError, OciManifestResolutionError):
                return None, DETAIL_INDEX_CHILD_FAILED
            except Exception:
                return None, DETAIL_INDEX_CHILD_FAILED
            if getattr(child_obj, "kind", "manifest") == "index":
                return None, DETAIL_INDEX_CHILD_FAILED

    return resolved.digest, ""




def _manifest_detail(code: str) -> str:
    if code == "unexpected_manifest_media_type":
        return DETAIL_INVALID_MEDIA_TYPE
    if code == "manifest_too_large":
        return DETAIL_MANIFEST_TOO_LARGE
    if code in ("digest_mismatch", "invalid_docker_content_digest",
                "invalid_requested_digest"):
        return DETAIL_DIGEST_MISMATCH
    if code in ("invalid_index_shape", "malformed_descriptor"):
        return DETAIL_INDEX_CHILD_FAILED
    return DETAIL_MANIFEST_FETCH_FAILED


class OciNamedResolverObservationSource:
    """Production :class:`ObservationSource` backed by ``OciNamedResolver``.

    Reuses the frozen P2-C manifest validation (media type, size, body digest,
    ``Docker-Content-Digest``) with no additional network surface.
    """

    def __init__(self, resolver: Any, max_bytes: int = 1_048_576) -> None:
        self._resolver = resolver
        self._max_bytes = max_bytes

    def list_tags(
        self, repository: str,
    ) -> tuple[tuple[str, ...], bool, str | None]:
        return self._resolver.list_tags(repository)

    def read_manifest(self, repository: str, reference: str) -> Any:
        raw, content_type, headers = self._resolver._get_manifest_named(
            repository, reference)
        requested = reference if reference.startswith("sha256:") else None
        return resolve_manifest_response(
            raw,
            content_type=content_type,
            docker_content_digest=headers.get("Docker-Content-Digest"),
            requested_digest=requested,
            max_bytes=self._max_bytes,
        )
