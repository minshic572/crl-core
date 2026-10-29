"""Candidate normalization, rendering, self-check, and diff — P2-I (R2 §4.2, §7).

Pure functions over :mod:`crl.scope_config_session` rows.  Structural
input rules mirror the frozen config-v2 validator character sets exactly
(segments, tags, digests); the normative gate is always the in-memory
:func:`crl.config_v2.validate_and_build_config_v2` self-check, which maps
any mismatch to ``scope_config_self_check_failed``.  Nothing here writes
files, databases, or configuration — rendering returns strings only.
"""

from __future__ import annotations

import copy
import difflib
import json
import re
from typing import Any

from .adapters.v2_capability_matrix import (
    Capability,
    v2_declares_capability,
)
from .config_v2 import ConfigV2Error, validate_and_build_config_v2
from .scope_config_session import RepositoryCandidate

# Structural mirrors of the frozen config-v2 validator (normative gate is
# the self-check below; these give early, stable, line-level errors).
_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,255}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TARGET_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_./-]{0,255}$")

# Frozen bounds (task numeric_bounds; validator parity in parentheses).
REPOSITORY_PATH_MAX = 512
REPOSITORY_SEGMENTS_MAX = 8
TAGS_PER_REPOSITORY_MAX = 200
SELECTORS_PER_TARGET_MAX = 64  # (validator: 64 tags and 64 digests)
TARGETS_OUTPUT_MAX = 256  # (validator: _MAX_TARGETS)
OUTPUT_BYTES_MAX = 1048576

SELF_CHECK_FAILED = "scope_config_self_check_failed"
INPUT_REJECTED = "operator_input_rejected"


class RenderInputError(ValueError):
    """A structural input violation (maps to ``operator_input_rejected``).

    ``args[0]`` is the stable code; ``args[1]`` (when present) is a
    value-free reason naming the field and row, never the value.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(INPUT_REJECTED, reason)
        self.reason = reason


class SelfCheckError(ValueError):
    """The in-memory validator self-check failed (nothing is exportable)."""

    def __init__(self, reason: str) -> None:
        super().__init__(SELF_CHECK_FAILED, reason)
        self.reason = reason


class OutputLimitError(ValueError):
    """The exact rendered export exceeded the byte limit."""

    reason = "projected output exceeds 1048576 bytes"


def normalize_repository(path: Any) -> str:
    """Validate one repository path (mirror of the v2 segment rules)."""
    if not isinstance(path, str) or not path or len(path) > REPOSITORY_PATH_MAX:
        raise RenderInputError("repository must be a 1..512-char string")
    segments = path.split("/")
    if not 1 <= len(segments) <= REPOSITORY_SEGMENTS_MAX:
        raise RenderInputError("repository must have 1..8 segments")
    for segment in segments:
        if not _SEGMENT_RE.match(segment):
            raise RenderInputError(
                "repository segment must be lowercase [a-z0-9][a-z0-9._-]")
        if any(part in ("", ".", "..") for part in segment.split(".")):
            raise RenderInputError(
                "repository segment must not contain empty/dot parts")
    return path


def normalize_tag(tag: Any) -> str:
    """Validate one tag selector (mirror of the v2 tag rule)."""
    if not isinstance(tag, str) or not _TAG_RE.match(tag):
        raise RenderInputError(
            "tag must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return tag


def normalize_digest(digest: Any) -> str:
    """Validate one full digest selector (mirror of the v2 digest rule)."""
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        raise RenderInputError("digest must be full 'sha256:<64 hex>'")
    return digest


def make_target_key(repository: str, taken_keys: set[str]) -> str:
    """Derive ``oci:<repo with '/' -> '--'>`` with ``-2``… collision rule.

    ``taken_keys`` holds existing config keys plus keys already assigned in
    this batch.  Collisions append ``-2``, ``-3``, … in assignment order;
    callers assign in sorted candidate order for determinism.  Over-long
    keys raise (never truncated).
    """
    base = "oci:" + repository.replace("/", "--")
    if len(base) > 256 or not _TARGET_KEY_RE.match(base):
        raise RenderInputError("repository cannot form a valid target key")
    key = base
    suffix = 2
    while key in taken_keys:
        key = f"{base}-{suffix}"
        suffix += 1
        if len(key) > 256:
            raise RenderInputError("repository cannot form a valid target key")
    return key


def render_candidate_targets(
    candidates: list[RepositoryCandidate],
    *,
    adapter_id: str,
    application: str,
    taken_keys: set[str],
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Render selected candidates to v2 target dicts (R2 §7, golden shape).

    Returns ``(targets, excluded_lines, collision_lines)``.  Entries with
    no selectors or over-cap selections are excluded with reasons (never
    truncated, never default-selected).  Targets sort by key
    lexicographically; key assignment runs in sorted candidate order.
    """
    targets: list[dict[str, Any]] = []
    excluded: list[str] = []
    collisions: list[str] = []
    assigned = set(taken_keys)
    for candidate in sorted(candidates, key=lambda c: c.identity):
        where = f"{candidate.registry_origin}/{candidate.repository}"
        if not candidate.selected:
            excluded.append(f"excluded {where}: not selected")
            continue
        tags = [t for t in candidate.selected_tags]
        digests = [d for d in candidate.selected_digests]
        if not tags and not digests:
            excluded.append(f"excluded {where}: no selectors chosen")
            continue
        if len(tags) > SELECTORS_PER_TARGET_MAX \
                or len(digests) > SELECTORS_PER_TARGET_MAX:
            excluded.append(
                f"excluded {where}: over 64 tags/digests per target")
            continue
        try:
            key = make_target_key(candidate.repository, assigned)
        except RenderInputError as exc:
            excluded.append(f"excluded {where}: {exc.reason}")
            continue
        if key != "oci:" + candidate.repository.replace("/", "--"):
            collisions.append(
                f"key_collisions: {key} assigned for {where}")
        assigned.add(key)
        targets.append({
            "key": key,
            "kind": "oci_repository",
            "application": application,
            "adapter": adapter_id,
            "locator": {
                "repository": candidate.repository,
                "tags": list(tags),
                "digests": list(digests),
                "include_index_children": False,
                "max_index_children": 16,
            },
            "evidence_sources": [{"adapter": adapter_id}],
            "verification_bindings": [],
        })
    targets.sort(key=lambda t: t["key"])
    return targets, excluded, collisions


def resolve_collection_adapter(doc: Any, enumeration_adapter_id: str) -> str | None:
    """Map an enumeration adapter to its same-registry collection adapter.

    One registry is represented by two adapters sharing ``registry_origin``:
    an inventory/enumeration adapter (e.g. ``builtin.harbor.v1``) and an
    evidence-collection adapter (``builtin.oci-distribution.v1``).  Exported
    targets must bind to the collect-capable one, so this resolves the unique
    same-origin adapter that declares ``EVIDENCE_SOURCE_COLLECT``.

    Returns ``None`` for an unknown/empty enumeration adapter, a missing
    registry origin, or an ambiguous (0 or >1) match — never guesses.
    """
    if not enumeration_adapter_id:
        return None
    enumeration = doc.adapter_by_id.get(enumeration_adapter_id)
    if enumeration is None:
        return None
    origin = enumeration.registry_origin
    if not origin:
        return None
    matches = sorted(
        adapter.id for adapter in doc.adapters
        if adapter.registry_origin == origin
        and v2_declares_capability(
            adapter.implementation, Capability.EVIDENCE_SOURCE_COLLECT)
    )
    if len(matches) == 1:
        return matches[0]
    return None


def render_follow_candidate_targets(
    candidates: list[RepositoryCandidate],
    *,
    adapter_id: str,
    application: str,
    taken_keys: set[str],
    row_applications: dict[tuple[str, str], str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Build ``follow_repository_tags=true`` target dicts for selected repos.

    A pure, route-free follow-target generator (C-1): for each explicitly
    selected candidate it emits a target whose locator serializes
    ``tags=[]``, ``digests=[]``, ``follow_repository_tags=true`` and an
    explicit ``include_index_children=false`` (matching the existing
    renderer shape; the validator default remains ``true`` for hand-authored
    documents).  It reuses the same deterministic target-key, application,
    adapter, evidence_sources and empty verification_bindings rules as
    :func:`render_candidate_targets`.

    v0.1 scope-grouped-selection: when *row_applications* is given, each
    target's application is that row's explicit binding (falling back to
    *application*, which callers set to the literal ``default``); the
    application is never derived from a path prefix.

    Returns ``(targets, excluded_lines)``.  Only selected candidates with a
    valid repository are emitted; an unselected or unrenderable candidate is
    reported, never silently dropped or default-selected.  Targets sort by
    key; key assignment runs in sorted candidate order for determinism.
    """
    targets: list[dict[str, Any]] = []
    excluded: list[str] = []
    assigned = set(taken_keys)
    for candidate in sorted(candidates, key=lambda c: c.identity):
        where = f"{candidate.registry_origin}/{candidate.repository}"
        if not candidate.selected:
            excluded.append(f"excluded {where}: not selected")
            continue
        try:
            repository = normalize_repository(candidate.repository)
        except RenderInputError as exc:
            excluded.append(f"excluded {where}: {exc.reason}")
            continue
        try:
            key = make_target_key(repository, assigned)
        except RenderInputError as exc:
            excluded.append(f"excluded {where}: {exc.reason}")
            continue
        if key != "oci:" + repository.replace("/", "--"):
            excluded.append(
                f"key_collisions: {key} assigned for {where}")
        assigned.add(key)
        row_application = application
        if row_applications is not None:
            row_application = (
                row_applications.get(candidate.identity, "") or application)
        targets.append({
            "key": key,
            "kind": "oci_repository",
            "application": row_application,
            "adapter": adapter_id,
            "locator": {
                "repository": repository,
                "tags": [],
                "digests": [],
                "follow_repository_tags": True,
                "include_index_children": False,
                "max_index_children": 16,
            },
            "evidence_sources": [{"adapter": adapter_id}],
            "verification_bindings": [],
        })
    targets.sort(key=lambda t: t["key"])
    return targets, excluded


def directory_prefix(repository: str) -> str:
    """The application group prefix of a repository path ('' at the root)."""
    index = repository.rfind("/")
    return repository[:index] if index >= 0 else ""


def prefix_ancestors(prefix: str) -> list[str]:
    """``''`` plus every successive path prefix of *prefix* (root first)."""
    if not prefix:
        return [""]
    parts = prefix.split("/")
    return [""] + ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]


def render_full_document(
    base_raw: dict[str, Any], candidate_targets: list[dict[str, Any]],
) -> str:
    """Render base targets plus candidates deterministically.

    Both lists sort by key; object key order is fixed;
    ``json.dumps(sort_keys=False, indent=2)`` plus a trailing newline
    (task golden_v2_output.deterministic_rendering).
    """
    if not isinstance(base_raw, dict):
        raise RenderInputError("base configuration must be an object")
    doc = copy.deepcopy(base_raw)
    merged = list(doc.get("targets", [])) + list(candidate_targets)
    merged.sort(key=lambda t: t.get("key", ""))
    doc["targets"] = merged
    return json.dumps(doc, sort_keys=False, indent=2) + "\n"


def self_check(
    base_raw: dict[str, Any], candidate_targets: list[dict[str, Any]],
) -> str:
    """In-memory validator self-check (R2 §7): base plus candidates.

    Returns the rendered document text on success.  Any validator failure
    — or a projected output over 1MiB — raises :class:`SelfCheckError`
    and nothing is exportable.
    """
    if len(candidate_targets) > TARGETS_OUTPUT_MAX:
        raise SelfCheckError(
            f"candidate targets exceed {TARGETS_OUTPUT_MAX}")
    text = render_full_document(base_raw, candidate_targets)
    if len(text.encode("utf-8")) > OUTPUT_BYTES_MAX:
        raise OutputLimitError()
    try:
        validate_and_build_config_v2(_with_targets(base_raw, candidate_targets))
    except ConfigV2Error as exc:
        raise SelfCheckError(str(exc.args[0]) if exc.args else "invalid") \
            from None
    except (RenderInputError, ValueError, TypeError, KeyError) as exc:
        raise SelfCheckError("unrenderable candidate document") from None
    return text


def _with_targets(
    base_raw: dict[str, Any], candidate_targets: list[dict[str, Any]],
) -> dict[str, Any]:
    doc = copy.deepcopy(base_raw)
    if not isinstance(doc.get("targets", []), list):
        raise RenderInputError("base configuration targets must be a list")
    merged = list(doc.get("targets", [])) + list(candidate_targets)
    if len(merged) > TARGETS_OUTPUT_MAX:
        raise SelfCheckError(
            f"total targets exceed {TARGETS_OUTPUT_MAX}")
    doc["targets"] = merged
    return doc


def unified_diff(old_text: str, new_text: str) -> str:
    """Deterministic unified diff with fixed 3-line context (R2 §7)."""
    lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile="current-config",
        tofile="candidate-config",
        n=3,
    )
    return "".join(lines)


def selection_summary(
    *,
    origin: str,
    scope_paths: set[str],
    candidates: list[RepositoryCandidate],
    targets: list[dict[str, Any]],
    excluded_lines: list[str],
) -> dict[str, Any]:
    """Display-only classification counts for the selection summary (UI-N4).

    Never feeds target generation, enqueue or persistence.  ``already_managed``
    counts managed rows not being re-confirmed; ``observed_not_selected``
    counts observed rows that are neither managed nor selected.
    """
    target_paths = {
        (target.get("locator") or {}).get("repository", "")
        for target in targets
    }
    observed = {
        candidate.repository for candidate in candidates
        if candidate.registry_origin == origin
    }
    unselected_observed = {
        candidate.repository for candidate in candidates
        if candidate.registry_origin == origin
        and not candidate.selected
    }
    already_managed = len(set(scope_paths) - target_paths)
    observed_not_selected = len(
        unselected_observed - set(scope_paths) - target_paths)
    error_lines = [
        line for line in excluded_lines
        if not (line.startswith("excluded ") and line.endswith("not selected"))
    ]
    return {
        "targets": len(targets),
        "already_managed": already_managed,
        "observed_not_selected": observed_not_selected,
        "errors": len(error_lines),
        "error_lines": error_lines,
        "observed": len(observed),
    }


def selection_report(
    *,
    selected: list[RepositoryCandidate],
    excluded_lines: list[str],
    withdrawn_lines: list[str],
    collision_lines: list[str],
    redrift_lines: list[str],
    resolved_at: str | None,
) -> list[str]:
    """Build the frozen selection-report lines (golden order)."""
    lines: list[str] = []
    for candidate in sorted(selected, key=lambda c: c.identity):
        lines.append(
            f"{'selected' if candidate.selected else 'excluded'} "
            f"{candidate.registry_origin}/{candidate.repository}: "
            f"tags={list(candidate.selected_tags)} "
            f"digests={len(candidate.selected_digests)} "
            f"source={candidate.source} completeness={candidate.completeness} "
            f"error={candidate.error or 'none'}")
    lines.extend(sorted(excluded_lines))
    lines.extend(sorted(withdrawn_lines))
    if collision_lines:
        lines.extend(sorted(collision_lines))
    else:
        lines.append("key_collisions: none")
    lines.extend(sorted(redrift_lines))
    if resolved_at is not None:
        lines.append(f"resolved_at {resolved_at} (resolution actions only)")
    return lines
