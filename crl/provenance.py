"""
SLSA Provenance read-only validation and fixed projection (pure module).

Implements the candidate validation / degradation algorithm of
``docs/SLSA-PROVENANCE-READ-API-DESIGN.md`` §9 for the four read-only
Provenance endpoints.  The module is pure: it never touches the network,
never opens a SQLite connection and never writes anything.  The HTTP handler
owns identity lookup, batch association queries, JSON wrappers, GET/HEAD
handling and error sanitization.

Semantics are deterministic and fail closed, aligned with the fixed SBOM
reading semantics (``crl/sbom_validator.py``):

- ``Invalid`` — a deterministic corruption / consistency failure (missing
  object, non-canonical storage URI, digest/size mismatch, malformed
  Statement or SLSA v1 structure).  It carries only a stable code.
- ``Unavailable`` — an ``OSError`` raised by ``ObjectStore.get()`` (transient
  I/O / permission / mount failure).  It is never a corruption verdict.
- Unexpected exceptions are NOT swallowed and are never disguised as invalid
  or unavailable; they propagate to the API's fixed, sanitized
  unexpected-error boundary.

This module verifies "safely readable and matching the v1 fixed projection";
it does NOT claim full SLSA Build Level compliance.  Unknown fields are
ignored by the fixed projection but preserved in the raw statement bytes —
unknown fields never cause rejection, preserving v1 extension compatibility.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# ---------------------------------------------------------------------------
# Fixed standard identities
# ---------------------------------------------------------------------------

# Canonical in-toto Statement version.  Cosign (the CRL signer's producer)
# always emits ``_type = https://in-toto.io/Statement/v0.1`` even for a
# ``predicateType = https://slsa.dev/provenance/v1`` predicate, so both
# official in-toto Statement versions are accepted.  The signed statement
# payload cannot be rewritten without breaking the DSSE signature binding.
INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INTOTO_STATEMENT_TYPE_V0_1 = "https://in-toto.io/Statement/v0.1"
INTOTO_STATEMENT_TYPES = frozenset({
    INTOTO_STATEMENT_TYPE,
    INTOTO_STATEMENT_TYPE_V0_1,
})
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"
SLSA_PREDICATE_MAJOR_VERSION = 1

# ---------------------------------------------------------------------------
# Bounds (docs/SLSA-PROVENANCE-READ-API-DESIGN.md §9.2)
# ---------------------------------------------------------------------------

# Maximum candidate rows read for one Artifact before declaring the candidate
# set unbounded (200 valid candidate cap; 201 rows is the overflow probe).
MAX_CANDIDATE_ROWS = 200
# A single statement payload may be at most 16 MiB.
MAX_STATEMENT_SIZE_BYTES = 16 * 1024 * 1024

# Regex for ``objects://sha256/<2>/<62>`` storage URIs — the only accepted
# canonical form (rejects extra slashes, path traversal, other digests).
_STORAGE_URI_RE = re.compile(r"^objects://sha256/([0-9a-f]{2})/([0-9a-f]{62})$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Bounds:
    """Structural bounds for the SLSA v1 fixed projection."""

    max_depth: int = 32
    max_nodes: int = 100_000
    max_string_bytes: int = 1_048_576  # single string 1 MiB
    max_subjects: int = 256
    max_name_bytes: int = 2048
    max_uri_bytes: int = 2048
    max_digest_entries: int = 32
    max_annotations_entries: int = 256
    max_annotations_value_bytes: int = 4096
    max_dependencies: int = 1024
    max_identity_bytes: int = 512


_DEFAULT_BOUNDS = Bounds()


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Invalid:
    """Deterministic corruption / consistency failure with a stable code."""

    code: str = "invalid"


@dataclass(frozen=True)
class Unavailable:
    """Transient object-store availability failure (OSError from get())."""


@dataclass(frozen=True)
class ArtifactContext:
    """Read-only identity of the Artifact the evidence rows belong to."""

    artifact_id: str
    repository_uri: str
    digest_hex: str


@dataclass(frozen=True)
class ProvenanceProjection:
    """Fixed, bounded SLSA v1 projection of a validated statement."""

    subjects: list[dict[str, Any]] = field(default_factory=list)
    declared_provenance: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Valid:
    """A fully validated SLSA Provenance candidate."""

    row: dict[str, Any]
    statement: dict[str, Any]
    projection: ProvenanceProjection


@dataclass(frozen=True)
class SelectionResult:
    """Result of validating an Artifact's bounded candidate set."""

    valid: list[Valid]
    invalid_count: int
    unavailable_count: int
    limit_exceeded: bool


# ---------------------------------------------------------------------------
# Storage URI / digest helpers
# ---------------------------------------------------------------------------

def storage_uri_digest(storage_uri: Any) -> str | None:
    """Extract the 64-hex digest from a canonical ``objects://`` URI.

    Returns ``None`` for any non-canonical form (extra slashes, path
    traversal, wrong digest, non-string).  The regex is anchored so no
    look-alike can be accepted.
    """
    if not isinstance(storage_uri, str):
        return None
    match = _STORAGE_URI_RE.match(storage_uri)
    if match is None:
        return None
    return match.group(1) + match.group(2)


def _is_hex_64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX_64_RE.match(value))


# Characters that never appear in a well-formed URI / opaque identifier
# (RFC 3986 excludes these from both URI syntax and opaque id forms).
_URI_BAD_CHARS = frozenset('"<>\\^`{|}')


def _validate_uri_field(value: Any, max_bytes: int) -> bool:
    """Validate a bounded URI / opaque identifier field (structure only).

    Rejects non-strings, empty/oversized values, control characters,
    whitespace and URI-hostile characters.  No network resolution and no
    scheme requirement — ``builder.id`` may legally be an opaque identifier
    such as ``crl/gitea-actions/build-runner`` (design §7 example).
    """
    if not isinstance(value, str) or not value or len(value) > max_bytes:
        return False
    for ch in value:
        if ord(ch) < 0x20 or ch.isspace() or ch in _URI_BAD_CHARS:
            return False
    return True


def _strip_oci_scheme(value: str) -> str:
    if value.startswith("oci://"):
        return value[len("oci://"):]
    return value


def _reject_json_constant(value: str) -> Any:
    """Reject JSON NaN / Infinity / -Infinity (RFC 8259 §6 non-finite).

    ``json.loads(..., parse_constant=...)`` passes NaN/Infinity/-Infinity
    here; raising makes any document containing them a deterministic
    invalid, never a silent float that would later serialize as NaN.
    """
    raise ValueError(f"non-finite JSON number: {value}")


def _parse_finite_float(value: str) -> float:
    """Parse a JSON number into a finite float (RFC 8259 §6).

    ``json.loads(..., parse_float=...)`` receives every JSON number that is
    not a plain integer.  Extremely large exponents such as ``1e400`` parse
    to ``float('inf')`` in Python and must be rejected as a deterministic
    invalid — otherwise the endpoint validity diverges (collection 200 vs
    detail 503 when the fixed serializer later refuses to emit Infinity).
    """
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"non-finite JSON number: {value}")
    return parsed


# ---------------------------------------------------------------------------
# Bounded JSON walk (iterative — no unbounded recursion)
# ---------------------------------------------------------------------------

def _check_json_bounds(root: Any, bounds: Bounds) -> bool:
    """Verify the parsed JSON tree stays within depth / node / string bounds.

    Uses an explicit stack (iterative) so deeply nested hostile JSON cannot
    exhaust the Python call stack during the walk itself.
    """
    stack: list[tuple[Any, int]] = [(root, 1)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > bounds.max_nodes:
            return False
        if depth > bounds.max_depth:
            return False
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    return False
                if len(key.encode("utf-8")) > bounds.max_string_bytes:
                    return False
                if isinstance(value, str) and (
                        len(value.encode("utf-8")) > bounds.max_string_bytes):
                    return False
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, str) and (
                        len(item.encode("utf-8")) > bounds.max_string_bytes):
                    return False
                stack.append((item, depth + 1))
        elif isinstance(node, str):
            if len(node.encode("utf-8")) > bounds.max_string_bytes:
                return False
        elif node is None or isinstance(node, bool):
            continue
        elif isinstance(node, (int, float)):
            # Defensive finite check: floats arriving here should already
            # have been rejected by the parse_float hook, but a NaN/Inf
            # that ever slips through must never be accepted as a valid
            # candidate (it could not be serialized by the fixed API).
            if isinstance(node, float) and not math.isfinite(node):
                return False
            continue
        else:
            return False
    return True


# ---------------------------------------------------------------------------
# RFC 3339 time helpers
# ---------------------------------------------------------------------------

def _parse_rfc3339(value: Any) -> datetime | None:
    """Parse an RFC 3339 timestamp that MUST carry a timezone.

    Returns ``None`` for non-strings, empty/oversized values, naive
    timestamps and malformed strings.
    """
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


# ---------------------------------------------------------------------------
# ResourceDescriptor validation / projection
# ---------------------------------------------------------------------------

def _validate_resource_descriptors(items: list[Any], bounds: Bounds) -> bool:
    """Validate a list of SLSA v1 ResourceDescriptor objects (bounded)."""
    for item in items:
        if not isinstance(item, dict):
            return False
        uri = item.get("uri")
        if uri is not None:
            if (not isinstance(uri, str) or not uri
                    or len(uri) > bounds.max_uri_bytes
                    or any(ord(ch) < 0x20 for ch in uri)):
                return False
        name = item.get("name")
        if name is not None:
            if not isinstance(name, str) or len(name) > bounds.max_name_bytes:
                return False
        media_type = item.get("mediaType")
        if media_type is not None:
            if not isinstance(media_type, str) or len(media_type) > bounds.max_name_bytes:
                return False
        download = item.get("downloadLocation")
        if download is not None:
            if not isinstance(download, str) or len(download) > bounds.max_uri_bytes:
                return False
        content = item.get("content")
        if content is not None:
            if (not isinstance(content, str)
                    or len(content.encode("utf-8")) > bounds.max_string_bytes):
                return False
        digest_obj = item.get("digest")
        if digest_obj is not None:
            if (not isinstance(digest_obj, dict) or not digest_obj
                    or len(digest_obj) > bounds.max_digest_entries):
                return False
            for dk, dv in digest_obj.items():
                if (not isinstance(dk, str) or not dk or len(dk) > 128):
                    return False
                if not isinstance(dv, str) or not dv or len(dv) > 1024:
                    return False
        annotations = item.get("annotations")
        if annotations is not None:
            if (not isinstance(annotations, dict)
                    or len(annotations) > bounds.max_annotations_entries):
                return False
            for ak, av in annotations.items():
                if not isinstance(ak, str) or not ak or len(ak) > 128:
                    return False
                if (not isinstance(av, str)
                        or len(av.encode("utf-8")) > bounds.max_annotations_value_bytes):
                    return False
    return True


def _project_resource_descriptor(item: dict[str, Any]) -> dict[str, Any]:
    """Fixed, bounded projection of one ResourceDescriptor (unknown keys dropped)."""
    return {
        "uri": item.get("uri"),
        "digest": item.get("digest"),
        "name": item.get("name"),
        "mediaType": item.get("mediaType"),
        "downloadLocation": item.get("downloadLocation"),
        "annotations": item.get("annotations"),
        "content": item.get("content"),
    }


# ---------------------------------------------------------------------------
# SLSA v1 structure validation
# ---------------------------------------------------------------------------

def _validate_statement_structure(
    statement: dict[str, Any],
    artifact: ArtifactContext,
    bounds: Bounds,
) -> tuple[ProvenanceProjection | None, str]:
    """Validate the SLSA v1 Statement structure and build the projection.

    Returns ``(projection, "")`` on success or ``(None, stable_code)`` on a
    deterministic structural failure.  Never raises for hostile input.
    """
    # 8. Statement identities must match exactly.  Both official in-toto
    # Statement versions are accepted (v1 and v0.1); Cosign emits v0.1 even
    # for SLSA v1 predicates, and the CRL persist chain stores those signed
    # payloads verbatim, so the raw statement bytes cannot be rewritten.
    if statement.get("_type") not in INTOTO_STATEMENT_TYPES:
        return None, "invalid"
    if statement.get("predicateType") != SLSA_PREDICATE:
        return None, "invalid"

    # 9. Subject list: 1..max_subjects objects; at least one must exactly
    # match the Artifact's repository identity + sha256 digest.  Only the
    # canonical ``oci://`` scheme prefix normalization is applied (no
    # case-folding, no path segment removal, no authority guessing).
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not (1 <= len(subjects) <= bounds.max_subjects):
        return None, "invalid"
    normalized_repo = _strip_oci_scheme(artifact.repository_uri)
    subject_matched = False
    for subj in subjects:
        if not isinstance(subj, dict):
            return None, "invalid"
        name = subj.get("name")
        digest_obj = subj.get("digest")
        if (not isinstance(name, str) or not name
                or len(name) > bounds.max_name_bytes
                or any(ord(ch) < 0x20 for ch in name)):
            return None, "invalid"
        if (not isinstance(digest_obj, dict) or not digest_obj
                or len(digest_obj) > bounds.max_digest_entries):
            return None, "invalid"
        for dk, dv in digest_obj.items():
            if (not isinstance(dk, str) or not dk or len(dk) > 128):
                return None, "invalid"
            if not isinstance(dv, str) or not dv or len(dv) > 1024:
                return None, "invalid"
        if (_strip_oci_scheme(name) == normalized_repo
                and digest_obj.get("sha256") == artifact.digest_hex):
            subject_matched = True
    if not subject_matched:
        return None, "invalid"

    # 10. predicate / buildDefinition / runDetails / builder objects.
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return None, "invalid"
    build_definition = predicate.get("buildDefinition")
    if not isinstance(build_definition, dict):
        return None, "invalid"
    run_details = predicate.get("runDetails")
    if not isinstance(run_details, dict):
        return None, "invalid"
    builder = run_details.get("builder")
    if not isinstance(builder, dict):
        return None, "invalid"

    # 11. buildType / builder.id non-empty bounded strings with URI structure
    # and control-character checks only — never networked.
    build_type = build_definition.get("buildType")
    if not _validate_uri_field(build_type, bounds.max_uri_bytes):
        return None, "invalid"
    builder_id = builder.get("id")
    if not _validate_uri_field(builder_id, bounds.max_uri_bytes):
        return None, "invalid"

    # 12. Parameters: missing/null normalize to empty object; otherwise must
    # be objects (any other type is rejected).
    for key in ("externalParameters", "internalParameters"):
        value = build_definition.get(key)
        if value is None:
            continue
        if not isinstance(value, dict):
            return None, "invalid"

    # 13. Dependencies / byproducts: missing/null normalize to empty list;
    # otherwise bounded lists of ResourceDescriptor objects.
    resolved_deps = build_definition.get("resolvedDependencies")
    if resolved_deps is not None:
        if (not isinstance(resolved_deps, list)
                or len(resolved_deps) > bounds.max_dependencies
                or not _validate_resource_descriptors(resolved_deps, bounds)):
            return None, "invalid"
    # SLSA v1: builder dependencies live at
    # ``runDetails.builder.builderDependencies``, not ``runDetails`` itself.
    builder_deps = builder.get("builderDependencies")
    if builder_deps is not None:
        if (not isinstance(builder_deps, list)
                or len(builder_deps) > bounds.max_dependencies
                or not _validate_resource_descriptors(builder_deps, bounds)):
            return None, "invalid"
    byproducts = run_details.get("byproducts")
    if byproducts is not None:
        if (not isinstance(byproducts, list)
                or len(byproducts) > bounds.max_dependencies
                or not _validate_resource_descriptors(byproducts, bounds)):
            return None, "invalid"

    # builder.version (optional): SLSA v1 ``map<string,string>``.  A plain
    # string is rejected.
    builder_version = builder.get("version")
    if builder_version is not None:
        if (not isinstance(builder_version, dict)
                or len(builder_version) > bounds.max_digest_entries):
            return None, "invalid"
        for vk, vv in builder_version.items():
            if not isinstance(vk, str) or not vk or len(vk) > 128:
                return None, "invalid"
            if not isinstance(vv, str) or len(vv) > 1024:
                return None, "invalid"

    # 14. metadata: missing/null normalizes to empty object; otherwise an
    # object with a bounded invocationId and RFC 3339 (timezone-required)
    # timestamps satisfying finishedOn >= startedOn.
    metadata = run_details.get("metadata")
    if metadata is not None:
        if not isinstance(metadata, dict):
            return None, "invalid"
        invocation_id = metadata.get("invocationId")
        if invocation_id is not None and (
                not isinstance(invocation_id, str)
                or len(invocation_id) > bounds.max_identity_bytes):
            return None, "invalid"
        started_raw = metadata.get("startedOn")
        finished_raw = metadata.get("finishedOn")
        if started_raw is not None and _parse_rfc3339(started_raw) is None:
            return None, "invalid"
        if finished_raw is not None and _parse_rfc3339(finished_raw) is None:
            return None, "invalid"
        if started_raw is not None and finished_raw is not None:
            started_dt = _parse_rfc3339(started_raw)
            finished_dt = _parse_rfc3339(finished_raw)
            if started_dt is not None and finished_dt is not None and finished_dt < started_dt:
                return None, "invalid"

    return project_provenance(statement, bounds), ""


# ---------------------------------------------------------------------------
# Fixed projection
# ---------------------------------------------------------------------------

def project_provenance(
    statement: dict[str, Any], bounds: Bounds = _DEFAULT_BOUNDS,
) -> ProvenanceProjection:
    """Build the fixed, bounded SLSA v1 projection from a validated statement.

    The input MUST already have passed :func:`validate_provenance_evidence_row`
    structure validation; this function only shapes the fixed projection.
    Unknown top-level extensions and unknown ResourceDescriptor keys are
    dropped here but remain available in the raw statement bytes.
    """
    subjects: list[dict[str, Any]] = []
    for subj in statement.get("subject") or []:
        if isinstance(subj, dict):
            subjects.append({"name": subj.get("name"), "digest": subj.get("digest")})

    predicate = statement.get("predicate")
    build_definition: dict[str, Any] = {}
    run_details: dict[str, Any] = {}
    if isinstance(predicate, dict):
        bd = predicate.get("buildDefinition")
        if isinstance(bd, dict):
            deps = bd.get("resolvedDependencies")
            build_definition = {
                "buildType": bd.get("buildType"),
                "externalParameters": (bd.get("externalParameters")
                                       or {}),
                "internalParameters": (bd.get("internalParameters")
                                       or {}),
                "resolvedDependencies": (
                    [_project_resource_descriptor(d) for d in deps]
                    if isinstance(deps, list) else []),
            }
        rd = predicate.get("runDetails")
        if isinstance(rd, dict):
            builder = rd.get("builder")
            builder_obj: dict[str, Any] = {}
            if isinstance(builder, dict):
                builder_deps = builder.get("builderDependencies")
                builder_version = builder.get("version")
                if not isinstance(builder_version, dict):
                    builder_version = {}
                builder_obj = {
                    "id": builder.get("id"),
                    "version": builder_version,
                    "builderDependencies": (
                        [_project_resource_descriptor(d)
                         for d in builder_deps]
                        if isinstance(builder_deps, list) else []),
                }
            metadata = rd.get("metadata")
            byproducts = rd.get("byproducts")
            run_details = {
                "builder": builder_obj,
                "metadata": (
                    _project_metadata(metadata)
                    if isinstance(metadata, dict) else {}),
                "byproducts": (
                    [_project_resource_descriptor(d) for d in byproducts]
                    if isinstance(byproducts, list) else []),
            }

    return ProvenanceProjection(
        subjects=subjects,
        declared_provenance={
            "buildDefinition": build_definition,
            "runDetails": run_details,
        },
    )


def _project_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Fixed projection of the metadata object (unknown extensions dropped).

    Only the SLSA v1 standard keys are copied; unknown extension keys are
    ignored by the fixed projection but remain in the raw statement bytes.
    """
    return {
        "invocationId": metadata.get("invocationId"),
        "startedOn": metadata.get("startedOn"),
        "finishedOn": metadata.get("finishedOn"),
    }


def summarize_provenance(projection: ProvenanceProjection) -> dict[str, Any]:
    """Build the compact item summary from a fixed projection."""
    declared = projection.declared_provenance
    build_definition = declared.get("buildDefinition", {})
    run_details = declared.get("runDetails", {})
    builder = run_details.get("builder", {})
    metadata = run_details.get("metadata", {})
    return {
        "buildType": build_definition.get("buildType"),
        "builderId": builder.get("id"),
        "invocationId": metadata.get("invocationId"),
        "startedOn": metadata.get("startedOn"),
        "finishedOn": metadata.get("finishedOn"),
        "subjectCount": len(projection.subjects),
        "resolvedDependencyCount": len(
            build_definition.get("resolvedDependencies") or []),
        "byproductCount": len(run_details.get("byproducts") or []),
    }


# ---------------------------------------------------------------------------
# Row validation
# ---------------------------------------------------------------------------

def _valid_row_shape(row: dict[str, Any]) -> bool:
    """Bound the database row's identity/predicate/status fields (§9.2 #1)."""
    for key in ("id", "artifact_id"):
        value = row.get(key)
        if not isinstance(value, str) or not value or len(value) > 128:
            return False
    if row.get("predicate_type") != SLSA_PREDICATE:
        return False
    if row.get("status") not in (
            "discovered_unverified", "verified", "rejected", "execution_error"):
        return False
    if not isinstance(row.get("discovery_method"), str):
        return False
    return True


def validate_provenance_evidence_row(
    row: Any,
    store: Any,
    artifact: ArtifactContext,
) -> Valid | Invalid | Unavailable:
    """Validate one ``evidence_records`` row as a readable SLSA Provenance.

    Follows the fail-closed order of docs/SLSA-PROVENANCE-READ-API-DESIGN.md
    §9.2:

    - ``Invalid`` for any deterministic corruption / consistency failure;
    - ``Unavailable`` only for an ``OSError`` from ``ObjectStore.get()``
      (transient I/O / permission / mount failure);
    - unexpected exceptions propagate unchanged to the API's fixed, sanitized
      unexpected-error boundary (never disguised as invalid or unavailable).
    """
    row_dict = dict(row) if hasattr(row, "keys") else row
    if not isinstance(row_dict, dict) or not _valid_row_shape(row_dict):
        return Invalid("invalid")

    # 2. statement_sha256 must be 64 lowercase hex.
    db_digest = row_dict.get("statement_sha256")
    if not _is_hex_64(db_digest):
        return Invalid("invalid")

    # 3. statement_size_bytes: exact int type, 0 < value <= 16 MiB.  A string,
    # float, bool, NULL or negative/zero value is a deterministic failure.
    size = row_dict.get("statement_size_bytes")
    if (type(size) is not int or not (0 < size <= MAX_STATEMENT_SIZE_BYTES)):
        return Invalid("invalid")

    # 4. statement_storage_uri must be exactly the canonical form for this
    # digest (extra slashes, traversal and foreign digests rejected).
    uri_digest = storage_uri_digest(row_dict.get("statement_storage_uri"))
    if uri_digest is None or uri_digest != db_digest:
        return Invalid("invalid")

    # 5-6. Read via the verified digest only; object must exist, length must
    # equal the DB size, SHA-256 must equal the DB digest.
    try:
        data = store.get(uri_digest)
    except ValueError:
        # ObjectStore.get() raises ValueError only for deterministic content
        # corruption (stored bytes do not match the digest).
        return Invalid("invalid")
    except OSError:
        # Transient store / I/O availability only (PermissionError, EIO on a
        # dead mount, etc.) — never a corruption verdict.
        return Unavailable()
    if data is None:
        return Invalid("invalid")
    if len(data) != size or hashlib.sha256(data).hexdigest() != uri_digest:
        return Invalid("invalid")

    # 7. Bytes must be valid UTF-8 JSON with an object root.  Deeply nested
    # hostile JSON surfaces as RecursionError — a deterministic structure
    # failure, not an availability error.
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return Invalid("invalid")
    try:
        statement = json.loads(
            text, parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float)
    except RecursionError:
        return Invalid("invalid")
    except (json.JSONDecodeError, ValueError):
        # JSONDecodeError for malformed JSON; ValueError for NaN/Infinity
        # (RFC 8259 §6) or non-finite numbers such as ``1e400`` raised by
        # the parse_constant / parse_float hooks.
        return Invalid("invalid")
    if not isinstance(statement, dict):
        return Invalid("invalid")

    # 15. Whole-document depth / node / string bounds (iterative walk).
    if not _check_json_bounds(statement, _DEFAULT_BOUNDS):
        return Invalid("invalid")

    # 8-14. Statement + SLSA v1 structure, then the fixed projection.
    projection, code = _validate_statement_structure(
        statement, artifact, _DEFAULT_BOUNDS)
    if projection is None:
        return Invalid(code or "invalid")

    return Valid(row=row_dict, statement=statement, projection=projection)


# ---------------------------------------------------------------------------
# Candidate selection
# ---------------------------------------------------------------------------

def select_valid_provenance_candidates(
    rows: list[Any],
    store: Any,
    artifact: ArtifactContext,
) -> SelectionResult:
    """Validate a bounded candidate set (≤ 200 rows; the SQL probe uses 201).

    All candidates are validated in the deterministic SQL order
    (``last_seen_at DESC, id DESC``); valid items are returned in the same
    order.  If more than 200 rows were supplied, ``limit_exceeded`` is set so
    the API can return 503 instead of truncating and faking a complete
    ``total``.
    """
    if len(rows) > MAX_CANDIDATE_ROWS:
        return SelectionResult([], 0, 0, True)
    valid: list[Valid] = []
    invalid_count = 0
    unavailable_count = 0
    for row in rows:
        result = validate_provenance_evidence_row(row, store, artifact)
        if isinstance(result, Valid):
            valid.append(result)
        elif isinstance(result, Unavailable):
            unavailable_count += 1
        else:
            invalid_count += 1
    return SelectionResult(
        valid=valid,
        invalid_count=invalid_count,
        unavailable_count=unavailable_count,
        limit_exceeded=False,
    )
