"""
DSSE Envelope and in-toto Statement v1 parser — Slice 4.

Pure parser: no network access, no environment variable reading, no SQL.

Handles:
- DSSE envelope validation (payloadType, payload, signatures)
- Base64 payload decoding
- in-toto Statement v1 validation (_type check)
- Predicate type extraction (full URI only, no short names)
- Subject matching against requested repository and digest

Unknown predicates are identified but not rejected — callers decide policy.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Known predicate types (full URIs)
# ---------------------------------------------------------------------------

CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"
VULN_PREDICATE = "https://cosign.sigstore.dev/attestation/vuln/v1"
EVIDENCE_MANIFEST_PREDICATE = "https://cyberresilience.local/attestations/evidence-manifest/v1"

KNOWN_PREDICATE_TYPES = frozenset({
    CYCLONEDX_PREDICATE,
    SLSA_PREDICATE,
    VULN_PREDICATE,
    EVIDENCE_MANIFEST_PREDICATE,
})

# Required in-toto Statement types.
INTOTO_STATEMENT_TYPE_V1 = "https://in-toto.io/Statement/v1"
INTOTO_STATEMENT_TYPE_V0_1 = "https://in-toto.io/Statement/v0.1"
_VALID_INTOTO_STATEMENT_TYPES = frozenset({
    INTOTO_STATEMENT_TYPE_V1,
    INTOTO_STATEMENT_TYPE_V0_1,
})

# Required DSSE payload type.
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"

# Sigstore bundle media type wrapping a DSSE envelope.
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"

# ---------------------------------------------------------------------------
# Phase C: signature profile (docs/design/third-party-image-evidence.md §3.3)
# ---------------------------------------------------------------------------

# Signature profile values stored on evidence_records.signature_profile.
SIGNATURE_PROFILE_CRL = "crl-signed"
SIGNATURE_PROFILE_UPSTREAM = "upstream-signed"
SIGNATURE_PROFILE_UNSIGNED = "unsigned"
SIGNATURE_PROFILE_NOT_APPLICABLE = "not-applicable"

VALID_SIGNATURE_PROFILES = frozenset({
    SIGNATURE_PROFILE_CRL,
    SIGNATURE_PROFILE_UPSTREAM,
    SIGNATURE_PROFILE_UNSIGNED,
    SIGNATURE_PROFILE_NOT_APPLICABLE,
})

# Signature profile UI display labels.
_SIGNATURE_PROFILE_LABELS: dict[str, str] = {
    SIGNATURE_PROFILE_CRL: "CRL signed",
    SIGNATURE_PROFILE_UPSTREAM: "Upstream signed",
    SIGNATURE_PROFILE_UNSIGNED: "Unsigned",
    SIGNATURE_PROFILE_NOT_APPLICABLE: "Not applicable",
}

# Max length of a stored signature identity.  Identities are external input
# from OCI Evidence blobs; the bound keeps SQLite/API/UI responses bounded.
MAX_SIGNATURE_IDENTITY_LENGTH = 512


def sanitize_signature_identity(raw: str | None) -> str | None:
    """Normalise and bound an externally-sourced signature identity.

    An identity is only accepted when, after stripping, it is non-empty, free
    of control characters, and at most :data:`MAX_SIGNATURE_IDENTITY_LENGTH`
    bytes.  Anything else returns ``None`` so the caller never persists or
    returns a malformed identity (a hostile ``keyid`` / ``publicKey.hint``
    cannot bloat the database/API or smuggle markup).
    """
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value:
        return None
    if len(value) > MAX_SIGNATURE_IDENTITY_LENGTH:
        return None
    if any(ord(ch) < 0x20 for ch in value):
        return None
    return value


def classify_signature_profile(
    signature_identity: str | None,
    crl_signer_identities: set[str] | frozenset[str],
) -> str:
    """Classify a parsed evidence envelope into a signature profile.

    The importer only ever feeds this envelopes that already passed the DSSE
    parser, which requires a non-empty ``signatures`` array — so a parsed
    record always carries a signature.  The outcome is therefore:

      identity present and ∈ crl_signer_identities  → 'crl-signed'
      identity absent or ∉ crl_signer_identities    → 'upstream-signed'

    A parsed envelope whose identity is missing is *not* ``'unsigned'``: it
    demonstrably has a signature (the parser rejected any signature-less
    envelope), it just cannot be proven to be the CRL signer — so it is
    honestly shown as upstream-signed rather than mislabelled unsigned.
    ``'unsigned'`` (truly no signature) and ``'not-applicable'`` (legacy /
    non-DSSE rows) are DB-level values on ``evidence_records`` and are never
    produced by this importer-path classifier.
    """
    if sanitize_signature_identity(signature_identity) in crl_signer_identities:
        return SIGNATURE_PROFILE_CRL
    return SIGNATURE_PROFILE_UPSTREAM


def signature_profile_display_name(profile: str) -> str:
    """Return a human-readable label for a signature profile value."""
    return _SIGNATURE_PROFILE_LABELS.get(profile, profile)

# Predicate UI display names.
_PREDICATE_NAMES: dict[str, str] = {
    CYCLONEDX_PREDICATE: "CycloneDX SBOM",
    SLSA_PREDICATE: "SLSA Provenance v1",
    VULN_PREDICATE: "Vulnerability",
    EVIDENCE_MANIFEST_PREDICATE: "Evidence Manifest",
}

# ---------------------------------------------------------------------------
# Link-A: SourceArtifactCandidate — Commit ↔ Digest association
# ---------------------------------------------------------------------------

# Allowed source_artifact_links.link_source values (design §3.2).
SOURCE_LINK_SLSA = "slsa-provenance"
SOURCE_LINK_MANIFEST = "evidence-manifest"
_SOURCE_LINK_SOURCES = frozenset({
    SOURCE_LINK_SLSA,
    SOURCE_LINK_MANIFEST,
    "trusted-build-result",
    "manual-admin-reviewed",
})

# Full-hex validation.  SQLite GLOB '[0-9a-f]*' only constrains the first
# character; full validation requires the NOT GLOB pattern with a length
# bound, mirroring the migration 008 CHECK constraints.
_FULL_HEX = set("0123456789abcdef")

# Link-A data-quality redaction.  A Link-A diagnostic may quote an externally
# supplied source URI, commit or Provider private identifier, so every Link-A
# DQ field is replaced as a whole with a fixed category text that never depends
# on the input.  The fixed mapping lives here because this module owns the
# Link-A issue codes; persistence and read surfaces reuse it.
LINK_A_COLLECTOR = "oci_evidence"
LINK_A_RESOURCE_KIND = "source_artifact_link"
LINK_A_REDACTED_EXTERNAL_REF = "source-artifact-link:redacted"

_LINK_A_MESSAGES: dict[str, str] = {
    "invalid_source_uri":
        "Source repository URI rejected for source-artifact linking",
    "missing_git_commit":
        "Source commit is missing from the Link-A evidence identity",
    "invalid_git_commit":
        "Source commit is not a full lowercase 40- or 64-character hex SHA",
    "source_subject_no_artifact":
        "Link-A evidence subject does not match the target artifact",
    "malformed_predicate":
        "Link-A evidence predicate is malformed",
    "malformed_resolved_dependency":
        "Link-A evidence resolved dependency is malformed",
    "invocation_id_parse_failed":
        "Link-A build invocation metadata is malformed",
    "invalid_statement":
        "Link-A evidence statement is invalid",
    "digest_mismatch":
        "Link-A evidence digest does not match the target artifact",
    "unresolvable_source_commit":
        "Source commit is not in the Source Revision projection",
    "source_link_execution_error":
        "Source artifact link write failed",
    "source_conflict":
        "Source artifact link has conflicting commit identities",
}

_LINK_A_DEFAULT_MESSAGE = "Source artifact link diagnostic detail withheld"


def link_a_dq_message(issue_code: str) -> str:
    """Return the fixed, category-only message for a Link-A issue code."""
    return _LINK_A_MESSAGES.get(issue_code, _LINK_A_DEFAULT_MESSAGE)


def is_link_a_dq(collector: Any, resource_kind: Any, issue_code: Any) -> bool:
    """Return True only for the Link-A discovery DQ projection.

    The exact boundary is ``collector='oci_evidence'`` and
    ``resource_kind='source_artifact_link'``.  Issue-code membership is not a
    cross-collector fallback: Link-D / trusted-build rows share the same
    resource kind and some issue codes, and their diagnostic text must remain
    observable.
    """
    return (
        collector == LINK_A_COLLECTOR
        and resource_kind == LINK_A_RESOURCE_KIND
    )


def redact_link_a_dq_fields(
    collector: str,
    resource_kind: str,
    issue_code: str,
    message: Any,
    external_ref: Any,
) -> tuple[Any, Any]:
    """Replace Link-A ``message`` / ``external_ref`` as whole fields."""
    if not is_link_a_dq(collector, resource_kind, issue_code):
        return message, external_ref
    return link_a_dq_message(issue_code), LINK_A_REDACTED_EXTERNAL_REF


def link_a_dq_external_ref_is_safe(
    external_ref: Any, dq_id: Any = None,
) -> bool:
    """Return True only for the exact approved external reference.

    The approved values are the bare canonical token or the canonical token
    suffixed with this exact row's DQ ID.  Any other text, including a
    canonical prefix with an unapproved suffix or another row's ID, is not
    approved.
    """
    if not isinstance(external_ref, str):
        return False
    if external_ref == LINK_A_REDACTED_EXTERNAL_REF:
        return True
    if not isinstance(dq_id, str):
        return False
    return external_ref == f"{LINK_A_REDACTED_EXTERNAL_REF}:{dq_id}"


@dataclass(slots=True)
class SourceArtifactCandidate:
    """A Commit ↔ Digest association candidate extracted from evidence.

    Pure data holder produced by :func:`extract_source_artifact_candidates`.
    The artifact identity fields (``artifact_repository_uri`` / ``digest_hex``)
    always carry the *current import target* artifact identity; any conflict
    declared by the evidence is surfaced in ``extraction_warnings`` and the
    caller's data-quality issues, never in the identity fields.
    """

    source_repository_uri: str
    commit_sha: str
    artifact_repository_uri: str
    digest_hex: str
    link_source: str
    provider: str | None = None
    external_run_id: str | None = None
    attempt: int | None = None
    extraction_warnings: list[str] = field(default_factory=list)


def _is_full_hex(value: Any, lengths: tuple[int, ...]) -> bool:
    """Return True when *value* is a lowercase full-hex string of a length in *lengths*."""
    return (
        isinstance(value, str)
        and len(value) in lengths
        and all(c in _FULL_HEX for c in value)
    )


def _normalize_source_uri(raw: Any, allowed_origins: list[str]) -> str | None:
    """Validate a source Git repository URI and return its canonical form.

    The URI must be http/https, have no userinfo, no query/fragment, no
    control characters, and its origin must exactly match an entry in
    *allowed_origins*.  Returns ``None`` when any check fails.

    The canonical form is ``scheme://host[:port]/path`` with a trailing
    ``.git`` suffix stripped, so that SLSA (which emits the URI without
    ``.git``) and the Evidence Manifest (which emits it with ``.git``)
    both normalize to the same ``repositories.canonical_uri`` form.
    """
    if not isinstance(raw, str) or not raw:
        return None
    if any(ord(ch) < 0x20 for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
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
    if origin not in allowed_origins:
        return None

    path = parsed.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return f"{origin}{path}"


def _subject_matches_target(
    statement: dict[str, Any],
    target_repository_uri: str,
    target_digest_hex: str,
) -> bool:
    """Return True when at least one subject matches the target artifact.

    Reuses :func:`_subject_matches`, which requires an exact digest match and
    an exact repository-path match (authority prefix tolerated).  A bare
    digest match in an unrelated repository is never accepted.
    """
    subject = statement.get("subject")
    if not isinstance(subject, list):
        return False
    if target_repository_uri.startswith("oci://"):
        target_path = target_repository_uri[6:]
    else:
        target_path = target_repository_uri
    for subj in subject:
        if not isinstance(subj, dict):
            continue
        name = subj.get("name", "")
        digest_obj = subj.get("digest", {}) or {}
        if not isinstance(digest_obj, dict):
            continue
        subj_sha256 = digest_obj.get("sha256", "")
        if _subject_matches(name, subj_sha256, target_path, target_digest_hex):
            return True
    return False


def _parse_invocation_id(invocation_id: Any) -> tuple[str | None, int | None]:
    """Parse ``runDetails.metadata.invocationId`` as ``runId/attempt``.

    The ``runId/attempt`` layout follows the external trusted-build
    integration-script convention (not shipped with the product).
    Returns ``(run_id, attempt)``; attempt is ``None`` when absent.
    Returns ``(None, None)`` when the value cannot be parsed at all —
    callers record a data-quality issue instead of crashing.
    """
    if not isinstance(invocation_id, str) or not invocation_id:
        return None, None
    if "/" in invocation_id:
        run_id, attempt_raw = invocation_id.rsplit("/", 1)
    else:
        run_id, attempt_raw = invocation_id, ""
    if not run_id:
        return None, None
    if not attempt_raw:
        return run_id, None
    try:
        attempt = int(attempt_raw)
    except ValueError:
        return None, None
    if attempt < 1:
        return None, None
    return run_id, attempt


def _issue(issue_code: str, message: str, external_ref: Any = None) -> dict[str, Any]:
    """Build a fixed, source-free DQ-like issue dict for the caller."""
    safe_message, safe_ref = redact_link_a_dq_fields(
        LINK_A_COLLECTOR, LINK_A_RESOURCE_KIND, issue_code, message,
        external_ref)
    ref = safe_ref if isinstance(safe_ref, str) and safe_ref else None
    return {
        "issue_code": issue_code,
        "message": safe_message,
        "external_ref": ref,
    }


def _extract_slsa_candidates(
    statement: dict[str, Any],
    target_repository_uri: str,
    target_digest_hex: str,
    allowed_origins: list[str],
) -> tuple[list[SourceArtifactCandidate], list[dict[str, Any]]]:
    """Extract Commit ↔ Digest candidates from an SLSA Provenance v1 predicate."""
    if not _subject_matches_target(statement, target_repository_uri, target_digest_hex):
        return [], [_issue(
            "source_subject_no_artifact",
            "SLSA provenance subject does not match the target artifact",
        )]

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return [], [_issue(
            "malformed_predicate", "SLSA provenance predicate must be an object",
        )]

    build_def = predicate.get("buildDefinition")
    if not isinstance(build_def, dict):
        return [], [_issue(
            "malformed_predicate", "SLSA provenance buildDefinition must be an object",
        )]

    deps = build_def.get("resolvedDependencies")
    if not isinstance(deps, list):
        return [], [_issue(
            "malformed_predicate", "SLSA provenance resolvedDependencies must be an array",
        )]

    run_details = predicate.get("runDetails")
    invocation_id: Any = None
    if isinstance(run_details, dict):
        metadata = run_details.get("metadata")
        if isinstance(metadata, dict):
            invocation_id = metadata.get("invocationId")
    external_run_id, attempt = _parse_invocation_id(invocation_id)
    invocation_parse_failed = (
        isinstance(invocation_id, str)
        and bool(invocation_id)
        and external_run_id is None
    )
    issues: list[dict[str, Any]] = []
    if invocation_parse_failed:
        issues.append(_issue(
            "invocation_id_parse_failed",
            "SLSA invocationId could not be parsed as runId/attempt",
            str(invocation_id)[:64],
        ))

    candidates: list[SourceArtifactCandidate] = []
    for index, dep in enumerate(deps):
        if not isinstance(dep, dict):
            issues.append(_issue(
                "malformed_resolved_dependency",
                "SLSA resolvedDependencies entry must be an object",
                f"resolvedDependencies[{index}]",
            ))
            continue

        uri = dep.get("uri")
        digest_obj = dep.get("digest")
        git_commit: Any = None
        if isinstance(digest_obj, dict):
            git_commit = digest_obj.get("gitCommit")

        if git_commit is None:
            issues.append(_issue(
                "missing_git_commit",
                "SLSA resolvedDependency is missing digest.gitCommit",
                uri if isinstance(uri, str) else None,
            ))
            continue

        normalized_uri = _normalize_source_uri(uri, allowed_origins)
        if normalized_uri is None:
            issues.append(_issue(
                "invalid_source_uri",
                f"SLSA resolvedDependency uri rejected (origin not allowed or "
                f"malformed): {uri!r}",
                str(uri)[:128] if uri is not None else None,
            ))
            continue

        if not _is_full_hex(git_commit, (40, 64)):
            issues.append(_issue(
                "invalid_git_commit",
                "SLSA gitCommit must be a full 40- or 64-char lowercase hex SHA",
                str(git_commit)[:128],
            ))
            continue

        warnings: list[str] = []
        if invocation_parse_failed:
            warnings.append("invocationId could not be parsed as runId/attempt")

        candidates.append(SourceArtifactCandidate(
            source_repository_uri=normalized_uri,
            commit_sha=git_commit,
            artifact_repository_uri=target_repository_uri,
            digest_hex=target_digest_hex,
            link_source=SOURCE_LINK_SLSA,
            provider=None,
            external_run_id=external_run_id,
            attempt=attempt,
            extraction_warnings=warnings,
        ))

    return candidates, issues


def _extract_manifest_candidates(
    statement: dict[str, Any],
    target_repository_uri: str,
    target_digest_hex: str,
    allowed_origins: list[str],
) -> tuple[list[SourceArtifactCandidate], list[dict[str, Any]]]:
    """Extract Commit ↔ Digest candidates from the Evidence Manifest predicate."""
    if not _subject_matches_target(statement, target_repository_uri, target_digest_hex):
        return [], [_issue(
            "source_subject_no_artifact",
            "Evidence Manifest subject does not match the target artifact",
        )]

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return [], [_issue(
            "malformed_predicate", "Evidence Manifest predicate must be an object",
        )]

    repository = predicate.get("repository")
    if not isinstance(repository, dict):
        return [], [_issue(
            "malformed_predicate", "Evidence Manifest repository must be an object",
        )]

    uri = repository.get("uri")
    normalized_uri = _normalize_source_uri(uri, allowed_origins)
    if normalized_uri is None:
        return [], [_issue(
            "invalid_source_uri",
            f"Evidence Manifest repository.uri rejected (origin not allowed or "
            f"malformed): {uri!r}",
            str(uri)[:128] if uri is not None else None,
        )]

    commit = repository.get("commit")
    if commit is None:
        return [], [_issue(
            "missing_git_commit",
            "Evidence Manifest repository.commit is missing",
            normalized_uri,
        )]
    if not _is_full_hex(commit, (40, 64)):
        return [], [_issue(
            "invalid_git_commit",
            "Evidence Manifest repository.commit must be a full 40- or 64-char "
            "lowercase hex SHA",
            str(commit)[:128],
        )]

    provider = repository.get("provider")
    if not isinstance(provider, str):
        provider = None

    external_run_id: str | None = None
    attempt: int | None = None
    issues: list[dict[str, Any]] = []
    build = predicate.get("build")
    if isinstance(build, dict):
        run_id = build.get("runId")
        if isinstance(run_id, str) and run_id:
            external_run_id = run_id
        else:
            issues.append(_issue(
                "build_run_id_invalid",
                "Evidence Manifest build.runId must be a non-empty string",
                normalized_uri,
            ))

        run_attempt = build.get("runAttempt")
        if isinstance(run_attempt, bool):
            attempt = None
        elif isinstance(run_attempt, int):
            attempt = run_attempt if run_attempt >= 1 else None
        elif isinstance(run_attempt, str):
            try:
                parsed = int(run_attempt)
            except ValueError:
                parsed = None
            attempt = parsed if parsed is not None and parsed >= 1 else None
        if isinstance(run_attempt, (int, str)) and not isinstance(run_attempt, bool) and attempt is None:
            issues.append(_issue(
                "build_run_attempt_invalid",
                "Evidence Manifest build.runAttempt must be a positive integer",
                str(run_attempt)[:32],
            ))

    warnings: list[str] = []
    if external_run_id is None:
        warnings.append("build.runId missing or invalid; no build_run link")
    if attempt is None:
        warnings.append("build.runAttempt missing or invalid; no build_run link")

    candidates: list[SourceArtifactCandidate] = [SourceArtifactCandidate(
        source_repository_uri=normalized_uri,
        commit_sha=commit,
        artifact_repository_uri=target_repository_uri,
        digest_hex=target_digest_hex,
        link_source=SOURCE_LINK_MANIFEST,
        provider=provider,
        external_run_id=external_run_id,
        attempt=attempt,
        extraction_warnings=warnings,
    )]
    return candidates, issues


def extract_source_artifact_candidates(
    statement_bytes: bytes,
    predicate_type: str,
    target_repository_uri: str,
    target_digest_hex: str,
    allowed_source_origins: list[str],
) -> tuple[list[SourceArtifactCandidate], list[dict[str, Any]]]:
    """Extract Commit ↔ Digest association candidates from evidence.

    Link-A pure extraction for SLSA Provenance v1 and the Evidence Manifest
    predicate.  This function stays a pure parser: it performs no network
    access, reads no environment variables, and queries no database.
    *allowed_source_origins* is derived by the caller from fixed configuration;
    this function only validates URI/URL structure, digest/commit hex format,
    and exact origin comparison.

    Returns ``(candidates, issues)`` where *issues* are DQ-like dicts with
    ``issue_code`` / ``message`` / ``external_ref`` keys for the caller to
    persist as data-quality issues.  Invalid candidates are dropped and
    reported; the function never fabricates a relationship.
    """
    if predicate_type not in (SLSA_PREDICATE, EVIDENCE_MANIFEST_PREDICATE):
        return [], []

    try:
        statement = json.loads(statement_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [], [_issue(
            "invalid_statement", f"invalid in-toto Statement JSON: {exc}",
        )]
    if not isinstance(statement, dict):
        return [], [_issue(
            "invalid_statement", "in-toto Statement must be a JSON object",
        )]

    if predicate_type == SLSA_PREDICATE:
        return _extract_slsa_candidates(
            statement, target_repository_uri, target_digest_hex,
            allowed_source_origins,
        )
    return _extract_manifest_candidates(
        statement, target_repository_uri, target_digest_hex,
        allowed_source_origins,
    )


# ---------------------------------------------------------------------------
# Parse result
# ---------------------------------------------------------------------------

class ParsedEvidence:
    """Result of parsing a DSSE/in-toto evidence object."""

    __slots__ = (
        "predicate_type",
        "predicate_name",
        "statement_sha256",
        "statement_bytes",
        "envelope_sha256",
        "envelope_bytes",
        "producer_id",
        "producer_name",
        "producer_version",
        "subject_digest_hex",
        "signature_identity",
        "summary_json",
        "errors",
    )

    def __init__(self) -> None:
        self.predicate_type: str = ""
        self.predicate_name: str = ""
        self.statement_sha256: str = ""
        self.statement_bytes: bytes = b""
        self.envelope_sha256: str = ""
        self.envelope_bytes: bytes = b""
        self.producer_id: str = "unknown"
        self.producer_name: str | None = None
        self.producer_version: str | None = None
        self.subject_digest_hex: str = ""
        self.signature_identity: str | None = None
        self.summary_json: str = "{}"
        self.errors: list[str] = []

    @property
    def is_valid(self) -> bool:
        return len(self.errors) == 0 and bool(self.predicate_type)


# ---------------------------------------------------------------------------
# Main parse function
# ---------------------------------------------------------------------------

def parse_evidence(
    blob_bytes: bytes,
    target_repository: str,
    target_digest_hex: str,
    max_blob_bytes: int = 16_777_216,
) -> ParsedEvidence:
    """Parse a DSSE/in-toto evidence blob.

    Supports:
    - Raw DSSE envelope (payloadType: application/vnd.in-toto+json)
    - Sigstore bundle v0.3 wrapping a DSSE envelope (dsseEnvelope field)

    Args:
        blob_bytes: Raw bytes from the OCI blob.
        target_repository: Expected repository path (e.g. 'target-v3-cicd/target-v3-cicd').
        target_digest_hex: Expected 64-char sha256 hex digest.
        max_blob_bytes: Maximum blob size.

    Returns:
        ParsedEvidence with fields populated. Check .is_valid and .errors.
    """
    result = ParsedEvidence()

    if len(blob_bytes) > max_blob_bytes:
        result.errors.append("blob exceeds maximum size")
        return result

    # Store envelope bytes and SHA-256.
    result.envelope_bytes = blob_bytes
    result.envelope_sha256 = hashlib.sha256(blob_bytes).hexdigest()

    # 1. Parse top-level JSON.
    try:
        root = json.loads(blob_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result.errors.append(f"invalid JSON: {exc}")
        return result

    if not isinstance(root, dict):
        result.errors.append("evidence object must be a JSON object")
        return result

    # 1a. Sigstore bundle v0.3 — unwrap the DSSE envelope inside.
    if root.get("mediaType") == SIGSTORE_BUNDLE_MEDIA_TYPE:
        dsse_wrapped = root.get("dsseEnvelope")
        if isinstance(dsse_wrapped, dict):
            envelope = dsse_wrapped
        else:
            result.errors.append("Sigstore bundle missing dsseEnvelope field")
            return result
    else:
        envelope = root

    # 2. Validate payloadType.
    payload_type = envelope.get("payloadType")
    if payload_type != DSSE_PAYLOAD_TYPE:
        result.errors.append(
            f"unexpected payloadType: {payload_type!r}, "
            f"expected {DSSE_PAYLOAD_TYPE!r}"
        )
        return result

    # 3. Validate payload (Base64).
    payload_b64 = envelope.get("payload")
    if not payload_b64 or not isinstance(payload_b64, str):
        result.errors.append("DSSE envelope missing payload")
        return result

    try:
        payload_bytes = base64.b64decode(payload_b64)
    except Exception as exc:
        result.errors.append(f"invalid DSSE payload Base64: {exc}")
        return result

    if len(payload_bytes) > max_blob_bytes:
        result.errors.append("decoded payload exceeds maximum size")
        return result

    # 4. Validate signatures (must be non-empty array).
    signatures = envelope.get("signatures", [])
    if not isinstance(signatures, list) or not signatures:
        result.errors.append("DSSE envelope signatures must be a non-empty array")
        return result

    # 5. Parse in-toto Statement.
    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result.errors.append(f"invalid in-toto Statement JSON: {exc}")
        return result

    if not isinstance(statement, dict):
        result.errors.append("in-toto Statement must be a JSON object")
        return result

    # Store statement bytes and SHA-256.
    result.statement_bytes = payload_bytes
    result.statement_sha256 = hashlib.sha256(payload_bytes).hexdigest()

    # 6. Validate _type (accept v0.1 and v1).
    stmt_type = statement.get("_type")
    if stmt_type not in _VALID_INTOTO_STATEMENT_TYPES:
        result.errors.append(
            f"unexpected Statement _type: {stmt_type!r}, "
            f"expected one of {sorted(_VALID_INTOTO_STATEMENT_TYPES)}"
        )
        return result

    # 7. Validate predicateType (full URI only).
    predicate_type = statement.get("predicateType")
    if not predicate_type or not isinstance(predicate_type, str):
        result.errors.append("in-toto Statement missing predicateType")
        return result

    if not predicate_type.startswith("https://"):
        result.errors.append(
            f"predicateType must be a full HTTPS URI, got {predicate_type!r}"
        )
        return result

    result.predicate_type = predicate_type
    result.predicate_name = _PREDICATE_NAMES.get(predicate_type, predicate_type)

    # 8. Validate subject.
    subject = statement.get("subject", [])
    if not isinstance(subject, list) or not subject:
        result.errors.append("in-toto Statement subject must be a non-empty array")
        return result

    # 9. Subject matching — at least one subject must match.
    matched = False
    for subj in subject:
        if not isinstance(subj, dict):
            continue
        name = subj.get("name", "")
        digest_obj = subj.get("digest", {}) or {}
        subj_sha256 = digest_obj.get("sha256", "")

        if _subject_matches(name, subj_sha256, target_repository, target_digest_hex):
            matched = True
            result.subject_digest_hex = target_digest_hex
            break

    if not matched:
        result.errors.append(
            f"no subject matches target repository={target_repository}, "
            f"digest={target_digest_hex[:12]}..."
        )
        return result

    # 10. Extract producer info.
    result.producer_id = _extract_producer_id(statement, predicate_type)
    result.producer_name = _extract_producer_name(statement)
    result.producer_version = _extract_producer_version(statement)

    # 10a. Extract signature identity (Phase C).
    result.signature_identity = _extract_signature_identity(root, envelope)

    # 11. Build summary JSON.
    result.summary_json = _build_summary(statement, predicate_type)

    return result


# ---------------------------------------------------------------------------
# Signature identity extraction (Phase C)
# ---------------------------------------------------------------------------

def _extract_signature_identity(
    root: dict[str, Any],
    envelope: dict[str, Any],
) -> str | None:
    """Extract the signer identity from an envelope or Sigstore bundle.

    Priority:
      1. Sigstore bundle v0.3 ``verificationMaterial.publicKey.hint`` — the
         stable, operator-facing identity (base64 raw key).
      2. DSSE envelope ``signatures[0].keyid``.

    Returns ``None`` when no usable identity is present or the raw value fails
    boundary validation (see :func:`sanitize_signature_identity`).  A
    certificate-only bundle (no hint, no keyid) also returns ``None``:
    extracting an X.509 SAN/issuer would require a certificate parser, and the
    classifier treats an unattributed signature conservatively rather than
    guessing.
    """
    if root.get("mediaType") == SIGSTORE_BUNDLE_MEDIA_TYPE:
        verification_material = root.get("verificationMaterial")
        if isinstance(verification_material, dict):
            public_key = verification_material.get("publicKey")
            if isinstance(public_key, dict):
                hint = public_key.get("hint")
                if isinstance(hint, str) and hint:
                    return sanitize_signature_identity(hint)

    signatures = envelope.get("signatures")
    if isinstance(signatures, list) and signatures:
        first = signatures[0]
        if isinstance(first, dict):
            keyid = first.get("keyid")
            if isinstance(keyid, str) and keyid:
                return sanitize_signature_identity(keyid)

    return None


# ---------------------------------------------------------------------------
# Subject matching
# ---------------------------------------------------------------------------

def _subject_matches(
    subject_name: str,
    subject_sha256: str,
    target_repository: str,
    target_digest_hex: str,
) -> bool:
    """Check if a subject matches the target repository and digest.

    Requires exact digest match (64 lowercase hex) and exact repository
    path match after normalizing the oci:// prefix and authority prefix.
    Partial/segment matches are rejected — a subject from
    ``evil.example/other/target-v3-cicd`` must not match
    ``target-v3-cicd/target-v3-cicd``.
    """
    if not subject_sha256 or not isinstance(subject_sha256, str):
        return False

    # Digest must be exact match (64 lowercase hex).
    if subject_sha256 != target_digest_hex:
        return False

    # Repository name matching — normalize and compare.
    if not subject_name or not isinstance(subject_name, str):
        return False

    # Remove oci:// prefix if present.
    normalized = subject_name
    if normalized.startswith("oci://"):
        normalized = normalized[6:]

    # If the subject includes an authority (hostname[:port]) prefix that
    # is not present in the target_repository, strip it.  The target
    # repository is canonicalized as just the path portion (e.g.,
    # ``target-v3-cicd/target-v3-cicd``).  A subject like
    # ``harbor.crl:5080/target-v3-cicd/target-v3-cicd`` should match.
    # But a subject like ``evil.example/other/target-v3-cicd`` must NOT
    # match ``target-v3-cicd/target-v3-cicd``.

    # Exact match.
    if normalized == target_repository:
        return True

    # Subject has an authority prefix: strip it and compare.
    # The authority part is the first segment if it contains a dot/colon
    # (looks like a hostname:port) and is followed by a path with '/'.
    if "/" in normalized:
        first_sep = normalized.index("/")
        authority_candidate = normalized[:first_sep]
        path_part = normalized[first_sep + 1:]
        # Authority-like: contains a dot or colon (hostname/port).
        if ("." in authority_candidate or ":" in authority_candidate):
            if path_part == target_repository:
                return True

    return False


# ---------------------------------------------------------------------------
# Producer extraction
# ---------------------------------------------------------------------------

def _extract_producer_id(statement: dict[str, Any], predicate_type: str) -> str:
    """Extract producer ID from statement or predicate."""
    predicate = statement.get("predicate", {})
    if isinstance(predicate, dict):
        # Try metadata.producer / tool info.
        metadata = predicate.get("metadata")
        if isinstance(metadata, dict):
            producer = metadata.get("producer")
            if isinstance(producer, dict) and producer.get("id"):
                return str(producer["id"])
        # Try predicate.tool.
        tool = predicate.get("tool")
        if isinstance(tool, dict) and tool.get("name"):
            return f"crl/{tool['name']}"
        # CycloneDX metadata.tools.
        if predicate_type == CYCLONEDX_PREDICATE:
            tools = predicate.get("metadata", {}).get("tools", [])
            if isinstance(tools, list) and tools:
                first = tools[0]
                if isinstance(first, dict) and first.get("name"):
                    return f"crl/{first['name']}"

    return "unknown"


def _extract_producer_name(statement: dict[str, Any]) -> str | None:
    """Extract producer/tool name from statement."""
    predicate = statement.get("predicate", {})
    if isinstance(predicate, dict):
        tool = predicate.get("tool")
        if isinstance(tool, dict) and tool.get("name"):
            return str(tool["name"])
        # CycloneDX metadata.tools.
        tools = predicate.get("metadata", {}).get("tools", [])
        if isinstance(tools, list) and tools:
            first = tools[0]
            if isinstance(first, dict):
                return first.get("name") or first.get("vendor")
    return None


def _extract_producer_version(statement: dict[str, Any]) -> str | None:
    """Extract tool version from statement."""
    predicate = statement.get("predicate", {})
    if isinstance(predicate, dict):
        tool = predicate.get("tool")
        if isinstance(tool, dict) and tool.get("version"):
            return str(tool["version"])
        # CycloneDX metadata.tools.
        tools = predicate.get("metadata", {}).get("tools", [])
        if isinstance(tools, list) and tools:
            first = tools[0]
            if isinstance(first, dict):
                return first.get("version")
    return None


# ---------------------------------------------------------------------------
# Summary generation
# ---------------------------------------------------------------------------

def _build_summary(statement: dict[str, Any], predicate_type: str) -> str:
    """Build a small summary JSON from the predicate."""
    summary: dict[str, Any] = {"predicateType": predicate_type}

    predicate = statement.get("predicate", {})
    if not isinstance(predicate, dict):
        return json.dumps(summary, sort_keys=True)

    if predicate_type == CYCLONEDX_PREDICATE:
        summary["bomFormat"] = predicate.get("bomFormat", "CycloneDX")
        metadata = predicate.get("metadata", {}) or {}
        if isinstance(metadata, dict):
            component = metadata.get("component", {}) or {}
            if isinstance(component, dict):
                summary["componentName"] = component.get("name")
                summary["componentVersion"] = component.get("version")
        components = predicate.get("components", [])
        if isinstance(components, list):
            summary["componentCount"] = len(components)

    elif predicate_type == SLSA_PREDICATE:
        pred_type = predicate.get("predicateType", "")
        build_def = predicate.get("buildDefinition", {}) or {}
        if isinstance(build_def, dict):
            summary["buildType"] = build_def.get("buildType")
        run_details = predicate.get("runDetails", {}) or {}
        if isinstance(run_details, dict):
            builder = run_details.get("builder", {}) or {}
            if isinstance(builder, dict):
                summary["builderId"] = builder.get("id")

    elif predicate_type == VULN_PREDICATE:
        vuln_pred = predicate.get("predicate", {}) or predicate
        scanner = vuln_pred.get("scanner", {}) or {}
        if isinstance(scanner, dict):
            summary["scannerName"] = scanner.get("name")
            summary["scannerVersion"] = scanner.get("version")
            # Count CVEs in scanner.result (CVE dict format: {"CVE-xxx": {...}})
            # Fall back to results (raw Trivy format: [{Vulnerabilities: [...]}])
            result = scanner.get("result")
            if isinstance(result, dict):
                # CVE dict format: keys are CVE IDs
                summary["resultCount"] = len(result)
            else:
                # Raw Trivy JSON format: results array
                results = vuln_pred.get("results", [])
                if isinstance(results, list):
                    summary["resultCount"] = len(results)
                else:
                    summary["resultCount"] = 0

    elif predicate_type == EVIDENCE_MANIFEST_PREDICATE:
        summary["schemaVersion"] = predicate.get("schemaVersion")
        artifacts = predicate.get("artifacts", [])
        if isinstance(artifacts, list):
            summary["artifactCount"] = len(artifacts)

    return json.dumps(summary, sort_keys=True)


# ---------------------------------------------------------------------------
# Helper: identify predicate from raw blob without full parse
# ---------------------------------------------------------------------------

def quick_predicate_type(blob_bytes: bytes) -> str | None:
    """Try to extract predicateType from a blob without full validation.

    Returns the predicate type URI or None.
    """
    try:
        envelope = json.loads(blob_bytes.decode("utf-8"))
        if not isinstance(envelope, dict):
            return None
        payload_b64 = envelope.get("payload")
        if not payload_b64 or not isinstance(payload_b64, str):
            return None
        payload_bytes = base64.b64decode(payload_b64)
        statement = json.loads(payload_bytes.decode("utf-8"))
        if not isinstance(statement, dict):
            return None
        pt = statement.get("predicateType")
        if isinstance(pt, str) and pt.startswith("https://"):
            return pt
    except Exception:
        pass
    return None


def is_known_predicate(predicate_type: str) -> bool:
    """Check if a predicate type URI is in the known allowlist."""
    return predicate_type in KNOWN_PREDICATE_TYPES


def predicate_display_name(predicate_type: str) -> str:
    """Return a human-readable name for a predicate type."""
    return _PREDICATE_NAMES.get(predicate_type, predicate_type)
