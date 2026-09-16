"""
Unified data contract — frozen dataclass models for core platform objects.

These are plain data holders using ``slots=True, frozen=True``.
No ORM, no methods that touch the database, no Provider private IDs.

Parser returns typed objects; Importer handles SQL.
Provider adapter metadata is kept in separate dicts — never mixed
into core model fields.
"""

from __future__ import annotations

from dataclasses import dataclass


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Application:
    id: str
    slug: str
    display_name: str
    created_at: str


# ---------------------------------------------------------------------------
# Repository
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Repository:
    id: str
    application_id: str
    canonical_uri: str
    provider: str
    provider_external_ref: str | None = None
    web_url: str | None = None


# ---------------------------------------------------------------------------
# Source Revision (Commit)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class SourceRevision:
    id: str
    repository_id: str
    commit_sha: str
    ref: str | None = None
    committed_at: str | None = None


# ---------------------------------------------------------------------------
# Build Run (CI Workflow Run)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class BuildRun:
    id: str
    repository_id: str | None
    revision_id: str | None
    provider: str
    external_run_id: str
    attempt: int
    status: str
    workflow_name: str | None = None
    conclusion: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    head_sha: str | None = None
    head_branch: str | None = None


# ---------------------------------------------------------------------------
# Artifact
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Artifact:
    id: str
    repository_uri: str
    digest_algorithm: str
    digest_hex: str
    artifact_kind: str
    application_id: str | None = None
    media_type: str | None = None
    platform_os: str | None = None
    platform_arch: str | None = None
    size_bytes: int | None = None


# ---------------------------------------------------------------------------
# Artifact Tag (current binding — one tag per repository)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class ArtifactTag:
    artifact_id: str
    repository_uri: str
    tag: str
    observed_at: str


# ---------------------------------------------------------------------------
# Vulnerability Observation (Harbor native scan summary)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class VulnerabilityObservation:
    artifact_id: str
    scan_status: str | None
    severity: str | None
    total: int
    fixable: int
    critical: int
    high: int
    medium: int
    low: int
    report_id: str | None
    start_time: str | None
    end_time: str | None


# ---------------------------------------------------------------------------
# Accessory Observation (Harbor attached referrer metadata)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class AccessoryObservation:
    parent_artifact_id: str
    accessory_digest: str
    accessory_type: str
    size: int | None
    observed_at: str | None


# ---------------------------------------------------------------------------
# Build → Artifact link
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class BuildArtifact:
    build_run_id: str
    artifact_id: str
    relation: str


# ---------------------------------------------------------------------------
# Evidence (Slice 4)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class EvidenceRecord:
    id: str
    artifact_id: str
    subject_kind: str
    subject_uri: str
    subject_digest_algorithm: str
    subject_digest_hex: str
    predicate_type: str
    producer_id: str
    discovery_method: str
    envelope_sha256: str
    envelope_size_bytes: int
    envelope_storage_uri: str
    statement_sha256: str
    statement_size_bytes: int
    statement_storage_uri: str
    statement_media_type: str
    observed_at: str
    last_seen_at: str
    status: str
    summary_json: str
    application_id: str | None = None
    producer_name: str | None = None
    producer_version: str | None = None
    referrer_digest: str | None = None
    referrer_media_type: str | None = None


@dataclass(slots=True, frozen=True)
class VerificationRecord:
    id: str
    artifact_id: str
    verifier_id: str
    verifier_url_origin: str
    trust_policy_digest: str
    status: str
    verified_at: str
    details_json: str
    evidence_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None


@dataclass(slots=True, frozen=True)
class OciDiscoveryRun:
    id: str
    target_key: str
    artifact_id: str
    repository_uri: str
    digest_hex: str
    status: str
    started_at: str
    finished_at: str | None = None
    referrers_pages_fetched: int = 0
    referrers_seen: int = 0
    manifests_fetched: int = 0
    blobs_fetched: int = 0
    evidence_imported: int = 0
    records_quarantined: int = 0
    verifier_status: str | None = None
    error_code: str | None = None
    error_message: str | None = None


@dataclass(slots=True, frozen=True)
class OciDiscoveryCheckpoint:
    target_key: str
    artifact_id: str
    repository_uri: str
    digest_hex: str
    evidence_state: str
    referrers_capability: str
    legacy_fallback_state: str
    last_attempt_at: str | None = None
    last_success_at: str | None = None
    last_run_id: str | None = None
    last_error_code: str | None = None
    last_error_message: str | None = None
    snapshot_sha256: str | None = None


@dataclass(slots=True, frozen=True)
class OciReferrerRecord:
    id: str
    artifact_id: str
    repository_uri: str
    subject_digest_hex: str
    discovery_method: str
    referrer_digest: str
    media_type: str
    status: str
    first_seen_at: str
    last_seen_at: str
    annotations_json: str
    artifact_type: str | None = None
    size_bytes: int | None = None
    evidence_id: str | None = None


# ---------------------------------------------------------------------------
# Evidence (Slice 1 — superseded by EvidenceRecord in Slice 4)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Evidence:
    id: str
    subject_kind: str
    subject_uri: str
    subject_digest_algorithm: str
    subject_digest_hex: str
    predicate_type: str
    producer_id: str
    statement_digest: str
    media_type: str
    storage_uri: str
    observed_at: str
    summary_json: str
    application_id: str | None = None


# ---------------------------------------------------------------------------
# Artifact Origin — Phase A
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class ArtifactOrigin:
    id: str
    artifact_id: str
    origin_class: str
    origin_reference_json: str
    origin_verification_status: str
    origin_verification_reason: str | None = None
    observed_at: str | None = None
    created_by_operation_id: str | None = None


# ---------------------------------------------------------------------------
# Operation
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Operation:
    id: str
    operation_type: str
    target_kind: str
    target_uri: str
    requested_by: str
    idempotency_key: str
    status: str
    created_at: str
    target_digest: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    error_code: str | None = None
    result_json: str | None = None


# ---------------------------------------------------------------------------
# Harbor inventory — Phase G1
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class HarborProjectInventory:
    """A single Harbor project seen via the inventory list endpoint.

    ``id`` is derived from the canonical project key via ``stable_id``.
    ``project_prefix`` is the canonical ``oci://<authority>/<project>/`` URI.
    Provider-private numeric IDs are confined to ``provider_external_ref``.
    """
    id: str
    registry_origin: str
    project_name: str
    project_prefix: str
    public: int | None
    repository_count: int | None
    provider_external_ref: str | None


@dataclass(slots=True, frozen=True)
class HarborRepositoryInventory:
    """A parsed Harbor repository under a project.

    ``id`` is derived from the full canonical ``repository_uri`` via
    ``stable_id``.  ``repository_path`` is the relative path after the
    project component and may contain legitimately nested '/'.
    """
    id: str
    project_id: str
    repository_uri: str
    repository_path: str
    artifact_count: int | None
    pull_count: int | None
    provider_external_ref: str | None


# ---------------------------------------------------------------------------
# Summary — lightweight aggregate for the dashboard
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Summary:
    applications: int = 0
    repositories: int = 0
    revisions: int = 0
    build_runs: int = 0
    artifacts: int = 0
    evidence_records: int = 0
    operations_queued: int = 0
    operations_running: int = 0
    operations_succeeded: int = 0
    operations_failed: int = 0
