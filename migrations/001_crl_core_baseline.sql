-- crl-core W2 minimal schema baseline (fresh).
-- Retained tables only: no DSR 21 tables, no Phase G management tables,
-- no Harbor inventory staging tables. No revision/activation/empty-state/
-- snapshot/deletion-gate semantics. Empty-database initial schema; no upgrade
-- path from the archived CRL lineage.

PRAGMA foreign_keys = OFF;

CREATE TABLE applications (
    id          TEXT PRIMARY KEY,
    slug        TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE repositories (
    id                   TEXT PRIMARY KEY,
    application_id       TEXT NOT NULL,
    canonical_uri        TEXT UNIQUE NOT NULL,
    provider             TEXT NOT NULL,
    provider_external_ref TEXT,
    web_url              TEXT,
    FOREIGN KEY (application_id) REFERENCES applications(id)
);

CREATE TABLE source_revisions (
    id            TEXT PRIMARY KEY,
    repository_id TEXT NOT NULL,
    commit_sha    TEXT NOT NULL,
    ref           TEXT,
    committed_at  TEXT,
    UNIQUE(repository_id, commit_sha),
    FOREIGN KEY (repository_id) REFERENCES repositories(id)
);

CREATE TABLE "build_runs" (
    id              TEXT PRIMARY KEY,
    repository_id   TEXT NOT NULL,
    revision_id     TEXT,
    provider        TEXT NOT NULL,
    external_run_id TEXT NOT NULL,
    attempt         INTEGER NOT NULL,
    workflow_name   TEXT,
    status          TEXT NOT NULL,
    conclusion      TEXT,
    started_at      TEXT,
    finished_at     TEXT,
    UNIQUE(repository_id, provider, external_run_id, attempt),
    FOREIGN KEY (repository_id) REFERENCES repositories(id),
    FOREIGN KEY (revision_id) REFERENCES source_revisions(id)
);

CREATE TABLE build_artifacts (
    build_run_id TEXT NOT NULL,
    artifact_id  TEXT NOT NULL,
    relation     TEXT NOT NULL,
    UNIQUE(build_run_id, artifact_id, relation),
    FOREIGN KEY (build_run_id) REFERENCES build_runs(id),
    FOREIGN KEY (artifact_id)  REFERENCES artifacts(id)
);

CREATE TABLE artifacts (
    id               TEXT PRIMARY KEY,
    application_id   TEXT,
    repository_uri   TEXT NOT NULL,
    digest_algorithm TEXT NOT NULL,
    digest_hex       TEXT NOT NULL,
    media_type       TEXT,
    artifact_kind    TEXT NOT NULL,
    platform_os      TEXT,
    platform_arch    TEXT,
    size_bytes       INTEGER, last_seen_at TEXT,
    UNIQUE(repository_uri, digest_algorithm, digest_hex, platform_os, platform_arch),
    FOREIGN KEY (application_id) REFERENCES applications(id)
);

CREATE TABLE "artifact_tags" (
    artifact_id    TEXT NOT NULL,
    repository_uri TEXT NOT NULL,
    tag            TEXT NOT NULL,
    observed_at    TEXT NOT NULL,
    UNIQUE(repository_uri, tag),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id)
);

CREATE TABLE "sync_checkpoints" (
    collector           TEXT NOT NULL,
    target_key          TEXT NOT NULL,
    cursor_json         TEXT,
    last_attempt_at     TEXT,
    last_success_at     TEXT,
    last_error_code     TEXT,
    last_error_message  TEXT,
    last_run_id         TEXT,
    PRIMARY KEY (collector, target_key)
);

CREATE TABLE sync_runs (
    id                  TEXT PRIMARY KEY,
    collector           TEXT NOT NULL,
    target_key          TEXT NOT NULL,
    status              TEXT NOT NULL,
    started_at          TEXT NOT NULL,
    finished_at         TEXT,
    pages_fetched       INTEGER NOT NULL DEFAULT 0,
    records_seen        INTEGER NOT NULL DEFAULT 0,
    records_imported    INTEGER NOT NULL DEFAULT 0,
    records_quarantined INTEGER NOT NULL DEFAULT 0,
    error_code          TEXT,
    error_message       TEXT
);

CREATE TABLE data_quality_issues (
    id               TEXT PRIMARY KEY,
    collector        TEXT NOT NULL,
    target_key       TEXT NOT NULL,
    resource_kind    TEXT NOT NULL,
    external_ref     TEXT,
    issue_code       TEXT NOT NULL,
    message          TEXT NOT NULL,
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL,
    active           INTEGER NOT NULL,
    resolved_at      TEXT,
    UNIQUE(collector, target_key, resource_kind, external_ref, issue_code)
);

CREATE TABLE external_links (
    id           TEXT PRIMARY KEY,
    subject_kind TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    provider     TEXT NOT NULL,
    rel          TEXT NOT NULL,
    href         TEXT NOT NULL,
    UNIQUE(subject_kind, subject_id, provider, rel)
);

CREATE TABLE artifact_accessory_observations (
    parent_artifact_id TEXT NOT NULL,
    accessory_digest   TEXT NOT NULL,
    accessory_type     TEXT NOT NULL,
    size_bytes         INTEGER,
    observed_at        TEXT,
    UNIQUE(parent_artifact_id, accessory_digest, accessory_type),
    FOREIGN KEY (parent_artifact_id) REFERENCES artifacts(id)
);

CREATE TABLE artifact_vulnerability_observations (
    artifact_id TEXT PRIMARY KEY,
    scan_status TEXT,
    severity    TEXT,
    total       INTEGER NOT NULL,
    fixable     INTEGER NOT NULL,
    critical    INTEGER NOT NULL,
    high        INTEGER NOT NULL,
    medium      INTEGER NOT NULL,
    low         INTEGER NOT NULL,
    report_id   TEXT,
    started_at  TEXT,
    finished_at TEXT,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id)
);

CREATE TABLE "evidence_records" (
    id                         TEXT PRIMARY KEY,
    artifact_id                TEXT NOT NULL,
    application_id             TEXT,
    subject_kind               TEXT NOT NULL,
    subject_uri                TEXT NOT NULL,
    subject_digest_algorithm   TEXT NOT NULL,
    subject_digest_hex         TEXT NOT NULL,
    predicate_type             TEXT NOT NULL,
    producer_id                TEXT NOT NULL,
    producer_name              TEXT,
    producer_version           TEXT,
    discovery_method           TEXT NOT NULL,
    referrer_digest            TEXT,
    referrer_media_type        TEXT,
    envelope_sha256            TEXT NOT NULL,
    envelope_size_bytes        INTEGER NOT NULL,
    envelope_storage_uri       TEXT NOT NULL,
    statement_sha256           TEXT NOT NULL,
    statement_size_bytes       INTEGER NOT NULL,
    statement_storage_uri      TEXT NOT NULL,
    statement_media_type       TEXT NOT NULL,
    observed_at                TEXT NOT NULL,
    last_seen_at               TEXT NOT NULL,
    status                     TEXT NOT NULL,
    summary_json               TEXT NOT NULL,
    signature_profile          TEXT NOT NULL DEFAULT 'not-applicable'
      CHECK(signature_profile IN (
        'crl-signed',
        'upstream-signed',
        'unsigned',
        'not-applicable'
      )),
    signature_identity         TEXT
      CHECK(signature_identity IS NULL OR length(signature_identity) <= 512),
    -- Phase D CRL Observation audit columns (nullable).
    crl_tool_name              TEXT,
    crl_tool_version           TEXT,
    crl_vuln_db_version        TEXT,
    crl_scan_db_ref            TEXT,
    crl_config_digest          TEXT,
    crl_started_at             TEXT,
    crl_finished_at            TEXT,
    UNIQUE(artifact_id, predicate_type, producer_id, statement_sha256),
    UNIQUE(statement_sha256, artifact_id),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (application_id) REFERENCES applications(id),
    CHECK(subject_kind IN ('ociArtifact')),
    CHECK(subject_digest_algorithm = 'sha256'),
    CHECK(discovery_method IN ('oci_referrers','cosign_legacy','crl_observation')),
    CHECK(status IN ('discovered_unverified','verified','rejected','execution_error')),
    CHECK(envelope_size_bytes >= 0),
    CHECK(statement_size_bytes >= 0)
);
CREATE INDEX idx_evidence_artifact_predicate
  ON evidence_records(artifact_id, predicate_type, status);
CREATE INDEX idx_evidence_last_seen
  ON evidence_records(last_seen_at DESC, id DESC);
CREATE INDEX idx_evidence_subject
  ON evidence_records(subject_uri, subject_digest_algorithm, subject_digest_hex);

CREATE TABLE "verification_records" (
    id                          TEXT PRIMARY KEY,
    artifact_id                 TEXT NOT NULL,
    evidence_id                 TEXT,
    verifier_id                 TEXT NOT NULL,
    verifier_url_origin         TEXT NOT NULL,
    trust_policy_digest         TEXT NOT NULL,
    verification_kind           TEXT NOT NULL DEFAULT 'fixed-policy'
      CHECK(verification_kind IN ('fixed-policy','vendor-signature')),
    subject_referrer_digest     TEXT,
    vendor_id                   TEXT,
    public_key_sha256           TEXT,
    trust_anchor_digest         TEXT,
    status                      TEXT NOT NULL,
    verified_at                 TEXT NOT NULL,
    error_code                  TEXT,
    error_message               TEXT,
    details_json                TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (evidence_id) REFERENCES evidence_records(id),
    CHECK(status IN ('verified','rejected','execution_error')),
    CHECK(error_message IS NULL OR length(error_message) <= 1024),
    -- Authoritative formats: sha256:<64 lowercase hex> or NULL.
    CHECK(subject_referrer_digest IS NULL
          OR (length(subject_referrer_digest) = 71
              AND substr(subject_referrer_digest, 1, 7) = 'sha256:'
              AND substr(subject_referrer_digest, 8) NOT GLOB '*[^0-9a-f]*')),
    CHECK(public_key_sha256 IS NULL
          OR (length(public_key_sha256) = 71
              AND substr(public_key_sha256, 1, 7) = 'sha256:'
              AND substr(public_key_sha256, 8) NOT GLOB '*[^0-9a-f]*')),
    -- Vendor ID grammar (config contract §4.4: [A-Za-z0-9._-]{1,64}).
    CHECK(vendor_id IS NULL
          OR (length(vendor_id) BETWEEN 1 AND 64
              AND vendor_id NOT GLOB '*[^A-Za-z0-9._-]*')),
    -- trust_anchor_digest is required for BOTH kinds; format differs:
    -- fixed-policy = trust_policy_digest; vendor = 64 lowercase hex config hash.
    CHECK(trust_anchor_digest IS NOT NULL AND (
          (verification_kind = 'fixed-policy'
           AND trust_anchor_digest = trust_policy_digest)
          OR (verification_kind = 'vendor-signature'
              AND length(trust_anchor_digest) = 64
              AND trust_anchor_digest NOT GLOB '*[^0-9a-f]*'))),
    -- Exactly one legal row shape: a complete fixed-policy row or a complete
    -- vendor-signature row.  NULL/empty vendor identity fields and a missing
    -- or mismatched anchor are rejected (SQLite CHECK treats NULL as fail
    -- here because trust_anchor_digest IS NOT NULL and the vendor fields are
    -- asserted with IS NOT NULL inside the OR branches).
    CHECK (
      (verification_kind = 'fixed-policy'
        AND subject_referrer_digest IS NULL
        AND vendor_id IS NULL
        AND public_key_sha256 IS NULL
        AND trust_anchor_digest = trust_policy_digest)
      OR
      (verification_kind = 'vendor-signature'
        AND verifier_id = 'crl-vendor-cosign-3.1.2'
        AND verifier_url_origin = 'local://cosign'
        AND subject_referrer_digest IS NOT NULL
        AND length(subject_referrer_digest) = 71
        AND vendor_id IS NOT NULL
        AND length(vendor_id) >= 1
        AND public_key_sha256 IS NOT NULL
        AND length(public_key_sha256) = 71
        AND trust_anchor_digest IS NOT NULL
        AND length(trust_anchor_digest) = 64
        AND trust_policy_digest = '')
    )
);
CREATE INDEX idx_verification_artifact_latest
  ON verification_records(artifact_id, verified_at DESC, id DESC);
CREATE INDEX idx_verification_kind_artifact_latest
  ON verification_records(
    verification_kind, artifact_id, verified_at DESC, id DESC
  );
CREATE INDEX idx_verification_status
  ON verification_records(status, verified_at DESC);
CREATE UNIQUE INDEX uq_fixed_policy_verification_identity
  ON verification_records(
    artifact_id, verifier_id, trust_policy_digest, verified_at
  )
  WHERE verification_kind = 'fixed-policy';
CREATE UNIQUE INDEX uq_vendor_verification_identity
  ON verification_records(
    artifact_id, subject_referrer_digest, vendor_id,
    public_key_sha256, trust_anchor_digest
  )
  WHERE verification_kind = 'vendor-signature';

CREATE TABLE oci_discovery_runs (
    id                         TEXT PRIMARY KEY,
    target_key                 TEXT NOT NULL,
    artifact_id                TEXT NOT NULL,
    repository_uri             TEXT NOT NULL,
    digest_hex                 TEXT NOT NULL,
    status                     TEXT NOT NULL,
    started_at                 TEXT NOT NULL,
    finished_at                TEXT,
    referrers_pages_fetched    INTEGER NOT NULL DEFAULT 0,
    referrers_seen             INTEGER NOT NULL DEFAULT 0,
    manifests_fetched          INTEGER NOT NULL DEFAULT 0,
    blobs_fetched              INTEGER NOT NULL DEFAULT 0,
    evidence_imported          INTEGER NOT NULL DEFAULT 0,
    records_quarantined        INTEGER NOT NULL DEFAULT 0,
    verifier_status            TEXT,
    error_code                 TEXT,
    error_message              TEXT,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    CHECK(status IN ('running','succeeded','succeeded_with_warnings','failed')),
    CHECK(verifier_status IS NULL OR verifier_status IN ('verified','rejected','execution_error','not_run')),
    CHECK(error_message IS NULL OR length(error_message) <= 1024)
);
CREATE INDEX idx_oci_runs_target_latest
  ON oci_discovery_runs(target_key, started_at DESC, id DESC);

CREATE TABLE oci_discovery_checkpoints (
    target_key               TEXT PRIMARY KEY,
    artifact_id              TEXT NOT NULL,
    repository_uri           TEXT NOT NULL,
    digest_hex               TEXT NOT NULL,
    last_attempt_at          TEXT,
    last_success_at          TEXT,
    last_run_id              TEXT,
    evidence_state           TEXT NOT NULL,
    referrers_capability     TEXT NOT NULL,
    legacy_fallback_state    TEXT NOT NULL,
    last_error_code          TEXT,
    last_error_message       TEXT,
    snapshot_sha256          TEXT,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    CHECK(evidence_state IN ('unknown','has_evidence','no_evidence','capability_missing')),
    CHECK(referrers_capability IN ('unknown','supported','missing','error')),
    CHECK(legacy_fallback_state IN ('not_attempted','disabled','succeeded','not_found','failed'))
);
CREATE INDEX idx_oci_checkpoints_state
  ON oci_discovery_checkpoints(evidence_state, last_success_at DESC);

CREATE TABLE oci_referrer_records (
    id                    TEXT PRIMARY KEY,
    artifact_id           TEXT NOT NULL,
    repository_uri        TEXT NOT NULL,
    subject_digest_hex    TEXT NOT NULL,
    discovery_method      TEXT NOT NULL,
    referrer_digest       TEXT NOT NULL,
    media_type            TEXT NOT NULL,
    artifact_type         TEXT,
    size_bytes            INTEGER,
    status                TEXT NOT NULL,
    evidence_id           TEXT,
    first_seen_at         TEXT NOT NULL,
    last_seen_at          TEXT NOT NULL,
    annotations_json      TEXT NOT NULL,
    UNIQUE(artifact_id, discovery_method, referrer_digest),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (evidence_id) REFERENCES evidence_records(id),
    CHECK(discovery_method IN ('oci_referrers','cosign_legacy')),
    CHECK(status IN ('pending','imported','unsupported_predicate','invalid','digest_mismatch','fetch_failed'))
);
CREATE INDEX idx_oci_referrers_artifact
  ON oci_referrer_records(artifact_id, status);

CREATE TABLE "artifact_origins" (
    id                          TEXT PRIMARY KEY,
    artifact_id                 TEXT NOT NULL,
    origin_class                TEXT NOT NULL,
    origin_reference_json       TEXT NOT NULL,
    origin_verification_status  TEXT NOT NULL DEFAULT 'not_applicable',
    origin_verification_reason  TEXT,
    observed_at                 TEXT NOT NULL,
    created_by_operation_id     TEXT,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (created_by_operation_id) REFERENCES operations(id),
    UNIQUE (artifact_id),
    CHECK (origin_class IN (
        'platform-built',
        'vendor-signed',
        'upstream-mirrored',
        'external-imported',
        'manual-imported',
        'unknown-local'
    )),
    CHECK (origin_verification_status IN (
        'verified',
        'rejected',
        'execution_error',
        'not_verified',
        'not_applicable'
    )),
    CHECK (origin_verification_reason IS NULL
           OR length(origin_verification_reason) <= 256)
);
CREATE INDEX idx_artifact_origins_artifact
  ON artifact_origins(artifact_id);
CREATE INDEX idx_artifact_origins_class
  ON artifact_origins(origin_class);
CREATE INDEX idx_artifact_origins_verification
  ON artifact_origins(origin_verification_status);

CREATE TABLE artifact_origin_paths (
    id                    TEXT PRIMARY KEY,
    artifact_id           TEXT NOT NULL,
    path_type             TEXT NOT NULL,
    status                TEXT NOT NULL,
    source_record_id      TEXT NOT NULL,
    reference_json        TEXT NOT NULL,
    active                INTEGER NOT NULL,
    first_verified_at     TEXT,
    last_verified_at      TEXT,
    last_seen_at          TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    UNIQUE(artifact_id, path_type, source_record_id),
    CHECK(path_type IN ('platform-built','vendor-signed','upstream-mirrored')),
    CHECK(status IN ('verified','rejected','execution_error','not_verified')),
    CHECK(active IN (0,1))
);
CREATE INDEX idx_artifact_origin_paths_artifact
  ON artifact_origin_paths(artifact_id, active, path_type, last_seen_at DESC);

CREATE TABLE source_artifact_links (
    id                         TEXT PRIMARY KEY,
    source_repository_uri      TEXT NOT NULL,
    commit_sha                 TEXT NOT NULL,
    source_revision_id         TEXT,
    artifact_id                TEXT NOT NULL,
    artifact_repository_uri    TEXT NOT NULL,
    digest_hex                 TEXT NOT NULL,
    build_run_id               TEXT,
    provider                   TEXT,
    external_run_id            TEXT,
    attempt                    INTEGER,
    link_source                TEXT NOT NULL,
    link_status                TEXT NOT NULL,
    link_reason                TEXT,
    evidence_record_id         TEXT,
    verification_record_id     TEXT,
    observed_at                TEXT NOT NULL,
    last_seen_at               TEXT NOT NULL,
    created_by_operation_id    TEXT,
    FOREIGN KEY (source_revision_id) REFERENCES source_revisions(id),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (build_run_id) REFERENCES build_runs(id),
    FOREIGN KEY (evidence_record_id) REFERENCES evidence_records(id),
    FOREIGN KEY (verification_record_id) REFERENCES verification_records(id),
    FOREIGN KEY (created_by_operation_id) REFERENCES operations(id),
    CHECK (link_source IN (
        'slsa-provenance',
        'evidence-manifest',
        'trusted-build-result',
        'manual-admin-reviewed'
    )),
    CHECK (link_status IN (
        'verified',
        'rejected',
        'execution_error',
        'not_verified'
    )),
    CHECK (commit_sha NOT GLOB '*[^0-9a-f]*' AND length(commit_sha) IN (40,64)),
    CHECK (digest_hex NOT GLOB '*[^0-9a-f]*' AND length(digest_hex) = 64),
    CHECK (link_reason IS NULL OR length(link_reason) <= 256),
    UNIQUE (source_repository_uri, commit_sha,
            artifact_repository_uri, digest_hex, link_source)
);
CREATE INDEX idx_source_artifact_links_artifact
  ON source_artifact_links(artifact_id, link_status, last_seen_at);
CREATE INDEX idx_source_artifact_links_digest
  ON source_artifact_links(artifact_repository_uri, digest_hex);
CREATE INDEX idx_source_artifact_links_source_status
  ON source_artifact_links(source_repository_uri, commit_sha, link_status);

CREATE TABLE upstream_origin_declarations (
    id                       TEXT PRIMARY KEY,
    operation_id             TEXT NOT NULL UNIQUE,
    artifact_id              TEXT NOT NULL,
    upstream_id              TEXT NOT NULL,
    upstream_config_sha256   TEXT NOT NULL,
    source_registry          TEXT NOT NULL,
    source_repository        TEXT NOT NULL,
    source_digest            TEXT NOT NULL,
    declaration_method       TEXT NOT NULL,
    inference_method         TEXT,
    requested_by             TEXT NOT NULL,
    actor_type               TEXT NOT NULL,
    actor_id                 TEXT NOT NULL,
    authentication_method    TEXT NOT NULL,
    verification_status      TEXT NOT NULL,
    verification_reason      TEXT,
    manifest_sha256          TEXT,
    declared_at              TEXT NOT NULL,
    verified_at              TEXT,
    FOREIGN KEY (operation_id) REFERENCES operations(id),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    CHECK (declaration_method IN (
      'user-entered', 'user-accepted-inference', 'config-fixed'
    )),
    CHECK (inference_method IS NULL OR inference_method IN (
      'strip-harbor-project'
    )),
    CHECK (actor_type IN ('shared-admin-token', 'authenticated-user', 'system')),
    CHECK (authentication_method IN ('crl-admin-token', 'iam', 'system')),
    CHECK (verification_status IN ('verified', 'rejected', 'execution_error')),
    CHECK (length(upstream_id) BETWEEN 1 AND 64),
    CHECK (length(source_registry) BETWEEN 1 AND 255),
    CHECK (length(source_repository) BETWEEN 1 AND 512),
    CHECK (source_digest GLOB 'sha256:*'),
    CHECK (length(source_digest) = 71),
    CHECK (length(upstream_config_sha256) = 64),
    CHECK (manifest_sha256 IS NULL OR length(manifest_sha256) = 64),
    CHECK (length(requested_by) BETWEEN 1 AND 128),
    CHECK (length(actor_id) BETWEEN 1 AND 128),
    CHECK (verification_reason IS NULL OR length(verification_reason) <= 256)
);
CREATE INDEX idx_upstream_declarations_actor
  ON upstream_origin_declarations(actor_type, actor_id, declared_at DESC);
CREATE INDEX idx_upstream_declarations_artifact_time
  ON upstream_origin_declarations(artifact_id, declared_at DESC, id DESC);
CREATE INDEX idx_upstream_declarations_source
  ON upstream_origin_declarations(source_registry, source_repository,
                                  source_digest);

CREATE TABLE vendor_signature_verifications (
    id                         TEXT PRIMARY KEY,
    verification_record_id     TEXT NOT NULL UNIQUE,
    artifact_id                TEXT NOT NULL,
    referrer_record_id         TEXT NOT NULL,
    referrer_digest            TEXT NOT NULL,
    signature_kind             TEXT NOT NULL,
    envelope_or_payload_sha256 TEXT NOT NULL,
    vendor_id                  TEXT NOT NULL,
    vendor_key_id              TEXT NOT NULL,
    public_key_sha256          TEXT NOT NULL,
    vendor_config_sha256       TEXT NOT NULL,
    status                     TEXT NOT NULL,
    reason_code                TEXT,
    active                     INTEGER NOT NULL,
    first_verified_at          TEXT,
    last_attempted_at          TEXT NOT NULL,
    last_seen_at               TEXT NOT NULL,
    details_json               TEXT NOT NULL,
    FOREIGN KEY (verification_record_id) REFERENCES verification_records(id),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (referrer_record_id) REFERENCES oci_referrer_records(id),
    UNIQUE(referrer_digest, public_key_sha256, vendor_config_sha256),
    CHECK(signature_kind IN ('image-signature','dsse-attestation')),
    CHECK(status IN ('verified','rejected','execution_error')),
    CHECK(active IN (0,1)),
    CHECK(reason_code IS NULL OR length(reason_code) BETWEEN 1 AND 64),
    CHECK(length(public_key_sha256) = 71
          AND substr(public_key_sha256, 1, 7) = 'sha256:'
          AND substr(public_key_sha256, 8) NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(referrer_digest) = 71
          AND substr(referrer_digest, 1, 7) = 'sha256:'
          AND substr(referrer_digest, 8) NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(envelope_or_payload_sha256) = 64
          AND envelope_or_payload_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(vendor_config_sha256) = 64
          AND vendor_config_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(vendor_id) BETWEEN 1 AND 64
          AND vendor_id NOT GLOB '*[^A-Za-z0-9._-]*'),
    CHECK(length(vendor_key_id) BETWEEN 1 AND 64
          AND vendor_key_id NOT GLOB '*[^A-Za-z0-9._-]*'),
    CHECK(length(details_json) <= 65536)
);
CREATE INDEX idx_vendor_signature_verifications_artifact
  ON vendor_signature_verifications(artifact_id, active, last_seen_at DESC);
CREATE INDEX idx_vendor_signature_verifications_vendor
  ON vendor_signature_verifications(vendor_id, public_key_sha256,
                                    last_seen_at DESC);

CREATE TABLE operations (
    id                    TEXT PRIMARY KEY,
    operation_type        TEXT NOT NULL,
    target_kind           TEXT NOT NULL,
    target_uri            TEXT NOT NULL,
    target_digest         TEXT,
    target_id             TEXT,
    request_json          TEXT NOT NULL,
    requested_by          TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL UNIQUE,
    status                TEXT NOT NULL,
    status_reason         TEXT,
    attempt_count         INTEGER NOT NULL DEFAULT 0,
    max_attempts          INTEGER NOT NULL DEFAULT 1,
    worker_id             TEXT,
    lease_token           TEXT,
    lease_expires_at      TEXT,
    heartbeat_at          TEXT,
    created_at            TEXT NOT NULL,
    queued_at             TEXT NOT NULL,
    started_at            TEXT,
    finished_at           TEXT,
    updated_at            TEXT NOT NULL,
    error_code            TEXT,
    error_message         TEXT,
    result_json           TEXT,
    result_object_uri     TEXT,
    result_object_sha256  TEXT,
    FOREIGN KEY (target_id) REFERENCES artifacts(id),
    CHECK(operation_type IN (
      'verify-artifact',
      'scan-source',
      'trusted-build',
      'scan-image',
      'generate-image-sbom',
      'sign-evidence',
      'verify-upstream',
      'generate-artifact-sbom',
      'scan-artifact-vulnerabilities',
      'attest-crl-observation',
      'complete-artifact-evidence-batch',
      'sync-repository-selection'
    )),
    CHECK(target_kind IN (
      'ociArtifact','sourceRevision','ociRepository','artifactSelection'
    )),
    CHECK(status IN (
      'queued','running','succeeded','failed','cancelled','blocked'
    )),
    CHECK(attempt_count >= 0),
    CHECK(max_attempts = 1),
    CHECK(error_message IS NULL OR length(error_message) <= 1024),
    CHECK(result_json IS NULL OR length(result_json) <= 262144),
    CHECK(result_object_uri IS NULL OR
          result_object_uri LIKE 'objects://sha256/%')
);
CREATE INDEX idx_operations_status_created ON operations(status, created_at, id);
CREATE INDEX idx_operations_target ON operations(target_kind, target_uri, target_digest, created_at DESC);
CREATE INDEX idx_operations_type_status ON operations(operation_type, status, created_at DESC);
CREATE INDEX idx_operations_worker_lease ON operations(worker_id, lease_expires_at);

CREATE TABLE operation_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id    TEXT NOT NULL,
    sequence        INTEGER NOT NULL,
    event_type      TEXT NOT NULL,
    status          TEXT NOT NULL,
    message         TEXT NOT NULL,
    details_json    TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations(id) ON DELETE CASCADE,
    UNIQUE(operation_id, sequence),
    CHECK(event_type IN (
      'created',
      'claimed',
      'heartbeat',
      'external_request',
      'external_result',
      'tool_started',
      'tool_finished',
      'status_changed',
      'failed',
      'cancelled',
      'blocked',
      'signer_preflight',
      'signer_request',
      'signer_result',
      'verification_after_sign'
    )),
    CHECK(status IN (
      'queued',
      'running',
      'succeeded',
      'failed',
      'cancelled',
      'blocked'
    )),
    CHECK(length(message) <= 2048),
    CHECK(length(details_json) <= 65536)
);
CREATE INDEX idx_operation_events_created
  ON operation_events(created_at DESC, id DESC);
CREATE INDEX idx_operation_events_operation
  ON operation_events(operation_id, sequence);

CREATE TABLE operation_dispatch_records (
    id                    TEXT PRIMARY KEY,
    operation_id          TEXT NOT NULL,
    provider              TEXT NOT NULL,
    repository_id         TEXT NOT NULL,
    workflow_id           TEXT NOT NULL,
    ref                   TEXT NOT NULL,
    commit_sha            TEXT NOT NULL,
    request_sha256        TEXT NOT NULL,
    status                TEXT NOT NULL,
    external_run_id       TEXT,
    external_url          TEXT,
    dispatched_at         TEXT NOT NULL,
    error_code            TEXT,
    error_message         TEXT,
    response_summary_json TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations(id) ON DELETE CASCADE,
    FOREIGN KEY (repository_id) REFERENCES repositories(id),
    UNIQUE(operation_id, provider, workflow_id, request_sha256),
    CHECK(provider IN ('gitea')),
    CHECK(status IN ('dispatched','capability_missing','rejected','execution_error')),
    CHECK(error_message IS NULL OR length(error_message) <= 1024)
);
CREATE INDEX idx_operation_dispatch_external_run
  ON operation_dispatch_records(provider, external_run_id);
CREATE INDEX idx_operation_dispatch_operation
  ON operation_dispatch_records(operation_id);

CREATE TABLE operation_result_objects (
    id                 TEXT PRIMARY KEY,
    operation_id       TEXT NOT NULL,
    artifact_id        TEXT,
    result_kind        TEXT NOT NULL,
    media_type         TEXT NOT NULL,
    sha256             TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL,
    storage_uri        TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    summary_json       TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations(id) ON DELETE CASCADE,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    UNIQUE(operation_id, result_kind, sha256),
    CHECK(result_kind IN (
      'trivy-image-json',
      'cyclonedx-sbom-json',
      'trusted-build-result'
    )),
    CHECK(storage_uri LIKE 'objects://sha256/%'),
    CHECK(size_bytes >= 0)
);
CREATE INDEX idx_operation_result_objects_artifact
  ON operation_result_objects(artifact_id, result_kind, created_at DESC);
CREATE INDEX idx_operation_result_objects_operation
  ON operation_result_objects(operation_id);

CREATE TABLE worker_runs (
    id                 TEXT PRIMARY KEY,
    worker_id          TEXT NOT NULL,
    started_at         TEXT NOT NULL,
    stopped_at         TEXT,
    status             TEXT NOT NULL,
    claimed_count      INTEGER NOT NULL DEFAULT 0,
    succeeded_count    INTEGER NOT NULL DEFAULT 0,
    failed_count       INTEGER NOT NULL DEFAULT 0,
    blocked_count      INTEGER NOT NULL DEFAULT 0,
    error_code         TEXT,
    error_message      TEXT,
    CHECK(status IN ('running','stopped','failed')),
    CHECK(error_message IS NULL OR length(error_message) <= 1024)
);
CREATE INDEX idx_worker_runs_worker_latest
  ON worker_runs(worker_id, started_at DESC);

CREATE TABLE operation_signature_records (
    id                          TEXT PRIMARY KEY,
    operation_id                TEXT NOT NULL,
    artifact_id                 TEXT NOT NULL,
    repository_uri              TEXT NOT NULL,
    digest_hex                  TEXT NOT NULL,
    signer_id                   TEXT NOT NULL,
    signer_url_origin           TEXT NOT NULL,
    evidence_set_sha256         TEXT NOT NULL,
    evidence_manifest_sha256    TEXT NOT NULL,
    request_sha256              TEXT NOT NULL,
    status                      TEXT NOT NULL,
    signed_at                   TEXT,
    verifier_record_id          TEXT,
    error_code                  TEXT,
    error_message               TEXT,
    response_summary_json       TEXT NOT NULL,
    created_at                  TEXT NOT NULL,
    updated_at                  TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations(id) ON DELETE CASCADE,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (verifier_record_id) REFERENCES verification_records(id),
    UNIQUE(operation_id),
    CHECK(digest_hex GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'),
    CHECK(length(digest_hex) = 64),
    CHECK(evidence_set_sha256 GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'),
    CHECK(length(evidence_set_sha256) = 64),
    CHECK(evidence_manifest_sha256 GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'),
    CHECK(length(evidence_manifest_sha256) = 64),
    CHECK(request_sha256 GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'),
    CHECK(length(request_sha256) = 64),
    CHECK(status IN (
      'signing_requested',
      'signed',
      'already_signed',
      'rejected',
      'execution_error',
      'verified_after_sign',
      'verification_failed_after_sign'
    )),
    CHECK(error_message IS NULL OR length(error_message) <= 1024),
    CHECK(length(response_summary_json) <= 65536)
);
CREATE INDEX idx_operation_signature_artifact_latest
  ON operation_signature_records(artifact_id, updated_at DESC, id DESC);
CREATE INDEX idx_operation_signature_evidence_set
  ON operation_signature_records(artifact_id, signer_id, evidence_set_sha256, status);
CREATE INDEX idx_operation_signature_operation
  ON operation_signature_records(operation_id);

CREATE TABLE artifact_evidence_batches (
    id                    TEXT PRIMARY KEY,
    parent_operation_id   TEXT NOT NULL,
    mode                  TEXT NOT NULL,
    status                TEXT NOT NULL,
    plan_digest           TEXT NOT NULL,
    request_sha256        TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL,
    selected_count        INTEGER NOT NULL,
    total_count           INTEGER NOT NULL,
    succeeded_count       INTEGER NOT NULL,
    partial_count         INTEGER NOT NULL,
    running_count         INTEGER NOT NULL,
    queued_count          INTEGER NOT NULL,
    skipped_count         INTEGER NOT NULL,
    blocked_count         INTEGER NOT NULL,
    failed_count          INTEGER NOT NULL,
    cancelled_count       INTEGER NOT NULL,
    created_at            TEXT NOT NULL,
    started_at            TEXT,
    finished_at           TEXT,
    cancel_requested_at   TEXT,
    error_code            TEXT,
    result_json           TEXT,
    FOREIGN KEY (parent_operation_id) REFERENCES operations(id) ON DELETE RESTRICT,
    UNIQUE(parent_operation_id),
    UNIQUE(idempotency_key),
    CHECK(mode IN ('fill-gaps','refresh-crl-evidence')),
    CHECK(status IN (
      'queued',
      'planning',
      'running',
      'succeeded',
      'completed_with_failures',
      'blocked',
      'cancelling',
      'cancelled',
      'failed'
    )),
    CHECK(plan_digest GLOB 'sha256:*'
          AND length(plan_digest) = 71
          AND substr(plan_digest, 8) NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(request_sha256) = 64
          AND request_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(selected_count >= 0),
    CHECK(total_count >= 0),
    CHECK(succeeded_count >= 0),
    CHECK(partial_count >= 0),
    CHECK(running_count >= 0),
    CHECK(queued_count >= 0),
    CHECK(skipped_count >= 0),
    CHECK(blocked_count >= 0),
    CHECK(failed_count >= 0),
    CHECK(cancelled_count >= 0),
    CHECK(error_code IS NULL OR length(error_code) <= 128),
    CHECK(result_json IS NULL OR length(result_json) <= 65536)
);
CREATE INDEX idx_aeb_batches_status_created
  ON artifact_evidence_batches(status, created_at DESC, id DESC);

CREATE TABLE artifact_evidence_batch_items (
    id                 TEXT PRIMARY KEY,
    batch_id           TEXT NOT NULL,
    sequence           INTEGER NOT NULL,
    artifact_id        TEXT NOT NULL,
    project_id         TEXT,
    repository_uri     TEXT NOT NULL,
    digest             TEXT NOT NULL,
    platform_os        TEXT,
    platform_arch      TEXT,
    registry_presence  TEXT NOT NULL,
    status             TEXT NOT NULL,
    reason_code        TEXT,
    created_at         TEXT NOT NULL,
    started_at         TEXT,
    finished_at        TEXT,
    FOREIGN KEY (batch_id) REFERENCES artifact_evidence_batches(id) ON DELETE RESTRICT,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id) ON DELETE RESTRICT,
    UNIQUE(batch_id, artifact_id),
    UNIQUE(batch_id, sequence),
    CHECK(registry_presence IN ('present','absent','unknown')),
    CHECK(status IN (
      'planned',
      'queued',
      'running',
      'succeeded',
      'partial',
      'skipped',
      'blocked',
      'failed',
      'cancelled'
    )),
    CHECK(digest GLOB 'sha256:*'
          AND length(digest) = 71
          AND substr(digest, 8) NOT GLOB '*[^0-9a-f]*'),
    CHECK(reason_code IS NULL OR length(reason_code) <= 128)
);
CREATE INDEX idx_aeb_items_batch_sequence
  ON artifact_evidence_batch_items(batch_id, sequence ASC, id ASC);
CREATE INDEX idx_aeb_items_batch_status
  ON artifact_evidence_batch_items(batch_id, status);

CREATE TABLE artifact_evidence_batch_steps (
    id                 TEXT PRIMARY KEY,
    batch_item_id      TEXT NOT NULL,
    sequence           INTEGER NOT NULL,
    operation_type     TEXT NOT NULL,
    status             TEXT NOT NULL,
    reason_code        TEXT,
    operation_id       TEXT,
    operation_source   TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    started_at         TEXT,
    finished_at        TEXT,
    FOREIGN KEY (batch_item_id) REFERENCES artifact_evidence_batch_items(id) ON DELETE RESTRICT,
    FOREIGN KEY (operation_id) REFERENCES operations(id) ON DELETE RESTRICT,
    UNIQUE(batch_item_id, operation_type),
    UNIQUE(operation_id),
    CHECK(operation_type IN (
      'generate-artifact-sbom',
      'scan-artifact-vulnerabilities',
      'attest-crl-observation',
      'verify-artifact'
    )),
    CHECK(status IN (
      'planned',
      'waiting_dependency',
      'waiting_existing_operation',
      'queued',
      'running',
      'succeeded',
      'already_satisfied',
      'skipped',
      'blocked',
      'failed',
      'cancelled'
    )),
    CHECK(operation_source IN ('created','adopted')),
    CHECK(reason_code IS NULL OR length(reason_code) <= 128)
);
CREATE INDEX idx_aeb_steps_item_sequence
  ON artifact_evidence_batch_steps(batch_item_id, sequence ASC, id ASC);
CREATE INDEX idx_aeb_steps_operation
  ON artifact_evidence_batch_steps(operation_id);

CREATE TABLE artifact_evidence_batch_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id    TEXT NOT NULL,
    sequence    INTEGER NOT NULL,
    event_type  TEXT NOT NULL,
    status      TEXT NOT NULL,
    message     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES artifact_evidence_batches(id) ON DELETE RESTRICT,
    UNIQUE(batch_id, sequence),
    CHECK(length(message) <= 2048)
);
CREATE INDEX idx_aeb_events_batch_sequence
  ON artifact_evidence_batch_events(batch_id, sequence ASC);

CREATE TABLE scope_repositories (
    repository_uri      TEXT PRIMARY KEY NOT NULL,
    adapter_id          TEXT NOT NULL,
    application         TEXT NOT NULL,
    managed_at          TEXT NOT NULL,
    source_operation_id TEXT NOT NULL,
    FOREIGN KEY (source_operation_id) REFERENCES operations(id)
        ON DELETE RESTRICT,
    CHECK(repository_uri LIKE 'oci://%/%'
          AND length(repository_uri) BETWEEN 8 AND 1024
          AND repository_uri NOT GLOB '*[' || char(1) || '-' || char(31) || ']*'),
    CHECK(length(adapter_id) BETWEEN 1 AND 128
          AND substr(adapter_id, 1, 1) GLOB '[A-Za-z0-9]'
          AND substr(adapter_id, 2) NOT GLOB '*[^A-Za-z0-9._-]*'),
    CHECK(length(application) BETWEEN 1 AND 128
          AND substr(application, 1, 1) GLOB '[A-Za-z0-9]'
          AND substr(application, 2) NOT GLOB '*[^A-Za-z0-9._-]*'),
    CHECK(length(managed_at) BETWEEN 1 AND 64
          AND managed_at NOT GLOB '*[' || char(1) || '-' || char(31) || ']*'),
    CHECK(length(source_operation_id) BETWEEN 1 AND 128
          AND source_operation_id NOT GLOB '*[' || char(1) || '-' || char(31) || ']*')
);
CREATE INDEX idx_scope_repositories_adapter
  ON scope_repositories(adapter_id, repository_uri);

-- ---------------------------------------------------------------------------
-- Neutral discovery projection: Harbor inventory is unconditionally
-- neutralized here. It is read-only, never participates in authorization or
-- confirmation, and is rebuildable.
-- ---------------------------------------------------------------------------
CREATE TABLE observed_repositories (
    adapter_id       TEXT NOT NULL,
    repository_uri   TEXT NOT NULL,
    repository_path  TEXT NOT NULL,
    project_name     TEXT,
    observed_at      TEXT NOT NULL,
    PRIMARY KEY (adapter_id, repository_uri),
    CHECK(repository_uri LIKE 'oci://%/%'
          AND length(repository_uri) BETWEEN 8 AND 1024),
    CHECK(length(adapter_id) BETWEEN 1 AND 128),
    CHECK(length(repository_path) BETWEEN 1 AND 512),
    CHECK(observed_at NOT GLOB '*[' || char(1) || '-' || char(31) || ']*')
);

CREATE INDEX idx_observed_repositories_uri
  ON observed_repositories(repository_uri);

-- ---------------------------------------------------------------------------
-- Tier 0 observation log (append-only, never deleted). A baseline-advancing
-- row is a complete tag->digest closed loop; partial rows never produce
-- absent and never advance the baseline. seq is the stable monotonic record
-- identifier used for the deterministic latest-baseline order.
-- ---------------------------------------------------------------------------
CREATE TABLE repository_observations (
    seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
    id                   TEXT NOT NULL UNIQUE,
    repository_uri       TEXT NOT NULL,
    adapter_id           TEXT NOT NULL,
    observed_at          TEXT NOT NULL,
    completeness         TEXT NOT NULL,
    baseline_advancing   INTEGER NOT NULL,
    detail_code          TEXT,
    source_operation_id  TEXT,
    source_run_id        TEXT,
    CHECK(completeness IN ('complete','partial')),
    CHECK(baseline_advancing IN (0,1)),
    CHECK(repository_uri LIKE 'oci://%/%'
          AND length(repository_uri) BETWEEN 8 AND 1024),
    CHECK(length(adapter_id) BETWEEN 1 AND 128),
    CHECK(observed_at NOT GLOB '*[' || char(1) || '-' || char(31) || ']*')
);

CREATE INDEX idx_repository_observations_latest
  ON repository_observations(repository_uri, observed_at DESC, seq DESC);

-- ---------------------------------------------------------------------------
-- tag->digest observation facts (append-only, never deleted). Rows are
-- appended ONLY for a baseline-advancing observation; they never produce a
-- trust conclusion and never carry a monotonic snapshot or deletion-gate.
-- ---------------------------------------------------------------------------
CREATE TABLE tag_observations (
    seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
    id                   TEXT NOT NULL UNIQUE,
    repository_uri       TEXT NOT NULL,
    tag                  TEXT NOT NULL,
    digest               TEXT NOT NULL,
    observed_at          TEXT NOT NULL,
    source_operation_id  TEXT,
    source_run_id        TEXT,
    CHECK(repository_uri LIKE 'oci://%/%'
          AND length(repository_uri) BETWEEN 8 AND 1024),
        CHECK(length(tag) BETWEEN 1 AND 64),
        CHECK(substr(digest, 1, 7) = 'sha256:' AND length(digest) = 71
              AND substr(digest, 8) NOT GLOB '*[^0-9a-f]*'),
    CHECK(observed_at NOT GLOB '*[' || char(1) || '-' || char(31) || ']*')
);

CREATE INDEX idx_tag_observations_repo_tag
  ON tag_observations(repository_uri, tag, observed_at DESC, seq DESC);

-- ---------------------------------------------------------------------------
-- Object-write lease (design Z2/Z3 writer/cleaner coordination). A handler
-- that persists a content-addressed object BEFORE committing its referencing
-- row registers a lease here (committed) before writing the file and releases
-- it in the SAME transaction that commits the reference. The cleaner skips
-- leased objects, so at any interleaving an in-flight object is protected by
-- either its lease or its committed reference.
-- ---------------------------------------------------------------------------
CREATE TABLE object_leases (
    sha256          TEXT PRIMARY KEY,
    owner           TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    expires_at      REAL NOT NULL,
    CHECK(length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(owner) BETWEEN 1 AND 160),
    CHECK(created_at NOT GLOB '*[' || char(1) || '-' || char(31) || ']*')
);

CREATE INDEX idx_object_leases_expires
  ON object_leases(expires_at);
