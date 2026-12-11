-- 005: per-evidence verification.
--
-- The operations table is rebuilt only to widen the closed operation_type and
-- target_kind CHECK domains with 'verify-evidence' / 'evidence'.  Columns,
-- defaults, primary key, the idempotency UNIQUE key, every other CHECK, the
-- target_id foreign key and all existing rows are preserved verbatim; nothing
-- is mapped or rewritten.
--
-- The two new tables are additive and append-only: immutable signed manifest
-- objects and per-evidence verification conclusions.

PRAGMA foreign_keys = OFF;

CREATE TABLE operations_005 (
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
      'sync-repository-selection',
      'create-application',
      'delete-application',
      'assign-repository-application',
      'set-repository-status',
      'verify-evidence'
    )),
    CHECK(target_kind IN (
      'ociArtifact','sourceRevision','ociRepository','artifactSelection',
      'application','evidence'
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

INSERT INTO operations_005 (
    id, operation_type, target_kind, target_uri, target_digest, target_id,
    request_json, requested_by, idempotency_key, status, status_reason,
    attempt_count, max_attempts, worker_id, lease_token, lease_expires_at,
    heartbeat_at, created_at, queued_at, started_at, finished_at, updated_at,
    error_code, error_message, result_json, result_object_uri,
    result_object_sha256
)
SELECT
    id, operation_type, target_kind, target_uri, target_digest, target_id,
    request_json, requested_by, idempotency_key, status, status_reason,
    attempt_count, max_attempts, worker_id, lease_token, lease_expires_at,
    heartbeat_at, created_at, queued_at, started_at, finished_at, updated_at,
    error_code, error_message, result_json, result_object_uri,
    result_object_sha256
FROM operations;

DROP TABLE operations;

ALTER TABLE operations_005 RENAME TO operations;

CREATE INDEX idx_operations_status_created ON operations(status, created_at, id);
CREATE INDEX idx_operations_target ON operations(target_kind, target_uri, target_digest, created_at DESC);
CREATE INDEX idx_operations_type_status ON operations(operation_type, status, created_at DESC);
CREATE INDEX idx_operations_worker_lease ON operations(worker_id, lease_expires_at);

CREATE TABLE signed_manifest_objects (
    id                         TEXT PRIMARY KEY,
    artifact_id                TEXT NOT NULL,
    subject_uri                TEXT NOT NULL,
    subject_digest_algorithm   TEXT NOT NULL,
    subject_digest_hex         TEXT NOT NULL,
    signature_object_sha256    TEXT NOT NULL,
    storage_uri                TEXT NOT NULL,
    size_bytes                 INTEGER NOT NULL,
    manifest_sha256            TEXT NOT NULL,
    set_digest                 TEXT NOT NULL,
    set_digest_version         TEXT NOT NULL DEFAULT 'v1',
    signer_id                  TEXT NOT NULL,
    public_key_sha256          TEXT NOT NULL,
    created_by_operation       TEXT NOT NULL,
    created_at                 TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (created_by_operation) REFERENCES operations(id),
    UNIQUE(artifact_id, signature_object_sha256),
    CHECK(subject_digest_algorithm = 'sha256'),
    CHECK(length(subject_digest_hex) = 64
          AND subject_digest_hex NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(signature_object_sha256) = 64
          AND signature_object_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(storage_uri LIKE 'objects://sha256/%'),
    CHECK(size_bytes >= 0),
    CHECK(length(manifest_sha256) = 64
          AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(set_digest) = 64
          AND set_digest NOT GLOB '*[^0-9a-f]*'),
    CHECK(set_digest_version = 'v1'),
    CHECK(length(signer_id) BETWEEN 1 AND 128),
    CHECK(length(public_key_sha256) BETWEEN 1 AND 256)
);
CREATE INDEX idx_signed_manifest_objects_artifact
  ON signed_manifest_objects(artifact_id, created_at DESC, id DESC);
CREATE INDEX idx_signed_manifest_objects_signature
  ON signed_manifest_objects(signature_object_sha256);
CREATE INDEX idx_signed_manifest_objects_set
  ON signed_manifest_objects(artifact_id, set_digest, set_digest_version);

CREATE TABLE evidence_verification_records (
    id                         TEXT PRIMARY KEY,
    evidence_id                TEXT NOT NULL,
    artifact_id                TEXT NOT NULL,
    operation_id               TEXT NOT NULL,
    attempt_scope              TEXT NOT NULL,
    kind                       TEXT NOT NULL,
    signature_object_sha256    TEXT,
    manifest_sha256            TEXT,
    set_digest                 TEXT,
    set_digest_version         TEXT,
    member_identity            TEXT,
    status                     TEXT NOT NULL,
    precise_policy_digest      TEXT,
    signer_id                  TEXT,
    public_key_sha256          TEXT,
    trust_anchor_digest        TEXT,
    error_code                 TEXT,
    error_message              TEXT,
    details_json               TEXT NOT NULL DEFAULT '{}',
    verified_at                TEXT,
    created_at                 TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence_records(id),
    FOREIGN KEY (artifact_id) REFERENCES artifacts(id),
    FOREIGN KEY (operation_id) REFERENCES operations(id),
    CHECK(attempt_scope IN ('batch','single')),
    CHECK(kind IN ('external-bundle','crl-observation-manifest')),
    CHECK(status IN ('verified','rejected','execution_error','unknown')),
    CHECK(signature_object_sha256 IS NULL
          OR (length(signature_object_sha256) = 64
              AND signature_object_sha256 NOT GLOB '*[^0-9a-f]*')),
    CHECK(manifest_sha256 IS NULL
          OR (length(manifest_sha256) = 64
              AND manifest_sha256 NOT GLOB '*[^0-9a-f]*')),
    CHECK(set_digest IS NULL
          OR (length(set_digest) = 64
              AND set_digest NOT GLOB '*[^0-9a-f]*')),
    CHECK(set_digest_version IS NULL OR set_digest_version = 'v1'),
    CHECK(error_message IS NULL OR length(error_message) <= 1024),
    CHECK(length(details_json) <= 65536)
);
CREATE INDEX idx_evr_evidence_created
  ON evidence_verification_records(evidence_id, created_at DESC, id DESC);
CREATE INDEX idx_evr_artifact_set
  ON evidence_verification_records(artifact_id, set_digest, signature_object_sha256);
CREATE INDEX idx_evr_signature
  ON evidence_verification_records(signature_object_sha256);
CREATE INDEX idx_evr_operation
  ON evidence_verification_records(operation_id, attempt_scope);

PRAGMA foreign_keys = ON;
