-- 004: management Operation vocabulary.
--
-- The operations table is rebuilt only to widen the closed operation_type and
-- target_kind CHECK domains.  Columns, defaults, primary key, the idempotency
-- UNIQUE key, every other CHECK, the target_id foreign key and all existing
-- rows are preserved verbatim; nothing is mapped or rewritten.

PRAGMA foreign_keys = OFF;

CREATE TABLE operations_004 (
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
      'set-repository-status'
    )),
    CHECK(target_kind IN (
      'ociArtifact','sourceRevision','ociRepository','artifactSelection',
      'application'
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

INSERT INTO operations_004 (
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

ALTER TABLE operations_004 RENAME TO operations;

CREATE INDEX idx_operations_status_created ON operations(status, created_at, id);
CREATE INDEX idx_operations_target ON operations(target_kind, target_uri, target_digest, created_at DESC);
CREATE INDEX idx_operations_type_status ON operations(operation_type, status, created_at DESC);
CREATE INDEX idx_operations_worker_lease ON operations(worker_id, lease_expires_at);

PRAGMA foreign_keys = ON;
