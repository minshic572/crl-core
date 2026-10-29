-- 002: application identity coarse superset backstop.
--
-- Code is the domain authority for application keys (configuration,
-- selection handler and Worker share one validator).  This CHECK deliberately
-- does not encode registry authority syntax: it guarantees bounds/control
-- safety and accepts every key the code can write, plus the 001 legacy simple
-- slug domain so existing rows survive the table rebuild unchanged.
--
-- Length is measured in BYTES (CAST AS BLOB) so an embedded NUL cannot hide
-- the real size; an explicit instr(..., X'00') = 0 rejects NUL in addition to
-- the existing char(1)..char(31)/char(127) control-character check.
--
-- The table is rebuilt only to replace the application CHECK.  Columns, PK,
-- foreign key and data are preserved; no UPDATE/rewrite/mapping is performed.

PRAGMA foreign_keys = OFF;

ALTER TABLE scope_repositories RENAME TO scope_repositories_001;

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
    CHECK(
        instr(CAST(application AS BLOB), X'00') = 0
        AND (
            (
                length(CAST(application AS BLOB)) BETWEEN 1 AND 512
                AND application NOT GLOB '*[' || char(1) || '-' || char(31)
                    || char(127) || ']*'
                AND (application = 'default' OR instr(application, '/') > 0)
            )
            OR
            (
                length(CAST(application AS BLOB)) BETWEEN 1 AND 128
                AND substr(application, 1, 1) GLOB '[A-Za-z0-9]'
                AND substr(application, 2) NOT GLOB '*[^A-Za-z0-9._-]*'
            )
        )
    ),
    CHECK(length(managed_at) BETWEEN 1 AND 64
          AND managed_at NOT GLOB '*[' || char(1) || '-' || char(31) || ']*'),
    CHECK(length(source_operation_id) BETWEEN 1 AND 128
          AND source_operation_id NOT GLOB '*[' || char(1) || '-' || char(31) || ']*')
);

INSERT INTO scope_repositories (
    repository_uri, adapter_id, application, managed_at, source_operation_id
)
SELECT repository_uri, adapter_id, application, managed_at,
       source_operation_id
FROM scope_repositories_001;

DROP TABLE scope_repositories_001;

CREATE INDEX idx_scope_repositories_adapter
  ON scope_repositories(adapter_id, repository_uri);

PRAGMA foreign_keys = ON;
