-- 006: derived file index for application analysis evidence.
--
-- Additive metadata bound to one evidence_records row. The signed statement is
-- unchanged; relative in-image source paths live only in this derived table.

CREATE TABLE application_analysis_file_index (
    evidence_id        TEXT PRIMARY KEY,
    statement_sha256   TEXT NOT NULL,
    manifest_sha256    TEXT NOT NULL,
    files_json         TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence_records(id),
    CHECK(length(statement_sha256) = 64
          AND statement_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(manifest_sha256) = 64
          AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK(length(files_json) BETWEEN 2 AND 1048576),
    CHECK(created_at <> '')
);
