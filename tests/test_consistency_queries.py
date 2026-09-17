"""
Schema checks for TEST-PLAN-V3 diagnostic SQL.

These tests keep the manual consistency queries aligned with the migrated
SQLite schema. They intentionally check table/column existence only; behavioral
coverage lives in the slice-specific tests.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path


_REQUIRED_COLUMNS: dict[str, set[str]] = {
    "sync_runs": {
        "collector", "target_key", "status", "started_at", "finished_at",
        "error_code", "records_imported", "records_quarantined",
        "pages_fetched",
    },
    "sync_checkpoints": {
        "collector", "target_key", "cursor_json", "last_attempt_at",
        "last_success_at", "last_error_code", "last_run_id",
    },
    "worker_runs": {
        "id", "worker_id", "started_at", "stopped_at", "status",
        "claimed_count", "succeeded_count", "failed_count", "blocked_count",
        "error_code", "error_message",
    },
    "operations": {
        "id", "operation_type", "status", "status_reason", "target_kind",
        "target_uri", "target_digest", "requested_by", "idempotency_key",
        "attempt_count", "started_at", "finished_at", "error_code",
        "error_message",
    },
    "evidence_records": {
        "id", "artifact_id", "predicate_type", "producer_id",
        "producer_version", "status", "envelope_sha256", "statement_sha256",
        "observed_at", "last_seen_at", "summary_json",
        "signature_profile", "signature_identity",
        "crl_tool_name", "crl_tool_version", "crl_vuln_db_version",
        "crl_scan_db_ref", "crl_config_digest", "crl_started_at",
        "crl_finished_at",
    },
    "verification_records": {
        "id", "artifact_id", "evidence_id", "verifier_id",
        "verifier_url_origin", "trust_policy_digest", "verification_kind",
        "subject_referrer_digest", "vendor_id", "public_key_sha256",
        "trust_anchor_digest", "status",
        "verified_at", "error_code", "error_message", "details_json",
    },
    "operation_signature_records": {
        "id", "operation_id", "artifact_id", "repository_uri",
        "digest_hex", "signer_id", "signer_url_origin",
        "evidence_set_sha256", "evidence_manifest_sha256", "request_sha256",
        "status", "signed_at", "verifier_record_id", "error_code",
        "error_message", "response_summary_json", "created_at", "updated_at",
    },
    "operation_events": {
        "id", "operation_id", "sequence", "event_type", "status",
        "message", "details_json", "created_at",
    },
    "oci_referrer_records": {
        "id", "artifact_id", "repository_uri", "subject_digest_hex",
        "discovery_method", "referrer_digest", "media_type", "artifact_type",
        "size_bytes", "status", "evidence_id", "first_seen_at",
        "last_seen_at",
    },
}

_ABSENT_COLUMNS: dict[str, set[str]] = {
    "verification_records": {"created_at", "evidence_record_id"},
    "operation_signature_records": {
        "predicate_type", "signature_algorithm", "key_id",
    },
}


class TestPlanSchemaConsistencyTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._db_path = str(Path(self._tmpdir.name) / "crl.db")
        from crl.database import connect, migrate

        conn = connect(self._db_path)
        try:
            migrate(conn)
        finally:
            conn.close()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _columns_for(self, table: str) -> set[str]:
        # Explicitly close the connection.  ``with sqlite3.connect(...)`` only
        # commits/rolls back — it does NOT close, which leaks a connection that
        # Python 3.13 surfaces as a shutdown-time ResourceWarning.
        conn = sqlite3.connect(self._db_path)
        try:
            rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        finally:
            conn.close()
        return {row[1] for row in rows}

    def test_test_plan_required_columns_exist(self):
        for table, expected_columns in _REQUIRED_COLUMNS.items():
            with self.subTest(table=table):
                actual_columns = self._columns_for(table)
                self.assertTrue(actual_columns, f"{table} table must exist")
                self.assertTrue(
                    expected_columns <= actual_columns,
                    f"{table} missing {sorted(expected_columns - actual_columns)}",
                )

    def test_known_bad_test_plan_columns_stay_absent(self):
        for table, absent_columns in _ABSENT_COLUMNS.items():
            with self.subTest(table=table):
                actual_columns = self._columns_for(table)
                self.assertFalse(absent_columns & actual_columns)

