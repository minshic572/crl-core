"""
External-Origin Phase 4 — fixed-policy verification query isolation.

After Migration 020 a vendor-signature verification row must never be treated
as a standard Trust-Policy (fixed-policy) Verifier result.  This locks the
regression touch points named in docs/design/trusted-vendor-offline-signature-
verification.md §8.3: API/Policy queries latest fixed-policy only, and the
eligibility verification gap ignores vendor rows.
"""

import unittest
from unittest import mock

from crl.database import connect, migrate
from crl.evidence_importer import _upsert_verification_record
from crl.operation_eligibility import (
    GAP_EXECUTION_ERROR,
    GAP_VERIFIED,
    _verification_gap,
)
from crl.policy import load_artifact_policy_facts


def _seed_artifact(conn, artifact_id="art-x"):
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
        " digest_hex, artifact_kind) VALUES (?, "
        " 'oci://harbor.example:5080/p/repo', 'sha256', ?, 'ociImage')",
        (artifact_id, "a" * 64),
    )


def _insert_fixed_policy(conn, rid, artifact_id, status, verified_at,
                         trust_policy_digest="sha256:tp"):
    conn.execute(
        "INSERT INTO verification_records (id, artifact_id, verifier_id, "
        " verifier_url_origin, trust_policy_digest, verification_kind, "
        " trust_anchor_digest, status, verified_at, details_json) "
        "VALUES (?, ?, 'crl-verifier', 'http://verifier.example:8091', "
        " ?, 'fixed-policy', ?, ?, ?, '{}')",
        (rid, artifact_id, trust_policy_digest, trust_policy_digest,
         status, verified_at),
    )


def _insert_vendor(conn, rid, artifact_id, status, verified_at,
                   referrer_digest=None, key_digest=None, vendor="acme-v1"):
    referrer_digest = referrer_digest or "sha256:" + "b" * 64
    key_digest = key_digest or "sha256:" + "c" * 64
    anchor = "0" * 64
    conn.execute(
        "INSERT INTO verification_records (id, artifact_id, verifier_id, "
        " verifier_url_origin, trust_policy_digest, verification_kind, "
        " subject_referrer_digest, vendor_id, public_key_sha256, "
        " trust_anchor_digest, status, verified_at, details_json) "
        "VALUES (?, ?, 'crl-vendor-cosign-3.1.2', 'local://cosign', '', "
        " 'vendor-signature', ?, ?, ?, ?, ?, ?, '{}')",
        (rid, artifact_id, referrer_digest, vendor, key_digest, anchor,
         status, verified_at),
    )


class FixedPolicyIsolationTests(unittest.TestCase):
    def setUp(self):
        self._conn = connect(":memory:")
        migrate(self._conn)
        _seed_artifact(self._conn)

    def tearDown(self):
        self._conn.close()

    def test_policy_facts_only_see_fixed_policy(self):
        _insert_fixed_policy(self._conn, "fp-1", "art-x", "verified",
                             "2026-01-01T00:00:00Z")
        # A NEWER vendor execution_error row must not shadow or leak into the
        # fixed-policy fact set.
        _insert_vendor(self._conn, "vs-1", "art-x", "execution_error",
                       "2026-01-02T00:00:00Z")
        self._conn.commit()

        facts = load_artifact_policy_facts(self._conn, "art-x")
        self.assertIsNotNone(facts)
        verifications = facts["verifications"]
        self.assertEqual(len(verifications), 1)
        self.assertEqual(verifications[0]["status"], "verified")
        self.assertEqual(verifications[0]["trust_policy_digest"], "sha256:tp")

    def test_vendor_verified_never_injects_a_verified_gap(self):
        # fixed-policy rejected is the latest real standard result; a newer
        # vendor verified must not upgrade the eligibility gap.
        _insert_fixed_policy(self._conn, "fp-1", "art-x", "rejected",
                             "2026-01-01T00:00:00Z")
        _insert_vendor(self._conn, "vs-1", "art-x", "verified",
                       "2026-01-02T00:00:00Z")
        self._conn.commit()
        self.assertEqual(_verification_gap(self._conn, "art-x")["status"],
                         "rejected")

    def test_fixed_policy_verified_is_seen_alongside_vendor_error(self):
        _insert_fixed_policy(self._conn, "fp-1", "art-x", "verified",
                             "2026-01-01T00:00:00Z")
        _insert_vendor(self._conn, "vs-1", "art-x", "execution_error",
                       "2026-01-02T00:00:00Z")
        self._conn.commit()
        self.assertEqual(_verification_gap(self._conn, "art-x")["status"],
                         GAP_VERIFIED)

    def test_fixed_policy_execution_error_with_vendor_verified(self):
        _insert_fixed_policy(self._conn, "fp-1", "art-x", "execution_error",
                             "2026-01-01T00:00:00Z")
        _insert_vendor(self._conn, "vs-1", "art-x", "verified",
                       "2026-01-02T00:00:00Z")
        self._conn.commit()
        self.assertEqual(_verification_gap(self._conn, "art-x")["status"],
                         GAP_EXECUTION_ERROR)

    def test_no_fixed_policy_but_vendor_verified_is_missing(self):
        _insert_vendor(self._conn, "vs-1", "art-x", "verified",
                       "2026-01-02T00:00:00Z")
        self._conn.commit()
        self.assertEqual(_verification_gap(self._conn, "art-x")["status"],
                         "missing")


class ImporterWritesFixedPolicyTests(unittest.TestCase):
    def setUp(self):
        self._conn = connect(":memory:")
        migrate(self._conn)
        _seed_artifact(self._conn)

    def tearDown(self):
        self._conn.close()

    def test_importer_upsert_writes_fixed_policy_with_anchor(self):
        entry = {
            "id": "vr-imp",
            "artifact_id": "art-x",
            "evidence_id": None,
            "verifier_id": "crl-verifier",
            "verifier_url_origin": "http://verifier.example:8091",
            "trust_policy_digest": "sha256:deadbeef",
            "status": "verified",
            "verified_at": "2026-01-01T00:00:00Z",
            "error_code": None,
            "error_message": None,
            "details_json": "{}",
        }
        _upsert_verification_record(self._conn, entry)
        row = self._conn.execute(
            "SELECT verification_kind, trust_anchor_digest, vendor_id, "
            "subject_referrer_digest, public_key_sha256 "
            "FROM verification_records WHERE id = 'vr-imp'").fetchone()
        self.assertEqual(row["verification_kind"], "fixed-policy")
        self.assertEqual(row["trust_anchor_digest"], "sha256:deadbeef")
        self.assertIsNone(row["vendor_id"])
        self.assertIsNone(row["subject_referrer_digest"])
        self.assertIsNone(row["public_key_sha256"])
        self._conn.commit()


if __name__ == "__main__":
    unittest.main()
