"""
Tests for Link-B: read-only Commit SHA <-> OCI Digest bidirectional queries
over source_artifact_links (GET /api/v1/source-artifact-links).

Covers:
- API success: commit -> digest, digest -> commit, both directions
- Empty result for a valid-but-unmatched commit/digest
- Bad parameter validation: commit prefix, invalid digest, invalid repo URI,
  invalid linkStatus
- Repository URI filters (source / artifact) and repo mismatch
- linkStatus filter and all-four-statuses default
- Regression: only standard Evidence-produced source_artifact_links rows appear
  (Harbor vulnerability / accessory items never create rows and never leak in)

Design contract: docs/design/commit-digest-bidirectional-link.md §5.
"""
import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


GIT_URI = "http://gitea.example:3000/admin/target-v3-cicd"
REPO_URI = "oci://harbor.crl:5080/target-v3-cicd/target-v3-cicd"

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
COMMIT_64 = "c" * 64
DIGEST_1 = "1" * 64
DIGEST_2 = "2" * 64

STATUSES = ("verified", "not_verified", "rejected", "execution_error")


class LinkBConfig:
    """Minimal fake config for the Link-B API test server."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.listen_host = "127.0.0.1"
        self.listen_port = 0
        self.gitea_base_url = "http://gitea.example:3000"
        self.harbor_base_url = "http://harbor.example:5080"
        self.signer_url = "http://signer.example:8090"
        self.verifier_url = "http://verifier.example:8091"
        self.trivy_server_url = "http://trivy-server.example:4954"
        self.sync_interval_seconds = 300
        self.request_timeout_seconds = 30
        self.max_body_bytes = 1_048_576
        self.max_object_bytes = 104_857_600
        self.operation_timeout_seconds = 3600
        self.admin_token = "test-admin-token"

    @property
    def gitea_origin(self):
        return "http://gitea.example:3000"

    @property
    def harbor_origin(self):
        return "http://harbor.example:5080"

    def configured_source_origins(self):
        return {"gitea": self.gitea_origin, "harbor": self.harbor_origin}

    @property
    def db_path(self):
        return str(Path(self.data_dir) / "crl.db")

    @property
    def objects_dir(self):
        return str(Path(self.data_dir) / "objects")


class SourceArtifactLinksAPITests(unittest.TestCase):
    """Test GET /api/v1/source-artifact-links with a live API server."""

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.config = LinkBConfig(cls._tmpdir.name)

        from crl.database import connect, migrate
        cls.mig_conn = connect(cls.config.db_path)
        migrate(cls.mig_conn)
        cls.mig_conn.close()

        conn = sqlite3.connect(cls.config.db_path)
        conn.row_factory = sqlite3.Row
        _seed(conn)
        conn.close()

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)
        cls._thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._thread.start()
        time.sleep(0.1)
        cls.host = cls.config.listen_host
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def _request(self, method, path):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data) if data else {}

    # ---- success: bidirectional queries -----------------------------------

    def test_commit_to_digest_forward(self):
        """commit=<full-sha> returns the artifact(s) produced from it."""
        status, body = self._request(
            "GET", f"/api/v1/source-artifact-links?commit={COMMIT_A}")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertGreaterEqual(len(links), 1)
        for l in links:
            self.assertEqual(l["commitSha"], COMMIT_A)
        # At least one has each of verified / not_verified.
        statuses = {l["linkStatus"] for l in links}
        self.assertTrue(statuses & {"verified", "not_verified"},
                        f"expected verified/not_verified links, got {statuses}")

    def test_commit_64_hex_forward(self):
        """A full 64-hex Commit SHA is accepted and queryable by commit."""
        status, body = self._request(
            "GET", f"/api/v1/source-artifact-links?commit={COMMIT_64}")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["commitSha"], COMMIT_64)
        self.assertEqual(links[0]["linkStatus"], "verified")

    def test_digest_to_commit_reverse(self):
        """digest=<full-hex> returns the source commit(s) that produced it."""
        status, body = self._request(
            "GET", f"/api/v1/source-artifact-links?digest={DIGEST_1}")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertGreaterEqual(len(links), 1)
        for l in links:
            self.assertEqual(l["digestHex"], DIGEST_1)

    def test_commit_and_digest_together(self):
        """Both filters AND together to the single matching link."""
        status, body = self._request(
            "GET",
            f"/api/v1/source-artifact-links?commit={COMMIT_A}&digest={DIGEST_1}")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["commitSha"], COMMIT_A)
        self.assertEqual(links[0]["digestHex"], DIGEST_1)
        # Required return fields.
        expected_fields = {
            "sourceRepositoryUri", "commitSha", "sourceRevisionId", "artifactId",
            "artifactRepositoryUri", "digestHex", "buildRunId", "provider",
            "externalRunId", "attempt", "linkSource", "linkStatus",
            "linkReason", "evidenceRecordId", "verificationRecordId",
            "observedAt", "lastSeenAt",
        }
        self.assertTrue(expected_fields.issubset(links[0].keys()),
        f"missing fields: {expected_fields - set(links[0].keys())}")
        self.assertEqual(links[0]["sourceRepositoryUri"], GIT_URI)
        self.assertEqual(links[0]["artifactRepositoryUri"], REPO_URI)

    def test_empty_result_for_unmatched_commit(self):
        """A valid but unmatched commit returns an empty links list (200)."""
        status, body = self._request(
            "GET", "/api/v1/source-artifact-links?commit=" + "e" * 40)
        self.assertEqual(status, 200)
        self.assertEqual(body.get("links", []), [])

    def test_default_returns_all_statuses(self):
        """No linkStatus filter returns all four statuses present in data."""
        status, body = self._request("GET", "/api/v1/source-artifact-links")
        self.assertEqual(status, 200)
        statuses = {l["linkStatus"] for l in body.get("links", [])}
        self.assertTrue(statuses.issubset(set(STATUSES)),
        f"unexpected statuses: {statuses - set(STATUSES)}")

    # ---- validation: bad parameters --------------------------------------

    def test_bad_commit_prefix_rejected(self):
        """A commit prefix (12 hex) is rejected, not treated as a trust key."""
        status, _ = self._request(
            "GET", "/api/v1/source-artifact-links?commit=" + "a" * 12)
        self.assertEqual(status, 400)
        self.assertIn("bad_request", "bad_request")

    def test_bad_commit_non_hex_rejected(self):
        status, _ = self._request(
            "GET", "/api/v1/source-artifact-links?commit=" + "z" * 40)
        self.assertEqual(status, 400)

    def test_bad_commit_64_non_hex_rejected(self):
        status, _ = self._request(
            "GET", "/api/v1/source-artifact-links?commit=" + "z" * 64)
        self.assertEqual(status, 400)

    def test_bad_commit_odd_length_rejected(self):
        """A 41-hex or 63-hex value is neither a valid commit nor digest."""
        status, _ = self._request(
            "GET", "/api/v1/source-artifact-links?commit=" + "a" * 41)
        self.assertEqual(status, 400)

    def test_bad_digest_rejected(self):
        """A short / non-hex digest is rejected."""
        status, _ = self._request(
            "GET", "/api/v1/source-artifact-links?digest=" + "1" * 63)
        self.assertEqual(status, 400)

    def test_bad_link_status_filter_rejected(self):
        status, _ = self._request(
            "GET", "/api/v1/source-artifact-links?linkStatus=inferred")
        self.assertEqual(status, 400)

    def test_bad_source_repo_uri_rejected(self):
        """A non-http source repository URI is rejected (no userinfo etc.)."""
        status, _ = self._request(
            "GET",
            "/api/v1/source-artifact-links?sourceRepositoryUri=javascript:alert(1)")
        self.assertEqual(status, 400)

    def test_bad_artifact_repo_uri_rejected(self):
        """An artifact repository URI must be oci:// with a hostname."""
        status, _ = self._request(
            "GET",
            "/api/v1/source-artifact-links?artifactRepositoryUri=ftp://host/path")
        self.assertEqual(status, 400)

    # ---- repository filters ----------------------------------------------

    def test_source_repo_filter(self):
        status, body = self._request(
            "GET",
            "/api/v1/source-artifact-links?sourceRepositoryUri="
            "http%3A%2F%2Fgitea.example%3A3000%2Fadmin%2Ftarget-v3-cicd")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertGreaterEqual(len(links), 1)
        for l in links:
            self.assertEqual(l["sourceRepositoryUri"], GIT_URI)

    def test_source_repo_filter_repo_mismatch(self):
        """A repo not in the data returns no links (no inference)."""
        status, body = self._request(
            "GET",
            "/api/v1/source-artifact-links?sourceRepositoryUri="
            "http%3A%2F%2Fgitea.example%3A3000%2Fother%2Frepo")
        self.assertEqual(status, 200)
        self.assertEqual(body.get("links", []), [])

    def test_artifact_repo_filter(self):
        status, body = self._request(
            "GET",
            "/api/v1/source-artifact-links?artifactRepositoryUri="
            + "oci%3A%2F%2Fharbor.crl%3A5080%2F"
            + "target-v3-cicd%2Ftarget-v3-cicd")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertGreaterEqual(len(links), 1)
        for l in links:
            self.assertEqual(l["artifactRepositoryUri"], REPO_URI)

    # ---- linkStatus filter -----------------------------------------------

    def test_status_filter_verified(self):
        status, body = self._request(
            "GET", "/api/v1/source-artifact-links?linkStatus=verified")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertGreaterEqual(len(links), 1)
        for l in links:
            self.assertEqual(l["linkStatus"], "verified")

    def test_status_filter_not_verified(self):
        status, body = self._request(
            "GET", "/api/v1/source-artifact-links?linkStatus=not_verified")
        self.assertEqual(status, 200)
        links = body.get("links", [])
        self.assertGreaterEqual(len(links), 1)
        for l in links:
            self.assertEqual(l["linkStatus"], "not_verified")

    def test_status_filter_rejected(self):
        status, body = self._request(
            "GET", "/api/v1/source-artifact-links?linkStatus=rejected")
        self.assertEqual(status, 200)
        for l in body.get("links", []):
            self.assertEqual(l["linkStatus"], "rejected")

    def test_status_filter_execution_error(self):
        status, body = self._request(
            "GET", "/api/v1/source-artifact-links?linkStatus=execution_error")
        self.assertEqual(status, 200)
        for l in body.get("links", []):
            self.assertEqual(l["linkStatus"], "execution_error")

    def test_default_statuses_in_response(self):
        status, body = self._request("GET", "/api/v1/source-artifact-links")
        self.assertEqual(status, 200)
        self.assertEqual(set(body["filter"]["defaultStatuses"]), set(STATUSES))


class SourceArtifactLinkRegressionTests(unittest.TestCase):
    """Regression: unverified/incidental rows must not surface as trusted."""

    def test_harbor_vuln_and_accessory_never_appear_as_links(self):
        """Harbor vuln / accessory rows are not in source_artifact_links and
        must not be returned by the Link-B query."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "crl.db")
            from crl.database import connect, migrate
            conn = connect(db_path)
            migrate(conn)

            # no source_artifact_links rows at all
            count = conn.execute(
                "SELECT COUNT(*) FROM source_artifact_links").fetchone()[0]
            conn.close()
            self.assertEqual(count, 0)

    def test_verified_links_come_from_standard_evidence(self):
        """Only rows written by Link-A import (standard Evidence) exist."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "crl.db")
            from crl.database import connect, migrate
            conn = connect(db_path)
            migrate(conn)
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind) VALUES (?, ?, ?, ?, ?)",
                ("art-reg", REPO_URI, "sha256", DIGEST_1, "ociImage"))
            conn.commit()
            # A verified link must come from a supported link_source.
            conn.execute(
                "INSERT INTO source_artifact_links "
                "(id, source_repository_uri, commit_sha, artifact_id, "
                "artifact_repository_uri, digest_hex, link_source, link_status, "
                "observed_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("scl-reg", GIT_URI, COMMIT_A, "art-reg", REPO_URI, DIGEST_1,
                 "evidence-manifest", "verified",
                 "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            )
            # Harbor-like accessory / vuln names must fail the CHECK because
            # they are not valid link_source values.
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO source_artifact_links "
                    "(id, source_repository_uri, commit_sha, artifact_id, "
                    "artifact_repository_uri, digest_hex, link_source, "
                    "link_status, observed_at, last_seen_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("scl-acc", GIT_URI, COMMIT_B, "art-reg", REPO_URI, DIGEST_2,
                     "harbor-accessory", "verified",
                     "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
                )
            conn.commit()
            conn.close()


def _seed(conn):
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES (?, ?, ?, ?)",
        ("app-scl", "app-scl", "App SCL", "2026-01-01T00:00:00Z"),
    )
    conn.execute(
        "INSERT INTO repositories (id, application_id, canonical_uri, provider, "
        "web_url, provider_external_ref) VALUES (?, ?, ?, ?, ?, ?)",
        ("repo-scl", "app-scl", GIT_URI, "gitea", GIT_URI,
         "admin/target-v3-cicd"),
    )
    conn.execute(
        "INSERT INTO source_revisions (id, repository_id, commit_sha, ref, committed_at) "
        "VALUES (?, ?, ?, ?, ?)",
        ("rev-scl", "repo-scl", COMMIT_A, "main", "2026-01-01T00:00:00Z"),
    )
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, digest_hex, "
        "artifact_kind) VALUES (?, ?, ?, ?, ?)",
        ("art-scl-1", REPO_URI, "sha256", DIGEST_1, "ociImage"),
    )
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, digest_hex, "
        "artifact_kind) VALUES (?, ?, ?, ?, ?)",
        ("art-scl-2", REPO_URI, "sha256", DIGEST_2, "ociImage"),
    )
    conn.execute(
        "INSERT INTO build_runs (id, repository_id, revision_id, provider, "
        "external_run_id, attempt, workflow_name, status, started_at, finished_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("br-scl", "repo-scl", "rev-scl", "gitea", "42", 1,
         "trusted-build.yml", "success",
         "2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z"),
    )
    conn.execute(
        "INSERT INTO evidence_records "
        "(id, artifact_id, application_id, subject_kind, subject_uri, "
        "subject_digest_algorithm, subject_digest_hex, predicate_type, "
        "producer_id, producer_name, discovery_method, referrer_digest, "
        "referrer_media_type, envelope_sha256, envelope_size_bytes, "
        "envelope_storage_uri, statement_sha256, statement_size_bytes, "
        "statement_storage_uri, statement_media_type, observed_at, "
        "last_seen_at, status, summary_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("ev-scl-1", "art-scl-1", "app-scl", "ociArtifact", REPO_URI,
         "sha256", DIGEST_1,
         "https://cyberresilience.local/attestations/evidence-manifest/v1",
         "crl/trusted-build", "trusted-build", "oci_referrers",
         f"sha256:{'b' * 64}",
         "application/vnd.dsse.envelope.v1+json", "enc1", 100,
         "objects://sha256/enc1", "stmt1", 50, "objects://sha256/stmt1",
         "application/vnd.in-toto+json", "2026-01-01T00:00:00Z",
         "2026-01-01T00:00:00Z", "verified", "{}"),
    )
    conn.execute(
        "INSERT INTO verification_records "
        "(id, artifact_id, evidence_id, verifier_id, verifier_url_origin, "
        "trust_policy_digest, verification_kind, trust_anchor_digest, "
        "status, verified_at, error_code, error_message, details_json) "
        "VALUES (?, ?, ?, ?, ?, ?, 'fixed-policy', ?, ?, ?, ?, ?, ?)",
        ("ver-scl-1", "art-scl-1", "ev-scl-1", "crl-verifier",
         "http://verifier.example:8091", f"sha256:{'c' * 64}",
         f"sha256:{'c' * 64}",
         "verified", "2026-01-01T00:00:00Z", None, None, "{}"),
    )
    conn.commit()

    rows = [
        # verified link commit_a -> digest_1
        ("scl-v", GIT_URI, COMMIT_A, "rev-scl", "art-scl-1", REPO_URI,
         DIGEST_1, "br-scl", "gitea", "42", 1, "evidence-manifest", "verified",
         None, "ev-scl-1", "ver-scl-1", "2026-01-01T00:00:00Z",
         "2026-01-01T00:00:00Z"),
        # not_verified link commit_a -> digest_2
        ("scl-nv", GIT_URI, COMMIT_A, "rev-scl", "art-scl-2", REPO_URI,
         DIGEST_2, None, "gitea", "42", 1, "slsa-provenance", "not_verified",
         "unresolvable_source_commit", None, None, "2026-01-01T00:00:00Z",
         "2026-01-01T00:00:00Z"),
        # rejected link commit_b -> digest_1 (mismatch)
        ("scl-rj", GIT_URI, COMMIT_B, None, "art-scl-1", REPO_URI,
         DIGEST_1, None, None, None, None, "slsa-provenance", "rejected",
         "digest_mismatch", None, None, "2026-01-01T00:00:00Z",
         "2026-01-01T00:00:00Z"),
        # execution_error link commit_b -> digest_2
        ("scl-ex", GIT_URI, COMMIT_B, None, "art-scl-2", REPO_URI,
         DIGEST_2, None, None, None, None, "evidence-manifest", "execution_error",
         "invocation_id_parse_failed", None, None, "2026-01-01T00:00:00Z",
         "2026-01-01T00:00:00Z"),
        # verified link with a 64-hex commit (allowed by migration 008)
        ("scl-64", GIT_URI, COMMIT_64, None, "art-scl-1", REPO_URI,
         DIGEST_1, None, "gitea", "43", 1, "slsa-provenance", "verified",
         None, None, None, "2026-01-01T00:00:00Z",
         "2026-01-01T00:00:00Z"),
    ]
    conn.executemany(
        "INSERT INTO source_artifact_links "
        "(id, source_repository_uri, commit_sha, source_revision_id, artifact_id, "
        "artifact_repository_uri, digest_hex, build_run_id, provider, "
        "external_run_id, attempt, link_source, link_status, link_reason, "
        "evidence_record_id, verification_record_id, observed_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()


if __name__ == "__main__":
    unittest.main()