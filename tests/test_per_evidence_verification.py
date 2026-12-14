from __future__ import annotations

import base64
import json
import os
import sqlite3
import unittest

from crl import database
from crl import per_evidence_verification as pev
from crl.operations.queue import create_operation


def _body(kind: str = "external-bundle", **overrides):
    raw = b'{"payloadType":"application/vnd.in-toto+json"}'
    statement_sha = None if kind == "crl-observation-manifest" else pev.sha256_hex(b"statement")
    body = {
        "protocolVersion": "1",
        "requestId": "req-1",
        "kind": kind,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(raw).decode("ascii"),
            "sha256": pev.sha256_hex(raw),
            "sizeBytes": len(raw),
        },
        "statement": {
            "predicateType": "https://cyclonedx.org/bom",
        },
        "subject": {
            "repositoryUri": "oci://harbor.crl:5080/team/app",
            "digest": "sha256:" + "1" * 64,
        },
    }
    if statement_sha is not None:
        body["statement"]["sha256"] = statement_sha
    if kind == "crl-observation-manifest":
        body["object"] = {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "sha256": pev.sha256_hex(raw),
            "sizeBytes": len(raw),
        }
        body["statement"]["predicateType"] = pev.MANIFEST_PREDICATE
        body["manifest"] = {
            "sha256": "2" * 64,
            "setDigest": "3" * 64,
            "setDigestVersion": "v1",
        }
    body.update(overrides)
    return body


class SetDigestTests(unittest.TestCase):
    def test_fixed_vector(self):
        members = [
            pev.ManifestMember(
                "crl-observation",
                "https://cyclonedx.org/bom",
                "1" * 64,
            ),
            pev.ManifestMember(
                "crl-observation",
                "https://cosign.sigstore.dev/attestation/vuln/v1",
                "2" * 64,
            ),
        ]
        self.assertEqual(
            pev.compute_set_digest_v1(members),
            "07c31f0e8b70afc7700bbe06f4550d8b70ccc2edd64e3ca368bbd0f3427df3f3",
        )

    def test_dedupe_and_order_are_stable(self):
        members = [
            pev.ManifestMember("b", "p", "2" * 64),
            pev.ManifestMember("a", "p", "1" * 64),
            pev.ManifestMember("b", "p", "2" * 64),
        ]
        first = pev.compute_set_digest_v1(members)
        second = pev.compute_set_digest_v1(reversed(members))
        self.assertEqual(first, second)
        self.assertEqual(len(pev.normalize_members(members)), 2)


class RequestValidationTests(unittest.TestCase):
    def test_external_requires_statement_sha(self):
        body = _body()
        del body["statement"]["sha256"]
        with self.assertRaises(pev.PerEvidenceRequestError):
            pev.validate_request(body)

    def test_manifest_may_omit_statement_sha(self):
        req, _raw = pev.validate_request(_body("crl-observation-manifest"))
        self.assertIsNone(req.statement_sha256)
        self.assertEqual(req.set_digest, "3" * 64)

    def test_manifest_requires_v1(self):
        body = _body("crl-observation-manifest")
        body["manifest"]["setDigestVersion"] = "v2"
        with self.assertRaises(pev.PerEvidenceRequestError) as ctx:
            pev.validate_request(body)
        self.assertEqual(ctx.exception.code, "set_digest_version_unsupported")

    def test_unknown_field_and_duplicate_key(self):
        body = _body()
        body["extra"] = 1
        with self.assertRaises(pev.PerEvidenceRequestError):
            pev.validate_request(body)
        with self.assertRaises(pev.PerEvidenceRequestError) as ctx:
            pev.parse_json_body(b'{"a":1,"a":2}')
        self.assertEqual(ctx.exception.code, "duplicate_key")

    def test_base64_size_and_digest(self):
        body = _body()
        body["object"]["sha256"] = "0" * 64
        with self.assertRaises(pev.PerEvidenceRequestError) as ctx:
            pev.validate_request(body)
        self.assertEqual(ctx.exception.code, "object_sha256_mismatch")

    def test_request_limit_is_24_mib(self):
        self.assertEqual(pev.MAX_REQUEST_BYTES, 24 * 1024 * 1024)
        self.assertEqual(pev.MAX_OBJECT_BYTES, 16 * 1024 * 1024)
        self.assertEqual(pev.LEGACY_REQUEST_BYTES, 64 * 1024)


class ProjectionTests(unittest.TestCase):
    def test_batch_slot_mapping(self):
        self.assertEqual(pev.batch_slot("verified", object_readable=True), ("verified", "unknown"))
        self.assertEqual(pev.batch_slot("rejected", object_readable=True), ("rejected", "not_covered"))
        self.assertEqual(pev.batch_slot("execution_error", object_readable=True), ("execution_error", "unknown"))
        self.assertEqual(pev.batch_slot("pending", object_readable=False), ("unknown", "unknown"))
        self.assertEqual(pev.batch_slot("failed", object_readable=True), ("execution_error", "unknown"))

    def test_evidence_priority(self):
        self.assertEqual(pev.evidence_status_priority([]), "missing")
        self.assertEqual(pev.evidence_status_priority(["verified"]), "verified")
        self.assertEqual(pev.evidence_status_priority(["verified", "unknown"]), "mixed")
        self.assertEqual(pev.evidence_status_priority(["rejected"]), "rejected")
        self.assertEqual(pev.evidence_status_priority(["execution_error"]), "execution_error")
        self.assertEqual(pev.evidence_status_priority(["not_covered"]), "not_covered")
        self.assertEqual(pev.evidence_status_priority(["unverified"]), "unverified")

    def test_origin_aggregate_priority(self):
        self.assertEqual(
            pev.origin_aggregate_status(["unknown", "verified"]),
            "origin_verified")
        self.assertEqual(
            pev.origin_aggregate_status(["execution_error", "rejected"]),
            "origin_rejected")
        self.assertEqual(
            pev.origin_aggregate_status(["not_covered"]),
            "origin_unverified")
        self.assertEqual(pev.origin_aggregate_status([]), "missing")

    def test_origin_order(self):
        self.assertEqual(pev.origin_status(["verified"]), "origin_verified")
        self.assertEqual(pev.origin_status(["verified", "unknown"]), "origin_mixed")
        self.assertEqual(pev.origin_status(["rejected"]), "origin_rejected")
        self.assertEqual(pev.origin_status(["execution_error"]), "origin_execution_error")
        self.assertEqual(pev.origin_status(["unknown"]), "origin_unknown")
        self.assertEqual(pev.origin_status([]), "missing")

    def test_drift_keeps_matching_attempt_current(self):
        basis = ("policy", "signer", "key", "anchor")
        m2 = pev.Attempt("m2", "2026-01-01T00:00:20+00:00", "S2", *basis, "verified")
        m3 = pev.Attempt("m3", "2026-01-01T00:00:30+00:00", "S1", *basis, "failed")
        current = pev.latest_attempt([m3, m2], "S2", basis)
        self.assertIsNotNone(current)
        self.assertEqual(current.operation_id, "m2")
        self.assertTrue(pev.drifted_attempt(m3, "S2", basis))
        self.assertIs(pev.latest_attempt([m3, m2], "S1", basis), m3)

    def test_latest_wins_created_at_even_if_completed_later(self):
        basis = ("p", "s", "k", "a")
        m1 = pev.Attempt("m1", "2026-01-01T00:00:10+00:00", "S", *basis, "verified")
        m2 = pev.Attempt("m2", "2026-01-01T00:00:20+00:00", "S", *basis, "rejected")
        self.assertEqual(pev.latest_attempt([m1, m2], "S", basis).operation_id, "m2")


class SchemaTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')"
        )
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, digest_algorithm, digest_hex, artifact_kind) "
            "VALUES ('art','app','oci://h/team/r','sha256',?,'image')",
            ("1" * 64,),
        )
        self.conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, subject_kind, subject_uri, "
            "subject_digest_algorithm, subject_digest_hex, predicate_type, producer_id, discovery_method, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, statement_sha256, statement_size_bytes, "
            "statement_storage_uri, statement_media_type, observed_at, last_seen_at, status, summary_json) "
            "VALUES ('ev','art','app','ociArtifact','oci://h/team/r','sha256',?,'https://cyclonedx.org/bom',"
            "'crl-observation','crl_observation',?,1,?,?,1,?,"
            "'application/json','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00',"
            "'discovered_unverified','{}')",
            ("1" * 64, "2" * 64, "objects://sha256/" + "2" * 64,
             "2" * 64, "objects://sha256/" + "2" * 64),
        )
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, target_uri, target_id, request_json, "
            "requested_by, idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op','verify-evidence','evidence','oci://h/team/r','art','{}','test','key','running',"
            "'2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00')"
        )
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, application, "
            "managed_at, source_operation_id, status) VALUES "
            "('oci://h/team/r','oci.default','app','2026-01-01T00:00:00+00:00','op','active')"
        )

    def tearDown(self):
        self.conn.close()

    def test_append_verification_record(self):
        record_id = pev.append_verification_record(
            self.conn, evidence_id="ev", artifact_id="art", operation_id="op",
            attempt_scope="single", kind="external-bundle", status="verified",
            signature_object_sha256=None, precise_policy_digest="p",
            signer_id="s", public_key_sha256="k", trust_anchor_digest="a",
        )
        row = self.conn.execute(
            "SELECT * FROM evidence_verification_records WHERE id = ?", (record_id,)
        ).fetchone()
        self.assertEqual(row["status"], "verified")
        self.assertEqual(row["member_identity"], None)

    def test_queue_creates_verify_evidence_operation(self):
        result = create_operation(
            self.conn,
            operation_type="verify-evidence",
            target={
                "kind": "evidence",
                "artifactId": "art",
                "evidenceId": "ev",
                "repositoryUri": "oci://h/team/r",
                "digest": "sha256:" + "2" * 64,
            },
            requested_by="api",
            idempotency_key="verify-evidence-key",
            ops_config={},
            verification_request=_body(),
            expected_basis={
                "precisePolicyDigest": "p", "signerId": "s",
                "publicKeySha256": "k", "trustAnchorDigest": "a",
            },
        )
        row = self.conn.execute(
            "SELECT operation_type, target_kind, target_uri, target_digest, target_id "
            "FROM operations WHERE id = ?",
            (result["operation"]["id"],),
        ).fetchone()
        self.assertEqual(row["operation_type"], "verify-evidence")
        self.assertEqual(row["target_kind"], "evidence")
        self.assertEqual(row["target_uri"], "oci://h/team/r")
        self.assertEqual(row["target_digest"], "sha256:" + "2" * 64)
        self.assertEqual(row["target_id"], "art")

    def test_latest_verification_and_verified_count(self):
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, target_uri, target_id, "
            "request_json, requested_by, idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op2','verify-evidence','evidence','oci://h/team/r','art','{}','test','key2',"
            "'succeeded','2026-01-01T00:00:10+00:00',"
            "'2026-01-01T00:00:10+00:00','2026-01-01T00:00:10+00:00')"
        )
        pev.append_verification_record(
            self.conn, evidence_id="ev", artifact_id="art", operation_id="op",
            attempt_scope="single", kind="external-bundle", status="rejected",
            precise_policy_digest="p", signer_id="s",
            public_key_sha256="k", trust_anchor_digest="a",
            created_at="2026-01-01T00:00:00+00:00",
        )
        pev.append_verification_record(
            self.conn, evidence_id="ev", artifact_id="art", operation_id="op2",
            attempt_scope="single", kind="external-bundle", status="verified",
            precise_policy_digest="p", signer_id="s",
            public_key_sha256="k", trust_anchor_digest="a",
            created_at="2026-01-01T00:00:10+00:00",
        )
        for operation_id in ("op", "op2"):
            self.conn.execute(
                "UPDATE operations SET request_json = ? WHERE id = ?",
                (json.dumps({
                    "operationType": "verify-evidence",
                    "target": {
                        "kind": "evidence", "artifactId": "art",
                        "evidenceId": "ev",
                        "repositoryUri": "oci://h/team/r",
                        "digest": "sha256:" + "2" * 64,
                    },
                    "expectedBasis": {
                        "precisePolicyDigest": "p", "signerId": "s",
                        "publicKeySha256": "k", "trustAnchorDigest": "a",
                    },
                }), operation_id))
        latest = pev.latest_verification_for_evidence(self.conn, "ev")
        self.assertEqual(latest["status"], "verified")
        self.assertEqual(pev.verified_evidence_count(
            self.conn, "art", basis=("p", "s", "k", "a")), 1)

    def test_insert_signed_manifest_object(self):
        object_id = pev.insert_signed_manifest_object(
            self.conn, artifact_id="art", subject_uri="oci://h/team/r",
            subject_digest_hex="1" * 64, signature_object_sha256="4" * 64,
            storage_uri="objects://sha256/" + "4" * 64, size_bytes=10,
            manifest_sha256="5" * 64, set_digest="6" * 64, signer_id="s",
            public_key_sha256="k", created_by_operation="op",
        )
        row = self.conn.execute(
            "SELECT * FROM signed_manifest_objects WHERE id = ?", (object_id,)
        ).fetchone()
        self.assertEqual(row["set_digest_version"], "v1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO signed_manifest_objects (id, artifact_id, subject_uri, "
                "subject_digest_algorithm, subject_digest_hex, signature_object_sha256, "
                "storage_uri, size_bytes, manifest_sha256, set_digest, set_digest_version, "
                "signer_id, public_key_sha256, created_by_operation, created_at) "
                "VALUES ('x','art','oci://h/team/r','sha256',?,?,?,1,?,?,'v1','s','k','op',?)",
                ("1" * 64, "4" * 64, "objects://sha256/x", "5" * 64, "6" * 64,
                 "2026-01-01T00:00:00+00:00"),
            )


class VerifierReceiptTests(unittest.TestCase):
    def _client(self):
        from crl.verifier_client import VerifierClient
        return VerifierClient("http://127.0.0.1:4961", "token")

    def _request(self):
        return {
            "protocolVersion": "1",
            "requestId": "op-1",
            "kind": "external-bundle",
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(b"bundle").decode("ascii"),
                "sha256": pev.sha256_hex(b"bundle"),
                "sizeBytes": 6,
            },
            "statement": {
                "sha256": "1" * 64,
                "predicateType": "https://cyclonedx.org/bom",
            },
            "subject": {
                "repositoryUri": "oci://harbor.crl:5080/team/app",
                "digest": "sha256:" + "2" * 64,
            },
        }

    def _receipt(self):
        request = self._request()
        return {
            "requestId": "op-1",
            "status": "verified",
            "binding": "bound_full",
            "object": {
                "sha256": request["object"]["sha256"],
                "sizeBytes": 6,
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "statementSha256": "1" * 64,
                "predicateType": "https://cyclonedx.org/bom",
                "subject": request["subject"],
            },
            "trust": {
                "precisePolicyDigest": "p",
                "signerId": "s",
                "publicKeySha256": "k",
                "trustAnchorDigest": "a",
            },
            "error": None,
        }

    def _basis(self):
        return {
            "precisePolicyDigest": "p", "signerId": "s",
            "publicKeySha256": "k", "trustAnchorDigest": "a",
        }

    def test_accepts_fully_bound_receipt(self):
        client = self._client()
        client._post_json = lambda *a, **k: (200, self._receipt())
        result = client.verify_evidence(self._request(), expected_basis=self._basis())
        self.assertEqual(result["status"], "verified")

    def test_rejects_receipt_mismatch(self):
        client = self._client()
        receipt = self._receipt()
        receipt["trust"]["signerId"] = "other"
        client._post_json = lambda *a, **k: (200, receipt)
        result = client.verify_evidence(self._request(), expected_basis=self._basis())
        self.assertEqual(result["status"], "execution_error")
        self.assertEqual(result["error_code"], "verifier_identity_mismatch")

    def test_manifest_omitted_statement_must_still_bind(self):
        client = self._client()
        request = self._request()
        request["kind"] = "crl-observation-manifest"
        request["statement"].pop("sha256")
        request["manifest"] = {
            "sha256": "3" * 64, "setDigest": "4" * 64,
            "setDigestVersion": "v1",
        }
        receipt = self._receipt()
        receipt["object"].pop("statementSha256")
        client._post_json = lambda *a, **k: (200, receipt)
        result = client.verify_evidence(request, expected_basis=self._basis())
        self.assertEqual(result["error_code"], "verifier_identity_mismatch")


class VerifierServiceValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        import tempfile
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        cls._tmp = tempfile.TemporaryDirectory()
        policy = cls._tmp.name + "/policy.json"
        Path(policy).write_text(json.dumps({
            "publicKeyPath": str(root / "trust-services/trust-example/cosign.pub.example"),
            "signerId": "signer-1",
            "allowedImagePrefixes": ["harbor.crl:5080/"],
            "requiredAttestations": [],
        }))
        os.environ["VERIFIER_TOKEN"] = "test-token"
        os.environ["TRUST_POLICY_PATH"] = policy
        spec = importlib.util.spec_from_file_location(
            "crl_verifier_service_test",
            root / "trust-services/verifier_service.py",
        )
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _request(self, kind="external-bundle"):
        payload = {
            "predicateType": "https://cyclonedx.org/bom",
            "subject": [{
                "name": "harbor.crl:5080/team/app",
                "digest": {"sha256": "2" * 64},
            }],
            "predicate": {"evidence": []},
        }
        payload_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
        ).encode()
        raw = json.dumps({
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "dsseEnvelope": {
                "payload": base64.b64encode(payload_bytes).decode("ascii"),
            },
        }).encode()
        request = {
            "protocolVersion": "1",
            "requestId": "req-1",
            "kind": kind,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(raw).decode("ascii"),
                "sha256": pev.sha256_hex(raw),
                "sizeBytes": len(raw),
            },
            "statement": {
                "sha256": pev.sha256_hex(payload_bytes),
                "predicateType": "https://cyclonedx.org/bom",
            },
            "subject": {
                "repositoryUri": "oci://harbor.crl:5080/team/app",
                "digest": "sha256:" + "2" * 64,
            },
        }
        return request, payload

    def test_valid_external_bundle(self):
        request, _ = self._request()
        prepared = self.module._validate_precise_request(request)
        self.assertEqual(prepared["predicate_type"], "https://cyclonedx.org/bom")

    def test_manifest_kind_is_accepted(self):
        request, payload = self._request("crl-observation-manifest")
        members = [{
            "predicateType": pev.MANIFEST_PREDICATE,
            "producerId": "crl-observation",
            "statementSha256": "1" * 64,
        }]
        payload["predicateType"] = pev.MANIFEST_PREDICATE
        payload["predicate"] = {"evidence": [{
            "predicateType": pev.MANIFEST_PREDICATE,
            "producerId": "crl-observation",
            "statementSha256": "sha256:" + "1" * 64,
        }]}
        manifest_sha = pev.sha256_hex(pev.canonical_json_bytes(payload["predicate"]))
        set_digest = pev.sha256_hex(pev.canonical_json_bytes(members))
        payload_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
        ).encode()
        raw = json.dumps({
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "dsseEnvelope": {
                "payload": base64.b64encode(payload_bytes).decode("ascii"),
            },
        }).encode()
        request["object"].update({
            "bytes": base64.b64encode(raw).decode("ascii"),
            "sha256": pev.sha256_hex(raw),
            "sizeBytes": len(raw),
        })
        request["statement"].pop("sha256")
        request["statement"]["predicateType"] = pev.MANIFEST_PREDICATE
        request["manifest"] = {
            "sha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        }
        prepared = self.module._validate_precise_request(request)
        self.assertEqual(prepared["manifest"]["sha256"], manifest_sha)
        self.assertEqual(prepared["manifest"]["setDigest"], set_digest)

    def test_predicate_uri_vectors_match_api_and_do_not_echo(self):
        invalid = [
            "cyclonedx",
            "//example.test/bom",
            "https:///bom",
            "https://example.test/%zz",
            "https://example.test/a b",
            "https://example.test/a\\b",
            "https://example.test/\x01",
            "https://user@example.test/bom",
            "https://example.test/[bom]",
            "https://example.test/a%2",
            "https://example.test/a[b]/c",
        ]
        for vector in invalid:
            with self.subTest(predicate=vector):
                self.assertFalse(self.module.is_valid_absolute_uri(vector))
                request, _ = self._request()
                request["statement"]["predicateType"] = vector
                with self.assertRaisesRegex(
                        ValueError,
                        "^statement.predicateType must be an absolute URI$"):
                    self.module._validate_precise_request(request)
        self.assertTrue(self.module.is_valid_absolute_uri(
            "https://example.test/a%20b"))

    def test_predicate_path_pchar_is_identical_on_api_and_verifier(self):
        from crl.per_evidence_verification import (
            PerEvidenceRequestError, normalize_predicate_uri)
        invalid = [
            "cyclonedx",
            "https:///bom",
            "https://example.test/%zz",
            "https://example.test/a b",
            "https://example.test/a\\b",
            "https://example.test/\x01",
            "https://example.test/[bom]",
            "https://example.test/a%2",
            "https://example.test/a[b]/c",
            "https://example.test/a?q=[x]",
        ]
        for vector in invalid:
            with self.subTest(predicate=vector):
                self.assertFalse(self.module.is_valid_absolute_uri(vector))
                with self.assertRaises(PerEvidenceRequestError):
                    normalize_predicate_uri(vector)
        valid = [
            "https://cyclonedx.org/bom",
            "https://example.test/a%20b",
            "https://example.test/a/b?q=%5Bx%5D#frag",
        ]
        for vector in valid:
            with self.subTest(predicate=vector):
                self.assertTrue(self.module.is_valid_absolute_uri(vector))
                self.assertEqual(normalize_predicate_uri(vector), vector)

    def test_rejects_unbound_subject(self):
        request, _ = self._request()
        request["subject"]["digest"] = "sha256:" + "3" * 64
        with self.assertRaises(ValueError):
            self.module._validate_precise_request(request)


if __name__ == "__main__":
    unittest.main()
