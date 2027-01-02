from __future__ import annotations

import base64
import hashlib
import json
import unittest

from crl import per_evidence_verification as pev
from crl.evidence_types import SLSA_PREDICATE

try:
    from tests import test_assessment_core
    from tests.test_assessment_core import (
        ARTIFACT_ID,
        BASIS,
        CDX,
        DIGEST,
        EVALUATED_AT,
        REPOSITORY,
        VULN,
        _bundle,
        _evidence_bytes,
        _insert_signed_object,
        _member,
        _seed_evidence,
    )
except ModuleNotFoundError:
    import test_assessment_core
    from test_assessment_core import (
        ARTIFACT_ID,
        BASIS,
        CDX,
        DIGEST,
        EVALUATED_AT,
        REPOSITORY,
        VULN,
        _bundle,
        _evidence_bytes,
        _insert_signed_object,
        _member,
        _seed_evidence,
    )


class AssessmentSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.core = test_assessment_core.AssessmentCoreTests(methodName="runTest")
        self.core.setUp()
        self.addCleanup(self.core.doCleanups)
        self.conn = self.core.conn
        self.store = self.core.store

    def _assess(self, **kwargs: object) -> dict:
        self.conn.commit()
        return self.core._assess(**kwargs)

    def _full_current(self) -> None:
        self.core._full_current()

    def _counts(self, **values: int) -> dict[str, int]:
        counts = {
            "verified": 0, "rejected": 0, "execution_error": 0,
            "unknown": 0, "not_covered": 0, "unverified": 0,
        }
        counts.update(values)
        return counts

    def _item(self, result: dict, evidence_id: str) -> dict:
        return next(
            item for item in result["evidence"]["items"]
            if item["evidenceId"] == evidence_id
        )

    def _external(
        self,
        evidence_id: str,
        *,
        status: str,
        object_sha: str | None = None,
        verified_at: str | None = None,
        created_at: str = "2026-12-20T11:00:00+00:00",
    ) -> str:
        row = self.conn.execute(
            "SELECT predicate_type, producer_id, observed_at, statement_sha256, "
            "envelope_sha256 FROM evidence_records WHERE id = ?",
            (evidence_id,),
        ).fetchone()
        self.assertIsNotNone(row)
        predicate, producer, observed_at, statement_sha, envelope_sha = row
        _statement, envelope = _evidence_bytes(
            evidence_id, predicate, producer, observed_at, REPOSITORY)
        self.assertEqual(hashlib.sha256(envelope).hexdigest(), envelope_sha)
        op_id = "att-src-" + evidence_id.removeprefix("evd-")
        body = {
            "protocolVersion": "1",
            "requestId": "req-" + op_id,
            "kind": pev.EXTERNAL_BUNDLE_KIND,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(envelope).decode("ascii"),
                "sha256": envelope_sha,
                "sizeBytes": len(envelope),
            },
            "statement": {
                "sha256": statement_sha,
                "predicateType": predicate,
            },
            "subject": {
                "repositoryUri": REPOSITORY,
                "digest": DIGEST,
            },
        }
        metadata = pev.external_request_metadata(
            pev.validate_external_request(body))
        request = {
            "operationType": "verify-evidence",
            "target": {
                "kind": "evidence",
                "artifactId": ARTIFACT_ID,
                "evidenceId": evidence_id,
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + statement_sha,
            },
            "verificationRequest": metadata,
            "expectedBasis": BASIS,
        }
        op_status = "failed" if status == "execution_error" else "succeeded"
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, created_at, queued_at, "
            "started_at, finished_at, updated_at, result_json) "
            "VALUES (?, 'verify-evidence', 'evidence', ?, ?, ?, ?, 'test', ?, "
            "?, 1, ?, ?, ?, ?, ?, ?)",
            (
                op_id, REPOSITORY, "sha256:" + statement_sha, ARTIFACT_ID,
                json.dumps(request, sort_keys=True), "key-" + op_id,
                op_status, created_at, created_at, created_at, created_at,
                created_at,
                json.dumps({"status": status}, sort_keys=True),
            ),
        )
        pev.append_verification_record(
            self.conn,
            evidence_id=evidence_id,
            artifact_id=ARTIFACT_ID,
            operation_id=op_id,
            attempt_scope="single",
            kind=pev.EXTERNAL_BUNDLE_KIND,
            status=status,
            signature_object_sha256=object_sha or envelope_sha,
            manifest_sha256=None,
            set_digest=None,
            set_digest_version=None,
            member_identity_value=None,
            precise_policy_digest=BASIS["precisePolicyDigest"],
            signer_id=BASIS["signerId"],
            public_key_sha256=BASIS["publicKeySha256"],
            trust_anchor_digest=BASIS["trustAnchorDigest"],
            verified_at=verified_at,
            created_at=created_at,
        )
        return op_id

    def _precise_result(
        self,
        manifest_status: str,
        *,
        set_digest: str | None = None,
        version: str | None = "v1",
        object_sha: str | None = None,
        manifest_sha: str | None = None,
        basis: dict[str, str] | None = None,
    ) -> dict:
        payload: dict = {
            "preciseAttestation": True,
            "manifestStatus": manifest_status,
        }
        if set_digest is not None:
            payload["setDigest"] = set_digest
        if version is not None:
            payload["setDigestVersion"] = version
        if object_sha is not None:
            payload["signatureObjectSha256"] = object_sha
        if manifest_sha is not None:
            payload["manifestSha256"] = manifest_sha
        if basis is not None:
            payload.update({key: basis[key] for key in BASIS})
        return payload

    def _attest(
        self,
        operation_id: str,
        *,
        result: dict,
        status: str = "succeeded",
        created_at: str = "2026-12-20T10:50:00+00:00",
        finished_at: str = "2026-12-20T11:10:00+00:00",
        legacy: bool = False,
    ) -> None:
        request: dict = {
            "operationType": "attest-crl-observation",
            "observationGroup": "sbom",
            "target": {
                "kind": "ociArtifact",
                "artifactId": ARTIFACT_ID,
                "repositoryUri": REPOSITORY,
                "digest": DIGEST,
            },
        }
        if legacy:
            del request["observationGroup"]
            request["manifestSnapshot"] = {
                "setDigest": "0" * 64,
                "setDigestVersion": "v1",
            }
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, created_at, queued_at, "
            "started_at, finished_at, updated_at, result_json) "
            "VALUES (?, 'attest-crl-observation', 'ociArtifact', ?, ?, ?, ?, "
            "'test', ?, ?, 1, ?, ?, ?, ?, ?, ?)",
            (
                operation_id, REPOSITORY, DIGEST, ARTIFACT_ID,
                json.dumps(request, sort_keys=True), "key-" + operation_id,
                status, created_at, created_at, created_at, finished_at,
                finished_at, json.dumps(result, sort_keys=True),
            ),
        )

    def test_audit_i1a_external_target_kind_mismatch_cannot_verify(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-ext-kind", predicate=VULN,
            observed_at="2026-12-20T10:00:00+00:00")
        op_id = self._external(
            "evd-ext-kind", status="verified",
            verified_at="2026-12-20T11:00:00+00:00")
        baseline = self._assess(basis=BASIS)
        self.assertEqual(
            self._item(baseline, "evd-ext-kind")["status"], "verified")
        self.conn.execute(
            "UPDATE operations SET target_kind = ? WHERE id = ?",
            ("ociArtifact", op_id),
        )
        result = self._assess(basis=BASIS)
        self.assertEqual(
            self._item(result, "evd-ext-kind")["status"], "unverified")
        self.assertEqual(result["evidence"]["verifiedCount"], 0)

    def test_audit_i1a_member_target_kind_mismatch_is_isolated(self) -> None:
        self._full_current()
        baseline = self._assess()
        baseline_members = {
            item["predicate"]: item
            for item in baseline["members"]["items"]}
        self.assertEqual(baseline_members["vuln"]["status"], "verified")
        self.conn.execute(
            "UPDATE operations SET target_kind = ? WHERE id = ?",
            ("ociArtifact", "att-vuln-0001"),
        )
        result = self._assess()
        members = {
            item["predicate"]: item
            for item in result["members"]["items"]}
        self.assertEqual(members["sbom"]["status"], "verified")
        self.assertNotEqual(members["vuln"]["status"], "verified")

    def test_audit_i1a_precise_target_kind_mismatch_cannot_verify(self) -> None:
        sbom_sha, _ = _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        vuln_sha, _ = _seed_evidence(
            self.conn, self.store, "evd-vuln-0001", predicate=VULN,
            observed_at="2026-12-20T10:30:00+00:00")
        members = [_member(sbom_sha, CDX), _member(vuln_sha, VULN)]
        raw, manifest_sha, set_digest = _bundle([members[0]])
        op_id = "att-precise-0001"
        object_sha = hashlib.sha256(raw).hexdigest()
        result = self._precise_result(
            "verified", set_digest=set_digest, object_sha=object_sha,
            manifest_sha=manifest_sha, basis=BASIS)
        self._attest(op_id, result=result, finished_at="2026-12-20T11:10:00+00:00")
        _insert_signed_object(
            self.conn, self.store, raw, manifest_sha=manifest_sha,
            set_digest=set_digest, created_by_operation=op_id,
            created_at="2026-12-20T10:55:00+00:00")
        baseline = self._assess(basis=BASIS)
        self.assertEqual(baseline["manifests"]["sbom"]["status"], "verified")
        cursor = self.conn.execute(
            "UPDATE operations SET target_kind = ? WHERE target_kind = ?",
            ("evidence", "ociArtifact"),
        )
        self.assertGreater(cursor.rowcount, 0)
        result = self._assess(basis=BASIS)
        self.assertNotEqual(result["manifests"]["sbom"]["status"], "verified")

    def test_audit_i1a_cross_repository_projection_is_excluded(self) -> None:
        self._full_current()
        self.conn.execute(
            "UPDATE evidence_records SET subject_uri = ? WHERE id = ?",
            ("oci://other.example/other", "evd-sbom-0001"),
        )
        result = self._assess()
        evidence_ids = [
            item["evidenceId"] for item in result["evidence"]["items"]]
        self.assertNotIn("evd-sbom-0001", evidence_ids)
        self.assertEqual(result["evidence"]["candidateCount"], 1)
        self.assertEqual(self._item(result, "evd-vuln-0001")["status"], "verified")
        self.assertNotEqual(result["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(result["manifests"]["vuln"]["status"], "verified")
        self.assertEqual(result["members"]["memberCount"], 1)
        self.assertEqual(result["members"]["verifiedCount"], 1)

    def test_audit_i1a_external_target_mismatch_cannot_verify(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-ext-audit", predicate=VULN,
            observed_at="2026-12-20T10:00:00+00:00")
        op_id = self._external(
            "evd-ext-audit", status="verified",
            verified_at="2026-12-20T11:00:00+00:00")
        baseline = self._assess(basis=BASIS)
        self.assertEqual(
            self._item(baseline, "evd-ext-audit")["status"], "verified")
        self.conn.execute(
            "UPDATE operations SET target_uri = ?, target_digest = ? "
            "WHERE id = ?",
            ("oci://other.example/other", "sha256:" + "0" * 64, op_id),
        )
        result = self._assess(basis=BASIS)
        self.assertEqual(
            self._item(result, "evd-ext-audit")["status"], "unverified")
        self.assertEqual(result["evidence"]["verifiedCount"], 0)

    def test_audit_i1a_member_target_digest_mismatch_is_isolated(self) -> None:
        self._full_current()
        self.conn.execute(
            "UPDATE operations SET target_digest = ? WHERE id = ?",
            ("sha256:" + "0" * 64, "att-vuln-0001"),
        )
        result = self._assess()
        members = {
            item["predicate"]: item
            for item in result["members"]["items"]}
        self.assertEqual(members["sbom"]["status"], "verified")
        self.assertNotEqual(members["vuln"]["status"], "verified")

    def test_audit_i1b_stale_request_set_does_not_keep_verified(self) -> None:
        self._full_current()
        self.conn.execute(
            "UPDATE operations SET request_json = json_set("
            "request_json, '$.manifestVerificationSnapshot.setDigest', ?) "
            "WHERE id = ?",
            ("0" * 64, "att-sbom-0001"),
        )
        result = self._assess()
        members = {
            item["predicate"]: item
            for item in result["members"]["items"]}
        self.assertEqual(members["vuln"]["status"], "verified")
        self.assertNotEqual(members["sbom"]["status"], "verified")

    def test_audit_i1b_stale_pending_attempt_cannot_mask_current(self) -> None:
        self._full_current()
        self.conn.execute(
            "UPDATE operations SET request_json = json_set("
            "request_json, '$.manifestVerificationSnapshot.setDigest', ?), "
            "status = 'queued', started_at = NULL, finished_at = NULL, "
            "result_json = NULL WHERE id = ?",
            ("0" * 64, "att-vuln-0001"),
        )
        result = self._assess()
        self.assertEqual(result["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(result["manifests"]["sbom"]["currentness"], "current")
        self.assertEqual(result["manifests"]["sbom"]["attemptId"], "att-sbom-0001")
        members = {
            item["predicate"]: item
            for item in result["members"]["items"]}
        self.assertEqual(members["sbom"]["status"], "verified")
        self.assertNotEqual(members["vuln"]["status"], "verified")

    def test_audit_i1c_missing_object_precedes_object_mismatch(self) -> None:
        self._full_current()
        self.conn.execute(
            "UPDATE signed_manifest_objects SET signer_id = 'different'")
        self.core.store = {}
        result = self._assess()
        self.assertEqual(result["manifests"]["vuln"]["status"], "missing")
        self.assertEqual(result["manifests"]["vuln"]["currentness"], "unknown")
        self.assertEqual(result["manifests"]["vuln"]["reason"], "object_missing")
        self.assertEqual(result["manifests"]["vuln"]["attemptId"], "att-vuln-0001")

    def test_audit_i1c_record_binding_precedes_object_stage(self) -> None:
        self._full_current()
        self.conn.execute(
            "UPDATE evidence_verification_records SET evidence_id = ? "
            "WHERE operation_id = ?",
            ("evd-sbom-0001", "att-vuln-0001"),
        )
        binding_result = self._assess()
        self.assertNotEqual(binding_result["manifests"]["vuln"]["status"], "verified")
        self.conn.execute(
            "UPDATE signed_manifest_objects SET signer_id = 'different'")
        self.core.store = {}
        object_result = self._assess()
        self.assertEqual(object_result["manifests"]["vuln"], binding_result["manifests"]["vuln"])

    def test_provenance_gap_tracks_external_attempts_only(self) -> None:
        self._full_current()
        base = self._assess()

        def detail() -> dict:
            return self._assess(include_provenance=True)

        self.assertEqual(detail()["gaps"]["evidence"]["provenance"]["status"], "missing")
        eid = "evd-prov-0001"
        _, envelope = _seed_evidence(
            self.conn, self.store, eid, predicate=SLSA_PREDICATE,
            observed_at="2026-12-20T10:00:00+00:00",
            producer="ci", discovery="oci_referrers")
        self.assertEqual(detail()["gaps"]["evidence"]["provenance"]["status"], "unverified")
        op = self._external(eid, status="verified", verified_at="2026-12-20T11:00:00+00:00")
        result = detail()
        row = self._item(result, eid)
        self.assertEqual((row["predicate"], row["source"], row["status"], row["attemptId"]),
                         ("provenance", "external", "verified", op))
        self.assertEqual(result["gaps"]["evidence"]["provenance"]["status"], "verified")
        self.assertEqual(result["evidence"]["verifiedCount"], base["evidence"]["verifiedCount"] + 1)
        for key in ("members", "observations", "manifests"):
            self.assertEqual(result[key], base[key])
        self.assertEqual(self._assess(), base)
        changed = self._assess(include_provenance=True, basis=None)
        self.assertNotEqual(self._item(changed, eid)["status"], "verified")
        other = "evd-prov-0002"
        _seed_evidence(self.conn, self.store, other, predicate=SLSA_PREDICATE,
                       observed_at="2026-12-20T10:00:00+00:00",
                       producer="ci", discovery="oci_referrers")
        self._external(other, status="rejected", verified_at="2026-12-20T11:00:00+00:00")
        gap = detail()["gaps"]["evidence"]["provenance"]
        self.assertEqual((gap["status"], gap["nonVerifiedRefs"]), ("mixed", [other]))
        self.core._object_path(envelope).unlink()
        self.assertEqual(self._item(detail(), eid)["status"], "unknown")

    def test_external_verified_does_not_promote_members_or_observations(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-ext-0001", predicate=VULN,
            observed_at="2026-12-20T10:00:00+00:00",
            producer="vendor-ext", discovery="oci_referrers")
        op_id = self._external(
            "evd-ext-0001", status="verified",
            verified_at="2026-12-20T11:00:00+00:00")
        result = self._assess(basis=BASIS)
        self.assertEqual(self._item(result, "evd-ext-0001"), {
            "evidenceId": "evd-ext-0001", "predicate": "vuln",
            "status": "verified", "source": "external",
            "observedAt": "2026-12-20T10:00:00.000Z",
            "verifiedAt": "2026-12-20T11:00:00.000Z",
            "attemptId": op_id,
        })
        self.assertEqual(result["evidence"]["counts"],
                         self._counts(verified=1))
        self.assertEqual(result["evidence"]["verifiedCount"], 1)
        self.assertEqual(result["members"], {
            "items": [], "memberCount": 0, "verifiedCount": 0})
        self.assertEqual(result["observations"], {
            "items": [
                {"predicate": "sbom", "status": "missing",
                 "reason": "observation_missing"},
                {"predicate": "vuln", "status": "missing",
                 "reason": "observation_missing"},
            ],
            "complete": False,
        })
        self.assertEqual(result["gaps"]["evidence"]["vuln"], {
            "status": "verified", "counts": self._counts(verified=1),
            "nonVerifiedRefs": [], "nonVerifiedTruncated": False,
        })
        self.assertEqual(result["manifests"]["sbom"], {
            "status": "missing", "currentness": "not_applicable",
            "reason": "manifest_missing", "source": "none",
            "attemptId": None, "verifiedAt": None,
        })
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "missing", "reason": "manifest_missing"})
        origins = result["origins"]
        self.assertEqual(
            (origins["status"], origins["groupCount"], origins["truncated"]),
            ("verified", 1, False))
        self.assertEqual(
            (origins["items"][0]["status"],
             origins["items"][0]["sourceCategories"],
             origins["items"][0]["ref"]),
            ("verified", ["external"], "evd-ext-0001"))

    def test_external_rejected_requires_binding_and_readable_object(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-ext-rej", predicate=VULN,
            observed_at="2026-12-20T10:00:00+00:00",
            producer="vendor-ext", discovery="oci_referrers")
        op_id = self._external("evd-ext-rej", status="rejected")
        result = self._assess(basis=BASIS)
        self.assertEqual(self._item(result, "evd-ext-rej"), {
            "evidenceId": "evd-ext-rej", "predicate": "vuln",
            "status": "rejected", "source": "external",
            "observedAt": "2026-12-20T10:00:00.000Z",
            "verifiedAt": None, "attemptId": op_id,
        })
        self.assertEqual(result["evidence"]["counts"],
                         self._counts(rejected=1))
        self.assertEqual(result["gaps"]["evidence"]["vuln"], {
            "status": "rejected", "counts": self._counts(rejected=1),
            "nonVerifiedRefs": ["evd-ext-rej"],
            "nonVerifiedTruncated": False,
        })
        self.assertEqual(result["origins"]["status"], "rejected")
        self.assertEqual(result["origins"]["items"][0]["status"], "rejected")

    def test_external_execution_error_preserves_metadata_without_object_check(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-ext-err", predicate=VULN,
            observed_at="2026-12-20T10:00:00+00:00",
            producer="vendor-ext", discovery="oci_referrers")
        op_id = self._external(
            "evd-ext-err", status="execution_error", object_sha="f" * 64)
        result = self._assess(basis=BASIS)
        self.assertEqual(self._item(result, "evd-ext-err"), {
            "evidenceId": "evd-ext-err", "predicate": "vuln",
            "status": "execution_error", "source": "external",
            "observedAt": "2026-12-20T10:00:00.000Z",
            "verifiedAt": None, "attemptId": op_id,
        })
        self.assertEqual(result["evidence"]["counts"],
                         self._counts(execution_error=1))
        self.assertEqual(result["gaps"]["evidence"]["vuln"], {
            "status": "execution_error",
            "counts": self._counts(execution_error=1),
            "nonVerifiedRefs": ["evd-ext-err"],
            "nonVerifiedTruncated": False,
        })
        self.assertEqual(result["origins"]["status"], "execution_error")

    def test_external_verified_object_mismatch_clears_metadata_without_fallback(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-ext-bad", predicate=VULN,
            observed_at="2026-12-20T10:00:00+00:00",
            producer="vendor-ext", discovery="oci_referrers")
        statement_sha = self.conn.execute(
            "SELECT statement_sha256 FROM evidence_records WHERE id = ?",
            ("evd-ext-bad",)).fetchone()[0]
        op_id = self._external(
            "evd-ext-bad", status="verified", object_sha=statement_sha,
            verified_at="2026-12-20T11:00:00+00:00")
        result = self._assess(basis=BASIS)
        self.assertEqual(self._item(result, "evd-ext-bad"), {
            "evidenceId": "evd-ext-bad", "predicate": "vuln",
            "status": "unknown", "source": "external",
            "observedAt": "2026-12-20T10:00:00.000Z",
            "verifiedAt": None, "attemptId": op_id,
        })
        self.assertEqual(result["evidence"]["counts"],
                         self._counts(unknown=1))
        self.assertEqual(result["gaps"]["evidence"]["vuln"], {
            "status": "unknown", "counts": self._counts(unknown=1),
            "nonVerifiedRefs": ["evd-ext-bad"],
            "nonVerifiedTruncated": False,
        })
        self.assertEqual(result["origins"]["status"], "unknown")

    def test_member_verified_and_external_rejected_conflict(self) -> None:
        self._full_current()
        op_id = self._external(
            "evd-vuln-0001", status="rejected",
            created_at="2026-12-20T11:30:00+00:00")
        result = self._assess(basis=BASIS)
        self.assertEqual(
            (self._item(result, "evd-vuln-0001")["status"],
             self._item(result, "evd-vuln-0001")["source"],
             self._item(result, "evd-vuln-0001")["verifiedAt"],
             self._item(result, "evd-vuln-0001")["attemptId"]),
            ("rejected", "external", None, op_id))
        self.assertEqual(self._item(result, "evd-sbom-0001")["status"],
                         "verified")
        self.assertEqual(result["evidence"]["counts"],
                         self._counts(verified=1, rejected=1))
        self.assertEqual(result["evidence"]["verifiedCount"], 1)
        self.assertEqual(result["evidence"]["latestObservedAt"],
                         "2026-12-20T10:30:00.000Z")
        self.assertEqual(result["evidence"]["latestVerifiedObservedAt"],
                         "2026-12-20T10:00:00.000Z")
        self.assertEqual(result["members"]["memberCount"], 2)
        self.assertEqual(result["members"]["verifiedCount"], 2)
        member_items = {
            item["evidenceId"]: item for item in result["members"]["items"]}
        self.assertEqual(member_items["evd-vuln-0001"]["status"], "verified")
        self.assertEqual(result["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(result["manifests"]["sbom"]["currentness"], "current")
        self.assertEqual(result["manifests"]["sbom"]["source"], "single")
        self.assertEqual(result["gaps"]["evidence"]["vuln"], {
            "status": "rejected", "counts": self._counts(rejected=1),
            "nonVerifiedRefs": ["evd-vuln-0001"],
            "nonVerifiedTruncated": False,
        })

    def test_precise_verified_object_and_unavailable_basis_control(self) -> None:
        sbom_sha, _ = _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        vuln_sha, _ = _seed_evidence(
            self.conn, self.store, "evd-vuln-0001", predicate=VULN,
            observed_at="2026-12-20T10:30:00+00:00")
        members = [_member(sbom_sha, CDX), _member(vuln_sha, VULN)]
        raw, manifest_sha, set_digest = _bundle([members[0]])
        op_id = "att-precise-0001"
        object_sha = hashlib.sha256(raw).hexdigest()
        result = self._precise_result(
            "verified", set_digest=set_digest, object_sha=object_sha,
            manifest_sha=manifest_sha, basis=BASIS)
        self._attest(op_id, result=result, finished_at="2026-12-20T11:10:00+00:00")
        _insert_signed_object(
            self.conn, self.store, raw, manifest_sha=manifest_sha,
            set_digest=set_digest, created_by_operation=op_id,
            created_at="2026-12-20T10:55:00+00:00")
        assessed = self._assess(basis=BASIS)
        self.assertEqual(assessed["manifests"]["sbom"], {
            "status": "verified", "currentness": "current", "reason": None,
            "source": "precise", "attemptId": op_id,
            "verifiedAt": "2026-12-20T10:55:00.000Z",
        })
        self.assertEqual(assessed["evidence"]["counts"],
                         self._counts(unverified=2))
        self.assertEqual(assessed["evidence"]["verifiedCount"], 0)
        self.assertEqual(assessed["members"]["verifiedCount"], 0)
        self.assertTrue(assessed["observations"]["complete"])
        unavailable = self._assess(basis=None)
        self.assertEqual(
            (unavailable["manifests"]["sbom"]["status"],
             unavailable["manifests"]["sbom"]["currentness"],
             unavailable["manifests"]["sbom"]["reason"],
             unavailable["manifests"]["sbom"]["verifiedAt"]),
            ("unknown", "unknown", "basis_unavailable", None))
        self.assertEqual(unavailable["gaps"]["manifests"]["sbom"], {
            "status": "unknown", "reason": "basis_unavailable"})

    def test_precise_rejected_needs_no_object(self) -> None:
        sha, _ = _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        _raw, _manifest_sha, set_digest = _bundle([_member(sha, CDX)])
        op_id = "att-precise-rej"
        self._attest(op_id, status="failed", result=self._precise_result(
            "rejected", set_digest=set_digest, basis=BASIS))
        result = self._assess(basis=BASIS)
        self.assertEqual(result["manifests"]["sbom"], {
            "status": "rejected", "currentness": "current", "reason": None,
            "source": "precise", "attemptId": op_id, "verifiedAt": None,
        })
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "rejected", "reason": None})

    def test_precise_execution_error_needs_no_object(self) -> None:
        sha, _ = _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        _raw, _manifest_sha, set_digest = _bundle([_member(sha, CDX)])
        op_id = "att-precise-err"
        self._attest(op_id, status="failed", result=self._precise_result(
            "execution_error", set_digest=set_digest, basis=BASIS))
        result = self._assess(basis=BASIS)
        self.assertEqual(result["manifests"]["sbom"], {
            "status": "execution_error", "currentness": "current",
            "reason": None, "source": "precise", "attemptId": op_id,
            "verifiedAt": None,
        })
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "execution_error", "reason": None})

    def test_precise_indeterminate_ownership_and_basis_priority(self) -> None:
        _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        op_id = "att-precise-ind"
        self._attest(op_id, result=self._precise_result("verified"))
        result = self._assess(basis=BASIS)
        self.assertEqual(
            (result["manifests"]["sbom"]["status"], result["manifests"]["sbom"]["currentness"],
             result["manifests"]["sbom"]["reason"], result["manifests"]["sbom"]["verifiedAt"]),
            ("unknown", "unknown", "ownership_indeterminate", None))
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "unknown", "reason": "ownership_indeterminate"})
        basis_off = self._assess(basis=None)
        self.assertEqual(
            (basis_off["manifests"]["sbom"]["status"],
             basis_off["manifests"]["sbom"]["currentness"],
             basis_off["manifests"]["sbom"]["reason"]),
            ("unknown", "unknown", "basis_unavailable"))
        self.assertEqual(basis_off["gaps"]["manifests"]["sbom"], {
            "status": "unknown", "reason": "basis_unavailable"})

    def test_precise_complete_noncurrent_basis_is_stale(self) -> None:
        sha, _ = _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        _raw, manifest_sha, set_digest = _bundle([_member(sha, CDX)])
        old_basis = dict(BASIS)
        old_basis["signerId"] = "old-signer"
        self._attest("att-precise-old", result=self._precise_result(
            "verified", set_digest=set_digest, manifest_sha=manifest_sha,
            basis=old_basis))
        result = self._assess(basis=BASIS)
        self.assertEqual(
            (result["manifests"]["sbom"]["status"], result["manifests"]["sbom"]["currentness"],
             result["manifests"]["sbom"]["reason"], result["manifests"]["sbom"]["verifiedAt"]),
            ("not_covered", "stale", None, None))
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "stale", "reason": None})

    def test_legacy_snapshot_does_not_populate_assessment(self) -> None:
        self._attest(
            "att-legacy-0001", result={"manifestStatus": "verified", "batch": True},
            legacy=True)
        result = self._assess(basis=BASIS)
        self.assertEqual(result["manifests"]["sbom"], {
            "status": "missing", "currentness": "not_applicable",
            "reason": "manifest_missing", "source": "none",
            "attemptId": None, "verifiedAt": None,
        })
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "missing", "reason": "manifest_missing"})
        self.assertEqual(result["legacy"], {
            "fixedPolicyPresent": False, "batchPresent": False,
            "legacyHistoryOnly": None, "summaryRef": None,
        })
        self.assertEqual(result["evidence"]["counts"], self._counts())

    def test_empty_origin_and_upstream_vendor_gap_controls(self) -> None:
        result = self._assess(basis=BASIS)
        self.assertEqual(result["artifactId"], ARTIFACT_ID)
        self.assertEqual(result["repositoryUri"], REPOSITORY)
        self.assertEqual(result["evaluatedAt"], EVALUATED_AT)
        self.assertEqual(result["scope"], {"status": "active"})
        self.assertEqual(result["evidence"]["candidateCount"], 0)
        self.assertEqual(result["evidence"]["counts"], self._counts())
        self.assertEqual(result["evidence"]["items"], [])
        self.assertIsNone(result["evidence"]["latestObservedAt"])
        self.assertIsNone(result["evidence"]["latestVerifiedObservedAt"])
        self.assertEqual(result["origins"], {
            "status": "missing", "groupCount": 0,
            "truncated": False, "items": [],
        })
        self.assertEqual(result["gaps"]["upstream"], {
            "status": "not_applicable", "reason": "not_configured"})
        self.assertEqual(result["gaps"]["vendor"], {"status": "not_applicable"})
        self.assertEqual(result["gaps"]["manifests"]["sbom"], {
            "status": "missing", "reason": "manifest_missing"})
        for predicate in ("sbom", "vuln"):
            self.assertEqual(result["gaps"]["evidence"][predicate], {
                "status": "missing", "counts": self._counts(),
                "nonVerifiedRefs": [], "nonVerifiedTruncated": False,
            })
        no_selector = self._assess(
            basis=BASIS, upstream_configured=True, selector_matches=False,
            vendor_configured=True)
        self.assertEqual(no_selector["gaps"]["upstream"], {
            "status": "not_applicable", "reason": "no_allowed_selector"})
        self.assertEqual(no_selector["gaps"]["vendor"], {"status": "missing"})
        no_source = self._assess(
            basis=BASIS, upstream_configured=True, selector_matches=True,
            vendor_configured=True)
        self.assertEqual(no_source["gaps"]["upstream"], {
            "status": "missing", "reason": "no_source"})


if __name__ == "__main__":
    unittest.main()
