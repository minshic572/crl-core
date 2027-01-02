from __future__ import annotations

import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from crl import database
from crl.api import create_server
from crl.evidence_level import compute_evidence_level, compute_evidence_snapshot
from crl.object_store import ObjectStore
from tests import test_assessment_core as core
from tests.test_api import TestConfig

ARTIFACT_ID = core.ARTIFACT_ID
REPOSITORY = core.REPOSITORY
DIGEST_HEX = core.DIGEST_HEX
DIGEST = core.DIGEST
BASIS = core.BASIS
CDX = core.CDX
VULN = core.VULN


class EvidenceLevelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.objects_dir = os.path.join(self.tmp.name, "objects")
        self.store = ObjectStore(self.objects_dir)
        self.conn = database.connect(self.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app','2026-12-20T09:00:00+00:00')"
        )
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (ARTIFACT_ID, REPOSITORY, DIGEST_HEX),
        )
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-scope','sync-repository-selection','ociRepository',"
            "?, ?, '{}','test','scope-key','succeeded',"
            "'2026-12-20T09:00:00+00:00','2026-12-20T09:00:00+00:00',"
            "'2026-12-20T09:00:00+00:00')",
            (REPOSITORY, ARTIFACT_ID),
        )
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id, status) "
            "VALUES (?, 'oci.default', 'app', "
            "'2026-12-20T09:00:00+00:00', 'op-scope', 'active')",
            (REPOSITORY,),
        )
        self.conn.commit()

    def _level(self, **kwargs: object) -> str:
        kwargs.setdefault("basis", BASIS)
        kwargs.setdefault("store", self.store)
        return compute_evidence_level(
            self.conn, ARTIFACT_ID, **kwargs
        )

    def _snapshot(self, **kwargs: object) -> dict:
        kwargs.setdefault("basis", BASIS)
        kwargs.setdefault("store", self.store)
        return compute_evidence_snapshot(self.conn, ARTIFACT_ID, **kwargs)

    def _add_path(
        self,
        path_type: str,
        *,
        path_id: str,
        status: str = "verified",
        active: int = 1,
    ) -> None:
        if path_type == "platform-built":
            self.conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
                "request_json, requested_by, idempotency_key, status, created_at, "
                "queued_at, updated_at) VALUES (?, 'trusted-build', 'sourceRevision', "
                "'https://git.example/repo', '{}', 'test', ?, 'succeeded', 't','t','t')",
                ("build-" + path_id, "key-" + path_id))
            self.conn.execute(
                "INSERT INTO source_artifact_links (id, source_repository_uri, commit_sha, "
                "artifact_id, artifact_repository_uri, digest_hex, link_source, link_status, "
                "created_by_operation_id, observed_at, last_seen_at) VALUES "
                "(?, 'https://git.example/repo', ?, ?, ?, ?, 'trusted-build-result', "
                "'verified', ?, 't','t')",
                ("src-" + path_id, "a" * 40, ARTIFACT_ID, REPOSITORY, DIGEST_HEX,
                 "build-" + path_id))
        self.conn.execute(
            "INSERT INTO artifact_origin_paths (id, artifact_id, path_type, "
            "status, source_record_id, reference_json, active, "
            "first_verified_at, last_verified_at, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, '{}', ?, "
            "'2026-12-20T11:00:00+00:00', '2026-12-20T11:00:00+00:00', "
            "'2026-12-20T11:00:00+00:00')",
            (path_id, ARTIFACT_ID, path_type, status, "src-" + path_id, active),
        )
        self.conn.commit()

    def _add_fixed_policy(self) -> None:
        self.conn.execute(
            "INSERT INTO verification_records (id, artifact_id, verifier_id, "
            "verifier_url_origin, trust_policy_digest, verification_kind, "
            "trust_anchor_digest, status, verified_at, details_json) "
            "VALUES ('fp-1', ?, 'crl-verifier', 'http://verifier.example:8091', "
            "'p', 'fixed-policy', 'p', 'verified', "
            "'2026-12-20T11:00:00+00:00', '{}')",
            (ARTIFACT_ID,),
        )
        self.conn.commit()

    def _seed_evidence(self, evidence_id: str, predicate: str,
                       observed_at: str) -> str:
        sha, _envelope = core._seed_evidence(
            self.conn, self.store, evidence_id, predicate=predicate,
            observed_at=observed_at,
        )
        return sha

    def _seed_current_chain(self, *, verify_all: bool = True) -> dict:
        sbom_sha = self._seed_evidence(
            "evd-sbom-0001", CDX, "2026-12-20T10:00:00+00:00")
        vuln_sha = self._seed_evidence(
            "evd-vuln-0001", VULN, "2026-12-20T10:30:00+00:00")
        sbom = core._member(sbom_sha, CDX)
        vuln = core._member(vuln_sha, VULN)
        members = [sbom, vuln]
        raw, manifest_sha, set_digest = core._bundle([sbom])
        meta_sbom = core._metadata(raw, manifest_sha, set_digest, "req-1")
        op_sbom = "att-sbom-0001"
        core._insert_verify_operation(
            self.conn, op_sbom, "evd-sbom-0001", sbom_sha, meta_sbom,
            set_digest, created_at="2026-12-20T10:59:00+00:00",
            finished_at="2026-12-20T11:00:00+00:00",
        )
        obj_sbom = core._insert_signed_object(
            self.conn, self.store, raw, manifest_sha=manifest_sha,
            set_digest=set_digest, created_by_operation=op_sbom,
            created_at="2026-12-20T10:59:00+00:00",
        )
        core._insert_record(
            self.conn, evidence_id="evd-sbom-0001", operation_id=op_sbom,
            member=sbom, object_sha=obj_sbom, manifest_sha=manifest_sha,
            set_digest=set_digest, verified_at="2026-12-20T11:00:00+00:00",
            created_at="2026-12-20T11:00:00+00:00",
        )
        if verify_all:
            raw_vuln, manifest_sha, set_digest = core._bundle([vuln])
            meta_vuln = core._metadata(
                raw_vuln, manifest_sha, set_digest, "req-2")
            op_vuln = "att-vuln-0001"
            core._insert_verify_operation(
                self.conn, op_vuln, "evd-vuln-0001", vuln_sha, meta_vuln,
                set_digest, created_at="2026-12-20T11:04:00+00:00",
                finished_at="2026-12-20T11:05:00+00:00",
            )
            obj_vuln = core._insert_signed_object(
                self.conn, self.store, raw_vuln, manifest_sha=manifest_sha,
                set_digest=set_digest, created_by_operation=op_vuln,
                created_at="2026-12-20T11:04:00+00:00",
            )
            core._insert_record(
                self.conn, evidence_id="evd-vuln-0001", operation_id=op_vuln,
                member=vuln, object_sha=obj_vuln, manifest_sha=manifest_sha,
                set_digest=set_digest,
                verified_at="2026-12-20T11:05:00+00:00",
                created_at="2026-12-20T11:05:00+00:00",
            )
        self.conn.commit()
        return {
            "members": members,
            "raw": raw,
            "manifest_sha": manifest_sha,
            "set_digest": set_digest,
            "sbom_sha": sbom_sha,
            "vuln_sha": vuln_sha,
        }

    def _object_path(self, object_sha: str) -> Path:
        root = Path(self.objects_dir)
        for path in root.rglob("*"):
            if path.is_file() and hashlib.sha256(
                path.read_bytes()
            ).hexdigest() == object_sha:
                return path
        self.fail("stored object file not found")

    def test_recognized_report_does_not_expand_base_manifest(self) -> None:
        from crl import assessment, dsse_parser, evidence_types, validation
        from crl import per_evidence_verification as pev
        from crl.api_presentation import _predicate_short_name
        from crl.operations import crl_observation_manifest as manifest

        self._seed_current_chain()
        self._add_path("platform-built", path_id="platform-1")
        self.conn.commit()

        def detail():
            return assessment.assess(
                self.db_path, self.store, ARTIFACT_ID, core.EVALUATED_AT,
                basis=BASIS)

        before = detail()
        self.assertEqual(before["members"]["verifiedCount"], 2)
        self.assertEqual(self._level(), "L3")
        extra = "https://example.org/app-analysis/v1"
        labels = {**evidence_types.PREDICATE_LABELS, extra: "Application analysis"}
        with patch.object(evidence_types, "PREDICATE_LABELS", labels), patch.object(
                validation, "VALID_PREDICATE_TYPES", validation.VALID_PREDICATE_TYPES | {extra}):
            self.assertEqual(validation.validate_predicate_type(extra), extra)
            self.assertFalse(dsse_parser.is_known_predicate(extra))
            self.assertEqual(_predicate_short_name(extra), "Application analysis")
            self._seed_evidence("evd-app-0001", extra, "2026-12-20T11:30:00+00:00")
            self.conn.commit()
            items, error, failures = manifest.select_crl_observation_evidence(
                self.conn, self.store, artifact_id=ARTIFACT_ID,
                repository_uri=REPOSITORY, digest_hex=DIGEST_HEX)
            self.assertIsNone(error)
            self.assertEqual(failures, [])
            self.assertEqual([item.predicate_type for item in items], sorted([CDX, VULN]))
            self.assertEqual(
                manifest.compute_crl_observation_evidence_set_sha256(
                    ARTIFACT_ID, REPOSITORY, DIGEST_HEX, items),
                "90acc06f2d8143c6e42a303d4386d9905f1bc9046d85306749e82c0342557b9f")
            self.assertEqual(
                pev.compute_set_digest_v1(pev.crl_observation_members(
                    self.conn, ARTIFACT_ID)),
                "55e7acc11e375c7a15f49e8a4505794a8d4683cfeec3c965eedeb25d89501a63")
            self.assertNotIn(extra, pev.SUPPORTED_PREDICATES)
            self.assertEqual(detail(), before)
            self.assertEqual(self._level(), "L3")
            self.assertEqual(self.conn.execute(
                "SELECT COUNT(*) FROM evidence_verification_records "
                "WHERE evidence_id = ?", ("evd-app-0001",)).fetchone()[0], 0)

    def test_application_updates_leave_verified_base_at_l3(self) -> None:
        from crl.assessment.facts import load_facts
        from crl.assessment.state import evaluate, evaluate_artifact
        from crl.evidence_types import APPLICATION_OBSERVATION_PREDICATES

        self._seed_current_chain()
        self._add_path("platform-built", path_id="platform-1")
        self.conn.commit()

        def snapshot():
            return load_facts(self.db_path, self.store, ARTIFACT_ID,
                              tuple(BASIS.values()), False, False, False)

        initial = snapshot()
        with self.assertRaisesRegex(ValueError, "invalid_observation_group"):
            evaluate(initial, observation_group="typo")
        base = evaluate_artifact(initial)
        self.assertEqual(self._level(), "L3")
        self.assertEqual(evaluate(initial, observation_group="application")["members"], [])
        predicate, = APPLICATION_OBSERVATION_PREDICATES
        for index in (1, 2):
            eid = f"evd-app-{index}"
            self._seed_evidence(eid, predicate, f"2026-12-20T11:3{index}:00+00:00")
            self.conn.commit()
            current = snapshot()
            app = evaluate(current, observation_group="application")
            self.assertEqual([m["evidenceId"] for m in app["members"]], [eid])
            self.assertEqual(app["manifest"]["status"], "missing")
            after = evaluate_artifact(current)
            for projection in (after, base):
                projection["manifests"].pop("application", None)
            self.assertEqual(after, base)
            self.assertEqual(self._level(), "L3")

    def test_l0_l1_l2_remain_unchanged_and_current_chain_reaches_l3(self) -> None:
        self.assertEqual(self._level(), "L0")
        self.assertEqual(self._snapshot()["evidenceLevel"], "L0")
        self._seed_current_chain()
        self.assertEqual(self._level(), "L1")
        self._add_path("vendor-signed", path_id="vendor-1")
        self.assertEqual(self._level(), "L2")
        self.conn.execute("DELETE FROM artifact_origin_paths")
        self._add_path("upstream-mirrored", path_id="upstream-1")
        self.assertEqual(self._level(), "L2")
        self.conn.execute("DELETE FROM artifact_origin_paths")
        self._add_path("platform-built", path_id="platform-1")
        self.conn.commit()
        self.assertEqual(self._level(), "L3")
        snapshot = self._snapshot()
        self.assertEqual(snapshot["evidenceLevel"], "L3")
        self.assertIs(snapshot["promotionAllowed"], False)
        count = self.conn.execute(
            "SELECT COUNT(*) FROM verification_records "
            "WHERE artifact_id = ? AND verification_kind = 'fixed-policy'",
            (ARTIFACT_ID,),
        ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_platform_path_requires_bound_verified_source(self):
        self._seed_current_chain()
        self._add_path("platform-built", path_id="trusted")
        self.assertEqual(self._level(), "L3")
        self.conn.execute("UPDATE source_artifact_links SET link_status='rejected'")
        self.assertEqual(self._level(), "L1")
        self.conn.execute("UPDATE artifact_origin_paths SET source_record_id='missing'")
        self.assertEqual(self._level(), "L1")

    def test_old_fixed_policy_cannot_reach_l3(self) -> None:
        self._seed_evidence(
            "evd-sbom-0001", CDX, "2026-12-20T10:00:00+00:00")
        self._seed_evidence(
            "evd-vuln-0001", VULN, "2026-12-20T10:30:00+00:00")
        self._add_path("platform-built", path_id="platform-1")
        self._add_fixed_policy()
        self.assertEqual(self._level(), "L1")
        self.assertEqual(self._snapshot()["evidenceLevel"], "L1")

    def test_vendor_path_never_reaches_l3_with_complete_current_chain(self) -> None:
        self._seed_current_chain()
        self._add_path("vendor-signed", path_id="vendor-1")
        self.assertEqual(self._level(), "L2")

    def test_inactive_or_unverified_platform_path_cannot_reach_l3(self) -> None:
        self._seed_current_chain()
        self._add_path(
            "platform-built", path_id="platform-1", active=0)
        self.assertEqual(self._level(), "L1")
        self.conn.execute(
            "UPDATE artifact_origin_paths SET active = 1, "
            "status = 'not_verified' WHERE id = 'platform-1'")
        self.conn.commit()
        self.assertEqual(self._level(), "L1")

    def test_incomplete_observation_object_blocks_l3(self) -> None:
        info = self._seed_current_chain()
        self._add_path("platform-built", path_id="platform-1")
        vuln_row = self.conn.execute(
            "SELECT envelope_sha256 FROM evidence_records WHERE id = ?",
            ("evd-vuln-0001",),
        ).fetchone()
        self._object_path(vuln_row["envelope_sha256"]).unlink()
        self.assertEqual(self._level(), "L1")

    def test_partial_member_verification_blocks_l3(self) -> None:
        self._seed_current_chain(verify_all=False)
        self._add_path("platform-built", path_id="platform-1")
        self.assertEqual(self._level(), "L1")

    def test_stale_manifest_blocks_l3(self) -> None:
        self._seed_current_chain()
        self._add_path("platform-built", path_id="platform-1")
        self.assertEqual(self._level(), "L3")
        self._seed_evidence(
            "evd-sbom-0002", CDX, "2026-12-20T12:00:00+00:00")
        self.conn.commit()
        self.assertEqual(self._level(), "L1")

    def test_unavailable_basis_or_store_fails_closed(self) -> None:
        self._seed_current_chain()
        self._add_path("platform-built", path_id="platform-1")
        self.assertEqual(self._level(basis=None), "L1")
        partial = dict(BASIS)
        partial["signerId"] = None
        self.assertEqual(self._level(basis=partial), "L1")
        self.assertEqual(self._level(store=None), "L1")
        self.assertEqual(self._snapshot(basis=None)["evidenceLevel"], "L1")

    def test_legacy_batch_attestation_is_not_current_l3_evidence(self) -> None:
        sbom_sha = self._seed_evidence(
            "evd-sbom-0001", CDX, "2026-12-20T10:00:00+00:00")
        vuln_sha = self._seed_evidence(
            "evd-vuln-0001", VULN, "2026-12-20T10:30:00+00:00")
        _raw, _manifest_sha, set_digest = core._bundle([
            core._member(sbom_sha, CDX), core._member(vuln_sha, VULN)])
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, created_at, queued_at, "
            "started_at, finished_at, updated_at, result_json) "
            "VALUES ('att-legacy-0001', 'attest-crl-observation', "
            "'ociArtifact', ?, ?, ?, ?, 'test', 'key-legacy', 'succeeded', 1, "
            "'2026-12-20T10:50:00+00:00', '2026-12-20T10:50:00+00:00', "
            "'2026-12-20T10:50:00+00:00', '2026-12-20T11:10:00+00:00', "
            "'2026-12-20T11:10:00+00:00', ?)",
            (
                REPOSITORY,
                DIGEST,
                ARTIFACT_ID,
                json.dumps({
                    "operationType": "attest-crl-observation",
                    "target": {
                        "kind": "ociArtifact",
                        "artifactId": ARTIFACT_ID,
                        "repositoryUri": REPOSITORY,
                        "digest": DIGEST,
                    },
                    "manifestSnapshot": {
                        "setDigest": set_digest,
                        "setDigestVersion": "v1",
                    },
                }, sort_keys=True),
                json.dumps({"manifestStatus": "verified"}, sort_keys=True),
            ),
        )
        self.conn.commit()
        self._add_path("platform-built", path_id="platform-1")
        self.assertEqual(self._level(), "L1")

    def test_precise_manifest_verified_without_member_verification_is_not_l3(
        self,
    ) -> None:
        sbom_sha = self._seed_evidence(
            "evd-sbom-0001", CDX, "2026-12-20T10:00:00+00:00")
        vuln_sha = self._seed_evidence(
            "evd-vuln-0001", VULN, "2026-12-20T10:30:00+00:00")
        raw, manifest_sha, set_digest = core._bundle([
            core._member(sbom_sha, CDX), core._member(vuln_sha, VULN)])
        op_id = "att-precise-0001"
        object_sha = hashlib.sha256(raw).hexdigest()
        result = {
            "preciseAttestation": True,
            "manifestStatus": "verified",
            "setDigest": set_digest,
            "setDigestVersion": "v1",
            "signatureObjectSha256": object_sha,
            "manifestSha256": manifest_sha,
            **BASIS,
        }
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, created_at, queued_at, "
            "started_at, finished_at, updated_at, result_json) "
            "VALUES (?, 'attest-crl-observation', 'ociArtifact', ?, ?, ?, ?, "
            "'test', ?, 'succeeded', 1, '2026-12-20T10:50:00+00:00', "
            "'2026-12-20T10:50:00+00:00', '2026-12-20T10:50:00+00:00', "
            "'2026-12-20T11:10:00+00:00', '2026-12-20T11:10:00+00:00', ?)",
            (
                op_id,
                REPOSITORY,
                DIGEST,
                ARTIFACT_ID,
                json.dumps({
                    "operationType": "attest-crl-observation",
                    "target": {
                        "kind": "ociArtifact",
                        "artifactId": ARTIFACT_ID,
                        "repositoryUri": REPOSITORY,
                        "digest": DIGEST,
                    },
                }, sort_keys=True),
                "key-" + op_id,
                json.dumps(result, sort_keys=True),
            ),
        )
        core._insert_signed_object(
            self.conn, self.store, raw, manifest_sha=manifest_sha,
            set_digest=set_digest, created_by_operation=op_id,
            created_at="2026-12-20T10:55:00+00:00",
        )
        self.conn.commit()
        self._add_path("platform-built", path_id="platform-1")
        self.assertEqual(self._level(), "L1")

    def test_artifact_http_list_and_detail_report_current_l3(self) -> None:
        self._seed_current_chain()
        self._add_path("platform-built", path_id="platform-1")
        config = TestConfig(self.tmp.name)
        config.expected_precise_policy_digest = BASIS["precisePolicyDigest"]
        config.expected_signer_id = BASIS["signerId"]
        config.expected_public_key_sha256 = BASIS["publicKeySha256"]
        config.expected_trust_anchor_digest = BASIS["trustAnchorDigest"]
        config.ops_enabled = False
        config.ops_allowed_operation_types = ()
        config.trusted_vendors = ()
        config.trusted_upstreams = ()
        config.user_declared_upstreams_enabled = False
        config.local_registry_origin_for_repository = lambda _uri: None
        config.trusted_upstream_options_for_repository = lambda _uri: ()
        with create_server(config, self.db_path) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.05,))
            thread.start()
            try:
                with closing(http.client.HTTPConnection(
                    *server.server_address, timeout=10,
                )) as client:
                    client.request("GET", "/api/v1/artifacts")
                    response = client.getresponse()
                    body = json.loads(response.read())
                    self.assertEqual(response.status, 200)
                    self.assertEqual(
                        body["artifacts"][0]["evidenceLevel"], "L3")
                    client.request(
                        "GET", f"/api/v1/artifacts/{ARTIFACT_ID}")
                    response = client.getresponse()
                    body = json.loads(response.read())
                    self.assertEqual(response.status, 200)
                    self.assertEqual(body["evidenceLevel"], "L3")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
