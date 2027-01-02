from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import http.client
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crl import api as crl_api
from crl import database
from crl import per_evidence_verification as pev
from crl.object_store import ObjectStore, clean_orphans, referenced_sha256
from crl.operation_eligibility import compute_artifact_eligibility
from crl.scope_repositories import record_managed_repositories
from crl.shared import stable_id
from crl.worker import Worker

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ROOT / "trust-services"
EXAMPLE = SERVICES / "trust-example"
REPOSITORY = "oci://harbor.crl:5080/team/r"
DIGEST_HEX = "a" * 64
ARTIFACT_ID = "art-" + hashlib.sha256(
    f"{REPOSITORY}:sha256:{DIGEST_HEX}".encode()).hexdigest()
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
TS = "2026-01-01T00:00:00+00:00"
TS_LATE = "2026-01-01T00:00:10+00:00"
ADMIN_TOKEN = "phase5-admin-token"
SIGNER_TOKEN = "phase5-signer-token"
VERIFIER_TOKEN = "phase5-verifier-token"
COSIGN_PASSWORD = "PHASE5_KEY_PASSWORD_MARKER"
SIGNER_ID = "phase5-signer"
TRUST_ANCHOR = "b" * 64
NODE = os.environ.get("CRL_NODE", "node")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _generate_key(prefix: Path) -> tuple[Path, Path]:
    env = dict(os.environ)
    env["COSIGN_PASSWORD"] = COSIGN_PASSWORD
    subprocess.run(
        ["cosign", "generate-key-pair", "--output-key-prefix", str(prefix)],
        env=env, check=True, capture_output=True, text=True, timeout=60)
    return Path(str(prefix) + ".key"), Path(str(prefix) + ".pub")


def _spki_sha256(public_key: Path) -> str:
    result = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(public_key),
         "-outform", "DER"],
        check=True, capture_output=True, timeout=30)
    return hashlib.sha256(result.stdout).hexdigest()


def _statement_bytes(tag: str, predicate: str = CDX) -> bytes:
    return json.dumps(
        {"predicateType": predicate, "tag": tag, "subject": [{"name": "harbor.crl:5080/team/r"}]},
        sort_keys=True, separators=(",", ":")).encode("utf-8")


def _seed_scope(conn, *, artifact_id: str = ARTIFACT_ID) -> None:
    request = {
        "operationType": "sync-repository-selection",
        "target": {"kind": "ociRepository", "uri": "selection"},
        "request": {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{
                "repository": "team/r",
                "tags": ["latest"],
                "digests": [],
                "application": "app",
            }],
        },
    }
    conn.execute(
        "INSERT OR IGNORE INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, attempt_count, max_attempts, created_at, "
        "queued_at, updated_at) VALUES ('op-scope', "
        "'sync-repository-selection', 'ociRepository', 'selection', NULL, "
        "NULL, ?, 'fixture', 'scope-key', 'succeeded', 1, 1, ?, ?, ?)",
        (json.dumps(request, sort_keys=True), TS, TS, TS))
    record_managed_repositories(
        conn, adapter_id="oci.default", entries=[(REPOSITORY, "app")],
        source_operation_id="op-scope", managed_at=TS)


def _insert_observation(
    conn, store: ObjectStore, evidence_id: str, predicate: str,
    tag: str, *, observed_at: str = TS,
) -> str:
    raw = _statement_bytes(tag, predicate)
    sha = _sha256(raw)
    store.put(raw, sha)
    conn.execute(
        "INSERT INTO evidence_records (id, artifact_id, application_id, "
        "subject_kind, subject_uri, subject_digest_algorithm, "
        "subject_digest_hex, predicate_type, producer_id, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, "
        "summary_json) VALUES (?, ?, 'app', 'ociArtifact', ?, 'sha256', ?, "
        "?, 'crl-observation', 'crl_observation', ?, ?, ?, ?, ?, ?, "
        "'application/json', ?, ?, 'discovered_unverified', '{}')",
        (evidence_id, ARTIFACT_ID, REPOSITORY, DIGEST_HEX, predicate, sha,
         len(raw), "objects://sha256/" + sha, sha, len(raw),
         "objects://sha256/" + sha, observed_at, observed_at))
    return sha


def _seed_complete_observations(conn, store: ObjectStore) -> tuple[str, str]:
    sha_x = _insert_observation(conn, store, "ev-cdx", CDX, "cdx-1")
    sha_y = _insert_observation(conn, store, "ev-vuln", VULN, "vuln-1")
    return sha_x, sha_y


class Phase5AttestationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._trust_tmp = tempfile.TemporaryDirectory(
            prefix="crl-phase5-trust-")
        temp = Path(cls._trust_tmp.name)
        cls.private_key, cls.public_key = _generate_key(temp / "cosign")
        cls.other_private_key, cls.other_public_key = _generate_key(
            temp / "other")
        cls.public_key_sha = _spki_sha256(cls.public_key)
        cls.other_public_key_sha = _spki_sha256(cls.other_public_key)
        legacy_policy = json.loads(
            (EXAMPLE / "trust-policy.example.json").read_text(
                encoding="utf-8"))
        legacy_policy["publicKeyPath"] = str(cls.public_key)
        cls.legacy_policy_path = temp / "legacy-policy.json"
        cls.legacy_policy_path.write_text(
            json.dumps(legacy_policy), encoding="utf-8")
        precise_policy = {
            "publicKeyPath": str(cls.public_key),
            "signerId": SIGNER_ID,
            "publicKeySha256": cls.public_key_sha,
            "trustAnchorDigest": TRUST_ANCHOR,
            "allowedImagePrefixes": ["harbor.crl:5080/"],
            "requiredAttestations": [],
        }
        cls.precise_policy_path = temp / "precise-policy.json"
        cls.precise_policy_path.write_text(
            json.dumps(precise_policy, sort_keys=True), encoding="utf-8")
        cls.state_db = temp / "signer-state.db"
        cls.policy_bytes = cls.precise_policy_path.read_bytes()
        cls.basis = {
            "precisePolicyDigest":
                "sha256:" + _sha256(cls.policy_bytes),
            "signerId": SIGNER_ID,
            "publicKeySha256": cls.public_key_sha,
            "trustAnchorDigest": TRUST_ANCHOR,
        }
        cls.env = mock.patch.dict(os.environ, {
            "SIGNER_TOKEN": SIGNER_TOKEN,
            "COSIGN_PRIVATE_KEY_PATH": str(cls.private_key),
            "ALLOWED_IMAGE_PREFIX": "harbor.crl:5080/",
            "SIGNER_PRECISE_MODE": "1",
            "SIGNER_STATE_DB": str(cls.state_db),
            "COSIGN_PASSWORD": COSIGN_PASSWORD,
            "VERIFIER_TOKEN": VERIFIER_TOKEN,
            "TRUST_POLICY_PATH": str(cls.legacy_policy_path),
            "PRECISE_POLICY_PATH": str(cls.precise_policy_path),
        }, clear=False)
        cls.env.start()
        cls.signer_mod = _load_module(
            "phase5_signer_service", SERVICES / "signer_service.py")
        cls.verifier_mod = _load_module(
            "phase5_verifier_service", SERVICES / "verifier_service.py")
        cls.signer_calls: list[tuple[str, str]] = []
        cls.verifier_calls: list[tuple[str, str]] = []
        cls._lock = threading.Lock()

        def recorder(log_name, base):
            log = getattr(cls, log_name)

            def record(method, path):
                with cls._lock:
                    log.append((method, path))

            return log, record

        signer_log, signer_record = recorder("signer_calls", None)

        class SignerHandler(cls.signer_mod.SignerHandler):
            def do_POST(self):
                signer_record("POST", self.path)
                return super().do_POST()

            def do_GET(self):
                signer_record("GET", self.path)
                return super().do_GET()

        verifier_log, verifier_record = recorder("verifier_calls", None)

        class VerifierHandler(cls.verifier_mod.VerifierHandler):
            def do_POST(self):
                verifier_record("POST", self.path)
                return super().do_POST()

            def do_GET(self):
                verifier_record("GET", self.path)
                return super().do_GET()

        cls.signer_server = ThreadingHTTPServer(
            ("127.0.0.1", 0), SignerHandler)
        cls.verifier_server = ThreadingHTTPServer(
            ("127.0.0.1", 0), VerifierHandler)
        cls.signer_thread = threading.Thread(
            target=cls.signer_server.serve_forever, daemon=True)
        cls.verifier_thread = threading.Thread(
            target=cls.verifier_server.serve_forever, daemon=True)
        cls.signer_thread.start()
        cls.verifier_thread.start()
        cls.signer_url = f"http://127.0.0.1:{cls.signer_server.server_port}"
        cls.verifier_url = (
            f"http://127.0.0.1:{cls.verifier_server.server_port}")

    @classmethod
    def tearDownClass(cls) -> None:
        for server, thread in (
                (cls.signer_server, cls.signer_thread),
                (cls.verifier_server, cls.verifier_thread)):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        try:
            cls.signer_mod._close_state()
        except Exception:
            pass
        cls.env.stop()
        cls._trust_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="crl-phase5-db-")
        self.addCleanup(self.tmp.cleanup)
        self.config = self._make_config(self.tmp.name)
        self.conn = database.connect(self.config.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app', 'app', 'app', ?)", (TS,))
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (ARTIFACT_ID, REPOSITORY, DIGEST_HEX))
        _seed_scope(self.conn)
        self.store = ObjectStore(self.config.objects_dir)
        self.seed_shas = _seed_complete_observations(
            self.conn, self.store)
        self.conn.commit()
        with self._lock:
            self.signer_calls.clear()
            self.verifier_calls.clear()

    def _make_config(self, data_dir: str, *, basis=None):
        from tests.test_api import TestConfig
        basis = dict(basis or self.basis)
        config = TestConfig(data_dir)
        config.admin_token = ADMIN_TOKEN
        config.signer_url = self.signer_url
        config.signer_token = SIGNER_TOKEN
        config.verifier_url = self.verifier_url
        config.verifier_token = VERIFIER_TOKEN
        config.ops_enabled = True
        config.ops_allowed_operation_types = [
            "generate-artifact-sbom", "scan-artifact-vulnerabilities",
            "attest-crl-observation", "verify-upstream",
            "verify-evidence",
        ]
        config.ops_operation_type_allowed = lambda _t: True
        config.ops_operation_secret_available = lambda _t: True
        config.ops_allow_tool_operations = False
        config.ops_signing_enabled = True
        config.ops_signing_allowed = lambda: True
        config.ops_crl_observation_attestation_allowed = lambda: True
        config.ops_signing_signer_id = basis["signerId"]
        config.ops_signing_timeout_seconds = 30
        config.ops_signing_max_request_bytes = 20 * 1024 * 1024
        config.ops_signing_max_response_bytes = 1 << 20
        config.ops_signing_require_verified_before_signing = True
        config.ops_observation_config_digest = lambda: "c" * 64
        config.ops_worker_id = "phase5-worker"
        config.ops_lease_seconds = 300
        config.ops_heartbeat_interval_seconds = 30
        config.ops_stale_running_after_seconds = 600
        config.ops_max_events_per_operation = 100
        config.ops_max_result_json_bytes = 65536
        config.ops_max_event_message_bytes = 2048
        config.ops_artifact_evidence_batches_max_active_child_operations = 1
        config.ops_refresh_crl_evidence_gate_open = lambda: False
        config.ops_artifact_evidence_batches_allowed = lambda: False
        config.evidence_oci_repositories = []
        config.trusted_upstreams = {}
        config.trusted_vendors = []
        config.user_declared_upstreams_enabled = False
        config.trusted_upstream_options_for_repository = lambda _uri: []
        config.local_registry_origin_for_repository = lambda _uri: None
        config.evidence_verifier_timeout_seconds = 30
        config.evidence_vendor_cosign_timeout_seconds = 30
        config.evidence_vendor_registry_authority = None
        config.evidence_max_manifest_bytes = 1 << 20
        config.evidence_harbor_registry = None
        config.request_timeout_seconds = 30
        config.sync_max_response_bytes = 1 << 20
        config.max_response_bytes = 1 << 20
        config.harbor_username = None
        config.harbor_password = None
        config.expected_precise_policy_digest = basis["precisePolicyDigest"]
        config.expected_signer_id = basis["signerId"]
        config.expected_public_key_sha256 = basis["publicKeySha256"]
        config.expected_trust_anchor_digest = basis["trustAnchorDigest"]
        return config

    def _worker(self) -> Worker:
        return Worker(self.config)

    def _insert_attest_operation(self, *, op_id: str | None = None):
        op_id = op_id or ("op-attest-" + stable_id(
            "x", f"{self.tmp.name}|{len(getattr(self, '_ops', []))}"))
        if not hasattr(self, "_ops"):
            self._ops = []
        self._ops.append(op_id)
        lease = "lease-" + op_id
        request = {
            "operationType": "attest-crl-observation",
            "target": {
                "kind": "ociArtifact",
                "artifactId": ARTIFACT_ID,
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + DIGEST_HEX,
            },
        }
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, max_attempts, worker_id, "
            "lease_token, lease_expires_at, created_at, queued_at, updated_at, "
            "started_at) VALUES (?, 'attest-crl-observation', 'ociArtifact', "
            "?, ?, ?, ?, 'test', ?, 'running', 1, 1, 'phase5-worker', ?, "
            "'2999-01-01T00:00:00+00:00', ?, ?, ?, ?)",
            (op_id, REPOSITORY, "sha256:" + DIGEST_HEX, ARTIFACT_ID,
             json.dumps(request, sort_keys=True), "key-" + op_id, lease,
             TS, TS, TS, TS))
        self.conn.commit()
        return {
            "id": op_id,
            "operation_type": "attest-crl-observation",
            "target_kind": "ociArtifact",
            "target_uri": REPOSITORY,
            "target_digest": "sha256:" + DIGEST_HEX,
            "target_id": ARTIFACT_ID,
            "lease_token": lease,
            "attempt_count": 1,
            "recovered": False,
        }

    def _operation(self, op_id: str):
        return self.conn.execute(
            "SELECT status, error_code, error_message, result_json, "
            "lease_token, request_json FROM operations WHERE id = ?",
            (op_id,)).fetchone()

    def _signed_rows(self):
        return self.conn.execute(
            "SELECT * FROM signed_manifest_objects ORDER BY created_at, id"
        ).fetchall()

    def _record_count(self, table: str) -> int:
        return self.conn.execute(
            f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]

    def _calls(self, log, method, path_exact):
        with self._lock:
            return [
                (m, p) for m, p in log
                if m == method and p == path_exact]

    def _start_api(self):
        crl_api._load_static_files()
        server = crl_api.create_server(self.config, self.config.db_path)
        thread = threading.Thread(
            target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self._stop_api, server, thread)
        return server.server_address[1]

    def _stop_api(self, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    def _http(self, port: int, method: str, path: str, body=None,
              headers=None):
        payload = None if body is None else json.dumps(body).encode("utf-8")
        hdrs = dict(headers or {})
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            response = conn.getresponse()
            raw = response.read()
            parsed = None
            ctype = response.getheader("Content-Type", "")
            if raw and "application/json" in ctype:
                parsed = json.loads(raw)
            return response.status, parsed, raw, dict(response.getheaders())
        finally:
            conn.close()

    def _api_get(self, port: int, path: str, *, token=ADMIN_TOKEN):
        headers = {}
        if token is not None:
            headers["X-CRL-Admin-Token"] = token
        return self._http(port, "GET", path, headers=headers)

    def _precise_manifest(self) -> dict:
        members = [
            pev.ManifestMember("crl-observation", CDX, self.seed_shas[0]),
            pev.ManifestMember("crl-observation", VULN, self.seed_shas[1]),
        ]
        manifest = {
            "schemaVersion": "cybersupplychain/crl-observation-manifest/v1",
            "subject": [{
                "name": REPOSITORY[len("oci://"):],
                "digest": {"sha256": DIGEST_HEX},
            }],
            "observedAt": TS,
            "configDigest": "sha256:" + "c" * 64,
            "evidence": sorted([
                {
                    "predicateType": CDX,
                    "statementSha256": "sha256:" + self.seed_shas[0],
                    "producerId": "crl-observation",
                },
                {
                    "predicateType": VULN,
                    "statementSha256": "sha256:" + self.seed_shas[1],
                    "producerId": "crl-observation",
                },
            ], key=lambda item: item["predicateType"]),
        }
        return manifest

    def _sign_request(self, request_id: str, manifest: dict, *,
                      basis=None):
        basis = dict(basis or self.basis)
        members = pev.normalize_members([
            pev.ManifestMember("crl-observation", CDX, self.seed_shas[0]),
            pev.ManifestMember("crl-observation", VULN, self.seed_shas[1]),
        ])
        manifest_sha = pev.compute_manifest_sha256(manifest)
        set_digest = pev.compute_set_digest_v1(members)
        request = {
            "signingRequestId": request_id,
            "ownerToken": "owner-phase5",
            "imageRef": REPOSITORY[len("oci://"):] + "@sha256:" + DIGEST_HEX,
            "manifestSha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
            "manifest": manifest,
            "signerId": basis["signerId"],
            "publicKeySha256": basis["publicKeySha256"],
            "predicateTypes": sorted(
                {m.predicate_type for m in members}),
        }
        request["requestDigest"] = self.signer_mod.request_digest(request)
        return request

    def _precise_verify_request(self, raw: bytes, manifest: dict, *,
                                statement_sha: str | None = None,
                                manifest_sha: str | None = None,
                                set_digest: str | None = None,
                                object_sha: str | None = None,
                                size: int | None = None,
                                subject: dict | None = None):
        obj_sha = object_sha or _sha256(raw)
        manifest_sha = manifest_sha or pev.compute_manifest_sha256(manifest)
        members = pev.normalize_members([
            pev.ManifestMember("crl-observation", CDX, self.seed_shas[0]),
            pev.ManifestMember("crl-observation", VULN, self.seed_shas[1]),
        ])
        set_digest = set_digest or pev.compute_set_digest_v1(members)
        return {
            "protocolVersion": "1",
            "requestId": "req-" + stable_id("v", _sha256(raw)),
            "kind": pev.MANIFEST_KIND,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(raw).decode("ascii"),
                "sha256": obj_sha,
                "sizeBytes": len(raw) if size is None else size,
            },
            "statement": {
                "sha256": statement_sha or pev.derive_statement_sha256(raw),
                "predicateType": pev.MANIFEST_PREDICATE,
            },
            "subject": subject or {
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + DIGEST_HEX,
            },
            "manifest": {
                "sha256": manifest_sha,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
            },
        }

    def _sign_manifest_roundtrip(self, request_id: str):
        manifest = self._precise_manifest()
        request = self._sign_request(request_id, manifest)
        result = self.signer_mod.process_sign_manifest(request)
        self.assertEqual(result["status"], "object_persisted", result)
        raw = self.signer_mod.get_state().get_blob(
            result["signatureObjectSha256"])
        self.assertIsNotNone(raw)
        return manifest, request, result, raw

    def _insert_verify_manifest_operation(
        self, *, op_id: str, evidence_id: str, request_metadata: dict,
        snapshot_set_digest: str, evidence_statement_sha: str,
    ):
        if "protocolVersion" in request_metadata:
            verified, _raw = pev.validate_request(request_metadata)
            request_metadata = pev.manifest_request_metadata(verified)
        lease = "lease-" + op_id
        request = {
            "operationType": "verify-evidence",
            "target": {
                "kind": "evidence",
                "artifactId": ARTIFACT_ID,
                "evidenceId": evidence_id,
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + evidence_statement_sha,
            },
            "verificationRequest": request_metadata,
            "expectedBasis": dict(self.basis),
            "manifestVerificationSnapshot": {
                "setDigest": snapshot_set_digest,
                "setDigestVersion": "v1",
            },
        }
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, max_attempts, worker_id, "
            "lease_token, lease_expires_at, created_at, queued_at, updated_at, "
            "started_at) VALUES (?, 'verify-evidence', 'evidence', ?, ?, ?, "
            "?, 'test', ?, 'running', 1, 1, 'phase5-worker', ?, "
            "'2999-01-01T00:00:00+00:00', ?, ?, ?, ?)",
            (op_id, REPOSITORY, "sha256:" + evidence_statement_sha,
             ARTIFACT_ID, json.dumps(request, sort_keys=True),
             "key-" + op_id, lease, TS, TS, TS, TS))
        self.conn.commit()
        return {
            "id": op_id,
            "operation_type": "verify-evidence",
            "target_kind": "evidence",
            "target_uri": REPOSITORY,
            "target_digest": "sha256:" + evidence_statement_sha,
            "target_id": ARTIFACT_ID,
            "lease_token": lease,
            "attempt_count": 1,
            "recovered": False,
        }

    def _sign_sbom(self):
        claimed = self._claim_group("sbom")
        return claimed, self._worker()._execute(claimed)

    def _run_real_attest(self):
        claimed = self._insert_attest_operation()
        exit_code = self._worker()._execute(claimed)
        return claimed, exit_code

    def _assert_no_failure_object_fields(self, op_row):
        payload = json.loads(op_row["result_json"])
        self.assertTrue(payload.get("preciseAttestation"), payload)
        self.assertNotIn("manifestSnapshot", payload)
        self.assertNotIn("signatureObjectSha256", payload)
        self.assertNotIn("signedManifestObject", payload)
        self.assertIn(payload.get("manifestStatus"),
                      ("rejected", "execution_error"))
        return payload

    def test_application_report_cannot_replace_required_vulnerability(self) -> None:
        self.conn.execute(
            "UPDATE evidence_records SET predicate_type = ? WHERE id = ?",
            ("https://example.org/app-analysis/v1", "ev-vuln"))
        self.conn.commit()
        claimed, _ = self._run_real_attest()
        self.assertEqual(self._operation(claimed["id"])["error_code"],
                         "incomplete_crl_observation_evidence")
        self.assertEqual(self._calls(self.signer_calls, "POST", "/v1/sign-manifest"), [])
        self.assertEqual(self._signed_rows(), [])

    def _enqueue_group(self, group, key=None):
        from crl.operations.queue import create_operation
        snapshot = pev.derive_batch_snapshot(
            self.conn, ARTIFACT_ID, self.basis, observation_group=group)
        result = create_operation(
            self.conn, operation_type="attest-crl-observation",
            target={"kind": "ociArtifact", "artifactId": ARTIFACT_ID,
                    "repositoryUri": REPOSITORY, "digest": "sha256:" + DIGEST_HEX},
            requested_by="test", idempotency_key=key, ops_config={},
            batch_snapshot=snapshot.to_json(), expected_basis=self.basis,
            observation_group=group)
        self.conn.commit()
        return result["operation"]["id"]

    def _claim_group(self, group, key=None):
        from crl.operations.queue import claim_next
        op_id = self._enqueue_group(group, key)
        claimed = claim_next(self.conn, "phase5-worker", 120, operation_id=op_id)
        self.conn.commit()
        return claimed

    def _add_app(self, tag="app"):
        from crl.evidence_types import APPLICATION_OBSERVATION_PREDICATES
        _insert_observation(
            self.conn, self.store, "ev-" + tag, next(iter(APPLICATION_OBSERVATION_PREDICATES)),
            tag, observed_at=TS_LATE if tag.startswith("new") else TS)
        self.conn.commit()

    def test_application_member_verification_is_isolated(self):
        from crl.assessment.facts import load_facts
        from crl.assessment.state import evaluate
        from crl.operations.signer_client import SignerClient
        from crl.operations.queue import claim_next, create_operation
        from crl import assessment
        from crl.assessment.batch import summaries
        from crl.artifact_evidence_batch_planner import compute_batch_plan

        def groups():
            facts = load_facts(self.config.db_path, self.store, ARTIFACT_ID,
                               tuple(self.basis.values()), False, False, False)
            return {name: evaluate(facts, observation_group=name)
                    for name in ("sbom", "vuln", "application")}

        def consumers():
            evaluated_at = "2026-01-02T00:00:00.000Z"
            detail = assessment.assess(
                self.config.db_path, self.store, ARTIFACT_ID, evaluated_at, basis=self.basis)
            summary = summaries(
                self.config.db_path, self.store, [("artifactId", ARTIFACT_ID)], evaluated_at,
                request_id="req-e25", basis=self.basis)["items"][0]
            self.assertEqual(summary["status"], "available")
            with mock.patch.multiple(self.config, ops_allow_tool_operations=True,
                                     ops_refresh_crl_evidence_gate_open=lambda: True):
                plans = [compute_batch_plan(self.conn, self.config, self.config.objects_dir,
                                            mode, [ARTIFACT_ID])
                         for mode in ("fill-gaps", "refresh-crl-evidence")]
            self.assertEqual(len(plans[1]["items"][0]["steps"]), 4)
            self.assertEqual(detail["manifests"], summary["summary"]["manifests"])
            for result in (detail, summary["summary"]):
                result["manifests"].pop("application")
            detail["gaps"]["manifests"].pop("application")
            return detail, summary, plans

        def gap(group):
            return pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store, observation_group=group)

        self.conn.execute(
            "INSERT INTO repository_observations (id, repository_uri, adapter_id, "
            "observed_at, completeness, baseline_advancing, source_operation_id) "
            "VALUES ('ro-app', ?, 'oci.default', ?, 'complete', 1, 'op-scope')",
            (REPOSITORY, TS))
        self.conn.execute("UPDATE artifacts SET last_seen_at = ? WHERE id = ?",
                          (TS_LATE, ARTIFACT_ID))
        self.conn.commit()
        initial = groups()
        self.assertEqual(initial["application"]["manifest"]["status"], "missing")
        self.assertEqual(initial["application"]["members"], [])
        baseline = consumers()
        self._add_app()
        task = self._claim_group("application")
        self.assertEqual(self._worker()._execute(task), 0)
        payload = json.loads(self._operation(task["id"])["result_json"])
        self.assertEqual(consumers(), baseline)
        self.assertEqual(gap("sbom")["manifest"]["status"], "missing")
        signed = groups()
        self.assertEqual(signed["sbom"], initial["sbom"])
        self.assertEqual(signed["application"]["currentSet"], payload["setDigest"])
        self.assertEqual(signed["application"]["manifest"]["status"], "verified")
        self.assertEqual(signed["application"]["members"][0]["status"], "unknown")
        app = gap("application")
        self.assertEqual(app["manifest"]["status"], "verified")
        self.assertEqual(app["manifest"]["memberVerifiedCount"], 0)
        self.assertEqual(app["members"]["items"][0]["status"], "unknown")
        raw = self.store.get(payload["signatureObjectSha256"])
        request = self._precise_verify_request(
            raw, {}, manifest_sha=payload["manifestSha256"], set_digest=payload["setDigest"])
        del request["object"]["encoding"], request["object"]["bytes"], request["statement"]["sha256"]

        def enqueue(eid):
            sha = self.conn.execute(
                "SELECT statement_sha256 FROM evidence_records WHERE id = ?", (eid,)
            ).fetchone()[0]
            return create_operation(
                self.conn, operation_type="verify-evidence", requested_by="test",
                target={"kind": "evidence", "artifactId": ARTIFACT_ID, "evidenceId": eid,
                        "repositoryUri": REPOSITORY, "digest": "sha256:" + sha},
                idempotency_key="verify-" + eid, ops_config={}, expected_basis=self.basis,
                verification_request=request)["operation"]["id"]

        with self.assertRaisesRegex(ValueError, "manifest_snapshot_declared_mismatch"):
            enqueue("ev-cdx")
        op_id = enqueue("ev-app")
        self.conn.commit()
        claimed = claim_next(self.conn, "phase5-worker", 120, operation_id=op_id)
        self.conn.commit()
        self.assertEqual(self._worker()._execute(claimed), 0)
        self.assertEqual(gap("application")["manifest"]["memberVerifiedCount"], 1)
        self.assertEqual(gap("sbom")["manifest"]["status"], "missing")
        self.assertEqual(consumers(), baseline)
        base = self._claim_group("sbom")
        self.assertEqual(self._worker()._execute(base), 0)
        both = groups()
        self.assertEqual(both["sbom"]["manifest"]["status"], "verified")
        self.assertEqual({m["evidenceId"] for m in both["sbom"]["members"]}, {"ev-cdx"})
        member, = both["application"]["members"]
        self.assertEqual((member["evidenceId"], member["status"], member["attemptId"]),
                         ("ev-app", "verified", op_id))
        before = gap("sbom")["manifest"]
        stable = consumers()
        self._add_app("new")
        failed = self._claim_group("application")
        with mock.patch.object(SignerClient, "sign_manifest", return_value={"status": "failed"}):
            self._worker()._execute(failed)
        self.assertEqual(self._operation(failed["id"])["status"], "failed")
        current = gap("application")["manifest"]
        self.assertEqual(current["memberVerifiedCount"], 0)
        self.assertIsNone(current["signatureObjectSha256"])
        self.assertEqual(current["status"], "execution_error")
        self.assertEqual(current["currentAttemptId"], failed["id"])
        self.assertEqual(gap("sbom")["manifest"], before)
        updated = groups()
        self.assertEqual(updated["sbom"], both["sbom"])
        self.assertEqual(updated["application"]["manifest"]["status"], "execution_error")
        member, = updated["application"]["members"]
        self.assertEqual((member["evidenceId"], member["status"]), ("ev-new", "unknown"))
        self.assertEqual(consumers(), stable)

    def test_independent_signing(self):
        from crl.evidence_types import APPLICATION_OBSERVATION_PREDICATES
        self._add_app()
        app = self._claim_group("application")
        base = self._claim_group("base")
        self.assertNotEqual(app["id"], base["id"])
        for task, expected in [(app, APPLICATION_OBSERVATION_PREDICATES), (base, [CDX, VULN])]:
            self.assertEqual(self._worker()._execute(task), 0)
            row = self._operation(task["id"])
            self.assertEqual(row["status"], "succeeded", row["error_code"])
            payload = json.loads(row["result_json"])
            bundle = json.loads(self.store.get(payload["signatureObjectSha256"]))
            statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
            self.assertCountEqual(
                [item["predicateType"] for item in statement["predicate"]["evidence"]], expected)
        self.assertEqual([a["operation_id"] for a in pev.load_precise_attest_attempts(
            self.conn, ARTIFACT_ID)], [base["id"]])
        self.assertEqual(self._enqueue_group("application"), app["id"])
        self.assertEqual(len(self._calls(self.signer_calls, "POST", "/v1/sign-manifest")), 2)

    def _generate_observation(self, predicate, key, *, lose_lease=False,
                              batch_source=None, fresh=False, failed=False, existing_id=None):
        from crl.operations.queue import claim_next, create_operation

        kind = "generate-artifact-sbom" if predicate == CDX else "scan-artifact-vulnerabilities"
        if existing_id:
            op = {"id": existing_id}
        else:
            op = create_operation(
                self.conn, operation_type=kind, requested_by="test", idempotency_key=key,
                target={"kind": "ociArtifact", "artifactId": ARTIFACT_ID,
                        "repositoryUri": REPOSITORY, "digest": "sha256:" + DIGEST_HEX},
                ops_config={})["operation"]
        self.conn.commit()
        claimed = claim_next(self.conn, "generator", 120, operation_id=op["id"])
        self.conn.commit()
        if fresh:
            self.conn.execute("SAVEPOINT fixture")
            _insert_observation(self.conn, self.store, "ev-" + key, predicate, key,
                                observed_at=TS_LATE)
        entry = dict(self.conn.execute(
            "SELECT * FROM evidence_records WHERE predicate_type=? "
            "ORDER BY observed_at DESC, id DESC LIMIT 1", (predicate,)).fetchone())
        if fresh:
            self.conn.execute("ROLLBACK TO fixture")
            self.conn.execute("RELEASE fixture")
        if batch_source:
            self.conn.execute(
                "INSERT INTO artifact_evidence_batches (id,parent_operation_id,mode,status,"
                "plan_digest,request_sha256,idempotency_key,selected_count,total_count,"
                "succeeded_count,partial_count,running_count,queued_count,skipped_count,"
                "blocked_count,failed_count,cancelled_count,created_at) VALUES "
                "(?,?,'fill-gaps','running',?,?,?,1,1,0,0,1,0,0,0,0,0,?)",
                (key, op["id"], "sha256:" + DIGEST_HEX, DIGEST_HEX, key, TS))
            self.conn.execute(
                "INSERT INTO artifact_evidence_batch_items (id,batch_id,sequence,artifact_id,"
                "repository_uri,digest,registry_presence,status,created_at) "
                "VALUES (?,?,1,?,?,?,'present','running',?)",
                (key, key, ARTIFACT_ID, REPOSITORY, "sha256:" + DIGEST_HEX, TS))
            self.conn.execute(
                "INSERT INTO artifact_evidence_batch_steps (id,batch_item_id,sequence,"
                "operation_type,status,operation_id,operation_source,created_at) "
                "VALUES (?,?,1,?,'running',?,?,?)", (key, key, kind, op["id"], batch_source, TS))
            self.conn.commit()
        worker = self._worker()
        result = ({"status": "failed", "error_code": "tool_error"} if failed else
                  {"status": "succeeded", "evidence_entry": entry, "result_json": "{}"})
        finish = (mock.patch("crl.operations.queue.finish_operation", return_value=False)
                  if lose_lease else contextlib.nullcontext())
        with mock.patch.object(worker, "_dispatch_claimed_operation", return_value=result), finish:
            self.assertEqual(worker._execute(claimed), int(lose_lease or failed))
        if not lose_lease:
            self.assertEqual(self._operation(op["id"])["status"], result["status"])
        return self.conn.execute(
            "SELECT id, request_json, status FROM operations "
            "WHERE operation_type='attest-crl-observation'").fetchall()

    def _batch_fixture(self, mode="fill-gaps", window=4):
        from crl.artifact_evidence_batch_planner import compute_batch_plan
        from crl.artifact_evidence_batch_coordinator import (
            create_batch_and_parent, materialize_batch,
        )
        self.config.ops_artifact_evidence_batches_allowed = lambda: True
        self.config.ops_refresh_crl_evidence_gate_open = lambda: True
        self.config.ops_allowed_operation_types.append("complete-artifact-evidence-batch")
        self.config.ops_allow_tool_operations = True
        self.config.ops_artifact_evidence_batches_max_active_child_operations = window
        self.conn.execute(
            "INSERT INTO repository_observations (id, repository_uri, adapter_id, "
            "observed_at, completeness, baseline_advancing, source_operation_id) "
            "VALUES ('ro-batch', ?, 'oci.default', ?, 'complete', 1, 'op-scope')",
            (REPOSITORY, TS))
        self.conn.execute("UPDATE artifacts SET last_seen_at = ? WHERE id = ?",
                          (TS_LATE, ARTIFACT_ID))
        self.conn.execute(
            "INSERT INTO tag_observations (id, repository_uri, tag, digest, observed_at, "
            "source_operation_id, source_run_id) VALUES "
            "('tag-batch', ?, 'latest', ?, ?, 'op-scope', 'ro-batch')",
            (REPOSITORY, "sha256:" + DIGEST_HEX, TS))
        self.conn.commit()
        plan = compute_batch_plan(self.conn, self.config, self.config.objects_dir,
                                  mode, [ARTIFACT_ID])
        self.conn.execute("BEGIN IMMEDIATE")
        batch = create_batch_and_parent(
            self.conn, config=self.config, objects_dir=self.config.objects_dir,
            mode=mode, artifact_ids=[ARTIFACT_ID], plan_digest=plan["planDigest"],
            idempotency_key="group-batch", requested_by="test")
        self.conn.commit()
        materialize_batch(self.config.db_path, self.config, self.config.objects_dir,
                          batch["batchId"])
        return batch["batchId"]

    def _batch_tick(self):
        from crl.artifact_evidence_batch_coordinator import coordinator_tick
        coordinator_tick(self.config.db_path, self.config, self.config.objects_dir)
        return {row["observation_group"]: dict(row) for row in self.conn.execute(
            "SELECT * FROM artifact_evidence_batch_steps "
            "WHERE operation_type='attest-crl-observation'")}

    def test_batch_signatures_adopt_only_matching_group(self):
        from crl.operations.queue import claim_next
        existing = self._enqueue_group("vuln")
        batch_id = self._batch_fixture()
        steps = self._batch_tick()
        self.assertEqual(set(steps), {"sbom", "vuln"})
        self.assertEqual(steps["vuln"]["operation_id"], existing)
        self.assertEqual(steps["vuln"]["operation_source"], "adopted")
        self.assertEqual(steps["sbom"]["operation_source"], "created")
        for group in ("sbom", "vuln"):
            claimed = claim_next(self.conn, "phase5-worker", 120,
                                 operation_id=steps[group]["operation_id"])
            self.conn.commit()
            self.assertEqual(self._worker()._execute(claimed), 0)
            self.assertEqual(self._batch_tick()[group]["status"], "succeeded")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM operations WHERE operation_type='attest-crl-observation'"
        ).fetchone()[0], 2)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM artifact_evidence_batches WHERE id=?", (batch_id,)
        ).fetchone()[0], "succeeded")

    def test_batch_refresh_failure_isolated_and_recoverable(self):
        from crl.operations.queue import claim_next
        from crl.artifact_evidence_batch_planner import compute_batch_plan
        with mock.patch("crl.operations.scan_resolver.resolve_scan_platform_status",
                        return_value=(None, "single")):
            batch_id = self._batch_fixture("refresh-crl-evidence")
        ids = dict(self.conn.execute(
            "SELECT operation_type, operation_id FROM artifact_evidence_batch_steps "
            "WHERE observation_group=''"))
        self.assertFalse(self._generate_observation(
            CDX, "refresh", fresh=True, existing_id=ids["generate-artifact-sbom"]))
        steps = self._batch_tick()
        self.assertEqual(steps["sbom"]["status"], "queued")
        self.assertEqual(steps["vuln"]["status"], "waiting_dependency")
        self._generate_observation(VULN, "failed", failed=True,
                                   existing_id=ids["scan-artifact-vulnerabilities"])
        self.assertEqual(self._batch_tick()["vuln"]["status"], "blocked")
        claimed = claim_next(self.conn, "phase5-worker", 120,
                             operation_id=steps["sbom"]["operation_id"])
        self.conn.commit()
        self.assertEqual(self._worker()._execute(claimed), 0)
        self.assertEqual(self._batch_tick()["sbom"]["status"], "succeeded")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM artifact_evidence_batches WHERE id=?", (batch_id,)
        ).fetchone()[0], "completed_with_failures")
        plan = compute_batch_plan(self.conn, self.config, self.config.objects_dir,
                                  "fill-gaps", [ARTIFACT_ID])
        self.assertEqual([s["observationGroup"] for s in plan["items"][0]["steps"]],
                         ["vuln"])

    def test_batch_signature_completed_while_waiting(self):
        self._batch_fixture(window=1)
        self.assertEqual(self._batch_tick()["vuln"]["status"], "planned")
        claimed = self._claim_group("vuln")
        self.assertEqual(self._worker()._execute(claimed), 0)
        steps = self._batch_tick()
        self.assertEqual(steps["vuln"]["status"], "already_satisfied")
        self.assertIsNone(steps["vuln"]["operation_id"])
        self.assertEqual(steps["sbom"]["status"], "queued")

    def test_batch_only_missing_signature(self):
        self.assertEqual(self._sign_sbom()[1], 0)
        self._batch_fixture()
        steps = self._batch_tick()
        self.assertEqual(set(steps), {"vuln"})
        self.assertEqual(steps["vuln"]["status"], "queued")
        self.assertEqual(self._record_count("artifact_evidence_batch_steps"), 1)

    def test_manual_signing_by_group(self):
        port = self._start_api()
        body = {
            "operationType": "attest-crl-observation",
            "target": {"kind": "ociArtifact", "artifactId": ARTIFACT_ID,
                       "repositoryUri": REPOSITORY, "digest": "sha256:" + DIGEST_HEX},
        }
        headers = {"X-CRL-Admin-Token": ADMIN_TOKEN, "Idempotency-Key": "manual-vuln"}
        for group in (None, "base", "application", "vuln"):
            if group:
                body["observationGroup"] = group
            status, response, _, _ = self._http(
                port, "POST", "/api/v1/operations", body, headers)
            self.assertEqual(status, 201 if group == "vuln" else 400, response)
        row, = self.conn.execute(
            "SELECT request_json FROM operations WHERE operation_type='attest-crl-observation'")
        self.assertEqual(json.loads(row["request_json"])["observationGroup"], "vuln")

    def test_generation_auto_signing(self):
        from crl.assessment import assess

        first, = self._generate_observation(CDX, "first", fresh=True)
        self.assertEqual(json.loads(first["request_json"])["observationGroup"], "sbom")
        self.assertEqual(self._generate_observation(CDX, "repeat"), [first])
        both = self._generate_observation(VULN, "other")
        self.assertEqual(sorted(json.loads(r["request_json"])["observationGroup"]
                                for r in both), ["sbom", "vuln"])
        self.assertEqual(self._record_count("evidence_verification_records"), 0)
        detail = assess(self.config.db_path, self.store, ARTIFACT_ID, "2026-01-01T00:00:00.000Z", basis=self.basis)
        for row in both:
            group = json.loads(row["request_json"])["observationGroup"]
            self.assertEqual(detail["manifests"][group]["inFlight"]["id"], row["id"])

    def test_generation_signing_disabled_and_rollback(self):
        with mock.patch.object(self.config, "ops_signing_enabled", False):
            self.assertEqual(self._generate_observation(CDX, "disabled"), [])
        with mock.patch.object(self.config, "expected_signer_id", None):
            self.assertEqual(self._generate_observation(VULN, "missing"), [])
        self.assertEqual(self._generate_observation(CDX, "lost", lose_lease=True, fresh=True), [])
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM evidence_records WHERE id='ev-lost'").fetchone())

    def test_generation_failure_and_unavailable_signer(self):
        self.assertEqual(self._generate_observation(CDX, "failed", failed=True), [])
        with mock.patch.object(self.config, "ops_operation_secret_available",
                               side_effect=lambda action: action != "attest-crl-observation"):
            self.assertEqual(self._generate_observation(VULN, "secret", fresh=True), [])
        self.assertIsNotNone(self.conn.execute(
            "SELECT 1 FROM evidence_records WHERE id='ev-secret'").fetchone())
        with mock.patch.object(self.config, "ops_allowed_operation_types",
                               ["generate-artifact-sbom"]):
            self.assertEqual(self._generate_observation(CDX, "not-allowed"), [])

    def test_generation_replacement_before_claim(self):
        from crl.operations.queue import claim_next
        old, = self._generate_observation(VULN, "old")
        self.assertEqual(len(self._generate_observation(VULN, "new", fresh=True)), 2)
        task = claim_next(self.conn, "signer", 120, operation_id=old["id"])
        self.conn.commit()
        self._worker()._execute(task)
        self.assertEqual(self._operation(old["id"])["error_code"],
                         "manifest_snapshot_set_digest_mismatch")
        self.assertEqual(self._calls(self.signer_calls, "POST", "/v1/sign-manifest"), [])

    def test_generation_batch_owns_signing(self):
        for source in ("created", "adopted"):
            self.assertEqual(self._generate_observation(CDX, source, batch_source=source), [])

    def test_generation_retry_failed_signing(self):
        original, = self._generate_observation(VULN, "first")
        self.conn.execute("UPDATE operations SET status='failed' WHERE id=?", (original["id"],))
        self.conn.commit()
        for key in ("retry", "replay"):
            rows = self._generate_observation(VULN, key)
            self.assertEqual(sorted(r["status"] for r in rows), ["failed", "queued"])

    def _verify_generated_member(self, payload, eid):
        from crl.operations.queue import claim_next, create_operation
        raw = self.store.get(payload["signatureObjectSha256"])
        request = self._precise_verify_request(
            raw, {}, manifest_sha=payload["manifestSha256"], set_digest=payload["setDigest"])
        del request["object"]["encoding"], request["object"]["bytes"], request["statement"]["sha256"]

        def enqueue(eid):
            sha = self.conn.execute(
                "SELECT statement_sha256 FROM evidence_records WHERE id = ?", (eid,)
            ).fetchone()[0]
            return create_operation(
                self.conn, operation_type="verify-evidence", requested_by="test",
                target={"kind": "evidence", "artifactId": ARTIFACT_ID, "evidenceId": eid,
                        "repositoryUri": REPOSITORY, "digest": "sha256:" + sha},
                idempotency_key="verify-" + eid, ops_config={}, expected_basis=self.basis,
                verification_request=request)["operation"]["id"]

        op_id = enqueue(eid)
        self.conn.commit()
        task = claim_next(self.conn, "worker", 120, operation_id=op_id)
        self.conn.commit()
        self._worker()._execute(task)
        row = self._operation(op_id)
        self.assertEqual(row["status"], "succeeded", row["error_code"])

    def _check_single_signature(self, group, predicate, other):
        from crl.assessment.facts import load_facts
        from crl.assessment.material import material_index

        self.conn.execute("UPDATE evidence_records SET producer_id='external' "
                          "WHERE predicate_type=?", (other,))
        self.conn.commit()
        from crl.operations.queue import claim_next
        queued, = self._generate_observation(predicate, "generate")
        task = claim_next(self.conn, "signer", 120, operation_id=queued["id"])
        self.conn.commit()
        self.assertEqual(self._worker()._execute(task), 0)
        row = self._operation(task["id"])
        self.assertEqual(row["status"], "succeeded", row["error_code"])
        payload = json.loads(row["result_json"])
        self.assertEqual(payload["manifestStatus"], "verified")
        self.assertEqual(len(self._calls(self.verifier_calls, "POST", "/v1/verify-evidence")), 1)
        signature = payload["signatureObjectSha256"]
        bundle = json.loads(self.store.get(signature))
        statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
        member, = statement["predicate"]["evidence"]
        self.assertEqual(member["predicateType"], predicate)
        self.assertEqual(self._enqueue_group(group), task["id"])

        from crl.assessment.state import evaluate

        def selected(name, *, signed=False):
            loaded = load_facts(self.config.db_path, self.store, ARTIFACT_ID,
                                tuple(self.basis.values()), False, False, False)
            projection = evaluate(loaded, observation_group=name)
            self.assertEqual(projection["manifest"]["status"] == "verified", signed)
            self.assertFalse(any(m["status"] == "verified" for m in projection["members"]))
            return material_index(self.conn, loaded, name)

        eid = "ev-cdx" if predicate == CDX else "ev-vuln"
        self.assertEqual(selected(group, signed=True)[eid][1], signature)
        _insert_observation(self.conn, self.store, "ev-other", other, "other", observed_at=TS_LATE)
        self.conn.commit()
        opposite = "vuln" if group == "sbom" else "sbom"
        self.assertEqual(selected(opposite)["ev-other"], ("manifest_object_missing", None))
        self.assertEqual(selected(group, signed=True)[eid][1], signature)
        self._verify_generated_member(payload, eid)
        verified = evaluate(load_facts(
            self.config.db_path, self.store, ARTIFACT_ID, tuple(self.basis.values()),
            False, False, False), observation_group=group)
        self.assertEqual(verified["members"][0]["status"], "verified")
        _insert_observation(self.conn, self.store, "ev-new", predicate, "new", observed_at=TS_LATE)
        self.conn.commit()
        index = selected(group)
        self.assertEqual(index[eid], ("manifest_member_not_current", None))
        self.assertEqual(index["ev-new"], ("manifest_object_missing", None))

    def test_real_sbom_single_signature(self):
        self._check_single_signature("sbom", CDX, VULN)

    def test_real_vuln_single_signature(self):
        self._check_single_signature("vuln", VULN, CDX)

    def test_invalid_signing_group_and_basis_blocked(self):
        self._add_app()
        for group in ("base", "application"):
            with self.assertRaises(pev.PerEvidenceRequestError):
                pev.signing_snapshot(json.dumps({"observationGroup": group}))
        with self.assertRaisesRegex(ValueError, "invalid_observation_group"):
            self._enqueue_group("unknown")
        task = self._claim_group("application")
        request = json.loads(self._operation(task["id"])["request_json"])
        request["manifestSnapshot"]["trustAnchorDigest"] = "f" * 64
        self.conn.execute("UPDATE operations SET request_json = ? WHERE id = ?",
                          (json.dumps(request), task["id"]))
        self.conn.commit()
        self._worker()._execute(task)
        self.assertEqual(self._operation(task["id"])["error_code"],
                         "manifest_snapshot_basis_mismatch")
        self.assertEqual(self._calls(self.signer_calls, "POST", "/v1/sign-manifest"), [])

    def test_group_snapshot_changed_before_sign(self):
        self._add_app()
        task = self._claim_group("application")
        self._add_app("new")
        self._worker()._execute(task)
        self.assertEqual(self._operation(task["id"])["error_code"],
                         "manifest_snapshot_set_digest_mismatch")
        self.assertEqual(self._calls(self.signer_calls, "POST", "/v1/sign-manifest"), [])

    def test_group_change_during_sign(self):
        self._add_app("race")
        original = Worker._attest_precise_terminal
        for group in ("application", "base"):
            task = self._claim_group(group)

            def change(worker, *args, **kwargs):
                result = original(worker, *args, **kwargs)
                self._add_app("new-" + group)
                return result

            with mock.patch.object(Worker, "_attest_precise_terminal", change):
                self._worker()._execute(task)
            row = self._operation(task["id"])
            if group == "base":
                self.assertEqual(row["status"], "succeeded", row["error_code"])
            else:
                self.assertEqual(row["error_code"], "manifest_set_digest_changed_in_flight")
        self.assertEqual(len(self._signed_rows()), 1)

    def test_base_signature_excludes_application_observation(self) -> None:
        _insert_observation(
            self.conn, self.store, "ev-app",
            "https://cyberresilience.local/attestations/application-analysis/v1", "app")
        self.conn.commit()
        claimed, exit_code = self._run_real_attest()
        self.assertEqual(exit_code, 0)
        payload = json.loads(self._operation(claimed["id"])["result_json"])
        self.assertEqual(payload["manifestStatus"], "verified")
        raw = self.store.get(payload["signatureObjectSha256"])
        bundle = json.loads(raw)
        statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
        self.assertCountEqual(
            [item["predicateType"] for item in statement["predicate"]["evidence"]],
            [CDX, VULN])

    def test_acceptance_n1_real_precise_attest_and_single_verify_chain(
            self) -> None:
        claimed, exit_code = self._sign_sbom()
        self.assertEqual(exit_code, 0)
        op = self._operation(claimed["id"])
        self.assertEqual(op["status"], "succeeded")
        self.assertIsNone(op["error_code"])
        self.assertEqual(
            len(self._calls(self.signer_calls, "POST", "/v1/sign-manifest")),
            1)
        self.assertEqual(
            len(self._calls(self.signer_calls, "POST", "/v1/sign")) , 0)
        self.assertEqual(
            len(self._calls(self.verifier_calls, "POST",
                            "/v1/verify-evidence")), 1)
        self.assertEqual(
            len(self._calls(self.verifier_calls, "POST", "/v1/verify")), 0)
        payload = json.loads(op["result_json"])
        self.assertTrue(payload["preciseAttestation"])
        self.assertEqual(payload["manifestStatus"], "verified")
        self.assertEqual(payload["setDigestVersion"], "v1")
        for key in ("precisePolicyDigest", "signerId", "publicKeySha256",
                    "trustAnchorDigest"):
            self.assertEqual(payload[key], self.basis[key], key)
        self.assertNotIn("manifestSnapshot", payload)
        self.assertNotIn("evidenceSetSha256", payload)
        self.assertEqual(json.loads(op["request_json"])["manifestSnapshot"]["setDigest"],
                         payload["setDigest"])
        rows = self._signed_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        object_sha = payload["signatureObjectSha256"]
        self.assertEqual(row["signature_object_sha256"], object_sha)
        self.assertEqual(row["artifact_id"], ARTIFACT_ID)
        self.assertEqual(row["subject_uri"], REPOSITORY)
        self.assertEqual(row["subject_digest_hex"], DIGEST_HEX)
        self.assertEqual(row["manifest_sha256"], payload["manifestSha256"])
        self.assertEqual(row["set_digest"], payload["setDigest"])
        self.assertEqual(row["set_digest_version"], "v1")
        self.assertEqual(row["signer_id"], self.basis["signerId"])
        self.assertEqual(row["public_key_sha256"],
                         self.basis["publicKeySha256"])
        raw = self.store.get(object_sha)
        self.assertIsNotNone(raw)
        self.assertEqual(len(raw), row["size_bytes"])
        self.assertLessEqual(len(raw), 8 * 1024 * 1024)
        self.assertEqual(row["storage_uri"], "objects://sha256/" + object_sha)
        derived = pev.derive_manifest_bundle(raw)
        self.assertEqual(derived["predicateType"], pev.MANIFEST_PREDICATE)
        self.assertEqual(derived["manifestSha256"], payload["manifestSha256"])
        self.assertEqual(derived["setDigest"], payload["setDigest"])
        self.assertEqual(derived["subjectName"], REPOSITORY[len("oci://"):])
        self.assertEqual(derived["subjectDigestHex"], DIGEST_HEX)
        self.assertEqual(self._record_count("evidence_verification_records"), 0)
        self.assertEqual(self._record_count("verification_records"), 0)

        gap = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertEqual(gap["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(gap["manifests"]["sbom"]["memberVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 1)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertIsNone(gap["latestVerifiedObservedAt"])
        self.assertEqual(
            {row["status"] for row in gap["members"]["items"]},
            {"unknown"})
        gap_summary = pev.compute_per_evidence_gap_with_verification(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)[1]
        self.assertEqual(gap_summary["statusCounts"]["verified"], 1)
        self.assertEqual(gap_summary["statusCounts"]["rejected"], 0)

        eligibility = compute_artifact_eligibility(
            self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
        self.assertEqual(
            eligibility["gaps"]["crlObservationAttestations"]["sbom"]["status"],
            "available")
        self.assertTrue(
            eligibility["gaps"]["artifactVerification"] is not None)

        port = self._start_api()
        status, detail, detail_raw, _ = self._api_get(
            port, f"/api/v1/artifacts/{ARTIFACT_ID}")
        self.assertEqual(status, 200)
        crl_att = detail["crlObservationAttestations"]["sbom"]
        self.assertEqual(crl_att["latestStatus"], "precise_manifest_verified")
        self.assertTrue(crl_att["preciseAttestation"])
        self.assertEqual(crl_att["setDigest"], payload["setDigest"])
        self.assertEqual(crl_att["setDigestVersion"], "v1")
        self.assertEqual(
            crl_att["signatureObjectSha256"],
            payload["signatureObjectSha256"])
        self.assertEqual(crl_att["signerId"], self.basis["signerId"])
        self.assertEqual(crl_att["publicKeySha256"],
                         self.basis["publicKeySha256"])
        self.assertEqual(crl_att["precisePolicyDigest"],
                         self.basis["precisePolicyDigest"])
        self.assertEqual(crl_att["trustAnchorDigest"],
                         self.basis["trustAnchorDigest"])
        self.assertIsNone(crl_att["evidenceSetSha256"])
        self.assertEqual(crl_att["evidenceManifestSha256"],
                         payload["manifestSha256"])
        status, listing, listing_raw, _ = self._api_get(
            port, "/api/v1/artifacts")
        self.assertEqual(status, 200)
        listed = next(item for item in listing["artifacts"]
                      if item["id"] == ARTIFACT_ID)
        self.assertEqual(
            listed["crlObservationAttestations"]["sbom"]["latestStatus"],
            "precise_manifest_verified")
        status, elig, elig_raw, _ = self._api_get(
            port, f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility")
        self.assertEqual(status, 200)
        self.assertEqual(
            elig["gaps"]["crlObservationAttestations"]["sbom"]["status"], "available")
        self.assertIn("artifactVerification", elig["gaps"])
        self.assertNotIn("fixed trust policy",
                         json.dumps(detail, sort_keys=True).lower())

        status, _, material_raw, _ = self._api_get(
            port,
            f"/api/v1/evidence/ev-cdx/verification-request")
        self.assertEqual(status, 200)
        material = json.loads(material_raw)
        self.assertTrue(material.get("available"), material)
        self.assertEqual(material["kind"], pev.MANIFEST_KIND)
        self.assertEqual(
            material["request"]["object"]["sha256"], object_sha)
        self.assertEqual(
            material["request"]["manifest"]["setDigest"], payload["setDigest"])
        self.assertEqual(
            material["request"]["manifest"]["setDigestVersion"], "v1")
        self.assertNotIn("bytes", material["request"]["object"])

        verify_op_id = "op-verify-x-" + stable_id("x", self.tmp.name)
        verify_claimed = self._insert_verify_manifest_operation(
            op_id=verify_op_id,
            evidence_id="ev-cdx",
            request_metadata=material["request"],
            snapshot_set_digest=payload["setDigest"],
            evidence_statement_sha=self.seed_shas[0],
        )
        exit_code = self._worker()._execute(verify_claimed)
        self.assertEqual(exit_code, 0)
        verify_op = self._operation(verify_op_id)
        self.assertEqual(verify_op["status"], "succeeded")
        records = self.conn.execute(
            "SELECT evidence_id, status, kind, attempt_scope "
            "FROM evidence_verification_records ORDER BY created_at, id"
        ).fetchall()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["evidence_id"], "ev-cdx")
        self.assertEqual(records[0]["status"], "verified")
        self.assertEqual(records[0]["kind"], pev.MANIFEST_KIND)
        self.assertEqual(records[0]["attempt_scope"], "single")
        gap_after = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertEqual(gap_after["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(gap_after["manifests"]["sbom"]["memberVerifiedCount"], 1)
        self.assertEqual(gap_after["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(
            gap_after["evidence"]["manifestMemberVerifiedCount"], 1)
        self.assertEqual(
            gap_after["latestVerifiedObservedAt"], TS)
        statuses = {
            row["evidenceId"]: row["status"]
            for row in gap_after["members"]["items"]}
        self.assertEqual(statuses["ev-cdx"], "verified")
        self.assertEqual(statuses["ev-vuln"], "unknown")
        self.assertEqual(
            len(self._calls(self.verifier_calls, "POST", "/v1/verify")), 0)

        blob_dump = (
            op["result_json"] or ""
            + (detail_raw.decode("utf-8", errors="ignore"))
            + (listing_raw.decode("utf-8", errors="ignore"))
            + (elig_raw.decode("utf-8", errors="ignore"))
            + (raw or b"").decode("utf-8", errors="ignore")
            + "".join(
                str(tuple(row)) for table in (
                    "operations", "operation_events",
                    "signed_manifest_objects", "verification_records")
                for row in self.conn.execute(
                    f'SELECT * FROM "{table}"').fetchall()))
        self.assertNotIn(COSIGN_PASSWORD, blob_dump)
        self.assertNotIn(SIGNER_TOKEN, blob_dump)
        self.assertNotIn(VERIFIER_TOKEN, blob_dump)
        self.assertNotIn(
            "BEGIN ENCRYPTED SIGSTORE PRIVATE KEY", blob_dump)
        self.assertEqual(len(self.verifier_mod.REQUIRED_ATTESTATIONS), 4)

    def test_acceptance_n1_failures_reuse_conflict_and_terminal_recheck(
            self) -> None:
        from crl.operations.signer_client import SignerClient
        from crl.verifier_client import VerifierClient

        real_sign = SignerClient.sign_manifest
        real_fetch = SignerClient.fetch_signed_manifest
        real_verify = VerifierClient.verify_evidence

        def assert_failure(exit_code, op_id, *codes):
            self.assertNotEqual(exit_code, 0)
            row = self._operation(op_id)
            self.assertEqual(row["status"], "failed")
            self.assertIn(row["error_code"], codes)
            self._assert_no_failure_object_fields(row)
            self.assertEqual(len(self._signed_rows()), 0)
            self.assertEqual(
                self._record_count("evidence_verification_records"), 0)

        with self.subTest(case="local_basis_missing_fail_closed"):
            self.setUp()
            self.config.expected_trust_anchor_digest = None
            claimed = self._insert_attest_operation()
            with self._lock:
                self.signer_calls.clear()
                self.verifier_calls.clear()
            exit_code = self._worker()._execute(claimed)
            self.assertNotEqual(exit_code, 0)
            row = self._operation(claimed["id"])
            self.assertEqual(row["status"], "failed")
            self.assertEqual(row["error_code"], "verifier_basis_unavailable")
            payload = self._assert_no_failure_object_fields(row)
            self.assertEqual(payload["reason"], "verifier_basis_unavailable")
            self.assertEqual(self._calls(
                self.signer_calls, "POST", "/v1/sign-manifest"), [])
            self.assertEqual(self._calls(
                self.signer_calls, "POST", "/v1/sign"), [])
            self.assertEqual(self._calls(
                self.verifier_calls, "POST", "/v1/verify-evidence"), [])
            self.assertEqual(self._calls(
                self.verifier_calls, "POST", "/v1/verify"), [])
            self.assertEqual(self._signed_rows(), [])
            self.assertEqual(
                self._record_count("evidence_verification_records"), 0)

        for field, value in (
                ("manifestSha256", "0" * 64),
                ("setDigest", "1" * 64),
                ("setDigestVersion", "v2"),
                ("signerId", "other-signer"),
                ("publicKeySha256", "2" * 64),
                ("signedManifestUri", "/v1/signed-manifests/" + "3" * 64),
                ("signedManifestSizeBytes", 1),
                ("signedManifestSizeBytes",
                 8 * 1024 * 1024 + 1),
                ("legacyAttachStatus", "attached")):
            with self.subTest(field=field):
                self.setUp()
                claimed = self._insert_attest_operation()

                def wrapped(self_client, body, _field=field, _value=value):
                    result = copy.deepcopy(real_sign(self_client, body))
                    result["response"][_field] = _value
                    return result

                with mock.patch.object(SignerClient, "sign_manifest", wrapped):
                    exit_code = self._worker()._execute(claimed)
                assert_failure(exit_code, claimed["id"],
                               "precise_signer_response_invalid",
                               "signed_manifest_object_mismatch")

        for status in ("attached", "completed", "failed"):
            with self.subTest(signer_status=status):
                self.setUp()
                claimed = self._insert_attest_operation()

                def wrapped_status(self_client, body, _status=status):
                    result = copy.deepcopy(real_sign(self_client, body))
                    result["status"] = _status
                    if _status == "failed":
                        result["error_code"] = "signer_rejected"
                    return result

                with mock.patch.object(
                        SignerClient, "sign_manifest", wrapped_status):
                    exit_code = self._worker()._execute(claimed)
                assert_failure(exit_code, claimed["id"],
                               "precise_signer_response_invalid",
                               "signer_rejected")

        with self.subTest(case="tampered_fetch"):
            self.setUp()
            claimed = self._insert_attest_operation()

            def tampered_fetch(self_client, uri):
                raw = real_fetch(self_client, uri)
                if raw is None:
                    return None
                data = bytearray(raw)
                data[0] ^= 0x01
                return bytes(data)

            with mock.patch.object(
                    SignerClient, "fetch_signed_manifest", tampered_fetch):
                exit_code = self._worker()._execute(claimed)
            assert_failure(exit_code, claimed["id"],
                           "signed_manifest_object_mismatch")

        with self.subTest(case="derived_subject_mismatch_real_signature"):
            self.setUp()
            claimed = self._insert_attest_operation()
            state = {"bundle": None}

            def wrong_subject_sign(self_client, body):
                result = copy.deepcopy(real_sign(self_client, body))
                raw = real_fetch(self_client, result["response"][
                    "signedManifestUri"])
                bundle = json.loads(raw.decode("utf-8"))
                payload = base64.b64decode(
                    bundle["dsseEnvelope"]["payload"].encode("ascii"))
                statement = json.loads(payload.decode("utf-8"))
                statement["subject"][0]["name"] = "h/team/other"
                alt_payload = json.dumps(
                    statement, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False).encode("utf-8")
                with tempfile.TemporaryDirectory(
                        prefix="crl-phase5-alt-") as alt_tmp:
                    statement_path = Path(alt_tmp) / "statement.json"
                    statement_path.write_bytes(alt_payload)
                    bundle_path = Path(alt_tmp) / "bundle.json"
                    signing_config = Path(alt_tmp) / "signing-config.json"
                    signing_config.write_text(json.dumps({
                        "mediaType":
                            "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                        "rekorTlogConfig": {}, "tsaConfig": {}}),
                        encoding="utf-8")
                    env = dict(os.environ)
                    env["COSIGN_PASSWORD"] = COSIGN_PASSWORD
                    subprocess.run(
                        ["cosign", "attest-blob", "--statement",
                         str(statement_path), "--key",
                         str(self.private_key), "--bundle", str(bundle_path),
                         "--signing-config", str(signing_config), "--yes"],
                        env=env, check=True, capture_output=True, text=True,
                        timeout=60)
                    alt_raw = bundle_path.read_bytes()
                state["bundle"] = alt_raw
                alt_sha = _sha256(alt_raw)
                result["response"]["signatureObjectSha256"] = alt_sha
                result["response"]["signedManifestUri"] = (
                    "/v1/signed-manifests/" + alt_sha)
                result["response"]["signedManifestSizeBytes"] = len(alt_raw)
                return result

            def alt_fetch(self_client, uri):
                return state["bundle"]

            with mock.patch.object(
                    SignerClient, "sign_manifest", wrong_subject_sign), \
                    mock.patch.object(
                        SignerClient, "fetch_signed_manifest", alt_fetch):
                exit_code = self._worker()._execute(claimed)
            assert_failure(exit_code, claimed["id"],
                           "manifest_bundle_mismatch")

        with self.subTest(case="verifier_trust_mismatch"):
            self.setUp()
            claimed = self._insert_attest_operation()

            def wrong_trust(self_client, request, **kwargs):
                result = copy.deepcopy(real_verify(
                    self_client, request, **kwargs))
                result["trust"] = dict(result["trust"])
                result["trust"]["trustAnchorDigest"] = "d" * 64
                return result

            with mock.patch.object(
                    VerifierClient, "verify_evidence", wrong_trust):
                exit_code = self._worker()._execute(claimed)
            assert_failure(exit_code, claimed["id"],
                           "verifier_identity_mismatch")

        with self.subTest(case="verifier_rejected"):
            self.setUp()
            claimed = self._claim_group("sbom")

            def rejected(self_client, request, **kwargs):
                return {
                    "status": "rejected",
                    "error_code": None,
                    "error_message": None,
                    "receipt": {"requestId": request.get("requestId")},
                    "trust": dict(self.basis),
                }

            with mock.patch.object(
                    VerifierClient, "verify_evidence", rejected):
                exit_code = self._worker()._execute(claimed)
            self.assertNotEqual(exit_code, 0)
            row = self._operation(claimed["id"])
            self.assertEqual(row["status"], "failed")
            self.assertEqual(row["error_code"], "verifier_rejected")
            payload = self._assert_no_failure_object_fields(row)
            self.assertEqual(payload["manifestStatus"], "rejected")
            self.assertEqual(payload["failureStage"], "verifier")
            self.assertEqual(len(self._signed_rows()), 0)
            gap = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store)
            self.assertNotEqual(gap["manifests"]["sbom"]["status"], "verified")
            eligibility = compute_artifact_eligibility(
                self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
            self.assertEqual(
                eligibility["gaps"]["crlObservationAttestations"]["sbom"]["status"],
                "rejected")

        with self.subTest(case="terminal_member_change_in_flight"):
            self.setUp()
            claimed = self._insert_attest_operation()
            original = Worker._attest_precise_terminal

            def mutate_after_handler(self_worker, *args, **kwargs):
                result = original(self_worker, *args, **kwargs)
                later = "2026-01-02T00:00:00+00:00"
                raw = _statement_bytes("cdx-changed")
                sha = _sha256(raw)
                self.store.put(raw, sha)
                self.conn.execute(
                    "UPDATE evidence_records SET last_seen_at = ?, "
                    "observed_at = ? WHERE id = 'ev-cdx'",
                    (later, later))
                self.conn.execute(
                    "INSERT INTO evidence_records (id, artifact_id, "
                    "application_id, subject_kind, subject_uri, "
                    "subject_digest_algorithm, subject_digest_hex, "
                    "predicate_type, producer_id, discovery_method, "
                    "envelope_sha256, envelope_size_bytes, "
                    "envelope_storage_uri, statement_sha256, "
                    "statement_size_bytes, statement_storage_uri, "
                    "statement_media_type, observed_at, last_seen_at, status, "
                    "summary_json) VALUES ('ev-cdx-new', ?, 'app', "
                    "'ociArtifact', ?, 'sha256', ?, ?, 'crl-observation', "
                    "'crl_observation', ?, ?, ?, ?, ?, ?, 'application/json', "
                    "?, ?, 'discovered_unverified', '{}')",
                    (ARTIFACT_ID, REPOSITORY, DIGEST_HEX, CDX, sha, len(raw),
                     "objects://sha256/" + sha, sha, len(raw),
                     "objects://sha256/" + sha, later, later))
                self.conn.commit()
                return result

            with mock.patch.object(
                    Worker, "_attest_precise_terminal",
                    mutate_after_handler):
                exit_code = self._worker()._execute(claimed)
            assert_failure(exit_code, claimed["id"],
                           "manifest_set_digest_changed_in_flight")

        with self.subTest(case="terminal_basis_change_in_flight"):
            self.setUp()
            claimed = self._insert_attest_operation()
            original = Worker._attest_precise_terminal

            def mutate_basis(self_worker, *args, **kwargs):
                result = original(self_worker, *args, **kwargs)
                self_worker._config.expected_trust_anchor_digest = "e" * 64
                return result

            with mock.patch.object(
                    Worker, "_attest_precise_terminal", mutate_basis):
                exit_code = self._worker()._execute(claimed)
            assert_failure(exit_code, claimed["id"],
                           "verifier_basis_changed_in_flight")

        with self.subTest(case="terminal_lease_lost"):
            self.setUp()
            claimed = self._insert_attest_operation()
            original = Worker._attest_precise_terminal

            def lose_lease(self_worker, *args, **kwargs):
                result = original(self_worker, *args, **kwargs)
                self.conn.execute(
                    "UPDATE operations SET lease_token = 'new-owner' "
                    "WHERE id = ?", (claimed["id"],))
                self.conn.commit()
                return result

            with mock.patch.object(
                    Worker, "_attest_precise_terminal", lose_lease):
                exit_code = self._worker()._execute(claimed)
            self.assertNotEqual(exit_code, 0)
            row = self._operation(claimed["id"])
            self.assertNotEqual(row["status"], "succeeded")
            self.assertEqual(len(self._signed_rows()), 0)
            self.assertEqual(
                self._record_count("evidence_verification_records"), 0)

        with self.subTest(case="same_content_idempotent_reuse"):
            self.setUp()
            first_claimed, exit_code = self._run_real_attest()
            self.assertEqual(exit_code, 0)
            rows_before = self._signed_rows()
            self.assertEqual(len(rows_before), 1)
            with self._lock:
                self.signer_calls.clear()
                self.verifier_calls.clear()
            second_claimed = self._insert_attest_operation()
            exit_code = self._worker()._execute(second_claimed)
            self.assertEqual(exit_code, 0)
            rows_after = self._signed_rows()
            self.assertEqual(len(rows_after), 1)
            self.assertEqual(rows_after[0]["id"], rows_before[0]["id"])
            self.assertEqual(
                len(self._calls(self.signer_calls, "POST",
                                "/v1/sign-manifest")), 0)
            self.assertEqual(
                len(self._calls(self.verifier_calls, "POST",
                                "/v1/verify-evidence")), 1)
            self.assertEqual(
                self._record_count("evidence_verification_records"), 0)

        with self.subTest(case="conflicting_object_identity_rejected"):
            self.setUp()
            object_id = pev.insert_signed_manifest_object(
                self.conn, artifact_id=ARTIFACT_ID, subject_uri=REPOSITORY,
                subject_digest_hex=DIGEST_HEX,
                signature_object_sha256="f" * 64,
                storage_uri="objects://sha256/" + "f" * 64,
                size_bytes=10, manifest_sha256="1" * 64,
                set_digest="2" * 64, signer_id="s",
                public_key_sha256="k", created_by_operation="op-scope")
            with self.assertRaises(ValueError):
                pev.insert_signed_manifest_object(
                    self.conn, artifact_id=ARTIFACT_ID,
                    subject_uri=REPOSITORY, subject_digest_hex=DIGEST_HEX,
                    signature_object_sha256="f" * 64,
                    storage_uri="objects://sha256/" + "f" * 64,
                    size_bytes=10, manifest_sha256="9" * 64,
                    set_digest="2" * 64, signer_id="s",
                    public_key_sha256="k", created_by_operation="op-scope")
            self.assertIsNotNone(object_id)

    def test_n2_real_cosign_bundle_replay_conflict_and_signer_boundaries(
            self) -> None:
        manifest, request, result, raw = self._sign_manifest_roundtrip(
            "sreq-phase5-n2")
        self.assertEqual(result["status"], "object_persisted")
        self.assertEqual(result["legacyAttachStatus"], "not_requested")
        self.assertEqual(result["setDigestVersion"], "v1")
        self.assertEqual(result["manifestSha256"],
                         pev.compute_manifest_sha256(manifest))
        self.assertEqual(result["signerId"], self.basis["signerId"])
        self.assertEqual(result["publicKeySha256"],
                         self.basis["publicKeySha256"])
        object_sha = result["signatureObjectSha256"]
        self.assertEqual(
            result["signedManifestUri"], "/v1/signed-manifests/" + object_sha)
        self.assertEqual(result["signedManifestSizeBytes"], len(raw))
        self.assertLessEqual(len(raw), 8 * 1024 * 1024)
        bundle = json.loads(raw.decode("utf-8"))
        self.assertEqual(bundle["mediaType"], pev.BUNDLE_MEDIA_TYPE)
        self.assertIn("dsseEnvelope", bundle)
        payload = base64.b64decode(
            bundle["dsseEnvelope"]["payload"].encode("ascii"))
        statement = json.loads(payload.decode("utf-8"))
        self.assertEqual(
            statement.get("_type"), "https://in-toto.io/Statement/v1")
        self.assertEqual(statement["predicateType"], pev.MANIFEST_PREDICATE)
        self.assertEqual(statement["subject"], [{
            "name": REPOSITORY[len("oci://"):],
            "digest": {"sha256": DIGEST_HEX},
        }])
        self.assertEqual(statement["predicate"], manifest)
        self.assertNotIn(COSIGN_PASSWORD, raw.decode("utf-8"))
        self.assertNotIn(SIGNER_TOKEN, raw.decode("utf-8"))
        verify_request = self._precise_verify_request(raw, manifest)
        status, receipt, _, _ = self._http(
            self.verifier_server.server_port, "POST",
            "/v1/verify-evidence", body=verify_request,
            headers={"Authorization": "Bearer " + VERIFIER_TOKEN})
        self.assertEqual(status, 200, receipt)
        self.assertEqual(receipt["status"], "verified")
        self.assertEqual(receipt["trust"], self.basis)
        self.assertEqual(
            self._calls(self.verifier_calls, "POST", "/v1/verify"), [])

        state = self.signer_mod.get_state()
        real_runner = self.signer_mod.get_precise_runner()
        self.assertIsNotNone(real_runner)

        class CountingRunner:
            def __init__(self, delegate):
                self.delegate = delegate
                self.sign_calls = 0
                self.attach_calls = 0

            def sign(self, req):
                self.sign_calls += 1
                return self.delegate.sign(req)

            def is_attached(self, req, obj_sha):
                self.attach_calls += 1
                return False

            def attach(self, req, obj_sha, bundle):
                self.attach_calls += 1

        runner = CountingRunner(real_runner)
        replay = self.signer_mod.process_sign_manifest(
            request, state=state, runner=runner)
        self.assertEqual(replay["status"], "object_persisted")
        self.assertEqual(replay["signatureObjectSha256"], object_sha)
        self.assertEqual(runner.sign_calls, 0)
        self.assertEqual(runner.attach_calls, 0)

        conflict = copy.deepcopy(request)
        conflict["setDigest"] = "9" * 64
        conflict["requestDigest"] = self.signer_mod.request_digest(conflict)
        with self.assertRaises(self.signer_mod.SignerStateError) as ctx:
            self.signer_mod.process_sign_manifest(conflict, state=state)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "signing_request_conflict")

        temp_restart = tempfile.TemporaryDirectory(
            prefix="crl-phase5-restart-")
        self.addCleanup(temp_restart.cleanup)
        restart_state = Path(temp_restart.name) / "signer-state.db"
        for suffix in ("", "-wal", "-shm"):
            source = Path(str(self.state_db) + suffix)
            if source.exists():
                shutil.copyfile(source, Path(str(restart_state) + suffix))
        with mock.patch.dict(os.environ, {
                "SIGNER_STATE_DB": str(restart_state)}, clear=False):
            module2 = _load_module(
                "phase5_signer_restart", SERVICES / "signer_service.py")
            try:
                runner2 = CountingRunner(module2.get_precise_runner())
                replay2 = module2.process_sign_manifest(
                    request, state=module2.get_state(), runner=runner2)
                self.assertEqual(replay2["status"], "object_persisted")
                self.assertEqual(
                    replay2["signatureObjectSha256"], object_sha)
                self.assertEqual(runner2.sign_calls, 0)
                self.assertEqual(runner2.attach_calls, 0)
            finally:
                module2._close_state()

        with mock.patch.dict(
                os.environ, {"SIGNER_PRECISE_MODE": ""}, clear=False):
            module3 = _load_module(
                "phase5_signer_disabled", SERVICES / "signer_service.py")
            try:
                disabled_request = copy.deepcopy(request)
                disabled_request["signingRequestId"] = "sreq-phase5-disabled"
                disabled_request["requestDigest"] = (
                    module3.request_digest(disabled_request))
                with self.assertRaises(
                        module3.SignerStateError) as ctx3:
                    module3.process_sign_manifest(disabled_request)
                self.assertEqual(ctx3.exception.code,
                                 "precise_mode_unsupported")
                self.assertEqual(ctx3.exception.status, 409)
            finally:
                module3._close_state()

        status, _, _, headers = self._http(
            self.signer_server.server_port, "POST", "/v1/sign-manifest",
            body=request)
        self.assertEqual(status, 401)
        self.assertNotIn("Location", headers)
        status, _, raw_download, headers = self._http(
            self.signer_server.server_port, "GET",
            "/v1/signed-manifests/" + object_sha,
            headers={"Authorization": "Bearer " + SIGNER_TOKEN})
        self.assertEqual(status, 200)
        self.assertEqual(raw_download, raw)
        self.assertNotIn("Location", headers)
        status, _, _, _ = self._http(
            self.signer_server.server_port, "GET",
            "/v1/signed-manifests/" + "0" * 64,
            headers={"Authorization": "Bearer " + SIGNER_TOKEN})
        self.assertEqual(status, 404)
        with self.assertRaises(self.signer_mod.SignerStateError) as ctx:
            state.put_blob("0" * 64, b"x" * (8 * 1024 * 1024 + 1))
        self.assertEqual(ctx.exception.status, 413)

        bad_manifest_request = copy.deepcopy(request)
        bad_manifest_request["signingRequestId"] = "sreq-phase5-bad-manifest"
        bad_manifest_request["manifestSha256"] = "0" * 64
        bad_manifest_request["requestDigest"] = (
            self.signer_mod.request_digest(bad_manifest_request))
        bad_state = SignerStateFactory(self.signer_mod)
        try:
            with self.assertRaises(self.signer_mod.SignerStateError) as ctx:
                self.signer_mod.process_sign_manifest(
                    bad_manifest_request, state=bad_state)
        finally:
            bad_state.close()
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "precise_sign_failed")

        bad_key_request = self._sign_request(
            "sreq-phase5-bad-key", manifest,
            basis=dict(self.basis, publicKeySha256="0" * 64))
        bad_key_state = SignerStateFactory(self.signer_mod)
        try:
            with self.assertRaises(self.signer_mod.SignerStateError) as ctx:
                self.signer_mod.process_sign_manifest(
                    bad_key_request, state=bad_key_state)
        finally:
            bad_key_state.close()
        self.assertIn(ctx.exception.code,
                      ("public_key_mismatch", "signer_key_unavailable"))

    def test_n3_verifier_precise_policy_actual_key_and_real_negatives(
            self) -> None:
        manifest, _request, result, raw = self._sign_manifest_roundtrip(
            "sreq-phase5-n3")
        object_sha = result["signatureObjectSha256"]
        verify_request = self._precise_verify_request(raw, manifest)
        status, receipt, _, _ = self._http(
            self.verifier_server.server_port, "POST",
            "/v1/verify-evidence", body=verify_request,
            headers={"Authorization": "Bearer " + VERIFIER_TOKEN})
        self.assertEqual(status, 200, receipt)
        self.assertEqual(receipt["status"], "verified")
        self.assertEqual(receipt["trust"], self.basis)
        from crl.verifier_client import VerifierClient
        client = VerifierClient(self.verifier_url, VERIFIER_TOKEN)
        accepted = client.verify_evidence(
            verify_request, expected_basis=self.basis,
            expected_statement_sha256=pev.derive_statement_sha256(raw))
        self.assertEqual(accepted["status"], "verified")
        wrong_basis = dict(self.basis, trustAnchorDigest="d" * 64)
        rejected_client = client.verify_evidence(
            verify_request, expected_basis=wrong_basis,
            expected_statement_sha256=pev.derive_statement_sha256(raw))
        self.assertNotEqual(rejected_client["status"], "verified")
        self.assertEqual(rejected_client["error_code"],
                         "verifier_identity_mismatch")

        temp = tempfile.TemporaryDirectory(prefix="crl-phase5-verifier-")
        self.addCleanup(temp.cleanup)
        temp_path = Path(temp.name)
        wrong_policy = {
            "publicKeyPath": str(self.other_public_key),
            "signerId": SIGNER_ID,
            "publicKeySha256": self.other_public_key_sha,
            "trustAnchorDigest": TRUST_ANCHOR,
            "allowedImagePrefixes": ["harbor.crl:5080/"],
            "requiredAttestations": [],
        }
        wrong_policy_path = temp_path / "wrong-precise-policy.json"
        wrong_policy_path.write_text(json.dumps(wrong_policy), encoding="utf-8")
        with mock.patch.dict(os.environ, {
                "PRECISE_POLICY_PATH": str(wrong_policy_path),
                "VERIFIER_TOKEN": VERIFIER_TOKEN,
                "TRUST_POLICY_PATH": str(self.legacy_policy_path)},
                clear=False):
            wrong_module = _load_module(
                "phase5_verifier_wrong_key",
                SERVICES / "verifier_service.py")
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0), wrong_module.VerifierHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                status, wrong_receipt, _, _ = self._http(
                    server.server_port, "POST", "/v1/verify-evidence",
                    body=verify_request,
                    headers={"Authorization": "Bearer " + VERIFIER_TOKEN})
                self.assertEqual(status, 200, wrong_receipt)
                self.assertEqual(wrong_receipt["status"], "rejected")
                self.assertNotEqual(wrong_receipt["status"], "verified")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

        bundle = json.loads(raw.decode("utf-8"))
        tampered_sig = copy.deepcopy(bundle)
        sig_b64 = tampered_sig["dsseEnvelope"]["signatures"][0]["sig"]
        sig_bytes = bytearray(base64.b64decode(sig_b64.encode("ascii")))
        sig_bytes[0] ^= 0x01
        tampered_sig["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(
            bytes(sig_bytes)).decode("ascii")
        sig_raw = json.dumps(
            tampered_sig, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")
        sig_request = self._precise_verify_request(sig_raw, manifest)
        status, sig_receipt, _, _ = self._http(
            self.verifier_server.server_port, "POST",
            "/v1/verify-evidence", body=sig_request,
            headers={"Authorization": "Bearer " + VERIFIER_TOKEN})
        self.assertEqual(status, 200, sig_receipt)
        self.assertEqual(sig_receipt["status"], "rejected")

        tampered_payload_bundle = copy.deepcopy(bundle)
        payload = json.loads(base64.b64decode(
            tampered_payload_bundle["dsseEnvelope"]["payload"].encode(
                "ascii")).decode("utf-8"))
        payload["predicate"]["tampered"] = "yes"
        new_payload = json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")
        tampered_payload_bundle["dsseEnvelope"]["payload"] = base64.b64encode(
            new_payload).decode("ascii")
        payload_raw = json.dumps(
            tampered_payload_bundle, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")
        new_manifest_sha = pev.compute_manifest_sha256(payload["predicate"])
        payload_request = self._precise_verify_request(
            payload_raw, manifest, statement_sha=_sha256(new_payload),
            manifest_sha=new_manifest_sha)
        status, payload_receipt, _, _ = self._http(
            self.verifier_server.server_port, "POST",
            "/v1/verify-evidence", body=payload_request,
            headers={"Authorization": "Bearer " + VERIFIER_TOKEN})
        self.assertEqual(status, 200, payload_receipt)
        self.assertEqual(payload_receipt["status"], "rejected")

        def settings_for(policy_value, key_path=None):
            policy_path = temp_path / (
                "policy-" + stable_id("p", repr(policy_value)) + ".json")
            policy = dict(policy_value)
            if key_path is not None:
                policy["publicKeyPath"] = str(key_path)
            policy_path.write_text(
                json.dumps(policy, sort_keys=True), encoding="utf-8")
            with mock.patch.dict(os.environ, {
                    "PRECISE_POLICY_PATH": str(policy_path)}, clear=False):
                return self.verifier_mod.precise_settings()

        valid_policy = {
            "publicKeyPath": str(self.public_key),
            "signerId": SIGNER_ID,
            "publicKeySha256": self.public_key_sha,
            "trustAnchorDigest": TRUST_ANCHOR,
        }
        settings = settings_for(valid_policy)
        self.assertIsNotNone(settings)
        self.assertEqual(
            settings["precisePolicyDigest"],
            "sha256:" + _sha256(json.dumps(
                valid_policy, sort_keys=True).encode("utf-8")))
        self.assertEqual(
            settings["publicKeySha256"], self.public_key_sha)
        self.assertEqual(settings["trustAnchorDigest"], TRUST_ANCHOR)
        self.assertNotEqual(
            settings["trustAnchorDigest"], settings["precisePolicyDigest"])
        self.assertEqual(
            settings["publicKeyBytes"], self.public_key.read_bytes())
        for name in ("signerId", "publicKeySha256", "trustAnchorDigest",
                     "publicKeyPath"):
            missing = dict(valid_policy)
            missing.pop(name)
            with self.subTest(missing_policy_field=name):
                self.assertIsNone(settings_for(missing))
        self.assertIsNone(settings_for(
            dict(valid_policy, publicKeySha256="0" * 64)))
        self.assertIsNone(settings_for(
            dict(valid_policy, publicKeyPath=str(temp_path / "missing.pub"))))
        other_key_path = temp_path / "other-copy.pub"
        shutil.copyfile(self.other_public_key, other_key_path)
        self.assertIsNone(settings_for(valid_policy, key_path=other_key_path))

        swapped_key = temp_path / "swap.pub"
        shutil.copyfile(self.public_key, swapped_key)
        swap_policy = dict(valid_policy, publicKeyPath=str(swapped_key))
        swap_policy_path = temp_path / "swap-policy.json"
        swap_policy_path.write_text(
            json.dumps(swap_policy, sort_keys=True), encoding="utf-8")
        original_key_bytes = swapped_key.read_bytes()
        with mock.patch.dict(os.environ, {
                "PRECISE_POLICY_PATH": str(swap_policy_path),
                "VERIFIER_TOKEN": VERIFIER_TOKEN,
                "TRUST_POLICY_PATH": str(self.legacy_policy_path)},
                clear=False):
            mod = _load_module(
                "phase5_verifier_swap", SERVICES / "verifier_service.py")
            observed = {}
            original_settings = mod.precise_settings

            def swap_after_settings():
                result_settings = original_settings()
                swapped_key.write_bytes(self.other_public_key.read_bytes())
                return result_settings

            def fake_cosign(bundle_path, predicate_type, subject_digest,
                            public_key_path, *, timeout_seconds=30.0):
                observed["key_bytes"] = Path(public_key_path).read_bytes()
                observed["bundle"] = Path(bundle_path).read_bytes()

            with mock.patch.object(
                    mod, "precise_settings", swap_after_settings), \
                    mock.patch.object(mod, "run_precise_cosign", fake_cosign):
                handler = mod.VerifierHandler.__new__(mod.VerifierHandler)
                handler.headers = {
                    "Authorization": "Bearer " + VERIFIER_TOKEN,
                    "Content-Type": "application/json",
                    "Content-Length": str(len(json.dumps(
                        verify_request).encode("utf-8"))),
                }
                handler.path = "/v1/verify-evidence"
                handler.rfile = __import__("io").BytesIO(
                    json.dumps(verify_request).encode("utf-8"))
                captured = {}

                class Conn:
                    def settimeout(self, _timeout):
                        pass

                    def shutdown(self, _how):
                        pass

                    def close(self):
                        pass

                handler.connection = Conn()
                handler.wfile = __import__("io").BytesIO()
                handler.send_response = lambda status_code: captured.update(
                    status_code=status_code)
                handler.send_header = lambda *_args: None
                handler.end_headers = lambda: None
                handler.handle_precise()
                self.assertEqual(captured.get("status_code"), 200)
            self.assertEqual(observed.get("key_bytes"), original_key_bytes)
            self.assertEqual(observed.get("bundle"), raw)
            self.assertIsNone(mod.precise_settings())

        with mock.patch.dict(os.environ, {"PRECISE_POLICY_PATH": ""},
                             clear=False):
            self.assertIsNone(self.verifier_mod.precise_settings())
            status, body, _, _ = self._http(
                self.verifier_server.server_port, "POST",
                "/v1/verify-evidence", body=verify_request,
                headers={"Authorization": "Bearer " + VERIFIER_TOKEN})
            self.assertEqual(status, 503)
            self.assertNotEqual(status, 200)

    def test_n4_legacy_history_gap_and_api_distinction(self) -> None:
        legacy_set = "7" * 64
        for index, status in enumerate((
                "verification_failed_after_sign", "verified_after_sign")):
            op_id = f"op-legacy-{status}"
            self.conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, created_at, queued_at, "
                "updated_at, result_json) VALUES (?, "
                "'attest-crl-observation', 'ociArtifact', ?, ?, ?, ?, 'test', "
                "?, 'succeeded', ?, ?, ?, ?)",
                (op_id, REPOSITORY, "sha256:" + DIGEST_HEX, ARTIFACT_ID,
                 json.dumps({
                     "operationType": "attest-crl-observation",
                     "manifestSnapshot": {
                         "setDigest": legacy_set, "setDigestVersion": "v1",
                         "precisePolicyDigest": "p", "signerId": "s",
                         "publicKeySha256": "k", "trustAnchorDigest": "a",
                     }}, sort_keys=True),
                 "legacy-key-" + str(index), TS, TS, TS,
                 json.dumps({"manifestStatus": "verified"})))
        self.conn.commit()
        legacy_ops_before = [
            tuple(row) for row in self.conn.execute(
                "SELECT * FROM operations WHERE id LIKE 'op-legacy-%' "
                "ORDER BY id").fetchall()]
        gap = compute_artifact_eligibility(
            self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
        att_gap = gap["gaps"]["crlObservationAttestations"]["sbom"]
        self.assertEqual(att_gap["status"], "missing")
        self.assertTrue(att_gap["observationsComplete"])
        self.assertNotEqual(att_gap["status"], "available")
        self.assertNotEqual(att_gap["status"], "rejected")
        attest_op = next(
            op for op in gap["operations"]
            if op["operationType"] == "attest-crl-observation")
        self.assertTrue(attest_op["eligible"])
        self.assertTrue(attest_op["recommended"])
        port = self._start_api()
        status, operation, _, _ = self._api_get(
            port, "/api/v1/operations/op-legacy-verified_after_sign")
        self.assertEqual(status, 200)
        self.assertIsNone(operation["signature"])
        status, detail, detail_raw, _ = self._api_get(
            port, f"/api/v1/artifacts/{ARTIFACT_ID}")
        self.assertEqual(status, 200)
        self.assertIsNone(detail["crlObservationAttestations"]["sbom"])
        self.assertNotIn("fixed trust policy",
                         detail_raw.decode("utf-8").lower())
        self.assertNotIn("verification_failed_after_sign",
                         detail_raw.decode("utf-8"))
        status, listing, listing_raw, _ = self._api_get(
            port, "/api/v1/artifacts")
        self.assertEqual(status, 200)
        listed = next(item for item in listing["artifacts"]
                      if item["id"] == ARTIFACT_ID)
        self.assertIsNone(listed["crlObservationAttestations"]["sbom"])
        self.assertEqual(
            [tuple(row) for row in self.conn.execute(
                "SELECT * FROM operations WHERE id LIKE 'op-legacy-%' "
                "ORDER BY id").fetchall()],
            legacy_ops_before)

        current_set = pev.compute_set_digest_v1(pev.crl_observation_members(
            self.conn, ARTIFACT_ID, observation_group="sbom"))

        def insert_precise_failure(op_id, failure_stage, manifest_status,
                                   reason, created_at):
            payload = {
                "preciseAttestation": True,
                "manifestStatus": manifest_status,
                "failureStage": failure_stage,
                "reason": reason,
                "setDigest": current_set,
                "setDigestVersion": "v1",
                **self.basis,
            }
            self.conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, error_code, "
                "result_json, created_at, queued_at, updated_at) "
                "VALUES (?, 'attest-crl-observation', 'ociArtifact', ?, ?, ?, "
                "?, 'test', ?, 'failed', ?, ?, ?, ?, ?)",
                (op_id, REPOSITORY, "sha256:" + DIGEST_HEX, ARTIFACT_ID,
                 json.dumps({
                     "operationType": "attest-crl-observation", "observationGroup": "sbom",
                     "target": {
                         "kind": "ociArtifact", "artifactId": ARTIFACT_ID,
                         "repositoryUri": REPOSITORY,
                         "digest": "sha256:" + DIGEST_HEX,
                     }}, sort_keys=True),
                 "key-" + op_id, reason, json.dumps(payload, sort_keys=True),
                 created_at, created_at, created_at))
            self.conn.commit()

        insert_precise_failure(
            "op-precise-signer-rejected", "signer", "rejected",
            "signer_rejected", "2026-01-03T00:00:00+00:00")
        att_gap = compute_artifact_eligibility(
            self.conn, self.config, self.config.objects_dir, ARTIFACT_ID
        )["gaps"]["crlObservationAttestations"]["sbom"]
        self.assertEqual(att_gap["status"], "rejected")
        self.assertEqual(att_gap["reasonCode"], "signer_rejected")
        status, detail, _, _ = self._api_get(
            port, f"/api/v1/artifacts/{ARTIFACT_ID}")
        self.assertEqual(status, 200)
        signer_att = detail["crlObservationAttestations"]["sbom"]
        self.assertEqual(signer_att["latestStatus"], "signer_rejected")
        self.assertEqual(signer_att["error"]["code"], "signer_rejected")
        self.assertEqual(signer_att["status"], "rejected")
        self.assertNotIn("fixed trust policy",
                         signer_att["error"]["message"].lower())

        insert_precise_failure(
            "op-precise-manifest-rejected", "verifier", "rejected",
            "verifier_rejected", "2026-01-03T00:00:01+00:00")
        att_gap = compute_artifact_eligibility(
            self.conn, self.config, self.config.objects_dir, ARTIFACT_ID
        )["gaps"]["crlObservationAttestations"]["sbom"]
        self.assertEqual(att_gap["status"], "rejected")
        self.assertEqual(att_gap["reasonCode"], "verifier_rejected")
        status, detail, _, _ = self._api_get(
            port, f"/api/v1/artifacts/{ARTIFACT_ID}")
        manifest_att = detail["crlObservationAttestations"]["sbom"]
        self.assertEqual(manifest_att["latestStatus"],
                         "precise_manifest_rejected")
        self.assertEqual(manifest_att["error"]["code"], "verifier_rejected")
        self.assertNotEqual(manifest_att["latestStatus"],
                            signer_att["latestStatus"])
        self.assertNotIn("fixed trust policy",
                         manifest_att["error"]["message"].lower())

        insert_precise_failure(
            "op-precise-exec-error", "verifier", "execution_error",
            "verifier_execution_error", "2026-01-03T00:00:02+00:00")
        att_gap = compute_artifact_eligibility(
            self.conn, self.config, self.config.objects_dir, ARTIFACT_ID
        )["gaps"]["crlObservationAttestations"]["sbom"]
        self.assertEqual(att_gap["status"], "execution_error")
        status, detail, _, _ = self._api_get(
            port, f"/api/v1/artifacts/{ARTIFACT_ID}")
        exec_att = detail["crlObservationAttestations"]["sbom"]
        self.assertEqual(exec_att["latestStatus"],
                         "precise_manifest_execution_error")
        self.assertEqual(exec_att["status"], "execution_error")
        self.assertNotEqual(exec_att["error"]["code"],
                            manifest_att["error"]["code"])

        with self.subTest(case="stale_after_set_change"):
            self.setUp()
            claimed, exit_code = self._sign_sbom()
            self.assertEqual(exit_code, 0)
            old_payload = json.loads(self._operation(claimed["id"])[
                "result_json"])
            old_row = self._signed_rows()[0]
            later = TS_LATE
            raw = _statement_bytes("new-member")
            sha = _sha256(raw)
            self.store.put(raw, sha)
            self.conn.execute(
                "UPDATE evidence_records SET last_seen_at = ?, observed_at = ? "
                "WHERE id = 'ev-cdx'", (later, later))
            self.conn.execute(
                "INSERT INTO evidence_records (id, artifact_id, "
                "application_id, subject_kind, subject_uri, "
                "subject_digest_algorithm, subject_digest_hex, predicate_type, "
                "producer_id, discovery_method, envelope_sha256, "
                "envelope_size_bytes, envelope_storage_uri, statement_sha256, "
                "statement_size_bytes, statement_storage_uri, "
                "statement_media_type, observed_at, last_seen_at, status, "
                "summary_json) VALUES ('ev-cdx-2', ?, 'app', 'ociArtifact', ?, "
                "'sha256', ?, ?, 'crl-observation', 'crl_observation', ?, ?, "
                "?, ?, ?, ?, 'application/json', ?, ?, "
                "'discovered_unverified', '{}')",
                (ARTIFACT_ID, REPOSITORY, DIGEST_HEX, CDX, sha, len(raw),
                 "objects://sha256/" + sha, sha, len(raw),
                 "objects://sha256/" + sha, later, later))
            self.conn.commit()
            gap = compute_artifact_eligibility(
                self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
            self.assertEqual(
                gap["gaps"]["crlObservationAttestations"]["sbom"]["status"], "stale")
            port = self._start_api()
            status, detail, _, _ = self._api_get(
                port, f"/api/v1/artifacts/{ARTIFACT_ID}")
            att = detail["crlObservationAttestations"]["sbom"]
            self.assertEqual(att["status"], "stale")
            self.assertEqual(att["latestStatus"], "stale")
            self.assertNotEqual(att["latestStatus"],
                                "precise_manifest_verified")
            self.assertEqual(len(self._signed_rows()), 1)
            self.assertEqual(
                self._signed_rows()[0]["signature_object_sha256"],
                old_row["signature_object_sha256"])
            self.assertEqual(
                old_payload["signatureObjectSha256"],
                old_row["signature_object_sha256"])
            signature_sha = old_row["signature_object_sha256"]
            self.assertIn(signature_sha, referenced_sha256(self.conn))
            orphan = b"unreferenced control"
            orphan_sha = _sha256(orphan)
            self.store.put(orphan, orphan_sha)
            clean_orphans(self.store, self.conn, now_epoch=time.time() + 1,
                          ttl_seconds=0)
            self.assertIsNone(self.store.get(orphan_sha))
            self.assertIsNotNone(self.store.get(signature_sha))
            status, _, material_raw, _ = self._api_get(
                port, "/api/v1/evidence/ev-cdx-2/verification-request")
            self.assertEqual(status, 200)
            material = json.loads(material_raw)
            self.assertFalse(material.get("available", False))

    def test_n5_counts_single_verify_failure_and_object_corruption(
            self) -> None:
        claimed, exit_code = self._sign_sbom()
        self.assertEqual(exit_code, 0)
        payload = json.loads(self._operation(claimed["id"])["result_json"])
        object_sha = payload["signatureObjectSha256"]
        current_set = payload["setDigest"]
        port = self._start_api()
        status, _, material_raw, _ = self._api_get(
            port, "/api/v1/evidence/ev-cdx/verification-request")
        material = json.loads(material_raw)
        self.assertTrue(material["available"])
        verify_op_id = "op-verify-x-fail-" + stable_id("x", self.tmp.name)
        verify_claimed = self._insert_verify_manifest_operation(
            op_id=verify_op_id, evidence_id="ev-cdx",
            request_metadata=material["request"],
            snapshot_set_digest=current_set,
            evidence_statement_sha=self.seed_shas[0])
        exit_code = self._worker()._execute(verify_claimed)
        self.assertEqual(exit_code, 0)
        gap = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 1)
        self.assertEqual(gap["latestVerifiedObservedAt"], TS)

        from crl.verifier_client import VerifierClient
        verify_y_id = "op-verify-y-fail-" + stable_id("y", self.tmp.name)
        verify_y_claimed = self._insert_verify_manifest_operation(
            op_id=verify_y_id, evidence_id="ev-vuln",
            request_metadata=material["request"],
            snapshot_set_digest=current_set,
            evidence_statement_sha=self.seed_shas[1])
        with mock.patch.object(
                VerifierClient, "verify_evidence",
                return_value={
                    "status": "rejected",
                    "error_code": None,
                    "error_message": None,
                    "receipt": {"requestId": verify_y_id},
                    "trust": dict(self.basis),
                }):
            exit_code = self._worker()._execute(verify_y_claimed)
        self.assertNotEqual(exit_code, 0)
        records = self.conn.execute(
            "SELECT evidence_id, status FROM evidence_verification_records "
            "ORDER BY created_at, id").fetchall()
        self.assertEqual(
            [(row["evidence_id"], row["status"]) for row in records],
            [("ev-cdx", "verified")])
        gap = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertEqual(gap["manifests"]["sbom"]["status"], "verified")
        self.assertNotEqual(gap["manifests"]["vuln"]["status"], "verified")
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(gap["manifests"]["sbom"]["memberVerifiedCount"], 1)
        self.assertEqual(gap["latestVerifiedObservedAt"], TS)
        statuses = {
            row["evidenceId"]: row["status"]
            for row in gap["members"]["items"]}
        self.assertEqual(statuses["ev-cdx"], "verified")
        self.assertNotEqual(statuses["ev-vuln"], "verified")

        with self.subTest(case="same_length_object_tamper"):
            self.setUp()
            claimed, exit_code = self._sign_sbom()
            self.assertEqual(exit_code, 0)
            payload = json.loads(self._operation(claimed["id"])[
                "result_json"])
            object_sha = payload["signatureObjectSha256"]
            object_path = self.store._object_path(object_sha)
            data = bytearray(object_path.read_bytes())
            data[-1] ^= 0x01
            object_path.write_bytes(bytes(data))
            with self.assertRaises(ValueError):
                self.store.get(object_sha)
            gap = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store)
            self.assertNotEqual(gap["manifests"]["sbom"]["status"], "verified")
            self.assertEqual(gap["manifests"]["sbom"]["memberVerifiedCount"], 0)
            self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
            self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
            self.assertIsNone(gap["latestVerifiedObservedAt"])
            eligibility = compute_artifact_eligibility(
                self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
            att_gap = eligibility["gaps"]["crlObservationAttestations"]["sbom"]
            self.assertIn(att_gap["status"], ("invalid", "execution_error"))
            self.assertEqual(len(self._signed_rows()), 1)
            self.assertEqual(self._operation(claimed["id"])["status"],
                             "succeeded")
            port = self._start_api()
            status, detail, _, _ = self._api_get(
                port, f"/api/v1/artifacts/{ARTIFACT_ID}")
            att = detail["crlObservationAttestations"]["sbom"]
            self.assertEqual(att["status"], "invalid")
            self.assertEqual(att["latestStatus"], "precise_manifest_invalid")
            status, _, material_raw, _ = self._api_get(
                port, "/api/v1/evidence/ev-cdx/verification-request")
            self.assertFalse(json.loads(material_raw).get("available", False))

            new_claimed = self._claim_group("sbom", "repair")
            exit_code = self._worker()._execute(new_claimed)
            self.assertEqual(exit_code, 0)
            rows = self._signed_rows()
            self.assertEqual(len(rows), 2)
            self.assertIn(object_sha,
                          [row["signature_object_sha256"] for row in rows])
            new_payload = json.loads(self._operation(new_claimed["id"])[
                "result_json"])
            self.assertNotEqual(
                new_payload["signatureObjectSha256"], object_sha)

        with self.subTest(case="missing_object"):
            self.setUp()
            claimed, exit_code = self._sign_sbom()
            self.assertEqual(exit_code, 0)
            payload = json.loads(self._operation(claimed["id"])[
                "result_json"])
            object_sha = payload["signatureObjectSha256"]
            self.store._object_path(object_sha).unlink()
            gap = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store)
            self.assertNotEqual(gap["manifests"]["sbom"]["status"], "verified")
            self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
            self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
            eligibility = compute_artifact_eligibility(
                self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
            self.assertEqual(
                eligibility["gaps"]["crlObservationAttestations"]["sbom"]["status"],
                "missing")
            self.assertEqual(len(self._signed_rows()), 1)

        with self.subTest(case="basis_change_degrades_verified"):
            self.setUp()
            claimed, exit_code = self._sign_sbom()
            self.assertEqual(exit_code, 0)
            changed = dict(self.basis, trustAnchorDigest="f" * 64)
            self.config.expected_trust_anchor_digest = changed["trustAnchorDigest"]
            gap = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(changed.values()),
                object_store=self.store)
            self.assertNotEqual(gap["manifests"]["sbom"]["status"], "verified")
            self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
            self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
            self.assertIsNone(gap["latestVerifiedObservedAt"])
            eligibility = compute_artifact_eligibility(
                self.conn, self.config, self.config.objects_dir, ARTIFACT_ID)
            self.assertEqual(
                eligibility["gaps"]["crlObservationAttestations"]["sbom"]["status"],
                "stale")
            self.assertEqual(len(self._signed_rows()), 1)
            self.assertEqual(self._operation(claimed["id"])["status"],
                             "succeeded")

    def test_r2_f1_member_currentness_after_later_rejection_and_object_integrity(
            self) -> None:
        claimed, exit_code = self._sign_sbom()
        self.assertEqual(exit_code, 0)
        payload = json.loads(self._operation(claimed["id"])["result_json"])
        object_sha = payload["signatureObjectSha256"]
        current_set = payload["setDigest"]
        port = self._start_api()
        status, _, material_raw, _ = self._api_get(
            port, "/api/v1/evidence/ev-cdx/verification-request")
        material = json.loads(material_raw)
        self.assertTrue(material["available"])
        verify_x_id = "op-r2-x-" + stable_id("x", self.tmp.name)
        verify_x_claimed = self._insert_verify_manifest_operation(
            op_id=verify_x_id, evidence_id="ev-cdx",
            request_metadata=material["request"],
            snapshot_set_digest=current_set,
            evidence_statement_sha=self.seed_shas[0])
        self.assertEqual(self._worker()._execute(verify_x_claimed), 0)
        from crl.verifier_client import VerifierClient
        verify_y_id = "op-r2-y-" + stable_id("y", self.tmp.name)
        verify_y_claimed = self._insert_verify_manifest_operation(
            op_id=verify_y_id, evidence_id="ev-vuln",
            request_metadata=material["request"],
            snapshot_set_digest=current_set,
            evidence_statement_sha=self.seed_shas[1])
        with mock.patch.object(
                VerifierClient, "verify_evidence",
                return_value={
                    "status": "rejected",
                    "error_code": None,
                    "error_message": None,
                    "receipt": {"requestId": verify_y_id},
                    "trust": dict(self.basis),
                }):
            exit_code = self._worker()._execute(verify_y_claimed)
        self.assertNotEqual(exit_code, 0)
        gap = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertEqual(gap["manifests"]["sbom"]["status"], "verified")
        self.assertNotEqual(gap["manifests"]["vuln"]["status"], "verified")
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(gap["manifests"]["sbom"]["memberVerifiedCount"], 1)
        self.assertEqual(gap["latestVerifiedObservedAt"], TS)
        statuses = {
            row["evidenceId"]: row["status"]
            for row in gap["members"]["items"]}
        self.assertEqual(statuses["ev-cdx"], "verified")
        self.assertNotEqual(statuses["ev-vuln"], "verified")
        records_before = [
            tuple(row) for row in self.conn.execute(
                "SELECT * FROM evidence_verification_records ORDER BY id"
            ).fetchall()]
        self.assertEqual(len(records_before), 1)

        object_path = self.store._object_path(object_sha)
        original_raw = object_path.read_bytes()
        object_path.unlink()
        gap_missing = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertNotEqual(gap_missing["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(gap_missing["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap_missing["manifests"]["sbom"]["memberVerifiedCount"], 0)
        self.assertEqual(
            gap_missing["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertIsNone(gap_missing["latestVerifiedObservedAt"])
        missing_statuses = {
            row["evidenceId"]: row["status"]
            for row in gap_missing["members"]["items"]}
        self.assertNotEqual(missing_statuses["ev-cdx"], "verified")
        self.assertNotEqual(missing_statuses["ev-vuln"], "verified")
        self.assertEqual(
            [tuple(row) for row in self.conn.execute(
                "SELECT * FROM evidence_verification_records ORDER BY id"
            ).fetchall()],
            records_before)
        self.assertEqual(self._operation(verify_x_id)["status"], "succeeded")
        self.assertEqual(self._operation(verify_y_id)["status"], "failed")
        self.assertEqual(len(self._signed_rows()), 1)

        object_path.write_bytes(original_raw)
        gap_restored = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertEqual(gap_restored["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(gap_restored["manifests"]["sbom"]["memberVerifiedCount"], 1)
        self.assertEqual(gap_restored["latestVerifiedObservedAt"], TS)
        self.assertEqual({
            row["evidenceId"]: row["status"]
            for row in gap_restored["members"]["items"]}["ev-cdx"],
            "verified")

        tampered = bytearray(original_raw)
        tampered[-1] ^= 0x01
        object_path.write_bytes(bytes(tampered))
        gap_tampered = pev.compute_per_evidence_gap(
            self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
            object_store=self.store)
        self.assertNotEqual(gap_tampered["manifests"]["sbom"]["status"], "verified")
        self.assertEqual(gap_tampered["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap_tampered["manifests"]["sbom"]["memberVerifiedCount"], 0)
        self.assertEqual(
            gap_tampered["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertIsNone(gap_tampered["latestVerifiedObservedAt"])
        self.assertNotEqual({
            row["evidenceId"]: row["status"]
            for row in gap_tampered["members"]["items"]}["ev-cdx"],
            "verified")
        self.assertEqual(len(records_before), len(
            self.conn.execute(
                "SELECT * FROM evidence_verification_records").fetchall()))
        object_path.write_bytes(original_raw)

        with self.subTest(case="different_bound_object_neighbor"):
            self.setUp()
            claimed, exit_code = self._sign_sbom()
            self.assertEqual(exit_code, 0)
            payload = json.loads(self._operation(claimed["id"])[
                "result_json"])
            object_sha = payload["signatureObjectSha256"]
            current_set = payload["setDigest"]
            port = self._start_api()
            status, _, material_raw, _ = self._api_get(
                port, "/api/v1/evidence/ev-cdx/verification-request")
            material = json.loads(material_raw)
            self.assertTrue(material["available"])
            verify_x_id = "op-r2-neighbor-x-" + stable_id("x", self.tmp.name)
            self.assertEqual(self._worker()._execute(
                self._insert_verify_manifest_operation(
                    op_id=verify_x_id, evidence_id="ev-cdx",
                    request_metadata=material["request"],
                    snapshot_set_digest=current_set,
                    evidence_statement_sha=self.seed_shas[0])), 0)
            verify_y_id = "op-r2-neighbor-y-" + stable_id("y", self.tmp.name)
            with mock.patch.object(
                    VerifierClient, "verify_evidence",
                    return_value={
                        "status": "rejected",
                        "error_code": None,
                        "error_message": None,
                        "receipt": {"requestId": verify_y_id},
                        "trust": dict(self.basis),
                    }):
                self.assertNotEqual(self._worker()._execute(
                    self._insert_verify_manifest_operation(
                        op_id=verify_y_id, evidence_id="ev-vuln",
                        request_metadata=material["request"],
                        snapshot_set_digest=current_set,
                        evidence_statement_sha=self.seed_shas[1])), 0)
            neighbor_manifest, _neighbor_request, neighbor_result, neighbor_raw = (
                self._sign_manifest_roundtrip(
                    "sreq-r2-neighbor-" + stable_id("n", self.tmp.name)))
            neighbor_sha = neighbor_result["signatureObjectSha256"]
            self.assertNotEqual(neighbor_sha, object_sha)
            self.store.put(neighbor_raw, neighbor_sha)
            pev.insert_signed_manifest_object(
                self.conn, artifact_id=ARTIFACT_ID, subject_uri=REPOSITORY,
                subject_digest_hex=DIGEST_HEX,
                signature_object_sha256=neighbor_sha,
                storage_uri="objects://sha256/" + neighbor_sha,
                size_bytes=len(neighbor_raw),
                manifest_sha256=neighbor_result["manifestSha256"],
                set_digest=neighbor_result["setDigest"],
                signer_id=self.basis["signerId"],
                public_key_sha256=self.basis["publicKeySha256"],
                created_by_operation=claimed["id"])
            self.conn.commit()
            gap_before = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store)
            self.assertEqual(gap_before["evidence"]["verifiedEvidenceCount"], 1)
            self.assertEqual(gap_before["manifests"]["sbom"]["memberVerifiedCount"], 1)
            self.assertEqual(gap_before["latestVerifiedObservedAt"], TS)
            self.assertEqual({
                row["evidenceId"]: row["status"]
                for row in gap_before["members"]["items"]}["ev-cdx"],
                "verified")
            original_path = self.store._object_path(object_sha)
            original_raw = original_path.read_bytes()
            original_path.unlink()
            gap_neighbor = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store)
            self.assertNotEqual(gap_neighbor["manifests"]["sbom"]["status"], "verified")
            self.assertEqual(
                gap_neighbor["evidence"]["verifiedEvidenceCount"], 0)
            self.assertEqual(
                gap_neighbor["manifests"]["sbom"]["memberVerifiedCount"], 0)
            self.assertIsNone(gap_neighbor["latestVerifiedObservedAt"])
            self.assertNotEqual({
                row["evidenceId"]: row["status"]
                for row in gap_neighbor["members"]["items"]}["ev-cdx"],
                "verified")
            self.assertTrue(self.store._object_path(
                neighbor_sha).is_file())
            self.assertEqual(len(self._signed_rows()), 2)
            original_path.write_bytes(original_raw)
            gap_recovered = pev.compute_per_evidence_gap(
                self.conn, ARTIFACT_ID, basis=tuple(self.basis.values()),
                object_store=self.store)
            self.assertEqual(
                gap_recovered["evidence"]["verifiedEvidenceCount"], 1)
            self.assertEqual(
                gap_recovered["manifests"]["sbom"]["memberVerifiedCount"], 1)
            self.assertEqual(gap_recovered["latestVerifiedObservedAt"], TS)

    def test_r2_f2_terminal_recheck_observation_object_integrity(
            self) -> None:
        original_terminal = Worker._attest_precise_terminal
        from crl.operations.signer_client import SignerClient
        from crl.verifier_client import VerifierClient

        def assert_closed(exit_code, op_id):
            self.assertNotEqual(exit_code, 0)
            row = self._operation(op_id)
            self.assertEqual(row["status"], "failed")
            self.assertTrue(row["error_code"].startswith("crl_observation_"))
            self._assert_no_failure_object_fields(row)
            self.assertEqual(
                self._record_count("evidence_verification_records"), 0)
            self.assertEqual(self._calls(
                self.signer_calls, "POST", "/v1/sign"), [])
            self.assertEqual(self._calls(
                self.verifier_calls, "POST", "/v1/verify"), [])
            return row

        with self.subTest(case="delete_sbom_object_after_verified_receipt"):
            self.setUp()
            claimed = self._insert_attest_operation()
            sbom_path = self.store._object_path(self.seed_shas[0])
            self.assertTrue(sbom_path.is_file())
            captured = {}

            def delete_after_handler(self_worker, *args, **kwargs):
                result = original_terminal(self_worker, *args, **kwargs)
                self.assertEqual(result.get("status"), "succeeded")
                self.assertIn("signed_manifest_object", result)
                captured["object_sha"] = result[
                    "signed_manifest_object"]["signature_object_sha256"]
                sbom_path.unlink()
                return result

            with mock.patch.object(
                    Worker, "_attest_precise_terminal",
                    delete_after_handler):
                exit_code = self._worker()._execute(claimed)
            self.assertEqual(
                self._operation(claimed["id"])["error_code"],
                "crl_observation_object_missing")
            assert_closed(exit_code, claimed["id"])
            self.assertEqual(len(self._signed_rows()), 0)
            self.assertTrue(self.store._object_path(
                captured["object_sha"]).is_file())

        with self.subTest(case="same_length_tamper_vuln_object"):
            self.setUp()
            claimed = self._insert_attest_operation()
            vuln_path = self.store._object_path(self.seed_shas[1])
            original = vuln_path.read_bytes()

            def tamper_after_handler(self_worker, *args, **kwargs):
                result = original_terminal(self_worker, *args, **kwargs)
                self.assertEqual(result.get("status"), "succeeded")
                self.assertIn("signed_manifest_object", result)
                data = bytearray(original)
                data[-1] ^= 0x01
                vuln_path.write_bytes(bytes(data))
                return result

            with mock.patch.object(
                    Worker, "_attest_precise_terminal",
                    tamper_after_handler):
                exit_code = self._worker()._execute(claimed)
            row = assert_closed(exit_code, claimed["id"])
            self.assertIn(row["error_code"], (
                "crl_observation_object_missing",
                "crl_observation_digest_mismatch"))
            self.assertEqual(len(self._signed_rows()), 0)

        with self.subTest(case="history_and_orphan_bytes_preserved"):
            self.setUp()
            first_claimed, exit_code = self._run_real_attest()
            self.assertEqual(exit_code, 0)
            before_rows = self._signed_rows()
            self.assertEqual(len(before_rows), 1)
            before_row_tuple = tuple(before_rows[0])
            self.assertEqual(
                self._operation(first_claimed["id"])["status"], "succeeded")
            second_claimed = self._insert_attest_operation()
            sbom_path = self.store._object_path(self.seed_shas[0])

            def delete_after_second_handler(self_worker, *args, **kwargs):
                result = original_terminal(self_worker, *args, **kwargs)
                self.assertEqual(result.get("status"), "succeeded")
                sbom_path.unlink()
                return result

            with mock.patch.object(
                    Worker, "_attest_precise_terminal",
                    delete_after_second_handler):
                exit_code = self._worker()._execute(second_claimed)
            assert_closed(exit_code, second_claimed["id"])
            after_rows = self._signed_rows()
            self.assertEqual(len(after_rows), 1)
            self.assertEqual(tuple(after_rows[0]), before_row_tuple)
            self.assertEqual(
                self._operation(first_claimed["id"])["status"], "succeeded")

    def test_ui_artifact_verification_removed_and_manifest_signature_copy(
            self) -> None:
        runner_dir = tempfile.TemporaryDirectory(
            prefix="crl-phase5-ui-")
        self.addCleanup(runner_dir.cleanup)

        node_line = r"""
const fs = require("fs");
const vm = require("vm");
const appPath = process.argv[2];
class El {
  constructor(id) {
    this.id = id || "";
    this.className = "";
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.checked = false;
    this.style = {};
    this.attrs = Object.create(null);
    this.listeners = Object.create(null);
    this._innerHTML = "";
    this.classList = {add(){}, remove(){}, toggle(){}, contains(){return false;}};
  }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(v) { this._innerHTML = String(v); }
  addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
  getAttribute(n) { return Object.prototype.hasOwnProperty.call(this.attrs, n) ? this.attrs[n] : null; }
  setAttribute(n, v) { this.attrs[n] = String(v); }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  remove() {}
  appendChild() {}
  focus() {}
}
const elements = Object.create(null);
function getEl(id) { if (!elements[id]) elements[id] = new El(id); return elements[id]; }
const document = {
  getElementById: getEl,
  querySelector: function(sel) { return getEl("sel:" + sel); },
  querySelectorAll: function() { return []; },
  createElement: function(tag) { return new El(tag); },
  addEventListener: function() {},
  body: new El("body"),
};
const navigator = {clipboard: {writeText: function(v) { return Promise.resolve(); }}};
function FakeXHR() { this.open = function(){}; this.setRequestHeader = function(){}; this.send = function(){}; }
const window = {__CRL_TEST_MODE__: true};
const sandbox = {
  window: window,
  document: document,
  fetch: function(url) {
    const u = String(url);
    if (u === "/api/v1/healthz") return Promise.resolve({ok: true, status: 200, json: function() { return Promise.resolve({status: "ok"}); }});
    if (u === "/api/v1/summary") return Promise.resolve({ok: true, status: 200, json: function() { return Promise.resolve({applications:0,revisions:0,buildRuns:0,artifacts:0,evidenceRecords:0,operations:{queued:0,running:0,succeeded:0,failed:0}}); }});
    return Promise.resolve({ok: false, status: 404, json: function() { return Promise.resolve({}); }});
  },
  navigator: navigator,
  console: {log: function(){}, info: function(){}, warn: function(){}, error: function(){}, debug: function(){}},
  XMLHttpRequest: FakeXHR,
  setTimeout: function() { return 0; },
  setInterval: function() { return 0; },
  clearTimeout: function() {},
  clearInterval: function() {},
  validateProfileClient: function() { return null; },
};
vm.createContext(sandbox);
const index = fs.readFileSync(appPath.replace(/app\.js$/, "index.html"), "utf8");
for (const [,file] of index.matchAll(/<script src="\/([^"]+)"><\/script>/g)) {
  const path = appPath.replace(/app\.js$/, file);
  vm.runInContext(fs.readFileSync(path, "utf8"), sandbox, {filename: path});
}
const i = window.__crlInternals;
const line = i.crlObservationAttestationLine({latestStatus: "precise_manifest_verified", signedAt: null, manifestSha256: "a".repeat(64)});
process.stdout.write(JSON.stringify({
  line: line,
  retired: typeof i.validateEligibilitySnapshot === "undefined",
  copyVerified: i.crlObservationAttestationCopy("precise_manifest_verified"),
  copySignerRejected: i.crlObservationAttestationCopy("signer_rejected"),
  copyManifestRejected: i.crlObservationAttestationCopy("precise_manifest_rejected"),
  copyExecutionError: i.crlObservationAttestationCopy("precise_manifest_execution_error"),
  copyLegacyVerified: i.crlObservationAttestationCopy("verified_after_sign"),
  copyLegacyFailed: i.crlObservationAttestationCopy("verification_failed_after_sign"),
}));
"""
        line_path = Path(runner_dir.name) / "line.js"
        line_path.write_text(node_line, encoding="utf-8")
        proc2 = subprocess.run(
            [NODE, str(line_path), str(ROOT / "crl" / "static" / "app.js")],
            capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        data = json.loads(proc2.stdout)
        self.assertIn("CRL observation manifest signature",
                      data["line"])
        self.assertNotIn("fixed trust policy", data["line"].lower())
        self.assertTrue(data["retired"])
        for key in ("copyVerified", "copySignerRejected",
                    "copyManifestRejected", "copyExecutionError",
                    "copyLegacyVerified", "copyLegacyFailed"):
            text_value = str(data[key] or "")
            self.assertTrue(text_value, key)
            self.assertNotIn("fixed trust policy", text_value.lower(), key)
            self.assertNotIn("four attestations", text_value.lower(), key)
        self.assertIn("signer", data["copySignerRejected"].lower())
        self.assertIn("manifest", data["copyManifestRejected"].lower())
        self.assertIn("precise", data["copyManifestRejected"].lower())
        self.assertIn("execut", data["copyExecutionError"].lower())
        self.assertNotEqual(data["copySignerRejected"],
                            data["copyManifestRejected"])


class SignerStateFactory:
    def __new__(cls, module):
        return module.SignerState(":memory:")


if __name__ == "__main__":
    unittest.main()
