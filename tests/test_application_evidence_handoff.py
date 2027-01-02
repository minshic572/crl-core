from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crl import database, per_evidence_verification as pev
from crl.analysis.evidence import analyze_prepared_image, generate_bandit_evidence
from crl.analysis.workspace import Limits
from crl.config_v2 import AdapterV2, CredentialConfig, LimitsV2
from crl.config_v2_assembly import DictSecretResolver
from crl.evidence_types import APPLICATION_ANALYSIS_PREDICATE
from crl.object_store import ObjectStore
from crl.oci_manifest_resolution import (
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_OCI_MANIFEST,
)
from crl.operations.queue import claim_next, create_operation
from crl.operations import crl_observation_manifest as observation_manifest
from crl.scope_repositories import record_managed_repositories
from crl.shared import stable_id
from crl.worker import Worker
from tests.test_analysis_rootfs import archive
from tests.test_api import TestConfig

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ROOT / "trust-services"
EXAMPLE = SERVICES / "trust-example"
CONFIG_MEDIA = "application/vnd.oci.image.config.v1+json"
LAYER_MEDIA = "application/vnd.oci.image.layer.v1.tar"
PLATFORM = {"os": "linux", "architecture": "arm64"}
REQUESTED_PLATFORM = "linux/arm64"
TS = "2026-12-20T09:00:00+00:00"
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
SIGNER_TOKEN = "a5-signer-token"
VERIFIER_TOKEN = "a5-verifier-token"
ADMIN_TOKEN = "a5-admin-token"
COSIGN_PASSWORD = "A5_KEY_PASSWORD_MARKER"
SIGNER_ID = "a5-signer"
TRUST_ANCHOR = "b" * 64
CANARY = "A5_SOURCE_CANARY_OMIT"
NODE = os.environ.get("CRL_NODE", "node")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _generate_key(prefix: Path) -> tuple[Path, Path]:
    env = dict(os.environ)
    env["COSIGN_PASSWORD"] = COSIGN_PASSWORD
    subprocess.run(
        ["cosign", "generate-key-pair", "--output-key-prefix", str(prefix)],
        env=env, check=True, capture_output=True, text=True, timeout=60)
    return Path(str(prefix) + ".key"), Path(str(prefix) + ".pub")


def _spki_sha256(public_key: Path) -> str:
    result = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"],
        check=True, capture_output=True, timeout=30)
    return hashlib.sha256(result.stdout).hexdigest()


def _unpack_bundle(raw: bytes) -> dict:
    bundle = json.loads(raw.decode("utf-8"))
    payload = base64.b64decode(bundle["dsseEnvelope"]["payload"].encode("ascii"))
    return json.loads(payload.decode("utf-8"))


@unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
class ApplicationEvidenceHandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._trust_tmp = tempfile.TemporaryDirectory(prefix="crl-a5-trust-")
        temp = Path(cls._trust_tmp.name)
        cls.private_key, cls.public_key = _generate_key(temp / "cosign")
        cls.public_key_sha = _spki_sha256(cls.public_key)
        legacy_policy = json.loads(
            (EXAMPLE / "trust-policy.example.json").read_text(encoding="utf-8"))
        legacy_policy["publicKeyPath"] = str(cls.public_key)
        cls.legacy_policy_path = temp / "legacy-policy.json"
        cls.legacy_policy_path.write_text(
            json.dumps(legacy_policy), encoding="utf-8")
        precise_policy = {
            "publicKeyPath": str(cls.public_key),
            "signerId": SIGNER_ID,
            "publicKeySha256": cls.public_key_sha,
            "trustAnchorDigest": TRUST_ANCHOR,
            "allowedImagePrefixes": ["127.0.0.1:"],
            "requiredAttestations": [],
        }
        cls.precise_policy_path = temp / "precise-policy.json"
        cls.precise_policy_path.write_text(
            json.dumps(precise_policy, sort_keys=True), encoding="utf-8")
        cls.state_db = temp / "signer-state.db"
        cls.basis = {
            "precisePolicyDigest":
                "sha256:" + _sha256(cls.precise_policy_path.read_bytes()),
            "signerId": SIGNER_ID,
            "publicKeySha256": cls.public_key_sha,
            "trustAnchorDigest": TRUST_ANCHOR,
        }
        cls.env = mock.patch.dict(os.environ, {
            "SIGNER_TOKEN": SIGNER_TOKEN,
            "COSIGN_PRIVATE_KEY_PATH": str(cls.private_key),
            "ALLOWED_IMAGE_PREFIX": "127.0.0.1:",
            "SIGNER_PRECISE_MODE": "1",
            "SIGNER_STATE_DB": str(cls.state_db),
            "COSIGN_PASSWORD": COSIGN_PASSWORD,
            "VERIFIER_TOKEN": VERIFIER_TOKEN,
            "TRUST_POLICY_PATH": str(cls.legacy_policy_path),
            "PRECISE_POLICY_PATH": str(cls.precise_policy_path),
        }, clear=False)
        cls.env.start()
        cls.signer_mod = _load_module(
            "a5_signer_service", SERVICES / "signer_service.py")
        cls.verifier_mod = _load_module(
            "a5_verifier_service", SERVICES / "verifier_service.py")
        cls.signer_calls: list[tuple[str, str]] = []
        cls.verifier_calls: list[tuple[str, str]] = []
        cls._lock = threading.Lock()

        class SignerHandler(cls.signer_mod.SignerHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                with cls._lock:
                    cls.signer_calls.append(("POST", self.path))
                return super().do_POST()

            def do_GET(self):
                with cls._lock:
                    cls.signer_calls.append(("GET", self.path))
                return super().do_GET()

        class VerifierHandler(cls.verifier_mod.VerifierHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                with cls._lock:
                    cls.verifier_calls.append(("POST", self.path))
                return super().do_POST()

            def do_GET(self):
                with cls._lock:
                    cls.verifier_calls.append(("GET", self.path))
                return super().do_GET()

        cls.signer_server = ThreadingHTTPServer(("127.0.0.1", 0), SignerHandler)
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
        self.tmp = tempfile.TemporaryDirectory(prefix="crl-a5-db-")
        self.addCleanup(self.tmp.cleanup)
        self.config = self._make_config(self.tmp.name)
        self.conn = database.connect(self.config.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.store = ObjectStore(self.config.objects_dir)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app', 'app', 'app', ?)", (TS,))
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, max_attempts, created_at, "
            "queued_at, updated_at) VALUES ('op-scope', "
            "'sync-repository-selection', 'ociRepository', 'selection', NULL, "
            "NULL, '{}', 'fixture', 'scope-key', 'succeeded', 1, 1, ?, ?, ?)",
            (TS, TS, TS))
        self.objects: dict[str, tuple[str, bytes]] = {}
        self.requests: list[str] = []
        owner = self

        class Registry(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                owner.requests.append(self.path)
                item = owner.objects.get(self.path)
                if item is None:
                    self.send_error(404)
                    return
                media, body = item
                self.send_response(200)
                self.send_header("Content-Type", media)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = HTTPServer(("127.0.0.1", 0), Registry)
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, args=(0.01,))
        self.server_thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server_thread.join)
        self.addCleanup(self.server.shutdown)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.uri = f"oci://127.0.0.1:{self.server.server_port}/team/sub/app"
        record_managed_repositories(
            self.conn, adapter_id="oci.default",
            entries=[(self.uri, "app")],
            source_operation_id="op-scope", managed_at=TS)
        self.conn.commit()
        self.doc = SimpleNamespace(
            adapter_by_id={"oci.default": AdapterV2(
                "oci.default", "builtin.oci-distribution.v1", "oci",
                None, None, self.origin, True, None,
                CredentialConfig("none"), (), ())},
            limits=LimitsV2(2, 4096, 1, 5, 1))
        self.config._doc = self.doc
        with self._lock:
            self.signer_calls.clear()
            self.verifier_calls.clear()

    def _make_config(self, data_dir: str):
        config = TestConfig(data_dir)
        config.admin_token = ADMIN_TOKEN
        config.signer_url = self.signer_url
        config.signer_token = SIGNER_TOKEN
        config.verifier_url = self.verifier_url
        config.verifier_token = VERIFIER_TOKEN
        config.ops_enabled = True
        config.ops_allowed_operation_types = [
            "attest-crl-observation", "verify-evidence",
            "generate-artifact-sbom", "scan-artifact-vulnerabilities",
        ]
        config.ops_operation_type_allowed = lambda _t: True
        config.ops_operation_secret_available = lambda _t: True
        config.ops_allow_tool_operations = False
        config.ops_signing_enabled = True
        config.ops_signing_allowed = lambda: True
        config.ops_crl_observation_attestation_allowed = lambda: True
        config.ops_signing_signer_id = self.basis["signerId"]
        config.ops_signing_timeout_seconds = 30
        config.ops_signing_max_request_bytes = 20 * 1024 * 1024
        config.ops_signing_max_response_bytes = 1 << 20
        config.ops_signing_require_verified_before_signing = True
        config.ops_observation_config_digest = lambda: "c" * 64
        config.ops_worker_id = "a5-worker"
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
        config.expected_precise_policy_digest = self.basis["precisePolicyDigest"]
        config.expected_signer_id = self.basis["signerId"]
        config.expected_public_key_sha256 = self.basis["publicKeySha256"]
        config.expected_trust_anchor_digest = self.basis["trustAnchorDigest"]
        return config

    def _worker(self, config=None) -> Worker:
        return Worker(config or self.config)

    def _add_object(self, media: str, obj) -> dict:
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        kind = ("manifests" if media in (
            MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST) else "blobs")
        digest = "sha256:" + _sha256(body)
        path = f"/v2/team/sub/app/{kind}/{digest}"
        self.objects[path] = (media, body)
        return {"mediaType": media, "digest": digest, "size": len(body)}

    def _analysis_child(self, *files) -> dict:
        config = self._add_object(CONFIG_MEDIA, dict(
            PLATFORM, variant="v8",
            config={"WorkingDir": "/app",
                    "Env": [f"PRIVATE={CANARY}"]}))
        layer = self._add_object(LAYER_MEDIA, archive(*files))
        manifest = {
            "schemaVersion": 2,
            "config": config,
            "layers": [layer],
        }
        return self._add_object(MEDIA_TYPE_OCI_MANIFEST, manifest)

    def _target(self, *files, indexed: bool = False) -> dict:
        child = self._analysis_child(*files)
        if not indexed:
            return {"root": child["digest"], "manifest": child["digest"],
                    "child": child}
        index = self._add_object(MEDIA_TYPE_OCI_INDEX, {
            "schemaVersion": 2,
            "manifests": [dict(child, platform=PLATFORM)],
        })
        return {"root": index["digest"], "manifest": child["digest"],
                "child": child}

    def _artifact(self, root_digest: str) -> str:
        artifact_id = "art-" + hashlib.sha256(
            f"{self.uri}:{root_digest}".encode()).hexdigest()
        self.conn.execute(
            "INSERT OR IGNORE INTO artifacts (id, application_id, "
            "repository_uri, digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (artifact_id, self.uri, root_digest[7:]))
        self.conn.commit()
        return artifact_id

    def _generate(self, root_digest: str, *, executable: str | None = None):
        with tempfile.TemporaryDirectory(dir=self.tmp.name) as workspace:
            return generate_bandit_evidence(
                self.conn, self.doc, DictSecretResolver(),
                workspace=Path(workspace), executable=Path(
                    executable or os.environ["CRL_TEST_BANDIT"]),
                repository_uri=self.uri, root_digest=root_digest,
                platform=REQUESTED_PLATFORM, limits=Limits())

    def _run_analysis(self, *, artifact_id, root_digest, repository_uri=None,
                      platform=REQUESTED_PLATFORM, executable=None):
        return self._worker().analyze_and_record_application(
            artifact_id=artifact_id, repository_uri=repository_uri or self.uri,
            root_digest=root_digest, platform=platform,
            executable=Path(executable or os.environ["CRL_TEST_BANDIT"]))

    def _record(self, outcome, **target):
        if outcome.statement is None:
            executable = "/missing/bandit" if outcome.execution == "failed" else None
            return self._run_analysis(**target, executable=executable)
        predicate = json.loads(outcome.statement)["predicate"]
        times = [predicate["startedAt"], predicate["finishedAt"]]
        with mock.patch("crl.analysis.evidence._now", side_effect=times):
            result = self._run_analysis(**target)
        if result["status"] == "recorded":
            self.assertEqual(result["statementSha256"], outcome.statement_sha256)
        return result

    def _reject_changed_bytes(self, outcome, raw, artifact_id, root_digest):
        def change(*args, **kwargs):
            original = analyze_prepared_image(*args, **kwargs)
            self.assertEqual(original.statement, outcome.statement)
            predicate = json.loads(raw)["predicate"]
            return replace(original, statement=raw, coverage=predicate["coverage"])

        with mock.patch("crl.application_evidence.analyze_prepared_image", side_effect=change):
            result = self._record(outcome, artifact_id=artifact_id, root_digest=root_digest)
        self.assertEqual(result, {"status": "failed", "errorCode": "analysis_statement_invalid"})
        self.assertIsNone(self.store.get(_sha256(raw)))

    def _claim_and_execute(self, operation_id: str, config=None):
        config = config or self.config
        claimed = claim_next(
            self.conn, config.ops_worker_id, 120,
            operation_id=operation_id)
        self.conn.commit()
        self.assertIsNotNone(claimed)
        exit_code = self._worker(config)._execute(claimed)
        return claimed, exit_code

    def _operation(self, operation_id: str):
        return self.conn.execute(
            "SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone()

    def _evidence_rows(self):
        return self.conn.execute(
            "SELECT * FROM evidence_records WHERE predicate_type = ? "
            "ORDER BY observed_at, id",
            (APPLICATION_ANALYSIS_PREDICATE,)).fetchall()

    def _attest_rows(self):
        return self.conn.execute(
            "SELECT * FROM operations WHERE operation_type = "
            "'attest-crl-observation' ORDER BY created_at, id").fetchall()

    def _signed_rows(self):
        return self.conn.execute(
            "SELECT * FROM signed_manifest_objects ORDER BY created_at, id"
        ).fetchall()

    def _seed_observation(self, predicate: str, tag: str, *,
                          artifact_id: str, observed_at: str,
                          body: bytes | None = None) -> str:
        raw = body or json.dumps({
            "predicateType": predicate,
            "tag": tag,
            "subject": [{"name": self.uri[6:]}],
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sha = _sha256(raw)
        self.store.put(raw, sha)
        evidence_id = stable_id("ev", f"{sha}|{artifact_id}")
        self.conn.execute(
            "INSERT OR IGNORE INTO evidence_records (id, artifact_id, "
            "application_id, subject_kind, subject_uri, "
            "subject_digest_algorithm, subject_digest_hex, predicate_type, "
            "producer_id, discovery_method, envelope_sha256, "
            "envelope_size_bytes, envelope_storage_uri, statement_sha256, "
            "statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json) VALUES (?, ?, 'app', 'ociArtifact', ?, 'sha256', "
            "?, ?, 'crl-observation', 'crl_observation', ?, ?, ?, ?, ?, ?, "
            "'application/json', ?, ?, 'discovered_unverified', '{}')",
            (evidence_id, artifact_id, self.uri,
             self.conn.execute(
                 "SELECT digest_hex FROM artifacts WHERE id = ?",
                 (artifact_id,)).fetchone()[0],
             predicate, sha, len(raw), "objects://sha256/" + sha,
             sha, len(raw), "objects://sha256/" + sha,
             observed_at, observed_at))
        self.conn.commit()
        return sha

    def _partial_target(self) -> tuple[dict, str]:
        target = self._target(
            ("app/private.py", b"assert True, 'omit-me'"),
            ("app/broken.py", b"def broken("))
        artifact_id = self._artifact(target["root"])
        return target, artifact_id

    def _evaluate_three(self, artifact_id: str) -> tuple[dict, dict, dict, dict]:
        from crl.assessment.facts import load_facts
        from crl.assessment.state import evaluate
        facts = load_facts(
            self.config.db_path, self.store, artifact_id,
            tuple(self.basis.values()), False, False, False)
        from crl.assessment.state import evaluate_artifact
        default = evaluate_artifact(facts)["manifests"]
        base = {name: evaluate(facts, observation_group=name)["manifest"]
                for name in ("sbom", "vuln")}
        application = evaluate(facts, observation_group="application")
        self.assertEqual(default.pop("application"), application["manifest"])
        return facts, default, base, application

    def _level(self, artifact_id: str) -> str:
        from crl.evidence_level import compute_evidence_level
        return compute_evidence_level(
            self.conn, artifact_id, basis=self.basis, store=self.store)

    def _add_platform_path(self, artifact_id: str) -> None:
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, request_json, requested_by, idempotency_key, status, "
            "created_at, queued_at, updated_at) VALUES "
            "('build-platform-1', 'trusted-build', 'sourceRevision', "
            "'https://git.example/repo', '{}', 'test', 'build-key-1', "
            "'succeeded', 't', 't', 't')")
        self.conn.execute(
            "INSERT INTO source_artifact_links (id, source_repository_uri, "
            "commit_sha, artifact_id, artifact_repository_uri, digest_hex, "
            "link_source, link_status, created_by_operation_id, observed_at, "
            "last_seen_at) VALUES ('src-platform-1', "
            "'https://git.example/repo', ?, ?, ?, ?, "
            "'trusted-build-result', 'verified', 'build-platform-1', 't', 't')",
            ("a" * 40, artifact_id, self.uri,
             self.conn.execute(
                 "SELECT digest_hex FROM artifacts WHERE id = ?",
                 (artifact_id,)).fetchone()[0]))
        self.conn.execute(
            "INSERT INTO artifact_origin_paths (id, artifact_id, path_type, "
            "status, source_record_id, reference_json, active, "
            "first_verified_at, last_verified_at, last_seen_at) VALUES "
            "('path-platform-1', ?, 'platform-built', 'verified', "
            "'src-platform-1', '{}', 1, '2026-12-20T11:00:00+00:00', "
            "'2026-12-20T11:00:00+00:00', '2026-12-20T11:00:00+00:00')",
            (artifact_id,))
        self.conn.commit()

    def _sign_group(self, artifact_id: str, root_digest: str, group: str):
        snapshot = pev.derive_batch_snapshot(
            self.conn, artifact_id, self.basis, observation_group=group)
        result = create_operation(
            self.conn, operation_type="attest-crl-observation",
            target={"kind": "ociArtifact", "artifactId": artifact_id,
                    "repositoryUri": self.uri, "digest": root_digest},
            requested_by="test", idempotency_key=None, ops_config={},
            batch_snapshot=snapshot.to_json(), expected_basis=self.basis,
            observation_group=group)
        self.conn.commit()
        op_id = result["operation"]["id"]
        claimed, exit_code = self._claim_and_execute(op_id)
        self.assertEqual(exit_code, 0)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "succeeded", op["error_code"])
        return op_id, json.loads(op["result_json"])

    def _manifest_body(self, payload: dict, root_digest: str, label: str, *,
                       subject: dict | None = None,
                       manifest_sha: str | None = None,
                       set_digest: str | None = None,
                       object_sha: str | None = None,
                       object_size: int | None = None) -> dict:
        subject = subject or {
            "repositoryUri": self.uri, "digest": root_digest}
        manifest_sha = manifest_sha or payload["manifestSha256"]
        set_digest = set_digest or payload["setDigest"]
        object_sha = object_sha or payload["signatureObjectSha256"]
        if object_size is None:
            object_size = payload["signatureObjectSizeBytes"]
        return {
            "protocolVersion": "1",
            "requestId": stable_id("req", label),
            "kind": pev.MANIFEST_KIND,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "sha256": object_sha,
                "sizeBytes": object_size,
            },
            "statement": {"predicateType": pev.MANIFEST_PREDICATE},
            "subject": subject,
            "manifest": {
                "sha256": manifest_sha,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
            },
        }

    def _enqueue_verify(self, evidence_row, *, body: dict, key: str,
                        expected_basis: dict | None = None) -> str:
        result = create_operation(
            self.conn, operation_type="verify-evidence",
            target={
                "kind": "evidence",
                "artifactId": evidence_row["artifact_id"],
                "evidenceId": evidence_row["id"],
                "repositoryUri": evidence_row["subject_uri"],
                "digest": "sha256:" + evidence_row["statement_sha256"],
            },
            requested_by="test", idempotency_key=key, ops_config={},
            expected_basis=expected_basis or self.basis,
            verification_request=body)
        self.conn.commit()
        return result["operation"]["id"]

    def _verify_member(self, evidence_row, payload: dict, root_digest: str,
                       label: str, *, key: str | None = None, **kwargs) -> str:
        body = self._manifest_body(payload, root_digest, label, **kwargs)
        op_id = self._enqueue_verify(
            evidence_row, body=body, key=key or ("verify-" + label))
        claimed, exit_code = self._claim_and_execute(op_id)
        self.assertEqual(exit_code, 0)
        return op_id

    def _evidence_row(self, evidence_id: str):
        return self.conn.execute(
            "SELECT * FROM evidence_records WHERE id = ?",
            (evidence_id,)).fetchone()

    def _seed_complete_base_l3(self, artifact_id: str,
                               root_digest: str) -> dict:
        self._seed_observation(
            CDX, "base-cdx", artifact_id=artifact_id,
            observed_at="2026-12-20T10:00:00+00:00")
        self._seed_observation(
            VULN, "base-vuln", artifact_id=artifact_id,
            observed_at="2026-12-20T10:30:00+00:00")
        self._add_platform_path(artifact_id)
        base_rows = self.conn.execute(
            "SELECT * FROM evidence_records WHERE artifact_id = ? "
            "AND predicate_type IN (?, ?) ORDER BY predicate_type",
            (artifact_id, CDX, VULN)).fetchall()
        member_ops = []
        for number, row in enumerate(base_rows):
            _, base_payload = self._sign_group(
                artifact_id, root_digest, "sbom" if row["predicate_type"] == CDX else "vuln")
            member_ops.append(self._verify_member(
                row, base_payload, root_digest,
                f"base-{number}-{row['predicate_type']}"))
        self.assertEqual(self._level(artifact_id), "L3")
        return {"baseRows": base_rows, "memberOps": member_ops}

    def test_real_partial_outcome_signs_only_application_member(self) -> None:
        target, artifact_id = self._partial_target()
        base_cdx = self._seed_observation(
            CDX, "cdx-1", artifact_id=artifact_id, observed_at=TS)
        base_vuln = self._seed_observation(
            VULN, "vuln-1", artifact_id=artifact_id, observed_at=TS)
        before_base = observation_manifest.select_crl_observation_evidence(
            self.conn, self.store, artifact_id=artifact_id,
            repository_uri=self.uri, digest_hex=target["root"][7:])
        self.assertIsNone(before_base[1])
        before_base_members = [
            (item.predicate_type, item.evidence_id, item.statement_sha256)
            for item in before_base[0]
        ]
        outcome = self._generate(target["root"])
        self.assertEqual(outcome.coverage["status"], "partial")
        self.assertTrue(outcome.statement)

        result = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(result["status"], "recorded", result)
        evidence_id = result["evidenceId"]
        expected_sha = outcome.statement_sha256
        self.assertEqual(result["statementSha256"], expected_sha)
        rows = self._evidence_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["id"], evidence_id)
        self.assertEqual(row["producer_id"], "crl-observation")
        self.assertEqual(row["discovery_method"], "crl_observation")
        self.assertEqual(row["predicate_type"], APPLICATION_ANALYSIS_PREDICATE)
        self.assertEqual(row["statement_sha256"], expected_sha)
        self.assertEqual(row["statement_size_bytes"], len(outcome.statement))
        self.assertEqual(row["subject_uri"], self.uri)
        self.assertEqual(row["subject_digest_hex"], target["root"][7:])
        raw = self.store.get(expected_sha)
        self.assertEqual(raw, outcome.statement)
        self.assertEqual(_sha256(raw), expected_sha)
        for token in (b"omit-me", b"private.py", b"broken.py",
                      CANARY.encode()):
            self.assertNotIn(token, raw)
            self.assertNotIn(token, row["summary_json"].encode())
        for key in ("source", "path", "raw", "message", "credentials"):
            self.assertNotIn(key, json.loads(row["summary_json"]))
        index = self.conn.execute(
            "SELECT statement_sha256, manifest_sha256, files_json "
            "FROM application_analysis_file_index WHERE evidence_id = ?",
            (evidence_id,)).fetchone()
        self.assertIsNotNone(index)
        self.assertEqual(index["statement_sha256"], expected_sha)
        predicate = json.loads(outcome.statement)["predicate"]
        self.assertEqual(
            index["manifest_sha256"], predicate["coverage"]["manifestSha256"])
        paths_by_id = {"F1": "app/broken.py", "F2": "app/private.py"}
        self.assertEqual(json.loads(index["files_json"]), [
            {"file": item["file"], "path": paths_by_id[item["file"]],
             "sha256": item["sha256"]}
            for item in predicate["files"]
        ])

        attest_rows = self._attest_rows()
        self.assertEqual(len(attest_rows), 1)
        op_id = attest_rows[0]["id"]
        self.assertEqual(result["operationId"], op_id)
        request = json.loads(attest_rows[0]["request_json"])
        self.assertEqual(request["observationGroup"], "application")
        self.assertEqual(request["manifestSnapshot"]["setDigestVersion"], "v1")
        claimed, exit_code = self._claim_and_execute(op_id)
        self.assertEqual(exit_code, 0)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "succeeded", op["error_code"])
        payload = json.loads(op["result_json"])
        self.assertEqual(payload["manifestStatus"], "verified")
        self.assertEqual(payload["setDigest"], request["manifestSnapshot"]["setDigest"])
        signed_raw = self.store.get(payload["signatureObjectSha256"])
        statement = _unpack_bundle(signed_raw)
        evidence_items = statement["predicate"]["evidence"]
        self.assertEqual(len(evidence_items), 1)
        member = evidence_items[0]
        self.assertEqual(member["predicateType"], APPLICATION_ANALYSIS_PREDICATE)
        self.assertEqual(member["producerId"], "crl-observation")
        self.assertEqual(member["statementSha256"], "sha256:" + expected_sha)
        stored_sha = _sha256(self.store.get(expected_sha))
        self.assertEqual(member["statementSha256"],
                         "sha256:" + stored_sha)
        self.assertEqual(statement["subject"], [{
            "name": self.uri[6:],
            "digest": {"sha256": target["root"][7:]},
        }])
        self.assertEqual(len(self._signed_rows()), 1)

        after_base = observation_manifest.select_crl_observation_evidence(
            self.conn, self.store, artifact_id=artifact_id,
            repository_uri=self.uri, digest_hex=target["root"][7:])
        self.assertIsNone(after_base[1])
        self.assertEqual(
            [(item.predicate_type, item.evidence_id, item.statement_sha256)
             for item in after_base[0]],
            before_base_members)
        self.assertEqual(
            sorted(item.statement_sha256 for item in after_base[0]),
            sorted([base_cdx, base_vuln]))

        retry = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(retry["status"], "recorded", retry)
        self.assertEqual(retry["evidenceId"], evidence_id)
        self.assertEqual(retry["operationId"], op_id)
        self.assertEqual(len(self._evidence_rows()), 1)
        self.assertEqual(len(self._attest_rows()), 1)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM application_analysis_file_index").fetchone()[0], 1)

    def test_application_analysis_gap_status_lifecycle(self) -> None:
        import http.client
        from crl.api import _load_static_files, create_server

        target, artifact_id = self._partial_target()
        _load_static_files()
        server = create_server(self.config, self.config.db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address

            def get_json(path):
                conn = http.client.HTTPConnection(host, port, timeout=10)
                try:
                    conn.request("GET", path)
                    response = conn.getresponse()
                    body = response.read()
                    return response.status, body, json.loads(body)
                finally:
                    conn.close()

            def gap():
                status, _, payload = get_json(
                    f"/api/v1/artifacts/{artifact_id}/"
                    "application-analysis-gap")
                self.assertEqual(status, 200)
                return payload["gap"]

            self.assertEqual(gap()["status"], "missing")
            outcome = self._generate(target["root"])
            recorded = self._record(
                outcome, artifact_id=artifact_id, root_digest=target["root"])
            self.assertEqual(recorded["status"], "recorded", recorded)
            self.assertEqual(gap()["status"], "unverified")
            evidence_id = recorded["evidenceId"]
            status, _, evidence = get_json(f"/api/v1/evidence/{evidence_id}")
            self.assertEqual(status, 200)
            self.assertEqual(evidence["predicateName"],
                             "Application Code Analysis")
            self.assertEqual(evidence["summary"]["platform"],
                             "linux/arm64/v8")
            self.assertEqual(evidence["summary"]["findingCount"], 1)
            self.assertEqual(evidence["summary"]["coverage"]["status"],
                             "partial")
            status, _, analysis = get_json(
                f"/api/v1/evidence/{evidence_id}/application-analysis")
            self.assertEqual(status, 200)
            self.assertEqual(analysis["evidenceId"], evidence_id)
            self.assertEqual(analysis["coverage"]["status"], "partial")
            self.assertEqual(len(analysis["files"]), 2)
            self.assertEqual(
                [(item["file"], item.get("path")) for item in analysis["files"]],
                [("F1", "app/broken.py"), ("F2", "app/private.py")])
            self.assertEqual(len(analysis["findings"]), 1)
            self.assertEqual(analysis["findings"][0]["ruleId"], "B101")
            self.assertEqual(analysis["findings"][0]["file"], "F2")
            self.assertNotIn("path", analysis["findings"][0])
            self.assertEqual(analysis["findings"][0]["severity"], "LOW")
            self.assertEqual(analysis["findings"][0]["confidence"], "HIGH")
            self.assertEqual(
                analysis["findings"][0]["description"],
                "Use of assert; assert statements are removed in optimized builds.")
            for token in ("omit-me", CANARY):
                self.assertNotIn(token, json.dumps(analysis))
            claimed, exit_code = self._claim_and_execute(
                recorded["operationId"])
            self.assertEqual(exit_code, 0)
            self.assertEqual(gap()["status"], "unverified")
            payload = json.loads(
                self._operation(recorded["operationId"])["result_json"])
            row = self._evidence_row(evidence_id)
            self._verify_member(
                row, payload, target["root"], "gap-lifecycle")
            verified = gap()
            self.assertEqual(verified["status"], "verified")
            self.assertEqual(verified["counts"]["verified"], 1)
            self.assertEqual(verified["nonVerifiedRefs"], [])
            status, _, detail = get_json(f"/api/v1/evidence/{evidence_id}")
            self.assertEqual(status, 200)
            self.assertEqual(
                detail["verificationRecord"]["status"], "verified")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_application_file_index_projection_binding_and_fallback(self) -> None:
        import http.client
        from crl.api import _load_static_files, create_server

        target, artifact_id = self._partial_target()
        outcome = self._generate(target["root"])
        recorded = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(recorded["status"], "recorded", recorded)
        evidence_id = recorded["evidenceId"]
        _load_static_files()
        server = create_server(self.config, self.config.db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address

            def paths():
                conn = http.client.HTTPConnection(host, port, timeout=10)
                try:
                    conn.request(
                        "GET",
                        f"/api/v1/evidence/{evidence_id}/application-analysis")
                    response = conn.getresponse()
                    body = response.read()
                    self.assertEqual(response.status, 200)
                    payload = json.loads(body)
                    return [(item["file"], item.get("path"))
                            for item in payload["files"]]
                finally:
                    conn.close()

            self.assertEqual(
                paths(), [("F1", "app/broken.py"), ("F2", "app/private.py")])
            self.conn.execute(
                "UPDATE application_analysis_file_index SET "
                "statement_sha256 = ? WHERE evidence_id = ?",
                ("f" * 64, evidence_id))
            self.conn.commit()
            self.assertEqual(paths(), [("F1", None), ("F2", None)])
            self.conn.execute(
                "UPDATE application_analysis_file_index SET "
                "statement_sha256 = ?, files_json = ? WHERE evidence_id = ?",
                (recorded["statementSha256"],
                 json.dumps([
                     {"file": "F1", "path": "app/broken.py", "sha256": "a" * 64},
                     {"file": "F2", "path": "app/private.py", "sha256": "b" * 64},
                 ]),
                 evidence_id))
            self.conn.commit()
            self.assertEqual(paths(), [("F1", None), ("F2", None)])
            self.conn.execute(
                "DELETE FROM application_analysis_file_index "
                "WHERE evidence_id = ?", (evidence_id,))
            self.conn.commit()
            self.assertEqual(paths(), [("F1", None), ("F2", None)])
            self.assertEqual(
                self.store.get(recorded["statementSha256"]), outcome.statement)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_reject_invalid_or_unbound_file_index(self) -> None:
        target, artifact_id = self._partial_target()
        original = self._generate(target["root"])
        entries = json.loads(original.record.file_index_json)
        entries[0]["path"] = "../escape.py"
        cases = {
            "unsafe_path": json.dumps(entries),
            "unbound_files": "[]",
            "missing_field": json.dumps(
                [{"file": "F1", "path": "app/x.py"}]),
        }
        for name, file_index_json in cases.items():
            with self.subTest(case=name):
                changed = replace(
                    original,
                    record=replace(original.record,
                                   file_index_json=file_index_json))
                with mock.patch(
                        "crl.application_evidence.analyze_prepared_image",
                        return_value=changed):
                    result = self._run_analysis(
                        artifact_id=artifact_id, root_digest=target["root"])
                self.assertEqual(result.get("errorCode"),
                                 "analysis_file_index_invalid", result)
                self.assertIsNone(self.store.get(original.statement_sha256))
                self.assertEqual(self._evidence_rows(), [])
                self.assertEqual(self._attest_rows(), [])

    def test_real_index_evidence_binds_selected_child_manifest(self) -> None:
        target = self._target(
            ("app/main.py", b"pass"), indexed=True)
        artifact_id = self._artifact(target["root"])
        outcome = self._generate(target["root"])
        self.assertEqual(outcome.coverage["status"], "complete")
        predicate = json.loads(outcome.statement)["predicate"]
        self.assertEqual(predicate["platform"], "linux/arm64/v8")
        self.assertEqual(predicate["manifestDigest"], target["manifest"])
        self.assertNotEqual(predicate["manifestDigest"], target["root"])
        result = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(result["status"], "recorded", result)
        claimed, exit_code = self._claim_and_execute(result["operationId"])
        self.assertEqual(exit_code, 0)
        op = self._operation(result["operationId"])
        self.assertEqual(op["status"], "succeeded", op["error_code"])
        payload = json.loads(op["result_json"])
        statement = _unpack_bundle(
            self.store.get(payload["signatureObjectSha256"]))
        self.assertEqual(statement["subject"][0]["digest"]["sha256"],
                         target["root"][7:])
        self.assertEqual(
            [item["statementSha256"] for item in statement["predicate"]["evidence"]],
            ["sha256:" + outcome.statement_sha256])

    def test_group_replacement_other_group_update_and_failure_no_fallback(
            self) -> None:
        target, artifact_id = self._partial_target()
        self._seed_observation(
            CDX, "cdx-1", artifact_id=artifact_id, observed_at=TS)
        self._seed_observation(
            VULN, "vuln-1", artifact_id=artifact_id, observed_at=TS)
        first = self._generate(target["root"])
        recorded = self._record(
            first, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(recorded["status"], "recorded", recorded)
        claimed, exit_code = self._claim_and_execute(recorded["operationId"])
        self.assertEqual(exit_code, 0)
        app_snapshot = json.loads(
            self._operation(recorded["operationId"])["request_json"]
        )["manifestSnapshot"]["setDigest"]

        self._seed_observation(
            VULN, "vuln-2", artifact_id=artifact_id,
            observed_at="2026-12-20T09:10:00+00:00")
        retry = self._record(
            first, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(retry["operationId"], recorded["operationId"])
        self.assertEqual(retry["status"], "recorded", retry)
        app_after_base_update = observation_manifest.select_crl_observation_evidence(
            self.conn, self.store, artifact_id=artifact_id,
            repository_uri=self.uri, digest_hex=target["root"][7:],
            group=frozenset({APPLICATION_ANALYSIS_PREDICATE}))
        self.assertIsNone(app_after_base_update[1])
        self.assertEqual([m.statement_sha256 for m in app_after_base_update[0]],
                         [first.statement_sha256])
        attest_ops = [json.loads(row["request_json"]) for row in self._attest_rows()]
        self.assertEqual(len(attest_ops), 1)
        self.assertEqual(
            attest_ops[0]["manifestSnapshot"]["setDigest"], app_snapshot)

        second = self._generate(target["root"])
        self.assertNotEqual(second.statement_sha256, first.statement_sha256)
        second_recorded = self._record(
            second, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(second_recorded["status"], "recorded", second_recorded)
        self.assertNotEqual(second_recorded["evidenceId"], recorded["evidenceId"])
        self.assertNotEqual(
            second_recorded["operationId"], recorded["operationId"])
        claimed, exit_code = self._claim_and_execute(
            second_recorded["operationId"])
        self.assertEqual(exit_code, 0)
        second_payload = json.loads(
            self._operation(second_recorded["operationId"])["result_json"])
        self.assertEqual(second_payload["manifestStatus"], "verified")
        second_statement = _unpack_bundle(
            self.store.get(second_payload["signatureObjectSha256"]))
        self.assertEqual(
            [item["statementSha256"]
             for item in second_statement["predicate"]["evidence"]],
            ["sha256:" + second.statement_sha256])
        self.assertEqual(len(self._evidence_rows()), 2)
        self.assertEqual(len(self._signed_rows()), 2)

        third = self._generate(target["root"])
        third_recorded = self._record(
            third, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(third_recorded["status"], "recorded", third_recorded)
        self.store._object_path(third.statement_sha256).unlink()
        claimed, exit_code = self._claim_and_execute(
            third_recorded["operationId"])
        self.assertNotEqual(exit_code, 0)
        failed_op = self._operation(third_recorded["operationId"])
        self.assertEqual(failed_op["status"], "failed")
        self.assertEqual(failed_op["error_code"],
                         "crl_observation_object_missing")
        self.assertEqual(len(self._signed_rows()), 2)
        from crl.assessment.facts import load_facts
        from crl.assessment.state import evaluate
        facts = load_facts(
            self.config.db_path, self.store, artifact_id,
            tuple(self.basis.values()), False, False, False)
        current = evaluate(facts, observation_group="application")
        self.assertEqual(current["currentSet"], third_recorded["setDigest"])
        self.assertEqual(current["members"][0]["evidenceId"],
                         third_recorded["evidenceId"])
        self.assertEqual(current["members"][0]["status"], "unknown")
        self.assertNotEqual(current["manifest"]["status"], "verified")
        self.assertTrue(self.store.get(first.statement_sha256))
        self.assertTrue(self.store.get(second.statement_sha256))

        fourth = self._generate(target["root"])
        fourth_recorded = self._record(
            fourth, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(fourth_recorded["status"], "recorded", fourth_recorded)
        original_get = ObjectStore.get

        def corrupt_one(store, digest_hex):
            if digest_hex == fourth.statement_sha256:
                return b"corrupt"
            return original_get(store, digest_hex)

        with mock.patch.object(ObjectStore, "get", corrupt_one):
            claimed, exit_code = self._claim_and_execute(
                fourth_recorded["operationId"])
        self.assertNotEqual(exit_code, 0)
        mismatch_op = self._operation(fourth_recorded["operationId"])
        self.assertEqual(mismatch_op["status"], "failed")
        self.assertEqual(mismatch_op["error_code"],
                         "crl_observation_digest_mismatch")
        self.assertEqual(len(self._signed_rows()), 2)

    def test_incomplete_or_failed_outcome_never_records_or_signs(self) -> None:
        target, artifact_id = self._partial_target()
        zero_target = self._target(("app/broken.py", b"def broken("))
        zero_artifact = self._artifact(zero_target["root"])
        empty_target = self._target(("app/empty.py", b""))
        empty_artifact = self._artifact(empty_target["root"])
        zero = self._generate(zero_target["root"])
        empty = self._generate(empty_target["root"])
        failed = self._generate(
            target["root"], executable="/missing/bandit")
        unknown_target = self._target(("usr/lib/python3.11/site-packages/lib.py", b"pass"))
        unknown_artifact = self._artifact(unknown_target["root"])
        unknown = self._generate(unknown_target["root"])
        for outcome, artifact, image, expected in (
                (zero, zero_artifact, zero_target, "analysis_no_files_checked"),
                (empty, empty_artifact, empty_target, "analysis_not_applicable"),
                (unknown, unknown_artifact, unknown_target, "analysis_scope_unknown"),
                (failed, artifact_id, target, "analysis_execution_failed"),
        ):
            with self.subTest(execution=outcome.execution,
                              status=outcome.coverage["status"]):
                self.assertIsNone(outcome.statement)
                result = self._record(outcome, artifact_id=artifact, root_digest=image["root"])
                self.assertEqual(result, {"status": "failed", "errorCode": expected})
        self.assertEqual(self._evidence_rows(), [])
        self.assertEqual(self._attest_rows(), [])

        good = self._generate(target["root"])
        recorded = self._record(
            good, artifact_id=artifact_id, root_digest=target["root"])
        claimed, exit_code = self._claim_and_execute(recorded["operationId"])
        self.assertEqual(exit_code, 0)
        signed_count = len(self._signed_rows())
        failed_again = self._record(
            failed, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(failed_again["errorCode"],
                         "analysis_execution_failed")
        self.assertEqual(len(self._attest_rows()), 1)
        self.assertEqual(len(self._signed_rows()), signed_count)
        op = self._operation(recorded["operationId"])
        self.assertEqual(op["status"], "succeeded")

    def test_analysis_lease_lost_before_commit(self):
        target, artifact_id = self._partial_target()
        result = self._worker().analyze_and_record_application(
            artifact_id=artifact_id, repository_uri=self.uri, root_digest=target["root"],
            platform=REQUESTED_PLATFORM, executable=Path(os.environ["CRL_TEST_BANDIT"]),
            lease_valid=mock.Mock(side_effect=[True, True, False]))
        self.assertEqual(result, {"status": "blocked", "errorCode": "lease_lost"})
        self.assertEqual(self._evidence_rows(), [])
        self.assertEqual(self._attest_rows(), [])
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM application_analysis_file_index").fetchone()[0], 0)

    def test_single_application_completion_operation(self):
        target, artifact_id = self._partial_target()
        kind = "analyze-artifact-application"
        self.config.ops_allowed_operation_types.append(kind)
        self.config.ops_allow_tool_operations = True

        import http.client
        from crl.api import create_server
        server = create_server(self.config, self.config.db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

        def request(key=None, token=ADMIN_TOKEN, **extra):
            conn = http.client.HTTPConnection(*server.server_address, timeout=10)
            try:
                if key is None:
                    conn.request("GET", f"/api/v1/artifacts/{artifact_id}/application-analysis-gap")
                else:
                    body = dict(operationType=kind, target=dict(kind="ociArtifact",
                                artifactId=artifact_id, repositoryUri=self.uri,
                                digest=target["root"], **extra))
                    conn.request("POST", "/api/v1/operations", json.dumps(body), {
                        "Content-Type": "application/json", "Idempotency-Key": key,
                        "X-CRL-Admin-Token": token})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()

        self.assertEqual(request("no-token", token="")[0], 401)
        for extra in ({"executable": "other"}, {"platform": "linux/amd64"}, {"evidenceId": "other"}):
            self.assertEqual(request("invalid", **extra)[0], 400)
        self.config.ops_allow_tool_operations = False
        self.assertEqual(request()[1]["action"]["cause"], "tool_operations_disabled")
        self.assertEqual(request("disabled")[0], 503)
        self.config.ops_allow_tool_operations = True
        action = request()[1]["action"]
        self.assertTrue(action["qualified"] and action["suggested"])
        self.assertIsNone(action["platform"])
        status, operation = request("analysis-run-1")
        self.assertEqual(status, 201, operation)
        self.assertEqual(request("analysis-run-1")[0], 200)
        self.assertEqual(request("analysis-run-2")[0], 409)
        self.assertEqual(request()[1]["action"]["inFlight"]["id"], operation["id"])
        self.assertEqual(self._evidence_rows(), [])
        with mock.patch.dict(os.environ, {"CRL_BANDIT_EXECUTABLE": os.environ["CRL_TEST_BANDIT"]}):
            _, code = self._claim_and_execute(operation["id"])
        row = self._operation(operation["id"])
        self.assertEqual((code, row["status"]), (0, "succeeded"), row["error_code"])
        self.assertEqual(len(self._evidence_rows()), 1)
        task, = self._attest_rows()
        self.assertEqual(json.loads(task["request_json"])["observationGroup"], "application")
        self.assertEqual(json.loads(row["result_json"])["operationId"], task["id"])
        _, code = self._claim_and_execute(task["id"])
        self.assertEqual(code, 0)
        self.assertEqual(self._operation(task["id"])["status"], "succeeded")

        conn = http.client.HTTPConnection(*server.server_address, timeout=10)
        try:
            conn.request("GET", "/api/v1/artifacts")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            art, = json.loads(response.read())["artifacts"]
            self.assertEqual(art["applicationAnalysis"], {
                "platform": "linux/arm64/v8", "findingCount": 1,
                "coverage": {"status": "partial", "checked": 1, "required": 2}})
        finally:
            conn.close()
        refreshed = request()[1]
        self.assertEqual(refreshed["gap"]["status"], "unverified")
        self.assertFalse(refreshed["action"]["suggested"])
        self.assertIsNone(refreshed["action"]["inFlight"])

        evidence_id = self._evidence_rows()[0]["id"]
        headers = {"X-CRL-Admin-Token": ADMIN_TOKEN}
        conn = http.client.HTTPConnection(*server.server_address, timeout=10)
        try:
            conn.request("GET", f"/api/v1/evidence/{evidence_id}/verification-request", headers=headers)
            response = conn.getresponse()
            material = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertTrue(material["available"], material.get("reasonCode"))
            self.assertEqual(material["kind"], "crl-observation-manifest")
            self.assertEqual(refreshed["member"]["evidenceId"], evidence_id)
            body = {"operationType": "verify-evidence", "target": material["target"],
                    "request": material["request"]}
            conn.request("POST", "/api/v1/operations", json.dumps(body), {
                **headers, "Content-Type": "application/json", "Idempotency-Key": "verify-analysis"})
            response = conn.getresponse()
            posted = json.loads(response.read())
            self.assertEqual(response.status, 201, posted)
        finally:
            conn.close()
        self.assertEqual(self._claim_and_execute(posted["id"])[1], 0)
        verified = request()[1]
        self.assertEqual(verified["member"]["status"], "verified")
        self.assertEqual(verified["gap"]["status"], "verified")

    def test_reject_other_generated_original(self):
        target, artifact_id = self._partial_target()
        other = self._target(("app/different.py", b"pass"))
        outcome = self._generate(other["root"])
        self.assertIsNotNone(outcome.statement)
        with mock.patch("crl.application_evidence.analyze_prepared_image", return_value=outcome):
            result = self._run_analysis(artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(result.get("errorCode"), "analysis_subject_mismatch", result)
        self.assertIsNone(self.store.get(outcome.statement_sha256))
        self.assertEqual(self._evidence_rows(), [])
        self.assertEqual(self._attest_rows(), [])

    def test_reject_coordinated_manifest_change(self):
        for indexed in (False, True):
            target = self._target(("app/main.py", b"pass"), indexed=indexed)
            artifact_id = self._artifact(target["root"])
            original = self._generate(target["root"])
            document = json.loads(original.statement)
            wrong = "sha256:" + "a" * 64
            document["predicate"]["manifestDigest"] = wrong
            raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
            record = replace(original.record, manifest_digest=wrong, statement_sha256=_sha256(raw))
            changed = replace(original, statement=raw, record=record)
            with mock.patch("crl.application_evidence.analyze_prepared_image", return_value=changed):
                result = self._run_analysis(artifact_id=artifact_id, root_digest=target["root"])
            self.assertEqual(result.get("errorCode"), "analysis_platform_mismatch", result)
            self.assertIsNone(self.store.get(_sha256(raw)))
        self.assertEqual(self._evidence_rows(), [])
        self.assertEqual(self._attest_rows(), [])

    def test_validation_rejects_scope_subject_platform_source_and_payload(
            self) -> None:
        target, artifact_id = self._partial_target()
        outcome = self._generate(target["root"])
        app_count = lambda: len(self._evidence_rows())
        op_count = lambda: len(self._attest_rows())

        self.conn.execute(
            "DELETE FROM scope_repositories WHERE repository_uri = ?",
            (self.uri,))
        self.conn.commit()
        out_of_scope = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(out_of_scope["status"], "blocked")
        self.assertEqual(out_of_scope["errorCode"], "target_not_allowed")
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id) VALUES "
            "(?, 'oci.default', 'app', ?, 'op-scope')", (self.uri, TS))
        self.conn.commit()
        self.assertEqual((app_count(), op_count()), (0, 0))

        wrong_root = "sha256:" + "1" * 64
        mismatched = self._record(
            outcome, artifact_id=artifact_id, root_digest=wrong_root)
        self.assertEqual(mismatched["errorCode"], "target_not_found")
        wrong_platform = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"],
            platform="linux/amd64")
        self.assertEqual(wrong_platform["errorCode"],
                         "analysis_platform_mismatch")
        wrong_repo = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"],
            repository_uri=self.uri + "/other")
        self.assertEqual(wrong_repo["errorCode"], "target_not_found")

        predicate = json.loads(outcome.statement)["predicate"]
        def tampered(mutate) -> bytes:
            doc = json.loads(outcome.statement)
            mutate(doc)
            return json.dumps(
                doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

        cases = {
            "extra_raw_field": lambda p: p.update(rawToolJson={"source": CANARY}),
            "wrong_producer": lambda p: p.update(producer="other"),
            "wrong_tool": lambda p: p["tool"].update(version="1.0.0"),
            "wrong_selection_policy": lambda p: p.update(selectionPolicy="other-policy"),
            "wrong_platform": lambda p: p.update(platform="linux/amd64"),
            "wrong_manifest": lambda p: p.update(manifestDigest="sha256:" + "2" * 64),
            "wrong_file_digest": lambda p: next(f for f in p["files"] if f["status"] == "checked").update(sha256="b"*64),
            "wrong_manifest_hash": lambda p: p["coverage"].update(manifestSha256="a"*64),
            "path_in_limitation": lambda p: p["coverage"]["limitations"].append({"reason": "/app/private.py"}),
            "unknown_id": lambda p: p["coverage"]["limitations"].append({"file": "F9999", "reason": "parse_error"}),
            "wrong_status": lambda p: p["coverage"]["limitations"].append({"file": p["findings"][0]["file"], "reason": "parse_error"}),
            "unknown_reason": lambda p: p["coverage"]["limitations"].append({"reason": "synthetic_marker"}),
            "unknown_exclusion": lambda p: p["coverage"]["excluded"].update(synthetic_marker=1),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                raw = tampered(lambda d: mutate(d["predicate"]))
                self._reject_changed_bytes(outcome, raw, artifact_id, target["root"])
        for mutate in (lambda d: d.update(predicateType="other"),
                       lambda d: d["subject"][0]["digest"].update(sha256="3"*64)):
            self._reject_changed_bytes(outcome, tampered(mutate), artifact_id, target["root"])
        for key in ("status", "severity", "confidence", "file"):
            for value in ([], {}, None):
                with self.subTest(key=key, value=value):
                    section = "files" if key == "status" else "findings"
                    raw = tampered(lambda d: d["predicate"][section][0].update({key: value}))
                    self._reject_changed_bytes(outcome, raw, artifact_id, target["root"])
        self.assertEqual((app_count(), op_count()), (0, 0))
        self.assertEqual(len(predicate["findings"]), 1)

    def test_application_verification_chain_and_l3_isolation(self) -> None:
        target, artifact_id = self._partial_target()
        base_info = self._seed_complete_base_l3(
            artifact_id, target["root"])
        _, initial_default, initial_base, initial_app = self._evaluate_three(
            artifact_id)
        self.assertEqual(initial_default, initial_base)
        self.assertEqual(initial_app["members"], [])
        self.assertEqual(self._level(artifact_id), "L3")

        outcome = self._generate(target["root"])
        recorded = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        self.assertEqual(recorded["status"], "recorded", recorded)
        facts, default, base, application = self._evaluate_three(artifact_id)
        self.assertEqual(default, base)
        self.assertEqual(base, initial_base)
        self.assertEqual(application["currentSet"], recorded["setDigest"])
        self.assertEqual([m["evidenceId"] for m in application["members"]],
                         [recorded["evidenceId"]])
        self.assertEqual(application["members"][0]["status"], "unknown")
        self.assertIsNone(application["members"][0]["attemptId"])
        self.assertNotEqual(application["manifest"]["status"], "verified")
        self.assertEqual(self._level(artifact_id), "L3")

        claimed, exit_code = self._claim_and_execute(recorded["operationId"])
        self.assertEqual(exit_code, 0)
        op = self._operation(recorded["operationId"])
        self.assertEqual(op["status"], "succeeded", op["error_code"])
        payload = json.loads(op["result_json"])
        facts, default, base, application = self._evaluate_three(artifact_id)
        self.assertEqual(default, base)
        self.assertEqual(base, initial_base)
        self.assertEqual(application["currentSet"], payload["setDigest"])
        self.assertEqual(application["manifest"]["status"], "verified")
        self.assertEqual(application["manifest"]["currentness"], "current")
        self.assertEqual(application["members"][0]["evidenceId"],
                         recorded["evidenceId"])
        self.assertEqual(application["members"][0]["status"], "unknown")
        self.assertIsNone(application["members"][0]["attemptId"])
        observations = {item["predicate"]: item for item in
                        application["observations"]["items"]}
        self.assertEqual(observations["application"],
                         {"predicate": "application", "status": "available",
                          "reason": None})
        self.assertTrue(application["observations"]["complete"])
        self.assertEqual(self._level(artifact_id), "L3")

        app_row = self._evidence_row(recorded["evidenceId"])
        verify_op = self._verify_member(
            app_row, payload, target["root"], "app-member")
        facts, default, base, application = self._evaluate_three(artifact_id)
        self.assertEqual(default, base)
        self.assertEqual(base, initial_base)
        self.assertEqual(application["currentSet"], payload["setDigest"])
        self.assertEqual(application["manifest"]["status"], "verified")
        member = application["members"][0]
        self.assertEqual(member["evidenceId"], recorded["evidenceId"])
        self.assertEqual(member["status"], "verified")
        self.assertEqual(member["attemptId"], verify_op)
        evidence = {item["predicate"]: item for item in
                    application["evidence"]}
        self.assertEqual(evidence["application"]["evidenceId"],
                         recorded["evidenceId"])
        self.assertEqual(evidence["application"]["status"], "verified")
        self.assertEqual(evidence["application"]["attemptId"], verify_op)
        self.assertTrue(application["observations"]["complete"])
        self.assertEqual(self._level(artifact_id), "L3")

        app_gap = pev.compute_per_evidence_gap(
            self.conn, artifact_id, basis=tuple(self.basis.values()),
            object_store=self.store, observation_group="application")
        self.assertEqual(app_gap["manifest"]["status"], "verified")
        self.assertEqual(app_gap["manifest"]["memberVerifiedCount"], 1)
        member_ids = []
        for group in ("sbom", "vuln"):
            gap = pev.compute_per_evidence_gap(
                self.conn, artifact_id, basis=tuple(self.basis.values()),
                object_store=self.store, observation_group=group)
            self.assertEqual(gap["manifest"]["memberVerifiedCount"], 1)
            member_ids.extend(item["evidenceId"] for item in gap["members"]["items"])
        self.assertEqual(sorted(member_ids), sorted(row["id"] for row in base_info["baseRows"]))

    def test_partial_and_complete_originals_preserve_coverage_and_findings(
            self) -> None:
        partial_target = self._target(
            ("app/private.py", b"assert True, 'omit-me'"),
            ("app/broken.py", b"def broken("))
        partial_artifact = self._artifact(partial_target["root"])
        complete_target = self._target(("app/main.py", b"pass"))
        complete_artifact = self._artifact(complete_target["root"])
        cases = [
            (partial_target, partial_artifact, "partial", 1),
            (complete_target, complete_artifact, "complete", 0),
        ]
        for target, artifact_id, expected_coverage, finding_count in cases:
            with self.subTest(coverage=expected_coverage):
                outcome = self._generate(target["root"])
                self.assertEqual(
                    outcome.coverage["status"], expected_coverage)
                recorded = self._record(
                    outcome, artifact_id=artifact_id,
                    root_digest=target["root"])
                self.assertEqual(recorded["status"], "recorded", recorded)
                claimed, exit_code = self._claim_and_execute(
                    recorded["operationId"])
                self.assertEqual(exit_code, 0)
                payload = json.loads(
                    self._operation(recorded["operationId"])["result_json"])
                row = self._evidence_row(recorded["evidenceId"])
                stored = self.store.get(row["statement_sha256"])
                self.assertEqual(stored, outcome.statement)
                self.assertEqual(_sha256(stored), outcome.statement_sha256)
                predicate = json.loads(stored)["predicate"]
                self.assertEqual(
                    predicate["coverage"]["status"], expected_coverage)
                self.assertEqual(len(predicate["findings"]), finding_count)
                summary = json.loads(row["summary_json"])
                self.assertEqual(summary["findingCount"], finding_count)
                self.assertEqual(
                    summary["coverage"]["status"], expected_coverage)
                verify_op = self._verify_member(
                    row, payload, target["root"],
                    f"verify-{expected_coverage}-{artifact_id}")
                _, _, _, application = self._evaluate_three(artifact_id)
                self.assertEqual(application["manifest"]["status"], "verified")
                self.assertEqual(
                    application["members"][0]["status"], "verified")
                self.assertEqual(
                    application["members"][0]["attemptId"], verify_op)
                self.assertTrue(application["observations"]["complete"])
                self.assertEqual(self._level(artifact_id), "L1")
                self.assertEqual(
                    self.store.get(row["statement_sha256"]), outcome.statement)

    def test_verification_rejects_wrong_group_repo_digest_source(self) -> None:
        target, artifact_id = self._partial_target()
        self._seed_observation(
            CDX, "base-cdx", artifact_id=artifact_id,
            observed_at="2026-12-20T10:00:00+00:00")
        self._seed_observation(
            VULN, "base-vuln", artifact_id=artifact_id,
            observed_at="2026-12-20T10:30:00+00:00")
        outcome = self._generate(target["root"])
        recorded = self._record(
            outcome, artifact_id=artifact_id, root_digest=target["root"])
        claimed, exit_code = self._claim_and_execute(recorded["operationId"])
        self.assertEqual(exit_code, 0)
        payload = json.loads(
            self._operation(recorded["operationId"])["result_json"])
        app_row = self._evidence_row(recorded["evidenceId"])
        base_row = self.conn.execute(
            "SELECT * FROM evidence_records WHERE artifact_id = ? "
            "AND predicate_type = ?", (artifact_id, CDX)).fetchone()
        app_body = self._manifest_body(
            payload, target["root"], "app-good")
        verify_count = self.conn.execute(
            "SELECT COUNT(*) FROM operations WHERE operation_type = "
            "'verify-evidence'").fetchone()[0]
        with self.assertRaisesRegex(
                ValueError, "manifest_snapshot_declared_mismatch"):
            self._enqueue_verify(
                base_row, body=app_body, key="cross-group-base")
        base_members = pev.crl_observation_members(
            self.conn, artifact_id, observation_group="base")
        base_set = pev.compute_set_digest_v1(base_members)
        cross_body = self._manifest_body(
            payload, target["root"], "cross-group-app", set_digest=base_set)
        with self.assertRaisesRegex(
                ValueError, "manifest_snapshot_declared_mismatch"):
            self._enqueue_verify(
                app_row, body=cross_body, key="cross-group-app")
        with self.assertRaisesRegex(ValueError, "invalid_target"):
            create_operation(
                self.conn, operation_type="verify-evidence",
                target={"kind": "evidence", "artifactId": artifact_id,
                        "evidenceId": app_row["id"],
                        "repositoryUri": self.uri,
                        "digest": "sha256:" + "0" * 64},
                requested_by="test", idempotency_key="wrong-target-digest",
                ops_config={}, expected_basis=self.basis,
                verification_request=app_body)
        other_uri = self.uri.rsplit("/", 1)[0] + "/other"
        with self.assertRaisesRegex(ValueError, "invalid_target"):
            create_operation(
                self.conn, operation_type="verify-evidence",
                target={"kind": "evidence", "artifactId": artifact_id,
                        "evidenceId": app_row["id"],
                        "repositoryUri": other_uri,
                        "digest": "sha256:" + app_row["statement_sha256"]},
                requested_by="test", idempotency_key="wrong-target-repository",
                ops_config={}, expected_basis=self.basis,
                verification_request=app_body)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM operations WHERE operation_type = "
            "'verify-evidence'").fetchone()[0], verify_count)
        self.conn.rollback()
        attest_count = len(self._attest_rows())
        for label, mutation in (
                ("platform",
                 lambda d: d["predicate"].__setitem__(
                     "platform", "linux/amd64")),
                ("submanifest",
                 lambda d: d["predicate"].__setitem__(
                     "manifestDigest", "sha256:" + "6" * 64)),
        ):
            document = json.loads(outcome.statement)
            mutation(document)
            raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
            with self.subTest(case=label):
                self._reject_changed_bytes(outcome, raw, artifact_id, target["root"])
        self.assertEqual(len(self._attest_rows()), attest_count)
        self.assertEqual(len(self._evidence_rows()), 1)

        def run_failure(label: str, body: dict, expected_code: str) -> None:
            before_calls = self._verifier_call_count()
            op_id = self._enqueue_verify(
                app_row, body=body, key="negative-" + label)
            claimed, exit_code = self._claim_and_execute(op_id)
            self.assertNotEqual(exit_code, 0)
            op = self._operation(op_id)
            self.assertEqual(op["status"], "failed")
            self.assertEqual(op["error_code"], expected_code)
            self.assertEqual(self._verifier_call_count(), before_calls)
            self.assertEqual(self.conn.execute(
                "SELECT COUNT(*) FROM evidence_verification_records"
            ).fetchone()[0], 0)

        run_failure(
            "cross-repo",
            self._manifest_body(
                payload, target["root"], "cross-repo",
                subject={"repositoryUri": other_uri,
                         "digest": target["root"]}),
            "subject_mismatch")
        run_failure(
            "wrong-subject-digest",
            self._manifest_body(
                payload, target["root"], "wrong-subject-digest",
                subject={"repositoryUri": self.uri,
                         "digest": "sha256:" + "5" * 64}),
            "subject_mismatch")
        run_failure(
            "wrong-manifest-sha",
            self._manifest_body(
                payload, target["root"], "wrong-manifest-sha",
                manifest_sha="0" * 64),
            "manifest_object_missing")
        run_failure(
            "wrong-object-sha",
            self._manifest_body(
                payload, target["root"], "wrong-object-sha",
                object_sha="0" * 64),
            "manifest_object_mismatch")

        external_raw = b'{"predicateType":"application/vnd.in-toto+json"}'
        external_body = {
            "protocolVersion": "1",
            "requestId": stable_id("req", "external-impersonation"),
            "kind": pev.EXTERNAL_BUNDLE_KIND,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(external_raw).decode("ascii"),
                "sha256": _sha256(external_raw),
                "sizeBytes": len(external_raw),
            },
            "statement": {
                "sha256": app_row["statement_sha256"],
                "predicateType": APPLICATION_ANALYSIS_PREDICATE,
            },
            "subject": {
                "repositoryUri": self.uri,
                "digest": target["root"],
            },
        }
        run_failure("external-impersonation", external_body, "wrong_predicate")

        _, default, base, application = self._evaluate_three(artifact_id)
        self.assertEqual(default, base)
        self.assertEqual(application["members"][0]["evidenceId"],
                         recorded["evidenceId"])
        self.assertEqual(application["members"][0]["status"], "unknown")
        self.assertNotEqual(application["manifest"]["status"], "verified")
        self.assertEqual(len(self._signed_rows()), 1)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records"
        ).fetchone()[0], 0)

    def _verifier_call_count(self) -> int:
        with self._lock:
            return len(self.verifier_calls)

    def test_original_corruption_replacement_old_signature_and_verifier_failure(
            self) -> None:
        target, artifact_id = self._partial_target()
        self._seed_complete_base_l3(artifact_id, target["root"])
        base_signed_count = len(self._signed_rows())
        self.assertEqual(base_signed_count, 2)
        first = self._generate(target["root"])
        first_recorded = self._record(
            first, artifact_id=artifact_id, root_digest=target["root"])
        claimed, exit_code = self._claim_and_execute(
            first_recorded["operationId"])
        self.assertEqual(exit_code, 0)
        first_payload = json.loads(
            self._operation(first_recorded["operationId"])["result_json"])
        first_row = self._evidence_row(first_recorded["evidenceId"])
        first_verify_op = self._verify_member(
            first_row, first_payload, target["root"], "first-app")
        _, default, base, application = self._evaluate_three(artifact_id)
        self.assertEqual(default, base)
        self.assertEqual(application["members"][0]["status"], "verified")
        self.assertEqual(self._level(artifact_id), "L3")
        app_signed_count = len(self._signed_rows())
        self.assertEqual(app_signed_count, base_signed_count + 1)

        record_count = self.conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records"
        ).fetchone()[0]
        object_path = self.store._object_path(first.statement_sha256)
        original_bytes = object_path.read_bytes()
        object_path.unlink()
        _, default_missing, base_missing, application_missing = (
            self._evaluate_three(artifact_id))
        self.assertEqual(default_missing, base_missing)
        self.assertEqual(base_missing, base)
        app_observations = {
            item["predicate"]: item
            for item in application_missing["observations"]["items"]}
        self.assertEqual(app_observations["application"],
                         {"predicate": "application", "status": "invalid",
                          "reason": "object_missing"})
        self.assertFalse(application_missing["observations"]["complete"])
        self.assertEqual(self._level(artifact_id), "L3")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records"
        ).fetchone()[0], record_count)
        self.assertEqual(len(self._signed_rows()), app_signed_count)
        self.assertEqual(self._operation(first_recorded["operationId"])["status"],
                         "succeeded")
        self.assertEqual(self._operation(first_verify_op)["status"], "succeeded")
        object_path.write_bytes(original_bytes)
        tampered = bytearray(original_bytes)
        tampered[-1] ^= 0x01
        object_path.write_bytes(bytes(tampered))
        _, _, _, application_tampered = self._evaluate_three(artifact_id)
        app_observations = {
            item["predicate"]: item
            for item in application_tampered["observations"]["items"]}
        self.assertEqual(app_observations["application"],
                         {"predicate": "application", "status": "invalid",
                          "reason": "content_mismatch"})
        self.assertFalse(application_tampered["observations"]["complete"])
        self.assertEqual(self._level(artifact_id), "L3")
        object_path.write_bytes(original_bytes)

        second = self._generate(target["root"])
        second_recorded = self._record(
            second, artifact_id=artifact_id, root_digest=target["root"])
        self.assertNotEqual(second_recorded["evidenceId"],
                            first_recorded["evidenceId"])
        self.assertNotEqual(second_recorded["operationId"],
                            first_recorded["operationId"])
        _, default_replaced, base_replaced, application_replaced = (
            self._evaluate_three(artifact_id))
        self.assertEqual(default_replaced, base_replaced)
        self.assertEqual(base_replaced, base)
        self.assertEqual(application_replaced["currentSet"],
                         second_recorded["setDigest"])
        self.assertEqual(application_replaced["members"][0]["evidenceId"],
                         second_recorded["evidenceId"])
        self.assertEqual(application_replaced["members"][0]["status"], "unknown")
        self.assertNotEqual(application_replaced["manifest"]["status"], "verified")
        self.assertIn(application_replaced["manifest"]["currentness"],
                      ("stale", "unknown"))
        self.assertEqual(self._level(artifact_id), "L3")
        self.assertEqual(self._operation(first_recorded["operationId"])["status"],
                         "succeeded")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records"
        ).fetchone()[0], record_count)
        self.assertEqual(len(self._signed_rows()), app_signed_count)

        claimed, exit_code = self._claim_and_execute(
            second_recorded["operationId"])
        self.assertEqual(exit_code, 0)
        second_payload = json.loads(
            self._operation(second_recorded["operationId"])["result_json"])
        second_row = self._evidence_row(second_recorded["evidenceId"])
        second_verify_op = self._verify_member(
            second_row, second_payload, target["root"], "second-app")
        _, default_second, base_second, application_second = self._evaluate_three(
            artifact_id)
        self.assertEqual(default_second, base_second)
        self.assertEqual(application_second["members"][0]["status"], "verified")
        self.assertEqual(application_second["members"][0]["attemptId"],
                         second_verify_op)
        self.assertEqual(self._level(artifact_id), "L3")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records"
        ).fetchone()[0], record_count + 1)

        third = self._generate(target["root"])
        third_recorded = self._record(
            third, artifact_id=artifact_id, root_digest=target["root"])
        claimed, exit_code = self._claim_and_execute(
            third_recorded["operationId"])
        self.assertEqual(exit_code, 0)
        third_payload = json.loads(
            self._operation(third_recorded["operationId"])["result_json"])
        third_row = self._evidence_row(third_recorded["evidenceId"])
        broken_config = copy.copy(self.config)
        broken_config.verifier_url = "http://127.0.0.1:1"
        broken_config.evidence_verifier_timeout_seconds = 1
        body = self._manifest_body(
            third_payload, target["root"], "third-app-net-error")
        failure_op = self._enqueue_verify(
            third_row, body=body, key="negative-verifier-network")
        claimed, exit_code = self._claim_and_execute(
            failure_op, config=broken_config)
        self.assertNotEqual(exit_code, 0)
        failed = self._operation(failure_op)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["error_code"], "verifier_network_error")
        _, default_failed, base_failed, application_failed = (
            self._evaluate_three(artifact_id))
        self.assertEqual(default_failed, base_failed)
        self.assertEqual(base_failed, base)
        self.assertEqual(application_failed["currentSet"],
                         third_recorded["setDigest"])
        self.assertEqual(application_failed["members"][0]["evidenceId"],
                         third_recorded["evidenceId"])
        self.assertEqual(application_failed["members"][0]["status"], "unknown")
        self.assertNotEqual(application_failed["manifest"]["status"], "verified")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records"
        ).fetchone()[0], record_count + 1)
        self.assertEqual(self._level(artifact_id), "L3")
        self.assertEqual(self._operation(second_recorded["operationId"])["status"],
                         "succeeded")
        self.assertEqual(self._operation(second_verify_op)["status"], "succeeded")
        self.assertEqual(self._operation(first_recorded["operationId"])["status"],
                         "succeeded")
        self.assertEqual(self._operation(first_verify_op)["status"], "succeeded")
