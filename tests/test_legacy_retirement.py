"""Legacy verify-artifact / sign-evidence retirement implementation tests.

Covers the frozen implementation contract: config fail-closed for both
configuration versions, the HTTP/queue retirement gate, stopped fixed-policy
writers, importer discovery/history/legacy-payload rules, planner v2 and
historical batches, Policy UI removal, Assessment history isolation, and the
12 named counterexamples CE-RET-*.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

from crl import database
from crl.api import _V2ReadOnlyConfig, _load_static_files, create_server
from crl.api_presentation import _build_crl_observation
from crl.artifact_evidence_batch_coordinator import (
    BatchRequestConflict,
    create_batch_and_parent,
)
from crl.artifact_evidence_batch_planner import (
    PLAN_SCHEMA_VERSION,
    compute_batch_plan,
)
from crl.config import ConfigError, load_config
from crl.config_v2 import ConfigV2Error, validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.evidence_discovery import EvidenceDiscoveryEngine
from crl.evidence_importer import (
    LegacyVerificationRetired,
    _upsert_evidence_record,
    _upsert_verification_record,
    _upsert_vendor_verification_record,
    begin_discovery_run,
    build_crl_observation_entry,
    build_evidence_entry,
    complete_discovery_run,
    validate_discovery_import_payload,
)
from crl.dsse_parser import parse_evidence
from crl.object_store import ObjectStore
from crl.operations.queue import create_operation
from crl.per_evidence_verification import BUNDLE_MEDIA_TYPE
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig
from tests.test_phase4_fixed_policy_latest import _base_config as _v1_base_config
from tests.test_v2_completion_enablement import _raw_doc as _v2_base_doc

ADMIN_TOKEN = "test-admin-token-value"
CANARY = "CANARY_SECRET_MUST_NOT_ECHO"
URI = "oci://127.0.0.1:5999/team/app"
DIGEST_HEX = "a" * 64
DIGEST = "sha256:" + DIGEST_HEX
ARTIFACT_ID = stable_id("art", f"{URI}|{DIGEST_HEX}")
NOW = "2026-01-01T00:00:00+00:00"


def _env(**values):
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in (
        "CRL_ADMIN_TOKEN", "CRL_VERIFIER_TOKEN", "CRL_SIGNER_TOKEN",
        "TRIVY_SERVER_TOKEN", "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
    ):
        if key not in values:
            os.environ.pop(key, None)
    return patcher


def _v1_config_dict(data_dir: str, allowed: list[str], *, enabled: bool = True,
                    extra_ops: dict | None = None) -> dict:
    raw = copy.deepcopy(_v1_base_config(data_dir))
    raw["operations"]["enabled"] = enabled
    raw["operations"]["allowed_operation_types"] = list(allowed)
    raw["operations"]["allow_tool_operations"] = True
    if extra_ops:
        raw["operations"].update(extra_ops)
    return raw


def _write_v1_config(tmpdir: str, allowed: list[str], *, enabled: bool = True,
                     extra_ops: dict | None = None,
                     filename: str = "config.json") -> tuple[str, dict]:
    raw = _v1_config_dict(tmpdir, allowed, enabled=enabled, extra_ops=extra_ops)
    path = os.path.join(tmpdir, filename)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(raw, handle)
    return path, raw


def _v1_server_config(tmpdir: str, allowed: list[str], *, enabled: bool = True):
    path, _raw = _write_v1_config(tmpdir, allowed, enabled=enabled)
    patcher = _env(CRL_ADMIN_TOKEN=ADMIN_TOKEN)
    try:
        config = load_config(path)
    finally:
        patcher.stop()
    config.listen_port = 0
    return config


def _v2_doc_dict(data_dir: str, operations: dict | None = None) -> dict:
    raw = copy.deepcopy(_v2_base_doc(operations))
    raw["runtime"]["data_dir"] = data_dir
    return raw


def _v2_server_config(tmpdir: str, allowed: list[str],
                      *, enabled: bool = True):
    operations = None
    if enabled:
        operations = {
            "allowed_operation_types": list(allowed),
            "allow_tool_operations": True,
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        }
    raw = _v2_doc_dict(tmpdir, operations)
    doc = validate_and_build_config_v2(raw)
    patcher = _env(CRL_ADMIN_TOKEN=ADMIN_TOKEN)
    try:
        config = _V2ReadOnlyConfig(
            doc, data_dir=tmpdir, listen_host="127.0.0.1", listen_port=0)
    finally:
        patcher.stop()
    return config


class _Server:
    def __init__(self, test: unittest.TestCase, config, db_path: str):
        _load_static_files()
        self.config = config
        self.db_path = db_path
        self.server = create_server(config, db_path)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        test.addCleanup(self.close)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            raw = response.read()
            hdrs = dict(response.getheaders())
            parsed = None
            if "application/json" in hdrs.get("Content-Type", "") and raw:
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    parsed = None
            return response.status, parsed, raw, hdrs
        finally:
            conn.close()


def _snapshot(db_path: str, tables: tuple[str, ...]) -> dict:
    with open_connection(db_path) as conn:
        return {
            table: [
                tuple(row) for row in conn.execute(
                    f"SELECT * FROM {table} ORDER BY rowid").fetchall()
            ]
            for table in tables
        }


def _counts(db_path: str, tables: tuple[str, ...]) -> dict:
    with open_connection(db_path) as conn:
        return {
            table: conn.execute(
                f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in tables
        }


def _seed_scope_artifact(db_path: str) -> None:
    with open_connection(db_path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO applications "
            "(id, slug, display_name, created_at) VALUES "
            "('app', 'app', 'app', ?)", (NOW,))
        conn.execute(
            "INSERT OR IGNORE INTO operations "
            "(id, operation_type, target_kind, target_uri, request_json, "
            " requested_by, idempotency_key, status, created_at, queued_at, "
            " updated_at) VALUES ('op-scope', 'sync-repository-selection', "
            " 'ociRepository', 'selection', '{}', 'test', 'scope-key', "
            " 'succeeded', ?, ?, ?)", (NOW, NOW, NOW))
        conn.execute(
            "INSERT OR IGNORE INTO scope_repositories "
            "(repository_uri, adapter_id, application, managed_at, "
            " source_operation_id, status) VALUES "
            "(?, 'oci.default', 'app', ?, 'op-scope', 'active')",
            (URI, NOW))
        conn.execute(
            "INSERT OR IGNORE INTO artifacts "
            "(id, application_id, repository_uri, digest_algorithm, "
            " digest_hex, artifact_kind) VALUES "
            "(?, 'app', ?, 'sha256', ?, 'ociImage')",
            (ARTIFACT_ID, URI, DIGEST_HEX))
        conn.commit()


# ---------------------------------------------------------------------------
# CE-RET-CONFIG-ALLOW
# ---------------------------------------------------------------------------

class ConfigRetirementTests(unittest.TestCase):
    def test_both_versions_reject_both_retired_tokens_fail_closed(self):
        for op_type in ("verify-artifact", "sign-evidence"):
            with self.subTest(version="v1", op_type=op_type):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                path, _raw = _write_v1_config(
                    tmp.name, [op_type],
                    filename=f"{CANARY}-v1.json")
                with self.assertRaises(ConfigError) as ctx:
                    load_config(path)
                self.assertEqual(str(ctx.exception),
                                 f"operation_type_retired: {op_type}")
                self.assertNotIn(CANARY, str(ctx.exception))
                self.assertNotIn(tmp.name, str(ctx.exception))

            with self.subTest(version="v2", op_type=op_type):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                raw = _v2_doc_dict(tmp.name, {
                    "allowed_operation_types": [op_type],
                })
                with self.assertRaises(ConfigV2Error) as ctx:
                    validate_and_build_config_v2(raw)
                self.assertEqual(str(ctx.exception),
                                 f"operation_type_retired: {op_type}")
                self.assertNotIn(CANARY, str(ctx.exception))
                self.assertNotIn(tmp.name, str(ctx.exception))

    def test_retired_only_config_does_not_require_verifier_or_signer(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path, _raw = _write_v1_config(
            tmp.name, ["sign-evidence"],
            extra_ops={"signing": {"enabled": False}})
        with self.assertRaises(ConfigError) as ctx:
            load_config(path)
        self.assertEqual(str(ctx.exception),
                         "operation_type_retired: sign-evidence")
        raw = _v2_doc_dict(tmp.name, {
            "allowed_operation_types": ["verify-artifact"],
        })
        with self.assertRaises(ConfigV2Error) as ctx:
            validate_and_build_config_v2(raw)
        self.assertEqual(str(ctx.exception),
                         "operation_type_retired: verify-artifact")

    def test_legal_configs_keep_retained_dependency_rules(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        v2_verify = _v2_doc_dict(tmp.name, {
            "allowed_operation_types": ["verify-evidence"],
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        })
        doc = validate_and_build_config_v2(v2_verify)
        self.assertEqual(doc.operations.allowed_operation_types,
                         ("verify-evidence",))
        missing_verifier = _v2_doc_dict(tmp.name, {
            "allowed_operation_types": ["verify-evidence"],
        })
        with self.assertRaises(ConfigV2Error) as ctx:
            validate_and_build_config_v2(missing_verifier)
        self.assertIn("verifier_url", str(ctx.exception))
        self.assertNotIn("operation_type_retired", str(ctx.exception))

        v2_attest = _v2_doc_dict(tmp.name, {
            "allowed_operation_types": ["attest-crl-observation"],
            "signing": {
                "enabled": True, "signer_id": "signer-1",
                "signer_url": "https://signer.internal:4960/signer",
            },
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        })
        validate_and_build_config_v2(v2_attest)
        missing_signing = copy.deepcopy(v2_attest)
        missing_signing["operations"]["signing"]["enabled"] = False
        with self.assertRaises(ConfigV2Error) as ctx:
            validate_and_build_config_v2(missing_signing)
        self.assertIn("signing", str(ctx.exception))
        self.assertNotIn("operation_type_retired", str(ctx.exception))

        v1_path, _raw = _write_v1_config(
            tmp.name, ["attest-crl-observation"],
            extra_ops={"signing": {
                "enabled": True, "signer_id": "signer-1",
                "timeout_seconds": 180,
                "max_request_bytes": 2_097_152,
                "max_response_bytes": 65536,
            }})
        patcher = _env()
        try:
            config = load_config(v1_path)
        finally:
            patcher.stop()
        self.assertEqual(config.ops_allowed_operation_types,
                         ["attest-crl-observation"])

        v1_missing_signing, _raw = _write_v1_config(
            tmp.name, ["attest-crl-observation"], filename="v1-missing.json")
        with self.assertRaises(ConfigError) as ctx:
            load_config(v1_missing_signing)
        self.assertIn("signing_disabled_but_operation_allowed",
                      str(ctx.exception))

    def test_worker_starts_without_retired_tokens_for_legal_configs(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "v1data")
        os.makedirs(data_dir)
        path, _raw = _write_v1_config(
            data_dir, ["generate-artifact-sbom"])
        patcher = _env()
        try:
            config = load_config(path)
            Worker(config)
        finally:
            patcher.stop()

        doc = validate_and_build_config_v2(_v2_doc_dict(data_dir, {
            "allowed_operation_types": ["verify-evidence"],
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        }))
        patcher = _env()
        try:
            v2_config = _V2WorkerConfig(
                doc, data_dir=os.path.join(tmp.name, "v2data"),
                admin_token="", raw_config_sha256="a" * 64,
                raw_document={})
            os.makedirs(v2_config.data_dir, exist_ok=True)
            Worker(v2_config)
        finally:
            patcher.stop()


# ---------------------------------------------------------------------------
# CE-RET-NEW-ZERO / CE-RET-NEW-REPLAY
# ---------------------------------------------------------------------------

class GateRetirementTests(unittest.TestCase):
    def _server_for(self, version: str, enabled: bool) -> _Server:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir)
        if version == "v1":
            config = _v1_server_config(
                data_dir, ["generate-artifact-sbom"], enabled=enabled)
        else:
            allowed = ["verify-evidence"] if enabled else []
            config = _v2_server_config(
                data_dir, allowed, enabled=enabled)
        conn = connect(config.db_path)
        migrate(conn)
        conn.close()
        return _Server(self, config, config.db_path)

    def _post(self, server, body, headers=None):
        hdrs = {"Content-Type": "application/json",
                "X-CRL-Admin-Token": ADMIN_TOKEN}
        hdrs.update(headers or {})
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return server.request("POST", "/api/v1/operations", raw, hdrs)

    def test_retired_gate_matrix(self):
        for version in ("v1", "v2"):
            for enabled in (True, False):
                server = self._server_for(version, enabled)
                tables = ("operations", "operation_events",
                          "verification_records", "evidence_records")
                before = _snapshot(server.db_path, tables)
                for op_type in ("verify-artifact", "sign-evidence"):
                    with self.subTest(version=version, enabled=enabled,
                                      op_type=op_type):
                        valid = {
                            "operationType": op_type,
                            "target": {
                                "kind": "ociArtifact",
                                "artifactId": CANARY,
                                "repositoryUri": CANARY,
                                "digest": CANARY,
                            },
                            "idempotencyKey": CANARY,
                        }
                        status, body, _, _ = self._post(
                            server, valid, {"X-CRL-Admin-Token": ""})
                        self.assertEqual(status, 401)
                        self.assertEqual(body["error"]["code"],
                                         "admin_token_required")
                        status, body, _, _ = self._post(
                            server, valid,
                            {"X-CRL-Admin-Token": "wrong-" + CANARY})
                        self.assertEqual(status, 403)
                        self.assertNotIn(CANARY, json.dumps(body))

                        status, body, _, _ = server.request(
                            "POST", "/api/v1/operations",
                            json.dumps(valid).encode(),
                            {"Content-Type": "text/plain",
                             "X-CRL-Admin-Token": ADMIN_TOKEN})
                        self.assertEqual(status, 415)

                        status, body, _, _ = self._post(
                            server, b"{not-json")
                        self.assertEqual(status, 400)
                        status, body, _, _ = self._post(
                            server, {"target": {}})
                        self.assertEqual(status, 400)
                        status, body, _, _ = self._post(server, [1, 2, 3])
                        self.assertEqual(status, 400)

                        status, body, _, _ = self._post(server, {
                            "operationType": op_type,
                            "target": {"kind": "ociArtifact",
                                       "artifactId": CANARY},
                            "idempotencyKey": CANARY,
                        })
                        self.assertEqual(status, 410)
                        self.assertEqual(body["error"]["code"],
                                         "operation_type_retired")
                        self.assertEqual(body["error"]["message"],
                                         "operation type is retired; "
                                         "use verify-evidence")
                        self.assertNotIn(CANARY, json.dumps(body))

                        oversized = json.dumps({
                            "operationType": op_type,
                            "target": {},
                            "pad": "x" * 70000,
                        }).encode()
                        conn = http.client.HTTPConnection(
                            server.config.listen_host,
                            server.server.server_address[1], timeout=10)
                        try:
                            conn.request(
                                "POST", "/api/v1/operations", oversized,
                                {"Content-Type": "application/json",
                                 "X-CRL-Admin-Token": ADMIN_TOKEN})
                            resp = conn.getresponse()
                            resp.read()
                            self.assertEqual(resp.status, 413)
                        finally:
                            conn.close()
                self.assertEqual(_snapshot(server.db_path, tables), before)
                self.assertEqual(
                    _counts(server.db_path, ("operations",))["operations"], 0)

                server_enabled = enabled
                if not server_enabled:
                    status, body, _, _ = self._post(server, {
                        "operationType": "generate-artifact-sbom",
                        "target": {"kind": "ociArtifact",
                                   "artifactId": "x"},
                        "idempotencyKey": "disabled-key",
                    })
                    self.assertEqual(status, 503)
                    self.assertEqual(body["error"]["code"],
                                     "operations_disabled")

    def test_retired_gate_does_not_open_database_and_handles_size_limit(self):
        server = self._server_for("v2", True)
        tables = ("operations", "operation_events")
        before = _snapshot(server.db_path, tables)
        with unittest.mock.patch(
                "crl.api.database.open_connection",
                side_effect=AssertionError("database opened")):
            status, body, _, _ = self._post(server, {
                "operationType": "verify-artifact",
                "target": {"kind": "ociArtifact",
                           "artifactId": CANARY},
                "idempotencyKey": CANARY,
            })
        self.assertEqual(status, 410)
        self.assertEqual(body["error"]["code"], "operation_type_retired")
        self.assertEqual(_snapshot(server.db_path, tables), before)

        conn = http.client.HTTPConnection(
            server.config.listen_host, server.server.server_address[1],
            timeout=10)
        try:
            conn.request(
                "POST", "/api/v1/operations", b"",
                {"Content-Type": "application/json",
                 "Content-Length": "99999999",
                 "X-CRL-Admin-Token": ADMIN_TOKEN})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 413)
        finally:
            conn.close()

    def test_v2_management_operation_exemption_and_malformed_target(self):
        server = self._server_for("v2", False)
        status, body, _, _ = self._post(server, {
            "operationType": "create-application",
            "target": {"kind": "application", "slug": "payments"},
        }, {"Idempotency-Key": "mgmt-1"})
        self.assertEqual(status, 201)
        self.assertEqual(body["operationType"], "create-application")

        server_enabled = self._server_for("v2", True)
        status, body, _, _ = self._post(server_enabled, {
            "operationType": "generate-artifact-sbom",
            "target": "not-an-object",
        })
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "bad_request")
        self.assertNotEqual(body["error"]["code"],
                            "operation_type_retired")

    def test_historical_idempotency_key_is_not_replayed(self):
        for version in ("v1", "v2"):
            server = self._server_for(version, True)
            with open_connection(server.db_path) as conn:
                conn.execute(
                    "INSERT INTO operations "
                    "(id, operation_type, target_kind, target_uri, "
                    " target_digest, request_json, requested_by, "
                    " idempotency_key, status, created_at, queued_at, "
                    " updated_at) VALUES "
                    "('op-hist-replay', 'verify-artifact', 'ociArtifact', ?, "
                    " ?, '{}', 'api', 'replay-key', 'succeeded', ?, ?, ?)",
                    (URI, DIGEST, NOW, NOW, NOW))
                conn.commit()
            before = _snapshot(server.db_path, ("operations",))
            for op_type in ("verify-artifact", "sign-evidence"):
                status, body, _, _ = self._post(server, {
                    "operationType": op_type,
                    "target": {
                        "kind": "ociArtifact", "artifactId": ARTIFACT_ID,
                        "repositoryUri": URI, "digest": DIGEST,
                    },
                }, {"Idempotency-Key": "replay-key"})
                self.assertEqual(status, 410)
                self.assertEqual(body["error"]["code"],
                                 "operation_type_retired")
            self.assertEqual(_snapshot(server.db_path, ("operations",)),
                             before)

    def test_internal_queue_rejects_retired_types_zero_write(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(db_path)
        migrate(conn)
        _seed_scope_artifact(db_path)
        conn.close()
        with open_connection(db_path) as conn:
            conn.execute(
                "INSERT INTO operations "
                "(id, operation_type, target_kind, target_uri, target_digest, "
                " target_id, request_json, requested_by, idempotency_key, "
                " status, created_at, queued_at, updated_at) VALUES "
                "('op-existing', 'verify-artifact', 'ociArtifact', ?, ?, ?, "
                " '{}', 'test', 'same-key', 'succeeded', ?, ?, ?)",
                (URI, DIGEST, ARTIFACT_ID, NOW, NOW, NOW))
            conn.commit()
            before = _snapshot(db_path, ("operations", "operation_events"))
            for op_type in ("verify-artifact", "sign-evidence"):
                conn.execute("BEGIN IMMEDIATE")
                try:
                    with self.assertRaises(ValueError) as ctx:
                        create_operation(
                            conn, operation_type=op_type,
                            target={
                                "kind": "ociArtifact",
                                "artifactId": ARTIFACT_ID,
                                "repositoryUri": URI, "digest": DIGEST,
                            },
                            requested_by="test",
                            idempotency_key="same-key",
                            ops_config={})
                finally:
                    conn.rollback()
                self.assertEqual(
                    str(ctx.exception),
                    f"operation_type_retired: {op_type}")
        self.assertEqual(_snapshot(db_path, ("operations", "operation_events")),
                         before)


# ---------------------------------------------------------------------------
# CE-RET-DISCOVERY-VERIFY / CE-RET-SIGN-SEMANTIC
# ---------------------------------------------------------------------------

class WritePathRetirementTests(unittest.TestCase):
    def test_cli_verify_only_exits_before_any_side_effect(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        missing_config = os.path.join(tmp.name, f"{CANARY}.json")
        env = dict(os.environ)
        env.pop("CRL_CONFIG", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
        proc = subprocess.run(
            [sys.executable, "-m", "crl.evidence",
             "--config", missing_config, "--all", "--verify-only"],
            cwd=tmp.name, env=env, capture_output=True, text=True,
            timeout=30)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("evidence_verify_only_retired", proc.stderr)
        self.assertNotIn(CANARY, proc.stderr)
        self.assertEqual(os.listdir(tmp.name), [])

    def test_engine_verify_only_retired_zero_side_effect(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        class _TargetSource:
            def revalidate(self, subject):
                raise AssertionError("target source touched")

        class _Config:
            db_path = os.path.join(tmp.name, "crl.db")
            evidence_lock_path = os.path.join(tmp.name, "evidence.lock")

        from crl.adapters.contracts import AuthorizedArtifactSubject
        subject = AuthorizedArtifactSubject(
            target_key="oci:test", artifact_id=ARTIFACT_ID,
            repository_uri=URI, digest_algorithm="sha256",
            digest_hex=DIGEST_HEX, application_id="app",
            adapter_id="oci.default", scope_fingerprint="f" * 64)
        engine = EvidenceDiscoveryEngine(
            config=_Config(), object_store=ObjectStore(
                os.path.join(tmp.name, "objects")),
            target_source=_TargetSource(),
            adapter_resolver=lambda _s: (_ for _ in ()).throw(
                AssertionError("adapter resolved")))
        result = engine.discover(subject, verify_only=True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"],
                         "evidence_verify_only_retired")
        self.assertEqual(os.listdir(tmp.name), [])

    def test_programmatic_discovery_never_constructs_legacy_verifier(self):
        from crl import evidence as evidence_module
        from types import SimpleNamespace

        class _Source:
            def enumerate_authorized(self):
                return []

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = SimpleNamespace(
            evidence_enabled=True, evidence_lock_path=os.path.join(
                tmp.name, "evidence.lock"),
            db_path=os.path.join(tmp.name, "crl.db"),
            objects_dir=os.path.join(tmp.name, "objects"),
            max_object_bytes=1 << 20,
            crl_verifier_token_env=CANARY,
            verifier_url="http://127.0.0.1:5999",
            evidence_verifier_timeout_seconds=5,
            evidence_oci_repositories=[], sync_applications=[],
            trusted_upstreams=[], trusted_vendors=[],
            harbor_origin=None, evidence_allow_cosign_legacy_fallback=False,
            evidence_max_evidence_per_artifact=10,
            evidence_max_total_blob_bytes_per_artifact=1 << 20,
            evidence_max_blob_bytes=1 << 20,
            evidence_crl_signer_identities=frozenset(),
            evidence_vendor_registry_authority="",
            evidence_harbor_registry=None,
            gitea_origin=None,
        )
        with unittest.mock.patch.object(
                evidence_module, "VerifierClient",
                side_effect=AssertionError("legacy verifier constructed")), \
                unittest.mock.patch.object(
                    evidence_module, "_managed_target_source",
                    lambda _c: _Source()):
            self.assertEqual(
                evidence_module.run_programmatic_evidence_discovery(config),
                [])
        self.assertEqual(os.listdir(tmp.name), [])

    def test_retired_handlers_and_signature_writer_are_blocked(self):
        from crl.worker_terminal import persist_terminal_handler_records

        with unittest.mock.patch(
                "crl.verifier_client.VerifierClient.verify",
                side_effect=AssertionError("legacy verifier called")):
            for op_type in ("verify-artifact", "sign-evidence"):
                result = Worker._dispatch_claimed_operation(
                    object(), {}, op_type)
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["error_code"],
                                 "operation_type_retired")
        self.assertEqual(
            Worker._handle_verify_artifact(object(), {})["error_code"],
            "operation_type_retired")
        self.assertEqual(
            Worker._handle_sign_evidence(object(), {})["error_code"],
            "operation_type_retired")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(db_path)
        migrate(conn)
        try:
            for key in ("verification_record", "signature_record"):
                with self.assertRaises(ValueError) as ctx:
                    persist_terminal_handler_records(
                        conn, {"id": "op-x"}, {key: {"id": "row-x"}})
                self.assertEqual(str(ctx.exception),
                                 "operation_type_retired")
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Importer retirement and CE-RET-IMPORTER-PROMOTE
# ---------------------------------------------------------------------------

def _parsed_slsa(repository_uri: str, digest_hex: str, nonce: str = "n1"):
    authority_repo = repository_uri[len("oci://"):]
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": authority_repo,
            "digest": {"sha256": digest_hex},
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://cyberresilience.local/buildtypes/"
                             "docker-buildx/v1",
                "externalParameters": {},
                "internalParameters": {},
                "resolvedDependencies": [],
            },
            "runDetails": {
                "builder": {"id": "crl/test"},
                "metadata": {"invocationId": nonce},
            },
        },
    }
    envelope = json.dumps({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(
            json.dumps(statement).encode()).decode(),
        "signatures": [{"sig": "AA==", "keyid": "test"}],
    }).encode()
    return parse_evidence(
        envelope,
        target_repository=repository_uri[len("oci://"):],
        target_digest_hex=digest_hex,
        max_blob_bytes=1 << 20,
    )


def _evidence_entry(parsed, repository_uri: str, digest_hex: str):
    if not parsed.is_valid:
        raise AssertionError(f"fixture parse failed: {parsed.errors}")
    return build_evidence_entry(
        artifact_id=ARTIFACT_ID,
        application_id="app",
        parsed=parsed,
        discovery_method="oci_referrers",
        referrer_digest="sha256:" + parsed.envelope_sha256,
        referrer_media_type="application/vnd.dsse.envelope.v1+json",
        repository_uri=repository_uri,
        digest_hex=digest_hex,
        envelope_storage_uri="objects://sha256/" + parsed.envelope_sha256,
        statement_storage_uri="objects://sha256/" + parsed.statement_sha256,
        crl_signer_identities=frozenset(),
    )


def _deep_legacy_marker(layers: int) -> dict:
    node: dict = {"verification_kind": "fixed-policy"}
    for i in range(layers - 1):
        node = {f"layer_{i}": node}
    return node


def _deep_status_verified(layers: int) -> dict:
    node: dict = {"status": "verified"}
    for i in range(layers - 1):
        node = {f"layer_{i}": node}
    return node


def _nested_entry(entry: dict, containers: int, *, marker: bool) -> dict:
    deep = copy.deepcopy(entry)
    current = deep
    for i in range(containers):
        child: dict = {}
        current[f"pad_{i}"] = child
        current = child
    if marker:
        current["verification_kind"] = "fixed-policy"
    else:
        current["note"] = "ordinary"
    return deep


def _contains_legacy_for_test(entry: dict) -> bool:
    from crl.evidence_importer import _contains_legacy_verification_declaration
    return _contains_legacy_verification_declaration(entry)


def _flat_packet_node_cost(rows: list[dict]) -> int:
    return sum(
        1 + len(row) + sum(
            1 + len(value)
            for value in row.values()
            if isinstance(value, list)
        ) + sum(
            1 + len(value)
            for value in row.values()
            if isinstance(value, dict)
        )
        for row in rows
    )


def _marked_packet(
    base_entries: list[dict], marker: object, total_nodes: int,
) -> list[dict]:
    rows = [dict(entry, metadata=[]) for entry in base_entries]
    rows[-1]["verification"] = marker
    delta = total_nodes - _flat_packet_node_cost(rows)
    if delta < 0:
        raise AssertionError("base packet exceeds requested node total")
    rows[-1]["metadata"].extend([None] * delta)
    if _flat_packet_node_cost(rows) != total_nodes:
        raise AssertionError("packet node cost mismatch")
    return rows


def _observation_entry_for_test(tmpdir: str, name: str, observed_at: str):
    raw = json.dumps({
        "bomFormat": "CycloneDX",
        "components": [],
        "serialNumber": name,
    }).encode()
    digest = hashlib.sha256(raw).hexdigest()
    ObjectStore(os.path.join(tmpdir, "objects")).put(raw, digest)
    storage_uri = f"objects://sha256/{digest[:2]}/{digest[2:]}"
    entry = build_crl_observation_entry(
        artifact_id=ARTIFACT_ID,
        application_id="app",
        repository_uri=URI,
        digest_hex=DIGEST_HEX,
        predicate_type="https://cyclonedx.org/bom",
        statement_media_type="application/vnd.cyclonedx+json",
        envelope_storage_uri=storage_uri,
        statement_storage_uri=storage_uri,
        envelope_sha256=digest,
        statement_sha256=digest,
        envelope_size_bytes=len(raw),
        statement_size_bytes=len(raw),
        summary_json="{}",
        crl_tool_name="syft",
        crl_tool_version=name,
        crl_vuln_db_version=None,
        crl_scan_db_ref=None,
    )
    entry["observed_at"] = observed_at
    entry["last_seen_at"] = observed_at
    return entry


def _complete_args(db_path: str, evidence_entries, *, verification_entry=None,
                   verifier_status="not_run", run_id="run-1"):
    return dict(
        db_path=db_path,
        run_id=run_id,
        target_key=f"oci:test@{DIGEST}",
        artifact_id=ARTIFACT_ID,
        repository_uri=URI,
        digest_hex=DIGEST_HEX,
        harbor_origin="http://harbor.example:5080",
        referrers_capability="supported",
        legacy_fallback_state="not_attempted",
        referrers_pages_fetched=0,
        referrers_seen=0,
        manifests_fetched=0,
        blobs_fetched=0,
        evidence_entries=evidence_entries,
        referrer_entries=[],
        verification_entry=verification_entry,
        verifier_status=verifier_status,
        dq_entries=[],
        evidence_imported=len(evidence_entries),
        records_quarantined=0,
        evidence_state="has_evidence",
        terminal_revalidator=lambda _conn: None,
    )


class ImporterRetirementTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = os.path.join(self._tmp.name, "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        _seed_scope_artifact(self.db_path)
        self.parsed = _parsed_slsa(URI, DIGEST_HEX)
        self.entry = _evidence_entry(self.parsed, URI, DIGEST_HEX)

    def test_new_evidence_is_discovered_unverified(self):
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(
            self.db_path, [self.entry]))
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, status FROM evidence_records").fetchall()
            verifications = conn.execute(
                "SELECT COUNT(*) FROM verification_records").fetchone()[0]
            run = conn.execute(
                "SELECT status, verifier_status FROM oci_discovery_runs "
                "WHERE id = 'run-1'").fetchone()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "discovered_unverified")
        self.assertEqual(verifications, 0)
        self.assertEqual(run["verifier_status"], "not_run")
        self.assertEqual(run["status"], "succeeded")

    def test_historical_rediscovery_preserves_status_and_history(self):
        old_time = "2025-12-01T00:00:00+00:00"
        with open_connection(self.db_path) as conn:
            cols = (
                "id, artifact_id, application_id, subject_kind, subject_uri, "
                "subject_digest_algorithm, subject_digest_hex, predicate_type, "
                "producer_id, producer_name, producer_version, discovery_method, "
                "referrer_digest, referrer_media_type, envelope_sha256, "
                "envelope_size_bytes, envelope_storage_uri, statement_sha256, "
                "statement_size_bytes, statement_storage_uri, "
                "statement_media_type, observed_at, last_seen_at, status, "
                "summary_json, signature_profile, signature_identity"
            )
            values = [
                "ev-historical", self.entry["artifact_id"],
                self.entry.get("application_id"), self.entry["subject_kind"],
                self.entry["subject_uri"],
                self.entry["subject_digest_algorithm"],
                self.entry["subject_digest_hex"], self.entry["predicate_type"],
                self.entry["producer_id"], self.entry.get("producer_name"),
                self.entry.get("producer_version"),
                self.entry["discovery_method"],
                self.entry.get("referrer_digest"),
                self.entry.get("referrer_media_type"),
                self.entry["envelope_sha256"],
                self.entry["envelope_size_bytes"],
                self.entry["envelope_storage_uri"],
                self.entry["statement_sha256"],
                self.entry["statement_size_bytes"],
                self.entry["statement_storage_uri"],
                self.entry["statement_media_type"], old_time, old_time,
                "verified", "{}", "crl-signed", "historical-identity",
            ]
            conn.execute(
                f"INSERT INTO evidence_records ({cols}) VALUES "
                f"({','.join('?' for _ in values)})", values)
            conn.execute(
                "INSERT INTO verification_records "
                "(id, artifact_id, verifier_id, verifier_url_origin, "
                " trust_policy_digest, verification_kind, trust_anchor_digest, "
                " status, verified_at, details_json) VALUES "
                "('vr-historical', ?, 'crl-verifier', 'http://verifier', "
                " 'sha256:hist', 'fixed-policy', 'sha256:hist', 'verified', "
                " ?, '{}')", (ARTIFACT_ID, old_time))
            conn.commit()
            before_hist = dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = 'ev-historical'"
            ).fetchone())
            before_vr = tuple(conn.execute(
                "SELECT * FROM verification_records WHERE id = 'vr-historical'"
            ).fetchone())
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(
            self.db_path, [self.entry]))
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_records").fetchall()
            hist = dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = 'ev-historical'"
            ).fetchone())
            after_vr = tuple(conn.execute(
                "SELECT * FROM verification_records WHERE id = 'vr-historical'"
            ).fetchone())
            vr_count = conn.execute(
                "SELECT COUNT(*) FROM verification_records").fetchone()[0]
        self.assertEqual(len(rows), 1)
        for key in before_hist:
            if key in ("id", "last_seen_at"):
                continue
            self.assertEqual(hist[key], before_hist[key], key)
        self.assertEqual(hist["status"], "verified")
        self.assertEqual(hist["observed_at"], old_time)
        self.assertEqual(hist["signature_profile"], "crl-signed")
        self.assertEqual(after_vr, before_vr)
        self.assertEqual(vr_count, 1)

    def test_legacy_payload_is_rejected_before_first_side_effect(self):
        legal = dict(self.entry)
        legacy_variants = [
            (None, [dict(self.entry, status="verified")]),
            ({"id": "ver-legacy", "status": "verified"},
             [legal]),
            (None, [legal, dict(self.entry, verification_kind="fixed-policy")]),
            (None, [legal, dict(self.entry, trust_policy_digest="sha256:old")]),
            (None, [legal, dict(self.entry, verifier_id="crl-verifier")]),
            (None, [legal, dict(self.entry, verified_at=NOW)]),
        ]
        before = _counts(self.db_path, (
            "operations", "evidence_records", "verification_records",
            "source_artifact_links", "oci_discovery_runs",
            "oci_discovery_checkpoints", "data_quality_issues",
            "object_leases"))
        with unittest.mock.patch(
                "crl.evidence_importer.database.open_connection",
                side_effect=AssertionError("database opened")):
            for verification_entry, entries in legacy_variants:
                with self.subTest(verification_entry=verification_entry,
                                  keys=sorted(entries[0]),
                                  status=entries[-1].get("status")):
                    with self.assertRaises(LegacyVerificationRetired) as ctx:
                        complete_discovery_run(**_complete_args(
                            self.db_path, entries,
                            verification_entry=verification_entry))
                    self.assertEqual(
                        ctx.exception.code, "legacy_verification_retired")
        self.assertEqual(_counts(self.db_path, tuple(before)), before)
        self.assertEqual(
            [p for p in Path(self._tmp.name, "objects").rglob("*")]
            if Path(self._tmp.name, "objects").exists() else [], [])

        with unittest.mock.patch(
                "crl.evidence_importer.database.open_connection",
                side_effect=AssertionError("database opened")):
            with self.assertRaises(LegacyVerificationRetired):
                validate_discovery_import_payload(
                    None, [legal, dict(self.entry, status="verified")],
                    "not_run")

    def test_packet_shared_node_budget_rejects_over_budget_entries_zero_write(self):
        entries = [
            dict(self.entry, extra=[None] * 35_000) for _ in range(3)
        ]
        for entry in entries:
            validate_discovery_import_payload(None, [entry], "not_run")
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        before = _snapshot(self.db_path, (
            "operations", "evidence_records", "verification_records",
            "source_artifact_links", "oci_discovery_runs",
            "oci_discovery_checkpoints", "data_quality_issues",
            "object_leases"))
        with unittest.mock.patch(
                "crl.evidence_importer.database.open_connection",
                side_effect=AssertionError("database opened")):
            with self.assertRaises(LegacyVerificationRetired) as ctx:
                complete_discovery_run(**_complete_args(self.db_path, entries))
            self.assertEqual(
                ctx.exception.code, "legacy_verification_retired")
        with self.assertRaises(LegacyVerificationRetired):
            validate_discovery_import_payload(None, entries, "not_run")
        with self.assertRaises(LegacyVerificationRetired):
            complete_discovery_run(**_complete_args(self.db_path, entries))
        self.assertEqual(_snapshot(self.db_path, tuple(before)), before)

    def test_packet_shared_budget_allows_legal_multi_entry_import(self):
        entries = []
        for index in range(3):
            parsed = _parsed_slsa(URI, DIGEST_HEX, nonce=f"multi-{index}")
            entry = _evidence_entry(parsed, URI, DIGEST_HEX)
            entry["extra"] = [None] * 1_000
            entries.append(entry)
        for entry in entries:
            validate_discovery_import_payload(None, [entry], "not_run")
        validate_discovery_import_payload(None, entries, "not_run")
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(self.db_path, entries))
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT status FROM evidence_records").fetchall()
            verifications = conn.execute(
                "SELECT COUNT(*) FROM verification_records").fetchone()[0]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(row["status"] == "discovered_unverified"
                            for row in rows))
        self.assertEqual(verifications, 0)

    def _budget_base_entries(self) -> list[dict]:
        return [
            _evidence_entry(
                _parsed_slsa(URI, DIGEST_HEX, nonce=f"budget-{index}"),
                URI, DIGEST_HEX)
            for index in range(3)
        ]

    def test_empty_marker_container_exact_budget_and_over_budget(self):
        base_entries = self._budget_base_entries()
        for marker in (None, "", False, [], {}):
            with self.subTest(marker=type(marker).__name__, nodes=100_000):
                rows = _marked_packet(base_entries, marker, 100_000)
                validate_discovery_import_payload(None, rows, "not_run")
            with self.subTest(marker=type(marker).__name__, nodes=100_001):
                rows = _marked_packet(base_entries, marker, 100_001)
                with self.assertRaises(LegacyVerificationRetired):
                    validate_discovery_import_payload(None, rows, "not_run")
        rows = _marked_packet(base_entries, [], 100_000)
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(self.db_path, rows))
        with open_connection(self.db_path) as conn:
            stored = conn.execute(
                "SELECT status FROM evidence_records").fetchall()
        self.assertEqual(len(stored), 3)
        self.assertTrue(all(row["status"] == "discovered_unverified"
                            for row in stored))

        over = _marked_packet(base_entries, [], 100_001)
        before = _snapshot(self.db_path, (
            "operations", "evidence_records", "verification_records",
            "source_artifact_links", "oci_discovery_runs",
            "oci_discovery_checkpoints", "data_quality_issues",
            "object_leases"))
        with unittest.mock.patch(
                "crl.evidence_importer.database.open_connection",
                side_effect=AssertionError("database opened")), \
                unittest.mock.patch(
                    "crl.object_store.ObjectStore.put",
                    side_effect=AssertionError("object written")):
            with self.assertRaises(LegacyVerificationRetired) as ctx:
                complete_discovery_run(**_complete_args(self.db_path, over))
            self.assertEqual(
                ctx.exception.code, "legacy_verification_retired")
        with self.assertRaises(LegacyVerificationRetired):
            complete_discovery_run(**_complete_args(self.db_path, over))
        self.assertEqual(_snapshot(self.db_path, tuple(before)), before)

    def test_shared_empty_marker_container_rejected_zero_write(self):
        base_entries = self._budget_base_entries()
        for marker in ([], {}):
            shared = marker
            across_entries = [
                dict(base_entries[0], verification=shared),
                dict(base_entries[1], metadata=shared),
            ]
            across_fields = dict(base_entries[2])
            across_fields["verification"] = shared
            across_fields["metadata"] = shared
            for entries in (across_entries, [across_fields]):
                with self.subTest(marker=type(marker).__name__,
                                  entries=len(entries)):
                    with unittest.mock.patch(
                            "crl.evidence_importer.database.open_connection",
                            side_effect=AssertionError("database opened")):
                        with self.assertRaises(LegacyVerificationRetired):
                            complete_discovery_run(**_complete_args(
                                self.db_path, entries))
                    with self.assertRaises(LegacyVerificationRetired):
                        validate_discovery_import_payload(
                            None, entries, "not_run")
        shared = {}
        entries = [
            dict(base_entries[0], verification=shared),
            dict(base_entries[1], metadata=shared),
        ]
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        before = _snapshot(self.db_path, (
            "operations", "evidence_records", "verification_records",
            "source_artifact_links", "oci_discovery_runs",
            "oci_discovery_checkpoints", "data_quality_issues",
            "object_leases"))
        with self.assertRaises(LegacyVerificationRetired):
            complete_discovery_run(**_complete_args(self.db_path, entries))
        self.assertEqual(_snapshot(self.db_path, tuple(before)), before)

    def test_independent_empty_marker_containers_allowed_within_budget(self):
        base_entries = self._budget_base_entries()
        entries = [
            dict(base_entries[0], verification=[]),
            dict(base_entries[1], verification={}),
            dict(base_entries[2], verification=[]),
        ]
        validate_discovery_import_payload(None, entries, "not_run")
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(self.db_path, entries))
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT status FROM evidence_records").fetchall()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(row["status"] == "discovered_unverified"
                            for row in rows))

    def _selection_baseline(self, current_id: str) -> dict:
        from crl.assessment.state import _current_members, _set_digest
        from crl.operations.crl_observation_manifest import (
            select_crl_observation_member_rows,
        )
        from crl.per_evidence_verification import (
            compute_set_digest_v1,
            crl_observation_members,
            current_evidence_rows,
        )

        with open_connection(self.db_path) as conn:
            conn.execute("PRAGMA query_only=ON")
            evidence_rows = [dict(row) for row in conn.execute(
                "SELECT * FROM evidence_records WHERE artifact_id = ? "
                "ORDER BY id", (ARTIFACT_ID,))]
            assessment_members = _current_members(
                evidence_rows, URI, DIGEST_HEX)
            assessment_member_ids = [row["id"] for row in assessment_members]
            assessment_set = _set_digest(assessment_members)
            selected_rows = select_crl_observation_member_rows(
                conn, artifact_id=ARTIFACT_ID, repository_uri=URI,
                digest_hex=DIGEST_HEX)
            selected_id = selected_rows[0]["id"] if selected_rows else None
            members = crl_observation_members(conn, ARTIFACT_ID)
            set_digest = compute_set_digest_v1(members)
            current_rows = [
                row["id"] for row in current_evidence_rows(conn, ARTIFACT_ID)]
            self.assertEqual(conn.total_changes, 0)
        self.assertEqual(assessment_member_ids, [current_id])
        self.assertEqual(selected_id, current_id)
        self.assertEqual(current_rows, [current_id])
        return {
            "assessment_member_ids": assessment_member_ids,
            "assessment_set": assessment_set,
            "selected_id": selected_id,
            "members": [
                (m.producer_id, m.predicate_type, m.statement_sha256)
                for m in members
            ],
            "set_digest": set_digest,
            "current_rows": current_rows,
        }

    def _competing_observations(self) -> tuple[dict, dict]:
        from crl.worker_terminal import persist_terminal_handler_records

        historical = _observation_entry_for_test(
            self._tmp.name, "historical", "2025-01-01T00:00:00+00:00")
        current = _observation_entry_for_test(
            self._tmp.name, "current", "2025-02-01T00:00:00+00:00")
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            for entry in (historical, current):
                persist_terminal_handler_records(
                    conn, {"id": "op-fixture"}, {"evidence_entry": entry})
            conn.execute(
                "UPDATE evidence_records SET status = 'verified' WHERE id = ?",
                (historical["id"],))
            conn.execute(
                "INSERT INTO verification_records "
                "(id, artifact_id, verifier_id, verifier_url_origin, "
                " trust_policy_digest, verification_kind, trust_anchor_digest, "
                " status, verified_at, details_json) VALUES "
                "('vr-historical-r2', ?, 'crl-verifier', 'http://verifier', "
                " 'sha256:r2', 'fixed-policy', 'sha256:r2', 'verified', "
                " ?, '{}')",
                (ARTIFACT_ID, "2025-01-01T00:00:00+00:00"))
            conn.commit()
        return historical, current

    def _assert_competing_history_unchanged(
            self, historical: dict, current: dict, *, terminal: bool) -> None:
        from crl.worker_terminal import persist_terminal_handler_records

        baseline = self._selection_baseline(current["id"])
        protected_tables = (
            "evidence_records", "verification_records",
            "evidence_verification_records", "signed_manifest_objects")
        before = _snapshot(self.db_path, protected_tables)
        update_time = "2025-03-01T00:00:00+00:00"
        refreshed = dict(
            historical,
            crl_tool_name="other-tool",
            crl_tool_version="other-version",
            observed_at=update_time,
            last_seen_at=update_time,
        )
        if terminal:
            with open_connection(self.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                persist_terminal_handler_records(
                    conn, {"id": "op-replay"},
                    {"evidence_entry": refreshed})
                conn.commit()
        else:
            begin_discovery_run(
                self.db_path, "run-1", f"oci:test@{DIGEST}",
                ARTIFACT_ID, URI, DIGEST_HEX)
            with unittest.mock.patch(
                    "crl.evidence_importer.utcnow", return_value=update_time):
                complete_discovery_run(**_complete_args(
                    self.db_path, [refreshed]))
        after = _snapshot(self.db_path, protected_tables)
        self.assertEqual(after, before)
        self.assertEqual(
            self._selection_baseline(current["id"]), baseline)
        with open_connection(self.db_path) as conn:
            conn.execute("PRAGMA query_only=ON")
            row = dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (historical["id"],)).fetchone())
            self.assertEqual(row["last_seen_at"], historical["last_seen_at"])
            self.assertEqual(row["observed_at"], historical["observed_at"])
            self.assertEqual(row["status"], "verified")
            self.assertEqual(
                _build_crl_observation(row)["toolVersion"], "historical")
            self.assertEqual(conn.total_changes, 0)

    def test_raw_rediscovery_competing_observations_preserve_selection(self):
        historical, current = self._competing_observations()
        self._assert_competing_history_unchanged(
            historical, current, terminal=False)

    def test_terminal_rediscovery_competing_observations_preserve_selection(self):
        historical, current = self._competing_observations()
        self._assert_competing_history_unchanged(
            historical, current, terminal=True)

    def test_deep_legacy_declaration_in_late_entry_rejected_zero_write(self):
        legal = dict(self.entry)
        second = _evidence_entry(
            _parsed_slsa(URI, DIGEST_HEX, nonce="late"), URI, DIGEST_HEX)
        before = _snapshot(self.db_path, (
            "operations", "evidence_records", "verification_records",
            "source_artifact_links", "oci_discovery_runs",
            "oci_discovery_checkpoints", "data_quality_issues",
            "object_leases"))
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        seeded = _snapshot(self.db_path, (
            "operations", "evidence_records", "verification_records",
            "source_artifact_links", "oci_discovery_runs",
            "oci_discovery_checkpoints", "data_quality_issues",
            "object_leases"))
        self.assertNotEqual(seeded, before)
        for layers in (7, 32, 64):
            with self.subTest(layers=layers):
                deep = dict(second)
                deep["nested_policy"] = _deep_legacy_marker(layers)
                with unittest.mock.patch(
                        "crl.evidence_importer.database.open_connection",
                        side_effect=AssertionError("database opened")):
                    with self.assertRaises(LegacyVerificationRetired) as ctx:
                        complete_discovery_run(**_complete_args(
                            self.db_path, [legal, deep]))
                    self.assertEqual(
                        ctx.exception.code, "legacy_verification_retired")
                with self.assertRaises(LegacyVerificationRetired):
                    validate_discovery_import_payload(
                        None, [legal, deep], "not_run")
                with self.assertRaises(LegacyVerificationRetired):
                    complete_discovery_run(**_complete_args(
                        self.db_path, [legal, deep]))
                self.assertEqual(
                    _snapshot(self.db_path, tuple(seeded)), seeded)

    def test_nested_evidence_entries_and_deep_status_rejected(self):
        legal = dict(self.entry)
        nested_verified = dict(self.entry)
        nested_verified["nested_payload"] = _deep_status_verified(8)
        builder = {
            "evidence_entries": [
                legal,
                {"wrapper": [{"evidence_entries": [nested_verified]}]},
            ],
        }
        with self.assertRaises(LegacyVerificationRetired):
            validate_discovery_import_payload(None, [builder], "not_run")
        with unittest.mock.patch(
                "crl.evidence_importer.database.open_connection",
                side_effect=AssertionError("database opened")):
            with self.assertRaises(LegacyVerificationRetired):
                complete_discovery_run(**_complete_args(
                    self.db_path, [legal, nested_verified]))

    def test_depth_boundary_shapes_and_cycles_fail_closed(self):
        max_depth = 64
        legal_boundary = _nested_entry(self.entry, max_depth - 2, marker=False)
        self.assertFalse(_contains_legacy_for_test(legal_boundary))
        validate_discovery_import_payload(
            None, [legal_boundary], "not_run")
        at_boundary = _nested_entry(self.entry, max_depth - 1, marker=False)
        self.assertFalse(_contains_legacy_for_test(at_boundary))
        validate_discovery_import_payload(None, [at_boundary], "not_run")

        marker_boundary = _nested_entry(
            self.entry, max_depth - 1, marker=True)
        with self.assertRaises(LegacyVerificationRetired):
            validate_discovery_import_payload(
                None, [marker_boundary], "not_run")

        for containers, marker in (
                (max_depth, False),
                (max_depth, True),
                (max_depth + 8, False)):
            with self.subTest(containers=containers, marker=marker):
                deep = _nested_entry(
                    self.entry, containers, marker=marker)
                with self.assertRaises(LegacyVerificationRetired):
                    validate_discovery_import_payload(
                        None, [deep], "not_run")

        cyclic = dict(self.entry)
        cyclic["cycle"] = cyclic
        shared = {"note": "ok"}
        shared_entry = dict(self.entry)
        shared_entry["first"] = shared
        shared_entry["second"] = shared

        class _Unsupported:
            pass

        int_key_entry = dict(self.entry)
        int_key_entry[1] = "x"
        unsupported_entries = [
            cyclic,
            shared_entry,
            dict(self.entry, unsupported=("x",)),
            dict(self.entry, unsupported={"x"}),
            dict(self.entry, unsupported=_Unsupported()),
            int_key_entry,
            dict(self.entry, payload=[None] * 100_001),
        ]
        for entry in unsupported_entries:
            with self.subTest(keys=list(entry)[:4]):
                with self.assertRaises(LegacyVerificationRetired):
                    validate_discovery_import_payload(
                        None, [entry], "not_run")

        for bad_entries in (
                None, "not-a-list", {"entry": self.entry},
                ["not-a-dict"], [None], [self.entry, ["nested"]]):
            with self.subTest(bad_entries=type(bad_entries).__name__):
                with self.assertRaises(LegacyVerificationRetired):
                    validate_discovery_import_payload(
                        None, bad_entries, "not_run")

    def test_historical_rediscovery_preserves_crl_observation_read_values(self):
        statement = json.dumps(
            {"bomFormat": "CycloneDX", "specVersion": "1.5",
             "components": []}).encode()
        digest_hex = hashlib.sha256(statement).hexdigest()
        ObjectStore(os.path.join(self._tmp.name, "objects")).put(
            statement, digest_hex)
        storage_uri = f"objects://sha256/{digest_hex[:2]}/{digest_hex[2:]}"
        old_time = "2025-12-01T00:00:00+00:00"

        def observation(version: str):
            entry = build_crl_observation_entry(
                artifact_id=ARTIFACT_ID,
                application_id="app",
                repository_uri=URI,
                digest_hex=DIGEST_HEX,
                predicate_type="https://cyclonedx.org/bom",
                statement_media_type="application/vnd.cyclonedx+json",
                envelope_storage_uri=storage_uri,
                statement_storage_uri=storage_uri,
                envelope_sha256=digest_hex,
                statement_sha256=digest_hex,
                envelope_size_bytes=len(statement),
                statement_size_bytes=len(statement),
                summary_json='{"historical":true}',
                crl_tool_name="syft",
                crl_tool_version=version,
                crl_vuln_db_version="db-historical",
                crl_scan_db_ref="scan-historical",
            )
            entry["crl_config_digest"] = "c" * 64
            entry["crl_started_at"] = "2025-12-01T00:00:01+00:00"
            entry["crl_finished_at"] = "2025-12-01T00:00:02+00:00"
            return entry

        historical = observation("historical")
        begin_discovery_run(
            self.db_path, "run-hist", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(
            self.db_path, [historical], run_id="run-hist"))
        hist_id = historical["id"]
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE evidence_records SET status = 'verified', "
                "observed_at = ?, last_seen_at = ?, "
                "signature_profile = 'crl-signed', "
                "signature_identity = 'historical-identity' WHERE id = ?",
                (old_time, old_time, hist_id))
            conn.execute(
                "INSERT INTO verification_records "
                "(id, artifact_id, verifier_id, verifier_url_origin, "
                " trust_policy_digest, verification_kind, trust_anchor_digest, "
                " status, verified_at, details_json) VALUES "
                "('vr-historical', ?, 'crl-verifier', 'http://verifier', "
                " 'sha256:hist', 'fixed-policy', 'sha256:hist', 'verified', "
                " ?, '{}')", (ARTIFACT_ID, old_time))
            conn.commit()
            before_hist = dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (hist_id,)).fetchone())
            before_read = _build_crl_observation(dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (hist_id,)).fetchone()))
            before_vr = tuple(conn.execute(
                "SELECT * FROM verification_records WHERE id = 'vr-historical'"
            ).fetchone())
        self.assertEqual(before_read["toolVersion"], "historical")

        rediscovered = observation("rediscovered")
        rediscovered.update({
            "producer_name": "conflicting-producer",
            "producer_version": "999",
            "discovery_method": "conflicting-method",
            "referrer_digest": "sha256:" + "f" * 64,
            "referrer_media_type": "application/conflicting",
            "summary_json": '{"conflicting":true}',
            "signature_profile": "unsigned",
            "signature_identity": "conflicting-identity",
            "observed_at": "2026-02-01T00:00:00+00:00",
            "last_seen_at": "2026-02-01T00:00:00+00:00",
            "crl_tool_name": "conflicting-tool",
            "crl_tool_version": "rediscovered",
            "crl_vuln_db_version": "db-rediscovered",
            "crl_scan_db_ref": "scan-rediscovered",
            "crl_config_digest": "d" * 64,
            "crl_started_at": "2026-02-01T00:00:01+00:00",
            "crl_finished_at": "2026-02-01T00:00:02+00:00",
        })
        begin_discovery_run(
            self.db_path, "run-redisc", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(
            self.db_path, [rediscovered], run_id="run-redisc"))
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_records").fetchall()
            after_hist = dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (hist_id,)).fetchone())
            after_read = _build_crl_observation(dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (hist_id,)).fetchone()))
            after_vr = tuple(conn.execute(
                "SELECT * FROM verification_records WHERE id = 'vr-historical'"
            ).fetchone())
            vr_count = conn.execute(
                "SELECT COUNT(*) FROM verification_records").fetchone()[0]
        self.assertEqual(len(rows), 1)
        self.assertEqual(after_hist, before_hist)
        self.assertEqual(after_hist["status"], "verified")
        self.assertEqual(after_hist["observed_at"], old_time)
        self.assertEqual(after_read, before_read)
        self.assertEqual(after_read["toolVersion"], "historical")
        self.assertEqual(after_vr, before_vr)
        self.assertEqual(vr_count, 1)

        from crl.worker_terminal import persist_terminal_handler_records
        terminal_conflict = observation("terminal-conflicting")
        terminal_conflict.update({
            "crl_tool_name": "terminal-tool",
            "crl_vuln_db_version": "terminal-db",
            "crl_config_digest": "e" * 64,
        })
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            persist_terminal_handler_records(
                conn, {"id": "op-observation"},
                {"evidence_entry": terminal_conflict})
            conn.commit()
            terminal_row = dict(conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (hist_id,)).fetchone())
            terminal_read = _build_crl_observation(terminal_row)
        self.assertEqual(terminal_row, before_hist)
        self.assertEqual(terminal_read, before_read)

    def test_legal_boundary_depth_payload_imports_new_unverified(self):
        entry = _nested_entry(self.entry, 20, marker=False)
        begin_discovery_run(
            self.db_path, "run-1", f"oci:test@{DIGEST}",
            ARTIFACT_ID, URI, DIGEST_HEX)
        complete_discovery_run(**_complete_args(self.db_path, [entry]))
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status FROM evidence_records").fetchone()
        self.assertEqual(row["status"], "discovered_unverified")

    def test_legacy_verification_upsert_is_rejected(self):
        with open_connection(self.db_path) as conn:
            with self.assertRaises(LegacyVerificationRetired):
                _upsert_verification_record(conn, {
                    "id": "vr-new", "artifact_id": ARTIFACT_ID,
                    "verifier_id": "crl-verifier",
                    "verifier_url_origin": "http://verifier",
                    "trust_policy_digest": "sha256:x",
                    "status": "verified", "verified_at": NOW,
                    "details_json": "{}",
                })
        self.assertEqual(
            _counts(self.db_path, ("verification_records",))[
                "verification_records"], 0)

    def test_importer_accepts_retained_vendor_path(self):
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            _upsert_vendor_verification_record(conn, {
                "id": "vr-vendor", "artifact_id": ARTIFACT_ID,
                "evidence_id": None,
                "verifier_id": "crl-vendor-cosign-3.1.2",
                "verifier_url_origin": "local://cosign",
                "trust_policy_digest": "",
                "subject_referrer_digest": "sha256:" + "d" * 64,
                "vendor_id": "acme-v1",
                "public_key_sha256": "sha256:" + "e" * 64,
                "trust_anchor_digest": "0" * 64,
                "status": "verified", "verified_at": NOW,
                "error_code": None, "error_message": None,
                "details_json": "{}",
            })
            conn.commit()
            row = conn.execute(
                "SELECT verification_kind, status FROM verification_records "
                "WHERE id = 'vr-vendor'").fetchone()
        self.assertEqual(row["verification_kind"], "vendor-signature")
        self.assertEqual(row["status"], "verified")


# ---------------------------------------------------------------------------
# CE-RET-BATCH-LEGACY
# ---------------------------------------------------------------------------

class BatchRetirementTests(unittest.TestCase):
    def setUp(self):
        from tests.test_artifact_evidence_batch_planner import (
            BatchHarness, _batch_ops_doc)

        self._env = _env(
            CRL_VERIFIER_TOKEN="v-token", CRL_SIGNER_TOKEN="s-token",
            TRIVY_SERVER_TOKEN="t-token")
        self.addCleanup(self._env.stop)
        self.harness = BatchHarness(self, _batch_ops_doc())
        self.artifact_id = self.harness.seed_scope_and_present_artifact()
        self.config = self.harness.config()

    def test_planner_v2_fill_and_refresh_have_no_legacy_step_or_key(self):
        with open_connection(self.harness.db_path) as conn:
            fill = compute_batch_plan(
                conn, self.config, self.harness.objects_dir, "fill-gaps",
                [self.artifact_id])
            refresh = compute_batch_plan(
                conn, self.config, self.harness.objects_dir,
                "refresh-crl-evidence", [self.artifact_id])
        self.assertEqual(fill["schemaVersion"], PLAN_SCHEMA_VERSION)
        self.assertEqual(fill["schemaVersion"],
                         "crl.artifact-evidence-batch-plan/v2")
        self.assertNotIn("verifyArtifact", fill["operationCounts"])
        self.assertNotIn(
            "verify-artifact",
            {s["action"] for item in fill["items"] for s in item["steps"]})
        self.assertEqual(refresh["schemaVersion"], PLAN_SCHEMA_VERSION)
        self.assertNotIn("verifyArtifact", refresh["operationCounts"])
        self.assertTrue(refresh["items"][0]["steps"])
        steps = refresh["items"][0]["steps"]
        self.assertEqual(
            [s["action"] for s in steps],
            ["generate-artifact-sbom", "scan-artifact-vulnerabilities",
             "attest-crl-observation"])
        attest = next(
            s for s in steps if s["action"] == "attest-crl-observation")
        self.assertEqual(
            attest["dependsOn"],
            ["generate-artifact-sbom", "scan-artifact-vulnerabilities"])

    def _old_digest(self, plan: dict) -> str:
        items = []
        for item in plan["items"]:
            items.append({
                "artifactId": item["artifactId"],
                "repositoryUri": item.get("repositoryUri"),
                "digest": item.get("digest"),
                "platformOs": item.get("platformOs"),
                "platformArch": item.get("platformArch"),
                "presence": item.get("presence", "unknown"),
                "scope": {
                    "source": (item.get("scope") or {}).get("source"),
                    "effective": (item.get("scope") or {}).get("effective"),
                    "reasonCode": (item.get("scope") or {}).get("reasonCode"),
                    "projectId": (item.get("scope") or {}).get("projectId"),
                },
                "itemStatus": item["itemStatus"],
                "reasonCode": item.get("reasonCode"),
                "steps": item["steps"],
            })
        payload = {
            "schemaVersion": "crl.artifact-evidence-batch-plan/v1",
            "mode": plan["mode"],
            "items": items,
        }
        raw = hashlib.sha256(json.dumps(
            payload, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        return "sha256:" + raw

    def test_old_plan_digest_new_create_returns_409_zero_write(self):
        with open_connection(self.harness.db_path) as conn:
            plan = compute_batch_plan(
                conn, self.config, self.harness.objects_dir, "fill-gaps",
                [self.artifact_id])
        old_digest = self._old_digest(plan)
        self.assertNotEqual(old_digest, plan["planDigest"])
        before = _counts(self.harness.db_path, (
            "operations", "operation_events", "artifact_evidence_batches",
            "artifact_evidence_batch_items", "artifact_evidence_batch_steps"))
        server = _Server(self, self._api_config(), self.harness.db_path)
        status, body, _, _ = server.request(
            "POST", "/api/v1/artifact-evidence-batches",
            json.dumps({
                "mode": "fill-gaps",
                "artifactIds": [self.artifact_id],
                "planDigest": old_digest,
                "idempotencyKey": "old-digest-key",
            }).encode(),
            {"Content-Type": "application/json",
             "X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "batch_plan_changed")
        self.assertEqual(_counts(self.harness.db_path, tuple(before)),
                         before)

    def _api_config(self):
        patcher = _env(CRL_ADMIN_TOKEN=ADMIN_TOKEN)
        try:
            return _V2ReadOnlyConfig(
                self.harness.doc, data_dir=self.harness.data_dir,
                listen_host="127.0.0.1", listen_port=0)
        finally:
            patcher.stop()

    def test_historical_terminal_batch_read_and_same_key_read_preserved(self):
        with open_connection(self.harness.db_path) as conn:
            plan = compute_batch_plan(
                conn, self.config, self.harness.objects_dir,
                "refresh-crl-evidence", [self.artifact_id])
            old_digest = self._old_digest(plan)
        canonical_request = {
            "mode": "refresh-crl-evidence",
            "artifactIds": [self.artifact_id],
            "planDigest": old_digest,
        }
        request_sha = hashlib.sha256(json.dumps(
            canonical_request, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        batch_id = "aeb-" + "f" * 64
        parent_id = stable_id("op", "historical-batch-parent")
        with open_connection(self.harness.db_path) as conn:
            conn.execute(
                "INSERT INTO operations "
                "(id, operation_type, target_kind, target_uri, target_digest, "
                " target_id, request_json, requested_by, idempotency_key, "
                " status, attempt_count, max_attempts, created_at, queued_at, "
                " updated_at, result_json) VALUES (?, "
                " 'complete-artifact-evidence-batch', 'artifactSelection', ?, ?, "
                " NULL, ?, 'test', 'hist-batch-key', 'succeeded', 1, 1, ?, ?, "
                " ?, '{\"materialized\": true}')",
                (parent_id, f"crl://artifact-evidence-batches/{batch_id}",
                 old_digest,
                 json.dumps({"operationType":
                             "complete-artifact-evidence-batch",
                             "target": {
                                 "kind": "artifactSelection",
                                 "uri": f"crl://artifact-evidence-batches/{batch_id}",
                                 "digest": old_digest},
                             "request": canonical_request},
                            sort_keys=True),
                 NOW, NOW, NOW))
            conn.execute(
                "INSERT INTO artifact_evidence_batches "
                "(id, parent_operation_id, mode, status, plan_digest, "
                " request_sha256, idempotency_key, selected_count, total_count, "
                " succeeded_count, partial_count, running_count, queued_count, "
                " skipped_count, blocked_count, failed_count, cancelled_count, "
                " created_at, started_at, finished_at, cancel_requested_at, "
                " error_code, result_json) VALUES (?, ?, "
                " 'refresh-crl-evidence', 'succeeded', ?, ?, 'hist-batch-key', "
                " 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, ?, ?, ?, NULL, NULL, '{}')",
                (batch_id, parent_id, old_digest, request_sha, NOW, NOW, NOW))
            conn.execute(
                "INSERT INTO artifact_evidence_batch_events "
                "(batch_id, sequence, event_type, status, message, created_at) "
                "VALUES (?, 1, 'finished', 'succeeded', 'historical', ?)",
                (batch_id, NOW))
            conn.commit()
        before = _snapshot(self.harness.db_path, (
            "operations", "operation_events", "artifact_evidence_batches",
            "artifact_evidence_batch_events",
            "artifact_evidence_batch_items", "artifact_evidence_batch_steps"))
        server = _Server(self, self._api_config(), self.harness.db_path)
        status, body, _, _ = server.request(
            "GET", f"/api/v1/artifact-evidence-batches/{batch_id}")
        self.assertEqual(status, 200)
        self.assertEqual(body["id"], batch_id)
        self.assertEqual(body["planDigest"], old_digest)
        self.assertEqual(body["status"], "succeeded")

        status, body, _, _ = server.request(
            "POST", "/api/v1/artifact-evidence-batches",
            json.dumps({
                "mode": "refresh-crl-evidence",
                "artifactIds": [self.artifact_id],
                "planDigest": old_digest,
                "idempotencyKey": "hist-batch-key",
            }).encode(),
            {"Content-Type": "application/json",
             "X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 200)
        self.assertEqual(body["batchId"], batch_id)
        self.assertFalse(body["created"])
        self.assertEqual(_snapshot(self.harness.db_path, tuple(before)),
                         before)
        from crl.artifact_evidence_batch_coordinator import coordinator_tick
        self.assertEqual(
            coordinator_tick(self.harness.db_path, self.config,
                             self.harness.objects_dir),
            {"reconciled": 0})
        self.assertEqual(_snapshot(self.harness.db_path, tuple(before)),
                         before)


# ---------------------------------------------------------------------------
# CE-RET-LEGACY-AS-VERIFIED / Assessment
# ---------------------------------------------------------------------------

class AssessmentRetirementTests(unittest.TestCase):
    def test_historical_fixed_policy_does_not_promote_current_assessment(self):
        from crl import assessment
        from crl.assessment import actions
        from tests import test_assessment_core as f

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        store = ObjectStore(os.path.join(tmp.name, "objects"))
        conn = connect(db_path)
        migrate(conn)
        self.addCleanup(conn.close)
        conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app',?)", (NOW,))
        conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            " digest_algorithm, digest_hex, artifact_kind) VALUES "
            " (?, 'app', ?, 'sha256', ?, 'image')",
            (f.ARTIFACT_ID, f.REPOSITORY, f.DIGEST_HEX))
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            " target_uri, target_id, request_json, requested_by, "
            " idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-scope','sync-repository-selection','ociRepository',"
            "?, ?, '{}','test','scope-key','succeeded',?,?,?)",
            (f.REPOSITORY, f.ARTIFACT_ID, NOW, NOW, NOW))
        conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            " application, managed_at, source_operation_id, status) VALUES "
            " (?, 'oci.default', 'app', ?, 'op-scope', 'active')",
            (f.REPOSITORY, NOW))
        f._seed_evidence(
            conn, store, "evd-sbom-0001", predicate=f.CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        conn.execute(
            "UPDATE evidence_records SET status = 'verified' "
            "WHERE id = 'evd-sbom-0001'")
        conn.execute(
            "INSERT INTO verification_records (id, artifact_id, verifier_id, "
            " verifier_url_origin, trust_policy_digest, verification_kind, "
            " trust_anchor_digest, status, verified_at, details_json) VALUES "
            " ('vr-hist', ?, 'crl-verifier', 'http://verifier', 'sha256:h', "
            " 'fixed-policy', 'sha256:h', 'verified', ?, '{}')",
            (f.ARTIFACT_ID, NOW))
        conn.commit()
        result = assessment.assess(
            db_path, store, f.ARTIFACT_ID, f.EVALUATED_AT, basis=f.BASIS)
        self.assertEqual(result["evidence"]["verifiedCount"], 0)
        self.assertEqual(result["evidence"]["counts"]["verified"], 0)
        self.assertIsNone(result["evidence"]["latestVerifiedObservedAt"])
        self.assertEqual(result["evidence"]["items"][0]["status"], "unverified")
        self.assertEqual(
            actions.ACTIONS,
            ("generate-artifact-sbom", "scan-artifact-vulnerabilities",
             "attest-crl-observation", "verify-upstream"))
        self.assertNotIn("verify-artifact", actions.ACTIONS)
        blob = json.dumps(result, sort_keys=True)
        for forbidden in (
                "policyDecision", "policyResult", "trustDecision", "trusted",
                "policyDigest", "verify-artifact"):
            self.assertNotIn(forbidden, blob)


# ---------------------------------------------------------------------------
# CE-RET-POLICY-OUTPUT
# ---------------------------------------------------------------------------

class PolicyUiRetirementTests(unittest.TestCase):
    def test_policy_ui_and_legacy_routes(self):
        root = Path(__file__).resolve().parent.parent / "crl" / "static"
        index = (root / "index.html").read_text(encoding="utf-8")
        app = "\n".join(p.read_text(encoding="utf-8") for p in sorted(root.glob("app*.js")))
        self.assertNotIn("nav-policy", index)
        self.assertNotIn("view-policy", index)
        self.assertNotIn("policy-meta", index)
        self.assertNotIn("/api/v1/policy/decisions", app)
        self.assertNotIn("loadPolicy", app)
        self.assertNotIn("renderPolicy", app)
        self.assertNotIn('class="nav-trust"', index)
        self.assertNotIn('id="view-trust"', index)
        self.assertNotIn("/api/v1/trust/artifacts", app)
        self.assertNotIn("loadTrust(", app)
        self.assertNotIn("renderTrust(", app)
        self.assertNotIn("Legacy fixed-policy history", app)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir)
        config = _v2_server_config(
            data_dir, ["verify-evidence"], enabled=True)
        conn = connect(config.db_path)
        migrate(conn)
        conn.close()
        server = _Server(self, config, config.db_path)
        for method, expected in (("GET", 404), ("HEAD", 404),
                                 ("POST", 405)):
            for path in ("/api/v1/policy/decisions",
                         "/api/v1/policy/bundle",
                         "/api/v1/trust/artifacts"):
                with self.subTest(method=method, path=path):
                    status, _body, _raw, _hdrs = server.request(
                        method, path)
                    self.assertEqual(status, expected)


# ---------------------------------------------------------------------------
# CE-RET-ACTIVE-INFLIGHT / CE-RET-HISTORY-DELETE
# ---------------------------------------------------------------------------

class HistoryAndPreconditionTests(unittest.TestCase):
    def test_cutover_precondition_read_only_checks_active_legacy(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(db_path)
        self.addCleanup(conn.close)
        migrate(conn)
        _seed_scope_artifact(db_path)
        parent_id = stable_id("op", "zero-step-parent")
        batch_id = "aeb-" + "1" * 64
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            " target_uri, target_digest, request_json, requested_by, "
            " idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-retired-queued', 'verify-artifact', 'ociArtifact', ?, "
            " ?, '{}', 'test', 'retired-key', 'queued', ?, ?, ?)",
            (URI, DIGEST, NOW, NOW, NOW))
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            " target_uri, target_digest, request_json, requested_by, "
            " idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES (?, 'complete-artifact-evidence-batch', "
            " 'artifactSelection', ?, ?, '{}', 'test', 'parent-key', "
            " 'queued', ?, ?, ?)",
            (parent_id, f"crl://artifact-evidence-batches/{batch_id}",
             "sha256:" + "c" * 64, NOW, NOW, NOW))
        conn.execute(
            "INSERT INTO artifact_evidence_batches "
            "(id, parent_operation_id, mode, status, plan_digest, "
            " request_sha256, idempotency_key, selected_count, total_count, "
            " succeeded_count, partial_count, running_count, queued_count, "
            " skipped_count, blocked_count, failed_count, cancelled_count, "
            " created_at) VALUES (?, ?, 'fill-gaps', 'queued', ?, ?, "
            " 'parent-key', 1, 1, 0,0,0,0,0,0,0,0, ?)",
            (batch_id, parent_id, "sha256:" + "c" * 64, "1" * 64, NOW))
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            " target_uri, target_digest, request_json, requested_by, "
            " idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-terminal-parent', 'complete-artifact-evidence-batch', "
            " 'artifactSelection', 'crl://artifact-evidence-batches/aeb-term', "
            " ?, '{}', 'test', 'terminal-parent-key', 'succeeded', ?, ?, ?)",
            ("sha256:" + "c" * 64, NOW, NOW, NOW))
        conn.execute(
            "INSERT INTO artifact_evidence_batches "
            "(id, parent_operation_id, mode, status, plan_digest, "
            " request_sha256, idempotency_key, selected_count, total_count, "
            " succeeded_count, partial_count, running_count, queued_count, "
            " skipped_count, blocked_count, failed_count, cancelled_count, "
            " created_at, finished_at) VALUES (?, 'op-terminal-parent', "
            " 'fill-gaps', 'succeeded', ?, ?, 'terminal-key', "
            " 1, 1, 1, 0,0,0,0,0,0,0, ?, ?)",
            ("aeb-" + "2" * 64, "sha256:" + "d" * 64, "2" * 64, NOW, NOW))
        conn.commit()
        before = _snapshot(db_path, (
            "operations", "operation_events", "artifact_evidence_batches",
            "artifact_evidence_batch_items", "artifact_evidence_batch_steps",
            "evidence_records", "verification_records",
            "operation_signature_records"))
        with open_connection(db_path) as ro:
            ro.execute("PRAGMA query_only = ON")
            total_changes = ro.total_changes
            retired_ops = ro.execute(
                "SELECT COUNT(*) FROM operations WHERE operation_type IN "
                "('verify-artifact', 'sign-evidence') AND status IN "
                "('queued', 'running')").fetchone()[0]
            active_batches = ro.execute(
                "SELECT COUNT(*) FROM artifact_evidence_batches WHERE status "
                "IN ('queued', 'planning', 'running', 'cancelling')"
            ).fetchone()[0]
            zero_step_parents = ro.execute(
                "SELECT COUNT(*) FROM artifact_evidence_batches b "
                "WHERE b.status IN ('queued','planning','running','cancelling') "
                "AND NOT EXISTS (SELECT 1 FROM artifact_evidence_batch_steps s "
                "JOIN artifact_evidence_batch_items i "
                "ON i.id = s.batch_item_id WHERE i.batch_id = b.id)"
            ).fetchone()[0]
            self.assertEqual(ro.total_changes - total_changes, 0)
        self.assertEqual((retired_ops, active_batches, zero_step_parents),
                         (1, 1, 1))
        self.assertEqual(_snapshot(db_path, tuple(before)), before)

    def test_history_is_read_only_preserved(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(db_path)
        self.addCleanup(conn.close)
        migrate(conn)
        _seed_scope_artifact(db_path)
        conn.execute(
            "INSERT INTO evidence_records "
            "(id, artifact_id, subject_kind, subject_uri, "
            " subject_digest_algorithm, subject_digest_hex, predicate_type, "
            " producer_id, discovery_method, envelope_sha256, "
            " envelope_size_bytes, envelope_storage_uri, statement_sha256, "
            " statement_size_bytes, statement_storage_uri, "
            " statement_media_type, observed_at, last_seen_at, status, "
            " summary_json, signature_profile) VALUES "
            "('ev-history', ?, 'ociArtifact', ?, 'sha256', ?, "
            " 'https://slsa.dev/provenance/v1', 'crl/trusted-build', "
            " 'oci_referrers', ?, 10, 'objects://sha256/', ?, 10, "
            " 'objects://sha256/', 'application/json', ?, ?, 'verified', "
            " '{}', 'crl-signed')",
            (ARTIFACT_ID, URI, DIGEST_HEX, "b" * 64, "c" * 64, NOW, NOW))
        conn.execute(
            "INSERT INTO verification_records "
            "(id, artifact_id, verifier_id, verifier_url_origin, "
            " trust_policy_digest, verification_kind, trust_anchor_digest, "
            " status, verified_at, details_json) VALUES "
            "('vr-history', ?, 'crl-verifier', 'http://verifier', "
            " 'sha256:pol', 'fixed-policy', 'sha256:pol', 'verified', ?, '{}')",
            (ARTIFACT_ID, NOW))
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            " target_uri, target_digest, target_id, request_json, requested_by, "
            " idempotency_key, status, result_json, created_at, queued_at, "
            " started_at, finished_at, updated_at) VALUES "
            "('op-legacy-verify', 'verify-artifact', 'ociArtifact', ?, ?, ?, "
            " '{}', 'api', 'legacy-key', 'succeeded', '{\"ok\": true}', "
            " ?, ?, ?, ?, ?)",
            (URI, DIGEST, ARTIFACT_ID, NOW, NOW, NOW, NOW, NOW))
        conn.execute(
            "INSERT INTO operation_events "
            "(operation_id, sequence, event_type, status, message, "
            " details_json, created_at) VALUES "
            "('op-legacy-verify', 1, 'created', 'queued', 'historical', '{}', ?)"
            , (NOW,))
        conn.execute(
            "INSERT INTO operation_signature_records "
            "(id, operation_id, artifact_id, repository_uri, digest_hex, "
            " signer_id, signer_url_origin, evidence_set_sha256, "
            " evidence_manifest_sha256, request_sha256, status, signed_at, "
            " response_summary_json, created_at, updated_at) VALUES "
            "('sr-legacy', 'op-legacy-verify', ?, ?, ?, 'signer', "
            " 'http://signer', ?, ?, ?, 'verified_after_sign', ?, '{}', ?, ?)",
            (ARTIFACT_ID, URI, DIGEST_HEX, "8" * 64, "9" * 64, "6" * 64,
             NOW, NOW, NOW))
        batch_id = "aeb-" + "3" * 64
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            " target_uri, target_digest, request_json, requested_by, "
            " idempotency_key, status, result_json, created_at, queued_at, "
            " started_at, finished_at, updated_at) VALUES "
            "('op-legacy-batch', 'complete-artifact-evidence-batch', "
            " 'artifactSelection', ?, ?, '{}', 'api', 'batch-key', "
            " 'succeeded', '{}', ?, ?, ?, ?, ?)",
            (f"crl://artifact-evidence-batches/{batch_id}",
             "sha256:" + "c" * 64, NOW, NOW, NOW, NOW, NOW))
        conn.execute(
            "INSERT INTO artifact_evidence_batches "
            "(id, parent_operation_id, mode, status, plan_digest, "
            " request_sha256, idempotency_key, selected_count, total_count, "
            " succeeded_count, partial_count, running_count, queued_count, "
            " skipped_count, blocked_count, failed_count, cancelled_count, "
            " created_at, finished_at, result_json) VALUES "
            "(?, 'op-legacy-batch', 'fill-gaps', 'succeeded', ?, ?, "
            " 'batch-key', 1, 1, 1, 0,0,0,0,0,0,0, ?, ?, '{}')",
            (batch_id, "sha256:" + "d" * 64, "3" * 64, NOW, NOW))
        conn.commit()
        tables = (
            "evidence_records", "verification_records", "operations",
            "operation_events", "operation_signature_records",
            "artifact_evidence_batches")
        before = _snapshot(db_path, tables)
        # Retirement requests and internal rejection leave history untouched.
        with open_connection(db_path) as conn2:
            with self.assertRaises(ValueError):
                create_operation(
                    conn2, operation_type="verify-artifact",
                    target={"kind": "ociArtifact", "artifactId": ARTIFACT_ID,
                            "repositoryUri": URI, "digest": DIGEST},
                    requested_by="test", idempotency_key="new-retired",
                    ops_config={})
            conn2.rollback()
        # History remains readable (no delete/rewrite endpoints exist).
        with open_connection(db_path) as conn2:
            for table in tables:
                self.assertGreaterEqual(
                    conn2.execute(
                        f"SELECT COUNT(*) FROM {table}").fetchone()[0], 1)
        self.assertEqual(_snapshot(db_path, tables), before)


# ---------------------------------------------------------------------------
# CE-RET-DUAL-WRITE / retained normal paths
# ---------------------------------------------------------------------------

class NormalPathRetirementTests(unittest.TestCase):
    def test_retained_verify_evidence_attest_and_selection_link_paths(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(db_path)
        migrate(conn)
        conn.close()
        _seed_scope_artifact(db_path)
        parsed = _parsed_slsa(URI, DIGEST_HEX)
        entry = _evidence_entry(parsed, URI, DIGEST_HEX)
        with open_connection(db_path) as conn2:
            conn2.execute(
                "INSERT INTO evidence_records (id, artifact_id, subject_kind, "
                " subject_uri, subject_digest_algorithm, subject_digest_hex, "
                " predicate_type, producer_id, discovery_method, "
                " envelope_sha256, envelope_size_bytes, "
                " envelope_storage_uri, statement_sha256, "
                " statement_size_bytes, statement_storage_uri, "
                " statement_media_type, observed_at, last_seen_at, status, "
                " summary_json) VALUES "
                "('ev-1', ?, 'ociArtifact', ?, 'sha256', ?, ?, ?, "
                " 'oci_referrers', ?, 1, ?, ?, 1, ?, "
                " 'application/vnd.in-toto+json', ?, ?, "
                " 'discovered_unverified', '{}')",
                (ARTIFACT_ID, URI, DIGEST_HEX, entry["predicate_type"],
                 entry["producer_id"], entry["envelope_sha256"],
                 entry["envelope_storage_uri"], entry["statement_sha256"],
                 entry["statement_storage_uri"], NOW, NOW))
            conn2.commit()
            bundle = json.dumps({
                "mediaType": BUNDLE_MEDIA_TYPE,
                "dsseEnvelope": {"payload": base64.b64encode(
                    b"{}").decode()},
            }).encode()
            envelope_sha = hashlib.sha256(bundle).hexdigest()
            request = {
                "protocolVersion": "1",
                "requestId": "req-1",
                "kind": "external-bundle",
                "object": {
                    "mediaType": BUNDLE_MEDIA_TYPE,
                    "encoding": "base64",
                    "bytes": base64.b64encode(bundle).decode("ascii"),
                    "sha256": envelope_sha,
                    "sizeBytes": len(bundle),
                },
                "statement": {
                    "sha256": entry["statement_sha256"],
                    "predicateType": entry["predicate_type"],
                },
                "subject": {
                    "repositoryUri": URI,
                    "digest": DIGEST,
                },
            }
            conn2.execute("BEGIN IMMEDIATE")
            try:
                verify_created = create_operation(
                    conn2, operation_type="verify-evidence",
                    target={"kind": "evidence", "artifactId": ARTIFACT_ID,
                            "evidenceId": "ev-1",
                            "repositoryUri": URI,
                            "digest": "sha256:" + entry["statement_sha256"]},
                    requested_by="test", idempotency_key="verify-key",
                    ops_config={"sync_applications": []},
                    verification_request=request)
                conn2.commit()
            except BaseException:
                conn2.rollback()
                raise
            self.assertTrue(verify_created["created"])
            self.assertEqual(
                verify_created["operation"]["operationType"],
                "verify-evidence")
            conn2.execute("BEGIN IMMEDIATE")
            try:
                attest_created = create_operation(
                    conn2, operation_type="attest-crl-observation",
                    target={"kind": "ociArtifact",
                            "artifactId": ARTIFACT_ID,
                            "repositoryUri": URI, "digest": DIGEST},
                    requested_by="test", idempotency_key="attest-key",
                    ops_config={"sync_applications": []},
                    batch_snapshot={
                        "setDigest": (
                            "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba"
                            "873c2f11161202b945"),
                        "setDigestVersion": "v1",
                        "precisePolicyDigest": "p", "signerId": "s",
                        "publicKeySha256": "k", "trustAnchorDigest": "a",
                    })
                conn2.commit()
            except BaseException:
                conn2.rollback()
                raise
            self.assertTrue(attest_created["created"])
            self.assertEqual(
                attest_created["operation"]["operationType"],
                "attest-crl-observation")
        self.assertTrue(os.path.exists(db_path))
        self.assertTrue(stable_id("art", f"{URI}|{DIGEST_HEX}") == ARTIFACT_ID)
