"""v2 Tier 2 completion enablement — CE1..CE18 + MODEL-COLLABORATION §4.13.

Covers the v2 ``operations`` configuration surface (closed schema, per-capability
required non-secret settings, loopback-only plaintext HTTP endpoints), the api
facade creation gate (document + Admin Token only, never a Worker secret), the
Worker-only execution facade (secret availability shrinks the surface), the
startup truth table, and the I12 selection execution-time enforcement point.

Every reverse case (CE1–CE18) has an automated test.  Protection/coverage
controls required by §4.13 are co-delivered: disabling the tool creation gate,
the selection gate, or the operator selector isolation must make the
corresponding CE fail; the frozen operation vocabulary has an explicit expected
set with a control.
"""

from __future__ import annotations

import http.client
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import unittest.mock

from crl import database
from crl.api import _V2ReadOnlyConfig, create_server
from crl.config_v2 import (
    V2_OPERATION_TYPES,
    ConfigV2Error,
    detect_config_version,
    validate_and_build_config_v2,
)
from crl.config_v2_assembly import (
    ROLE_OPERATOR,
    ROLE_WORKER,
    DictSecretResolver,
    assemble_for_role,
    assemble_operator_adapter,
)
from crl.operations.queue import create_operation
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig

_URI = "oci://registry.example.com/team/app"
_URI_OTHER = "oci://registry.example.com/team/missing"
_DIGEST_HEX = "a" * 64
_DIGEST = "sha256:" + _DIGEST_HEX
_APP = "example.com/app"
_ADMIN_TOKEN = "s3cr3t-admin-token-value"

# Env selectors whose ambient values could make a test flaky; every test clears
# them unless it explicitly sets them.
_RELEVANT_ENV = (
    "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
    "CRL_ADMIN_TOKEN",
    "CRL_VERIFIER_TOKEN",
    "CRL_SIGNER_TOKEN",
    "TRIVY_SERVER_TOKEN",
)


def _env(**values):
    """Patch the fixed CRL environment selectors for the duration of a block."""
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in _RELEVANT_ENV:
        if key not in values:
            os.environ.pop(key, None)
    return patcher


def _raw_doc(operations=None) -> dict:
    doc = {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1", "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1_048_576,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": [{
            "id": "oci.default",
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": "http://127.0.0.1:5999",
            "allow_http": True,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        }],
        "targets": [],
        "verification_policies": [],
    }
    if operations is not None:
        doc["operations"] = operations
    return doc


def _tool_ops(**overrides) -> dict:
    ops = {
        "allowed_operation_types": ["generate-artifact-sbom"],
        "allow_tool_operations": True,
        "tool": {"trivy_server_url": "http://127.0.0.1:4954"},
    }
    ops.update(overrides)
    return ops


def _verify_ops(**overrides) -> dict:
    ops = {
        "allowed_operation_types": ["verify-evidence"],
        "verifier": {"verifier_url": "https://verifier.internal:4961/verifier"},
    }
    ops.update(overrides)
    return ops


def _attest_ops(**overrides) -> dict:
    ops = {
        "allowed_operation_types": ["attest-crl-observation"],
        "signing": {
            "enabled": True,
            "signer_id": "crl-signer-1",
            "signer_url": "https://signer.internal:4960/signer",
        },
        "verifier": {"verifier_url": "https://verifier.internal:4961/verifier"},
    }
    ops.update(overrides)
    return ops


def _seed_operation(conn, op_id="op-seed") -> str:
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "request_json, requested_by, idempotency_key, status, created_at, "
        "queued_at, updated_at) VALUES (?, 'sync-repository-selection', "
        "'ociRepository', 'selection', '{}', 'test', ?, 'succeeded', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00')",
        (op_id, f"key-{op_id}"),
    )
    return op_id


def _seed_scope(conn, uri, op_id, adapter_id="oci.default") -> None:
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id) VALUES (?, ?, ?, "
        "'2026-01-01T00:00:00+00:00', ?)",
        (uri, adapter_id, _APP, op_id),
    )


def _seed_artifact(conn, uri=_URI, digest_hex=_DIGEST_HEX) -> str:
    artifact_id = stable_id("art", f"{uri}|{digest_hex}")
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
        "digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, 'ociImage')",
        (artifact_id, uri, digest_hex),
    )
    return artifact_id


class _V2ApiHarness:
    """A live loopback API server bound to a validated v2 facade."""

    def __init__(self, test: unittest.TestCase, raw: dict, **env):
        self._test = test
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.data_dir = os.path.join(self.tmp.name, "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.doc = validate_and_build_config_v2(raw)
        patcher = _env(**env)
        try:
            self.config = _V2ReadOnlyConfig(
                self.doc, data_dir=self.data_dir,
                listen_host="127.0.0.1", listen_port=0,
            )
        finally:
            patcher.stop()
        self.db_path = self.config.db_path
        conn = database.connect(self.db_path)
        database.migrate(conn)
        conn.close()
        from crl.api import _load_static_files
        _load_static_files()
        self.server = create_server(self.config, self.db_path)
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.host = self.config.listen_host
        self.port = self.server.server_address[1]

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        finally:
            self._thread.join(timeout=2)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        parsed = None
        if "application/json" in hdrs.get("Content-Type", "") and data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                parsed = None
        return resp.status, parsed, data

    def post_operation(self, target_id, *, op_type, tool_token=_ADMIN_TOKEN,
                       digest=_DIGEST, uri=_URI):
        body = json.dumps({
            "operationType": op_type,
            "target": {
                "kind": "ociArtifact", "artifactId": target_id,
                "repositoryUri": uri, "digest": digest,
            },
        }).encode()
        headers = {"Content-Type": "application/json"}
        if tool_token is not None:
            headers["X-CRL-Admin-Token"] = tool_token
        return self.request("POST", "/api/v1/operations", body, headers)


# ---------------------------------------------------------------------------
# CE1 — absent operations block means all-off
# ---------------------------------------------------------------------------

class ApplicationAnalysisEnablementTests(unittest.TestCase):
    def test_requires_attestation_and_allows_platform_resolution(self):
        kind = "analyze-artifact-application"
        with self.assertRaisesRegex(ConfigV2Error, "requires attest-crl-observation"):
            validate_and_build_config_v2(_raw_doc(_tool_ops(allowed_operation_types=[kind])))
        raw = _raw_doc(_attest_ops(allowed_operation_types=[kind, "attest-crl-observation"],
                                   allow_tool_operations=True))
        harness = _V2ApiHarness(self, raw, CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        with database.open_connection(harness.db_path) as conn:
            _seed_scope(conn, _URI, _seed_operation(conn))
            aid = _seed_artifact(conn)
            conn.commit()
            path = f"/api/v1/artifacts/{aid}/application-analysis-gap"
            status, body, _ = harness.request("GET", path)
            self.assertEqual(status, 200, body)
            self.assertIsNone(body["action"]["platform"])
            self.assertTrue(body["action"]["qualified"])
            conn.execute("UPDATE artifacts SET platform_os='linux', platform_arch='amd64' WHERE id=?", (aid,))
            conn.commit()
            self.assertEqual(harness.request("GET", path)[1]["action"]["platform"], "linux/amd64")
            conn.execute("UPDATE artifacts SET artifact_kind='ociImageIndex' WHERE id=?", (aid,))
            conn.commit()
            self.assertIsNone(harness.request("GET", path)[1]["action"]["platform"])
            self.assertEqual(harness.post_operation(aid, op_type=kind)[0], 201)


class CE1DefaultOffTests(unittest.TestCase):
    def test_absent_operations_all_off_and_uncorrelated_with_secrets(self):
        doc = validate_and_build_config_v2(_raw_doc())
        for env in (
            {"CRL_ADMIN_TOKEN": _ADMIN_TOKEN},
            {"CRL_ADMIN_TOKEN": _ADMIN_TOKEN,
             "CRL_VERIFIER_TOKEN": "v", "CRL_SIGNER_TOKEN": "s",
             "TRIVY_SERVER_TOKEN": "t"},
        ):
            patcher = _env(**env)
            try:
                config = _V2ReadOnlyConfig(
                    doc, data_dir="/tmp", listen_host="127.0.0.1", listen_port=0)
            finally:
                patcher.stop()
            self.assertFalse(config.ops_enabled)
            self.assertEqual(config.ops_allowed_operation_types, [])
            self.assertFalse(config.ops_allow_tool_operations)
            self.assertFalse(config.ops_signing_enabled)
            self.assertFalse(config.ops_artifact_evidence_batches_allowed())
            for op in (
                "generate-artifact-sbom", "scan-artifact-vulnerabilities",
                "verify-evidence", "attest-crl-observation",
                "complete-artifact-evidence-batch",
            ):
                self.assertFalse(config.ops_operation_type_allowed(op))

    def test_absent_operations_creation_is_rejected(self):
        harness = _V2ApiHarness(
            self, _raw_doc(), CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        conn = database.connect(harness.db_path)
        op = _seed_operation(conn)
        _seed_scope(conn, _URI, op_id=op)
        artifact_id = _seed_artifact(conn)
        conn.commit()
        conn.close()
        status, body, _ = harness.post_operation(
            artifact_id, op_type="generate-artifact-sbom")
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "operations_disabled")


# ---------------------------------------------------------------------------
# CE2 — tool switch on but no tool type listed creates nothing
# ---------------------------------------------------------------------------

class CE2ToolSwitchWithoutListedTypesTests(unittest.TestCase):
    def test_document_valid_but_nothing_allowed(self):
        raw = _raw_doc({"allow_tool_operations": True,
                        "allowed_operation_types": []})
        doc = validate_and_build_config_v2(raw)
        self.assertTrue(doc.operations.declares_completion)
        patcher = _env(CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        try:
            config = _V2ReadOnlyConfig(
                doc, data_dir="/tmp", listen_host="127.0.0.1", listen_port=0)
        finally:
            patcher.stop()
        self.assertTrue(config.ops_enabled)
        self.assertEqual(config.ops_allowed_operation_types, [])
        self.assertFalse(config.ops_operation_type_allowed(
            "generate-artifact-sbom"))

    def test_creation_is_rejected_with_zero_subprocess(self):
        harness = _V2ApiHarness(
            self, _raw_doc({"allow_tool_operations": True,
                            "allowed_operation_types": []}),
            CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        conn = database.connect(harness.db_path)
        op = _seed_operation(conn)
        _seed_scope(conn, _URI, op_id=op)
        artifact_id = _seed_artifact(conn)
        conn.commit()
        conn.close()
        with unittest.mock.patch.object(subprocess, "run") as run, \
                unittest.mock.patch.object(subprocess, "Popen") as popen:
            status, body, _ = harness.post_operation(
                artifact_id, op_type="generate-artifact-sbom")
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "operation_type_disabled")
        run.assert_not_called()
        popen.assert_not_called()


# ---------------------------------------------------------------------------
# CE3 — listed tool type with the tool switch off: document valid, create 503
# ---------------------------------------------------------------------------

class CE3ToolGateTests(unittest.TestCase):
    def test_document_valid_and_creation_fail_closed(self):
        raw = _raw_doc({
            "allowed_operation_types": ["generate-artifact-sbom"],
            "allow_tool_operations": False,
        })
        validate_and_build_config_v2(raw)  # must not raise

        harness = _V2ApiHarness(self, raw, CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        self.assertTrue(harness.config.ops_operation_type_allowed(
            "generate-artifact-sbom"))
        self.assertFalse(harness.config.ops_allow_tool_operations)

        conn = database.connect(harness.db_path)
        op = _seed_operation(conn)
        _seed_scope(conn, _URI, op_id=op)
        artifact_id = _seed_artifact(conn)
        conn.commit()
        conn.close()

        with unittest.mock.patch.object(subprocess, "run") as run, \
                unittest.mock.patch.object(subprocess, "Popen") as popen:
            status, body, _ = harness.post_operation(
                artifact_id, op_type="generate-artifact-sbom")
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "operation_type_disabled")
        run.assert_not_called()
        popen.assert_not_called()

    def test_control_disabling_tool_gate_allows_creation(self):
        """§4.13: the tool creation gate must be load-bearing.

        Disabling the named gate makes the same request pass the gate (proving
        CE3's 503 assertion would fail without the protection).
        """
        raw = _raw_doc({
            "allowed_operation_types": ["generate-artifact-sbom"],
            "allow_tool_operations": False,
        })
        harness = _V2ApiHarness(self, raw, CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        conn = database.connect(harness.db_path)
        op = _seed_operation(conn)
        _seed_scope(conn, _URI, op_id=op)
        artifact_id = _seed_artifact(conn)
        conn.commit()
        conn.close()
        from crl import api_operations
        with unittest.mock.patch.object(
                api_operations, "_enforce_tool_operation_gate",
                lambda config, operation_type: None):
            status, _, _ = harness.post_operation(
                artifact_id, op_type="generate-artifact-sbom")
        self.assertIn(status, (200, 201))


# ---------------------------------------------------------------------------
# CE4 — missing Worker secret: creation gate unaffected, Worker starts, blocked
# ---------------------------------------------------------------------------

class CE4MissingSecretTests(unittest.TestCase):
    def test_creation_gate_does_not_read_secret(self):
        doc = validate_and_build_config_v2(_raw_doc(_attest_ops()))
        patcher = _env(CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        try:
            config = _V2ReadOnlyConfig(
                doc, data_dir="/tmp", listen_host="127.0.0.1", listen_port=0)
        finally:
            patcher.stop()
        self.assertTrue(config.ops_enabled)
        self.assertTrue(config.ops_crl_observation_attestation_allowed())
        self.assertTrue(config.ops_operation_type_allowed(
            "attest-crl-observation"))

    def test_worker_starts_and_secret_gated_type_is_blocked(self):
        doc = validate_and_build_config_v2(_raw_doc(_attest_ops()))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patcher = _env()  # no verifier/signer tokens
        try:
            config = _V2WorkerConfig(
                doc, data_dir=tmp.name, admin_token="",
                raw_config_sha256="a" * 64, raw_document={})
            worker = Worker(config)
        finally:
            patcher.stop()
        self.assertNotIn("attest-crl-observation",
                         config.ops_allowed_operation_types)
        claimed = {"target_kind": "ociArtifact", "target_uri": _URI,
                   "target_digest": _DIGEST, "target_id": "art-x"}
        with unittest.mock.patch(
                "crl.operations.signer_client.SignerClient") as signer, \
                unittest.mock.patch(
                    "crl.verifier_client.VerifierClient") as verifier:
            result = worker._managed_scope_preflight(
                claimed, "attest-crl-observation")
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error_code"], "operation_type_disabled")
        signer.assert_not_called()
        verifier.assert_not_called()


# ---------------------------------------------------------------------------
# CE5 — attest listed without signing enabled -> document rejection
# ---------------------------------------------------------------------------

class CE5AttestRequiresSigningTests(unittest.TestCase):
    def test_rejected(self):
        raw = _raw_doc({
            "allowed_operation_types": ["attest-crl-observation"],
            "signing": {"enabled": False},
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        })
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)


# ---------------------------------------------------------------------------
# CE6 — batches enabled without the parent type -> document rejection
# ---------------------------------------------------------------------------

class CE6BatchRequiresListedTypeTests(unittest.TestCase):
    def test_rejected(self):
        raw = _raw_doc({"artifact_evidence_batches": {"enabled": True}})
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)


# ---------------------------------------------------------------------------
# CE7 — v1-only subkeys in v2 operations -> unknown key rejection
# ---------------------------------------------------------------------------

class CE7V1OnlySubkeysTests(unittest.TestCase):
    def test_rejected_zero_side_effect(self):
        for key, value in (
            ("worker_id", "w"), ("lease_seconds", 300),
            ("gitea_dispatch", {"enabled": False}),
            ("tool_timeout_seconds", 900),
        ):
            with self.subTest(key=key):
                raw = _raw_doc({key: value})
                with self.assertRaises(ConfigV2Error):
                    validate_and_build_config_v2(raw)


# ---------------------------------------------------------------------------
# CE8 — listing a completion type does not authorize an out-of-scope target
# ---------------------------------------------------------------------------

class CE8AuthorizationUnchangedTests(unittest.TestCase):
    def test_out_of_scope_fails_closed_and_in_scope_succeeds(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            database.migrate(conn)
            op = _seed_operation(conn)
            _seed_scope(conn, _URI, op_id=op)
            in_scope = _seed_artifact(conn, _URI)
            out_scope = _seed_artifact(conn, _URI_OTHER, "b" * 64)
            conn.commit()
            target = {
                "kind": "ociArtifact", "artifactId": in_scope,
                "repositoryUri": _URI, "digest": _DIGEST,
            }
            created = create_operation(
                conn, operation_type="generate-artifact-sbom", target=target,
                requested_by="test", idempotency_key="k-in",
                ops_config={"sync_applications": []},
            )
            self.assertTrue(created["created"])
            with self.assertRaises(ValueError) as ctx:
                create_operation(
                    conn, operation_type="generate-artifact-sbom",
                    target={"kind": "ociArtifact", "artifactId": out_scope,
                            "repositoryUri": _URI_OTHER,
                            "digest": "sha256:" + "b" * 64},
                    requested_by="test", idempotency_key="k-out",
                    ops_config={"sync_applications": []},
                )
            self.assertIn("target_not_allowed", str(ctx.exception))
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# CE9 — request thread only creates the Operation
# ---------------------------------------------------------------------------

class CE9RequestThreadIsolationTests(unittest.TestCase):
    def test_post_creates_only_operation(self):
        raw = _raw_doc(_tool_ops())
        harness = _V2ApiHarness(self, raw, CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        conn = database.connect(harness.db_path)
        op = _seed_operation(conn)
        _seed_scope(conn, _URI, op_id=op)
        artifact_id = _seed_artifact(conn)
        conn.commit()
        conn.close()
        ops_tmp = os.path.join(harness.data_dir, "operations", "tmp")
        before = set(os.listdir(ops_tmp)) if os.path.isdir(ops_tmp) else set()
        with unittest.mock.patch.object(subprocess, "run") as run, \
                unittest.mock.patch.object(subprocess, "Popen") as popen, \
                unittest.mock.patch(
                    "crl.operations.signer_client.SignerClient") as signer, \
                unittest.mock.patch(
                    "crl.verifier_client.VerifierClient") as verifier:
            status, body, _ = harness.post_operation(
                artifact_id, op_type="generate-artifact-sbom")
        self.assertIn(status, (200, 201))
        self.assertEqual(body["status"], "queued")
        after = set(os.listdir(ops_tmp)) if os.path.isdir(ops_tmp) else set()
        self.assertEqual(before, after)
        run.assert_not_called()
        popen.assert_not_called()
        signer.assert_not_called()
        verifier.assert_not_called()


# ---------------------------------------------------------------------------
# CE10 — batch child window bound
# ---------------------------------------------------------------------------

class CE10BatchWindowTests(unittest.TestCase):
    def test_window_bound_is_enforced(self):
        from crl import artifact_evidence_batch_coordinator as coord

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        conn = database.connect(db_path)
        database.migrate(conn)
        parent_id = stable_id("op", "aeb-parent|" + "1" * 64)
        batch_id = "aeb-" + "1" * 64
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, max_attempts, created_at, "
            "queued_at, updated_at) VALUES (?, "
            "'complete-artifact-evidence-batch', 'artifactSelection', ?, ?, "
            "NULL, '{}', 'test', 'parent-key', 'queued', 0, 1, "
            "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:00+00:00')",
            (parent_id, f"crl://artifact-evidence-batches/{batch_id}",
             "sha256:" + "c" * 64),
        )
        conn.execute(
            "INSERT INTO artifact_evidence_batches (id, parent_operation_id, "
            "mode, status, plan_digest, request_sha256, idempotency_key, "
            "selected_count, total_count, succeeded_count, partial_count, "
            "running_count, queued_count, skipped_count, blocked_count, "
            "failed_count, cancelled_count, created_at) VALUES (?,?, 'fill-gaps', "
            "'planning', ?, ?, 'bkey', 3, 3, 0,0,0,0,0,0,0,0, "
            "'2026-01-01T00:00:00+00:00')",
            (batch_id, parent_id, "sha256:" + "c" * 64, "d" * 64),
        )
        planned = 5
        for i in range(planned):
            digest_hex = f"{i:064x}"
            artifact_id = stable_id("art", f"{_URI}{i}|{digest_hex}")
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind) VALUES (?,?, 'sha256', ?, 'ociImage')",
                (artifact_id, _URI, digest_hex),
            )
            item_id = stable_id("aebi", f"{batch_id}|{artifact_id}")
            conn.execute(
                "INSERT INTO artifact_evidence_batch_items (id, batch_id, "
                "sequence, artifact_id, repository_uri, digest, "
                "registry_presence, status, created_at) VALUES (?,?,?,?,?,?, "
                "'present', 'planned', '2026-01-01T00:00:00+00:00')",
                (item_id, batch_id, i, artifact_id, _URI,
                 "sha256:" + digest_hex),
            )
            conn.execute(
                "INSERT INTO artifact_evidence_batch_steps (id, batch_item_id, "
                "sequence, operation_type, status, operation_source, "
                "created_at) VALUES (?,?, 1, 'generate-artifact-sbom', "
                "'planned', 'created', '2026-01-01T00:00:00+00:00')",
                (stable_id("aebs", f"{item_id}|1"), item_id),
            )
        conn.commit()
        conn.close()

        doc = validate_and_build_config_v2(_raw_doc({
            "allowed_operation_types": ["complete-artifact-evidence-batch"],
            "artifact_evidence_batches": {
                "enabled": True, "max_active_child_operations": 2},
        }))
        patcher = _env()
        try:
            config = _V2WorkerConfig(
                doc, data_dir=tmp.name, admin_token="",
                raw_config_sha256="a" * 64, raw_document={})
        finally:
            patcher.stop()
        self.assertEqual(
            config.ops_artifact_evidence_batches_max_active_child_operations, 2)

        created: list[str] = []

        def _fake_child(db_path, cfg, objects_dir, batch, step):
            created.append(step["step_id"])
            return True

        with unittest.mock.patch.object(
                coord, "_create_step_child", _fake_child):
            coord._advance_and_create(
                db_path, config, os.path.join(tmp.name, "objects"),
                batch_id, False)
        self.assertEqual(len(created), 2)

    def test_out_of_range_window_is_rejected(self):
        raw = _raw_doc({
            "allowed_operation_types": ["complete-artifact-evidence-batch"],
            "artifact_evidence_batches": {
                "enabled": True, "max_active_child_operations": 99},
        })
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)

    def test_v2_worker_facade_builds_child_ops_config(self):
        from crl import artifact_evidence_batch_coordinator as coord
        doc = validate_and_build_config_v2(_raw_doc({
            "allowed_operation_types": ["complete-artifact-evidence-batch"],
            "artifact_evidence_batches": {"enabled": True},
        }))
        patcher = _env()
        try:
            config = _V2WorkerConfig(
                doc, data_dir="/tmp", admin_token="",
                raw_config_sha256="a" * 64, raw_document={})
        finally:
            patcher.stop()
        ops_config = coord._build_ops_config(config)
        self.assertIsNone(ops_config["harbor_origin"])
        self.assertFalse(ops_config["user_declared_upstreams_enabled"])
        self.assertEqual(ops_config["sync_applications"], [])


# ---------------------------------------------------------------------------
# CE11 — secret-like value inside operations -> rejection
# ---------------------------------------------------------------------------

class CE11EmbeddedSecretTests(unittest.TestCase):
    def test_secret_like_value_rejected(self):
        raw = _raw_doc({
            "allowed_operation_types": ["verify-evidence"],
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
            "signing": {"signer_id": "sk-crl-not-a-real-secret-0123456789"},
        })
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)

    def test_unknown_token_shaped_key_rejected(self):
        raw = _raw_doc({"access_token": "sk-crl-not-a-real-secret"})
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)


# ---------------------------------------------------------------------------
# CE12 — legacy v1 documents still route to v1
# ---------------------------------------------------------------------------

class CE12V1RoutingTests(unittest.TestCase):
    def test_operations_without_version_rejected(self):
        raw = {
            "operations": {
                "enabled": True, "worker_id": "w", "lease_seconds": 300,
                "heartbeat_interval_seconds": 30,
                "stale_running_after_seconds": 900, "max_attempts": 1,
                "max_events_per_operation": 200,
                "max_event_message_bytes": 2048, "max_result_json_bytes": 65536,
                "tool_timeout_seconds": 900, "tool_output_max_bytes": 16777216,
                "allow_tool_operations": False, "allowed_operation_types": [],
            },
        }
        with self.assertRaises(ConfigV2Error):
            detect_config_version(raw)

    def test_v2_with_operations_is_v2(self):
        self.assertEqual(
            detect_config_version(_raw_doc({"allowed_operation_types": []})),
            "v2",
        )

    def test_other_legacy_keys_still_rejected_in_v2(self):
        for key in (
            "gitea_base_url", "harbor_base_url", "signer_url", "verifier_url",
            "trivy_server_url", "sync", "evidence", "trusted_upstreams",
            "trusted_vendors", "policy",
        ):
            with self.subTest(key=key):
                raw = _raw_doc()
                raw[key] = "x"
                with self.assertRaises(ConfigV2Error):
                    detect_config_version(raw)


# ---------------------------------------------------------------------------
# CE13 — operator role selector isolation
# ---------------------------------------------------------------------------

class CE13OperatorIsolationTests(unittest.TestCase):
    def test_operator_selectors_exclude_completion_secrets(self):
        raw = _raw_doc(_attest_ops())
        doc = validate_and_build_config_v2(raw)
        resolver = DictSecretResolver({
            "CRL_SIGNER_TOKEN": "signer-canary",
            "CRL_VERIFIER_TOKEN": "verifier-canary",
            "TRIVY_SERVER_TOKEN": "trivy-canary",
        })
        patcher = _env(CRL_SIGNER_TOKEN="signer-canary",
                       CRL_VERIFIER_TOKEN="verifier-canary")
        try:
            asm = assemble_for_role(doc, ROLE_OPERATOR, resolver)
        finally:
            patcher.stop()
        self.assertEqual(asm.secrets.selectors, ())
        # D5: the operations block never enters role assembly; the worker role
        # resolves no completion secret selector either.
        self.assertEqual(
            assemble_for_role(doc, ROLE_WORKER, resolver).secrets.selectors,
            (),
        )
        for value in ("signer-canary", "verifier-canary", "trivy-canary"):
            self.assertNotIn(value, repr(asm))
            self.assertNotIn(value, repr(doc))

    def test_operator_adapter_rejects_role_owned_selector(self):
        raw = _raw_doc()
        raw["adapters"][0]["registry_credential"] = {
            "type": "bearer_env", "token_env": "CRL_SIGNER_TOKEN",
        }
        doc = validate_and_build_config_v2(raw)
        resolver = DictSecretResolver({"CRL_SIGNER_TOKEN": "signer-canary"})
        with self.assertRaises(ConfigV2Error):
            assemble_operator_adapter(doc, "oci.default", resolver)

    def test_control_disabling_operator_marker_check_resolves(self):
        """§4.13: disabling the operator selector policy must make CE13 fail."""
        raw = _raw_doc()
        raw["adapters"][0]["registry_credential"] = {
            "type": "bearer_env", "token_env": "CRL_SIGNER_TOKEN",
        }
        doc = validate_and_build_config_v2(raw)
        resolver = DictSecretResolver({"CRL_SIGNER_TOKEN": "signer-canary"})
        import crl.config_v2_assembly as asm_module

        def _permissive(resolver, selector, what):
            return resolver.resolve(selector)

        with unittest.mock.patch.object(
                asm_module, "_operator_secret", _permissive):
            auth = assemble_operator_adapter(doc, "oci.default", resolver)
        self.assertEqual(auth.bearer_token, "signer-canary")


# ---------------------------------------------------------------------------
# CE14 — completion-only startup and the I12 selection enforcement point
# ---------------------------------------------------------------------------

class CE14SelectionGateTests(unittest.TestCase):
    def _prepare_queued_selection(self, db_path) -> str:
        conn = database.connect(db_path)
        database.migrate(conn)
        op_id = "op-selection-queued"
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, request_json, requested_by, idempotency_key, status, "
            "created_at, queued_at, updated_at) VALUES (?, "
            "'sync-repository-selection', 'ociRepository', 'selection', '{}', "
            "'operator', 'sel-key', 'queued', '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
            (op_id,),
        )
        conn.commit()
        conn.close()
        return op_id

    def test_worker_starts_without_admin_token_and_blocks_selection(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        op_id = self._prepare_queued_selection(db_path)
        doc = validate_and_build_config_v2(_raw_doc(_verify_ops()))
        patcher = _env()  # S unset, A unset, no worker secrets
        try:
            config = _V2WorkerConfig(
                doc, data_dir=tmp.name, admin_token="",
                raw_config_sha256="a" * 64, raw_document={"targets": []})
            self.assertIsNone(config.scope_document)
            self.assertEqual(config.raw_document, {})
            worker = Worker(config)  # must not raise: completion-only starts
            handler_calls: list = []
            original = worker._handle_sync_repository_selection
            worker._handle_sync_repository_selection = (
                lambda claimed: handler_calls.append(claimed)
                or original(claimed))
            exit_code = worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(exit_code, 0)
        self.assertEqual(handler_calls, [])
        conn = database.connect(db_path)
        row = conn.execute(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op_id,)).fetchone()
        scope_count = conn.execute(
            "SELECT COUNT(*) AS n FROM scope_repositories").fetchone()["n"]
        conn.close()
        self.assertEqual(row["status"], "blocked")
        self.assertEqual(row["error_code"], "selection_operations_disabled")
        self.assertEqual(scope_count, 0)

    def test_control_disabling_selection_gate_reaches_handler(self):
        """§4.13: disabling the I12 gate must make CE14 fail."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        op_id = self._prepare_queued_selection(db_path)
        doc = validate_and_build_config_v2(_raw_doc(_verify_ops()))
        patcher = _env()
        try:
            config = _V2WorkerConfig(
                doc, data_dir=tmp.name, admin_token="",
                raw_config_sha256="a" * 64, raw_document={})
            worker = Worker(config)
            calls: list = []
            worker._selection_gate_preflight = lambda op_type: None
            worker._handle_sync_repository_selection = (
                lambda claimed: calls.append(claimed) or {
                    "status": "failed", "error_code": "audit_reached",
                    "error_message": "selection handler was reached",
                })
            worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(len(calls), 1)

    def test_selection_enabled_holds_documents(self):
        doc = validate_and_build_config_v2(_raw_doc(_verify_ops()))
        patcher = _env(CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED="1")
        try:
            config = _V2WorkerConfig(
                doc, data_dir="/tmp", admin_token="t",
                raw_config_sha256="a" * 64, raw_document={"targets": []})
        finally:
            patcher.stop()
        self.assertIs(config.scope_document, doc)
        self.assertEqual(config.raw_document, {"targets": []})
        self.assertIn("sync-repository-selection",
                      config.ops_allowed_operation_types)


# ---------------------------------------------------------------------------
# CE15 / CE16 — endpoint rules
# ---------------------------------------------------------------------------

class CE15RemotePlaintextHttpTests(unittest.TestCase):
    def test_remote_plaintext_http_rejected(self):
        for ops in (
            {"allowed_operation_types": ["scan-artifact-vulnerabilities"],
             "tool": {"trivy_server_url": "http://trivy-server:4954"}},
            _attest_ops(signing={
                "enabled": True, "signer_id": "s1",
                "signer_url": "http://signer.internal:4960"}),
        ):
            with self.subTest(ops=ops):
                with self.assertRaises(ConfigV2Error):
                    validate_and_build_config_v2(_raw_doc(ops))


class CE16FixedPathEndpointTests(unittest.TestCase):
    def test_fixed_path_accepted_and_canonicalised(self):
        doc = validate_and_build_config_v2(_raw_doc({
            "allowed_operation_types": ["verify-evidence"],
            "verifier": {"verifier_url": "https://verifier.internal:4961/verifier"},
        }))
        self.assertEqual(
            doc.operations.verifier.verifier_url,
            "https://verifier.internal:4961/verifier",
        )
        doc = validate_and_build_config_v2(_raw_doc({
            "allowed_operation_types": ["scan-artifact-vulnerabilities"],
            "tool": {"trivy_server_url": "http://127.0.0.1:4954/trivy/"},
        }))
        self.assertEqual(
            doc.operations.tool.trivy_server_url, "http://127.0.0.1:4954/trivy")
        doc = validate_and_build_config_v2(_raw_doc(_attest_ops()))
        self.assertEqual(
            doc.operations.signing.signer_url,
            "https://signer.internal:4960/signer")

    def test_dot_segments_and_userinfo_rejected(self):
        for url in (
            "https://verifier.internal:4961/a/../b",
            "https://user:pass@verifier.internal:4961/v",
            "https://verifier.internal:4961/v?x=1",
            "https://verifier.internal:4961/v#frag",
            "https://verifier.internal:4961/%2e%2e/v",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ConfigV2Error):
                    validate_and_build_config_v2(_raw_doc({
                        "allowed_operation_types": ["verify-evidence"],
                        "verifier": {"verifier_url": url},
                    }))


# ---------------------------------------------------------------------------
# CE17 — Admin Token exposure range
# ---------------------------------------------------------------------------

class CE17AdminTokenTests(unittest.TestCase):
    def test_exposed_independent_of_selection_gate(self):
        doc = validate_and_build_config_v2(_raw_doc(_verify_ops()))
        patcher = _env(CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        try:
            config = _V2ReadOnlyConfig(
                doc, data_dir="/tmp", listen_host="127.0.0.1", listen_port=0)
        finally:
            patcher.stop()
        self.assertEqual(config.admin_token, _ADMIN_TOKEN)
        self.assertTrue(config.ops_enabled)
        self.assertTrue(config.ops_operation_type_allowed("verify-evidence"))
        self.assertNotIn(_ADMIN_TOKEN, repr(config))
        self.assertNotIn(_ADMIN_TOKEN, str(config))

    def test_empty_admin_token_denies_and_exposes_nothing(self):
        doc = validate_and_build_config_v2(_raw_doc(_verify_ops()))
        patcher = _env()
        try:
            config = _V2ReadOnlyConfig(
                doc, data_dir="/tmp", listen_host="127.0.0.1", listen_port=0)
        finally:
            patcher.stop()
        self.assertIsNone(config.admin_token)
        self.assertFalse(config.ops_enabled)

    def test_creation_requires_admin_token(self):
        raw = _raw_doc(_verify_ops())
        harness = _V2ApiHarness(self, raw)  # no admin token
        self.addCleanup(harness.close)
        conn = database.connect(harness.db_path)
        op = _seed_operation(conn)
        _seed_scope(conn, _URI, op_id=op)
        artifact_id = _seed_artifact(conn)
        conn.commit()
        conn.close()
        status, body, _ = harness.post_operation(
            artifact_id, op_type="verify-evidence", tool_token=None)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "admin_token_required")


# ---------------------------------------------------------------------------
# CE18 — verify-upstream listing is conditionally gated by a declared registry
# ---------------------------------------------------------------------------

class CE18VerifyUpstreamTests(unittest.TestCase):
    def test_listing_without_a_trusted_registry_is_rejected(self):
        variants = [
            {"allowed_operation_types": ["verify-upstream"]},
            {
                "allowed_operation_types": ["verify-upstream"],
                "trusted_upstreams": [],
            },
            {
                "allowed_operation_types": ["verify-upstream"],
                "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
            },
            {
                "allowed_operation_types": ["verify-upstream"],
                "tool": {"trivy_server_url": "http://127.0.0.1:4954"},
                "signing": {"enabled": True, "signer_id": "s1",
                            "signer_url": "http://127.0.0.1:4960"},
                "verifier": {"verifier_url": "http://127.0.0.1:4961"},
            },
        ]
        for ops in variants:
            with self.subTest(ops=ops):
                with self.assertRaises(ConfigV2Error):
                    validate_and_build_config_v2(_raw_doc(ops))
        self.assertIn("verify-upstream", V2_OPERATION_TYPES)

    def test_listing_with_a_registry_level_upstream_is_accepted(self):
        doc = validate_and_build_config_v2(_raw_doc({
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [{
                "id": "upstream-v1",
                "registry": "127.0.0.1:5999",
                "allow_http": True,
                "require_digest_match": True,
                "auth_realm_origin": "http://127.0.0.1:5001",
            }],
        }))
        entry = doc.operations.trusted_upstreams[0]
        self.assertEqual(entry["id"], "upstream-v1")
        self.assertEqual(entry["mode"], "user-declared")
        self.assertEqual(entry["token_realm_origin"], "http://127.0.0.1:5001")
        self.assertEqual(entry["allowed_target_repositories"], [])


# ---------------------------------------------------------------------------
# Frozen surface coverage (§4.13): operation vocabulary + operations key set
# ---------------------------------------------------------------------------

EXPECTED_V2_OPERATION_TYPES = frozenset({
    "analyze-artifact-application",
    "scan-source", "trusted-build",
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-upstream",
    "complete-artifact-evidence-batch",
    "verify-evidence",
})
EXPECTED_OPERATIONS_KEYS = frozenset({
    "allowed_operation_types", "allow_tool_operations", "tool", "verifier",
    "signing", "artifact_evidence_batches", "trusted_upstreams", "gitea_dispatch", "trusted_vendors",
})


class _CoverageFailure(AssertionError):
    pass


def check_frozen_operations_surface(vocab=None, keys=None) -> None:
    """Fail-closed coverage: the shipped vocabulary and key set must match."""
    import crl.config_v2 as cv2
    actual_vocab = cv2.V2_OPERATION_TYPES if vocab is None else vocab
    actual_keys = cv2._OPERATIONS_KNOWN_KEYS if keys is None else keys
    if actual_vocab != EXPECTED_V2_OPERATION_TYPES:
        raise _CoverageFailure(
            "operation vocabulary differs from the frozen expected set: "
            f"missing={sorted(EXPECTED_V2_OPERATION_TYPES - actual_vocab)} "
            f"extra={sorted(actual_vocab - EXPECTED_V2_OPERATION_TYPES)}")
    if actual_keys != EXPECTED_OPERATIONS_KEYS:
        raise _CoverageFailure(
            "operations key set differs from the frozen expected set: "
            f"missing={sorted(EXPECTED_OPERATIONS_KEYS - actual_keys)} "
            f"extra={sorted(actual_keys - EXPECTED_OPERATIONS_KEYS)}")


class FrozenOperationsSurfaceTests(unittest.TestCase):
    def test_frozen_surface_matches(self):
        check_frozen_operations_surface()

    def test_control_shrunk_vocabulary_fails(self):
        with self.assertRaises(_CoverageFailure):
            check_frozen_operations_surface(
                vocab=V2_OPERATION_TYPES - {"verify-upstream"})

    def test_control_extra_vocabulary_fails(self):
        with self.assertRaises(_CoverageFailure):
            check_frozen_operations_surface(
                vocab=V2_OPERATION_TYPES | {"scan-image"})

    def test_control_shrunk_key_set_fails(self):
        import crl.config_v2 as cv2
        with self.assertRaises(_CoverageFailure):
            check_frozen_operations_surface(
                keys=cv2._OPERATIONS_KNOWN_KEYS - {"signing"})


if __name__ == "__main__":
    unittest.main()
