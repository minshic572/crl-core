"""Track 3 remediation for implementation audit r2 — F-H1 and F-H2.

F-H1: every fixed Worker secret selector must gate its operation type, not
only the verifier/signer pair.  Three counterexamples (verifier, signer, Trivy)
drive a real ``create_operation`` + ``Worker.run_once`` and assert a stable
``blocked`` terminal before the handler, with zero temp/object/business writes.
A resident control disables the selector-availability protection and proves the
same operation then reaches the handler (§4.13).

F-H2: the legal v2 vulnerability-scan success path must not dereference a null
Harbor field.  A generic OCI document plus a fake Trivy transport proves the
tool is invoked, the server-fixed endpoint/limits/token and the adapter-derived
registry env are passed, the Operation reaches ``succeeded`` and produces a CRL
Observation; the failure path leaves no temp residue and asserts the three
dimensions (DB / object store / operations-tmp) independently.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from crl import database
from crl.config_v2 import validate_and_build_config_v2
from crl.database import open_connection
from crl.operations.queue import create_operation
from crl.operations.tool_handlers import ToolResult
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig

_URI = "oci://127.0.0.1:5999/team/app"
_ADAPTER_ID = "oci.default"
_DIGEST_HEX = "a" * 64
_DIGEST = "sha256:" + _DIGEST_HEX
_TRIVY_URL = "http://127.0.0.1:4954"
_TRIVY_TOKEN = "trivy-server-secret-value"

_ENV_KEYS = (
    "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
    "CRL_ADMIN_TOKEN",
    "CRL_VERIFIER_TOKEN",
    "CRL_SIGNER_TOKEN",
    "TRIVY_SERVER_TOKEN",
    "CRL_TEST_REG_USER",
    "CRL_TEST_REG_PASS",
    "CRL_TEST_REG_TOKEN",
)


def _env(**values):
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in _ENV_KEYS:
        if key not in values:
            os.environ.pop(key, None)
    return patcher


def _raw_doc(operations: dict, *, credential: dict | None = None) -> dict:
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1", "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1_048_576,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": [{
            "id": _ADAPTER_ID,
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": "http://127.0.0.1:5999",
            "allow_http": True,
            "registry_credential": credential or {"type": "none"},
            "token_realms": [],
        }],
        "applications": [{"slug": "example.com/app"}],
        "targets": [],
        "verification_policies": [],
        "operations": operations,
    }


class _Harness:
    def __init__(self, test: unittest.TestCase, raw: dict):
        self._tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self._tmp.cleanup)
        self.data_dir = os.path.join(self._tmp.name, "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "crl.db")
        self.objects_dir = os.path.join(self.data_dir, "objects")
        self.ops_tmp = os.path.join(self.data_dir, "operations", "tmp")
        self.doc = validate_and_build_config_v2(raw)
        conn = database.connect(self.db_path)
        database.migrate(conn)
        conn.close()

    def config(self) -> _V2WorkerConfig:
        return _V2WorkerConfig(
            self.doc, data_dir=self.data_dir, admin_token="",
            raw_config_sha256="a" * 64, raw_document={})

    def seed_scope_and_artifact(self) -> str:
        artifact_id = stable_id("art", f"{_URI}|{_DIGEST_HEX}")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'seed-key', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES (?, ?, "
                "'app', '2026-01-01T00:00:00+00:00', 'op-seed')",
                (_URI, _ADAPTER_ID))
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, "
                "'ociImage')", (artifact_id, _URI, _DIGEST_HEX))
            conn.commit()
        return artifact_id

    def seed_evidence(self, artifact_id: str) -> tuple[str, str, dict]:
        import base64
        from crl.per_evidence_verification import BUNDLE_MEDIA_TYPE
        statement_sha = "b" * 64
        bundle = json.dumps({
            "mediaType": BUNDLE_MEDIA_TYPE,
            "dsseEnvelope": {"payload": base64.b64encode(b"{}").decode()},
        }, sort_keys=True).encode()
        envelope_sha = hashlib.sha256(bundle).hexdigest()
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO evidence_records "
                "(id, artifact_id, subject_kind, subject_uri, "
                " subject_digest_algorithm, subject_digest_hex, "
                " predicate_type, producer_id, discovery_method, "
                " envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
                " statement_sha256, statement_size_bytes, "
                " statement_storage_uri, statement_media_type, observed_at, "
                " last_seen_at, status, summary_json) VALUES "
                "('ev-1', ?, 'ociArtifact', ?, 'sha256', ?, "
                " 'https://slsa.dev/provenance/v1', 'test', 'oci_referrers', "
                " ?, ?, ?, ?, ?, ?, 'application/vnd.in-toto+json', "
                " '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
                " 'discovered_unverified', '{}')",
                (artifact_id, _URI, _DIGEST_HEX, envelope_sha, len(bundle),
                 "objects://sha256/" + envelope_sha, statement_sha,
                 len(b"{}"), "objects://sha256/" + statement_sha),
            )
            conn.commit()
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
                "sha256": statement_sha,
                "predicateType": "https://slsa.dev/provenance/v1",
            },
            "subject": {
                "repositoryUri": _URI,
                "digest": _DIGEST,
            },
        }
        return "ev-1", statement_sha, request

    def enqueue_verify_evidence(
        self, artifact_id: str, evidence_id: str, statement_sha: str,
        request: dict,
    ) -> str:
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_operation(
                    conn, operation_type="verify-evidence",
                    target={
                        "kind": "evidence", "artifactId": artifact_id,
                        "evidenceId": evidence_id,
                        "repositoryUri": _URI,
                        "digest": "sha256:" + statement_sha,
                    },
                    requested_by="test", idempotency_key="k-verify-evidence",
                    ops_config={"sync_applications": []},
                    verification_request=request,
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def enqueue(self, operation_type: str, artifact_id: str) -> str:
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_operation(
                    conn, operation_type=operation_type,
                    target={
                        "kind": "ociArtifact", "artifactId": artifact_id,
                        "repositoryUri": _URI, "digest": _DIGEST,
                    },
                    requested_by="test", idempotency_key="k-1",
                    ops_config={"sync_applications": []},
                    batch_snapshot=(
                        {
                            "setDigest": (
                                "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba"
                                "873c2f11161202b945"),
                            "setDigestVersion": "v1",
                            "precisePolicyDigest": "p",
                            "signerId": "s",
                            "publicKeySha256": "k",
                            "trustAnchorDigest": "a",
                        }
                        if operation_type == "attest-crl-observation"
                        else None
                    ),
                    expected_basis=(
                        {
                            "precisePolicyDigest": "p",
                            "signerId": "s",
                            "publicKeySha256": "k",
                            "trustAnchorDigest": "a",
                        }
                        if operation_type == "attest-crl-observation"
                        else None
                    ),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def operation(self, op_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code FROM operations WHERE id = ?",
                (op_id,)).fetchone()
        return dict(row)

    def counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in (
                    "evidence_records", "operation_result_objects",
                    "object_leases",
                )
            }

    def object_files(self) -> list[str]:
        root = Path(self.objects_dir)
        if not root.exists():
            return []
        return sorted(str(p) for p in root.rglob("*") if p.is_file())

    def tmp_files(self, op_id: str) -> list[str]:
        root = Path(self.ops_tmp) / op_id
        if not root.exists():
            return []
        return sorted(str(p) for p in root.rglob("*") if p.is_file())

    def tmp_dir_exists(self, op_id: str) -> bool:
        return (Path(self.ops_tmp) / op_id).is_dir()


def _fake_trivy_run(calls, *, success=True):
    def run(**kwargs):
        calls.append(kwargs)
        if not success:
            return ToolResult(success=False, error_code="tool_failed",
                              error_message="trivy exited nonzero")
        data = json.dumps({"SchemaVersion": 2, "Results": []}).encode()
        Path(kwargs["output_dir"], "trivy-image.json").write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        return ToolResult(
            success=True, result_summary={"vulnerabilities": 0},
            result_object_sha256=sha, result_size_bytes=len(data),
            tool_version="0.72.0", vuln_db_version="2",
        )
    return run


# ---------------------------------------------------------------------------
# F-H1 — all three fixed selectors gate their operation type
# ---------------------------------------------------------------------------

class F_H1SecretSelectorTests(unittest.TestCase):
    def _verify_doc(self):
        return _raw_doc({
            "allowed_operation_types": ["verify-evidence"],
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        })

    def _attest_doc(self):
        return _raw_doc({
            "allowed_operation_types": ["attest-crl-observation"],
            "signing": {"enabled": True, "signer_id": "s1",
                        "signer_url": "https://signer.internal:4960/s"},
            "verifier": {"verifier_url": "https://verifier.internal:4961/v"},
        })

    def _scan_doc(self, **tool_overrides):
        tool = {"trivy_server_url": _TRIVY_URL}
        tool.update(tool_overrides)
        return _raw_doc({
            "allowed_operation_types": ["scan-artifact-vulnerabilities"],
            "allow_tool_operations": True,
            "tool": tool,
        })

    def _run_blocked_case(self, raw, operation_type, handler_attr,
                          env, expected_code, *, verify_evidence=False):
        harness = _Harness(self, raw)
        artifact_id = harness.seed_scope_and_artifact()
        if verify_evidence:
            evidence_id, statement_sha, request = harness.seed_evidence(
                artifact_id)
            op_id = harness.enqueue_verify_evidence(
                artifact_id, evidence_id, statement_sha, request)
        else:
            op_id = harness.enqueue(operation_type, artifact_id)
        patcher = _env(**env)
        try:
            config = harness.config()
            worker = Worker(config)
        finally:
            patcher.stop()
        self.assertNotIn(operation_type, config.ops_allowed_operation_types)
        reached = []
        setattr(worker, handler_attr,
                lambda claimed: reached.append(claimed) or {
                    "status": "failed", "error_code": "audit_handler_reached",
                    "error_message": "handler was reached",
                })
        exit_code = worker.run_once(operation_id=op_id)
        row = harness.operation(op_id)
        self.assertEqual(exit_code, 0)
        self.assertEqual(reached, [])
        self.assertEqual(row["status"], "blocked")
        self.assertEqual(row["error_code"], expected_code)
        self.assertEqual(harness.tmp_files(op_id), [])
        self.assertEqual(harness.counts()["evidence_records"], 1 if verify_evidence else 0)

    def test_missing_verifier_token_blocks_verify_evidence(self):
        self._run_blocked_case(
            self._verify_doc(), "verify-evidence", "_handle_verify_evidence",
            {}, "operation_type_disabled", verify_evidence=True)

    def test_retired_verify_artifact_is_not_enqueueable(self):
        from crl.evidence_importer import LegacyVerificationRetired
        harness = _Harness(self, self._verify_doc())
        artifact_id = harness.seed_scope_and_artifact()
        with self.assertRaises(ValueError) as ctx:
            harness.enqueue("verify-artifact", artifact_id)
        self.assertEqual(
            str(ctx.exception), "operation_type_retired: verify-artifact")

    def test_missing_signer_token_blocks_attestation(self):
        # Verifier token present, signer token absent.
        self._run_blocked_case(
            self._attest_doc(), "attest-crl-observation",
            "_handle_attest_crl_observation",
            {"CRL_VERIFIER_TOKEN": "v-canary"}, "operation_type_disabled")

    def test_missing_trivy_token_blocks_scan(self):
        self._run_blocked_case(
            self._scan_doc(), "scan-artifact-vulnerabilities",
            "_handle_scan_artifact_vulnerabilities",
            {}, "operation_type_disabled")

    def test_missing_trivy_token_blocks_even_with_forced_allowlist(self):
        """The unified preflight, not the facade list, is the enforcement.

        Forcing the operation type back into ``ops_allowed_operation_types``
        (as a forged/external allowlist would) still blocks: the preflight
        consults ``ops_operation_secret_available`` directly.
        """
        harness = _Harness(self, self._scan_doc())
        artifact_id = harness.seed_scope_and_artifact()
        op_id = harness.enqueue("scan-artifact-vulnerabilities", artifact_id)
        patcher = _env()
        try:
            config = harness.config()
            config.ops_allowed_operation_types.append(
                "scan-artifact-vulnerabilities")
            worker = Worker(config)
        finally:
            patcher.stop()
        reached = []
        worker._handle_scan_artifact_vulnerabilities = (
            lambda claimed: reached.append(claimed) or {
                "status": "failed", "error_code": "audit_handler_reached",
                "error_message": "handler was reached",
            })
        worker.run_once(operation_id=op_id)
        self.assertEqual(reached, [])
        self.assertEqual(harness.operation(op_id),
                         {"status": "blocked",
                          "error_code": "operation_type_disabled"})

    def test_control_disabling_selector_gate_reaches_scan_handler(self):
        """§4.13: disabling the selector-availability protection must fail CE.

        With the predicate forced to ``True`` the Trivy-backed scan is in the
        effective surface and reaches the handler sentinel, so F-H1's
        ``blocked`` / handler-zero assertions would fail.
        """
        harness = _Harness(self, self._scan_doc())
        artifact_id = harness.seed_scope_and_artifact()
        op_id = harness.enqueue("scan-artifact-vulnerabilities", artifact_id)
        patcher = _env()
        try:
            with unittest.mock.patch.object(
                    _V2WorkerConfig, "ops_operation_secret_available",
                    lambda self, op: True):
                config = harness.config()
                worker = Worker(config)
                self.assertIn("scan-artifact-vulnerabilities",
                              config.ops_allowed_operation_types)
                reached = []
                worker._handle_scan_artifact_vulnerabilities = (
                    lambda claimed: reached.append(claimed) or {
                        "status": "failed", "error_code": "audit_handler_reached",
                        "error_message": "handler was reached",
                    })
                worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(len(reached), 1)
        self.assertEqual(harness.operation(op_id)["error_code"],
                         "audit_handler_reached")


# ---------------------------------------------------------------------------
# F-H2 — v2 scan success path and bounded failure side effects
# ---------------------------------------------------------------------------

class F_H2V2ScanPathTests(unittest.TestCase):
    def _doc(self, credential=None, **tool_overrides):
        tool = {"trivy_server_url": _TRIVY_URL}
        tool.update(tool_overrides)
        return _raw_doc({
            "allowed_operation_types": ["scan-artifact-vulnerabilities"],
            "allow_tool_operations": True,
            "tool": tool,
        }, credential=credential)

    def _worker_and_op(self, raw):
        harness = _Harness(self, raw)
        artifact_id = harness.seed_scope_and_artifact()
        op_id = harness.enqueue("scan-artifact-vulnerabilities", artifact_id)
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            config = harness.config()
            worker = Worker(config)
        finally:
            patcher.stop()
        return harness, config, worker, op_id

    def test_v2_scan_success_calls_tool_and_records_observation(self):
        harness, config, worker, op_id = self._worker_and_op(self._doc())
        self.assertIn("scan-artifact-vulnerabilities",
                      config.ops_allowed_operation_types)
        calls: list[dict] = []
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_trivy_image",
                    _fake_trivy_run(calls)):
                exit_code = worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()

        self.assertEqual(exit_code, 0)
        self.assertEqual(len(calls), 1)
        call = calls[0]
        self.assertEqual(call["trivy_server_url"], _TRIVY_URL)
        self.assertEqual(call["timeout_seconds"], 900)
        self.assertEqual(call["tool_output_max_bytes"], 16_777_216)
        self.assertEqual(call["extra_env"]["TRIVY_TOKEN"], _TRIVY_TOKEN)
        self.assertEqual(call["extra_env"]["TRIVY_INSECURE"], "true")
        self.assertIsNone(call["platform"])

        row = harness.operation(op_id)
        self.assertEqual(row["status"], "succeeded")
        counts = harness.counts()
        self.assertEqual(counts["evidence_records"], 1)
        self.assertEqual(counts["operation_result_objects"], 1)
        self.assertEqual(counts["object_leases"], 0)
        self.assertEqual(len(harness.object_files()), 1)
        self.assertEqual(harness.tmp_files(op_id), [])

    def test_v2_scan_basic_registry_credentials_from_adapter(self):
        raw = self._doc(credential={
            "type": "basic_env", "username_env": "CRL_TEST_REG_USER",
            "password_env": "CRL_TEST_REG_PASS"})
        harness, _config, worker, op_id = self._worker_and_op(raw)
        calls: list[dict] = []
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN,
                       CRL_TEST_REG_USER="robot",
                       CRL_TEST_REG_PASS="robot-secret")
        try:
            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_trivy_image",
                    _fake_trivy_run(calls)):
                worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(calls[0]["extra_env"]["TRIVY_USERNAME"], "robot")
        self.assertEqual(calls[0]["extra_env"]["TRIVY_PASSWORD"],
                         "robot-secret")
        self.assertEqual(harness.operation(op_id)["status"], "succeeded")

    def test_v2_scan_missing_registry_credential_is_blocked(self):
        raw = self._doc(credential={
            "type": "basic_env", "username_env": "CRL_TEST_REG_USER",
            "password_env": "CRL_TEST_REG_PASS"})
        harness, _config, worker, op_id = self._worker_and_op(raw)
        calls: list[dict] = []
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)  # credential absent
        try:
            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_trivy_image",
                    _fake_trivy_run(calls)):
                worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(calls, [])
        self.assertEqual(harness.operation(op_id),
                         {"status": "blocked",
                          "error_code": "registry_credentials_unavailable"})
        self.assertEqual(harness.counts()["evidence_records"], 0)
        self.assertEqual(harness.object_files(), [])
        self.assertEqual(harness.tmp_files(op_id), [])

    def test_v2_scan_failure_cleans_temp_with_zero_projection(self):
        harness, _config, worker, op_id = self._worker_and_op(self._doc())
        calls: list[dict] = []
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_trivy_image",
                    _fake_trivy_run(calls, success=False)):
                exit_code = worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(exit_code, 1)  # a failed Operation exits nonzero
        self.assertEqual(len(calls), 1)
        row = harness.operation(op_id)
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "tool_failed")
        counts = harness.counts()
        self.assertEqual(counts["evidence_records"], 0)
        self.assertEqual(counts["operation_result_objects"], 0)
        self.assertEqual(counts["object_leases"], 0)
        self.assertEqual(harness.object_files(), [])
        self.assertEqual(harness.tmp_files(op_id), [])

    def test_v2_scan_does_not_dereference_null_harbor(self):
        """A missing registry mapping fails closed, never a None crash."""
        raw = self._doc()
        raw["adapters"][0]["registry_origin"] = "http://127.0.0.1:6001"
        harness = _Harness(self, raw)
        artifact_id = harness.seed_scope_and_artifact()
        # The artifact URI authority (127.0.0.1:5999) no longer matches.
        op_id = harness.enqueue("scan-artifact-vulnerabilities", artifact_id)
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            config = harness.config()
            worker = Worker(config)
            calls: list[dict] = []
            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_trivy_image",
                    _fake_trivy_run(calls)):
                worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(calls, [])
        self.assertEqual(harness.operation(op_id),
                         {"status": "blocked",
                          "error_code": "registry_credentials_unavailable"})


    def test_control_disabling_temp_cleanup_leaves_residue(self):
        """§4.13: the temporary-directory cleanup must be load-bearing.

        With ``shutil.rmtree`` disabled the scan's temp directory survives, so
        F-H2's ``tmp_files == []`` assertion would fail.
        """
        harness, _config, worker, op_id = self._worker_and_op(self._doc())
        calls: list[dict] = []
        patcher = _env(TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_trivy_image",
                    _fake_trivy_run(calls, success=False)), \
                    unittest.mock.patch("shutil.rmtree"):
                worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertTrue(harness.tmp_dir_exists(op_id))


# ---------------------------------------------------------------------------
# F-H2 root cause — the sibling Syft path also uses the v2 model
# ---------------------------------------------------------------------------

class F_H2V2SyftPathTests(unittest.TestCase):
    def _doc(self, **tool_overrides):
        tool = {"trivy_server_url": _TRIVY_URL}
        tool.update(tool_overrides)
        return _raw_doc({
            "allowed_operation_types": ["generate-artifact-sbom"],
            "allow_tool_operations": True,
            "tool": tool,
        })

    def test_v2_syft_success_uses_adapter_registry(self):
        harness = _Harness(self, self._doc())
        artifact_id = harness.seed_scope_and_artifact()
        op_id = harness.enqueue("generate-artifact-sbom", artifact_id)
        patcher = _env()
        try:
            worker = Worker(harness.config())
            calls: list[dict] = []

            def fake_run_syft_sbom(**kwargs):
                calls.append(kwargs)
                data = json.dumps({
                    "bomFormat": "CycloneDX", "specVersion": "1.5",
                    "components": [],
                }).encode()
                Path(kwargs["output_dir"], "sbom.cdx.json").write_bytes(data)
                sha = hashlib.sha256(data).hexdigest()
                return ToolResult(
                    success=True, result_summary={"components": 0},
                    result_object_sha256=sha, result_size_bytes=len(data),
                    tool_version="1.48.0",
                )

            with unittest.mock.patch(
                    "crl.operations.tool_handlers.run_syft_sbom",
                    fake_run_syft_sbom):
                worker.run_once(operation_id=op_id)
        finally:
            patcher.stop()
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0]["extra_env"]["SYFT_REGISTRY_INSECURE_USE_HTTP"], "true")
        self.assertEqual(harness.operation(op_id)["status"], "succeeded")
        self.assertEqual(harness.counts()["evidence_records"], 1)

    def test_v2_syft_bearer_registry_maps_to_syft_token(self):
        raw = self._doc()
        raw["adapters"][0]["registry_credential"] = {
            "type": "bearer_env", "token_env": "CRL_TEST_REG_TOKEN"}
        harness = _Harness(self, raw)
        patcher = _env(CRL_TEST_REG_TOKEN="registry-bearer-canary")
        try:
            worker = Worker(harness.config())
            env, error = worker._build_syft_registry_env(_URI)
        finally:
            patcher.stop()
        self.assertIsNone(error)
        self.assertEqual(env["SYFT_REGISTRY_AUTH_TOKEN"],
                         "registry-bearer-canary")
        self.assertEqual(env["SYFT_REGISTRY_AUTH_AUTHORITY"],
                         "127.0.0.1:5999")


# ---------------------------------------------------------------------------
# O-5 — shipped v2 examples: closed and enabled operations states
# ---------------------------------------------------------------------------

class SampleOperationsExampleTests(unittest.TestCase):
    def _load(self, name):
        from crl.config_v2 import load_config_v2
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return load_config_v2(os.path.join(root, name))

    def test_developer_alpha_example_is_all_off(self):
        doc = self._load("config.v2.developer-alpha.example.json")
        self.assertFalse(doc.operations.declares_completion)
        self.assertEqual(doc.operations.allowed_operation_types, ())
        self.assertFalse(doc.operations.allow_tool_operations)

    def test_operations_example_is_enabled_and_valid(self):
        doc = self._load("config.v2.operations.example.json")
        self.assertTrue(doc.operations.declares_completion)
        self.assertTrue(doc.operations.allow_tool_operations)
        self.assertEqual(
            doc.operations.tool.trivy_server_url, "http://127.0.0.1:4954")
        self.assertEqual(
            doc.operations.verifier.verifier_url, "http://127.0.0.1:4961")


if __name__ == "__main__":
    unittest.main()