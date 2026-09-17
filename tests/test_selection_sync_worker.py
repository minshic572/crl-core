"""v0.1 Slice 1 — sync-repository-selection Worker handler tests.

S2 coverage over a temporary Migration 026 SQLite database and a local
loopback fake OCI 1.1 registry:

- Worker claims and executes the enqueued ``sync-repository-selection``
  Operation through the existing generic OCI discovery engine;
- a fully successful selection writes the canonical Artifact projection;
- a partial target failure is recorded per target, the successful target is
  still written, and the Operation ends ``succeeded_with_warnings``;
- an all-failure selection ends ``failed``;
- a repeat execution is idempotent (no duplicated Artifact rows);
- a non-collectable adapter / missing request fails closed with a stable code
  and no business-table write.

No external network: every server binds 127.0.0.1 on an ephemeral port.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.operations.queue import (
    SELECTION_OPERATION_TYPE,
    SELECTION_TARGET_KIND,
    SELECTION_TARGET_URI,
    create_operation,
)
from crl.worker import Worker, _V2WorkerConfig

MEDIA_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MEDIA_INDEX = "application/vnd.oci.image.index.v1+json"
REPOSITORY = "acme/app"
MISSING_REPOSITORY = "acme/missing"
APPLICATION = "example"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeOciRegistry:
    """Minimal loopback OCI Distribution server with a request log."""

    def __init__(self):
        self.lock = threading.Lock()
        self.manifests: dict[str, tuple[bytes, str]] = {}
        self.blobs: dict[str, bytes] = {}
        self.referrers: dict[str, bytes] = {}
        self.requests: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer._handle(self)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.02),
            daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def put_manifest(self, repository: str, body: bytes,
                     media_type: str) -> str:
        digest = f"sha256:{_sha256_hex(body)}"
        with self.lock:
            self.manifests[f"{repository}@{digest}"] = (body, media_type)
        return digest

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path
        with self.lock:
            self.requests.append(path)
        parts = path.split("/")
        # /v2/<repo...>/manifests|referrers/<ref>
        if len(parts) < 5 or parts[1] != "v2":
            handler.send_response(404)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        kind = parts[-2]
        ref = parts[-1]
        repository = "/".join(parts[2:-2])
        if kind == "manifests":
            with self.lock:
                entry = self.manifests.get(f"{repository}@{ref}")
            if entry is None:
                handler.send_response(404)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return
            body, media_type = entry
            handler.send_response(200)
            handler.send_header("Content-Type", media_type)
            handler.send_header("Docker-Content-Digest", ref)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        if kind == "referrers":
            subject_hex = ref.rsplit("sha256:", 1)[-1]
            with self.lock:
                body = self.referrers.get(subject_hex)
            payload = body if body is not None else json.dumps({
                "schemaVersion": 2, "mediaType": MEDIA_INDEX, "manifests": [],
            }).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", MEDIA_INDEX)
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)
            return
        handler.send_response(404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()


def _manifest_body(annotation: str) -> bytes:
    return json.dumps({
        "schemaVersion": 2, "mediaType": MEDIA_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": f"sha256:{'0' * 64}", "size": 2},
        "layers": [],
        "annotations": {"spec": annotation},
    }).encode()


class SelectionSyncWorkerTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.data_dir = Path(self._tmpdir.name) / "data"
        self.data_dir.mkdir(parents=True)
        self.db_path = str(self.data_dir / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        self.registry = FakeOciRegistry()
        self.addCleanup(self.registry.close)
        # The repository-selection Operation is executable only when the fixed
        # environment gate is exactly "1" (I12); these tests exercise it open.
        self._env = unittest.mock.patch.dict(
            os.environ,
            {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"},
        )
        self._env.start()
        self.addCleanup(self._env.stop)

    # -- fixtures -----------------------------------------------------------

    def _raw_doc(self) -> dict:
        return {
            "config_version": 2,
            "runtime": {"data_dir": str(self.data_dir),
                        "listen_host": "127.0.0.1", "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 2},
            "adapters": [{
                "id": "oci.default",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": self.registry.origin,
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }, {
                "id": "harbor.obs",
                "implementation": "builtin.harbor.v1",
                "registry_origin": self.registry.origin,
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }],
            "applications": [{"slug": APPLICATION}],
            "targets": [],
            "verification_policies": [],
        }

    def _config(self, raw: dict) -> _V2WorkerConfig:
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _enqueue(self, *, adapter_id: str, targets: list[dict],
                 key: str = "idem-key", raw: dict | None = None) -> str:
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": adapter_id,
            "targets": targets,
        }
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_operation(
                    conn,
                    operation_type=SELECTION_OPERATION_TYPE,
                    target={"kind": SELECTION_TARGET_KIND,
                            "uri": SELECTION_TARGET_URI},
                    requested_by="scope-config-operator",
                    idempotency_key=key,
                    ops_config={},
                    selection_request=request,
                    selection_document=validate_and_build_config_v2(
                        raw or self._raw_doc()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def _run(self, raw: dict, operation_id: str) -> int:
        worker = Worker(self._config(raw))
        return worker.run_once(operation_id=operation_id)

    def _operation(self, operation_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code, result_json FROM operations "
                "WHERE id = ?", (operation_id,)).fetchone()
        return dict(row)

    def _counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("artifacts", "artifact_tags",
                              "evidence_records", "oci_referrer_records")
            }

    def _target_entry(self, repository: str, digests: list[str]) -> dict:
        return {"repository": repository, "tags": [], "digests": digests,
                "application": APPLICATION}

    # -- success ------------------------------------------------------------

    def test_successful_selection_writes_artifact(self):
        body = _manifest_body("one")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        raw = self._raw_doc()
        op_id = self._enqueue(
            adapter_id="oci.default",
            targets=[self._target_entry(REPOSITORY, [digest])])
        exit_code = self._run(raw, op_id)
        self.assertEqual(exit_code, 0)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "succeeded")
        self.assertIsNone(op["error_code"])
        payload = json.loads(op["result_json"])
        self.assertEqual(payload["failed"], 0)
        self.assertIn(payload["targets"][0]["status"],
                      ("succeeded", "succeeded_with_warnings"))
        counts = self._counts()
        self.assertGreaterEqual(counts["artifacts"], 1)

    def test_repeat_execution_is_idempotent(self):
        body = _manifest_body("idem")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        raw = self._raw_doc()
        first = self._enqueue(
            adapter_id="oci.default",
            targets=[self._target_entry(REPOSITORY, [digest])], key="k1")
        self._run(raw, first)
        after_first = self._counts()
        second = self._enqueue(
            adapter_id="oci.default",
            targets=[self._target_entry(REPOSITORY, [digest])], key="k2")
        self._run(raw, second)
        after_second = self._counts()
        self.assertEqual(after_second["artifacts"], after_first["artifacts"])

    # -- partial failure ----------------------------------------------------

    def test_partial_target_failure_is_recorded_and_successful_target_written(
        self,
    ):
        body = _manifest_body("partial")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        missing = f"sha256:{'e' * 64}"
        raw = self._raw_doc()
        op_id = self._enqueue(
            adapter_id="oci.default",
            targets=[
                self._target_entry(REPOSITORY, [digest]),
                self._target_entry(MISSING_REPOSITORY, [missing]),
            ])
        exit_code = self._run(raw, op_id)
        self.assertEqual(exit_code, 0)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "succeeded")
        payload = json.loads(op["result_json"])
        self.assertEqual(payload["status"], "succeeded_with_warnings")
        self.assertEqual(payload["failed"], 1)
        statuses = {t["repository"]: t["status"] for t in payload["targets"]}
        self.assertNotEqual(statuses[REPOSITORY], "failed")
        self.assertEqual(statuses[MISSING_REPOSITORY], "failed")
        failed = next(t for t in payload["targets"]
                      if t["repository"] == MISSING_REPOSITORY)
        self.assertTrue(failed["errorCode"])
        self.assertGreaterEqual(self._counts()["artifacts"], 1)

    def test_all_targets_failed_is_failed(self):
        raw = self._raw_doc()
        op_id = self._enqueue(
            adapter_id="oci.default",
            targets=[self._target_entry(
                MISSING_REPOSITORY, [f"sha256:{'d' * 64}"])])
        exit_code = self._run(raw, op_id)
        self.assertEqual(exit_code, 1)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "failed")
        self.assertIsNotNone(op["error_code"])
        payload = json.loads(op["result_json"])
        self.assertEqual(payload["failed"], 1)
        self.assertEqual(self._counts()["artifacts"], 0)

    # -- F02: terminal event ledger per-target outcomes ---------------------

    def _terminal_event_details(self, operation_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT details_json FROM operation_events "
                "WHERE operation_id = ? "
                "AND event_type NOT IN ('created', 'claimed', "
                "'status_changed') AND details_json <> '{}' "
                "ORDER BY sequence DESC LIMIT 1",
                (operation_id,)).fetchone()
        if row is None or not row["details_json"]:
            return {}
        return json.loads(row["details_json"])

    def _partial_selection(self) -> tuple[str, dict]:
        body = _manifest_body("ledger")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        raw = self._raw_doc()
        op_id = self._enqueue(
            adapter_id="oci.default",
            targets=[
                self._target_entry(REPOSITORY, [digest]),
                self._target_entry(MISSING_REPOSITORY, [f"sha256:{'e' * 64}"]),
            ])
        return op_id, raw

    def test_partial_failure_event_ledger_has_per_target_outcomes(self):
        op_id, raw = self._partial_selection()
        self._run(raw, op_id)
        details = self._terminal_event_details(op_id)
        self.assertEqual(details["status"], "succeeded_with_warnings")
        self.assertEqual(details["targetTotal"], 2)
        by_repo = {t["repository"]: t for t in details["targets"]}
        self.assertEqual(set(by_repo), {REPOSITORY, MISSING_REPOSITORY})
        self.assertEqual(by_repo[MISSING_REPOSITORY]["status"], "failed")
        self.assertTrue(by_repo[MISSING_REPOSITORY]["errorCode"])
        self.assertNotEqual(by_repo[REPOSITORY]["status"], "failed")
        # The partial failure is fully reconstructable from the ledger alone.
        self.assertEqual(
            sum(1 for t in details["targets"] if t["status"] == "failed"),
            details["failed"])

    def test_all_failure_event_ledger_has_per_target_outcomes(self):
        raw = self._raw_doc()
        op_id = self._enqueue(
            adapter_id="oci.default",
            targets=[self._target_entry(
                MISSING_REPOSITORY, [f"sha256:{'d' * 64}"])])
        self._run(raw, op_id)
        details = self._terminal_event_details(op_id)
        self.assertEqual(details["status"], "failed")
        self.assertEqual(details["targetTotal"], 1)
        self.assertEqual(len(details["targets"]), 1)
        self.assertEqual(details["targets"][0]["repository"], MISSING_REPOSITORY)
        self.assertEqual(details["targets"][0]["status"], "failed")
        self.assertTrue(details["targets"][0]["errorCode"])

    def test_event_details_compaction_is_bounded(self):
        from crl.worker import (
            _SELECTION_RESULT_SCHEMA,
            _encode_selection_event_details,
        )

        targets = [{
            "repository": f"acme/repo{i}",
            "application": APPLICATION,
            "status": "failed",
            "errorCode": "oci_target_import_failed",
        } for i in range(200)]
        payload = {
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": "oci.default",
            "status": "failed",
            "succeeded": 0,
            "warned": 0,
            "failed": 200,
            "targetTotal": 200,
            "targets": targets,
        }
        encoded = _encode_selection_event_details(payload, 2048)
        self.assertLessEqual(len(encoded.encode("utf-8")), 2048)
        parsed = json.loads(encoded)
        self.assertEqual(parsed["targets"], [])
        self.assertEqual(parsed["targetsTruncated"], 200)
        # No raw engine text / synthetic secret may survive compaction.
        self.assertNotIn("synthetic", encoded)
        self.assertNotIn("password", encoded)

    # -- fail-closed --------------------------------------------------------

    def _insert_operation(self, op_id: str, request: dict, key: str) -> None:
        """Insert a selection Operation row directly (bypassing the creation
        boundary) to exercise the Worker's defense-in-depth re-validation."""
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) VALUES "
                "(?, ?, 'ociRepository', 'selection', NULL, NULL, ?, 'x', ?, "
                "'queued', 0, 1, 't', 't', 't')",
                (op_id, SELECTION_OPERATION_TYPE,
                 json.dumps({"operationType": SELECTION_OPERATION_TYPE,
                             "target": {"kind": "ociRepository",
                                        "uri": "selection"},
                             "request": request}), key))
            conn.commit()

    def test_worker_rejects_non_collectable_adapter_fails_closed(self):
        body = _manifest_body("nope")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        raw = self._raw_doc()
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "harbor.obs",
            "targets": [self._target_entry(REPOSITORY, [digest])],
        }
        self._insert_operation("op-worker-noncollectable", request, "wkc-1")
        exit_code = self._run(raw, "op-worker-noncollectable")
        self.assertEqual(exit_code, 1)
        op = self._operation("op-worker-noncollectable")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "invalid_request")
        self.assertEqual(self._counts()["artifacts"], 0)

    def test_wrong_target_tuple_fails_closed(self):
        raw = self._raw_doc()
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) VALUES "
                "('op-bad-selection', ?, 'ociArtifact', 'selection', NULL, "
                "NULL, ?, 'x', 'bad-key', 'queued', 0, 1, 't', 't', 't')",
                (SELECTION_OPERATION_TYPE,
                 json.dumps({"operationType": SELECTION_OPERATION_TYPE,
                             "target": {"kind": "ociArtifact",
                                        "uri": "selection"}})))
            conn.commit()
        exit_code = self._run(raw, "op-bad-selection")
        self.assertEqual(exit_code, 1)
        op = self._operation("op-bad-selection")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "invalid_target")


if __name__ == "__main__":
    unittest.main()
