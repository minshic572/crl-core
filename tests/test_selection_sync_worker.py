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

import base64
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
from crl.registry_presence import (
    ABSENT,
    PRESENT,
    UNKNOWN,
    artifact_presence,
    latest_baseline,
    repository_presence,
)
from crl.scope_repositories import (
    repository_is_in_scope,
    scope_repository_uri,
)
from crl.worker import Worker, _V2WorkerConfig

MEDIA_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MEDIA_INDEX = "application/vnd.oci.image.index.v1+json"
REPOSITORY = "acme/app"
MISSING_REPOSITORY = "acme/missing"
APPLICATION = "example.com/example"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _int_param(query: dict, name: str, default: int) -> int:
    values = query.get(name)
    if not values:
        return default
    try:
        parsed = int(values[0])
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 0 else default


class FakeOciRegistry:
    """Minimal loopback OCI Distribution server with a request log."""

    def __init__(self):
        self.lock = threading.Lock()
        self.manifests: dict[str, tuple[bytes, str]] = {}
        self.blobs: dict[str, bytes] = {}
        self.referrers: dict[str, bytes] = {}
        self.tag_index: dict[str, dict[str, str | None]] = {}
        self.requests: list[str] = []
        # Tags/list fault knobs (B1/B3 regressions): force a small page size so
        # pagination runs through Link, stall the body phase, or serve invalid
        # JSON.
        self.tags_page_size: int | None = None
        self.tags_sleep_seconds = 0.0
        self.tags_invalid_body = False
        self.tags_link_override: str | None = None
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

    def put_tag(self, repository: str, tag: str, body: bytes,
                media_type: str) -> str:
        """Register a manifest and bind *tag* to it (Tier 0 ``tags/list``)."""
        digest = self.put_manifest(repository, body, media_type)
        with self.lock:
            self.tag_index.setdefault(repository, {})[tag] = digest
        return digest

    def advertise_tag(self, repository: str, tag: str,
                      digest: str | None = None) -> None:
        """Advertise a tag whose manifest may be absent (dangling tag)."""
        with self.lock:
            self.tag_index.setdefault(repository, {})[tag] = digest

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path
        with self.lock:
            self.requests.append(path)
        parts = path.split("/")
        # /v2/<repo...>/manifests|referrers/<ref> and /v2/<repo...>/tags/list
        if len(parts) < 5 or parts[1] != "v2":
            handler.send_response(404)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        kind = parts[-2]
        ref = parts[-1]
        repository = "/".join(parts[2:-2])
        if kind == "tags" and ref == "list":
            with self.lock:
                tags = sorted(self.tag_index.get(repository, {}).keys())
            query = urllib.parse.parse_qs(parsed.query)
            page_size = (self.tags_page_size
                         if self.tags_page_size is not None
                         else _int_param(query, "n", 100))
            last = query.get("last", [""])[0]
            if last:
                tags = [tag for tag in tags if tag > last]
            has_more = len(tags) > page_size
            page = tags[:page_size]
            if self.tags_invalid_body:
                payload = b"not json"
            else:
                payload = json.dumps(
                    {"name": repository, "tags": page}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            if self.tags_link_override is not None:
                handler.send_header("Link", self.tags_link_override)
            elif has_more and page and not self.tags_invalid_body:
                nxt = (f"/v2/{repository}/tags/list?n={page_size}"
                       f"&last={urllib.parse.quote(page[-1], safe='')}")
                handler.send_header("Link", f'<{nxt}>; rel="next"')
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            if self.tags_sleep_seconds:
                handler.wfile.flush()
                import time as _time
                _time.sleep(self.tags_sleep_seconds)
            handler.wfile.write(payload)
            return
        if kind == "manifests":
            with self.lock:
                entry = self.manifests.get(f"{repository}@{ref}")
                if entry is None:
                    digest = self.tag_index.get(repository, {}).get(ref)
                    if digest is not None:
                        entry = self.manifests.get(f"{repository}@{digest}")
            if entry is None:
                handler.send_response(404)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return
            body, media_type = entry
            handler.send_response(200)
            handler.send_header("Content-Type", media_type)
            handler.send_header(
                "Docker-Content-Digest", f"sha256:{_sha256_hex(body)}")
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

    def test_ce_selection_simple_slug_application_runs_discovery(self):
        from crl.operations.queue import normalize_selection_request

        body = _manifest_body("simple-slug")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        raw = self._raw_doc()
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{
                "repository": REPOSITORY, "tags": [], "digests": [digest],
                "application": "target",
            }],
        }
        canonical = normalize_selection_request(request)
        self.assertEqual(canonical["targets"][0]["application"], "target")
        op_id = self._enqueue(
            adapter_id="oci.default",
            targets=request["targets"],
            key="simple-slug-key")
        exit_code = self._run(raw, op_id)
        self.assertEqual(exit_code, 0)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "succeeded")
        self.assertIsNone(op["error_code"])
        self.assertGreaterEqual(self._counts()["artifacts"], 1)
        canonical_uri = scope_repository_uri(
            self.registry.origin, REPOSITORY)
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT application FROM scope_repositories "
                "WHERE repository_uri = ?", (canonical_uri,)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["application"], "target")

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

    def _seed_scope_status(self, repository: str, status: str) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) VALUES "
                "('op-scope-seed', 'sync-repository-selection', "
                "'ociRepository', 'selection', NULL, NULL, '{}', 'seed', "
                "'scope-seed-key', 'succeeded', 0, 1, 't', 't', 't')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.default', ?, 't', 'op-scope-seed', ?)",
                (scope_repository_uri(self.registry.origin, repository),
                 APPLICATION, status))
            conn.commit()

    def test_queued_selection_for_inactive_repository_fails_preflight(self):
        self.registry.put_tag(
            REPOSITORY, "latest", _manifest_body("inactive"), MEDIA_MANIFEST)
        self._seed_scope_status(REPOSITORY, "inactive")
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{"repository": REPOSITORY, "tags": [], "digests": [],
                         "application": APPLICATION,
                         "followRepositoryTags": True}],
        }
        self._insert_operation(
            "op-inactive-preflight", request, "inactive-preflight")
        op_id = "op-inactive-preflight"
        self.assertEqual(self._run(self._raw_doc(), op_id), 1)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "repository_inactive")
        self.assertEqual(self._counts()["artifacts"], 0)
        with open_connection(self.db_path) as conn:
            observations = conn.execute(
                "SELECT COUNT(*) AS n FROM repository_observations"
            ).fetchone()["n"]
        self.assertEqual(observations, 0)


class Tier0WiringTests(unittest.TestCase):
    """Tier 0 observation is wired into the selection-sync production path.

    The wiring (``Worker._run_tier0_observations``) must run after a
    successful inclusion: ``repository_observations`` / ``tag_observations``
    get rows, ``artifacts.last_seen_at`` is stamped, and the shared presence
    classifier can no longer answer ``unknown`` for a reachable image.  A
    falsifiability control disables the wiring and asserts the end-to-end
    outcome disappears (design §3.2/§3.4, contract-baseline §5.3, §4.13).
    """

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
        self._env = unittest.mock.patch.dict(
            os.environ,
            {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"},
        )
        self._env.start()
        self.addCleanup(self._env.stop)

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

    def _enqueue(self, *, targets: list[dict], key: str = "tier0-key") -> str:
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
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
                        self._raw_doc()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def _run(self, raw: dict, operation_id: str) -> int:
        worker = Worker(self._config(raw))
        return worker.run_once(operation_id=operation_id)

    def _target_entry(self, repository: str, digests: list[str]) -> dict:
        return {"repository": repository, "tags": [], "digests": digests,
                "application": APPLICATION}

    def _canonical(self, repository: str = REPOSITORY) -> str:
        return scope_repository_uri(self.registry.origin, repository)

    def _observation_state(self) -> dict:
        canonical = self._canonical()
        with open_connection(self.db_path) as conn:
            observations = conn.execute(
                "SELECT completeness, baseline_advancing, detail_code "
                "FROM repository_observations WHERE repository_uri = ?",
                (canonical,)).fetchall()
            tags = conn.execute(
                "SELECT tag, digest FROM tag_observations "
                "WHERE repository_uri = ? ORDER BY tag ASC",
                (canonical,)).fetchall()
            artifact = conn.execute(
                "SELECT id, repository_uri, digest_hex, last_seen_at "
                "FROM artifacts WHERE repository_uri = ?", (canonical,)
            ).fetchone()
            presence = artifact_presence(conn, artifact) \
                if artifact is not None else None
            baseline = latest_baseline(conn, canonical)
            repository_state = repository_presence(baseline)
        return {
            "observations": [dict(row) for row in observations],
            "tags": [dict(row) for row in tags],
            "artifact": dict(artifact) if artifact is not None else None,
            "presence": presence,
            "repository_state": repository_state,
        }

    def _batch_admission(self, artifact_id: str) -> dict:
        from crl.artifact_evidence_batch_coordinator import (
            _current_item_admission,
        )
        return _current_item_admission(self.db_path, None, artifact_id)

    def test_successful_selection_runs_tier0_and_stamps_last_seen(self):
        body = _manifest_body("tier0-e2e")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        self.registry.put_tag(REPOSITORY, "latest", body, MEDIA_MANIFEST)
        op_id = self._enqueue(
            targets=[self._target_entry(REPOSITORY, [digest])])
        self.assertEqual(self._run(self._raw_doc(), op_id), 0)
        state = self._observation_state()
        self.assertEqual(len(state["observations"]), 1)
        self.assertEqual(state["observations"][0]["completeness"], "complete")
        self.assertEqual(state["observations"][0]["baseline_advancing"], 1)
        self.assertEqual(state["tags"], [{"tag": "latest", "digest": digest}])
        self.assertIsNotNone(state["artifact"])
        self.assertIsNotNone(state["artifact"]["last_seen_at"])
        self.assertEqual(state["presence"], PRESENT)
        self.assertEqual(state["repository_state"], PRESENT)
        # Regression (requirement 5): the batch presence gate is now
        # satisfiable for a reachable image — no registry_presence_unknown.
        admission = self._batch_admission(state["artifact"]["id"])
        self.assertEqual(admission["status"], "planned")
        self.assertEqual(admission["presence"], PRESENT)

    def test_failed_observation_stays_unknown_and_never_absent(self):
        body = _manifest_body("tier0-neg")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        # The tag is advertised but its manifest cannot be fetched: the
        # observation is partial and must never advance the baseline or
        # produce ``absent``.
        self.registry.advertise_tag(
            REPOSITORY, "dangling", f"sha256:{'f' * 64}")
        op_id = self._enqueue(
            targets=[self._target_entry(REPOSITORY, [digest])])
        self.assertEqual(self._run(self._raw_doc(), op_id), 0)
        state = self._observation_state()
        self.assertEqual(len(state["observations"]), 1)
        self.assertEqual(state["observations"][0]["completeness"], "partial")
        self.assertEqual(state["observations"][0]["baseline_advancing"], 0)
        self.assertEqual(state["tags"], [])
        self.assertIsNone(state["artifact"]["last_seen_at"])
        self.assertEqual(state["presence"], UNKNOWN)
        self.assertEqual(state["repository_state"], UNKNOWN)
        self.assertNotEqual(state["presence"], ABSENT)

    def test_disabling_wiring_removes_the_observation(self):
        body = _manifest_body("tier0-control")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        self.registry.put_tag(REPOSITORY, "latest", body, MEDIA_MANIFEST)
        op_id = self._enqueue(
            targets=[self._target_entry(REPOSITORY, [digest])])
        with unittest.mock.patch.object(
                Worker, "_run_tier0_observations", lambda *a, **k: None):
            self.assertEqual(self._run(self._raw_doc(), op_id), 0)
        state = self._observation_state()
        self.assertEqual(state["observations"], [])
        self.assertEqual(state["tags"], [])
        self.assertIsNone(state["artifact"]["last_seen_at"])
        self.assertEqual(state["presence"], UNKNOWN)

    def test_repeat_selection_over_managed_repo_does_not_reobserve(self):
        # CE-TIER0-DISCRIMINATOR: the pre-INSERT difference is the only
        # discriminator.  A re-run over an already-managed repository leaves
        # the observation set unchanged; the request body never participates.
        body = _manifest_body("disc")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        self.registry.put_tag(REPOSITORY, "latest", body, MEDIA_MANIFEST)
        first = self._enqueue(
            targets=[self._target_entry(REPOSITORY, [digest])], key="disc-1")
        self.assertEqual(self._run(self._raw_doc(), first), 0)
        self.assertEqual(len(self._observation_state()["observations"]), 1)
        second = self._enqueue(
            targets=[self._target_entry(REPOSITORY, [digest])], key="disc-2")
        self.assertEqual(self._run(self._raw_doc(), second), 0)
        self.assertEqual(len(self._observation_state()["observations"]), 1)


class FollowRequestAndImportTests(unittest.TestCase):
    """S0: follow-repository request shape, Worker locator and follow import.

    Covers CE-FOLLOW-ACCEPTED (queue normalization + Worker re-validation and
    the omitted default key), CE-FOLLOW-LOCATOR (synthesized locator), and
    CE-FOLLOW-IMPORT (complete ``tags/list`` enumeration vs fail-closed on any
    incomplete enumeration).
    """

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
        self._env = unittest.mock.patch.dict(
            os.environ,
            {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"},
        )
        self._env.start()
        self.addCleanup(self._env.stop)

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
            }],
            "applications": [{"slug": APPLICATION}, {"slug": "example.com/other"}],
            "targets": [],
            "verification_policies": [],
        }

    def _config(self, raw: dict) -> _V2WorkerConfig:
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _enqueue(self, *, targets: list[dict], key: str) -> str:
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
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
                        self._raw_doc()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def _follow_entry(self, repository: str = REPOSITORY) -> dict:
        return {"repository": repository, "tags": [], "digests": [],
                "application": APPLICATION, "followRepositoryTags": True}

    def _enqueue_follow(self, key: str = "follow-key") -> str:
        return self._enqueue(targets=[self._follow_entry()], key=key)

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
                for table in ("artifacts", "artifact_tags")
            }

    def _tag_bindings(self) -> set[str]:
        with open_connection(self.db_path) as conn:
            return {row["tag"] for row in conn.execute(
                "SELECT tag FROM artifact_tags")}

    # -- CE-FOLLOW-ACCEPTED -------------------------------------------------

    def test_follow_request_is_accepted_and_default_key_omitted(self):
        from crl.operations.queue import normalize_selection_request

        follow = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [self._follow_entry()],
        }
        canonical = normalize_selection_request(follow)
        self.assertTrue(canonical["targets"][0]["followRepositoryTags"])
        self.assertEqual(canonical["targets"][0]["tags"], [])
        self.assertEqual(canonical["targets"][0]["digests"], [])

        explicit = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{"repository": REPOSITORY, "tags": ["stable"],
                         "digests": [], "application": APPLICATION}],
        }
        self.assertNotIn(
            "followRepositoryTags",
            normalize_selection_request(explicit)["targets"][0])
        explicit_false = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{"repository": REPOSITORY, "tags": ["stable"],
                         "digests": [], "application": APPLICATION,
                         "followRepositoryTags": False}],
        }
        self.assertNotIn(
            "followRepositoryTags",
            normalize_selection_request(explicit_false)["targets"][0])

        empty_no_flag = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{"repository": REPOSITORY, "tags": [], "digests": [],
                         "application": APPLICATION}],
        }
        with self.assertRaises(ValueError):
            normalize_selection_request(empty_no_flag)
        follow_with_tags = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{"repository": REPOSITORY, "tags": ["stable"],
                         "digests": [], "application": APPLICATION,
                         "followRepositoryTags": True}],
        }
        with self.assertRaises(ValueError):
            normalize_selection_request(follow_with_tags)

    def test_worker_revalidation_accepts_follow_and_runs(self):
        body = _manifest_body("reval")
        self.registry.put_tag(REPOSITORY, "stable", body, MEDIA_MANIFEST)
        op_id = self._enqueue_follow(key="reval-key")
        self.assertEqual(self._run(self._raw_doc(), op_id), 0)
        self.assertEqual(self._operation(op_id)["status"], "succeeded")

    # -- CE-FOLLOW-LOCATOR --------------------------------------------------

    def test_worker_locator_follow_and_explicit_shapes(self):
        follow_locator = Worker._selection_locator(self._follow_entry())
        self.assertTrue(follow_locator["follow_repository_tags"])
        self.assertEqual(follow_locator["tags"], [])
        self.assertEqual(follow_locator["digests"], [])
        self.assertFalse(follow_locator["include_index_children"])
        self.assertEqual(follow_locator["max_index_children"], 16)

        explicit_locator = Worker._selection_locator({
            "repository": REPOSITORY, "tags": ["stable"], "digests": [],
            "application": APPLICATION})
        self.assertNotIn("follow_repository_tags", explicit_locator)
        self.assertEqual(explicit_locator["tags"], ["stable"])
        self.assertEqual(explicit_locator["digests"], [])
        self.assertFalse(explicit_locator["include_index_children"])
        self.assertEqual(explicit_locator["max_index_children"], 16)

    # -- CE-FOLLOW-IMPORT ---------------------------------------------------

    def test_follow_import_imports_every_current_tag(self):
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("a"), MEDIA_MANIFEST)
        self.registry.put_tag(
            REPOSITORY, "edge", _manifest_body("b"), MEDIA_MANIFEST)
        op_id = self._enqueue_follow()
        self.assertEqual(self._run(self._raw_doc(), op_id), 0)
        self.assertEqual(self._operation(op_id)["status"], "succeeded")
        self.assertEqual(self._tag_bindings(), {"stable", "edge"})
        self.assertGreaterEqual(self._counts()["artifacts"], 2)
        self.assertTrue(any(p.endswith("/tags/list")
                            for p in self.registry.requests))

    def test_follow_import_dangling_tag_fails_closed_without_partial(self):
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("good"), MEDIA_MANIFEST)
        self.registry.advertise_tag(
            REPOSITORY, "dangling", f"sha256:{'f' * 64}")
        op_id = self._enqueue_follow()
        self.assertEqual(self._run(self._raw_doc(), op_id), 1)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "follow_tag_enumeration_incomplete")
        self.assertEqual(self._counts()["artifacts"], 0)
        self.assertEqual(self._counts()["artifact_tags"], 0)

    def test_follow_import_over_limit_fails_closed_without_partial(self):
        for index in range(201):
            self.registry.advertise_tag(REPOSITORY, f"t{index:03d}", None)
        op_id = self._enqueue_follow()
        self.assertEqual(self._run(self._raw_doc(), op_id), 1)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "follow_tag_enumeration_incomplete")
        self.assertEqual(self._counts()["artifacts"], 0)
        self.assertEqual(self._counts()["artifact_tags"], 0)

    # -- B1: pagination completeness by Link --------------------------------

    def test_follow_import_follows_next_link_across_short_pages(self):
        # With a forced 1-tag page size the fake registry paginates via Link.
        # The old len(names) >= 100 heuristic would stop after the first short
        # page and import only one tag; the Link-driven walk imports both.
        self.registry.tags_page_size = 1
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("a"), MEDIA_MANIFEST)
        self.registry.put_tag(
            REPOSITORY, "edge", _manifest_body("b"), MEDIA_MANIFEST)
        op_id = self._enqueue_follow(key="paged-key")
        self.assertEqual(self._run(self._raw_doc(), op_id), 0)
        self.assertEqual(self._operation(op_id)["status"], "succeeded")
        self.assertEqual(self._tag_bindings(), {"stable", "edge"})
        self.assertGreaterEqual(
            sum(1 for path in self.registry.requests
                if path.endswith("/tags/list")), 2)

    def test_follow_import_malformed_next_link_fails_closed(self):
        # A declared but structurally broken rel=next must fail the follow
        # import closed (R1-B1), never silently accept a partial enumeration.
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("m"), MEDIA_MANIFEST)
        self.registry.tags_link_override = 'rel="next"'
        op_id = self._enqueue_follow(key="malformed-link-key")
        self.assertEqual(self._run(self._raw_doc(), op_id), 1)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "follow_tag_enumeration_incomplete")
        self.assertEqual(self._counts()["artifacts"], 0)
        self.assertEqual(self._counts()["artifact_tags"], 0)

    def test_follow_import_colon_rel_next_fails_closed(self):
        # A provider that spells the relation ``rel:next`` still declares a
        # next page.  Treating it as "last page" would import a partial set
        # (pre-review B), so the follow import must fail closed.
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("m"), MEDIA_MANIFEST)
        self.registry.tags_link_override = (
            f'</v2/{REPOSITORY}/tags/list?n=100&last=stable>; rel:next')
        op_id = self._enqueue_follow(key="colon-link-key")
        self.assertEqual(self._run(self._raw_doc(), op_id), 1)
        op = self._operation(op_id)
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "follow_tag_enumeration_incomplete")
        self.assertEqual(self._counts()["artifacts"], 0)
        self.assertEqual(self._counts()["artifact_tags"], 0)

    # -- B2: canonical Repository URI uniqueness ----------------------------

    def _insert_operation(self, op_id: str, request: dict, key: str) -> None:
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

    def _operation_count(self) -> int:
        with open_connection(self.db_path) as conn:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM operations").fetchone()["n"]

    def test_duplicate_repository_different_application_is_rejected(self):
        from crl.operations.queue import normalize_selection_request

        duplicate = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [
                self._follow_entry(),
                {"repository": REPOSITORY, "tags": [], "digests": [],
                 "application": "example.com/other", "followRepositoryTags": True},
            ],
        }
        with self.assertRaises(ValueError):
            normalize_selection_request(duplicate)
        before = self._operation_count()
        with self.assertRaises(ValueError):
            self._enqueue(targets=duplicate["targets"], key="dup-queue-key")
        self.assertEqual(self._operation_count(), before)

    def test_worker_dedupes_duplicate_uri_to_one_scope_and_one_observation(self):
        # Defense in depth: even if a duplicate canonical Repository URI is
        # delivered to the Worker (here by bypassing the re-validation), the
        # scope write and the Tier 0 trigger set are keyed by the canonical
        # URI: exactly one scope row, one observation, first application wins.
        self.registry.put_tag(
            REPOSITORY, "latest", _manifest_body("dup"), MEDIA_MANIFEST)
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [
                self._follow_entry(),
                {"repository": REPOSITORY, "tags": [], "digests": [],
                 "application": "example.com/other", "followRepositoryTags": True},
            ],
        }
        self._insert_operation("op-dup-uri", request, "dup-uri-key")
        with unittest.mock.patch(
                "crl.operations.queue.normalize_selection_request",
                lambda value: value):
            self.assertEqual(self._run(self._raw_doc(), "op-dup-uri"), 0)
        canonical = scope_repository_uri(self.registry.origin, REPOSITORY)
        with open_connection(self.db_path) as conn:
            scope = conn.execute(
                "SELECT repository_uri, application FROM scope_repositories"
            ).fetchall()
            observations = conn.execute(
                "SELECT COUNT(*) AS n FROM repository_observations "
                "WHERE repository_uri = ?", (canonical,)).fetchone()["n"]
        self.assertEqual(len(scope), 1)
        self.assertEqual(scope[0]["application"], APPLICATION)
        self.assertEqual(observations, 1)

    # -- B3: run ledger termination on body-read faults ---------------------

    def _latest_run(self) -> dict | None:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code FROM sync_runs "
                "ORDER BY started_at DESC LIMIT 1").fetchone()
        return dict(row) if row is not None else None

    def test_follow_body_read_timeout_terminates_the_run_ledger(self):
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("t"), MEDIA_MANIFEST)
        self.registry.tags_sleep_seconds = 2.0
        raw = self._raw_doc()
        raw["limits"]["request_timeout_seconds"] = 1
        op_id = self._enqueue_follow(key="timeout-key")
        self.assertEqual(self._run(raw, op_id), 1)
        self.assertEqual(self._operation(op_id)["status"], "failed")
        self.assertEqual(self._counts()["artifacts"], 0)
        run = self._latest_run()
        self.assertIsNotNone(run)
        self.assertEqual(run["status"], "failed")
        self.assertNotEqual(run["status"], "running")
        self.assertIsNotNone(run["error_code"])

    def test_follow_invalid_body_terminates_the_run_ledger(self):
        self.registry.put_tag(
            REPOSITORY, "stable", _manifest_body("i"), MEDIA_MANIFEST)
        self.registry.tags_invalid_body = True
        op_id = self._enqueue_follow(key="invalid-body-key")
        self.assertEqual(self._run(self._raw_doc(), op_id), 1)
        self.assertEqual(self._operation(op_id)["status"], "failed")
        run = self._latest_run()
        self.assertIsNotNone(run)
        self.assertEqual(run["status"], "failed")
        self.assertIsNotNone(run["error_code"])


class GroupedSelectionCounterexampleTests(unittest.TestCase):
    """CE-GROUP-NO-PREFIX-AUTH / CE-APP-RECORRECT / CE-PARTIAL-HONEST.

    The console's prefix grouping never authorizes: the enqueued targets are
    explicit canonical Repository URIs, so a same-prefix repository that
    appears later is not in scope.  Re-confirming one URI with a new
    application updates the single scope row and the derived artifact, and a
    partial observation never produces ``absent``.
    """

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
        self._env = unittest.mock.patch.dict(
            os.environ,
            {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"},
        )
        self._env.start()
        self.addCleanup(self._env.stop)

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
            }],
            "applications": [{"slug": APPLICATION}, {"slug": "default"}],
            "targets": [],
            "verification_policies": [],
        }

    def _config(self, raw: dict) -> _V2WorkerConfig:
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _enqueue(self, targets: list[dict], key: str) -> str:
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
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
                        self._raw_doc()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def _follow_entry(self, repository: str, application: str) -> dict:
        return {"repository": repository, "tags": [], "digests": [],
                "application": application, "followRepositoryTags": True}

    def _run(self, operation_id: str) -> None:
        worker = Worker(self._config(self._raw_doc()))
        self.assertEqual(worker.run_once(operation_id=operation_id), 0)

    def _scope_rows(self) -> list[dict]:
        with open_connection(self.db_path) as conn:
            return [dict(r) for r in conn.execute(
                "SELECT repository_uri, application, adapter_id "
                "FROM scope_repositories ORDER BY repository_uri")]

    def test_ce_group_no_prefix_auth_explicit_uris_only(self):
        for repo in ("team/app", "team/web"):
            body = _manifest_body(repo)
            digest = self.registry.put_manifest(repo, body, MEDIA_MANIFEST)
            self.registry.put_tag(repo, "latest", body, MEDIA_MANIFEST)
            self.assertIsNotNone(digest)
        op_id = self._enqueue(
            [self._follow_entry("team/app", APPLICATION),
             self._follow_entry("team/web", APPLICATION)],
            key="group-no-prefix")
        self._run(op_id)
        rows = self._scope_rows()
        self.assertEqual(
            [row["repository_uri"] for row in rows],
            [scope_repository_uri(self.registry.origin, "team/app"),
             scope_repository_uri(self.registry.origin, "team/web")])
        self.assertTrue(all(row["application"] == APPLICATION
                            for row in rows))
        # A same-prefix repository that was not an explicit target never
        # authorizes: the group/prefix is not an identity.
        with open_connection(self.db_path) as conn:
            self.assertFalse(repository_is_in_scope(
                conn, scope_repository_uri(self.registry.origin,
                                           "team/new")))
        # The prefix itself was never written as a scope row either.
        self.assertFalse(any(
            row["repository_uri"].endswith("/team") for row in rows))

    def test_ce_partial_honest_no_absent_no_baseline(self):
        body = _manifest_body("partial-honest")
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        # A dangling advertised tag makes the post-import Tier 0 observation
        # partial; the explicit digest import itself succeeds.
        self.registry.advertise_tag(
            REPOSITORY, "dangling", f"sha256:{'f' * 64}")
        op_id = self._enqueue(
            [{"repository": REPOSITORY, "tags": [], "digests": [digest],
              "application": APPLICATION}],
            key="partial-honest")
        self._run(op_id)
        canonical = scope_repository_uri(self.registry.origin, REPOSITORY)
        with open_connection(self.db_path) as conn:
            observations = conn.execute(
                "SELECT completeness, baseline_advancing, detail_code "
                "FROM repository_observations WHERE repository_uri = ?",
                (canonical,)).fetchall()
            self.assertTrue(observations)
            self.assertTrue(all(
                row["baseline_advancing"] == 0 for row in observations))
            self.assertTrue(all(
                row["detail_code"] != "authoritative_absent"
                for row in observations))
            self.assertIsNone(latest_baseline(conn, canonical))
        self.assertIsNotNone(digest)


class FakeVerifier:
    """Loopback Verifier returning verified or a fixed 422 rejection."""

    def __init__(self):
        outer = self
        self.status = 200
        self.image_ref_override: str | None = None
        self.calls = 0

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                outer.calls += 1
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {}
                payload = {
                    "status": (
                        "verified" if outer.status == 200 else "rejected"),
                    "imageRef": (
                        outer.image_ref_override
                        if outer.image_ref_override is not None
                        else body.get("imageRef")),
                    "trustPolicyDigest": "sha256:" + "c" * 64,
                    "signatureCount": 1,
                    "attestations": [],
                }
                data = json.dumps(payload).encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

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


SOURCE_URI = "http://gitea.example:3000/admin/target-v3-cicd"
SOURCE_COMMIT = "a" * 40


class SourceLinkWiringTests(unittest.TestCase):
    """Task 1.5: v2 selection discovery writes Link-A source links."""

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
        self.verifier = FakeVerifier()
        self.addCleanup(self.verifier.close)
        self._env = unittest.mock.patch.dict(
            os.environ,
            {
                "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1",
                "CRL_VERIFIER_TOKEN": "test-verifier-token",
            },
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
                "id": "gitea.default",
                "implementation": "builtin.gitea.v1",
                "api_origin": "http://gitea.example:3000",
                "ui_origin": "http://gitea.example:3000",
                "credential": {"type": "none"},
            }],
            "applications": [{"slug": APPLICATION}],
            "targets": [],
            "verification_policies": [],
            "operations": {
                "verifier": {
                    "verifier_url": self.verifier.origin,
                    "timeout_seconds": 5,
                },
            },
        }

    def _config(self, raw: dict) -> _V2WorkerConfig:
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _enqueue(self, digest: str, key: str) -> str:
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{
                "repository": REPOSITORY,
                "tags": [],
                "digests": [digest],
                "application": APPLICATION,
            }],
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
                        self._raw_doc()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def _run(self, operation_id: str) -> int:
        worker = Worker(self._config(self._raw_doc()))
        return worker.run_once(operation_id=operation_id)

    def _seed_source(self, commit: str = SOURCE_COMMIT) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO applications "
                "(id, slug, display_name, created_at) VALUES "
                "('app-source', 'source-app', 'Source App', 't')")
            conn.execute(
                "INSERT INTO repositories "
                "(id, application_id, canonical_uri, provider, web_url) "
                "VALUES ('repo-source', 'app-source', ?, 'gitea', ?)",
                (SOURCE_URI, SOURCE_URI))
            conn.execute(
                "INSERT INTO source_revisions "
                "(id, repository_id, commit_sha, ref, committed_at) "
                "VALUES (?, 'repo-source', ?, 'main', 't')",
                (f"rev-{commit[:12]}", commit))
            conn.commit()

    def _seed_scope(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) VALUES "
                "('op-scl-scope-seed', 'sync-repository-selection', "
                "'ociRepository', 'selection', NULL, NULL, '{}', 'seed', "
                "'scl-scope-seed-key', 'succeeded', 0, 1, 't', 't', 't')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.default', ?, 't', 'op-scl-scope-seed', "
                "'active')",
                (scope_repository_uri(self.registry.origin, REPOSITORY),
                 APPLICATION))
            conn.commit()

    def _slsa_envelope(
        self, source_uri: str, commit: str, digest_hex: str,
    ) -> bytes:
        authority = self.registry.origin.split("://", 1)[1]
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": f"{authority}/{REPOSITORY}",
                "digest": {"sha256": digest_hex},
            }],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://cyberresilience.local/buildtypes/"
                                 "docker-buildx/v1",
                    "externalParameters": {},
                    "internalParameters": {},
                    "resolvedDependencies": [{
                        "uri": source_uri,
                        "digest": {"gitCommit": commit},
                    }],
                },
                "runDetails": {
                    "builder": {"id": "crl/test"},
                    "metadata": {"invocationId": "run-1/1"},
                },
            },
        }
        payload = base64.b64encode(
            json.dumps(statement).encode()).decode()
        return json.dumps({
            "payloadType": "application/vnd.in-toto+json",
            "payload": payload,
            "signatures": [{"sig": "AA==", "keyid": "test"}],
        }).encode()

    def _add_slsa_referrer(
        self, digest_hex: str, source_uri: str, commit: str,
    ) -> None:
        envelope = self._slsa_envelope(source_uri, commit, digest_hex)
        dsse_digest = self.registry.put_manifest(
            REPOSITORY, envelope,
            "application/vnd.dsse.envelope.v1+json")
        index = {
            "schemaVersion": 2,
            "mediaType": MEDIA_INDEX,
            "manifests": [{
                "mediaType": "application/vnd.dsse.envelope.v1+json",
                "digest": dsse_digest,
                "size": len(envelope),
                "annotations": {
                    "dev.sigstore.bundle.predicateType":
                        "https://slsa.dev/provenance/v1",
                },
            }],
        }
        self.registry.referrers[digest_hex] = json.dumps(index).encode()

    def _links(self) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM source_artifact_links").fetchall()
        return [dict(row) for row in rows]

    def _dq_codes(self) -> set[str]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT issue_code FROM data_quality_issues").fetchall()
        return {row["issue_code"] for row in rows}

    # -- success ------------------------------------------------------------

    def test_selection_writes_unverified_slsa_link(self):
        body = _manifest_body("source-link")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(
            digest[7:], SOURCE_URI, SOURCE_COMMIT)
        self._seed_source()
        self._seed_scope()

        op_id = self._enqueue(digest, "scl-verified")
        self.assertEqual(self._run(op_id), 0)

        links = self._links()
        self.assertEqual(len(links), 1)
        link = links[0]
        self.assertEqual(link["source_repository_uri"], SOURCE_URI)
        self.assertEqual(link["commit_sha"], SOURCE_COMMIT)
        self.assertEqual(link["artifact_repository_uri"],
                         scope_repository_uri(
                             self.registry.origin, REPOSITORY))
        self.assertEqual(link["digest_hex"], digest[7:])
        self.assertEqual(link["link_source"], "slsa-provenance")
        self.assertEqual(link["link_status"], "not_verified")
        self.assertIsNone(link["link_reason"])
        self.assertIsNone(link["verification_record_id"])
        self.assertIsNone(link["build_run_id"])
        self.assertEqual(link["source_revision_id"],
                         f"rev-{SOURCE_COMMIT[:12]}")
        self.assertEqual(self.verifier.calls, 0)
        with open_connection(self.db_path) as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM verification_records"
                             ).fetchone()[0], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM build_runs"
                             ).fetchone()[0], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM build_artifacts"
                             ).fetchone()[0], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM artifact_origin_paths "
                             "WHERE path_type = 'platform-built'"
                             ).fetchone()[0], 0)

    def test_repeat_selection_keeps_one_link(self):
        body = _manifest_body("source-link-idem")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(
            digest[7:], SOURCE_URI, SOURCE_COMMIT)
        self._seed_source()
        self._seed_scope()

        self.assertEqual(
            self._run(self._enqueue(digest, "scl-idem-1")), 0)
        self.assertEqual(
            self._run(self._enqueue(digest, "scl-idem-2")), 0)
        self.assertEqual(len(self._links()), 1)
        self.assertEqual(self._links()[0]["link_status"], "not_verified")
        self.assertEqual(self.verifier.calls, 0)

    # -- failures -----------------------------------------------------------

    def test_unconfigured_origin_writes_no_link(self):
        body = _manifest_body("source-link-evil")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(
            digest[7:], "http://evil.example:3000/admin/target-v3-cicd",
            SOURCE_COMMIT)
        self._seed_source()
        self._seed_scope()

        self.assertEqual(
            self._run(self._enqueue(digest, "scl-evil")), 0)
        self.assertEqual(self._links(), [])
        self.assertIn("invalid_source_uri", self._dq_codes())

    def test_old_gitea_origin_is_not_equivalent(self):
        body = _manifest_body("source-link-old-origin")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(
            digest[7:], "http://gitea:3000/admin/target-v3-cicd",
            SOURCE_COMMIT)
        self._seed_source()
        self._seed_scope()

        self.assertEqual(
            self._run(self._enqueue(digest, "scl-old-origin")), 0)
        self.assertEqual(self._links(), [])
        self.assertIn("invalid_source_uri", self._dq_codes())

    def test_missing_commit_is_not_verified(self):
        body = _manifest_body("source-link-missing-commit")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        missing_commit = "b" * 40
        self._add_slsa_referrer(
            digest[7:], SOURCE_URI, missing_commit)
        self._seed_source(SOURCE_COMMIT)
        self._seed_scope()

        self.assertEqual(
            self._run(self._enqueue(digest, "scl-missing-commit")), 0)
        links = self._links()
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["link_status"], "not_verified")
        self.assertEqual(
            links[0]["link_reason"], "unresolvable_source_commit")
        self.assertNotIn(
            "slsa-provenance:verified",
            {f"{l['link_source']}:{l['link_status']}" for l in links})

    def test_configured_verifier_rejection_is_never_called(self):
        body = _manifest_body("source-link-rejected")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(
            digest[7:], SOURCE_URI, SOURCE_COMMIT)
        self._seed_source()
        self._seed_scope()
        self.verifier.status = 422

        self.assertEqual(
            self._run(self._enqueue(digest, "scl-verifier-rejected")), 0)
        links = self._links()
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["link_status"], "not_verified")
        self.assertIsNone(links[0]["link_reason"])
        self.assertEqual(self.verifier.calls, 0)
        with open_connection(self.db_path) as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM verification_records"
                             ).fetchone()[0], 0)

    def test_configured_verifier_identity_mismatch_is_never_written(self):
        body = _manifest_body("source-link-mismatch")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(
            digest[7:], SOURCE_URI, SOURCE_COMMIT)
        self._seed_source()
        self._seed_scope()
        self.verifier.image_ref_override = (
            f"harbor.example:5080/other/app@sha256:{'d' * 64}")

        self.assertEqual(
            self._run(self._enqueue(digest, "scl-verifier-mismatch")), 0)
        links = self._links()
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["link_status"], "not_verified")
        self.assertNotIn(
            "slsa-provenance:verified",
            {f"{l['link_source']}:{l['link_status']}" for l in links})
        self.assertEqual(self.verifier.calls, 0)
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM verification_records").fetchone()
        self.assertEqual(row["n"], 0)


if __name__ == "__main__":
    unittest.main()
