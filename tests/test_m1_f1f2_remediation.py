"""M1 verification findings F1 + F2 — bounded remediation regressions.

F1 (registry presence read-only projection): the artifact list and detail
projections must derive ``registryPresence`` from the authoritative Tier 0
baseline (``repository_observations`` where ``baseline_advancing = 1``) via
``crl.registry_presence.repository_last_sync_start`` — the same model the batch
planner uses — and never from a legacy Harbor ``sync_runs`` row or a substring
match.  Covered: present / unknown / absent per Repository, plus a resident
assertion that ``collector='oci'`` (and a substring-prone ``collector='harbor'``)
``sync_runs`` row cannot change the conclusion.

F2 (batch item completion status): when the item's own sbom/scan/attest steps
have succeeded and a plan recompute reports the item's CRL gaps as
``already_satisfied``, the pending ``verify-artifact`` step must converge to
``already_satisfied`` (never ``skipped`` / ``artifact_not_present``) and the item
must be reported ``succeeded``.  An authoritative absent target must still be
``skipped`` / ``artifact_not_present``.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
from typing import Any

from crl import artifact_evidence_batch_coordinator as coord
from crl import database
from crl.api import _V2ReadOnlyConfig
from crl.config_v2 import validate_and_build_config_v2
from crl.shared import stable_id
from crl.worker import _V2WorkerConfig

_URI_PRESENT = "oci://127.0.0.1:5999/team/present"
_URI_UNKNOWN = "oci://127.0.0.1:5999/team/unknown"
_URI_ABSENT = "oci://127.0.0.1:5999/team/absent"
_URI_AUTH_ABSENT = "oci://127.0.0.1:5999/team/auth-absent"
_URI_EQUAL = "oci://127.0.0.1:5999/team/equal"

_ENV_KEYS = (
    "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
    "CRL_ADMIN_TOKEN",
    "CRL_VERIFIER_TOKEN",
    "CRL_SIGNER_TOKEN",
    "TRIVY_SERVER_TOKEN",
)


def _env(**values):
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in _ENV_KEYS:
        if key not in values:
            os.environ.pop(key, None)
    return patcher


def _raw_doc(operations: dict | None = None) -> dict:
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


def _seed_artifact(
    conn: Any, uri: str, digest_hex: str, last_seen_at: str,
) -> str:
    artifact_id = stable_id("art", f"{uri}|{digest_hex}")
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
        "digest_hex, artifact_kind, last_seen_at) VALUES (?, ?, 'sha256', ?, "
        "'ociImage', ?)",
        (artifact_id, uri, digest_hex, last_seen_at),
    )
    return artifact_id


def _seed_baseline(
    conn: Any, uri: str, observed_at: str, detail_code: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO repository_observations (id, repository_uri, adapter_id, "
        "observed_at, completeness, baseline_advancing, detail_code, "
        "source_operation_id) VALUES (?, ?, 'oci.default', ?, 'complete', 1, "
        "?, NULL)",
        (stable_id("rob", f"{uri}|{observed_at}|{detail_code or ''}"), uri,
         observed_at, detail_code),
    )


def _seed_sync_run(
    conn: Any, collector: str, target_key: str, started_at: str,
) -> None:
    conn.execute(
        "INSERT INTO sync_runs (id, collector, target_key, status, started_at) "
        "VALUES (?, ?, ?, 'succeeded', ?)",
        (stable_id("sync", f"{collector}|{target_key}"), collector, target_key,
         started_at),
    )


def _seed_f1(conn: Any) -> None:
    # (a) authoritative baseline at 00:00:02, object last seen at 00:00:03.
    _seed_artifact(conn, _URI_PRESENT, "a" * 64, "2026-01-01T00:00:03+00:00")
    _seed_baseline(conn, _URI_PRESENT, "2026-01-01T00:00:02+00:00")
    # Legacy rows that must NOT decide the result: an ``oci`` collector row and
    # a substring-prone ``harbor:managed:`` row, both with a late started_at
    # that would flip ``present`` to ``absent`` if a ``sync_runs`` lookup were
    # still used.
    _seed_sync_run(
        conn, "oci", f"oci:managed:{_URI_PRESENT}",
        "2026-01-01T00:00:09+00:00")
    _seed_sync_run(
        conn, "harbor", f"harbor:managed:{_URI_PRESENT}",
        "2026-01-01T00:00:09+00:00")
    # (b) no baseline at all -> unknown.
    _seed_artifact(conn, _URI_UNKNOWN, "b" * 64, "2026-01-01T00:00:03+00:00")
    # (c) object last seen before the authoritative baseline -> absent.
    _seed_artifact(conn, _URI_ABSENT, "c" * 64, "2026-01-01T00:00:01+00:00")
    _seed_baseline(conn, _URI_ABSENT, "2026-01-01T00:00:02+00:00")
    # (d) authoritative absent baseline, object last seen AFTER it: the
    # affirmative absence must override the timing rule -> absent.
    _seed_artifact(
        conn, _URI_AUTH_ABSENT, "d" * 64, "2026-01-01T00:00:03+00:00")
    _seed_baseline(
        conn, _URI_AUTH_ABSENT, "2026-01-01T00:00:02+00:00",
        detail_code="authoritative_absent")
    # (e) object last seen exactly at the baseline time -> present.
    _seed_artifact(conn, _URI_EQUAL, "e" * 64, "2026-01-01T00:00:02+00:00")
    _seed_baseline(conn, _URI_EQUAL, "2026-01-01T00:00:02+00:00")


class _ApiHarness:
    """A live loopback API server over a freshly seeded database."""

    def __init__(self, test: unittest.TestCase, seed) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self._tmp.cleanup)
        data_dir = os.path.join(self._tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        doc = validate_and_build_config_v2(_raw_doc())
        patcher = _env()
        try:
            self.config = _V2ReadOnlyConfig(
                doc, data_dir=data_dir, listen_host="127.0.0.1",
                listen_port=0)
        finally:
            patcher.stop()
        self.db_path = self.config.db_path
        conn = database.connect(self.db_path)
        database.migrate(conn)
        seed(conn)
        conn.commit()
        conn.close()
        from crl.api import _load_static_files, create_server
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

    def get(self, path: str) -> tuple[int, Any]:
        client = http.client.HTTPConnection(self.host, self.port, timeout=5)
        client.request("GET", path)
        resp = client.getresponse()
        data = resp.read()
        client.close()
        parsed = json.loads(data) if data else None
        return resp.status, parsed


class ArtifactRegistryPresenceProjectionTests(unittest.TestCase):
    """F1: both read-only projections use the Tier 0 baseline model."""

    def _harness(self) -> _ApiHarness:
        harness = _ApiHarness(self, _seed_f1)
        self.addCleanup(harness.close)
        return harness

    def _presence_by_uri(self, artifacts: list[dict]) -> dict[str, str]:
        return {a["repositoryUri"]: a["registryPresence"] for a in artifacts}

    def test_list_presence_present_unknown_absent(self):
        harness = self._harness()
        status, body = harness.get("/api/v1/artifacts")
        self.assertEqual(status, 200)
        presence = self._presence_by_uri(body["artifacts"])
        self.assertEqual(presence[_URI_PRESENT], "present")
        self.assertEqual(presence[_URI_UNKNOWN], "unknown")
        self.assertEqual(presence[_URI_ABSENT], "absent")

    def test_list_presence_ignores_sync_runs_rows(self):
        """The conclusion is derived from observations, not ``sync_runs``.

        Both a late ``collector='oci'`` row and a substring-prone late
        ``collector='harbor'`` row are present; the artifact is still
        ``present`` because its authoritative baseline is at/ before
        ``last_seen_at``.
        """
        harness = self._harness()
        status, body = harness.get("/api/v1/artifacts")
        self.assertEqual(status, 200)
        presence = self._presence_by_uri(body["artifacts"])
        self.assertEqual(presence[_URI_PRESENT], "present")

    def test_detail_presence_present_unknown_absent(self):
        harness = self._harness()
        for uri, digest_hex, expected in (
            (_URI_PRESENT, "a" * 64, "present"),
            (_URI_UNKNOWN, "b" * 64, "unknown"),
            (_URI_ABSENT, "c" * 64, "absent"),
        ):
            with self.subTest(repository=uri):
                artifact_id = stable_id("art", f"{uri}|{digest_hex}")
                status, body = harness.get(f"/api/v1/artifacts/{artifact_id}")
                self.assertEqual(status, 200)
                self.assertEqual(
                    body["artifact"]["registryPresence"], expected)

    def test_detail_presence_ignores_sync_runs_rows(self):
        harness = self._harness()
        artifact_id = stable_id("art", f"{_URI_PRESENT}|{'a' * 64}")
        status, body = harness.get(f"/api/v1/artifacts/{artifact_id}")
        self.assertEqual(status, 200)
        self.assertEqual(body["artifact"]["registryPresence"], "present")

    def test_list_authoritative_absent_is_absent(self):
        """F01: an affirmative ``authoritative_absent`` overrides the time rule."""
        harness = self._harness()
        status, body = harness.get("/api/v1/artifacts")
        self.assertEqual(status, 200)
        presence = self._presence_by_uri(body["artifacts"])
        self.assertEqual(presence[_URI_AUTH_ABSENT], "absent")

    def test_detail_authoritative_absent_is_absent(self):
        harness = self._harness()
        artifact_id = stable_id("art", f"{_URI_AUTH_ABSENT}|{'d' * 64}")
        status, body = harness.get(f"/api/v1/artifacts/{artifact_id}")
        self.assertEqual(status, 200)
        self.assertEqual(body["artifact"]["registryPresence"], "absent")

    def test_list_equal_timestamp_is_present(self):
        """last_seen_at == baseline.observed_at -> present (>= boundary)."""
        harness = self._harness()
        status, body = harness.get("/api/v1/artifacts")
        self.assertEqual(status, 200)
        presence = self._presence_by_uri(body["artifacts"])
        self.assertEqual(presence[_URI_EQUAL], "present")

    def test_detail_equal_timestamp_is_present(self):
        harness = self._harness()
        artifact_id = stable_id("art", f"{_URI_EQUAL}|{'e' * 64}")
        status, body = harness.get(f"/api/v1/artifacts/{artifact_id}")
        self.assertEqual(status, 200)
        self.assertEqual(body["artifact"]["registryPresence"], "present")


# ---------------------------------------------------------------------------
# F2 — batch item completion status
# ---------------------------------------------------------------------------

_ITEM_STEPS = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
)


def _worker_config(data_dir: str) -> _V2WorkerConfig:
    doc = validate_and_build_config_v2(_raw_doc({
        "allowed_operation_types": ["complete-artifact-evidence-batch"],
        "artifact_evidence_batches": {"enabled": True},
    }))
    patcher = _env()
    try:
        return _V2WorkerConfig(
            doc, data_dir=data_dir, admin_token="",
            raw_config_sha256="a" * 64, raw_document={})
    finally:
        patcher.stop()


def _seed_batch_item(
    db_path: str, uri: str, digest_hex: str, step_statuses: dict[str, str],
) -> tuple[str, str, str]:
    """Seed one running batch + item + steps; returns (batch, item, artifact)."""
    batch_id = "aeb-" + "1" * 64
    parent_id = stable_id("op", f"{batch_id}|parent")
    artifact_id = stable_id("art", f"{uri}|{digest_hex}")
    item_id = stable_id("aebi", f"{batch_id}|{artifact_id}")
    conn = database.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, max_attempts, created_at, "
            "queued_at, updated_at) VALUES (?, "
            "'complete-artifact-evidence-batch', 'artifactSelection', ?, ?, "
            "NULL, '{}', 'test', 'parent-key', 'running', 1, 1, "
            "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:00+00:00')",
            (parent_id, f"crl://artifact-evidence-batches/{batch_id}",
             "sha256:" + digest_hex),
        )
        conn.execute(
            "INSERT INTO artifact_evidence_batches (id, parent_operation_id, "
            "mode, status, plan_digest, request_sha256, idempotency_key, "
            "selected_count, total_count, succeeded_count, partial_count, "
            "running_count, queued_count, skipped_count, blocked_count, "
            "failed_count, cancelled_count, created_at) VALUES (?, ?, "
            "'fill-gaps', 'running', ?, ?, 'bkey', 1, 1, "
            "0,0,0,0,0,0,0,0, '2026-01-01T00:00:00+00:00')",
            (batch_id, parent_id, "sha256:" + "c" * 64, "d" * 64),
        )
        conn.execute(
            "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
            "digest_hex, artifact_kind, last_seen_at) VALUES (?, ?, 'sha256', "
            "?, 'ociImage', '2026-01-01T00:00:03+00:00')",
            (artifact_id, uri, digest_hex),
        )
        conn.execute(
            "INSERT INTO repository_observations (id, repository_uri, "
            "adapter_id, observed_at, completeness, baseline_advancing, "
            "detail_code, source_operation_id) VALUES (?, ?, 'oci.default', "
            "'2026-01-01T00:00:02+00:00', 'complete', 1, NULL, NULL)",
            (stable_id("rob", uri), uri),
        )
        conn.execute(
            "INSERT INTO artifact_evidence_batch_items (id, batch_id, "
            "sequence, artifact_id, repository_uri, digest, registry_presence, "
            "status, created_at) VALUES (?, ?, 1, ?, ?, ?, 'present', "
            "'running', '2026-01-01T00:00:00+00:00')",
            (item_id, batch_id, artifact_id, uri, "sha256:" + digest_hex),
        )
        for sequence, operation_type in enumerate(_ITEM_STEPS, start=1):
            conn.execute(
                "INSERT INTO artifact_evidence_batch_steps (id, "
                "batch_item_id, sequence, operation_type, observation_group, status, "
                "operation_source, created_at) VALUES (?, ?, ?, ?, ?, ?, "
                "'created', '2026-01-01T00:00:00+00:00')",
                (stable_id("aebs", f"{item_id}|{sequence}"), item_id,
                 sequence, operation_type,
                 "sbom" if operation_type == "attest-crl-observation" else "",
                 step_statuses[operation_type]),
            )
        conn.commit()
    finally:
        conn.close()
    return batch_id, item_id, artifact_id


def _mock_plan(
    artifact_id: str, uri: str, digest_hex: str, item_status: str,
    reason: str,
) -> dict:
    return {
        "items": [{
            "artifactId": artifact_id,
            "repositoryUri": uri,
            "digest": "sha256:" + digest_hex,
            "itemStatus": item_status,
            "reasonCode": reason,
            "steps": [
                {"action": action, "status": "already_satisfied",
                 "observationGroup": "sbom" if action == "attest-crl-observation" else ""}
                for action in _ITEM_STEPS
            ],
        }],
    }


def _mock_plan_multi(entries: list[tuple]) -> dict:
    """entries: list of (artifact_id, uri, digest_hex, item_status, reason)."""
    items = []
    for artifact_id, uri, digest_hex, item_status, reason in entries:
        steps = _ITEM_STEPS if reason != "artifact_not_present" else ()
        items.append({
            "artifactId": artifact_id,
            "repositoryUri": uri,
            "digest": "sha256:" + digest_hex,
            "itemStatus": item_status,
            "reasonCode": reason,
            "steps": [{"action": a, "status": "already_satisfied",
                 "observationGroup": "sbom" if a == "attest-crl-observation" else ""}
                      for a in steps],
        })
    return {"items": items}


def _seed_batch_multi(
    db_path: str, items: list[tuple],
) -> tuple[str, list[tuple[str, str]]]:
    """Seed one running batch with several items.

    ``items`` is a list of ``(uri, digest_hex, step_statuses, bound_running)``
    where ``bound_running`` is the operation type bound to a running child
    Operation (or None).  Returns ``(batch_id, [(item_id, artifact_id), ...])``
    in sequence order.
    """
    batch_id = "aeb-" + "2" * 64
    parent_id = stable_id("op", f"{batch_id}|parent")
    conn = database.connect(db_path)
    seeded: list[tuple[str, str]] = []
    try:
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, max_attempts, created_at, "
            "queued_at, updated_at) VALUES (?, "
            "'complete-artifact-evidence-batch', 'artifactSelection', ?, ?, "
            "NULL, '{}', 'test', 'parent-key-multi', 'running', 1, 1, "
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
            "failed_count, cancelled_count, created_at) VALUES (?, ?, "
            "'fill-gaps', 'running', ?, ?, 'bkey-multi', ?, ?, "
            "0,0,0,0,0,0,0,0, '2026-01-01T00:00:00+00:00')",
            (batch_id, parent_id, "sha256:" + "c" * 64, "d" * 64,
             len(items), len(items)),
        )
        for sequence, (uri, digest_hex, statuses, bound_running) in enumerate(
                items, start=1):
            artifact_id = stable_id("art", f"{uri}|{digest_hex}")
            item_id = stable_id("aebi", f"{batch_id}|{artifact_id}")
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind, last_seen_at) VALUES (?, ?, "
                "'sha256', ?, 'ociImage', '2026-01-01T00:00:03+00:00')",
                (artifact_id, uri, digest_hex),
            )
            conn.execute(
                "INSERT INTO repository_observations (id, repository_uri, "
                "adapter_id, observed_at, completeness, baseline_advancing, "
                "detail_code, source_operation_id) VALUES (?, ?, 'oci.default', "
                "'2026-01-01T00:00:02+00:00', 'complete', 1, NULL, NULL)",
                (stable_id("rob", f"{uri}|multi"), uri),
            )
            conn.execute(
                "INSERT INTO artifact_evidence_batch_items (id, batch_id, "
                "sequence, artifact_id, repository_uri, digest, "
                "registry_presence, status, created_at) VALUES (?, ?, ?, ?, ?, "
                "?, 'present', 'running', '2026-01-01T00:00:00+00:00')",
                (item_id, batch_id, sequence, artifact_id, uri,
                 "sha256:" + digest_hex),
            )
            for step_seq, operation_type in enumerate(_ITEM_STEPS, start=1):
                operation_id = None
                if bound_running == operation_type:
                    operation_id = stable_id(
                        "op", f"{batch_id}|{artifact_id}|{operation_type}")
                    conn.execute(
                        "INSERT INTO operations (id, operation_type, "
                        "target_kind, target_uri, target_digest, target_id, "
                        "request_json, requested_by, idempotency_key, status, "
                        "attempt_count, max_attempts, created_at, queued_at, "
                        "updated_at) VALUES (?, ?, 'ociArtifact', ?, ?, ?, "
                        "'{}', 'test', ?, 'running', 1, 1, "
                        "'2026-01-01T00:00:00+00:00', "
                        "'2026-01-01T00:00:00+00:00', "
                        "'2026-01-01T00:00:00+00:00')",
                        (operation_id, operation_type, uri,
                         "sha256:" + digest_hex, artifact_id,
                         f"child-key-{operation_id}"),
                    )
                conn.execute(
                    "INSERT INTO artifact_evidence_batch_steps (id, "
                    "batch_item_id, sequence, operation_type, observation_group, status, "
                    "operation_id, operation_source, created_at) VALUES "
                    "(?, ?, ?, ?, ?, ?, ?, 'created', "
                    "'2026-01-01T00:00:00+00:00')",
                    (stable_id("aebs", f"{item_id}|{step_seq}"), item_id,
                     step_seq, operation_type,
                     "sbom" if operation_type == "attest-crl-observation" else "",
                     statuses[operation_type],
                     operation_id),
                )
            seeded.append((item_id, artifact_id))
        conn.commit()
    finally:
        conn.close()
    return batch_id, seeded


class BatchItemCompletionStatusTests(unittest.TestCase):
    """F2: an executed item is not downgraded by a plan recompute."""

    def _seeded(self, uri: str, digest_hex: str, step_statuses: dict) -> tuple:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        db_path = os.path.join(data_dir, "crl.db")
        conn = database.connect(db_path)
        database.migrate(conn)
        conn.close()
        batch_id, item_id, artifact_id = _seed_batch_item(
            db_path, uri, digest_hex, step_statuses)
        config = _worker_config(data_dir)
        return db_path, config, batch_id, item_id, artifact_id

    def _step(self, db_path: str, item_id: str, operation_type: str) -> dict:
        conn = database.connect(db_path)
        try:
            row = conn.execute(
                "SELECT status, reason_code FROM artifact_evidence_batch_steps "
                "WHERE batch_item_id = ? AND operation_type = ?",
                (item_id, operation_type),
            ).fetchone()
            return dict(row)
        finally:
            conn.close()

    def _item(self, db_path: str, item_id: str) -> dict:
        conn = database.connect(db_path)
        try:
            row = conn.execute(
                "SELECT status, reason_code FROM artifact_evidence_batch_items "
                "WHERE id = ?", (item_id,)).fetchone()
            return dict(row)
        finally:
            conn.close()

    def _all_steps(self, db_path: str, item_id: str) -> list[dict]:
        conn = database.connect(db_path)
        try:
            rows = conn.execute(
                "SELECT operation_type, status, reason_code "
                "FROM artifact_evidence_batch_steps WHERE batch_item_id = ?",
                (item_id,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def test_completed_item_is_succeeded_not_skipped(self):
        """sbom/scan/attest succeeded + plan recompute already_satisfied."""
        uri = "oci://127.0.0.1:5999/team/completed"
        digest_hex = "e" * 64
        statuses = dict.fromkeys(_ITEM_STEPS, "succeeded")
        statuses["attest-crl-observation"] = "waiting_dependency"
        db_path, config, batch_id, item_id, artifact_id = self._seeded(
            uri, digest_hex, statuses)
        plan = _mock_plan(
            artifact_id, uri, digest_hex, "skipped", "already_satisfied")
        with unittest.mock.patch.object(
                coord, "_plan_for_batch", lambda *a, **k: (plan, None)):
            coord.coordinator_tick(db_path, config, os.path.join(
                os.path.dirname(db_path), "objects"))

        item = self._item(db_path, item_id)
        self.assertEqual(item["status"], "succeeded")
        attest = self._step(db_path, item_id, "attest-crl-observation")
        self.assertEqual(attest["status"], "already_satisfied")
        self.assertEqual(attest["reason_code"], "already_satisfied")
        self.assertNotEqual(attest["reason_code"], "artifact_not_present")
        for operation_type in _ITEM_STEPS[:-1]:
            step = self._step(db_path, item_id, operation_type)
            self.assertEqual(step["status"], "succeeded")

    def test_absent_item_still_skipped_artifact_not_present(self):
        """An authoritative absent target keeps skipped/artifact_not_present."""
        uri = "oci://127.0.0.1:5999/team/absent-item"
        digest_hex = "f" * 64
        statuses = dict.fromkeys(_ITEM_STEPS, "planned")
        db_path, config, batch_id, item_id, artifact_id = self._seeded(
            uri, digest_hex, statuses)
        plan = _mock_plan(
            artifact_id, uri, digest_hex, "skipped", "artifact_not_present")
        with unittest.mock.patch.object(
                coord, "_plan_for_batch", lambda *a, **k: (plan, None)):
            coord.coordinator_tick(db_path, config, os.path.join(
                os.path.dirname(db_path), "objects"))

        item = self._item(db_path, item_id)
        self.assertEqual(item["status"], "skipped")
        attest = self._step(db_path, item_id, "attest-crl-observation")
        self.assertEqual(attest["status"], "skipped")
        self.assertEqual(attest["reason_code"], "artifact_not_present")

    def _seeded_multi(self, items: list[tuple]) -> tuple:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        db_path = os.path.join(data_dir, "crl.db")
        conn = database.connect(db_path)
        database.migrate(conn)
        conn.close()
        batch_id, seeded = _seed_batch_multi(db_path, items)
        config = _worker_config(data_dir)
        return db_path, config, batch_id, seeded

    def _run_tick(self, db_path: str, config: Any, plan: dict) -> None:
        with unittest.mock.patch.object(
                coord, "_plan_for_batch", lambda *a, **k: (plan, None)):
            coord.coordinator_tick(db_path, config, os.path.join(
                os.path.dirname(db_path), "objects"))

    def _batch(self, db_path: str, batch_id: str) -> dict:
        conn = database.connect(db_path)
        try:
            row = conn.execute(
                "SELECT total_count, succeeded_count, skipped_count, "
                "running_count, failed_count FROM artifact_evidence_batches "
                "WHERE id = ?", (batch_id,)).fetchone()
            return dict(row)
        finally:
            conn.close()

    def test_missing_plan_item_converges_blocked(self):
        """F02: a missing plan item converges blocked, never a crash."""
        uri = "oci://127.0.0.1:5999/team/drift"
        digest_hex = "9" * 64
        statuses = dict.fromkeys(_ITEM_STEPS, "planned")
        db_path, config, _batch_id, seeded = self._seeded_multi(
            [(uri, digest_hex, statuses, None)])
        item_id, _artifact_id = seeded[0]
        self._run_tick(db_path, config, {"items": []})

        item = self._item(db_path, item_id)
        self.assertEqual(item["status"], "blocked")
        self.assertEqual(item["reason_code"], "batch_materialization_drift")
        for operation_type in _ITEM_STEPS:
            step = self._step(db_path, item_id, operation_type)
            self.assertEqual(step["status"], "blocked")

    def test_identity_changed_converges_blocked(self):
        """F02: an identity-drift item converges blocked with its stable code."""
        uri = "oci://127.0.0.1:5999/team/identity"
        digest_hex = "8" * 64
        statuses = dict.fromkeys(_ITEM_STEPS, "planned")
        db_path, config, _batch_id, seeded = self._seeded_multi(
            [(uri, digest_hex, statuses, None)])
        item_id, artifact_id = seeded[0]
        plan = _mock_plan_multi([
            (artifact_id, uri, "7" * 64, "planned", None)])
        self._run_tick(db_path, config, plan)

        item = self._item(db_path, item_id)
        self.assertEqual(item["status"], "blocked")
        self.assertEqual(item["reason_code"], "artifact_identity_changed")

    def test_bound_running_step_keeps_item_running(self):
        """A bound running child keeps the item (and step) running."""
        uri = "oci://127.0.0.1:5999/team/running"
        digest_hex = "1" * 64
        statuses = {
            "generate-artifact-sbom": "succeeded",
            "scan-artifact-vulnerabilities": "succeeded",
            "attest-crl-observation": "running",
        }
        db_path, config, _batch_id, seeded = self._seeded_multi(
            [(uri, digest_hex, statuses, "attest-crl-observation")])
        item_id, artifact_id = seeded[0]
        plan = _mock_plan_multi([
            (artifact_id, uri, digest_hex, "skipped", "already_satisfied")])
        self._run_tick(db_path, config, plan)

        self.assertEqual(self._item(db_path, item_id)["status"], "running")
        self.assertEqual(
            self._step(db_path, item_id, "attest-crl-observation")["status"],
            "running")
        self.assertNotIn(
            "verify-artifact",
            {s["operation_type"] for s in self._all_steps(db_path, item_id)})

    def test_mixed_counts_completed_absent_running(self):
        """1 completed + 1 absent + 1 running -> succeeded/skipped/running 1 each."""
        completed = (
            "oci://127.0.0.1:5999/team/mx-completed", "1" * 64,
            {
                "generate-artifact-sbom": "succeeded",
                "scan-artifact-vulnerabilities": "succeeded",
                "attest-crl-observation": "waiting_dependency",
            }, None)
        absent = (
            "oci://127.0.0.1:5999/team/mx-absent", "2" * 64,
            dict.fromkeys(_ITEM_STEPS, "planned"), None)
        running = (
            "oci://127.0.0.1:5999/team/mx-running", "3" * 64,
            {
                "generate-artifact-sbom": "succeeded",
                "scan-artifact-vulnerabilities": "succeeded",
                "attest-crl-observation": "running",
            }, "attest-crl-observation")
        db_path, config, batch_id, seeded = self._seeded_multi(
            [completed, absent, running])
        plan = _mock_plan_multi([
            (seeded[0][1], completed[0], completed[1], "skipped",
             "already_satisfied"),
            (seeded[1][1], absent[0], absent[1], "skipped",
             "artifact_not_present"),
            (seeded[2][1], running[0], running[1], "skipped",
             "already_satisfied"),
        ])
        self._run_tick(db_path, config, plan)

        self.assertEqual(
            self._item(db_path, seeded[0][0])["status"], "succeeded")
        self.assertEqual(
            self._item(db_path, seeded[1][0])["status"], "skipped")
        self.assertEqual(
            self._item(db_path, seeded[2][0])["status"], "running")
        self.assertEqual(self._batch(db_path, batch_id), {
            "total_count": 3, "succeeded_count": 1, "skipped_count": 1,
            "running_count": 1, "failed_count": 0,
        })


# ---------------------------------------------------------------------------
# §4.13 coverage gate — the named resident set is frozen and exact
# ---------------------------------------------------------------------------

REQUIRED_RESIDENT_TESTS: frozenset[str] = frozenset({
    "ArtifactRegistryPresenceProjectionTests.test_list_presence_present_unknown_absent",
    "ArtifactRegistryPresenceProjectionTests.test_list_presence_ignores_sync_runs_rows",
    "ArtifactRegistryPresenceProjectionTests.test_detail_presence_present_unknown_absent",
    "ArtifactRegistryPresenceProjectionTests.test_detail_presence_ignores_sync_runs_rows",
    "ArtifactRegistryPresenceProjectionTests.test_list_authoritative_absent_is_absent",
    "ArtifactRegistryPresenceProjectionTests.test_detail_authoritative_absent_is_absent",
    "ArtifactRegistryPresenceProjectionTests.test_list_equal_timestamp_is_present",
    "ArtifactRegistryPresenceProjectionTests.test_detail_equal_timestamp_is_present",
    "BatchItemCompletionStatusTests.test_completed_item_is_succeeded_not_skipped",
    "BatchItemCompletionStatusTests.test_absent_item_still_skipped_artifact_not_present",
    "BatchItemCompletionStatusTests.test_missing_plan_item_converges_blocked",
    "BatchItemCompletionStatusTests.test_identity_changed_converges_blocked",
    "BatchItemCompletionStatusTests.test_bound_running_step_keeps_item_running",
    "BatchItemCompletionStatusTests.test_mixed_counts_completed_absent_running",
    "ResidentCoverageGateTests.test_required_resident_test_set_is_exactly_delivered",
})


class ResidentCoverageGateTests(unittest.TestCase):
    """§4.13 coverage class: the required resident test set is frozen.

    ``REQUIRED_RESIDENT_TESTS`` is the fixed expectation; the delivered set is
    mechanically collected from this module.  Deleting or renaming any required
    regression makes the two sets differ and fails this gate — the frozen set
    is never a dynamic count of "whatever is currently here".
    """

    def test_required_resident_test_set_is_exactly_delivered(self):
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromModule(sys.modules[__name__])
        names: set[str] = set()

        def _walk(node: Any) -> None:
            for child in node:
                if isinstance(child, unittest.TestSuite):
                    _walk(child)
                else:
                    names.add(
                        f"{type(child).__name__}.{child._testMethodName}")

        _walk(suite)
        self.assertEqual(names, set(REQUIRED_RESIDENT_TESTS))


if __name__ == "__main__":
    unittest.main()
