from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest

from crl import api_operations
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from crl import database  # noqa: E402
from crl import per_evidence_verification as pev  # noqa: E402
from crl.object_store import ObjectStore  # noqa: E402
from crl.operations.queue import finish_operation  # noqa: E402

BASIS = ("p", "s", "k", "a")
BASIS_JSON = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
REPOSITORY = "oci://h/team/r"
ARTIFACT_DIGEST_HEX = "a" * 64


def _load_service(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "trust-services" / filename)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    example = ROOT / "trust-services/trust-example"
    policy = json.loads(
        (example / "trust-policy.example.json").read_text(encoding="utf-8"))
    policy["publicKeyPath"] = str(example / "cosign.pub.example")
    handle, path = tempfile.mkstemp(prefix="crl-policy-", suffix=".json")
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(policy, stream)
    try:
        with mock.patch.dict(os.environ, {
                "VERIFIER_TOKEN": "test-token",
                "TRUST_POLICY_PATH": path,
        }, clear=False):
            spec.loader.exec_module(module)
    finally:
        os.unlink(path)
    return module


def _seed_artifact(conn: sqlite3.Connection, artifact_id: str = "art") -> None:
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind) "
        "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
        (artifact_id, REPOSITORY, ARTIFACT_DIGEST_HEX))


def _seed_scope(
    conn: sqlite3.Connection, *, status: str = "active",
    repository_uri: str = REPOSITORY,
) -> None:
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_id, request_json, requested_by, "
        "idempotency_key, status, created_at, queued_at, updated_at) "
        "VALUES ('op-scope','sync-repository-selection','ociRepository',?,"
        "'art','{}','test','scope-key','succeeded','x','x','x')",
        (repository_uri,))
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id, status) "
        "VALUES (?, 'oci.default', 'app', 'x', 'op-scope', ?)",
        (repository_uri, status))


def _seed_evidence(
    conn: sqlite3.Connection,
    evidence_id: str,
    *,
    artifact_id: str = "art",
    predicate: str = "https://cyclonedx.org/bom",
    statement_sha: str = "1" * 64,
    observed_at: str = "2026-01-01T00:00:00+00:00",
    last_seen_at: str | None = None,
    producer: str = "vendor",
    discovery: str = "oci_referrers",
    envelope_sha: str | None = None,
    envelope_uri: str | None = None,
    envelope_size: int = 1,
    subject_uri: str = REPOSITORY,
    subject_digest_hex: str = ARTIFACT_DIGEST_HEX,
) -> None:
    envelope_sha = envelope_sha or statement_sha
    envelope_uri = envelope_uri or ("objects://sha256/" + envelope_sha)
    conn.execute(
        "INSERT INTO evidence_records (id, artifact_id, application_id, "
        "subject_kind, subject_uri, subject_digest_algorithm, "
        "subject_digest_hex, predicate_type, producer_id, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, "
        "summary_json) VALUES (?, ?, 'app', 'ociArtifact', ?, 'sha256', ?, ?, "
        "?, ?, ?, ?, ?, ?, 1, ?, 'application/json', ?, ?, "
        "'discovered_unverified', '{}')",
        (evidence_id, artifact_id, subject_uri, subject_digest_hex, predicate,
         producer, discovery, envelope_sha, envelope_size, envelope_uri,
         statement_sha, envelope_uri, observed_at,
         last_seen_at or observed_at))


def _seed_single_operation(
    conn: sqlite3.Connection,
    operation_id: str,
    *,
    evidence_id: str = "ev",
    artifact_id: str = "art",
    statement_sha: str = "1" * 64,
    basis: dict[str, str] | None = None,
    status: str = "queued",
    created_at: str = "2026-01-01T00:00:00+00:00",
    lease_token: str | None = None,
    attempt_count: int = 0,
) -> None:
    request = {
        "operationType": "verify-evidence",
        "target": {
            "kind": "evidence",
            "artifactId": artifact_id,
            "evidenceId": evidence_id,
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + statement_sha,
        },
    }
    if basis is not None:
        request["expectedBasis"] = basis
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, attempt_count, lease_token, worker_id, "
        "lease_expires_at, created_at, queued_at, updated_at) "
        "VALUES (?, 'verify-evidence', 'evidence', ?, ?, ?, ?, 'test', "
        "?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + statement_sha, artifact_id,
         json.dumps(request), "key-" + operation_id, status, attempt_count,
         lease_token, "test-worker" if lease_token else None,
         "2999-01-01T00:00:00+00:00" if lease_token else None,
         created_at, created_at, created_at))


def _seed_record(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    operation_id: str,
    status: str,
    artifact_id: str = "art",
    statement_sha: str = "1" * 64,
    created_at: str = "2026-01-01T00:00:01+00:00",
    basis: dict[str, str] | None = None,
    envelope_sha: str | None = None,
) -> str:
    basis = basis or BASIS_JSON
    return pev.append_verification_record(
        conn, evidence_id=evidence_id, artifact_id=artifact_id,
        operation_id=operation_id, attempt_scope="single",
        kind="external-bundle", status=status,
        signature_object_sha256=envelope_sha or statement_sha,
        precise_policy_digest=basis["precisePolicyDigest"],
        signer_id=basis["signerId"],
        public_key_sha256=basis["publicKeySha256"],
        trust_anchor_digest=basis["trustAnchorDigest"],
        created_at=created_at,
    )


def _external_request(
    *,
    raw: bytes = b'{"payloadType":"application/vnd.in-toto+json"}',
    statement_sha: str = "1" * 64,
    predicate: str = "https://cyclonedx.org/bom",
    repository_uri: str = REPOSITORY,
    digest: str = "sha256:" + ARTIFACT_DIGEST_HEX,
    kind: str = "external-bundle",
    request_id: str = "req-1",
) -> dict:
    request = {
        "protocolVersion": "1",
        "requestId": request_id,
        "kind": kind,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(raw).decode("ascii"),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        },
        "statement": {"predicateType": predicate, "sha256": statement_sha},
        "subject": {"repositoryUri": repository_uri, "digest": digest},
    }
    if kind == pev.MANIFEST_KIND:
        request["object"] = {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        }
        request["statement"] = {"predicateType": pev.MANIFEST_PREDICATE}
        request["manifest"] = {
            "sha256": "2" * 64,
            "setDigest": "3" * 64,
            "setDigestVersion": "v1",
        }
    return request


def _bundle(raw: bytes = b"statement") -> tuple[bytes, str, str]:
    envelope = json.dumps({
        "mediaType": pev.BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {
            "payload": base64.b64encode(raw).decode("ascii"),
        },
    }).encode()
    return envelope, hashlib.sha256(envelope).hexdigest(), \
        hashlib.sha256(raw).hexdigest()


def _worker(tmp_dir: str, db_path: str, **overrides):
    from crl.worker import Worker
    config = SimpleNamespace(
        objects_dir=os.path.join(tmp_dir, "objects"),
        verifier_url="https://verifier.internal:4961",
        verifier_token="token",
        evidence_verifier_timeout_seconds=30,
        sync_max_response_bytes=1 << 20,
        expected_precise_policy_digest="p",
        expected_signer_id="s",
        expected_public_key_sha256="k",
        expected_trust_anchor_digest="a",
    )
    for key, value in overrides.items():
        setattr(config, key, value)
    worker = Worker.__new__(Worker)
    worker._db_path = db_path
    worker._config = config
    return worker


def _formal_worker(tmp_dir: str, db_path: str, **overrides):
    from crl.worker import Worker
    config = SimpleNamespace(
        db_path=db_path,
        data_dir=tmp_dir,
        objects_dir=os.path.join(tmp_dir, "objects"),
        ops_worker_id="formal-worker",
        ops_lease_seconds=300,
        ops_heartbeat_interval_seconds=30,
        ops_stale_running_after_seconds=600,
        ops_max_events_per_operation=100,
        ops_allowed_operation_types=["verify-evidence"],
        ops_allow_tool_operations=False,
        ops_signing_enabled=False,
        ops_gitea_dispatch_enabled=False,
        ops_operation_secret_available=None,
        trusted_vendors=[],
        verifier_url="https://verifier.internal:4961",
        verifier_token="token",
        evidence_verifier_timeout_seconds=30,
        sync_max_response_bytes=1 << 20,
        expected_precise_policy_digest="p",
        expected_signer_id="s",
        expected_public_key_sha256="k",
        expected_trust_anchor_digest="a",
    )
    for key, value in overrides.items():
        setattr(config, key, value)
    worker = Worker.__new__(Worker)
    worker._db_path = db_path
    worker._config = config
    worker._claimed_count = 0
    worker._succeeded_count = 0
    worker._failed_count = 0
    worker._blocked_count = 0
    worker._current_operation = None
    return worker


def _operation_payload(
    request: dict | None = None, *, statement_sha: str = "1" * 64,
) -> dict:
    payload = {
        "operationType": "verify-evidence",
        "target": {
            "kind": "evidence", "artifactId": "art", "evidenceId": "ev",
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + statement_sha,
        },
    }
    if request is not None:
        payload["verificationRequest"] = pev.external_request_metadata(
            pev.validate_external_request(request))
        payload["expectedBasis"] = dict(BASIS_JSON)
    return payload


def _seed_upstream_declaration(
    conn: sqlite3.Connection, operation_id: str, declared_at: str,
    *, artifact_id: str = "art",
) -> None:
    conn.execute(
        "INSERT INTO upstream_origin_declarations ("
        "id, operation_id, artifact_id, upstream_id, "
        "upstream_config_sha256, source_registry, source_repository, "
        "source_digest, declaration_method, requested_by, actor_type, "
        "actor_id, authentication_method, verification_status, declared_at"
        ") VALUES ('decl-1', ?, ?, 'up', ?, 'harbor.example', 'team/r', ?, "
        "'config-fixed', 'test', 'system', 'system', 'system', 'verified', ?)",
        (operation_id, artifact_id, "b" * 64,
         "sha256:" + ARTIFACT_DIGEST_HEX, declared_at),
    )


def _receipt(
    request: dict, *, status: str = "verified",
    basis: dict[str, str] | None = None,
) -> dict:
    basis = basis or BASIS_JSON
    error = None
    if status == "rejected":
        error = {"code": "signature_not_trusted"}
    return {
        "status": status,
        "error_code": None,
        "error_message": None,
        "trust": dict(basis),
        "receipt": {
            "requestId": request.get("requestId"),
            "status": status,
            "binding": "bound_full",
            "object": {
                "sha256": request["object"]["sha256"],
                "sizeBytes": request["object"]["sizeBytes"],
                "mediaType": request["object"]["mediaType"],
                "statementSha256": request["statement"]["sha256"],
                "predicateType": request["statement"]["predicateType"],
                "subject": request["subject"],
            },
            "error": error,
        },
    }


class MigrationContractTests(unittest.TestCase):
    def test_005_is_registered_and_preserves_operations(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            database.migrate(conn)
            names = {
                row[0] for row in conn.execute(
                    "SELECT name FROM schema_migrations").fetchall()}
            self.assertIn("005_per_evidence_verification", names)
            columns = {
                row[1] for row in conn.execute(
                    "PRAGMA table_info(operations)").fetchall()}
            for required in (
                    "id", "operation_type", "target_kind", "target_id",
                    "request_json", "result_object_sha256"):
                self.assertIn(required, columns)
        finally:
            conn.close()


class AdmissionControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = _load_service(
            "verifier_admission_contract", "verifier_service.py")

    def test_classification_slot_is_released_when_role_is_taken(self) -> None:
        controller = self.module.AdmissionController()
        slot = controller.admit_new()
        self.assertEqual(slot, "slow")
        role = controller.classify(slot, "precise")
        self.assertEqual(role, "precise")
        self.assertEqual(controller.snapshot()["classification"], 0)
        controller.release(role)
        self.assertEqual(controller.snapshot()["precise"], 0)
        controller.release(role)
        self.assertEqual(controller.snapshot()["precise"], 0)

    def test_classification_deadline_is_independent_at_six_seconds(self) -> None:
        controller = self.module.AdmissionController()
        start = controller.admit_new()
        self.assertEqual(start, "slow")
        controller.classify(start, "health")
        controller.slow = self.module.SLOW_SLOTS
        classification = controller.admit_new()
        self.assertEqual(classification, "classification")
        now = [100.0]
        original = self.module.time.monotonic
        self.module.time.monotonic = lambda: now[0]
        try:
            now[0] = 104.9
            role = controller.classify(
                "classification", "precise",
                classification_started_at=100.0)
            self.assertEqual(role, "precise")
            controller.release(role)
        finally:
            self.module.time.monotonic = original

    def test_classification_start_is_per_connection_not_shared(self) -> None:
        controller = self.module.AdmissionController()
        original_slots = self.module.CLASSIFICATION_SLOTS
        self.module.CLASSIFICATION_SLOTS = 2
        try:
            controller.slow = self.module.SLOW_SLOTS
            first = controller.admit_new()
            second = controller.admit_new()
            self.assertEqual((first, second),
                             ("classification", "classification"))
            now = self.module.time.monotonic()
            role = controller.classify(
                second, "precise", classification_started_at=now)
            controller.release(role)
            with self.assertRaises(self.module.CapacityError) as ctx:
                controller.classify(
                    first, "precise",
                    classification_started_at=now - 6.0)
            self.assertEqual(
                ctx.exception.code, "classification_capacity_timeout")
        finally:
            self.module.CLASSIFICATION_SLOTS = original_slots

    def test_legacy_wait_starts_when_legacy_is_full(self) -> None:
        controller = self.module.AdmissionController()
        controller.legacy = self.module.LEGACY_SLOTS
        slot = controller.admit_new()
        saved = self.module.LEGACY_WAIT_SECONDS
        self.module.LEGACY_WAIT_SECONDS = 0.3
        try:
            started = time.monotonic()
            with self.assertRaises(self.module.CapacityError) as ctx:
                controller.classify(
                    slot, "legacy",
                    total_deadline=time.monotonic() + 5.0)
            elapsed = time.monotonic() - started
            self.assertEqual(ctx.exception.code, "legacy_capacity_exhausted")
            self.assertGreaterEqual(elapsed, 0.25)
            self.assertLess(elapsed, 2.0)
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["slow"], 0)
        finally:
            self.module.LEGACY_WAIT_SECONDS = saved

    def test_legacy_grant_rechecks_absolute_deadline_under_lock(self) -> None:
        controller = self.module.AdmissionController()
        saved_wait = self.module.LEGACY_WAIT_SECONDS
        original_monotonic = self.module.time.monotonic
        now = [100.0]
        self.module.time.monotonic = lambda: now[0]
        self.module.LEGACY_WAIT_SECONDS = 5.0
        real_lock = controller._lock
        try:
            controller.legacy = self.module.LEGACY_SLOTS
            self.assertEqual(controller.admit_new(), "slow")
            controller.slow = 0
            controller.classification = 1
            released = {"done": False, "entries": 0}

            class _ReleaseBeforeAcquire:
                def __enter__(self):
                    released["entries"] += 1
                    if not released["done"] and released["entries"] == 2:
                        released["done"] = True
                        controller.legacy -= 1
                        now[0] = 105.0
                    real_lock.acquire()
                    return self

                def __exit__(self, *args):
                    real_lock.release()

            controller._lock = _ReleaseBeforeAcquire()
            with self.assertRaises(self.module.CapacityError) as ctx:
                controller.classify(
                    "classification", "legacy", sleep=lambda _seconds: None)
            self.assertEqual(
                ctx.exception.code, "legacy_capacity_exhausted")
            snapshot = controller.snapshot()
            self.assertEqual(
                snapshot["legacy"], self.module.LEGACY_SLOTS - 1)
            self.assertEqual(snapshot["classification"], 0)
        finally:
            controller._lock = real_lock
            self.module.LEGACY_WAIT_SECONDS = saved_wait
            self.module.time.monotonic = original_monotonic

    def test_legacy_full_wait_deadline_is_anchored_inside_full_lock(self) -> None:
        controller = self.module.AdmissionController()
        saved_wait = self.module.LEGACY_WAIT_SECONDS
        original_monotonic = self.module.time.monotonic
        clock = [100.0]
        self.module.time.monotonic = lambda: clock[0]
        self.module.LEGACY_WAIT_SECONDS = 5.0
        real_lock = controller._lock
        delayed = {"done": False}

        class _DelayAfterFullLock:
            def __enter__(self):
                real_lock.acquire()
                return self

            def __exit__(self, *args):
                real_lock.release()
                if not delayed["done"]:
                    delayed["done"] = True
                    clock[0] += 3.0

        def _sleep(_seconds: float) -> None:
            clock[0] += 0.5
            if clock[0] > 105.5:
                raise AssertionError("legacy wait deadline was postponed")

        controller.classification = 1
        controller.legacy = self.module.LEGACY_SLOTS
        controller._lock = _DelayAfterFullLock()
        try:
            with self.assertRaises(self.module.CapacityError) as ctx:
                controller.classify(
                    "classification", "legacy", sleep=_sleep,
                    total_deadline=130.0)
            self.assertEqual(
                ctx.exception.code, "legacy_capacity_exhausted")
            self.assertLessEqual(clock[0], 105.5)
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["legacy"], self.module.LEGACY_SLOTS)
        finally:
            controller._lock = real_lock
            self.module.LEGACY_WAIT_SECONDS = saved_wait
            self.module.time.monotonic = original_monotonic

    def test_legacy_slot_release_at_anchored_deadline_does_not_grant(
            self) -> None:
        controller = self.module.AdmissionController()
        saved_wait = self.module.LEGACY_WAIT_SECONDS
        original_monotonic = self.module.time.monotonic
        clock = [100.0]
        self.module.time.monotonic = lambda: clock[0]
        self.module.LEGACY_WAIT_SECONDS = 5.0
        real_lock = controller._lock
        state = {"full_done": False, "released": False}

        class _ReleaseAtDeadlineLock:
            def __enter__(self):
                if state["full_done"] and not state["released"]:
                    state["released"] = True
                    clock[0] = 105.0
                    controller.legacy -= 1
                real_lock.acquire()
                return self

            def __exit__(self, *args):
                real_lock.release()
                if not state["full_done"]:
                    state["full_done"] = True
                    clock[0] += 3.0

        controller.classification = 1
        controller.legacy = self.module.LEGACY_SLOTS
        controller._lock = _ReleaseAtDeadlineLock()
        try:
            with self.assertRaises(self.module.CapacityError) as ctx:
                controller.classify(
                    "classification", "legacy", sleep=lambda _seconds: None,
                    total_deadline=130.0)
            self.assertEqual(
                ctx.exception.code, "legacy_capacity_exhausted")
            self.assertTrue(state["released"])
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(
                snapshot["legacy"], self.module.LEGACY_SLOTS - 1)
        finally:
            controller._lock = real_lock
            self.module.LEGACY_WAIT_SECONDS = saved_wait
            self.module.time.monotonic = original_monotonic

    def test_legacy_full_switches_phase_before_due_classification_timer(
            self) -> None:
        service = self.module
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        controller = service.AdmissionController()
        original_admission = service.ADMISSION
        service.ADMISSION = controller
        saved_wait = service.LEGACY_WAIT_SECONDS
        service.LEGACY_WAIT_SECONDS = 0.3
        real_lock = controller._lock
        closed: list[object] = []
        releases: list[str] = []
        fired = {"done": False}
        try:
            lease = service._AdmissionLease(server, left)
            lease.set_slot("slow")
            self.assertTrue(lease.claim_classification(time.monotonic()))
            classification_timer = lease.timers[-1]
            callback = (
                classification_timer.function,
                classification_timer.args,
                classification_timer.kwargs,
            )
            controller.classification = 1
            controller.legacy = service.LEGACY_SLOTS
            server._close_request = lambda request: closed.append(request)
            original_release = controller.release

            def _counting_release(slot: str) -> None:
                releases.append(slot)
                original_release(slot)

            controller.release = _counting_release

            class _FireDueTimerAfterFullLock:
                def __enter__(self):
                    real_lock.acquire()
                    return self

                def __exit__(self, *args):
                    real_lock.release()
                    if (not fired["done"]
                            and lease.phase == "legacy_wait"):
                        fired["done"] = True
                        callback[0](*callback[1], **callback[2])

            controller._lock = _FireDueTimerAfterFullLock()
            started = time.monotonic()
            with self.assertRaises(service.CapacityError) as ctx:
                controller.classify("classification", "legacy", lease=lease)
            elapsed = time.monotonic() - started
            self.assertTrue(fired["done"])
            self.assertEqual(ctx.exception.code, "legacy_capacity_exhausted")
            self.assertGreaterEqual(elapsed, 0.2)
            self.assertLess(elapsed, 2.0)
            self.assertEqual(closed, [])
            self.assertEqual(releases, ["classification"])
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["legacy"], service.LEGACY_SLOTS)
        finally:
            controller._lock = real_lock
            service.ADMISSION = original_admission
            service.LEGACY_WAIT_SECONDS = saved_wait
            left.close()
            right.close()
            server.server_close()

    def test_legacy_deadline_slot_release_does_not_grant_under_lease(
            self) -> None:
        service = self.module
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        controller = service.AdmissionController()
        original_admission = service.ADMISSION
        service.ADMISSION = controller
        saved_wait = service.LEGACY_WAIT_SECONDS
        original_monotonic = service.time.monotonic
        clock = [100.0]
        service.time.monotonic = lambda: clock[0]
        service.LEGACY_WAIT_SECONDS = 5.0
        real_lock = controller._lock
        state = {"full_done": False, "released": False}
        closed: list[object] = []
        try:
            lease = service._AdmissionLease(server, left)
            lease.set_slot("classification")
            controller.classification = 1
            controller.legacy = service.LEGACY_SLOTS
            server._close_request = lambda request: closed.append(request)

            class _ReleaseAtDeadlineLock:
                def __enter__(self):
                    if (state["full_done"] and not state["released"]
                            and lease.phase == "legacy_wait"):
                        state["released"] = True
                        clock[0] = 105.0
                        controller.legacy -= 1
                    real_lock.acquire()
                    return self

                def __exit__(self, *args):
                    real_lock.release()
                    if (not state["full_done"]
                            and lease.phase == "legacy_wait"):
                        state["full_done"] = True
                        clock[0] += 3.0

            controller._lock = _ReleaseAtDeadlineLock()
            with self.assertRaises(service.CapacityError) as ctx:
                controller.classify(
                    "classification", "legacy", lease=lease,
                    classification_started_at=100.0,
                    sleep=lambda _seconds: None, total_deadline=130.0)
            self.assertEqual(ctx.exception.code, "legacy_capacity_exhausted")
            self.assertTrue(state["released"])
            self.assertEqual(closed, [])
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(
                snapshot["legacy"], service.LEGACY_SLOTS - 1)
        finally:
            controller._lock = real_lock
            service.ADMISSION = original_admission
            service.LEGACY_WAIT_SECONDS = saved_wait
            service.time.monotonic = original_monotonic
            left.close()
            right.close()
            server.server_close()

    def test_lease_and_controller_share_one_admission_lock_domain(self) -> None:
        service = self.module
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        controller = service.AdmissionController()
        try:
            lease = service._AdmissionLease(
                server, left, admission=controller)
            self.assertIs(lease._lock, controller._lock)
            self.assertIs(lease.admission, controller)
            lease.set_slot("classification")
            controller.classification = 1
            with controller._lock:
                self.assertTrue(lease._enter_legacy_wait_locked(
                    100.0, 130.0))
                self.assertEqual(lease.phase, "legacy_wait")
                self.assertEqual(lease.t_full, 100.0)
                self.assertEqual(lease.deadline, 105.0)
                self.assertFalse(lease.released)
                self.assertEqual(lease.generation, 1)
            self.assertIs(lease._lock, controller._lock)
            lease.release()
            self.assertEqual(controller.snapshot()["active"], 0)
        finally:
            left.close()
            right.close()
            server.server_close()

    def test_callback_between_full_decision_and_generation_swap_sees_new_phase(
            self) -> None:
        service = self.module
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        observed: dict[str, object] = {}
        callback_started = threading.Event()
        callback_done = threading.Event()

        class _ProbeLease(service._AdmissionLease):
            def _enter_legacy_wait_locked(
                self, t_full, total_deadline,
            ) -> bool:
                observed["lock_held"] = self._lock.locked()
                callback = observed.get("callback")
                if callback is not None:
                    def _invoke() -> None:
                        callback_started.set()
                        callback[0](*callback[1], **callback[2])
                        observed["phase_after"] = self.phase
                        observed["released_after"] = self.released
                        observed["generation_after"] = self.generation
                        observed["t_full_after"] = self.t_full
                        observed["deadline_after"] = self.deadline
                        callback_done.set()

                    observed["thread"] = threading.Thread(
                        target=_invoke, daemon=True)
                    observed["thread"].start()
                    if not callback_started.wait(1.0):
                        raise AssertionError("callback did not start")
                return super()._enter_legacy_wait_locked(
                    t_full, total_deadline)

        controller = service.AdmissionController()
        original_admission = service.ADMISSION
        service.ADMISSION = controller
        saved_wait = service.LEGACY_WAIT_SECONDS
        service.LEGACY_WAIT_SECONDS = 0.3
        wait_seconds = 0.3
        closed: list[object] = []
        releases: list[str] = []
        original_release = controller.release
        try:
            lease = _ProbeLease(server, left, admission=controller)
            lease.set_slot("classification")
            self.assertTrue(lease.claim_classification(time.monotonic()))
            classification_timer = lease.timers[-1]
            observed["callback"] = (
                classification_timer.function,
                classification_timer.args,
                classification_timer.kwargs,
            )
            observed["callback_generation"] = classification_timer.args[0]
            controller.classification = 1
            controller.legacy = service.LEGACY_SLOTS
            server._close_request = lambda request: closed.append(request)

            def _counting_release(slot: str) -> None:
                releases.append(slot)
                original_release(slot)

            controller.release = _counting_release

            def _sleep(_seconds: float) -> None:
                callback_done.wait(1.0)

            with self.assertRaises(service.CapacityError) as ctx:
                controller.classify(
                    "classification", "legacy", lease=lease,
                    classification_started_at=lease.classification_started_at,
                    sleep=_sleep, total_deadline=time.monotonic() + 30.0)
            observed["thread"].join(1.0)
            self.assertFalse(observed["thread"].is_alive())
            self.assertEqual(ctx.exception.code, "legacy_capacity_exhausted")
            self.assertTrue(observed["lock_held"])
            self.assertEqual(observed["phase_after"], "legacy_wait")
            self.assertFalse(observed["released_after"])
            self.assertEqual(
                observed["generation_after"],
                observed["callback_generation"] + 1)
            self.assertEqual(
                observed["deadline_after"],
                observed["t_full_after"] + wait_seconds)
            self.assertEqual(closed, [])
            self.assertEqual(releases, ["classification"])
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["legacy"], service.LEGACY_SLOTS)
        finally:
            service.ADMISSION = original_admission
            service.LEGACY_WAIT_SECONDS = saved_wait
            left.close()
            right.close()
            server.server_close()

    def test_stale_callback_and_full_wait_finish_without_deadlock(
            self) -> None:
        service = self.module
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        original_admission = service.ADMISSION
        controller = service.AdmissionController()
        service.ADMISSION = controller
        saved_wait = service.LEGACY_WAIT_SECONDS
        service.LEGACY_WAIT_SECONDS = 0.3
        closed: list[object] = []
        releases: list[str] = []
        outcomes: list[str] = []
        original_release = controller.release
        try:
            lease = service._AdmissionLease(server, left, admission=controller)
            lease.set_slot("classification")
            self.assertTrue(lease.claim_classification(time.monotonic()))
            classification_timer = lease.timers[-1]
            callback = (
                classification_timer.function,
                classification_timer.args,
                classification_timer.kwargs,
            )
            controller.classification = 1
            controller.legacy = service.LEGACY_SLOTS
            server._close_request = lambda request: closed.append(request)

            def _counting_release(slot: str) -> None:
                releases.append(slot)
                original_release(slot)

            controller.release = _counting_release

            def _classify() -> None:
                try:
                    outcomes.append(controller.classify(
                        "classification", "legacy", lease=lease,
                        classification_started_at=(
                            lease.classification_started_at),
                        total_deadline=time.monotonic() + 30.0))
                except service.CapacityError as error:
                    outcomes.append(error.code)

            worker = threading.Thread(target=_classify, daemon=True)
            worker.start()
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                if lease.phase == "legacy_wait":
                    break
                time.sleep(0.005)
            self.assertEqual(lease.phase, "legacy_wait")
            callback_thread = threading.Thread(
                target=callback[0], args=callback[1], kwargs=callback[2],
                daemon=True)
            callback_thread.start()
            worker.join(3)
            callback_thread.join(3)
            self.assertFalse(worker.is_alive())
            self.assertFalse(callback_thread.is_alive())
            self.assertEqual(outcomes, ["legacy_capacity_exhausted"])
            self.assertEqual(closed, [])
            self.assertEqual(releases, ["classification"])
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["legacy"], service.LEGACY_SLOTS)
        finally:
            service.ADMISSION = original_admission
            service.LEGACY_WAIT_SECONDS = saved_wait
            left.close()
            right.close()
            server.server_close()

    def test_slow_and_classification_slots_are_bounded(self) -> None:
        controller = self.module.AdmissionController()
        for _ in range(self.module.SLOW_SLOTS):
            self.assertEqual(controller.admit_new(), "slow")
        self.assertEqual(controller.admit_new(), "classification")
        with self.assertRaises(self.module.CapacityError):
            controller.admit_new()
        self.assertEqual(
            controller.snapshot()["active"],
            self.module.SLOW_SLOTS + self.module.CLASSIFICATION_SLOTS)


class ServiceDeadlineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = _load_service(
            "verifier_deadline_absolute", "verifier_service.py")
        self._body = self.module.PRECISE_BODY_SECONDS
        self._total = self.module.TOTAL_SECONDS
        self._write = self.module.WRITE_BACK_SECONDS
        self.module.PRECISE_BODY_SECONDS = 0.1
        self.module.TOTAL_SECONDS = 0.4

    def tearDown(self) -> None:
        self.module.PRECISE_BODY_SECONDS = self._body
        self.module.TOTAL_SECONDS = self._total
        self.module.WRITE_BACK_SECONDS = self._write

    def test_absolute_stage_deadlines_are_clipped_by_total(self) -> None:
        self.module.TOTAL_SECONDS = 30.0
        self.assertEqual(
            self.module.stage_deadline(100.0, 106.0, 5.0), 111.0)
        self.assertEqual(
            self.module.stage_deadline(100.0, 126.0, 10.0), 130.0)
        self.assertEqual(
            self.module.stage_deadline(100.0, 120.0, 10.0), 130.0)

    def test_write_back_after_total_aborts_without_response(self) -> None:
        handler = self.module.VerifierHandler.__new__(
            self.module.VerifierHandler)
        handler._crl_accepted_at = 100.0
        handler.close_connection = False
        handler.wfile = mock.Mock()

        class _Connection:
            def __init__(self):
                self.aborted = False

            def settimeout(self, _value):
                pass

            def shutdown(self, _how):
                self.aborted = True

            def close(self):
                pass

        connection = _Connection()
        handler.connection = connection
        with mock.patch.object(
                self.module.time, "monotonic", return_value=131.0):
            handler.send_json(200, {"status": "ok"})
        self.assertTrue(connection.aborted)
        handler.wfile.write.assert_not_called()

    def test_write_back_timeout_is_ten_seconds_clipped_by_total(self) -> None:
        self.module.TOTAL_SECONDS = 30.0
        handler = self.module.VerifierHandler.__new__(
            self.module.VerifierHandler)
        handler._crl_accepted_at = 100.0
        handler.close_connection = False
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        handler.wfile = mock.Mock()
        handler.wfile.write.side_effect = TimeoutError("write blocked")

        class _Connection:
            def __init__(self):
                self.aborted = False
                self.timeout = None

            def settimeout(self, value):
                self.timeout = value

            def shutdown(self, _how):
                self.aborted = True

            def close(self):
                pass

        connection = _Connection()
        handler.connection = connection
        with mock.patch.object(
                self.module.time, "monotonic", return_value=125.0):
            handler.send_json(200, {"status": "ok"})
        self.assertEqual(connection.timeout, 5.0)
        self.assertTrue(connection.aborted)

    def test_read_body_timeout_releases_once_and_accepts_next(self) -> None:
        self.module.ADMISSION = self.module.AdmissionController()
        server = self.module.AdmissionServer(
            ("127.0.0.1", 0), self.module.VerifierHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            sock = socket.create_connection((host, port), timeout=2)
            try:
                sock.sendall(
                    b"POST /v1/verify-evidence HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Authorization: Bearer " + self.module.VERIFIER_TOKEN.encode()
                    + b"\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 100\r\n\r\n")
                sock.settimeout(2)
                self.assertEqual(sock.recv(1), b"")
            finally:
                sock.close()
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                snapshot = self.module.ADMISSION.snapshot()
                if snapshot["active"] == 0:
                    break
                time.sleep(0.01)
            snapshot = self.module.ADMISSION.snapshot()
            self.assertEqual(snapshot["active"], 0)
            self.assertEqual(snapshot["precise"], 0)
            self.assertEqual(snapshot["preciseBody"], 0)

            next_conn = socket.create_connection((host, port), timeout=2)
            try:
                next_conn.sendall(
                    b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                next_conn.settimeout(2)
                response = next_conn.recv(4096)
                self.assertIn(b"200 OK", response)
            finally:
                next_conn.close()
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if self.module.ADMISSION.snapshot()["active"] == 0:
                    break
                time.sleep(0.01)
            self.assertEqual(self.module.ADMISSION.snapshot()["active"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def _start_server(self, handler_cls=None):
        self.module.ADMISSION = self.module.AdmissionController()
        server = self.module.AdmissionServer(
            ("127.0.0.1", 0), handler_cls or self.module.VerifierHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def _wait_inactive(self) -> None:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if self.module.ADMISSION.snapshot()["active"] == 0:
                break
            time.sleep(0.01)
        self.assertEqual(self.module.ADMISSION.snapshot()["active"], 0)

    def _drip_body(
        self, server, *, declared_length: int, interval: float,
    ) -> tuple[int, float]:
        host, port = server.server_address
        sock = socket.create_connection((host, port), timeout=2)
        try:
            sock.sendall(
                b"POST /v1/verify-evidence HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Authorization: Bearer " + self.module.VERIFIER_TOKEN.encode()
                + b"\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + str(declared_length).encode()
                + b"\r\n\r\n")
            started = time.monotonic()
            sent = 0
            while sent < declared_length and time.monotonic() - started < 3:
                try:
                    sock.sendall(b"x")
                except OSError:
                    break
                sent += 1
                time.sleep(interval)
            sock.settimeout(1)
            try:
                tail = sock.recv(1)
            except (ConnectionResetError, BrokenPipeError):
                tail = b""
            self.assertEqual(tail, b"")
            return sent, time.monotonic() - started
        finally:
            sock.close()

    def test_read_body_absolute_deadline_stops_continuous_progress(self) -> None:
        server = self._start_server()
        sent, elapsed = self._drip_body(
            server, declared_length=256, interval=0.02)
        self.assertGreater(sent, 2)
        self.assertLess(sent, 256)
        self.assertLess(elapsed, 1.5)
        self._wait_inactive()

    def test_read_body_total_deadline_stops_continuous_progress(self) -> None:
        self.module.PRECISE_BODY_SECONDS = 10.0
        self.module.TOTAL_SECONDS = 0.2
        server = self._start_server()
        sent, elapsed = self._drip_body(
            server, declared_length=256, interval=0.02)
        self.assertGreater(sent, 2)
        self.assertLess(sent, 256)
        self.assertLess(elapsed, 1.5)
        self._wait_inactive()

    def test_slow_write_back_is_stopped_by_absolute_deadline(self) -> None:
        self.module.WRITE_BACK_SECONDS = 0.3
        self.module.TOTAL_SECONDS = 30.0
        completed = threading.Event()
        elapsed: dict[str, float] = {}
        service = self.module

        class _BigHandler(service.VerifierHandler):
            def do_GET(self) -> None:
                slot, accepted = self._take_admission()
                self._crl_accepted_at = accepted
                if slot is not None:
                    self._release_admission()
                started = time.monotonic()
                self.send_json(
                    service.HTTPStatus.OK,
                    {"padding": "x" * (8 * 1024 * 1024)},
                )
                elapsed["seconds"] = time.monotonic() - started
                completed.set()

        server = self._start_server(_BigHandler)
        host, port = server.server_address
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        sock.settimeout(2)
        try:
            sock.connect((host, port))
            sock.sendall(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
            self.assertTrue(completed.wait(3.0))
            self.assertLess(elapsed["seconds"], 2.0)
        finally:
            sock.close()
        self._wait_inactive()

    def _read_response(self, sock) -> tuple[int, dict]:
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        if not data:
            return 0, {}
        head, _, payload = data.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        return status, json.loads(payload) if payload else {}

    def _classification_deadline_interleaving(
        self, path: str, *, legacy_slots: int,
    ) -> None:
        service = self.module
        saved = (
            service.SLOW_SLOTS, service.CLASSIFICATION_SLOTS,
            service.CLASSIFICATION_SLOT_SECONDS, service.LEGACY_SLOTS,
            service.LEGACY_WAIT_SECONDS, service.TOTAL_SECONDS)
        service.SLOW_SLOTS = 4
        service.CLASSIFICATION_SLOTS = 1
        service.CLASSIFICATION_SLOT_SECONDS = 5.0
        service.LEGACY_SLOTS = legacy_slots
        service.LEGACY_WAIT_SECONDS = 1.0
        service.TOTAL_SECONDS = 30.0
        real_monotonic = service.time.monotonic
        clock = {"now": 100.0, "advanced_at": None}

        def _now() -> float:
            advanced_at = clock["advanced_at"]
            if advanced_at is None:
                return clock["now"]
            return clock["now"] + (real_monotonic() - advanced_at)

        service.time.monotonic = _now
        server = self._start_server()
        controller = service.ADMISSION
        real_lock = controller._lock

        class _AdvanceBeforeStateLock:
            def __init__(self) -> None:
                self.skipped = False
                self.advanced = False

            def acquire(self) -> None:
                if (not self.advanced and controller.classification >= 1
                        and controller.slow == 0):
                    if not self.skipped:
                        self.skipped = True
                    else:
                        self.advanced = True
                        clock["now"] = 105.1
                        clock["advanced_at"] = real_monotonic()
                real_lock.acquire()

            def release(self) -> None:
                real_lock.release()

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *args):
                self.release()

        wrapper = _AdvanceBeforeStateLock()
        controller._lock = wrapper
        try:
            host, port = server.server_address
            sock = socket.create_connection((host, port), timeout=2)
            try:
                sock.sendall(
                    (f"POST {path} HTTP/1.1\r\n"
                     "Host: localhost\r\n"
                     f"Authorization: Bearer {service.VERIFIER_TOKEN}\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: 2\r\n"
                     "Connection: close\r\n\r\n").encode("ascii") + b"{}")
                sock.settimeout(4)
                status, parsed = self._read_response(sock)
            finally:
                sock.close()
            self.assertEqual(status, 503)
            self.assertEqual(
                parsed, {"error": "classification_capacity_timeout"})
            self.assertTrue(wrapper.skipped)
            self.assertTrue(wrapper.advanced)
            self._wait_inactive()
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["precise"], 0)
            self.assertEqual(snapshot["legacy"], 0)
        finally:
            controller._lock = real_lock
            service.time.monotonic = real_monotonic
            (service.SLOW_SLOTS, service.CLASSIFICATION_SLOTS,
             service.CLASSIFICATION_SLOT_SECONDS, service.LEGACY_SLOTS,
             service.LEGACY_WAIT_SECONDS, service.TOTAL_SECONDS) = saved

    def test_classification_deadline_rechecked_before_precise_role_grant(
            self) -> None:
        self._classification_deadline_interleaving(
            "/v1/verify-evidence", legacy_slots=1)

    def test_classification_deadline_rechecked_before_legacy_role_grant(
            self) -> None:
        self._classification_deadline_interleaving(
            "/v1/verify", legacy_slots=1)

    def test_classification_deadline_rechecked_before_legacy_full_wait(
            self) -> None:
        self._classification_deadline_interleaving(
            "/v1/verify", legacy_slots=0)

    def test_legacy_full_samples_one_clock_across_deadline_check(
            self) -> None:
        service = self.module
        saved = (
            service.SLOW_SLOTS, service.CLASSIFICATION_SLOTS,
            service.CLASSIFICATION_SLOT_SECONDS, service.LEGACY_SLOTS,
            service.LEGACY_WAIT_SECONDS, service.TOTAL_SECONDS)
        service.SLOW_SLOTS = 0
        service.CLASSIFICATION_SLOTS = 1
        service.CLASSIFICATION_SLOT_SECONDS = 5.0
        service.LEGACY_SLOTS = 5
        service.LEGACY_WAIT_SECONDS = 0.3
        service.TOTAL_SECONDS = 30.0
        real_monotonic = service.time.monotonic
        original_lease = service._AdmissionLease
        clock = {
            "base": 100.0,
            "in_classify": False,
            "first": None,
            "second": False,
            "wait_started": None,
        }
        created: list[object] = []

        class _RecordingLease(original_lease):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.observed_wait = None
                created.append(self)

            def _enter_legacy_wait_locked(self, t_full, total_deadline):
                entered = super()._enter_legacy_wait_locked(
                    t_full, total_deadline)
                self.observed_wait = (
                    t_full, self.deadline, self.phase, entered)
                return entered

        class _ProbeController(service.AdmissionController):
            def classify(self, *args, **kwargs):
                clock["in_classify"] = True
                try:
                    return super().classify(*args, **kwargs)
                finally:
                    clock["in_classify"] = False

        def _now() -> float:
            if (clock["in_classify"] and controller._lock.locked()
                    and clock["wait_started"] is None):
                if clock["first"] is None:
                    clock["first"] = 104.9
                    return clock["first"]
                clock["second"] = True
                return 105.1
            if clock["first"] is None:
                return clock["base"]
            if clock["wait_started"] is None:
                clock["wait_started"] = real_monotonic()
            return clock["first"] + (
                real_monotonic() - clock["wait_started"])

        service.time.monotonic = _now
        service._AdmissionLease = _RecordingLease
        server = self._start_server()
        controller = _ProbeController()
        controller.legacy = service.LEGACY_SLOTS
        service.ADMISSION = controller
        try:
            host, port = server.server_address
            sock = socket.create_connection((host, port), timeout=2)
            try:
                sock.sendall(
                    b"POST /v1/verify HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Authorization: Bearer "
                    + service.VERIFIER_TOKEN.encode()
                    + b"\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n\r\n{}")
                sock.settimeout(4)
                status, parsed = self._read_response(sock)
            finally:
                sock.close()
            self.assertEqual(status, 503)
            self.assertEqual(parsed, {"error": "legacy_capacity_exhausted"})
            self.assertEqual(clock["first"], 104.9)
            self.assertFalse(clock["second"])
            self.assertEqual(len(created), 1)
            self.assertEqual(
                created[0].observed_wait,
                (104.9, 105.2, "legacy_wait", True))
            deadline = real_monotonic() + 2.0
            while real_monotonic() < deadline:
                snapshot = controller.snapshot()
                if snapshot["classification"] == 0:
                    break
                time.sleep(0.01)
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["slow"], 0)
            self.assertEqual(snapshot["precise"], 0)
            self.assertEqual(snapshot["legacy"], service.LEGACY_SLOTS)
        finally:
            service._AdmissionLease = original_lease
            service.time.monotonic = real_monotonic
            (service.SLOW_SLOTS, service.CLASSIFICATION_SLOTS,
             service.CLASSIFICATION_SLOT_SECONDS, service.LEGACY_SLOTS,
             service.LEGACY_WAIT_SECONDS, service.TOTAL_SECONDS) = saved

    def test_legacy_full_wait_returns_503_after_five_seconds_and_releases(
            self) -> None:
        service = self.module
        saved = (
            service.SLOW_SLOTS, service.CLASSIFICATION_SLOTS,
            service.CLASSIFICATION_SLOT_SECONDS, service.LEGACY_SLOTS,
            service.LEGACY_WAIT_SECONDS, service.TOTAL_SECONDS)
        service.SLOW_SLOTS = 0
        service.CLASSIFICATION_SLOTS = 1
        service.CLASSIFICATION_SLOT_SECONDS = 0.5
        service.LEGACY_SLOTS = 0
        service.LEGACY_WAIT_SECONDS = 5.0
        service.TOTAL_SECONDS = 30.0
        try:
            server = self._start_server()
            host, port = server.server_address
            sock = socket.create_connection((host, port), timeout=2)
            try:
                started = time.monotonic()
                sock.sendall(
                    b"POST /v1/verify HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Authorization: Bearer "
                    + service.VERIFIER_TOKEN.encode()
                    + b"\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 100\r\n"
                    b"Connection: close\r\n\r\n")
                sock.settimeout(8)
                status, parsed = self._read_response(sock)
                elapsed = time.monotonic() - started
            finally:
                sock.close()
            self.assertEqual(status, 503)
            self.assertEqual(parsed, {"error": "legacy_capacity_exhausted"})
            self.assertGreaterEqual(elapsed, 4.5)
            self.assertLess(elapsed, 8.0)
            self._wait_inactive()
            self.assertEqual(service.ADMISSION.snapshot()["classification"], 0)
            next_sock = socket.create_connection((host, port), timeout=2)
            try:
                next_sock.sendall(
                    b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n"
                    b"Connection: close\r\n\r\n")
                next_sock.settimeout(2)
                self.assertIn(b"200 OK", next_sock.recv(4096))
            finally:
                next_sock.close()
            self._wait_inactive()
        finally:
            (service.SLOW_SLOTS, service.CLASSIFICATION_SLOTS,
             service.CLASSIFICATION_SLOT_SECONDS, service.LEGACY_SLOTS,
             service.LEGACY_WAIT_SECONDS, service.TOTAL_SECONDS) = saved

    def test_slow_to_classification_transfer_races_lease_release_once(
            self) -> None:
        service = self.module
        original_admission = service.ADMISSION
        controller = service.AdmissionController()
        service.ADMISSION = controller
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        releases: list[str] = []
        released_event = threading.Event()
        original_release = controller.release

        def _counting_release(slot: str) -> None:
            releases.append(slot)
            original_release(slot)
            released_event.set()

        controller.release = _counting_release
        real_lock = controller._lock

        class _ReleaseFirstLock:
            def acquire(self) -> None:
                if threading.current_thread().name == "classify-worker":
                    released_event.wait(1.0)
                real_lock.acquire()

            def release(self) -> None:
                real_lock.release()

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *args):
                self.release()

        controller._lock = _ReleaseFirstLock()
        try:
            lease = service._AdmissionLease(server, left)
            lease.set_slot("slow")
            controller.slow = 1
            outcomes: list[str] = []

            def _classify() -> None:
                try:
                    outcomes.append(controller.classify(
                        "slow", "precise", lease=lease,
                        total_deadline=time.monotonic() + 30.0))
                except service.CapacityError as error:
                    outcomes.append(error.code)

            controller._lock.acquire()
            try:
                worker = threading.Thread(
                    target=_classify, name="classify-worker", daemon=True)
                worker.start()
                time.sleep(0.1)
                releaser = threading.Thread(
                    target=lease.release, kwargs={"close": True},
                    name="release-worker", daemon=True)
                releaser.start()
                time.sleep(0.1)
            finally:
                controller._lock.release()
            worker.join(5)
            releaser.join(5)
            self.assertFalse(worker.is_alive())
            self.assertFalse(releaser.is_alive())
            self.assertEqual(outcomes, ["server_capacity_exhausted"])
            self.assertEqual(releases, ["slow"])
            snapshot = controller.snapshot()
            self.assertEqual(snapshot["active"], 0)
            self.assertEqual(snapshot["classification"], 0)
            self.assertEqual(snapshot["precise"], 0)
            self.assertEqual(snapshot["slow"], 0)
        finally:
            controller._lock = real_lock
            service.ADMISSION = original_admission
            left.close()
            right.close()
            server.server_close()

    def test_stale_stage_timer_callback_cannot_release_after_transfer(
            self) -> None:
        service = self.module
        server = service.AdmissionServer(
            ("127.0.0.1", 0), service.VerifierHandler)
        left, right = socket.socketpair()
        try:
            lease = service._AdmissionLease(server, left)
            lease.set_slot("slow")
            lease.schedule_timer(
                service.SLOW_HARD_DEADLINE_SECONDS, "release", close=True)
            slow_timer = lease.timers[-1]
            cancel_locked: list[bool] = []
            original_slow_cancel = slow_timer.cancel

            def _slow_cancel() -> None:
                cancel_locked.append(lease._lock.locked())
                original_slow_cancel()

            slow_timer.cancel = _slow_cancel
            self.assertTrue(lease.claim_classification(time.monotonic()))
            classification_timer = lease.timers[-1]
            original_classification_cancel = classification_timer.cancel

            def _classification_cancel() -> None:
                cancel_locked.append(lease._lock.locked())
                original_classification_cancel()

            classification_timer.cancel = _classification_cancel
            slow_callback = (
                slow_timer.function, slow_timer.args, slow_timer.kwargs)
            classification_callback = (
                classification_timer.function,
                classification_timer.args,
                classification_timer.kwargs)
            self.assertTrue(lease.set_role("legacy"))
            self.assertTrue(cancel_locked)
            self.assertTrue(all(cancel_locked))
            closed: list[object] = []
            server._close_request = lambda request: closed.append(request)
            slow_callback[0](*slow_callback[1], **slow_callback[2])
            classification_callback[0](
                *classification_callback[1], **classification_callback[2])
            self.assertFalse(lease.released)
            self.assertEqual(lease.slot, "legacy")
            self.assertEqual(closed, [])
        finally:
            left.close()
            right.close()
            server.server_close()

    def test_concurrent_timeouts_release_each_role_slot_once(self) -> None:
        server = self._start_server()
        calls: list[str] = []
        original = self.module.ADMISSION.release

        def _counting(slot: str) -> None:
            calls.append(slot)
            original(slot)

        self.module.ADMISSION.release = _counting
        host, port = server.server_address
        socks = []
        try:
            for _ in range(2):
                sock = socket.create_connection((host, port), timeout=2)
                sock.sendall(
                    b"POST /v1/verify-evidence HTTP/1.1\r\n"
                    b"Host: localhost\r\n"
                    b"Authorization: Bearer "
                    + self.module.VERIFIER_TOKEN.encode()
                    + b"\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 100\r\n\r\n")
                socks.append(sock)
            for sock in socks:
                sock.settimeout(2)
                try:
                    self.assertEqual(sock.recv(1), b"")
                except ConnectionResetError:
                    pass
        finally:
            for sock in socks:
                sock.close()
        self._wait_inactive()
        self.assertEqual(len(calls), 2)
        self.assertEqual(sorted(calls), ["precise", "precise"])


class RequestAndHashTests(unittest.TestCase):
    def test_24_mib_and_16_mib_dimensions(self) -> None:
        self.assertEqual(pev.MAX_REQUEST_BYTES, 24 * 1024 * 1024)
        self.assertEqual(pev.MAX_OBJECT_BYTES, 16 * 1024 * 1024)
        self.assertEqual(pev.LEGACY_REQUEST_BYTES, 64 * 1024)

    def test_unknown_nested_field_is_not_echoed(self) -> None:
        request = _external_request()
        request["object"]["secretValue"] = "do-not-echo"
        with self.assertRaises(pev.PerEvidenceRequestError) as ctx:
            pev.validate_request(request)
        self.assertEqual(ctx.exception.code, "unknown_field")
        self.assertNotIn("secretValue", str(ctx.exception))
        self.assertNotIn("do-not-echo", str(ctx.exception))

    def test_missing_statement_sha_is_invalid(self) -> None:
        request = _external_request()
        request["statement"].pop("sha256")
        with self.assertRaises(pev.PerEvidenceRequestError):
            pev.validate_external_request(request)

    def test_duplicate_json_key_is_rejected(self) -> None:
        with self.assertRaises(pev.PerEvidenceRequestError) as ctx:
            pev.parse_json_body(b'{"a":1,"a":2}')
        self.assertEqual(ctx.exception.code, "duplicate_key")

    def test_non_ascii_identity_vector(self) -> None:
        first = (
            "oci://registry.example/repo@sha256:" + "a" * 64,
            "https://example.test/predicate",
            "示例",
            "b" * 64,
        )
        self.assertEqual(
            pev.identity_set_digest([first]),
            "15c9f0783965accfd7d73a836cd98452b5f752a7a0b918dd946e081a2d675310")
        second = (
            "oci://registry.example/repo@sha256:" + "c" * 64,
            "https://example.test/predicate",
            "producer-z",
            "d" * 64,
        )
        self.assertEqual(
            pev.identity_set_digest([first, second]),
            "da98978613abbe5959ee6f2f6035dc577da9345efab95db19037617c440ac60b")
        self.assertEqual(
            pev.identity_set_digest([second, first]),
            "da98978613abbe5959ee6f2f6035dc577da9345efab95db19037617c440ac60b")

    def test_duplicate_identity_does_not_change_digest(self) -> None:
        identity = (
            "oci://h/team/r@sha256:" + ARTIFACT_DIGEST_HEX,
            "https://cyclonedx.org/bom",
            "vendor",
            "1" * 64,
        )
        self.assertEqual(
            pev.identity_set_digest([identity, identity]),
            pev.identity_set_digest([identity]))


class CurrentnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        database.migrate(self.conn)
        _seed_artifact(self.conn)
        _seed_scope(self.conn)

    def tearDown(self) -> None:
        self.conn.close()

    def test_gap_times_20_and_50_without_pagination_effect(self) -> None:
        _seed_evidence(
            self.conn, "ev-a", statement_sha="1" * 64,
            observed_at="2026-01-01T00:00:20+00:00")
        _seed_evidence(
            self.conn, "ev-b", statement_sha="2" * 64,
            predicate="https://cosign.sigstore.dev/attestation/vuln/v1",
            observed_at="2026-01-01T00:00:50+00:00")
        _seed_single_operation(
            self.conn, "op-a", evidence_id="ev-a", statement_sha="1" * 64,
            basis=BASIS_JSON, created_at="2026-01-01T00:00:21+00:00")
        _seed_record(
            self.conn, evidence_id="ev-a", operation_id="op-a",
            status="verified", statement_sha="1" * 64)
        first = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS, limit=1, offset=0)
        second = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS, limit=1, offset=1)
        self.assertEqual(first["latestVerifiedObservedAt"],
                         "2026-01-01T00:00:20+00:00")
        self.assertEqual(first["latestObservedAt"],
                         "2026-01-01T00:00:50+00:00")
        self.assertEqual(first["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(second["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(first["evidence"]["candidateCount"], 2)

    def test_newer_pending_suppresses_old_verified(self) -> None:
        _seed_evidence(self.conn, "ev", statement_sha="1" * 64)
        _seed_single_operation(
            self.conn, "op-old", evidence_id="ev", statement_sha="1" * 64,
            basis=BASIS_JSON, status="succeeded",
            created_at="2026-01-01T00:00:10+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op-old",
            status="verified", statement_sha="1" * 64)
        _seed_single_operation(
            self.conn, "op-new", evidence_id="ev", statement_sha="1" * 64,
            basis=BASIS_JSON, status="running",
            created_at="2026-01-01T00:00:20+00:00")
        projection = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS)
        self.assertEqual(projection["evidence"]["items"][0]["status"],
                         "unknown")
        self.assertEqual(projection["evidence"]["verifiedEvidenceCount"], 0)

    def test_old_basis_only_history_and_new_attempt_pending(self) -> None:
        _seed_evidence(self.conn, "ev", statement_sha="1" * 64)
        old_basis = dict(BASIS_JSON, signerId="old")
        _seed_single_operation(
            self.conn, "op-old", evidence_id="ev", statement_sha="1" * 64,
            basis=old_basis, status="succeeded",
            created_at="2026-01-01T00:00:10+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op-old",
            status="verified", statement_sha="1" * 64, basis=old_basis)
        switched = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS)
        self.assertEqual(switched["evidence"]["items"][0]["status"],
                         "unverified")
        self.assertEqual(switched["evidence"]["verifiedEvidenceCount"], 0)
        _seed_single_operation(
            self.conn, "op-new", evidence_id="ev", statement_sha="1" * 64,
            basis=BASIS_JSON, status="running",
            created_at="2026-01-01T00:00:20+00:00")
        pending = pev.compute_per_evidence_gap(self.conn, "art", basis=BASIS)
        self.assertEqual(pending["evidence"]["items"][0]["status"], "unknown")

    def test_basis_unavailable_is_unknown_not_unverified(self) -> None:
        _seed_evidence(self.conn, "ev", statement_sha="1" * 64)
        projection = pev.compute_per_evidence_gap(
            self.conn, "art", basis=(None, None, None, None))
        self.assertEqual(projection["evidence"]["items"][0]["status"],
                         "unknown")
        self.assertEqual(projection["evidence"]["verifiedEvidenceCount"], 0)

    def test_attempt_without_fixed_basis_is_not_backfilled_from_record(
            self) -> None:
        _seed_evidence(self.conn, "ev", statement_sha="1" * 64)
        _seed_single_operation(
            self.conn, "op", basis=None, status="succeeded",
            created_at="2026-01-01T00:00:10+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op",
            status="verified", statement_sha="1" * 64)
        projection = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS)
        self.assertEqual(
            projection["evidence"]["items"][0]["status"], "unverified")
        self.assertEqual(projection["evidence"]["verifiedEvidenceCount"], 0)

    def test_record_basis_must_equal_attempt_fixed_basis(self) -> None:
        _seed_evidence(self.conn, "ev", statement_sha="1" * 64)
        _seed_single_operation(
            self.conn, "op", basis=BASIS_JSON, status="succeeded",
            created_at="2026-01-01T00:00:10+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op",
            status="verified", statement_sha="1" * 64,
            basis=dict(BASIS_JSON, signerId="old"))
        projection = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS)
        self.assertEqual(projection["evidence"]["items"][0]["status"],
                         "unknown")
        self.assertEqual(projection["evidence"]["verifiedEvidenceCount"], 0)

    def test_object_size_mismatch_is_unknown(self) -> None:
        raw = b"size-check"
        digest = hashlib.sha256(raw).hexdigest()
        _seed_evidence(
            self.conn, "ev", statement_sha="1" * 64, envelope_sha=digest,
            envelope_uri="objects://sha256/" + digest,
            envelope_size=len(raw) + 1)
        _seed_single_operation(
            self.conn, "op", basis=BASIS_JSON, status="succeeded",
            created_at="2026-01-01T00:00:10+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op",
            status="verified", statement_sha="1" * 64, envelope_sha=digest)
        store = ObjectStore(
            tempfile.mkdtemp(dir=self.tmp if hasattr(self, "tmp") else None))
        try:
            store.put(raw, digest)
            projection = pev.compute_per_evidence_gap(
                self.conn, "art", basis=BASIS, object_store=store)
            self.assertEqual(
                projection["evidence"]["items"][0]["status"], "unknown")
        finally:
            import shutil
            shutil.rmtree(store.root_dir, ignore_errors=True)

    def test_observation_time_includes_upstream_declared_at(self) -> None:
        _seed_evidence(
            self.conn, "ev", statement_sha="1" * 64,
            observed_at="2026-01-01T00:00:10+00:00")
        _seed_single_operation(
            self.conn, "op", basis=BASIS_JSON, status="succeeded",
            created_at="2026-01-01T00:00:11+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op",
            status="verified", statement_sha="1" * 64)
        _seed_upstream_declaration(
            self.conn, "op", "2026-01-01T00:00:30+00:00")
        projection = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS)
        self.assertEqual(
            projection["latestVerifiedObservedAt"],
            "2026-01-01T00:00:30+00:00")
        self.assertEqual(
            projection["latestObservedAt"],
            "2026-01-01T00:00:30+00:00")

    def test_plain_evidence_last_seen_is_not_an_observation_source(self) -> None:
        _seed_evidence(
            self.conn, "ev", statement_sha="1" * 64,
            observed_at="2026-01-01T00:00:10+00:00",
            last_seen_at="2026-01-01T00:00:50+00:00")
        _seed_single_operation(
            self.conn, "op", basis=BASIS_JSON, status="succeeded",
            created_at="2026-01-01T00:00:11+00:00")
        _seed_record(
            self.conn, evidence_id="ev", operation_id="op",
            status="verified", statement_sha="1" * 64)
        projection = pev.compute_per_evidence_gap(
            self.conn, "art", basis=BASIS)
        self.assertEqual(
            projection["evidence"]["items"][0]["observedAt"],
            "2026-01-01T00:00:10+00:00")
        self.assertEqual(
            projection["latestObservedAt"], "2026-01-01T00:00:10+00:00")
        self.assertEqual(
            projection["latestVerifiedObservedAt"],
            "2026-01-01T00:00:10+00:00")


class ExternalWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        conn = database.connect(self.db_path)
        database.migrate(conn)
        _seed_artifact(conn)
        _seed_scope(conn)
        self.store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        self.raw, self.envelope_sha, self.statement_sha = _bundle()
        self.store.put(self.raw, self.envelope_sha)
        request = _external_request(
            raw=self.raw, statement_sha=self.statement_sha,
            digest="sha256:" + ARTIFACT_DIGEST_HEX)
        self.request = request
        _seed_evidence(
            conn, "ev", statement_sha=self.statement_sha,
            envelope_sha=self.envelope_sha,
            envelope_uri="objects://sha256/" + self.envelope_sha,
            envelope_size=len(self.raw))
        _seed_single_operation(
            conn, "op", evidence_id="ev", statement_sha=self.statement_sha,
            basis=BASIS_JSON, status="running",
            lease_token="lease", attempt_count=1)
        conn.execute(
            "UPDATE operations SET request_json = ? WHERE id = 'op'",
            (json.dumps({
                "operationType": "verify-evidence",
                "target": {
                    "kind": "evidence", "artifactId": "art",
                    "evidenceId": "ev", "repositoryUri": REPOSITORY,
                    "digest": "sha256:" + self.statement_sha,
                },
                "verificationRequest": request,
                "expectedBasis": BASIS_JSON,
            }),))
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _claimed(self, **overrides) -> dict:
        value = {
            "id": "op", "target_id": "art", "target_uri": REPOSITORY,
            "target_digest": "sha256:" + self.statement_sha,
            "attempt_count": 1, "lease_token": "lease",
        }
        value.update(overrides)
        return value

    def test_verified_receipt_writes_one_single_record(self) -> None:
        worker = _worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = _receipt(
                dict(self.request, requestId="op"))
            result = worker._handle_verify_evidence(self._claimed())
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(len(result["per_evidence_records"]), 1)
        self.assertEqual(result["per_evidence_records"][0]["status"],
                         "verified")
        self.assertEqual(
            result["per_evidence_records"][0]["attempt_scope"], "single")

    def test_receipt_mismatch_is_execution_error(self) -> None:
        worker = _worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = {
                "status": "execution_error",
                "error_code": "verifier_identity_mismatch",
                "error_message": "mismatch",
                "trust": {},
            }
            result = worker._handle_verify_evidence(self._claimed())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(
            result["per_evidence_records"][0]["status"], "execution_error")

    def test_call_pre_binding_failure_writes_zero_records(self) -> None:
        worker = _worker(self.tmp.name, self.db_path)
        request = dict(self.request)
        request["statement"] = dict(request["statement"], sha256="9" * 64)
        with database.open_connection(self.db_path) as conn:
            payload = json.loads(conn.execute(
                "SELECT request_json FROM operations WHERE id='op'"
            ).fetchone()[0])
            payload["verificationRequest"] = request
            conn.execute(
                "UPDATE operations SET request_json = ? WHERE id = 'op'",
                (json.dumps(payload),))
            conn.commit()
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            result = worker._handle_verify_evidence(self._claimed())
            client.assert_not_called()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error_code"], "statement_mismatch")
        self.assertNotIn("per_evidence_records", result)

    def test_wrong_manifest_predicate_fails_before_call(self) -> None:
        with database.open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE evidence_records SET predicate_type = ? WHERE id='ev'",
                (pev.MANIFEST_PREDICATE,))
            payload = json.loads(conn.execute(
                "SELECT request_json FROM operations WHERE id='op'"
            ).fetchone()[0])
            payload["verificationRequest"]["statement"]["predicateType"] = \
                pev.MANIFEST_PREDICATE
            conn.execute(
                "UPDATE operations SET request_json = ? WHERE id='op'",
                (json.dumps(payload),))
            conn.commit()
        worker = _worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            result = worker._handle_verify_evidence(self._claimed())
            client.assert_not_called()
        self.assertEqual(result["error_code"], "wrong_predicate")
        self.assertNotIn("per_evidence_records", result)

    def test_missing_fixed_basis_fails_before_call(self) -> None:
        with database.open_connection(self.db_path) as conn:
            payload = json.loads(conn.execute(
                "SELECT request_json FROM operations WHERE id='op'"
            ).fetchone()[0])
            payload.pop("expectedBasis")
            conn.execute(
                "UPDATE operations SET request_json = ? WHERE id = 'op'",
                (json.dumps(payload),))
            conn.commit()
        worker = _worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            result = worker._handle_verify_evidence(self._claimed())
            client.assert_not_called()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error_code"], "verifier_basis_unavailable")
        self.assertNotIn("per_evidence_records", result)

    def test_current_basis_missing_fails_before_call_with_fixed_basis(
            self) -> None:
        worker = _worker(
            self.tmp.name, self.db_path, expected_signer_id=None)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            result = worker._handle_verify_evidence(self._claimed())
            client.assert_not_called()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error_code"], "verifier_basis_unavailable")
        self.assertNotIn("per_evidence_records", result)

    def test_worker_uses_fixed_basis_not_current_config(self) -> None:
        worker = _worker(
            self.tmp.name, self.db_path,
            expected_precise_policy_digest="changed",
            expected_signer_id="changed",
            expected_public_key_sha256="changed",
            expected_trust_anchor_digest="changed",
        )
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = _receipt(
                dict(self.request, requestId="op"))
            result = worker._handle_verify_evidence(self._claimed())
        self.assertEqual(result["status"], "succeeded")
        kwargs = client.return_value.verify_evidence.call_args.kwargs
        self.assertEqual(kwargs["expected_basis"], BASIS_JSON)
        record = result["per_evidence_records"][0]
        self.assertEqual(
            (record["precise_policy_digest"], record["signer_id"],
             record["public_key_sha256"], record["trust_anchor_digest"]),
            BASIS)

    def test_terminal_recheck_failure_replaces_receipt_with_one_error(self) -> None:
        worker = _worker(self.tmp.name, self.db_path)
        result = {
            "per_evidence_records": [{
                "evidence_id": "ev", "artifact_id": "art",
                "operation_id": "op", "attempt_scope": "single",
                "kind": "external-bundle", "status": "verified",
                "signature_object_sha256": "0" * 64,
                "precise_policy_digest": "p", "signer_id": "s",
                "public_key_sha256": "k", "trust_anchor_digest": "a",
                "details": {"objectSizeBytes": len(self.raw)},
                "verified_at": "x",
            }],
        }
        with database.open_connection(self.db_path) as conn:
            code = worker._verify_evidence_terminal_recheck(
                conn, self._claimed(), result)
        self.assertEqual(code, "evidence_identity_changed_in_flight")
        self.assertEqual(
            result["per_evidence_records"][0]["status"], "execution_error")
        self.assertEqual(
            result["per_evidence_records"][0]["error_code"], code)


class LeaseOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        conn = database.connect(self.db_path)
        database.migrate(conn)
        _seed_artifact(conn)
        _seed_scope(conn)
        _seed_evidence(conn, "ev")
        _seed_single_operation(
            conn, "op", basis=BASIS_JSON, status="running",
            lease_token="old", attempt_count=1)
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_lost_lease_writes_nothing_and_next_owner_finishes(self) -> None:
        with database.open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE operations SET lease_token='new' WHERE id='op'")
            conn.commit()
        with database.open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.assertFalse(finish_operation(
                conn, "op", "old", "succeeded"))
            conn.rollback()
        with database.open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT status FROM operations WHERE id='op'"
            ).fetchone()["status"], "running")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operation_events WHERE operation_id='op'"
            ).fetchone()[0], 0)
        with database.open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.assertTrue(finish_operation(
                conn, "op", "new", "succeeded"))
            conn.commit()
        with database.open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT status FROM operations WHERE id='op'"
            ).fetchone()["status"], "succeeded")

    def test_expired_lease_writes_nothing(self) -> None:
        with database.open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE operations SET lease_expires_at="
                "'2000-01-01T00:00:00+00:00' WHERE id='op'")
            conn.commit()
        with database.open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.assertFalse(finish_operation(
                conn, "op", "old", "succeeded"))
            conn.rollback()

    def test_empty_lease_expiry_writes_nothing(self) -> None:
        for value in (None, ""):
            with self.subTest(expiry=value):
                with database.open_connection(self.db_path) as conn:
                    conn.execute(
                        "UPDATE operations SET lease_expires_at = NULL, "
                        "status = 'running', lease_token = 'old' WHERE id='op'")
                    conn.execute(
                        "UPDATE operations SET lease_expires_at = ? WHERE id='op'",
                        (value,))
                    conn.commit()
                with database.open_connection(self.db_path) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    self.assertFalse(finish_operation(
                        conn, "op", "old", "succeeded"))
                    conn.rollback()
                with database.open_connection(self.db_path) as conn:
                    self.assertEqual(conn.execute(
                        "SELECT status FROM operations WHERE id='op'"
                    ).fetchone()["status"], "running")
                    self.assertEqual(conn.execute(
                        "SELECT COUNT(*) FROM operation_events "
                        "WHERE operation_id='op'").fetchone()[0], 0)


class ApiEnqueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        from tests.test_api import TestConfig
        self.config = TestConfig(self.tmp.name)
        self.config.ops_enabled = True
        self.config.ops_allowed_operation_types = ["verify-evidence"]
        self.config.ops_operation_type_allowed = lambda _t: True
        self.config.evidence_oci_repositories = []
        self.config.sync_applications = []
        self.config.trusted_upstreams = {}
        self.config.user_declared_upstreams_enabled = False
        self.config.expected_precise_policy_digest = "p"
        self.config.expected_signer_id = "s"
        self.config.expected_public_key_sha256 = "k"
        self.config.expected_trust_anchor_digest = "a"
        conn = database.connect(self.config.db_path)
        database.migrate(conn)
        _seed_artifact(conn)
        _seed_scope(conn)
        conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, "
            "subject_kind, subject_uri, subject_digest_algorithm, "
            "subject_digest_hex, predicate_type, producer_id, discovery_method, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json) VALUES ('ev','art','app','ociArtifact',?, 'sha256', "
            "?, 'https://cyclonedx.org/bom','crl-observation','crl_observation',"
            "?,1,?,?,1,"
            "?,'application/json','2026-01-01T00:00:00+00:00',"
            "'2026-01-01T00:00:00+00:00','discovered_unverified','{}')",
            (REPOSITORY, ARTIFACT_DIGEST_HEX, "1" * 64,
             "objects://sha256/" + "1" * 64, "1" * 64,
             "objects://sha256/" + "1" * 64))
        conn.commit()
        conn.close()
        from crl.api import _load_static_files, create_server
        _load_static_files()
        self.server = create_server(self.config, self.config.db_path)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.request = _external_request()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def _post(self, payload: dict, *, key: str | None = "key") -> tuple:
        body = json.dumps(payload).encode()
        headers = {
            "Content-Type": "application/json",
            "X-CRL-Admin-Token": self.config.admin_token,
        }
        if key is not None:
            headers["Idempotency-Key"] = key
        conn = http.client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=5)
        try:
            conn.request("POST", "/api/v1/operations", body=body,
                         headers=headers)
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            conn.close()

    def _get(self, path: str) -> tuple:
        conn = http.client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=5)
        try:
            conn.request("GET", path, headers={
                "X-CRL-Admin-Token": self.config.admin_token})
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            conn.close()

    def _counts(self) -> tuple[int, int, int]:
        conn = sqlite3.connect(self.config.db_path)
        try:
            return (
                conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0],
                conn.execute(
                    "SELECT COUNT(*) FROM operation_events").fetchone()[0],
                conn.execute(
                    "SELECT COUNT(*) FROM evidence_verification_records"
                ).fetchone()[0],
            )
        finally:
            conn.close()

    def _target(self) -> dict:
        return {
            "kind": "evidence", "artifactId": "art", "evidenceId": "ev",
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + "1" * 64,
        }

    def test_valid_external_enqueue_adds_one_operation_and_created_event(
            self) -> None:
        before = self._counts()
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        })
        self.assertEqual(status, 201)
        self.assertEqual(parsed["operationType"], "verify-evidence")
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])

    def test_manifest_enqueue_is_accepted_with_one_operation(self) -> None:
        before = self._counts()
        request = _external_request(kind=pev.MANIFEST_KIND)
        request["manifest"]["setDigest"] = pev.compute_set_digest_v1([
            pev.ManifestMember(
                "crl-observation", "https://cyclonedx.org/bom", "1" * 64)])
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": request,
        })
        self.assertEqual(status, 201)
        self.assertEqual(parsed["operationType"], "verify-evidence")
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])

    def test_invalid_request_is_invalid_not_rejected(self) -> None:
        before = self._counts()
        request = _external_request()
        request["statement"].pop("sha256")
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": request,
        })
        self.assertEqual(status, 400)
        self.assertNotEqual(parsed["error"]["code"], "rejected")
        self.assertEqual(self._counts(), before)

    def test_unknown_nested_field_is_not_echoed(self) -> None:
        request = _external_request()
        request["object"]["secretValue"] = "do-not-echo"
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": request,
        })
        self.assertEqual(status, 400)
        body = json.dumps(parsed)
        self.assertNotIn("secretValue", body)
        self.assertNotIn("do-not-echo", body)

    def test_enqueue_absolute_deadline_before_commit_closes_and_writes_zero(
            self) -> None:
        from contextlib import contextmanager
        from crl import api
        before = self._counts()
        real_commit = api_operations._commit_enqueue_transaction
        real_open = api.database.open_connection
        rollbacks: list[int] = []

        class _TrackedCommit:
            def __init__(self, connection):
                self._connection = connection

            def __getattr__(self, name):
                return getattr(self._connection, name)

            def rollback(self):
                rollbacks.append(1)
                return self._connection.rollback()

        @contextmanager
        def _tracked_open(path):
            with real_open(path) as connection:
                yield _TrackedCommit(connection)

        def _delayed_commit(conn, deadline_at, created):
            time.sleep(0.6)
            return real_commit(conn, deadline_at, created)

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(
                    api_operations, "_commit_enqueue_transaction", _delayed_commit), \
                mock.patch.object(
                    api.database, "open_connection", _tracked_open):
            with self.assertRaises(http.client.RemoteDisconnected):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                })
        self.assertEqual(self._counts(), before)
        self.assertEqual(rollbacks, [1])

    def test_committed_enqueue_after_deadline_never_rolls_back(self) -> None:
        from contextlib import contextmanager
        from crl import api
        before = self._counts()
        real_open = api.database.open_connection
        rollbacks: list[int] = []

        class _SlowCommit:
            def __init__(self, connection):
                self._connection = connection

            def __getattr__(self, name):
                return getattr(self._connection, name)

            def commit(self):
                time.sleep(0.9)
                return self._connection.commit()

            def rollback(self):
                rollbacks.append(1)
                return self._connection.rollback()

        @contextmanager
        def _slow_open(path):
            with real_open(path) as connection:
                yield _SlowCommit(connection)

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(api.database, "open_connection", _slow_open):
            with self.assertRaises(http.client.RemoteDisconnected):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                })
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])
        self.assertEqual(rollbacks, [])

    def test_enqueue_deadline_origin_is_accept_not_handler_entry(self) -> None:
        from crl import api
        before = self._counts()
        body = json.dumps({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        }).encode()
        head = (
            "POST /api/v1/operations HTTP/1.0\r\n"
            f"Host: {self.config.listen_host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"X-CRL-Admin-Token: {self.config.admin_token}\r\n"
            "Idempotency-Key: accept-anchor\r\n\r\n"
        ).encode()
        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4):
            sock = socket.create_connection(
                (self.config.listen_host, self.server.server_address[1]),
                timeout=5)
            try:
                time.sleep(0.8)
                sock.sendall(head + body)
                sock.settimeout(3)
                self.assertEqual(sock.recv(4096), b"")
            finally:
                sock.close()
        self.assertEqual(self._counts(), before)

    def test_enqueue_commit_then_late_response_is_dropped(self) -> None:
        from crl import api
        before = self._counts()
        real_end_headers = api._Handler.end_headers

        def _delayed_end_headers(handler):
            real_end_headers(handler)
            time.sleep(0.6)

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(
                    api._Handler, "end_headers", _delayed_end_headers):
            with self.assertRaises((
                    http.client.RemoteDisconnected,
                    http.client.IncompleteRead)):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                })
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])

    def test_response_header_flush_rechecks_the_same_absolute_deadline(
            self) -> None:
        from crl import api
        before = self._counts()
        real_send_response = api._Handler.send_response

        def _delayed_send_response(handler, code, message=None):
            result = real_send_response(handler, code, message)
            time.sleep(0.6)
            return result

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(
                    api._Handler, "send_response", _delayed_send_response):
            with self.assertRaises(http.client.RemoteDisconnected):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                })
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])

    def test_enqueue_commit_then_idempotent_replay_does_not_rollback(
            self) -> None:
        before = self._counts()
        first = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        }, key="stable-key")
        self.assertEqual(first[0], 201)
        after_first = self._counts()
        self.assertEqual(after_first[0], before[0] + 1)
        second = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        }, key="stable-key")
        self.assertEqual(second[0], 200)
        self.assertEqual(second[1]["id"], first[1]["id"])
        self.assertEqual(self._counts(), after_first)

    def test_enqueue_idempotent_replay_after_original_deadline_returns_same(
            self) -> None:
        from crl import api
        before = self._counts()
        first = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        }, key="late-replay")
        self.assertEqual(first[0], 201)
        after_first = self._counts()
        self.assertEqual(after_first[0], before[0] + 1)
        real_commit = api_operations._commit_enqueue_transaction

        def _delayed_commit(conn, deadline_at, created):
            time.sleep(0.6)
            return real_commit(conn, deadline_at, created)

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(
                    api_operations, "_commit_enqueue_transaction", _delayed_commit):
            with self.assertRaises(http.client.RemoteDisconnected):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                }, key="late-replay")
        self.assertEqual(self._counts(), after_first)
        with database.open_connection(self.config.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operations WHERE idempotency_key = ?",
                ("late-replay",)).fetchone()[0], 1)

    def test_raw_request_and_client_request_id_do_not_reach_sqlite(
            self) -> None:
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        })
        self.assertEqual(status, 201)
        with database.open_connection(self.config.db_path) as conn:
            stored = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (parsed["id"],)).fetchone()[0]
            event_details = [
                row["details_json"] for row in conn.execute(
                    "SELECT details_json FROM operation_events "
                    "WHERE operation_id = ?", (parsed["id"],)).fetchall()]
        self.assertNotIn("bytes", stored)
        self.assertNotIn(self.request["object"]["bytes"][:32], stored)
        self.assertNotIn("req-1", stored)
        self.assertNotIn("req-1", json.dumps(event_details))
        detail_status, detail = self._get(
            f"/api/v1/operations/{parsed['id']}")
        self.assertEqual(detail_status, 200)
        public = json.dumps(detail)
        self.assertNotIn("bytes", public)
        self.assertNotIn(self.request["object"]["bytes"][:32], public)
        self.assertNotIn("req-1", public)

    def test_predicate_type_must_be_absolute_uri(self) -> None:
        request = _external_request(predicate="cyclonedx")
        before = self._counts()
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": request,
        })
        self.assertEqual(status, 400)
        self.assertEqual(parsed["error"]["code"], "predicate_type_invalid")
        self.assertEqual(self._counts(), before)

    def test_predicate_type_rejects_bad_escape_control_and_relative(
            self) -> None:
        before = self._counts()
        invalid = [
            "cyclonedx",
            "//example.test/bom",
            "https:///bom",
            "https://example.test/%zz",
            "https://example.test/a b",
            "https://example.test/a\\b",
            "https://example.test/\x01",
            "https://user@example.test/bom",
            "https://example.test/[bom]",
            "https://example.test/a%2",
            "https://example.test/a[b]/c",
        ]
        for vector in invalid:
            with self.subTest(predicate=vector):
                status, parsed = self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": _external_request(predicate=vector),
                })
                self.assertEqual(status, 400)
                self.assertEqual(
                    parsed["error"]["code"], "predicate_type_invalid")
                self.assertNotIn(vector, json.dumps(parsed))
        self.assertEqual(self._counts(), before)

    def test_accept_instant_anchors_deadline_with_late_request_bytes(self) -> None:
        from crl import api
        before = self._counts()
        body = json.dumps({
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        }).encode()
        head = (
            "POST /api/v1/operations HTTP/1.0\r\n"
            f"Host: {self.config.listen_host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"X-CRL-Admin-Token: {self.config.admin_token}\r\n"
            "Idempotency-Key: late-headers\r\n\r\n"
        ).encode()
        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4):
            sock = socket.create_connection(
                (self.config.listen_host, self.server.server_address[1]),
                timeout=5)
            try:
                time.sleep(0.7)
                sock.sendall(head + body)
                sock.settimeout(3)
                self.assertEqual(sock.recv(4096), b"")
            finally:
                sock.close()
        self.assertEqual(self._counts(), before)

    def test_commit_that_crosses_deadline_drops_response_keeps_operation(
            self) -> None:
        from contextlib import contextmanager
        from crl import api
        before = self._counts()
        real_open = api.database.open_connection

        class _SlowCommit:
            def __init__(self, connection):
                self._connection = connection

            def __getattr__(self, name):
                return getattr(self._connection, name)

            def commit(self):
                time.sleep(0.9)
                return self._connection.commit()

        @contextmanager
        def _slow_open(path):
            with real_open(path) as connection:
                yield _SlowCommit(connection)

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(api.database, "open_connection", _slow_open):
            with self.assertRaises(http.client.RemoteDisconnected):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                })
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])

    def test_response_write_uses_the_same_absolute_deadline(self) -> None:
        from crl import api
        before = self._counts()
        real_response = api._Handler._json_response

        def _delayed(self, status, obj, body, **kwargs):
            time.sleep(0.6)
            return real_response(self, status, obj, body, **kwargs)

        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.4), \
                mock.patch.object(api._Handler, "_json_response", _delayed):
            with self.assertRaises(http.client.RemoteDisconnected):
                self._post({
                    "operationType": "verify-evidence",
                    "target": self._target(),
                    "request": self.request,
                })
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2], before[2])

    def test_idempotent_replay_after_original_deadline_uses_new_accept_anchor(
            self) -> None:
        from crl import api
        before = self._counts()
        payload = {
            "operationType": "verify-evidence",
            "target": self._target(),
            "request": self.request,
        }
        with mock.patch.object(api_operations, "ENQUEUE_TOTAL_DEADLINE_SECONDS", 0.5):
            first = self._post(payload, key="real-late-replay")
            self.assertEqual(first[0], 201)
            after_first = self._counts()
            time.sleep(0.7)
            second = self._post(payload, key="real-late-replay")
        self.assertEqual(second[0], 200)
        self.assertEqual(second[1]["id"], first[1]["id"])
        self.assertEqual(self._counts(), after_first)
        self.assertEqual(after_first[0], before[0] + 1)


class ReceiptBindingTests(unittest.TestCase):
    def _client(self):
        from crl.verifier_client import VerifierClient
        return VerifierClient("http://127.0.0.1:4961", "token")

    def test_off_origin_is_execution_error_with_zero_trust(self) -> None:
        client = self._client()
        request = _external_request()
        with mock.patch.object(
                client, "_post_json",
                side_effect=__import__(
                    "crl.verifier_client", fromlist=["VerifierError"]
                ).VerifierError("verifier_origin_mismatch", "off origin")):
            result = client.verify_evidence(
                request, expected_basis=BASIS_JSON)
        self.assertEqual(result["status"], "execution_error")

    def test_basis_mismatch_is_execution_error(self) -> None:
        client = self._client()
        request = _external_request()
        receipt = _receipt(
            request, status="rejected",
            basis=dict(BASIS_JSON, signerId="other"))
        client._post_json = lambda *a, **k: (200, receipt)
        result = client.verify_evidence(
            request, expected_basis=BASIS_JSON)
        self.assertEqual(result["status"], "execution_error")

    def test_incomplete_read_is_execution_error(self) -> None:
        client = self._client()
        request = _external_request()

        class _Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def geturl(self):
                return "http://127.0.0.1:4961/v1/verify-evidence"

            def read(self, *_args):
                raise http.client.IncompleteRead(b"partial", 10)

        class _Opener:
            def open(self, *_args, **_kwargs):
                return _Response()

        client._opener = _Opener()
        result = client.verify_evidence(
            request, expected_basis=BASIS_JSON)
        self.assertEqual(result["status"], "execution_error")
        self.assertNotIn("IncompleteRead", result["error_message"])

    def test_client_exception_message_is_fixed_without_echo(self) -> None:
        from crl.verifier_client import VerifierError
        client = self._client()
        request = _external_request()
        with mock.patch.object(
                client, "_post_json",
                side_effect=VerifierError(
                    "verifier_network_error",
                    "failed https://user:secret@verifier.internal/token")):
            result = client.verify_evidence(
                request, expected_basis=BASIS_JSON)
        self.assertEqual(result["status"], "execution_error")
        self.assertEqual(
            result["error_message"],
            "precise verification request failed")
        self.assertNotIn("secret", result["error_message"])
        self.assertNotIn("https://", result["error_message"])


class NamedCounterexampleTests(unittest.TestCase):
    def _run_case(self, case, method: str) -> None:
        result = unittest.TestResult()
        case(method).run(result)
        self.assertFalse(
            result.failures or result.errors,
            msg=f"{result.failures}{result.errors}")

    def test_r5_classify_release(self) -> None:
        self._run_case(
            ServiceDeadlineTests,
            "test_read_body_timeout_releases_once_and_accepts_next")
        self._run_case(
            ServiceDeadlineTests,
            "test_write_back_after_total_aborts_without_response")
        self._run_case(
            ServiceDeadlineTests,
            "test_read_body_absolute_deadline_stops_continuous_progress")
        self._run_case(
            ServiceDeadlineTests,
            "test_read_body_total_deadline_stops_continuous_progress")
        self._run_case(
            ServiceDeadlineTests,
            "test_slow_write_back_is_stopped_by_absolute_deadline")
        self._run_case(
            ServiceDeadlineTests,
            "test_concurrent_timeouts_release_each_role_slot_once")
        self._run_case(
            ServiceDeadlineTests,
            "test_slow_to_classification_transfer_races_lease_release_once")

    def test_r6_external_basis_switch(self) -> None:
        self._run_case(
            ExternalWorkerTests,
            "test_current_basis_missing_fails_before_call_with_fixed_basis")
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            database.migrate(conn)
            _seed_artifact(conn)
            _seed_evidence(conn, "ev", statement_sha="1" * 64)
            old_basis = dict(BASIS_JSON, signerId="old")
            _seed_single_operation(
                conn, "op-old", basis=old_basis, status="succeeded",
                created_at="2026-01-01T00:00:10+00:00")
            _seed_record(
                conn, evidence_id="ev", operation_id="op-old",
                status="verified", basis=old_basis)
            switched = pev.compute_per_evidence_gap(
                conn, "art", basis=BASIS)
            self.assertEqual(
                switched["evidence"]["items"][0]["status"], "unverified")
            _seed_single_operation(
                conn, "op-new", basis=BASIS_JSON, status="running",
                created_at="2026-01-01T00:00:20+00:00")
            pending = pev.compute_per_evidence_gap(
                conn, "art", basis=BASIS)
            self.assertEqual(
                pending["evidence"]["items"][0]["status"], "unknown")
        finally:
            conn.close()

    def test_r6_external_lease_lost(self) -> None:
        self._run_case(
            LeaseOwnershipTests,
            "test_lost_lease_writes_nothing_and_next_owner_finishes")
        self._run_case(
            LeaseOwnershipTests,
            "test_empty_lease_expiry_writes_nothing")
        self._run_case(
            FormalWorkerDispatchTests,
            "test_lease_lost_before_terminal_transaction_evaluates_no_scope")

    def test_r6_head_at_6s(self) -> None:
        module = _load_service("verifier_head_case", "verifier_service.py")
        controller = module.AdmissionController()
        slot = controller.admit_new()
        controller.classify(slot, "health")
        controller.slow = module.SLOW_SLOTS
        classification = controller.admit_new()
        self.assertEqual(classification, "classification")
        clock = [6.0]
        original = module.time.monotonic
        module.time.monotonic = lambda: clock[0]
        try:
            clock[0] = 10.9
            role = controller.classify(
                classification, "precise",
                classification_started_at=6.0)
            self.assertEqual(role, "precise")
            controller.release(role)
        finally:
            module.time.monotonic = original

    def test_r6_enqueue_deadline_boundary_is_zero_before_commit(self) -> None:
        self._run_case(
            ApiEnqueueTests,
            "test_enqueue_absolute_deadline_before_commit_closes_and_writes_zero")
        self._run_case(
            ApiEnqueueTests,
            "test_commit_that_crosses_deadline_drops_response_keeps_operation")
        self._run_case(
            ApiEnqueueTests,
            "test_committed_enqueue_after_deadline_never_rolls_back")
        self._run_case(
            ApiEnqueueTests,
            "test_response_header_flush_rechecks_the_same_absolute_deadline")
        self._run_case(
            ApiEnqueueTests, "test_enqueue_commit_then_late_response_is_dropped")
        self._run_case(
            ApiEnqueueTests,
            "test_enqueue_idempotent_replay_after_original_deadline_returns_same")

    def test_r6_legacy_overload_503(self) -> None:
        self._run_case(
            ServiceDeadlineTests,
            "test_legacy_full_wait_returns_503_after_five_seconds_and_releases")
        self._run_case(
            ServiceDeadlineTests,
            "test_slow_to_classification_transfer_races_lease_release_once")
        self._run_case(
            ServiceDeadlineTests,
            "test_stale_stage_timer_callback_cannot_release_after_transfer")
        self._run_case(
            AdmissionControllerTests,
            "test_legacy_wait_starts_when_legacy_is_full")
        self._run_case(
            AdmissionControllerTests,
            "test_legacy_grant_rechecks_absolute_deadline_under_lock")
        self._run_case(
            AdmissionControllerTests,
            "test_legacy_full_wait_deadline_is_anchored_inside_full_lock")
        self._run_case(
            AdmissionControllerTests,
            "test_legacy_slot_release_at_anchored_deadline_does_not_grant")
        self._run_case(
            AdmissionControllerTests,
            "test_legacy_full_switches_phase_before_due_classification_timer")
        self._run_case(
            AdmissionControllerTests,
            "test_legacy_deadline_slot_release_does_not_grant_under_lease")
        self._run_case(
            AdmissionControllerTests,
            "test_lease_and_controller_share_one_admission_lock_domain")
        self._run_case(
            AdmissionControllerTests,
            "test_callback_between_full_decision_and_generation_swap_sees_new_phase")
        self._run_case(
            AdmissionControllerTests,
            "test_stale_callback_and_full_wait_finish_without_deadlock")

    def test_r6_receipt_off_origin(self) -> None:
        self._run_case(
            ReceiptBindingTests,
            "test_off_origin_is_execution_error_with_zero_trust")

    def test_r6_receipt_basis_mismatch(self) -> None:
        self._run_case(
            ReceiptBindingTests, "test_basis_mismatch_is_execution_error")

    def test_r6_request_invalid_not_rejected(self) -> None:
        self._run_case(
            RequestAndHashTests, "test_missing_statement_sha_is_invalid")
        self._run_case(
            ApiEnqueueTests, "test_predicate_type_must_be_absolute_uri")
        self._run_case(
            ApiEnqueueTests,
            "test_predicate_type_rejects_bad_escape_control_and_relative")

    def test_r6_wrong_predicate_write_set(self) -> None:
        self._run_case(
            ExternalWorkerTests,
            "test_wrong_manifest_predicate_fails_before_call")

    def test_r6_scope_inactive_inflight(self) -> None:
        self._run_case(
            FormalWorkerDispatchTests,
            "test_formal_dispatch_allows_inactive_recovery")
        self._run_case(
            FormalWorkerDispatchTests,
            "test_first_claim_inactive_is_precall_execution_error")
        self._run_case(
            FormalWorkerDispatchTests,
            "test_missing_membership_at_claim_is_precall_execution_error")
        self._run_case(
            FormalWorkerDispatchTests,
            "test_claim_scope_decision_is_committed_with_the_lease")

    def test_r6_enqueue_write_boundary(self) -> None:
        self._run_case(
            ApiEnqueueTests,
            "test_valid_external_enqueue_adds_one_operation_and_created_event")

    def test_r6_hash_nonascii_vector(self) -> None:
        self._run_case(
            RequestAndHashTests, "test_non_ascii_identity_vector")

    def test_r5_gap_20_50(self) -> None:
        self._run_case(
            CurrentnessTests,
            "test_gap_times_20_and_50_without_pagination_effect")
        self._run_case(
            CurrentnessTests,
            "test_plain_evidence_last_seen_is_not_an_observation_source")

    def test_r5_error_no_echo(self) -> None:
        self._run_case(
            RequestAndHashTests, "test_unknown_nested_field_is_not_echoed")

    def test_r5_count_hash_unique(self) -> None:
        self._run_case(
            RequestAndHashTests,
            "test_duplicate_identity_does_not_change_digest")

    def test_r6_manifest_enqueue_accepted(self) -> None:
        self._run_case(
            ApiEnqueueTests,
            "test_manifest_enqueue_is_accepted_with_one_operation")


class FormalWorkerDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.conn = database.connect(self.db_path)
        database.migrate(self.conn)
        _seed_artifact(self.conn)
        _seed_scope(self.conn)
        self.store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        self.raw, self.envelope_sha, self.statement_sha = _bundle()
        self.store.put(self.raw, self.envelope_sha)
        _seed_evidence(
            self.conn, "ev", statement_sha=self.statement_sha,
            envelope_sha=self.envelope_sha,
            envelope_uri="objects://sha256/" + self.envelope_sha,
            envelope_size=len(self.raw))
        self.request = _external_request(
            raw=self.raw, statement_sha=self.statement_sha)
        self.conn.commit()

    def tearDown(self) -> None:
        self.conn.close()

    def _insert(self, status: str, lease: str | None,
                expires: str | None) -> None:
        _seed_single_operation(
            self.conn, "op", evidence_id="ev",
            statement_sha=self.statement_sha, basis=BASIS_JSON,
            status=status, lease_token=lease,
            attempt_count=1 if status == "running" else 0)
        self.conn.execute(
            "UPDATE operations SET request_json = ?, lease_expires_at = ? "
            "WHERE id = 'op'",
            (json.dumps(_operation_payload(
                self.request, statement_sha=self.statement_sha)), expires))
        self.conn.commit()

    def _claim(self) -> dict:
        from crl.operations.queue import claim_next
        with database.open_connection(self.db_path) as conn:
            claimed = claim_next(
                conn, "formal-worker", 300, operation_id="op")
        self.assertIsNotNone(claimed)
        return claimed

    def _run(self, receipt: dict) -> int:
        claimed = self._claim()
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = receipt
            return worker._execute(claimed)

    def _row(self) -> sqlite3.Row:
        return self.conn.execute(
            "SELECT status, error_code FROM operations WHERE id = 'op'"
        ).fetchone()

    def _records(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT status, error_code FROM evidence_verification_records "
            "WHERE operation_id = 'op'").fetchall()

    def test_formal_dispatch_allows_inactive_recovery(self) -> None:
        self.conn.execute(
            "UPDATE scope_repositories SET status = 'inactive'")
        self._insert("running", "OLD", "2000-01-01T00:00:00+00:00")
        claimed = self._claim()
        self.assertTrue(claimed["recovered"])
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = _receipt(
                dict(self.request, requestId="op"))
            self.assertEqual(worker._execute(claimed), 0)
        self.assertEqual(self._row()["status"], "succeeded")
        self.assertEqual([row["status"] for row in self._records()],
                         ["verified"])

    def test_first_claim_inactive_is_precall_execution_error(self) -> None:
        self.conn.execute(
            "UPDATE scope_repositories SET status = 'inactive'")
        self._insert("queued", None, None)
        claimed = self._claim()
        self.assertFalse(claimed["recovered"])
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            self.assertEqual(worker._execute(claimed), 1)
            client.assert_not_called()
        row = self._row()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "repository_inactive")
        self.assertEqual(self._records(), [])

    def test_first_claim_then_inactive_still_member_continues(self) -> None:
        self._insert("queued", None, None)
        claimed = self._claim()
        self.assertFalse(claimed["recovered"])
        self.assertTrue(claimed.get("lease_token"))
        self.conn.execute(
            "UPDATE scope_repositories SET status = 'inactive'")
        self.conn.commit()
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = _receipt(
                dict(self.request, requestId="op"))
            self.assertEqual(worker._execute(claimed), 0)
            client.return_value.verify_evidence.assert_called_once()
        self.assertEqual(self._row()["status"], "succeeded")
        self.assertEqual([row["status"] for row in self._records()],
                         ["verified"])

    def test_missing_membership_at_claim_is_precall_execution_error(
            self) -> None:
        self._insert("queued", None, None)
        claimed = self._claim()
        self.conn.execute("DELETE FROM scope_repositories")
        self.conn.commit()
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            self.assertEqual(worker._execute(claimed), 1)
            client.assert_not_called()
        row = self._row()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "repository_not_in_scope")
        self.assertEqual(self._records(), [])

    def test_lease_lost_before_terminal_transaction_evaluates_no_scope(
            self) -> None:
        self._insert("queued", None, None)
        claimed = self._claim()
        self.conn.execute(
            "UPDATE operations SET lease_token = 'OTHER' WHERE id = 'op'")
        self.conn.commit()
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch(
                "crl.worker.Worker._managed_scope_recheck_in_tx",
                side_effect=AssertionError("scope must not be evaluated")), \
                mock.patch(
                    "crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = _receipt(
                dict(self.request, requestId="op"))
            self.assertEqual(worker._execute(claimed), 1)
        row = self._row()
        self.assertEqual(row["status"], "running")
        self.assertEqual(self._records(), [])

    def test_missing_fixed_basis_on_formal_path_writes_zero_rows(self) -> None:
        self._insert("queued", None, None)
        payload = json.loads(self.conn.execute(
            "SELECT request_json FROM operations WHERE id='op'"
        ).fetchone()[0])
        payload.pop("expectedBasis")
        self.conn.execute(
            "UPDATE operations SET request_json = ? WHERE id='op'",
            (json.dumps(payload),))
        self.conn.commit()
        claimed = self._claim()
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            self.assertEqual(worker._execute(claimed), 1)
            client.assert_not_called()
        self.assertEqual(self._row()["error_code"],
                         "verifier_basis_unavailable")
        self.assertEqual(self._records(), [])

    def test_no_trust_receipt_writes_one_execution_error(self) -> None:
        self._insert("queued", None, None)
        exit_code = self._run({
            "status": "execution_error",
            "error_code": "verifier_timeout",
            "error_message": "precise verification request failed",
            "trust": {},
        })
        self.assertEqual(exit_code, 1)
        records = self._records()
        self.assertEqual([row["status"] for row in records],
                         ["execution_error"])
        self.assertNotEqual(records[0]["error_code"],
                            "verifier_basis_changed_in_flight")

    def test_incomplete_read_on_formal_path_writes_one_row(self) -> None:
        self._insert("queued", None, None)
        from crl.verifier_client import VerifierClient
        client = VerifierClient(
            "https://verifier.internal:4961", "token")

        class _Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def geturl(self):
                return "https://verifier.internal:4961/v1/verify-evidence"

            def read(self, *_args):
                raise http.client.IncompleteRead(b"partial", 10)

        class _Opener:
            def open(self, *_args, **_kwargs):
                return _Response()

        client._opener = _Opener()
        claimed = self._claim()
        worker = _formal_worker(self.tmp.name, self.db_path)
        with mock.patch(
                "crl.verifier_client.VerifierClient", return_value=client):
            self.assertEqual(worker._execute(claimed), 1)
        records = self._records()
        self.assertEqual([row["status"] for row in records],
                         ["execution_error"])
        self.assertEqual(records[0]["error_code"],
                         "verifier_malformed_response")

    def test_object_corruption_and_no_receipt_are_distinct(self) -> None:
        self._insert("queued", None, None)
        claimed = self._claim()
        worker = _formal_worker(self.tmp.name, self.db_path)
        object_path = self.store._object_path(self.envelope_sha)

        def corrupt_then_verify(request, **_kwargs):
            object_path.write_bytes(b"corrupt-after-call")
            return _receipt(dict(request, requestId="op"))

        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.side_effect = \
                corrupt_then_verify
            self.assertEqual(worker._execute(claimed), 1)
        corrupted = self._records()
        self.assertEqual([row["status"] for row in corrupted],
                         ["execution_error"])
        self.assertEqual(corrupted[0]["error_code"],
                         "evidence_object_changed_in_flight")

        self.conn.execute(
            "DELETE FROM evidence_verification_records WHERE operation_id='op'")
        self.conn.execute(
            "UPDATE operations SET status='queued', lease_token=NULL, "
            "lease_expires_at=NULL WHERE id='op'")
        self.conn.commit()
        object_path.write_bytes(self.raw)
        exit_code = self._run({
            "status": "execution_error",
            "error_code": "verifier_timeout",
            "error_message": "precise verification request failed",
            "trust": {},
        })
        self.assertEqual(exit_code, 1)
        unchanged = self._records()
        self.assertEqual([row["status"] for row in unchanged],
                         ["execution_error"])
        self.assertEqual(unchanged[0]["error_code"], "verifier_timeout")
        self.assertNotEqual(corrupted[0]["error_code"],
                            unchanged[0]["error_code"])

    def test_identity_drift_producer_and_predicate_downgrades_recheck(
            self) -> None:
        self._insert("queued", None, None)
        for column, value in (
                ("producer_id", "other-vendor"),
                ("predicate_type", "https://slsa.dev/provenance/v1")):
            with self.subTest(column=column):
                self.conn.execute(
                    "DELETE FROM evidence_verification_records "
                    "WHERE operation_id='op'")
                self.conn.execute(
                    "UPDATE operations SET status='queued', lease_token=NULL, "
                    "lease_expires_at=NULL, error_code=NULL WHERE id='op'")
                self.conn.execute(
                    "UPDATE evidence_records SET producer_id='vendor', "
                    "predicate_type='https://cyclonedx.org/bom' WHERE id='ev'")
                self.conn.commit()
                claimed = self._claim()
                worker = _formal_worker(self.tmp.name, self.db_path)

                def drift_then_verify(request, *, _column=column, _value=value,
                                      **_kwargs):
                    self.conn.execute(
                        f"UPDATE evidence_records SET {_column}=? WHERE id='ev'",
                        (_value,))
                    self.conn.commit()
                    return _receipt(dict(request, requestId="op"))

                with mock.patch("crl.verifier_client.VerifierClient") as client:
                    client.return_value.verify_evidence.side_effect = \
                        drift_then_verify
                    self.assertEqual(worker._execute(claimed), 1)
                records = self._records()
                self.assertEqual([row["status"] for row in records],
                                 ["execution_error"])
                self.assertEqual(records[0]["error_code"],
                                 "evidence_identity_changed_in_flight")

    def test_claim_scope_decision_is_committed_with_the_lease(self) -> None:
        self._insert("queued", None, None)
        self.conn.execute("DELETE FROM scope_repositories")
        self.conn.commit()
        from crl.operations.queue import claim_next
        with database.open_connection(self.db_path) as conn:
            claimed = claim_next(
                conn, "formal-worker", 300, operation_id="op")
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed.get("precommit_error"),
                         "repository_not_in_scope")
        row = self._row()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "repository_not_in_scope")
        events = [event["event_type"] for event in self.conn.execute(
            "SELECT event_type FROM operation_events "
            "WHERE operation_id='op' ORDER BY sequence").fetchall()]
        self.assertNotIn("claimed", events)
        with database.open_connection(self.db_path) as conn:
            self.assertIsNone(claim_next(
                conn, "formal-worker", 300, operation_id="op"))


class ProductVerticalPathTests(unittest.TestCase):
    def test_success_and_critical_failure_component_path(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        try:
            db_path = os.path.join(tmp.name, "crl.db")
            conn = database.connect(db_path)
            database.migrate(conn)
            _seed_artifact(conn)
            _seed_scope(conn)
            store = ObjectStore(os.path.join(tmp.name, "objects"))
            raw, envelope_sha, statement_sha = _bundle()
            store.put(raw, envelope_sha)
            _seed_evidence(
                conn, "ev", statement_sha=statement_sha,
                envelope_sha=envelope_sha,
                envelope_uri="objects://sha256/" + envelope_sha,
                envelope_size=len(raw))
            request = _external_request(
                raw=raw, statement_sha=statement_sha)
            _seed_single_operation(
                conn, "op", statement_sha=statement_sha,
                basis=BASIS_JSON, status="running",
                lease_token="lease", attempt_count=1)
            conn.execute(
                "UPDATE operations SET request_json = ? WHERE id='op'",
                (json.dumps({
                    "operationType": "verify-evidence",
                    "target": {
                        "kind": "evidence", "artifactId": "art",
                        "evidenceId": "ev", "repositoryUri": REPOSITORY,
                        "digest": "sha256:" + statement_sha,
                    },
                    "verificationRequest": request,
                    "expectedBasis": BASIS_JSON,
                }),))
            conn.commit()
            worker = _worker(tmp.name, db_path)
            claimed = {
                "id": "op", "target_id": "art", "target_uri": REPOSITORY,
                "target_digest": "sha256:" + statement_sha,
                "attempt_count": 1, "lease_token": "lease",
            }
            with mock.patch("crl.verifier_client.VerifierClient") as client:
                client.return_value.verify_evidence.return_value = _receipt(
                    dict(request, requestId="op"))
                result = worker._handle_verify_evidence(claimed)
            self.assertEqual(result["status"], "succeeded")
            for record in result["per_evidence_records"]:
                pev.append_verification_record(
                    conn, evidence_id=record["evidence_id"],
                    artifact_id=record["artifact_id"],
                    operation_id=record["operation_id"],
                    attempt_scope=record["attempt_scope"],
                    kind=record["kind"], status=record["status"],
                    signature_object_sha256=record["signature_object_sha256"],
                    precise_policy_digest=record["precise_policy_digest"],
                    signer_id=record["signer_id"],
                    public_key_sha256=record["public_key_sha256"],
                    trust_anchor_digest=record["trust_anchor_digest"],
                    details=record["details"],
                    verified_at=record["verified_at"],
                )
            conn.commit()
            projection = pev.compute_per_evidence_gap(
                conn, "art", basis=BASIS, object_store=store)
            self.assertEqual(
                projection["evidence"]["verifiedEvidenceCount"], 1)
            self.assertEqual(
                projection["evidence"]["verifiedEvidenceSetDigestVersion"],
                "v1")
            conn.close()
        finally:
            tmp.cleanup()


class ProductVerticalPathRealTests(unittest.TestCase):
    def setUp(self) -> None:
        from tests.test_api import TestConfig
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = TestConfig(self.tmp.name)
        self.config.ops_enabled = True
        self.config.ops_allowed_operation_types = ["verify-evidence"]
        self.config.ops_operation_type_allowed = lambda _t: True
        self.config.ops_allow_tool_operations = False
        self.config.ops_signing_enabled = False
        self.config.evidence_oci_repositories = []
        self.config.sync_applications = []
        self.config.trusted_upstreams = {}
        self.config.trusted_vendors = []
        self.config.user_declared_upstreams_enabled = False
        self.config.trusted_upstream_options_for_repository = lambda _u: []
        self.config.local_registry_origin_for_repository = lambda _u: None
        self.config.expected_precise_policy_digest = "p"
        self.config.expected_signer_id = "s"
        self.config.expected_public_key_sha256 = "k"
        self.config.expected_trust_anchor_digest = "a"
        self.artifact_id = "art-" + "a" * 64
        conn = database.connect(self.config.db_path)
        database.migrate(conn)
        conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
        conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (self.artifact_id, REPOSITORY, ARTIFACT_DIGEST_HEX))
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-scope','sync-repository-selection','ociRepository',?,"
            "?, '{}','test','scope-key','succeeded','x','x','x')",
            (REPOSITORY, self.artifact_id))
        conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id, status) "
            "VALUES (?, 'oci.default', 'app', 'x', 'op-scope', 'active')",
            (REPOSITORY,))
        self.store = ObjectStore(self.config.objects_dir)
        self.raw, self.envelope_sha, self.statement_sha = _bundle()
        self.store.put(self.raw, self.envelope_sha)
        _seed_evidence(
            conn, "ev", artifact_id=self.artifact_id,
            statement_sha=self.statement_sha,
            envelope_sha=self.envelope_sha,
            envelope_uri="objects://sha256/" + self.envelope_sha,
            envelope_size=len(self.raw))
        conn.commit()
        conn.close()
        from crl.api import _load_static_files, create_server
        _load_static_files()
        self.server = create_server(self.config, self.config.db_path)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _post(self, request: dict) -> tuple:
        body = json.dumps({
            "operationType": "verify-evidence",
            "target": {
                "kind": "evidence", "artifactId": self.artifact_id,
                "evidenceId": "ev", "repositoryUri": REPOSITORY,
                "digest": "sha256:" + self.statement_sha,
            },
            "request": request,
        }).encode()
        conn = http.client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=5)
        try:
            conn.request("POST", "/api/v1/operations", body=body, headers={
                "Content-Type": "application/json",
                "X-CRL-Admin-Token": self.config.admin_token,
                "Idempotency-Key": "product-path",
            })
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            conn.close()

    def _get(self, path: str) -> tuple:
        conn = http.client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=5)
        try:
            conn.request("GET", path)
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            conn.close()

    def test_success_path_is_visible_through_product_gap_api(self) -> None:
        from crl.operations.queue import claim_next
        request = _external_request(
            raw=self.raw, statement_sha=self.statement_sha)
        status, created = self._post(request)
        self.assertEqual(status, 201)
        with database.open_connection(self.config.db_path) as conn:
            claimed = claim_next(
                conn, "w", 300, operation_id=created["id"])
            self.assertIsNotNone(claimed)
        worker = _formal_worker(self.tmp.name, self.config.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.side_effect = (
                lambda req, **_kwargs: _receipt(
                    dict(req, requestId=created["id"])))
            self.assertEqual(worker._execute(claimed), 0)

        with database.open_connection(self.config.db_path) as conn:
            _seed_upstream_declaration(
                conn, created["id"], "2026-01-01T00:00:30+00:00",
                artifact_id=self.artifact_id)
            conn.commit()

        detail_status, detail = self._get(
            f"/api/v1/artifacts/{self.artifact_id}")
        self.assertEqual(detail_status, 200)
        self.assertEqual(detail["verifiedEvidenceCount"], 1)
        self.assertEqual(
            detail["verifiedEvidenceSetDigestVersion"], "v1")
        self.assertEqual(
            detail["latestVerifiedObservedAt"],
            "2026-01-01T00:00:30+00:00")
        gap = detail["perEvidenceGap"]
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(gap["evidence"]["items"][0]["status"], "verified")

        evidence_status, evidence = self._get("/api/v1/evidence/ev")
        self.assertEqual(evidence_status, 200)
        self.assertEqual(
            evidence["perEvidenceVerification"]["status"], "verified")

        eligibility_status, eligibility = self._get(
            f"/api/v1/artifacts/{self.artifact_id}/operation-eligibility")
        self.assertEqual(eligibility_status, 200)
        self.assertEqual(
            eligibility["gaps"]["artifactVerification"]["status"],
            "verified")
        self.assertEqual(
            eligibility["perEvidenceGap"]["evidence"]
            ["verifiedEvidenceCount"], 1)

    def test_pending_attempt_is_unknown_not_missing_in_product_gap_api(
            self) -> None:
        request = _external_request(
            raw=self.raw, statement_sha=self.statement_sha)
        status, created = self._post(request)
        self.assertEqual(status, 201)
        self.assertIsNotNone(created["id"])

        detail_status, detail = self._get(
            f"/api/v1/artifacts/{self.artifact_id}")
        self.assertEqual(detail_status, 200)
        self.assertEqual(
            detail["perEvidenceGap"]["evidence"]["items"][0]["status"],
            "unknown")
        self.assertNotEqual(
            detail["perEvidenceGap"]["evidence"]["items"][0]["status"],
            "missing")

        eligibility_status, eligibility = self._get(
            f"/api/v1/artifacts/{self.artifact_id}/operation-eligibility")
        self.assertEqual(eligibility_status, 200)
        self.assertEqual(
            eligibility["gaps"]["artifactVerification"]["status"], "unknown")
        self.assertNotEqual(
            eligibility["gaps"]["artifactVerification"]["status"], "missing")
        self.assertEqual(
            eligibility["perEvidenceGap"]["evidence"]["items"][0]["status"],
            "unknown")


if __name__ == "__main__":
    unittest.main()
