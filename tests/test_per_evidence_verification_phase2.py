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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crl import database
from crl import per_evidence_verification as pev
from crl.object_store import ObjectStore

REPOSITORY = "oci://h/team/r"
ARTIFACT_DIGEST_HEX = "a" * 64
ROOT_SERVICES = (
    Path(__file__).resolve().parent.parent / "trust-services")
BASIS = ("p", "s", "k", "a")
BASIS_JSON = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
CURRENT_BASIS = BASIS
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
SLSA = "https://slsa.dev/provenance/v1"


def _seed_artifact(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind) "
        "VALUES ('art','app',?, 'sha256', ?, 'image')",
        (REPOSITORY, ARTIFACT_DIGEST_HEX))


def _seed_scope(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_id, request_json, requested_by, "
        "idempotency_key, status, created_at, queued_at, updated_at) "
        "VALUES ('op-scope','sync-repository-selection','ociRepository',?,"
        "'art','{}','test','scope-key','succeeded','x','x','x')",
        (REPOSITORY,))
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id, status) "
        "VALUES (?, 'oci.default', 'app', 'x', 'op-scope', 'active')",
        (REPOSITORY,))


def _seed_evidence(
    conn: sqlite3.Connection,
    evidence_id: str,
    *,
    predicate: str = CDX,
    statement_sha: str = "1" * 64,
    producer: str = "crl-observation",
    discovery: str = "crl_observation",
    observed_at: str = "2026-01-01T00:00:00+00:00",
    envelope_sha: str | None = None,
    envelope_size: int = 1,
) -> None:
    envelope_sha = envelope_sha or statement_sha
    envelope_uri = "objects://sha256/" + envelope_sha
    conn.execute(
        "INSERT INTO evidence_records (id, artifact_id, application_id, "
        "subject_kind, subject_uri, subject_digest_algorithm, "
        "subject_digest_hex, predicate_type, producer_id, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, "
        "summary_json) VALUES (?, 'art', 'app', 'ociArtifact', ?, 'sha256', ?, "
        "?, ?, ?, ?, ?, ?, ?, 1, ?, 'application/json', ?, ?, "
        "'discovered_unverified', '{}')",
        (evidence_id, REPOSITORY, ARTIFACT_DIGEST_HEX, predicate, producer,
         discovery, envelope_sha, envelope_size, envelope_uri, statement_sha,
         envelope_uri, observed_at, observed_at))
    conn.commit()


def _member(
    producer: str = "crl-observation", predicate: str = CDX,
    statement_sha: str = "1" * 64,
) -> pev.ManifestMember:
    return pev.ManifestMember(producer, predicate, statement_sha)


def _seed_member(
    conn: sqlite3.Connection, evidence_id: str, **kwargs,
) -> tuple[pev.ManifestMember, str]:
    predicate = kwargs.pop("predicate", CDX)
    statement_sha = kwargs.pop("statement_sha", "1" * 64)
    _seed_evidence(
        conn, evidence_id, predicate=predicate, statement_sha=statement_sha,
        **kwargs)
    return _member(predicate=predicate, statement_sha=statement_sha), evidence_id


def _bundle(
    members: list[pev.ManifestMember], *,
    predicate_type: str = pev.MANIFEST_PREDICATE,
) -> tuple[bytes, str, str]:
    predicate = {
        "evidence": [
            {
                "producerId": member.producer_id,
                "predicateType": member.predicate_type,
                "statementSha256": "sha256:" + member.statement_sha256,
            }
            for member in members
        ],
    }
    statement = {
        "predicateType": predicate_type,
        "subject": [{
            "name": REPOSITORY[len("oci://"):],
            "digest": {"sha256": ARTIFACT_DIGEST_HEX},
        }],
        "predicate": predicate,
    }
    payload = json.dumps(
        statement, sort_keys=True, separators=(",", ":")).encode()
    raw = json.dumps({
        "mediaType": pev.BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {"payload": base64.b64encode(payload).decode("ascii")},
    }).encode()
    return (
        raw,
        pev.compute_manifest_sha256(predicate),
        pev.compute_set_digest_v1(members),
    )


def _insert_object(
    conn: sqlite3.Connection, store: ObjectStore, raw: bytes, *,
    manifest_sha: str, set_digest: str,
    created_at: str = "2026-01-01T00:00:00+00:00",
) -> str:
    object_sha = hashlib.sha256(raw).hexdigest()
    store.put(raw, object_sha)
    return pev.insert_signed_manifest_object(
        conn, artifact_id="art", subject_uri=REPOSITORY,
        subject_digest_hex=ARTIFACT_DIGEST_HEX,
        signature_object_sha256=object_sha,
        storage_uri="objects://sha256/" + object_sha,
        size_bytes=len(raw), manifest_sha256=manifest_sha,
        set_digest=set_digest, signer_id="s", public_key_sha256="k",
        created_by_operation="op-scope", created_at=created_at)
    conn.commit()


def _request(
    raw: bytes, manifest_sha: str, set_digest: str, *,
    predicate: str = pev.MANIFEST_PREDICATE,
    object_sha: str | None = None, size: int | None = None,
    request_id: str = "req-1",
) -> dict:
    return {
        "protocolVersion": "1",
        "requestId": request_id,
        "kind": pev.MANIFEST_KIND,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "sha256": object_sha or hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw) if size is None else size,
        },
        "statement": {"predicateType": predicate},
        "subject": {
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        },
        "manifest": {
            "sha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        },
    }


def _metadata(body: dict) -> dict:
    verified, _raw = pev.validate_request(body)
    return pev.manifest_request_metadata(verified)


def _target(evidence_id: str, statement_sha: str) -> dict:
    return {
        "kind": "evidence",
        "artifactId": "art",
        "evidenceId": evidence_id,
        "repositoryUri": REPOSITORY,
        "digest": "sha256:" + statement_sha,
    }


def _snapshot(
    conn: sqlite3.Connection, artifact_id: str = "art",
) -> dict[str, str] | None:
    members = pev.crl_observation_members(conn, artifact_id)
    if not members:
        return None
    return {
        "setDigest": pev.compute_set_digest_v1(members),
        "setDigestVersion": pev.SET_DIGEST_VERSION_V1,
    }


def _insert_operation(
    conn: sqlite3.Connection, operation_id: str, evidence_id: str,
    statement_sha: str, metadata: dict, basis: dict | None, *,
    status: str = "running", created_at: str = "2026-01-01T00:00:01+00:00",
    lease_token: str | None = "lease",
    result_json: str | None = None,
    snapshot: dict[str, str] | str | None = "auto",
) -> dict:
    request = {
        "operationType": "verify-evidence",
        "target": _target(evidence_id, statement_sha),
    }
    if metadata is not None:
        request["verificationRequest"] = metadata
    request["expectedBasis"] = basis
    if snapshot == "auto":
        stored_snapshot = _snapshot(conn)
    elif isinstance(snapshot, str):
        stored_snapshot = {
            "setDigest": snapshot,
            "setDigestVersion": pev.SET_DIGEST_VERSION_V1,
        }
    else:
        stored_snapshot = snapshot
    if stored_snapshot is not None:
        request["manifestVerificationSnapshot"] = stored_snapshot
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, attempt_count, worker_id, lease_token, "
        "lease_expires_at, created_at, queued_at, updated_at, result_json) "
        "VALUES (?, 'verify-evidence', 'evidence', ?, ?, 'art', ?, 'test', ?, "
        "?, 1, 'test-worker', ?, ?, ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + statement_sha,
         json.dumps(request, sort_keys=True), "key-" + operation_id,
         status, lease_token,
         "2999-01-01T00:00:00+00:00" if lease_token else None,
         created_at, created_at, created_at, result_json))
    conn.commit()
    return {
        "id": operation_id,
        "operation_type": "verify-evidence",
        "target_id": "art",
        "target_uri": REPOSITORY,
        "target_digest": "sha256:" + statement_sha,
        "attempt_count": 1,
        "lease_token": lease_token,
    }


def _insert_record(
    conn: sqlite3.Connection, *,
    evidence_id: str, operation_id: str, kind: str, status: str,
    statement_sha: str, set_digest: str | None = None,
    manifest_sha: str | None = None,
    signature_object_sha256: str | None = None,
    attempt_scope: str = "single",
    basis: dict | None = None,
    member_identity_value: str | None = None,
    verified_at: str | None = None,
    created_at: str = "2026-01-01T00:00:02+00:00",
) -> str:
    values = dict(basis or BASIS_JSON)
    return pev.append_verification_record(
        conn, evidence_id=evidence_id, artifact_id="art",
        operation_id=operation_id, attempt_scope=attempt_scope, kind=kind,
        status=status,
        signature_object_sha256=signature_object_sha256 or statement_sha,
        manifest_sha256=manifest_sha, set_digest=set_digest,
        set_digest_version="v1" if set_digest else None,
        member_identity_value=member_identity_value,
        precise_policy_digest=values["precisePolicyDigest"],
        signer_id=values["signerId"],
        public_key_sha256=values["publicKeySha256"],
        trust_anchor_digest=values["trustAnchorDigest"],
        verified_at=verified_at,
        created_at=created_at)
    conn.commit()


def _insert_batch_operation(
    conn: sqlite3.Connection, operation_id: str, *, set_digest: str,
    status: str = "succeeded", manifest_status: str | None = "verified",
    result_object_sha256: str | None = None,
    basis: dict | None = None,
    created_at: str = "2026-01-01T00:00:02+00:00",
) -> None:
    values = dict(basis or BASIS_JSON)
    snapshot = {
        "setDigest": set_digest,
        "setDigestVersion": pev.SET_DIGEST_VERSION_V1,
        "precisePolicyDigest": values["precisePolicyDigest"],
        "signerId": values["signerId"],
        "publicKeySha256": values["publicKeySha256"],
        "trustAnchorDigest": values["trustAnchorDigest"],
    }
    result = (
        {"manifestStatus": manifest_status}
        if manifest_status is not None else {})
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, created_at, queued_at, updated_at, "
        "result_json, result_object_sha256) "
        "VALUES (?, 'attest-crl-observation', 'ociArtifact', ?, ?, 'art', "
        "?, 'test', ?, ?, ?, ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + ARTIFACT_DIGEST_HEX,
         json.dumps({"operationType": "attest-crl-observation",
                     "manifestSnapshot": snapshot}, sort_keys=True),
         "key-" + operation_id, status, created_at, created_at, created_at,
         json.dumps(result), result_object_sha256))
    conn.commit()


def _worker(tmp_dir: str, db_path: str) -> object:
    from crl.worker import Worker
    config = SimpleNamespace(
        db_path=db_path,
        data_dir=tmp_dir,
        objects_dir=os.path.join(tmp_dir, "objects"),
        ops_worker_id="test-worker",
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
    worker = Worker.__new__(Worker)
    worker._db_path = db_path
    worker._config = config
    worker._claimed_count = 0
    worker._succeeded_count = 0
    worker._failed_count = 0
    worker._blocked_count = 0
    worker._current_operation = None
    return worker


def _receipt(
    request: dict, status: str = "verified", *, basis: dict | None = None,
) -> dict:
    result = {
        "status": status,
        "error_code": None,
        "error_message": None,
        "trust": dict(basis or BASIS_JSON),
        "receipt": {"requestId": request.get("requestId")},
    }
    if status == "execution_error":
        result["error_code"] = "verifier_identity_mismatch"
        result["error_message"] = "receipt binding failed"
    return result


def _run(
    worker: object, claimed: dict, *, status: str = "verified",
    basis: dict | None = None, on_call=None,
) -> int:
    calls: list[dict] = []

    def _side_effect(request, **kwargs):
        calls.append({"request": request, "kwargs": kwargs})
        if on_call is not None:
            on_call(request)
        return _receipt(request, status=status, basis=basis)

    with mock.patch("crl.verifier_client.VerifierClient") as client:
        client.return_value.verify_evidence.side_effect = _side_effect
        code = worker._execute(claimed)
    worker.last_calls = calls
    return code


def _operation(conn: sqlite3.Connection, operation_id: str) -> sqlite3.Row:
    return conn.execute(
        "SELECT status, error_code, result_json FROM operations WHERE id = ?",
        (operation_id,)).fetchone()


def _record_count(conn: sqlite3.Connection, *, kind: str | None = None) -> int:
    if kind is None:
        return conn.execute(
            "SELECT COUNT(*) FROM evidence_verification_records").fetchone()[0]
    return conn.execute(
        "SELECT COUNT(*) FROM evidence_verification_records WHERE kind = ?",
        (kind,)).fetchone()[0]


def _gap(
    conn: sqlite3.Connection, store: ObjectStore,
    basis: tuple[str, ...] = CURRENT_BASIS,
) -> dict:
    return pev.compute_per_evidence_gap(
        conn, "art", basis=basis, object_store=store)


def _full_receipt(request: dict) -> dict:
    obj = request["object"]
    statement = request["statement"]
    manifest = request["manifest"]
    return {
        "requestId": request["requestId"],
        "status": "verified",
        "binding": "bound_full",
        "object": {
            "sha256": obj["sha256"],
            "sizeBytes": obj["sizeBytes"],
            "mediaType": obj["mediaType"],
            "statementSha256": statement["sha256"],
            "predicateType": statement["predicateType"],
            "subject": copy.deepcopy(request["subject"]),
            "manifest": copy.deepcopy(manifest),
        },
        "trust": dict(BASIS_JSON),
        "error": None,
    }


class _ReceiptServer:
    """Minimal HTTP Verifier double used only as the external boundary."""

    def __init__(self, responder) -> None:
        self.requests: list[dict] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                try:
                    request = json.loads(body.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    request = {}
                outer.requests.append(request)
                status, payload = outer._responder(request)
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args) -> None:
                pass

        self._responder = responder
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)

    def start(self) -> str:
        self._thread.start()
        return f"http://127.0.0.1:{self._server.server_port}"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _mutate_single_field(value: dict, path: tuple[str, ...], replacement):
    changed = copy.deepcopy(value)
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = replacement
    return changed


class Phase2ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        self.conn = database.connect(self.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        _seed_artifact(self.conn)
        _seed_scope(self.conn)
        self.conn.commit()

    def _target_member(self, **kwargs) -> tuple[pev.ManifestMember, str]:
        evidence_id = kwargs.pop("evidence_id", "ev-x")
        predicate = kwargs.pop("predicate", CDX)
        statement_sha = kwargs.pop("statement_sha", "1" * 64)
        _seed_evidence(
            self.conn, evidence_id, predicate=predicate,
            statement_sha=statement_sha, **kwargs)
        return _member(predicate=predicate, statement_sha=statement_sha), evidence_id

    def _operation_for(
        self, operation_id: str, member: pev.ManifestMember,
        evidence_id: str, raw: bytes, manifest_sha: str, set_digest: str,
        *, basis: dict | None = BASIS_JSON,
        created_at: str = "2026-01-01T00:00:01+00:00",
        status: str = "running", lease_token: str | None = "lease",
    ) -> dict:
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        return _insert_operation(
            self.conn, operation_id, evidence_id, member.statement_sha256,
            metadata, basis, status=status, created_at=created_at,
            lease_token=lease_token)

    def _run_real_single_success(
        self, operation_id: str, member: pev.ManifestMember,
        evidence_id: str, raw: bytes, manifest_sha: str, set_digest: str,
        *, basis: dict | None = BASIS_JSON,
        created_at: str = "2026-01-01T00:00:01+00:00",
        receipt_basis: dict | None = None,
    ) -> None:
        claimed = self._operation_for(
            operation_id, member, evidence_id, raw, manifest_sha, set_digest,
            basis=basis, created_at=created_at)
        trust_basis = dict(receipt_basis or BASIS_JSON)

        def _responder(request):
            receipt = _full_receipt(request)
            receipt["trust"] = dict(trust_basis)
            return 200, receipt

        server = _ReceiptServer(_responder)
        base = server.start()
        self.addCleanup(server.stop)
        worker = _worker(self.tmp.name, self.db_path)
        worker._config.verifier_url = base
        self.assertEqual(worker._execute(claimed), 0)
        self.assertEqual(len(server.requests), 1)

    def _assert_manifest_slot(
        self, gap: dict, *, m: int, c: int, e: int,
        slot: str, target: str | None = None,
    ) -> None:
        self.assertEqual(gap["manifest"]["status"], slot)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], m)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], c)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], e)
        self.assertEqual(gap["manifest"]["memberVerifiedCount"], c)
        if target is not None:
            self.assertEqual(gap["members"]["items"][0]["status"], target)

    def test_p2_manifest_bound(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-bound", member, evidence_id, raw, manifest_sha, set_digest)
        before_objects = self.conn.execute(
            "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0]
        server = _ReceiptServer(lambda request: (200, _full_receipt(request)))
        base = server.start()
        self.addCleanup(server.stop)
        worker = _worker(self.tmp.name, self.db_path)
        worker._config.verifier_url = base
        with mock.patch(
                "crl.operations.signer_client.SignerClient") as signer:
            code = worker._execute(claimed)
            signer.assert_not_called()
        self.assertEqual(len(server.requests), 1)
        sent = server.requests[0]
        self.assertEqual(sent["requestId"], "op-bound")
        self.assertEqual(
            sent["statement"]["sha256"], pev.derive_statement_sha256(raw))
        self.assertEqual(sent["manifest"]["setDigest"], set_digest)
        self.assertEqual(code, 0)
        op = _operation(self.conn, "op-bound")
        self.assertEqual(op["status"], "succeeded")
        self.assertIsNone(op["error_code"])
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "verified")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 1)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            before_objects)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=1, c=1, e=1, slot="verified", target="verified")
        self.assertEqual(gap["members"]["denominator"], 1)
        call = _worker(self.tmp.name, self.db_path)
        self.assertIsNotNone(call)
        self.assertEqual(self.conn.execute(
            "SELECT operation_type FROM operations WHERE id='op-bound'"
        ).fetchone()[0], "verify-evidence")

    def test_p2_manifest_content_mismatch(self) -> None:
        x, evidence_id = self._target_member()
        y = _member(predicate=VULN, statement_sha="2" * 64)
        _seed_evidence(self.conn, "ev-y", predicate=VULN,
                       statement_sha="2" * 64)
        raw_s1, _, _ = _bundle([x])
        _, manifest_s2, set_s2 = _bundle([x, y])
        _insert_object(self.conn, self.store, raw_s1,
                       manifest_sha=manifest_s2, set_digest=set_s2)
        self.conn.commit()
        claimed = self._operation_for(
            "op-mismatch", x, evidence_id, raw_s1, manifest_s2, set_s2)
        worker = _worker(self.tmp.name, self.db_path)
        code = _run(worker, claimed)
        self.assertEqual(code, 1)
        self.assertEqual(worker.last_calls, [])
        op = _operation(self.conn, "op-mismatch")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "manifest_content_mismatch")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "execution_error")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="execution_error", target="unknown")

    def test_p2_manifest_unbound_receipt(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-unbound", member, evidence_id, raw, manifest_sha, set_digest)

        def _responder(request):
            receipt = _full_receipt(request)
            return 200, _mutate_single_field(
                receipt, ("object", "statementSha256"), "0" * 64)

        server = _ReceiptServer(_responder)
        base = server.start()
        self.addCleanup(server.stop)
        worker = _worker(self.tmp.name, self.db_path)
        worker._config.verifier_url = base
        code = worker._execute(claimed)
        self.assertEqual(code, 1)
        self.assertEqual(len(server.requests), 1)
        self.assertEqual(
            server.requests[0]["statement"]["sha256"],
            pev.derive_statement_sha256(raw))
        op = _operation(self.conn, "op-unbound")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "verifier_identity_mismatch")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "execution_error")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="execution_error", target="unknown")

    def test_p2_wrong_predicate_and_object_missing_or_stale(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        wrong = _request(
            raw, manifest_sha, set_digest,
            predicate="https://example.test/not-a-manifest")
        metadata = _metadata(wrong)
        claimed = _insert_operation(
            self.conn, "op-wrong-predicate", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON)
        worker = _worker(self.tmp.name, self.db_path)
        code = _run(worker, claimed)
        self.assertEqual(code, 1)
        self.assertEqual(worker.last_calls, [])
        op = _operation(self.conn, "op-wrong-predicate")
        self.assertEqual(op["error_code"], "wrong_predicate")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="execution_error", target="unknown")

        missing = _request(
            raw, "9" * 64, _snapshot(self.conn)["setDigest"],
            object_sha="7" * 64)
        metadata = _metadata(missing)
        claimed = _insert_operation(
            self.conn, "op-object-missing", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON)
        worker = _worker(self.tmp.name, self.db_path)
        code = _run(worker, claimed)
        self.assertEqual(code, 1)
        self.assertEqual(worker.last_calls, [])
        self.assertEqual(
            _operation(self.conn, "op-object-missing")["error_code"],
            "manifest_object_missing")

        stale = _request(raw, manifest_sha, set_digest, object_sha="6" * 64)
        metadata = _metadata(stale)
        claimed = _insert_operation(
            self.conn, "op-object-stale", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON)
        worker = _worker(self.tmp.name, self.db_path)
        code = _run(worker, claimed)
        self.assertEqual(code, 1)
        self.assertEqual(worker.last_calls, [])
        self.assertEqual(
            _operation(self.conn, "op-object-stale")["error_code"],
            "manifest_object_mismatch")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)

    def test_manifest_denominator_ignores_history_only_attempt(self) -> None:
        member, evidence_id = self._target_member()
        historical = _member(predicate=VULN, statement_sha="3" * 64)
        raw, manifest_sha, historical_set = _bundle([historical])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=historical_set)
        self.conn.commit()
        metadata = _metadata(_request(raw, manifest_sha, historical_set))
        _insert_operation(
            self.conn, "op-history", evidence_id, member.statement_sha256,
            metadata, BASIS_JSON, status="succeeded", lease_token=None,
            snapshot=historical_set,
            result_json=json.dumps({"manifestStatus": "verified"}))
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id="op-history",
            kind=pev.MANIFEST_KIND, status="verified",
            statement_sha=member.statement_sha256, set_digest=historical_set,
            manifest_sha=manifest_sha)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "missing")
        self.assertEqual(gap["manifest"]["denominator"], 0)
        self.assertEqual(gap["manifest"]["memberVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap["members"]["items"][0]["status"], "unknown")

    def test_manifest_denominator_counts_current_pending_candidate(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        self.assertIsNotNone(_snapshot(self.conn))
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        _insert_operation(
            self.conn, "op-pending", evidence_id, member.statement_sha256,
            metadata, BASIS_JSON, status="queued", lease_token=None,
            snapshot=set_digest)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "unknown")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(gap["manifest"]["currentAttemptId"], "op-pending")
        self.assertEqual(gap["manifest"]["currentAttemptStatus"], "queued")
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)

    def test_manifest_denominator_counts_current_object_with_history(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        metadata = _metadata(_request(raw, manifest_sha, "9" * 64))
        _insert_operation(
            self.conn, "op-history", evidence_id, member.statement_sha256,
            metadata, BASIS_JSON, status="succeeded", lease_token=None,
            snapshot="9" * 64,
            result_json=json.dumps({"manifestStatus": "verified"}))
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "not_covered")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap["members"]["items"][0]["status"], "unknown")

    def test_manifest_batch_verified_survives_old_set_single(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        object_sha = hashlib.sha256(raw).hexdigest()
        _insert_batch_operation(
            self.conn, "op-batch-verified", set_digest=set_digest,
            status="succeeded", manifest_status="verified",
            result_object_sha256=object_sha,
            created_at="2026-01-01T00:00:02+00:00")
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id="op-batch-verified",
            kind=pev.MANIFEST_KIND, status="verified",
            statement_sha=member.statement_sha256, set_digest=set_digest,
            manifest_sha=manifest_sha, signature_object_sha256=object_sha,
            attempt_scope="batch", member_identity_value=member.identity,
            created_at="2026-01-01T00:00:02+00:00")
        old_set = "9" * 64
        metadata = _metadata(_request(raw, manifest_sha, old_set))
        _insert_operation(
            self.conn, "op-single-old-set", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON,
            status="succeeded", lease_token=None,
            created_at="2026-01-01T00:00:01+00:00",
            snapshot=old_set,
            result_json=json.dumps({"manifestStatus": "verified"}))
        _insert_record(
            self.conn, evidence_id=evidence_id,
            operation_id="op-single-old-set", kind=pev.MANIFEST_KIND,
            status="verified", statement_sha=member.statement_sha256,
            set_digest=old_set, manifest_sha=manifest_sha,
            created_at="2026-01-01T00:00:01+00:00")
        before = (
            _record_count(self.conn),
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0])
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=1, c=1, e=0, slot="verified", target="verified")
        self.assertEqual(
            gap["manifest"]["currentAttemptId"], "op-batch-verified")
        self.assertEqual(gap["manifest"]["currentAttemptStatus"], "succeeded")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(
            gap["manifest"]["signatureObjectSha256"], object_sha)
        self.assertEqual(
            (_record_count(self.conn),
             self.conn.execute(
                 "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
             self.conn.execute(
                 "SELECT COUNT(*) FROM operations").fetchone()[0]),
            before)

    def test_manifest_batch_pending_survives_old_basis_single(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        _insert_batch_operation(
            self.conn, "op-batch-pending", set_digest=set_digest,
            status="queued", manifest_status=None,
            created_at="2026-01-01T00:00:02+00:00")
        old_basis = dict(BASIS_JSON, signerId="old")
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        _insert_operation(
            self.conn, "op-single-old-basis", evidence_id,
            member.statement_sha256, metadata, old_basis,
            status="succeeded", lease_token=None,
            created_at="2026-01-01T00:00:01+00:00",
            snapshot=set_digest,
            result_json=json.dumps({"manifestStatus": "verified"}))
        _insert_record(
            self.conn, evidence_id=evidence_id,
            operation_id="op-single-old-basis", kind=pev.MANIFEST_KIND,
            status="verified", statement_sha=member.statement_sha256,
            set_digest=set_digest, manifest_sha=manifest_sha,
            basis=old_basis, created_at="2026-01-01T00:00:01+00:00")
        before = (
            _record_count(self.conn),
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0])
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="unknown", target="unknown")
        self.assertEqual(
            gap["manifest"]["currentAttemptId"], "op-batch-pending")
        self.assertEqual(gap["manifest"]["currentAttemptStatus"], "queued")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(
            (_record_count(self.conn),
             self.conn.execute(
                 "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
             self.conn.execute(
                 "SELECT COUNT(*) FROM operations").fetchone()[0]),
            before)

    def test_manifest_batch_without_single_is_unchanged(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        object_sha = hashlib.sha256(raw).hexdigest()
        _insert_batch_operation(
            self.conn, "op-batch-only", set_digest=set_digest,
            status="succeeded", manifest_status="verified",
            result_object_sha256=object_sha)
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id="op-batch-only",
            kind=pev.MANIFEST_KIND, status="verified",
            statement_sha=member.statement_sha256, set_digest=set_digest,
            manifest_sha=manifest_sha, signature_object_sha256=object_sha,
            attempt_scope="batch", member_identity_value=member.identity,
            created_at="2026-01-01T00:00:02+00:00")
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "verified")
        self.assertEqual(gap["manifest"]["currentAttemptId"], "op-batch-only")
        self.assertEqual(gap["manifest"]["currentAttemptStatus"], "succeeded")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(gap["manifest"]["memberVerifiedCount"], 1)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 1)
        self.assertIsNone(gap["evidence"]["manifestMemberVerifiedCount"])
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(
            gap["evidence"]["verifiedEvidenceSetDigest"],
            "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945")
        self.assertIsNone(gap["latestVerifiedObservedAt"])
        self.assertEqual(gap["members"]["items"][0]["status"], "verified")

    def test_manifest_batch_member_read_ignores_newer_single_history(
            self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        object_sha = hashlib.sha256(raw).hexdigest()
        _insert_batch_operation(
            self.conn, "op-batch-verified", set_digest=set_digest,
            status="succeeded", manifest_status="verified",
            result_object_sha256=object_sha,
            created_at="2026-01-01T00:00:02+00:00")
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id="op-batch-verified",
            kind=pev.MANIFEST_KIND, status="verified",
            statement_sha=member.statement_sha256, set_digest=set_digest,
            manifest_sha=manifest_sha, signature_object_sha256=object_sha,
            attempt_scope="batch", member_identity_value=member.identity,
            verified_at="2026-01-01T00:00:02+00:00",
            created_at="2026-01-01T00:00:02+00:00")
        old_basis = dict(BASIS_JSON, signerId="old")
        self._run_real_single_success(
            "op-single-old-basis", member, evidence_id, raw, manifest_sha,
            set_digest, basis=old_basis,
            created_at="2026-01-01T00:00:05+00:00",
            receipt_basis=old_basis)
        single = self.conn.execute(
            "SELECT attempt_scope, member_identity, signature_object_sha256, "
            "set_digest, verified_at FROM evidence_verification_records "
            "WHERE operation_id = 'op-single-old-basis'").fetchone()
        self.assertEqual(single["attempt_scope"], "single")
        self.assertEqual(single["member_identity"], member.identity)
        self.assertEqual(single["signature_object_sha256"], object_sha)
        self.assertEqual(single["set_digest"], set_digest)
        self.assertNotEqual(single["verified_at"], "2026-01-01T00:00:02+00:00")
        before = (
            _record_count(self.conn),
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0])
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=1, c=1, e=0, slot="verified", target="verified")
        self.assertEqual(
            gap["manifest"]["currentAttemptId"], "op-batch-verified")
        self.assertEqual(gap["manifest"]["currentAttemptStatus"], "succeeded")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(
            gap["manifest"]["signatureObjectSha256"], object_sha)
        row = gap["members"]["items"][0]
        self.assertEqual(row["status"], "verified")
        self.assertEqual(row["verifiedAt"], "2026-01-01T00:00:02+00:00")
        self.assertEqual(row["setDigest"], set_digest)
        self.assertEqual(row["signatureObjectSha256"], object_sha)
        self.assertEqual(
            (_record_count(self.conn),
             self.conn.execute(
                 "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
             self.conn.execute(
                 "SELECT COUNT(*) FROM operations").fetchone()[0]),
            before)

    def test_basis_unavailable_ignores_single_history_member(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        object_sha = hashlib.sha256(raw).hexdigest()
        self._run_real_single_success(
            "op-single", member, evidence_id, raw, manifest_sha, set_digest,
            created_at="2026-01-01T00:00:01+00:00")
        before = (
            _record_count(self.conn),
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0])
        gap = pev.compute_per_evidence_gap(
            self.conn, "art", basis=None, object_store=self.store)
        self.assertEqual(gap["manifest"]["status"], "unknown")
        self.assertIsNone(gap["manifest"]["currentAttemptId"])
        self.assertIsNone(gap["manifest"]["currentAttemptStatus"])
        self.assertEqual(
            gap["manifest"]["signatureObjectSha256"], object_sha)
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap["manifest"]["memberVerifiedCount"], 0)
        self.assertEqual(gap["members"]["denominator"], 1)
        row = gap["members"]["items"][0]
        self.assertEqual(row["evidenceId"], evidence_id)
        self.assertEqual(row["status"], "unknown")
        self.assertIsNone(row["verifiedAt"])
        self.assertFalse(gap["evidence"]["basisAvailable"])
        self.assertEqual(
            (_record_count(self.conn),
             self.conn.execute(
                 "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
             self.conn.execute(
                 "SELECT COUNT(*) FROM operations").fetchone()[0]),
            before)

    def test_basis_unavailable_keeps_external_slot_semantics(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        _seed_evidence(
            self.conn, "ev-ext", producer="vendor-ext",
            statement_sha="e" * 64)
        self._seed_external_verified(
            "ev-ext", "e" * 64, created_at="2026-01-01T00:00:03+00:00")
        self._run_real_single_success(
            "op-single", member, evidence_id, raw, manifest_sha, set_digest,
            created_at="2026-01-01T00:00:01+00:00")
        before = (
            _record_count(self.conn),
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0])
        gap = pev.compute_per_evidence_gap(
            self.conn, "art", basis=None, object_store=self.store)
        self.assertEqual(gap["manifest"]["status"], "unknown")
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(
            {row["evidenceId"]: row["status"]
             for row in gap["members"]["items"]},
            {evidence_id: "unknown"})
        external = {slot["evidenceId"]: slot["status"]
                    for slot in gap["evidence"]["items"]}
        self.assertEqual(external["ev-ext"], "unknown")
        self.assertEqual(
            (_record_count(self.conn),
             self.conn.execute(
                 "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
             self.conn.execute(
                 "SELECT COUNT(*) FROM operations").fetchone()[0]),
            before)
        available = _gap(self.conn, self.store)
        available_external = {
            slot["evidenceId"]: slot["status"]
            for slot in available["evidence"]["items"]}
        self.assertEqual(available_external["ev-ext"], "verified")
        self.assertEqual(available["evidence"]["manifestVerifiedCount"], 1)
        self.assertEqual(
            available["evidence"]["manifestMemberVerifiedCount"], 1)
        self.assertEqual(available["evidence"]["verifiedEvidenceCount"], 2)

    def _seed_s2_verified(self, member: pev.ManifestMember,
                          evidence_id: str) -> tuple[bytes, str, str]:
        y = _member(predicate=VULN, statement_sha="2" * 64)
        raw, manifest_sha, set_digest = _bundle([member, y])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest,
                       created_at="2026-01-01T00:00:00+00:00")
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        _insert_operation(
            self.conn, "op-s2-verified", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON,
            status="succeeded", lease_token=None,
            created_at="2026-01-01T00:00:00+00:00",
            result_json=json.dumps({"manifestStatus": "verified"}),
            snapshot=set_digest)
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id="op-s2-verified",
            kind=pev.MANIFEST_KIND, status="verified",
            statement_sha=member.statement_sha256, set_digest=set_digest,
            manifest_sha=manifest_sha,
            signature_object_sha256=hashlib.sha256(raw).hexdigest())
        return raw, manifest_sha, set_digest

    def _drift_operation(
        self, operation_id: str, member: pev.ManifestMember,
        evidence_id: str, raw: bytes, manifest_sha: str, set_digest: str,
        new_member: pev.ManifestMember,
    ) -> dict:
        claimed = self._operation_for(
            operation_id, member, evidence_id, raw, manifest_sha, set_digest,
            created_at="2026-01-01T00:00:05+00:00")

        def _add_member(_request):
            _seed_evidence(
                self.conn, "ev-y", predicate=new_member.predicate_type,
                statement_sha=new_member.statement_sha256)
            self.conn.commit()

        return claimed, _add_member

    def test_p2_setdigest_drift_a_verified_s2(self) -> None:
        x, evidence_id = self._target_member()
        self._seed_s2_verified(x, evidence_id)
        s1_raw, s1_manifest, s1_set = _bundle([x])
        _insert_object(self.conn, self.store, s1_raw,
                       manifest_sha=s1_manifest, set_digest=s1_set)
        self.conn.commit()
        claimed, mutate = self._drift_operation(
            "op-drift-a", x, evidence_id, s1_raw, s1_manifest, s1_set,
            _member(predicate=VULN, statement_sha="2" * 64))
        code = _run(
            _worker(self.tmp.name, self.db_path), claimed, on_call=mutate)
        self.assertEqual(code, 1)
        op = _operation(self.conn, "op-drift-a")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "execution_error")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 1)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=1, c=1, e=1, slot="verified")

    def test_p2_setdigest_drift_b_pending_s2(self) -> None:
        x, evidence_id = self._target_member()
        y = _member(predicate=VULN, statement_sha="2" * 64)
        s2_raw, s2_manifest, s2_set = _bundle([x, y])
        _insert_object(self.conn, self.store, s2_raw,
                       manifest_sha=s2_manifest, set_digest=s2_set)
        metadata = _metadata(_request(s2_raw, s2_manifest, s2_set))
        _insert_operation(
            self.conn, "op-s2-pending", evidence_id, x.statement_sha256,
            metadata, BASIS_JSON, status="queued", lease_token=None,
            created_at="2026-01-01T00:00:00+00:00", snapshot=s2_set)
        s1_raw, s1_manifest, s1_set = _bundle([x])
        _insert_object(self.conn, self.store, s1_raw,
                       manifest_sha=s1_manifest, set_digest=s1_set)
        self.conn.commit()
        claimed, mutate = self._drift_operation(
            "op-drift-b", x, evidence_id, s1_raw, s1_manifest, s1_set, y)
        code = _run(
            _worker(self.tmp.name, self.db_path), claimed, on_call=mutate)
        self.assertEqual(code, 1)
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="unknown")

    def test_p2_setdigest_drift_c_no_s2_candidate(self) -> None:
        x, evidence_id = self._target_member()
        y = _member(predicate=VULN, statement_sha="2" * 64)
        s2_raw, s2_manifest, s2_set = _bundle([x, y])
        _insert_object(self.conn, self.store, s2_raw,
                       manifest_sha=s2_manifest, set_digest=s2_set)
        s1_raw, s1_manifest, s1_set = _bundle([x])
        _insert_object(self.conn, self.store, s1_raw,
                       manifest_sha=s1_manifest, set_digest=s1_set)
        self.conn.commit()
        claimed, mutate = self._drift_operation(
            "op-drift-c", x, evidence_id, s1_raw, s1_manifest, s1_set, y)
        code = _run(
            _worker(self.tmp.name, self.db_path), claimed, on_call=mutate)
        self.assertEqual(code, 1)
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="not_covered")
        statuses = {
            row["evidenceId"]: row["status"]
            for row in gap["members"]["items"]}
        self.assertEqual(statuses["ev-x"], "unknown")

    def test_p2_manifest_rejected(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-rejected", member, evidence_id, raw, manifest_sha, set_digest)
        code = _run(
            _worker(self.tmp.name, self.db_path), claimed, status="rejected")
        self.assertEqual(code, 1)
        op = _operation(self.conn, "op-rejected")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "verifier_rejected")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "rejected")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="rejected", target="not_covered")

    def test_p2_target_not_in_set(self) -> None:
        dummy = _member(predicate=VULN, statement_sha="2" * 64)
        _seed_evidence(self.conn, "ev-dummy", predicate=VULN,
                       statement_sha="2" * 64)
        _seed_evidence(
            self.conn, "ev-target", predicate=CDX, statement_sha="3" * 64,
            producer="vendor", discovery="oci_referrers")
        raw, manifest_sha, set_digest = _bundle([dummy])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        claimed = _insert_operation(
            self.conn, "op-not-in-set", "ev-target", "3" * 64,
            metadata, BASIS_JSON)
        code = _run(_worker(self.tmp.name, self.db_path), claimed)
        self.assertEqual(code, 0)
        op = _operation(self.conn, "op-not-in-set")
        self.assertEqual(op["status"], "succeeded")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "verified")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(gap, m=1, c=0, e=0, slot="verified")

    def test_p2_basis_fixed_unavailable(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-fixed-unavailable", member, evidence_id, raw, manifest_sha,
            set_digest, basis=None)
        worker = _worker(self.tmp.name, self.db_path)
        code = _run(worker, claimed)
        self.assertEqual(code, 1)
        self.assertEqual(worker.last_calls, [])
        op = _operation(self.conn, "op-fixed-unavailable")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "verifier_basis_unavailable")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "execution_error")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="not_covered", target="unknown")

    def test_p2_basis_switch_inflight(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-switch", member, evidence_id, raw, manifest_sha, set_digest)
        worker = _worker(self.tmp.name, self.db_path)
        events: list[str] = []
        lock = threading.Lock()
        request_seen = threading.Event()
        release = threading.Event()

        def _responder(request):
            with lock:
                events.append("request_started")
            request_seen.set()
            release.wait(15)
            with lock:
                events.append("request_released")
            return 200, _full_receipt(request)

        server = _ReceiptServer(_responder)
        base = server.start()
        self.addCleanup(server.stop)
        self.addCleanup(release.set)
        worker._config.verifier_url = base
        objects_before = self.conn.execute(
            "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0]
        evidence_before = self.conn.execute(
            "SELECT statement_sha256, status FROM evidence_records "
            "WHERE id = ?", (evidence_id,)).fetchone()
        result: dict[str, object] = {}

        def _execute() -> None:
            try:
                result["code"] = worker._execute(claimed)
            except BaseException as exc:
                result["error"] = exc

        thread = threading.Thread(target=_execute, daemon=True)
        thread.start()
        self.assertTrue(request_seen.wait(15), "verifier call did not start")
        self.assertEqual(len(server.requests), 1)
        self.assertFalse(release.is_set())
        self.assertEqual(
            self.conn.execute(
                "SELECT lease_token FROM operations WHERE id = 'op-switch'"
            ).fetchone()[0], "lease")
        self.assertEqual(
            pev.compute_set_digest_v1(
                pev.crl_observation_members(self.conn, "art")), set_digest)
        with lock:
            events.append("switched")
        worker._config.expected_precise_policy_digest = "p2"
        switched_basis = pev.expected_basis_from_config(worker._config)
        self.assertEqual(switched_basis["precisePolicyDigest"], "p2")
        release.set()
        thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", result)
        self.assertEqual(result.get("code"), 0)
        self.assertEqual(
            events, ["request_started", "switched", "request_released"])
        op = _operation(self.conn, "op-switch")
        self.assertEqual(op["status"], "succeeded")
        self.assertEqual(
            json.loads(op["result_json"])["manifestStatus"], "verified")
        records = self.conn.execute(
            "SELECT operation_id, attempt_scope, status, set_digest, "
            "       precise_policy_digest, signer_id, public_key_sha256, "
            "       trust_anchor_digest FROM evidence_verification_records "
            "WHERE kind = ?", (pev.MANIFEST_KIND,)).fetchall()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["operation_id"], "op-switch")
        self.assertEqual(records[0]["attempt_scope"], "single")
        self.assertEqual(records[0]["status"], "verified")
        self.assertEqual(records[0]["set_digest"], set_digest)
        self.assertEqual(records[0]["precise_policy_digest"], "p")
        self.assertEqual(records[0]["signer_id"], "s")
        self.assertEqual(records[0]["public_key_sha256"], "k")
        self.assertEqual(records[0]["trust_anchor_digest"], "a")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            objects_before)
        evidence_after = self.conn.execute(
            "SELECT statement_sha256, status FROM evidence_records "
            "WHERE id = ?", (evidence_id,)).fetchone()
        self.assertEqual(
            evidence_after["statement_sha256"],
            evidence_before["statement_sha256"])
        self.assertEqual(evidence_after["status"], evidence_before["status"])
        self.assertEqual(
            pev.compute_set_digest_v1(
                pev.crl_observation_members(self.conn, "art")), set_digest)
        gap = _gap(
            self.conn, self.store,
            basis=(
                switched_basis["precisePolicyDigest"],
                switched_basis["signerId"],
                switched_basis["publicKeySha256"],
                switched_basis["trustAnchorDigest"]))
        self._assert_manifest_slot(
            gap, m=0, c=0, e=0, slot="not_covered", target="unknown")
        self.assertIsNone(gap["manifest"]["currentAttemptId"])
        self.assertIsNone(gap["manifest"]["currentAttemptStatus"])
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(
            gap["evidence"]["manifestMemberVerifiedCount"], 0)

    def _seed_external_verified(
        self, evidence_id: str, statement_sha: str, *,
        created_at: str = "2026-01-01T00:00:00+00:00",
    ) -> str:
        envelope_raw = b"external-bundle"
        envelope_sha = hashlib.sha256(envelope_raw).hexdigest()
        self.store.put(envelope_raw, envelope_sha)
        self.conn.execute(
            "UPDATE evidence_records SET envelope_sha256 = ?, "
            "envelope_size_bytes = ?, envelope_storage_uri = ? WHERE id = ?",
            (envelope_sha, len(envelope_raw),
             "objects://sha256/" + envelope_sha, evidence_id))
        operation_id = "op-ext-" + evidence_id
        request = {
            "operationType": "verify-evidence",
            "target": _target(evidence_id, statement_sha),
            "expectedBasis": BASIS_JSON,
        }
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at, "
            "result_json) VALUES (?, 'verify-evidence', 'evidence', ?, ?, "
            "'art', ?, 'test', ?, 'succeeded', ?, ?, ?, '{\"manifestStatus\": "
            "\"verified\"}')",
            (operation_id, REPOSITORY, "sha256:" + statement_sha,
             json.dumps(request, sort_keys=True), "key-" + operation_id,
             created_at, created_at, created_at))
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id=operation_id,
            kind=pev.EXTERNAL_BUNDLE_KIND, status="verified",
            statement_sha=statement_sha,
            signature_object_sha256=envelope_sha, created_at=created_at)
        return operation_id

    def test_p2_same_target_later_failure(self) -> None:
        x, x_id = self._target_member()
        y, y_id = self._target_member(
            evidence_id="ev-y", predicate=VULN, statement_sha="2" * 64)
        raw, manifest_sha, set_digest = _bundle([x, y])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        worker = _worker(self.tmp.name, self.db_path)
        for operation_id, member, evidence_id, created_at in (
                ("op-x-verified", x, x_id, "2026-01-01T00:00:01+00:00"),
                ("op-y-verified", y, y_id, "2026-01-01T00:00:02+00:00")):
            claimed = self._operation_for(
                operation_id, member, evidence_id, raw, manifest_sha,
                set_digest, created_at=created_at)
            self.assertEqual(_run(worker, claimed), 0)
        baseline = _gap(self.conn, self.store)
        self.assertEqual(baseline["evidence"]["manifestVerifiedCount"], 1)
        self.assertEqual(
            baseline["evidence"]["manifestMemberVerifiedCount"], 2)
        self.assertEqual(baseline["evidence"]["verifiedEvidenceCount"], 2)
        claimed = self._operation_for(
            "op-x-later", x, x_id, raw, manifest_sha, set_digest,
            created_at="2026-01-01T00:00:03+00:00")
        self.assertEqual(_run(worker, claimed, status="execution_error"), 1)
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 2)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "execution_error")
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(
            gap["evidence"]["manifestMemberVerifiedCount"], 1)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 1)
        statuses = {
            row["evidenceId"]: row["status"]
            for row in gap["members"]["items"]}
        self.assertEqual(statuses[x_id], "unknown")
        self.assertEqual(statuses[y_id], "verified")

    def test_p2_same_target_later_failure_keeps_external(self) -> None:
        x, x_id = self._target_member()
        y, y_id = self._target_member(
            evidence_id="ev-y", predicate=VULN, statement_sha="2" * 64)
        raw, manifest_sha, set_digest = _bundle([x, y])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self._seed_external_verified(x_id, x.statement_sha256)
        self.conn.commit()
        worker = _worker(self.tmp.name, self.db_path)
        for operation_id, member, evidence_id, created_at in (
                ("op-x-verified", x, x_id, "2026-01-01T00:00:01+00:00"),
                ("op-y-verified", y, y_id, "2026-01-01T00:00:02+00:00")):
            claimed = self._operation_for(
                operation_id, member, evidence_id, raw, manifest_sha,
                set_digest, created_at=created_at)
            self.assertEqual(_run(worker, claimed), 0)
        baseline = _gap(self.conn, self.store)
        self.assertEqual(baseline["evidence"]["verifiedEvidenceCount"], 2)
        claimed = self._operation_for(
            "op-x-later", x, x_id, raw, manifest_sha, set_digest,
            created_at="2026-01-01T00:00:03+00:00")
        self.assertEqual(_run(worker, claimed, status="execution_error"), 1)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "execution_error")
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 1)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 2)
        external = {
            slot["evidenceId"]: slot["status"]
            for slot in gap["evidence"]["items"]}
        self.assertEqual(external[x_id], "verified")

    def test_p2_two_targets(self) -> None:
        x, x_id = self._target_member()
        y, y_id = self._target_member(
            evidence_id="ev-y", predicate=VULN, statement_sha="2" * 64)
        raw, manifest_sha, set_digest = _bundle([x, y])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        worker = _worker(self.tmp.name, self.db_path)
        for operation_id, member, evidence_id, created_at in (
                ("op-x", x, x_id, "2026-01-01T00:00:01+00:00"),
                ("op-y", y, y_id, "2026-01-01T00:00:02+00:00")):
            claimed = self._operation_for(
                operation_id, member, evidence_id, raw, manifest_sha,
                set_digest, created_at=created_at)
            self.assertEqual(_run(worker, claimed), 0)
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 2)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "verified")
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 1)
        self.assertEqual(
            gap["evidence"]["manifestMemberVerifiedCount"], 2)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 2)

    def test_p2_one_one_one(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-111", member, evidence_id, raw, manifest_sha, set_digest)
        self.assertEqual(_run(_worker(self.tmp.name, self.db_path), claimed), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=1, c=1, e=1, slot="verified", target="verified")
        self.assertEqual(gap["members"]["denominator"], 1)
        self.assertEqual(gap["evidence"]["candidateCount"], 1)
        self.assertEqual(
            gap["evidence"]["verifiedEvidenceSetDigestVersion"], "v1")

    def test_p2_one_one_one_with_external_verified(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self._seed_external_verified(evidence_id, member.statement_sha256)
        self.conn.commit()
        claimed = self._operation_for(
            "op-111-external", member, evidence_id, raw, manifest_sha,
            set_digest)
        self.assertEqual(_run(_worker(self.tmp.name, self.db_path), claimed), 0)
        gap = _gap(self.conn, self.store)
        self._assert_manifest_slot(
            gap, m=1, c=1, e=1, slot="verified", target="verified")
        external = {
            slot["evidenceId"]: slot["status"]
            for slot in gap["evidence"]["items"]}
        self.assertEqual(external[evidence_id], "verified")

    def _external_wrong_predicate_operation(
        self, operation_id: str, evidence_id: str, statement_sha: str,
        envelope_sha: str, envelope_size: int, *,
        created_at: str,
    ) -> dict:
        body = {
            "protocolVersion": "1",
            "requestId": "req-" + operation_id,
            "kind": pev.EXTERNAL_BUNDLE_KIND,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(b"external-bundle").decode("ascii"),
                "sha256": envelope_sha,
                "sizeBytes": envelope_size,
            },
            "statement": {
                "sha256": statement_sha,
                "predicateType": pev.MANIFEST_PREDICATE,
            },
            "subject": {
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
            },
        }
        metadata = pev.external_request_metadata(pev.validate_external_request(body))
        return _insert_operation(
            self.conn, operation_id, evidence_id, statement_sha, metadata,
            BASIS_JSON, created_at=created_at)

    def test_p2_external_wrong_predicate(self) -> None:
        member, evidence_id = self._target_member(producer="vendor",
                                                  discovery="oci_referrers")
        envelope_raw = b"external-bundle"
        envelope_sha = hashlib.sha256(envelope_raw).hexdigest()
        self.store.put(envelope_raw, envelope_sha)
        self.conn.execute(
            "UPDATE evidence_records SET envelope_sha256 = ?, "
            "envelope_size_bytes = ?, envelope_storage_uri = ? WHERE id = ?",
            (envelope_sha, len(envelope_raw),
             "objects://sha256/" + envelope_sha, evidence_id))
        self.conn.commit()
        claimed = self._external_wrong_predicate_operation(
            "op-ext-wrong", evidence_id, member.statement_sha256,
            envelope_sha, len(envelope_raw),
            created_at="2026-01-01T00:00:01+00:00")
        self.assertEqual(_run(_worker(self.tmp.name, self.db_path), claimed), 1)
        op = _operation(self.conn, "op-ext-wrong")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "wrong_predicate")
        self.assertEqual(_record_count(self.conn), 0)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)

        self._seed_external_verified(
            evidence_id, member.statement_sha256,
            created_at="2026-01-01T00:00:00+00:00")
        self.conn.commit()
        claimed = self._external_wrong_predicate_operation(
            "op-ext-wrong-2", evidence_id, member.statement_sha256,
            envelope_sha, len(envelope_raw),
            created_at="2026-01-01T00:00:02+00:00")
        self.assertEqual(_run(_worker(self.tmp.name, self.db_path), claimed), 1)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(_record_count(self.conn), 1)

    def test_lost_lease_writes_zero_manifest_rows(self) -> None:
        member, evidence_id = self._target_member()
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._operation_for(
            "op-lost", member, evidence_id, raw, manifest_sha, set_digest)
        self.conn.execute(
            "UPDATE operations SET lease_token = 'new-owner' WHERE id = 'op-lost'")
        self.conn.commit()
        self.assertEqual(_run(_worker(self.tmp.name, self.db_path), claimed), 1)
        op = _operation(self.conn, "op-lost")
        self.assertEqual(op["status"], "running")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)


def _configure_api(config) -> None:
    config.ops_enabled = True
    config.ops_allowed_operation_types = ["verify-evidence"]
    config.ops_operation_type_allowed = lambda _t: True
    config.evidence_oci_repositories = []
    config.sync_applications = []
    config.trusted_upstreams = {}
    config.user_declared_upstreams_enabled = False
    config.expected_precise_policy_digest = "p"
    config.expected_signer_id = "s"
    config.expected_public_key_sha256 = "k"
    config.expected_trust_anchor_digest = "a"


class _ApiHarness(unittest.TestCase):
    def setUp(self) -> None:
        from tests.test_api import TestConfig
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = TestConfig(self.tmp.name)
        _configure_api(self.config)
        self.conn = database.connect(self.config.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        _seed_artifact(self.conn)
        _seed_scope(self.conn)
        self.conn.commit()
        from crl.api import _load_static_files, create_server
        import http.client
        self.http_client = http.client
        _load_static_files()
        self.server = create_server(self.config, self.config.db_path)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _post(self, payload: dict, *, key: str | None = "key") -> tuple:
        body = json.dumps(payload).encode()
        headers = {
            "Content-Type": "application/json",
            "X-CRL-Admin-Token": self.config.admin_token,
        }
        if key is not None:
            headers["Idempotency-Key"] = key
        connection = self.http_client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=5)
        try:
            connection.request(
                "POST", "/api/v1/operations", body=body, headers=headers)
            response = connection.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            connection.close()

    def _get(self, path: str) -> tuple:
        connection = self.http_client.HTTPConnection(
            self.config.listen_host, self.server.server_address[1], timeout=5)
        try:
            connection.request("GET", path, headers={
                "X-CRL-Admin-Token": self.config.admin_token})
            response = connection.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else None
        finally:
            connection.close()

    def _counts(self) -> tuple[int, int, int, int]:
        return (
            self.conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operation_events").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence_verification_records"
            ).fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects"
            ).fetchone()[0],
        )


class Phase2ManifestApiTests(_ApiHarness):
    def test_manifest_enqueue_accepts_object_descriptor_without_bytes(self) -> None:
        _seed_evidence(self.conn, "ev")
        snapshot = _snapshot(self.conn)
        self.conn.commit()
        body = _request(b"not-uploaded", "2" * 64, snapshot["setDigest"])
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": _target("ev", "1" * 64),
            "request": body,
        }, key="manifest-key")
        self.assertEqual(status, 201, parsed)
        stored = self.conn.execute(
            "SELECT request_json FROM operations WHERE id = ?",
            (parsed["id"],)).fetchone()[0]
        self.assertNotIn("bytes", stored)
        self.assertNotIn("not-uploaded", stored)
        stored_payload = json.loads(stored)
        self.assertEqual(
            stored_payload["manifestVerificationSnapshot"], snapshot)
        self.assertEqual(
            stored_payload["verificationRequest"]["manifest"]["setDigest"],
            snapshot["setDigest"])
        self.assertEqual(_record_count(self.conn), 0)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0], 0)

    def test_artifact_detail_reports_manifest_denominator(self) -> None:
        member, _evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, _ = _bundle([member])
        metadata = _metadata(_request(raw, manifest_sha, "9" * 64))
        _insert_operation(
            self.conn, "op-history", "ev", member.statement_sha256,
            metadata, BASIS_JSON, status="succeeded", lease_token=None,
            snapshot="9" * 64,
            result_json=json.dumps({"manifestStatus": "verified"}))
        self.conn.commit()
        status, parsed = self._get("/api/v1/artifacts/art")
        self.assertEqual(status, 200, parsed)
        gap = parsed["perEvidenceGap"]
        self.assertEqual(gap["manifest"]["status"], "missing")
        self.assertEqual(gap["manifest"]["denominator"], 0)

        current = _snapshot(self.conn)
        metadata = _metadata(_request(raw, manifest_sha, current["setDigest"]))
        _insert_operation(
            self.conn, "op-pending", "ev", member.statement_sha256,
            metadata, BASIS_JSON, status="queued", lease_token=None,
            snapshot=current["setDigest"])
        self.conn.commit()
        status, parsed = self._get("/api/v1/artifacts/art")
        self.assertEqual(status, 200, parsed)
        gap = parsed["perEvidenceGap"]
        self.assertEqual(gap["manifest"]["status"], "unknown")
        self.assertEqual(gap["manifest"]["denominator"], 1)

    def test_artifact_detail_batch_verified_with_history_single(self) -> None:
        store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        member, evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        object_sha = hashlib.sha256(raw).hexdigest()
        _insert_batch_operation(
            self.conn, "op-batch-verified", set_digest=set_digest,
            status="succeeded", manifest_status="verified",
            result_object_sha256=object_sha,
            created_at="2026-01-01T00:00:02+00:00")
        _insert_record(
            self.conn, evidence_id=evidence_id, operation_id="op-batch-verified",
            kind=pev.MANIFEST_KIND, status="verified",
            statement_sha=member.statement_sha256, set_digest=set_digest,
            manifest_sha=manifest_sha, signature_object_sha256=object_sha,
            attempt_scope="batch", member_identity_value=member.identity,
            created_at="2026-01-01T00:00:02+00:00")
        old_set = "9" * 64
        metadata = _metadata(_request(raw, manifest_sha, old_set))
        _insert_operation(
            self.conn, "op-single-old-set", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON,
            status="succeeded", lease_token=None,
            created_at="2026-01-01T00:00:01+00:00",
            snapshot=old_set,
            result_json=json.dumps({"manifestStatus": "verified"}))
        _insert_record(
            self.conn, evidence_id=evidence_id,
            operation_id="op-single-old-set", kind=pev.MANIFEST_KIND,
            status="verified", statement_sha=member.statement_sha256,
            set_digest=old_set, manifest_sha=manifest_sha,
            created_at="2026-01-01T00:00:01+00:00")
        self.conn.commit()
        before = self._counts()
        status, parsed = self._get("/api/v1/artifacts/art")
        self.assertEqual(status, 200, parsed)
        gap = parsed["perEvidenceGap"]
        self.assertEqual(gap["manifest"]["status"], "verified")
        self.assertEqual(
            gap["manifest"]["currentAttemptId"], "op-batch-verified")
        self.assertEqual(
            gap["manifest"]["currentAttemptStatus"], "succeeded")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 1)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(gap["evidence"]["manifestMemberVerifiedCount"], 1)
        self.assertEqual(gap["manifest"]["memberVerifiedCount"], 1)
        rows = {row["evidenceId"]: row["status"]
                for row in gap["members"]["items"]}
        self.assertEqual(rows[evidence_id], "verified")
        self.assertEqual(self._counts(), before)

    def test_artifact_detail_batch_pending_with_history_single(self) -> None:
        store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        member, evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        _insert_batch_operation(
            self.conn, "op-batch-pending", set_digest=set_digest,
            status="queued", manifest_status=None,
            created_at="2026-01-01T00:00:02+00:00")
        old_basis = dict(BASIS_JSON, signerId="old")
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        _insert_operation(
            self.conn, "op-single-old-basis", evidence_id,
            member.statement_sha256, metadata, old_basis,
            status="succeeded", lease_token=None,
            created_at="2026-01-01T00:00:01+00:00",
            snapshot=set_digest,
            result_json=json.dumps({"manifestStatus": "verified"}))
        _insert_record(
            self.conn, evidence_id=evidence_id,
            operation_id="op-single-old-basis", kind=pev.MANIFEST_KIND,
            status="verified", statement_sha=member.statement_sha256,
            set_digest=set_digest, manifest_sha=manifest_sha,
            basis=old_basis, created_at="2026-01-01T00:00:01+00:00")
        self.conn.commit()
        before = self._counts()
        status, parsed = self._get("/api/v1/artifacts/art")
        self.assertEqual(status, 200, parsed)
        gap = parsed["perEvidenceGap"]
        self.assertEqual(gap["manifest"]["status"], "unknown")
        self.assertEqual(
            gap["manifest"]["currentAttemptId"], "op-batch-pending")
        self.assertEqual(gap["manifest"]["currentAttemptStatus"], "queued")
        self.assertEqual(gap["manifest"]["denominator"], 1)
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 0)
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)
        rows = {row["evidenceId"]: row["status"]
                for row in gap["members"]["items"]}
        self.assertEqual(rows[evidence_id], "unknown")
        self.assertEqual(self._counts(), before)


class Phase2EnqueueFreezeTests(_ApiHarness):
    def setUp(self) -> None:
        super().setUp()
        self.store = ObjectStore(os.path.join(self.tmp.name, "objects"))

    def test_manifest_enqueue_freezes_server_set_digest(self) -> None:
        _seed_evidence(self.conn, "ev")
        snapshot = _snapshot(self.conn)
        self.conn.commit()
        member = _member()
        raw, manifest_sha, _ = _bundle([member])
        self.assertEqual(
            snapshot["setDigest"], pev.compute_set_digest_v1([member]))
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": _target("ev", member.statement_sha256),
            "request": _request(raw, manifest_sha, snapshot["setDigest"]),
        })
        self.assertEqual(status, 201, parsed)
        stored = json.loads(self.conn.execute(
            "SELECT request_json FROM operations WHERE id = ?",
            (parsed["id"],)).fetchone()[0])
        self.assertEqual(stored["manifestVerificationSnapshot"], snapshot)
        self.assertEqual(
            stored["verificationRequest"]["manifest"]["setDigest"],
            snapshot["setDigest"])
        self.assertNotIn("bytes", json.dumps(stored))

    def test_manifest_enqueue_declared_mismatch_writes_zero_operations(
            self) -> None:
        _seed_evidence(self.conn, "ev")
        snapshot = _snapshot(self.conn)
        self.conn.commit()
        member = _member()
        raw, manifest_sha, _ = _bundle([member])
        before = self._counts()
        wrong = snapshot["setDigest"]
        wrong = ("0" if wrong[0] != "0" else "1") + wrong[1:]
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": _target("ev", member.statement_sha256),
            "request": _request(raw, manifest_sha, wrong),
        })
        self.assertEqual(status, 400, parsed)
        self.assertEqual(
            parsed["error"]["code"], "manifest_snapshot_declared_mismatch")
        self.assertEqual(self._counts(), before)

    def test_manifest_enqueue_then_set_change_fails_closed(self) -> None:
        _seed_evidence(self.conn, "ev")
        snapshot = _snapshot(self.conn)
        member = _member()
        raw, manifest_sha, _ = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha,
                       set_digest=snapshot["setDigest"])
        self.conn.commit()
        status, parsed = self._post({
            "operationType": "verify-evidence",
            "target": _target("ev", member.statement_sha256),
            "request": _request(raw, manifest_sha, snapshot["setDigest"]),
        })
        self.assertEqual(status, 201, parsed)

        _seed_evidence(self.conn, "ev-y", predicate=VULN,
                       statement_sha="2" * 64)
        self.conn.commit()
        from crl.operations.queue import claim_next
        with database.open_connection(self.config.db_path) as claim_conn:
            claimed = claim_next(
                claim_conn, "test-worker", 300,
                operation_id=parsed["id"])
        self.assertIsNotNone(claimed)
        worker = _worker(self.tmp.name, self.config.db_path)
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            code = worker._execute(claimed)
            client.assert_not_called()
        self.assertEqual(code, 1)
        op = _operation(self.conn, parsed["id"])
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "manifest_set_digest_not_current")
        result = json.loads(op["result_json"])
        self.assertEqual(result["manifestStatus"], "execution_error")
        self.assertIs(result["targetInSet"], True)
        self.assertEqual(
            result["signatureObjectSha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["setDigest"], snapshot["setDigest"])
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "missing")
        self.assertEqual(gap["manifest"]["denominator"], 0)
        self.assertEqual(gap["members"]["items"][0]["status"], "unknown")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0], 1)

    def test_manifest_operation_without_frozen_snapshot_fails_closed(
            self) -> None:
        member, evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        missing = _insert_operation(
            self.conn, "op-no-snapshot", evidence_id, member.statement_sha256,
            metadata, BASIS_JSON, snapshot=None)
        mismatch = _insert_operation(
            self.conn, "op-mismatch-snapshot", evidence_id,
            member.statement_sha256, metadata, BASIS_JSON,
            snapshot="8" * 64)
        worker = _worker(self.tmp.name, self.config.db_path)
        for claimed, expected in (
                (missing, "manifest_snapshot_missing"),
                (mismatch, "manifest_snapshot_mismatch")):
            with mock.patch(
                    "crl.verifier_client.VerifierClient") as client:
                self.assertEqual(worker._execute(claimed), 1)
                client.assert_not_called()
            op = _operation(self.conn, claimed["id"])
            self.assertEqual(op["status"], "failed")
            self.assertEqual(op["error_code"], expected)
            self.assertEqual(
                json.loads(op["result_json"])["manifestStatus"],
                "execution_error")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)


def _call_request(
    raw: bytes, manifest_sha: str, set_digest: str, *,
    request_id: str = "req-1",
) -> dict:
    return {
        "protocolVersion": "1",
        "requestId": request_id,
        "kind": pev.MANIFEST_KIND,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(raw).decode("ascii"),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sizeBytes": len(raw),
        },
        "statement": {
            "sha256": pev.derive_statement_sha256(raw),
            "predicateType": pev.MANIFEST_PREDICATE,
        },
        "subject": {
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        },
        "manifest": {
            "sha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        },
    }


class Phase2ReceiptBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        self.conn = database.connect(self.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        _seed_artifact(self.conn)
        _seed_scope(self.conn)
        self.conn.commit()

    def _manifest_operation(
        self, operation_id: str, member: pev.ManifestMember,
        evidence_id: str, raw: bytes, manifest_sha: str, set_digest: str,
    ) -> dict:
        metadata = _metadata(_request(raw, manifest_sha, set_digest))
        return _insert_operation(
            self.conn, operation_id, evidence_id, member.statement_sha256,
            metadata, BASIS_JSON)

    def test_real_client_accepts_full_manifest_receipt(self) -> None:
        member, _evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        call_request = _call_request(raw, manifest_sha, set_digest)
        server = _ReceiptServer(lambda request: (200, _full_receipt(request)))
        base = server.start()
        self.addCleanup(server.stop)
        from crl.verifier_client import VerifierClient
        client = VerifierClient(base, "token")
        result = client.verify_evidence(
            call_request, expected_basis=BASIS_JSON,
            expected_statement_sha256=pev.derive_statement_sha256(raw))
        self.assertEqual(result["status"], "verified")
        self.assertIsNone(result["error_code"])
        self.assertEqual(result["receipt"]["requestId"], "req-1")
        self.assertEqual(result["receipt"]["binding"], "bound_full")
        self.assertEqual(result["receipt"]["status"], "verified")
        self.assertEqual(result["receipt"]["object"]["statementSha256"],
                         pev.derive_statement_sha256(raw))
        self.assertEqual(result["receipt"]["object"]["predicateType"],
                         pev.MANIFEST_PREDICATE)
        self.assertEqual(result["receipt"]["object"]["subject"],
                         call_request["subject"])
        self.assertEqual(result["receipt"]["object"]["manifest"],
                         call_request["manifest"])
        self.assertEqual(result["trust"], BASIS_JSON)
        self.assertEqual(server.requests, [call_request])

    def test_real_client_rejects_each_single_field_mutation(self) -> None:
        member, _evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        call_request = _call_request(raw, manifest_sha, set_digest)
        full = _full_receipt(call_request)
        state = {"receipt": full}
        server = _ReceiptServer(lambda request: (200, state["receipt"]))
        base = server.start()
        self.addCleanup(server.stop)
        from crl.verifier_client import VerifierClient
        client = VerifierClient(base, "token")
        expected_statement = pev.derive_statement_sha256(raw)
        mutations = [
            (("object", "statementSha256"), "0" * 64),
            (("object", "manifest", "sha256"), "1" * 64),
            (("object", "manifest", "setDigest"), "2" * 64),
            (("object", "manifest", "setDigestVersion"), "v2"),
            (("object", "sha256"), "3" * 64),
            (("object", "sizeBytes"), len(raw) + 1),
            (("object", "predicateType"), "https://example.test/not-manifest"),
            (("object", "subject"), {
                "repositoryUri": "oci://h/team/other",
                "digest": "sha256:" + "b" * 64,
            }),
            (("requestId",), "req-other"),
            (("binding",), "bound_partial"),
        ]
        for path, replacement in mutations:
            with self.subTest(field=".".join(path)):
                state["receipt"] = _mutate_single_field(full, path, replacement)
                result = client.verify_evidence(
                    call_request, expected_basis=BASIS_JSON,
                    expected_statement_sha256=expected_statement)
                self.assertEqual(result["status"], "execution_error")
                self.assertEqual(
                    result["error_code"], "verifier_identity_mismatch")
        state["receipt"] = full
        result = client.verify_evidence(
            call_request, expected_basis=BASIS_JSON,
            expected_statement_sha256=expected_statement)
        self.assertEqual(result["status"], "verified")

    def test_worker_accepts_full_receipt_from_real_client(self) -> None:
        member, evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._manifest_operation(
            "op-real-bound", member, evidence_id, raw, manifest_sha, set_digest)
        server = _ReceiptServer(lambda request: (200, _full_receipt(request)))
        base = server.start()
        self.addCleanup(server.stop)
        worker = _worker(self.tmp.name, self.db_path)
        worker._config.verifier_url = base
        with mock.patch(
                "crl.operations.signer_client.SignerClient") as signer:
            self.assertEqual(worker._execute(claimed), 0)
            signer.assert_not_called()
        self.assertEqual(len(server.requests), 1)
        self.assertEqual(server.requests[0]["statement"]["sha256"],
                         pev.derive_statement_sha256(raw))
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 1)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "verified")
        self.assertEqual(gap["evidence"]["manifestVerifiedCount"], 1)

    def test_worker_rejects_single_field_mutated_receipt(self) -> None:
        member, evidence_id = _seed_member(self.conn, "ev")
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(self.conn, self.store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        self.conn.commit()
        claimed = self._manifest_operation(
            "op-real-mutated", member, evidence_id, raw, manifest_sha,
            set_digest)

        def _responder(request):
            receipt = _full_receipt(request)
            return 200, _mutate_single_field(
                receipt, ("object", "manifest", "setDigest"), "2" * 64)

        server = _ReceiptServer(_responder)
        base = server.start()
        self.addCleanup(server.stop)
        worker = _worker(self.tmp.name, self.db_path)
        worker._config.verifier_url = base
        self.assertEqual(worker._execute(claimed), 1)
        op = _operation(self.conn, "op-real-mutated")
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["error_code"], "verifier_identity_mismatch")
        self.assertEqual(json.loads(op["result_json"])["manifestStatus"],
                         "execution_error")
        self.assertEqual(_record_count(self.conn, kind=pev.MANIFEST_KIND), 0)
        gap = _gap(self.conn, self.store)
        self.assertEqual(gap["manifest"]["status"], "execution_error")
        self.assertEqual(gap["evidence"]["verifiedEvidenceCount"], 0)


class Phase2PreciseHandlerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        temp = Path(cls.tmp.name)
        example = ROOT_SERVICES / "trust-example"
        key_env = dict(os.environ)
        key_env["COSIGN_PASSWORD"] = "phase2-test-key-password"
        subprocess.run(
            ["cosign", "generate-key-pair", "--output-key-prefix",
             str(temp / "cosign")],
            env=key_env, check=True, capture_output=True, text=True,
            timeout=60)
        public_key = temp / "cosign.pub"
        key_der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(public_key),
             "-outform", "DER"],
            check=True, capture_output=True, timeout=30)
        public_key_sha = hashlib.sha256(key_der.stdout).hexdigest()
        policy = json.loads(
            (example / "trust-policy.example.json").read_text(encoding="utf-8"))
        policy["publicKeyPath"] = str(public_key)
        policy["signerId"] = "test-signer"
        policy["publicKeySha256"] = public_key_sha
        policy["trustAnchorDigest"] = "c" * 64
        policy_path = temp / "precise-policy.json"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        policy_bytes = policy_path.read_bytes()
        cls.trust = {
            "precisePolicyDigest":
                "sha256:" + hashlib.sha256(policy_bytes).hexdigest(),
            "signerId": "test-signer",
            "publicKeySha256": public_key_sha,
            "trustAnchorDigest": "c" * 64,
        }
        env = mock.patch.dict(os.environ, {
            "VERIFIER_TOKEN": "test-verifier-token",
            "TRUST_POLICY_PATH": str(policy_path),
            "PRECISE_POLICY_PATH": str(policy_path),
        }, clear=False)
        env.start()
        cls.addClassCleanup(env.stop)
        spec = importlib.util.spec_from_file_location(
            "verifier_phase2_precise",
            ROOT_SERVICES / "verifier_service.py")
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        cls.verifier = module

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def _serve(self):
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), self.verifier.VerifierHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def _post(self, base: str, body: dict) -> tuple[int, dict]:
        import http.client
        connection = http.client.HTTPConnection(
            base[len("http://"):], timeout=5)
        try:
            connection.request(
                "POST", "/v1/verify-evidence",
                body=json.dumps(body).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer test-verifier-token",
                })
            response = connection.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data else {}
        finally:
            connection.close()

    def _request(
        self, *, signed_predicate: str = pev.MANIFEST_PREDICATE,
        statement_sha: str | None = None, manifest_sha: str | None = None,
        set_digest: str | None = None, subject_digest: str | None = None,
    ) -> tuple[dict, bytes, str, str]:
        member = _member()
        raw, derived_manifest, derived_set = _bundle(
            [member], predicate_type=signed_predicate)
        body = {
            "protocolVersion": "1",
            "requestId": "req-handler",
            "kind": pev.MANIFEST_KIND,
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(raw).decode("ascii"),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "sizeBytes": len(raw),
            },
            "statement": {
                "sha256": statement_sha or pev.derive_statement_sha256(raw),
                "predicateType": pev.MANIFEST_PREDICATE,
            },
            "subject": {
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + (
                    subject_digest or ARTIFACT_DIGEST_HEX),
            },
            "manifest": {
                "sha256": manifest_sha or derived_manifest,
                "setDigest": set_digest or derived_set,
                "setDigestVersion": "v1",
            },
        }
        return body, raw, derived_manifest, derived_set

    def test_handler_receipt_is_derived_from_validated_signed_content(
            self) -> None:
        base = self._serve()
        body, raw, derived_manifest, derived_set = self._request()
        expected_statement = pev.derive_statement_sha256(raw)
        with mock.patch.object(
                self.verifier, "run_precise_cosign") as cosign:
            status, receipt = self._post(base, body)
        self.assertEqual(status, 200, receipt)
        cosign.assert_called_once()
        arguments = cosign.call_args.args
        self.assertEqual(arguments[1], pev.MANIFEST_PREDICATE)
        self.assertEqual(arguments[2], ARTIFACT_DIGEST_HEX)
        self.assertEqual(receipt["requestId"], "req-handler")
        self.assertEqual(receipt["status"], "verified")
        self.assertEqual(receipt["binding"], "bound_full")
        self.assertIsNone(receipt["error"])
        self.assertEqual(receipt["object"]["sha256"],
                         hashlib.sha256(raw).hexdigest())
        self.assertEqual(receipt["object"]["sizeBytes"], len(raw))
        self.assertEqual(receipt["object"]["statementSha256"],
                         expected_statement)
        self.assertEqual(receipt["object"]["predicateType"],
                         pev.MANIFEST_PREDICATE)
        self.assertEqual(receipt["object"]["subject"], body["subject"])
        self.assertEqual(receipt["object"]["manifest"], {
            "sha256": derived_manifest,
            "setDigest": derived_set,
            "setDigestVersion": "v1",
        })
        self.assertEqual(receipt["trust"], self.trust)

    def test_real_client_accepts_real_handler_receipt(self) -> None:
        base = self._serve()
        body, raw, derived_manifest, derived_set = self._request()
        from crl.verifier_client import VerifierClient
        client = VerifierClient(base, "test-verifier-token")
        with mock.patch.object(self.verifier, "run_precise_cosign"):
            result = client.verify_evidence(
                body, expected_basis=self.trust,
                expected_statement_sha256=pev.derive_statement_sha256(raw))
        self.assertEqual(result["status"], "verified")
        self.assertIsNone(result["error_code"])
        self.assertEqual(result["receipt"]["binding"], "bound_full")
        self.assertEqual(result["receipt"]["object"]["statementSha256"],
                         pev.derive_statement_sha256(raw))
        self.assertEqual(result["receipt"]["object"]["manifest"], {
            "sha256": derived_manifest,
            "setDigest": derived_set,
            "setDigestVersion": "v1",
        })
        self.assertEqual(result["trust"], self.trust)

    def test_handler_rejects_single_field_signed_content_mismatch(
            self) -> None:
        base = self._serve()
        cases = [
            ("statement digest",
             self._request(statement_sha="0" * 64)),
            ("manifest digest",
             self._request(manifest_sha="1" * 64)),
            ("setDigest",
             self._request(set_digest="2" * 64)),
            ("subject digest",
             self._request(subject_digest="d" * 64)),
            ("signed predicateType",
             self._request(
                 signed_predicate="https://example.test/not-manifest")),
        ]
        for name, (body, _raw, _manifest, _set) in cases:
            with self.subTest(field=name):
                with mock.patch.object(
                        self.verifier, "run_precise_cosign") as cosign:
                    status, parsed = self._post(base, body)
                self.assertEqual(status, 400, parsed)
                cosign.assert_not_called()
                self.assertIsInstance(parsed.get("error"), str)
                self.assertTrue(parsed["error"])


if __name__ == "__main__":
    unittest.main()
