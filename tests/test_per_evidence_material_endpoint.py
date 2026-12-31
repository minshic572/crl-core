from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from crl import api
from crl import database
from crl import per_evidence_verification as pev
from crl.object_store import ObjectStore
from crl.scope_repositories import record_managed_repositories

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "oci://h/team/r"
ARTIFACT_DIGEST_HEX = "a" * 64
ARTIFACT_ID = "art-" + "1" * 64
APPLICATION_ID = "app"
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
SLSA = "https://slsa.dev/provenance/v1"
MANIFEST_PREDICATE = pev.MANIFEST_PREDICATE
BUNDLE_MEDIA_TYPE = pev.BUNDLE_MEDIA_TYPE
TS = "2026-01-01T00:00:00+00:00"
ADMIN_TOKEN = "test-admin-token"
MAX_OBJECT = 16 * 1024 * 1024
MAX_MANIFEST = 8 * 1024 * 1024
MAX_RESPONSE = 24 * 1024 * 1024
BASIS_JSON = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
REASON_CODES = frozenset({
    "evidence_not_linked", "unsupported_evidence", "unsupported_route",
    "subject_mismatch", "basis_unavailable", "operation_active",
    "manifest_member_not_current", "manifest_object_missing",
    "manifest_object_too_large", "manifest_object_mismatch",
    "manifest_content_mismatch", "manifest_subject_mismatch",
    "manifest_set_digest_not_current", "evidence_object_missing",
    "evidence_object_too_large", "evidence_object_mismatch",
    "evidence_object_unreadable", "evidence_bundle_invalid",
    "evidence_statement_mismatch", "evidence_payload_predicate_mismatch",
    "evidence_payload_subject_mismatch", "material_response_too_large",
})

_MISSING = object()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_config(data_dir: str):
    from tests.test_api import TestConfig
    config = TestConfig(data_dir)
    config.admin_token = ADMIN_TOKEN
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
    config.max_response_bytes = 1 << 20
    config.sync_max_response_bytes = 1 << 20
    return config


def _statement_bytes(
    *,
    predicate: str = CDX,
    subject_name: str | None = None,
    subject_digest: str | None = None,
    subject_entries: list | None = None,
    nonce: str = "",
    extra_predicate: dict | None = None,
) -> bytes:
    if subject_entries is None:
        subject_entries = [{
            "name": subject_name if subject_name is not None
            else REPOSITORY[len("oci://"):],
            "digest": {"sha256": subject_digest or ARTIFACT_DIGEST_HEX},
        }]
    predicate_obj = {"invocation": {"nonce": nonce}}
    if extra_predicate:
        predicate_obj.update(extra_predicate)
    return json.dumps({
        "predicateType": predicate,
        "subject": subject_entries,
        "predicate": predicate_obj,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _bundle_bytes(
    payload: bytes,
    *,
    media_type: str = BUNDLE_MEDIA_TYPE,
    payload_type: str = "application/vnd.in-toto+json",
    signatures: list | None = None,
    envelope_extra: dict | None = None,
    top_extra: dict | None = None,
) -> bytes:
    envelope: dict = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
    }
    if signatures is None:
        signatures = [{"keyid": "", "sig": "c2ln"}]
    envelope["signatures"] = signatures
    if envelope_extra:
        envelope.update(envelope_extra)
    bundle: dict = {
        "mediaType": media_type,
        "dsseEnvelope": envelope,
    }
    if top_extra:
        bundle.update(top_extra)
    return json.dumps(
        bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _manifest_bundle(
    members: list[pev.ManifestMember],
    *,
    predicate_type: str = MANIFEST_PREDICATE,
    subject_name: str | None = None,
    subject_digest: str | None = None,
    extra_predicate: dict | None = None,
    members_override: list[dict] | None = None,
    top_extra: dict | None = None,
) -> tuple[bytes, str, str, dict]:
    if members_override is None:
        evidence_list = [{
            "producerId": m.producer_id,
            "predicateType": m.predicate_type,
            "statementSha256": "sha256:" + m.statement_sha256,
        } for m in members]
    else:
        evidence_list = members_override
    predicate = {"evidence": evidence_list}
    if extra_predicate:
        predicate.update(extra_predicate)
    statement = {
        "predicateType": predicate_type,
        "subject": [{
            "name": subject_name if subject_name is not None
            else REPOSITORY[len("oci://"):],
            "digest": {"sha256": subject_digest or ARTIFACT_DIGEST_HEX},
        }],
        "predicate": predicate,
    }
    payload = json.dumps(
        statement, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(payload).decode("ascii"),
    }
    bundle = {
        "mediaType": BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": envelope,
    }
    if top_extra:
        bundle.update(top_extra)
    raw = json.dumps(
        bundle, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    manifest_sha = pev.compute_manifest_sha256(predicate)
    set_digest = pev.compute_set_digest_v1(members)
    return raw, manifest_sha, set_digest, predicate


def _sized_bundle(target_size: int) -> tuple[bytes, bytes, str]:
    statement = _statement_bytes(nonce="sized")
    template = json.dumps({
        "mediaType": BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(statement).decode("ascii"),
            "signatures": [{"keyid": "", "sig": "c2ln"}],
        },
        "pad": "",
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    delta = target_size - len(template)
    if delta < 0:
        raise ValueError("target size too small")
    raw = json.dumps({
        "mediaType": BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(statement).decode("ascii"),
            "signatures": [{"keyid": "", "sig": "c2ln"}],
        },
        "pad": "x" * delta,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) != target_size:
        raise AssertionError((len(raw), target_size))
    return raw, statement, _sha256(statement)


def _sized_manifest_bundle(
    members: list[pev.ManifestMember], target_size: int,
) -> tuple[bytes, str, str]:
    raw_base, manifest_sha, set_digest, _predicate = _manifest_bundle(
        members, top_extra={"pad": ""})
    delta = target_size - len(raw_base)
    if delta < 0:
        raise ValueError("target size too small")
    raw, manifest_sha, set_digest, _predicate = _manifest_bundle(
        members, top_extra={"pad": "x" * delta})
    if len(raw) != target_size:
        raise AssertionError((len(raw), target_size))
    return raw, manifest_sha, set_digest


@contextlib.contextmanager
def _query_only_gate():
    real_open = database.open_connection
    records: list[dict] = []

    @contextlib.contextmanager
    def wrapped_open(db_path: str):
        with real_open(db_path) as conn:
            conn.execute("PRAGMA query_only = ON")
            rec = {
                "query_only": conn.execute(
                    "PRAGMA query_only").fetchone()[0],
                "before": conn.total_changes,
            }
            records.append(rec)
            try:
                yield conn
            finally:
                rec["after"] = conn.total_changes

    with mock.patch.object(database, "open_connection", wrapped_open):
        yield records


class _MaterialHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = _make_config(self.tmp.name)
        self.conn = database.connect(self.config.db_path)
        database.migrate(self.conn)
        self.addCleanup(self.conn.close)
        self._seed_base()
        self._seed_scope_row(REPOSITORY)
        self.conn.commit()
        self.store = ObjectStore(self.config.objects_dir)
        from crl.api import _load_static_files, create_server
        _load_static_files()
        self.server = create_server(self.config, self.config.db_path)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        self.port = self.server.server_address[1]

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _seed_base(self) -> None:
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES (?, 'app', 'app', ?)", (APPLICATION_ID, TS))
        self._insert_artifact(ARTIFACT_ID, REPOSITORY, ARTIFACT_DIGEST_HEX)

    def _insert_artifact(
        self, artifact_id: str, repository_uri: str, digest_hex: str,
    ) -> None:
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, ?, ?, 'sha256', ?, 'image')",
            (artifact_id, APPLICATION_ID, repository_uri, digest_hex))

    def _seed_scope_row(
        self, repository_uri: str, *, status: str = "active",
        operation_id: str = "op-scope",
    ) -> None:
        existing = self.conn.execute(
            "SELECT 1 FROM operations WHERE id = ?",
            (operation_id,)).fetchone()
        if existing is None:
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
                        "application": APPLICATION_ID,
                    }],
                },
            }
            self.conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) "
                "VALUES (?, 'sync-repository-selection', 'ociRepository', "
                "'selection', NULL, NULL, ?, 'fixture', ?, 'succeeded', 1, 1, "
                "?, ?, ?)",
                (operation_id, json.dumps(request, sort_keys=True),
                 "scope-key-" + operation_id, TS, TS, TS))
        record_managed_repositories(
            self.conn,
            adapter_id="oci.default",
            entries=[(repository_uri, APPLICATION_ID)],
            source_operation_id=operation_id,
            managed_at=TS)
        if status != "active":
            self.conn.execute(
                "UPDATE scope_repositories SET status = ? "
                "WHERE repository_uri = ?", (status, repository_uri))
        self.conn.commit()

    def _insert_evidence(
        self,
        evidence_id: str,
        *,
        artifact_id: str = ARTIFACT_ID,
        repository_uri: str = REPOSITORY,
        artifact_digest: str = ARTIFACT_DIGEST_HEX,
        predicate: str = CDX,
        producer: str = "vendor-ext",
        discovery: str = "cosign_legacy",
        statement: bytes,
        envelope: bytes,
        statement_sha: str | None = None,
        statement_size: int | None = None,
        envelope_sha: str | None = None,
        envelope_size: int | None = None,
        statement_uri: str | None = None,
        envelope_uri: str | None = None,
        subject_uri: str | None = None,
        subject_digest: str | None = None,
        observed_at: str = TS,
        last_seen_at: str = TS,
        store_statement: bool = True,
        store_envelope: bool = True,
        status: str = "discovered_unverified",
    ) -> dict:
        actual_statement_sha = _sha256(statement)
        actual_envelope_sha = _sha256(envelope)
        row_statement_sha = statement_sha if statement_sha is not None \
            else actual_statement_sha
        row_envelope_sha = envelope_sha if envelope_sha is not None \
            else actual_envelope_sha
        row_statement_size = statement_size if statement_size is not None \
            else len(statement)
        row_envelope_size = envelope_size if envelope_size is not None \
            else len(envelope)
        if store_statement:
            self.store.put(statement, actual_statement_sha)
        if store_envelope:
            self.store.put(envelope, actual_envelope_sha)
        row_statement_uri = statement_uri if statement_uri is not None \
            else "objects://sha256/" + actual_statement_sha
        row_envelope_uri = envelope_uri if envelope_uri is not None \
            else "objects://sha256/" + actual_envelope_sha
        self.conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, "
            "subject_kind, subject_uri, subject_digest_algorithm, "
            "subject_digest_hex, predicate_type, producer_id, discovery_method, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json) VALUES (?, ?, ?, 'ociArtifact', ?, 'sha256', ?, ?, "
            "?, ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?, ?, '{}')",
            (evidence_id, artifact_id, APPLICATION_ID,
             subject_uri if subject_uri is not None else repository_uri,
             subject_digest if subject_digest is not None else artifact_digest,
             predicate, producer, discovery,
             row_envelope_sha, row_envelope_size, row_envelope_uri,
             row_statement_sha, row_statement_size, row_statement_uri,
             observed_at, last_seen_at, status))
        self.conn.commit()
        return {
            "statement_sha": actual_statement_sha,
            "envelope_sha": actual_envelope_sha,
            "raw": envelope,
            "statement": statement,
        }

    def _external_fixture(
        self, evidence_id: str, *, predicate: str = CDX,
        producer: str = "vendor-ext", nonce: str | None = None,
        statement: bytes | None = None, bundle: bytes | None = None,
        **kwargs,
    ) -> dict:
        if statement is None:
            statement = _statement_bytes(
                predicate=predicate,
                nonce=nonce if nonce is not None else evidence_id)
        if bundle is None:
            bundle = _bundle_bytes(statement)
        return self._insert_evidence(
            evidence_id, predicate=predicate, producer=producer,
            statement=statement, envelope=bundle, **kwargs)

    def _crl_member(
        self, evidence_id: str, *, predicate: str = CDX,
        nonce: str | None = None, observed_at: str = TS,
        last_seen_at: str = TS,
    ) -> tuple[pev.ManifestMember, dict]:
        statement = _statement_bytes(
            predicate=predicate,
            nonce=nonce if nonce is not None else evidence_id)
        envelope = _bundle_bytes(statement)
        info = self._insert_evidence(
            evidence_id, predicate=predicate, producer="crl-observation",
            discovery="crl_observation", statement=statement,
            envelope=envelope, observed_at=observed_at,
            last_seen_at=last_seen_at, status="discovered_unverified")
        member = pev.ManifestMember(
            "crl-observation", predicate, info["statement_sha"])
        return member, info

    def _members(self, artifact_id: str = ARTIFACT_ID) -> list[pev.ManifestMember]:
        return pev.crl_observation_members(self.conn, artifact_id)

    def _insert_manifest_row(
        self, raw: bytes, *, manifest_sha: str, set_digest: str,
        artifact_id: str = ARTIFACT_ID, subject_uri: str = REPOSITORY,
        subject_digest: str = ARTIFACT_DIGEST_HEX,
        created_at: str = TS, created_by_operation: str = "op-scope",
        store: bool = True, object_sha: str | None = None,
        size_bytes: int | None = None, storage_uri: str | None = None,
    ) -> dict:
        object_sha = object_sha or _sha256(raw)
        if store:
            self.store.put(raw, object_sha)
        row_size = len(raw) if size_bytes is None else size_bytes
        row_storage_uri = storage_uri if storage_uri is not None \
            else "objects://sha256/" + object_sha
        row_id = pev.insert_signed_manifest_object(
            self.conn, artifact_id=artifact_id, subject_uri=subject_uri,
            subject_digest_hex=subject_digest,
            signature_object_sha256=object_sha,
            storage_uri=row_storage_uri, size_bytes=row_size,
            manifest_sha256=manifest_sha, set_digest=set_digest,
            signer_id="s", public_key_sha256="k",
            created_by_operation=created_by_operation, created_at=created_at)
        self.conn.commit()
        return {
            "id": row_id, "object_sha": object_sha, "size_bytes": row_size,
            "manifest_sha": manifest_sha, "set_digest": set_digest,
            "raw": raw,
        }

    def _request(
        self, method: str, path: str, *, token=_MISSING,
        headers: dict | None = None, timeout: float = 10,
    ) -> tuple[int, dict, bytes]:
        hdrs = dict(headers or {})
        if token is _MISSING:
            token = self.config.admin_token
        if token is not None:
            hdrs["X-CRL-Admin-Token"] = token
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method, path, headers=hdrs)
            response = conn.getresponse()
            data = response.read()
            return response.status, dict(response.getheaders()), data
        finally:
            conn.close()

    def _get(self, evidence_id: str, **kwargs) -> tuple[int, dict, bytes]:
        return self._request(
            "GET",
            f"/api/v1/evidence/{evidence_id}/verification-request",
            **kwargs)

    def _post_material(
        self, material: dict, *, key: str,
    ) -> tuple[int, dict]:
        body = json.dumps({
            "operationType": "verify-evidence",
            "target": material["target"],
            "request": material["request"],
        }).encode("utf-8")
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10)
        try:
            conn.request(
                "POST", "/api/v1/operations", body=body,
                headers={
                    "Content-Type": "application/json",
                    "Idempotency-Key": key,
                    "X-CRL-Admin-Token": ADMIN_TOKEN,
                })
            response = conn.getresponse()
            data = response.read()
            parsed = json.loads(data) if data else {}
            return response.status, parsed
        finally:
            conn.close()

    def _get_json(self, evidence_id: str, **kwargs) -> tuple[int, dict, dict, bytes]:
        status, headers, data = self._get(evidence_id, **kwargs)
        parsed = json.loads(data) if data else {}
        return status, headers, parsed, data

    def _get_head(self, evidence_id: str, **kwargs) -> tuple[int, dict, bytes]:
        return self._request(
            "HEAD",
            f"/api/v1/evidence/{evidence_id}/verification-request",
            **kwargs)

    def _db_snapshot(self) -> dict[str, list]:
        tables = [row[0] for row in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()]
        snapshot: dict[str, list] = {}
        for table in tables:
            rows = self.conn.execute(
                f'SELECT * FROM "{table}"').fetchall()
            snapshot[table] = sorted(
                [tuple(row) for row in rows], key=repr)
        return snapshot

    def _object_snapshot(self) -> dict[str, str]:
        root = Path(self.config.objects_dir)
        if not root.exists():
            return {}
        result: dict[str, str] = {}
        for path in sorted(root.rglob("*")):
            if path.is_file():
                result[str(path.relative_to(root))] = _sha256(path.read_bytes())
        return result

    def _counts(self) -> tuple[int, int, int, int, int]:
        return (
            self.conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM operation_events").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence_verification_records"
            ).fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM signed_manifest_objects").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence_records").fetchone()[0],
        )

    def _assert_false(self, parsed: dict, reason: str) -> None:
        self.assertEqual(parsed, {"available": False, "reasonCode": reason})
        self.assertIn(reason, REASON_CODES)

    def _assert_security_headers(self, headers: dict) -> None:
        lowered = {k.lower(): v for k, v in headers.items()}
        self.assertEqual(lowered.get("cache-control"), "no-store")
        self.assertEqual(lowered.get("x-content-type-options"), "nosniff")
        self.assertEqual(lowered.get("referrer-policy"), "no-referrer")
        self.assertIn("default-src 'self'",
                      lowered.get("content-security-policy", ""))
        self.assertNotIn("access-control-allow-origin", lowered)
        self.assertNotIn("location", lowered)

    def _counts_unchanged(self, before: tuple, after: tuple) -> None:
        self.assertEqual(after, before)


class MaterialAuthAndRoutingTests(_MaterialHarness):
    def test_p4a_auth_first_503_401_403_before_id_db_and_object(self) -> None:
        self.config.admin_token = ""
        status, headers, _, data = self._get_json(
            "ev-x", token=None)
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(data)["error"]["code"],
                         "admin_token_required")
        self._assert_security_headers(headers)

        self.config.admin_token = ADMIN_TOKEN
        status, headers, _, data = self._get_json("ev-x", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(data)["error"]["code"],
                         "admin_token_required")
        status, headers, _, data = self._get_json("ev-x", token="wrong-token")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(data)["error"]["code"],
                         "admin_token_required")

        calls: list[str] = []

        def _no_db(_path):
            calls.append("db")
            raise AssertionError("db opened after auth failure")

        def _no_obj(*_args, **_kwargs):
            calls.append("object")
            raise AssertionError("object read after auth failure")

        with mock.patch.object(
                api.database, "open_connection", _no_db), \
                mock.patch.object(
                    ObjectStore, "get", _no_obj), \
                mock.patch.object(
                    ObjectStore, "read_bounded", _no_obj, create=True):
            for token, expected in (
                    (None, 503 if not self.config.admin_token else 401),
                    ("wrong-token", 403)):
                status, _, _, data = self._get_json(
                    "..", token=token)
                self.assertEqual(status, expected)
                self.assertEqual(json.loads(data)["error"]["code"],
                                 "admin_token_required")
            self.config.admin_token = ""
            status, _, _, data = self._get_json("..", token=None)
            self.assertEqual(status, 503)
            self.config.admin_token = ADMIN_TOKEN
        self.assertEqual(calls, [])
        status, _, _, data = self._get_json("ev-x", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(data)["error"]["code"],
                         "admin_token_required")

    def test_p4a_bad_id_400_zero_db_and_object_before_reads(self) -> None:
        calls: list[str] = []

        @contextlib.contextmanager
        def _no_db(_path):
            calls.append("db")
            raise AssertionError("db opened for invalid id")
            yield

        def _no_obj(*_args, **_kwargs):
            calls.append("object")
            raise AssertionError("object read for invalid id")

        invalid_paths = [
            f"/api/v1/evidence/{'a' * 129}/verification-request",
            "/api/v1/evidence/../verification-request",
            "/api/v1/evidence/%2e%2e/verification-request",
            "/api/v1/evidence/%2F/verification-request",
            "/api/v1/evidence/%25/verification-request",
            "/api/v1/evidence/%C3%A9/verification-request",
            "/api/v1/evidence/%20/verification-request",
            "/api/v1/evidence/%00/verification-request",
        ]
        with mock.patch.object(
                api.database, "open_connection", _no_db), \
                mock.patch.object(
                    ObjectStore, "get", _no_obj), \
                mock.patch.object(
                    ObjectStore, "read_bounded", _no_obj, create=True):
            for path in invalid_paths:
                with self.subTest(path=path):
                    status, headers, data = self._request("GET", path)
                    self.assertEqual(status, 400, data)
                    self.assertEqual(
                        json.loads(data)["error"]["code"], "bad_request")
                    self._assert_security_headers(headers)
        self.assertEqual(calls, [])

    def test_p4a_route_bounds_head_and_existing_evidence_route(self) -> None:
        info = self._external_fixture("ev-r")
        self.conn.execute(
            "INSERT INTO verification_records (id, artifact_id, evidence_id, "
            "verifier_id, verifier_url_origin, trust_policy_digest, "
            "verification_kind, status, verified_at, trust_anchor_digest, "
            "details_json) VALUES ('vr-1', ?, 'ev-r', 'verifier', "
            "'http://verifier.example:8091', 'digest', 'fixed-policy', "
            "'verified', ?, 'digest', '{}')",
            (ARTIFACT_ID, TS))
        self.conn.commit()

        status, get_headers, parsed, get_data = self._get_json("ev-r")
        self.assertEqual(status, 200, get_data)
        self.assertTrue(parsed["available"])
        head_status, head_headers, head_data = self._get_head("ev-r")
        self.assertEqual(head_status, 200)
        self.assertEqual(head_data, b"")
        self.assertEqual(
            head_headers.get("Content-Length"),
            get_headers.get("Content-Length"))
        self._assert_security_headers(head_headers)

        head_status_missing, _, _ = self._get_head("ev-r", token=None)
        self.assertEqual(head_status_missing, 401)

        status, _, detail_data = self._request(
            "GET", f"/api/v1/evidence/{'ev-r'}")
        self.assertEqual(status, 200, detail_data)
        detail = json.loads(detail_data)
        self.assertEqual(detail["id"], "ev-r")
        self.assertIn("perEvidenceVerification", detail)

        not_matching = [
            "/api/v1/evidence//verification-request",
            "/api/v1/evidence/ev-r/extra/verification-request",
            "/api/v1/%65vidence/ev-r/verification-request",
            "/api/v1/evidence/ev-r/verification%2Drequest",
            "/api/v1/evidence/ev-r/verification-request/extra",
        ]
        for path in not_matching:
            with self.subTest(path=path):
                status, _, data = self._request("GET", path)
                self.assertNotEqual(status, 200, data)
                if data:
                    try:
                        parsed = json.loads(data)
                    except json.JSONDecodeError:
                        parsed = {}
                    self.assertNotIn("request", parsed)
                    self.assertNotIn("available", parsed)
                self.assertNotIn(b'"available": true', data)

        info2 = self._external_fixture("ev-2")
        status, _, parsed, _ = self._get_json("ev-2")
        self.assertEqual(status, 200)
        self.assertTrue(parsed["available"])

    def test_p4a_evidence_404_db_503_artifact_corrupt_503(self) -> None:
        status, headers, parsed, data = self._get_json("ev-missing")
        self.assertEqual(status, 404, data)
        self.assertEqual(parsed["error"]["code"], "not_found")
        self._assert_security_headers(headers)
        self.assertNotIn(b"target_not_found", data)

        def _db_failure(_path):
            raise RuntimeError("__RAW_DB_EXCEPTION__ /private/tmp/secret")

        object_calls: list[str] = []

        def _no_obj(*_args, **_kwargs):
            object_calls.append("read")
            raise AssertionError("object read after db failure")

        boom = self._external_fixture("ev-db-boom")
        with mock.patch.object(
                api.database, "open_connection", _db_failure), \
                mock.patch.object(
                    ObjectStore, "get", _no_obj), \
                mock.patch.object(
                    ObjectStore, "read_bounded", _no_obj, create=True):
            status, headers, data = self._get("ev-db-boom")
        self.assertEqual(status, 503)
        parsed = json.loads(data)
        self.assertEqual(parsed["error"]["code"], "database_unavailable")
        self.assertNotIn(b"__RAW_DB_EXCEPTION__", data)
        self.assertNotIn(b"/private/tmp/secret", data)
        self.assertEqual(object_calls, [])
        self._assert_security_headers(headers)

        self._insert_artifact("art-orphan", REPOSITORY, ARTIFACT_DIGEST_HEX)
        self.conn.commit()
        orphan = self._external_fixture(
            "ev-orphan", artifact_id="art-orphan")
        raw = sqlite3.connect(self.config.db_path)
        try:
            raw.execute("PRAGMA foreign_keys = OFF")
            raw.execute("DELETE FROM artifacts WHERE id = ?", ("art-orphan",))
            raw.commit()
        finally:
            raw.close()
        status, headers, data = self._get("ev-orphan")
        self.assertEqual(status, 503, data)
        self.assertEqual(
            json.loads(data)["error"]["code"], "database_unavailable")
        self._assert_security_headers(headers)

    def test_p4a_out_of_scope_403_zero_object_read_inactive_in_scope_200(
            self) -> None:
        out_repo = "oci://h/team/out"
        out_artifact = "art-" + "2" * 64
        out_digest = "b" * 64
        self._insert_artifact(out_artifact, out_repo, out_digest)
        self.conn.commit()
        out_info = self._external_fixture(
            "ev-out", artifact_id=out_artifact, repository_uri=out_repo,
            artifact_digest=out_digest)
        object_calls: list[str] = []

        def _no_obj(*_args, **_kwargs):
            object_calls.append("read")
            raise AssertionError("object read for out of scope artifact")

        with mock.patch.object(
                ObjectStore, "get", _no_obj), \
                mock.patch.object(
                    ObjectStore, "read_bounded", _no_obj, create=True):
            status, headers, parsed, data = self._get_json("ev-out")
        self.assertEqual(status, 403, data)
        self.assertEqual(parsed["error"]["code"], "target_not_allowed")
        self.assertEqual(object_calls, [])
        self._assert_security_headers(headers)

        self._seed_scope_row(REPOSITORY, status="inactive")
        status, _, parsed, data = self._get_json("ev-r-inactive")
        self.assertEqual(status, 404)  # no fixture yet; prove route exists

        info = self._external_fixture("ev-inactive")
        status, _, parsed, data = self._get_json("ev-inactive")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed["available"])
        self.assertEqual(parsed["kind"], "external-bundle")

    def test_p4a_combined_priority_auth_id_db_404_scope_object(self) -> None:
        calls: list[str] = []

        @contextlib.contextmanager
        def _no_db(_path):
            calls.append("db")
            raise AssertionError("db opened")
            yield

        with mock.patch.object(
                api.database, "open_connection", _no_db):
            status, _, data = self._request(
                "GET",
                "/api/v1/evidence/../verification-request", token=None)
            self.assertEqual(status, 401)
            self.assertEqual(
                json.loads(data)["error"]["code"],
                "admin_token_required")
            status, _, data = self._request(
                "GET", "/api/v1/evidence/../verification-request",
                token="wrong-token")
            self.assertEqual(status, 403)
            self.assertEqual(
                json.loads(data)["error"]["code"],
                "admin_token_required")
        self.assertEqual(calls, [])

        info = self._external_fixture("ev-missing-check")
        status, _, data = self._get("ev-not-there")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(data)["error"]["code"], "not_found")

    def test_p4a_security_headers_no_cors_no_redirect_error_redaction(self) -> None:
        info = self._external_fixture("ev-sec")
        status, headers, parsed, data = self._get_json(
            "ev-sec", headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 200)
        self._assert_security_headers(headers)
        self.assertNotIn(b"https://evil.example", data)

        status, headers, data = self._get(
            "ev-sec", token=None, headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 401)
        self._assert_security_headers(headers)
        parsed = json.loads(data)
        self.assertEqual(parsed["error"]["code"], "admin_token_required")
        self.assertNotIn(ADMIN_TOKEN.encode(), data)

        broken = self._external_fixture(
            "ev-sec-missing", store_envelope=False)
        status, headers, parsed, data = self._get_json("ev-sec-missing")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_missing")
        self._assert_security_headers(headers)

        status, headers, _ = self._request("OPTIONS", "/api/v1/evidence/ev-sec/verification-request")
        self.assertNotIn(status, (301, 302, 303, 307, 308))


class MaterialExternalTests(_MaterialHarness):
    def test_p4a_external_success_real_bundle_exact_material(self) -> None:
        info = self._external_fixture("ev-ext")
        statement = info["statement"]
        raw = info["raw"]
        statement_sha = info["statement_sha"]
        envelope_sha = info["envelope_sha"]
        before = self._counts()
        with _query_only_gate() as records:
            status, headers, parsed, data = self._get_json("ev-ext")
        self.assertEqual(status, 200, data)
        self.assertEqual(records and all(
            r["query_only"] == 1 and r.get("after") == r["before"]
            for r in records), True)
        self.assertEqual(parsed["available"], True)
        self.assertEqual(parsed["kind"], "external-bundle")
        self.assertEqual(set(parsed), {"available", "kind", "target", "request"})
        self.assertEqual(parsed["target"], {
            "kind": "evidence",
            "artifactId": ARTIFACT_ID,
            "evidenceId": "ev-ext",
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + statement_sha,
        })
        request = parsed["request"]
        self.assertEqual(set(request), {
            "protocolVersion", "requestId", "kind", "object",
            "statement", "subject"})
        self.assertEqual(request["protocolVersion"], "1")
        self.assertIsInstance(request["requestId"], str)
        self.assertTrue(1 <= len(request["requestId"]) <= 128)
        self.assertFalse(any(ord(c) < 0x20 or ord(c) == 0x7F
                             for c in request["requestId"]))
        self.assertEqual(request["kind"], "external-bundle")
        self.assertEqual(request["object"], {
            "mediaType": BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(raw).decode("ascii"),
            "sha256": envelope_sha,
            "sizeBytes": len(raw),
        })
        self.assertEqual(request["statement"], {
            "sha256": statement_sha,
            "predicateType": CDX,
        })
        self.assertEqual(request["subject"], {
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        })
        self.assertNotIn("manifest", request)
        verified, rebuilt = pev.validate_request(request)
        self.assertEqual(verified.kind, "external-bundle")
        self.assertEqual(rebuilt, raw)
        self.assertNotIn(b"objects://", data)
        self.assertNotIn(b"secret", data.lower())
        self._assert_security_headers(headers)
        self._counts_unchanged(before, self._counts())

        status2, _, parsed2, _ = self._get_json("ev-ext")
        self.assertEqual(status2, 200)
        self.assertNotEqual(
            parsed["request"]["requestId"], parsed2["request"]["requestId"])
        after_get = self._counts()
        post_status, posted = self._post_material(
            parsed, key="material-ext-key")
        self.assertEqual(post_status, 201, posted)
        self.assertEqual(posted["operationType"], "verify-evidence")
        self.assertTrue(posted["id"].startswith("op-"))
        after_post = self._counts()
        self.assertEqual(after_post[0], after_get[0] + 1)
        self.assertEqual(after_post[1], after_get[1] + 1)
        self.assertEqual(after_post[2], after_get[2])

    def test_p4a_ext_statement_not_envelope_and_missing_envelope_not_fallback(
            self) -> None:
        statement = _statement_bytes(nonce="stmt-not-env")
        bundle = _bundle_bytes(statement)
        statement_sha = _sha256(statement)
        envelope_sha = _sha256(bundle)
        self._insert_evidence(
            "ev-stmt-only", statement=statement, envelope=bundle,
            statement_uri="objects://sha256/" + envelope_sha,
            envelope_uri="objects://sha256/" + statement_sha)
        status, _, parsed, data = self._get_json("ev-stmt-only")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed["available"])
        self.assertEqual(
            parsed["request"]["object"]["bytes"],
            base64.b64encode(bundle).decode("ascii"))
        self.assertEqual(
            parsed["request"]["object"]["sha256"], envelope_sha)
        self.assertEqual(
            parsed["request"]["object"]["sizeBytes"], len(bundle))
        self.assertNotEqual(
            parsed["request"]["object"]["bytes"],
            base64.b64encode(statement).decode("ascii"))

        missing_statement = _statement_bytes(nonce="missing-env")
        missing_bundle = _bundle_bytes(missing_statement)
        missing_env_sha = _sha256(missing_bundle)
        self._insert_evidence(
            "ev-env-missing", statement=missing_statement,
            envelope=missing_bundle,
            envelope_sha=missing_env_sha,
            envelope_size=len(missing_bundle),
            envelope_uri="objects://sha256/" + _sha256(missing_statement),
            store_envelope=False,
        )
        status, _, parsed, data = self._get_json("ev-env-missing")
        self.assertEqual(status, 200, data)
        self._assert_false(parsed, "evidence_object_missing")

    def test_p4a_external_object_missing_too_large_mismatch_unreadable(
            self) -> None:
        info = self._external_fixture(
            "ev-obj-missing", store_envelope=False)
        status, _, parsed, _ = self._get_json("ev-obj-missing")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_missing")

        raw = _bundle_bytes(_statement_bytes(nonce="too-big-declared"))
        info = self._insert_evidence(
            "ev-declared-too-big", statement=_statement_bytes(nonce="x"),
            envelope=raw, envelope_size=MAX_OBJECT + 1)
        self.assertTrue(
            Path(self.store._object_path(info["envelope_sha"])).exists())
        status, _, parsed, _ = self._get_json("ev-declared-too-big")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_too_large")

        big_raw = b"x" * (MAX_OBJECT + 1)
        big_sha = _sha256(big_raw)
        big_path = self.store._object_path(big_sha)
        big_path.parent.mkdir(parents=True, exist_ok=True)
        with open(big_path, "wb") as handle:
            handle.truncate(MAX_OBJECT + 1)
        self._insert_evidence(
            "ev-actual-too-big",
            statement=_statement_bytes(nonce="actual-big"),
            envelope=b"not-stored", envelope_sha=big_sha,
            envelope_size=len(_bundle_bytes(_statement_bytes(nonce="decl"))),
            store_envelope=False)
        status, _, parsed, _ = self._get_json("ev-actual-too-big")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_too_large")

        small_actual = b"y" * 600
        small_sha = _sha256(small_actual)
        self.store.put(small_actual, small_sha)
        self._insert_evidence(
            "ev-size-mismatch",
            statement=_statement_bytes(nonce="sm"),
            envelope=b"z" * 521, envelope_sha=small_sha,
            envelope_size=521, store_envelope=False)
        status, _, parsed, _ = self._get_json("ev-size-mismatch")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_mismatch")

        valid_statement = _statement_bytes(nonce="corrupt")
        valid_bundle = _bundle_bytes(valid_statement)
        corrupt_sha = _sha256(valid_bundle)
        self._insert_evidence(
            "ev-corrupt", statement=valid_statement, envelope=valid_bundle)
        corrupt_path = self.store._object_path(corrupt_sha)
        corrupted = bytearray(valid_bundle)
        corrupted[0] = ord(" ")
        corrupt_path.write_bytes(bytes(corrupted))
        status, _, parsed, _ = self._get_json("ev-corrupt")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_mismatch")

        bad_digest = "g" * 64
        self._insert_evidence(
            "ev-unreadable", statement=_statement_bytes(nonce="unread"),
            envelope=_bundle_bytes(_statement_bytes(nonce="u2")),
            envelope_sha=bad_digest, store_envelope=False)
        status, _, parsed, _ = self._get_json("ev-unreadable")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_unreadable")

    def test_p4a_outside_bound_pre_read_stops_and_read_is_bounded(self) -> None:
        valid_bundle = _bundle_bytes(_statement_bytes(nonce="bound-spy"))
        actual_sha = _sha256(valid_bundle)
        path = self.store._object_path(actual_sha)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Declared smaller than actual but <= 16 MiB: 600 vs 521.
        bundle_521 = valid_bundle[:521] if len(valid_bundle) >= 521 else None
        if bundle_521 is None:
            pad = b" " * (521 - len(valid_bundle))
            bundle_521 = valid_bundle + pad
        self.assertTrue(len(bundle_521) == 521)
        self.store.put(bundle_521, _sha256(bundle_521))
        actual_600 = (b"{" + b"A" * 598 + b"}")[:600]
        sha_600 = _sha256(actual_600)
        self.store.put(actual_600, sha_600)
        self._insert_evidence(
            "ev-over-declared",
            statement=_statement_bytes(nonce="decl"),
            envelope=actual_600,
            envelope_sha=sha_600, envelope_size=521,
            store_envelope=False)

        real_read = getattr(os, "read", None)
        reads: list[int] = []

        def counting_read(fd, n):
            reads.append(n)
            return real_read(fd, n)

        with mock.patch.object(
                api.os, "read", counting_read, create=True):
            status, _, parsed, _ = self._get_json("ev-over-declared")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_mismatch")
        self.assertLessEqual(sum(reads), 0)

        big_path_sha = _sha256(b"dummy-big-sha")
        big_path = self.store._object_path(big_path_sha)
        big_path.parent.mkdir(parents=True, exist_ok=True)
        with open(big_path, "wb") as handle:
            handle.truncate(MAX_OBJECT + 1)
        self._insert_evidence(
            "ev-over-max-actual",
            statement=_statement_bytes(nonce="decl2"),
            envelope=b"not-stored", envelope_sha=big_path_sha,
            envelope_size=521, store_envelope=False)
        reads2: list[int] = []

        def counting_read2(fd, n):
            reads2.append(n)
            return real_read(fd, n)

        with mock.patch.object(
                api.os, "read", counting_read2, create=True):
            status, _, parsed, _ = self._get_json("ev-over-max-actual")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_too_large")
        self.assertEqual(reads2, [])

        too_big_declared = self._insert_evidence(
            "ev-over-max-declared",
            statement=_statement_bytes(nonce="decl3"),
            envelope=_bundle_bytes(_statement_bytes(nonce="decl4")),
            envelope_size=MAX_OBJECT + 1)
        reads3: list[int] = []

        def counting_read3(fd, n):
            reads3.append(n)
            return real_read(fd, n)

        with mock.patch.object(
                api.os, "read", counting_read3, create=True):
            status, _, parsed, _ = self._get_json("ev-over-max-declared")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_too_large")
        self.assertEqual(reads3, [])

        valid = _bundle_bytes(_statement_bytes(nonce="bounded-read"))
        info = self._insert_evidence(
            "ev-bounded-ok", statement=_statement_bytes(nonce="bounded-read"),
            envelope=valid)
        reads4: list[int] = []

        def counting_read4(fd, n):
            reads4.append(n)
            return real_read(fd, n)

        with mock.patch.object(
                api.os, "read", counting_read4, create=True):
            status, _, parsed, _ = self._get_json("ev-bounded-ok")
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["available"])
        self.assertTrue(reads4)
        self.assertTrue(all(n <= 65536 for n in reads4))

    def test_p4a_external_storage_io_fault_503_storage_unavailable(self) -> None:
        info = self._external_fixture("ev-io")
        real_open = getattr(os, "open", None)

        def failing_open(path, *args, **kwargs):
            if "objects" in str(path):
                raise OSError("__RAW_STORAGE_IO__ /private/tmp/storage")
            return real_open(path, *args, **kwargs)

        with mock.patch.object(api.os, "open", failing_open, create=True):
            status, headers, data = self._get("ev-io")
        self.assertEqual(status, 503, data)
        parsed = json.loads(data)
        self.assertEqual(parsed["error"]["code"], "storage_unavailable")
        self.assertNotIn(b"__RAW_STORAGE_IO__", data)
        self.assertNotIn(b"/private/tmp/storage", data)
        self._assert_security_headers(headers)

    def test_p4a_ext_syntax_not_bundle_negatives(self) -> None:
        before = self._counts()
        with _query_only_gate() as records:
            nonbundle = b'{"payloadType":"application/vnd.in-toto+json"}'
            info = self._external_fixture(
                "ev-nonbundle", statement=nonbundle, bundle=nonbundle)
            status, _, parsed, data = self._get_json("ev-nonbundle")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_bundle_invalid")
            # syntax-level validation accepts non-bundle bytes (separation)
            syntax_request = {
                "protocolVersion": "1",
                "requestId": "syntax-only",
                "kind": "external-bundle",
                "object": {
                    "mediaType": BUNDLE_MEDIA_TYPE,
                    "encoding": "base64",
                    "bytes": base64.b64encode(nonbundle).decode("ascii"),
                    "sha256": _sha256(nonbundle),
                    "sizeBytes": len(nonbundle),
                },
                "statement": {
                    "sha256": pev.sha256_hex(b"statement"),
                    "predicateType": CDX,
                },
                "subject": {
                    "repositoryUri": REPOSITORY,
                    "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
                },
            }
            verified, _ = pev.validate_request(syntax_request)
            self.assertEqual(verified.kind, "external-bundle")

            def variant(statement, bundle):
                return statement, bundle

            base_statement = _statement_bytes(nonce="syntax-base")
            base_bundle = _bundle_bytes(base_statement)
            cases = []
            cases.append(("invalid-utf8", b"\xff\xfe", b"{}"))
            cases.append(("not-json", base_statement, b"not json"))
            cases.append(("json-array", base_statement, b"[]"))
            cases.append(("media-type", base_statement, _bundle_bytes(
                base_statement, media_type="application/json")))
            cases.append(("missing-dsse", base_statement,
                          json.dumps({"mediaType": BUNDLE_MEDIA_TYPE}).encode()))
            cases.append(("dsse-not-object", base_statement,
                          json.dumps({"mediaType": BUNDLE_MEDIA_TYPE,
                                      "dsseEnvelope": []}).encode()))
            cases.append(("payload-type", base_statement, _bundle_bytes(
                base_statement, payload_type="application/json")))
            cases.append(("payload-empty", base_statement,
                          _bundle_bytes(b"")))
            cases.append(("payload-invalid-b64", base_statement,
                          json.dumps({"mediaType": BUNDLE_MEDIA_TYPE,
                                      "dsseEnvelope": {
                                          "payloadType": "application/vnd.in-toto+json",
                                          "payload": "!!!notbase64",
                                          "signatures": [{"sig": "c2ln"}]}}).encode()))
            cases.append(("signatures-empty", base_statement, _bundle_bytes(
                base_statement, signatures=[])))
            cases.append(("signatures-missing", base_statement,
                          json.dumps({"mediaType": BUNDLE_MEDIA_TYPE,
                                      "dsseEnvelope": {
                                          "payloadType": "application/vnd.in-toto+json",
                                          "payload": base64.b64encode(
                                              base_statement).decode()}}).encode()))
            cases.append(("sig-invalid-b64", base_statement, _bundle_bytes(
                base_statement, signatures=[{"sig": "!!!bad"}])))
            cases.append(("sig-empty", base_statement, _bundle_bytes(
                base_statement, signatures=[{"sig": ""}])))
            cases.append(("sig-missing", base_statement, _bundle_bytes(
                base_statement, signatures=[{"keyid": "k"}])))
            cases.append(("sig-not-object", base_statement, _bundle_bytes(
                base_statement, signatures=["sig"])))
            cases.append(("keyid-not-string", base_statement, _bundle_bytes(
                base_statement, signatures=[{"sig": "c2ln", "keyid": 5}])))
            for index, (name, statement, bundle) in enumerate(cases):
                with self.subTest(name=name):
                    evidence_id = f"ev-struct-{index}"
                    row_statement = _statement_bytes(
                        nonce=f"struct-row-{index}")
                    self._external_fixture(
                        evidence_id, nonce=f"struct-{index}",
                        statement=row_statement, bundle=bundle)
                    status, _, parsed, data = self._get_json(evidence_id)
                    self.assertEqual(status, 200, data)
                    self._assert_false(parsed, "evidence_bundle_invalid")
                    self.assertNotIn(b"bytes", data)
                    self.assertNotIn(b"request", data)
        self.assertEqual(records and all(
            r.get("after") == r["before"] for r in records), True)
        self.assertEqual(self._counts()[0], before[0])
        self.assertEqual(self._counts()[2], before[2])

    def test_p4a_ext_payload_binding_negatives(self) -> None:
        before = self._counts()
        with _query_only_gate():
            # predicate mismatch with consistent SHAs in the row
            pred_stmt = _statement_bytes(predicate=VULN, nonce="pred-mismatch")
            pred_bundle = _bundle_bytes(pred_stmt)
            self._insert_evidence(
                "ev-pred-neg", predicate=CDX, statement=pred_stmt,
                envelope=pred_bundle)
            status, _, parsed, _ = self._get_json("ev-pred-neg")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_payload_predicate_mismatch")

            # subject name mismatch with consistent SHAs
            sub_stmt = _statement_bytes(
                predicate=CDX, subject_name="h/team/other", nonce="subj-neg")
            self._insert_evidence(
                "ev-subj-neg", predicate=CDX, statement=sub_stmt,
                envelope=_bundle_bytes(sub_stmt))
            status, _, parsed, _ = self._get_json("ev-subj-neg")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_payload_subject_mismatch")

            # subject digest mismatch
            dig_stmt = _statement_bytes(
                predicate=CDX, subject_digest="b" * 64, nonce="dig-neg")
            self._insert_evidence(
                "ev-dig-neg", predicate=CDX, statement=dig_stmt,
                envelope=_bundle_bytes(dig_stmt))
            status, _, parsed, _ = self._get_json("ev-dig-neg")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_payload_subject_mismatch")

            # same-name conflicting digests
            conflict_entries = [
                {"name": REPOSITORY[len("oci://"):],
                 "digest": {"sha256": ARTIFACT_DIGEST_HEX}},
                {"name": REPOSITORY[len("oci://"):],
                 "digest": {"sha256": "b" * 64}},
            ]
            conflict_stmt = _statement_bytes(
                predicate=CDX, subject_entries=conflict_entries,
                nonce="conflict")
            self._insert_evidence(
                "ev-conflict", predicate=CDX, statement=conflict_stmt,
                envelope=_bundle_bytes(conflict_stmt))
            status, _, parsed, _ = self._get_json("ev-conflict")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_payload_subject_mismatch")

            # malformed additional subject item
            malformed_entries = [
                {"name": REPOSITORY[len("oci://"):],
                 "digest": {"sha256": ARTIFACT_DIGEST_HEX}},
                {"name": 5, "digest": {"sha256": "c" * 64}},
            ]
            mal_stmt = _statement_bytes(
                predicate=CDX, subject_entries=malformed_entries,
                nonce="malformed-subject")
            self._insert_evidence(
                "ev-mal-subject", predicate=CDX, statement=mal_stmt,
                envelope=_bundle_bytes(mal_stmt))
            status, _, parsed, _ = self._get_json("ev-mal-subject")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_payload_subject_mismatch")

            # payload sha mismatch
            sha_stmt = _statement_bytes(predicate=CDX, nonce="payload-sha")
            sha_bundle = _bundle_bytes(sha_stmt)
            self._insert_evidence(
                "ev-stmt-sha", predicate=CDX, statement=sha_stmt,
                envelope=sha_bundle, statement_sha="f" * 64,
                statement_size=len(sha_stmt))
            status, _, parsed, _ = self._get_json("ev-stmt-sha")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_statement_mismatch")

            # payload decodes but is not a JSON object (matches statement sha)
            nonjson_payload = b"not-json-object"
            self._insert_evidence(
                "ev-payload-nonjson", predicate=CDX,
                statement=nonjson_payload,
                envelope=_bundle_bytes(nonjson_payload))
            status, _, parsed, _ = self._get_json("ev-payload-nonjson")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_bundle_invalid")

            # evidence subject fields do not match the artifact
            subj_stmt = _statement_bytes(predicate=CDX, nonce="evidence-subj")
            self._insert_evidence(
                "ev-evidence-subject", predicate=CDX, statement=subj_stmt,
                envelope=_bundle_bytes(subj_stmt),
                subject_uri="oci://h/team/other")
            status, _, parsed, _ = self._get_json("ev-evidence-subject")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "subject_mismatch")

            digest_stmt = _statement_bytes(predicate=CDX, nonce="evidence-dig")
            self._insert_evidence(
                "ev-evidence-digest", predicate=CDX, statement=digest_stmt,
                envelope=_bundle_bytes(digest_stmt),
                subject_digest="b" * 64)
            status, _, parsed, _ = self._get_json("ev-evidence-digest")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "subject_mismatch")
        self.assertEqual(self._counts()[0], before[0])
        self.assertEqual(self._counts()[2], before[2])

    def test_p4a_external_routing_unsupported_predicates(self) -> None:
        statement = _statement_bytes(
            predicate=MANIFEST_PREDICATE, nonce="manifest-route")
        self._external_fixture(
            "ev-unsupported-route", predicate=MANIFEST_PREDICATE,
            statement=statement, bundle=_bundle_bytes(statement))
        status, _, parsed, _ = self._get_json("ev-unsupported-route")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "unsupported_route")

        custom = "https://example.test/custom"
        custom_stmt = _statement_bytes(predicate=custom, nonce="custom")
        self._external_fixture(
            "ev-unsupported-evidence", predicate=custom,
            statement=custom_stmt, bundle=_bundle_bytes(custom_stmt))
        status, _, parsed, _ = self._get_json("ev-unsupported-evidence")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "unsupported_evidence")

    def test_p4a_external_sizes_16777216_boundary_and_config_decoupling(
            self) -> None:
        raw, statement, statement_sha = _sized_bundle(MAX_OBJECT)
        self.assertLessEqual(len(raw), MAX_OBJECT)
        self.assertEqual(len(raw), MAX_OBJECT)
        info = self._insert_evidence(
            "ev-16mib", statement=statement, envelope=raw)
        self.assertEqual(info["statement_sha"], statement_sha)
        self.config.sync_max_response_bytes = 1 << 20
        before = self._counts()
        status, headers, raw_response = self._get("ev-16mib", timeout=30)
        self.assertEqual(status, 200, raw_response[:200])
        self.assertLessEqual(len(raw_response), MAX_RESPONSE)
        parsed = json.loads(raw_response)
        self.assertTrue(parsed["available"])
        self.assertEqual(
            parsed["request"]["object"]["sizeBytes"], MAX_OBJECT)
        self.assertEqual(
            parsed["request"]["object"]["bytes"],
            base64.b64encode(raw).decode("ascii"))
        self._assert_security_headers(headers)
        self._counts_unchanged(before, self._counts())

        too_big_raw, _, _ = _sized_bundle(MAX_OBJECT + 1)
        self._insert_evidence(
            "ev-16mib-plus-one", statement=_statement_bytes(nonce="over16"),
            envelope=too_big_raw)
        status, _, parsed, data = self._get_json("ev-16mib-plus-one")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "evidence_object_too_large")
        self.assertNotIn(b"bytes", data)


class MaterialManifestTests(_MaterialHarness):
    def _manifest_fixture(
        self, evidence_id: str = "ev-manifest",
        predicate: str = CDX, nonce: str = "manifest",
    ) -> tuple[dict, list[pev.ManifestMember], bytes, dict]:
        member, info = self._crl_member(
            evidence_id, predicate=predicate, nonce=nonce)
        members = self._members()
        raw, manifest_sha, set_digest, predicate_obj = _manifest_bundle(
            members)
        row = self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest)
        return {
            "evidence_id": evidence_id, "member": member, "info": info,
            "members": members, "raw": raw, "manifest_sha": manifest_sha,
            "set_digest": set_digest, "row": row, "predicate": predicate_obj,
        }, members, raw, predicate_obj

    def test_p4a_manifest_success_current_member_exact_request(self) -> None:
        fix, members, raw, predicate_obj = self._manifest_fixture()
        before = self._counts()
        with _query_only_gate() as records:
            status, headers, parsed, data = self._get_json("ev-manifest")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed["available"], parsed)
        self.assertEqual(parsed["kind"], "crl-observation-manifest")
        self.assertEqual(set(parsed), {"available", "kind", "target", "request"})
        self.assertEqual(parsed["target"], {
            "kind": "evidence",
            "artifactId": ARTIFACT_ID,
            "evidenceId": "ev-manifest",
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + fix["info"]["statement_sha"],
        })
        request = parsed["request"]
        self.assertEqual(set(request), {
            "protocolVersion", "requestId", "kind", "object",
            "statement", "subject", "manifest"})
        self.assertEqual(request["kind"], "crl-observation-manifest")
        self.assertEqual(request["object"], {
            "mediaType": BUNDLE_MEDIA_TYPE,
            "sha256": fix["row"]["object_sha"],
            "sizeBytes": len(raw),
        })
        self.assertNotIn("bytes", request["object"])
        self.assertNotIn("encoding", request["object"])
        self.assertEqual(request["statement"],
                         {"predicateType": MANIFEST_PREDICATE})
        self.assertEqual(request["subject"], {
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        })
        self.assertEqual(request["manifest"], {
            "sha256": fix["manifest_sha"],
            "setDigest": fix["set_digest"],
            "setDigestVersion": "v1",
        })
        verified, _ = pev.validate_request(request)
        self.assertEqual(verified.kind, "crl-observation-manifest")
        self.assertNotIn(b"objects://", data)
        self.assertNotIn(
            base64.b64encode(raw).decode("ascii").encode(), data)
        self._assert_security_headers(headers)
        self._counts_unchanged(before, self._counts())
        self.assertTrue(records and all(
            r["query_only"] == 1 and r.get("after") == r["before"]
            for r in records))
        after_get = self._counts()
        post_status, posted = self._post_material(
            parsed, key="material-manifest-key")
        self.assertEqual(post_status, 201, posted)
        self.assertEqual(posted["operationType"], "verify-evidence")
        self.assertTrue(posted["id"].startswith("op-"))
        after_post = self._counts()
        self.assertEqual(after_post[0], after_get[0] + 1)
        self.assertEqual(after_post[1], after_get[1] + 1)
        self.assertEqual(after_post[2], after_get[2])

    def test_p4a_manifest_member_not_current_and_unsupported_routes(self) -> None:
        old_member, _ = self._crl_member(
            "ev-old", nonce="old", last_seen_at="2026-01-01T00:00:00+00:00")
        new_member, _ = self._crl_member(
            "ev-new", nonce="new", last_seen_at="2026-01-02T00:00:00+00:00")
        status, _, parsed, _ = self._get_json("ev-old")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_member_not_current")
        members = self._members()
        self.assertEqual(
            [(m.producer_id, m.predicate_type, m.statement_sha256)
             for m in members],
            [("crl-observation", CDX, new_member.statement_sha256)])
        status, _, parsed, _ = self._get_json("ev-new")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_missing")

        manifest_pred_stmt = _statement_bytes(
            predicate=MANIFEST_PREDICATE, nonce="mp")
        self._external_fixture(
            "ev-mp", predicate=MANIFEST_PREDICATE,
            statement=manifest_pred_stmt,
            bundle=_bundle_bytes(manifest_pred_stmt))
        status, _, parsed, _ = self._get_json("ev-mp")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "unsupported_route")

        custom = "https://example.test/custom"
        custom_stmt = _statement_bytes(predicate=custom, nonce="cust")
        self._external_fixture(
            "ev-custom", predicate=custom, statement=custom_stmt,
            bundle=_bundle_bytes(custom_stmt))
        status, _, parsed, _ = self._get_json("ev-custom")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "unsupported_evidence")

    def test_p4a_manifest_selection_tie_id_desc_and_different_manifest_sha(
            self) -> None:
        member, info = self._crl_member("ev-tie")
        members = self._members()
        raw_a, manifest_a, set_digest, pred_a = _manifest_bundle(
            members, extra_predicate={"variant": "a"})
        raw_b, manifest_b, _, pred_b = _manifest_bundle(
            members, extra_predicate={"variant": "b"})
        self.assertNotEqual(manifest_a, manifest_b)
        sha_a, sha_b = _sha256(raw_a), _sha256(raw_b)
        from crl.shared import stable_id
        id_a = stable_id("smo", f"{ARTIFACT_ID}\x1f{sha_a}")
        id_b = stable_id("smo", f"{ARTIFACT_ID}\x1f{sha_b}")
        row_a = self._insert_manifest_row(
            raw_a, manifest_sha=manifest_a, set_digest=set_digest,
            created_at=TS)
        row_b = self._insert_manifest_row(
            raw_b, manifest_sha=manifest_b, set_digest=set_digest,
            created_at=TS)
        latest_row = row_a if id_a > id_b else row_b
        latest_manifest = manifest_a if id_a > id_b else manifest_b
        status, _, parsed, data = self._get_json("ev-tie")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed["available"], parsed)
        self.assertEqual(parsed["request"]["manifest"]["sha256"],
                         latest_manifest)
        self.assertEqual(parsed["request"]["object"]["sha256"],
                         latest_row["object_sha"])
        self.assertEqual(parsed["request"]["manifest"]["setDigest"],
                         set_digest)

    def test_p4a_manifest_negative_object_missing_too_large_mismatch_no_fallback(
            self) -> None:
        member, info = self._crl_member("ev-obj")
        members = self._members()
        raw, manifest_sha, set_digest, _ = _manifest_bundle(members)

        # wrong subject row only => selection excludes it
        wrong_sha = _sha256(raw + b" ")
        self._conn_execute_no_store(
            raw + b" ", manifest_sha=manifest_sha, set_digest=set_digest,
            subject_uri="oci://h/team/other")
        status, _, parsed, _ = self._get_json("ev-obj")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_missing")

        # missing object file
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        row_missing = self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest,
            store=False, object_sha=_sha256(raw))
        status, _, parsed, _ = self._get_json("ev-obj")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_missing")

        # declared/actual too large
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        big_sha = _sha256(b"manifest-too-big")
        big_path = self.store._object_path(big_sha)
        big_path.parent.mkdir(parents=True, exist_ok=True)
        with open(big_path, "wb") as handle:
            handle.truncate(MAX_MANIFEST + 1)
        self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest,
            store=False, object_sha=big_sha, size_bytes=len(raw))
        status, _, parsed, _ = self._get_json("ev-obj")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_too_large")

        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest,
            store=True, size_bytes=MAX_MANIFEST + 1)
        status, _, parsed, _ = self._get_json("ev-obj")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_too_large")

        # object sha/size mismatch; older valid row must not be used as fallback
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        older_raw, older_manifest, older_set, _ = _manifest_bundle(
            members, extra_predicate={"variant": "older"})
        self._insert_manifest_row(
            older_raw, manifest_sha=older_manifest, set_digest=older_set,
            created_at="2026-01-01T00:00:01+00:00")
        newer_raw, newer_manifest, newer_set, _ = _manifest_bundle(
            members, extra_predicate={"variant": "newer"})
        newer_sha = _sha256(newer_raw)
        self.store.put(newer_raw, newer_sha)
        newer_path = self.store._object_path(newer_sha)
        newer_path.write_bytes(
            bytes([newer_raw[0] ^ 1]) + newer_raw[1:])
        self._insert_manifest_row(
            newer_raw, manifest_sha=newer_manifest, set_digest=newer_set,
            created_at="2026-01-01T00:00:02+00:00", store=False)
        status, _, parsed, data = self._get_json("ev-obj")
        self.assertEqual(status, 200, data)
        self._assert_false(parsed, "manifest_object_mismatch")

        # latest row content invalid; older valid row must not be returned
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        self._insert_manifest_row(
            older_raw, manifest_sha=older_manifest, set_digest=older_set,
            created_at="2026-01-01T00:00:01+00:00")
        bad_raw, bad_manifest, bad_set, _ = _manifest_bundle(
            members, extra_predicate={"variant": "bad-latest"})
        self._insert_manifest_row(
            bad_raw, manifest_sha="f" * 64, set_digest=bad_set,
            created_at="2026-01-01T00:00:02+00:00")
        status, _, parsed, _ = self._get_json("ev-obj")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_content_mismatch")

    def _conn_execute_no_store(
        self, raw: bytes, *, manifest_sha: str, set_digest: str,
        subject_uri: str = REPOSITORY,
    ) -> None:
        data = _sha256(raw)
        pev.insert_signed_manifest_object(
            self.conn, artifact_id=ARTIFACT_ID, subject_uri=subject_uri,
            subject_digest_hex=ARTIFACT_DIGEST_HEX,
            signature_object_sha256=data,
            storage_uri="objects://sha256/" + data,
            size_bytes=len(raw), manifest_sha256=manifest_sha,
            set_digest=set_digest, signer_id="s",
            public_key_sha256="k", created_by_operation="op-scope",
            created_at=TS)
        self.conn.commit()

    def test_p4a_manifest_negative_content_subject_set_digest(self) -> None:
        member, info = self._crl_member("ev-content")
        members = self._members()
        set_digest = pev.compute_set_digest_v1(members)
        base_raw, base_manifest, _, _ = _manifest_bundle(members)

        # wrong predicate type in signed statement
        wrong_pred_raw, wrong_pred_manifest, _, _ = _manifest_bundle(
            members, predicate_type="https://example.test/not-manifest")
        self._insert_manifest_row(
            wrong_pred_raw, manifest_sha=wrong_pred_manifest,
            set_digest=set_digest)
        status, _, parsed, _ = self._get_json("ev-content")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_content_mismatch")

        # row manifest sha differs from derived
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        self._insert_manifest_row(
            base_raw, manifest_sha="e" * 64, set_digest=set_digest)
        status, _, parsed, _ = self._get_json("ev-content")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_content_mismatch")

        # derived set digest differs from current member set digest
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        other_members = [
            member,
            pev.ManifestMember("crl-observation", VULN, "b" * 64),
        ]
        other_raw, other_manifest, other_set, _ = _manifest_bundle(
            other_members)
        self.assertNotEqual(other_set, set_digest)
        self._insert_manifest_row(
            other_raw, manifest_sha=other_manifest, set_digest=set_digest)
        status, _, parsed, _ = self._get_json("ev-content")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_set_digest_not_current")

        # derived subject differs from artifact
        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        bad_subject_raw, bad_subject_manifest, _, _ = _manifest_bundle(
            members, subject_name="h/team/other")
        self._insert_manifest_row(
            bad_subject_raw, manifest_sha=bad_subject_manifest,
            set_digest=set_digest)
        status, _, parsed, _ = self._get_json("ev-content")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_subject_mismatch")

    def test_p4a_manifest_oracle_row_mismatch_independent_check(self) -> None:
        fix, members, raw, _ = self._manifest_fixture(
            "ev-oracle", nonce="oracle")
        from crl import per_evidence_verification as pev_mod
        real_select = pev_mod.select_signed_manifest_object

        def _mutated(field, value):
            def _select(*args, **kwargs):
                row = real_select(*args, **kwargs)
                if row is None:
                    return None
                copied = dict(row)
                copied[field] = value
                return copied
            return _select

        for field, value in (
                ("id", "smo-different"),
                ("signature_object_sha256", "0" * 64),
                ("size_bytes", len(raw) + 1),
                ("manifest_sha256", "1" * 64),
                ("set_digest", "2" * 64),
                ("set_digest_version", "v2"),
                ("artifact_id", "art-other"),
                ("subject_uri", "oci://h/team/other"),
                ("subject_digest_hex", "3" * 64),
        ):
            with self.subTest(field=field):
                with mock.patch.object(
                        pev_mod, "select_signed_manifest_object",
                        _mutated(field, value)):
                    status, _, parsed, data = self._get_json("ev-oracle")
                self.assertEqual(status, 200, data)
                self._assert_false(parsed, "manifest_object_mismatch")

        with mock.patch.object(
                pev_mod, "select_signed_manifest_object",
                return_value=None):
            status, _, parsed, data = self._get_json("ev-oracle")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_mismatch")

    def test_p4a_manifest_drift_snapshot_single_read_transaction(self) -> None:
        fix, members, raw0, _ = self._manifest_fixture(
            "ev-snap", nonce="snap")
        # move R0 earlier so R1 inserted during request is newer
        self.conn.execute(
            "UPDATE signed_manifest_objects SET created_at = ?",
            ("2026-01-01T00:00:01+00:00",))
        self.conn.commit()
        raw1, manifest1, set1, _ = _manifest_bundle(
            members, extra_predicate={"variant": "during-request"})
        from crl import per_evidence_verification as pev_mod
        real_select = pev_mod.select_signed_manifest_object
        inserted: list[dict] = []

        def _drift_select(conn, artifact_id, **kwargs):
            if not inserted:
                self.store.put(raw1, _sha256(raw1))
                pev.insert_signed_manifest_object(
                    self.conn, artifact_id=ARTIFACT_ID,
                    subject_uri=REPOSITORY,
                    subject_digest_hex=ARTIFACT_DIGEST_HEX,
                    signature_object_sha256=_sha256(raw1),
                    storage_uri="objects://sha256/" + _sha256(raw1),
                    size_bytes=len(raw1), manifest_sha256=manifest1,
                    set_digest=set1, signer_id="s",
                    public_key_sha256="k",
                    created_by_operation="op-scope",
                    created_at="2026-01-01T00:00:03+00:00")
                self.conn.commit()
                inserted.append({"raw": raw1, "manifest_sha": manifest1})
            return real_select(conn, artifact_id, **kwargs)

        with mock.patch.object(
                pev_mod, "select_signed_manifest_object", _drift_select):
            status, _, parsed_first, data = self._get_json("ev-snap")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed_first["available"], parsed_first)
        self.assertEqual(parsed_first["request"]["manifest"]["sha256"],
                         fix["manifest_sha"])
        self.assertEqual(len(inserted), 1)
        status, _, parsed_second, data = self._get_json("ev-snap")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed_second["available"], parsed_second)
        self.assertEqual(parsed_second["request"]["manifest"]["sha256"],
                         manifest1)

    def test_p4a_manifest_8mib_boundary_and_plus_one_too_large(self) -> None:
        member, info = self._crl_member("ev-8mib")
        members = self._members()
        raw, manifest_sha, set_digest = _sized_manifest_bundle(
            members, MAX_MANIFEST)
        row = self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest)
        before = self._counts()
        status, _, parsed, data = self._get_json("ev-8mib", timeout=30)
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed["available"], parsed)
        self.assertEqual(parsed["request"]["object"]["sizeBytes"],
                         MAX_MANIFEST)
        self.assertEqual(parsed["request"]["manifest"]["sha256"],
                         manifest_sha)
        self._counts_unchanged(before, self._counts())

        self.conn.execute("DELETE FROM signed_manifest_objects")
        self.conn.commit()
        big_sha = _sha256(b"manifest-8mib-plus-one")
        big_path = self.store._object_path(big_sha)
        big_path.parent.mkdir(parents=True, exist_ok=True)
        with open(big_path, "wb") as handle:
            handle.truncate(MAX_MANIFEST + 1)
        self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest,
            store=False, object_sha=big_sha, size_bytes=MAX_MANIFEST + 1)
        status, _, parsed, data = self._get_json("ev-8mib")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "manifest_object_too_large")


class MaterialActiveTests(_MaterialHarness):
    def _verify_request_for_evidence(
        self, statement_sha: str, *,
        repository_uri: str = REPOSITORY,
        artifact_digest: str = ARTIFACT_DIGEST_HEX,
    ) -> dict:
        raw = _bundle_bytes(_statement_bytes(nonce="active-req"))
        return {
            "protocolVersion": "1",
            "requestId": "active-req",
            "kind": "external-bundle",
            "object": {
                "mediaType": BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(raw).decode("ascii"),
                "sha256": _sha256(raw),
                "sizeBytes": len(raw),
            },
            "statement": {"sha256": statement_sha, "predicateType": CDX},
            "subject": {
                "repositoryUri": repository_uri,
                "digest": "sha256:" + artifact_digest,
            },
        }

    def _create_active_op(
        self, operation_evidence_id: str, statement_sha: str, *,
        key: str, basis: dict | None = None, status: str = "queued",
        artifact_id: str = ARTIFACT_ID, repository_uri: str = REPOSITORY,
        artifact_digest: str = ARTIFACT_DIGEST_HEX,
    ) -> str:
        from crl.operations.queue import create_operation
        request = self._verify_request_for_evidence(
            statement_sha, repository_uri=repository_uri,
            artifact_digest=artifact_digest)
        pev.validate_request(request)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            result = create_operation(
                self.conn, operation_type="verify-evidence",
                target={
                    "kind": "evidence", "artifactId": artifact_id,
                    "evidenceId": operation_evidence_id,
                    "repositoryUri": repository_uri,
                    "digest": "sha256:" + statement_sha,
                },
                requested_by="fixture", idempotency_key=key,
                ops_config={}, verification_request=request,
                expected_basis=basis or BASIS_JSON)
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        operation_id = result["operation"]["id"]
        if status == "running":
            self.conn.execute(
                "UPDATE operations SET status = 'running' WHERE id = ?",
                (operation_id,))
            self.conn.commit()
        return operation_id

    def test_p4a_active_other_target_basis_independent_and_reverse(
            self) -> None:
        info_x = self._external_fixture("ev-x", nonce="x")
        info_y = self._external_fixture("ev-y", nonce="y")
        op_id = self._create_active_op(
            "ev-y", info_y["statement_sha"], key="active-y",
            basis={"precisePolicyDigest": "other-p", "signerId": "other-s",
                   "publicKeySha256": "other-k", "trustAnchorDigest": "other-a"})

        read_calls: list[str] = []
        real_read = getattr(ObjectStore, "read_bounded", None)

        def _spy(store_self, digest, **kwargs):
            read_calls.append(digest)
            if real_read is None:
                raise AssertionError("read_bounded missing")
            return real_read(store_self, digest, **kwargs)

        with mock.patch.object(
                ObjectStore, "read_bounded", _spy, create=True):
            status, _, parsed_x, data_x = self._get_json("ev-x")
            self.assertEqual(status, 200, data_x)
            self.assertTrue(parsed_x["available"], parsed_x)
            status, _, parsed_y, data_y = self._get_json("ev-y")
            self.assertEqual(status, 200, data_y)
            self._assert_false(parsed_y, "operation_active")
        self.assertNotIn(info_y["envelope_sha"], read_calls)

        # running still blocks
        self.conn.execute(
            "UPDATE operations SET status = 'running' WHERE id = ?", (op_id,))
        self.conn.commit()
        status, _, parsed_y, _ = self._get_json("ev-y")
        self.assertEqual(status, 200)
        self._assert_false(parsed_y, "operation_active")

        # terminal state does not block
        self.conn.execute(
            "UPDATE operations SET status = 'succeeded' WHERE id = ?",
            (op_id,))
        self.conn.commit()
        status, _, parsed_y, data_y = self._get_json("ev-y")
        self.assertEqual(status, 200, data_y)
        self.assertTrue(parsed_y["available"], parsed_y)

        # reverse: active points to ev-x, ev-y available, ev-x active
        op_x = self._create_active_op(
            "ev-x", info_x["statement_sha"], key="active-x")
        status, _, parsed_y, data_y = self._get_json("ev-y")
        self.assertEqual(status, 200, data_y)
        self.assertTrue(parsed_y["available"], parsed_y)
        status, _, parsed_x, _ = self._get_json("ev-x")
        self.assertEqual(status, 200)
        self._assert_false(parsed_x, "operation_active")
        self.assertTrue(op_x.startswith("op-"))

        # another artifact's active operation does not block
        other_repo = "oci://h/team/other"
        other_artifact = "art-" + "4" * 64
        other_digest = "c" * 64
        self._insert_artifact(other_artifact, other_repo, other_digest)
        self.conn.commit()
        self._seed_scope_row(other_repo)
        other_info = self._external_fixture(
            "ev-other", artifact_id=other_artifact,
            repository_uri=other_repo, artifact_digest=other_digest,
            nonce="other")
        self.conn.execute(
            "UPDATE operations SET status = 'succeeded' WHERE id = ?",
            (op_x,))
        self.conn.commit()
        self._create_active_op(
            "ev-other", other_info["statement_sha"], key="active-other",
            artifact_id=other_artifact, repository_uri=other_repo,
            artifact_digest=other_digest)
        status, _, parsed_x, data_x = self._get_json("ev-x")
        self.assertEqual(status, 200, data_x)
        self.assertTrue(parsed_x["available"], parsed_x)

    def test_p4a_active_check_precedes_object_read_and_after_scope(self) -> None:
        info = self._external_fixture("ev-act")
        self._create_active_op("ev-act", info["statement_sha"], key="act-key")
        object_calls: list[str] = []

        def _no_obj(*_args, **_kwargs):
            object_calls.append("read")
            raise AssertionError("object read while operation active")

        with mock.patch.object(
                ObjectStore, "get", _no_obj), \
                mock.patch.object(
                    ObjectStore, "read_bounded", _no_obj, create=True):
            status, _, parsed, _ = self._get_json("ev-act")
        self.assertEqual(status, 200)
        self._assert_false(parsed, "operation_active")
        self.assertEqual(object_calls, [])

        # out of scope still wins over active
        out_repo = "oci://h/team/outactive"
        out_artifact = "art-" + "5" * 64
        out_digest = "d" * 64
        self._insert_artifact(out_artifact, out_repo, out_digest)
        self.conn.commit()
        self._external_fixture(
            "ev-out-active", artifact_id=out_artifact,
            repository_uri=out_repo, artifact_digest=out_digest,
            nonce="outactive")
        status, _, parsed, _ = self._get_json("ev-out-active")
        self.assertEqual(status, 403)
        self.assertEqual(parsed["error"]["code"], "target_not_allowed")


class MaterialResourceAndZeroSideEffectTests(_MaterialHarness):
    def test_p4a_wrapper_over_limit_small_false_pre_header(self) -> None:
        info = self._external_fixture("ev-wrapper")
        real_json_bytes = api._json_bytes
        injected = b'{"available":true,"request":{"bytes":"' + (
            b"A" * (MAX_RESPONSE + 1)) + b'"}}'

        def _oversized(obj):
            if isinstance(obj, dict) and obj.get("available") is True:
                return injected
            return real_json_bytes(obj)

        before_db = self._db_snapshot()
        before_obj = self._object_snapshot()
        with mock.patch.object(api, "_json_bytes", _oversized):
            status, headers, data = self._get("ev-wrapper")
        self.assertEqual(status, 200, data[:200])
        parsed = json.loads(data)
        self._assert_false(parsed, "material_response_too_large")
        self.assertLess(len(data), 1024)
        self.assertLess(int(headers.get("Content-Length", "0")), 1024)
        self.assertNotIn(b"AAAA", data)
        self.assertEqual(self._db_snapshot(), before_db)
        self.assertEqual(self._object_snapshot(), before_obj)
        self._assert_security_headers(headers)

    def test_p4a_local_stall_timeout_before_headers_and_release(self) -> None:
        info = self._external_fixture("ev-stall")
        real_read = getattr(ObjectStore, "read_bounded", None)

        def slow_read(store_self, digest, **kwargs):
            time.sleep(0.5)
            if real_read is None:
                raise AssertionError("read_bounded missing")
            return real_read(store_self, digest, **kwargs)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.25, create=True), \
                mock.patch.object(
                    ObjectStore, "read_bounded", slow_read, create=True):
            status, headers, data = self._get("ev-stall", timeout=5)
        self.assertEqual(status, 503, data)
        parsed = json.loads(data)
        self.assertEqual(parsed["error"]["code"], "material_timeout")
        self.assertEqual(set(parsed), {"error"})
        self.assertNotIn(b'"bytes"', data)
        self.assertLess(len(data), 1024)
        self._assert_security_headers(headers)
        # server remains usable after the slow call released
        status, _, health = self._request("GET", "/api/v1/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(health)["status"], "ok")

        # slow serialization crossing deadline also fails closed pre-header
        real_json_bytes = api._json_bytes

        def slow_serialize(obj):
            if isinstance(obj, dict) and obj.get("available") is True:
                time.sleep(0.5)
            return real_json_bytes(obj)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.25, create=True), \
                mock.patch.object(api, "_json_bytes", slow_serialize):
            status, _, data = self._get("ev-stall", timeout=5)
        self.assertEqual(status, 503, data)
        self.assertEqual(
            json.loads(data)["error"]["code"], "material_timeout")
        self.assertNotIn(b'"bytes"', data)

        # slow DB query crossing deadline also fails closed
        real_open = database.open_connection
        state = {"slept": False}

        class _SlowConn:
            def __init__(self, conn):
                self._conn = conn

            def execute(self, *args, **kwargs):
                if not state["slept"]:
                    state["slept"] = True
                    time.sleep(0.5)
                return self._conn.execute(*args, **kwargs)

            def __getattr__(self, name):
                return getattr(self._conn, name)

        @contextlib.contextmanager
        def _slow_open(db_path):
            with real_open(db_path) as conn:
                yield _SlowConn(conn)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.25, create=True), \
                mock.patch.object(
                    database, "open_connection", _slow_open):
            status, _, data = self._get("ev-stall", timeout=5)
        self.assertEqual(status, 503, data)
        self.assertEqual(
            json.loads(data)["error"]["code"], "material_timeout")
        status, _, health = self._request("GET", "/api/v1/healthz")
        self.assertEqual(status, 200)

    def test_p4a_write_stall_and_total_budget_slow_client(self) -> None:
        raw, statement, _ = _sized_bundle(2 * 1024 * 1024)
        info = self._insert_evidence(
            "ev-slow-client", statement=statement, envelope=raw)
        full_body_len = None
        host, port = "127.0.0.1", self.port
        req = (
            f"GET /api/v1/evidence/ev-slow-client/verification-request "
            f"HTTP/1.0\r\nHost: {host}:{port}\r\n"
            f"X-CRL-Admin-Token: {ADMIN_TOKEN}\r\n\r\n").encode()

        def _read_headers_and_partial(sock, max_bytes):
            data = b""
            while b"\r\n\r\n" not in data and len(data) < max_bytes:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            return data

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 5.0, create=True), \
                mock.patch.object(
                    api, "MATERIAL_WRITE_STALL_SECONDS", 0.2, create=True):
            sock = socket.create_connection((host, port), timeout=5)
            sock.sendall(req)
            time.sleep(0.7)
            sock.settimeout(2)
            collected = b""
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    collected += chunk
                    if len(collected) > 2 * 1024 * 1024:
                        break
            except (socket.timeout, ConnectionError, OSError):
                pass
            sock.close()
        self.assertIn(b"HTTP/1.0 200", collected)
        header_end = collected.find(b"\r\n\r\n")
        self.assertGreater(header_end, 0)
        headers_raw = collected[:header_end].decode("latin-1")
        content_length = None
        for line in headers_raw.split("\r\n"):
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
        self.assertIsNotNone(content_length)
        body_bytes = collected[header_end + 4:]
        self.assertLess(len(body_bytes), content_length)
        status, _, health = self._request("GET", "/api/v1/healthz")
        self.assertEqual(status, 200)

        # total budget with continuous progress closes before full response
        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.4, create=True), \
                mock.patch.object(
                    api, "MATERIAL_WRITE_STALL_SECONDS", 2.0, create=True):
            sock = socket.create_connection((host, port), timeout=5)
            try:
                sock.sendall(req)
                start = time.monotonic()
                collected = b""
                sock.settimeout(2)
                while time.monotonic() - start < 1.2:
                    try:
                        chunk = sock.recv(512)
                    except (socket.timeout, ConnectionError, OSError):
                        break
                    if not chunk:
                        break
                    collected += chunk
                    time.sleep(0.02)
                elapsed = time.monotonic() - start
            finally:
                sock.close()
        self.assertLess(elapsed, 1.8)
        header_end = collected.find(b"\r\n\r\n")
        self.assertGreater(header_end, 0)
        headers_raw = collected[:header_end].decode("latin-1")
        content_length = None
        for line in headers_raw.split("\r\n"):
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
        self.assertIsNotNone(content_length)
        body_bytes = collected[header_end + 4:]
        self.assertLess(len(body_bytes), content_length)
        status, _, health = self._request(
            "GET", "/api/v1/healthz", timeout=5)
        self.assertEqual(status, 200)

    def test_p4a_zero_side_effect_all_tables_objects_no_network(self) -> None:
        info_ok = self._external_fixture("ev-zero")
        info_false = self._external_fixture(
            "ev-zero-missing", store_envelope=False)
        member, member_info = self._crl_member("ev-zero-manifest")
        members = self._members()
        raw, manifest_sha, set_digest, _ = _manifest_bundle(members)
        self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest)

        before_db = self._db_snapshot()
        before_obj = self._object_snapshot()
        before_counts = self._counts()
        stdout = io.StringIO()
        stderr = io.StringIO()
        network_guard = mock.Mock(side_effect=AssertionError(
            "outbound network or verifier/signer call attempted"))

        with _query_only_gate() as records, \
                mock.patch(
                    "crl.verifier_client.VerifierClient.verify_evidence",
                    network_guard), \
                mock.patch(
                    "urllib.request.OpenerDirector.open",
                    network_guard), \
                mock.patch(
                    "crl.operations.signer_client.SignerClient.sign_manifest",
                    network_guard), \
                mock.patch.object(
                    ObjectStore, "put", network_guard), \
                mock.patch.object(
                    ObjectStore, "get", network_guard), \
                mock.patch(
                    "crl.collectors.harbor_client.HarborClient._get",
                    network_guard), \
                mock.patch(
                    "urllib.request.urlopen", network_guard), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            status, _, parsed, data = self._get_json("ev-zero")
            self.assertEqual(status, 200, data)
            self.assertTrue(parsed["available"])
            status, _, parsed, data = self._get_json("ev-zero-missing")
            self.assertEqual(status, 200)
            self._assert_false(parsed, "evidence_object_missing")
            status, _, parsed, data = self._get_json("ev-zero-manifest")
            self.assertEqual(status, 200, data)
            self.assertTrue(parsed["available"])
        self.assertEqual(network_guard.call_count, 0)
        self.assertTrue(records)
        for rec in records:
            self.assertEqual(rec["query_only"], 1)
            self.assertEqual(rec.get("after"), rec["before"])
        self.assertEqual(self._db_snapshot(), before_db)
        self.assertEqual(self._object_snapshot(), before_obj)
        self._counts_unchanged(before_counts, self._counts())
        leaked = stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(ADMIN_TOKEN, leaked)
        self.assertNotIn("objects://", leaked)
        self.assertNotIn("etag", leaked.lower())

    def test_p4a_object_store_get_unchanged_and_bounded_helper_additive(
            self) -> None:
        data = b"object-store-additive-check"
        digest = _sha256(data)
        self.store.put(data, digest)
        self.assertEqual(self.store.get(digest), data)
        self.assertIsNone(self.store.get("f" * 64))
        bounded = getattr(self.store, "read_bounded", None)
        self.assertTrue(callable(bounded))
        self.assertEqual(bounded(digest, max_bytes=1024, declared_size=len(data)),
                         data)


class MaterialVerifyBodyLimitTests(_MaterialHarness):
    def test_verify_evidence_post_over_1mib_under_24mib_reaches_create_operation(
            self) -> None:
        raw, statement, _ = _sized_bundle(2_000_000)
        self._insert_evidence("ev-large-body", statement=statement, envelope=raw)
        status, _, material, data = self._get_json("ev-large-body")
        self.assertEqual(status, 200, data[:200])
        self.assertTrue(material["available"])
        body = json.dumps({
            "operationType": "verify-evidence",
            "target": material["target"],
            "request": material["request"],
        }).encode("utf-8")
        self.assertGreater(len(body), self.config.max_body_bytes)
        self.assertLessEqual(len(body), pev.MAX_REQUEST_BYTES)
        before = self._counts()
        post_status, posted = self._post_material(
            material, key="large-verify-body-key")
        self.assertEqual(post_status, 201, posted)
        self.assertEqual(posted["operationType"], "verify-evidence")
        self.assertTrue(posted["id"].startswith("op-"))
        after = self._counts()
        self.assertEqual(after[0], before[0] + 1)
        self.assertEqual(after[1], before[1] + 1)
        self.assertEqual(after[2:], before[2:])

    def test_verify_evidence_post_over_24mib_returns_413_zero_writes(
            self) -> None:
        before_db = self._db_snapshot()
        before_counts = self._counts()
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10)
        try:
            conn.request(
                "POST", "/api/v1/operations", body=b"",
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(pev.MAX_REQUEST_BYTES + 1),
                    "Idempotency-Key": "too-large-body-key",
                    "X-CRL-Admin-Token": ADMIN_TOKEN,
                })
            response = conn.getresponse()
            data = response.read()
            status = response.status
        finally:
            conn.close()
        self.assertEqual(status, 413, data[:200])
        parsed = json.loads(data)
        self.assertEqual(set(parsed), {"error"})
        self.assertEqual(parsed["error"]["code"], "request_too_large")
        self.assertEqual(
            parsed["error"]["message"],
            "request body exceeds the applicable limit")
        self.assertEqual(self._counts(), before_counts)
        self.assertEqual(self._db_snapshot(), before_db)

    def test_other_path_still_uses_1mib_payload_too_large_limit(self) -> None:
        before_db = self._db_snapshot()
        status, headers, data = self._request(
            "GET", "/api/v1/healthz",
            headers={"Content-Length": str(self.config.max_body_bytes + 1)})
        self.assertEqual(status, 413)
        parsed = json.loads(data)
        self.assertEqual(parsed["error"]["code"], "payload_too_large")
        self.assertEqual(
            parsed["error"]["message"],
            f"request body exceeds limit of {self.config.max_body_bytes} bytes")
        self._assert_security_headers(headers)
        self.assertEqual(self._db_snapshot(), before_db)

    def test_non_verify_evidence_operation_keeps_64kib_body_limit(self) -> None:
        before_db = self._db_snapshot()
        before_counts = self._counts()
        payload = json.dumps({
            "operationType": "generate-artifact-sbom",
            "target": {
                "kind": "ociArtifact",
                "artifactId": ARTIFACT_ID,
                "repositoryUri": REPOSITORY,
                "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
            },
            "pad": "x" * 70000,
        }).encode("utf-8")
        self.assertGreater(len(payload), 65536)
        self.assertLess(len(payload), self.config.max_body_bytes)
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10)
        try:
            conn.request(
                "POST", "/api/v1/operations", body=payload,
                headers={
                    "Content-Type": "application/json",
                    "Idempotency-Key": "non-verify-body-key",
                    "X-CRL-Admin-Token": ADMIN_TOKEN,
                })
            response = conn.getresponse()
            data = response.read()
            status = response.status
        finally:
            conn.close()
        self.assertEqual(status, 413, data[:200])
        parsed = json.loads(data)
        self.assertEqual(parsed["error"]["code"], "request_too_large")
        self.assertEqual(
            parsed["error"]["message"],
            "request body exceeds the applicable limit")
        self.assertEqual(self._counts(), before_counts)
        self.assertEqual(self._db_snapshot(), before_db)


class MaterialR2RemediationTests(_MaterialHarness):
    def test_r2_f1_control_char_newline_ids_400_zero_db_object_reads(
            self) -> None:
        calls: list[str] = []

        @contextlib.contextmanager
        def _no_db(_path):
            calls.append("db")
            raise AssertionError("db opened for invalid material id")
            yield

        def _no_obj(*_args, **_kwargs):
            calls.append("object")
            raise AssertionError("object read for invalid material id")

        invalid_paths = [
            "/api/v1/evidence/ev-r%0A/verification-request",
            "/api/v1/evidence/ev%0Dr/verification-request",
            "/api/v1/evidence/ev%00r/verification-request",
            "/api/v1/evidence/%2e%2e%0A/verification-request",
            "/api/v1/evidence/ev%09r/verification-request",
            "/api/v1/evidence/ev%0a/verification-request",
            "/api/v1/evidence/ev%0D/verification-request",
        ]
        with mock.patch.object(
                api.database, "open_connection", _no_db), \
                mock.patch.object(ObjectStore, "get", _no_obj), \
                mock.patch.object(
                    ObjectStore, "read_bounded", _no_obj, create=True):
            for path in invalid_paths:
                with self.subTest(method="GET", path=path):
                    status, headers, data = self._request("GET", path)
                    self.assertEqual(status, 400, data)
                    self.assertEqual(
                        json.loads(data)["error"]["code"], "bad_request")
                    self._assert_security_headers(headers)
                with self.subTest(method="HEAD", path=path):
                    status, headers, data = self._request("HEAD", path)
                    self.assertEqual(status, 400, data)
                    self.assertEqual(data, b"")
                    self._assert_security_headers(headers)
            self.assertEqual(calls, [])

    def test_r2_f2_trailing_slash_not_material_and_existing_routes_kept(
            self) -> None:
        self._external_fixture("ev-r2-slash", nonce="r2-slash")
        status, headers, parsed, data = self._get_json("ev-r2-slash")
        self.assertEqual(status, 200, data)
        self.assertTrue(parsed["available"])

        non_material = [
            "/api/v1/evidence/ev-r2-slash/verification-request/",
            "/api/v1/evidence/ev-r2-slash/verification-request//",
            "/api/v1/evidence/ev-r2-slash/verification-request/?q=1",
        ]
        for path in non_material:
            with self.subTest(method="GET", path=path):
                status, headers, data = self._request("GET", path)
                self.assertEqual(status, 404, data)
                body = json.loads(data)
                self.assertEqual(body["error"]["code"], "not_found")
                self.assertNotIn("available", body)
                self.assertNotIn("request", body)
                self._assert_security_headers(headers)
            with self.subTest(method="HEAD", path=path):
                status, headers, data = self._request("HEAD", path)
                self.assertEqual(status, 404, data)
                self.assertEqual(data, b"")
                self._assert_security_headers(headers)

        status, headers, data = self._request(
            "GET", "/api/v1/evidence/ev-r2-slash/")
        self.assertEqual(status, 200, data)
        detail = json.loads(data)
        self.assertEqual(detail["id"], "ev-r2-slash")
        self.assertIn("perEvidenceVerification", detail)
        status, headers, data = self._request(
            "HEAD", "/api/v1/evidence/ev-r2-slash/")
        self.assertEqual(status, 200)
        self.assertEqual(data, b"")
        status, _, data = self._request(
            "GET", "/api/v1/evidence/")
        self.assertEqual(status, 200)
        self.assertIn("items", json.loads(data))

    def test_r2_production_readonly_gate_rejects_writes_and_busy_timeout(
            self) -> None:
        self._external_fixture("ev-r2-ro", nonce="r2-ro")
        self._external_fixture(
            "ev-r2-ro-missing", nonce="r2-ro-missing",
            store_envelope=False)
        real_members = pev.crl_observation_members
        records: list[dict] = []

        def _spy_members(conn, artifact_id, *, observation_group):
            query_only = conn.execute("PRAGMA query_only").fetchone()[0]
            busy_timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            write_error = None
            try:
                conn.execute("CREATE TABLE r2_probe_write (x)")
            except sqlite3.OperationalError as exc:
                write_error = str(exc)
            records.append({
                "query_only": query_only,
                "busy_timeout": busy_timeout,
                "write_error": write_error,
            })
            return real_members(conn, artifact_id, observation_group=observation_group)

        before_db = self._db_snapshot()
        before_obj = self._object_snapshot()
        with mock.patch.object(
                pev, "crl_observation_members", _spy_members):
            status, _, parsed, data = self._get_json("ev-r2-ro")
            self.assertEqual(status, 200, data)
            self.assertTrue(parsed["available"])
            status, _, parsed, data = self._get_json("ev-r2-ro-missing")
            self.assertEqual(status, 200, data)
            self._assert_false(parsed, "evidence_object_missing")
        self.assertEqual(len(records), 2)
        for rec in records:
            self.assertEqual(rec["query_only"], 1)
            self.assertIsNotNone(rec["write_error"])
            self.assertIn(
                "readonly", rec["write_error"].lower().replace("-", ""))
            self.assertGreater(rec["busy_timeout"], 0)
            self.assertLessEqual(rec["busy_timeout"], 10000)
        self.assertEqual(self._db_snapshot(), before_db)
        self.assertEqual(self._object_snapshot(), before_obj)

        records2: list[dict] = []

        def _spy_members2(conn, artifact_id, *, observation_group):
            query_only = conn.execute("PRAGMA query_only").fetchone()[0]
            busy_timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            records2.append({
                "query_only": query_only,
                "busy_timeout": busy_timeout,
            })
            return real_members(conn, artifact_id, observation_group=observation_group)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.7, create=True), \
                mock.patch.object(
                    pev, "crl_observation_members", _spy_members2):
            status, _, parsed, data = self._get_json("ev-r2-ro")
        self.assertEqual(status, 200, data)
        self.assertEqual(len(records2), 1)
        self.assertEqual(records2[0]["query_only"], 1)
        self.assertGreater(records2[0]["busy_timeout"], 0)
        self.assertLessEqual(records2[0]["busy_timeout"], 700)

    def test_r2_adverse_deep_json_returns_stable_200_false(self) -> None:
        deep_bundle = (b"[" * 3000) + (b"]" * 3000)
        self._external_fixture(
            "ev-r2-deep-bundle", statement=b"{}", bundle=deep_bundle)
        status, headers, parsed, data = self._get_json("ev-r2-deep-bundle")
        self.assertEqual(status, 200, data)
        self._assert_false(parsed, "evidence_bundle_invalid")
        self._assert_security_headers(headers)

        deep_payload = (b"[" * 3000) + (b"]" * 3000)
        deep_payload_bundle = _bundle_bytes(deep_payload)
        self._external_fixture(
            "ev-r2-deep-payload", statement=deep_payload,
            bundle=deep_payload_bundle)
        status, headers, parsed, data = self._get_json("ev-r2-deep-payload")
        self.assertEqual(status, 200, data)
        self._assert_false(parsed, "evidence_bundle_invalid")
        self._assert_security_headers(headers)

        member, info = self._crl_member(
            "ev-r2-deep-manifest", nonce="r2-deep-manifest")
        members = self._members()
        set_digest = pev.compute_set_digest_v1(members)
        manifest_deep_raw = _bundle_bytes(deep_payload)
        self._insert_manifest_row(
            manifest_deep_raw, manifest_sha="e" * 64,
            set_digest=set_digest)
        status, headers, parsed, data = self._get_json(
            "ev-r2-deep-manifest")
        self.assertEqual(status, 200, data)
        self._assert_false(parsed, "manifest_content_mismatch")
        self._assert_security_headers(headers)

    def test_r2_time_gate_progress_interrupt_and_slow_steps_release(
            self) -> None:
        self._external_fixture("ev-r2-long-query", nonce="r2-long")
        real_members = pev.crl_observation_members

        def _long_query(conn, artifact_id, *, observation_group):
            conn.execute(
                "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL "
                "SELECT x + 1 FROM cnt WHERE x < 30000000) "
                "SELECT sum(x) FROM cnt").fetchone()
            return real_members(conn, artifact_id, observation_group=observation_group)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.2, create=True), \
                mock.patch.object(
                    pev, "crl_observation_members", _long_query):
            start = time.monotonic()
            status, headers, parsed, data = self._get_json(
                "ev-r2-long-query", timeout=10)
            elapsed = time.monotonic() - start
        self.assertEqual(status, 503, data)
        self.assertEqual(parsed["error"]["code"], "material_timeout")
        self.assertNotIn(b'"bytes"', data)
        self.assertLess(elapsed, 1.2)
        self._assert_security_headers(headers)
        status, _, health = self._request("GET", "/api/v1/healthz", timeout=5)
        self.assertEqual(status, 200)

        self._external_fixture("ev-r2-slow-validate", nonce="r2-slow-val")
        real_validate = pev.validate_external_bundle_binding

        def _slow_validate(*args, **kwargs):
            time.sleep(0.35)
            return real_validate(*args, **kwargs)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.2, create=True), \
                mock.patch.object(
                    pev, "validate_external_bundle_binding",
                    _slow_validate):
            status, _, parsed, data = self._get_json(
                "ev-r2-slow-validate", timeout=5)
        self.assertEqual(status, 503, data)
        self.assertEqual(parsed["error"]["code"], "material_timeout")
        self.assertNotIn(b'"bytes"', data)

        member, info = self._crl_member(
            "ev-r2-slow-derive", nonce="r2-slow-derive")
        members = self._members()
        raw, manifest_sha, set_digest, _ = _manifest_bundle(members)
        self._insert_manifest_row(
            raw, manifest_sha=manifest_sha, set_digest=set_digest)
        real_derive = pev.derive_manifest_bundle

        def _slow_derive(raw_bytes):
            time.sleep(0.35)
            return real_derive(raw_bytes)

        with mock.patch.object(
                api, "MATERIAL_TOTAL_DEADLINE_SECONDS", 0.2, create=True), \
                mock.patch.object(
                    pev, "derive_manifest_bundle", _slow_derive):
            status, _, parsed, data = self._get_json(
                "ev-r2-slow-derive", timeout=5)
        self.assertEqual(status, 503, data)
        self.assertEqual(parsed["error"]["code"], "material_timeout")
        self.assertNotIn(b'"bytes"', data)
        status, _, health = self._request("GET", "/api/v1/healthz", timeout=5)
        self.assertEqual(status, 200)

    def test_r2_error_body_allows_requestid_and_redacts_raw(self) -> None:
        self._external_fixture("ev-r2-err", nonce="r2-err")

        status, _, _, data = self._get_json("ev-r2-err", token=None)
        self.assertEqual(status, 401)
        body = json.loads(data)
        self.assertEqual(set(body), {"error"})
        self.assertEqual(
            set(body["error"]), {"code", "message", "requestId"})
        self.assertEqual(body["error"]["code"], "admin_token_required")
        self.assertIsInstance(body["error"]["requestId"], str)
        self.assertTrue(1 <= len(body["error"]["requestId"]) <= 128)
        self.assertNotIn(ADMIN_TOKEN, json.dumps(body))

        status, _, data = self._get(
            "ev-r2-err", token=None,
            headers={"X-CRL-Admin-Token": "wrong-r2-token"})
        self.assertEqual(status, 403)
        body = json.loads(data)
        self.assertEqual(
            set(body["error"]), {"code", "message", "requestId"})
        self.assertNotIn("wrong-r2-token", data.decode("utf-8"))

        status, _, _, data = self._get_json("ev-r2-err")
        self.assertEqual(status, 200)
        self.assertNotIn("requestId", json.loads(data))

        @contextlib.contextmanager
        def _db_failure(_path):
            raise RuntimeError(
                "R2_RAW_MARKER /private/tmp/r2-secret-token")
            yield

        with mock.patch.object(
                api.database, "open_connection", _db_failure):
            status, headers, data = self._get("ev-r2-err")
        self.assertEqual(status, 503, data)
        body = json.loads(data)
        self.assertEqual(set(body), {"error"})
        self.assertEqual(
            set(body["error"]), {"code", "message", "requestId"})
        self.assertEqual(body["error"]["code"], "database_unavailable")
        text = data.decode("utf-8")
        self.assertNotIn("R2_RAW_MARKER", text)
        self.assertNotIn("/private/tmp/r2-secret-token", text)
        self.assertNotIn(ADMIN_TOKEN, text)
        self._assert_security_headers(headers)
