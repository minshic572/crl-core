from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path
from unittest import mock

import crl
from crl import database, per_evidence_verification as pev
from crl.object_store import ObjectStore

ARTIFACT_ID = "art-" + "a" * 64
OTHER_ARTIFACT_ID = "art-" + "b" * 64
REPOSITORY = "oci://registry.example.test/team/artifact-assessments"
OTHER_REPOSITORY = "oci://registry.example.test/team/other-artifacts"
DIGEST_HEX = "0011223344556677001122334455667700112233445566770011223344556677"
DIGEST = "sha256:" + DIGEST_HEX
EVALUATED_AT = "2026-12-20T12:00:00.000Z"
PRODUCER = "crl-observation"
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
BASIS = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
CANARY = "CANARY_SECRET_AUTHORIZATION_TOKEN"

def _evidence_bytes(
    evidence_id: str,
    predicate: str,
    producer: str,
    observed_at: str,
    repository: str,
) -> tuple[bytes, bytes]:
    statement = json.dumps({
        "predicateType": predicate,
        "subject": [{
            "name": repository[len("oci://"):],
            "digest": {"sha256": DIGEST_HEX},
        }],
        "predicate": {
            "evidenceId": evidence_id,
            "producerId": producer,
            "observedAt": observed_at,
        },
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope = json.dumps({
        "mediaType": pev.BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {
            "payload": base64.b64encode(statement).decode("ascii")},
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return statement, envelope

def _seed_evidence(
    conn: sqlite3.Connection,
    store: ObjectStore,
    evidence_id: str,
    *,
    predicate: str,
    observed_at: str,
    producer: str = PRODUCER,
    discovery: str = "crl_observation",
    artifact_id: str = ARTIFACT_ID,
    repository: str = REPOSITORY,
) -> tuple[str, str]:
    statement, envelope = _evidence_bytes(
        evidence_id, predicate, producer, observed_at, repository)
    statement_sha = hashlib.sha256(statement).hexdigest()
    envelope_sha = hashlib.sha256(envelope).hexdigest()
    store.put(statement, statement_sha)
    store.put(envelope, envelope_sha)
    statement_uri = "objects://sha256/" + statement_sha
    envelope_uri = "objects://sha256/" + envelope_sha
    conn.execute(
        "INSERT INTO evidence_records (id, artifact_id, application_id, "
        "subject_kind, subject_uri, subject_digest_algorithm, "
        "subject_digest_hex, predicate_type, producer_id, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, "
        "summary_json) VALUES (?, ?, 'app', 'ociArtifact', ?, 'sha256', ?, "
        "?, ?, ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?, "
        "'discovered_unverified', '{}')",
        (evidence_id, artifact_id, repository, DIGEST_HEX, predicate,
         producer, discovery, envelope_sha, len(envelope), envelope_uri,
         statement_sha, len(statement), statement_uri, observed_at,
         observed_at))
    return statement_sha, envelope_sha

def _member(statement_sha: str, predicate: str) -> pev.ManifestMember:
    return pev.ManifestMember(PRODUCER, predicate, statement_sha)

def _bundle(members: list[pev.ManifestMember]) -> tuple[bytes, str, str]:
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
        "predicateType": pev.MANIFEST_PREDICATE,
        "subject": [{
            "name": REPOSITORY[len("oci://"):],
            "digest": {"sha256": DIGEST_HEX},
        }],
        "predicate": predicate,
    }
    payload = json.dumps(
        statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    raw = json.dumps({
        "mediaType": pev.BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {"payload": base64.b64encode(payload).decode("ascii")},
    }).encode("utf-8")
    manifest_sha = pev.compute_manifest_sha256(predicate)
    set_digest = pev.compute_set_digest_v1(members)
    return raw, manifest_sha, set_digest

def _request_body(
    raw: bytes, manifest_sha: str, set_digest: str, request_id: str,
) -> dict:
    object_sha = hashlib.sha256(raw).hexdigest()
    return {
        "protocolVersion": "1",
        "requestId": request_id,
        "kind": pev.MANIFEST_KIND,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "sha256": object_sha,
            "sizeBytes": len(raw),
        },
        "statement": {"predicateType": pev.MANIFEST_PREDICATE},
        "subject": {
            "repositoryUri": REPOSITORY,
            "digest": DIGEST,
        },
        "manifest": {
            "sha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        },
    }

def _metadata(
    raw: bytes, manifest_sha: str, set_digest: str, request_id: str,
) -> dict:
    verified, _raw = pev.validate_request(
        _request_body(raw, manifest_sha, set_digest, request_id))
    return pev.manifest_request_metadata(verified)

def _insert_verify_operation(
    conn: sqlite3.Connection,
    operation_id: str,
    evidence_id: str,
    statement_sha: str,
    metadata: dict,
    set_digest: str,
    *,
    created_at: str,
    finished_at: str,
    status: str = "succeeded",
    result_manifest: str = "verified",
) -> None:
    request = {
        "operationType": "verify-evidence",
        "target": {
            "kind": "evidence",
            "artifactId": ARTIFACT_ID,
            "evidenceId": evidence_id,
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + statement_sha,
        },
        "verificationRequest": metadata,
        "expectedBasis": BASIS,
        "manifestVerificationSnapshot": {
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        },
    }
    result_json = (
        json.dumps({"manifestStatus": result_manifest}, sort_keys=True)
        if result_manifest is not None else None)
    started = created_at if status != "queued" else None
    finished = finished_at if status in {"succeeded", "failed", "rejected"} else None
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, attempt_count, worker_id, lease_token, "
        "lease_expires_at, created_at, queued_at, started_at, finished_at, "
        "updated_at, result_json) VALUES (?, 'verify-evidence', 'evidence', "
        "?, ?, ?, ?, 'test', ?, ?, 1, 'test-worker', NULL, NULL, ?, ?, ?, ?, "
        "?, ?)",
        (operation_id, REPOSITORY, "sha256:" + statement_sha, ARTIFACT_ID,
         json.dumps(request, sort_keys=True), "key-" + operation_id, status,
         created_at, created_at, started, finished, finished_at, result_json))

def _insert_signed_object(
    conn: sqlite3.Connection,
    store: ObjectStore,
    raw: bytes,
    *,
    manifest_sha: str,
    set_digest: str,
    created_by_operation: str,
    created_at: str,
) -> str:
    object_sha = hashlib.sha256(raw).hexdigest()
    store.put(raw, object_sha)
    pev.insert_signed_manifest_object(
        conn, artifact_id=ARTIFACT_ID, subject_uri=REPOSITORY,
        subject_digest_hex=DIGEST_HEX,
        signature_object_sha256=object_sha,
        storage_uri="objects://sha256/" + object_sha,
        size_bytes=len(raw), manifest_sha256=manifest_sha,
        set_digest=set_digest, signer_id=BASIS["signerId"],
        public_key_sha256=BASIS["publicKeySha256"],
        created_by_operation=created_by_operation, created_at=created_at)
    return object_sha

def _insert_record(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    operation_id: str,
    member: pev.ManifestMember,
    object_sha: str,
    manifest_sha: str,
    set_digest: str,
    status: str = "verified",
    verified_at: str | None,
    created_at: str,
) -> None:
    pev.append_verification_record(
        conn, evidence_id=evidence_id, artifact_id=ARTIFACT_ID,
        operation_id=operation_id, attempt_scope="single",
        kind=pev.MANIFEST_KIND, status=status,
        signature_object_sha256=object_sha, manifest_sha256=manifest_sha,
        set_digest=set_digest, set_digest_version="v1",
        member_identity_value=member.identity,
        precise_policy_digest=BASIS["precisePolicyDigest"],
        signer_id=BASIS["signerId"],
        public_key_sha256=BASIS["publicKeySha256"],
        trust_anchor_digest=BASIS["trustAnchorDigest"],
        verified_at=verified_at, created_at=created_at)

@lru_cache(maxsize=1)
def _schema_contract() -> tuple[dict, dict]:
    root = Path(__file__).resolve().parent.parent
    candidates = [
        root / "contracts" / "artifact-assessment",
        root / "contracts",
        root / "docs" / "contracts" / "artifact-assessment",
    ]
    for directory in candidates:
        schema = directory / "detail.schema.json"
        contract = directory / "contract.json"
        if schema.is_file() and contract.is_file():
            return (json.loads(schema.read_text()),
                    json.loads(contract.read_text()))
    for schema in sorted(root.rglob("detail.schema.json")):
        contract = schema.parent / "contract.json"
        if contract.is_file():
            return (json.loads(schema.read_text()),
                    json.loads(contract.read_text()))
    raise AssertionError("B1 schema and contract are required")

def _resolve_ref(root: dict, ref: str) -> dict:
    node: object = root
    for part in ref[2:].split("/"):
        node = node[part]  # type: ignore[index]
    return node  # type: ignore[return-value]

def validate_instance(schema: dict, instance: object) -> list[str]:
    errors: list[str] = []

    def is_type(value: object, kind: str) -> bool:
        if kind == "object":
            return isinstance(value, dict)
        if kind == "array":
            return isinstance(value, list)
        if kind == "string":
            return isinstance(value, str)
        if kind == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if kind == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if kind == "boolean":
            return isinstance(value, bool)
        if kind == "null":
            return value is None
        return True

    def walk(sub: dict, value: object, path: str) -> None:
        if "$ref" in sub:
            walk(_resolve_ref(schema, sub["$ref"]), value, path)
        expected = sub.get("type")
        if expected is not None:
            kinds = expected if isinstance(expected, list) else [expected]
            if not any(is_type(value, kind) for kind in kinds):
                errors.append(f"{path}: wrong type")
                return
        if "enum" in sub and value not in sub["enum"]:
            errors.append(f"{path}: value is not in enum")
        if isinstance(value, str):
            if "minLength" in sub and len(value) < sub["minLength"]:
                errors.append(f"{path}: shorter than minLength")
            if "maxLength" in sub and len(value) > sub["maxLength"]:
                errors.append(f"{path}: longer than maxLength")
            if "pattern" in sub and re.search(sub["pattern"], value) is None:
                errors.append(f"{path}: pattern mismatch")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in sub and value < sub["minimum"]:
                errors.append(f"{path}: below minimum")
            if "maximum" in sub and value > sub["maximum"]:
                errors.append(f"{path}: above maximum")
        if isinstance(value, list):
            if "minItems" in sub and len(value) < sub["minItems"]:
                errors.append(f"{path}: fewer than minItems")
            if "maxItems" in sub and len(value) > sub["maxItems"]:
                errors.append(f"{path}: more than maxItems")
            if isinstance(sub.get("items"), dict):
                for index, item in enumerate(value):
                    walk(sub["items"], item, f"{path}[{index}]")
        if isinstance(value, dict):
            props = sub.get("properties", {})
            for key in sub.get("required", []):
                if key not in value:
                    errors.append(f"{path}.{key}: required")
            additional = sub.get("additionalProperties", True)
            for key, item in value.items():
                if key in props:
                    walk(props[key], item, f"{path}.{key}")
                elif additional is False:
                    errors.append(f"{path}.{key}: additional property")
                elif isinstance(additional, dict):
                    walk(additional, item, f"{path}.{key}")

    walk(schema, instance, "$")
    return errors

def _db_snapshot(path: str) -> str:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return "\n".join(conn.iterdump())
    finally:
        conn.close()

class _StoreProxy:
    def __init__(self, store: object) -> None:
        self._store = store
        self.calls: list[tuple[str, tuple, dict]] = []

    def __getattr__(self, name: str) -> object:
        value = getattr(self._store, name)
        if callable(value) and not name.startswith("_"):
            def wrapped(*args: object, **kwargs: object) -> object:
                self.calls.append((name, args, kwargs))
                return value(*args, **kwargs)
            return wrapped
        return value

def _assess_measured(
    db_path: str,
    store: object,
    *,
    artifact_id: str = ARTIFACT_ID,
    evaluated_at: str = EVALUATED_AT,
    **kwargs: object,
) -> tuple[dict, list[str], list[tuple[str, tuple, dict]]]:
    from crl import assessment
    statements: list[str] = []
    proxy = _StoreProxy(store)
    real_connect = sqlite3.connect

    def connect(*args: object, **kwargs2: object) -> sqlite3.Connection:
        conn = real_connect(*args, **kwargs2)
        conn.set_trace_callback(statements.append)
        return conn

    kwargs.setdefault("basis", BASIS)
    with mock.patch("sqlite3.connect", side_effect=connect):
        result = assessment.assess(
            db_path, proxy, artifact_id, evaluated_at, **kwargs)
    return result, statements, proxy.calls

def _imports_of(path: Path, package: str) -> set[str]:
    tree = ast.parse(path.read_text())
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".")
                if node.level > 1:
                    parts = parts[: -(node.level - 1)]
                base = ".".join(parts + ([node.module] if node.module else []))
            else:
                base = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    found.add(base)
                else:
                    found.add(f"{base}.{alias.name}" if base else alias.name)
    return found

class AssessmentCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.objects_dir = os.path.join(self.tmp.name, "objects")
        self.store = ObjectStore(self.objects_dir)
        self.conn = database.connect(self.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app','2026-12-20T09:00:00+00:00')")
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (ARTIFACT_ID, REPOSITORY, DIGEST_HEX))
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-scope','sync-repository-selection','ociRepository',"
            "?, ?, '{}','test','scope-key','succeeded',"
            "'2026-12-20T09:00:00+00:00','2026-12-20T09:00:00+00:00',"
            "'2026-12-20T09:00:00+00:00')",
            (REPOSITORY, ARTIFACT_ID))
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id, status) "
            "VALUES (?, 'oci.default', 'app', "
            "'2026-12-20T09:00:00+00:00', 'op-scope', 'active')",
            (REPOSITORY,))
        self.conn.commit()

    def _assess(self, artifact_id: str = ARTIFACT_ID,
                evaluated_at: str = EVALUATED_AT, **kwargs: object) -> dict:
        from crl import assessment
        kwargs.setdefault("basis", BASIS)
        return assessment.assess(
            self.db_path, self.store, artifact_id, evaluated_at, **kwargs)

    def _full_current(self) -> dict:
        sbom_sha, sbom_env = _seed_evidence(
            self.conn, self.store, "evd-sbom-0001", predicate=CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        vuln_sha, vuln_env = _seed_evidence(
            self.conn, self.store, "evd-vuln-0001", predicate=VULN,
            observed_at="2026-12-20T10:30:00+00:00")
        sbom = _member(sbom_sha, CDX)
        vuln = _member(sha := vuln_sha, VULN)
        members = [sbom, vuln]
        raw, manifest_sha, set_digest = _bundle([sbom])
        raw_vuln, vuln_manifest, vuln_set = _bundle([vuln])
        meta_sbom = _metadata(raw, manifest_sha, set_digest, "req-1")
        meta_vuln = _metadata(raw_vuln, vuln_manifest, vuln_set, "req-2")
        op_sbom, op_vuln = "att-sbom-0001", "att-vuln-0001"
        _insert_verify_operation(
            self.conn, op_sbom, "evd-sbom-0001", sbom_sha, meta_sbom,
            set_digest, created_at="2026-12-20T10:59:00+00:00",
            finished_at="2026-12-20T11:00:00+00:00")
        _insert_verify_operation(
            self.conn, op_vuln, "evd-vuln-0001", vuln_sha, meta_vuln,
            vuln_set, created_at="2026-12-20T11:04:00+00:00",
            finished_at="2026-12-20T11:05:00+00:00")
        obj_sbom = _insert_signed_object(
            self.conn, self.store, raw, manifest_sha=manifest_sha,
            set_digest=set_digest, created_by_operation=op_sbom,
            created_at="2026-12-20T10:59:00+00:00")
        obj_vuln = _insert_signed_object(
            self.conn, self.store, raw_vuln, manifest_sha=vuln_manifest,
            set_digest=vuln_set, created_by_operation=op_vuln,
            created_at="2026-12-20T11:04:00+00:00")
        _insert_record(
            self.conn, evidence_id="evd-sbom-0001", operation_id=op_sbom,
            member=sbom, object_sha=obj_sbom, manifest_sha=manifest_sha,
            set_digest=set_digest, verified_at="2026-12-20T11:00:00+00:00",
            created_at="2026-12-20T11:00:00+00:00")
        _insert_record(
            self.conn, evidence_id="evd-vuln-0001", operation_id=op_vuln,
            member=vuln, object_sha=obj_vuln, manifest_sha=vuln_manifest,
            set_digest=vuln_set, verified_at="2026-12-20T11:05:00+00:00",
            created_at="2026-12-20T11:05:00+00:00")
        self.conn.commit()
        return {
            "vuln_set": vuln_set, "vuln_manifest": vuln_manifest,
            "members": members, "raw": raw, "raw_vuln": raw_vuln,
            "manifest_sha": manifest_sha, "set_digest": set_digest,
            "sbom_sha": sbom_sha, "vuln_sha": vuln_sha,
            "sbom_env": sbom_env, "vuln_env": vuln_env,
            "obj_sbom": obj_sbom, "obj_vuln": obj_vuln,
            "meta_vuln": meta_vuln,
            "refs": {sbom_sha, sbom_env, vuln_sha, vuln_env,
                     obj_sbom, obj_vuln},
        }

    def _object_path(self, object_sha: str) -> Path:
        root = Path(self.objects_dir)
        for path in root.rglob("*"):
            if path.is_file() and object_sha in path.as_posix():
                return path
        for path in root.rglob("*"):
            if path.is_file() and hashlib.sha256(
                    path.read_bytes()).hexdigest() == object_sha:
                return path
        self.fail("stored object file not found")

    def _assert_b1(self, instance: dict) -> None:
        schema, contract = _schema_contract()
        self.assertEqual(validate_instance(schema, instance), [])
        forbidden = set(contract["forbidden"])

        def check(value: object) -> None:
            if isinstance(value, dict):
                for key, nested in value.items():
                    self.assertNotIn(key, forbidden)
                    check(nested)
            elif isinstance(value, list):
                for nested in value:
                    check(nested)

        check(instance)
        bad = copy.deepcopy(instance)
        bad["projectionBasis"] = {}
        self.assertTrue(validate_instance(schema, bad))

    def _assert_readonly_sql(self, statements: list[str]) -> None:
        write = re.compile(
            r"\b(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|ATTACH|"
            r"DETACH|VACUUM|REINDEX)\b", re.IGNORECASE)
        for statement in statements:
            self.assertIsNone(write.search(statement), statement)

    def _assert_store_reads(self, calls: list[tuple[str, tuple, dict]],
                            allowed: int) -> None:
        self.assertLessEqual(len(calls), allowed)
        mutating = {"put", "write", "delete", "remove", "store", "upload"}
        seen: set[str] = set()
        for name, args, kwargs in calls:
            self.assertNotIn(name.lower(), mutating)
            refs: set[str] = set()
            for value in (*args, *kwargs.values()):
                if isinstance(value, str):
                    refs.update(re.findall(r"[0-9a-f]{64}", value))
            for ref in refs:
                self.assertNotIn(ref, seen)
                seen.add(ref)

    def _assert_error(self, code: str, call) -> None:
        from crl import assessment
        _, contract = _schema_contract()
        with self.assertRaises(Exception) as caught:
            call()
        error = caught.exception
        self.assertIsInstance(error, assessment.AssessmentError)
        self.assertEqual(error.code, code)
        self.assertEqual(str(error), contract["errorMessages"][code])
        self.assertIsNone(error.__cause__)
        for text in (str(error), repr(error), repr(error.args)):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(self.tmp.name, text)

    def test_full_current_success_b1_snapshot_and_budget(self) -> None:
        info = self._full_current()
        before = _db_snapshot(self.db_path)
        result, sql, calls = _assess_measured(self.db_path, self.store)
        after = _db_snapshot(self.db_path)
        self.assertEqual(before, after)
        self._assert_readonly_sql(sql)
        self.assertLessEqual(len(sql), 32)
        self._assert_store_reads(calls, len(info["refs"]))
        self._assert_b1(result)
        self.assertEqual(result["artifactId"], ARTIFACT_ID)
        self.assertEqual(result["repositoryUri"], REPOSITORY)
        self.assertEqual(result["digest"], DIGEST)
        self.assertEqual(result["evaluatedAt"], EVALUATED_AT)
        self.assertEqual(result["scope"], {"status": "active"})
        evidence = result["evidence"]
        self.assertEqual(evidence["verifiedCount"], 2)
        self.assertEqual(evidence["candidateCount"], 2)
        self.assertEqual(evidence["counts"], {
            "verified": 2, "rejected": 0, "execution_error": 0,
            "unknown": 0, "not_covered": 0, "unverified": 0,
        })
        self.assertEqual(evidence["latestObservedAt"],
                         "2026-12-20T10:30:00.000Z")
        self.assertEqual(evidence["latestVerifiedObservedAt"],
                         "2026-12-20T10:30:00.000Z")
        self.assertFalse(evidence["truncated"])
        self.assertEqual([item["predicate"] for item in evidence["items"]],
                         ["sbom", "vuln"])
        expected_evidence = {
            "sbom": ("evd-sbom-0001", "2026-12-20T10:00:00.000Z",
                     "2026-12-20T11:00:00.000Z", "att-sbom-0001"),
            "vuln": ("evd-vuln-0001", "2026-12-20T10:30:00.000Z",
                     "2026-12-20T11:05:00.000Z", "att-vuln-0001"),
        }
        for item in evidence["items"]:
            expected = expected_evidence[item["predicate"]]
            self.assertEqual(item["evidenceId"], expected[0])
            self.assertEqual(item["status"], "verified")
            self.assertEqual(item["source"], "member")
            self.assertEqual(item["observedAt"], expected[1])
            self.assertEqual(item["verifiedAt"], expected[2])
            self.assertEqual(item["attemptId"], expected[3])
        self.assertEqual(result["manifests"]["vuln"], {
            "status": "verified", "currentness": "current", "reason": None,
            "source": "single", "attemptId": "att-vuln-0001",
            "verifiedAt": "2026-12-20T11:05:00.000Z",
        })
        members = result["members"]
        self.assertEqual(members["memberCount"], 2)
        self.assertEqual(members["verifiedCount"], 2)
        self.assertEqual([item["predicate"] for item in members["items"]],
                         ["sbom", "vuln"])
        for item in members["items"]:
            self.assertEqual(item["status"], "verified")
            self.assertEqual(item["attemptId"],
                             expected_evidence[item["predicate"]][3])
            self.assertEqual(item["observedAt"],
                             expected_evidence[item["predicate"]][1])
        observations = result["observations"]
        self.assertTrue(observations["complete"])
        self.assertEqual(observations["items"], [
            {"predicate": "sbom", "status": "available", "reason": None},
            {"predicate": "vuln", "status": "available", "reason": None},
        ])
        gaps = result["gaps"]
        for predicate in ("sbom", "vuln"):
            self.assertEqual(gaps["evidence"][predicate], {
                "status": "verified",
                "counts": {
                    "verified": 1, "rejected": 0, "execution_error": 0,
                    "unknown": 0, "not_covered": 0, "unverified": 0,
                },
                "nonVerifiedRefs": [], "nonVerifiedTruncated": False,
            })
        self.assertEqual(gaps["manifests"]["vuln"], {"status": "verified", "reason": None})
        self.assertEqual(gaps["upstream"],
                         {"status": "not_applicable", "reason": "not_configured"})
        self.assertEqual(gaps["vendor"], {"status": "not_applicable"})
        origins = result["origins"]
        self.assertEqual(origins["status"], "verified")
        self.assertFalse(origins["truncated"])
        self.assertTrue(origins["items"])
        self.assertEqual(origins["groupCount"], len(origins["items"]))
        for group in origins["items"]:
            self.assertEqual(group["status"], "verified")
            self.assertIn("member", group["sourceCategories"])
        self.assertEqual(result["legacy"], {
            "fixedPolicyPresent": False, "batchPresent": False,
            "legacyHistoryOnly": None, "summaryRef": None,
        })
        self.assertEqual(result["actions"], {})
        repeated = self._assess()
        self.assertEqual(
            json.dumps(result, sort_keys=True, separators=(",", ":")),
            json.dumps(repeated, sort_keys=True, separators=(",", ":")))

    def test_basis_unavailable_is_unknown_without_fallback(self) -> None:
        self._full_current()
        result = self._assess(basis=None)
        self._assert_b1(result)
        manifest = result["manifests"]["vuln"]
        self.assertEqual(manifest["status"], "unknown")
        self.assertEqual(manifest["currentness"], "unknown")
        self.assertEqual(manifest["reason"], "basis_unavailable")
        self.assertIsNone(manifest["verifiedAt"])
        self.assertEqual(manifest["attemptId"], "att-vuln-0001")
        self.assertEqual(result["gaps"]["manifests"]["vuln"],
                         {"status": "unknown", "reason": "basis_unavailable"})
        self.assertEqual(result["evidence"]["verifiedCount"], 0)
        self.assertEqual(result["evidence"]["counts"]["unknown"], 2)
        self.assertEqual(result["members"]["verifiedCount"], 0)
        self.assertTrue(all(item["status"] == "unknown"
                            for item in result["members"]["items"]))
        self.assertTrue(result["observations"]["complete"])

    def test_newer_single_missing_or_nonverified_record_does_not_fallback(self) -> None:
        info = self._full_current()
        new_op = "att-vuln-0002"
        _insert_verify_operation(
            self.conn, new_op, "evd-vuln-0001", info["vuln_sha"],
            info["meta_vuln"], info["vuln_set"],
            created_at="2026-12-20T12:00:00+00:00",
            finished_at="2026-12-20T12:00:01+00:00")
        self.conn.commit()
        for with_record in (False, True):
            if with_record:
                _insert_record(
                    self.conn, evidence_id="evd-vuln-0001",
                    operation_id=new_op, member=info["members"][1],
                    object_sha=info["obj_vuln"],
                    manifest_sha=info["vuln_manifest"],
                    set_digest=info["vuln_set"], status="unknown",
                    verified_at=None, created_at="2026-12-20T12:00:02+00:00")
                self.conn.commit()
            result = self._assess()
            self._assert_b1(result)
            manifest = result["manifests"]["vuln"]
            self.assertEqual(manifest["status"], "unknown")
            self.assertEqual(manifest["currentness"], "unknown")
            self.assertEqual(manifest["reason"],
                             "binding_or_projection_unavailable")
            self.assertEqual(manifest["attemptId"], new_op)
            self.assertIsNone(manifest["verifiedAt"])
            self.assertEqual(result["gaps"]["manifests"]["vuln"], {
                "status": "unknown",
                "reason": "binding_or_projection_unavailable",
            })
            member = {i["predicate"]: i for i in result["members"]["items"]}
            self.assertEqual(member["sbom"]["status"], "verified")
            self.assertEqual(member["vuln"]["status"], "unknown")
            self.assertEqual(member["vuln"]["attemptId"], new_op)
            evidence = {i["predicate"]: i for i in result["evidence"]["items"]}
            self.assertEqual(evidence["sbom"]["status"], "verified")
            self.assertEqual(evidence["vuln"]["status"], "unknown")
            self.assertEqual(evidence["vuln"]["attemptId"], new_op)
            self.assertIsNone(evidence["vuln"]["verifiedAt"])

    def test_manifest_object_same_length_replacement_is_unknown_and_isolated(self) -> None:
        info = self._full_current()
        path = self._object_path(info["obj_vuln"])
        raw = info["raw_vuln"]
        self.assertEqual(len(path.read_bytes()), len(raw))
        corrupted = b"[" + raw[1:]
        self.assertEqual(len(corrupted), len(raw))
        path.write_bytes(corrupted)
        result = self._assess()
        self._assert_b1(result)
        self.assertEqual(result["manifests"]["vuln"], {
            "status": "unknown", "currentness": "unknown",
            "reason": "object_mismatch", "source": "single",
            "attemptId": "att-vuln-0001", "verifiedAt": None,
        })
        self.assertEqual(result["gaps"]["manifests"]["vuln"], {
            "status": "invalid", "reason": "object_mismatch"})
        members = {i["predicate"]: i for i in result["members"]["items"]}
        self.assertEqual(members["sbom"]["status"], "verified")
        self.assertEqual(members["vuln"]["status"], "unknown")
        evidence = {i["predicate"]: i for i in result["evidence"]["items"]}
        self.assertEqual(evidence["sbom"]["status"], "verified")
        self.assertEqual(evidence["vuln"]["status"], "unknown")
        self.assertIsNone(evidence["vuln"]["verifiedAt"])
        self.assertEqual(result["evidence"]["latestVerifiedObservedAt"],
                         "2026-12-20T10:00:00.000Z")
        self.assertTrue(result["observations"]["complete"])

    def test_missing_observation_object_only_invalidates_observation(self) -> None:
        info = self._full_current()
        self._object_path(info["vuln_env"]).unlink()
        result = self._assess()
        self._assert_b1(result)
        observations = {i["predicate"]: i
                        for i in result["observations"]["items"]}
        self.assertEqual(observations["sbom"],
                         {"predicate": "sbom", "status": "available",
                          "reason": None})
        self.assertEqual(observations["vuln"],
                         {"predicate": "vuln", "status": "invalid",
                          "reason": "object_missing"})
        self.assertFalse(result["observations"]["complete"])
        self.assertEqual(result["manifests"]["vuln"]["status"], "verified")
        self.assertEqual(result["manifests"]["vuln"]["verifiedAt"],
                         "2026-12-20T11:05:00.000Z")
        self.assertEqual(result["members"]["verifiedCount"], 2)
        self.assertEqual(result["evidence"]["verifiedCount"], 2)

    def test_scope_inactive_not_in_scope_and_cross_repository_isolation(self) -> None:
        self._full_current()
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (OTHER_ARTIFACT_ID, OTHER_REPOSITORY, DIGEST_HEX))
        _seed_evidence(
            self.conn, self.store, "evd-leak-0001", predicate=CDX,
            observed_at="2026-12-20T11:30:00+00:00",
            artifact_id=OTHER_ARTIFACT_ID, repository=OTHER_REPOSITORY)
        self.conn.execute(
            "UPDATE scope_repositories SET status='inactive' "
            "WHERE repository_uri=?", (REPOSITORY,))
        self.conn.commit()
        inactive = self._assess()
        self._assert_b1(inactive)
        self.assertEqual(inactive["scope"], {"status": "inactive"})
        self.assertEqual(inactive["evidence"]["candidateCount"], 2)
        self.assertEqual(inactive["evidence"]["verifiedCount"], 2)
        self.assertEqual(inactive["manifests"]["vuln"]["status"], "verified")
        self.assertEqual(inactive["members"]["verifiedCount"], 2)
        self.conn.execute(
            "DELETE FROM scope_repositories WHERE repository_uri=?",
            (REPOSITORY,))
        self.conn.commit()
        missing = self._assess()
        self._assert_b1(missing)
        self.assertEqual(missing["scope"], {"status": "not_in_scope"})
        self.assertEqual(missing["evidence"]["candidateCount"], 2)
        self.assertEqual(missing["evidence"]["verifiedCount"], 2)
        self.assertEqual(missing["manifests"]["vuln"]["verifiedAt"],
                         "2026-12-20T11:05:00.000Z")
        self.assertEqual(missing["members"]["verifiedCount"], 2)

    def test_time_and_budget_do_not_grow_with_evidence_count(self) -> None:
        info = self._full_current()
        base, sql_base, calls_base = _assess_measured(
            self.db_path, self.store)
        self._assert_store_reads(calls_base, len(info["refs"]))
        for index in range(20):
            _seed_evidence(
                self.conn, self.store, f"evd-extra-{index:02d}",
                predicate=VULN, producer="vendor-ext",
                discovery="oci_referrers",
                observed_at="2026-12-20T13:00:00+00:00")
        self.conn.commit()
        expanded, sql_expanded, calls_expanded = _assess_measured(
            self.db_path, self.store)
        self._assert_b1(base)
        self._assert_b1(expanded)
        self.assertEqual(expanded["evidence"]["candidateCount"], 22)
        self.assertEqual(expanded["evidence"]["verifiedCount"], 2)
        self.assertEqual(expanded["evidence"]["counts"]["verified"], 2)
        self.assertEqual(expanded["evidence"]["counts"]["unverified"], 20)
        self.assertEqual(expanded["evidence"]["latestObservedAt"],
                         "2026-12-20T13:00:00.000Z")
        self.assertEqual(expanded["evidence"]["latestVerifiedObservedAt"],
                         "2026-12-20T10:30:00.000Z")
        self.assertFalse(expanded["evidence"]["truncated"])
        vuln_gap = expanded["gaps"]["evidence"]["vuln"]
        self.assertEqual(vuln_gap["status"], "verified")
        self.assertEqual(vuln_gap["counts"]["verified"], 1)
        self.assertEqual(vuln_gap["counts"]["unverified"], 20)
        self.assertEqual(len(vuln_gap["nonVerifiedRefs"]), 20)
        self.assertEqual(
            set(vuln_gap["nonVerifiedRefs"]),
            {f"evd-extra-{index:02d}" for index in range(20)})
        self.assertFalse(vuln_gap["nonVerifiedTruncated"])
        self.assertEqual(expanded["manifests"]["vuln"]["status"], "verified")
        self.assertEqual(expanded["manifests"]["vuln"]["verifiedAt"],
                         "2026-12-20T11:05:00.000Z")
        self.assertEqual(expanded["members"]["verifiedCount"], 2)
        self.assertEqual(expanded["observations"], base["observations"])
        for statements in (sql_base, sql_expanded):
            self._assert_readonly_sql(statements)
            self.assertLessEqual(len(statements), 32)
        self.assertLessEqual(len(sql_expanded), len(sql_base))
        self._assert_store_reads(calls_expanded, len(info["refs"]))

    def test_errors_have_stable_codes_messages_and_no_secret_or_path(self) -> None:
        from crl import assessment
        self._assert_error(
            "invalid_artifact_id",
            lambda: assessment.assess(
                self.db_path, self.store, CANARY, EVALUATED_AT))
        missing_id = "art-" + "f" * 64
        self._assert_error(
            "artifact_not_found",
            lambda: assessment.assess(
                self.db_path, self.store, missing_id, EVALUATED_AT))
        self._assert_error(
            "invalid_assessment_request",
            lambda: assessment.assess(
                self.db_path, self.store, ARTIFACT_ID, CANARY))
        missing_db = os.path.join(
            self.tmp.name, CANARY + "-db-dir", "missing.db")
        self._assert_error(
            "assessment_unavailable",
            lambda: assessment.assess(
                missing_db, self.store, ARTIFACT_ID, EVALUATED_AT))
        self.assertFalse(Path(missing_db).exists())

    def test_module_layers_are_pure_unidirectional_and_only_exposed_through_http(self) -> None:
        from crl import assessment
        self.assertTrue(callable(assessment.assess))
        self.assertTrue(issubclass(assessment.AssessmentError, Exception))
        package = Path(assessment.__file__).resolve().parent
        self.assertEqual(Path(assessment.__file__).name, "__init__.py")
        owned = ("facts", "state", "aggregate", "b1")
        for name in owned:
            self.assertTrue((package / f"{name}.py").is_file(), name)
        allowed = {
            "facts": set(),
            "state": {"facts"},
            "aggregate": {"facts", "state"},
            "b1": {"facts", "state", "aggregate"},
        }
        io_roots = {"sqlite3", "os", "pathlib", "io", "subprocess",
                    "socket", "http", "urllib", "requests", "shutil",
                    "tempfile"}
        facts_imports = _imports_of(package / "facts.py", "crl.assessment")
        self.assertTrue(any(
            name == "sqlite3" or name.startswith("sqlite3.") or
            name == "crl.database" or name.startswith("crl.database.")
            for name in facts_imports))
        for name in owned:
            imports = _imports_of(
                package / f"{name}.py", "crl.assessment")
            deps = {
                other for other in owned
                for imported in imports
                if imported == f"crl.assessment.{other}" or
                imported.startswith(f"crl.assessment.{other}.")
            }
            self.assertTrue(deps.issubset(allowed[name]), (name, deps))
            if name != "facts":
                for imported in imports:
                    self.assertFalse(
                        any(imported == root or imported.startswith(root + ".")
                            for root in io_roots),
                        (name, imported))
        for path in package.rglob("*.py"):
            imports = _imports_of(path, "crl.assessment")
            for imported in imports:
                for forbidden in ("crl.api", "crl.worker", "tests"):
                    self.assertFalse(
                        imported == forbidden or
                        imported.startswith(forbidden + "."),
                        (path.name, imported))
        root = Path(crl.__file__).resolve().parent
        for path in root.rglob("*.py"):
            if package in path.parents:
                continue
            rel = path.relative_to(root)
            package_name = ".".join(["crl"] + list(rel.parent.parts)) \
                if rel.parent.parts else "crl"
            if package_name == "crl.":
                package_name = "crl"
            imports = {
                name for name in _imports_of(path, package_name)
                if name == "crl.assessment" or name.startswith("crl.assessment.")
            }
            if rel == Path("api.py"):
                expected = {"crl.assessment.http.dispatch"}
            elif rel == Path("evidence_level.py"):
                expected = {"crl.assessment.evidence_level_l3_satisfied"}
            else:
                expected = set()
            self.assertEqual(imports, expected, str(path))

if __name__ == "__main__":
    unittest.main()
