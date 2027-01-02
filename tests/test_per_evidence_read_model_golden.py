from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from crl import database
from crl import per_evidence_verification as pev
from crl.object_store import ObjectStore
from crl.operations.queue import normalize_selection_request
from crl.scope_repositories import record_managed_repositories

REPOSITORY = "oci://h/team/r"
SELECTION_REPOSITORY_PATH = "team/r"
ARTIFACT_DIGEST_HEX = "a" * 64
BASIS = ("p", "s", "k", "a")
BASIS_JSON = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
GOLDEN_PATH = (
    Path(__file__).resolve().parent / "fixtures" /
    "per_evidence_single_golden.json")
PROVENANCE_PATH = (
    Path(__file__).resolve().parent.parent / "docs" /
    "PER-EVIDENCE-READ-MODEL-PROVENANCE.md")
FROZEN_FIELDS_HEADING = "## 7. 冻结字段路径清单"
FROZEN_FIELDS_FENCE = "```text"

SCENARIO_INPUTS: dict[str, dict] = {
    "single_verified": {"basis": BASIS, "limit": 200, "offset": 0},
    "single_pending": {"basis": BASIS, "limit": 200, "offset": 0},
    "single_rejected": {"basis": BASIS, "limit": 200, "offset": 0},
    "single_verified_with_external": {
        "basis": BASIS, "limit": 200, "offset": 0},
    "object_only": {"basis": BASIS, "limit": 200, "offset": 0},
    "empty": {"basis": BASIS, "limit": 200, "offset": 0},
    "single_basis_unavailable": {"basis": None, "limit": 200, "offset": 0},
    "pagination": {"basis": BASIS, "limit": 1, "offset": 0},
}

FIELD_PATHS = frozenset({
    "origins",
    "origins[].originKey",
    "origins[].status",
    "origins[].observedAt",
    "origins[].candidateId",
    "originAggregate",
    "manifests",
    "manifests.sbom",
    "manifests.sbom.status",
    "manifests.sbom.setDigest",
    "manifests.sbom.setDigestVersion",
    "manifests.sbom.signatureObjectSha256",
    "manifests.sbom.currentAttemptId",
    "manifests.sbom.currentAttemptStatus",
    "manifests.sbom.memberCount",
    "manifests.sbom.memberVerifiedCount",
    "manifests.sbom.denominator",
    "manifests.vuln",
    "manifests.vuln.status",
    "manifests.vuln.setDigest",
    "manifests.vuln.setDigestVersion",
    "manifests.vuln.signatureObjectSha256",
    "manifests.vuln.currentAttemptId",
    "manifests.vuln.currentAttemptStatus",
    "manifests.vuln.memberCount",
    "manifests.vuln.memberVerifiedCount",
    "manifests.vuln.denominator",
    "manifests.application",
    "manifests.application.status",
    "manifests.application.setDigest",
    "manifests.application.setDigestVersion",
    "manifests.application.signatureObjectSha256",
    "manifests.application.currentAttemptId",
    "manifests.application.currentAttemptStatus",
    "manifests.application.memberCount",
    "manifests.application.memberVerifiedCount",
    "manifests.application.denominator",
    "members",
    "members.items",
    "members.items[].memberIdentity",
    "members.items[].producerId",
    "members.items[].predicateType",
    "members.items[].statementSha256",
    "members.items[].evidenceId",
    "members.items[].status",
    "members.items[].observedAt",
    "members.items[].setDigest",
    "members.items[].signatureObjectSha256",
    "members.items[].verifiedAt",
    "members.items[].errorCode",
    "members.limit",
    "members.offset",
    "members.total",
    "members.denominator",
    "evidence",
    "evidence.items",
    "evidence.items[].evidenceId",
    "evidence.items[].identity",
    "evidence.items[].subject",
    "evidence.items[].predicateType",
    "evidence.items[].producer",
    "evidence.items[].statementSha256",
    "evidence.items[].status",
    "evidence.items[].observedAt",
    "evidence.items[].verifiedAt",
    "evidence.items[].attemptScope",
    "evidence.items[].kind",
    "evidence.items[].setDigest",
    "evidence.items[].currentAttemptId",
    "evidence.items[].signatureObjectSha256",
    "evidence.items[].precisePolicyDigest",
    "evidence.items[].signerId",
    "evidence.items[].publicKeySha256",
    "evidence.items[].trustAnchorDigest",
    "evidence.items[].errorCode",
    "evidence.basisAvailable",
    "evidence.candidateCount",
    "evidence.verifiedEvidenceCount",
    "evidence.verifiedEvidenceSetDigest",
    "evidence.verifiedEvidenceSetDigestVersion",
    "evidence.manifestVerifiedCount",
    "evidence.manifestMemberVerifiedCount",
    "evidence.manifestMemberCount",
    "latestVerifiedObservedAt",
    "latestObservedAt",
})

REQUIRED_TEST_METHODS = frozenset({
    "test_single_verified",
    "test_single_pending",
    "test_single_rejected",
    "test_single_verified_with_external",
    "test_object_only",
    "test_empty",
    "test_single_basis_unavailable",
    "test_pagination",
    "test_field_inventory_matches_documentation",
    "test_document_field_inventory_removal_control",
    "test_fixture_requests_are_valid_under_production_parsers",
    "test_required_controls_present",
    "test_golden_metadata",
})


def _seed_artifact(conn) -> None:
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind) "
        "VALUES ('art','app',?, 'sha256', ?, 'image')",
        (REPOSITORY, ARTIFACT_DIGEST_HEX))


def _seed_scope(conn) -> None:
    scope_time = "2026-01-01T00:00:00+00:00"
    request = {
        "operationType": "sync-repository-selection",
        "target": {"kind": "ociRepository", "uri": "selection"},
        "request": {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{
                "repository": SELECTION_REPOSITORY_PATH,
                "tags": ["latest"],
                "digests": [],
                "application": "app",
            }],
        },
    }
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, attempt_count, max_attempts, "
        "created_at, queued_at, updated_at) "
        "VALUES ('op-scope','sync-repository-selection','ociRepository',"
        "'selection',NULL,NULL,?,'scope-config-operator','scope-key',"
        "'succeeded',1,1,?,?,?)",
        (json.dumps(request, ensure_ascii=False, sort_keys=True),
         scope_time, scope_time, scope_time))
    record_managed_repositories(
        conn,
        adapter_id="oci.default",
        entries=[(REPOSITORY, "app")],
        source_operation_id="op-scope",
        managed_at=scope_time)


def _evidence_bytes(
    evidence_id: str, predicate: str, producer: str, observed_at: str,
) -> tuple[bytes, bytes]:
    statement = json.dumps({
        "predicateType": predicate,
        "subject": [{
            "name": REPOSITORY[len("oci://"):],
            "digest": {"sha256": ARTIFACT_DIGEST_HEX},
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
    conn, store: ObjectStore, evidence_id: str, *, predicate: str = CDX,
    producer: str = "crl-observation", discovery: str = "crl_observation",
    observed_at: str = "2026-01-01T00:00:00+00:00",
) -> tuple[str, str, bytes]:
    statement, envelope = _evidence_bytes(
        evidence_id, predicate, producer, observed_at)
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
        "summary_json) VALUES (?, 'art', 'app', 'ociArtifact', ?, 'sha256', ?, "
        "?, ?, ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?, "
        "'discovered_unverified', '{}')",
        (evidence_id, REPOSITORY, ARTIFACT_DIGEST_HEX, predicate, producer,
         discovery, envelope_sha, len(envelope), envelope_uri, statement_sha,
         len(statement), statement_uri, observed_at, observed_at))
    return statement_sha, envelope_sha, envelope


def _member(
    statement_sha: str, *, producer: str = "crl-observation",
    predicate: str = CDX,
) -> pev.ManifestMember:
    return pev.ManifestMember(producer, predicate, statement_sha)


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
        "dsseEnvelope": {
            "payload": base64.b64encode(payload).decode("ascii")},
    }).encode()
    return (
        raw,
        pev.compute_manifest_sha256(predicate),
        pev.compute_set_digest_v1(members),
    )


def _insert_object(
    conn, store: ObjectStore, raw: bytes, *,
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


def _insert_record(
    conn, *, evidence_id: str, operation_id: str, kind: str, status: str,
    statement_sha: str, set_digest: str | None = None,
    manifest_sha: str | None = None,
    signature_object_sha256: str | None = None,
    attempt_scope: str = "single",
    member_identity_value: str | None = None,
    verified_at: str | None = None,
    created_at: str = "2026-01-01T00:00:02+00:00",
) -> str:
    return pev.append_verification_record(
        conn, evidence_id=evidence_id, artifact_id="art",
        operation_id=operation_id, attempt_scope=attempt_scope, kind=kind,
        status=status,
        signature_object_sha256=signature_object_sha256 or statement_sha,
        manifest_sha256=manifest_sha, set_digest=set_digest,
        set_digest_version="v1" if set_digest else None,
        member_identity_value=member_identity_value,
        precise_policy_digest=BASIS_JSON["precisePolicyDigest"],
        signer_id=BASIS_JSON["signerId"],
        public_key_sha256=BASIS_JSON["publicKeySha256"],
        trust_anchor_digest=BASIS_JSON["trustAnchorDigest"],
        verified_at=verified_at, created_at=created_at)


def insert_manifest_attempt(
    conn, operation_id: str, *, raw: bytes, manifest_sha: str,
    statement_sha: str, set_digest: str, status: str,
    manifest_status: str | None, artifact_id: str = "art",
    evidence_id: str = "ev-x",
) -> None:
    object_sha = hashlib.sha256(raw).hexdigest()
    body = {
        "protocolVersion": "1",
        "requestId": "req-" + operation_id,
        "kind": pev.MANIFEST_KIND,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "sha256": object_sha,
            "sizeBytes": len(raw),
        },
        "statement": {"predicateType": pev.MANIFEST_PREDICATE},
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
    verified, _raw_request = pev.validate_request(body)
    metadata = pev.manifest_request_metadata(verified)
    request = {
        "operationType": "verify-evidence",
        "target": {
            "kind": "evidence",
            "artifactId": artifact_id,
            "evidenceId": evidence_id,
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + statement_sha,
        },
        "verificationRequest": metadata,
        "expectedBasis": BASIS_JSON,
        "manifestVerificationSnapshot": {
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        },
    }
    created_at = "2026-01-01T00:00:02+00:00"
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, created_at, queued_at, updated_at, "
        "result_json, result_object_sha256, error_code) "
        "VALUES (?, 'verify-evidence', 'evidence', ?, ?, ?, ?, 'test', ?, "
        "?, ?, ?, ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + statement_sha, artifact_id,
         json.dumps(request, ensure_ascii=False, sort_keys=True),
         "key-" + operation_id, status, created_at, created_at, created_at,
         json.dumps({"manifestStatus": manifest_status}) if manifest_status else None,
         object_sha, "verifier_rejected" if manifest_status == "rejected" else None))


def _seed_external_verified(
    conn, store: ObjectStore, evidence_id: str, *,
    observed_at: str = "2026-01-02T00:00:00+00:00",
    created_at: str = "2026-01-01T00:00:03+00:00",
) -> str:
    statement_sha, envelope_sha, envelope = _seed_evidence(
        conn, store, evidence_id, predicate=VULN, producer="vendor-ext",
        discovery="oci_referrers", observed_at=observed_at)
    operation_id = "op-ext-" + evidence_id
    body = {
        "protocolVersion": "1",
        "requestId": "req-" + operation_id,
        "kind": pev.EXTERNAL_BUNDLE_KIND,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(envelope).decode("ascii"),
            "sha256": envelope_sha,
            "sizeBytes": len(envelope),
        },
        "statement": {
            "sha256": statement_sha,
            "predicateType": VULN,
        },
        "subject": {
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        },
    }
    metadata = pev.external_request_metadata(
        pev.validate_external_request(body))
    request = {
        "operationType": "verify-evidence",
        "target": {
            "kind": "evidence",
            "artifactId": "art",
            "evidenceId": evidence_id,
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + statement_sha,
        },
        "verificationRequest": metadata,
        "expectedBasis": BASIS_JSON,
    }
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, created_at, queued_at, updated_at, "
        "result_json) VALUES (?, 'verify-evidence', 'evidence', ?, ?, 'art', "
        "?, 'test', ?, 'succeeded', ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + statement_sha,
         json.dumps(request, ensure_ascii=False, sort_keys=True),
         "key-" + operation_id, created_at, created_at, created_at,
         json.dumps({"status": "verified"}, sort_keys=True)))
    _insert_record(
        conn, evidence_id=evidence_id, operation_id=operation_id,
        kind=pev.EXTERNAL_BUNDLE_KIND, status="verified",
        statement_sha=statement_sha,
        signature_object_sha256=envelope_sha,
        verified_at=created_at, created_at=created_at)
    return operation_id


def _seed_single(conn, store: ObjectStore, outcome: str) -> None:
    statement_sha, _envelope_sha, _envelope = _seed_evidence(
        conn, store, "ev-x")
    member = _member(statement_sha)
    raw, manifest_sha, set_digest = _bundle([member])
    _insert_object(conn, store, raw,
                   manifest_sha=manifest_sha, set_digest=set_digest)
    object_sha = hashlib.sha256(raw).hexdigest()
    operation_id = "op-single-" + outcome
    status = {"verified": "succeeded", "pending": "running", "rejected": "failed"}
    insert_manifest_attempt(
        conn, operation_id, set_digest=set_digest,
        status=status[outcome], manifest_status=None if outcome == "pending" else outcome,
        raw=raw, manifest_sha=manifest_sha, statement_sha=statement_sha)
    if outcome != "verified":
        return
    _insert_record(
        conn, evidence_id="ev-x", operation_id=operation_id,
        kind=pev.MANIFEST_KIND, status="verified",
        statement_sha=member.statement_sha256, set_digest=set_digest,
        manifest_sha=manifest_sha, signature_object_sha256=object_sha,
        attempt_scope="single", member_identity_value=member.identity,
        verified_at="2026-01-01T00:00:02+00:00")


def _seed_object_only(conn, store: ObjectStore) -> None:
    statement_sha, _envelope_sha, _envelope = _seed_evidence(
        conn, store, "ev-x")
    member = _member(statement_sha)
    raw, manifest_sha, set_digest = _bundle([member])
    _insert_object(conn, store, raw,
                   manifest_sha=manifest_sha, set_digest=set_digest)


def _seed_pagination(conn, store: ObjectStore) -> None:
    x_sha, _x_envelope_sha, _x_envelope = _seed_evidence(
        conn, store, "ev-x", predicate=CDX)
    y_sha, _y_envelope_sha, _y_envelope = _seed_evidence(
        conn, store, "ev-y", predicate=VULN)
    x = _member(x_sha, predicate=CDX)
    y = _member(y_sha, predicate=VULN)
    for evidence_id, member in (("ev-x", x), ("ev-y", y)):
        raw, manifest_sha, set_digest = _bundle([member])
        _insert_object(conn, store, raw,
                       manifest_sha=manifest_sha, set_digest=set_digest)
        object_sha = hashlib.sha256(raw).hexdigest()
        operation_id = "op-single-" + evidence_id
        insert_manifest_attempt(
            conn, operation_id, raw=raw, manifest_sha=manifest_sha,
            statement_sha=member.statement_sha256, set_digest=set_digest,
            status="succeeded", manifest_status="verified", evidence_id=evidence_id)
        _insert_record(
            conn, evidence_id=evidence_id,
            operation_id=operation_id, kind=pev.MANIFEST_KIND,
            status="verified", statement_sha=member.statement_sha256,
            set_digest=set_digest, manifest_sha=manifest_sha,
            signature_object_sha256=object_sha, attempt_scope="single",
            member_identity_value=member.identity,
            verified_at="2026-01-01T00:00:02+00:00")


def build_fixture(scenario: str, db_path: str, objects_dir: str) -> ObjectStore:
    if scenario not in SCENARIO_INPUTS:
        raise ValueError(f"unknown scenario: {scenario}")
    conn = database.connect(db_path)
    try:
        database.migrate(conn)
        _seed_artifact(conn)
        _seed_scope(conn)
        conn.commit()
        store = ObjectStore(objects_dir)
        if scenario == "empty":
            pass
        elif scenario == "single_verified":
            _seed_single(conn, store, "verified")
        elif scenario == "single_pending":
            _seed_single(conn, store, "pending")
        elif scenario == "single_rejected":
            _seed_single(conn, store, "rejected")
        elif scenario == "single_verified_with_external":
            _seed_single(conn, store, "verified")
            _seed_external_verified(conn, store, "ev-ext")
        elif scenario == "object_only":
            _seed_object_only(conn, store)
        elif scenario == "single_basis_unavailable":
            _seed_single(conn, store, "verified")
        elif scenario == "pagination":
            _seed_pagination(conn, store)
        conn.commit()
    finally:
        conn.close()
    return ObjectStore(objects_dir)


def _field_paths(value, prefix: str = "") -> set[str]:
    paths: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else key
            paths.add(path)
            paths |= _field_paths(child, path)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                paths |= _field_paths(item, prefix + "[]")
    return paths


def parse_document_field_paths(document_text: str) -> set[str]:
    heading_index = document_text.index(FROZEN_FIELDS_HEADING)
    remainder = document_text[heading_index + len(FROZEN_FIELDS_HEADING):]
    fence_start = remainder.index(FROZEN_FIELDS_FENCE)
    block_start = fence_start + len(FROZEN_FIELDS_FENCE)
    block_end = remainder.index("```", block_start)
    lines = [
        line.strip()
        for line in remainder[block_start:block_end].splitlines()
        if line.strip()
    ]
    if len(lines) != len(set(lines)):
        raise ValueError("duplicate frozen field path in provenance document")
    return set(lines)


def _mutate_document_block(document_text: str, transform) -> str:
    heading_index = document_text.index(FROZEN_FIELDS_HEADING)
    remainder = document_text[heading_index + len(FROZEN_FIELDS_HEADING):]
    fence_start = remainder.index(FROZEN_FIELDS_FENCE)
    block_start = fence_start + len(FROZEN_FIELDS_FENCE)
    block_end = remainder.index("```", block_start)
    absolute_start = (
        heading_index + len(FROZEN_FIELDS_HEADING) + block_start)
    absolute_end = (
        heading_index + len(FROZEN_FIELDS_HEADING) + block_end)
    block = document_text[absolute_start:absolute_end]
    mutated = transform(block)
    return document_text[:absolute_start] + mutated + document_text[absolute_end:]


def _assert_field_inventory(
    test: unittest.TestCase, document_text: str, observed: set[str],
) -> None:
    document_paths = parse_document_field_paths(document_text)
    test.assertEqual(document_paths, set(FIELD_PATHS))
    test.assertEqual(document_paths, observed)


def _missing_required_controls(target) -> list[str]:
    return [
        name for name in sorted(REQUIRED_TEST_METHODS)
        if not callable(getattr(target, name, None))
    ]


def _assert_exact(test: unittest.TestCase, actual, expected, path: str = "root") -> None:
    test.assertIs(type(actual), type(expected), f"type mismatch at {path}")
    if isinstance(expected, dict):
        test.assertEqual(
            list(actual.keys()), list(expected.keys()),
            f"key or key-order mismatch at {path}")
        for key in expected:
            _assert_exact(test, actual[key], expected[key], f"{path}.{key}")
    elif isinstance(expected, list):
        test.assertEqual(
            len(actual), len(expected), f"list length mismatch at {path}")
        for index, (left, right) in enumerate(zip(actual, expected)):
            _assert_exact(test, left, right, f"{path}[{index}]")
    else:
        test.assertEqual(actual, expected, f"value mismatch at {path}")


def run_scenario(scenario: str) -> dict:
    tmp = tempfile.TemporaryDirectory()
    try:
        db_path = os.path.join(tmp.name, "crl.db")
        objects_dir = os.path.join(tmp.name, "objects")
        store = build_fixture(scenario, db_path, objects_dir)
        conn = database.connect(db_path)
        try:
            before = conn.total_changes
            conn.execute("PRAGMA query_only = ON")
            params = SCENARIO_INPUTS[scenario]
            output = pev.compute_per_evidence_gap(
                conn, "art", basis=params["basis"], object_store=store,
                limit=params["limit"], offset=params["offset"])
            after = conn.total_changes
        finally:
            conn.close()
        return {"output": output, "before": before, "after": after}
    finally:
        tmp.cleanup()


class PerEvidenceReadModelGoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with GOLDEN_PATH.open("r", encoding="utf-8") as handle:
            cls.golden = json.load(handle)

    def _assert_scenario(self, scenario: str) -> None:
        self.assertIn(scenario, self.golden["scenarios"])
        result = run_scenario(scenario)
        self.assertEqual(result["before"], result["after"])
        _assert_exact(self, result["output"], self.golden["scenarios"][scenario])
        self.assertEqual(
            json.dumps(result["output"], ensure_ascii=False),
            json.dumps(self.golden["scenarios"][scenario], ensure_ascii=False))

    def test_single_verified(self) -> None:
        self._assert_scenario("single_verified")

    def test_single_pending(self) -> None:
        self._assert_scenario("single_pending")

    def test_single_rejected(self) -> None:
        self._assert_scenario("single_rejected")

    def test_single_verified_with_external(self) -> None:
        self._assert_scenario("single_verified_with_external")

    def test_object_only(self) -> None:
        self._assert_scenario("object_only")

    def test_empty(self) -> None:
        self._assert_scenario("empty")

    def test_single_basis_unavailable(self) -> None:
        self._assert_scenario("single_basis_unavailable")

    def test_pagination(self) -> None:
        self._assert_scenario("pagination")

    def test_field_inventory_matches_documentation(self) -> None:
        observed: set[str] = set()
        for scenario in SCENARIO_INPUTS:
            result = run_scenario(scenario)
            observed |= _field_paths(result["output"])
        document_text = PROVENANCE_PATH.read_text(encoding="utf-8")
        _assert_field_inventory(self, document_text, observed)

    def test_document_field_inventory_removal_control(self) -> None:
        document_text = PROVENANCE_PATH.read_text(encoding="utf-8")
        expected = set(FIELD_PATHS)
        self.assertIn("manifests.sbom.memberCount", parse_document_field_paths(
            document_text))
        removed = _mutate_document_block(
            document_text,
            lambda block: "\n".join(
                line for line in block.splitlines()
                if line.strip() != "manifests.sbom.memberCount"))
        self.assertNotEqual(removed, document_text)
        with self.assertRaises(AssertionError):
            _assert_field_inventory(self, removed, expected)
        added = _mutate_document_block(
            document_text, lambda block: block.rstrip("\n") + "\nmanifest.newField\n")
        self.assertNotEqual(added, document_text)
        with self.assertRaises(AssertionError):
            _assert_field_inventory(self, added, expected)

    def test_fixture_requests_are_valid_under_production_parsers(self) -> None:
        for scenario in SCENARIO_INPUTS:
            with self.subTest(scenario=scenario):
                tmp = tempfile.TemporaryDirectory()
                try:
                    db_path = os.path.join(tmp.name, "crl.db")
                    objects_dir = os.path.join(tmp.name, "objects")
                    store = build_fixture(scenario, db_path, objects_dir)
                    conn = database.connect(db_path)
                    try:
                        scope = conn.execute(
                            "SELECT * FROM operations WHERE id = 'op-scope'"
                        ).fetchone()
                        scope_payload = json.loads(scope["request_json"])
                        self.assertEqual(
                            scope_payload["operationType"],
                            "sync-repository-selection")
                        self.assertEqual(
                            scope_payload["target"],
                            {"kind": "ociRepository", "uri": "selection"})
                        normalized = normalize_selection_request(
                            scope_payload["request"])
                        self.assertEqual(normalized, scope_payload["request"])
                        self.assertEqual(
                            normalized["targets"][0]["repository"],
                            SELECTION_REPOSITORY_PATH)
                        self.assertEqual(
                            REPOSITORY,
                            "oci://h/" + SELECTION_REPOSITORY_PATH)
                        invalid = json.loads(json.dumps(
                            scope_payload["request"]))
                        invalid["targets"][0]["repository"] = REPOSITORY
                        with self.assertRaises(ValueError):
                            normalize_selection_request(invalid)

                        verify_ops = conn.execute(
                            "SELECT * FROM operations WHERE operation_type = "
                            "'verify-evidence'").fetchall()
                        for operation in verify_ops:
                            payload = json.loads(operation["request_json"])
                            target = payload["target"]
                            evidence = conn.execute(
                                "SELECT * FROM evidence_records WHERE id = ?",
                                (target["evidenceId"],)).fetchone()
                            self.assertIsNotNone(evidence)
                            request = payload["verificationRequest"]
                            if request["kind"] == pev.MANIFEST_KIND:
                                metadata = pev.parse_manifest_request_metadata(request)
                                self.assertEqual(metadata["objectSha256"],
                                                 operation["result_object_sha256"])
                                snapshot = pev.parse_manifest_snapshot(
                                    payload["manifestVerificationSnapshot"])
                                self.assertEqual(snapshot["setDigest"], metadata["setDigest"])
                                continue
                            raw_envelope = store.get(
                                evidence["envelope_sha256"])
                            self.assertIsNotNone(raw_envelope)
                            rebuilt = pev.build_external_request(
                                payload["verificationRequest"], raw_envelope,
                                request_id=operation["id"])
                            verified = pev.validate_external_request(rebuilt)
                            self.assertEqual(
                                pev.external_request_metadata(verified),
                                payload["verificationRequest"])
                            self.assertIsNone(
                                pev.validate_request_against_target(
                                    verified,
                                    repository_uri=evidence["subject_uri"],
                                    subject_digest_hex=evidence[
                                        "subject_digest_hex"],
                                    predicate_type=evidence["predicate_type"],
                                    statement_sha256=evidence[
                                        "statement_sha256"],
                                    envelope_sha256=evidence[
                                        "envelope_sha256"],
                                    envelope_size_bytes=evidence[
                                        "envelope_size_bytes"]))
                    finally:
                        conn.close()
                finally:
                    tmp.cleanup()

    def test_required_controls_present(self) -> None:
        self.assertEqual(_missing_required_controls(type(self)), [])
        present = {
            name: (lambda self: None)
            for name in REQUIRED_TEST_METHODS
            if name != "test_document_field_inventory_removal_control"
        }
        synthetic_missing = type("SyntheticMissingControl", (), present)
        self.assertEqual(
            _missing_required_controls(synthetic_missing),
            ["test_document_field_inventory_removal_control"])
        with self.assertRaises(AssertionError):
            self.assertEqual(_missing_required_controls(synthetic_missing), [])

    def test_golden_metadata(self) -> None:
        self.assertEqual(
            self.golden["generated_from_commit"],
            "643a73fd0e46a7b5ffb521c89d727ce795d50841")
        self.assertEqual(
            set(self.golden["scenarios"]), set(SCENARIO_INPUTS))


if __name__ == "__main__":
    unittest.main()
