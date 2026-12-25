from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import http.client
import json
import os
import re
import socket
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crl import database
from crl import per_evidence_verification as pev
from crl.artifact_evidence_batch_coordinator import (
    create_batch_and_parent,
    _materialize_item,
)
from crl.artifact_evidence_batch_planner import compute_batch_plan
from crl.normalized_imports import _canonical_artifact_id
from crl.object_store import ObjectStore
from crl.operation_eligibility import compute_artifact_eligibility
from crl.scope_repositories import record_managed_repositories
from crl.shared import stable_id

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = (
    ROOT / "tests" / "fixtures" /
    "per_evidence_gap_display_baseline_714e44a.json")
CV_CP_BASELINE_PATH = (
    ROOT / "tests" / "fixtures" /
    "per_evidence_gap_display_cv_cp_baseline_714e44a.json")
GOLDEN_PATH = (
    ROOT / "tests" / "fixtures" /
    "per_evidence_read_model_golden.json")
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
G5_OPERATION_TYPES = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-artifact",
    "verify-upstream",
)
G5_GAP_LABELS = (
    "CRL SBOM observation",
    "CRL vulnerability observation",
    "CRL observation manifest signature",
    "Upstream origin verification",
    "Vendor origin verification",
)
G5_GAP_KEYS = (
    "crlSbomObservation",
    "crlVulnerabilityObservation",
    "crlObservationAttestation",
    "artifactVerification",
    "upstreamOriginVerification",
    "vendorOriginVerification",
)
STATUS_COUNT_KEYS = (
    "verified", "rejected", "execution_error", "unknown", "not_covered",
    "unverified",
)
G1_SET_DIGEST = (
    "30122e56f4563650cd6db48ad107fe880a19f6c8a4ee3e4cd35416f0a5296604")
G1_SIGNATURE_SHA = (
    "de1b1ae89264a74a119dac9b95e3c4cd4c87a25f7f48052756b5648a40f7e138")
G1_MEMBER_SHA = (
    "8f00a38b603e7e284274e2cbe2e99f3cc848f1416c7a8ad7a06774cce04fbb11")
G1_EXT_SHA = (
    "9f32f7a672f22bf5aee6a4ff8d963e91f8fb25f3243134413d2fe2334ecbda0d")
G1_EXT_SIGNATURE_SHA = (
    "70d1e5047826ce4d10ee0310e82575eca29e64b180c7697d2e1f45b24379f1d6")
G1_VERIFIED_SET_DIGEST = (
    "c8a10c1b741765ec89f6aeefc0c1079ac69fb7a92bc6fe87ae96a74ea7b948f4")
G2_EMPTY_SET_DIGEST = (
    "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945")

CANONICAL_ARTIFACT_ID = _canonical_artifact_id(SimpleNamespace(
    repository_uri=REPOSITORY,
    digest_algorithm="sha256",
    digest_hex=ARTIFACT_DIGEST_HEX,
    platform_os=None,
    platform_arch=None,
))
PIPE_ARTIFACT_ID = stable_id("art", f"{REPOSITORY}|{ARTIFACT_DIGEST_HEX}")
ART_ID = CANONICAL_ARTIFACT_ID

EXPECTED_CANONICAL_ART_ID = (
    "art-215b40cffd26c1c7bfd249f80f08b676c38b931f139abb8ab9e41740eefa9e07")
EXPECTED_PIPE_ART_ID = (
    "art-cefb17ab5c38583ef83dce9bb97db0c40e04e523cdcf8be27a3052dc90c46438")


def _make_config(data_dir: str, *, allowed=G5_OPERATION_TYPES):
    from tests.test_api import TestConfig
    config = TestConfig(data_dir)
    config.ops_enabled = True
    config.ops_allowed_operation_types = list(allowed)
    config.ops_allow_tool_operations = False
    config.ops_signing_enabled = False
    config.ops_refresh_crl_evidence_gate_open = lambda: False
    config.ops_artifact_evidence_batches_max_active_child_operations = 1
    config.evidence_oci_repositories = []
    config.sync_applications = []
    config.trusted_upstreams = {}
    config.trusted_vendors = []
    config.user_declared_upstreams_enabled = False
    config.trusted_upstream_options_for_repository = lambda _uri: []
    config.local_registry_origin_for_repository = lambda _uri: None
    config.expected_precise_policy_digest = "p"
    config.expected_signer_id = "s"
    config.expected_public_key_sha256 = "k"
    config.expected_trust_anchor_digest = "a"
    config.harbor_username = None
    config.harbor_password = None
    config.sync_max_response_bytes = 1_048_576
    return config


def _seed_artifact(conn, artifact_id: str = ART_ID) -> None:
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind) "
        "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
        (artifact_id, REPOSITORY, ARTIFACT_DIGEST_HEX))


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


def _evidence_bytes(evidence_id: str, predicate: str, producer: str,
                    observed_at: str) -> tuple[bytes, bytes]:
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


def _seed_evidence(conn, store: ObjectStore, evidence_id: str, *,
                   artifact_id: str = ART_ID, predicate: str = CDX,
                   producer: str = "crl-observation",
                   discovery: str = "crl_observation",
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
        "summary_json) VALUES (?, ?, 'app', 'ociArtifact', ?, 'sha256', ?, "
        "?, ?, ?, ?, ?, ?, ?, ?, ?, 'application/json', ?, ?, "
        "'discovered_unverified', '{}')",
        (evidence_id, artifact_id, REPOSITORY, ARTIFACT_DIGEST_HEX, predicate,
         producer, discovery, envelope_sha, len(envelope), envelope_uri,
         statement_sha, len(statement), statement_uri, observed_at,
         observed_at))
    return statement_sha, envelope_sha, envelope


def _member(statement_sha: str, *, producer: str = "crl-observation",
            predicate: str = CDX) -> pev.ManifestMember:
    return pev.ManifestMember(producer, predicate, statement_sha)


def _bundle(members: list[pev.ManifestMember], *,
            predicate_type: str = pev.MANIFEST_PREDICATE
            ) -> tuple[bytes, str, str]:
    predicate = {
        "evidence": [
            {
                "producerId": m.producer_id,
                "predicateType": m.predicate_type,
                "statementSha256": "sha256:" + m.statement_sha256,
            }
            for m in members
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
    return raw, pev.compute_manifest_sha256(predicate), \
        pev.compute_set_digest_v1(members)


def _insert_object(conn, store: ObjectStore, raw: bytes, *,
                   artifact_id: str = ART_ID, manifest_sha: str,
                   set_digest: str,
                   created_at: str = "2026-01-01T00:00:00+00:00") -> str:
    object_sha = hashlib.sha256(raw).hexdigest()
    store.put(raw, object_sha)
    return pev.insert_signed_manifest_object(
        conn, artifact_id=artifact_id, subject_uri=REPOSITORY,
        subject_digest_hex=ARTIFACT_DIGEST_HEX,
        signature_object_sha256=object_sha,
        storage_uri="objects://sha256/" + object_sha,
        size_bytes=len(raw), manifest_sha256=manifest_sha,
        set_digest=set_digest, signer_id="s", public_key_sha256="k",
        created_by_operation="op-scope", created_at=created_at)


def _insert_record(conn, *, artifact_id: str = ART_ID, evidence_id: str,
                   operation_id: str, kind: str, status: str,
                   statement_sha: str, set_digest: str | None = None,
                   manifest_sha: str | None = None,
                   signature_object_sha256: str | None = None,
                   attempt_scope: str = "single",
                   member_identity_value: str | None = None,
                   verified_at: str | None = None,
                   created_at: str = "2026-01-01T00:00:02+00:00") -> str:
    return pev.append_verification_record(
        conn, evidence_id=evidence_id, artifact_id=artifact_id,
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


def _insert_batch_operation(conn, operation_id: str, *, set_digest: str,
                            artifact_id: str = ART_ID,
                            status: str = "succeeded",
                            manifest_status: str | None = "verified",
                            result_object_sha256: str | None = None,
                            created_at: str = "2026-01-01T00:00:02+00:00"
                            ) -> None:
    snapshot = {
        "setDigest": set_digest,
        "setDigestVersion": pev.SET_DIGEST_VERSION_V1,
        "precisePolicyDigest": BASIS_JSON["precisePolicyDigest"],
        "signerId": BASIS_JSON["signerId"],
        "publicKeySha256": BASIS_JSON["publicKeySha256"],
        "trustAnchorDigest": BASIS_JSON["trustAnchorDigest"],
    }
    request_payload: dict = {
        "operationType": "attest-crl-observation",
        "target": {
            "kind": "ociArtifact",
            "artifactId": artifact_id,
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        },
        "manifestSnapshot": snapshot,
    }
    if result_object_sha256 is not None:
        request_payload["resultObjectSha256"] = result_object_sha256
    result_json = (
        json.dumps({"manifestStatus": manifest_status}, sort_keys=True)
        if manifest_status is not None else None)
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, "
        "target_uri, target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, created_at, queued_at, updated_at, "
        "result_json, result_object_sha256) "
        "VALUES (?, 'attest-crl-observation', 'ociArtifact', ?, ?, ?, "
        "?, 'test', ?, ?, ?, ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + ARTIFACT_DIGEST_HEX,
         artifact_id,
         json.dumps(request_payload, ensure_ascii=False, sort_keys=True),
         "key-" + operation_id, status, created_at, created_at, created_at,
         result_json, result_object_sha256))


def _seed_external_attempt(conn, store: ObjectStore, evidence_id: str,
                           status: str = "verified", *,
                           artifact_id: str = ART_ID,
                           predicate: str = VULN,
                           producer: str = "vendor-ext",
                           observed_at: str = "2026-01-02T00:00:00+00:00",
                           created_at: str = "2026-01-01T00:00:03+00:00"
                           ) -> str:
    statement_sha, envelope_sha, envelope = _seed_evidence(
        conn, store, evidence_id, artifact_id=artifact_id,
        predicate=predicate, producer=producer, discovery="oci_referrers",
        observed_at=observed_at)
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
            "predicateType": predicate,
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
            "artifactId": artifact_id,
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
        "result_json) VALUES (?, 'verify-evidence', 'evidence', ?, ?, ?, "
        "?, 'test', ?, 'succeeded', ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + statement_sha, artifact_id,
         json.dumps(request, ensure_ascii=False, sort_keys=True),
         "key-" + operation_id, created_at, created_at, created_at,
         json.dumps({"status": status}, sort_keys=True)))
    _insert_record(
        conn, artifact_id=artifact_id, evidence_id=evidence_id,
        operation_id=operation_id, kind=pev.EXTERNAL_BUNDLE_KIND,
        status=status, statement_sha=statement_sha,
        signature_object_sha256=envelope_sha,
        verified_at=created_at, created_at=created_at)
    return operation_id


def _seed_batch_verified(conn, store: ObjectStore, *,
                         artifact_id: str = ART_ID,
                         operation_id: str = "op-batch-verified",
                         evidence_id: str = "ev-x",
                         with_record: bool = True) -> tuple[str, str]:
    statement_sha, _envelope_sha, _envelope = _seed_evidence(
        conn, store, evidence_id, artifact_id=artifact_id)
    m = _member(statement_sha)
    raw, manifest_sha, set_digest = _bundle([m])
    _insert_object(conn, store, raw, artifact_id=artifact_id,
                   manifest_sha=manifest_sha, set_digest=set_digest)
    object_sha = hashlib.sha256(raw).hexdigest()
    _insert_batch_operation(
        conn, operation_id, artifact_id=artifact_id, set_digest=set_digest,
        status="succeeded", manifest_status="verified",
        result_object_sha256=object_sha)
    if with_record:
        _insert_record(
            conn, artifact_id=artifact_id, evidence_id=evidence_id,
            operation_id=operation_id, kind=pev.MANIFEST_KIND,
            status="verified", statement_sha=m.statement_sha256,
            set_digest=set_digest, manifest_sha=manifest_sha,
            signature_object_sha256=object_sha, attempt_scope="batch",
            member_identity_value=m.identity,
            verified_at="2026-01-01T00:00:02+00:00")
    return statement_sha, object_sha


def _seed_batch_rejected(conn, store: ObjectStore, *,
                         artifact_id: str = ART_ID,
                         operation_id: str = "op-batch-rejected",
                         evidence_id: str = "ev-x") -> str:
    statement_sha, _envelope_sha, _envelope = _seed_evidence(
        conn, store, evidence_id, artifact_id=artifact_id)
    m = _member(statement_sha)
    raw, manifest_sha, set_digest = _bundle([m])
    _insert_object(conn, store, raw, artifact_id=artifact_id,
                   manifest_sha=manifest_sha, set_digest=set_digest)
    object_sha = hashlib.sha256(raw).hexdigest()
    _insert_batch_operation(
        conn, operation_id, artifact_id=artifact_id, set_digest=set_digest,
        status="failed", manifest_status="rejected",
        result_object_sha256=object_sha)
    return statement_sha


def _seed_single_manifest(conn, store: ObjectStore, *,
                          artifact_id: str = ART_ID,
                          operation_id: str = "op-single-2mem") -> None:
    sha1, _e1, _raw1 = _seed_evidence(
        conn, store, "ev-1", artifact_id=artifact_id, predicate=CDX)
    sha2, _e2, _raw2 = _seed_evidence(
        conn, store, "ev-2", artifact_id=artifact_id, predicate=VULN)
    m1 = _member(sha1, predicate=CDX)
    m2 = _member(sha2, predicate=VULN)
    raw, manifest_sha, set_digest = _bundle([m1, m2])
    _insert_object(conn, store, raw, artifact_id=artifact_id,
                   manifest_sha=manifest_sha, set_digest=set_digest)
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
            "evidenceId": "ev-1",
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + sha1,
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
        "result_json, result_object_sha256) "
        "VALUES (?, 'verify-evidence', 'evidence', ?, ?, ?, ?, 'test', ?, "
        "'succeeded', ?, ?, ?, ?, ?)",
        (operation_id, REPOSITORY, "sha256:" + sha1, artifact_id,
         json.dumps(request, ensure_ascii=False, sort_keys=True),
         "key-" + operation_id, created_at, created_at, created_at,
         json.dumps({"manifestStatus": "verified"}, sort_keys=True),
         object_sha))
    _insert_record(
        conn, artifact_id=artifact_id, evidence_id="ev-1",
        operation_id=operation_id, kind=pev.MANIFEST_KIND, status="verified",
        statement_sha=m1.statement_sha256, set_digest=set_digest,
        manifest_sha=manifest_sha, signature_object_sha256=object_sha,
        attempt_scope="single", member_identity_value=m1.identity,
        verified_at=created_at, created_at=created_at)


def _add_presence(conn, artifact_id: str = ART_ID) -> None:
    conn.execute(
        "UPDATE artifacts SET last_seen_at = ? WHERE id = ?",
        ("2026-01-01T00:00:02+00:00", artifact_id))
    conn.execute(
        "INSERT INTO repository_observations (id, repository_uri, "
        "adapter_id, observed_at, completeness, baseline_advancing, "
        "detail_code, source_operation_id) VALUES "
        "('ro-iso', ?, 'oci.default', '2026-01-01T00:00:01+00:00', "
        "'complete', 1, NULL, 'op-scope')",
        (REPOSITORY,))


def _insert_fixed_policy(conn, artifact_id: str = ART_ID, *,
                         status: str = "verified",
                         record_id: str = "fp-iso-1",
                         verified_at: str = "2026-01-01T00:00:05+00:00"
                         ) -> None:
    conn.execute(
        "INSERT INTO verification_records (id, artifact_id, verifier_id, "
        "verifier_url_origin, trust_policy_digest, verification_kind, "
        "trust_anchor_digest, status, verified_at, details_json) "
        "VALUES (?, ?, 'crl-verifier', 'http://verifier.example:8091', "
        "'p', 'fixed-policy', 'p', ?, ?, '{}')",
        (record_id, artifact_id, status, verified_at))


def _seed_database(scenario: str, db_path: str, objects_dir: str, *,
                   artifact_id: str = ART_ID,
                   fixed_policy: bool = False,
                   presence: bool = False) -> ObjectStore:
    conn = database.connect(db_path)
    try:
        database.migrate(conn)
        _seed_artifact(conn, artifact_id)
        _seed_scope(conn)
        store = ObjectStore(objects_dir)
        if scenario == "G1-P":
            _seed_batch_verified(conn, store, artifact_id=artifact_id)
            _seed_external_attempt(
                conn, store, "ev-ext", "verified", artifact_id=artifact_id)
        elif scenario == "G2-P":
            _seed_batch_verified(conn, store, artifact_id=artifact_id)
        elif scenario == "BR-P":
            _seed_batch_rejected(conn, store, artifact_id=artifact_id)
        elif scenario == "SINGLE-2MEM":
            _seed_single_manifest(conn, store, artifact_id=artifact_id)
        elif scenario == "MVNV":
            _seed_batch_verified(
                conn, store, artifact_id=artifact_id, with_record=False)
        elif scenario == "EVU":
            _seed_evidence(conn, store, "ev-x", artifact_id=artifact_id)
            _seed_external_attempt(
                conn, store, "ev-ext", "verified", artifact_id=artifact_id)
        elif scenario == "EVN":
            sha, _envelope_sha, _envelope = _seed_evidence(
                conn, store, "ev-x", artifact_id=artifact_id)
            m = _member(sha)
            raw, manifest_sha, set_digest = _bundle([m])
            _insert_object(conn, store, raw, artifact_id=artifact_id,
                           manifest_sha=manifest_sha, set_digest=set_digest)
            _seed_external_attempt(
                conn, store, "ev-ext", "verified", artifact_id=artifact_id)
        elif scenario == "XM":
            _seed_external_attempt(
                conn, store, "ev-ext-v", "verified",
                artifact_id=artifact_id)
            _seed_external_attempt(
                conn, store, "ev-ext-r", "rejected",
                artifact_id=artifact_id)
        elif scenario == "ISO-G2":
            _seed_batch_verified(conn, store, artifact_id=artifact_id)
            _add_presence(conn, artifact_id)
        elif scenario == "ISO-BR":
            _seed_batch_rejected(conn, store, artifact_id=artifact_id)
            _add_presence(conn, artifact_id)
        else:
            raise ValueError(scenario)
        if presence and scenario not in ("ISO-G2", "ISO-BR"):
            _add_presence(conn, artifact_id)
        if fixed_policy:
            _insert_fixed_policy(conn, artifact_id)
        conn.commit()
    finally:
        conn.close()
    return ObjectStore(objects_dir)


@contextlib.contextmanager
def _http_server(config):
    from crl.api import _load_static_files, create_server
    _load_static_files()
    server = create_server(config, config.db_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield config.listen_host, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextlib.contextmanager
def _query_only_connection(db_path: str):
    with database.open_connection(db_path) as conn:
        conn.execute("PRAGMA query_only = ON")
        query_only = conn.execute("PRAGMA query_only").fetchone()[0]
        before = conn.total_changes
        yield conn
        after = conn.total_changes
        if query_only != 1 or after - before != 0:
            raise AssertionError({
                "gate": "query_only_connection",
                "query_only": query_only,
                "total_changes_delta": after - before,
            })


@contextlib.contextmanager
def _query_only_request_gate():
    original_open = database.open_connection
    records: list[dict] = []

    @contextlib.contextmanager
    def wrapped_open(db_path):
        with original_open(db_path) as conn:
            conn.execute("PRAGMA query_only = ON")
            record = {
                "query_only": conn.execute(
                    "PRAGMA query_only").fetchone()[0],
                "before": conn.total_changes,
            }
            records.append(record)
            try:
                yield conn
            finally:
                record["after"] = conn.total_changes

    with mock.patch.object(database, "open_connection", wrapped_open):
        yield records


def _assert_query_only_records(records: list[dict], *, minimum: int = 1) -> None:
    if len(records) < minimum:
        raise AssertionError({
            "gate": "query_only_request",
            "minimum_connections": minimum,
            "observed_connections": len(records),
        })
    for record in records:
        if record["query_only"] != 1:
            raise AssertionError({"gate": "query_only_request", **record})
        after = record.get("after")
        if after is None or after - record["before"] != 0:
            raise AssertionError({"gate": "query_only_request", **record})


def _m201_projection(*, drop: bool):
    member_count = 200 if drop else 201
    member_rows = [
        {
            "memberIdentity": f"synthetic-member-{index:03d}",
            "status": (
                "unknown" if (not drop and index == 200) else "verified"),
        }
        for index in range(member_count)
    ]
    external_items = [
        {
            "evidenceId": f"synthetic-external-{index:03d}",
            "status": "unverified",
        }
        for index in range(201)
    ]
    projection = pev.project_verification_projection(
        manifest_status="verified",
        manifest_denominator=1,
        external_items=external_items,
        member_rows=member_rows,
        limit=200,
        offset=0,
        include_verification_summary=True,
    )
    return member_rows, external_items, projection


def _http_get(host: str, port: int, path: str) -> tuple[int, dict]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


def _fetch_scenario(scenario: str, *, allowed=G5_OPERATION_TYPES,
                    fixed_policy: bool = False,
                    presence: bool = False) -> dict:
    tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-http-")
    try:
        config = _make_config(tmp.name, allowed=allowed)
        _seed_database(
            scenario, config.db_path, config.objects_dir,
            fixed_policy=fixed_policy, presence=presence)
        with _query_only_request_gate() as read_only_records:
            with _http_server(config) as (host, port):
                st, elig = _http_get(
                    host, port,
                    f"/api/v1/artifacts/{ART_ID}/operation-eligibility")
                dst, detail = _http_get(
                    host, port, f"/api/v1/artifacts/{ART_ID}")
        _assert_query_only_records(read_only_records, minimum=2)
        return {
            "eligibility_status": st,
            "eligibility": elig,
            "detail_status": dst,
            "detail": detail,
            "config": config,
            "read_only_observations": read_only_records,
        }
    finally:
        tmp.cleanup()


def _status_counts_tuple(counts: dict) -> tuple[int, ...]:
    return tuple(counts[key] for key in STATUS_COUNT_KEYS)


def _field_paths(value, prefix: str = "") -> set[str]:
    paths: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else key
            paths.add(path)
            paths.update(_field_paths(child, path))
    elif isinstance(value, list):
        for item in value:
            paths.update(_field_paths(item, prefix + "[]"))
    return paths


def _http_post(host: str, port: int, path: str, body: bytes,
               headers: dict) -> tuple[int, dict]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request("POST", path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


CONTRACT_FIXED_CREATE_TIME = "2026-01-01T00:00:00+00:00"
CONTRACT_FIXED_RUN_TIME = "2026-01-01T00:00:31+00:00"


def _contract_fixture_http(pending_only: bool) -> dict:
    import tests.test_per_evidence_verification_contract as pvc
    from crl.operations.queue import claim_next
    artifact_id = "art-" + "a" * 64
    tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-contract-")
    try:
        config = _make_config(tmp.name, allowed=("verify-evidence",))
        config.ops_operation_type_allowed = lambda _t: True
        conn = database.connect(config.db_path)
        try:
            database.migrate(conn)
            conn.execute(
                "INSERT INTO applications (id, slug, display_name, "
                "created_at) VALUES "
                "('app','app','app','2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO artifacts (id, application_id, repository_uri, "
                "digest_algorithm, digest_hex, artifact_kind) "
                "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
                (artifact_id, REPOSITORY, ARTIFACT_DIGEST_HEX))
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_id, request_json, requested_by, "
                "idempotency_key, status, created_at, queued_at, updated_at) "
                "VALUES ('op-scope','sync-repository-selection',"
                "'ociRepository',?, ?, '{}','test','scope-key','succeeded',"
                "'x','x','x')",
                (REPOSITORY, artifact_id))
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.default', 'app', 'x', 'op-scope', 'active')",
                (REPOSITORY,))
            store = ObjectStore(config.objects_dir)
            raw, envelope_sha, statement_sha = pvc._bundle()
            store.put(raw, envelope_sha)
            pvc._seed_evidence(
                conn, "ev", artifact_id=artifact_id,
                statement_sha=statement_sha, envelope_sha=envelope_sha,
                envelope_uri="objects://sha256/" + envelope_sha,
                envelope_size=len(raw))
            conn.commit()
        finally:
            conn.close()
        with _http_server(config) as (host, port):
            request = pvc._external_request(
                raw=raw, statement_sha=statement_sha)
            body = json.dumps({
                "operationType": "verify-evidence",
                "target": {
                    "kind": "evidence", "artifactId": artifact_id,
                    "evidenceId": "ev", "repositoryUri": REPOSITORY,
                    "digest": "sha256:" + statement_sha,
                },
                "request": request,
            }).encode()
            with mock.patch(
                    "crl.operations.queue.utcnow",
                    return_value=CONTRACT_FIXED_CREATE_TIME):
                status, created = _http_post(
                    host, port, "/api/v1/operations", body, {
                        "Content-Type": "application/json",
                        "X-CRL-Admin-Token": config.admin_token,
                        "Idempotency-Key": "product-path",
                    })
            if status != 201:
                raise AssertionError((status, created))
            if not pending_only:
                with mock.patch(
                        "crl.operations.queue.utcnow",
                        return_value=CONTRACT_FIXED_RUN_TIME), \
                        mock.patch(
                            "crl.shared.utcnow",
                            return_value=CONTRACT_FIXED_RUN_TIME), \
                        mock.patch(
                            "crl.worker.utcnow",
                            return_value=CONTRACT_FIXED_RUN_TIME):
                    with database.open_connection(config.db_path) as conn:
                        claimed = claim_next(
                            conn, "w", 300, operation_id=created["id"])
                    worker = pvc._formal_worker(tmp.name, config.db_path)
                    with mock.patch(
                            "crl.verifier_client.VerifierClient") as client:
                        client.return_value.verify_evidence.side_effect = (
                            lambda req, **_kwargs: pvc._receipt(
                                dict(req, requestId=created["id"])))
                        rc = worker._execute(claimed)
                if rc != 0:
                    raise AssertionError(("worker rc", rc))
                with database.open_connection(config.db_path) as conn:
                    pvc._seed_upstream_declaration(
                        conn, created["id"],
                        "2026-01-01T00:00:30+00:00",
                        artifact_id=artifact_id)
                    conn.commit()
            with _query_only_request_gate() as read_only_records:
                st, elig = _http_get(
                    host, port,
                    f"/api/v1/artifacts/{artifact_id}/operation-eligibility")
                dst, detail = _http_get(
                    host, port, f"/api/v1/artifacts/{artifact_id}")
            _assert_query_only_records(read_only_records, minimum=2)
        return {
            "eligibility_status": st, "eligibility": elig,
            "detail_status": dst, "detail": detail,
            "artifact_id": artifact_id,
            "read_only_observations": read_only_records,
        }
    finally:
        tmp.cleanup()


class PureProjectionAndAggregationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with GOLDEN_PATH.open("r", encoding="utf-8") as handle:
            cls._golden = json.load(handle)

    def _golden_projection(self, scenario: str, *, limit: int = 200,
                           offset: int = 0):
        from tests import test_per_evidence_read_model_golden as golden
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-golden-")
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        objects_dir = os.path.join(tmp.name, "objects")
        store = golden.build_fixture(scenario, db_path, objects_dir)
        with _query_only_connection(db_path) as conn:
            gap, summary = pev.compute_per_evidence_gap_with_verification(
                conn, "art", basis=BASIS, object_store=store,
                limit=limit, offset=offset)
            default_gap = pev.compute_per_evidence_gap(
                conn, "art", basis=BASIS, object_store=store,
                limit=limit, offset=offset)
        return gap, summary, default_gap

    def test_acceptance_rows_01_to_07_g1_g2_status_counts_old_values_times(
            self) -> None:
        g1_gap, g1, default_g1 = self._golden_projection(
            "batch_verified_with_external")
        golden_g1 = self._golden["scenarios"]["batch_verified_with_external"]
        self.assertEqual(g1["status"], "verified")
        self.assertEqual(_status_counts_tuple(g1["statusCounts"]),
                         (3, 0, 0, 0, 0, 1))
        self.assertEqual(list(g1["statusCounts"].keys()), list(STATUS_COUNT_KEYS))
        self.assertEqual(g1_gap["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(g1_gap["evidence"]["candidateCount"], 2)
        self.assertEqual(g1_gap["latestObservedAt"],
                         "2026-01-02T00:00:00+00:00")
        self.assertEqual(g1_gap["latestVerifiedObservedAt"],
                         "2026-01-02T00:00:00+00:00")
        self.assertEqual(default_g1, golden_g1)
        g2_gap, g2, default_g2 = self._golden_projection("batch_verified")
        golden_g2 = self._golden["scenarios"]["batch_verified"]
        self.assertEqual(g2["status"], "verified")
        self.assertEqual(_status_counts_tuple(g2["statusCounts"]),
                         (2, 0, 0, 0, 0, 1))
        self.assertEqual(g2_gap["evidence"]["verifiedEvidenceCount"], 0)
        self.assertEqual(g2_gap["manifest"]["memberVerifiedCount"], 1)
        self.assertIsNone(
            g2_gap["evidence"]["manifestMemberVerifiedCount"])
        self.assertIsNone(g2_gap["latestVerifiedObservedAt"])
        self.assertEqual(g2_gap["latestObservedAt"],
                         "2026-01-01T00:00:00+00:00")
        self.assertEqual(default_g2, golden_g2)

    def test_acceptance_rows_25_to_30_golden_bp_oo_br_e_status_counts(
            self) -> None:
        expected = {
            "batch_pending": ("unverified", None),
            "object_only": ("not_covered", None),
            "batch_rejected": ("rejected", (0, 1, 0, 0, 1, 1)),
            "empty": ("missing", (0, 0, 0, 0, 0, 0)),
        }
        for scenario, (status, counts) in expected.items():
            with self.subTest(scenario=scenario):
                gap, summary, default_gap = self._golden_projection(scenario)
                self.assertEqual(summary["status"], status)
                if counts is not None:
                    self.assertEqual(
                        _status_counts_tuple(summary["statusCounts"]),
                        counts)
                self.assertEqual(
                    default_gap, self._golden["scenarios"][scenario])

    def test_acceptance_rows_34_to_36_pagination_full_aggregation(
            self) -> None:
        gap, summary, default_gap = self._golden_projection(
            "pagination", limit=1, offset=0)
        self.assertEqual(summary["status"], "verified")
        self.assertEqual(_status_counts_tuple(summary["statusCounts"]),
                         (3, 0, 0, 0, 0, 2))
        self.assertEqual(len(gap["members"]["items"]), 1)
        self.assertEqual(gap["members"]["limit"], 1)
        self.assertEqual(gap["members"]["offset"], 0)
        self.assertEqual(gap["members"]["total"], 2)
        self.assertEqual(gap["members"]["denominator"], 2)
        self.assertEqual(gap["manifest"]["memberCount"], 2)
        self.assertEqual(gap["evidence"]["manifestMemberCount"], 2)
        self.assertEqual(gap["evidence"]["candidateCount"], 2)
        self.assertEqual(default_gap, self._golden["scenarios"]["pagination"])

    def test_f4_default_projection_skips_new_verification_summary(self) -> None:
        from tests import test_per_evidence_read_model_golden as golden
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-f4-")
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        objects_dir = os.path.join(tmp.name, "objects")
        store = golden.build_fixture(
            "batch_verified_with_external", db_path, objects_dir)
        expected_gap = self._golden["scenarios"][
            "batch_verified_with_external"]
        original_projection = pev.project_verification_projection
        with _query_only_connection(db_path) as conn:
            with mock.patch.object(
                    pev, "project_verification_projection",
                    wraps=original_projection) as projection_spy, \
                    mock.patch.object(
                        pev, "summarize_verification_status",
                        side_effect=AssertionError(
                            "default projection must not summarize")) as \
                    summarize_spy, \
                    mock.patch.object(
                        pev, "normalize_verification_status",
                        side_effect=AssertionError(
                            "default projection must not normalize")) as \
                    normalize_spy, \
                    mock.patch.object(
                        pev, "verification_status_counts",
                        side_effect=AssertionError(
                            "default projection must not count")) as count_spy:
                gap = pev.compute_per_evidence_gap(
                    conn, "art", basis=BASIS, object_store=store)
                self.assertEqual(projection_spy.call_count, 1)
                self.assertIs(
                    projection_spy.call_args.kwargs.get(
                        "include_verification_summary", False),
                    False)
                self.assertEqual(summarize_spy.call_count, 0)
                self.assertEqual(normalize_spy.call_count, 0)
                self.assertEqual(count_spy.call_count, 0)
            self.assertEqual(gap, expected_gap)
            gap2, summary = pev.compute_per_evidence_gap_with_verification(
                conn, "art", basis=BASIS, object_store=store)
            self.assertEqual(gap2, gap)
            self.assertEqual(summary["status"], "verified")
            self.assertEqual(
                _status_counts_tuple(summary["statusCounts"]),
                (3, 0, 0, 0, 0, 1))
            self.assertEqual(
                list(summary["statusCounts"].keys()),
                list(STATUS_COUNT_KEYS))

    def test_read_only_gate_blocks_writes_on_actual_connection(self) -> None:
        from tests import test_per_evidence_read_model_golden as golden
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-ro-gate-")
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        objects_dir = os.path.join(tmp.name, "objects")
        golden.build_fixture("empty", db_path, objects_dir)
        with self.assertRaises(sqlite3.OperationalError):
            with _query_only_connection(db_path) as conn:
                conn.execute(
                    "UPDATE artifacts SET last_seen_at = last_seen_at "
                    "WHERE id = 'art'")

    def test_acceptance_rows_31_to_33_status_priority_and_unknown_raw(
            self) -> None:
        mixed = pev.summarize_verification_status(
            "missing", ["verified", "execution_error"], [])
        self.assertEqual(mixed["status"], "mixed")
        self.assertEqual(_status_counts_tuple(mixed["statusCounts"]),
                         (1, 0, 1, 0, 0, 0))
        single = pev.summarize_verification_status(
            "missing", ["weird_state"], [])
        self.assertEqual(single["status"], "unknown")
        self.assertEqual(_status_counts_tuple(single["statusCounts"]),
                         (0, 0, 0, 1, 0, 0))
        combo = pev.summarize_verification_status(
            "missing", ["verified", "weird_state"], [])
        self.assertEqual(combo["status"], "mixed")
        self.assertEqual(_status_counts_tuple(combo["statusCounts"]),
                         (1, 0, 0, 1, 0, 0))
        self.assertEqual(list(combo["statusCounts"].keys()),
                         list(STATUS_COUNT_KEYS))
        for value in combo["statusCounts"].values():
            self.assertIsInstance(value, int)
            self.assertGreaterEqual(value, 0)

    def test_acceptance_rows_41_to_47_m201_synthetic_keep_drop(self) -> None:
        keep_members, keep_external, keep = _m201_projection(drop=False)
        self.assertEqual(keep["manifest"]["status"], "verified")
        self.assertEqual(keep["manifest"]["memberCount"], 201)
        self.assertEqual(keep["manifest"]["denominator"], 1)
        self.assertEqual(keep["verification"]["status"], "mixed")
        self.assertEqual(
            _status_counts_tuple(keep["verification"]["statusCounts"]),
            (201, 0, 0, 1, 0, 201))
        self.assertEqual(
            list(keep["verification"]["statusCounts"].keys()),
            list(STATUS_COUNT_KEYS))
        self.assertEqual(keep["members"]["limit"], 200)
        self.assertEqual(keep["members"]["offset"], 0)
        self.assertEqual(keep["members"]["total"], 201)
        self.assertEqual(keep["members"]["denominator"], 201)
        self.assertEqual(len(keep["members"]["items"]), 200)
        self.assertEqual(keep["members"]["items"], keep_members[:200])
        self.assertEqual(
            [item["status"] for item in keep["members"]["items"]],
            ["verified"] * 200)
        self.assertEqual(keep_members[-1]["status"], "unknown")
        self.assertNotIn(keep_members[-1], keep["members"]["items"])
        self.assertEqual(keep["evidence"]["candidateCount"], 201)
        self.assertEqual(keep["evidence"]["manifestMemberCount"], 201)
        self.assertEqual(keep["evidence"]["items"], keep_external)
        self.assertEqual(len(keep["evidence"]["items"]), 201)
        self.assertEqual(
            keep["verification"]["statusCounts"]["unknown"], 1)
        truncated = pev.project_verification_projection(
            manifest_status="verified",
            manifest_denominator=1,
            external_items=keep_external,
            member_rows=keep["members"]["items"],
            limit=200,
            offset=0,
            include_verification_summary=True,
        )
        self.assertEqual(truncated["verification"]["status"], "verified")
        self.assertEqual(
            truncated["verification"]["statusCounts"]["unknown"], 0)
        self.assertNotEqual(
            truncated["verification"]["status"], keep["verification"]["status"])
        drop_members, drop_external, drop = _m201_projection(drop=True)
        self.assertEqual(drop["manifest"]["status"], "verified")
        self.assertEqual(drop["manifest"]["memberCount"], 200)
        self.assertEqual(drop["manifest"]["denominator"], 1)
        self.assertEqual(drop["verification"]["status"], "verified")
        self.assertEqual(
            _status_counts_tuple(drop["verification"]["statusCounts"]),
            (201, 0, 0, 0, 0, 201))
        self.assertEqual(drop["members"]["limit"], 200)
        self.assertEqual(drop["members"]["offset"], 0)
        self.assertEqual(drop["members"]["total"], 200)
        self.assertEqual(drop["members"]["denominator"], 200)
        self.assertEqual(len(drop["members"]["items"]), 200)
        self.assertEqual(drop["members"]["items"], drop_members)
        self.assertEqual(
            [item["status"] for item in drop["members"]["items"]],
            ["verified"] * 200)
        self.assertEqual(drop["evidence"]["candidateCount"], 201)
        self.assertEqual(drop["evidence"]["manifestMemberCount"], 200)
        self.assertEqual(drop["evidence"]["items"], drop_external)
        self.assertEqual(len(drop["evidence"]["items"]), 201)


class HttpEligibilityScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with BASELINE_PATH.open("r", encoding="utf-8") as handle:
            cls._baseline = json.load(handle)
        with GOLDEN_PATH.open("r", encoding="utf-8") as handle:
            cls._golden = json.load(handle)

    def _new_gap(self, result: dict) -> dict:
        self.assertEqual(result["eligibility_status"], 200)
        self.assertEqual(result["detail_status"], 200)
        return result["eligibility"]["gaps"]["artifactVerification"]

    def test_acceptance_rows_08_to_18_single_mvnv_evu_evn(self) -> None:
        expected = {
            "SINGLE-2MEM": {
                "status": "mixed", "counts": (2, 0, 0, 1, 0, 2),
                "old": {
                    "verifiedEvidenceCount": 1,
                    "manifestMemberVerifiedCount": 1,
                    "manifest.memberVerifiedCount": 1,
                },
            },
            "MVNV": {
                "status": "mixed", "counts": (1, 0, 0, 1, 0, 1),
                "old": {
                    "verifiedEvidenceCount": 0,
                    "manifestMemberVerifiedCount": None,
                    "manifest.memberVerifiedCount": 1,
                },
            },
            "EVU": {
                "status": "mixed", "counts": (1, 0, 0, 1, 0, 1),
                "old": {"verifiedEvidenceCount": 1},
            },
            "EVN": {
                "status": "mixed", "counts": (1, 0, 0, 0, 2, 1),
                "old": {"verifiedEvidenceCount": 1},
            },
        }
        for scenario, spec in expected.items():
            with self.subTest(scenario=scenario):
                result = _fetch_scenario(scenario)
                gap = self._new_gap(result)
                self.assertEqual(
                    result["eligibility"]["artifact"]["id"], ART_ID)
                self.assertEqual(gap["status"], spec["status"])
                counts = gap.get("statusCounts")
                self.assertIsInstance(counts, dict)
                self.assertEqual(
                    _status_counts_tuple(counts), spec["counts"])
                pev_gap = result["eligibility"]["perEvidenceGap"]
                old = spec["old"]
                if "verifiedEvidenceCount" in old:
                    self.assertEqual(
                        pev_gap["evidence"]["verifiedEvidenceCount"],
                        old["verifiedEvidenceCount"])
                if "manifestMemberVerifiedCount" in old:
                    self.assertEqual(
                        pev_gap["evidence"]
                        ["manifestMemberVerifiedCount"],
                        old["manifestMemberVerifiedCount"])
                if "manifest.memberVerifiedCount" in old:
                    self.assertEqual(
                        pev_gap["manifest"]["memberVerifiedCount"],
                        old["manifest.memberVerifiedCount"])

    def test_acceptance_rows_23_24_xm_http_status_and_counts(self) -> None:
        result = _fetch_scenario("XM")
        gap = self._new_gap(result)
        self.assertEqual(gap["status"], "mixed")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (1, 1, 0, 0, 0, 0))

    def test_acceptance_rows_37_38_39_61_62_production_http_baseline_detail(
            self) -> None:
        expected = {
            "G1-P": {
                "baseline_status": "verified", "new_status": "verified",
                "counts": (3, 0, 0, 0, 0, 1),
                "golden": "batch_verified_with_external",
            },
            "G2-P": {
                "baseline_status": "unverified", "new_status": "verified",
                "counts": (2, 0, 0, 0, 0, 1),
                "golden": "batch_verified",
            },
            "BR-P": {
                "baseline_status": "unverified", "new_status": "rejected",
                "counts": (0, 1, 0, 0, 1, 1),
                "golden": "batch_rejected",
            },
        }
        for scenario, spec in expected.items():
            with self.subTest(scenario=scenario):
                base = self._baseline["scenarios"][scenario]
                base_elig = base["eligibility"]["body"]
                base_detail = base["detail"]["body"]
                gap = base_elig["gaps"]["artifactVerification"]
                self.assertEqual(gap["status"], spec["baseline_status"])
                self.assertNotIn("statusCounts", gap)
                self.assertEqual(
                    base_elig["artifact"]["id"], ART_ID)
                self.assertEqual(
                    base_elig["perEvidenceGap"],
                    self._golden["scenarios"][spec["golden"]])
                self.assertEqual(
                    base_detail["perEvidenceGap"],
                    self._golden["scenarios"][spec["golden"]])

                live = _fetch_scenario(scenario)
                self.assertEqual(live["eligibility_status"], 200)
                self.assertEqual(live["detail_status"], 200)
                new_elig = live["eligibility"]
                new_gap = new_elig["gaps"]["artifactVerification"]
                self.assertEqual(new_gap["status"], spec["new_status"])
                self.assertEqual(
                    _status_counts_tuple(new_gap["statusCounts"]),
                    spec["counts"])
                new_elig_without = copy.deepcopy(new_elig)
                new_gap_without = copy.deepcopy(new_gap)
                new_gap_without.pop("status", None)
                new_gap_without.pop("statusCounts", None)
                base_gap_without = copy.deepcopy(gap)
                base_gap_without.pop("status", None)
                new_elig_without["gaps"]["artifactVerification"] = (
                    new_gap_without)
                base_elig_copy = copy.deepcopy(base_elig)
                base_elig_copy["gaps"]["artifactVerification"] = (
                    base_gap_without)
                self.assertEqual(new_elig_without, base_elig_copy)
                self.assertEqual(
                    new_elig["gaps"]["artifactVerification"]
                    ["status"], spec["new_status"])
                self.assertEqual(
                    new_elig["perEvidenceGap"],
                    self._golden["scenarios"][spec["golden"]])
                self.assertEqual(live["detail"], base_detail)
                self.assertEqual(
                    new_elig["artifact"]["id"], ART_ID)

    def test_acceptance_row_40_http_default_pagination_and_frozen_fields(
            self) -> None:
        from tests.test_per_evidence_read_model_golden import FIELD_PATHS
        live = _fetch_scenario("G1-P")
        gap = self._new_gap(live)
        self.assertEqual(gap["status"], "verified")
        self.assertEqual(
            _status_counts_tuple(gap["statusCounts"]),
            (3, 0, 0, 0, 0, 1))
        pev_gap = live["eligibility"]["perEvidenceGap"]
        self.assertEqual(pev_gap["members"]["limit"], 200)
        self.assertEqual(pev_gap["members"]["offset"], 0)
        self.assertEqual(len(pev_gap["members"]["items"]), 1)
        self.assertEqual(pev_gap["members"]["total"], 1)
        self.assertEqual(pev_gap["members"]["denominator"], 1)
        self.assertEqual(_field_paths(pev_gap), set(FIELD_PATHS))
        self.assertEqual(
            pev_gap, self._golden["scenarios"][
                "batch_verified_with_external"])

    def test_acceptance_rows_19_to_22_63_64_cv_cp_contract_http(self) -> None:
        with CV_CP_BASELINE_PATH.open("r", encoding="utf-8") as handle:
            cv_cp_baseline = json.load(handle)
        self.assertEqual(
            cv_cp_baseline["base_commit"],
            "714e44a49ed44e81eb9263bccf80040b02ec07cb")
        self.assertEqual(
            cv_cp_baseline["operation_times"],
            {
                "create": CONTRACT_FIXED_CREATE_TIME,
                "run": CONTRACT_FIXED_RUN_TIME,
            })
        cv = _contract_fixture_http(pending_only=False)
        self.assertEqual(cv["eligibility_status"], 200)
        self.assertEqual(cv["detail_status"], 200)
        self.assertEqual(
            cv["detail_status"],
            cv_cp_baseline["scenarios"]["CV"]["detail_status"])
        self.assertEqual(
            cv["detail"], cv_cp_baseline["scenarios"]["CV"]["detail"])
        gap = cv["eligibility"]["gaps"]["artifactVerification"]
        self.assertEqual(gap["status"], "verified")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (1, 0, 0, 0, 0, 0))
        detail = cv["detail"]
        self.assertEqual(detail["verifiedEvidenceCount"], 1)
        self.assertEqual(detail["verifiedEvidenceSetDigestVersion"], "v1")
        self.assertEqual(detail["latestVerifiedObservedAt"],
                         "2026-01-01T00:00:30+00:00")
        self.assertEqual(
            detail["perEvidenceGap"]["evidence"]["verifiedEvidenceCount"], 1)
        self.assertEqual(
            detail["perEvidenceGap"]["evidence"]["items"][0]["status"],
            "verified")
        self.assertEqual(
            detail["perEvidenceGap"]["evidence"]["items"][0]["verifiedAt"],
            CONTRACT_FIXED_RUN_TIME)
        self.assertEqual(
            detail["perEvidenceGap"]["evidence"]["items"][0]
            ["currentAttemptId"],
            cv_cp_baseline["scenarios"]["CV"]["detail"]["perEvidenceGap"]
            ["evidence"]["items"][0]["currentAttemptId"])
        cp = _contract_fixture_http(pending_only=True)
        self.assertEqual(cp["eligibility_status"], 200)
        self.assertEqual(cp["detail_status"], 200)
        self.assertEqual(
            cp["detail_status"],
            cv_cp_baseline["scenarios"]["CP"]["detail_status"])
        self.assertEqual(
            cp["detail"], cv_cp_baseline["scenarios"]["CP"]["detail"])
        cp_gap = cp["eligibility"]["gaps"]["artifactVerification"]
        self.assertEqual(cp_gap["status"], "unknown")
        self.assertEqual(_status_counts_tuple(cp_gap["statusCounts"]),
                         (0, 0, 0, 1, 0, 0))
        self.assertNotEqual(cp_gap["status"], "missing")
        self.assertEqual(
            cp["detail"]["perEvidenceGap"]["evidence"]["items"][0]["status"],
            "unknown")
        self.assertIsNone(
            cp["detail"]["perEvidenceGap"]["evidence"]["items"][0]
            ["verifiedAt"])
        self.assertEqual(
            cp["detail"]["perEvidenceGap"]["evidence"]["items"][0]
            ["currentAttemptId"],
            cv_cp_baseline["scenarios"]["CP"]["detail"]["perEvidenceGap"]
            ["evidence"]["items"][0]["currentAttemptId"])


class IsolationBatchTests(unittest.TestCase):
    def _iso_config(self, tmp_name: str):
        return _make_config(tmp_name, allowed=("verify-artifact",))

    def _seed_iso(self, tmp_name: str, scenario: str, *,
                  fixed_policy: bool) -> tuple:
        config = self._iso_config(tmp_name)
        _seed_database(
            scenario, config.db_path, config.objects_dir,
            fixed_policy=fixed_policy, presence=True)
        return config

    def _iso_http(self, scenario: str, *, fixed_policy: bool) -> dict:
        return _fetch_scenario(
            scenario, allowed=("verify-artifact",),
            fixed_policy=fixed_policy, presence=True)

    def _assert_iso_prereq(self, result: dict) -> None:
        self.assertEqual(result["eligibility_status"], 200)
        body = result["eligibility"]
        self.assertEqual(body["artifact"]["id"], ART_ID)
        pev_gap = body["perEvidenceGap"]
        self.assertEqual(
            pev_gap["members"]["items"][0]["predicateType"], CDX)
        self.assertEqual(pev_gap["members"]["total"], 1)
        gaps = body["gaps"]
        self.assertEqual(
            gaps["crlSbomObservation"]["status"], "available")
        self.assertEqual(
            gaps["crlVulnerabilityObservation"]["status"], "missing")
        self.assertEqual(
            gaps["crlObservationAttestation"]["status"], "invalid")
        self.assertIs(
            gaps["crlObservationAttestation"]["observationsComplete"],
            False)

    def _verify_op(self, body: dict) -> dict:
        for op in body["operations"]:
            if op["operationType"] == "verify-artifact":
                return op
        self.fail("verify-artifact operation missing")

    def test_acceptance_rows_48_to_52_iso_g2_http_legacy_recommendation(
            self) -> None:
        result = self._iso_http("ISO-G2", fixed_policy=False)
        self._assert_iso_prereq(result)
        gap = result["eligibility"]["gaps"]["artifactVerification"]
        self.assertEqual(gap["status"], "verified")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (2, 0, 0, 0, 0, 1))
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-isog2-")
        self.addCleanup(tmp.cleanup)
        config = self._seed_iso(tmp.name, "ISO-G2", fixed_policy=False)
        with _query_only_connection(config.db_path) as conn:
            legacy = compute_artifact_eligibility(
                conn, config, config.objects_dir, ART_ID)
        self.assertEqual(
            legacy["gaps"]["artifactVerification"]["status"], "missing")
        self.assertEqual(
            self._verify_op(result["eligibility"]),
            {
                "operationType": "verify-artifact",
                "eligible": True,
                "recommended": True,
                "reasonCode": "evidence_missing",
                "activeOperation": None,
            })

    def test_acceptance_row_53_iso_g2_planner_plan(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-isog2p-")
        self.addCleanup(tmp.cleanup)
        config = self._seed_iso(tmp.name, "ISO-G2", fixed_policy=False)
        with _query_only_connection(config.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, config.objects_dir, "fill-gaps", [ART_ID])
        item = plan["items"][0]
        self.assertEqual(item["artifactId"], ART_ID)
        self.assertEqual(item["itemStatus"], "planned")
        self.assertIsNone(item["reasonCode"])
        self.assertEqual(item["steps"], [
            {"action": "scan-artifact-vulnerabilities", "status": "blocked",
             "reason": "operation_type_disabled", "dependsOn": []},
            {"action": "attest-crl-observation", "status": "blocked",
             "reason": "operation_type_disabled",
             "dependsOn": [
                 "generate-artifact-sbom",
                 "scan-artifact-vulnerabilities"]},
            {"action": "verify-artifact", "status": "planned",
             "reason": None, "dependsOn": ["attest-crl-observation"]},
        ])

    def test_acceptance_row_54_iso_g2_coordinator_recheck_branch(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-isog2c-")
        self.addCleanup(tmp.cleanup)
        config = self._seed_iso(tmp.name, "ISO-G2", fixed_policy=False)
        with _query_only_connection(config.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, config.objects_dir, "fill-gaps", [ART_ID])
        with database.open_connection(config.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_batch_and_parent(
                    conn, config=config, objects_dir=config.objects_dir,
                    mode="fill-gaps", artifact_ids=[ART_ID],
                    plan_digest=plan["planDigest"],
                    idempotency_key="iso-g2-key",
                    requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        batch_id = created["batchId"]
        _materialize_item(
            config.db_path, config, config.objects_dir, batch_id, 1,
            plan["items"][0], "fill-gaps")
        with _query_only_connection(config.db_path) as conn:
            steps = {
                row["operation_type"]: dict(row)
                for row in conn.execute(
                    "SELECT s.operation_type, s.status, s.reason_code, "
                    "s.operation_id FROM artifact_evidence_batch_steps s "
                    "JOIN artifact_evidence_batch_items i "
                    "ON i.id = s.batch_item_id "
                    "WHERE i.batch_id = ?", (batch_id,)).fetchall()
            }
            child_verify = conn.execute(
                "SELECT COUNT(*) AS n FROM operations "
                "WHERE operation_type = 'verify-artifact'").fetchone()["n"]
        self.assertEqual(steps["verify-artifact"]["status"], "blocked")
        self.assertEqual(
            steps["verify-artifact"]["reason_code"], "dependency_failed")
        self.assertIsNone(steps["verify-artifact"]["operation_id"])
        self.assertEqual(child_verify, 0)

    def test_acceptance_rows_48_55_to_58_iso_br_http_legacy_recommendation(
            self) -> None:
        result = self._iso_http("ISO-BR", fixed_policy=True)
        self._assert_iso_prereq(result)
        gap = result["eligibility"]["gaps"]["artifactVerification"]
        self.assertEqual(gap["status"], "rejected")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (0, 1, 0, 0, 1, 1))
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-isobr-")
        self.addCleanup(tmp.cleanup)
        config = self._seed_iso(tmp.name, "ISO-BR", fixed_policy=True)
        with _query_only_connection(config.db_path) as conn:
            legacy = compute_artifact_eligibility(
                conn, config, config.objects_dir, ART_ID)
        self.assertEqual(
            legacy["gaps"]["artifactVerification"]["status"], "verified")
        self.assertEqual(
            self._verify_op(result["eligibility"]),
            {
                "operationType": "verify-artifact",
                "eligible": True,
                "recommended": False,
                "reasonCode": "up_to_date",
                "activeOperation": None,
            })

    def test_acceptance_row_59_iso_br_planner_plan(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-isobrp-")
        self.addCleanup(tmp.cleanup)
        config = self._seed_iso(tmp.name, "ISO-BR", fixed_policy=True)
        with _query_only_connection(config.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, config.objects_dir, "fill-gaps", [ART_ID])
        item = plan["items"][0]
        self.assertEqual(item["artifactId"], ART_ID)
        self.assertEqual(item["itemStatus"], "blocked")
        self.assertEqual(item["reasonCode"], "operation_type_disabled")
        self.assertEqual(item["steps"], [
            {"action": "scan-artifact-vulnerabilities", "status": "blocked",
             "reason": "operation_type_disabled", "dependsOn": []},
            {"action": "attest-crl-observation", "status": "blocked",
             "reason": "operation_type_disabled",
             "dependsOn": [
                 "generate-artifact-sbom",
                 "scan-artifact-vulnerabilities"]},
        ])

    def test_acceptance_row_60_iso_br_coordinator_recheck_branch(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-isobrc-")
        self.addCleanup(tmp.cleanup)
        config = self._seed_iso(tmp.name, "ISO-BR", fixed_policy=False)
        with _query_only_connection(config.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, config.objects_dir, "fill-gaps", [ART_ID])
        item = plan["items"][0]
        verify_plan = [
            step for step in item["steps"]
            if step["action"] == "verify-artifact"
        ]
        self.assertEqual(len(verify_plan), 1)
        self.assertEqual(verify_plan[0]["status"], "planned")
        with database.open_connection(config.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_batch_and_parent(
                    conn, config=config, objects_dir=config.objects_dir,
                    mode="fill-gaps", artifact_ids=[ART_ID],
                    plan_digest=plan["planDigest"],
                    idempotency_key="iso-br-key",
                    requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        batch_id = created["batchId"]
        with database.open_connection(config.db_path) as conn:
            _insert_fixed_policy(conn)
            conn.commit()
        _materialize_item(
            config.db_path, config, config.objects_dir, batch_id, 1,
            item, "fill-gaps")
        with _query_only_connection(config.db_path) as conn:
            steps = {
                row["operation_type"]: dict(row)
                for row in conn.execute(
                    "SELECT s.operation_type, s.status, s.reason_code, "
                    "s.operation_id FROM artifact_evidence_batch_steps s "
                    "JOIN artifact_evidence_batch_items i "
                    "ON i.id = s.batch_item_id "
                    "WHERE i.batch_id = ?", (batch_id,)).fetchall()
            }
            child_verify = conn.execute(
                "SELECT COUNT(*) AS n FROM operations "
                "WHERE operation_type = 'verify-artifact'").fetchone()["n"]
        self.assertEqual(
            steps["verify-artifact"]["status"], "already_satisfied")
        self.assertEqual(
            steps["verify-artifact"]["reason_code"], "already_satisfied")
        self.assertIsNone(steps["verify-artifact"]["operation_id"])
        self.assertEqual(child_verify, 0)


class ZeroSideEffectXroTests(unittest.TestCase):
    def _snapshot_tables(self, db_path: str) -> dict[str, list[dict]]:
        tables = {
            "operations": "id",
            "evidence_records": "id",
            "evidence_verification_records": "id",
            "verification_records": "id",
            "signed_manifest_objects": "id",
            "scope_repositories": "repository_uri",
            "artifacts": "id",
        }
        snapshot: dict[str, list[dict]] = {}
        with _query_only_connection(db_path) as conn:
            for table, order in tables.items():
                rows = conn.execute(
                    f"SELECT * FROM {table} ORDER BY {order} ASC").fetchall()
                snapshot[table] = [dict(row) for row in rows]
        return snapshot

    def test_acceptance_rows_103_to_107_xro_real_http_zero_side_effects(
            self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-xro-")
        self.addCleanup(tmp.cleanup)
        config = _make_config(tmp.name)
        _seed_database("G1-P", config.db_path, config.objects_dir)
        before_snapshot = self._snapshot_tables(config.db_path)
        observations: list[dict] = []
        external_calls: dict[str, int] = {}
        original_open = database.open_connection

        @contextlib.contextmanager
        def wrapped_open(db_path):
            with original_open(db_path) as conn:
                conn.execute("PRAGMA query_only = ON")
                record = {
                    "before": conn.total_changes,
                    "query_only": conn.execute(
                        "PRAGMA query_only").fetchone()[0],
                }
                observations.append(record)
                try:
                    yield conn
                finally:
                    record["after"] = conn.total_changes

        def counted(name: str, value=None):
            def _call(*_args, **_kwargs):
                external_calls[name] = external_calls.get(name, 0) + 1
                raise RuntimeError(f"unexpected external call: {name}")
            return _call

        with _http_server(config) as (host, port):
            client = http.client.HTTPConnection(host, port, timeout=10)
            client.connect()
            try:
                patches = [
                    mock.patch.object(
                        database, "open_connection", wrapped_open),
                    mock.patch(
                        "crl.verifier_client.VerifierClient",
                        counted("VerifierClient")),
                    mock.patch(
                        "crl.operations.signer_client.SignerClient",
                        counted("SignerClient")),
                    mock.patch(
                        "crl.collectors.harbor_client.HarborClient",
                        counted("HarborClient")),
                    mock.patch(
                        "crl.collectors.harbor_client.HarborInventoryClient",
                        counted("HarborInventoryClient")),
                    mock.patch(
                        "crl.http_transport.BoundedHTTPTransport",
                        counted("BoundedHTTPTransport")),
                    mock.patch(
                        "urllib.request.urlopen",
                        counted("urllib.request.urlopen")),
                    mock.patch(
                        "urllib.request.build_opener",
                        counted("urllib.request.build_opener")),
                    mock.patch(
                        "socket.create_connection",
                        counted("socket.create_connection")),
                ]
                for patcher in patches:
                    patcher.start()
                try:
                    client.request(
                        "GET",
                        f"/api/v1/artifacts/{ART_ID}/"
                        "operation-eligibility")
                    response = client.getresponse()
                    raw = response.read()
                    status = response.status
                finally:
                    for patcher in reversed(patches):
                        patcher.stop()
            finally:
                client.close()
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(observations), 1)
        for record in observations:
            self.assertEqual(record["query_only"], 1)
            self.assertEqual(record["after"] - record["before"], 0)
        body = json.loads(raw)
        gap = body["gaps"]["artifactVerification"]
        self.assertEqual(body["artifact"]["id"], ART_ID)
        self.assertEqual(status, 200)
        self.assertEqual(gap["status"], "verified")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (3, 0, 0, 0, 0, 1))
        after_snapshot = self._snapshot_tables(config.db_path)
        self.assertEqual(after_snapshot, before_snapshot)
        self.assertEqual(external_calls, {})


class CounterexampleTests(unittest.TestCase):
    def _golden_summary(self, scenario: str, *, limit: int = 200):
        from tests import test_per_evidence_read_model_golden as golden
        tmp = tempfile.TemporaryDirectory(
            prefix="crl-gap-display-counterexample-")
        self.addCleanup(tmp.cleanup)
        db_path = os.path.join(tmp.name, "crl.db")
        objects_dir = os.path.join(tmp.name, "objects")
        store = golden.build_fixture(scenario, db_path, objects_dir)
        with _query_only_connection(db_path) as conn:
            return pev.compute_per_evidence_gap_with_verification(
                conn, "art", basis=BASIS, object_store=store,
                limit=limit, offset=0)

    def test_counterexample_gap_manifest_verified(self) -> None:
        result = _fetch_scenario("SINGLE-2MEM")
        gap = result["eligibility"]["gaps"]["artifactVerification"]
        pev_gap = result["eligibility"]["perEvidenceGap"]
        self.assertEqual(pev_gap["manifest"]["status"], "verified")
        statuses = [
            item["status"] for item in pev_gap["members"]["items"]]
        self.assertIn("verified", statuses)
        self.assertIn("unknown", statuses)
        self.assertEqual(gap["status"], "mixed")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (2, 0, 0, 1, 0, 2))

    def test_counterexample_manifest_verified_no_verified_member(self) -> None:
        result = _fetch_scenario("MVNV")
        pev_gap = result["eligibility"]["perEvidenceGap"]
        gap = result["eligibility"]["gaps"]["artifactVerification"]
        self.assertEqual(pev_gap["manifest"]["status"], "verified")
        self.assertEqual(
            pev_gap["members"]["items"][0]["status"], "unknown")
        self.assertEqual(
            sum(1 for item in pev_gap["members"]["items"]
                if item["status"] == "verified"), 0)
        self.assertEqual(pev_gap["manifest"]["memberVerifiedCount"], 1)
        self.assertEqual(gap["status"], "mixed")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (1, 0, 0, 1, 0, 1))

    def test_counterexample_gap_mixed_counts(self) -> None:
        result = _fetch_scenario("XM")
        gap = result["eligibility"]["gaps"]["artifactVerification"]
        self.assertEqual(gap["status"], "mixed")
        self.assertEqual(_status_counts_tuple(gap["statusCounts"]),
                         (1, 1, 0, 0, 0, 0))

    def test_counterexample_gap_raw_status(self) -> None:
        _bp_gap, bp = self._golden_summary("batch_pending")
        _oo_gap, oo = self._golden_summary("object_only")
        self.assertEqual(bp["status"], "unverified")
        self.assertEqual(oo["status"], "not_covered")
        weird = pev.summarize_verification_status(
            "missing", ["weird_state"], [])
        self.assertEqual(weird["status"], "unknown")
        self.assertNotEqual(weird["status"], "missing")

    def test_counterexample_gap_no_regression(self) -> None:
        with BASELINE_PATH.open("r", encoding="utf-8") as handle:
            baseline = json.load(handle)
        with GOLDEN_PATH.open("r", encoding="utf-8") as handle:
            golden = json.load(handle)["scenarios"]
        pairs = {
            "G1-P": ("batch_verified_with_external", "verified"),
            "G2-P": ("batch_verified", "unverified"),
            "BR-P": ("batch_rejected", "unverified"),
        }
        for scenario, (golden_name, old_status) in pairs.items():
            with self.subTest(scenario=scenario):
                body = baseline["scenarios"][scenario]["eligibility"]["body"]
                self.assertEqual(
                    body["gaps"]["artifactVerification"]["status"],
                    old_status)
                self.assertEqual(body["perEvidenceGap"], golden[golden_name])
                self.assertEqual(
                    baseline["scenarios"][scenario]["detail"]["body"]
                    ["perEvidenceGap"], golden[golden_name])

    def test_counterexample_gap_member_201(self) -> None:
        keep_members, _keep_external, keep = _m201_projection(drop=False)
        _drop_members, _drop_external, drop = _m201_projection(drop=True)
        self.assertEqual(keep["manifest"]["memberCount"], 201)
        self.assertEqual(keep["manifest"]["denominator"], 1)
        self.assertEqual(keep["evidence"]["manifestMemberCount"], 201)
        self.assertEqual(keep["evidence"]["candidateCount"], 201)
        self.assertEqual(keep["members"]["total"], 201)
        self.assertEqual(keep["members"]["denominator"], 201)
        self.assertEqual(keep["members"]["items"], keep_members[:200])
        self.assertEqual(keep["verification"]["status"], "mixed")
        self.assertEqual(
            _status_counts_tuple(keep["verification"]["statusCounts"]),
            (201, 0, 0, 1, 0, 201))
        self.assertEqual(drop["manifest"]["memberCount"], 200)
        self.assertEqual(drop["manifest"]["denominator"], 1)
        self.assertEqual(drop["evidence"]["manifestMemberCount"], 200)
        self.assertEqual(drop["evidence"]["candidateCount"], 201)
        self.assertEqual(drop["members"]["total"], 200)
        self.assertEqual(drop["members"]["denominator"], 200)
        self.assertEqual(drop["verification"]["status"], "verified")
        self.assertEqual(
            _status_counts_tuple(drop["verification"]["statusCounts"]),
            (201, 0, 0, 0, 0, 201))
        gap, summary = self._golden_summary(
            "pagination", limit=1)
        self.assertEqual(summary["status"], "verified")
        self.assertEqual(_status_counts_tuple(summary["statusCounts"]),
                         (3, 0, 0, 0, 0, 2))
        self.assertEqual(len(gap["members"]["items"]), 1)
        self.assertEqual(gap["members"]["total"], 2)

    def test_counterexample_g2_legacy_missing(self) -> None:
        result = _fetch_scenario(
            "ISO-G2", allowed=("verify-artifact",), presence=True)
        body = result["eligibility"]
        self.assertEqual(
            body["gaps"]["artifactVerification"]["status"], "verified")
        self.assertEqual(
            _status_counts_tuple(
                body["gaps"]["artifactVerification"]["statusCounts"]),
            (2, 0, 0, 0, 0, 1))
        verify_op = [
            op for op in body["operations"]
            if op["operationType"] == "verify-artifact"][0]
        self.assertTrue(verify_op["recommended"])
        self.assertEqual(verify_op["reasonCode"], "evidence_missing")
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-ce-g2-")
        self.addCleanup(tmp.cleanup)
        config = _make_config(tmp.name, allowed=("verify-artifact",))
        _seed_database(
            "ISO-G2", config.db_path, config.objects_dir, presence=True)
        with _query_only_connection(config.db_path) as conn:
            legacy = compute_artifact_eligibility(
                conn, config, config.objects_dir, ART_ID)
            plan = compute_batch_plan(
                conn, config, config.objects_dir, "fill-gaps", [ART_ID])
        self.assertEqual(
            legacy["gaps"]["artifactVerification"]["status"], "missing")
        actions = {
            step["action"]: step for step in plan["items"][0]["steps"]}
        self.assertEqual(actions["verify-artifact"]["status"], "planned")

    def test_counterexample_br_legacy_verified(self) -> None:
        result = _fetch_scenario(
            "ISO-BR", allowed=("verify-artifact",),
            fixed_policy=True, presence=True)
        body = result["eligibility"]
        self.assertEqual(
            body["gaps"]["artifactVerification"]["status"], "rejected")
        self.assertEqual(
            _status_counts_tuple(
                body["gaps"]["artifactVerification"]["statusCounts"]),
            (0, 1, 0, 0, 1, 1))
        verify_op = [
            op for op in body["operations"]
            if op["operationType"] == "verify-artifact"][0]
        self.assertFalse(verify_op["recommended"])
        self.assertEqual(verify_op["reasonCode"], "up_to_date")
        tmp = tempfile.TemporaryDirectory(prefix="crl-gap-display-ce-br-")
        self.addCleanup(tmp.cleanup)
        config = _make_config(tmp.name, allowed=("verify-artifact",))
        _seed_database(
            "ISO-BR", config.db_path, config.objects_dir,
            fixed_policy=True, presence=True)
        with _query_only_connection(config.db_path) as conn:
            legacy = compute_artifact_eligibility(
                conn, config, config.objects_dir, ART_ID)
            plan = compute_batch_plan(
                conn, config, config.objects_dir, "fill-gaps", [ART_ID])
        self.assertEqual(
            legacy["gaps"]["artifactVerification"]["status"], "verified")
        actions = {
            step["action"]: step for step in plan["items"][0]["steps"]}
        self.assertNotIn("verify-artifact", actions)

    def test_counterexample_r4_f1_production_seed(self) -> None:
        canonical_seed = f"{REPOSITORY}:sha256:{ARTIFACT_DIGEST_HEX}"
        pipe_seed = f"{REPOSITORY}|{ARTIFACT_DIGEST_HEX}"
        self.assertEqual(
            "art-" + hashlib.sha256(canonical_seed.encode()).hexdigest(),
            EXPECTED_CANONICAL_ART_ID)
        self.assertEqual(
            "art-" + hashlib.sha256(pipe_seed.encode()).hexdigest(),
            EXPECTED_PIPE_ART_ID)
        self.assertEqual(CANONICAL_ARTIFACT_ID, EXPECTED_CANONICAL_ART_ID)
        self.assertEqual(PIPE_ARTIFACT_ID, EXPECTED_PIPE_ART_ID)
        self.assertNotEqual(CANONICAL_ARTIFACT_ID, PIPE_ARTIFACT_ID)
        self.assertEqual(ART_ID, EXPECTED_CANONICAL_ART_ID)
        with BASELINE_PATH.open("r", encoding="utf-8") as handle:
            baseline = json.load(handle)
        self.assertEqual(baseline["artifact_id"], ART_ID)
        self.assertEqual(
            baseline["pipe_artifact_id_rejected"], PIPE_ARTIFACT_ID)
        self.assertNotEqual(baseline["artifact_id"], PIPE_ARTIFACT_ID)
        artifact_row = SimpleNamespace(
            id=PIPE_ARTIFACT_ID, repository_uri=REPOSITORY,
            digest_algorithm="sha256", digest_hex=ARTIFACT_DIGEST_HEX,
            platform_os=None, platform_arch=None)
        self.assertNotEqual(
            _canonical_artifact_id(artifact_row), artifact_row.id)


if __name__ == "__main__":
    unittest.main()
