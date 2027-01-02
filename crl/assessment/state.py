from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import replace
from typing import Any

from ..evidence_types import (
    APPLICATION_OBSERVATION_PREDICATES, BASE_OBSERVATION_PREDICATES,
    SLSA_PREDICATE, observation_group_for_target, observation_predicates,
)
from .facts import AssessmentError, Facts, ObjectReader, is_hex64, is_timestamp

SBOM_PRED, VULN_PRED = BASE_OBSERVATION_PREDICATES
PRED_SHORT = {SBOM_PRED: "sbom", VULN_PRED: "vuln"}
APPLICATION_SHORT = {p: "application" for p in APPLICATION_OBSERVATION_PREDICATES}
DETAIL_PREDICATES = {**PRED_SHORT, SLSA_PREDICATE: "provenance"}
PRED_ORDER = {name: index for index, name in enumerate(DETAIL_PREDICATES.values())}
EXTERNAL_KIND = "external-bundle"
MANIFEST_KIND = "crl-observation-manifest"
MANIFEST_PREDICATE = "https://cyberresilience.local/attestations/crl-observation-manifest/v1"
SET_VERSION = "v1"
MAX_MANIFEST_OBJECT_BYTES = 8 * 1024 * 1024
MAX_ENVELOPE_BYTES = 24 * 1024 * 1024
MAX_STATEMENT_BYTES = 16 * 1024 * 1024
BASIS_FIELDS = (
    "precisePolicyDigest", "signerId", "publicKeySha256", "trustAnchorDigest",
)
SIX = ("verified", "rejected", "execution_error", "unknown", "not_covered", "unverified")


def _invalid() -> AssessmentError:
    return AssessmentError("invalid_assessment_projection")


def _json_load(raw: Any) -> tuple[Any, bool]:
    if not isinstance(raw, str) or not raw:
        return None, False
    try:
        return json.loads(raw), True
    except (ValueError, TypeError, RecursionError):
        return None, False


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _require_ts(value: Any) -> str:
    if not is_timestamp(value):
        raise _invalid()
    return value


def _nullable_ts(value: Any) -> str | None:
    if value is None:
        return None
    return _require_ts(value)


def _basis_tuple(payload: Any) -> tuple[str, str, str, str] | None:
    if isinstance(payload, dict):
        values = tuple(payload.get(key) for key in BASIS_FIELDS)
    elif isinstance(payload, (tuple, list)) and len(payload) == 4:
        values = tuple(payload)
    elif payload is not None and hasattr(payload, "keys") and hasattr(payload, "__getitem__"):
        try:
            values = tuple(payload[key] for key in BASIS_FIELDS)
        except (KeyError, IndexError, TypeError):
            return None
    else:
        return None
    if all(isinstance(item, str) and item for item in values):
        return values  # type: ignore[return-value]
    return None


def _record_basis(record: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(record.get(key) for key in (
        "precise_policy_digest", "signer_id",
        "public_key_sha256", "trust_anchor_digest",
    ))


def _member_identity(producer_id: str, predicate_type: str, statement_sha: str) -> str:
    return _canonical({
        "predicateType": predicate_type,
        "producerId": producer_id,
        "statementSha256": statement_sha,
    }).decode("utf-8")


def _op_key(op: dict[str, Any]) -> tuple[str, str]:
    return str(op.get("created_at") or ""), str(op.get("id") or "")


def _verify_target_ok(
    op: dict[str, Any], artifact: dict[str, Any],
    target_row: dict[str, Any] | None,
) -> bool:
    if target_row is None:
        return False
    row = op.get("row")
    body = op.get("body")
    if not isinstance(row, dict) or not isinstance(body, dict):
        return False
    target = body.get("target")
    if not isinstance(target, dict):
        return False
    statement_sha = target_row.get("statement_sha256")
    if not is_hex64(statement_sha):
        return False
    expected_digest = "sha256:" + statement_sha
    if row.get("target_uri") != artifact.get("repository_uri"):
        return False
    if row.get("target_digest") != expected_digest:
        return False
    if (
        target.get("kind") != "evidence"
        or target.get("artifactId") != artifact.get("id")
        or target.get("evidenceId") != target_row.get("id")
        or target.get("repositoryUri") != artifact.get("repository_uri")
        or target.get("digest") != expected_digest
    ):
        return False
    return (
        row.get("target_kind") == "evidence"
        and target_row.get("artifact_id") == artifact.get("id")
        and target_row.get("subject_uri") == artifact.get("repository_uri")
        and target_row.get("subject_digest_hex") == artifact.get("digest_hex")
    )


def _precise_target_ok(
    op: dict[str, Any], artifact: dict[str, Any],
) -> bool:
    row = op.get("row")
    if not isinstance(row, dict):
        return False
    request, _ = _json_load(row.get("request_json"))
    target = request.get("target") if isinstance(request, dict) else None
    if not isinstance(target, dict):
        return False
    digest_hex = artifact.get("digest_hex")
    if not is_hex64(digest_hex):
        return False
    expected_digest = "sha256:" + digest_hex
    return (
        row.get("target_kind") == "ociArtifact"
        and row.get("target_uri") == artifact.get("repository_uri")
        and row.get("target_digest") == expected_digest
        and target.get("kind") == "ociArtifact"
        and target.get("artifactId") == artifact.get("id")
        and target.get("repositoryUri") == artifact.get("repository_uri")
        and target.get("digest") == expected_digest
    )


def _precise_attempt_current(
    op: dict[str, Any], current_set: str,
    basis: tuple[str, str, str, str] | None,
) -> bool:
    status = op.get("status")
    terminal = status == "rejected" or _is_success(status) or _is_failure(status)
    return (
        not op.get("legacy")
        and not op.get("damaged")
        and terminal
        and op.get("set_digest") == current_set
        and op.get("set_version") == SET_VERSION
        and basis is not None and op.get("basis") == basis
    )


def _record_key(record: dict[str, Any]) -> tuple[str, str]:
    return str(record.get("created_at") or ""), str(record.get("id") or "")


def _current_members(
    evidence: list[dict[str, Any]], repository_uri: str, digest_hex: str,
    predicates: dict[str, str] = PRED_SHORT,
) -> list[dict[str, Any]]:
    selected: dict[str, dict[str, Any]] = {}
    for row in evidence:
        if row.get("subject_uri") != repository_uri:
            continue
        if row.get("subject_digest_hex") != digest_hex:
            continue
        if row.get("discovery_method") != "crl_observation":
            continue
        pred = row.get("predicate_type")
        if pred not in predicates:
            continue
        key = (str(row.get("last_seen_at") or ""), str(row.get("observed_at") or ""), str(row.get("id") or ""))
        old = selected.get(pred)
        if old is None:
            selected[pred] = row
        else:
            old_key = (str(old.get("last_seen_at") or ""), str(old.get("observed_at") or ""), str(old.get("id") or ""))
            if key > old_key:
                selected[pred] = row
    return [selected[pred] for pred in predicates if pred in selected]


def _set_digest(member_rows: list[dict[str, Any]]) -> str:
    deduped: dict[tuple[Any, Any], dict[str, Any]] = {}
    for row in member_rows:
        deduped.setdefault(
            (row.get("predicate_type"), row.get("statement_sha256")), row,
        )
    ordered = sorted(
        deduped.values(),
        key=lambda row: (
            str(row.get("producer_id") or ""),
            str(row.get("predicate_type") or ""),
            str(row.get("statement_sha256") or ""),
        ),
    )
    payload = [
        {
            "predicateType": row.get("predicate_type"),
            "producerId": row.get("producer_id"),
            "statementSha256": row.get("statement_sha256"),
        }
        for row in ordered
    ]
    return _sha256_hex(_canonical(payload))


def _evidence_identity(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        row.get("subject_uri"), row.get("subject_digest_hex"),
        row.get("predicate_type"), row.get("producer_id"),
        row.get("statement_sha256"),
    )


def _has_manifest_snapshot(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    if "manifestSnapshot" in payload:
        return True
    target = payload.get("target")
    return isinstance(target, dict) and "manifestSnapshot" in target


def _parse_verify_op(op: dict[str, Any]) -> dict[str, Any]:
    payload, parsed = _json_load(op.get("request_json"))
    body = payload if isinstance(payload, dict) else None
    kind: str | None = None
    target_eid: str | None = None
    snapshot: tuple[str, str] | None = None
    attempt_basis: tuple[str, str, str, str] | None = None
    legacy = False
    if body is not None:
        legacy = _has_manifest_snapshot(body)
        target = body.get("target")
        if isinstance(target, dict) and isinstance(target.get("evidenceId"), str):
            target_eid = target["evidenceId"]
        request = body.get("verificationRequest")
        if isinstance(request, dict):
            raw_kind = request.get("kind")
            if isinstance(raw_kind, str):
                kind = raw_kind
            request_basis = _basis_tuple(request.get("expectedBasis"))
        else:
            request_basis = None
        if kind is None and isinstance(body.get("kind"), str):
            kind = body["kind"]
        attempt_basis = _basis_tuple(body.get("expectedBasis")) or request_basis
        snap_value = body.get("manifestVerificationSnapshot")
        if not isinstance(snap_value, dict):
            snap_value = body.get("snapshot")
        if isinstance(snap_value, dict):
            sd = snap_value.get("setDigest")
            sv = snap_value.get("setDigestVersion")
            if isinstance(sd, str) and isinstance(sv, str) and sd and sv:
                snapshot = (sd, sv)
    return {
        "row": op, "id": str(op.get("id") or ""),
        "created_at": str(op.get("created_at") or ""),
        "status": str(op.get("status") or ""),
        "kind": kind, "target_eid": target_eid, "snapshot": snapshot,
        "attempt_basis": attempt_basis, "legacy": legacy,
        "payload_ok": parsed, "body": body,
    }


def _parse_precise_op(op: dict[str, Any]) -> dict[str, Any]:
    request, _ = _json_load(op.get("request_json"))
    result, result_ok = _json_load(op.get("result_json"))
    payload = result if isinstance(result, dict) else None
    group = request.get("observationGroup") if isinstance(request, dict) else None
    legacy = group is None and _has_manifest_snapshot(request)
    damaged = not detail_ok(payload)
    basis = _basis_tuple(payload)
    set_digest = payload.get("setDigest") if isinstance(payload, dict) else None
    set_version = payload.get("setDigestVersion") if isinstance(payload, dict) else None
    manifest_status = payload.get("manifestStatus") if isinstance(payload, dict) else None
    return {
        "row": op, "id": str(op.get("id") or ""),
        "created_at": str(op.get("created_at") or ""),
        "status": str(op.get("status") or ""),
        "legacy": legacy, "group": group, "damaged": damaged, "payload": payload,
        "result_ok": result_ok, "basis": basis,
        "set_digest": set_digest if isinstance(set_digest, str) and set_digest else None,
        "set_version": set_version if isinstance(set_version, str) and set_version else None,
        "manifest_status": manifest_status if isinstance(manifest_status, str) else None,
    }


def detail_ok(payload: Any) -> bool:
    return isinstance(payload, dict) and payload.get("preciseAttestation") is True


def _latest_from_groups(
    records: dict[tuple[Any, Any, Any], list[dict[str, Any]]],
    op_id: str, scope: str, kind: str,
) -> dict[str, Any] | None:
    rows = records.get((op_id, scope, kind), [])
    if not rows:
        return None
    return max(rows, key=_record_key)


def _check_object_ref(
    sha: Any, size: Any, uri: Any, max_bytes: int, reader: ObjectReader,
) -> str:
    if not is_hex64(sha):
        return "content_mismatch"
    if type(size) is not int or size < 0 or size > max_bytes:
        return "content_mismatch"
    if (
        uri != "objects://sha256/" + sha
        and uri != "objects://sha256/" + sha[:2] + "/" + sha[2:]
    ):
        return "content_mismatch"
    kind, data = reader.read(sha)
    if kind == "missing":
        return "object_missing"
    if kind != "ok":
        return "object_unreadable" if kind == "unreadable" else "content_mismatch"
    if data is None or not isinstance(data, (bytes, bytearray)):
        return "content_mismatch"
    if len(data) != size or _sha256_hex(bytes(data)) != sha:
        return "content_mismatch"
    return "ok"


def _evidence_objects_reason(row: dict[str, Any], reader: ObjectReader) -> str | None:
    envelope = _check_object_ref(
        row.get("envelope_sha256"), row.get("envelope_size_bytes"),
        row.get("envelope_storage_uri"), MAX_ENVELOPE_BYTES, reader,
    )
    statement = _check_object_ref(
        row.get("statement_sha256"), row.get("statement_size_bytes"),
        row.get("statement_storage_uri"), MAX_STATEMENT_BYTES, reader,
    )
    for item in (envelope, statement):
        if item == "object_missing":
            return "object_missing"
    for item in (envelope, statement):
        if item == "object_unreadable":
            return "object_unreadable"
    for item in (envelope, statement):
        if item != "ok":
            return "content_mismatch"
    return None


def _member_list_from_predicate(predicate: dict[str, Any]) -> list[dict[str, str]] | None:
    raw = predicate.get("members")
    if raw is None:
        raw = predicate.get("manifestMembers")
    if raw is None:
        raw = predicate.get("evidence")
    if not isinstance(raw, list):
        return None
    result: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            return None
        producer = item.get("producerId", item.get("producer_id"))
        pred = item.get("predicateType", item.get("predicate_type"))
        sha = item.get("statementSha256", item.get("statement_sha256"))
        if isinstance(sha, str) and sha.startswith("sha256:"):
            sha = sha[len("sha256:"):]
        if not all(isinstance(v, str) and v for v in (producer, pred, sha)):
            return None
        result.append({
            "producerId": producer, "predicateType": pred,
            "statementSha256": sha,
        })
    return result


def _compute_members_set(members: list[dict[str, str]]) -> str:
    deduped: dict[tuple[str, str], dict[str, str]] = {}
    for item in members:
        deduped.setdefault((item["predicateType"], item["statementSha256"]), item)
    ordered = sorted(
        deduped.values(),
        key=lambda m: (m["producerId"], m["predicateType"], m["statementSha256"]),
    )
    return _sha256_hex(_canonical(ordered))


def _subject_fields(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    subject = obj.get("subject")
    if isinstance(subject, list) and subject and isinstance(subject[0], dict):
        first = subject[0]
        name = first.get("name")
        digest = first.get("digest")
        sha = digest.get("sha256") if isinstance(digest, dict) else None
        return (
            name if isinstance(name, str) else None,
            sha if isinstance(sha, str) else None,
        )
    if isinstance(subject, dict):
        name = subject.get("name")
        digest = subject.get("digest")
        sha = digest.get("sha256") if isinstance(digest, dict) else None
        return (
            name if isinstance(name, str) else None,
            sha if isinstance(sha, str) else None,
        )
    name = obj.get("subjectName")
    sha = obj.get("subjectDigestHex")
    return (
        name if isinstance(name, str) else None,
        sha if isinstance(sha, str) else None,
    )


def _derive_manifest(
    raw: bytes, artifact: dict[str, Any], expected_manifest: str,
    expected_set: str,
) -> str:
    try:
        outer = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "projection_invalid"
    if not isinstance(outer, dict):
        return "projection_invalid"
    statement: Any = outer
    if isinstance(outer.get("dsseEnvelope"), dict):
        envelope = outer["dsseEnvelope"]
        encoded = envelope.get("payload")
        if not isinstance(encoded, str):
            return "projection_invalid"
        try:
            decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
            statement = json.loads(decoded.decode("utf-8"))
        except (ValueError, TypeError, UnicodeDecodeError, binascii.Error, RecursionError):
            return "projection_invalid"
    elif isinstance(outer.get("payload"), str) and outer.get("payloadType") is not None:
        try:
            decoded = base64.b64decode(outer["payload"].encode("ascii"), validate=True)
            statement = json.loads(decoded.decode("utf-8"))
        except (ValueError, TypeError, UnicodeDecodeError, binascii.Error, RecursionError):
            return "projection_invalid"
    if not isinstance(statement, dict):
        return "projection_invalid"
    predicate_type = statement.get("predicateType")
    if predicate_type is None:
        predicate_type = outer.get("predicateType")
    if predicate_type != MANIFEST_PREDICATE:
        return "object_mismatch"
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        if isinstance(outer.get("predicate"), dict) and statement is not outer:
            predicate = outer["predicate"]
        else:
            predicate = statement
    manifest_sha = _sha256_hex(_canonical(predicate))
    if manifest_sha != expected_manifest:
        return "object_mismatch"
    members = _member_list_from_predicate(predicate)
    declared_set = predicate.get("setDigest")
    if declared_set is None:
        declared_set = predicate.get("set_digest")
    declared_version = predicate.get("setDigestVersion")
    if declared_version is None:
        declared_version = predicate.get("set_digest_version")
    if members is not None:
        computed = _compute_members_set(members)
        if isinstance(declared_set, str) and declared_set != computed:
            return "object_mismatch"
        effective_set = computed
    else:
        effective_set = declared_set if isinstance(declared_set, str) else None
    if effective_set != expected_set:
        return "object_mismatch"
    effective_version = declared_version if isinstance(declared_version, str) else SET_VERSION
    if effective_version != SET_VERSION:
        return "object_mismatch"
    expected_name = artifact["repository_uri"][len("oci://"):] \
        if artifact["repository_uri"].startswith("oci://") else artifact["repository_uri"]
    name, subject_sha = _subject_fields(statement)
    if name is None or subject_sha is None:
        pname, psha = _subject_fields(predicate)
        name = name or pname
        subject_sha = subject_sha or psha
    if isinstance(subject_sha, str) and subject_sha.startswith("sha256:"):
        subject_sha = subject_sha[len("sha256:"):]
    if name != expected_name or subject_sha != artifact["digest_hex"]:
        return "object_mismatch"
    return "ok"


def _signed_row_result(
    manifests: list[dict[str, Any]], artifact: dict[str, Any],
    sig_obj: Any, manifest_sha: Any, set_digest: str,
    basis: tuple[str, str, str, str], reader: ObjectReader,
) -> tuple[str, dict[str, Any] | None]:
    if not is_hex64(sig_obj) or not is_hex64(manifest_sha):
        return "binding_fail", None
    same_sig = [
        row for row in manifests
        if row.get("signature_object_sha256") == sig_obj
    ]
    if not same_sig:
        return "object_missing", None
    kind, data = reader.read(sig_obj)
    if kind == "missing":
        return "object_missing", None
    if kind == "unreadable":
        return "object_unreadable", None
    if kind != "ok" or data is None or not isinstance(data, (bytes, bytearray)):
        return "object_mismatch", None
    row = max(same_sig, key=lambda r: (str(r.get("created_at") or ""), str(r.get("id") or "")))
    if (
        row.get("artifact_id") != artifact.get("id")
        or row.get("subject_uri") != artifact.get("repository_uri")
        or row.get("subject_digest_hex") != artifact.get("digest_hex")
        or row.get("manifest_sha256") != manifest_sha
        or row.get("set_digest") != set_digest
        or row.get("set_digest_version") != SET_VERSION
    ):
        return "object_mismatch", None
    if (
        row.get("signer_id") != basis[1]
        or row.get("public_key_sha256") != basis[2]
    ):
        return "object_mismatch", None
    size = row.get("size_bytes")
    storage = row.get("storage_uri")
    if (
        type(size) is not int or size <= 0 or size > MAX_MANIFEST_OBJECT_BYTES
        or storage != "objects://sha256/" + sig_obj
    ):
        return "object_mismatch", None
    if len(data) != size or _sha256_hex(bytes(data)) != sig_obj:
        return "object_mismatch", None
    derived = _derive_manifest(data, artifact, manifest_sha, set_digest)
    if derived != "ok":
        return derived, None
    return "ok", row


def _record_verified_at(record: dict[str, Any]) -> str | None:
    value = record.get("verified_at")
    return _nullable_ts(value)


def _single_record_binding(
    op: dict[str, Any], target_eid: str, artifact: dict[str, Any],
    current_set: str, basis: tuple[str, str, str, str] | None,
    records_idx: dict[tuple[Any, Any, Any], list[dict[str, Any]]],
    manifests: list[dict[str, Any]], reader: ObjectReader,
) -> tuple[str, str | None]:
    record = _latest_from_groups(records_idx, op["id"], "single", MANIFEST_KIND)
    if record is None or record.get("status") != "verified":
        return "binding_fail", None
    if (
        record.get("artifact_id") != artifact.get("id")
        or record.get("evidence_id") != target_eid
        or record.get("operation_id") != op["id"]
        or record.get("set_digest") != current_set
        or record.get("set_digest_version") != SET_VERSION
    ):
        return "binding_fail", None
    if basis is None or _record_basis(record) != tuple(basis):
        return "binding_fail", None
    sig = record.get("signature_object_sha256")
    manifest_sha = record.get("manifest_sha256")
    if not is_hex64(sig) or not is_hex64(manifest_sha):
        return "binding_fail", None
    outcome, row = _signed_row_result(
        manifests, artifact, sig, manifest_sha, current_set, basis, reader,
    )
    if outcome != "ok" or row is None:
        return outcome, None
    return "ok", _record_verified_at(record)


def _member_record_binding(
    op: dict[str, Any], target_eid: str, member_identity: str,
    artifact: dict[str, Any], current_set: str,
    basis: tuple[str, str, str, str] | None,
    records_idx: dict[tuple[Any, Any, Any], list[dict[str, Any]]],
    manifests: list[dict[str, Any]], reader: ObjectReader,
) -> tuple[str, str | None]:
    record = _latest_from_groups(records_idx, op["id"], "single", MANIFEST_KIND)
    if record is None or record.get("status") != "verified":
        return "binding_fail", None
    if (
        record.get("artifact_id") != artifact.get("id")
        or record.get("operation_id") != op["id"]
        or record.get("evidence_id") != target_eid
        or record.get("set_digest") != current_set
        or record.get("set_digest_version") != SET_VERSION
        or record.get("member_identity") != member_identity
    ):
        return "binding_fail", None
    if basis is None or _record_basis(record) != tuple(basis):
        return "binding_fail", None
    sig = record.get("signature_object_sha256")
    manifest_sha = record.get("manifest_sha256")
    if not is_hex64(sig) or not is_hex64(manifest_sha):
        return "binding_fail", None
    outcome, row = _signed_row_result(
        manifests, artifact, sig, manifest_sha, current_set, basis, reader,
    )
    if outcome != "ok" or row is None:
        return outcome, None
    return "ok", _record_verified_at(record)


def _make_manifest_state(
    status: str, currentness: str, reason: str | None, source: str,
    attempt_id: str | None, verified_at: str | None,
) -> dict[str, Any]:
    return {
        "status": status, "currentness": currentness, "reason": reason,
        "source": source, "attemptId": attempt_id, "verifiedAt": verified_at,
    }


def _object_failure_state(
    reason: str, source: str, attempt_id: str | None = None,
) -> dict[str, Any]:
    if reason == "object_missing":
        return _make_manifest_state("missing", "unknown", "object_missing", source, attempt_id, None)
    mapped = {
        "object_unreadable": "object_unreadable",
        "object_mismatch": "object_mismatch",
        "projection_invalid": "projection_invalid",
        "binding_fail": "binding_or_projection_unavailable",
    }.get(reason, "projection_invalid")
    return _make_manifest_state("unknown", "unknown", mapped, source, attempt_id, None)


def _is_pending(status: str) -> bool:
    return status in ("queued", "running", "pending")


def _is_success(status: str) -> bool:
    return status in ("succeeded", "completed")


def _is_failure(status: str) -> bool:
    return status in ("failed", "cancelled", "canceled", "error")


def _manifest_branch(
    facts: Facts, latest_man: dict[str, Any] | None,
    evidence_by_id: dict[str, dict[str, Any]], current_set: str,
    records_idx: dict[tuple[Any, Any, Any], list[dict[str, Any]]],
    basis: tuple[str, str, str, str] | None = None,
) -> tuple[str, dict[str, Any] | None, bool]:
    artifact = facts.artifact
    assert artifact is not None
    if basis is None:
        basis = _basis_tuple(facts.basis)
    if latest_man is None:
        return "none", None, False
    if latest_man["legacy"]:
        return "none", None, False
    op_id = latest_man["id"]
    status = latest_man["status"]
    kind = latest_man["kind"]
    if kind != MANIFEST_KIND:
        state = _make_manifest_state(
            "unknown", "unknown", "projection_invalid", "single", op_id, None,
        )
        return "final", state, False
    target_eid = latest_man["target_eid"]
    target_exists = isinstance(target_eid, str) and target_eid in evidence_by_id
    snap_ok = latest_man["snapshot"] == (current_set, SET_VERSION)
    basis_ok = basis is not None and latest_man["attempt_basis"] == basis
    qualified = bool(target_exists and snap_ok and basis_ok)
    if _is_pending(status) and qualified:
        state = _make_manifest_state("unknown", "current", None, "single", op_id, None)
        return "final", state, qualified
    if not qualified:
        if basis is None:
            state = _make_manifest_state(
                "unknown", "unknown", "basis_unavailable", "single", op_id, None,
            )
            return "final", state, False
        snapshot_old = latest_man["snapshot"] is not None \
            and latest_man["snapshot"] != (current_set, SET_VERSION)
        basis_old = latest_man["attempt_basis"] is not None \
            and latest_man["attempt_basis"] != basis
        if target_exists and (snapshot_old or basis_old):
            state = _make_manifest_state(
                "not_covered", "stale", None, "single", op_id, None,
            )
            return "history_single", state, False
        state = _make_manifest_state(
            "unknown", "unknown", "binding_or_projection_unavailable",
            "single", op_id, None,
        )
        return "final", state, False
    result, result_ok = _json_load(latest_man["row"].get("result_json"))
    result_dict = result if isinstance(result, dict) else None
    if _is_failure(status):
        if result_dict is None:
            state = _make_manifest_state(
                "unknown", "unknown", "projection_invalid", "single", op_id, None,
            )
        elif result_dict.get("manifestStatus") == "rejected":
            state = _make_manifest_state("rejected", "current", None, "single", op_id, None)
        else:
            state = _make_manifest_state(
                "execution_error", "current", None, "single", op_id, None,
            )
        return "final", state, True
    if status == "rejected":
        if result_dict is None:
            state = _make_manifest_state(
                "unknown", "unknown", "projection_invalid", "single", op_id, None,
            )
        else:
            state = _make_manifest_state("rejected", "current", None, "single", op_id, None)
        return "final", state, True
    if not _is_success(status):
        state = _make_manifest_state(
            "execution_error", "current", None, "single", op_id, None,
        )
        return "final", state, True
    if result_dict is None:
        state = _make_manifest_state(
            "unknown", "unknown", "projection_invalid", "single", op_id, None,
        )
        return "final", state, True
    ms = result_dict.get("manifestStatus")
    if ms == "rejected":
        state = _make_manifest_state("rejected", "current", None, "single", op_id, None)
        return "final", state, True
    if ms == "verified":
        assert target_eid is not None
        outcome, verified_at = _single_record_binding(
            latest_man, target_eid, artifact, current_set, basis,
            records_idx, facts.manifests, facts.reader,
        )
        if outcome == "ok":
            state = _make_manifest_state(
                "verified", "current", None, "single", op_id, verified_at,
            )
        elif outcome == "binding_fail":
            state = _make_manifest_state(
                "unknown", "unknown", "binding_or_projection_unavailable",
                "single", op_id, None,
            )
        else:
            state = _object_failure_state(outcome, "single", op_id)
        return "final", state, True
    if isinstance(ms, str) and ms in (
        "execution_error", "unknown", "not_covered", "missing", "not_applicable",
    ):
        state = _make_manifest_state("unknown", "current", None, "single", op_id, None)
        return "final", state, True
    state = _make_manifest_state(
        "unknown", "unknown", "projection_invalid", "single", op_id, None,
    )
    return "final", state, True


def _precise_branch(
    facts: Facts, latest_precise: dict[str, Any] | None,
    current_set: str,
    basis: tuple[str, str, str, str] | None = None,
) -> tuple[str, dict[str, Any] | None]:
    if latest_precise is None or latest_precise["legacy"]:
        return "none", None
    artifact = facts.artifact
    assert artifact is not None
    if basis is None:
        basis = _basis_tuple(facts.basis)
    op_id = latest_precise["id"]
    if basis is None:
        return "final", _make_manifest_state(
            "unknown", "unknown", "basis_unavailable", "precise", op_id, None,
        )
    status = latest_precise["status"]
    payload = latest_precise["payload"]
    if latest_precise["damaged"] or _is_pending(status):
        return "final", _make_manifest_state(
            "unknown", "unknown", "ownership_indeterminate", "precise", op_id, None,
        )
    complete = (
        isinstance(latest_precise["set_digest"], str)
        and isinstance(latest_precise["set_version"], str)
        and latest_precise["basis"] is not None
    )
    if not complete:
        return "final", _make_manifest_state(
            "unknown", "unknown", "ownership_indeterminate", "precise", op_id, None,
        )
    if (
        latest_precise["set_digest"] != current_set
        or latest_precise["set_version"] != SET_VERSION
        or latest_precise["basis"] != basis
    ):
        return "final", _make_manifest_state(
            "not_covered", "stale", None, "precise", op_id, None,
        )
    ms = latest_precise["manifest_status"]
    if _is_failure(status) or status == "rejected":
        if status == "rejected" or ms == "rejected":
            state = _make_manifest_state("rejected", "current", None, "precise", op_id, None)
        else:
            state = _make_manifest_state(
                "execution_error", "current", None, "precise", op_id, None,
            )
        return "final", state
    if not _is_success(status):
        return "final", _make_manifest_state(
            "unknown", "unknown", "ownership_indeterminate", "precise", op_id, None,
        )
    if ms == "rejected":
        return "final", _make_manifest_state(
            "rejected", "current", None, "precise", op_id, None,
        )
    if ms != "verified":
        if isinstance(ms, str):
            return "final", _make_manifest_state(
                "unknown", "current", None, "precise", op_id, None,
            )
        return "final", _make_manifest_state(
            "unknown", "unknown", "projection_invalid", "precise", op_id, None,
        )
    assert isinstance(payload, dict)
    sig = payload.get("signatureObjectSha256")
    manifest_sha = payload.get("manifestSha256")
    if not is_hex64(sig) or not is_hex64(manifest_sha):
        return "final", _make_manifest_state(
            "unknown", "unknown", "binding_or_projection_unavailable",
            "precise", op_id, None,
        )
    outcome, row = _signed_row_result(
        facts.manifests, artifact, sig, manifest_sha, current_set, basis, facts.reader,
    )
    if outcome == "ok" and row is not None:
        verified_at = _require_ts(row.get("created_at"))
        return "final", _make_manifest_state(
            "verified", "current", None, "precise", op_id, verified_at,
        )
    if outcome == "binding_fail":
        return "final", _make_manifest_state(
            "unknown", "unknown", "binding_or_projection_unavailable",
            "precise", op_id, None,
        )
    return "final", _object_failure_state(outcome, "precise", op_id)


def _row_current_candidate(
    row: dict[str, Any], artifact: dict[str, Any], current_set: str,
    basis: tuple[str, str, str, str],
) -> bool:
    return (
        row.get("subject_uri") == artifact.get("repository_uri")
        and row.get("subject_digest_hex") == artifact.get("digest_hex")
        and row.get("set_digest") == current_set
        and row.get("set_digest_version") == SET_VERSION
        and row.get("signer_id") == basis[1]
        and row.get("public_key_sha256") == basis[2]
    )


def _object_only_branch(
    facts: Facts, current_set: str, has_members: bool,
    basis: tuple[str, str, str, str] | None = None,
) -> dict[str, Any]:
    artifact = facts.artifact
    assert artifact is not None
    if basis is None:
        basis = _basis_tuple(facts.basis)
    rows = facts.manifests
    if basis is None:
        if rows:
            return _make_manifest_state(
                "not_covered", "unknown", "basis_unavailable",
                "object_only", None, None,
            )
        if has_members:
            return _make_manifest_state(
                "missing", "unknown", "manifest_missing", "none", None, None,
            )
        return _make_manifest_state(
            "missing", "not_applicable", "manifest_missing", "none", None, None,
        )
    current_rows = [
        row for row in rows if _row_current_candidate(row, artifact, current_set, basis)
    ]
    if current_rows:
        row = max(current_rows, key=lambda r: (str(r.get("created_at") or ""), str(r.get("id") or "")))
        sig = row.get("signature_object_sha256")
        manifest_sha = row.get("manifest_sha256")
        outcome, valid_row = _signed_row_result(
            [row], artifact, sig, manifest_sha, current_set, basis, facts.reader,
        )
        if outcome == "ok" and valid_row is not None:
            return _make_manifest_state(
                "not_covered", "unknown", None, "object_only", None, None,
            )
        if outcome == "binding_fail":
            outcome = "object_mismatch"
        return _object_failure_state(outcome, "object_only")
    if rows:
        return _make_manifest_state(
            "not_covered", "stale", None, "object_only", None, None,
        )
    if has_members:
        return _make_manifest_state(
            "missing", "unknown", "manifest_missing", "none", None, None,
        )
    return _make_manifest_state(
        "missing", "not_applicable", "manifest_missing", "none", None, None,
    )


def _effective_times(facts: Facts) -> tuple[
    dict[str, str], dict[str, str], dict[str, str],
]:
    by_vendor: dict[str, str] = {}
    by_ref: dict[str, str] = {}
    for audit in facts.audits:
        if audit.get("active") != 1:
            continue
        values: list[str] = []
        for column in ("last_seen_at", "last_attempted_at", "first_verified_at"):
            value = audit.get(column)
            if value is not None:
                values.append(_require_ts(value))
        if not values:
            continue
        latest = max(values)
        vendor = audit.get("vendor_id")
        if isinstance(vendor, str):
            old = by_vendor.get(vendor)
            if old is None or latest > old:
                by_vendor[vendor] = latest
        ref = audit.get("referrer_record_id")
        if isinstance(ref, str):
            old = by_ref.get(ref)
            if old is None or latest > old:
                by_ref[ref] = latest
    by_digest: dict[str, str] = {}
    for declaration in facts.declarations:
        value = declaration.get("verified_at")
        if value is None:
            value = declaration.get("declared_at")
        if value is None:
            continue
        checked = _require_ts(value)
        source = declaration.get("source_digest")
        if not isinstance(source, str):
            continue
        old = by_digest.get(source)
        if old is None or checked > old:
            by_digest[source] = checked
    return by_vendor, by_ref, by_digest


def _external_outcome(
    row: dict[str, Any], op: dict[str, Any] | None,
    facts: Facts, records_idx: dict[tuple[Any, Any, Any], list[dict[str, Any]]],
    basis: tuple[str, str, str, str] | None = None,
) -> dict[str, Any] | None:
    if op is None or op["kind"] != EXTERNAL_KIND:
        return None
    artifact = facts.artifact
    assert artifact is not None
    if basis is None:
        basis = _basis_tuple(facts.basis)
    op_id = op["id"]
    if _is_pending(op["status"]):
        return {
            "status": "unknown", "source": "external", "verifiedAt": None,
            "attemptId": op_id,
        }
    record = _latest_from_groups(records_idx, op_id, "single", EXTERNAL_KIND)
    if record is None:
        return {
            "status": "unknown", "source": "external", "verifiedAt": None,
            "attemptId": op_id,
        }
    rec_status = record.get("status")
    if rec_status not in ("verified", "rejected", "execution_error"):
        return {
            "status": "unknown", "source": "external", "verifiedAt": None,
            "attemptId": op_id,
        }
    if (
        record.get("evidence_id") != row.get("id")
        or record.get("artifact_id") != artifact.get("id")
        or record.get("operation_id") != op_id
        or basis is None
        or op["attempt_basis"] != basis
        or _record_basis(record) != tuple(basis)
    ):
        return {
            "status": "unknown", "source": "external", "verifiedAt": None,
            "attemptId": op_id,
        }
    verified_at = _record_verified_at(record)
    if rec_status == "execution_error":
        return {
            "status": "execution_error", "source": "external",
            "verifiedAt": verified_at, "attemptId": op_id,
        }
    if _evidence_objects_reason(row, facts.reader) is not None:
        return {
            "status": "unknown", "source": "external", "verifiedAt": None,
            "attemptId": op_id,
        }
    sig = record.get("signature_object_sha256")
    if not is_hex64(sig) or sig != row.get("envelope_sha256"):
        return {
            "status": "unknown", "source": "external", "verifiedAt": None,
            "attemptId": op_id,
        }
    manifest_sha = record.get("manifest_sha256")
    if manifest_sha is not None:
        if not is_hex64(manifest_sha):
            return {
                "status": "unknown", "source": "external", "verifiedAt": None,
                "attemptId": op_id,
            }
        kind, data = facts.reader.read(manifest_sha)
        if (
            kind != "ok" or data is None
            or not isinstance(data, (bytes, bytearray))
            or _sha256_hex(bytes(data)) != manifest_sha
        ):
            return {
                "status": "unknown", "source": "external", "verifiedAt": None,
                "attemptId": op_id,
            }
    return {
        "status": rec_status, "source": "external",
        "verifiedAt": verified_at, "attemptId": op_id,
    }


def _merge_evidence_outcomes(
    external: dict[str, Any] | None, member: dict[str, Any] | None,
    basis_usable: bool,
) -> dict[str, Any]:
    outcomes: list[tuple[str, dict[str, Any]]] = []
    if external is not None:
        outcomes.append(("external", external))
    if member is not None:
        outcomes.append(("member", member))
    if not outcomes:
        return {
            "status": "unverified" if basis_usable else "unknown",
            "source": None, "verifiedAt": None, "attemptId": None,
        }
    priority = {
        "rejected": 0, "execution_error": 1, "unknown": 2,
        "not_covered": 3, "verified": 4,
    }
    best_status = min(
        (item[1]["status"] for item in outcomes),
        key=lambda st: priority.get(st, 9),
    )
    candidates = [item for item in outcomes if item[1]["status"] == best_status]
    # At equal priority member source is preferred over external.
    chosen_source, chosen = sorted(
        candidates, key=lambda item: 0 if item[0] == "member" else 1,
    )[0]
    source_field = chosen.get("source")
    if chosen.get("verifiedAt") is None and chosen_source == "member" and best_status == "verified":
        source_field = "member"
    elif best_status == "verified" and chosen_source == "member":
        source_field = "member"
    return {
        "status": best_status,
        "source": source_field,
        "verifiedAt": chosen.get("verifiedAt"),
        "attemptId": chosen.get("attemptId"),
    }


def _member_outcome(
    member_row: dict[str, Any], qualified: bool,
    member_ops: dict[str, list[dict[str, Any]]],
    facts: Facts, current_set: str,
    records_idx: dict[tuple[Any, Any, Any], list[dict[str, Any]]],
    basis: tuple[str, str, str, str] | None = None,
) -> dict[str, Any] | None:
    if not qualified:
        return None
    identity = _member_identity(
        str(member_row.get("producer_id") or ""),
        str(member_row.get("predicate_type") or ""),
        str(member_row.get("statement_sha256") or ""),
    )
    candidates = member_ops.get(identity, [])
    if not candidates:
        return None
    op = max(candidates, key=_op_key)
    op_id = op["id"]
    if _is_pending(op["status"]):
        return {
            "status": "unknown", "source": "member", "verifiedAt": None,
            "attemptId": op_id,
        }
    result, _ = _json_load(op["row"].get("result_json"))
    result_dict = result if isinstance(result, dict) else None
    ms = result_dict.get("manifestStatus") if result_dict is not None else None
    if op["status"] == "rejected" or ms == "rejected":
        return {
            "status": "not_covered", "source": "member", "verifiedAt": None,
            "attemptId": op_id,
        }
    if not _is_success(op["status"]) or ms != "verified":
        return {
            "status": "unknown", "source": "member", "verifiedAt": None,
            "attemptId": op_id,
        }
    target_eid = op["target_eid"]
    if not isinstance(target_eid, str):
        return {
            "status": "unknown", "source": "member", "verifiedAt": None,
            "attemptId": op_id,
        }
    if basis is None:
        basis = _basis_tuple(facts.basis)
    outcome, verified_at = _member_record_binding(
        op, target_eid, identity, facts.artifact, current_set, basis,
        records_idx, facts.manifests, facts.reader,
    )
    if outcome == "ok":
        return {
            "status": "verified", "source": "member",
            "verifiedAt": verified_at, "attemptId": op_id,
        }
    return {
        "status": "unknown", "source": "member", "verifiedAt": None,
        "attemptId": op_id,
    }


def evaluate(facts: Facts, *, observation_group: str,
             include_provenance: bool = False) -> dict[str, Any]:
    if observation_group == "application":
        predicates = APPLICATION_SHORT
    elif observation_group in PRED_SHORT.values():
        predicates = {p: observation_group for p in observation_predicates(observation_group)}
    else:
        raise ValueError("invalid_observation_group")
    evidence_types = dict(predicates)
    if include_provenance:
        evidence_types[SLSA_PREDICATE] = "provenance"
    artifact = facts.artifact
    assert artifact is not None
    repository_uri = artifact["repository_uri"]
    digest_hex = artifact["digest_hex"]
    evidence_by_id = {
        row["id"]: row for row in facts.evidence
        if isinstance(row.get("id"), str)
        and row.get("artifact_id") == artifact.get("id")
        and row.get("subject_uri") == repository_uri
        and row.get("subject_digest_hex") == digest_hex
    }
    evidence_rows = [row for row in evidence_by_id.values()
                     if row.get("predicate_type") in evidence_types]
    records_idx: dict[tuple[Any, Any, Any], list[dict[str, Any]]] = {}
    for record in facts.records:
        records_idx.setdefault(
            (
                record.get("operation_id"),
                record.get("attempt_scope"), record.get("kind"),
            ),
            [],
        ).append(record)
    eligible = [row for row in evidence_rows if observation_group_for_target(
        row.get("predicate_type"), row.get("producer_id"), row.get("discovery_method")
    ) == observation_group]
    members = _current_members(eligible, repository_uri, digest_hex, predicates)
    member_by_id = {row["id"]: row for row in members}
    current_set = _set_digest(members)
    basis = _basis_tuple(facts.basis)
    basis_usable = basis is not None
    manifest_candidates: list[dict[str, Any]] = []
    external_ops: dict[str, list[dict[str, Any]]] = {}
    member_ops: dict[str, list[dict[str, Any]]] = {}
    flight = None
    precise_ops: list[dict[str, Any]] = []
    operation_groups: dict[str, str] = {}
    for op in facts.operations:
        op_type = op.get("operation_type")
        if op_type == "verify-evidence":
            parsed = _parse_verify_op(op)
            if parsed["legacy"]:
                continue
            target_eid = parsed["target_eid"]
            target_row = (
                evidence_by_id.get(target_eid)
                if isinstance(target_eid, str) else None
            )
            if target_row is None:
                continue
            if target_row.get("predicate_type") not in evidence_types:
                continue
            group = observation_group_for_target(
                target_row.get("predicate_type"), target_row.get("producer_id"),
                target_row.get("discovery_method"))
            operation_groups[parsed["id"]] = group
            if (parsed["kind"] != EXTERNAL_KIND and group != observation_group) or not _verify_target_ok(parsed, artifact, target_row):
                continue
            kind = parsed["kind"]
            if kind == EXTERNAL_KIND:
                if basis is not None and parsed["attempt_basis"] == basis:
                    external_ops.setdefault(str(target_eid), []).append(parsed)
            else:
                manifest_candidates.append(parsed)
                if (
                    kind == MANIFEST_KIND and target_row is not None
                    and basis is not None
                    and parsed["snapshot"] == (current_set, SET_VERSION)
                    and parsed["attempt_basis"] == basis
                ):
                    identity = _member_identity(
                        str(target_row.get("producer_id") or ""),
                        str(target_row.get("predicate_type") or ""),
                        str(target_row.get("statement_sha256") or ""),
                    )
                    member_ops.setdefault(identity, []).append(parsed)
        elif op_type == "attest-crl-observation":
            parsed_precise = _parse_precise_op(op)
            group = parsed_precise["group"] if parsed_precise["group"] is not None else "base"
            operation_groups[parsed_precise["id"]] = group
            if group != observation_group:
                continue
            if not parsed_precise["legacy"] and _precise_target_ok(parsed_precise, artifact):
                if op.get("status") in ("queued", "running"):
                    flight = {"id": op["id"], "status": op["status"]}
                else:
                    precise_ops.append(parsed_precise)
    facts = replace(facts, manifests=[
        row for row in facts.manifests
        if operation_groups.get(row.get("created_by_operation"), "base") == observation_group
    ])
    latest_man = max(manifest_candidates, key=_op_key) if manifest_candidates else None
    current_man_candidates = [
        op for op in manifest_candidates
        if basis is not None
        and op["snapshot"] == (current_set, SET_VERSION)
        and op["attempt_basis"] == basis
    ]
    effective_man = (
        max(current_man_candidates, key=_op_key)
        if current_man_candidates else latest_man
    )
    latest_precise = max(precise_ops, key=_op_key) if precise_ops else None
    current_precise = [
        op for op in precise_ops
        if _precise_attempt_current(op, current_set, basis)
    ]
    effective_precise = (
        max(current_precise, key=_op_key)
        if current_precise else latest_precise
    )
    man_mode, man_state, single_qualified = _manifest_branch(
        facts, effective_man, evidence_by_id, current_set, records_idx, basis,
    )
    if man_mode == "final":
        manifest_state = man_state
        assert manifest_state is not None
    else:
        precise_mode, precise_state = _precise_branch(facts, effective_precise, current_set, basis)
        if precise_mode == "final":
            manifest_state = precise_state
            assert manifest_state is not None
        elif man_mode == "history_single" and man_state is not None:
            manifest_state = man_state
        else:
            manifest_state = _object_only_branch(facts, current_set, bool(members), basis)
    by_vendor, by_ref, by_digest = _effective_times(facts)
    effective_cache: dict[str, str] = {}

    def effective_time(row: dict[str, Any]) -> str:
        row_id = str(row.get("id") or "")
        if row_id in effective_cache:
            return effective_cache[row_id]
        base = _require_ts(row.get("observed_at"))
        candidate = base
        producer = row.get("producer_id")
        if isinstance(producer, str) and producer in by_vendor:
            if by_vendor[producer] > candidate:
                candidate = by_vendor[producer]
        if row_id in by_ref and by_ref[row_id] > candidate:
            candidate = by_ref[row_id]
        subject_digest = row.get("subject_digest_hex")
        if isinstance(subject_digest, str):
            digest_key = "sha256:" + subject_digest
            if digest_key in by_digest and by_digest[digest_key] > candidate:
                candidate = by_digest[digest_key]
        effective_cache[row_id] = candidate
        return candidate

    member_results: dict[str, dict[str, Any] | None] = {}
    member_items: list[dict[str, Any]] = []
    for row in members:
        outcome = _member_outcome(
            row, single_qualified, member_ops, facts, current_set, records_idx, basis,
        )
        member_results[row["id"]] = outcome
        raw_observed = _require_ts(row.get("observed_at"))
        if outcome is None:
            member_status = "unknown"
            attempt_id = None
        else:
            member_status = outcome["status"]
            attempt_id = outcome.get("attemptId")
        member_items.append({
            "evidenceId": row["id"],
            "predicate": predicates[row["predicate_type"]],
            "status": member_status,
            "observedAt": raw_observed,
            "attemptId": attempt_id,
        })
    deduped_evidence: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in evidence_rows:
        if row.get("predicate_type") not in evidence_types:
            continue
        identity = _evidence_identity(row)
        old = deduped_evidence.get(identity)
        if old is None:
            deduped_evidence[identity] = row
        else:
            old_key = (str(old.get("last_seen_at") or ""), str(old.get("observed_at") or ""), str(old.get("id") or ""))
            new_key = (str(row.get("last_seen_at") or ""), str(row.get("observed_at") or ""), str(row.get("id") or ""))
            if new_key > old_key:
                deduped_evidence[identity] = row
    evidence_internal: list[dict[str, Any]] = []
    for row in deduped_evidence.values():
        external_list = external_ops.get(row["id"], [])
        external_op = max(external_list, key=_op_key) if external_list else None
        external_outcome = _external_outcome(row, external_op, facts, records_idx, basis)
        member_outcome = member_results.get(row["id"])
        merged = _merge_evidence_outcomes(
            external_outcome, member_outcome, basis_usable,
        )
        observed = effective_time(row)
        evidence_internal.append({
            "evidenceId": row.get("id"),
            "predicate": evidence_types[row["predicate_type"]],
            "status": merged["status"],
            "source": merged["source"],
            "observedAt": observed,
            "verifiedAt": merged.get("verifiedAt"),
            "attemptId": merged.get("attemptId"),
            "producerId": row.get("producer_id"),
            "isMember": row.get("id") in member_by_id,
            "rawStatus": row.get("status"),
        })
    evidence_internal.sort(key=lambda item: (
        PRED_ORDER.get(item["predicate"], 9),
        str(item["producerId"] or ""),
        str(item["evidenceId"] or ""),
    ))
    observation_items: list[dict[str, Any]] = []
    for pred in predicates:
        short = predicates[pred]
        member_row = next(
            (row for row in members if row.get("predicate_type") == pred), None,
        )
        if member_row is None:
            observation_items.append({
                "predicate": short, "status": "missing",
                "reason": "observation_missing",
            })
            continue
        reason = _evidence_objects_reason(member_row, facts.reader)
        if reason is None:
            observation_items.append({
                "predicate": short, "status": "available", "reason": None,
            })
        else:
            observation_items.append({
                "predicate": short, "status": "invalid", "reason": reason,
            })
    observations_complete = all(
        item["status"] == "available" for item in observation_items
    )
    now_obs = [
        item["observedAt"] for item in evidence_internal
        if item["observedAt"] is not None
    ]
    verified_obs = [
        item["observedAt"] for item in evidence_internal
        if item["status"] == "verified" and item["observedAt"] is not None
    ]
    latest_observed = max(now_obs) if now_obs else None
    latest_verified_observed = max(verified_obs) if verified_obs else None
    return {
        "currentSet": current_set,
        "members": member_items,
        "evidence": evidence_internal,
        "evidencePredicates": tuple(evidence_types.values()),
        "observations": {
            "items": observation_items,
            "complete": observations_complete,
        },
        "latestObservedAt": latest_observed,
        "latestVerifiedObservedAt": latest_verified_observed,
        "manifest": {**manifest_state, **({"inFlight": flight} if flight else {})},
    }


def evaluate_artifact(facts: Facts, *, include_provenance: bool = False) -> dict[str, Any]:
    groups = {
        name: evaluate(facts, observation_group=name,
                       include_provenance=include_provenance and name == "vuln")
        for name in ("sbom", "vuln", "application")
    }
    basic = (groups["sbom"], groups["vuln"])
    def latest(key: str) -> str | None:
        return max((item[key] for item in basic if item[key]), default=None)

    return {
        "manifests": {name: item["manifest"] for name, item in groups.items()},
        "members": [member for item in basic for member in item["members"]],
        "observations": {
            "items": [row for item in basic for row in item["observations"]["items"]],
            "complete": all(item["observations"]["complete"] for item in basic),
        },
        "evidence": [row for item in basic for row in item["evidence"]],
        "evidencePredicates": tuple((DETAIL_PREDICATES if include_provenance else PRED_SHORT).values()),
        "latestObservedAt": latest("latestObservedAt"),
        "latestVerifiedObservedAt": latest("latestVerifiedObservedAt"),
    }
