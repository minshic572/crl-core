"""Per-evidence verification request validation, setDigest v1 and projection.

The module is deliberately free of network I/O.  The HTTP layer, the Worker
and the read model share these pure helpers so the same rules are applied in
the write path and in every rebuildable projection.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from .database import _utcnow
from .shared import stable_id

MAX_REQUEST_BYTES = 24 * 1024 * 1024
MAX_OBJECT_BYTES = 16 * 1024 * 1024
LEGACY_REQUEST_BYTES = 64 * 1024
MAX_MANIFEST_MEMBERS = 256
MAX_SIGNED_MANIFEST_BYTES = 8 * 1024 * 1024

EXTERNAL_BUNDLE_KIND = "external-bundle"
MANIFEST_KIND = "crl-observation-manifest"
MANIFEST_PREDICATE = (
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1")
BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
DEFERRED_CAPABILITY = "deferred_capability"

SET_DIGEST_VERSION_V1 = "v1"
SET_DIGEST_V1_FIXED_VECTOR = (
    "07c31f0e8b70afc7700bbe06f4550d8b70ccc2edd64e3ca368bbd0f3427df3f3"
)

STATUS_VERIFIED = "verified"
STATUS_REJECTED = "rejected"
STATUS_EXECUTION_ERROR = "execution_error"
STATUS_UNKNOWN = "unknown"
STATUS_UNVERIFIED = "unverified"

ATTEMPT_BATCH = "batch"
ATTEMPT_SINGLE = "single"

MANIFEST_MISSING = "missing"
MANIFEST_NOT_COVERED = "not_covered"
MANIFEST_VERIFIED = "verified"
MANIFEST_REJECTED = "rejected"
MANIFEST_EXECUTION_ERROR = "execution_error"
MANIFEST_UNKNOWN = "unknown"

ORIGIN_ORDER = (
    "origin_verified",
    "origin_mixed",
    "origin_rejected",
    "origin_execution_error",
    "origin_unverified",
    "origin_unknown",
    "not_applicable",
    "missing",
)

SUPPORTED_PREDICATES = (
    "https://cyclonedx.org/bom",
    "https://cosign.sigstore.dev/attestation/vuln/v1",
    "https://slsa.dev/provenance/v1",
)

_BATCH_OPERATION_TYPE = "attest-crl-observation"
_SINGLE_OPERATION_TYPE = "verify-evidence"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED = re.compile(r"^sha256:([0-9a-f]{64})$")
_OCI_URI = re.compile(r"^oci://[^/\s]+(?:/[^/\s]+)+$")
_URI_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_URI_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_URI_CHARS = re.compile(r"^[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+$")
_URI_FORBIDDEN = re.compile(r"[\x00-\x20\x7f-\x9f\\]")
_URI_PATH = re.compile(
    r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*$")
_URI_QUERY_FRAGMENT = re.compile(
    r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class PerEvidenceRequestError(ValueError):
    """A request failed validation with a stable, non-secret error code."""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value))


def normalize_sha256(value: Any) -> str:
    if not isinstance(value, str):
        raise PerEvidenceRequestError("sha256_invalid", "sha256 must be a string")
    match = _SHA256_PREFIXED.match(value)
    if match:
        return match.group(1)
    if _HEX64.match(value):
        return value
    raise PerEvidenceRequestError("sha256_invalid", "sha256 must be 64 lowercase hex")


def normalize_oci_repository_uri(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise PerEvidenceRequestError(
            "repository_uri_required", "subject.repositoryUri is required")
    if len(value) > 1024 or _CONTROL.search(value):
        raise PerEvidenceRequestError(
            "repository_uri_invalid", "subject.repositoryUri is invalid")
    if not _OCI_URI.match(value):
        raise PerEvidenceRequestError(
            "repository_uri_invalid",
            "subject.repositoryUri must be oci://authority/path")
    return value


def normalize_oci_digest(value: Any) -> str:
    if not isinstance(value, str):
        raise PerEvidenceRequestError(
            "subject_digest_invalid", "subject.digest must be sha256:<64hex>")
    match = _SHA256_PREFIXED.match(value)
    if not match:
        raise PerEvidenceRequestError(
            "subject_digest_invalid", "subject.digest must be sha256:<64hex>")
    return match.group(1)


def _is_absolute_uri(value: str) -> bool:
    """Strict RFC 3986 absolute-URI check (scheme/authority/path/escapes).

    Percent-encoding must be well formed, the URI must use only ASCII URI
    characters plus valid ``%HH`` escapes, the authority must carry a non-empty
    host, and control characters / whitespace / backslashes are never allowed.
    This is the single predicate-URI syntax rule reused by the API worker and
    the precise Verifier.
    """
    if len(value) > 2048 or _URI_FORBIDDEN.search(value) \
            or not _URI_CHARS.fullmatch(value) or _URI_PERCENT.search(value):
        return False
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        parts.port
    except ValueError:
        return False
    if not _URI_SCHEME.fullmatch(parts.scheme) or not parts.netloc \
            or not hostname or "@" in parts.netloc:
        return False
    if parts.path and not parts.path.startswith("/"):
        return False
    if not _URI_PATH.fullmatch(parts.path):
        return False
    if not _URI_QUERY_FRAGMENT.fullmatch(parts.query):
        return False
    if not _URI_QUERY_FRAGMENT.fullmatch(parts.fragment):
        return False
    return True


def normalize_predicate_uri(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise PerEvidenceRequestError(
            "predicate_type_invalid", "statement.predicateType is required")
    if not _is_absolute_uri(value):
        raise PerEvidenceRequestError(
            "predicate_type_invalid",
            "statement.predicateType must be an absolute URI")
    return value


def _require_object(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise PerEvidenceRequestError(f"{name}_invalid", f"{name} must be an object")
    return value


def _require_string(value: Any, name: str, *, max_len: int = 4096) -> str:
    if not isinstance(value, str) or not value:
        raise PerEvidenceRequestError(
            f"{name}_invalid", f"{name} must be a non-empty string")
    if len(value) > max_len or _CONTROL.search(value):
        raise PerEvidenceRequestError(f"{name}_invalid", f"{name} is invalid")
    return value


def _require_only_keys(body: Mapping[str, Any], allowed: set[str]) -> None:
    if set(body) - allowed:
        raise PerEvidenceRequestError("unknown_field", "request field is not allowed")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise PerEvidenceRequestError("duplicate_key", "duplicate JSON key")
        seen.add(key)
        result[key] = value
    return result


def parse_json_body(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PerEvidenceRequestError(
            "invalid_json", "body must be UTF-8 JSON") from None
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except PerEvidenceRequestError:
        raise
    except (json.JSONDecodeError, ValueError):
        raise PerEvidenceRequestError("invalid_json", "body must be valid JSON") from None
    if not isinstance(value, dict):
        raise PerEvidenceRequestError("invalid_json", "body must be a JSON object")
    return value


def decode_object_bytes(
    encoded: Any, *, declared_size: Any, declared_sha: Any,
    max_bytes: int = MAX_OBJECT_BYTES,
) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise PerEvidenceRequestError("object_bytes_invalid", "object.bytes is required")
    if len(encoded) > ((max_bytes + 2) // 3) * 4 + 4:
        raise PerEvidenceRequestError(
            "object_too_large", "object exceeds size limit", 413)
    if not isinstance(declared_size, int) or isinstance(declared_size, bool) \
            or declared_size < 0:
        raise PerEvidenceRequestError("object_size_invalid", "object.sizeBytes is invalid")
    if declared_size > max_bytes:
        raise PerEvidenceRequestError(
            "object_too_large", "object exceeds size limit", 413)
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise PerEvidenceRequestError(
            "object_bytes_invalid", "object.bytes is not standard base64") from None
    if len(raw) > max_bytes:
        raise PerEvidenceRequestError(
            "object_too_large", "object exceeds size limit", 413)
    if len(raw) != declared_size:
        raise PerEvidenceRequestError(
            "object_size_mismatch", "object.sizeBytes does not match")
    if not is_hex64(declared_sha):
        raise PerEvidenceRequestError("object_sha256_invalid", "object.sha256 is invalid")
    if sha256_hex(raw) != declared_sha:
        raise PerEvidenceRequestError(
            "object_sha256_mismatch", "object.sha256 does not match")
    return raw


@dataclass(frozen=True)
class VerifiedRequest:
    request_id: str
    kind: str
    raw_object: bytes
    object_sha256: str
    object_size_bytes: int
    media_type: str
    statement_sha256: str | None
    predicate_type: str
    repository_uri: str
    subject_digest_hex: str
    manifest_sha256: str | None
    set_digest: str | None
    set_digest_version: str | None


_REQUEST_FIELDS = {
    "protocolVersion", "requestId", "kind", "object", "statement", "subject",
    "manifest",
}


def _validate_manifest_request(
    body: Mapping[str, Any], *, request_id: str,
) -> VerifiedRequest:
    obj = _require_object(body.get("object"), "object")
    _require_only_keys(obj, {"mediaType", "sha256", "sizeBytes"})
    if obj.get("mediaType") != BUNDLE_MEDIA_TYPE:
        raise PerEvidenceRequestError(
            "media_type_invalid", "object.mediaType is not bundle v0.3")
    object_sha = normalize_sha256(obj.get("sha256"))
    size = obj.get("sizeBytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise PerEvidenceRequestError(
            "object_size_invalid", "object.sizeBytes is invalid")
    if size > MAX_OBJECT_BYTES:
        raise PerEvidenceRequestError(
            "object_too_large", "object exceeds size limit", 413)

    statement = _require_object(body.get("statement"), "statement")
    _require_only_keys(statement, {"predicateType"})
    predicate_type = normalize_predicate_uri(statement.get("predicateType"))

    subject = _require_object(body.get("subject"), "subject")
    _require_only_keys(subject, {"repositoryUri", "digest"})
    repository_uri = normalize_oci_repository_uri(subject.get("repositoryUri"))
    subject_digest_hex = normalize_oci_digest(subject.get("digest"))

    manifest = _require_object(body.get("manifest"), "manifest")
    _require_only_keys(manifest, {"sha256", "setDigest", "setDigestVersion"})
    manifest_sha = normalize_sha256(manifest.get("sha256"))
    set_digest = normalize_sha256(manifest.get("setDigest"))
    set_digest_version = manifest.get("setDigestVersion")
    if set_digest_version != SET_DIGEST_VERSION_V1:
        raise PerEvidenceRequestError(
            "set_digest_version_unsupported",
            "manifest.setDigestVersion must be v1")
    return VerifiedRequest(
        request_id=request_id,
        kind=MANIFEST_KIND,
        raw_object=b"",
        object_sha256=object_sha,
        object_size_bytes=size,
        media_type=BUNDLE_MEDIA_TYPE,
        statement_sha256=None,
        predicate_type=predicate_type,
        repository_uri=repository_uri,
        subject_digest_hex=subject_digest_hex,
        manifest_sha256=manifest_sha,
        set_digest=set_digest,
        set_digest_version=set_digest_version,
    )


def validate_request(
    body: Mapping[str, Any], *, max_request_bytes: int = MAX_REQUEST_BYTES,
) -> tuple[VerifiedRequest, bytes]:
    _require_only_keys(body, _REQUEST_FIELDS)
    if body.get("protocolVersion") != "1":
        raise PerEvidenceRequestError(
            "protocol_version_invalid", "protocolVersion must be \"1\"")
    request_id = _require_string(body.get("requestId"), "request_id", max_len=128)
    kind = body.get("kind")
    if kind not in (EXTERNAL_BUNDLE_KIND, MANIFEST_KIND):
        raise PerEvidenceRequestError("kind_invalid", "kind is not supported")
    if kind == MANIFEST_KIND:
        return _validate_manifest_request(body, request_id=request_id), b""

    obj = _require_object(body.get("object"), "object")
    _require_only_keys(obj, {"mediaType", "encoding", "bytes", "sha256", "sizeBytes"})
    if obj.get("mediaType") != BUNDLE_MEDIA_TYPE:
        raise PerEvidenceRequestError(
            "media_type_invalid", "object.mediaType is not bundle v0.3")
    if obj.get("encoding") != "base64":
        raise PerEvidenceRequestError("encoding_invalid", "object.encoding must be base64")
    raw = decode_object_bytes(
        obj.get("bytes"), declared_size=obj.get("sizeBytes"),
        declared_sha=obj.get("sha256"), max_bytes=MAX_OBJECT_BYTES,
    )
    if len(raw) > max_request_bytes:
        raise PerEvidenceRequestError(
            "request_too_large", "request exceeds size limit", 413)

    statement = _require_object(body.get("statement"), "statement")
    _require_only_keys(statement, {"sha256", "predicateType"})
    predicate_type = normalize_predicate_uri(statement.get("predicateType"))
    statement_sha = normalize_sha256(statement.get("sha256"))

    subject = _require_object(body.get("subject"), "subject")
    _require_only_keys(subject, {"repositoryUri", "digest"})
    repository_uri = normalize_oci_repository_uri(subject.get("repositoryUri"))
    subject_digest_hex = normalize_oci_digest(subject.get("digest"))

    if "manifest" in body:
        raise PerEvidenceRequestError(
            "manifest_unexpected", "external bundle must not carry manifest")

    manifest_sha = None
    set_digest = None
    set_digest_version = None
    return VerifiedRequest(
        request_id=request_id,
        kind=kind,
        raw_object=raw,
        object_sha256=obj["sha256"],
        object_size_bytes=len(raw),
        media_type=BUNDLE_MEDIA_TYPE,
        statement_sha256=statement_sha,
        predicate_type=predicate_type,
        repository_uri=repository_uri,
        subject_digest_hex=subject_digest_hex,
        manifest_sha256=manifest_sha,
        set_digest=set_digest,
        set_digest_version=set_digest_version,
    ), raw


def validate_external_request(
    body: Mapping[str, Any], *,
    max_request_bytes: int = MAX_REQUEST_BYTES,
) -> VerifiedRequest:
    """Validate an external-bundle request and return its pure syntax view."""
    request, _raw = validate_request(
        body, max_request_bytes=max_request_bytes)
    if request.kind != EXTERNAL_BUNDLE_KIND:
        raise PerEvidenceRequestError(
            DEFERRED_CAPABILITY,
            "internal manifest verification is not available in this phase")
    return request


def external_request_metadata(request: VerifiedRequest) -> dict[str, Any]:
    """Return the non-secret metadata persisted for an external request.

    The raw base64 bundle bytes and the client-supplied requestId never enter
    the Operation request_json; the Worker rebuilds the request from the
    target Evidence object and this metadata at execution time.
    """
    return {
        "kind": EXTERNAL_BUNDLE_KIND,
        "object": {
            "mediaType": request.media_type,
            "sha256": request.object_sha256,
            "sizeBytes": len(request.raw_object),
        },
        "statement": {
            "sha256": request.statement_sha256,
            "predicateType": request.predicate_type,
        },
        "subject": {
            "repositoryUri": request.repository_uri,
            "digest": "sha256:" + request.subject_digest_hex,
        },
    }


def build_external_request(
    metadata: Mapping[str, Any], raw_object: bytes, *, request_id: str,
) -> dict[str, Any]:
    """Rebuild a complete external request from safe metadata and object bytes."""
    if not isinstance(metadata, Mapping):
        raise PerEvidenceRequestError(
            "verify_evidence_invalid_request_payload",
            "verification request metadata is invalid")
    obj = metadata.get("object")
    statement = metadata.get("statement")
    subject = metadata.get("subject")
    if not isinstance(obj, Mapping) or not isinstance(statement, Mapping) \
            or not isinstance(subject, Mapping):
        raise PerEvidenceRequestError(
            "verify_evidence_invalid_request_payload",
            "verification request metadata is invalid")
    if obj.get("sha256") != sha256_hex(raw_object) \
            or obj.get("sizeBytes") != len(raw_object):
        raise PerEvidenceRequestError(
            "object_mismatch", "object metadata does not match the object")
    return {
        "protocolVersion": "1",
        "requestId": request_id,
        "kind": EXTERNAL_BUNDLE_KIND,
        "object": {
            "mediaType": obj.get("mediaType"),
            "encoding": "base64",
            "bytes": base64.b64encode(raw_object).decode("ascii"),
            "sha256": obj.get("sha256"),
            "sizeBytes": obj.get("sizeBytes"),
        },
        "statement": {
            "sha256": statement.get("sha256"),
            "predicateType": statement.get("predicateType"),
        },
        "subject": {
            "repositoryUri": subject.get("repositoryUri"),
            "digest": subject.get("digest"),
        },
    }


MANIFEST_SNAPSHOT_FIELDS = frozenset({"setDigest", "setDigestVersion"})


def parse_manifest_snapshot(value: Any) -> dict[str, str]:
    """Parse the server-frozen manifest execution snapshot.

    The snapshot is written only by the enqueue transaction from the current
    signed member set.  A declaration carried in ``verificationRequest`` is
    never a snapshot: a missing or malformed snapshot fails closed.
    """
    if not isinstance(value, Mapping) or set(value) != MANIFEST_SNAPSHOT_FIELDS:
        raise PerEvidenceRequestError(
            "manifest_snapshot_invalid", "manifest snapshot is invalid")
    set_digest = normalize_sha256(value.get("setDigest"))
    if value.get("setDigestVersion") != SET_DIGEST_VERSION_V1:
        raise PerEvidenceRequestError(
            "manifest_snapshot_invalid", "manifest snapshot is invalid")
    return {
        "setDigest": set_digest,
        "setDigestVersion": SET_DIGEST_VERSION_V1,
    }


def derive_manifest_snapshot(
    conn: sqlite3.Connection, artifact_id: str,
) -> dict[str, str]:
    """Freeze the server-side signed set with the signer-path member filter."""
    members = crl_observation_members(conn, artifact_id)
    if not members:
        raise PerEvidenceRequestError(
            "manifest_snapshot_unavailable",
            "the current signed manifest member set is empty")
    return {
        "setDigest": compute_set_digest_v1(members),
        "setDigestVersion": SET_DIGEST_VERSION_V1,
    }


def manifest_request_metadata(request: VerifiedRequest) -> dict[str, Any]:
    """Return the non-secret metadata persisted for a manifest request.

    The manifest request never carries object bytes; the Worker reads the
    existing signed manifest object row and rebuilds the full request.
    """
    return {
        "kind": MANIFEST_KIND,
        "object": {
            "mediaType": request.media_type,
            "sha256": request.object_sha256,
            "sizeBytes": request.object_size_bytes,
        },
        "statement": {"predicateType": request.predicate_type},
        "subject": {
            "repositoryUri": request.repository_uri,
            "digest": "sha256:" + request.subject_digest_hex,
        },
        "manifest": {
            "sha256": request.manifest_sha256,
            "setDigest": request.set_digest,
            "setDigestVersion": request.set_digest_version,
        },
    }


def parse_manifest_request_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(metadata, Mapping) \
            or set(metadata) != {"kind", "object", "statement", "subject", "manifest"}:
        raise PerEvidenceRequestError(
            "verify_evidence_invalid_request_payload",
            "manifest request metadata is invalid")
    if metadata.get("kind") != MANIFEST_KIND:
        raise PerEvidenceRequestError(
            "verify_evidence_invalid_request_payload",
            "manifest request metadata is invalid")
    obj = metadata.get("object")
    statement = metadata.get("statement")
    subject = metadata.get("subject")
    manifest = metadata.get("manifest")
    if not isinstance(obj, Mapping) \
            or set(obj) != {"mediaType", "sha256", "sizeBytes"} \
            or not isinstance(statement, Mapping) \
            or set(statement) != {"predicateType"} \
            or not isinstance(subject, Mapping) \
            or set(subject) != {"repositoryUri", "digest"} \
            or not isinstance(manifest, Mapping) \
            or set(manifest) != {"sha256", "setDigest", "setDigestVersion"}:
        raise PerEvidenceRequestError(
            "verify_evidence_invalid_request_payload",
            "manifest request metadata is invalid")
    if obj.get("mediaType") != BUNDLE_MEDIA_TYPE:
        raise PerEvidenceRequestError(
            "media_type_invalid", "object.mediaType is not bundle v0.3")
    object_sha = normalize_sha256(obj.get("sha256"))
    size = obj.get("sizeBytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0 \
            or size > MAX_OBJECT_BYTES:
        raise PerEvidenceRequestError(
            "object_size_invalid", "object.sizeBytes is invalid")
    predicate_type = normalize_predicate_uri(statement.get("predicateType"))
    repository_uri = normalize_oci_repository_uri(subject.get("repositoryUri"))
    subject_digest_hex = normalize_oci_digest(subject.get("digest"))
    manifest_sha = normalize_sha256(manifest.get("sha256"))
    set_digest = normalize_sha256(manifest.get("setDigest"))
    set_digest_version = manifest.get("setDigestVersion")
    if set_digest_version != SET_DIGEST_VERSION_V1:
        raise PerEvidenceRequestError(
            "set_digest_version_unsupported",
            "manifest.setDigestVersion must be v1")
    return {
        "objectSha256": object_sha,
        "objectSizeBytes": size,
        "mediaType": BUNDLE_MEDIA_TYPE,
        "predicateType": predicate_type,
        "repositoryUri": repository_uri,
        "subjectDigestHex": subject_digest_hex,
        "manifestSha256": manifest_sha,
        "setDigest": set_digest,
        "setDigestVersion": set_digest_version,
    }


def build_manifest_request(
    metadata: Mapping[str, Any], raw_object: bytes, *,
    request_id: str, statement_sha256: str,
    snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    binding = parse_manifest_request_metadata(metadata)
    if binding["objectSha256"] != sha256_hex(raw_object) \
            or binding["objectSizeBytes"] != len(raw_object):
        raise PerEvidenceRequestError(
            "object_mismatch", "object metadata does not match the object")
    if snapshot is not None:
        frozen = parse_manifest_snapshot(snapshot)
        if frozen["setDigest"] != binding["setDigest"] \
                or frozen["setDigestVersion"] != binding["setDigestVersion"]:
            raise PerEvidenceRequestError(
                "manifest_snapshot_mismatch",
                "manifest snapshot does not match the request declaration")
        binding = dict(binding)
        binding["setDigest"] = frozen["setDigest"]
        binding["setDigestVersion"] = frozen["setDigestVersion"]
    return {
        "protocolVersion": "1",
        "requestId": request_id,
        "kind": MANIFEST_KIND,
        "object": {
            "mediaType": BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(raw_object).decode("ascii"),
            "sha256": binding["objectSha256"],
            "sizeBytes": binding["objectSizeBytes"],
        },
        "statement": {
            "sha256": normalize_sha256(statement_sha256),
            "predicateType": binding["predicateType"],
        },
        "subject": {
            "repositoryUri": binding["repositoryUri"],
            "digest": "sha256:" + binding["subjectDigestHex"],
        },
        "manifest": {
            "sha256": binding["manifestSha256"],
            "setDigest": binding["setDigest"],
            "setDigestVersion": binding["setDigestVersion"],
        },
    }


def derive_manifest_bundle(raw: bytes) -> dict[str, Any]:
    """Derive the authoritative manifest triple from the signed statement."""
    try:
        bundle = json.loads(raw.decode("utf-8"))
        if not isinstance(bundle, dict) \
                or bundle.get("mediaType") != BUNDLE_MEDIA_TYPE:
            raise ValueError
        envelope = bundle.get("dsseEnvelope")
        if not isinstance(envelope, dict):
            raise ValueError
        payload_encoded = envelope.get("payload")
        if not isinstance(payload_encoded, str):
            raise ValueError
        payload = base64.b64decode(payload_encoded.encode("ascii"), validate=True)
        statement = json.loads(payload.decode("utf-8"))
    except (ValueError, TypeError, KeyError, UnicodeDecodeError,
            binascii.Error, RecursionError):
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest object is invalid") from None
    if not isinstance(statement, dict):
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest object is invalid")
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest statement is invalid")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1 \
            or not isinstance(subjects[0], dict):
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest subject is invalid")
    digest = subjects[0].get("digest")
    if not isinstance(digest, dict) or not is_hex64(digest.get("sha256")):
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest subject is invalid")
    name = subjects[0].get("name")
    if not isinstance(name, str) or not name:
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest subject is invalid")
    try:
        members = extract_manifest_members(predicate)
    except PerEvidenceRequestError:
        raise
    try:
        return {
            "statementSha256": sha256_hex(payload),
            "predicateType": statement.get("predicateType"),
            "manifestSha256": compute_manifest_sha256(predicate),
            "setDigest": compute_set_digest_v1(members),
            "setDigestVersion": SET_DIGEST_VERSION_V1,
            "subjectName": name,
            "subjectDigestHex": digest["sha256"],
            "members": members,
        }
    except RecursionError:
        raise PerEvidenceRequestError(
            "manifest_object_invalid", "signed manifest object is invalid") from None


def validate_request_against_target(
    request: VerifiedRequest,
    *,
    repository_uri: str,
    subject_digest_hex: str,
    predicate_type: str,
    statement_sha256: str,
    envelope_sha256: str,
    envelope_size_bytes: int,
) -> str | None:
    """Return a stable pre-call failure code when local binding does not hold."""
    if request.kind != EXTERNAL_BUNDLE_KIND:
        return "wrong_predicate"
    if request.predicate_type == MANIFEST_PREDICATE:
        return "wrong_predicate"
    if request.repository_uri != repository_uri:
        return "subject_mismatch"
    if request.subject_digest_hex != subject_digest_hex:
        return "subject_mismatch"
    if request.predicate_type != predicate_type:
        return "predicate_mismatch"
    if request.statement_sha256 != statement_sha256:
        return "statement_mismatch"
    if request.object_sha256 != envelope_sha256:
        return "object_mismatch"
    if len(request.raw_object) != envelope_size_bytes:
        return "object_mismatch"
    return None


# ---------------------------------------------------------------------------
# External currentness and identity-set digest
# ---------------------------------------------------------------------------

IDENTITY_SET_DIGEST_VERSION = "v1"
_IDENTITY_FIELDS = ("subject", "predicateType", "producer", "statementSha256")


def evidence_subject(row: Mapping[str, Any]) -> str:
    return f"{row['subject_uri']}@sha256:{row['subject_digest_hex']}"


def evidence_identity(row: Mapping[str, Any]) -> tuple[str, str, str, str]:
    return (
        evidence_subject(row),
        row["predicate_type"],
        row["producer_id"],
        row["statement_sha256"],
    )


def identity_set_digest(identities: Iterable[Sequence[str]]) -> str:
    unique = sorted({tuple(identity) for identity in identities})
    payload = [list(identity) for identity in unique]
    return sha256_hex(canonical_json_bytes(payload))


def _record_basis(record: Mapping[str, Any]) -> tuple[str, ...]:
    return basis_tuple(
        record["precise_policy_digest"],
        record["signer_id"],
        record["public_key_sha256"],
        record["trust_anchor_digest"],
    )


def _stored_basis(payload: Mapping[str, Any]) -> tuple[str, ...] | None:
    raw = payload.get("expectedBasis")
    if not isinstance(raw, dict):
        return None
    candidate = (
        raw.get("precisePolicyDigest"), raw.get("signerId"),
        raw.get("publicKeySha256"), raw.get("trustAnchorDigest"),
    )
    if not all(isinstance(value, str) and value for value in candidate):
        return None
    return candidate


def _object_readable(
    object_store: Any, storage_uri: str | None, expected_sha: str | None,
    expected_size: Any = None,
) -> bool:
    if not isinstance(storage_uri, str) \
            or not storage_uri.startswith("objects://sha256/"):
        return False
    digest = storage_uri[len("objects://sha256/"):].replace("/", "")
    if not is_hex64(digest) or (expected_sha is not None
                                and digest != expected_sha):
        return False
    if object_store is None:
        return True
    try:
        raw = object_store.get(digest)
    except (ValueError, OSError):
        return False
    if raw is None or sha256_hex(raw) != digest:
        return False
    return expected_size is None or len(raw) == expected_size


@dataclass(frozen=True)
class ExternalAttempt:
    operation_id: str
    created_at: str
    identity: tuple[str, str, str, str]
    basis: tuple[str, ...] | None
    record: Mapping[str, Any] | None
    evidence_row: Any


def load_external_attempts(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[ExternalAttempt]:
    operations = conn.execute(
        """
        SELECT id, created_at, request_json
        FROM operations
        WHERE operation_type = 'verify-evidence'
          AND target_kind = 'evidence' AND target_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (artifact_id,),
    ).fetchall()
    records: dict[str, list[Any]] = {}
    for row in conn.execute(
            """
            SELECT r.* FROM evidence_verification_records r
            JOIN operations o ON o.id = r.operation_id
            WHERE r.artifact_id = ? AND r.attempt_scope = 'single'
              AND r.kind = 'external-bundle'
            ORDER BY o.created_at ASC, o.id ASC,
                     r.created_at ASC, r.id ASC
            """,
            (artifact_id,),
    ).fetchall():
        records.setdefault(row["operation_id"], []).append(row)
    attempts: list[ExternalAttempt] = []
    for operation in operations:
        try:
            payload = json.loads(operation["request_json"] or "{}")
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        target = payload.get("target")
        if not isinstance(target, dict):
            continue
        request = payload.get("verificationRequest")
        if isinstance(request, dict) and request.get("kind") == MANIFEST_KIND:
            continue
        evidence_id = target.get("evidenceId")
        if not isinstance(evidence_id, str) or not evidence_id:
            continue
        evidence_row = conn.execute(
            "SELECT * FROM evidence_records WHERE id = ?", (evidence_id,),
        ).fetchone()
        if evidence_row is None:
            continue
        op_records = records.get(operation["id"], [])
        basis = _stored_basis(payload)
        record = None
        if basis is not None:
            for candidate in reversed(op_records):
                if _record_basis(candidate) == basis:
                    record = candidate
                    break
        attempts.append(ExternalAttempt(
            operation_id=operation["id"],
            created_at=operation["created_at"],
            identity=evidence_identity(evidence_row),
            basis=basis,
            record=record,
            evidence_row=evidence_row,
        ))
    return attempts


def _slot_for_attempt(
    attempt: ExternalAttempt, *, object_store: Any,
) -> tuple[str, str | None]:
    record = attempt.record
    if record is None:
        return STATUS_UNKNOWN, None
    status = record["status"]
    if status not in (STATUS_VERIFIED, STATUS_REJECTED, STATUS_EXECUTION_ERROR):
        return STATUS_UNKNOWN, None
    if status == STATUS_EXECUTION_ERROR:
        return STATUS_EXECUTION_ERROR, record
    row = attempt.evidence_row
    if not _object_readable(
            object_store, row["envelope_storage_uri"], row["envelope_sha256"],
            row["envelope_size_bytes"]):
        return STATUS_UNKNOWN, None
    return status, record


def compute_external_currentness(
    conn: sqlite3.Connection,
    artifact_id: str,
    *,
    basis: Sequence[str | None] | None,
    object_store: Any = None,
) -> dict[str, Any]:
    """Project the external-bundle current slot, counts, times and digest."""
    current_basis = complete_basis(basis) if basis is not None else None
    evidence_rows = conn.execute(
        f"""
        SELECT * FROM evidence_records
        WHERE artifact_id = ?
          AND predicate_type IN ({",".join("?" for _ in SUPPORTED_PREDICATES)})
        ORDER BY subject_uri ASC, subject_digest_hex ASC,
                 predicate_type ASC, producer_id ASC, statement_sha256 ASC
        """,
        (artifact_id, *SUPPORTED_PREDICATES),
    ).fetchall()
    upstream_declared: dict[str, list[str]] = {}
    for row in conn.execute(
            "SELECT source_digest, declared_at FROM "
            "upstream_origin_declarations WHERE artifact_id = ?",
            (artifact_id,),
    ).fetchall():
        if isinstance(row["source_digest"], str) and row["source_digest"] \
                and isinstance(row["declared_at"], str) and row["declared_at"]:
            upstream_declared.setdefault(
                row["source_digest"], []).append(row["declared_at"])
    vendor_last_seen: dict[str, list[str]] = {}
    for row in conn.execute(
            "SELECT vendor_id, last_seen_at FROM "
            "vendor_signature_verifications WHERE artifact_id = ?",
            (artifact_id,),
    ).fetchall():
        if isinstance(row["vendor_id"], str) and row["vendor_id"] \
                and isinstance(row["last_seen_at"], str) \
                and row["last_seen_at"]:
            vendor_last_seen.setdefault(
                row["vendor_id"], []).append(row["last_seen_at"])

    observed: dict[tuple[str, ...], list[str]] = {}
    rows_by_identity: dict[tuple[str, ...], Any] = {}
    for row in evidence_rows:
        identity = evidence_identity(row)
        rows_by_identity.setdefault(identity, row)
        times = [
            value for value in (row["observed_at"],)
            if isinstance(value, str) and value
        ]
        times.extend(upstream_declared.get(
            "sha256:" + row["subject_digest_hex"], []))
        times.extend(vendor_last_seen.get(row["producer_id"], []))
        if times:
            observed.setdefault(identity, []).append(max(times))
    attempts = load_external_attempts(conn, artifact_id)
    attempts_by_identity: dict[tuple[str, ...], list[ExternalAttempt]] = {}
    for attempt in attempts:
        if current_basis is None or attempt.basis != current_basis:
            continue
        attempts_by_identity.setdefault(attempt.identity, []).append(attempt)

    items: list[dict[str, Any]] = []
    verified_identities: list[tuple[str, ...]] = []
    latest_observed: str | None = None
    latest_verified: str | None = None
    for identity, row in rows_by_identity.items():
        candidates = attempts_by_identity.get(identity, [])
        attempt = max(
            candidates,
            key=lambda value: (value.created_at, value.operation_id),
        ) if candidates else None
        if attempt is None:
            status, record = STATUS_UNVERIFIED if current_basis is not None \
                else STATUS_UNKNOWN, None
        else:
            status, record = _slot_for_attempt(
                attempt, object_store=object_store)
        observation_time = max(observed.get(identity, []), default=None)
        if observation_time is not None and (
                latest_observed is None or observation_time > latest_observed):
            latest_observed = observation_time
        if status == STATUS_VERIFIED:
            verified_identities.append(identity)
            if observation_time is not None and (
                    latest_verified is None
                    or observation_time > latest_verified):
                latest_verified = observation_time
        items.append({
            "evidenceId": row["id"],
            "identity": list(identity),
            "subject": identity[0],
            "predicateType": identity[1],
            "producer": identity[2],
            "statementSha256": identity[3],
            "status": status,
            "observedAt": observation_time,
            "verifiedAt": record["verified_at"] if record else None,
            "attemptScope": record["attempt_scope"] if record else None,
            "kind": record["kind"] if record else None,
            "setDigest": record["set_digest"] if record else None,
            "currentAttemptId": attempt.operation_id if attempt else None,
            "signatureObjectSha256": (
                record["signature_object_sha256"] if record else None),
            "precisePolicyDigest": (
                record["precise_policy_digest"] if record else None),
            "signerId": record["signer_id"] if record else None,
            "publicKeySha256": (
                record["public_key_sha256"] if record else None),
            "trustAnchorDigest": (
                record["trust_anchor_digest"] if record else None),
            "errorCode": record["error_code"] if record else None,
        })
    return {
        "basisAvailable": current_basis is not None,
        "items": items,
        "candidateCount": len(items),
        "verifiedEvidenceCount": len(verified_identities),
        "verifiedEvidenceSetDigest": identity_set_digest(verified_identities),
        "verifiedEvidenceSetDigestVersion": IDENTITY_SET_DIGEST_VERSION,
        "latestVerifiedObservedAt": latest_verified,
        "latestObservedAt": latest_observed,
    }


# ---------------------------------------------------------------------------
# setDigest v1
# ---------------------------------------------------------------------------

def member_identity(producer_id: str, predicate_type: str, statement_sha256: str) -> str:
    return canonical_json_bytes({
        "predicateType": predicate_type,
        "producerId": producer_id,
        "statementSha256": statement_sha256,
    }).decode("utf-8")


@dataclass(frozen=True)
class ManifestMember:
    producer_id: str
    predicate_type: str
    statement_sha256: str

    def canonical(self) -> dict[str, str]:
        return {
            "predicateType": self.predicate_type,
            "producerId": self.producer_id,
            "statementSha256": self.statement_sha256,
        }

    @property
    def identity(self) -> str:
        return member_identity(
            self.producer_id, self.predicate_type, self.statement_sha256)


def normalize_members(members: Iterable[ManifestMember]) -> list[ManifestMember]:
    deduped: dict[tuple[str, str], ManifestMember] = {}
    for member in members:
        key = (member.predicate_type, member.statement_sha256)
        deduped.setdefault(key, member)
    ordered = sorted(
        deduped.values(),
        key=lambda m: (m.producer_id, m.predicate_type, m.statement_sha256),
    )
    if len(ordered) > MAX_MANIFEST_MEMBERS:
        raise PerEvidenceRequestError(
            "manifest_member_limit_exceeded", "manifest has too many members")
    return ordered


def compute_set_digest_v1(members: Iterable[ManifestMember]) -> str:
    ordered = normalize_members(members)
    return sha256_hex(canonical_json_bytes([m.canonical() for m in ordered]))


def compute_manifest_sha256(predicate: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json_bytes(predicate))


def derive_statement_sha256(raw_bundle: bytes) -> str:
    """Return the SHA-256 of the exact DSSE statement payload in a bundle."""
    try:
        bundle = json.loads(raw_bundle.decode("utf-8"))
        payload_encoded = bundle["dsseEnvelope"]["payload"]
        payload = base64.b64decode(
            payload_encoded.encode("ascii"), validate=True)
    except (ValueError, TypeError, KeyError, UnicodeDecodeError,
            binascii.Error):
        raise ValueError("object is not a readable bundle") from None
    return sha256_hex(payload)


def bundle_media_type(raw_bundle: bytes) -> str | None:
    try:
        bundle = json.loads(raw_bundle.decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    if not isinstance(bundle, dict):
        return None
    value = bundle.get("mediaType")
    return value if isinstance(value, str) else None


def extract_manifest_members(predicate: Mapping[str, Any]) -> list[ManifestMember]:
    evidence = predicate.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise PerEvidenceRequestError(
            "manifest_members_invalid", "manifest evidence is missing")
    members: list[ManifestMember] = []
    for entry in evidence:
        if not isinstance(entry, dict):
            raise PerEvidenceRequestError(
                "manifest_members_invalid", "manifest member must be an object")
        producer = entry.get("producerId")
        predicate_type = entry.get("predicateType")
        statement = entry.get("statementSha256")
        if isinstance(statement, str):
            match = _SHA256_PREFIXED.match(statement)
            if match:
                statement = match.group(1)
        if not isinstance(producer, str) or not producer \
                or not isinstance(predicate_type, str) or not predicate_type \
                or not is_hex64(statement):
            raise PerEvidenceRequestError(
                "manifest_members_invalid", "manifest member identity is invalid")
        members.append(ManifestMember(producer, predicate_type, statement))
    return normalize_members(members)


# ---------------------------------------------------------------------------
# Batch snapshots and currentness
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BatchSnapshot:
    set_digest: str
    set_digest_version: str
    precise_policy_digest: str
    signer_id: str
    public_key_sha256: str
    trust_anchor_digest: str

    @property
    def basis(self) -> tuple[str, ...]:
        return basis_tuple(
            self.precise_policy_digest, self.signer_id,
            self.public_key_sha256, self.trust_anchor_digest)

    def to_json(self) -> dict[str, str]:
        return {
            "setDigest": self.set_digest,
            "setDigestVersion": self.set_digest_version,
            "precisePolicyDigest": self.precise_policy_digest,
            "signerId": self.signer_id,
            "publicKeySha256": self.public_key_sha256,
            "trustAnchorDigest": self.trust_anchor_digest,
        }


SNAPSHOT_FIELDS = frozenset({
    "setDigest", "setDigestVersion", "precisePolicyDigest", "signerId",
    "publicKeySha256", "trustAnchorDigest",
})


def parse_batch_snapshot(value: Any) -> BatchSnapshot:
    if not isinstance(value, dict):
        raise PerEvidenceRequestError(
            "manifest_snapshot_required", "manifest snapshot is required")
    if set(value) != SNAPSHOT_FIELDS:
        missing = sorted(SNAPSHOT_FIELDS - set(value))
        extra = sorted(set(value) - SNAPSHOT_FIELDS)
        raise PerEvidenceRequestError(
            "manifest_snapshot_invalid",
            f"manifest snapshot fields are invalid: missing={missing} extra={extra}")
    set_digest = normalize_sha256(value.get("setDigest"))
    if value.get("setDigestVersion") != SET_DIGEST_VERSION_V1:
        raise PerEvidenceRequestError(
            "set_digest_version_unsupported", "setDigestVersion must be v1")
    strings = {}
    for key in ("precisePolicyDigest", "signerId", "publicKeySha256",
                "trustAnchorDigest"):
        raw = value.get(key)
        if not isinstance(raw, str) or not raw or len(raw) > 256 \
                or _CONTROL.search(raw):
            raise PerEvidenceRequestError(
                "manifest_snapshot_invalid", f"{key} is invalid")
        strings[key] = raw
    return BatchSnapshot(
        set_digest=set_digest,
        set_digest_version=SET_DIGEST_VERSION_V1,
        precise_policy_digest=strings["precisePolicyDigest"],
        signer_id=strings["signerId"],
        public_key_sha256=strings["publicKeySha256"],
        trust_anchor_digest=strings["trustAnchorDigest"],
    )


def basis_tuple(
    precise_policy_digest: str | None,
    signer_id: str | None,
    public_key_sha256: str | None,
    trust_anchor_digest: str | None,
) -> tuple[str | None, ...]:
    return (
        precise_policy_digest, signer_id, public_key_sha256, trust_anchor_digest,
    )


@dataclass(frozen=True)
class Attempt:
    operation_id: str
    created_at: str
    set_digest: str | None
    precise_policy_digest: str | None
    signer_id: str | None
    public_key_sha256: str | None
    trust_anchor_digest: str | None
    status: str
    signature_object_sha256: str | None = None
    manifest_status: str | None = None

    @property
    def basis(self) -> tuple[str | None, ...]:
        return basis_tuple(
            self.precise_policy_digest, self.signer_id,
            self.public_key_sha256, self.trust_anchor_digest)


def attempt_matches(
    attempt: Attempt, set_digest: str | None, basis: Sequence[str | None],
) -> bool:
    return attempt.set_digest == set_digest and attempt.basis == tuple(basis)


def latest_attempt(
    attempts: Iterable[Attempt], set_digest: str | None,
    basis: Sequence[str | None],
) -> Attempt | None:
    matching = [a for a in attempts if attempt_matches(a, set_digest, basis)]
    if not matching:
        return None
    return sorted(
        matching, key=lambda a: (a.created_at, a.operation_id), reverse=True)[0]


def drifted_attempt(
    attempt: Attempt, set_digest: str | None, basis: Sequence[str | None],
) -> bool:
    return not attempt_matches(attempt, set_digest, basis)


def _snapshot_from_json(value: Any) -> BatchSnapshot | None:
    if not isinstance(value, dict):
        return None
    try:
        return parse_batch_snapshot(value)
    except PerEvidenceRequestError:
        return None


def operation_snapshot(row: Mapping[str, Any]) -> BatchSnapshot | None:
    return _operation_snapshot(row)


def _operation_snapshot(row: Mapping[str, Any]) -> BatchSnapshot | None:
    for column in ("request_json", "result_json"):
        raw = row[column] if column in row.keys() else None
        if not isinstance(raw, str) or not raw:
            continue
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        snapshot = _snapshot_from_json(payload.get("manifestSnapshot"))
        if snapshot is not None:
            return snapshot
        target = payload.get("target")
        if isinstance(target, dict):
            candidate = _snapshot_from_json(target.get("manifestSnapshot"))
            if candidate is not None:
                return candidate
    return None


def load_batch_attempts(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[Attempt]:
    rows = conn.execute(
        """
        SELECT id, created_at, status, result_json,
               result_object_sha256, request_json
        FROM operations
        WHERE operation_type = ? AND target_kind = 'ociArtifact'
          AND target_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (_BATCH_OPERATION_TYPE, artifact_id),
    ).fetchall()
    attempts: list[Attempt] = []
    for row in rows:
        snapshot = _operation_snapshot(row)
        if snapshot is None:
            continue
        manifest_status = None
        raw_result = row["result_json"]
        if isinstance(raw_result, str) and raw_result:
            try:
                parsed = json.loads(raw_result)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, dict) and isinstance(
                    parsed.get("manifestStatus"), str):
                manifest_status = parsed["manifestStatus"]
        signature_object = row["result_object_sha256"]
        attempts.append(Attempt(
            operation_id=row["id"],
            created_at=row["created_at"],
            set_digest=snapshot.set_digest,
            precise_policy_digest=snapshot.precise_policy_digest,
            signer_id=snapshot.signer_id,
            public_key_sha256=snapshot.public_key_sha256,
            trust_anchor_digest=snapshot.trust_anchor_digest,
            status=row["status"],
            signature_object_sha256=signature_object,
            manifest_status=manifest_status,
        ))
    return attempts


def latest_signed_manifest_object(
    conn: sqlite3.Connection, artifact_id: str, set_digest: str | None,
) -> sqlite3.Row | None:
    if set_digest is None:
        return None
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND set_digest = ?
          AND set_digest_version = 'v1'
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, set_digest),
    ).fetchone()


def select_signed_manifest_object(
    conn: sqlite3.Connection, artifact_id: str, *,
    subject_uri: str,
    subject_digest_hex: str,
    manifest_sha256: str,
    set_digest: str,
    set_digest_version: str = SET_DIGEST_VERSION_V1,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND subject_uri = ?
          AND subject_digest_hex = ? AND manifest_sha256 = ?
          AND set_digest = ? AND set_digest_version = ?
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, subject_uri, subject_digest_hex, manifest_sha256,
         set_digest, set_digest_version),
    ).fetchone()


def select_latest_signed_manifest_candidate(
    conn: sqlite3.Connection, artifact_id: str, *,
    subject_uri: str,
    subject_digest_hex: str,
    set_digest: str,
    set_digest_version: str = SET_DIGEST_VERSION_V1,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND subject_uri = ?
          AND subject_digest_hex = ?
          AND set_digest = ? AND set_digest_version = ?
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, subject_uri, subject_digest_hex, set_digest,
         set_digest_version),
    ).fetchone()


def has_active_verify_evidence_operation(
    conn: sqlite3.Connection, artifact_id: str, evidence_id: str,
) -> bool:
    rows = conn.execute(
        """
        SELECT request_json FROM operations
        WHERE operation_type = 'verify-evidence'
          AND status IN ('queued', 'running')
          AND target_kind = 'evidence' AND target_id = ?
        """,
        (artifact_id,),
    ).fetchall()
    for row in rows:
        raw = row["request_json"]
        if not isinstance(raw, str) or not raw:
            continue
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(payload, dict):
            continue
        target = payload.get("target")
        if isinstance(target, dict) and target.get("evidenceId") == evidence_id:
            return True
    return False


def validate_external_bundle_binding(
    raw: bytes,
    *,
    repository_uri: str,
    artifact_digest_hex: str,
    predicate_type: str,
    statement_sha256: str,
) -> str | None:
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "evidence_bundle_invalid"
    if not isinstance(bundle, dict):
        return "evidence_bundle_invalid"
    if bundle.get("mediaType") != BUNDLE_MEDIA_TYPE:
        return "evidence_bundle_invalid"
    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, dict):
        return "evidence_bundle_invalid"
    if envelope.get("payloadType") != "application/vnd.in-toto+json":
        return "evidence_bundle_invalid"
    payload_encoded = envelope.get("payload")
    if not isinstance(payload_encoded, str) or not payload_encoded:
        return "evidence_bundle_invalid"
    try:
        payload = base64.b64decode(
            payload_encoded.encode("ascii"), validate=True)
    except (ValueError, TypeError, UnicodeEncodeError, binascii.Error):
        return "evidence_bundle_invalid"
    if not payload:
        return "evidence_bundle_invalid"
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return "evidence_bundle_invalid"
    for item in signatures:
        if not isinstance(item, dict):
            return "evidence_bundle_invalid"
        sig = item.get("sig")
        if not isinstance(sig, str) or not sig:
            return "evidence_bundle_invalid"
        try:
            decoded_sig = base64.b64decode(
                sig.encode("ascii"), validate=True)
        except (ValueError, TypeError, UnicodeEncodeError, binascii.Error):
            return "evidence_bundle_invalid"
        if not decoded_sig:
            return "evidence_bundle_invalid"
        if "keyid" in item and not isinstance(item.get("keyid"), str):
            return "evidence_bundle_invalid"
    if sha256_hex(payload) != statement_sha256:
        return "evidence_statement_mismatch"
    try:
        statement = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "evidence_bundle_invalid"
    if not isinstance(statement, dict):
        return "evidence_bundle_invalid"
    if statement.get("predicateType") != predicate_type:
        return "evidence_payload_predicate_mismatch"
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not subjects:
        return "evidence_payload_subject_mismatch"
    expected_name = (
        repository_uri[len("oci://"):]
        if repository_uri.startswith("oci://") else repository_uri
    )
    digests_by_name: dict[str, set[str]] = {}
    for subject in subjects:
        if not isinstance(subject, dict):
            return "evidence_payload_subject_mismatch"
        name = subject.get("name")
        digest = subject.get("digest")
        if not isinstance(name, str) or not isinstance(digest, dict):
            return "evidence_payload_subject_mismatch"
        digest_sha = digest.get("sha256")
        if not is_hex64(digest_sha):
            return "evidence_payload_subject_mismatch"
        digests_by_name.setdefault(name, set()).add(digest_sha)
    if any(len(values) != 1 for values in digests_by_name.values()):
        return "evidence_payload_subject_mismatch"
    if digests_by_name.get(expected_name) != {artifact_digest_hex}:
        return "evidence_payload_subject_mismatch"
    return None


MANIFEST_PENDING = "pending"


@dataclass(frozen=True)
class ManifestAttempt:
    operation_id: str
    created_at: str
    artifact_id: str
    evidence_id: str
    identity: tuple[str, str, str, str]
    basis: tuple[str, ...] | None
    set_digest: str | None
    set_digest_version: str | None
    status: str
    error_code: str | None
    manifest_status: str | None
    record: Mapping[str, Any] | None
    object_sha256: str | None = None
    manifest_sha256: str | None = None


def _manifest_result_status(row: Mapping[str, Any]) -> str | None:
    raw = row["result_json"] if "result_json" in row.keys() else None
    if not isinstance(raw, str) or not raw:
        return None
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    value = payload.get("manifestStatus")
    return value if isinstance(value, str) else None


def load_manifest_attempts(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[ManifestAttempt]:
    operations = conn.execute(
        """
        SELECT id, created_at, status, error_code, result_json, request_json
        FROM operations
        WHERE operation_type = 'verify-evidence'
          AND target_kind = 'evidence' AND target_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (artifact_id,),
    ).fetchall()
    records: dict[str, list[Any]] = {}
    for row in conn.execute(
            """
            SELECT r.* FROM evidence_verification_records r
            JOIN operations o ON o.id = r.operation_id
            WHERE r.artifact_id = ? AND r.attempt_scope = 'single'
              AND r.kind = 'crl-observation-manifest'
            ORDER BY o.created_at ASC, o.id ASC,
                     r.created_at ASC, r.id ASC
            """,
            (artifact_id,),
    ).fetchall():
        records.setdefault(row["operation_id"], []).append(row)
    attempts: list[ManifestAttempt] = []
    for operation in operations:
        try:
            payload = json.loads(operation["request_json"] or "{}")
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        target = payload.get("target")
        request = payload.get("verificationRequest")
        if not isinstance(target, dict) or not isinstance(request, dict) \
                or request.get("kind") != MANIFEST_KIND:
            continue
        evidence_id = target.get("evidenceId")
        if not isinstance(evidence_id, str) or not evidence_id:
            continue
        evidence_row = conn.execute(
            "SELECT * FROM evidence_records WHERE id = ?", (evidence_id,),
        ).fetchone()
        if evidence_row is None:
            continue
        try:
            metadata = parse_manifest_request_metadata(request)
        except PerEvidenceRequestError:
            continue
        snapshot_value = payload.get("manifestVerificationSnapshot")
        try:
            snapshot = parse_manifest_snapshot(snapshot_value)
        except PerEvidenceRequestError:
            snapshot = None
        op_records = records.get(operation["id"], [])
        attempts.append(ManifestAttempt(
            operation_id=operation["id"],
            created_at=operation["created_at"],
            artifact_id=artifact_id,
            evidence_id=evidence_id,
            identity=evidence_identity(evidence_row),
            basis=_stored_basis(payload),
            set_digest=snapshot["setDigest"] if snapshot else None,
            set_digest_version=(
                snapshot["setDigestVersion"] if snapshot else None),
            status=operation["status"],
            error_code=operation["error_code"],
            manifest_status=_manifest_result_status(operation),
            record=op_records[-1] if op_records else None,
            object_sha256=metadata.get("objectSha256"),
            manifest_sha256=metadata.get("manifestSha256"),
        ))
    return attempts


def manifest_outcome(attempt: ManifestAttempt) -> str:
    if attempt.status in ("queued", "running"):
        return MANIFEST_PENDING
    if attempt.status == "succeeded":
        return (MANIFEST_VERIFIED if attempt.manifest_status == MANIFEST_VERIFIED
                else MANIFEST_UNKNOWN)
    if attempt.status in ("failed", "blocked", "cancelled"):
        if attempt.manifest_status == MANIFEST_REJECTED \
                and attempt.error_code == "verifier_rejected":
            return MANIFEST_REJECTED
        return MANIFEST_EXECUTION_ERROR
    return MANIFEST_UNKNOWN


def _manifest_candidate(
    attempt: ManifestAttempt, set_digest: str | None,
    basis: tuple[str, ...] | None,
) -> bool:
    return basis is not None and attempt.basis == basis \
        and attempt.set_digest == set_digest \
        and attempt.set_digest_version == SET_DIGEST_VERSION_V1


def _latest_by_target(
    attempts: Iterable[ManifestAttempt],
) -> dict[str, ManifestAttempt]:
    latest: dict[str, ManifestAttempt] = {}
    for attempt in attempts:
        current = latest.get(attempt.evidence_id)
        if current is None or (
                attempt.created_at, attempt.operation_id) > (
                current.created_at, current.operation_id):
            latest[attempt.evidence_id] = attempt
    return latest


def manifest_target_status(
    attempt: ManifestAttempt, *, in_set: bool,
) -> str:
    outcome = manifest_outcome(attempt)
    if outcome == MANIFEST_VERIFIED:
        if not in_set:
            return MANIFEST_NOT_COVERED
        record = attempt.record
        if record is None or record["status"] != STATUS_VERIFIED:
            return MANIFEST_UNKNOWN
        return MANIFEST_VERIFIED
    if outcome == MANIFEST_REJECTED:
        return MANIFEST_NOT_COVERED
    return MANIFEST_UNKNOWN


def manifest_default_target_status(slot_status: str) -> str:
    if slot_status in (MANIFEST_VERIFIED, MANIFEST_UNKNOWN,
                       MANIFEST_EXECUTION_ERROR, MANIFEST_MISSING):
        return MANIFEST_UNKNOWN
    return MANIFEST_NOT_COVERED


def current_attempt_object(
    conn: sqlite3.Connection, artifact_id: str, set_digest: str | None,
    basis: Sequence[str | None],
) -> sqlite3.Row | None:
    """Select the object of the latest attempt matching the current basis."""
    if set_digest is None:
        return None
    attempt = latest_attempt(
        load_batch_attempts(conn, artifact_id), set_digest, basis)
    if attempt is None or not attempt.signature_object_sha256:
        return None
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND signature_object_sha256 = ?
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, attempt.signature_object_sha256),
    ).fetchone()


def current_evidence_rows(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[sqlite3.Row]:
    placeholders = ",".join("?" for _ in SUPPORTED_PREDICATES)
    return conn.execute(
        f"""
        SELECT * FROM (
          SELECT e.*,
                 ROW_NUMBER() OVER (
                   PARTITION BY e.predicate_type
                   ORDER BY e.last_seen_at DESC, e.observed_at DESC, e.id DESC
                 ) AS rn
          FROM evidence_records e
          WHERE e.artifact_id = ?
            AND e.predicate_type IN ({placeholders})
        ) WHERE rn = 1
        ORDER BY predicate_type ASC
        """,
        (artifact_id, *SUPPORTED_PREDICATES),
    ).fetchall()


def complete_basis(
    basis: Mapping[str, Any] | Sequence[str | None] | None,
) -> tuple[str, str, str, str] | None:
    """Return the four fixed basis values only when all are non-empty."""
    if isinstance(basis, Mapping):
        values = (
            basis.get("precisePolicyDigest"), basis.get("signerId"),
            basis.get("publicKeySha256"), basis.get("trustAnchorDigest"))
    elif isinstance(basis, Sequence) and not isinstance(basis, (str, bytes)) \
            and len(basis) == 4:
        values = tuple(basis)
    else:
        return None
    if not all(isinstance(value, str) and value for value in values):
        return None
    return values  # type: ignore[return-value]


def crl_observation_members(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[ManifestMember]:
    """Select the signed-member set with the same filter as the signer path."""
    artifact = conn.execute(
        "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
        (artifact_id,),
    ).fetchone()
    if artifact is None:
        return []
    from .operations.crl_observation_manifest import (
        select_crl_observation_member_rows,
    )
    rows = select_crl_observation_member_rows(
        conn,
        artifact_id=artifact_id,
        repository_uri=artifact["repository_uri"],
        digest_hex=artifact["digest_hex"],
    )
    return normalize_members([
        ManifestMember(
            producer_id=row["producer_id"],
            predicate_type=row["predicate_type"],
            statement_sha256=row["statement_sha256"],
        )
        for row in rows
    ])


def expected_basis_from_config(config: Any) -> dict[str, Any]:
    """Return the server-fixed verification basis selected from ``config``."""
    return {
        "precisePolicyDigest": getattr(
            config, "expected_precise_policy_digest", None),
        "signerId": getattr(config, "expected_signer_id", None),
        "publicKeySha256": getattr(
            config, "expected_public_key_sha256", None),
        "trustAnchorDigest": getattr(
            config, "expected_trust_anchor_digest", None),
    }


def validate_batch_snapshot_current(
    conn: sqlite3.Connection,
    artifact_id: str,
    snapshot: BatchSnapshot,
    expected_basis: Mapping[str, Any] | None,
) -> None:
    """Reject a snapshot that is not the current server-side set/basis."""
    values = complete_basis(expected_basis)
    if values is None:
        raise PerEvidenceRequestError(
            "manifest_snapshot_required",
            "a server-side setDigest/basis snapshot is required")
    if not isinstance(snapshot, BatchSnapshot):
        raise PerEvidenceRequestError(
            "manifest_snapshot_required",
            "a server-side setDigest/basis snapshot is required")
    members = crl_observation_members(conn, artifact_id)
    current_set_digest = compute_set_digest_v1(members)
    if snapshot.set_digest != current_set_digest:
        raise PerEvidenceRequestError(
            "manifest_snapshot_set_digest_mismatch",
            "manifest snapshot setDigest does not match the current members")
    if snapshot.basis != values:
        raise PerEvidenceRequestError(
            "manifest_snapshot_basis_mismatch",
            "manifest snapshot basis does not match the current server basis")


def derive_batch_snapshot(
    conn: sqlite3.Connection,
    artifact_id: str,
    basis: Mapping[str, Any] | Sequence[str | None],
) -> BatchSnapshot | None:
    members = crl_observation_members(conn, artifact_id)
    values = complete_basis(basis)
    if values is None:
        return None
    policy, signer, public_key, anchor = values
    return BatchSnapshot(
        set_digest=compute_set_digest_v1(members),
        set_digest_version=SET_DIGEST_VERSION_V1,
        precise_policy_digest=policy,
        signer_id=signer,
        public_key_sha256=public_key,
        trust_anchor_digest=anchor,
    )


_BATCH_SLOT = {
    "verified": (MANIFEST_VERIFIED, MANIFEST_UNKNOWN),
    "rejected": (MANIFEST_REJECTED, MANIFEST_NOT_COVERED),
    "execution_error": (MANIFEST_EXECUTION_ERROR, MANIFEST_UNKNOWN),
    "pending": (MANIFEST_UNKNOWN, MANIFEST_UNKNOWN),
    "failed": (MANIFEST_EXECUTION_ERROR, MANIFEST_UNKNOWN),
}


def batch_slot(status: str, *, object_readable: bool) -> tuple[str, str]:
    if not object_readable:
        return (MANIFEST_UNKNOWN, MANIFEST_UNKNOWN)
    return _BATCH_SLOT.get(status, (MANIFEST_UNKNOWN, MANIFEST_UNKNOWN))


def evidence_status_priority(statuses: Sequence[str]) -> str:
    values = set(statuses)
    if not values:
        return "missing"
    if "verified" in values and values & {
            "rejected", "execution_error", "unknown", "not_covered"}:
        return "mixed"
    if "verified" not in values and "rejected" in values:
        return "rejected"
    if "verified" not in values and "rejected" not in values \
            and "execution_error" in values:
        return "execution_error"
    if "verified" in values:
        return "verified"
    if "not_covered" in values:
        return "not_covered"
    if "unverified" in values:
        return "unverified"
    if "unknown" in values:
        return "unknown"
    return "missing"


ARTIFACT_VERIFICATION_STATUS_KEYS = (
    "verified", "rejected", "execution_error", "unknown", "not_covered",
    "unverified",
)
ARTIFACT_VERIFICATION_STATUS_VALUES = frozenset(
    ARTIFACT_VERIFICATION_STATUS_KEYS) | {"missing"}


def normalize_verification_status(value: Any) -> str:
    if isinstance(value, str) and value in ARTIFACT_VERIFICATION_STATUS_VALUES:
        return value
    return "unknown"


def verification_status_counts(statuses: Sequence[Any]) -> dict[str, int]:
    counts = {key: 0 for key in ARTIFACT_VERIFICATION_STATUS_KEYS}
    for value in statuses:
        normalized = normalize_verification_status(value)
        if normalized in counts:
            counts[normalized] += 1
    return counts


def project_verification_projection(
    *,
    manifest_status: Any,
    manifest_denominator: int,
    external_items: Sequence[Mapping[str, Any]],
    member_rows: Sequence[Mapping[str, Any]],
    limit: int = 200,
    offset: int = 0,
    include_verification_summary: bool = False,
) -> dict[str, Any]:
    external = list(external_items)
    members = list(member_rows)
    member_count = len(members)
    candidate_count = len(external)
    projection: dict[str, Any] = {
        "manifest": {
            "status": manifest_status,
            "memberCount": member_count,
            "denominator": manifest_denominator,
        },
        "members": {
            "items": members[offset:offset + limit],
            "limit": limit,
            "offset": offset,
            "total": member_count,
            "denominator": member_count,
        },
        "evidence": {
            "items": external,
            "candidateCount": candidate_count,
            "manifestMemberCount": member_count,
        },
    }
    if include_verification_summary:
        normalized = [
            normalize_verification_status(slot["status"])
            for slot in external
        ]
        normalized.append(normalize_verification_status(manifest_status))
        normalized.extend(
            normalize_verification_status(row["status"])
            for row in members)
        projection["verification"] = {
            "status": evidence_status_priority(normalized),
            "statusCounts": verification_status_counts(normalized),
        }
    return projection


def summarize_verification_status(
    manifest_status: Any,
    external_statuses: Sequence[Any],
    member_statuses: Sequence[Any],
    *,
    limit: int = 200,
    offset: int = 0,
) -> dict[str, Any]:
    external = list(external_statuses)
    members = list(member_statuses)
    normalized = [
        normalize_verification_status(value)
        for value in [*external, manifest_status, *members]
    ]
    return {
        "status": evidence_status_priority(normalized),
        "statusCounts": verification_status_counts(normalized),
        "memberCount": len(members),
        "candidateCount": len(external),
        "publicMembers": {
            "items": [
                normalize_verification_status(value)
                for value in members[offset:offset + limit]
            ],
            "limit": limit,
            "offset": offset,
            "total": len(members),
            "denominator": len(members),
        },
    }


def origin_status(statuses: Sequence[str]) -> str:
    values = set(statuses)
    if not values:
        return "missing"
    if values == {"verified"}:
        return "origin_verified"
    if "verified" in values:
        return "origin_mixed"
    if "rejected" in values:
        return "origin_rejected"
    if "execution_error" in values:
        return "origin_execution_error"
    if values & {"unverified", "not_covered", "not_verified"}:
        return "origin_unverified"
    if "unknown" in values:
        return "origin_unknown"
    return "not_applicable"


@dataclass(frozen=True)
class OriginCandidate:
    origin_key: str
    status: str
    time: str | None
    candidate_id: str


def origin_aggregate_status(statuses: Sequence[str]) -> str:
    ordered = [origin_status([value]) for value in statuses if value]
    for candidate in ORIGIN_ORDER:
        if candidate in ordered:
            return candidate
    return "missing"


def aggregate_origins(
    candidates: Iterable[OriginCandidate],
) -> list[dict[str, Any]]:
    latest: dict[str, OriginCandidate] = {}
    for candidate in candidates:
        current = latest.get(candidate.origin_key)
        incoming = (candidate.time or "", candidate.candidate_id)
        if current is None:
            latest[candidate.origin_key] = candidate
            continue
        existing = (current.time or "", current.candidate_id)
        if incoming > existing:
            latest[candidate.origin_key] = candidate
    result: list[dict[str, Any]] = []
    for key in sorted(latest):
        candidate = latest[key]
        result.append({
            "originKey": key,
            "status": origin_status([candidate.status]),
            "observedAt": candidate.time,
            "candidateId": candidate.candidate_id,
        })
    return result


# ---------------------------------------------------------------------------
# Per-evidence / manifest projection
# ---------------------------------------------------------------------------

def _readable(object_store: Any, storage_uri: str | None) -> bool:
    if not storage_uri or not isinstance(storage_uri, str) \
            or not storage_uri.startswith("objects://sha256/"):
        return False
    if object_store is None:
        return True
    digest = storage_uri[len("objects://sha256/"):].replace("/", "")
    if not is_hex64(digest):
        return False
    try:
        raw = object_store.get(digest)
    except ValueError:
        return False
    return raw is not None


def _latest_member_record(
    conn: sqlite3.Connection, artifact_id: str, member_identity_value: str,
    *, signature_object_sha256: str | None = None,
    attempt_scope: str | None = None,
) -> sqlite3.Row | None:
    sql = (
        "SELECT r.* FROM evidence_verification_records r "
        "JOIN operations o ON o.id = r.operation_id "
        "WHERE r.artifact_id = ? AND r.member_identity = ?"
    )
    params: list[Any] = [artifact_id, member_identity_value]
    if signature_object_sha256 is not None:
        sql += " AND r.signature_object_sha256 = ?"
        params.append(signature_object_sha256)
    if attempt_scope is not None:
        sql += " AND r.attempt_scope = ?"
        params.append(attempt_scope)
    sql += (" ORDER BY o.created_at DESC, o.id DESC, r.created_at DESC, "
            "r.id DESC LIMIT 1")
    return conn.execute(sql, tuple(params)).fetchone()


def _member_identity_for_row(row: sqlite3.Row) -> str:
    return member_identity(
        row["producer_id"], row["predicate_type"], row["statement_sha256"])


def _latest_evidence_record(
    conn: sqlite3.Connection, evidence_id: str,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT r.* FROM evidence_verification_records r
        JOIN operations o ON o.id = r.operation_id
        WHERE r.evidence_id = ?
        ORDER BY o.created_at DESC, o.id DESC, r.created_at DESC, r.id DESC
        LIMIT 1
        """,
        (evidence_id,),
    ).fetchone()


def _independent_origin_candidates(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[OriginCandidate]:
    candidates: list[OriginCandidate] = []
    rows = conn.execute(
        """
        SELECT id, path_type, status, source_record_id,
               COALESCE(last_verified_at, last_seen_at) AS observed_at
        FROM artifact_origin_paths
        WHERE artifact_id = ?
        ORDER BY last_seen_at DESC, id DESC
        """,
        (artifact_id,),
    ).fetchall()
    for row in rows:
        candidates.append(OriginCandidate(
            origin_key=f"{row['path_type']}:{row['source_record_id']}",
            status=row["status"],
            time=row["observed_at"],
            candidate_id=row["id"],
        ))
    declarations = conn.execute(
        """
        SELECT id, upstream_id, verification_status,
               COALESCE(verified_at, declared_at) AS observed_at
        FROM upstream_origin_declarations
        WHERE artifact_id = ?
        ORDER BY declared_at DESC, id DESC
        """,
        (artifact_id,),
    ).fetchall()
    for row in declarations:
        candidates.append(OriginCandidate(
            origin_key=f"upstream:{row['upstream_id']}",
            status=row["verification_status"],
            time=row["observed_at"],
            candidate_id=row["id"],
        ))
    return candidates


def _manifest_object_status(
    object_store: Any,
    *,
    object_sha256: Any,
    size_bytes: Any,
    storage_uri: Any,
    manifest_sha256: Any,
    set_digest: Any,
    repository_uri: str,
    artifact_digest_hex: str,
) -> str:
    if not is_hex64(object_sha256) or not is_hex64(manifest_sha256) \
            or not is_hex64(set_digest):
        return "mismatch"
    if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) \
            or size_bytes <= 0 or size_bytes > MAX_SIGNED_MANIFEST_BYTES:
        return "mismatch"
    if storage_uri != "objects://sha256/" + object_sha256:
        return "mismatch"
    if object_store is None:
        return "ok"
    try:
        raw = object_store.get(object_sha256)
    except (ValueError, OSError):
        return "mismatch"
    if raw is None:
        return "missing"
    if len(raw) != size_bytes or sha256_hex(raw) != object_sha256:
        return "mismatch"
    try:
        derived = derive_manifest_bundle(raw)
    except PerEvidenceRequestError:
        return "mismatch"
    expected_name = repository_uri[len("oci://"):] \
        if repository_uri.startswith("oci://") else repository_uri
    if derived["predicateType"] != MANIFEST_PREDICATE \
            or derived["manifestSha256"] != manifest_sha256 \
            or derived["setDigest"] != set_digest \
            or derived["setDigestVersion"] != SET_DIGEST_VERSION_V1 \
            or derived["subjectName"] != expected_name \
            or derived["subjectDigestHex"] != artifact_digest_hex:
        return "mismatch"
    return "ok"


def _signed_manifest_row_exact(
    conn: sqlite3.Connection, *, artifact_id: str, subject_uri: str,
    subject_digest_hex: str, manifest_sha256: str, set_digest: str,
    object_sha256: str,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND subject_uri = ?
          AND subject_digest_hex = ? AND manifest_sha256 = ?
          AND set_digest = ? AND set_digest_version = 'v1'
          AND signature_object_sha256 = ?
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, subject_uri, subject_digest_hex, manifest_sha256,
         set_digest, object_sha256),
    ).fetchone()


def _signed_manifest_row_any_for_tuple(
    conn: sqlite3.Connection, *, artifact_id: str, subject_uri: str,
    subject_digest_hex: str, manifest_sha256: str, set_digest: str,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND subject_uri = ?
          AND subject_digest_hex = ? AND manifest_sha256 = ?
          AND set_digest = ? AND set_digest_version = 'v1'
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, subject_uri, subject_digest_hex, manifest_sha256,
         set_digest),
    ).fetchone()


def _signed_manifest_row_by_object(
    conn: sqlite3.Connection, *, artifact_id: str, object_sha256: str,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT * FROM signed_manifest_objects
        WHERE artifact_id = ? AND signature_object_sha256 = ?
        ORDER BY created_at DESC, id DESC LIMIT 1
        """,
        (artifact_id, object_sha256),
    ).fetchone()


def _member_record_binding_current(
    conn: sqlite3.Connection,
    artifact_id: str,
    artifact: Any,
    *,
    attempt: ManifestAttempt,
    record: Mapping[str, Any] | None,
    set_digest: str | None,
    current_basis: tuple[str, ...] | None,
    object_store: Any,
) -> bool:
    if record is None or artifact is None or set_digest is None \
            or current_basis is None:
        return False
    if record["status"] != STATUS_VERIFIED:
        return False
    if record["set_digest"] != set_digest \
            or record["set_digest_version"] != SET_DIGEST_VERSION_V1:
        return False
    if _record_basis(record) != tuple(current_basis):
        return False
    if attempt.basis != tuple(current_basis) \
            or attempt.set_digest != set_digest \
            or attempt.set_digest_version != SET_DIGEST_VERSION_V1:
        return False
    meta_obj = attempt.object_sha256
    meta_manifest = attempt.manifest_sha256
    rec_obj = record["signature_object_sha256"]
    rec_manifest = record["manifest_sha256"]
    if meta_obj and rec_obj and meta_obj != rec_obj:
        return False
    if meta_manifest and rec_manifest and meta_manifest != rec_manifest:
        return False
    expected_obj = meta_obj or rec_obj
    expected_manifest = meta_manifest or rec_manifest
    if not is_hex64(expected_obj) or not is_hex64(expected_manifest):
        return False
    row = _signed_manifest_row_exact(
        conn, artifact_id=artifact_id,
        subject_uri=artifact["repository_uri"],
        subject_digest_hex=artifact["digest_hex"],
        manifest_sha256=expected_manifest,
        set_digest=set_digest,
        object_sha256=expected_obj)
    if row is None:
        return False
    if row["signer_id"] != current_basis[1] \
            or row["public_key_sha256"] != current_basis[2] \
            or row["subject_uri"] != artifact["repository_uri"] \
            or row["subject_digest_hex"] != artifact["digest_hex"] \
            or row["manifest_sha256"] != expected_manifest \
            or row["set_digest"] != set_digest \
            or row["set_digest_version"] != SET_DIGEST_VERSION_V1:
        return False
    return _manifest_object_status(
        object_store,
        object_sha256=row["signature_object_sha256"],
        size_bytes=row["size_bytes"],
        storage_uri=row["storage_uri"],
        manifest_sha256=row["manifest_sha256"],
        set_digest=row["set_digest"],
        repository_uri=artifact["repository_uri"],
        artifact_digest_hex=artifact["digest_hex"],
    ) == "ok"


def _precise_attempt_basis(payload: Mapping[str, Any]) -> tuple[str, ...] | None:
    values = (
        payload.get("precisePolicyDigest"), payload.get("signerId"),
        payload.get("publicKeySha256"), payload.get("trustAnchorDigest"),
    )
    if not all(isinstance(value, str) and value for value in values):
        return None
    return values


def load_precise_attest_attempts(
    conn: sqlite3.Connection, artifact_id: str,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, created_at, updated_at, finished_at, status, error_code,
               error_message, target_kind, target_id, target_uri,
               target_digest, request_json, result_json
        FROM operations
        WHERE operation_type = 'attest-crl-observation' AND target_id = ?
        ORDER BY created_at ASC, id ASC
        """,
        (artifact_id,),
    ).fetchall()
    attempts: list[dict[str, Any]] = []
    for row in rows:
        raw_result = row["result_json"]
        request_is_legacy = False
        raw_request = row["request_json"]
        if isinstance(raw_request, str) and raw_request:
            try:
                request_payload = json.loads(raw_request)
            except (ValueError, TypeError):
                request_payload = None
            if isinstance(request_payload, dict):
                target = request_payload.get("target")
                request_is_legacy = (
                    "manifestSnapshot" in request_payload
                    or (isinstance(target, dict)
                        and "manifestSnapshot" in target))
        if not isinstance(raw_result, str) or not raw_result:
            continue
        try:
            payload = json.loads(raw_result)
        except (ValueError, TypeError, RecursionError):
            if request_is_legacy:
                continue
            attempts.append({
                "operation_id": row["id"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "finished_at": row["finished_at"],
                "status": row["status"],
                "error_code": row["error_code"],
                "target_kind": row["target_kind"],
                "target_id": row["target_id"],
                "target_uri": row["target_uri"],
                "target_digest": row["target_digest"],
                "damaged": True,
                "payload": {},
                "basis": None,
                "manifest_status": None,
                "failure_stage": None,
                "reason": row["error_code"] or "attestation_projection_invalid",
                "manifest_sha256": None,
                "set_digest": None,
                "set_digest_version": None,
                "signature_object_sha256": None,
                "signer_id": None,
                "public_key_sha256": None,
                "precise_policy_digest": None,
                "trust_anchor_digest": None,
            })
            continue
        if not isinstance(payload, dict) \
                or payload.get("preciseAttestation") is not True:
            continue
        basis = _precise_attempt_basis(payload)
        attempts.append({
            "operation_id": row["id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "finished_at": row["finished_at"],
            "status": row["status"],
            "error_code": row["error_code"],
            "target_kind": row["target_kind"],
            "target_id": row["target_id"],
            "target_uri": row["target_uri"],
            "target_digest": row["target_digest"],
            "damaged": False,
            "payload": payload,
            "basis": basis,
            "manifest_status": payload.get("manifestStatus")
            if isinstance(payload.get("manifestStatus"), str) else None,
            "failure_stage": payload.get("failureStage")
            if isinstance(payload.get("failureStage"), str) else None,
            "reason": (
                payload.get("reason")
                if isinstance(payload.get("reason"), str)
                else row["error_code"]),
            "manifest_sha256": payload.get("manifestSha256")
            if isinstance(payload.get("manifestSha256"), str) else None,
            "set_digest": payload.get("setDigest")
            if isinstance(payload.get("setDigest"), str) else None,
            "set_digest_version": payload.get("setDigestVersion")
            if isinstance(payload.get("setDigestVersion"), str) else None,
            "signature_object_sha256": payload.get("signatureObjectSha256")
            if isinstance(payload.get("signatureObjectSha256"), str)
            else None,
            "signer_id": payload.get("signerId")
            if isinstance(payload.get("signerId"), str) else None,
            "public_key_sha256": payload.get("publicKeySha256")
            if isinstance(payload.get("publicKeySha256"), str) else None,
            "precise_policy_digest": payload.get("precisePolicyDigest")
            if isinstance(payload.get("precisePolicyDigest"), str) else None,
            "trust_anchor_digest": payload.get("trustAnchorDigest")
            if isinstance(payload.get("trustAnchorDigest"), str) else None,
        })
    return attempts


def crl_observation_attestation_projection(
    conn: sqlite3.Connection,
    artifact_id: str,
    *,
    basis: Mapping[str, Any] | Sequence[str | None] | None = None,
    object_store: Any = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "missing",
        "latestStatus": "missing",
        "hasAttempt": False,
        "hasCurrentAttempt": False,
        "hasCurrentObject": False,
        "latestOperationId": None,
        "latestOperationStatus": None,
        "currentOperationId": None,
        "currentOperationStatus": None,
        "manifestSha256": None,
        "setDigest": None,
        "setDigestVersion": None,
        "signatureObjectSha256": None,
        "signatureObjectSizeBytes": None,
        "signerId": None,
        "publicKeySha256": None,
        "precisePolicyDigest": None,
        "trustAnchorDigest": None,
        "signedAt": None,
        "reasonCode": None,
    }
    artifact = conn.execute(
        "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
        (artifact_id,),
    ).fetchone()
    if artifact is None:
        return result
    members = crl_observation_members(conn, artifact_id)
    current_set = compute_set_digest_v1(members) if members else None
    result["setDigest"] = current_set
    result["setDigestVersion"] = (
        SET_DIGEST_VERSION_V1 if current_set is not None else None)
    attempts = load_precise_attest_attempts(conn, artifact_id)
    if not attempts:
        return result
    result["hasAttempt"] = True
    current_basis = complete_basis(basis)
    expected_digest_uri = "sha256:" + artifact["digest_hex"]
    for attempt in attempts:
        attempt["target_ok"] = (
            attempt["target_kind"] == "ociArtifact"
            and attempt["target_id"] == artifact_id
            and attempt["target_uri"] == artifact["repository_uri"]
            and attempt["target_digest"] == expected_digest_uri)
    latest_any = max(
        attempts, key=lambda item: (item["created_at"], item["operation_id"]))
    result["latestOperationId"] = latest_any["operation_id"]
    result["latestOperationStatus"] = latest_any["status"]
    matching = []
    for attempt in attempts:
        if not attempt["target_ok"]:
            continue
        if current_set is None \
                or attempt["set_digest"] != current_set \
                or attempt["set_digest_version"] != SET_DIGEST_VERSION_V1:
            continue
        attempt_basis = attempt["basis"]
        basis_unavailable = (
            attempt["status"] != "succeeded"
            and attempt["reason"] == "verifier_basis_unavailable")
        if attempt_basis is None:
            if basis_unavailable:
                matching.append(attempt)
        elif current_basis is not None and attempt_basis == current_basis:
            matching.append(attempt)
    if not matching:
        if latest_any["damaged"] or not latest_any["target_ok"]:
            result["status"] = "invalid"
            result["latestStatus"] = "precise_manifest_invalid"
            result["reasonCode"] = (
                latest_any["reason"] or "attestation_invalid")
        else:
            result["status"] = "stale"
            result["latestStatus"] = "stale"
            result["reasonCode"] = "attestation_stale"
        return result
    latest = max(
        matching, key=lambda item: (item["created_at"], item["operation_id"]))
    result["latestOperationId"] = latest["operation_id"]
    result["latestOperationStatus"] = latest["status"]
    result["currentOperationId"] = latest["operation_id"]
    result["currentOperationStatus"] = latest["status"]
    result["hasCurrentAttempt"] = True
    basis_values = latest["basis"] or current_basis
    if basis_values is not None:
        result["precisePolicyDigest"] = basis_values[0]
        result["signerId"] = basis_values[1]
        result["publicKeySha256"] = basis_values[2]
        result["trustAnchorDigest"] = basis_values[3]
    if latest["status"] in ("queued", "running"):
        result["status"] = "missing"
        result["latestStatus"] = "pending"
        return result
    if latest["status"] == "succeeded":
        valid = (
            not latest["damaged"]
            and latest["manifest_status"] == "verified"
            and latest["basis"] is not None
            and (current_basis is None or latest["basis"] == current_basis)
            and is_hex64(latest["manifest_sha256"])
            and is_hex64(latest["signature_object_sha256"])
            and latest["set_digest"] == current_set
            and latest["set_digest_version"] == SET_DIGEST_VERSION_V1
            and latest["signer_id"] == latest["basis"][1]
            and latest["public_key_sha256"] == latest["basis"][2]
        )
        signed_uri = latest["payload"].get("signedManifestUri")
        if signed_uri is not None and signed_uri != (
                "/v1/signed-manifests/" + str(
                    latest["signature_object_sha256"])):
            valid = False
        declared_size = latest["payload"].get("signatureObjectSizeBytes")
        if declared_size is not None and (
                not isinstance(declared_size, int)
                or isinstance(declared_size, bool)
                or declared_size <= 0
                or declared_size > MAX_SIGNED_MANIFEST_BYTES):
            valid = False
        if not valid:
            result["status"] = "invalid"
            result["latestStatus"] = "precise_manifest_invalid"
            result["reasonCode"] = "attestation_projection_invalid"
            return result
        manifest_sha = latest["manifest_sha256"]
        object_sha = latest["signature_object_sha256"]
        row = _signed_manifest_row_exact(
            conn, artifact_id=artifact_id,
            subject_uri=artifact["repository_uri"],
            subject_digest_hex=artifact["digest_hex"],
            manifest_sha256=manifest_sha, set_digest=current_set,
            object_sha256=object_sha)
        if row is None:
            any_row = _signed_manifest_row_any_for_tuple(
                conn, artifact_id=artifact_id,
                subject_uri=artifact["repository_uri"],
                subject_digest_hex=artifact["digest_hex"],
                manifest_sha256=manifest_sha, set_digest=current_set)
            by_object = _signed_manifest_row_by_object(
                conn, artifact_id=artifact_id, object_sha256=object_sha)
            if any_row is not None or by_object is not None:
                result["status"] = "invalid"
                result["latestStatus"] = "precise_manifest_invalid"
                result["reasonCode"] = "manifest_object_mismatch"
            else:
                result["status"] = "missing"
                result["latestStatus"] = "missing"
            return result
        if row["signer_id"] != latest["basis"][1] \
                or row["public_key_sha256"] != latest["basis"][2] \
                or row["subject_uri"] != artifact["repository_uri"] \
                or row["subject_digest_hex"] != artifact["digest_hex"]:
            result["status"] = "invalid"
            result["latestStatus"] = "precise_manifest_invalid"
            result["reasonCode"] = "manifest_object_mismatch"
            return result
        object_status = _manifest_object_status(
            object_store,
            object_sha256=row["signature_object_sha256"],
            size_bytes=row["size_bytes"],
            storage_uri=row["storage_uri"],
            manifest_sha256=row["manifest_sha256"],
            set_digest=row["set_digest"],
            repository_uri=artifact["repository_uri"],
            artifact_digest_hex=artifact["digest_hex"])
        if object_status == "missing":
            result["status"] = "missing"
            result["latestStatus"] = "missing"
            return result
        if object_status != "ok":
            result["status"] = "invalid"
            result["latestStatus"] = "precise_manifest_invalid"
            result["reasonCode"] = "manifest_object_mismatch"
            return result
        result.update({
            "status": "available",
            "latestStatus": "precise_manifest_verified",
            "hasCurrentObject": True,
            "manifestSha256": row["manifest_sha256"],
            "setDigest": row["set_digest"],
            "setDigestVersion": row["set_digest_version"],
            "signatureObjectSha256": row["signature_object_sha256"],
            "signatureObjectSizeBytes": row["size_bytes"],
            "signedAt": latest["finished_at"] or latest["updated_at"],
            "reasonCode": None,
        })
        return result
    if latest["status"] in ("failed", "blocked", "cancelled"):
        reason = latest["reason"] or "precise_attestation_failed"
        stage = latest["failure_stage"] or ""
        manifest_status = latest["manifest_status"] or ""
        if stage == "signer":
            if manifest_status == "rejected" or "rejected" in reason:
                status, latest_status = "rejected", "signer_rejected"
            else:
                status, latest_status = "execution_error", "signer_execution_error"
        elif stage == "verifier":
            if manifest_status == "rejected" or reason in (
                    "verifier_rejected", "precise_manifest_rejected"):
                status, latest_status = "rejected", "precise_manifest_rejected"
            else:
                status = "execution_error"
                latest_status = "precise_manifest_execution_error"
        else:
            status = "execution_error"
            latest_status = "precise_manifest_execution_error"
        result.update({
            "status": status,
            "latestStatus": latest_status,
            "reasonCode": reason,
        })
        return result
    result["status"] = "invalid"
    result["latestStatus"] = "precise_manifest_invalid"
    result["reasonCode"] = "attestation_projection_invalid"
    return result


def _project_per_evidence_gap(
    conn: sqlite3.Connection,
    artifact_id: str,
    *,
    basis: Sequence[str | None] | None = None,
    object_store: Any = None,
    limit: int = 200,
    offset: int = 0,
    include_verification_summary: bool = False,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Project the per-evidence verification slots and manifest slot.

    The denominator is fixed by the current evidence candidates and the
    current manifest object; pagination only slices the returned member rows.
    """
    current_basis = complete_basis(basis)
    members = crl_observation_members(conn, artifact_id)
    set_digest = compute_set_digest_v1(members) if members else None
    member_keys = {
        (member.predicate_type, member.producer_id, member.statement_sha256)
        for member in members}
    artifact = conn.execute(
        "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
        (artifact_id,),
    ).fetchone()
    artifact_subject = (
        f"{artifact['repository_uri']}@sha256:{artifact['digest_hex']}"
        if artifact is not None else None)

    single_attempts = load_manifest_attempts(conn, artifact_id)
    all_target_attempts = _latest_by_target(single_attempts)
    target_attempts: dict[str, ManifestAttempt] = {}
    target_status: dict[str, str] = {}
    candidates = [
        attempt for attempt in single_attempts
        if _manifest_candidate(attempt, set_digest, current_basis)]
    single_driven = bool(candidates)
    precise_attempts = load_precise_attest_attempts(conn, artifact_id)
    precise_driven = False
    manifest_denominator_override: int | None = None
    single_object_valid = True
    object_row = latest_signed_manifest_object(conn, artifact_id, set_digest)
    any_object = object_row is not None
    manifest_status: str
    member_default: str
    current_object_sha: str | None = None
    current_attempt_id: str | None = None
    current_attempt_status: str | None = None
    batch_attempt_count = 0
    member_history_allowed = True

    if single_driven:
        latest = max(
            candidates,
            key=lambda value: (value.created_at, value.operation_id))
        current_attempt_id = latest.operation_id
        current_attempt_status = latest.status
        outcome = manifest_outcome(latest)
        manifest_status = {
            MANIFEST_VERIFIED: MANIFEST_VERIFIED,
            MANIFEST_REJECTED: MANIFEST_REJECTED,
            MANIFEST_EXECUTION_ERROR: MANIFEST_EXECUTION_ERROR,
        }.get(outcome, MANIFEST_UNKNOWN)
        if latest.record is not None:
            current_object_sha = latest.record["signature_object_sha256"]
        elif any_object:
            current_object_sha = object_row["signature_object_sha256"]
        member_default = manifest_default_target_status(manifest_status)
        target_attempts = _latest_by_target(candidates)
        for evidence_id, attempt in target_attempts.items():
            in_set = attempt.identity[1:] in member_keys
            target_status[evidence_id] = manifest_target_status(
                attempt, in_set=in_set)
        if manifest_status == MANIFEST_VERIFIED:
            record = latest.record
            meta_obj = latest.object_sha256
            meta_manifest = latest.manifest_sha256
            rec_obj = (
                record["signature_object_sha256"]
                if record is not None else None)
            rec_manifest = (
                record["manifest_sha256"] if record is not None else None)
            expected_obj = meta_obj or rec_obj
            expected_manifest = meta_manifest or rec_manifest
            degraded_status: str | None = None
            if artifact is None or not is_hex64(expected_obj) \
                    or not is_hex64(expected_manifest) \
                    or (meta_obj and rec_obj and meta_obj != rec_obj) \
                    or (meta_manifest and rec_manifest
                        and meta_manifest != rec_manifest):
                degraded_status = MANIFEST_EXECUTION_ERROR
            else:
                row = _signed_manifest_row_exact(
                    conn, artifact_id=artifact_id,
                    subject_uri=artifact["repository_uri"],
                    subject_digest_hex=artifact["digest_hex"],
                    manifest_sha256=expected_manifest,
                    set_digest=set_digest,
                    object_sha256=expected_obj)
                if row is None:
                    any_tuple_row = _signed_manifest_row_any_for_tuple(
                        conn, artifact_id=artifact_id,
                        subject_uri=artifact["repository_uri"],
                        subject_digest_hex=artifact["digest_hex"],
                        manifest_sha256=expected_manifest,
                        set_digest=set_digest)
                    by_object_row = _signed_manifest_row_by_object(
                        conn, artifact_id=artifact_id,
                        object_sha256=expected_obj)
                    degraded_status = (
                        MANIFEST_EXECUTION_ERROR
                        if any_tuple_row is not None or by_object_row is not None
                        else MANIFEST_MISSING)
                else:
                    basis_values = latest.basis or ()
                    if len(basis_values) < 4 \
                            or row["signer_id"] != basis_values[1] \
                            or row["public_key_sha256"] != basis_values[2] \
                            or row["subject_uri"] != artifact["repository_uri"] \
                            or row["subject_digest_hex"] != artifact["digest_hex"] \
                            or row["manifest_sha256"] != expected_manifest:
                        degraded_status = MANIFEST_EXECUTION_ERROR
                    else:
                        object_status = _manifest_object_status(
                            object_store,
                            object_sha256=row["signature_object_sha256"],
                            size_bytes=row["size_bytes"],
                            storage_uri=row["storage_uri"],
                            manifest_sha256=row["manifest_sha256"],
                            set_digest=row["set_digest"],
                            repository_uri=artifact["repository_uri"],
                            artifact_digest_hex=artifact["digest_hex"])
                        if object_status == "missing":
                            degraded_status = MANIFEST_MISSING
                        elif object_status != "ok":
                            degraded_status = MANIFEST_EXECUTION_ERROR
            if degraded_status is not None:
                manifest_status = degraded_status
                member_default = manifest_default_target_status(manifest_status)
                current_object_sha = None
                single_object_valid = False
    elif single_attempts and current_basis is None:
        manifest_status = MANIFEST_UNKNOWN
        member_default = MANIFEST_UNKNOWN
        member_history_allowed = False
        if any_object:
            current_object_sha = object_row["signature_object_sha256"]
    elif precise_attempts:
        precise_driven = True
        projection_state = crl_observation_attestation_projection(
            conn, artifact_id, basis=current_basis,
            object_store=object_store)
        manifest_status = {
            "available": MANIFEST_VERIFIED,
            "missing": MANIFEST_MISSING,
            "stale": MANIFEST_MISSING,
            "rejected": MANIFEST_REJECTED,
            "execution_error": MANIFEST_EXECUTION_ERROR,
            "invalid": MANIFEST_EXECUTION_ERROR,
        }.get(projection_state["status"], MANIFEST_MISSING)
        member_default = manifest_default_target_status(manifest_status)
        member_history_allowed = False
        if projection_state.get("currentOperationId"):
            current_attempt_id = projection_state["currentOperationId"]
            current_attempt_status = projection_state[
                "currentOperationStatus"]
        if projection_state["status"] == "available":
            current_object_sha = projection_state.get("signatureObjectSha256")
        manifest_denominator_override = (
            1 if (projection_state.get("hasCurrentAttempt")
                  or projection_state.get("hasCurrentObject")) else 0)
    else:
        attempts = load_batch_attempts(conn, artifact_id)
        batch_attempt_count = len(attempts)
        current_attempt = latest_attempt(
            attempts, set_digest, current_basis or (None, None, None, None))
        if current_attempt is not None:
            current_attempt_id = current_attempt.operation_id
            current_attempt_status = current_attempt.status
            object_sha = current_attempt.signature_object_sha256
            object_readable = False
            if object_sha:
                row = conn.execute(
                    "SELECT storage_uri FROM signed_manifest_objects "
                    "WHERE artifact_id = ? AND signature_object_sha256 = ? "
                    "ORDER BY created_at DESC, id DESC LIMIT 1",
                    (artifact_id, object_sha),
                ).fetchone()
                object_readable = _readable(
                    object_store, row["storage_uri"] if row else None)
                if object_readable:
                    current_object_sha = object_sha
            mapped_status = current_attempt.manifest_status or {
                "queued": "pending", "running": "pending",
                "succeeded": "verified", "failed": "failed",
                "blocked": "failed", "cancelled": "failed",
            }.get(current_attempt.status, "pending")
            manifest_status, member_default = batch_slot(
                mapped_status, object_readable=object_readable)
        elif any_object:
            manifest_status = MANIFEST_NOT_COVERED
            member_default = MANIFEST_NOT_COVERED
        elif members:
            manifest_status = MANIFEST_MISSING
            member_default = MANIFEST_UNKNOWN
        else:
            manifest_status = MANIFEST_MISSING
            member_default = MANIFEST_MISSING

    member_rows: list[dict[str, Any]] = []
    verified_member_count = 0
    for member in members:
        evidence = conn.execute(
            "SELECT id, observed_at FROM evidence_records "
            "WHERE artifact_id = ? AND producer_id = ? "
            "AND predicate_type = ? AND statement_sha256 = ? "
            "ORDER BY last_seen_at DESC, observed_at DESC, id DESC LIMIT 1",
            (artifact_id, member.producer_id, member.predicate_type,
             member.statement_sha256),
        ).fetchone()
        evidence_id = evidence["id"] if evidence else None
        record = None
        if single_driven:
            attempt = target_attempts.get(evidence_id) if evidence_id else None
            if attempt is not None:
                status = target_status.get(evidence_id, member_default)
                record = attempt.record
            else:
                status = member_default
            if status == MANIFEST_VERIFIED:
                if not single_object_valid:
                    status = member_default
                    record = None
                elif attempt is None or not _member_record_binding_current(
                        conn, artifact_id, artifact,
                        attempt=attempt, record=record,
                        set_digest=set_digest, current_basis=current_basis,
                        object_store=object_store):
                    status = MANIFEST_UNKNOWN
                    record = None
        elif precise_driven:
            status = member_default
        else:
            if current_object_sha is not None and member_history_allowed:
                record = _latest_member_record(
                    conn, artifact_id, member.identity,
                    signature_object_sha256=current_object_sha,
                    attempt_scope=ATTEMPT_BATCH)
            if record is not None:
                status = record["status"]
            elif single_attempts and evidence_id in all_target_attempts:
                status = MANIFEST_UNKNOWN
            else:
                status = member_default
        if status == MANIFEST_VERIFIED:
            verified_member_count += 1
        member_rows.append({
            "memberIdentity": member.identity,
            "producerId": member.producer_id,
            "predicateType": member.predicate_type,
            "statementSha256": member.statement_sha256,
            "evidenceId": evidence_id,
            "status": status,
            "observedAt": evidence["observed_at"] if evidence else None,
            "setDigest": record["set_digest"] if record else set_digest,
            "signatureObjectSha256": (
                record["signature_object_sha256"] if record
                else current_object_sha),
            "verifiedAt": record["verified_at"] if record else None,
            "errorCode": record["error_code"] if record else None,
        })

    external = compute_external_currentness(
        conn, artifact_id, basis=basis, object_store=object_store)
    evidence_slots = external["items"]
    verified_identities = {
        tuple(slot["identity"]) for slot in evidence_slots
        if slot["status"] == STATUS_VERIFIED}
    latest_verified = external["latestVerifiedObservedAt"]
    if single_driven:
        for row in member_rows:
            if row["status"] != MANIFEST_VERIFIED or artifact_subject is None:
                continue
            verified_identities.add((
                artifact_subject, row["predicateType"], row["producerId"],
                row["statementSha256"]))
            observed = row["observedAt"]
            if isinstance(observed, str) and observed and (
                    latest_verified is None or observed > latest_verified):
                latest_verified = observed

    origin_candidates = [
        OriginCandidate(
            origin_key=slot["producer"] or "unknown-local",
            status=slot["status"],
            time=slot["observedAt"],
            candidate_id=slot["evidenceId"],
        )
        for slot in evidence_slots
    ]
    origin_candidates.extend(_independent_origin_candidates(conn, artifact_id))
    origins = aggregate_origins(origin_candidates)
    origin_aggregate = origin_aggregate_status(
        [candidate.status for candidate in origin_candidates])
    if precise_driven:
        manifest_denominator = manifest_denominator_override or 0
    elif single_driven:
        manifest_denominator = 1 if (any_object or candidates) else 0
    else:
        manifest_denominator = 1 if (any_object or batch_attempt_count) else 0
    projection = project_verification_projection(
        manifest_status=manifest_status,
        manifest_denominator=manifest_denominator,
        external_items=evidence_slots,
        member_rows=member_rows,
        limit=limit,
        offset=offset,
        include_verification_summary=include_verification_summary,
    )
    result = {
        "origins": origins,
        "originAggregate": origin_aggregate,
        "manifest": {
            "status": manifest_status,
            "setDigest": set_digest,
            "setDigestVersion": SET_DIGEST_VERSION_V1 if set_digest else None,
            "signatureObjectSha256": current_object_sha,
            "currentAttemptId": current_attempt_id,
            "currentAttemptStatus": current_attempt_status,
            "memberCount": projection["manifest"]["memberCount"],
            "memberVerifiedCount": (
                verified_member_count
                if (single_attempts or precise_driven) else (
                    1 if manifest_status == MANIFEST_VERIFIED else 0)),
            "denominator": projection["manifest"]["denominator"],
        },
        "members": projection["members"],
        "evidence": {
            "items": projection["evidence"]["items"],
            "basisAvailable": external["basisAvailable"],
            "candidateCount": projection["evidence"]["candidateCount"],
            "verifiedEvidenceCount": len(verified_identities),
            "verifiedEvidenceSetDigest": identity_set_digest(
                verified_identities),
            "verifiedEvidenceSetDigestVersion": (
                external["verifiedEvidenceSetDigestVersion"]),
            "manifestVerifiedCount": (
                1 if manifest_status == MANIFEST_VERIFIED else 0),
            "manifestMemberVerifiedCount": (
                verified_member_count
                if (single_attempts or precise_driven) else None),
            "manifestMemberCount": (
                projection["evidence"]["manifestMemberCount"]),
        },
        "latestVerifiedObservedAt": latest_verified,
        "latestObservedAt": external["latestObservedAt"],
    }
    summary = projection.get("verification")
    return result, summary


def compute_per_evidence_gap(
    conn: sqlite3.Connection,
    artifact_id: str,
    *,
    basis: Sequence[str | None] | None = None,
    object_store: Any = None,
    limit: int = 200,
    offset: int = 0,
) -> dict[str, Any]:
    result, _summary = _project_per_evidence_gap(
        conn, artifact_id, basis=basis, object_store=object_store,
        limit=limit, offset=offset)
    return result


def compute_per_evidence_gap_with_verification(
    conn: sqlite3.Connection,
    artifact_id: str,
    *,
    basis: Sequence[str | None] | None = None,
    object_store: Any = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    result, summary = _project_per_evidence_gap(
        conn, artifact_id, basis=basis, object_store=object_store,
        limit=limit, offset=offset, include_verification_summary=True)
    if summary is None:
        raise RuntimeError("verification summary was not computed")
    return result, summary


# ---------------------------------------------------------------------------
# Append helpers
# ---------------------------------------------------------------------------

def insert_signed_manifest_object(
    conn: sqlite3.Connection,
    *,
    artifact_id: str,
    subject_uri: str,
    subject_digest_hex: str,
    signature_object_sha256: str,
    storage_uri: str,
    size_bytes: int,
    manifest_sha256: str,
    set_digest: str,
    signer_id: str,
    public_key_sha256: str,
    created_by_operation: str,
    created_at: str | None = None,
) -> str:
    object_id = stable_id(
        "smo", f"{artifact_id}\x1f{signature_object_sha256}")
    existing = conn.execute(
        "SELECT * FROM signed_manifest_objects WHERE id = ?",
        (object_id,),
    ).fetchone()
    if existing is not None:
        expected = {
            "artifact_id": artifact_id,
            "subject_uri": subject_uri,
            "subject_digest_algorithm": "sha256",
            "subject_digest_hex": subject_digest_hex,
            "signature_object_sha256": signature_object_sha256,
            "storage_uri": storage_uri,
            "size_bytes": size_bytes,
            "manifest_sha256": manifest_sha256,
            "set_digest": set_digest,
            "set_digest_version": SET_DIGEST_VERSION_V1,
            "signer_id": signer_id,
            "public_key_sha256": public_key_sha256,
        }
        if any(existing[key] != value for key, value in expected.items()):
            raise ValueError("signed_manifest_object_conflict")
        return object_id
    conn.execute(
        """
        INSERT INTO signed_manifest_objects (
            id, artifact_id, subject_uri, subject_digest_algorithm,
            subject_digest_hex, signature_object_sha256, storage_uri,
            size_bytes, manifest_sha256, set_digest, set_digest_version,
            signer_id, public_key_sha256, created_by_operation, created_at
        ) VALUES (?, ?, ?, 'sha256', ?, ?, ?, ?, ?, ?, 'v1', ?, ?, ?, ?)
        """,
        (
            object_id, artifact_id, subject_uri, subject_digest_hex,
            signature_object_sha256, storage_uri, size_bytes, manifest_sha256,
            set_digest, signer_id, public_key_sha256, created_by_operation,
            created_at or _utcnow(),
        ),
    )
    return object_id


def append_verification_record(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    artifact_id: str,
    operation_id: str,
    attempt_scope: str,
    kind: str,
    status: str,
    signature_object_sha256: str | None = None,
    manifest_sha256: str | None = None,
    set_digest: str | None = None,
    set_digest_version: str | None = None,
    member_identity_value: str | None = None,
    precise_policy_digest: str | None = None,
    signer_id: str | None = None,
    public_key_sha256: str | None = None,
    trust_anchor_digest: str | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    details: Mapping[str, Any] | None = None,
    verified_at: str | None = None,
    created_at: str | None = None,
) -> str:
    if status not in (STATUS_VERIFIED, STATUS_REJECTED,
                      STATUS_EXECUTION_ERROR, STATUS_UNKNOWN):
        raise ValueError(f"invalid verification status: {status}")
    if attempt_scope not in (ATTEMPT_BATCH, ATTEMPT_SINGLE):
        raise ValueError(f"invalid attempt scope: {attempt_scope}")
    now = created_at or _utcnow()
    record_id = stable_id(
        "evr",
        f"{evidence_id}\x1f{operation_id}\x1f{attempt_scope}\x1f{status}\x1f{now}",
    )
    conn.execute(
        """
        INSERT INTO evidence_verification_records (
            id, evidence_id, artifact_id, operation_id, attempt_scope, kind,
            signature_object_sha256, manifest_sha256, set_digest,
            set_digest_version, member_identity, status, precise_policy_digest,
            signer_id, public_key_sha256, trust_anchor_digest, error_code,
            error_message, details_json, verified_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_id, evidence_id, artifact_id, operation_id, attempt_scope,
            kind, signature_object_sha256, manifest_sha256, set_digest,
            set_digest_version, member_identity_value, status,
            precise_policy_digest, signer_id, public_key_sha256,
            trust_anchor_digest, error_code, error_message,
            json.dumps(details or {}, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False),
            verified_at, now,
        ),
    )
    return record_id


def latest_verification_for_evidence(
    conn: sqlite3.Connection, evidence_id: str,
) -> sqlite3.Row | None:
    return _latest_evidence_record(conn, evidence_id)


def current_evidence_slot(
    conn: sqlite3.Connection, artifact_id: str, evidence_id: str,
    *, basis: Sequence[str | None] | None, object_store: Any = None,
) -> dict[str, Any] | None:
    currentness = compute_external_currentness(
        conn, artifact_id, basis=basis, object_store=object_store)
    for item in currentness["items"]:
        if item["evidenceId"] == evidence_id:
            return item
    return None


def verified_evidence_count(
    conn: sqlite3.Connection, artifact_id: str,
    basis: Sequence[str | None] | None = None,
    object_store: Any = None,
) -> int:
    return int(compute_external_currentness(
        conn, artifact_id, basis=basis,
        object_store=object_store)["verifiedEvidenceCount"])
