#!/usr/bin/env python3

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


IMAGE_REF_PATTERN = re.compile(
    r"^[a-zA-Z0-9._:-]+/[a-zA-Z0-9._/-]+@sha256:[0-9a-f]{64}$"
)


def required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"required environment variable is empty: {name}")
    return value


VERIFIER_TOKEN = required_env("VERIFIER_TOKEN")
TRUST_POLICY_PATH = Path(
    os.environ.get("TRUST_POLICY_PATH", "/trust/trust-policy.json")
)
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "4961"))
MAX_REQUEST_BYTES = int(os.environ.get("MAX_REQUEST_BYTES", str(64 * 1024)))
PRECISE_MAX_REQUEST_BYTES = 24 * 1024 * 1024
PRECISE_MAX_OBJECT_BYTES = 16 * 1024 * 1024
PRECISE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
MANIFEST_KIND = "crl-observation-manifest"
MANIFEST_PREDICATE = (
    "https://cyberresilience.local/attestations/"
    "crl-observation-manifest/v1")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_URI_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_URI_CHARS_RE = re.compile(r"^[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+$")
_URI_FORBIDDEN_RE = re.compile(r"[\x00-\x20\x7f-\x9f\\]")
_URI_PATH_RE = re.compile(
    r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})*$")
_URI_QUERY_FRAGMENT_RE = re.compile(
    r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*$")


def is_valid_absolute_uri(value: Any) -> bool:
    """Strict RFC 3986 absolute-URI predicate validation (mirrors the API).

    Both the API/Worker request validator and this Verifier reject the same
    scheme/authority/path/percent-encoding/control-character vectors so a
    syntactically invalid predicate can never pass one side only.
    """
    if not isinstance(value, str) or not value or len(value) > 2048:
        return False
    if _URI_FORBIDDEN_RE.search(value) or not _URI_CHARS_RE.fullmatch(value) \
            or _URI_PERCENT_RE.search(value):
        return False
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        parts.port
    except ValueError:
        return False
    if not _URI_SCHEME_RE.fullmatch(parts.scheme) or not parts.netloc \
            or not hostname or "@" in parts.netloc:
        return False
    if parts.path and not parts.path.startswith("/"):
        return False
    if not _URI_PATH_RE.fullmatch(parts.path):
        return False
    if not _URI_QUERY_FRAGMENT_RE.fullmatch(parts.query):
        return False
    if not _URI_QUERY_FRAGMENT_RE.fullmatch(parts.fragment):
        return False
    return True

if not TRUST_POLICY_PATH.is_file():
    raise RuntimeError(f"Trust Policy is missing: {TRUST_POLICY_PATH}")

TRUST_POLICY_BYTES = TRUST_POLICY_PATH.read_bytes()
TRUST_POLICY = json.loads(TRUST_POLICY_BYTES)
TRUST_POLICY_DIGEST = "sha256:" + hashlib.sha256(TRUST_POLICY_BYTES).hexdigest()
PUBLIC_KEY_PATH = Path(TRUST_POLICY["publicKeyPath"])
ALLOWED_IMAGE_PREFIXES = tuple(TRUST_POLICY["allowedImagePrefixes"])
REQUIRED_ATTESTATIONS = tuple(TRUST_POLICY["requiredAttestations"])
ALLOW_HTTP_REGISTRY = bool(TRUST_POLICY.get("allowHttpRegistry", False))
IGNORE_TRANSPARENCY_LOG = bool(
    TRUST_POLICY.get("ignoreTransparencyLog", False)
)

if not PUBLIC_KEY_PATH.is_file():
    raise RuntimeError(f"trusted Cosign public key is missing: {PUBLIC_KEY_PATH}")


def json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def validate_image_ref(image_ref: Any) -> str:
    if not isinstance(image_ref, str) or not IMAGE_REF_PATTERN.fullmatch(image_ref):
        raise ValueError("imageRef must be an immutable sha256 OCI reference")
    if not image_ref.startswith(ALLOWED_IMAGE_PREFIXES):
        raise ValueError("imageRef is outside the Trust Policy allowlist")
    return image_ref


def parse_cosign_json(output: str) -> list[Any]:
    decoder = json.JSONDecoder()
    values: list[Any] = []
    offset = 0

    while offset < len(output):
        while offset < len(output) and output[offset].isspace():
            offset += 1
        if offset >= len(output):
            break

        value, offset = decoder.raw_decode(output, offset)
        if isinstance(value, list):
            values.extend(value)
        else:
            values.append(value)

    return values


class TrustPolicyNotSatisfied(Exception):
    """Raised when the artifact is in scope but does not satisfy the fixed
    Trust Policy (missing trusted signature or a required attestation)."""


def _valid_policy_basis_string(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 256:
        return None
    if any(ord(character) < 0x20 or ord(character) == 0x7F
           for character in value):
        return None
    return value


def precise_settings() -> dict[str, Any] | None:
    policy_path_raw = os.environ.get("PRECISE_POLICY_PATH", "")
    if not policy_path_raw:
        return None
    policy_path = Path(policy_path_raw)
    if not policy_path.is_file():
        return None
    try:
        policy_bytes = policy_path.read_bytes()
        policy = json.loads(policy_bytes)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(policy, dict):
        return None
    key_path_raw = policy.get("publicKeyPath")
    if not isinstance(key_path_raw, str) or not key_path_raw:
        return None
    key_path = Path(key_path_raw)
    if not key_path.is_file():
        return None
    try:
        key_bytes = key_path.read_bytes()
    except OSError:
        return None
    if not key_bytes:
        return None
    signer_id = _valid_policy_basis_string(policy.get("signerId"))
    public_key_sha = _valid_policy_basis_string(policy.get("publicKeySha256"))
    trust_anchor = _valid_policy_basis_string(policy.get("trustAnchorDigest"))
    if signer_id is None or public_key_sha is None or trust_anchor is None:
        return None
    actual_sha = spki_sha256_bytes(key_bytes)
    if actual_sha is None:
        return None
    declared = public_key_sha
    if declared.startswith("sha256:"):
        declared = declared[len("sha256:"):]
    if not hmac.compare_digest(declared, actual_sha):
        return None
    precise_digest = "sha256:" + hashlib.sha256(policy_bytes).hexdigest()
    return {
        "precisePolicyDigest": precise_digest,
        "signerId": signer_id,
        "publicKeySha256": public_key_sha,
        "trustAnchorDigest": trust_anchor,
        "publicKeyPath": key_path,
        "publicKeyBytes": key_bytes,
    }


def spki_sha256_bytes(key_bytes: bytes) -> str | None:
    try:
        result = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "PEM",
             "-outform", "DER"],
            check=True,
            input=key_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return hashlib.sha256(result.stdout).hexdigest()


def spki_sha256(key_path: Path) -> str | None:
    try:
        key_bytes = key_path.read_bytes()
    except OSError:
        return None
    return spki_sha256_bytes(key_bytes)


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _require_hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise ValueError(f"{name} must be 64 lowercase hex")
    return value


def _validate_precise_request(request: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "protocolVersion", "requestId", "kind", "object", "statement",
        "subject", "manifest",
    }
    if set(request) - allowed:
        raise ValueError("unknown request field")
    if request.get("protocolVersion") != "1":
        raise ValueError("protocolVersion must be \"1\"")
    request_id = request.get("requestId")
    if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
        raise ValueError("requestId is invalid")
    kind = request.get("kind")
    if kind not in ("external-bundle", MANIFEST_KIND):
        raise ValueError("kind is not supported")
    if kind == MANIFEST_KIND \
            and (not isinstance(request.get("statement"), dict)
                 or request["statement"].get("predicateType")
                 != MANIFEST_PREDICATE):
        raise ValueError("statement.predicateType is not a manifest")

    obj = request.get("object")
    if not isinstance(obj, dict):
        raise ValueError("object must be an object")
    if set(obj) - {"mediaType", "encoding", "bytes", "sha256", "sizeBytes"}:
        raise ValueError("unknown object field")
    if obj.get("mediaType") != PRECISE_BUNDLE_MEDIA_TYPE:
        raise ValueError("object.mediaType is not bundle v0.3")
    if obj.get("encoding") != "base64":
        raise ValueError("object.encoding must be base64")
    encoded = obj.get("bytes")
    size = obj.get("sizeBytes")
    object_sha = _require_hex64(obj.get("sha256"), "object.sha256")
    if not isinstance(encoded, str) or not encoded or not isinstance(size, int) or isinstance(size, bool):
        raise ValueError("object bytes/size is invalid")
    if size < 0 or size > PRECISE_MAX_OBJECT_BYTES:
        raise ValueError("object exceeds size limit")
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError):
        raise ValueError("object.bytes is not standard base64") from None
    if len(raw) != size or len(raw) > PRECISE_MAX_OBJECT_BYTES:
        raise ValueError("object size does not match")
    if hashlib.sha256(raw).hexdigest() != object_sha:
        raise ValueError("object sha256 does not match")

    statement = request.get("statement")
    if not isinstance(statement, dict):
        raise ValueError("statement must be an object")
    if set(statement) - {"sha256", "predicateType"}:
        raise ValueError("unknown statement field")
    predicate_type = statement.get("predicateType")
    if not is_valid_absolute_uri(predicate_type):
        raise ValueError("statement.predicateType must be an absolute URI")
    statement_sha = statement.get("sha256")
    if kind == "external-bundle":
        if not isinstance(statement_sha, str):
            raise ValueError("statement.sha256 is required")
        statement_sha = _require_hex64(
            _SHA256_PREFIXED_RE.sub(r"\1", statement_sha)
            if _SHA256_PREFIXED_RE.fullmatch(statement_sha) else statement_sha,
            "statement.sha256",
        )
    elif statement_sha is not None:
        normalized = statement_sha
        match = _SHA256_PREFIXED_RE.fullmatch(statement_sha) if isinstance(statement_sha, str) else None
        if match:
            normalized = match.group(1)
        statement_sha = _require_hex64(normalized, "statement.sha256")

    subject = request.get("subject")
    if not isinstance(subject, dict):
        raise ValueError("subject must be an object")
    if set(subject) - {"repositoryUri", "digest"}:
        raise ValueError("unknown subject field")
    repository_uri = subject.get("repositoryUri")
    if not isinstance(repository_uri, str) or not repository_uri.startswith("oci://"):
        raise ValueError("subject.repositoryUri is invalid")
    digest_match = _SHA256_PREFIXED_RE.fullmatch(str(subject.get("digest", "")))
    if not digest_match:
        raise ValueError("subject.digest is invalid")
    subject_digest_hex = digest_match.group(1)

    try:
        bundle = json.loads(raw.decode("utf-8"))
        if bundle.get("mediaType") != PRECISE_BUNDLE_MEDIA_TYPE:
            raise ValueError("object is not a bundle v0.3")
        payload_encoded = bundle["dsseEnvelope"]["payload"]
        payload = base64.b64decode(payload_encoded.encode("ascii"), validate=True)
        payload_obj = json.loads(payload.decode("utf-8"))
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        raise ValueError("object is not a bound DSSE bundle") from None
    actual_statement_sha = hashlib.sha256(payload).hexdigest()
    if statement_sha is not None and statement_sha != actual_statement_sha:
        raise ValueError("statement digest does not match the bundle")
    if payload_obj.get("predicateType") != predicate_type:
        raise ValueError("predicateType does not match the bundle")
    predicate = payload_obj.get("predicate")
    if not isinstance(predicate, dict):
        raise ValueError("bundle predicate is missing")
    subjects = payload_obj.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ValueError("bundle must contain exactly one subject")
    bundle_subject = subjects[0]
    digest = bundle_subject.get("digest", {}).get("sha256") if isinstance(bundle_subject, dict) else None
    if digest != subject_digest_hex:
        raise ValueError("bundle subject digest does not match")
    name = bundle_subject.get("name")
    expected_name = repository_uri[len("oci://"):]
    if name != expected_name:
        raise ValueError("bundle subject name does not match")

    manifest = None
    if kind == "crl-observation-manifest":
        manifest_req = request.get("manifest")
        if not isinstance(manifest_req, dict):
            raise ValueError("manifest is required")
        if set(manifest_req) - {"sha256", "setDigest", "setDigestVersion"}:
            raise ValueError("unknown manifest field")
        manifest_sha = _require_hex64(manifest_req.get("sha256"), "manifest.sha256")
        set_digest = _require_hex64(manifest_req.get("setDigest"), "manifest.setDigest")
        if manifest_req.get("setDigestVersion") != "v1":
            raise ValueError("manifest.setDigestVersion must be v1")
        if hashlib.sha256(canonical_json_bytes(predicate)).hexdigest() != manifest_sha:
            raise ValueError("manifest digest does not match")
        evidence = predicate.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise ValueError("manifest evidence is missing")
        members = []
        seen = set()
        for entry in evidence:
            if not isinstance(entry, dict):
                raise ValueError("manifest member is invalid")
            producer = entry.get("producerId")
            member_type = entry.get("predicateType")
            member_sha = entry.get("statementSha256")
            match = _SHA256_PREFIXED_RE.fullmatch(member_sha) if isinstance(member_sha, str) else None
            if match:
                member_sha = match.group(1)
            if not isinstance(producer, str) or not isinstance(member_type, str) or not _HEX64_RE.fullmatch(member_sha or ""):
                raise ValueError("manifest member is invalid")
            key = (member_type, member_sha)
            if key in seen:
                continue
            seen.add(key)
            members.append({
                "predicateType": member_type,
                "producerId": producer,
                "statementSha256": member_sha,
            })
        members.sort(key=lambda m: (m["producerId"], m["predicateType"], m["statementSha256"]))
        if hashlib.sha256(canonical_json_bytes(members)).hexdigest() != set_digest:
            raise ValueError("manifest setDigest does not match")
        manifest = {
            "sha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
        }
    elif "manifest" in request:
        raise ValueError("external bundle must not carry manifest")

    return {
        "request_id": request_id,
        "raw_object": raw,
        "object_sha256": object_sha,
        "statement_sha256": actual_statement_sha,
        "predicate_type": predicate_type,
        "subject_digest_hex": subject_digest_hex,
        "subject": subject,
        "manifest": manifest,
    }


_SIGNATURE_FAILURE_MARKERS = (
    "signature", "verify", "verification", "attestation", "claim",
    "certificate", "no matching", "trusted",
)


def classify_cosign_failure(error: subprocess.CalledProcessError) -> str:
    text = f"{error.stderr or ''}\n{error.stdout or ''}".lower()
    if any(marker in text for marker in _SIGNATURE_FAILURE_MARKERS):
        return "rejected"
    return "execution_error"


def run_precise_cosign(
    bundle_path: Path, predicate_type: str, subject_digest: str,
    public_key_path: Path, *, timeout_seconds: float = 30.0,
) -> None:
    subprocess.run(
        [
            "cosign", "verify-blob-attestation",
            "--bundle", str(bundle_path),
            "--key", str(public_key_path),
            "--type", predicate_type,
            "--digest", subject_digest,
            "--digestAlg", "sha256",
            "--check-claims=true",
            "--insecure-ignore-tlog",
        ],
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout_seconds,
    )


TOTAL_SLOTS = 16
SLOW_SLOTS = 4
CLASSIFICATION_SLOTS = 1
PRECISE_SLOTS = 6
LEGACY_SLOTS = 5
PRECISE_BODY_SLOTS = 2
SLOW_SOFT_DEADLINE_SECONDS = 5.0
SLOW_HARD_DEADLINE_SECONDS = 10.0
LEGACY_WAIT_SECONDS = 5.0
CLASSIFICATION_SLOT_SECONDS = 5.0
PRECISE_BODY_SECONDS = 10.0
WRITE_BACK_SECONDS = 10.0
TOTAL_SECONDS = 30.0
_IO_CHUNK = 64 * 1024


def stage_deadline(accepted_at: float, started_at: float, budget: float) -> float:
    """Return the absolute stage deadline clipped by the total deadline."""
    return min(started_at + budget, accepted_at + TOTAL_SECONDS)


def is_json_content_type(value: str) -> bool:
    return value.split(";", 1)[0].strip().lower() == "application/json"


class CapacityError(Exception):
    def __init__(self, code: str, status: int = 503) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class AdmissionController:
    """In-process 16-slot admission control (design §4.1).

    ``16 = 1 classification + 4 slow/read-header + 6 precise + 5 legacy``.
    ``precise`` additionally has a body semaphore of 2 acquired after
    authentication / Content-Type / Content-Length and before the body read.

    Every admission fact - slot counters, per-connection phase, generation,
    released, t_full, stage deadline, slow mark and timers - lives under the
    single ``_lock``.  A connection lease borrows that same lock, and timer
    callbacks use it too, so capacity judgement, t_full sampling, generation
    swap, classification-timer invalidation and the phase switch are one
    critical section.  Socket shutdown/close runs only after the lock is
    released.

    Classification start is per connection: it is supplied by the connection's
    admission lease (accept time for a direct classification slot, slot-take
    time after slow header read).  No controller-wide field is shared across
    connections.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.slow = 0
        self.classification = 0
        self.precise = 0
        self.legacy = 0
        self.precise_body = 0

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "slow": self.slow,
                "classification": self.classification,
                "precise": self.precise,
                "legacy": self.legacy,
                "preciseBody": self.precise_body,
                "active": self.slow + self.classification + self.precise
                + self.legacy + self.precise_body,
            }

    def admit_new(self) -> str:
        with self._lock:
            if self.slow < SLOW_SLOTS:
                self.slow += 1
                return "slow"
            if self.classification < CLASSIFICATION_SLOTS:
                self.classification += 1
                return "classification"
            raise CapacityError("server_capacity_exhausted")

    def _release_slot_locked(self, slot: str) -> None:
        if slot == "slow" and self.slow > 0:
            self.slow -= 1
        elif slot == "classification" and self.classification > 0:
            self.classification -= 1
        elif slot == "precise" and self.precise > 0:
            self.precise -= 1
        elif slot == "legacy" and self.legacy > 0:
            self.legacy -= 1

    def _lease_lost(self, lease: Any) -> bool:
        return lease is not None and lease.is_released()

    def _abandon(self, lease: Any) -> None:
        if lease is not None:
            lease.abandon()

    def _release_lease_claim(self, lease: Any, fallback_slot: str) -> None:
        if lease is None:
            self.release(fallback_slot)
            return
        lease.claim_release()

    def _take_classification_slot(
        self, lease: Any, deadline: float | None,
    ) -> float | None:
        """Transfer slow to classification atomically with the lease role."""
        with self._lock:
            if self.classification >= CLASSIFICATION_SLOTS:
                return None
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                return None
            if lease is not None:
                if not lease._claim_classification_locked(now):
                    return None
            if self.slow > 0:
                self.slow -= 1
            self.classification += 1
            return now

    def classify(
        self, slot: str, kind: str, *, wait_for_legacy: bool = True,
        sleep: Any = time.sleep, deadline: float | None = None,
        total_deadline: float | None = None,
        classification_started_at: float | None = None,
        lease: Any = None,
    ) -> str:
        if kind not in ("precise", "legacy", "health"):
            raise CapacityError("bad_request", 400)
        if kind == "health":
            self.release(slot)
            self._abandon(lease)
            return "health"
        if self._lease_lost(lease):
            raise CapacityError("server_capacity_exhausted")
        if slot == "slow":
            while True:
                if self._lease_lost(lease):
                    raise CapacityError("server_capacity_exhausted")
                if deadline is not None and time.monotonic() >= deadline:
                    self._release_lease_claim(lease, "slow")
                    raise CapacityError("server_capacity_exhausted")
                acquired_at = self._take_classification_slot(lease, deadline)
                if acquired_at is not None:
                    classification_started_at = acquired_at
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    self._release_lease_claim(lease, "slow")
                    raise CapacityError("server_capacity_exhausted")
                if self._lease_lost(lease):
                    raise CapacityError("server_capacity_exhausted")
                sleep(0.05)
            slot = "classification"
        if slot != "classification":
            raise CapacityError("server_capacity_exhausted")
        if self._lease_lost(lease):
            raise CapacityError("server_capacity_exhausted")
        if classification_started_at is None:
            classification_started_at = time.monotonic()
        classification_deadline = (
            classification_started_at + CLASSIFICATION_SLOT_SECONDS)
        if total_deadline is not None:
            classification_deadline = min(
                classification_deadline, total_deadline)
        if time.monotonic() >= classification_deadline:
            self._release_lease_claim(lease, "classification")
            raise CapacityError("classification_capacity_timeout")
        if kind == "precise":
            with self._lock:
                if time.monotonic() >= classification_deadline:
                    outcome = "expired"
                elif self.precise >= PRECISE_SLOTS:
                    outcome = "full"
                elif lease is not None and not lease._set_role_locked("precise"):
                    outcome = "lost"
                else:
                    outcome = "precise"
                    self.precise += 1
                    if self.classification > 0:
                        self.classification -= 1
            if outcome == "expired":
                self._release_lease_claim(lease, "classification")
                raise CapacityError("classification_capacity_timeout")
            if outcome == "full":
                self._release_lease_claim(lease, "classification")
                raise CapacityError("precise_capacity_exhausted")
            if outcome == "lost":
                raise CapacityError("server_capacity_exhausted")
            return "precise"
        t_full: float | None = None
        legacy_wait_owned = False
        with self._lock:
            now = time.monotonic()
            if now >= classification_deadline:
                outcome = "expired"
            elif self.legacy < LEGACY_SLOTS:
                if lease is not None and not lease._set_role_locked("legacy"):
                    outcome = "lost"
                else:
                    outcome = "legacy"
                    self.legacy += 1
                    if self.classification > 0:
                        self.classification -= 1
            else:
                outcome = "full"
                t_full = now
                if lease is not None and wait_for_legacy:
                    legacy_wait_owned = lease._enter_legacy_wait_locked(
                        t_full, total_deadline)
        if outcome == "expired":
            self._release_lease_claim(lease, "classification")
            raise CapacityError("classification_capacity_timeout")
        if outcome == "legacy":
            return "legacy"
        if outcome == "lost":
            raise CapacityError("server_capacity_exhausted")
        if not wait_for_legacy:
            self._release_lease_claim(lease, "classification")
            raise CapacityError("legacy_capacity_exhausted")
        if t_full is None:
            raise CapacityError("server_capacity_exhausted")
        if lease is not None and not legacy_wait_owned:
            raise CapacityError("server_capacity_exhausted")
        legacy_deadline = t_full + LEGACY_WAIT_SECONDS
        if total_deadline is not None:
            legacy_deadline = min(legacy_deadline, total_deadline)
        while True:
            if self._lease_lost(lease):
                raise CapacityError("server_capacity_exhausted")
            if time.monotonic() >= legacy_deadline:
                break
            sleep(0.05)
            if time.monotonic() >= legacy_deadline:
                break
            with self._lock:
                if lease is not None and (
                        lease.released or lease.phase != "legacy_wait"):
                    outcome = "lost"
                elif time.monotonic() >= legacy_deadline:
                    outcome = "expired"
                elif self.legacy < LEGACY_SLOTS:
                    if lease is not None and not lease._set_role_locked("legacy"):
                        outcome = "lost"
                    else:
                        outcome = "legacy"
                        self.legacy += 1
                        if self.classification > 0:
                            self.classification -= 1
                else:
                    outcome = "full"
            if outcome == "legacy":
                return "legacy"
            if outcome == "lost":
                raise CapacityError("server_capacity_exhausted")
            if outcome == "expired":
                break
        self._release_lease_claim(lease, "classification")
        raise CapacityError("legacy_capacity_exhausted")

    def release(self, slot: str) -> None:
        with self._lock:
            self._release_slot_locked(slot)

    @contextmanager
    def body_slot(self):
        with self._lock:
            if self.precise_body >= PRECISE_BODY_SLOTS:
                raise CapacityError("precise_body_capacity_exhausted")
            self.precise_body += 1
        try:
            yield
        finally:
            with self._lock:
                if self.precise_body > 0:
                    self.precise_body -= 1


ADMISSION = AdmissionController()


def _raw_capacity_response(request: Any, code: str) -> None:
    payload = json_bytes({"error": code})
    head = (
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    try:
        request.sendall(head + payload)
    except OSError:
        pass


class _AdmissionLease:
    """Per-connection admission ownership sharing the controller lock."""

    def __init__(
        self, server: "AdmissionServer", request: Any,
        admission: AdmissionController | None = None,
    ) -> None:
        self._server = server
        self._admission = admission if admission is not None else ADMISSION
        self.request = request
        self.slot: str | None = None
        self.accepted_at = time.monotonic()
        self.classification_started_at: float | None = None
        self.phase = "admitted"
        self.slow_marked = False
        self.released = False
        self.generation = 0
        self.t_full: float | None = None
        self.deadline: float | None = None
        self.timers: list[threading.Timer] = []

    @property
    def _lock(self) -> threading.Lock:
        return self._admission._lock

    @property
    def admission(self) -> AdmissionController:
        return self._admission

    def _cancel_timers_locked(self) -> None:
        timers = self.timers
        self.timers = []
        for timer in timers:
            timer.cancel()

    def _schedule_locked(
        self, delay: float, action: str, *, close: bool = False,
    ) -> None:
        timer = threading.Timer(
            max(0.0, delay), self._timer_fired,
            args=(self.generation, action, close))
        timer.daemon = True
        self.timers.append(timer)
        timer.start()

    def _timer_fired(
        self, generation: int, action: str, close: bool,
    ) -> None:
        with self._lock:
            if self.released or generation != self.generation:
                return
            if action == "mark_slow":
                if self.phase == "slow":
                    self.slow_marked = True
                return
            if self.phase == "legacy_wait":
                return
            claimed, slot = self._claim_release_locked()
        if not claimed:
            return
        self._server._forget_lease(self.request)
        if slot is not None:
            self._admission.release(slot)
        if close:
            self._server._close_request(self.request)

    def schedule_timer(
        self, delay: float, action: str, *, close: bool = False,
    ) -> None:
        with self._lock:
            if self.released:
                return
            self._schedule_locked(delay, action, close=close)

    def set_slot(self, slot: str) -> None:
        with self._lock:
            if not self.released:
                self.slot = slot
                self.phase = slot

    def take_state(self) -> tuple[str | None, float, float | None]:
        with self._lock:
            return (
                self.slot,
                self.accepted_at,
                self.classification_started_at,
            )

    def is_released(self) -> bool:
        with self._lock:
            return self.released

    def start_direct_classification(self) -> None:
        with self._lock:
            if self.released or self.slot != "classification":
                return
            self.phase = "classification"
            self.classification_started_at = self.accepted_at
            self.deadline = stage_deadline(
                self.accepted_at, self.accepted_at,
                CLASSIFICATION_SLOT_SECONDS)
            self._schedule_locked(
                self.deadline - time.monotonic(), "release", close=True)

    def _claim_classification_locked(self, started_at: float) -> bool:
        if self.released or self.slot is None:
            return False
        self.generation += 1
        self.slot = "classification"
        self.phase = "classification"
        self.classification_started_at = started_at
        self._cancel_timers_locked()
        self.deadline = stage_deadline(
            self.accepted_at, started_at, CLASSIFICATION_SLOT_SECONDS)
        self._schedule_locked(
            self.deadline - time.monotonic(), "release", close=True)
        return True

    def claim_classification(self, started_at: float) -> bool:
        with self._lock:
            return self._claim_classification_locked(started_at)

    def _enter_legacy_wait_locked(
        self, t_full: float, total_deadline: float | None,
    ) -> bool:
        if self.released or self.slot is None:
            return False
        self.generation += 1
        self.phase = "legacy_wait"
        self.t_full = t_full
        deadline = t_full + LEGACY_WAIT_SECONDS
        if total_deadline is not None:
            deadline = min(deadline, total_deadline)
        self.deadline = deadline
        self._cancel_timers_locked()
        return True

    def hold_for_legacy_wait(self) -> bool:
        with self._lock:
            return self._enter_legacy_wait_locked(
                time.monotonic(), None)

    def _set_role_locked(self, role: str) -> bool:
        if self.released:
            return False
        self.generation += 1
        self.slot = role
        self.phase = role
        self.deadline = None
        self._cancel_timers_locked()
        return True

    def set_role(self, role: str) -> bool:
        with self._lock:
            return self._set_role_locked(role)

    def abandon(self) -> None:
        with self._lock:
            if self.released:
                return
            self.released = True
            self.generation += 1
            self.phase = "released"
            self.slot = None
            self.deadline = None
            self._cancel_timers_locked()
        self._server._forget_lease(self.request)

    def _claim_release_locked(self) -> tuple[bool, str | None]:
        if self.released:
            return False, None
        self.released = True
        self.generation += 1
        self.phase = "released"
        slot = self.slot
        self.slot = None
        self.deadline = None
        self._cancel_timers_locked()
        return True, slot

    def claim_release(self) -> str | None:
        with self._lock:
            claimed, slot = self._claim_release_locked()
        if not claimed:
            return None
        self._server._forget_lease(self.request)
        if slot is not None:
            self._admission.release(slot)
        return slot

    def release(self, *, close: bool = False) -> bool:
        slot = self.claim_release()
        if slot is None:
            return False
        if close:
            self._server._close_request(self.request)
        return True


class AdmissionServer(ThreadingHTTPServer):
    """Accept-level 16-slot admission before any handler thread or body read."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._admission_leases: dict[int, _AdmissionLease] = {}

    def _close_request(self, request: Any) -> None:
        try:
            request.shutdown(2)
        except OSError:
            pass
        try:
            request.close()
        except OSError:
            pass

    def _forget_lease(self, request: Any) -> None:
        try:
            self._admission_leases.pop(request.fileno(), None)
        except OSError:
            pass

    def get_request(self) -> tuple[Any, Any]:
        while True:
            request, address = super().get_request()
            try:
                slot = ADMISSION.admit_new()
            except CapacityError as error:
                _raw_capacity_response(request, error.code)
                self._close_request(request)
                continue
            lease = _AdmissionLease(self, request)
            lease.set_slot(slot)
            if slot == "classification":
                lease.start_direct_classification()
            else:
                lease.schedule_timer(SLOW_SOFT_DEADLINE_SECONDS, "mark_slow")
                lease.schedule_timer(
                    SLOW_HARD_DEADLINE_SECONDS, "release", close=True)
            self._admission_leases[request.fileno()] = lease
            return request, address


def run_cosign(arguments: list[str]) -> list[Any]:
    subcommand, *subcommand_arguments = arguments
    command = ["cosign", subcommand]
    if ALLOW_HTTP_REGISTRY:
        command.append("--allow-http-registry")
    if IGNORE_TRANSPARENCY_LOG:
        command.append("--insecure-ignore-tlog")
    command.extend(subcommand_arguments)

    result = subprocess.run(
        command,
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
    )
    return parse_cosign_json(result.stdout)


class VerifierHandler(BaseHTTPRequestHandler):
    server_version = "CRLVerifier/1.0"

    def log_message(self, format_string: str, *args: Any) -> None:
        print(
            f"{self.client_address[0]} - {format_string % args}",
            flush=True,
        )

    def _abort_connection(self) -> None:
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.connection.close()
        except OSError:
            pass

    def _write_deadline(self, now: float | None = None) -> float:
        current = time.monotonic() if now is None else now
        accepted = getattr(self, "_crl_accepted_at", None)
        if accepted is None:
            accepted = current
        return stage_deadline(accepted, current, WRITE_BACK_SECONDS)

    def _write_all(self, data: bytes, deadline: float) -> None:
        offset = 0
        total = len(data)
        while offset < total:
            now = time.monotonic()
            if now >= deadline:
                raise TimeoutError("write deadline exceeded")
            self.connection.settimeout(deadline - now)
            end = min(offset + _IO_CHUNK, total)
            written = self.wfile.write(data[offset:end])
            if written is None:
                written = end - offset
            offset += written

    def _read_exact(self, length: int, deadline: float) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            now = time.monotonic()
            if now >= deadline:
                raise TimeoutError("read deadline exceeded")
            self.connection.settimeout(deadline - now)
            chunk = self.rfile.read1(min(remaining, _IO_CHUNK))
            if not chunk:
                raise TimeoutError("body ended before the declared length")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def send_json(self, status: HTTPStatus, value: dict[str, Any]) -> None:
        now = time.monotonic()
        deadline = self._write_deadline(now)
        if deadline <= now:
            self._abort_connection()
            return
        payload = json_bytes(value)
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            now = time.monotonic()
            if now >= deadline:
                raise TimeoutError("write deadline exceeded")
            self.connection.settimeout(deadline - now)
            self.end_headers()
            self._write_all(payload, deadline)
        except (OSError, TimeoutError):
            self._abort_connection()

    def _take_admission(self) -> tuple[str | None, float | None]:
        store = getattr(self.server, "_admission_leases", {})
        lease = store.get(self.connection.fileno())
        if lease is None:
            return None, None
        self._crl_lease = lease
        slot, accepted, started = lease.take_state()
        self._crl_classification_started_at = started
        return slot, accepted

    def _release_admission(self) -> None:
        lease = getattr(self, "_crl_lease", None)
        if lease is not None:
            lease.release()
        self._crl_slot_released = True

    def finish(self) -> None:
        if not getattr(self, "_crl_slot_released", False):
            if getattr(self, "_crl_lease", None) is not None:
                self._release_admission()
            else:
                slot, _accepted = self._take_admission()
                if slot is not None:
                    self._release_admission()
                else:
                    self._crl_slot_released = True
        super().finish()

    def authorized(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {VERIFIER_TOKEN}"
        return hmac.compare_digest(supplied, expected)

    def do_GET(self) -> None:
        self._take_admission()
        try:
            self._do_get()
        finally:
            self._release_admission()

    def _do_get(self) -> None:
        if self.path != "/healthz":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self.send_json(
            HTTPStatus.OK,
            {
                "status": "ok",
                "service": "crl-verifier",
                "trustPolicyDigest": TRUST_POLICY_DIGEST,
            },
        )

    def handle_precise(self) -> None:
        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        content_type = self.headers.get("Content-Type", "")
        if not is_json_content_type(content_type):
            self.send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "Content-Type must be application/json"})
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > PRECISE_MAX_REQUEST_BYTES:
                raise ValueError("invalid request size")
            accepted = getattr(self, "_crl_accepted_at", None)
            started = time.monotonic()
            if accepted is None:
                accepted = started
            body_deadline = stage_deadline(
                accepted, started, PRECISE_BODY_SECONDS)
            if body_deadline <= started:
                self._abort_connection()
                return
            with ADMISSION.body_slot():
                raw = self._read_exact(content_length, body_deadline)
            request = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_strict_pairs,
            )
            if not isinstance(request, dict):
                raise ValueError("request body must be an object")
            prepared = _validate_precise_request(request)
        except (TimeoutError, OSError):
            self._abort_connection()
            return
        except CapacityError as error:
            self.send_json(HTTPStatus(error.status), {"error": error.code})
            return
        except ValueError as error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
            return

        settings = precise_settings()
        if settings is None:
            self.send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "precise policy is not configured"},
            )
            return

        key_bytes = settings.get("publicKeyBytes")
        if not isinstance(key_bytes, (bytes, bytearray)) or not key_bytes:
            try:
                key_bytes = Path(settings["publicKeyPath"]).read_bytes()
            except (OSError, KeyError, TypeError):
                self.send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "precise verification is unavailable"},
                )
                return
        with tempfile.TemporaryDirectory(prefix="crl-precise-") as temp_dir:
            bundle_path = Path(temp_dir) / "bundle.json"
            bundle_path.write_bytes(prepared["raw_object"])
            key_copy_path = Path(temp_dir) / "public-key.pem"
            key_copy_path.write_bytes(bytes(key_bytes))
            accepted = getattr(self, "_crl_accepted_at", None)
            if accepted is None:
                accepted = time.monotonic()
            remaining = accepted + TOTAL_SECONDS - time.monotonic()
            if remaining <= 0:
                self._abort_connection()
                return
            try:
                run_precise_cosign(
                    bundle_path,
                    prepared["predicate_type"],
                    prepared["subject_digest_hex"],
                    key_copy_path,
                    timeout_seconds=min(30.0, remaining),
                )
            except subprocess.CalledProcessError as failure:
                if classify_cosign_failure(failure) == "rejected":
                    status = "rejected"
                    error = {"code": "signature_not_trusted"}
                else:
                    self.send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "precise verification is unavailable"},
                    )
                    return
            except subprocess.TimeoutExpired:
                if time.monotonic() >= accepted + TOTAL_SECONDS:
                    self._abort_connection()
                    return
                self.send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "precise verification is unavailable"},
                )
                return
            except OSError:
                self.send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "precise verification is unavailable"},
                )
                return
            else:
                status = "verified"
                error = None

        receipt: dict[str, Any] = {
            "requestId": prepared["request_id"],
            "status": status,
            "binding": "bound_full",
            "object": {
                "sha256": prepared["object_sha256"],
                "mediaType": PRECISE_BUNDLE_MEDIA_TYPE,
                "sizeBytes": len(prepared["raw_object"]),
                "statementSha256": prepared["statement_sha256"],
                "predicateType": prepared["predicate_type"],
                "subject": prepared["subject"],
            },
            "trust": {
                "precisePolicyDigest": settings["precisePolicyDigest"],
                "signerId": settings["signerId"],
                "publicKeySha256": settings["publicKeySha256"],
                "trustAnchorDigest": settings["trustAnchorDigest"],
            },
            "error": error,
        }
        if prepared["manifest"] is not None:
            receipt["object"]["manifest"] = prepared["manifest"]
        self.send_json(HTTPStatus.OK, receipt)

    def do_POST(self) -> None:
        path = self.path
        slot, accepted = self._take_admission()
        lease = getattr(self, "_crl_lease", None)
        if slot is None:
            try:
                slot = ADMISSION.admit_new()
            except CapacityError as error:
                self._crl_slot_released = True
                self.send_json(
                    HTTPStatus(error.status), {"error": error.code})
                return
        if path not in ("/v1/verify", "/v1/verify-evidence"):
            if lease is not None:
                lease.release()
            else:
                ADMISSION.release(slot)
            self._crl_slot_released = True
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        kind = "precise" if path == "/v1/verify-evidence" else "legacy"
        deadline = (
            None if accepted is None
            else accepted + SLOW_HARD_DEADLINE_SECONDS)
        total_deadline = None if accepted is None else accepted + 30.0
        self._crl_accepted_at = accepted
        try:
            role = ADMISSION.classify(
                slot, kind, deadline=deadline,
                total_deadline=total_deadline,
                classification_started_at=getattr(
                    self, "_crl_classification_started_at", None),
                lease=lease)
        except CapacityError as error:
            self._crl_slot_released = True
            self.send_json(
                HTTPStatus(error.status), {"error": error.code})
            return
        try:
            if kind == "precise":
                self.handle_precise()
            else:
                self.handle_legacy()
        finally:
            if lease is not None:
                lease.release()
            else:
                ADMISSION.release(role)
            self._crl_slot_released = True

    def handle_legacy(self) -> None:
        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                raise ValueError("invalid request size")
            request = json.loads(self.rfile.read(content_length))
            if not isinstance(request, dict):
                raise ValueError("request body must be an object")
            image_ref = validate_image_ref(request.get("imageRef"))

            signatures = run_cosign(
                [
                    "verify",
                    "--key",
                    str(PUBLIC_KEY_PATH),
                    "--output",
                    "json",
                    image_ref,
                ]
            )
            if not isinstance(signatures, list) or not signatures:
                raise TrustPolicyNotSatisfied(
                    "no trusted image signature was found"
                )

            verified_attestations: list[dict[str, Any]] = []
            for requirement in REQUIRED_ATTESTATIONS:
                predicate_type = requirement["predicateType"]
                attestations = run_cosign(
                    [
                        "verify-attestation",
                        "--key",
                        str(PUBLIC_KEY_PATH),
                        "--type",
                        predicate_type,
                        "--output",
                        "json",
                        image_ref,
                    ]
                )
                if not isinstance(attestations, list) or not attestations:
                    raise TrustPolicyNotSatisfied(
                        f"required attestation was not found: {predicate_type}"
                    )
                verified_attestations.append(
                    {
                        "name": requirement["name"],
                        "predicateType": predicate_type,
                        "count": len(attestations),
                    }
                )

            self.send_json(
                HTTPStatus.OK,
                {
                    "status": "verified",
                    "imageRef": image_ref,
                    "signatureCount": len(signatures),
                    "attestations": verified_attestations,
                    "trustPolicyDigest": TRUST_POLICY_DIGEST,
                },
            )
        except TrustPolicyNotSatisfied as error:
            self.send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {
                    "error": str(error),
                    "trustPolicyDigest": TRUST_POLICY_DIGEST,
                },
            )
        except ValueError as error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except (
            json.JSONDecodeError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
        ):
            self.send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {
                    "error": "artifact did not satisfy the fixed Trust Policy",
                    "trustPolicyDigest": TRUST_POLICY_DIGEST,
                },
            )


def main() -> None:
    server = AdmissionServer((LISTEN_HOST, LISTEN_PORT), VerifierHandler)
    print(f"CRL verifier listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
