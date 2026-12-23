#!/usr/bin/env python3

import atexit
import hashlib
import hmac
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


IMAGE_REF_PATTERN = re.compile(
    r"^[a-zA-Z0-9._:-]+/[a-zA-Z0-9._/-]+@sha256:[0-9a-f]{64}$"
)
EVIDENCE_PREDICATE_TYPE = (
    "https://cyberresilience.local/attestations/evidence-manifest/v1"
)
CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE = (
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1"
)
# Name of the single narrow CRL Observation manifest attestation.
CRL_OBSERVATION_MANIFEST_NAME = "crl-observation-manifest"
REQUIRED_ATTESTATIONS = {
    "image-sbom": "cyclonedx",
    "build-provenance": "slsaprovenance1",
    "image-vulnerability": "vuln",
    "evidence-manifest": EVIDENCE_PREDICATE_TYPE,
}


def required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"required environment variable is empty: {name}")
    return value


SIGNER_TOKEN = required_env("SIGNER_TOKEN")
PRIVATE_KEY_PATH = Path(
    os.environ.get("COSIGN_PRIVATE_KEY_PATH", "/run/secrets/cosign.key")
)
ALLOWED_IMAGE_PREFIX = required_env("ALLOWED_IMAGE_PREFIX")
MAX_REQUEST_BYTES = int(os.environ.get("MAX_REQUEST_BYTES", str(20 * 1024 * 1024)))
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "4960"))

if not PRIVATE_KEY_PATH.is_file():
    raise RuntimeError(f"Cosign private key is missing: {PRIVATE_KEY_PATH}")

MAX_SIGNED_MANIFEST_BYTES = int(
    os.environ.get("MAX_SIGNED_MANIFEST_BYTES", str(8 * 1024 * 1024))
)
SIGNER_STATE_DB = os.environ.get("SIGNER_STATE_DB", "")
PRECISE_MODE_ENABLED = os.environ.get("SIGNER_PRECISE_MODE", "") == "1"

STATUS_CLAIMED = "claimed"
STATUS_OBJECT_PERSISTED = "object_persisted"
STATUS_PREPARED = "prepared"
STATUS_ATTACH_IN_PROGRESS = "attach_in_progress"
STATUS_ATTACHED = "attached"
STATUS_COMPLETED = "completed"
STATUS_ATTACH_FAILED = "attach_failed"
STATUS_FAILED = "failed"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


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
    if not image_ref.startswith(ALLOWED_IMAGE_PREFIX):
        raise ValueError("imageRef is outside the signer allowlist")
    return image_ref


def validate_evidence_subject(evidence: dict[str, Any], image_ref: str) -> None:
    subjects = evidence.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ValueError("evidence manifest must contain exactly one subject")

    subject = subjects[0]
    digest = subject.get("digest", {}).get("sha256")
    image_name, image_digest = image_ref.rsplit("@sha256:", 1)
    if subject.get("name") != image_name or digest != image_digest:
        raise ValueError("evidence manifest subject does not match imageRef")


def validate_attestations(request: dict[str, Any], image_ref: str) -> list[dict[str, Any]]:
    attestations = request.get("attestations")
    if not isinstance(attestations, list):
        raise ValueError("attestations must be an array")

    by_name: dict[str, dict[str, Any]] = {}
    for attestation in attestations:
        if not isinstance(attestation, dict):
            raise ValueError("each attestation must be an object")
        name = attestation.get("name")
        predicate_type = attestation.get("type")
        predicate = attestation.get("predicate")
        if name == CRL_OBSERVATION_MANIFEST_NAME:
            if predicate_type != CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE:
                raise ValueError(f"unexpected predicate type for {name}")
        elif name not in REQUIRED_ATTESTATIONS:
            raise ValueError(f"unsupported attestation name: {name}")
        if name in by_name:
            raise ValueError(f"duplicate attestation name: {name}")
        if name != CRL_OBSERVATION_MANIFEST_NAME:
            if predicate_type != REQUIRED_ATTESTATIONS[name]:
                raise ValueError(f"unexpected predicate type for {name}")
        if not isinstance(predicate, dict):
            raise ValueError(f"predicate for {name} must be an object")
        by_name[name] = attestation

    if CRL_OBSERVATION_MANIFEST_NAME in by_name:
        if set(by_name) != {CRL_OBSERVATION_MANIFEST_NAME}:
            raise ValueError("request does not contain the exact required attestation set")
        evidence = by_name[CRL_OBSERVATION_MANIFEST_NAME]["predicate"]
        validate_evidence_subject(evidence, image_ref)
    elif set(by_name) != set(REQUIRED_ATTESTATIONS):
        raise ValueError("request does not contain the exact required attestation set")
    else:
        evidence = by_name["evidence-manifest"]["predicate"]
        validate_evidence_subject(evidence, image_ref)

    expected_manifest_hash = request.get("evidenceManifestCanonicalSha256")
    actual_manifest_hash = hashlib.sha256(json_bytes(evidence)).hexdigest()
    if not hmac.compare_digest(str(expected_manifest_hash), actual_manifest_hash):
        raise ValueError("evidence manifest SHA-256 does not match the request")

    if CRL_OBSERVATION_MANIFEST_NAME in by_name:
        return [by_name[CRL_OBSERVATION_MANIFEST_NAME]]
    return [by_name[name] for name in REQUIRED_ATTESTATIONS]


def run_cosign(arguments: list[str]) -> None:
    subcommand, *subcommand_arguments = arguments
    command = [
        "cosign",
        subcommand,
        "--allow-http-registry",
        "--use-signing-config=false",
    ]
    # Neither image signatures nor attestations may depend on the public
    # Sigstore transparency log (rekor).  The fixed Trust Policy already sets
    # ignoreTransparencyLog=true, so verification never consults Rekor.
    if subcommand in ("sign", "attest"):
        command.append("--tlog-upload=false")
    command.extend(subcommand_arguments)
    subprocess.run(
        command,
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
    )


def log_cosign_error(error: subprocess.CalledProcessError) -> None:
    stderr = (error.stderr or "").replace("\r", "\n")
    stderr = "".join(
        character if character == "\n" or character.isprintable() else "?"
        for character in stderr
    )
    stderr = stderr.replace(str(PRIVATE_KEY_PATH), "<cosign-key>")
    stderr = stderr[:512]
    print(
        (
            "Signer cosign command failed: "
            f"subcommand={error.cmd[1] if len(error.cmd) > 1 else 'unknown'} "
            f"exit={error.returncode} stderr={stderr!r}"
        ),
        flush=True,
    )


class SignerStateError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class SignerState:
    """Durable signing-request state and signed manifest blobs.

    One row per ``signingRequestId``.  The unique primary key is the atomic
    claim: the first request that inserts the row owns it.  Only the owner
    token recorded at claim time may advance the state.  Object bytes are
    content addressed and bounded by ``MAX_SIGNED_MANIFEST_BYTES``.
    """

    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        self._path = path or ":memory:"
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS signing_requests (
                signing_request_id    TEXT PRIMARY KEY,
                request_digest        TEXT NOT NULL,
                status                TEXT NOT NULL,
                owner_token           TEXT NOT NULL,
                owner_lease_expires_at TEXT,
                image_ref             TEXT NOT NULL,
                manifest_sha256       TEXT NOT NULL,
                set_digest            TEXT NOT NULL,
                set_digest_version    TEXT NOT NULL,
                signer_id             TEXT NOT NULL,
                public_key_sha256     TEXT NOT NULL,
                signature_object_sha256 TEXT,
                signed_manifest_uri   TEXT,
                signed_manifest_size_bytes INTEGER,
                legacy_attach_status  TEXT,
                error_code            TEXT,
                created_at            TEXT NOT NULL,
                updated_at            TEXT NOT NULL
            )
            """
        )
        columns = {
            row[1] for row in self._conn.execute(
                "PRAGMA table_info(signing_requests)")
        }
        if "owner_lease_expires_at" not in columns:
            self._conn.execute(
                "ALTER TABLE signing_requests "
                "ADD COLUMN owner_lease_expires_at TEXT")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS signed_manifest_blobs (
                sha256      TEXT PRIMARY KEY,
                size_bytes  INTEGER NOT NULL,
                data        BLOB NOT NULL
            )
            """
        )
        self._conn.commit()

    def get(self, signing_request_id: str) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(
                "SELECT * FROM signing_requests WHERE signing_request_id = ?",
                (signing_request_id,),
            ).fetchone()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def claim(
        self, *, signing_request_id: str, request_digest: str, owner_token: str,
        image_ref: str, manifest_sha256: str, set_digest: str,
        set_digest_version: str, signer_id: str, public_key_sha256: str,
        now: str, owner_lease_expires_at: str | None = None,
        takeover: bool = False,
    ) -> tuple[sqlite3.Row, bool]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM signing_requests WHERE signing_request_id = ?",
                (signing_request_id,),
            ).fetchone()
            if row is not None:
                if row["owner_token"] != owner_token and takeover \
                        and row["status"] in (
                            STATUS_OBJECT_PERSISTED, STATUS_PREPARED,
                            STATUS_ATTACH_IN_PROGRESS):
                    lease = row["owner_lease_expires_at"]
                    if not lease or lease <= now:
                        self._conn.execute(
                            "UPDATE signing_requests SET owner_token = ?, "
                            "owner_lease_expires_at = ?, updated_at = ? "
                            "WHERE signing_request_id = ?",
                            (owner_token, owner_lease_expires_at, now,
                             signing_request_id),
                        )
                        self._conn.commit()
                        row = self._conn.execute(
                            "SELECT * FROM signing_requests "
                            "WHERE signing_request_id = ?",
                            (signing_request_id,),
                        ).fetchone()
                return row, False
            self._conn.execute(
                """
                INSERT INTO signing_requests (
                    signing_request_id, request_digest, status, owner_token,
                    owner_lease_expires_at, image_ref, manifest_sha256, set_digest,
                    set_digest_version, signer_id, public_key_sha256,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    signing_request_id, request_digest, STATUS_CLAIMED,
                    owner_token, owner_lease_expires_at, image_ref,
                    manifest_sha256, set_digest,
                    set_digest_version, signer_id, public_key_sha256, now, now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM signing_requests WHERE signing_request_id = ?",
                (signing_request_id,),
            ).fetchone()
            return row, True

    def advance(
        self, *, signing_request_id: str, owner_token: str, status: str,
        now: str, signature_object_sha256: str | None = None,
        signed_manifest_uri: str | None = None,
        signed_manifest_size_bytes: int | None = None,
        legacy_attach_status: str | None = None,
        error_code: str | None = None,
    ) -> None:
        with self._lock:
            row = self._conn.execute(
                "SELECT owner_token FROM signing_requests "
                "WHERE signing_request_id = ?",
                (signing_request_id,),
            ).fetchone()
            if row is None or row["owner_token"] != owner_token:
                raise SignerStateError(
                    409, "signing_request_incomplete",
                    "signing request is owned by another caller")
            self._conn.execute(
                """
                UPDATE signing_requests SET
                    status = ?, signature_object_sha256 = COALESCE(?, signature_object_sha256),
                    signed_manifest_uri = COALESCE(?, signed_manifest_uri),
                    signed_manifest_size_bytes = COALESCE(?, signed_manifest_size_bytes),
                    legacy_attach_status = COALESCE(?, legacy_attach_status),
                    error_code = ?, updated_at = ?
                WHERE signing_request_id = ?
                """,
                (
                    status, signature_object_sha256, signed_manifest_uri,
                    signed_manifest_size_bytes, legacy_attach_status,
                    error_code, now, signing_request_id,
                ),
            )
            self._conn.commit()

    def put_blob(self, sha256_hex: str, data: bytes) -> None:
        if len(data) > MAX_SIGNED_MANIFEST_BYTES:
            raise SignerStateError(
                413, "signed_manifest_too_large",
                "signed manifest exceeds the 8 MiB limit")
        if not _HEX64.fullmatch(sha256_hex) \
                or hashlib.sha256(data).hexdigest() != sha256_hex:
            raise SignerStateError(
                400, "signed_manifest_digest_mismatch",
                "signed manifest digest does not match")
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO signed_manifest_blobs "
                "(sha256, size_bytes, data) VALUES (?, ?, ?)",
                (sha256_hex, len(data), data),
            )
            self._conn.commit()

    def get_blob(self, sha256_hex: str) -> bytes | None:
        if not _HEX64.fullmatch(sha256_hex):
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT data, size_bytes FROM signed_manifest_blobs "
                "WHERE sha256 = ?",
                (sha256_hex,),
            ).fetchone()
        if row is None:
            return None
        if row["size_bytes"] > MAX_SIGNED_MANIFEST_BYTES:
            return None
        return bytes(row["data"])


_STATE: SignerState | None = None
_STATE_LOCK = threading.Lock()


def get_state() -> SignerState:
    global _STATE
    if _STATE is None:
        with _STATE_LOCK:
            if _STATE is None:
                _STATE = SignerState(SIGNER_STATE_DB)
    return _STATE


def _close_state() -> None:
    global _STATE
    with _STATE_LOCK:
        if _STATE is not None:
            _STATE.close()
            _STATE = None


atexit.register(_close_state)

MappingLike = dict[str, Any]


def request_digest(request: MappingLike) -> str:
    value = {
        "imageRef": request.get("imageRef"),
        "manifestSha256": request.get("manifestSha256"),
        "setDigest": request.get("setDigest"),
        "setDigestVersion": request.get("setDigestVersion"),
        "signerId": request.get("signerId"),
        "publicKeySha256": request.get("publicKeySha256"),
        "predicateTypes": request.get("predicateTypes") or [],
    }
    return hashlib.sha256(json_bytes(value)).hexdigest()


class PreciseRunner:
    """Capability boundary for a real precise bundle + independent attach."""

    object_only = False

    def sign(self, request: MappingLike) -> bytes:
        raise NotImplementedError

    def is_attached(self, request: MappingLike, object_sha256: str) -> bool:
        raise NotImplementedError

    def attach(self, request: MappingLike, object_sha256: str,
               bundle: bytes) -> None:
        raise NotImplementedError


def _pem_public_key_from_key(private_key_path: Path) -> bytes:
    env = dict(os.environ)
    try:
        result = subprocess.run(
            ["cosign", "public-key", "--key", str(private_key_path)],
            check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, timeout=60, env=env)
    except (OSError, subprocess.SubprocessError):
        raise SignerStateError(
            503, "signer_key_unavailable", "signer key is unavailable") from None
    match = re.search(
        r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----",
        result.stdout or "", re.S)
    if match is None:
        raise SignerStateError(
            503, "signer_key_unavailable", "signer key is unavailable")
    return match.group(0).encode("ascii")


def actual_public_key_sha256(private_key_path: Path) -> str:
    pem = _pem_public_key_from_key(private_key_path)
    try:
        result = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "PEM",
             "-outform", "DER"],
            check=True, input=pem, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.SubprocessError):
        raise SignerStateError(
            503, "signer_key_unavailable", "signer key is unavailable") from None
    return hashlib.sha256(result.stdout).hexdigest()


def _manifest_members_for_request(manifest: MappingLike) -> list[dict[str, str]]:
    evidence = manifest.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise ValueError("manifest evidence is missing")
    members: dict[tuple[str, str], dict[str, str]] = {}
    for entry in evidence:
        if not isinstance(entry, dict):
            raise ValueError("manifest evidence member is invalid")
        producer = entry.get("producerId")
        predicate_type = entry.get("predicateType")
        statement = entry.get("statementSha256")
        if isinstance(statement, str) and statement.startswith("sha256:"):
            statement = statement[len("sha256:"):]
        if not isinstance(producer, str) or not producer \
                or not isinstance(predicate_type, str) or not predicate_type \
                or not isinstance(statement, str) \
                or not _HEX64.fullmatch(statement):
            raise ValueError("manifest evidence member is invalid")
        members.setdefault((predicate_type, statement), {
            "producerId": producer,
            "predicateType": predicate_type,
            "statementSha256": statement,
        })
    if len(members) > 256:
        raise ValueError("manifest has too many members")
    return sorted(
        members.values(),
        key=lambda item: (
            item["producerId"], item["predicateType"],
            item["statementSha256"]))


def _validate_manifest_binding(request: MappingLike, image_ref: str) -> bytes:
    manifest = request.get("manifest")
    if not isinstance(manifest, dict):
        raise ValueError("manifest is missing")
    image_name, image_digest = image_ref.rsplit("@sha256:", 1)
    subjects = manifest.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1 \
            or not isinstance(subjects[0], dict):
        raise ValueError("manifest subject is invalid")
    subject_digest = subjects[0].get("digest")
    if subjects[0].get("name") != image_name \
            or not isinstance(subject_digest, dict) \
            or subject_digest.get("sha256") != image_digest:
        raise ValueError("manifest subject does not match imageRef")
    actual_manifest_sha = hashlib.sha256(json_bytes(manifest)).hexdigest()
    if actual_manifest_sha != request.get("manifestSha256"):
        raise ValueError("manifest SHA-256 does not match the request")
    members = _manifest_members_for_request(manifest)
    actual_set_digest = hashlib.sha256(json_bytes(members)).hexdigest()
    if actual_set_digest != request.get("setDigest"):
        raise ValueError("manifest setDigest does not match the request")
    predicate_types = sorted({item["predicateType"] for item in members})
    if request.get("predicateTypes") is not None \
            and request.get("predicateTypes") != predicate_types:
        raise ValueError("manifest predicateTypes do not match the request")
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": image_name,
            "digest": {"sha256": image_digest},
        }],
        "predicateType": CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE,
        "predicate": manifest,
    }
    return json_bytes(statement)


class CosignObjectOnlyRunner(PreciseRunner):
    object_only = True

    def __init__(self, private_key_path: Path | None = None) -> None:
        self._private_key_path = private_key_path or PRIVATE_KEY_PATH

    def sign(self, request: MappingLike) -> bytes:
        image_ref = validate_image_ref(request.get("imageRef"))
        statement_bytes = _validate_manifest_binding(request, image_ref)
        with tempfile.TemporaryDirectory(prefix="crl-signer-precise-") as tmp:
            root = Path(tmp)
            statement_path = root / "statement.json"
            statement_path.write_bytes(statement_bytes)
            signing_config_path = root / "signing-config.json"
            signing_config_path.write_text(json.dumps({
                "mediaType":
                    "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                "rekorTlogConfig": {},
                "tsaConfig": {},
            }, sort_keys=True), encoding="utf-8")
            bundle_path = root / "bundle.json"
            env = dict(os.environ)
            try:
                subprocess.run(
                    [
                        "cosign", "attest-blob",
                        "--statement", str(statement_path),
                        "--key", str(self._private_key_path),
                        "--bundle", str(bundle_path),
                        "--signing-config", str(signing_config_path),
                        "--yes",
                    ],
                    check=True, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, timeout=120, env=env)
            except (OSError, subprocess.SubprocessError):
                raise SignerStateError(
                    409, "precise_sign_failed",
                    "precise signing failed") from None
            if not bundle_path.is_file():
                raise SignerStateError(
                    409, "precise_sign_failed",
                    "precise signing failed")
            raw = bundle_path.read_bytes()
        if not raw or len(raw) > MAX_SIGNED_MANIFEST_BYTES:
            raise SignerStateError(
                413, "signed_manifest_too_large",
                "signed manifest exceeds the 8 MiB limit")
        return raw

    def is_attached(self, request: MappingLike, object_sha256: str) -> bool:
        raise SignerStateError(
            409, "precise_mode_unsupported",
            "registry attachment is not supported in object-only mode")

    def attach(self, request: MappingLike, object_sha256: str,
               bundle: bytes) -> None:
        raise SignerStateError(
            409, "precise_mode_unsupported",
            "registry attachment is not supported in object-only mode")


_PRECISE_RUNNER: CosignObjectOnlyRunner | None = None
_PRECISE_RUNNER_LOCK = threading.Lock()


def get_precise_runner() -> PreciseRunner | None:
    global _PRECISE_RUNNER
    if not PRECISE_MODE_ENABLED:
        return None
    if _PRECISE_RUNNER is None:
        with _PRECISE_RUNNER_LOCK:
            if _PRECISE_RUNNER is None:
                _PRECISE_RUNNER = CosignObjectOnlyRunner(PRIVATE_KEY_PATH)
    return _PRECISE_RUNNER


def _lease_expiry(timestamp: str, seconds: int) -> str:
    from datetime import datetime, timedelta, timezone

    moment = datetime.fromisoformat(timestamp)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return (moment + timedelta(seconds=seconds)).isoformat()


def _resume_attach(
    row: sqlite3.Row, request: MappingLike, runner: PreciseRunner,
    state: SignerState, *, now: str,
) -> dict[str, Any]:
    object_sha = row["signature_object_sha256"]
    if not isinstance(object_sha, str) or not _HEX64.fullmatch(object_sha):
        raise SignerStateError(
            409, "signing_request_incomplete",
            "signing request has no persisted object")
    if runner.is_attached(request, object_sha):
        state.advance(
            signing_request_id=row["signing_request_id"],
            owner_token=row["owner_token"], status=STATUS_ATTACHED,
            now=now, legacy_attach_status="attached")
        state.advance(
            signing_request_id=row["signing_request_id"],
            owner_token=row["owner_token"], status=STATUS_COMPLETED,
            now=now, legacy_attach_status="attached")
        return _state_response(state.get(row["signing_request_id"]))
    blob = state.get_blob(object_sha)
    if blob is None:
        raise SignerStateError(
            409, "signing_request_incomplete",
            "signed manifest blob is missing")
    state.advance(
        signing_request_id=row["signing_request_id"],
        owner_token=row["owner_token"], status=STATUS_ATTACH_IN_PROGRESS,
        now=now, legacy_attach_status="in_progress")
    try:
        runner.attach(request, object_sha, blob)
    except Exception:
        state.advance(
            signing_request_id=row["signing_request_id"],
            owner_token=row["owner_token"], status=STATUS_ATTACH_FAILED,
            now=now, legacy_attach_status="failed", error_code="attach_failed")
        return _state_response(state.get(row["signing_request_id"]))
    state.advance(
        signing_request_id=row["signing_request_id"],
        owner_token=row["owner_token"], status=STATUS_ATTACHED,
        now=now, legacy_attach_status="attached")
    state.advance(
        signing_request_id=row["signing_request_id"],
        owner_token=row["owner_token"], status=STATUS_COMPLETED,
        now=now, legacy_attach_status="attached")
    return _state_response(state.get(row["signing_request_id"]))


def process_sign_manifest(
    request: dict[str, Any], *,
    state: SignerState | None = None,
    private_key_path: Path | None = None,
    now: str | None = None,
    runner: PreciseRunner | None = None,
) -> dict[str, Any]:
    from datetime import datetime, timezone

    state = state or get_state()
    private_key_path = private_key_path or PRIVATE_KEY_PATH
    timestamp = now or datetime.now(timezone.utc).isoformat()
    if runner is None:
        runner = get_precise_runner()

    signing_request_id = request.get("signingRequestId")
    if not isinstance(signing_request_id, str) or not signing_request_id \
            or len(signing_request_id) > 256:
        raise SignerStateError(
            400, "signing_request_id_invalid", "signingRequestId is required")
    owner_token = request.get("ownerToken")
    if not isinstance(owner_token, str) or not owner_token \
            or len(owner_token) > 256:
        raise SignerStateError(400, "owner_token_invalid", "ownerToken is required")
    image_ref = validate_image_ref(request.get("imageRef"))
    manifest = request.get("manifest")
    if not isinstance(manifest, dict):
        raise SignerStateError(400, "manifest_invalid", "manifest is required")
    manifest_sha = request.get("manifestSha256")
    set_digest = request.get("setDigest")
    signer_id = request.get("signerId")
    public_key_sha = request.get("publicKeySha256")
    for name, value in (
        ("manifestSha256", manifest_sha), ("setDigest", set_digest),
        ("publicKeySha256", public_key_sha),
    ):
        if not isinstance(value, str) or not _HEX64.fullmatch(value):
            raise SignerStateError(400, f"{name}_invalid", f"{name} is invalid")
    if not isinstance(signer_id, str) or not signer_id or len(signer_id) > 128:
        raise SignerStateError(400, "signer_id_invalid", "signerId is invalid")
    if request.get("setDigestVersion") != "v1":
        raise SignerStateError(
            400, "set_digest_version_unsupported", "setDigestVersion must be v1")
    computed = request_digest(request)
    declared = request.get("requestDigest")
    if declared is not None and declared != computed:
        raise SignerStateError(
            400, "signing_request_digest_mismatch",
            "requestDigest does not match the request")

    lease_seconds = request.get("ownerLeaseSeconds", 60)
    if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) \
            or lease_seconds < 0 or lease_seconds > 3600:
        raise SignerStateError(
            400, "owner_lease_invalid", "ownerLeaseSeconds is invalid")
    takeover = request.get("takeover") is True
    row, created = state.claim(
        signing_request_id=signing_request_id,
        request_digest=computed,
        owner_token=owner_token,
        image_ref=image_ref,
        manifest_sha256=manifest_sha,
        set_digest=set_digest,
        set_digest_version="v1",
        signer_id=signer_id,
        public_key_sha256=public_key_sha,
        now=timestamp,
        owner_lease_expires_at=_lease_expiry(timestamp, lease_seconds),
        takeover=takeover,
    )
    if not created:
        if row["request_digest"] != computed:
            raise SignerStateError(
                409, "signing_request_conflict",
                "signingRequestId is bound to a different request")
        status = row["status"]
        if status in (STATUS_ATTACHED, STATUS_COMPLETED):
            return _state_response(row)
        if row["owner_token"] != owner_token:
            raise SignerStateError(
                409, "signing_request_conflict",
                "signingRequestId is bound to a different request")
        if status == STATUS_CLAIMED:
            raise SignerStateError(
                409, "signing_request_incomplete",
                "signing request is claimed but has no persisted object")
        if status == STATUS_OBJECT_PERSISTED and (
                getattr(runner, "object_only", False)
                or row["legacy_attach_status"] == "not_requested"):
            return _state_response(row)
        if status in (STATUS_OBJECT_PERSISTED, STATUS_PREPARED,
                      STATUS_ATTACH_IN_PROGRESS):
            if runner is None:
                return _state_response(row)
            return _resume_attach(row, request, runner, state, now=timestamp)
        return _state_response(row)

    if not PRECISE_MODE_ENABLED or runner is None:
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_FAILED, now=timestamp,
            error_code="precise_mode_unsupported")
        raise SignerStateError(
            409, "precise_mode_unsupported",
            "the configured runner cannot persist a precise bundle")

    actual_key_sha = actual_public_key_sha256(private_key_path)
    if not hmac.compare_digest(actual_key_sha, public_key_sha):
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_FAILED, now=timestamp,
            error_code="public_key_mismatch")
        raise SignerStateError(
            400, "public_key_mismatch",
            "signer public key does not match the request")

    try:
        raw = runner.sign(request)
    except SignerStateError as error:
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_FAILED, now=timestamp, error_code=error.code)
        raise
    except Exception:
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_FAILED, now=timestamp,
            error_code="precise_sign_failed")
        raise SignerStateError(
            409, "precise_sign_failed", "precise signing failed") from None
    if not isinstance(raw, bytes) or not raw:
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_FAILED, now=timestamp,
            error_code="precise_sign_failed")
        raise SignerStateError(
            409, "precise_sign_failed", "precise signing failed")
    object_sha = hashlib.sha256(raw).hexdigest()
    if len(raw) > MAX_SIGNED_MANIFEST_BYTES:
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_FAILED, now=timestamp,
            error_code="signed_manifest_too_large")
        raise SignerStateError(
            413, "signed_manifest_too_large",
            "signed manifest exceeds the 8 MiB limit")
    object_only = getattr(runner, "object_only", False)
    state.put_blob(object_sha, raw)
    state.advance(
        signing_request_id=signing_request_id, owner_token=owner_token,
        status=STATUS_OBJECT_PERSISTED, now=timestamp,
        signature_object_sha256=object_sha,
        signed_manifest_uri=f"/v1/signed-manifests/{object_sha}",
        signed_manifest_size_bytes=len(raw),
        legacy_attach_status="not_requested" if object_only else "pending_attach")
    if object_only:
        return _state_response(state.get(signing_request_id))
    if request.get("simulateAttachFailure") is True:
        state.advance(
            signing_request_id=signing_request_id, owner_token=owner_token,
            status=STATUS_ATTACH_FAILED, now=timestamp,
            legacy_attach_status="failed", error_code="attach_failed")
        return _state_response(state.get(signing_request_id))
    persisted = state.get(signing_request_id)
    assert persisted is not None
    return _resume_attach(persisted, request, runner, state, now=timestamp)


def _state_response(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "status": row["status"],
        "signingRequestId": row["signing_request_id"],
        "signatureObjectSha256": row["signature_object_sha256"],
        "manifestSha256": row["manifest_sha256"],
        "setDigest": row["set_digest"],
        "setDigestVersion": row["set_digest_version"],
        "signedManifestUri": row["signed_manifest_uri"],
        "signedManifestSizeBytes": row["signed_manifest_size_bytes"],
        "signerId": row["signer_id"],
        "publicKeySha256": row["public_key_sha256"],
        "legacyAttachStatus": row["legacy_attach_status"],
        "errorCode": row["error_code"],
    }


class SignerHandler(BaseHTTPRequestHandler):
    server_version = "CRLSigner/1.0"

    def log_message(self, format_string: str, *args: Any) -> None:
        print(
            f"{self.client_address[0]} - {format_string % args}",
            flush=True,
        )

    def send_json(self, status: HTTPStatus, value: dict[str, Any]) -> None:
        payload = json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def authorized(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {SIGNER_TOKEN}"
        return hmac.compare_digest(supplied, expected)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self.send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "crl-signer",
                    "keyStorage": "service-only",
                },
            )
            return
        if self.path.startswith("/v1/signed-manifests/"):
            self.handle_signed_manifest()
            return
        self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def handle_signed_manifest(self) -> None:
        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        digest = self.path[len("/v1/signed-manifests/"):]
        data = get_state().get_blob(digest)
        if data is None:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_sign_manifest(self) -> None:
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
            response = process_sign_manifest(request)
            self.send_json(HTTPStatus.OK, response)
        except SignerStateError as error:
            self.send_json(
                HTTPStatus(error.status),
                {"status": "error", "error": error.code,
                 "message": error.message},
            )
        except ValueError as error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except Exception:
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )

    def do_POST(self) -> None:
        if self.path == "/v1/sign-manifest":
            self.handle_sign_manifest()
            return
        if self.path != "/v1/sign":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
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
            attestations = validate_attestations(request, image_ref)

            run_cosign(
                [
                    "sign",
                    "--yes",
                    "--key",
                    str(PRIVATE_KEY_PATH),
                    image_ref,
                ]
            )

            signed_attestations: list[dict[str, str]] = []
            with tempfile.TemporaryDirectory(prefix="crl-signer-") as temp_dir:
                temp_path = Path(temp_dir)
                for attestation in attestations:
                    predicate_path = temp_path / f"{attestation['name']}.json"
                    predicate_path.write_bytes(json_bytes(attestation["predicate"]))
                    run_cosign(
                        [
                            "attest",
                            "--yes",
                            "--key",
                            str(PRIVATE_KEY_PATH),
                            "--type",
                            attestation["type"],
                            "--predicate",
                            str(predicate_path),
                            image_ref,
                        ]
                    )
                    signed_attestations.append(
                        {
                            "name": attestation["name"],
                            "predicateType": attestation["type"],
                        }
                    )

            self.send_json(
                HTTPStatus.OK,
                {
                    "status": "signed",
                    "imageRef": image_ref,
                    "attestations": signed_attestations,
                },
            )
        except ValueError as error:
            print(f"Signer rejected request: {error}", flush=True)
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except json.JSONDecodeError:
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )
        except subprocess.CalledProcessError as error:
            log_cosign_error(error)
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )
        except subprocess.TimeoutExpired:
            print("Signer cosign command timed out", flush=True)
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )
        except Exception:
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )


def main() -> None:
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), SignerHandler)
    print(f"CRL signer listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
