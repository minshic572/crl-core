"""
Pinned Cosign 3.1.2 structured invocation contract and vendor-format gates.

External-Origin Phase 4 delivers the *tool* layer only
(``docs/design/trusted-vendor-offline-signature-verification.md`` §5.4,
§6.3, §15 阶段 4).  The background Evidence Discovery wiring that consumes
these capabilities belongs to Phase 5 and is deliberately NOT enabled here:
``trusted_vendors`` stays empty and no discovery/worker verification path
calls ``CosignTool.verify`` yet.

The only production entry points are :class:`CosignTool` methods; there is no
public function that accepts arbitrary argv or an arbitrary ``binary``.  The
module enforces, for every invocation:

- a fixed, absolute, regular-file binary path with a pinned exact version;
- a server-fixed Harbor registry authority, a validated repository and an
  exact ``sha256:<64 hex>`` artifact digest;
- a key that is a plain regular file inside the resolved private workdir
  (no symlink, no URL / KMS / env / k8s reference);
- a server-side predicate allowlist for ``verify-attestation --type``;
- the per-format referrer-correlation capability gate inherited from the
  Phase 1 probe (DSSE / legacy ``.att`` enabled; image signature / legacy
  ``.sig`` disabled) — a disabled format is never handed to cosign;
- a minimal environment that does NOT inherit ``HOME``/``DOCKER_CONFIG``:
  private 0700 home and Docker config dirs inside the caller's private
  workdir are used instead, and ``COSIGN_EXPERIMENTAL=0``;
- live per-stream and total output limits (bytes), timeout, process-group
  kill on timeout/overflow, and stable result codes — raw stderr is never
  echoed or persisted.

``CosignTool`` is constructed by a high-level caller that owns the private
``workdir`` (e.g. a ``tempfile.mkdtemp``) and cleans it up; the tool only
creates the private home / docker-config subdirectories inside it.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .dsse_parser import KNOWN_PREDICATE_TYPES
from .shared import UpstreamRepositoryPathError, validate_upstream_repository_path

# The only Cosign release accepted for offline vendor verification.
PINNED_COSIGN_VERSION = "v3.1.2"

# Official GitHub Release asset checksums
# (https://github.com/sigstore/cosign/releases/download/v3.1.2/cosign_checksums.txt).
# These are the two architectures the control-plane worker image is built
# for (Dockerfile ``COSIGN_SHA256_amd64`` / ``COSIGN_SHA256_arm64``).
COSIGN_3_1_2_AMD64_SHA256 = (
    "f7622ed3cf22e55e1ae6377c080979ff77a22da9981c11df222a2e444991e7cf"
)
COSIGN_3_1_2_ARM64_SHA256 = (
    "90e7ae0b5dfd60f20816b52c012addf7fc055ebcc7bea4ce81c428ca8518c302"
)

# Fixed binary path inside the worker image (Dockerfile installs it after a
# checksum-verified download).  The production path and version are NOT
# configurable (P1-1): the startup preflight and any verification always bind
# to this exact file and to the current platform's fixed release digest.
PRODUCTION_COSIGN_BINARY = "/usr/local/bin/cosign"

# Bounded invocation defaults (design §5.4 / §12).
MIN_COSIGN_TIMEOUT_SECONDS = 5
MAX_COSIGN_TIMEOUT_SECONDS = 120
DEFAULT_COSIGN_TIMEOUT_SECONDS = 30
MAX_COSIGN_OUTPUT_BYTES = 1024 * 1024

# Stable result codes (design §7).  These are the only reason codes the
# Phase 5 verifier and downstream projections may persist; raw stderr is
# never stored.  ``vendor_request_invalid`` is the tool-layer fail-closed
# code for a malformed structured request (never a verification outcome).
VENDOR_COSIGN_MISSING = "vendor_cosign_missing"
VENDOR_COSIGN_VERSION_MISMATCH = "vendor_cosign_version_mismatch"
VENDOR_COSIGN_TIMEOUT = "vendor_cosign_timeout"
VENDOR_COSIGN_OUTPUT_INVALID = "vendor_cosign_output_invalid"
VENDOR_COSIGN_EXECUTION_ERROR = "vendor_cosign_execution_error"
VENDOR_SIGNATURE_INVALID = "vendor_signature_invalid"
VENDOR_KEY_MISMATCH = "vendor_key_mismatch"
VENDOR_SUBJECT_MISMATCH = "vendor_subject_mismatch"
VENDOR_UNKNOWN_SIGNER = "vendor_unknown_signer"
VENDOR_SIGNATURE_AMBIGUOUS = "vendor_signature_ambiguous"
VENDOR_REFERRER_CORRELATION_AMBIGUOUS = "vendor_referrer_correlation_ambiguous"
VENDOR_REFERRER_SNAPSHOT_CHANGED = "vendor_referrer_snapshot_changed"
VENDOR_VERIFICATION_LIMIT_EXCEEDED = "vendor_verification_limit_exceeded"
VENDOR_REFERRER_FORMAT_DISABLED = "vendor_referrer_format_disabled"
VENDOR_REQUEST_INVALID = "vendor_request_invalid"

# Format identities used by the probe and the Phase 5 candidate classifier.
FORMAT_OCI1_IMAGE_SIGNATURE = "oci1-image-signature"
FORMAT_OCI1_DSSE_ATTESTATION = "oci1-dsse-attestation"
FORMAT_LEGACY_IMAGE_SIGNATURE = "legacy-image-signature"
FORMAT_LEGACY_DSSE_ATTESTATION = "legacy-dsse-attestation"

# Forbidden argv fragments.  Any of these must fail the contract tests; the
# internal builder never produces them.
FORBIDDEN_ARGV_FRAGMENTS = (
    "--check-claims=false",
    "--allow-insecure-registry",
    "--registry-password",
    "--registry-token",
    "--key-file-url",
    "--oidc-issuer",
    "--kms",
    "--tlog-upload",
    "--timestamp-server",
    "--rekor-url",
    "--fulcio-url",
    "--identity-token",
)

# Environment allowlist carried over from the parent process.  HOME and
# DOCKER_CONFIG are deliberately NOT inherited — the tool installs its own
# private 0700 dirs inside the caller's private workdir.
_MINIMAL_ENV_ALLOWLIST = frozenset({
    "PATH",
    "TMPDIR", "TMP", "TEMP",
    "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_TIME", "LC_NUMERIC",
    "LC_MONETARY", "LC_PAPER", "LC_NAME", "LC_ADDRESS", "LC_TELEPHONE",
    "LC_MEASUREMENT", "LC_IDENTIFICATION",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
})

# URL / KMS / env / k8s key reference prefixes that are never accepted as a
# local key file.
_KEY_REFERENCE_PREFIXES = (
    "https://", "http://", "file://", "awskms://", "gcpkms://", "azurekms://",
    "hashivault://", "env://", "k8s://", "kubernetes://",
)

_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# Phase 1 probe conclusions (cosign_probe/probe_results.json), re-verified
# per format in the final worker image (cosign_probe/worker_probe.py).  The
# capability table is the single source the Phase 5 classifier consults;
# a format missing here fails closed as disabled.
_FORMAT_CAPABILITIES: dict[str, dict[str, Any]] = {
    FORMAT_OCI1_IMAGE_SIGNATURE: {
        "kind": "image-signature",
        "enabled": False,
        "reason_code": VENDOR_REFERRER_CORRELATION_AMBIGUOUS,
        "reason": (
            "cosign verify --key returns claims with no signature value; "
            "verified claims cannot be uniquely correlated to one snapshot "
            "referrer digest"
        ),
    },
    FORMAT_OCI1_DSSE_ATTESTATION: {
        "kind": "dsse-attestation",
        "enabled": True,
        "reason_code": None,
        "reason": (
            "cosign verify-attestation --key emits the full DSSE envelope; "
            "payload+signature SHA-256 maps each verified envelope to exactly "
            "one snapshot referrer and the in-toto subject digest matches the "
            "artifact digest"
        ),
    },
    FORMAT_LEGACY_IMAGE_SIGNATURE: {
        "kind": "image-signature",
        "enabled": False,
        "reason_code": VENDOR_REFERRER_CORRELATION_AMBIGUOUS,
        "reason": (
            "cosign verify --key returns claims with no signature value; "
            "verified claims cannot be uniquely correlated to one snapshot "
            "referrer digest (legacy tag fallback path)"
        ),
    },
    FORMAT_LEGACY_DSSE_ATTESTATION: {
        "kind": "dsse-attestation",
        "enabled": True,
        "reason_code": None,
        "reason": (
            "cosign verify-attestation --key emits the full DSSE envelope; "
            "envelope identity maps each verified envelope to exactly one "
            "snapshot referrer via the legacy tag fallback path"
        ),
    },
}

# Disabled fallback for an unknown format: capability must fail closed.
_DISABLED_FALLBACK: dict[str, Any] = {
    "kind": None,
    "enabled": False,
    "reason_code": VENDOR_REFERRER_FORMAT_DISABLED,
    "reason": "format is not in the trusted-vendor capability allowlist",
}

# Server-side predicate allowlist for ``verify-attestation --type`` (the
# project's known DSSE predicate families).
PREDICATE_ALLOWLIST = frozenset(KNOWN_PREDICATE_TYPES)


class VendorVerificationError(RuntimeError):
    """A vendor cosign capability/verification failure with a stable code."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class VendorFormatDisabled(VendorVerificationError):
    """The referrer format is disabled (no cosign call, no trust decision)."""

    def __init__(self, format_name: str, message: str) -> None:
        super().__init__(VENDOR_REFERRER_FORMAT_DISABLED, message)
        self.format_name = format_name


@dataclass(frozen=True)
class CosignInvocation:
    """A bounded, recorded cosign subprocess result.

    ``stdout`` is UTF-8 decoded and capped; raw stderr is never exposed.
    ``error_code`` is one of the stable ``vendor_cosign_*`` codes for
    resource/execution failures; a normal non-zero exit (e.g. signature
    rejected) carries ``error_code=None`` and a ``returncode`` the caller
    maps to ``rejected``.
    """

    args: tuple[str, ...]
    returncode: int
    stdout: str
    timed_out: bool
    output_overflow: bool
    error_code: str | None

    @property
    def succeeded(self) -> bool:
        return (not self.timed_out and not self.output_overflow
                and self.error_code is None and self.returncode == 0)


@dataclass(frozen=True)
class CosignVerificationRequest:
    """Structured input for a single vendor verification invocation.

    The adapter never accepts raw argv; every field is validated against the
    server-fixed authority, repository grammar, digest format, key confinement
    and predicate allowlist before any subprocess runs.
    """

    format_name: str
    image_ref: str            # "<fixed-authority>/<repository>@sha256:<64hex>"
    key_path: str             # absolute regular-file path inside private workdir
    predicate_type: str | None  # required for dsse-attestation formats


class CosignTool:
    """Fixed, fail-closed facade for the pinned Cosign binary.

    The only public operations are ``probe_version`` / ``assert_pinned_version``
    and ``verify``; all accept structured inputs and build the argv internally.

    Production construction binds the binary to the fixed worker-image path
    ``/usr/local/bin/cosign``, the pinned version ``v3.1.2`` AND the current
    platform's fixed release-asset SHA-256 (P1-1): a file that merely
    self-reports the version cannot pass the constructor.  No production
    caller can supply a binary or expected version.  Test doubles must use
    :meth:`CosignTool.for_testing`, an explicit test-only seam that is never
    reachable from config files, the API or Operation requests.
    """

    PRODUCTION_BINARY = PRODUCTION_COSIGN_BINARY
    PRODUCTION_EXPECTED_VERSION = PINNED_COSIGN_VERSION

    def __init__(
        self,
        *,
        workdir: str,
        registry_authority: str,
        timeout_seconds: int = DEFAULT_COSIGN_TIMEOUT_SECONDS,
        max_output_bytes: int = MAX_COSIGN_OUTPUT_BYTES,
        predicate_allowlist: frozenset[str] | None = None,
        allow_http_registry: bool = False,
    ) -> None:
        self._init_state(
            binary=self.PRODUCTION_BINARY,
            expected_version=self.PRODUCTION_EXPECTED_VERSION,
            expected_digest=_release_asset_digest(),
            workdir=workdir,
            registry_authority=registry_authority,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            predicate_allowlist=predicate_allowlist,
            allow_http_registry=allow_http_registry,
        )

    @classmethod
    def for_testing(
        cls,
        *,
        binary: str,
        workdir: str,
        registry_authority: str,
        expected_version: str = PINNED_COSIGN_VERSION,
        expected_digest: str | None = None,
        timeout_seconds: int = DEFAULT_COSIGN_TIMEOUT_SECONDS,
        max_output_bytes: int = MAX_COSIGN_OUTPUT_BYTES,
        predicate_allowlist: frozenset[str] | None = None,
        allow_http_registry: bool = False,
    ) -> "CosignTool":
        """TEST-ONLY construction seam.

        Explicitly injects a fake binary/version/digest so the contract can be
        exercised without the real release binary.  ``expected_digest=None``
        disables the runtime SHA-256 gate.  This seam must never be reachable
        from production config, the API or an Operation request (enforced by
        the absence of any such wiring; see the P1-1 tests).
        """
        obj = cls.__new__(cls)
        obj._init_state(
            binary=binary,
            expected_version=expected_version,
            expected_digest=expected_digest,
            workdir=workdir,
            registry_authority=registry_authority,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            predicate_allowlist=predicate_allowlist,
            allow_http_registry=allow_http_registry,
        )
        return obj

    def _init_state(
        self,
        *,
        binary: str,
        expected_version: str,
        expected_digest: str | None,
        workdir: str,
        registry_authority: str,
        timeout_seconds: int,
        max_output_bytes: int,
        predicate_allowlist: frozenset[str] | None,
        allow_http_registry: bool,
    ) -> None:
        self._binary = _validate_binary(binary)
        self._expected_version = expected_version
        raw_workdir = Path(workdir)
        if raw_workdir.is_symlink():
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "workdir must not be a symlink")
        self._workdir = raw_workdir.resolve()
        _validate_workdir(self._workdir)
        if expected_digest is not None:
            # Fail closed unless the file at the resolved binary path is the
            # checksum-pinned release asset for this platform.
            actual = _file_sha256(self._binary)
            if actual != expected_digest:
                raise VendorVerificationError(
                    VENDOR_COSIGN_EXECUTION_ERROR,
                    "cosign binary SHA-256 does not match the fixed release "
                    "asset digest")
        self._registry_authority = _validate_authority(registry_authority)
        self._allow_http_registry = bool(allow_http_registry)
        if not isinstance(timeout_seconds, int) or not (
                MIN_COSIGN_TIMEOUT_SECONDS <= timeout_seconds
                <= MAX_COSIGN_TIMEOUT_SECONDS):
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                f"cosign timeout must be {MIN_COSIGN_TIMEOUT_SECONDS}.."
                f"{MAX_COSIGN_TIMEOUT_SECONDS}s")
        if not isinstance(max_output_bytes, int) or not (
                4096 <= max_output_bytes <= 16 * 1024 * 1024):
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                "max_output_bytes must be in 4096..16777216")
        self._timeout_seconds = timeout_seconds
        self._max_output_bytes = max_output_bytes
        self._predicate_allowlist = frozenset(
            predicate_allowlist if predicate_allowlist is not None
            else PREDICATE_ALLOWLIST)
        self._home = self._workdir / ".crl-home"
        self._docker_config = self._workdir / ".crl-docker"

    # ------------------------------------------------------------------
    # Version probe (startup preflight, bounded, minimal env)
    # ------------------------------------------------------------------

    def probe_version(self) -> str:
        """Return the installed cosign version; raise a stable error otherwise."""
        inv = self._run_bounded([self._binary, "version"])
        if inv.error_code is not None:
            raise VendorVerificationError(inv.error_code, "cosign version probe failed")
        if inv.returncode != 0:
            raise VendorVerificationError(
                VENDOR_COSIGN_EXECUTION_ERROR, "cosign version exited non-zero")
        version = _extract_git_version(inv.stdout)
        if not version:
            raise VendorVerificationError(
                VENDOR_COSIGN_OUTPUT_INVALID,
                "cosign version output is missing GitVersion")
        return version

    def assert_pinned_version(self) -> str:
        """Fail closed unless the installed cosign is the pinned version."""
        version = self.probe_version()
        if version != self._expected_version:
            raise VendorVerificationError(
                VENDOR_COSIGN_VERSION_MISMATCH,
                f"expected cosign {self._expected_version}, got {version}")
        return version

    # ------------------------------------------------------------------
    # Structured verification entry point
    # ------------------------------------------------------------------

    def verify(self, request: CosignVerificationRequest) -> CosignInvocation:
        """Verify one referrer candidate with fixed argv + resource bounds.

        Raises :class:`VendorVerificationError` (stable code) for any invalid
        structured input or disabled format; returns a
        :class:`CosignInvocation` carrying a stable ``error_code`` for
        resource/execution failures.
        """
        assert_format_enabled(request.format_name)
        self._validate_request(request)
        argv = self._build_argv(request)
        return self._run_bounded(argv)

    # ------------------------------------------------------------------
    # Request validation
    # ------------------------------------------------------------------

    def _validate_request(self, request: CosignVerificationRequest) -> None:
        if not isinstance(request, CosignVerificationRequest):
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "request must be a CosignVerificationRequest")
        image_ref = request.image_ref
        if not isinstance(image_ref, str) or not image_ref:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "image reference is required")
        if image_ref.count("@") != 1:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "image reference must contain exactly one @")
        ref_part, digest = image_ref.rsplit("@", 1)
        if not _SHA256_DIGEST_RE.fullmatch(digest):
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "artifact digest must be sha256:<64 lowercase hex>")
        if "/" not in ref_part:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "image reference is missing a repository")
        authority, _, repository = ref_part.partition("/")
        if authority != self._registry_authority:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                "image reference registry must equal the fixed Harbor authority")
        try:
            validate_upstream_repository_path(
                repository, configured_registry=self._registry_authority)
        except UpstreamRepositoryPathError as exc:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                f"invalid repository path ({exc.code})") from None

        self._validate_key(request.key_path)

        kind = format_capability(request.format_name)["kind"]
        if kind == "dsse-attestation":
            if not request.predicate_type:
                raise VendorVerificationError(
                    VENDOR_REQUEST_INVALID,
                    "predicate_type is required for DSSE attestation")
            if request.predicate_type not in self._predicate_allowlist:
                raise VendorVerificationError(
                    VENDOR_REQUEST_INVALID,
                    "predicate_type is not in the server allowlist")
        elif request.predicate_type is not None:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                "predicate_type is not allowed for image signatures")

    def _validate_key(self, key_path: str) -> None:
        if not isinstance(key_path, str) or not key_path:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "key path is required")
        for prefix in _KEY_REFERENCE_PREFIXES:
            if key_path.startswith(prefix):
                raise VendorVerificationError(
                    VENDOR_REQUEST_INVALID,
                    "key must be a local file, not a URL/KMS/env reference")
        if "://" in key_path:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "key must be a local file")
        path = Path(key_path)
        if not path.is_absolute():
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "key must be an absolute path")
        if path.is_symlink():
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "key must not be a symlink")
        resolved = path.resolve()
        workdir = self._workdir.resolve()
        if resolved != workdir and not str(resolved).startswith(
                str(workdir) + os.sep):
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "key must be inside the private workdir")
        if not path.is_file():
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID, "key must be a regular file")
        # P2-1: the key is a trust input — group/world readable/writable is a
        # same-host replacement risk and must fail closed (owner-only 0600).
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                "key must be owner-only (0600), not group/world readable")

    def _build_argv(self, request: CosignVerificationRequest) -> list[str]:
        kind = format_capability(request.format_name)["kind"]
        # The fixed server-fixed Harbor registry is HTTP in the loopback PoC
        # (``evidence.harbor_registry.allow_http``).  cosign refuses to speak
        # HTTP to a registry unless ``--allow-http-registry`` is set; this is a
        # server-fixed flag (NOT user input) and only emitted when the config
        # explicitly allows HTTP — it never allows insecure TLS certificates
        # (``--allow-insecure-registry`` stays forbidden).
        http_flag = ["--allow-http-registry"] if self._allow_http_registry else []
        if kind == "dsse-attestation":
            return [
                self._binary, "verify-attestation",
                "--key", request.key_path,
                "--insecure-ignore-tlog",
                "--type", request.predicate_type or "",
                *http_flag,
                request.image_ref,
            ]
        return [
            self._binary, "verify",
            "--key", request.key_path,
            "--insecure-ignore-tlog",
            *http_flag,
            request.image_ref,
        ]

    # ------------------------------------------------------------------
    # Private environment + bounded runner
    # ------------------------------------------------------------------

    def _ensure_private_dirs(self) -> None:
        self._home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._docker_config.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self._home, 0o700)
        os.chmod(self._docker_config, 0o700)

    def _build_env(self) -> dict[str, str]:
        self._ensure_private_dirs()
        env = {key: value for key, value in os.environ.items()
               if key in _MINIMAL_ENV_ALLOWLIST}
        env["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
        env["HOME"] = str(self._home)
        env["DOCKER_CONFIG"] = str(self._docker_config)
        env["COSIGN_EXPERIMENTAL"] = "0"
        return env

    def _run_bounded(self, argv: list[str]) -> CosignInvocation:
        """Run *argv* with live per-stream/total byte limits and process-group
        kill on timeout/overflow.  Raw stderr is never returned or persisted.

        A normal non-zero exit code (e.g. ``cosign verify`` rejecting a
        signature) is NOT an execution error; only missing binary, timeout,
        output overflow, signal termination and invalid output are.
        """
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self._build_env(),
                cwd=str(self._workdir),
                shell=False,
                start_new_session=True,
            )
        except FileNotFoundError:
            return CosignInvocation(
                args=tuple(argv), returncode=-1, stdout="",
                timed_out=False, output_overflow=False,
                error_code=VENDOR_COSIGN_MISSING,
            )

        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = proc.pid

        state: dict[str, bool] = {"overflow": False}
        lock = threading.Lock()
        out_buf = bytearray()
        err_buf = bytearray()

        def _kill() -> None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (OSError, ProcessLookupError):
                pass

        def _drain(stream: Any, sink: bytearray) -> None:
            try:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    with lock:
                        sink.extend(chunk)
                        if len(sink) > self._max_output_bytes:
                            state["overflow"] = True
                    if state["overflow"]:
                        _kill()
                        break
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        threads = [
            threading.Thread(target=_drain, args=(proc.stdout, out_buf),
                             daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, err_buf),
                             daemon=True),
        ]
        for thread in threads:
            thread.start()

        timed_out = False
        deadline = time.monotonic() + self._timeout_seconds
        while True:
            try:
                proc.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                if state["overflow"]:
                    _kill()
                elif time.monotonic() >= deadline:
                    timed_out = True
                    _kill()
        for thread in threads:
            thread.join(timeout=2)
        try:
            proc.wait()
        except Exception:
            pass

        if state["overflow"]:
            return CosignInvocation(
                args=tuple(argv), returncode=-1, stdout="",
                timed_out=False, output_overflow=True,
                error_code=VENDOR_COSIGN_OUTPUT_INVALID,
            )
        if timed_out:
            return CosignInvocation(
                args=tuple(argv), returncode=-1, stdout="",
                timed_out=True, output_overflow=False,
                error_code=VENDOR_COSIGN_TIMEOUT,
            )
        if proc.returncode < 0:
            return CosignInvocation(
                args=tuple(argv), returncode=proc.returncode, stdout="",
                timed_out=False, output_overflow=False,
                error_code=VENDOR_COSIGN_EXECUTION_ERROR,
            )
        try:
            stdout = bytes(out_buf[:self._max_output_bytes]).decode("utf-8")
        except UnicodeDecodeError:
            return CosignInvocation(
                args=tuple(argv), returncode=proc.returncode, stdout="",
                timed_out=False, output_overflow=False,
                error_code=VENDOR_COSIGN_OUTPUT_INVALID,
            )
        return CosignInvocation(
            args=tuple(argv), returncode=proc.returncode, stdout=stdout,
            timed_out=False, output_overflow=False, error_code=None,
        )


# ---------------------------------------------------------------------------
# Format capability gates
# ---------------------------------------------------------------------------

def format_capability(format_name: str) -> dict[str, Any]:
    """Return the capability record for a format; unknown formats disabled."""
    cap = _FORMAT_CAPABILITIES.get(format_name)
    if cap is None:
        return dict(_DISABLED_FALLBACK)
    return dict(cap)


def enabled_formats() -> tuple[str, ...]:
    """Stable list of formats whose capability allowlist entry is enabled."""
    return tuple(
        name for name, cap in _FORMAT_CAPABILITIES.items() if cap["enabled"]
    )


def assert_format_enabled(format_name: str) -> None:
    """Fail closed unless the format passed the unique-correlation probe.

    A disabled format must never reach ``cosign`` for a trust decision and
    must never contribute ``vendor-signed/verified`` or an Origin path.
    """
    cap = format_capability(format_name)
    if not cap["enabled"]:
        raise VendorFormatDisabled(
            format_name,
            f"referrer format {format_name} is disabled "
            f"({cap['reason_code']}): {cap['reason']}",
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class VendorVerificationWorkdir:
    """High-level lifecycle owner of the private cosign workdir (P2-1).

    This is the ONLY way a caller obtains a cosign workdir: it creates a 0700
    owner-only directory, writes key / credential files 0600 owner-only, and
    cleans up reliably (including on exception).  ``CosignTool`` re-validates
    the invariants (owner-only workdir, 0600 key) so a missing or misconfigured
    lifecycle can never be silently used.
    """

    def __init__(self, base_dir: str | None = None) -> None:
        self._path = Path(tempfile.mkdtemp(prefix="crl-cosign-work-",
                                           dir=base_dir))
        os.chmod(self._path, 0o700)
        self._cleaned = False

    @property
    def path(self) -> str:
        return str(self._path)

    def write_key(self, name: str, content: bytes) -> str:
        """Create a 0600 key/credential file inside the workdir.

        Atomic, no-follow, no-overwrite creation (P1, regression): the file is
        opened with ``O_CREAT | O_EXCL`` (+ ``O_NOFOLLOW`` where the platform
        provides it) so a pre-existing target of ANY kind — regular file,
        symlink (including one pointing outside the workdir), directory, FIFO
        or socket — is rejected and never followed, truncated, chmod'ed or
        modified.  The mode is fixed at 0600 (not caller-configurable); after
        creation ``fstat`` re-validates a regular file owned by the current
        user and forces 0600.  The write loop handles short writes; on any
        write error the partial file is removed so a later call can retry and
        so no residual partial file can be consumed by verification.
        """
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            raise ValueError("key file name must be a bare file name")
        target = self._path / name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(target, flags, 0o600)
        except FileExistsError:
            raise ValueError(
                f"key file already exists (refusing to overwrite): {name}"
            ) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("key target is not a regular file")
            if st.st_uid != os.getuid():
                raise ValueError("key file owner mismatch")
            os.fchmod(fd, 0o600)
            view = memoryview(content)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write with no progress")
                view = view[written:]
        except BaseException:
            os.close(fd)
            try:
                target.unlink()
            except OSError:
                pass
            raise
        os.close(fd)
        return str(target)

    def cleanup(self) -> None:
        if self._cleaned:
            return
        # Fail loudly on cleanup failure — a leaked private workdir must be
        # surfaced, never silently ignored.
        shutil.rmtree(self._path, ignore_errors=False)
        self._cleaned = True

    def __enter__(self) -> "VendorVerificationWorkdir":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()


def _validate_workdir(workdir: Path) -> None:
    if not workdir.is_dir():
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "workdir must be an existing directory")
    st = workdir.stat()
    if st.st_uid != os.getuid():
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "workdir must be owned by the current user")
    if st.st_mode & 0o077:
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID,
            "workdir must be owner-only (0700), not group/world writable")


def _release_asset_digest() -> str:
    """Return the fixed Cosign release asset SHA-256 for this platform.

    Fails closed on any platform that is not one of the two pinned worker
    architectures.
    """
    machine = platform.machine().lower()
    if machine in ("aarch64", "arm64"):
        return COSIGN_3_1_2_ARM64_SHA256
    if machine in ("amd64", "x86_64"):
        return COSIGN_3_1_2_AMD64_SHA256
    raise VendorVerificationError(
        VENDOR_COSIGN_EXECUTION_ERROR,
        f"unsupported platform {machine!r} for the pinned cosign release")


def _file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_binary(binary: str) -> str:
    if not isinstance(binary, str) or not binary:
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "cosign binary must be a path")
    path = Path(binary)
    if not path.is_absolute():
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID,
            "cosign binary must be an absolute path (no PATH resolution)")
    # Resolve symlinks to their target; the absolute path + pinned version
    # probe still bind the binary.  A broken or missing target fails closed.
    resolved = path.resolve()
    if not resolved.is_file():
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "cosign binary must resolve to a file")
    return str(resolved)


def _validate_authority(authority: str) -> str:
    if not isinstance(authority, str) or not authority:
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "registry authority must be a string")
    if any(ord(ch) < 0x20 for ch in authority):
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID,
            "registry authority must not contain control characters")
    for fragment in ("://", "/", "@", "?", "#", " "):
        if fragment in authority:
            raise VendorVerificationError(
                VENDOR_REQUEST_INVALID,
                "registry authority must be host[:port] only")
    parsed = urlsplit("//" + authority)
    host = parsed.hostname
    if host is None or not host:
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "registry authority is missing a host")
    if parsed.username or parsed.password:
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "registry authority must not contain userinfo")
    try:
        port = parsed.port
    except ValueError:
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "registry authority port out of range") from None
    if port is not None and not (1 <= port <= 65535):
        raise VendorVerificationError(
            VENDOR_REQUEST_INVALID, "registry authority port out of range")
    return authority


def _extract_git_version(stdout: str) -> str:
    """Parse the ``GitVersion`` line of ``cosign version`` output."""
    for line in stdout.splitlines():
        if "GitVersion" in line:
            return line.split(":", 1)[-1].strip()
    return ""
