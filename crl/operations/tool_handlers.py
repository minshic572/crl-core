"""
Tool Handlers — Trivy/Syft execution (default disabled) for Slice 5.

These handlers are ONLY to be called from the Worker process.
They use subprocess.run with shell=False and fixed argument arrays.

No user-supplied parameters, no Docker socket, no variable injection.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..shared import utcnow

# ---------------------------------------------------------------------------
# Tool result
# ---------------------------------------------------------------------------


class ToolResult:
    """Safe tool execution result."""

    __slots__ = (
        "success", "error_code", "error_message",
        "result_summary", "result_object_uri", "result_object_sha256",
        "result_size_bytes", "media_type", "stdout_stub", "stderr_stub",
        "tool_version", "vuln_db_version",
    )

    def __init__(
        self,
        success: bool = False,
        error_code: str | None = None,
        error_message: str | None = None,
        result_summary: dict[str, Any] | None = None,
        result_object_uri: str | None = None,
        result_object_sha256: str | None = None,
        result_size_bytes: int = 0,
        media_type: str = "",
        stdout_stub: str = "",
        stderr_stub: str = "",
        tool_version: str | None = None,
        vuln_db_version: str | None = None,
    ):
        self.success = success
        self.error_code = error_code
        self.error_message = error_message
        self.result_summary = result_summary or {}
        self.result_object_uri = result_object_uri
        self.result_object_sha256 = result_object_sha256
        self.result_size_bytes = result_size_bytes
        self.media_type = media_type
        self.stdout_stub = stdout_stub
        self.stderr_stub = stderr_stub
        self.tool_version = tool_version
        self.vuln_db_version = vuln_db_version


# ---------------------------------------------------------------------------
# Safe environment
# ---------------------------------------------------------------------------

# Environment variables FORWARDED from the parent process.
_TOOL_ENV_FORWARD = frozenset({
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    # Trivy Server token.
    "TRIVY_SERVER_TOKEN",
})

# Fixed allowlist for caller-supplied ``extra_env`` keys (CRL-SYFT-01).  A key
# outside this set is rejected — never accepted verbatim, so a mistyped or
# secret-like key cannot be smuggled into a tool subprocess environment.
_TOOL_ENV_EXTRA_ALLOW = frozenset({
    # Legacy Harbor auth used by the Trivy image path.
    "HARBOR_USERNAME",
    "HARBOR_PASSWORD",
    # Trivy server / image scan auth.
    "TRIVY_USERNAME",
    "TRIVY_PASSWORD",
    "TRIVY_TOKEN",
    "TRIVY_INSECURE",
    # Syft registry auth derived ONLY from the server-fixed
    # evidence.harbor_registry template.  The authority is the fixed
    # ``host[:port]`` the credentials apply to (CRL-SYFT-SR-01) — never
    # derived from a request or image ref.
    "SYFT_REGISTRY_INSECURE_USE_HTTP",
    "SYFT_REGISTRY_AUTH_AUTHORITY",
    "SYFT_REGISTRY_AUTH_USERNAME",
    "SYFT_REGISTRY_AUTH_PASSWORD",
    "SYFT_REGISTRY_AUTH_TOKEN",
})


def _safe_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal env dict for tool subprocesses.

    Only variables on the fixed forward/extra allowlists are included; a caller
    key outside the allowlist fails closed with ``ValueError``.  No full
    ``os.environ`` inheritance.
    """
    env: dict[str, str] = {}
    for key in _TOOL_ENV_FORWARD:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if extra:
        for k, v in extra.items():
            if k not in _TOOL_ENV_EXTRA_ALLOW:
                raise ValueError(f"disallowed tool env key: {k}")
            if not isinstance(v, str) or len(v) > 4096:
                raise ValueError(f"invalid tool env value for: {k}")
            env[k] = v
    return env


def build_syft_registry_env(
    *,
    allow_http: bool,
    auth_type: str,
    username: str | None,
    password: str | None,
    bearer: str | None,
    authority: str | None = None,
) -> dict[str, str]:
    """Build the fixed ``SYFT_REGISTRY_*`` environment from the server-fixed
    ``evidence.harbor_registry`` template (CRL-SYFT-01, CRL-SYFT-SR-01).

    Credentials only ever enter the subprocess environment — never argv, logs,
    Operation result/error, events or DQ messages.  A missing required
    credential fails closed by raising :class:`ToolEnvError` with a stable
    code.  For a private registry (basic or bearer) the fixed
    ``SYFT_REGISTRY_AUTH_AUTHORITY`` must also be supplied and is bound to the
    credentials; it is never derived from the caller or the image ref.
    """
    env: dict[str, str] = {}
    if allow_http:
        env["SYFT_REGISTRY_INSECURE_USE_HTTP"] = "true"
    if auth_type == "basic":
        if not username or not password:
            raise ToolEnvError("syft_registry_credentials_missing")
        if not authority:
            raise ToolEnvError("syft_registry_authority_missing")
        env["SYFT_REGISTRY_AUTH_AUTHORITY"] = authority
        env["SYFT_REGISTRY_AUTH_USERNAME"] = username
        env["SYFT_REGISTRY_AUTH_PASSWORD"] = password
    elif auth_type == "bearer_static_env":
        if not bearer:
            raise ToolEnvError("syft_registry_credentials_missing")
        if not authority:
            raise ToolEnvError("syft_registry_authority_missing")
        env["SYFT_REGISTRY_AUTH_AUTHORITY"] = authority
        env["SYFT_REGISTRY_AUTH_TOKEN"] = bearer
    elif auth_type == "none":
        pass
    else:
        raise ToolEnvError("syft_registry_credentials_missing")
    return env


class ToolEnvError(Exception):
    """A stable, sanitized tool environment build failure.

    ``code`` is a fixed, stable error code (never a raw exception text or a
    credential) so a caller can map it to an Operation error without ever
    persisting ``str(exc)``.
    """

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def derive_syft_registry_authority(
    registry_origin: str, harbor_origin: str,
) -> str:
    """Return the fixed ``host[:port]`` for ``SYFT_REGISTRY_AUTH_AUTHORITY``.

    The authority is derived ONLY from the server-fixed
    ``evidence.harbor_registry.registry_origin`` and only after that origin
    matches the server-fixed ``harbor_origin`` exactly (scheme, hostname,
    port).  userinfo, a path, query/fragment, control characters or a
    non-http(s) scheme fail closed with :class:`ToolEnvError` — the image ref
    is already constrained to the same fixed authority by the managed-scope
    preflight and never contributes to this value (CRL-SYFT-SR-01).
    """
    if not isinstance(registry_origin, str) or not registry_origin.strip():
        raise ToolEnvError("syft_registry_authority_invalid")
    if any(ord(ch) < 0x20 for ch in registry_origin):
        raise ToolEnvError("syft_registry_authority_invalid")
    try:
        parsed = urlsplit(registry_origin)
    except ValueError:
        raise ToolEnvError("syft_registry_authority_invalid")
    if parsed.scheme not in ("http", "https"):
        raise ToolEnvError("syft_registry_authority_invalid")
    if parsed.username is not None or parsed.password is not None:
        raise ToolEnvError("syft_registry_authority_invalid")
    if not parsed.hostname:
        raise ToolEnvError("syft_registry_authority_invalid")
    if parsed.query or parsed.fragment:
        raise ToolEnvError("syft_registry_authority_invalid")
    if parsed.path not in ("", "/"):
        raise ToolEnvError("syft_registry_authority_invalid")
    if harbor_origin:
        try:
            fixed = urlsplit(harbor_origin)
        except ValueError:
            raise ToolEnvError("syft_registry_authority_invalid")
        if (fixed.scheme != parsed.scheme
                or fixed.hostname != parsed.hostname
                or fixed.port != parsed.port):
            raise ToolEnvError("syft_registry_authority_invalid")
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    return host


def _detect_tool_version(
    binary: str,
    timeout_seconds: int = 30,
) -> tuple[str | None, str | None]:
    """Return (tool_version, vuln_db_version) from ``<binary> --version``.

    Best-effort and never fatal: on any failure both values are ``None``.
    The subprocess runs with the same fixed-args, ``shell=False`` discipline
    as the scanner commands themselves.
    """
    try:
        proc = subprocess.run(
            [binary, "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=_safe_env(),
        )
    except (subprocess.SubprocessError, OSError, ValueError):
        return None, None
    combined = (proc.stdout or "") + (proc.stderr or "")
    tool_version: str | None = None
    vuln_db_version: str | None = None
    for line in combined.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            if key == "Version" and value:
                tool_version = value
            elif "Vulnerability DB" in key and value:
                vuln_db_version = value
    # Trivy prints the vulnerability DB version on a nested "Version:" line
    # under the "Vulnerability DB:" heading; fall back to a compact form if
    # the plain parse above missed it.
    import re
    if tool_version is None:
        match = re.search(r"\bVersion:\s*([0-9][0-9a-zA-Z.+-]*)", combined)
        if match:
            tool_version = match.group(1)
    if vuln_db_version is None:
        match = re.search(
            r"Vulnerability DB.*?Version:\s*([0-9][0-9a-zA-Z.+-]*)",
            combined,
            re.IGNORECASE | re.DOTALL,
        )
        if match:
            vuln_db_version = match.group(1)
    return tool_version, vuln_db_version


# ---------------------------------------------------------------------------
# Trivy Image scan
# ---------------------------------------------------------------------------

_TRIVY_IMAGE_ARGS = [
    "trivy", "image",
    "--format", "json",
    "--exit-code", "0",
]

_TRIVY_TIMEOUT_MESSAGE = "tool_timeout"
_TRIVY_OUTPUT_MAX = 64 * 1024  # 64 KiB stub limit

# Allowlist for --platform; any value outside this set is never injected.
_PLATFORM_RE = re.compile(
    r"^(linux|darwin|windows)"
    r"/(amd64|arm64|arm/v7|386|ppc64le|s390x|riscv64)$"
)


def _platform_arg(platform: str | None) -> list[str]:
    """Return the fixed argument array for a validated scan platform.

    A ``None`` or allowlist-invalid platform yields ``[]`` (scan with the tool
    default).  A valid platform forces a remote image source plus an explicit
    ``--platform`` so a multi-platform index is pinned to one child instead of
    the tool's runtime architecture.
    """
    if not platform or not isinstance(platform, str):
        return []
    if not _PLATFORM_RE.fullmatch(platform):
        return []
    return ["--image-src", "remote", "--platform", platform]


def run_trivy_image(
    image_ref: str,
    trivy_server_url: str,
    output_dir: str,
    timeout_seconds: int = 900,
    tool_output_max_bytes: int = 16_777_216,
    extra_env: dict[str, str] | None = None,
    platform: str | None = None,
) -> ToolResult:
    """Run Trivy image scan with fixed arguments, shell=False.

    Args:
        image_ref: registry/repository@sha256:<hex>
        trivy_server_url: Trivy Server URL for --server.
        output_dir: Directory to write trivy-image.json output.
        timeout_seconds: Subprocess timeout.
        tool_output_max_bytes: Maximum output file size.
        extra_env: Additional env vars (registry auth).
        platform: Optional ``<os>/<arch>`` to pin via ``--image-src remote
            --platform``. Ignored when None or allowlist-invalid.

    Returns:
        ToolResult with success, summary, and result object path.
    """
    output_path = Path(output_dir) / "trivy-image.json"

    args = list(_TRIVY_IMAGE_ARGS)
    args.extend(["--server", trivy_server_url])
    args.extend(_platform_arg(platform))
    args.extend(["--output", str(output_path)])
    args.extend(["--timeout", f"{timeout_seconds}s"])
    args.append(image_ref)

    env = _safe_env(extra_env)
    # HOME must point somewhere writable.
    if "HOME" not in env:
        env["HOME"] = str(Path(output_dir))

    try:
        proc = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 30,  # Python timeout a bit larger.
            env=env,
            cwd=str(output_dir),
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            success=False,
            error_code=_TRIVY_TIMEOUT_MESSAGE,
            error_message="trivy image timed out",
        )

    stdout_stub = (proc.stdout or "")[:_TRIVY_OUTPUT_MAX]
    stderr_stub = (proc.stderr or "")[:_TRIVY_OUTPUT_MAX]

    # Check output file exists.
    if not output_path.is_file():
        return ToolResult(
            success=False,
            error_code="tool_failed",
            error_message=f"trivy did not produce output file (exit {proc.returncode})",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    output_data = output_path.read_bytes()
    if len(output_data) > tool_output_max_bytes:
        return ToolResult(
            success=False,
            error_code="tool_output_too_large",
            error_message=f"trivy output {len(output_data)} exceeds limit {tool_output_max_bytes}",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    # Compute SHA-256.
    sha256_hex = hashlib.sha256(output_data).hexdigest()
    size_bytes = len(output_data)

    # Build summary from JSON (safe: only extract vulnerability counts).
    summary = _build_trivy_summary(output_data)

    tool_version, vuln_db_version = _detect_tool_version("trivy")

    return ToolResult(
        success=True,
        result_summary=summary,
        result_object_sha256=sha256_hex,
        result_size_bytes=size_bytes,
        media_type="application/json",
        stdout_stub=stdout_stub,
        stderr_stub=stderr_stub,
        tool_version=tool_version,
        vuln_db_version=vuln_db_version,
    )


def _build_trivy_summary(data: bytes) -> dict[str, Any]:
    """Extract vulnerability severity counts from Trivy JSON."""
    summary: dict[str, Any] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unknown": 0,
    }
    try:
        parsed = json.loads(data.decode("utf-8"))
        if isinstance(parsed, dict):
            results = parsed.get("Results", [])
            if isinstance(results, list):
                for result_item in results:
                    if isinstance(result_item, dict):
                        vulns = result_item.get("Vulnerabilities", [])
                        if isinstance(vulns, list):
                            for v in vulns:
                                if isinstance(v, dict):
                                    sev = (v.get("Severity") or "").upper()
                                    key_map = {
                                        "CRITICAL": "critical",
                                        "HIGH": "high",
                                        "MEDIUM": "medium",
                                        "LOW": "low",
                                    }
                                    mapped = key_map.get(sev, "unknown")
                                    summary[mapped] = summary.get(mapped, 0) + 1
    except (json.JSONDecodeError, UnicodeDecodeError, AttributeError, TypeError):
        pass
    return summary


# ---------------------------------------------------------------------------
# Syft SBOM generation
# ---------------------------------------------------------------------------

def validate_cyclonedx_bytes(
    data: bytes, *, max_bytes: int,
) -> tuple[dict | None, str | None]:
    """Return ``(root, None)`` when *data* is a valid raw CycloneDX document,
    else ``(None, stable_error_code)`` (CRL-SYFT-02).

    Checks, in order: non-empty → size limit → UTF-8 → JSON object →
    ``bomFormat == "CycloneDX"`` → ``components`` is a list of objects.  An
    empty ``components=[]`` is a VALID success; a malformed component element
    is a document failure (never silently dropped).  No exception escapes.
    """
    if not data:
        return None, "tool_output_empty"
    if len(data) > max_bytes:
        return None, "tool_output_too_large"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "invalid_tool_output"
    try:
        root = json.loads(text)
    except json.JSONDecodeError:
        return None, "invalid_tool_output"
    if not isinstance(root, dict):
        return None, "invalid_tool_output"
    if root.get("bomFormat") != "CycloneDX":
        return None, "invalid_cyclonedx_document"
    components = root.get("components")
    if not isinstance(components, list):
        return None, "invalid_cyclonedx_document"
    for component in components:
        if not isinstance(component, dict):
            return None, "invalid_cyclonedx_document"
    return root, None


def _sanitize_stderr(text: str, secrets: list[str]) -> str:
    """Return a bounded, control-character-free diagnostic derived from a tool
    stderr, with every resolved credential value replaced.  Truncation alone is
    NOT sanitization — the returned string never contains a parsed credential.
    """
    if not text:
        return ""
    out = "".join(
        ch for ch in text if ord(ch) >= 0x20 and ch not in ("\x7f",)
    )
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    return out[:_TRIVY_OUTPUT_MAX]


def run_syft_sbom(
    image_ref: str,
    output_dir: str,
    timeout_seconds: int = 900,
    tool_output_max_bytes: int = 16_777_216,
    extra_env: dict[str, str] | None = None,
    platform: str | None = None,
) -> ToolResult:
    """Generate CycloneDX SBOM for an image with fixed arguments.

    Runs: syft <image_ref> [-p <os>/<arch>] -o cyclonedx-json=<output_dir>/sbom.cdx.json

    Fail-closed (CRL-SYFT-02): a non-zero exit code, missing / empty / oversized
    output, invalid UTF-8/JSON, or a non-CycloneDX document NEVER yields a
    success — the result carries a stable error code and no parsed summary.
    ``platform`` pins the child platform for a multi-platform index (only
    allowlist values are honoured).
    """
    output_path = Path(output_dir) / "sbom.cdx.json"

    args = [
        "syft",
        image_ref,
    ]
    # syft uses --platform / -p to select the child manifest for an index.
    if platform and isinstance(platform, str) and _PLATFORM_RE.fullmatch(platform):
        args.extend(["--platform", platform])
    args.extend(["-o", f"cyclonedx-json={output_path}"])

    env = _safe_env(extra_env)
    if "HOME" not in env:
        env["HOME"] = str(Path(output_dir))

    secrets: list[str] = []
    for key in ("SYFT_REGISTRY_AUTH_PASSWORD", "SYFT_REGISTRY_AUTH_TOKEN"):
        val = env.get(key)
        if val:
            secrets.append(val)

    try:
        proc = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 30,
            env=env,
            cwd=str(output_dir),
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            success=False,
            error_code=_TRIVY_TIMEOUT_MESSAGE,
            error_message="syft sbom generation timed out",
        )

    stdout_stub = _sanitize_stderr(proc.stdout or "", secrets)
    stderr_stub = _sanitize_stderr(proc.stderr or "", secrets)

    if proc.returncode != 0:
        return ToolResult(
            success=False,
            error_code="syft_failed",
            error_message="syft exited with a non-zero status",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    if not output_path.is_file():
        return ToolResult(
            success=False,
            error_code="tool_output_missing",
            error_message="syft did not produce an output file",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    # Size is checked BEFORE any unbounded read (CRL-SYFT-02).
    try:
        size_bytes = output_path.stat().st_size
    except OSError:
        return ToolResult(
            success=False,
            error_code="tool_output_missing",
            error_message="syft output file is not readable",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )
    if size_bytes <= 0:
        return ToolResult(
            success=False,
            error_code="tool_output_empty",
            error_message="syft produced an empty output file",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )
    if size_bytes > tool_output_max_bytes:
        return ToolResult(
            success=False,
            error_code="tool_output_too_large",
            error_message="syft output exceeds the size limit",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    # Bounded read (max+1 bytes) — never read an oversized file into memory.
    with open(output_path, "rb") as fh:
        output_data = fh.read(tool_output_max_bytes + 1)
    if len(output_data) > tool_output_max_bytes:
        return ToolResult(
            success=False,
            error_code="tool_output_too_large",
            error_message="syft output exceeds the size limit",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    root, error_code = validate_cyclonedx_bytes(
        output_data, max_bytes=tool_output_max_bytes)
    if error_code is not None:
        return ToolResult(
            success=False,
            error_code=error_code,
            error_message="syft output is not a valid CycloneDX document",
            stdout_stub=stdout_stub,
            stderr_stub=stderr_stub,
        )

    sha256_hex = hashlib.sha256(output_data).hexdigest()

    # Build summary from the VALIDATED document.
    summary = _build_syft_summary(root)

    tool_version, _vuln_db_version = _detect_tool_version("syft")

    return ToolResult(
        success=True,
        result_summary=summary,
        result_object_sha256=sha256_hex,
        result_size_bytes=size_bytes,
        media_type="application/vnd.cyclonedx+json",
        stdout_stub=stdout_stub,
        stderr_stub=stderr_stub,
        tool_version=tool_version,
        vuln_db_version=None,
    )


def _build_syft_summary(root: Any) -> dict[str, Any]:
    """Extract component counts from a CycloneDX document.

    In production this is only called with the already-VALIDATED parsed dict;
    bytes are accepted for unit-test convenience (best-effort parse)."""
    summary: dict[str, Any] = {
        "tool": "syft",
        "totalComponents": 0,
        "componentTypes": {},
    }
    if isinstance(root, (bytes, bytearray)):
        try:
            parsed = json.loads(bytes(root).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return summary
        if not isinstance(parsed, dict):
            return summary
        root = parsed
    if not isinstance(root, dict):
        return summary
    components = root.get("components", [])
    if isinstance(components, list):
        summary["totalComponents"] = len(components)
        type_counts: dict[str, int] = {}
        for c in components:
            if isinstance(c, dict):
                ctype = c.get("type", "unknown")
                type_counts[ctype] = type_counts.get(ctype, 0) + 1
        summary["componentTypes"] = type_counts
    return summary
