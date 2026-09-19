"""Shared pure trusted-upstream validation and local registry-origin resolution.

This module is the single implementation source for:

- the per-entry trusted-upstream validation / normalization used by both the
  legacy (v1) top-level ``trusted_upstreams`` section and the v2
  ``operations.trusted_upstreams`` block.  Callers parameterize it with the
  allowed raw field set and a raw-key -> internal-key rename map (v1 is the
  identity map; v2 renames the original ``auth_realm_origin`` to the internal
  ``token_realm_origin`` consumed by the Worker/transport);
- the local OCI adapter registry-origin resolver (U1) used to derive the
  zero-authorization default repository suggestion and the server-derived
  ``declaration_method``.

The module is pure: no I/O, no environment, no side effects.  Validation
failures are raised through the caller-supplied ``error`` factory so v1 keeps
raising ``ConfigError`` and v2 keeps raising ``ConfigV2Error`` with the same
messages.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit

from .shared import UpstreamRepositoryPathError, validate_upstream_repository_path

ErrorFactory = Callable[[str], ValueError]

_UPSTREAM_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Secret-like value substrings that must never be inlined in the JSON config.
# Moved verbatim from ``crl.config`` so the shared validator keeps the exact
# legacy value scan.
_SECRET_KEY_PATTERNS = frozenset({
    "token", "password", "secret", "authorization", "cookie",
    "bearer_token", "access_token",
})

_TRUSTED_UPSTREAM_KNOWN_KEYS_V1 = frozenset({
    "id",
    "registry",
    "allow_http",
    "repository",
    "allowed_target_repositories",
    "require_digest_match",
    "token_realm_origin",
    "repository_inference",
})

_PUBLIC_UPSTREAM_KEY_NAMES = (
    "id",
    "registry",
    "allow_http",
    "require_digest_match",
    "auth_realm_origin",
    "repository_inference",
)

TRUSTED_UPSTREAM_KNOWN_KEYS_V2 = frozenset(_PUBLIC_UPSTREAM_KEY_NAMES)


def _require_str(
    obj: dict[str, Any], key: str, error: ErrorFactory,
) -> str:
    val = obj.get(key)
    if val is None:
        raise error(f"missing required key '{key}'")
    if not isinstance(val, str):
        raise error(f"'{key}' must be a string, got {type(val).__name__}")
    stripped = val.strip()
    if not stripped:
        raise error(f"'{key}' must not be empty")
    return stripped


def _validate_registry_host(
    value: str, field_path: str, error: ErrorFactory,
) -> str:
    """Validate an OCI registry host as ``host[:port]`` — no scheme, no path."""
    if not isinstance(value, str):
        raise error(f"{field_path} must be a string")
    stripped = value.strip()
    if not stripped:
        raise error(f"{field_path} must not be empty")
    if len(stripped) > 253:
        raise error(f"{field_path} exceeds maximum length of 253")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise error(f"{field_path} contains control characters")
    if "://" in stripped or stripped.lower().startswith(("http://", "https://")):
        raise error(f"{field_path} must be a bare host[:port], not a URL")
    if "/" in stripped or "\\" in stripped:
        raise error(f"{field_path} must not contain path separators")
    if "@" in stripped:
        raise error(f"{field_path} must not contain userinfo")

    host = stripped
    if ":" in stripped:
        host, sep, port_raw = stripped.rpartition(":")
        if not sep or not host:
            raise error(f"{field_path} has an invalid port")
        try:
            port = int(port_raw)
        except ValueError:
            raise error(f"{field_path} has a non-numeric port")
        if port < 1 or port > 65535:
            raise error(f"{field_path} port out of range: {port}")

    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        if not inner or any(ch not in "0123456789abcdefABCDEF:" for ch in inner):
            raise error(f"{field_path} has an invalid IPv6 literal")
    else:
        if any(ch.isspace() for ch in host):
            raise error(f"{field_path} must not contain whitespace")
        for label in host.split("."):
            if not label:
                raise error(f"{field_path} has an invalid host name")
            if not all(ch.isalnum() or ch in "-_" for ch in label):
                raise error(f"{field_path} has an invalid host name")
    return stripped


def validate_registry_authority_shape(
    value: str, field_path: str, error: ErrorFactory,
) -> None:
    """Reject dot-less, non-localhost, non-IP registry authorities."""
    host = value
    if ":" in value:
        host, _sep, _port = value.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        return
    if host == "localhost":
        return
    if all(ch.isdigit() or ch == "." for ch in host) and host.count(".") == 3:
        return
    if "." not in host:
        raise error(
            f"{field_path}: dot-less registry authority is ambiguous with an "
            f"OCI repository namespace and is not supported"
        )


def validate_token_realm_origin(
    value: str, field_path: str, error: ErrorFactory,
) -> str:
    """Validate an explicit token realm origin like ``https://auth.docker.io``."""
    if not isinstance(value, str):
        raise error(f"{field_path} must be a string")
    stripped = value.strip()
    if not stripped:
        raise error(f"{field_path} must not be empty")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise error(f"{field_path} contains control characters")
    if len(stripped) > 253:
        raise error(f"{field_path} exceeds maximum length of 253")

    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise error(f"{field_path} is not a valid URL")
    if parsed.scheme not in ("http", "https"):
        raise error(f"{field_path} scheme must be http or https")
    if parsed.username or parsed.password:
        raise error(f"{field_path} must not contain userinfo")
    if parsed.path not in ("", "/"):
        raise error(f"{field_path} must not contain a path")
    if parsed.query or parsed.fragment:
        raise error(f"{field_path} must not contain query or fragment")
    if not parsed.hostname:
        raise error(f"{field_path} must contain a host")

    origin = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port is not None:
        origin += f":{parsed.port}"
    return origin


def _normalize_oci_target_uri(
    value: str, field_path: str, error: ErrorFactory,
) -> str:
    """Validate a canonical ``oci://<authority>/<project>/<repository>`` URI."""
    if not isinstance(value, str):
        raise error(f"{field_path} must be a string")
    stripped = value.strip()
    if not stripped:
        raise error(f"{field_path} must not be empty")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise error(f"{field_path} contains control characters")
    if len(stripped) > 1024:
        raise error(f"{field_path} exceeds maximum length of 1024")
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise error(f"{field_path} is not a valid URI")
    if parsed.scheme != "oci":
        raise error(f"{field_path} must use the oci:// scheme")
    if parsed.username is not None or parsed.password is not None:
        raise error(f"{field_path} must not contain userinfo")
    if not parsed.hostname:
        raise error(f"{field_path} must include a registry host")
    if parsed.query or parsed.fragment:
        raise error(f"{field_path} must not contain a query or fragment")
    try:
        if parsed.port is not None and (parsed.port < 1 or parsed.port > 65535):
            raise error(f"{field_path} port out of range: {parsed.port}")
    except ValueError:
        raise error(f"{field_path} has an invalid port")
    path = parsed.path
    if not path.startswith("/") or "//" in path:
        raise error(f"{field_path} has an invalid path")
    segments = [seg for seg in path.split("/") if seg != ""]
    if len(segments) < 2:
        raise error(f"{field_path} must include a project and repository path")
    for seg in segments:
        if seg in (".", ".."):
            raise error(f"{field_path} must not contain '.' or '..' segments")
        if not seg.islower() or not all(ch.isalnum() or ch in "._-" for ch in seg):
            raise error(
                f"{field_path}: each path segment must be lowercase and "
                f"DNS-safe"
            )
    return f"oci://{parsed.netloc}/{path.lstrip('/')}"


def _oci_uri_belongs_to_harbor_origin(uri: str, harbor_origin: str) -> bool:
    """True when a canonical ``oci://`` URI belongs to the fixed Harbor origin."""
    try:
        parsed_uri = urlsplit(uri)
        parsed_origin = urlsplit(harbor_origin)
    except ValueError:
        return False
    if parsed_uri.scheme != "oci":
        return False
    if parsed_origin.scheme not in ("http", "https"):
        return False
    if parsed_uri.hostname is None or parsed_origin.hostname is None:
        return False

    uri_authority = parsed_uri.hostname
    if parsed_uri.port is not None:
        uri_authority = f"{uri_authority}:{parsed_uri.port}"
    origin_authority = parsed_origin.hostname
    if parsed_origin.port is not None:
        origin_authority = f"{origin_authority}:{parsed_origin.port}"
    return uri_authority == origin_authority


def _upstream_config_sha256(
    *,
    id: str,
    mode: str,
    registry: str,
    allow_http: bool,
    repository: str | None,
    allowed_target_repositories: list[str],
    token_realm_origin: str | None,
) -> str:
    """Canonical upstream-config fingerprint (design §8.1)."""
    payload = {
        "id": id,
        "mode": mode,
        "registry": registry,
        "allow_http": allow_http,
        "repository": repository,
        "allowed_target_repositories": allowed_target_repositories,
        "token_realm_origin": token_realm_origin,
        "require_digest_match": True,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_trusted_upstreams(
    raw_entries: Any,
    *,
    allowed_keys: Iterable[str],
    rename_map: Mapping[str, str],
    realm_key: str,
    allow_fixed: bool,
    allow_targets: bool,
    harbor_origin: str | None,
    field_prefix: str,
    error: ErrorFactory,
    max_entries: int = 100,
) -> list[dict[str, Any]]:
    """Validate and normalize a trusted-upstream entry list.

    The caller controls the raw field set (``allowed_keys``), the
    raw -> internal key rename (``rename_map``) and whether the v1 fixed mode
    and per-repository narrowing list are accepted.  The normalized internal
    entry always carries ``token_realm_origin``, ``mode``, ``repository``,
    ``allowed_target_repositories`` and ``upstream_config_sha256`` in the
    exact v1 shape, so Worker/transport read points and v1 parity are
    preserved.
    """
    if raw_entries is None:
        return []
    if not isinstance(raw_entries, list):
        raise error(f"'{field_prefix}' must be a list")
    if len(raw_entries) > max_entries:
        raise error(f"'{field_prefix}' must not exceed {max_entries} entries")

    allowed = frozenset(allowed_keys)
    parsed_entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for i, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            raise error(f"{field_prefix}[{i}] must be an object")
        for key in entry:
            if key not in allowed:
                raise error(f"unknown field '{field_prefix}[{i}].{key}'")

        pid = _require_str(entry, "id", error)
        if not _UPSTREAM_ID_RE.match(pid):
            raise error(
                f"{field_prefix}.id must be 1-64 characters "
                f"matching [A-Za-z0-9._-]"
            )
        if pid in seen_ids:
            raise error(f"{field_prefix}[{i}].id '{pid}' is duplicated")
        seen_ids.add(pid)

        registry = _validate_registry_host(
            entry.get("registry", ""),
            f"{field_prefix}[{i}].registry",
            error,
        )
        validate_registry_authority_shape(
            registry, f"{field_prefix}[{i}].registry", error)

        allow_http_raw = entry.get("allow_http", False)
        if not isinstance(allow_http_raw, bool):
            raise error(
                f"{field_prefix}[{i}].allow_http must be a boolean "
                f"(true/false), got {allow_http_raw!r}"
            )
        allow_http = allow_http_raw

        realm_raw = entry.get(realm_key)
        if realm_raw is not None:
            if not isinstance(realm_raw, str):
                raise error(
                    f"{field_prefix}[{i}].{realm_key} must be a "
                    f"string, got {realm_raw!r}"
                )
            token_realm_origin = validate_token_realm_origin(
                realm_raw,
                f"{field_prefix}[{i}].{realm_key}",
                error,
            )
        else:
            token_realm_origin = None
        realm_internal_key = rename_map.get(realm_key, realm_key)

        require_digest_match_raw = entry.get("require_digest_match", True)
        if not isinstance(require_digest_match_raw, bool):
            raise error(
                f"{field_prefix}[{i}].require_digest_match must be a "
                f"boolean (true/false), got {require_digest_match_raw!r}"
            )
        if not require_digest_match_raw:
            raise error(
                f"{field_prefix}[{i}]: Phase B only supports "
                f"require_digest_match=true"
            )

        repository_raw = entry.get("repository") if allow_fixed else None
        if allow_fixed:
            if "repository" in entry and repository_raw is not None:
                if not isinstance(repository_raw, str):
                    raise error(
                        f"{field_prefix}[{i}].repository must be a string, "
                        f"got {type(repository_raw).__name__}"
                    )
                if not repository_raw.strip():
                    raise error(
                        f"{field_prefix}[{i}].repository must not be blank "
                        f"when present"
                    )
        if repository_raw is not None and repository_raw:
            mode = "fixed"
            try:
                repository = validate_upstream_repository_path(
                    repository_raw, configured_registry=registry,
                )
            except UpstreamRepositoryPathError as exc:
                raise error(
                    f"{field_prefix}[{i}].repository: {exc}") from None
        else:
            mode = "user-declared"
            repository = None

        inference_raw = entry.get("repository_inference")
        if inference_raw is not None:
            if not isinstance(inference_raw, dict):
                raise error(
                    f"{field_prefix}[{i}].repository_inference must be "
                    f"an object"
                )
            for key in inference_raw:
                if key != "mode":
                    raise error(
                        f"unknown field "
                        f"'{field_prefix}[{i}].repository_inference.{key}'"
                    )
            inference_mode_raw = inference_raw.get("mode")
            if inference_mode_raw != "strip-harbor-project":
                raise error(
                    f"{field_prefix}[{i}].repository_inference.mode must "
                    f"be 'strip-harbor-project'"
                )
            if mode == "fixed":
                raise error(
                    f"{field_prefix}[{i}]: fixed upstream entries must "
                    f"not set repository_inference"
                )
            repository_inference_mode = "strip-harbor-project"
        else:
            repository_inference_mode = (
                "none" if mode == "fixed" else "strip-harbor-project"
            )

        targets: list[str] = []
        if allow_targets:
            targets_raw = entry.get("allowed_target_repositories", [])
            if not isinstance(targets_raw, list):
                raise error(
                    f"{field_prefix}[{i}].allowed_target_repositories "
                    f"must be a list"
                )
            if mode == "fixed" and not targets_raw:
                raise error(
                    f"{field_prefix}[{i}].allowed_target_repositories "
                    f"must not be empty in fixed mode"
                )
            if len(targets_raw) > max_entries:
                raise error(
                    f"{field_prefix}[{i}].allowed_target_repositories "
                    f"must not exceed {max_entries} entries"
                )
            seen_targets: set[str] = set()
            for j, target in enumerate(targets_raw):
                norm = _normalize_oci_target_uri(
                    target,
                    f"{field_prefix}[{i}].allowed_target_repositories[{j}]",
                    error,
                )
                if harbor_origin is None or not _oci_uri_belongs_to_harbor_origin(
                        norm, harbor_origin):
                    raise error(
                        f"{field_prefix}[{i}].allowed_target_repositories[{j}] "
                        f"'{norm}' is not a canonical repository under the "
                        f"fixed Harbor origin"
                    )
                if norm in seen_targets:
                    raise error(
                        f"{field_prefix}[{i}].allowed_target_repositories[{j}] "
                        f"duplicates '{norm}'"
                    )
                seen_targets.add(norm)
                targets.append(norm)

        for key in ("id", "registry", "repository"):
            val = entry.get(key, "")
            if isinstance(val, str) and len(val) > 20:
                val_lower = val.lower()
                for pattern in _SECRET_KEY_PATTERNS:
                    if pattern in val_lower:
                        raise error(
                            f"{field_prefix}[{i}].{key} appears to "
                            f"contain a secret value — use env vars, not "
                            f"inline values"
                        )

        upstream_config_sha256 = _upstream_config_sha256(
            id=pid,
            mode=mode,
            registry=registry,
            allow_http=allow_http,
            repository=repository,
            allowed_target_repositories=targets,
            token_realm_origin=token_realm_origin,
        )

        parsed_entries.append({
            "id": pid,
            "mode": mode,
            "registry": registry,
            "allow_http": allow_http,
            "repository": repository,
            "allowed_target_repositories": targets,
            "require_digest_match": True,
            realm_internal_key: token_realm_origin,
            "repository_inference_mode": repository_inference_mode,
            "upstream_config_sha256": upstream_config_sha256,
        })

    return parsed_entries


# ---------------------------------------------------------------------------
# Local OCI adapter registry-origin resolution (U1)
# ---------------------------------------------------------------------------

def origin_authority(origin: str) -> str:
    """Return the canonical ``host[:port]`` authority of a server-fixed origin."""
    parsed = urlsplit(origin)
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host += f":{parsed.port}"
    return host


def _canonical_repository_authority(repository_uri: str) -> str | None:
    from .shared import parse_canonical_oci_repository_uri

    try:
        canonical = parse_canonical_oci_repository_uri(repository_uri)
    except ValueError:
        return None
    parsed = urlsplit(canonical)
    if not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host += f":{parsed.port}"
    return host


def resolve_local_registry_origin(
    adapters: Iterable[Any], repository_uri: str,
) -> str | None:
    """Resolve the local OCI adapter origin for an Artifact Repository URI.

    Local OCI adapter predicate: ``adapter.kind == "oci"`` AND
    ``adapter.registry_origin is not None`` (``kind == "harbor"`` is excluded).
    The artifact's canonical Repository URI authority must match exactly one
    distinct configured origin; zero matches or two-or-more distinct origins
    (ambiguity) return ``None`` (inference unavailable, never a cross-source
    fallback).
    """
    authority = _canonical_repository_authority(repository_uri)
    if authority is None:
        return None
    origins = {
        adapter.registry_origin
        for adapter in adapters
        if getattr(adapter, "kind", None) == "oci"
        and getattr(adapter, "registry_origin", None) is not None
        and origin_authority(adapter.registry_origin) == authority
    }
    if len(origins) == 1:
        return next(iter(origins))
    return None


def resolve_fixed_harbor_origin(
    repository_uri: str, harbor_origin: str | None,
) -> str | None:
    """v1-equivalent resolver: return *harbor_origin* on an exact authority
    match, else ``None`` (byte-for-byte equivalent to the legacy direct
    ``infer_upstream_repository_default`` authority gate)."""
    if not harbor_origin:
        return None
    authority = _canonical_repository_authority(repository_uri)
    if authority is None:
        return None
    if origin_authority(harbor_origin) == authority:
        return harbor_origin
    return None
