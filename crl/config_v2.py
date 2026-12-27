"""Configuration v2 — parsing, closed-schema validation, canonicalization and
cross-reference validation (P2-B, P2 design §5).

This module is a *config implementation*: it is import-pure with respect to
Provider clients, HTTP/OCI transports, the database, the API and
trust-services (guarded by tests/test_core_provider_boundaries.py), but it is
NOT part of the pure Adapter contract set — it may be imported by the
v2 assembly module.

Semantics frozen by the approved design:

- Legacy documents have no ``config_version`` and use only the existing v1
  path.  New documents require an integer ``config_version`` of exactly 2;
  v1 and v2 fields cannot coexist.
- Unknown keys and unknown implementation selectors fail closed.  No module
  path, plugin URL, arbitrary header, arbitrary request URL, wildcard
  repository, catalog scope, or caller-provided Origin/Credential override is
  accepted.
- Adapter ids, target keys, Application slugs, policy ids, environment
  selector names, repository segments, owner/repository, tags, full lowercase
  sha256 digests, origins, limits and all collection sizes are type-checked
  and bounded.
- GitHub accepts only the official API/UI origins frozen by the design.
  The ``attestation_bundle_origins`` key is a future-only field: its
  presence (empty or non-empty) fails closed and never enables Repository
  Attestations.
- Generic OCI HTTP requires explicit ``allow_http=true``.  Registry credential
  and exact canonical token-realm credentials remain separate; P2-B validates
  exact realm URL plus service entries but performs zero realm or Registry
  requests.
- The ``verifier`` key is a future-only field: its presence fails closed and
  never enables a Verifier call-token projection.
- ``verification_policies`` and per-target ``verification_bindings`` are
  future-only: a non-empty collection fails closed.  SLSA Provenance v1 and
  in-toto release/v0.2 are not parsed, verified or trusted by this module.
- Every v2 implementation capability is read from the unique frozen matrix
  (:mod:`crl.adapters.v2_capability_matrix`); no duplicate advertisement set
  exists here or in any v2 factory.  Only ``builtin.oci-distribution.v1``
  declares (and may call) ``evidence_source_collect``.
- Targets reference existing adapters and a valid Application key; the only
  legal discovery binding is exactly one artifact-routed
  ``builtin.oci-distribution.v1`` evidence source owned by the same adapter
  as its OCI target.  Targeted, multi-source or unsupported evidence sources
  fail closed.
- Tag is a selector only and never becomes Artifact identity; Digest is
  always the full ``sha256:<64 lowercase hex>`` form.
- ``ValidatedConfigDocument``, exceptions, ``repr``, the migration report and
  serialization contain selector names only — never secret values.

This module performs no network, database, filesystem-object or Secret
resolution.  Two-stage loading is implemented in
:mod:`crl.config_v2_assembly`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable
from urllib.parse import urlsplit

from .adapters.capabilities import (
    BUILTIN_IMPLEMENTATIONS,
    AdapterContractError,
    Capability,
    exact_origin,
    validate_adapter_id,
)
from .adapters.contracts import (
    MAX_PLAN_SOURCES,
    validate_locator_kind,
    validate_target_key,
)
from .adapters.v2_capability_matrix import (
    validate_v2_implementation,
    v2_declares_capability,
    v2_implementations,
)
from .application_identity import (
    ApplicationIdentityError,
    normalize_application_key,
    normalize_application_reference,
    normalize_display_name,
)
from .validation import (
    ERR_OPERATION_TYPE_RETIRED,
    RETIRED_OPERATION_TYPES,
)
from .upstream_config import (
    TRUSTED_UPSTREAM_KNOWN_KEYS_V2,
    validate_trusted_upstreams,
)

CONFIG_VERSION_V2 = 2

# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------

_MAX_CONFIG_FILE_BYTES = 2 * 1024 * 1024
_MAX_ADAPTERS = 32
_MAX_APPLICATIONS = 64
_MAX_TARGETS = 256
_MAX_POLICIES = 64
_MAX_EVIDENCE_SOURCES_PER_TARGET = MAX_PLAN_SOURCES
_MAX_VERIFICATION_BINDINGS_PER_TARGET = 16
_MAX_DIGESTS_PER_TARGET = 64
_MAX_TAGS_PER_TARGET = 64
_MAX_TOKEN_REALMS_PER_ADAPTER = 4
_MAX_LOCATOR_SEGMENTS = 8
_MAX_ENV_SELECTORS_TOTAL = 256
_MAX_OWNER_LENGTH = 64
_MAX_REPOSITORY_LENGTH = 128
_MAX_TAG_LENGTH = 64
_MAX_POLICY_ID_LENGTH = 128
_MAX_SIGNER_WORKFLOW_LENGTH = 512
_MAX_REALM_URL_LENGTH = 2048
_MAX_SERVICE_LENGTH = 256

# GitHub official origins (P2 §5.3): the only accepted API/UI origins.
GITHUB_API_ORIGIN = "https://api.github.com"
GITHUB_UI_ORIGIN = "https://github.com"
GITHUB_ALLOWED_API_ORIGINS = frozenset({GITHUB_API_ORIGIN})
GITHUB_ALLOWED_UI_ORIGINS = frozenset({GITHUB_UI_ORIGIN})

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,255}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Allowed implementation selectors for v2 (P2 §5.3).  The unique v2
# capability matrix is the single source; builtin.harbor.v1 is a
# registry_observation extension only.
V2_ALLOWED_IMPLEMENTATIONS = frozenset(v2_implementations())

# Credential types per adapter contract.
_CREDENTIAL_TYPES_NON_OCI = frozenset({"none", "basic_env", "bearer_env"})
_OCI_REGISTRY_CREDENTIAL_TYPES = frozenset({"none", "basic_env", "bearer_env"})
_REALM_CREDENTIAL_TYPES = frozenset({"none", "basic_env"})

# ---------------------------------------------------------------------------
# v2 Tier 2 completion surface (frozen D2 vocabulary + operation settings)
# ---------------------------------------------------------------------------

# The frozen closed set of Tier 2 completion Operation types that may be listed
# in a configuration v2 ``operations.allowed_operation_types`` block.  Any other
# type (including the selector-controlled ``sync-repository-selection`` and the
# excluded legacy image types) is an unknown type and fails closed.
V2_OPERATION_TYPES = frozenset({
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-upstream",
    "complete-artifact-evidence-batch",
    "verify-evidence",
})
_V2_MAX_ALLOWED_OPERATION_TYPES = len(V2_OPERATION_TYPES)
# Types backed by the server-fixed Trivy endpoint (frozen implementation
# contract): listing any of them requires ``operations.tool.trivy_server_url``.
V2_TRIVY_BACKED_OPERATION_TYPES = frozenset({"scan-artifact-vulnerabilities"})
_V2_VERIFIER_BACKED_OPERATION_TYPES = frozenset({"verify-evidence"})

_MAX_COMPLETION_BASE_URL_LENGTH = 2048
_SIGNER_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})

# Secret-like value shapes that must never be embedded in the operations
# block; the document carries selector names and non-secret structure only.
_SECRET_VALUE_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "glpat-", "sk-",
    "xoxb-", "xoxp-", "AKIA", "ASIA", "-----BEGIN",
)
_SECRET_VALUE_JWT_RE = re.compile(
    r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_SECRET_KEY_MARKERS = (
    "password", "secret", "token", "credential", "authorization", "cookie",
    "apikey", "api_key",
)


class ConfigV2Error(ValueError):
    """A configuration v2 validation failure (stable, sanitized message)."""


def _sanitized(exc: BaseException) -> ConfigV2Error:
    """Wrap an internal validation error as a stable ConfigV2Error without
    leaking arbitrary values (only the stable code is surfaced)."""
    return ConfigV2Error("config_v2_invalid")


def _require_str(value: Any, field: str, *, max_length: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigV2Error(f"config_v2.{field} must be a string")
    if not allow_empty and not value:
        raise ConfigV2Error(f"config_v2.{field} must not be empty")
    if len(value) > max_length:
        raise ConfigV2Error(f"config_v2.{field} exceeds maximum length")
    if any(ord(ch) < 0x20 for ch in value):
        raise ConfigV2Error(f"config_v2.{field} contains control characters")
    return value


def _require_int(
    value: Any, field: str, *, lo: int, hi: int, allow_bool: bool = False,
) -> int:
    if not allow_bool and isinstance(value, bool):
        raise ConfigV2Error(f"config_v2.{field} must be an integer")
    if not isinstance(value, int):
        raise ConfigV2Error(f"config_v2.{field} must be an integer")
    if not (lo <= value <= hi):
        raise ConfigV2Error(f"config_v2.{field} out of range")
    return value


def _require_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigV2Error(f"config_v2.{field} must be a boolean")
    return value


def _require_list(value: Any, field: str, *, max_len: int) -> list:
    if not isinstance(value, list):
        raise ConfigV2Error(f"config_v2.{field} must be a list")
    if len(value) > max_len:
        raise ConfigV2Error(f"config_v2.{field} exceeds maximum count")
    return value


def _require_env_name(value: Any, field: str) -> str:
    text = _require_str(value, field, max_length=256)
    if not _ENV_NAME_RE.match(text):
        raise ConfigV2Error(f"config_v2.{field} is not a canonical env-var name")
    return text


def _require_sha256_digest(value: Any, field: str) -> str:
    text = _require_str(value, field, max_length=80)
    if not _SHA256_PREFIXED_RE.match(text):
        raise ConfigV2Error(
            f"config_v2.{field} must be a full 'sha256:<64 lowercase hex>' digest"
        )
    return text


def _require_origin(value: Any, field: str) -> str:
    text = _require_str(value, field, max_length=253)
    try:
        return exact_origin(text)
    except AdapterContractError:
        raise ConfigV2Error(f"config_v2.{field} is not an exact origin")


def _require_segment(value: Any, field: str) -> str:
    text = _require_str(value, field, max_length=256)
    if not _SEGMENT_RE.match(text):
        raise ConfigV2Error(
            f"config_v2.{field} must be a lowercase [a-z0-9][a-z0-9._-] segment"
        )
    if any(part in ("", ".", "..") for part in text.split(".")):
        raise ConfigV2Error(f"config_v2.{field} contains an empty or dot segment")
    return text


def _require_owner_repository(owner: Any, repository: Any, field: str) -> tuple[str, str]:
    o = _require_str(owner, f"{field}.owner", max_length=_MAX_OWNER_LENGTH)
    r = _require_str(
        repository, f"{field}.repository", max_length=_MAX_REPOSITORY_LENGTH,
    )
    if not _IDENTIFIER_RE.match(o) or not _IDENTIFIER_RE.match(r):
        raise ConfigV2Error(f"config_v2.{field} owner/repository has invalid characters")
    if "/" in r:
        raise ConfigV2Error(f"config_v2.{field}.repository must not contain '/'")
    return o, r


def _require_tag(value: Any, field: str) -> str:
    text = _require_str(value, field, max_length=_MAX_TAG_LENGTH)
    if not _TAG_RE.match(text):
        raise ConfigV2Error(f"config_v2.{field} is not a valid tag allowlist entry")
    return text


def _validate_no_unknown_keys(
    obj: dict[str, Any], known: Iterable[str], field: str,
) -> None:
    known_set = frozenset(known)
    for key in obj:
        if key not in known_set:
            raise ConfigV2Error(f"config_v2.{field} contains unknown key '{key}'")


def _require_https_exact_origin(value: Any, field: str) -> str:
    """Require an exact HTTPS origin with no userinfo/path/query/fragment."""
    text = _require_str(value, field, max_length=253)
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        raise ConfigV2Error(f"config_v2.{field} has an invalid host or port")
    if parsed.scheme != "https":
        raise ConfigV2Error(f"config_v2.{field} must use https")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigV2Error(f"config_v2.{field} must not contain userinfo")
    if not parsed.hostname:
        raise ConfigV2Error(f"config_v2.{field} must include a hostname")
    if parsed.path not in ("", "/"):
        raise ConfigV2Error(f"config_v2.{field} must not contain a path")
    if parsed.query or parsed.fragment:
        raise ConfigV2Error(f"config_v2.{field} must not contain query or fragment")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigV2Error(f"config_v2.{field} port out of range")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    origin = f"https://{host}"
    if port is not None:
        origin += f":{port}"
    return origin


def _require_completion_base_url(value: Any, field: str) -> str:
    """Validate and canonicalise a server-fixed completion service base URL.

    The frozen endpoint rule (design I10): ``scheme://host[:port][/path]``
    with HTTPS required and plaintext HTTP allowed only for a literal loopback
    host (``127.0.0.1`` / ``::1``).  A fixed service path prefix is allowed and
    canonicalised; userinfo, query, fragment, percent-encoding, backslashes,
    control characters, empty/dot path segments and out-of-range ports fail
    closed.  The canonical result re-parses to the same host and path.
    """
    text = _require_str(value, field, max_length=_MAX_COMPLETION_BASE_URL_LENGTH)
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        raise ConfigV2Error(f"config_v2.{field} has an invalid host or port")
    scheme = parsed.scheme
    if scheme not in ("https", "http"):
        raise ConfigV2Error(
            f"config_v2.{field} must use https (plaintext http only for loopback)"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ConfigV2Error(f"config_v2.{field} must not contain userinfo")
    if not parsed.hostname:
        raise ConfigV2Error(f"config_v2.{field} must include a hostname")
    if parsed.query or parsed.fragment:
        raise ConfigV2Error(f"config_v2.{field} must not contain query or fragment")
    if "%" in text or "\\" in text:
        raise ConfigV2Error(
            f"config_v2.{field} must not contain encoded or backslash path segments"
        )
    if port is not None and not (1 <= port <= 65535):
        raise ConfigV2Error(f"config_v2.{field} port out of range")
    host = parsed.hostname.lower()
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise ConfigV2Error(
            f"config_v2.{field} plaintext http is only allowed for a literal "
            "loopback host"
        )
    path = parsed.path
    if path in ("", "/"):
        normalized_path = ""
    else:
        if not path.startswith("/"):
            raise ConfigV2Error(f"config_v2.{field} path must be absolute")
        segments = path.split("/")[1:]
        if segments and segments[-1] == "":
            segments = segments[:-1]
        if any(seg in ("", ".", "..") for seg in segments):
            raise ConfigV2Error(
                f"config_v2.{field} path contains empty or dot segments"
            )
        normalized_path = "/" + "/".join(segments)
    bracketed = f"[{host}]" if ":" in host else host
    netloc = bracketed
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        netloc += f":{port}"
    canonical = f"{scheme}://{netloc}{normalized_path}"
    try:
        reparsed = urlsplit(canonical)
    except ValueError:
        raise ConfigV2Error(f"config_v2.{field} could not be canonicalized")
    if reparsed.hostname != parsed.hostname or reparsed.path != normalized_path:
        raise ConfigV2Error(f"config_v2.{field} could not be canonicalized")
    return canonical


def _reject_secret_like_operations(raw: Any, field: str) -> None:
    """Reject secret-shaped keys/values inside the ``operations`` block.

    The frozen schema already rejects unknown keys, so this is a defence in
    depth for a known field carrying a token-shaped value.  Error messages stay
    bounded and never echo the raw value.
    """
    if isinstance(raw, dict):
        for key, value in raw.items():
            lowered = key.lower() if isinstance(key, str) else ""
            if any(marker in lowered for marker in _SECRET_KEY_MARKERS):
                raise ConfigV2Error(
                    f"config_v2.{field} must not contain secret-like keys"
                )
            _reject_secret_like_operations(value, f"{field}.{key}")
        return
    if isinstance(raw, list):
        for item in raw:
            _reject_secret_like_operations(item, field)
        return
    if isinstance(raw, str):
        if raw.startswith(_SECRET_VALUE_PREFIXES) or _SECRET_VALUE_JWT_RE.match(raw):
            raise ConfigV2Error(
                f"config_v2.{field} must not contain a secret-like value"
            )


# ---------------------------------------------------------------------------
# Immutable parsed structures
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class CredentialConfig:
    """One non-sensitive credential selector (never a secret value)."""

    type: str
    token_env: str | None = None
    username_env: str | None = None
    password_env: str | None = None

    @property
    def env_selectors(self) -> tuple[str, ...]:
        return tuple(
            s for s in (self.token_env, self.username_env, self.password_env)
            if s is not None
        )


@dataclass(slots=True, frozen=True)
class RealmConfig:
    """One exact canonical token-realm entry (P2 §6.2)."""

    realm_url: str
    service: str
    credential: CredentialConfig


@dataclass(slots=True, frozen=True)
class AdapterV2:
    id: str
    implementation: str
    kind: str  # "gitea" | "github" | "oci" | "harbor"
    api_origin: str | None
    ui_origin: str | None
    registry_origin: str | None
    allow_http: bool
    credential: CredentialConfig | None
    registry_credential: CredentialConfig | None
    token_realms: tuple[RealmConfig, ...]
    attestation_bundle_origins: tuple[str, ...]


@dataclass(slots=True, frozen=True)
class ApplicationV2:
    slug: str
    display_name: str


@dataclass(slots=True, frozen=True)
class SourceRepositoryLocator:
    owner: str
    repository: str


@dataclass(slots=True, frozen=True)
class OciRepositoryLocator:
    repository: str
    tags: tuple[str, ...]
    digests: tuple[str, ...]
    include_index_children: bool
    max_index_children: int
    follow_repository_tags: bool = False


@dataclass(slots=True, frozen=True)
class EvidenceSourceRef:
    adapter: str
    source_target: str | None


@dataclass(slots=True, frozen=True)
class VerificationBindingRef:
    source: EvidenceSourceRef
    policy: str


@dataclass(slots=True, frozen=True)
class TargetV2:
    key: str
    kind: str
    application: str
    adapter: str
    source_locator: SourceRepositoryLocator | None
    oci_locator: OciRepositoryLocator | None
    evidence_sources: tuple[EvidenceSourceRef, ...]
    verification_bindings: tuple[VerificationBindingRef, ...]


@dataclass(slots=True, frozen=True)
class PolicyV2:
    id: str
    kind: str
    oidc_issuer: str
    repository: str
    trusted_root_digest: str
    signer_workflow: str
    source_ref: str | None
    predicate_type: str
    canonical_digest: str


@dataclass(slots=True, frozen=True)
class RuntimeV2:
    data_dir: str
    listen_host: str
    listen_port: int


@dataclass(slots=True, frozen=True)
class LimitsV2:
    request_timeout_seconds: int
    max_response_bytes: int
    max_pages: int
    page_size: int
    max_attempts: int


@dataclass(slots=True, frozen=True)
class ToolSettingsV2:
    trivy_server_url: str | None
    timeout_seconds: int
    output_max_bytes: int


@dataclass(slots=True, frozen=True)
class VerifierSettingsV2:
    verifier_url: str | None
    timeout_seconds: int
    expected_precise_policy_digest: str | None = None
    expected_signer_id: str | None = None
    expected_public_key_sha256: str | None = None
    expected_trust_anchor_digest: str | None = None


@dataclass(slots=True, frozen=True)
class SigningSettingsV2:
    enabled: bool
    signer_id: str
    signer_url: str | None
    timeout_seconds: int
    max_request_bytes: int
    max_response_bytes: int
    require_verified_before_signing: bool


@dataclass(slots=True, frozen=True)
class ArtifactEvidenceBatchSettingsV2:
    enabled: bool
    max_active_child_operations: int


@dataclass(slots=True, frozen=True)
class OperationsV2:
    """Validated, immutable v2 completion switch/settings block.

    Non-secret structure only: endpoint base URLs and selectors, never a
    secret value.  A missing ``operations`` block is the all-off default.
    """

    allowed_operation_types: tuple[str, ...]
    allow_tool_operations: bool
    tool: ToolSettingsV2
    verifier: VerifierSettingsV2
    signing: SigningSettingsV2
    artifact_evidence_batches: ArtifactEvidenceBatchSettingsV2
    # Registry-level (user-declared) trusted upstream declarations.  Entries
    # carry the normalized internal shape (including the internal
    # ``token_realm_origin`` key) on the read-only/Worker facades; the raw
    # config spelling is validated and renamed by the shared pure validator.
    trusted_upstreams: tuple[dict[str, Any], ...] = ()

    @property
    def declares_completion(self) -> bool:
        """Whether the document declares at least one completion surface."""
        return bool(
            self.allowed_operation_types
            or self.allow_tool_operations
            or self.signing.enabled
            or self.artifact_evidence_batches.enabled
        )


def disabled_operations_v2() -> OperationsV2:
    """The frozen all-off default (missing/empty ``operations``)."""
    return OperationsV2(
        allowed_operation_types=(),
        allow_tool_operations=False,
        tool=ToolSettingsV2(
            trivy_server_url=None, timeout_seconds=900,
            output_max_bytes=16_777_216,
        ),
        verifier=VerifierSettingsV2(verifier_url=None, timeout_seconds=30),
        signing=SigningSettingsV2(
            enabled=False, signer_id="", signer_url=None, timeout_seconds=180,
            max_request_bytes=2_097_152, max_response_bytes=65_536,
            require_verified_before_signing=True,
        ),
        artifact_evidence_batches=ArtifactEvidenceBatchSettingsV2(
            enabled=False, max_active_child_operations=10,
        ),
    )



@dataclass(slots=True, frozen=True)
class ValidatedConfigDocument:
    """Immutable, fully-validated and canonicalised configuration v2.

    Contains selector names only — never secret values.  The derived
    cross-reference indexes are exposed through immutable mapping proxies, so
    a caller can never mutate the authoritative document structure.
    """

    config_version: int
    runtime: RuntimeV2
    limits: LimitsV2
    adapters: tuple[AdapterV2, ...]
    applications: tuple[ApplicationV2, ...]
    targets: tuple[TargetV2, ...]
    policies: tuple[PolicyV2, ...]
    # v2 Tier 2 completion switch/settings block (all-off when absent).
    operations: OperationsV2 = field(default_factory=disabled_operations_v2)
    # Optional Verifier call-token selector (discovery role projection).
    verifier_token_env: str | None = None
    # Bounded, non-secret compatibility warnings (e.g. deprecated
    # ``applications[]`` accepted but never seeded).
    config_warnings: tuple[str, ...] = ()
    # Cross-reference indexes (immutable mapping proxies).
    adapter_by_id: dict = field(default_factory=dict)
    application_by_slug: dict = field(default_factory=dict)
    policy_by_id: dict = field(default_factory=dict)
    target_by_key: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Rebuild derived indexes deterministically from the validated tuples
        # and freeze them with an immutable mapping proxy so callers can never
        # mutate the authoritative structure.
        object.__setattr__(
            self, "adapter_by_id",
            MappingProxyType({a.id: a for a in self.adapters}),
        )
        object.__setattr__(
            self, "application_by_slug",
            MappingProxyType({a.slug: a for a in self.applications}),
        )
        object.__setattr__(
            self, "policy_by_id",
            MappingProxyType({p.id: p for p in self.policies}),
        )
        object.__setattr__(
            self, "target_by_key",
            MappingProxyType({t.key: t for t in self.targets}),
        )

    def __repr__(self) -> str:
        # Never include any credential selector value (there are none), and
        # keep the repr bounded.
        return (
            f"ValidatedConfigDocument(config_version={self.config_version}, "
            f"adapters={len(self.adapters)}, targets={len(self.targets)}, "
            f"policies={len(self.policies)})"
        )


# ---------------------------------------------------------------------------
# Credential / realm parsing
# ---------------------------------------------------------------------------


def _parse_credential(
    value: Any,
    field: str,
    allowed_types: frozenset[str],
    *,
    required: bool = False,
) -> CredentialConfig | None:
    if value is None:
        if required:
            raise ConfigV2Error(
                f"config_v2.{field} is required — explicit 'type': 'none' "
                "must be written for anonymous; a missing credential is never "
                "inferred"
            )
        return None
    if not isinstance(value, dict):
        raise ConfigV2Error(f"config_v2.{field} must be an object")
    _validate_no_unknown_keys(
        value, ("type", "token_env", "username_env", "password_env"), field,
    )
    cred_type = value.get("type")
    if not isinstance(cred_type, str) or cred_type not in allowed_types:
        raise ConfigV2Error(f"config_v2.{field}.type is invalid")
    token_env = value.get("token_env")
    username_env = value.get("username_env")
    password_env = value.get("password_env")
    if cred_type == "none":
        if token_env is not None or username_env is not None or password_env is not None:
            raise ConfigV2Error(
                f"config_v2.{field} type=none must not carry selectors"
            )
        return CredentialConfig(type="none")
    if cred_type == "bearer_env":
        if username_env is not None or password_env is not None:
            raise ConfigV2Error(
                f"config_v2.{field} bearer_env must not carry user/password selectors"
            )
        if token_env is None:
            raise ConfigV2Error(f"config_v2.{field} bearer_env requires token_env")
        return CredentialConfig(
            type="bearer_env",
            token_env=_require_env_name(token_env, f"{field}.token_env"),
        )
    if cred_type == "basic_env":
        if token_env is not None:
            raise ConfigV2Error(
                f"config_v2.{field} basic_env must not carry a token selector"
            )
        if username_env is None or password_env is None:
            raise ConfigV2Error(
                f"config_v2.{field} basic_env requires username_env and password_env"
            )
        return CredentialConfig(
            type="basic_env",
            username_env=_require_env_name(username_env, f"{field}.username_env"),
            password_env=_require_env_name(password_env, f"{field}.password_env"),
        )
    raise ConfigV2Error(f"config_v2.{field}.type is invalid")


def _canonical_realm_url(value: Any, field: str) -> str:
    """Canonical exact HTTPS endpoint with path (P2 §6.2).

    Scheme/host lowercased, IDNA host kept as configured, default :443 port
    omitted, non-default port kept, path kept verbatim.  No userinfo/query/
    fragment, percent-encoding, dot segments, duplicate slashes or trailing
    slash equivalence rules.
    """
    text = _require_str(value, field, max_length=_MAX_REALM_URL_LENGTH)
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        raise ConfigV2Error(f"config_v2.{field} has an invalid host or port")
    if parsed.scheme != "https":
        raise ConfigV2Error(f"config_v2.{field} must use https")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigV2Error(f"config_v2.{field} must not contain userinfo")
    if not parsed.hostname:
        raise ConfigV2Error(f"config_v2.{field} must include a hostname")
    if parsed.query or parsed.fragment:
        raise ConfigV2Error(f"config_v2.{field} must not contain query or fragment")
    if "%" in text:
        raise ConfigV2Error(f"config_v2.{field} must not contain percent-encoding")
    if "//" in parsed.path or "/./" in parsed.path or "/../" in parsed.path:
        raise ConfigV2Error(
            f"config_v2.{field} must not contain dot/duplicate segments"
        )
    if port is not None and not (1 <= port <= 65535):
        raise ConfigV2Error(f"config_v2.{field} port out of range")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    url = f"https://{host}"
    if port is not None and port != 443:
        url += f":{port}"
    url += parsed.path
    return url


def _parse_realms(value: Any, field: str) -> tuple[RealmConfig, ...]:
    realms_raw = _require_list(
        value, field, max_len=_MAX_TOKEN_REALMS_PER_ADAPTER,
    )
    realms: list[RealmConfig] = []
    seen: set[tuple[str, str]] = set()
    for i, raw in enumerate(realms_raw):
        if not isinstance(raw, dict):
            raise ConfigV2Error(f"config_v2.{field}.{i} must be an object")
        _validate_no_unknown_keys(
            raw, ("realm_url", "service", "credential"), f"{field}.{i}",
        )
        realm_url = _canonical_realm_url(raw.get("realm_url"), f"{field}.{i}.realm_url")
        service = _require_str(
            raw.get("service"), f"{field}.{i}.service", max_length=_MAX_SERVICE_LENGTH,
        )
        credential = _parse_credential(
            raw.get("credential", {"type": "none"}), f"{field}.{i}.credential",
            _REALM_CREDENTIAL_TYPES,
        )
        if credential is None:
            raise ConfigV2Error(f"config_v2.{field}.{i}.credential is required")
        key = (realm_url, service)
        if key in seen:
            raise ConfigV2Error(
                f"config_v2.{field} contains a duplicate canonical realm entry"
            )
        seen.add(key)
        realms.append(RealmConfig(
            realm_url=realm_url, service=service, credential=credential,
        ))
    return tuple(realms)


# ---------------------------------------------------------------------------
# Adapter / Application / Target / Policy parsing
# ---------------------------------------------------------------------------


def _parse_adapter(raw: Any) -> AdapterV2:
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2.adapters entry must be an object")
    _validate_no_unknown_keys(
        raw,
        (
            "id", "implementation", "api_origin", "ui_origin", "registry_origin",
            "allow_http", "credential", "registry_credential", "token_realms",
        ),
        "adapters[]",
    )
    adapter_id = _require_identifier(raw.get("id"), "adapters[].id")
    try:
        validate_adapter_id(adapter_id)
    except AdapterContractError:
        raise ConfigV2Error("config_v2.adapters[].id is invalid")
    implementation = _require_str(
        raw.get("implementation"), "adapters[].implementation", max_length=64,
    )
    try:
        validate_v2_implementation(implementation)
    except AdapterContractError:
        raise ConfigV2Error(
            "config_v2.adapters[].implementation is not an allowed built-in "
            "selector"
        )

    if implementation == "builtin.github.v1":
        api_origin = _require_https_exact_origin(
            raw.get("api_origin"), "adapters[].api_origin",
        )
        if api_origin not in GITHUB_ALLOWED_API_ORIGINS:
            raise ConfigV2Error(
                "config_v2.adapters[].api_origin is not the official GitHub "
                "API origin"
            )
        ui_origin = _require_https_exact_origin(
            raw.get("ui_origin"), "adapters[].ui_origin",
        )
        if ui_origin not in GITHUB_ALLOWED_UI_ORIGINS:
            raise ConfigV2Error(
                "config_v2.adapters[].ui_origin is not the official GitHub "
                "UI origin"
            )
        credential = _parse_credential(
            raw.get("credential"), "adapters[].credential", _CREDENTIAL_TYPES_NON_OCI,
            required=True,
        )
        if raw.get("registry_origin") is not None or raw.get("registry_credential") is not None \
                or raw.get("token_realms") is not None or raw.get("allow_http") is not None:
            raise ConfigV2Error(
                "config_v2.adapters[] github must not carry registry/OCI fields"
            )
        return AdapterV2(
            id=adapter_id, implementation=implementation, kind="github",
            api_origin=api_origin, ui_origin=ui_origin, registry_origin=None,
            allow_http=False, credential=credential, registry_credential=None,
            token_realms=(), attestation_bundle_origins=(),
        )

    if implementation == "builtin.gitea.v1":
        api_origin = _require_origin(raw.get("api_origin"), "adapters[].api_origin")
        ui_origin = _require_origin(raw.get("ui_origin"), "adapters[].ui_origin")
        credential = _parse_credential(
            raw.get("credential"), "adapters[].credential", _CREDENTIAL_TYPES_NON_OCI,
            required=True,
        )
        for key in ("registry_origin", "registry_credential", "token_realms",
                    "allow_http", "attestation_bundle_origins"):
            if raw.get(key) is not None:
                raise ConfigV2Error(f"config_v2.adapters[] gitea must not carry '{key}'")
        return AdapterV2(
            id=adapter_id, implementation=implementation, kind="gitea",
            api_origin=api_origin, ui_origin=ui_origin, registry_origin=None,
            allow_http=False, credential=credential, registry_credential=None,
            token_realms=(), attestation_bundle_origins=(),
        )

    if implementation in ("builtin.oci-distribution.v1", "builtin.harbor.v1"):
        registry_origin_raw = raw.get("registry_origin")
        if not isinstance(registry_origin_raw, str):
            raise ConfigV2Error("config_v2.adapters[].registry_origin is required")
        allow_http = _require_bool(raw.get("allow_http", False), "adapters[].allow_http")
        if registry_origin_raw.startswith("http://") and not allow_http:
            raise ConfigV2Error(
                "config_v2.adapters[] http registry requires allow_http=true"
            )
        registry_origin = _require_origin(registry_origin_raw, "adapters[].registry_origin")
        registry_credential = _parse_credential(
            raw.get("registry_credential"), "adapters[].registry_credential",
            _OCI_REGISTRY_CREDENTIAL_TYPES,
            required=True,
        )
        token_realms = _parse_realms(raw.get("token_realms", []), "adapters[].token_realms")
        for key in ("api_origin", "ui_origin", "attestation_bundle_origins"):
            if raw.get(key) is not None:
                raise ConfigV2Error(f"config_v2.adapters[] oci must not carry '{key}'")
        kind = "harbor" if implementation == "builtin.harbor.v1" else "oci"
        return AdapterV2(
            id=adapter_id, implementation=implementation, kind=kind,
            api_origin=None, ui_origin=None, registry_origin=registry_origin,
            allow_http=allow_http, credential=None,
            registry_credential=registry_credential,
            token_realms=token_realms, attestation_bundle_origins=(),
        )

    raise ConfigV2Error("config_v2.adapters[].implementation is invalid")


def _require_identifier(value: Any, field: str) -> str:
    text = _require_str(value, field, max_length=128)
    if not _IDENTIFIER_RE.match(text):
        raise ConfigV2Error(f"config_v2.{field} has invalid characters")
    return text


def _parse_application(raw: Any) -> ApplicationV2:
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2.applications entry must be an object")
    _validate_no_unknown_keys(raw, ("slug", "display_name"), "applications[]")
    try:
        slug = normalize_application_key(raw.get("slug"))
    except ApplicationIdentityError as exc:
        raise ConfigV2Error(
            f"config_v2.applications[].slug {exc.code}") from None
    try:
        explicit_display_name = normalize_display_name(
            raw.get("display_name"))
    except ApplicationIdentityError as exc:
        raise ConfigV2Error(
            f"config_v2.applications[].display_name {exc.code}") from None
    display_name = explicit_display_name or slug
    return ApplicationV2(slug=slug, display_name=display_name)


def _parse_locator(raw: Any, field: str) -> tuple[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigV2Error(f"config_v2.{field}.locator must be an object")
    keys = set(raw)
    if "owner" in keys:
        _validate_no_unknown_keys(
            raw, ("owner", "repository"), f"{field}.locator",
        )
        owner, repository = _require_owner_repository(
            raw.get("owner"), raw.get("repository"), f"{field}.locator",
        )
        return "source_repository", SourceRepositoryLocator(owner=owner, repository=repository)
    # OCI repository locator.
    _validate_no_unknown_keys(
        raw,
        (
            "repository", "tags", "digests", "include_index_children",
            "max_index_children", "follow_repository_tags",
        ),
        f"{field}.locator",
    )
    repo_path = _require_str(
        raw.get("repository"), f"{field}.locator.repository",
        max_length=512,
    )
    segments = repo_path.split("/")
    if not (1 <= len(segments) <= _MAX_LOCATOR_SEGMENTS):
        raise ConfigV2Error(f"config_v2.{field}.locator.repository has invalid segments")
    for seg in segments:
        _require_segment(seg, f"{field}.locator.repository")
    tags_raw = _require_list(raw.get("tags", []), f"{field}.locator.tags",
                             max_len=_MAX_TAGS_PER_TARGET)
    digests_raw = _require_list(raw.get("digests", []), f"{field}.locator.digests",
                                max_len=_MAX_DIGESTS_PER_TARGET)
    tags = tuple(_require_tag(t, f"{field}.locator.tags[]") for t in tags_raw)
    digests = tuple(_require_sha256_digest(d, f"{field}.locator.digests[]")
                    for d in digests_raw)
    if len(set(tags)) != len(tags):
        raise ConfigV2Error(f"config_v2.{field}.locator.tags contains duplicates")
    if len(set(digests)) != len(digests):
        raise ConfigV2Error(f"config_v2.{field}.locator.digests contains duplicates")
    include_index_children = _require_bool(
        raw.get("include_index_children", True), f"{field}.locator.include_index_children",
    )
    max_index_children = _require_int(
        raw.get("max_index_children", 16), f"{field}.locator.max_index_children",
        lo=1, hi=64,
    )
    follow_repository_tags = _require_bool(
        raw.get("follow_repository_tags", False),
        f"{field}.locator.follow_repository_tags",
    )
    if follow_repository_tags and (tags or digests):
        raise ConfigV2Error(
            f"config_v2.{field}.locator: follow_repository_tags requires "
            "empty tags and digests"
        )
    return "oci_repository", OciRepositoryLocator(
        repository=repo_path, tags=tags, digests=digests,
        include_index_children=include_index_children,
        max_index_children=max_index_children,
        follow_repository_tags=follow_repository_tags,
    )


def _parse_evidence_source(raw: Any, field: str) -> EvidenceSourceRef:
    if not isinstance(raw, dict):
        raise ConfigV2Error(f"config_v2.{field} must be an object")
    _validate_no_unknown_keys(raw, ("adapter", "source_target"), field)
    adapter = _require_identifier(raw.get("adapter"), f"{field}.adapter")
    source_target = raw.get("source_target")
    if source_target is not None:
        source_target = _require_str(source_target, f"{field}.source_target", max_length=256)
        try:
            validate_target_key(source_target)
        except AdapterContractError:
            raise ConfigV2Error(f"config_v2.{field}.source_target is invalid")
    return EvidenceSourceRef(adapter=adapter, source_target=source_target)


def _parse_verification_binding(raw: Any, field: str) -> VerificationBindingRef:
    if not isinstance(raw, dict):
        raise ConfigV2Error(f"config_v2.{field} must be an object")
    _validate_no_unknown_keys(raw, ("source", "policy"), field)
    source_raw = raw.get("source")
    if not isinstance(source_raw, dict):
        raise ConfigV2Error(f"config_v2.{field}.source must be an object")
    _validate_no_unknown_keys(source_raw, ("adapter", "source_target"), f"{field}.source")
    adapter = _require_identifier(source_raw.get("adapter"), f"{field}.source.adapter")
    source_target = source_raw.get("source_target")
    if source_target is not None:
        source_target = _require_str(
            source_target, f"{field}.source.source_target", max_length=256,
        )
        try:
            validate_target_key(source_target)
        except AdapterContractError:
            raise ConfigV2Error(f"config_v2.{field}.source.source_target is invalid")
    policy = _require_identifier(raw.get("policy"), f"{field}.policy")
    return VerificationBindingRef(
        source=EvidenceSourceRef(adapter=adapter, source_target=source_target),
        policy=policy,
    )


def _parse_target(raw: Any, *, applications: frozenset[str]) -> TargetV2:
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2.targets entry must be an object")
    _validate_no_unknown_keys(
        raw,
        (
            "key", "kind", "application", "adapter", "locator",
            "evidence_sources", "verification_bindings",
        ),
        "targets[]",
    )
    key = _require_str(raw.get("key"), "targets[].key", max_length=256)
    try:
        validate_target_key(key)
    except AdapterContractError:
        raise ConfigV2Error("config_v2.targets[].key is invalid")
    kind = _require_str(raw.get("kind"), "targets[].kind", max_length=64)
    if kind not in ("source_repository", "oci_repository"):
        raise ConfigV2Error("config_v2.targets[].kind is invalid")
    try:
        application = normalize_application_reference(raw.get("application"))
    except ApplicationIdentityError as exc:
        raise ConfigV2Error(
            f"config_v2.targets[].application {exc.code}") from None
    adapter = _require_identifier(raw.get("adapter"), "targets[].adapter")

    locator_kind, locator = _parse_locator(raw.get("locator"), "targets[]")
    if kind == "source_repository" and locator_kind != "source_repository":
        raise ConfigV2Error(
            "config_v2.targets[] kind=source_repository requires owner/repository locator"
        )
    if kind == "oci_repository" and locator_kind != "oci_repository":
        raise ConfigV2Error(
            "config_v2.targets[] kind=oci_repository requires an OCI repository locator"
        )

    sources_raw = _require_list(
        raw.get("evidence_sources", []), "targets[].evidence_sources",
        max_len=_MAX_EVIDENCE_SOURCES_PER_TARGET,
    )
    evidence_sources = tuple(
        _parse_evidence_source(s, "targets[].evidence_sources[]") for s in sources_raw
    )

    bindings_raw = _require_list(
        raw.get("verification_bindings", []), "targets[].verification_bindings",
        max_len=_MAX_VERIFICATION_BINDINGS_PER_TARGET,
    )
    verification_bindings = tuple(
        _parse_verification_binding(b, "targets[].verification_bindings[]")
        for b in bindings_raw
    )

    return TargetV2(
        key=key, kind=kind, application=application, adapter=adapter,
        source_locator=locator if locator_kind == "source_repository" else None,
        oci_locator=locator if locator_kind == "oci_repository" else None,
        evidence_sources=evidence_sources,
        verification_bindings=verification_bindings,
    )


_POLICY_KNOWN_KEYS = frozenset({
    "id", "kind", "oidc_issuer", "repository", "trusted_root_digest",
    "signer_workflow", "source_ref", "predicate_type",
})
_POLICY_KINDS = frozenset({"sigstore-bundle-fixed-policy"})
# GitHub Actions OIDC issuer (P2 §8.4) — the only accepted issuer.
_ACTIONS_OIDC_ISSUER = "https://token.actions.githubusercontent.com"


def _parse_policy(raw: Any) -> PolicyV2:
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2.verification_policies entry must be an object")
    _validate_no_unknown_keys(raw, _POLICY_KNOWN_KEYS, "verification_policies[]")
    policy_id = _require_identifier(raw.get("id"), "verification_policies[].id")
    if len(policy_id) > _MAX_POLICY_ID_LENGTH:
        raise ConfigV2Error("config_v2.verification_policies[].id exceeds maximum length")
    kind = _require_str(raw.get("kind"), "verification_policies[].kind", max_length=64)
    if kind not in _POLICY_KINDS:
        raise ConfigV2Error("config_v2.verification_policies[].kind is invalid")
    oidc_issuer = _require_https_exact_origin(
        raw.get("oidc_issuer"), "verification_policies[].oidc_issuer",
    )
    if oidc_issuer != _ACTIONS_OIDC_ISSUER:
        raise ConfigV2Error(
            "config_v2.verification_policies[].oidc_issuer must be the GitHub "
            "Actions issuer"
        )
    repository = _require_str(
        raw.get("repository"), "verification_policies[].repository", max_length=512,
    )
    if "/" not in repository or repository.startswith("/") or repository.endswith("/"):
        raise ConfigV2Error(
            "config_v2.verification_policies[].repository must be 'owner/name'"
        )
    owner, name = repository.rsplit("/", 1)
    if not _IDENTIFIER_RE.match(owner) or not _IDENTIFIER_RE.match(name):
        raise ConfigV2Error(
            "config_v2.verification_policies[].repository must be "
            "'owner/name' with no wildcards, regex or separators"
        )
    trusted_root_digest = _require_sha256_digest(
        raw.get("trusted_root_digest"), "verification_policies[].trusted_root_digest",
    )
    signer_workflow = _require_str(
        raw.get("signer_workflow"), "verification_policies[].signer_workflow",
        max_length=_MAX_SIGNER_WORKFLOW_LENGTH,
    )
    source_ref = raw.get("source_ref")
    if source_ref is not None:
        source_ref = _require_str(
            source_ref, "verification_policies[].source_ref", max_length=256,
        )
        if not source_ref.startswith("refs/"):
            raise ConfigV2Error(
                "config_v2.verification_policies[].source_ref must start with 'refs/'"
            )
    predicate_type = _require_str(
        raw.get("predicate_type"), "verification_policies[].predicate_type",
        max_length=512,
    )
    if "://" not in predicate_type:
        raise ConfigV2Error(
            "config_v2.verification_policies[].predicate_type must be a URL"
        )
    canonical_digest = _policy_canonical_digest(
        oidc_issuer, repository, trusted_root_digest, signer_workflow,
        source_ref, predicate_type,
    )
    return PolicyV2(
        id=policy_id, kind=kind, oidc_issuer=oidc_issuer,
        repository=repository, trusted_root_digest=trusted_root_digest,
        signer_workflow=signer_workflow, source_ref=source_ref,
        predicate_type=predicate_type, canonical_digest=canonical_digest,
    )


def _policy_canonical_digest(
    oidc_issuer: str,
    repository: str,
    trusted_root_digest: str,
    signer_workflow: str,
    source_ref: str | None,
    predicate_type: str,
) -> str:
    """SHA-256 over the canonicalized fixed-policy facts (P2 §5.3)."""
    import hashlib
    parts = [
        "policy-v1",
        oidc_issuer,
        repository,
        trusted_root_digest,
        signer_workflow,
        source_ref or "",
        predicate_type,
    ]
    return f"sha256:{hashlib.sha256('||'.join(parts).encode('utf-8')).hexdigest()}"


# ---------------------------------------------------------------------------
# Cross-reference validation + document build
# ---------------------------------------------------------------------------


def _cross_reference(
    adapters: tuple[AdapterV2, ...],
    applications: tuple[ApplicationV2, ...],
    targets: tuple[TargetV2, ...],
    policies: tuple[PolicyV2, ...],
) -> None:
    adapter_ids = {a.id for a in adapters}
    app_slugs = {a.slug for a in applications}
    policy_ids = {p.id for p in policies}

    if len(adapter_ids) != len(adapters):
        raise ConfigV2Error("config_v2.adapters contains duplicate ids")
    if len(app_slugs) != len(applications):
        raise ConfigV2Error("config_v2.applications contains duplicate slugs")
    if len(policy_ids) != len(policies):
        raise ConfigV2Error("config_v2.verification_policies contains duplicate ids")

    target_keys: set[str] = set()
    for target in targets:
        if target.key in target_keys:
            raise ConfigV2Error("config_v2.targets contains duplicate keys")
        target_keys.add(target.key)
        if target.adapter not in adapter_ids:
            raise ConfigV2Error(
                f"config_v2.targets[{target.key}] references an unknown adapter"
            )
        adapter = next(a for a in adapters if a.id == target.adapter)

        # verification_bindings are a future-only field: any non-empty
        # collection fails closed (P2-E).  No verification path may be
        # enabled from configuration v2.
        if target.verification_bindings:
            raise ConfigV2Error(
                f"config_v2.targets[{target.key}].verification_bindings must "
                "be empty: verification bindings are not enabled"
            )

        # evidence_sources fail closed (P2-E): the ONLY legal discovery
        # binding is exactly one artifact-routed evidence source owned by the
        # SAME adapter as its OCI target and declaring evidence_source_collect
        # in the unique v2 capability matrix (generic OCI only).
        if len(target.evidence_sources) > 1:
            raise ConfigV2Error(
                f"config_v2.targets[{target.key}] may have at most one "
                "evidence source: multi-source discovery bindings are not "
                "enabled"
            )
        for src in target.evidence_sources:
            if src.adapter not in adapter_ids:
                raise ConfigV2Error(
                    f"config_v2.targets[{target.key}] evidence source "
                    "references an unknown adapter"
                )
            src_adapter = next(a for a in adapters if a.id == src.adapter)
            if src.source_target is not None:
                raise ConfigV2Error(
                    f"config_v2.targets[{target.key}] targeted source bindings "
                    "are not enabled in configuration v2"
                )
            if not v2_declares_capability(
                src_adapter.implementation, Capability.EVIDENCE_SOURCE_COLLECT,
            ):
                raise ConfigV2Error(
                    f"config_v2.targets[{target.key}] evidence source adapter "
                    "does not implement evidence_source_collect"
                )
            if src.adapter != target.adapter:
                raise ConfigV2Error(
                    f"config_v2.targets[{target.key}] evidence source must be "
                    "owned by the same adapter as the target"
                )

    # Adapter cross-references for OCI/Harbor targets: the adapter must be an
    # OCI-capable adapter.
    for target in targets:
        if target.kind == "oci_repository":
            adapter = next(a for a in adapters if a.id == target.adapter)
            if adapter.kind not in ("oci", "harbor"):
                raise ConfigV2Error(
                    f"config_v2.targets[{target.key}] kind=oci_repository requires "
                    "an OCI adapter"
                )
        else:
            adapter = next(a for a in adapters if a.id == target.adapter)
            if adapter.kind not in ("github", "gitea"):
                raise ConfigV2Error(
                    f"config_v2.targets[{target.key}] kind=source_repository "
                    "requires a github/gitea adapter"
                )


def _validate_and_collect_env_selectors(
    adapters: tuple[AdapterV2, ...],
) -> None:
    """Bound the total count of distinct environment selector names and
    validate all are canonical (fail closed on overflow)."""
    selectors: set[str] = set()
    for adapter in adapters:
        for cred in (
            adapter.credential,
            adapter.registry_credential,
        ):
            if cred is not None:
                selectors.update(cred.env_selectors)
        for realm in adapter.token_realms:
            selectors.update(realm.credential.env_selectors)
    if len(selectors) > _MAX_ENV_SELECTORS_TOTAL:
        raise ConfigV2Error(
            "config_v2 total environment selector count exceeds the maximum"
        )


_OPERATIONS_KNOWN_KEYS = frozenset({
    "allowed_operation_types", "allow_tool_operations", "tool", "verifier",
    "signing", "artifact_evidence_batches", "trusted_upstreams",
})
_TOOL_KNOWN_KEYS = frozenset({
    "trivy_server_url", "timeout_seconds", "output_max_bytes",
})
_VERIFIER_SETTINGS_KNOWN_KEYS = frozenset({
    "verifier_url", "timeout_seconds", "expected_precise_policy_digest",
    "expected_signer_id", "expected_public_key_sha256",
    "expected_trust_anchor_digest",
})
_SIGNING_KNOWN_KEYS = frozenset({
    "enabled", "signer_id", "signer_url", "timeout_seconds",
    "max_request_bytes", "max_response_bytes", "require_verified_before_signing",
})
_BATCHES_KNOWN_KEYS = frozenset({
    "enabled", "max_active_child_operations",
})


def _parse_allowed_operation_types(value: Any) -> tuple[str, ...]:
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item in RETIRED_OPERATION_TYPES:
                raise ConfigV2Error(f"{ERR_OPERATION_TYPE_RETIRED}: {item}")
    raw = _require_list(
        value, "operations.allowed_operation_types",
        max_len=_V2_MAX_ALLOWED_OPERATION_TYPES,
    )
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ConfigV2Error(
                "config_v2.operations.allowed_operation_types must be strings"
            )
        if item in RETIRED_OPERATION_TYPES:
            raise ConfigV2Error(f"{ERR_OPERATION_TYPE_RETIRED}: {item}")
        if item not in V2_OPERATION_TYPES:
            raise ConfigV2Error(
                "config_v2.operations.allowed_operation_types contains an "
                "unknown operation type"
            )
        if item in seen:
            raise ConfigV2Error(
                "config_v2.operations.allowed_operation_types contains duplicates"
            )
        seen.add(item)
        out.append(item)
    return tuple(out)


def _parse_tool_settings(value: Any) -> ToolSettingsV2:
    if value is None:
        return ToolSettingsV2(
            trivy_server_url=None, timeout_seconds=900,
            output_max_bytes=16_777_216,
        )
    if not isinstance(value, dict):
        raise ConfigV2Error("config_v2.operations.tool must be an object")
    _validate_no_unknown_keys(value, _TOOL_KNOWN_KEYS, "operations.tool")
    url_raw = value.get("trivy_server_url")
    trivy_server_url = None if url_raw is None else _require_completion_base_url(
        url_raw, "operations.tool.trivy_server_url")
    timeout = _require_int(
        value.get("timeout_seconds", 900), "operations.tool.timeout_seconds",
        lo=10, hi=3600,
    )
    output_max = _require_int(
        value.get("output_max_bytes", 16_777_216),
        "operations.tool.output_max_bytes", lo=4096, hi=134_217_728,
    )
    return ToolSettingsV2(
        trivy_server_url=trivy_server_url, timeout_seconds=timeout,
        output_max_bytes=output_max,
    )


def _parse_verifier_settings(value: Any) -> VerifierSettingsV2:
    if value is None:
        return VerifierSettingsV2(verifier_url=None, timeout_seconds=30)
    if not isinstance(value, dict):
        raise ConfigV2Error("config_v2.operations.verifier must be an object")
    _validate_no_unknown_keys(
        value, _VERIFIER_SETTINGS_KNOWN_KEYS, "operations.verifier")
    url_raw = value.get("verifier_url")
    verifier_url = None if url_raw is None else _require_completion_base_url(
        url_raw, "operations.verifier.verifier_url")
    timeout = _require_int(
        value.get("timeout_seconds", 30), "operations.verifier.timeout_seconds",
        lo=1, hi=300,
    )
    return VerifierSettingsV2(
        verifier_url=verifier_url,
        timeout_seconds=timeout,
        expected_precise_policy_digest=_optional_basis_string(
            value.get("expected_precise_policy_digest"),
            "operations.verifier.expected_precise_policy_digest"),
        expected_signer_id=_optional_basis_string(
            value.get("expected_signer_id"),
            "operations.verifier.expected_signer_id"),
        expected_public_key_sha256=_optional_basis_string(
            value.get("expected_public_key_sha256"),
            "operations.verifier.expected_public_key_sha256"),
        expected_trust_anchor_digest=_optional_basis_string(
            value.get("expected_trust_anchor_digest"),
            "operations.verifier.expected_trust_anchor_digest"),
    )


def _optional_basis_string(value: Any, name: str) -> str | None:
    if value is None:
        return None
    return _require_str(value, name, max_length=256)


def _parse_signing_settings(value: Any) -> SigningSettingsV2:
    if value is None:
        return SigningSettingsV2(
            enabled=False, signer_id="", signer_url=None, timeout_seconds=180,
            max_request_bytes=2_097_152, max_response_bytes=65_536,
            require_verified_before_signing=True,
        )
    if not isinstance(value, dict):
        raise ConfigV2Error("config_v2.operations.signing must be an object")
    _validate_no_unknown_keys(value, _SIGNING_KNOWN_KEYS, "operations.signing")
    enabled = _require_bool(
        value.get("enabled", False), "operations.signing.enabled")
    signer_id = _require_str(
        value.get("signer_id", ""), "operations.signing.signer_id",
        max_length=64, allow_empty=True,
    )
    if signer_id and not _SIGNER_ID_RE.match(signer_id):
        raise ConfigV2Error(
            "config_v2.operations.signing.signer_id must match [A-Za-z0-9._-] "
            "with 1-64 characters"
        )
    url_raw = value.get("signer_url")
    signer_url = None if url_raw is None else _require_completion_base_url(
        url_raw, "operations.signing.signer_url")
    timeout = _require_int(
        value.get("timeout_seconds", 180), "operations.signing.timeout_seconds",
        lo=10, hi=300,
    )
    max_request = _require_int(
        value.get("max_request_bytes", 2_097_152),
        "operations.signing.max_request_bytes", lo=4096, hi=20_971_520,
    )
    max_response = _require_int(
        value.get("max_response_bytes", 65_536),
        "operations.signing.max_response_bytes", lo=1024, hi=1_048_576,
    )
    require_verified = _require_bool(
        value.get("require_verified_before_signing", True),
        "operations.signing.require_verified_before_signing",
    )
    if not require_verified:
        raise ConfigV2Error(
            "config_v2.operations.signing.require_verified_before_signing must "
            "be true"
        )
    return SigningSettingsV2(
        enabled=enabled, signer_id=signer_id, signer_url=signer_url,
        timeout_seconds=timeout, max_request_bytes=max_request,
        max_response_bytes=max_response, require_verified_before_signing=True,
    )


def _parse_batch_settings(value: Any) -> ArtifactEvidenceBatchSettingsV2:
    if value is None:
        return ArtifactEvidenceBatchSettingsV2(
            enabled=False, max_active_child_operations=10)
    if not isinstance(value, dict):
        raise ConfigV2Error(
            "config_v2.operations.artifact_evidence_batches must be an object")
    _validate_no_unknown_keys(
        value, _BATCHES_KNOWN_KEYS,
        "operations.artifact_evidence_batches",
    )
    enabled = _require_bool(
        value.get("enabled", False),
        "operations.artifact_evidence_batches.enabled",
    )
    max_active = _require_int(
        value.get("max_active_child_operations", 10),
        "operations.artifact_evidence_batches.max_active_child_operations",
        lo=1, hi=20,
    )
    return ArtifactEvidenceBatchSettingsV2(
        enabled=enabled, max_active_child_operations=max_active)


def _validate_operations_cross(ops: OperationsV2) -> None:
    types = set(ops.allowed_operation_types)
    if "verify-upstream" in types and not ops.trusted_upstreams:
        raise ConfigV2Error(
            "config_v2.operations: listing 'verify-upstream' requires at "
            "least one operations.trusted_upstreams entry"
        )
    if "attest-crl-observation" in types and not ops.signing.enabled:
        raise ConfigV2Error(
            "config_v2.operations: listing 'attest-crl-observation' requires "
            "operations.signing.enabled=true"
        )
    if ops.signing.enabled:
        if not ops.signing.signer_id:
            raise ConfigV2Error(
                "config_v2.operations.signing.signer_id is required when "
                "signing is enabled"
            )
        if ops.signing.signer_url is None:
            raise ConfigV2Error(
                "config_v2.operations.signing.signer_url is required when "
                "signing is enabled"
            )
    if ops.artifact_evidence_batches.enabled \
            and "complete-artifact-evidence-batch" not in types:
        raise ConfigV2Error(
            "config_v2.operations.artifact_evidence_batches.enabled requires "
            "listing 'complete-artifact-evidence-batch'"
        )
    if "complete-artifact-evidence-batch" in types \
            and not ops.artifact_evidence_batches.enabled:
        raise ConfigV2Error(
            "config_v2.operations: listing 'complete-artifact-evidence-batch' "
            "requires operations.artifact_evidence_batches.enabled=true"
        )
    if types & V2_TRIVY_BACKED_OPERATION_TYPES and ops.tool.trivy_server_url is None:
        raise ConfigV2Error(
            "config_v2.operations.tool.trivy_server_url is required when a "
            "Trivy-backed operation type is listed"
        )
    if types & _V2_VERIFIER_BACKED_OPERATION_TYPES and ops.verifier.verifier_url is None:
        raise ConfigV2Error(
            "config_v2.operations.verifier.verifier_url is required when "
            "'verify-evidence' is listed"
        )
    if "attest-crl-observation" in types:
        if ops.signing.signer_url is None or ops.verifier.verifier_url is None:
            raise ConfigV2Error(
                "config_v2.operations: listing 'attest-crl-observation' "
                "requires operations.signing.signer_url and "
                "operations.verifier.verifier_url"
            )


def _parse_operations(value: Any) -> OperationsV2:
    if value is None:
        return disabled_operations_v2()
    if not isinstance(value, dict):
        raise ConfigV2Error("config_v2.operations must be an object")
    _validate_no_unknown_keys(value, _OPERATIONS_KNOWN_KEYS, "operations")
    _reject_secret_like_operations(value, "operations")
    trusted_upstreams = tuple(validate_trusted_upstreams(
        value.get("trusted_upstreams"),
        allowed_keys=TRUSTED_UPSTREAM_KNOWN_KEYS_V2,
        rename_map={"auth_realm_origin": "token_realm_origin"},
        realm_key="auth_realm_origin",
        allow_fixed=False,
        allow_targets=False,
        harbor_origin=None,
        field_prefix="operations.trusted_upstreams",
        error=lambda message: ConfigV2Error(f"config_v2.{message}"),
    ))
    ops = OperationsV2(
        allowed_operation_types=_parse_allowed_operation_types(
            value.get("allowed_operation_types", [])),
        allow_tool_operations=_require_bool(
            value.get("allow_tool_operations", False),
            "operations.allow_tool_operations",
        ),
        tool=_parse_tool_settings(value.get("tool")),
        verifier=_parse_verifier_settings(value.get("verifier")),
        signing=_parse_signing_settings(value.get("signing")),
        artifact_evidence_batches=_parse_batch_settings(
            value.get("artifact_evidence_batches")),
        trusted_upstreams=trusted_upstreams,
    )
    _validate_operations_cross(ops)
    return ops


def _parse_runtime(raw: Any) -> RuntimeV2:
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2.runtime must be an object")
    _validate_no_unknown_keys(raw, ("data_dir", "listen_host", "listen_port"), "runtime")
    data_dir = _require_str(raw.get("data_dir"), "runtime.data_dir", max_length=1024)
    listen_host = _require_str(
        raw.get("listen_host", "127.0.0.1"), "runtime.listen_host", max_length=253,
    )
    listen_port = _require_int(
        raw.get("listen_port", 8080), "runtime.listen_port", lo=1, hi=65535,
    )
    return RuntimeV2(data_dir=data_dir, listen_host=listen_host, listen_port=listen_port)


def _parse_limits(raw: Any) -> LimitsV2:
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2.limits must be an object")
    _validate_no_unknown_keys(
        raw,
        ("request_timeout_seconds", "max_response_bytes", "max_pages",
         "page_size", "max_attempts"),
        "limits",
    )
    return LimitsV2(
        request_timeout_seconds=_require_int(
            raw.get("request_timeout_seconds", 15), "limits.request_timeout_seconds",
            lo=1, hi=300,
        ),
        max_response_bytes=_require_int(
            raw.get("max_response_bytes", 1048576), "limits.max_response_bytes",
            lo=1024, hi=64 * 1024 * 1024,
        ),
        max_pages=_require_int(
            raw.get("max_pages", 20), "limits.max_pages", lo=1, hi=1000,
        ),
        page_size=_require_int(
            raw.get("page_size", 50), "limits.page_size", lo=1, hi=1000,
        ),
        max_attempts=_require_int(
            raw.get("max_attempts", 3), "limits.max_attempts", lo=1, hi=10,
        ),
    )


def _parse_verifier(value: Any) -> str | None:
    """Parse the optional Verifier call-token selector.

    The Verifier section holds only a non-sensitive env selector name; the
    discovery role resolves it at assembly time and values never enter this
    document, repr or serialization.
    """
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ConfigV2Error("config_v2.verifier must be an object")
    _validate_no_unknown_keys(value, ("token_env",), "verifier")
    token_env = value.get("token_env")
    if token_env is None:
        return None
    return _require_env_name(token_env, "verifier.token_env")


def validate_and_build_config_v2(raw: dict[str, Any]) -> ValidatedConfigDocument:
    """Parse, validate, canonicalise and cross-reference a config v2 document.

    Raises :class:`ConfigV2Error` on any structural or cross-reference failure.
    Never reads environment variables or secrets.
    """
    if not isinstance(raw, dict):
        raise ConfigV2Error("config_v2 must be a JSON object")

    version = raw.get("config_version")
    if version != CONFIG_VERSION_V2:
        raise ConfigV2Error(
            "config_version must be the integer 2 for a configuration v2 "
            "document"
        )

    _validate_no_unknown_keys(
        raw,
        (
            "config_version", "runtime", "limits", "adapters", "applications",
            "targets", "verification_policies", "operations",
        ),
        "config_v2",
    )

    # Reject legacy v1 field mixing (P2 §5.1): v2 must not carry legacy
    # top-level Provider fields.  ``operations`` is a v2-reused top-level key
    # with its own closed v2 schema (never interpreted with v1 semantics).
    legacy_keys = (
        "gitea_base_url", "harbor_base_url", "signer_url", "verifier_url",
        "trivy_server_url", "sync", "evidence",
        "trusted_upstreams", "trusted_vendors", "policy",
    )
    for key in legacy_keys:
        if key in raw:
            raise ConfigV2Error(
                "config_v2 must not mix legacy v1 top-level fields"
            )

    runtime = _parse_runtime(raw.get("runtime", {}))
    limits = _parse_limits(raw.get("limits", {}))
    operations = _parse_operations(raw.get("operations"))
    verifier_token_env = _parse_verifier(raw.get("verifier"))

    adapters_raw = _require_list(raw.get("adapters", []), "adapters", max_len=_MAX_ADAPTERS)
    applications_raw = _require_list(
        raw.get("applications", []), "applications", max_len=_MAX_APPLICATIONS,
    )
    targets_raw = _require_list(raw.get("targets", []), "targets", max_len=_MAX_TARGETS)
    policies_raw = _require_list(
        raw.get("verification_policies", []), "verification_policies",
        max_len=_MAX_POLICIES,
    )
    if policies_raw:
        raise ConfigV2Error(
            "config_v2.verification_policies must be empty: SLSA Provenance "
            "v1 and in-toto release/v0.2 verification are not enabled"
        )

    adapters = tuple(_parse_adapter(a) for a in adapters_raw)
    # U1 frozen: ``applications[]`` is accepted but has no runtime effect.
    # It never seeds a row, never authorizes a target and never resurrects a
    # deleted application, so no entry value is interpreted here.
    applications: tuple[ApplicationV2, ...] = ()
    policies = tuple(_parse_policy(p) for p in policies_raw)
    targets = tuple(_parse_target(t, applications=frozenset())
                    for t in targets_raw)

    _cross_reference(adapters, applications, targets, policies)
    _validate_and_collect_env_selectors(adapters)

    warnings: list[str] = []
    if applications_raw:
        # U1 frozen: the legacy list is accepted for compatibility but has no
        # runtime effect.  Applications are created only by the explicit
        # create-application Operation; nothing is seeded or resurrected.
        warnings.append("applications_deprecated_ignored")

    return ValidatedConfigDocument(
        config_version=version,
        runtime=runtime,
        limits=limits,
        adapters=adapters,
        applications=applications,
        targets=targets,
        policies=policies,
        operations=operations,
        verifier_token_env=verifier_token_env,
        config_warnings=tuple(warnings),
    )


def parse_config_v2_text(text: str) -> ValidatedConfigDocument:
    """Parse a JSON string and validate it as configuration v2."""
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigV2Error("config_v2_invalid_json") from exc
    return validate_and_build_config_v2(raw)


def load_config_v2(path: str) -> ValidatedConfigDocument:
    """Load and validate a configuration v2 JSON file (no secrets resolved)."""
    try:
        import os
        size = os.path.getsize(path)
    except OSError:
        raise ConfigV2Error("config_v2_file_not_found") from None
    if size > _MAX_CONFIG_FILE_BYTES:
        raise ConfigV2Error("config_v2_file_too_large")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        raise ConfigV2Error("config_v2_file_unreadable") from None
    return parse_config_v2_text(text)


# ---------------------------------------------------------------------------
# Explicit v1/v2 discriminator (P1-07) — the approved loading seam.
# ---------------------------------------------------------------------------
#
# A document is classified exactly once here and then routed to the v1 or v2
# path.  The discriminator is side-effect-free: it parses JSON only and never
# resolves secrets, opens the database or touches the filesystem object store.

_LEGACY_TOP_LEVEL_KEYS = frozenset({
    "gitea_base_url", "harbor_base_url", "signer_url", "verifier_url",
    "trivy_server_url", "sync", "evidence",
    "trusted_upstreams", "trusted_vendors", "policy",
})


def detect_config_version(raw: dict[str, Any]) -> str:
    """Classify a raw config document as ``"v1"`` or ``"v2"``.

    - No ``config_version`` key -> ``"v1"`` (legacy compatibility path).
    - Integer ``config_version == 2`` -> ``"v2"``, provided the document does
      not mix legacy v1 top-level fields (mixed documents fail closed).
    - Any other presence/shape (bool, string, unknown integer, v1/v2 mixing)
      -> :class:`ConfigV2Error`.
    """
    if not isinstance(raw, dict):
        raise ConfigV2Error("config document must be a JSON object")
    if "config_version" not in raw:
        return "v1"
    version = raw["config_version"]
    if isinstance(version, bool) or not isinstance(version, int):
        raise ConfigV2Error(
            "config_version must be the integer 2 or absent for a legacy "
            "document"
        )
    if version != CONFIG_VERSION_V2:
        raise ConfigV2Error(
            "config_version must be the integer 2 for a configuration v2 "
            "document"
        )
    for key in _LEGACY_TOP_LEVEL_KEYS:
        if key in raw:
            raise ConfigV2Error(
                "config_version 2 must not mix legacy v1 top-level fields"
            )
    return "v2"


def load_config_auto(path: str) -> Any:
    """Read a config file once, classify it and route to the v1 or v2 loader.

    Legacy (no ``config_version``) documents are routed to the existing
    :class:`~crl.config.Config` path with its exact behavior; explicit
    ``config_version: 2`` documents are validated by
    :meth:`load_config_v2`.  Mixed/unknown versions fail closed before any
    side effect.  This seam does NOT wire v2 into production discovery.
    """
    try:
        import os
        size = os.path.getsize(path)
    except OSError:
        raise ConfigV2Error("config_file_not_found") from None
    if size > _MAX_CONFIG_FILE_BYTES:
        raise ConfigV2Error("config_file_too_large")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        raise ConfigV2Error("config_file_unreadable") from None
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigV2Error("config_invalid_json") from exc
    kind = detect_config_version(raw)
    if kind == "v2":
        return validate_and_build_config_v2(raw)
    # Legacy v1 path — deferred import preserves the exact v1 loader behavior
    # while validating the SAME already-read raw document (single read, no
    # re-opening of the file at the loading seam).
    from .config import Config

    return Config.from_raw_document(path, raw)
