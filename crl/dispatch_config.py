"""Pure validation of the configuration v2 Gitea dispatch allowlist."""

from __future__ import annotations

import re
from typing import Any

from .upstream_config import _SECRET_KEY_PATTERNS

_PREFIX = "operations.gitea_dispatch"
_KNOWN_KEYS = frozenset({"enabled", "timeout_seconds", "repositories"})
_REPO_KNOWN_KEYS = frozenset({
    "application_slug",
    "owner",
    "repository",
    "source_security_workflow",
    "trusted_build_workflow",
    "ref",
    "use_revision_ref",
})
_SECRET_VALUE_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "glpat-", "sk-",
    "xoxb-", "xoxp-", "AKIA", "ASIA", "-----BEGIN",
)
_SECRET_VALUE_JWT_RE = re.compile(
    r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def _require_path_segment(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    text = value.strip()
    if any(ord(ch) < 32 for ch in value) or text in (".", ".."):
        raise ValueError(f"{field} is not a valid path segment")
    if not text:
        raise ValueError(f"{field} must not be empty")
    if "/" in text or "\\" in text:
        raise ValueError(f"{field} must not contain path separators")
    if any(ord(ch) < 0x20 for ch in text):
        raise ValueError(f"{field} contains control characters")
    if len(text) > 128:
        raise ValueError(f"{field} exceeds maximum length of 128")
    return text


def _check_secret(field: str, text: str) -> None:
    if text.startswith(_SECRET_VALUE_PREFIXES) or _SECRET_VALUE_JWT_RE.match(text):
        raise ValueError(f"{field} must not contain a secret-like value")
    if len(text) > 20:
        lowered = text.lower()
        if any(pattern in lowered for pattern in _SECRET_KEY_PATTERNS):
            raise ValueError(f"{field} appears to contain a secret value")


def _require_field(obj: dict[str, Any], key: str, field: str) -> Any:
    if key not in obj:
        raise ValueError(f"{field} is required")
    return obj[key]


def _iter_objects(value: Any, field: str) -> tuple[Any, ...]:
    if value is None:
        raise ValueError(f"{field} must be iterable")
    try:
        return tuple(value)
    except TypeError:
        raise ValueError(f"{field} must be iterable") from None


def validate_dispatch(
    value: Any,
    adapters: Any,
    targets: Any,
) -> tuple[dict[str, Any], ...]:
    if value is None:
        return ()
    if not isinstance(value, dict):
        raise ValueError(f"{_PREFIX} must be an object")
    for key in value:
        if key not in _KNOWN_KEYS:
            raise ValueError(f"{_PREFIX} contains an unknown field")

    enabled = value.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError(f"{_PREFIX}.enabled must be a boolean")

    timeout_seconds = _require_field(value, "timeout_seconds", f"{_PREFIX}.timeout_seconds")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ValueError(f"{_PREFIX}.timeout_seconds must be an integer")
    if not 5 <= timeout_seconds <= 300:
        raise ValueError(f"{_PREFIX}.timeout_seconds must be 5-300")

    repositories = value.get("repositories", [])
    if not isinstance(repositories, list):
        raise ValueError(f"{_PREFIX}.repositories must be a list")
    if len(repositories) > 100:
        raise ValueError(f"{_PREFIX}.repositories must not exceed 100")

    adapter_seq = _iter_objects(adapters, "adapters")
    target_seq = _iter_objects(targets, "targets")
    gitea_adapters = [
        adapter for adapter in adapter_seq
        if getattr(adapter, "kind", None) == "gitea"
    ]
    if len(gitea_adapters) > 1:
        raise ValueError(f"{_PREFIX} requires a unique Gitea adapter")
    needs_gitea_adapter = enabled or bool(repositories)
    if needs_gitea_adapter and len(gitea_adapters) != 1:
        raise ValueError(f"{_PREFIX} requires a unique Gitea adapter")
    gitea_adapter = gitea_adapters[0] if gitea_adapters else None
    gitea_adapter_id = getattr(gitea_adapter, "id", None) if gitea_adapter else None

    normalized: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for index, repo in enumerate(repositories):
        field = f"{_PREFIX}.repositories[{index}]"
        if not isinstance(repo, dict):
            raise ValueError(f"{field} must be an object")
        for key in repo:
            if key not in _REPO_KNOWN_KEYS:
                raise ValueError(f"{field} contains an unknown field")

        values = {
            name: _require_path_segment(
                _require_field(repo, name, f"{field}.{name}"),
                f"{field}.{name}",
            )
            for name in (
                "application_slug", "owner", "repository",
                "source_security_workflow", "trusted_build_workflow", "ref",
            )
        }
        for name, text in values.items():
            _check_secret(f"{field}.{name}", text)

        use_revision_ref = repo.get("use_revision_ref", False)
        if not isinstance(use_revision_ref, bool):
            raise ValueError(f"{field}.use_revision_ref must be a boolean")

        pair = (values["owner"], values["repository"])
        if pair in seen:
            raise ValueError(f"{field}: duplicate repository")
        seen.add(pair)

        matches = []
        for target in target_seq:
            if getattr(target, "kind", None) != "source_repository":
                continue
            if getattr(target, "adapter", None) != gitea_adapter_id:
                continue
            if getattr(target, "application", None) != values["application_slug"]:
                continue
            locator = getattr(target, "source_locator", None)
            if locator is None:
                continue
            if (
                getattr(locator, "owner", None) == values["owner"]
                and getattr(locator, "repository", None) == values["repository"]
            ):
                matches.append(target)
        if len(matches) != 1:
            raise ValueError(
                f"{field}: repository must map to exactly one configured "
                "source_repository target on the Gitea adapter"
            )

        normalized.append({
            "application_slug": values["application_slug"],
            "owner": values["owner"],
            "repository": values["repository"],
            "source_security_workflow": values["source_security_workflow"],
            "trusted_build_workflow": values["trusted_build_workflow"],
            "ref": values["ref"],
            "use_revision_ref": use_revision_ref,
        })

    if not enabled:
        return ()
    return tuple(normalized)
