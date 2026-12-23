"""Application identity helpers.

The stable application key for new applications is a simple logical name
(``default`` or ``[A-Za-z0-9][A-Za-z0-9._-]{0,127}``).  O2
``<canonical registry authority>/<repository path prefix>`` keys remain
accepted for compatibility with existing configuration targets and scope rows.
Authority validation deliberately delegates to the existing exact-origin
normalisation (:func:`crl.adapters.capabilities.exact_origin`) and only adds the
canonical IPv6 structural check that the standard library already owns.  No
second registry grammar is implemented here.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from .adapters.capabilities import AdapterContractError, exact_origin

DEFAULT_APPLICATION = "default"
APPLICATION_KEY_MAX_LENGTH = 512
LEGACY_APPLICATION_MAX_LENGTH = 128
DISPLAY_NAME_MAX_LENGTH = 128

_SIMPLE_APPLICATION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_APPLICATION_PATH_RE = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")


class ApplicationIdentityError(ValueError):
    """A stable, value-free application key/display-name rejection."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _has_control_or_space(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace()
               for ch in value)


def canonical_registry_authority(origin: str) -> str | None:
    """Return the canonical ``host[:port]`` authority of a registry origin.

    Uses the existing exact-origin normaliser (lowercasing, port range,
    userinfo/path/query rejection) and then requires a structurally canonical
    IPv6 literal when the host is an IPv6 address.
    """
    if not isinstance(origin, str) or not origin:
        return None
    try:
        normalized = exact_origin(origin)
    except (AdapterContractError, ValueError, TypeError):
        return None
    parsed = urlsplit(normalized)
    host = parsed.hostname or ""
    if not host:
        return None
    if ":" in host:
        if "%" in host:
            return None
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        if address.scope_id is not None:
            return None
        host = f"[{host}]"
    authority = host
    if parsed.port is not None:
        authority += f":{parsed.port}"
    return authority


def _canonical_authority(value: str) -> str | None:
    if _has_control_or_space(value):
        return None
    for ch in "@?#\\":
        if ch in value:
            return None
    if "%" in value:
        return None
    try:
        normalized = exact_origin(f"https://{value}")
    except (AdapterContractError, ValueError, TypeError):
        return None
    authority = normalized[len("https://"):]
    if authority != value:
        return None
    host = urlsplit(normalized).hostname or ""
    if ":" in host:
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        if address.scope_id is not None:
            return None
    return authority


def normalize_application_key(value: Any) -> str:
    """Validate and return one new-domain application key."""
    if not isinstance(value, str) or not value:
        raise ApplicationIdentityError("invalid_application")
    if len(value.encode("utf-8")) > APPLICATION_KEY_MAX_LENGTH:
        raise ApplicationIdentityError("application_too_long")
    if _has_control_or_space(value):
        raise ApplicationIdentityError("invalid_application")
    if value == DEFAULT_APPLICATION:
        return value
    if "/" not in value:
        raise ApplicationIdentityError("invalid_application")
    authority, path = value.split("/", 1)
    if not authority or not path:
        raise ApplicationIdentityError("invalid_application")
    if path.startswith("/") or path.endswith("/") or "//" in path:
        raise ApplicationIdentityError("invalid_application")
    if not _APPLICATION_PATH_RE.fullmatch(path):
        raise ApplicationIdentityError("invalid_application")
    if any(segment in (".", "..") for segment in path.split("/")):
        raise ApplicationIdentityError("invalid_application")
    if _canonical_authority(authority) is None:
        raise ApplicationIdentityError("invalid_application")
    return value


def is_valid_application_key(value: Any) -> bool:
    try:
        normalize_application_key(value)
    except ApplicationIdentityError:
        return False
    return True


def is_simple_application_slug(value: Any) -> bool:
    """Strict full-match simple application slug.

    The whole value must be ``[A-Za-z0-9][A-Za-z0-9._-]{0,127}``.  Control
    characters and any whitespace are rejected explicitly, so a trailing
    newline/tab/CR can never be accepted and no ``strip`` repair is performed.
    """
    if not isinstance(value, str):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value):
        return False
    return _SIMPLE_APPLICATION_PATTERN.fullmatch(value) is not None


def normalize_simple_application_slug(value: Any) -> str:
    """Return the exact simple slug or raise a stable identity error."""
    if not is_simple_application_slug(value):
        raise ApplicationIdentityError("invalid_application_slug")
    return value


def normalize_application_reference(value: Any) -> str:
    """Validate a user-facing application reference (simple slug or O2 key).

    New applications use simple logical names; O2 keys remain accepted for
    compatibility with existing configuration targets and scope rows.
    """
    if is_simple_application_slug(value):
        return value
    return normalize_application_key(value)


def application_key_for_origin_path(
    origin: str, path_prefix: str,
) -> str | None:
    """Build the O2 node key for one origin/path prefix, or ``None``.

    The empty path (root node) is not an O2 key.  An origin that cannot be
    canonicalised or a resulting key that fails the shared validation yields
    ``None`` so callers can fall back to an empty prefill / ``default``.
    """
    if not path_prefix:
        return None
    authority = canonical_registry_authority(origin)
    if authority is None:
        return None
    candidate = f"{authority}/{path_prefix}"
    try:
        return normalize_application_key(candidate)
    except ApplicationIdentityError:
        return None


def derived_display_name(application_key: str) -> str:
    """The display-name fallback: the key's last path component."""
    if application_key == DEFAULT_APPLICATION:
        return DEFAULT_APPLICATION
    return application_key.rsplit("/", 1)[-1]


def normalize_display_name(value: Any) -> str | None:
    """Normalise an optional nickname; blank/whitespace means not provided."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApplicationIdentityError("invalid_display_name")
    stripped = value.strip()
    if not stripped:
        return None
    if len(stripped) > DISPLAY_NAME_MAX_LENGTH:
        raise ApplicationIdentityError("display_name_too_long")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
        raise ApplicationIdentityError("invalid_display_name")
    return stripped
