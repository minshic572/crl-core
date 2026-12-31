"""Deterministic file ownership classification with explicit evidence."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

from .identify import ApplicationIdentity

SYSTEM = "system"
DEPENDENCY = "third_party_dependency"
APPLICATION = "application"
UNKNOWN = "unknown"
_DEPENDENCY_SEGMENTS = (
    "site-packages", "dist-packages", "node_modules", "bower_components", ".venv",
)
_VIRTUALENV = re.compile(r"(?:^|/)\.?venv/(?:bin|lib)/")
_SYSTEM_PREFIXES = (
    "bin", "sbin", "etc", "lib", "lib64", "usr", "var", "run", "boot", "dev", "proc", "sys", "tmp",
)
_PYTHON_LIB = re.compile(r"(?:^|/)lib/python\d+\.\d+(?:/|$)")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MAX_PATH = 4096


@dataclass(frozen=True, slots=True)
class Ownership:
    category: str
    basis: str


def _split(path: object) -> tuple[str, tuple[str, ...]] | None:
    if not isinstance(path, str) or not path:
        return None
    value = path[1:] if path.startswith("/") else path
    if (not value or len(value.encode("utf-8")) > _MAX_PATH
            or _CONTROL.search(value) or "\\" in value):
        return None
    parts = tuple(value.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        return None
    return value, parts


def classify_path(path: str, identity: ApplicationIdentity) -> Ownership:
    parsed = _split(path)
    if parsed is None:
        return Ownership(UNKNOWN, "invalid_path")
    value, parts = parsed
    segments = set(parts)
    for marker in _DEPENDENCY_SEGMENTS:
        if marker in segments:
            return Ownership(DEPENDENCY, f"dependency_segment:{marker}")
    if _VIRTUALENV.search(value):
        return Ownership(DEPENDENCY, "dependency_path:virtualenv")
    if _PYTHON_LIB.search(value):
        return Ownership(SYSTEM, "runtime_library:python")
    if isinstance(identity, ApplicationIdentity):
        if len(parts) == 1 and any(ref.kind == "script" and ref.exists and ref.target == value
                                    for ref in identity.entrypoints):
            return Ownership(APPLICATION, "application_script:root")
        matches = [item for item in identity.directories if value.startswith(item.path + "/")]
        if matches:
            best = max(matches, key=lambda item: (len(item.path), item.path))
            basis = best.bases[0] if best.bases else "unspecified"
            return Ownership(APPLICATION, f"application_directory:{basis}")
    if parts[0] in _SYSTEM_PREFIXES:
        return Ownership(SYSTEM, f"system_prefix:{parts[0]}")
    return Ownership(UNKNOWN, "unclassified")


def classify_entries(entries: Mapping, identity: ApplicationIdentity) -> tuple[
        tuple[str, Ownership], ...]:
    return tuple((name, classify_path(name, identity)) for name in sorted(entries))
