"""
Safe fixture loader for JSON fixture files.

Fixtures live under tests/fixtures/ as UTF-8 .json files.
This module provides a restricted loader that enforces size limits,
validates JSON parsing, and converts decode errors into stable
data-quality error messages.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

# Maximum fixture file size (1 MiB).
_MAX_FIXTURE_BYTES = 1_048_576

_FIXTURE_DIR = Path(__file__).resolve().parent


def load_fixture(relative_path: str) -> dict | list:
    """Load and parse a single JSON fixture file.

    Args:
        relative_path: Path relative to the fixtures/ directory,
            e.g. ``"gitea/repository.json"``.

    Returns:
        The parsed Python object (``dict`` or ``list``).

    Raises:
        ValueError: File too large, not valid JSON, or wrong top-level type.
        FileNotFoundError: The fixture does not exist.
    """
    full_path = (_FIXTURE_DIR / relative_path).resolve()

    # Defence: the resolved path must still be inside the fixtures directory.
    if not str(full_path).startswith(str(_FIXTURE_DIR.resolve()) + os.sep):
        raise ValueError(
            f"fixture path escapes fixtures directory: {relative_path}"
        )

    if not full_path.is_file():
        raise FileNotFoundError(f"fixture not found: {relative_path}")

    file_size = full_path.stat().st_size
    if file_size > _MAX_FIXTURE_BYTES:
        raise ValueError(
            f"fixture {relative_path} is {file_size} bytes, "
            f"exceeds limit of {_MAX_FIXTURE_BYTES}"
        )

    try:
        with open(full_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"fixture {relative_path}: invalid JSON at line {exc.lineno}: "
            f"{exc.msg}"
        ) from exc

    if not isinstance(data, (dict, list)):
        raise ValueError(
            f"fixture {relative_path}: expected JSON object or array, "
            f"got {type(data).__name__}"
        )

    return data


def iter_fixture_files() -> list[str]:
    """Return a sorted list of all .json fixture paths relative to fixtures/.

    Used by sanitisation scans that must verify every raw file on disk.
    """
    result: list[str] = []
    for root, _dirs, files in os.walk(str(_FIXTURE_DIR)):
        for name in sorted(files):
            if name.endswith(".json"):
                full = Path(root) / name
                rel = str(full.relative_to(_FIXTURE_DIR))
                result.append(rel)
    return result


def read_fixture_raw(relative_path: str) -> bytes:
    """Read a fixture file as raw bytes for sanitisation scanning."""
    full_path = (_FIXTURE_DIR / relative_path).resolve()
    if not str(full_path).startswith(str(_FIXTURE_DIR.resolve()) + os.sep):
        raise ValueError(
            f"fixture path escapes fixtures directory: {relative_path}"
        )
    return full_path.read_bytes()
