"""Bounded, single-read startup configuration shared by all entry points."""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from .config_v2 import ConfigV2Error, ValidatedConfigDocument, validate_and_build_config_v2


class ConfigError(ValueError):
    pass


_MAX_STARTUP_CONFIG_BYTES = 134217728


def _read_config_document(path: str | None) -> tuple[str, dict[str, Any]]:
    if path is None:
        path = os.environ.get("CRL_CONFIG", "config.json")
    try:
        with open(path, "rb") as fh:
            data = fh.read(_MAX_STARTUP_CONFIG_BYTES + 1)
    except OSError:
        raise ConfigError("config file not found or unreadable") from None
    if len(data) > _MAX_STARTUP_CONFIG_BYTES:
        raise ConfigError("config file exceeds the startup size bound")
    raw_sha = hashlib.sha256(data).hexdigest()
    try:
        text = data.decode("utf-8")
        raw = json.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ConfigError("config is not valid UTF-8 JSON") from None
    if not isinstance(raw, dict):
        raise ConfigError("config document must be a JSON object")
    return raw_sha, raw


def load_startup_config(
    path: str | None,
) -> tuple[ValidatedConfigDocument, str, dict[str, Any]]:
    raw_sha, raw = _read_config_document(path)
    try:
        return validate_and_build_config_v2(raw), raw_sha, raw
    except ConfigV2Error as exc:
        raise ConfigError(str(exc)) from None
