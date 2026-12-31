"""Worker-side binding of the approved Bandit profile to the local runtime."""

import hashlib
import json
import sys
from pathlib import Path

from . import bandit_executor as executor
from .bandit_provider import analyze
from .manifest import AnalysisManifest
from .rootfs import Rootfs
from .runtime import _run, controlled_tool
from .result import normalize

VERSION = "1.9.4"
_PROFILE = "bandit-default-v1"
_VERSION_ARGS = ("--version",)
_SCAN_ARGS = ("-f", "json", "--")
RULES_AND_CONFIG_SHA256 = hashlib.sha256(json.dumps({
    "tool": "bandit", "version": VERSION, "profile": _PROFILE,
    "scanArgs": _SCAN_ARGS, "rules": "builtin-defaults", "nosec": "honor",
}, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def run_local_bandit(view: Rootfs, manifest: AnalysisManifest, *, executable: Path,
                     timeout_seconds: int = 60, max_output_bytes: int = 8 * 1024**2,
                     _parsed: dict[str, bool] | None = None) -> dict | None:
    """Called inside prepare_image. No dispatch leaves coverage to the manifest owner."""
    if not manifest.selected_ids:
        return None

    def inspect(directory: Path, names: tuple[str, ...], deadline: float) -> None:
        argv = (sys.executable, "-I", "-B", "-S", "-c", _PARSE, *names)
        code, flags = _run(argv, directory, deadline, len(names))
        if code or len(flags) != len(names) or flags.strip(b"01"):
            raise OSError("parse_check_failed")
        assert _parsed is not None
        _parsed.update(zip(manifest.selected_ids, (flag == ord("1") for flag in flags), strict=True))

    def run(file_ids: tuple[str, ...]) -> tuple[int, dict, tuple[str, ...]]:
        if (executor.TOOL_VERSION != VERSION or executor.RULES_PROFILE != _PROFILE
                or executor.VERSION_ARGS != _VERSION_ARGS or executor.SCAN_ARGS != _SCAN_ARGS):
            raise OSError("profile_mismatch")
        with controlled_tool(view, manifest, executable=executable, version_args=_VERSION_ARGS,
                             scan_args=_SCAN_ARGS, timeout_seconds=timeout_seconds,
                             max_output_bytes=max_output_bytes,
                             inspect_inputs=inspect if _parsed is not None else None) as (execute, resolve):
            return executor.run_bandit(file_ids, execute=execute, resolve_file=resolve)

    return analyze(manifest.selected_ids, run_bandit=run)


_PARSE = """
import ast, sys
for name in sys.argv[1:]:
    with open(name, "rb") as source:
        data = source.read()
    try:
        ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        sys.stdout.write("0")
    else:
        sys.stdout.write("1")
"""


def assess_bandit(view: Rootfs, manifest: AnalysisManifest, *, executable: Path,
                  timeout_seconds: int = 60, max_output_bytes: int = 8 * 1024**2) -> dict:
    parsed = {}
    report = run_local_bandit(view, manifest, executable=executable, timeout_seconds=timeout_seconds,
                              max_output_bytes=max_output_bytes, _parsed=parsed)
    return normalize(manifest, report, parsed=parsed)
