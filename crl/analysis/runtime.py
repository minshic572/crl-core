"""Run a reviewed local tool against the frozen selection inside prepare_image."""

import hashlib
import os
import selectors
import signal
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from .manifest import AnalysisManifest, ManifestEntry
from .rootfs import Rootfs
from .workspace import _available

Execute = Callable[[tuple[str, ...], tuple[str, ...]], tuple[int, bytes]]
ResolveFile = Callable[[str], str]


def _run(argv: tuple[str, ...], cwd: Path, deadline: float, maximum: int) -> tuple[int, bytes]:
    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("tool_timeout")
        return left

    env = {"HOME": str(cwd), "TMPDIR": str(cwd), "PATH": os.defpath,
           "PYTHONNOUSERSITE": "1", "PYTHONSAFEPATH": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    remaining()
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, shell=False, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        raise OSError("tool_start_failed") from None
    try:
        assert proc.stdout is not None
        output = bytearray()
        with selectors.DefaultSelector() as events:
            events.register(proc.stdout, selectors.EVENT_READ)
            while events.select(remaining()):
                data = os.read(proc.stdout.fileno(), min(65536, maximum + 1 - len(output)))
                if not data:
                    break
                output.extend(data)
                if len(output) > maximum:
                    raise OSError("tool_output_limit")
            else:
                raise TimeoutError("tool_timeout")
        try:
            return proc.wait(timeout=remaining()), bytes(output)
        except subprocess.TimeoutExpired:
            raise TimeoutError("tool_timeout") from None
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            proc.wait()


def _selection(manifest: AnalysisManifest, budget: int) -> dict[str, ManifestEntry]:
    chosen = {}
    arg_bytes = 0
    for item in manifest.files:
        if not item.selected:
            continue
        if (not item.required or not item.sha256 or item.size <= 0 or not item.path
                or "\\" in item.path or any(p in ("", ".", "..") for p in item.path.split("/"))
                or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in item.path)):
            raise ValueError("invalid_selection")
        name = "input/" + item.path
        if name in chosen:
            raise ValueError("duplicate_path")
        chosen[name] = item
        budget -= item.size
        arg_bytes += len(os.fsencode(name)) + 1
        if budget < 0 or arg_bytes > 65536 or len(chosen) > 4096:
            raise OSError("tool_input_limit")
    ids = tuple(item.file_id for item in chosen.values())
    if not ids or ids != manifest.selected_ids or len(set(ids)) != len(ids):
        raise ValueError("invalid_selection")
    return chosen


def _stage(view: Rootfs, directory: Path, chosen: dict[str, ManifestEntry]) -> None:
    for name, item in chosen.items():
        data = view.read_bytes(item.path, item.size)
        if len(data) != item.size or "sha256:" + hashlib.sha256(data).hexdigest() != item.sha256:
            raise ValueError("input_mismatch")
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data)
        path.chmod(0o400)


@contextmanager
def controlled_tool(view: Rootfs, manifest: AnalysisManifest, *, executable: Path,
                    version_args: tuple[str, ...], scan_args: tuple[str, ...],
                    timeout_seconds: int = 60, max_output_bytes: int = 8 * 1024**2,
                    max_input_bytes: int = 64 * 1024**2,
                    inspect_inputs: Callable[[Path, tuple[str, ...], float], None] | None = None,
                    ) -> Iterator[tuple[Execute, ResolveFile]]:
    """Bind trusted Worker settings once. Only the callbacks go to the adapter."""
    if not executable.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
        raise OSError("tool_unavailable")
    for args in (version_args, scan_args):
        if (type(args) is not tuple or not args or len(args) > 64
                or any(type(a) is not str or not a or len(a) > 4096 or "\x00" in a for a in args)):
            raise ValueError("invalid_profile")
    for value, cap in ((timeout_seconds, 300), (max_output_bytes, 32 * 1024**2),
                       (max_input_bytes, 64 * 1024**2)):
        if type(value) is not int or not 0 < value <= cap:
            raise ValueError("invalid_limit")
    deadline = time.monotonic() + timeout_seconds
    budget = _available(view._directory, min(view.staging_bytes, max_input_bytes))
    chosen = _selection(manifest, budget)
    phase = "version"

    def resolve_file(name: str) -> str:
        if phase != "reported" or type(name) is not str:
            raise ValueError("invalid_output_path")
        item = chosen.get(name.removeprefix("./"))
        if item is None:
            raise ValueError("unknown_output_path")
        return item.file_id

    def execute(args: tuple[str, ...], ids: tuple[str, ...]) -> tuple[int, bytes]:
        nonlocal phase
        if phase == "version" and args == version_args and ids == ():
            phase = "failed"
            with TemporaryDirectory(prefix="crl-tool-", dir=view._directory) as tmp:
                result = _run((str(executable), *version_args), Path(tmp), deadline, max_output_bytes)
            if result[0] == 0:
                phase = "scan"
            return result
        if phase != "scan" or args != scan_args or ids != manifest.selected_ids:
            raise ValueError("unexpected_request")
        phase = "failed"
        try:
            with TemporaryDirectory(prefix="crl-tool-", dir=view._directory) as tmp:
                _stage(view, Path(tmp), chosen)
                if inspect_inputs is not None:
                    inspect_inputs(Path(tmp), tuple(chosen), deadline)
                result = _run((str(executable), *scan_args, *chosen), Path(tmp), deadline, max_output_bytes)
        except TimeoutError:
            raise
        except OSError:
            raise OSError("tool_execution_failed") from None
        phase = "reported"
        return result

    try:
        yield execute, resolve_file
    finally:
        phase = "closed"
