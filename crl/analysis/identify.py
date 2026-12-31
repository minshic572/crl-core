"""Sanitized image runtime hints and pure application identity recognition."""

import re
from collections.abc import Mapping
from dataclasses import dataclass

_MAX_PATH = 4096
_MAX_TOKEN = 512
_MAX_ITEMS = 64
_MAX_MODULE = 255
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PLATFORM = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}/[a-z0-9][a-z0-9_.-]{0,31}(?:/[a-z0-9][a-z0-9_.-]{0,31})?")
_EXECUTABLE = re.compile(r"[A-Za-z0-9._+-]+")
_SCRIPT = re.compile(r"(?:\./|/)?(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+\.(?:py|js|mjs|cjs|rb|pl)")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_CALLABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*")
_PYTHON = re.compile(r"python(?:\d+(?:\.\d+)?)?")
_PYTHON_LIB = re.compile(r"(?:^|/)lib/python(\d+\.\d+)(?:/|$)")
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "busybox"})
_SCRIPT_RUNTIMES = frozenset({"node", "nodejs", "ruby", "perl", "php"})
_SERVERS = frozenset({"gunicorn", "uvicorn", "daphne", "hypercorn"})
_SERVER_FLAGS = frozenset({"--reload", "--factory", "--preload", "--daemon",
                           "--capture-output", "--enable-stdio-inheritance"})
_PY_NO_VALUE = frozenset("bBdEhiIOPqRsStuvVx")
_BASES = (
    "working_dir", "entrypoint_script", "entrypoint_module",
    "cmd_script", "cmd_module", "conventional",
)
_CONVENTIONAL = ("app", "opt/app", "srv", "workspace")
_BIN_DIRS = ("bin/", "usr/bin/", "usr/local/bin/", "sbin/", "usr/sbin/", "usr/local/sbin/")


@dataclass(frozen=True, slots=True)
class CommandHint:
    executable: str | None
    scripts: tuple[str, ...]
    modules: tuple[str, ...]
    shell: bool


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    working_dir: str | None = None
    entrypoint: CommandHint | None = None
    cmd: CommandHint | None = None
    issues: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DirectoryCandidate:
    path: str
    bases: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EntrypointRef:
    source: str
    kind: str
    target: str
    exists: bool


@dataclass(frozen=True, slots=True)
class RuntimeEnvironment:
    platform: str
    python_versions: tuple[str, ...]
    python_interpreters: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ApplicationIdentity:
    status: str
    reason: str | None
    directories: tuple[DirectoryCandidate, ...]
    entrypoints: tuple[EntrypointRef, ...]
    runtime: RuntimeEnvironment
    limitations: tuple[str, ...]


def _safe_segments(value: str) -> bool:
    parts = value.split("/")
    return bool(parts) and all(
        part and part not in (".", "..") and _EXECUTABLE.fullmatch(part) for part in parts
    )


def _safe_executable(token: str) -> str | None:
    if (len(token.encode("utf-8")) > _MAX_TOKEN or _CONTROL.search(token)
            or "\\" in token or ":" in token or "=" in token or token.startswith("-")):
        return None
    value = token[2:] if token.startswith("./") else token
    stripped = value[1:] if value.startswith("/") else value
    if not _safe_segments(stripped):
        return None
    return token


def _safe_script(token: str) -> bool:
    if (len(token.encode("utf-8")) > _MAX_TOKEN or _CONTROL.search(token)
            or any(ch in token for ch in ("=", ":", "\\")) or token.startswith("-")):
        return False
    if not _SCRIPT.fullmatch(token):
        return False
    value = token[2:] if token.startswith("./") else token.lstrip("/")
    return _safe_segments(value)


def _safe_module(token: str) -> str | None:
    if len(token.encode("utf-8")) > _MAX_MODULE or _CONTROL.search(token):
        return None
    if _CALLABLE.fullmatch(token):
        return token.split(":", 1)[0]
    if _MODULE.fullmatch(token):
        return token
    return None


def _tokens(value: object, source: str, issues: list[str]) -> list[str] | None:
    if value is None or value == []:
        return None
    if (not isinstance(value, list) or len(value) > _MAX_ITEMS
            or any(not isinstance(token, str) or not token or len(token) > _MAX_PATH
                   or _CONTROL.search(token) for token in value)):
        issues.append(f"{source}_invalid")
        return None
    return value


def _python_command(rest: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    index = 0
    while index < len(rest):
        token = rest[index]
        if token == "-m":
            if index + 1 < len(rest):
                module = _safe_module(rest[index + 1])
                if module and _MODULE.fullmatch(module):
                    return (), (module,)
            return (), ()
        if token == "--":
            index += 1
            break
        if token in ("-W", "-X", "--check-hash-based-pycs"):
            index += 2
            continue
        if token.startswith(("-W", "-X")):
            index += 1
            continue
        if not token.startswith("-"):
            break
        if token == "-" or not all(ch in _PY_NO_VALUE for ch in token[1:]):
            return (), ()
        index += 1
    if index < len(rest) and _safe_script(rest[index]):
        return (rest[index],), ()
    return (), ()


def _server_command(rest: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    consumes_value = False
    for token in rest:
        if token.startswith("-"):
            consumes_value = "=" not in token and token not in _SERVER_FLAGS
            continue
        if consumes_value:
            consumes_value = False
            continue
        module = _safe_module(token)
        if module and ":" in token and "." in module:
            return (), (module,)
        consumes_value = False
    return (), ()


def _command(tokens: list[str], source: str, issues: list[str]) -> CommandHint | None:
    executable = _safe_executable(tokens[0])
    if executable is None:
        issues.append(f"{source}_invalid")
        return None
    base = executable.rsplit("/", 1)[-1]
    if _safe_script(executable):
        return CommandHint(executable, (executable,), (), False)
    if base in _SHELLS:
        shell = len(tokens) > 1 and tokens[1].startswith("-") and "c" in tokens[1][1:]
        return CommandHint(executable, (), (), shell)
    if _PYTHON.fullmatch(base):
        scripts, modules = _python_command(tokens[1:])
        return CommandHint(executable, scripts, modules, False)
    if base in _SCRIPT_RUNTIMES:
        if len(tokens) > 1 and not tokens[1].startswith("-") and _safe_script(tokens[1]):
            return CommandHint(executable, (tokens[1],), (), False)
        return CommandHint(executable, (), (), False)
    if base in _SERVERS:
        scripts, modules = _server_command(tokens[1:])
        return CommandHint(executable, scripts, modules, False)
    return CommandHint(executable, (), (), False)


def _working_dir(value: object, issues: list[str]) -> str | None:
    if value is None or value == "":
        return None
    if (not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_PATH
            or not value.startswith("/") or _CONTROL.search(value) or "\\" in value):
        issues.append("working_dir_invalid")
        return None
    if value == "/":
        return "/"
    value = value.rstrip("/")
    parts = value[1:].split("/")
    if not value or any(part in ("", ".", "..") or not _EXECUTABLE.fullmatch(part) for part in parts):
        issues.append("working_dir_invalid")
        return None
    return "/" + "/".join(parts)


def parse_runtime_config(document: object) -> RuntimeConfig:
    """Keep only validated non-secret hints; raw config and environment are discarded."""
    if not isinstance(document, Mapping):
        return RuntimeConfig(issues=("config_invalid",))
    runtime = document.get("config")
    if runtime is None:
        return RuntimeConfig()
    if not isinstance(runtime, Mapping):
        return RuntimeConfig(issues=("config_invalid",))
    issues: list[str] = []
    working_dir = _working_dir(runtime.get("WorkingDir"), issues)
    entrypoint_tokens = _tokens(runtime.get("Entrypoint"), "entrypoint", issues)
    cmd_tokens = _tokens(runtime.get("Cmd"), "cmd", issues)
    if entrypoint_tokens is not None:
        command = _command(entrypoint_tokens + (cmd_tokens or []), "entrypoint", issues)
        return RuntimeConfig(working_dir, command, None, tuple(issues))
    if cmd_tokens is not None:
        command = _command(cmd_tokens, "cmd", issues)
        return RuntimeConfig(working_dir, None, command, tuple(issues))
    return RuntimeConfig(working_dir, None, None, tuple(issues))


def _kind(entries: Mapping, key: str) -> object:
    item = entries.get(key)
    return getattr(item, "kind", None) if item is not None else None


def _is_directory(entries: Mapping, key: str) -> bool:
    if key == "":
        return bool(entries)
    item = entries.get(key)
    if item is not None:
        return getattr(item, "kind", None) == "directory"
    prefix = key + "/"
    return any(isinstance(name, str) and name.startswith(prefix) for name in entries)


def _has_descendant(entries: Mapping, key: str) -> bool:
    prefix = key + "/"
    return any(isinstance(name, str) and name.startswith(prefix) and len(name) > len(prefix)
               for name in entries)


def _join(base: str, relative: str) -> str:
    return f"{base}/{relative}" if base else relative


def _resolve_path(working: str, path: str) -> str:
    if path.startswith("/"):
        return path[1:]
    if path.startswith("./"):
        path = path[2:]
    return _join(working, path)


def _resolve_module(entries: Mapping, base: str, module: str) -> tuple[str | None, tuple[str, ...]]:
    parts = tuple(module.split("."))
    stem = "/".join(parts)
    for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
        key = _join(base, candidate)
        if _kind(entries, key) == "file":
            return key, parts
    return None, parts


def _resolve_executable(entries: Mapping, working: str, token: str) -> tuple[str, bool]:
    if token.startswith("/"):
        return token, _kind(entries, token[1:]) == "file"
    if token.startswith("./"):
        key = _join(working, token[2:])
        return key, _kind(entries, key) == "file"
    for prefix in _BIN_DIRS:
        key = prefix + token
        if _kind(entries, key) == "file":
            return key, True
    return token, False


def _runtime_environment(entries: Mapping, platform: str) -> RuntimeEnvironment:
    interpreters = set()
    versions = set()
    for name, item in entries.items():
        if not isinstance(name, str):
            continue
        kind = getattr(item, "kind", None)
        parent, _, leaf = name.rpartition("/")
        if kind == "file" and (parent == "bin" or parent.endswith("/bin")):
            match = _PYTHON.fullmatch(leaf)
            if match:
                interpreters.add(name)
                version = leaf.removeprefix("python")
                if "." in version:
                    versions.add(version)
        for match in _PYTHON_LIB.finditer(name):
            versions.add(match.group(1))
    return RuntimeEnvironment(platform, tuple(sorted(versions)), tuple(sorted(interpreters)))


def identify_application(entries: object, runtime: object, platform: object) -> ApplicationIdentity:
    """Locate application directories, entrypoints and runtime hints from metadata only."""
    valid_platform = (isinstance(platform, str) and _PLATFORM.fullmatch(platform)
                      and "unknown" not in platform.split("/"))
    if not isinstance(entries, Mapping) or not isinstance(runtime, RuntimeConfig) or not valid_platform:
        shown = platform if isinstance(platform, str) else ""
        return ApplicationIdentity("failed", "invalid_input", (), (),
                                   RuntimeEnvironment(shown, (), ()), ())
    environment = _runtime_environment(entries, platform)
    if not entries:
        return ApplicationIdentity("insufficient", "empty_filesystem", (), (),
                                   environment, runtime.issues)
    limitations: list[str] = list(runtime.issues)

    def limit(code: str) -> None:
        if code not in limitations:
            limitations.append(code)

    bases: dict[str, list[str]] = {}

    def candidate(path: str, basis: str) -> None:
        if not path:
            return
        items = bases.setdefault(path, [])
        if basis not in items:
            items.append(basis)

    working = ""
    if runtime.working_dir is not None:
        working = "" if runtime.working_dir == "/" else runtime.working_dir[1:]
        if working:
            if _is_directory(entries, working) and _has_descendant(entries, working):
                candidate(working, "working_dir")
            elif _is_directory(entries, working):
                limit("working_dir_empty")
            elif working in entries:
                limit("working_dir_not_directory")
            else:
                limit("working_dir_missing")

    refs: list[EntrypointRef] = []
    for source, command in (("entrypoint", runtime.entrypoint), ("cmd", runtime.cmd)):
        if command is None:
            continue
        if command.shell:
            limit(f"{source}_shell_unparsed")
        if command.executable:
            target, exists = _resolve_executable(entries, working, command.executable)
            refs.append(EntrypointRef(source, "executable", target, exists))
        for script in command.scripts:
            key = _resolve_path(working, script)
            exists = _kind(entries, key) == "file"
            refs.append(EntrypointRef(source, "script", key, exists))
            if exists:
                candidate(key.rpartition("/")[0], f"{source}_script")
            else:
                limit(f"{source}_script_missing")
        for module in command.modules:
            key, parts = _resolve_module(entries, working, module)
            exists = key is not None
            refs.append(EntrypointRef(source, "module", module, exists))
            if exists:
                folder = _join(working, parts[0]) if len(parts) > 1 else working
                if folder and _is_directory(entries, folder):
                    candidate(folder, f"{source}_module")
            else:
                limit(f"{source}_module_missing")

    for path in _CONVENTIONAL:
        if _is_directory(entries, path) and _has_descendant(entries, path):
            candidate(path, "conventional")

    directories = tuple(
        DirectoryCandidate(path, tuple(sorted(items, key=_BASES.index)))
        for path, items in sorted(bases.items())
    )
    if directories or any(ref.kind == "script" and ref.exists for ref in refs):
        status, reason = "identified", None
    else:
        status = "insufficient"
        if runtime.working_dir is None and runtime.entrypoint is None and runtime.cmd is None:
            reason = "no_runtime_hints"
        else:
            reason = "hints_unresolved"
    return ApplicationIdentity(status, reason, directories, tuple(refs),
                               environment, tuple(limitations))
