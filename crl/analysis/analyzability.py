"""Pure file-format and first-phase analyzability recognition."""

from dataclasses import dataclass

SOURCE = "source"
BYTECODE = "bytecode"
BINARY = "binary"
OTHER = "other"
NON_REGULAR = "non_regular"
MAX_SOURCE_BYTES = 1024 * 1024

_SOURCE_LANGUAGES = {
    ".py": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".sh": "shell", ".bash": "shell", ".java": "java", ".go": "go", ".rb": "ruby",
    ".php": "php", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".cs": "csharp", ".rs": "rust", ".kt": "kotlin", ".swift": "swift",
    ".scala": "scala", ".lua": "lua", ".pl": "perl",
}
_BINARY_EXTENSIONS = {
    ".so", ".dll", ".dylib", ".exe", ".o", ".a", ".bin", ".elf", ".node",
    ".ko", ".img", ".sys", ".com",
}
_ARCHIVE_EXTENSIONS = {
    ".jar", ".war", ".zip", ".whl", ".tar", ".tgz", ".gz", ".bz2", ".xz",
    ".7z", ".rar", ".zst",
}
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
)


@dataclass(frozen=True, slots=True)
class FileFormat:
    form: str
    language: str | None
    supported: bool
    reason: str


def _suffix(basename: str) -> str:
    if "." not in basename or basename.startswith(".") and basename.count(".") == 1:
        return ""
    return "." + basename.rsplit(".", 1)[-1].lower()


def _pe_header(header: bytes) -> bool:
    if len(header) < 0x40 or header[:2] != b"MZ":
        return False
    offset = int.from_bytes(header[0x3c:0x40], "little")
    if offset == 0 or offset + 4 > len(header):
        return False
    return header[offset:offset + 4] == b"PE\x00\x00"


def detect_file_format(path: str, kind: str, header: bytes = b"") -> FileFormat:
    if not isinstance(kind, str) or kind != "file":
        shown = kind if isinstance(kind, str) and kind else "unknown"
        return FileFormat(NON_REGULAR, None, False, f"non_regular_{shown}")
    if not isinstance(path, str) or not path:
        return FileFormat(OTHER, None, False, "unknown_format")
    header = header if isinstance(header, (bytes, bytearray)) else b""
    basename = path.rsplit("/", 1)[-1]
    suffix = _suffix(basename)
    if suffix in (".pyc", ".pyo"):
        return FileFormat(BYTECODE, "python", False, "python_bytecode")
    if suffix == ".class":
        return FileFormat(BYTECODE, "java", False, "java_bytecode")
    if header.startswith(b"\x7fELF") or _pe_header(header) or header.startswith(_MACHO_MAGICS):
        return FileFormat(BINARY, None, False, "binary_magic")
    if header.startswith(b"\x00asm") or suffix == ".wasm":
        return FileFormat(BYTECODE, "wasm", False, "wasm_bytecode")
    if suffix == ".py":
        return FileFormat(SOURCE, "python", True, "python_source")
    if suffix == ".pyi":
        return FileFormat(SOURCE, "python", False, "python_stub")
    if suffix in _SOURCE_LANGUAGES:
        language = _SOURCE_LANGUAGES[suffix]
        return FileFormat(SOURCE, language, False, f"source_language_{language}")
    if suffix in _BINARY_EXTENSIONS or suffix == ".so" or ".so." in basename:
        return FileFormat(BINARY, None, False, "binary_extension")
    if suffix in _ARCHIVE_EXTENSIONS:
        return FileFormat(OTHER, None, False, "archive")
    if b"\x00" in header:
        return FileFormat(BINARY, None, False, "binary_content")
    return FileFormat(OTHER, None, False, "unknown_format")
