import unittest

from crl.analysis.analyzability import (
    BINARY, BYTECODE, NON_REGULAR, OTHER, SOURCE, detect_file_format,
)


class AnalyzabilityTests(unittest.TestCase):
    def test_python_source_is_supported_regular_file_only(self):
        for path in ("app/main.py", "app/MAIN.PY", "app/module.py"):
            with self.subTest(path=path):
                result = detect_file_format(path, "file")
                self.assertEqual((result.form, result.language, result.supported, result.reason),
                                 (SOURCE, "python", True, "python_source"))
        for kind in ("symlink", "hardlink", "directory", "character_device"):
            with self.subTest(kind=kind):
                result = detect_file_format("app/main.py", kind)
                self.assertEqual((result.form, result.supported), (NON_REGULAR, False))
                self.assertEqual(result.reason, f"non_regular_{kind}")

    def test_bytecode_and_binary_recognition(self):
        pe = (b"MZ" + b"\x00" * 58 + (0x40).to_bytes(4, "little") + b"PE\x00\x00")
        cases = [
            ("app/__pycache__/main.cpython-311.pyc", "file", b"", BYTECODE, "python", "python_bytecode"),
            ("app/legacy.pyo", "file", b"", BYTECODE, "python", "python_bytecode"),
            ("app/Main.class", "file", b"", BYTECODE, "java", "java_bytecode"),
            ("app/program", "file", b"\x7fELF" + b"\x00" * 4, BINARY, None, "binary_magic"),
            ("app/backend", "file", b"\xcf\xfa\xed\xfe" + b"\x00" * 4, BINARY, None, "binary_magic"),
            ("app/tool.exe", "file", pe, BINARY, None, "binary_magic"),
            ("lib/libc.so.6", "file", b"", BINARY, None, "binary_extension"),
            ("app/addon.node", "file", b"", BINARY, None, "binary_extension"),
            ("app/module.wasm", "file", b"\x00asm\x01\x00\x00\x00", BYTECODE, "wasm", "wasm_bytecode"),
            ("data/blob", "file", b"abc\x00def", BINARY, None, "binary_content"),
        ]
        for path, kind, header, form, language, reason in cases:
            with self.subTest(path=path):
                result = detect_file_format(path, kind, header)
                self.assertEqual((result.form, result.language, result.supported, result.reason),
                                 (form, language, False, reason))

    def test_python_source_starting_with_mz_is_not_binary(self):
        for path, header in (("app/main.py", b"MZ = 1\n"),
                             ("app/upper.py", b"MZ_HEADER = b'MZ'\n")):
            with self.subTest(path=path):
                result = detect_file_format(path, "file", header)
                self.assertEqual((result.form, result.language, result.supported, result.reason),
                                 (SOURCE, "python", True, "python_source"))

    def test_other_source_languages_and_other_files_are_limited(self):
        cases = {
            "web/app.js": "source_language_javascript",
            "web/component.tsx": "source_language_typescript",
            "bin/start.sh": "source_language_shell",
            "src/Main.java": "source_language_java",
            "cmd/main.go": "source_language_go",
            "app/stub.pyi": "python_stub",
            "dist/pkg.whl": "archive",
            "etc/config.yaml": "unknown_format",
            "app/README": "unknown_format",
        }
        for path, reason in cases.items():
            with self.subTest(path=path):
                result = detect_file_format(path, "file")
                self.assertFalse(result.supported)
                self.assertEqual(result.reason, reason)
                if path.endswith((".js", ".tsx", ".sh", ".java", ".go", ".pyi")):
                    self.assertEqual(result.form, SOURCE)
                else:
                    self.assertEqual(result.form, OTHER)


if __name__ == "__main__":
    unittest.main()
