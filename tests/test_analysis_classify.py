import unittest

from crl.analysis.classify import (
    APPLICATION, DEPENDENCY, SYSTEM, UNKNOWN, Ownership, classify_entries, classify_path,
)
from crl.analysis.identify import ApplicationIdentity, DirectoryCandidate, RuntimeEnvironment


def identity(*directories):
    return ApplicationIdentity(
        "identified", None,
        tuple(DirectoryCandidate(path, bases) for path, bases in directories),
        (), RuntimeEnvironment("linux/arm64", (), ()), (),
    )


class ClassifyTests(unittest.TestCase):
    def test_dependency_paths_win_over_application_directories(self):
        app = identity(("app", ("working_dir",)))
        cases = {
            "usr/local/lib/python3.11/site-packages/pkg/mod.py": "dependency_segment:site-packages",
            "usr/lib/python3/dist-packages/pkg/mod.py": "dependency_segment:dist-packages",
            "app/node_modules/lib/index.js": "dependency_segment:node_modules",
            "app/.venv/lib/python3.11/site-packages/x.py": "dependency_segment:site-packages",
            "app/venv/lib/python3.11/site-packages/x.py": "dependency_segment:site-packages",
            "opt/venv/bin/python3": "dependency_path:virtualenv",
        }
        for path, basis in cases.items():
            with self.subTest(path=path):
                result = classify_path(path, app)
                self.assertEqual(result, Ownership(DEPENDENCY, basis))

    def test_application_directory_and_longest_prefix(self):
        app = identity(("app", ("working_dir", "conventional")), ("app/sub", ("entrypoint_script",)))
        self.assertEqual(classify_path("app/main.py", app),
                         Ownership(APPLICATION, "application_directory:working_dir"))
        self.assertEqual(classify_path("app/sub/module.py", app),
                         Ownership(APPLICATION, "application_directory:entrypoint_script"))
        self.assertEqual(classify_path("usr/share/nginx/html/index.html",
                                       identity(("usr/share/nginx/html", ("working_dir",)))),
                         Ownership(APPLICATION, "application_directory:working_dir"))

    def test_system_and_runtime_paths(self):
        app = identity()
        cases = {
            "usr/bin/python3.11": "system_prefix:usr",
            "etc/os-release": "system_prefix:etc",
            "bin/sh": "system_prefix:bin",
            "var/lib/dpkg/status": "system_prefix:var",
            "opt/python/lib/python3.11/encodings/__init__.py": "runtime_library:python",
            "usr/lib/python3.13/venv/__init__.py": "runtime_library:python",
        }
        for path, basis in cases.items():
            with self.subTest(path=path):
                self.assertEqual(classify_path(path, app), Ownership(SYSTEM, basis))

    def test_unknown_is_retained_without_name_heuristics(self):
        app = identity()
        for path in ("opt/custom/tool.bin", "data/blob", "home/user/x",
                     "custom/platform-api/main.py", "custom/python-service-a/main.py"):
            with self.subTest(path=path):
                self.assertEqual(classify_path(path, app), Ownership(UNKNOWN, "unclassified"))
        for path in ("", "../x", "a\\b", "a\x00b"):
            with self.subTest(path=path[:8]):
                self.assertEqual(classify_path(path, app), Ownership(UNKNOWN, "invalid_path"))
        self.assertEqual(classify_path("/app/main.py", identity(("app", ("working_dir",)))),
                         Ownership(APPLICATION, "application_directory:working_dir"))

    def test_batch_is_sorted_and_deterministic(self):
        app = identity(("app", ("working_dir",)))
        entries = {
            "app/main.py": object(),
            "usr/bin/python3": object(),
            "opt/custom/x": object(),
        }
        first = classify_entries(entries, app)
        second = classify_entries(dict(reversed(list(entries.items()))), app)
        self.assertEqual(first, second)
        self.assertEqual([path for path, _ in first],
                         ["app/main.py", "opt/custom/x", "usr/bin/python3"])
        self.assertEqual([item.category for _, item in first], [APPLICATION, UNKNOWN, SYSTEM])


if __name__ == "__main__":
    unittest.main()
