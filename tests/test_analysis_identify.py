import unittest
from types import SimpleNamespace

from crl.analysis.identify import (
    CommandHint, RuntimeConfig, identify_application, parse_runtime_config,
)


def entry(kind="file"):
    return SimpleNamespace(kind=kind, size=0)


class RuntimeConfigTests(unittest.TestCase):
    def test_sanitizes_and_drops_sensitive_values(self):
        document = {
            "os": "linux", "architecture": "arm64",
            "config": {
                "WorkingDir": "/app/",
                "Env": ["DB_PASSWORD=hunter2"],
                "Entrypoint": ["/usr/local/bin/python", "-m", "app.main", "--token", "tok-secret"],
                "Cmd": ["python", "--password=secret-value", "run.py"],
                "ArgsEscaped": True,
            },
        }
        runtime = parse_runtime_config(document)
        self.assertEqual(runtime.working_dir, "/app")
        self.assertEqual(runtime.entrypoint, CommandHint("/usr/local/bin/python", (), ("app.main",), False))
        self.assertIsNone(runtime.cmd)
        self.assertEqual(runtime.issues, ())
        text = repr(runtime)
        for secret in ("hunter2", "tok-secret", "secret-value", "password"):
            self.assertNotIn(secret, text)

    def test_entrypoint_and_cmd_are_combined_without_retaining_arguments(self):
        runtime = parse_runtime_config({"config": {
            "Entrypoint": ["python"],
            "Cmd": ["/custom/main.py", "--input", "/data/input.py", "--token", "secret.py"],
        }})
        self.assertEqual(runtime.entrypoint, CommandHint("python", ("/custom/main.py",), (), False))
        self.assertIsNone(runtime.cmd)
        self.assertNotIn("/data/input.py", repr(runtime))
        self.assertNotIn("secret.py", repr(runtime))

    def test_python_option_boundaries_do_not_promote_script_arguments(self):
        for flags in (["--"], ["-Wignore"], ["-Xutf8"], ["-I", "-W", "ignore", "--"]):
            with self.subTest(flags=flags):
                runtime = parse_runtime_config({"config": {
                    "Entrypoint": ["python3", *flags],
                    "Cmd": ["/custom/main.py", "SYNTH_TOKEN.py"],
                }})
                self.assertEqual(runtime.entrypoint.scripts, ("/custom/main.py",))
                self.assertNotIn("SYNTH_TOKEN", repr(runtime))

    def test_unknown_python_options_do_not_guess_operands(self):
        for token in ("--unknown", "-Z", "-cprint(1)"):
            with self.subTest(token=token):
                runtime = parse_runtime_config({"config": {
                    "Cmd": ["python", token, "ignored", "SYNTH_TOKEN.py"],
                }})
                self.assertNotIn("SYNTH_TOKEN", repr(runtime))
                self.assertEqual(runtime.cmd.scripts, ())

    def test_only_primary_entrypoint_script_or_module_is_kept(self):
        runtime = parse_runtime_config({"config": {
            "Entrypoint": ["python", "/app/main.py", "--input", "/data/input.py"],
        }})
        self.assertEqual(runtime.entrypoint, CommandHint("python", ("/app/main.py",), (), False))
        split = parse_runtime_config({"config": {
            "Entrypoint": ["python", "-m"], "Cmd": ["app.main", "--port", "8000"],
        }})
        self.assertEqual(split.entrypoint, CommandHint("python", (), ("app.main",), False))

    def test_sensitive_argument_forms_are_not_extracted(self):
        cases = [
            ({"Entrypoint": ["python", "/app/main.py", "--token", "AKIA:secret"]},
             CommandHint("python", ("/app/main.py",), (), False)),
            ({"Entrypoint": ["python", "/app/main.py", "secret.py"]},
             CommandHint("python", ("/app/main.py",), (), False)),
            ({"Entrypoint": ["python", "-c", "print('/secret.py')"]},
             CommandHint("python", (), (), False)),
            ({"Entrypoint": ["cat", "/run/secrets/key.py"]},
             CommandHint("cat", (), (), False)),
            ({"Entrypoint": ["sh", "-c", "curl -H token hidden.py"]},
             CommandHint("sh", (), (), True)),
        ]
        for inner, expected in cases:
            with self.subTest(inner=inner):
                runtime = parse_runtime_config({"config": inner})
                self.assertEqual(runtime.entrypoint, expected)
                self.assertNotIn("secret", repr(runtime).lower())
                self.assertNotIn("hidden", repr(runtime))

    def test_absolute_script_path_is_kept_without_arguments(self):
        runtime = parse_runtime_config({
            "config": {"Entrypoint": ["/usr/local/bin/python", "/app/main.py", "--token", "hidden"]},
        })
        self.assertEqual(runtime.entrypoint, CommandHint("/usr/local/bin/python", ("/app/main.py",), (), False))
        self.assertNotIn("hidden", repr(runtime))

    def test_shell_and_module_specs_never_expose_arguments(self):
        shell = parse_runtime_config({"config": {
            "Entrypoint": ["/bin/sh", "-c", "curl -H 'Authorization: Bearer hidden'"],
        }})
        self.assertEqual(shell.entrypoint, CommandHint("/bin/sh", (), (), True))
        for secret in ("Authorization", "Bearer", "hidden"):
            self.assertNotIn(secret, repr(shell))
        server = parse_runtime_config({"config": {
            "Cmd": ["gunicorn", "--bind", "0.0.0.0:8000", "app.wsgi:application"],
        }})
        self.assertEqual(server.cmd, CommandHint("gunicorn", (), ("app.wsgi",), False))
        for secret in ("0.0.0.0", "8000"):
            self.assertNotIn(secret, repr(server))

    def test_invalid_hints_are_dropped_with_stable_issues(self):
        for value in ("app", "/a/../b", "/a//b", "/a\nb", "/" + "x" * 4096, ["/app"], 7):
            with self.subTest(value=type(value).__name__):
                runtime = parse_runtime_config({"config": {"WorkingDir": value}})
                self.assertIsNone(runtime.working_dir)
                self.assertIn("working_dir_invalid", runtime.issues)
        for value in ("python", ["python", 1], ["x"] * 65, [""]):
            with self.subTest(value=type(value).__name__):
                runtime = parse_runtime_config({"config": {"Entrypoint": value}})
                self.assertIsNone(runtime.entrypoint)
                self.assertIn("entrypoint_invalid", runtime.issues)
        self.assertEqual(parse_runtime_config({"config": {"WorkingDir": "/"}}),
                         RuntimeConfig("/", None, None, ()))
        self.assertEqual(parse_runtime_config(None), RuntimeConfig(None, None, None, ("config_invalid",)))
        self.assertEqual(parse_runtime_config({"config": "bad"}),
                         RuntimeConfig(None, None, None, ("config_invalid",)))
        self.assertEqual(parse_runtime_config({"WorkingDir": "/ignored"}),
                         RuntimeConfig(None, None, None, ()))


class IdentifyTests(unittest.TestCase):
    def test_directories_entrypoints_and_runtime(self):
        entries = {
            "app/main.py": entry(),
            "usr/local/bin/python3.11": entry(),
            "usr/local/lib/python3.11": entry("directory"),
            "etc/os-release": entry(),
        }
        runtime = RuntimeConfig(
            "/app",
            CommandHint("/usr/local/bin/python", ("main.py",), (), False),
            CommandHint(None, (), ("main",), False),
        )
        identity = identify_application(entries, runtime, "linux/arm64")
        self.assertEqual(identity.status, "identified")
        self.assertIsNone(identity.reason)
        self.assertEqual([(d.path, d.bases) for d in identity.directories],
                         [("app", ("working_dir", "entrypoint_script", "cmd_module", "conventional"))])
        self.assertEqual(identity.entrypoints, (
            type(identity.entrypoints[0])("entrypoint", "executable", "/usr/local/bin/python", False),
            type(identity.entrypoints[0])("entrypoint", "script", "app/main.py", True),
            type(identity.entrypoints[0])("cmd", "module", "main", True),
        ))
        self.assertEqual(identity.runtime.platform, "linux/arm64")
        self.assertEqual(identity.runtime.python_interpreters, ("usr/local/bin/python3.11",))
        self.assertEqual(identity.runtime.python_versions, ("3.11",))

    def test_empty_conventional_directory_is_not_an_application(self):
        identity = identify_application({"srv": entry("directory")}, RuntimeConfig(), "linux/arm64")
        self.assertEqual((identity.status, identity.reason), ("insufficient", "no_runtime_hints"))
        self.assertEqual(identity.directories, ())
        empty = identify_application({"home/nonroot": entry("directory")},
                                     RuntimeConfig("/home/nonroot"), "linux/arm64")
        self.assertEqual((empty.status, empty.reason), ("insufficient", "hints_unresolved"))
        self.assertIn("working_dir_empty", empty.limitations)

    def test_combined_entrypoint_and_cmd_locates_only_primary_script_directory(self):
        entries = {"custom/main.py": entry(), "data/input.py": entry()}
        for inner in (
            {"Entrypoint": ["python"], "Cmd": ["/custom/main.py", "--input", "/data/input.py"]},
            {"Entrypoint": ["python", "/custom/main.py", "--input", "/data/input.py"]},
        ):
            with self.subTest(inner=inner):
                runtime = parse_runtime_config({"config": inner})
                identity = identify_application(entries, runtime, "linux/arm64")
                self.assertEqual(identity.status, "identified")
                self.assertEqual([(d.path, d.bases) for d in identity.directories],
                                 [("custom", ("entrypoint_script",))])

    def test_implicit_parent_directories_are_recognized(self):
        entries = {"opt/service/main.py": entry()}
        runtime = RuntimeConfig("/opt/service", None, None)
        identity = identify_application(entries, runtime, "linux/arm64")
        self.assertEqual(identity.status, "identified")
        self.assertEqual([d.path for d in identity.directories], ["opt/service"])

    def test_conventional_candidates_and_deterministic_order(self):
        first = {
            "app/main.py": entry(),
            "srv/data": entry(),
            "opt/app/run": entry(),
        }
        second = dict(reversed(list(first.items())))
        runtime = RuntimeConfig("/app", CommandHint(None, ("/app/main.py",), (), False), None)
        a = identify_application(first, runtime, "linux/arm64")
        b = identify_application(second, runtime, "linux/arm64")
        self.assertEqual(a, b)
        self.assertEqual([(d.path, d.bases) for d in a.directories], [
            ("app", ("working_dir", "entrypoint_script", "conventional")),
            ("opt/app", ("conventional",)),
            ("srv", ("conventional",)),
        ])

    def test_insufficient_and_failed_results_are_explicit(self):
        plain = {"etc/os-release": entry()}
        no_hints = identify_application(plain, RuntimeConfig(), "linux/arm64")
        self.assertEqual((no_hints.status, no_hints.reason), ("insufficient", "no_runtime_hints"))
        unresolved = identify_application(
            plain,
            RuntimeConfig("/app", CommandHint("python", ("main.py",), ("app.main",), False), None),
            "linux/arm64",
        )
        self.assertEqual((unresolved.status, unresolved.reason), ("insufficient", "hints_unresolved"))
        self.assertIn("working_dir_missing", unresolved.limitations)
        self.assertIn("entrypoint_script_missing", unresolved.limitations)
        self.assertIn("entrypoint_module_missing", unresolved.limitations)
        empty = identify_application({}, RuntimeConfig("/app", None, None), "linux/arm64")
        self.assertEqual((empty.status, empty.reason), ("insufficient", "empty_filesystem"))
        shell = identify_application(
            plain,
            RuntimeConfig(None, CommandHint("/bin/sh", (), (), True), None),
            "linux/arm64",
        )
        self.assertEqual((shell.status, shell.reason), ("insufficient", "hints_unresolved"))
        self.assertIn("entrypoint_shell_unparsed", shell.limitations)
        for entries, runtime, platform in (
            (None, RuntimeConfig(), "linux/arm64"),
            ([], RuntimeConfig(), "linux/arm64"),
            (plain, None, "linux/arm64"),
            (plain, RuntimeConfig(), "unknown/arm64"),
        ):
            with self.subTest(platform=platform):
                failed = identify_application(entries, runtime, platform)
                self.assertEqual((failed.status, failed.reason), ("failed", "invalid_input"))
                self.assertEqual(failed.directories, ())


if __name__ == "__main__":
    unittest.main()
