import gzip
import hashlib
import io
import json
import os
import sqlite3
import threading
import time
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from crl.analysis.fetch import FetchError, fetch_image
from crl.analysis.rootfs import RootfsError, merged_rootfs
from crl.analysis.workspace import Limits, WorkspaceError, prepare_image
from tests.test_analysis_rootfs import archive
from crl.config_v2 import AdapterV2, CredentialConfig, LimitsV2
from crl.config_v2_assembly import DictSecretResolver
from crl.oci_manifest_resolution import (
    MEDIA_TYPE_DOCKER_LIST, MEDIA_TYPE_DOCKER_MANIFEST, MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST,
)
from crl.oci_transport import OciTransport, OciTransportError

CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar"
PLATFORM = {"os": "linux", "architecture": "arm64"}


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


class FetchTest(unittest.TestCase):
    def setUp(self):
        self.objects = {}
        self.requests = []
        self.length = None
        self.data = b"x" * 140000
        self.layer = self.add(LAYER, self.data)
        self.config = self.add(CONFIG, PLATFORM)
        self.manifest = dict(schemaVersion=2, config=self.config, layers=[self.layer])
        self.child = self.add(MEDIA_TYPE_OCI_MANIFEST, self.manifest)
        self.child["platform"] = PLATFORM
        owner = self

        class Registry(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                owner.requests.append(self.path)
                item = owner.objects.get(self.path)
                if item is None:
                    self.send_error(404)
                    return
                media, body = item
                self.send_response(200)
                self.send_header("Content-Type", media)
                if media == LAYER and owner.length is not None:
                    self.send_header("Content-Length", str(owner.length))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), Registry)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.uri = f"oci://127.0.0.1:{server.server_port}/team/sub/app"
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.execute("CREATE TABLE scope_repositories(repository_uri TEXT, adapter_id TEXT)")
        self.conn.execute("INSERT INTO scope_repositories VALUES (?, 'a')", (self.uri,))
        adapter = AdapterV2("a", "builtin.oci-distribution.v1", "oci", None, None,
                            f"http://127.0.0.1:{server.server_port}", True, None,
                            CredentialConfig("none"), (), ())
        self.doc = SimpleNamespace(adapter_by_id={"a": adapter}, limits=LimitsV2(2, 4096, 1, 5, 1))

    def add(self, media, obj):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        kind = "manifests" if media in (MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST,
                                      MEDIA_TYPE_DOCKER_LIST, MEDIA_TYPE_DOCKER_MANIFEST) else "blobs"
        self.objects[f"/v2/team/sub/app/{kind}/{digest(body)}"] = (media, body)
        return dict(mediaType=media, digest=digest(body), size=len(body))

    def index(self, *children):
        return self.add(MEDIA_TYPE_OCI_INDEX, dict(schemaVersion=2, manifests=children))["digest"]

    def fetch(self, root, **kwargs):
        return fetch_image(self.conn, self.doc, DictSecretResolver(),
                           repository_uri=kwargs.pop("uri", self.uri),
                           root_digest=root, platform=kwargs.pop("platform", "linux/arm64"),
                           max_layer_bytes=kwargs.pop("limit", 150000), **kwargs)

    def reject(self, root, code, **kwargs):
        with self.assertRaises(FetchError) as exc:
            with self.fetch(root, **kwargs):
                self.fail("invalid image exposed")
        self.assertEqual(exc.exception.code, code)

    def test_scope_binding_digest_and_platform_before_network(self):
        root = self.child["digest"]
        self.reject(root, "out_of_scope", uri=self.uri + "2")
        self.reject("latest", "invalid_request")
        self.reject(root, "invalid_request", platform="unknown/unknown")
        self.reject(root, "invalid_request", platform="linux/../x")
        self.doc.adapter_by_id["a"] = replace(self.doc.adapter_by_id["a"], registry_origin="https://other.test")
        self.reject(root, "route_mismatch")
        self.assertEqual(self.requests, [])

    @patch("subprocess.run", side_effect=AssertionError)
    def test_single_and_index_stream_larger_than_object_limit(self, run):
        for root in (self.child["digest"], self.index(self.child)):
            with self.fetch(root) as image:
                self.assertEqual(image.root_digest, root)
                self.assertEqual(image.manifest_digest, self.child["digest"])
                self.assertEqual(image.platform, "linux/arm64")
                path = image.layers[0].path
                self.assertEqual(path.read_bytes(), self.data)
            self.assertFalse(path.exists())
        run.assert_not_called()
        self.assertTrue(all("/sha256:" in path for path in self.requests))

    def analysis_target(self, *files):
        config = self.add(CONFIG, dict(PLATFORM, variant="v8", config={
            "WorkingDir": "/app", "Env": ["PRIVATE=omit-me"]}))
        layer = self.add(LAYER, archive(*files))
        return self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, config=config, layers=[layer]))

    def generate(self, root, **changes):
        from crl.analysis.evidence import generate_bandit_evidence
        with TemporaryDirectory() as tmp:
            args = dict(repository_uri=self.uri, root_digest=root, platform="linux/arm64",
                        executable=Path(os.environ.get("CRL_TEST_BANDIT", "/missing/bandit")))
            args.update(changes)
            result = generate_bandit_evidence(self.conn, self.doc, DictSecretResolver(),
                                               workspace=Path(tmp), **args)
            self.assertFalse(list(Path(tmp).rglob("crl-image-*")))
            return result

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_analysis_statement_single_and_index(self):
        from crl.analysis.bandit_binding import RULES_AND_CONFIG_SHA256
        from crl.evidence_types import observation_group_for_target
        child = self.analysis_target(("app/private.py", b"assert True, 'omit-me'"),
                                     ("app/broken.py", b"def broken("))
        for root in (child["digest"], self.index(dict(child, platform=PLATFORM))):
            result = self.generate(root)
            self.assertEqual(result.statement_sha256, hashlib.sha256(result.statement).hexdigest())
            doc = json.loads(result.statement)
            self.assertEqual(doc["_type"], "https://in-toto.io/Statement/v1")
            self.assertEqual(doc["subject"], [{"name": self.uri[6:], "digest": {"sha256": root[7:]}}])
            p = doc["predicate"]
            self.assertEqual(observation_group_for_target(doc["predicateType"], p["producer"],
                                                         "crl_observation"), "application")
            self.assertEqual(p["platform"], "linux/arm64/v8")
            self.assertEqual(p["manifestDigest"], child["digest"])
            self.assertEqual(p["tool"], {"name": "bandit", "version": "1.9.4"})
            self.assertEqual(p["rulesAndConfigSha256"], RULES_AND_CONFIG_SHA256)
            self.assertLessEqual(p["startedAt"], p["finishedAt"])
            self.assertEqual(p["coverage"]["status"], "partial")
            self.assertEqual(p["findings"][0]["file"], "F2")
            self.assertEqual([f["status"] for f in p["files"]], ["error", "checked"])
            self.assertEqual(p["files"][1]["sha256"], digest(b"assert True, 'omit-me'")[7:])
            for token in (b"omit-me", b"private.py", b"broken.py", b"assert True", b"PRIVATE"):
                self.assertNotIn(token, result.statement)

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_analysis_clean_vs_unchecked(self):
        clean = self.analysis_target(("app/main.py", b"pass"))["digest"]
        result = self.generate(clean)
        predicate = json.loads(result.statement)["predicate"]
        self.assertEqual(predicate["coverage"]["status"], "complete")
        self.assertEqual(predicate["findings"], [])
        broken = self.analysis_target(("app/main.py", b"def broken("))["digest"]
        result = self.generate(broken)
        self.assertEqual(result.coverage["status"], "zero")
        self.assertIsNone(result.statement)
        with patch("crl.analysis.evidence._now", side_effect=["2026-01-02", "2026-01-01"]):
            result = self.generate(clean)
        self.assertEqual(result.error, "invalid_time")
        self.assertIsNone(result.statement)

    def test_analysis_no_false_evidence(self):
        child = self.analysis_target(("app/main.py", b"pass"))
        result = self.generate(child["digest"], executable=Path("/missing/bandit"))
        self.assertEqual(result.error, "tool_error")
        self.assertIsNone(result.statement)
        self.assertIsNone(result.statement_sha256)
        empty = self.generate(self.analysis_target(("app/main.py", b""))["digest"])
        self.assertEqual(empty.execution, "not_run")
        self.assertIsNone(empty.statement)
        for changes in (dict(platform="linux/amd64"), dict(repository_uri=self.uri + "/other")):
            with self.assertRaises(FetchError):
                self.generate(child["digest"], **changes)

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_analysis_replay_after_failure(self):
        from crl.analysis.evidence import generate_bandit_evidence
        workspace = Path(self.enterContext(TemporaryDirectory()))
        root = self.analysis_target(("app/main.py", b"assert True"))["digest"]

        def run():
            try:
                return generate_bandit_evidence(
                    self.conn, self.doc, DictSecretResolver(), workspace=workspace,
                    executable=Path(os.environ["CRL_TEST_BANDIT"]), repository_uri=self.uri,
                    root_digest=root, platform="linux/arm64")
            finally:
                self.assertEqual([p.name for p in (workspace / ".crl-analysis").iterdir()], ["lock"])

        first = run()
        self.assertIsNotNone(first.statement)
        for failure, code in [(TimeoutError(), "timeout"), (ValueError(), "invalid_report")]:
            with patch("crl.analysis.bandit_binding.executor.run_bandit", side_effect=failure):
                failed = run()
            self.assertEqual((failed.execution, failed.error, failed.coverage["status"]),
                             ("failed", code, "unknown"))
            self.assertIsNone(failed.statement)
            self.assertIsNone(failed.statement_sha256)
        with self.conn:
            self.conn.execute("DELETE FROM scope_repositories")
        count = len(self.requests)
        with self.assertRaisesRegex(FetchError, "out_of_scope"):
            run()
        self.assertEqual(len(self.requests), count)
        self.conn.execute("INSERT INTO scope_repositories VALUES (?, 'a')", (self.uri,))
        times = json.loads(first.statement)["predicate"]
        with patch("crl.analysis.evidence._now", side_effect=[times["startedAt"], times["finishedAt"]]):
            self.assertEqual(run().statement, first.statement)
        second = run()
        self.assertNotEqual(first.statement_sha256, second.statement_sha256)
        earlier, later = (json.loads(r.statement) for r in (first, second))
        for key in ("startedAt", "finishedAt"):
            self.assertLess(earlier["predicate"].pop(key), later["predicate"].pop(key))
        self.assertEqual(earlier, later)

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_analysis_trace_by_content_not_file_id(self):
        from crl.analysis.identify import identify_application
        from crl.analysis.manifest import build_manifest
        records = []
        for source in (b"assert True", b"assert False"):
            child = self.analysis_target(("app/main.py", source))
            root = self.index(dict(child, platform=PLATFORM))
            outcome = self.generate(root)
            predicate = json.loads(outcome.statement)["predicate"]
            with TemporaryDirectory() as tmp, self.prepare(Path(tmp), root) as (image, view):
                identity = identify_application(view.entries, image.runtime, image.platform)
                manifest = build_manifest(view, identity)
                self.assertEqual(image.manifest_digest, predicate["manifestDigest"])
                self.assertEqual(manifest.manifest_sha256, "sha256:" + predicate["coverage"]["manifestSha256"])
                finding, = predicate["findings"]
                entry, = (f for f in manifest.files if f.file_id == finding["file"])
                self.assertEqual(view.read_bytes(entry.path, 1024), source)
                self.assertEqual(predicate["files"], [
                    {"file": entry.file_id, "sha256": digest(source)[7:], "status": "checked"}])
                records.append((root, image.manifest_digest, manifest.manifest_sha256,
                                entry.sha256, outcome.statement_sha256))
        for old, new in zip(*records):
            self.assertNotEqual(old, new)

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_analysis_excluded_content_bound_to_manifest(self):
        reports = []
        for data in (b"one", b"two"):
            target = self.analysis_target(("app/main.py", b"pass"), ("app/z.pyc", data))
            reports.append(json.loads(self.generate(target["digest"]).statement)["predicate"])
        lhs, rhs = reports
        self.assertEqual(lhs["files"], rhs["files"])
        self.assertEqual(lhs["coverage"]["excluded"], {"python_bytecode": 1})
        self.assertNotEqual(lhs["coverage"]["manifestSha256"], rhs["coverage"]["manifestSha256"])

    def test_index_to_merged_view(self):
        lower = self.add(LAYER, archive(("app/old", b"old"), ("app/keep", b"one")))
        upper = self.add(LAYER+"+gzip", gzip.compress(archive(("app/.wh.old", b""), ("app/new", b"two"))))
        child = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, layers=[lower, upper]))
        root = self.index(dict(child, platform=PLATFORM))
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            with self.fetch(root, workspace=workspace) as image:
                with merged_rootfs(image, workspace=workspace) as view:
                    self.assertEqual(set(view.entries), {"app/keep", "app/new"})
                    self.assertEqual(view.read_bytes("app/new", 3), b"two")
                    self.assertEqual(view.read_bytes("app/keep", 3), b"one")
                    self.assertEqual(view.entries["app/new"].layer_digest, upper["digest"])
            self.assertEqual(list(workspace.iterdir()), [])

    def prepare(self, workspace, root, **limits):
        return prepare_image(self.conn, self.doc, DictSecretResolver(), workspace=workspace,
                             repository_uri=self.uri, root_digest=root, platform="linux/arm64",
                             limits=Limits(**limits))

    def test_combined_space_and_entry_limits(self):
        raw = archive(("a", b"one"))
        lower = self.add(LAYER, raw)
        upper = self.add(LAYER+"+gzip", gzip.compress(archive(("a", b"two"))))
        root = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, layers=[lower, upper]))["digest"]
        stored = lower["size"] + upper["size"]
        total = stored + 2 * len(raw)
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            for limits, error, code in (
                (dict(download=stored-1), FetchError, "invalid_descriptor"),
                (dict(total=stored), WorkspaceError, "space_limit"),
                (dict(total=total-1), RootfsError, "expanded_limit"),
                (dict(expanded=len(raw)), RootfsError, "expanded_limit"),
                (dict(entries=1), RootfsError, "entry_limit"),
            ):
                with self.subTest(limits=limits), self.assertRaisesRegex(error, code):
                    with self.prepare(workspace, root, **limits):
                        self.fail("partial view")
                self.assertEqual([p.name for p in workspace.rglob("*")], [".crl-analysis", "lock"])
            with self.prepare(workspace, root, total=total, entries=2) as (image, view):
                self.assertEqual(image.root_digest, root)
                self.assertEqual(view.read_bytes("a", 3), b"two")
            self.assertFalse(image.layers[0].path.exists())

    def test_low_disk_stops_before_network(self):
        with TemporaryDirectory() as tmp, patch("crl.analysis.workspace.shutil.disk_usage",
                                                return_value=SimpleNamespace(free=1)):
            with self.assertRaisesRegex(WorkspaceError, "space_limit"):
                with self.prepare(Path(tmp), self.child["digest"]):
                    self.fail("no space")
        self.assertEqual(self.requests, [])

    def test_timeout_during_download_and_reuse(self):
        layer = self.add(LAYER, archive(("a", b"one")))
        root = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, layers=[layer]))["digest"]
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            with patch.object(OciTransport, "stream_blob", side_effect=lambda *_: time.sleep(8)):
                with self.assertRaisesRegex(WorkspaceError, "timeout"):
                    with self.prepare(workspace, root, seconds=1):
                        self.fail("expired")
            self.assertFalse(list(workspace.rglob("crl-image-*")))
            with self.prepare(workspace, root) as (_, view):
                self.assertEqual(view.read_bytes("a", 3), b"one")

    def test_auto_platform(self):
        proof = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, annotations={}))
        proof["platform"] = dict(os="unknown", architecture="unknown")
        self.reject(self.index(self.child, proof), "platform_unresolved", platform=None)
        proof["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
        for root in (self.child["digest"], self.index(proof, self.child)):
            with self.fetch(root, platform=None) as image:
                self.assertEqual(image.platform, "linux/arm64")
                self.assertEqual(image.root_digest, root)
                self.assertEqual(image.manifest_digest, self.child["digest"])
        self.assertFalse(any(proof["digest"] in path for path in self.requests))
        self.reject(self.index(proof), "platform_unresolved", platform=None)
        other = dict(proof, annotations={}, platform=dict(PLATFORM, architecture="amd64"))
        self.reject(self.index(self.child, other), "platform_ambiguous", platform=None)
        bad = self.add(CONFIG, dict(PLATFORM, architecture="unknown"))
        child = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, config=bad))
        self.reject(child["digest"], "platform_unresolved", platform=None)
        self.reject(self.index(dict(child, platform=PLATFORM)), "platform_mismatch", platform=None)

    def test_platform_selection(self):
        other = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, annotations={}))
        other["platform"] = dict(PLATFORM, variant="v9")
        first = dict(self.child, platform=dict(PLATFORM, variant="v8"))
        root = self.index(first, other)
        self.reject(root, "platform_unresolved")
        self.reject(root, "platform_unresolved", platform="linux/amd64")
        with self.fetch(root, platform="linux/arm64/v8") as image:
            self.assertEqual(image.manifest_digest, first["digest"])
        self.reject(self.index(first, {}), "invalid_index")
        self.reject(self.index(first, first), "invalid_index")

    def test_child_and_config_disagreement(self):
        self.reject(self.index(dict(self.child, size=1)), "descriptor_mismatch")
        self.reject(self.child["digest"], "platform_mismatch", platform="linux/amd64")
        self.reject(self.child["digest"], "platform_mismatch", platform="linux/arm64/v9")
        bad = self.add(CONFIG, dict(PLATFORM, architecture="amd64"))
        child = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, config=bad))
        self.reject(self.index(dict(child, platform=PLATFORM)), "platform_mismatch")

    def test_descriptor_bounds_before_download(self):
        for change in (dict(size=True), dict(digest="latest"), dict(mediaType="text/plain"),
                       dict(urls=["https://other.test/layer"]), dict(size=150001)):
            doc = dict(self.manifest, layers=[self.layer, dict(self.layer, **change)])
            self.reject(self.add(MEDIA_TYPE_OCI_MANIFEST, doc)["digest"], "invalid_descriptor")
        self.assertFalse(any("/blobs/" in path for path in self.requests))

    def test_layer_corruption_and_truncation(self):
        path = "/v2/team/sub/app/blobs/" + self.layer["digest"]
        for data, code in ((self.data[:-1], "size_mismatch"), (self.data+b"x", "response_too_large"),
                           (b"y"*len(self.data), "digest_mismatch")):
            self.objects[path] = LAYER, data
            self.reject(self.child["digest"], code)
        self.length = 200000
        self.reject(self.child["digest"], "response_too_large")

    def test_tampered_root_child_config(self):
        for desc, kind in ((self.child, "manifests"), (self.config, "blobs")):
            key = f"/v2/team/sub/app/{kind}/" + desc["digest"]
            saved = self.objects[key]
            self.objects[key] = saved[0], b"{}"
            for root in (self.child["digest"], self.index(self.child)):
                self.reject(root, "digest_mismatch")
            self.objects[key] = saved

    def test_docker_list_and_harbor(self):
        self.doc.adapter_by_id["a"] = replace(self.doc.adapter_by_id["a"], kind="harbor",
                                               implementation="builtin.harbor.v1")
        config = self.add("application/vnd.docker.container.image.v1+json", PLATFORM)
        layer = self.add("application/vnd.docker.image.rootfs.diff.tar.gzip", self.data)
        child = self.add(MEDIA_TYPE_DOCKER_MANIFEST, dict(self.manifest, config=config, layers=[layer]))
        child["platform"] = PLATFORM
        root = self.add(MEDIA_TYPE_DOCKER_LIST, dict(schemaVersion=2, manifests=[child]))
        with self.fetch(root["digest"]) as image:
            self.assertEqual(image.layers[0].digest, layer["digest"])

    def test_order_and_cleanup(self):
        second = self.add(LAYER, b"second")
        root = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, layers=[self.layer, second]))
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            with self.assertRaises(InterruptedError):
                with self.fetch(root["digest"], workspace=workspace) as image:
                    self.assertEqual([x.path.read_bytes() for x in image.layers], [self.data, b"second"])
                    raise InterruptedError()
            self.assertEqual(list(workspace.iterdir()), [])
            self.objects["/v2/team/sub/app/blobs/" + second["digest"]] = LAYER, b"broken"
            self.reject(root["digest"], "digest_mismatch", workspace=workspace)
            self.assertEqual(list(workspace.iterdir()), [])

    def test_missing_credential_stops_before_request(self):
        credential = CredentialConfig("bearer_env", token_env="TEST_ONLY")
        self.doc.adapter_by_id["a"] = replace(self.doc.adapter_by_id["a"], registry_credential=credential)
        self.reject(self.child["digest"], "route_mismatch")
        self.assertEqual(self.requests, [])

    def test_wrong_child_type_and_config_size(self):
        self.reject(self.index(dict(self.child, mediaType=MEDIA_TYPE_DOCKER_MANIFEST)),
                    "descriptor_mismatch")
        root = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, config=dict(self.config, size=1)))
        self.reject(root["digest"], "descriptor_mismatch")

    def test_sanitized_runtime_hints(self):
        config = self.add(CONFIG, dict(
            PLATFORM, config={
                "WorkingDir": "/app",
                "Entrypoint": ["/usr/local/bin/python", "-m", "app.main", "--token", "secret-value"],
                "Cmd": ["--password=secret-value"], "Env": ["SECRET=secret-value"],
            },
        ))
        root = self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, config=config))["digest"]
        with self.fetch(root) as image:
            self.assertEqual(image.runtime.working_dir, "/app")
            self.assertEqual(image.runtime.entrypoint.modules, ("app.main",))
            self.assertNotIn("secret-value", repr(image.runtime))
            self.assertNotIn("SECRET", repr(image.runtime))

    def test_limits_and_unsupported_document(self):
        self.reject(self.child["digest"], "invalid_descriptor", limit=len(self.data)-1)
        for change in (dict(layers=[{}]*129), dict(schemaVersion=1), dict(artifactType="other")):
            self.reject(self.add(MEDIA_TYPE_OCI_MANIFEST, dict(self.manifest, **change))["digest"],
                        "invalid_manifest")
        self.assertFalse(any("/blobs/" in path for path in self.requests))


class StreamRetryTest(unittest.TestCase):
    @patch("crl.oci_transport._build_no_redirect_opener")
    def test_partial_response_retry_resets_output_and_hash(self, opener):
        class Response(io.BytesIO):
            headers = {}

            def read(self, size):
                if self.tell() and self.getvalue() == b"partial":
                    raise OSError()
                return super().read(size)

        opener.return_value.open.side_effect = [Response(b"partial"), Response(b"complete")]
        client = OciTransport("https://example.test", "https://example.test", "team/app",
                              sleep_fn=lambda _: None)
        output = io.BytesIO()
        client.stream_blob(digest(b"complete"), 8, output)
        self.assertEqual(output.getvalue(), b"complete")
        self.assertEqual(opener.return_value.open.call_count, 2)

    @patch("crl.oci_transport._build_no_redirect_opener")
    def test_disk_failure_is_not_retried(self, opener):
        class Full(io.BytesIO):
            def write(self, data):
                raise OSError("disk full")

        response = io.BytesIO(b"data")
        response.headers = {}
        opener.return_value.open.return_value = response
        client = OciTransport("https://example.test", "https://example.test", "team/app",
                              sleep_fn=lambda _: None)
        with self.assertRaises(OciTransportError) as exc:
            client.stream_blob(digest(b"data"), 4, Full())
        self.assertEqual(exc.exception.code, "write_failed")
        self.assertEqual(opener.return_value.open.call_count, 1)

    def test_transient_error_after_token_refresh(self):
        client = OciTransport("https://example.test", "https://example.test", "team/app",
                              sleep_fn=lambda _: None)
        replies = [OciTransportError("http_401", "auth", 401),
                   OciTransportError("http_5xx", "unavailable", 503), (b"", {})]
        with patch.object(client, "_handle_401_challenge", return_value="ok"), \
                patch.object(client, "_do_single_get", side_effect=replies) as request:
            client.stream_blob(digest(b"data"), 4, io.BytesIO())
        self.assertEqual(request.call_count, 3)
