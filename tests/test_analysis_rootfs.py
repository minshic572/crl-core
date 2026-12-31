import gzip
import hashlib
import io
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from crl.analysis.fetch import Image, Layer
from crl.analysis.rootfs import RootfsError, merged_rootfs

TAR = "application/vnd.oci.image.layer.v1.tar"


def archive(*entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, value in entries:
            info = tarfile.TarInfo(name)
            if isinstance(value, tuple):
                info.type, info.linkname = value
            elif value is None:
                info.type = tarfile.DIRTYPE
            else:
                info.size = len(value)
            tar.addfile(info, io.BytesIO(value) if info.size else None)
    return data.getvalue()


class RootfsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.work = self.base / "work"
        self.work.mkdir()
        self.n = 0

    def layer(self, data, media=TAR):
        self.n += 1
        path = self.base / str(self.n)
        path.write_bytes(data)
        return Layer(path, "sha256:" + hashlib.sha256(data).hexdigest(), media)

    def merge(self, *layers, **kwargs):
        image = Image("oci://example.test/team/app", "root", "manifest", "linux/arm64", layers)
        return merged_rootfs(image, workspace=self.work, **kwargs)

    def reject(self, code, *layers, **kwargs):
        with self.assertRaises(RootfsError) as caught:
            with self.merge(*layers, **kwargs):
                self.fail("invalid view exposed")
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)
        self.assertEqual(list(self.work.iterdir()), [])

    @patch("subprocess.run", side_effect=AssertionError)
    def test_merge_content_and_lifetime(self, run):
        base = self.layer(archive(("./", None), ("./app/a", b"old"), ("app/b", b"keep")))
        upper = self.layer(gzip.compress(archive(("app/a", b"new"), ("empty", b""))), TAR+"+gzip")
        with self.merge(base, upper) as view:
            self.assertEqual(view.read_bytes("app/a", 3), b"new")
            self.assertEqual(view.read_bytes("app/b", 4), b"keep")
            self.assertEqual(view.read_bytes("empty", 0), b"")
            self.assertEqual(view.entries["app/a"].layer_digest, upper.digest)
            self.assertEqual(view.entries["app/b"].size, 4)
            with self.assertRaisesRegex(RootfsError, "file_limit"):
                view.read_bytes("app/a", 2)
            self.assertFalse(any(p.name == "app" for p in self.work.rglob("*")))
        self.assertEqual(list(self.work.iterdir()), [])
        with self.assertRaises(RootfsError):
            view.read_bytes("app/b", 4)
        run.assert_not_called()

    def test_whiteouts_only_hide_lower_entries(self):
        base = self.layer(archive(("app/d/old", b"x"), ("app/b", b"x"), ("app2/b", b"y")))
        for marker in ("app/.wh.d", "app/d/.wh..wh..opq"):
            for entries in ((("app/d/new", b"z"), (marker, b"")), ((marker, b""), ("app/d/new", b"z"))):
                top = self.layer(archive(*entries, ("app/.wh.b", b""), ("app/b", b"new")))
                with self.merge(base, top) as view:
                    self.assertNotIn("app/d/old", view.entries)
                    self.assertEqual(view.read_bytes("app/d/new", 1), b"z")
                    self.assertEqual(view.read_bytes("app/b", 3), b"new")
                    self.assertIn("app2/b", view.entries)
                    self.assertFalse(any(".wh." in key for key in view.entries))
        with self.merge(base, self.layer(archive((".wh..wh..opq", b"")))) as view:
            self.assertFalse(view.entries)

    def test_replacements(self):
        base = self.layer(archive(("a/b", b"x"), ("file", b"y")))
        top = self.layer(archive(("a", b"z"), ("file/", None), ("file/data", b"w")))
        with self.merge(base, top) as view:
            self.assertNotIn("a/b", view.entries)
            self.assertEqual(view.entries["file"].kind, "directory")
            self.assertEqual(view.read_bytes("file/data", 1), b"w")

    def test_never_follow_links(self):
        base = self.layer(archive(("a/old", b"x"), ("source", b"x")))
        links = self.layer(archive(("a", (tarfile.SYMTYPE, "/outside")),
                                   ("b", (tarfile.LNKTYPE, "source"))))
        with self.merge(base, links) as view:
            self.assertNotIn("a/old", view.entries)
            for key, kind in (("a", "symlink"), ("b", "hardlink")):
                self.assertEqual(view.entries[key].kind, kind)
                with self.assertRaisesRegex(RootfsError, "not_regular"):
                    view.read_bytes(key, 100)
        self.reject("invalid_parent", links, self.layer(archive(("a/escape", b"x"))))
        self.reject("invalid_parent", self.layer(archive(("a/x", b"x"), ("a", (tarfile.SYMTYPE, "..")))))

    def test_malformed_names_and_markers(self):
        for path in ("../x", "a/../x", "/absolute", "a\\b", "a//b", "x\ny", "C:/x",
                     "a/.wh.x/y", ".", "a/"*65+"b", "x"*4097):
            with self.subTest(path=path[:24]):
                self.reject("invalid_path", self.layer(archive((path, b"x"))))
        for path, data in ((".wh.", b""), (".wh...", b""), (".wh.x", b"bad"), (".wh..wh.x", b""),
                           (".wh.x", (tarfile.SYMTYPE, "x"))):
            self.reject("invalid_whiteout", self.layer(archive((path, data))))
        self.reject("duplicate_path", self.layer(archive(("a", b"x"), ("./a", b"y"))))

    def test_special_and_limits(self):
        self.reject("unsupported_entry", self.layer(archive(("pipe", (tarfile.FIFOTYPE, "")))))
        one = self.layer(archive(("a", b"x")))
        two = self.layer(gzip.compress(archive(("a", b"y"))), TAR+"+gzip")
        self.reject("entry_limit", one, two, max_entries=1)
        self.reject("expanded_limit", one, two, max_bytes=10240)
        self.reject("expanded_limit", two, max_bytes=10239)

    def test_corrupt_stream_and_no_partial_view(self):
        raw = archive(("a", b"a"*3000))
        good = self.layer(raw)
        for bad in (raw[:1024], raw[:-1], raw + b"x"*512, raw[:3584]+b"!"*512+raw[4096:]):
            self.reject("invalid_archive", good, self.layer(bad))
        for bad in (gzip.compress(raw)[:-2], raw):
            self.reject("invalid_archive", self.layer(bad, TAR+"+gzip"))
        self.reject("unsupported_layer", self.layer(raw, TAR+"+zstd"))
        good.path.write_bytes(archive(("other", b"")))
        self.reject("digest_mismatch", good)

    def test_pax_and_interruption_cleanup(self):
        path = "app/"+"x"*150
        with self.assertRaises(InterruptedError):
            with self.merge(self.layer(archive((path, b"data")))) as view:
                self.assertEqual(view.read_bytes(path, 4), b"data")
                raise InterruptedError()
        self.assertFalse(list(self.work.iterdir()))

    def test_empty_layer_and_file_deletion(self):
        first = self.layer(archive(("app", b"x"), ("app2/keep", b"ok")))
        remove = self.layer(archive((".wh.app", b"")))
        with self.merge(first, self.layer(archive()), remove) as view:
            self.assertEqual(set(view.entries), {"app2/keep"})
            with self.assertRaises(TypeError):
                view.entries["app"] = None

    def test_oversized_metadata_and_trailing_archive(self):
        header = tarfile.TarInfo("metadata")
        header.type = tarfile.XHDTYPE
        header.size = 1024**3
        self.reject("invalid_archive", self.layer(header.tobuf()+bytes(1024)))
        self.reject("invalid_archive", self.layer(archive(("a", b"x")) + archive(("b", b"y"))))

    def test_docker_gzip_and_consumer_limits(self):
        layer = self.layer(gzip.compress(archive(("a", b"x"))),
                           "application/vnd.docker.image.rootfs.diff.tar.gzip")
        self.reject("invalid_limit", layer, max_entries=True)
        with self.merge(layer) as view:
            self.assertEqual(view.read_bytes("a", 1), b"x")
            with self.assertRaisesRegex(RootfsError, "not_regular"):
                view.read_bytes("../anything", 4)

    def test_prefix_read_is_bounded_and_lifetime_scoped(self):
        layer = self.layer(archive(("app/main.py", b"0123456789"), ("empty", b"")))
        with self.merge(layer) as view:
            self.assertEqual(view.read_prefix("app/main.py", 4), b"0123")
            self.assertEqual(view.read_prefix("app/main.py", 100), b"0123456789")
            self.assertEqual(view.read_prefix("empty", 4), b"")
            for limit in (0, -1, True, 65537):
                with self.assertRaisesRegex(RootfsError, "invalid_limit"):
                    view.read_prefix("app/main.py", limit)
            with self.assertRaisesRegex(RootfsError, "not_regular"):
                view.read_prefix("missing", 4)
        with self.assertRaises(RootfsError):
            view.read_prefix("app/main.py", 4)

    def test_streaming_digest_and_lifetime(self):
        data = b"digest-me" * 1000
        layer = self.layer(archive(("app/main.py", data), ("empty", b"")))
        with self.merge(layer) as view:
            self.assertEqual(view.sha256("app/main.py"), "sha256:" + hashlib.sha256(data).hexdigest())
            self.assertEqual(view.sha256("empty"), "sha256:" + hashlib.sha256(b"").hexdigest())
            with self.assertRaisesRegex(RootfsError, "not_regular"):
                view.sha256("missing")
        with self.assertRaises(RootfsError):
            view.sha256("app/main.py")

    def test_dev_character_metadata_never_read_or_created(self):
        def device(path, major, minor):
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w") as tar:
                info = tarfile.TarInfo(path)
                info.type = tarfile.CHRTYPE
                info.devmajor, info.devminor = major, minor
                tar.addfile(info)
            return self.layer(data.getvalue())

        base = self.layer(archive(("dev/null", b"old"), ("app/main.py", b"ok")))
        with self.merge(base, device("dev/null", 1, 3)) as view:
            self.assertEqual(view.entries["dev/null"].kind, "character_device")
            self.assertEqual(view.read_bytes("app/main.py", 2), b"ok")
            self.assertFalse(list(self.work.rglob("null")))
            with self.assertRaisesRegex(RootfsError, "not_regular"):
                view.read_bytes("dev/null", 10)
        self.reject("unsupported_entry", device("dev/null", 0, 0))
        self.reject("unsupported_entry", device("app/main.py", 1, 3))
