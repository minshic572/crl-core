from __future__ import annotations

import json
import unittest
from types import SimpleNamespace

from crl import database
from crl.application_file_index import (
    MAX_FILE_INDEX_BYTES,
    bind_file_index,
    build_file_index,
    decode_file_index,
    encode_file_index,
    insert_file_index,
    read_file_index,
    statement_file_binding,
    validate_relative_path,
)


class FilePathTests(unittest.TestCase):
    def test_accepts_relative_image_paths(self) -> None:
        self.assertEqual(validate_relative_path("app/main.py"), "app/main.py")
        self.assertEqual(validate_relative_path("a"), "a")
        self.assertEqual(validate_relative_path("app/模块.py"), "app/模块.py")
        self.assertEqual(
            validate_relative_path("/".join(["a"] * 64)),
            "/".join(["a"] * 64))

    def test_rejects_unsafe_paths(self) -> None:
        bad = [
            None, "", 1,
            "/app/main.py", "app/", "app//main.py", "app/./main.py",
            "app/../secret.py", "..", ".",
            "app\\main.py", "app/main.py\n", "app/main\x00.py",
            "app/main\x7f.py", "app/\ud800.py", "C:secret.py",
            "a" * 4097, "/".join(["a"] * 65),
        ]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_relative_path(value)


class FileIndexCodecTests(unittest.TestCase):
    def test_builds_index_from_required_manifest_rows(self) -> None:
        rows = [
            SimpleNamespace(
                required=False, file_id="F1", path="lib/x.py",
                sha256="sha256:" + "a" * 64),
            SimpleNamespace(
                required=True, file_id="F2", path="app/main.py",
                sha256="sha256:" + "b" * 64),
            SimpleNamespace(
                required=True, file_id="F3", path="app/broken.py",
                sha256=None),
        ]
        raw = build_file_index(rows)
        self.assertEqual(decode_file_index(raw), [
            {"file": "F2", "path": "app/main.py", "sha256": "b" * 64},
            {"file": "F3", "path": "app/broken.py", "sha256": None},
        ])
        self.assertEqual(
            raw, encode_file_index(decode_file_index(raw)))

    def test_rejects_malformed_and_out_of_bounds_entries(self) -> None:
        valid = {"file": "F1", "path": "app/main.py", "sha256": "a" * 64}
        cases = [
            "not-json", "", "[]", "{}",
            json.dumps([dict(valid, extra=1)]),
            json.dumps([dict(valid, file="F0")]),
            json.dumps([dict(valid, file="X1")]),
            json.dumps([dict(valid, path="../secret.py")]),
            json.dumps([dict(valid, sha256="A" * 64)]),
            json.dumps([dict(valid, sha256="sha256:" + "a" * 64)]),
            json.dumps([valid, dict(valid, path="app/other.py")]),
            json.dumps([valid, dict(valid, file="F2")]),
            "x" * (MAX_FILE_INDEX_BYTES + 1),
        ]
        for raw in cases:
            with self.subTest(raw=raw[:80]):
                with self.assertRaises(ValueError):
                    decode_file_index(raw)
        with self.assertRaises(ValueError):
            encode_file_index([valid] * 4097)
        too_large = [
            {"file": f"F{index + 1}", "path": "a" * 4000 + str(index),
             "sha256": None}
            for index in range(300)
        ]
        with self.assertRaises(ValueError):
            encode_file_index(too_large)

    def test_binds_index_to_statement_files_and_manifest(self) -> None:
        statement = {
            "predicate": {
                "coverage": {"manifestSha256": "c" * 64},
                "files": [
                    {"file": "F1", "status": "checked", "sha256": "a" * 64},
                    {"file": "F2", "status": "error", "sha256": None},
                ],
            }
        }
        manifest, files = statement_file_binding(statement)
        self.assertEqual(manifest, "c" * 64)
        entries = [
            {"file": "F1", "path": "app/main.py", "sha256": "a" * 64},
            {"file": "F2", "path": "app/broken.py", "sha256": None},
        ]
        self.assertEqual(bind_file_index(entries, manifest, files), entries)
        for bad in (
            list(reversed(entries)),
            entries[:1],
            [dict(entries[0], sha256="b" * 64), entries[1]],
            [entries[0], dict(entries[1], path="../x.py")],
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    bind_file_index(bad, manifest, files)
        with self.assertRaises(ValueError):
            bind_file_index(entries, "sha256:" + manifest, files)
        for bad_statement in (
            {}, {"predicate": {}}, {"predicate": {"coverage": {}}},
            {"predicate": {"coverage": {"manifestSha256": "c" * 64},
                           "files": [{"file": "F1", "sha256": "x"}]}},
            {"predicate": {"coverage": {"manifestSha256": "c" * 64},
                           "files": [{"file": "F1", "sha256": None},
                                     {"file": "F1", "sha256": None}]}},
        ):
            with self.subTest(statement=bad_statement):
                with self.assertRaises(ValueError):
                    statement_file_binding(bad_statement)


class FileIndexStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = database.connect(":memory:")
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app', 'app', 'app', 't')")
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES ('art-a', 'app', 'oci://example/app', 'sha256', ?, 'image')",
            ("1" * 64,))
        self.conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, "
            "subject_kind, subject_uri, subject_digest_algorithm, "
            "subject_digest_hex, predicate_type, producer_id, discovery_method, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json, signature_profile) VALUES "
            "('ev-a', 'art-a', 'app', 'ociArtifact', 'oci://example/app', "
            "'sha256', ?, 'pred', 'crl-observation', 'crl_observation', "
            "?, 1, 'objects://sha256/x', ?, 1, 'objects://sha256/x', "
            "'application/vnd.in-toto+json', 't', 't', "
            "'discovered_unverified', '{}', 'unsigned')",
            ("1" * 64, "2" * 64, "2" * 64))
        self.conn.commit()

    def test_insert_read_and_conflict(self) -> None:
        manifest = "c" * 64
        statement_files = [("F1", "a" * 64)]
        files_json = encode_file_index([
            {"file": "F1", "path": "app/main.py", "sha256": "a" * 64},
        ])
        kwargs = {
            "evidence_id": "ev-a", "statement_sha256": "2" * 64,
            "manifest_sha256": manifest, "files_json": files_json,
            "created_at": "t",
        }
        insert_file_index(self.conn, **kwargs)
        insert_file_index(self.conn, **kwargs)
        rows = self.conn.execute(
            "SELECT COUNT(*) FROM application_analysis_file_index").fetchone()
        self.assertEqual(rows[0], 1)
        self.assertEqual(
            read_file_index(
                self.conn, evidence_id="ev-a",
                statement_sha256="2" * 64, manifest_sha256=manifest,
                statement_files=statement_files),
            [{"file": "F1", "path": "app/main.py", "sha256": "a" * 64}])
        self.assertIsNone(read_file_index(
            self.conn, evidence_id="ev-a", statement_sha256="3" * 64,
            manifest_sha256=manifest, statement_files=statement_files))
        self.assertIsNone(read_file_index(
            self.conn, evidence_id="ev-a", statement_sha256="2" * 64,
            manifest_sha256="d" * 64, statement_files=statement_files))
        self.assertIsNone(read_file_index(
            self.conn, evidence_id="ev-a", statement_sha256="2" * 64,
            manifest_sha256=manifest, statement_files=[("F1", "b" * 64)]))
        with self.assertRaisesRegex(
                ValueError, "application_file_index_conflict"):
            insert_file_index(
                self.conn, **dict(kwargs, manifest_sha256="d" * 64))
        self.conn.execute(
            "UPDATE application_analysis_file_index SET files_json = ? "
            "WHERE evidence_id = 'ev-a'",
            (json.dumps([{"file": "F1", "path": "../x", "sha256": "a" * 64}]),))
        self.assertIsNone(read_file_index(
            self.conn, evidence_id="ev-a", statement_sha256="2" * 64,
            manifest_sha256=manifest, statement_files=statement_files))


if __name__ == "__main__":
    unittest.main()
