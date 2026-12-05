"""Tests for the focused P2-D GitHub Source/CI orchestration (P2-D).

Covers a validated v2 target through adapter composition and temporary
Migration 022 atomic import, plus the two Commit API 409 checkpoint outcomes
through the existing ``imports.fail_sync_run`` (failure-attempt insertion with
NULL success fields when absent; attempt/error update with preserved success
fields when a successful checkpoint exists), the paired Actions
``total_count=0`` authoritative-empty success, assembly fail-loud before side
effects, and zero Source/CI/DQ writes on failure.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.adapters.github import COMMITS_CONFLICT_MESSAGE
from crl.adapters.github_v2_factory import GitHubV2AssemblyError
from crl.collectors.github_client import GitHubTransportError
from crl.config_v2 import load_config_v2
from crl.config_v2_assembly import DictSecretResolver
from crl.github_source_sync import (
    COLLECTOR,
    GitHubSyncError,
    run_github_source_ci_sync,
    run_source_ci_sync,
)
from crl.imports import begin_sync_run

_LEGACY_TARGET_KEY = "github:app"
from tests.adapter_contracts import (
    GitHubRecordingTransport,
    load_github_fixture,
    route_github_ok,
)

_OWNER = "acme"
_REPO = "app"
_TOKEN_ENV = "CRL_GITHUB_READ_TOKEN"


def _base_config() -> dict:
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": "data",
            "listen_host": "127.0.0.1",
            "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 15,
            "max_response_bytes": 1048576,
            "max_pages": 20,
            "page_size": 50,
            "max_attempts": 3,
        },
        "adapters": [
            {
                "id": "github.default",
                "implementation": "builtin.github.v1",
                "api_origin": "https://api.github.com",
                "ui_origin": "https://github.com",
                "credential": {
                    "type": "bearer_env",
                    "token_env": _TOKEN_ENV,
                },
            },
        ],
        "applications": [{"slug": "example.com/example", "display_name": "Example"}],
        "targets": [
            {
                "key": "github:app",
                "kind": "source_repository",
                "application": "example.com/example",
                "adapter": "github.default",
                "locator": {"owner": _OWNER, "repository": _REPO},
            },
        ],
        "verification_policies": [],
    }


class _Temp022Db(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db_path = str(self.tmp / "crl.db")
        from crl.database import connect, migrate

        conn = connect(self.db_path)
        migrate(conn)
        conn.close()

        config_path = self.tmp / "config.json"
        config_path.write_text(
            json.dumps(_base_config()), encoding="utf-8")
        self.doc = load_config_v2(str(config_path))
        self.resolver = DictSecretResolver({_TOKEN_ENV: "token-canary-abc"})

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _db(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _run(self, transport, *, resolver=None):
        return run_github_source_ci_sync(
            self.doc, "github:app", self.db_path,
            resolver or self.resolver, transport=transport,
        )

    def _checkpoint(self, conn):
        return conn.execute(
            "SELECT collector, target_key, cursor_json, last_attempt_at, "
            "last_success_at, last_error_code, last_error_message, "
            "last_run_id FROM sync_checkpoints "
            "WHERE collector = ? AND target_key = ?",
            (COLLECTOR, _LEGACY_TARGET_KEY),
        ).fetchone()


class SuccessfulImportTests(_Temp022Db):
    def _ok_transport(self):
        return route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs.json"),
        )

    def test_successful_sync_imports_all_projections(self):
        result = self._run(self._ok_transport())
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["collector"], COLLECTOR)
        self.assertEqual(result["targetKey"], "github:app")

        conn = self._db()
        repo = conn.execute(
            "SELECT id, canonical_uri, provider, provider_external_ref, "
            "web_url FROM repositories",
        ).fetchone()
        self.assertEqual(repo["canonical_uri"], "https://github.com/acme/app")
        self.assertEqual(repo["provider"], "github")
        self.assertIsNone(repo["provider_external_ref"])
        self.assertEqual(repo["web_url"], "https://github.com/acme/app")

        revisions = conn.execute(
            "SELECT commit_sha FROM source_revisions ORDER BY commit_sha",
        ).fetchall()
        self.assertEqual(
            [r["commit_sha"] for r in revisions],
            sorted(("a" * 40, "b" * 40)),
        )

        runs = conn.execute(
            "SELECT external_run_id, attempt, provider, repository_id, "
            "revision_id FROM build_runs ORDER BY external_run_id",
        ).fetchall()
        self.assertEqual([r["external_run_id"] for r in runs],
                         ["42424242", "42424244"])
        self.assertEqual({r["provider"] for r in runs}, {"github"})
        self.assertNotIn(None, {r["revision_id"] for r in runs})
        self.assertNotIn(None, {r["repository_id"] for r in runs})

        links = conn.execute(
            "SELECT COUNT(*) AS n FROM external_links",
        ).fetchone()["n"]
        self.assertEqual(links, 0, "P2-D emits no ExternalLinkCandidate")
        repo = conn.execute(
            "SELECT web_url FROM repositories",
        ).fetchone()
        self.assertEqual(repo["web_url"], "https://github.com/acme/app")

        run_row = conn.execute(
            "SELECT status, pages_fetched, records_seen, records_imported, "
            "records_quarantined FROM sync_runs WHERE collector = ?",
            (COLLECTOR,),
        ).fetchone()
        self.assertEqual(run_row["status"], "succeeded")
        self.assertGreater(run_row["records_imported"], 0)

        checkpoint = self._checkpoint(conn)
        self.assertIsNotNone(checkpoint)
        self.assertIsNotNone(checkpoint["cursor_json"])
        self.assertIsNotNone(checkpoint["last_success_at"])
        self.assertIsNotNone(checkpoint["last_run_id"])
        self.assertIsNone(checkpoint["last_error_code"])
        conn.close()

    def test_actions_empty_authoritative_ci_succeeds_and_checkpoints(self):
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs_empty.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._db()
        runs = conn.execute(
            "SELECT COUNT(*) AS n FROM build_runs",
        ).fetchone()["n"]
        self.assertEqual(runs, 0)
        checkpoint = self._checkpoint(conn)
        self.assertIsNotNone(checkpoint["last_success_at"])
        conn.close()

    def test_deterministic_repeat_sync(self):
        first = self._run(self._ok_transport())
        conn = self._db()
        success_before = self._checkpoint(conn)["last_success_at"]
        conn.close()
        second = self._run(self._ok_transport())
        self.assertEqual(second["status"], "succeeded")
        conn = self._db()
        checkpoint = self._checkpoint(conn)
        # Idempotent: a repeat full sync still advances the success
        # checkpoint; the stored success timestamp is not preserved stale.
        self.assertIsNotNone(checkpoint["last_success_at"])
        conn.close()
        self.assertEqual(first["status"], second["status"])

    def test_persisted_duplicate_sha_conflict_preserves_projection(self):
        sha = "a" * 40
        first_commits = [{
            "sha": sha,
            "ref": "persisted",
            "commit": {"author": {"date": "2026-01-01T00:00:00Z"}},
        }]
        first = self._run(route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=first_commits,
            runs=load_github_fixture("actions_runs_empty.json"),
        ))
        self.assertEqual(first["status"], "succeeded")
        conn = self._db()
        before = conn.execute(
            "SELECT id, commit_sha, ref, committed_at FROM source_revisions",
        ).fetchone()
        conn.close()

        conflict_commits = [
            {
                "sha": sha,
                "ref": "first-in-batch",
                "commit": {"author": {"date": "2026-02-01T00:00:00Z"}},
            },
            {
                "sha": sha,
                "ref": "second-in-batch",
                "commit": {"author": {"date": "2026-03-01T00:00:00Z"}},
            },
        ]
        second = self._run(route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=conflict_commits,
            runs=load_github_fixture("actions_runs_empty.json"),
        ))
        self.assertEqual(second["status"], "succeeded_with_warnings")

        conn = self._db()
        rows = conn.execute(
            "SELECT id, commit_sha, ref, committed_at FROM source_revisions",
        ).fetchall()
        dq = conn.execute(
            "SELECT issue_code, active FROM data_quality_issues "
            "WHERE issue_code = 'duplicate_commit_conflict'",
        ).fetchall()
        conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(dict(rows[0]), dict(before))
        self.assertEqual(len(dq), 1)
        self.assertEqual(dq[0]["active"], 1)

    def test_invalid_first_ref_isolated_and_valid_duplicate_wins(self):
        sha = "a" * 40
        commits = [
            {"sha": sha, "ref": {}, "commit": {
                "author": {"date": "2026-01-01T00:00:00Z"}}},
            {"sha": sha, "ref": "valid", "commit": {
                "author": {"date": "2026-02-01T00:00:00Z"}}},
        ]
        result = self._run(route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=commits,
            runs=load_github_fixture("actions_runs_empty.json"),
        ))
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._db()
        revision = conn.execute(
            "SELECT commit_sha, ref, committed_at FROM source_revisions",
        ).fetchone()
        dq = conn.execute(
            "SELECT issue_code, active FROM data_quality_issues "
            "WHERE issue_code = 'invalid_commit'",
        ).fetchone()
        checkpoint = self._checkpoint(conn)
        conn.close()
        self.assertEqual(
            (revision["commit_sha"], revision["ref"], revision["committed_at"]),
            (sha, "valid", "2026-02-01T00:00:00Z"),
        )
        self.assertEqual((dq["issue_code"], dq["active"]),
                         ("invalid_commit", 1))
        self.assertIsNotNone(checkpoint["last_success_at"])

    def test_invalid_committed_at_isolated(self):
        sha = "a" * 40
        commits = [
            {"sha": sha, "ref": "invalid-first", "commit": {
                "author": {"date": {}}}},
            {"sha": sha, "ref": "valid", "commit": {
                "author": {"date": "2026-02-01T00:00:00Z"}}},
        ]
        result = self._run(route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=commits,
            runs=load_github_fixture("actions_runs_empty.json"),
        ))
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._db()
        revision = conn.execute(
            "SELECT ref, committed_at FROM source_revisions",
        ).fetchone()
        dq = conn.execute(
            "SELECT COUNT(*) AS n FROM data_quality_issues "
            "WHERE issue_code = 'invalid_commit' AND active = 1",
        ).fetchone()["n"]
        conn.close()
        self.assertEqual((revision["ref"], revision["committed_at"]),
                         ("valid", "2026-02-01T00:00:00Z"))
        self.assertEqual(dq, 1)

    def test_all_invalid_duplicate_sha_fails_closed(self):
        sha = "a" * 40
        commits = [
            {"sha": sha, "ref": {}, "commit": {
                "author": {"date": "2026-01-01T00:00:00Z"}}},
            {"sha": sha, "ref": [], "commit": {
                "author": {"date": "2026-02-01T00:00:00Z"}}},
        ]
        result = self._run(route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=commits,
            runs=load_github_fixture("actions_runs_empty.json"),
        ))
        self.assertEqual(result["status"], "failed")
        conn = self._db()
        counts = {
            table: conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
            for table in ("repositories", "source_revisions", "build_runs")
        }
        checkpoint = self._checkpoint(conn)
        conn.close()
        self.assertEqual(counts, {
            "repositories": 0,
            "source_revisions": 0,
            "build_runs": 0,
        })
        self.assertIsNone(checkpoint["last_success_at"])

    def test_legacy_and_v2_github_identities_are_separate(self):
        legacy = self._run(route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs_empty.json"),
        ))
        self.assertEqual(legacy["status"], "succeeded")
        self.assertEqual(legacy["collector"], "github")

        v2_transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs_empty.json"),
        )
        v2 = run_source_ci_sync(
            self.doc, "github:app", self.db_path, self.resolver,
            transport=v2_transport,
        )
        self.assertEqual(v2["status"], "succeeded")
        self.assertEqual(v2["collector"], "source-github")

        conn = self._db()
        legacy_run = conn.execute(
            "SELECT collector, target_key FROM sync_runs "
            "WHERE collector = 'github'").fetchone()
        v2_run = conn.execute(
            "SELECT collector, target_key FROM sync_runs "
            "WHERE collector = 'source-github'").fetchone()
        legacy_checkpoint = conn.execute(
            "SELECT collector, target_key FROM sync_checkpoints "
            "WHERE collector = 'github'").fetchone()
        v2_checkpoint = conn.execute(
            "SELECT collector, target_key FROM sync_checkpoints "
            "WHERE collector = 'source-github'").fetchone()
        conn.close()
        self.assertEqual(tuple(legacy_run), ("github", "github:app"))
        self.assertEqual(tuple(legacy_checkpoint), ("github", "github:app"))
        self.assertEqual(tuple(v2_run),
                         ("source-github", "https://github.com/acme/app"))
        self.assertEqual(tuple(v2_checkpoint),
                         ("source-github", "https://github.com/acme/app"))

    def test_malformed_subrecords_import_valid_siblings_with_dq(self):
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits_malformed.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._db()
        revisions = conn.execute(
            "SELECT commit_sha FROM source_revisions",
        ).fetchall()
        self.assertEqual(len(revisions), 1)
        dq = conn.execute(
            "SELECT issue_code FROM data_quality_issues",
        ).fetchall()
        self.assertGreaterEqual(len(dq), 1)
        checkpoint = self._checkpoint(conn)
        self.assertIsNotNone(checkpoint["last_success_at"])
        conn.close()

    def test_same_origin_prefix_deep_link_not_projected(self):
        # P2-D-05: https://github.com/acme/application must NOT be persisted
        # as the deep link of the configured acme/app repository.
        repo = dict(load_github_fixture("repository.json"))
        repo["html_url"] = "https://github.com/acme/application"
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=repo,
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._db()
        web_url = conn.execute(
            "SELECT web_url FROM repositories",
        ).fetchone()["web_url"]
        self.assertIsNone(web_url)
        conn.close()


class CommitConflictSyncTests(_Temp022Db):
    def _conflict_transport(self):
        transport = GitHubRecordingTransport()
        transport.add("/commits", lambda url, h: (
            (_ for _ in ()).throw(GitHubTransportError(
                "http_409", "simulated", status=409))))
        transport.add("", lambda url, h: (
            200, {}, json.dumps(
                load_github_fixture("repository.json")).encode("utf-8")))
        return transport

    def test_commit_409_no_prior_checkpoint_fails_run_zero_writes(self):
        transport = self._conflict_transport()
        with mock.patch(
            "crl.github_source_sync.import_source_batch",
            side_effect=AssertionError("import_source_batch must not be called"),
        ) as importer:
            result = self._run(transport)
            importer.assert_not_called()

        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "github_commits_conflict")
        self.assertEqual(result["errorMessage"], COMMITS_CONFLICT_MESSAGE)

        conn = self._db()
        run_row = conn.execute(
            "SELECT status, error_code, error_message FROM sync_runs "
            "WHERE collector = ?",
            (COLLECTOR,),
        ).fetchone()
        self.assertEqual(run_row["status"], "failed")
        self.assertEqual(run_row["error_code"], "github_commits_conflict")
        self.assertEqual(run_row["error_message"], COMMITS_CONFLICT_MESSAGE)

        # Zero Source/CI/DQ writes.
        for table in ("repositories", "source_revisions", "build_runs",
                      "external_links", "data_quality_issues"):
            count = conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}",
            ).fetchone()["n"]
            self.assertEqual(count, 0, f"{table} must be empty after 409")

        checkpoint = self._checkpoint(conn)
        self.assertIsNotNone(checkpoint)
        self.assertEqual(checkpoint["last_error_code"],
                         "github_commits_conflict")
        self.assertEqual(checkpoint["last_error_message"],
                         COMMITS_CONFLICT_MESSAGE)
        self.assertIsNotNone(checkpoint["last_attempt_at"])
        self.assertIsNone(checkpoint["cursor_json"])
        self.assertIsNone(checkpoint["last_success_at"])
        self.assertIsNone(checkpoint["last_run_id"])
        conn.close()

    def test_commit_409_with_prior_success_preserves_success_fields(self):
        ok_transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        first = self._run(ok_transport)
        self.assertEqual(first["status"], "succeeded")

        conn = self._db()
        before = self._checkpoint(conn)
        cursor_before = before["cursor_json"]
        success_before = before["last_success_at"]
        run_id_before = before["last_run_id"]
        attempt_before = before["last_attempt_at"]
        conn.close()
        self.assertIsNotNone(cursor_before)
        self.assertIsNotNone(success_before)
        self.assertIsNotNone(run_id_before)

        with mock.patch(
            "crl.github_source_sync.import_source_batch",
            side_effect=AssertionError("import_source_batch must not be called"),
        ) as importer:
            result = self._run(self._conflict_transport())
            importer.assert_not_called()
        self.assertEqual(result["status"], "failed")

        conn = self._db()
        after = self._checkpoint(conn)
        self.assertEqual(after["last_error_code"], "github_commits_conflict")
        self.assertEqual(after["last_error_message"], COMMITS_CONFLICT_MESSAGE)
        # Success-state fields are exactly preserved.
        self.assertEqual(after["cursor_json"], cursor_before)
        self.assertEqual(after["last_success_at"], success_before)
        self.assertEqual(after["last_run_id"], run_id_before)
        # Attempt advances (never decreases).
        self.assertGreaterEqual(after["last_attempt_at"], attempt_before)
        # The failed run is recorded without touching projections.
        run_rows = conn.execute(
            "SELECT status, error_code FROM sync_runs WHERE collector = ? "
            "ORDER BY started_at",
            (COLLECTOR,),
        ).fetchall()
        self.assertEqual([r["status"] for r in run_rows],
                         ["succeeded", "failed"])
        self.assertEqual(run_rows[-1]["error_code"], "github_commits_conflict")
        repos = conn.execute(
            "SELECT COUNT(*) AS n FROM repositories",
        ).fetchone()["n"]
        self.assertEqual(repos, 1)
        conn.close()

    def test_unproven_empty_commits_fails_run_without_import(self):
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits_empty.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        with mock.patch(
            "crl.github_source_sync.import_source_batch",
            side_effect=AssertionError("import_source_batch must not be called"),
        ) as importer:
            result = self._run(transport)
            importer.assert_not_called()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "github_commits_unproven_empty")
        conn = self._db()
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM repositories",
        ).fetchone()["n"]
        self.assertEqual(count, 0)
        checkpoint = self._checkpoint(conn)
        self.assertIsNone(checkpoint["last_success_at"])
        self.assertEqual(checkpoint["last_error_code"],
                         "github_commits_unproven_empty")
        conn.close()

    def test_ci_failure_fails_run_without_importing_source(self):
        transport = GitHubRecordingTransport()
        transport.add("/actions/runs", lambda url, h: (
            (_ for _ in ()).throw(GitHubTransportError(
                "http_404", "simulated", status=404))))
        transport = route_github_ok(
            transport,
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "github_not_found")
        conn = self._db()
        for table in ("repositories", "source_revisions", "build_runs"):
            count = conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}",
            ).fetchone()["n"]
            self.assertEqual(count, 0)
        conn.close()


class AssemblyFailLoudTests(_Temp022Db):
    def test_missing_bearer_fails_before_network_and_sqlite(self):
        empty = DictSecretResolver({})
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
        )
        with self.assertRaises(GitHubV2AssemblyError):
            self._run(transport, resolver=empty)
        # No network and no sync run row was created (fails before SQLite).
        self.assertEqual(transport.requests, [])
        conn = self._db()
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM sync_runs",
        ).fetchone()["n"]
        self.assertEqual(count, 0)
        conn.close()

    def _doc_with_max_attempts(self, value: int) -> None:
        import json as _json

        config = _base_config()
        config["limits"]["max_attempts"] = value
        path = self.tmp / f"config-ma-{value}.json"
        path.write_text(_json.dumps(config), encoding="utf-8")
        self.doc = load_config_v2(str(path))

    def test_max_attempts_above_hard_cap_fails_before_any_side_effect(self):
        # P2-D-03: a valid v2 max_attempts above the GitHub hard cap fails
        # during assembly — before begin_sync_run, before any request, and
        # with no SQLite side effect.
        from crl.adapters.github_v2_factory import GitHubV2AssemblyError

        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
        )
        for value in (6, 10):
            self._doc_with_max_attempts(value)
            with self.assertRaises(GitHubV2AssemblyError):
                self._run(transport)
            self.assertEqual(transport.requests, [])
            conn = self._db()
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM sync_runs",
            ).fetchone()["n"]
            self.assertEqual(count, 0, "no sync run row for a rejected value")
            conn.close()

    def test_max_attempts_at_hard_cap_runs_successfully(self):
        # P2-D-03 positive control: boundary value 5 constructs and the
        # focused sync path imports normally.
        self._doc_with_max_attempts(5)
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._db()
        checkpoint = self._checkpoint(conn)
        self.assertIsNotNone(checkpoint["last_success_at"])
        conn.close()

    def test_overfull_commit_page_fails_run_without_import_or_checkpoint(self):
        # P2-D-04 orchestration: an over-limit commit page fails the run,
        # imports nothing and does not advance the success checkpoint.
        overfull_commits = [
            {"sha": f"{i:040x}",
             "commit": {"author": {"date": "2026-08-01T00:00:00Z"}}}
            for i in range(101)
        ]
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=overfull_commits,
            runs=load_github_fixture("actions_runs.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "pagination_incomplete")
        conn = self._db()
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM repositories",
        ).fetchone()["n"]
        self.assertEqual(count, 0)
        checkpoint = self._checkpoint(conn)
        self.assertIsNone(checkpoint["last_success_at"])
        self.assertEqual(checkpoint["last_error_code"], "pagination_incomplete")
        conn.close()

    def test_cross_page_total_count_drift_fails_run_without_import(self):
        # P2-D-04 orchestration: cross-page Actions count drift fails the
        # run and imports nothing.
        next_link = (
            f"<https://api.github.com/repos/acme/app/actions/runs"
            f"?page=2&per_page=50>; rel=\"next\""
        )
        transport = GitHubRecordingTransport()
        transport.add("/actions/runs", lambda url, h: (
            (200, {"Link": next_link}, json.dumps({
                "total_count": 999,
                "workflow_runs": [
                    {"id": 42424242, "status": "completed",
                     "head_sha": "a" * 40, "run_attempt": 1},
                ],
            }).encode("utf-8")) if "page=1" in url else (
                200, {}, json.dumps({
                    "total_count": 2,
                    "workflow_runs": [
                        {"id": 42424243, "status": "completed",
                         "head_sha": "b" * 40, "run_attempt": 1},
                    ],
                }).encode("utf-8"))
        ))
        transport.add("/commits", lambda url, h: (
            200, {}, json.dumps(
                load_github_fixture("commits.json")).encode("utf-8")))
        transport.add("", lambda url, h: (
            200, {}, json.dumps(
                load_github_fixture("repository.json")).encode("utf-8")))
        result = self._run(transport)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "pagination_incomplete")
        conn = self._db()
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM repositories",
        ).fetchone()["n"]
        self.assertEqual(count, 0)
        conn.close()

    def test_anonymous_requires_explicit_none_credential(self):
        # A bearer_env selector whose value is empty must not downgrade to
        # anonymous.
        empty = DictSecretResolver({_TOKEN_ENV: ""})
        with self.assertRaises(GitHubV2AssemblyError):
            self._run(route_github_ok(GitHubRecordingTransport()), resolver=empty)

    def test_unknown_target_key_fails_before_side_effects(self):
        with self.assertRaises(GitHubSyncError):
            run_github_source_ci_sync(
                self.doc, "github:ghost", self.db_path, self.resolver,
                transport=GitHubRecordingTransport(),
            )

    def test_non_github_target_adapter_fails(self):
        config = _base_config()
        config["adapters"][0]["implementation"] = "builtin.gitea.v1"
        config["adapters"][0]["credential"] = {"type": "none"}
        config["adapters"][0]["id"] = "gitea.default"
        config["adapters"][0]["api_origin"] = "https://gitea.example.invalid"
        config["adapters"][0]["ui_origin"] = "https://gitea.example.invalid"
        config["targets"][0]["adapter"] = "gitea.default"
        config_path = self.tmp / "config2.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        doc = load_config_v2(str(config_path))
        with self.assertRaises(GitHubSyncError):
            run_github_source_ci_sync(
                doc, "github:app", self.db_path, self.resolver,
                transport=GitHubRecordingTransport(),
            )

    def test_token_never_reaches_sqlite(self):
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._db()
        for table in ("repositories", "sync_runs", "sync_checkpoints",
                      "data_quality_issues"):
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            for row in rows:
                text = json.dumps(dict(row))
                self.assertNotIn("token-canary-abc", text)
        conn.close()
        # The summary never contains the token either.
        self.assertNotIn("token-canary-abc", json.dumps(result))

    def test_provider_private_id_canaries_never_reach_sqlite(self):
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs.json"),
        )
        result = self._run(transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._db()
        # GitHub node_id (repository), check_suite_id and run_number are
        # non-trust Provider observations that must never persist.
        for canary in (
            "MDEwOlJlcG9zaXRvcnkxMjk2MjY5",  # node_id
            "42424243",  # check_suite_id
            "42424245",  # check_suite_id (second run)
            "MDEw",
        ):
            for table in ("repositories", "source_revisions", "build_runs",
                          "sync_runs", "sync_checkpoints",
                          "data_quality_issues"):
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                for row in rows:
                    self.assertNotIn(
                        canary, json.dumps(dict(row)),
                        f"{canary} leaked into {table}",
                    )
        conn.close()


class _FakeGiteaTransport:
    """Recording fake for the Gitea v2 factory (P2-H)."""

    def __init__(self, repo_json=None, commits_json=None, runs_json=None):
        self.repo_json = repo_json or {
            "full_name": f"{_OWNER}/{_REPO}",
            "id": 1,
            "html_url": "https://gitea.example.invalid/acme/app",
        }
        self.commits_json = commits_json if commits_json is not None else []
        self.runs_json = runs_json if runs_json is not None else []
        self.authorize_calls: list[str] = []
        self.requests: list[str] = []

    def authorize_gitea(self, token: str) -> None:
        if not token:
            from crl.http_transport import TransportError

            raise TransportError("bad_config", "empty")
        self.authorize_calls.append(token)

    def get_json(self, url, **kwargs):
        self.requests.append(url)
        if "/actions/runs" in url:
            return self.runs_json
        if url.endswith("/commits") or "/commits?" in url:
            return self.commits_json
        return self.repo_json


def _gitea_config(*, credential="bearer_env"):
    config = _base_config()
    config["adapters"][0]["implementation"] = "builtin.gitea.v1"
    config["adapters"][0]["id"] = "gitea.default"
    config["adapters"][0]["api_origin"] = "https://gitea.example.invalid"
    config["adapters"][0]["ui_origin"] = "https://gitea.example.invalid"
    if credential == "none":
        config["adapters"][0]["credential"] = {"type": "none"}
    else:
        config["adapters"][0]["credential"] = {
            "type": "bearer_env", "token_env": "CRL_GITEA_READ_TOKEN",
        }
    config["targets"][0]["adapter"] = "gitea.default"
    config["targets"][0]["key"] = "gitea:app"
    return config


class GiteaV2FactoryTests(_Temp022Db):
    """P2-H F-001: dedicated Gitea v2 factory binding seam.

    The two container-entrypoint collector-dispatch tests are not carried
    over: crl-core does not include the ``container_entrypoint`` launcher, so
    the collector-role wiring is exercised through ``ROLE_COLLECTOR`` role
    assembly plus the factory bindings in
    ``tests/test_source_ci_v2_assembly.py`` instead.
    """

    def test_build_gitea_binding_bearer(self):
        from crl.adapters.gitea_v2_factory import build_gitea_binding
        from crl.config_v2_assembly import build_v2_descriptor

        config_path = self.tmp / "gitea.json"
        config_path.write_text(json.dumps(_gitea_config()), encoding="utf-8")
        doc = load_config_v2(str(config_path))
        resolver = DictSecretResolver({"CRL_GITEA_READ_TOKEN": "canary"})
        fake = _FakeGiteaTransport()
        binding = build_gitea_binding(
            doc, doc.adapter_by_id["gitea.default"],
            doc.target_by_key["gitea:app"], resolver, transport=fake,
        )
        self.assertEqual(binding.target_key, "gitea:app")
        self.assertEqual(fake.authorize_calls, ["canary"])
        # Descriptor comes only from the matrix-backed builder.
        expected = build_v2_descriptor(doc.adapter_by_id["gitea.default"])
        self.assertEqual(binding.descriptor, expected)
        self.assertTrue(binding.registry._frozen)

    def test_build_gitea_binding_none_never_authorizes(self):
        from crl.adapters.gitea_v2_factory import build_gitea_binding

        config_path = self.tmp / "gitea-none.json"
        config_path.write_text(
            json.dumps(_gitea_config(credential="none")), encoding="utf-8")
        doc = load_config_v2(str(config_path))
        fake = _FakeGiteaTransport()
        binding = build_gitea_binding(
            doc, doc.adapter_by_id["gitea.default"],
            doc.target_by_key["gitea:app"], DictSecretResolver({}),
            transport=fake,
        )
        self.assertEqual(fake.authorize_calls, [])
        self.assertEqual(binding.target_key, "gitea:app")


class LegacyOwnershipIsolationTests(_Temp022Db):
    _URI = "https://github.com/acme/app"

    def _uri_key_doc(self):
        config = _base_config()
        config["targets"][0]["key"] = self._URI
        path = self.tmp / "config-uri-key.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return load_config_v2(str(path))

    def _seed_v2_owner(self, stale: bool) -> None:
        begin_sync_run(
            self.db_path, "source-github", self._URI, "v2-owner")
        if stale:
            conn = self._db()
            try:
                conn.execute(
                    "UPDATE sync_runs SET started_at = ? WHERE id = 'v2-owner'",
                    ("2020-01-01T00:00:00+00:00",),
                )
                conn.commit()
            finally:
                conn.close()

    def _run_legacy(self, doc):
        transport = route_github_ok(
            GitHubRecordingTransport(),
            repository=load_github_fixture("repository.json"),
            commits=load_github_fixture("commits.json"),
            runs=load_github_fixture("actions_runs_empty.json"),
        )
        return run_github_source_ci_sync(
            doc, self._URI, self.db_path, self.resolver,
            transport=transport,
        )

    def _assert_legacy_isolated(self, *, stale: bool) -> None:
        self._seed_v2_owner(stale)
        result = self._run_legacy(self._uri_key_doc())
        self.assertEqual(result["status"], "succeeded")
        conn = self._db()
        try:
            owner = conn.execute(
                "SELECT status, finished_at, error_code FROM sync_runs "
                "WHERE id = 'v2-owner'").fetchone()
            legacy = conn.execute(
                "SELECT collector, target_key, status FROM sync_runs "
                "WHERE collector = 'github'").fetchone()
        finally:
            conn.close()
        self.assertEqual(tuple(owner), ("running", None, None))
        self.assertEqual(tuple(legacy), ("github", self._URI, "succeeded"))

    def test_legacy_github_is_not_busy_from_v2_owner(self):
        self._assert_legacy_isolated(stale=False)

    def test_legacy_github_does_not_take_over_stale_v2_owner(self):
        self._assert_legacy_isolated(stale=True)


if __name__ == "__main__":
    unittest.main()