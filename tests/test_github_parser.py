"""Tests for the pure GitHub JSON-to-canonical-model parser (P2-D).

The parser performs no network, configuration, database, filesystem,
Evidence, trust or signed-URL work; identity rules (Repository URI from the
fixed UI Origin, full lowercase 40-hex Commit SHA, run id + run_attempt
under provider github) are pinned here.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.collectors.github import (
    parse_commit,
    parse_repository,
    parse_workflow_run,
)
from crl.shared import stable_id

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "github"


def _load(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class ParseRepositoryTests(unittest.TestCase):
    def test_repository_identity_uses_fixed_ui_origin_and_configured_segments(self):
        repo_json = _load("repository.json")
        app_id = stable_id("app", "example")
        repo = parse_repository(
            repo_json, app_id, "https://github.com", "acme", "app",
        )
        self.assertEqual(repo.canonical_uri, "https://github.com/acme/app")
        self.assertEqual(repo.id, stable_id("repo", "https://github.com/acme/app"))
        self.assertEqual(repo.provider, "github")
        self.assertEqual(repo.application_id, app_id)
        # GitHub numeric id / node id are NOT persisted in P2-D.
        self.assertIsNone(repo.provider_external_ref)

    def test_repository_response_url_never_drives_identity(self):
        repo_json = dict(_load("repository.json"))
        repo_json["full_name"] = "acme/app"
        repo = parse_repository(
            repo_json, "app-1", "https://github.com", "acme", "app",
        )
        self.assertEqual(repo.canonical_uri, "https://github.com/acme/app")

    def test_repository_missing_full_name_rejected(self):
        repo_json = {"name": "app"}
        with self.assertRaises(ValueError):
            parse_repository(repo_json, "app-1", "https://github.com", "acme", "app")

    def test_repository_missing_name_rejected(self):
        repo_json = {"full_name": "acme/app"}
        with self.assertRaises(ValueError):
            parse_repository(repo_json, "app-1", "https://github.com", "acme", "app")

    def test_repository_non_string_html_url_rejected(self):
        repo_json = {"full_name": "acme/app", "name": "app", "html_url": 42}
        with self.assertRaises(ValueError):
            parse_repository(repo_json, "app-1", "https://github.com", "acme", "app")


class ParseCommitTests(unittest.TestCase):
    def test_commit_uses_full_lowercase_sha(self):
        repo_id = stable_id("repo", "https://github.com/acme/app")
        commit_json = {
            "sha": "a" * 40,
            "commit": {"author": {"date": "2026-08-01T00:00:00Z"}},
        }
        rev = parse_commit(commit_json, repo_id)
        self.assertEqual(rev.repository_id, repo_id)
        self.assertEqual(rev.commit_sha, "a" * 40)
        self.assertEqual(rev.id, stable_id("rev", f"{repo_id}:{'a' * 40}"))
        self.assertEqual(rev.committed_at, "2026-08-01T00:00:00Z")

    def test_commit_ref_preserved(self):
        rev = parse_commit({"sha": "b" * 40, "ref": "main"}, "repo-1")
        self.assertEqual(rev.ref, "main")

    def test_uppercase_sha_rejected(self):
        with self.assertRaises(ValueError):
            parse_commit({"sha": "A" * 40}, "repo-1")

    def test_short_sha_rejected(self):
        with self.assertRaises(ValueError):
            parse_commit({"sha": "a" * 39}, "repo-1")

    def test_non_hex_sha_rejected(self):
        with self.assertRaises(ValueError):
            parse_commit({"sha": "g" * 40}, "repo-1")

    def test_missing_sha_rejected(self):
        with self.assertRaises(ValueError):
            parse_commit({"commit": {}}, "repo-1")

    def test_control_character_sha_rejected(self):
        with self.assertRaises(ValueError):
            parse_commit({"sha": "a" * 39 + "\x00"}, "repo-1")

    def test_non_string_sha_rejected(self):
        with self.assertRaises(ValueError):
            parse_commit({"sha": 123}, "repo-1")


class ParseWorkflowRunTests(unittest.TestCase):
    def test_run_identity_uses_github_provider_id_and_attempt(self):
        run = parse_workflow_run(
            {
                "id": 42424242,
                "name": "release",
                "head_sha": "a" * 40,
                "head_branch": "main",
                "status": "completed",
                "conclusion": "success",
                "run_attempt": 1,
                "run_started_at": "2026-08-01T00:00:00Z",
                "updated_at": "2026-08-01T00:05:00Z",
            },
            "repo-1",
            "rev-1",
        )
        self.assertEqual(run.provider, "github")
        self.assertEqual(run.external_run_id, "42424242")
        self.assertEqual(run.attempt, 1)
        self.assertEqual(run.status, "completed")
        self.assertEqual(run.repository_id, "repo-1")
        self.assertEqual(run.revision_id, "rev-1")
        self.assertEqual(run.workflow_name, "release")
        self.assertEqual(run.head_sha, "a" * 40)

    def test_run_attempt_defaults_to_one(self):
        run = parse_workflow_run(
            {"id": 42424242, "status": "completed"}, "repo-1",
        )
        self.assertEqual(run.attempt, 1)

    def test_run_attempt_must_be_positive_int(self):
        for bad in (0, -1, True, "1", 1.5):
            with self.assertRaises(ValueError):
                parse_workflow_run(
                    {"id": 42424242, "status": "completed", "run_attempt": bad},
                    "repo-1",
                )

    def test_run_missing_id_rejected(self):
        with self.assertRaises(ValueError):
            parse_workflow_run({"status": "completed"}, "repo-1")

    def test_run_missing_status_rejected(self):
        with self.assertRaises(ValueError):
            parse_workflow_run({"id": 42424242}, "repo-1")

    def test_run_workflow_name_is_observation_not_identity(self):
        run_a = parse_workflow_run(
            {"id": 42424242, "status": "completed", "name": "release"},
            "repo-1",
        )
        run_b = parse_workflow_run(
            {"id": 42424242, "status": "completed", "name": "different"},
            "repo-1",
        )
        self.assertEqual(run_a.id, run_b.id)


if __name__ == "__main__":
    unittest.main()