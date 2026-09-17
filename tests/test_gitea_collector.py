"""
Tests for the Gitea collector/parser module.
All fixtures loaded via the JSON fixture loader.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.fixtures import load_fixture

GITEA_BASE_URL = "http://gitea.example:3000"


class GiteaRepositoryParserTests(unittest.TestCase):

    def test_parse_repository_basic(self):
        from crl.collectors.gitea import parse_repository
        repo = parse_repository(
            load_fixture("gitea/repository.json"), "app-1", GITEA_BASE_URL,
        )
        self.assertEqual(repo.provider, "gitea")
        self.assertIn("admin/target-v3-cicd", repo.canonical_uri)
        self.assertEqual(repo.application_id, "app-1")
        self.assertIsNotNone(repo.provider_external_ref)
        self.assertTrue(repo.id.startswith("repo-"))

    def test_parse_repository_stable_id(self):
        from crl.collectors.gitea import parse_repository
        fx = load_fixture("gitea/repository.json")
        r1 = parse_repository(fx, "app-1", GITEA_BASE_URL)
        r2 = parse_repository(fx, "app-1", GITEA_BASE_URL)
        self.assertEqual(r1.id, r2.id)
        self.assertEqual(r1.canonical_uri, r2.canonical_uri)

    def test_parse_empty_repository(self):
        from crl.collectors.gitea import parse_repository
        repo = parse_repository(
            load_fixture("gitea/empty_repository.json"), "app-2", GITEA_BASE_URL,
        )
        self.assertIn("empty-project", repo.canonical_uri)
        self.assertNotEqual(repo.id, "")

    def test_parse_repository_missing_full_name(self):
        from crl.collectors.gitea import parse_repository
        bad = {"name": "test", "id": 5}
        with self.assertRaises(ValueError):
            parse_repository(bad, "app-x", GITEA_BASE_URL)


class GiteaCommitParserTests(unittest.TestCase):

    def test_parse_commit_basic(self):
        from crl.collectors.gitea import parse_commit
        commits = load_fixture("gitea/commits.json")
        rev = parse_commit(commits[0], "repo-1")
        self.assertEqual(rev.commit_sha, "7afe032173a6165d8ff509d8cf647650f0f7ab16")
        self.assertEqual(rev.repository_id, "repo-1")
        self.assertIsNotNone(rev.committed_at)
        self.assertTrue(rev.id.startswith("rev-"))

    def test_parse_commit_stable_id(self):
        from crl.collectors.gitea import parse_commit
        commits = load_fixture("gitea/commits.json")
        r1 = parse_commit(commits[0], "repo-1")
        r2 = parse_commit(commits[0], "repo-1")
        self.assertEqual(r1.id, r2.id)

    def test_parse_commit_different_repo_same_sha(self):
        from crl.collectors.gitea import parse_commit
        commits = load_fixture("gitea/commits.json")
        r1 = parse_commit(commits[0], "repo-1")
        r2 = parse_commit(commits[0], "repo-2")
        self.assertNotEqual(r1.id, r2.id)

    def test_parse_commit_invalid_sha(self):
        from crl.collectors.gitea import parse_commit
        bad = {"sha": "short"}
        with self.assertRaises(ValueError):
            parse_commit(bad, "repo-1")

    def test_parse_commit_uppercase_sha_rejected(self):
        from crl.collectors.gitea import parse_commit
        bad = {"sha": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
        with self.assertRaises(ValueError):
            parse_commit(bad, "repo-1")

    def test_parse_commit_missing_sha(self):
        from crl.collectors.gitea import parse_commit
        with self.assertRaises(ValueError):
            parse_commit({}, "repo-1")


class GiteaWorkflowRunParserTests(unittest.TestCase):

    def test_parse_run_success(self):
        from crl.collectors.gitea import parse_workflow_run
        runs = load_fixture("gitea/workflow_runs.json")
        build = parse_workflow_run(runs[0], "repo-1", "rev-1")
        self.assertEqual(build.provider, "gitea")
        self.assertEqual(build.external_run_id, "34")
        self.assertEqual(build.attempt, 1)
        self.assertEqual(build.status, "completed")
        self.assertEqual(build.conclusion, "success")
        self.assertEqual(build.revision_id, "rev-1")
        self.assertTrue(build.id.startswith("build-"))

    def test_parse_run_failure(self):
        from crl.collectors.gitea import parse_workflow_run
        runs = load_fixture("gitea/boundary_runs.json")
        build = parse_workflow_run(runs[0], "repo-1", "rev-1")
        self.assertEqual(build.conclusion, "failure")
        self.assertEqual(build.status, "completed")

    def test_parse_run_running(self):
        from crl.collectors.gitea import parse_workflow_run
        runs = load_fixture("gitea/boundary_runs.json")
        build = parse_workflow_run(runs[2], "repo-1", "rev-2")
        self.assertEqual(build.status, "running")
        self.assertIsNone(build.conclusion)

    def test_parse_repeated_attempt(self):
        from crl.collectors.gitea import parse_workflow_run
        runs = load_fixture("gitea/boundary_runs.json")
        build = parse_workflow_run(runs[1], "repo-1", "rev-1")
        self.assertEqual(build.attempt, 2)
        self.assertEqual(build.external_run_id, "34")

    def test_attempt_1_and_2_produce_different_ids(self):
        from crl.collectors.gitea import parse_workflow_run
        runs_normal = load_fixture("gitea/workflow_runs.json")
        runs_boundary = load_fixture("gitea/boundary_runs.json")
        b1 = parse_workflow_run(runs_normal[0], "repo-1", "rev-1")
        b2 = parse_workflow_run(runs_boundary[1], "repo-1", "rev-1")
        self.assertNotEqual(b1.id, b2.id)
        self.assertEqual(b1.external_run_id, b2.external_run_id)

    def test_missing_fields_run(self):
        from crl.collectors.gitea import parse_workflow_run
        runs = load_fixture("gitea/boundary_runs.json")
        build = parse_workflow_run(runs[3], "repo-1")
        self.assertEqual(build.status, "completed")
        self.assertIsNone(build.conclusion)
        self.assertIsNone(build.workflow_name)

    def test_missing_id_raises(self):
        from crl.collectors.gitea import parse_workflow_run
        with self.assertRaises(ValueError):
            parse_workflow_run({"status": "completed"}, "repo-1")


class GiteaParserNoNetworkTests(unittest.TestCase):

    def test_no_network_imports(self):
        import crl.collectors.gitea as mod
        source = mod.__file__
        if source is None:
            self.skipTest("no source file")
        with open(source) as fh:
            content = fh.read()
        self.assertNotIn("import urllib.request", content)
        self.assertNotIn("import urllib3", content)
        self.assertNotIn("import requests", content)
        self.assertNotIn("from http.client", content)


class GiteaParserStrictFailTests(unittest.TestCase):

    def test_illegal_attempt_string_raises(self):
        from crl.collectors.gitea import parse_workflow_run
        with self.assertRaises(ValueError):
            parse_workflow_run({"id": 1, "status": "ok", "attempt": "x"}, "repo-1")

    def test_illegal_attempt_negative_raises(self):
        from crl.collectors.gitea import parse_workflow_run
        with self.assertRaises(ValueError):
            parse_workflow_run({"id": 1, "status": "ok", "attempt": -1}, "repo-1")

    def test_illegal_attempt_bool_raises(self):
        from crl.collectors.gitea import parse_workflow_run
        with self.assertRaises(ValueError):
            parse_workflow_run({"id": 1, "status": "ok", "attempt": True}, "repo-1")

    def test_whitespace_tag_raises(self):
        from crl.collectors.harbor import parse_tags
        bad_artifact = {
            "id": 1, "tags": [{"name": "   ", "push_time": "2026-01-01T00:00:00Z"}],
        }
        with self.assertRaises(ValueError):
            parse_tags(bad_artifact, "art-1", "oci://h.crl:5080/repo")


if __name__ == "__main__":
    unittest.main()
