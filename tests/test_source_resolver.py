import json
import unittest
from pathlib import Path

from crl.config_v2 import ConfigV2Error, validate_and_build_config_v2
from crl.provenance import project_provenance, summarize_provenance
from tests.test_v2_completion_enablement import _attest_ops, _raw_doc

SAMPLE = Path(__file__).resolve().parents[1] / "docs/contracts/docker-buildx-v2/statement.json"
BUILDER = "https://cyberresilience.local/builders/gitea-actions/buildx"
APP = "https://git.example/team/app"


class SourceResolverTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(SAMPLE.read_bytes())
        self.build = self.doc["predicate"]["buildDefinition"]
        self.params = self.build["externalParameters"]
        self.deps = self.build["resolvedDependencies"]

    def resolve(self, *docs):
        from crl.source_resolver import buildx_claim, resolve_primary_source
        claims = {}
        for i, doc in enumerate(docs or [self.doc]):
            deps = doc["predicate"]["buildDefinition"]["resolvedDependencies"]
            candidates = {(d["uri"], d["digest"]["gitCommit"]) for d in deps}
            claims[f"ev-{i}"] = buildx_claim(doc, candidates)
        return resolve_primary_source(claims)

    def test_unique_primary_even_with_tools_and_duplicates(self):
        expected = dict(status="verified", repositoryUri=APP,
                        commitSha="a"*40, evidenceIds=["ev-0"])
        self.assertEqual(self.resolve(), expected)
        self.deps.reverse()
        self.deps.append(self.deps[0])
        self.assertEqual(self.resolve(), expected)
        self.assertEqual(self.resolve(self.doc, self.doc)["evidenceIds"], ["ev-0", "ev-1"])

    def test_conflict_never_uses_order(self):
        other = json.loads(SAMPLE.read_bytes())
        other["predicate"]["runDetails"]["builder"]["id"] = "https://ci.example/other"
        other["predicate"]["buildDefinition"]["externalParameters"]["source"]["repository"] = self.deps[0]["uri"]
        for docs in ((other, self.doc), (self.doc, other)):
            self.assertEqual(self.resolve(*docs), dict(status="candidate", reason="conflicting_sources"))

    def test_no_matching_dependency_even_if_another_statement_has_it(self):
        self.deps.pop()
        self.assertEqual(self.resolve(self.doc, json.loads(SAMPLE.read_bytes())),
                         dict(status="candidate", reason="source_mismatch"))

    def test_same_repo_different_commits(self):
        self.deps[0]["uri"] = APP
        self.assertEqual(self.resolve(), dict(status="candidate", reason="conflicting_sources"))

    def test_builder_is_a_fact_not_a_selector(self):
        builder = "https://ci.example/other"
        self.doc["predicate"]["runDetails"]["builder"]["id"] = builder
        self.assertEqual(summarize_provenance(project_provenance(self.doc))["builderId"], builder)
        self.assertEqual(self.resolve()["status"], "verified")

    def test_v1_and_unknown_build_types_remain_candidates(self):
        self.deps.pop(0)
        for build_type in (self.build["buildType"][:-1]+"1", "https://example.org/other"):
            self.build["buildType"] = build_type
            self.assertEqual(self.resolve()["status"], "candidate")

    def test_cosign_statement_version_is_independent_of_build_type(self):
        self.doc["_type"] = "https://in-toto.io/Statement/v0.1"
        self.assertEqual(self.resolve()["status"], "verified")
        self.doc["_type"] = "https://in-toto.io/Statement/v2"
        self.assertEqual(self.resolve()["status"], "candidate")

    def test_invalid_inputs(self):
        for key, value in (("context", "../src"), ("dockerfile", "/tmp/a"),
                           ("platforms", []), ("source", {"repository": APP+".git"}),
                           ("unexpected", True)):
            with self.subTest(key=key):
                self.build["externalParameters"] = dict(self.params, **{key: value})
                self.assertEqual(self.resolve()["status"], "candidate")
        self.build["externalParameters"] = self.params
        self.deps[-1]["digest"]["gitCommit"] = "a"*12
        self.assertEqual(self.resolve()["status"], "candidate")

    def test_retired_builder_setting_rejected(self):
        def config(**options):
            return validate_and_build_config_v2(_raw_doc(_attest_ops(verifier={
                "verifier_url": "https://verifier.example", **options}))).operations.verifier
        self.assertFalse(hasattr(config(), "trusted_buildx_v2_builder_id"))
        with self.assertRaises(ConfigV2Error):
            config(trusted_buildx_v2_builder_id=BUILDER)
