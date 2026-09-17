"""Tests for the GitHub Source/CI Adapter (P2-D).

Covers canonical collection building, repository binding mismatch (rename/
transfer/case drift), Commit API 409 classification (github_commits_conflict,
non-retryable, INDETERMINATE, no collection), unproven empty commit lists,
Actions authoritative-empty vs failures, sub-record quarantine, failure-code
classification, unknown-target fail-closed, deep-link Origin dropping, and
batch composition.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.adapters.capabilities import (
    AdapterDescriptor,
    AdapterKind,
    Availability,
    Capability,
)
from crl.adapters.contracts import (
    AdapterContractError,
    AdapterResult,
    AdapterStatus,
    ApplicationRef,
    CICollection,
    SnapshotAuthority,
    SourceCollection,
    SourceImportBatch,
)
from crl.adapters.github import (
    COMMITS_CONFLICT_MESSAGE,
    COMMITS_UNPROVEN_EMPTY_MESSAGE,
    GITHUB_IMPLEMENTATION,
    GITHUB_UI_ORIGIN,
    BuiltinGitHubAdapter,
    GitHubTargetSpec,
    build_ci_collection,
    build_source_collection,
    compose_source_import_batch,
)
from crl.collectors.github_client import (
    GITHUB_API_ORIGIN,
    GitHubTransportError,
)
from crl.shared import stable_id

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "github"

SHA_A = "a" * 40
SHA_B = "b" * 40


def _load(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _body(payload) -> bytes:
    return json.dumps(payload).encode("utf-8")


def _descriptor() -> AdapterDescriptor:
    return AdapterDescriptor(
        adapter_id="github.default",
        implementation=GITHUB_IMPLEMENTATION,
        kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        capabilities=frozenset({
            Capability.REPOSITORY_LOOKUP,
            Capability.COMMIT_LIST,
            Capability.CI_RUN_LIST,
            Capability.PROVIDER_DEEP_LINKS,
        }),
        origin=GITHUB_API_ORIGIN,
    )


class _RoutingTransport:
    """Recording transport that routes on the request path suffix."""

    def __init__(self):
        self.routes = []  # (suffix, handler(url, headers) -> (status, headers, body))
        self.requests = []

    def request(self, url, headers):
        self.requests.append((url, dict(headers)))
        for suffix, handler in self.routes:
            if suffix in url:
                return handler(url, headers)
        raise AssertionError(f"no route for {url}")


def _adapter(transport, *, ui_origin=GITHUB_UI_ORIGIN, bearer=None,
             target_key="github:app"):
    return BuiltinGitHubAdapter(
        descriptor=_descriptor(),
        transport=transport,
        api_origin=GITHUB_API_ORIGIN,
        ui_origin=ui_origin,
        timeout_seconds=15,
        max_response_bytes=4 * 1024 * 1024,
        page_size=100,
        max_pages=3,
        max_attempts=3,
        retry_base_seconds=1,
        retry_max_seconds=4,
        bearer_token=bearer,
        targets={
            target_key: GitHubTargetSpec(
                application=ApplicationRef(
                    slug="example", display_name="Example"),
                owner="acme",
                repository="app",
            ),
        },
    )


def _route_ok(transport, *, repository=None, commits=None, runs=None):
    # Most-specific suffixes first — the empty repository suffix must be
    # matched LAST so it never shadows /commits or /actions/runs.
    if commits is not None:
        transport.routes.append(("/commits", lambda url, h: (
            200, {}, _body(commits))))
    if runs is not None:
        transport.routes.append(("/actions/runs", lambda url, h: (
            200, {}, _body(runs))))
    if repository is not None:
        transport.routes.append(("", lambda url, h: (
            200, {}, _body(repository))))
    return transport


def _error(suffix, code, status=None):
    def handler(url, h):
        raise GitHubTransportError(code, "simulated", status=status)
    return suffix, handler


class AdapterConstructorTests(unittest.TestCase):
    def test_descriptor_must_be_github_implementation(self):
        descriptor = AdapterDescriptor(
            adapter_id="gitea.default",
            implementation="builtin.gitea.v1",
            kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
            capabilities=frozenset({Capability.REPOSITORY_LOOKUP}),
            origin=GITHUB_API_ORIGIN,
        )
        with self.assertRaises(AdapterContractError):
            _adapter(_RoutingTransport()).__class__(
                descriptor=descriptor,
                transport=_RoutingTransport(),
                api_origin=GITHUB_API_ORIGIN,
                ui_origin=GITHUB_UI_ORIGIN,
                timeout_seconds=15,
                max_response_bytes=1024,
                page_size=100,
                max_pages=3,
                max_attempts=3,
                retry_base_seconds=1,
                retry_max_seconds=4,
                bearer_token=None,
                targets={},
            )

    def test_descriptor_origin_must_be_official_api_origin(self):
        descriptor = AdapterDescriptor(
            adapter_id="github.default",
            implementation=GITHUB_IMPLEMENTATION,
            kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
            capabilities=frozenset({Capability.REPOSITORY_LOOKUP}),
            origin="https://api.example.com",
        )
        with self.assertRaises(AdapterContractError):
            BuiltinGitHubAdapter(
                descriptor=descriptor,
                transport=_RoutingTransport(),
                api_origin=GITHUB_API_ORIGIN,
                ui_origin=GITHUB_UI_ORIGIN,
                timeout_seconds=15,
                max_response_bytes=1024,
                page_size=100,
                max_pages=3,
                max_attempts=3,
                retry_base_seconds=1,
                retry_max_seconds=4,
                bearer_token=None,
                targets={},
            )

    def test_unknown_target_key_fails_closed(self):
        adapter = _adapter(_RoutingTransport())
        with self.assertRaises(AdapterContractError):
            adapter.collect_repository("github:ghost")


class CollectRepositoryTests(unittest.TestCase):
    def test_success_builds_canonical_source(self):
        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository.json"),
            commits=_load("commits.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        collection = result.value
        self.assertIsInstance(collection, SourceCollection)
        self.assertEqual(collection.repository.canonical_uri,
                         "https://github.com/acme/app")
        self.assertEqual(collection.repository.provider, "github")
        self.assertIsNone(collection.repository.provider_external_ref)
        self.assertEqual(
            collection.repository.id,
            stable_id("repo", "https://github.com/acme/app"),
        )
        self.assertEqual(len(collection.revisions), 2)
        self.assertEqual(
            {r.commit_sha for r in collection.revisions}, {SHA_A, SHA_B})
        self.assertEqual(collection.authority, SnapshotAuthority.AUTHORITATIVE)
        self.assertEqual(collection.stats.pages_fetched, 2)
        self.assertEqual(collection.stats.records_seen, 2)
        # The UI deep link is validated and carried on the Repository
        # web_url; P2-D emits no ExternalLinkCandidate (the canonical
        # importer re-checks links against the API-Origin descriptor).
        self.assertEqual(collection.links, ())
        self.assertEqual(collection.repository.web_url,
                         "https://github.com/acme/app")

    def test_renamed_repository_fails_closed(self):
        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository_renamed.json"),
            commits=_load("commits.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "target_binding_mismatch")

    def test_case_drift_full_name_fails_closed(self):
        repo = dict(_load("repository.json"))
        repo["full_name"] = "ACME/App"
        transport = _route_ok(
            _RoutingTransport(),
            repository=repo,
            commits=_load("commits.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "target_binding_mismatch")

    def test_commit_api_409_is_permanent_conflict(self):
        transport = _RoutingTransport()
        transport.routes.append(("/commits", lambda url, h: (
            (_ for _ in ()).throw(GitHubTransportError(
                "http_409", "simulated", status=409)))))
        transport.routes.append(("", lambda url, h: (
            200, {}, _body(_load("repository.json")))))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_commits_conflict")
        self.assertEqual(result.problem.safe_message, COMMITS_CONFLICT_MESSAGE)
        self.assertFalse(result.problem.retryable)
        self.assertIsNone(result.value)
        # The repository was fetched but never surfaced as a collection.
        self.assertEqual(len(transport.requests), 2)

    def test_unproven_empty_commits_is_indeterminate_failure(self):
        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository.json"),
            commits=_load("commits_empty.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_commits_unproven_empty")
        self.assertEqual(
            result.problem.safe_message, COMMITS_UNPROVEN_EMPTY_MESSAGE)
        self.assertIsNone(result.value)

    def test_malformed_commits_are_quarantined_not_batch_fatal(self):
        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository.json"),
            commits=_load("commits_malformed.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        collection = result.value
        self.assertEqual(len(collection.revisions), 1)
        self.assertEqual(len(collection.quality), 3)
        codes = {q.issue_code for q in collection.quality}
        self.assertEqual(codes, {"invalid_commit", "invalid_json_shape"})
        for q in collection.quality:
            self.assertNotIn("NOT-A-FULL-SHA", q.safe_message)

    def test_cross_origin_deep_link_dropped(self):
        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository_cross_origin_link.json"),
            commits=_load("commits.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.links, ())
        self.assertIsNone(result.value.repository.web_url)


class DeepLinkExactPathTests(unittest.TestCase):
    """P2-D-05: the deep link must be the EXACT configured path
    ``https://github.com/<owner>/<repository>`` with no prefix, extra
    segment, query, fragment or encoded bypass."""

    def _validated(self, url: str | None) -> str | None:
        from crl.adapters.github import _validated_web_url
        return _validated_web_url(url, "acme", "app", GITHUB_UI_ORIGIN)

    def test_exact_url_accepted(self):
        self.assertEqual(
            self._validated("https://github.com/acme/app"),
            "https://github.com/acme/app",
        )

    def test_repository_name_prefix_rejected(self):
        self.assertIsNone(self._validated("https://github.com/acme/application"))

    def test_extra_path_segment_rejected(self):
        self.assertIsNone(self._validated("https://github.com/acme/app/extra"))

    def test_trailing_slash_rejected(self):
        self.assertIsNone(self._validated("https://github.com/acme/app/"))

    def test_query_string_rejected(self):
        self.assertIsNone(
            self._validated("https://github.com/acme/app?tab=readme"))

    def test_fragment_rejected(self):
        self.assertIsNone(self._validated("https://github.com/acme/app#readme"))

    def test_encoded_separator_rejected(self):
        self.assertIsNone(
            self._validated("https://github.com/acme/app%2Fextra"))

    def test_encoded_prefix_bypass_rejected(self):
        self.assertIsNone(
            self._validated("https://github.com/acme/app%2Fapplication"))

    def test_cross_owner_rejected(self):
        self.assertIsNone(self._validated("https://github.com/other/app"))

    def test_non_https_rejected(self):
        self.assertIsNone(self._validated("http://github.com/acme/app"))

    def test_wrong_origin_rejected(self):
        self.assertIsNone(self._validated("https://github.com.evil.example/acme/app"))

    def test_dropped_via_collection_builder(self):
        # The adapter drops a same-Origin prefix deep link from the
        # Repository.web_url before it can reach the projection.
        repo = dict(_load("repository.json"))
        repo["html_url"] = "https://github.com/acme/application"
        transport = _route_ok(
            _RoutingTransport(),
            repository=repo,
            commits=_load("commits.json"),
        )
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertIsNone(result.value.repository.web_url)

    def test_repository_401_is_auth_failure_not_capability_missing(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("", "http_401", 401))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_auth_rejected")
        self.assertNotEqual(result.status, AdapterStatus.CAPABILITY_MISSING)

    def test_repository_403_ordinary_is_auth_failure(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("", "http_403", 403))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_auth_rejected")

    def test_repository_404_is_not_authoritative_empty(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("", "http_404", 404))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_not_found")
        self.assertIsNone(result.value)

    def test_repository_malformed_envelope_fails_closed(self):
        transport = _RoutingTransport()
        transport.routes.append(("", lambda url, h: (
            200, {}, _body([]))))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "unexpected_response_shape")

    def test_repository_invalid_json_maps_to_stable_shape_code(self):
        transport = _RoutingTransport()
        transport.routes.append(("", lambda url, h: (
            200, {}, b"{not json")))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "unexpected_response_shape")

    def test_repository_redirect_maps_to_stable_code(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("", "redirect_rejected"))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "redirect_rejected")

    def test_repository_oversized_response_maps_to_stable_code(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("", "response_too_large"))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "response_too_large")

    def test_rate_limit_403_is_retryable_degraded(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("", "rate_limit_403", 403))
        adapter = _adapter(transport)
        result = adapter.collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_RETRYABLE)
        self.assertEqual(result.problem.code, "github_rate_limited")


class CollectRunsTests(unittest.TestCase):
    def test_success_builds_ci_collection(self):
        transport = _route_ok(
            _RoutingTransport(), runs=_load("actions_runs.json"))
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        collection = result.value
        self.assertIsInstance(collection, CICollection)
        self.assertEqual(collection.authority, SnapshotAuthority.AUTHORITATIVE)
        self.assertEqual(len(collection.build_runs), 2)
        # Runs keep unbound repository/revision until composition.
        self.assertIsNone(collection.build_runs[0].repository_id)
        self.assertEqual(collection.build_runs[0].external_run_id, "42424242")
        self.assertEqual(collection.build_runs[0].attempt, 1)
        self.assertEqual(collection.build_runs[1].attempt, 2)
        self.assertEqual(collection.stats.records_seen, 2)

    def test_authoritative_empty_actions(self):
        transport = _route_ok(
            _RoutingTransport(), runs=_load("actions_runs_empty.json"))
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        collection = result.value
        self.assertEqual(collection.build_runs, ())
        self.assertEqual(collection.quality, ())
        self.assertEqual(collection.authority, SnapshotAuthority.AUTHORITATIVE)

    def test_actions_total_count_contradiction_fails(self):
        transport = _route_ok(
            _RoutingTransport(),
            runs={"total_count": 3, "workflow_runs": [
                {"id": 42424242, "status": "completed"}]},
        )
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "pagination_incomplete")

    def test_actions_429_is_retryable_rate_limited(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("/actions/runs", "http_429", 429))
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_RETRYABLE)
        self.assertEqual(result.problem.code, "github_rate_limited")

    def test_actions_5xx_is_retryable_transport_failure(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("/actions/runs", "http_5xx", 503))
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_RETRYABLE)
        self.assertEqual(result.problem.code, "github_transport_failed")

    def test_malformed_runs_are_quarantined(self):
        transport = _route_ok(
            _RoutingTransport(), runs=_load("actions_runs_malformed.json"))
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        collection = result.value
        self.assertEqual(len(collection.build_runs), 1)
        self.assertEqual(len(collection.quality), 5)
        codes = {q.issue_code for q in collection.quality}
        self.assertIn("invalid_workflow_run", codes)
        self.assertIn("invalid_json_shape", codes)
        self.assertIn("missing_head_sha", codes)
        for q in collection.quality:
            self.assertNotIn("UPPERCASE", q.safe_message)

    def test_actions_runs_404_is_permanent_not_authoritative_empty(self):
        transport = _RoutingTransport()
        transport.routes.append(_error("/actions/runs", "http_404", 404))
        adapter = _adapter(transport)
        result = adapter.collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_not_found")

    def test_duplicate_run_identity_fails_closed(self):
        # Two runs sharing id+attempt must not collapse into one identity.
        from crl.adapters.github import build_ci_collection

        run = {
            "id": 42424242, "name": "release",
            "head_sha": SHA_A, "status": "completed",
            "conclusion": "success", "run_attempt": 1,
        }
        with self.assertRaises(AdapterContractError):
            build_ci_collection(
                target_key="github:app",
                adapter_id="github.default",
                runs_json=[run, run],
                pages_fetched=1,
                records_seen=2,
                authoritative_empty=False,
            )

    def test_control_character_run_status_quarantined(self):
        from crl.adapters.github import build_ci_collection

        run = {
            "id": 42424249, "name": "release",
            "head_sha": SHA_A, "status": "completed\x00evil",
            "conclusion": "success", "run_attempt": 1,
        }
        collection = build_ci_collection(
            target_key="github:app",
            adapter_id="github.default",
            runs_json=[run],
            pages_fetched=1,
            records_seen=1,
            authoritative_empty=False,
        )
        self.assertEqual(collection.build_runs, ())
        self.assertEqual(collection.quality[0].issue_code,
                         "invalid_workflow_run")
        self.assertNotIn("evil", collection.quality[0].safe_message)


class ComposeTests(unittest.TestCase):
    def _source(self, shas=(SHA_A, SHA_B)):
        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository.json"),
            commits=_load("commits.json"),
        )
        result = _adapter(transport).collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        return result.value

    def _ci(self, runs_json, authoritative_empty=False):
        transport = _route_ok(_RoutingTransport(), runs=runs_json)
        result = _adapter(transport).collect_runs("github:app")
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        return result.value

    def test_compose_resolves_head_sha_and_recomputes_build_id(self):
        source = self._source()
        ci = self._ci(_load("actions_runs.json"))
        batch = compose_source_import_batch(
            source, ci, Availability.AVAILABLE)
        self.assertIsInstance(batch, SourceImportBatch)
        self.assertIsNotNone(batch.ci)
        for run in batch.ci.build_runs:
            self.assertEqual(run.repository_id, source.repository.id)
            self.assertIsNotNone(run.revision_id)
            self.assertEqual(
                run.id,
                stable_id(
                    "build",
                    f"{source.repository.id}:github:"
                    f"{run.external_run_id}:{run.attempt}",
                ),
            )
        rev_by_sha = {r.commit_sha: r for r in source.revisions}
        self.assertEqual(batch.ci.build_runs[0].revision_id,
                         rev_by_sha[SHA_A].id)
        self.assertEqual(batch.ci.build_runs[1].revision_id,
                         rev_by_sha[SHA_B].id)

    def test_compose_quarantines_unresolvable_head_sha(self):
        source = self._source()
        ci = self._ci({
            "total_count": 2,
            "workflow_runs": [
                {"id": 42424242, "name": "release",
                 "head_sha": SHA_A, "status": "completed",
                 "conclusion": "success", "run_attempt": 1},
                {"id": 42424244, "name": "release",
                 "head_sha": "9" * 40, "status": "completed",
                 "conclusion": "success", "run_attempt": 1},
            ],
        })
        batch = compose_source_import_batch(
            source, ci, Availability.AVAILABLE)
        self.assertEqual(len(batch.ci.build_runs), 1)
        unresolvable = [
            q for q in batch.ci.quality
            if q.issue_code == "unresolvable_head_sha"
        ]
        self.assertEqual(len(unresolvable), 1)
        self.assertNotIn("9" * 40, unresolvable[0].safe_message)

    def test_compose_authoritative_empty_ci_batch(self):
        source = self._source()
        ci = self._ci(_load("actions_runs_empty.json"))
        batch = compose_source_import_batch(
            source, ci, Availability.AVAILABLE)
        self.assertEqual(batch.ci.build_runs, ())
        self.assertEqual(batch.ci.authority, SnapshotAuthority.AUTHORITATIVE)
        self.assertEqual(batch.ci_availability, Availability.AVAILABLE)

    def test_compose_none_ci_records_availability(self):
        source = self._source()
        batch = compose_source_import_batch(
            source, None, Availability.DEGRADED)
        self.assertIsNone(batch.ci)
        self.assertEqual(batch.ci_availability, Availability.DEGRADED)

    def test_authoritative_empty_ci_contrast_with_unproven_commits(self):
        # The empty-CI batch is importable (authoritative empty), while an
        # unproven empty commit list never produces a collection.  This pins
        # the P2-D rule that Actions total_count=0 cannot be borrowed by the
        # Commit endpoint.
        source = self._source()
        ci = self._ci(_load("actions_runs_empty.json"))
        batch = compose_source_import_batch(
            source, ci, Availability.AVAILABLE)
        self.assertEqual(batch.ci.build_runs, ())

        transport = _route_ok(
            _RoutingTransport(),
            repository=_load("repository.json"),
            commits=_load("commits_empty.json"),
        )
        result = _adapter(transport).collect_repository("github:app")
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "github_commits_unproven_empty")


if __name__ == "__main__":
    unittest.main()