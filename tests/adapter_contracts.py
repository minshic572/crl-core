"""Shared helpers for Adapter contract tests — P1-A.

Black-box fixture builders and assertion mixins only.  This module must
never re-implement production URL construction, parsing, escaping or Origin
logic — adapters under test are exercised through the public contract
surface with fake fixtures and recording transports.

Later phases (P1-B+) reuse these helpers for the per-adapter test suites
(``test_gitea_adapter.py`` etc.) so contract invariants are asserted in
exactly one place.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.adapters.capabilities import (
    AdapterDescriptor,
    Capability,
)
from crl.adapters.contracts import AdapterResult, AdapterStatus
from crl.models import (
    Artifact,
    BuildRun,
    Repository,
    SourceRevision,
)

GITHUB_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "github"


def load_github_fixture(name: str):
    """Load a synthetic GitHub REST fixture as parsed JSON."""
    return json.loads((GITHUB_FIXTURES / name).read_text(encoding="utf-8"))


def github_body(payload) -> bytes:
    """Encode a GitHub response payload as UTF-8 JSON bytes."""
    return json.dumps(payload).encode("utf-8")


class GitHubRecordingTransport:
    """Recording fake transport that routes GitHub requests by path suffix.

    Handlers map ``(url, headers) -> (status, headers, body)`` or raise a
    ``GitHubTransportError``.  The empty suffix route (repository) is always
    matched LAST so ``/commits`` and ``/actions/runs`` win.  ``requests``
    records every ``(url, headers)`` for cleanup/zero-leak assertions.
    """

    def __init__(self):
        self.routes = []
        self.requests = []

    def add(self, suffix: str, handler) -> "GitHubRecordingTransport":
        self.routes.append((suffix, handler))
        return self

    def request(self, url, headers):
        self.requests.append((url, dict(headers)))
        for suffix, handler in self.routes:
            if suffix in url:
                return handler(url, headers)
        raise AssertionError(f"no route for {url}")


def route_github_ok(transport, *, repository=None, commits=None, runs=None):
    """Route a recording transport with fixed 200 responses; the repository
    empty-suffix route is appended last so it never shadows the list
    endpoints."""
    if commits is not None:
        transport.add("/commits", lambda url, h: (
            200, {}, github_body(commits)))
    if runs is not None:
        transport.add("/actions/runs", lambda url, h: (
            200, {}, github_body(runs)))
    if repository is not None:
        transport.add("", lambda url, h: (
            200, {}, github_body(repository)))
    return transport

# ---------------------------------------------------------------------------
# Directly constructed runtime configuration object (compat assembly tests)
# ---------------------------------------------------------------------------

DEFAULT_GITEA_TARGETS = {
    "gitea:admin/service-a": {
        "app_slug": "app-one",
        "app_display_name": "App One",
        "owner": "admin",
        "repository": "service-a",
    },
    "gitea:admin/service-b": {
        "app_slug": "app-two",
        "app_display_name": "App Two",
        "owner": "admin",
        "repository": "service-b",
    },
}

DEFAULT_HARBOR_TARGETS = {
    "harbor:proj/service-a": {
        "app_slug": "app-one",
        "app_display_name": "App One",
        "project": "proj",
        "repository": "service-a",
    },
}


def evidence_harbor_registry(origin: str = "http://harbor.example:5080") -> dict:
    return {
        "registry_base_url": origin,
        "registry_origin": origin,
        "allow_http": True,
        "auth": {"type": "none"},
    }


# ---------------------------------------------------------------------------
# Canonical-object fixture builders
# ---------------------------------------------------------------------------

def make_repository(repo_id: str = "repo-1") -> Repository:
    return Repository(
        id=repo_id,
        application_id="app-1",
        canonical_uri="https://gitea.example:3000/admin/service-a.git",
        provider="gitea",
    )


def make_revision(
    repo_id: str = "repo-1",
    sha: str = "a" * 40,
    rev_id: str | None = None,
) -> SourceRevision:
    return SourceRevision(
        id=rev_id or f"rev-{sha[:8]}",
        repository_id=repo_id,
        commit_sha=sha,
    )


def make_build_run(
    run_id: str = "run-1",
    repo_id: str | None = "repo-1",
    external_run_id: str = "101",
    attempt: int = 1,
    revision_id: str | None = None,
    head_sha: str | None = None,
) -> BuildRun:
    return BuildRun(
        id=run_id,
        repository_id=repo_id,
        revision_id=revision_id,
        provider="gitea",
        external_run_id=external_run_id,
        attempt=attempt,
        status="completed",
        head_sha=head_sha,
    )


def make_artifact(
    artifact_id: str = "art-1",
    repository_uri: str = "oci://harbor.example:5080/proj/service-a",
    digest_hex: str | None = None,
) -> Artifact:
    return Artifact(
        id=artifact_id,
        repository_uri=repository_uri,
        digest_algorithm="sha256",
        digest_hex=digest_hex or "a" * 64,
        artifact_kind="image",
    )


# ---------------------------------------------------------------------------
# Fake adapter implementation (registry binding tests)
# ---------------------------------------------------------------------------

class FakeSourceAdapter:
    """Minimal in-memory Source+CI adapter-shaped implementation.

    Implements both method families because its descriptors carry SOURCE
    and CI kinds — the registry rejects implementations missing the
    methods their kinds require.
    """

    def __init__(self, descriptor: AdapterDescriptor):
        self.descriptor = descriptor
        self.calls: list[str] = []

    def collect_repository(self, target_key: str) -> AdapterResult:
        self.calls.append(target_key)
        return AdapterResult.success(value=object())

    def collect_runs(self, target_key: str) -> AdapterResult:
        self.calls.append(target_key)
        return AdapterResult.success(value=object())


# ---------------------------------------------------------------------------
# Shared black-box invariant assertion
# ---------------------------------------------------------------------------

def assert_adapter_result_invariants(test, result: AdapterResult) -> None:
    """Assert the P1 §5.3 result invariants on any AdapterResult."""
    from crl.adapters.contracts import CAPABILITY_MISSING_CODES

    test.assertIsInstance(result.status, AdapterStatus)
    if result.status in (
        AdapterStatus.SUCCEEDED, AdapterStatus.SUCCEEDED_WITH_WARNINGS,
    ):
        test.assertIsNotNone(result.value)
        test.assertIsNone(result.problem)
        test.assertIsNone(result.capability)
        if result.status is AdapterStatus.SUCCEEDED:
            test.assertEqual(result.warnings, ())
        else:
            test.assertGreater(len(result.warnings), 0)
    elif result.status is AdapterStatus.CAPABILITY_MISSING:
        test.assertIsNone(result.value)
        test.assertIsNotNone(result.problem)
        test.assertIsInstance(result.capability, Capability)
        test.assertFalse(result.problem.retryable)
        test.assertIn(result.problem.code, CAPABILITY_MISSING_CODES)
    else:
        test.assertIsNone(result.value)
        test.assertIsNotNone(result.problem)
        test.assertIsNone(result.capability)
        expected = result.status is AdapterStatus.FAILED_RETRYABLE
        test.assertEqual(result.problem.retryable, expected)
        test.assertNotIn(result.problem.code, CAPABILITY_MISSING_CODES)
    for warning in result.warnings:
        test.assertIsInstance(warning, str)
    # Safe messages never carry control characters.
    if result.problem is not None:
        for ch in result.problem.safe_message:
            test.assertGreaterEqual(ord(ch), 0x20)
