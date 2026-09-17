"""Tests for the fixed GitHub REST client (P2-D).

Covers fixed headers/credential confinement, bounded retry/rate-limit
classification (including Commit API 409 non-retryability), strict Link
pagination validation, Actions envelope/count consistency, authoritative
empty semantics, response closure, and token zero-leak across repr and
exceptions.  All network I/O is replaced by recording fake transports or an
injected fake opener — no external DNS/network.
"""

from __future__ import annotations

import json
import sys
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.collectors.github_client import (
    GITHUB_API_ORIGIN,
    GITHUB_API_VERSION,
    GITHUB_MAX_ATTEMPTS_HARD,
    GITHUB_USER_AGENT,
    GitHubClient,
    GitHubHTTPTransport,
    GitHubTransportError,
    GitHubPagedResult,
    _classify_http_error,
    _extract_next_rel,
)

_OWNER = "acme"
_REPO = "app"
_NEXT_1 = (
    f"<{GITHUB_API_ORIGIN}/repos/{_OWNER}/{_REPO}/commits?page=2&per_page=100>; "
    'rel="next"'
)


class _FakeTransport:
    """Recording fake transport: returns queued responses or raises.

    Each queued item is ``(status, headers, body)`` or an exception to raise.
    """

    def __init__(self, responses=None):
        self._responses = list(responses or [])
        self.requests = []

    def request(self, url, headers):
        self.requests.append((url, dict(headers)))
        if not self._responses:
            raise AssertionError("no scripted response for a request")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _FakeHeaders:
    def __init__(self, values=None):
        self._values = {str(k).lower(): str(v) for k, v in (values or {}).items()}

    def get(self, name, default=None):
        return self._values.get(str(name).lower(), default)


class _FakeResponse:
    def __init__(self, body: bytes, headers=None):
        self._body = body
        self._pos = 0
        self.headers = _FakeHeaders(headers or {})
        self.closed = False

    def read(self, n=-1):
        if self.closed:
            return b""
        if n is None or n < 0:
            rest = self._body[self._pos:]
            self._pos = len(self._body)
            return rest
        start = self._pos
        self._pos = min(len(self._body), start + n)
        return self._body[start:self._pos]

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _FakeOpener:
    def __init__(self, response=None, http_error=None, url_error=None):
        self._response = response
        self._http_error = http_error
        self._url_error = url_error

    def open(self, request, timeout=None):
        if self._url_error is not None:
            raise self._url_error
        if self._http_error is not None:
            raise self._http_error
        return self._response


def _client(transport, *, max_attempts=3, max_pages=3, page_size=100,
            bearer=None, sleeps=None):
    return GitHubClient(
        owner=_OWNER,
        repository=_REPO,
        api_origin=GITHUB_API_ORIGIN,
        bearer_token=bearer,
        timeout_seconds=15,
        max_response_bytes=4 * 1024 * 1024,
        page_size=page_size,
        max_pages=max_pages,
        max_attempts=max_attempts,
        retry_base_seconds=1,
        retry_max_seconds=4,
        sleep_fn=(sleeps.append if sleeps is not None else lambda s: None),
        transport=transport,
    )


def _body(payload) -> bytes:
    return json.dumps(payload).encode("utf-8")


def _commit(sha: str) -> dict:
    return {"sha": sha, "commit": {"author": {"date": "2026-08-01T00:00:00Z"}}}


class FixedHeaderTests(unittest.TestCase):
    def test_anonymous_request_sends_exact_fixed_headers(self):
        transport = _FakeTransport([(200, {}, _body([]))])
        client = _client(transport)
        client.get_commits()
        _url, headers = transport.requests[0]
        self.assertEqual(headers["Accept"], "application/vnd.github+json")
        self.assertEqual(headers["X-GitHub-Api-Version"], GITHUB_API_VERSION)
        self.assertEqual(headers["User-Agent"], GITHUB_USER_AGENT)
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Cookie", headers)

    def test_caller_cannot_override_the_frozen_user_agent(self):
        # P2-D-06: the client exposes no user_agent parameter, so a caller
        # override is rejected (TypeError) and the emitted header is always
        # the frozen CRL constant.
        transport = _FakeTransport([])
        with self.assertRaises(TypeError):
            GitHubClient(
                owner=_OWNER, repository=_REPO,
                api_origin=GITHUB_API_ORIGIN,
                transport=transport,
                user_agent="Caller-Override/9",
            )
        emitted = _FakeTransport([(200, {}, _body([]))])
        client = _client(emitted)
        client.get_commits()
        _url, headers = emitted.requests[0]
        self.assertEqual(headers["User-Agent"], GITHUB_USER_AGENT)
        self.assertNotIn("Caller-Override", headers["User-Agent"])

    def test_client_rejects_attempts_above_hard_cap(self):
        # P2-D-03: the client hard cap is enforced at construction.
        with self.assertRaises(ValueError):
            _client(_FakeTransport([]), max_attempts=GITHUB_MAX_ATTEMPTS_HARD + 1)
        with self.assertRaises(ValueError):
            _client(_FakeTransport([]), max_attempts=0)

    def test_bearer_sent_only_to_exact_api_origin(self):
        transport = _FakeTransport([
            (200, {}, _body({"id": 1, "full_name": "acme/app", "name": "app"})),
        ])
        client = _client(transport, bearer="secret-token-canary")
        client.get_repository()
        _url, headers = transport.requests[0]
        self.assertTrue(_url.startswith(f"{GITHUB_API_ORIGIN}/"))
        self.assertEqual(headers["Authorization"], "Bearer secret-token-canary")

    def test_bearer_token_never_appears_in_repr(self):
        transport = _FakeTransport([])
        client = _client(transport, bearer="secret-token-canary")
        self.assertNotIn("secret-token-canary", repr(client))

    def test_non_official_origin_rejected(self):
        transport = _FakeTransport([])
        with self.assertRaises(ValueError):
            GitHubClient(
                owner=_OWNER, repository=_REPO,
                api_origin="https://api.example.com", transport=transport,
            )

    def test_empty_bearer_rejected(self):
        with self.assertRaises(ValueError):
            _client(_FakeTransport([]), bearer="")

    def test_requests_are_recorded_bounded(self):
        transport = _FakeTransport([(200, {}, _body([]))])
        client = _client(transport)
        client.get_commits()
        self.assertEqual(client.requests_issued, 1)


class RepositoryTests(unittest.TestCase):
    def test_get_repository_returns_object(self):
        transport = _FakeTransport([
            (200, {}, _body({"id": 1, "full_name": "acme/app", "name": "app"})),
        ])
        client = _client(transport)
        self.assertEqual(client.get_repository()["full_name"], "acme/app")

    def test_get_repository_non_object_rejected(self):
        transport = _FakeTransport([(200, {}, _body([]))])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_repository()
        self.assertEqual(ctx.exception.code, "unexpected_json_shape")


class CommitPaginationTests(unittest.TestCase):
    def test_single_page_commits(self):
        transport = _FakeTransport([(200, {}, _body([_commit("a" * 40)]))])
        client = _client(transport)
        result = client.get_commits()
        self.assertIsInstance(result, GitHubPagedResult)
        self.assertEqual(result.records_seen, 1)
        self.assertEqual(result.pages_fetched, 1)
        self.assertFalse(result.authoritative_empty)
        self.assertEqual(result.items[0]["sha"], "a" * 40)

    def test_multi_page_commits_follows_validated_next(self):
        transport = _FakeTransport([
            (200, {"Link": _NEXT_1}, _body([_commit("a" * 40)])),
            (200, {}, _body([_commit("b" * 40)])),
        ])
        client = _client(transport)
        result = client.get_commits()
        self.assertEqual(result.pages_fetched, 2)
        self.assertEqual(result.records_seen, 2)
        self.assertEqual(len(transport.requests), 2)
        # The followed request used the same origin/path and canonical query.
        second_url = transport.requests[1][0]
        self.assertTrue(second_url.startswith(
            f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100"))

    def test_empty_commit_page_is_complete_but_not_authoritative_empty(self):
        transport = _FakeTransport([(200, {}, _body([]))])
        client = _client(transport)
        result = client.get_commits()
        self.assertEqual(result.items, ())
        self.assertEqual(result.pages_fetched, 1)
        self.assertFalse(result.authoritative_empty)

    def test_overfull_commit_page_rejected(self):
        # P2-D-04: a page with more objects than the requested per_page is
        # an over-limit Provider response and must fail closed.
        transport = _FakeTransport([
            (200, {}, _body([_commit(f"{i:040x}") for i in range(101)])),
        ])
        client = _client(transport, page_size=100)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "overfull_page")

    def test_exact_boundary_page_accepted(self):
        # P2-D-04 positive control: exactly per_page objects on the last page
        # (with no next Link) is a complete, valid page.
        transport = _FakeTransport([
            (200, {}, _body([_commit(f"{i:040x}") for i in range(100)])),
        ])
        client = _client(transport, page_size=100)
        result = client.get_commits()
        self.assertEqual(result.records_seen, 100)
        self.assertEqual(result.pages_fetched, 1)

    def test_aggregate_object_cap_constant(self):
        # P2-D-04: max_pages * per_page is the deterministic aggregate object
        # bound enforced before extending the result.
        client = _client(_FakeTransport([]), page_size=50, max_pages=4)
        self.assertEqual(client._aggregate_object_cap, 200)

    def test_max_pages_exhausted_fails_closed(self):
        next_link = (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100>; "
            'rel="next"'
        )
        next2_link = (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=3&per_page=100>; "
            'rel="next"'
        )
        transport = _FakeTransport([
            (200, {"Link": next_link}, _body([_commit("a" * 40)])),
            (200, {"Link": next2_link}, _body([_commit("b" * 40)])),
        ])
        client = _client(transport, max_pages=2)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "pagination_limit_exceeded")

    def test_invalid_json_body(self):
        transport = _FakeTransport([(200, {}, b"{not json")])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "invalid_json")

    def test_non_array_commits_rejected(self):
        transport = _FakeTransport([(200, {}, _body({}))])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "unexpected_json_shape")


class LinkValidationTests(unittest.TestCase):
    def _run(self, link: str, responses_after: int = 0):
        script = [
            (200, {"Link": link}, _body([_commit("a" * 40)])),
        ]
        for _ in range(responses_after):
            script.append((200, {}, _body([_commit("b" * 40)])))
        transport = _FakeTransport(script)
        client = _client(transport)
        try:
            client.get_commits()
            return None
        except GitHubTransportError as exc:
            return exc.code

    def _next(self, url):
        return f"<{url}>; rel=\"next\""

    def test_valid_next_accepted(self):
        self.assertIsNone(self._run(
            self._next(f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100"),
            responses_after=1,
        ))

    def test_cross_origin_next_rejected(self):
        self.assertEqual(
            self._run(self._next("https://evil.example/repos/acme/app/commits?page=2&per_page=100")),
            "invalid_pagination_link",
        )

    def test_cross_origin_http_scheme_rejected(self):
        self.assertEqual(
            self._run(self._next("http://api.github.com/repos/acme/app/commits?page=2&per_page=100")),
            "invalid_pagination_link",
        )

    def test_alternate_path_rejected(self):
        self.assertEqual(
            self._run(self._next(f"{GITHUB_API_ORIGIN}/repos/acme/other/commits?page=2&per_page=100")),
            "invalid_pagination_link",
        )

    def test_extra_query_key_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100&x=1")),
            "invalid_pagination_link",
        )

    def test_repeated_query_key_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&page=2&per_page=100")),
            "invalid_pagination_link",
        )

    def test_non_canonical_page_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=02&per_page=100")),
            "invalid_pagination_link",
        )

    def test_non_next_page_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=3&per_page=100")),
            "invalid_pagination_link",
        )

    def test_per_page_drift_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=50")),
            "invalid_pagination_link",
        )

    def test_userinfo_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}@evil.com/repos/acme/app/commits?page=2&per_page=100")),
            "invalid_pagination_link",
        )

    def test_fragment_rejected(self):
        self.assertEqual(
            self._run(self._next(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100#x")),
            "invalid_pagination_link",
        )

    def test_missing_required_query_key_rejected(self):
        self.assertEqual(
            self._run(self._next(f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2")),
            "invalid_pagination_link",
        )

    def test_multiple_next_relations_rejected(self):
        link = (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100>; rel=\"next\", "
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=3&per_page=100>; rel=\"next\""
        )
        self.assertEqual(self._run(link), "invalid_pagination_link")

    def test_links_with_other_rels_ignored_when_no_next(self):
        link = (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=1&per_page=100>; rel=\"first\", "
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=1&per_page=100>; rel=\"last\""
        )
        self.assertIsNone(self._run(link))

    def test_extract_next_rel(self):
        header = (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100>; rel=\"next\", "
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=3&per_page=100>; rel=\"last\""
        )
        self.assertEqual(
            _extract_next_rel(header),
            f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=2&per_page=100",
        )
        self.assertIsNone(_extract_next_rel(""))
        self.assertIsNone(_extract_next_rel('<x>; rel="last"'))


class ActionsEnvelopeTests(unittest.TestCase):
    def test_actions_runs_success(self):
        payload = {
            "total_count": 1,
            "workflow_runs": [{"id": 42424242, "status": "completed"}],
        }
        transport = _FakeTransport([(200, {}, _body(payload))])
        client = _client(transport)
        result = client.get_actions_runs()
        self.assertEqual(result.total_count, 1)
        self.assertEqual(result.records_seen, 1)
        self.assertFalse(result.authoritative_empty)

    def test_actions_empty_is_authoritative_empty(self):
        transport = _FakeTransport([
            (200, {}, _body({"total_count": 0, "workflow_runs": []})),
        ])
        client = _client(transport)
        result = client.get_actions_runs()
        self.assertEqual(result.total_count, 0)
        self.assertEqual(result.items, ())
        self.assertTrue(result.authoritative_empty)

    def test_actions_empty_with_any_run_is_contradiction(self):
        transport = _FakeTransport([
            (200, {}, _body({"total_count": 0, "workflow_runs": [
                {"id": 42424242, "status": "completed"}]})),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "total_count_mismatch")

    def test_actions_empty_with_next_link_is_contradiction(self):
        link = (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/actions/runs?page=2&per_page=100>; "
            'rel="next"'
        )
        transport = _FakeTransport([
            (200, {"Link": link}, _body({"total_count": 0, "workflow_runs": []})),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "total_count_mismatch")
        # No second page was fetched for a contradictory envelope.
        self.assertEqual(len(transport.requests), 1)

    def test_actions_count_mismatch_after_pagination(self):
        transport = _FakeTransport([
            (200, {}, _body({"total_count": 3, "workflow_runs": [
                {"id": 42424242, "status": "completed"}]})),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "total_count_mismatch")

    def _next_actions(self, page: int) -> str:
        return (
            f"<{GITHUB_API_ORIGIN}/repos/acme/app/actions/runs"
            f"?page={page}&per_page=100>; rel=\"next\""
        )

    def test_cross_page_total_count_drift_downwards_rejected(self):
        # P2-D-04: page 1 reports total_count=999, page 2 reports 2.  The
        # first value must be frozen and the drift must fail closed.
        transport = _FakeTransport([
            (200, {"Link": self._next_actions(2)}, _body({
                "total_count": 999,
                "workflow_runs": [{"id": 42424242, "status": "completed"}],
            })),
            (200, {}, _body({
                "total_count": 2,
                "workflow_runs": [{"id": 42424243, "status": "completed"}],
            })),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "total_count_mismatch")

    def test_cross_page_total_count_drift_upwards_rejected(self):
        # P2-D-04: drift in the other direction (2 then 999) is also a
        # contradiction and must fail closed.
        transport = _FakeTransport([
            (200, {"Link": self._next_actions(2)}, _body({
                "total_count": 2,
                "workflow_runs": [{"id": 42424242, "status": "completed"}],
            })),
            (200, {}, _body({
                "total_count": 999,
                "workflow_runs": [{"id": 42424243, "status": "completed"}],
            })),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "total_count_mismatch")

    def test_overfull_actions_page_rejected(self):
        # P2-D-04: a workflow_runs page longer than the requested per_page
        # must fail closed even when total_count matches.
        runs = [{"id": 42424242 + i, "status": "completed"} for i in range(101)]
        transport = _FakeTransport([
            (200, {}, _body({"total_count": 101, "workflow_runs": runs})),
        ])
        client = _client(transport, page_size=100)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "overfull_page")

    def test_actions_exact_boundary_page_accepted(self):
        # P2-D-04 positive control: exactly per_page runs with matching
        # total_count is valid.
        runs = [{"id": 42424242 + i, "status": "completed"} for i in range(100)]
        transport = _FakeTransport([
            (200, {}, _body({"total_count": 100, "workflow_runs": runs})),
        ])
        client = _client(transport, page_size=100)
        result = client.get_actions_runs()
        self.assertEqual(result.records_seen, 100)
        self.assertFalse(result.authoritative_empty)

    def test_actions_missing_total_count_rejected(self):
        transport = _FakeTransport([
            (200, {}, _body({"workflow_runs": []})),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "unexpected_json_shape")

    def test_actions_bool_total_count_rejected(self):
        transport = _FakeTransport([
            (200, {}, _body({"total_count": True, "workflow_runs": []})),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "unexpected_json_shape")

    def test_actions_runs_not_list_rejected(self):
        transport = _FakeTransport([
            (200, {}, _body({"total_count": 0, "workflow_runs": {}})),
        ])
        client = _client(transport)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_actions_runs()
        self.assertEqual(ctx.exception.code, "unexpected_json_shape")


class FailureClassificationTests(unittest.TestCase):
    def _error(self, code, status=None, retry_after=None):
        return GitHubTransportError(
            code, "simulated", status=status, retry_after_seconds=retry_after)

    def test_401_non_retryable_one_request(self):
        transport = _FakeTransport([self._error("http_401", 401)])
        client = _client(transport, max_attempts=3)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "http_401")
        self.assertEqual(len(transport.requests), 1)

    def test_ordinary_403_non_retryable_one_request(self):
        transport = _FakeTransport([self._error("http_403", 403)])
        client = _client(transport, max_attempts=3)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "http_403")
        self.assertEqual(len(transport.requests), 1)

    def test_404_non_retryable(self):
        transport = _FakeTransport([self._error("http_404", 404)])
        client = _client(transport, max_attempts=3)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "http_404")
        self.assertEqual(len(transport.requests), 1)

    def test_commit_api_409_never_retries_even_with_max_attempts_gt_one(self):
        transport = _FakeTransport([self._error("http_409", 409)])
        client = _client(transport, max_attempts=3)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "http_409")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(len(transport.requests), 1)

    def test_rate_limit_403_retries_then_fails(self):
        sleeps = []
        transport = _FakeTransport([
            self._error("rate_limit_403", 403, retry_after=1),
            self._error("rate_limit_403", 403, retry_after=1),
            self._error("rate_limit_403", 403, retry_after=1),
        ])
        client = _client(transport, max_attempts=3, sleeps=sleeps)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "rate_limit_403")
        self.assertEqual(len(transport.requests), 3)
        self.assertTrue(sleeps)

    def test_429_retries_and_respects_retry_after(self):
        sleeps = []
        transport = _FakeTransport([
            self._error("http_429", 429, retry_after=2),
            (200, {}, _body([_commit("a" * 40)])),
        ])
        client = _client(transport, max_attempts=3, sleeps=sleeps)
        result = client.get_commits()
        self.assertEqual(result.records_seen, 1)
        self.assertEqual(len(transport.requests), 2)
        self.assertEqual(sleeps, [2])

    def test_5xx_retries_then_succeeds(self):
        sleeps = []
        transport = _FakeTransport([
            self._error("http_5xx", 503),
            (200, {}, _body([_commit("a" * 40)])),
        ])
        client = _client(transport, max_attempts=3, sleeps=sleeps)
        result = client.get_commits()
        self.assertEqual(result.records_seen, 1)
        self.assertEqual(len(transport.requests), 2)

    def test_network_timeout_retries(self):
        sleeps = []
        transport = _FakeTransport([
            self._error("network_timeout"),
            (200, {}, _body([_commit("a" * 40)])),
        ])
        client = _client(transport, max_attempts=3, sleeps=sleeps)
        result = client.get_commits()
        self.assertEqual(result.records_seen, 1)
        self.assertTrue(sleeps)

    def test_redirect_rejected_non_retryable(self):
        transport = _FakeTransport([self._error("redirect_rejected")])
        client = _client(transport, max_attempts=3)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "redirect_rejected")
        self.assertEqual(len(transport.requests), 1)

    def test_retry_exhaustion_propagates_last_error(self):
        transport = _FakeTransport([
            self._error("http_5xx", 500),
            self._error("http_5xx", 500),
            self._error("http_5xx", 500),
        ])
        client = _client(transport, max_attempts=3)
        with self.assertRaises(GitHubTransportError) as ctx:
            client.get_commits()
        self.assertEqual(ctx.exception.code, "http_5xx")
        self.assertEqual(len(transport.requests), 3)

    def test_token_never_appears_in_error(self):
        transport = _FakeTransport([self._error("http_403", 403)])
        client = _client(transport, bearer="secret-token-canary")
        with self.assertRaises(GitHubTransportError) as exc:
            client.get_commits()
        text = repr(exc.exception)
        self.assertNotIn("secret-token-canary", text)


class HttpStatusClassificationTests(unittest.TestCase):
    def test_classify_http_error(self):
        class _H:
            def __init__(self, values):
                self._v = values
            def get(self, name, default=None):
                return self._v.get(name.lower(), default)

        self.assertEqual(
            _classify_http_error(401, _H({}), None), "http_401")
        self.assertEqual(
            _classify_http_error(403, _H({}), None), "http_403")
        self.assertEqual(
            _classify_http_error(403, _H({"x-ratelimit-remaining": "0"}), None),
            "rate_limit_403")
        self.assertEqual(
            _classify_http_error(403, _H({}), 5), "rate_limit_403")
        self.assertEqual(
            _classify_http_error(404, _H({}), None), "http_404")
        self.assertEqual(
            _classify_http_error(409, _H({}), None), "http_409")
        self.assertEqual(
            _classify_http_error(429, _H({}), None), "http_429")
        self.assertEqual(
            _classify_http_error(503, _H({}), None), "http_5xx")
        self.assertEqual(
            _classify_http_error(301, _H({}), None), "redirect_rejected")
        self.assertEqual(
            _classify_http_error(422, _H({}), None), "http_422")


class RealTransportResponseTests(unittest.TestCase):
    """Exercise the production transport's body/closure/whitelist logic with
    an injected fake opener — no network."""

    def test_success_response_closed_and_whitelisted(self):
        resp = _FakeResponse(
            _body({"a": 1}),
            headers={"Link": "<x>; rel=\"last\"",
                     "Set-Cookie": "sid=canary",
                     "X-RateLimit-Remaining": "4999"},
        )
        transport = GitHubHTTPTransport(
            api_origin=GITHUB_API_ORIGIN,
            timeout_seconds=15,
            max_response_bytes=1024 * 1024,
            opener=_FakeOpener(response=resp),
        )
        status, headers, body = transport.request(
            f"{GITHUB_API_ORIGIN}/repos/acme/app", {},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body.decode("utf-8")), {"a": 1})
        # Whitelisted headers surface; Set-Cookie never does.
        self.assertIn("Link", headers)
        self.assertIn("X-RateLimit-Remaining", headers)
        self.assertNotIn("Set-Cookie", headers)
        self.assertTrue(resp.closed)

    def test_oversized_response_fails_closed_and_closed(self):
        resp = _FakeResponse(b"x" * 4096)
        transport = GitHubHTTPTransport(
            api_origin=GITHUB_API_ORIGIN,
            timeout_seconds=15,
            max_response_bytes=1024,
            opener=_FakeOpener(response=resp),
        )
        with self.assertRaises(GitHubTransportError) as ctx:
            transport.request(f"{GITHUB_API_ORIGIN}/repos/acme/app", {})
        self.assertEqual(ctx.exception.code, "response_too_large")
        self.assertTrue(resp.closed)

    def test_content_length_over_limit_fails_closed(self):
        resp = _FakeResponse(
            b"{}", headers={"Content-Length": "99999999"})
        transport = GitHubHTTPTransport(
            api_origin=GITHUB_API_ORIGIN,
            timeout_seconds=15,
            max_response_bytes=1024,
            opener=_FakeOpener(response=resp),
        )
        with self.assertRaises(GitHubTransportError) as ctx:
            transport.request(f"{GITHUB_API_ORIGIN}/repos/acme/app", {})
        self.assertEqual(ctx.exception.code, "response_too_large")

    def test_http_error_response_closed(self):
        class _Fp:
            def __init__(self):
                self.closed = False
            def read(self, n=-1):
                return b""
            def close(self):
                self.closed = True

        fp = _Fp()
        err = urllib.error.HTTPError(
            f"{GITHUB_API_ORIGIN}/repos/acme/app/commits", 409, "Conflict",
            {"Retry-After": "1", "X-RateLimit-Remaining": "5"}, fp,
        )
        transport = GitHubHTTPTransport(
            api_origin=GITHUB_API_ORIGIN,
            timeout_seconds=15,
            max_response_bytes=1024 * 1024,
            opener=_FakeOpener(http_error=err),
        )
        with self.assertRaises(GitHubTransportError) as ctx:
            transport.request(
                f"{GITHUB_API_ORIGIN}/repos/acme/app/commits?page=1&per_page=100",
                {},
            )
        self.assertEqual(ctx.exception.code, "http_409")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.retry_after_seconds, 1)
        self.assertTrue(fp.closed)

    def test_urllib_error_maps_to_network_failure(self):
        transport = GitHubHTTPTransport(
            api_origin=GITHUB_API_ORIGIN,
            timeout_seconds=15,
            max_response_bytes=1024 * 1024,
            opener=_FakeOpener(
                url_error=urllib.error.URLError("boom timed out")),
        )
        with self.assertRaises(GitHubTransportError) as ctx:
            transport.request(f"{GITHUB_API_ORIGIN}/repos/acme/app", {})
        self.assertEqual(ctx.exception.code, "network_timeout")


if __name__ == "__main__":
    unittest.main()