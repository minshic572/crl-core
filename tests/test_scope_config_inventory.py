"""Harbor inventory reader tests — P2-I M2 (S1/S2/S3 slice).

Loopback fake Harbor HTTP (stdlib only) covering the R2 §8 matrix rows:
one-page, multi-page, max-pages-exhausted partial, 401, 403, 429, 5xx,
timeout, non-authoritative empty, authoritative empty, total-overflow,
malformed entries, tag-cap truncation, and project-cap truncation; plus
desensitization canaries (vulnerability/scan data and secret-valued
fields never enter candidates, options, notices, or errors) and
orchestration semantics (selection-preserving merge, refetch, auth
wiring, capability gating, budget caps).
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.adapters.capabilities import AdapterContractError
from crl.adapters.repository_inventory import (
    AUTHORITY_AUTHORITATIVE,
    AUTHORITY_PARTIAL,
    InventoryBudget,
)
from crl.collectors.harbor_inventory import (
    INVENTORY_NON_AUTHORITATIVE_EMPTY,
    INVENTORY_PARTIAL,
    INVENTORY_RATE_LIMITED,
    INVENTORY_TIMEOUT,
    INVENTORY_UNAUTHORIZED,
    HarborInventoryReader,
)
from crl.config_v2 import validate_and_build_config_v2
from crl.config_v2_assembly import OperatorScopedAuth
from crl.http_transport import BoundedHTTPTransport
from crl.scope_config_inventory import (
    CountingTransport,
    WALK_SOFT_BUDGET_SECONDS,
    run_harbor_inventory,
)
from crl.scope_config_session import OperatorSession, new_csrf_token

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scope_config"


class FakeHarbor:
    """Configurable loopback Harbor /api/v2.0 stub with request log."""

    def __init__(self):
        self.lock = threading.Lock()
        self.projects_pages: dict[int, tuple[int, list]] = {}
        self.repos_pages: dict[tuple[str, int], tuple[int, list]] = {}
        self.artifacts_pages: dict[tuple[str, str, int],
                                   tuple[int, list]] = {}
        self.status_overrides: dict[str, int] = {}
        self.omit_total: set[str] = set()
        self.sleep_seconds: dict[str, float] = {}
        self.requests: list[tuple[str, dict[str, str]]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer._handle(self)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02},
            daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _key(self, path):
        if path == "/api/v2.0/projects":
            return "projects"
        parts = path.split("/")
        # /api/v2.0/projects/{p}/repositories[/{r}/artifacts]
        if len(parts) >= 5 and parts[3] == "projects":
            project = parts[4]
            if len(parts) == 6 and parts[5] == "repositories":
                return f"repos:{project}"
            if len(parts) == 8 and parts[5] == "repositories" \
                    and parts[7] == "artifacts":
                return f"artifacts:{project}:{parts[6]}"
        return "unknown"

    def _handle(self, handler):
        parsed = urlsplit(handler.path)
        query = parse_qs(parsed.query)
        page = int(query.get("page", ["1"])[0])
        key = self._key(parsed.path)
        with self.lock:
            self.requests.append((handler.path, dict(handler.headers)))
        sleep = self.sleep_seconds.get(key)
        if sleep:
            time.sleep(sleep)
        status = self.status_overrides.get(key, 200)
        if status != 200:
            payload = b"error"
            handler.send_response(status)
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)
            return
        if key == "projects":
            code, items = self.projects_pages.get(page, (200, []))
        elif key.startswith("repos:"):
            project = key.split(":", 1)[1]
            code, items = self.repos_pages.get((project, page), (200, []))
        elif key.startswith("artifacts:"):
            _, project, repo = key.split(":")
            code, items = self.artifacts_pages.get(
                (project, repo, page), (200, []))
        else:
            code, items = 404, {"error": "unknown"}
        body = json.dumps(items).encode()
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        total = self._total_for(key, page, items)
        if total is not None and key not in self.omit_total:
            handler.send_header("X-Total-Count", str(total))
        handler.end_headers()
        handler.wfile.write(body)

    def _total_for(self, key, page, items):
        if key == "projects":
            pages = self.projects_pages
            return sum(len(v[1]) for _p, v in pages.items())
        if key.startswith("repos:"):
            project = key.split(":", 1)[1]
            return sum(len(v[1]) for (p, _pg), v in
                       self.repos_pages.items() if p == project)
        if key.startswith("artifacts:"):
            _, project, repo = key.split(":")
            return sum(len(v[1]) for (p, r, _pg), v in
                       self.artifacts_pages.items()
                       if p == project and r == repo)
        return None


def _project(name):
    return {"id": 1, "name": name}


def _repo(project, name):
    return {"id": 2, "name": f"{project}/{name}"}


def _artifact(digest_hex, tags, **extra):
    entry = {"id": 3, "digest": f"sha256:{digest_hex}",
             "tags": [{"name": t} for t in tags]}
    entry.update(extra)
    return entry


def _reader(fake, **overrides):
    params = dict(timeout_seconds=5, max_response_bytes=1 << 20,
                  page_size=50, max_pages=10, max_attempts=1,
                  retry_base_seconds=0, retry_max_seconds=0)
    params.update(overrides)
    transport = BoundedHTTPTransport(
        timeout_seconds=params.pop("timeout_seconds"),
        max_response_bytes=params.pop("max_response_bytes"))
    return HarborInventoryReader(
        transport=transport, base_url=fake.origin, origin=fake.origin,
        **params)


class AuthoritativeWalkTests(unittest.TestCase):

    def setUp(self):
        self.fake = FakeHarbor()
        self.addCleanup(self.fake.close)

    def _budget(self, seconds=60.0):
        return InventoryBudget(
            max_requests=1000,
            deadline_monotonic=time.monotonic() + seconds)

    def test_one_page_authoritative(self):
        self.fake.projects_pages = {1: (200, [_project("team")])}
        self.fake.repos_pages = {
            ("team", 1): (200, [_repo("team", "app")])}
        self.fake.artifacts_pages = {
            ("team", "app", 1): (
                200, [_artifact("a" * 64, ["stable", "edge"])])}
        result, options, errors, stats = _reader(self.fake).read(
            self._budget())
        self.assertEqual(result.authority, AUTHORITY_AUTHORITATIVE)
        self.assertIsNone(result.error)
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate.repository, "team/app")
        self.assertEqual(candidate.source, "harbor-inventory")
        self.assertIn(("project", "team"), candidate.display)
        key = (self.fake.origin, "team/app")
        self.assertEqual(options[key][0], ("edge", "stable"))
        self.assertTrue(options[key][1])
        self.assertEqual(errors, {})
        self.assertEqual(stats["projects"], 1)
        self.assertEqual(stats["repositories"], 1)

    def test_multi_page_authoritative(self):
        self.fake.projects_pages = {
            1: (200, [_project("a")]),
            2: (200, [_project("b")]),
            3: (200, []),
        }
        self.fake.repos_pages = {
            ("a", 1): (200, [_repo("a", "one")]),
            ("b", 1): (200, [_repo("b", "two")]),
        }
        self.fake.artifacts_pages = {
            ("a", "one", 1): (200, [_artifact("a" * 64, ["x"])]),
            ("b", "two", 1): (200, [_artifact("b" * 64, ["y"])]),
        }
        result, _options, _errors, stats = _reader(
            self.fake, page_size=1).read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_AUTHORITATIVE)
        self.assertEqual(stats["projects"], 2)
        self.assertEqual(
            sorted(c.repository for c in result.candidates),
            ["a/one", "b/two"])

    def test_authoritative_empty(self):
        self.fake.projects_pages = {}
        result, _options, _errors, _stats = _reader(self.fake).read(
            self._budget())
        # No pages configured: the stub answers 200 [] with X-Total-Count 0,
        # which is an authoritative empty snapshot.
        self.assertEqual(result.authority, AUTHORITY_AUTHORITATIVE)
        self.assertEqual(result.candidates, ())

    def test_max_pages_exhausted_is_partial(self):
        self.fake.projects_pages = {
            1: (200, [_project("team-a")]),
            2: (200, [_project("team-b")]),
        }
        self.fake.repos_pages = {
            ("team-a", 1): (200, [_repo("team-a", "app")]),
        }
        self.fake.artifacts_pages = {
            ("team-a", "app", 1): (200, [_artifact("a" * 64, ["s"])]),
        }
        result, _o, _e, _s = _reader(
            self.fake, page_size=1, max_pages=1).read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(result.error, INVENTORY_PARTIAL)


class FailClosedMatrixTests(unittest.TestCase):

    def setUp(self):
        self.fake = FakeHarbor()
        self.addCleanup(self.fake.close)

    def _budget(self, seconds=60.0):
        return InventoryBudget(
            max_requests=1000,
            deadline_monotonic=time.monotonic() + seconds)

    def test_projects_401_is_unauthorized(self):
        self.fake.status_overrides = {"projects": 401}
        result, _o, _e, _s = _reader(self.fake).read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(result.error, INVENTORY_UNAUTHORIZED)
        self.assertEqual(result.candidates, ())

    def test_project_403_inline_others_continue(self):
        self.fake.projects_pages = {
            1: (200, [_project("good"), _project("bad")]),
            2: (200, []),
        }
        self.fake.status_overrides = {"repos:bad": 403}
        self.fake.repos_pages = {("good", 1): (200, [_repo("good", "app")])}
        self.fake.artifacts_pages = {
            ("good", "app", 1): (200, [_artifact("a" * 64, ["s"])]),
        }
        result, _o, errors, _s = _reader(self.fake).read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(errors, {"bad": INVENTORY_UNAUTHORIZED})
        self.assertEqual(
            [c.repository for c in result.candidates], ["good/app"])

    def test_429_rate_limited(self):
        self.fake.status_overrides = {"projects": 429}
        result, _o, _e, _s = _reader(self.fake).read(self._budget())
        self.assertEqual(result.error, INVENTORY_RATE_LIMITED)

    def test_5xx_is_partial(self):
        self.fake.status_overrides = {"projects": 500}
        result, _o, _e, _s = _reader(self.fake).read(self._budget())
        self.assertEqual(result.error, INVENTORY_PARTIAL)

    def test_timeout_maps(self):
        self.fake.sleep_seconds = {"projects": 3.0}
        self.fake.projects_pages = {1: (200, [_project("team")])}
        result, _o, _e, _s = _reader(
            self.fake, timeout_seconds=1).read(self._budget())
        self.assertEqual(result.error, INVENTORY_TIMEOUT)

    def test_non_authoritative_empty(self):
        self.fake.projects_pages = {1: (200, [])}
        self.fake.omit_total = {"projects"}
        result, _o, _e, _s = _reader(self.fake).read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(result.error, INVENTORY_NON_AUTHORITATIVE_EMPTY)
        self.assertEqual(result.candidates, ())

    def test_total_overflow_refused(self):
        self.fake.projects_pages = {
            1: (200, [_project(f"p{i}") for i in range(3)]),
        }
        import crl.collectors.harbor_client as _hc
        reader = _reader(self.fake)
        reader._inventory_client = lambda: _hc.HarborInventoryClient(
            transport=reader._transport, base_url=reader._base_url,
            origin=reader._origin, page_size=50, max_pages=10,
            max_attempts=1, retry_base_seconds=0, retry_max_seconds=0,
            max_projects=2)
        result, _o, _e, _s = reader.read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(result.error, INVENTORY_PARTIAL)

    def test_malformed_entries_skipped(self):
        self.fake.projects_pages = {
            1: (200, [_project("team"), {"id": 9}, {"name": ""},
                      {"name": "other/x"}]),
            2: (200, []),
        }
        self.fake.repos_pages = {
            ("team", 1): (200, [_repo("team", "app"),
                                {"id": 1},
                                {"name": "wrong/repo"}]),
        }
        self.fake.artifacts_pages = {
            ("team", "app", 1): (200, [_artifact("a" * 64, ["s"])]),
        }
        result, _o, _e, stats = _reader(self.fake).read(self._budget())
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertGreaterEqual(stats["skipped"], 2)
        self.assertEqual(
            [c.repository for c in result.candidates], ["team/app"])

    def test_tag_cap_truncates_with_partial_options(self):
        tags = [f"t{i:03d}" for i in range(250)]
        self.fake.projects_pages = {1: (200, [_project("team")])}
        self.fake.repos_pages = {("team", 1): (200, [_repo("team", "app")])}
        self.fake.artifacts_pages = {
            ("team", "app", 1): (200, [_artifact("a" * 64, tags)]),
        }
        result, options, _e, _s = _reader(self.fake).read(self._budget())
        key = (self.fake.origin, "team/app")
        self.assertEqual(len(options[key][0]), 200)
        self.assertFalse(options[key][1])
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)


class DesensitizationTests(unittest.TestCase):
    """Canary: scan data and secret-valued fields never surface."""

    def setUp(self):
        self.fake = FakeHarbor()
        self.addCleanup(self.fake.close)

    def _budget(self):
        return InventoryBudget(
            max_requests=1000,
            deadline_monotonic=time.monotonic() + 60.0)

    def test_scan_and_secret_fields_absent(self):
        canary = (FIXTURES / "harbor-artifacts-canary.json").read_text()
        payload = json.loads(canary)
        self.fake.projects_pages = {1: (200, [_project("team")])}
        self.fake.repos_pages = {("team", 1): (200, [_repo("team", "app")])}
        self.fake.artifacts_pages = {("team", "app", 1): (200, payload)}
        result, options, _errors, _stats = _reader(self.fake).read(
            self._budget())
        blob = json.dumps([
            [c.registry_origin, c.repository, list(c.selected_tags),
             c.display, c.error]
            for c in result.candidates
        ]) + json.dumps(
            {f"{o}/{r}": [list(t), c] for (o, r), (t, c) in options.items()},
            sort_keys=True)
        for secret in ("SYNTHETIC-CANARY-SECRET-VALUE",
                       "synthetic-canary-token",
                       "CVE-2099-0001"):
            self.assertNotIn(secret, blob)
        key = (self.fake.origin, "team/app")
        self.assertIn(key, options)
        self.assertEqual(options[key][0], ("stable",))


class OrchestrationTests(unittest.TestCase):
    """run_harbor_inventory: merge, refetch, auth, gating, budgets."""

    def setUp(self):
        self.fake = FakeHarbor()
        self.addCleanup(self.fake.close)
        self.session = OperatorSession(csrf_token=new_csrf_token())

    def _doc(self, credential=None):
        return validate_and_build_config_v2({
            "config_version": 2,
            "runtime": {"data_dir": "data", "listen_host": "127.0.0.1",
                        "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 1},
            "adapters": [
                {"id": "harbor.obs", "implementation": "builtin.harbor.v1",
                 "registry_origin": self.fake.origin, "allow_http": True,
                 "registry_credential": (
                     credential or {"type": "none"}),
                 "token_realms": []},
            ],
            "applications": [{"slug": "shop"}],
            "targets": [
                {"key": "oci:a", "kind": "oci_repository",
                 "application": "shop", "adapter": "harbor.obs",
                 "locator": {"repository": "team/app", "tags": [],
                             "digests": [],
                             "include_index_children": False,
                             "max_index_children": 16},
                 "evidence_sources": [],
                 "verification_bindings": []},
            ],
            "verification_policies": [],
        })

    def _run(self, doc, **overrides):
        params = dict(
            adapter=doc.adapter_by_id["harbor.obs"],
            auth=OperatorScopedAuth(
                adapter_id="harbor.obs",
                username="synthetic-operator-user",
                password="synthetic-operator-pass"),
            session=self.session,
            timeout_seconds=5, max_response_bytes=1 << 20,
            page_size=10, max_pages=4)
        params.update(overrides)
        return run_harbor_inventory(**params)

    def _serve_basic(self):
        self.fake.projects_pages = {1: (200, [_project("team")])}
        self.fake.repos_pages = {("team", 1): (200, [_repo("team", "app")])}
        self.fake.artifacts_pages = {
            ("team", "app", 1): (200, [_artifact("a" * 64, ["stable"])])}

    def test_enumerate_fills_options_not_selection(self):
        # Boxes default unchecked: enumeration fills tag options and
        # display state, never the selection itself.
        self._serve_basic()
        notices = self._run(self._doc())
        self.assertTrue(any("authoritative" in n for n in notices))
        self.assertEqual(len(self.session.candidates), 1)
        self.assertFalse(next(iter(self.session.candidates.values())).selected)
        key = (self.fake.origin, "team/app")
        self.assertEqual(self.session.tag_options[key][0], ("stable",))
        self.assertEqual(self.session.option_projects[key], "team")
        self.assertEqual(self.session.project_errors, {})

    def test_refetch_preserves_administrator_selections(self):
        from crl.scope_config_session import RepositoryCandidate
        self._serve_basic()
        self._run(self._doc())
        key = (self.fake.origin, "team/app")
        self.session.upsert_candidate(RepositoryCandidate(
            registry_origin=key[0], repository=key[1],
            source="harbor-inventory",
            observed_at="2026-09-06T00:00:00+00:00",
            completeness="authoritative",
            display=(("project", "team"),),
            selected_tags=("stable",)))
        self._run(self._doc())
        self.assertEqual(
            self.session.candidates[key].selected_tags, ("stable",))
        self.assertEqual(self.session.tag_options[key][0], ("stable",))

    def test_basic_auth_header_wired(self):
        self._serve_basic()
        doc = self._doc({"type": "basic_env", "username_env": "CRL_H_U",
                         "password_env": "CRL_H_P"})
        self._run(doc)
        auth = [v for _p, h in self.fake.requests
                for k, v in h.items() if k.lower() == "authorization"]
        self.assertTrue(auth)
        self.assertTrue(all(v.startswith("Basic ") for v in auth))
        self.assertEqual(len(self.session.tag_options), 1)
        self.assertEqual(len(self.session.candidates), 1)
        self.assertFalse(next(iter(self.session.candidates.values())).selected)

    def test_oci_implementation_refuses(self):
        doc = self._doc()
        adapter = doc.adapter_by_id["harbor.obs"]
        import dataclasses as _dc
        oci_adapter = _dc.replace(adapter,
                                  implementation="builtin.oci-distribution.v1")
        with self.assertRaises(AdapterContractError):
            run_harbor_inventory(
                adapter=oci_adapter,
                auth=OperatorScopedAuth(adapter_id="harbor.obs"),
                session=self.session,
                timeout_seconds=5, max_response_bytes=1 << 20,
                page_size=10, max_pages=4)

    def test_counting_transport_cap(self):
        transport = CountingTransport(max_requests=1)
        transport.get_json(
            f"{self.fake.origin}/api/v2.0/projects?page=1&page_size=10")
        self.assertEqual(transport.used_requests, 1)
        with self.assertRaises(Exception) as ctx:
            transport.get_json(
                f"{self.fake.origin}/api/v2.0/projects?page=1&page_size=10")
        self.assertEqual(ctx.exception.code, "request_budget_exceeded")

    def test_zero_candidates_still_succeeds(self):
        self.fake.projects_pages = {1: (200, [])}
        self.fake.omit_total = set()
        # Total header present with zero items: authoritative empty.
        notices = self._run(self._doc())
        self.assertTrue(any("authoritative" in n for n in notices))
        self.assertEqual(self.session.candidates, {})


class _StepClock:
    """Deterministic monotonic clock: first value, then last value forever."""

    def __init__(self, values: list[float]) -> None:
        self._values = list(values)

    def __call__(self) -> float:
        if len(self._values) > 1:
            return self._values.pop(0)
        return self._values[0]


class WalkSoftBudgetTests(unittest.TestCase):
    """SCOPE-CE-BUDGET (soft semantics): B stops new logical GETs, not time.

    The inventory walk observes :data:`WALK_SOFT_BUDGET_SECONDS` at the
    existing pre-action checkpoints.  A fake monotonic clock crossing B before
    the first checkpoint must stop the walk with a non-authoritative partial
    and zero Provider requests.  The residual is explicit: an action already
    admitted before B keeps its own pagination and completion time is
    unbounded (see design §5.2); these tests never assert a time bound.
    """

    def setUp(self):
        self.fake = FakeHarbor()
        self.addCleanup(self.fake.close)
        self.session = OperatorSession(csrf_token=new_csrf_token())

    def _doc(self):
        return validate_and_build_config_v2({
            "config_version": 2,
            "runtime": {"data_dir": "data", "listen_host": "127.0.0.1",
                        "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 1},
            "adapters": [
                {"id": "harbor.obs", "implementation": "builtin.harbor.v1",
                 "registry_origin": self.fake.origin, "allow_http": True,
                 "registry_credential": {"type": "none"},
                 "token_realms": []},
            ],
            "applications": [{"slug": "shop"}],
            "targets": [],
            "verification_policies": [],
        })

    def _run(self, doc, time_fn):
        return run_harbor_inventory(
            adapter=doc.adapter_by_id["harbor.obs"],
            auth=OperatorScopedAuth(
                adapter_id="harbor.obs",
                username="synthetic-operator-user",
                password="synthetic-operator-pass"),
            session=self.session,
            timeout_seconds=5, max_response_bytes=1 << 20,
            page_size=10, max_pages=4, time_fn=time_fn)

    def _serve_basic(self):
        self.fake.projects_pages = {1: (200, [_project("team")])}
        self.fake.repos_pages = {("team", 1): (200, [_repo("team", "app")])}
        self.fake.artifacts_pages = {
            ("team", "app", 1): (200, [_artifact("a" * 64, ["stable"])])}

    def test_soft_budget_constant_is_frozen(self):
        # B is a fixed named code constant (300s), not a configuration key.
        self.assertEqual(WALK_SOFT_BUDGET_SECONDS, 300)

    def _crossing_clock(self) -> "_StepClock":
        return _StepClock([0.0, float(WALK_SOFT_BUDGET_SECONDS) + 1.0])

    def test_budget_checkpoint_stops_new_logical_get_and_is_partial(self):
        self._serve_basic()
        notices = self._run(self._doc(), self._crossing_clock())
        # No logical GET (project/repository/tag) was started.
        self.assertEqual(self.fake.requests, [])
        self.assertTrue(any("partial" in n for n in notices), notices)
        self.assertEqual(self.session.candidates, {})
        self.assertEqual(self.session.tag_options, {})

    def test_disabling_budget_checkpoint_breaks_the_counterexample(self):
        # Sensitivity control: with the pre-action checkpoint disabled the same
        # fake clock no longer stops the walk, so a new logical GET starts.
        self._serve_basic()
        from crl.collectors.harbor_inventory import HarborInventoryReader

        original = HarborInventoryReader._consume
        HarborInventoryReader._consume = lambda self, budget: None
        try:
            self._run(self._doc(), self._crossing_clock())
        finally:
            HarborInventoryReader._consume = original
        self.assertTrue(
            self.fake.requests,
            "disabling the soft-budget checkpoint must start a logical GET")


if __name__ == "__main__":
    unittest.main()
