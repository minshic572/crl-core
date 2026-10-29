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
from urllib.parse import parse_qs, parse_qsl, quote, urljoin, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.adapters.capabilities import AdapterContractError
from crl.adapters.repository_inventory import (
    AUTHORITY_AUTHORITATIVE,
    AUTHORITY_PARTIAL,
    OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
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
from crl.collectors.oci_catalog_inventory import (
    CATALOG_ENDPOINT,
    CATALOG_ENDPOINT_UNAVAILABLE,
    REPOSITORIES_TOTAL_MAX,
    TAGS_ENDPOINT,
    TAGS_PER_REPOSITORY_MAX,
    OciCatalogInventoryReader,
    RegistryReadBudgetExceeded,
    RegistryReadOutcome,
    StaticRegistryReadSeam,
)
from crl.config_v2 import validate_and_build_config_v2
from crl.config_v2_assembly import OperatorScopedAuth
from crl.http_transport import BoundedHTTPTransport
from crl.scope_config_inventory import (
    CountingTransport,
    WALK_SOFT_BUDGET_SECONDS,
    run_inventory,
)
from crl.scope_config_session import (
    SELECTION_ENTRIES_MAX,
    OperatorSession,
    RepositoryCandidate,
    new_csrf_token,
    utc_observed_at,
)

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
    """run_inventory: merge, refetch, auth, gating, budgets."""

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
            "applications": [{"slug": "example.com/shop"}],
            "targets": [
                {"key": "oci:a", "kind": "oci_repository",
                 "application": "example.com/shop", "adapter": "harbor.obs",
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
        return run_inventory(**params)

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

    def test_unsupported_implementation_refuses(self):
        doc = self._doc()
        adapter = doc.adapter_by_id["harbor.obs"]
        import dataclasses as _dc
        source_adapter = _dc.replace(
            adapter, implementation="builtin.gitea.v1")
        with self.assertRaises(AdapterContractError):
            run_inventory(
                adapter=source_adapter,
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
            "applications": [{"slug": "example.com/shop"}],
            "targets": [],
            "verification_policies": [],
        })

    def _run(self, doc, time_fn):
        return run_inventory(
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


def _oci_adapter(origin, adapter_id="oci.obs", credential=None):
    doc = validate_and_build_config_v2({
        "config_version": 2,
        "runtime": {"data_dir": "data", "listen_host": "127.0.0.1",
                    "listen_port": 8080},
        "limits": {"request_timeout_seconds": 5,
                   "max_response_bytes": 1 << 20,
                   "max_pages": 10, "page_size": 10, "max_attempts": 1},
        "adapters": [{
            "id": adapter_id,
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": origin, "allow_http": True,
            "registry_credential": credential or {"type": "none"},
            "token_realms": []}],
        "applications": [{"slug": "example.com/shop"}],
        "targets": [],
        "verification_policies": [],
    })
    return doc.adapter_by_id[adapter_id]


def _paginate(items, n, last):
    start = 0
    if last:
        if last not in items:
            return [], False
        start = items.index(last) + 1
    page = items[start:start + n]
    return page, (start + len(page)) < len(items)


_ANOMALY_CROSS_ORIGIN = "cross_origin"
_ANOMALY_LOOP = "loop"
_ANOMALY_FRAGMENT = "fragment"


class InProcessSeam:
    """In-process simulated registry seam recording every bounded read."""

    def __init__(
        self, *, origin="http://127.0.0.1:5999", repositories=(),
        tags=None, link_mode=True, catalog_status=200, tags_status=200,
        tags_error_repos=(), catalog_invalid=False, tags_invalid=False,
        link_anomaly=None, fail_reads=None, clock=None,
    ):
        self.origin = origin
        self.repositories = list(repositories)
        self.tags = dict(tags or {})
        self.link_mode = link_mode
        self.catalog_status = catalog_status
        self.tags_status = tags_status
        self.tags_error_repos = set(tags_error_repos)
        self.catalog_invalid = catalog_invalid
        self.tags_invalid = tags_invalid
        self.link_anomaly = link_anomaly
        self.fail_reads = set(fail_reads or ())
        self.reads: list[tuple[str, str, str]] = []
        self._read_index = 0
        self._clock = clock or (lambda: 0.0)
        self._validator = StaticRegistryReadSeam(
            origin=origin, adapter=_oci_adapter(origin),
            auth=OperatorScopedAuth(adapter_id="oci.obs"),
            transport=CountingTransport(max_requests=1), time_fn=self._clock)

    def catalog_target(self, *, page_size, last=""):
        return self._validator.catalog_target(page_size=page_size, last=last)

    def tags_target(self, *, repository, page_size, last=""):
        return self._validator.tags_target(
            repository=repository, page_size=page_size, last=last)

    def next_target(self, *, link_header, endpoint, repository):
        return self._validator.next_target(
            link_header=link_header, endpoint=endpoint, repository=repository)

    def read(self, target, budget):
        try:
            budget.consume(self._clock())
        except AdapterContractError:
            raise RegistryReadBudgetExceeded() from None
        n, last = self._params(target)
        self._read_index += 1
        self.reads.append((target.endpoint, target.repository, last))
        if self._read_index in self.fail_reads:
            return RegistryReadOutcome(ok=False, status=504, error="http_5xx")
        if target.endpoint == CATALOG_ENDPOINT:
            return self._catalog(n, last)
        return self._tags(target.repository, n, last)

    def _params(self, target):
        if target.url is not None:
            query = dict(parse_qsl(urlsplit(target.url).query))
            return int(query.get("n", "0")), query.get("last", "")
        return target.page_size, target.last

    def _catalog(self, n, last):
        if self.catalog_status != 200:
            return RegistryReadOutcome(
                ok=False, status=self.catalog_status, error="http_x")
        if self.catalog_invalid:
            return RegistryReadOutcome(ok=False, error="invalid_json")
        page, has_more = _paginate(self.repositories, n, last)
        return RegistryReadOutcome(
            ok=True, status=200, data={"repositories": page},
            headers=self._headers(
                CATALOG_ENDPOINT, "", n, last, page, has_more))

    def _tags(self, repository, n, last):
        if repository in self.tags_error_repos or self.tags_status != 200:
            return RegistryReadOutcome(
                ok=False, status=self.tags_status, error="http_x")
        if self.tags_invalid:
            return RegistryReadOutcome(ok=False, error="invalid_json")
        page, has_more = _paginate(self.tags.get(repository, []), n, last)
        return RegistryReadOutcome(
            ok=True, status=200, data={"tags": page},
            headers=self._headers(
                TAGS_ENDPOINT, repository, n, last, page, has_more))

    def _headers(self, endpoint, repository, n, last, page, has_more):
        if not has_more or not self.link_mode or not page:
            return ()
        path = ("/v2/_catalog" if endpoint == CATALOG_ENDPOINT
                else f"/v2/{repository}/tags/list")
        prefix = self.origin
        tail = page[-1]
        if self.link_anomaly == _ANOMALY_CROSS_ORIGIN:
            prefix = "http://127.0.0.1:1"
        elif self.link_anomaly == _ANOMALY_LOOP:
            tail = last
        suffix = "#frag" if self.link_anomaly == _ANOMALY_FRAGMENT else ""
        url = f"{prefix}{path}?n={n}&last={quote(tail, safe='')}{suffix}"
        return (("Link", f'<{url}>; rel="next"'),)


class FakeOciRegistry:
    """Loopback OCI Distribution stub (catalog + tags/list) for the seam swap."""

    def __init__(self, repositories=(), tags=None, link_mode=True):
        self.repositories = list(repositories)
        self.tags = dict(tags or {})
        self.link_mode = link_mode
        self.catalog_link_override: str | None = None
        self.requests: list[str] = []
        self.auth_headers: list[str] = []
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
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _handle(self, handler):
        parsed = urlsplit(handler.path)
        query = parse_qs(parsed.query)
        n = int(query.get("n", ["50"])[0])
        last = query.get("last", [""])[0]
        self.requests.append(handler.path)
        auth = handler.headers.get("Authorization")
        if auth:
            self.auth_headers.append(auth)
        if parsed.path == "/v2/_catalog":
            items, name_key = self.repositories, "repositories"
            path = "/v2/_catalog"
        elif parsed.path.startswith("/v2/") \
                and parsed.path.endswith("/tags/list"):
            repository = parsed.path[len("/v2/"):-len("/tags/list")]
            items, name_key = self.tags.get(repository, []), "tags"
            path = f"/v2/{repository}/tags/list"
        else:
            handler.send_response(404)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        page, has_more = _paginate(items, n, last)
        body = json.dumps({name_key: page}).encode()
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        if has_more and self.link_mode and page:
            url = (f"{self.origin}{path}?n={n}"
                   f"&last={quote(page[-1], safe='')}")
            handler.send_header("Link", f'<{url}>; rel="next"')
        elif self.catalog_link_override is not None \
                and path == "/v2/_catalog":
            handler.send_header("Link", self.catalog_link_override)
        handler.end_headers()
        handler.wfile.write(body)


def _read_oci(seam, *, page_size=50, max_pages=100, max_requests=1000):
    budget = InventoryBudget(
        max_requests=max_requests, deadline_monotonic=1e9)
    reader = OciCatalogInventoryReader(
        seam=seam, page_size=page_size, max_pages=max_pages)
    return reader.read(budget)


def _patch_seam_factory(testcase, factory):
    import crl.scope_config_inventory as scim
    original = scim.build_oci_read_seam
    scim.build_oci_read_seam = factory
    testcase.addCleanup(setattr, scim, "build_oci_read_seam", original)


class OciCatalogReaderTests(unittest.TestCase):
    """CE-OCI-* reader-level counterexamples (fake in-process seam)."""

    def _names(self, result):
        return [c.repository for c in result.candidates]

    def test_ce_oci_always_partial(self):
        seam = InProcessSeam(
            repositories=["team/a", "team/b"],
            tags={"team/a": ["v1"], "team/b": ["v2"]})
        result, options, errors, stats = _read_oci(seam, page_size=10)
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(
            sorted(self._names(result)), ["team/a", "team/b"])
        for candidate in result.candidates:
            self.assertEqual(candidate.completeness, "partial")
            self.assertEqual(candidate.source, "oci-catalog")
            self.assertEqual(candidate.display, ())
        self.assertEqual(errors, {})
        self.assertEqual(options[(seam.origin, "team/a")], (("v1",), True))

    def test_ce_oci_empty_not_authoritative(self):
        seam = InProcessSeam(repositories=[], tags={})
        result, options, _errors, _stats = _read_oci(seam)
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(
            result.error, INVENTORY_NON_AUTHORITATIVE_EMPTY)
        self.assertEqual(result.candidates, ())
        self.assertEqual(options, {})

    def test_ce_oci_first_request_failure_matrix(self):
        for status, expected in (
                (401, INVENTORY_UNAUTHORIZED),
                (403, INVENTORY_UNAUTHORIZED),
                (404, CATALOG_ENDPOINT_UNAVAILABLE),
                (405, CATALOG_ENDPOINT_UNAVAILABLE),
                (501, CATALOG_ENDPOINT_UNAVAILABLE),
                (500, INVENTORY_PARTIAL)):
            seam = InProcessSeam(
                repositories=["team/a"], catalog_status=status)
            result, options, _errors, _stats = _read_oci(seam)
            self.assertEqual(result.error, expected, status)
            self.assertEqual(result.authority, AUTHORITY_PARTIAL)
            self.assertEqual(result.candidates, ())
            self.assertEqual(options, {})
        invalid = InProcessSeam(
            repositories=["team/a"], catalog_invalid=True)
        result, _o, _e, _s = _read_oci(invalid)
        self.assertEqual(result.error, INVENTORY_PARTIAL)
        self.assertEqual(result.candidates, ())

    def test_ce_oci_pagination_link_prefers_valid_next(self):
        seam = InProcessSeam(
            repositories=["a", "b", "c"], tags={"a": ["x"], "b": [], "c": []},
            link_mode=True)
        result, _o, _e, _s = _read_oci(seam, page_size=2)
        self.assertEqual(self._names(result), ["a", "b", "c"])
        self.assertEqual(result.error, None)

    def test_ce_oci_pagination_legacy_last_continues_full_page(self):
        seam = InProcessSeam(
            repositories=["a", "b", "c"], tags={"a": [], "b": [], "c": []},
            link_mode=False)
        result, _o, _e, _s = _read_oci(seam, page_size=2)
        self.assertEqual(self._names(result), ["a", "b", "c"])
        legacy = [last for endpoint, _repo, last in seam.reads
                  if endpoint == CATALOG_ENDPOINT]
        self.assertIn("b", legacy)

    def test_ce_oci_pagination_short_page_is_last(self):
        seam = InProcessSeam(
            repositories=["a"], tags={"a": []}, link_mode=False)
        result, _o, _e, _s = _read_oci(seam, page_size=2)
        self.assertEqual(self._names(result), ["a"])

    def test_ce_oci_disabling_link_handling_breaks_the_counterexample(self):
        import crl.collectors.oci_catalog_inventory as ocim
        original = ocim.StaticRegistryReadSeam.next_target
        ocim.StaticRegistryReadSeam.next_target = lambda self, **kwargs: None
        try:
            seam = InProcessSeam(
                repositories=["a", "b", "c"],
                tags={"a": [], "b": [], "c": []}, link_mode=True)
            result, _o, _e, _s = _read_oci(seam, page_size=2)
        finally:
            ocim.StaticRegistryReadSeam.next_target = original
        self.assertEqual(self._names(result), ["a", "b"])
        self.assertEqual(result.error, INVENTORY_PARTIAL)

    def test_ce_oci_disabling_legacy_fallback_breaks_the_counterexample(self):
        original = OciCatalogInventoryReader._page_is_full
        OciCatalogInventoryReader._page_is_full = lambda self, length: False
        try:
            seam = InProcessSeam(
                repositories=["a", "b", "c"],
                tags={"a": [], "b": [], "c": []}, link_mode=False)
            result, _o, _e, _s = _read_oci(seam, page_size=2)
        finally:
            OciCatalogInventoryReader._page_is_full = original
        self.assertEqual(self._names(result), ["a", "b"])

    def test_ce_oci_pagination_bounded(self):
        cross = InProcessSeam(
            repositories=["a", "b", "c"], tags={"a": [], "b": [], "c": []},
            link_mode=True, link_anomaly=_ANOMALY_CROSS_ORIGIN)
        result, _o, _e, _s = _read_oci(cross, page_size=2)
        self.assertEqual(self._names(result), ["a", "b"])
        self.assertEqual(result.error, INVENTORY_PARTIAL)

        loop = InProcessSeam(
            repositories=["a", "b", "c"], tags={"a": [], "b": [], "c": []},
            link_mode=True, link_anomaly=_ANOMALY_LOOP)
        result, _o, _e, _s = _read_oci(loop, page_size=2)
        self.assertEqual(result.error, INVENTORY_PARTIAL)

        many = InProcessSeam(
            repositories=["a", "b", "c", "d", "e"],
            tags={name: [] for name in "abcde"}, link_mode=False)
        result, _o, _e, _s = _read_oci(many, page_size=2, max_pages=2)
        self.assertEqual(self._names(result), ["a", "b", "c", "d"])
        self.assertEqual(result.error, INVENTORY_PARTIAL)

        budgeted = InProcessSeam(
            repositories=["a", "b", "c"], tags={"a": [], "b": [], "c": []},
            link_mode=False)
        result, _o, _e, _s = _read_oci(
            budgeted, page_size=2, max_requests=1)
        self.assertEqual(self._names(result), ["a", "b"])
        self.assertEqual(result.error, INVENTORY_PARTIAL)

    def test_ce_oci_repository_validation_skips_without_request(self):
        bad_control = "team/" + chr(1) + "x"
        seam = InProcessSeam(
            repositories=["team/a", "x" * 600, "bad..repo", bad_control,
                          "team/b"],
            tags={"team/a": [], "team/b": []}, link_mode=True)
        result, options, _e, stats = _read_oci(seam, page_size=10)
        self.assertEqual(self._names(result), ["team/a", "team/b"])
        self.assertEqual(result.error, INVENTORY_PARTIAL)
        self.assertEqual(stats["skipped"], 3)
        tag_repos = {repo for endpoint, repo, _last in seam.reads
                     if endpoint == TAGS_ENDPOINT}
        self.assertEqual(tag_repos, {"team/a", "team/b"})
        self.assertNotIn((seam.origin, "x" * 600), options)

    def test_ce_oci_failure_partial_tags_unknown_not_absent(self):
        seam = InProcessSeam(
            repositories=["team/a", "team/b"],
            tags={"team/a": ["v1"], "team/b": ["v2"]},
            tags_error_repos={"team/b"})
        result, options, _e, _s = _read_oci(seam, page_size=10)
        self.assertEqual(result.authority, AUTHORITY_PARTIAL)
        self.assertEqual(result.error, INVENTORY_PARTIAL)
        self.assertEqual(options[(seam.origin, "team/a")], (("v1",), True))
        self.assertEqual(options[(seam.origin, "team/b")], ((), False))

    def test_ce_oci_failure_partial_retains_first_page(self):
        seam = InProcessSeam(
            repositories=["team/a", "team/b"], tags={"team/a": ["v1"]},
            link_mode=False, fail_reads={2})
        result, options, _e, _s = _read_oci(seam, page_size=1)
        self.assertEqual(self._names(result), ["team/a"])
        self.assertEqual(result.error, INVENTORY_PARTIAL)
        self.assertEqual(options[(seam.origin, "team/a")], (("v1",), True))

    def test_ce_oci_seam_swap_fake_matches_static(self):
        repositories = ["team/a", "team/b", "team/c"]
        tags = {"team/a": ["x"], "team/b": ["y", "z"], "team/c": []}
        server = FakeOciRegistry(repositories, tags, link_mode=True)
        self.addCleanup(server.close)
        static = StaticRegistryReadSeam(
            origin=server.origin, adapter=_oci_adapter(server.origin),
            auth=OperatorScopedAuth(adapter_id="oci.obs"),
            transport=CountingTransport(max_requests=1000))
        static_result = _read_oci(static, page_size=2)

        fake = InProcessSeam(
            origin="http://127.0.0.1:9", repositories=repositories,
            tags=tags, link_mode=True)
        fake_result = _read_oci(fake, page_size=2)

        left, left_opts, _le, left_stats = static_result
        right, right_opts, _re, right_stats = fake_result
        self.assertEqual(
            [(c.repository, c.source, c.completeness, c.error, c.display)
             for c in left.candidates],
            [(c.repository, c.source, c.completeness, c.error, c.display)
             for c in right.candidates])
        self.assertEqual(left.authority, right.authority)
        self.assertEqual(left.error, right.error)
        self.assertEqual(
            {repo: value for (_origin, repo), value in left_opts.items()},
            {repo: value for (_origin, repo), value in right_opts.items()})
        self.assertEqual(left_stats["repositories"], right_stats["repositories"])
        self.assertEqual(left_stats["requests"], right_stats["requests"])
        self.assertEqual(
            sorted({endpoint for endpoint, _r, _l in fake.reads}),
            [CATALOG_ENDPOINT, TAGS_ENDPOINT])

    def test_ce_oci_capacity_reader_cap_truncates(self):
        names = [f"team/r{i:04d}" for i in range(REPOSITORIES_TOTAL_MAX + 1)]
        seam = InProcessSeam(
            repositories=names, tags={n: [] for n in names},
            link_mode=False)
        result, _o, _e, stats = _read_oci(
            seam, page_size=REPOSITORIES_TOTAL_MAX + 10, max_requests=100000)
        self.assertEqual(len(result.candidates), REPOSITORIES_TOTAL_MAX)
        self.assertEqual(result.error, INVENTORY_PARTIAL)
        self.assertEqual(stats["repositories"], REPOSITORIES_TOTAL_MAX)

    def test_ce_oci_capacity_disabling_reader_cap_breaks(self):
        import crl.collectors.oci_catalog_inventory as ocim
        original = ocim.REPOSITORIES_TOTAL_MAX
        ocim.REPOSITORIES_TOTAL_MAX = original + 1
        try:
            names = [f"team/r{i:04d}" for i in range(original + 1)]
            seam = InProcessSeam(
                repositories=names, tags={n: [] for n in names},
                link_mode=False)
            result, _o, _e, _s = _read_oci(
                seam, page_size=original + 10, max_requests=100000)
        finally:
            ocim.REPOSITORIES_TOTAL_MAX = original
        self.assertEqual(len(result.candidates), original + 1)

    def test_ce_oci_tag_cap_truncates_partial(self):
        tags = [f"t{i:03d}" for i in range(TAGS_PER_REPOSITORY_MAX + 40)]
        seam = InProcessSeam(
            repositories=["team/a"], tags={"team/a": tags}, link_mode=False)
        result, options, _e, _s = _read_oci(
            seam, page_size=TAGS_PER_REPOSITORY_MAX + 50)
        self.assertEqual(
            len(options[(seam.origin, "team/a")][0]),
            TAGS_PER_REPOSITORY_MAX)
        self.assertFalse(options[(seam.origin, "team/a")][1])
        self.assertEqual(result.error, INVENTORY_PARTIAL)


class OciCatalogOrchestrationTests(unittest.TestCase):
    """CE-OCI-CAPACITY-PREFLIGHT / PARTIAL-RETENTION / ORIGIN at run level."""

    def setUp(self):
        self.session = OperatorSession(csrf_token=new_csrf_token())

    def _install(self, mapping):
        def factory(*, adapter, auth, transport, time_fn=None):
            return mapping[adapter.registry_origin]
        _patch_seam_factory(self, factory)

    def _run(self, adapter, session, **overrides):
        params = dict(
            timeout_seconds=5, max_response_bytes=1 << 20,
            page_size=10, max_pages=10, max_requests=100000)
        params.update(overrides)
        return run_inventory(
            adapter=adapter,
            auth=OperatorScopedAuth(adapter_id=adapter.id),
            session=session, **params)

    def test_ce_oci_capacity_preflight_bounded_accept(self):
        origin = "http://127.0.0.1:5991"
        names = [f"team/r{i:04d}" for i in range(SELECTION_ENTRIES_MAX)]
        seam = InProcessSeam(
            origin=origin, repositories=names,
            tags={n: [] for n in names}, link_mode=False)
        self._install({origin: seam})
        adapter = _oci_adapter(origin)
        self.session.set_context(adapter.id, "shop")
        preset_key = (origin, "team/preset")
        self.session.upsert_candidate(RepositoryCandidate(
            registry_origin=origin, repository="team/preset",
            source="manual-single", observed_at=utc_observed_at(),
            completeness="partial", selected=True,
            selected_tags=("keep",)))
        notices = self._run(
            adapter, self.session,
            page_size=SELECTION_ENTRIES_MAX + 10)
        self.assertEqual(len(self.session.candidates), SELECTION_ENTRIES_MAX)
        self.assertTrue(self.session.candidates[preset_key].selected)
        self.assertEqual(
            self.session.candidates[preset_key].selected_tags, ("keep",))
        new_rows = [c for k, c in self.session.candidates.items()
                    if k != preset_key]
        self.assertEqual(len(new_rows), SELECTION_ENTRIES_MAX - 1)
        self.assertTrue(all(not c.selected for c in new_rows))
        self.assertEqual(
            [c.source for c in new_rows], ["oci-catalog"] * len(new_rows))
        self.assertIn("inventory_partial", notices[0])
        self.assertNotIn("projects", notices[0])
        self.assertIsNone(self.session.last_operation_id)
        self.assertEqual(
            len(self.session.tag_options), SELECTION_ENTRIES_MAX - 1)

    def test_ce_oci_capacity_disabling_preflight_breaks_atomicity(self):
        import crl.scope_config_inventory as scim
        origin = "http://127.0.0.1:5992"
        names = [f"team/r{i:04d}" for i in range(SELECTION_ENTRIES_MAX)]
        seam = InProcessSeam(
            origin=origin, repositories=names,
            tags={n: [] for n in names}, link_mode=False)
        self._install({origin: seam})
        adapter = _oci_adapter(origin)
        self.session.set_context(adapter.id, "shop")
        self.session.upsert_candidate(RepositoryCandidate(
            registry_origin=origin, repository="team/preset",
            source="manual-single", observed_at=utc_observed_at(),
            completeness="partial", selected=True))
        original = scim._oci_accept_capacity
        scim._oci_accept_capacity = lambda session: 10 ** 9
        try:
            with self.assertRaises(ValueError):
                self._run(
                    adapter, self.session,
                    page_size=SELECTION_ENTRIES_MAX + 10)
        finally:
            scim._oci_accept_capacity = original

    def test_ce_oci_partial_retention_session(self):
        origin = "http://127.0.0.1:5993"
        seam = InProcessSeam(
            origin=origin, repositories=["team/a", "team/b"],
            tags={"team/a": ["v1"]}, link_mode=False, fail_reads={2})
        self._install({origin: seam})
        adapter = _oci_adapter(origin)
        self.session.set_context(adapter.id, "shop")
        before = self.session.digest()
        notices = self._run(adapter, self.session, page_size=1)
        key = (origin, "team/a")
        self.assertIn(key, self.session.candidates)
        self.assertFalse(self.session.candidates[key].selected)
        self.assertEqual(self.session.tag_options[key], (("v1",), True))
        self.assertIn("inventory_partial", notices[0])
        self.assertIsNone(self.session.last_operation_id)
        self.assertNotEqual(self.session.digest(), before)

    def test_ce_oci_origin_isolation_two_sessions(self):
        origin_a = "http://127.0.0.1:5994"
        origin_b = "http://127.0.0.1:5995"
        seam_a = InProcessSeam(
            origin=origin_a, repositories=["alpha/one"],
            tags={"alpha/one": ["a"]}, link_mode=False)
        seam_b = InProcessSeam(
            origin=origin_b, repositories=["beta/two"],
            tags={"beta/two": ["b"]}, link_mode=False)
        self._install({origin_a: seam_a, origin_b: seam_b})
        session_a = OperatorSession(csrf_token=new_csrf_token())
        session_b = OperatorSession(csrf_token=new_csrf_token())
        adapter_a = _oci_adapter(origin_a, adapter_id="oci.a")
        adapter_b = _oci_adapter(origin_b, adapter_id="oci.b")
        notices_a = self._run(adapter_a, session_a)
        notices_b = self._run(adapter_b, session_b)
        self.assertEqual(
            sorted(session_a.candidates), [(origin_a, "alpha/one")])
        self.assertEqual(
            sorted(session_b.candidates), [(origin_b, "beta/two")])
        self.assertEqual(
            {repo for _endpoint, repo, _last in seam_a.reads} & {"beta/two"},
            set())
        self.assertEqual(
            {repo for _endpoint, repo, _last in seam_b.reads} & {"alpha/one"},
            set())
        self.assertIn("repositories=1", notices_a[0])
        self.assertIn("repositories=1", notices_b[0])

    def test_ce_oci_tags_unchanged_not_default_selected(self):
        origin = "http://127.0.0.1:5996"
        seam = InProcessSeam(
            origin=origin, repositories=["team/a"],
            tags={"team/a": ["v1", "v2"]}, link_mode=False)
        self._install({origin: seam})
        adapter = _oci_adapter(origin)
        self._run(adapter, self.session)
        key = (origin, "team/a")
        candidate = self.session.candidates[key]
        self.assertFalse(candidate.selected)
        self.assertEqual(candidate.selected_tags, ())
        self.assertEqual(self.session.tag_options[key], (("v1", "v2"), True))

    def test_oci_static_credentials_injected_by_seam_and_not_leaked(self):
        server = FakeOciRegistry(["team/a"], {"team/a": ["v1"]})
        self.addCleanup(server.close)
        adapter = _oci_adapter(server.origin, credential={
            "type": "basic_env", "username_env": "CRL_OCI_U",
            "password_env": "CRL_OCI_P"})
        notices = run_inventory(
            adapter=adapter,
            auth=OperatorScopedAuth(
                adapter_id="oci.obs", username="synthetic-oci-user",
                password="synthetic-oci-pass"),
            session=self.session,
            timeout_seconds=5, max_response_bytes=1 << 20,
            page_size=10, max_pages=4, max_requests=100)
        self.assertTrue(server.auth_headers)
        self.assertTrue(all(h.startswith("Basic ")
                            for h in server.auth_headers))
        self.assertIn("repositories=1", notices[0])
        blob = json.dumps(self.session.snapshot(), sort_keys=True)
        self.assertNotIn("synthetic-oci-user", blob)
        self.assertNotIn("synthetic-oci-pass", blob)
        joined = "\n".join(notices)
        self.assertNotIn("synthetic-oci-user", joined)
        self.assertNotIn("synthetic-oci-pass", joined)


class OciHarborProviderGuardTests(unittest.TestCase):
    """CE-OCI-HARBOR-REGRESSION: OCI capacity rules never touch Harbor."""

    def setUp(self):
        self.session = OperatorSession(csrf_token=new_csrf_token())
        self.origin = "http://127.0.0.1:5199"
        self.adapter = self._harbor_adapter()

    def _harbor_adapter(self):
        doc = validate_and_build_config_v2({
            "config_version": 2,
            "runtime": {"data_dir": "data", "listen_host": "127.0.0.1",
                        "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 1},
            "adapters": [{
                "id": "harbor.obs",
                "implementation": "builtin.harbor.v1",
                "registry_origin": self.origin, "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": []}],
            "applications": [{"slug": "example.com/shop"}],
            "targets": [],
            "verification_policies": [],
        })
        return doc.adapter_by_id["harbor.obs"]

    def _fake_harbor_reader(self):
        from crl.adapters.repository_inventory import InventoryResult
        observed = utc_observed_at()
        candidates = tuple(
            RepositoryCandidate(
                registry_origin=self.origin,
                repository=f"team/r{i:04d}",
                source="harbor-inventory",
                observed_at=observed,
                completeness="authoritative",
                display=(("project", "team"),),
            )
            for i in range(REPOSITORIES_TOTAL_MAX)
        )
        result = InventoryResult(
            candidates=candidates, authority=AUTHORITY_AUTHORITATIVE,
            error=None)

        class _Reader:
            def __init__(self, **kwargs):
                pass

            def read(self, budget):
                return (result, {}, {}, {
                    "projects": 1,
                    "repositories": REPOSITORIES_TOTAL_MAX,
                    "skipped": 0, "requests": 1})

        return _Reader, result

    def _install_fake_reader(self):
        import crl.scope_config_inventory as scim
        reader, result = self._fake_harbor_reader()
        original = scim.HarborInventoryReader
        scim.HarborInventoryReader = reader
        self.addCleanup(setattr, scim, "HarborInventoryReader", original)
        return result

    def _preset_selected(self):
        self.session.set_context("harbor.obs", "shop")
        self.session.upsert_candidate(RepositoryCandidate(
            registry_origin=self.origin, repository="team/manual",
            source="manual-single", observed_at=utc_observed_at(),
            completeness="partial", selected=True,
            display=(("project", "team"),)))

    def _run(self):
        return run_inventory(
            adapter=self.adapter,
            auth=OperatorScopedAuth(adapter_id="harbor.obs"),
            session=self.session,
            timeout_seconds=5, max_response_bytes=1 << 20,
            page_size=10, max_pages=4, max_requests=100000)

    def test_harbor_reader_candidates_unchanged_by_oci_rules(self):
        result = self._install_fake_reader()
        self.assertEqual(len(result.candidates), REPOSITORIES_TOTAL_MAX)
        self.assertEqual(result.authority, AUTHORITY_AUTHORITATIVE)

    def test_harbor_capacity_collision_keeps_existing_path(self):
        self._install_fake_reader()
        self._preset_selected()
        with self.assertRaises(ValueError):
            self._run()
        self.assertEqual(self.session.inventory_notices, ())

    def test_disabling_provider_guard_applies_oci_rules_to_harbor(self):
        import crl.scope_config_inventory as scim
        self._install_fake_reader()
        self._preset_selected()
        original = scim._oci_capacity_guard
        scim._oci_capacity_guard = lambda implementation: True
        try:
            notices = self._run()
        finally:
            scim._oci_capacity_guard = original
        self.assertEqual(len(self.session.candidates), SELECTION_ENTRIES_MAX)
        self.assertIn("inventory_partial", notices[0])
        self.assertNotIn("projects", notices[0])


class OciMalformedLinkTests(unittest.TestCase):
    """CE-OCI-MALFORMED-LINK: untrusted malformed Link -> bounded partial."""

    _MALFORMED = (
        '<http://127.0.0.1:notaport/v2/_catalog?n=2&last=team/b>; rel="next"',
        '<http://127.0.0.1:99999/v2/_catalog?n=2&last=team/b>; rel="next"',
        '<http://[::1/v2/_catalog?n=2&last=team/b>; rel="next"',
    )

    def _server(self, link):
        server = FakeOciRegistry(
            ["team/a", "team/b", "team/c"],
            {"team/a": ["v1"], "team/b": [], "team/c": []},
            link_mode=False)
        self.addCleanup(server.close)
        server.catalog_link_override = link
        return server

    def _run(self, server):
        session = OperatorSession(csrf_token=new_csrf_token())
        adapter = _oci_adapter(server.origin)
        notices = run_inventory(
            adapter=adapter,
            auth=OperatorScopedAuth(adapter_id="oci.obs"),
            session=session,
            timeout_seconds=5, max_response_bytes=1 << 20,
            page_size=2, max_pages=10, max_requests=100)
        return session, notices

    def test_ce_oci_malformed_link_is_partial_and_retains_page(self):
        for link in self._MALFORMED:
            server = self._server(link)
            session, notices = self._run(server)
            self.assertIn("inventory_partial", notices[0], link)
            self.assertEqual(
                sorted(c.repository for c in session.candidates.values()),
                ["team/a", "team/b"], link)
            self.assertEqual(
                session.tag_options[(server.origin, "team/a")][0], ("v1",))
            self.assertTrue(all(
                not c.selected for c in session.candidates.values()), link)
            self.assertIsNone(session.last_operation_id, link)

    def test_ce_oci_malformed_link_disabling_guard_raises(self):
        import crl.collectors.oci_catalog_inventory as ocim
        original = ocim.StaticRegistryReadSeam.next_target

        def _unprotected(self, *, link_header, endpoint, repository):
            raw = ocim._parse_link_next(link_header)
            if raw is None:
                return None
            resolved = urljoin(self._origin + "/", raw)
            parsed = urlsplit(resolved)
            base = urlsplit(self._origin)
            if parsed.scheme.lower() != base.scheme.lower() \
                    or (parsed.hostname or "").lower() \
                    != (base.hostname or "").lower() \
                    or parsed.port != base.port \
                    or parsed.username or parsed.password \
                    or parsed.fragment \
                    or parsed.path != ocim._endpoint_path(endpoint, repository):
                return None
            return ocim.RegistryTarget(
                endpoint=endpoint, repository=repository, page_size=0,
                url=resolved)

        ocim.StaticRegistryReadSeam.next_target = _unprotected
        try:
            server = self._server(self._MALFORMED[0])
            with self.assertRaises(ValueError):
                self._run(server)
        finally:
            ocim.StaticRegistryReadSeam.next_target = original


if __name__ == "__main__":
    unittest.main()
