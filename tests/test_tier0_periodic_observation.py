"""v0.1 Tier 0 periodic observation — Worker in-memory cadence (design R2).

Covers the falsifiable success path and the named counterexamples CE1–CE6 plus
the U2 fail-closed decision over a temporary migrated SQLite database and the
existing loopback fake OCI registry.  The trigger is mnemonic: only the Worker
main loop cadence fires it, never an API request.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.collectors.oci_named_resolve import INVENTORY_PARTIAL, INVENTORY_TIMEOUT
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.registry_presence import (
    ABSENT,
    PRESENT,
    UNKNOWN,
    ObservationManifestError,
    latest_baseline,
    repository_presence,
)
from crl.scope_repositories import scope_repository_uri
from crl.worker import Worker, _V2WorkerConfig
from tests.test_selection_sync_worker import FakeOciRegistry, _manifest_body

REPOSITORY = "acme/app"
REPOSITORY_SECOND = "acme/second"
APPLICATION = "example.com/example"
_ADAPTER = "oci.default"
_SEED_OPERATION = "op-periodic-seed"
_SEED_AT = "2026-01-01T00:00:00+00:00"


class _FakeSource:
    def __init__(self, list_result, manifests=None):
        self._list_result = list_result
        self._manifests = manifests or {}

    def list_tags(self, repository):
        return self._list_result

    def read_manifest(self, repository, reference):
        value = self._manifests.get(reference)
        if isinstance(value, BaseException):
            raise value
        if value is None:
            raise ObservationManifestError("manifest_fetch_failed")
        return value


class PeriodicObservationTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.data_dir = Path(self._tmpdir.name) / "data"
        self.data_dir.mkdir(parents=True)
        self.db_path = str(self.data_dir / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        self.registry = FakeOciRegistry()
        self.addCleanup(self.registry.close)
        self._env = unittest.mock.patch.dict(
            os.environ,
            {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"},
        )
        self._env.start()
        self.addCleanup(self._env.stop)
        self._seed_operation()

    # -- fixtures -----------------------------------------------------------

    def _raw_doc(self, data_dir: str | None = None) -> dict:
        return {
            "config_version": 2,
            "runtime": {"data_dir": data_dir or str(self.data_dir),
                        "listen_host": "127.0.0.1", "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 2},
            "adapters": [{
                "id": _ADAPTER,
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": self.registry.origin,
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }],
            "targets": [],
            "verification_policies": [],
        }

    def _config(self, raw: dict | None = None) -> _V2WorkerConfig:
        raw = raw or self._raw_doc()
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _seed_operation(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES (?, "
                "'sync-repository-selection', 'ociRepository', 'selection', "
                "'{}', 'test', ?, 'succeeded', ?, ?, ?)",
                (_SEED_OPERATION, f"key-{_SEED_OPERATION}",
                 _SEED_AT, _SEED_AT, _SEED_AT))
            conn.commit()

    def _seed_scope(self, repository: str, adapter_id: str = _ADAPTER) -> str:
        canonical = scope_repository_uri(self.registry.origin, repository)
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "(?, ?, ?, ?, ?)",
                (canonical, adapter_id, APPLICATION, _SEED_AT,
                 _SEED_OPERATION))
            conn.commit()
        return canonical

    def _due(self):
        return unittest.mock.patch(
            "crl.worker._TIER0_PERIODIC_REFRESH_INTERVAL_SECONDS", 0.0)

    def _run_idle(self, worker: Worker) -> int:
        with self._due():
            return worker.run_once()

    def _insert_queued_operation(self, op_id: str) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES (?, "
                "'sync-repository-selection', 'ociRepository', 'selection', "
                "'{}', 'test', ?, 'queued', ?, ?, ?)",
                (op_id, f"key-{op_id}", _SEED_AT, _SEED_AT, _SEED_AT))
            conn.commit()

    def _delete_operation(self, op_id: str) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute("DELETE FROM operations WHERE id = ?", (op_id,))
            conn.commit()

    def _operation_status(self, op_id: str) -> str:
        with open_connection(self.db_path) as conn:
            return conn.execute(
                "SELECT status FROM operations WHERE id = ?",
                (op_id,)).fetchone()["status"]

    def _observations(self, canonical: str) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT completeness, baseline_advancing, detail_code, "
                "source_operation_id FROM repository_observations "
                "WHERE repository_uri = ? ORDER BY seq ASC",
                (canonical,)).fetchall()
        return [dict(row) for row in rows]

    def _tags(self, canonical: str) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT tag, digest FROM tag_observations "
                "WHERE repository_uri = ? ORDER BY tag ASC, seq ASC",
                (canonical,)).fetchall()
        return [dict(row) for row in rows]

    def _presence(self, canonical: str) -> str:
        with open_connection(self.db_path) as conn:
            return repository_presence(latest_baseline(conn, canonical))

    def _counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("operations", "operation_events", "worker_runs",
                              "repository_observations", "tag_observations",
                              "artifacts", "scope_repositories")
            }

    def _put_tagged(self, repository: str, tag: str = "latest") -> str:
        body = _manifest_body(repository)
        return self.registry.put_tag(repository, tag, body, "application/"
                                     "vnd.oci.image.manifest.v1+json")

    # -- success path / CE1 -------------------------------------------------

    def test_success_path_periodic_refresh_observes_full_scope(self):
        digest = self._put_tagged(REPOSITORY)
        self._put_tagged(REPOSITORY_SECOND)
        first = self._seed_scope(REPOSITORY)
        second = self._seed_scope(REPOSITORY_SECOND)
        exit_code = self._run_idle(Worker(self._config()))
        self.assertEqual(exit_code, 0)
        for canonical in (first, second):
            observations = self._observations(canonical)
            self.assertEqual(len(observations), 1)
            self.assertEqual(observations[0]["completeness"], "complete")
            self.assertEqual(observations[0]["baseline_advancing"], 1)
            self.assertIsNone(observations[0]["source_operation_id"])
            self.assertEqual(self._presence(canonical), PRESENT)
        self.assertEqual(
            self._tags(first), [{"tag": "latest", "digest": digest}])
        self.assertEqual(self._counts()["operations"], 1)

    def test_tag_drift_preserves_history_across_worker_restart(self):
        canonical = self._seed_scope(REPOSITORY)
        first = self._put_tagged(REPOSITORY)
        self.assertEqual(self._run_idle(Worker(self._config())), 0)
        second = self.registry.put_tag(
            REPOSITORY, "latest", _manifest_body("replacement"),
            "application/vnd.oci.image.manifest.v1+json")
        self.assertNotEqual(first, second)
        self.assertEqual(self._run_idle(Worker(self._config())), 0)
        self.assertEqual(self._tags(canonical), [
            {"tag": "latest", "digest": first},
            {"tag": "latest", "digest": second},
        ])
        self.assertEqual(self._counts()["scope_repositories"], 1)

    def test_ce1_historically_included_repository_is_refreshed(self):
        digest = self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        self.assertEqual(self._observations(canonical), [])
        self._run_idle(Worker(self._config()))
        observations = self._observations(canonical)
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["baseline_advancing"], 1)
        self.assertEqual(self._presence(canonical), PRESENT)
        self.assertEqual(
            self._tags(canonical), [{"tag": "latest", "digest": digest}])

    def test_periodic_refresh_stamps_artifact_last_seen(self):
        digest = self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, "
                "digest_algorithm, digest_hex, artifact_kind) VALUES "
                "(?, ?, 'sha256', ?, 'ociImage')",
                ("art-periodic", canonical, digest[7:]))
            conn.commit()
        self._run_idle(Worker(self._config()))
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT last_seen_at FROM artifacts WHERE id = ?",
                ("art-periodic",)).fetchone()
        self.assertIsNotNone(row["last_seen_at"])

    # -- CE2: honest partial, unknown != absent -----------------------------

    def test_ce2_tags_list_timeout_and_5xx_stay_unknown(self):
        canonical = self._seed_scope(REPOSITORY)
        for list_result in ((), False, INVENTORY_TIMEOUT), ((), False,
                                                             INVENTORY_PARTIAL):
            with self.subTest(list_result=list_result):
                with open_connection(self.db_path) as conn:
                    conn.execute(
                        "DELETE FROM repository_observations "
                        "WHERE repository_uri = ?", (canonical,))
                    conn.commit()
                source = _FakeSource(list_result)
                worker = Worker(self._config())
                with unittest.mock.patch.object(
                        Worker, "_build_tier0_observation_source",
                        lambda self, doc, aid, src=source: src):
                    with self._due():
                        worker.run_once()
                observations = self._observations(canonical)
                self.assertEqual(len(observations), 1)
                self.assertEqual(observations[0]["completeness"], "partial")
                self.assertEqual(observations[0]["baseline_advancing"], 0)
                self.assertEqual(self._presence(canonical), UNKNOWN)
                self.assertNotEqual(self._presence(canonical), ABSENT)
                self.assertEqual(self._tags(canonical), [])

    def test_ce2_manifest_failure_no_baseline_preserves_history(self):
        canonical = self._seed_scope(REPOSITORY)
        digest = self._put_tagged(REPOSITORY)
        self._run_idle(Worker(self._config()))
        baseline_before = self._observations(canonical)
        tags_before = self._tags(canonical)
        self.assertEqual(self._presence(canonical), PRESENT)
        self.registry.advertise_tag(REPOSITORY, "dangling", f"sha256:{'f' * 64}")
        self._run_idle(Worker(self._config()))
        observations = self._observations(canonical)
        self.assertEqual(len(observations), 2)
        self.assertEqual(observations[1]["completeness"], "partial")
        self.assertEqual(observations[1]["baseline_advancing"], 0)
        self.assertEqual(self._tags(canonical), tags_before)
        self.assertEqual(self._presence(canonical), PRESENT)
        self.assertNotEqual(self._presence(canonical), ABSENT)
        self.assertEqual(observations[0], baseline_before[0])

    # -- CE3: zero side effects on failure ----------------------------------

    def test_ce3_refresh_failure_leaves_no_side_effects(self):
        self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        worker = Worker(self._config())
        before = self._counts()
        with unittest.mock.patch.object(
                Worker, "_run_tier0_periodic_refresh",
                side_effect=RuntimeError("synthetic")):
            with self._due():
                worker._maybe_run_tier0_periodic_refresh()
        after = self._counts()
        self.assertEqual(before, after)
        self.assertEqual(self._observations(canonical), [])
        self.assertTrue(worker._running)

    def test_ce3_single_repository_failure_does_not_block_others(self):
        self._put_tagged(REPOSITORY)
        self._put_tagged(REPOSITORY_SECOND)
        first = self._seed_scope(REPOSITORY)
        second = self._seed_scope(REPOSITORY_SECOND)
        worker = Worker(self._config())
        original = Worker._observe_one_repository
        state = {"failed": False}

        def _fail_once(self, repository_uri, *args, **kwargs):
            if repository_uri == first and not state["failed"]:
                state["failed"] = True
                raise RuntimeError("synthetic")
            return original(self, repository_uri, *args, **kwargs)

        with unittest.mock.patch.object(
                Worker, "_observe_one_repository", _fail_once):
            with self._due():
                worker._maybe_run_tier0_periodic_refresh()
        self.assertEqual(self._observations(first), [])
        self.assertEqual(len(self._observations(second)), 1)

    # -- CE4: HTTP thread + falsifiable control -----------------------------

    def test_ce4_stopping_the_due_branch_removes_the_product(self):
        self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        worker = Worker(self._config())
        with unittest.mock.patch.object(
                Worker, "_maybe_run_tier0_periodic_refresh",
                lambda *a, **k: None):
            self._run_idle(worker)
        self.assertEqual(self._observations(canonical), [])
        self.assertEqual(self._presence(canonical), UNKNOWN)
        self._run_idle(worker)
        self.assertEqual(len(self._observations(canonical)), 1)
        self.assertEqual(self._presence(canonical), PRESENT)

    def test_ce4_api_requests_never_trigger_an_observation(self):
        from crl.api import _V2ReadOnlyConfig, _load_static_files, create_server

        self._put_tagged(REPOSITORY)
        api_dir = Path(self._tmpdir.name) / "api"
        api_dir.mkdir()
        raw = self._raw_doc(data_dir=str(api_dir))
        doc = validate_and_build_config_v2(raw)
        with unittest.mock.patch.dict(
                os.environ,
                {"CRL_ADMIN_TOKEN": "admin-token",
                 "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"}):
            config = _V2ReadOnlyConfig(
                doc, data_dir=str(api_dir),
                listen_host="127.0.0.1", listen_port=0)
        api_db = config.db_path
        conn = connect(api_db)
        migrate(conn)
        conn.close()
        canonical = scope_repository_uri(self.registry.origin, REPOSITORY)
        with open_connection(api_db) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES (?, "
                "'sync-repository-selection', 'ociRepository', 'selection', "
                "'{}', 'test', 'key-api', 'succeeded', ?, ?, ?)",
                (_SEED_OPERATION, _SEED_AT, _SEED_AT, _SEED_AT))
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "(?, ?, ?, ?, ?)",
                (canonical, _ADAPTER, APPLICATION, _SEED_AT,
                 _SEED_OPERATION))
            conn.commit()
        _load_static_files()
        server = create_server(config, api_db)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(),
                                 thread.join(timeout=2)))
        spy = unittest.mock.Mock()
        with unittest.mock.patch.object(
                Worker, "_maybe_run_tier0_periodic_refresh", spy):
            for path in ("/api/v1/healthz", "/api/v1/summary"):
                conn = http.client.HTTPConnection(
                    "127.0.0.1", server.server_address[1], timeout=5)
                conn.request("GET", path)
                conn.getresponse().read()
                conn.close()
        self.assertEqual(spy.call_count, 0)
        with open_connection(api_db) as conn:
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM repository_observations").fetchone()
        self.assertEqual(count["n"], 0)

    # -- CE5: no persistent schedule state ----------------------------------

    def test_ce5_restart_does_not_catch_up_and_repeat_is_harmless(self):
        self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        with self._due():
            Worker(self._config())._maybe_run_tier0_periodic_refresh()
        self.assertEqual(len(self._observations(canonical)), 1)
        with self._due():
            Worker(self._config())._maybe_run_tier0_periodic_refresh()
        observations = self._observations(canonical)
        self.assertEqual(len(observations), 2)
        self.assertTrue(all(row["baseline_advancing"] == 1
                            for row in observations))
        self.assertEqual(self._presence(canonical), PRESENT)
        fresh = Worker(self._config())
        fresh.run_once()
        self.assertEqual(len(self._observations(canonical)), 2)

    # -- CE6: authorization bypass defense ----------------------------------

    def test_ce6_repository_not_in_scope_is_skipped(self):
        self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        stale = scope_repository_uri(self.registry.origin, "acme/stale")
        worker = Worker(self._config())
        with unittest.mock.patch.object(
                Worker, "_load_scope_repositories_for_refresh",
                lambda self: [(stale, _ADAPTER), (canonical, _ADAPTER)]):
            with self._due():
                worker._maybe_run_tier0_periodic_refresh()
        self.assertEqual(self._observations(stale), [])
        self.assertEqual(len(self._observations(canonical)), 1)

    # -- CE7: per-repository yield and idle-branch-only trigger -------------

    def test_ce7_sweep_yields_when_operation_queued(self):
        uris = sorted(
            self._seed_scope(name) for name in ("acme/a", "acme/b", "acme/c"))
        for repo in ("acme/a", "acme/b", "acme/c"):
            self._put_tagged(repo)
        worker = Worker(self._config())
        observed: list[str] = []
        original = Worker._observe_one_repository
        state = {"queued": False}
        test = self

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            observed.append(repository_uri)
            if not state["queued"]:
                test._insert_queued_operation("op-ce7-queued")
                state["queued"] = True
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            self._run_idle(worker)
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0], uris[0])
        self.assertEqual(self._observations(uris[1]), [])
        self.assertEqual(self._observations(uris[2]), [])
        self.assertEqual(self._operation_status("op-ce7-queued"), "queued")
        # The queued Operation is claimed on the next tick, before the rest of
        # the sweep; running it must not itself trigger a sweep.
        self._run_idle(worker)
        self.assertNotEqual(self._operation_status("op-ce7-queued"), "queued")
        self.assertEqual(len(observed), 1)
        self.assertEqual(self._observations(uris[1]), [])
        self.assertEqual(self._observations(uris[2]), [])

    def test_ce7_operation_execution_does_not_trigger_a_sweep(self):
        canonical = self._seed_scope(REPOSITORY)
        self._put_tagged(REPOSITORY)
        self._insert_queued_operation("op-ce7-only")
        worker = Worker(self._config())
        self._run_idle(worker)
        self.assertNotEqual(self._operation_status("op-ce7-only"), "queued")
        self.assertEqual(self._observations(canonical), [])
        self.assertEqual(self._presence(canonical), UNKNOWN)

    def test_ce7_early_yield_resumes_at_first_unprocessed_repository(self):
        uris = sorted(
            self._seed_scope(name) for name in ("acme/a", "acme/b", "acme/c"))
        for repo in ("acme/a", "acme/b", "acme/c"):
            self._put_tagged(repo)
        worker = Worker(self._config())
        original = Worker._observe_one_repository
        state = {"count": 0}
        test = self

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            state["count"] += 1
            if state["count"] == 1:
                test._insert_queued_operation("op-ce7-resume")
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook), \
                unittest.mock.patch(
                    "crl.worker._TIER0_PERIODIC_REFRESH_MAX_REPOSITORIES", 1):
            with self._due():
                worker._maybe_run_tier0_periodic_refresh()
        self.assertEqual(len(self._observations(uris[0])), 1)
        self.assertEqual(self._observations(uris[1]), [])
        self._delete_operation("op-ce7-resume")
        with unittest.mock.patch(
                "crl.worker._TIER0_PERIODIC_REFRESH_MAX_REPOSITORIES", 1):
            with self._due():
                worker._maybe_run_tier0_periodic_refresh()
        self.assertEqual(len(self._observations(uris[0])), 1)
        self.assertEqual(len(self._observations(uris[1])), 1)
        self.assertEqual(self._observations(uris[2]), [])

    def test_ce7_default_limit_resumes_at_first_unprocessed(self):
        uris = sorted(
            self._seed_scope(name) for name in ("acme/a", "acme/b", "acme/c"))
        for repo in ("acme/a", "acme/b", "acme/c"):
            self._put_tagged(repo)
        worker = Worker(self._config())
        order: list[str] = []
        original = Worker._observe_one_repository
        test = self
        state = {"inject": True}

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            order.append(repository_uri)
            if state["inject"]:
                test._insert_queued_operation("op-ce7-default")
                state["inject"] = False
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            self._run_idle(worker)
        self.assertEqual(order, [uris[0]])
        self.assertEqual(worker._tier0_periodic_resume, uris[1])
        self._delete_operation("op-ce7-default")
        order.clear()
        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            self._run_idle(worker)
        self.assertEqual(order, [uris[1], uris[2], uris[0]])
        self.assertEqual(len(self._observations(uris[0])), 2)
        self.assertEqual(len(self._observations(uris[1])), 1)
        self.assertEqual(len(self._observations(uris[2])), 1)

    def test_ce7_mixed_adapter_order_and_resume(self):
        self._seed_scope("acme/a", adapter_id="z.adapter")
        self._seed_scope("acme/b", adapter_id="a.adapter")
        self._seed_scope("acme/c", adapter_id="z.adapter")
        a = scope_repository_uri(self.registry.origin, "acme/a")
        b = scope_repository_uri(self.registry.origin, "acme/b")
        c = scope_repository_uri(self.registry.origin, "acme/c")
        worker = Worker(self._config())
        order: list[str] = []
        test = self
        state = {"inject": True}

        def hook(self, repository_uri, *args, **kwargs):
            order.append(repository_uri)
            if state["inject"]:
                test._insert_queued_operation("op-ce7-mixed")
                state["inject"] = False
            return None

        with unittest.mock.patch.object(
                Worker, "_build_tier0_observation_source",
                lambda self, doc, aid: object()), \
                unittest.mock.patch.object(
                    Worker, "_observe_one_repository", hook):
            with self._due():
                worker._run_tier0_periodic_refresh()
        self.assertEqual(order, [a])
        self.assertEqual(worker._tier0_periodic_resume, b)
        self._delete_operation("op-ce7-mixed")
        order.clear()
        with unittest.mock.patch.object(
                Worker, "_build_tier0_observation_source",
                lambda self, doc, aid: object()), \
                unittest.mock.patch.object(
                    Worker, "_observe_one_repository", hook):
            with self._due():
                worker._run_tier0_periodic_refresh()
        self.assertEqual(order, [b, c, a])

    def test_ce7_consecutive_yields_eventually_cover_all(self):
        uris = sorted(
            self._seed_scope(name) for name in ("acme/a", "acme/b", "acme/c"))
        for repo in ("acme/a", "acme/b", "acme/c"):
            self._put_tagged(repo)
        worker = Worker(self._config())
        original = Worker._observe_one_repository
        test = self
        seen: list[str] = []

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            seen.append(repository_uri)
            test._insert_queued_operation(f"op-ce7-{len(seen)}")
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            for round_index in range(3):
                self._run_idle(worker)
                self._delete_operation(f"op-ce7-{round_index + 1}")
        self.assertEqual(seen, [uris[0], uris[1], uris[2]])
        for uri in uris:
            self.assertEqual(len(self._observations(uri)), 1)
        self.assertEqual(worker._tier0_periodic_resume, uris[0])

    def test_ce7_unassemblable_adapter_is_attempted_not_stalling(self):
        bad = self._seed_scope("acme/bad", adapter_id="missing.adapter")
        good = self._seed_scope("acme/good")
        self._put_tagged("acme/good")
        worker = Worker(self._config())
        test = self
        state = {"injected": False}
        original_build = Worker._build_tier0_observation_source

        def build(self, doc, adapter_id):
            source = original_build(self, doc, adapter_id)
            if adapter_id == "missing.adapter" and not state["injected"]:
                test._insert_queued_operation("op-ce7-skip")
                state["injected"] = True
            return source

        with unittest.mock.patch.object(
                Worker, "_build_tier0_observation_source", build):
            self._run_idle(worker)
        self.assertEqual(worker._tier0_periodic_resume, good)
        self.assertEqual(self._observations(bad), [])
        self.assertEqual(self._observations(good), [])
        self._delete_operation("op-ce7-skip")
        with unittest.mock.patch.object(
                Worker, "_build_tier0_observation_source", build):
            self._run_idle(worker)
        self.assertEqual(len(self._observations(good)), 1)
        self.assertEqual(self._observations(bad), [])
        self.assertEqual(self._presence(bad), UNKNOWN)

    def test_ce7_identity_resume_survives_earlier_scope_insertion(self):
        for name in ("acme/b", "acme/c", "acme/d"):
            self._seed_scope(name)
            self._put_tagged(name)
        b = scope_repository_uri(self.registry.origin, "acme/b")
        c = scope_repository_uri(self.registry.origin, "acme/c")
        d = scope_repository_uri(self.registry.origin, "acme/d")
        worker = Worker(self._config())
        original = Worker._observe_one_repository
        test = self
        seen: list[str] = []
        state = {"inject": True}

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            seen.append(repository_uri)
            if state["inject"]:
                test._insert_queued_operation("op-ins-1")
                state["inject"] = False
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            self._run_idle(worker)
            self.assertEqual(seen, [b])
            self.assertEqual(worker._tier0_periodic_resume, c)
            self._seed_scope("acme/a0")
            self._put_tagged("acme/a0")
            a0 = scope_repository_uri(self.registry.origin, "acme/a0")
            self._delete_operation("op-ins-1")
            seen.clear()
            self._run_idle(worker)
            self.assertEqual(seen[0], c)
            self.assertEqual(seen, [c, d, a0, b])

    def test_ce7_continuous_scope_growth_identity_resume(self):
        for name in ("acme/b", "acme/c", "acme/d"):
            self._seed_scope(name)
            self._put_tagged(name)
        b = scope_repository_uri(self.registry.origin, "acme/b")
        c = scope_repository_uri(self.registry.origin, "acme/c")
        d = scope_repository_uri(self.registry.origin, "acme/d")
        worker = Worker(self._config())
        original = Worker._observe_one_repository
        test = self
        seen: list[str] = []
        inserted: list[str] = []

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            seen.append(repository_uri)
            test._insert_queued_operation(f"op-grow-{len(seen)}")
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            self._run_idle(worker)
            for name in ("acme/a0", "acme/a1"):
                self._seed_scope(name)
                self._put_tagged(name)
                inserted.append(
                    scope_repository_uri(self.registry.origin, name))
                self._delete_operation(f"op-grow-{len(seen)}")
                self._run_idle(worker)
            self._delete_operation(f"op-grow-{len(seen)}")
            self._run_idle(worker)
            self._delete_operation(f"op-grow-{len(seen)}")
            self._run_idle(worker)
            self._delete_operation(f"op-grow-{len(seen)}")
        self.assertEqual(seen, [b, c, d, *inserted])
        self.assertEqual(len(seen), len(set(seen)))

    def test_ce7_missing_resume_key_continues_from_next_entry(self):
        a = self._seed_scope("acme/a")
        c = self._seed_scope("acme/c")
        self._put_tagged("acme/a")
        self._put_tagged("acme/c")
        worker = Worker(self._config())
        worker._tier0_periodic_resume = scope_repository_uri(
            self.registry.origin, "acme/b")
        order: list[str] = []
        original = Worker._observe_one_repository

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            order.append(repository_uri)
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            with self._due():
                worker._run_tier0_periodic_refresh()
        self.assertEqual(order, [c, a])

    def test_ce7_resume_identity_ignores_adapter_rebind(self):
        raw = self._raw_doc()
        raw["adapters"].append({
            "id": "oci.z",
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": self.registry.origin,
            "allow_http": True,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        })
        worker = Worker(self._config(raw))
        for name in ("acme/b", "acme/c", "acme/d"):
            self._seed_scope(name, adapter_id="oci.z")
            self._put_tagged(name)
        b = scope_repository_uri(self.registry.origin, "acme/b")
        c = scope_repository_uri(self.registry.origin, "acme/c")
        d = scope_repository_uri(self.registry.origin, "acme/d")
        original = Worker._observe_one_repository
        test = self
        seen: list[str] = []
        state = {"inject": True}

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            seen.append(repository_uri)
            if state["inject"]:
                test._insert_queued_operation("op-ce7-rebind")
                state["inject"] = False
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            self._run_idle(worker)
            self.assertEqual(seen, [b])
            self.assertEqual(worker._tier0_periodic_resume, c)
            with open_connection(self.db_path) as conn:
                conn.execute(
                    "UPDATE scope_repositories SET adapter_id = 'oci.default' "
                    "WHERE repository_uri = ?", (c,))
                conn.commit()
            self._delete_operation("op-ce7-rebind")
            seen.clear()
            self._run_idle(worker)
            self.assertEqual(seen[0], c)
            self.assertEqual(seen, [c, d, b])

    def test_ce7_pre_sweep_queue_observes_one_entry_then_yields(self):
        uris = sorted(
            self._seed_scope(name) for name in ("acme/a", "acme/b"))
        for name in ("acme/a", "acme/b"):
            self._put_tagged(name)
        self._insert_queued_operation("op-ce7-pre")
        worker = Worker(self._config())
        order: list[str] = []
        original = Worker._observe_one_repository

        def hook(self, repository_uri, *args, **kwargs):
            result = original(self, repository_uri, *args, **kwargs)
            order.append(repository_uri)
            return result

        with unittest.mock.patch.object(Worker, "_observe_one_repository", hook):
            with self._due():
                worker._run_tier0_periodic_refresh()
        self.assertEqual(order, [uris[0]])
        self.assertEqual(worker._tier0_periodic_resume, uris[1])

    # -- U2 fail-closed -----------------------------------------------------

    def test_u2_closed_gate_skips_and_stays_unknown(self):
        self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY)
        with unittest.mock.patch.dict(
                os.environ,
                {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "0"}):
            worker = Worker(self._config())
            self.assertIsNone(worker._config.scope_document)
            with self._due():
                worker.run_once()
        self.assertEqual(self._observations(canonical), [])
        self.assertEqual(self._presence(canonical), UNKNOWN)

    def test_u2_unassemblable_adapter_group_is_skipped(self):
        self._put_tagged(REPOSITORY)
        canonical = self._seed_scope(REPOSITORY, adapter_id="other.adapter")
        self._run_idle(Worker(self._config()))
        self.assertEqual(self._observations(canonical), [])
        self.assertEqual(self._presence(canonical), UNKNOWN)


if __name__ == "__main__":
    unittest.main()
