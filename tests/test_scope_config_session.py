"""Operator session unit tests — P2-I M1 (S0/S1).

Single global in-memory store: candidate validation, merge rules, TTL
expiry, version/idempotency/confirm/withdraw semantics, and digest
stability proofs.  No network, no files, no database.
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.scope_config_session import (
    COMPLETENESS_AUTHORITATIVE,
    COMPLETENESS_PARTIAL,
    KNOWN_SOURCES,
    OperatorSession,
    RepositoryCandidate,
    merge_candidates,
    new_csrf_token,
)


def _candidate(**overrides):
    base = dict(
        registry_origin="http://127.0.0.1:5199",
        repository="team/app",
        source="harbor-inventory",
        observed_at="2026-09-06T00:00:00+00:00",
        completeness=COMPLETENESS_AUTHORITATIVE,
    )
    base.update(overrides)
    return RepositoryCandidate(**base)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class CandidateValidationTests(unittest.TestCase):

    def test_valid_candidate_identity(self):
        candidate = _candidate()
        self.assertEqual(
            candidate.identity, ("http://127.0.0.1:5199", "team/app"))

    def test_source_must_be_known_and_sorted(self):
        with self.assertRaises(ValueError):
            _candidate(source="catalog")
        with self.assertRaises(ValueError):
            _candidate(source="manual+harbor-inventory")
        merged = _candidate(source="harbor-inventory+manual-batch")
        self.assertIn("harbor-inventory", merged.source.split("+"))

    def test_selections_must_be_sorted_deduped(self):
        with self.assertRaises(ValueError):
            _candidate(selected_tags=("b", "a"))
        with self.assertRaises(ValueError):
            _candidate(selected_digests=("sha256:a", "sha256:a"))

    def test_known_sources_cover_all_paths(self):
        from crl.scope_config_session import SOURCE_OCI_CATALOG
        self.assertEqual(SOURCE_OCI_CATALOG, "oci-catalog")
        self.assertEqual(
            KNOWN_SOURCES,
            {"harbor-inventory", "manual-single", "manual-batch",
             "manual-file", "oci-catalog"})

    def test_oci_catalog_source_legal_catalog_unknown(self):
        candidate = _candidate(source="oci-catalog")
        self.assertEqual(candidate.source, "oci-catalog")
        with self.assertRaises(ValueError):
            _candidate(source="catalog")

    def test_removing_oci_catalog_whitelist_fails_catalog_candidates(self):
        import crl.scope_config_session as session_mod
        original = session_mod.KNOWN_SOURCES
        session_mod.KNOWN_SOURCES = original - {"oci-catalog"}
        try:
            with self.assertRaises(ValueError):
                _candidate(source="oci-catalog")
        finally:
            session_mod.KNOWN_SOURCES = original
        self.assertEqual(_candidate(source="oci-catalog").source, "oci-catalog")


class MergeTests(unittest.TestCase):

    def test_same_identity_merges_sources_and_selections(self):
        first = _candidate(
            source="harbor-inventory", selected_tags=("a",),
            observed_at="2026-09-06T00:00:00+00:00")
        second = _candidate(
            registry_origin=first.registry_origin,
            repository=first.repository,
            source="manual-batch", selected_tags=("b",),
            selected_digests=("sha256:" + "c" * 64,),
            observed_at="2026-09-06T00:00:01+00:00",
            completeness=COMPLETENESS_PARTIAL)
        merged = merge_candidates(first, second)
        self.assertEqual(merged.source, "harbor-inventory+manual-batch")
        self.assertEqual(merged.selected_tags, ("a", "b"))
        # Newest row is partial while an older authoritative row exists
        # with no new error: authority is retained, never silently lost.
        self.assertEqual(merged.completeness, COMPLETENESS_AUTHORITATIVE)
        self.assertEqual(merged.observed_at, second.observed_at)

    def test_newest_authoritative_wins(self):
        first = _candidate(
            source="harbor-inventory", completeness=COMPLETENESS_PARTIAL,
            error="inventory_partial",
            observed_at="2026-09-06T00:00:00+00:00")
        second = _candidate(
            registry_origin=first.registry_origin,
            repository=first.repository,
            source="harbor-inventory",
            completeness=COMPLETENESS_AUTHORITATIVE,
            observed_at="2026-09-06T00:00:01+00:00")
        merged = merge_candidates(first, second)
        self.assertEqual(merged.completeness, COMPLETENESS_AUTHORITATIVE)
        self.assertIsNone(merged.error)

    def test_cross_identity_merge_rejected(self):
        with self.assertRaises(ValueError):
            merge_candidates(_candidate(), _candidate(repository="team/other"))


class SessionLifetimeTests(unittest.TestCase):

    def setUp(self):
        self.clock = FakeClock()
        self.session = OperatorSession(
            csrf_token=new_csrf_token(), time_fn=self.clock)

    def test_ttl_expiry_clears_everything(self):
        self.session.upsert_candidate(_candidate())
        self.session.confirm()
        self.clock.advance(1800.0 + 1.0)
        self.assertFalse(self.session.alive())
        self.session.clear()
        self.assertEqual(self.session.candidates, {})
        self.assertFalse(self.session.confirmed)
        self.assertEqual(self.session.version, 0)

    def test_activity_within_ttl_keeps_state(self):
        self.session.upsert_candidate(_candidate())
        self.clock.advance(1799.0)
        self.assertTrue(self.session.alive())
        self.assertEqual(len(self.session.candidates), 1)

    def test_explicit_clear_zeroes_state(self):
        self.session.set_context("oci.x", "example")
        self.session.upsert_candidate(_candidate())
        self.session.use_idempotency_token("t")
        self.session.clear()
        self.assertIsNone(self.session.adapter_id)
        self.assertEqual(self.session.candidates, {})
        self.assertEqual(self.session.used_idempotency_tokens, set())

    def test_context_change_drops_candidates(self):
        self.session.set_context("oci.x", "example")
        self.session.upsert_candidate(_candidate())
        self.session.set_context("oci.y", "example")
        self.assertEqual(self.session.candidates, {})
        self.assertEqual(self.session.adapter_id, "oci.y")

    def test_selection_overflow_refuses(self):
        session = OperatorSession(csrf_token=new_csrf_token())
        session.candidates = {
            (f"http://127.0.0.1:5199", f"team/app-{i}"): _candidate(
                repository=f"team/app-{i}")
            for i in range(5000)
        }
        with self.assertRaises(ValueError):
            session.upsert_candidate(_candidate(repository="team/overflow"))


class SessionMutationTests(unittest.TestCase):

    def setUp(self):
        self.session = OperatorSession(csrf_token=new_csrf_token())

    def test_mutations_bump_version_and_drop_confirmation(self):
        self.session.upsert_candidate(_candidate())
        version = self.session.version
        self.session.confirm()
        self.assertTrue(self.session.confirmed)
        self.session.set_tag_options(
            ("http://127.0.0.1:5199", "team/app"), ("a",), True)
        self.assertEqual(self.session.version, version + 1)
        self.assertFalse(self.session.confirmed)

    def test_idempotency_token_consumed_once(self):
        self.assertTrue(self.session.use_idempotency_token("abc"))
        self.assertFalse(self.session.use_idempotency_token("abc"))

    def test_release_unknown_token_is_noop(self):
        before = self.session.digest()
        self.session.release_idempotency_token("never-claimed")
        self.assertEqual(self.session.digest(), before)
        self.assertEqual(self.session.used_idempotency_tokens, set())

    def test_release_after_failure_allows_retry_without_state_change(self):
        before = self.session.digest()
        self.assertTrue(self.session.use_idempotency_token("walk-1"))
        self.session.release_idempotency_token("walk-1")
        self.assertEqual(self.session.used_idempotency_tokens, set())
        self.assertEqual(self.session.digest(), before)
        # Same value is treated as first use again.
        self.assertTrue(self.session.use_idempotency_token("walk-1"))

    def test_withdraw_then_digest_changes(self):
        before = self.session.digest()
        self.session.upsert_candidate(_candidate())
        self.assertNotEqual(self.session.digest(), before)
        self.assertTrue(self.session.withdraw_candidate(
            ("http://127.0.0.1:5199", "team/app")))
        self.assertFalse(self.session.withdraw_candidate(
            ("http://127.0.0.1:5199", "team/app")))
        self.assertEqual(len(self.session.withdrawn_log), 1)

    def test_group_application_distinguishes_absent_from_explicit_blank(self):
        # An absent key means "no explicit input"; an explicit blank must be
        # persisted so the page keeps the default choice (R2-B3).
        self.assertNotIn("team", self.session.group_applications)
        self.session.set_group_application("team", "")
        self.assertIn("team", self.session.group_applications)
        self.assertEqual(self.session.group_applications["team"], "")
        # Re-submitting the same explicit blank is a no-op (no version churn).
        version = self.session.version
        self.session.set_group_application("team", "")
        self.assertEqual(self.session.version, version)
        self.session.set_group_application("team", "shop")
        self.assertEqual(self.session.group_applications["team"], "shop")
        self.assertGreater(self.session.version, version)


if __name__ == "__main__":
    unittest.main()
