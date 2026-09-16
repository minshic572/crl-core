"""Named presence counterexamples PE1–PE10 (design §3.2.4 / §6.1).

Each counterexample must be fail-closed: no baseline advance and no ``absent``
where the design forbids it.  Assertions check the committed DB projection.
"""

from __future__ import annotations

import sqlite3
import unittest

from crl import database
from crl.collectors.oci_named_resolve import (
    INVENTORY_TIMEOUT,
    INVENTORY_UNAUTHORIZED,
    OCI_REPOSITORY_NOT_FOUND,
)
from crl.oci_manifest_resolution import (
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_OCI_MANIFEST,
    ResolvedOciObject,
)
from crl.registry_presence import (
    ABSENT,
    PRESENT,
    UNKNOWN,
    ObservationManifestError,
    artifact_presence,
    latest_baseline,
    latest_observed_set,
    object_presence,
    observe_repository,
    repository_presence,
)

_REPO = "oci://registry.example.com/team/app"
_D1 = "a" * 64
_D2 = "b" * 64
_D3 = "c" * 64


def _manifest(ref: str, media: str = MEDIA_TYPE_OCI_MANIFEST, doc=None):
    hex_digest = ref[7:] if ref.startswith("sha256:") else ref
    return ResolvedOciObject(
        digest=f"sha256:{hex_digest}",
        media_type=media,
        size_bytes=32,
        document=doc if doc is not None else {"schemaVersion": 2},
        kind="manifest",
    )


def _index_doc(child_ref: str):
    return {
        "schemaVersion": 2,
        "manifests": [{
            "digest": f"sha256:{child_ref}",
            "mediaType": MEDIA_TYPE_OCI_MANIFEST,
            "size": 32,
        }],
    }


class _FakeSource:
    def __init__(self, list_result, manifests):
        self._list_result = list_result
        self._manifests = manifests

    def list_tags(self, repository):
        return self._list_result

    def read_manifest(self, repository, reference):
        value = self._manifests.get(reference)
        if isinstance(value, BaseException):
            raise value
        if value is None:
            raise ObservationManifestError("manifest_fetch_failed")
        return value


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    database.migrate(conn)
    return conn


def _observe(conn, source, observed_at="2026-01-01T00:00:00+00:00"):
    return observe_repository(
        conn,
        repository_uri=_REPO,
        adapter_id="builtin.oci-distribution.v1",
        source=source,
        observed_at=observed_at,
    )


def _success(conn, observed_at="2026-01-01T00:00:00+00:00"):
    source = _FakeSource(
        (("v1",), True, None),
        {"v1": _manifest(_D1)},
    )
    return _observe(conn, source, observed_at)


class PresenceCounterexampleTests(unittest.TestCase):
    def _assert_partial_no_baseline(self, result):
        self.assertEqual(result["completeness"], "partial")
        self.assertFalse(result["baseline_advancing"])
        self.assertFalse(result["authoritative_absent"])

    def test_pe1_manifest_fetch_failure(self):
        conn = _conn()
        try:
            _success(conn)
            source = _FakeSource(
                (("v1",), True, None),
                {"v1": ObservationManifestError("network_timeout")},
            )
            result = _observe(conn, source, "2026-01-02T00:00:00+00:00")
            self._assert_partial_no_baseline(result)
            # The prior digest must NOT become absent.
            self.assertEqual(
                object_presence(latest_baseline(conn, _REPO),
                                latest_observed_set(conn, _REPO), _D1),
                PRESENT,
            )
            self.assertEqual(repository_presence(latest_baseline(conn, _REPO)),
                             PRESENT)
        finally:
            conn.close()

    def test_pe2_invalid_media_type(self):
        conn = _conn()
        try:
            source = _FakeSource(
                (("v1",), True, None),
                {"v1": ObservationManifestError(
                    "unexpected_manifest_media_type")},
            )
            self._assert_partial_no_baseline(_observe(conn, source))
            self.assertIsNone(latest_baseline(conn, _REPO))
        finally:
            conn.close()

    def test_pe3_manifest_too_large(self):
        conn = _conn()
        try:
            source = _FakeSource(
                (("v1",), True, None),
                {"v1": ObservationManifestError("manifest_too_large")},
            )
            self._assert_partial_no_baseline(_observe(conn, source))
            self.assertIsNone(latest_baseline(conn, _REPO))
        finally:
            conn.close()

    def test_pe4_digest_mismatch(self):
        conn = _conn()
        try:
            source = _FakeSource(
                (("v1",), True, None),
                {"v1": ObservationManifestError("digest_mismatch")},
            )
            self._assert_partial_no_baseline(_observe(conn, source))
            self.assertIsNone(latest_baseline(conn, _REPO))
        finally:
            conn.close()

    def test_pe5_index_child_expansion_failure(self):
        conn = _conn()
        try:
            index = ResolvedOciObject(
                digest=f"sha256:{_D2}",
                media_type=MEDIA_TYPE_OCI_INDEX,
                size_bytes=64,
                document=_index_doc(_D3),
                kind="index",
            )
            source = _FakeSource(
                (("v1",), True, None),
                {
                    "v1": index,
                    _D3: ObservationManifestError("network_unreachable"),
                },
            )
            result = _observe(conn, source)
            self._assert_partial_no_baseline(result)
            self.assertIsNone(latest_baseline(conn, _REPO))
        finally:
            conn.close()

    def test_pe6_first_authoritative_name_unknown(self):
        conn = _conn()
        try:
            source = _FakeSource((), False)
            source._list_result = ((), False, OCI_REPOSITORY_NOT_FOUND)
            result = _observe(conn, source)
            self.assertTrue(result["authoritative_absent"])
            self.assertTrue(result["baseline_advancing"])
            baseline = latest_baseline(conn, _REPO)
            self.assertEqual(repository_presence(baseline), ABSENT)
            self.assertEqual(
                object_presence(baseline, {}, _D1), ABSENT)
        finally:
            conn.close()

    def test_pe7_auth_failure_after_baseline(self):
        conn = _conn()
        try:
            _success(conn)
            source = _FakeSource(
                ((), False, INVENTORY_UNAUTHORIZED), {})
            result = _observe(conn, source, "2026-01-03T00:00:00+00:00")
            self._assert_partial_no_baseline(result)
            # State is unchanged: the original baseline still decides.
            baseline = latest_baseline(conn, _REPO)
            self.assertEqual(repository_presence(baseline), PRESENT)
            self.assertEqual(
                object_presence(baseline, latest_observed_set(conn, _REPO), _D1),
                PRESENT,
            )
        finally:
            conn.close()

    def test_pe8_tags_list_failure_and_partial(self):
        conn = _conn()
        try:
            for list_result in (
                ((), False, INVENTORY_TIMEOUT),
                (("v1",), False, None),
            ):
                source = _FakeSource(list_result, {"v1": _manifest(_D1)})
                result = _observe(conn, source)
                self._assert_partial_no_baseline(result)
                self.assertIsNone(latest_baseline(conn, _REPO))
        finally:
            conn.close()

    def test_pe9_complete_empty_tags(self):
        conn = _conn()
        try:
            source = _FakeSource(((), True, None), {})
            result = _observe(conn, source)
            self.assertEqual(result["completeness"], "complete")
            self.assertTrue(result["baseline_advancing"])
            baseline = latest_baseline(conn, _REPO)
            self.assertEqual(repository_presence(baseline), PRESENT)
            self.assertEqual(
                object_presence(baseline, latest_observed_set(conn, _REPO), _D1),
                ABSENT,
            )
        finally:
            conn.close()

    def test_pe10_equal_observed_at_is_deterministic(self):
        conn = _conn()
        try:
            observed_at = "2026-01-04T00:00:00+00:00"
            _success(conn, observed_at)
            source = _FakeSource(
                (("v2",), True, None), {"v2": _manifest(_D2)})
            _observe(conn, source, observed_at)
            baseline = latest_baseline(conn, _REPO)
            observed = latest_observed_set(conn, _REPO)
            # Exactly one deterministic winner: the later (higher seq) record.
            self.assertEqual(observed, {"v2": f"sha256:{_D2}"})
            self.assertEqual(object_presence(baseline, observed, _D2), PRESENT)
        finally:
            conn.close()

    def test_unknown_when_never_observed(self):
        conn = _conn()
        try:
            self.assertIsNone(latest_baseline(conn, _REPO))
            self.assertEqual(
                repository_presence(latest_baseline(conn, _REPO)), UNKNOWN)
        finally:
            conn.close()

    def test_artifact_presence_uses_observation_model(self):
        conn = _conn()
        try:
            _success(conn)
            row = {"repository_uri": _REPO, "digest_hex": _D1}
            self.assertEqual(artifact_presence(conn, row), PRESENT)
            self.assertEqual(
                artifact_presence(conn, {"repository_uri": _REPO,
                                         "digest_hex": _D3}),
                ABSENT,
            )
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
