"""Observation result mapping table (design §6.2①).

Every HTTP status / error class maps to a single observable row:
``complete`` / ``success`` / ``baseline_advancing`` / Repository state /
object state.  The design leaves the exhaustive table to the implementation;
this test fixes it.
"""

from __future__ import annotations

import sqlite3
import unittest

from crl import database
from crl.collectors.oci_named_resolve import (
    INVENTORY_RATE_LIMITED,
    INVENTORY_TIMEOUT,
    INVENTORY_UNAUTHORIZED,
    OCI_REPOSITORY_NOT_FOUND,
)
from crl.oci_manifest_resolution import MEDIA_TYPE_OCI_MANIFEST, ResolvedOciObject
from crl.registry_presence import (
    ABSENT,
    PRESENT,
    UNKNOWN,
    ObservationManifestError,
    latest_baseline,
    latest_observed_set,
    object_presence,
    observe_repository,
    repository_presence,
)

_REPO = "oci://registry.example.com/team/app"
_HEX = "a" * 64


class _Source:
    def __init__(self, tags_result, manifests=None):
        self.tags_result = tags_result
        self.manifests = manifests or {}

    def list_tags(self, repository):
        return self.tags_result

    def read_manifest(self, repository, reference):
        value = self.manifests.get(reference)
        if isinstance(value, BaseException):
            raise value
        return value


def _manifest():
    return ResolvedOciObject(
        digest=f"sha256:{_HEX}",
        media_type=MEDIA_TYPE_OCI_MANIFEST,
        size_bytes=32,
        document={"schemaVersion": 2},
        kind="manifest",
    )


# (name, list_result, manifest_error_or_none,
#  completeness, baseline_advancing, repo_state, object_state)
_CASES = [
    ("complete_non_empty", (("v1",), True, None), None,
     "complete", True, PRESENT, PRESENT),
    ("complete_empty_tags", ((), True, None), None,
     "complete", True, PRESENT, ABSENT),
    ("authoritative_name_unknown", ((), False, OCI_REPOSITORY_NOT_FOUND),
     None, "complete", True, ABSENT, ABSENT),
    ("auth_401", ((), False, INVENTORY_UNAUTHORIZED), None,
     "partial", False, UNKNOWN, UNKNOWN),
    ("auth_403", ((), False, INVENTORY_UNAUTHORIZED), None,
     "partial", False, UNKNOWN, UNKNOWN),
    ("other_4xx_partial", (("v1",), False, INVENTORY_TIMEOUT), None,
     "partial", False, UNKNOWN, UNKNOWN),
    ("tags_5xx_timeout", ((), False, INVENTORY_TIMEOUT), None,
     "partial", False, UNKNOWN, UNKNOWN),
    ("tags_rate_limited", ((), False, INVENTORY_RATE_LIMITED), None,
     "partial", False, UNKNOWN, UNKNOWN),
    ("page_size_limit_partial", (("v1",), False, None), None,
     "partial", False, UNKNOWN, UNKNOWN),
    ("manifest_timeout", (("v1",), True, None),
     ObservationManifestError("network_timeout"), "partial", False, UNKNOWN,
     UNKNOWN),
    ("manifest_5xx", (("v1",), True, None),
     ObservationManifestError("http_5xx"), "partial", False, UNKNOWN, UNKNOWN),
    ("manifest_too_large", (("v1",), True, None),
     ObservationManifestError("manifest_too_large"), "partial", False, UNKNOWN,
     UNKNOWN),
    ("invalid_media_type", (("v1",), True, None),
     ObservationManifestError("unexpected_manifest_media_type"), "partial",
     False, UNKNOWN, UNKNOWN),
    ("digest_mismatch", (("v1",), True, None),
     ObservationManifestError("digest_mismatch"), "partial", False, UNKNOWN,
     UNKNOWN),
]


class ObservationMappingTests(unittest.TestCase):
    def _run(self, list_result, manifest_error):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        database.migrate(conn)
        manifests = {}
        if manifest_error is not None:
            manifests["v1"] = manifest_error
        elif list_result[0]:
            manifests["v1"] = _manifest()
        result = observe_repository(
            conn,
            repository_uri=_REPO,
            adapter_id="adapter",
            source=_Source(list_result, manifests),
            observed_at="2026-01-01T00:00:00+00:00",
        )
        baseline = latest_baseline(conn, _REPO)
        repo_state = repository_presence(baseline)
        object_state = object_presence(
            baseline, latest_observed_set(conn, _REPO), _HEX)
        conn.close()
        return result, repo_state, object_state

    def test_mapping_table(self):
        for (name, list_result, manifest_error, completeness,
                advancing, repo_state, object_state) in _CASES:
            with self.subTest(case=name):
                result, got_repo, got_object = self._run(
                    list_result, manifest_error)
                self.assertEqual(result["completeness"], completeness, name)
                self.assertEqual(
                    result["baseline_advancing"], advancing, name)
                self.assertEqual(got_repo, repo_state, name)
                self.assertEqual(got_object, object_state, name)
                if not advancing:
                    self.assertEqual(got_repo, UNKNOWN, name)


if __name__ == "__main__":
    unittest.main()
