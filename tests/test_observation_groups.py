import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crl import database, per_evidence_verification as verification
from crl.object_store import ObjectStore
from crl.operations import crl_observation_manifest as manifest
from tests import test_assessment_core as fixture

APP = "https://cyberresilience.local/attestations/application-analysis/v1"
APPLICATION = frozenset({APP})
BASE = frozenset({fixture.CDX, fixture.VULN})
SUBJECT = dict(artifact_id=fixture.ARTIFACT_ID, repository_uri=fixture.REPOSITORY,
               digest_hex=fixture.DIGEST_HEX)


class ObservationGroupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = ObjectStore(str(root / "objects"))
        self.conn = database.connect(str(root / "crl.db"))
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app', 'app', 'app', ?)", (fixture.EVALUATED_AT,))
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (fixture.ARTIFACT_ID, fixture.REPOSITORY, fixture.DIGEST_HEX))

    def seed(self, key, predicate, **kwargs):
        return fixture._seed_evidence(
            self.conn, self.store, key, predicate=predicate,
            observed_at="2026-12-20T10:00:00+00:00", **kwargs)[0]

    def select(self, **kwargs):
        return manifest.select_crl_observation_evidence(
            self.conn, self.store, **SUBJECT, **kwargs)

    def digests(self, group):
        items, error, failures = self.select(group=group)
        self.assertIsNone(error, failures)
        self.assertEqual([item.predicate_type for item in items], sorted(group))
        members = [verification.ManifestMember(
            "crl-observation", item.predicate_type, item.statement_sha256)
            for item in items]
        return (manifest.compute_crl_observation_evidence_set_sha256(
            **SUBJECT, items=items), verification.compute_set_digest_v1(members))

    def test_each_group_changes_only_its_own_digests(self):
        self.seed("sbom", fixture.CDX)
        self.seed("vuln", fixture.VULN)
        base = self.digests(BASE)
        self.assertEqual(self.select(group=APPLICATION)[1],
                         manifest.ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE)
        self.seed("app-1", APP)
        first = self.digests(APPLICATION)
        self.assertEqual(base, self.digests(BASE))
        self.seed("app-2", APP)
        second = self.digests(APPLICATION)
        self.assertNotEqual(first[0], second[0])
        self.assertNotEqual(first[1], second[1])
        self.assertEqual(base, self.digests(BASE))
        self.assertEqual(base[1], verification.compute_set_digest_v1(
            verification.crl_observation_members(self.conn, fixture.ARTIFACT_ID)))
        self.seed("vuln-2", fixture.VULN)
        updated = self.digests(BASE)
        self.assertNotEqual(base[0], updated[0])
        self.assertNotEqual(base[1], updated[1])
        self.assertEqual(second, self.digests(APPLICATION))

    def test_invalid_filter_never_defaults_to_base(self):
        self.seed("sbom", fixture.CDX)
        self.seed("vuln", fixture.VULN)
        self.seed("app", APP)
        for invalid in (frozenset(), frozenset({"unknown"}), BASE | APPLICATION):
            with self.subTest(invalid=invalid):
                self.assertEqual(manifest.select_crl_observation_member_rows(
                    self.conn, **SUBJECT, predicate_types=invalid), [])

    def test_invalid_group_cannot_produce_manifest(self):
        self.seed("sbom", fixture.CDX)
        self.seed("vuln", fixture.VULN)
        self.seed("app", APP)
        for group in (None, frozenset(), frozenset({"unknown"}),
                      frozenset({fixture.CDX}), BASE | APPLICATION):
            with self.subTest(group=group):
                items, error, _ = self.select(group=group)
                self.assertIsNone(items)
                self.assertEqual(error, manifest.ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE)
        base = self.select()[0]
        app = self.select(group=APPLICATION)[0]
        for items in ([], app, base[:1], base + app, base + base):
            with self.assertRaises(ValueError):
                manifest.build_crl_observation_manifest(
                    **SUBJECT, items=items, config_digest=None)

    def test_application_isolated_by_subject_and_producer_no_fallback(self):
        self.seed("app-1", APP)
        latest = self.seed("app-2", APP)
        self.seed("app-3", APP, producer="other")
        self.seed("app-4", APP, repository=fixture.OTHER_REPOSITORY)
        self.seed("app-5", APP, discovery="oci_referrers")
        self.seed("sbom", fixture.CDX)
        self.assertEqual(self.select()[1], manifest.ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE)
        self.assertEqual(self.select(group=APPLICATION)[0][0].statement_sha256, latest)
        with patch.object(self.store, "get", return_value=None):
            items, error, failures = self.select(group=APPLICATION)
        self.assertIsNone(items)
        self.assertEqual(error, manifest.ERR_CRL_OBSERVATION_OBJECT_MISSING)
        self.assertEqual(failures[0]["evidenceId"], "app-2")
        with patch.object(self.store, "get", return_value=b"corrupt"):
            items, error, failures = self.select(group=APPLICATION)
        self.assertIsNone(items)
        self.assertEqual(error, manifest.ERR_CRL_OBSERVATION_DIGEST_MISMATCH)
        self.assertEqual(failures[0]["evidenceId"], "app-2")
