"""W3 authorization tests: ``scope_repositories`` is the single predicate.

Covers: generic / non-Harbor origins being authorized purely by membership,
fail-closed for out-of-scope targets, exact (non-prefix) identity, frozen
configured targets not authorizing on their own, and provider observation not
authorizing.
"""

from __future__ import annotations

import sqlite3
import unittest

from crl import database
from crl.adapters.capabilities import AdapterContractError
from crl.artifact_runtime import (
    ArtifactRuntimeError,
    revalidate_artifact_runtime,
    validate_artifact_scope,
)
from crl.configured_oci_targets import (
    ConfiguredOciEvidenceTargetSource,
    ERR_TARGET_NOT_AUTHORIZED,
    GenericOciTargetFacts,
)
from crl.operations.queue import create_operation
from crl.project_scope import repository_is_in_scope
from crl.shared import stable_id
from crl.sync import _DYNAMIC_TARGET_PREFIX

_GENERIC_URI = "oci://ghcr.io/acme/widget"
_P = "oci://registry.example.com/p/app"
_P2 = "oci://registry.example.com/p2/app"


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    database.migrate(conn)
    return conn


def _seed_operation(conn, op_id="op-seed"):
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "request_json, requested_by, idempotency_key, status, created_at, "
        "queued_at, updated_at) VALUES (?, 'sync-repository-selection', "
        "'ociRepository', 'selection', '{}', 'test', ?, 'succeeded', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00')",
        (op_id, f"key-{op_id}"),
    )
    return op_id


def _seed_scope(conn, uri, op_id="op-seed", adapter_id="builtin.oci.v1"):
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id) VALUES (?, ?, 'app', "
        "'2026-01-01T00:00:00+00:00', ?)",
        (uri, adapter_id, op_id),
    )


def _seed_artifact(conn, uri, digest_hex):
    artifact_id = stable_id("art", f"{uri}|{digest_hex}")
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
        "digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, 'ociImage')",
        (artifact_id, uri, digest_hex),
    )
    return artifact_id


def _seed_observed(conn, uri, adapter_id="builtin.harbor.v1"):
    conn.execute(
        "INSERT INTO observed_repositories (adapter_id, repository_uri, "
        "repository_path, project_name, observed_at) VALUES (?, ?, ?, 'proj', "
        "'2026-01-01T00:00:00+00:00')",
        (adapter_id, uri, uri[len("oci://"):].partition("/")[2]),
    )


class SingleAuthorityTests(unittest.TestCase):
    def test_membership_is_the_only_predicate(self) -> None:
        conn = _conn()
        try:
            op = _seed_operation(conn)
            _seed_scope(conn, _GENERIC_URI, op_id=op)
            artifact_id = _seed_artifact(conn, _GENERIC_URI, "a" * 64)
            row = conn.execute(
                "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
            ).fetchone()
            # A non-Harbor / generic OCI origin is authorized by membership.
            validate_artifact_scope(conn, artifact=row)
            revalidate_artifact_runtime(
                conn,
                artifact_id=artifact_id,
                claimed_repository_uri=_GENERIC_URI,
                claimed_digest_algorithm="sha256",
                claimed_digest_hex="a" * 64,
            )
        finally:
            conn.close()

    def test_out_of_scope_fails_closed(self) -> None:
        conn = _conn()
        try:
            artifact_id = _seed_artifact(conn, _GENERIC_URI, "a" * 64)
            row = conn.execute(
                "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
            ).fetchone()
            with self.assertRaises(ArtifactRuntimeError) as ctx:
                validate_artifact_scope(conn, artifact=row)
            self.assertEqual(ctx.exception.code, "target_not_allowed")
        finally:
            conn.close()

    def test_provider_observation_does_not_authorize(self) -> None:
        conn = _conn()
        try:
            _seed_observed(conn, _GENERIC_URI)
            self.assertFalse(repository_is_in_scope(conn, _GENERIC_URI))
        finally:
            conn.close()

    def test_prefix_similarity_is_not_membership(self) -> None:
        conn = _conn()
        try:
            op = _seed_operation(conn)
            _seed_scope(conn, _P, op_id=op)
            self.assertTrue(repository_is_in_scope(conn, _P))
            self.assertFalse(repository_is_in_scope(conn, _P2))
        finally:
            conn.close()

    def test_malformed_uri_never_authorizes(self) -> None:
        conn = _conn()
        try:
            self.assertFalse(repository_is_in_scope(conn, "not-a-uri"))
            self.assertFalse(repository_is_in_scope(conn, ""))
        finally:
            conn.close()

    def test_operation_creation_rejects_out_of_scope(self) -> None:
        conn = _conn()
        try:
            artifact_id = _seed_artifact(conn, _GENERIC_URI, "a" * 64)
            with self.assertRaises(ValueError) as ctx:
                create_operation(
                    conn,
                    operation_type="generate-artifact-sbom",
                    target={
                        "kind": "ociArtifact",
                        "artifactId": artifact_id,
                        "repositoryUri": _GENERIC_URI,
                        "digest": "sha256:" + "a" * 64,
                    },
                    requested_by="test",
                    idempotency_key="k-out",
                    ops_config={"sync_applications": []},
                )
            self.assertIn("target_not_allowed", str(ctx.exception))
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0],
                0,
            )
        finally:
            conn.close()

    def test_operation_creation_allows_in_scope(self) -> None:
        conn = _conn()
        try:
            op = _seed_operation(conn)
            _seed_scope(conn, _GENERIC_URI, op_id=op)
            artifact_id = _seed_artifact(conn, _GENERIC_URI, "a" * 64)
            result = create_operation(
                conn,
                operation_type="generate-artifact-sbom",
                target={
                    "kind": "ociArtifact",
                    "artifactId": artifact_id,
                    "repositoryUri": _GENERIC_URI,
                    "digest": "sha256:" + "a" * 64,
                },
                requested_by="test",
                idempotency_key="k-in",
                ops_config={"sync_applications": []},
            )
            self.assertTrue(result["created"])
        finally:
            conn.close()

    def test_dynamic_target_derives_from_scope(self) -> None:
        conn = _conn()
        try:
            op = _seed_operation(conn)
            _seed_scope(conn, _GENERIC_URI, op_id=op)
            from crl.project_scope import list_dynamic_harbor_targets
            targets = list_dynamic_harbor_targets(conn)
            self.assertEqual(len(targets), 1)
            self.assertEqual(targets[0]["repository_uri"], _GENERIC_URI)
            self.assertTrue(
                targets[0]["target_key"].startswith(_DYNAMIC_TARGET_PREFIX))
        finally:
            conn.close()


_APP_DEFAULT_FINGERPRINT = (
    "382838b81ca13361d3aa759e35b60c4dde1852fd2923a1f625bd3cb95f2f7031")
_APP_O2_FINGERPRINT = (
    "aa7bc3d5b2470370dfbf6b09624b6c703e65d087e126a70f1544ecd2c8b3c4d3")


def _application_facts(application: str) -> GenericOciTargetFacts:
    return GenericOciTargetFacts(
        target_key="generic-app",
        application=application,
        adapter_id="oci-1",
        implementation="builtin.oci-distribution.v1",
        registry_origin="http://registry.example.com",
        repository="team/app",
        digests=("sha256:" + "a" * 64,),
        tags=(),
        include_index_children=False,
        max_index_children=1,
        evidence_sources=(("oci-1", None),),
        verification_policy_digests=(),
    )


class GenericApplicationFactsTests(unittest.TestCase):
    """CE-GENERIC-APP-*: legacy simple slugs coexist with default/O2 keys."""

    def test_ce_generic_app_simple_accept(self) -> None:
        facts = _application_facts("target")
        self.assertEqual(facts.application, "target")
        self.assertEqual(
            facts.repository_uri, "oci://registry.example.com/team/app")

    def test_ce_generic_app_default_still_ok(self) -> None:
        facts = _application_facts("default")
        self.assertEqual(facts.application, "default")
        self.assertEqual(
            facts.scope_fingerprint, _APP_DEFAULT_FINGERPRINT)

    def test_ce_generic_app_o2_still_ok(self) -> None:
        facts = _application_facts("harbor.crl:5080/target-v3-cicd")
        self.assertEqual(
            facts.application, "harbor.crl:5080/target-v3-cicd")
        self.assertEqual(facts.scope_fingerprint, _APP_O2_FINGERPRINT)

    def test_ce_generic_app_invalid_reject(self) -> None:
        rejected = {
            "empty": "",
            "leading_space": " target",
            "trailing_space": "target ",
            "trailing_newline": "target\n",
            "trailing_tab": "target\t",
            "trailing_cr": "target\r",
            "nul": "tar\x00get",
            "too_long_slug": "a" * 129,
            "too_long_o2": "harbor.crl:5080/" + "a" * 500,
            "o2_trailing_slash": "harbor.crl:5080/target/",
            "o2_double_slash": "harbor.crl:5080//target",
            "o2_dot_segment": "harbor.crl:5080/./target",
            "o2_dotdot_segment": "harbor.crl:5080/../target",
            "dot_only": ".",
            "dotdot_only": "..",
            "slash_only": "/",
        }
        for name, application in rejected.items():
            with self.subTest(name=name):
                with self.assertRaises(AdapterContractError):
                    _application_facts(application)

    def test_ce_authorization_unchanged(self) -> None:
        facts = _application_facts("target")
        self.assertEqual(facts.application, "target")
        out_of_scope = ConfiguredOciEvidenceTargetSource(
            {facts.target_key: facts},
            artifact_projection=lambda uri: ((("a" * 64, "art-1"),), ()),
            scope_membership=lambda uri: False,
        )
        self.assertEqual(out_of_scope.enumerate_authorized(), ())
        in_scope = ConfiguredOciEvidenceTargetSource(
            {facts.target_key: facts},
            artifact_projection=lambda uri: ((("a" * 64, "art-1"),), ()),
            scope_membership=lambda uri: True,
        )
        self.assertEqual(len(in_scope.enumerate_authorized()), 1)


class ConfiguredTargetSourceTests(unittest.TestCase):
    def _facts(self):
        return GenericOciTargetFacts(
            target_key="generic-1",
            application="127.0.0.1:5199/app",
            adapter_id="oci-1",
            implementation="builtin.oci-distribution.v1",
            registry_origin="http://registry.example.com",
            repository="team/app",
            digests=("sha256:" + "a" * 64,),
            tags=(),
            include_index_children=False,
            max_index_children=1,
            evidence_sources=(("oci-1", None),),
            verification_policy_digests=(),
        )

    def test_frozen_target_without_membership_authorizes_nothing(self) -> None:
        facts = self._facts()
        source = ConfiguredOciEvidenceTargetSource(
            {facts.target_key: facts},
            artifact_projection=lambda uri: ((("a" * 64, "art-1"),), ()),
            scope_membership=lambda uri: False,
        )
        self.assertEqual(source.enumerate_authorized(), ())

    def test_missing_membership_predicate_is_fail_closed(self) -> None:
        facts = self._facts()
        source = ConfiguredOciEvidenceTargetSource(
            {facts.target_key: facts},
            artifact_projection=lambda uri: ((("a" * 64, "art-1"),), ()),
        )
        self.assertEqual(source.enumerate_authorized(), ())

    def test_membership_authorizes_frozen_target(self) -> None:
        facts = self._facts()
        source = ConfiguredOciEvidenceTargetSource(
            {facts.target_key: facts},
            artifact_projection=lambda uri: ((("a" * 64, "art-1"),), ()),
            scope_membership=lambda uri: True,
        )
        subjects = source.enumerate_authorized()
        self.assertEqual(len(subjects), 1)
        self.assertEqual(subjects[0].digest_hex, "a" * 64)

    def test_terminal_revalidation_uses_transaction_connection(self) -> None:
        facts = self._facts()
        source = ConfiguredOciEvidenceTargetSource(
            {facts.target_key: facts},
            artifact_projection=lambda uri: ((("a" * 64, "art-1"),), ()),
            scope_membership=lambda uri: True,
        )
        subject = source.enumerate_authorized()[0]
        conn = _conn()
        try:
            # No scope row in the database: the terminal re-check must deny
            # even though the in-memory predicate said yes.
            result = source.revalidate_in_transaction(conn, subject)
            self.assertEqual(result, ERR_TARGET_NOT_AUTHORIZED)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
