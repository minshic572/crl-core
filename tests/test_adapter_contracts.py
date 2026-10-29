"""Adapter contract tests — P1-A (design §12.1: 结果/枚举/注册表不变量).

Covers the fixed enums, the result envelope and its invariants (including
capability-missing error-category isolation and safe-message leak
canaries), canonical batch core-identity invariants, the fail-closed
registry (builtin allowlist, mandatory Origin pinning, implementation
descriptor equality) and the compatibility configuration assembly.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.adapters.assembly import (
    GITEA_ADAPTER_ID,
    HARBOR_ADAPTER_ID,
    OCI_ADAPTER_ID,
    build_compat_registry,
)
from crl.adapters.capabilities import (
    AdapterContractError,
    AdapterDescriptor,
    AdapterKind,
    Availability,
    BUILTIN_IMPLEMENTATIONS,
    Capability,
    exact_origin,
)
from crl.adapters.contracts import (
    AdapterProblem,
    AdapterResult,
    AdapterStatus,
    ApplicationRef,
    CAPABILITY_MISSING_CODES,
    CICollection,
    CollectionStats,
    CompletionMode,
    DataQualityCandidate,
    ExternalLinkCandidate,
    ProviderObservationBatch,
    RegistryImportBatch,
    SnapshotAuthority,
    SourceCollection,
    SourceImportBatch,
    VerificationStatus,
)
from crl.adapters.registry import (
    AdapterRegistry,
    AdapterRegistryError,
    BoundTarget,
)

from tests.adapter_contracts import (
    FakeSourceAdapter,
    MINIMAL_CONFIG_DATA,
    assert_adapter_result_invariants,
    load_config_with,
    make_artifact,
    make_build_run,
    make_repository,
    make_revision,
    minimal_config_with_evidence,
)

APP = ApplicationRef(slug="app-one", display_name="App One")
STATS = CollectionStats(pages_fetched=3, records_seen=10)


def _descriptor(**overrides):
    params = dict(
        adapter_id="gitea.default",
        implementation="builtin.gitea.v1",
        kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        capabilities=frozenset({Capability.REPOSITORY_LOOKUP, Capability.COMMIT_LIST}),
        origin="http://gitea.example:3000",
    )
    params.update(overrides)
    return AdapterDescriptor(**params)


# ---------------------------------------------------------------------------
# Fixed enums (§5.1/§5.2)
# ---------------------------------------------------------------------------


class FixedEnumTests(unittest.TestCase):
    """The P1 vocabularies are frozen — additions are contract changes."""

    def test_adapter_kind_members_fixed(self):
        self.assertEqual(
            {kind.value for kind in AdapterKind},
            {
                "source", "ci", "attestation_source", "oci_registry",
                "verification", "completion",
            },
        )

    def test_capability_members_fixed(self):
        self.assertEqual(
            {cap.value for cap in Capability},
            {
                "repository_lookup", "commit_list", "ci_run_list", "ci_dispatch",
                "oci_artifact_list", "oci_manifest_get", "oci_tag_resolve",
                "oci_referrers", "oci_referrers_fallback", "registry_presence",
                "evidence_source_collect", "repository_attestations",
                "native_vulnerability_observation", "native_accessory_observation",
                "provider_deep_links", "verification", "completion_detect",
                "completion_local", "completion_dispatch",
                "docker_schema2_manifest",
            },
        )

    def test_availability_members_fixed(self):
        self.assertEqual(
            {item.value for item in Availability},
            {"available", "missing", "disabled", "degraded"},
        )

    def test_adapter_status_members_fixed(self):
        self.assertEqual(
            {item.value for item in AdapterStatus},
            {
                "succeeded", "succeeded_with_warnings", "capability_missing",
                "failed_retryable", "failed_permanent",
            },
        )

    def test_snapshot_authority_members_fixed(self):
        self.assertEqual(
            {item.value for item in SnapshotAuthority},
            {"authoritative", "partial", "indeterminate"},
        )

    def test_verification_status_and_completion_mode_fixed(self):
        self.assertEqual(
            {item.value for item in VerificationStatus},
            {"verified", "rejected", "execution_error"},
        )
        self.assertEqual(
            {item.value for item in CompletionMode},
            {"detect-only", "generate-locally", "dispatch-to-provider"},
        )


# ---------------------------------------------------------------------------
# AdapterDescriptor (§5.1)
# ---------------------------------------------------------------------------


class AdapterDescriptorTests(unittest.TestCase):

    def test_valid_descriptor(self):
        descriptor = _descriptor()
        self.assertEqual(descriptor.adapter_id, "gitea.default")
        self.assertEqual(descriptor.implementation, "builtin.gitea.v1")
        self.assertTrue(descriptor.has_kind(AdapterKind.SOURCE))
        self.assertTrue(descriptor.has_capability(Capability.REPOSITORY_LOOKUP))
        self.assertFalse(descriptor.has_capability(Capability.CI_DISPATCH))

    def test_origin_is_normalised(self):
        self.assertEqual(
            _descriptor(origin="http://Gitea.Example:3000").origin,
            "http://gitea.example:3000",
        )

    def test_origin_none_allowed_for_non_network_adapter(self):
        descriptor = _descriptor(origin=None)
        self.assertIsNone(descriptor.origin)

    def test_bad_adapter_ids_rejected(self):
        for bad in ("", "Gitea.Default", "gitea default", "gitea:default",
                    "a" * 129, 123, None):
            with self.assertRaises(AdapterContractError):
                _descriptor(adapter_id=bad)

    def test_unknown_builtin_implementations_rejected(self):
        # A well-formed but unregistered selector fails closed — the set of
        # built-in implementations is explicit, never pattern-matched open.
        for bad in ("builtin.unknown.v999", "builtin.gitea.v2",
                    "builtin.", "gitea.v1", "Builtin.gitea.v1", 42, None):
            with self.assertRaises(AdapterContractError):
                _descriptor(implementation=bad)

    def test_builtin_implementation_selectors_accepted(self):
        self.assertEqual(
            set(BUILTIN_IMPLEMENTATIONS),
            {"builtin.gitea.v1", "builtin.harbor.v1",
             "builtin.oci-distribution.v1", "builtin.github.v1"},
        )
        for good in BUILTIN_IMPLEMENTATIONS:
            self.assertEqual(_descriptor(implementation=good).implementation, good)

    def test_empty_or_invalid_kinds_rejected(self):
        with self.assertRaises(AdapterContractError):
            _descriptor(kinds=frozenset())
        with self.assertRaises(AdapterContractError):
            _descriptor(kinds=frozenset({"source"}))  # raw string, not enum
        with self.assertRaises(AdapterContractError):
            _descriptor(kinds="source")

    def test_empty_or_invalid_capabilities_rejected(self):
        with self.assertRaises(AdapterContractError):
            _descriptor(capabilities=frozenset())
        with self.assertRaises(AdapterContractError):
            _descriptor(capabilities=frozenset({"repository_lookup"}))
        with self.assertRaises(AdapterContractError):
            _descriptor(capabilities="repository_lookup")

    def test_kinds_capabilities_coerced_to_frozenset(self):
        descriptor = _descriptor(
            kinds={AdapterKind.SOURCE},
            capabilities=[Capability.COMMIT_LIST],
        )
        self.assertIsInstance(descriptor.kinds, frozenset)
        self.assertIsInstance(descriptor.capabilities, frozenset)

    def test_bad_origins_rejected(self):
        for bad in ("", "gitea.example:3000", "ftp://gitea.example",
                    "http://user:pw@gitea.example:3000",
                    "http://gitea.example:3000/api", "http://gitea.example:3000/?x=1",
                    "http://gitea.example:3000#frag", "http://gitea.example:notaport",
                    "http://gitea.example:" + "\x00", 123):
            with self.assertRaises(AdapterContractError):
                exact_origin(bad)

    def test_exact_origin_valid_forms(self):
        self.assertEqual(exact_origin("http://gitea.example:3000"),
                         "http://gitea.example:3000")
        self.assertEqual(exact_origin("https://Harbor.Example"),
                         "https://harbor.example")
        # A trailing slash is tolerated and normalised away.
        self.assertEqual(exact_origin("http://gitea.example:3000/"),
                         "http://gitea.example:3000")
        # IPv6 literals keep their brackets so the origin stays re-parseable.
        self.assertEqual(exact_origin("http://[::1]:5080"), "http://[::1]:5080")
        self.assertEqual(exact_origin("http://[::1]"), "http://[::1]")

    def test_config_origin_ipv6_bracket_defect_pinned(self):
        # Compatibility characteristic: the config layer's origin builders
        # currently DROP IPv6 brackets (a known defect).  exact_origin is
        # the stricter, correct normaliser; IPv6-literal configured origins
        # therefore fail closed in the compat assembly until config is
        # fixed (P1-B review item), instead of binding malformed origins.
        from crl.config import _build_gitea_origin

        self.assertEqual(
            _build_gitea_origin("http://[::1]:5080"), "http://::1:5080",
        )
        self.assertNotEqual(
            exact_origin("http://[::1]:5080"),
            _build_gitea_origin("http://[::1]:5080"),
        )


# ---------------------------------------------------------------------------
# AdapterResult / AdapterProblem (§5.3)
# ---------------------------------------------------------------------------


class AdapterResultTests(unittest.TestCase):

    def test_success_result(self):
        result = AdapterResult.success(value=object())
        assert_adapter_result_invariants(self, result)
        self.assertIs(result.status, AdapterStatus.SUCCEEDED)

    def test_success_with_warnings_selects_warning_status(self):
        result = AdapterResult.success(value=object(), warnings=("partial page",))
        assert_adapter_result_invariants(self, result)
        self.assertIs(
            result.status, AdapterStatus.SUCCEEDED_WITH_WARNINGS,
            "a successful result carrying warnings must not report plain "
            "succeeded",
        )

    def test_succeeded_must_not_carry_warnings(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.SUCCEEDED, value=object(),
                warnings=("partial page",),
            )

    def test_success_requires_value(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(status=AdapterStatus.SUCCEEDED, value=None)

    def test_success_must_not_carry_problem_or_capability(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.SUCCEEDED, value=object(),
                problem=AdapterProblem("some_code", "message", False),
            )
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.SUCCEEDED, value=object(),
                capability=Capability.CI_RUN_LIST,
            )

    def test_succeeded_with_warnings_requires_warning(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(status=AdapterStatus.SUCCEEDED_WITH_WARNINGS, value=object())
        result = AdapterResult(
            status=AdapterStatus.SUCCEEDED_WITH_WARNINGS, value=object(),
            warnings=("partial page fetched",),
        )
        assert_adapter_result_invariants(self, result)

    def test_capability_missing_result(self):
        result = AdapterResult.capability_missing(
            Capability.CI_RUN_LIST, "endpoint_not_available",
            "workflow run list endpoint not available",
        )
        assert_adapter_result_invariants(self, result)
        self.assertEqual(result.capability, Capability.CI_RUN_LIST)
        self.assertEqual(result.problem.code, "endpoint_not_available")

    def test_capability_missing_codes_are_a_fixed_category(self):
        self.assertEqual(
            set(CAPABILITY_MISSING_CODES),
            {"endpoint_not_available", "capability_not_supported"},
        )

    def test_auth_parse_and_network_codes_cannot_be_capability_missing(self):
        for bad_code in ("http_401", "http_403", "parse_error",
                         "upstream_timeout", "network_error"):
            with self.assertRaises(AdapterContractError):
                AdapterResult.capability_missing(
                    Capability.CI_RUN_LIST, bad_code, "message",
                )
            with self.assertRaises(AdapterContractError):
                AdapterResult(
                    status=AdapterStatus.CAPABILITY_MISSING, value=None,
                    capability=Capability.CI_RUN_LIST,
                    problem=AdapterProblem(bad_code, "message", False),
                )

    def test_capability_missing_codes_cannot_be_plain_failures(self):
        for code in CAPABILITY_MISSING_CODES:
            with self.assertRaises(AdapterContractError):
                AdapterResult.retryable_failure(code, "message")
            with self.assertRaises(AdapterContractError):
                AdapterResult.permanent_failure(code, "message")
            with self.assertRaises(AdapterContractError):
                AdapterResult(
                    status=AdapterStatus.FAILED_PERMANENT, value=None,
                    problem=AdapterProblem(code, "message", False),
                )

    def test_capability_missing_requires_capability(self):
        problem = AdapterProblem("endpoint_not_available", "not available", False)
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.CAPABILITY_MISSING, value=None,
                problem=problem, capability=None,
            )
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.CAPABILITY_MISSING, value=object(),
                problem=problem, capability=Capability.CI_RUN_LIST,
            )
        # A retryable problem contradicts a missing capability.
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.CAPABILITY_MISSING, value=None,
                problem=AdapterProblem("endpoint_not_available", "msg", True),
                capability=Capability.CI_RUN_LIST,
            )

    def test_failure_results(self):
        retryable = AdapterResult.retryable_failure(
            "upstream_timeout", "upstream unavailable",
        )
        assert_adapter_result_invariants(self, retryable)
        self.assertIs(retryable.status, AdapterStatus.FAILED_RETRYABLE)

        permanent = AdapterResult.permanent_failure(
            "target_not_found", "unknown target",
        )
        assert_adapter_result_invariants(self, permanent)
        self.assertIs(permanent.status, AdapterStatus.FAILED_PERMANENT)

    def test_failure_retryable_flag_must_agree_with_status(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.FAILED_RETRYABLE, value=None,
                problem=AdapterProblem("upstream_timeout", "msg", False),
            )
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.FAILED_PERMANENT, value=None,
                problem=AdapterProblem("target_not_found", "msg", True),
            )
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.FAILED_PERMANENT, value=None,
                problem=AdapterProblem("target_not_found", "msg", False),
                capability=Capability.COMMIT_LIST,
            )

    def test_failures_must_not_carry_value(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(
                status=AdapterStatus.FAILED_PERMANENT, value=object(),
                problem=AdapterProblem("target_not_found", "msg", False),
            )

    def test_warnings_coerced_and_validated(self):
        result = AdapterResult.success(value=object(), warnings=["w1"])
        self.assertEqual(result.warnings, ("w1",))
        self.assertIsInstance(result.warnings, tuple)
        with self.assertRaises(AdapterContractError):
            AdapterResult.success(value=object(), warnings=(42,))
        with self.assertRaises(AdapterContractError):
            AdapterResult.success(value=object(), warnings=("bad\x1b[31m",))

    def test_status_must_be_enum_member(self):
        with self.assertRaises(AdapterContractError):
            AdapterResult(status="succeeded", value=object())


class AdapterProblemTests(unittest.TestCase):

    def test_valid_problem(self):
        problem = AdapterProblem("upstream_timeout", "request timed out", True)
        self.assertEqual(problem.code, "upstream_timeout")
        self.assertTrue(problem.retryable)

    def test_code_must_be_stable_token(self):
        for bad in ("", "Upstream Timeout", "upstream-timeout", "1upstream",
                    "a" * 200, 5):
            with self.assertRaises(AdapterContractError):
                AdapterProblem(bad, "message", False)

    def test_safe_message_constraints(self):
        for bad in ("", "msg\nwith newline", "msg\x00null", "x" * 600):
            with self.assertRaises(AdapterContractError):
                AdapterProblem("some_code", bad, False)

    def test_retryable_must_be_real_bool(self):
        with self.assertRaises(AdapterContractError):
            AdapterProblem("some_code", "message", 1)
        with self.assertRaises(AdapterContractError):
            AdapterProblem("some_code", "message", "true")


class SafeMessageLeakCanaryTests(unittest.TestCase):
    """Known credential/header/body/path shapes fail closed (audit P1-5)."""

    LEAKY = (
        "Authorization: Bearer super-secret",
        "authorization: Basic dXNlcjpwYXNz",
        "Bearer afd8329f13aa8321b3",
        "Cookie: session=abcdef0123456789",
        "set-cookie: sid=...",
        "fetched from http://user:secretpw@gitea.example:3000/api",
        "failed while reading /Users/alice/config.json",
        "wrote /tmp/build-1234/out.json",
        "C:\\Users\\alice\\secrets.txt",
        # Raw response bodies with credential fields.
        'upstream response body: {"access_token":"abc123"}',
        'partial body: {"total_count": 3, "token": "xyz"}',
        'error body: {"password": "hunter2"}',
        'body: {"api_key":"AKIA1234567890"}',
        # URLs carrying credential-like query parameters.
        "request failed at https://internal.example/private?token=abc123",
        "see https://ci.example/log?access_token=eyJhbGciOi &page=2",
        "retrying https://api.example/v1?signature=deadbeef&x=1",
    )

    CLEAN = (
        "upstream request timed out",
        "workflow run list endpoint not available with current token scope",
        "artifact digest does not match the manifest",
        "page limit reached; snapshot is partial",
        "token scope insufficient for the requested endpoint",
        "upstream returned an unexpected JSON shape",
    )

    def test_problem_safe_message_rejects_leaks(self):
        for message in self.LEAKY:
            with self.assertRaises(AdapterContractError, msg=message):
                AdapterProblem("some_code", message, False)

    def test_problem_safe_message_accepts_clean_messages(self):
        for message in self.CLEAN:
            AdapterProblem("some_code", message, False)

    def test_dq_safe_message_rejects_leaks(self):
        for message in self.LEAKY:
            with self.assertRaises(AdapterContractError, msg=message):
                DataQualityCandidate(
                    resource_kind="commit", external_ref=None,
                    issue_code="invalid_commit", safe_message=message,
                )

    def test_warnings_reject_leaks(self):
        for message in self.LEAKY:
            with self.assertRaises(AdapterContractError, msg=message):
                AdapterResult.success(value=object(), warnings=(message,))


# ---------------------------------------------------------------------------
# Canonical candidates and batches (§5.5)
# ---------------------------------------------------------------------------


class SmallCandidateTests(unittest.TestCase):

    def test_application_ref_valid(self):
        app = ApplicationRef(slug="app-one", display_name="App One")
        self.assertEqual(app.slug, "app-one")
        o2 = ApplicationRef(
            slug="harbor.crl:5080/team/app", display_name="O2")
        self.assertEqual(o2.slug, "harbor.crl:5080/team/app")
        for bad_slug in (
                "", "app\\one", "harbor.crl:5080/team/../app",
                "[:::]:5080/a", "x" * 600):
            with self.assertRaises(AdapterContractError):
                ApplicationRef(slug=bad_slug, display_name="App")

    def test_collection_stats(self):
        self.assertEqual(CollectionStats(pages_fetched=0, records_seen=0).pages_fetched, 0)
        for bad in (-1, True, "3", 1.5):
            with self.assertRaises(AdapterContractError):
                CollectionStats(pages_fetched=bad, records_seen=0)
            with self.assertRaises(AdapterContractError):
                CollectionStats(pages_fetched=0, records_seen=bad)

    def test_external_link_candidate_round_trip(self):
        link = ExternalLinkCandidate(
            subject_kind="repository", subject_id="gitea:admin/service-a",
            rel="provider-ui", href="http://gitea.example:3000/admin/service-a",
            origin="http://gitea.example:3000",
        )
        self.assertEqual(link.origin, "http://gitea.example:3000")

    def test_external_link_origin_must_match_href(self):
        with self.assertRaises(AdapterContractError):
            ExternalLinkCandidate(
                subject_kind="repository", subject_id="x", rel="provider-ui",
                href="http://evil.example:3000/admin/service-a",
                origin="http://gitea.example:3000",
            )

    def test_external_link_ipv6_origin(self):
        link = ExternalLinkCandidate(
            subject_kind="repository", subject_id="x", rel="provider-ui",
            href="http://[::1]:3000/admin/service-a",
            origin="http://[::1]:3000",
        )
        self.assertEqual(link.origin, "http://[::1]:3000")

    def test_external_link_userinfo_and_scheme_rejected(self):
        with self.assertRaises(AdapterContractError):
            ExternalLinkCandidate(
                subject_kind="repository", subject_id="x", rel="provider-ui",
                href="http://user:pw@gitea.example:3000/admin/service-a",
                origin="http://gitea.example:3000",
            )
        with self.assertRaises(AdapterContractError):
            ExternalLinkCandidate(
                subject_kind="repository", subject_id="x", rel="provider-ui",
                href="javascript:gitea.example", origin="http://gitea.example",
            )

    def test_external_link_kinds_are_tokens(self):
        for bad_kind in ("Repository", "", "two words", "ns/kind"):
            with self.assertRaises(AdapterContractError):
                ExternalLinkCandidate(
                    subject_kind=bad_kind, subject_id="x", rel="provider-ui",
                    href="http://gitea.example:3000/a", origin="http://gitea.example:3000",
                )

    def test_data_quality_candidate(self):
        candidate = DataQualityCandidate(
            resource_kind="commit", external_ref=None,
            issue_code="invalid_commit", safe_message="commit parse error",
        )
        self.assertIsNone(candidate.external_ref)
        with self.assertRaises(AdapterContractError):
            DataQualityCandidate(
                resource_kind="commit", external_ref=None,
                issue_code="InvalidCommit", safe_message="m",
            )
        with self.assertRaises(AdapterContractError):
            DataQualityCandidate(
                resource_kind="commit", external_ref=None,
                issue_code="invalid_commit", safe_message="m\nl",
            )


class SourceCollectionTests(unittest.TestCase):

    def _collection(self, **overrides):
        params = dict(
            target_key="gitea:admin/service-a",
            adapter_id="gitea.default",
            application=APP,
            repository=make_repository(),
            revisions=(make_revision(), make_revision(sha="b" * 40)),
            links=(),
            quality=(),
            authority=SnapshotAuthority.AUTHORITATIVE,
            stats=STATS,
        )
        params.update(overrides)
        return SourceCollection(**params)

    def test_valid_collection(self):
        collection = self._collection()
        self.assertEqual(len(collection.revisions), 2)
        self.assertIs(collection.authority, SnapshotAuthority.AUTHORITATIVE)

    def test_revisions_list_coerced_to_tuple(self):
        collection = self._collection(revisions=[make_revision()])
        self.assertIsInstance(collection.revisions, tuple)

    def test_cross_repository_revision_rejected(self):
        with self.assertRaises(AdapterContractError):
            self._collection(revisions=(make_revision(repo_id="other-repo"),))

    def test_duplicate_revision_identity_rejected(self):
        with self.assertRaises(AdapterContractError):
            self._collection(revisions=(
                make_revision(rev_id="rev-1"),
                make_revision(rev_id="rev-1", sha="b" * 40),
            ))
        with self.assertRaises(AdapterContractError):
            self._collection(revisions=(
                make_revision(rev_id="rev-1"),
                make_revision(rev_id="rev-2"),  # same default sha
            ))

    def test_repository_core_identity_validated(self):
        from crl.models import Repository

        for bad_uri in ("not a uri", "ftp://gitea.example/x",
                        "http://user:pw@gitea.example:3000/admin/service-a.git",
                        "http://gitea.example:3000/admin?a=1",
                        "http://gitea.example:notaport/admin/service-a.git",
                        "http://gitea.example:99999/admin/service-a.git", ""):
            with self.assertRaises(AdapterContractError, msg=bad_uri):
                self._collection(repository=Repository(
                    id="repo-1", application_id="app-1",
                    canonical_uri=bad_uri, provider="gitea",
                ))
        with self.assertRaises(AdapterContractError):
            self._collection(repository=Repository(
                id="", application_id="app-1",
                canonical_uri="https://gitea.example:3000/admin/service-a.git",
                provider="gitea",
            ))

    def test_repository_provider_namespace_validated(self):
        from crl.models import Repository

        for bad_provider in ("", "Gitea", "git ea", "a" * 80, 5):
            with self.assertRaises(AdapterContractError, msg=str(bad_provider)):
                self._collection(repository=Repository(
                    id="repo-1", application_id="app-1",
                    canonical_uri="https://gitea.example:3000/admin/service-a.git",
                    provider=bad_provider,
                ))

    def test_revision_commit_sha_validated(self):
        from crl.models import SourceRevision

        for bad_sha in ("a" * 39, "a" * 41, "A" * 40, "z" * 40, "short"):
            with self.assertRaises(AdapterContractError, msg=bad_sha):
                self._collection(revisions=(SourceRevision(
                    id="rev-x", repository_id="repo-1", commit_sha=bad_sha,
                ),))

    def test_identifiers_and_types_validated(self):
        with self.assertRaises(AdapterContractError):
            self._collection(target_key="not a target")
        with self.assertRaises(AdapterContractError):
            self._collection(adapter_id="Bad ID")
        with self.assertRaises(AdapterContractError):
            self._collection(authority="authoritative")
        with self.assertRaises(AdapterContractError):
            self._collection(stats=CollectionStats)
        with self.assertRaises(AdapterContractError):
            self._collection(revisions=("revision",))


class CICollectionTests(unittest.TestCase):

    def _collection(self, **overrides):
        params = dict(
            target_key="gitea:admin/service-a",
            adapter_id="gitea.default",
            build_runs=(make_build_run(),),
            links=(),
            quality=(),
            authority=SnapshotAuthority.AUTHORITATIVE,
            stats=STATS,
        )
        params.update(overrides)
        return CICollection(**params)

    def test_valid_collection(self):
        self.assertEqual(len(self._collection().build_runs), 1)

    def test_duplicate_run_identity_rejected(self):
        with self.assertRaises(AdapterContractError):
            self._collection(build_runs=(
                make_build_run(run_id="r-1", external_run_id="101"),
                make_build_run(run_id="r-2", external_run_id="101"),
            ))

    def test_same_external_run_different_attempt_allowed(self):
        collection = self._collection(build_runs=(
            make_build_run(run_id="r-1", external_run_id="101", attempt=1),
            make_build_run(run_id="r-2", external_run_id="101", attempt=2),
        ))
        self.assertEqual(len(collection.build_runs), 2)

    def test_build_run_core_identity_validated(self):
        from crl.models import BuildRun

        def run(**kw):
            params = dict(
                id="r-x", repository_id="repo-1", revision_id=None,
                provider="gitea", external_run_id="9", attempt=1,
                status="completed",
            )
            params.update(kw)
            return BuildRun(**params)

        for bad in (dict(id=""), dict(attempt=0), dict(attempt=-1),
                    dict(attempt=True), dict(external_run_id=""),
                    dict(status=""), dict(head_sha="a" * 39)):
            with self.assertRaises(AdapterContractError, msg=str(bad)):
                self._collection(build_runs=(run(**bad),))

    def test_runs_across_repositories_rejected(self):
        with self.assertRaises(AdapterContractError):
            self._collection(build_runs=(
                make_build_run(run_id="r-1", repo_id="repo-1"),
                make_build_run(run_id="r-2", repo_id="repo-2"),
            ))


class SourceImportBatchTests(unittest.TestCase):

    def _source(self, target_key="gitea:admin/service-a"):
        return SourceCollection(
            target_key=target_key,
            adapter_id="gitea.default",
            application=APP,
            repository=make_repository(),
            revisions=(make_revision(),),
            links=(),
            quality=(),
            authority=SnapshotAuthority.AUTHORITATIVE,
            stats=STATS,
        )

    def _ci(self, target_key="gitea:admin/service-a",
            adapter_id="gitea.default", build_runs=None):
        return CICollection(
            target_key=target_key,
            adapter_id=adapter_id,
            build_runs=build_runs if build_runs is not None else (),
            links=(),
            quality=(),
            authority=SnapshotAuthority.AUTHORITATIVE,
            stats=STATS,
        )

    def test_ci_none_records_availability(self):
        for availability in (
            Availability.MISSING, Availability.DISABLED, Availability.DEGRADED,
        ):
            batch = SourceImportBatch(
                source=self._source(), ci=None, ci_availability=availability,
            )
            self.assertIsNone(batch.ci)
            self.assertIs(batch.ci_availability, availability)

    def test_ci_none_with_available_rejected(self):
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(
                source=self._source(), ci=None,
                ci_availability=Availability.AVAILABLE,
            )

    def test_ci_present_requires_available(self):
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(
                source=self._source(), ci=self._ci(),
                ci_availability=Availability.MISSING,
            )

    def test_ci_target_key_must_match(self):
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(
                source=self._source(), ci=self._ci(target_key="gitea:admin/x"),
            )

    def test_ci_adapter_must_match_source_adapter(self):
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(
                source=self._source(),
                ci=self._ci(adapter_id="other.default"),
            )

    def test_ci_runs_must_belong_to_source_repository(self):
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(
                source=self._source(),
                ci=self._ci(build_runs=(
                    make_build_run(repo_id="repo-other"),
                )),
            )

    def test_ci_run_revision_relations_must_resolve_in_batch(self):
        revision = make_revision()  # repo-1, sha a*40, id rev-aaaaaaaa
        source = SourceCollection(
            target_key="gitea:admin/service-a",
            adapter_id="gitea.default",
            application=APP,
            repository=make_repository(),
            revisions=(revision,),
            links=(), quality=(),
            authority=SnapshotAuthority.AUTHORITATIVE,
            stats=STATS,
        )
        # A run referencing a batch revision by id and sha is accepted.
        SourceImportBatch(source=source, ci=self._ci(build_runs=(
            make_build_run(run_id="r-1", revision_id=revision.id,
                           head_sha=revision.commit_sha),
        )))
        # A dangling revision_id fails the whole batch.
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(source=source, ci=self._ci(build_runs=(
                make_build_run(run_id="r-2", revision_id="missing-rev"),
            )))
        # A head_sha not present in the batch revisions fails too — the
        # adapter must isolate unresolvable runs as DQ candidates instead.
        with self.assertRaises(AdapterContractError):
            SourceImportBatch(source=source, ci=self._ci(build_runs=(
                make_build_run(run_id="r-3", head_sha="c" * 40),
            )))


class RegistryImportBatchTests(unittest.TestCase):

    URI = "oci://harbor.example:5080/proj/service-a"

    def _batch(self, **overrides):
        params = dict(
            target_key="harbor:proj/service-a",
            adapter_id="harbor.default",
            application=APP,
            repository_uri=self.URI,
            artifacts=(make_artifact(repository_uri=self.URI),),
            tags=(),
            links=(),
            quality=(),
            authority=SnapshotAuthority.AUTHORITATIVE,
            stats=STATS,
        )
        params.update(overrides)
        return RegistryImportBatch(**params)

    def test_valid_batch(self):
        batch = self._batch()
        self.assertEqual(len(batch.artifacts), 1)
        self.assertTrue(batch.repository_uri.startswith("oci://"))

    def test_repository_uri_must_be_canonical_oci(self):
        for bad in ("", "https://harbor.example/proj/service-a",
                    "oci://harbor.example:5080/proj/service-a?x=1",
                    "oci://user@harbor.example:5080/proj/service-a",
                    "oci://harbor.example:5080",
                    "oci://harbor.example:notaport/proj/service-a",
                    "oci://harbor.example:99999/proj/service-a"):
            with self.assertRaises(AdapterContractError):
                self._batch(repository_uri=bad)

    def test_artifact_from_other_repository_rejected(self):
        with self.assertRaises(AdapterContractError):
            self._batch(artifacts=(
                make_artifact(repository_uri="oci://harbor.example:5080/proj/other"),
            ))

    def test_duplicate_artifact_identity_rejected(self):
        with self.assertRaises(AdapterContractError):
            self._batch(artifacts=(
                make_artifact(artifact_id="a-1"),
                make_artifact(artifact_id="a-2"),
            ))

    def test_artifact_core_identity_validated(self):
        from crl.models import Artifact

        def artifact(**kw):
            params = dict(
                id="a-x", repository_uri=self.URI,
                digest_algorithm="sha256", digest_hex="a" * 64,
                artifact_kind="image",
            )
            params.update(kw)
            return Artifact(**params)

        for bad in (dict(id=""), dict(digest_hex="a" * 63),
                    dict(digest_hex="A" * 64),
                    dict(digest_algorithm="sha512"),
                    dict(artifact_kind="Not A Kind"),
                    dict(size_bytes=-1)):
            with self.assertRaises(AdapterContractError, msg=str(bad)):
                self._batch(artifacts=(artifact(**bad),))

    def test_tag_must_reference_batch_artifact_and_repository(self):
        from crl.models import ArtifactTag

        with self.assertRaises(AdapterContractError):
            self._batch(tags=(ArtifactTag(
                artifact_id="missing-artifact", repository_uri=self.URI,
                tag="latest", observed_at="2026-01-01T00:00:00Z",
            ),))
        with self.assertRaises(AdapterContractError):
            self._batch(tags=(ArtifactTag(
                artifact_id="art-1",
                repository_uri="oci://harbor.example:5080/proj/other",
                tag="latest", observed_at="2026-01-01T00:00:00Z",
            ),))
        with self.assertRaises(AdapterContractError):
            self._batch(tags=(ArtifactTag(
                artifact_id="art-1", repository_uri=self.URI,
                tag="", observed_at="2026-01-01T00:00:00Z",
            ),))


class ProviderObservationBatchTests(unittest.TestCase):

    def _vuln(self, artifact_id: str = "art-1", **kw):
        from crl.models import VulnerabilityObservation

        params = dict(
            artifact_id=artifact_id, scan_status="success", severity="High",
            total=3, fixable=1, critical=0, high=3, medium=0, low=0,
            report_id=None, start_time=None, end_time=None,
        )
        params.update(kw)
        return VulnerabilityObservation(**params)

    def _accessory(self, digest: str = "sha256:" + "b" * 64,
                   parent: str = "art-1"):
        from crl.models import AccessoryObservation

        return AccessoryObservation(
            parent_artifact_id=parent, accessory_digest=digest,
            accessory_type="signature", size=128,
            observed_at="2026-01-01T00:00:00Z",
        )

    _REPO_URI = "oci://harbor.example:5080/proj/service-a"

    def test_valid_observation_batch(self):
        batch = ProviderObservationBatch(
            target_key="harbor:proj/service-a", adapter_id="harbor.default",
            repository_uri=self._REPO_URI,
            vulnerabilities=(self._vuln(),),
            accessories=(self._accessory(),),
            authority=SnapshotAuthority.AUTHORITATIVE,
        )
        self.assertEqual(len(batch.vulnerabilities), 1)

    def test_duplicate_vulnerability_per_artifact_rejected(self):
        with self.assertRaises(AdapterContractError):
            ProviderObservationBatch(
                target_key="t", adapter_id="harbor.default",
                repository_uri=self._REPO_URI,
                vulnerabilities=(self._vuln(), self._vuln()),
                accessories=(),
                authority=SnapshotAuthority.PARTIAL,
            )

    def test_duplicate_accessory_identity_rejected(self):
        with self.assertRaises(AdapterContractError):
            ProviderObservationBatch(
                target_key="t", adapter_id="harbor.default",
                repository_uri=self._REPO_URI,
                vulnerabilities=(),
                accessories=(self._accessory(), self._accessory()),
                authority=SnapshotAuthority.PARTIAL,
            )

    def test_observation_core_identity_validated(self):
        from crl.models import AccessoryObservation, VulnerabilityObservation

        bad_vuln = VulnerabilityObservation(
            artifact_id="", scan_status=None, severity=None,
            total=-1, fixable=0, critical=0, high=0, medium=0, low=0,
            report_id=None, start_time=None, end_time=None,
        )
        with self.assertRaises(AdapterContractError):
            ProviderObservationBatch(
                target_key="t", adapter_id="harbor.default",
                repository_uri=self._REPO_URI,
                vulnerabilities=(bad_vuln,), accessories=(),
                authority=SnapshotAuthority.PARTIAL,
            )
        bad_accessory = AccessoryObservation(
            parent_artifact_id="art-1", accessory_digest="b" * 64,
            accessory_type="signature", size=None, observed_at=None,
        )
        with self.assertRaises(AdapterContractError):
            ProviderObservationBatch(
                target_key="t", adapter_id="harbor.default",
                repository_uri=self._REPO_URI,
                vulnerabilities=(), accessories=(bad_accessory,),
                authority=SnapshotAuthority.PARTIAL,
            )


# ---------------------------------------------------------------------------
# Registry (§7.1)
# ---------------------------------------------------------------------------


class BoundTargetTests(unittest.TestCase):

    def _target(self, **overrides):
        params = dict(
            target_key="gitea:admin/service-a",
            adapter_id="gitea.default",
            application=APP,
            opaque_locator="admin/service-a",
        )
        params.update(overrides)
        return BoundTarget(**params)

    def test_valid_target(self):
        target = self._target()
        self.assertEqual(target.opaque_locator, "admin/service-a")

    def test_bad_target_key_rejected(self):
        for bad in ("", "spaces in key", "x" * 300, 5):
            with self.assertRaises((AdapterRegistryError, AdapterContractError)):
                self._target(target_key=bad)

    def test_bad_locator_rejected(self):
        with self.assertRaises(AdapterRegistryError):
            self._target(opaque_locator="")
        with self.assertRaises(AdapterRegistryError):
            self._target(opaque_locator="a" * 600)
        with self.assertRaises(AdapterRegistryError):
            self._target(opaque_locator="ad\x00min")
        with self.assertRaises(AdapterRegistryError):
            self._target(application="app-one")


class AdapterRegistryTests(unittest.TestCase):

    def _registry_with_gitea(self, implementation=None):
        registry = AdapterRegistry()
        descriptor = _descriptor()
        registry.register_adapter(
            descriptor, implementation,
            expected_origin="http://gitea.example:3000",
        )
        return registry, descriptor

    def test_register_and_lookup(self):
        registry, descriptor = self._registry_with_gitea()
        target = BoundTarget(
            target_key="gitea:admin/service-a",
            adapter_id="gitea.default", application=APP,
            opaque_locator="admin/service-a",
        )
        registry.register_target(target)
        self.assertEqual(registry.adapter_ids, ("gitea.default",))
        self.assertEqual(registry.target_keys, ("gitea:admin/service-a",))
        self.assertIs(registry.descriptor_for("gitea.default"), descriptor)
        self.assertIs(registry.target_for("gitea:admin/service-a"), target)
        self.assertEqual(
            registry.targets_for_adapter("gitea.default"), (target,),
        )

    def test_duplicate_adapter_id_rejected(self):
        registry, _ = self._registry_with_gitea()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(), expected_origin="http://gitea.example:3000",
            )

    def test_duplicate_target_key_rejected(self):
        registry, _ = self._registry_with_gitea()
        target = BoundTarget(
            target_key="gitea:admin/service-a", adapter_id="gitea.default",
            application=APP, opaque_locator="admin/service-a",
        )
        registry.register_target(target)
        with self.assertRaises(AdapterRegistryError):
            registry.register_target(BoundTarget(
                target_key="gitea:admin/service-a", adapter_id="gitea.default",
                application=ApplicationRef(slug="other", display_name="Other"),
                opaque_locator="admin/service-a",
            ))

    def test_target_for_unknown_adapter_rejected(self):
        registry, _ = self._registry_with_gitea()
        with self.assertRaises(AdapterRegistryError):
            registry.register_target(BoundTarget(
                target_key="x:unknown/impl", adapter_id="not.registered",
                application=APP, opaque_locator="a/b",
            ))

    def test_network_adapter_requires_expected_origin(self):
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(_descriptor())

    def test_origin_mismatch_rejected(self):
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(), expected_origin="http://other.example:3000",
            )

    def test_origin_match_accepted(self):
        registry = AdapterRegistry()
        registry.register_adapter(
            _descriptor(), expected_origin="http://Gitea.Example:3000",
        )
        self.assertEqual(registry.adapter_ids, ("gitea.default",))

    def test_non_network_adapter_rejects_expected_origin(self):
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(origin=None),
                expected_origin="http://gitea.example:3000",
            )

    def test_implementation_class_rejected(self):
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(), implementation=FakeSourceAdapter,
                expected_origin="http://gitea.example:3000",
            )

    def test_implementation_without_descriptor_rejected(self):
        from types import SimpleNamespace

        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(), implementation=object(),
                expected_origin="http://gitea.example:3000",
            )
        # An equal descriptor alone is not enough — the implementation
        # must also provide the methods its kinds require.
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(),
                implementation=SimpleNamespace(descriptor=_descriptor()),
                expected_origin="http://gitea.example:3000",
            )

    def test_implementation_missing_kind_methods_rejected(self):
        class SourceOnlyFake:
            def __init__(self, descriptor):
                self.descriptor = descriptor

            def collect_repository(self, target_key: str):
                return None

        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError) as ctx:
            registry.register_adapter(
                _descriptor(),  # kinds = {SOURCE, CI}
                implementation=SourceOnlyFake(_descriptor()),
                expected_origin="http://gitea.example:3000",
            )
        self.assertIn("collect_runs", str(ctx.exception))

    def test_implementation_missing_capability_methods_rejected(self):
        class NoPresenceFake:
            def __init__(self, descriptor):
                self.descriptor = descriptor

            def collect_artifacts(self, target_key: str):
                return None

        descriptor = _descriptor(
            adapter_id="harbor.default",
            implementation="builtin.harbor.v1",
            kinds=frozenset({AdapterKind.OCI_REGISTRY}),
            capabilities=frozenset({
                Capability.OCI_ARTIFACT_LIST, Capability.REGISTRY_PRESENCE,
            }),
        )
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError) as ctx:
            registry.register_adapter(
                descriptor,
                implementation=NoPresenceFake(descriptor),
                expected_origin="http://gitea.example:3000",
            )
        self.assertIn("check_presence", str(ctx.exception))

    def test_oci_manifest_get_requires_fetch_object(self):
        # P1-D: OCI_MANIFEST_GET now requires the public fetch_object method
        # so the engine can fetch evidence objects without reading private
        # transport.
        class NoFetchFake:
            def __init__(self, descriptor):
                self.descriptor = descriptor

            def discover(self, subject):
                return None

            def check_presence(self, subject):
                return None

        descriptor = _descriptor(
            adapter_id="oci.default",
            implementation="builtin.oci-distribution.v1",
            kinds=frozenset({AdapterKind.ATTESTATION_SOURCE}),
            capabilities=frozenset({
                Capability.OCI_MANIFEST_GET, Capability.OCI_REFERRERS,
                Capability.REGISTRY_PRESENCE,
            }),
            origin="http://harbor.example:5080",
        )
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError) as ctx:
            registry.register_adapter(
                descriptor,
                implementation=NoFetchFake(descriptor),
                expected_origin="http://harbor.example:5080",
            )
        self.assertIn("fetch_object", str(ctx.exception))

    def test_implementation_with_foreign_descriptor_rejected(self):
        registry = AdapterRegistry()
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(),
                implementation=FakeSourceAdapter(
                    _descriptor(adapter_id="other.default"),
                ),
                expected_origin="http://gitea.example:3000",
            )

    def test_frozen_registry_rejects_registration(self):
        registry, _ = self._registry_with_gitea()
        registry.freeze()
        self.assertTrue(registry.frozen)
        with self.assertRaises(AdapterRegistryError):
            registry.register_adapter(
                _descriptor(adapter_id="other.default"),
                expected_origin="http://gitea.example:3000",
            )
        with self.assertRaises(AdapterRegistryError):
            registry.register_target(BoundTarget(
                target_key="gitea:admin/service-a",
                adapter_id="gitea.default", application=APP,
                opaque_locator="admin/service-a",
            ))

    def test_unknown_lookups_fail_closed(self):
        registry, _ = self._registry_with_gitea()
        with self.assertRaises(AdapterRegistryError):
            registry.target_for("gitea:admin/nope")
        with self.assertRaises(AdapterRegistryError):
            registry.descriptor_for("nope.default")
        with self.assertRaises(AdapterRegistryError):
            registry.implementation_for("gitea:admin/nope")
        with self.assertRaises(AdapterRegistryError):
            registry.targets_for_adapter("nope.default")

    def test_implementation_resolution_fails_closed_when_unbound(self):
        registry, _ = self._registry_with_gitea()
        registry.register_target(BoundTarget(
            target_key="gitea:admin/service-a", adapter_id="gitea.default",
            application=APP, opaque_locator="admin/service-a",
        ))
        with self.assertRaises(AdapterRegistryError):
            registry.implementation_for("gitea:admin/service-a")

    def test_implementation_resolution_returns_bound_instance(self):
        descriptor = _descriptor()
        fake = FakeSourceAdapter(descriptor)
        registry = AdapterRegistry()
        registry.register_adapter(
            descriptor, fake, expected_origin="http://gitea.example:3000",
        )
        registry.register_target(BoundTarget(
            target_key="gitea:admin/service-a", adapter_id="gitea.default",
            application=APP, opaque_locator="admin/service-a",
        ))
        self.assertIs(
            registry.implementation_for("gitea:admin/service-a"), fake,
        )


# ---------------------------------------------------------------------------
# Compatibility configuration assembly (§7.1)
# ---------------------------------------------------------------------------


class CompatAssemblyTests(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_minimal_config_binds_gitea_and_harbor(self):
        config = load_config_with(MINIMAL_CONFIG_DATA, self.tmp)
        registry = build_compat_registry(config)

        self.assertTrue(registry.frozen)
        self.assertEqual(
            set(registry.adapter_ids), {GITEA_ADAPTER_ID, HARBOR_ADAPTER_ID},
        )
        self.assertEqual(
            set(registry.target_keys),
            {
                "gitea:admin/service-a", "gitea:admin/service-b",
                "harbor:proj/service-a",
            },
        )

        gitea = registry.descriptor_for(GITEA_ADAPTER_ID)
        self.assertEqual(gitea.origin, config.gitea_origin)
        self.assertEqual(gitea.implementation, "builtin.gitea.v1")
        self.assertEqual(
            gitea.kinds, {AdapterKind.SOURCE, AdapterKind.CI},
        )
        self.assertIn(Capability.REPOSITORY_LOOKUP, gitea.capabilities)
        self.assertIn(Capability.CI_RUN_LIST, gitea.capabilities)
        self.assertIn(Capability.PROVIDER_DEEP_LINKS, gitea.capabilities)
        # Gitea dispatch is disabled in the minimal config.
        self.assertNotIn(Capability.COMPLETION_DISPATCH, gitea.capabilities)

        harbor = registry.descriptor_for(HARBOR_ADAPTER_ID)
        self.assertEqual(harbor.origin, config.harbor_origin)
        self.assertIn(Capability.OCI_ARTIFACT_LIST, harbor.capabilities)
        self.assertIn(Capability.NATIVE_VULNERABILITY_OBSERVATION, harbor.capabilities)
        self.assertIn(Capability.NATIVE_ACCESSORY_OBSERVATION, harbor.capabilities)

        target = registry.target_for("gitea:admin/service-a")
        self.assertEqual(target.adapter_id, GITEA_ADAPTER_ID)
        self.assertEqual(target.application.slug, "app-one")
        self.assertEqual(target.opaque_locator, "admin/service-a")

        harbor_target = registry.target_for("harbor:proj/service-a")
        self.assertEqual(harbor_target.adapter_id, HARBOR_ADAPTER_ID)
        self.assertEqual(harbor_target.opaque_locator, "proj/service-a")

        # No evidence template → no OCI distribution binding, no extra targets.
        self.assertNotIn(OCI_ADAPTER_ID, registry.adapter_ids)
        self.assertEqual(
            registry.targets_for_adapter(HARBOR_ADAPTER_ID)[0].target_key,
            "harbor:proj/service-a",
        )

    def test_dispatch_capability_gated_by_config(self):
        config = load_config_with(MINIMAL_CONFIG_DATA, self.tmp)
        config.ops_gitea_dispatch_enabled = True
        registry = build_compat_registry(config)
        self.assertIn(
            Capability.COMPLETION_DISPATCH,
            registry.descriptor_for(GITEA_ADAPTER_ID).capabilities,
        )

    def test_oci_adapter_bound_only_with_evidence_template(self):
        config = load_config_with(
            minimal_config_with_evidence(MINIMAL_CONFIG_DATA), self.tmp,
        )
        registry = build_compat_registry(config)
        oci = registry.descriptor_for(OCI_ADAPTER_ID)
        self.assertEqual(oci.origin, config.harbor_origin)
        # P1-C: the OCI Distribution (Core) adapter is an ATTESTATION_SOURCE
        # only — it carries Manifest/Referrers/Presence but never lists
        # artifacts (that is the Harbor observation extension's OCI_REGISTRY
        # job).
        self.assertEqual(
            oci.kinds, {AdapterKind.ATTESTATION_SOURCE},
        )
        self.assertIn(Capability.OCI_MANIFEST_GET, oci.capabilities)
        self.assertIn(Capability.OCI_REFERRERS, oci.capabilities)
        self.assertIn(Capability.OCI_REFERRERS_FALLBACK, oci.capabilities)
        self.assertIn(Capability.REGISTRY_PRESENCE, oci.capabilities)
        # The OCI binding carries no static targets — evidence targets are
        # enumerated by the P1-D EvidenceTargetSource, not the config.
        self.assertEqual(registry.targets_for_adapter(OCI_ADAPTER_ID), ())

    def test_ipv6_config_origin_fails_closed(self):
        # The config layer currently produces bracket-less IPv6 origins
        # (pinned defect); the assembly refuses to bind such an origin
        # instead of registering a malformed one.
        data = dict(MINIMAL_CONFIG_DATA)
        data["gitea_base_url"] = "http://[::1]:3000"
        data["harbor_base_url"] = "http://[::1]:5080"
        config = load_config_with(data, self.tmp)
        self.assertEqual(config.gitea_origin, "http://::1:3000")
        with self.assertRaises((AdapterContractError, AdapterRegistryError)):
            build_compat_registry(config)

    def test_compat_registry_is_not_production_runnable(self):
        """P1-A binds descriptors only — every target fails closed."""
        config = load_config_with(MINIMAL_CONFIG_DATA, self.tmp)
        registry = build_compat_registry(config)
        for target_key in registry.target_keys:
            with self.assertRaises(AdapterRegistryError):
                registry.implementation_for(target_key)


class GitHubAdapterContractInvariantTests(unittest.TestCase):
    """P2-D: a GitHub-shaped batch satisfies the shared Source/CI contract
    invariants (Repository URI identity, full Commit SHAs, run id + attempt,
    cross-object resolution, deep-link handling, authoritative-empty CI vs
    unproven-empty commits)."""

    TARGET_KEY = "github:app"

    def _source(self, *, commits=None, repo=None):
        from crl.adapters.github import build_source_collection
        from tests.adapter_contracts import load_github_fixture

        return build_source_collection(
            target_key=self.TARGET_KEY,
            adapter_id="github.default",
            application=APP,
            owner="acme",
            repository="app",
            repo_json=repo or load_github_fixture("repository.json"),
            commits_json=commits or load_github_fixture("commits.json"),
            ui_origin="https://github.com",
            pages_fetched=2,
            records_seen=len(commits or load_github_fixture("commits.json")),
        )

    def test_github_source_collection_identity(self):
        from crl.shared import stable_id

        source = self._source()
        self.assertEqual(
            source.repository.id,
            stable_id("repo", "https://github.com/acme/app"),
        )
        self.assertEqual(source.repository.canonical_uri,
                         "https://github.com/acme/app")
        self.assertEqual(source.repository.provider, "github")
        self.assertIsNone(source.repository.provider_external_ref)
        self.assertEqual(len(source.revisions), 2)
        # Full lowercase SHAs, unique, bound to the batch repository.
        shas = {r.commit_sha for r in source.revisions}
        self.assertEqual(len(shas), 2)
        for rev in source.revisions:
            self.assertEqual(rev.repository_id, source.repository.id)
            self.assertEqual(len(rev.commit_sha), 40)

    def test_github_ci_collection_build_run_identity(self):
        from crl.adapters.github import build_ci_collection
        from tests.adapter_contracts import load_github_fixture

        runs = load_github_fixture("actions_runs.json")["workflow_runs"]
        ci = build_ci_collection(
            target_key=self.TARGET_KEY,
            adapter_id="github.default",
            runs_json=runs,
            pages_fetched=1,
            records_seen=len(runs),
            authoritative_empty=False,
        )
        self.assertEqual(ci.authority, SnapshotAuthority.AUTHORITATIVE)
        ids = {(r.provider, r.external_run_id, r.attempt) for r in ci.build_runs}
        self.assertEqual(ids, {("github", "42424242", 1),
                               ("github", "42424244", 2)})

    def test_github_batch_composition_resolves_runs(self):
        from crl.adapters.capabilities import Availability
        from crl.adapters.github import (
            build_ci_collection,
            compose_source_import_batch,
        )
        from tests.adapter_contracts import load_github_fixture

        source = self._source()
        runs = load_github_fixture("actions_runs.json")["workflow_runs"]
        ci = build_ci_collection(
            target_key=self.TARGET_KEY,
            adapter_id="github.default",
            runs_json=runs,
            pages_fetched=1,
            records_seen=len(runs),
            authoritative_empty=False,
        )
        batch = compose_source_import_batch(
            source, ci, Availability.AVAILABLE)
        rev_ids = {r.id for r in source.revisions}
        for run in batch.ci.build_runs:
            self.assertEqual(run.repository_id, source.repository.id)
            self.assertIn(run.revision_id, rev_ids)

    def test_github_web_url_dropped_when_not_github_com(self):
        from tests.adapter_contracts import load_github_fixture

        repo = load_github_fixture("repository_cross_origin_link.json")
        source = self._source(repo=repo)
        self.assertIsNone(source.repository.web_url)

    def test_github_web_url_kept_when_exact_github_com(self):
        source = self._source()
        self.assertEqual(source.repository.web_url,
                         "https://github.com/acme/app")

    def test_authoritative_empty_ci_batch_is_valid(self):
        from crl.adapters.capabilities import Availability
        from crl.adapters.github import build_ci_collection, compose_source_import_batch

        source = self._source()
        ci = build_ci_collection(
            target_key=self.TARGET_KEY,
            adapter_id="github.default",
            runs_json=[],
            pages_fetched=1,
            records_seen=0,
            authoritative_empty=True,
        )
        self.assertEqual(ci.build_runs, ())
        self.assertEqual(ci.authority, SnapshotAuthority.AUTHORITATIVE)
        batch = compose_source_import_batch(
            source, ci, Availability.AVAILABLE)
        self.assertEqual(batch.ci.build_runs, ())


if __name__ == "__main__":
    unittest.main()
