from __future__ import annotations

import os
from typing import Any

from .config_facade import (
    READ_ONLY_BATCH_CONFIG_ATTRS,
    VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS,
    ConfigFacadeIncomplete,
)
from .config_v2 import ValidatedConfigDocument
from .operations.queue import SELECTION_OPERATION_TYPES


class _V2ReadOnlyConfig:
    """Immutable read-only runtime facade over a validated configuration v2.

    Provides exactly the attributes the API handlers read for read-only
    queries plus safe fail-closed defaults for every admin/write/ops path.
    No provider, realm, Verifier, Signer, Worker or tool secret is ever
    exposed here.
    """

    # Runtime load-bearing contract for the read-only batch/eligibility path
    # (planner + eligibility consumers; the Worker facade provides more), plus
    # the verify-upstream read-only consumers.
    CONFIG_FACADE_CONTRACT_ATTRS = (
        READ_ONLY_BATCH_CONFIG_ATTRS | VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)

    def __getattr__(self, name: str) -> Any:
        """Fail closed for any attribute the read-only facade does not provide.

        Converts a missing attribute into :class:`ConfigFacadeIncomplete` (a
        stable, attributable ``AttributeError``) so no consumer reaches a raw
        ``AttributeError`` crash.  Only reached when normal lookup fails.
        """
        raise ConfigFacadeIncomplete(name)

    def __init__(
        self,
        doc: ValidatedConfigDocument,
        *,
        data_dir: str,
        listen_host: str,
        listen_port: int,
    ):
        self._doc = doc
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.data_dir = data_dir
        self.db_path = os.path.join(data_dir, "crl.db")
        self.objects_dir = os.path.join(data_dir, "objects")
        self.max_body_bytes = 1 << 20
        self.sync_gitea_targets: dict = {}
        self.sync_harbor_targets: dict = {}
        self.ops_enabled = False
        self.ops_allowed_operation_types: list = []
        self.ops_allow_tool_operations = False
        self.ops_signing_enabled = False
        self.ops_artifact_evidence_batches_enabled = False
        self.user_declared_upstreams_enabled = False
        self.evidence_oci_repositories: list = []
        # O-2: the server-side Admin Token is exposed to the facade whenever the
        # fixed environment selector is non-empty, independent of the selection
        # gate.  It is only ever compared with hmac.compare_digest and never
        # serialized, echoed, logged or persisted.
        admin_token_env = os.environ.get("CRL_ADMIN_TOKEN", "")
        self.admin_token = admin_token_env or None

        from .config_v2 import disabled_operations_v2
        ops = getattr(doc, "operations", None) or disabled_operations_v2()
        from .vendor_config import trusted_vendors_config_sha256
        origin = next((a.api_origin for a in doc.adapters if a.kind == "gitea"), None)
        self.sync_applications = [{"gitea_repositories": [
            {**repo, "repository_uri": f"{origin}/{repo['owner']}/{repo['repository']}"}
            for repo in ops.dispatch_repositories
        ]}]
        self.trusted_vendors = list(ops.trusted_vendors)
        self.trusted_vendors_config_sha256 = trusted_vendors_config_sha256(self.trusted_vendors)


        # Creation gate: the selection gate OR a declared completion surface
        # with an Admin Token.  The facade never reads, holds or infers any
        # tool/verifier/signer secret (I3/I11) — those are Worker-only.
        selection_gate = (
            os.environ.get("CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED") == "1"
        )
        scope_gate = selection_gate and bool(admin_token_env)
        self.ops_scope_enabled = scope_gate
        advertised: list[str] = []
        if scope_gate:
            advertised.extend(sorted(SELECTION_OPERATION_TYPES))
        advertised.extend(ops.allowed_operation_types)
        self.ops_allowed_operation_types = list(dict.fromkeys(advertised))
        self.ops_allow_tool_operations = ops.allow_tool_operations
        self.ops_signing_enabled = ops.signing.enabled
        self.ops_artifact_evidence_batches_enabled = (
            ops.artifact_evidence_batches.enabled
        )
        self.ops_enabled = scope_gate or (
            ops.declares_completion and bool(admin_token_env)
        )
        # U3: v2 derives the user-declared path gate from the presence of a
        # configured registry-level upstream (no separate writable switch).
        self.trusted_upstreams = list(ops.trusted_upstreams)
        self.user_declared_upstreams_enabled = bool(self.trusted_upstreams)
        self.expected_precise_policy_digest = (
            ops.verifier.expected_precise_policy_digest)
        self.expected_signer_id = ops.verifier.expected_signer_id
        self.expected_public_key_sha256 = (
            ops.verifier.expected_public_key_sha256)
        self.expected_trust_anchor_digest = (
            ops.verifier.expected_trust_anchor_digest)
        # The repository-selection handler needs the validated v2 document.
        self.scope_document = doc
        self.raw_document: dict = {}

    def configured_source_origins(self) -> dict[str, str]:
        # Provider-neutral: keys come from each adapter's own validated kind
        # value, never from a provider-name literal branch.  Adapters without
        # a ui_origin (harbor/oci kinds) contribute nothing, so namespaces
        # with no configured origin stay absent and lookups yield None/empty.
        mapping: dict[str, str] = {}
        for adapter in self._doc.adapters:
            if adapter.ui_origin:
                mapping[adapter.kind] = adapter.ui_origin
        return mapping

    @property
    def harbor_origin(self) -> None:
        return None

    @property
    def gitea_origin(self) -> str | None:
        return self.configured_source_origins().get("gitea")

    def ops_operation_type_allowed(self, operation_type: str) -> bool:
        return (
            self.ops_enabled
            and operation_type in self.ops_allowed_operation_types
        )

    def ops_signing_allowed(self) -> bool:
        return False

    def ops_crl_observation_attestation_allowed(self) -> bool:
        return (
            self.ops_enabled
            and "attest-crl-observation" in self.ops_allowed_operation_types
            and self.ops_signing_enabled
        )

    def ops_artifact_evidence_batches_allowed(self) -> bool:
        return (
            self.ops_enabled
            and self.ops_artifact_evidence_batches_enabled
            and "complete-artifact-evidence-batch"
            in self.ops_allowed_operation_types
        )

    def ops_refresh_crl_evidence_gate_open(self) -> bool:
        return (
            self.ops_allow_tool_operations
            and self.ops_signing_enabled
            and all(
                ot in self.ops_allowed_operation_types
                for ot in (
                    "generate-artifact-sbom",
                    "scan-artifact-vulnerabilities",
                    "attest-crl-observation",
                )
            )
        )

    def local_registry_origin_for_repository(
        self, repository_uri: str,
    ) -> str | None:
        """U1 resolver over the validated v2 document's generic OCI adapters."""
        from .upstream_config import resolve_local_registry_origin
        return resolve_local_registry_origin(self._doc.adapters, repository_uri)

    def trusted_upstream_options_for_repository(
        self, repository_uri: str,
    ) -> list:
        """Return every configured registry-level upstream option (v2).

        v2 has no per-repository narrowing face: any declared trusted registry
        is selectable for every in-scope Artifact (U4/U5).
        """
        return list(self.trusted_upstreams)
