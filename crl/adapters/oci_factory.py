"""OCI evidence adapter assembly — P1-D (design §8.2, §7.2).

The server-side factory that binds a fixed
:class:`~crl.adapters.oci_distribution.BuiltinOciDistributionAdapter` for one
:class:`~crl.adapters.contracts.AuthorizedArtifactSubject`.

This is the **assembly** layer that is allowed to construct the OCI transport
and client from the server-fixed ``evidence.harbor_registry`` template and the
bound subject — Core code (the discovery engine) never constructs an
``OciEvidenceClient`` and never touches Provider transports.  The subject
carries no credentials/mutable config: everything here is derived from the
fixed template plus the subject's canonical repository URI.

The resolver contract is ``subject.adapter_id``-keyed: this factory fails
closed unless the subject is bound to the registered OCI adapter
(``oci.default``), so a subject can never be routed to a different adapter.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from ..oci_client import OciEvidenceClient
from ..oci_transport import OciTransport
from .assembly import OCI_ADAPTER_ID, build_oci_descriptor
from .contracts import AdapterContractError, AuthorizedArtifactSubject
from .oci_distribution import BuiltinOciDistributionAdapter


def build_oci_evidence_adapter(
    config,
    subject: AuthorizedArtifactSubject,
) -> BuiltinOciDistributionAdapter:
    """Build the bound OCI adapter for *subject* from the fixed template.

    ``config`` is a validated :class:`~crl.config.Config` instance (injected,
    never imported here — this module is OCI-assembly, not Core).  All base
    URL, Origin, repository binding, credential selectors and bounds come from
    the server config and the canonical subject; no caller-supplied URL,
    header, credential, realm or repository override is possible.
    """
    if not isinstance(subject, AuthorizedArtifactSubject):
        raise AdapterContractError(
            "build_oci_evidence_adapter requires an AuthorizedArtifactSubject"
        )
    if subject.adapter_id != OCI_ADAPTER_ID:
        raise AdapterContractError(
            f"subject adapter_id '{subject.adapter_id}' is not the OCI "
            f"evidence adapter '{OCI_ADAPTER_ID}'"
        )
    template = getattr(config, "evidence_harbor_registry", None)
    if template is None:
        raise AdapterContractError(
            "no evidence.harbor_registry template is configured — cannot "
            "build the OCI evidence adapter"
        )

    # The project-qualified OCI repository path is the canonical URI path
    # (e.g. ``oci://harbor.crl:5080/proj/team/runtime`` -> ``proj/team/runtime``).
    parsed = urlsplit(subject.repository_uri)
    repository_path = parsed.path.lstrip("/")
    if not repository_path:
        raise AdapterContractError(
            "subject repository_uri must include a repository path"
        )

    oci_entry = {
        "registry_base_url": template["registry_base_url"],
        "registry_origin": template["registry_origin"],
        "repository": repository_path,
        "allow_http": template["allow_http"],
        "auth_type": template["auth_type"],
        "username_env": template["username_env"],
        "password_env": template["password_env"],
        "token_env": template["token_env"],
    }
    username, password, bearer = config.resolve_oci_credentials(oci_entry)

    transport = OciTransport(
        registry_base_url=template["registry_base_url"],
        registry_origin=template["registry_origin"],
        repository=repository_path,
        timeout_seconds=config.request_timeout_seconds,
        max_manifest_bytes=config.evidence_max_manifest_bytes,
        max_blob_bytes=config.evidence_max_blob_bytes,
        username=username or None,
        password=password or None,
        bearer_token=bearer or None,
    )
    client = OciEvidenceClient(
        transport=transport,
        max_referrers_pages=config.evidence_max_referrers_pages,
        max_referrers_per_page=config.evidence_max_referrers_per_page,
        max_manifest_bytes=config.evidence_max_manifest_bytes,
        max_blob_bytes=config.evidence_max_blob_bytes,
        max_total_blob_bytes=config.evidence_max_total_blob_bytes_per_artifact,
        max_evidence_count=config.evidence_max_evidence_per_artifact,
        allow_legacy_fallback=config.evidence_allow_cosign_legacy_fallback,
        max_attempts=config.sync_max_attempts,
        retry_base_seconds=config.sync_retry_base_seconds,
        retry_max_seconds=config.sync_retry_max_seconds,
    )
    return BuiltinOciDistributionAdapter(
        descriptor=build_oci_descriptor(config),
        client=client,
        repository_uri=subject.repository_uri,
    )