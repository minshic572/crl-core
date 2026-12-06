"""Provider-neutral Evidence Discovery Engine — P1-D (design §7.2).

Extracted from ``crl.evidence`` (Slice 4 / Phase G6): the engine consumes an
authorized :class:`~crl.adapters.contracts.AuthorizedArtifactSubject` (from an
:class:`~crl.adapters.contracts.EvidenceTargetSource`) and a bound
:class:`~crl.adapters.contracts.AttestationSourceAdapter` (resolved by
``subject.adapter_id``) and drives discovery + fetch + parse + verify + import
exactly as the previous ``_full_discovery`` / ``_verify_only_artifact`` did.

Import discipline (guarded by tests/test_core_provider_boundaries.py): this
module imports NO Harbor client, Harbor parser, ``crl.project_scope``, Harbor
config implementation or ``harbor_*`` tables.  It never constructs an
``OciEvidenceClient``/``OciTransport`` and never reads the Adapter's private
transport attributes or Provider response JSON — it only calls the public
:meth:`discover` / :meth:`discover_legacy_fallback` / :meth:`fetch_object`
methods.  The OCI transport/factory lives in
:mod:`crl.adapters.oci_factory` (assembly layer).

Security invariants preserved (Phase G6-R1):

- the subject is revalidated through the SAME
  :class:`~crl.adapters.contracts.EvidenceTargetSource` contract before any
  network work AND immediately before any Evidence/Referrer/Verification/
  Link/Origin/checkpoint projection write; a revoke during external reads
  writes ZERO trust projections (the terminal revalidation still runs inside
  ``complete_discovery_run``'s ``BEGIN IMMEDIATE`` transaction);
- ``401``/``403``/network/parse failures never trigger the approved legacy
  fallback; a capability-missing primary may use the explicitly-enabled
  fallback, and a failed fallback is never masked as a successful
  ``not_found``;
- all Base URL, Origin, repository binding, credential selector, redirect,
  realm, timeout, page, object and total-size bounds stay server-fixed.

``crl.evidence`` remains the CLI/programmatic compatibility assembly surface
and delegates here.
"""

from __future__ import annotations

import json
from typing import Any, Callable
from urllib.parse import urlsplit

from .adapters.contracts import (
    AdapterStatus,
    AuthorizedArtifactSubject,
    DiscoveredObjectDescriptor,
)
from .dsse_parser import (
    EVIDENCE_MANIFEST_PREDICATE,
    SLSA_PREDICATE,
    is_known_predicate,
    parse_evidence,
    extract_source_artifact_candidates,
)
from .evidence_importer import (
    DiscoveryScopeRevoked,
    begin_discovery_run,
    build_evidence_entry,
    complete_discovery_run,
    fail_discovery_run,
)
from .object_store import ObjectStore
from .shared import stable_id, utcnow


# ---------------------------------------------------------------------------
# Lock helpers
# ---------------------------------------------------------------------------

def acquire_evidence_lock(lock_path: str) -> int | None:
    """Non-blocking exclusive file lock (moved from crl.evidence)."""
    import os
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR)
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except (OSError, BlockingIOError):
        os.close(fd)
        return None


def release_evidence_lock(fd: int, lock_path: str) -> None:
    """Release a previously acquired evidence lock."""
    import os
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)
    except Exception:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def production_vendor_tool_factory(config) -> Callable[[str, frozenset[str]], Any]:
    """Return the production cosign-tool factory for the Phase 5 vendor scan.

    Binds the fixed worker-image binary, the pinned version and the current
    platform's release asset digest (P1-1).  The predicate allowlist is the
    fixed server allowlist extended with the current candidates' bounded-parsed
    predicate URIs (design §6.4: an unknown Predicate may still be vendor
    verified).  Only ever invoked when ``trusted_vendors`` is non-empty; with
    the shipped ``trusted_vendors=[]`` this factory is never called.
    """
    from .vendor_verifier import CosignTool, PREDICATE_ALLOWLIST

    def _make(workdir: str, predicates: frozenset[str]) -> Any:
        return CosignTool(
            workdir=workdir,
            registry_authority=config.evidence_vendor_registry_authority,
            timeout_seconds=config.evidence_vendor_cosign_timeout_seconds,
            predicate_allowlist=PREDICATE_ALLOWLIST | predicates,
            # The loopback PoC Harbor registry is HTTP; cosign refuses HTTP
            # registries unless the server-fixed ``--allow-http-registry`` is
            # set.  This is derived from the fixed
            # ``evidence.harbor_registry.allow_http`` config — never a
            # client-supplied value, and it never enables insecure TLS
            # certificates.
            allow_http_registry=bool(
                config.evidence_harbor_registry
                and config.evidence_harbor_registry.get("allow_http")),
        )

    return _make


def _subject_image_ref(subject: AuthorizedArtifactSubject) -> str:
    """Build the ``<authority>/<repository-path>@sha256:<hex>`` image reference
    from the canonical subject (no URL, header or credential involved)."""
    parsed = urlsplit(subject.repository_uri)
    authority = parsed.netloc
    repository_path = parsed.path.lstrip("/")
    return f"{authority}/{repository_path}@sha256:{subject.digest_hex}"


def _subject_repository_path(subject: AuthorizedArtifactSubject) -> str:
    parsed = urlsplit(subject.repository_uri)
    return parsed.path.lstrip("/")


def _descriptor_to_referrer_dict(
    descriptor: DiscoveredObjectDescriptor,
) -> dict[str, Any]:
    """Provider-neutral referrer dict for legacy consumers (vendor scan).

    Derived from the canonical descriptor only — never raw Provider JSON.
    """
    return descriptor.to_referrer_dict()


class EvidenceDiscoveryEngine:
    """Discovery orchestration over one authorized subject + adapter.

    ``adapter_resolver`` is a ``Callable[[AuthorizedArtifactSubject],
    AttestationSourceAdapter]`` that resolves the bound adapter by
    ``subject.adapter_id`` (server-side assembly).  ``object_store`` is a
    :class:`~crl.object_store.ObjectStore`.  ``config`` is the validated
    server config instance (injected — never imported here).
    """

    def __init__(
        self,
        *,
        config,
        object_store: ObjectStore,
        target_source,
        adapter_resolver: Callable[[AuthorizedArtifactSubject], Any],
        verifier_client=None,
        vendor_tool_factory: Callable[[str, frozenset[str]], Any] | None = None,
        source_origins: tuple[str, ...] | None = None,
    ):
        self._config = config
        self._store = object_store
        self._target_source = target_source
        self._adapter_resolver = adapter_resolver
        self._verifier_client = verifier_client
        self._vendor_tool_factory = vendor_tool_factory
        self._source_origins = source_origins

    def _allowed_source_origins(self) -> list[str]:
        """Return the fixed allowed source origins for Link-A extraction.

        ``source_origins`` is the v2 assembly path.  When it is omitted, the
        legacy single ``config.gitea_origin`` is used so v1 behavior is
        unchanged.
        """
        if self._source_origins is not None:
            return list(self._source_origins)
        origin = getattr(self._config, "gitea_origin", None)
        return [origin] if isinstance(origin, str) and origin else []

    def _lease_object(self, digest_hex: str, run_id: str) -> None:
        """Register a committed write lease before persisting an object.

        Every discovery object is written before its referencing evidence row
        is committed by ``complete_discovery_run``.  The lease protects it from
        the orphan cleaner until that terminal transaction releases it
        (design Z2).
        """
        import time as _time

        from .database import open_connection
        from .object_store import object_lease_acquire

        with open_connection(self._config.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(
                conn, digest_hex, run_id, now_epoch=_time.time(),
                ttl_seconds=6 * 3600)
            conn.commit()

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def discover(
        self,
        subject: AuthorizedArtifactSubject,
        *,
        verify_only: bool = False,
    ) -> dict[str, Any]:
        """Discover/verify evidence for one authorized subject.

        Re-validates the subject against the SAME EvidenceTargetSource
        contract before any network work; returns a sanitized JSON summary
        dict (same shape as the legacy ``crl.evidence._discover_artifact``).
        """
        if not isinstance(subject, AuthorizedArtifactSubject):
            raise TypeError(
                "EvidenceDiscoveryEngine.discover requires an "
                "AuthorizedArtifactSubject"
            )

        # Pre-network revalidation: the target-selection snapshot may already
        # be stale.
        scope_code = self._target_source.revalidate(subject)
        if scope_code is not None:
            return {
                "targetKey": subject.target_key,
                "status": "failed",
                "errorCode": scope_code,
                "errorMessage": (
                    "artifact scope was revoked before evidence discovery"
                ),
            }

        lock_fd = acquire_evidence_lock(self._config.evidence_lock_path)
        if lock_fd is None:
            return {
                "targetKey": subject.target_key,
                "status": "failed",
                "errorCode": "evidence_busy",
                "errorMessage": "another evidence discovery is in progress",
            }
        try:
            adapter = self._adapter_resolver(subject)
            if verify_only:
                return self._verify_only(subject, adapter)
            return self._full_discovery(subject, adapter)
        finally:
            release_evidence_lock(lock_fd, self._config.evidence_lock_path)

    # ------------------------------------------------------------------
    # Verify-only mode
    # ------------------------------------------------------------------

    def _verify_only(self, subject: AuthorizedArtifactSubject, adapter) -> dict[str, Any]:
        """Re-verify an existing artifact without re-discovery."""

        if self._verifier_client is None:
            return {
                "targetKey": subject.target_key,
                "status": "failed",
                "errorCode": "verifier_not_configured",
                "errorMessage": "CRL_VERIFIER_TOKEN is not configured",
            }

        image_ref = _subject_image_ref(subject)
        verifier_result = self._verifier_client.verify(image_ref)

        run_id = stable_id(
            "ocirun", f"{subject.target_key}:verify-only:{utcnow()}")
        try:
            begin_discovery_run(
                self._config.db_path, run_id, subject.target_key,
                subject.artifact_id, subject.repository_uri, subject.digest_hex,
            )
        except Exception:
            pass

        verifier_status = verifier_result["status"]
        verifier_origin = self._config.verifier_url
        verifier_parsed = "/".join(verifier_origin.split("/")[:3])

        verification_entry = {
            "id": stable_id("ver", f"{subject.artifact_id}:{utcnow()}"),
            "artifact_id": subject.artifact_id,
            "evidence_id": None,
            "verifier_id": "crl-verifier",
            "verifier_url_origin": verifier_parsed,
            "trust_policy_digest": verifier_result.get("trust_policy_digest") or "",
            "status": verifier_status,
            "verified_at": utcnow(),
            "error_code": verifier_result.get("error_code"),
            "error_message": verifier_result.get("error_message"),
            "details_json": json.dumps(
                verifier_result.get("details", {}), sort_keys=True),
        }

        try:
            complete_discovery_run(
                db_path=self._config.db_path,
                run_id=run_id,
                target_key=subject.target_key,
                artifact_id=subject.artifact_id,
                repository_uri=subject.repository_uri,
                digest_hex=subject.digest_hex,
                harbor_origin=self._config.harbor_origin,
                referrers_capability="unknown",
                legacy_fallback_state="not_attempted",
                referrers_pages_fetched=0,
                referrers_seen=0,
                manifests_fetched=0,
                blobs_fetched=0,
                evidence_entries=[],
                referrer_entries=[],
                verification_entry=verification_entry,
                verifier_status=verifier_status,
                dq_entries=[],
                evidence_imported=0,
                records_quarantined=0,
                evidence_state="unknown",
                # Verify-only's terminal TOCTOU window (covering the verifier
                # call) closes through the SAME injected TargetSource inside
                # BEGIN IMMEDIATE — never the Harbor-specific path.
                terminal_revalidator=self._terminal_revalidator(subject),
            )
        except DiscoveryScopeRevoked as exc:
            try:
                fail_discovery_run(
                    self._config.db_path, run_id, subject.target_key,
                    subject.artifact_id, subject.repository_uri,
                    subject.digest_hex,
                    exc.code,
                    "artifact scope was revoked before evidence write",
                )
            except Exception:
                pass
            return {
                "targetKey": subject.target_key,
                "status": "failed",
                "errorCode": exc.code,
                "errorMessage": "artifact scope was revoked before evidence write",
            }
        except Exception:
            try:
                fail_discovery_run(
                    self._config.db_path, run_id, subject.target_key,
                    subject.artifact_id, subject.repository_uri,
                    subject.digest_hex,
                    "import_failed", "evidence import failed",
                )
            except Exception:
                pass
            return {
                "targetKey": subject.target_key,
                "status": "failed",
                "errorCode": "import_failed",
                "errorMessage": "evidence import failed",
            }

        return {
            "targetKey": subject.target_key,
            "status": "succeeded",
            "verifierStatus": verifier_status,
            "trustPolicyDigest": verifier_result.get("trust_policy_digest"),
        }

    # ------------------------------------------------------------------
    # Full discovery
    # ------------------------------------------------------------------

    def _full_discovery(
        self, subject: AuthorizedArtifactSubject, adapter,
    ) -> dict[str, Any]:
        artifact_id = subject.artifact_id
        repository_uri = subject.repository_uri
        digest_hex = subject.digest_hex
        target_key = subject.target_key

        # Create discovery run.
        run_id = stable_id("ocirun", f"{target_key}:{utcnow()}")
        try:
            begin_discovery_run(
                self._config.db_path, run_id, target_key,
                artifact_id, repository_uri, digest_hex,
            )
        except Exception:
            return {
                "targetKey": target_key,
                "status": "failed",
                "errorCode": "discovery_init_failed",
                "errorMessage": "could not create discovery run record",
            }

        # -- Primary discovery -------------------------------------------------
        disc = adapter.discover(subject)
        if disc.status in (AdapterStatus.FAILED_RETRYABLE,
                           AdapterStatus.FAILED_PERMANENT):
            code = disc.problem.code if disc.problem is not None else "provider_request_failed"
            fail_discovery_run(
                self._config.db_path, run_id, target_key,
                artifact_id, repository_uri, digest_hex, code,
                "OCI evidence discovery failed",
            )
            return {
                "targetKey": target_key,
                "status": "failed",
                "errorCode": code,
                "errorMessage": "OCI evidence discovery failed",
            }
        if disc.status is AdapterStatus.CAPABILITY_MISSING:
            referrers_capability = "missing"
            pages_fetched = 0
            primary_descriptors: tuple[DiscoveredObjectDescriptor, ...] = ()
            primary_records_seen = 0
            primary_quality_problems: tuple[Any, ...] = ()
        else:
            referrers_capability = "supported"
            pages_fetched = disc.value.pages_fetched
            primary_descriptors = disc.value.descriptors
            primary_records_seen = disc.value.records_seen
            primary_quality_problems = disc.value.quality_problems

        # -- Approved legacy fallback (explicit capability, never implicit) ----
        # A HARD fallback failure (auth, timeout, redirect, transport, parse)
        # is an indeterminate snapshot — it is NEVER masked as not_found and
        # NEVER committed as a clean success: the discovery fails with the
        # adapter's sanitized stable code and no success checkpoint advances.
        legacy_fallback_enabled = bool(
            self._config.evidence_allow_cosign_legacy_fallback)
        legacy_descriptors: tuple[DiscoveredObjectDescriptor, ...] = ()
        legacy_fallback_state = "not_attempted"
        if legacy_fallback_enabled:
            fb = adapter.discover_legacy_fallback(subject)
            if fb.status is AdapterStatus.SUCCEEDED:
                legacy_descriptors = fb.value.descriptors
                legacy_fallback_state = fb.value.state
            elif fb.status in (AdapterStatus.FAILED_RETRYABLE,
                               AdapterStatus.FAILED_PERMANENT):
                code = (
                    fb.problem.code
                    if fb.problem is not None else "provider_request_failed"
                )
                message = (
                    fb.problem.safe_message
                    if fb.problem is not None
                    else "approved legacy fallback failed"
                )
                fail_discovery_run(
                    self._config.db_path, run_id, target_key,
                    artifact_id, repository_uri, digest_hex, code, message,
                )
                return {
                    "targetKey": target_key,
                    "status": "failed",
                    "errorCode": code,
                    "errorMessage": message,
                }
            else:
                legacy_fallback_state = "disabled"

        all_descriptors = primary_descriptors + legacy_descriptors

        evidence_entries: list[dict[str, Any]] = []
        referrer_entries: list[dict[str, Any]] = []
        dq_entries: list[dict[str, Any]] = []
        manifests_fetched = 0
        blobs_fetched = 0
        evidence_imported = 0
        records_quarantined = 0
        total_blob_bytes = 0

        # -- Canonical adapter quality problems are NEVER dropped ---------------
        # Every bounded AdapterProblem (e.g. a malformed referrer descriptor)
        # becomes a sanitized DQ entry and a quarantined record, so a
        # malformed-only snapshot can never present itself as a clean
        # authoritative ``no_evidence`` result or silently resolve a previous
        # DQ row for the target.
        for problem in primary_quality_problems:
            issue_code = (
                problem.code if problem is not None else "malformed_descriptor"
            )
            safe_message = (
                problem.safe_message
                if problem is not None
                else "registry referrer descriptor was malformed"
            )
            dq_entries.append({
                "collector": "oci_evidence",
                "target_key": target_key,
                "resource_kind": "referrer",
                "external_ref": None,
                "issue_code": issue_code,
                "message": safe_message,
            })
            records_quarantined += 1

        # External-Origin Phase 5: vendor candidate snapshot.
        vendor_candidates: list[dict[str, Any]] = []
        vendor_enabled = bool(self._config.trusted_vendors)
        if vendor_enabled:
            from .vendor_background import build_vendor_candidate

        for descriptor in all_descriptors:
            if evidence_imported >= self._config.evidence_max_evidence_per_artifact:
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "referrers_api",
                    "external_ref": None,
                    "issue_code": "pagination_limit_exceeded",
                    "message": (
                        "evidence count exceeded max_evidence_per_artifact="
                        f"{self._config.evidence_max_evidence_per_artifact}"
                    ),
                })
                records_quarantined += 1
                break

            method = descriptor.discovery_method
            ref_digest = descriptor.digest
            ref_media_type = descriptor.media_type
            ref_artifact_type = descriptor.artifact_type
            ref_size = descriptor.size_bytes
            ref_annotations = dict(descriptor.annotations)

            ref_id = stable_id(
                "ociref", f"{artifact_id}:{method}:{ref_digest}")
            referrer_dict = _descriptor_to_referrer_dict(descriptor)

            # Fetch evidence object through the public Adapter method.
            fetch_result = adapter.fetch_object(subject, descriptor)
            if fetch_result.status is not AdapterStatus.SUCCEEDED:
                fetch_error = (
                    fetch_result.problem.code
                    if fetch_result.problem is not None
                    else "blob_fetch_failed"
                )
                if vendor_enabled:
                    candidate = build_vendor_candidate(
                        referrer_dict, method, None, None)
                    if candidate is not None:
                        vendor_candidates.append(candidate)
                referrer_entries.append({
                    "id": ref_id,
                    "artifact_id": artifact_id,
                    "repository_uri": repository_uri,
                    "subject_digest_hex": digest_hex,
                    "discovery_method": method,
                    "referrer_digest": ref_digest,
                    "media_type": ref_media_type,
                    "artifact_type": ref_artifact_type,
                    "size_bytes": ref_size,
                    "status": "fetch_failed",
                    "evidence_id": None,
                    "annotations": ref_annotations,
                })
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "blob",
                    "external_ref": ref_digest[:19],
                    "issue_code": fetch_error,
                    "message": (
                        f"failed to fetch evidence blob: {fetch_error}"
                    ),
                })
                records_quarantined += 1
                manifests_fetched += 1
                continue

            blob_raw = fetch_result.value.content
            blob_media_type = fetch_result.value.media_type
            manifests_fetched += 1
            blobs_fetched += 1
            blob_size = len(blob_raw)
            total_blob_bytes += blob_size

            if total_blob_bytes > self._config.evidence_max_total_blob_bytes_per_artifact:
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "blob",
                    "external_ref": None,
                    "issue_code": "total_blob_limit_exceeded",
                    "message": (
                        "total blob bytes exceeded limit of "
                        f"{self._config.evidence_max_total_blob_bytes_per_artifact}"
                    ),
                })
                records_quarantined += 1
                break

            # Parse DSSE/in-toto.
            parsed = parse_evidence(
                blob_raw,
                target_repository=_subject_repository_path(subject),
                target_digest_hex=digest_hex,
                max_blob_bytes=self._config.evidence_max_blob_bytes,
            )

            if vendor_enabled:
                candidate = build_vendor_candidate(
                    referrer_dict, method, blob_raw, parsed)
                if candidate is not None:
                    vendor_candidates.append(candidate)

            if not parsed.is_valid:
                errors_str = "; ".join(parsed.errors[:3])
                if "unknown" in errors_str.lower() or "unsupported" in errors_str.lower():
                    issue_code = "unsupported_predicate"
                elif "subject" in errors_str.lower():
                    issue_code = "subject_mismatch"
                elif "digest" in errors_str.lower():
                    issue_code = "digest_mismatch"
                elif "base64" in errors_str.lower():
                    issue_code = "invalid_base64"
                elif "payload" in errors_str.lower() or "Statement" in errors_str.lower():
                    issue_code = "invalid_statement"
                elif "signature" in errors_str.lower():
                    issue_code = "invalid_statement"
                else:
                    issue_code = "malformed_dsse"

                referrer_entries.append({
                    "id": ref_id,
                    "artifact_id": artifact_id,
                    "repository_uri": repository_uri,
                    "subject_digest_hex": digest_hex,
                    "discovery_method": method,
                    "referrer_digest": ref_digest,
                    "media_type": ref_media_type,
                    "artifact_type": ref_artifact_type,
                    "size_bytes": ref_size,
                    "status": "invalid",
                    "evidence_id": None,
                    "annotations": ref_annotations,
                })
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "dsse_envelope",
                    "external_ref": ref_digest[:19],
                    "issue_code": issue_code,
                    "message": f"evidence parse error: {errors_str}",
                })
                records_quarantined += 1
                continue

            # Check predicate is known.
            if not is_known_predicate(parsed.predicate_type):
                referrer_entries.append({
                    "id": ref_id,
                    "artifact_id": artifact_id,
                    "repository_uri": repository_uri,
                    "subject_digest_hex": digest_hex,
                    "discovery_method": method,
                    "referrer_digest": ref_digest,
                    "media_type": ref_media_type,
                    "artifact_type": ref_artifact_type,
                    "size_bytes": ref_size,
                    "status": "unsupported_predicate",
                    "evidence_id": None,
                    "annotations": ref_annotations,
                })
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "predicate",
                    "external_ref": parsed.predicate_type,
                    "issue_code": "unsupported_predicate",
                    "message": f"unknown predicate type: {parsed.predicate_type}",
                })
                records_quarantined += 1
                continue

            # Save envelope and statement to object store.  Each object is
            # leased (committed) before it is written so the orphan cleaner
            # can never race its later commit (design Z2).
            try:
                self._lease_object(parsed.envelope_sha256, run_id)
                envelope_uri = self._store.put(
                    parsed.envelope_bytes, parsed.envelope_sha256)
            except Exception:
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "blob",
                    "external_ref": parsed.envelope_sha256[:12],
                    "issue_code": "object_store_write_failed",
                    "message": "failed to store the evidence envelope",
                })
                records_quarantined += 1
                continue

            try:
                self._lease_object(parsed.statement_sha256, run_id)
                statement_uri = self._store.put(
                    parsed.statement_bytes, parsed.statement_sha256)
            except Exception:
                dq_entries.append({
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": "blob",
                    "external_ref": parsed.statement_sha256[:12],
                    "issue_code": "object_store_write_failed",
                    "message": "failed to store the evidence statement",
                })
                records_quarantined += 1
                continue

            # Build evidence entry.
            ev_entry = build_evidence_entry(
                artifact_id=artifact_id,
                application_id=subject.application_id,
                parsed=parsed,
                discovery_method=method,
                referrer_digest=ref_digest,
                referrer_media_type=ref_media_type,
                repository_uri=repository_uri,
                digest_hex=digest_hex,
                envelope_storage_uri=f"objects://{envelope_uri}",
                statement_storage_uri=f"objects://{statement_uri}",
                crl_signer_identities=self._config.evidence_crl_signer_identities,
            )

            # Link-A: extract Commit ↔ Digest candidates from SLSA / Manifest.
            source_candidates: list[dict[str, Any]] = []
            if parsed.predicate_type in (SLSA_PREDICATE, EVIDENCE_MANIFEST_PREDICATE):
                candidates, cand_issues = extract_source_artifact_candidates(
                    parsed.statement_bytes,
                    parsed.predicate_type,
                    repository_uri,
                    digest_hex,
                    self._allowed_source_origins(),
                )
                for c in candidates:
                    source_candidates.append({
                        "source_repository_uri": c.source_repository_uri,
                        "commit_sha": c.commit_sha,
                        "artifact_repository_uri": c.artifact_repository_uri,
                        "digest_hex": c.digest_hex,
                        "provider": c.provider,
                        "external_run_id": c.external_run_id,
                        "attempt": c.attempt,
                        "link_source": c.link_source,
                        "extraction_warnings": c.extraction_warnings,
                    })
                for issue in cand_issues:
                    dq_entries.append({
                        "collector": "oci_evidence",
                        "target_key": target_key,
                        "resource_kind": "source_artifact_link",
                        "external_ref": issue.get("external_ref"),
                        "issue_code": issue.get("issue_code", "source_link_error"),
                        "message": issue.get(
                            "message", "source artifact link extraction failed"),
                    })
            ev_entry["source_candidates"] = source_candidates
            ev_entry["lease_owner"] = run_id
            evidence_entries.append(ev_entry)
            evidence_imported += 1

            # Update referrer entry to point to evidence.
            referrer_entries.append({
                "id": ref_id,
                "artifact_id": artifact_id,
                "repository_uri": repository_uri,
                "subject_digest_hex": digest_hex,
                "discovery_method": method,
                "referrer_digest": ref_digest,
                "media_type": ref_media_type,
                "artifact_type": ref_artifact_type,
                "size_bytes": ref_size,
                "status": "imported",
                "evidence_id": ev_entry.get("id"),
                "annotations": ref_annotations,
            })

        # Determine evidence state.
        # A malformed-only primary snapshot (quality problems present) is
        # indeterminate — it must never be presented as an authoritative
        # empty ``no_evidence`` result (the quarantine/DQ above already makes
        # the run ``succeeded_with_warnings``).
        evidence_state = "unknown"
        if evidence_imported > 0:
            evidence_state = "has_evidence"
        elif primary_quality_problems:
            evidence_state = "unknown"
        elif referrers_capability == "missing" and legacy_fallback_state in (
            "not_found", "failed", "disabled"
        ):
            evidence_state = "capability_missing"
        elif primary_records_seen == 0 and legacy_fallback_state in (
            "not_found", "disabled", "not_attempted"
        ):
            evidence_state = "no_evidence"

        # Verifier call.
        verification_entry = None
        verifier_status = "not_run"
        image_ref = _subject_image_ref(subject)

        if self._verifier_client is not None:
            verifier_result = self._verifier_client.verify(image_ref)
            verifier_status = verifier_result["status"]

            if verifier_status == "verified":
                for ev in evidence_entries:
                    ev["status"] = "verified"

            verifier_origin = self._config.verifier_url
            verifier_origin_parsed = "/".join(verifier_origin.split("/")[:3])

            verification_entry = {
                "id": stable_id("ver", f"{artifact_id}:{utcnow()}"),
                "artifact_id": artifact_id,
                "evidence_id": None,
                "verifier_id": "crl-verifier",
                "verifier_url_origin": verifier_origin_parsed,
                "trust_policy_digest": verifier_result.get("trust_policy_digest") or "",
                "status": verifier_status,
                "verified_at": utcnow(),
                "error_code": verifier_result.get("error_code"),
                "error_message": verifier_result.get("error_message"),
                "details_json": json.dumps(
                    verifier_result.get("details", {}), sort_keys=True),
            }
        else:
            verifier_status = "execution_error"
            verifier_origin = self._config.verifier_url
            verifier_parsed = (
                "/".join(verifier_origin.split("/")[:3]) if verifier_origin else ""
            )
            verification_entry = {
                "id": stable_id("ver", f"{artifact_id}:{utcnow()}"),
                "artifact_id": artifact_id,
                "evidence_id": None,
                "verifier_id": "crl-verifier",
                "verifier_url_origin": verifier_parsed,
                "trust_policy_digest": "",
                "status": "execution_error",
                "verified_at": utcnow(),
                "error_code": "verifier_execution_error",
                "error_message": "CRL_VERIFIER_TOKEN is not configured",
                "details_json": "{}",
            }

        # External-Origin Phase 5: vendor background verification (design §6.2).
        vendor_scan = None
        if vendor_enabled:
            from .vendor_background import run_vendor_verification

            factory = (
                self._vendor_tool_factory
                if self._vendor_tool_factory is not None
                else production_vendor_tool_factory(self._config)
            )
            vendor_image_ref = (
                f"{self._config.evidence_vendor_registry_authority}/"
                f"{_subject_repository_path(subject)}@sha256:{digest_hex}"
            )
            all_referrers = [
                (_descriptor_to_referrer_dict(d), d.discovery_method)
                for d in all_descriptors
            ]
            vendor_scan = run_vendor_verification(
                self._config,
                artifact_id=artifact_id,
                repository_path=_subject_repository_path(subject),
                registry_authority=(
                    self._config.evidence_vendor_registry_authority
                ),
                image_ref=vendor_image_ref,
                target_key=target_key,
                all_referrers=all_referrers,
                candidates=vendor_candidates,
                snapshot_recheck=self._make_snapshot_recheck(adapter, subject),
                tool_factory=factory,
            )
            dq_entries.extend(vendor_scan.get("dq", []))

        # Phase G6 TOCTOU guard: the OCI reads may have taken time; the FINAL
        # revalidation happens inside complete_discovery_run's BEGIN IMMEDIATE
        # write transaction on the same connection (G6-R1).  This outer
        # pre-check is only an efficiency guard to avoid wasted external
        # calls — it is NOT the security boundary.
        scope_code = self._target_source.revalidate(subject)
        if scope_code is not None:
            fail_discovery_run(
                self._config.db_path, run_id, target_key,
                artifact_id, repository_uri, digest_hex,
                scope_code,
                "artifact scope was revoked before evidence write",
            )
            return {
                "targetKey": target_key,
                "status": "failed",
                "errorCode": scope_code,
                "errorMessage": "artifact scope was revoked before evidence write",
            }

        # Complete discovery.
        # The injected SAME EvidenceTargetSource performs the terminal
        # revalidation inside BEGIN IMMEDIATE via revalidate_in_transaction
        # (never the Harbor-specific path) — closing the final TOCTOU window
        # for full AND verify-only.
        try:
            complete_discovery_run(
                db_path=self._config.db_path,
                run_id=run_id,
                target_key=target_key,
                artifact_id=artifact_id,
                repository_uri=repository_uri,
                digest_hex=digest_hex,
                harbor_origin=self._config.harbor_origin,
                referrers_capability=referrers_capability,
                legacy_fallback_state=legacy_fallback_state,
                referrers_pages_fetched=pages_fetched,
                referrers_seen=primary_records_seen,
                manifests_fetched=manifests_fetched,
                blobs_fetched=blobs_fetched,
                evidence_entries=evidence_entries,
                referrer_entries=referrer_entries,
                verification_entry=verification_entry,
                verifier_status=verifier_status,
                dq_entries=dq_entries,
                evidence_imported=evidence_imported,
                records_quarantined=records_quarantined,
                evidence_state=evidence_state,
                vendor_scan=vendor_scan,
                terminal_revalidator=self._terminal_revalidator(subject),
            )
        except DiscoveryScopeRevoked as exc:
            fail_discovery_run(
                self._config.db_path, run_id, target_key,
                artifact_id, repository_uri, digest_hex,
                exc.code,
                "artifact scope was revoked before evidence write",
            )
            return {
                "targetKey": target_key,
                "status": "failed",
                "errorCode": exc.code,
                "errorMessage": "artifact scope was revoked before evidence write",
            }
        except Exception:
            fail_discovery_run(
                self._config.db_path, run_id, target_key,
                artifact_id, repository_uri, digest_hex,
                "import_failed", "evidence import failed",
            )
            return {
                "targetKey": target_key,
                "status": "failed",
                "errorCode": "import_failed",
                "errorMessage": "evidence import failed",
            }

        warnings: list[str] = []
        if records_quarantined > 0:
            warnings.append(f"{records_quarantined} records quarantined")
        if verifier_status == "execution_error":
            warnings.append("verifier execution error — verification incomplete")
        if vendor_scan is not None:
            vendor_fatal = vendor_scan.get("fatal")
            if vendor_fatal is not None:
                warnings.append(
                    f"vendor verification failed ({vendor_fatal}) — no vendor "
                    "origin decision was made"
                )
            elif any(
                row.get("status") == "execution_error"
                for row in vendor_scan.get("rows", [])
            ):
                warnings.append(
                    "vendor verification execution error — no vendor origin "
                    "decision was made"
                )

        return {
            "targetKey": target_key,
            "status": (
                "succeeded_with_warnings"
                if warnings or records_quarantined > 0 else "succeeded"
            ),
            "evidenceImported": evidence_imported,
            "recordsQuarantined": records_quarantined,
            "referrersCapability": referrers_capability,
            "verifierStatus": verifier_status,
            "evidenceState": evidence_state,
            "warnings": warnings,
        }

    # ------------------------------------------------------------------
    # Terminal transaction revalidation (P1-D)
    # ------------------------------------------------------------------

    def _terminal_revalidator(self, subject: AuthorizedArtifactSubject):
        """Return the transaction-capable terminal revalidator for *subject*.

        The returned callable runs the SAME injected ``EvidenceTargetSource``
        (``revalidate_in_transaction``) on the open ``BEGIN IMMEDIATE`` write
        transaction connection, immediately before any projection DML.  This
        is the security boundary for both full discovery and verify-only —
        never the Harbor-specific path.
        """

        def _revalidate(conn):
            return self._target_source.revalidate_in_transaction(conn, subject)

        return _revalidate

    # ------------------------------------------------------------------
    # Vendor snapshot recheck
    # ------------------------------------------------------------------

    def _make_snapshot_recheck(self, adapter, subject):
        """A callable re-running the discovery snapshot for the Phase 5
        snapshot-change guard.

        Returns the referrer dicts (derived from canonical descriptors) or
        ``None`` on any failure/change — the caller treats a ``None`` as a
        changed snapshot and discards vendor trust.
        """

        def _recheck() -> list[tuple[dict[str, Any], str]] | None:
            try:
                primary = adapter.discover(subject)
            except Exception:
                return None
            if primary.status is not AdapterStatus.SUCCEEDED:
                return None
            refs = [
                (_descriptor_to_referrer_dict(d), d.discovery_method)
                for d in primary.value.descriptors
            ]
            if bool(self._config.evidence_allow_cosign_legacy_fallback):
                fb = adapter.discover_legacy_fallback(subject)
                if fb.status is AdapterStatus.SUCCEEDED:
                    refs.extend(
                        (_descriptor_to_referrer_dict(d), d.discovery_method)
                        for d in fb.value.descriptors
                    )
                elif fb.status in (AdapterStatus.FAILED_RETRYABLE,
                                   AdapterStatus.FAILED_PERMANENT):
                    return None
            return refs

        return _recheck