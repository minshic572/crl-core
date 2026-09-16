"""
Evidence discovery and CLI — Slice 4 / Phase G6 / P1-D.

Usage::

    cd control-plane
    python3 -m crl.evidence --config config.json --target oci:harbor.crl:5080/target-v3-cicd/target-v3-cicd@sha256:<hex>
    python3 -m crl.evidence --config config.json --artifact-id <artifact-id>
    python3 -m crl.evidence --config config.json --all
    python3 -m crl.evidence --config config.json --all --verify-only

Rules:
- --target, --artifact-id, --all are mutually exclusive.
- Uses a non-blocking evidence.lock to prevent concurrent discovery (the
  lock is acquired per subject inside the engine; a held lock yields a
  ``failed`` result with ``errorCode=evidence_busy``).
- stdout: one line of sanitized JSON result.
- Exit 0 on success/succeeded_with_warnings; 1 on failure (incl. evidence
  busy); 2 on config error.

P1-D: this module is the **CLI / programmatic compatibility assembly**.  The
actual discovery execution lives in :mod:`crl.evidence_discovery`
(:class:`~crl.evidence_discovery.EvidenceDiscoveryEngine`), target selection
in :mod:`crl.evidence_target_source`
(:class:`~crl.evidence_target_source.ManagedHarborEvidenceTargetSource`) and
OCI transport construction in :mod:`crl.adapters.oci_factory`.  This module
never directly constructs an ``OciEvidenceClient`` for the production
full-discovery path.

P1-E: the private facades below (``_find_target_artifacts`` /
``_revalidate_target_scope`` / ``_discover_artifact``) are **explicitly
non-production compatibility wrappers** retained only for historical
compat tests.  Production orchestration (``main`` /
``run_programmatic_evidence_discovery``) delegates straight to
:class:`EvidenceDiscoveryEngine` and never calls them; a call-graph guard in
``tests/test_core_provider_boundaries.py`` pins that boundary.  The former
``OciEvidenceClient``/``OciTransport`` re-exports and the lock/factory
aliases were removed in P1-E because no caller remained.

Phase G6 convergence: internal Harbor evidence targets come ONLY from the
current effective managed Harbor Project scope in SQLite.  Every subject is
synthesized from the fixed ``evidence.harbor_registry`` template + the managed
DB Repository path — no per-repo legacy ``evidence.oci_repositories`` entry,
no repository-only / scheme-guessing / cross-Origin fallback.  Targets are
re-validated before network work and again immediately before any projection
write (both through the same ``EvidenceTargetSource.revalidate`` contract).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable

from .adapters.contracts import AuthorizedArtifactSubject
from .adapters.oci_factory import build_oci_evidence_adapter
from .config import Config, ConfigError, load_config
from .database import connect, migrate, open_connection
from .evidence_discovery import (
    EvidenceDiscoveryEngine,
    _subject_repository_path,
)
from .evidence_target_source import ManagedHarborEvidenceTargetSource
from .object_store import ObjectStore
from .verifier_client import VerifierClient
from .shared import utcnow


# ---------------------------------------------------------------------------
# Managed-scope evidence target facade (Phase G6 / P1-D / P1-E)
# ---------------------------------------------------------------------------

# Aggregate cap for the managed-scope evidence target enumeration (passed
# explicitly to the target source so historical compat tests can bound it;
# P1-E keeps this for the retained compat facades).
_MAX_EVIDENCE_TARGETS = 5000


def _managed_target_source(config: Config) -> ManagedHarborEvidenceTargetSource:
    return ManagedHarborEvidenceTargetSource(
        db_path=config.db_path, config=config,
        max_targets=_MAX_EVIDENCE_TARGETS,
    )


def _subject_to_target_dict(
    config: Config, subject: AuthorizedArtifactSubject,
) -> dict[str, Any]:
    """Compatibility projection of a subject into the legacy target dict.

    Non-production helper backing the retained compat facades: the
    ``oci_entry`` is rebuilt from the fixed template + the subject's canonical
    repository path so historical compat tests keep working; the canonical
    fields (``target_key`` / ``scope_fingerprint`` / ``adapter_id`` /
    ``app_id``) are carried alongside for :func:`_subject_from_target_dict`.
    """
    template = config.evidence_harbor_registry
    if template is None:
        raise ValueError("evidence.harbor_registry template is not configured")
    repository_path = _subject_repository_path(subject)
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
    app_slug = ""
    with open_connection(config.db_path) as conn:
        row = conn.execute(
            "SELECT slug FROM applications WHERE id = ?",
            (subject.application_id,),
        ).fetchone()
        if row is not None:
            app_slug = row["slug"]
    return {
        "artifact_id": subject.artifact_id,
        "repository_uri": subject.repository_uri,
        "digest_hex": subject.digest_hex,
        "registry_origin": template["registry_origin"],
        "repository": repository_path,
        "oci_entry": oci_entry,
        "app_id": subject.application_id,
        "app_slug": app_slug,
        "target_key": subject.target_key,
        "scope_fingerprint": subject.scope_fingerprint,
        "adapter_id": subject.adapter_id,
    }


def _subject_from_target_dict(target: dict[str, Any]) -> AuthorizedArtifactSubject:
    return AuthorizedArtifactSubject(
        target_key=target["target_key"],
        artifact_id=target["artifact_id"],
        repository_uri=target["repository_uri"],
        digest_algorithm="sha256",
        digest_hex=target["digest_hex"],
        application_id=target["app_id"],
        adapter_id=target["adapter_id"],
        scope_fingerprint=target["scope_fingerprint"],
    )


def _find_target_artifacts(
    db_path: str,
    config: Config,
    target_key: str | None,
    artifact_id: str | None,
    all_targets: bool,
) -> list[dict[str, Any]]:
    """Find artifact(s) matching the requested target(s).

    P1-D/P1-E **non-production compatibility facade**: delegates to
    :class:`ManagedHarborEvidenceTargetSource` and projects the resulting
    subjects back into the legacy target dict shape.  Kept only for
    historical compat tests; production entry points never call it (guarded
    by tests/test_core_provider_boundaries.py).

    Entry semantics (Phase G6):
    - ``--artifact-id``: precisely load the Artifact and re-validate its
      current effective managed scope;
    - ``--target``: only accept a canonical Artifact target that the current
      managed scope can re-resolve;
    - ``--all``: enumerate only the Artifacts under the current effective
      managed Projects, stably ordered, deduplicated and bounded (overflow
      fails closed).

    Returns a list of target dicts compatible with ``_discover_artifact``, or
    an empty list when no artifact matches / is authorized.
    """
    source = _managed_target_source(config)
    if artifact_id:
        subjects = source.resolve_target(artifact_id=artifact_id)
    elif target_key:
        subjects = source.resolve_target(target_key=target_key)
    elif all_targets:
        subjects = source.enumerate_authorized()
    else:
        return []
    return [_subject_to_target_dict(config, s) for s in subjects]


# ---------------------------------------------------------------------------
# Scope revalidation facade
# ---------------------------------------------------------------------------

def _revalidate_target_scope(
    config: Config,
    target: dict[str, Any],
) -> str | None:
    """Re-validate the Artifact identity + current managed scope using the
    single production scope helper (P1-D: the same EvidenceTargetSource
    ``revalidate`` contract used by the engine).

    P1-E **non-production compatibility facade** kept for historical compat
    tests only; production entry points never call it (guarded).

    Returns a stable error code on failure or None when the target is still
    currently authorized.
    """
    subject = _subject_from_target_dict(target)
    return _managed_target_source(config).revalidate(subject)


# ---------------------------------------------------------------------------
# Engine assembly
# ---------------------------------------------------------------------------

def _make_oci_adapter_resolver(config: Config):
    """Resolve the bound AttestationSourceAdapter by ``subject.adapter_id``
    (server-side OCI factory; never constructs transports in Core)."""
    def _resolve(subject: AuthorizedArtifactSubject):
        return build_oci_evidence_adapter(config, subject)
    return _resolve


def _build_engine(
    config: Config,
    store: ObjectStore,
    verifier_client: VerifierClient | None,
    vendor_tool_factory: Callable[[str, frozenset[str]], Any] | None = None,
) -> EvidenceDiscoveryEngine:
    return EvidenceDiscoveryEngine(
        config=config,
        object_store=store,
        target_source=_managed_target_source(config),
        adapter_resolver=_make_oci_adapter_resolver(config),
        verifier_client=verifier_client,
        vendor_tool_factory=vendor_tool_factory,
    )


def _discover_artifact(
    config: Config,
    target: dict[str, Any],
    store: ObjectStore,
    verifier_client: VerifierClient | None,
    verify_only: bool = False,
    _vendor_tool_factory: Callable[[str, frozenset[str]], Any] | None = None,
) -> dict[str, Any]:
    """Discover evidence for a single artifact.

    P1-E **non-production compatibility facade**: reconstructs the authorized
    subject from the legacy target dict and delegates to
    :class:`EvidenceDiscoveryEngine`.  Returns the same sanitized JSON summary
    as the pre-P1-D implementation.  Kept for historical compat tests only;
    production entry points never call it (guarded).
    """
    subject = _subject_from_target_dict(target)
    engine = _build_engine(
        config, store, verifier_client, _vendor_tool_factory)
    return engine.discover(subject, verify_only=verify_only)


# ---------------------------------------------------------------------------
# Programmatic evidence discovery entry point (for background daemon)
# ---------------------------------------------------------------------------

def run_programmatic_evidence_discovery(config: Config) -> list[dict[str, Any]]:
    """Discover evidence for all artifacts in the current effective managed
    Harbor Project scope. Safe from a background thread.

    Does NOT run DB migrations.  Returns a list of result dicts.  Never
    raises — an evidence-target limit overflow fails closed as a stable
    failure entry instead of an exception.
    """
    if not config.evidence_enabled:
        return []

    store = ObjectStore(config.objects_dir, config.max_object_bytes)

    verifier_client = None
    if config.crl_verifier_token_env:
        verifier_client = VerifierClient(
            verifier_url=config.verifier_url,
            verifier_token=config.crl_verifier_token_env,
            timeout_seconds=config.evidence_verifier_timeout_seconds,
        )

    try:
        subjects = _managed_target_source(config).enumerate_authorized()
    except ValueError as exc:
        return [{
            "targetKey": "evidence:managed",
            "status": "failed",
            "errorCode": str(exc).split(":", 1)[0].strip(),
            "errorMessage": "managed-scope evidence target limit exceeded",
        }]

    engine = _build_engine(config, store, verifier_client, None)
    results: list[dict[str, Any]] = []
    for subject in subjects:
        result = engine.discover(subject, verify_only=False)
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="CRL Control Plane Evidence Discovery — Slice 4",
    )
    parser.add_argument(
        "--config", default=None,
        help="Path to config JSON file (default: $CRL_CONFIG or config.json)",
    )
    parser.add_argument(
        "--target", default=None,
        help="Specific OCI target: oci:<registry>/<repo>@sha256:<hex>",
    )
    parser.add_argument(
        "--artifact-id", default=None,
        help="Database artifact ID",
    )
    parser.add_argument(
        "--all", action="store_true", default=False,
        help="Discover evidence for all configured OCI repositories",
    )
    parser.add_argument(
        "--verify-only", action="store_true", default=False,
        help="Only re-verify, no OCI discovery",
    )
    args = parser.parse_args()

    # Mutual exclusivity.
    modes = [bool(args.target), bool(args.artifact_id), args.all]
    if sum(modes) != 1:
        print("error: exactly one of --target, --artifact-id, --all is required",
              file=sys.stderr)
        sys.exit(2)

    # Load config.
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    # Phase G6: the legacy per-repo evidence entries are deprecated.  Emit a
    # single generic warning (no URIs, credentials, env var values or raw
    # JSON); evidence discovery now uses the fixed registry template + the
    # managed Harbor Project scope.
    if config.legacy_evidence_repository_count > 0:
        print(
            "warning: evidence.oci_repositories is deprecated — evidence "
            "discovery now uses evidence.harbor_registry + the managed "
            "Harbor Project scope",
            file=sys.stderr,
        )

    if not config.evidence_enabled:
        print("error: evidence discovery is disabled in config", file=sys.stderr)
        sys.exit(2)

    # Run migrations.
    try:
        db_conn = connect(config.db_path)
    except Exception:
        print("DB CONNECT error: could not open database", file=sys.stderr)
        sys.exit(2)
    try:
        migrate(db_conn)
    except Exception:
        db_conn.close()
        print("DB MIGRATION error", file=sys.stderr)
        sys.exit(2)
    finally:
        db_conn.close()

    # Object store.
    store = ObjectStore(config.objects_dir, config.max_object_bytes)

    # Verifier client (optional).
    verifier_client = None
    if config.crl_verifier_token_env:
        verifier_client = VerifierClient(
            verifier_url=config.verifier_url,
            verifier_token=config.crl_verifier_token_env,
            timeout_seconds=config.evidence_verifier_timeout_seconds,
        )

    # Resolve target subjects.
    try:
        if args.artifact_id:
            subjects = _managed_target_source(config).resolve_target(
                artifact_id=args.artifact_id)
        elif args.target:
            subjects = _managed_target_source(config).resolve_target(
                target_key=args.target)
        else:
            subjects = _managed_target_source(config).enumerate_authorized()
    except ValueError as exc:
        code = str(exc).split(":", 1)[0]
        print(f"evidence_target_error: {code}", file=sys.stderr)
        sys.exit(1)

    if not subjects:
        print("error: no matching artifacts found", file=sys.stderr)
        sys.exit(1)

    engine = _build_engine(config, store, verifier_client, None)

    # Process each subject serially.
    results: list[dict[str, Any]] = []
    for subject in subjects:
        result = engine.discover(subject, verify_only=args.verify_only)
        results.append(result)

    # Print summary.
    output = json.dumps({"results": results}, ensure_ascii=False, sort_keys=True)
    print(output)

    has_failure = any(r.get("status") == "failed" for r in results)
    sys.exit(1 if has_failure else 0)


if __name__ == "__main__":
    main()