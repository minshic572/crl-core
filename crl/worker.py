"""
Worker — serial operation executor for Slice 5.

Usage::

    python -m crl.worker --config config.json --run-once
    python -m crl.worker --config config.json --loop
    python -m crl.worker --config config.json --recover-stale
    python -m crl.worker --config config.json --operation-id op_...

The Worker:
- Uses an exclusive file lock (data_dir/worker.lock) to prevent concurrent runs.
- Runs stale recovery on startup.
- Claims operations atomically with a lease token.
- Executes handler functions based on operation type.
- Writes terminal states and events.
- Heartbeats long-running operations.
- Handles SIGINT/SIGTERM for clean shutdown.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import signal
import sys
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import Config, ConfigError, load_config
from .config_facade import (
    BATCH_FAMILY_CONFIG_ATTRS,
    VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS,
    ConfigFacadeIncomplete,
    config_facade_incomplete_diagnostic,
    require_config_facade,
)
from .database import connect, migrate, open_connection
from .shared import utcnow


def _origin_authority(origin: str) -> str:
    """Return the canonical ``host[:port]`` authority of a server-fixed origin."""
    parsed = urlsplit(origin)
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host += f":{parsed.port}"
    return host


def _oci_repository_authority(repository_uri: str) -> str | None:
    """Return the lowercased authority of a canonical ``oci://`` Repository URI.

    The authority is exactly the server-fixed registry origin authority the
    v2 generic OCI factory binds into the Repository URI; it never comes from
    a request or an arbitrary URL.
    """
    if not isinstance(repository_uri, str):
        return None
    if not repository_uri.startswith("oci://"):
        return None
    rest = repository_uri[len("oci://"):]
    authority = rest.split("/", 1)[0]
    if not authority:
        return None
    return authority.lower()

class _EnvSecretResolver:
    """Resolve a server-configured secret selector from the process env.

    Selector names only ever reach this resolver; values stay in locals and
    are never logged, persisted or returned to a client.
    """

    def resolve(self, selector: str) -> str | None:
        if not selector:
            return None
        return os.environ.get(selector)


# Result-object write lease TTL (>= the longest expected tool run).
_RESULT_OBJECT_LEASE_TTL_SECONDS = 6 * 3600

# OCI Artifact/Repository-targeted operations whose dynamic managed project
# scope must be re-validated by the Worker before execution (Phase G2).
_OCI_OPERATION_TYPES = frozenset({
    "verify-artifact", "scan-image", "generate-image-sbom",
    "sign-evidence", "verify-upstream",
    "generate-artifact-sbom", "scan-artifact-vulnerabilities",
    "attest-crl-observation", "verify-evidence",
})

# Tier 0 periodic observation (design R3 §3): a fixed, non-configurable in-memory
# Worker cadence — no scheduler, process, thread, Operation or persistent state.
# It runs only from the main loop's idle branch, is bounded per round, and yields
# after each Repository once an Operation is queued (best effort; the pending
# Operation waits at most one bounded step).  The in-memory resume key is a
# canonical Repository identity, so the sweep continues from the first
# unattempted Repository on a later interval as the scope grows.
_TIER0_PERIODIC_REFRESH_INTERVAL_SECONDS = 3600.0
_TIER0_PERIODIC_REFRESH_MAX_REPOSITORIES = 256

# v2 Source sync scheduling (design R4 §2): fixed, non-configurable in-memory
# cadence.  Only the v2 Worker --loop starts it; a restart resets the round
# cursor, backoff and due timer to "startup complete + 900s" with no catch-up.
_SOURCE_SYNC_INTERVAL_SECONDS = 900.0
_SOURCE_SYNC_MAX_TARGETS_PER_ROUND = 8
_SOURCE_SYNC_BACKOFF_BASE_SECONDS = 900.0
_SOURCE_SYNC_BACKOFF_MAX_SECONDS = 3600.0
# 900 → 1800 → 3600; later failures stay capped rather than growing an
# unbounded integer exponent (audit B4).
_SOURCE_SYNC_BACKOFF_MAX_DOUBLINGS = 2
_SOURCE_SYNC_COLLECTORS = ("source-gitea", "source-github")
_SOURCE_SYNC_SKIP_STATUSES = frozenset({
    "skipped_backoff",
    "skipped_busy",
    "skipped_duplicate_repository",
    "skipped_application_missing",
    "skipped_unattributable_running",
})


@dataclass(slots=True, frozen=True)
class _SourceSyncTarget:
    target_key: str
    repository_uri: str
    collector: str
    application: str


@dataclass(slots=True)
class _SourceSyncRound:
    start: int
    targets: list[_SourceSyncTarget]
    index: int = 0
    attempts: int = 0
    op_credit_used: bool = False
    tier0_credit_used: bool = False


def _collect_source_sync_targets(config: Any) -> list[_SourceSyncTarget]:
    """Read configured Source targets without resolving any secret."""
    from .config_v2 import ValidatedConfigDocument
    from .github_source_sync import canonical_source_repository_uri

    doc = getattr(config, "_doc", None)
    if not isinstance(doc, ValidatedConfigDocument):
        return []
    targets: list[_SourceSyncTarget] = []
    for target in doc.targets:
        if target.kind != "source_repository" or target.source_locator is None:
            continue
        adapter = doc.adapter_by_id.get(target.adapter)
        if adapter is None:
            continue
        if adapter.kind == "gitea":
            collector = "source-gitea"
        elif adapter.kind == "github":
            collector = "source-github"
        else:
            continue
        targets.append(_SourceSyncTarget(
            target_key=target.key,
            repository_uri=canonical_source_repository_uri(doc, target),
            collector=collector,
            application=target.application,
        ))
    targets.sort(key=lambda t: (t.repository_uri, t.target_key))
    return targets


# ---------------------------------------------------------------------------
# Stable runtime-blocked messages (G5-R2 remediation)
# ---------------------------------------------------------------------------
# The Worker re-validates the Artifact identity + current managed/legacy scope
# and the current Operation type allowlist / feature gates before dispatch and
# again inside the terminal transaction.  Every failure is surfaced with a
# stable, sanitized message — never raw exception text, URL userinfo,
# Authorization, Token or response fragments.

def _runtime_blocked_message(code: str) -> str:
    _messages = {
        "operation_type_disabled": (
            "operation type is no longer allowed by config"
        ),
        "selection_operations_disabled": (
            "repository selection operations are disabled in config"
        ),
        "registry_credentials_unavailable": (
            "the registry credentials required to scan the target are not "
            "expressible from the fixed server document and environment"
        ),
        "tool_operations_disabled": (
            "local tool operations are disabled in config"
        ),
        "signing_disabled": (
            "evidence signing/attestation is disabled in config"
        ),
        "invalid_target": (
            "the operation target is not a canonical sha256 artifact"
        ),
        "target_not_found": (
            "the artifact no longer exists or its identity changed"
        ),
        "invalid_artifact_projection": (
            "the artifact identity is not canonical"
        ),
        "object_lease_lost": (
            "the persisted result object lease was reclaimed; the object may "
            "no longer exist"
        ),
        "target_not_allowed": (
            "the artifact repository is not in the authoritative scope"
        ),
        "managed_project_application_conflict": (
            "the artifact application conflicts with the authoritative "
            "application mapping"
        ),
        # Phase 3 — verify-upstream preflight/config-drift blocks.
        "upstream_invalid_request_payload": (
            "the upstream verification request payload is invalid"
        ),
        "upstream_not_configured": (
            "the trusted upstream is no longer configured"
        ),
        "upstream_target_not_allowed": (
            "the repository is not allowed for the trusted upstream"
        ),
        "upstream_fixed_repository_mismatch": (
            "the fixed upstream repository path no longer matches the "
            "stored declaration"
        ),
        "repository_path_required": (
            "the upstream repository path is missing"
        ),
        "repository_path_invalid_type": (
            "the upstream repository path is invalid"
        ),
        "repository_path_too_long": (
            "the upstream repository path is invalid"
        ),
        "repository_path_too_many_segments": (
            "the upstream repository path is invalid"
        ),
        "repository_path_invalid_segment": (
            "the upstream repository path is invalid"
        ),
        "repository_path_not_lowercase": (
            "the upstream repository path is invalid"
        ),
        "repository_path_control_character": (
            "the upstream repository path is invalid"
        ),
        "repository_path_uri_forbidden": (
            "the upstream repository path is invalid"
        ),
        "repository_path_registry_prefix_forbidden": (
            "the upstream repository path is invalid"
        ),
        "repository_path_tag_forbidden": (
            "the upstream repository path is invalid"
        ),
        "repository_path_digest_forbidden": (
            "the upstream repository path is invalid"
        ),
        "upstream_snapshot_drift": (
            "the upstream declaration or configuration changed during "
            "verification"
        ),
    }
    return _messages.get(
        code, "the operation target or its authorization is no longer valid")


def _runtime_blocked_result(code: str) -> dict[str, Any]:
    """Build a blocked Operation result for a runtime revalidation failure."""
    return {
        "status": "blocked",
        "error_code": code,
        "error_message": _runtime_blocked_message(code),
        "status_reason": "operation target or authorization no longer valid",
    }


class _LeaseLostRollback(Exception):
    """Internal: the lease was lost before the terminal state could be
    written, so a Phase G3 config write must not be committed."""


def _stable_validation_failure(exc: Exception) -> dict[str, str]:
    """Extract a stable error code from a validation ValueError without
    forwarding the raw exception text as an outward message.

    ``ValueError`` messages raised by the config request validators always
    start with a stable error code (``code: ...``); only the code is kept and
    the message is replaced with a fixed, sanitized phrase so no raw external
    value ever leaks into an Operation error_message.
    """
    text = str(exc)
    code = text.split(":", 1)[0].strip()
    return {
        "error_code": code or "invalid_target",
        "error_message": "invalid configuration request payload",
    }


# ---------------------------------------------------------------------------
# Phase G4 R7: strict, bounded inventory summary sanitizer
# ---------------------------------------------------------------------------
#
# The Operation result must be a sanitized, bounded JSON document.  The
# exception path uses fixed stable text (never an arbitrary exception
# string); the formal ``_sync_harbor_inventory()`` return is re-validated
# field-by-field so external Harbor text (e.g. Project names inside warnings)
# can never enter the result, event or error message.  The JSON is built from
# the structured, bounded fields and the encoded byte length is verified;
# if it ever exceeded the cap, warnings are dropped and the whole document is
# re-serialized — never sliced mid-JSON.

_INVENTORY_STATUSES = frozenset({"succeeded", "succeeded_with_warnings", "failed"})
_INVENTORY_FIXED_COLLECTOR = "harbor_inventory"
_INVENTORY_FIXED_TARGET = "harbor:inventory"
_INVENTORY_MAX_WARNINGS = 20
_INVENTORY_WARNING_MARKER = "an inventory data-quality warning was recorded during this sync"
_INVENTORY_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_INVENTORY_ERROR_CODE_FALLBACK = "harbor_inventory_sync_failed"


def _sanitize_inventory_summary(summary: Any) -> dict[str, Any]:
    """Normalize ``_sync_harbor_inventory()``'s return into a strict, bounded
    dict safe for ``result_json``.  Any unexpected type/value fails closed to
    a stable default instead of propagating external text."""
    if not isinstance(summary, dict):
        summary = {}
    collector = (
        _INVENTORY_FIXED_COLLECTOR
        if summary.get("collector") == _INVENTORY_FIXED_COLLECTOR
        else _INVENTORY_FIXED_COLLECTOR
    )
    target_key = (
        _INVENTORY_FIXED_TARGET
        if summary.get("targetKey") == _INVENTORY_FIXED_TARGET
        else _INVENTORY_FIXED_TARGET
    )
    status = summary.get("status")
    if status not in _INVENTORY_STATUSES:
        status = "failed"

    def _count(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        if value < 0:
            return None
        return value

    records_imported = _count(summary.get("recordsImported"))
    records_quarantined = _count(summary.get("recordsQuarantined"))

    warnings_raw = summary.get("warnings")
    warning_total = 0
    warnings: list[str] = []
    if isinstance(warnings_raw, list):
        warning_total = len(warnings_raw)
        # External Harbor text (Project names) never enters the result: only
        # a bounded number of fixed, stable markers plus a total count are
        # reported.
        warnings = [
            _INVENTORY_WARNING_MARKER
            for _ in range(min(warning_total, _INVENTORY_MAX_WARNINGS))
        ]

    error_code = summary.get("errorCode")
    if not isinstance(error_code, str) or not _INVENTORY_ERROR_CODE_RE.match(error_code):
        error_code = _INVENTORY_ERROR_CODE_FALLBACK

    return {
        "collector": collector,
        "targetKey": target_key,
        "status": status,
        "recordsImported": records_imported,
        "recordsQuarantined": records_quarantined,
        "warningCount": warning_total,
        "warnings": warnings,
        "errorCode": error_code,
    }


def _encode_inventory_result(summary: dict[str, Any], max_bytes: int) -> str:
    """Serialize the sanitized inventory summary as one whole JSON document
    whose encoded byte length never exceeds *max_bytes*.  If the warnings
    would overflow, they are dropped and the document is re-serialized whole —
    the JSON is never truncated mid-string."""
    import json as _json

    def _serialize(payload: dict[str, Any]) -> str:
        return _json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    encoded = _serialize(summary)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = dict(summary)
    compact["warnings"] = []
    compact["warningCount"] = 0
    encoded = _serialize(compact)
    if len(encoded.encode("utf-8")) > max_bytes:
        # The remaining fixed fields are tiny; this is a hard safety net.
        encoded = _serialize({
            "collector": _INVENTORY_FIXED_COLLECTOR,
            "targetKey": _INVENTORY_FIXED_TARGET,
            "status": "failed",
            "errorCode": _INVENTORY_ERROR_CODE_FALLBACK,
        })
    return encoded

# ---------------------------------------------------------------------------
# v0.1 Slice 1: repository-selection sync result encoding
# ---------------------------------------------------------------------------
# The per-target engine results are reduced to a strict, bounded document
# built ONLY from fixed/validated fields (repository/application were already
# normalized to a safe charset by the Operation contract).  Raw engine text
# never enters the result; error codes are re-validated against a stable
# pattern and fall back to a fixed code.

_SELECTION_RESULT_SCHEMA = "crl-repository-selection-sync-result-v1"
_SELECTION_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SELECTION_FALLBACK_CODE = "selection_sync_failed"
_SELECTION_MAX_TARGETS_IN_RESULT = 256


def _sanitize_selection_error_code(value: Any) -> str | None:
    if isinstance(value, str) and _SELECTION_ERROR_CODE_RE.match(value):
        return value
    return None


def _newly_included_scope_entries(
    conn: Any,
    managed_entries: list[tuple[str, str] | tuple[str, str, str | None]],
) -> list[tuple[str, str]]:
    """Return the canonical (repository_uri, application) entries not in scope.

    Entries may carry an optional nickname as the third element; it does not
    participate in the pre-INSERT difference or the Tier 0 trigger set.
    Runs on the terminal transaction's own connection BEFORE the scope rows
    are inserted, so it observes exactly the pre-Operation authoritative state.
    *managed_entries* is already deduplicated by canonical Repository URI, so
    the trigger set contains each newly included Repository exactly once even
    if a duplicate URI were ever delivered (defense in depth, B2/I6).
    """
    canonical_uris = [entry[0] for entry in managed_entries]
    if not canonical_uris:
        return []
    placeholders = ",".join("?" for _ in canonical_uris)
    rows = conn.execute(
        "SELECT repository_uri FROM scope_repositories "
        f"WHERE repository_uri IN ({placeholders})",
        canonical_uris,
    ).fetchall()
    existing = {row["repository_uri"] for row in rows}
    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    for entry in managed_entries:
        uri, application = entry[0], entry[1]
        if uri in existing or uri in seen:
            continue
        seen.add(uri)
        result.append((uri, application))
    return result


def _encode_selection_result(
    payload: dict[str, Any], max_bytes: int,
) -> str:
    """Serialize the bounded selection result; drop per-target rows first."""
    import json as _json

    def _serialize(value: dict[str, Any]) -> str:
        return _json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    encoded = _serialize(payload)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = dict(payload)
    compact["targets"] = []
    encoded = _serialize(compact)
    if len(encoded.encode("utf-8")) > max_bytes:
        encoded = _serialize({
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": payload.get("adapterId"),
            "status": "failed",
            "errorCode": _SELECTION_FALLBACK_CODE,
        })
    return encoded


def _encode_selection_event_details(
    payload: dict[str, Any], max_bytes: int,
) -> str:
    """Serialize the bounded terminal-event details (F02).

    The terminal event must carry the per-target ``repository/application/
    status/errorCode`` outcomes so a partial failure can be reconstructed from
    the Operation event ledger.  The document is fixed-shape and bounded: when
    the full per-target list would exceed the event byte budget, the target
    rows are dropped and ``targetsTruncated`` records how many were omitted;
    raw engine text never enters the document.
    """
    import json as _json

    def _serialize(value: dict[str, Any]) -> str:
        return _json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    encoded = _serialize(payload)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = dict(payload)
    compact["targets"] = []
    compact["targetsTruncated"] = len(payload.get("targets", []))
    encoded = _serialize(compact)
    if len(encoded.encode("utf-8")) > max_bytes:
        encoded = _serialize({
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": payload.get("adapterId"),
            "status": payload.get("status"),
            "targets": [],
            "targetsTruncated": len(payload.get("targets", [])),
        })
    return encoded

# ---------------------------------------------------------------------------
# File lock helpers
# ---------------------------------------------------------------------------

def _acquire_file_lock(lock_path: str) -> int | None:
    """Try to take an exclusive POSIX lock. Returns the fd, or None if held.

    The lock file persists across runs; ownership is the kernel's flock on the
    open file description, so a killed process releases it automatically and
    a stale file never blocks a new Worker (no unlink-based release, which
    would race a replacement inode).
    """
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    except OSError:
        return None
    try:
        os.fchmod(fd, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    return fd


def _release_file_lock(lock_path: str, fd: int) -> None:
    """Release the POSIX lock. The lock file is intentionally never unlinked."""
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------


class Worker:
    """Serial operation executor."""

    def __init__(self, config: Config):
        # Runtime load-bearing facade contract gate (R3-F1 / R4-F1): assert the
        # declared contract BEFORE the first facade read so a missing contract
        # attribute is attributed as the declared startup ``ConfigError``
        # instead of an unmapped ``ConfigFacadeIncomplete`` raised while
        # reading an earlier attribute.  Legacy facades without a declared
        # contract are unaffected.
        contract = getattr(type(config), "CONFIG_FACADE_CONTRACT_ATTRS", None)
        if contract is not None:
            try:
                require_config_facade(config, contract)
            except ConfigFacadeIncomplete as exc:
                raise ConfigError(
                    "config facade is incomplete: "
                    f"{config_facade_incomplete_diagnostic(exc)}"
                ) from exc

        self._config = config
        self._db_path = config.db_path
        doc = getattr(config, "_doc", None)
        if isinstance(config, _V2WorkerConfig) and doc is not None \
                and getattr(doc, "targets", ()):
            from .config_v2 import ConfigV2Error
            from .config_v2_assembly import require_target_applications
            with open_connection(self._db_path) as conn:
                try:
                    require_target_applications(conn, doc)
                except ConfigV2Error as exc:
                    raise ConfigError(str(exc)) from None
        self._running = True
        self._current_operation: str | None = None
        self._claimed_count = 0
        self._succeeded_count = 0
        self._failed_count = 0
        self._blocked_count = 0
        # Tier 0 periodic observation timing is process-memory only (design
        # §2.9): the first refresh is a full interval after Worker startup and a
        # crash/restart simply resets it — never a DB-derived immediate catch-up.
        import time as _time
        self._tier0_periodic_last_refresh = _time.monotonic()
        self._tier0_periodic_resume: str | None = None

        # v2 Source sync schedule/backoff state is process-memory only.  The
        # first due time is stamped when ``run_loop`` starts, never derived
        # from the database, and a restart simply resets it (design R4 §2).
        from .config_v2 import ValidatedConfigDocument
        self._source_sync_supported = isinstance(
            getattr(config, "_doc", None), ValidatedConfigDocument)
        self._source_sync_targets = _collect_source_sync_targets(config)
        self._source_sync_now = _time.monotonic
        self._source_sync_started = False
        self._source_sync_next_due: float | None = None
        self._source_sync_cursor = 0
        self._source_sync_round: _SourceSyncRound | None = None
        self._source_sync_backoff_until: dict[str, float] = {}
        self._source_sync_failure_counts: dict[str, int] = {}
        self._source_sync_runner = self._run_source_target
        duplicate_counts: dict[str, int] = {}
        for target in self._source_sync_targets:
            duplicate_counts[target.repository_uri] = (
                duplicate_counts.get(target.repository_uri, 0) + 1
            )
        self._source_sync_duplicate_uris = frozenset(
            uri for uri, count in duplicate_counts.items() if count > 1
        )

        # Validate required env vars.
        if not config.ops_enabled:
            raise ConfigError("operations.enabled is not set to true")

        # Verify worker-only secrets.
        if "verify-artifact" in config.ops_allowed_operation_types:
            if not config.verifier_token:
                raise ConfigError(
                    "CRL_VERIFIER_TOKEN must be set when verify-artifact is allowed"
                )
        if config.ops_gitea_dispatch_enabled:
            if not config.gitea_dispatch_token:
                raise ConfigError(
                    "GITEA_DISPATCH_TOKEN must be set when gitea_dispatch is enabled"
                )
        # Slice 6: sign-evidence requires signer and verifier tokens.
        if "sign-evidence" in config.ops_allowed_operation_types:
            if not config.signer_token:
                raise ConfigError(
                    "CRL_SIGNER_TOKEN must be set when sign-evidence is allowed"
                )
            if not config.verifier_token:
                raise ConfigError(
                    "CRL_VERIFIER_TOKEN must be set when sign-evidence is allowed"
                )
        # Phase E: attest-crl-observation also calls the independent Signer.
        if "attest-crl-observation" in config.ops_allowed_operation_types:
            if not config.signer_token:
                raise ConfigError(
                    "CRL_SIGNER_TOKEN must be set when attest-crl-observation is allowed"
                )
            if not config.verifier_token:
                raise ConfigError(
                    "CRL_VERIFIER_TOKEN must be set when attest-crl-observation is allowed"
                )

        # External-Origin Phase 4 (design §5.1): when vendor trust anchors are
        # configured, the Worker must fail closed unless the pinned Cosign
        # binary is present with the exact version.  Startup preflight only —
        # no vendor verification runs here (Phase 5).
        if config.trusted_vendors:
            self._vendor_cosign_startup_preflight(config)

        # Web process must not have worker-only secrets — skip; Worker is
        # standalone process.

        # Create operations temp directory.
        ops_tmp = Path(config.data_dir) / "operations" / "tmp"
        ops_tmp.mkdir(parents=True, exist_ok=True)

    def _vendor_cosign_startup_preflight(self, config: Config) -> None:
        """Fail closed unless the pinned Cosign binary is present and exact.

        Only runs when ``trusted_vendors`` is non-empty.  The binary is bound
        to the fixed worker-image path, the pinned version AND the current
        platform's fixed release asset SHA-256 (P1-1): a file that merely
        self-reports ``v3.1.2`` cannot pass.  A missing binary, wrong version,
        digest mismatch, timeout or execution error raises
        :class:`ConfigError` so the Worker never enters a state where vendor
        verification could be attempted without the fixed tool (design §5.1/
        §15 阶段 4).  No verification is performed here.
        """
        import shutil
        import tempfile

        from .vendor_verifier import CosignTool, VendorVerificationError

        workdir = Path(tempfile.mkdtemp(prefix="crl-cosign-preflight-"))
        try:
            tool = CosignTool(
                workdir=str(workdir),
                registry_authority=(
                    config.evidence_vendor_registry_authority
                ),
                timeout_seconds=config.evidence_vendor_cosign_timeout_seconds,
            )
            tool.assert_pinned_version()
        except VendorVerificationError as exc:
            raise ConfigError(
                "vendor cosign startup preflight failed "
                f"({exc.reason_code})"
            ) from None
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    # ----------------------------------------------------------------
    # Main loop
    # ----------------------------------------------------------------

    def _claimable_operation_types(self) -> frozenset[str] | None:
        """Management-only v2 deployments claim only management Operations.

        A valid v2 document with an empty/default ``operations`` block and no
        selection gate is a supported management-only deployment.  Tier 2
        types remain unclaimable in it instead of being claimed and blocked.
        Every other deployment keeps the pre-existing claim surface.
        """
        if not isinstance(self._config, _V2WorkerConfig):
            return None
        doc = getattr(self._config, "_doc", None)
        ops = getattr(doc, "operations", None)
        if ops is None or ops.declares_completion:
            return None
        if getattr(self._config, "ops_selection_enabled", False):
            return None
        from .operations.queue import MANAGEMENT_OPERATION_TYPES
        return MANAGEMENT_OPERATION_TYPES

    def _run_cycle(
        self, operation_id: str | None = None,
    ) -> tuple[bool, int]:
        """Start one worker run, claim at most one Operation, execute it.

        Returns ``(claimed, exit_code)``.  The idle side effects
        (reconciliation and the periodic Tier 0 trigger) are the caller's
        responsibility so the loop can interleave source-sync credits.
        """
        from .operations.queue import claim_next, start_worker_run

        start_claimed = self._claimed_count
        start_succeeded = self._succeeded_count
        start_failed = self._failed_count
        start_blocked = self._blocked_count

        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                run_id = start_worker_run(conn, self._config.ops_worker_id)
                conn.commit()
            except Exception:
                conn.rollback()
                raise

        try:
            with open_connection(self._db_path) as conn:
                claimed = claim_next(
                    conn,
                    self._config.ops_worker_id,
                    self._config.ops_lease_seconds,
                    operation_id=operation_id,
                    claimable_types=self._claimable_operation_types(),
                )
        except Exception as exc:
            self._stop_worker_run(
                run_id, start_claimed, start_succeeded,
                start_failed, start_blocked, status="failed",
                error_code="worker_claim_error",
                error_message=str(exc)[:1024],
            )
            raise

        if claimed is None:
            self._stop_worker_run(
                run_id, start_claimed, start_succeeded,
                start_failed, start_blocked,
            )
            return False, 0

        self._current_operation = claimed["id"]
        self._claimed_count += 1

        try:
            exit_code = self._execute(claimed)
            # An ordinary Operation (child or otherwise) just finished —
            # reconcile the active Artifact Evidence Batch and enqueue its
            # next windowed wave of child Operations (best-effort).
            self._reconcile_artifact_evidence_batches()
            return True, exit_code
        except Exception as exc:
            self._stop_worker_run(
                run_id, start_claimed, start_succeeded,
                start_failed, start_blocked, status="failed",
                error_code="worker_execution_error",
                error_message=str(exc)[:1024],
            )
            raise
        finally:
            if "exit_code" in locals():
                self._stop_worker_run(
                    run_id, start_claimed, start_succeeded,
                    start_failed, start_blocked,
                )
            self._current_operation = None

    def run_once(self, operation_id: str | None = None) -> int:
        """Claim and execute one operation. Returns exit code.

        Single-shot/default/recover modes never execute source sync.
        """
        claimed, exit_code = self._run_cycle(operation_id)
        if claimed:
            return exit_code
        # No queued operations.  Reconcile the active Artifact Evidence Batch
        # so a crash-mid-materialize Batch is recovered even when the Worker is
        # idle (RR-01): the coordinator either completes the incomplete
        # materialization or terminates the Batch.
        self._reconcile_artifact_evidence_batches()
        # The idle branch is the single periodic Tier 0 trigger: no queued
        # Operation and ``claim_next`` returned None.  The sweep is
        # best-effort and time-gated: reconciliation may refill the queue just
        # after this point, in which case at most one Repository is observed
        # before the sweep yields.  It is never invoked from the HTTP request
        # thread (design R3 §1/§2.2/§3).
        self._maybe_run_tier0_periodic_refresh()
        return exit_code

    def _stop_worker_run(
        self,
        run_id: str,
        start_claimed: int,
        start_succeeded: int,
        start_failed: int,
        start_blocked: int,
        *,
        status: str = "stopped",
        error_code: str | None = None,
        error_message: str | None = None,
    ) -> None:
        """Best-effort worker run finalization."""
        from .operations.queue import stop_worker_run

        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                stop_worker_run(
                    conn,
                    run_id,
                    status=status,
                    error_code=error_code,
                    error_message=error_message,
                    claimed=self._claimed_count - start_claimed,
                    succeeded=self._succeeded_count - start_succeeded,
                    failed=self._failed_count - start_failed,
                    blocked=self._blocked_count - start_blocked,
                )
                conn.commit()
            except Exception:
                conn.rollback()

    def run_loop(self) -> int:
        """Continuously claim and execute operations. Returns exit code."""
        # Register signal handlers for clean shutdown.
        self._setup_signal_handlers()
        # Source sync exists only in the v2 --loop path.  Startup/default/
        # --run-once/--recover-stale never reach this method.
        self._source_sync_start()

        while self._running:
            exit_code = self._run_loop_iteration()

            if exit_code != 0 and exit_code != 0:
                pass  # keep looping on execution failures

        # Signal handler caught shutdown — mark current operation.
        if self._current_operation is not None:
            with open_connection(self._db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    now = utcnow()
                    conn.execute(
                        """UPDATE operations
                           SET status = 'failed',
                               error_code = 'worker_shutdown',
                               error_message = 'worker was shut down mid-execution',
                               finished_at = ?,
                               updated_at = ?,
                               lease_token = NULL,
                               lease_expires_at = NULL
                           WHERE id = ? AND status = 'running'""",
                        (now, now, self._current_operation),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()

        return 0

    # ----------------------------------------------------------------
    # v2 Source sync scheduling (design R4 §2)
    # ----------------------------------------------------------------

    def _should_idle_wait(self) -> bool:
        """Whether this decision point has no claimable work and no due timer.

        Read-only: it must not claim, create a Worker run, or mutate the
        queue.  Only a claimable Operation, a due source round, or a due
        Tier 0 sweep bypasses the idle wait.
        """
        return (
            not self._has_claimable_work()
            and not self._source_sync_pending_now()
            and not self._tier0_periodic_due()
        )

    def _run_loop_iteration(self) -> int:
        """One serial decision point of the source/Tier 0/Operation table."""
        if self._should_idle_wait():
            # Preserve the existing idle Artifact Evidence Batch recovery even
            # though the idle path no longer claims or writes a Worker run.
            self._reconcile_artifact_evidence_batches()
            if self._has_claimable_work():
                # Reconciliation produced work: return without sleeping so the
                # next decision can claim it.
                return 0
            # Wait BEFORE claim_next / worker_run creation.  An unclaimable
            # queued row is not work and must not cause a claim attempt or a
            # persistent worker run (R4 S1, audits B5/B5-R2).
            import time as _time
            _time.sleep(5)
            return 0
        now = self._source_sync_now()
        if self._source_sync_pending(now):
            round_state = self._source_sync_round
            assert round_state is not None
            # Tier 0 already used its one credit for this target: the source
            # target must be serviced next, with no Operation inserted.
            if round_state.tier0_credit_used:
                self._source_sync_attempt_next_target(now)
                return 0
            if not round_state.op_credit_used:
                claimed, exit_code = self._run_cycle()
                if claimed:
                    round_state.op_credit_used = True
                    return exit_code
            if not round_state.tier0_credit_used \
                    and self._tier0_periodic_due():
                self._maybe_run_tier0_periodic_refresh()
                round_state.tier0_credit_used = True
                return 0
            self._source_sync_attempt_next_target(now)
            return 0

        claimed, exit_code = self._run_cycle()
        if claimed:
            # The Operation may have spanned the source due point.  Its
            # terminal work consumes this target's Operation credit, so the
            # next decision services a source target and never claims the next
            # queued Operation first.
            self._source_sync_mark_crossed_due(op_used=True)
            return exit_code
        self._reconcile_artifact_evidence_batches()
        tier0_ran = self._maybe_run_tier0_periodic_refresh()
        if tier0_ran:
            # A Tier 0 sweep that spans the due point consumes its credit; the
            # next decision services the source target before any Operation.
            self._source_sync_mark_crossed_due(tier0_used=True)
        return exit_code

    def _source_sync_mark_crossed_due(
        self, *, op_used: bool = False, tier0_used: bool = False,
    ) -> None:
        """Count an in-flight task against the source due point it crossed.

        The just-finished Operation/Tier 0 started while source was not
        pending.  If the clock has now crossed the due point, create the round
        once and mark the task's credit so the next decision services exactly
        one source target before any further Operation claim.
        """
        now = self._source_sync_now()
        if not self._source_sync_pending(now):
            return
        round_state = self._source_sync_round
        if round_state is None:
            return
        if op_used:
            round_state.op_credit_used = True
        if tier0_used:
            round_state.tier0_credit_used = True

    def _source_sync_start(self) -> None:
        if not self._source_sync_supported:
            self._source_sync_started = False
            return
        now = self._source_sync_now()
        self._source_sync_started = True
        self._source_sync_next_due = now + _SOURCE_SYNC_INTERVAL_SECONDS
        self._source_sync_cursor = 0
        self._source_sync_round = None
        self._source_sync_backoff_until.clear()
        self._source_sync_failure_counts.clear()

    def _source_sync_pending_now(self) -> bool:
        if not self._source_sync_started:
            return False
        if self._source_sync_round is not None:
            return True
        next_due = self._source_sync_next_due
        return next_due is not None and self._source_sync_now() >= next_due

    def _source_sync_pending(self, now: float) -> bool:
        if not self._source_sync_started:
            return False
        if self._source_sync_round is not None:
            return True
        if self._source_sync_next_due is None or now < self._source_sync_next_due:
            return False
        total = len(self._source_sync_targets)
        if total == 0:
            # A zero-target round completes immediately and reschedules.
            self._source_sync_next_due = now + _SOURCE_SYNC_INTERVAL_SECONDS
            self._source_sync_cursor = 0
            return False
        if self._source_sync_cursor >= total:
            self._source_sync_cursor = 0
        start = self._source_sync_cursor
        window = self._source_sync_targets[
            start:start + _SOURCE_SYNC_MAX_TARGETS_PER_ROUND
        ]
        self._source_sync_round = _SourceSyncRound(start=start, targets=window)
        return True

    def _source_sync_attempt_next_target(self, now: float) -> None:
        round_state = self._source_sync_round
        if round_state is None:
            return
        now = self._source_sync_now()
        if round_state.index >= len(round_state.targets):
            self._source_sync_complete_round(now)
            return
        target = round_state.targets[round_state.index]
        round_state.index += 1
        round_state.attempts += 1
        self._source_sync_service_target(target, now)
        round_state.op_credit_used = False
        round_state.tier0_credit_used = False
        if round_state.attempts >= _SOURCE_SYNC_MAX_TARGETS_PER_ROUND \
                or round_state.index >= len(round_state.targets):
            self._source_sync_complete_round(self._source_sync_now())

    def _source_sync_complete_round(self, now: float) -> None:
        round_state = self._source_sync_round
        total = len(self._source_sync_targets)
        if round_state is not None and total:
            self._source_sync_cursor = (
                round_state.start + round_state.attempts
            ) % total
        else:
            self._source_sync_cursor = 0
        self._source_sync_round = None
        self._source_sync_next_due = now + _SOURCE_SYNC_INTERVAL_SECONDS

    def _source_sync_service_target(
        self, target: _SourceSyncTarget, now: float,
    ) -> None:
        if target.repository_uri in self._source_sync_duplicate_uris:
            self._source_sync_log(
                target, "skipped_duplicate_repository",
                "source_sync_duplicate_repository",
            )
            return
        if not self._source_application_available(target.application):
            self._source_sync_log(
                target, "skipped_application_missing")
            return
        if self._source_sync_backoff_until.get(
                target.repository_uri, 0.0) > now:
            self._source_sync_log(target, "skipped_backoff")
            return
        preflight, expected_stale_run_id = self._source_running_preflight(target)
        if preflight is not None:
            self._source_sync_log(target, preflight)
            return

        from .github_source_sync import expected_stale_source_run

        try:
            with expected_stale_source_run(expected_stale_run_id):
                result = self._source_sync_runner(target, now)
        except Exception as exc:
            text = str(exc)
            code = (
                "source_credentials_missing"
                if "secret is missing" in text
                else "source_sync_failed"
            )
            result = {
                "status": "failed",
                "errorCode": code,
                "errorMessage": "source sync failed",
            }

        status = str(result.get("status", "failed"))
        if status == "succeeded" or status == "succeeded_with_warnings":
            self._source_sync_backoff_until.pop(target.repository_uri, None)
            self._source_sync_failure_counts.pop(target.repository_uri, None)
            self._source_sync_log(target, status)
            return
        if status in _SOURCE_SYNC_SKIP_STATUSES:
            self._source_sync_log(target, status)
            return

        failures = self._source_sync_failure_counts.get(
            target.repository_uri, 0) + 1
        self._source_sync_failure_counts[target.repository_uri] = failures
        exponent = min(
            failures - 1, _SOURCE_SYNC_BACKOFF_MAX_DOUBLINGS)
        delay = min(
            _SOURCE_SYNC_BACKOFF_BASE_SECONDS * (2 ** exponent),
            _SOURCE_SYNC_BACKOFF_MAX_SECONDS,
        )
        self._source_sync_backoff_until[target.repository_uri] = now + delay
        code = result.get("errorCode")
        if not isinstance(code, str) or not re.match(
                r"^[a-z][a-z0-9_]{0,63}$", code):
            code = "source_sync_failed"
        self._source_sync_log(target, "failed", code)

    def _source_application_available(self, application: str) -> bool:
        from .application_identity import DEFAULT_APPLICATION

        if application == DEFAULT_APPLICATION:
            return True
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT 1 FROM applications WHERE slug = ?",
                (application,),
            ).fetchone()
        return row is not None

    def _source_running_preflight(
        self, target: _SourceSyncTarget,
    ) -> tuple[str | None, str | None]:
        """Return ``(skip_status, expected_stale_run_id)``.

        No running row means a normal claim.  A single attributable stale
        running row returns its identity so the claim transaction can prove it
        is still the same running/stale owner before taking over.  A non-stale
        or unattributable running row is a skip.
        """
        rows = self._source_running_rows(target.repository_uri)
        if not rows:
            return None, None
        if len(rows) != 1:
            return "skipped_unattributable_running", None

        from datetime import datetime, timezone

        from .imports import (
            _is_stale_started,
            SOURCE_STALE_AFTER_SECONDS,
        )

        # Ownership is per canonical URI across BOTH source collectors; a
        # running row owned by the other provider is the same busy/stale
        # owner, not an unrelated row.
        started = _is_stale_started(
            rows[0]["started_at"],
            datetime.now(timezone.utc),
            SOURCE_STALE_AFTER_SECONDS,
        )
        if started:
            return None, rows[0]["id"]
        return "skipped_busy", None

    def _source_running_rows(self, repository_uri: str) -> list[Any]:
        placeholders = ",".join("?" for _ in _SOURCE_SYNC_COLLECTORS)
        with open_connection(self._db_path) as conn:
            rows = conn.execute(
                "SELECT id, collector, started_at FROM sync_runs "
                "WHERE target_key = ? AND status = 'running' "
                f"AND collector IN ({placeholders}) "
                "ORDER BY started_at ASC, id ASC",
                (repository_uri, *_SOURCE_SYNC_COLLECTORS),
            ).fetchall()
        return rows

    def _source_sync_log(
        self, target: _SourceSyncTarget, status: str,
        error_code: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "event": "source_sync",
            "collector": target.collector,
            "targetKey": target.target_key,
            "repositoryUri": target.repository_uri,
            "status": status,
        }
        if error_code is not None:
            payload["errorCode"] = error_code
        print(json.dumps(payload, ensure_ascii=False), file=sys.stdout)

    def _run_source_target(
        self, target: _SourceSyncTarget, now: float,
    ) -> dict[str, Any]:
        from .github_source_sync import run_source_ci_sync

        doc = getattr(self._config, "_doc", None)
        resolver = _EnvSecretResolver()
        return run_source_ci_sync(
            doc, target.target_key, self._db_path, resolver,
        )

    def recover_stale(self) -> int:
        """Recover stale operations only. Returns exit code."""
        from .operations.queue import recover_stale

        with open_connection(self._db_path) as conn:
            recovered = recover_stale(
                conn, self._config.ops_stale_running_after_seconds,
            )
            if recovered:
                print(json.dumps({
                    "status": "recovered",
                    "count": len(recovered),
                    "operation_ids": recovered,
                }))
            else:
                print(json.dumps({"status": "no_stale_operations"}))

        return 0

    # ----------------------------------------------------------------
    # Execution
    # ----------------------------------------------------------------

    def _execute(self, claimed: dict[str, Any]) -> int:
        """Execute an operation by type."""
        from .operations.queue import (
            finish_operation, heartbeat, get_event_count,
        )

        op_type = claimed["operation_type"]

        # F4: the claim transaction already acquired the lease AND evaluated
        # eligibility atomically.  A rejected claim is already terminal (zero
        # Verifier calls, zero per-evidence rows), so no handler may run and no
        # second terminal write may happen here.
        if claimed.get("precommit_error"):
            self._failed_count += 1
            return 1

        # Start heartbeat thread.
        import threading
        import time

        hb_stop = threading.Event()

        def _heartbeat_loop():
            while not hb_stop.is_set():
                hb_stop.wait(self._config.ops_heartbeat_interval_seconds)
                if hb_stop.is_set():
                    break
                with open_connection(self._db_path) as hb_conn:
                    try:
                        ok = heartbeat(
                            hb_conn,
                            claimed["id"],
                            claimed["lease_token"],
                            self._config.ops_lease_seconds,
                        )
                        if not ok:
                            # Lease lost — stop execution.
                            hb_stop.set()
                    except Exception:
                        pass  # Don't crash heartbeat on transient DB issues.

        hb_thread = threading.Thread(target=_heartbeat_loop, daemon=True)
        hb_thread.start()

        exit_code = 0
        try:
            from .operations.queue import MANAGEMENT_OPERATION_TYPES
            # Phase G2: re-validate the managed project scope for OCI
            # operations before any handler runs.  The Worker never trusts the
            # creation-time scope state — a revoked scope blocks the operation
            # without calling any external tool or writing any projection.
            inactive_block = self._repository_inactive_preflight(
                claimed, op_type)
            if op_type in MANAGEMENT_OPERATION_TYPES:
                result = self._management_preflight(claimed, op_type)
            elif inactive_block is not None:
                result = inactive_block
            else:
                selection_block = self._selection_gate_preflight(op_type)
                if selection_block is not None:
                    result = selection_block
                else:
                    scope_block = self._managed_scope_preflight(claimed, op_type)
                    if scope_block is not None:
                        result = scope_block
                    elif op_type == "verify-artifact":
                        result = self._handle_verify_artifact(claimed)
                    elif op_type == "sign-evidence":
                        result = self._handle_sign_evidence(claimed)
                    elif op_type in ("scan-source", "trusted-build"):
                        result = self._handle_gitea_dispatch(claimed, op_type)
                    elif op_type == "scan-image":
                        result = self._handle_scan_image(claimed)
                    elif op_type == "generate-image-sbom":
                        result = self._handle_generate_image_sbom(claimed)
                    elif op_type == "generate-artifact-sbom":
                        result = self._handle_generate_artifact_sbom(claimed)
                    elif op_type == "scan-artifact-vulnerabilities":
                        result = self._handle_scan_artifact_vulnerabilities(claimed)
                    elif op_type == "verify-upstream":
                        result = self._handle_verify_upstream(claimed)
                    elif op_type == "verify-evidence":
                        result = self._handle_verify_evidence(claimed)
                    elif op_type == "attest-crl-observation":
                        result = self._handle_attest_crl_observation(claimed)
                    elif op_type == "complete-artifact-evidence-batch":
                        result = self._handle_complete_artifact_evidence_batch(claimed)
                    elif op_type == "sync-repository-selection":
                        result = self._handle_sync_repository_selection(claimed)
                    else:
                        result = {
                            "status": "failed",
                            "error_code": "unsupported_operation_type",
                            "error_message": f"unknown operation type: {op_type}",
                        }
        except ConfigFacadeIncomplete as exc:
            # R4-F1: a missing declared config-facade attribute anywhere in the
            # preflight or handler region converges to the stable, attributable
            # ``config_facade_incomplete`` terminal result instead of a generic
            # ``worker_execution_error``.
            diagnostic = config_facade_incomplete_diagnostic(exc)
            result = {
                "status": "failed",
                "error_code": exc.code,
                "error_message": f"worker execution failed: {diagnostic}",
                "status_reason": diagnostic,
            }
        except Exception:
            # G5-R4: never persist or log the raw exception text.  An
            # unexpected failure from a tool / Signer / Verifier / upstream
            # network call could carry URL userinfo, Authorization, Token or
            # response fragments — truncation is not sanitization.  Only a
            # fixed, stable message and code reach the Operation / events.
            result = {
                "status": "failed",
                "error_code": "worker_execution_error",
                "error_message": "worker execution failed unexpectedly",
            }
        finally:
            hb_stop.set()
            hb_thread.join(timeout=5)

        # Write terminal state — verifier handler returns extra fields for
        # atomic writing in the same transaction.
        # Tier 0 discriminator: the repositories this Operation newly includes
        # (pre-INSERT difference inside the terminal transaction), captured
        # here so only they are confirmed after commit.  Empty for every other
        # Operation and for a re-run over already-managed repositories.
        newly_included_entries: list[tuple[str, str]] = []
        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if op_type in ("verify-evidence", "attest-crl-observation") \
                        and not self._lease_still_owned(conn, claimed):
                    raise _LeaseLostRollback()
                event_count = get_event_count(conn, claimed["id"])
                max_events = self._config.ops_max_events_per_operation
                if event_count >= max_events:
                    pass  # Don't add more events.

                if op_type in MANAGEMENT_OPERATION_TYPES \
                        and result.get("status") == "succeeded":
                    result = self._apply_management_operation_tx(
                        conn, claimed)

                # Phase G2/G5-R2: re-validate the Artifact identity + current
                # managed/legacy scope and the current Operation authorization
                # on THIS connection, after the external handler returned.  If
                # the Artifact identity changed, the Project was disabled /
                # became not_visible, the Application was removed, a legacy
                # target was removed from the allowlist or the Operation type
                # was revoked while Trivy / Signer / Verifier ran, the
                # operation is blocked and every candidate projection below is
                # skipped.  Overwriting `result` with a blocked dict (without
                # the projection keys) is what makes each "if X in result"
                # guard below a no-op.
                if op_type == "verify-evidence":
                    runtime_code = None
                else:
                    runtime_code = self._managed_scope_recheck_in_tx(
                        conn, claimed, op_type)
                post_call = (
                    op_type == "verify-evidence"
                    and bool(result.get("per_evidence_records")))
                if runtime_code is not None and not post_call:
                    result = {
                        "status": "blocked",
                        "error_code": runtime_code,
                        "error_message": _runtime_blocked_message(runtime_code),
                        "status_reason": (
                            "operation target or authorization no longer valid"
                        ),
                        "event_message": (
                            f"operation target or authorization invalid: "
                            f"{runtime_code}"
                        ),
                        "event_details_json": "{}",
                    }
                if op_type == "attest-crl-observation" \
                        and isinstance(result.get("precise_attestation"), dict):
                    recheck_code = self._attest_precise_terminal_recheck(
                        conn, claimed, result,
                        current_basis=self._precise_expected_basis(),
                        objects_dir=self._config.objects_dir)
                    if recheck_code is not None:
                        result = self._attest_precise_failure_result(
                            claimed, result, recheck_code)
                if op_type in ("verify-evidence", "attest-crl-observation") \
                        and ("per_evidence_records" in result
                             or "manifest_result" in result):
                    pending_object = None
                    signed = result.get("signed_manifest_object")
                    if isinstance(signed, dict):
                        pending_object = signed.get("signature_object_sha256")
                    recheck_code = self._verify_evidence_terminal_recheck(
                        conn, claimed, result,
                        pending_object_sha256=pending_object)
                    if recheck_code is not None:
                        result = {
                            "status": "failed",
                            "error_code": recheck_code,
                            "error_message": _runtime_blocked_message(
                                recheck_code),
                            "per_evidence_records": result.get(
                                "per_evidence_records", []),
                            "result_json": result.get("result_json"),
                            "manifest_result": result.get("manifest_result"),
                            "event_message": (
                                "per-evidence verification object/set changed "
                                f"before terminal commit: {recheck_code}"),
                            "event_details_json": "{}",
                        }

                # Phase 3: after the external OCI fetch, re-validate the
                # upstream config / canonical path / mode / targets / digest on
                # this transaction connection before any declaration or origin
                # projection may be written (design §8.4).  The recheck rebuilds
                # the authoritative snapshot and requires it to be byte-for-byte
                # identical to the pre-network execution snapshot — a legal
                # A→B drift blocks the write so A's network outcome is never
                # recorded next to B's identity.
                elif (op_type == "verify-upstream"
                      and "upstream_origin" in result):
                    snapshot, upstream_code = (
                        self._upstream_verify_terminal_recheck(
                            conn, claimed,
                            result.get("upstream_snapshot")))
                    if upstream_code is not None:
                        result = {
                            "status": "blocked",
                            "error_code": upstream_code,
                            "error_message": _runtime_blocked_message(
                                upstream_code),
                            "status_reason": (
                                "upstream configuration or declaration is no "
                                "longer valid"
                            ),
                            "event_message": (
                                f"upstream configuration or declaration "
                                f"invalid: {upstream_code}"
                            ),
                            "event_details_json": "{}",
                        }
                    else:
                        # The writer consumes only this terminal-verified
                        # snapshot — never the handler's un-compared dict.
                        result["upstream_snapshot"] = snapshot

                # Z2: release-and-verify the result-object write lease on THIS
                # terminal-transaction connection.  A reclaimed lease means the
                # cleaner may have removed the object, so the reference must
                # not be committed (fail closed).
                lease_code = self._recheck_result_object_lease(conn, result)
                if lease_code is not None:
                    result = {
                        "status": "blocked",
                        "error_code": lease_code,
                        "error_message": _runtime_blocked_message(lease_code),
                        "status_reason": (
                            "result object lease was reclaimed before commit"
                        ),
                        "event_message": (
                            f"result object not committed: {lease_code}"
                        ),
                        "event_details_json": "{}",
                    }

                # If the handler produced a verification record or dispatch
                # record, write it now inside the same transaction.
                if "verification_record" in result:
                    vr = result["verification_record"]
                    conn.execute(
                        """INSERT OR IGNORE INTO verification_records
                           (id, artifact_id, verifier_id, verifier_url_origin,
                            trust_policy_digest, verification_kind,
                            trust_anchor_digest, status, verified_at,
                            evidence_id, error_code, error_message,
                            details_json)
                           VALUES (?, ?, ?, ?, ?, 'fixed-policy', ?, ?, ?, ?,
                                   ?, ?, ?)""",
                        (
                            vr["id"], vr["artifact_id"],
                            vr["verifier_id"], vr["verifier_url_origin"],
                            vr["trust_policy_digest"],
                            vr.get("trust_anchor_digest",
                                   vr.get("trust_policy_digest", "")),
                            vr["status"], vr["verified_at"], vr["evidence_id"],
                            vr["error_code"], vr["error_message"],
                            vr["details_json"],
                        ),
                    )
                if "dispatch_record" in result:
                    dr = result["dispatch_record"]
                    conn.execute(
                        """INSERT OR IGNORE INTO operation_dispatch_records
                           (id, operation_id, provider, repository_id, workflow_id,
                            ref, commit_sha, request_sha256, status, external_run_id,
                            external_url, dispatched_at, error_code, error_message,
                            response_summary_json)
                           VALUES (?, ?, 'gitea', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            dr["id"], dr["operation_id"],
                            dr["repository_id"], dr["workflow_id"],
                            dr["ref"], dr["commit_sha"], dr["request_sha256"],
                            dr["status"], dr["external_run_id"],
                            dr["external_url"], dr["dispatched_at"],
                            dr["error_code"], dr["error_message"],
                            dr["response_summary_json"],
                        ),
                    )
                if "result_object_record" in result:
                    ro = result["result_object_record"]
                    conn.execute(
                        """INSERT OR IGNORE INTO operation_result_objects
                           (id, operation_id, artifact_id, result_kind, media_type,
                            sha256, size_bytes, storage_uri, created_at, summary_json)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            ro["id"], ro["operation_id"],
                            ro["artifact_id"], ro["result_kind"],
                            ro["media_type"], ro["sha256_hex"],
                            ro["size_bytes"], ro["storage_uri"],
                            ro["created_at"], ro["summary_json"],
                        ),
                    )

                # Phase D: CRL Observation evidence record.  Written inside the
                # same terminal transaction so the raw object (written earlier)
                # and its DB projection commit atomically with the operation
                # terminal state.
                if "evidence_entry" in result:
                    ee = result["evidence_entry"]
                    conn.execute(
                        "INSERT INTO evidence_records "
                        "(id, artifact_id, application_id, subject_kind, subject_uri, "
                        "subject_digest_algorithm, subject_digest_hex, predicate_type, "
                        "producer_id, producer_name, producer_version, discovery_method, "
                        "referrer_digest, referrer_media_type, "
                        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
                        "statement_sha256, statement_size_bytes, statement_storage_uri, "
                        "statement_media_type, observed_at, last_seen_at, status, "
                        "summary_json, signature_profile, signature_identity, "
                        "crl_tool_name, crl_tool_version, crl_vuln_db_version, "
                        "crl_scan_db_ref, crl_config_digest, crl_started_at, crl_finished_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(artifact_id, predicate_type, producer_id, statement_sha256) "
                        "DO UPDATE SET "
                        "last_seen_at = excluded.last_seen_at, "
                        "crl_tool_name = COALESCE(excluded.crl_tool_name, evidence_records.crl_tool_name), "
                        "crl_tool_version = COALESCE(excluded.crl_tool_version, evidence_records.crl_tool_version), "
                        "crl_vuln_db_version = COALESCE(excluded.crl_vuln_db_version, evidence_records.crl_vuln_db_version), "
                        "crl_scan_db_ref = COALESCE(excluded.crl_scan_db_ref, evidence_records.crl_scan_db_ref), "
                        "crl_config_digest = COALESCE(excluded.crl_config_digest, evidence_records.crl_config_digest)",
                        (
                            ee["id"], ee["artifact_id"],
                            ee.get("application_id"),
                            ee["subject_kind"], ee["subject_uri"],
                            ee["subject_digest_algorithm"], ee["subject_digest_hex"],
                            ee["predicate_type"], ee["producer_id"],
                            ee.get("producer_name"), ee.get("producer_version"),
                            ee["discovery_method"],
                            ee.get("referrer_digest"), ee.get("referrer_media_type"),
                            ee["envelope_sha256"], ee["envelope_size_bytes"],
                            ee["envelope_storage_uri"],
                            ee["statement_sha256"], ee["statement_size_bytes"],
                            ee["statement_storage_uri"], ee["statement_media_type"],
                            ee["observed_at"], ee["last_seen_at"],
                            ee.get("status", "discovered_unverified"),
                            ee["summary_json"], ee["signature_profile"],
                            ee.get("signature_identity"),
                            ee.get("crl_tool_name"), ee.get("crl_tool_version"),
                            ee.get("crl_vuln_db_version"), ee.get("crl_scan_db_ref"),
                            ee.get("crl_config_digest"),
                            ee.get("crl_started_at"), ee.get("crl_finished_at"),
                        ),
                    )

                # CRL-SYFT-05: controlled isolation of older CRL CycloneDX
                # Evidence rows that no longer validate.  Runs INSIDE the
                # terminal transaction (never in the read-only API): each
                # confirmed-corrupt row is marked ``execution_error`` (the
                # object and history are preserved) and a fixed, sanitized DQ
                # issue is upserted with the Evidence ID as external_ref.
                if "sbom_evidence_isolation" in result:
                    from .imports import _upsert_data_quality_issue
                    now_dq = utcnow()
                    for entry in result["sbom_evidence_isolation"]:
                        conn.execute(
                            "UPDATE evidence_records SET status = "
                            "'execution_error' WHERE id = ? AND status <> "
                            "'execution_error'",
                            (entry["evidence_id"],),
                        )
                        _upsert_data_quality_issue(conn, entry, now_dq)

                if "signed_manifest_object" in result:
                    from .per_evidence_verification import (
                        insert_signed_manifest_object,
                    )
                    smo = result["signed_manifest_object"]
                    insert_signed_manifest_object(
                        conn,
                        artifact_id=smo["artifact_id"],
                        subject_uri=smo["subject_uri"],
                        subject_digest_hex=smo["subject_digest_hex"],
                        signature_object_sha256=smo[
                            "signature_object_sha256"],
                        storage_uri=smo["storage_uri"],
                        size_bytes=smo["size_bytes"],
                        manifest_sha256=smo["manifest_sha256"],
                        set_digest=smo["set_digest"],
                        signer_id=smo["signer_id"],
                        public_key_sha256=smo["public_key_sha256"],
                        created_by_operation=claimed["id"],
                        created_at=smo.get("created_at"),
                    )

                # Per-evidence verification conclusions are append-only.
                if "per_evidence_records" in result:
                    from .per_evidence_verification import (
                        append_verification_record,
                    )
                    for record in result["per_evidence_records"]:
                        append_verification_record(
                            conn,
                            evidence_id=record["evidence_id"],
                            artifact_id=record["artifact_id"],
                            operation_id=record["operation_id"],
                            attempt_scope=record["attempt_scope"],
                            kind=record["kind"],
                            status=record["status"],
                            signature_object_sha256=record.get(
                                "signature_object_sha256"),
                            manifest_sha256=record.get("manifest_sha256"),
                            set_digest=record.get("set_digest"),
                            set_digest_version=record.get(
                                "set_digest_version"),
                            member_identity_value=record.get(
                                "member_identity"),
                            precise_policy_digest=record.get(
                                "precise_policy_digest"),
                            signer_id=record.get("signer_id"),
                            public_key_sha256=record.get(
                                "public_key_sha256"),
                            trust_anchor_digest=record.get(
                                "trust_anchor_digest"),
                            error_code=record.get("error_code"),
                            error_message=record.get("error_message"),
                            details=record.get("details"),
                            verified_at=record.get("verified_at"),
                        )

                # Slice 6: signature record from sign-evidence handler.
                if "signature_record" in result:
                    sr = result["signature_record"]
                    # Use INSERT OR REPLACE so the record transitions from
                    # signing_requested to its final status.
                    conn.execute(
                        """INSERT OR REPLACE INTO operation_signature_records
                           (id, operation_id, artifact_id, repository_uri,
                            digest_hex, signer_id, signer_url_origin,
                            evidence_set_sha256, evidence_manifest_sha256,
                            request_sha256, status, signed_at,
                            verifier_record_id, error_code, error_message,
                            response_summary_json, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            sr["id"], sr["operation_id"],
                            sr["artifact_id"], sr["repository_uri"],
                            sr["digest_hex"], sr["signer_id"],
                            sr["signer_url_origin"], sr["evidence_set_sha256"],
                            sr["evidence_manifest_sha256"], sr["request_sha256"],
                            sr["status"], sr.get("signed_at"),
                            sr.get("verifier_record_id"),
                            sr.get("error_code"), sr.get("error_message"),
                            sr["response_summary_json"],
                            sr["created_at"], sr.get("updated_at", sr["created_at"]),
                        ),
                    )

                # Link-D: trusted-build source link.  The candidate was parsed
                # from the result object by the handler; the authoritative DB
                # cross-checks run here, inside the terminal transaction, so a
                # verified link and the operation terminal state are atomic.
                if "source_link_candidate" in result or "source_link_issue" in result:
                    from .operations.trusted_build_result import (
                        write_trusted_build_source_link,
                    )
                    from .imports import _upsert_data_quality_issue

                    dq_entries: list[dict[str, object]] = []
                    link_outcome: dict[str, object] = {
                        "written": False, "reason": "missing_result_digest",
                    }
                    if "source_link_candidate" in result:
                        link_outcome = write_trusted_build_source_link(
                            conn,
                            operation_id=claimed["id"],
                            target_uri=claimed["target_uri"],
                            target_digest=claimed["target_digest"],
                            candidate=result["source_link_candidate"],
                            dq_entries=dq_entries,
                            harbor_origin=self._config.harbor_origin,
                        )
                    else:
                        issue_code, issue_message = result["source_link_issue"]
                        link_outcome["reason"] = issue_code
                        dq_entries.append({
                            "collector": "trusted-build",
                            "target_key": claimed["target_uri"] or claimed["id"],
                            "resource_kind": "source_artifact_link",
                            "external_ref": claimed["id"],
                            "issue_code": issue_code,
                            "message": str(issue_message)[:1024],
                        })

                    now = utcnow()
                    for dq in dq_entries:
                        _upsert_data_quality_issue(conn, dq, now)

                    # Backfill the result object record with the resolved
                    # artifact once the link is verified.
                    if (link_outcome["written"]
                            and link_outcome.get("artifact_id")
                            and "result_object_record" in result):
                        conn.execute(
                            "UPDATE operation_result_objects SET artifact_id = ? "
                            "WHERE id = ?",
                            (link_outcome["artifact_id"],
                             result["result_object_record"]["id"]),
                        )

                    # A dedicated audit event for the source-link outcome.
                    max_seq = conn.execute(
                        "SELECT COALESCE(MAX(sequence), 0) as mx "
                        "FROM operation_events WHERE operation_id = ?",
                        (claimed["id"],),
                    ).fetchone()["mx"]
                    if link_outcome["written"]:
                        link_msg = "trusted-build source link verified"
                        link_details = {
                            "linkId": link_outcome.get("link_id"),
                            "artifactId": link_outcome.get("artifact_id"),
                            "linkSource": "trusted-build-result",
                            "linkStatus": "verified",
                        }
                    else:
                        link_msg = (
                            f"trusted-build source link not written: "
                            f"{link_outcome.get('reason', 'missing_result_digest')}"
                        )
                        link_details = {
                            "linkSource": "trusted-build-result",
                            "linkStatus": "not_verified",
                            "reason": link_outcome.get("reason"),
                        }
                    conn.execute(
                        """INSERT INTO operation_events
                           (operation_id, sequence, event_type, status, message,
                            details_json, created_at)
                           VALUES (?, ?, 'external_result', ?, ?, ?, ?)""",
                        (claimed["id"], max_seq + 1, "succeeded",
                         link_msg[:2048],
                         json.dumps(link_details, ensure_ascii=False)[:65536],
                         now),
                    )

                # Phase 3: upstream declaration + origin write.  The writer
                # consumes ONLY the terminal-verified authoritative snapshot
                # (proven identical to the pre-network execution snapshot) and
                # the outcome from the actual network call; the append-only
                # declaration + cross-class origin upsert run inside this
                # transaction so the audit row, the origin projection and the
                # operation terminal state are atomic (design §8.4).
                if "upstream_origin" in result:
                    from .operations.upstream_verifier import (
                        record_upstream_origin,
                    )
                    from .imports import _upsert_data_quality_issue

                    snapshot = result.get("upstream_snapshot")
                    uo = result["upstream_origin"]
                    dq_entries_up: list[dict[str, object]] = []
                    origin_outcome = record_upstream_origin(
                        conn,
                        operation_id=claimed["id"],
                        snapshot=snapshot,
                        outcome=uo["outcome"],
                        dq_entries=dq_entries_up,
                        target_key=claimed["target_uri"] or claimed["id"],
                    )

                    now_up = utcnow()
                    for dq in dq_entries_up:
                        _upsert_data_quality_issue(conn, dq, now_up)

                    max_seq = conn.execute(
                        "SELECT COALESCE(MAX(sequence), 0) as mx "
                        "FROM operation_events WHERE operation_id = ?",
                        (claimed["id"],),
                    ).fetchone()["mx"]
                    conn.execute(
                        """INSERT INTO operation_events
                           (operation_id, sequence, event_type, status, message,
                            details_json, created_at)
                           VALUES (?, ?, 'external_result', 'succeeded', ?, ?, ?)""",
                        (claimed["id"], max_seq + 1,
                         f"upstream origin verification: "
                         f"{origin_outcome['origin_status']}"[:2048],
                         json.dumps(origin_outcome, ensure_ascii=False)[:65536],
                         now_up),
                    )

                # v0.1 Slice 2: persist the authoritative managed-repository
                # scope in the SAME terminal transaction as the Operation
                # success.  Only the Worker reaches this branch (the request
                # thread never writes), only a succeeded Operation writes, and a
                # failure here fails the Operation closed instead of leaving a
                # half-written inclusion.  The unique key ``repository_uri``
                # makes a repeated selection idempotent (update, never a
                # duplicate row).
                if op_type == "sync-repository-selection" \
                        and result.get("status") == "succeeded" \
                        and isinstance(result.get("scope_persistence"), dict):
                    from .scope_repositories import (
                        ScopePersistenceError,
                        record_managed_repositories,
                        scope_repository_uri,
                    )
                    scope_payload = result["scope_persistence"]
                    try:
                        registry_origin = scope_payload.get("registry_origin", "")
                        raw_entries = list(scope_payload.get("entries", []))
                        # B2: the scope write and the Tier 0 trigger set are
                        # both keyed by the canonical Repository URI (first
                        # occurrence wins), so a duplicate URI confirms exactly
                        # once and the application result is deterministic.
                        managed_entries: list[
                            tuple[str, str] | tuple[str, str, str | None]
                        ] = []
                        seen_uris: set[str] = set()
                        for entry in raw_entries:
                            if not isinstance(entry, (list, tuple)) \
                                    or len(entry) not in (2, 3):
                                raise ScopePersistenceError(
                                    "invalid_scope_entry")
                            repository, application = entry[0], entry[1]
                            nickname = entry[2] if len(entry) == 3 else None
                            canonical = scope_repository_uri(
                                registry_origin, repository)
                            if canonical in seen_uris:
                                continue
                            seen_uris.add(canonical)
                            managed_entries.append(
                                (canonical, application, nickname))
                        # Tier 0 discriminator (B2/I6): BEFORE the INSERT,
                        # read which of these canonical Repository URIs are
                        # already managed on this same connection.  Only the
                        # difference is newly included and eligible for a
                        # one-time confirmation; the request body never
                        # participates.
                        newly_included_entries = _newly_included_scope_entries(
                            conn, managed_entries)
                        record_managed_repositories(
                            conn,
                            adapter_id=scope_payload.get("adapter_id", ""),
                            entries=managed_entries,
                            source_operation_id=claimed["id"],
                            managed_at=utcnow(),
                            configured_display_names=(
                                self._configured_application_display_names()),
                        )
                    except ScopePersistenceError as exc:
                        newly_included_entries = []
                        result = {
                            "status": "failed",
                            "error_code": exc.code,
                            "error_message": (
                                "repository scope persistence failed"),
                            "result_json": result.get("result_json"),
                            "event_message": (
                                f"repository scope persistence failed: "
                                f"{exc.code}"),
                            "event_details_json": "{}",
                        }

                ok = finish_operation(
                    conn,
                    claimed["id"],
                    claimed["lease_token"],
                    result.get("status", "failed"),
                    error_code=result.get("error_code"),
                    error_message=result.get("error_message"),
                    status_reason=result.get("status_reason"),
                    result_json=result.get("result_json"),
                    result_object_uri=result.get("result_object_uri"),
                    result_object_sha256=result.get("result_object_sha256"),
                    event_type=("blocked"
                                if result.get("status") == "blocked"
                                else "failed"
                                if op_type in MANAGEMENT_OPERATION_TYPES
                                and result.get("status") == "failed"
                                else "status_changed"
                                if op_type in MANAGEMENT_OPERATION_TYPES
                                else "external_result"
                                if op_type in ("verify-artifact",
                                               "verify-evidence",
                                               "sign-evidence",
                                               "scan-source",
                                               "trusted-build",
                                               "verify-upstream",
                                               "attest-crl-observation",
                                               )
                                else "tool_finished"),
                    event_message=result.get("event_message",
                                             f"operation {result.get('status')}"),
                    event_details_json=result.get("event_details_json"),
                )
                if not ok:
                    # The lease was lost (or the operation is no longer running)
                    # before the Operation terminal state could be written.  Any
                    # projection/audit row written earlier in this transaction
                    # (verification, dispatch, result object, evidence,
                    # signature, source link, upstream declaration/origin,
                    # managed project or policy config) must NEVER be committed
                    # without its terminal state: roll the WHOLE transaction
                    # back.  The Operation remains running and is recovered as
                    # stale later; the retry starts from a clean slate, so a
                    # previously ghosted declaration cannot collide on its
                    # UNIQUE constraint.
                    raise _LeaseLostRollback()
                conn.commit()
            except Exception:
                conn.rollback()
                # Operation remains running — will be picked up by stale recovery.
                return 1

        # v0.1 Tier 0 wiring: once the selection Operation's terminal state and
        # the authoritative ``scope_repositories`` rows are durably committed,
        # the Worker confirms each newly included Repository exactly once
        # (design §3.4 "纳入 Operation 成功后由 Worker 自动探测一次",
        # contract-baseline §5.2/§5.3).  This is a separate best-effort step in
        # its own transaction(s): the inclusion already succeeded and MUST NOT
        # be rolled back or failed because a registry observation is partial.
        if op_type == "sync-repository-selection" \
                and result.get("status") == "succeeded":
            self._run_tier0_observations(
                claimed["id"], result, newly_included_entries)

        if result.get("status") == "succeeded":
            self._succeeded_count += 1
        elif result.get("status") == "blocked":
            self._blocked_count += 1
        else:
            self._failed_count += 1
            exit_code = 1

        return exit_code

    def _lease_still_owned(
        self, conn: Any, claimed: dict[str, Any],
    ) -> bool:
        from .shared import utcnow
        claimed_token = claimed.get("lease_token")
        if not isinstance(claimed_token, str) or not claimed_token:
            return False
        row = conn.execute(
            "SELECT worker_id, lease_token, status, lease_expires_at "
            "FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        if row is None or row["status"] != "running":
            return False
        if not isinstance(row["worker_id"], str) or not row["worker_id"]:
            return False
        if row["lease_token"] != claimed_token:
            return False
        expires = row["lease_expires_at"]
        if not isinstance(expires, str) or not expires.strip():
            return False
        compare = conn.execute(
            "SELECT datetime(?) > datetime(?) AS live",
            (expires, utcnow()),
        ).fetchone()
        return bool(compare["live"])

    def _management_request(
        self, claimed: dict[str, Any],
    ) -> dict[str, Any]:
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        if row is None:
            return {}
        try:
            payload = json.loads(row["request_json"])
        except (json.JSONDecodeError, TypeError):
            return {}
        return payload if isinstance(payload, dict) else {}

    def _management_preflight(
        self, claimed: dict[str, Any], op_type: str,
    ) -> dict[str, Any]:
        from .operations.queue import _non_management_conflict
        if op_type not in ("delete-application",
                           "assign-repository-application"):
            return {"status": "succeeded"}
        request = self._management_request(claimed)
        target = request.get("target") or {}
        with open_connection(self._db_path) as conn:
            if op_type == "delete-application":
                conflict = _non_management_conflict(
                    conn, app_slug=target.get("slug"))
            else:
                conflict = _non_management_conflict(
                    conn, repository_uri=target.get("uri"))
        if conflict:
            return {
                "status": "failed",
                "error_code": "operation_in_progress",
                "error_message": (
                    "a non-management operation affects this target"),
                "event_message": (
                    "management operation rejected: operation_in_progress"),
                "event_details_json": "{}",
            }
        return {"status": "succeeded"}

    def _repository_inactive_preflight(
        self, claimed: dict[str, Any], op_type: str,
    ) -> dict[str, Any] | None:
        from .operations.queue import MANAGEMENT_OPERATION_TYPES
        if op_type in MANAGEMENT_OPERATION_TYPES:
            return None
        if op_type == "verify-evidence":
            return None
        uris: list[str] = []
        if claimed.get("target_kind") in ("ociArtifact", "evidence"):
            uri = claimed.get("target_uri")
            if isinstance(uri, str) and uri:
                uris.append(uri)
        elif op_type == "sync-repository-selection":
            doc = getattr(self._config, "scope_document", None)
            if doc is None:
                return None
            request = self._management_request(claimed).get("request") or {}
            adapter = doc.adapter_by_id.get(request.get("adapterId"))
            if adapter is None or adapter.registry_origin is None:
                return None
            from .scope_repositories import (
                ScopePersistenceError,
                scope_repository_uri,
            )
            for entry in request.get("targets", []):
                if not isinstance(entry, dict):
                    continue
                try:
                    uris.append(scope_repository_uri(
                        adapter.registry_origin, entry.get("repository")))
                except (ScopePersistenceError, TypeError):
                    continue
        else:
            return None
        if not uris:
            return None
        with open_connection(self._db_path) as conn:
            placeholders = ",".join("?" for _ in uris)
            row = conn.execute(
                "SELECT 1 FROM scope_repositories "
                "WHERE status = 'inactive' "
                f"AND repository_uri IN ({placeholders}) LIMIT 1",
                tuple(uris),
            ).fetchone()
        if row is None:
            return None
        return {
            "status": "failed",
            "error_code": "repository_inactive",
            "error_message": "the repository is inactive",
            "event_message": "operation rejected: repository_inactive",
            "event_details_json": "{}",
        }

    def _management_application_identity(
        self,
        conn: Any,
        slug: str,
        created_at: Any,
        queued_at: str,
        now: str,
    ) -> tuple[str | None, str | None]:
        from .operations.queue import ensure_default_application
        if slug == "default":
            return ensure_default_application(conn, now), None
        if not isinstance(slug, str) or not isinstance(created_at, str):
            return None, "application_not_found"
        row = conn.execute(
            "SELECT id, created_at FROM applications WHERE slug = ?",
            (slug,),
        ).fetchone()
        if row is None or row["created_at"] != created_at \
                or not (row["created_at"] < queued_at):
            return None, "application_not_found"
        return row["id"], None

    @staticmethod
    def _management_failure(
        code: str, message: str,
    ) -> dict[str, Any]:
        return {
            "status": "failed",
            "error_code": code,
            "error_message": message,
            "event_message": f"management operation failed: {code}",
            "event_details_json": "{}",
        }

    def _apply_management_operation_tx(
        self, conn: Any, claimed: dict[str, Any],
    ) -> dict[str, Any]:
        """Apply one management Operation inside the terminal transaction."""
        from .application_identity import is_simple_application_slug
        from .operations.queue import (
            _non_management_conflict,
            ensure_default_application,
        )
        from .shared import stable_id

        operation = conn.execute(
            "SELECT operation_type, target_kind, target_uri, request_json, "
            "queued_at FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        if operation is None:
            return self._management_failure(
                "operation_not_found", "operation not found")
        try:
            request = json.loads(operation["request_json"])
        except (json.JSONDecodeError, TypeError):
            return self._management_failure(
                "invalid_target", "stored management request is invalid")
        op_type = operation["operation_type"]
        target = request.get("target") or {}
        slug = target.get("slug")
        uri = target.get("uri")
        now = utcnow()

        if op_type == "create-application":
            if not is_simple_application_slug(slug):
                return self._management_failure(
                    "invalid_application_slug", "invalid application slug")
            if slug.lower() == "default":
                return self._management_failure(
                    "application_reserved",
                    "the default application is reserved")
            if conn.execute(
                    "SELECT 1 FROM applications WHERE slug = ?", (slug,),
            ).fetchone() is not None:
                return self._management_failure(
                    "application_exists", "application already exists")
            app_id = stable_id("app", slug)
            conn.execute("SAVEPOINT crl_management")
            try:
                conn.execute(
                    "INSERT INTO applications "
                    "(id, slug, display_name, created_at) VALUES (?, ?, ?, ?)",
                    (app_id, slug, slug, now),
                )
            except Exception:
                conn.execute("ROLLBACK TO crl_management")
                conn.execute("RELEASE crl_management")
                return self._management_failure(
                    "management_persistence_failed",
                    "application could not be created")
            conn.execute("RELEASE crl_management")
            details = {
                "applicationId": app_id,
                "applicationSlug": slug,
                "createdAt": now,
            }
            return {
                "status": "succeeded",
                "result_json": json.dumps(
                    {"application": details}, sort_keys=True),
                "event_message": "application created",
                "event_details_json": json.dumps(details, sort_keys=True),
            }

        if op_type == "delete-application":
            if slug == "default":
                return self._management_failure(
                    "application_reserved",
                    "the default application is reserved")
            app_row = conn.execute(
                "SELECT id, created_at FROM applications WHERE slug = ?",
                (slug,),
            ).fetchone()
            created_at = request.get("applicationCreatedAt")
            if app_row is None or not isinstance(created_at, str) \
                    or app_row["created_at"] != created_at \
                    or not (app_row["created_at"] < operation["queued_at"]):
                return self._management_failure(
                    "application_not_found", "application not found")
            if _non_management_conflict(conn, app_slug=slug):
                return self._management_failure(
                    "operation_in_progress",
                    "a non-management operation affects this application")
            try:
                default_id = ensure_default_application(conn, now)
            except Exception:
                return self._management_failure(
                    "management_persistence_failed",
                    "management persistence failed")
            app_id = app_row["id"]
            conn.execute("SAVEPOINT crl_management")
            try:
                scope_moved = conn.execute(
                    "UPDATE scope_repositories SET application = 'default' "
                    "WHERE application = ?", (slug,)).rowcount
                artifacts_moved = conn.execute(
                    "UPDATE artifacts SET application_id = ? "
                    "WHERE application_id = ?", (default_id, app_id)).rowcount
                evidence_moved = conn.execute(
                    "UPDATE evidence_records SET application_id = ? "
                    "WHERE application_id = ?", (default_id, app_id)).rowcount
                repositories_moved = conn.execute(
                    "UPDATE repositories SET application_id = ? "
                    "WHERE application_id = ?", (default_id, app_id)).rowcount
                deleted = conn.execute(
                    "DELETE FROM applications WHERE id = ? AND slug = ?",
                    (app_id, slug)).rowcount
                if deleted != 1:
                    raise RuntimeError("application row changed")
            except Exception:
                conn.execute("ROLLBACK TO crl_management")
                conn.execute("RELEASE crl_management")
                return self._management_failure(
                    "management_persistence_failed",
                    "management persistence failed")
            conn.execute("RELEASE crl_management")
            details = {
                "applicationId": app_id,
                "applicationSlug": slug,
                "createdAt": created_at,
                "migrated": {
                    "scopeRepositories": scope_moved,
                    "artifacts": artifacts_moved,
                    "evidenceRecords": evidence_moved,
                    "repositories": repositories_moved,
                },
                "movedTo": "default",
            }
            return {
                "status": "succeeded",
                "result_json": json.dumps(
                    {"deletedApplication": details}, sort_keys=True),
                "event_message": "application deleted and references moved",
                "event_details_json": json.dumps(details, sort_keys=True),
            }

        if op_type == "assign-repository-application":
            application = request.get("application")
            created_at = request.get("applicationCreatedAt")
            try:
                app_id, identity_error = self._management_application_identity(
                    conn, application, created_at, operation["queued_at"], now)
            except Exception:
                return self._management_failure(
                    "management_persistence_failed",
                    "management persistence failed")
            if identity_error is not None:
                return self._management_failure(
                    identity_error, "application not found")
            if conn.execute(
                    "SELECT 1 FROM scope_repositories "
                    "WHERE repository_uri = ?", (uri,)).fetchone() is None:
                return self._management_failure(
                    "repository_not_found", "repository not in scope")
            if _non_management_conflict(conn, repository_uri=uri):
                return self._management_failure(
                    "operation_in_progress",
                    "a non-management operation affects this repository")
            conn.execute("SAVEPOINT crl_management")
            try:
                scope_updated = conn.execute(
                    "UPDATE scope_repositories SET application = ? "
                    "WHERE repository_uri = ?",
                    (application, uri)).rowcount
                if scope_updated != 1:
                    raise RuntimeError("repository row changed")
                artifacts_updated = conn.execute(
                    "UPDATE artifacts SET application_id = ? "
                    "WHERE repository_uri = ?",
                    (app_id, uri)).rowcount
                evidence_updated = conn.execute(
                    "UPDATE evidence_records SET application_id = ? "
                    "WHERE artifact_id IN "
                    "(SELECT id FROM artifacts WHERE repository_uri = ?)",
                    (app_id, uri)).rowcount
            except Exception:
                conn.execute("ROLLBACK TO crl_management")
                conn.execute("RELEASE crl_management")
                return self._management_failure(
                    "management_persistence_failed",
                    "management persistence failed")
            conn.execute("RELEASE crl_management")
            details = {
                "repositoryUri": uri,
                "application": application,
                "artifacts": artifacts_updated,
                "evidenceRecords": evidence_updated,
            }
            return {
                "status": "succeeded",
                "result_json": json.dumps(
                    {"assignment": details}, sort_keys=True),
                "event_message": "repository application updated",
                "event_details_json": json.dumps(details, sort_keys=True),
            }

        if op_type == "set-repository-status":
            from .operations.queue import REPOSITORY_STATUS_VALUES
            new_status = request.get("status")
            if new_status not in REPOSITORY_STATUS_VALUES:
                return self._management_failure(
                    "invalid_repository_status", "invalid repository status")
            application = request.get("applicationSlug")
            created_at = request.get("applicationCreatedAt")
            try:
                _app_id, identity_error = self._management_application_identity(
                    conn, application, created_at, operation["queued_at"], now)
            except Exception:
                return self._management_failure(
                    "management_persistence_failed",
                    "management persistence failed")
            if identity_error is not None:
                return self._management_failure(
                    identity_error, "application not found")
            if conn.execute(
                    "SELECT 1 FROM scope_repositories "
                    "WHERE repository_uri = ?", (uri,)).fetchone() is None:
                return self._management_failure(
                    "repository_not_found", "repository not in scope")
            conn.execute("SAVEPOINT crl_management")
            try:
                updated = conn.execute(
                    "UPDATE scope_repositories SET status = ? "
                    "WHERE repository_uri = ?",
                    (new_status, uri)).rowcount
                if updated != 1:
                    raise RuntimeError("repository row changed")
            except Exception:
                conn.execute("ROLLBACK TO crl_management")
                conn.execute("RELEASE crl_management")
                return self._management_failure(
                    "management_persistence_failed",
                    "management persistence failed")
            conn.execute("RELEASE crl_management")
            details = {
                "repositoryUri": uri,
                "status": new_status,
                "application": application,
            }
            return {
                "status": "succeeded",
                "result_json": json.dumps(
                    {"status": details}, sort_keys=True),
                "event_message": "repository status updated",
                "event_details_json": json.dumps(details, sort_keys=True),
            }

        return self._management_failure(
            "unsupported_operation_type", "unknown management operation")

    def _selection_gate_preflight(
        self, op_type: str,
    ) -> dict[str, Any] | None:
        """I12 execution-time enforcement point for the selection Operation.

        The selection handler is reached by direct dispatch and is not filtered
        by ``ops_allowed_operation_types`` (the queue predicate is ``1 = 1`` and
        the OCI-only preflight skips it), so the gate must be applied here,
        before any selection handler runs.  When the fixed environment gate is
        not exactly ``1``, a claimed selection Operation terminates ``blocked``
        with a stable code and zero scope/object/network writes.
        """
        from .operations.queue import SELECTION_OPERATION_TYPES
        if op_type not in SELECTION_OPERATION_TYPES:
            return None
        if getattr(self._config, "ops_selection_enabled", False):
            return None
        return _runtime_blocked_result("selection_operations_disabled")

    def _managed_scope_preflight(
        self, claimed: dict[str, Any], op_type: str,
    ) -> dict[str, Any] | None:
        """Re-validate the current Artifact identity + effective managed scope
        and the current Operation authorization before an OCI operation
        executes.

        The Worker never trusts the creation-time state: it reloads the
        Artifact, Repository, Project and managed row from the database and
        re-runs the exact identity + project-boundary + managed-scope checks
        (shared with the Operation creation thread).  A revoked scope, an
        artifact whose identity changed, an unmanaged Repository, a revoked
        Operation type or a disabled feature gate blocks the operation with a
        stable code before any handler runs.

        Returns a ``blocked`` result dict or None when the operation may
        proceed.
        """
        if op_type not in _OCI_OPERATION_TYPES:
            return None
        if claimed.get("target_kind") not in ("ociArtifact", "evidence"):
            return None

        # Current Operation type allowlist + applicable feature gates (G5-R2).
        if op_type not in self._config.ops_allowed_operation_types:
            return _runtime_blocked_result("operation_type_disabled")
        # I3 defence in depth: a v2 operation whose fixed secret selector is
        # absent is not in the effective execution surface and must be blocked
        # here, before any handler/tool/temp write.  v1 exposes no such
        # predicate, so its behaviour is unchanged.
        secret_available = getattr(
            self._config, "ops_operation_secret_available", None)
        if callable(secret_available) and not secret_available(op_type):
            return _runtime_blocked_result("operation_type_disabled")
        if op_type in ("generate-artifact-sbom", "scan-artifact-vulnerabilities"):
            if not self._config.ops_allow_tool_operations:
                return _runtime_blocked_result("tool_operations_disabled")
        elif op_type == "attest-crl-observation":
            if not self._config.ops_signing_enabled:
                return _runtime_blocked_result("signing_disabled")

        if op_type == "verify-evidence":
            return None

        artifact_id = claimed.get("target_id") or ""
        target_uri = claimed.get("target_uri") or ""
        target_digest = claimed.get("target_digest") or ""
        if not target_digest.startswith("sha256:") or len(target_digest) != 71:
            return _runtime_blocked_result("invalid_target")
        digest_hex = target_digest[7:]

        from .artifact_runtime import (
            ArtifactRuntimeError,
            revalidate_artifact_runtime,
        )
        with open_connection(self._db_path) as conn:
            if claimed.get("target_kind") == "evidence":
                artifact_row = conn.execute(
                    "SELECT digest_hex FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if artifact_row is None:
                    return _runtime_blocked_result("target_not_found")
                digest_hex = artifact_row["digest_hex"]
            try:
                revalidate_artifact_runtime(
                    conn,
                    artifact_id=artifact_id,
                    claimed_repository_uri=target_uri,
                    claimed_digest_algorithm="sha256",
                    claimed_digest_hex=digest_hex,
                )
            except ArtifactRuntimeError as exc:
                return _runtime_blocked_result(exc.code)
        return None

    def _managed_scope_recheck_in_tx(
        self,
        conn: Any,
        claimed: dict[str, Any],
        op_type: str,
    ) -> str | None:
        """Re-validate the Artifact identity + effective managed scope and the
        current Operation authorization INSIDE the terminal transaction, using
        the same connection, after the external handler has returned.

        The handler may have spent a long time in Trivy / Signer / Verifier;
        the Artifact, Project, managed row or config could have changed
        meanwhile.  The authoritative Operation target columns are RE-READ from
        ``operations`` on this transaction connection — never the pre-network
        ``claimed`` cache — so a mid-request drift in the operation's own
        target identity is validated against the CURRENT state.  Returning a
        non-None code means the operation must be ``blocked`` and no trust
        projection (verification_records, evidence_records,
        operation_signature_records, source_artifact_links, result objects,
        upstream origins) may be written.
        """
        if op_type not in _OCI_OPERATION_TYPES:
            return None
        row = conn.execute(
            "SELECT operation_type, target_kind, target_id, target_uri, "
            "target_digest FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        if row is None:
            return "target_not_found"
        if row["target_kind"] not in ("ociArtifact", "evidence"):
            return None

        if op_type not in self._config.ops_allowed_operation_types:
            return "operation_type_disabled"
        # I3 terminal re-check: the fixed secret selector must still be
        # available when the operation finishes.
        secret_available = getattr(
            self._config, "ops_operation_secret_available", None)
        if callable(secret_available) and not secret_available(op_type):
            return "operation_type_disabled"

        artifact_id = row["target_id"] or ""
        target_uri = row["target_uri"] or ""
        target_digest = row["target_digest"] or ""
        if not target_digest.startswith("sha256:") or len(target_digest) != 71:
            return "invalid_target"
        digest_hex = target_digest[7:]

        from .artifact_runtime import (
            ArtifactRuntimeError,
            revalidate_artifact_runtime,
        )
        if row["target_kind"] == "evidence":
            artifact_row = conn.execute(
                "SELECT digest_hex FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            if artifact_row is None:
                return "target_not_found"
            digest_hex = artifact_row["digest_hex"]
        try:
            revalidate_artifact_runtime(
                conn,
                artifact_id=artifact_id,
                claimed_repository_uri=target_uri,
                claimed_digest_algorithm="sha256",
                claimed_digest_hex=digest_hex,
            )
        except ArtifactRuntimeError as exc:
            return exc.code
        return None

    # ----------------------------------------------------------------
    # Result-object write leases (design Z2/Z3 writer/cleaner protocol)
    # ----------------------------------------------------------------

    def _acquire_result_object_lease(self, digest_hex: str) -> str:
        """Register a committed lease before writing a result object.

        The lease protects the object from the orphan cleaner until the
        terminal transaction that commits its reference releases it.
        """
        import time as _time

        from .object_store import object_lease_acquire

        owner = f"{self._config.ops_worker_id}:{digest_hex[:12]}"
        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(
                conn, digest_hex, owner, now_epoch=_time.time(),
                ttl_seconds=_RESULT_OBJECT_LEASE_TTL_SECONDS)
            conn.commit()
        return owner

    def _recheck_result_object_lease(
        self, conn, result: dict[str, Any],
    ) -> str | None:
        """Release-and-verify the result-object lease inside the terminal
        transaction.  A missing lease means the object may have been reclaimed
        by the cleaner — the caller must fail the operation closed and never
        commit a possibly-dangling reference."""
        from .object_store import object_lease_release

        record = result.get("result_object_record")
        if not isinstance(record, dict):
            return None
        owner = record.get("lease_owner")
        if not isinstance(owner, str) or not owner:
            return None
        digest_hex = record.get("sha256_hex")
        if not isinstance(digest_hex, str) or len(digest_hex) != 64 \
                or any(ch not in "0123456789abcdef" for ch in digest_hex):
            return "invalid_target"
        if not object_lease_release(conn, digest_hex, owner):
            return "object_lease_lost"
        return None

    def _write_result_object_with_lease(
        self, data: bytes, digest_hex: str,
    ) -> tuple[Any, str]:
        """Acquire a lease, then persist a content-addressed result object."""
        from .object_store import ObjectStore

        owner = self._acquire_result_object_lease(digest_hex)
        store = ObjectStore(self._config.objects_dir)
        store.put(data, digest_hex)
        return store, owner

    def _load_config_request(self, claimed: dict[str, Any]) -> dict[str, Any]:
        """Load and parse the canonical ``request`` payload of a config op."""
        row = None
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        if not row or not row["request_json"]:
            return {}
        try:
            payload = json.loads(row["request_json"])
        except (json.JSONDecodeError, TypeError):
            return {}
        r = payload.get("request")
        return r if isinstance(r, dict) else {}

    def _resolve_selection_credential_present(self, adapter: Any) -> bool:
        """True only when every required registry credential selector of
        *adapter* resolves from the process environment."""
        credential = getattr(adapter, "registry_credential", None)
        if credential is None:
            return False
        resolver = _EnvSecretResolver()
        if credential.type == "none":
            return True
        if credential.type == "basic_env":
            return bool(
                resolver.resolve(credential.username_env or "")
                and resolver.resolve(credential.password_env or "")
            )
        if credential.type == "bearer_env":
            return bool(resolver.resolve(credential.token_env or ""))
        return False

    def _selection_target_key(
        self, repository: str, taken_keys: set[str],
    ) -> str:
        base = "oci:" + repository.replace("/", "--")
        key = base
        suffix = 2
        while key in taken_keys:
            key = f"{base}-{suffix}"
            suffix += 1
        return key

    @staticmethod
    def _selection_locator(entry: dict[str, Any]) -> dict[str, Any]:
        """Synthesize the v2 locator for one canonical selection target.

        A follow target (``followRepositoryTags=true``) keeps its empty
        tags/digests and adds ``follow_repository_tags=true``; an explicit
        target keeps the pre-follow shape byte-for-byte.  The existing
        ``include_index_children=false``/``max_index_children=16`` are always
        preserved.
        """
        locator: dict[str, Any] = {
            "repository": entry["repository"],
            "tags": list(entry["tags"]),
            "digests": list(entry["digests"]),
            "include_index_children": False,
            "max_index_children": 16,
        }
        if entry.get("followRepositoryTags"):
            locator["follow_repository_tags"] = True
        return locator

    def _configured_application_display_names(self) -> dict[str, str]:
        """Legacy ``applications[]`` is ignored (U1 frozen).

        It never seeds an application or supplies a display name; a newly
        created scope application falls back to the key's last path component.
        """
        return {}

    def _handle_sync_repository_selection(
        self, claimed: dict[str, Any],
    ) -> dict[str, Any]:
        """Run the existing generic OCI discovery engine for every requested
        repository selection.

        The request thread only enqueued the Operation; this handler is the
        only writer.  It re-validates the strict request, the server-configured
        collect adapter and its credential presence, synthesizes + re-validates
        the target document from the startup raw config, then runs
        ``run_generic_oci_single_source_discovery`` per target (the same
        engine as the batch discovery path).  Idempotency is the engine's own
        digest-addressed import; a repeat run does not duplicate rows.
        """
        import copy

        from .operations.queue import (
            SELECTION_TARGET_KIND,
            SELECTION_TARGET_URI,
            normalize_selection_request,
        )

        if claimed.get("target_kind") != SELECTION_TARGET_KIND \
                or (claimed.get("target_uri") or "") != SELECTION_TARGET_URI:
            return {
                "status": "failed",
                "error_code": "invalid_target",
                "error_message": (
                    "sync-repository-selection requires "
                    "target.kind=ociRepository, target.uri=selection"
                ),
            }

        raw_request = self._load_config_request(claimed)
        try:
            request = normalize_selection_request(raw_request)
        except ValueError:
            return {
                "status": "failed",
                "error_code": "invalid_request",
                "error_message": "repository selection request is invalid",
            }

        doc = getattr(self._config, "scope_document", None)
        raw_document = getattr(self._config, "raw_document", None)
        if doc is None or not raw_document:
            return {
                "status": "failed",
                "error_code": "selection_config_missing",
                "error_message": (
                    "the Worker has no validated v2 document to sync against"
                ),
            }

        from .adapters.v2_capability_matrix import (
            Capability,
            v2_declares_capability,
        )

        adapter_id = request["adapterId"]
        adapter = doc.adapter_by_id.get(adapter_id)
        if adapter is None or adapter.kind != "oci" or not (
            v2_declares_capability(
                adapter.implementation, Capability.EVIDENCE_SOURCE_COLLECT)
        ):
            return {
                "status": "failed",
                "error_code": "invalid_request",
                "error_message": (
                    "adapterId is not a configured collect-capable OCI adapter"
                ),
            }
        if not self._resolve_selection_credential_present(adapter):
            return {
                "status": "failed",
                "error_code": "collection_secret_missing",
                "error_message": (
                    "the registry credential required by the adapter is not "
                    "configured on the server"
                ),
            }

        # Synthesize the selection targets and re-validate the WHOLE document
        # through the frozen v2 validator before any network work.
        raw = copy.deepcopy(raw_document)
        existing_targets = raw.get("targets")
        if not isinstance(existing_targets, list):
            existing_targets = []
        taken_keys = {
            t.get("key") for t in existing_targets
            if isinstance(t, dict) and isinstance(t.get("key"), str)
        }
        targeted: list[tuple[dict[str, Any], str]] = []
        for entry in request["targets"]:
            key = self._selection_target_key(entry["repository"], taken_keys)
            taken_keys.add(key)
            targeted.append((entry, key))
        raw["targets"] = existing_targets + [
            {
                "key": key,
                "kind": "oci_repository",
                "application": entry["application"],
                "adapter": adapter_id,
                "locator": self._selection_locator(entry),
                "evidence_sources": [{"adapter": adapter_id}],
                "verification_bindings": [],
            }
            for entry, key in targeted
        ]
        from .config_v2 import ConfigV2Error, validate_and_build_config_v2

        try:
            selection_doc = validate_and_build_config_v2(raw)
        except ConfigV2Error:
            return {
                "status": "failed",
                "error_code": "invalid_request",
                "error_message": (
                    "the repository selection is not a valid v2 target set"
                ),
            }

        from .legacy_022_single_source import (
            run_generic_oci_single_source_discovery,
        )
        resolver = _EnvSecretResolver()
        data_dir = getattr(self._config, "data_dir", ".")
        objects_dir = getattr(
            self._config, "objects_dir", os.path.join(data_dir, "objects"))
        evidence_lock_dir = os.path.join(data_dir, "evidence")
        try:
            os.makedirs(evidence_lock_dir, exist_ok=True)
        except OSError:
            pass

        verifier_client = None
        verifier_url = getattr(self._config, "verifier_url", None)
        verifier_token = getattr(self._config, "verifier_token", None)
        if verifier_url and verifier_token:
            from .verifier_client import VerifierClient

            verifier_client = VerifierClient(
                verifier_url=verifier_url,
                verifier_token=verifier_token,
                timeout_seconds=getattr(
                    self._config, "evidence_verifier_timeout_seconds", 30),
            )

        summaries: list[dict[str, Any]] = []
        for entry, key in targeted:
            try:
                engine = run_generic_oci_single_source_discovery(
                    selection_doc, resolver,
                    db_path=self._db_path,
                    objects_dir=objects_dir,
                    max_object_bytes=selection_doc.limits.max_response_bytes,
                    evidence_lock_dir=evidence_lock_dir,
                    target_key=key,
                    verifier_client=verifier_client,
                )
            except Exception:
                engine = {"status": "failed",
                          "errorCode": _SELECTION_FALLBACK_CODE}
            if not isinstance(engine, dict):
                engine = {"status": "failed",
                          "errorCode": _SELECTION_FALLBACK_CODE}
            engine_status = engine.get("status")
            if engine_status not in (
                    "succeeded", "succeeded_with_warnings", "failed"):
                engine_status = "failed"
            code = _sanitize_selection_error_code(engine.get("errorCode"))
            summaries.append({
                "repository": entry["repository"],
                "application": entry["application"],
                "status": engine_status,
                "errorCode": code,
            })

        failed = sum(1 for s in summaries if s["status"] == "failed")
        warned = sum(
            1 for s in summaries if s["status"] == "succeeded_with_warnings")
        succeeded = len(summaries) - failed - warned
        if failed and failed == len(summaries):
            op_status = "failed"
            logical_status = "failed"
            op_error_code = (
                _sanitize_selection_error_code(
                    next((s["errorCode"] for s in summaries
                          if s["status"] == "failed"), None))
                or _SELECTION_FALLBACK_CODE)
            op_error_message = "repository selection sync failed"
        elif failed or warned:
            # The Operation status vocabulary has no "succeeded_with_warnings";
            # the honest logical status is carried in result_json / the event,
            # exactly like the Harbor inventory handler.
            op_status = "succeeded"
            logical_status = "succeeded_with_warnings"
            op_error_code = None
            op_error_message = None
        else:
            op_status = "succeeded"
            logical_status = "succeeded"
            op_error_code = None
            op_error_message = None

        result_payload = {
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": adapter_id,
            "status": logical_status,
            "errorCode": op_error_code,
            "succeeded": succeeded,
            "warned": warned,
            "failed": failed,
            "targets": summaries[:_SELECTION_MAX_TARGETS_IN_RESULT],
        }
        result_json = _encode_selection_result(
            result_payload, self._config.ops_max_result_json_bytes)
        # F02: the terminal event ledger MUST carry the per-target outcomes so
        # a partial failure is reconstructable from operation_events alone.
        event_payload = {
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": adapter_id,
            "status": logical_status,
            "succeeded": succeeded,
            "warned": warned,
            "failed": failed,
            "targetTotal": len(summaries),
            "targets": summaries,
        }
        event_details_json = _encode_selection_event_details(
            event_payload, self._config.ops_max_event_message_bytes)
        # v0.1 Slice 2: hand the authoritative managed-scope candidates to the
        # terminal transaction.  ``_execute`` persists them ONLY when the
        # Operation itself ends ``succeeded`` (including the logical
        # succeeded_with_warnings path); the request thread never touches
        # scope_repositories and a failed Operation writes nothing.
        scope_entries = [
            (
                entry["repository"],
                entry["application"],
                entry.get("displayName"),
            )
            for entry in request["targets"]
        ]
        return {
            "status": op_status,
            "error_code": op_error_code,
            "error_message": op_error_message,
            "result_json": result_json,
            "event_message": (
                f"repository selection sync returned {logical_status} "
                f"({succeeded} ok / {warned} warned / {failed} failed)"
            ),
            "event_details_json": event_details_json,
            "scope_persistence": {
                "adapter_id": adapter_id,
                "registry_origin": adapter.registry_origin,
                "entries": scope_entries,
            },
        }

    def _run_tier0_observations(
        self, operation_id: str, result: dict[str, Any],
        newly_included: list[tuple[str, str]],
    ) -> None:
        """Confirm each newly included Repository of a selection Operation once.

        This is the production trigger for the Tier 0 observation closed loop
        (``crl.registry_presence.observe_repository``): it runs only from the
        Worker, only after the selection Operation has reached its terminal
        ``succeeded`` state and its authoritative ``scope_repositories`` rows
        are committed, and never from the HTTP request thread.  *newly_included*
        is the canonical-Repository-URI pre-INSERT difference computed in the
        terminal transaction, so a re-run over already-managed repositories
        confirms nothing and a duplicate URI (defense in depth) confirms once.

        Guarantees (design §3.2/§3.3/§3.4, P1–P4):

        * authorization still reads ONLY ``scope_repositories`` — each
          Repository is re-checked with :func:`repository_is_in_scope` inside
          the observation transaction before any network call;
        * one bounded transaction per Repository, so an observation that
          cannot be written leaves zero half-state (no observation row) while
          the already-committed inclusion is untouched;
        * a partial / timeout / failed observation is recorded as an honest
          ``partial`` log entry that never advances the baseline and NEVER
          produces ``absent``;
        * an unexpected failure in this best-effort confirmation step never
          fails the selection Operation nor crashes the Worker.

        Returns no value; the outcome is observable through
        ``repository_observations`` / ``tag_observations`` /
        ``artifacts.last_seen_at``.
        """
        payload = result.get("scope_persistence")
        if not isinstance(payload, dict):
            return
        doc = getattr(self._config, "scope_document", None)
        if doc is None:
            return
        adapter_id = payload.get("adapter_id")
        entries = newly_included
        if not isinstance(adapter_id, str) or not isinstance(entries, list):
            return

        source = self._build_tier0_observation_source(doc, adapter_id)
        if source is None:
            # No usable server-fixed registry access: the confirmation step is
            # skipped entirely, leaving the Repository ``unknown`` (never
            # ``absent``).  The inclusion itself remains valid.
            return
        observed_at = utcnow()

        for entry in entries:
            if not isinstance(entry, (list, tuple)) or not entry:
                continue
            canonical = entry[0]
            try:
                self._observe_one_repository(
                    canonical, adapter_id, source, observed_at, operation_id)
            except Exception:
                # Best-effort: a registry failure must never fail the
                # selection Operation.  The per-Repository transaction has
                # already rolled back, so no half-state is committed.
                continue

    def _build_tier0_observation_source(
        self, doc: Any, adapter_id: str,
    ) -> Any:
        """Assemble the read-only Tier 0 source for one adapter, or ``None``.

        Shared by the post-inclusion confirmation and the periodic refresh so
        both triggers use the exact same server-fixed origin/credential
        assembly path (U2).  Any missing or undecodable source fails closed
        with ``None``: the caller skips the adapter's Repositories and leaves
        them ``unknown`` — never ``absent`` and never a partial write.
        """
        adapter = getattr(doc, "adapter_by_id", {}).get(adapter_id)
        if adapter is None or adapter.kind not in ("oci", "harbor"):
            return None
        from .collectors.oci_named_resolve import OciNamedResolver
        from .config_v2_assembly import assemble_operator_adapter
        from .registry_presence import OciNamedResolverObservationSource

        try:
            auth = assemble_operator_adapter(
                doc, adapter_id, _EnvSecretResolver())
            limits = doc.limits
            named = OciNamedResolver(
                adapter=adapter,
                auth=auth,
                timeout_seconds=limits.request_timeout_seconds,
                max_response_bytes=limits.max_response_bytes,
                max_attempts=limits.max_attempts,
            )
        except Exception:
            return None
        return OciNamedResolverObservationSource(named)

    def _observe_one_repository(
        self,
        repository_uri: str,
        adapter_id: str,
        source: Any,
        observed_at: str,
        operation_id: str | None,
    ) -> None:
        """Run and persist one Tier 0 observation in its own transaction.

        Shared verbatim by the post-inclusion confirmation (non-NULL
        ``operation_id``) and the periodic refresh (NULL), so authorization,
        transaction boundary, classification and projection are identical.
        """
        from .registry_presence import observe_repository
        from .scope_repositories import repository_is_in_scope

        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # Authorization is unchanged: only ``scope_repositories``
                # decides whether a Repository may be observed.  Tier 0 skips
                # an inactive row; scope membership itself is untouched.
                if not repository_is_in_scope(conn, repository_uri):
                    conn.rollback()
                    return
                status = conn.execute(
                    "SELECT status FROM scope_repositories "
                    "WHERE repository_uri = ?", (repository_uri,),
                ).fetchone()
                if status is None or status["status"] != "active":
                    conn.rollback()
                    return
                summary = observe_repository(
                    conn,
                    repository_uri=repository_uri,
                    adapter_id=adapter_id,
                    source=source,
                    observed_at=observed_at,
                    source_operation_id=operation_id,
                )
                if summary.get("baseline_advancing"):
                    self._project_artifact_last_seen(
                        conn, repository_uri, summary, observed_at)
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def _project_artifact_last_seen(
        self,
        conn: Any,
        repository_uri: str,
        summary: dict[str, Any],
        observed_at: str,
    ) -> None:
        """Refresh ``artifacts.last_seen_at`` for the observed digest set.

        ``last_seen_at`` is an existence projection input (design §3.2); it is
        stamped only for digests present in a baseline-advancing observation
        and never moves backwards.  No row is ever deleted.
        """
        observed_set = summary.get("observed_set")
        if not isinstance(observed_set, dict):
            return
        digests = sorted({
            digest for digest in observed_set.values()
            if isinstance(digest, str) and digest.startswith("sha256:")
        })
        if not digests:
            return
        placeholders = ",".join("?" * len(digests))
        conn.execute(
            "UPDATE artifacts SET last_seen_at = ? "
            "WHERE repository_uri = ? AND digest_algorithm = 'sha256' "
            f"AND ('sha256:' || digest_hex) IN ({placeholders}) "
            "AND (last_seen_at IS NULL OR last_seen_at <= ?)",
            (observed_at, repository_uri, *digests, observed_at),
        )

    # ----------------------------------------------------------------
    # Periodic Tier 0 refresh (fixed in-memory cadence)
    # ----------------------------------------------------------------

    def _tier0_periodic_due(self) -> bool:
        import time

        return (
            time.monotonic() - self._tier0_periodic_last_refresh
            >= _TIER0_PERIODIC_REFRESH_INTERVAL_SECONDS
        )

    def _maybe_run_tier0_periodic_refresh(self) -> bool:
        """Run one periodic Tier 0 sweep when the in-memory period elapsed.

        Called only from the idle branch of ``run_once`` when ``claim_next``
        returned None.  The queue may be refilled just after that point (for
        example by batch reconciliation), so the sweep observes at most one
        Repository and then yields; it is never invoked from the HTTP request
        thread (design R3 §1/§2.2/§3/§2.7).  The start timestamp is stamped
        before the work so a slow sweep cannot immediately retrigger; the
        cadence lives only in process memory, so a restart resets it and the
        next sweep is a full interval later — never a DB-derived catch-up
        (design §2.9, CE5).

        A sweep failure never changes an Operation, never leaves half-state and
        never crashes the Worker (design §2.6, CE3): the whole routine is
        absorbed into a stable, de-valued diagnostic.
        """
        import time

        if not self._tier0_periodic_due():
            return False
        self._tier0_periodic_last_refresh = time.monotonic()
        try:
            self._run_tier0_periodic_refresh()
        except Exception as exc:
            print(
                json.dumps({
                    "event": "tier0_periodic_refresh_error",
                    "errorCode": "tier0_periodic_refresh_error",
                    "diagnostic": type(exc).__name__,
                }, ensure_ascii=False),
                file=sys.stderr,
            )
        return True

    def _run_tier0_periodic_refresh(self) -> None:
        """Sweep the in-scope Repositories via the shared observation path.

        Runs only from the idle branch and processes the window **in Repository
        order** (never regrouped by adapter), one entry at a time; after each
        entry it checks the queue and, if an Operation is now queued, ends the
        round early so the pending Operation is claimed after at most one
        bounded step (design R3 §2.2/§2.6, CE7).  The in-memory resume key stores
        only the canonical ``repository_uri`` (never the mutable ``adapter_id``,
        which is used solely for source assembly), so an early yield or a
        completed window continues from the first unattempted Repository — even
        when the scope is appended to between rounds (best effort; scope growth
        before the resume key is covered on wrap).  Each Repository is
        observed in its own transaction through :meth:`_observe_one_repository`
        with ``source_operation_id`` NULL (design §2/§3).  An adapter's
        server-fixed source is assembled lazily and cached for the sweep; an
        entry whose adapter cannot be assembled is still counted as attempted
        (skipped) so the resume key passes over it and its Repositories stay
        ``unknown`` (U2 fail-closed).
        """
        doc = getattr(self._config, "scope_document", None)
        if doc is None:
            return
        repositories = self._load_scope_repositories_for_refresh()
        if not repositories:
            return
        total = len(repositories)
        window, start = self._tier0_periodic_window(repositories)
        observed_at = utcnow()
        sources: dict[str, Any] = {}
        attempted = 0
        for repository_uri, adapter_id in window:
            if adapter_id not in sources:
                sources[adapter_id] = self._build_tier0_observation_source(
                    doc, adapter_id)
            source = sources[adapter_id]
            if source is not None:
                try:
                    self._observe_one_repository(
                        repository_uri, adapter_id, source, observed_at, None)
                except Exception:
                    # A single Repository failure rolls back its own
                    # transaction and must not block the remaining ones.
                    pass
            # An unassemblable adapter's entry is still "attempted" (skipped)
            # so the resume key passes over it instead of stalling on it.
            attempted += 1
            # Per-Repository yield: once an Operation is queued, end the round
            # so the pending Operation is claimed; the rest is left to a later
            # interval (design R3 §2.2/§2.6, CE7).
            if self._has_queued_tasks():
                self._set_tier0_resume_key(repositories, start, attempted)
                return
        self._set_tier0_resume_key(repositories, start, attempted)

    def _set_tier0_resume_key(
        self,
        repositories: list[tuple[str, str]],
        start: int,
        attempted: int,
    ) -> None:
        """Store the canonical ``repository_uri`` of the first unattempted entry.

        Both a completed window and an early per-Repository yield advance by the
        number of window entries attempted (observed, failed, or skipped as an
        unassemblable adapter).  Only the stable Repository URI is stored, never
        the mutable ``adapter_id``, so a legal re-inclusion that rebinds the
        same URI to another adapter still resumes at that URI (design R3 §2.2,
        CE7).
        """
        self._tier0_periodic_resume = repositories[
            (start + attempted) % len(repositories)][0]

    def _load_scope_repositories_for_refresh(self) -> list[tuple[str, str]]:
        """Read-only, deterministic ``(repository_uri, adapter_id)`` list.

        Enumeration is the only scope read here: authorization is re-decided
        per Repository inside the observation transaction, so a Repository
        that leaves scope between this read and the write is skipped (CE6).
        """
        with open_connection(self._db_path) as conn:
            rows = conn.execute(
                "SELECT repository_uri, adapter_id FROM scope_repositories "
                "WHERE status = 'active' "
                "ORDER BY repository_uri ASC, adapter_id ASC",
            ).fetchall()
        return [(row["repository_uri"], row["adapter_id"]) for row in rows]

    def _tier0_periodic_window(
        self, repositories: list[tuple[str, str]],
    ) -> tuple[list[tuple[str, str]], int]:
        """Return the bounded window in Repository order and its start index.

        The window starts at the first entry whose canonical Repository URI is
        at or after the in-memory resume key (or at the head when the key is
        absent or past the end) and wraps.  Positioning compares only the URI,
        never the mutable ``adapter_id``; entries are still processed in this
        exact order and are never regrouped by adapter, so the attempt count
        maps one-to-one onto window positions (design R3 §2.2, CE7).
        """
        total = len(repositories)
        if total == 0:
            return [], 0
        limit = _TIER0_PERIODIC_REFRESH_MAX_REPOSITORIES
        size = min(limit, total)
        start = 0
        resume = self._tier0_periodic_resume
        if resume is not None:
            start = bisect_left(repositories, resume, key=lambda entry: entry[0])
            if start >= total:
                start = 0
        window = [repositories[(start + offset) % total]
                  for offset in range(size)]
        return window, start

    # ----------------------------------------------------------------
    # Handler: verify-artifact
    # ----------------------------------------------------------------

    def _handle_complete_artifact_evidence_batch(
        self, claimed: dict[str, Any],
    ) -> dict[str, Any]:
        """Materialize an Artifact Evidence Batch and mark the parent
        Operation succeeded (which only means the batch was materialised —
        the Batch resource carries the overall progress, design §7.2)."""
        import json as _json
        from .artifact_evidence_batch_coordinator import (
            BatchError,
            batch_failure_diagnostic,
            materialize_batch,
        )
        from .config_facade import (
            ConfigFacadeIncomplete,
            config_facade_incomplete_diagnostic,
            require_config_facade,
        )

        try:
            # R4-F1: assert the full contract before the FIRST facade read in
            # this handler (the feature gate) and keep the ConfigFacadeIncomplete
            # mapping covering the whole protected region.
            require_config_facade(self._config)
            if not self._config.ops_artifact_evidence_batches_allowed():
                return {
                    "status": "blocked",
                    "error_code": "artifact_evidence_batches_disabled",
                    "error_message": (
                        "artifact evidence batches are disabled in config"
                    ),
                    "status_reason": (
                        "operations.artifact_evidence_batches is not enabled"
                    ),
                }

            target_uri = claimed.get("target_uri") or ""
            if not target_uri.startswith("crl://artifact-evidence-batches/"):
                return {
                    "status": "failed",
                    "error_code": "batch_coordinator_error",
                    "error_message": "the batch parent target is invalid",
                }
            batch_id = target_uri.rsplit("/", 1)[-1]
            if not batch_id.startswith("aeb-") or len(batch_id) != 68:
                return {
                    "status": "failed",
                    "error_code": "batch_coordinator_error",
                    "error_message": "the batch parent target is invalid",
                }
            outcome = materialize_batch(
                self._db_path, self._config, self._config.objects_dir,
                batch_id,
            )
        except ConfigFacadeIncomplete as exc:
            diagnostic = config_facade_incomplete_diagnostic(exc)
            return {
                "status": "failed",
                "error_code": exc.code,
                "error_message": f"batch coordination failed: {diagnostic}",
                "status_reason": diagnostic,
                "event_message": (
                    f"batch materialization failed: {exc.code}"),
                "event_details_json": _json.dumps(
                    {"failureDiagnostic": diagnostic}, ensure_ascii=False),
            }
        except BatchError as exc:
            return {
                "status": "failed",
                "error_code": exc.code or "batch_coordinator_error",
                "error_message": "batch coordination failed",
                "event_message": f"batch materialization failed: "
                                 f"{exc.code or 'batch_coordinator_error'}",
            }
        except Exception as exc:
            diagnostic = batch_failure_diagnostic(exc, self._config)
            return {
                "status": "failed",
                "error_code": "batch_coordinator_error",
                "error_message": f"batch coordination failed: {diagnostic}",
                "status_reason": diagnostic,
                "event_message": f"batch coordination failed: {diagnostic}",
                "event_details_json": _json.dumps(
                    {"failureDiagnostic": diagnostic}, ensure_ascii=False),
            }

        return {
            "status": "succeeded",
            "result_json": _json.dumps(outcome, ensure_ascii=False),
            "event_message": "artifact evidence batch materialized",
            "event_details_json": _json.dumps(
                {"batchId": outcome.get("batchId"),
                 "materialized": outcome.get("materialized", True)},
                ensure_ascii=False,
            ),
        }

    # ----------------------------------------------------------------
    # Handler: verify-artifact
    # ----------------------------------------------------------------

    def _handle_verify_artifact(self, claimed: dict[str, Any]) -> dict[str, Any]:
        """Call the Verifier for an artifact."""
        from .verifier_client import VerifierClient

        client = VerifierClient(
            verifier_url=self._config.verifier_url,
            verifier_token=self._config.verifier_token,
            timeout_seconds=self._config.evidence_verifier_timeout_seconds,
        )

        # Build image_ref from target.
        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]
        # target_uri is like oci://harbor.crl:5080/target-v3-cicd/target-v3-cicd
        # Strip oci:// prefix and replace with the registry host:port.
        if target_uri.startswith("oci://"):
            # Build: harbor.crl:5080/target-v3-cicd/target-v3-cicd@sha256:<hex>
            rest = target_uri[6:]  # Remove oci://
            image_ref = f"{rest}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        result = client.verify(image_ref)

        now = utcnow()

        # Build verification_records entry.
        from crl.shared import stable_id
        import hashlib
        import json as _json

        ver_record = {
            "id": stable_id(
                "vr",
                f"{claimed['target_id']}|{self._config.verifier_url}|{now}",
            ),
            "artifact_id": claimed["target_id"],
            "verifier_id": "crl-verifier",
            "verifier_url_origin": self._config.verifier_url,
            "trust_policy_digest": result.get("trust_policy_digest") or "",
            "verification_kind": "fixed-policy",
            "trust_anchor_digest": result.get("trust_policy_digest") or "",
            "status": result["status"],
            "verified_at": now,
            "evidence_id": None,
            "error_code": result.get("error_code"),
            "error_message": result.get("error_message"),
            "details_json": _json.dumps(
                result.get("details", {}), ensure_ascii=False,
            )[:65536],
        }

        # Build verification record — caller writes it atomically in the
        # same transaction as the Operation terminal state.
        ver_record = {
            "id": stable_id(
                "vr",
                f"{claimed['target_id']}|{self._config.verifier_url}|{now}",
            ),
            "artifact_id": claimed["target_id"],
            "verifier_id": "crl-verifier",
            "verifier_url_origin": self._config.verifier_url,
            "trust_policy_digest": result.get("trust_policy_digest") or "",
            "verification_kind": "fixed-policy",
            "trust_anchor_digest": result.get("trust_policy_digest") or "",
            "status": result["status"],
            "verified_at": now,
            "evidence_id": None,
            "error_code": result.get("error_code"),
            "error_message": result.get("error_message"),
            "details_json": _json.dumps(
                result.get("details", {}), ensure_ascii=False,
            )[:65536],
        }

        if result["status"] == "verified":
            op_status = "succeeded"
            op_error_code = None
            op_error_message = None
        elif result["status"] == "rejected":
            op_status = "failed"
            op_error_code = "verifier_rejected"
            op_error_message = self._verifier_rejected_message(
                claimed["target_id"],
                result,
            )
        else:
            op_status = "failed"
            op_error_code = result.get("error_code", "verifier_execution_error")
            op_error_message = result.get("error_message",
                                          "Verifier could not execute")[:1024]

        return {
            "status": op_status,
            "error_code": op_error_code,
            "error_message": op_error_message,
            "result_json": _json.dumps({
                "verificationStatus": result["status"],
                "trustPolicyDigest": result.get("trust_policy_digest"),
            }),
            "event_message": f"Verifier returned {result['status']}",
            "event_details_json": _json.dumps(
                {"verificationStatus": result["status"],
                 "trustPolicyDigest": result.get("trust_policy_digest")},
                ensure_ascii=False,
            ),
            # Pass the verification record to the caller so it can be
            # written atomically in the Operation terminal transaction.
            "verification_record": ver_record,
        }

    # ----------------------------------------------------------------
    # Handler: verify-evidence (per-evidence external bundle / manifest)
    # ----------------------------------------------------------------

    _VERIFY_EVIDENCE_REQUEST_KEYS = frozenset({
        "operationType", "target", "verificationRequest", "expectedBasis",
        "manifestVerificationSnapshot",
    })
    _VERIFY_EVIDENCE_TARGET_KEYS = frozenset({
        "kind", "artifactId", "evidenceId", "repositoryUri", "digest",
    })

    def _parse_verify_evidence_request(
        self, claimed: dict[str, Any], conn: Any = None,
    ) -> tuple[
        dict[str, Any] | None, dict[str, Any] | None,
        dict[str, str] | None, dict[str, Any] | None, str | None,
    ]:
        if conn is not None:
            row = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        else:
            with open_connection(self._db_path) as conn2:
                row = conn2.execute(
                    "SELECT request_json FROM operations WHERE id = ?",
                    (claimed["id"],),
                ).fetchone()
        if not row or not row["request_json"]:
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        try:
            payload = json.loads(row["request_json"])
        except (json.JSONDecodeError, TypeError):
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        if not isinstance(payload, dict) \
                or set(payload) - self._VERIFY_EVIDENCE_REQUEST_KEYS:
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        if payload.get("operationType") != "verify-evidence":
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        target = payload.get("target")
        if not isinstance(target, dict) \
                or set(target) != self._VERIFY_EVIDENCE_TARGET_KEYS:
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        if target.get("kind") != "evidence":
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        if target.get("artifactId") != claimed.get("target_id"):
            return None, None, None, None, "verify_evidence_target_mismatch"
        if target.get("repositoryUri") != claimed.get("target_uri"):
            return None, None, None, None, "verify_evidence_target_mismatch"
        if target.get("digest") != claimed.get("target_digest"):
            return None, None, None, None, "verify_evidence_target_mismatch"
        if not isinstance(target.get("evidenceId"), str) \
                or not target["evidenceId"]:
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        request = payload.get("verificationRequest")
        if request is not None and not isinstance(request, dict):
            return None, None, None, None, "verify_evidence_invalid_request_payload"
        from .per_evidence_verification import complete_basis
        values = complete_basis(payload.get("expectedBasis"))
        basis = None if values is None else {
            "precisePolicyDigest": values[0],
            "signerId": values[1],
            "publicKeySha256": values[2],
            "trustAnchorDigest": values[3],
        }
        from .per_evidence_verification import parse_manifest_snapshot
        raw_snapshot = payload.get("manifestVerificationSnapshot")
        snapshot = None
        if raw_snapshot is not None:
            try:
                snapshot = parse_manifest_snapshot(raw_snapshot)
            except ValueError:
                return None, None, None, None, "verify_evidence_invalid_request_payload"
        return target, request, basis, snapshot, None

    def _precise_expected_basis(self) -> dict[str, str] | None:
        values = {
            "precisePolicyDigest": getattr(
                self._config, "expected_precise_policy_digest", None),
            "signerId": getattr(self._config, "expected_signer_id", None),
            "publicKeySha256": getattr(
                self._config, "expected_public_key_sha256", None),
            "trustAnchorDigest": getattr(
                self._config, "expected_trust_anchor_digest", None),
        }
        if not all(isinstance(v, str) and v for v in values.values()):
            return None
        return values

    @staticmethod
    def _object_digest_from_uri(uri: str) -> str | None:
        if not isinstance(uri, str) or not uri.startswith("objects://sha256/"):
            return None
        raw = uri[len("objects://sha256/"):].replace("/", "")
        return raw if re.fullmatch(r"[0-9a-f]{64}", raw) else None

    def _manifest_members_for_artifact(
        self, conn: Any, artifact_id: str,
    ) -> list[Any]:
        from .per_evidence_verification import crl_observation_members
        return crl_observation_members(conn, artifact_id)

    def _handle_verify_evidence(self, claimed: dict[str, Any]) -> dict[str, Any]:
        if claimed.get("precommit_error"):
            return self._verify_evidence_precall_failure(
                claimed["precommit_error"])
        from .object_store import ObjectStore
        from .per_evidence_verification import (
            EXTERNAL_BUNDLE_KIND, MANIFEST_KIND, MANIFEST_PREDICATE,
            PerEvidenceRequestError, build_external_request,
            validate_external_request, validate_request_against_target,
        )
        from .verifier_client import VerifierClient

        target, request_payload, basis, manifest_snapshot, parse_error = (
            self._parse_verify_evidence_request(claimed))
        if parse_error is not None:
            return self._verify_evidence_precall_failure(parse_error)
        assert target is not None
        if isinstance(request_payload, dict) \
                and request_payload.get("kind") == MANIFEST_KIND:
            return self._handle_verify_evidence_manifest(
                claimed, target, request_payload, basis, manifest_snapshot)
        evidence_id = target["evidenceId"]
        artifact_id = target["artifactId"]
        repository_uri = target["repositoryUri"]
        statement_digest = target["digest"]
        statement_hex = statement_digest[7:]

        with open_connection(self._db_path) as conn:
            evidence = conn.execute(
                "SELECT id, artifact_id, subject_uri, subject_digest_hex, "
                "       predicate_type, producer_id, envelope_sha256, "
                "       envelope_size_bytes, envelope_storage_uri, "
                "       statement_sha256 "
                "FROM evidence_records WHERE id = ?",
                (evidence_id,),
            ).fetchone()
            artifact = conn.execute(
                "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            scope_row = conn.execute(
                "SELECT status FROM scope_repositories "
                "WHERE repository_uri = ?",
                (repository_uri,),
            ).fetchone()
        if evidence is None or artifact is None:
            return self._verify_evidence_precall_failure(
                "verify_evidence_target_not_found")
        if scope_row is None:
            return self._verify_evidence_precall_failure(
                "repository_not_in_scope")
        if evidence["artifact_id"] != artifact_id \
                or evidence["subject_uri"] != repository_uri \
                or evidence["statement_sha256"] != statement_hex \
                or evidence["subject_digest_hex"] != artifact["digest_hex"]:
            return self._verify_evidence_precall_failure(
                "verify_evidence_target_mismatch")

        if basis is None:
            return self._verify_evidence_precall_failure(
                "verifier_basis_unavailable")
        # F3: a first execution must have BOTH the attempt's fixed basis and
        # the current basis available at call time.  An unavailable current
        # basis makes the attempt unable to participate in the current slot, so
        # it fails before any Verifier call with zero per-evidence rows.  When
        # both are available the fixed basis remains the ONLY basis used for
        # the call and the terminal recheck (never the current config basis).
        if not claimed.get("recovered") \
                and self._precise_expected_basis() is None:
            return self._verify_evidence_precall_failure(
                "verifier_basis_unavailable")
        if evidence["producer_id"] == "crl-observation" \
                or evidence["predicate_type"] == MANIFEST_PREDICATE:
            return self._verify_evidence_precall_failure("wrong_predicate")
        if not isinstance(request_payload, dict):
            return self._verify_evidence_precall_failure(
                "verify_evidence_request_required")

        store = ObjectStore(self._config.objects_dir)
        try:
            raw_object = store.get(evidence["envelope_sha256"])
        except (ValueError, OSError):
            raw_object = None
        if raw_object is None:
            return self._verify_evidence_precall_failure(
                "evidence_object_missing")
        if hashlib.sha256(raw_object).hexdigest() != evidence["envelope_sha256"] \
                or len(raw_object) != evidence["envelope_size_bytes"]:
            return self._verify_evidence_precall_failure(
                "evidence_object_mismatch")

        try:
            if request_payload.get("protocolVersion") == "1":
                call_request = dict(request_payload)
                call_request["requestId"] = claimed["id"]
            else:
                call_request = build_external_request(
                    request_payload, raw_object, request_id=claimed["id"])
            request = validate_external_request(call_request)
        except PerEvidenceRequestError as exc:
            return self._verify_evidence_precall_failure(exc.code)

        mismatch = validate_request_against_target(
            request,
            repository_uri=repository_uri,
            subject_digest_hex=evidence["subject_digest_hex"],
            predicate_type=evidence["predicate_type"],
            statement_sha256=evidence["statement_sha256"],
            envelope_sha256=evidence["envelope_sha256"],
            envelope_size_bytes=evidence["envelope_size_bytes"],
        )
        if mismatch is not None:
            return self._verify_evidence_precall_failure(mismatch)

        client = VerifierClient(
            verifier_url=self._config.verifier_url,
            verifier_token=self._config.verifier_token,
            timeout_seconds=self._config.evidence_verifier_timeout_seconds,
            max_response_bytes=self._config.sync_max_response_bytes,
        )
        receipt = client.verify_evidence(
            call_request, expected_basis=basis,
            expected_statement_sha256=evidence["statement_sha256"],
        )
        trust = receipt.get("trust", {})
        if receipt["status"] == "verified":
            status = "verified"
        elif receipt["status"] == "rejected":
            status = "rejected"
        else:
            status = "execution_error"

        record = self._verification_record_payload(
            claimed, evidence, EXTERNAL_BUNDLE_KIND, status,
            signature_object_sha256=evidence["envelope_sha256"],
            attempt_scope="single",
            trust=(trust if isinstance(trust, dict) and trust else basis),
            error_code=receipt.get("error_code"),
            error_message=receipt.get("error_message"),
            details={
                "receiptStatus": receipt["status"],
                "objectSizeBytes": len(raw_object),
            },
        )

        if status == "verified":
            op_status, error_code, error_message = "succeeded", None, None
        elif status == "rejected":
            op_status = "failed"
            error_code = "verifier_rejected"
            error_message = "evidence was rejected by the precise trust policy"
        else:
            op_status = "failed"
            error_code = receipt.get("error_code") or "verifier_execution_error"
            error_message = (
                receipt.get("error_message") or "precise verification failed")
        return {
            "status": op_status,
            "error_code": error_code,
            "error_message": error_message,
            "per_evidence_records": [record],
        }

    def _manifest_result(
        self, status: str, binding: dict[str, Any], *,
        called: bool, in_set: bool, code: str | None = None,
        receipt_status: str | None = None, object_size: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(binding, dict):
            binding = {
                "objectSha256": "0" * 64,
                "objectSizeBytes": 0,
                "mediaType": "",
                "predicateType": "",
                "repositoryUri": "",
                "subjectDigestHex": "",
                "manifestSha256": "0" * 64,
                "setDigest": "0" * 64,
                "setDigestVersion": "v1",
            }
        payload = {
            "manifestStatus": status,
            "manifestSha256": binding["manifestSha256"],
            "setDigest": binding["setDigest"],
            "setDigestVersion": binding["setDigestVersion"],
            "signatureObjectSha256": binding["objectSha256"],
            "targetInSet": in_set,
        }
        if code is not None:
            payload["reason"] = code
        return {
            "manifest_result": {
                "called": called,
                "binding": binding,
                "targetInSet": in_set,
                "receiptStatus": receipt_status,
                "objectSizeBytes": object_size,
            },
            "result_json": json.dumps(
                payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        }

    def _manifest_precall_failure(
        self, code: str, binding: dict[str, Any] | None = None,
        *, in_set: bool = False,
    ) -> dict[str, Any]:
        if binding is None:
            binding = {
                "objectSha256": "0" * 64,
                "objectSizeBytes": 0,
                "mediaType": "",
                "predicateType": "",
                "repositoryUri": "",
                "subjectDigestHex": "",
                "manifestSha256": "0" * 64,
                "setDigest": "0" * 64,
                "setDigestVersion": "v1",
            }
        result = {
            "status": "failed",
            "error_code": code,
            "error_message": _runtime_blocked_message(code),
        }
        result.update(self._manifest_result(
            "execution_error", binding, called=False, in_set=in_set, code=code))
        return result

    def _handle_verify_evidence_manifest(
        self, claimed: dict[str, Any], target: dict[str, Any],
        request_payload: dict[str, Any], basis: dict[str, str] | None,
        manifest_snapshot: dict[str, Any] | None,
    ) -> dict[str, Any]:
        from .object_store import ObjectStore
        from .per_evidence_verification import (
            MANIFEST_PREDICATE, PerEvidenceRequestError,
            build_manifest_request, compute_set_digest_v1,
            crl_observation_members, derive_manifest_bundle, evidence_identity,
            member_identity, parse_manifest_request_metadata,
            parse_manifest_snapshot, select_signed_manifest_object,
        )
        from .verifier_client import VerifierClient

        try:
            binding = parse_manifest_request_metadata(request_payload)
        except PerEvidenceRequestError as exc:
            return self._manifest_precall_failure(exc.code)
        if manifest_snapshot is None:
            return self._manifest_precall_failure(
                "manifest_snapshot_missing", binding)
        try:
            frozen = parse_manifest_snapshot(manifest_snapshot)
        except PerEvidenceRequestError as exc:
            return self._manifest_precall_failure(exc.code, binding)
        if frozen["setDigest"] != binding["setDigest"] \
                or frozen["setDigestVersion"] != binding["setDigestVersion"]:
            return self._manifest_precall_failure(
                "manifest_snapshot_mismatch", binding)
        binding = dict(binding)
        binding["setDigest"] = frozen["setDigest"]
        binding["setDigestVersion"] = frozen["setDigestVersion"]
        evidence_id = target["evidenceId"]
        artifact_id = target["artifactId"]
        repository_uri = target["repositoryUri"]

        with open_connection(self._db_path) as conn:
            evidence = conn.execute(
                "SELECT id, artifact_id, subject_uri, subject_digest_hex, "
                "       predicate_type, producer_id, envelope_sha256, "
                "       envelope_size_bytes, envelope_storage_uri, "
                "       statement_sha256 "
                "FROM evidence_records WHERE id = ?",
                (evidence_id,),
            ).fetchone()
            artifact = conn.execute(
                "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            scope_row = conn.execute(
                "SELECT status FROM scope_repositories "
                "WHERE repository_uri = ?",
                (repository_uri,),
            ).fetchone()
            if evidence is None or artifact is None:
                return self._manifest_precall_failure(
                    "verify_evidence_target_not_found", binding)
            if scope_row is None:
                return self._manifest_precall_failure(
                    "repository_not_in_scope", binding)
            if evidence["artifact_id"] != artifact_id \
                    or evidence["subject_uri"] != repository_uri \
                    or evidence["statement_sha256"] != target["digest"][7:] \
                    or evidence["subject_digest_hex"] != artifact["digest_hex"]:
                return self._manifest_precall_failure(
                    "verify_evidence_target_mismatch", binding)
            if binding["predicateType"] != MANIFEST_PREDICATE:
                return self._manifest_precall_failure("wrong_predicate", binding)
            if binding["repositoryUri"] != repository_uri \
                    or binding["subjectDigestHex"] != artifact["digest_hex"]:
                return self._manifest_precall_failure("subject_mismatch", binding)
            if basis is None:
                return self._manifest_precall_failure(
                    "verifier_basis_unavailable", binding)

            object_row = select_signed_manifest_object(
                conn, artifact_id, subject_uri=repository_uri,
                subject_digest_hex=artifact["digest_hex"],
                manifest_sha256=binding["manifestSha256"],
                set_digest=binding["setDigest"],
                set_digest_version=binding["setDigestVersion"])
            if object_row is None:
                return self._manifest_precall_failure(
                    "manifest_object_missing", binding)
            if object_row["signature_object_sha256"] != binding["objectSha256"] \
                    or object_row["size_bytes"] != binding["objectSizeBytes"]:
                return self._manifest_precall_failure(
                    "manifest_object_mismatch", binding)

            members = crl_observation_members(conn, artifact_id)
            current_set_digest = compute_set_digest_v1(members) if members else None
            member_keys = {
                (member.predicate_type, member.producer_id,
                 member.statement_sha256) for member in members}
            in_set = evidence_identity(evidence)[1:] in member_keys

        store = ObjectStore(self._config.objects_dir)
        object_sha = object_row["signature_object_sha256"]
        try:
            raw_object = store.get(object_sha)
        except (ValueError, OSError):
            raw_object = None
        if raw_object is None:
            return self._manifest_precall_failure(
                "manifest_object_missing", binding, in_set=in_set)
        if hashlib.sha256(raw_object).hexdigest() != object_sha \
                or len(raw_object) != object_row["size_bytes"] \
                or len(raw_object) != binding["objectSizeBytes"]:
            return self._manifest_precall_failure(
                "manifest_object_mismatch", binding, in_set=in_set)
        try:
            derived = derive_manifest_bundle(raw_object)
        except PerEvidenceRequestError as exc:
            return self._manifest_precall_failure(
                exc.code, binding, in_set=in_set)
        if derived["predicateType"] != MANIFEST_PREDICATE \
                or derived["manifestSha256"] != binding["manifestSha256"] \
                or derived["setDigest"] != binding["setDigest"]:
            return self._manifest_precall_failure(
                "manifest_content_mismatch", binding, in_set=in_set)
        expected_subject_name = repository_uri[len("oci://"):] \
            if repository_uri.startswith("oci://") else repository_uri
        if derived["subjectName"] != expected_subject_name \
                or derived["subjectDigestHex"] != artifact["digest_hex"]:
            return self._manifest_precall_failure(
                "subject_mismatch", binding, in_set=in_set)
        if current_set_digest is None \
                or binding["setDigest"] != current_set_digest \
                or object_row["set_digest"] != current_set_digest:
            return self._manifest_precall_failure(
                "manifest_set_digest_not_current", binding, in_set=in_set)

        try:
            call_request = build_manifest_request(
                request_payload, raw_object, request_id=claimed["id"],
                statement_sha256=derived["statementSha256"],
                snapshot=manifest_snapshot)
        except PerEvidenceRequestError as exc:
            return self._manifest_precall_failure(
                exc.code, binding, in_set=in_set)
        client = VerifierClient(
            verifier_url=self._config.verifier_url,
            verifier_token=self._config.verifier_token,
            timeout_seconds=self._config.evidence_verifier_timeout_seconds,
            max_response_bytes=self._config.sync_max_response_bytes,
        )
        receipt = client.verify_evidence(
            call_request, expected_basis=basis,
            expected_statement_sha256=derived["statementSha256"],
        )
        trust = receipt.get("trust", {})
        if receipt["status"] == "verified":
            status = "verified"
        elif receipt["status"] == "rejected":
            status = "rejected"
        else:
            status = "execution_error"

        records: list[dict[str, Any]] = []
        if status == "verified" and in_set:
            records.append(self._verification_record_payload(
                claimed, evidence, "crl-observation-manifest", status,
                signature_object_sha256=object_sha,
                attempt_scope="single",
                manifest_sha256=binding["manifestSha256"],
                set_digest=binding["setDigest"],
                set_digest_version=binding["setDigestVersion"],
                member_identity_value=member_identity(
                    evidence["producer_id"], evidence["predicate_type"],
                    evidence["statement_sha256"]),
                trust=(trust if isinstance(trust, dict) and trust else basis),
                error_code=receipt.get("error_code"),
                error_message=receipt.get("error_message"),
                details={
                    "receiptStatus": receipt["status"],
                    "objectSizeBytes": len(raw_object),
                    "targetInSet": True,
                },
            ))

        if status == "verified":
            op_status, error_code, error_message = "succeeded", None, None
        elif status == "rejected":
            op_status = "failed"
            error_code = "verifier_rejected"
            error_message = "manifest was rejected by the precise trust policy"
        else:
            op_status = "failed"
            error_code = receipt.get("error_code") or "verifier_execution_error"
            error_message = (
                receipt.get("error_message") or "precise manifest verification failed")
        result: dict[str, Any] = {
            "status": op_status,
            "error_code": error_code,
            "error_message": error_message,
            "per_evidence_records": records,
        }
        result.update(self._manifest_result(
            status, binding, called=True, in_set=in_set,
            receipt_status=receipt["status"], object_size=len(raw_object)))
        return result

    def _verify_evidence_precall_failure(self, code: str) -> dict[str, Any]:
        return {
            "status": "failed",
            "error_code": code,
            "error_message": _runtime_blocked_message(code),
        }

    def _verify_evidence_terminal_recheck(
        self, conn: Any, claimed: dict[str, Any], result: dict[str, Any],
        *, pending_object_sha256: str | None = None,
    ) -> str | None:
        import hashlib as _hashlib
        from .object_store import ObjectStore

        if isinstance(result.get("manifest_result"), dict):
            return self._verify_evidence_manifest_terminal_recheck(
                conn, claimed, result)

        records = [
            record for record in (result.get("per_evidence_records") or [])
            if isinstance(record, dict)
        ]
        if not records:
            return None
        operation = conn.execute(
            "SELECT operation_type, target_kind, target_id, target_uri, "
            "target_digest FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        if operation is None or operation["operation_type"] != "verify-evidence" \
                or operation["target_kind"] != "evidence":
            code = "verify_evidence_target_changed_in_flight"
        else:
            code = None
        _target, _request, basis, _snapshot, _parse_error = (
            self._parse_verify_evidence_request(claimed, conn))
        expected_basis = None if basis is None else (
            basis["precisePolicyDigest"], basis["signerId"],
            basis["publicKeySha256"], basis["trustAnchorDigest"])
        store = ObjectStore(self._config.objects_dir)
        for record in records:
            if code is not None:
                break
            if record.get("kind") != "external-bundle":
                continue
            artifact_id = operation["target_id"] or ""
            repository_uri = operation["target_uri"] or ""
            target_digest = operation["target_digest"] or ""
            record_basis = (
                record.get("precise_policy_digest"),
                record.get("signer_id"),
                record.get("public_key_sha256"),
                record.get("trust_anchor_digest"),
            )
            if expected_basis is None:
                code = "verifier_basis_unavailable"
                break
            if record.get("status") in ("verified", "rejected") \
                    and record_basis != expected_basis:
                code = "verifier_basis_changed_in_flight"
                break
            artifact = conn.execute(
                "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            scope = conn.execute(
                "SELECT 1 FROM scope_repositories WHERE repository_uri = ?",
                (repository_uri,),
            ).fetchone()
            evidence = conn.execute(
                "SELECT artifact_id, subject_uri, subject_digest_hex, "
                "       predicate_type, producer_id, statement_sha256, "
                "       envelope_sha256, envelope_size_bytes "
                "FROM evidence_records WHERE id = ?",
                (record.get("evidence_id"),),
            ).fetchone()
            expected_subject = (
                f"{repository_uri}@sha256:{evidence['subject_digest_hex']}"
                if evidence is not None else None)
            if artifact is None or scope is None or evidence is None \
                    or record.get("artifact_id") != artifact_id \
                    or artifact["repository_uri"] != repository_uri \
                    or evidence["artifact_id"] != artifact_id \
                    or evidence["subject_uri"] != repository_uri \
                    or evidence["subject_digest_hex"] != artifact["digest_hex"] \
                    or record.get("subject") != expected_subject \
                    or record.get("predicate_type") \
                    != evidence["predicate_type"] \
                    or record.get("producer_id") != evidence["producer_id"] \
                    or record.get("statement_sha256") \
                    != evidence["statement_sha256"] \
                    or target_digest != (
                        "sha256:" + evidence["statement_sha256"]) \
                    or record.get("signature_object_sha256") \
                    != evidence["envelope_sha256"]:
                code = "evidence_identity_changed_in_flight"
                break
            object_sha = evidence["envelope_sha256"]
            try:
                raw = store.get(object_sha)
            except (ValueError, OSError):
                raw = None
            details = record.get("details") or {}
            expected_size = details.get("objectSizeBytes")
            if raw is None \
                    or _hashlib.sha256(raw).hexdigest() != object_sha \
                    or len(raw) != evidence["envelope_size_bytes"] \
                    or (isinstance(expected_size, int)
                        and len(raw) != expected_size):
                code = "evidence_object_changed_in_flight"
                break
        if code is None:
            return None
        message = _runtime_blocked_message(code)
        for record in records:
            record["status"] = "execution_error"
            record["error_code"] = code
            record["error_message"] = message
            record["verified_at"] = None
            details = record.get("details")
            if not isinstance(details, dict):
                details = {}
            details["reason"] = code
            record["details"] = details
        return code

    def _verify_evidence_manifest_terminal_recheck(
        self, conn: Any, claimed: dict[str, Any], result: dict[str, Any],
    ) -> str | None:
        import hashlib as _hashlib
        from .object_store import ObjectStore
        from .per_evidence_verification import (
            MANIFEST_PREDICATE, compute_set_digest_v1,
            crl_observation_members, derive_manifest_bundle, evidence_identity,
            select_signed_manifest_object,
        )

        marker = result.get("manifest_result")
        if not isinstance(marker, dict) or not marker.get("called"):
            return None
        binding = marker.get("binding")
        required = (
            "objectSha256", "objectSizeBytes", "mediaType", "predicateType",
            "repositoryUri", "subjectDigestHex", "manifestSha256",
            "setDigest", "setDigestVersion")
        if not isinstance(binding, dict) \
                or any(key not in binding for key in required):
            binding = None
        else:
            binding = dict(binding)
        operation = conn.execute(
            "SELECT operation_type, target_kind, target_id, target_uri, "
            "target_digest FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        target, request_payload, basis, frozen_snapshot, parse_error = (
            self._parse_verify_evidence_request(claimed, conn))
        code: str | None = None
        if operation is None or operation["operation_type"] != "verify-evidence" \
                or operation["target_kind"] != "evidence" \
                or parse_error is not None or target is None or binding is None:
            code = "verify_evidence_target_changed_in_flight"
        elif basis is None:
            code = "verifier_basis_unavailable"
        elif frozen_snapshot is None \
                or frozen_snapshot["setDigest"] != binding["setDigest"] \
                or frozen_snapshot["setDigestVersion"] != binding["setDigestVersion"]:
            code = "manifest_snapshot_changed_in_flight"

        artifact_id = operation["target_id"] or "" if operation is not None else ""
        repository_uri = operation["target_uri"] or "" if operation is not None else ""
        target_digest = (
            operation["target_digest"] or "" if operation is not None else "")
        store = ObjectStore(self._config.objects_dir)
        if code is None:
            fixed_basis = (
                basis["precisePolicyDigest"], basis["signerId"],
                basis["publicKeySha256"], basis["trustAnchorDigest"])
            for record in result.get("per_evidence_records") or []:
                if record.get("kind") != "crl-observation-manifest":
                    continue
                record_basis = (
                    record.get("precise_policy_digest"),
                    record.get("signer_id"),
                    record.get("public_key_sha256"),
                    record.get("trust_anchor_digest"),
                )
                if record_basis != fixed_basis:
                    code = "verifier_basis_changed_in_flight"
                    break
            artifact = conn.execute(
                "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            scope = conn.execute(
                "SELECT 1 FROM scope_repositories WHERE repository_uri = ?",
                (repository_uri,),
            ).fetchone()
            evidence = conn.execute(
                "SELECT * FROM evidence_records WHERE id = ?",
                (target["evidenceId"],),
            ).fetchone()
            if artifact is None or scope is None or evidence is None \
                    or artifact["repository_uri"] != repository_uri \
                    or evidence["artifact_id"] != artifact_id \
                    or evidence["subject_uri"] != repository_uri \
                    or evidence["subject_digest_hex"] != artifact["digest_hex"] \
                    or target_digest != ("sha256:" + evidence["statement_sha256"]) \
                    or binding["repositoryUri"] != repository_uri \
                    or binding["subjectDigestHex"] != artifact["digest_hex"]:
                code = "evidence_identity_changed_in_flight"
        if code is None:
            members = crl_observation_members(conn, artifact_id)
            current_set_digest = compute_set_digest_v1(members) if members else None
            member_keys = {
                (member.predicate_type, member.producer_id,
                 member.statement_sha256) for member in members}
            in_set = evidence_identity(evidence)[1:] in member_keys
            if binding["setDigest"] != current_set_digest \
                    or binding["setDigestVersion"] != "v1":
                code = "manifest_set_digest_changed_in_flight"
            elif in_set != bool(marker.get("targetInSet")):
                code = "manifest_membership_changed_in_flight"
            else:
                object_row = select_signed_manifest_object(
                    conn, artifact_id, subject_uri=repository_uri,
                    subject_digest_hex=artifact["digest_hex"],
                    manifest_sha256=binding["manifestSha256"],
                    set_digest=binding["setDigest"],
                    set_digest_version=binding["setDigestVersion"])
                raw = None
                if object_row is not None \
                        and object_row["signature_object_sha256"] == binding["objectSha256"] \
                        and object_row["size_bytes"] == binding["objectSizeBytes"]:
                    try:
                        raw = store.get(binding["objectSha256"])
                    except (ValueError, OSError):
                        raw = None
                if raw is None \
                        or _hashlib.sha256(raw).hexdigest() != binding["objectSha256"] \
                        or len(raw) != binding["objectSizeBytes"]:
                    code = "manifest_object_changed_in_flight"
                else:
                    try:
                        derived = derive_manifest_bundle(raw)
                    except Exception:
                        derived = None
                    if derived is None \
                            or derived["predicateType"] != MANIFEST_PREDICATE \
                            or derived["manifestSha256"] != binding["manifestSha256"] \
                            or derived["setDigest"] != binding["setDigest"]:
                        code = "manifest_content_changed_in_flight"
        if code is None:
            return None
        result["status"] = "failed"
        result["error_code"] = code
        result["error_message"] = _runtime_blocked_message(code)
        result["per_evidence_records"] = []
        result.update(self._manifest_result(
            "execution_error", binding, called=True,
            in_set=bool(marker.get("targetInSet")), code=code,
            receipt_status=marker.get("receiptStatus"),
            object_size=marker.get("objectSizeBytes")))
        return code

    def _verification_record_payload(
        self, claimed: dict[str, Any], evidence: Any, kind: str, status: str,
        *,
        attempt_scope: str,
        signature_object_sha256: str | None = None,
        manifest_sha256: str | None = None,
        set_digest: str | None = None,
        set_digest_version: str | None = None,
        member_identity_value: str | None = None,
        trust: dict[str, Any] | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        trust = trust or {}
        return {
            "evidence_id": evidence["id"],
            "artifact_id": claimed["target_id"],
            "operation_id": claimed["id"],
            "attempt_scope": attempt_scope,
            "kind": kind,
            "status": status,
            "subject": (
                f"{evidence['subject_uri']}@sha256:"
                f"{evidence['subject_digest_hex']}"),
            "predicate_type": evidence["predicate_type"],
            "producer_id": evidence["producer_id"],
            "statement_sha256": evidence["statement_sha256"],
            "signature_object_sha256": signature_object_sha256,
            "manifest_sha256": manifest_sha256,
            "set_digest": set_digest,
            "set_digest_version": set_digest_version,
            "member_identity": member_identity_value,
            "precise_policy_digest": trust.get("precisePolicyDigest"),
            "signer_id": trust.get("signerId"),
            "public_key_sha256": trust.get("publicKeySha256"),
            "trust_anchor_digest": trust.get("trustAnchorDigest"),
            "error_code": error_code,
            "error_message": error_message,
            "details": details or {},
            "verified_at": (
                utcnow() if status in ("verified", "rejected") else None),
        }

    # ----------------------------------------------------------------
    # Handler: verify-upstream (Phase B + External-Origin Phase 3)
    # ----------------------------------------------------------------

    _UPSTREAM_REQUEST_ALLOWED_KEYS = frozenset({
        "operationType", "target", "upstreamId", "repositoryPath",
    })
    _UPSTREAM_REQUEST_TARGET_KEYS = frozenset({
        "kind", "artifactId", "repositoryUri", "digest",
    })
    _SHA256_FULL_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

    def _parse_upstream_operation_request(
        self, claimed: dict[str, Any], conn: Any = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Strictly parse a verify-upstream ``request_json``.

        Only the canonical fields stored at creation are accepted
        (``operationType`` / ``target`` / ``upstreamId`` / ``repositoryPath``).
        Any unknown key, non-object payload, missing ``upstreamId``, a wrong
        ``operationType``, or an injected digest / repository / artifact inside
        ``target`` that disagrees with the authoritative operation columns is
        an illegal historical payload and fails closed with a stable code —
        the client can never affect the registry, URL, header, credential or
        digest.

        ``conn`` may be supplied to read ``request_json`` on the caller's
        transaction connection (used by the terminal re-check); otherwise a
        fresh connection is opened.

        Returns ``(fields, None)`` or ``(None, stable_code)``.
        """
        if conn is not None:
            row = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        else:
            with open_connection(self._db_path) as conn2:
                row = conn2.execute(
                    "SELECT request_json FROM operations WHERE id = ?",
                    (claimed["id"],),
                ).fetchone()
        if not row or not row["request_json"]:
            return None, "upstream_invalid_request_payload"
        try:
            payload = json.loads(row["request_json"])
        except (json.JSONDecodeError, TypeError):
            return None, "upstream_invalid_request_payload"
        return self._strict_upstream_payload(payload, claimed)

    def _strict_upstream_payload(
        self, payload: Any, target_identity: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Pure strict parse of a decoded verify-upstream request payload.

        ``target_identity`` carries the authoritative Operation target fields
        (``target_id`` / ``target_uri`` / ``target_digest``) — the pre-network
        claim at handler time, or the freshly re-read current Operation row at
        terminal re-check time.  Shared verbatim by the handler pre-flight and
        the terminal re-check so neither can drift into a lenient parse.
        Returns ``(fields, None)`` or ``(None, stable_code)``.
        """
        if not isinstance(payload, dict):
            return None, "upstream_invalid_request_payload"
        for key in payload:
            if key not in self._UPSTREAM_REQUEST_ALLOWED_KEYS:
                return None, "upstream_invalid_request_payload"
        if payload.get("operationType") not in (None, "verify-upstream"):
            return None, "upstream_invalid_request_payload"

        upstream_id = payload.get("upstreamId")
        if not isinstance(upstream_id, str) or not upstream_id:
            return None, "upstream_invalid_request_payload"
        repository_path = payload.get("repositoryPath")
        if repository_path is not None and not isinstance(repository_path, str):
            return None, "upstream_invalid_request_payload"

        target = payload.get("target")
        if target is not None:
            if not isinstance(target, dict):
                return None, "upstream_invalid_request_payload"
            for key in target:
                if key not in self._UPSTREAM_REQUEST_TARGET_KEYS:
                    return None, "upstream_invalid_request_payload"
            if target.get("kind") not in (None, "ociArtifact"):
                return None, "upstream_invalid_request_payload"
            injected_digest = target.get("digest")
            if (injected_digest is not None
                    and injected_digest != target_identity.get("target_digest")):
                return None, "upstream_invalid_request_payload"
            injected_uri = target.get("repositoryUri")
            if (injected_uri is not None
                    and injected_uri != target_identity.get("target_uri")):
                return None, "upstream_invalid_request_payload"
            injected_art = target.get("artifactId")
            if (injected_art is not None
                    and injected_art != target_identity.get("target_id")):
                return None, "upstream_invalid_request_payload"

        return {"upstreamId": upstream_id,
                "repositoryPath": repository_path}, None

    def _build_upstream_snapshot(
        self, *,
        operation_id: str,
        operation_type: str,
        target_kind: str,
        artifact_id: str,
        target_uri: str,
        target_digest: str,
        entry: dict[str, Any],
        final_path: str,
        declaration_method: str,
        inference_method: str | None,
    ) -> dict[str, Any]:
        """Build the immutable execution snapshot for a verify-upstream run.

        Captures every authoritative identity/config value used for the actual
        network call: operation type + target kind/identity, upstream id,
        registry, scheme, token realm, config fingerprint, final repository
        path and the server-derived declaration method.  The terminal re-check
        re-reads the CURRENT Operation row and rebuilds the same snapshot,
        requiring byte-for-byte equality before any declaration/origin write —
        a legal A→B drift (including the Operation's own target columns,
        operation type or target kind) can never record A's network outcome
        next to B's identity.
        """
        return {
            "operation_id": operation_id,
            "operation_type": operation_type,
            "target_kind": target_kind,
            "artifact_id": artifact_id,
            "target_uri": target_uri,
            "target_digest": target_digest,
            "upstream_id": entry["id"],
            "registry": entry["registry"],
            "scheme": "http" if entry.get("allow_http") else "https",
            "token_realm_origin": entry.get("token_realm_origin"),
            "upstream_config_sha256": entry.get("upstream_config_sha256") or "",
            "repository": final_path,
            "declaration_method": declaration_method,
            "inference_method": inference_method,
        }

    def _handle_verify_upstream(
        self, claimed: dict[str, Any]
    ) -> dict[str, Any]:
        """Verify a managed artifact digest against a configured trusted
        upstream (Phase 3).

        Preflight (no external call):
        1. strictly re-parse ``request_json`` (only ``upstreamId`` /
           ``repositoryPath``);
        2. re-validate the Artifact identity + current effective managed scope
           (the caller's ``_managed_scope_preflight`` re-runs the exact same
           shared checks);
        3. re-resolve the upstream id from the CURRENT config — never a
           creation-time cache — and fail closed on ID deletion, targets
           narrowing, fixed-path drift, a user-declared missing/invalid path
           or an illegal historical payload;
        4. take the digest only from the Artifact; any other digest in
           ``request_json`` is rejected.

        Then a bounded OCI transport fetches the manifest by the exact digest.
        ``verify_upstream_digest`` recomputes SHA-256 over the raw bytes and
        classifies verified / rejected (404, digest mismatch) / execution_error
        (401/403, network, protocol).  The terminal transaction writes the
        append-only declaration and the digest-presence origin atomically with
        the operation terminal state.
        """
        require_config_facade(self._config, VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS)
        from .operations.upstream_verifier import (
            verify_upstream_digest,
            origin_status_for_outcome,
        )
        from .shared import (
            UpstreamRepositoryPathError,
            infer_upstream_repository_default,
            validate_upstream_repository_path,
        )
        from .oci_transport import OciTransport, _VALID_MANIFEST_MEDIA_TYPES
        import json as _json

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]
        artifact_id = claimed.get("target_id", "")

        if not target_digest or not self._SHA256_FULL_RE.fullmatch(target_digest):
            return _runtime_blocked_result("invalid_target")

        # ---- 1. strict canonical payload --------------------------------
        req, parse_err = self._parse_upstream_operation_request(claimed)
        if parse_err is not None:
            return _runtime_blocked_result(parse_err)
        upstream_id = req["upstreamId"]
        repository_path = req["repositoryPath"]

        # ---- 2. resolve from the CURRENT config -------------------------
        entry = self._config.trusted_upstream_by_id(upstream_id)
        if entry is None:
            return _runtime_blocked_result("upstream_not_configured")

        # ---- 3. final canonical repository path + mode handling ---------
        mode = entry.get("mode")
        if mode == "fixed":
            if repository_path is None:
                # A legacy payload without a stored canonical path cannot
                # prove which fixed repository it was created against — fail
                # closed instead of guessing (design §8.1).
                return _runtime_blocked_result("upstream_fixed_repository_mismatch")
            if repository_path != entry["repository"]:
                return _runtime_blocked_result("upstream_fixed_repository_mismatch")
            final_path = entry["repository"]
            declaration_method = "config-fixed"
            inference_method: str | None = None
        else:
            if repository_path is None or repository_path == "":
                return _runtime_blocked_result("repository_path_required")
            try:
                final_path = validate_upstream_repository_path(
                    repository_path,
                    configured_registry=entry["registry"],
                )
            except UpstreamRepositoryPathError as exc:
                return _runtime_blocked_result(exc.code)
            # declaration_method is server-derived, never client-reported
            # (design §9.2).  The local OCI origin resolver returns None when
            # the Artifact authority does not match (or matches ambiguously),
            # in which case the inference is unavailable and the path is
            # classified user-entered — the inferrer is never called with a
            # None origin.
            origin = self._config.local_registry_origin_for_repository(target_uri)
            if origin is None:
                declaration_method = "user-entered"
                inference_method = None
            else:
                suggestion = infer_upstream_repository_default(target_uri, origin)
                if (suggestion.get("status") == "suggested"
                        and suggestion.get("defaultRepositoryPath") == final_path):
                    declaration_method = "user-accepted-inference"
                    inference_method = "strip-harbor-project"
                else:
                    declaration_method = "user-entered"
                    inference_method = None

        # ---- 4. optional targets are a pure range-narrower ---------------
        targets = entry.get("allowed_target_repositories", [])
        if targets and target_uri not in targets:
            return _runtime_blocked_result("upstream_target_not_allowed")

        # ---- 5. bounded OCI fetch by the Artifact digest only -------------
        base_url = self._config.trusted_upstream_base_url(entry)
        transport = OciTransport(
            registry_base_url=base_url,
            registry_origin=base_url,
            repository=final_path,
            timeout_seconds=self._config.request_timeout_seconds,
            max_manifest_bytes=self._config.evidence_max_manifest_bytes,
            user_agent="CRL-ControlPlane-Phase3/0.1",
            allowed_token_realm_origins=(
                (entry.get("token_realm_origin"),)
                if entry.get("token_realm_origin")
                else None
            ),
            # Strict OCI/Docker manifest Content-Type allowlist — a digest-
            # matching ``text/plain`` / HTML / ``application/json`` body is a
            # protocol error, never a verified manifest (design §8.2/§8.3).
            allowed_manifest_media_types=_VALID_MANIFEST_MEDIA_TYPES,
        )
        # Immutable execution snapshot taken from the CURRENT config and the
        # final canonical path BEFORE the network call.  The terminal re-check
        # rebuilds it and requires exact equality before any write.
        snapshot = self._build_upstream_snapshot(
            operation_id=claimed["id"],
            operation_type="verify-upstream",
            target_kind="ociArtifact",
            artifact_id=artifact_id,
            target_uri=target_uri,
            target_digest=target_digest,
            entry=entry,
            final_path=final_path,
            declaration_method=declaration_method,
            inference_method=inference_method,
        )
        outcome = verify_upstream_digest(transport, target_digest)
        origin_status = origin_status_for_outcome(outcome)

        if outcome["status"] == "verified":
            op_status = "succeeded"
            op_error_code: str | None = None
            op_error_message: str | None = None
        elif outcome["status"] == "rejected":
            op_status = "failed"
            op_error_code = outcome["error_code"]
            op_error_message = outcome["error_message"]
        else:
            op_status = "failed"
            op_error_code = outcome["error_code"]
            op_error_message = (
                outcome["error_message"]
                or "upstream verification could not execute"
            )

        result_json = _json.dumps({
            "verificationStatus": origin_status,
            "sourceDigest": target_digest,
            "trustedSourcePolicy": entry["id"],
            "upstreamRegistry": entry["registry"],
            "upstreamRepository": final_path,
        }, ensure_ascii=False)

        return {
            "status": op_status,
            "error_code": op_error_code,
            "error_message": (op_error_message or "")[:1024],
            "result_json": result_json,
            "event_message": (
                f"Upstream origin verification returned {origin_status}"
            ),
            "event_details_json": _json.dumps({
                "verificationStatus": origin_status,
                "trustedSourcePolicy": entry["id"],
                "sourceDigest": target_digest,
            }, ensure_ascii=False),
            # The terminal transaction writes declaration + origin atomically,
            # bound to the authoritative re-validated snapshot.
            "upstream_snapshot": snapshot,
            "upstream_origin": {
                "outcome": outcome,
            },
        }

    def _upstream_execution_snapshot(
        self,
        conn: Any,
        claimed: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Build the authoritative execution snapshot from the CURRENT state.

        Re-reads the authoritative ``operations`` row (operation type, target
        kind and the target identity columns) AND ``request_json`` on the
        caller's transaction connection — never the pre-network ``claimed``
        cache — validates ``request_json.target`` against the freshly re-read
        current target fields with the SAME strict parser as the handler
        pre-flight, re-resolves the upstream id from the current config and
        recomputes the canonical path, mode, fixed-repository equality,
        targets, digest and server-derived declaration method.  Returns
        ``(snapshot, None)`` on success or ``(None, stable_code)``.
        """
        from .shared import (
            UpstreamRepositoryPathError,
            infer_upstream_repository_default,
            validate_upstream_repository_path,
        )

        row = conn.execute(
            "SELECT operation_type, target_kind, target_id, target_uri, "
            "target_digest, request_json FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        if row is None:
            return None, "target_not_found"

        # The snapshot carries the CURRENT operation type / target kind; a
        # mid-request drift in either is caught by the exact comparison with
        # the pre-network snapshot (upstream_snapshot_drift).
        target_identity = {
            "target_id": row["target_id"] or "",
            "target_uri": row["target_uri"] or "",
            "target_digest": row["target_digest"] or "",
        }
        target_uri = target_identity["target_uri"]
        target_digest = target_identity["target_digest"]
        artifact_id = target_identity["target_id"]
        if not target_digest or not self._SHA256_FULL_RE.fullmatch(target_digest):
            return None, "invalid_target"

        if not row["request_json"]:
            return None, "upstream_invalid_request_payload"
        try:
            payload = json.loads(row["request_json"])
        except (json.JSONDecodeError, TypeError):
            return None, "upstream_invalid_request_payload"
        req, parse_err = self._strict_upstream_payload(payload, target_identity)
        if parse_err is not None:
            return None, parse_err
        upstream_id = req["upstreamId"]
        repository_path = req["repositoryPath"]

        entry = self._config.trusted_upstream_by_id(upstream_id)
        if entry is None:
            return None, "upstream_not_configured"

        mode = entry.get("mode")
        if mode == "fixed":
            if repository_path is None or repository_path != entry["repository"]:
                return None, "upstream_fixed_repository_mismatch"
            final_path = entry["repository"]
            declaration_method = "config-fixed"
            inference_method: str | None = None
        else:
            if repository_path is None or repository_path == "":
                return None, "repository_path_required"
            try:
                final_path = validate_upstream_repository_path(
                    repository_path,
                    configured_registry=entry["registry"],
                )
            except UpstreamRepositoryPathError as exc:
                return None, exc.code
            origin = self._config.local_registry_origin_for_repository(target_uri)
            if origin is None:
                declaration_method = "user-entered"
                inference_method = None
            else:
                suggestion = infer_upstream_repository_default(target_uri, origin)
                if (suggestion.get("status") == "suggested"
                        and suggestion.get("defaultRepositoryPath") == final_path):
                    declaration_method = "user-accepted-inference"
                    inference_method = "strip-harbor-project"
                else:
                    declaration_method = "user-entered"
                    inference_method = None

        targets = entry.get("allowed_target_repositories", [])
        if targets and target_uri not in targets:
            return None, "upstream_target_not_allowed"

        snapshot = self._build_upstream_snapshot(
            operation_id=claimed["id"],
            operation_type=row["operation_type"],
            target_kind=row["target_kind"],
            artifact_id=artifact_id,
            target_uri=target_uri,
            target_digest=target_digest,
            entry=entry,
            final_path=final_path,
            declaration_method=declaration_method,
            inference_method=inference_method,
        )
        return snapshot, None

    def _upstream_verify_terminal_recheck(
        self,
        conn: Any,
        claimed: dict[str, Any],
        expected_snapshot: Any,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Re-validate the upstream config/path/mode/targets INSIDE the
        terminal transaction, on the same connection that will write.

        Runs after the external OCI fetch has returned and the managed-scope
        re-check passed.  The authoritative snapshot is rebuilt from the
        current state and must be byte-for-byte identical to
        ``expected_snapshot`` (the immutable execution snapshot taken BEFORE
        the network call); any legal A→B drift (upstream id, path, target,
        registry/scheme/token-realm/fingerprint) returns
        ``upstream_snapshot_drift`` so A's network outcome is never recorded
        next to B's identity.

        Returns ``(authoritative_snapshot, None)`` on success or
        ``(None, stable_code)`` — a non-None code means the Operation must be
        ``blocked`` and no declaration / origin / terminal projection may be
        written.
        """
        snapshot, code = self._upstream_execution_snapshot(conn, claimed)
        if code is not None:
            return None, code
        if snapshot != expected_snapshot:
            return None, "upstream_snapshot_drift"
        return snapshot, None

    # ----------------------------------------------------------------
    # Handler: sign-evidence (Slice 6)
    # ----------------------------------------------------------------

    def _handle_sign_evidence(
        self, claimed: dict[str, Any]
    ) -> dict[str, Any]:
        """Sign evidence for an artifact — full Slice 6 flow:

        1. Select complete verified evidence set.
        2. Build and validate Signer request.
        3. Call independent Signer.
        4. Call independent Verifier (post-sign).
        5. Return terminal state with signature record for atomic write.
        """
        from .operations.evidence_set import (
            select_evidence_set, build_signer_request,
            ERR_INCOMPLETE_EVIDENCE_SET, ERR_EVIDENCE_NOT_VERIFIED,
        )
        from .operations.signer_client import (
            SignerClient, SIGNER_SIGNED, SIGNER_REJECTED, SIGNER_EXECUTION_ERROR,
            ALREADY_SIGNED, SIGNER_BAD_REQUEST, SIGNER_UNAUTHORIZED,
            SIGNER_TIMEOUT, SIGNER_NETWORK_ERROR, SIGNER_HTTP_ERROR,
            SIGNER_MALFORMED_RESPONSE,
        )
        from .verifier_client import VerifierClient
        from .object_store import ObjectStore
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        import json as _json
        import hashlib as _hashlib

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]  # sha256:<64-hex>
        artifact_id = claimed.get("target_id", "")

        if not target_digest or not target_digest.startswith("sha256:"):
            return {
                "status": "failed",
                "error_code": "invalid_target",
                "error_message": "sign-evidence requires a sha256 digest",
            }
        digest_hex = target_digest[7:]

        now = _utcnow()

        # ---- Build image_ref from target ----
        if target_uri.startswith("oci://"):
            rest = target_uri[6:]
            image_ref = f"{rest}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        # ---- 1. Select evidence set (preflight - Transaction A) ----
        with open_connection(self._db_path) as conn:
            store = ObjectStore(self._config.objects_dir)
            evidence_set, err_code, failures = select_evidence_set(
                conn,
                store,
                artifact_id=artifact_id,
                repository_uri=target_uri,
                digest_hex=digest_hex,
                require_verified=self._config.ops_signing_require_verified_before_signing,
            )

            if evidence_set is None:
                error_code = err_code or ERR_INCOMPLETE_EVIDENCE_SET
                error_message = (
                    "Evidence set is incomplete or not verified"
                )
                if failures:
                    error_message = "; ".join(
                        f.get("message", f.get("error", ""))
                        for f in failures[:3]
                    )

                # Write preflight event.
                max_seq = conn.execute(
                    "SELECT COALESCE(MAX(sequence), 0) as mx "
                    "FROM operation_events WHERE operation_id = ?",
                    (claimed["id"],),
                ).fetchone()["mx"]
                conn.execute(
                    """INSERT INTO operation_events
                       (operation_id, sequence, event_type, status, message,
                        details_json, created_at)
                       VALUES (?, ?, 'signer_preflight', ?, ?, ?, ?)""",
                    (
                        claimed["id"], max_seq + 1,
                        "blocked",
                        f"Evidence set preflight failed: {error_code}",
                        _json.dumps({
                            "errorCode": error_code,
                            "failures": [
                                {"predicateType": f.get("predicateType"),
                                 "error": f.get("error")}
                                for f in failures[:10]
                            ],
                        }, ensure_ascii=False),
                        now,
                    ),
                )
                conn.commit()

                return {
                    "status": "blocked" if error_code == ERR_INCOMPLETE_EVIDENCE_SET
                              else "failed",
                    "error_code": error_code,
                    "error_message": error_message[:1024],
                    "status_reason": (
                        "Complete verified evidence is required before signing"
                        if error_code == ERR_INCOMPLETE_EVIDENCE_SET
                        else None
                    ),
                    "event_message": f"Evidence set preflight failed: {error_code}",
                    "event_details_json": _json.dumps(
                        {"errorCode": error_code},
                        ensure_ascii=False,
                    ),
                }

        # ---- Check for existing successful signature (idempotency within evidence set) ----
        evidence_set_sha256 = evidence_set.evidence_set_sha256
        with open_connection(self._db_path) as check_conn:
            existing = check_conn.execute(
                """SELECT id, status, verifier_record_id
                   FROM operation_signature_records
                   WHERE artifact_id = ?
                     AND signer_id = ?
                     AND evidence_set_sha256 = ?
                     AND status IN ('verified_after_sign', 'already_signed')
                   ORDER BY updated_at DESC LIMIT 1""",
                (
                    artifact_id,
                    self._config.ops_signing_signer_id,
                    evidence_set_sha256,
                ),
            ).fetchone()

        # ---- 2. Build signer request ----
        request_body, request_sha256, evidence_manifest_sha256 = build_signer_request(
            evidence_set,
        )

        if not evidence_manifest_sha256:
            return {
                "status": "failed",
                "error_code": "evidence_manifest_digest_mismatch",
                "error_message": "Cannot compute evidence manifest canonical SHA-256",
            }

        # ---- Write signer_request event and signing_requested record (Transaction B) ----
        signer_url_origin = self._config.signer_url
        sign_record_id = _stable_id(
            "sr",
            f"{claimed['id']}|{artifact_id}|{evidence_set_sha256}|{request_sha256}",
        )

        signer_record_status = "signing_requested"
        signed_at: str | None = None

        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # Write signer_request event.
                max_seq = conn.execute(
                    "SELECT COALESCE(MAX(sequence), 0) as mx "
                    "FROM operation_events WHERE operation_id = ?",
                    (claimed["id"],),
                ).fetchone()["mx"]
                conn.execute(
                    """INSERT INTO operation_events
                       (operation_id, sequence, event_type, status, message,
                        details_json, created_at)
                       VALUES (?, ?, 'signer_request', 'running',
                               'Signer request prepared', ?, ?)""",
                    (
                        claimed["id"], max_seq + 1,
                        _json.dumps({
                            "evidenceSetSha256": evidence_set_sha256,
                            "requestSha256": request_sha256,
                            "signerId": self._config.ops_signing_signer_id,
                        }, ensure_ascii=False),
                        now,
                    ),
                )
                # Insert signature record as signing_requested.
                conn.execute(
                    """INSERT OR REPLACE INTO operation_signature_records
                       (id, operation_id, artifact_id, repository_uri,
                        digest_hex, signer_id, signer_url_origin,
                        evidence_set_sha256, evidence_manifest_sha256,
                        request_sha256, status, signed_at,
                        verifier_record_id, error_code, error_message,
                        response_summary_json, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        sign_record_id, claimed["id"], artifact_id,
                        target_uri, digest_hex,
                        self._config.ops_signing_signer_id,
                        signer_url_origin,
                        evidence_set_sha256, evidence_manifest_sha256,
                        request_sha256, signer_record_status,
                        signed_at, None, None, None,
                        "{}", now, now,
                    ),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

        # ---- Reuse existing signature if already signed with same evidence set ----
        if existing is not None:
            # Skip Signer call, but re-verify with Verifier.
            verifier_client = VerifierClient(
                verifier_url=self._config.verifier_url,
                verifier_token=self._config.verifier_token,
                timeout_seconds=self._config.evidence_verifier_timeout_seconds,
            )
            verifier_result = verifier_client.verify(image_ref)

            # Map back.
            return self._build_sign_evidence_terminal(
                claimed, artifact_id, target_uri, digest_hex,
                sign_record_id, signer_url_origin,
                evidence_set_sha256, evidence_manifest_sha256,
                request_sha256,
                {"status": "already_signed",
                 "error_code": None, "error_message": None,
                 "response_summary": {"status": "already_signed", "imageRef": image_ref}},
                verifier_result,
                is_already_signed=True,
            )

        # ---- 3. Call Signer (external side-effect, no rollback) ----
        signer_client = SignerClient(
            signer_url=self._config.signer_url,
            signer_token=self._config.signer_token,
            timeout_seconds=self._config.ops_signing_timeout_seconds,
            max_request_bytes=self._config.ops_signing_max_request_bytes,
            max_response_bytes=self._config.ops_signing_max_response_bytes,
        )

        sign_result = signer_client.sign(
            image_ref=image_ref,
            request_body=request_body,
            request_sha256=request_sha256,
        )

        # ---- 4. Call Verifier after signer success ----
        verifier_result: dict[str, Any] | None = None
        if sign_result["status"] == SIGNER_SIGNED or sign_result["status"] == ALREADY_SIGNED:
            verifier_client = VerifierClient(
                verifier_url=self._config.verifier_url,
                verifier_token=self._config.verifier_token,
                timeout_seconds=self._config.evidence_verifier_timeout_seconds,
            )
            verifier_result = verifier_client.verify(image_ref)

        # ---- 5. Build terminal result (Transaction C happens in _execute) ----
        return self._build_sign_evidence_terminal(
            claimed, artifact_id, target_uri, digest_hex,
            sign_record_id, signer_url_origin,
            evidence_set_sha256, evidence_manifest_sha256,
            request_sha256,
            sign_result,
            verifier_result,
            is_already_signed=(existing is not None),
        )

    # ----------------------------------------------------------------
    # Handler: attest-crl-observation (Phase E)
    # ----------------------------------------------------------------

    def _load_enqueue_batch_snapshot(
        self, claimed: dict[str, Any],
    ) -> Any:
        from .per_evidence_verification import operation_snapshot
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT request_json, result_json FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        if row is None:
            return None
        return operation_snapshot(row)

    def _attest_snapshot_terminal(
        self, claimed: dict[str, Any], snapshot: Any, code: str,
        status: str = "blocked",
    ) -> dict[str, Any]:
        import json as _json
        payload: dict[str, Any] = {"manifestStatus": "failed"}
        if snapshot is not None:
            payload["manifestSnapshot"] = snapshot.to_json()
        return {
            "status": status,
            "error_code": code,
            "error_message": _runtime_blocked_message(code),
            "result_json": _json.dumps(payload, ensure_ascii=False),
        }

    def _lease_still_held(
        self, claimed: dict[str, Any], owner_token: str,
    ) -> bool:
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT lease_token, status FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        return row is not None and row["status"] == "running" \
            and row["lease_token"] == owner_token

    def _persist_signing_request(
        self, claimed: dict[str, Any], signing_request_id: str,
        request_digest: str, owner_token: str,
    ) -> tuple[str, str, bool]:
        import json as _json
        with open_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT request_json FROM operations WHERE id = ?",
                    (claimed["id"],),
                ).fetchone()
                payload = {}
                if row is not None and row["request_json"]:
                    try:
                        payload = _json.loads(row["request_json"])
                    except (ValueError, TypeError):
                        payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                stored_id = payload.get("signingRequestId")
                stored_digest = payload.get("signingRequestDigest")
                stored_owner = payload.get("signingRequestOwner")
                takeover = bool(stored_owner and stored_owner != owner_token)
                if isinstance(stored_id, str) and stored_id:
                    signing_request_id = stored_id
                    if isinstance(stored_digest, str) and stored_digest:
                        request_digest = stored_digest
                payload["signingRequestId"] = signing_request_id
                payload["signingRequestDigest"] = request_digest
                payload["signingRequestOwner"] = owner_token
                updated = conn.execute(
                    "UPDATE operations SET request_json = ?, updated_at = ? "
                    "WHERE id = ? AND lease_token = ? AND status = 'running'",
                    (_json.dumps(payload, ensure_ascii=False, sort_keys=True),
                     utcnow(), claimed["id"], owner_token),
                )
                if updated.rowcount != 1:
                    raise RuntimeError("worker_lease_lost")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        return signing_request_id, request_digest, takeover

    def _handle_attest_crl_observation(
        self, claimed: dict[str, Any]
    ) -> dict[str, Any]:
        from .operations.crl_observation_manifest import (
            select_crl_observation_evidence,
            build_crl_observation_manifest,
            ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE,
            ERR_CRL_OBSERVATION_OBJECT_MISSING,
        )
        from .per_evidence_verification import (
            ManifestMember,
            compute_manifest_sha256,
            compute_set_digest_v1,
            normalize_members,
        )
        from .object_store import ObjectStore
        from crl.shared import utcnow as _utcnow
        import json as _json

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]
        artifact_id = claimed.get("target_id", "")
        if not target_digest or not target_digest.startswith("sha256:") \
                or len(target_digest) != 71 \
                or not re.fullmatch(r"[0-9a-f]{64}", target_digest[7:]):
            return {
                "status": "failed",
                "error_code": "invalid_target",
                "error_message": (
                    "attest-crl-observation requires a sha256 digest"
                ),
            }
        digest_hex = target_digest[7:]
        now = _utcnow()
        if target_uri.startswith("oci://"):
            image_ref = f"{target_uri[6:]}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        def failure_result(
            code: str,
            *,
            status: str = "failed",
            set_digest: str | None = None,
            failure_stage: str = "preflight",
            manifest_status: str = "execution_error",
        ) -> dict[str, Any]:
            payload: dict[str, Any] = {
                "preciseAttestation": True,
                "manifestStatus": manifest_status,
                "failureStage": failure_stage,
                "reason": code,
            }
            if set_digest:
                payload["setDigest"] = set_digest
                payload["setDigestVersion"] = "v1"
            return {
                "status": status,
                "error_code": code,
                "error_message": _runtime_blocked_message(code),
                "result_json": _json.dumps(
                    payload, ensure_ascii=False, sort_keys=True),
                "event_message": (
                    f"CRL observation manifest attestation failed: {code}"),
                "event_details_json": _json.dumps(
                    {"errorCode": code, "failureStage": failure_stage},
                    ensure_ascii=False),
            }

        with open_connection(self._db_path) as conn:
            store = ObjectStore(self._config.objects_dir)
            artifact = conn.execute(
                "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            scope_row = conn.execute(
                "SELECT 1 FROM scope_repositories WHERE repository_uri = ?",
                (target_uri,),
            ).fetchone()
            if artifact is None or artifact["repository_uri"] != target_uri \
                    or artifact["digest_hex"] != digest_hex:
                return failure_result(
                    "verify_evidence_target_not_found"
                    if artifact is None else "subject_mismatch")
            if scope_row is None:
                return failure_result("repository_not_in_scope")
            items, err_code, failures = select_crl_observation_evidence(
                conn,
                store,
                artifact_id=artifact_id,
                repository_uri=target_uri,
                digest_hex=digest_hex,
            )
            if items is None:
                error_code = err_code or ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
                error_message = "; ".join(
                    f.get("message", f.get("error", ""))
                    for f in failures[:3]
                ) or "CRL observation evidence is incomplete or missing"
                max_seq = conn.execute(
                    "SELECT COALESCE(MAX(sequence), 0) as mx "
                    "FROM operation_events WHERE operation_id = ?",
                    (claimed["id"],),
                ).fetchone()["mx"]
                conn.execute(
                    """INSERT INTO operation_events
                       (operation_id, sequence, event_type, status, message,
                        details_json, created_at)
                       VALUES (?, ?, 'signer_preflight', ?, ?, ?, ?)""",
                    (
                        claimed["id"], max_seq + 1,
                        "blocked"
                        if error_code == ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
                        else "failed",
                        f"CRL observation evidence preflight failed: "
                        f"{error_code}",
                        _json.dumps({
                            "errorCode": error_code,
                            "failures": [
                                {"predicateType": f.get("predicateType"),
                                 "error": f.get("error")}
                                for f in failures[:10]
                            ],
                        }, ensure_ascii=False),
                        now,
                    ),
                )
                conn.commit()
                status = (
                    "blocked"
                    if error_code == ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
                    else "failed")
                result = failure_result(
                    error_code, status=status, failure_stage="preflight")
                result["error_message"] = error_message[:1024]
                result["status_reason"] = (
                    "CRL observation evidence is required before attestation"
                    if status == "blocked" else None)
                return result

        members = normalize_members([
            ManifestMember(
                producer_id="crl-observation",
                predicate_type=item.predicate_type,
                statement_sha256=item.statement_sha256,
            )
            for item in items
        ])
        if not members:
            return failure_result(
                ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE,
                status="blocked", failure_stage="preflight")
        set_digest = compute_set_digest_v1(members)
        if self._precise_expected_basis() is None:
            return failure_result(
                "verifier_basis_unavailable",
                set_digest=set_digest, failure_stage="preflight")
        config_digest = self._config.ops_observation_config_digest()
        manifest = build_crl_observation_manifest(
            artifact_id=artifact_id,
            repository_uri=target_uri,
            digest_hex=digest_hex,
            items=items,
            config_digest=config_digest,
        )
        evidence_manifest_sha256 = compute_manifest_sha256(manifest)
        if not evidence_manifest_sha256:
            return failure_result(
                ERR_CRL_OBSERVATION_OBJECT_MISSING,
                set_digest=set_digest, failure_stage="preflight")
        return self._attest_precise_terminal(
            claimed, artifact_id, target_uri, digest_hex, image_ref,
            manifest, evidence_manifest_sha256, items,
        )

    def _attest_precise_terminal(
        self,
        claimed: dict[str, Any],
        artifact_id: str,
        target_uri: str,
        digest_hex: str,
        image_ref: str,
        manifest: dict[str, Any],
        evidence_manifest_sha256: str,
        items: list[Any],
    ) -> dict[str, Any]:
        import json as _json
        precise = self._attest_precise_manifest(
            claimed, artifact_id, target_uri, digest_hex,
            image_ref, manifest, evidence_manifest_sha256, items,
        )
        if precise is None:
            payload = {
                "preciseAttestation": True,
                "manifestStatus": "execution_error",
                "failureStage": "preflight",
                "reason": "verifier_basis_unavailable",
            }
            return {
                "status": "failed",
                "error_code": "verifier_basis_unavailable",
                "error_message": _runtime_blocked_message(
                    "verifier_basis_unavailable"),
                "result_json": _json.dumps(
                    payload, ensure_ascii=False, sort_keys=True),
                "event_message": (
                    "CRL observation manifest attestation failed: "
                    "verifier_basis_unavailable"),
                "event_details_json": _json.dumps(
                    {"errorCode": "verifier_basis_unavailable"},
                    ensure_ascii=False),
            }
        manifest_status = precise.get("manifestStatus")
        if manifest_status == "verified":
            payload: dict[str, Any] = {
                "preciseAttestation": True,
                "manifestStatus": "verified",
                "manifestSha256": precise["manifestSha256"],
                "setDigest": precise["setDigest"],
                "setDigestVersion": "v1",
                "signatureObjectSha256": precise["signatureObjectSha256"],
                "signerId": precise["signerId"],
                "publicKeySha256": precise["publicKeySha256"],
                "precisePolicyDigest": precise["precisePolicyDigest"],
                "trustAnchorDigest": precise["trustAnchorDigest"],
                "signatureObjectSizeBytes":
                    precise["signatureObjectSizeBytes"],
                "signedManifestUri": precise["signedManifestUri"],
            }
            return {
                "status": "succeeded",
                "error_code": None,
                "error_message": None,
                "result_json": _json.dumps(
                    payload, ensure_ascii=False, sort_keys=True),
                "signed_manifest_object": precise["signed_manifest_object"],
                "precise_attestation": precise["precise_attestation"],
                "event_message": (
                    "CRL observation manifest signed and precisely verified"),
                "event_details_json": _json.dumps({
                    "manifestStatus": "verified",
                    "setDigest": precise["setDigest"],
                    "setDigestVersion": "v1",
                    "signatureObjectSha256":
                        precise["signatureObjectSha256"],
                }, ensure_ascii=False),
            }
        reason = precise.get("reason") or "precise_attestation_failed"
        status_value = (
            "rejected" if manifest_status == "rejected" else "execution_error")
        payload = {
            "preciseAttestation": True,
            "manifestStatus": status_value,
            "failureStage": precise.get("failureStage") or "execution",
            "reason": reason,
        }
        for key in (
                "setDigest", "manifestSha256", "signerId",
                "publicKeySha256", "precisePolicyDigest",
                "trustAnchorDigest"):
            value = precise.get(key)
            if isinstance(value, str) and value:
                payload[key] = value
        if isinstance(payload.get("setDigest"), str):
            payload["setDigestVersion"] = "v1"
        return {
            "status": "failed",
            "error_code": reason,
            "error_message": _runtime_blocked_message(reason),
            "result_json": _json.dumps(
                payload, ensure_ascii=False, sort_keys=True),
            "event_message": (
                f"CRL observation manifest attestation failed: {reason}"),
            "event_details_json": _json.dumps({
                "errorCode": reason,
                "manifestStatus": status_value,
                "failureStage": payload["failureStage"],
            }, ensure_ascii=False),
        }

    def _attest_precise_manifest(
        self,
        claimed: dict[str, Any],
        artifact_id: str,
        target_uri: str,
        digest_hex: str,
        image_ref: str,
        manifest: dict[str, Any],
        evidence_manifest_sha256: str,
        items: list[Any],
    ) -> dict[str, Any] | None:
        from .object_store import ObjectStore
        from .operations.signer_client import SignerClient
        from .per_evidence_verification import (
            BUNDLE_MEDIA_TYPE,
            MANIFEST_KIND,
            MANIFEST_PREDICATE,
            ManifestMember,
            compute_set_digest_v1,
            derive_manifest_bundle,
            normalize_members,
        )
        from .shared import stable_id
        from .verifier_client import VerifierClient
        import base64
        import json as _json

        basis = self._precise_expected_basis()
        members = normalize_members([
            ManifestMember(
                producer_id="crl-observation",
                predicate_type=item.predicate_type,
                statement_sha256=item.statement_sha256,
            )
            for item in items
        ])
        set_digest = compute_set_digest_v1(members)
        if basis is None:
            return None

        def failed(stage: str, manifest_status: str,
                   reason: str) -> dict[str, Any]:
            return {
                "manifestStatus": manifest_status,
                "failureStage": stage,
                "reason": reason,
                "manifestSha256": evidence_manifest_sha256,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
                "signerId": basis["signerId"],
                "publicKeySha256": basis["publicKeySha256"],
                "precisePolicyDigest": basis["precisePolicyDigest"],
                "trustAnchorDigest": basis["trustAnchorDigest"],
            }

        expected_name = target_uri[len("oci://"):] \
            if target_uri.startswith("oci://") else target_uri
        store = ObjectStore(self._config.objects_dir)
        owner_token = claimed.get("lease_token") or claimed["id"]
        candidate_raw: bytes | None = None
        candidate_derived: dict[str, Any] | None = None
        candidate_row: Any = None
        reused = False

        with open_connection(self._db_path) as conn:
            existing_row = conn.execute(
                """
                SELECT * FROM signed_manifest_objects
                WHERE artifact_id = ? AND subject_uri = ?
                  AND subject_digest_hex = ? AND manifest_sha256 = ?
                  AND set_digest = ? AND set_digest_version = 'v1'
                  AND signer_id = ? AND public_key_sha256 = ?
                ORDER BY created_at DESC, id DESC LIMIT 1
                """,
                (artifact_id, target_uri, digest_hex,
                 evidence_manifest_sha256, set_digest, basis["signerId"],
                 basis["publicKeySha256"]),
            ).fetchone()
        if existing_row is not None:
            try:
                raw_candidate = store.get(existing_row["signature_object_sha256"])
            except (ValueError, OSError):
                raw_candidate = None
            if raw_candidate is not None \
                    and isinstance(existing_row["size_bytes"], int) \
                    and not isinstance(existing_row["size_bytes"], bool) \
                    and 0 < existing_row["size_bytes"] <= 8 * 1024 * 1024 \
                    and existing_row["storage_uri"] == (
                        "objects://sha256/"
                        + existing_row["signature_object_sha256"]) \
                    and len(raw_candidate) == existing_row["size_bytes"] \
                    and hashlib.sha256(raw_candidate).hexdigest() == (
                        existing_row["signature_object_sha256"]):
                try:
                    derived_candidate = derive_manifest_bundle(raw_candidate)
                except Exception:
                    derived_candidate = None
                if derived_candidate is not None \
                        and derived_candidate["predicateType"] == MANIFEST_PREDICATE \
                        and derived_candidate["manifestSha256"] == (
                            evidence_manifest_sha256) \
                        and derived_candidate["setDigest"] == set_digest \
                        and derived_candidate["setDigestVersion"] == "v1" \
                        and derived_candidate["subjectName"] == expected_name \
                        and derived_candidate["subjectDigestHex"] == digest_hex:
                    candidate_raw = raw_candidate
                    candidate_derived = derived_candidate
                    candidate_row = existing_row
                    reused = True

        if not reused:
            predicate_types = sorted({m.predicate_type for m in members})
            signing_request_id = stable_id(
                "sreq",
                f"{claimed['id']}\x1f{evidence_manifest_sha256}\x1f{set_digest}",
            )
            digest_input = {
                "imageRef": image_ref,
                "manifestSha256": evidence_manifest_sha256,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
                "signerId": basis["signerId"],
                "publicKeySha256": basis["publicKeySha256"],
                "predicateTypes": predicate_types,
            }
            request_digest = hashlib.sha256(
                _json.dumps(
                    digest_input, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            signing_request_id, request_digest, takeover = (
                self._persist_signing_request(
                    claimed, signing_request_id, request_digest, owner_token))
            signer_client = SignerClient(
                signer_url=self._config.signer_url,
                signer_token=self._config.signer_token,
                timeout_seconds=self._config.ops_signing_timeout_seconds,
                max_request_bytes=self._config.ops_signing_max_request_bytes,
                max_response_bytes=self._config.ops_signing_max_response_bytes,
            )
            sign_result = signer_client.sign_manifest({
                "signingRequestId": signing_request_id,
                "requestDigest": request_digest,
                "ownerToken": owner_token,
                "takeover": takeover,
                "imageRef": image_ref,
                "manifestSha256": evidence_manifest_sha256,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
                "manifest": manifest,
                "signerId": basis["signerId"],
                "publicKeySha256": basis["publicKeySha256"],
                "predicateTypes": predicate_types,
            })
            signer_status = sign_result.get("status")
            if signer_status == "rejected" or (
                    signer_status == "failed"
                    and sign_result.get("error_code") == "signer_rejected"):
                code = sign_result.get("error_code") or "signer_rejected"
                return failed("signer", "rejected", code)
            if signer_status in (
                    "attached", "completed", "prepared",
                    "attach_in_progress"):
                return failed(
                    "signer", "execution_error",
                    "precise_signer_response_invalid")
            if signer_status != "object_persisted":
                code = sign_result.get("error_code") or "precise_signing_failed"
                return failed("signer", "execution_error", code)
            response = sign_result.get("response") or {}
            object_sha = response.get("signatureObjectSha256")
            uri = response.get("signedManifestUri")
            size = response.get("signedManifestSizeBytes")
            echo_ok = (
                response.get("signingRequestId") == signing_request_id
                and response.get("manifestSha256") == evidence_manifest_sha256
                and response.get("setDigest") == set_digest
                and response.get("setDigestVersion") == "v1"
                and response.get("signerId") == basis["signerId"]
                and response.get("publicKeySha256") == basis["publicKeySha256"]
                and response.get("legacyAttachStatus") == "not_requested"
                and isinstance(object_sha, str)
                and re.fullmatch(r"[0-9a-f]{64}", object_sha) is not None
                and uri == "/v1/signed-manifests/" + object_sha
                and isinstance(size, int) and not isinstance(size, bool)
                and 0 < size <= 8 * 1024 * 1024
            )
            if not echo_ok:
                return failed(
                    "signer", "execution_error",
                    "precise_signer_response_invalid")
            raw = signer_client.fetch_signed_manifest(uri)
            if raw is None:
                return failed(
                    "signer", "execution_error",
                    "signed_manifest_fetch_failed")
            if len(raw) != size or len(raw) > 8 * 1024 * 1024 \
                    or hashlib.sha256(raw).hexdigest() != object_sha:
                return failed(
                    "signer", "execution_error",
                    "signed_manifest_object_mismatch")
            try:
                derived = derive_manifest_bundle(raw)
            except Exception:
                return failed(
                    "signer", "execution_error", "manifest_bundle_mismatch")
            if derived["predicateType"] != MANIFEST_PREDICATE \
                    or derived["manifestSha256"] != evidence_manifest_sha256 \
                    or derived["setDigest"] != set_digest \
                    or derived["setDigestVersion"] != "v1" \
                    or derived["subjectName"] != expected_name \
                    or derived["subjectDigestHex"] != digest_hex:
                return failed(
                    "signer", "execution_error", "manifest_bundle_mismatch")
            if not self._lease_still_held(claimed, owner_token):
                return failed(
                    "execution", "execution_error", "worker_lease_lost")
            try:
                store.put(raw, object_sha)
            except (ValueError, OSError):
                return failed(
                    "execution", "execution_error",
                    "signed_manifest_object_mismatch")
            candidate_raw = raw
            candidate_derived = derived
            candidate_row = None
        raw = candidate_raw
        derived = candidate_derived
        assert raw is not None and derived is not None
        object_sha = hashlib.sha256(raw).hexdigest()
        request = {
            "protocolVersion": "1",
            "requestId": claimed["id"],
            "kind": MANIFEST_KIND,
            "object": {
                "mediaType": BUNDLE_MEDIA_TYPE,
                "encoding": "base64",
                "bytes": base64.b64encode(raw).decode("ascii"),
                "sha256": object_sha,
                "sizeBytes": len(raw),
            },
            "statement": {
                "sha256": derived["statementSha256"],
                "predicateType": MANIFEST_PREDICATE,
            },
            "subject": {
                "repositoryUri": target_uri,
                "digest": "sha256:" + digest_hex,
            },
            "manifest": {
                "sha256": evidence_manifest_sha256,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
            },
        }
        verifier = VerifierClient(
            verifier_url=self._config.verifier_url,
            verifier_token=self._config.verifier_token,
            timeout_seconds=self._config.evidence_verifier_timeout_seconds,
            max_response_bytes=self._config.sync_max_response_bytes,
        )
        receipt = verifier.verify_evidence(
            request, expected_basis=basis,
            expected_statement_sha256=derived["statementSha256"],
        )
        trust = receipt.get("trust")
        if receipt.get("status") == "verified" and trust == basis:
            if not self._lease_still_held(claimed, owner_token):
                return failed(
                    "execution", "execution_error", "worker_lease_lost")
            storage_uri = "objects://sha256/" + object_sha
            signed_object = {
                "artifact_id": artifact_id,
                "subject_uri": target_uri,
                "subject_digest_hex": digest_hex,
                "signature_object_sha256": object_sha,
                "storage_uri": storage_uri,
                "size_bytes": len(raw),
                "manifest_sha256": evidence_manifest_sha256,
                "set_digest": set_digest,
                "signer_id": basis["signerId"],
                "public_key_sha256": basis["publicKeySha256"],
            }
            info = {
                "artifactId": artifact_id,
                "targetUri": target_uri,
                "digestHex": digest_hex,
                "manifestSha256": evidence_manifest_sha256,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
                "signatureObjectSha256": object_sha,
                "sizeBytes": len(raw),
                "basis": dict(basis),
                "verifierStatus": "verified",
                "verifierTrust": dict(trust),
                "reusedExistingObject": reused,
            }
            return {
                "manifestStatus": "verified",
                "failureStage": None,
                "reason": None,
                "manifestSha256": evidence_manifest_sha256,
                "setDigest": set_digest,
                "setDigestVersion": "v1",
                "signatureObjectSha256": object_sha,
                "signatureObjectSizeBytes": len(raw),
                "signedManifestUri": "/v1/signed-manifests/" + object_sha,
                "signerId": basis["signerId"],
                "publicKeySha256": basis["publicKeySha256"],
                "precisePolicyDigest": basis["precisePolicyDigest"],
                "trustAnchorDigest": basis["trustAnchorDigest"],
                "signed_manifest_object": signed_object,
                "precise_attestation": info,
            }
        if receipt.get("status") == "rejected":
            return failed("verifier", "rejected", "verifier_rejected")
        if receipt.get("status") == "verified":
            return failed(
                "verifier", "execution_error", "verifier_identity_mismatch")
        code = receipt.get("error_code") or "verifier_execution_error"
        return failed("verifier", "execution_error", code)

    def _attest_precise_failure_result(
        self, claimed: dict[str, Any], result: dict[str, Any], code: str,
    ) -> dict[str, Any]:
        import json as _json

        info = result.get("precise_attestation")
        payload: dict[str, Any] = {
            "preciseAttestation": True,
            "manifestStatus": "execution_error",
            "failureStage": "terminal_recheck",
            "reason": code,
        }
        if isinstance(info, dict):
            set_digest = info.get("setDigest")
            if isinstance(set_digest, str) and set_digest:
                payload["setDigest"] = set_digest
                payload["setDigestVersion"] = "v1"
            basis = info.get("basis")
            if isinstance(basis, dict):
                for key in ("precisePolicyDigest", "signerId",
                            "publicKeySha256", "trustAnchorDigest"):
                    value = basis.get(key)
                    if isinstance(value, str) and value:
                        payload[key] = value
        return {
            "status": "failed",
            "error_code": code,
            "error_message": _runtime_blocked_message(code),
            "result_json": _json.dumps(
                payload, ensure_ascii=False, sort_keys=True),
            "event_message": (
                f"CRL observation manifest attestation failed: {code}"),
            "event_details_json": _json.dumps(
                {"errorCode": code, "failureStage": "terminal_recheck"},
                ensure_ascii=False),
        }

    def _attest_precise_terminal_recheck(
        self,
        conn: Any,
        claimed: dict[str, Any],
        result: dict[str, Any],
        *,
        current_basis: dict[str, str] | None,
        objects_dir: str,
    ) -> str | None:
        import hashlib as _hashlib
        from .object_store import ObjectStore
        from .operations.crl_observation_manifest import (
            ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE,
            select_crl_observation_evidence,
        )
        from .per_evidence_verification import (
            MANIFEST_PREDICATE,
            SET_DIGEST_VERSION_V1,
            compute_set_digest_v1,
            crl_observation_members,
            derive_manifest_bundle,
        )
        from .shared import stable_id

        info = result.get("precise_attestation")
        signed_object = result.get("signed_manifest_object")
        if not isinstance(info, dict) or not isinstance(signed_object, dict):
            return "signed_manifest_object_conflict"
        operation = conn.execute(
            "SELECT operation_type, target_kind, target_id, target_uri, "
            "target_digest, status, lease_token FROM operations WHERE id = ?",
            (claimed["id"],),
        ).fetchone()
        artifact_id = info.get("artifactId")
        target_uri = info.get("targetUri")
        digest_hex = info.get("digestHex")
        manifest_sha = info.get("manifestSha256")
        set_digest = info.get("setDigest")
        signature_object_sha = info.get("signatureObjectSha256")
        size_bytes = info.get("sizeBytes")
        basis = info.get("basis")
        if operation is None \
                or operation["operation_type"] != "attest-crl-observation" \
                or operation["target_kind"] != "ociArtifact" \
                or operation["status"] != "running" \
                or operation["lease_token"] != claimed.get("lease_token") \
                or operation["target_id"] != artifact_id \
                or operation["target_uri"] != target_uri \
                or operation["target_digest"] != f"sha256:{digest_hex}":
            return "attestation_target_changed_in_flight"
        if not isinstance(basis, dict) or current_basis is None \
                or basis != current_basis:
            return "verifier_basis_changed_in_flight"
        if info.get("verifierStatus") != "verified" \
                or info.get("verifierTrust") != current_basis:
            return "verifier_receipt_changed_in_flight"
        if not all(isinstance(value, str) and value for value in (
                artifact_id, target_uri, digest_hex, manifest_sha,
                set_digest, signature_object_sha)) \
                or not isinstance(size_bytes, int) \
                or isinstance(size_bytes, bool) or size_bytes <= 0 \
                or size_bytes > 8 * 1024 * 1024:
            return "attestation_projection_invalid"
        artifact = conn.execute(
            "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
            (artifact_id,),
        ).fetchone()
        scope = conn.execute(
            "SELECT 1 FROM scope_repositories WHERE repository_uri = ?",
            (target_uri,),
        ).fetchone()
        if artifact is None or scope is None \
                or artifact["repository_uri"] != target_uri \
                or artifact["digest_hex"] != digest_hex:
            return "attestation_target_changed_in_flight"
        members = crl_observation_members(conn, artifact_id)
        if not members or compute_set_digest_v1(members) != set_digest:
            return "manifest_set_digest_changed_in_flight"
        store = ObjectStore(objects_dir)
        try:
            observation_items, observation_error, _failures = (
                select_crl_observation_evidence(
                    conn, store, artifact_id=artifact_id,
                    repository_uri=target_uri, digest_hex=digest_hex))
        except (OSError, ValueError):
            observation_items = None
            observation_error = "crl_observation_object_missing"
        if observation_items is None:
            return observation_error or ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
        for item in observation_items:
            size_row = conn.execute(
                "SELECT statement_size_bytes FROM evidence_records "
                "WHERE id = ?",
                (item.evidence_id,),
            ).fetchone()
            if size_row is None \
                    or not isinstance(size_row["statement_size_bytes"], int) \
                    or isinstance(size_row["statement_size_bytes"], bool) \
                    or size_row["statement_size_bytes"] < 0:
                return "crl_observation_object_mismatch"
            try:
                raw_item = store.get(item.statement_sha256)
            except (ValueError, OSError):
                return "crl_observation_digest_mismatch"
            if raw_item is None:
                return "crl_observation_object_missing"
            if len(raw_item) != size_row["statement_size_bytes"] \
                    or _hashlib.sha256(raw_item).hexdigest() \
                    != item.statement_sha256:
                return "crl_observation_digest_mismatch"
        if signed_object.get("artifact_id") != artifact_id \
                or signed_object.get("subject_uri") != target_uri \
                or signed_object.get("subject_digest_hex") != digest_hex \
                or signed_object.get("signature_object_sha256") != signature_object_sha \
                or signed_object.get("storage_uri") != (
                    "objects://sha256/" + signature_object_sha) \
                or signed_object.get("size_bytes") != size_bytes \
                or signed_object.get("manifest_sha256") != manifest_sha \
                or signed_object.get("set_digest") != set_digest \
                or signed_object.get("signer_id") != basis.get("signerId") \
                or signed_object.get("public_key_sha256") != basis.get(
                    "publicKeySha256"):
            return "signed_manifest_object_conflict"
        try:
            raw = store.get(signature_object_sha)
        except (ValueError, OSError):
            raw = None
        if raw is None or len(raw) != size_bytes \
                or _hashlib.sha256(raw).hexdigest() != signature_object_sha:
            return "manifest_object_changed_in_flight"
        try:
            derived = derive_manifest_bundle(raw)
        except Exception:
            return "manifest_content_changed_in_flight"
        expected_name = target_uri[len("oci://"):] \
            if target_uri.startswith("oci://") else target_uri
        if derived["predicateType"] != MANIFEST_PREDICATE \
                or derived["manifestSha256"] != manifest_sha \
                or derived["setDigest"] != set_digest \
                or derived["setDigestVersion"] != SET_DIGEST_VERSION_V1 \
                or derived["subjectName"] != expected_name \
                or derived["subjectDigestHex"] != digest_hex:
            return "manifest_content_changed_in_flight"
        object_id = stable_id(
            "smo", f"{artifact_id}\x1f{signature_object_sha}")
        existing = conn.execute(
            "SELECT * FROM signed_manifest_objects WHERE id = ?",
            (object_id,),
        ).fetchone()
        if existing is not None:
            expected = {
                "artifact_id": artifact_id,
                "subject_uri": target_uri,
                "subject_digest_algorithm": "sha256",
                "subject_digest_hex": digest_hex,
                "signature_object_sha256": signature_object_sha,
                "storage_uri": "objects://sha256/" + signature_object_sha,
                "size_bytes": size_bytes,
                "manifest_sha256": manifest_sha,
                "set_digest": set_digest,
                "set_digest_version": SET_DIGEST_VERSION_V1,
                "signer_id": basis.get("signerId"),
                "public_key_sha256": basis.get("publicKeySha256"),
            }
            if any(existing[key] != value for key, value in expected.items()):
                return "signed_manifest_object_conflict"
        return None

    def _batch_member_record(
        self,
        claimed: dict[str, Any],
        artifact_id: str,
        item: Any,
        status: str,
        *,
        set_digest: str,
        basis: dict[str, str],
        signature_object_sha256: str | None = None,
        manifest_sha256: str | None = None,
        trust: dict[str, Any] | None = None,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        from .per_evidence_verification import ManifestMember
        member = ManifestMember(
            producer_id="crl-observation",
            predicate_type=item.predicate_type,
            statement_sha256=item.statement_sha256,
        )
        trust = trust or {}
        return {
            "evidence_id": item.evidence_id,
            "artifact_id": artifact_id,
            "operation_id": claimed["id"],
            "attempt_scope": "batch",
            "kind": "crl-observation-manifest",
            "status": status,
            "signature_object_sha256": signature_object_sha256,
            "manifest_sha256": manifest_sha256,
            "set_digest": set_digest,
            "set_digest_version": "v1",
            "member_identity": member.identity,
            "precise_policy_digest": trust.get(
                "precisePolicyDigest", basis.get("precisePolicyDigest")),
            "signer_id": trust.get("signerId", basis.get("signerId")),
            "public_key_sha256": trust.get(
                "publicKeySha256", basis.get("publicKeySha256")),
            "trust_anchor_digest": trust.get(
                "trustAnchorDigest", basis.get("trustAnchorDigest")),
            "error_code": error_code,
            "error_message": None,
            "details": {"reason": error_code} if error_code else {},
            "verified_at": utcnow() if status == "verified" else None,
        }

    def _build_sign_evidence_terminal(
        self,
        claimed: dict[str, Any],
        artifact_id: str,
        target_uri: str,
        digest_hex: str,
        sign_record_id: str,
        signer_url_origin: str,
        evidence_set_sha256: str,
        evidence_manifest_sha256: str,
        request_sha256: str,
        sign_result: dict[str, Any],
        verifier_result: dict[str, Any] | None,
        is_already_signed: bool = False,
    ) -> dict[str, Any]:
        """Build the terminal result dict for sign-evidence.

        This sets the signature record fields and returns the structure
        expected by Worker._execute().
        """
        from .operations.signer_client import SIGNER_SIGNED, SIGNER_REJECTED, ALREADY_SIGNED
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        import json as _json

        now = _utcnow()
        signer_status = sign_result["status"]

        # Determine signature record status.
        if is_already_signed:
            # Phase E fix (P1): reuse is only "already_signed" when the
            # verifier was re-run and re-verified.  A rejected / execution
            # error on the reuse path must be recorded as a failed
            # post-sign verification — never as a re-confirmation of a
            # signature that was never (re-)verified.
            if verifier_result is not None and verifier_result["status"] == "verified":
                sig_status = "already_signed"
            else:
                sig_status = "verification_failed_after_sign"
        elif signer_status == SIGNER_SIGNED or signer_status == ALREADY_SIGNED:
            if verifier_result is None:
                sig_status = "signed"
            elif verifier_result["status"] == "verified":
                sig_status = "verified_after_sign"
            elif verifier_result["status"] == "rejected":
                sig_status = "verification_failed_after_sign"
            else:
                sig_status = "verification_failed_after_sign"
        elif signer_status == SIGNER_REJECTED:
            sig_status = "rejected"
        else:
            sig_status = "execution_error"

        # Determine operation status.
        if is_already_signed:
            if verifier_result is not None and verifier_result["status"] == "verified":
                op_status = "succeeded"
                op_error_code = None
                op_error_message = None
            elif verifier_result is not None and verifier_result["status"] == "rejected":
                op_status = "failed"
                op_error_code = "signer_verified_rejected"
                op_error_message = "Signed, but " + self._verifier_rejected_message(
                    artifact_id,
                    verifier_result,
                )
            else:
                op_status = "failed"
                op_error_code = "signer_verifier_execution_error"
                op_error_message = (
                    verifier_result.get("error_message")
                    if verifier_result
                    else "Signed, but verifier could not execute"
                )[:1024]
        elif signer_status == SIGNER_SIGNED or signer_status == ALREADY_SIGNED:
            if verifier_result is None:
                op_status = "succeeded"
                op_error_code = None
                op_error_message = None
            elif verifier_result["status"] == "verified":
                op_status = "succeeded"
                op_error_code = None
                op_error_message = None
            elif verifier_result["status"] == "rejected":
                op_status = "failed"
                op_error_code = "signer_verified_rejected"
                op_error_message = "Signed, but " + self._verifier_rejected_message(
                    artifact_id,
                    verifier_result,
                )
            else:
                op_status = "failed"
                op_error_code = "signer_verifier_execution_error"
                op_error_message = verifier_result.get("error_message",
                    "Signed, but verifier could not execute")[:1024]
        elif signer_status == SIGNER_REJECTED:
            op_status = "failed"
            op_error_code = sign_result.get("error_code", "signer_rejected")
            op_error_message = sign_result.get("error_message",
                "Rejected by the independent signer")[:1024]
        else:
            op_status = "failed"
            op_error_code = sign_result.get("error_code", "signer_execution_error")
            op_error_message = sign_result.get("error_message",
                "Signer could not execute; no trust decision was made")[:1024]

        # Build verifier record if we called it.
        verifier_record_id: str | None = None
        ver_record: dict[str, Any] | None = None
        if verifier_result is not None:
            verifier_record_id = _stable_id(
                "vr",
                f"{artifact_id}|{self._config.verifier_url}|{now}",
            )
            ver_record = {
                "id": verifier_record_id,
                "artifact_id": artifact_id,
                "verifier_id": "crl-verifier",
                "verifier_url_origin": self._config.verifier_url,
                "trust_policy_digest": verifier_result.get("trust_policy_digest") or "",
                "status": verifier_result["status"],
                "verified_at": now,
                "evidence_id": None,
                "error_code": verifier_result.get("error_code"),
                "error_message": verifier_result.get("error_message"),
                "details_json": _json.dumps(
                    verifier_result.get("details", {}), ensure_ascii=False,
                )[:65536],
            }

        # Build signature record.  On the reuse path (is_already_signed) this
        # operation performs NO fresh signing, so it must not claim a new
        # signed_at; only a freshly signed / verified signature records a time.
        if is_already_signed:
            signed_at = None
        else:
            signed_at = now if sig_status in (
                "signed", "verified_after_sign", "verification_failed_after_sign",
            ) else None

        response_summary = _json.dumps(
            sign_result.get("response_summary", {}), ensure_ascii=False,
        )[:65536]

        error_code = sign_result.get("error_code") or op_error_code
        error_message = sign_result.get("error_message") or op_error_message

        signature_record = {
            "id": sign_record_id,
            "operation_id": claimed["id"],
            "artifact_id": artifact_id,
            "repository_uri": target_uri,
            "digest_hex": digest_hex,
            "signer_id": self._config.ops_signing_signer_id,
            "signer_url_origin": signer_url_origin,
            "evidence_set_sha256": evidence_set_sha256,
            "evidence_manifest_sha256": evidence_manifest_sha256,
            "request_sha256": request_sha256,
            "status": sig_status,
            "signed_at": signed_at,
            "verifier_record_id": verifier_record_id,
            "error_code": error_code,
            "error_message": (error_message or "")[:1024],
            "response_summary_json": response_summary,
            "created_at": now,
            "updated_at": now,
        }

        # Build result JSON.
        result_json = _json.dumps({
            "signatureStatus": sig_status,
            "evidenceSetSha256": evidence_set_sha256,
            "signerId": self._config.ops_signing_signer_id,
            "verifierRecordId": verifier_record_id,
        }, ensure_ascii=False)

        # Build event message.
        if sig_status == "verified_after_sign":
            ev_msg = "Signed by the independent signer and verified by the fixed trust policy"
        elif sig_status == "verification_failed_after_sign" and is_already_signed:
            ev_msg = "Previously signed evidence was not re-verified by the trust policy"
        elif sig_status == "verification_failed_after_sign":
            ev_msg = "Signed, but verifier returned rejection or error"
        elif sig_status == "already_signed":
            ev_msg = "Evidence set already signed; verifier re-confirmed"
        elif sig_status == "rejected":
            ev_msg = "Rejected by the independent signer"
        else:
            ev_msg = "Signer could not execute; no trust decision was made"

        result: dict[str, Any] = {
            "status": op_status,
            "error_code": op_error_code,
            "error_message": (op_error_message or "")[:1024],
            "result_json": result_json,
            "event_message": ev_msg,
            "event_details_json": _json.dumps(
                {
                    "signatureStatus": sig_status,
                    "evidenceSetSha256": evidence_set_sha256,
                    "signerId": self._config.ops_signing_signer_id,
                },
                ensure_ascii=False,
            ),
            "signature_record": signature_record,
        }
        if ver_record is not None:
            result["verification_record"] = ver_record

        return result

    def _verifier_rejected_message(
        self,
        artifact_id: str | None,
        verifier_result: dict[str, Any],
    ) -> str:
        """Build a compact, safe verifier rejection message."""
        trust_policy_digest = (
            verifier_result.get("trust_policy_digest")
            or "unknown trust policy"
        )
        target = artifact_id or "unknown artifact"
        message = f"rejected by trust policy {trust_policy_digest} for {target}"

        details = verifier_result.get("details", {})
        missing: list[str] = []
        if isinstance(details, dict):
            attestations = details.get("attestations")
            if isinstance(attestations, list):
                for attestation in attestations:
                    if not isinstance(attestation, dict):
                        continue
                    count = attestation.get("count")
                    predicate_type = attestation.get("predicateType")
                    if count == 0 and isinstance(predicate_type, str):
                        missing.append(predicate_type)
            explicit_missing = details.get("missingPredicates")
            if isinstance(explicit_missing, list):
                for predicate_type in explicit_missing:
                    if isinstance(predicate_type, str):
                        missing.append(predicate_type)

        if missing:
            deduped = sorted(set(missing))
            message = f"{message} (missing: {', '.join(deduped)})"
        return message[:1024]

    # ----------------------------------------------------------------
    # Handler: Gitea Dispatch (scan-source / trusted-build)
    # ----------------------------------------------------------------

    def _handle_gitea_dispatch(
        self, claimed: dict[str, Any], op_type: str
    ) -> dict[str, Any]:
        """Dispatch a Gitea workflow."""
        from .operations.dispatch_client import GiteaDispatchClient
        from .operations.queue import insert_dispatch_record

        target_uri = claimed["target_uri"]
        commit_sha = claimed["target_digest"]  # For sourceRevision, digest=commit_sha

        # Find the matching dispatch config.
        # Derive owner/repo from target_uri.
        repo_path = target_uri.rstrip(".git").rstrip("/").split("/")
        if len(repo_path) < 2:
            return {
                "status": "failed",
                "error_code": "invalid_target",
                "error_message": "cannot derive owner/repo from repository URI",
            }
        owner = repo_path[-2]
        repo_name = repo_path[-1]

        dispatch_repo = self._config.ops_gitea_dispatch_repo_for(owner, repo_name)
        if dispatch_repo is None:
            return {
                "status": "blocked",
                "error_code": "target_not_allowed",
                "error_message": "repository not in gitea dispatch allowlist",
                "status_reason": "Repository is not configured for Gitea dispatch",
            }

        if op_type == "scan-source":
            workflow_file = dispatch_repo["source_security_workflow"]
        else:
            workflow_file = dispatch_repo["trusted_build_workflow"]

        ref = dispatch_repo["ref"]
        if dispatch_repo.get("use_revision_ref", False):
            # Use the ref from the source_revision.
            with open_connection(self._db_path) as ref_conn:
                rev_row = ref_conn.execute(
                    "SELECT ref FROM source_revisions WHERE id = ?",
                    (claimed.get("target_id") or "",),
                ).fetchone()
                if rev_row and rev_row["ref"]:
                    ref = rev_row["ref"]

        inputs = {
            "commit_sha": commit_sha,
            "repository_uri": target_uri,
            "operation_id": claimed["id"],
        }

        # Compute repository_id from DB.
        with open_connection(self._db_path) as repo_conn:
            repo_row = repo_conn.execute(
                "SELECT id FROM repositories WHERE canonical_uri = ?",
                (target_uri,),
            ).fetchone()

        repository_id = repo_row["id"] if repo_row else ""

        # Dispatch.
        client = GiteaDispatchClient(
            gitea_base_url=self._config.gitea_base_url,
            dispatch_token=self._config.gitea_dispatch_token,
            timeout_seconds=self._config.ops_gitea_dispatch_timeout_seconds,
        )

        import json as _json
        import hashlib as _hashlib
        request_body = _json.dumps({"ref": ref, "inputs": inputs})
        request_sha256 = _hashlib.sha256(request_body.encode("utf-8")).hexdigest()
        dispatch_result = client.dispatch(
            owner=owner,
            repo=repo_name,
            workflow_file=workflow_file,
            ref=ref,
            inputs=inputs,
        )

        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        dispatch_record_id = _stable_id(
            "dsp",
            f"{claimed['id']}|gitea|{workflow_file}|{request_sha256}",
        )
        dispatch_now = _utcnow()

        # Build dispatch record data — caller writes it in a single
        # transaction together with the Operation terminal state.
        dispatch_record = {
            "id": dispatch_record_id,
            "operation_id": claimed["id"],
            "repository_id": repository_id,
            "workflow_id": workflow_file,
            "ref": ref,
            "commit_sha": commit_sha,
            "request_sha256": request_sha256,
            "status": dispatch_result["status"],
            "external_run_id": dispatch_result.get("external_run_id"),
            "external_url": dispatch_result.get("external_url"),
            "dispatched_at": dispatch_now,
            "error_code": dispatch_result.get("error_code"),
            "error_message": dispatch_result.get("error_message"),
            "response_summary_json": _json.dumps(
                dispatch_result.get("response_summary", {}),
                ensure_ascii=False,
            ),
        }

        # Map to operation status.
        _map = {
            "dispatched": "succeeded",
            "capability_missing": "blocked",
            "rejected": "failed",
            "execution_error": "failed",
        }
        op_status = _map.get(dispatch_result["status"], "failed")

        # Link-D: for a successfully dispatched trusted-build operation, read
        # and validate the structured result object referenced by the request.
        # The terminal transaction only writes a verified source link when the
        # candidate passes every DB/config cross-check there.
        extra: dict[str, Any] = {}
        if op_type == "trusted-build" and dispatch_result["status"] == "dispatched":
            extra = self._handle_trusted_build_result(claimed)

        event_msg = f"Gitea dispatch {dispatch_result['status']}"
        if "source_link_issue" in extra:
            issue_code, _ = extra["source_link_issue"]
            event_msg = (
                f"Gitea dispatch {dispatch_result['status']}; "
                f"trusted-build result not verified ({issue_code})"
            )
        elif "source_link_candidate" in extra:
            event_msg = (
                f"Gitea dispatch {dispatch_result['status']}; "
                f"trusted-build result object validated"
            )

        result: dict[str, Any] = {
            "status": op_status,
            "error_code": dispatch_result.get("error_code"),
            "error_message": dispatch_result.get("error_message"),
            "event_message": event_msg,
            "event_details_json": _json.dumps(
                {"dispatchStatus": dispatch_result["status"],
                 "dispatchId": dispatch_record_id,
                 "externalRunId": dispatch_result.get("external_run_id")},
                ensure_ascii=False,
            ),
            # Pass the dispatch record for atomic write in the finish transaction.
            "dispatch_record": dispatch_record,
        }
        result.update(extra)
        return result

    def _handle_trusted_build_result(self, claimed: dict[str, Any]) -> dict[str, Any]:
        """Read and validate the trusted-build result object (Link-D).

        The result object digest is fixed by ``request_json.resultObjectSha256``
        — the Worker never guesses, fabricates, or polls for it.  The object is
        read through ``ObjectStore.get`` (strict SHA-256 verification) and parsed
        against the controlled contract.  The terminal transaction performs the
        authoritative DB cross-checks and writes the verified source link only
        when every field matches.

        Returns worker-result additions:
        - ``source_link_candidate`` + ``result_object_record`` on a parsed object;
        - ``source_link_issue`` ``(code, message)`` when the object is missing,
          corrupt, or does not satisfy the contract (no verified link).
        """
        from .operations.trusted_build_result import (
            parse_trusted_build_result,
            TRUSTED_BUILD_RESULT_KIND,
        )
        from .object_store import ObjectStore
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow

        # 1. Find the referenced result object digest in the operation request.
        result_object_sha256: str | None = None
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (claimed["id"],),
            ).fetchone()
        if row and row["request_json"]:
            try:
                req = json.loads(row["request_json"])
            except (json.JSONDecodeError, TypeError):
                req = {}
            ros = req.get("resultObjectSha256")
            if isinstance(ros, str) and ros:
                result_object_sha256 = ros

        if not result_object_sha256:
            return {
                "source_link_issue": (
                    "missing_result_digest",
                    "trusted-build operation has no resultObjectSha256 in its request",
                ),
            }

        # 2. Read the object (strict SHA-256 verification inside ObjectStore).
        store = ObjectStore(self._config.objects_dir)
        try:
            data = store.get(result_object_sha256)
        except ValueError as exc:
            return {
                "source_link_issue": ("result_object_corrupt", str(exc)[:256]),
            }
        if data is None:
            return {
                "source_link_issue": (
                    "missing_result_object",
                    "referenced trusted-build result object not found in object store",
                ),
            }

        # 3. Parse against the controlled contract (pure validation).
        candidate, errors = parse_trusted_build_result(data)
        if candidate is None:
            issue_codes = ",".join(code for code, _ in errors)
            return {
                "source_link_issue": (
                    "invalid_result_object",
                    f"trusted-build result object validation failed: {issue_codes}",
                ),
            }

        now = _utcnow()
        return {
            "source_link_candidate": candidate,
            "result_object_record": {
                "id": _stable_id(
                    "ro",
                    f"{claimed['id']}|{TRUSTED_BUILD_RESULT_KIND}|{result_object_sha256}",
                ),
                "operation_id": claimed["id"],
                "artifact_id": None,
                "result_kind": TRUSTED_BUILD_RESULT_KIND,
                "media_type": "application/json",
                "sha256_hex": result_object_sha256,
                "size_bytes": len(data),
                "storage_uri": f"objects://sha256/{result_object_sha256}",
                "created_at": now,
                "summary_json": json.dumps({
                    "linkSource": "trusted-build-result",
                    "commitSha": candidate["commit_sha"],
                    "digestHex": candidate["digest_hex"],
                    "sourceRepositoryUri": candidate["source_repository_uri"],
                }, ensure_ascii=False)[:65536],
            },
        }

    # ----------------------------------------------------------------
    # Handler: scan-image (Trivy)
    # ----------------------------------------------------------------

    def _handle_scan_image(self, claimed: dict[str, Any]) -> dict[str, Any]:
        """Run Trivy image scan."""
        if not self._config.ops_allow_tool_operations:
            return {
                "status": "blocked",
                "error_code": "tool_operations_disabled",
                "error_message": "Local tool operations are disabled in config",
                "status_reason": "allow_tool_operations is not enabled",
            }

        from .operations.tool_handlers import run_trivy_image
        from .object_store import ObjectStore
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        import json as _json

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]

        # Build image ref: harbor.crl:5080/repo@sha256:<hex>
        if target_uri.startswith("oci://"):
            rest = target_uri[6:]
            image_ref = f"{rest}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        scan_platform = self._resolve_scan_platform(target_uri, target_digest)

        ops_tmp = Path(self._config.data_dir) / "operations" / "tmp" / claimed["id"]
        ops_tmp.mkdir(parents=True, exist_ok=True)

        extra_env: dict[str, str] = {}
        # Registry auth.
        if self._config.harbor_username:
            extra_env["HARBOR_USERNAME"] = self._config.harbor_username
            extra_env["TRIVY_USERNAME"] = self._config.harbor_username
        if self._config.harbor_password:
            extra_env["HARBOR_PASSWORD"] = self._config.harbor_password
            extra_env["TRIVY_PASSWORD"] = self._config.harbor_password
        if self._config.trivy_server_token:
            extra_env["TRIVY_TOKEN"] = self._config.trivy_server_token
        if self._config.harbor_base_url.startswith("http://"):
            extra_env["TRIVY_INSECURE"] = "true"

        result = run_trivy_image(
            image_ref=image_ref,
            trivy_server_url=self._config.trivy_server_url,
            output_dir=str(ops_tmp),
            timeout_seconds=self._config.ops_tool_timeout_seconds,
            tool_output_max_bytes=self._config.ops_tool_output_max_bytes,
            extra_env=extra_env,
            platform=scan_platform,
        )

        if not result.success:
            return {
                "status": "failed",
                "error_code": result.error_code,
                "error_message": result.error_message,
                "event_message": f"Trivy scan failed: {result.error_code}",
            }

        # Store result in object store.
        store = ObjectStore(self._config.objects_dir)
        output_path = ops_tmp / "trivy-image.json"
        output_data = output_path.read_bytes()
        storage_uri = f"objects://sha256/{result.result_object_sha256}"

        try:
            store, lease_owner = self._write_result_object_with_lease(
                output_data, result.result_object_sha256)
        except Exception as exc:
            return {
                "status": "failed",
                "error_code": "object_store_write_failed",
                "error_message": str(exc)[:1024],
            }

        # Build summary for result_json.
        summary = {
            "tool": "trivy",
            "version": "0.72.0",
            "target": image_ref,
            "resultObject": storage_uri,
            "sha256": result.result_object_sha256,
            "sizeBytes": result.result_size_bytes,
            "platform": scan_platform,
            "summary": result.result_summary,
        }

        return {
            "status": "succeeded",
            "result_json": _json.dumps(summary, ensure_ascii=False),
            "result_object_uri": storage_uri,
            "result_object_sha256": result.result_object_sha256,
            "event_message": f"Trivy scan completed",
            "event_details_json": _json.dumps(
                {"tool": "trivy", "resultObject": storage_uri},
                ensure_ascii=False,
            ),
            # Pass the result object record for atomic write.
            "result_object_record": {
                "id": _stable_id(
                    "ro",
                    f"{claimed['id']}|trivy-image-json|{result.result_object_sha256}",
                ),
                "operation_id": claimed["id"],
                "artifact_id": claimed.get("target_id"),
                "result_kind": "trivy-image-json",
                "media_type": "application/json",
                "sha256_hex": result.result_object_sha256,
                "size_bytes": result.result_size_bytes,
                "storage_uri": storage_uri,
                "created_at": _utcnow(),
                "lease_owner": lease_owner,
                "summary_json": _json.dumps(
                    {**result.result_summary, "platform": scan_platform},
                    ensure_ascii=False,
                ),
            },
        }

    # ----------------------------------------------------------------
    # Handler: generate-image-sbom (Syft)
    # ----------------------------------------------------------------

    def _build_syft_registry_env(
        self, repository_uri: str,
    ) -> tuple[dict[str, str], str | None]:
        """Build the fixed ``SYFT_REGISTRY_*`` environment for one target.

        v2: the registry origin, ``allow_http`` and credential selectors come
        only from the matching generic OCI adapter of the validated document;
        the legacy ``evidence.harbor_registry`` template is used only for a
        non-v2 Worker facade.  Credentials are injected ONLY into the
        subprocess environment and a missing required credential fails closed
        with a stable code.
        """
        if isinstance(self._config, _V2WorkerConfig):
            access = self._config.ops_registry_access_for_repository(
                repository_uri)
            if access is None:
                return {}, "syft_registry_credentials_missing"
            from .operations.tool_handlers import (
                ToolEnvError,
                build_syft_registry_env,
            )
            try:
                env = build_syft_registry_env(
                    allow_http=access["allow_http"],
                    auth_type=access["auth_type"],
                    username=access["username"],
                    password=access["password"],
                    bearer=access["bearer"],
                    authority=_origin_authority(access["registry_origin"]),
                )
            except ToolEnvError as exc:
                return {}, getattr(
                    exc, "code", "syft_registry_credentials_missing")
            return env, None
        template = getattr(self._config, "evidence_harbor_registry", None)
        if not isinstance(template, dict) or not template.get("auth_type"):
            return {}, "syft_registry_credentials_missing"
        try:
            username, password, bearer = self._config.resolve_oci_credentials(
                template)
        except Exception:
            return {}, "syft_registry_credentials_missing"
        from .operations.tool_handlers import (
            ToolEnvError,
            build_syft_registry_env,
            derive_syft_registry_authority,
        )
        try:
            # CRL-SYFT-SR-01: the Syft registry authority comes ONLY from the
            # validated template origin, re-checked against the fixed Harbor
            # origin — never from a request or image ref.
            authority = derive_syft_registry_authority(
                template.get("registry_origin", ""),
                self._config.harbor_origin,
            )
            env = build_syft_registry_env(
                allow_http=bool(template.get("allow_http", False)),
                auth_type=template.get("auth_type", "none"),
                username=username,
                password=password,
                bearer=bearer,
                authority=authority,
            )
        except ToolEnvError as exc:
            return {}, getattr(exc, "code", "syft_registry_credentials_missing")
        return env, None

    def _run_syft_sbom_and_store(
        self,
        claimed: dict[str, Any],
        image_ref: str,
        scan_platform: str | None,
        repository_uri: str,
    ) -> dict[str, Any]:
        """Run Syft, fail-closed validate the CycloneDX output, cross-check the
        controlled output bytes against the handler metadata and store the
        object (CRL-SYFT-02/03).

        Returns a full handler result dict: either ``succeeded`` (with
        ``result_object_record`` and the raw bytes/summary needed by the Phase D
        caller) or ``failed`` (stable error code; NEVER an evidence entry or
        result object record on failure).
        """
        from .operations.tool_handlers import run_syft_sbom
        from .object_store import ObjectStore
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        import json as _json
        import hashlib as _hashlib

        env, env_error = self._build_syft_registry_env(repository_uri)
        if env_error is not None:
            return {
                "status": "failed",
                "error_code": env_error,
                "error_message": "syft registry credentials are not configured",
                "event_message": f"Syft SBOM generation failed: {env_error}",
            }

        ops_tmp = Path(self._config.data_dir) / "operations" / "tmp" / claimed["id"]
        ops_tmp.mkdir(parents=True, exist_ok=True)

        # Record the scan start time BEFORE invoking the tool so the audit
        # window covers the actual Syft run.
        crl_started_at = _utcnow()

        result = run_syft_sbom(
            image_ref=image_ref,
            output_dir=str(ops_tmp),
            timeout_seconds=self._config.ops_tool_timeout_seconds,
            tool_output_max_bytes=self._config.ops_tool_output_max_bytes,
            extra_env=env,
            platform=scan_platform,
        )
        if not result.success:
            return {
                "status": "failed",
                "error_code": result.error_code,
                "error_message": result.error_message,
                "event_message": f"Syft SBOM generation failed: {result.error_code}",
            }

        # CRL-SYFT-03: cross-check the actual controlled output bytes against
        # the handler metadata before ANY object write.
        output_path = ops_tmp / "sbom.cdx.json"
        try:
            output_data = output_path.read_bytes()
        except OSError:
            return {
                "status": "failed",
                "error_code": "tool_output_missing",
                "error_message": "syft output file is not readable",
            }
        actual_sha = _hashlib.sha256(output_data).hexdigest()
        if (actual_sha != result.result_object_sha256
                or len(output_data) != result.result_size_bytes):
            return {
                "status": "failed",
                "error_code": "invalid_tool_output",
                "error_message": "syft output digest or size does not match",
            }

        try:
            store, lease_owner = self._write_result_object_with_lease(
                output_data, result.result_object_sha256)
        except Exception:
            return {
                "status": "failed",
                "error_code": "object_store_write_failed",
                "error_message": "could not write the syft output object",
            }

        storage_uri = f"objects://sha256/{result.result_object_sha256}"
        rel = result.result_object_sha256
        evidence_storage_uri = f"objects://sha256/{rel[:2]}/{rel[2:]}"
        crl_finished_at = _utcnow()

        summary = {
            "tool": "syft",
            "target": image_ref,
            "resultObject": storage_uri,
            "sha256": result.result_object_sha256,
            "sizeBytes": result.result_size_bytes,
            "platform": scan_platform,
            "summary": result.result_summary,
        }
        return {
            "status": "succeeded",
            "result_json": _json.dumps(summary, ensure_ascii=False),
            "result_object_uri": storage_uri,
            "result_object_sha256": result.result_object_sha256,
            "event_message": "Syft SBOM generation completed",
            "event_details_json": _json.dumps(
                {"tool": "syft", "resultObject": storage_uri},
                ensure_ascii=False,
            ),
            "result_object_record": {
                "id": _stable_id(
                    "ro",
                    f"{claimed['id']}|cyclonedx-sbom-json|"
                    f"{result.result_object_sha256}",
                ),
                "operation_id": claimed["id"],
                "artifact_id": claimed.get("target_id"),
                "result_kind": "cyclonedx-sbom-json",
                "media_type": "application/vnd.cyclonedx+json",
                "sha256_hex": result.result_object_sha256,
                "size_bytes": result.result_size_bytes,
                "storage_uri": storage_uri,
                "created_at": _utcnow(),
                "lease_owner": lease_owner,
                "summary_json": _json.dumps(
                    {**result.result_summary, "platform": scan_platform},
                    ensure_ascii=False,
                ),
            },
            # Internal fields for the Phase D caller (not serialized to the
            # Operation result).
            "_output_data": output_data,
            "_storage_uri": storage_uri,
            "_evidence_storage_uri": evidence_storage_uri,
            "_scan_platform": scan_platform,
            "_result_summary": result.result_summary,
            "_result_size_bytes": result.result_size_bytes,
            "_crl_started_at": crl_started_at,
            "_crl_finished_at": crl_finished_at,
            "_tool_version": result.tool_version,
        }

    def _handle_generate_image_sbom(self, claimed: dict[str, Any]) -> dict[str, Any]:
        """Generate CycloneDX SBOM with Syft."""
        if not self._config.ops_allow_tool_operations:
            return {
                "status": "blocked",
                "error_code": "tool_operations_disabled",
                "error_message": "Local tool operations are disabled in config",
                "status_reason": "allow_tool_operations is not enabled",
            }

        from .operations.tool_handlers import run_syft_sbom
        from .object_store import ObjectStore
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        import json as _json

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]

        if target_uri.startswith("oci://"):
            rest = target_uri[6:]
            image_ref = f"{rest}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        scan_platform = self._resolve_scan_platform(target_uri, target_digest)

        outcome = self._run_syft_sbom_and_store(
            claimed, image_ref, scan_platform, target_uri)
        if outcome.get("status") != "succeeded":
            return outcome
        # Drop internal fields before returning to the worker terminal writer.
        return {
            key: value for key, value in outcome.items()
            if not key.startswith("_")
        }

    # ----------------------------------------------------------------
    # Handler: generate-artifact-sbom (Phase D: encoded with evidence)
    # ----------------------------------------------------------------

    def _handle_generate_artifact_sbom(self, claimed: dict[str, Any]) -> dict[str, Any]:
        """Generate a CycloneDX SBOM for an immutable digest and import it.

        Like generate-image-sbom (Slice 5) but, for Phase D, this also
        creates an evidence_records item with producer ``crl-observation``
        (discovery_method ``crl_observation``), preserving the tool version and
        config digest for independent auditability.  On success it also
        schedules the controlled isolation of any older CRL CycloneDX Evidence
        rows that no longer validate (CRL-SYFT-05); the Worker terminal
        transaction marks them ``execution_error`` and writes a fixed DQ issue
        (GET never writes DQ).
        """
        if not self._config.ops_allow_tool_operations:
            return {
                "status": "blocked",
                "error_code": "tool_operations_disabled",
                "error_message": "Local tool operations are disabled in config",
                "status_reason": "allow_tool_operations is not enabled",
            }

        from .evidence_importer import build_crl_observation_entry
        import json as _json

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]

        if target_uri.startswith("oci://"):
            rest = target_uri[6:]
            image_ref = f"{rest}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        scan_platform = self._resolve_scan_platform(target_uri, target_digest)

        outcome = self._run_syft_sbom_and_store(
            claimed, image_ref, scan_platform, target_uri)
        if outcome.get("status") != "succeeded":
            return outcome

        # Build the CRL Observation evidence entry from the stored bytes.
        artifact_id = claimed.get("target_id")
        statement_media_type = "application/vnd.cyclonedx+json"
        storage_uri = outcome["_storage_uri"]
        evidence_storage_uri = outcome["_evidence_storage_uri"]
        sha256_hex = outcome["result_object_sha256"]
        size_bytes = outcome["_result_size_bytes"]
        result_summary = outcome["_result_summary"]
        observation_summary = {
            **result_summary, "platform": outcome["_scan_platform"],
        }
        evidence = build_crl_observation_entry(
            artifact_id=artifact_id,
            application_id=None,
            repository_uri=target_uri,
            digest_hex=target_digest[7:],
            predicate_type="https://cyclonedx.org/bom",
            statement_media_type=statement_media_type,
            envelope_storage_uri=evidence_storage_uri,
            statement_storage_uri=evidence_storage_uri,
            envelope_sha256=sha256_hex,
            statement_sha256=sha256_hex,
            envelope_size_bytes=size_bytes,
            statement_size_bytes=size_bytes,
            summary_json=_json.dumps(observation_summary, ensure_ascii=False),
            crl_tool_name="syft",
            crl_tool_version=outcome["_tool_version"],
            crl_vuln_db_version=None,
            crl_scan_db_ref=None,
        )
        evidence["crl_config_digest"] = self._config.ops_observation_config_digest()
        evidence["crl_started_at"] = outcome["_crl_started_at"]
        evidence["crl_finished_at"] = outcome["_crl_finished_at"]

        # CRL-SYFT-05: detect older CRL CycloneDX evidence rows for this
        # artifact that no longer validate; the Worker terminal transaction
        # marks them execution_error and writes a fixed DQ issue (GET never
        # writes DQ).
        isolation = self._collect_corrupt_sbom_evidence(artifact_id, sha256_hex)

        result = {
            "status": "succeeded",
            "result_json": outcome["result_json"],
            "result_object_uri": storage_uri,
            "result_object_sha256": sha256_hex,
            "event_message": "CRL SBOM observation generated",
            "event_details_json": outcome["event_details_json"],
            "result_object_record": outcome["result_object_record"],
            "evidence_entry": evidence,
        }
        if isolation:
            result["sbom_evidence_isolation"] = isolation
        return result

    def _collect_corrupt_sbom_evidence(
        self, artifact_id: str | None, new_sha256: str,
    ) -> list[dict[str, Any]]:
        """Return the isolation descriptors of older CRL CycloneDX evidence
        rows for *artifact_id* whose statement no longer passes the shared
        deterministic validator (CRL-SYFT-05).  Called only from the Worker
        terminal path — the read-only Phase 2 API never writes DQ."""
        if not artifact_id:
            return []
        from .object_store import ObjectStore
        from .sbom_validator import validate_evidence_row

        store = ObjectStore(self._config.objects_dir)
        with open_connection(self._db_path) as conn:
            rows = conn.execute(
                "SELECT id, artifact_id, producer_id, producer_name, "
                "producer_version, observed_at, status, discovery_method, "
                "statement_storage_uri, statement_sha256, "
                "statement_size_bytes "
                "FROM evidence_records "
                "WHERE artifact_id = ? AND predicate_type = ? "
                "  AND statement_sha256 <> ? "
                "  AND status <> 'execution_error' "
                "ORDER BY last_seen_at DESC, id DESC LIMIT 50",
                (artifact_id, "https://cyclonedx.org/bom", new_sha256),
            ).fetchall()
        corrupt: list[dict[str, Any]] = []
        for row in rows:
            row_dict = dict(row)
            _root, err = validate_evidence_row(store, row_dict)
            if err == "invalid":
                # Deterministic corruption only — never isolate on a transient
                # store availability error (CRL-SYFT-SR-02).  ``unavailable``
                # rows are left untouched (no status change, no DQ) so a valid
                # older Evidence cannot be isolated because of a temporary
                # mount/permission/I/O failure.
                corrupt.append({
                    "evidence_id": row["id"],
                    "artifact_id": artifact_id,
                    "collector": "crl_observation",
                    "target_key": artifact_id,
                    "resource_kind": "evidence_record",
                    "external_ref": row["id"],
                    "issue_code": "invalid_cyclonedx_evidence",
                    "message": (
                        "an older CRL CycloneDX SBOM evidence row failed "
                        "deterministic validation and was isolated"
                    ),
                })
        return corrupt

    # ----------------------------------------------------------------
    # Handler: scan-artifact-vulnerabilities (Phase D: encoded evidence)
    # ----------------------------------------------------------------

    def _handle_scan_artifact_vulnerabilities(
        self, claimed: dict[str, Any]
    ) -> dict[str, Any]:
        """Run a Trivy vulnerability scan and record it as a CRL Observation."""
        if not self._config.ops_allow_tool_operations:
            return {
                "status": "blocked",
                "error_code": "tool_operations_disabled",
                "error_message": "Local tool operations are disabled in config",
                "status_reason": "allow_tool_operations is not enabled",
            }

        target_uri = claimed["target_uri"]
        target_digest = claimed["target_digest"]

        if target_uri.startswith("oci://"):
            rest = target_uri[6:]
            image_ref = f"{rest}@{target_digest}"
        else:
            image_ref = f"{target_uri}@{target_digest}"

        scan_platform = self._resolve_scan_platform(target_uri, target_digest)

        extra_env, env_error = self._build_trivy_registry_env(target_uri)
        if env_error is not None:
            return _runtime_blocked_result(env_error)

        ops_tmp = Path(self._config.data_dir) / "operations" / "tmp" / claimed["id"]
        ops_tmp.mkdir(parents=True, exist_ok=True)
        try:
            return self._run_trivy_scan_and_record(
                claimed, target_uri, target_digest, image_ref, scan_platform,
                ops_tmp, extra_env)
        finally:
            import shutil
            shutil.rmtree(ops_tmp, ignore_errors=True)

    def _build_trivy_registry_env(
        self, repository_uri: str,
    ) -> tuple[dict[str, str], str | None]:
        """Build the fixed Trivy registry environment for one target.

        v2: the registry origin, ``allow_http`` and credential selectors come
        only from the matching generic OCI adapter of the validated document.
        The legacy v1 Harbor fields are used only for a non-v2 Worker facade —
        v2 never dereferences a null Harbor field.  A missing or unsupported
        credential fails closed with a stable blocked code.
        """
        extra_env: dict[str, str] = {}
        if isinstance(self._config, _V2WorkerConfig):
            access = self._config.ops_registry_access_for_repository(
                repository_uri)
            if access is None:
                return {}, "registry_credentials_unavailable"
            if access["auth_type"] == "bearer_static_env":
                # Trivy's fixed subprocess env contract has no bearer registry
                # token slot; do not invent a mapping.
                return {}, "registry_credentials_unavailable"
            if access["allow_http"]:
                extra_env["TRIVY_INSECURE"] = "true"
            if access["auth_type"] == "basic":
                extra_env["TRIVY_USERNAME"] = access["username"]
                extra_env["TRIVY_PASSWORD"] = access["password"]
        else:
            if self._config.harbor_username:
                extra_env["HARBOR_USERNAME"] = self._config.harbor_username
                extra_env["TRIVY_USERNAME"] = self._config.harbor_username
            if self._config.harbor_password:
                extra_env["HARBOR_PASSWORD"] = self._config.harbor_password
                extra_env["TRIVY_PASSWORD"] = self._config.harbor_password
            if self._config.harbor_base_url.startswith("http://"):
                extra_env["TRIVY_INSECURE"] = "true"
        if self._config.trivy_server_token:
            extra_env["TRIVY_TOKEN"] = self._config.trivy_server_token
        return extra_env, None

    def _run_trivy_scan_and_record(
        self, claimed: dict[str, Any], target_uri: str, target_digest: str,
        image_ref: str, scan_platform: str | None, ops_tmp: Path,
        extra_env: dict[str, str],
    ) -> dict[str, Any]:
        from .operations.tool_handlers import run_trivy_image
        from .object_store import ObjectStore
        from .evidence_importer import build_crl_observation_entry
        from crl.shared import stable_id as _stable_id, utcnow as _utcnow
        import json as _json

        # Record the scan start time BEFORE invoking the tool so the audit
        # window covers the actual Trivy run (Phase D exit criteria).  On the
        # failure paths below no evidence record is written, so the started
        # timestamp never reaches the database for a failed operation.
        crl_started_at = _utcnow()

        result = run_trivy_image(
            image_ref=image_ref,
            trivy_server_url=self._config.trivy_server_url,
            output_dir=str(ops_tmp),
            timeout_seconds=self._config.ops_tool_timeout_seconds,
            tool_output_max_bytes=self._config.ops_tool_output_max_bytes,
            extra_env=extra_env,
            platform=scan_platform,
        )

        if not result.success:
            return {
                "status": "failed",
                "error_code": result.error_code,
                "error_message": result.error_message,
                "event_message": f"Trivy scan failed: {result.error_code}",
            }

        store = ObjectStore(self._config.objects_dir)
        output_path = ops_tmp / "trivy-image.json"
        output_data = output_path.read_bytes()
        storage_uri = f"objects://sha256/{result.result_object_sha256}"

        try:
            store, lease_owner = self._write_result_object_with_lease(
                output_data, result.result_object_sha256)
        except Exception as exc:
            return {
                "status": "failed",
                "error_code": "object_store_write_failed",
                "error_message": str(exc)[:1024],
            }

        # Canonical evidence storage URI (objects://sha256/<2>/<62>), matching
        # the format the OCI evidence importer writes and the API reader
        # expects for statement/envelope objects.
        rel = result.result_object_sha256
        evidence_storage_uri = f"objects://sha256/{rel[:2]}/{rel[2:]}"

        # Tool succeeded and the raw object is persisted — record the end of
        # the scan window now.  It is captured after the object write so it
        # is never an identical back-to-back timestamp with crl_started_at.
        crl_finished_at = _utcnow()

        summary = {
            "tool": "trivy",
            "target": image_ref,
            "resultObject": storage_uri,
            "sha256": result.result_object_sha256,
            "sizeBytes": result.result_size_bytes,
            "platform": scan_platform,
            "summary": result.result_summary,
        }
        statement_sha256 = result.result_object_sha256
        observation_summary = {**result.result_summary, "platform": scan_platform}
        evidence = build_crl_observation_entry(
            artifact_id=claimed.get("target_id"),
            application_id=None,
            repository_uri=target_uri,
            digest_hex=target_digest[7:],
            predicate_type="https://cosign.sigstore.dev/attestation/vuln/v1",
            statement_media_type="application/json",
            envelope_storage_uri=evidence_storage_uri,
            statement_storage_uri=evidence_storage_uri,
            envelope_sha256=statement_sha256,
            statement_sha256=statement_sha256,
            envelope_size_bytes=result.result_size_bytes,
            statement_size_bytes=result.result_size_bytes,
            summary_json=_json.dumps(observation_summary, ensure_ascii=False),
            crl_tool_name="trivy",
            crl_tool_version=result.tool_version,
            crl_vuln_db_version=result.vuln_db_version,
            crl_scan_db_ref=None,
        )
        evidence["crl_config_digest"] = self._config.ops_observation_config_digest()
        evidence["crl_started_at"] = crl_started_at
        evidence["crl_finished_at"] = crl_finished_at

        return {
            "status": "succeeded",
            "result_json": _json.dumps(summary, ensure_ascii=False),
            "result_object_uri": storage_uri,
            "result_object_sha256": result.result_object_sha256,
            "event_message": "CRL vulnerability observation generated",
            "event_details_json": _json.dumps(
                {"tool": "trivy", "resultObject": storage_uri},
                ensure_ascii=False,
            ),
            "result_object_record": {
                "id": _stable_id(
                    "ro",
                    f"{claimed['id']}|trivy-image-json|{result.result_object_sha256}",
                ),
                "operation_id": claimed["id"],
                "artifact_id": claimed.get("target_id"),
                "result_kind": "trivy-image-json",
                "media_type": "application/json",
                "sha256_hex": result.result_object_sha256,
                "size_bytes": result.result_size_bytes,
                "storage_uri": storage_uri,
                "created_at": _utcnow(),
                "lease_owner": lease_owner,
                "summary_json": _json.dumps(observation_summary, ensure_ascii=False),
            },
            "evidence_entry": evidence,
        }

    # ----------------------------------------------------------------
    # Helpers
    # ----------------------------------------------------------------

    def _resolve_scan_platform(
        self, repository_uri: str, target_digest: str,
    ) -> str | None:
        """Resolve the ``<os>/<arch>`` platform to scan for a multi-platform image.

        Returns ``None`` when the target is a single-manifest image (no child
        platforms), when Harbor auth is not configured, or on any resolution
        error; in those cases the tool scans with its default platform
        (historic behaviour).  A resolved value pins the exact child platform
        so an index whose children do not match the worker runtime can still be
        scanned (see docs/design/worker-multi-platform-image-scan.md).
        """
        digest_hex = (
            target_digest[7:]
            if target_digest.startswith("sha256:")
            else target_digest
        )
        from .operations.scan_resolver import resolve_scan_platform as _resolve
        return _resolve(
            repository_uri,
            digest_hex,
            harbor_base_url=self._config.harbor_base_url,
            harbor_username=self._config.harbor_username,
            harbor_password=self._config.harbor_password,
            timeout_seconds=self._config.request_timeout_seconds,
            max_response_bytes=self._config.sync_max_response_bytes,
        )

    def _reconcile_artifact_evidence_batches(self) -> None:
        """Best-effort Artifact Evidence Batch coordinator tick.

        Runs only from the Worker main loop (never the HTTP request thread).
        The coordinator persists only stable error codes and fixed messages;
        an unexpected failure never crashes the Worker, but is surfaced as a
        bounded, de-valued diagnostic (exception type + truncated,
        secret-redacted message) so it can be attributed.
        """
        try:
            from .artifact_evidence_batch_coordinator import coordinator_tick
            coordinator_tick(
                self._db_path, self._config, self._config.objects_dir,
            )
        except Exception as exc:
            from .artifact_evidence_batch_coordinator import (
                batch_failure_diagnostic,
            )
            print(
                json.dumps({
                    "event": "batch_coordinator_tick_error",
                    "errorCode": "batch_coordinator_error",
                    "diagnostic": batch_failure_diagnostic(exc, self._config),
                }, ensure_ascii=False),
                file=sys.stderr,
            )

    def _has_claimable_work(self) -> bool:
        """Read-only "a claim_next call would return an Operation" check.

        Mirrors the claim predicate (queued status, this Worker's claimable
        type set, and the management lane's single-running rule) without
        claiming, without writing a Worker run, and without mutating the
        queue.  A queued row this Worker cannot claim is not work.
        """
        from .operations.queue import MANAGEMENT_OPERATION_TYPES

        claimable = self._claimable_operation_types()
        if claimable is not None and not claimable:
            return False
        management = tuple(sorted(MANAGEMENT_OPERATION_TYPES))
        placeholders = ",".join("?" for _ in management)
        type_sql = ""
        type_params: tuple[str, ...] = ()
        if claimable is not None:
            closed = tuple(sorted(claimable))
            type_sql = (
                " AND operation_type IN ("
                + ",".join("?" for _ in closed) + ")"
            )
            type_params = closed
        with open_connection(self._db_path) as conn:
            running_management = conn.execute(
                "SELECT 1 FROM operations WHERE status = 'running' "
                f"AND operation_type IN ({placeholders}) LIMIT 1",
                management,
            ).fetchone()
            if running_management is None:
                row = conn.execute(
                    "SELECT 1 FROM operations WHERE status = 'queued' "
                    f"AND operation_type IN ({placeholders})"
                    f"{type_sql} LIMIT 1",
                    (*management, *type_params),
                ).fetchone()
                if row is not None:
                    return True
            row = conn.execute(
                "SELECT 1 FROM operations WHERE status = 'queued' "
                f"AND operation_type NOT IN ({placeholders})"
                f"{type_sql} LIMIT 1",
                (*management, *type_params),
            ).fetchone()
            return row is not None

    def _has_queued_tasks(self) -> bool:
        """Check if there are queued operations."""
        with open_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) as n FROM operations WHERE status = 'queued'",
            ).fetchone()
            return row["n"] > 0 if row else False

    def _setup_signal_handlers(self) -> None:
        """Register SIGINT/SIGTERM handlers for clean shutdown."""

        def _handler(signum, frame):
            self._running = False
            # Re-raise KeyboardInterrupt so the main loop can catch it.
            raise KeyboardInterrupt()

        signal.signal(signal.SIGINT, _handler)
        signal.signal(signal.SIGTERM, _handler)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


_MAX_STARTUP_CONFIG_BYTES = 134217728


def _load_startup_config(path: str | None) -> tuple[Any, str, dict[str, Any]]:
    """Read the config file exactly once, bounded, and classify it.

    Returns ``(config, raw_config_sha256, raw_document)`` where ``config`` is
    either the legacy :class:`~crl.config.Config` or an immutable
    :class:`~crl.config_v2.ValidatedConfigDocument`, and ``raw_document`` is
    the same parsed JSON object the classification consumed.  Every consumer
    (API, Worker, mounted ``/scope`` console) shares this one read; none
    re-reads or re-validates.  The SHA-256 is over exactly the bytes read and
    is the DSR-2 bootstrap raw-config witness for configuration v2 documents.
    """
    from .config_v2 import (
        ConfigV2Error,
        detect_config_version,
        validate_and_build_config_v2,
    )

    if path is None:
        path = os.environ.get("CRL_CONFIG", "config.json")
    try:
        with open(path, "rb") as fh:
            data = fh.read(_MAX_STARTUP_CONFIG_BYTES + 1)
    except OSError:
        raise ConfigError("config file not found or unreadable") from None
    if len(data) > _MAX_STARTUP_CONFIG_BYTES:
        raise ConfigError("config file exceeds the startup size bound")
    raw_sha = hashlib.sha256(data).hexdigest()
    try:
        text = data.decode("utf-8")
        raw = json.loads(text)
    except (UnicodeDecodeError, ValueError):
        raise ConfigError("config is not valid UTF-8 JSON") from None
    try:
        kind = detect_config_version(raw)
    except ConfigV2Error as exc:
        raise ConfigError(str(exc)) from None
    if kind == "v2":
        try:
            doc = validate_and_build_config_v2(raw)
        except ConfigV2Error as exc:
            raise ConfigError(str(exc)) from None
        return doc, raw_sha, raw
    from .config import Config

    return Config.from_raw_document(path, raw), raw_sha, raw


class _V2WorkerConfig:
    """crl-core v2 Worker runtime facade.

    Exposes exactly the attributes the serial Worker requires for the
    repository-selection inclusion Operation and the Tier 2 completion
    Operations, with no DSR / Phase G runtime surface.  Provider/Worker tool
    and signing features stay disabled here; enabling them requires the
    corresponding server-side selectors and tokens.
    """

    # Runtime load-bearing contract: every attribute the v2 batch/eligibility
    # consumers AND the verify-upstream Worker consumer require from this
    # facade.  Asserted at Worker startup and before the verify-upstream
    # execution path reads the facade.
    CONFIG_FACADE_CONTRACT_ATTRS = (
        BATCH_FAMILY_CONFIG_ATTRS | VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS)

    def __getattr__(self, name: str) -> Any:
        """Fail closed for any attribute the facade does not provide.

        Converting a missing attribute into :class:`ConfigFacadeIncomplete`
        (a stable, attributable ``AttributeError``) removes the raw
        ``AttributeError`` crash path for direct and indirect consumers alike.
        Only reached when normal attribute lookup fails, so provided
        attributes, ``hasattr`` and ``getattr(..., default)`` are unaffected.
        """
        raise ConfigFacadeIncomplete(name)

    def __init__(
        self,
        doc: Any,
        *,
        data_dir: str,
        admin_token: str,
        raw_config_sha256: str,
        raw_document: dict[str, Any] | None = None,
    ):
        from .operations.queue import (
            SELECTION_OPERATION_TYPES,
        )

        from .config_v2 import disabled_operations_v2

        self._doc = doc
        self.data_dir = data_dir
        self.db_path = os.path.join(data_dir, "crl.db")
        self.objects_dir = os.path.join(data_dir, "objects")
        self.worker_lock_path = os.path.join(data_dir, "worker.lock")
        self.ops_enabled = True

        # I12: the selection sub-Operation is executable only when the fixed
        # environment gate is exactly "1".  When it is not, the Worker must not
        # hold or provide the scope/raw document at all.
        selection_enabled = (
            os.environ.get("CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED") == "1"
        )
        self.ops_selection_enabled = selection_enabled

        ops = getattr(doc, "operations", None) or disabled_operations_v2()

        # Tier 2 completion + selection are claimable; operations that require a
        # Worker-only secret are enabled only when that secret is present, so a
        # missing secret can never make the Worker fail to start (it fails
        # closed per-operation instead).  Secret availability shrinks the
        # effective execution surface (I3).
        self.verifier_token = os.environ.get("CRL_VERIFIER_TOKEN")
        self.signer_token = os.environ.get("CRL_SIGNER_TOKEN")
        self.trivy_server_token = os.environ.get("TRIVY_SERVER_TOKEN")
        from .config_v2 import V2_TRIVY_BACKED_OPERATION_TYPES
        self._v2_trivy_backed_operation_types = V2_TRIVY_BACKED_OPERATION_TYPES
        allowed: set[str] = set()
        if selection_enabled:
            allowed |= set(SELECTION_OPERATION_TYPES)
        for op_type in ops.allowed_operation_types:
            if self.ops_operation_secret_available(op_type):
                allowed.add(op_type)
        self.ops_allowed_operation_types = sorted(allowed)
        self.ops_worker_id = "crl-core-worker-v1"
        self.ops_lease_seconds = 300
        self.ops_heartbeat_interval_seconds = 30
        self.ops_stale_running_after_seconds = 600
        self.ops_max_events_per_operation = 100
        self.ops_max_result_json_bytes = 65536
        self.ops_max_event_message_bytes = 2048
        self.ops_gitea_dispatch_enabled = False
        self.ops_allow_tool_operations = ops.allow_tool_operations
        self.ops_signing_enabled = ops.signing.enabled
        self.ops_artifact_evidence_batches_enabled = (
            ops.artifact_evidence_batches.enabled
        )
        self.ops_artifact_evidence_batches_max_active_child_operations = (
            ops.artifact_evidence_batches.max_active_child_operations
        )
        self.gitea_dispatch_token = None
        self.trusted_vendors: list = []
        self.raw_config_sha256 = raw_config_sha256
        self.admin_token = admin_token

        # Execution settings come only from the validated document (non-secret
        # endpoints and bounds); secrets come only from the fixed environment
        # selectors above.
        self.trivy_server_url = ops.tool.trivy_server_url
        self.ops_tool_timeout_seconds = ops.tool.timeout_seconds
        self.ops_tool_output_max_bytes = ops.tool.output_max_bytes
        self.verifier_url = ops.verifier.verifier_url
        self.evidence_verifier_timeout_seconds = ops.verifier.timeout_seconds
        self.expected_precise_policy_digest = (
            ops.verifier.expected_precise_policy_digest)
        self.expected_signer_id = ops.verifier.expected_signer_id
        self.expected_public_key_sha256 = (
            ops.verifier.expected_public_key_sha256)
        self.expected_trust_anchor_digest = (
            ops.verifier.expected_trust_anchor_digest)
        self.signer_url = ops.signing.signer_url
        self.ops_signing_signer_id = ops.signing.signer_id
        self.ops_signing_timeout_seconds = ops.signing.timeout_seconds
        self.ops_signing_max_request_bytes = ops.signing.max_request_bytes
        self.ops_signing_max_response_bytes = ops.signing.max_response_bytes
        self.ops_signing_require_verified_before_signing = (
            ops.signing.require_verified_before_signing
        )
        self.request_timeout_seconds = doc.limits.request_timeout_seconds
        self.sync_max_response_bytes = doc.limits.max_response_bytes
        # The bounded manifest size for a verify-upstream fetch is the
        # server-fixed ``limits.max_response_bytes`` (v2 config only — an HTTP
        # client can never set it).
        self.evidence_max_manifest_bytes = doc.limits.max_response_bytes
        # v2 has no Harbor management surface; the batch scan-platform resolver
        # and child-operation ops_config fail closed with these unset rather
        # than reading a v1 provider.
        self.harbor_base_url = None
        self.harbor_username = None
        self.harbor_password = None
        self.harbor_origin = None
        self.evidence_oci_repositories: list = []
        self.sync_applications: list = []
        self.trusted_upstreams: list = list(ops.trusted_upstreams)
        # U3: v2 derives the user-declared path gate from the presence of a
        # configured registry-level upstream (no separate writable switch).
        self.user_declared_upstreams_enabled = bool(self.trusted_upstreams)

        # The validated v2 document the repository-selection handler
        # re-validates its synthesized target set against.  Only held when the
        # selection gate is open (I12).
        self.scope_document = doc if selection_enabled else None
        # v0.1 Slice 1: the exact raw config read at startup, used to
        # synthesize + re-validate the repository-selection target document.
        # Selector names only — never a secret value.  Not held when the
        # selection gate is closed (I12).
        self.raw_document = (
            raw_document
            if selection_enabled and isinstance(raw_document, dict)
            else {}
        )

    def ops_operation_secret_available(self, operation_type: str) -> bool:
        """Whether the fixed Worker secret selector for *operation_type* is set.

        Secret-gated types are removed from ``ops_allowed_operation_types``
        when their selector is absent, so the unified preflight blocks them
        with a stable code while the Worker still starts (I3).  The Trivy
        token is one of the three fixed selectors and must gate the
        Trivy-backed scan types exactly like the verifier/signer tokens gate
        theirs.
        """
        if operation_type == "verify-artifact":
            return bool(self.verifier_token)
        if operation_type == "verify-evidence":
            return bool(self.verifier_token)
        if operation_type == "attest-crl-observation":
            return bool(self.verifier_token and self.signer_token)
        if operation_type in self._v2_trivy_backed_operation_types:
            return bool(self.trivy_server_token)
        return True

    def ops_registry_access_for_repository(
        self, repository_uri: str,
    ) -> dict[str, Any] | None:
        """Resolve v2 generic-OCI registry access for one Repository URI.

        The registry origin and credential selector come only from the
        validated v2 document's generic OCI adapter — never a legacy v1
        Harbor field.  Returns a dict, or ``None`` when the URI does not map
        to exactly one configured generic OCI adapter, or a required
        credential selector is unavailable (fail closed).
        """
        authority = _oci_repository_authority(repository_uri)
        if authority is None:
            return None
        matches = [
            adapter for adapter in self._doc.adapters
            if adapter.kind == "oci" and adapter.registry_origin is not None
            and _origin_authority(adapter.registry_origin) == authority
        ]
        if len(matches) != 1:
            return None
        adapter = matches[0]
        credential = adapter.registry_credential
        auth_type = "none"
        username: str | None = None
        password: str | None = None
        bearer: str | None = None
        if credential is None:
            return None
        if credential.type == "basic_env":
            username = os.environ.get(credential.username_env or "")
            password = os.environ.get(credential.password_env or "")
            if not username or not password:
                return None
            auth_type = "basic"
        elif credential.type == "bearer_env":
            token = os.environ.get(credential.token_env or "")
            if not token:
                return None
            bearer = token
            auth_type = "bearer_static_env"
        elif credential.type != "none":
            return None
        return {
            "registry_origin": adapter.registry_origin,
            "allow_http": bool(adapter.allow_http),
            "auth_type": auth_type,
            "username": username,
            "password": password,
            "bearer": bearer,
        }

    def ops_observation_config_digest(self) -> str:
        """SHA-256 over the non-secret v2 settings shaping an Observation.

        Mirrors the v1 digest contract: the fixed Trivy endpoint, the tool
        bounds and the generic OCI registry template projection (origin,
        allow_http, credential type — never a selector name or value).  The
        digest expresses scanner configuration, not an authorization snapshot.
        """
        import hashlib
        import json as _json

        registries = sorted(
            [
                adapter.implementation,
                adapter.registry_origin or "",
                bool(adapter.allow_http),
                (adapter.registry_credential.type
                 if adapter.registry_credential is not None else "none"),
            ]
            for adapter in self._doc.adapters if adapter.kind == "oci"
        )
        payload = {
            "config_version": 2,
            "trivy_server_url": self.trivy_server_url,
            "tool_timeout_seconds": self.ops_tool_timeout_seconds,
            "tool_output_max_bytes": self.ops_tool_output_max_bytes,
            "oci_registries": registries,
        }
        raw = _json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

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
                    "verify-artifact",
                )
            )
        )

    def trusted_upstream_by_id(self, policy_id: str) -> dict[str, Any] | None:
        """Resolve a trusted upstream selector id to its normalized entry.

        Unknown ids return ``None``; the verify-upstream handler treats that as
        a configuration error (``upstream_not_configured``), never as
        "verify against anything".
        """
        for entry in self.trusted_upstreams:
            if entry["id"] == policy_id:
                return entry
        return None

    def trusted_upstream_base_url(self, entry: dict[str, Any]) -> str:
        """Build the server-fixed base URL for a trusted upstream registry."""
        scheme = "http" if entry.get("allow_http") else "https"
        return f"{scheme}://{entry['registry']}"

    def local_registry_origin_for_repository(
        self, repository_uri: str,
    ) -> str | None:
        """Return the local generic-OCI adapter origin for a Repository URI.

        U1 resolver: local OCI adapter predicate is ``kind == "oci"`` and
        ``registry_origin is not None`` (Harbor excluded); the Artifact's
        canonical URI authority must match exactly one distinct configured
        origin, else ``None`` (unavailable/ambiguous; no cross-source
        fallback).
        """
        from .upstream_config import resolve_local_registry_origin
        return resolve_local_registry_origin(self._doc.adapters, repository_uri)

    def trusted_upstream_options_for_repository(
        self, repository_uri: str,
    ) -> list:
        """Return every configured registry-level upstream option (v2).

        v2 has no per-repository narrowing face: any declared trusted registry
        is selectable for every in-scope Artifact (U4/U5).  The entries are
        full normalized dicts; the eligibility layer shapes the bounded,
        non-secret selector options.
        """
        return list(self.trusted_upstreams)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="CRL Operation Worker — Slice 6"
    )
    parser.add_argument(
        "--config", default=None,
        help="Path to config JSON file",
    )
    parser.add_argument(
        "--run-once", action="store_true",
        help="Claim and execute one operation, then exit",
    )
    parser.add_argument(
        "--loop", action="store_true",
        help="Continuously claim and execute operations",
    )
    parser.add_argument(
        "--recover-stale", action="store_true",
        help="Only recover stale operations, then exit",
    )
    parser.add_argument(
        "--operation-id", default=None,
        help="Claim only this specific operation ID",
    )
    args = parser.parse_args()

    # Load config with the shared single-read auto-classification seam.
    try:
        loaded, raw_sha, raw_document = _load_startup_config(args.config)
    except ConfigError as exc:
        print(json.dumps({"error": "config_error",
                          "message": str(exc)}), file=sys.stderr)
        sys.exit(2)

    from .config_v2 import ValidatedConfigDocument

    if isinstance(loaded, ValidatedConfigDocument):
        for warning in getattr(loaded, "config_warnings", ()):
            print(json.dumps({"warning": warning}), file=sys.stderr)
        selection_enabled = os.environ.get(
            "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED") == "1"
        admin_token = os.environ.get("CRL_ADMIN_TOKEN", "")
        # Management Operations are always claimable in a valid v2 document,
        # including an empty/default ``operations`` block; the selection gate
        # additionally requires the Admin Token.  Tier 2 types remain
        # unclaimable unless their block explicitly allows them.
        if selection_enabled and not admin_token:
            print(json.dumps({"error": "config_error",
                              "message": "CRL_ADMIN_TOKEN is required for "
                                         "repository scope operations"}),
                  file=sys.stderr)
            sys.exit(2)
        data_dir = os.environ.get("CRL_DATA_DIR", None) \
            or loaded.runtime.data_dir
        config = _V2WorkerConfig(
            loaded, data_dir=data_dir, admin_token=admin_token,
            raw_config_sha256=raw_sha,
            raw_document=raw_document,
        )
    else:
        config = loaded

    # Apply migrations.
    db_conn = connect(config.db_path)
    try:
        applied = migrate(db_conn)
    except Exception as exc:
        db_conn.close()
        print(json.dumps({"error": "migration_error",
                          "message": str(exc)}), file=sys.stderr)
        sys.exit(4)
    finally:
        db_conn.close()

    # Acquire file lock.
    lock_fd = _acquire_file_lock(config.worker_lock_path)
    if lock_fd is None:
        print(json.dumps({"error": "worker_lock_held",
                          "message": "another worker is already running"}),
              file=sys.stderr)
        sys.exit(3)

    exit_code = 0

    # Worker construction raises ConfigError when a required token is
    # missing; it must live inside the try so the lock is always released.
    try:
        worker = Worker(config)
        if args.recover_stale:
            exit_code = worker.recover_stale()
        elif args.run_once:
            exit_code = worker.run_once(operation_id=args.operation_id)
        elif args.loop:
            try:
                exit_code = worker.run_loop()
            except KeyboardInterrupt:
                exit_code = 0
        else:
            # Default: run once.
            exit_code = worker.run_once(operation_id=args.operation_id)
    finally:
        _release_file_lock(config.worker_lock_path, lock_fd)

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
