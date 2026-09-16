"""Scope-backed Evidence Target Source — P1-D (design §3.7.2/§3.7.4).

The Tier 1 production target source for OCI Artifacts.  Every authorized
subject is derived from the **single authorization authority**
``scope_repositories`` (W3): membership of the Artifact's canonical Repository
URI is the only predicate.  Harbor project management, inventory, Provider
grouping, project prefixes and frozen configuration targets are not
authorization conditions.

This is a Harbor-flavoured binding: it uses the server-fixed
``evidence.harbor_registry`` template to synthesize the registry origin of the
authorized subjects, but the **authorization membership** always comes from
``scope_repositories``.

Invariants preserved:

- enumeration is deterministically ordered, deduplicated and bounded (overflow
  fails the whole batch closed);
- resolution is exact canonical identity matching;
- ``revalidate`` / ``revalidate_in_transaction`` re-read the authoritative
  membership and the current Artifact identity on the supplied connection and
  return a stable fail-closed code on any revoke or drift.
"""

from __future__ import annotations

import hashlib
import sqlite3
from typing import TYPE_CHECKING, Any

from .adapters.assembly import OCI_ADAPTER_ID
from .adapters.contracts import (
    AdapterContractError,
    AuthorizedArtifactSubject,
)
from .artifact_runtime import ArtifactRuntimeError, revalidate_artifact_runtime
from .database import open_connection
from .project_scope import repository_is_in_scope
from .shared import parse_canonical_oci_repository_uri

if TYPE_CHECKING:  # pragma: no cover - type hints only
    from .config import Config

# Aggregate cap for the authoritative-scope evidence target enumeration.
# Overflow must fail closed (whole batch), never silently pick the first N.
_MAX_EVIDENCE_TARGETS = 5000
_ERR_EVIDENCE_TARGET_LIMIT = "evidence_target_limit_exceeded"


def _is_full_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return value.lower() == value


def _repository_path(repository_uri: str) -> str:
    rest = repository_uri[len("oci://"):]
    _authority, _slash, path = rest.partition("/")
    return path


def _scope_fingerprint(
    *,
    registry_origin: str,
    repository_uri: str,
    digest_hex: str,
    adapter_id: str,
) -> str:
    """Bounded SHA-256 of the current authoritative scope facts.

    Recomputed by ``revalidate`` from the CURRENT database state; a membership
    change or an identity drift flips the fingerprint and fails revalidation
    closed.  It is NOT a bearer capability.
    """
    facts = "|".join((
        f"origin={registry_origin}",
        f"repo={repository_uri}",
        f"digest={digest_hex}",
        f"adapter={adapter_id}",
    ))
    return hashlib.sha256(facts.encode("utf-8")).hexdigest()


class ManagedHarborEvidenceTargetSource:
    """EvidenceTargetSource over the authoritative ``scope_repositories``."""

    def __init__(
        self,
        *,
        db_path: str,
        config: "Config",
        max_targets: int = _MAX_EVIDENCE_TARGETS,
    ):
        self._db_path = db_path
        self._config = config
        self._max_targets = max_targets
        self._adapter_id = OCI_ADAPTER_ID

    # -- internal subject builder --------------------------------------------

    def _build_subject(
        self,
        conn: sqlite3.Connection,
        row: Any,
    ) -> AuthorizedArtifactSubject | None:
        """Build a valid authorized subject for one artifact row (or None)."""
        artifact_id = row["id"]
        repository_uri = row["repository_uri"]
        digest_hex = row["digest_hex"]

        try:
            canonical = parse_canonical_oci_repository_uri(repository_uri)
        except ValueError:
            return None
        if canonical != repository_uri:
            return None
        if not _is_full_sha256_hex(digest_hex):
            return None

        # Single authorization predicate: authoritative scope membership.
        if not repository_is_in_scope(conn, repository_uri):
            return None

        template = self._config.evidence_harbor_registry
        if template is None:
            return None
        registry_origin = template["registry_origin"]

        fingerprint = _scope_fingerprint(
            registry_origin=registry_origin,
            repository_uri=repository_uri,
            digest_hex=digest_hex,
            adapter_id=self._adapter_id,
        )
        target_key = (
            f"oci:{registry_origin}/{_repository_path(repository_uri)}"
            f"@sha256:{digest_hex}"
        )
        return AuthorizedArtifactSubject(
            target_key=target_key,
            artifact_id=artifact_id,
            repository_uri=repository_uri,
            digest_algorithm="sha256",
            digest_hex=digest_hex,
            application_id=row["application_id"],
            adapter_id=self._adapter_id,
            scope_fingerprint=fingerprint,
        )

    # -- EvidenceTargetSource contract ---------------------------------------

    def enumerate_authorized(
        self, limit: int | None = None,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        """All artifacts in the authoritative scope, stably ordered,
        deduplicated and bounded (overflow fails closed)."""
        limit = self._max_targets if limit is None else limit
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise AdapterContractError("limit must be a non-negative integer")
        with open_connection(self._db_path) as conn:
            rows = conn.execute(
                """
                SELECT a.id, a.repository_uri, a.application_id, a.digest_hex
                FROM artifacts a
                JOIN scope_repositories s
                  ON s.repository_uri = a.repository_uri
                WHERE a.digest_algorithm = 'sha256'
                ORDER BY a.repository_uri COLLATE NOCASE, a.id
                LIMIT ?
                """,
                (limit + 1,),
            ).fetchall()
            if len(rows) > limit:
                raise ValueError(
                    f"{_ERR_EVIDENCE_TARGET_LIMIT}: more than {limit} "
                    "artifacts are currently in the authoritative scope"
                )
            subjects: list[AuthorizedArtifactSubject] = []
            seen: set[tuple[str, str]] = set()
            for row in rows:
                subject = self._build_subject(conn, row)
                if subject is None:
                    continue
                key = (subject.repository_uri, subject.digest_hex)
                if key in seen:
                    continue
                seen.add(key)
                subjects.append(subject)
            return tuple(subjects)

    def resolve_target(
        self,
        target_key: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        """Resolve one authorized subject by exact canonical ``target_key`` or
        ``artifact_id``.  Returns an empty tuple when nothing is authorized."""
        if target_key is not None and artifact_id is not None:
            raise AdapterContractError(
                "resolve_target accepts exactly one of target_key or "
                "artifact_id"
            )
        with open_connection(self._db_path) as conn:
            if artifact_id:
                row = conn.execute(
                    "SELECT id, repository_uri, application_id, digest_hex "
                    "FROM artifacts WHERE id = ? AND digest_algorithm = "
                    "'sha256'",
                    (artifact_id,),
                ).fetchone()
                if not row:
                    return ()
                subject = self._build_subject(conn, row)
                return (subject,) if subject is not None else ()

            if target_key:
                if not target_key.startswith("oci:"):
                    return ()
                rest = target_key[4:]
                if "@sha256:" not in rest:
                    return ()
                repo_part, digest_hex = rest.rsplit("@sha256:", 1)
                repo_part = repo_part.strip()
                digest_hex = digest_hex.strip()
                if not repo_part or not digest_hex:
                    return ()
                try:
                    canonical = parse_canonical_oci_repository_uri(
                        f"oci://{repo_part}")
                except ValueError:
                    return ()
                row = conn.execute(
                    "SELECT id, repository_uri, application_id, digest_hex "
                    "FROM artifacts "
                    "WHERE digest_algorithm = 'sha256' AND repository_uri = ? "
                    "AND digest_hex = ?",
                    (canonical, digest_hex),
                ).fetchone()
                if not row:
                    return ()
                subject = self._build_subject(conn, row)
                return (subject,) if subject is not None else ()

            raise AdapterContractError(
                "resolve_target requires exactly one of target_key or "
                "artifact_id"
            )

    def revalidate(self, subject: AuthorizedArtifactSubject) -> str | None:
        """Re-validate *subject* against the current authoritative scope.
        Returns ``None`` when still authorized, otherwise a stable error code
        (never writes evidence projections)."""
        if not isinstance(subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "revalidate requires an AuthorizedArtifactSubject"
            )
        with open_connection(self._db_path) as conn:
            return self._revalidate_on_conn(conn, subject)

    def revalidate_in_transaction(
        self, conn: sqlite3.Connection, subject: AuthorizedArtifactSubject,
    ) -> str | None:
        """Terminal revalidation on the caller's open ``BEGIN IMMEDIATE``
        write-transaction connection — never opens a new connection and never
        commits/rolls back the caller's transaction."""
        if not isinstance(subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "revalidate_in_transaction requires an "
                "AuthorizedArtifactSubject"
            )
        return self._revalidate_on_conn(conn, subject)

    def _revalidate_on_conn(
        self,
        conn: sqlite3.Connection,
        subject: AuthorizedArtifactSubject,
    ) -> str | None:
        try:
            revalidate_artifact_runtime(
                conn,
                artifact_id=subject.artifact_id,
                claimed_repository_uri=subject.repository_uri,
                claimed_digest_algorithm="sha256",
                claimed_digest_hex=subject.digest_hex,
            )
        except ArtifactRuntimeError as exc:
            return exc.code
        row = conn.execute(
            "SELECT id, repository_uri, application_id, digest_hex "
            "FROM artifacts WHERE id = ? AND digest_algorithm = 'sha256'",
            (subject.artifact_id,),
        ).fetchone()
        if row is None:
            return "target_not_found"
        current = self._build_subject(conn, row)
        if current is None:
            return "target_not_allowed"
        if current != subject:
            return "target_not_allowed"
        return None
