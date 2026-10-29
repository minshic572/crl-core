"""In-memory operator candidate session — P2-I (R2 §4, §6.5).

Exactly one global, process-local candidate store (single-admin tool).
No file, SQLite, Trust Scope, or hot-reload write exists in this module:
``clear()`` (idle TTL expiry, explicit clear, or process exit dropping the
object) zeroes everything.  Post-exit non-recoverability holds by handle
loss — there is no disk artifact to inspect.

``RepositoryCandidate`` carries exactly the R2 §4.1 fields.  Tag *options*
(available tags enumerated per repository) live beside the candidates in
the session store — never inside the candidate identity and never in
validator/assembly input.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .shared import utcnow

# Candidate sources (R2 §4.1).  A merged identity joins distinct sources
# with "+" in sorted order (e.g. "harbor-inventory+manual").
SOURCE_HARBOR_INVENTORY = "harbor-inventory"
SOURCE_MANUAL_SINGLE = "manual-single"
SOURCE_MANUAL_BATCH = "manual-batch"
SOURCE_MANUAL_FILE = "manual-file"
SOURCE_OCI_CATALOG = "oci-catalog"
KNOWN_SOURCES = frozenset({
    SOURCE_HARBOR_INVENTORY,
    SOURCE_MANUAL_SINGLE,
    SOURCE_MANUAL_BATCH,
    SOURCE_MANUAL_FILE,
    SOURCE_OCI_CATALOG,
})

COMPLETENESS_AUTHORITATIVE = "authoritative"
COMPLETENESS_PARTIAL = "partial"

# Session bounds (frozen, task numeric_bounds).
SESSION_IDLE_TTL_SECONDS = 1800
SELECTION_ENTRIES_MAX = 5000


def new_csrf_token() -> str:
    """One process-lifetime CSRF token (memory only, never logged)."""
    return secrets.token_hex(32)


def _require_source(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("candidate source must be a non-empty string")
    parts = value.split("+")
    if not parts or any(p not in KNOWN_SOURCES for p in parts):
        raise ValueError(
            "candidate source must join known sources with '+'")
    if tuple(parts) != tuple(sorted(set(parts))):
        raise ValueError("candidate source must be sorted and deduplicated")
    return value


@dataclass(slots=True, frozen=True)
class RepositoryCandidate:
    """One unified scope candidate (R2 §4.1, frozen fields).

    ``display`` is the optional bounded display extension
    (e.g. Harbor project grouping): sorted ``(name, value)`` pairs that
    rendering may show but validator/assembly must never read.
    ``selected_tags``/``selected_digests`` are administrator-checked exact
    inputs (sorted, deduplicated).  ``resolved_at`` is set only by digest
    resolution actions.
    """

    registry_origin: str
    repository: str
    source: str
    observed_at: str
    completeness: str
    display: tuple[tuple[str, str], ...] = ()
    error: str | None = None
    selected_tags: tuple[str, ...] = ()
    selected_digests: tuple[str, ...] = ()
    selected: bool = False
    resolved_at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.registry_origin, str) \
                or not self.registry_origin:
            raise ValueError("candidate registry_origin must be non-empty")
        if not isinstance(self.repository, str) or not self.repository:
            raise ValueError("candidate repository must be non-empty")
        object.__setattr__(self, "source", _require_source(self.source))
        if self.completeness not in (
                COMPLETENESS_AUTHORITATIVE, COMPLETENESS_PARTIAL):
            raise ValueError(
                "candidate completeness must be authoritative or partial")
        if self.error is not None and not isinstance(self.error, str):
            raise ValueError("candidate error must be a string or None")
        for name, field_value in (
            ("selected_tags", self.selected_tags),
            ("selected_digests", self.selected_digests),
        ):
            if not isinstance(field_value, tuple) or any(
                    not isinstance(v, str) for v in field_value):
                raise ValueError(f"candidate {name} must be a string tuple")
            if tuple(field_value) != tuple(sorted(set(field_value))):
                raise ValueError(f"candidate {name} must be sorted/deduped")

    @property
    def identity(self) -> tuple[str, str]:
        return (self.registry_origin, self.repository)


def merge_candidates(
    current: RepositoryCandidate, incoming: RepositoryCandidate,
) -> RepositoryCandidate:
    """Merge two rows of one identity (R2 §4.2, no silent overwrite).

    Sources union in sorted order; selections union (administrator choices
    are never dropped by a refresh); completeness prefers the newest
    authoritative row, else the newest partial row; timestamps take the
    newest observation (resolved_at the newest non-None).
    """
    if current.identity != incoming.identity:
        raise ValueError("merge_candidates requires one identity")
    sources = "+".join(sorted(set(
        current.source.split("+") + incoming.source.split("+"))))
    if incoming.observed_at >= current.observed_at:
        newer, older = incoming, current
    else:
        newer, older = current, incoming
    if newer.completeness == COMPLETENESS_AUTHORITATIVE:
        completeness = COMPLETENESS_AUTHORITATIVE
        error = newer.error
    elif older.completeness == COMPLETENESS_AUTHORITATIVE \
            and newer.error is None:
        completeness = COMPLETENESS_AUTHORITATIVE
        error = older.error
    else:
        completeness = COMPLETENESS_PARTIAL
        error = newer.error or older.error
    resolved = newer.resolved_at or older.resolved_at
    display = tuple(sorted(set(current.display) | set(incoming.display)))
    return RepositoryCandidate(
        registry_origin=current.registry_origin,
        repository=current.repository,
        source=sources,
        observed_at=newer.observed_at,
        completeness=completeness,
        display=display,
        error=error,
        selected_tags=tuple(sorted(
            set(current.selected_tags) | set(incoming.selected_tags))),
        selected_digests=tuple(sorted(
            set(current.selected_digests) | set(incoming.selected_digests))),
        selected=current.selected or incoming.selected,
        resolved_at=resolved,
    )


class OperatorSession:
    """The single global in-memory candidate store (R2 §4.3, §5.4, §6.5).

    Holds the chosen adapter/application context, candidates keyed by
    ``(registry_origin, repository)``, per-repository tag options
    ``(tags, options_complete)``, the last resolution memory for redrift
    lines, the confirmation snapshot marker, the CSRF token, the mutation
    version, used idempotency tokens, and TTL timestamps.  Everything is
    process memory; :meth:`clear` zeroes it all.
    """

    def __init__(
        self,
        *,
        csrf_token: str,
        idle_ttl_seconds: int = SESSION_IDLE_TTL_SECONDS,
        time_fn: Any = None,
    ) -> None:
        if not isinstance(csrf_token, str) or len(csrf_token) < 32:
            raise ValueError("operator session requires a strong CSRF token")
        self._csrf_token = csrf_token
        self._ttl = idle_ttl_seconds
        self._clock = time_fn or time.monotonic
        now = self._clock()
        self._created_monotonic = now
        self._last_active_monotonic = now
        self.adapter_id: str | None = None
        # v0.1 scope-grouped-selection: the session context is the adapter
        # alone.  Each prefix group carries its own application input
        # (``group_applications``, default "" -> the literal ``default``) and
        # every selected row carries its explicit binding
        # (``row_applications``), so the confirmed request binds each row
        # explicitly and never a prefix.
        self.group_applications: dict[str, str] = {}
        self.group_display_names: dict[str, str] = {}
        self.row_applications: dict[tuple[str, str], str] = {}
        self.row_display_names: dict[tuple[str, str], str] = {}
        self.candidates: dict[tuple[str, str], RepositoryCandidate] = {}
        self.tag_options: dict[tuple[str, str], tuple[tuple[str, ...], bool]] = {}
        self.resolution_memory: dict[tuple[str, str, str], str] = {}
        self.version = 0
        self.confirmed = False
        self.confirmed_version: int | None = None
        self.used_idempotency_tokens: set[str] = set()
        self.withdrawn_log: list[tuple[tuple[str, str], str]] = []
        # Inventory display state (M2): per-project inline error codes and
        # value-free notice lines.  Display only — never identity, never
        # validator/assembly input.
        self.project_errors: dict[str, str] = {}
        self.inventory_notices: tuple[str, ...] = ()
        # Project grouping for enumerated-but-unselected option rows.
        self.option_projects: dict[tuple[str, str], str] = {}
        # Resolution display state (M3): per-row resolve error codes,
        # redrift/newly-resolved report lines keyed by (origin, repo, tag),
        # and the last resolution UTC timestamp.  Display only.
        self.resolve_errors: dict[tuple[str, str], str] = {}
        self.resolution_lines: dict[tuple[str, str, str], str] = {}
        self.last_resolution_at: str | None = None
        self.last_notice: str | None = None
        # v0.1 Slice 1: the last enqueued sync-repository-selection Operation
        # id (display state only; the Operation row is authoritative).
        self.last_operation_id: str | None = None

    @property
    def csrf_token(self) -> str:
        return self._csrf_token

    # -- lifetime ---------------------------------------------------------

    def alive(self) -> bool:
        """True when the session has not exceeded its idle TTL (read-only)."""
        return self._clock() - self._last_active_monotonic <= self._ttl

    def clear(self) -> None:
        """Zero every in-memory candidate fact (explicit clear/expiry)."""
        self.adapter_id = None
        self.group_applications = {}
        self.group_display_names = {}
        self.row_applications = {}
        self.row_display_names = {}
        self.candidates = {}
        self.tag_options = {}
        self.resolution_memory = {}
        self.version = 0
        self.confirmed = False
        self.confirmed_version = None
        self.used_idempotency_tokens = set()
        self.withdrawn_log = []
        self.project_errors = {}
        self.inventory_notices = ()
        self.option_projects = {}
        self.resolve_errors = {}
        self.resolution_lines = {}
        self.last_resolution_at = None
        self.last_notice = None
        self.last_operation_id = None
        now = self._clock()
        self._last_active_monotonic = now

    # -- mutation (each bumps the version and drops confirmation) ----------

    def _mutated(self) -> None:
        self.version += 1
        self.confirmed = False
        self.confirmed_version = None
        self._last_active_monotonic = self._clock()

    def set_context(
        self, adapter_id: str | None, application: str | None = None,
    ) -> bool:
        """Set the chosen adapter; True when the adapter changed.

        The session context is the adapter alone (v0.1 scope-grouped-selection
        removed the single application choice).  ``application`` is accepted for
        call-site compatibility and ignored.  A context change clears
        candidates, options, group/row application bindings and resolution
        memory (a different scope universe), bumping the version.
        """
        del application
        if adapter_id == self.adapter_id:
            return False
        self.adapter_id = adapter_id
        self.group_applications = {}
        self.group_display_names = {}
        self.row_applications = {}
        self.row_display_names = {}
        self.candidates = {}
        self.tag_options = {}
        self.resolution_memory = {}
        self.withdrawn_log = []
        self.project_errors = {}
        self.inventory_notices = ()
        self.option_projects = {}
        self.resolve_errors = {}
        self.resolution_lines = {}
        self.last_resolution_at = None
        self._mutated()
        return True

    def upsert_candidate(self, candidate: RepositoryCandidate) -> None:
        key = candidate.identity
        existing = self.candidates.get(key)
        self.candidates[key] = (
            merge_candidates(existing, candidate)
            if existing is not None else candidate
        )
        if len(self.candidates) > SELECTION_ENTRIES_MAX:
            del self.candidates[key]
            raise ValueError("operator selection entries exceeded maximum")
        self._mutated()

    def set_tag_options(
        self, key: tuple[str, str], tags: tuple[str, ...],
        complete: bool, *, project: str = "",
    ) -> None:
        self.tag_options[key] = (tuple(tags), bool(complete))
        if project:
            self.option_projects[key] = project
        else:
            self.option_projects.pop(key, None)
        self._mutated()

    def set_inventory_display(
        self, project_errors: dict[str, str], notices: list[str],
    ) -> None:
        """Record per-project inline codes and value-free notice lines."""
        self.project_errors = dict(project_errors)
        self.inventory_notices = tuple(notices)
        self._mutated()

    def set_group_application(self, group: str, application: str) -> None:
        """Record one prefix group's application input ('' -> default).

        A key that is absent means "no explicit input yet" (the page pre-fills
        the node's canonical O2 key); a key that is present records the
        administrator's explicit value, including an explicit empty string.  The two states
        must never collapse: a first explicit clear stores ``''`` so the page
        keeps the blank (default) choice instead of reverting to the
        suggestion.
        """
        if group in self.group_applications \
                and self.group_applications[group] == application:
            return
        self.group_applications[group] = application
        self._mutated()

    def set_group_display_name(self, group: str, display_name: str) -> None:
        """Record one prefix group's optional nickname ('' -> not provided)."""
        if group in self.group_display_names \
                and self.group_display_names[group] == display_name:
            return
        self.group_display_names[group] = display_name
        self._mutated()

    def bind_row_application(
        self, key: tuple[str, str], application: str,
        display_name: str | None = None,
    ) -> None:
        """Bind one explicitly selected row to its group's application slug."""
        current_name = self.row_display_names.get(key, "")
        incoming_name = display_name or ""
        if self.row_applications.get(key) == application \
                and current_name == incoming_name:
            return
        self.row_applications[key] = application
        if incoming_name:
            self.row_display_names[key] = incoming_name
        else:
            self.row_display_names.pop(key, None)
        self._mutated()

    def remember_resolution(
        self, key: tuple[str, str, str], digest: str,
    ) -> str | None:
        """Record a fresh tag resolution; return the previous digest (if any)."""
        previous = self.resolution_memory.get(key)
        self.resolution_memory[key] = digest
        self._mutated()
        return previous

    def apply_resolution(
        self, key: tuple[str, str], *, error: str | None,
        lines: dict[tuple[str, str, str], str],
        resolved_at: str | None,
    ) -> None:
        """Record one row's resolve outcome (display state only)."""
        if error is None:
            self.resolve_errors.pop(key, None)
        else:
            self.resolve_errors[key] = error
        self.resolution_lines.update(lines)
        if resolved_at is not None:
            self.last_resolution_at = resolved_at
        self._mutated()

    def withdraw_candidate(self, key: tuple[str, str]) -> bool:
        """Drop one candidate from the selection (reported, display-only)."""
        if key not in self.candidates:
            return False
        del self.candidates[key]
        self.tag_options.pop(key, None)
        self.row_applications.pop(key, None)
        self.row_display_names.pop(key, None)
        self.withdrawn_log.append((key, utcnow()))
        self._mutated()
        return True

    def confirm(self) -> None:
        self.confirmed = True
        self.confirmed_version = self.version
        self._last_active_monotonic = self._clock()

    def use_idempotency_token(self, token: str) -> bool:
        """True on first use; False when the token was already consumed."""
        if token in self.used_idempotency_tokens:
            return False
        self.used_idempotency_tokens.add(token)
        return True

    def release_idempotency_token(self, token: str) -> None:
        """Release a claimed token after a failed walk (retry allowed).

        Presentation guard only: drops *token* from the consumed set so a
        subsequent submission with the same value is treated as first use.
        Releasing an unknown token is a no-op; candidate state is untouched.
        """
        self.used_idempotency_tokens.discard(token)

    # -- introspection ------------------------------------------------------

    def digest(self) -> str:
        """Deterministic digest of the full session state (test proofs)."""
        payload = self.snapshot()
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def snapshot(self) -> dict[str, Any]:
        """Complete mutable-state snapshot used by GET zero-mutation proofs."""
        return {
            "adapter_id": self.adapter_id,
            "candidates": [
                {
                    "registry_origin": c.registry_origin,
                    "repository": c.repository,
                    "source": c.source,
                    "observed_at": c.observed_at,
                    "completeness": c.completeness,
                    "display": [list(p) for p in c.display],
                    "error": c.error,
                    "selected_tags": list(c.selected_tags),
                    "selected_digests": list(c.selected_digests),
                    "selected": c.selected,
                    "resolved_at": c.resolved_at,
                }
                for _, c in sorted(self.candidates.items())
            ],
            "tag_options": [
                {"key": list(k), "tags": list(v[0]), "complete": v[1]}
                for k, v in sorted(self.tag_options.items())
            ],
            "resolution_memory": [
                {"key": list(k), "digest": v}
                for k, v in sorted(self.resolution_memory.items())
            ],
            "version": self.version,
            "confirmed": self.confirmed,
            "confirmed_version": self.confirmed_version,
            "idempotency_tokens": sorted(self.used_idempotency_tokens),
            "group_applications": sorted(self.group_applications.items()),
            "group_display_names": sorted(self.group_display_names.items()),
            "row_applications": sorted(
                (list(k), v) for k, v in self.row_applications.items()),
            "row_display_names": sorted(
                (list(k), v) for k, v in self.row_display_names.items()),
            "project_errors": sorted(self.project_errors.items()),
            "option_projects": sorted(self.option_projects.items()),
            "resolve_errors": sorted(self.resolve_errors.items()),
            "resolution_lines": sorted(
                (list(k), v) for k, v in self.resolution_lines.items()),
            "last_resolution_at": self.last_resolution_at,
            "inventory_notices": list(self.inventory_notices),
            "last_notice": self.last_notice,
            "last_operation_id": self.last_operation_id,
            "created_monotonic": self._created_monotonic,
            "last_active_monotonic": self._last_active_monotonic,
            "ttl": self._ttl,
            "withdrawn": [
                {"key": list(k), "at": at}
                for k, at in sorted(self.withdrawn_log)
            ],
        }


def utc_observed_at() -> str:
    """UTC observation timestamp for new candidate rows (not trust)."""
    return utcnow()
