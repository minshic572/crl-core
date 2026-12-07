"""Configured generic OCI evidence target source — P2-C (P2 design §6.5).

Server-side source of authorized artifact subjects and single-source
discovery plans built from validated configuration-v2 ``oci_repository``
targets bound to ``builtin.oci-distribution.v1`` adapters.  Repository paths
and selectors come ONLY from the frozen server configuration; a CLI/API
caller can pass exactly one configured target key or one already-imported,
still-authorized artifact ID — never a bare URL, repository, tag, digest,
header, realm or credential.

Scope fingerprint: every subject's ``scope_fingerprint`` covers the full
validated target facts — Application, exact Registry Origin, repository,
Digest/Tag selector set, Index-child settings, Evidence Sources and policy
bindings — as a deterministic SHA-256 over canonical facts.  Pre-network and
terminal revalidation recompute the same immutable facts from the current
configuration snapshot plus the imported-artifact projection and compare the
complete subject/plan; any selector/Origin/repository/source/policy drift or
revocation fails closed with stable error codes before any write.

This module is contract-adjacent assembly support: it imports only the pure
Adapter contracts and the standard library — no transport, client, database,
Provider implementation or configuration module.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping
from urllib.parse import urlsplit

from .shared import stable_id

from .adapters.capabilities import AdapterContractError, Capability
from .adapters.contracts import (
    AuthorizedArtifactSubject,
    EvidenceDiscoveryPlan,
    EvidenceSourceBinding,
    compute_binding_fingerprint,
    compute_plan_fingerprint,
)
from .adapters.v2_capability_matrix import (
    v2_declares_capability,
)
from .project_scope import repository_is_in_scope

OCI_DISTRIBUTION_IMPLEMENTATION = "builtin.oci-distribution.v1"

# Stable fail-closed codes (value-free).
ERR_TARGET_NOT_AUTHORIZED = "target_not_authorized"
ERR_SCOPE_DRIFT = "configured_scope_drift"
ERR_TARGET_LIMIT_EXCEEDED = "evidence_target_limit_exceeded"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,255}$")
_ORIGIN_MAX = 253
_REPOSITORY_SEGMENTS_MAX = 8

# Aggregate bound on authorized subjects per enumeration call.
MAX_AUTHORIZED_SUBJECTS = 1024

# Hard bound on distinct current tags a follow-repository-tags target may
# authorize in one resolution (C-1 facts_resolution M<=200).  Exceeding the
# bound fails closed — never truncates.
MAX_FOLLOW_REPOSITORY_TAGS = 200


def _require_hex64(value: str, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise AdapterContractError(f"{field} must be 64-char lowercase sha256 hex")
    return value


def _require_origin(value: str) -> str:
    """Exact http(s) origin (no userinfo/path/query/fragment), lowercased."""
    if not isinstance(value, str) or not value or len(value) > _ORIGIN_MAX:
        raise AdapterContractError("registry origin must be a bounded string")
    if any(ord(ch) < 0x20 for ch in value):
        raise AdapterContractError("registry origin contains control characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise AdapterContractError(
            "registry origin has an invalid host/port") from None
    if parsed.scheme not in ("http", "https"):
        raise AdapterContractError("registry origin must be http(s)")
    if parsed.username is not None or parsed.password is not None:
        raise AdapterContractError("registry origin must not contain userinfo")
    if not parsed.hostname:
        raise AdapterContractError("registry origin requires a host")
    if parsed.path not in ("", "/"):
        raise AdapterContractError("registry origin must not contain a path")
    if parsed.query or parsed.fragment:
        raise AdapterContractError(
            "registry origin must not contain query/fragment")
    if port is not None and not (1 <= port <= 65535):
        raise AdapterContractError("registry origin port out of range")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    origin = f"{parsed.scheme.lower()}://{host}"
    if port is not None:
        origin += f":{port}"
    return origin


@dataclass(slots=True, frozen=True)
class GenericOciTargetFacts:
    """Immutable authorization facts of one generic OCI target.

    Constructed only by server-side assembly from an already-validated
    configuration v2 document (see :mod:`crl.adapters.oci_v2_factory` for the
    builder).  Every field participates in :attr:`scope_fingerprint`.
    """

    target_key: str
    application: str
    adapter_id: str
    implementation: str
    registry_origin: str
    repository: str
    digests: tuple[str, ...]          # full "sha256:<64hex>" selectors
    tags: tuple[str, ...]             # fixed allowlist selectors
    include_index_children: bool
    max_index_children: int
    evidence_sources: tuple[tuple[str, str | None], ...]
    verification_policy_digests: tuple[tuple[str, str | None, str], ...]
    follow_repository_tags: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.target_key, str) or not self.target_key \
                or len(self.target_key) > 256:
            raise AdapterContractError("target_key must be a bounded string")
        if not isinstance(self.application, str) or not self.application:
            raise AdapterContractError("application must be a non-empty key")
        try:
            from .application_identity import normalize_application_reference
            normalize_application_reference(self.application)
        except Exception:
            raise AdapterContractError(
                "application must be a valid application key") from None
        if not isinstance(self.adapter_id, str) or not self.adapter_id:
            raise AdapterContractError("adapter_id must be a non-empty string")
        if self.implementation != OCI_DISTRIBUTION_IMPLEMENTATION:
            raise AdapterContractError(
                "generic OCI targets bind builtin.oci-distribution.v1 only"
            )
        object.__setattr__(self, "registry_origin", _require_origin(
            self.registry_origin))
        segments = self.repository.split("/")
        if not (1 <= len(segments) <= _REPOSITORY_SEGMENTS_MAX):
            raise AdapterContractError("repository has invalid segment count")
        for seg in segments:
            if not _SEGMENT_RE.match(seg):
                raise AdapterContractError("repository segment is invalid")
        clean_digests = tuple(sorted(set(self.digests)))
        for digest in clean_digests:
            if not isinstance(digest, str) or not digest.startswith("sha256:") \
                    or not _SHA256_HEX_RE.match(digest[7:]):
                raise AdapterContractError(
                    "digest selector must be full sha256:<64 lowercase hex>")
        clean_tags = tuple(sorted(set(self.tags)))
        for tag in clean_tags:
            if not isinstance(tag, str) or not _TAG_RE.match(tag):
                raise AdapterContractError("tag selector is invalid")
        object.__setattr__(self, "digests", clean_digests)
        object.__setattr__(self, "tags", clean_tags)
        if not isinstance(self.include_index_children, bool):
            raise AdapterContractError("include_index_children must be bool")
        if isinstance(self.max_index_children, bool) \
                or not isinstance(self.max_index_children, int) \
                or not (1 <= self.max_index_children <= 64):
            raise AdapterContractError("max_index_children out of range")
        if not isinstance(self.follow_repository_tags, bool):
            raise AdapterContractError(
                "follow_repository_tags must be bool")
        if self.follow_repository_tags and (clean_digests or clean_tags):
            raise AdapterContractError(
                "follow_repository_tags requires empty tags and digests")
        sources: list[tuple[str, str | None]] = []
        for entry in self.evidence_sources:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise AdapterContractError("evidence source entry malformed")
            adapter, target = entry
            if not isinstance(adapter, str) or not adapter:
                raise AdapterContractError("evidence source adapter invalid")
            if target is not None and (
                    not isinstance(target, str) or not target):
                raise AdapterContractError("evidence source target invalid")
            sources.append((adapter, target))
        policies: list[tuple[str, str | None, str]] = []
        for entry in self.verification_policy_digests:
            if not isinstance(entry, tuple) or len(entry) != 3:
                raise AdapterContractError("policy binding entry malformed")
            adapter, target, digest = entry
            if not isinstance(digest, str) \
                    or not digest.startswith("sha256:") \
                    or not _SHA256_HEX_RE.match(digest[7:]):
                raise AdapterContractError("policy digest must be prefixed sha256")
            policies.append((adapter, target, digest))
        object.__setattr__(
            self, "evidence_sources", tuple(sorted(sources)))
        object.__setattr__(
            self, "verification_policy_digests", tuple(sorted(policies)))
        # A generic OCI target authorizes nothing without at least one
        # selector — UNLESS it is a follow-repository-tags target, whose
        # empty tags/digests are the single legal empty-selector shape: its
        # subjects are resolved later from current same-repository tag
        # bindings.  Follow=false empty targets can never silently enumerate
        # zero facts.
        if not clean_digests and not clean_tags \
                and not self.follow_repository_tags:
            raise AdapterContractError(
                "generic OCI target requires at least one digest or tag "
                "selector")

    @property
    def registry_authority(self) -> str:
        parsed = urlsplit(self.registry_origin)
        authority = parsed.hostname or ""
        if ":" in authority:
            authority = f"[{authority}]"
        if parsed.port is not None:
            authority += f":{parsed.port}"
        return authority

    @property
    def repository_uri(self) -> str:
        return f"oci://{self.registry_authority}/{self.repository}"

    @property
    def scope_fingerprint(self) -> str:
        """Deterministic SHA-256 over the complete immutable target facts.

        ``follow_repository_tags=false`` keeps the exact historical
        ``generic-oci-target-v1`` preimage byte-identical (12 fact segments
        after the version, no follow suffix) so existing exact-selector
        fingerprints never churn.  ``follow_repository_tags=true`` switches
        the version segment to ``generic-oci-target-v2`` over the same 12
        ordered fact segments (with empty digest/tag segments) plus one final
        ``follow-repository-tags=1`` segment — the two branches cannot
        collide by preimage version/suffix.
        """
        parts = [
            "generic-oci-target-v2" if self.follow_repository_tags
            else "generic-oci-target-v1",
            self.target_key,
            self.application,
            self.adapter_id,
            self.implementation,
            self.registry_origin,
            self.repository,
            ";".join(self.digests),
            ";".join(self.tags),
            "1" if self.include_index_children else "0",
            str(self.max_index_children),
            ";".join(f"{a}|{t or ''}" for a, t in self.evidence_sources),
            ";".join(
                f"{a}|{t or ''}|{d}"
                for a, t, d in self.verification_policy_digests
            ),
        ]
        if self.follow_repository_tags:
            parts.append("follow-repository-tags=1")
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    def artifact_target_key(self, digest_hex: str) -> str:
        _require_hex64(digest_hex, "digest_hex")
        return (
            f"oci:{self.registry_origin}/{self.repository}"
            f"@sha256:{digest_hex}"
        )

    def artifact_identity_seed(self, digest_hex: str) -> str:
        """Canonical Artifact identity seed: Repository URI + full digest."""
        _require_hex64(digest_hex, "digest_hex")
        return f"{self.repository_uri}@sha256:{digest_hex}"


# Target-aware projection callback: given a canonical repository URI,
# return ``(artifacts, tag_bindings)`` where ``artifacts`` is the
# already-imported top-level ``(digest_hex, artifact_id)`` pairs and
# ``tag_bindings`` is the CURRENT ``(tag, digest_hex)`` binding rows of that
# repository.  Repository membership alone is authorization input only —
# the source narrows it through each target's configured selector scope.
# The production wiring supplies a read-only SQLite projection; tests
# supply in-memory mappings.  The source never opens a connection itself.
ArtifactProjection = Callable[[str], tuple[Iterable[tuple[str, str]],
                                            Iterable[tuple[str, str]]]]

ERR_AMBIGUOUS_ARTIFACT = "artifact_resolution_ambiguous"


def _empty_projection(repository_uri: str):
    return (), ()


class ConfiguredOciEvidenceTargetSource:
    """Plan/subject source over validated generic-OCI target facts."""

    def __init__(
        self,
        facts_by_target_key: Mapping[str, GenericOciTargetFacts],
        *,
        artifact_projection: ArtifactProjection | None = None,
        scope_membership: Callable[[str], bool] | None = None,
    ):
        facts_by_key = dict(facts_by_target_key)
        if not facts_by_key:
            raise AdapterContractError(
                "at least one configured generic OCI target is required")
        seen_scopes: set[str] = set()
        for key, facts in facts_by_key.items():
            if not isinstance(facts, GenericOciTargetFacts):
                raise AdapterContractError(
                    "facts entries must be GenericOciTargetFacts")
            if key != facts.target_key:
                raise AdapterContractError(
                    "facts mapping keys must equal their target_key")
            if facts.scope_fingerprint in seen_scopes:
                raise AdapterContractError(
                    "two configured targets resolve to one scope fingerprint")
            seen_scopes.add(facts.scope_fingerprint)
        self._facts_by_key: dict[str, GenericOciTargetFacts] = {
            key: facts for key, facts in sorted(facts_by_key.items())
        }
        self._projection: ArtifactProjection = (
            artifact_projection if artifact_projection is not None
            else _empty_projection
        )
        # W3: the frozen configuration only provides binding facts;
        # membership in the authoritative ``scope_repositories`` is required
        # for a target to authorize any subject.  A missing membership
        # predicate is fail-closed (nothing is authorized).
        self._scope_membership = scope_membership

    # -- internal construction ------------------------------------------------

    @staticmethod
    def _enabled_evidence_source(facts: GenericOciTargetFacts) -> bool:
        """Whether *facts* declare the artifact-routed evidence source for
        their OWN OCI adapter in the unique v2 capability matrix.

        A target with no enabled legal Evidence Source produces no
        subject/plan — it never becomes an empty plan (P2-E).
        """
        if (facts.adapter_id, None) not in facts.evidence_sources:
            return False
        try:
            return v2_declares_capability(
                facts.implementation, Capability.EVIDENCE_SOURCE_COLLECT,
            )
        except AdapterContractError:
            return False

    def _authorized_digests(self, facts: GenericOciTargetFacts) -> dict[str, str]:
        """Currently-authorized ``digest_hex -> artifact_id`` map for *facts*.

        Selector-scope narrowing (P2-C-01): a fixed-Digest target authorizes
        ONLY its configured digests; a Tag target authorizes ONLY the
        CURRENT ``artifact_tags`` bindings of its configured Tag allowlist.
        Projected repository artifacts that no current selector selects are
        NEVER authorized — a historical or other-target Artifact cannot
        widen this target's scope.

        A ``follow_repository_tags=true`` target (whose configured tags and
        digests are both empty) authorizes every CURRENT same-repository
        ``artifact_tags`` binding instead of a fixed allowlist — it never
        queries another repository or widens any other fact (C-1
        facts_resolution).
        """
        projected_rows, tag_rows = self._projection(facts.repository_uri)

        projected: dict[str, str] = {}
        for digest_hex, artifact_id in projected_rows:
            digest_hex = _require_hex64(str(digest_hex), "projected digest_hex")
            existing = projected.get(digest_hex)
            if existing is not None and existing != str(artifact_id):
                raise AdapterContractError(
                    "artifact projection contains conflicting identities")
            projected[digest_hex] = str(artifact_id)

        bindings_by_tag: dict[str, set[str]] = {}
        for tag, digest_hex in tag_rows:
            if not isinstance(tag, str) or not tag:
                raise AdapterContractError("projected tag binding is invalid")
            digest_hex = _require_hex64(str(digest_hex), "bound digest_hex")
            bindings_by_tag.setdefault(tag, set()).add(digest_hex)
        for tag, digests in bindings_by_tag.items():
            if len(digests) > 1:
                raise AdapterContractError(
                    "artifact projection contains an ambiguous tag binding")

        if facts.follow_repository_tags:
            # C-1 follow branch: a follow-repository-tags target ignores its
            # (necessarily empty) configured selector lists and authorizes
            # every CURRENT same-repository artifact_tags binding.  Rows are
            # validated above (tag/digest shape plus ambiguous/conflicting
            # fail-closed checks).  Distinct current tags are hard-bounded at
            # M<=200 — exceeding the bound rejects, never truncates.
            if len(bindings_by_tag) > MAX_FOLLOW_REPOSITORY_TAGS:
                raise AdapterContractError(
                    "follow target exceeds 200 current repository tags")
            authorized: dict[str, str] = {}
            for tag in sorted(bindings_by_tag):
                if not _TAG_RE.match(tag):
                    raise AdapterContractError(
                        "projected tag binding is invalid")
                # Exactly one bound digest per tag (ambiguity rejected above);
                # distinct tags may share one digest, which deduplicates below.
                digest_hex = next(iter(sorted(bindings_by_tag[tag])))
                persisted = projected.get(digest_hex)
                if persisted is not None:
                    authorized[digest_hex] = persisted
                    continue
                # A valid current binding whose digest has no projected row
                # yet uses the same stable_id bootstrap seed as the fixed
                # digest-target branch, so the first Tier 0 run can import it
                # without a persistence/query special case.
                canonical = stable_id(
                    "art", f"{facts.repository_uri}:sha256:{digest_hex}")
                authorized[digest_hex] = canonical
            return authorized

        authorized: dict[str, str] = {}
        for digest in facts.digests:
            digest_hex = digest[7:]
            persisted = projected.get(digest_hex)
            if persisted is not None:
                # Exactly-one persisted identity for this digest (a
                # platform-qualified row included): authorize it.  A second
                # distinct identity for the same digest raises above
                # ("artifact projection contains conflicting identities").
                authorized[digest_hex] = persisted
                continue
            # No imported row yet (pre-import enumeration and artifact-id
            # pre-resolution): retain the canonical seed subject so the
            # import flow and the stable target_resolution_not_unique
            # mapping keep working.  After a successful import of a
            # configured selector this branch is unreachable for that
            # selector, so a post-import target_key resolution never
            # produces a never-persisted platform-less id (F-01).
            canonical = stable_id(
                "art", f"{facts.repository_uri}:sha256:{digest_hex}")
            authorized[digest_hex] = canonical
        for tag in facts.tags:
            for digest_hex in sorted(bindings_by_tag.get(tag, ())):
                persisted = projected.get(digest_hex)
                if persisted is None:
                    raise AdapterContractError(
                        "tag binding references an unimported artifact")
                authorized.setdefault(digest_hex, persisted)
        return authorized

    def _build_subject(
        self, facts: GenericOciTargetFacts, digest_hex: str, artifact_id: str,
    ) -> AuthorizedArtifactSubject:
        return AuthorizedArtifactSubject(
            target_key=facts.artifact_target_key(digest_hex),
            artifact_id=artifact_id,
            repository_uri=facts.repository_uri,
            digest_algorithm="sha256",
            digest_hex=digest_hex,
            # The persisted applications.id (stable_id of the slug) — the
            # exact value every 022 projection foreign key expects.
            application_id=stable_id("app", facts.application),
            adapter_id=facts.adapter_id,
            scope_fingerprint=facts.scope_fingerprint,
        )

    def _build_plan(
        self, facts: GenericOciTargetFacts, subject: AuthorizedArtifactSubject,
    ) -> EvidenceDiscoveryPlan:
        # Single artifact-routed OCI source binding — the only shape the
        # Migration 022 compatibility bridge accepts.  Verification-policy
        # bindings are deliberately NOT part of P2-C plans.
        fingerprint = compute_binding_fingerprint(
            facts.adapter_id,
            None,
            repository_uri=subject.repository_uri,
            subject_digest_hex=subject.digest_hex,
        )
        sources = (EvidenceSourceBinding(
            adapter_id=facts.adapter_id,
            source_target_key=None,
            binding_fingerprint=fingerprint,
            repository_uri=subject.repository_uri,
            subject_digest_hex=subject.digest_hex,
        ),)
        return EvidenceDiscoveryPlan(
            subject=subject,
            sources=sources,
            verification_bindings=(),
            plan_fingerprint=compute_plan_fingerprint(subject, sources, ()),
        )

    def _subjects_for_facts(
        self, facts: GenericOciTargetFacts,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        if not self._enabled_evidence_source(facts):
            return ()
        if self._scope_membership is None \
                or not self._scope_membership(facts.repository_uri):
            return ()
        authorized = self._authorized_digests(facts)
        return tuple(
            self._build_subject(facts, digest_hex, authorized[digest_hex])
            for digest_hex in sorted(authorized)
        )

    # -- EvidenceTargetSource compatibility surface ----------------------------

    def enumerate_authorized(
        self, limit: int = MAX_AUTHORIZED_SUBJECTS,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise AdapterContractError("limit must be a non-negative integer")
        subjects: list[AuthorizedArtifactSubject] = []
        for facts in self._facts_by_key.values():
            subjects.extend(self._subjects_for_facts(facts))
        ordered = sorted(
            subjects,
            key=lambda s: (s.repository_uri.casefold(), s.digest_hex),
        )
        if len(ordered) > limit:
            raise ValueError(
                f"{ERR_TARGET_LIMIT_EXCEEDED}: more than {limit} artifacts "
                "are currently authorized")
        return tuple(ordered)

    def resolve_target(
        self,
        target_key: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        if (target_key is None) == (artifact_id is None):
            raise AdapterContractError(
                "resolve_target accepts exactly one of target_key or "
                "artifact_id")
        if target_key is not None:
            if not isinstance(target_key, str):
                raise AdapterContractError("target_key must be a string")
            facts = self._facts_by_key.get(target_key)
            if facts is None:
                # An unknown key is never silently expanded into scope —
                # only exact configured keys resolve.
                return ()
            return self._subjects_for_facts(facts)
        if not isinstance(artifact_id, str):
            raise AdapterContractError("artifact_id must be a string")
        matches: list[AuthorizedArtifactSubject] = []
        for facts in self._facts_by_key.values():
            for subject in self._subjects_for_facts(facts):
                if subject.artifact_id == artifact_id:
                    matches.append(subject)
        if len(matches) > 1:
            # The same imported Artifact selected by more than one current
            # target can never be resolved to one scope silently.
            raise AdapterContractError(ERR_AMBIGUOUS_ARTIFACT)
        return tuple(matches[:1])

    def revalidate(self, subject: AuthorizedArtifactSubject) -> str | None:
        if not isinstance(subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "revalidate requires an AuthorizedArtifactSubject")
        for facts in self._facts_by_key.values():
            for current in self._subjects_for_facts(facts):
                if current == subject:
                    return None
        # Distinguish an unknown/foreign subject from a known-but-drifted one
        # (same repository URI, changed scope) for stable audit codes.
        for facts in self._facts_by_key.values():
            if subject.repository_uri == facts.repository_uri:
                return ERR_SCOPE_DRIFT
        return ERR_TARGET_NOT_AUTHORIZED

    def revalidate_in_transaction(
        self, conn, subject: AuthorizedArtifactSubject,
    ) -> str | None:
        """Terminal revalidation on the caller's open write transaction.

        The frozen configuration facts plus the injected projection are
        re-checked, AND the authoritative scope membership is re-verified on
        the supplied connection (never a cached predicate) before any
        projection DML.
        """
        if not repository_is_in_scope(conn, subject.repository_uri):
            return ERR_TARGET_NOT_AUTHORIZED
        return self.revalidate(subject)

    # -- EvidencePlanTargetSource surface --------------------------------------

    def enumerate_authorized_plans(
        self, limit: int = MAX_AUTHORIZED_SUBJECTS,
    ) -> tuple[EvidenceDiscoveryPlan, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise AdapterContractError("limit must be a non-negative integer")
        plans: list[EvidenceDiscoveryPlan] = []
        for facts in self._facts_by_key.values():
            for subject in self._subjects_for_facts(facts):
                plans.append(self._build_plan(facts, subject))
        ordered = sorted(
            plans,
            key=lambda p: (
                p.subject.repository_uri.casefold(), p.subject.digest_hex),
        )
        if len(ordered) > limit:
            raise ValueError(
                f"{ERR_TARGET_LIMIT_EXCEEDED}: more than {limit} discovery "
                "plans are currently authorized")
        return tuple(ordered)

    def resolve_plan(
        self,
        target_key: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[EvidenceDiscoveryPlan, ...]:
        if (target_key is None) == (artifact_id is None):
            raise AdapterContractError(
                "resolve_plan accepts exactly one of target_key or "
                "artifact_id")
        if target_key is not None:
            if not isinstance(target_key, str):
                raise AdapterContractError("target_key must be a string")
            facts = self._facts_by_key.get(target_key)
            if facts is None:
                return ()
            return tuple(
                self._build_plan(facts, subject)
                for subject in self._subjects_for_facts(facts)
            )
        subjects = self.resolve_target(artifact_id=artifact_id)
        return tuple(
            self._build_plan(self.facts_for_subject(subject), subject)
            for subject in subjects
        )

    def facts_for_subject(
        self, subject: AuthorizedArtifactSubject,
    ) -> GenericOciTargetFacts:
        """Return the EXACT configured target that produced *subject*.

        The matched target identity is retained through plan creation and
        the programmatic artifact-id path: the subject's scope fingerprint
        equals exactly one configured target's full-facts fingerprint (the
        constructor enforces fingerprint uniqueness), so a same-Repository
        sibling target with a different adapter or disjoint selectors can
        never be substituted (P2-C-01).
        """
        if not isinstance(subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "facts_for_subject requires an AuthorizedArtifactSubject")
        for facts in self._facts_by_key.values():
            if (
                facts.scope_fingerprint == subject.scope_fingerprint
                and facts.repository_uri == subject.repository_uri
            ):
                return facts
        raise AdapterContractError(ERR_TARGET_NOT_AUTHORIZED)

    def revalidate_plan(self, plan: EvidenceDiscoveryPlan) -> str | None:
        if not isinstance(plan, EvidenceDiscoveryPlan):
            raise AdapterContractError(
                "revalidate_plan requires an EvidenceDiscoveryPlan")
        for facts in self._facts_by_key.values():
            for subject in self._subjects_for_facts(facts):
                if subject != plan.subject:
                    continue
                expected = self._build_plan(facts, subject)
                if plan == expected:
                    return None
                return ERR_SCOPE_DRIFT
        for facts in self._facts_by_key.values():
            if plan.subject.repository_uri == facts.repository_uri:
                return ERR_SCOPE_DRIFT
        return ERR_TARGET_NOT_AUTHORIZED

    def revalidate_plan_in_transaction(
        self, conn, plan: EvidenceDiscoveryPlan,
    ) -> str | None:
        """Terminal plan revalidation inside the caller's write transaction."""
        if not repository_is_in_scope(conn, plan.subject.repository_uri):
            return ERR_TARGET_NOT_AUTHORIZED
        return self.revalidate_plan(plan)

    # -- introspection ----------------------------------------------------------

    def facts_for_target(self, target_key: str) -> GenericOciTargetFacts:
        """Return the frozen facts of one configured target (fail-closed)."""
        facts = self._facts_by_key.get(target_key)
        if facts is None:
            raise AdapterContractError(
                f"unknown generic OCI target key '{target_key}'")
        return facts

    @property
    def target_keys(self) -> tuple[str, ...]:
        return tuple(self._facts_by_key)
