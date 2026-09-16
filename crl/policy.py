"""
Policy Engine — Phase F (read-only Policy using the Evidence Profile).

This module derives an Evidence Profile from stable, immutable facts and
evaluates a declarative Policy Bundle into a Policy Decision.

Scope (docs/design/third-party-image-evidence.md §8 Phase F):

- The decision is computed on-the-fly from the SQLite projection; it is a
  rebuildable derivation, never stored as a trust record.
- This phase is observe-only by default.  ``mode='enforce'`` is carried in
  the decision for forward compatibility, but automatic Harbor Trusted
  promotion / Quarantine execution / production enforcement are NOT
  implemented.  ``promotionAllowed`` is always ``False`` so a ``deny`` can
  never be turned into a promotion.
- ``crl-signed`` / verified evidence / ``crlObservationAttestation`` are
  never equated with Policy Allow.  A decision only ``allow``s when every
  rule in the configured bundle passes, the latest verification result does
  not contradict it, AND the Evidence Profile contains at least one verified
  standard predicate (SBOM / vulnerability / provenance / evidence manifest).
  A ``crl_observation_attestation`` rule is an audit / additional gate; it
  alone can never produce ``allow``.
- An empty rule set returns ``unknown`` (with a ``_policy_empty`` violation):
  a bundle with no rules must not silently ``allow`` every artifact.

Stable facts consumed (no other inputs):

- artifacts + artifact_origins (origin_class, origin_reference)
- source_artifact_links (link_status)
- evidence_records (predicate_type, status, producer_id, signature_profile)
- verification_records (status, trust_policy_digest, verified_at)
- operation_signature_records (attest-crl-observation status)

No secrets enter the bundle digest, SQLite, API, UI or test output.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# Schema version of the derived decision object.
POLICY_DECISION_SCHEMA = "cybersupplychain/policy-decision/v1"

# Allowed policy modes.  ``enforce`` is only a declared intent in this phase;
# no enforcement action is ever performed.
POLICY_MODE_OBSERVE = "observe"
POLICY_MODE_ENFORCE = "enforce"
_POLICY_MODES = frozenset({POLICY_MODE_OBSERVE, POLICY_MODE_ENFORCE})

# Decision outcomes.
DECISION_ALLOW = "allow"
DECISION_DENY = "deny"
DECISION_NEEDS_APPROVAL = "needs_approval"
DECISION_UNKNOWN = "unknown"

# Rule kinds.
RULE_KIND_PREDICATE = "predicate"
RULE_KIND_ORIGIN = "origin"
RULE_KIND_CRL_ATTESTATION = "crl_observation_attestation"
RULE_KIND_VERIFICATION = "verification"
_RULE_KINDS = frozenset({
    RULE_KIND_PREDICATE,
    RULE_KIND_ORIGIN,
    RULE_KIND_CRL_ATTESTATION,
    RULE_KIND_VERIFICATION,
})

# Outcome applied to the decision when a rule is not satisfied.
OUTCOME_DENY = "deny"
OUTCOME_NEEDS_APPROVAL = "needs_approval"
OUTCOME_UNKNOWN = "unknown"
_RULE_OUTCOMES = frozenset({
    OUTCOME_DENY,
    OUTCOME_NEEDS_APPROVAL,
    OUTCOME_UNKNOWN,
})

# Standard predicate URIs used by the derived profile and the default bundle.
PRED_SBOM = "https://cyclonedx.org/bom"
PRED_VULNERABILITY = "https://cosign.sigstore.dev/attestation/vuln/v1"
PRED_PROVENANCE = "https://slsa.dev/provenance/v1"
PRED_EVIDENCE_MANIFEST = "https://cyberresilience.local/attestations/evidence-manifest/v1"
_STANDARD_PREDICATES = (
    PRED_SBOM,
    PRED_VULNERABILITY,
    PRED_PROVENANCE,
    PRED_EVIDENCE_MANIFEST,
)

# Signature profiles (Phase C).  Presence of an upstream-signed, verified
# evidence row is surfaced as has_verified_upstream_signature.
SIGNATURE_PROFILE_CRL = "crl-signed"
SIGNATURE_PROFILE_UPSTREAM = "upstream-signed"
SIGNATURE_PROFILE_UNSIGNED = "unsigned"
SIGNATURE_PROFILE_NA = "not-applicable"

# Evidence / verification status values.
STATUS_VERIFIED = "verified"
STATUS_REJECTED = "rejected"
STATUS_EXECUTION_ERROR = "execution_error"
STATUS_DISCOVERED_UNVERIFIED = "discovered_unverified"

# operation_signature_records statuses that mean an attest-crl-observation
# was signed and re-verified by the fixed trust policy.
CRL_ATTESTATION_VERIFIED_STATUSES = frozenset({
    "verified_after_sign",
    "already_signed",
})

# Rule fields carried into the canonical bundle digest.  Everything else is
# dropped so the digest is stable and never contains description text that
# could carry secrets.
_RULE_CANONICAL_FIELDS = (
    "id",
    "kind",
    "predicate_type",
    "status",
    "producer_id",
    "signature_profile",
    "discovery_method",
    "origin_class",
    "origin_verification_status",
    "value",
    "on_missing",
)

# Fixed copy that is safe for API / UI.  It never claims Trusted promotion.
_PROMOTION_REASON = (
    "Policy decisions are observe-only in this phase; automatic promotion is "
    "not implemented."
)


class PolicyError(ValueError):
    """Raised for malformed policy bundles / rules."""


# ---------------------------------------------------------------------------
# Policy bundle helpers
# ---------------------------------------------------------------------------


def _canonical_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Return a canonical, minimal rule dict with known fields sorted."""
    out: dict[str, Any] = {}
    for key in _RULE_CANONICAL_FIELDS:
        if key in rule and rule[key] is not None:
            out[key] = rule[key]
    return out


def canonical_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Public wrapper for :func:`_canonical_rule`.

    Used by the Phase G3 override / assignment digests so the same canonical
    rule fields that feed the bundle digest also feed the override digest.
    """
    return _canonical_rule(rule)


def policy_bundle_canonical_payload(
    bundle_id: str, mode: str, rules: list[dict[str, Any]]
) -> str:
    """Canonical JSON payload used to compute the bundle digest.

    Only non-secret, structural fields participate.  Sort keys and compact
    separators make the digest stable across runs.
    """
    canonical_rules = sorted(
        (_canonical_rule(r) for r in rules),
        key=lambda r: r.get("id", ""),
    )
    payload = {
        "schema": POLICY_DECISION_SCHEMA,
        "bundle_id": bundle_id,
        "mode": mode,
        "rules": canonical_rules,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def policy_bundle_digest(bundle_id: str, mode: str, rules: list[dict[str, Any]]) -> str:
    """SHA-256 over the canonical policy bundle payload."""
    raw = policy_bundle_canonical_payload(bundle_id, mode, rules)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Stable facts loading (SQLite projection)
# ---------------------------------------------------------------------------


def load_artifact_policy_facts(conn: Any, artifact_id: str) -> dict[str, Any] | None:
    """Load the stable facts for one artifact.

    Returns ``None`` when the artifact does not exist.  Only the tables named
    in the module docstring are read; nothing is written.
    """
    art = conn.execute(
        "SELECT id, repository_uri, digest_algorithm, digest_hex "
        "FROM artifacts WHERE id = ?",
        (artifact_id,),
    ).fetchone()
    if art is None:
        return None

    origin = conn.execute(
        "SELECT origin_class, origin_reference_json, "
        "origin_verification_status, origin_verification_reason, observed_at "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()

    evidence = conn.execute(
        "SELECT predicate_type, status, producer_id, signature_profile, "
        "discovery_method "
        "FROM evidence_records WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchall()

    verifications = conn.execute(
        "SELECT status, trust_policy_digest, verified_at "
        "FROM verification_records WHERE artifact_id = ? "
        "AND verification_kind = 'fixed-policy' "
        "ORDER BY verified_at DESC, id DESC",
        (artifact_id,),
    ).fetchall()

    crl_attestations = conn.execute(
        "SELECT osr.status, osr.signed_at, osr.updated_at "
        "FROM operation_signature_records osr "
        "JOIN operations o ON o.id = osr.operation_id "
        "WHERE osr.artifact_id = ? AND o.operation_type = 'attest-crl-observation' "
        "ORDER BY osr.updated_at DESC, osr.id DESC",
        (artifact_id,),
    ).fetchall()

    source_links = conn.execute(
        "SELECT link_status FROM source_artifact_links "
        "WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchall()

    # External-Origin Phase 6 (design §9.1): active verified origin paths.
    # These feed the Evidence Profile fields below; they are display/audit
    # derivations and never a Policy Allow or promotion.
    from .evidence_level import load_active_verified_paths
    verified_origin_paths = load_active_verified_paths(conn, artifact_id)

    origin_ref = {}
    if origin is not None and origin["origin_reference_json"]:
        try:
            origin_ref = json.loads(origin["origin_reference_json"])
        except Exception:
            origin_ref = {}

    return {
        "artifact_id": artifact_id,
        "repository_uri": art["repository_uri"],
        "digest_algorithm": art["digest_algorithm"],
        "digest_hex": art["digest_hex"],
        "origin": {
            "origin_class": origin["origin_class"] if origin is not None else None,
            "origin_verification_status": (
                origin["origin_verification_status"] if origin is not None else None
            ),
            "origin_verification_reason": (
                origin["origin_verification_reason"] if origin is not None else None
            ),
            "origin_reference": origin_ref,
        },
        "evidence": [dict(r) for r in evidence],
        "verifications": [dict(r) for r in verifications],
        "crl_attestations": [dict(r) for r in crl_attestations],
        "source_links": [dict(r) for r in source_links],
        "verified_origin_paths": verified_origin_paths,
    }


# ---------------------------------------------------------------------------
# Evidence Profile derivation
# ---------------------------------------------------------------------------


def _has_verified_evidence(facts: dict[str, Any], predicate_type: str | None,
                           *, producer_id: str | None = None,
                           signature_profile: str | None = None) -> bool:
    for ev in facts.get("evidence", []):
        if predicate_type is not None and ev.get("predicate_type") != predicate_type:
            continue
        if ev.get("status") != STATUS_VERIFIED:
            continue
        if producer_id is not None and ev.get("producer_id") != producer_id:
            continue
        if signature_profile is not None and ev.get("signature_profile") != signature_profile:
            continue
        return True
    return False


def derive_evidence_profile(facts: dict[str, Any]) -> dict[str, Any]:
    """Derive the Evidence Profile projection from stable facts.

    The profile is a rebuildable derivation of the underlying facts; it is
    never stored and never implies a Policy Allow or a promotion.
    """
    verified_predicates = sorted({
        ev["predicate_type"]
        for ev in facts.get("evidence", [])
        if ev.get("status") == STATUS_VERIFIED
    })

    has_sbom = _has_verified_evidence(facts, PRED_SBOM)
    has_vuln = _has_verified_evidence(facts, PRED_VULNERABILITY)
    has_provenance = _has_verified_evidence(facts, PRED_PROVENANCE)
    has_manifest = _has_verified_evidence(facts, PRED_EVIDENCE_MANIFEST)
    has_upstream_signature = _has_verified_evidence(
        facts, None, signature_profile=SIGNATURE_PROFILE_UPSTREAM
    )

    has_crl_attestation = any(
        a.get("status") in CRL_ATTESTATION_VERIFIED_STATUSES
        for a in facts.get("crl_attestations", [])
    )

    has_verified_source_links = any(
        sl.get("link_status") == STATUS_VERIFIED
        for sl in facts.get("source_links", [])
    )

    missing_predicates = [
        pt for pt in _STANDARD_PREDICATES
        if not _has_verified_evidence(facts, pt)
    ]

    # Number of the four standard predicates (SBOM, vulnerability,
    # provenance, evidence manifest) that currently have verified evidence.
    verified_standard_predicate_count = sum(
        1 for pt in _STANDARD_PREDICATES
        if _has_verified_evidence(facts, pt)
    )

    latest_verification = None
    if facts.get("verifications"):
        vr = facts["verifications"][0]
        latest_verification = {
            "status": vr["status"],
            "trustPolicyDigest": vr["trust_policy_digest"],
            "verifiedAt": vr["verified_at"],
        }

    origin = facts.get("origin", {})

    # External-Origin Phase 6 (design §9.1): vendor/upstream verified origin
    # paths.  ``hasVerifiedVendorSignature`` can only come from the
    # cryptographically-verified ``vendor_signature_verifications`` rows —
    # it can never be replaced by the Phase-C ``hasVerifiedUpstreamSignature``
    # (which was derived from an unverified hint/profile classification).
    verified_paths = facts.get("verified_origin_paths", [])
    verified_vendor_paths = [
        p for p in verified_paths if p.get("type") == "vendor-signed"
    ]
    verified_vendor_ids = sorted({
        p.get("vendorId") for p in verified_vendor_paths if p.get("vendorId")
    })
    verified_upstream_paths = [
        p for p in verified_paths if p.get("type") == "upstream-mirrored"
    ]

    return {
        "originClass": origin.get("origin_class"),
        "originVerificationStatus": origin.get("origin_verification_status"),
        "hasVerifiedSbom": has_sbom,
        "hasVerifiedVulnerabilityReport": has_vuln,
        "hasVerifiedProvenance": has_provenance,
        "hasVerifiedEvidenceManifest": has_manifest,
        "hasVerifiedUpstreamSignature": has_upstream_signature,
        "hasVerifiedCrlObservationAttestation": has_crl_attestation,
        "hasVerifiedSourceLinks": has_verified_source_links,
        "verifiedPredicates": verified_predicates,
        "verifiedStandardPredicateCount": verified_standard_predicate_count,
        "missingPredicates": missing_predicates,
        "latestVerification": latest_verification,
        # External-Origin Phase 6 (§9.1) — rebuildable display derivations.
        "verifiedOriginPaths": [
            {
                "type": p.get("type"),
                "vendorId": p.get("vendorId"),
                "publicKeySha256": p.get("publicKeySha256"),
                "signatureKind": p.get("signatureKind"),
                "upstreamId": p.get("upstreamId"),
            }
            for p in verified_paths
        ],
        "hasVerifiedVendorSignature": bool(verified_vendor_paths),
        "verifiedVendorIds": verified_vendor_ids,
        "vendorImageSignatureVerified": any(
            p.get("signatureKind") == "image-signature"
            for p in verified_vendor_paths
        ),
        "vendorDsseAttestationVerified": any(
            p.get("signatureKind") == "dsse-attestation"
            for p in verified_vendor_paths
        ),
        "verifiedUpstreamIds": sorted({
            p.get("upstreamId") for p in verified_upstream_paths if p.get("upstreamId")
        }),
    }


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------


def _evaluate_rule(rule: dict[str, Any], facts: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate a single rule against the stable facts.

    Returns ``(passed, reason)``.  ``reason`` is a fixed, safe copy with no
    free-form external text.
    """
    kind = rule.get("kind")
    rule_id = rule.get("id", "rule")

    if kind == RULE_KIND_PREDICATE:
        predicate_type = rule.get("predicate_type")
        if not predicate_type:
            return False, f"{rule_id}: missing predicate_type"
        required_status = rule.get("status", STATUS_VERIFIED)
        matches = [
            ev for ev in facts.get("evidence", [])
            if ev.get("predicate_type") == predicate_type
            and ev.get("status") == required_status
        ]
        if rule.get("producer_id") is not None:
            matches = [
                ev for ev in matches
                if ev.get("producer_id") == rule["producer_id"]
            ]
        if rule.get("signature_profile") is not None:
            matches = [
                ev for ev in matches
                if ev.get("signature_profile") == rule["signature_profile"]
            ]
        if rule.get("discovery_method") is not None:
            matches = [
                ev for ev in matches
                if ev.get("discovery_method") == rule["discovery_method"]
            ]
        if matches:
            return True, f"{rule_id}: satisfied"
        return False, f"{rule_id}: no evidence with status {required_status}"

    if kind == RULE_KIND_ORIGIN:
        origin = facts.get("origin", {})
        expected_class = rule.get("origin_class")
        if expected_class and origin.get("origin_class") != expected_class:
            return False, (
                f"{rule_id}: origin class {origin.get('origin_class')!r} "
                f"does not match {expected_class!r}"
            )
        expected_status = rule.get("origin_verification_status")
        if expected_status and origin.get("origin_verification_status") != expected_status:
            return False, (
                f"{rule_id}: origin verification "
                f"{origin.get('origin_verification_status')!r} "
                f"does not match {expected_status!r}"
            )
        return True, f"{rule_id}: satisfied"

    if kind == RULE_KIND_CRL_ATTESTATION:
        accepted = CRL_ATTESTATION_VERIFIED_STATUSES
        if rule.get("status"):
            accepted = frozenset({rule["status"]})
        latest = facts.get("crl_attestations", [])
        if not latest:
            return False, f"{rule_id}: no CRL observation attestation"
        latest_status = latest[0].get("status")
        if latest_status in accepted and latest[0].get("signed_at"):
            return True, f"{rule_id}: satisfied"
        return False, f"{rule_id}: CRL observation attestation not verified"

    if kind == RULE_KIND_VERIFICATION:
        verifications = facts.get("verifications", [])
        required_status = rule.get("status", STATUS_VERIFIED)
        if not verifications:
            return False, f"{rule_id}: no verification record"
        latest_status = verifications[0].get("status")
        if latest_status == required_status:
            return True, f"{rule_id}: satisfied"
        return False, (
            f"{rule_id}: latest verification is {latest_status!r}, "
            f"expected {required_status!r}"
        )

    return False, f"{rule_id}: unsupported rule kind {kind!r}"


# ---------------------------------------------------------------------------
# Decision evaluation
# ---------------------------------------------------------------------------


def evaluate_policy_bundle(
    bundle: dict[str, Any],
    facts: dict[str, Any],
    evaluated_at: str,
) -> dict[str, Any]:
    """Evaluate the policy bundle against one artifact's facts.

    ``bundle`` is ``{"bundle_id": ..., "mode": ..., "rules": [...]}`` as
    produced by the validated Config.  The decision is deterministic and
    read-only.
    """
    bundle_id = bundle.get("bundle_id", "crl-policy")
    mode = bundle.get("mode", POLICY_MODE_OBSERVE)
    rules = bundle.get("rules", [])

    bundle_digest = policy_bundle_digest(bundle_id, mode, rules)

    rule_results: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    # An empty rule set never produces allow: the platform has declared no
    # requirement, so "unknown" is the honest observe-only answer.
    if not rules:
        decision = DECISION_UNKNOWN
        violations.append({
            "ruleId": "_policy_empty",
            "outcome": OUTCOME_UNKNOWN,
            "reason": "policy bundle has no rules",
        })
    else:
        decision = DECISION_ALLOW
    for rule in rules:
        passed, reason = _evaluate_rule(rule, facts)
        rule_results.append({
            "id": rule.get("id", "rule"),
            "description": rule.get("description", ""),
            "passed": passed,
            "reason": reason,
        })
        if not passed:
            outcome = rule.get("on_missing", OUTCOME_DENY)
            if outcome not in _RULE_OUTCOMES:
                outcome = OUTCOME_DENY
            violations.append({
                "ruleId": rule.get("id", "rule"),
                "outcome": outcome,
                "reason": reason,
            })
            if outcome == OUTCOME_DENY:
                decision = DECISION_DENY
            elif outcome == OUTCOME_UNKNOWN and decision == DECISION_ALLOW:
                decision = DECISION_UNKNOWN
            elif outcome == OUTCOME_NEEDS_APPROVAL and decision == DECISION_ALLOW:
                decision = DECISION_NEEDS_APPROVAL

    # Verification gate: a rejected or errored latest verification can never
    # result in allow.  deny stays deny; an execution_error downgrades an
    # allow/needs_approval to unknown.
    verifications = facts.get("verifications", [])
    if verifications:
        latest_status = verifications[0].get("status")
        if latest_status == STATUS_REJECTED:
            decision = DECISION_DENY
            if not any(v["ruleId"] == "_verification_gate"
                       for v in violations):
                violations.append({
                    "ruleId": "_verification_gate",
                    "outcome": OUTCOME_DENY,
                    "reason": "latest verification was rejected",
                })
        elif latest_status == STATUS_EXECUTION_ERROR and decision != DECISION_DENY:
            decision = DECISION_UNKNOWN
            if not any(v["ruleId"] == "_verification_gate"
                       for v in violations):
                violations.append({
                    "ruleId": "_verification_gate",
                    "outcome": OUTCOME_UNKNOWN,
                    "reason": "latest verification could not execute",
                })

    origin = facts.get("origin", {})
    profile = derive_evidence_profile(facts)

    # CRL Observation Attestation is an audit / additional gate, never a
    # standalone admission criterion.  An allow requires at least one verified
    # standard predicate (SBOM, vulnerability, provenance, or evidence
    # manifest); otherwise the decision is downgraded to unknown.
    has_verified_standard_predicate = any([
        profile["hasVerifiedSbom"],
        profile["hasVerifiedVulnerabilityReport"],
        profile["hasVerifiedProvenance"],
        profile["hasVerifiedEvidenceManifest"],
    ])
    if decision == DECISION_ALLOW and not has_verified_standard_predicate:
        decision = DECISION_UNKNOWN
        violations.append({
            "ruleId": "_no_verified_standard_evidence",
            "outcome": OUTCOME_UNKNOWN,
            "reason": "no verified standard predicate evidence "
                      "(sbom/vulnerability/provenance/evidence-manifest)",
        })

    return {
        "schemaVersion": POLICY_DECISION_SCHEMA,
        "subject": {
            "artifactId": facts.get("artifact_id"),
            "repositoryUri": facts.get("repository_uri"),
            "digestAlgorithm": facts.get("digest_algorithm"),
            "digest": f"{facts.get('digest_algorithm')}:{facts.get('digest_hex')}",
        },
        "policyBundle": {
            "id": bundle_id,
            "bundleId": bundle_id,
            "digest": f"sha256:{bundle_digest}",
        },
        "mode": mode,
        "decision": decision,
        "evaluatedAt": evaluated_at,
        "evidenceProfile": profile,
        "ruleResults": rule_results,
        "violations": violations,
        "originClass": origin.get("origin_class"),
        "originVerificationStatus": origin.get("origin_verification_status"),
        "promotionAllowed": False,
        "promotionReason": _PROMOTION_REASON,
    }


def fail_closed_decision(
    facts: dict[str, Any],
    evaluated_at: str,
    violation: dict[str, str],
) -> dict[str, Any]:
    """Build a fail-closed decision for an unconfigured / broken stored
    configuration without downgrading the Phase F Verification Gate.

    The empty bundle (no rules) is evaluated by the production Policy Engine
    so the independent verification facts are still honoured:

    - a rejected latest verification keeps a hard ``deny`` and its
      ``_verification_gate`` violation;
    - an ``execution_error`` latest verification stays ``unknown`` and keeps
      its ``_verification_gate`` violation;
    - with no verification the decision is ``unknown``.

    The empty-bundle ``_policy_empty`` placeholder is dropped and the given
    stable configuration ``violation`` (``_project_policy_unconfigured`` or
    ``_policy_configuration``) is appended.  The result can never be
    ``allow``, and no violation rule ID is duplicated.  Subject, evidence
    profile, mode and ``promotionAllowed=False`` are preserved unchanged.
    """
    empty_bundle = {
        "bundle_id": "",
        "mode": POLICY_MODE_OBSERVE,
        "rules": [],
    }
    decision = evaluate_policy_bundle(empty_bundle, facts, evaluated_at)
    violations = [
        v for v in decision["violations"]
        if v.get("ruleId") != "_policy_empty"
    ]
    if all(v.get("ruleId") != violation.get("ruleId") for v in violations):
        violations.append(dict(violation))
    decision["violations"] = violations
    if decision["decision"] == DECISION_ALLOW:
        decision["decision"] = DECISION_UNKNOWN
    return decision
