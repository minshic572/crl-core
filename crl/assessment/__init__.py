from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import aggregate, b1, facts, state
from .facts import AssessmentError

_BASIS_KEYS = (
    "precisePolicyDigest",
    "signerId",
    "publicKeySha256",
    "trustAnchorDigest",
)


def _request_basis(value: Any) -> tuple[str, str, str, str] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping) or set(value.keys()) != set(_BASIS_KEYS):
        raise AssessmentError("invalid_assessment_request")
    values = tuple(value[key] for key in _BASIS_KEYS)
    if not all(item is None or isinstance(item, str) for item in values):
        raise AssessmentError("invalid_assessment_request")
    if all(isinstance(item, str) and item for item in values):
        return values  # type: ignore[return-value]
    return None


def _request_scalar(value: Any, expected: type) -> None:
    if type(value) is not expected:
        raise AssessmentError("invalid_assessment_request")


def assess(
    db_path: str,
    store: Any,
    artifact_id: str,
    evaluated_at: str,
    *,
    basis: Mapping[str, Any] | None = None,
    upstream_configured: bool = False,
    selector_matches: bool = False,
    vendor_configured: bool = False,
    include_provenance: bool = False,
) -> dict[str, Any]:
    try:
        if not isinstance(artifact_id, str) or not facts.is_artifact_id(artifact_id):
            raise AssessmentError("invalid_artifact_id")
        if not isinstance(db_path, str) or not db_path:
            raise AssessmentError("invalid_assessment_request")
        if not isinstance(evaluated_at, str) or not facts.is_timestamp(evaluated_at):
            raise AssessmentError("invalid_assessment_request")
        _request_scalar(upstream_configured, bool)
        _request_scalar(selector_matches, bool)
        _request_scalar(vendor_configured, bool)
        _request_scalar(include_provenance, bool)
        clean_basis = _request_basis(basis)
        loaded = facts.load_facts(
            db_path,
            store,
            artifact_id,
            clean_basis,
            upstream_configured,
            selector_matches,
            vendor_configured,
        )
        if loaded.artifact is None:
            raise AssessmentError("artifact_not_found")
        evaluated = state.evaluate_artifact(loaded, include_provenance=include_provenance)
        aggregated = aggregate.aggregate(loaded, evaluated)
        return b1.serialize(aggregated, evaluated_at)
    except AssessmentError as exc:
        raise AssessmentError(exc.code) from None
    except Exception:
        raise AssessmentError("request_failed") from None


def evidence_level_l3_satisfied(
    conn: Any,
    store: Any,
    artifact_id: str,
    *,
    basis: Mapping[str, Any] | None = None,
) -> bool:
    """Return whether current assessment facts satisfy the L3 display gate.

    The derivation is display-only and read-only: it uses the same unidirectional
    Assessment facts/state as the ArtifactAssessment and is never a Policy
    decision. Any unavailable basis, projection or object store fails closed.
    """
    try:
        clean_basis = _request_basis(basis)
        loaded = facts.load_facts(
            "",
            store,
            artifact_id,
            clean_basis,
            False,
            False,
            False,
            connection=conn,
        )
        if loaded.artifact is None:
            return False
        evaluated = state.evaluate_artifact(loaded)
    except Exception:
        return False
    manifests = evaluated["manifests"]
    observations = evaluated.get("observations")
    members = evaluated.get("members")
    return (
        all(manifests[group]["status"] == "verified"
            and manifests[group]["currentness"] == "current" for group in ("sbom", "vuln"))
        and isinstance(observations, dict)
        and observations.get("complete") is True
        and isinstance(members, list)
        and len(members) == 2
        and all(
            isinstance(member, dict) and member.get("status") == "verified"
            for member in members
        )
    )


__all__ = ["assess", "AssessmentError", "evidence_level_l3_satisfied"]
