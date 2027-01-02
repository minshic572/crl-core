"""Predicate identity and display names grant no signing or verification rights."""

from types import MappingProxyType

CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
VULN_PREDICATE = "https://cosign.sigstore.dev/attestation/vuln/v1"
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"
EVIDENCE_MANIFEST_PREDICATE = "https://cyberresilience.local/attestations/evidence-manifest/v1"
APPLICATION_ANALYSIS_PREDICATE = "https://cyberresilience.local/attestations/application-analysis/v1"

PREDICATE_LABELS = MappingProxyType({
    CYCLONEDX_PREDICATE: "CycloneDX SBOM",
    SLSA_PREDICATE: "SLSA Provenance v1",
    VULN_PREDICATE: "Vulnerability",
    EVIDENCE_MANIFEST_PREDICATE: "Evidence Manifest",
    APPLICATION_ANALYSIS_PREDICATE: "Application Code Analysis",
})

BASE_OBSERVATION_PREDICATES = (CYCLONEDX_PREDICATE, VULN_PREDICATE)
APPLICATION_OBSERVATION_PREDICATES = frozenset({APPLICATION_ANALYSIS_PREDICATE})

OBSERVATION_GROUPS = MappingProxyType({
    "base": frozenset(BASE_OBSERVATION_PREDICATES),
    "sbom": frozenset({CYCLONEDX_PREDICATE}),
    "vuln": frozenset({VULN_PREDICATE}),
    "application": APPLICATION_OBSERVATION_PREDICATES,
})


def observation_predicates(name: str) -> frozenset[str]:
    if not isinstance(name, str) or name not in OBSERVATION_GROUPS:
        raise ValueError("invalid_observation_group")
    return OBSERVATION_GROUPS[name]


def observation_group_for_target(predicate: str, producer: str, discovery: str) -> str:
    if producer == "crl-observation" and discovery == "crl_observation":
        for group in ("sbom", "vuln", "application"):
            if predicate in OBSERVATION_GROUPS[group]:
                return group
    return "base"
