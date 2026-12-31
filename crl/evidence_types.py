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


def observation_group_for_target(predicate: str, producer: str, discovery: str) -> str:
    if (predicate in APPLICATION_OBSERVATION_PREDICATES
            and producer == "crl-observation" and discovery == "crl_observation"):
        return "application"
    return "base"
