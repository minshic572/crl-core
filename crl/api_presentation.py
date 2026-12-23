"""Pure API presentation helpers extracted from :mod:`crl.api`.

These functions shape read-model answers only; they perform no
authorization, database writes, or configuration reads.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any
from urllib.parse import urlsplit

from . import policy as policy_mod
from .provenance import summarize_provenance


def _safe_external_url_with_origin(raw: str | None,
                                   allowed_origins: list[str]) -> str | None:
    """Return *raw* only if it passes URL validity AND has an origin in
    *allowed_origins* (exact scheme://host:port match).

    This is stricter than ``_safe_external_url()`` and must be used for
    any external link that comes from provider data (web_url, html_url, etc.).
    """
    if not raw or not isinstance(raw, str):
        return None
    # Reject control characters.
    if any(ord(ch) < 0x20 for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None
    if port is not None and (port < 1 or port > 65535):
        return None

    # Build origin and check against allowlist.
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if port is not None:
        origin += f":{port}"
    for allowed in allowed_origins:
        if origin == allowed:
            return raw
    return None


def _build_provenance_item(
    ev_row: dict[str, Any],
    projection: Any,
    chosen_ver: dict[str, Any] | None,
    scope: str | None,
    link_counts: dict[str, int],
) -> dict[str, Any]:
    """Build one collection/detail Provenance item (shared schema)."""
    summary = summarize_provenance(projection)
    verification = {
        "scope": scope,
        "status": chosen_ver["status"] if chosen_ver else None,
        "trustPolicyDigest": (
            chosen_ver["trust_policy_digest"] if chosen_ver else None),
        "verifiedAt": chosen_ver["verified_at"] if chosen_ver else None,
    }
    evidence_id = ev_row["id"]
    return {
        "evidenceId": evidence_id,
        "predicateType": ev_row["predicate_type"],
        "predicateMajorVersion": 1,
        "producer": {
            "id": ev_row["producer_id"],
            "name": ev_row["producer_name"],
            "version": ev_row["producer_version"],
        },
        "summary": summary,
        "evidenceStatus": ev_row["status"],
        "signature": {
            "profile": ev_row["signature_profile"],
            "identity": ev_row["signature_identity"],
        },
        "verification": verification,
        "sourceLinkSummary": {
            "verified": link_counts.get("verified", 0),
            "notVerified": link_counts.get("not_verified", 0),
            "rejected": link_counts.get("rejected", 0),
            "executionError": link_counts.get("execution_error", 0),
        },
        "statement": {
            "sha256": f"sha256:{ev_row['statement_sha256']}",
            "sizeBytes": ev_row["statement_size_bytes"],
            "mediaType": ev_row["statement_media_type"],
        },
        "discoveryMethod": ev_row["discovery_method"],
        "observedAt": ev_row["observed_at"],
        "lastSeenAt": ev_row["last_seen_at"],
        "links": {
            "self": f"/api/v1/provenance/{evidence_id}",
            "statement": f"/api/v1/provenance/{evidence_id}/statement",
        },
    }


def _build_provenance_source_link(link: Any) -> dict[str, Any]:
    """Build a detail ``correlations.sourceLinks`` entry from a DB row."""
    return {
        "id": link["id"],
        "sourceRepositoryUri": link["source_repository_uri"],
        "commitSha": link["commit_sha"],
        "buildRunId": link["build_run_id"],
        "provider": link["provider"],
        "externalRunId": link["external_run_id"],
        "attempt": link["attempt"],
        "source": link["link_source"],
        "status": link["link_status"],
        "reason": link["link_reason"],
        "verificationRecordId": link["verification_record_id"],
        "observedAt": link["observed_at"],
        "lastSeenAt": link["last_seen_at"],
    }


def _source_artifact_link_dict(row: Any) -> dict[str, Any]:
    """Build a display-ready source_artifact_links object from a DB row."""
    return {
        "id": row["id"],
        "sourceRepositoryUri": row["source_repository_uri"],
        "commitSha": row["commit_sha"],
        "sourceRevisionId": row["source_revision_id"],
        "artifactId": row["artifact_id"],
        "artifactRepositoryUri": row["artifact_repository_uri"],
        "digestHex": row["digest_hex"],
        "buildRunId": row["build_run_id"],
        "provider": row["provider"],
        "externalRunId": row["external_run_id"],
        "attempt": row["attempt"],
        "linkSource": row["link_source"],
        "linkStatus": row["link_status"],
        "linkReason": row["link_reason"],
        "evidenceRecordId": row["evidence_record_id"],
        "verificationRecordId": row["verification_record_id"],
        "observedAt": row["observed_at"],
        "lastSeenAt": row["last_seen_at"],
    }


def _never_run_target(ct, dq_map, run_info, key):
    return {
        "collector": ct["collector"],
        "targetKey": ct["targetKey"],
        "status": "never_run",
        "lastAttemptAt": None,
        "lastSuccessAt": None,
        "lastError": None,
        "activeIssues": dq_map.get(key, 0),
        "totalRuns": run_info.get("totalRuns", 0),
        "runningRuns": run_info.get("running", 0),
    }


def _split_tags(tags_str: str | None) -> list[str]:
    """Split GROUP_CONCAT result into a list, filtering empties."""
    if not tags_str:
        return []
    return [t.strip() for t in tags_str.split(",") if t.strip()]


def _registry_presence_from_baseline(last_seen_at: str | None, baseline: Any) -> str:
    """Classify one Artifact from its Repository's latest authoritative baseline.

    Delegates to the shared classifier so the API and the batch planner share
    one implementation.  This reads the baseline row's ``detail_code`` so a
    definitive ``authoritative_absent`` is never inverted to ``present`` by a
    later ``last_seen_at``.
    """
    from .registry_presence import registry_presence_from_baseline

    return registry_presence_from_baseline(last_seen_at, baseline)


def _build_crl_observation_attestation(projection: Any) -> dict[str, Any]:
    """Build the safe current precise CRL observation manifest projection."""
    latest_status = projection.get("latestStatus")
    reason = projection.get("reasonCode")
    error_obj = None
    if projection.get("status") in (
            "rejected", "execution_error", "invalid", "stale") \
            and isinstance(reason, str) and reason:
        error_obj = {
            "code": reason,
            "message": _crl_observation_attestation_status_copy(latest_status),
        }
    return {
        "latestStatus": latest_status,
        "latestOperationId": projection.get("latestOperationId"),
        "latestOperationStatus": projection.get("latestOperationStatus"),
        "evidenceSetSha256": None,
        "evidenceManifestSha256": projection.get("manifestSha256"),
        "signedAt": projection.get("signedAt"),
        "verifierRecordId": None,
        "error": error_obj,
        "status": projection.get("status"),
        "preciseAttestation": True,
        "manifestSha256": projection.get("manifestSha256"),
        "setDigest": projection.get("setDigest"),
        "setDigestVersion": projection.get("setDigestVersion"),
        "signatureObjectSha256": projection.get("signatureObjectSha256"),
        "signerId": projection.get("signerId"),
        "publicKeySha256": projection.get("publicKeySha256"),
        "precisePolicyDigest": projection.get("precisePolicyDigest"),
        "trustAnchorDigest": projection.get("trustAnchorDigest"),
        "reasonCode": reason,
    }


def _crl_observation_attestation_status_copy(status: str) -> str:
    """Fixed, safe copy for a CRL observation manifest signature status."""
    _copy = {
        "precise_manifest_verified": (
            "Manifest signed and verified by precise manifest verification"
        ),
        "signer_rejected": (
            "Manifest signing request rejected by the independent signer"
        ),
        "signer_execution_error": "Manifest signing could not execute",
        "precise_manifest_rejected": (
            "Manifest signature rejected by precise manifest verification"
        ),
        "precise_manifest_execution_error": (
            "Precise manifest verification could not execute"
        ),
        "precise_manifest_invalid": "Manifest signature object is invalid",
        "stale": "Manifest signature is stale for the current observations",
        "missing": "No current manifest signature",
        "pending": "Manifest signing in progress",
        "rejected": (
            "Manifest signing request rejected by the independent signer"
        ),
        "execution_error": (
            "Manifest signing or precise verification could not execute"
        ),
        "verified_after_sign": (
            "Manifest signed and verified by precise manifest verification"
        ),
        "verification_failed_after_sign": (
            "Manifest signature rejected by precise manifest verification"
        ),
        "already_signed": (
            "Manifest signed and verified by precise manifest verification"
        ),
        "signing_requested": "Manifest signing in progress",
        "signed": "Manifest signed; precise verification not recorded",
    }
    return _copy.get(status, status or "Unknown")


def _build_origin_response(origin_row: Any) -> dict[str, Any]:
    """Build a safe, display-ready origin object from a DB row.

    The origin_reference_json is parsed and a safe summary is extracted —
    never exposing the raw JSON directly to the UI.

    Link-C: when the origin reference was derived from a trusted
    ``source_artifact_links`` row, a structured ``sourceLink`` summary
    (sourceRepositoryUri / commitSha / linkSource / linkStatus /
    evidenceRecordId / verificationRecordId) is attached so callers can
    distinguish a verified platform-built provenance from other classes.
    """
    import json as _json

    ref_raw = origin_row["origin_reference_json"]
    try:
        ref = _json.loads(ref_raw) if isinstance(ref_raw, str) else ref_raw
    except Exception:
        ref = {}
    if not isinstance(ref, dict):
        ref = {}

    # Build a safe, human-readable summary of the reference.
    summary_parts: list[str] = []
    if ref.get("source_repository_uri"):
        summary_parts.append(ref["source_repository_uri"])
    if ref.get("commit_sha"):
        summary_parts.append(ref["commit_sha"][:12] + "…")
    if ref.get("build_run_id"):
        summary_parts.append(f"run #{ref['build_run_id']}")
    if ref.get("workflow_name"):
        summary_parts.append(ref["workflow_name"])
    if ref.get("reason"):
        summary_parts.append(ref["reason"])
    summary_text = " · ".join(summary_parts) if summary_parts else ref_raw[:128]

    # Link-C: structured verified source-link summary, when present.  Only
    # fields that came out of the trusted source_artifact_links row are
    # echoed; nothing is inferred from tags / prefixes / workflow names.
    source_link = None
    if ref.get("source_repository_uri") and ref.get("commit_sha"):
        source_link = {
            "sourceRepositoryUri": ref["source_repository_uri"],
            "commitSha": ref["commit_sha"],
            "linkSource": ref.get("link_source"),
            "linkStatus": ref.get("link_status"),
            "sourceRevisionId": ref.get("source_revision_id"),
            "buildRunId": ref.get("build_run_id"),
            "evidenceRecordId": ref.get("evidence_record_id"),
            "verificationRecordId": ref.get("verification_record_id"),
        }

    return {
        "originClass": origin_row["origin_class"],
        "originVerificationStatus": origin_row["origin_verification_status"],
        "originVerificationReason": origin_row["origin_verification_reason"],
        "originVerification": {
            "status": origin_row["origin_verification_status"],
            "reason": origin_row["origin_verification_reason"],
        },
        "originReference": ref,
        "referenceSummary": summary_text,
        "observedAt": origin_row["observed_at"],
        "sourceLink": source_link,
    }


def _build_upstream_declaration(row: sqlite3.Row) -> dict[str, Any]:
    """Build the safe, display-ready upstream declaration audit object.

    External-Origin Phase 3 (design §9.5): exposes only validated, non-secret
    fields — the final declared registry/repository/digest, the server-derived
    declaration method, the shared-token actor identity and the verification
    outcome.  Never returns a token realm, credential, auth header or raw
    error body.
    """
    return {
        "id": row["id"],
        "upstreamId": row["upstream_id"],
        "sourceRegistry": row["source_registry"],
        "sourceRepository": row["source_repository"],
        "sourceDigest": row["source_digest"],
        "declarationMethod": row["declaration_method"],
        "inferenceMethod": row["inference_method"],
        "actor": {
            "type": row["actor_type"],
            "id": row["actor_id"],
            "authenticationMethod": row["authentication_method"],
        },
        "verificationStatus": row["verification_status"],
        "verificationReason": row["verification_reason"],
        "manifestSha256": row["manifest_sha256"],
        "declaredAt": row["declared_at"],
        "verifiedAt": row["verified_at"],
    }


def _predicate_short_name(predicate_type: str) -> str:
    """Return a human-readable short name for a predicate type URI."""
    _labels = {
        "https://cyclonedx.org/bom": "CycloneDX SBOM",
        "https://slsa.dev/provenance/v1": "SLSA Provenance v1",
        "https://cosign.sigstore.dev/attestation/vuln/v1": "Vulnerability",
        "https://cyberresilience.local/attestations/evidence-manifest/v1": "Evidence Manifest",
    }
    return _labels.get(predicate_type, predicate_type)


def _build_crl_observation(row: sqlite3.Row) -> dict[str, Any] | None:
    """Build the CRL Observation audit object for an evidence record.

    Returns ``None`` for rows that are not CRL Observations (the ``crl_*``
    audit columns are all NULL).  For Phase D evidence, returns a structured
    object carrying the scanner tool identity, vulnerability DB reference,
    non-secret config digest and scan time range.
    """
    crl_fields = (
        row["crl_tool_name"], row["crl_tool_version"], row["crl_vuln_db_version"],
        row["crl_scan_db_ref"], row["crl_config_digest"],
        row["crl_started_at"], row["crl_finished_at"],
    )
    if all(v is None for v in crl_fields):
        return None
    return {
        "toolName": row["crl_tool_name"],
        "toolVersion": row["crl_tool_version"],
        "vulnDbVersion": row["crl_vuln_db_version"],
        "scanDbRef": row["crl_scan_db_ref"],
        "configDigest": row["crl_config_digest"],
        "startedAt": row["crl_started_at"],
        "finishedAt": row["crl_finished_at"],
    }


# ---- Severity ordering ---------------------------------------------------

_SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Unknown": 4,
}


def _severity_sort_key(vuln: dict) -> int:
    return _SEVERITY_ORDER.get(vuln.get("severity", "Unknown"), 4)


# ---- Vulnerability extraction --------------------------------------------


def _extract_vulnerabilities(
    statement: dict,
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
    discovery_method: str | None = None,
) -> list[dict]:
    """Extract CVE entries from a Vulnerability Attestation.

    Handles the ``https://cosign.sigstore.dev/attestation/vuln/v1``
    predicate format.  The ``predicate.scanner.result`` field (if present)
    contains a dict with CVE IDs as keys.  Falls back to parsing raw Trivy
    JSON (``Results[].Vulnerabilities[]``) when the CVE dict is absent.

    For ``discovery_method='crl_observation'`` (Phase D) the stored statement
    IS the raw Trivy JSON report itself (not an in-toto wrapper), so the
    top-level ``Results[].Vulnerabilities[]`` is parsed directly.

    Returns an empty list when no vulnerability data is present.
    """
    # Phase D: the raw Trivy report is the whole stored statement.
    if discovery_method == "crl_observation":
        if not isinstance(statement, dict):
            return []
        return _build_vuln_entries(
            _extract_from_trivy_json(statement),
            producer_id, producer_name, producer_version, observed_at,
        )

    predicate = statement.get("predicate", {})
    if not isinstance(predicate, dict):
        return []

    scanner = predicate.get("scanner", {})
    if not isinstance(scanner, dict):
        scanner = {}

    result = scanner.get("result")
    if not isinstance(result, dict):
        return []

    vulns_raw: list[dict] = []

    # Detect whether scanner.result is the expected CVE dict
    # ({CVE-ID: {severity, package, ...}}) or a raw Trivy JSON blob
    # ({Results: [{Vulnerabilities: [...]}]}).
    if "Results" in result and isinstance(result.get("Results"), list):
        # Raw Trivy JSON format — extract from Results[].Vulnerabilities[].
        vulns_raw = _extract_from_trivy_json(result)
    else:
        # CVE dict format — keys are CVE IDs, values are vulnerability objects.
        for cve_id, cve_data in result.items():
            if not isinstance(cve_data, dict):
                continue
            # Treat the whole entry as a CVE dict item.
            vulns_raw.append({"cveId": cve_id, "data": cve_data})

    return _build_vuln_entries(
        vulns_raw, producer_id, producer_name, producer_version, observed_at,
    )


def _build_vuln_entries(
    vulns_raw: list[dict],
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
) -> list[dict]:
    """Build the API vulnerability entries from raw CVE dict items."""
    vulns: list[dict] = []
    for raw in vulns_raw:
        cve_data = raw.get("data", {})
        if not isinstance(cve_data, dict):
            continue

        severity = cve_data.get("severity", "UNKNOWN")
        # Normalize severity to PascalCase.
        severity = severity.strip().title() if isinstance(severity, str) else "Unknown"
        if severity not in _SEVERITY_ORDER:
            severity = "Unknown"

        pkg = cve_data.get("package", {})
        pkg_name = ""
        installed = ""
        fixed = None
        fixable = False
        if isinstance(pkg, dict):
            pkg_name = str(pkg.get("name", ""))
            installed = str(pkg.get("installedVersion", ""))
            fv = pkg.get("fixedVersion")
            if fv and isinstance(fv, str):
                fixed = fv
                fixable = True

        ecosystem = str(pkg.get("ecosystem", "")) if isinstance(pkg, dict) and pkg.get("ecosystem") else None
        target = str(pkg.get("target", "")) if isinstance(pkg, dict) and pkg.get("target") else None

        vulns.append({
            "id": str(raw.get("cveId", "")),
            "severity": severity,
            "packageName": pkg_name or None,
            "installedVersion": installed or None,
            "fixedVersion": fixed,
            "fixable": fixable,
            "target": target or None,
            "ecosystem": ecosystem or None,
            "sourceType": "trivy-attestation",
            "producerId": producer_id or None,
            "producer": {
                "id": producer_id or None,
                "name": producer_name,
                "version": producer_version,
            },
            "observedAt": observed_at,
        })

    # Sort by severity (Critical first).
    vulns.sort(key=_severity_sort_key)
    return vulns


def _extract_from_trivy_json(trivy_json: dict) -> list[dict]:
    """Extract vulnerabilities from raw Trivy JSON output.

    Trivy's ``Results[].Vulnerabilities[]`` is a flat list of CVE entry
    objects.  This converts each into the internal CVE dict format.
    """
    entries: list[dict] = []
    for result_entry in trivy_json.get("Results", []) or []:
        if not isinstance(result_entry, dict):
            continue
        result_type = result_entry.get("Type", "")
        target = result_entry.get("Target")
        for vuln in result_entry.get("Vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                continue
            cve_id = vuln.get("VulnerabilityID")
            if not cve_id:
                continue

            # Extract ecosystem from PURL or fall back to the result Type.
            ecosystem = None
            pkg_id = vuln.get("PkgIdentifier", {})
            if isinstance(pkg_id, dict):
                purl = pkg_id.get("PURL", "")
                if purl and isinstance(purl, str) and ":" in purl:
                    purl_type = purl.split(":", 1)[1]
                    ecosystem = purl_type.split("/", 1)[0] if "/" in purl_type else purl_type
            if not ecosystem and result_type:
                ecosystem = result_type

            entries.append({
                "cveId": str(cve_id),
                "data": {
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "package": {
                        "name": vuln.get("PkgName", ""),
                        "installedVersion": vuln.get("InstalledVersion", ""),
                        "fixedVersion": (
                            vuln.get("FixedVersion") if (vuln.get("FixedVersion") and isinstance(vuln.get("FixedVersion"), str) and vuln["FixedVersion"].strip())
                            else None
                        ),
                        "ecosystem": ecosystem,
                        "target": target if isinstance(target, str) else None,
                    },
                },
            })
    return entries


# ---- SBOM component extraction --------------------------------------------


def _extract_sbom_components(
    statement: dict,
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
    discovery_method: str | None = None,
) -> list[dict]:
    """Extract component entries from a CycloneDX SBOM.

    Reads from ``predicate.components[]`` and flattens each CycloneDX
    component into the Phase 2 API format.  License expressions are
    split on AND/OR and flattened into a string array.

    For ``discovery_method='crl_observation'`` (Phase D) the stored statement
    IS the raw CycloneDX document (not an in-toto wrapper), so the top-level
    ``components[]`` is read directly.
    """
    if discovery_method == "crl_observation":
        if not isinstance(statement, dict):
            return []
        return _build_sbom_components(
            statement.get("components", []),
            producer_id, producer_name, producer_version, observed_at,
        )

    predicate = statement.get("predicate", {})
    if not isinstance(predicate, dict):
        return []

    components = predicate.get("components", [])
    if not isinstance(components, list):
        return []

    return _build_sbom_components(
        components, producer_id, producer_name, producer_version, observed_at,
    )


def _build_sbom_components(
    components: list,
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
) -> list[dict]:
    """Flatten CycloneDX components into the Phase 2 API format."""
    items: list[dict] = []
    for c in components:
        if not isinstance(c, dict):
            continue

        name = c.get("name")
        if not name or not isinstance(name, str):
            continue

        version = c.get("version")
        if version is not None and not isinstance(version, str):
            version = str(version)

        comp_type = c.get("type")
        if comp_type is not None and not isinstance(comp_type, str):
            comp_type = str(comp_type)

        purl = c.get("purl")
        if purl is not None and not isinstance(purl, str):
            purl = None

        bom_ref = c.get("bom-ref")
        if bom_ref is not None and not isinstance(bom_ref, str):
            bom_ref = None

        licenses = _flatten_licenses(c.get("licenses"))

        supplier = c.get("supplier")
        if isinstance(supplier, dict):
            supplier = supplier.get("name")
        if supplier is not None and not isinstance(supplier, str):
            supplier = None

        items.append({
            "name": name,
            "version": version,
            "type": comp_type,
            "purl": purl,
            "bomRef": bom_ref,
            "licenses": licenses,
            "supplier": supplier,
            "producerId": producer_id or None,
            "producer": {
                "id": producer_id or None,
                "name": producer_name,
                "version": producer_version,
            },
            "observedAt": observed_at,
        })

    return items


def _flatten_licenses(licenses) -> list[str]:
    """Flatten CycloneDX licenses into a simple string array.

    Handles:
    - ``[{ "license": { "id": "MIT" } }]``
    - ``[{ "license": { "name": "..." } }]``
    - ``[{ "expression": "MPL-2.0 AND MIT" }]`` — split on AND/OR.
    - ``[]`` or ``None``

    Returns a list of license identifier strings (may be empty).
    """
    if not licenses or not isinstance(licenses, list):
        return []

    ids: list[str] = []
    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        lic = entry.get("license")
        if isinstance(lic, dict):
            lid = lic.get("id")
            if isinstance(lid, str) and lid.strip():
                ids.append(lid.strip())
                continue
            lname = lic.get("name")
            if isinstance(lname, str) and lname.strip():
                ids.append(lname.strip())
                continue
        expr = entry.get("expression")
        if isinstance(expr, str) and expr.strip():
            # Split composite expressions.
            parts = _split_license_expression(expr.strip())
            ids.extend(parts)

    # Deduplicate while preserving order.
    seen: set[str] = set()
    deduped: list[str] = []
    for lid in ids:
        if lid not in seen:
            seen.add(lid)
            deduped.append(lid)
    return deduped


_LICENSE_SPLIT_RE: "re.Pattern" = None  # type: ignore[valid-type] # compiled lazily


def _split_license_expression(expr: str) -> list[str]:
    """Split a composite license expression on AND/OR tokens.

    ``MPL-2.0 AND MIT`` becomes ``["MPL-2.0", "MIT"]``.
    """
    import re
    global _LICENSE_SPLIT_RE
    if _LICENSE_SPLIT_RE is None:
        _LICENSE_SPLIT_RE = re.compile(r'\s+(?:AND|OR)\s+', re.IGNORECASE)
    parts = _LICENSE_SPLIT_RE.split(expr)
    # Also handle parentheses: "(MIT OR Apache-2.0)"
    cleaned: list[str] = []
    for p in parts:
        p = p.strip().lstrip("(").rstrip(")")
        if p:
            cleaned.append(p)
    return cleaned


def _public_operation_request(
    operation_type: Any, payload: Any,
) -> Any:
    if operation_type != "verify-evidence" or not isinstance(payload, dict):
        return payload
    target = payload.get("target")
    request = payload.get("verificationRequest")
    safe_request = None
    if isinstance(request, dict):
        obj = request.get("object")
        statement = request.get("statement")
        subject = request.get("subject")
        safe_request = {
            "kind": request.get("kind"),
            "object": None if not isinstance(obj, dict) else {
                "mediaType": obj.get("mediaType"),
                "sha256": obj.get("sha256"),
                "sizeBytes": obj.get("sizeBytes"),
            },
            "statement": None if not isinstance(statement, dict) else {
                "sha256": statement.get("sha256"),
                "predicateType": statement.get("predicateType"),
            },
            "subject": None if not isinstance(subject, dict) else {
                "repositoryUri": subject.get("repositoryUri"),
                "digest": subject.get("digest"),
            },
        }
    return {
        "operationType": payload.get("operationType"),
        "target": target,
        "verificationRequest": safe_request,
        "expectedBasis": payload.get("expectedBasis"),
    }


def _aeb_summary(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "mode": row["mode"],
        "status": row["status"],
        "planDigest": row["plan_digest"],
        "selectedCount": row["selected_count"],
        "counts": {
            "total": row["total_count"],
            "succeeded": row["succeeded_count"],
            "partial": row["partial_count"],
            "running": row["running_count"],
            "queued": row["queued_count"],
            "skipped": row["skipped_count"],
            "blocked": row["blocked_count"],
            "failed": row["failed_count"],
            "cancelled": row["cancelled_count"],
        },
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "finishedAt": row["finished_at"],
        "cancelRequestedAt": row["cancel_requested_at"],
        "errorCode": row["error_code"],
        "links": {
            "self": f"/api/v1/artifact-evidence-batches/{row['id']}",
            "items": f"/api/v1/artifact-evidence-batches/{row['id']}/items",
            "cancel": f"/api/v1/artifact-evidence-batches/{row['id']}/cancel",
        },
    }


def _aeb_item(item: Any, steps: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": item["id"],
        "sequence": item["sequence"],
        "artifactId": item["artifact_id"],
        "projectId": item["project_id"],
        "repositoryUri": item["repository_uri"],
        "digest": item["digest"],
        "platformOs": item["platform_os"],
        "platformArch": item["platform_arch"],
        "registryPresence": item["registry_presence"],
        "status": item["status"],
        "reasonCode": item["reason_code"],
        "createdAt": item["created_at"],
        "startedAt": item["started_at"],
        "finishedAt": item["finished_at"],
        "steps": steps,
    }


def _aeb_step(step: Any) -> dict[str, Any]:
    links: dict[str, str] = {}
    if step["operation_id"]:
        links["operation"] = f"/api/v1/operations/{step['operation_id']}"
    return {
        "id": step["id"],
        "sequence": step["sequence"],
        "operationType": step["operation_type"],
        "status": step["status"],
        "reasonCode": step["reason_code"],
        "operationId": step["operation_id"],
        "operationSource": step["operation_source"],
        "createdAt": step["created_at"],
        "startedAt": step["started_at"],
        "finishedAt": step["finished_at"],
        "links": links,
    }


def _fail_closed_decision(
    facts: dict[str, Any],
    evaluated_at: str,
    violation: dict[str, str],
) -> dict[str, Any]:
    """Build a fail-closed ``unknown`` decision carrying a stable violation.

    Used for ``source=unconfigured`` artifacts (unconfigured Project / broken
    stored configuration).  The decision shape and the Phase F Verification
    Gate are computed by the production Policy Engine
    (:func:`policy_mod.fail_closed_decision`), so a rejected latest
    verification stays ``deny`` and an ``execution_error`` stays ``unknown``
    — the configuration violation is appended without replacing the gate.
    """
    return policy_mod.fail_closed_decision(facts, evaluated_at, violation)
