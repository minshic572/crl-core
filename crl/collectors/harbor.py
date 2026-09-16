"""
Harbor data collector for the target-v3-cicd/target-v3-cicd project scope.

This module only parses pre-fetched JSON fixtures — it never makes
network requests.  Parsers return frozen dataclass objects built from
stable platform identifiers (OCI Digest, Repository URI).

Provider-private IDs are confined to provider adapter metadata and
never used as core model primary or foreign keys.
"""

from __future__ import annotations

from typing import Any

from ..models import AccessoryObservation
from ..models import Artifact
from ..models import ArtifactTag
from ..models import HarborProjectInventory
from ..models import HarborRepositoryInventory
from ..models import VulnerabilityObservation
from ..shared import (
    _MAX_OCI_REPOSITORY_NAME_LEN,
    _MAX_OCI_SEGMENT_LEN,
    oci_repository_uri,
    stable_id,
    validate_oci_segment,
)


# ---------------------------------------------------------------------------
# Inventory parsers — Phase G1 (read-only Project/Repository inventory)
# ---------------------------------------------------------------------------

# Max length (bytes) of a single OCI path segment and of a full repository
# name / project name.  The single source of truth lives in crl.shared so the
# API's exact ``repositoryUri`` filter and the parser use identical bounds.
_MAX_SEGMENT_LEN = _MAX_OCI_SEGMENT_LEN
_MAX_REPOSITORY_NAME_LEN = _MAX_OCI_REPOSITORY_NAME_LEN


def _validate_oci_segment(segment: str, subject: str) -> None:
    # The shared strict OCI validator is the single canonical implementation;
    # this thin wrapper keeps the module-level name used across the parsers.
    return validate_oci_segment(segment, subject)


def parse_harbor_project(
    project_json: dict[str, Any],
    harbor_base_url: str,
    registry_origin: str,
) -> HarborProjectInventory:
    """Parse a single Harbor project list entry.

    Structural errors raise ``ValueError``.  The project name is validated as a
    single canonical path segment.  ``project_prefix`` is the canonical
    ``oci://<authority>/<project>/`` URI — it must trail with a '/'.
    """
    if not isinstance(project_json, dict):
        raise ValueError(
            f"harbor project entry must be an object, "
            f"got {type(project_json).__name__}"
        )

    project_name = _require_name_str(project_json, "name")
    _validate_oci_segment(project_name, "harbor project name")

    project_prefix = oci_repository_uri(harbor_base_url, f"{project_name}/")
    if not project_prefix.endswith("/"):
        raise ValueError("internal error building project prefix")

    public_raw = project_json.get("public")
    public: int | None = None
    if public_raw is not None:
        if isinstance(public_raw, bool):
            public = 1 if public_raw else 0
        elif isinstance(public_raw, int):
            if public_raw not in (0, 1):
                raise ValueError(
                    f"harbor project '{project_name}'.public must be 0 or 1"
                )
            public = public_raw
        else:
            raise ValueError(
                f"harbor project '{project_name}'.public must be a boolean "
                f"or integer"
            )

    repo_count = _nullable_non_neg_int(
        project_json, "repo_count", f"harbor project '{project_name}'"
    )
    provider_ref = _nullable_str(
        project_json, "project_id", f"harbor project '{project_name}'"
    )

    seed = f"{registry_origin}:{project_name}"
    return HarborProjectInventory(
        id=stable_id("hp", seed),
        registry_origin=registry_origin,
        project_name=project_name,
        project_prefix=project_prefix,
        public=public,
        repository_count=repo_count,
        provider_external_ref=provider_ref,
    )


def parse_harbor_repository(
    repo_json: dict[str, Any],
    harbor_base_url: str,
    origin_project: str,
    project_inventory_id: str,
) -> HarborRepositoryInventory:
    """Parse a single Harbor repository list entry within a project.

    The repository's ``name`` is ``project/repository-path`` — the first path
    segment must exactly match ``origin_project``.  ``repository_path`` is the
    relative ``project/team/repo`` path after that first segment.  Structural
    errors raise ``ValueError``.
    """
    if not isinstance(repo_json, dict):
        raise ValueError(
            f"harbor repository entry must be an object, "
            f"got {type(repo_json).__name__}"
        )
    name = _require_name_str(repo_json, "name")
    if "/" not in name:
        raise ValueError(
            f"harbor repository name must be project/repository-path"
        )

    project_component, sep, repository_path = name.partition("/")
    if not sep or not repository_path:
        raise ValueError(
            f"harbor repository name '{name}' has an empty component"
        )
    if project_component != origin_project:
        raise ValueError(
            f"harbor repository '{name}' first segment "
            f"'{project_component}' does not match project "
            f"'{origin_project}'"
        )
    if len(name) > _MAX_REPOSITORY_NAME_LEN:
        raise ValueError(
            f"harbor repository name '{name}' exceeds maximum length of "
            f"{_MAX_REPOSITORY_NAME_LEN}"
        )

    # Validate the full name first so nested project/team/repo paths are
    # checked as one canonical identity before we build the URI.
    _validate_repository_name(name, origin_project, "harbor repository name")

    repository_uri = oci_repository_uri(harbor_base_url, name)

    artifact_count = _nullable_non_neg_int(
        repo_json, "artifact_count", f"harbor repository '{name}'"
    )
    pull_count = _nullable_non_neg_int(
        repo_json, "pull_count", f"harbor repository '{name}'"
    )
    provider_ref = _nullable_str(
        repo_json, "id", f"harbor repository '{name}'"
    )

    return HarborRepositoryInventory(
        id=stable_id("hr", repository_uri),
        project_id=project_inventory_id,
        repository_uri=repository_uri,
        repository_path=repository_path,
        artifact_count=artifact_count,
        pull_count=pull_count,
        provider_external_ref=provider_ref,
    )


def _validate_repository_name(
    name: str, origin_project: str, subject: str,
) -> None:
    """Validate a full ``project/repository`` name as canonical path segments.

    Requires at least two non-empty segments, no empty/dot/URI-syntax or
    separator characters in any segment, and that the first segment exactly
    matches ``origin_project``.
    """
    if name != name.strip():
        raise ValueError(f"{subject} must not have leading or trailing whitespace")
    segments = name.split("/")
    if len(segments) < 2:
        raise ValueError(f"{subject} must contain a repository segment")
    if any(not seg for seg in segments):
        raise ValueError(f"{subject} must not contain empty segments")
    if any(seg in (".", "..") for seg in segments):
        raise ValueError(f"{subject} must not contain '.' or '..' segments")
    if segments[0] != origin_project:
        raise ValueError(
            f"{subject} first segment '{segments[0]}' does not match "
            f"project '{origin_project}'"
        )
    for seg in segments[1:]:
        _validate_oci_segment(seg, f"{subject} segment '{seg}'")


# ---------------------------------------------------------------------------
# Artifact parser
# ---------------------------------------------------------------------------

def parse_artifact(
    artifact_json: dict[str, Any],
    repository_name: str,
    application_id: str | None,
    harbor_base_url: str,
) -> Artifact:
    """Parse a Harbor artifact response into an Artifact model."""
    digest = _require_str(artifact_json, "digest")

    if not digest.startswith("sha256:"):
        raise ValueError(
            f"artifact[{artifact_json.get('id', '?')}].digest unsupported "
            f"algorithm: {digest[:32]}..."
        )
    digest_algorithm = "sha256"
    digest_hex = digest[7:]
    if len(digest_hex) != 64 or not all(c in "0123456789abcdef" for c in digest_hex):
        raise ValueError(
            f"artifact[{artifact_json.get('id', '?')}].digest invalid hex"
        )

    repository_uri = oci_repository_uri(harbor_base_url, repository_name)

    media_type = artifact_json.get("media_type")
    artifact_type = artifact_json.get("type", "IMAGE")
    if not isinstance(artifact_type, str):
        raise ValueError(
            f"artifact[{artifact_json.get('id', '?')}].type must be string"
        )
    kind = _map_artifact_kind(media_type, artifact_type)

    extra = artifact_json.get("extra_attrs", {}) or {}
    if not isinstance(extra, dict):
        raise ValueError(
            f"artifact[{artifact_json.get('id', '?')}].extra_attrs must be an object"
        )

    platform_os = extra.get("os") or None
    platform_arch = extra.get("architecture") or None

    size_bytes_raw = artifact_json.get("size")
    size_bytes = None
    if size_bytes_raw is not None:
        if isinstance(size_bytes_raw, bool) or not isinstance(size_bytes_raw, int):
            raise ValueError(
                f"artifact[{artifact_json.get('id', '?')}].size must be an integer"
            )
        if size_bytes_raw < 0:
            raise ValueError(
                f"artifact[{artifact_json.get('id', '?')}].size must be >= 0"
            )
        size_bytes = size_bytes_raw

    # Stable ID from digest + platform.
    seed = f"{repository_uri}:{digest_algorithm}:{digest_hex}"
    if platform_os:
        seed += f":{platform_os}"
    if platform_arch:
        seed += f":{platform_arch}"
    artifact_id = stable_id("art", seed)

    return Artifact(
        id=artifact_id,
        application_id=application_id,
        repository_uri=repository_uri,
        digest_algorithm=digest_algorithm,
        digest_hex=digest_hex,
        media_type=media_type,
        artifact_kind=kind,
        platform_os=platform_os,
        platform_arch=platform_arch,
        size_bytes=size_bytes,
    )


# ---------------------------------------------------------------------------
# Tag parser
# ---------------------------------------------------------------------------

def parse_tags(
    artifact_json: dict[str, Any],
    artifact_id: str,
    repository_uri: str,
    observed_at: str | None = None,
) -> list[ArtifactTag]:
    """Extract tag current-bindings from an artifact response.

    Returns a list of ArtifactTag models.
    Structural errors raise ValueError — no silent skip.
    """
    tags = artifact_json.get("tags")
    if tags is None:
        return []
    if not isinstance(tags, list):
        raise ValueError(
            f"artifact[{artifact_json.get('id', '?')}].tags must be a list, "
            f"got {type(tags).__name__}"
        )

    results: list[ArtifactTag] = []
    for i, tag_entry in enumerate(tags):
        if not isinstance(tag_entry, dict):
            raise ValueError(
                f"artifact[{artifact_json.get('id', '?')}].tags[{i}] "
                f"must be an object, got {type(tag_entry).__name__}"
            )
        tag_name = tag_entry.get("name")
        if not tag_name or not isinstance(tag_name, str):
            raise ValueError(
                f"artifact[{artifact_json.get('id', '?')}].tags[{i}].name "
                f"missing or not a string"
            )
        tag_name = tag_name.strip()
        if not tag_name:
            raise ValueError(
                f"artifact[{artifact_json.get('id', '?')}].tags[{i}].name "
                f"must not be empty or whitespace-only"
            )
        push_time = tag_entry.get("push_time") or tag_entry.get("pull_time") or observed_at
        if not push_time:
            from ..shared import utcnow
            push_time = utcnow()
        results.append(ArtifactTag(
            artifact_id=artifact_id,
            repository_uri=repository_uri,
            tag=tag_name,
            observed_at=push_time,
        ))

    return results


# ---------------------------------------------------------------------------
# Vulnerability parser (Harbor native scan overview)
# ---------------------------------------------------------------------------

def parse_vulnerability_summary(
    artifact_json: dict[str, Any],
    artifact_id: str,
) -> VulnerabilityObservation | None:
    """Extract the Harbor native vulnerability scan overview.

    Returns a VulnerabilityObservation or None if no scan data is present.
    Severity counts must be non-negative integers — float or bool rejected.
    """
    scan_overview = artifact_json.get("scan_overview", {}) or {}
    if not isinstance(scan_overview, dict):
        raise ValueError(
            f"artifact[{artifact_json.get('id', '?')}].scan_overview "
            f"must be an object"
        )
    if not scan_overview:
        return None

    for key, scan_data in scan_overview.items():
        if "vulnerability" not in key:
            continue
        if not isinstance(scan_data, dict):
            raise ValueError(
                f"artifact[{artifact_json.get('id', '?')}].scan_overview "
                f"entry must be an object"
            )
        summary = scan_data.get("summary", {})
        summary_data = summary.get("summary", summary)

        return VulnerabilityObservation(
            artifact_id=artifact_id,
            scan_status=scan_data.get("scan_status"),
            severity=scan_data.get("severity"),
            total=_require_non_neg_int(summary, "total", 0),
            fixable=_require_non_neg_int(summary, "fixable", 0),
            critical=_severity_count(summary_data, "Critical"),
            high=_severity_count(summary_data, "High"),
            medium=_severity_count(summary_data, "Medium"),
            low=_severity_count(summary_data, "Low"),
            report_id=scan_data.get("report_id"),
            start_time=scan_data.get("start_time"),
            end_time=scan_data.get("end_time"),
        )

    return None


# ---------------------------------------------------------------------------
# Accessory parser
# ---------------------------------------------------------------------------

def parse_accessories(
    accessories_json: list[dict[str, Any]],
    parent_artifact_id: str,
) -> list[AccessoryObservation]:
    """Parse Harbor accessory records into AccessoryObservation models.

    Accessories are provider observation metadata only — Slice 2 does
    NOT populate evidence_records from them.
    """
    if not isinstance(accessories_json, list):
        raise ValueError(
            f"accessories must be a list, got {type(accessories_json).__name__}"
        )

    results: list[AccessoryObservation] = []
    for i, acc in enumerate(accessories_json):
        if not isinstance(acc, dict):
            raise ValueError(
                f"accessories[{i}] must be an object, got {type(acc).__name__}"
            )
        acc_digest = acc.get("digest")
        if not acc_digest or not isinstance(acc_digest, str):
            raise ValueError(
                f"accessories[{i}].digest missing or not a string"
            )
        # Validate digest format strictly.
        if not acc_digest.startswith("sha256:"):
            raise ValueError(
                f"accessories[{i}].digest must start with sha256:, "
                f"got {acc_digest[:20]}..."
            )
        hex_part = acc_digest[7:]
        if len(hex_part) != 64 or not all(c in "0123456789abcdef" for c in hex_part):
            raise ValueError(
                f"accessories[{i}].digest must be sha256:<64-hex>, "
                f"got {acc_digest[:30]}..."
            )
        acc_type = acc.get("type")
        if not acc_type or not isinstance(acc_type, str):
            raise ValueError(
                f"accessories[{i}].type missing or not a string"
            )
        size_raw = acc.get("size")
        size = None
        if size_raw is not None:
            if isinstance(size_raw, bool) or not isinstance(size_raw, int):
                raise ValueError(
                    f"accessories[{i}].size must be an integer"
                )
            size = size_raw
        created_at = acc.get("creation_time")

        results.append(AccessoryObservation(
            parent_artifact_id=parent_artifact_id,
            accessory_digest=acc_digest,
            accessory_type=acc_type,
            size=size,
            observed_at=created_at,
        ))

    return results


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_str(obj: dict[str, Any], key: str) -> str:
    val = obj.get(key)
    if val is None:
        raise ValueError(f"missing required field: {key}")
    if not isinstance(val, str):
        raise ValueError(
            f"field '{key}' must be a string, got {type(val).__name__}"
        )
    stripped = val.strip()
    if not stripped:
        raise ValueError(f"field '{key}' must not be empty")
    return stripped


def _require_name_str(obj: dict[str, Any], key: str) -> str:
    """Return a required string field WITHOUT silently stripping.

    Name fields are validated as canonical path segments by the caller; the
    raw value is preserved so an attacker-writing value with surrounding
    whitespace cannot silently alias a different provider name.
    """
    val = obj.get(key)
    if val is None:
        raise ValueError(f"missing required field: {key}")
    if not isinstance(val, str):
        raise ValueError(
            f"field '{key}' must be a string, got {type(val).__name__}"
        )
    if not val:
        raise ValueError(f"field '{key}' must not be empty")
    return val


def _nullable_str(obj: dict[str, Any], key: str, subject: str) -> str | None:
    """Return an optional non-empty string field, else None.

    Provider-private numeric IDs (e.g. Harbor's integer ``project_id``) are
    stored only as the display-only ``provider_external_ref``; ints are
    stringified, never used as platform keys.
    """
    val = obj.get(key)
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(
            f"{subject}.{key} must be a string or number, got bool"
        )
    if isinstance(val, int):
        return str(val)
    if not isinstance(val, str):
        raise ValueError(
            f"{subject}.{key} must be a string or number, "
            f"got {type(val).__name__}"
        )
    stripped = val.strip()
    if not stripped:
        return None
    return stripped


def _nullable_non_neg_int(
    obj: dict[str, Any], key: str, subject: str,
) -> int | None:
    """Return an optional non-negative integer field, else None.

    Bools and non-integer floats are rejected — never silently coerced.
    """
    val = obj.get(key)
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"{subject}.{key} must be an integer, got bool")
    if isinstance(val, (int, float)):
        if isinstance(val, float) and not val.is_integer():
            raise ValueError(
                f"{subject}.{key} must be an integer, got float {val}"
            )
        ival = int(val)
        if ival < 0:
            raise ValueError(f"{subject}.{key} must be >= 0, got {ival}")
        return ival
    raise ValueError(
        f"{subject}.{key} must be a number, got {type(val).__name__}"
    )


def _require_non_neg_int(obj: dict[str, Any], key: str, default: int) -> int:
    val = obj.get(key, default)
    if isinstance(val, bool):
        raise ValueError(f"'{key}' must be an integer, got bool")
    if not isinstance(val, (int, float)):
        raise ValueError(f"'{key}' must be a number, got {type(val).__name__}")
    if isinstance(val, float) and not val.is_integer():
        raise ValueError(f"'{key}' must be an integer, got float {val}")
    ival = int(val)
    if ival < 0:
        raise ValueError(f"'{key}' must be >= 0, got {ival}")
    return ival


def _map_artifact_kind(media_type: str | None, artifact_type: str) -> str:
    if media_type is None:
        return "ociImage"
    if "image.index" in media_type:
        return "ociImageIndex"
    if "image.manifest" in media_type:
        return "ociImage"
    if "cosign" in media_type.lower():
        return "ociReferrer"
    return "ociImage"


def _severity_count(summary_data: Any, key: str) -> int:
    """Strict severity count: bool, negative, non-integer, non-number → raise."""
    if not isinstance(summary_data, dict):
        raise ValueError(
            f"scan_overview severity summary must be an object, "
            f"got {type(summary_data).__name__}"
        )
    val = summary_data.get(key, 0)
    if isinstance(val, bool):
        raise ValueError(
            f"scan_overview severity '{key}' must be an integer, got bool"
        )
    if isinstance(val, (int, float)):
        if isinstance(val, float) and not val.is_integer():
            raise ValueError(
                f"scan_overview severity '{key}' must be an integer, "
                f"got float {val}"
            )
        ival = int(val)
        if ival < 0:
            raise ValueError(
                f"scan_overview severity '{key}' must be >= 0, got {ival}"
            )
        return ival
    raise ValueError(
        f"scan_overview severity '{key}' must be a number, "
        f"got {type(val).__name__}"
    )
