"""Resolve the application repository from already verified CRL Buildx statements."""

import re
from typing import Any

from .provenance import INTOTO_STATEMENT_TYPES

BUILDX_V2 = "https://cyberresilience.local/buildtypes/docker-buildx/v2"
_PLATFORM = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}(/[a-z0-9][a-z0-9_.-]{0,31}){1,2}")
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _relative(path: object) -> bool:
    return (isinstance(path, str) and 0 < len(path) <= 1024
            and not re.search(r"[\\\x00-\x1f\x7f]", path)
            and all(part not in ("", ".", "..") for part in path.split("/")))


def _source_repository(params: Any) -> str | None:
    if not isinstance(params, dict) or set(params) != {"source", "context", "dockerfile", "platforms"}:
        return None
    source = params["source"]
    if not isinstance(source, dict) or source.keys() - {"repository", "ref"}:
        return None
    if "ref" in source and (not isinstance(source["ref"], str) or not re.fullmatch(
            r"refs/(?:heads|tags)/[^\s\x00-\x1f\x7f]{1,512}", source["ref"])):
        return None
    if params["context"] != "." and not _relative(params["context"]):
        return None
    platforms = params["platforms"]
    if (not _relative(params["dockerfile"]) or not isinstance(platforms, list) or not platforms
            or not all(isinstance(p, str) and _PLATFORM.fullmatch(p) for p in platforms)
            or len(set(platforms)) != len(platforms)):
        return None
    repo = source.get("repository")
    return repo if isinstance(repo, str) and repo else None


def buildx_claim(statement: dict[str, Any], trusted_builder: str | None,
                 candidates: set[tuple[str, str]]) -> tuple[str, str] | str | None:
    """Return a verified dependency identity, a blocking reason, or no applicable rule."""
    predicate = statement["predicate"]
    build = predicate["buildDefinition"]
    if (not trusted_builder or build["buildType"] != BUILDX_V2
            or predicate["runDetails"]["builder"]["id"] != trusted_builder):
        return None
    repo = _source_repository(build.get("externalParameters"))
    if (not repo or statement["_type"] not in INTOTO_STATEMENT_TYPES
            or len(statement["subject"]) != 1 or statement["subject"][0]["name"].startswith("oci://")):
        return "invalid_declaration"
    commits = set()
    for dep in build.get("resolvedDependencies") or []:
        if dep.get("uri") != repo:
            continue
        sha = (dep.get("digest") or {}).get("gitCommit")
        if not isinstance(sha, str) or not _COMMIT.fullmatch(sha) or (repo, sha) not in candidates:
            return "source_mismatch"
        commits.add(sha)
    if not commits:
        return "source_mismatch"
    if len(commits) != 1 or any(uri == repo and sha not in commits for uri, sha in candidates):
        return "conflicting_sources"
    return repo, commits.pop()


def resolve_primary_source(claims: dict[str, tuple[str, str] | str | None]) -> dict[str, Any]:
    identities = {value for value in claims.values() if isinstance(value, tuple)}
    reasons = {value for value in claims.values() if isinstance(value, str)}
    if len(identities) > 1 or "conflicting_sources" in reasons:
        return {"status": "candidate", "reason": "conflicting_sources"}
    if reasons or not identities:
        return {"status": "candidate", "reason": min(reasons) if reasons else "no_trusted_declaration"}
    repo, sha = identities.pop()
    return {"status": "verified", "repositoryUri": repo, "commitSha": sha,
            "evidenceIds": sorted(eid for eid, value in claims.items() if value == (repo, sha))}
