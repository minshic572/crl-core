from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs

from . import database
from .evidence_types import VULN_PREDICATE
from .api_evidence import application_card_summaries
from .api_presentation import (
    _build_crl_observation_attestation,
    _build_origin_response,
    _build_upstream_declaration,
    _extract_vulnerabilities,
    _never_run_target,
    _registry_presence_from_baseline,
    _safe_external_url_with_origin,
    _split_tags,
)
from .api_queries import (
    _expected_basis_for_attestation,
    _get_object_store,
    _provider_origins,
    _read_evidence_statement,
    _trusted_vendor_display_names,
)
from .api_validation import _HttpError, _normalize_digest_query
from .application_identity import (
    DEFAULT_APPLICATION,
    is_simple_application_slug,
    is_valid_application_key,
)
from .dsse_parser import redact_link_a_dq_fields
from .operations.queue import REPOSITORY_STATUS_VALUES
from .shared import parse_canonical_oci_repository_uri as _parse_oci_uri
from .shared import stable_id as _stable_id
from .validation import validate_commit_sha

# The substring filters use a parameterised LIKE with an explicit ESCAPE so
# ``%`` / ``_`` / ``\`` in user input match literally and can never widen the
# match (no injection, no unintended wildcard expansion).
_LIKE_ESCAPE_CHAR = "\\"


def _escape_like_pattern(value: str) -> str:
    """Escape ``%``, ``_`` and the escape character itself for LIKE ... ESCAPE."""
    return (
        value.replace(_LIKE_ESCAPE_CHAR, _LIKE_ESCAPE_CHAR * 2)
        .replace("%", _LIKE_ESCAPE_CHAR + "%")
        .replace("_", _LIKE_ESCAPE_CHAR + "_")
    )


class CatalogEndpoints:
    # ---- applications -----------------------------------------------------

    def _applications(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                rows = conn.execute(
                    "SELECT a.id, a.slug, a.created_at, "
                    "       r.canonical_uri AS repo_uri, r.provider, r.web_url "
                    "FROM applications a "
                    "LEFT JOIN repositories r ON r.application_id = a.id "
                    "ORDER BY a.slug"
                ).fetchall()
                scope_counts = {
                    row["application"]: row["n"]
                    for row in conn.execute(
                        "SELECT application, COUNT(*) AS n "
                        "FROM scope_repositories GROUP BY application"
                    ).fetchall()
                }
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query applications")

        apps: dict[str, dict[str, Any]] = {}
        for row in rows:
            aid = row["id"]
            if aid not in apps:
                slug = row["slug"]
                apps[aid] = {
                    "id": aid,
                    "slug": slug,
                    "displayName": slug,
                    "createdAt": row["created_at"],
                    "system": slug == DEFAULT_APPLICATION,
                    "legacy": slug != DEFAULT_APPLICATION
                    and not is_simple_application_slug(slug)
                    and is_valid_application_key(slug),
                    "scopeRepositoryCount": scope_counts.get(slug, 0),
                    "repositories": [],
                }
            if row["repo_uri"]:
                apps[aid]["repositories"].append({
                    "canonicalUri": row["repo_uri"],
                    "provider": row["provider"],
                    "webUrl": _safe_external_url_with_origin(
                        row["web_url"],
                        _provider_origins(row["provider"], self.config)),
                })

        if DEFAULT_APPLICATION not in {a["slug"] for a in apps.values()}:
            apps[_stable_id("app", DEFAULT_APPLICATION)] = {
                "id": _stable_id("app", DEFAULT_APPLICATION),
                "slug": DEFAULT_APPLICATION,
                "displayName": DEFAULT_APPLICATION,
                "createdAt": "",
                "system": True,
                "legacy": False,
                "scopeRepositoryCount": scope_counts.get(
                    DEFAULT_APPLICATION, 0),
                "repositories": [],
            }

        result = {"applications": list(apps.values())}
        self._json_response(200, result, body)

    def _repositories(self, body: bool) -> None:
        """Read-only OCI scope Repository projection (management read face)."""
        allowed = {"uri", "path", "application", "status", "limit", "offset"}
        params: dict[str, str] = {}
        if "?" in self.path:
            parsed = parse_qs(self.path.split("?", 1)[1], keep_blank_values=False)
            for key, values in parsed.items():
                if key not in allowed:
                    raise _HttpError(400, "bad_request",
                                     f"unknown query parameter: {key}")
                if len(values) > 1:
                    raise _HttpError(400, "bad_request",
                                     f"duplicate query parameter: {key}")
                params[key] = values[0]

        uri = params.get("uri")
        if uri is not None:
            try:
                uri = _parse_oci_uri(uri)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "uri must be a canonical OCI repository URI")
        path = params.get("path")
        if path is not None and (not path or len(path) > 512):
            raise _HttpError(400, "bad_request", "path is invalid")
        application = params.get("application")
        if application is not None and (not application
                                        or len(application) > 512):
            raise _HttpError(400, "bad_request", "application is invalid")
        status = params.get("status")
        if status is not None and status not in REPOSITORY_STATUS_VALUES:
            raise _HttpError(400, "bad_request", "status is invalid")

        limit = 200
        if "limit" in params:
            try:
                limit = int(params["limit"])
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "limit must be an integer")
            if limit < 1 or limit > 200:
                raise _HttpError(400, "bad_request", "limit must be 1-200")
        offset = 0
        if "offset" in params:
            try:
                offset = int(params["offset"])
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "offset must be an integer")
            if offset < 0 or offset > 10_000:
                raise _HttpError(400, "bad_request",
                                 "offset must be 0-10000")

        query = (
            "SELECT repository_uri, adapter_id, application, status, "
            "managed_at FROM scope_repositories WHERE 1=1")
        sql_params: list[Any] = []
        if uri is not None:
            query += " AND repository_uri = ?"
            sql_params.append(uri)
        if path is not None:
            query += " AND repository_uri LIKE ? ESCAPE '\\'"
            sql_params.append(f"%{_escape_like_pattern(path)}%")
        if application is not None:
            query += " AND application = ?"
            sql_params.append(application)
        if status is not None:
            query += " AND status = ?"
            sql_params.append(status)
        query += " ORDER BY repository_uri ASC LIMIT ? OFFSET ?"
        sql_params.extend([limit, offset])

        try:
            with database.open_connection(self.db_path) as conn:
                rows = conn.execute(query, sql_params).fetchall()
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query repositories")

        items = []
        for row in rows:
            repository_uri = row["repository_uri"]
            items.append({
                "uri": repository_uri,
                "path": repository_uri.split("://", 1)[-1].partition("/")[2],
                "application": row["application"],
                "status": row["status"],
                "adapterId": row["adapter_id"],
                "managedAt": row["managed_at"],
            })
        self._json_response(
            200, {"items": items, "limit": limit, "offset": offset}, body)

    # ---- revisions --------------------------------------------------------

    def _revisions(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                repo = self._query_param("repository")
                commit = self._query_param("commit")

                if commit is not None:
                    try:
                        validate_commit_sha(commit)
                    except ValueError as exc:
                        raise _HttpError(400, "bad_request", str(exc))

                query = (
                    "SELECT sr.id, sr.commit_sha, sr.ref, sr.committed_at, "
                    "       r.canonical_uri AS repo_uri, r.provider, r.web_url, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM source_revisions sr "
                    "JOIN repositories r ON r.id = sr.repository_id "
                    "LEFT JOIN applications a ON a.id = r.application_id "
                )
                params: list[str] = []
                conditions: list[str] = []

                if repo:
                    conditions.append("r.canonical_uri LIKE ?")
                    params.append(f"%{repo}%")
                if commit:
                    conditions.append("sr.commit_sha = ?")
                    params.append(commit)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY sr.committed_at DESC LIMIT 200"

                rows = conn.execute(query, params).fetchall()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query revisions")

        revisions = []
        for row in rows:
            revisions.append({
                "id": row["id"],
                "commitSha": row["commit_sha"],
                "ref": row["ref"],
                "committedAt": row["committed_at"],
                "repository": {
                    "canonicalUri": row["repo_uri"],
                    "provider": row["provider"],
                    "webUrl": _safe_external_url_with_origin(
                        row["web_url"], _provider_origins(row["provider"], self.config)),
                },
                "application": {
                    "slug": row["app_slug"],
                    "displayName": row["app_name"],
                },
            })

        result = {"revisions": revisions, "limit": 200}
        self._json_response(200, result, body)

    # ---- artifacts --------------------------------------------------------

    def _artifacts(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                repo = self._query_param("repository")
                digest = self._query_param("digest")

                if digest is not None:
                    digest = _normalize_digest_query(digest)

                query = (
                    "SELECT ar.id, ar.repository_uri, ar.digest_algorithm, "
                    "       ar.digest_hex, ar.media_type, ar.artifact_kind, "
                    "       ar.platform_os, ar.platform_arch, ar.size_bytes, "
                    "       ar.last_seen_at, "
                    "       GROUP_CONCAT(at.tag, ', ') AS tags, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM artifacts ar "
                    "LEFT JOIN artifact_tags at ON at.artifact_id = ar.id "
                    "LEFT JOIN applications a ON a.id = ar.application_id "
                )
                params: list[str] = []
                conditions: list[str] = []

                if repo:
                    conditions.append("ar.repository_uri LIKE ?")
                    params.append(f"%{repo}%")
                if digest:
                    conditions.append("ar.digest_hex = ?")
                    params.append(digest)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += (" GROUP BY ar.id, ar.repository_uri, ar.digest_algorithm, "
                          "ar.digest_hex, ar.media_type, ar.artifact_kind, "
                          "ar.platform_os, ar.platform_arch, ar.size_bytes, "
                          "ar.last_seen_at "
                          "ORDER BY ar.id LIMIT 200")

                rows = conn.execute(query, params).fetchall()

                # Fetch vulnerability summaries from signed evidence attestations.
                # Harbor native vulnerability observations are NOT used — all
                # vulnerability data must come from signed evidence attestations.
                art_ids = [r["id"] for r in rows]
                analysis_map = application_card_summaries(conn, art_ids)
                vuln_map: dict[str, Any] = {}
                acc_map: dict[str, list[dict[str, Any]]] = {}
                origin_map: dict[str, dict[str, Any]] = {}
                crl_obs_att_map: dict[str, dict[str, Any]] = {}
                if art_ids:
                    placeholders = ",".join("?" for _ in art_ids)
                    # Fetch artifact origins (Phase A).
                    origin_rows = conn.execute(
                        f"SELECT artifact_id, origin_class, origin_reference_json, "
                        f"origin_verification_status, origin_verification_reason, "
                        f"observed_at "
                        f"FROM artifact_origins "
                        f"WHERE artifact_id IN ({placeholders})",
                        art_ids,
                    ).fetchall()
                    for or_ in origin_rows:
                        origin_map[or_["artifact_id"]] = _build_origin_response(or_)

                    # External-Origin Phase 6: server-side Evidence Level +
                    # verified Origin-path projection (design §9.2/§10.1).  The
                    # level is computed by the single shared calculator — never
                    # re-derived in the browser.
                    from .evidence_level import compute_evidence_snapshot
                    display_names = _trusted_vendor_display_names(self.config)
                    level_basis = _expected_basis_for_attestation(self.config)
                    level_store = _get_object_store(self)
                    evidence_snapshot_map: dict[str, dict[str, Any]] = {}
                    for _art_id in art_ids:
                        evidence_snapshot_map[_art_id] = compute_evidence_snapshot(
                            conn, _art_id, display_names=display_names,
                            basis=level_basis, store=level_store)

                    # External-Origin Phase 3: latest append-only upstream
                    # declaration + total history count per artifact (design
                    # §9.5).  The full declaration history is never pulled into
                    # Python: the count is aggregated in SQL and only the latest
                    # row per artifact is selected via a window function (bounded
                    # to one row per artifact, ≤ the 200-row artifact page).
                    # Ordering is resolved on the same row (declared_at DESC,
                    # id DESC).
                    decl_counts = conn.execute(
                        f"SELECT artifact_id, COUNT(*) AS n "
                        f"FROM upstream_origin_declarations "
                        f"WHERE artifact_id IN ({placeholders}) "
                        f"GROUP BY artifact_id",
                        art_ids,
                    ).fetchall()
                    decl_count_map: dict[str, int] = {
                        drow["artifact_id"]: drow["n"] for drow in decl_counts
                    }
                    latest_decl_rows = conn.execute(
                        f"SELECT artifact_id, id, upstream_id, "
                        f"source_registry, source_repository, source_digest, "
                        f"declaration_method, inference_method, actor_type, "
                        f"actor_id, authentication_method, "
                        f"verification_status, verification_reason, "
                        f"manifest_sha256, declared_at, verified_at "
                        f"FROM ("
                        f"  SELECT artifact_id, id, upstream_id, "
                        f"  source_registry, source_repository, source_digest, "
                        f"  declaration_method, inference_method, actor_type, "
                        f"  actor_id, authentication_method, "
                        f"  verification_status, verification_reason, "
                        f"  manifest_sha256, declared_at, verified_at, "
                        f"  ROW_NUMBER() OVER (PARTITION BY artifact_id "
                        f"    ORDER BY declared_at DESC, id DESC) AS rn "
                        f"  FROM upstream_origin_declarations "
                        f"  WHERE artifact_id IN ({placeholders})"
                        f") WHERE rn = 1",
                        art_ids,
                    ).fetchall()
                    latest_decl_map: dict[str, dict[str, Any]] = {
                        drow["artifact_id"]: _build_upstream_declaration(drow)
                        for drow in latest_decl_rows
                    }

                    from .per_evidence_verification import (
                        crl_observation_attestation_projection,
                    )
                    crl_att_basis = _expected_basis_for_attestation(self.config)
                    crl_att_store = _get_object_store(self)
                    for _aid in art_ids:
                        projection = crl_observation_attestation_projection(
                            conn, _aid, basis=crl_att_basis,
                            object_store=crl_att_store)
                        if projection.get("hasAttempt"):
                            crl_obs_att_map[_aid] = (
                                _build_crl_observation_attestation(projection))

                    # Fetch the latest verified vuln attestation per artifact.
                    vuln_ev_rows = conn.execute(
                        f"SELECT er.artifact_id, er.statement_storage_uri, "
                        f"er.producer_id, er.producer_name, er.producer_version, "
                        f"er.observed_at, er.discovery_method, "
                        f"er.signature_profile, er.signature_identity "
                        f"FROM evidence_records er "
                        f"WHERE er.artifact_id IN ({placeholders}) "
                        f"AND er.predicate_type = ? "
                        f"AND er.status = 'verified' "
                        f"AND er.last_seen_at = ("
                        f"  SELECT MAX(last_seen_at) FROM evidence_records "
                        f"  WHERE artifact_id = er.artifact_id "
                        f"  AND predicate_type = ? "
                        f"  AND status = 'verified'"
                        f")",
                        (*art_ids, VULN_PREDICATE, VULN_PREDICATE),
                    ).fetchall()

                    store = _get_object_store(self)
                    for ev_row in vuln_ev_rows:
                        aid = ev_row["artifact_id"]
                        try:
                            stmt = _read_evidence_statement(
                                store, ev_row["statement_storage_uri"])
                        except Exception:
                            continue
                        cves = _extract_vulnerabilities(
                            stmt,
                            ev_row["producer_id"],
                            ev_row["producer_name"],
                            ev_row["producer_version"],
                            ev_row["observed_at"],
                            ev_row["discovery_method"],
                        )
                        total = len(cves)
                        critical = sum(1 for c in cves if c.get("severity") == "Critical")
                        high = sum(1 for c in cves if c.get("severity") == "High")
                        medium = sum(1 for c in cves if c.get("severity") == "Medium")
                        low = sum(1 for c in cves if c.get("severity") == "Low")
                        fixable = sum(1 for c in cves if c.get("fixable"))
                        top_severity = "None"
                        if cves:
                            for s in ("Critical", "High", "Medium", "Low"):
                                if any(c.get("severity") == s for c in cves):
                                    top_severity = s
                                    break
                        vuln_map[aid] = {
                            "scanStatus": "Success" if total > 0 else "NoEvidence",
                            "severity": top_severity,
                            "total": total,
                            "fixable": fixable,
                            "critical": critical,
                            "high": high,
                            "medium": medium,
                            "low": low,
                            "reportId": None,
                            "observedAt": ev_row["observed_at"],
                            "sourceProvider": "evidence",
                            "isEvidence": True,
                            "signatureProfile": ev_row["signature_profile"],
                            "signatureIdentity": ev_row["signature_identity"],
                        }
                    # Accessories remain from Harbor native observations for now.
                    acc_rows = conn.execute(
                        f"SELECT parent_artifact_id, accessory_digest, accessory_type, "
                        f"size_bytes, observed_at "
                        f"FROM artifact_accessory_observations "
                        f"WHERE parent_artifact_id IN ({placeholders})",
                        art_ids,
                    ).fetchall()
                    for ar in acc_rows:
                        aid = ar["parent_artifact_id"]
                        if aid not in acc_map:
                            acc_map[aid] = []
                        acc_map[aid].append({
                            "digest": ar["accessory_digest"],
                            "type": ar["accessory_type"],
                            "sizeBytes": ar["size_bytes"],
                            "observedAt": ar["observed_at"],
                            "sourceProvider": "harbor",
                            "isEvidence": False,
                            "verified": False,
                        })

                    # Registry presence: the authoritative Tier 0 baseline
                    # (baseline-advancing ``repository_observations``) per
                    # repository, the same observation model the batch planner
                    # uses.  The latest baseline row's ``detail_code`` is read so
                    # an authoritative ``absent`` is never inverted to
                    # ``present``.  Exact repository match on the canonical URI —
                    # never a legacy Harbor ``sync_runs`` row and never a
                    # substring.
                    repo_baseline_map: dict[str, Any] = {}
                    repo_uris = sorted({r["repository_uri"] for r in rows})
                    if repo_uris:
                        from .registry_presence import (
                            latest_baselines as _latest_baselines,
                        )
                        repo_baseline_map = _latest_baselines(conn, repo_uris)

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query artifacts")

        artifacts = []
        for row in rows:
            art = {
                "id": row["id"],
                "artifactId": row["id"],
                "repositoryUri": row["repository_uri"],
                "digest": f"{row['digest_algorithm']}:{row['digest_hex']}",
                "mediaType": row["media_type"],
                "artifactKind": row["artifact_kind"],
                "platformOs": row["platform_os"],
                "platformArch": row["platform_arch"],
                "sizeBytes": row["size_bytes"],
                "tags": _split_tags(row["tags"]),
                "sourceProvider": "harbor",
                "application": {
                    "slug": row["app_slug"],
                    "displayName": row["app_name"],
                },
            }
            last_seen = row["last_seen_at"]
            art["registryPresence"] = _registry_presence_from_baseline(
                last_seen, repo_baseline_map.get(row["repository_uri"]))
            aid = row["id"]
            if aid in analysis_map:
                art["applicationAnalysis"] = analysis_map[aid]
            if aid in vuln_map:
                art["vulnerability"] = vuln_map[aid]
            if aid in acc_map:
                art["accessories"] = acc_map[aid]
            if aid in origin_map:
                art["origin"] = origin_map[aid]
            # External-Origin Phase 6: merge the server-computed Evidence Level,
            # verified Origin paths and primary vendor into the artifact view
            # (design §10.1).  ``promotionAllowed`` is always False.  The list
            # exposes the same vendorSignerState contract as the detail so the
            # unknown-signer / execution-error copy is reachable from the list
            # (structural-review P2-3).
            snapshot = evidence_snapshot_map.get(aid)
            if snapshot is not None:
                art["evidenceLevel"] = snapshot["evidenceLevel"]
                art["promotionAllowed"] = snapshot["promotionAllowed"]
                art["vendorSignerState"] = snapshot["vendorSignerState"]
                if "origin" in art and art["origin"] is not None:
                    art["origin"]["verifiedPaths"] = snapshot["verifiedOriginPaths"]
                    art["origin"]["verifiedPathCount"] = snapshot["verifiedPathCount"]
                    art["origin"]["verifiedPathsTruncated"] = snapshot["verifiedPathsTruncated"]
                    art["origin"]["primaryVendor"] = snapshot["primaryVendor"]
            if aid in latest_decl_map:
                art["upstreamDeclaration"] = latest_decl_map[aid]
                art["upstreamDeclarationHistoryCount"] = decl_count_map.get(
                    aid, 0)
            if aid in crl_obs_att_map:
                art["crlObservationAttestation"] = crl_obs_att_map[aid]
            artifacts.append(art)

        result = {"artifacts": artifacts, "limit": 200}
        self._json_response(200, result, body)

    # ---- builds ------------------------------------------------------------

    def _builds(self, body: bool) -> None:
        from .evidence_importer import (
            TRUSTED_BUILD_LINK_SOURCES,
            build_attribution_matches,
            build_attribution_relation,
            load_build_attribution,
        )

        try:
            with database.open_connection(self.db_path) as conn:
                revision = self._query_param("revision")

                query = (
                    "SELECT b.id, b.repository_id, b.revision_id, "
                    "       b.provider, b.external_run_id, b.attempt, "
                    "       b.workflow_name, b.status, b.conclusion, "
                    "       b.started_at, b.finished_at, "
                    "       r.canonical_uri AS repo_uri, r.web_url, "
                    "       rev.commit_sha AS commit_sha, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM build_runs b "
                    "JOIN repositories r ON r.id = b.repository_id "
                    "LEFT JOIN source_revisions rev ON rev.id = b.revision_id "
                    "LEFT JOIN applications a ON a.id = r.application_id "
                )
                params: list[str] = []
                conditions: list[str] = []

                if revision:
                    conditions.append("b.revision_id = ?")
                    params.append(revision)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += (
                    " ORDER BY COALESCE(b.started_at, ("
                    "SELECT MAX(sal.observed_at) FROM source_artifact_links sal "
                    "WHERE sal.build_run_id = b.id), b.id) DESC, b.id DESC "
                    "LIMIT 200"
                )

                rows = conn.execute(query, params).fetchall()
                missing_codes = {
                    "unresolvable_head_sha": "unresolvableHeadSha",
                    "unresolvable_source_commit": "unresolvableSourceCommit",
                    "build_run_revision_conflict": "buildRunRevisionConflict",
                    "build_run_attribution_conflict": "buildRunAttributionConflict",
                    "build_run_attribution_inconsistent":
                        "buildRunAttributionInconsistent",
                }
                missing_builds = {name: 0 for name in missing_codes.values()}
                for dq in conn.execute(
                    "SELECT issue_code, COUNT(*) AS n FROM data_quality_issues "
                    "WHERE active = 1 AND issue_code IN ("
                    + ",".join("?" for _ in missing_codes)
                    + ") GROUP BY issue_code",
                    tuple(missing_codes),
                ).fetchall():
                    missing_builds[missing_codes[dq["issue_code"]]] = dq["n"]

                builds = []
                for row in rows:
                    link_rows = conn.execute(
                        "SELECT l.id, l.source_repository_uri, l.link_source, "
                        "       l.link_status, l.evidence_record_id, "
                        "       l.build_run_id, l.provider, l.external_run_id, "
                        "       l.attempt, l.source_revision_id, l.commit_sha, "
                        "       l.artifact_id, l.artifact_repository_uri, "
                        "       l.digest_hex, l.observed_at "
                        "FROM source_artifact_links l "
                        "WHERE l.build_run_id = ?",
                        (row["id"],),
                    ).fetchall()

                    def relation_ok(link):
                        if link["link_source"] not in TRUSTED_BUILD_LINK_SOURCES:
                            return False
                        loaded = load_build_attribution(conn, link["id"])
                        if loaded is None:
                            return False
                        if not build_attribution_matches(
                            link=loaded["link"],
                            build_run=loaded["build_run"],
                            revision=loaded["revision"],
                            artifact=loaded["artifact"],
                            canonical_repository_uri=loaded[
                                "canonical_repository_uri"],
                        ):
                            return False
                        loaded_link = loaded["link"]
                        loaded_build = loaded["build_run"]
                        loaded_revision = loaded["revision"]
                        relation = build_attribution_relation(
                            link_id=loaded_link["id"],
                            link_source=loaded_link["link_source"],
                            evidence_record_id=loaded_link[
                                "evidence_record_id"],
                            build_run_id=loaded_build["id"],
                            provider=loaded_build["provider"],
                            external_run_id=loaded_build["external_run_id"],
                            attempt=loaded_build["attempt"],
                            revision_id=loaded_revision["id"],
                            commit_sha=loaded_link["commit_sha"],
                            artifact_id=loaded_link["artifact_id"],
                            artifact_repository_uri=loaded_link[
                                "artifact_repository_uri"],
                            digest_hex=loaded_link["digest_hex"],
                        )
                        return conn.execute(
                            "SELECT 1 FROM build_artifacts WHERE build_run_id = ? "
                            "AND artifact_id = ? AND relation = ? LIMIT 1",
                            (loaded_build["id"], loaded_link["artifact_id"],
                             relation),
                        ).fetchone() is not None

                    subjects: dict[tuple[str, str], dict[str, Any]] = {}
                    unverified_ids: set[str] = set()
                    observed_at = None
                    for link in link_rows:
                        if link["link_status"] == "verified":
                            if relation_ok(link):
                                key = (link["artifact_repository_uri"],
                                       link["digest_hex"])
                                subject = subjects.get(key)
                                if subject is None:
                                    subject = {
                                        "repositoryUri": key[0],
                                        "digest": key[1],
                                        "platforms": set(),
                                        "mediaType": None,
                                        "linkSources": set(),
                                        "artifactIds": [],
                                        "observedAt": link["observed_at"],
                                    }
                                    subjects[key] = subject
                                subject["linkSources"].add(link["link_source"])
                                subject["artifactIds"].append(link["artifact_id"])
                                if link["observed_at"] and (
                                        subject["observedAt"] is None
                                        or link["observed_at"] > subject["observedAt"]):
                                    subject["observedAt"] = link["observed_at"]
                        elif relation_ok(link):
                            unverified_ids.add(link["id"])
                        if link["observed_at"] and (
                                observed_at is None
                                or link["observed_at"] > observed_at):
                            observed_at = link["observed_at"]

                    artifacts = []
                    for key in sorted(subjects):
                        subject = subjects[key]
                        artifact_rows = conn.execute(
                            "SELECT id, media_type, platform_os, platform_arch "
                            "FROM artifacts WHERE repository_uri = ? "
                            "AND digest_algorithm = 'sha256' AND digest_hex = ? "
                            "ORDER BY (platform_os IS NOT NULL OR "
                            "platform_arch IS NOT NULL), id",
                            key,
                        ).fetchall()
                        representative = (
                            artifact_rows[0] if artifact_rows
                            else None
                        )
                        platforms = []
                        for art in artifact_rows:
                            if art["platform_os"] or art["platform_arch"]:
                                platforms.append(
                                    f"{art['platform_os'] or 'unknown'}/"
                                    f"{art['platform_arch'] or 'unknown'}")
                        media_type = (
                            representative["media_type"]
                            if representative is not None
                            else None
                        )
                        representative_id = (
                            representative["id"] if representative is not None
                            else sorted(subject["artifactIds"])[0]
                        )
                        artifacts.append({
                            "id": representative_id,
                            "repositoryUri": subject["repositoryUri"],
                            "digest": subject["digest"],
                            "platforms": sorted(set(platforms)),
                            "mediaType": media_type,
                            "linkSources": sorted(subject["linkSources"]),
                        })

                    verified_count = len(artifacts)
                    unverified_count = len(unverified_ids)
                    if verified_count and not unverified_count:
                        artifact_state = "verified"
                    elif verified_count and unverified_count:
                        artifact_state = "partial_evidence"
                    elif unverified_count:
                        artifact_state = "unverified_only"
                    else:
                        artifact_state = "not_observed"

                    b = {
                        "id": row["id"],
                        "repositoryId": row["repository_id"],
                        "revisionId": row["revision_id"],
                        "provider": row["provider"],
                        "externalRunId": row["external_run_id"],
                        "attempt": row["attempt"],
                        "workflowName": row["workflow_name"],
                        "status": row["status"],
                        "conclusion": row["conclusion"],
                        "startedAt": row["started_at"],
                        "finishedAt": row["finished_at"],
                        "commitSha": row["commit_sha"],
                        "observedAt": observed_at or row["started_at"],
                        "artifactCount": verified_count,
                        "artifactState": artifact_state,
                        "unverifiedRelationCount": unverified_count,
                        "artifacts": artifacts,
                        "repository": {
                            "canonicalUri": row["repo_uri"],
                            "webUrl": _safe_external_url_with_origin(
                                row["web_url"],
                                _provider_origins(row["provider"], self.config)),
                        },
                        "application": {
                            "slug": row["app_slug"],
                            "displayName": row["app_name"],
                        },
                    }
                    builds.append(b)

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query builds")

        result = {
            "builds": builds,
            "limit": 200,
            "missingBuilds": missing_builds,
        }
        self._json_response(200, result, body)

    # ---- sync-status -------------------------------------------------------

    def _sync_status(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                # Get checkpoints.
                cp_rows = conn.execute(
                    "SELECT collector, target_key, cursor_json, "
                    "last_attempt_at, last_success_at, "
                    "last_error_code, last_error_message, last_run_id "
                    "FROM sync_checkpoints ORDER BY collector, target_key"
                ).fetchall()

                # Build a map of existing checkpoint keys.
                cp_map: dict[str, Any] = {}
                for row in cp_rows:
                    key = f"{row['collector']}:{row['target_key']}"
                    cp_map[key] = row

                # Get active issue counts.
                dq_counts = conn.execute(
                    "SELECT collector, target_key, COUNT(*) as n "
                    "FROM data_quality_issues WHERE active = 1 "
                    "GROUP BY collector, target_key"
                ).fetchall()
                dq_map: dict[str, int] = {}
                for dq in dq_counts:
                    key = f"{dq['collector']}:{dq['target_key']}"
                    dq_map[key] = dq["n"]

                # Get last run counts.
                run_counts = conn.execute(
                    "SELECT collector, target_key, "
                    "       COUNT(*) as total_runs, "
                    "       SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) as running "
                    "FROM sync_runs "
                    "GROUP BY collector, target_key"
                ).fetchall()
                run_map: dict[str, dict[str, int]] = {}
                for rc in run_counts:
                    key = f"{rc['collector']}:{rc['target_key']}"
                    run_map[key] = {
                        "totalRuns": rc["total_runs"],
                        "running": rc["running"],
                    }
                # Also get the most recent run status per target.
                # Use ROW_NUMBER() window function for deterministic ordering:
                # started_at DESC, then id DESC as tiebreaker.
                recent_runs = conn.execute(
                    "SELECT collector, target_key, status, "
                    "       started_at, finished_at "
                    "FROM ("
                    "  SELECT collector, target_key, status, "
                    "         started_at, finished_at, "
                    "         ROW_NUMBER() OVER ("
                    "           PARTITION BY collector, target_key "
                    "           ORDER BY started_at DESC, id DESC"
                    "         ) AS rn "
                    "  FROM sync_runs"
                    ") WHERE rn = 1"
                ).fetchall()
                recent_map: dict[str, Any] = {}
                for rr in recent_runs:
                    key = f"{rr['collector']}:{rr['target_key']}"
                    recent_map[key] = {
                        "status": rr["status"],
                        "started_at": rr["started_at"],
                        "finished_at": rr["finished_at"],
                    }

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query sync status")

        # Start with all configured targets (so never_run shows).
        targets: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        # Collect configured targets from the config.
        all_config_targets: list[dict[str, Any]] = []
        if hasattr(self.config, "sync_gitea_targets"):
            for key in self.config.sync_gitea_targets:
                all_config_targets.append({
                    "collector": "gitea",
                    "targetKey": key,
                })
        if hasattr(self.config, "sync_harbor_targets"):
            for key in self.config.sync_harbor_targets:
                all_config_targets.append({
                    "collector": "harbor",
                    "targetKey": key,
                })

        for ct in all_config_targets:
            key = f"{ct['collector']}:{ct['targetKey']}"
            seen_keys.add(key)

            row = cp_map.get(key)
            run_info = run_map.get(key, {})

            if row is None:
                # No checkpoint at all.  If there are sync runs, derive
                # status from the most recent run.
                recent = recent_map.get(key)
                if recent:
                    s = recent["status"]
                    last_attempt = recent.get("finished_at") or recent.get("started_at")
                    t = {
                        "collector": ct["collector"],
                        "targetKey": ct["targetKey"],
                        "status": s,
                        "lastAttemptAt": last_attempt,
                        "lastSuccessAt": None,
                        "lastError": None,
                        "activeIssues": dq_map.get(key, 0),
                        "totalRuns": run_info.get("totalRuns", 0),
                        "runningRuns": run_info.get("running", 0),
                    }
                else:
                    t = _never_run_target(ct, dq_map, run_info, key)
            else:
                status = "error"
                if row["last_success_at"]:
                    status = "ok"

                t = {
                    "collector": row["collector"],
                    "targetKey": row["target_key"],
                    "status": status,
                    "lastAttemptAt": row["last_attempt_at"],
                    "lastSuccessAt": row["last_success_at"],
                    "lastError": None,
                    "activeIssues": dq_map.get(key, 0),
                }
                if row["last_error_code"]:
                    t["lastError"] = {
                        "code": row["last_error_code"],
                        "message": row["last_error_message"],
                    }
                if row["cursor_json"]:
                    try:
                        cp = json.loads(row["cursor_json"])
                        t["checkpointVersion"] = cp.get("version")
                        t["checkpointMode"] = cp.get("mode")
                    except json.JSONDecodeError:
                        pass
                t["totalRuns"] = run_info.get("totalRuns", 0)
                t["runningRuns"] = run_info.get("running", 0)
            targets.append(t)

        # Also include any checkpointed targets not in config.
        for key, row in cp_map.items():
            if key not in seen_keys:
                status = "never_run"
                if row["last_success_at"]:
                    status = "ok"
                if row["last_error_code"]:
                    status = "error"
                t = {
                    "collector": row["collector"],
                    "targetKey": row["target_key"],
                    "status": status,
                    "lastAttemptAt": row["last_attempt_at"],
                    "lastSuccessAt": row["last_success_at"],
                    "lastError": None,
                    "activeIssues": dq_map.get(key, 0),
                }
                if row["last_error_code"]:
                    t["lastError"] = {
                        "code": row["last_error_code"],
                        "message": row["last_error_message"],
                    }
                run_info = run_map.get(key, {})
                t["totalRuns"] = run_info.get("totalRuns", 0)
                t["runningRuns"] = run_info.get("running", 0)
                targets.append(t)

        result = {"targets": targets}
        self._json_response(200, result, body)

    # ---- data-quality-issues -----------------------------------------------

    def _data_quality_issues(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                active_only = self._query_param("active")
                collector = self._query_param("collector")
                target = self._query_param("target")

                query = (
                    "SELECT id, collector, target_key, resource_kind, "
                    "       external_ref, issue_code, message, "
                    "       first_seen_at, last_seen_at, occurrence_count, "
                    "       active, resolved_at "
                    "FROM data_quality_issues "
                )
                params: list[str] = []
                conditions: list[str] = []

                if active_only is None or active_only == "true":
                    conditions.append("active = 1")
                elif active_only == "false":
                    pass  # Show all.
                else:
                    raise _HttpError(400, "bad_request",
                                     "active must be 'true' or 'false'")

                if collector:
                    conditions.append("collector = ?")
                    params.append(collector)
                if target:
                    conditions.append("target_key = ?")
                    params.append(target)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY last_seen_at DESC LIMIT 200"

                rows = conn.execute(query, params).fetchall()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query data quality issues")

        issues = []
        for row in rows:
            message, external_ref = redact_link_a_dq_fields(
                row["collector"], row["resource_kind"], row["issue_code"],
                row["message"], row["external_ref"],
            )
            issues.append({
                "id": row["id"],
                "collector": row["collector"],
                "targetKey": row["target_key"],
                "resourceKind": row["resource_kind"],
                "externalRef": external_ref,
                "issueCode": row["issue_code"],
                "message": message,
                "firstSeenAt": row["first_seen_at"],
                "lastSeenAt": row["last_seen_at"],
                "occurrenceCount": row["occurrence_count"],
                "active": bool(row["active"]),
                "resolvedAt": row["resolved_at"],
            })

        result = {"issues": issues, "limit": 200}
        self._json_response(200, result, body)
