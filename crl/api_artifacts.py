from __future__ import annotations

from typing import Any

from . import database
from .api_presentation import (
    _build_crl_observation_attestation,
    _build_origin_response,
    _build_sbom_components,
    _build_upstream_declaration,
    _extract_vulnerabilities,
    _registry_presence_from_baseline,
    _source_artifact_link_dict,
)
from .api_queries import (
    _expected_basis_for_attestation,
    _get_object_store,
    _read_evidence_statement,
    _trusted_vendor_display_names,
    _trusted_vendors_list,
)
from .api_validation import (
    _HttpError,
    _normalize_artifact_repo_uri,
    _normalize_digest_query,
    _normalize_source_repo_uri,
    _validate_full_commit_sha,
)
from .config_facade import (
    VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS,
    ConfigFacadeIncomplete,
    require_config_facade,
)

# Valid link_status values for source_artifact_links (Link-B).
_LINK_STATUS_VALUES = frozenset(
    {"verified", "not_verified", "rejected", "execution_error"}
)


class ArtifactEndpoints:
    # ---- trust artifacts (Slice 4) ----------------------------------------

    def _trust_artifacts(self, body: bool) -> None:
        """GET /api/v1/trust/artifacts"""
        try:
            with database.open_connection(self.db_path) as conn:
                repo = self._query_param("repository")
                digest = self._query_param("digest")
                status = self._query_param("status")
                limit_str = self._query_param("limit")

                limit = 100
                if limit_str is not None:
                    try:
                        limit = int(limit_str)
                    except ValueError:
                        raise _HttpError(400, "bad_request", "limit must be an integer")
                    if limit < 1 or limit > 200:
                        raise _HttpError(400, "bad_request", "limit must be 1-200")

                if status is not None and status not in (
                    "verified", "rejected", "execution_error",
                    "unverified", "no_evidence", "capability_missing",
                ):
                    raise _HttpError(400, "bad_request",
                                    f"invalid status filter: {status}")

                if digest is not None:
                    digest = _normalize_digest_query(digest)

                query = (
                    "SELECT ar.id, ar.repository_uri, ar.digest_hex, "
                    "oc.evidence_state, oc.referrers_capability, "
                    "oc.legacy_fallback_state "
                    "FROM artifacts ar "
                    "LEFT JOIN oci_discovery_checkpoints oc "
                    "ON oc.artifact_id = ar.id "
                    "WHERE ar.digest_algorithm = 'sha256' "
                )
                params: list[str] = []

                if repo is not None:
                    query += " AND ar.repository_uri LIKE ?"
                    params.append(f"%{repo}%")
                if digest is not None:
                    query += " AND ar.digest_hex = ?"
                    params.append(digest)
                if status is not None:
                    if status in ("verified", "rejected", "execution_error"):
                        # Filter by the LATEST fixed-policy verification.
                        # The latest row is determined on a single line
                        # (verified_at DESC, id DESC) via a window function —
                        # never by MAX(verified_at) stitching, which can pick
                        # both sides of a same-timestamp pair.
                        query += (
                            " AND ar.id IN ("
                            "  SELECT artifact_id FROM ("
                            "    SELECT artifact_id, status,"
                            "           ROW_NUMBER() OVER ("
                            "             PARTITION BY artifact_id"
                            "             ORDER BY verified_at DESC, id DESC"
                            "           ) AS rn"
                            "    FROM verification_records"
                            "    WHERE verification_kind = 'fixed-policy'"
                            "  ) WHERE rn = 1 AND status = ?"
                            ")"
                        )
                        params.append(status)
                    elif status == "unverified":
                        query += (
                            " AND ar.id NOT IN ("
                            "  SELECT artifact_id FROM verification_records"
                            "  WHERE verification_kind = 'fixed-policy'"
                            ")"
                        )
                    elif status == "no_evidence":
                        query += (
                            " AND (oc.evidence_state = 'no_evidence'"
                            " OR oc.evidence_state IS NULL)"
                        )
                    elif status == "capability_missing":
                        query += (
                            " AND oc.evidence_state = 'capability_missing'"
                        )

                query += " ORDER BY ar.id LIMIT ?"
                params.append(str(limit))

                rows = conn.execute(query, params).fetchall()

                artifact_ids = [r["id"] for r in rows]

                pred_counts: dict[str, dict[str, int]] = {}
                if artifact_ids:
                    placeholders = ",".join("?" for _ in artifact_ids)
                    pc_rows = conn.execute(
                        f"SELECT artifact_id, predicate_type, COUNT(*) as cnt "
                        f"FROM evidence_records "
                        f"WHERE artifact_id IN ({placeholders}) "
                        f"GROUP BY artifact_id, predicate_type",
                        artifact_ids,
                    ).fetchall()
                    for pc in pc_rows:
                        aid = pc["artifact_id"]
                        if aid not in pred_counts:
                            pred_counts[aid] = {}
                        pred_counts[aid][pc["predicate_type"]] = pc["cnt"]

                ver_map: dict[str, dict[str, Any]] = {}
                if artifact_ids:
                    placeholders = ",".join("?" for _ in artifact_ids)
                    ver_rows = conn.execute(
                        "SELECT artifact_id, status, trust_policy_digest, "
                        "verified_at FROM ("
                        "  SELECT artifact_id, status, trust_policy_digest, "
                        "         verified_at, "
                        "         ROW_NUMBER() OVER ("
                        "           PARTITION BY artifact_id "
                        "           ORDER BY verified_at DESC, id DESC"
                        "         ) AS rn "
                        "  FROM verification_records "
                        f"  WHERE artifact_id IN ({placeholders}) "
                        "    AND verification_kind = 'fixed-policy'"
                        ") WHERE rn = 1",
                        artifact_ids,
                    ).fetchall()
                    for vr in ver_rows:
                        aid = vr["artifact_id"]
                        if aid not in ver_map:
                            ver_map[aid] = {
                                "status": vr["status"],
                                "trustPolicyDigest": vr["trust_policy_digest"],
                                "verifiedAt": vr["verified_at"],
                            }

                # Fetch artifact origins (Phase A).
                origin_map: dict[str, dict[str, Any]] = {}
                if artifact_ids:
                    placeholders = ",".join("?" for _ in artifact_ids)
                    origin_rows = conn.execute(
                        f"SELECT artifact_id, origin_class, origin_reference_json, "
                        f"origin_verification_status, origin_verification_reason, "
                        f"observed_at "
                        f"FROM artifact_origins "
                        f"WHERE artifact_id IN ({placeholders})",
                        artifact_ids,
                    ).fetchall()
                    for or_ in origin_rows:
                        origin_map[or_["artifact_id"]] = _build_origin_response(or_)

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                            "could not query trust artifacts")

        items = []
        for row in rows:
            aid = row["id"]
            ev_state = row["evidence_state"] or "unknown"
            ref_cap = row["referrers_capability"] or "unknown"
            leg_fb = row["legacy_fallback_state"] or "not_attempted"
            latest_ver = ver_map.get(aid)

            items.append({
                "artifactId": aid,
                "repositoryUri": row["repository_uri"],
                "digest": f"sha256:{row['digest_hex']}",
                "evidenceState": ev_state,
                "referrersCapability": ref_cap,
                "legacyFallbackState": leg_fb,
                "latestVerification": latest_ver,
                "predicateCounts": pred_counts.get(aid, {}),
                "activeIssueCount": 0,
                "origin": origin_map.get(aid),
            })

        result = {"items": items, "limit": limit}
        self._json_response(200, result, body)

    # ---- source-artifact-links (Link-B) ------------------------------------

    def _source_artifact_links(self, body: bool) -> None:
        """GET /api/v1/source-artifact-links — Link-B read-only query.

        Bidirectional Commit SHA ↔ OCI Digest association query over
        ``source_artifact_links``.  Both directions are supported:

        - ``?commit=<full-sha>`` → the OCI digests produced from that commit;
        - ``?digest=<full-hex>`` → the source commits that produced that digest.

        Relationships are never inferred from tags, commit prefixes,
        workflow names, or provider private IDs — only rows that Link-A
        derived from standard structured Evidence are returned.

        Optional filters: ``sourceRepositoryUri``, ``artifactRepositoryUri``,
        ``linkStatus`` (one of verified / not_verified / rejected /
        execution_error; when absent all four statuses are returned).
        """
        commit = self._query_param("commit")
        digest = self._query_param("digest")
        source_repo = self._query_param("sourceRepositoryUri")
        artifact_repo = self._query_param("artifactRepositoryUri")
        link_status = self._query_param("linkStatus")

        if commit is not None:
            commit = _validate_full_commit_sha(commit)
        if digest is not None:
            digest = _normalize_digest_query(digest)
        if source_repo is not None:
            source_repo = _normalize_source_repo_uri(source_repo)
        if artifact_repo is not None:
            artifact_repo = _normalize_artifact_repo_uri(artifact_repo)
        if link_status is not None and link_status not in _LINK_STATUS_VALUES:
            raise _HttpError(
                400, "bad_request",
                f"linkStatus must be one of: "
                f"{', '.join(sorted(_LINK_STATUS_VALUES))}")

        try:
            with database.open_connection(self.db_path) as conn:
                query = (
                    "SELECT id, source_repository_uri, commit_sha, "
                    "source_revision_id, artifact_id, artifact_repository_uri, "
                    "digest_hex, build_run_id, provider, external_run_id, "
                    "attempt, link_source, link_status, link_reason, "
                    "evidence_record_id, verification_record_id, observed_at, "
                    "last_seen_at, created_by_operation_id "
                    "FROM source_artifact_links WHERE 1=1"
                )
                params: list[str] = []
                if commit is not None:
                    query += " AND commit_sha = ?"
                    params.append(commit)
                if digest is not None:
                    query += " AND digest_hex = ?"
                    params.append(digest)
                if source_repo is not None:
                    query += " AND source_repository_uri = ?"
                    params.append(source_repo)
                if artifact_repo is not None:
                    query += " AND artifact_repository_uri = ?"
                    params.append(artifact_repo)
                if link_status is not None:
                    query += " AND link_status = ?"
                    params.append(link_status)
                query += " ORDER BY last_seen_at DESC, id DESC LIMIT 200"
                rows = conn.execute(query, params).fetchall()
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query source artifact links")

        links = [_source_artifact_link_dict(row) for row in rows]
        result = {
            "links": links,
            "limit": 200,
            "filter": {
                "commit": commit,
                "digest": digest,
                "sourceRepositoryUri": source_repo,
                "artifactRepositoryUri": artifact_repo,
                "linkStatus": link_status,
                "defaultStatuses": sorted(_LINK_STATUS_VALUES),
            },
        }
        self._json_response(200, result, body)

    # ---- artifact vulnerabilities (Phase 2) -------------------------------

    def _artifact_vulnerabilities(self, artifact_id: str, body: bool) -> None:
        """GET /api/v1/artifacts/{artifactId}/vulnerabilities

        Returns CVE-level vulnerability data from the in-toto
        Vulnerability Attestation stored in the object store.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 100
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")

        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "limit must be an integer")
            if limit < 1 or limit > 500:
                raise _HttpError(400, "bad_request",
                                 "limit must be 1-500")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "offset must be an integer")
            if offset < 0:
                raise _HttpError(400, "bad_request",
                                 "offset must be non-negative")

        try:
            with database.open_connection(self.db_path) as conn:
                # First verify the artifact exists and fetch its origin.
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found",
                                     "artifact not found")

                # Fetch artifact origin (Phase A).
                origin_row = conn.execute(
                    "SELECT origin_class, origin_reference_json, "
                    "origin_verification_status, origin_verification_reason, "
                    "observed_at "
                    "FROM artifact_origins WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()

                # Find the vulnerability attestation evidence.
                ev = conn.execute(
                    "SELECT id, artifact_id, producer_id, producer_name, "
                    "producer_version, observed_at, status, discovery_method, "
                    "statement_storage_uri, statement_sha256 "
                    "FROM evidence_records "
                    "WHERE artifact_id = ? "
                    "AND predicate_type = ? "
                    "ORDER BY last_seen_at DESC, id DESC LIMIT 1",
                    (artifact_id,
                     "https://cosign.sigstore.dev/attestation/vuln/v1"),
                ).fetchone()

                if not ev:
                    # No vulnerability attestation — return empty list with origin (Phase A).
                    result: dict[str, Any] = {
                        "items": [], "limit": limit, "offset": offset, "total": 0,
                    }
                    if origin_row:
                        result["origin"] = _build_origin_response(origin_row)
                    self._json_response(200, result, body)
                    return

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query vulnerabilities")

        # Read the statement from the object store.
        try:
            store = _get_object_store(self)
            stmt = _read_evidence_statement(store, ev["statement_storage_uri"])
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "object_store_unavailable",
                             "could not read vulnerability statement")

        # Extract vulnerabilities from the predicate.
        all_vulns = _extract_vulnerabilities(stmt,
                                             ev["producer_id"],
                                             ev["producer_name"],
                                             ev["producer_version"],
                                             ev["observed_at"],
                                             ev["discovery_method"])

        total = len(all_vulns)
        # Apply offset/limit slicing.
        sliced = all_vulns[offset:offset + limit]

        result: dict[str, Any] = {
            "items": sliced,
            "limit": limit,
            "offset": offset,
            "total": total,
        }
        # Add origin if available (Phase A).
        if origin_row:
            result["origin"] = _build_origin_response(origin_row)
        self._json_response(200, result, body)

    # ---- artifact SBOM components (Phase 2) -------------------------------

    def _artifact_sbom_components(self, artifact_id: str, body: bool) -> None:
        """GET /api/v1/artifacts/{artifactId}/sbom/components

        Returns component-level SBOM data from the CycloneDX SBOM
        stored in the object store.

        Phase 2 semantics (CRL-SYFT-04): the newest-first CycloneDX evidence
        rows are scanned with a shared deterministic validator and the FIRST
        valid candidate is returned — a newer corrupt row never hides an older
        valid one, and a corrupt row is never interpreted as an empty SBOM.
        GET is strictly read-only: it never writes Data Quality Issues (the
        Worker's terminal isolation does that, CRL-SYFT-05).
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 100
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")

        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "limit must be an integer")
            if limit < 1 or limit > 500:
                raise _HttpError(400, "bad_request",
                                 "limit must be 1-500")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "offset must be an integer")
            if offset < 0:
                raise _HttpError(400, "bad_request",
                                 "offset must be non-negative")

        from .sbom_validator import select_valid_sbom_evidence

        try:
            with database.open_connection(self.db_path) as conn:
                # First verify the artifact exists and fetch its origin.
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found",
                                     "artifact not found")

                # Fetch artifact origin (Phase A).
                origin_row = conn.execute(
                    "SELECT origin_class, origin_reference_json, "
                    "origin_verification_status, origin_verification_reason, "
                    "observed_at "
                    "FROM artifact_origins WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()

                # Deterministic newest-first valid-evidence fallback
                # (CRL-SYFT-04).  The scan is bounded by the per-artifact
                # Evidence cap (50).
                store = _get_object_store(self)
                ev, status = select_valid_sbom_evidence(
                    conn, store, artifact_id, limit=50)

                if status == "empty":
                    # No CycloneDX Evidence row — 200 empty list.
                    result: dict[str, Any] = {
                        "items": [], "limit": limit, "offset": offset,
                        "total": 0,
                    }
                    if origin_row:
                        result["origin"] = _build_origin_response(origin_row)
                    self._json_response(200, result, body)
                    return
                if status == "unavailable":
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SBOM statement")
                if status == "all_invalid":
                    # Evidence rows exist but every deterministic check failed
                    # — never a legitimate empty SBOM.
                    raise _HttpError(
                        500, "sbom_evidence_invalid",
                        "no valid CycloneDX SBOM evidence is available for "
                        "this artifact",
                    )
                root = ev["_validated_root"]
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SBOM components")

        # Extract components from the validated CycloneDX document.
        components = root.get("components", [])
        all_components = _build_sbom_components(
            components,
            ev.get("producer_id"),
            ev.get("producer_name"),
            ev.get("producer_version"),
            ev.get("observed_at"),
        )

        total = len(all_components)
        # Apply offset/limit slicing.
        sliced = all_components[offset:offset + limit]

        result: dict[str, Any] = {
            "items": sliced,
            "limit": limit,
            "offset": offset,
            "total": total,
        }
        # Add origin if available (Phase A).
        if origin_row:
            result["origin"] = _build_origin_response(origin_row)
        self._json_response(200, result, body)

    def _artifact_operation_eligibility(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/operation-eligibility

        Phase G5 — read-only server-authoritative snapshot of the Artifact's
        Evidence gaps and the five fixed evidence-completion Operation
        eligibility entries.  The eligibility calculator lives in
        ``crl.operation_eligibility``; the API never re-derives it and the
        frontend never copies it.

        Guarantees (contract §4):
        - no Admin Token required, no write to any table, no Operation
          created, no DQ/checkpoint update, no Harbor/Signer/Verifier/tool/
          network call;
        - the Artifact Repository/Digest come only from the Artifact row —
          query parameters can never override them;
        - illegal ID → 400, unknown Artifact → 404, broken DB/object
          projection → 503 (never faked as missing/eligible).
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        from .operation_eligibility import (
            ArtifactNotFoundError,
            InvalidArtifactIdError,
            compute_artifact_eligibility,
        )

        try:
            require_config_facade(
                self.config, VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)
            with database.open_connection(self.db_path) as conn:
                payload = compute_artifact_eligibility(
                    conn, self.config, self.objects_dir, artifact_id,
                )
                from .per_evidence_verification import (
                    compute_per_evidence_gap_with_verification,
                )
                from .object_store import ObjectStore
                per_evidence_gap, verification_summary = (
                    compute_per_evidence_gap_with_verification(
                        conn, artifact_id,
                        basis=(
                            getattr(
                                self.config,
                                "expected_precise_policy_digest", None),
                            getattr(self.config, "expected_signer_id", None),
                            getattr(
                                self.config,
                                "expected_public_key_sha256", None),
                            getattr(
                                self.config,
                                "expected_trust_anchor_digest", None),
                        ),
                        object_store=ObjectStore(self.objects_dir),
                    ))
                payload["gaps"]["artifactVerification"] = {
                    "status": verification_summary["status"],
                    "statusCounts": verification_summary["statusCounts"],
                    "verifiedEvidenceCount": (
                        per_evidence_gap["evidence"]["verifiedEvidenceCount"]),
                    "candidateCount": (
                        per_evidence_gap["evidence"]["candidateCount"]),
                    "verifiedEvidenceSetDigest": (
                        per_evidence_gap["evidence"]
                        ["verifiedEvidenceSetDigest"]),
                    "verifiedEvidenceSetDigestVersion": (
                        per_evidence_gap["evidence"]
                        ["verifiedEvidenceSetDigestVersion"]),
                    "latestVerifiedObservedAt": (
                        per_evidence_gap["latestVerifiedObservedAt"]),
                    "latestObservedAt": per_evidence_gap["latestObservedAt"],
                    "basisAvailable": per_evidence_gap["evidence"]
                    ["basisAvailable"],
                }
                payload["perEvidenceGap"] = per_evidence_gap
        except InvalidArtifactIdError:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        except ArtifactNotFoundError:
            raise _HttpError(404, "not_found", "artifact not found")
        except ConfigFacadeIncomplete:
            raise _HttpError(500, "config_facade_incomplete",
                             "the server config facade is incomplete")
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not compute artifact eligibility")

        self._json_response(200, payload, body)

    def _artifact_upstream_origin_declarations(
        self, artifact_id: str, body: bool,
    ) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/upstream-origin-declarations

        External-Origin Phase 3 — read-only, bounded, append-only audit
        history of every verify-upstream declaration for one Artifact (design
        §9.5).  ``limit`` 1–100 (default 50), ``offset`` 0–10000, ordered by
        ``declared_at DESC, id DESC`` on the same row.  No Admin Token, no
        writes, no external calls.  Never returns a token realm, credential,
        auth header, raw error body or illegal input — only the validated
        declaration fields.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 50
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")
        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "limit must be an integer")
            if limit < 1 or limit > 100:
                raise _HttpError(400, "bad_request", "limit must be 1-100")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "offset must be an integer")
            if offset < 0 or offset > 10000:
                raise _HttpError(400, "bad_request", "offset must be 0-10000")

        try:
            with database.open_connection(self.db_path) as conn:
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found", "artifact not found")
                total = conn.execute(
                    "SELECT COUNT(*) FROM upstream_origin_declarations "
                    "WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()[0]
                rows = conn.execute(
                    "SELECT id, upstream_id, source_registry, "
                    "source_repository, source_digest, declaration_method, "
                    "inference_method, actor_type, actor_id, "
                    "authentication_method, verification_status, "
                    "verification_reason, manifest_sha256, declared_at, "
                    "verified_at "
                    "FROM upstream_origin_declarations WHERE artifact_id = ? "
                    "ORDER BY declared_at DESC, id DESC LIMIT ? OFFSET ?",
                    (artifact_id, limit, offset),
                ).fetchall()
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query upstream origin declarations")

        items = [_build_upstream_declaration(r) for r in rows]
        self._json_response(200, {
            "items": items,
            "limit": limit,
            "offset": offset,
            "total": total,
        }, body)

    def _artifact_origin_paths(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/origin-paths

        External-Origin Phase 6 — read-only, bounded Origin path history
        (design §10.1).  ``limit`` 1–100 (default 50), ``offset`` 0–10000,
        ordered by ``last_seen_at DESC, id DESC`` on the same row.  Every path
        status is returned (verified / rejected / execution_error / inactive)
        so the UI can show coexistence and demotions.  Never returns a PEM,
        raw Cosign stdout/stderr, Registry credential or complete malicious
        payload — only bounded, non-secret display fields.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 50
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")
        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "limit must be an integer")
            if limit < 1 or limit > 100:
                raise _HttpError(400, "bad_request", "limit must be 1-100")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "offset must be an integer")
            if offset < 0 or offset > 10000:
                raise _HttpError(400, "bad_request", "offset must be 0-10000")

        try:
            from .evidence_level import load_origin_path_history
            with database.open_connection(self.db_path) as conn:
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found", "artifact not found")
                items, total = load_origin_path_history(
                    conn, artifact_id, limit=limit, offset=offset)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query artifact origin paths")

        self._json_response(200, {
            "items": items,
            "limit": limit,
            "offset": offset,
            "total": total,
        }, body)

    def _trusted_vendors(self, body: bool) -> None:
        """GET/HEAD /api/v1/trusted-vendors

        External-Origin Phase 6 — read-only configured trusted-vendor summary
        (design §10.1).  Returns vendor ID, display name, key ID, public-key
        digest, algorithm OID, validity window and whether the key is currently
        active.  Never returns a PEM, credential or any write endpoint
        (POST/PUT/PATCH/DELETE are 405).  Empty ``trusted_vendors`` yields an
        empty list.
        """
        from .vendor_background import key_is_valid
        from datetime import datetime, timezone

        vendors: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)
        for vendor in _trusted_vendors_list(self.config):
            keys_out: list[dict[str, Any]] = []
            for key in vendor.get("keys", []):
                keys_out.append({
                    "keyId": key.get("key_id", "default"),
                    "publicKeySha256": key.get("public_key_sha256"),
                    "algorithm": key.get("algorithm"),
                    "notBefore": key.get("not_before"),
                    "notAfter": key.get("not_after"),
                    "active": key_is_valid(key, now),
                })
            keys_out.sort(key=lambda k: (k["keyId"], k["publicKeySha256"]))
            vendors.append({
                "id": vendor["id"],
                "displayName": vendor.get("display_name", ""),
                "keys": keys_out,
            })
        vendors.sort(key=lambda v: v["id"])
        self._json_response(200, {"vendors": vendors}, body)

    def _artifact_detail(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}

        External-Origin Phase 6 — read-only Artifact detail (design §10.1).
        Returns the full artifact facts plus the server-computed Evidence
        Level, the verified Origin paths and the primary vendor.  Never
        returns PEM, credentials, raw tool output or a Policy Allow.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        try:
            from .evidence_level import compute_evidence_snapshot
            with database.open_connection(self.db_path) as conn:
                art = conn.execute(
                    "SELECT ar.id, ar.repository_uri, ar.digest_algorithm, "
                    "       ar.digest_hex, ar.media_type, ar.artifact_kind, "
                    "       ar.platform_os, ar.platform_arch, ar.size_bytes, "
                    "       ar.last_seen_at, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM artifacts ar "
                    "LEFT JOIN applications a ON a.id = ar.application_id "
                    "WHERE ar.id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found", "artifact not found")

                display_names = _trusted_vendor_display_names(self.config)
                snapshot = compute_evidence_snapshot(
                    conn, artifact_id, display_names=display_names,
                    basis=_expected_basis_for_attestation(self.config),
                    store=_get_object_store(self))

                origin_row = conn.execute(
                    "SELECT artifact_id, origin_class, origin_reference_json, "
                    "origin_verification_status, origin_verification_reason, "
                    "observed_at "
                    "FROM artifact_origins WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()
                origin = (_build_origin_response(origin_row)
                          if origin_row is not None else None)
                if origin is not None:
                    origin["verifiedPaths"] = snapshot["verifiedOriginPaths"]
                    origin["verifiedPathCount"] = snapshot["verifiedPathCount"]
                    origin["verifiedPathsTruncated"] = snapshot["verifiedPathsTruncated"]
                    origin["primaryVendor"] = snapshot["primaryVendor"]

                latest_decl = None
                decl_count = 0
                drow = conn.execute(
                    "SELECT artifact_id, id, upstream_id, "
                    "source_registry, source_repository, source_digest, "
                    "declaration_method, inference_method, actor_type, "
                    "actor_id, authentication_method, "
                    "verification_status, verification_reason, "
                    "manifest_sha256, declared_at, verified_at "
                    "FROM ("
                    "  SELECT artifact_id, id, upstream_id, "
                    "  source_registry, source_repository, source_digest, "
                    "  declaration_method, inference_method, actor_type, "
                    "  actor_id, authentication_method, "
                    "  verification_status, verification_reason, "
                    "  manifest_sha256, declared_at, verified_at, "
                    "  ROW_NUMBER() OVER (PARTITION BY artifact_id "
                    "    ORDER BY declared_at DESC, id DESC) AS rn "
                    "  FROM upstream_origin_declarations "
                    "  WHERE artifact_id = ?"
                    ") WHERE rn = 1",
                    (artifact_id,),
                ).fetchone()
                if drow is not None:
                    latest_decl = _build_upstream_declaration(drow)
                    decl_count = conn.execute(
                        "SELECT COUNT(*) AS n FROM upstream_origin_declarations "
                        "WHERE artifact_id = ?",
                        (artifact_id,),
                    ).fetchone()["n"]

                tag_rows = conn.execute(
                    "SELECT tag FROM artifact_tags WHERE artifact_id = ? "
                    "ORDER BY tag",
                    (artifact_id,),
                ).fetchall()
                tags = [r["tag"] for r in tag_rows]

                vuln = None
                ev_row = conn.execute(
                    "SELECT er.artifact_id, er.statement_storage_uri, "
                    "er.producer_id, er.producer_name, er.producer_version, "
                    "er.observed_at, er.discovery_method, "
                    "er.signature_profile, er.signature_identity "
                    "FROM evidence_records er "
                    "WHERE er.artifact_id = ? "
                    "AND er.predicate_type = 'https://cosign.sigstore.dev/attestation/vuln/v1' "
                    "AND er.status = 'verified' "
                    "AND er.last_seen_at = ("
                    "  SELECT MAX(last_seen_at) FROM evidence_records "
                    "  WHERE artifact_id = er.artifact_id "
                    "  AND predicate_type = 'https://cosign.sigstore.dev/attestation/vuln/v1' "
                    "  AND status = 'verified'"
                    ") LIMIT 1",
                    (artifact_id,),
                ).fetchone()
                if ev_row is not None:
                    store = _get_object_store(self)
                    try:
                        stmt = _read_evidence_statement(
                            store, ev_row["statement_storage_uri"])
                    except Exception:
                        stmt = None
                    if stmt:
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
                        vuln = {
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

                acc_rows = conn.execute(
                    "SELECT accessory_digest, accessory_type, size_bytes, "
                    "observed_at FROM artifact_accessory_observations "
                    "WHERE parent_artifact_id = ?",
                    (artifact_id,),
                ).fetchall()
                accessories = [{
                    "digest": r["accessory_digest"],
                    "type": r["accessory_type"],
                    "sizeBytes": r["size_bytes"],
                    "observedAt": r["observed_at"],
                    "sourceProvider": "harbor",
                    "isEvidence": False,
                    "verified": False,
                } for r in acc_rows]

                crl_att = None
                from .per_evidence_verification import (
                    crl_observation_attestation_projection,
                )
                from .object_store import ObjectStore as _ObjectStore
                crl_att_projection = crl_observation_attestation_projection(
                    conn, artifact_id,
                    basis=_expected_basis_for_attestation(self.config),
                    object_store=_ObjectStore(self.objects_dir))
                if crl_att_projection.get("hasAttempt"):
                    crl_att = _build_crl_observation_attestation(
                        crl_att_projection)

                # Registry presence: the authoritative Tier 0 baseline
                # (baseline-advancing ``repository_observations``) for this
                # canonical Repository URI — the same observation model the
                # batch planner uses.  The latest baseline row's ``detail_code``
                # is read so an authoritative ``absent`` is never inverted to
                # ``present``; otherwise ``observed_at`` is compared with the
                # stored ``last_seen_at``.  No legacy Harbor ``sync_runs``
                # lookup and no substring match (which could match a longer
                # sibling path).
                from .registry_presence import latest_baseline as _latest_baseline
                registry_presence = _registry_presence_from_baseline(
                    art["last_seen_at"],
                    _latest_baseline(conn, art["repository_uri"]),
                )

                from .per_evidence_verification import (
                    compute_per_evidence_gap,
                )
                from .object_store import ObjectStore
                per_evidence_gap = compute_per_evidence_gap(
                    conn, artifact_id,
                    basis=(
                        getattr(self.config, "expected_precise_policy_digest",
                                None),
                        getattr(self.config, "expected_signer_id", None),
                        getattr(self.config, "expected_public_key_sha256",
                                None),
                        getattr(self.config, "expected_trust_anchor_digest",
                                None),
                    ),
                    object_store=ObjectStore(self.objects_dir),
                )
                currentness = per_evidence_gap["evidence"]
                verified_ev = currentness["verifiedEvidenceCount"]
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query artifact detail")

        result = {
            "verifiedEvidenceCount": verified_ev,
            "verifiedEvidenceSetDigest":
                currentness["verifiedEvidenceSetDigest"],
            "verifiedEvidenceSetDigestVersion":
                currentness["verifiedEvidenceSetDigestVersion"],
            "latestVerifiedObservedAt":
                per_evidence_gap["latestVerifiedObservedAt"],
            "latestObservedAt": per_evidence_gap["latestObservedAt"],
            "perEvidenceGap": per_evidence_gap,
            "artifact": {
                "id": art["id"],
                "artifactId": art["id"],
                "repositoryUri": art["repository_uri"],
                "digest": f"{art['digest_algorithm']}:{art['digest_hex']}",
                "mediaType": art["media_type"],
                "artifactKind": art["artifact_kind"],
                "platformOs": art["platform_os"],
                "platformArch": art["platform_arch"],
                "sizeBytes": art["size_bytes"],
                "tags": tags,
                "sourceProvider": "harbor",
                "registryPresence": registry_presence,
                "application": {
                    "slug": art["app_slug"],
                    "displayName": art["app_name"],
                },
            },
            "origin": origin,
            "evidenceLevel": snapshot["evidenceLevel"],
            "promotionAllowed": snapshot["promotionAllowed"],
            "vendorSignerState": snapshot["vendorSignerState"],
            "verifiedOriginPaths": snapshot["verifiedOriginPaths"],
            "verifiedPathCount": snapshot["verifiedPathCount"],
            "verifiedPathsTruncated": snapshot["verifiedPathsTruncated"],
            "upstreamDeclaration": latest_decl,
            "upstreamDeclarationHistoryCount": decl_count,
            "vulnerability": vuln,
            "accessories": accessories,
            "crlObservationAttestation": crl_att,
        }
        self._json_response(200, result, body)

    def _scope_managed_repositories(self, body: bool) -> None:
        """GET /api/v1/scope/repositories — authoritative managed list.

        Read-only projection over the authoritative ``scope_repositories``
        table (v0.1 Slice 2).  Deterministic ordering by Repository URI.
        """
        from .scope_repositories import list_managed_repositories

        try:
            projection = list_managed_repositories(self.db_path)
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query managed repositories")
        self._json_response(200, projection, body)

    def _scope_observed_repositories(self, body: bool) -> None:
        """GET /api/v1/scope/observed-repositories — observed + managed flag.

        Read-only projection over the neutral, rebuildable
        ``observed_repositories`` discovery projection joined to the
        authoritative ``scope_repositories`` so the UI can distinguish
        only-observed from included repositories.  The projection never
        authorizes or confirms anything.
        """
        from .scope_repositories import list_observed_repositories

        try:
            projection = list_observed_repositories(self.db_path)
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query observed repositories")
        self._json_response(200, projection, body)
