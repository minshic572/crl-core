from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qs

from . import database
from .api_presentation import _build_provenance_item, _build_provenance_source_link
from .api_queries import _get_object_store
from .api_validation import (
    _MAX_QUERY_VALUE_LEN,
    _PROVENANCE_REPO_URI_MAX,
    _HttpError,
    _normalize_digest_query,
    _normalize_provenance_repository_uri,
    _validate_evidence_id,
)
from .provenance import (
    SLSA_PREDICATE,
    ArtifactContext,
    select_valid_provenance_candidates,
    validate_provenance_evidence_row,
)
from .provenance import Invalid as ProvenanceInvalid
from .provenance import Unavailable as ProvenanceUnavailable

_PROVENANCE_DEFAULT_LIMIT = 20
_PROVENANCE_MAX_LIMIT = 50
_PROVENANCE_MAX_OFFSET = 10_000
_PROVENANCE_STATUS_VALUES = frozenset({
    "discovered_unverified", "verified", "rejected", "execution_error",
})


class ProvenanceEndpoints:
    # ---- SLSA Provenance read-only API (SLSA-PROVENANCE-READ-API-DESIGN.md) ----

    def _provenance_list(self, body: bool) -> None:
        """GET/HEAD /api/v1/provenance?repositoryUri=...&digest=...

        External-systems entry point: locate the Artifact by its immutable
        ``repositoryUri + digest`` identity, then list its readable SLSA
        Provenance.  Strictly read-only: zero DB writes, zero network, zero
        Operation.  Missing Provenance is a 200 empty collection — never a
        generation/completion trigger.
        """
        self._reject_unknown_query_params(
            frozenset({"repositoryUri", "digest", "status", "limit", "offset"}))
        repository_uri = self._provenance_query_param(
            "repositoryUri", required=True, max_len=_PROVENANCE_REPO_URI_MAX)
        digest = self._provenance_query_param(
            "digest", required=True, max_len=_MAX_QUERY_VALUE_LEN)
        status = self._provenance_query_param("status", required=False, max_len=64)
        if status is not None and status not in _PROVENANCE_STATUS_VALUES:
            raise _HttpError(400, "bad_request",
                             f"invalid status filter: {status}")
        limit = self._provenance_limit()
        offset = self._provenance_offset()

        digest_hex = _normalize_digest_query(digest)
        canonical_uri = _normalize_provenance_repository_uri(repository_uri)
        try:
            with database.open_connection(self.db_path) as conn:
                rows = conn.execute(
                    "SELECT id, repository_uri, digest_algorithm, digest_hex "
                    "FROM artifacts "
                    "WHERE repository_uri = ? AND digest_algorithm = 'sha256' "
                    "AND digest_hex = ?",
                    (canonical_uri, digest_hex),
                ).fetchall()
                if not rows:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")
                if len(rows) > 1:
                    raise _HttpError(409, "artifact_identity_ambiguous",
                                     "artifact identity is ambiguous")
                self._provenance_collection(
                    conn, dict(rows[0]), status, limit, offset, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SLSA provenance")

    def _source_trace(self, artifact_id: str, body: bool) -> None:
        from .per_evidence_verification import complete_basis, expected_basis_from_config
        from .source_trace import source_origins, source_trace

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", artifact_id):
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "?" in self.path:
            raise _HttpError(400, "bad_request", "source trace accepts no parameters")
        adapters = getattr(getattr(self.config, "_doc", None), "adapters", ())
        origins = source_origins(adapters)
        basis = complete_basis(expected_basis_from_config(self.config))
        with database.open_connection(self.db_path) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            result = source_trace(
                conn, artifact_id, _get_object_store(self), basis, origins,
                trusted_builder=getattr(self.config, "trusted_buildx_v2_builder_id", None))
        if result is None:
            raise _HttpError(404, "artifact_not_found", "artifact not found")
        self._json_response(200, result, body)

    def _artifact_provenance(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/provenance

        Control-plane / diagnostic entry point that shares the exact same
        query, validation and item schema as the digest entry point.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        self._reject_unknown_query_params(frozenset({"status", "limit", "offset"}))
        status = self._provenance_query_param("status", required=False, max_len=64)
        if status is not None and status not in _PROVENANCE_STATUS_VALUES:
            raise _HttpError(400, "bad_request",
                             f"invalid status filter: {status}")
        limit = self._provenance_limit()
        offset = self._provenance_offset()
        try:
            with database.open_connection(self.db_path) as conn:
                artifact = conn.execute(
                    "SELECT id, repository_uri, digest_algorithm, digest_hex "
                    "FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if artifact is None:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")
                self._provenance_collection(
                    conn, dict(artifact), status, limit, offset, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SLSA provenance")

    def _provenance_limit(self) -> int:
        raw = self._provenance_query_param("limit", required=False, max_len=16)
        if raw is None:
            return _PROVENANCE_DEFAULT_LIMIT
        if not raw.isascii() or not raw.isdigit():
            raise _HttpError(400, "bad_request",
                             "limit must be a non-negative integer")
        value = int(raw, 10)
        if value < 1 or value > _PROVENANCE_MAX_LIMIT:
            raise _HttpError(400, "bad_request",
                             f"limit must be 1-{_PROVENANCE_MAX_LIMIT}")
        return value

    def _provenance_offset(self) -> int:
        raw = self._provenance_query_param("offset", required=False, max_len=16)
        if raw is None:
            return 0
        if not raw.isascii() or not raw.isdigit():
            raise _HttpError(400, "bad_request",
                             "offset must be a non-negative integer")
        value = int(raw, 10)
        if value > _PROVENANCE_MAX_OFFSET:
            raise _HttpError(400, "bad_request",
                             f"offset exceeds maximum of {_PROVENANCE_MAX_OFFSET}")
        return value

    def _provenance_collection(
        self, conn, artifact: dict[str, Any], status: str | None,
        limit: int, offset: int, body: bool,
    ) -> None:
        """Shared collection logic for both collection endpoints.

        Runs inside the caller's single read-only connection.  Object-store
        reads happen only after the DB results are materialized.  All SQL is
        parameterized; the dynamic ``IN`` is built from already-counted
        internal evidence IDs only.
        """
        artifact_ctx = ArtifactContext(
            artifact_id=artifact["id"],
            repository_uri=artifact["repository_uri"],
            digest_hex=artifact["digest_hex"],
        )
        base_sql = (
            "SELECT er.id, er.artifact_id, er.subject_uri, er.subject_digest_hex, "
            "er.predicate_type, er.producer_id, er.producer_name, "
            "er.producer_version, er.discovery_method, "
            "er.statement_sha256, er.statement_size_bytes, "
            "er.statement_storage_uri, er.statement_media_type, "
            "er.observed_at, er.last_seen_at, er.status, "
            "er.signature_profile, er.signature_identity "
            "FROM evidence_records er "
            "WHERE er.artifact_id = ? AND er.predicate_type = ?"
        )
        params: list[Any] = [artifact["id"], SLSA_PREDICATE]
        if status is not None:
            base_sql += " AND er.status = ?"
            params.append(status)
        base_sql += " ORDER BY er.last_seen_at DESC, er.id DESC LIMIT 201"
        rows = conn.execute(base_sql, params).fetchall()

        if not rows:
            result = self._provenance_collection_wrapper(
                artifact, [], limit, offset,
                quality_partial=False, invalid_count=0, unavailable_count=0)
            self._json_response(200, result, body)
            return

        store = _get_object_store(self)
        selection = select_valid_provenance_candidates(
            [dict(r) for r in rows], store, artifact_ctx)

        if selection.limit_exceeded:
            raise _HttpError(503, "provenance_candidate_limit_exceeded",
                             "too many SLSA provenance candidates for this artifact")
        if not selection.valid:
            if selection.unavailable_count > 0:
                raise _HttpError(503, "object_store_unavailable",
                                 "could not read SLSA provenance evidence")
            raise _HttpError(500, "provenance_evidence_invalid",
                             "no readable SLSA provenance evidence is available")

        valid_ids = [v.row["id"] for v in selection.valid]
        placeholders = ",".join("?" for _ in valid_ids)

        # Batch Source Link counts scoped to the current artifact identity —
        # an evidence_record_id alone is never trusted to cross artifacts.
        link_counts: dict[str, dict[str, int]] = {}
        for lr in conn.execute(
            "SELECT evidence_record_id, link_status, COUNT(*) AS n "
            "FROM source_artifact_links "
            f"WHERE evidence_record_id IN ({placeholders}) "
            "AND artifact_id = ? AND artifact_repository_uri = ? "
            "AND digest_hex = ? "
            "GROUP BY evidence_record_id, link_status",
            valid_ids + [artifact["id"], artifact["repository_uri"],
                         artifact["digest_hex"]],
        ).fetchall():
            link_counts.setdefault(lr["evidence_record_id"], {})[
                lr["link_status"]] = lr["n"]

        # Batch latest fixed-policy verification bound to each Evidence —
        # evidence_id and artifact_id must agree.
        evidence_ver: dict[str, dict[str, Any]] = {}
        for vr in conn.execute(
            "SELECT evidence_id, status, trust_policy_digest, verified_at, "
            "ROW_NUMBER() OVER (PARTITION BY evidence_id "
            "ORDER BY verified_at DESC, id DESC) AS rn "
            "FROM verification_records "
            f"WHERE evidence_id IN ({placeholders}) "
            "AND artifact_id = ? AND verification_kind = 'fixed-policy'",
            valid_ids + [artifact["id"]],
        ).fetchall():
            if vr["rn"] == 1 and vr["evidence_id"] not in evidence_ver:
                evidence_ver[vr["evidence_id"]] = {
                    "status": vr["status"],
                    "trust_policy_digest": vr["trust_policy_digest"],
                    "verified_at": vr["verified_at"],
                }

        # Single artifact-level latest fixed-policy verification (fallback).
        # Only rows with no Evidence binding are artifact-level; a row bound
        # to another Evidence must never become scope=artifact for this one.
        artifact_ver_row = conn.execute(
            "SELECT status, trust_policy_digest, verified_at "
            "FROM verification_records "
            "WHERE artifact_id = ? AND evidence_id IS NULL "
            "AND verification_kind = 'fixed-policy' "
            "ORDER BY verified_at DESC, id DESC LIMIT 1",
            (artifact["id"],),
        ).fetchone()
        artifact_ver = None
        if artifact_ver_row is not None:
            artifact_ver = {
                "status": artifact_ver_row["status"],
                "trust_policy_digest": artifact_ver_row["trust_policy_digest"],
                "verified_at": artifact_ver_row["verified_at"],
            }

        items: list[dict[str, Any]] = []
        for valid in selection.valid:
            evidence_id = valid.row["id"]
            bound = evidence_ver.get(evidence_id)
            if bound is not None:
                chosen, scope = bound, "evidence"
            elif artifact_ver is not None:
                chosen, scope = artifact_ver, "artifact"
            else:
                chosen, scope = None, None
            items.append(_build_provenance_item(
                valid.row, valid.projection, chosen, scope,
                link_counts.get(evidence_id, {})))

        # Apply offset/limit over the fully validated valid items only;
        # ``total`` stays the full valid count regardless of the slice.
        total = len(items)
        sliced = items[offset:offset + limit]

        partial = selection.invalid_count > 0 or selection.unavailable_count > 0
        result = self._provenance_collection_wrapper(
            artifact, sliced, limit, offset,
            quality_partial=partial,
            invalid_count=selection.invalid_count,
            unavailable_count=selection.unavailable_count,
            total=total,
        )
        self._json_response(200, result, body)

    def _provenance_collection_wrapper(
        self, artifact: dict[str, Any], items: list[dict[str, Any]],
        limit: int, offset: int, *,
        quality_partial: bool, invalid_count: int, unavailable_count: int,
        total: int | None = None,
    ) -> dict[str, Any]:
        warnings: list[str] = []
        if invalid_count > 0:
            warnings.append("provenance_candidate_invalid")
        if unavailable_count > 0:
            warnings.append("provenance_candidate_unavailable")
        return {
            "apiVersion": "crl.dev/slsa-provenance/v1",
            "artifact": {
                "id": artifact["id"],
                "repositoryUri": artifact["repository_uri"],
                "digest": f"sha256:{artifact['digest_hex']}",
            },
            "items": items,
            "total": len(items) if total is None else total,
            "limit": limit,
            "offset": offset,
            "quality": {
                "partial": quality_partial,
                "invalidCandidateCount": invalid_count,
                "unavailableCandidateCount": unavailable_count,
                "warnings": warnings,
            },
        }

    def _provenance_detail(self, evidence_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/provenance/{evidenceId} — structured detail."""
        _validate_evidence_id(evidence_id)
        # No query parameters are accepted on the detail route.
        self._reject_unknown_query_params(frozenset())
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT er.id, er.artifact_id, er.subject_uri, "
                    "er.subject_digest_hex, er.predicate_type, "
                    "er.producer_id, er.producer_name, er.producer_version, "
                    "er.discovery_method, er.statement_sha256, "
                    "er.statement_size_bytes, er.statement_storage_uri, "
                    "er.statement_media_type, er.observed_at, "
                    "er.last_seen_at, er.status, er.signature_profile, "
                    "er.signature_identity "
                    "FROM evidence_records er WHERE er.id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row or row["predicate_type"] != SLSA_PREDICATE:
                    raise _HttpError(404, "provenance_not_found",
                                     "SLSA provenance evidence not found")
                artifact = conn.execute(
                    "SELECT id, repository_uri, digest_algorithm, digest_hex "
                    "FROM artifacts WHERE id = ?",
                    (row["artifact_id"],),
                ).fetchone()
                if artifact is None:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")

                store = _get_object_store(self)
                validation = validate_provenance_evidence_row(
                    dict(row), store,
                    ArtifactContext(
                        artifact_id=artifact["id"],
                        repository_uri=artifact["repository_uri"],
                        digest_hex=artifact["digest_hex"],
                    ),
                )
                if isinstance(validation, ProvenanceUnavailable):
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SLSA provenance evidence")
                if isinstance(validation, ProvenanceInvalid):
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")
                valid = validation

                links = conn.execute(
                    "SELECT id, source_repository_uri, commit_sha, "
                    "build_run_id, provider, external_run_id, attempt, "
                    "link_source, link_status, link_reason, "
                    "verification_record_id, observed_at, last_seen_at "
                    "FROM source_artifact_links "
                    "WHERE evidence_record_id = ? "
                    "AND artifact_id = ? AND artifact_repository_uri = ? "
                    "AND digest_hex = ? "
                    "ORDER BY last_seen_at DESC, id DESC",
                    (evidence_id, artifact["id"], artifact["repository_uri"],
                     artifact["digest_hex"]),
                ).fetchall()
                link_counts: dict[str, int] = {}
                for link in links:
                    link_counts[link["link_status"]] = (
                        link_counts.get(link["link_status"], 0) + 1)

                ev_ver = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at "
                    "FROM verification_records "
                    "WHERE evidence_id = ? AND artifact_id = ? "
                    "AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 1",
                    (evidence_id, artifact["id"]),
                ).fetchone()
                art_ver = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at "
                    "FROM verification_records "
                    "WHERE artifact_id = ? AND evidence_id IS NULL "
                    "AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 1",
                    (artifact["id"],),
                ).fetchone()
                if ev_ver is not None:
                    chosen, scope = dict(ev_ver), "evidence"
                elif art_ver is not None:
                    chosen, scope = dict(art_ver), "artifact"
                else:
                    chosen, scope = None, None

                item = _build_provenance_item(
                    dict(row), valid.projection, chosen, scope, link_counts)
                result = {
                    "apiVersion": "crl.dev/slsa-provenance/v1",
                    "artifact": {
                        "id": artifact["id"],
                        "repositoryUri": artifact["repository_uri"],
                        "digest": f"sha256:{artifact['digest_hex']}",
                    },
                    "evidence": item,
                    "subjects": valid.projection.subjects,
                    "declaredProvenance": valid.projection.declared_provenance,
                    "correlations": {
                        "sourceLinks": [_build_provenance_source_link(l)
                                        for l in links],
                    },
                }
                self._json_response(200, result, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SLSA provenance detail")

    def _provenance_statement(self, evidence_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/provenance/{evidenceId}/statement — raw bytes.

        Returns the original in-toto Statement bytes byte-for-byte identical
        to the object store (no re-serialization), after the full §9
        validation.  HEAD performs the same identity/integrity checks and
        returns the same headers with an empty body.  No Range, no content
        negotiation, no client-supplied storage URI or digest.
        """
        _validate_evidence_id(evidence_id)
        # No query parameters are accepted on the raw statement route.
        self._reject_unknown_query_params(frozenset())
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT id, artifact_id, predicate_type, "
                    "discovery_method, status, statement_sha256, "
                    "statement_size_bytes, statement_storage_uri "
                    "FROM evidence_records WHERE id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row or row["predicate_type"] != SLSA_PREDICATE:
                    raise _HttpError(404, "provenance_not_found",
                                     "SLSA provenance evidence not found")
                artifact = conn.execute(
                    "SELECT id, repository_uri, digest_hex "
                    "FROM artifacts WHERE id = ?",
                    (row["artifact_id"],),
                ).fetchone()
                if artifact is None:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")

                store = _get_object_store(self)
                validation = validate_provenance_evidence_row(
                    dict(row), store,
                    ArtifactContext(
                        artifact_id=artifact["id"],
                        repository_uri=artifact["repository_uri"],
                        digest_hex=artifact["digest_hex"],
                    ),
                )
                if isinstance(validation, ProvenanceUnavailable):
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SLSA provenance evidence")
                if isinstance(validation, ProvenanceInvalid):
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")

                # Re-read the validated object; do the full bounded read and
                # verification before any response header is sent so a failed
                # download can never produce a half-200 body.
                digest_hex = row["statement_sha256"]
                try:
                    data = store.get(digest_hex)
                except ValueError:
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")
                except OSError:
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SLSA provenance evidence")
                if data is None or (
                        hashlib.sha256(data).hexdigest() != digest_hex):
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")
                self._send_statement_bytes(evidence_id, data, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not read SLSA provenance statement")

    # ---- provenance query-param helpers --------------------------------

    def _provenance_query_param(self, name: str, *, required: bool,
                                max_len: int) -> str | None:
        """Strict single-value query param reader for the Provenance API.

        Rejects missing (when required), duplicate, empty and oversized
        values as 400 — never 'first value wins' semantics.  ``keep_blank_values``
        is enabled so ``?param=`` is detected as an empty (bad) value.
        """
        if "?" not in self.path:
            if required:
                raise _HttpError(400, "bad_request",
                                 f"missing query parameter: {name}")
            return None
        qs = self.path.split("?", 1)[1]
        parsed = parse_qs(qs, keep_blank_values=True)
        values = parsed.get(name, [])
        if not values:
            if required:
                raise _HttpError(400, "bad_request",
                                 f"missing query parameter: {name}")
            return None
        if len(values) > 1:
            raise _HttpError(400, "bad_request",
                             f"duplicate query parameter: {name}")
        val = values[0]
        if not val:
            raise _HttpError(400, "bad_request",
                             f"empty query parameter: {name}")
        if len(val) > max_len:
            raise _HttpError(400, "bad_request",
                             f"query parameter too long: {name}")
        return val

    def _reject_unknown_query_params(self, allowed: frozenset[str]) -> None:
        if "?" not in self.path:
            return
        qs = self.path.split("?", 1)[1]
        parsed = parse_qs(qs, keep_blank_values=True)
        for key in parsed:
            if key not in allowed:
                raise _HttpError(400, "bad_request",
                                 f"unknown query parameter: {key}")

    def _send_statement_bytes(self, evidence_id: str, data: bytes,
                              body: bool) -> None:
        """Send the raw in-toto Statement bytes with the §8 fixed headers.

        All headers are derived only from the validated evidence ID and the
        actual object bytes — never from client input.  ``Cache-Control:
        no-store`` and ``X-Content-Type-Options: nosniff`` are added by the
        shared security headers.
        """
        sha256 = hashlib.sha256(data).hexdigest()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.in-toto+json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("ETag", f'"sha256-{sha256}"')
        self.send_header("X-Content-SHA256", f"sha256:{sha256}")
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="{evidence_id}.intoto.json"',
        )
        self._security_headers()
        self.end_headers()
        if body:
            self.wfile.write(data)
