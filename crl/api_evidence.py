from __future__ import annotations

from . import database
from .api_presentation import _build_crl_observation, _predicate_short_name
from .api_validation import _HttpError


class EvidenceEndpoints:
    # ---- evidence list (Slice 4) ------------------------------------------

    def _evidence_list(self, body: bool) -> None:
        """GET /api/v1/evidence"""
        try:
            with database.open_connection(self.db_path) as conn:
                artifact_id = self._query_param("artifactId")
                subject_digest = self._query_param("subject")
                predicate_type = self._query_param("predicateType")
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

                if predicate_type is not None and not predicate_type.startswith("https://"):
                    raise _HttpError(400, "bad_request",
                                    "predicateType must be a full URI")

                query = (
                    "SELECT er.id, er.artifact_id, er.subject_kind, er.subject_uri, "
                    "er.subject_digest_algorithm, er.subject_digest_hex, "
                    "er.predicate_type, er.producer_id, er.producer_name, "
                    "er.producer_version, er.discovery_method, "
                    "er.statement_sha256, er.statement_size_bytes, er.statement_storage_uri, "
                    "er.observed_at, er.last_seen_at, er.status, "
                    "er.signature_profile, er.signature_identity, "
                    "er.crl_tool_name, er.crl_tool_version, er.crl_vuln_db_version, "
                    "er.crl_scan_db_ref, er.crl_config_digest, "
                    "er.crl_started_at, er.crl_finished_at "
                    "FROM evidence_records er "
                )
                params: list[str] = []
                conditions: list[str] = []

                if artifact_id is not None:
                    conditions.append("er.artifact_id = ?")
                    params.append(artifact_id)
                if subject_digest is not None:
                    conditions.append("er.subject_digest_hex = ?")
                    params.append(subject_digest)
                if predicate_type is not None:
                    conditions.append("er.predicate_type = ?")
                    params.append(predicate_type)
                if status is not None:
                    if status not in ("discovered_unverified", "verified",
                                      "rejected", "execution_error"):
                        raise _HttpError(400, "bad_request",
                                        f"invalid status filter: {status}")
                    conditions.append("er.status = ?")
                    params.append(status)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY er.last_seen_at DESC, er.id DESC LIMIT ?"
                params.append(str(limit))

                rows = conn.execute(query, params).fetchall()

                # Fetch latest verifications for all returned artifacts
                # inside the connection block before it closes.
                latest_ver_map: dict[str, dict[str, str]] = {}
                if rows:
                    art_ids = [r["artifact_id"] for r in rows]
                    placeholders = ",".join("?" for _ in art_ids)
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
                        art_ids,
                    ).fetchall()
                    for vr in ver_rows:
                        aid = vr["artifact_id"]
                        if aid not in latest_ver_map:
                            latest_ver_map[aid] = {
                                "status": vr["status"],
                                "trustPolicyDigest": vr["trust_policy_digest"],
                                "verifiedAt": vr["verified_at"],
                            }

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable", "could not query evidence")

        items = []
        for row in rows:
            latest_ver = latest_ver_map.get(row["artifact_id"])

            items.append({
                "id": row["id"],
                "artifactId": row["artifact_id"],
                "subject": {
                    "kind": row["subject_kind"],
                    "uri": row["subject_uri"],
                    "digest": {"sha256": row["subject_digest_hex"]},
                },
                "predicateType": row["predicate_type"],
                "predicateName": _predicate_short_name(row["predicate_type"]),
                "producer": {
                    "id": row["producer_id"],
                    "name": row["producer_name"],
                    "version": row["producer_version"],
                },
                "statement": {
                    "sha256": row["statement_sha256"],
                    "sizeBytes": row["statement_size_bytes"],
                    "storageUri": row["statement_storage_uri"],
                },
                "discoveryMethod": row["discovery_method"],
                "status": row["status"],
                "observedAt": row["observed_at"],
                "lastSeenAt": row["last_seen_at"],
                "signatureProfile": row["signature_profile"],
                "signatureIdentity": row["signature_identity"],
                "crlObservation": _build_crl_observation(row),
                "latestVerification": latest_ver,
            })

        result = {"items": items, "limit": limit}
        self._json_response(200, result, body)

    # ---- evidence detail (Slice 4) ----------------------------------------

    def _evidence_detail(self, evidence_id: str, body: bool) -> None:
        """GET /api/v1/evidence/{id}"""
        if not evidence_id or len(evidence_id) > 128:
            raise _HttpError(400, "bad_request", "invalid evidence ID")
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT er.* FROM evidence_records er "
                    "WHERE er.id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row:
                    raise _HttpError(404, "not_found", "evidence record not found")

                ver_rows = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at, error_code "
                    "FROM verification_records "
                    "WHERE artifact_id = ? AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 20",
                    (row["artifact_id"],),
                ).fetchall()

                from .per_evidence_verification import (
                    current_evidence_slot,
                )
                from .object_store import ObjectStore
                pev_row = current_evidence_slot(
                    conn, row["artifact_id"], evidence_id,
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

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable", "could not query evidence detail")

        detail = {
            "id": row["id"],
            "artifactId": row["artifact_id"],
            "subject": {
                "kind": row["subject_kind"],
                "uri": row["subject_uri"],
                "digest": {"sha256": row["subject_digest_hex"]},
            },
            "predicateType": row["predicate_type"],
            "predicateName": _predicate_short_name(row["predicate_type"]),
            "producer": {
                "id": row["producer_id"],
                "name": row["producer_name"],
                "version": row["producer_version"],
            },
            "statement": {
                "sha256": row["statement_sha256"],
                "sizeBytes": row["statement_size_bytes"],
                "storageUri": row["statement_storage_uri"],
            },
            "discoveryMethod": row["discovery_method"],
            "status": row["status"],
            "observedAt": row["observed_at"],
            "lastSeenAt": row["last_seen_at"],
            "signatureProfile": row["signature_profile"],
            "signatureIdentity": row["signature_identity"],
            "crlObservation": _build_crl_observation(row),
            "referrer": {
                "digest": row["referrer_digest"],
                "mediaType": row["referrer_media_type"],
                "discoveryMethod": row["discovery_method"],
            },
            "verificationHistory": [
                {"status": vr["status"], "trustPolicyDigest": vr["trust_policy_digest"],
                 "verifiedAt": vr["verified_at"], "errorCode": vr["error_code"]}
                for vr in ver_rows
            ],
            "perEvidenceVerification": (
                None if pev_row is None else {
                    "status": pev_row["status"],
                    "attemptScope": pev_row["attemptScope"],
                    "kind": pev_row["kind"],
                    "setDigest": pev_row["setDigest"],
                    "signatureObjectSha256": pev_row["signatureObjectSha256"],
                    "precisePolicyDigest": pev_row["precisePolicyDigest"],
                    "signerId": pev_row["signerId"],
                    "publicKeySha256": pev_row["publicKeySha256"],
                    "trustAnchorDigest": pev_row["trustAnchorDigest"],
                    "verifiedAt": pev_row["verifiedAt"],
                    "errorCode": pev_row["errorCode"],
                }
            ),
            "downloadAvailable": False,
        }
        self._json_response(200, detail, body)
