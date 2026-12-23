"""Terminal-transaction record persistence helpers for the Worker.

Extracted from :meth:`crl.worker.Worker._execute`; ordering and SQL are
unchanged.
"""

from __future__ import annotations

import json
from typing import Any

from .shared import utcnow


def persist_terminal_handler_records(
    conn: Any, claimed: dict[str, Any], result: dict[str, Any],
) -> None:
    """Write handler-produced records inside the terminal transaction."""
    # If the handler produced a verification record or dispatch
    # record, write it now inside the same transaction.
    if "verification_record" in result:
        vr = result["verification_record"]
        conn.execute(
            """INSERT OR IGNORE INTO verification_records
               (id, artifact_id, verifier_id, verifier_url_origin,
                trust_policy_digest, verification_kind,
                trust_anchor_digest, status, verified_at,
                evidence_id, error_code, error_message,
                details_json)
               VALUES (?, ?, ?, ?, ?, 'fixed-policy', ?, ?, ?, ?,
                       ?, ?, ?)""",
            (
                vr["id"], vr["artifact_id"],
                vr["verifier_id"], vr["verifier_url_origin"],
                vr["trust_policy_digest"],
                vr.get("trust_anchor_digest",
                       vr.get("trust_policy_digest", "")),
                vr["status"], vr["verified_at"], vr["evidence_id"],
                vr["error_code"], vr["error_message"],
                vr["details_json"],
            ),
        )
    if "dispatch_record" in result:
        dr = result["dispatch_record"]
        conn.execute(
            """INSERT OR IGNORE INTO operation_dispatch_records
               (id, operation_id, provider, repository_id, workflow_id,
                ref, commit_sha, request_sha256, status, external_run_id,
                external_url, dispatched_at, error_code, error_message,
                response_summary_json)
               VALUES (?, ?, 'gitea', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                dr["id"], dr["operation_id"],
                dr["repository_id"], dr["workflow_id"],
                dr["ref"], dr["commit_sha"], dr["request_sha256"],
                dr["status"], dr["external_run_id"],
                dr["external_url"], dr["dispatched_at"],
                dr["error_code"], dr["error_message"],
                dr["response_summary_json"],
            ),
        )
    if "result_object_record" in result:
        ro = result["result_object_record"]
        conn.execute(
            """INSERT OR IGNORE INTO operation_result_objects
               (id, operation_id, artifact_id, result_kind, media_type,
                sha256, size_bytes, storage_uri, created_at, summary_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                ro["id"], ro["operation_id"],
                ro["artifact_id"], ro["result_kind"],
                ro["media_type"], ro["sha256_hex"],
                ro["size_bytes"], ro["storage_uri"],
                ro["created_at"], ro["summary_json"],
            ),
        )

    # Phase D: CRL Observation evidence record.  Written inside the
    # same terminal transaction so the raw object (written earlier)
    # and its DB projection commit atomically with the operation
    # terminal state.
    if "evidence_entry" in result:
        ee = result["evidence_entry"]
        conn.execute(
            "INSERT INTO evidence_records "
            "(id, artifact_id, application_id, subject_kind, subject_uri, "
            "subject_digest_algorithm, subject_digest_hex, predicate_type, "
            "producer_id, producer_name, producer_version, discovery_method, "
            "referrer_digest, referrer_media_type, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json, signature_profile, signature_identity, "
            "crl_tool_name, crl_tool_version, crl_vuln_db_version, "
            "crl_scan_db_ref, crl_config_digest, crl_started_at, crl_finished_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(artifact_id, predicate_type, producer_id, statement_sha256) "
            "DO UPDATE SET "
            "last_seen_at = excluded.last_seen_at, "
            "crl_tool_name = COALESCE(excluded.crl_tool_name, evidence_records.crl_tool_name), "
            "crl_tool_version = COALESCE(excluded.crl_tool_version, evidence_records.crl_tool_version), "
            "crl_vuln_db_version = COALESCE(excluded.crl_vuln_db_version, evidence_records.crl_vuln_db_version), "
            "crl_scan_db_ref = COALESCE(excluded.crl_scan_db_ref, evidence_records.crl_scan_db_ref), "
            "crl_config_digest = COALESCE(excluded.crl_config_digest, evidence_records.crl_config_digest)",
            (
                ee["id"], ee["artifact_id"],
                ee.get("application_id"),
                ee["subject_kind"], ee["subject_uri"],
                ee["subject_digest_algorithm"], ee["subject_digest_hex"],
                ee["predicate_type"], ee["producer_id"],
                ee.get("producer_name"), ee.get("producer_version"),
                ee["discovery_method"],
                ee.get("referrer_digest"), ee.get("referrer_media_type"),
                ee["envelope_sha256"], ee["envelope_size_bytes"],
                ee["envelope_storage_uri"],
                ee["statement_sha256"], ee["statement_size_bytes"],
                ee["statement_storage_uri"], ee["statement_media_type"],
                ee["observed_at"], ee["last_seen_at"],
                ee.get("status", "discovered_unverified"),
                ee["summary_json"], ee["signature_profile"],
                ee.get("signature_identity"),
                ee.get("crl_tool_name"), ee.get("crl_tool_version"),
                ee.get("crl_vuln_db_version"), ee.get("crl_scan_db_ref"),
                ee.get("crl_config_digest"),
                ee.get("crl_started_at"), ee.get("crl_finished_at"),
            ),
        )

    # CRL-SYFT-05: controlled isolation of older CRL CycloneDX
    # Evidence rows that no longer validate.  Runs INSIDE the
    # terminal transaction (never in the read-only API): each
    # confirmed-corrupt row is marked ``execution_error`` (the
    # object and history are preserved) and a fixed, sanitized DQ
    # issue is upserted with the Evidence ID as external_ref.
    if "sbom_evidence_isolation" in result:
        from .imports import _upsert_data_quality_issue
        now_dq = utcnow()
        for entry in result["sbom_evidence_isolation"]:
            conn.execute(
                "UPDATE evidence_records SET status = "
                "'execution_error' WHERE id = ? AND status <> "
                "'execution_error'",
                (entry["evidence_id"],),
            )
            _upsert_data_quality_issue(conn, entry, now_dq)

    if "signed_manifest_object" in result:
        from .per_evidence_verification import (
            insert_signed_manifest_object,
        )
        smo = result["signed_manifest_object"]
        insert_signed_manifest_object(
            conn,
            artifact_id=smo["artifact_id"],
            subject_uri=smo["subject_uri"],
            subject_digest_hex=smo["subject_digest_hex"],
            signature_object_sha256=smo[
                "signature_object_sha256"],
            storage_uri=smo["storage_uri"],
            size_bytes=smo["size_bytes"],
            manifest_sha256=smo["manifest_sha256"],
            set_digest=smo["set_digest"],
            signer_id=smo["signer_id"],
            public_key_sha256=smo["public_key_sha256"],
            created_by_operation=claimed["id"],
            created_at=smo.get("created_at"),
        )

    # Per-evidence verification conclusions are append-only.
    if "per_evidence_records" in result:
        from .per_evidence_verification import (
            append_verification_record,
        )
        for record in result["per_evidence_records"]:
            append_verification_record(
                conn,
                evidence_id=record["evidence_id"],
                artifact_id=record["artifact_id"],
                operation_id=record["operation_id"],
                attempt_scope=record["attempt_scope"],
                kind=record["kind"],
                status=record["status"],
                signature_object_sha256=record.get(
                    "signature_object_sha256"),
                manifest_sha256=record.get("manifest_sha256"),
                set_digest=record.get("set_digest"),
                set_digest_version=record.get(
                    "set_digest_version"),
                member_identity_value=record.get(
                    "member_identity"),
                precise_policy_digest=record.get(
                    "precise_policy_digest"),
                signer_id=record.get("signer_id"),
                public_key_sha256=record.get(
                    "public_key_sha256"),
                trust_anchor_digest=record.get(
                    "trust_anchor_digest"),
                error_code=record.get("error_code"),
                error_message=record.get("error_message"),
                details=record.get("details"),
                verified_at=record.get("verified_at"),
            )

    # Slice 6: signature record from sign-evidence handler.
    if "signature_record" in result:
        sr = result["signature_record"]
        # Use INSERT OR REPLACE so the record transitions from
        # signing_requested to its final status.
        conn.execute(
            """INSERT OR REPLACE INTO operation_signature_records
               (id, operation_id, artifact_id, repository_uri,
                digest_hex, signer_id, signer_url_origin,
                evidence_set_sha256, evidence_manifest_sha256,
                request_sha256, status, signed_at,
                verifier_record_id, error_code, error_message,
                response_summary_json, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                sr["id"], sr["operation_id"],
                sr["artifact_id"], sr["repository_uri"],
                sr["digest_hex"], sr["signer_id"],
                sr["signer_url_origin"], sr["evidence_set_sha256"],
                sr["evidence_manifest_sha256"], sr["request_sha256"],
                sr["status"], sr.get("signed_at"),
                sr.get("verifier_record_id"),
                sr.get("error_code"), sr.get("error_message"),
                sr["response_summary_json"],
                sr["created_at"], sr.get("updated_at", sr["created_at"]),
            ),
        )


def persist_source_link_result(
    conn: Any, claimed: dict[str, Any], result: dict[str, Any],
    harbor_origin: Any,
) -> None:
    """Persist the trusted-build source-link outcome inside the terminal transaction."""
    # Link-D: trusted-build source link.  The candidate was parsed
    # from the result object by the handler; the authoritative DB
    # cross-checks run here, inside the terminal transaction, so a
    # verified link and the operation terminal state are atomic.
    if "source_link_candidate" in result or "source_link_issue" in result:
        from .operations.trusted_build_result import (
            write_trusted_build_source_link,
        )
        from .imports import _upsert_data_quality_issue

        dq_entries: list[dict[str, object]] = []
        link_outcome: dict[str, object] = {
            "written": False, "reason": "missing_result_digest",
        }
        if "source_link_candidate" in result:
            link_outcome = write_trusted_build_source_link(
                conn,
                operation_id=claimed["id"],
                target_uri=claimed["target_uri"],
                target_digest=claimed["target_digest"],
                candidate=result["source_link_candidate"],
                dq_entries=dq_entries,
                harbor_origin=harbor_origin,
            )
        else:
            issue_code, issue_message = result["source_link_issue"]
            link_outcome["reason"] = issue_code
            dq_entries.append({
                "collector": "trusted-build",
                "target_key": claimed["target_uri"] or claimed["id"],
                "resource_kind": "source_artifact_link",
                "external_ref": claimed["id"],
                "issue_code": issue_code,
                "message": str(issue_message)[:1024],
            })

        now = utcnow()
        for dq in dq_entries:
            _upsert_data_quality_issue(conn, dq, now)

        # Backfill the result object record with the resolved
        # artifact once the link is verified.
        if (link_outcome["written"]
                and link_outcome.get("artifact_id")
                and "result_object_record" in result):
            conn.execute(
                "UPDATE operation_result_objects SET artifact_id = ? "
                "WHERE id = ?",
                (link_outcome["artifact_id"],
                 result["result_object_record"]["id"]),
            )

        # A dedicated audit event for the source-link outcome.
        max_seq = conn.execute(
            "SELECT COALESCE(MAX(sequence), 0) as mx "
            "FROM operation_events WHERE operation_id = ?",
            (claimed["id"],),
        ).fetchone()["mx"]
        if link_outcome["written"]:
            link_msg = "trusted-build source link verified"
            link_details = {
                "linkId": link_outcome.get("link_id"),
                "artifactId": link_outcome.get("artifact_id"),
                "linkSource": "trusted-build-result",
                "linkStatus": "verified",
            }
        else:
            link_msg = (
                f"trusted-build source link not written: "
                f"{link_outcome.get('reason', 'missing_result_digest')}"
            )
            link_details = {
                "linkSource": "trusted-build-result",
                "linkStatus": "not_verified",
                "reason": link_outcome.get("reason"),
            }
        conn.execute(
            """INSERT INTO operation_events
               (operation_id, sequence, event_type, status, message,
                details_json, created_at)
               VALUES (?, ?, 'external_result', ?, ?, ?, ?)""",
            (claimed["id"], max_seq + 1, "succeeded",
             link_msg[:2048],
             json.dumps(link_details, ensure_ascii=False)[:65536],
             now),
        )


def persist_upstream_origin_result(
    conn: Any, claimed: dict[str, Any], result: dict[str, Any],
) -> None:
    """Persist the upstream declaration/origin outcome inside the terminal transaction."""
    # Phase 3: upstream declaration + origin write.  The writer
    # consumes ONLY the terminal-verified authoritative snapshot
    # (proven identical to the pre-network execution snapshot) and
    # the outcome from the actual network call; the append-only
    # declaration + cross-class origin upsert run inside this
    # transaction so the audit row, the origin projection and the
    # operation terminal state are atomic (design §8.4).
    if "upstream_origin" in result:
        from .operations.upstream_verifier import (
            record_upstream_origin,
        )
        from .imports import _upsert_data_quality_issue

        snapshot = result.get("upstream_snapshot")
        uo = result["upstream_origin"]
        dq_entries_up: list[dict[str, object]] = []
        origin_outcome = record_upstream_origin(
            conn,
            operation_id=claimed["id"],
            snapshot=snapshot,
            outcome=uo["outcome"],
            dq_entries=dq_entries_up,
            target_key=claimed["target_uri"] or claimed["id"],
        )

        now_up = utcnow()
        for dq in dq_entries_up:
            _upsert_data_quality_issue(conn, dq, now_up)

        max_seq = conn.execute(
            "SELECT COALESCE(MAX(sequence), 0) as mx "
            "FROM operation_events WHERE operation_id = ?",
            (claimed["id"],),
        ).fetchone()["mx"]
        conn.execute(
            """INSERT INTO operation_events
               (operation_id, sequence, event_type, status, message,
                details_json, created_at)
               VALUES (?, ?, 'external_result', 'succeeded', ?, ?, ?)""",
            (claimed["id"], max_seq + 1,
             f"upstream origin verification: "
             f"{origin_outcome['origin_status']}"[:2048],
             json.dumps(origin_outcome, ensure_ascii=False)[:65536],
             now_up),
        )
