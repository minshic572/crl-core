"""Independent semantic vector contract and validator for ArtifactAssessment B1.

This module is intentionally independent of the public Schema field spellings.
Inputs are concrete, abstract, reconstructable semantic facts rather than
product database rows.  Expected values are flat semantic assertions.

Shorthand used by vectors:
- statuses: verified, rejected, execution_error, unknown, not_covered,
  unverified, missing, not_applicable, invalid, mixed.
- currentity: current, stale, unknown, not_applicable.
- V/R/E/U/N/UN/Ms/NA/I are documented by R9 section 3.
- manifest.slot names the gaps evidence-facing slot result: verified, rejected,
  execution_error, not_covered, stale, invalid, unknown, missing.
- origin keys are normalized source keys; sourceClass distinguishes external
  and member provenance without changing the normalized key.
- timestamps are UTC ISO-8601 strings ending in Z.

check_vectors(rows) returns None for the frozen B1 vector set and raises
ValueError with a stable, targeted code for the first violation found.
"""

from __future__ import annotations

import re

# Replaced exactly once by the dispatcher with the canonical vectors.json hash:
# sha256(json.dumps(rows, sort_keys=True, ensure_ascii=False, separators=(",", ":")))
VECTORS_SHA256 = "fbc3cfa5e980b1f6257d3fbdbf5e0ed0fb54553bb4e9308d81f637fa166c9b34"

_ID_RE = re.compile(r"^V-B1-[A-Z0-9]+(?:-[A-Z0-9]+)*$")
_ROW_FIELDS = frozenset({"id", "source", "input", "expected"})
_SCALAR_TYPES = (str, int, bool, type(None))
_MISSING = object()


def _s(source, input_core, expect):
    return {"source": source, "input": input_core, "expect": expect}


# Each entry freezes the required vector id together with its truth source,
# decisive input facts, and decisive semantic expectations.  The canonical
# file hash pin additionally freezes every remaining byte of vectors.json.
FROZEN_SPECS = {
    "V-B1-AC01-FULL-CURRENT": _s(
        "R9:3.2-3.6;R9:A-ACC-01;R2:B1-AC-01",
        {"observations.crl_sbom": "available"},
        {
            "evidence.count.verified": 2,
            "members.verifiedCount": 2,
            "manifest.status": "verified",
            "manifest.currentity": "current",
            "observations.complete": True,
            "actions.empty": True,
        },
    ),
    "V-B1-AC02-EXT-REJECTED-METADATA-RETAINED": _s(
        "R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.state": "rejected"},
        {
            "evidence.status.ev-a": "rejected",
            "evidence.recordMetadataState.ev-a": "retained",
            "evidence.count.rejected": 1,
        },
    ),
    "V-B1-AC02-EXT-EXEC-ERROR-NO-OBJECT-CHECK": _s(
        "R9:3.1-3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.object": "missing"},
        {
            "evidence.status.ev-a": "execution_error",
            "evidence.recordMetadataState.ev-a": "retained",
            "evidence.count.execution_error": 1,
        },
    ),
    "V-B1-AC02-LATEST-BINDING-FAIL-NO-FALLBACK": _s(
        "R9:3.1;R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.binding": "failed"},
        {
            "evidence.status.ev-a": "unknown",
            "evidence.recordMetadataState.ev-a": "empty",
            "fallbackUsed": False,
        },
    ),
    "V-B1-AC02-LATEST-RECORD-NON-VERIFIED-NO-FALLBACK": _s(
        "R9:3.1;R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.state": "unknown"},
        {
            "evidence.status.ev-a": "unknown",
            "evidence.recordMetadataState.ev-a": "empty",
            "fallbackUsed": False,
        },
    ),
    "V-B1-AC02-OBJECT-MISSING-NO-FALLBACK": _s(
        "R9:3.1;R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.object": "missing"},
        {
            "evidence.status.ev-a": "unknown",
            "evidence.reason.ev-a": "object_missing",
            "fallbackUsed": False,
        },
    ),
    "V-B1-AC02-OBJECT-UNREADABLE-NO-FALLBACK": _s(
        "R9:3.1;R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.object": "unreadable"},
        {
            "evidence.status.ev-a": "unknown",
            "evidence.reason.ev-a": "object_unreadable",
            "fallbackUsed": False,
        },
    ),
    "V-B1-AC02-OBJECT-MISMATCH-NO-FALLBACK": _s(
        "R9:3.1;R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"selectedRecord.object": "mismatch"},
        {
            "evidence.status.ev-a": "unknown",
            "evidence.reason.ev-a": "object_mismatch",
            "fallbackUsed": False,
        },
    ),
    "V-B1-AC02-SAME-TIME-TIEBREAK": _s(
        "R9:3.1;R9:A-ACC-02;R2:B1-AC-02",
        {
            "operations": [
                {"id": "op-a", "time": "2026-12-20T00:02:00Z", "outcome": "verified"},
                {"id": "op-b", "time": "2026-12-20T00:02:00Z", "outcome": "rejected"},
            ]
        },
        {
            "selection.selectedOperation": "op-b",
            "evidence.selectedOutcome": "rejected",
            "deterministic": True,
        },
    ),
    "V-B1-AC02-SAME-IDENTITY-CONFLICT-SLOT-R": _s(
        "R9:3.3;R9:3.6;R9:A-ACC-03;R2:B1-AC-02",
        {"evidenceId": "ev-conflict"},
        {
            "evidence.status.ev-conflict": "rejected",
            "evidence.conflictPreserved": True,
            "evidence.count.verified": 0,
        },
    ),
    "V-B1-AC02-INDEPENDENT-V-ADDS-MIXED": _s(
        "R9:3.3;R9:3.6;R9:A-ACC-03;R2:B1-AC-02",
        {"conflictEvidenceId": "ev-conflict"},
        {
            "evidence.aggregate": "mixed",
            "evidence.count.verified": 1,
            "evidence.count.rejected": 1,
            "evidence.conflictRefs": ["ev-conflict"],
        },
    ),
    "V-B1-AC02-MEMBER-EXPLICIT-REJECTED-N": _s(
        "R9:3.3;R9:3.5;R9:A-ACC-02;R2:B1-AC-02",
        {"targetOperation.state": "rejected"},
        {
            "members.status.member-1": "not_covered",
            "members.attempt.member-1": "member-attempt-1",
            "members.verifiedCount": 0,
        },
    ),
    "V-B1-AC02-MEMBER-V-EXTERNAL-R": _s(
        "R9:3.2;R9:3.3;R9:3.5;R9:A-ACC-03;R2:B1-AC-02",
        {"memberId": "member-1"},
        {
            "members.status.member-1": "verified",
            "members.verifiedCount": 1,
            "evidence.status.ev-shared": "rejected",
        },
    ),
    "V-B1-AC02-NON-MEMBER-NO-EXTERNAL": _s(
        "R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"basisAvailable": True},
        {
            "evidence.status.ev-nonmember": "unverified",
            "evidence.count.unverified": 1,
            "members.count": 0,
        },
    ),
    "V-B1-AC02-NON-MEMBER-BASIS-UNAVAILABLE": _s(
        "R9:3.3;R9:A-ACC-02;R2:B1-AC-02",
        {"basisAvailable": False},
        {
            "evidence.status.ev-nonmember": "unknown",
            "evidence.count.unknown": 1,
            "members.count": 0,
        },
    ),
    "V-B1-AC03-SINGLE-RECORD-MISSING": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.record": "missing"},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "unknown",
            "manifest.recordMetadataState": "empty",
            "manifest.slot": "unknown",
            "manifest.reason": "binding_or_projection_unavailable",
        },
    ),
    "V-B1-AC03-SINGLE-RECORD-NON-VERIFIED": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.record": "unverified"},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "unknown",
            "manifest.recordMetadataState": "empty",
            "manifest.slot": "unknown",
            "manifest.reason": "binding_or_projection_unavailable",
        },
    ),
    "V-B1-AC03-SINGLE-BINDING-FAIL": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.binding": "failed"},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "unknown",
            "manifest.recordMetadataState": "empty",
            "manifest.slot": "unknown",
            "manifest.reason": "binding_or_projection_unavailable",
        },
    ),
    "V-B1-AC03-SINGLE-FAILED-CORRUPT-PAYLOAD": _s(
        "R9:3.4;R9:3.6;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.request": "failed_corrupt_payload"},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "unknown",
            "manifest.reason": "projection_invalid",
            "manifest.slot": "invalid",
        },
    ),
    "V-B1-AC03-SINGLE-PENDING": _s(
        "R9:3.4;R9:3.6;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.request": "queued"},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "current",
            "manifest.reason": "pending",
            "manifest.slot": "unknown",
        },
    ),
    "V-B1-AC03-SINGLE-REJECTED": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.request": "rejected_parsed"},
        {
            "manifest.status": "rejected",
            "manifest.currentity": "current",
            "manifest.slot": "rejected",
        },
    ),
    "V-B1-AC03-SINGLE-EXEC-ERROR": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.request": "failed_non_rejected"},
        {
            "manifest.status": "execution_error",
            "manifest.currentity": "current",
            "manifest.slot": "execution_error",
        },
    ),
    "V-B1-AC03-SINGLE-SUCCESS-VERIFIED": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.record": "verified"},
        {
            "manifest.status": "verified",
            "manifest.currentity": "current",
            "manifest.slot": "verified",
            "manifest.rootMetadataState": "present",
        },
    ),
    "V-B1-AC03-PRECISE-SUCCESS": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.kind": "precise"},
        {
            "manifest.status": "verified",
            "manifest.currentity": "current",
            "manifest.slot": "verified",
            "manifest.rootMetadataState": "present",
        },
    ),
    "V-B1-AC03-PRECISE-REJECTED": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.request": "rejected_no_object"},
        {
            "manifest.status": "rejected",
            "manifest.currentity": "current",
            "manifest.slot": "rejected",
        },
    ),
    "V-B1-AC03-PRECISE-EXEC-ERROR": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.request": "failed_non_rejected_no_object"},
        {
            "manifest.status": "execution_error",
            "manifest.currentity": "current",
            "manifest.slot": "execution_error",
        },
    ),
    "V-B1-AC03-PRECISE-CORRUPT-BASIS-UNAVAILABLE": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.basisAvailable": False},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "unknown",
            "manifest.reason": "basis_unavailable",
            "manifest.slot": "unknown",
        },
    ),
    "V-B1-AC03-PRECISE-MISSING-FACTS-OWNERSHIP-INDETERMINATE": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.terminalFacts": "missing_set_version"},
        {
            "manifest.status": "unknown",
            "manifest.currentity": "unknown",
            "manifest.reason": "ownership_indeterminate",
            "manifest.slot": "unknown",
        },
    ),
    "V-B1-AC03-HISTORICAL-SINGLE": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.collection": "old"},
        {
            "manifest.status": "not_covered",
            "manifest.currentity": "stale",
            "manifest.slot": "stale",
        },
    ),
    "V-B1-AC03-HISTORICAL-PRECISE": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"manifest.collection": "old"},
        {
            "manifest.status": "not_covered",
            "manifest.currentity": "stale",
            "manifest.slot": "stale",
        },
    ),
    "V-B1-AC03-OBJECT-ONLY-CURRENT-VALID": _s(
        "R9:3.4;R9:A-ACC-06;R9:A-ACC-08;R2:B1-AC-03",
        {"manifest.object": "current_matching_valid_readable"},
        {
            "manifest.status": "not_covered",
            "manifest.currentity": "unknown",
            "manifest.slot": "not_covered",
            "manifest.verified": False,
        },
    ),
    "V-B1-AC03-OBJECT-ONLY-HISTORICAL": _s(
        "R9:3.4;R9:A-ACC-06;R9:A-ACC-08;R2:B1-AC-03",
        {"manifest.object": "historical_only"},
        {
            "manifest.status": "not_covered",
            "manifest.currentity": "stale",
            "manifest.slot": "stale",
        },
    ),
    "V-B1-AC03-NO-OBJECT-WITH-MEMBERS": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"membersPresent": True},
        {
            "manifest.status": "missing",
            "manifest.currentity": "unknown",
            "manifest.slot": "missing",
            "manifest.reason": "manifest_missing",
        },
    ),
    "V-B1-AC03-NO-OBJECT-NO-MEMBERS": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"membersPresent": False},
        {
            "manifest.status": "missing",
            "manifest.currentity": "not_applicable",
            "manifest.slot": "missing",
            "manifest.reason": "manifest_missing",
        },
    ),
    "V-B1-AC03-OBJECT-ROW-BASIS-UNAVAILABLE": _s(
        "R9:3.4;R9:A-ACC-06;R2:B1-AC-03",
        {"objectRows": 1},
        {
            "manifest.status": "not_covered",
            "manifest.currentity": "unknown",
            "manifest.reason": "basis_unavailable",
            "manifest.slot": "not_covered",
        },
    ),
    "V-B1-AC04-MIXED-A-V-R-E": _s(
        "R9:3.6;R9:A-ACC-04;R2:B1-AC-04",
        {
            "evidence": [
                {"id": "ev-v", "status": "verified"},
                {"id": "ev-r", "status": "rejected"},
                {"id": "ev-e", "status": "execution_error"},
            ]
        },
        {
            "evidence.aggregate": "mixed",
            "gaps.evidence.status": "mixed",
            "evidence.count.verified": 1,
            "evidence.count.rejected": 1,
            "evidence.count.execution_error": 1,
            "gaps.evidence.nonVerifiedRefs": ["ev-e", "ev-r"],
        },
    ),
    "V-B1-AC04-MIXED-B-V-UN": _s(
        "R9:3.6;R9:A-ACC-04;R2:B1-AC-04",
        {
            "evidence": [
                {"id": "ev-v", "status": "verified"},
                {"id": "ev-un", "status": "unverified"},
            ]
        },
        {
            "evidence.aggregate": "verified",
            "gaps.evidence.status": "verified",
            "evidence.count.verified": 1,
            "evidence.count.unverified": 1,
            "gaps.evidence.nonVerifiedRefs": ["ev-un"],
        },
    ),
    "V-B1-AC04-MIXED-C-V-UN-N": _s(
        "R9:3.6;R9:A-ACC-04;R2:B1-AC-04",
        {
            "evidence": [
                {"id": "ev-v", "status": "verified"},
                {"id": "ev-un", "status": "unverified"},
                {"id": "ev-n", "status": "not_covered"},
            ]
        },
        {
            "evidence.aggregate": "mixed",
            "gaps.evidence.status": "mixed",
            "evidence.count.verified": 1,
            "evidence.count.unverified": 1,
            "evidence.count.not_covered": 1,
            "gaps.evidence.nonVerifiedRefs": ["ev-n", "ev-un"],
        },
    ),
    "V-B1-AC04-MIXED-D-R-E": _s(
        "R9:3.6;R9:A-ACC-04;R2:B1-AC-04",
        {
            "evidence": [
                {"id": "ev-r", "status": "rejected"},
                {"id": "ev-e", "status": "execution_error"},
            ]
        },
        {
            "evidence.aggregate": "rejected",
            "gaps.evidence.status": "rejected",
            "evidence.count.verified": 0,
            "evidence.count.rejected": 1,
            "evidence.count.execution_error": 1,
            "gaps.evidence.nonVerifiedRefs": ["ev-e", "ev-r"],
        },
    ),
    "V-B1-AC04-MIXED-E-U-N": _s(
        "R9:3.6;R9:A-ACC-04;R2:B1-AC-04",
        {
            "evidence": [
                {"id": "ev-u", "status": "unknown"},
                {"id": "ev-n", "status": "not_covered"},
            ]
        },
        {
            "evidence.aggregate": "not_covered",
            "gaps.evidence.status": "not_covered",
            "evidence.count.verified": 0,
            "evidence.count.unknown": 1,
            "evidence.count.not_covered": 1,
            "gaps.evidence.nonVerifiedRefs": ["ev-n", "ev-u"],
        },
    ),
    "V-B1-AC04-OBS-NO-ROW": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"observations.crl_sbom": "missing_row"},
        {
            "observations.crl_sbom": "missing",
            "observations.complete": False,
        },
    ),
    "V-B1-AC04-OBS-ROW-MISSING-BYTES": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"observations.crl_sbom": "row_missing_bytes"},
        {
            "observations.crl_sbom": "invalid",
            "observations.crl_sbom.reason": "object_missing",
            "observations.complete": False,
        },
    ),
    "V-B1-AC04-OBS-UNREADABLE": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"observations.crl_sbom": "row_unreadable"},
        {
            "observations.crl_sbom": "invalid",
            "observations.crl_sbom.reason": "unreadable",
        },
    ),
    "V-B1-AC04-OBS-MISMATCH": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"observations.crl_sbom": "row_mismatch"},
        {
            "observations.crl_sbom": "invalid",
            "observations.crl_sbom.reason": "content_mismatch",
        },
    ),
    "V-B1-AC04-OBS-EXTERNAL-V-NO-PROMOTE": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"observations.crl_sbom": "missing_row"},
        {
            "observations.crl_sbom": "missing",
            "observations.complete": False,
            "observations.externalVerifiedPromotes": False,
        },
    ),
    "V-B1-AC04-OBS-PROTECTED": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"gaps.upstream": "protected"},
        {
            "gaps.upstream": "not_applicable",
            "gaps.upstream.reason": "protected",
            "gaps.vendor": "not_applicable",
            "gaps.affectsVerificationCounts": False,
        },
    ),
    "V-B1-AC04-OBS-COMPLETE": _s(
        "R9:3.6;R2:B1-AC-04",
        {"observations.crl_vuln": "available"},
        {
            "observations.crl_sbom": "available",
            "observations.crl_vuln": "available",
            "observations.complete": True,
        },
    ),
    "V-B1-AC04-ORIGIN-SAMEKEY-CROSS-CLASS-MIXED": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {
            "candidates": [
                {"key": "producer:x", "sourceClass": "external", "status": "verified"},
                {"key": "producer:x", "sourceClass": "member", "status": "rejected"},
            ]
        },
        {
            "origins.group.producer:x": "mixed",
            "origins.aggregate": "mixed",
        },
    ),
    "V-B1-AC04-ORIGIN-SAMEKEY-CLEAN-V-STILL-MIXED": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {
            "candidates": [
                {"key": "producer:x", "sourceClass": "external", "status": "verified"},
                {"key": "producer:x", "sourceClass": "member", "status": "rejected"},
                {"key": "producer:y", "sourceClass": "external", "status": "verified"},
            ]
        },
        {
            "origins.group.producer:x": "mixed",
            "origins.group.producer:y": "verified",
            "origins.aggregate": "mixed",
        },
    ),
    "V-B1-AC04-ORIGIN-SAMEKEY-R-UNRECOGNIZED": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {
            "candidates": [
                {"key": "producer:x", "sourceClass": "external", "status": "rejected"},
                {
                    "key": "producer:x",
                    "sourceClass": "external",
                    "status": "mystery_nonempty",
                },
            ]
        },
        {
            "origins.group.producer:x": "rejected",
            "origins.aggregate": "rejected",
        },
    ),
    "V-B1-AC04-ORIGIN-DIFFERENT-KEYS-V-R": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {
            "candidates": [
                {"key": "producer:x", "sourceClass": "external", "status": "rejected"},
                {"key": "producer:y", "sourceClass": "external", "status": "verified"},
            ]
        },
        {
            "origins.aggregate": "verified",
            "origins.group.producer:x": "rejected",
            "origins.group.producer:y": "verified",
        },
    ),
    "V-B1-AC04-ORIGIN-EMPTY-MISSING": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {"candidates": []},
        {
            "origins.aggregate": "missing",
            "origins.logicalCandidateCount": 0,
        },
    ),
    "V-B1-AC04-ORIGIN-ONLY-UNRECOGNIZED-NA": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {
            "candidates": [
                {
                    "key": "producer:x",
                    "sourceClass": "external",
                    "status": "mystery_nonempty",
                }
            ]
        },
        {
            "origins.aggregate": "not_applicable",
            "origins.group.producer:x": "not_applicable",
        },
    ),
    "V-B1-AC04-ORIGIN-TRUNCATION-LOGICAL-COUNTS": _s(
        "R9:3.6;R9:A-ACC-08;R2:B1-AC-04",
        {
            "candidates": [
                {"key": "k1", "sourceClass": "external", "status": "verified"},
                {"key": "k1", "sourceClass": "member", "status": "rejected"},
                {"key": "k2", "sourceClass": "external", "status": "verified"},
                {"key": "k3", "sourceClass": "external", "status": "verified"},
                {"key": "k3", "sourceClass": "member", "status": "verified"},
            ]
        },
        {
            "origins.aggregate": "mixed",
            "origins.logicalCandidateCount": 5,
            "origins.visibleCandidateCount": 2,
            "origins.logicalGroupCount": 3,
            "origins.truncated": True,
        },
    ),
    "V-B1-AC05-LEGACY-ONLY": _s(
        "R9:3.6;R9:A-ACC-07;R2:B1-AC-05",
        {"currentFacts": []},
        {
            "legacy.currentVerifiedCount": 0,
            "legacy.marker": "legacy_history_only",
            "evidence.count.verified": 0,
            "members.count.verified": 0,
        },
    ),
    "V-B1-AC05-LEGACY-ADD-REMOVE-CURRENT-INVARIANT": _s(
        "R9:3.6;R9:A-ACC-07;R2:B1-AC-05",
        {"legacyAdded": True},
        {
            "invariant.evidenceVerifiedCount": 2,
            "invariant.memberVerifiedCount": 2,
            "invariant.manifestStatus": "verified",
            "invariant.changed": False,
        },
    ),
    "V-B1-AC05-OLD-HTTP-SUBSTITUTION-REJECTED": _s(
        "R9:I5;R9:I8;R9:A-ACC-14;R2:B1-AC-05",
        {"candidateSource": "legacy_projection_golden"},
        {
            "baseline.sourceSeparationRequired": True,
            "baseline.substitutionAccepted": False,
            "baseline.rejectionCategory": "old_http_baseline_unavailable",
        },
    ),
    "V-B1-AC06-TIME-BASELINE": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "verified": [
                {
                    "id": "P",
                    "observedAt": "2026-12-20T00:00:10Z",
                    "verifiedAt": "2026-12-20T00:40:00Z",
                    "producer": "prod-a",
                },
                {
                    "id": "Q",
                    "observedAt": "2026-12-20T00:00:30Z",
                    "verifiedAt": "2026-12-20T00:01:00Z",
                    "producer": "prod-a",
                },
            ]
        },
        {
            "time.evidence.P.observedAt": "2026-12-20T00:00:10Z",
            "time.evidence.Q.observedAt": "2026-12-20T00:00:30Z",
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
            "time.evidence.P.verifiedAt": "2026-12-20T00:40:00Z",
        },
    ),
    "V-B1-AC06-TIME-AUDIT-20": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "audits": [
                {"producer": "prod-a", "subject": "P", "time": "2026-12-20T00:00:20Z"}
            ]
        },
        {
            "time.evidence.P.observedAt": "2026-12-20T00:00:20Z",
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
            "time.evidence.P.verifiedAt": "2026-12-20T00:40:00Z",
        },
    ),
    "V-B1-AC06-TIME-AUDIT-40": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "audits": [
                {"producer": "prod-a", "subject": "P", "time": "2026-12-20T00:00:40Z"}
            ]
        },
        {
            "time.evidence.P.observedAt": "2026-12-20T00:00:40Z",
            "time.latestObservedAt": "2026-12-20T00:00:40Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:40Z",
        },
    ),
    "V-B1-AC06-TIME-AUDIT-DIFFERENT-PRODUCER-OR-NOT-GREATER": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "audits": [
                {"producer": "prod-x", "subject": "P", "time": "2026-12-20T00:00:40Z"},
                {"producer": "prod-a", "subject": "P", "time": "2026-12-20T00:00:05Z"},
            ]
        },
        {
            "time.evidence.P.observedAt": "2026-12-20T00:00:10Z",
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
        },
    ),
    "V-B1-AC06-TIME-UPSTREAM-20": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "upstreamDeclarations": [
                {
                    "subject": "P",
                    "subjectDigest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "time": "2026-12-20T00:00:20Z",
                }
            ]
        },
        {
            "time.evidence.P.observedAt": "2026-12-20T00:00:20Z",
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
        },
    ),
    "V-B1-AC06-TIME-UPSTREAM-40": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "upstreamDeclarations": [
                {
                    "subject": "P",
                    "subjectDigest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "time": "2026-12-20T00:00:40Z",
                }
            ]
        },
        {
            "time.evidence.P.observedAt": "2026-12-20T00:00:40Z",
            "time.latestObservedAt": "2026-12-20T00:00:40Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:40Z",
        },
    ),
    "V-B1-AC06-TIME-ADD-UNVERIFIED-LATE": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {"unverified": [{"id": "U", "observedAt": "2026-12-20T00:00:50Z"}]},
        {
            "time.latestObservedAt": "2026-12-20T00:00:50Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
            "evidence.count.verified": 2,
        },
    ),
    "V-B1-AC06-TIME-REMOVE-V-KEEP-OBS": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {"verified": []},
        {
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": None,
            "evidence.count.verified": 0,
        },
    ),
    "V-B1-AC06-TIME-REMOVE-ALL-OBS": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {"unverified": []},
        {
            "time.latestObservedAt": None,
            "time.latestVerifiedObservedAt": None,
            "time.evaluatedAt": "2026-12-21T00:00:00Z",
        },
    ),
    "V-B1-AC06-TIME-REMOVE-SOURCE-RECORD": _s(
        "R9:3.6;R9:A-ACC-10;R2:B1-AC-06",
        {
            "verified": [
                {
                    "id": "Q",
                    "observedAt": "2026-12-20T00:00:30Z",
                    "verifiedAt": "2026-12-20T00:01:00Z",
                    "producer": "prod-a",
                }
            ]
        },
        {
            "time.evidence.P.observedAt": None,
            "time.evidence.P.verifiedAt": None,
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
        },
    ),
    "V-B1-AC06-TIME-EVALUATED-AT-FIXED-REPEAT": _s(
        "R9:3.6;R9:A-ACC-10;R9:I9;R2:B1-AC-06",
        {"requests": 2, "pageWindows": 2},
        {
            "time.evaluatedAt": "2026-12-21T00:00:00Z",
            "time.latestObservedAt": "2026-12-20T00:00:30Z",
            "time.latestVerifiedObservedAt": "2026-12-20T00:00:30Z",
            "time.pageInvariant": True,
        },
    ),
    "V-B1-AC07-SCOPE-INACTIVE-NO-DOWNGRADE": _s(
        "R9:3.6;R9:A-ACC-09;R2:B1-AC-07",
        {"scope": "inactive"},
        {
            "scope.state": "inactive",
            "evidence.verifiedCount": 2,
            "members.verifiedCount": 2,
            "scope.changesFacts": False,
        },
    ),
    "V-B1-AC07-SCOPE-CROSS-REPO-ISOLATION": _s(
        "R9:I7;R9:3.6;R9:A-ACC-09;R2:B1-AC-07",
        {"requestedRepository": "oci://registry.example.test/team-a/demo"},
        {
            "evidence.count.total": 1,
            "evidence.count.verified": 0,
            "evidence.count.unverified": 1,
            "scope.crossRepoFactsVisible": False,
        },
    ),
    "V-B1-AC07-SECURITY-ERROR-SANITIZED": _s(
        "R9:I10;R9:A-ACC-12;R2:B1-AC-07",
        {
            "injected": [
                "synthetic_canary",
                "synthetic_userinfo",
                "synthetic_stack",
                "internal_path",
            ]
        },
        {
            "outcome.kind": "stable_error",
            "error.envelopeFields": ["code", "message", "requestId"],
            "error.sanitized": True,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-AC07-SECURITY-ILLEGAL-ARTIFACT-ID": _s(
        "R9:I7;R9:I10;R9:A-ACC-12;R2:B1-AC-07",
        {"artifactId": "art-XYZ"},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_artifact_id",
            "error.sanitized": True,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-AC07-SECURITY-UNKNOWN-EXTENSION-REJECTED": _s(
        "R9:I10;R2:B1-AC-07;R2:J2",
        {"extension": {"fillableBy": "verified", "recursive": {"unknown": True}}},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "unknown_or_forbidden_field",
            "partialAssessment.present": False,
            "writeSideEffect": False,
        },
    ),
    "V-B1-AC07-HTTP-HEAD-INVALID-NO-BODY": _s(
        "R2:3.1;R2:B1-AC-07;R2:J9",
        {"method": "HEAD"},
        {
            "http.validation": "same_as_get",
            "http.bodyPresent": False,
            "error.codeCategory": "invalid_artifact_id",
            "partialAssessment.present": False,
        },
    ),
    "V-B1-J9-DET-REPEAT-ORDER-TIEBREAK": _s(
        "R9:I9;R9:3.1;R2:J9",
        {"requests": 2},
        {
            "selection.selectedMax": "ev-b",
            "determinism.tieBreak": "stable_id_max",
            "determinism.repeatEqual": True,
        },
    ),
    "V-B1-J9-PAGE-TRUNCATION-COUNTS-INDEPENDENT": _s(
        "R9:I6;R9:I9;R2:3.2;R2:B1-AC-04",
        {
            "paginationCollection": "evidence",
            "evidenceCount": 5,
            "visibleEvidence": 2,
            "evidenceTruncated": True,
            "memberCount": 2,
            "verifiedMemberCount": 2,
            "visibleMembers": 2,
            "membersTruncated": False,
        },
        {
            "pagination.collection": "evidence",
            "pagination.logicalCount": 5,
            "pagination.visibleCount": 2,
            "pagination.truncated": True,
            "members.memberCount": 2,
            "members.visibleCount": 2,
            "members.verifiedCount": 2,
            "members.truncated": False,
            "members.returnMode": "bounded_single_response",
        },
    ),
    "V-B1-J9-BOUNDARY-CROSS-ARTIFACT-CURSOR-REJECTED": _s(
        "R9:I9;R2:3.2;R2:J9",
        {
            "cursorIssuedFor": "art-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "requestedArtifact": "art-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_cursor",
            "cursor.rejectionReason": "cross_artifact",
            "cursor.crossArtifactAccepted": False,
            "cursor.accepted": False,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-J9-BOUNDARY-TAMPERED-CURSOR-REJECTED": _s(
        "R9:I9;R2:3.2;R2:J9",
        {"tampered": True},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_cursor",
            "cursor.rejectionReason": "tampered",
            "cursor.accepted": False,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-J9-BOUNDARY-CONTEXT-MISMATCH-REJECTED": _s(
        "R9:I9;R2:3.2;R2:J9",
        {"contextMismatch": True},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_cursor",
            "cursor.rejectionReason": "context_mismatch",
            "cursor.accepted": False,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-J9-BOUNDARY-COLLECTION-MISMATCH-REJECTED": _s(
        "R9:I9;R2:3.2;R2:J9",
        {"collectionMismatch": True},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_cursor",
            "cursor.rejectionReason": "collection_mismatch",
            "cursor.accepted": False,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-J9-BOUNDARY-EXPIRED-CURSOR-REJECTED": _s(
        "R9:I9;R2:3.2;R2:J9",
        {"expired": True},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_cursor",
            "cursor.rejectionReason": "expired",
            "cursor.accepted": False,
            "partialAssessment.present": False,
        },
    ),
    "V-B1-J9-BOUNDARY-OUT-OF-RANGE-CURSOR-REJECTED": _s(
        "R9:I9;R2:3.2;R2:J9",
        {"outOfRange": True},
        {
            "outcome.kind": "stable_error",
            "error.codeCategory": "invalid_cursor",
            "cursor.rejectionReason": "out_of_range",
            "cursor.accepted": False,
            "partialAssessment.present": False,
        },
    ),
}

REQUIRED_IDS = frozenset(FROZEN_SPECS)


def _get_path(obj, path):
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _is_flat_scalar(value):
    return type(value) in _SCALAR_TYPES


def _check_expected_flat(vector_id, expected):
    for key, value in expected.items():
        if not isinstance(key, str) or not key:
            raise ValueError(f"VEC_EXPECTED_KEY_INVALID:{vector_id}")
        if _is_flat_scalar(value):
            continue
        if isinstance(value, list) and all(_is_flat_scalar(item) for item in value):
            continue
        raise ValueError(f"VEC_EXPECTED_NOT_FLAT:{vector_id}:{key}")


def _check_pagination_semantics(vector_id, input_facts, expected):
    if (
        "membersTruncated" in input_facts
        and input_facts["membersTruncated"] is not False
    ):
        raise ValueError(f"VEC_MEMBERS_TRUNCATED:{vector_id}")
    member_count = input_facts.get("memberCount")
    visible_members = input_facts.get("visibleMembers")
    if (
        isinstance(member_count, int)
        and isinstance(visible_members, int)
        and visible_members != member_count
    ):
        raise ValueError(f"VEC_MEMBERS_PARTIAL:{vector_id}")
    if (
        "members.memberCount" in expected
        and "members.visibleCount" in expected
        and expected["members.visibleCount"] != expected["members.memberCount"]
    ):
        raise ValueError(f"VEC_MEMBERS_PARTIAL:{vector_id}")
    if expected.get("members.truncated") is True:
        raise ValueError(f"VEC_MEMBERS_TRUNCATED:{vector_id}")
    if (
        "members.returnMode" in expected
        and expected.get("members.returnMode") != "bounded_single_response"
    ):
        raise ValueError(f"VEC_MEMBERS_RETURN_MODE_INVALID:{vector_id}")
    logical = expected.get("pagination.logicalCount")
    visible = expected.get("pagination.visibleCount")
    truncated = expected.get("pagination.truncated")
    if (
        isinstance(logical, int)
        and isinstance(visible, int)
        and isinstance(truncated, bool)
    ):
        if truncated and logical <= visible:
            raise ValueError(f"VEC_PAGINATION_TRUNCATION_COLLAPSED:{vector_id}")
        if not truncated and logical != visible:
            raise ValueError(f"VEC_PAGINATION_TRUNCATION_INCONSISTENT:{vector_id}")
    if (
        "pagination.collection" in expected
        and expected["pagination.collection"] != "evidence"
    ):
        raise ValueError(f"VEC_PAGINATION_COLLECTION_INVALID:{vector_id}")


def check_vectors(rows):
    """Validate a B1 semantic vector list against the frozen contract."""
    if not isinstance(rows, list):
        raise ValueError("VEC_ROWS_NOT_LIST")
    if not rows:
        raise ValueError("VEC_ROWS_EMPTY")

    by_id = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"VEC_ROW_NOT_OBJECT:{index}")
        row_id = row.get("id")
        field_key = row_id if isinstance(row_id, str) and row_id else str(index)
        if set(row) != _ROW_FIELDS:
            raise ValueError(f"VEC_ROW_FIELDS:{field_key}")
        if not isinstance(row_id, str) or not _ID_RE.fullmatch(row_id):
            raise ValueError(f"VEC_ID_FORMAT:{index}")
        if row_id in by_id:
            raise ValueError(f"VEC_DUPLICATE_ID:{row_id}")
        source = row.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"VEC_SOURCE_INVALID:{row_id}")
        input_facts = row.get("input")
        if not isinstance(input_facts, dict):
            raise ValueError(f"VEC_INPUT_NOT_OBJECT:{row_id}")
        if not input_facts:
            raise ValueError(f"VEC_INPUT_EMPTY:{row_id}")
        expected = row.get("expected")
        if not isinstance(expected, dict):
            raise ValueError(f"VEC_EXPECTED_NOT_OBJECT:{row_id}")
        if not expected:
            raise ValueError(f"VEC_EXPECTED_EMPTY:{row_id}")
        _check_expected_flat(row_id, expected)
        by_id[row_id] = row

    actual_ids = frozenset(by_id)
    missing = sorted(REQUIRED_IDS - actual_ids)
    if missing:
        raise ValueError(f"VEC_REQUIRED_VARIANT_MISSING:{missing[0]}")
    unexpected = sorted(actual_ids - REQUIRED_IDS)
    if unexpected:
        raise ValueError(f"VEC_UNEXPECTED_VARIANT:{unexpected[0]}")

    for vector_id in sorted(REQUIRED_IDS):
        row = by_id[vector_id]
        spec = FROZEN_SPECS[vector_id]

        if row["source"] != spec["source"]:
            raise ValueError(f"VEC_FROZEN_SOURCE_MISMATCH:{vector_id}")

        _check_pagination_semantics(vector_id, row["input"], row["expected"])

        for path, expected_input in spec["input"].items():
            actual_input = _get_path(row["input"], path)
            if actual_input is _MISSING or actual_input != expected_input:
                raise ValueError(f"VEC_FROZEN_INPUT_MISMATCH:{vector_id}:{path}")

        expected_map = row["expected"]
        for key, expected_value in spec["expect"].items():
            if key not in expected_map:
                raise ValueError(f"VEC_DECISIVE_ASSERTION_MISSING:{vector_id}:{key}")
            if expected_map[key] != expected_value:
                raise ValueError(f"VEC_DECISIVE_ASSERTION_RELAXED:{vector_id}:{key}")

    return None
