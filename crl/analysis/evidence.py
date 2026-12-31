"""Generate unsigned application evidence within one authorized Worker workspace."""

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ..application_file_index import build_file_index
from ..config_v2 import ValidatedConfigDocument
from ..config_v2_assembly import SecretResolver
from ..dsse_parser import INTOTO_STATEMENT_TYPE_V1
from ..evidence_types import APPLICATION_ANALYSIS_PREDICATE
from .bandit_binding import RULES_AND_CONFIG_SHA256, VERSION, assess_bandit
from .fetch import FetchError, Image
from .identify import identify_application
from .manifest import AnalysisManifest, build_manifest
from .rootfs import Rootfs
from .workspace import Limits, prepare_image


@dataclass(frozen=True, slots=True)
class AnalysisRecord:
    repository_uri: str
    root_digest: str
    manifest_digest: str
    platform: str
    statement_sha256: str
    started_at: str
    finished_at: str
    summary_json: str
    file_index_json: str


@dataclass(frozen=True, slots=True)
class AnalysisOutcome:
    execution: str
    coverage: dict
    error: str | None
    statement: bytes | None
    record: AnalysisRecord | None = None

    @property
    def statement_sha256(self) -> str | None:
        return hashlib.sha256(self.statement).hexdigest() if self.statement is not None else None


def _statement(image: Image, manifest: AnalysisManifest, result: dict,
               started: str, finished: str) -> AnalysisOutcome:
    predicate = {
        "platform": image.platform,
        "manifestDigest": image.manifest_digest,
        "producer": "crl-observation",
        "tool": {"name": "bandit", "version": VERSION},
        "rulesAndConfigSha256": RULES_AND_CONFIG_SHA256,
        "selectionPolicy": manifest.selection_policy,
        "startedAt": started,
        "finishedAt": finished,
        "execution": result["execution"],
        "coverage": result["coverage"],
        "files": [
            {"file": row.file_id, "status": result["files"][row.file_id],
             "sha256": row.sha256.removeprefix("sha256:") if row.sha256 else None}
            for row in manifest.files if row.required
        ],
        "findings": result["findings"],
    }
    statement = {
        "_type": INTOTO_STATEMENT_TYPE_V1,
        "subject": [{"name": image.repository_uri.removeprefix("oci://"),
                     "digest": {"sha256": image.root_digest.removeprefix("sha256:")}}],
        "predicateType": APPLICATION_ANALYSIS_PREDICATE,
        "predicate": predicate,
    }
    raw = json.dumps(statement, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    summary = {key: predicate[key] for key in (
        "tool", "platform", "manifestDigest", "rulesAndConfigSha256", "selectionPolicy", "coverage"
    )}
    summary["findingCount"] = len(predicate["findings"])
    finding_rules: dict[str, int] = {}
    finding_severities: dict[str, int] = {}
    for finding in predicate["findings"]:
        rule_id = finding["ruleId"]
        finding_rules[rule_id] = finding_rules.get(rule_id, 0) + 1
        severity = finding["severity"]
        finding_severities[severity] = finding_severities.get(severity, 0) + 1
    summary["findingsByRule"] = [
        {"ruleId": rule_id, "count": count}
        for rule_id, count in sorted(
            finding_rules.items(), key=lambda item: (-item[1], item[0]))
    ]
    summary["findingsBySeverity"] = dict(sorted(finding_severities.items()))
    record = AnalysisRecord(
        image.repository_uri, image.root_digest, image.manifest_digest, image.platform,
        hashlib.sha256(raw).hexdigest(), started, finished,
        json.dumps(summary, sort_keys=True, separators=(",", ":")),
        build_file_index(manifest.files),
    )
    return AnalysisOutcome("completed", result["coverage"], None, raw, record)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def generate_bandit_evidence(conn: sqlite3.Connection, doc: ValidatedConfigDocument,
                             resolver: SecretResolver, *, workspace: Path, executable: Path,
                             repository_uri: str, root_digest: str, platform: str,
                             limits: Limits = Limits()) -> AnalysisOutcome:
    with prepare_image(conn, doc, resolver, workspace=workspace, repository_uri=repository_uri,
                       root_digest=root_digest, platform=platform, limits=limits) as (image, view):
        return analyze_prepared_image(image, view, executable=executable)


def analyze_prepared_image(image: Image, view: Rootfs, *, executable: Path) -> AnalysisOutcome:
    if "unknown" in image.platform.split("/"):
        raise FetchError("platform_unresolved")
    identity = identify_application(view.entries, image.runtime, image.platform)
    manifest = build_manifest(view, identity)
    started = _now()
    result = assess_bandit(view, manifest, executable=executable)
    finished = _now()
    coverage = result["coverage"]
    if result["execution"] == "completed" and coverage["status"] in ("complete", "partial"):
        if finished < started:
            return AnalysisOutcome("failed", {"status": "unknown"}, "invalid_time", None)
        return _statement(image, manifest, result, started, finished)
    return AnalysisOutcome(result["execution"], coverage, result["error"], None)
