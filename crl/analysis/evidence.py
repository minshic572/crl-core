"""Generate unsigned application evidence within one authorized Worker workspace."""

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ..config_v2 import ValidatedConfigDocument
from ..config_v2_assembly import SecretResolver
from ..dsse_parser import INTOTO_STATEMENT_TYPE_V1
from ..evidence_types import APPLICATION_ANALYSIS_PREDICATE
from .bandit_binding import RULES_AND_CONFIG_SHA256, VERSION, assess_bandit
from .fetch import FetchError, Image
from .identify import identify_application
from .manifest import AnalysisManifest, build_manifest
from .workspace import Limits, prepare_image


@dataclass(frozen=True, slots=True)
class AnalysisOutcome:
    execution: str
    coverage: dict
    error: str | None
    statement: bytes | None

    @property
    def statement_sha256(self) -> str | None:
        return hashlib.sha256(self.statement).hexdigest() if self.statement is not None else None


def _statement(image: Image, manifest: AnalysisManifest, result: dict,
               started: str, finished: str) -> bytes:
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
    return json.dumps(statement, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def generate_bandit_evidence(conn: sqlite3.Connection, doc: ValidatedConfigDocument,
                             resolver: SecretResolver, *, workspace: Path, executable: Path,
                             repository_uri: str, root_digest: str, platform: str,
                             limits: Limits = Limits()) -> AnalysisOutcome:
    with prepare_image(conn, doc, resolver, workspace=workspace, repository_uri=repository_uri,
                       root_digest=root_digest, platform=platform, limits=limits) as (image, view):
        if "unknown" in image.platform.split("/"):
            raise FetchError("platform_unresolved")
        identity = identify_application(view.entries, image.runtime, image.platform)
        manifest = build_manifest(view, identity)
        started = _now()
        result = assess_bandit(view, manifest, executable=executable)
        finished = _now()
        coverage = result["coverage"]
        statement = None
        if result["execution"] == "completed" and coverage["status"] in ("complete", "partial"):
            if finished < started:
                return AnalysisOutcome("failed", {"status": "unknown"}, "invalid_time", None)
            statement = _statement(image, manifest, result, started, finished)
        return AnalysisOutcome(result["execution"], coverage, result["error"], statement)
