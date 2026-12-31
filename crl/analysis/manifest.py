"""Frozen deterministic analysis scope and per-file coverage manifest."""

import hashlib
import json
from dataclasses import dataclass

from .analyzability import MAX_SOURCE_BYTES, detect_file_format
from .classify import APPLICATION, UNKNOWN, classify_path
from .identify import ApplicationIdentity
from .rootfs import Rootfs, RootfsError

SELECTION_POLICY = "python-application-v1"
_PREFIX = 256


class ManifestError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    file_id: str
    path: str
    size: int
    sha256: str | None
    ownership: str
    ownership_basis: str
    form: str
    language: str | None
    applicability: str
    format_reason: str
    required: bool
    selected: bool
    reason: str
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AnalysisManifest:
    selection_policy: str
    files: tuple[ManifestEntry, ...]
    required_ids: tuple[str, ...]
    selected_ids: tuple[str, ...]
    manifest_sha256: str
    counts: tuple[tuple[str, int], ...]
    limitations: tuple[str, ...]
    scope_limitations: tuple[str, ...]
    skipped_entries: tuple[tuple[str, int], ...]
    identity_status: str
    identity_reason: str | None


def _canonical(entries: tuple[ManifestEntry, ...], limitations: tuple[str, ...],
               scope_limitations: tuple[str, ...],
               skipped_entries: tuple[tuple[str, int], ...],
               identity_status: str, identity_reason: str | None) -> bytes:
    payload = {
        "selectionPolicy": SELECTION_POLICY,
        "identityStatus": identity_status,
        "identityReason": identity_reason,
        "files": [{
            "fileId": item.file_id,
            "path": item.path,
            "size": item.size,
            "sha256": item.sha256,
            "ownership": item.ownership,
            "ownershipBasis": item.ownership_basis,
            "form": item.form,
            "language": item.language,
            "applicability": item.applicability,
            "formatReason": item.format_reason,
            "required": item.required,
            "selected": item.selected,
            "reason": item.reason,
            "limitations": list(item.limitations),
        } for item in entries],
        "limitations": list(limitations),
        "scopeLimitations": list(scope_limitations),
        "skippedEntries": [{"kind": kind, "count": count} for kind, count in skipped_entries],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def build_manifest(view: Rootfs, identity: ApplicationIdentity, *,
                   max_source_bytes: int = MAX_SOURCE_BYTES) -> AnalysisManifest:
    """Freeze selection before any tool execution or source parsing result exists."""
    if not isinstance(identity, ApplicationIdentity):
        raise ManifestError("invalid_identity")
    if type(max_source_bytes) is not int or not 0 < max_source_bytes <= MAX_SOURCE_BYTES:
        raise ManifestError("invalid_limit")
    if not isinstance(view, Rootfs):
        raise ManifestError("invalid_view")
    names = sorted(name for name in view.entries if isinstance(name, str))
    skipped: dict[str, int] = {}
    file_names = []
    for name in names:
        kind = view.entries[name].kind
        if kind == "file":
            file_names.append(name)
        else:
            skipped[kind] = skipped.get(kind, 0) + 1

    limitations = set(identity.limitations)
    scope_limitations = set(identity.limitations)
    entries: list[ManifestEntry] = []
    required_ids: list[str] = []
    selected_ids: list[str] = []
    for number, path in enumerate(file_names, 1):
        item = view.entries[path]
        ownership = classify_path(path, identity)
        file_limits: list[str] = []
        try:
            header = view.read_prefix(path, _PREFIX)
        except RootfsError:
            header = b""
            file_limits.append("prefix_read_failed")
            limitations.add("prefix_read_failed")
        detected = detect_file_format(path, "file", header)
        try:
            digest = view.sha256(path)
        except RootfsError:
            digest = None
            file_limits.append("read_failed")
            limitations.add("digest_read_failed")
        candidate = detected.supported and item.size > 0
        if ownership.category == UNKNOWN:
            limitations.add("unknown_ownership_present")
            if candidate:
                scope_limitations.add("unknown_ownership_present")
        required = ownership.category == APPLICATION and candidate
        if required and "prefix_read_failed" in file_limits:
            scope_limitations.add("prefix_read_failed")
        if required and digest is None:
            scope_limitations.add("source_read_failed")
        file_id = f"F{number}"
        if required:
            required_ids.append(file_id)
        if ownership.category != APPLICATION:
            selected, reason = False, f"excluded_ownership_{ownership.category}"
        elif not detected.supported:
            selected, reason = False, f"excluded_{detected.reason}"
        elif item.size == 0:
            selected, reason = False, "excluded_empty_file"
        elif item.size > max_source_bytes:
            selected, reason = False, "excluded_source_size_limit"
            file_limits.append("source_size_limit")
            limitations.add("source_size_limit")
            scope_limitations.add("source_size_limit")
        elif digest is None:
            selected, reason = False, "excluded_read_failed"
        else:
            selected, reason = True, "selected_python_application_source"
            selected_ids.append(file_id)
        entries.append(ManifestEntry(
            file_id, path, item.size, digest, ownership.category, ownership.basis,
            detected.form, detected.language,
            "supported" if detected.supported else "unsupported",
            detected.reason, required, selected, reason, tuple(file_limits),
        ))

    if identity.status != "identified":
        code = f"identity_{identity.status}_{identity.reason or 'unknown'}"
        limitations.add(code)
        scope_limitations.add(code)
    frozen_files = tuple(entries)
    frozen_limitations = tuple(sorted(limitations))
    frozen_scope = tuple(sorted(scope_limitations))
    frozen_skipped = tuple(sorted(skipped.items()))
    digest = "sha256:" + hashlib.sha256(
        _canonical(frozen_files, frozen_limitations, frozen_scope, frozen_skipped,
                   identity.status, identity.reason)
    ).hexdigest()
    counts = (
        ("excluded", len(frozen_files) - len(selected_ids)),
        ("files", len(frozen_files)),
        ("required", len(required_ids)),
        ("selected", len(selected_ids)),
    )
    return AnalysisManifest(
        SELECTION_POLICY, frozen_files, tuple(required_ids), tuple(selected_ids), digest,
        counts, frozen_limitations, frozen_scope, frozen_skipped,
        identity.status, identity.reason,
    )


def consistent(manifest: AnalysisManifest) -> bool:
    if manifest.selection_policy != SELECTION_POLICY or any(
        row.file_id != f"F{i}" or (row.selected and not row.required)
        for i, row in enumerate(manifest.files, 1)
    ):
        return False
    content = _canonical(manifest.files, manifest.limitations, manifest.scope_limitations,
                         manifest.skipped_entries, manifest.identity_status, manifest.identity_reason)
    return (manifest.manifest_sha256 == "sha256:" + hashlib.sha256(content).hexdigest()
            and manifest.required_ids == tuple(r.file_id for r in manifest.files if r.required)
            and manifest.selected_ids == tuple(r.file_id for r in manifest.files if r.selected))
