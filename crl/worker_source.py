"""Worker-only, on-demand source archive for an in-scope artifact."""

import sqlite3
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .adapters.gitea_v2_factory import GiteaV2AssemblyError, gitea_transport
from .collectors.gitea_client import GiteaClient
from .config_v2 import ValidatedConfigDocument
from .config_v2_assembly import SecretResolver
from .http_transport import TransportError
from .per_evidence_verification import complete_basis, expected_basis_from_config
from .scope_repositories import repository_is_in_scope
from .source_trace import source_origins, source_trace


class SourceReadError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class SourceArchive:
    repository_uri: str
    commit_sha: str
    data: bytes = field(repr=False)


def read_source_archive(conn: sqlite3.Connection, artifact_id: str, store: Any,
                        doc: ValidatedConfigDocument, resolver: SecretResolver) -> SourceArchive:
    if conn.in_transaction:
        raise SourceReadError("fresh_connection_required")
    adapters = [a for a in doc.adapters if a.kind == "gitea"]
    origins = source_origins(doc.adapters)
    verifier = doc.operations.verifier
    basis = complete_basis(expected_basis_from_config(verifier))
    conn.execute("BEGIN")
    try:
        trace = source_trace(conn, artifact_id, store, basis, origins,
                             trusted_builder=verifier.trusted_buildx_v2_builder_id)
        if not trace or not repository_is_in_scope(conn, trace["repositoryUri"]):
            raise SourceReadError("out_of_scope")
        primary = trace["primarySource"]
        if not primary or primary["status"] != "verified":
            raise SourceReadError("source_unverified")
    finally:
        conn.rollback()

    uri, sha = primary["repositoryUri"], primary["commitSha"]
    parsed = urlsplit(uri)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    matches = [a for a in adapters if origin in (a.ui_origin, a.api_origin)]
    if len(matches) != 1 or not matches[0].allow_source_archive or parsed.path.count("/") != 2:
        raise SourceReadError("source_access_denied")
    adapter = matches[0]
    owner, repository = parsed.path[1:].split("/")
    try:
        transport = gitea_transport(doc, adapter, resolver)
        client = GiteaClient(transport, adapter.api_origin, owner, repository)
        data = client.get_archive(sha)
    except (TransportError, GiteaV2AssemblyError, OSError, ValueError):
        raise SourceReadError("source_read_failed") from None

    # Git archive stores the complete commit ID in the ZIP end record comment.
    end = data[-22-len(sha):]
    if (not data.startswith(b"PK\x03\x04") or not end.startswith(b"PK\x05\x06")
            or end[20:] != len(sha).to_bytes(2, "little") + sha.encode("ascii")):
        raise SourceReadError("archive_mismatch")
    return SourceArchive(uri, sha, data)
