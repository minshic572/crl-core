"""Worker-only, digest-bound image acquisition for local analysis."""

import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from ..adapters.oci_v2_factory import OciV2AssemblyError, build_registry_transport
from ..config_v2 import ValidatedConfigDocument
from ..config_v2_assembly import SecretResolver
from ..oci_manifest_resolution import (
    HARD_MAX_INDEX_CHILDREN, TOP_LEVEL_MEDIA_TYPES, OciManifestResolutionError,
    IndexChild, ResolvedOciObject, expand_index_children, resolve_manifest_response,
)
from ..oci_transport import OciTransport, OciTransportError
from ..scope_repositories import ScopePersistenceError, repository_is_in_scope, scope_repository_uri
from .identify import RuntimeConfig, parse_runtime_config

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_PART = r"[a-z0-9][a-z0-9_.-]{0,31}"
_PLATFORM = re.compile(rf"{_PART}/{_PART}(?:/{_PART})?")
_CONFIG = ("application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json")
TAR_LAYER = "application/vnd.oci.image.layer.v1.tar"
GZIP_LAYERS = (
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
)
_LAYERS = (TAR_LAYER, *GZIP_LAYERS)
MAX_DOWNLOAD_BYTES = 2 * 1024**3
MAX_LAYERS = 128


class FetchError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Layer:
    path: Path
    digest: str
    media_type: str


@dataclass(frozen=True, slots=True)
class Image:
    repository_uri: str
    root_digest: str
    manifest_digest: str
    platform: str
    layers: tuple[Layer, ...]
    runtime: RuntimeConfig = RuntimeConfig()


def _bind(conn: sqlite3.Connection, doc: ValidatedConfigDocument, resolver: SecretResolver,
          uri: str) -> OciTransport:
    if not repository_is_in_scope(conn, uri):
        raise FetchError("out_of_scope")
    row = conn.execute("SELECT adapter_id FROM scope_repositories WHERE repository_uri = ?",
                       (uri,)).fetchone()
    adapter = doc.adapter_by_id.get(row[0]) if row else None
    repository = uri.removeprefix("oci://").partition("/")[2]
    if (not adapter or adapter.kind not in ("oci", "harbor") or not adapter.registry_origin
            or scope_repository_uri(adapter.registry_origin, repository) != uri):
        raise FetchError("route_mismatch")
    return build_registry_transport(adapter, repository, doc.limits, resolver)


def _manifest(client: OciTransport, digest: str, limit: int) -> ResolvedOciObject:
    raw, _, media, headers = client.get_manifest_full(digest, allowed_media_types=TOP_LEVEL_MEDIA_TYPES)
    declared = next((v for k, v in headers.items() if k.lower() == "docker-content-digest"), None)
    result = resolve_manifest_response(raw, content_type=media, docker_content_digest=declared,
                                       requested_digest=digest, max_bytes=limit)
    doc = result.document
    if (type(doc.get("schemaVersion")) is not int or doc["schemaVersion"] != 2
            or doc.get("mediaType", result.media_type) != result.media_type
            or "artifactType" in doc):
        raise FetchError("invalid_manifest")
    return result


def _platform_name(os_name: object, arch: object) -> str:
    if any(not isinstance(part, str) or part == "unknown" or not re.fullmatch(_PART, part)
           for part in (os_name, arch)):
        raise FetchError("platform_unresolved")
    return f"{os_name}/{arch}"


def _index_child(obj: ResolvedOciObject, platform: str | None, limit: int) -> IndexChild:
    entries = obj.document["manifests"]
    if len(entries) > HARD_MAX_INDEX_CHILDREN or any(
        not isinstance(e, dict) or not isinstance(e.get("mediaType"), str) or "urls" in e
        for e in entries
    ):
        raise FetchError("invalid_index")
    index = expand_index_children(obj.document, include_children=True, max_children=HARD_MAX_INDEX_CHILDREN)
    if index.problems:
        raise FetchError("invalid_index")
    proofs = {e["digest"] for e in entries if isinstance(e.get("annotations"), dict)
              and e["annotations"].get("vnd.docker.reference.type") == "attestation-manifest"}
    matches = [c for c in index.children if c.digest not in proofs]
    if platform is None:
        for candidate in matches:
            _platform_name(candidate.os, candidate.architecture)
        if len(matches) > 1:
            raise FetchError("platform_ambiguous")
    else:
        if any(not c.os or not c.architecture for c in matches):
            raise FetchError("invalid_index")
        os_name, arch, *variant = platform.split("/")
        matches = [c for c in matches if (c.os, c.architecture) == (os_name, arch)
                   and (not variant or c.variant == variant[0])]
    if len(matches) != 1:
        raise FetchError("platform_unresolved")
    child = matches[0]
    if child.size_bytes > limit or (child.variant is not None and not re.fullmatch(_PART, child.variant)):
        raise FetchError("invalid_index")
    return child


def _select(client: OciTransport, root: str, platform: str | None, limit: int) -> tuple[ResolvedOciObject, str | None]:
    obj = _manifest(client, root, limit)
    if obj.kind == "manifest":
        return obj, platform
    child = _index_child(obj, platform, limit)
    obj = _manifest(client, child.digest, limit)
    if obj.kind != "manifest" or obj.size_bytes != child.size_bytes or obj.media_type != child.media_type:
        raise FetchError("descriptor_mismatch")
    chosen = _platform_name(child.os, child.architecture)
    return obj, chosen + (f"/{child.variant}" if child.variant else "")


def _check(desc: dict, media: tuple[str, ...], limit: int) -> None:
    if (not isinstance(desc, dict) or desc.get("mediaType") not in media or "urls" in desc
            or not isinstance(desc.get("digest"), str) or not _DIGEST.fullmatch(desc["digest"])
            or type(desc.get("size")) is not int or not 0 < desc["size"] <= limit):
        raise FetchError("invalid_descriptor")


def _verify_config(client: OciTransport, desc: dict, platform: str | None,
                   indexed: bool) -> tuple[str, RuntimeConfig]:
    raw = client.get_blob(desc["digest"])
    if len(raw) != desc["size"]:
        raise FetchError("descriptor_mismatch")
    image_config = json.loads(raw.decode("utf-8"))
    if not isinstance(image_config, dict):
        raise FetchError("platform_mismatch")
    os_name, arch = image_config.get("os"), image_config.get("architecture")
    if platform is None:
        platform = _platform_name(os_name, arch)
    expected_os, expected_arch, *variant = platform.split("/")
    if (os_name, arch) != (expected_os, expected_arch):
        raise FetchError("platform_mismatch")
    actual = image_config.get("variant")
    if actual is None and (indexed or not variant):
        chosen = platform
    elif (not isinstance(actual, str) or not re.fullmatch(_PART, actual)
          or (variant and actual != variant[0])):
        raise FetchError("platform_mismatch")
    else:
        chosen = f"{os_name}/{arch}/{actual}"
    return chosen, parse_runtime_config(image_config)


def _download(client: OciTransport, directory: Path, root: str, platform: str | None,
              limit: int, layer_limit: int, download_limit: int) -> tuple[
                  str, str, tuple[Layer, ...], RuntimeConfig]:
    obj, chosen = _select(client, root, platform, limit)
    config_desc = obj.document.get("config")
    _check(config_desc, _CONFIG, client.max_blob_bytes)
    entries = obj.document.get("layers")
    if not isinstance(entries, list) or len(entries) > MAX_LAYERS:
        raise FetchError("invalid_manifest")
    remaining = download_limit
    for desc in entries:
        _check(desc, _LAYERS, min(remaining, layer_limit))
        remaining -= desc["size"]
    actual, runtime = _verify_config(client, config_desc, chosen, obj.digest != root)
    layers = []
    for number, desc in enumerate(entries):
        path = directory / str(number)
        with path.open("xb") as output:
            client.stream_blob(desc["digest"], desc["size"], output)
        layers.append(Layer(path, desc["digest"], desc["mediaType"]))
    return obj.digest, actual, tuple(layers), runtime


@contextmanager
def fetch_image(conn: sqlite3.Connection, doc: ValidatedConfigDocument, resolver: SecretResolver,
                *, repository_uri: str, root_digest: str, platform: str | None,
                max_layer_bytes: int, workspace: Path | None = None,
                max_download_bytes: int = MAX_DOWNLOAD_BYTES) -> Iterator[Image]:
    """Use only server-owned limits and workspace. Paths expire on context exit."""
    if (not isinstance(root_digest, str) or not _DIGEST.fullmatch(root_digest)
            or (platform is not None and (not isinstance(platform, str)
                or not _PLATFORM.fullmatch(platform) or "unknown" in platform.split("/")))
            or type(max_download_bytes) is not int or not 0 < max_download_bytes <= MAX_DOWNLOAD_BYTES
            or type(max_layer_bytes) is not int or not 0 < max_layer_bytes <= MAX_DOWNLOAD_BYTES):
        raise FetchError("invalid_request")
    try:
        client = _bind(conn, doc, resolver, repository_uri)
        scratch = TemporaryDirectory(dir=workspace, prefix="crl-image-")
    except (OciV2AssemblyError, ScopePersistenceError):
        raise FetchError("route_mismatch") from None
    except OSError:
        raise FetchError("workspace_error") from None
    with scratch as tmp:
        try:
            manifest, actual, layers, runtime = _download(
                client, Path(tmp), root_digest, platform, doc.limits.max_response_bytes,
                max_layer_bytes, max_download_bytes,
            )
        except (OciTransportError, OciManifestResolutionError) as exc:
            raise FetchError(exc.code) from None
        except (ValueError, RecursionError):
            raise FetchError("invalid_document") from None
        except OSError:
            raise FetchError("workspace_error") from None
        yield Image(repository_uri, root_digest, manifest, actual, layers, runtime)
