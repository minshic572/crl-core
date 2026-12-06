"""
OCI Evidence discovery client — Slice 4.

Uses OciTransport for OCI Distribution API calls.
Handles:
- OCI 1.1 Referrers enumeration
- Cosign legacy fallback (controlled, single tag only)
- Manifest and Blob fetching with digest verification
- Per-artifact blob size tracking
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .oci_transport import (
    OciTransport,
    OciTransportError,
    DIGEST_MISMATCH,
    PAGINATION_LIMIT_EXCEEDED,
    UNEXPECTED_MEDIA_TYPE,
    normalize_media_type as _normalize,
)

# The reviewed media policy for EVIDENCE referrer fetches (distinct from the
# strict target-resolution Manifest/Index policy — P2-C-04).  The evidence
# client accepts exactly the referrer forms its manifest-shape logic
# understands.
_EVIDENCE_REFERRER_MEDIA_TYPES = frozenset({
    "application/vnd.oci.artifact.manifest.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.dev.cosign.simplesigning.v1+json",
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
})

# The reviewed policy for a SELECTED evidence LAYER descriptor's media type
# (P2-C-03): only forms the downstream DSSE/in-toto parsing contract
# understands may deliver evidence bytes.
_EVIDENCE_LAYER_MEDIA_TYPES = frozenset({
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
    "application/vnd.dev.sigstore.bundle.v0.3+json",
})

_LAYER_MEDIA_MAX_LENGTH = 256

_LAYER_MEDIA_TOKEN_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/"
    r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}"
    r"(?:;[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}="
    r"[A-Za-z0-9!#$&^_.+-]{1,127})*$"
)


def _validated_layer_media_type(value):
    """Validate one selected layer ``mediaType`` (P2-C-03).

    Returns ``(error_code_or_None, normalized_media_type)``.  Missing,
    non-string, over-long, control-character-bearing, malformed or
    non-canonical values are ``malformed_layer_descriptor``; a well-formed
    type outside the reviewed Evidence-layer policy is
    ``layer_media_not_allowed``.  Comparison and the returned value are the
    normalized (parameters stripped, lowercased) form.
    """
    if not isinstance(value, str) or not value:
        return "malformed_layer_descriptor", ""
    if len(value) > _LAYER_MEDIA_MAX_LENGTH:
        return "malformed_layer_descriptor", ""
    if any(ord(ch) < 0x20 for ch in value) or value.strip() != value:
        return "malformed_layer_descriptor", ""
    if not _LAYER_MEDIA_TOKEN_RE.match(value):
        return "malformed_layer_descriptor", ""
    normalized = _normalize(value)
    if normalized not in _EVIDENCE_LAYER_MEDIA_TYPES:
        return "layer_media_not_allowed", normalized
    return None, normalized

# Cosign legacy tag prefix patterns.
_COSIGN_SIG_TAG = "sha256-{digest_hex}.sig"
_COSIGN_ATT_TAG_PREFIX = "sha256-{digest_hex}.att"


class OciEvidenceClient:
    """Client for discovering and fetching OCI evidence for a single artifact."""

    def __init__(
        self,
        transport: OciTransport,
        max_referrers_pages: int = 20,
        max_referrers_per_page: int = 100,
        max_manifest_bytes: int = 1_048_576,
        max_blob_bytes: int = 16_777_216,
        max_total_blob_bytes: int = 67_108_864,
        max_evidence_count: int = 50,
        allow_legacy_fallback: bool = True,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ):
        self._transport = transport
        self._max_referrers_pages = max_referrers_pages
        self._max_referrers_per_page = max_referrers_per_page
        self._max_manifest_bytes = max_manifest_bytes
        self._max_blob_bytes = max_blob_bytes
        self._max_total_blob_bytes = max_total_blob_bytes
        self._max_evidence_count = max_evidence_count
        self._allow_legacy_fallback = allow_legacy_fallback
        self._max_attempts = max_attempts
        self._retry_base_seconds = retry_base_seconds
        self._retry_max_seconds = retry_max_seconds

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    def discover(
        self,
        artifact_digest_hex: str,
    ) -> dict[str, Any]:
        """Discover evidence for an artifact.

        Returns:
            {
                'referrers_capability': 'supported' | 'missing' | 'error',
                'legacy_fallback_state': 'not_attempted' | 'disabled' | 'succeeded' | 'not_found' | 'failed',
                'referrers_pages_fetched': int,
                'referrers_seen': int,
                'referrers': list of valid referrer descriptor dicts,
                'referrer_errors': list of (descriptor, error_code) for bad referrers,
                'legacy_referrers': list of referrer descriptor dicts from legacy fallback,
                'error_code': str | None,
            }
        """
        result: dict[str, Any] = {
            "referrers_capability": "unknown",
            "legacy_fallback_state": "not_attempted",
            "referrers_pages_fetched": 0,
            "referrers_seen": 0,
            "referrers": [],
            "referrer_errors": [],
            "legacy_referrers": [],
            "error_code": None,
        }

        # 1. Try OCI 1.1 Referrers.
        try:
            manifests, pages_fetched, cap_error = self._transport.get_referrers_full(
                artifact_digest_hex,
                page_size=self._max_referrers_per_page,
                max_pages=self._max_referrers_pages,
                max_attempts=self._max_attempts,
                retry_base_seconds=self._retry_base_seconds,
                retry_max_seconds=self._retry_max_seconds,
            )
        except OciTransportError as exc:
            result["referrers_capability"] = "error"
            result["error_code"] = exc.code
            # Try legacy fallback.
            if self._allow_legacy_fallback:
                legacy_result = self._discover_legacy(artifact_digest_hex)
                result["legacy_fallback_state"] = legacy_result["state"]
                result["legacy_referrers"] = legacy_result["referrers"]
            return result

        if cap_error:
            result["referrers_capability"] = "missing"
            # Try legacy fallback.
            if self._allow_legacy_fallback:
                legacy_result = self._discover_legacy(artifact_digest_hex)
                result["legacy_fallback_state"] = legacy_result["state"]
                result["legacy_referrers"] = legacy_result["referrers"]
            return result

        result["referrers_capability"] = "supported"
        result["referrers_pages_fetched"] = pages_fetched
        result["referrers_seen"] = len(manifests)

        # Validate each referrer descriptor.
        for m in manifests:
            is_valid, media_type, digest, artifact_type, size, annotations = (
                _validate_referrer_descriptor(m, self._max_blob_bytes)
            )
            if is_valid:
                result["referrers"].append({
                    "mediaType": media_type,
                    "digest": digest,
                    "artifactType": artifact_type,
                    "size": size,
                    "annotations": annotations or {},
                })
            else:
                result["referrer_errors"].append((m, "malformed_descriptor"))

        # Try legacy fallback as supplement.
        if self._allow_legacy_fallback:
            legacy_result = self._discover_legacy(artifact_digest_hex)
            result["legacy_fallback_state"] = legacy_result["state"]
            result["legacy_referrers"] = legacy_result["referrers"]

        return result

    # ------------------------------------------------------------------
    # Cosign legacy fallback
    # ------------------------------------------------------------------

    def _discover_legacy(self, digest_hex: str) -> dict[str, Any]:
        """Controlled Cosign legacy fallback — single tag, no enumeration."""
        result: dict[str, Any] = {
            "state": "disabled",
            "referrers": [],
        }

        if not self._allow_legacy_fallback:
            return result

        found_any = False
        # Try the attestation tag prefix.
        # Cosign stores attestations under:
        # sha256-<digest>.att
        legacy_tag = f"sha256-{digest_hex}.att"

        try:
            raw, data, media_type = self._transport.get_manifest(legacy_tag)
            found_any = True
            result["referrers"].append({
                "mediaType": media_type,
                "digest": f"sha256:{hashlib.sha256(raw).hexdigest()}",
                "artifactType": "application/vnd.dsse.envelope.v1+json",
                "size": len(raw),
                "annotations": {"cosign.legacy": "true"},
            })
        except OciTransportError:
            pass

        # Also try .sig tag.
        sig_tag = f"sha256-{digest_hex}.sig"
        try:
            raw, data, media_type = self._transport.get_manifest(sig_tag)
            found_any = True
            result["referrers"].append({
                "mediaType": media_type,
                "digest": f"sha256:{hashlib.sha256(raw).hexdigest()}",
                "artifactType": "application/vnd.dev.cosign.simplesigning.v1+json",
                "size": len(raw),
                "annotations": {"cosign.legacy": "true", "cosign.kind": "signature"},
            })
        except OciTransportError:
            pass

        if found_any:
            result["state"] = "succeeded"
        else:
            result["state"] = "not_found"

        return result

    # ------------------------------------------------------------------
    # Fetch manifest and blob for a referrer
    # ------------------------------------------------------------------

    def fetch_evidence_blob(
        self,
        referrer_digest: str,
        repo_uri: str,
        *,
        expected_media_type: str | None = None,
        expected_size: int | None = None,
    ) -> tuple[bytes | None, str | None, str | None]:
        """Fetch the DSSE/in-toto evidence blob for a referrer.

        For Cosign-style attestations, the referrer manifest references a
        layer/blob that contains the DSSE envelope.  For direct DSSE
        referrers, the manifest itself may be the envelope.

        Descriptor cross-checks (P2-C-03): when ``expected_media_type`` /
        ``expected_size`` are supplied they are compared against the served
        referrer manifest; a declared layer ``size`` is ALWAYS compared with
        the fetched blob bytes (including zero).  Any mismatch fails closed
        with a stable error code before evidence bytes are returned.

        Returns (blob_bytes, media_type, error_code).
        """
        try:
            raw, data, media_type = self._transport.get_manifest(
                referrer_digest,
                allowed_media_types=_EVIDENCE_REFERRER_MEDIA_TYPES,
            )
        except OciTransportError as exc:
            return None, None, exc.code

        if expected_media_type is not None and (
            _normalize(media_type) != _normalize(expected_media_type)
        ):
            return None, None, "descriptor_media_mismatch"
        if expected_size is not None and len(raw) != expected_size:
            return None, None, "descriptor_size_mismatch"

        # If the manifest is itself a DSSE envelope, return it directly.
        if media_type == "application/vnd.dsse.envelope.v1+json":
            return raw, media_type, None

        # If it's an OCI artifact manifest, extract the blob reference.
        if media_type in (
            "application/vnd.oci.artifact.manifest.v1+json",
            "application/vnd.oci.image.manifest.v1+json",
        ):
            if not isinstance(data, dict):
                return None, None, "unexpected_manifest_shape"

            layers = data.get("layers", [])
            if not isinstance(layers, list) or not layers:
                return None, None, "no_layers_in_manifest"

            # Use the first layer (Cosign stores attestation in layers[0]).
            layer = layers[0]
            if not isinstance(layer, dict):
                return None, None, "malformed_layer_descriptor"

            layer_digest = layer.get("digest", "")
            if not layer_digest or not isinstance(layer_digest, str):
                return None, None, "layer_missing_digest"

            media_error, layer_media_type = _validated_layer_media_type(
                layer.get("mediaType"))
            if media_error is not None:
                # The selected layer descriptor must be a bounded string
                # under the reviewed Evidence-layer policy BEFORE its bytes
                # can become evidence (P2-C-03).
                return None, None, media_error
            layer_size = layer.get("size")
            if isinstance(layer_size, bool) or not isinstance(layer_size, int):
                return None, None, "malformed_layer_descriptor"

            try:
                blob_raw = self._transport.get_blob(layer_digest)
            except OciTransportError as exc:
                return None, None, exc.code

            if len(blob_raw) != layer_size:
                return None, None, "layer_size_mismatch"

            return blob_raw, layer_media_type, None

        # Cosign simple signing.
        if media_type == "application/vnd.dev.cosign.simplesigning.v1+json":
            return raw, media_type, None

        # in-toto directly.
        if media_type == "application/vnd.in-toto+json":
            return raw, media_type, None

        return None, media_type, "unsupported_referrer_media_type"

    # ------------------------------------------------------------------
    # Property accessors
    # ------------------------------------------------------------------

    @property
    def repository(self) -> str:
        return self._transport.repository

    @property
    def origin(self) -> str:
        return self._transport.origin


# ---------------------------------------------------------------------------
# Referrer descriptor validation
# ---------------------------------------------------------------------------

_VALID_REFERRER_MEDIA_TYPES = frozenset({
    "application/vnd.oci.artifact.manifest.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.dev.cosign.simplesigning.v1+json",
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
    "application/vnd.oci.image.index.v1+json",
})


def _validate_referrer_descriptor(
    desc: dict[str, Any],
    max_blob_bytes: int,
) -> tuple[bool, str, str, str | None, int | None, dict[str, str] | None]:
    """Validate a single OCI referrer descriptor.

    Returns:
        (valid, media_type, digest, artifact_type, size, annotations | None)
    """
    if not isinstance(desc, dict):
        return False, "", "", None, None, None

    media_type = desc.get("mediaType", "")
    if not media_type or not isinstance(media_type, str):
        return False, "", "", None, None, None

    if media_type not in _VALID_REFERRER_MEDIA_TYPES:
        return False, media_type, "", None, None, None

    digest = desc.get("digest", "")
    if not digest or not isinstance(digest, str):
        return False, media_type, "", None, None, None

    if not digest.startswith("sha256:"):
        return False, media_type, digest, None, None, None

    hex_part = digest[7:]
    if len(hex_part) != 64 or not all(c in "0123456789abcdef" for c in hex_part):
        return False, media_type, digest, None, None, None

    size = desc.get("size")
    if size is not None:
        if isinstance(size, bool) or not isinstance(size, (int, float)):
            return False, media_type, digest, None, None, None
        if size < 0 or size > max_blob_bytes:
            return False, media_type, digest, None, None, None

    artifact_type = desc.get("artifactType")
    if artifact_type is not None and not isinstance(artifact_type, str):
        artifact_type = None

    annotations = desc.get("annotations")
    if annotations is not None and not isinstance(annotations, dict):
        annotations = None

    return True, media_type, digest, artifact_type, int(size) if size else None, annotations
