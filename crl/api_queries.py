from __future__ import annotations

import json
from typing import Any

from .api_validation import _HttpError
from .config import Config
from .object_store import ObjectStore


def _trusted_vendors_list(config: Any) -> list[dict[str, Any]]:
    """Return the normalized trusted-vendors config (or [] for fake configs).

    Test doubles / minimal configs may omit ``trusted_vendors``; treat that as
    an empty list (feature off) so read-only API/UI code stays robust.
    """
    return getattr(config, "trusted_vendors", None) or []


def _trusted_vendor_display_names(config: Any) -> dict[str, str]:
    """Map vendor ID → display name for the UI (never returns PEM)."""
    names: dict[str, str] = {}
    for _v in _trusted_vendors_list(config):
        if isinstance(_v, dict):
            _vid = _v.get("id")
            if isinstance(_vid, str):
                names[_vid] = str(_v.get("display_name", ""))
    return names


def _provider_origins(provider: str, config: Config | None = None) -> list[str]:
    """Return the allowed origin(s) for a provider namespace.

    Uses the opaque server-configured source-to-origin mapping
    (``Config.configured_source_origins``) — Core never branches on
    ``provider == 'gitea'`` / ``provider == 'harbor'`` equality to decide
    external-link trust.  A namespace with no configured origin (or no config)
    yields an empty allowlist, so the cross-provider URL is rejected.
    """
    if config is None:
        return []
    origin = config.configured_source_origins().get(provider)
    return [origin] if origin else []


# ---------------------------------------------------------------------------
# Phase 2 helpers — object store access and evidence statement extraction
# ---------------------------------------------------------------------------

# Maximum in-toto statement size for Phase 2 endpoint reading.
_MAX_VULN_STATEMENT_BYTES = 16_777_216       # 16 MiB
_MAX_SBOM_STATEMENT_BYTES = 16_777_216       # 16 MiB

# Storage URI prefix for the object store.
_STORAGE_URI_PREFIX = "objects://sha256/"


def _get_object_store(handler) -> ObjectStore:
    """Return an ObjectStore instance for the handler's data directory."""
    return ObjectStore(handler.objects_dir)


def _read_evidence_statement(
    store: ObjectStore,
    storage_uri: str,
) -> dict:
    """Read and parse an in-toto statement from the object store.

    Args:
        store: The ObjectStore instance.
        storage_uri: Storage URI in the format ``objects://sha256/<hex>``.

    Returns:
        The parsed in-toto statement as a dict.

    Raises:
        _HttpError: If the URI format is invalid, the object is not found,
                    or the content is not valid JSON.
    """
    if not storage_uri.startswith(_STORAGE_URI_PREFIX):
        raise _HttpError(500, "invalid_storage_uri",
                         "statement storage URI has unexpected format")

    # Extract the hex digest from the URI.
    relative = storage_uri[len(_STORAGE_URI_PREFIX):]
    # relative is <first-two>/<remaining-hex>
    parts = relative.split("/")
    if len(parts) != 2:
        raise _HttpError(500, "invalid_storage_uri",
                         "statement storage URI has unexpected format")

    digest_hex = parts[0] + parts[1]

    # Validate digest hex format.
    if len(digest_hex) != 64 or not all(c in "0123456789abcdef" for c in digest_hex):
        raise _HttpError(500, "invalid_storage_uri",
                         "statement storage URI contains invalid digest")

    data = store.get(digest_hex)
    if data is None:
        raise _HttpError(500, "object_not_found",
                         "evidence statement object not found in object store")

    try:
        # The object may be a DSSE envelope or a raw in-toto statement.
        root = json.loads(data.decode("utf-8"))
        if not isinstance(root, dict):
            raise ValueError("statement must be a JSON object")
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise _HttpError(500, "invalid_statement",
                         f"evidence statement is not valid JSON: {exc}")

    # Unwrap DSSE envelope if present.
    if "payloadType" in root and "payload" in root:
        import base64
        payload_b64 = root.get("payload")
        if not payload_b64 or not isinstance(payload_b64, str):
            raise _HttpError(500, "invalid_statement",
                             "DSSE envelope missing payload")
        try:
            payload_bytes = base64.b64decode(payload_b64)
            root = json.loads(payload_bytes.decode("utf-8"))
            if not isinstance(root, dict):
                raise ValueError("decoded payload must be a JSON object")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise _HttpError(500, "invalid_statement",
                             f"invalid DSSE payload: {exc}")

    return root


def _expected_basis_for_attestation(config):
    return {
        "precisePolicyDigest": getattr(
            config, "expected_precise_policy_digest", None),
        "signerId": getattr(config, "expected_signer_id", None),
        "publicKeySha256": getattr(
            config, "expected_public_key_sha256", None),
        "trustAnchorDigest": getattr(
            config, "expected_trust_anchor_digest", None),
    }


def _derive_attestation_snapshot(config, conn, target):
    from .per_evidence_verification import derive_batch_snapshot

    return derive_batch_snapshot(
        conn,
        str(target.get("artifactId", "")),
        _expected_basis_for_attestation(config),
    )
