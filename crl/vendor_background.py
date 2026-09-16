"""
External-Origin Phase 5: vendor background discovery and atomic verification.

Wires the Phase 4 pinned-Cosign tool layer
(``crl.vendor_verifier``) into Evidence Discovery
(``docs/design/trusted-vendor-offline-signature-verification.md`` §6, §7,
§12, §15 阶段 5).  It is a *read-only background enhancement*: it creates no
Operation and exposes no UI/API write entry point.  The only entry points are
the programmatic discovery callers (``crl.evidence`` / the background daemon).

Scope (phase 5, per design §15):

- per-referrer candidate snapshot (kind, envelope identity, hint, subject);
- hint / keyid only reorders key attempts — attribution is decided strictly
  by a real public-key verification succeeding;
- image signature + DSSE attestation candidate classification, but the Phase 1
  probe conclusions stay authoritative: OCI 1.1 DSSE attestation and legacy
  ``.att`` are enabled, OCI 1.1 image signature and legacy ``.sig`` are
  **disabled** (``vendor_referrer_correlation_ambiguous``) and NEVER reach a
  cosign invocation or a ``verified`` row / Origin path;
- bounded candidate × key traversal (≤ 32 verifiable candidates/artifact,
  ≤ 64 cosign invocations/artifact, per-invocation timeout and byte limits);
- unknown signer aggregation, referrer-correlation / snapshot-change and
  limit overflows all fail closed;
- the terminal write (vendor verification rows, verification_records vendor
  rows, ``artifact_origin_paths`` and the current origin) happens inside
  ``complete_discovery_run``'s single ``BEGIN IMMEDIATE`` transaction after
  the managed-scope re-validation, so a revoked scope rolls the whole batch
  back (zero trust projections).

This module performs NO SQL writes.  It only builds bounded, sanitized result
rows for the importer; the atomicity/rollback is owned by
:func:`crl.evidence_importer.complete_discovery_run`.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from .config import Config
from .dsse_parser import SIGSTORE_BUNDLE_MEDIA_TYPE, is_known_predicate
from .shared import stable_id
from .vendor_verifier import (
    CosignTool,
    CosignVerificationRequest,
    FORMAT_LEGACY_DSSE_ATTESTATION,
    FORMAT_LEGACY_IMAGE_SIGNATURE,
    FORMAT_OCI1_DSSE_ATTESTATION,
    FORMAT_OCI1_IMAGE_SIGNATURE,
    PREDICATE_ALLOWLIST,
    VENDOR_COSIGN_EXECUTION_ERROR,
    VENDOR_COSIGN_OUTPUT_INVALID,
    VENDOR_KEY_MISMATCH,
    VENDOR_REFERRER_CORRELATION_AMBIGUOUS,
    VENDOR_REFERRER_SNAPSHOT_CHANGED,
    VENDOR_REFERRER_FORMAT_DISABLED,
    VENDOR_SIGNATURE_AMBIGUOUS,
    VENDOR_SIGNATURE_INVALID,
    VENDOR_UNKNOWN_SIGNER,
    VENDOR_VERIFICATION_LIMIT_EXCEEDED,
    VendorVerificationError,
    VendorVerificationWorkdir,
    format_capability,
)

# Design §12 default bounds.
MAX_VENDOR_CANDIDATES_PER_ARTIFACT = 32
MAX_COSIGN_INVOCATIONS_PER_ARTIFACT = 64

# Signature referrer artifact types (cosign simple signing).  Everything else
# that survived the OCI client's referrer-descriptor allowlist is classified
# as a DSSE attestation candidate.
_SIGNATURE_ARTIFACT_TYPES = frozenset({
    "application/vnd.dev.cosign.simplesigning.v1+json",
})

# Fixed verifier identity for vendor rows (design §8.3).
VENDOR_VERIFIER_ID = "crl-vendor-cosign-3.1.2"
VENDOR_VERIFIER_URL_ORIGIN = "local://cosign"


@dataclass(frozen=True)
class VendorKey:
    """A currently-valid configured vendor key with its vendor context."""

    vendor_id: str
    display_name: str
    key_id: str
    public_key: str
    public_key_sha256: str
    algorithm: str


# ---------------------------------------------------------------------------
# Pure helpers (no SQL, no subprocess, no network)
# ---------------------------------------------------------------------------

def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def envelope_identity_from_raw(
    blob_raw: bytes,
) -> tuple[str | None, str | None]:
    """Return ``(payload_sha256_hex, signature_sha256_hex)`` of a raw blob.

    The blob may be a plain DSSE envelope or a Sigstore bundle v0.3 wrapping a
    ``dsseEnvelope``.  This is the *envelope identity* used to correlate a
    cosign-verified envelope back to exactly one snapshot referrer (design
    §6.3): ``sha256(payload)`` + ``sha256(signature value)`` of the FIRST
    signature.  Returns ``(None, None)`` for anything unparseable so the
    caller fails closed.
    """
    if not isinstance(blob_raw, bytes) or not blob_raw:
        return None, None
    try:
        root = json.loads(blob_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, None
    if not isinstance(root, dict):
        return None, None
    if root.get("mediaType") == SIGSTORE_BUNDLE_MEDIA_TYPE:
        env = root.get("dsseEnvelope")
        if not isinstance(env, dict):
            return None, None
    else:
        env = root
    payload_b64 = env.get("payload")
    signatures = env.get("signatures")
    if not isinstance(payload_b64, str) or not isinstance(signatures, list) \
            or not signatures:
        return None, None
    first = signatures[0]
    if not isinstance(first, dict):
        return None, None
    sig_b64 = first.get("sig")
    if not isinstance(sig_b64, str):
        return None, None
    try:
        payload = base64.b64decode(payload_b64)
        sig = base64.b64decode(sig_b64)
    except (ValueError, TypeError):
        return None, None
    if not payload or not sig:
        return None, None
    return _sha256_hex(payload), _sha256_hex(sig)


def envelope_identity_from_env_dict(
    env: Any,
) -> tuple[str | None, str | None]:
    """Envelope identity from a cosign ``verify-attestation`` output item.

    The item is the DSSE envelope itself (``payload`` / ``signatures``), so the
    identity is computed identically to :func:`envelope_identity_from_raw` for
    the exact same envelope.
    """
    if not isinstance(env, dict):
        return None, None
    payload_b64 = env.get("payload")
    signatures = env.get("signatures")
    if not isinstance(payload_b64, str) or not isinstance(signatures, list) \
            or not signatures:
        return None, None
    first = signatures[0]
    if not isinstance(first, dict):
        return None, None
    sig_b64 = first.get("sig")
    if not isinstance(sig_b64, str):
        return None, None
    try:
        payload = base64.b64decode(payload_b64)
        sig = base64.b64decode(sig_b64)
    except (ValueError, TypeError):
        return None, None
    if not payload or not sig:
        return None, None
    return _sha256_hex(payload), _sha256_hex(sig)


def classify_referrer_format(referrer: dict[str, Any], method: str) -> str | None:
    """Map an OCI referrer descriptor to a vendor format name, or None.

    ``method`` is the discovery method from the OCI client
    (``oci_referrers`` or ``cosign_legacy``).  Classification is based only on
    the fixed descriptor identity (artifactType/mediaType/annotations) — never
    on tags, hints or display names.  Non-vendor referrers (neither a cosign
    signature nor a DSSE attestation shape) return None.
    """
    if not isinstance(referrer, dict):
        return None
    artifact_type = referrer.get("artifactType") or referrer.get("mediaType") or ""
    if not isinstance(artifact_type, str):
        return None
    if method == "oci_referrers":
        if artifact_type in _SIGNATURE_ARTIFACT_TYPES:
            return FORMAT_OCI1_IMAGE_SIGNATURE
        return FORMAT_OCI1_DSSE_ATTESTATION
    if method == "cosign_legacy":
        annotations = referrer.get("annotations") or {}
        if not isinstance(annotations, dict):
            annotations = {}
        if (annotations.get("cosign.kind") == "signature"
                or artifact_type in _SIGNATURE_ARTIFACT_TYPES):
            return FORMAT_LEGACY_IMAGE_SIGNATURE
        return FORMAT_LEGACY_DSSE_ATTESTATION
    return None


def build_vendor_candidate(
    referrer: dict[str, Any],
    method: str,
    blob_raw: bytes | None,
    parsed: Any,
) -> dict[str, Any] | None:
    """Build one immutable candidate-snapshot entry for a referrer.

    Returns ``None`` when the referrer is not a vendor candidate.  For an
    enabled DSSE format a valid, subject-matching envelope is required; without
    it the candidate cannot be bound to the artifact and is skipped (never a
    verification attempt, never a verified row).

    The ``hint`` field is only a key-attempt ordering optimisation (design
    §3.2) — it is never a trust anchor.
    """
    fmt = classify_referrer_format(referrer, method)
    if fmt is None:
        return None
    cap = format_capability(fmt)
    ref_digest = referrer.get("digest")
    if not isinstance(ref_digest, str) or not ref_digest:
        return None
    if not cap["enabled"]:
        return {
            "referrer_digest": ref_digest,
            "method": method,
            "format": fmt,
            "kind": cap["kind"],
            "disabled": True,
            "reason_code": cap["reason_code"] or VENDOR_REFERRER_FORMAT_DISABLED,
        }
    # Enabled format: a bounded-parsed, subject-matching DSSE envelope is
    # required before any cosign invocation.
    if blob_raw is None or parsed is None or not getattr(parsed, "is_valid", False):
        return None
    payload_sha, sig_sha = envelope_identity_from_raw(blob_raw)
    if not payload_sha or not sig_sha:
        return None
    predicate = getattr(parsed, "predicate_type", "") or ""
    statement_sha256 = getattr(parsed, "statement_sha256", "") or ""
    return {
        "referrer_digest": ref_digest,
        "method": method,
        "format": fmt,
        "kind": cap["kind"],
        "disabled": False,
        "payload_sha256": payload_sha,
        "signature_sha256": sig_sha,
        "envelope_sha256": getattr(parsed, "envelope_sha256", "") or "",
        "statement_sha256": statement_sha256,
        "predicate_type": predicate,
        "hint": getattr(parsed, "signature_identity", None),
        "subject_digest_hex": getattr(parsed, "subject_digest_hex", "") or "",
        "known_predicate": bool(predicate) and is_known_predicate(predicate),
    }


def key_is_valid(key: dict[str, Any], now: datetime) -> bool:
    """True when *now* falls inside the key's configured validity window."""
    for field in ("not_before", "not_after"):
        value = key.get(field)
        if value is None:
            continue
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return False
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        if field == "not_before" and now < parsed:
            return False
        if field == "not_after" and now > parsed:
            return False
    return True


def current_valid_keys(config: Config, now: datetime) -> list[VendorKey]:
    """Return currently-valid configured keys in stable (vendor_id, key_id)
    order.  Empty ``trusted_vendors`` yields an empty list (feature off)."""
    result: list[VendorKey] = []
    for vendor in config.trusted_vendors:
        for key in vendor.get("keys", []):
            if not key_is_valid(key, now):
                continue
            result.append(VendorKey(
                vendor_id=vendor["id"],
                display_name=vendor.get("display_name", ""),
                key_id=key["key_id"],
                public_key=key["public_key"],
                public_key_sha256=key["public_key_sha256"],
                algorithm=key.get("algorithm", ""),
            ))
    result.sort(key=lambda k: (k.vendor_id, k.key_id))
    return result


def order_valid_keys_by_hint(
    keys: list[VendorKey],
    hints: set[str],
) -> list[VendorKey]:
    """Order *keys* with hint-matching keys first (stable order within groups).

    A key matches a hint when its ``key_id`` or ``public_key_sha256`` equals a
    sanitized hint.  Hint is only an ordering optimisation — every valid key is
    still attempted unless an earlier key already verified the candidate.
    """
    normalized = {h for h in hints if isinstance(h, str) and h}

    def _matches(key: VendorKey) -> bool:
        return (key.key_id in normalized
                or key.public_key_sha256 in normalized)

    matching = sorted((k for k in keys if _matches(k)),
                      key=lambda k: (k.vendor_id, k.key_id))
    rest = sorted((k for k in keys if not _matches(k)),
                  key=lambda k: (k.vendor_id, k.key_id))
    return matching + rest


def snapshot_key_from_referrers(
    all_referrers: list[tuple[dict[str, Any], str]],
) -> str:
    """Deterministic fingerprint of the current referrer descriptor set.

    Used for the design §6.3 snapshot-change guard: the discovery referrer set
    captured before cosign reads the Registry is re-requested after cosign and
    compared by this key.  A change means the cosign results cannot be trusted.
    """
    payload = sorted(
        (
            {
                "digest": ref.get("digest"),
                "mediaType": ref.get("mediaType"),
                "artifactType": ref.get("artifactType"),
                "method": method,
            }
            for ref, method in all_referrers
        ),
        key=lambda item: json.dumps(item, sort_keys=True),
    )
    return _sha256_hex(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def parse_verified_envelopes(stdout: str) -> list[dict[str, Any]]:
    """Parse a cosign ``verify-attestation`` JSON stream into envelope dicts.

    Accepts a single object, a JSON array, or one object per line (the 3.1.2
    output shapes locked by the Phase 1 probe).  Malformed output yields an
    empty list — the caller never trusts unparseable stdout.
    """
    if not stdout or not stdout.strip():
        return []
    try:
        data = json.loads(stdout)
    except (ValueError, TypeError):
        data = stdout
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        return [data]
    items: list[dict[str, Any]] = []
    for line in str(data).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            items.append(obj)
    return items


# ---------------------------------------------------------------------------
# Scan orchestration (bounded, fail-closed, no SQL)
# ---------------------------------------------------------------------------

def run_vendor_verification(
    config: Config,
    *,
    artifact_id: str,
    repository_path: str,
    registry_authority: str,
    image_ref: str,
    target_key: str,
    all_referrers: list[tuple[dict[str, Any], str]],
    candidates: list[dict[str, Any]],
    snapshot_recheck: Callable[[], list[tuple[dict[str, Any], str]] | None],
    tool_factory: Callable[[str, frozenset[str]], CosignTool],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run the Phase 5 bounded vendor verification for one artifact.

    Builds no SQL rows directly; returns a structured scan result consumed by
    :func:`crl.evidence_importer.complete_discovery_run`:

    .. code-block:: python

        {
          "completed": bool,             # False on fatal error (no reconcile)
          "fatal": str | None,           # stable code
          "fatal_message": str | None,
          "rows": [...],                 # vendor_signature_verifications rows
          "records": [...],              # verification_records vendor rows
          "paths": [...],                # artifact_origin_paths (verified pairs)
          "dq": [...],                   # vendor DQ (disabled format, fatal)
          "attempted_pairs": [...],      # (referrer_digest, key_sha, cfg_sha)
          "scanned_referrer_digests": [...],
          "current_valid_key_pairs": [...],   # (vendor_id, key_sha)
          "current_config_sha256": str,
          "now": str,
        }
    """
    now_dt = now if now is not None else datetime.now(timezone.utc)
    now_iso = now_dt.astimezone(timezone.utc).isoformat()
    config_sha = config.trusted_vendors_config_sha256
    valid_keys = current_valid_keys(config, now_dt)

    result: dict[str, Any] = {
        "completed": False,
        "fatal": None,
        "fatal_message": None,
        "rows": [],
        "records": [],
        "paths": [],
        "dq": [],
        "attempted_pairs": [],
        "scanned_referrer_digests": sorted(
            {ref.get("digest") for ref, _ in all_referrers if ref.get("digest")}
        ),
        "current_valid_key_pairs": [
            (k.vendor_id, k.public_key_sha256) for k in valid_keys
        ],
        "current_config_sha256": config_sha,
        "vendor_display_names": {
            k.vendor_id: k.display_name for k in valid_keys
        },
        "now": now_iso,
    }

    # Disabled-format candidates are audited but never verified.
    for cand in candidates:
        if cand.get("disabled"):
            result["dq"].append(_dq_disabled_format(cand, target_key))

    verifiable = [c for c in candidates
                  if not c.get("disabled") and c.get("predicate_type")]
    if not verifiable:
        # A completed, zero-verification scan still reconciles active rows.
        result["completed"] = True
        return result

    if len(verifiable) > MAX_VENDOR_CANDIDATES_PER_ARTIFACT:
        return _fatal(
            result, VENDOR_VERIFICATION_LIMIT_EXCEEDED,
            f"more than {MAX_VENDOR_CANDIDATES_PER_ARTIFACT} verifiable "
            "vendor candidate referrers for one artifact",
            target_key=target_key,
        )

    if not valid_keys:
        # No currently-valid keys: nothing to attempt; the completed scan
        # reconciles previously-verified rows to inactive (keys removed/expired).
        result["completed"] = True
        return result

    # Snapshot captured before cosign reads the Registry (design §6.3).
    snapshot_before = snapshot_key_from_referrers(all_referrers)

    by_predicate: dict[str, list[dict[str, Any]]] = {}
    for cand in verifiable:
        by_predicate.setdefault(cand["predicate_type"], []).append(cand)

    invocation_count = 0
    # Referrer digests that hit an unrecoverable correlation ambiguity
    # (one verified envelope matching multiple referrers) — never guessed.
    terminal_error_ids: set[str] = set()
    # referrer digest -> every currently-valid key that cryptographically
    # verified the candidate's signature (design §3.3 multi-key disambiguation).
    verifying_keys: dict[str, list[VendorKey]] = {}

    try:
        with VendorVerificationWorkdir() as workdir:
            try:
                # The predicate allowlist is extended with the candidate
                # predicate URIs (already bounded-parsed as full https:// URIs)
                # so an unknown Predicate can still be vendor-verified (design
                # §6.4) while the tool still rejects any non-allowlisted type.
                candidate_predicates = frozenset(
                    c["predicate_type"] for c in verifiable)
                tool = tool_factory(workdir.path, candidate_predicates)
            except VendorVerificationError as exc:
                return _fatal(
                    result, exc.reason_code,
                    "the pinned vendor cosign tool could not be constructed "
                    "for verification",
                    target_key=target_key,
                )
            # P1-1: key paths are indexed by the full VendorKey identity
            # (vendor_id + key_id + digest).  A key_id is only required to be
            # unique within a vendor, so two vendors may legally reuse the same
            # key_id; indexing by key_id alone could hand cosign another
            # vendor's public key and misattribute the outcome.
            key_paths: dict[VendorKey, str] = {}
            for key in valid_keys:
                name = f"key-{key.vendor_id}-{key.key_id}.pub"
                key_paths[key] = workdir.write_key(
                    name, key.public_key.encode("utf-8"))

            for predicate in sorted(by_predicate):
                pred_cands = by_predicate[predicate]
                hints = {c["hint"] for c in pred_cands if c.get("hint")}
                ordered = order_valid_keys_by_hint(valid_keys, hints)

                for key in ordered:
                    unresolved = [
                        c for c in pred_cands
                        if c["referrer_digest"] not in terminal_error_ids
                    ]
                    if not unresolved:
                        break
                    if invocation_count >= MAX_COSIGN_INVOCATIONS_PER_ARTIFACT:
                        return _fatal(
                            result, VENDOR_VERIFICATION_LIMIT_EXCEEDED,
                            f"cosign invocation cap "
                            f"({MAX_COSIGN_INVOCATIONS_PER_ARTIFACT}) reached "
                            "before all candidates were verified",
                            target_key=target_key,
                        )
                    invocation_count += 1
                    request = CosignVerificationRequest(
                        format_name=unresolved[0]["format"],
                        image_ref=image_ref,
                        key_path=key_paths[key],
                        predicate_type=predicate,
                    )
                    try:
                        inv = tool.verify(request)
                    except VendorVerificationError as exc:
                        return _fatal(
                            result, exc.reason_code,
                            "vendor cosign invocation was rejected before "
                            "verification could run",
                            target_key=target_key,
                        )

                    if inv.error_code is not None:
                        # Infra/execution error: no trust decision.  The scan
                        # is incomplete; the importer records the failed
                        # attempt (execution_error) without ever revoking a
                        # previously-verified row/path.
                        for cand in unresolved:
                            _record_pair(
                                result, config_sha, now_iso, artifact_id,
                                cand, key, "execution_error", inv.error_code,
                                _details(predicate=predicate,
                                         exit_code=inv.returncode),
                            )
                        return _fatal(
                            result, inv.error_code,
                            "vendor cosign could not execute (bounded) "
                            "verification",
                            target_key=target_key,
                        )

                    if inv.returncode != 0:
                        # No attestation of this predicate verified with this
                        # key — rejected for every unresolved candidate.
                        for cand in unresolved:
                            _record_pair(
                                result, config_sha, now_iso, artifact_id,
                                cand, key, "rejected", VENDOR_SIGNATURE_INVALID,
                                _details(predicate=predicate,
                                         exit_code=inv.returncode),
                            )
                        continue

                    # Exit 0: correlate verified envelopes to candidates.
                    envelopes = parse_verified_envelopes(inv.stdout)
                    if not envelopes:
                        # Exit 0 with unparseable stdout is an output-schema
                        # failure — fail closed, never guess.
                        return _fatal(
                            result, VENDOR_COSIGN_OUTPUT_INVALID,
                            "cosign exited 0 but produced no parseable "
                            "verified envelope",
                            target_key=target_key,
                        )
                    verified_refs: set[str] = set()
                    for env in envelopes:
                        p_sha, s_sha = envelope_identity_from_env_dict(env)
                        if not p_sha or not s_sha:
                            continue
                        matches = [
                            c for c in pred_cands
                            if c["payload_sha256"] == p_sha
                            and c["signature_sha256"] == s_sha
                        ]
                        if len(matches) == 0:
                            continue
                        if len(matches) > 1:
                            # One envelope matching multiple referrers cannot
                            # be uniquely attributed: fail closed.
                            for cand in matches:
                                _record_pair(
                                    result, config_sha, now_iso, artifact_id,
                                    cand, key, "execution_error",
                                    VENDOR_REFERRER_CORRELATION_AMBIGUOUS,
                                    _details(predicate=predicate,
                                             correlation="ambiguous"),
                                )
                                terminal_error_ids.add(cand["referrer_digest"])
                            continue
                        cand = matches[0]
                        if cand["referrer_digest"] in terminal_error_ids:
                            continue
                        verifying_keys.setdefault(
                            cand["referrer_digest"], []).append(key)
                        verified_refs.add(cand["referrer_digest"])

                    # Candidates not verified by this key were not signed by it
                    # (rejected for THIS key; the disambiguation loop keeps
                    # trying the remaining keys for this candidate).
                    for cand in unresolved:
                        if (cand["referrer_digest"] not in terminal_error_ids
                                and cand["referrer_digest"] not in verified_refs):
                            _record_pair(
                                result, config_sha, now_iso, artifact_id,
                                cand, key, "rejected", VENDOR_KEY_MISMATCH,
                                _details(predicate=predicate,
                                         correlation="none"),
                            )
    except Exception:
        # No exception text or tool output may leak.
        return _fatal(
            result, VENDOR_COSIGN_EXECUTION_ERROR,
            "vendor verification aborted by an unexpected internal error",
            target_key=target_key,
        )

    # Design §6.3 snapshot-change guard: cosign read the Registry; re-request
    # the referrer set and compare.  Any change discards ALL vendor trust
    # projections for this round.
    # ``digest_hex_of(image_ref)`` returns the ``sha256:<64hex>`` form; the
    # OCI referrers client expects the bare 64-hex (it prepends ``sha256:``
    # itself), so strip the prefix here or the re-request would hit
    # ``/v2/<repo>/referrers/sha256:sha256:<hex>`` -> 404 -> empty snapshot ->
    # a spurious ``vendor_referrer_snapshot_changed`` discard.
    digest_hex = digest_hex_of(image_ref).removeprefix("sha256:")
    if not digest_hex or _snapshot_changed(snapshot_recheck, snapshot_before):
        return _fatal(
            result, VENDOR_REFERRER_SNAPSHOT_CHANGED,
            "the OCI referrer snapshot changed while cosign was verifying",
            discard=True,
            target_key=target_key,
        )

    # Deterministic per-candidate resolution (design §3.3): a candidate
    # verified by exactly one key is that vendor's; verified by zero keys is an
    # unknown signer; verified by two or more DIFFERENT public keys is a
    # ``vendor_signature_ambiguous`` execution_error with all verified/path
    # outcomes discarded.
    for cand in verifiable:
        ref_digest = cand["referrer_digest"]
        if ref_digest in terminal_error_ids:
            continue
        keys_for_cand = verifying_keys.get(ref_digest, [])
        if len(keys_for_cand) == 0:
            # Per-key rejected rows are already recorded; surface one
            # candidate-level unknown-signer state (never a fabricated vendor
            # ID, never a per-key alarm storm).
            result["dq"].append(_dq_unknown_signer(cand, target_key))
            continue
        if len(keys_for_cand) == 1:
            _record_pair(
                result, config_sha, now_iso, artifact_id,
                cand, keys_for_cand[0], "verified", None,
                _details(predicate=cand["predicate_type"],
                         correlation="unique"),
            )
            continue
        for key in sorted(keys_for_cand,
                          key=lambda k: (k.vendor_id, k.key_id)):
            _record_pair(
                result, config_sha, now_iso, artifact_id,
                cand, key, "execution_error", VENDOR_SIGNATURE_AMBIGUOUS,
                _details(predicate=cand["predicate_type"],
                         correlation="multi-key"),
            )
        result["dq"].append(_dq_signature_ambiguous(cand, target_key))

    result["completed"] = True
    return result


def digest_hex_of(image_ref: str) -> str:
    """Extract the ``sha256:<64hex>`` artifact digest from an image reference."""
    if "@sha256:" not in image_ref:
        return ""
    return image_ref.rsplit("@", 1)[-1]


def _snapshot_changed(
    snapshot_recheck: Callable[[], list[tuple[dict[str, Any], str]] | None],
    before: str,
) -> bool:
    """Re-request the referrer snapshot; True on change OR re-request failure.

    ``snapshot_recheck`` returns the current referrer dicts
    (``(descriptor_dict, method)``) derived from canonical adapter descriptors,
    or ``None`` when the re-request failed — both a changed snapshot and a
    failed re-request discard vendor trust.
    """
    if snapshot_recheck is None:
        return True
    try:
        refs = snapshot_recheck()
    except Exception:
        return True
    if refs is None:
        return True
    return snapshot_key_from_referrers(refs) != before


def _record_pair(
    result: dict[str, Any],
    config_sha: str,
    now_iso: str,
    artifact_id: str,
    cand: dict[str, Any],
    key: VendorKey,
    status: str,
    reason_code: str | None,
    details_json: str,
) -> None:
    """Append one (referrer × key) vendor row + its verification record."""
    ref_digest = cand["referrer_digest"]
    pair = (ref_digest, key.public_key_sha256, config_sha)
    if pair in result["attempted_pairs"]:
        return
    result["attempted_pairs"].append(pair)

    ver_id = stable_id(
        "ver",
        f"{artifact_id}|{ref_digest}|{key.vendor_id}|"
        f"{key.public_key_sha256}|{config_sha}",
    )
    vsv_id = stable_id(
        "vsv",
        f"{artifact_id}{ref_digest}{key.public_key_sha256}{config_sha}",
    )

    result["records"].append({
        "id": ver_id,
        "artifact_id": artifact_id,
        "evidence_id": _evidence_id_for(cand),
        "verifier_id": VENDOR_VERIFIER_ID,
        "verifier_url_origin": VENDOR_VERIFIER_URL_ORIGIN,
        "trust_policy_digest": "",
        "verification_kind": "vendor-signature",
        "subject_referrer_digest": ref_digest,
        "vendor_id": key.vendor_id,
        "public_key_sha256": key.public_key_sha256,
        "trust_anchor_digest": config_sha,
        "status": status,
        "verified_at": now_iso,
        "error_code": reason_code,
        "error_message": None,
        "details_json": details_json,
    })

    vsv_row = {
        "id": vsv_id,
        "verification_record_id": ver_id,
        "artifact_id": artifact_id,
        "referrer_record_id": _referrer_record_id(artifact_id, cand),
        "referrer_digest": ref_digest,
        "signature_kind": cand["kind"],
        "envelope_or_payload_sha256": cand.get("payload_sha256", ""),
        "vendor_id": key.vendor_id,
        "vendor_key_id": key.key_id,
        "public_key_sha256": key.public_key_sha256,
        "vendor_config_sha256": config_sha,
        "status": status,
        "reason_code": reason_code,
        "active": 1,
        "first_verified_at": now_iso if status == "verified" else None,
        "last_attempted_at": now_iso,
        "last_seen_at": now_iso,
        "details_json": details_json,
    }
    result["rows"].append(vsv_row)

    if status == "verified":
        result["paths"].append({
            "id": stable_id("aop", f"{artifact_id}|vendor-signed|{vsv_id}"),
            "artifact_id": artifact_id,
            "path_type": "vendor-signed",
            "status": "verified",
            "source_record_id": vsv_id,
            "reference_json": json.dumps({
                "vendor_id": key.vendor_id,
                "vendor_key_id": key.key_id,
                "public_key_sha256": key.public_key_sha256,
                "signature_kind": cand["kind"],
                "referrer_digest": ref_digest,
                "verification_record_id": ver_id,
            }, sort_keys=True),
            "active": 1,
            "first_verified_at": now_iso,
            "last_verified_at": now_iso,
            "last_seen_at": now_iso,
        })


def _referrer_record_id(artifact_id: str, cand: dict[str, Any]) -> str:
    return stable_id(
        "ociref", f"{artifact_id}:{cand['method']}:{cand['referrer_digest']}")


def _evidence_id_for(cand: dict[str, Any]) -> str | None:
    """Evidence ID for a known-predicate DSSE candidate (design §8.3).

    Unknown predicates produce no standard evidence row, so ``None`` is
    returned (their vendor signature verification is still recorded but never
    masquerades as standard Evidence).
    """
    statement_sha = cand.get("statement_sha256") or ""
    known = cand.get("known_predicate")
    if not statement_sha or not known:
        return None
    return stable_id("ev", statement_sha)


def _details(predicate: str | None = None,
             exit_code: int | None = None,
             correlation: str | None = None) -> str:
    """Sanitized, bounded details JSON.  Never includes PEM, raw stdout/stderr,
    credentials, referrer payloads or Registry responses."""
    payload: dict[str, Any] = {}
    if predicate:
        payload["predicate_type"] = predicate
    if exit_code is not None:
        payload["cosign_exit_code"] = exit_code
    if correlation:
        payload["correlation"] = correlation
    return json.dumps(payload, sort_keys=True)


def _dq_disabled_format(cand: dict[str, Any], target_key: str) -> dict[str, Any]:
    return {
        "collector": "oci_evidence",
        "target_key": target_key,
        "resource_kind": "vendor_referrer",
        "external_ref": cand["referrer_digest"][:19],
        "issue_code": VENDOR_REFERRER_FORMAT_DISABLED,
        "message": (
            f"referrer format {cand['format']} is disabled for vendor "
            "verification (capability gate)"
        ),
    }


def _dq_unknown_signer(cand: dict[str, Any], target_key: str) -> dict[str, Any]:
    """Candidate-level unknown-signer aggregation (design §7).

    No currently-valid key verified the signature.  One stable issue per
    candidate (never a per-key alarm storm, never a fabricated vendor ID);
    the per-key rejected rows remain the detailed audit.
    """
    return {
        "collector": "oci_evidence",
        "target_key": target_key,
        "resource_kind": "vendor_referrer",
        "external_ref": cand["referrer_digest"][:19],
        "issue_code": VENDOR_UNKNOWN_SIGNER,
        "message": (
            "signature present but no configured vendor key verified it"
        ),
    }


def _dq_signature_ambiguous(cand: dict[str, Any], target_key: str) -> dict[str, Any]:
    """Candidate-level multi-key ambiguity (design §3.3)."""
    return {
        "collector": "oci_evidence",
        "target_key": target_key,
        "resource_kind": "vendor_referrer",
        "external_ref": cand["referrer_digest"][:19],
        "issue_code": VENDOR_SIGNATURE_AMBIGUOUS,
        "message": (
            "the signature was verified by more than one configured public key; "
            "no vendor identity was chosen"
        ),
    }


def _fatal(
    result: dict[str, Any],
    code: str,
    message: str,
    *,
    discard: bool = False,
    target_key: str = "",
) -> dict[str, Any]:
    """Mark the scan failed; optionally discard accumulated trust rows."""
    if discard:
        result["rows"] = []
        result["records"] = []
        result["paths"] = []
        result["attempted_pairs"] = []
    result["fatal"] = code
    result["fatal_message"] = message
    result["completed"] = False
    result["dq"].append({
        "collector": "oci_evidence",
        "target_key": target_key,
        "resource_kind": "vendor_scan",
        "external_ref": None,
        "issue_code": code,
        "message": message[:1024],
    })
    return result
