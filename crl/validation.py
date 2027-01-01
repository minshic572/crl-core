"""
Strict validation helpers for core identifiers.

Every validator returns the normalised value on success and raises
ValueError with a safe message on failure.  None of these messages
leak file paths or secrets.
"""

from __future__ import annotations

import re
import urllib.parse

from .evidence_types import (
    CYCLONEDX_PREDICATE,
    EVIDENCE_MANIFEST_PREDICATE,
    SLSA_PREDICATE,
    VULN_PREDICATE,
)

# ---------------------------------------------------------------------------
# Predicate Types (allowlist)
# ---------------------------------------------------------------------------

# These are *business* predicate types — the semantic payload carried inside
# an in-toto Statement.  The in-toto Statement envelope type
# (https://in-toto.io/Statement/v1) is validated separately by the evidence
# parser, not by validate_predicate_type.
VALID_PREDICATE_TYPES = frozenset(
    {
        CYCLONEDX_PREDICATE,
        SLSA_PREDICATE,
        VULN_PREDICATE,
        EVIDENCE_MANIFEST_PREDICATE,
        "https://spdx.dev/Document",
    }
)

# ---------------------------------------------------------------------------
# Git Commit SHA
# ---------------------------------------------------------------------------

_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def validate_commit_sha(value: str) -> str:
    """Validate a full Git commit SHA (40 lowercase hex characters)."""
    if not isinstance(value, str):
        raise ValueError("commit SHA must be a string")
    if not _COMMIT_RE.match(value):
        raise ValueError("commit SHA must be 40 lowercase hex characters")
    return value


# ---------------------------------------------------------------------------
# OCI sha256 Digest
# ---------------------------------------------------------------------------

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_sha256_digest_hex(value: str) -> str:
    """Validate a sha256 digest hex string (64 lowercase hex characters).

    Accepts the hex portion only, without the ``sha256:`` prefix.
    """
    if not isinstance(value, str):
        raise ValueError("digest must be a string")
    if not _DIGEST_RE.match(value):
        raise ValueError("sha256 digest must be 64 lowercase hex characters")
    return value


def validate_sha256_digest(value: str) -> str:
    """Validate a sha256 digest with ``sha256:`` prefix."""
    if not isinstance(value, str):
        raise ValueError("digest must be a string")
    if not value.startswith("sha256:"):
        raise ValueError("digest must start with 'sha256:'")
    hex_part = value[7:]
    validate_sha256_digest_hex(hex_part)
    return value


# ---------------------------------------------------------------------------
# URI validation (restricted to http/https with configured hosts)
# ---------------------------------------------------------------------------

def validate_http_uri(value: str) -> str:
    """Validate that *value* is an http/https URI with a non-empty host."""
    if not isinstance(value, str):
        raise ValueError("URI must be a string")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URI scheme must be http or https")
    if not parsed.hostname:
        raise ValueError("URI must include a hostname")
    return value


# ---------------------------------------------------------------------------
# Predicate Type
# ---------------------------------------------------------------------------

def validate_predicate_type(value: str) -> str:
    """Validate that *value* is a known predicate type URI."""
    if not isinstance(value, str):
        raise ValueError("predicate type must be a string")
    if value not in VALID_PREDICATE_TYPES:
        raise ValueError(f"unknown predicate type: {value}")
    return value


# ---------------------------------------------------------------------------
# Operation type
# ---------------------------------------------------------------------------

RETIRED_OPERATION_TYPES = frozenset({"verify-artifact", "sign-evidence", "scan-source", "trusted-build"})


def retired_operation_message(operation_type: str) -> str:
    if operation_type in ("verify-artifact", "sign-evidence"):
        return "operation type is retired; use verify-evidence"
    return "operation type is retired"


ERR_OPERATION_TYPE_RETIRED = "operation_type_retired"

_VALID_OPERATION_TYPES = frozenset(
    {
        "sync-harbor",
        "scan-image",
        "generate-image-sbom",
        "verify-upstream",
        # Phase D — CRL Observation Evidence generation.
        "generate-artifact-sbom",
        "scan-artifact-vulnerabilities",
        "analyze-artifact-application",
        # Phase E — CRL Observation Attestation.
        "attest-crl-observation",
        # Per-evidence verification.
        "verify-evidence",
    }
)


def validate_operation_type(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("operation type must be a string")
    if value in RETIRED_OPERATION_TYPES:
        raise ValueError(f"{ERR_OPERATION_TYPE_RETIRED}: {value}")
    if value not in _VALID_OPERATION_TYPES:
        raise ValueError(f"unknown operation type: {value}")
    return value


# ---------------------------------------------------------------------------
# Target kind
# ---------------------------------------------------------------------------

_VALID_TARGET_KINDS = frozenset({"ociArtifact", "evidence"})


def validate_target_kind(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("target kind must be a string")
    if value not in _VALID_TARGET_KINDS:
        raise ValueError(f"unknown target kind: {value}")
    return value


# ---------------------------------------------------------------------------
# Generic string length / safety
# ---------------------------------------------------------------------------

def validate_non_empty_identifier(value: str, max_len: int = 256) -> str:
    """Ensure *value* is a non-empty string within a reasonable length."""
    if not isinstance(value, str):
        raise ValueError("identifier must be a string")
    stripped = value.strip()
    if not stripped:
        raise ValueError("identifier must not be empty")
    if len(stripped) > max_len:
        raise ValueError(f"identifier exceeds maximum length of {max_len}")
    # Reject control characters
    for ch in stripped:
        if ord(ch) < 0x20 and ch not in ("\n", "\r", "\t"):
            raise ValueError("identifier contains control characters")
    return stripped
