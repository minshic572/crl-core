"""
PEM extraction + minimal DER/SPKI boundary parser for trusted-vendor keys.

Per ``docs/design/trusted-vendor-offline-signature-verification.md`` §4.4 the
control plane only performs a *strictly bounded* DER boundary parse at config
load time:

- input / nesting length limits;
- DER definite-length and full consumption (no trailing bytes);
- the top-level ``AlgorithmIdentifier`` OID belongs to a fixed allowlist.

It deliberately does NOT interpret curve parameters, RSA moduli or any other
complete SPKI semantics.  Full PEM/SPKI usability and cryptographic algorithm
parsing is left to the fixed Cosign 3.1.2 CLI (``cosign verify --key``); a
successful load here never claims the key is fully parseable.

The allowlist is passed in by the caller (``crl.config``) so the phase-1
Cosign compatibility probe can gate each algorithm: at minimum ECDSA P-256 and
RSA PKCS#1 2048-4096 are enabled; Ed25519 is only added once the fixed Cosign
3.1.2 probe passes.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

# Every key PEM is capped at 16 KiB (design §4.4).
_MAX_KEY_PEM_BYTES = 16 * 1024
# DER input limit — a PEM of 16 KiB decodes to less; keep the DER bound strict.
_MAX_SPKI_DER_BYTES = 16 * 1024
# AlgorithmIdentifier nesting bound — a real SPKI is exactly two levels deep.
_MAX_DER_DEPTH = 8

# Standard SubjectPublicKeyInfo algorithm OIDs.
OID_ECDSA = "1.2.840.10045.2.1"           # id-ecPublicKey
OID_RSA = "1.2.840.113549.1.1.1"          # rsaEncryption (PKCS#1)
OID_ED25519 = "1.3.101.112"               # Ed25519 (probe-gated)

# Initial allowlist: ECDSA P-256 + RSA PKCS#1.  Ed25519 (OID_ED25519) is added
# by ``crl.config`` once the fixed Cosign 3.1.2 compatibility probe passes
# (see control-plane/cosign_probe/ and crl/config.py).  The design §4.4
# forbids advertising support before the probe proves Cosign can load and
# verify the algorithm.
DEFAULT_ALGORITHM_OIDS = frozenset({OID_ECDSA, OID_RSA})

_PEM_BEGIN_RE = re.compile(r"^-----BEGIN PUBLIC KEY-----$")
_PEM_END_RE = re.compile(r"^-----END PUBLIC KEY-----$")


class SpkiBoundaryError(ValueError):
    """A PEM/DER key boundary check failed (sanitized message, no raw input)."""


# ---------------------------------------------------------------------------
# PEM extraction
# ---------------------------------------------------------------------------

def extract_public_key_der(pem_text: Any) -> bytes:
    """Extract exactly one ``BEGIN PUBLIC KEY`` SubjectPublicKeyInfo block.

    Returns the Base64-decoded DER bytes.  Raises :class:`SpkiBoundaryError`
    for private keys, certificates, multiple blocks, extra non-whitespace text
    outside the block, invalid Base64, empty content or oversized input.  The
    PEM size cap (16 KiB) is enforced here so the DER bound below can never be
    exceeded by an in-memory block.
    """
    if not isinstance(pem_text, str):
        raise SpkiBoundaryError("public key must be a PEM string")
    if len(pem_text.encode("utf-8")) > _MAX_KEY_PEM_BYTES:
        raise SpkiBoundaryError("public key PEM exceeds 16 KiB")

    lines = pem_text.splitlines()
    begin_idx: int | None = None
    end_idx: int | None = None
    for i, line in enumerate(lines):
        stripped = line.strip()
        if _PEM_BEGIN_RE.fullmatch(stripped):
            if begin_idx is not None:
                raise SpkiBoundaryError(
                    "public key PEM contains multiple BEGIN blocks")
            begin_idx = i
        elif _PEM_END_RE.fullmatch(stripped):
            if end_idx is not None:
                raise SpkiBoundaryError(
                    "public key PEM contains multiple END blocks")
            end_idx = i

    if begin_idx is None or end_idx is None:
        raise SpkiBoundaryError(
            "public key PEM must contain exactly one PUBLIC KEY block")
    if end_idx < begin_idx:
        raise SpkiBoundaryError("public key PEM has an invalid block order")

    outside = "".join(lines[:begin_idx]) + "".join(lines[end_idx + 1:])
    if outside.strip():
        raise SpkiBoundaryError(
            "public key PEM must not contain text outside the PUBLIC KEY block")

    body = "".join(line.strip() for line in lines[begin_idx + 1:end_idx])
    if not body:
        raise SpkiBoundaryError("public key PEM contains an empty block")
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SpkiBoundaryError("public key PEM contains invalid Base64") from exc
    if not der:
        raise SpkiBoundaryError("public key PEM decodes to empty DER")
    return der


# ---------------------------------------------------------------------------
# Minimal DER boundary reader
# ---------------------------------------------------------------------------

class _DerReader:
    """Tiny, strictly bounded DER TLV cursor (no generic ASN.1 semantics)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def _read_byte(self) -> int:
        if self.pos >= len(self.data):
            raise SpkiBoundaryError("truncated DER")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_identifier(self) -> tuple[int, int]:
        identifier = self._read_byte()
        tag_class = identifier >> 6
        tag_number = identifier & 0x1F
        if tag_number == 0x1F:
            raise SpkiBoundaryError("DER long-form tags not supported")
        return tag_class, tag_number

    def read_length(self) -> int:
        first = self._read_byte()
        if first & 0x80:
            num = first & 0x7F
            if num == 0:
                raise SpkiBoundaryError("DER indefinite length not supported")
            if num > 4:
                raise SpkiBoundaryError("DER length exceeds 32-bit bound")
            length = 0
            for _ in range(num):
                length = (length << 8) | self._read_byte()
        else:
            length = first
        return length


def _decode_oid(raw: bytes) -> str:
    """Decode an OBJECT IDENTIFIER to dotted notation (bounded, strict)."""
    if not raw:
        raise SpkiBoundaryError("empty algorithm OID")
    first = raw[0]
    if first // 40 > 2:
        # Two-arc prefix {2, x} is allowed; anything beyond that is malformed
        # for the small set of OIDs we accept — reject rather than guess.
        raise SpkiBoundaryError("algorithm OID has an unsupported leading arc")
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for b in raw[1:]:
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(value))
            value = 0
    if value != 0:
        raise SpkiBoundaryError("algorithm OID has a dangling continuation byte")
    return ".".join(parts)


def _read_algorithm_identifier(
    reader: _DerReader,
    outer_end: int,
    depth: int,
    max_depth: int,
) -> str:
    """Parse the AlgorithmIdentifier SEQUENCE and return its OID.

    Parameters are skipped by their SEQUENCE length (never interpreted) but
    the whole identifier is required to fit inside *outer_end* so the caller's
    full-consumption guarantee holds.
    """
    if depth > max_depth:
        raise SpkiBoundaryError("DER nesting exceeds the depth limit")
    tag_class, tag = reader.read_identifier()
    if (tag_class, tag) != (0, 0x10):  # universal SEQUENCE
        raise SpkiBoundaryError(
            "SubjectPublicKeyInfo algorithm must be a SEQUENCE")
    length = reader.read_length()
    alg_end = reader.pos + length
    if alg_end > outer_end:
        raise SpkiBoundaryError("truncated AlgorithmIdentifier")

    tag_class, tag = reader.read_identifier()
    if (tag_class, tag) != (0, 0x06):  # universal OBJECT IDENTIFIER
        raise SpkiBoundaryError("AlgorithmIdentifier is missing its OID")
    oid_length = reader.read_length()
    oid_end = reader.pos + oid_length
    if oid_end > alg_end:
        raise SpkiBoundaryError("truncated algorithm OID")
    oid = _decode_oid(reader.data[reader.pos:oid_end])
    # Skip any optional parameters (curve OID, NULL, ...) without interpreting
    # them — bounded by alg_end.
    reader.pos = alg_end
    if reader.pos > outer_end:
        raise SpkiBoundaryError("AlgorithmIdentifier exceeds its SEQUENCE")
    return oid


def spki_algorithm_oid(
    der_bytes: Any,
    *,
    allowed_oids: frozenset[str],
    max_bytes: int = _MAX_SPKI_DER_BYTES,
    max_depth: int = _MAX_DER_DEPTH,
) -> str:
    """Boundary-parse a SubjectPublicKeyInfo and return its algorithm OID.

    Enforces input length, definite lengths, full consumption at every level
    and a top-level ``AlgorithmIdentifier`` OID inside *allowed_oids*.  This
    is NOT a full SPKI / key-semantics parser — curve, modulus and other
    parameters are deliberately not interpreted (the fixed Cosign CLI owns
    that responsibility).
    """
    if not isinstance(der_bytes, bytes):
        raise SpkiBoundaryError("SPKI must be bytes")
    if not der_bytes:
        raise SpkiBoundaryError("SPKI must not be empty")
    if len(der_bytes) > max_bytes:
        raise SpkiBoundaryError("SPKI exceeds the DER size limit")

    reader = _DerReader(der_bytes)
    tag_class, tag = reader.read_identifier()
    if (tag_class, tag) != (0, 0x10):  # universal SEQUENCE
        raise SpkiBoundaryError("SPKI must start with a SEQUENCE")
    length = reader.read_length()
    end = reader.pos + length
    if end > len(der_bytes):
        raise SpkiBoundaryError("SPKI content exceeds the input length")

    oid = _read_algorithm_identifier(reader, end, depth=1, max_depth=max_depth)

    tag_class, tag = reader.read_identifier()
    if (tag_class, tag) != (0, 0x03):  # universal BIT STRING
        raise SpkiBoundaryError("SPKI is missing the subjectPublicKey BIT STRING")
    bit_length = reader.read_length()
    bit_end = reader.pos + bit_length
    if bit_end > end:
        raise SpkiBoundaryError("SPKI subjectPublicKey exceeds its SEQUENCE")
    reader.pos = bit_end

    if reader.pos != end or reader.pos != len(der_bytes):
        raise SpkiBoundaryError("SPKI contains trailing bytes")
    if oid not in allowed_oids:
        raise SpkiBoundaryError(f"unsupported public-key algorithm {oid}")
    return oid


def public_key_sha256(der_bytes: bytes) -> str:
    """Return ``sha256:<64hex>`` over the DER SPKI bytes (design §4.3)."""
    import hashlib

    return "sha256:" + hashlib.sha256(der_bytes).hexdigest()
