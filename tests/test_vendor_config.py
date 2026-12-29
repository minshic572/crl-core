"""
Tests for the standalone ``trusted_vendors`` contract.

Locks: single-key / keys[] normalization, PEM + DER boundary enforcement,
exact declared digest, global digest uniqueness, validity windows, config
hash stability, unknown-key/secret rejection and the fail-closed structural
counterexamples.
"""

import unittest

from crl.config import ConfigError
from crl.vendor_config import (
    trusted_vendors_config_sha256,
    validate_trusted_vendors,
)

from tests.test_spki import (  # noqa: E402  (fixtures only)
    EC_P256_PUB,
    EC_P256_DER_DIGEST,
    ED25519_PUB,
    ED25519_DER_DIGEST,
    RSA2048_PUB,
    RSA2048_DER_DIGEST,
    CERT_PEM,
    PRIVATE_EC_PEM,
)


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    out = bytearray()
    while length:
        out.insert(0, length & 0xFF)
        length >>= 8
    return bytes([0x80 | len(out)]) + bytes(out)


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def _oid_bytes(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        group = bytearray([value & 0x7F])
        value >>= 7
        while value:
            group.insert(0, (value & 0x7F) | 0x80)
            value >>= 7
        out.extend(group)
    return bytes(out)


def _synthetic_spki(seed: int) -> tuple[str, str]:
    """Return (PEM, sha256:<64hex>) of a structurally valid EC SPKI."""
    import base64
    import hashlib

    alg = _tlv(0x30, _tlv(0x06, _oid_bytes("1.2.840.10045.2.1"))
               + _tlv(0x06, _oid_bytes("1.2.840.10045.3.1.7")))
    point = bytes([0x00]) + bytes([seed % 251, (seed * 7) % 251, (seed * 13) % 251])
    spki = _tlv(0x30, alg + _tlv(0x03, point))
    pem_lines = ["-----BEGIN PUBLIC KEY-----"]
    b64 = base64.b64encode(spki).decode("ascii")
    pem_lines.extend(b64[i:i + 64] for i in range(0, len(b64), 64))
    pem_lines.append("-----END PUBLIC KEY-----")
    pem = "\n".join(pem_lines) + "\n"
    return pem, "sha256:" + hashlib.sha256(spki).hexdigest()


class TrustedVendorConfigTests(unittest.TestCase):
    def _vendor(self, **overrides) -> dict:
        vendor = {
            "id": "acme-vendor-v1",
            "display_name": "Acme Trusted Vendor",
            "public_key": EC_P256_PUB,
            "public_key_sha256": EC_P256_DER_DIGEST,
        }
        vendor.update(overrides)
        return vendor

    def _raises(self, raw, fragment: str) -> ConfigError:
        with self.assertRaises(ConfigError) as ctx:
            validate_trusted_vendors(raw)
        self.assertIn(fragment, str(ctx.exception))
        return ctx.exception

    def test_single_key_normalizes_to_default_key(self):
        vendors = validate_trusted_vendors([self._vendor()])
        self.assertEqual(len(vendors), 1)
        v = vendors[0]
        self.assertEqual(v["id"], "acme-vendor-v1")
        self.assertEqual(v["display_name"], "Acme Trusted Vendor")
        self.assertEqual(len(v["keys"]), 1)
        self.assertEqual(v["keys"][0]["key_id"], "default")
        self.assertEqual(v["keys"][0]["public_key_sha256"], EC_P256_DER_DIGEST)
        self.assertIsNone(v["keys"][0]["not_before"])
        self.assertIsNone(v["keys"][0]["not_after"])
        self.assertEqual(v["keys"][0]["algorithm"], "1.2.840.10045.2.1")

    def test_keys_array_shape(self):
        vendors = validate_trusted_vendors([{
            "id": "acme-vendor-v1",
            "display_name": "Acme Trusted Vendor",
            "keys": [
                {"key_id": "acme-2026-a", "public_key": EC_P256_PUB,
                 "public_key_sha256": EC_P256_DER_DIGEST},
                {"key_id": "acme-2027-a", "public_key": RSA2048_PUB,
                 "public_key_sha256": RSA2048_DER_DIGEST,
                 "not_before": "2027-01-01T00:00:00Z",
                 "not_after": None},
            ],
        }])
        keys = vendors[0]["keys"]
        self.assertEqual([k["key_id"] for k in keys],
                         ["acme-2026-a", "acme-2027-a"])
        self.assertEqual(keys[1]["not_before"], "2027-01-01T00:00:00Z")
        self.assertIsNone(keys[1]["not_after"])

    def test_single_and_keys_mixed_rejected(self):
        self._raises(
            [self._vendor(keys=[{"key_id": "k", "public_key": EC_P256_PUB,
                                 "public_key_sha256": EC_P256_DER_DIGEST}])],
            "must not be mixed")

    def test_missing_key_material_rejected(self):
        self._raises([{"id": "v", "display_name": "V"}], "requires 'keys'")

    def test_non_list_rejected(self):
        self._raises("not-a-list", "must be a list")
        self._raises({"trusted_vendors": []}, "must be a list")

    def test_vendor_id_grammar(self):
        self._raises([self._vendor(id="bad id")], "1-64 characters")
        self._raises([self._vendor(id="x" * 65)], "1-64 characters")

    def test_display_name_limits(self):
        self._raises([self._vendor(display_name="x" * 81)],
                     "must not exceed 80")
        self._raises([self._vendor(display_name="  ")], "must not be empty")

    def test_duplicate_vendor_id_rejected(self):
        self._raises([self._vendor(), self._vendor()], "is duplicated")

    def test_digest_mismatch_rejected(self):
        v = self._vendor()
        v["public_key_sha256"] = "sha256:" + "a" * 64
        self._raises([v], "does not match the DER digest")

    def test_digest_shape_rejected(self):
        for bad in ("a" * 64, "SHA256:" + "a" * 64, "sha256:" + "A" * 64):
            v = self._vendor()
            v["public_key_sha256"] = bad
            self._raises([v], "sha256:<64hex>")
        self._raises([self._vendor(public_key_sha256=123)], "must be a string")

    def test_private_key_and_cert_rejected(self):
        for pem in (PRIVATE_EC_PEM, CERT_PEM):
            self._raises([self._vendor(public_key=pem)], "public_key")

    def test_duplicate_digest_across_vendors_rejected(self):
        self._raises([
            self._vendor(id="v1"),
            {
                "id": "v2",
                "display_name": "V2",
                "keys": [
                    {"key_id": "k", "public_key": EC_P256_PUB,
                     "public_key_sha256": EC_P256_DER_DIGEST},
                ],
            },
        ], "already used by another vendor")

    def test_duplicate_key_id_within_vendor_rejected(self):
        self._raises([{
            "id": "v",
            "display_name": "V",
            "keys": [
                {"key_id": "k", "public_key": EC_P256_PUB,
                 "public_key_sha256": EC_P256_DER_DIGEST},
                {"key_id": "k", "public_key": RSA2048_PUB,
                 "public_key_sha256": RSA2048_DER_DIGEST},
            ],
        }], "is duplicated")

    def test_date_validation(self):
        self._raises(
            [self._vendor(not_before="2027-01-01T00:00:00Z",
                          not_after="2026-01-01T00:00:00Z")],
            "not_before must be earlier")

    def test_invalid_date_rejected(self):
        self._raises([self._vendor(not_before="not-a-date")],
                     "must be a UTC RFC3339")

    def test_non_utc_date_rejected(self):
        self._raises(
            [self._vendor(not_before="2027-01-01T00:00:00+05:00")],
            "must be a UTC RFC3339")

    def test_fractional_seconds_rejected(self):
        self._raises(
            [self._vendor(not_before="2027-01-01T00:00:00.123Z")],
            "second precision")

    def test_more_than_8_keys_rejected(self):
        keys = [{"key_id": f"k{i}", "public_key": EC_P256_PUB,
                 "public_key_sha256": EC_P256_DER_DIGEST} for i in range(9)]
        self._raises(
            [{"id": "v", "display_name": "V", "keys": keys}],
            "1-8 entries")

    def test_more_than_32_vendors_rejected(self):
        self._raises([self._vendor(id=f"v{i}") for i in range(33)],
                     "must not exceed 32")

    def test_global_128_key_limit_rejected(self):
        vendors = []
        for i in range(17):
            keys = []
            for j in range(8):
                pem, digest = _synthetic_spki(i * 8 + j)
                keys.append({"key_id": f"k{j}", "public_key": pem,
                             "public_key_sha256": digest})
            vendors.append({"id": f"v{i}", "display_name": f"V{i}",
                            "keys": keys})
        self._raises(vendors, "must not exceed 128")

    def test_128_keys_exactly_accepted(self):
        vendors = []
        for i in range(16):
            keys = []
            for j in range(8):
                pem, digest = _synthetic_spki(1000 + i * 8 + j)
                keys.append({"key_id": f"k{j}", "public_key": pem,
                             "public_key_sha256": digest})
            vendors.append({"id": f"v{i}", "display_name": f"V{i}",
                            "keys": keys})
        parsed = validate_trusted_vendors(vendors)
        total = sum(len(v["keys"]) for v in parsed)
        self.assertEqual(total, 128)

    def test_unknown_key_rejected(self):
        self._raises([self._vendor(bogus=1)], "unknown field")
        self._raises([{
            "id": "v", "display_name": "V",
            "keys": [{"key_id": "k", "public_key": EC_P256_PUB,
                      "public_key_sha256": EC_P256_DER_DIGEST,
                      "secret": "x"}]}],
            "unknown field")

    def test_ed25519_enabled_after_probe(self):
        vendors = validate_trusted_vendors([{
            "id": "v", "display_name": "V",
            "public_key": ED25519_PUB,
            "public_key_sha256": ED25519_DER_DIGEST}])
        self.assertEqual(vendors[0]["keys"][0]["algorithm"], "1.3.101.112")

    def test_unsupported_algorithm_still_rejected(self):
        from crl.spki import SpkiBoundaryError, extract_public_key_der, spki_algorithm_oid
        der = extract_public_key_der(ED25519_PUB)
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(der, allowed_oids=frozenset({"1.2.840.10045.2.1",
                                                            "1.2.840.113549.1.1.1"}))

    def test_empty_or_missing_vendors_defaults_empty(self):
        self.assertEqual(validate_trusted_vendors(None), [])
        self.assertEqual(validate_trusted_vendors([]), [])

    def test_config_hash_stable_and_clean(self):
        vendors1 = validate_trusted_vendors([
            self._vendor(),
            {"id": "rsa-v", "display_name": "RSA Vendor",
             "public_key": RSA2048_PUB,
             "public_key_sha256": RSA2048_DER_DIGEST},
        ])
        hash1 = trusted_vendors_config_sha256(vendors1)
        vendors2 = validate_trusted_vendors([
            self._vendor(),
            {"id": "rsa-v", "display_name": "RSA Vendor",
             "public_key": RSA2048_PUB,
             "public_key_sha256": RSA2048_DER_DIGEST},
        ])
        self.assertEqual(hash1, trusted_vendors_config_sha256(vendors2))
        vendors3 = validate_trusted_vendors([
            self._vendor(display_name="Completely Different"),
            {"id": "rsa-v", "display_name": "Renamed",
             "public_key": RSA2048_PUB,
             "public_key_sha256": RSA2048_DER_DIGEST},
        ])
        self.assertEqual(hash1, trusted_vendors_config_sha256(vendors3))
        vendors4 = validate_trusted_vendors([
            self._vendor(display_name="Another"),
        ])
        self.assertNotEqual(hash1, trusted_vendors_config_sha256(vendors4))
        for forbidden in ("PUBLIC KEY", "Acme Trusted Vendor", "MFkw"):
            self.assertNotIn(forbidden, hash1)


if __name__ == "__main__":
    unittest.main()
