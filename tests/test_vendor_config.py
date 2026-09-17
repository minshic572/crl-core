"""
Tests for the ``trusted_vendors`` config contract
(docs/design/trusted-vendor-offline-signature-verification.md §4) and the
top-level trusted-upstream two-mode normalization (Phase 1).

Locks: single-key / keys[] normalization, PEM + DER boundary enforcement,
exact declared digest, global digest uniqueness, validity windows, config
hash stability, unknown-key/secret rejection and the old-fixed / new
registry-level upgrade semantics (never an implicit widening).
"""

import json
import os
import tempfile
import unittest
from pathlib import Path

from crl.config import Config, ConfigError, load_config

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

HARBOR_ORIGIN = "http://harbor.example:5080"
TARGET_URI = "oci://harbor.example:5080/target-v3-cicd/target-v3-cicd"


# ---------------------------------------------------------------------------
# Synthetic SPKI fixtures for the key-count limit tests.
#
# The CRL boundary parser intentionally does NOT interpret key semantics (the
# fixed Cosign CLI owns that), so a structurally valid SPKI with the EC
# algorithm OID is a valid boundary-level fixture.  This lets the count-cap
# tests exercise 129 distinct keys without openssl or committing key material.
# ---------------------------------------------------------------------------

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


def _base_config(data_dir: str, **overrides) -> dict:
    cfg = {
        "data_dir": data_dir,
        "listen_host": "127.0.0.1",
        "listen_port": 8080,
        "gitea_base_url": "http://gitea.example:3000",
        "harbor_base_url": HARBOR_ORIGIN,
        "signer_url": "http://signer.example:8090",
        "verifier_url": "http://verifier.example:8091",
        "trivy_server_url": "http://trivy-server.example:4954",
        "sync_interval_seconds": 300,
        "request_timeout_seconds": 30,
        "max_body_bytes": 1048576,
        "max_object_bytes": 104857600,
        "operation_timeout_seconds": 3600,
        "sync": {
            "page_size": 50,
            "max_pages": 100,
            "max_response_bytes": 4194304,
            "max_attempts": 3,
            "retry_base_seconds": 1,
            "retry_max_seconds": 30,
            "applications": [
                {"slug": "target-v3-cicd", "display_name": "Target",
                 "gitea_repositories": [
                     {"owner": "admin", "repository": "target-v3-cicd"}],
                 "harbor_repositories": []},
            ],
        },
        "evidence": {
            "enabled": True,
            "max_referrers_pages": 20,
            "max_referrers_per_page": 100,
            "max_manifest_bytes": 1048576,
            "max_blob_bytes": 16777216,
            "max_total_blob_bytes_per_artifact": 67108864,
            "max_evidence_per_artifact": 50,
            "allow_cosign_legacy_fallback": True,
            "verifier_timeout_seconds": 30,
            "oci_repositories": [],
            "harbor_registry": {
                "registry_base_url": HARBOR_ORIGIN,
                "registry_origin": HARBOR_ORIGIN,
                "allow_http": True,
                "auth": {"type": "none"},
            },
        },
        "operations": {
            "enabled": True,
            "worker_id": "test-worker-1",
            "lease_seconds": 300,
            "heartbeat_interval_seconds": 30,
            "stale_running_after_seconds": 900,
            "max_attempts": 1,
            "max_events_per_operation": 200,
            "max_event_message_bytes": 2048,
            "max_result_json_bytes": 65536,
            "tool_timeout_seconds": 10,
            "tool_output_max_bytes": 16777216,
            "allow_tool_operations": False,
            "allowed_operation_types": ["verify-upstream"],
            "gitea_dispatch": {"enabled": False, "timeout_seconds": 30,
                               "repositories": []},
        },
    }
    cfg.update(overrides)
    return cfg


class _ConfigCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._data_dir = str(Path(self._tmp.name) / "data")

    def tearDown(self):
        self._tmp.cleanup()

    def _load(self, mutate):
        data = _base_config(self._data_dir)
        mutate(data)
        fd, path = tempfile.mkstemp(suffix=".json", text=True)
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        try:
            return load_config(path)
        finally:
            os.unlink(path)

    def _raises(self, mutate, fragment: str) -> ConfigError:
        with self.assertRaises(ConfigError) as ctx:
            self._load(mutate)
        self.assertIn(fragment, str(ctx.exception))
        return ctx.exception


class TrustedVendorConfigTests(_ConfigCase):
    def _vendor(self, **overrides) -> dict:
        vendor = {
            "id": "acme-vendor-v1",
            "display_name": "Acme Trusted Vendor",
            "public_key": EC_P256_PUB,
            "public_key_sha256": EC_P256_DER_DIGEST,
        }
        vendor.update(overrides)
        return vendor

    def test_single_key_normalizes_to_default_key(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor()]))
        self.assertEqual(len(cfg.trusted_vendors), 1)
        v = cfg.trusted_vendors[0]
        self.assertEqual(v["id"], "acme-vendor-v1")
        self.assertEqual(v["display_name"], "Acme Trusted Vendor")
        self.assertEqual(len(v["keys"]), 1)
        self.assertEqual(v["keys"][0]["key_id"], "default")
        self.assertEqual(v["keys"][0]["public_key_sha256"], EC_P256_DER_DIGEST)
        self.assertIsNone(v["keys"][0]["not_before"])
        self.assertIsNone(v["keys"][0]["not_after"])
        self.assertEqual(v["keys"][0]["algorithm"], "1.2.840.10045.2.1")

    def test_keys_array_shape(self):
        def mutate(d):
            d["trusted_vendors"] = [{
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
            }]
        cfg = self._load(mutate)
        keys = cfg.trusted_vendors[0]["keys"]
        self.assertEqual([k["key_id"] for k in keys],
                         ["acme-2026-a", "acme-2027-a"])
        self.assertEqual(keys[1]["not_before"], "2027-01-01T00:00:00Z")
        self.assertIsNone(keys[1]["not_after"])

    def test_single_and_keys_mixed_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors",
            [self._vendor(keys=[{"key_id": "k", "public_key": EC_P256_PUB,
                                 "public_key_sha256": EC_P256_DER_DIGEST}])]),
            "must not be mixed")

    def test_missing_key_material_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors",
            [{"id": "v", "display_name": "V"}]), "requires 'keys'")

    def test_vendor_id_grammar(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(id="bad id")]), "1-64 characters")
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(id="x" * 65)]), "1-64 characters")

    def test_display_name_limits(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(display_name="x" * 81)]),
            "must not exceed 80")
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(display_name="  ")]),
            "must not be empty")

    def test_duplicate_vendor_id_rejected(self):
        def mutate(d):
            d["trusted_vendors"] = [self._vendor(), self._vendor()]
        self._raises(mutate, "is duplicated")

    def test_digest_mismatch_rejected(self):
        def mutate(d):
            v = self._vendor()
            v["public_key_sha256"] = "sha256:" + "a" * 64
            d["trusted_vendors"] = [v]
        self._raises(mutate, "does not match the DER digest")

    def test_digest_shape_rejected(self):
        for bad in ("a" * 64, "SHA256:" + "a" * 64, "sha256:" + "A" * 64):
            def mutate(d, _bad=bad):
                v = self._vendor()
                v["public_key_sha256"] = _bad
                d["trusted_vendors"] = [v]
            self._raises(mutate, "sha256:<64hex>")
        # Non-string declared digest.
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors",
            [self._vendor(public_key_sha256=123)]),
            "must be a string")

    def test_private_key_and_cert_rejected(self):
        for pem in (PRIVATE_EC_PEM, CERT_PEM):
            def mutate(d, _pem=pem):
                d["trusted_vendors"] = [self._vendor(public_key=_pem)]
            self._raises(mutate, "public_key")

    def test_duplicate_digest_across_vendors_rejected(self):
        def mutate(d):
            d["trusted_vendors"] = [
                self._vendor(id="v1"),
                {
                    "id": "v2",
                    "display_name": "V2",
                    "keys": [
                        {"key_id": "k", "public_key": EC_P256_PUB,
                         "public_key_sha256": EC_P256_DER_DIGEST},
                    ],
                },
            ]
        self._raises(mutate, "already used by another vendor")

    def test_duplicate_key_id_within_vendor_rejected(self):
        def mutate(d):
            d["trusted_vendors"] = [{
                "id": "v",
                "display_name": "V",
                "keys": [
                    {"key_id": "k", "public_key": EC_P256_PUB,
                     "public_key_sha256": EC_P256_DER_DIGEST},
                    {"key_id": "k", "public_key": RSA2048_PUB,
                     "public_key_sha256": RSA2048_DER_DIGEST},
                ],
            }]
        self._raises(mutate, "is duplicated")

    def test_date_validation(self):
        def mutate(d, nb="2027-01-01T00:00:00Z", na="2026-01-01T00:00:00Z"):
            d["trusted_vendors"] = [self._vendor(not_before=nb, not_after=na)]
        self._raises(mutate, "not_before must be earlier")

    def test_invalid_date_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(not_before="not-a-date")]),
            "must be a UTC RFC3339")

    def test_non_utc_date_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(not_before="2027-01-01T00:00:00+05:00")]),
            "must be a UTC RFC3339")

    def test_fractional_seconds_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(not_before="2027-01-01T00:00:00.123Z")]),
            "second precision")

    def test_more_than_8_keys_rejected(self):
        def mutate(d):
            keys = [{"key_id": f"k{i}", "public_key": EC_P256_PUB,
                     "public_key_sha256": EC_P256_DER_DIGEST} for i in range(9)]
            d["trusted_vendors"] = [{
                "id": "v", "display_name": "V", "keys": keys}]
        self._raises(mutate, "1-8 entries")

    def test_more_than_32_vendors_rejected(self):
        def mutate(d):
            d["trusted_vendors"] = [
                self._vendor(id=f"v{i}") for i in range(33)]
        self._raises(mutate, "must not exceed 32")

    def test_global_128_key_limit_rejected(self):
        # The boundary parser accepts structurally-valid SPKI (it does not
        # interpret key semantics), so synthetic EC-SPKI fixtures let us prove
        # the global 128-key cap without depending on openssl at test time.
        def mutate(d):
            vendors = []
            for i in range(17):
                keys = []
                for j in range(8):
                    pem, digest = _synthetic_spki(i * 8 + j)
                    keys.append({"key_id": f"k{j}", "public_key": pem,
                                 "public_key_sha256": digest})
                vendors.append({"id": f"v{i}", "display_name": f"V{i}",
                                "keys": keys})
            d["trusted_vendors"] = vendors
        self._raises(mutate, "must not exceed 128")

    def test_128_keys_exactly_accepted(self):
        def mutate(d):
            vendors = []
            for i in range(16):
                keys = []
                for j in range(8):
                    pem, digest = _synthetic_spki(1000 + i * 8 + j)
                    keys.append({"key_id": f"k{j}", "public_key": pem,
                                 "public_key_sha256": digest})
                vendors.append({"id": f"v{i}", "display_name": f"V{i}",
                                "keys": keys})
            d["trusted_vendors"] = vendors
        cfg = self._load(mutate)
        total = sum(len(v["keys"]) for v in cfg.trusted_vendors)
        self.assertEqual(total, 128)

    def test_unknown_key_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(bogus=1)]), "unknown field")
        self._raises(lambda d: d.__setitem__(
            "trusted_vendors", [{
                "id": "v", "display_name": "V",
                "keys": [{"key_id": "k", "public_key": EC_P256_PUB,
                          "public_key_sha256": EC_P256_DER_DIGEST,
                          "secret": "x"}]}]),
            "unknown field")

    def test_ed25519_enabled_after_probe(self):
        # The phase-1 Cosign 3.1.2 compatibility probe passed for Ed25519
        # (cosign verify-blob --key <ed25519.pub> -> Verified OK), so the
        # effective allowlist now accepts Ed25519 SPKI keys.
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_vendors", [{
                "id": "v", "display_name": "V",
                "public_key": ED25519_PUB,
                "public_key_sha256": ED25519_DER_DIGEST}]))
        self.assertEqual(cfg.trusted_vendors[0]["keys"][0]["algorithm"],
                         "1.3.101.112")

    def test_unsupported_algorithm_still_rejected(self):
        # A key whose top-level AlgorithmIdentifier OID is not in the
        # allowlist (e.g. X25519) must fail closed at the boundary parser.
        from crl.spki import SpkiBoundaryError, extract_public_key_der, spki_algorithm_oid
        der = extract_public_key_der(ED25519_PUB)
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(der, allowed_oids=frozenset({"1.2.840.10045.2.1",
                                                            "1.2.840.113549.1.1.1"}))

    def test_missing_trusted_vendors_defaults_empty(self):
        cfg = self._load(lambda d: d)
        self.assertEqual(cfg.trusted_vendors, [])

    def test_config_hash_stable_and_clean(self):
        def mutate(d):
            d["trusted_vendors"] = [
                self._vendor(),
                {"id": "rsa-v", "display_name": "RSA Vendor",
                 "public_key": RSA2048_PUB,
                 "public_key_sha256": RSA2048_DER_DIGEST},
            ]
        cfg1 = self._load(mutate)
        cfg2 = self._load(mutate)
        self.assertEqual(cfg1.trusted_vendors_config_sha256,
                         cfg2.trusted_vendors_config_sha256)
        # The fingerprint must never embed PEM text or display_name, so two
        # configs that differ ONLY in display_name share the same fingerprint.
        cfg3 = self._load(lambda d: d.__setitem__(
            "trusted_vendors",
            [self._vendor(display_name="Completely Different"),
             {"id": "rsa-v", "display_name": "Renamed",
              "public_key": RSA2048_PUB,
              "public_key_sha256": RSA2048_DER_DIGEST}]))
        self.assertEqual(cfg1.trusted_vendors_config_sha256,
                         cfg3.trusted_vendors_config_sha256)
        # But a key material change must change the fingerprint.
        cfg4 = self._load(lambda d: d.__setitem__(
            "trusted_vendors", [self._vendor(display_name="Another")]))
        self.assertNotEqual(cfg1.trusted_vendors_config_sha256,
                            cfg4.trusted_vendors_config_sha256)
        for forbidden in ("PUBLIC KEY", "Acme Trusted Vendor", "MFkw"):
            self.assertNotIn(forbidden, cfg1.trusted_vendors_config_sha256)


class TrustedUpstreamTwoModeTests(_ConfigCase):
    def _fixed_entry(self, **overrides) -> dict:
        entry = {
            "id": "dockerhub-python-v1",
            "registry": "registry-1.docker.io",
            "repository": "library/python",
            "allowed_target_repositories": [TARGET_URI],
            "require_digest_match": True,
        }
        entry.update(overrides)
        return entry

    def _registry_entry(self, **overrides) -> dict:
        entry = {
            "id": "dockerhub-v1",
            "registry": "registry-1.docker.io",
            "require_digest_match": True,
        }
        entry.update(overrides)
        return entry

    def test_fixed_entry_normalizes_fixed(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams", [self._fixed_entry()]))
        entry = cfg.trusted_upstreams[0]
        self.assertEqual(entry["mode"], "fixed")
        self.assertEqual(entry["repository"], "library/python")
        self.assertEqual(entry["repository_inference_mode"], "none")
        self.assertEqual(len(entry["upstream_config_sha256"]), 64)

    def test_registry_entry_normalizes_user_declared(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams", [self._registry_entry()]))
        entry = cfg.trusted_upstreams[0]
        self.assertEqual(entry["mode"], "user-declared")
        self.assertIsNone(entry["repository"])
        self.assertEqual(entry["repository_inference_mode"], "strip-harbor-project")
        self.assertEqual(entry["allowed_target_repositories"], [])

    def test_registry_entry_with_explicit_inference(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(repository_inference={"mode": "strip-harbor-project"})]))
        self.assertEqual(cfg.trusted_upstreams[0]["repository_inference_mode"],
                         "strip-harbor-project")

    def test_inference_unknown_mode_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(repository_inference={"mode": "regex"})]),
            "must be 'strip-harbor-project'")

    def test_inference_unknown_key_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(repository_inference={"template": "x"})]),
            "unknown field")

    def test_inference_on_fixed_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(repository_inference={"mode": "strip-harbor-project"})]),
            "must not set repository_inference")

    def test_fixed_requires_non_empty_targets(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(allowed_target_repositories=[])]),
            "must not be empty in fixed mode")
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(allowed_target_repositories=None)]),
            "must be a list")

    def test_user_declared_empty_or_missing_targets_ok(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(allowed_target_repositories=[])]))
        self.assertEqual(cfg.trusted_upstreams[0]["allowed_target_repositories"], [])
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(allowed_target_repositories=[TARGET_URI])]))
        self.assertEqual(cfg.trusted_upstreams[0]["allowed_target_repositories"],
                         [TARGET_URI])

    def test_blank_repository_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(repository="   ")]),
            "must not be blank when present")

    def test_repository_must_pass_shared_validator(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(repository="docker.io/library/python")]),
            "repository")

    def test_registry_prefix_repeated_in_repository_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(repository="registry-1.docker.io/library/python")]),
            "host-like segment")

    def test_dotless_registry_authority_rejected(self):
        self._raises(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(registry="myregistry")]),
            "dot-less registry authority")

    def test_localhost_registry_authority_accepted(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._registry_entry(registry="localhost:5000",
                                  allowed_target_repositories=[TARGET_URI])]))
        self.assertEqual(cfg.trusted_upstreams[0]["registry"], "localhost:5000")

    def test_config_hash_stable_and_mode_sensitive(self):
        def mutate(d):
            d["trusted_upstreams"] = [self._fixed_entry()]
        cfg1 = self._load(mutate)
        cfg2 = self._load(mutate)
        self.assertEqual(cfg1.trusted_upstreams[0]["upstream_config_sha256"],
                         cfg2.trusted_upstreams[0]["upstream_config_sha256"])
        # Removing the repository (fixed -> user-declared) changes the hash.
        cfg3 = self._load(lambda d: d.__setitem__(
            "trusted_upstreams", [self._registry_entry()]))
        self.assertNotEqual(cfg1.trusted_upstreams[0]["upstream_config_sha256"],
                            cfg3.trusted_upstreams[0]["upstream_config_sha256"])
        # Hash never contains secret-looking fields or PEM material.
        self.assertEqual(len(cfg1.trusted_upstreams[0]["upstream_config_sha256"]), 64)

    def test_fixed_entries_are_still_selectable_user_declared_not(self):
        cfg = self._load(lambda d: d.__setitem__(
            "trusted_upstreams",
            [self._fixed_entry(), self._registry_entry()]))
        # Phase 1: only fixed-mode entries are eligible selectors.
        self.assertEqual(
            [e["id"] for e in cfg.trusted_upstreams_for_repository(TARGET_URI)],
            ["dockerhub-python-v1"])
        self.assertFalse(cfg.trusted_upstream_declared_mode_enabled())


if __name__ == "__main__":
    unittest.main()
