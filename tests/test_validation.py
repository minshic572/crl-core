"""
Tests for the validation module.
"""

import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class CommitValidationTests(unittest.TestCase):

    def test_valid_commit_sha(self):
        from crl.validation import validate_commit_sha
        sha = "a" * 40
        self.assertEqual(validate_commit_sha(sha), sha)

    def test_short_commit_rejected(self):
        from crl.validation import validate_commit_sha
        with self.assertRaises(ValueError):
            validate_commit_sha("abc123")

    def test_uppercase_commit_rejected(self):
        from crl.validation import validate_commit_sha
        with self.assertRaises(ValueError):
            validate_commit_sha("A" * 40)

    def test_non_hex_commit_rejected(self):
        from crl.validation import validate_commit_sha
        with self.assertRaises(ValueError):
            validate_commit_sha("z" * 40)

    def test_empty_commit_rejected(self):
        from crl.validation import validate_commit_sha
        with self.assertRaises(ValueError):
            validate_commit_sha("")

    def test_commit_not_string_rejected(self):
        from crl.validation import validate_commit_sha
        with self.assertRaises(ValueError):
            validate_commit_sha(12345)  # type: ignore[arg-type]


class DigestValidationTests(unittest.TestCase):

    def test_valid_sha256_hex(self):
        from crl.validation import validate_sha256_digest_hex
        d = "a" * 64
        self.assertEqual(validate_sha256_digest_hex(d), d)

    def test_short_digest_hex_rejected(self):
        from crl.validation import validate_sha256_digest_hex
        with self.assertRaises(ValueError):
            validate_sha256_digest_hex("ab")

    def test_uppercase_digest_hex_rejected(self):
        from crl.validation import validate_sha256_digest_hex
        with self.assertRaises(ValueError):
            validate_sha256_digest_hex("A" * 64)

    def test_valid_sha256_with_prefix(self):
        from crl.validation import validate_sha256_digest
        d = "sha256:" + "a" * 64
        self.assertEqual(validate_sha256_digest(d), d)

    def test_digest_without_prefix_rejected(self):
        from crl.validation import validate_sha256_digest
        with self.assertRaises(ValueError):
            validate_sha256_digest("a" * 64)

    def test_bad_prefix_rejected(self):
        from crl.validation import validate_sha256_digest
        with self.assertRaises(ValueError):
            validate_sha256_digest("sha512:" + "a" * 64)


class URIValidationTests(unittest.TestCase):

    def test_valid_http_uri(self):
        from crl.validation import validate_http_uri
        self.assertEqual(validate_http_uri("http://example.com"), "http://example.com")

    def test_valid_https_uri(self):
        from crl.validation import validate_http_uri
        self.assertEqual(validate_http_uri("https://example.com/path"), "https://example.com/path")

    def test_ftp_rejected(self):
        from crl.validation import validate_http_uri
        with self.assertRaises(ValueError):
            validate_http_uri("ftp://example.com")

    def test_no_scheme_rejected(self):
        from crl.validation import validate_http_uri
        with self.assertRaises(ValueError):
            validate_http_uri("example.com")

    def test_file_scheme_rejected(self):
        from crl.validation import validate_http_uri
        with self.assertRaises(ValueError):
            validate_http_uri("file:///etc/passwd")

    def test_javascript_scheme_rejected(self):
        from crl.validation import validate_http_uri
        with self.assertRaises(ValueError):
            validate_http_uri("javascript:alert(1)")


class PredicateTypeTests(unittest.TestCase):

    def test_valid_predicate_types(self):
        from crl.validation import validate_predicate_type
        for t in (
            "https://cyclonedx.org/bom",
            "https://slsa.dev/provenance/v1",
            "https://cosign.sigstore.dev/attestation/vuln/v1",
            "https://cyberresilience.local/attestations/evidence-manifest/v1",
        ):
            self.assertEqual(validate_predicate_type(t), t)

    def test_unknown_predicate_rejected(self):
        from crl.validation import validate_predicate_type
        with self.assertRaises(ValueError):
            validate_predicate_type("https://evil.example/fake")

    def test_empty_predicate_rejected(self):
        from crl.validation import validate_predicate_type
        with self.assertRaises(ValueError):
            validate_predicate_type("")


class OperationTypeTests(unittest.TestCase):

    def test_valid_types(self):
        from crl.validation import validate_operation_type
        for t in ("sync-harbor", "verify-evidence", "scan-image"):
            self.assertEqual(validate_operation_type(t), t)

    def test_retired_types_rejected(self):
        from crl.validation import validate_operation_type
        for t in ("verify-artifact", "sign-evidence", "trusted-build", "scan-source"):
            with self.subTest(type=t):
                with self.assertRaises(ValueError) as ctx:
                    validate_operation_type(t)
                self.assertEqual(str(ctx.exception),
                                 f"operation_type_retired: {t}")

    def test_unknown_type_rejected(self):
        from crl.validation import validate_operation_type
        with self.assertRaises(ValueError):
            validate_operation_type("rm-rf")


class IdentifierTests(unittest.TestCase):

    def test_normal_identifier(self):
        from crl.validation import validate_non_empty_identifier
        self.assertEqual(validate_non_empty_identifier("my-app"), "my-app")

    def test_empty_identifier_rejected(self):
        from crl.validation import validate_non_empty_identifier
        with self.assertRaises(ValueError):
            validate_non_empty_identifier("")

    def test_whitespace_only_rejected(self):
        from crl.validation import validate_non_empty_identifier
        with self.assertRaises(ValueError):
            validate_non_empty_identifier("   ")

    def test_too_long_rejected(self):
        from crl.validation import validate_non_empty_identifier
        with self.assertRaises(ValueError):
            validate_non_empty_identifier("x" * 300, max_len=256)


if __name__ == "__main__":
    unittest.main()
