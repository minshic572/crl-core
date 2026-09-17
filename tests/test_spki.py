"""
Tests for crl.spki — PEM extraction + minimal DER/SPKI boundary parser.

The control plane does NOT parse curves, RSA moduli or any other complete SPKI
semantics; this module only locks the boundary the design §4.4 mandates:
input/nesting length limits, DER definite-length + full consumption, and the
top-level AlgorithmIdentifier OID allowlist.  Real algorithm usability is
owned by the fixed Cosign 3.1.2 CLI (probe in control-plane/cosign_probe/).
"""

import unittest

from crl.spki import (
    DEFAULT_ALGORITHM_OIDS,
    OID_ECDSA,
    OID_ED25519,
    OID_RSA,
    SpkiBoundaryError,
    extract_public_key_der,
    public_key_sha256,
    spki_algorithm_oid,
)

# ---------------------------------------------------------------------------
# Generated public-key fixtures (public material — no private keys committed).
# ---------------------------------------------------------------------------

EC_P256_PUB = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhz3YaVWLatyzYezC5poWxy/jcsfM\n"
    "gQWOb30jgJSquYKY0suiQtA+2RzDzqjo+lsm868NlETRhsCdIW3v8jnXng==\n"
    "-----END PUBLIC KEY-----\n"
)
EC_P256_DER_DIGEST = "sha256:813cc5bfa1ef57b2a9cf4301ff3b38a5d414b4513a7dc7b22ee314523d5efe26"

RSA2048_PUB = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7Y7Kvgc6h51Nxk6mu3Qn\n"
    "hulBih6i6azPM+qYyzPCmErk1Igx2NAoEjpUbiYI5KDt90t/CEfxeare0q67LFeP\n"
    "MtNgXKNRz0YQ3wqb8dNbQELrCtnhhBxvhh60PA62GCbJ3tnGTlb8KJsDelg+3Jjo\n"
    "kdYuXQZ250XyvbyCzdAg6mmJUabFrKMkK3nCl2cBX0OdRVh/douAeWVL+AKjZmY5\n"
    "scweWmwligmkp60R1Vewp86UT8Eqf6jwpXWAUxMvNjKKXdIZd70LoZ+u3dBLg0VE\n"
    "YnCQ66TU4+8nXvcaeFvOHGEYheJHFOccxXZ3vCiP+DKtLloxKa3XO0uCsuifxTeE\n"
    "rwIDAQAB\n"
    "-----END PUBLIC KEY-----\n"
)
RSA2048_DER_DIGEST = "sha256:e685a3241dc598eea8fe0e29da0cff538aea9cac90d814466f75819a2ef5e77d"

RSA4096_PUB = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA5ojejELMV9Vw9eGu6kQW\n"
    "+RfLQGPdOXCB1CeTYktUN67tHZ9Y+8bV6xc/+QY/9Sm10nB1T1rwnIkmq3MVLiaX\n"
    "WtTU4N6K7ojP+ERLtXbo+Aan0QJ9Uplyl6DL0JDdELxsoysxiVTMpKOo1ULCTWtB\n"
    "NsF3nI2waJIAVA4yozAf778AA1clBORpAzyb/3FofCWPg31Kv5wZnT6Ajj26WE4M\n"
    "AfjYmcAiXwIv/B7Dzu2kSDZLylFNSbJP/jH19PcuYIzOpre/sR5x5wzY0k5HW+fL\n"
    "jlm9dczIY+d+ICRQCbJ9mSp7G7JkM7UFmMyVVwJ8CW2csntzx2bURSxB7DpCh5/N\n"
    "ma4DBG884/hOwUsRnShAII/Dk1JSiaMKVRaIKCxnT13CovbOjxxutU7+jaeWrKlC\n"
    "YEnAooD2PfuYZ3ZPjbKVQFl9987tJDJ1tVWejhEdOEJBohKSV8DR+VkmagTfepHA\n"
    "EJi+B41JxW/+iVSZpoYu6tJykOpb+1WlZk3fbWs05W3d5qGXRZixQXo6oUs1lG2K\n"
    "hKAuqdUN7AuMfJxzaBMk9BPejVLaYP8xsnoKEUJNDYW2ATbXcbfdJt2Cyu6bFrhN\n"
    "9Kc/gVCK5NL3xldT5qAYUHdsRhwgjNRYHMdx8jEJe/2ns2652j4AMB85wzFV4z+Z\n"
    "kU6mwsyNuKirVzJo2IYj4wECAwEAAQ==\n"
    "-----END PUBLIC KEY-----\n"
)
RSA4096_DER_DIGEST = "sha256:3be216d618b80c688611700320f737ab47ea2f4c47edd7e7611b1552c635caa9"

ED25519_PUB = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEA6ERPRv5zf1ZXUVvlzr50BiPJLC1FFandcFvSDs3iAGo=\n"
    "-----END PUBLIC KEY-----\n"
)
ED25519_DER_DIGEST = "sha256:3c7bdcaf82ca17fbc39587d9479eef3e79bf23ff490816446087d2abe98dd74b"

PRIVATE_EC_PEM = (
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIHTiI7u6CSQP+TV0Vm6QQd/wpkach1lMYwaBWkyl1HcHoAoGCCqGSM49\n"
    "AwEHoUQDQgAEhz3YaVWLatyzYezC5poWxy/jcsfMgQWOb30jgJSquYKY0suiQtA+\n"
    "2RzDzqjo+lsm868NlETRhsCdIW3v8jnXng==\n"
    "-----END EC PRIVATE KEY-----\n"
)

PRIVATE_PKCS8_PEM = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDtjsq+BzqHnU3G\n"
    "Tqa7dCeG6UGKHqLprM8z6pjLM8KYSuTUiDHY0CgSOlRuJgjkoO33S38IR/F5qt7S\n"
    "rrssV48y02Bco1HPRhDfCpvx01tAQusK2eGEHG+GHrQ8DrYYJsne2cZOVvwomwN6\n"
    "WD7cmOiR1i5dBnbnRfK9vILN0CDqaYlRpsWsoyQrecKXZwFfQ51FWH92i4B5ZUv4\n"
    "AqNmZjmxzB5abCWKCaSnrRHVV7CnzpRPwSp/qPCldYBTEy82Mopd0hl3vQuhn67d\n"
    "0EuDRURicJDrpNTj7yde9xp4W84cYRiF4kcU5xzFdne8KI/4Mq0uWjEprdc7S4Ky\n"
    "6J/FN4SvAgMBAAECggEAWrtqFjBem4NqPC64IeqYWj/m52ESKhv1u8eDekEXtuEM\n"
    "C1zFZSED3QpoSvW9+cy5dvVf3ILV6PlpR6CzHpmGuQvgxyEd0wPY18eOjkuCk8W7\n"
    "Thavuqy9r8U0Y6fextSxz6rvweYZQ00JhAYGZG0GjwT2ClO4wFaIAw3oC8HNgJn4\n"
    "Alx1ErDRaYVRCp60nIb4O0+S0RoIC7dMpThPPXzI+/4Fv5b2pu56bpFjARKVJuma\n"
    "HUsyQc8m98JWAoj16fSS7tSakfrx617Qixhr/ItFOJU6/rZW7br0HEEy4PnBw40K\n"
    "d6hlaY/s5oY6Ho9ojdXuUTpDMlX7E5lIWpo+OgD5OQKBgQD93R2pB0xq920P103Q\n"
    "oVbniojASiJeYO8kTgdnj0jJ5Ly36SbYBKf6TzkkGYBsg/e/AS0e20Z10QqYvs4t\n"
    "V1oakeM6Wd9Y0pRDWUGCmCb0Ky4T/wC09FVxXXt+qxCP0idOBf0gjVP7/a3v+vfi\n"
    "NfpeNgxk8M8rovsJ+vsM7dGExQKBgQDvjoyTE6GbWKfsN+TAqIiLxj9lqDbDG1eU\n"
    "8AS9jjGmu/XDT3uLyTfNIM7QHvfg+IoL1w8F+eQfojgEDahsJ1TqHxX/Ro4kJQnj\n"
    "A8P3T1VRea546nWS3A6m2MZjrs9cy32mKj4jPz5hN9e98O+kXhROh056h8rN+8gU\n"
    "nVnxqqRC4wKBgQDDleQQIitiDhbcqYiuQF9wLG+HlpY8GHqmged6hg4SXkR3fQ4M\n"
    "SCoS0462nV8wO8xYQFO+/jme89syK281x6MH7XYfsrY8/KB18wJh10/Ltqjdhw3I\n"
    "XKannNpUkP9FjyfxGPQYbEpUTvH/fmAUzHmEtCeAbXdvqzW2TsO1BlTx8QKBgQDE\n"
    "mn8wbdoh/l7CdRTeMPLvk+KP8cAP3C7C40FguIRzTKtkgaTpklijlxtknyXckt3o\n"
    "3bVMuEvK0n2ahgMF0DnWc3DAMw2RCHzWvU5ld8yTs4PHZNTdlJDJyfr38I3qoG8c\n"
    "omqgztTJQOVk04o5oaSU1mNIGI4PA2av1Hvu5Jcu9QKBgC61uBhC+O+66q1x1+y7\n"
    "4opZkc9wloXo7w5mLi4CNq5oHU8LSqVxzhZ+5jtboLJ9Gj8IzR7onbRFYTRMUYuj\n"
    "zBkOuYA0DygmxDV1jVRSmLkOAZdXc4WzJR6Dx1LxlR4PvpY8h88LaU8YM2WXh4jr\n"
    "HxN0BHDTZwcQzfzCIcCCilIE\n"
    "-----END PRIVATE KEY-----\n"
)

CERT_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIC/zCCAeegAwIBAgIUQCAcqaZXxiHEwRMoUAzJHeAc+O8wDQYJKoZIhvcNAQEL\n"
    "BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjA4MTIwNzQ1MzNaFw0yNjA4MTMwNzQ1\n"
    "MzNaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\n"
    "AoIBAQDGHligo1j3E8KYUcdarLXL66sNfJZC5VXftdEhC3cfL6EXeCJizdsVjJ4o\n"
    "UkdLxY2edN7mBOr1DPklVfU4uRW4mXNd059PAPV3rzdmwvT+l07NcGG+UT52wvGt\n"
    "ZMCQV2o0suYMRXM44kTJL7IR7dov1Wbw3Kt5RJfwRjF8LKllw0+CKbrdtNz9Oe8H\n"
    "EhZaNdbhqcvP8K+kn+fIkb/WJ28MKR6gh7p96wdb10Wo2UM1mJs93S8nB7mqps4W\n"
    "yi2fMs8YgIF6uLCDwGpeU6YBkPfsyGS2t1g3nl46LS1PPgKJKQAkSGaaXNMPMAzw\n"
    "dGNMtqCYEEWR5NsxVJgzXgTLNJStAgMBAAGjUzBRMB0GA1UdDgQWBBT4OQ9Jpsxz\n"
    "fpZC42tJGS+XQ+TFGDAfBgNVHSMEGDAWgBT4OQ9JpsxzfpZC42tJGS+XQ+TFGDAP\n"
    "BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB4/R7vdqQbUL9eMbjd\n"
    "GdpsESJ0LOla6F8go6PDgkSYGG0GvhSrab4dFIGJD0SJQpwuMVWD7jJWkk7mHfqO\n"
    "0NLcfGyQXHUEr5DfqYYD28dzqekdSpoOUWifgZOxEc7kKVW3bkYD2FBJJitO4wtb\n"
    "y4wBKQDi9MkHsV+xlxx7BdzMYS8fxX0XSxRzGf/FvNJPSH89Vzm+lhQ/jB6kv0Vs\n"
    "T4N00UkuZPUdsoRV0hY50j6TSp7CdmMlBn43A66GEYZsGup/77QJNtr88zu71agP\n"
    "3jdNlL40/GlYoST8agSODwcU72Ps1NTVPM7KAjO9qv6d4pCflGR5zReEzmjx62g4\n"
    "iOF0\n"
    "-----END CERTIFICATE-----\n"
)

_ALLOW_ECDSA_RSA = frozenset({OID_ECDSA, OID_RSA})


class PemExtractionTests(unittest.TestCase):
    def test_ec_p256_pem_extracts_der(self):
        der = extract_public_key_der(EC_P256_PUB)
        self.assertEqual(public_key_sha256(der), EC_P256_DER_DIGEST)

    def test_rsa_2048_pem_extracts_der(self):
        der = extract_public_key_der(RSA2048_PUB)
        self.assertEqual(public_key_sha256(der), RSA2048_DER_DIGEST)

    def test_rsa_4096_pem_extracts_der(self):
        der = extract_public_key_der(RSA4096_PUB)
        self.assertEqual(public_key_sha256(der), RSA4096_DER_DIGEST)

    def test_crlf_and_line_wrap_do_not_change_digest(self):
        # LF -> CRLF / different wrapping must not change the DER identity.
        crlf = EC_P256_PUB.replace("\n", "\r\n")
        self.assertEqual(
            public_key_sha256(extract_public_key_der(crlf)),
            EC_P256_DER_DIGEST,
        )

    def test_private_key_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(PRIVATE_EC_PEM)
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(PRIVATE_PKCS8_PEM)

    def test_certificate_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(CERT_PEM)

    def test_multiple_blocks_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(EC_P256_PUB + "\n" + EC_P256_PUB)

    def test_extra_text_outside_block_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der("noise before\n" + EC_P256_PUB)
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(EC_P256_PUB + "\ntrailing noise\n")

    def test_bad_base64_rejected(self):
        bad = EC_P256_PUB.replace("MFkwEwYHKoZI", "MFkwEwYHKoZ!")
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(bad)

    def test_empty_or_missing_block_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n")
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der("not a pem at all")

    def test_oversized_pem_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(EC_P256_PUB + ("x" * (16 * 1024)))

    def test_non_string_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            extract_public_key_der(b"bytes not str")


class DerBoundaryTests(unittest.TestCase):
    def test_ec_p256_oid(self):
        der = extract_public_key_der(EC_P256_PUB)
        self.assertEqual(
            spki_algorithm_oid(der, allowed_oids=_ALLOW_ECDSA_RSA), OID_ECDSA)

    def test_rsa_oids(self):
        der = extract_public_key_der(RSA2048_PUB)
        self.assertEqual(
            spki_algorithm_oid(der, allowed_oids=_ALLOW_ECDSA_RSA), OID_RSA)
        der = extract_public_key_der(RSA4096_PUB)
        self.assertEqual(
            spki_algorithm_oid(der, allowed_oids=_ALLOW_ECDSA_RSA), OID_RSA)

    def test_ed25519_disabled_by_default_allowlist(self):
        der = extract_public_key_der(ED25519_PUB)
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(der, allowed_oids=_ALLOW_ECDSA_RSA)
        # The OID itself parses fine — it is the allowlist gate that rejects it.
        oid = spki_algorithm_oid(der, allowed_oids=frozenset({OID_ED25519}))
        self.assertEqual(oid, OID_ED25519)

    def test_trailing_bytes_rejected(self):
        der = extract_public_key_der(EC_P256_PUB)
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(der + b"\x00", allowed_oids=_ALLOW_ECDSA_RSA)

    def test_truncated_der_rejected(self):
        der = extract_public_key_der(RSA2048_PUB)
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(der[:-1], allowed_oids=_ALLOW_ECDSA_RSA)

    def test_empty_der_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(b"", allowed_oids=_ALLOW_ECDSA_RSA)

    def test_non_sequence_rejected(self):
        # A bare OID (0x06 ...) is not a SubjectPublicKeyInfo.
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(b"\x06\x03\x2a\x03\x04", allowed_oids=_ALLOW_ECDSA_RSA)

    def test_missing_bit_string_rejected(self):
        der = extract_public_key_der(EC_P256_PUB)
        # Outer SEQUENCE whose content is only the AlgorithmIdentifier —
        # strip the trailing BIT STRING bytes and patch nothing else.
        truncated = der[:-12]
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(truncated, allowed_oids=_ALLOW_ECDSA_RSA)

    def test_indefinite_length_rejected(self):
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(b"\x30\x80\x00\x00", allowed_oids=_ALLOW_ECDSA_RSA)

    def test_size_limit_enforced(self):
        der = extract_public_key_der(RSA4096_PUB)
        with self.assertRaises(SpkiBoundaryError):
            spki_algorithm_oid(
                der, allowed_oids=_ALLOW_ECDSA_RSA, max_bytes=100)


class DefaultAllowlistTests(unittest.TestCase):
    def test_default_contains_ecdsa_and_rsa_only(self):
        self.assertEqual(DEFAULT_ALGORITHM_OIDS, frozenset({OID_ECDSA, OID_RSA}))
        self.assertNotIn(OID_ED25519, DEFAULT_ALGORITHM_OIDS)


if __name__ == "__main__":
    unittest.main()
