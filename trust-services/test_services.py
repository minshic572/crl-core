#!/usr/bin/env python3

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock


SERVICES_DIR = Path(__file__).resolve().parent
TRUST_DIR = SERVICES_DIR / "trust-example"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class SignerValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.private_key = Path(cls.temp_dir.name) / "cosign.key"
        cls.private_key.write_text("test-only-key", encoding="utf-8")
        cls.environment = mock.patch.dict(
            os.environ,
            {
                "SIGNER_TOKEN": "test-signer-token",
                "COSIGN_PRIVATE_KEY_PATH": str(cls.private_key),
                "ALLOWED_IMAGE_PREFIX": (
                    "harbor.crl:5080/target-v3-cicd/"
                ),
            },
            clear=False,
        )
        cls.environment.start()
        cls.signer = load_module(
            "signer_service_test",
            SERVICES_DIR / "signer_service.py",
        )

    @classmethod
    def tearDownClass(cls):
        cls.environment.stop()
        cls.temp_dir.cleanup()

    def test_accepts_exact_subject_and_attestation_set(self):
        digest = "a" * 64
        image = "harbor.crl:5080/target-v3-cicd/example"
        image_ref = f"{image}@sha256:{digest}"
        evidence = {
            "schemaVersion": "cybersupplychain/evidence-manifest/v1",
            "subject": [
                {
                    "name": image,
                    "digest": {"sha256": digest},
                }
            ],
        }
        canonical = self.signer.json_bytes(evidence)
        request = {
            "imageRef": image_ref,
            "evidenceManifestCanonicalSha256": hashlib.sha256(
                canonical
            ).hexdigest(),
            "attestations": [
                {
                    "name": "image-sbom",
                    "type": "cyclonedx",
                    "predicate": {"bomFormat": "CycloneDX"},
                },
                {
                    "name": "build-provenance",
                    "type": "slsaprovenance1",
                    "predicate": {"buildDefinition": {}},
                },
                {
                    "name": "image-vulnerability",
                    "type": "vuln",
                    "predicate": {"SchemaVersion": 2, "Results": []},
                },
                {
                    "name": "evidence-manifest",
                    "type": self.signer.EVIDENCE_PREDICATE_TYPE,
                    "predicate": evidence,
                },
            ],
        }

        result = self.signer.validate_attestations(request, image_ref)

        self.assertEqual(4, len(result))

    def test_accepts_narrow_crl_observation_manifest(self):
        digest = "f" * 64
        image = "harbor.crl:5080/target-v3-cicd/example"
        image_ref = f"{image}@sha256:{digest}"
        manifest = {
            "schemaVersion": "cybersupplychain/crl-observation-manifest/v1",
            "subject": [
                {
                    "name": image,
                    "digest": {"sha256": digest},
                }
            ],
            "observedAt": "2025-01-01T00:00:00Z",
            "configDigest": "sha256:" + ("a" * 64),
            "evidence": [],
        }
        canonical = self.signer.json_bytes(manifest)
        request = {
            "imageRef": image_ref,
            "evidenceManifestCanonicalSha256": hashlib.sha256(
                canonical
            ).hexdigest(),
            "attestations": [
                {
                    "name": "crl-observation-manifest",
                    "type": self.signer.CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE,
                    "predicate": manifest,
                }
            ],
        }

        result = self.signer.validate_attestations(request, image_ref)

        self.assertEqual(1, len(result))
        self.assertEqual("crl-observation-manifest", result[0]["name"])

    def test_rejects_narrow_crl_observation_manifest_with_bad_type(self):
        digest = "f" * 64
        image = "harbor.crl:5080/target-v3-cicd/example"
        image_ref = f"{image}@sha256:{digest}"
        manifest = {
            "subject": [
                {
                    "name": image,
                    "digest": {"sha256": digest},
                }
            ]
        }
        request = {
            "evidenceManifestCanonicalSha256": hashlib.sha256(
                self.signer.json_bytes(manifest)
            ).hexdigest(),
            "attestations": [
                {
                    "name": "crl-observation-manifest",
                    "type": "cyclonedx",
                    "predicate": manifest,
                }
            ],
        }

        with self.assertRaisesRegex(ValueError, "predicate type"):
            self.signer.validate_attestations(request, image_ref)

    def test_rejects_mixed_narrow_and_standard_attestations(self):
        digest = "f" * 64
        image = "harbor.crl:5080/target-v3-cicd/example"
        image_ref = f"{image}@sha256:{digest}"
        manifest = {
            "subject": [
                {
                    "name": image,
                    "digest": {"sha256": digest},
                }
            ]
        }
        request = {
            "evidenceManifestCanonicalSha256": hashlib.sha256(
                self.signer.json_bytes(manifest)
            ).hexdigest(),
            "attestations": [
                {
                    "name": "crl-observation-manifest",
                    "type": self.signer.CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE,
                    "predicate": manifest,
                },
                {
                    "name": "image-sbom",
                    "type": "cyclonedx",
                    "predicate": {},
                },
            ],
        }

        with self.assertRaisesRegex(ValueError, "exact required attestation set"):
            self.signer.validate_attestations(request, image_ref)

    def test_rejects_subject_mismatch(self):
        digest = "b" * 64
        image_ref = (
            "harbor.crl:5080/target-v3-cicd/example"
            f"@sha256:{digest}"
        )
        evidence = {
            "subject": [
                {
                    "name": "harbor.crl:5080/target-v3-cicd/other",
                    "digest": {"sha256": digest},
                }
            ]
        }
        request = {
            "evidenceManifestCanonicalSha256": hashlib.sha256(
                self.signer.json_bytes(evidence)
            ).hexdigest(),
            "attestations": [
                {
                    "name": "image-sbom",
                    "type": "cyclonedx",
                    "predicate": {},
                },
                {
                    "name": "build-provenance",
                    "type": "slsaprovenance1",
                    "predicate": {},
                },
                {
                    "name": "image-vulnerability",
                    "type": "vuln",
                    "predicate": {},
                },
                {
                    "name": "evidence-manifest",
                    "type": self.signer.EVIDENCE_PREDICATE_TYPE,
                    "predicate": evidence,
                },
            ],
        }

        with self.assertRaisesRegex(ValueError, "subject"):
            self.signer.validate_attestations(request, image_ref)

    def test_rejects_repository_outside_allowlist(self):
        image_ref = (
            "harbor.crl:5080/library/example@sha256:" + ("c" * 64)
        )
        with self.assertRaisesRegex(ValueError, "allowlist"):
            self.signer.validate_image_ref(image_ref)

    def test_cosign_sign_disables_tlog_upload(self):
        with mock.patch.object(self.signer.subprocess, "run") as run:
            self.signer.run_cosign(
                [
                    "sign",
                    "--yes",
                    "--key",
                    str(self.private_key),
                    "harbor.crl:5080/target-v3-cicd/example@sha256:" + ("d" * 64),
                ]
            )

        command = run.call_args.args[0]
        self.assertIn("--use-signing-config=false", command)
        self.assertIn("--tlog-upload=false", command)

    def test_cosign_attest_keeps_fixed_common_flags(self):
        with mock.patch.object(self.signer.subprocess, "run") as run:
            self.signer.run_cosign(
                [
                    "attest",
                    "--yes",
                    "--key",
                    str(self.private_key),
                    "--type",
                    "cyclonedx",
                    "--predicate",
                    "/tmp/predicate.json",
                    "harbor.crl:5080/target-v3-cicd/example@sha256:" + ("e" * 64),
                ]
            )

        command = run.call_args.args[0]
        self.assertIn("--use-signing-config=false", command)
        # Attestations must not depend on the public Sigstore transparency
        # log either; the Trust Policy already sets ignoreTransparencyLog=true.
        self.assertIn("--tlog-upload=false", command)


class VerifierTrustPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        temp_path = Path(cls.temp_dir.name)
        public_key = temp_path / "cosign.pub"
        public_key.write_text(
            (TRUST_DIR / "cosign.pub.example").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        policy = json.loads(
            (TRUST_DIR / "trust-policy.example.json").read_text(
                encoding="utf-8"
            )
        )
        policy["publicKeyPath"] = str(public_key)
        policy_path = temp_path / "trust-policy.json"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")

        cls.environment = mock.patch.dict(
            os.environ,
            {
                "VERIFIER_TOKEN": "test-verifier-token",
                "TRUST_POLICY_PATH": str(policy_path),
            },
            clear=False,
        )
        cls.environment.start()
        cls.verifier = load_module(
            "verifier_service_test",
            SERVICES_DIR / "verifier_service.py",
        )

    @classmethod
    def tearDownClass(cls):
        cls.environment.stop()
        cls.temp_dir.cleanup()

    def test_accepts_digest_reference_in_policy_scope(self):
        image_ref = (
            "harbor.crl:5080/target-v3-cicd/example@sha256:"
            + ("d" * 64)
        )
        self.assertEqual(
            image_ref,
            self.verifier.validate_image_ref(image_ref),
        )

    def test_accepts_any_project_under_registry_scope(self):
        # Trust Policy scope is the fixed Harbor Registry (harbor.crl:5080/),
        # aligned with the Signer allowlist.  A cyber-resilience image is in
        # scope for evaluation even though it will fail the required
        # attestation checks.
        image_ref = (
            "harbor.crl:5080/cyber-resilience/falcosecurity/falco@sha256:"
            + ("9" * 64)
        )
        self.assertEqual(
            image_ref,
            self.verifier.validate_image_ref(image_ref),
        )

    def _post_verify(self, image_ref: str):
        """POST /v1/verify to a real in-process verifier and return
        (status_code, parsed_body)."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), self.verifier.VerifierHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/v1/verify"
            request = urllib.request.Request(
                url,
                method="POST",
                data=json.dumps({"imageRef": image_ref}).encode("utf-8"),
            )
            request.add_header("Content-Type", "application/json")
            request.add_header("Authorization", "Bearer test-verifier-token")
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    body = json.loads(response.read().decode("utf-8"))
                    return response.status, body
            except urllib.error.HTTPError as exc:
                body = json.loads(exc.read().decode("utf-8"))
                return exc.code, body
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_missing_trusted_signature_returns_422(self):
        # In scope but cosign finds no trusted signature -> Trust Policy not
        # satisfied -> 422 (the control plane maps this to "rejected").
        with mock.patch.object(self.verifier, "run_cosign", return_value=[]):
            status, body = self._post_verify(
                "harbor.crl:5080/target-v3-cicd/example@sha256:" + ("a" * 64)
            )
        self.assertEqual(422, status)
        self.assertEqual(self.verifier.TRUST_POLICY_DIGEST, body.get("trustPolicyDigest"))

    def test_missing_required_attestation_returns_422(self):
        # Signature present but a required attestation is absent -> 422.
        def run_cosign_fake(arguments):
            subcommand = arguments[0]
            if subcommand == "verify":
                return [{"critical": {"type": "cosign container image signature"}}]
            return []

        with mock.patch.object(
            self.verifier, "run_cosign", side_effect=run_cosign_fake
        ):
            status, body = self._post_verify(
                "harbor.crl:5080/cyber-resilience/falcosecurity/falco@sha256:"
                + ("9" * 64)
            )
        self.assertEqual(422, status)
        self.assertIn("required attestation", body.get("error", ""))
        self.assertEqual(self.verifier.TRUST_POLICY_DIGEST, body.get("trustPolicyDigest"))

    def test_invalid_image_ref_returns_400(self):
        # A client-side validation error is NOT a Trust Policy verdict -> 400.
        with mock.patch.object(self.verifier, "run_cosign", return_value=[]):
            status, _ = self._post_verify("harbor.crl:5080/target-v3-cicd/example:latest")
        self.assertEqual(400, status)

    def test_rejects_tag_reference(self):
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.verifier.validate_image_ref(
                "harbor.crl:5080/target-v3-cicd/example:latest"
            )

    def test_policy_requires_fixed_attestation_types(self):
        predicate_types = {
            item["predicateType"]
            for item in self.verifier.REQUIRED_ATTESTATIONS
        }
        self.assertEqual(
            {
                "cyclonedx",
                "slsaprovenance1",
                "vuln",
                (
                    "https://cyberresilience.local/attestations/"
                    "evidence-manifest/v1"
                ),
            },
            predicate_types,
        )

    def test_parses_cosign_verify_array(self):
        output = json.dumps(
            [
                {"critical": {"type": "cosign container image signature"}},
                {"critical": {"type": "cosign container image signature"}},
            ]
        )

        result = self.verifier.parse_cosign_json(output)

        self.assertEqual(2, len(result))

    def test_parses_cosign_attestation_object_and_json_stream(self):
        envelope_one = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": "first",
            "signatures": [],
        }
        envelope_two = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": "second",
            "signatures": [],
        }
        output = (
            json.dumps(envelope_one)
            + "\n"
            + json.dumps(envelope_two)
            + "\n"
        )

        result = self.verifier.parse_cosign_json(output)

        self.assertEqual([envelope_one, envelope_two], result)


class SignerPreciseObjectOnlyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        temp = Path(cls.temp_dir.name)
        cls.password = "PHASE5_SERVICE_KEY_PASSWORD_MARKER"
        env = dict(os.environ)
        env["COSIGN_PASSWORD"] = cls.password
        subprocess.run(
            ["cosign", "generate-key-pair", "--output-key-prefix",
             str(temp / "cosign")],
            env=env, check=True, capture_output=True, text=True, timeout=60)
        cls.private_key = temp / "cosign.key"
        cls.public_key = temp / "cosign.pub"
        cls.state_db = temp / "state.db"
        cls.environment = mock.patch.dict(os.environ, {
            "SIGNER_TOKEN": "test-signer-token",
            "COSIGN_PRIVATE_KEY_PATH": str(cls.private_key),
            "ALLOWED_IMAGE_PREFIX": "harbor.crl:5080/",
            "SIGNER_PRECISE_MODE": "1",
            "SIGNER_STATE_DB": str(cls.state_db),
            "COSIGN_PASSWORD": cls.password,
        }, clear=False)
        cls.environment.start()
        cls.signer = load_module(
            "signer_precise_test", SERVICES_DIR / "signer_service.py")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.signer._close_state()
        except Exception:
            pass
        cls.environment.stop()
        cls.temp_dir.cleanup()

    def test_real_bundle_object_only_replay_conflict_and_disable(self):
        digest = "a" * 64
        repo = "harbor.crl:5080/team/app"
        manifest = {
            "schemaVersion": "cybersupplychain/crl-observation-manifest/v1",
            "subject": [{"name": repo, "digest": {"sha256": digest}}],
            "observedAt": "2026-01-01T00:00:00Z",
            "configDigest": "sha256:" + "c" * 64,
            "evidence": [{
                "producerId": "crl-observation",
                "predicateType": "https://cyclonedx.org/bom",
                "statementSha256": "sha256:" + "d" * 64,
            }],
        }
        manifest_sha = hashlib.sha256(
            self.signer.json_bytes(manifest)).hexdigest()
        member = [{
            "predicateType": "https://cyclonedx.org/bom",
            "producerId": "crl-observation",
            "statementSha256": "d" * 64,
        }]
        set_digest = hashlib.sha256(
            self.signer.json_bytes(member)).hexdigest()
        request = {
            "signingRequestId": "sreq-service-1",
            "ownerToken": "owner-1",
            "imageRef": f"{repo}@sha256:{digest}",
            "manifestSha256": manifest_sha,
            "setDigest": set_digest,
            "setDigestVersion": "v1",
            "manifest": manifest,
            "signerId": "signer-1",
            "publicKeySha256": "f" * 64,
            "predicateTypes": ["https://cyclonedx.org/bom"],
        }
        request["requestDigest"] = self.signer.request_digest(request)
        mismatch = copy.deepcopy(request)
        mismatch["signingRequestId"] = "sreq-service-bad-key"
        mismatch["requestDigest"] = self.signer.request_digest(mismatch)
        bad_state = self.signer.SignerState(str(
            Path(self.temp_dir.name) / "bad-key.db"))
        try:
            with self.assertRaises(self.signer.SignerStateError):
                self.signer.process_sign_manifest(mismatch, state=bad_state)
        finally:
            bad_state.close()

        public_sha = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(self.public_key),
             "-outform", "DER"],
            check=True, capture_output=True, timeout=30)
        public_sha_hex = hashlib.sha256(public_sha.stdout).hexdigest()
        request["publicKeySha256"] = public_sha_hex
        request["requestDigest"] = self.signer.request_digest(request)
        state = self.signer.get_state()
        result = self.signer.process_sign_manifest(request, state=state)
        self.assertEqual(result["status"], "object_persisted")
        self.assertEqual(result["legacyAttachStatus"], "not_requested")
        object_sha = result["signatureObjectSha256"]
        self.assertEqual(
            result["signedManifestUri"], f"/v1/signed-manifests/{object_sha}")
        self.assertEqual(result["setDigest"], set_digest)
        self.assertEqual(result["setDigestVersion"], "v1")
        self.assertEqual(result["signerId"], "signer-1")
        self.assertEqual(result["publicKeySha256"], public_sha_hex)
        raw = state.get_blob(object_sha)
        self.assertIsNotNone(raw)
        self.assertEqual(len(raw), result["signedManifestSizeBytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), object_sha)
        bundle = json.loads(raw.decode("utf-8"))
        self.assertEqual(
            bundle["mediaType"], "application/vnd.dev.sigstore.bundle.v0.3+json")
        self.assertNotIn(self.password, raw.decode("utf-8"))

        class CountingRunner:
            def __init__(self, delegate):
                self.delegate = delegate
                self.sign_calls = 0
                self.attach_calls = 0

            def sign(self, req):
                self.sign_calls += 1
                return self.delegate.sign(req)

            def is_attached(self, req, obj_sha):
                self.attach_calls += 1
                return False

            def attach(self, req, obj_sha, bundle):
                self.attach_calls += 1

        real_runner = self.signer.get_precise_runner()
        self.assertIsNotNone(real_runner)
        counter = CountingRunner(real_runner)
        replay = self.signer.process_sign_manifest(
            request, state=state, runner=counter)
        self.assertEqual(replay["signatureObjectSha256"], object_sha)
        self.assertEqual(counter.sign_calls, 0)
        self.assertEqual(counter.attach_calls, 0)

        conflict = copy.deepcopy(request)
        conflict["setDigest"] = "9" * 64
        conflict["requestDigest"] = self.signer.request_digest(conflict)
        with self.assertRaises(self.signer.SignerStateError) as ctx:
            self.signer.process_sign_manifest(conflict, state=state)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "signing_request_conflict")

        with mock.patch.dict(
                os.environ, {"SIGNER_PRECISE_MODE": ""}, clear=False):
            disabled = load_module(
                "signer_precise_disabled", SERVICES_DIR / "signer_service.py")
            try:
                disabled_request = copy.deepcopy(request)
                disabled_request["signingRequestId"] = "sreq-service-disabled"
                disabled_request["requestDigest"] = disabled.request_digest(
                    disabled_request)
                with self.assertRaises(disabled.SignerStateError) as ctx:
                    disabled.process_sign_manifest(disabled_request)
                self.assertEqual(ctx.exception.code, "precise_mode_unsupported")
                self.assertEqual(ctx.exception.status, 409)
            finally:
                disabled._close_state()

        with self.assertRaises(self.signer.SignerStateError) as ctx:
            state.put_blob("0" * 64, b"x" * (8 * 1024 * 1024 + 1))
        self.assertEqual(ctx.exception.status, 413)


class VerifierPreciseSettingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        temp = Path(cls.temp_dir.name)
        env = dict(os.environ)
        env["COSIGN_PASSWORD"] = "PHASE5_VERIFIER_KEY_PASSWORD_MARKER"
        subprocess.run(
            ["cosign", "generate-key-pair", "--output-key-prefix",
             str(temp / "cosign")],
            env=env, check=True, capture_output=True, text=True, timeout=60)
        cls.public_key = temp / "cosign.pub"
        result = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(cls.public_key),
             "-outform", "DER"],
            check=True, capture_output=True, timeout=30)
        cls.public_key_sha = hashlib.sha256(result.stdout).hexdigest()
        policy = json.loads(
            (TRUST_DIR / "trust-policy.example.json").read_text(
                encoding="utf-8"))
        policy["publicKeyPath"] = str(cls.public_key)
        cls.legacy_policy = temp / "legacy-policy.json"
        cls.legacy_policy.write_text(json.dumps(policy), encoding="utf-8")
        cls.precise_policy = temp / "precise-policy.json"
        cls.precise_policy.write_text(json.dumps({
            "publicKeyPath": str(cls.public_key),
            "signerId": "precise-signer",
            "publicKeySha256": cls.public_key_sha,
            "trustAnchorDigest": "a" * 64,
        }, sort_keys=True), encoding="utf-8")
        cls.environment = mock.patch.dict(os.environ, {
            "VERIFIER_TOKEN": "test-verifier-token",
            "TRUST_POLICY_PATH": str(cls.legacy_policy),
            "PRECISE_POLICY_PATH": str(cls.precise_policy),
        }, clear=False)
        cls.environment.start()
        cls.verifier = load_module(
            "verifier_precise_settings_test",
            SERVICES_DIR / "verifier_service.py")

    @classmethod
    def tearDownClass(cls):
        cls.environment.stop()
        cls.temp_dir.cleanup()

    def _settings(self, policy):
        temp_path = Path(self.temp_dir.name)
        path = temp_path / (
            "policy-" + hashlib.sha256(
                json.dumps(policy, sort_keys=True).encode()).hexdigest()[:12]
            + ".json")
        path.write_text(json.dumps(policy, sort_keys=True), encoding="utf-8")
        with mock.patch.dict(
                os.environ, {"PRECISE_POLICY_PATH": str(path)}, clear=False):
            return self.verifier.precise_settings(), path

    def test_requires_explicit_fields_and_actual_key_sha(self):
        valid = {
            "publicKeyPath": str(self.public_key),
            "signerId": "precise-signer",
            "publicKeySha256": self.public_key_sha,
            "trustAnchorDigest": "a" * 64,
        }
        settings, path = self._settings(valid)
        self.assertIsNotNone(settings)
        self.assertEqual(
            settings["precisePolicyDigest"],
            "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(settings["publicKeySha256"], self.public_key_sha)
        self.assertEqual(settings["trustAnchorDigest"], "a" * 64)
        self.assertNotEqual(settings["trustAnchorDigest"],
                            settings["precisePolicyDigest"])
        self.assertEqual(
            settings.get("publicKeyBytes"), self.public_key.read_bytes())
        for field in ("signerId", "publicKeySha256", "trustAnchorDigest",
                      "publicKeyPath"):
            missing = dict(valid)
            missing.pop(field)
            with self.subTest(field=field):
                self.assertIsNone(self._settings(missing)[0])
        self.assertIsNone(self._settings(
            dict(valid, publicKeySha256="b" * 64))[0])
        self.assertIsNone(self._settings(
            dict(valid, publicKeyPath=str(Path(self.temp_dir.name) / "no.pub"))
        )[0])
        changed = dict(valid, signerId="other-signer")
        settings2, path2 = self._settings(changed)
        self.assertNotEqual(settings["precisePolicyDigest"],
                            settings2["precisePolicyDigest"])
        with mock.patch.dict(os.environ, {"PRECISE_POLICY_PATH": ""},
                             clear=False):
            self.assertIsNone(self.verifier.precise_settings())


if __name__ == "__main__":
    unittest.main()
