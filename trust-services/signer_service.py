#!/usr/bin/env python3

import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


IMAGE_REF_PATTERN = re.compile(
    r"^[a-zA-Z0-9._:-]+/[a-zA-Z0-9._/-]+@sha256:[0-9a-f]{64}$"
)
EVIDENCE_PREDICATE_TYPE = (
    "https://cyberresilience.local/attestations/evidence-manifest/v1"
)
CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE = (
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1"
)
# Name of the single narrow CRL Observation manifest attestation.
CRL_OBSERVATION_MANIFEST_NAME = "crl-observation-manifest"
REQUIRED_ATTESTATIONS = {
    "image-sbom": "cyclonedx",
    "build-provenance": "slsaprovenance1",
    "image-vulnerability": "vuln",
    "evidence-manifest": EVIDENCE_PREDICATE_TYPE,
}


def required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"required environment variable is empty: {name}")
    return value


SIGNER_TOKEN = required_env("SIGNER_TOKEN")
PRIVATE_KEY_PATH = Path(
    os.environ.get("COSIGN_PRIVATE_KEY_PATH", "/run/secrets/cosign.key")
)
ALLOWED_IMAGE_PREFIX = required_env("ALLOWED_IMAGE_PREFIX")
MAX_REQUEST_BYTES = int(os.environ.get("MAX_REQUEST_BYTES", str(20 * 1024 * 1024)))
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "4960"))

if not PRIVATE_KEY_PATH.is_file():
    raise RuntimeError(f"Cosign private key is missing: {PRIVATE_KEY_PATH}")


def json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def validate_image_ref(image_ref: Any) -> str:
    if not isinstance(image_ref, str) or not IMAGE_REF_PATTERN.fullmatch(image_ref):
        raise ValueError("imageRef must be an immutable sha256 OCI reference")
    if not image_ref.startswith(ALLOWED_IMAGE_PREFIX):
        raise ValueError("imageRef is outside the signer allowlist")
    return image_ref


def validate_evidence_subject(evidence: dict[str, Any], image_ref: str) -> None:
    subjects = evidence.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise ValueError("evidence manifest must contain exactly one subject")

    subject = subjects[0]
    digest = subject.get("digest", {}).get("sha256")
    image_name, image_digest = image_ref.rsplit("@sha256:", 1)
    if subject.get("name") != image_name or digest != image_digest:
        raise ValueError("evidence manifest subject does not match imageRef")


def validate_attestations(request: dict[str, Any], image_ref: str) -> list[dict[str, Any]]:
    attestations = request.get("attestations")
    if not isinstance(attestations, list):
        raise ValueError("attestations must be an array")

    by_name: dict[str, dict[str, Any]] = {}
    for attestation in attestations:
        if not isinstance(attestation, dict):
            raise ValueError("each attestation must be an object")
        name = attestation.get("name")
        predicate_type = attestation.get("type")
        predicate = attestation.get("predicate")
        if name == CRL_OBSERVATION_MANIFEST_NAME:
            if predicate_type != CRL_OBSERVATION_MANIFEST_PREDICATE_TYPE:
                raise ValueError(f"unexpected predicate type for {name}")
        elif name not in REQUIRED_ATTESTATIONS:
            raise ValueError(f"unsupported attestation name: {name}")
        if name in by_name:
            raise ValueError(f"duplicate attestation name: {name}")
        if name != CRL_OBSERVATION_MANIFEST_NAME:
            if predicate_type != REQUIRED_ATTESTATIONS[name]:
                raise ValueError(f"unexpected predicate type for {name}")
        if not isinstance(predicate, dict):
            raise ValueError(f"predicate for {name} must be an object")
        by_name[name] = attestation

    if CRL_OBSERVATION_MANIFEST_NAME in by_name:
        if set(by_name) != {CRL_OBSERVATION_MANIFEST_NAME}:
            raise ValueError("request does not contain the exact required attestation set")
        evidence = by_name[CRL_OBSERVATION_MANIFEST_NAME]["predicate"]
        validate_evidence_subject(evidence, image_ref)
    elif set(by_name) != set(REQUIRED_ATTESTATIONS):
        raise ValueError("request does not contain the exact required attestation set")
    else:
        evidence = by_name["evidence-manifest"]["predicate"]
        validate_evidence_subject(evidence, image_ref)

    expected_manifest_hash = request.get("evidenceManifestCanonicalSha256")
    actual_manifest_hash = hashlib.sha256(json_bytes(evidence)).hexdigest()
    if not hmac.compare_digest(str(expected_manifest_hash), actual_manifest_hash):
        raise ValueError("evidence manifest SHA-256 does not match the request")

    if CRL_OBSERVATION_MANIFEST_NAME in by_name:
        return [by_name[CRL_OBSERVATION_MANIFEST_NAME]]
    return [by_name[name] for name in REQUIRED_ATTESTATIONS]


def run_cosign(arguments: list[str]) -> None:
    subcommand, *subcommand_arguments = arguments
    command = [
        "cosign",
        subcommand,
        "--allow-http-registry",
        "--use-signing-config=false",
    ]
    # Neither image signatures nor attestations may depend on the public
    # Sigstore transparency log (rekor).  The fixed Trust Policy already sets
    # ignoreTransparencyLog=true, so verification never consults Rekor.
    if subcommand in ("sign", "attest"):
        command.append("--tlog-upload=false")
    command.extend(subcommand_arguments)
    subprocess.run(
        command,
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
    )


def log_cosign_error(error: subprocess.CalledProcessError) -> None:
    stderr = (error.stderr or "").replace("\r", "\n")
    stderr = "".join(
        character if character == "\n" or character.isprintable() else "?"
        for character in stderr
    )
    stderr = stderr.replace(str(PRIVATE_KEY_PATH), "<cosign-key>")
    stderr = stderr[:512]
    print(
        (
            "Signer cosign command failed: "
            f"subcommand={error.cmd[1] if len(error.cmd) > 1 else 'unknown'} "
            f"exit={error.returncode} stderr={stderr!r}"
        ),
        flush=True,
    )


class SignerHandler(BaseHTTPRequestHandler):
    server_version = "CRLSigner/1.0"

    def log_message(self, format_string: str, *args: Any) -> None:
        print(
            f"{self.client_address[0]} - {format_string % args}",
            flush=True,
        )

    def send_json(self, status: HTTPStatus, value: dict[str, Any]) -> None:
        payload = json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def authorized(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {SIGNER_TOKEN}"
        return hmac.compare_digest(supplied, expected)

    def do_GET(self) -> None:
        if self.path != "/healthz":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self.send_json(
            HTTPStatus.OK,
            {
                "status": "ok",
                "service": "crl-signer",
                "keyStorage": "service-only",
            },
        )

    def do_POST(self) -> None:
        if self.path != "/v1/sign":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                raise ValueError("invalid request size")
            request = json.loads(self.rfile.read(content_length))
            if not isinstance(request, dict):
                raise ValueError("request body must be an object")

            image_ref = validate_image_ref(request.get("imageRef"))
            attestations = validate_attestations(request, image_ref)

            run_cosign(
                [
                    "sign",
                    "--yes",
                    "--key",
                    str(PRIVATE_KEY_PATH),
                    image_ref,
                ]
            )

            signed_attestations: list[dict[str, str]] = []
            with tempfile.TemporaryDirectory(prefix="crl-signer-") as temp_dir:
                temp_path = Path(temp_dir)
                for attestation in attestations:
                    predicate_path = temp_path / f"{attestation['name']}.json"
                    predicate_path.write_bytes(json_bytes(attestation["predicate"]))
                    run_cosign(
                        [
                            "attest",
                            "--yes",
                            "--key",
                            str(PRIVATE_KEY_PATH),
                            "--type",
                            attestation["type"],
                            "--predicate",
                            str(predicate_path),
                            image_ref,
                        ]
                    )
                    signed_attestations.append(
                        {
                            "name": attestation["name"],
                            "predicateType": attestation["type"],
                        }
                    )

            self.send_json(
                HTTPStatus.OK,
                {
                    "status": "signed",
                    "imageRef": image_ref,
                    "attestations": signed_attestations,
                },
            )
        except ValueError as error:
            print(f"Signer rejected request: {error}", flush=True)
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except json.JSONDecodeError:
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )
        except subprocess.CalledProcessError as error:
            log_cosign_error(error)
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )
        except subprocess.TimeoutExpired:
            print("Signer cosign command timed out", flush=True)
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "signing operation failed"},
            )


def main() -> None:
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), SignerHandler)
    print(f"CRL signer listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
