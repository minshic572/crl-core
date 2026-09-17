#!/usr/bin/env python3

import hashlib
import hmac
import json
import os
import re
import subprocess
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


IMAGE_REF_PATTERN = re.compile(
    r"^[a-zA-Z0-9._:-]+/[a-zA-Z0-9._/-]+@sha256:[0-9a-f]{64}$"
)


def required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"required environment variable is empty: {name}")
    return value


VERIFIER_TOKEN = required_env("VERIFIER_TOKEN")
TRUST_POLICY_PATH = Path(
    os.environ.get("TRUST_POLICY_PATH", "/trust/trust-policy.json")
)
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "4961"))
MAX_REQUEST_BYTES = int(os.environ.get("MAX_REQUEST_BYTES", str(64 * 1024)))

if not TRUST_POLICY_PATH.is_file():
    raise RuntimeError(f"Trust Policy is missing: {TRUST_POLICY_PATH}")

TRUST_POLICY_BYTES = TRUST_POLICY_PATH.read_bytes()
TRUST_POLICY = json.loads(TRUST_POLICY_BYTES)
TRUST_POLICY_DIGEST = "sha256:" + hashlib.sha256(TRUST_POLICY_BYTES).hexdigest()
PUBLIC_KEY_PATH = Path(TRUST_POLICY["publicKeyPath"])
ALLOWED_IMAGE_PREFIXES = tuple(TRUST_POLICY["allowedImagePrefixes"])
REQUIRED_ATTESTATIONS = tuple(TRUST_POLICY["requiredAttestations"])
ALLOW_HTTP_REGISTRY = bool(TRUST_POLICY.get("allowHttpRegistry", False))
IGNORE_TRANSPARENCY_LOG = bool(
    TRUST_POLICY.get("ignoreTransparencyLog", False)
)

if not PUBLIC_KEY_PATH.is_file():
    raise RuntimeError(f"trusted Cosign public key is missing: {PUBLIC_KEY_PATH}")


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
    if not image_ref.startswith(ALLOWED_IMAGE_PREFIXES):
        raise ValueError("imageRef is outside the Trust Policy allowlist")
    return image_ref


def parse_cosign_json(output: str) -> list[Any]:
    decoder = json.JSONDecoder()
    values: list[Any] = []
    offset = 0

    while offset < len(output):
        while offset < len(output) and output[offset].isspace():
            offset += 1
        if offset >= len(output):
            break

        value, offset = decoder.raw_decode(output, offset)
        if isinstance(value, list):
            values.extend(value)
        else:
            values.append(value)

    return values


class TrustPolicyNotSatisfied(Exception):
    """Raised when the artifact is in scope but does not satisfy the fixed
    Trust Policy (missing trusted signature or a required attestation)."""


def run_cosign(arguments: list[str]) -> list[Any]:
    subcommand, *subcommand_arguments = arguments
    command = ["cosign", subcommand]
    if ALLOW_HTTP_REGISTRY:
        command.append("--allow-http-registry")
    if IGNORE_TRANSPARENCY_LOG:
        command.append("--insecure-ignore-tlog")
    command.extend(subcommand_arguments)

    result = subprocess.run(
        command,
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
    )
    return parse_cosign_json(result.stdout)


class VerifierHandler(BaseHTTPRequestHandler):
    server_version = "CRLVerifier/1.0"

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
        expected = f"Bearer {VERIFIER_TOKEN}"
        return hmac.compare_digest(supplied, expected)

    def do_GET(self) -> None:
        if self.path != "/healthz":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self.send_json(
            HTTPStatus.OK,
            {
                "status": "ok",
                "service": "crl-verifier",
                "trustPolicyDigest": TRUST_POLICY_DIGEST,
            },
        )

    def do_POST(self) -> None:
        if self.path != "/v1/verify":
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

            signatures = run_cosign(
                [
                    "verify",
                    "--key",
                    str(PUBLIC_KEY_PATH),
                    "--output",
                    "json",
                    image_ref,
                ]
            )
            if not isinstance(signatures, list) or not signatures:
                raise TrustPolicyNotSatisfied(
                    "no trusted image signature was found"
                )

            verified_attestations: list[dict[str, Any]] = []
            for requirement in REQUIRED_ATTESTATIONS:
                predicate_type = requirement["predicateType"]
                attestations = run_cosign(
                    [
                        "verify-attestation",
                        "--key",
                        str(PUBLIC_KEY_PATH),
                        "--type",
                        predicate_type,
                        "--output",
                        "json",
                        image_ref,
                    ]
                )
                if not isinstance(attestations, list) or not attestations:
                    raise TrustPolicyNotSatisfied(
                        f"required attestation was not found: {predicate_type}"
                    )
                verified_attestations.append(
                    {
                        "name": requirement["name"],
                        "predicateType": predicate_type,
                        "count": len(attestations),
                    }
                )

            self.send_json(
                HTTPStatus.OK,
                {
                    "status": "verified",
                    "imageRef": image_ref,
                    "signatureCount": len(signatures),
                    "attestations": verified_attestations,
                    "trustPolicyDigest": TRUST_POLICY_DIGEST,
                },
            )
        except TrustPolicyNotSatisfied as error:
            self.send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {
                    "error": str(error),
                    "trustPolicyDigest": TRUST_POLICY_DIGEST,
                },
            )
        except ValueError as error:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except (
            json.JSONDecodeError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
        ):
            self.send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {
                    "error": "artifact did not satisfy the fixed Trust Policy",
                    "trustPolicyDigest": TRUST_POLICY_DIGEST,
                },
            )


def main() -> None:
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), VerifierHandler)
    print(f"CRL verifier listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
