# Independent Signer and Verifier

These services separate the Cosign private key and trust decision from the
ordinary Build Runner.

## Trust boundaries

- The Build Job sends an immutable OCI reference and three evidence predicates.
- The Signer validates the repository allowlist, exact predicate set, Evidence
  Manifest subject, and manifest SHA-256 before using the private key.
- The private key is mounted only into `crl-signer`.
- The Verifier mounts only the reviewed public key and
  `trust/trust-policy.json`.
- Neither service receives the host Docker Socket.
- The Verifier independently requires the image signature, CycloneDX
  attestation, Trivy vulnerability attestation, SLSA v1 provenance, and
  Evidence Manifest attestation.

The service tokens authorize API use but do not expose the private key. At the
current lab stage, branch protection and the signer repository allowlist remain
part of the authorization boundary. A later phase can replace this with
workload identity or a policy-aware signing broker.

## Provisioning

1. Generate or import the platform signing key into
   `secrets/cosign.key`. Keep mode `0600`.
2. Provision the corresponding reviewed public key out of band. This
   repository ships only a non-real example under
   `trust-example/cosign.pub.example`; the real public key is provided
   externally and must not be committed.
3. Copy `.env.example` to `.env`, set mode `0600`, and configure distinct
   random API tokens plus a project-scoped Harbor Robot Account.
4. Configure the application repository with `CRL_SIGNER_TOKEN` and
   `CRL_VERIFIER_TOKEN`. These are service authorization tokens, not signing
   key material.
5. Start the services:

   ```sh
   docker compose -f trust-services/docker-compose.yml up -d
   ```

6. Verify:

   ```sh
   curl --fail http://localhost:4960/healthz
   curl --fail http://localhost:4961/healthz
   ```

The current Trust Policy explicitly allows the local HTTP Harbor endpoint and
signatures without a transparency log. This is an isolated-lab compatibility
setting.
