# trust-example (non-real trust materials)

This directory holds **example only** trust material for the independent
Signer/Verifier services in `trust-services/`. Nothing here is a real trust
anchor.

- `cosign.pub.example` — an explicitly non-real placeholder. It is **not** a
  public key, is **not** derived from any platform key, and must **never** be
  used to verify real artifacts.
- `trust-policy.example.json` — an example Trust Policy whose shape matches
  what `verifier_service.py` reads (`publicKeyPath`,
  `allowedImagePrefixes`, `requiredAttestations`, optional
  `allowHttpRegistry` / `ignoreTransparencyLog`). It is marked `example: true`
  and its `publicKeyPath` points at the container path `/trust/cosign.pub`.

These files are **not** copied from `supply-chain-actions/trust` or any other
real platform key store.

## Behavior with these examples

`docker-compose.yml` maps the example files onto the paths the Verifier
expects inside the container:

```yaml
- ./trust-example/trust-policy.example.json:/trust/trust-policy.json:ro
- ./trust-example/cosign.pub.example:/trust/cosign.pub:ro
```

The Verifier starts (the Trust Policy and the key file exist), but it cannot
verify any real artifact, because the example key is not a real trust anchor.
That is intentional: this directory only demonstrates wiring.

## Provisioning real trust material

1. Provision the reviewed platform public key out of band and mount it at the
   path in `publicKeyPath` (`/trust/cosign.pub` by default).
2. Write a real Trust Policy (same shape as the example) and mount it at
   `/trust/trust-policy.json`.
3. Never commit real key material or real Trust Policies to this repository.
