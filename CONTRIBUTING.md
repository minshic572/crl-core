# Contributing to CRL Core

Thanks for your interest in CRL Core. The project is a small core implementation of a
multi-source software supply chain security evidence management platform. Please keep
changes focused, small, and backed by tests.

Start with the [developer guide (中文)](docs/DEVELOPER-GUIDE.md) for a code map, a runnable example, and extension points.

## Development setup

Requirements:

- Python 3.11 or 3.13
- Node.js (for the static UI test harness)
- OpenSSL (used by the sign/verify test helpers)

No third-party Python packages are required for the standard library test suite.
`pytest` is optional and used for the additional test runner.

```bash
python3.11 -m unittest discover -s tests -v
python3.13 -m unittest discover -s tests -v
python3.11 -m pytest -q -rs
python3.11 -m compileall -q crl tests
node --check crl/static/app-core.js && node --check crl/static/app.js
git diff --check
```

The full unittest suite takes about five minutes per Python version. Before opening a
pull request, run the targeted tests for the code you changed; maintainers may run the
full matrix before merging.

## Design and engineering rules

Read these first:

- `AGENTS.md` — engineering boundaries, coding rules, test and delivery rules
- `PRODUCT-SCOPE.md` / `CORE-DOMAIN-MODEL.md` — product and domain contracts
- `docs/ARCHITECTURE.md` / `docs/TERMINOLOGY.md` / `docs/LEGACY-COMPATIBILITY.md` —
  public architecture, glossary, and legacy compatibility overview
- `docs/TEST-EVIDENCE-STANDARD.md` — required test evidence for bug fixes and
  security protections

Key boundaries to preserve:

- Raw evidence objects are facts; SQLite/UI projections are rebuildable.
- Stable identity is Repository URI, full Commit SHA, full OCI Digest, or content
  SHA-256 — never tags, branches, prefixes, or provider-private IDs.
- `scope_repositories` is the sole repository authorization authority; HTTP request
  threads parse, validate, and enqueue Operations, while Worker executes long-running
  work and writes business state (with the documented read-only `/scope` exception).
- Never delete history or introduce silent delete semantics.
- `unknown` is not `absent`; observed/verified/policy-accepted/operation-success are
  separate states.
- Never put secrets, credentials, tokens, or real provider responses into tests,
  fixtures, logs, issue reports, or pull requests.

## Bug fixes and verification

For bug fixes and new protections, follow `docs/TEST-EVIDENCE-STANDARD.md`: reproduce
the failure before fixing it when possible, add a regression test that would fail
without the protection, and record the commands and results in the pull request.
Keep changes that preserve behavior separate from semantic changes when practical.

## Commit and license sign-off (DCO)

This project uses the Developer Certificate of Origin (DCO), version 1.1, instead of a
CLA. Sign off every commit:

```bash
git commit -s -m "area: concise summary"
```

The sign-off certifies you have the right to submit the contribution under the
project license:

```text
Signed-off-by: Your Name <you@example.com>
```

By contributing, you agree that your contributions are licensed under the Apache
License, Version 2.0 (see `LICENSE`).

## Pull requests

- Keep one logical change per pull request when practical.
- Describe the problem, the change, and the tests you ran (exact commands and results).
- Link related issues and call out any intentional compatibility or behavior changes.
- Update documentation when behavior or public interfaces change.
- Do not include generated files, runtime state, local configuration, or unrelated
  untracked files.
- Be respectful and constructive in reviews and discussions.

## Security reports

Do not open a public issue for suspected vulnerabilities. Follow `SECURITY.md` to
report privately through GitHub Security Advisories.
