# Security Policy

## Supported versions

CRL Core is currently in an early public preview (`0.1` line). Security fixes are
applied to the `main` branch; no long-term support branches are declared yet.

## Reporting a vulnerability

Please report suspected security vulnerabilities **privately** using GitHub's
private vulnerability reporting:

1. Open the repository on GitHub.
2. Go to the **Security** tab and choose **Report a vulnerability** (GitHub Security
   Advisories).
3. Include:
   - affected commit or version;
   - a clear description of the impact and attack path;
   - minimal reproduction steps or a synthetic proof of concept;
   - any suggested mitigation.

Do **not** open a public issue for a vulnerability. Do not include real secrets,
tokens, credentials, personal data, or production provider responses in reports,
reproductions, logs, or screenshots.

## Scope

In scope:

- the CRL Core code in `crl/`, `migrations/`, and `trust-services/`;
- authorization and scope boundaries (`scope_repositories`), Worker/API request
  separation, Operation/lease handling, and secret redaction boundaries;
- object storage, evidence import, signature/verification handling, and the read-only
  API/UI.

Out of scope for this repository:

- vulnerabilities in third-party dependencies, registries, code hosts, scanners, or
  signing tools (report them to the respective upstream projects);
- findings that require an operator to deliberately enable insecure local example
  configuration or expose local example credentials;
- deployment-specific infrastructure outside this repository's configuration
  surface.

## Handling and disclosure

Maintainers review reports on a best-effort basis and will coordinate a fix and a
disclosure timeline with the reporter. Please allow reasonable time for a fix before
public disclosure. This project does not provide a bug bounty or a guaranteed response
SLA.
