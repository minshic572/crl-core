"""Source/CI v2 collector-role assembly acceptance (Task B2).

Proves that a host-harbor-shaped configuration declaring ``builtin.github.v1``
and ``builtin.gitea.v1`` is resolved and constructed by the configuration-v2
collector role:

- ``validate_and_build_config_v2`` accepts the four-adapter document;
- ``assemble_for_role(doc, ROLE_COLLECTOR, resolver)`` resolves the exact
  bearer selectors and produces the GitHub (Source/CI) and Gitea descriptors;
- the retained factories ``build_github_binding`` / ``build_gitea_binding``
  construct the runtime bindings from the frozen document (injected fake
  transports; no network and no external components).

Authorization semantics are unchanged: this test only exercises config
assembly, not scope authorization (which remains ``scope_repositories``-only).
"""

from __future__ import annotations

import json
import unittest

from crl.adapters.capabilities import AdapterKind
from crl.adapters.github_v2_factory import build_github_binding
from crl.adapters.gitea_v2_factory import build_gitea_binding
from crl.config_v2 import ConfigV2Error, validate_and_build_config_v2
from crl.config_v2_assembly import (
    DictSecretResolver,
    ROLE_COLLECTOR,
    assemble_for_role,
    build_v2_descriptor,
)

_GITHUB_TOKEN = "CRL_GITHUB_READ_TOKEN"
_GITEA_TOKEN = "CRL_GITEA_READ_TOKEN"


def _host_harbor_shaped_config() -> dict:
    """The host-harbor shape: GitHub + Gitea Source/CI + Harbor + generic OCI."""
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1", "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 15, "max_response_bytes": 1048576,
            "max_pages": 20, "page_size": 50, "max_attempts": 3,
        },
        "adapters": [
            {
                "id": "github.default",
                "implementation": "builtin.github.v1",
                "api_origin": "https://api.github.com",
                "ui_origin": "https://github.com",
                "credential": {"type": "bearer_env", "token_env": _GITHUB_TOKEN},
            },
            {
                "id": "gitea.default",
                "implementation": "builtin.gitea.v1",
                "api_origin": "http://127.0.0.1:3000",
                "ui_origin": "http://127.0.0.1:3000",
                "credential": {"type": "bearer_env", "token_env": _GITEA_TOKEN},
            },
            {
                "id": "harbor.registry",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": "http://harbor.crl:5080",
                "allow_http": True,
                "registry_credential": {
                    "type": "basic_env",
                    "username_env": "OCI_REGISTRY_USERNAME",
                    "password_env": "OCI_REGISTRY_PASSWORD",
                },
                "token_realms": [],
            },
            {
                "id": "harbor.inventory",
                "implementation": "builtin.harbor.v1",
                "registry_origin": "http://harbor.crl:5080",
                "allow_http": True,
                "registry_credential": {
                    "type": "basic_env",
                    "username_env": "OCI_REGISTRY_USERNAME",
                    "password_env": "OCI_REGISTRY_PASSWORD",
                },
            },
        ],
        "applications": [{"slug": "harbor.crl:5080/example", "display_name": "Example"}],
        "targets": [
            {
                "key": "github:app", "kind": "source_repository",
                "application": "harbor.crl:5080/example", "adapter": "github.default",
                "locator": {"owner": "octocat", "repository": "Hello-World"},
            },
            {
                "key": "gitea:app", "kind": "source_repository",
                "application": "harbor.crl:5080/example", "adapter": "gitea.default",
                "locator": {"owner": "admin", "repository": "target-v3-cicd"},
            },
            {
                "key": "harbor:app", "kind": "oci_repository",
                "application": "harbor.crl:5080/example", "adapter": "harbor.registry",
                "locator": {
                    "repository": "example/app", "tags": ["stable"],
                    "digests": [], "include_index_children": False,
                    "max_index_children": 16,
                },
                "evidence_sources": [{"adapter": "harbor.registry"}],
                "verification_bindings": [],
            },
        ],
        "verification_policies": [],
    }


class _RecordingTransport:
    def __init__(self) -> None:
        self.gitea_tokens: list[str] = []

    def authorize_gitea(self, token: str) -> None:
        self.gitea_tokens.append(token)


class CollectorRoleAssemblyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = _host_harbor_shaped_config()
        self.doc = validate_and_build_config_v2(self.raw)
        self.resolver = DictSecretResolver({
            _GITHUB_TOKEN: "gh-canary",
            _GITEA_TOKEN: "gitea-canary",
            "OCI_REGISTRY_USERNAME": "robot",
            "OCI_REGISTRY_PASSWORD": "robot-secret",
        })

    def test_validator_resolves_both_source_ci_implementations(self) -> None:
        implementations = {
            a.id: (a.kind, a.implementation) for a in self.doc.adapters
        }
        self.assertEqual(
            implementations["github.default"], ("github", "builtin.github.v1"))
        self.assertEqual(
            implementations["gitea.default"], ("gitea", "builtin.gitea.v1"))

    def test_collector_role_resolves_and_constructs_descriptors(self) -> None:
        asm = assemble_for_role(self.doc, ROLE_COLLECTOR, self.resolver)
        by_id = {d.adapter_id: d for d in asm.descriptors}
        self.assertIn("github.default", by_id)
        self.assertIn("gitea.default", by_id)
        self.assertEqual(by_id["github.default"].implementation,
                         "builtin.github.v1")
        self.assertEqual(by_id["gitea.default"].implementation,
                         "builtin.gitea.v1")
        self.assertIn(AdapterKind.SOURCE, by_id["github.default"].kinds)
        self.assertIn(AdapterKind.CI, by_id["github.default"].kinds)
        # The collector role resolves the Source/CI bearers and the registry pair.
        self.assertLessEqual(
            {_GITHUB_TOKEN, _GITEA_TOKEN}, set(asm.secrets.selectors))

    def test_collector_role_fails_closed_on_missing_source_ci_selector(
        self,
    ) -> None:
        with self.assertRaises(ConfigV2Error) as ctx:
            assemble_for_role(
                self.doc, ROLE_COLLECTOR, DictSecretResolver(
                    {"OCI_REGISTRY_USERNAME": "robot",
                     "OCI_REGISTRY_PASSWORD": "robot-secret"}))
        self.assertIn("config_v2_role_secret_missing", str(ctx.exception))

    def test_github_factory_constructs_binding(self) -> None:
        binding = build_github_binding(
            self.doc, self.doc.adapter_by_id["github.default"],
            self.doc.target_by_key["github:app"], self.resolver,
            transport=_RecordingTransport(),
        )
        self.assertEqual(binding.target_key, "github:app")
        self.assertEqual(binding.descriptor.implementation,
                         "builtin.github.v1")
        self.assertEqual(
            binding.descriptor,
            build_v2_descriptor(self.doc.adapter_by_id["github.default"]))
        self.assertTrue(binding.registry._frozen)

    def test_gitea_factory_constructs_binding_and_authorizes(self) -> None:
        transport = _RecordingTransport()
        binding = build_gitea_binding(
            self.doc, self.doc.adapter_by_id["gitea.default"],
            self.doc.target_by_key["gitea:app"], self.resolver,
            transport=transport,
        )
        self.assertEqual(binding.target_key, "gitea:app")
        self.assertEqual(binding.descriptor.implementation, "builtin.gitea.v1")
        self.assertEqual(transport.gitea_tokens, ["gitea-canary"])
        self.assertTrue(binding.registry._frozen)

    def test_github_factory_rejects_cross_adapter_target(self) -> None:
        from crl.adapters.github_v2_factory import GitHubV2AssemblyError
        with self.assertRaises(GitHubV2AssemblyError):
            build_github_binding(
                self.doc, self.doc.adapter_by_id["github.default"],
                self.doc.target_by_key["gitea:app"], self.resolver,
                transport=_RecordingTransport(),
            )


if __name__ == "__main__":
    unittest.main()
