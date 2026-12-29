from __future__ import annotations

import unittest
from types import SimpleNamespace

from crl.dispatch_config import validate_dispatch


def _adapter(id="gitea-main", kind="gitea"):
    return SimpleNamespace(id=id, kind=kind)


def _target(
    *,
    key="gitea:acme/app",
    kind="source_repository",
    application="acme-app",
    adapter="gitea-main",
    owner="acme",
    repository="app",
):
    return SimpleNamespace(
        key=key,
        kind=kind,
        application=application,
        adapter=adapter,
        source_locator=SimpleNamespace(owner=owner, repository=repository),
        oci_locator=None,
    )


def _repo(**overrides):
    base = {
        "application_slug": "acme-app",
        "owner": "acme",
        "repository": "app",
        "source_security_workflow": "security.yml",
        "trusted_build_workflow": "build.yml",
        "ref": "main",
        "use_revision_ref": False,
    }
    base.update(overrides)
    return base


def _value(repositories=None, *, enabled=True, timeout_seconds=30):
    return {
        "enabled": enabled,
        "timeout_seconds": timeout_seconds,
        "repositories": [_repo()] if repositories is None else repositories,
    }


class ValidateDispatchTests(unittest.TestCase):
    def test_unconfigured_returns_empty_tuple(self):
        self.assertEqual(validate_dispatch(None, [], []), ())

    def test_disabled_returns_empty_tuple_after_validation(self):
        result = validate_dispatch(
            _value(enabled=False), [_adapter()], [_target()],
        )
        self.assertEqual(result, ())

    def test_disabled_without_adapter_or_repositories_is_empty(self):
        value = {"enabled": False, "timeout_seconds": 30, "repositories": []}
        self.assertEqual(validate_dispatch(value, [], []), ())

    def test_enabled_returns_normalized_tuple(self):
        result = validate_dispatch(
            _value(repositories=[_repo(owner=" acme ", ref=" main ")]),
            [_adapter()],
            [_target()],
        )
        self.assertEqual(result, ({
            "application_slug": "acme-app",
            "owner": "acme",
            "repository": "app",
            "source_security_workflow": "security.yml",
            "trusted_build_workflow": "build.yml",
            "ref": "main",
            "use_revision_ref": False,
        },))
        self.assertIsInstance(result, tuple)

    def test_use_revision_ref_is_preserved(self):
        result = validate_dispatch(
            _value(repositories=[_repo(use_revision_ref=True)]),
            [_adapter()],
            [_target()],
        )
        self.assertTrue(result[0]["use_revision_ref"])

    def test_non_dict_value_rejected(self):
        with self.assertRaises(ValueError):
            validate_dispatch([], [_adapter()], [_target()])

    def test_unknown_keys_rejected_without_leaking_key(self):
        secret = "token=super-secret-value"
        value = _value()
        value[secret] = True
        with self.assertRaises(ValueError) as ctx:
            validate_dispatch(value, [_adapter()], [_target()])
        self.assertNotIn(secret, str(ctx.exception))

        repo = _repo()
        repo[secret] = True
        with self.assertRaises(ValueError) as ctx:
            validate_dispatch(
                _value(repositories=[repo]), [_adapter()], [_target()],
            )
        self.assertNotIn(secret, str(ctx.exception))

    def test_enabled_and_revision_ref_require_real_bools(self):
        for bad in (1, "true", None):
            value = _value()
            value["enabled"] = bad
            with self.assertRaises(ValueError):
                validate_dispatch(value, [_adapter()], [_target()])
            with self.assertRaises(ValueError):
                validate_dispatch(
                    _value(repositories=[_repo(use_revision_ref=bad)]),
                    [_adapter()],
                    [_target()],
                )

    def test_timeout_requires_integer_in_bounds(self):
        for bad in (None, True, "30", 4.0, 4, 301):
            value = _value()
            if bad is None:
                del value["timeout_seconds"]
            else:
                value["timeout_seconds"] = bad
            with self.assertRaises(ValueError):
                validate_dispatch(value, [_adapter()], [_target()])

        for good in (5, 300):
            value = _value()
            value["timeout_seconds"] = good
            self.assertEqual(
                len(validate_dispatch(value, [_adapter()], [_target()])), 1,
            )

    def test_repositories_bounds_and_type(self):
        with self.assertRaises(ValueError):
            validate_dispatch(
                _value(repositories={}), [_adapter()], [_target()],
            )
        with self.assertRaises(ValueError):
            validate_dispatch(
                _value(repositories=[_repo() for _ in range(101)]),
                [_adapter()],
                [_target()],
            )
        with self.assertRaises(ValueError):
            validate_dispatch(
                _value(repositories=["not-an-object"]),
                [_adapter()],
                [_target()],
            )

    def test_requires_unique_gitea_adapter(self):
        with self.assertRaises(ValueError):
            validate_dispatch(_value(), [], [_target()])
        with self.assertRaises(ValueError):
            validate_dispatch(
                _value(),
                [_adapter("gitea-a"), _adapter("gitea-b")],
                [_target(adapter="gitea-a")],
            )

    def test_requires_explicit_same_adapter_source_target(self):
        cases = [
            ([], [_target()]),
            ([_adapter()], []),
            ([_adapter()], [_target(kind="oci_repository")]),
            ([_adapter()], [_target(adapter="other-gitea")]),
            ([_adapter()], [_target(owner="other")]),
            ([_adapter()], [_target(repository="other")]),
            ([_adapter()], [_target(application="other-app")]),
        ]
        for adapters, targets in cases:
            with self.subTest(adapters=adapters, targets=targets):
                with self.assertRaises(ValueError):
                    validate_dispatch(_value(), adapters, targets)

    def test_duplicate_target_match_is_rejected(self):
        targets = [_target(), _target(key="gitea:acme/app-alt")]
        with self.assertRaises(ValueError):
            validate_dispatch(_value(), [_adapter()], targets)

    def test_duplicate_repository_rejected(self):
        with self.assertRaises(ValueError):
            validate_dispatch(
                _value(repositories=[_repo(), _repo()]),
                [_adapter()],
                [_target()],
            )

    def test_segment_and_field_validation(self):
        bad_values = {
            "application_slug": "bad/app",
            "owner": "bad\\owner",
            "repository": "bad\x01repo",
            "source_security_workflow": "",
            "trusted_build_workflow": "a/b.yml",
            "ref": "x" * 129,
        }
        for field, bad in bad_values.items():
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    validate_dispatch(
                        _value(repositories=[_repo(**{field: bad})]),
                        [_adapter()],
                        [_target()],
                    )
        repo = _repo()
        del repo["ref"]
        with self.assertRaises(ValueError):
            validate_dispatch(
                _value(repositories=[repo]), [_adapter()], [_target()],
            )

    def test_secret_like_values_rejected_without_leaking_value(self):
        secret_refs = (
            "ghp_" + "a" * 32,
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
            "refs/heads/please-use-my-access-token-here",
        )
        for secret in secret_refs:
            with self.subTest(secret_kind=secret[:4]):
                with self.assertRaises(ValueError) as ctx:
                    validate_dispatch(
                        _value(repositories=[_repo(ref=secret)]),
                        [_adapter()],
                        [_target()],
                    )
                self.assertNotIn(secret, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
