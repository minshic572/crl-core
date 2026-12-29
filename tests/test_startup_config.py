import hashlib
import os
import unittest
from pathlib import Path
from unittest import mock

from crl import config


class LoadStartupConfigTests(unittest.TestCase):
    def test_single_read_and_raw_digest(self) -> None:
        payload = b'{"config_version": 2}'
        with (
            mock.patch.dict(os.environ, CRL_CONFIG="startup.json"),
            mock.patch("builtins.open", mock.mock_open(read_data=payload)) as source,
            mock.patch.object(config, "validate_and_build_config_v2") as build,
        ):
            loaded, digest, raw = config.load_startup_config(None)
            source.assert_called_once_with("startup.json", "rb")
            source().read.assert_called_once_with(config._MAX_STARTUP_CONFIG_BYTES + 1)
            build.assert_called_once_with(raw)
            self.assertIs(loaded, build.return_value)
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())

    def test_unversioned_or_non_integer_versions_are_rejected(self):
        for payload in (b'{}', b'{"config_version":1}', b'{"config_version":2.0}',
                        b'{"config_version":true}', b'{"config_version":"2"}'):
            with self.subTest(payload=payload), mock.patch("builtins.open", mock.mock_open(read_data=payload)):
                with self.assertRaisesRegex(config.ConfigError, "integer 2"):
                    config.load_startup_config(None)

    def test_invalid_inputs(self) -> None:
        for payload in (b'\xff', b'{', b'[]', b'{"config_version": true}', b'{"config_version": 2}'):
            with self.subTest(payload=payload), mock.patch("builtins.open", mock.mock_open(read_data=payload)):
                with self.assertRaises(config.ConfigError):
                    config.load_startup_config("startup.json")

    def test_size_bound_and_unreadable(self) -> None:
        with mock.patch.object(config, "_MAX_STARTUP_CONFIG_BYTES", 2):
            with mock.patch("builtins.open", mock.mock_open(read_data=b'{} ')):
                with self.assertRaisesRegex(config.ConfigError, "size bound"):
                    config.load_startup_config("startup.json")
        with mock.patch("builtins.open", side_effect=OSError):
            with self.assertRaisesRegex(config.ConfigError, "unreadable"):
                config.load_startup_config("startup.json")


    def test_shipped_examples(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("config.example.json", "config.container.json",
                     "config.v2.developer-alpha.example.json", "config.v2.operations.example.json"):
            with self.subTest(name=name):
                config.load_startup_config(str(root / name))


class RuntimeMigrationTests(unittest.TestCase):
    def test_dispatch_and_vendor_reach_runtime(self):
        from crl.api_config import _V2ReadOnlyConfig
        from crl.worker import _V2WorkerConfig
        from tests.test_vendor_config import EC_P256_PUB, EC_P256_DER_DIGEST

        path = Path(__file__).resolve().parents[1] / "config.example.json"
        _, _, raw = config.load_startup_config(str(path))
        raw["operations"]["trusted_vendors"] = [{
            "id": "acme", "display_name": "Acme",
            "public_key": EC_P256_PUB, "public_key_sha256": EC_P256_DER_DIGEST,
        }]
        doc = config.validate_and_build_config_v2(raw)
        api = _V2ReadOnlyConfig(doc, data_dir=".", listen_host="127.0.0.1", listen_port=8090)
        worker = _V2WorkerConfig(doc, data_dir=".", admin_token="", raw_config_sha256="a" * 64)
        self.assertEqual(worker.trusted_vendors[0]["id"], "acme")
        self.assertEqual(worker.trusted_vendors_config_sha256, api.trusted_vendors_config_sha256)
        self.assertTrue(worker.ops_gitea_dispatch_enabled)
        self.assertEqual(api.sync_applications[0]["gitea_repositories"][0]["repository_uri"],
                         "http://gitea.example:3000/admin/target-v3-cicd")
        raw["adapters"].pop()
        raw["adapters"].pop()
        with self.assertRaises(ValueError):
            config.validate_and_build_config_v2(raw)

    def test_retired_scheduler_options_are_rejected(self):
        path = Path(__file__).resolve().parents[1] / "config.v2.developer-alpha.example.json"
        _, _, raw = config.load_startup_config(str(path))
        for key, value in (("background_sync_interval_seconds", 300),
                           ("harbor_inventory_enabled", True),
                           ("allow_cosign_legacy_fallback", True),
                           ("crl_signer_identities", ["example"])):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "unknown"):
                config.validate_and_build_config_v2(
                    {**raw, "runtime": {**raw["runtime"], key: value}})
