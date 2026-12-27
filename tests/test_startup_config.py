import hashlib
import os
import unittest
from unittest import mock

from crl import config, config_v2


class LoadStartupConfigTests(unittest.TestCase):
    def test_single_read_and_raw_digest(self) -> None:
        for payload, validator in (
            (b' {}\n', config.Config.from_raw_document),
            (b'{"config_version": 2}\n', config_v2.validate_and_build_config_v2),
        ):
            legacy = validator == config.Config.from_raw_document
            with (
                self.subTest(payload=payload),
                mock.patch.dict(os.environ, CRL_CONFIG="startup.json"),
                mock.patch("builtins.open", mock.mock_open(read_data=payload)) as source,
                mock.patch.object(config.Config if legacy else config_v2, validator.__name__) as build,
            ):
                loaded, digest, raw = config.load_startup_config(None)
                source.assert_called_once_with("startup.json", "rb")
                source().read.assert_called_once_with(config._MAX_STARTUP_CONFIG_BYTES + 1)
                build.assert_called_once()
                self.assertIs(build.call_args.args[-1], raw)
                self.assertIs(loaded, build.return_value)
                self.assertEqual(digest, hashlib.sha256(payload).hexdigest())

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
