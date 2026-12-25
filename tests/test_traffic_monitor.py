import importlib
import os
import tempfile
import unittest
from unittest import mock

import config
from config import Config
from firewall_manager import FirewallManager


class AllowlistTests(unittest.TestCase):
    def test_allowlist_environment_ignores_blank_entries(self):
        original_environment = os.environ.copy()
        try:
            with mock.patch.dict(
                os.environ, {"DDOS_MONITOR_ALLOWLIST": " , , "}, clear=True
            ):
                importlib.reload(config)
                self.assertEqual(config.Config.ALLOWLIST, set())
        finally:
            os.environ.clear()
            os.environ.update(original_environment)
            importlib.reload(config)

    def test_private_ipv4_is_valid_allowlist_but_not_ban_target(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.BAN_STATE_FILE = os.path.join(directory, "bans.json")
            firewall = FirewallManager(config)
            firewall._iptables_check = mock.Mock(return_value=mock.Mock(returncode=0))

            self.assertFalse(firewall._valid_ipv4(""))
            self.assertTrue(firewall._valid_ipv4("10.0.0.5"))
            self.assertFalse(firewall._valid_public_ipv4("10.0.0.5"))
            config.ALLOWLIST = {"10.0.0.5"}
            firewall.ensure_allowlist_rules()


if __name__ == "__main__":
    unittest.main()
