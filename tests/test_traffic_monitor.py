import contextlib
import importlib
import io
import os
import tempfile
import unittest
from unittest import mock

import config
from config import Config
from firewall_manager import FirewallManager
from traffic_monitor import TrafficMonitor


class FakeFirewall:
    def __init__(self):
        self.active_bans = {}
        self.ban_calls = []

    def ban_ip(self, ip, reason=""):
        self.ban_calls.append((ip, reason))
        self.active_bans[ip] = 1
        return True

    def check_expired_bans(self):
        pass


class FakeAlerts:
    last_alert_time = 0

    def __init__(self):
        self.alerts = []

    def can_send(self):
        return True

    def send(self, *args):
        self.alerts.append(args)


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


class FalseBanTests(unittest.TestCase):
    def test_scanner_errors_do_not_raise_risk_for_another_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            firewall = FakeFirewall()
            monitor = TrafficMonitor(
                config, firewall=firewall, alerts=FakeAlerts()
            )

            with contextlib.redirect_stdout(io.StringIO()):
                for index in range(11):
                    monitor.process_line(
                        f'198.51.100.10 - - [x] "GET /scan-{index} HTTP/1.1" 404 0'
                    )
                for index in range(25):
                    monitor.process_line(
                        f'198.51.100.20 - - [x] "GET /page-{index % 3} HTTP/1.1" 200 0'
                    )

            self.assertNotIn("198.51.100.20", firewall.active_bans)
            _, scanner_reasons = monitor.calculate_risk(11, 11, 1, 11)
            self.assertIn(
                "High HTTP error activity from this IP",
                scanner_reasons,
            )


if __name__ == "__main__":
    unittest.main()
