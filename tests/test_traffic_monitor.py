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


class RunningCounterTests(unittest.TestCase):
    def test_counters_match_window_and_expire_old_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=FakeAlerts()
            )
            entries = [
                (0, "198.51.100.10", "/a", 200),
                (10, "198.51.100.10", "/b", 500),
                (20, "198.51.100.20", "/a", 404),
                (61, "198.51.100.20", "/c", 200),
            ]

            for index, (now, ip, path, status) in enumerate(entries):
                line = f'{ip} - - [x] "GET {path} HTTP/1.1" {status} 0'
                with contextlib.redirect_stdout(io.StringIO()):
                    monitor.process_line(line, now=now)
                active = [
                    entry for entry in entries[:index + 1]
                    if now - entry[0] <= config.WINDOW_SIZE
                ]
                expected_ips = {}
                expected_endpoints = {}
                expected_errors = {}
                for _, request_ip, request_path, request_status in active:
                    expected_ips[request_ip] = expected_ips.get(request_ip, 0) + 1
                    expected_endpoints[request_path] = (
                        expected_endpoints.get(request_path, 0) + 1
                    )
                    if request_status >= 400:
                        expected_errors[request_ip] = (
                            expected_errors.get(request_ip, 0) + 1
                        )

                self.assertEqual(dict(monitor.ip_counts), expected_ips)
                self.assertEqual(dict(monitor.endpoint_counts), expected_endpoints)
                self.assertEqual(dict(monitor.error_counts), expected_errors)
                self.assertEqual(len(monitor.requests), len(active))

            with contextlib.redirect_stdout(io.StringIO()):
                monitor.process_line(
                    '198.51.100.30 - - [x] "GET /last HTTP/1.1" 200 0',
                    now=122,
                )
            self.assertEqual(dict(monitor.ip_counts), {"198.51.100.30": 1})
            self.assertEqual(dict(monitor.endpoint_counts), {"/last": 1})
            self.assertEqual(dict(monitor.error_counts), {})


class LogRotationTests(unittest.TestCase):
    def test_reopens_recreated_log_from_start(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "access.log")
            replacement_path = os.path.join(directory, "replacement.log")
            with open(path, "w") as log_file:
                log_file.write("old log contents\n")
            with open(replacement_path, "w") as log_file:
                log_file.write(
                    '198.51.100.30 - - [x] "GET /new HTTP/1.1" 200 0\n'
                )
            config = Config()
            config.LOG_FILE = path
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=FakeAlerts()
            )
            old_file = open(path, "r")
            old_file.seek(0, 2)
            old_stat = os.fstat(old_file.fileno())
            old_identity = (old_stat.st_dev, old_stat.st_ino)

            if os.name == "nt":
                original_stat = os.stat
                original_open = open

                def stat_side_effect(candidate, *args, **kwargs):
                    if candidate == path:
                        return original_stat(replacement_path)
                    return original_stat(candidate, *args, **kwargs)

                def open_side_effect(candidate, *args, **kwargs):
                    if candidate == path:
                        return original_open(replacement_path, *args, **kwargs)
                    return original_open(candidate, *args, **kwargs)

                with mock.patch(
                    "traffic_monitor.os.stat", side_effect=stat_side_effect
                ), mock.patch("builtins.open", side_effect=open_side_effect):
                    with contextlib.redirect_stdout(io.StringIO()):
                        replacement, _ = monitor._check_log_rotation(
                            old_file, old_identity
                        )
            else:
                os.replace(path, path + ".1")
                with open(path, "w") as log_file:
                    log_file.write(
                        '198.51.100.30 - - [x] "GET /new HTTP/1.1" 200 0\n'
                    )
                with contextlib.redirect_stdout(io.StringIO()):
                    replacement, _ = monitor._check_log_rotation(
                        old_file, old_identity
                    )

            self.assertTrue(old_file.closed)
            self.assertTrue(replacement.readline().endswith("/new HTTP/1.1\" 200 0\n"))
            replacement.close()


if __name__ == "__main__":
    unittest.main()
