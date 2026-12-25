import contextlib
import importlib
import io
import os
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import config
from config import Config
from email_alert_manager import EmailAlertManager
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

    def setup_chain(self):
        return True


class FakeAlerts:
    last_alert_time = 0

    def __init__(self, send_allowed=True):
        self.alerts = []
        self.send_allowed = send_allowed

    def can_send(self):
        return self.send_allowed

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


class ResilienceTests(unittest.TestCase):
    def test_garbage_line_is_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=FakeAlerts()
            )

            monitor.process_line("not an access log line", now=10)

            self.assertEqual(len(monitor.requests), 0)
            self.assertEqual(dict(monitor.ip_counts), {})

    def test_iptables_check_failures_prevent_banning(self):
        for failure in (
            subprocess.TimeoutExpired("iptables", 5),
            OSError("iptables unavailable"),
        ):
            with self.subTest(failure=type(failure).__name__):
                with tempfile.TemporaryDirectory() as directory:
                    config = Config()
                    config.BAN_STATE_FILE = os.path.join(directory, "bans.json")
                    firewall = FirewallManager(config)
                    with mock.patch(
                        "firewall_manager.subprocess.run", side_effect=failure
                    ):
                        self.assertFalse(firewall.ban_ip("8.8.8.8"))

    def test_permission_denied_check_does_not_guess_rule_is_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.BAN_STATE_FILE = os.path.join(directory, "bans.json")
            firewall = FirewallManager(config)
            permission_denied = subprocess.CompletedProcess(
                [], 1, stdout="", stderr="sudo: a password is required"
            )

            with mock.patch(
                "firewall_manager.subprocess.run",
                return_value=permission_denied,
            ) as run:
                self.assertFalse(firewall.ban_ip("8.8.8.8"))

            run.assert_called_once()

    def test_chain_listing_timeout_fails_setup_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.BAN_STATE_FILE = os.path.join(directory, "bans.json")
            firewall = FirewallManager(config)

            with mock.patch(
                "firewall_manager.subprocess.run",
                side_effect=subprocess.TimeoutExpired("iptables", 5),
            ):
                self.assertFalse(firewall.setup_chain())

    def test_input_listing_timeout_fails_setup_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.BAN_STATE_FILE = os.path.join(directory, "bans.json")
            firewall = FirewallManager(config)
            chain_exists = subprocess.CompletedProcess(
                [], 0, stdout="", stderr=""
            )

            with mock.patch(
                "firewall_manager.subprocess.run",
                side_effect=[
                    chain_exists,
                    subprocess.TimeoutExpired("iptables", 5),
                ],
            ):
                self.assertFalse(firewall.setup_chain())

    def test_iptables_commands_use_noninteractive_sudo(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.BAN_STATE_FILE = os.path.join(directory, "bans.json")
            firewall = FirewallManager(config)
            result = subprocess.CompletedProcess([], 0, stdout="", stderr="")

            with mock.patch(
                "firewall_manager.subprocess.run", return_value=result
            ) as run:
                firewall._iptables_check("8.8.8.8")

            self.assertEqual(run.call_args.args[0][:2], ["sudo", "-n"])

    def test_monitor_continues_after_line_error_and_handles_interrupt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "access.log")
            with open(path, "w"):
                pass
            config = Config()
            config.LOG_FILE = path
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=FakeAlerts()
            )
            monitor.process_line = mock.Mock(
                side_effect=[ValueError("bad line"), None]
            )
            sleep_count = 0

            def append_lines_then_interrupt(_):
                nonlocal sleep_count
                sleep_count += 1
                if sleep_count == 1:
                    with open(path, "a") as log_file:
                        log_file.write("bad input\nsecond input\n")
                else:
                    raise KeyboardInterrupt()

            output = io.StringIO()
            errors = io.StringIO()
            with mock.patch(
                "traffic_monitor.time.sleep",
                side_effect=append_lines_then_interrupt,
            ), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                monitor.run()

            self.assertEqual(monitor.process_line.call_count, 2)
            self.assertIn("ValueError: bad line", errors.getvalue())
            self.assertIn("Monitoring stopped.", output.getvalue())


class AlertTests(unittest.TestCase):
    def test_flood_bans_once_and_sends_one_alert(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            firewall = FakeFirewall()
            alerts = FakeAlerts()
            monitor = TrafficMonitor(config, firewall=firewall, alerts=alerts)
            line = '198.51.100.40 - - [x] "GET /login HTTP/1.1" 200 0'

            with contextlib.redirect_stdout(io.StringIO()):
                for index in range(60):
                    monitor.process_line(line, now=index / 10)

            self.assertEqual(len(firewall.ban_calls), 1)
            self.assertEqual(len(alerts.alerts), 1)
            self.assertTrue(os.path.exists(config.ALERT_LOG))

    def test_normal_user_is_not_banned(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            firewall = FakeFirewall()
            monitor = TrafficMonitor(
                config, firewall=firewall, alerts=FakeAlerts()
            )
            line = '198.51.100.41 - - [x] "GET /home HTTP/1.1" 200 0'

            with contextlib.redirect_stdout(io.StringIO()):
                for index in range(10):
                    monitor.process_line(line, now=index / 10)

            self.assertEqual(firewall.ban_calls, [])

    def test_alert_log_is_written_during_email_cooldown(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            alerts = FakeAlerts(send_allowed=False)
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=alerts
            )
            line = '198.51.100.42 - - [x] "GET /login HTTP/1.1" 200 0'

            with contextlib.redirect_stdout(io.StringIO()):
                for index in range(21):
                    monitor.process_line(line, now=index / 10)

            self.assertTrue(os.path.exists(config.ALERT_LOG))
            self.assertEqual(alerts.alerts, [])

    def test_active_ban_skips_further_scoring_and_alerting(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            firewall = FakeFirewall()
            firewall.active_bans["198.51.100.43"] = 1
            alerts = FakeAlerts()
            monitor = TrafficMonitor(config, firewall=firewall, alerts=alerts)

            with contextlib.redirect_stdout(io.StringIO()):
                for index in range(30):
                    monitor.process_line(
                        '198.51.100.43 - - [x] "GET /login HTTP/1.1" 200 0',
                        now=index / 10,
                    )

            self.assertEqual(firewall.ban_calls, [])
            self.assertEqual(alerts.alerts, [])
            self.assertEqual(len(monitor.requests), 0)
            self.assertFalse(os.path.exists(config.ALERT_LOG))

    def test_normal_request_output_is_quiet_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            config.VERBOSE = False
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=FakeAlerts()
            )

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                monitor.process_line(
                    '198.51.100.44 - - [x] "GET /home HTTP/1.1" 200 0',
                    now=1,
                )

            self.assertEqual(output.getvalue(), "")

    def test_suspicious_event_prints_when_not_verbose(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Config()
            config.ALERT_LOG = os.path.join(directory, "alerts.log")
            config.VERBOSE = False
            monitor = TrafficMonitor(
                config, firewall=FakeFirewall(), alerts=FakeAlerts()
            )
            output = io.StringIO()

            with contextlib.redirect_stdout(output):
                for index in range(21):
                    monitor.process_line(
                        f'198.51.100.47 - - [x] "GET /page-{index} HTTP/1.1" 200 0',
                        now=index / 10,
                    )

            self.assertIn("STATUS:  SUSPICIOUS", output.getvalue())

    def test_email_uses_configured_sender_and_smtp_without_blocking(self):
        config = Config()
        config.APP_PASSWORD = "test-password"
        config.SENDER_EMAIL = "sender@example.test"
        config.RECEIVER_EMAIL = "receiver@example.test"
        config.SMTP_HOST = "mail.example.test"
        config.SMTP_PORT = 2525
        manager = EmailAlertManager(config)
        smtp_entered = threading.Event()
        release_smtp = threading.Event()
        send_returned = threading.Event()

        def blocked_smtp(host, port, timeout):
            self.assertEqual((host, port), ("mail.example.test", 2525))
            smtp_entered.set()
            release_smtp.wait(3)
            raise OSError("test SMTP failure")

        def send_alert():
            manager.send(
                "now", "198.51.100.45", "GET", "/login", 200, 60, 60, 80,
                ["High request rate from one IP"],
            )
            send_returned.set()

        caller = threading.Thread(target=send_alert)
        try:
            with mock.patch(
                "email_alert_manager.smtplib.SMTP_SSL", side_effect=blocked_smtp
            ):
                caller.start()
                self.assertTrue(smtp_entered.wait(1))
                self.assertTrue(send_returned.wait(1))
                self.assertFalse(manager.can_send())
        finally:
            release_smtp.set()
            caller.join(2)

        self.assertFalse(caller.is_alive())

    def test_email_subject_has_no_leading_space(self):
        config = Config()
        config.APP_PASSWORD = "test-password"
        config.SENDER_EMAIL = "sender@example.test"
        config.RECEIVER_EMAIL = "receiver@example.test"
        config.SMTP_HOST = "mail.example.test"
        config.SMTP_PORT = 2525
        manager = EmailAlertManager(config)
        messages = []
        smtp_arguments = []
        test_case = self

        class FakeSMTP:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def login(self, sender, password):
                self.sender = sender
                self.password = password

            def send_message(self, message):
                messages.append(message)

        class InlineThread:
            def __init__(self, target, daemon):
                test_case.assertTrue(daemon)
                self.target = target

            def start(self):
                self.target()

        def create_smtp(host, port, timeout):
            smtp_arguments.append((host, port))
            return FakeSMTP()

        with mock.patch(
            "email_alert_manager.smtplib.SMTP_SSL", side_effect=create_smtp
        ), mock.patch(
            "email_alert_manager.threading.Thread", InlineThread
        ):
            manager.send(
                "now", "198.51.100.46", "GET", "/login", 200, 60, 60, 80, []
            )

        self.assertEqual(messages[0]["Subject"], "HIGH RISK TRAFFIC DETECTED")
        self.assertEqual(smtp_arguments, [("mail.example.test", 2525)])

    def test_email_is_skipped_when_required_credentials_are_missing(self):
        for missing in ("APP_PASSWORD", "SENDER_EMAIL", "RECEIVER_EMAIL"):
            with self.subTest(missing=missing):
                config = Config()
                config.APP_PASSWORD = "test-password"
                config.SENDER_EMAIL = "sender@example.test"
                config.RECEIVER_EMAIL = "receiver@example.test"
                setattr(config, missing, "")
                manager = EmailAlertManager(config)

                with mock.patch(
                    "email_alert_manager.threading.Thread"
                ) as thread_factory:
                    result = manager.send(
                        "now", "198.51.100.46", "GET", "/login", 200, 60, 60,
                        80, [],
                    )

                self.assertFalse(result)
                thread_factory.assert_not_called()

    def test_email_configuration_is_read_from_environment(self):
        original_environment = os.environ.copy()
        try:
            values = {
                "DDOS_MONITOR_SENDER": "sender@example.test",
                "DDOS_MONITOR_RECEIVER": "receiver@example.test",
                "DDOS_MONITOR_SMTP_HOST": "mail.example.test",
                "DDOS_MONITOR_SMTP_PORT": "2525",
                "DDOS_MONITOR_VERBOSE": "1",
            }
            with mock.patch.dict(os.environ, values, clear=True):
                importlib.reload(config)
                self.assertEqual(
                    config.Config.SENDER_EMAIL, values["DDOS_MONITOR_SENDER"]
                )
                self.assertEqual(
                    config.Config.RECEIVER_EMAIL, values["DDOS_MONITOR_RECEIVER"]
                )
                self.assertEqual(
                    config.Config.SMTP_HOST, values["DDOS_MONITOR_SMTP_HOST"]
                )
                self.assertEqual(config.Config.SMTP_PORT, 2525)
                self.assertTrue(config.Config.VERBOSE)
        finally:
            os.environ.clear()
            os.environ.update(original_environment)
            importlib.reload(config)


if __name__ == "__main__":
    unittest.main()
