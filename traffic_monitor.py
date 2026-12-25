import os
import re
import time
import traceback
from collections import Counter, deque

from email_alert_manager import EmailAlertManager
from firewall_manager import FirewallManager


class TrafficMonitor:
    LOG_PATTERN = re.compile(
        r'(?P<ip>\S+) .*? "\s*(?P<method>\S+) '
        r'(?P<path>\S+) \S+" (?P<status>\d{3})'
    )

    def __init__(self, config, firewall=None, alerts=None):
        self.config = config
        self.requests = deque()
        self.ip_counts = Counter()
        self.endpoint_counts = Counter()
        self.error_counts = Counter()
        self.firewall = firewall if firewall is not None else FirewallManager(config)
        self.alerts = alerts if alerts is not None else EmailAlertManager(config)

    def calculate_risk(self, total_requests, current_ip_count,
                       current_endpoint_count, current_ip_errors):
        risk_score = 0
        reasons = []
        rules = (
            (total_requests > self.config.TOTAL_REQUEST_THRESHOLD, 20,
             "High overall traffic"),
            (current_ip_count > self.config.IP_REQUEST_THRESHOLD, 40,
             "High request rate from one IP"),
            (current_endpoint_count > self.config.ENDPOINT_THRESHOLD, 20,
             "Repeated endpoint requests"),
            (current_ip_errors > self.config.ERROR_THRESHOLD, 20,
             "High HTTP error activity from this IP"),
        )
        for matches, points, reason in rules:
            if matches:
                risk_score += points
                reasons.append(reason)
        return risk_score, reasons

    def write_alert(self, alert_time, ip, method, path, status, total_requests,
                    current_ip_count, risk_score, reasons):
        with open(self.config.ALERT_LOG, "a") as alert_file:
            alert_file.write(f"\n[{alert_time}] HIGH RISK DETECTED\n")
            alert_file.write(f"IP: {ip}\nMethod: {method}\nPath: {path}\n")
            alert_file.write(f"Status: {status}\nTotal Requests: {total_requests}\n")
            alert_file.write(f"Requests From IP: {current_ip_count}\n")
            alert_file.write(f"Risk Score: {risk_score}\nReasons:\n")
            for reason in reasons:
                alert_file.write(f"- {reason}\n")
            alert_file.write("-" * 50 + "\n")

    def handle_high_risk(self, alert_time, ip, method, path, status,
                         total_requests, current_ip_count, risk_score, reasons):
        print("STATUS:  HIGH RISK")
        print("\n SUSPICIOUS ACTIVITY DETECTED!\n\nReasons:")
        for reason in reasons:
            print(f"- {reason}")
        self.firewall.ban_ip(ip, reason="; ".join(reasons))
        self.write_alert(alert_time, ip, method, path, status,
                         total_requests, current_ip_count, risk_score, reasons)
        print("\n Alert saved to alerts.log")
        if self.alerts.can_send():
            self.alerts.send(alert_time, ip, method, path, status,
                             total_requests, current_ip_count, risk_score, reasons)
        else:
            remaining = int(self.config.ALERT_COOLDOWN -
                            (time.time() - self.alerts.last_alert_time))
            print(f"Alert cooldown active. Next email available in {remaining}s.")

    def _expire_requests(self, now):
        while self.requests and now - self.requests[0][0] > self.config.WINDOW_SIZE:
            _, ip, path, status = self.requests.popleft()
            self.ip_counts[ip] -= 1
            self.endpoint_counts[path] -= 1
            if status >= 400:
                self.error_counts[ip] -= 1
            for counter, key in (
                (self.ip_counts, ip),
                (self.endpoint_counts, path),
                (self.error_counts, ip),
            ):
                if counter.get(key) == 0:
                    del counter[key]

    def process_line(self, line, now=None):
        match = self.LOG_PATTERN.search(line)
        if not match:
            return
        ip = match.group("ip")
        method = match.group("method")
        path = match.group("path")
        status = int(match.group("status"))
        if now is None:
            now = time.time()
        self._expire_requests(now)
        if ip in self.firewall.active_bans:
            return

        self.requests.append((now, ip, path, status))
        self.ip_counts[ip] += 1
        self.endpoint_counts[path] += 1
        if status >= 400:
            self.error_counts[ip] += 1

        total_requests = len(self.requests)
        current_ip_count = self.ip_counts[ip]
        current_endpoint_count = self.endpoint_counts[path]
        current_ip_errors = self.error_counts[ip]
        risk_score, reasons = self.calculate_risk(
            total_requests, current_ip_count, current_endpoint_count,
            current_ip_errors
        )
        if self.config.VERBOSE:
            print("\n" + "=" * 50)
            print(
                f"NEW REQUEST\nIP: {ip}\nMethod: {method}\nPath: {path}\n"
                f"Status: {status}"
            )
            print("\nTRAFFIC ANALYSIS")
            print(
                f"Total requests in last {self.config.WINDOW_SIZE}s: "
                f"{total_requests}"
            )
            print(f"Requests from this IP: {current_ip_count}")
            print(f"Requests to this endpoint: {current_endpoint_count}")
            print(
                f"HTTP errors from this IP: {current_ip_errors}"
                f"\n\nRISK SCORE: {risk_score}"
            )

        if risk_score >= self.config.HIGH_RISK_SCORE:
            self.handle_high_risk(
                time.strftime("%Y-%m-%d %H:%M:%S"), ip, method, path, status,
                total_requests, current_ip_count, risk_score, reasons
            )
        elif risk_score >= self.config.SUSPICIOUS_SCORE:
            print("STATUS:  SUSPICIOUS\n\nReasons:")
            for reason in reasons:
                print(f"- {reason}")
        elif self.config.VERBOSE:
            print("STATUS:  NORMAL")

    def _check_log_rotation(self, log_file, file_identity):
        try:
            path_stat = os.stat(self.config.LOG_FILE)
        except FileNotFoundError:
            return log_file, file_identity

        current_identity = (path_stat.st_dev, path_stat.st_ino)
        if (current_identity == file_identity and
                path_stat.st_size >= log_file.tell()):
            return log_file, file_identity

        try:
            replacement = open(self.config.LOG_FILE, "r")
        except FileNotFoundError:
            return log_file, file_identity
        log_file.close()
        print(f"Log rotation detected; reopened {self.config.LOG_FILE} from start.")
        return replacement, current_identity

    def run(self):
        if not self.firewall.setup_chain():
            print(" Firewall setup failed. Monitor will not start.")
            return
        print("=" * 50)
        print("REAL-TIME HTTP TRAFFIC MONITOR")
        print("=" * 50)
        print(f"Watching: {self.config.LOG_FILE}")
        print(f"Window size: {self.config.WINDOW_SIZE}s")
        print(f"Alert cooldown: {self.config.ALERT_COOLDOWN}s")
        print(f"Ban duration: {self.config.BAN_DURATION}s")
        print(f"Allowlisted IPs: {self.config.ALLOWLIST}")
        print(f"Active bans restored: {len(self.firewall.active_bans)}")
        print("\nMonitoring started...\n")
        log_file = open(self.config.LOG_FILE, "r")
        try:
            log_file.seek(0, 2)
            file_stat = os.fstat(log_file.fileno())
            file_identity = (file_stat.st_dev, file_stat.st_ino)
            last_rotation_check = time.monotonic()
            while True:
                self.firewall.check_expired_bans()
                line = log_file.readline()
                if not line:
                    now = time.monotonic()
                    if now - last_rotation_check >= 1:
                        log_file, file_identity = self._check_log_rotation(
                            log_file, file_identity
                        )
                        last_rotation_check = now
                    time.sleep(0.1)
                    continue
                try:
                    self.process_line(line)
                except Exception:
                    traceback.print_exc()
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")
        finally:
            log_file.close()
