import os


class Config:
    LOG_FILE = "/var/log/nginx/access.log"
    ALERT_LOG = "alerts.log"
    BAN_LOG = "bans.log"
    BAN_STATE_FILE = "bans.json"

    WINDOW_SIZE = 60
    TOTAL_REQUEST_THRESHOLD = 50
    IP_REQUEST_THRESHOLD = 20
    ENDPOINT_THRESHOLD = 15
    ERROR_THRESHOLD = 10
    HIGH_RISK_SCORE = 60
    SUSPICIOUS_SCORE = 30
    ALERT_COOLDOWN = 60
    SENDER_EMAIL = os.getenv("DDOS_MONITOR_SENDER", "")
    RECEIVER_EMAIL = os.getenv("DDOS_MONITOR_RECEIVER", "")
    APP_PASSWORD = os.getenv("DDOS_MONITOR_APP_PASSWORD")
    SMTP_HOST = os.getenv("DDOS_MONITOR_SMTP_HOST", "smtp.gmail.com")
    SMTP_PORT = int(os.getenv("DDOS_MONITOR_SMTP_PORT", "465"))
    VERBOSE = os.getenv("DDOS_MONITOR_VERBOSE") == "1"
    BAN_DURATION = 300
    MAX_ACTIVE_BANS = 100
    MAX_BANS_PER_MINUTE = 20
    BAN_RATE_WINDOW = 60
    IPTABLES = "/usr/sbin/iptables"
    CHAIN_NAME = "DDOS_MONITOR"
    ALLOWLIST = {
        ip.strip()
        for ip in os.getenv("DDOS_MONITOR_ALLOWLIST", "").split(",")
        if ip.strip()
    }
    COMMAND_TIMEOUT = 5
