# Nginx Threat Monitor

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-009639?style=for-the-badge&logo=nginx&logoColor=white)
![AWS EC2](https://img.shields.io/badge/AWS-EC2-FF9900?style=for-the-badge)
![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![iptables](https://img.shields.io/badge/iptables-Firewall-red?style=for-the-badge&logo=linux&logoColor=white)
![Status](https://img.shields.io/badge/Status-Learning%20Project-blue?style=for-the-badge)

A Python service that tails the Nginx access log, scores traffic over a 60-second sliding window, temporarily blocks high-risk IP addresses with `iptables`, and sends an email alert. It uses only the Python standard library.

## Demo

https://github.com/user-attachments/assets/f3903368-6acd-42a2-b6b4-cd52a1d5cb08

A burst of requests from a test IP is scored as high risk, the IP is banned with `iptables`, a Slack alert arrives and the Grafana panels update.

> **Note:** the demo shows my deployed version. Its Slack, Prometheus and Grafana integration is not in this repository yet. The code here sends email alerts.

## Why I built this

Managed services such as AWS WAF and Cloudflare protect applications far better than a small local script, and this project is not meant to replace them. I built it to understand log parsing, sliding windows, risk scoring, firewall automation and failure handling.

The biggest lesson was that **automating a security decision creates new problems**: blocking a legitimate user, a failing firewall command, a server restart, or a detector that starts banning everyone. The allowlist, ban limits, saved state and automatic expiry each answer one of those.

## Features

- **Live log tailing** that reopens the log after rotation or truncation
- **Sliding-window counters** for total requests, requests per IP, requests per endpoint and errors per IP
- **Rule-based risk scoring** that needs more than one signal before banning
- **Temporary bans** in a dedicated `iptables` chain (5 minutes by default)
- **Safety limits:** allowlist, maximum active bans, bans-per-minute cap, and bans on public IPv4 addresses only
- **Bans survive restarts** through a saved state file
- **Email alerts** sent in the background, with a cooldown
- **Audit logs** for alerts, bans and unbans

## Architecture

![Architecture diagram](./diagrma.png)

The diagram shows detection and alerting. The detector also adds `iptables` rules to block high-risk IPs, and writes its log files to its working directory.

## How scoring works

| Signal (per 60 seconds) | Points |
|---|---|
| More than 50 requests to the whole server | 20 |
| More than 20 requests from one IP | 40 |
| More than 15 requests to one endpoint, from all visitors | 20 |
| More than 10 responses with status 400 or higher to one IP | 20 |

| Score | Result |
|---|---|
| Below 30 | Normal |
| 30 to 59 | Suspicious (printed only) |
| 60 or more | High risk (ban, log and email) |

## Project structure

```text
.
├── detector.py              # Entry point
├── config.py                # Settings and thresholds
├── traffic_monitor.py       # Log tailing, sliding window, scoring
├── firewall_manager.py      # iptables chain, bans, saved state
├── email_alert_manager.py   # Email alerts
├── diagrma.png              # Architecture diagram
└── tests/
    └── test_traffic_monitor.py
```

## Setup

You need Ubuntu with Nginx (default `combined` log format), `iptables`, `sudo`, and Python 3.9 or newer.

### 1. Get the code

```bash
sudo git clone https://github.com/NUELRL/Nginx-threat-monitor.git /opt/nginx-threat-monitor
```

### 2. Create a service user

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin nginxmon
sudo usermod -aG adm nginxmon   # read access to /var/log/nginx on Ubuntu
echo 'nginxmon ALL=(root) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/nginxmon
sudo chmod 440 /etc/sudoers.d/nginxmon
```

This lets `nginxmon` run any `iptables` command as root, so treat the account as privileged.

### 3. Configure

Create `/etc/nginx-threat-monitor.env`:

```bash
# Comma-separated IPv4 addresses that are never banned
DDOS_MONITOR_ALLOWLIST=203.0.113.7

# Email alerts
DDOS_MONITOR_SENDER=you@example.com
DDOS_MONITOR_RECEIVER=alerts@example.com
DDOS_MONITOR_APP_PASSWORD=your-app-password
```

```bash
sudo chmod 600 /etc/nginx-threat-monitor.env
```

| Variable | Default | Purpose |
|---|---|---|
| `DDOS_MONITOR_ALLOWLIST` | empty | IPs that are never banned |
| `DDOS_MONITOR_SENDER` | empty | Sender address and SMTP login |
| `DDOS_MONITOR_RECEIVER` | empty | Alert recipient |
| `DDOS_MONITOR_APP_PASSWORD` | unset | SMTP password (for Gmail, an app password) |
| `DDOS_MONITOR_SMTP_HOST` | `smtp.gmail.com` | SMTP server (SSL) |
| `DDOS_MONITOR_SMTP_PORT` | `465` | SMTP port |
| `DDOS_MONITOR_VERBOSE` | off | Set to `1` to print every request |

Without the sender, receiver and password, detection and banning still run and email is skipped. The log path, thresholds and ban limits are set in `config.py`.

> **Add your own IP to the allowlist before testing**, so you do not ban yourself.

### 4. Run as a service

Create `/etc/systemd/system/nginx-threat-monitor.service`:

```ini
[Unit]
Description=Nginx Threat Monitor
After=network.target nginx.service

[Service]
User=nginxmon
Group=adm
StateDirectory=nginx-threat-monitor
WorkingDirectory=/var/lib/nginx-threat-monitor
EnvironmentFile=/etc/nginx-threat-monitor.env
ExecStart=/usr/bin/python3 -u /opt/nginx-threat-monitor/detector.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nginx-threat-monitor
sudo journalctl -u nginx-threat-monitor -f
```

`alerts.log`, `bans.log` and `bans.json` are written to `/var/lib/nginx-threat-monitor`.

## Testing

Unit tests mock or avoid firewall changes:

```bash
python3 -m unittest discover -s tests -v
```

For a live test, send a burst from another machine whose public IP is not allowlisted:

```bash
for i in $(seq 1 40); do curl -s -o /dev/null http://your-server/login; done
```

Then check on the server:

```bash
sudo iptables -L DDOS_MONITOR -n
cat /var/lib/nginx-threat-monitor/bans.log
```

## Limitations

- **Distributed attacks:** many IPs sending a few requests each will not cross the per-IP limit. Use Nginx `limit_req`, a CDN or a WAF.
- **Shared signals:** on a busy server or a popular endpoint, an ordinary heavy user can reach the ban score.
- **Proxies:** behind a load balancer, the logged IP is the proxy's. Configure Nginx's `real_ip` module. Because `iptables` only sees the proxy's connection, banning the real visitor's IP will not block them.
- **IPv4 only:** IPv6 clients are scored but not blocked. The allowlist does not accept ranges.
- **Docker:** rules apply to the `INPUT` chain, so traffic forwarded to containers is not covered.
- **Fixed rules:** thresholds do not adapt to a site's normal traffic.

## Roadmap
- [ ] IP geolocation with MaxMind GeoLite2
- [ ] Dockerfile with least-privilege settings
- [ ] GitHub Actions for tests and linting
- [ ] Adaptive anomaly detection