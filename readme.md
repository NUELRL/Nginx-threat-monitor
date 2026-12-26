# Nginx Threat Monitor

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-009639?style=for-the-badge&logo=nginx&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![iptables](https://img.shields.io/badge/iptables-Firewall-red?style=for-the-badge&logo=linux&logoColor=white)
![Gmail](https://img.shields.io/badge/Email%20Alerts-Gmail%20SMTP-EA4335?style=for-the-badge&logo=gmail&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Learning%20Project-blue?style=for-the-badge)

A small Python tool that watches your Nginx access log in real time, scores each visitor's behaviour, and automatically blocks abusive IP addresses with `iptables`. It also emails you when something serious happens.

---

## Why this project is useful

Picture a shop with one door and one security guard. Most people walk in, look around and leave. Now and then someone runs in and out 50 times a minute, or tries every locked door in the building. A good guard notices that pattern, stops that person at the door, and tells the manager.

A web server has the same problem. Bots hammer login pages, scanners try hundreds of URLs that don't exist, and one noisy client can slow the site down for everyone else. If nobody is watching the logs, you only find out when the site is already struggling.

This project is that guard. It reads every request as Nginx logs it, counts what each visitor is doing over the last minute, gives them a risk score, and blocks the ones that cross the line. The block lifts by itself after a few minutes, so a mistake is not permanent.

It uses only the Python standard library, so there is nothing extra to install.

---

## Features

- **Live log tailing.** Reads new lines from the Nginx access log as they arrive, and keeps working after log rotation.
- **Sliding-window detection.** Counts requests over the last 60 seconds, using running counters so it stays fast under heavy traffic.
- **Risk scoring.** Combines several signals into one score, so one odd signal alone does not trigger a ban.
- **Automatic blocking.** Adds a `DROP` rule in a dedicated `iptables` chain, then removes it when the ban expires.
- **Safety limits.** Maximum active bans, a bans-per-minute cap, an allowlist, and a rule that only public IPv4 addresses can be banned.
- **Bans survive restarts.** Active bans are saved to `bans.json` and restored on startup.
- **Email alerts.** Sent in a background thread with a cooldown, so a slow mail server can't stall detection.
- **Audit trail.** Every alert goes to `alerts.log` and every ban or unban goes to `bans.log`.

---

## Why I built this

I am aware that managed services such as **AWS WAF**, Cloudflare, and provider load balancers already provide mature traffic filtering and can protect applications much more effectively than a small local script. This project is not intended to replace those services.

I built this monitor for learning and testing: to understand how access-log parsing, sliding time windows, risk scoring, `iptables`, ban state, log rotation, and email alerts work together. The implementation also lets me experiment with the trade-offs of detecting and blocking suspicious traffic from a Nginx host.

For production internet-facing applications, I would still use AWS WAF or another established CDN/WAF and edge security service. This project is a practical learning system and may be useful for smaller deployments or controlled environments.

---

## How it works

```text
Nginx access.log
      |
      v
 Parse each line  ->  IP, method, path, status
      |
      v
 Update 60-second window counters
      |
      v
 Score the visitor  ->  NORMAL / SUSPICIOUS / HIGH RISK
      |
      +-- SUSPICIOUS -> print a warning
      |
      +-- HIGH RISK  -> ban the IP with iptables
                        write alerts.log
                        send email (with cooldown)
```

### The scoring rules

| Signal | Default threshold (per 60 s) | Points |
|---|---|---|
| High overall traffic to the server | more than 50 requests | 20 |
| High request rate from one IP | more than 20 requests | 40 |
| Same endpoint requested repeatedly | more than 15 requests | 20 |
| HTTP errors (status 400 or higher) from the same IP | more than 10 errors | 20 |

| Score | Result |
|---|---|
| Below 30 | Normal |
| 30 to 59 | Suspicious (logged only) |
| 60 or more | High risk (ban + alert) |

A single IP making more than 20 requests scores 40, which is only "suspicious". It takes a second signal, such as hammering one endpoint or a busy server overall, to reach 60.

---

## Project structure

```text
Nginx-threat-monitor/
├── detector.py              # Entry point
├── config.py                # All settings (thresholds, files, email, allowlist)
├── traffic_monitor.py       # Log tailing, sliding window, risk scoring
├── firewall_manager.py      # iptables chain, bans, unbans, saved state
├── email_alert_manager.py   # Gmail SMTP alerts with cooldown
├── tests/
│   └── test_traffic_monitor.py
└── .gitignore
```

Runtime files created in the working directory: `alerts.log`, `bans.log`, `bans.json`.

---

## Requirements

- Linux with `iptables`
- Nginx using the default **combined** log format
- Python 3.9 or newer
- Permission to read the access log and to run `iptables` (see below)

---

## Setup

### 1. Get the code

```bash
git clone https://github.com/NUELRL/Nginx-threat-monitor.git
cd Nginx-threat-monitor
```

### 2. Allow `iptables` without a password prompt

The monitor calls `sudo -n iptables ...`. The `-n` flag means "never ask for a password", so a missing permission fails immediately instead of hanging. Give a dedicated user access to just that one command:

```bash
sudo useradd --system --home /opt/nginx-threat-monitor --shell /usr/sbin/nologin nginxmon
sudo usermod -aG adm nginxmon        # lets it read /var/log/nginx on Debian/Ubuntu
echo 'nginxmon ALL=(root) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/nginxmon
sudo chmod 440 /etc/sudoers.d/nginxmon
```

### 3. Configure it with environment variables

Create `/etc/nginx-threat-monitor.env` (and keep it out of Git):

```bash
DDOS_MONITOR_LOG_FILE=/var/log/nginx/access.log

# Never ban these: your own IP, your VPN/office, load balancers, health checks
DDOS_MONITOR_ALLOWLIST=203.0.113.7,10.20.3.9

# Optional email alerts (use a Gmail App Password, not your real password)
DDOS_MONITOR_SENDER=you@gmail.com
DDOS_MONITOR_RECEIVER=you@gmail.com
DDOS_MONITOR_APP_PASSWORD=your-16-character-app-password

# Optional
DDOS_MONITOR_SMTP_HOST=smtp.gmail.com
DDOS_MONITOR_SMTP_PORT=465
DDOS_MONITOR_VERBOSE=0
```

Thresholds, ban length and limits live in `config.py`.

> **Allowlist first.** Add your own IP before you test, or you can ban yourself. If Nginx sits behind a load balancer or proxy, the log shows the proxy's address instead of the visitor's, so allowlist the proxy ranges as well (see Limitations).

### 4. Run it

```bash
sudo -u nginxmon env $(cat /etc/nginx-threat-monitor.env | xargs) python3 detector.py
```

To keep it running in the background, create `/etc/systemd/system/nginx-threat-monitor.service`:

```ini
[Unit]
Description=Nginx Threat Monitor
After=network.target nginx.service

[Service]
User=nginxmon
Group=adm
WorkingDirectory=/opt/nginx-threat-monitor
EnvironmentFile=/etc/nginx-threat-monitor.env
ExecStart=/usr/bin/python3 detector.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nginx-threat-monitor
sudo journalctl -u nginx-threat-monitor -f
```

---

## Testing it

### Unit tests (safe, no firewall changes)

```bash
python3 -m unittest discover -s tests -v
```

### A live test

From **another machine with a public IP that is not on your allowlist**, send a burst of requests to one URL:

```bash
for i in $(seq 1 40); do curl -s -o /dev/null http://your-server/login; done
```

Then check on the server:

```bash
sudo iptables -L DDOS_MONITOR -n    # the banned IP should be listed
cat bans.log
cat alerts.log
```

The ban lifts by itself after `BAN_DURATION` seconds (300 by default). Private and loopback addresses are never banned, so testing from the same machine or your home network will score but won't block.

---

## Limitations

This is a learning project, and it is honest about what it can and cannot do:

- **It stops single-source floods, not a real distributed attack.** If 1,000 different IPs each send a few requests, no single IP crosses the per-IP limit. For that you need rate limiting in Nginx (`limit_req`), a CDN, or a cloud WAF.
- **Behind a load balancer or reverse proxy, the logged IP is the proxy's.** Use Nginx's `real_ip` module so the log records the real visitor, and allowlist your proxy and health-check ranges.
- **IPv4 only.** IPv6 clients are scored but not blocked.
- **Default log format only.** A custom `log_format` that changes the field order will not parse.
- **Blocks the `INPUT` chain.** Traffic forwarded to Docker containers goes through `FORWARD` and is not covered.
- **Rules are not persistent on their own.** The monitor restores unexpired bans from `bans.json` when it starts.

---

## Ideas for next steps

- Escalating ban times for repeat offenders
- IPv6 support with `ip6tables`
- Allowlist support for CIDR ranges
- Structured JSON logs and a metrics endpoint
- Slack or Telegram alerts
- A `--dry-run` mode that scores and logs without touching the firewall
- Replacing `iptables` with `nftables` or an ipset for faster bulk blocking

---

## What I learned

- How Nginx access logs are structured and how to tail them safely, including through log rotation
- How a sliding window works, and why updating counters beats re-counting every line
- How to build a risk score from several weak signals instead of one hard rule
- How to drive `iptables` safely from Python, using argument lists rather than shell strings
- Why safety limits matter for any tool that blocks traffic automatically