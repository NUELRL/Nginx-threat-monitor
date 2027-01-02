



# Nginx Threat Monitor

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-009639?style=for-the-badge&logo=nginx&logoColor=white)
![AWS EC2](https://img.shields.io/badge/AWS-EC2-FF9900?style=for-the-badge&logo=amazonec2&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![iptables](https://img.shields.io/badge/iptables-Firewall-red?style=for-the-badge&logo=linux&logoColor=white)
![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?style=for-the-badge&logo=prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?style=for-the-badge&logo=grafana&logoColor=white)
![Slack](https://img.shields.io/badge/Slack-Alerts-4A154B?style=for-the-badge&logo=slack&logoColor=white)
![systemd](https://img.shields.io/badge/systemd-Service-informational?style=for-the-badge&logo=linux&logoColor=white)
![Status](https://img.shields.io/badge/Status-Learning%20Project-blue?style=for-the-badge)

---

## Live demo

 https://github.com/user-attachments/assets/f3903368-6acd-42a2-b6b4-cd52a1d5cb08

*Demo: a burst of requests from a test IP is scored as high risk, the IP is banned with `iptables`, a Slack alert arrives, and the Grafana panels for requests, bans and active bans update in real time.*

---

## Why I built this

I know that managed services such as **AWS WAF**, Cloudflare, and cloud load balancers already provide mature traffic filtering and can protect applications far better than a small local script. This project is not meant to replace them.

I built this monitor for learning and testing. I wanted to understand how access-log parsing, sliding time windows, risk scoring, `iptables`, ban state, log rotation, alerting, and observability work together, and to experiment with the trade-offs of detecting and blocking suspicious traffic on an Nginx host.

For a production, internet-facing application, I would still use AWS WAF or another established CDN/WAF as part of a defense-in-depth setup. This project is a practical learning system, and it may be useful for small deployments or controlled environments.

---

## How the project grew

I built this in three parts. Each part came from a question the previous one raised.

| Part | Question I asked | What I added |
|---|---|---|
| **1. Detect** | Can I tell when my server is getting suspicious traffic? | Nginx log tailing, a 60-second sliding window, rule-based risk scoring, incident logging, email alerts with a cooldown, and a `systemd` service |
| **2. Respond** | What if I could block the IPs it detects? | Automatic `iptables` bans, ban state saved and restored after a restart, automatic ban expiry, an allowlist, and limits on how many bans can be created |
| **3. Observe** | How do I know what the system is actually doing? | A Prometheus `/metrics` endpoint, Prometheus, a Grafana dashboard, Node Exporter for the EC2 host, and Slack alerts instead of email |

The flow of the finished system is:

```text
DETECT  ->  SCORE  ->  DECIDE  ->  BLOCK  ->  RECOVER  ->  OBSERVE
```

The biggest lesson was not how to run an `iptables` command. It was that **automating a security decision creates a new set of problems**:

- What if I block a legitimate user?
- What if the firewall command fails?
- What happens after a server restart?
- What if the detector goes wrong and starts banning everything?

Each of those questions shaped an iteration: the allowlist, the ban limits, the saved state, and the automatic expiry.

---

## Architecture

![Architecture diagram](./diagrma.png)

*Diagram: Nginx on EC2 writes the access log, the Python detector scores traffic and blocks IPs with iptables, and exposes `/metrics`. Prometheus scrapes it, Grafana displays it, and Slack receives alerts.*

### The pieces

| Component | What it does |
|---|---|
| **Nginx** | Serves HTTP traffic and writes the access log |
| **Python detector** | Reads the log, scores traffic, bans IPs, sends alerts, and exposes metrics |
| **iptables** | Drops traffic from banned IPs using a dedicated chain |
| **Prometheus client** | Publishes the detector's metrics on a `/metrics` endpoint |
| **Prometheus** | Scrapes `/metrics` regularly and stores the time-series data |
| **Node Exporter** | Publishes CPU, memory, disk and network metrics for the EC2 instance |
| **Grafana** | Reads from Prometheus and draws the dashboard |
| **Slack** | Receives high-risk alerts |
| **systemd** | Keeps the detector running and restarts it after a reboot |

---

## Features

- **Live log tailing.** Reads new lines from the Nginx access log as they arrive, and keeps working after log rotation.
- **Sliding-window detection.** Counts requests over the last 60 seconds, and drops entries that fall outside the window.
- **Risk scoring.** Combines several signals into one score, so one odd signal alone does not trigger a ban.
- **Automatic blocking.** Adds a `DROP` rule in a dedicated `iptables` chain, then removes it when the ban expires (5 minutes by default).
- **Safety limits.** Maximum active bans, a bans-per-minute cap, an allowlist, and a rule that only public IPv4 addresses can be banned.
- **Bans survive restarts.** Active bans are saved to `bans.json` and restored on startup.
- **Slack alerts** with a cooldown, so one ongoing incident doesn't flood the channel.
- **Audit trail.** Every alert goes to `alerts.log` and every ban or unban goes to `bans.log`.
- **Observability.** Prometheus metrics, a Grafana dashboard, and host monitoring with Node Exporter.
- **Runs as a service.** A `systemd` unit starts it at boot and restarts it if it fails.

---

## How the detector works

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
      +-- SUSPICIOUS -> log a warning
      |
      +-- HIGH RISK  -> ban the IP with iptables
                        write alerts.log
                        send Slack alert (with cooldown)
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

## Observability

### How the detector reaches Grafana

The Python detector does not talk to Grafana directly. The data travels through a pipeline:

```text
Python detector  ->  /metrics endpoint  ->  Prometheus  ->  Grafana
```

1. **The detector already tracks the numbers.** It counts HTTP requests, HTTP errors, high-risk events, IP bans and the number of active bans.
2. **It exposes them on `/metrics`** using the Prometheus Python client.
3. **Prometheus scrapes that endpoint** on a regular interval and stores the results as time-series data.
4. **Grafana uses Prometheus as a data source** and turns those metrics into a dashboard I can read at a glance.

### What the dashboard shows

| Metric | Why I watch it |
|---|---|
| HTTP requests | Overall traffic and sudden spikes |
| HTTP errors | Scanners and broken clients |
| High-risk events | How often the detector reaches the ban threshold |
| IP bans | How many bans were created over time |
| Active bans | How many IPs are blocked right now |

### Monitoring the server too

I also added **Node Exporter** on the EC2 instance, so the same dashboard shows the host the detector runs on:

- CPU utilisation
- Memory usage
- Disk usage
- Network activity

That means I'm watching the **application** and the **infrastructure** together. If the detector is busy and the CPU is climbing, I can see both at once.

<!--
  OPTIONAL: add a Grafana screenshot here
  ![Grafana dashboard](./images/grafana-dashboard.png)
-->

---

## Project structure

```text
Nginx-threat-monitor/
├── detector.py              # Entry point
├── config.py                # All settings (thresholds, files, allowlist, alerts)
├── traffic_monitor.py       # Log tailing, sliding window, risk scoring
├── firewall_manager.py      # iptables chain, bans, unbans, saved state
├── email_alert_manager.py   # Alert sender (replace with your Slack module name)
├── tests/
│   └── test_traffic_monitor.py
├── images/
│   └── architecture.png
└── .gitignore
```

Runtime files created in the working directory: `alerts.log`, `bans.log`, `bans.json`.

---

## Requirements

- An Ubuntu server (I run it on AWS EC2) with `iptables`
- Nginx using the default **combined** log format
- Python 3.9 or newer
- The Prometheus Python client: `pip install prometheus-client`
- A Slack incoming webhook for alerts
- Prometheus, Grafana and Node Exporter for the observability stack
- Permission to read the access log and to run `iptables` (see below)

---

## Setup

### 1. Get the code

```bash
git clone https://github.com/NUELRL/Nginx-threat-monitor.git
cd Nginx-threat-monitor
pip install prometheus-client
```

### 2. Allow `iptables` without a password prompt

The monitor calls `sudo -n iptables ...`. The `-n` flag means "never ask for a password", so a missing permission fails immediately instead of hanging. Give a dedicated user access to just that one command:

```bash
sudo useradd --system --home /opt/nginx-threat-monitor --shell /usr/sbin/nologin nginxmon
sudo usermod -aG adm nginxmon        # lets it read /var/log/nginx on Ubuntu
echo 'nginxmon ALL=(root) NOPASSWD: /usr/sbin/iptables' | sudo tee /etc/sudoers.d/nginxmon
sudo chmod 440 /etc/sudoers.d/nginxmon
```

### 3. Configure it with environment variables

Create `/etc/nginx-threat-monitor.env` and keep it out of Git:

```bash
DDOS_MONITOR_LOG_FILE=/var/log/nginx/access.log

# Never ban these: your own IP, your VPN/office, load balancers, health checks
DDOS_MONITOR_ALLOWLIST=203.0.113.7,10.20.3.9

# Slack alerts (use your own variable name from config.py)
# SLACK_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
```

Thresholds, ban length and limits live in `config.py`.

> **Never commit your Slack webhook URL.** Anyone with it can post to your channel. If it ever lands in Git, revoke it in Slack and create a new one.

> **Allowlist first.** Add your own IP before you test, or you can ban yourself. If Nginx sits behind a load balancer or proxy, the log shows the proxy's address instead of the visitor's, so allowlist the proxy ranges as well (see Limitations).

### 4. Run it as a service

Create `/etc/systemd/system/nginx-threat-monitor.service`:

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

`enable` makes it start automatically after a reboot.

### 5. Set up the observability stack

**Node Exporter** (host metrics) listens on port `9100` by default.

**Prometheus** needs to know where to scrape. Add both targets to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: "threat-monitor"
    static_configs:
      - targets: ["localhost:<metrics-port>"]   # the port your detector serves /metrics on

  - job_name: "node"
    static_configs:
      - targets: ["localhost:9100"]
```

Check that both targets show as **UP** at `http://<server>:9090/targets`.

**Grafana** (port `3000` by default):

1. Add a **Prometheus** data source pointing to `http://localhost:9090`.
2. Create a dashboard with panels for the detector metrics and the Node Exporter metrics.

> **Security group tip.** Don't open ports `9090`, `9100`, `3000` or the metrics port to the whole internet. Allow them only from your own IP, or reach them through an SSH tunnel. Metrics and dashboards can reveal a lot about your server.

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

You should also see the Slack message arrive, and the **IP bans** and **Active bans** panels in Grafana move.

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
- **The scoring is rule-based and fixed.** It doesn't learn what "normal" looks like for a given site.

---

## What's next

My next challenge is a **smarter, adaptive anomaly detection system** based on real traffic behaviour instead of fixed thresholds, now that Prometheus and Grafana give me the data to measure it.

Other ideas:

- Escalating ban times for repeat offenders
- IPv6 support with `ip6tables`
- Allowlist support for CIDR ranges
- A `--dry-run` mode that scores and logs without touching the firewall
- Replacing `iptables` with `nftables` or an `ipset` for faster bulk blocking
- Prometheus alert rules for situations such as "detector stopped" or "too many active bans"

---

## What I learned

- How Nginx access logs are structured and how to tail them safely, including through log rotation
- How a sliding window works, and how to evict stale entries
- How to build a risk score from several weak signals instead of one hard rule
- How to drive `iptables` safely from Python, using argument lists rather than shell strings
- Why safety limits matter for any tool that blocks traffic automatically
- How the metrics pipeline fits together: an exporter, Prometheus and Grafana
- That you don't just build systems that work. **You build systems you can observe.**

---

## Roadmap 

### IP geolocation

- [ ] Integrate MaxMind GeoLite2 to identify the approximate country and city of suspicious IP addresses where data is available.
- [ ] Retrieve ISP and ASN information where available, and associate geolocation details with detected security events.
- [ ] Cache lookups and exclude private, loopback and reserved IP addresses from geolocation.
- [ ] Document GeoLite2 database updates and licensing requirements.

### Dockerization

- [ ] Create a production-oriented Dockerfile and add a `.dockerignore` file.
- [ ] Separate production and development dependencies, and configure the application through environment variables.
- [ ] Define how application logs and persistent state are handled.
- [ ] Apply container security best practices, including least privilege.
- [ ] Verify container operation with the required Nginx log and firewall integrations.

### Automated testing and CI/CD

- [ ] Expand unit tests using pytest and add integration tests for log parsing, threat detection and risk scoring.
- [ ] Mock firewall operations in automated tests.
- [ ] Add Python linting and formatting checks using Ruff.
- [ ] Create a GitHub Actions workflow that runs automated checks on pushes and pull requests.
- [ ] Build the Docker image in CI and verify successful image builds and test execution.
