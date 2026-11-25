# IoT Deception Honeypot Network

A small lab that pretends to be an industrial / IoT network, lets attackers interact with it, records everything they do, and turns the data into alerts, reports and a SOC-style dashboard.

> **Everything an attacker sees is fake.** The hostnames, IP addresses, usernames, passwords, API keys and phone number in the decoy files (`cowrie/honeyfs/`, `conpot/`) are made-up bait. No real credential or personal data is stored in this repository. Real settings (tokens, passwords) live in your own `.env` file, which is git-ignored.

## What it does

1. **Attracts attackers** with three honeypots: a fake Linux gateway (SSH/Telnet), a fake PLC (Modbus, S7, ...) and a malware catcher (SMB, MSSQL, MySQL, MQTT, SIP, ...).
2. **Watches the network** with Zeek and ships all logs to Elasticsearch through Filebeat.
3. **Builds a profile for every attacker IP** (threat score, country, AbuseIPDB reputation, commands, passwords tried).
4. **Finds unusual behaviour** with machine learning (Isolation Forest + K-Means).
5. **Alerts you** on Telegram, sends a daily PDF report, and shows everything in a read-only dashboard.

## Components

| Layer | Component | Purpose |
|---|---|---|
| Honeypots | **Cowrie** (SSH/Telnet) | Shell interaction, credentials, uploaded files, decoy SCADA documents |
| | **Conpot** (ICS/SCADA) | Modbus / S7-comm style PLC emulation |
| | **Dionaea** (SMB, MSSQL, MySQL, MQTT, SIP, PPTP, RPC) | Malware capture |
| Network | **Zeek** (`zeek_detect.zeek`) | One IDS sensor per Docker bridge, notices in `logs_and_reports/zeek/<bridge>/` |
| Pipeline | **Filebeat** -> **Elasticsearch** -> **Kibana** | Normalised events (`honeypot` field = cowrie / conpot / dionaea / zeek / suricata) |
| Analysis | `attacker_profiler.py` | Correlates events into `attacker-profiles` |
| | `ml_analyzer.py` | Isolation Forest + K-Means -> `ml-analysis`, `ml-clusters`, `ml-runs` |
| | `ioc_report.py`, `daily_report.py`, `session_replay.py` | IOC export, daily PDF, Cowrie session replay |
| Alerting | `alert.py`, `ml_analyzer.py` | Real-time Telegram alerts and ML anomaly alerts with a cooldown |
| Dashboard | `soc_dashboard.html` + `soc_proxy.py` | Read-only SOC view behind a localhost-only proxy |

## Repository layout

```
.
├── alert.py                     # real-time Cowrie alerts
├── attacker_profiler.py         # event correlation -> attacker-profiles
├── ml_analyzer.py               # Isolation Forest + K-Means
├── credential_rotation.py       # regenerates the fake credentials in the decoy files
├── start_zeek.sh                # start/stop/status Zeek on Docker bridges
├── filebeat.yml.example         # Filebeat config template (copy to /etc/filebeat/filebeat.yml)
├── harden_egress.sh             # DOCKER-USER egress firewall
├── setup_autostart.sh           # systemd services/timers + canary hand-off
├── soc_proxy.py                 # localhost read-only Elasticsearch proxy
├── soc_dashboard.html
├── zeek_detect.zeek
├── cowrie/                      # Cowrie + Debian 12 identity + docker build
│   ├── etc/cowrie.cfg           # one identity: Debian 12, hostname scada-gw01
│   ├── honeyfs/                 # fake /etc, /proc and SCADA decoy files
│   ├── canary_assets.example/   # template only; the real canary_assets/ is git-ignored
│   └── docker/                  # Dockerfile + compose + txtcmds setup
├── conpot/                      # Conpot template + compose
├── dionaea/                     # Dionaea Dockerfile + compose
├── RUNBOOK.md                   # step-by-step setup guide
├── PRE_DEPLOY_CHECKLIST.md      # VM acceptance tests before exposing the lab
└── SECURITY_AUDIT.md            # findings, fixes and remaining risks
```

## Quick start

Full guide: [`RUNBOOK.md`](RUNBOOK.md). Tests to run in the VM: [`PRE_DEPLOY_CHECKLIST.md`](PRE_DEPLOY_CHECKLIST.md). Findings and remaining risks: [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).

```bash
git clone <repo-url> honeypot && cd honeypot
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env && chmod 600 .env     # fill in your own values
```

Before building Cowrie, create your own canary token at <https://canarytokens.org> and save it:

```bash
mkdir -p cowrie/canary_assets
printf '%s\n' 'https://<your-token>.canarytokens.com/...' > cowrie/canary_assets/canary_url.txt
```

`setup_autostart.sh` also copies `CANARY_TOKEN_URL` from `.env` into that file, so the URL never has to be in the repository. Optional `.docx` / `.ps1` tokens are described in `cowrie/canary_assets.example/README.md`.

Build and start:

```bash
docker build -t dionaea_local ./dionaea
docker compose -f cowrie/docker/docker-compose.yml up -d --build
docker compose -f conpot/docker-compose.yml up -d --build
docker compose -f dionaea/docker-compose.yml up -d
```

Then install the pipeline:

```bash
sudo cp filebeat.yml.example /etc/filebeat/filebeat.yml   # edit paths and settings
sudo filebeat test config -c /etc/filebeat/filebeat.yml
bash start_zeek.sh status
bash setup_autostart.sh     # systemd services/timers, egress firewall, Zeek unit
```

`filebeat.yml.example` reads Cowrie from the `docker_cowrie-var` volume, Conpot and Dionaea from their bind-mounted log folders, and Zeek from `logs_and_reports/zeek/*/notice.log`.

## ML analyzer

`ml_analyzer.py` reads `attacker-profiles` and builds 19 behaviour features per attacker (volume, threat and abuse scores, number of attack types / services / honeypots touched, commands and credentials tried, Tor usage, campaign length, event rate, attack-type flags, ...). Then it:

1. scales the data and fits an **Isolation Forest** (`ML_N_ESTIMATORS`, `ML_CONTAMINATION`), turning raw scores into 0-100;
2. fits **K-Means** (`ML_N_CLUSTERS`) and labels each cluster (malware droppers, ICS/SCADA-focused, brute-force campaigns, scanners, ...);
3. writes anomalies to `ml-analysis`, cluster summaries to `ml-clusters` and run health to `ml-runs`;
4. optionally sends Telegram alerts with a per-IP cooldown;
5. deletes old ML documents (`ML_RETENTION_DAYS`).

It runs from the `honeypot-ml` timer every 6 hours (see `setup_autostart.sh`). If there are fewer than `ML_MIN_SAMPLES` profiles it records a `skipped` run instead of failing. All settings are in `.env.example`.

## Security notes

- `soc_proxy.py` binds to `127.0.0.1`, serves only the dashboard, forwards only read-only `_search` calls (use a read-only ES user) and checks Host / Origin / Content-Type. Reach it through an SSH tunnel.
- TLS verification to Elasticsearch is ON by default. Use `ES_CA_CERT` for a self-signed CA. `ES_VERIFY_SSL=false` is for an isolated lab only.
- `harden_egress.sh` limits what the honeypot containers may connect to (no LAN, no mail, no outbound UDP, rate-limited). Run it.
- Cowrie mounts its identity files read-only. Cowrie, Conpot and Dionaea run with `no-new-privileges`, dropped capabilities, PID / memory limits and rotating logs.
- Data shown in the dashboard comes from attackers, so treat it as untrusted input.
- Run the honeypots in an isolated network or VM. Never on a production network.
- Attacker data, logs, binaries, `.env`, `filebeat.yml` and real canary assets are excluded by `.gitignore`.

## What was tested / known limitations

**Tested:** Python syntax and imports, `ml_analyzer.analyze_profiles()` on synthetic profiles (scores, clusters, document schema), YAML parsing of `filebeat.yml.example`, and `bash -n` on all shell scripts. The fixes in `soc_proxy.py`, `alert.py` and `uploader.py` were tested as described in `SECURITY_AUDIT.md`.

**Not tested yet** (no Docker / Elasticsearch / Zeek in the development environment): the Cowrie image build, `honeyfs` bind mounts, `cap_drop`, the `harden_egress.sh` iptables rules (only `DRY_RUN`), Filebeat end to end, and Zeek capture on real bridges. Run `PRE_DEPLOY_CHECKLIST.md` in the VM before exposing the lab.

Dionaea still uses an Ubuntu 18.04 base image and Conpot runs on Python 3.8; both are end-of-life. They were not upgraded because they could not be built and tested. Treat them as untrusted code, keep them behind the egress firewall and plan an upgrade.

## Third-party software

This repository bundles copies of [Cowrie](https://github.com/cowrie/cowrie), [Conpot](https://github.com/mushorg/conpot) and [Dionaea](https://github.com/DinoTools/dionaea) with local configuration changes. Each keeps its own license (`cowrie/LICENSE.rst`, `conpot/LICENSE.txt`, `dionaea/LICENSE`) and its original authors' copyright notices.

## Disclaimer

For educational and defensive security research only. You are responsible for the network you expose and for the data you collect.
