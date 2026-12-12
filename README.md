# IoT Deception Honeypot Network

A self-contained lab that looks like a small industrial site on the network, records everything that touches it, and turns those logs into alerts, attacker profiles, machine-learning anomaly scores and a SOC-style dashboard.

It is built to be run in an isolated VM. Nothing here belongs on a production network.

## What it does

1. **Attracts traffic** with three honeypots: a fake Debian 12 gateway over SSH and Telnet, a fake PLC speaking Modbus, S7comm, EtherNet/IP and FTP, and a malware catcher listening on SMB, RPC, MSSQL, MySQL, MQTT, SIP and PPTP.
2. **Watches the network** with Zeek, one sensor per Docker bridge, using a custom notice script, and with Suricata on the host.
3. **Ships every log** through Filebeat into Elasticsearch. Kibana is used for exploration; a local read-only dashboard is the main view.
4. **Profiles every source IP**: threat score, country, AbuseIPDB reputation, services touched, commands run, credentials tried.
5. **Finds outliers** with Isolation Forest and K-Means over 19 behavioural features per profile.
6. **Tells you about it**: real-time Telegram alerts, a daily Telegram summary, a PDF IOC report, and automatic submission of captured samples to the Triage sandbox.

Everything an attacker sees is fake. Hostnames, IP addresses, users, passwords, API keys and the phone number in `cowrie/honeyfs/` and `conpot/` are decoys, regenerated weekly by `credential_rotation.py`. No real credential or personal data is stored in this repository.

## Architecture

```
                    Internet / lab network
                             |
        +--------------------+--------------------+
        |                    |                    |
   Cowrie               Conpot               Dionaea
 SSH 2222            Modbus 502          SMB 445, RPC 135
 Telnet 2223         S7comm 102          MSSQL 1433, MySQL 3306
 (Debian 12,         EtherNet/IP 44818   MQTT 1883, SIP 5060
  scada-gw01)        FTP 21, web 80      PPTP 1723
        |                    |                    |
        +----------+---------+--------------------+
                   |
              Docker bridges (br-*)
                   |
        +----------+-----------+
        |                      |
      Zeek                 Suricata
  one sensor per         (host sensor,
  bridge, custom          custom rule,
  notice script           eve.json)
        |                      |
        +----------+-----------+
                   |
               Filebeat
                   |
             Elasticsearch
              /          \
          Kibana      soc_proxy.py  (127.0.0.1:8080, read-only)
                            |
                     soc_dashboard.html

  attacker_profiler.py  ->  attacker-profiles
  ml_analyzer.py        ->  ml-analysis, ml-clusters, ml-runs
  alert.py              ->  Telegram (real time)
  daily_report.py       ->  Telegram (daily summary)
  ioc_report.py         ->  PDF report + IOC list
  uploader.py           ->  Triage sandbox
```

## Components

| Layer | Component | What it does |
|---|---|---|
| Honeypots | Cowrie (`cowrie/`) | SSH on 2222 and Telnet on 2223, one Debian 12 identity with hostname `scada-gw01`, decoy filesystem in `cowrie/honeyfs/`, canary token support |
| | Conpot (`conpot/`) | PLC emulation: Modbus, S7comm, EtherNet/IP, FTP, SNMP, BACnet, IPMI, TFTP |
| | Dionaea (`dionaea/`) | Malware capture on SMB, RPC, MSSQL, MySQL, MQTT, SIP, PPTP |
| Network | Zeek (`zeek_detect.zeek`, `start_zeek.sh`) | One sensor per Docker bridge, custom notice types, logs to `logs_and_reports/zeek/<bridge>/notice.log` |
| | Suricata | Host sensor, `eve.json` is picked up by Filebeat |
| Pipeline | Filebeat (`filebeat.yml.example`) | Reads the Cowrie volume, Conpot and Dionaea log folders, Zeek notices and Suricata `eve.json`, writes to Elasticsearch |
| | Elasticsearch, Kibana | Storage and exploration, TLS with certificate verification on by default |
| Analysis | `attacker_profiler.py` | Correlates events into the `attacker-profiles` index, hourly |
| | `ml_analyzer.py` | Isolation Forest and K-Means over 19 features, every 6 hours |
| | `ioc_report.py`, `daily_report.py`, `session_replay.py` | PDF IOC report, daily summary, Cowrie session replay |
| Alerting | `alert.py`, `ml_analyzer.py` | Real-time Telegram alerts with P1-P4 severities, ML anomaly alerts with a per-IP cooldown |
| Dashboard | `soc_dashboard.html`, `soc_proxy.py` | Single-page SOC view behind a localhost-only read-only proxy |

## Repository structure

```
.
|-- alert.py                     # real-time alert engine, Telegram
|-- attacker_profiler.py         # event correlation -> attacker-profiles
|-- ml_analyzer.py               # Isolation Forest + K-Means -> ml-* indices
|-- daily_report.py              # daily Telegram summary
|-- ioc_report.py                # PDF IOC report with AbuseIPDB / VirusTotal enrichment
|-- session_replay.py            # replay a Cowrie session from the JSON log
|-- uploader.py                  # Dionaea -> Triage auto-uploader (always on)
|-- credential_rotation.py       # regenerates the decoy credentials weekly
|-- update_network.py            # optional helper for a VM whose IP changes
|-- soc_proxy.py                 # localhost read-only Elasticsearch proxy
|-- soc_dashboard.html           # dashboard page served by the proxy
|-- zeek_detect.zeek             # custom Zeek notice script
|-- start_zeek.sh                # start/stop/restart/status Zeek on the Docker bridges
|-- harden_egress.sh             # DOCKER-USER egress firewall for the containers
|-- setup_autostart.sh           # systemd services and timers, canary hand-off
|-- filebeat.yml.example         # Filebeat configuration template
|-- requirements.txt             # host-side Python dependencies
|-- .env.example                 # configuration template, no secrets
|-- cowrie/                      # Cowrie source + Debian 12 identity + docker build
|   |-- etc/cowrie.cfg
|   |-- honeyfs/                 # fake /etc, /proc and SCADA decoy files
|   |-- canary_assets.example/   # template only, the real folder is git-ignored
|   `-- docker/                  # Dockerfile, compose file, fake filesystem setup
|-- conpot/                      # Conpot source, custom template, compose file
|-- dionaea/                     # Dionaea source, Dockerfile, compose file
|-- docs/                        # screenshots referenced below (create the folder)
|-- RUNBOOK.md                   # step-by-step setup guide
|-- PRE_DEPLOY_CHECKLIST.md      # VM acceptance tests before exposing the lab
`-- SECURITY_AUDIT.md            # findings, fixes and remaining risks
```

## Requirements

- A VM with Docker and Docker Compose. Give it its own network; do not run it on a machine you care about.
- Python 3.9 or newer on the host for the analysis scripts.
- Elasticsearch and Kibana, reachable over TLS.
- Filebeat and Zeek on the host.
- Optional: a Telegram bot, an AbuseIPDB key, a Triage (tria.ge) key, a VirusTotal key.

## Setup

1. Clone and install the host dependencies:

```bash
git clone <repo-url> honeypot && cd honeypot
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

2. Create the configuration file. Secrets are never stored in the repository; they come from `.env`, which is git-ignored, and `.env.example` is the template:

```bash
cp .env.example .env
chmod 600 .env
# fill in TELEGRAM_BOT_TOKEN, ABUSEIPDB_API_KEY, TRIAGE_API_KEY,
# ELASTIC_PASSWORD, CANARY_TOKEN_URL and the paths for your machine
```

`.env` holds `KEY=value` lines only, with no `export` and no trailing comments, because systemd reads it as an `EnvironmentFile`.

3. Create a canary token at <https://canarytokens.org> and save the URL. `setup_autostart.sh` copies `CANARY_TOKEN_URL` into `cowrie/canary_assets/canary_url.txt`, which is git-ignored, before the image is built:

```bash
mkdir -p cowrie/canary_assets
printf '%s\n' 'https://<your-token>.canarytokens.org/...' > cowrie/canary_assets/canary_url.txt
```

4. Build and start the three honeypots:

```bash
docker build -t dionaea_local ./dionaea
docker compose -f cowrie/docker/docker-compose.yml up -d --build
docker compose -f conpot/docker-compose.yml up -d --build
docker compose -f dionaea/docker-compose.yml up -d
```

5. Start Zeek on the bridges and install Filebeat:

```bash
bash start_zeek.sh start
sudo cp filebeat.yml.example /etc/filebeat/filebeat.yml   # edit paths and settings
sudo filebeat test config -c /etc/filebeat/filebeat.yml
```

6. Install the services, timers and the egress firewall:

```bash
bash setup_autostart.sh
```

The script creates `soc-proxy.service`, `honeypot-alert.service` (runs as root, see limitations), `honeypot-uploader.service`, `honeypot-stack.service`, `honeypot-zeek.service` and `honeypot-egress.service`, plus the timers listed below.

7. Apply the egress firewall on its own if you need to re-run it:

```bash
sudo bash harden_egress.sh apply     # or: status | remove
DRY_RUN=1 bash harden_egress.sh apply    # print the rules without applying them
```

8. Open the dashboard through an SSH tunnel, because the proxy only listens on localhost:

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<vm>
# then browse to http://127.0.0.1:8080
```

The full walkthrough, including Elasticsearch users and the acceptance tests, is in `RUNBOOK.md` and `PRE_DEPLOY_CHECKLIST.md`.

## Configuration

All runtime settings live in `.env`. `.env.example` documents every variable; the ones that matter most:

| Variable | Used by | Meaning |
|---|---|---|
| `PROJECT_ROOT` | all host scripts | Absolute path of the project, also used by Filebeat |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | `alert.py`, `daily_report.py`, `ml_analyzer.py`, `credential_rotation.py` | Alert delivery |
| `ABUSEIPDB_API_KEY`, `TRIAGE_API_KEY`, `VIRUSTOTAL_API_KEY` | `attacker_profiler.py`, `ioc_report.py`, `uploader.py` | Threat intel and sandbox submission |
| `ELASTIC_HOST`, `ELASTIC_USER`, `ELASTIC_PASSWORD`, `ES_VERIFY_SSL`, `ES_CA_CERT` | all analysis scripts, `soc_proxy.py` | Elasticsearch connection; TLS verification is on by default |
| `SOC_PROXY_BIND`, `SOC_PROXY_PORT`, `SOC_PROXY_ES_USER`, `SOC_PROXY_ES_PASSWORD` | `soc_proxy.py` | Dashboard proxy, bound to 127.0.0.1, optionally a read-only ES user |
| `HONEYPOT_IP`, `HONEYPOT_NAME` | `attacker_profiler.py`, `ioc_report.py` | Identity shown in reports |
| `EXCLUDED_IPS`, `EXCLUDED_CIDRS` | `alert.py` | Networks that never raise an alert; `192.168.x` is deliberately not excluded |
| `BRUTE_FORCE_MIN`, `SCADA_ATTACK_MIN`, `LOOP_INTERVAL` | `alert.py` | Detection thresholds |
| `ML_CONTAMINATION`, `ML_N_ESTIMATORS`, `ML_N_CLUSTERS`, `ML_MIN_SAMPLES`, `ML_ALERT_THRESHOLD`, `ML_LOOKBACK_DAYS` | `ml_analyzer.py` | Model settings |
| `UPLOAD_MAX_MB` | `uploader.py` | Largest sample accepted for Triage submission |
| `CANARY_TOKEN_URL`, `CANARY_TOKEN_EMAIL` | `credential_rotation.py`, `setup_autostart.sh` | Canary tokens embedded in the decoy files |

## Automation

`setup_autostart.sh` installs these units:

| Unit | Schedule | Job |
|---|---|---|
| `soc-proxy.service` | always on | Serves the dashboard on 127.0.0.1 |
| `honeypot-alert.service` | always on | Tails the honeypot logs, sends Telegram alerts |
| `honeypot-uploader.service` | always on | Watches `dionaea/var/lib/dionaea/binaries`, submits new samples to Triage |
| `honeypot-stack.service` | at boot | Brings up the three compose stacks |
| `honeypot-zeek.service` | at boot | Starts one Zeek sensor per Docker bridge |
| `honeypot-egress.service` | at boot, before the stack | Applies the egress firewall |
| `honeypot-profiler.service` | always on | `attacker_profiler.py` |
| `honeypot-ml.timer` | every 6 hours | `ml_analyzer.py` |
| `honeypot-daily.timer` | 08:00 | `daily_report.py` |
| `honeypot-ioc.timer` | 08:30 | `ioc_report.py` |
| `honeypot-credrot.timer` | 03:00 | `credential_rotation.py` |

## Detection content

`zeek_detect.zeek` defines six notice types: `PortScan`, `PingSweep`, `SSHBruteForce`, `SSHLoginSuccess`, `HoneypotAccess` and `MalwareDownload`. It maps each honeypot port to a service name, so a notice reads `HONEYPOT ACCESS | Service: FTP Server (Conpot)` instead of a bare port number. Notices are written per bridge to `logs_and_reports/zeek/<bridge>/notice.log` and are read by both `attacker_profiler.py` and Filebeat.

`start_zeek.sh` starts one Zeek process per `br-*` bridge, keeps pidfiles in `logs_and_reports/zeek-run/`, and accepts `start`, `stop`, `restart` and `status`. Set `ZEEK_IFACES` to limit capture to the honeypot bridges on a host that runs other containers.

Suricata runs on the host and writes `eve.json`, which Filebeat reads. The custom rule used in the lab is referenced in the documentation but the `.rules` file is not shipped yet (see roadmap).

## Analysis layer

**`attacker_profiler.py`** runs as a long-running service (one cycle a minute, `PROFILER_INTERVAL`) and builds one document per source IP in `attacker-profiles`: event counts, attack types, services hit, honeypots hit, commands, credentials tried, first and last seen, country, AbuseIPDB score and reports, Tor flag, and a weighted threat score. Test-machine addresses can be listed in `KNOWN_TESTERS` so their traffic is labelled rather than scored as an intrusion.

**`ml_analyzer.py`** reads those profiles and builds 19 features per attacker:

`total_events_log`, `threat_score`, `abuse_score`, `reports_log`, `attack_types`, `services`, `commands`, `credentials`, `honeypots`, `is_tor`, `lifetime_hours_log`, `events_per_hour_log`, `malware_upload`, `ssh_login_success`, `scada_access`, `ssh_brute_force`, `port_scan`, `commands_per_event`, `creds_per_event`.

It scales the matrix, fits an Isolation Forest (contamination and estimator count from `.env`), converts the score to 0-100, fits K-Means over the same matrix, scores the clustering with silhouette, and labels each cluster (scanners, brute-force campaigns, ICS/SCADA-focused activity, malware droppers). Every anomaly carries a written reason. Results go to `ml-analysis`, `ml-clusters` and `ml-runs`; Telegram alerts respect a per-IP cooldown; old documents are pruned after `ML_RETENTION_DAYS`. Below `ML_MIN_SAMPLES` profiles the run is recorded as skipped instead of failing.

**`ioc_report.py`** produces a PDF IOC report over `REPORT_DAYS` (7 by default): event summary, MITRE ATT&CK mapping for commands and alerts, top passwords, attacker table, and AbuseIPDB plus optional VirusTotal enrichment.

**`daily_report.py`** sends a 24-hour Telegram summary: events per honeypot, authentication statistics, top external source IPs (private ranges excluded) and top passwords attempted.

**`alert.py`** tails the honeypot logs, scores each event P1 to P4, escapes every attacker-controlled value before it goes into a Telegram message, and falls back to plain text when Telegram rejects the HTML.

**`uploader.py`** watches `dionaea/var/lib/dionaea/binaries` with watchdog. Dionaea names files by MD5 with no extension, so extension-less files are accepted. It keeps a submitted-hash file to avoid duplicate submissions, enforces `UPLOAD_MAX_MB`, and logs the Triage sample ID and report URL.

**`session_replay.py`** replays a Cowrie session from the JSON log, either in real time or instantly, and can export it to text.

**`update_network.py`** is an optional helper for a VM whose address changes: it detects the new IP and updates `.env`, the firewall rules and the Zeek bridges, then restarts the affected services. Run it from cron every 5 minutes only if you need it.

## Dashboard

`soc_proxy.py` serves `soc_dashboard.html` at `/` and forwards `POST /api/<index>/_search` to Elasticsearch. It only accepts the four index patterns it needs (`filebeat*`, `attacker-profiles*`, `ml-analysis*`, `ml-anomalies*`), checks the `Host`, `Origin` and `Content-Type` headers, caps the request body at 256 KB, and binds to `127.0.0.1`. Point it at a read-only Elasticsearch user with `SOC_PROXY_ES_USER` and reach it over an SSH tunnel.

The page shows event totals per honeypot, Zeek alerts, attacker profiles, ML anomalies with score and reason, top attackers by threat score, top credentials tried, attacker commands and a live alert feed. Data in it comes from attackers, so the page treats every field as untrusted text.

## Security review

`SECURITY_AUDIT.md` records a review of the code written for this project: fifteen findings, all fixed, with the tests used for each. Two are worth naming here.

1. **The dashboard proxy served the whole project folder.** `GET /.env` returned every secret in it: Telegram token, Elasticsearch password and API keys. It now serves `soc_dashboard.html` and nothing else.
2. **The alert filter excluded every address starting with `172.`.** Public scanners in `172.104.0.0/16` and similar ranges never raised an alert. The filter now uses `ipaddress` with an editable CIDR list in `.env`, and a test machine on `192.168.x` still alerts.

The same review covers TLS verification defaults, Telegram HTML injection, the uploader missing extension-less samples, duplicate alert processes, container privileges and resource limits, and what was tested versus what was not.

## Screenshots

| File | What it shows |
|---|---|
| `docs/screenshot-1-dashboard.png` | Dashboard overview: event totals per honeypot, Zeek alerts, attacker profiles and the ML anomaly panel |
| `docs/screenshot-2-breakdown.png` | Attack-type, MITRE technique and honeypot activity breakdown with the total event and profile counts |
| `docs/screenshot-3-zeek-notices.png` | Zeek `notice.log` with the custom notices firing: brute force, honeypot breach, Conpot FTP access |
| `docs/screenshot-4-triage.png` | `uploader.py` skipping an EICAR file, detecting a new sample and receiving the Triage report link |

## Scope and limitations

- This is an isolated lab on hardware I control. Most of the traffic in it is my own testing from a machine inside the network; there was no real targeted intrusion.
- The MITRE ATT&CK techniques shown in reports are derived from my own commands against my own honeypots, not from an external actor.
- The sample submitted to the Triage sandbox was a test file, not live malware.
- The `Ethertype unknown` and similar Suricata events are Docker bridge noise, not attacks. They are useful for tuning, not for reporting.
- Dionaea runs on an Ubuntu 18.04 base and Conpot on Python 3.8. Both are end of life. They were kept because they still capture samples, and they are treated as untrusted code: dropped capabilities, resource limits, no management access, egress firewall.
- `alert.py` runs as root because it reads the Cowrie log from `/var/lib/docker/volumes/`. Bind-mounting that log into the project and running the service as a normal user is the better fix and is listed in `PRE_DEPLOY_CHECKLIST.md`.
- The decoy credentials in `cowrie/honeyfs/` are bait. Never reuse them anywhere real.
- Elasticsearch TLS verification is on by default. `ES_VERIFY_SSL=false` is for an isolated lab only.

## Roadmap

- Commit the Suricata rules file so the custom rule the lab relies on ships with the repository.
- Upgrade the Dionaea and Conpot base images off their end-of-life bases.
- Move `alert.py` off root by bind-mounting the Cowrie log inside the project.
- Add a sample-file quarantine folder with a size and type policy for the Triage uploader.

## Third-party software

This repository bundles copies of [Cowrie](https://github.com/cowrie/cowrie), [Conpot](https://github.com/mushorg/conpot) and [Dionaea](https://github.com/DinoTools/dionaea) with local configuration changes. Each keeps its own license (`cowrie/LICENSE.rst`, `conpot/LICENSE.txt`, `dionaea/LICENSE`) and its original authors' copyright notices.

## Disclaimer

For educational and defensive security research only. You are responsible for the network you expose and for the data you collect.