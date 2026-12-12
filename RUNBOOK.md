# Runbook (Ubuntu 24.04 VM)

> **Read this first:** the honeypot receives real attacks. Run it in a VM/VLAN isolated from your real network, with no route to any of your own machines. Never run it on your home or work computer.

## 0. Requirements

Ubuntu 24.04, Docker + `docker compose`, Python 3.12 + venv, Elasticsearch 8 + Kibana + Filebeat, Zeek and Suricata (optional, for network analysis). At least 8 GB RAM.

## 1. Network isolation

- Put the VM on a separate network (host-only / VLAN) with no access to your other devices.
- If you expose it to the internet, port-forward only the ports you need on the router.
- Run `harden_egress.sh` (step 8) so the containers cannot be used to attack anyone.

## 2. Prepare the project

```bash
git clone <repo-url> ~/honeypot && cd ~/honeypot
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env && chmod 600 .env     # fill in PROJECT_ROOT, ELASTIC_PASSWORD, Telegram and API keys
```

In `.env` keep `ES_VERIFY_SSL=true` and set `ES_CA_CERT` and `REQUESTS_CA_BUNDLE` to the Elasticsearch CA certificate (`/etc/elasticsearch/certs/http_ca.crt`).

## 3. Move your real SSH port (before Cowrie takes port 22)

On Ubuntu 24.04 the SSH port is set by `ssh.socket`:

```bash
sudo mkdir -p /etc/systemd/system/ssh.socket.d
printf '[Socket]\nListenStream=\nListenStream=2200\n' | sudo tee /etc/systemd/system/ssh.socket.d/port.conf
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket
sudo ufw allow from <management-network>/24 to any port 2200
```

**Open a new SSH session on port 2200 and confirm it works before closing your current session.**

## 4. Elasticsearch read-only user for the dashboard

```bash
CA=/etc/elasticsearch/certs/http_ca.crt
curl --cacert $CA -u elastic -X POST https://localhost:9200/_security/role/soc_dashboard_ro \
  -H 'Content-Type: application/json' \
  -d '{"cluster":["monitor"],"indices":[{"names":["filebeat-*","attacker-profiles*","ml-*"],"privileges":["read","view_index_metadata"]}]}'
curl --cacert $CA -u elastic -X POST https://localhost:9200/_security/user/soc_ro \
  -H 'Content-Type: application/json' -d '{"password":"<strong-password>","roles":["soc_dashboard_ro"]}'
```

Put them in `.env`: `SOC_PROXY_ES_USER=soc_ro` and `SOC_PROXY_ES_PASSWORD=...`. Even if the proxy is compromised, it cannot write or delete anything.

## 5. Filebeat and Zeek

Both have ready-made files in the repo: `filebeat.yml.example` and `start_zeek.sh`.

**Filebeat:**

```bash
sudo cp filebeat.yml.example /etc/filebeat/filebeat.yml
# Edit the paths if the project is not in /home/youruser/honeypot, and check the volume name:
docker volume ls | grep cowrie-var
# It should show: docker_cowrie-var (or the project name you used with compose)
sudo filebeat test config -c /etc/filebeat/filebeat.yml
sudo filebeat test output  -c /etc/filebeat/filebeat.yml
sudo systemctl enable --now filebeat
```

It reads `cowrie.json` from the volume, `conpot/logs/conpot.log`, `dionaea/var/log/dionaea/*.log` and `logs_and_reports/zeek/*/notice.log`. TLS verification is enabled; set `ES_CA_CERT` and `ELASTIC_*` according to your `.env`. The real `/etc/filebeat/filebeat.yml` lives outside the repo, and a local `filebeat.yml` is git-ignored.

**Zeek:**

```bash
sudo bash start_zeek.sh start
sudo bash start_zeek.sh status
sudo tail -f logs_and_reports/zeek/*/notice.log
```

`start_zeek.sh` finds the Docker bridges (`br-*`), runs Zeek on each one and writes pidfiles to `logs_and_reports/zeek-run/`. `update_network.py` calls it automatically when bridge IDs change. For specific interfaces: `ZEEK_IFACES="br-aaa,br-bbb" bash start_zeek.sh restart`.

## 6. Start the containers

```bash
# canary token (skip if you already ran setup_autostart.sh)
mkdir -p cowrie/canary_assets
printf '%s\n' '<your-canary-token-url>' > cowrie/canary_assets/canary_url.txt

docker build -t dionaea_local ./dionaea
docker compose -f cowrie/docker/docker-compose.yml up -d --build
docker compose -f conpot/docker-compose.yml up -d --build
docker compose -f dionaea/docker-compose.yml up -d
```

**Cowrie has one identity: Debian 12 (bookworm), hostname `scada-gw01`**, defined in `cowrie/etc/cowrie.cfg`, `cowrie/honeyfs/*` and `cowrie/docker/setup_fakefs.sh`. The config is mounted read-only, so you do not need `docker cp` or a rebuild when you change the identity; just run `docker restart cowrie`.

**Telnet is enabled** in `cowrie/etc/cowrie.cfg` (`listen_endpoints = tcp:2223`).

**To let Cowrie take ports 22/23:** in `cowrie/docker/docker-compose.yml` change `"2222:2222"` to `"22:2222"` and `"2223:2223"` to `"23:2223"` (after step 3).

**Important:** the bind mounts, `cap_drop` and `honeyfs` were not tested on a real Docker host during development. Run `PRE_DEPLOY_CHECKLIST.md` in the VM.

## 7. Autostart

```bash
bash setup_autostart.sh
```

This copies `CANARY_TOKEN_URL` to `cowrie/canary_assets/canary_url.txt` and creates the `soc-proxy`, `honeypot-alert`, `honeypot-uploader` and `honeypot-profiler` services, timers for ML / reports / credential rotation, `honeypot-stack` for compose, `honeypot-egress` for the firewall and `honeypot-zeek` for Zeek. Check the state:

```bash
systemctl status honeypot-zeek honeypot-stack honeypot-egress --no-pager
systemctl list-timers 'honeypot-*'
```

## 8. Egress firewall

```bash
DRY_RUN=1 bash harden_egress.sh apply     # review the rules first
sudo bash harden_egress.sh apply          # or let setup_autostart.sh run it
```

Rule 2 only lets containers reach the real Docker bridge subnets, which the script reads with `docker network inspect`. If Docker is not running yet, or you use bridge subnets it cannot see, pass them explicitly:

```bash
DOCKER_SUBNETS="172.17.0.0/16 172.18.0.0/16" sudo bash harden_egress.sh apply
```

Test from any container on the default bridge:

```bash
docker run --rm curlimages/curl -m 5 http://<IP-of-a-machine-on-your-LAN>    # must fail
docker run --rm curlimages/curl -m 5 -I https://example.com                  # must work
```

If services run but no data arrives (for example Dionaea samples), check `sudo bash harden_egress.sh status` for drops.

## 9. Dashboard

```bash
ssh -p 2200 -L 8080:127.0.0.1:8080 user@<honeypot-ip>
# then open: http://127.0.0.1:8080/soc_dashboard.html
```

The proxy listens on `127.0.0.1` only. If you connect through a different local port, add it to `SOC_PROXY_ALLOWED_HOSTS`.

## 10. Check that it works

| Test | Expected |
|---|---|
| From another machine: `nmap -sS -sU -p 22,23,21,80,102,135,445,502,1433,1883,3306,5060,44818 <ip>` | Ports are open |
| `ssh root@<ip>` and try a password | Cowrie accepts it and the login appears in `cowrie.json` |
| `ssh root@<ip>` then `cat /etc/os-release`, `uname -a`, `hostname` | Debian 12 / `6.1.0-18-amd64` / `scada-gw01` (same identity everywhere) |
| Telegram alert after a login attempt | Arrives within `LOOP_INTERVAL` seconds |
| `curl http://127.0.0.1:8080/.env` | 404 |
| `systemctl list-timers 'honeypot-*'` | Timers are running |
| `journalctl -u honeypot-alert -n 50` | No errors |
| `sudo bash start_zeek.sh status` | Every bridge has a running pid |
| `ls logs_and_reports/zeek/*/notice.log` | Notice files exist |
| `curl -s localhost:9200/attacker-profiles/_count -u soc_ro` | Count > 0 after an hour |
| `python3 ml_analyzer.py` once you have at least 5 profiles | Writes documents to `ml-analysis`, `ml-clusters` and `ml-runs` |
| `curl -s 'localhost:9200/ml-analysis/_search?size=1'` | Contains `anomaly_score` and `reason` |

> Running `ml_analyzer.py` by hand needs `.env` loaded: `set -a; source .env; set +a`, or let the timer run it.

## 11. Before you publish to GitHub

- Create your own canary token at <https://canarytokens.org> and put it in `.env` (`CANARY_TOKEN_URL`) or in `cowrie/canary_assets/canary_url.txt`. The `REPLACE_ME` values in `cowrie/honeyfs/root/` are replaced when `credential_rotation.py` runs with your token.
- Publish from a clean repository (`git init`) and scan it before pushing: `gitleaks detect --source . -v`.
- Never commit `.env`, `logs_and_reports/`, `binaries/`, `filebeat.yml` or `cowrie/canary_assets/` (all are in `.gitignore`).
- Make sure `cowrie/etc/cowrie.cfg` is **not** ignored (`!etc/cowrie.cfg` is set in `cowrie/.gitignore`).
- Run `python -m py_compile *.py` and `bash -n *.sh` before committing.

## 12. Maintenance

Update the images regularly (`docker compose pull/build`), watch the Elasticsearch disk usage, check `harden_egress.sh status` weekly, and rotate the decoy credentials with `credential_rotation.py` (it runs automatically at 03:00). Check `ml-runs` if the ML timer starts failing.

**Dionaea and Conpot are outdated:** Dionaea runs on Ubuntu 18.04 (EOL) and Conpot on Python 3.8 (EOL). They were not upgraded because there was no build/test environment. Keep them behind the egress firewall, treat them as untrusted code and plan an upgrade.

## 13. Pre-deploy test list

Run [`PRE_DEPLOY_CHECKLIST.md`](PRE_DEPLOY_CHECKLIST.md) on the VM: container builds, identity check, `cap_drop`, firewall, Filebeat, Zeek, ML and the read-only ES user. Any item you skip must be listed in the README / SECURITY_AUDIT as untested.
