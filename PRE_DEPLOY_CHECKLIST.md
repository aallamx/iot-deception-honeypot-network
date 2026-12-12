# Pre-deploy test checklist (VM only)

Goal: everything in the code was checked for syntax, but **Docker, iptables, honeyfs, cap_drop, Filebeat and Zeek were not tested in a real environment**. This list verifies each item on an isolated VM before you show the project or expose it to the internet.

> Run it on a VM snapshot you can roll back to. Never run it on a production network.

---

## 0. Before you start

- [ ] Ubuntu 24.04 VM, host-only / VLAN network, no route to your real network.
- [ ] A clean snapshot.
- [ ] `.env` created from `.env.example`, with no secrets copied from anywhere else.
- [ ] `chmod 600 .env`.
- [ ] Your own canary token is set in `.env` or in `cowrie/canary_assets/canary_url.txt`.

```bash
cd ~/honeypot
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
set -a; source .env; set +a
```

---

## 1. Check the repo before building

- [ ] No canary token is committed:

```bash
grep -rIn --exclude-dir=.git --exclude-dir=venv --exclude='*.example' \
  -e 'canarytokens.com' . || echo "clean"
```

- [ ] No `.env`, logs or binaries are tracked:

```bash
git status --short
git check-ignore -v .env logs_and_reports binaries cowrie/canary_assets
git check-ignore -v cowrie/etc/cowrie.cfg && echo "BAD: cowrie.cfg ignored" || echo "OK: cowrie.cfg tracked"
```

- [ ] Python / shell / YAML:

```bash
python3 -m py_compile *.py cowrie/setup_decoy_files.py cowrie/update_fspickle.py
for f in *.sh cowrie/docker/setup_fakefs.sh; do bash -n "$f" || echo "FAIL $f"; done
python3 -c "import yaml; yaml.safe_load(open('filebeat.yml.example'))" && echo "YAML OK"
```

- [ ] gitleaks over the whole history (if there is one):

```bash
gitleaks detect --source . -v
```

---

## 2. Elasticsearch and the read-only user

- [ ] Elasticsearch is running and `curl --cacert $ES_CA_CERT -u elastic:... https://localhost:9200` returns cluster info.
- [ ] The role and user exist:

```bash
CA=/etc/elasticsearch/certs/http_ca.crt
curl --cacert $CA -u elastic -X POST https://localhost:9200/_security/role/soc_dashboard_ro \
  -H 'Content-Type: application/json' \
  -d '{"cluster":["monitor"],"indices":[{"names":["filebeat-*","attacker-profiles*","ml-*"],"privileges":["read","view_index_metadata"]}]}'
curl --cacert $CA -u elastic -X POST https://localhost:9200/_security/user/soc_ro \
  -H 'Content-Type: application/json' \
  -d '{"password":"<STRONG-PASSWORD>","roles":["soc_dashboard_ro"]}'
```

- [ ] `soc_ro` can read but cannot write:

```bash
curl --cacert $CA -u soc_ro:<PASS> 'https://localhost:9200/filebeat-*/_search?size=1'   # 200
curl --cacert $CA -u soc_ro:<PASS> -X POST 'https://localhost:9200/filebeat-test/_doc' \
  -H 'Content-Type: application/json' -d '{"x":1}'                                        # 403
```

---

## 3. Build and start the containers

```bash
docker build -t dionaea_local ./dionaea
docker compose -f cowrie/docker/docker-compose.yml up -d --build
docker compose -f conpot/docker-compose.yml up -d --build
docker compose -f dionaea/docker-compose.yml up -d
docker compose -f cowrie/docker/docker-compose.yml ps
docker compose -f conpot/docker-compose.yml ps
docker compose -f dionaea/docker-compose.yml ps
```

- [ ] All containers are `running` with no restart loop: `docker ps -a`.
- [ ] Cowrie logs have no traceback: `docker logs --tail 100 cowrie`.
- [ ] The volume exists: `docker volume ls | grep cowrie-var`.
- [ ] `cowrie.json` is written inside the volume:

```bash
docker run --rm -v docker_cowrie-var:/v alpine ls -l /v/log/cowrie/
```

> If your compose project name is different, the volume will be `<project>_cowrie-var`; adjust `filebeat.yml` and `COWRIE_LOG_PATH` to the real name.

---

## 4. One identity (Debian 12)

- [ ] Host files are all Debian 12:

```bash
grep -RIn -e 'CentOS' -e 'Debian 7' -e '3\.2\.0-4' -e '3\.10\.0-1160' \
  cowrie/honeyfs cowrie/etc/cowrie.cfg cowrie/docker/setup_fakefs.sh || echo "identity clean"
```

- [ ] From an SSH/Telnet session on Cowrie:

```bash
hostname                 # scada-gw01
cat /etc/os-release      # Debian GNU/Linux 12 (bookworm)
cat /etc/debian_version  # 12.5
uname -a                 # Linux scada-gw01 6.1.0-18-amd64 ... x86_64 GNU/Linux
cat /etc/issue           # Debian GNU/Linux 12
ps aux                   # no "command not found" errors
ifconfig                 # eth0 192.168.1.45
ls -la /root             # readme.txt backup.sh config.ini credentials.txt
```

- [ ] SSH banner:

```bash
ssh -o StrictHostKeyChecking=no -p 2222 root@127.0.0.1 exit
# must show: SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
```

- [ ] The decoys contain your token (not `REPLACE_ME`) after `credential_rotation.py` runs:

```bash
grep -RIn 'REPLACE_ME' cowrie/honeyfs/root/ && echo "STILL PLACEHOLDER" || echo "rotated"
```

- [ ] The canary is **not** baked into the final image:

```bash
IMG=$(docker compose -f cowrie/docker/docker-compose.yml images -q cowrie | head -n1)
docker run --rm --entrypoint /cowrie/cowrie-env/bin/python3 "$IMG" \
  -c "import os; print('canary_assets present:', os.path.exists('/cowrie/cowrie-git/canary_assets'))"
# expected: False
```

---

## 5. Mounts and permissions

- [ ] `honeyfs` and `cowrie.cfg` are mounted correctly:

```bash
docker inspect cowrie --format '{{json .Mounts}}' | python3 -m json.tool
```

You should see:
- `.../cowrie/honeyfs -> /cowrie/cowrie-git/honeyfs` with `RW=false`
- `.../cowrie/etc/cowrie.cfg -> /cowrie/cowrie-git/etc/cowrie.cfg` with `RW=false`

- [ ] `cap_drop` and `no-new-privileges`:

```bash
docker inspect cowrie --format 'CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}}'
docker inspect conpot --format 'CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}}'
# expected: CapDrop=[ALL] SecurityOpt=[no-new-privileges:true]
```

- [ ] No privilege escalation from inside the container:

```bash
docker exec cowrie /cowrie/cowrie-env/bin/python3 -c \
  "import os; print('uid', os.getuid()); open('/etc/shadow','a')" 2>&1 | head
# expected: PermissionError / read-only
```

- [ ] Editing `cowrie/etc/cowrie.cfg` on the host plus `docker restart cowrie` shows up in the session (no rebuild).
- [ ] Editing `cowrie/honeyfs/root/readme.txt` plus `docker restart cowrie` shows up in `cat /root/readme.txt`.

---

## 6. Egress firewall

```bash
DRY_RUN=1 bash harden_egress.sh apply     # review the rules
sudo bash harden_egress.sh apply
sudo bash harden_egress.sh status
```

- [ ] Connections to your local network are blocked:

```bash
docker run --rm curlimages/curl -m 5 http://<LAN-IP> ; echo "exit=$?"   # non-zero
```

- [ ] Allowed internet access works (if your policy allows it):

```bash
docker run --rm curlimages/curl -m 8 -I https://example.com ; echo "exit=$?"
```

- [ ] Outbound UDP is blocked or limited (test from a container that has `nc` or `dig`):

```bash
docker run --rm alpine sh -c 'apk add -q bind-tools; dig +time=3 +tries=1 @8.8.8.8 example.com' ; echo "exit=$?"
```

- [ ] The rules survive a reboot: `sudo bash harden_egress.sh status` and `systemctl status honeypot-egress`.

> If something does not work (for example Dionaea cannot download samples), look at the drops in `status` and adjust `harden_egress.sh`, but do not open all outbound traffic.

---

## 7. Filebeat

```bash
sudo cp filebeat.yml.example /etc/filebeat/filebeat.yml
# edit PROJECT_ROOT / COWRIE_LOG_PATH / ELASTIC_* / ES_CA_CERT
sudo filebeat test config -c /etc/filebeat/filebeat.yml
sudo filebeat test output  -c /etc/filebeat/filebeat.yml
sudo systemctl enable --now filebeat
sudo journalctl -u filebeat -n 50 --no-pager
```

- [ ] Indices were created: `curl --cacert $CA -u elastic:... 'https://localhost:9200/_cat/indices/filebeat-*?v'`.
- [ ] A Cowrie event arrived:

```bash
curl --cacert $CA -u elastic:... 'https://localhost:9200/filebeat-*/_search?q=honeypot:cowrie&size=1'
```

- [ ] The `honeypot` field is correct for every source: cowrie / conpot / dionaea / zeek.
- [ ] No TLS errors in the log (do not set `verification_mode: none`).

---

## 8. Zeek

```bash
sudo bash start_zeek.sh start
sudo bash start_zeek.sh status
ls -l logs_and_reports/zeek/*/
sudo tail -n 20 logs_and_reports/zeek/*/notice.log
```

- [ ] Every `br-*` bridge has a running pid.
- [ ] After `nmap -sS -p 22,23,502 <honeypot-ip>` from another machine, `notice.log` grows.
- [ ] When a bridge changes, `update_network.py` restarts Zeek without duplicates:

```bash
python3 update_network.py
sudo bash start_zeek.sh status
```

- [ ] `systemctl restart honeypot-zeek` cleans up old processes (no orphan `zeek` processes):

```bash
pgrep -a zeek
```

---

## 9. ML

Once you have at least 5 real profiles:

```bash
set -a; source .env; set +a
python3 ml_analyzer.py
curl --cacert $CA -u elastic:... 'https://localhost:9200/ml-analysis/_search?size=1&sort=@timestamp:desc'
curl --cacert $CA -u elastic:... 'https://localhost:9200/ml-clusters/_search?size=5'
curl --cacert $CA -u elastic:... 'https://localhost:9200/ml-runs/_search?size=1&sort=@timestamp:desc'
```

- [ ] `ml-runs.status = ok` (or `skipped` with a reason if there are too few profiles).
- [ ] `ml-analysis` has `ip`, `attacker_ip`, `anomaly_score` (0-100), `reason`, `anomaly_type`, `@timestamp`.
- [ ] `ml-clusters` has `label`, `size`, `centroid`, `silhouette`.
- [ ] No duplicate documents for the same IP on the same day (same `_id`).
- [ ] If Telegram is configured: one alert per IP within `ML_ALERT_COOLDOWN_HOURS`.
- [ ] After changing `ML_N_CLUSTERS` / `ML_CONTAMINATION` in `.env` and re-running, the results change.

> For a quick test without polluting the real index, use a temporary index:
> `ES_ATTACKER_INDEX=attacker-profiles-test python3 ml_analyzer.py` after loading fixtures into it, then delete it.

---

## 10. Dashboard and proxy

```bash
ssh -p 2200 -L 8080:127.0.0.1:8080 user@<honeypot-ip>
```

- [ ] `http://127.0.0.1:8080/soc_dashboard.html` opens.
- [ ] `curl -i http://127.0.0.1:8080/.env` returns 404.
- [ ] `curl -i -X POST http://127.0.0.1:8080/api/_security/user/evil` returns 403.
- [ ] `curl -i -H 'Origin: http://evil.example' http://127.0.0.1:8080/api/filebeat-*/_search` returns 403.
- [ ] The proxy is not listening on `0.0.0.0`: `ss -ltnp | grep 8080`.
- [ ] The ML panel shows data (not empty) after running `ml_analyzer.py`.

---

## 11. systemd and reboot

```bash
bash setup_autostart.sh
systemctl status soc-proxy honeypot-alert honeypot-uploader honeypot-profiler honeypot-stack honeypot-egress honeypot-zeek --no-pager
systemctl list-timers 'honeypot-*'
sudo reboot
```

After the reboot:

- [ ] Containers are back: `docker ps`.
- [ ] Zeek is back: `sudo bash start_zeek.sh status`.
- [ ] The firewall is back: `sudo bash harden_egress.sh status`.
- [ ] Timers are running: `systemctl list-timers 'honeypot-*'`.
- [ ] The profiler is running as a service and saving its cursor: `systemctl status honeypot-profiler --no-pager` and `ls -l logs_and_reports/profiler_state.json`.
- [ ] No service is in `failed`: `systemctl --failed`.

---

## 12. Canary and decoys

- [ ] Your token works: open its URL from a browser outside the VM (or use the test feature in canarytokens) and confirm the alert arrives.
- [ ] `credential_rotation.py` writes your token into `cowrie/honeyfs/root/*` (run it once by hand):

```bash
set -a; source .env; set +a
python3 credential_rotation.py
grep -RIn 'REPLACE_ME' cowrie/honeyfs/root/ || echo "OK"
```

- [ ] After rotation: `docker restart cowrie`, then `cat /root/readme.txt` from a Cowrie session.
- [ ] The `.docx` / `.ps1` tokens (if used) are in `cowrie/canary_assets/` and not in git.

---

## 13. After a successful run

- [ ] Note in the README / SECURITY_AUDIT that these items were run on a VM on a given date.
- [ ] If any item fails, record it as a known limitation. Do not claim it is fixed.
- [ ] Take a new VM snapshot before showing the project.
- [ ] Never push a snapshot, `.env` or `logs_and_reports/` to GitHub.
