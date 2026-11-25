# Security review: IoT Honeypot Network

**Scope:** the code written for this project (alert / proxy / uploader / reports / systemd / compose / dashboard) plus the Cowrie, Conpot and Dionaea configuration. The full upstream code of those honeypots was not reviewed line by line.

**Method:** code reading, hands-on tests against the original and the modified versions, and a search for known vulnerabilities.

> Nobody can guarantee "zero vulnerabilities". What was done: close everything that was found, and add layers (egress firewall, resource limits) that reduce the damage if something that was not reviewed gets compromised.

## 1. Issues found and fixed

| # | Severity | Issue | Evidence | Status |
|---|---|---|---|---|
| 1 | Critical | `soc_proxy.py` served the whole project folder, so `GET /.env` returned every secret (Telegram token, Elasticsearch password, API keys) | Tested on the original version: it returned the `.env` contents | Fixed: serves `soc_dashboard.html` only |
| 2 | Critical | The proxy forwarded any path to Elasticsearch using the `elastic` superuser, with no Host/Origin check. Any website opened in the browser could send a `text/plain` POST (no preflight) or use DNS rebinding to reach `_security/user/...` or `_delete_by_query` | Tested: `/api/_security/user/evil` was forwarded with the Authorization header | Fixed: `_search` allowlist on 4 index types, Host / Origin / Content-Type checks, body size limit (13 tests pass) |
| 3 | High | `alert.py` sent Telegram messages with `parse_mode=HTML` and no escaping. Usernames and commands come from the attacker: `<x` makes Telegram reject the message (**the alert is lost**), and `<a href>` injects links into the SOC channel | Tested with a unit test | Fixed: every value is escaped, plain-text resend on a 400 error, 429 handled |
| 4 | High | `alert.py` excluded every IP starting with `172.`, so public scanners (for example 172.104.x and 172.236.x) never raised an alert | Tested | Fixed: `ipaddress`-based check with an editable network list (`EXCLUDED_CIDRS`); a test machine on 192.168.x still raises alerts |
| 5 | High | `ES_VERIFY_SSL` defaulted to `false` in every script, and the proxy always disabled verification (contrary to what the README said) | Code reading | Fixed: default is `true`, and `ES_CA_CERT` is supported |
| 6 | High | No control over outbound connections. Cowrie and Dionaea make real connections on behalf of the attacker (wget/curl/tftp/ftp), and some UDP services can be used for reflection. **CVE-2025-34469** (Cowrie before 2.9.0) is exactly this class | Research: NVD and GitHub advisory GHSA-83jg-m2pm-4jxj | The bundled Cowrie is 2.9.0 (fixed: it has a rate limiter and blocks internal addresses, confirmed in the code). `harden_egress.sh` was added as a second layer that does not depend on that code |
| 7 | High (functional) | `uploader.py` skipped **every** Dionaea sample because they are named by MD5 with no extension. It also ran from an hourly timer while being an infinite loop, so it was killed after an hour and missed whatever arrived in the gap | Tested | Fixed: accepts files without an extension, scans existing files at startup, size limit, now an always-on service |
| 8 | Medium | `credential_rotation.py` writes `honeyfs/root` on the host, but `docker-compose` did not mount it, so containers kept the copy baked into the image and the rotation never reached them | Compose and Dockerfile reading | Fixed: read-only bind mount (**not tested on a real Docker host**) |
| 9 | Medium | `update_network.py` killed `alert.py` and started another copy outside systemd, so `Restart=always` started yet another one, producing duplicate alerts. It also had a personal path in a comment | Code reading | Fixed: uses `systemctl restart`, personal path removed |
| 10 | Medium | `soc_proxy.py`: `json` was not imported (every error response raised `NameError`), and the `.env.example` variable names did not match the code (port 5000 vs 8080, `HOST` vs `BIND`) | Tested | Fixed |
| 11 | Medium | The dashboard queried `attacker-profiles-*` and `ml-anomalies-*`, while the scripts write `attacker-profiles` and `ml-analysis` by default, so the patterns did not match | Code reading | Fixed in the dashboard |
| 12 | Low | Long-running systemd units had no restrictions | Code reading | Added `ProtectSystem=strict`, `ProtectHome`, `RestrictAddressFamilies` and more |
| 13 | Low | Alert timestamps used a fixed UTC+3 offset | Code reading | Now uses `zoneinfo` (Africa/Cairo), which follows daylight saving time |
| 14 | Low | The Cowrie Dockerfile forced the version string `2.5.0` while the code is 2.9.0 | Code reading | Fixed |
| 15 | Low | Container resource limits and privileges | Code reading | `no-new-privileges` and `cap_drop: ALL` (Cowrie, Conpot, Dionaea), `pids_limit` and `mem_limit` |

## 2. What was missing and was added

1. **`ml_analyzer.py` is complete.** About 1,150 lines: config validation, index mappings, 19 behavioural features, Isolation Forest, K-Means, silhouette score, cluster labelling, a reason for every anomaly, bulk writes to `ml-analysis`, `ml-clusters` and `ml-runs`, pruning, and Telegram alerts with a cooldown. Tested on 20 synthetic profiles: 2 anomalies, 4 clusters, silhouette 0.52, and the documents contain `ip` / `attacker_ip` / `anomaly_score` / `reason` / `anomaly_type` in the shape the dashboard reads. **Not tested** against a real Elasticsearch.
2. **Missing files were added:** `start_zeek.sh` (start/stop/restart/status, one sensor per Docker bridge, pidfiles, one log per bridge) and `filebeat.yml.example` (Cowrie/Conpot/Dionaea/Zeek/Suricata, TLS verification, no secrets). Checked with `bash -n` and a YAML parser, **not tested end to end**.
3. **The Cowrie fingerprint is unified on Debian 12 (bookworm)** with hostname `scada-gw01`: `cowrie/etc/cowrie.cfg` (kernel `6.1.0-18-amd64`, OpenSSH `9.2p1 Debian-2+deb12u3`, Telnet enabled, JSON log inside the volume), `honeyfs/etc/{issue,issue.net,hostname,hosts,os-release,debian_version}`, `honeyfs/proc/version` and `docker/setup_fakefs.sh`. The txtcmds path was also fixed (moved from `share/cowrie` to `src/cowrie/data` in Cowrie 2.6) and the Dockerfile now prepares the files before `pip install`. **No real build was run.**
4. **Conpot:** the custom template (S7-300 / "Cairo Industrial Complex") still needs a manual review of its distinctive fields (serial numbers, module names, `creator`).
5. **Dionaea and Conpot are outdated:** Dionaea runs on Ubuntu 18.04 (EOL) and Conpot on Python 3.8 (EOL). They were not upgraded because there was no build/test environment. Treat them as untrusted code: egress firewall, no management access, and an upgrade plan.
6. **Canary tokens:** no token is stored in the repository. They come from `cowrie/canary_assets/` (git-ignored) or `CANARY_TOKEN_URL`, and `setup_autostart.sh` copies them before the build. `update_fspickle.py` is only a wrapper around `setup_decoy_files.py`.
7. **`alert.py` still runs as root** because it reads from `/var/lib/docker/volumes/...`. This is a residual risk: compromising the account means root. The better fix is to bind-mount the log inside the project and run it as a normal user (recorded as a step in `PRE_DEPLOY_CHECKLIST.md`).
8. **The passwords in the decoy files are bait.** They are fake and regenerated by `credential_rotation.py`. Never reuse them anywhere real.

## 3. What was tested and what was not

**Tested:** Python syntax of all scripts (`py_compile`), `analyze_profiles()` on synthetic data (scores / clusters / schema), YAML parsing of `filebeat.yml.example`, `bash -n` on all shell scripts, and the proxy / IP filter / alert escaping / uploader tests mentioned in section 1.

**Not tested (needs a VM):** building the Cowrie image, the bind mounts (`honeyfs` and `cowrie.cfg`), `cap_drop` and `no-new-privileges`, the `harden_egress.sh` rules on real iptables (`DRY_RUN` only), Filebeat end to end, Zeek on real bridges, `ml_analyzer.py` against Elasticsearch, and building the Dionaea image. Run [`PRE_DEPLOY_CHECKLIST.md`](PRE_DEPLOY_CHECKLIST.md) before relying on it.

**Bottom line:** everything found in the code was fixed, and the possible damage is reduced by layers (egress firewall, resource limits, network isolation). This is **not** a guarantee of "zero vulnerabilities", especially for the outdated Dionaea/Conpot and for the parts that were not run in a real environment.

## 4. Sources

- CVE-2025-34469 (Cowrie SSRF in wget/curl): https://nvd.nist.gov/vuln/detail/CVE-2025-34469 and https://github.com/cowrie/cowrie/security/advisories/GHSA-83jg-m2pm-4jxj (fixed in 2.9.0)
- Default Conpot fingerprinting: "Shodan Indicators Used to Detect Standard Conpot Implementations" (IEEE) and the ICSS 2021 paper (Maesschalck et al.)
- Dionaea security warning in its README: https://github.com/rep/dionaea
