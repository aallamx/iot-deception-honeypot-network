#!/usr/bin/env bash
# Generates and enables all systemd services and timers for the honeypot.
# Usage:   bash setup_autostart.sh
# Options: PROJ=/path ENV_FILE=/path/.env PY=/path/python bash setup_autostart.sh
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as a normal user, not root (it asks for sudo when needed)"; exit 1
fi

U="$(id -un)"
H="$HOME"
PROJ="${PROJ:-$H/honeypot}"
ENV_FILE="${ENV_FILE:-$PROJ/.env}"
PY="${PY:-/usr/bin/python3}"        # if you use a venv, put its python path here
UNITS=/etc/systemd/system
ENABLE=()

[ -d "$PROJ" ]     || { echo "Project directory not found: $PROJ"; exit 1; }
[ -f "$ENV_FILE" ] || { echo "Env file not found: $ENV_FILE"; exit 1; }
chmod 600 "$ENV_FILE"
mkdir -p "$PROJ/logs_and_reports"

# ---------- canary token: copy .env value into the Cowrie build context ----------
# No canary token is stored in the repository. The Cowrie image reads
# cowrie/canary_assets/canary_url.txt (git-ignored) at build time.
CANARY_URL="$(grep -E '^[[:space:]]*CANARY_TOKEN_URL=' "$ENV_FILE" 2>/dev/null | tail -n1 | cut -d= -f2- | tr -d '\r' || true)"
CANARY_URL="${CANARY_URL%\"}"; CANARY_URL="${CANARY_URL#\"}"
if [ -n "$CANARY_URL" ]; then
  mkdir -p "$PROJ/cowrie/canary_assets"
  printf '%s\n' "$CANARY_URL" > "$PROJ/cowrie/canary_assets/canary_url.txt"
  chmod 600 "$PROJ/cowrie/canary_assets/canary_url.txt"
  echo "Canary token copied to cowrie/canary_assets/canary_url.txt"
else
  echo "Warning: CANARY_TOKEN_URL is empty, a placeholder will be used. Create a new token before deploying."
fi

# Note: systemd EnvironmentFile does not understand "export VAR=..." or $VAR inside values
if grep -qE '^\s*export ' "$ENV_FILE"; then
  echo "Warning: 'export' found in $ENV_FILE. Remove it (KEY=value lines only)"
fi

put() { sudo tee "$1" >/dev/null; }

# ---------- long-running service ----------
svc() {  # svc <name> <script> <description>
  local n="$1" s="$2" d="$3"
  [ -f "$PROJ/$s" ] || { echo "skip: $s not found"; return; }
  put "$UNITS/$n.service" <<EOF
[Unit]
Description=$d
After=network-online.target docker.service elasticsearch.service
Wants=network-online.target

[Service]
User=${4:-$U}
WorkingDirectory=$PROJ
EnvironmentFile=$ENV_FILE
ExecStart=$PY $PROJ/$s
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$PROJ/logs_and_reports
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true

[Install]
WantedBy=multi-user.target
EOF
  ENABLE+=("$n.service")
}

# ---------- periodic script (service + timer) ----------
timer() {  # timer <name> <script> <OnCalendar> <description>
  local n="$1" s="$2" cal="$3" d="$4"
  [ -f "$PROJ/$s" ] || { echo "skip: $s not found"; return; }
  put "$UNITS/$n.service" <<EOF
[Unit]
Description=$d
After=network-online.target elasticsearch.service
Wants=network-online.target

[Service]
Type=oneshot
User=$U
WorkingDirectory=$PROJ
EnvironmentFile=$ENV_FILE
ExecStart=$PY $PROJ/$s
TimeoutStartSec=1h
EOF
  put "$UNITS/$n.timer" <<EOF
[Unit]
Description=Timer: $d

[Timer]
OnCalendar=$cal
Persistent=true
RandomizedDelaySec=30

[Install]
WantedBy=timers.target
EOF
  ENABLE+=("$n.timer")
}

# ================= Long-running services =================
svc soc-proxy soc_proxy.py "SOC Proxy (localhost only)"
svc honeypot-alert alert.py "Honeypot real-time alerts" root   # root because COWRIE_LOG_PATH is inside /var/lib/docker
svc honeypot-uploader uploader.py "Dionaea -> Triage uploader (always-on watcher)"
svc honeypot-profiler attacker_profiler.py "Attacker profiler (always on)"   # loops for ever: a service, not a timer

# ================= Periodic scripts (adjust the schedules as you like) =================
timer honeypot-ml          ml_analyzer.py         "*-*-* 00/6:30:00"    "ML analyzer (every 6h)"
timer honeypot-daily       daily_report.py        "*-*-* 08:00:00"      "Daily report"
timer honeypot-ioc         ioc_report.py          "*-*-* 08:30:00"      "IOC report"
timer honeypot-credrot     credential_rotation.py "*-*-* 03:00:00"      "Credential rotation"

# ================= Docker stacks (Cowrie / Conpot / Dionaea) =================
STACK=""
for f in cowrie/docker-compose.yml cowrie/docker/docker-compose.yml \
         conpot/docker-compose.yml dionaea/docker-compose.yml; do
  [ -f "$PROJ/$f" ] && STACK+="ExecStart=/usr/bin/docker compose -f $PROJ/$f up -d"$'\n'
done

if [ -n "$STACK" ]; then
  put "$UNITS/honeypot-stack.service" <<EOF
[Unit]
Description=Honeypot Docker stacks
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
User=$U
WorkingDirectory=$PROJ
EnvironmentFile=$ENV_FILE
$STACK
[Install]
WantedBy=multi-user.target
EOF
  ENABLE+=("honeypot-stack.service")
  ZEEK_AFTER="After=docker.service honeypot-stack.service"
else
  echo "Warning: no docker-compose.yml found"
  ZEEK_AFTER="After=docker.service"
fi

# ================= Zeek IDS (one sensor per Docker bridge) =================
# start_zeek.sh runs as root because it sniffs the bridges; it writes logs under
# logs_and_reports/zeek/<bridge>/notice.log, which attacker_profiler reads.
if [ -f "$PROJ/start_zeek.sh" ]; then
  put "$UNITS/honeypot-zeek.service" <<UNIT
[Unit]
Description=Honeypot Zeek sensors (one per Docker bridge)
Requires=docker.service
$ZEEK_AFTER
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash $PROJ/start_zeek.sh start
ExecStop=/bin/bash $PROJ/start_zeek.sh stop
TimeoutStartSec=180
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
UNIT
  ENABLE+=("honeypot-zeek.service")
else
  echo "Warning: start_zeek.sh not found, Zeek will not start"
fi

# ================= Docker access =================
sudo systemctl enable --now docker
if ! id -nG "$U" | grep -qw docker; then
  sudo usermod -aG docker "$U"
  echo "Added to the docker group: log out and back in (or reboot) once"
fi

# ================= Dionaea image (the compose file uses a prebuilt local image, not a build) =================
if [ -f "$PROJ/dionaea/Dockerfile" ] && ! sudo docker image inspect dionaea_local >/dev/null 2>&1; then
  echo "Building dionaea_local (takes a few minutes)..."
  sudo docker build -t dionaea_local "$PROJ/dionaea" || echo "Warning: dionaea build failed"
fi

# ================= Egress firewall (stops the honeypot from being used to attack others) =================
if [ -f "$PROJ/harden_egress.sh" ]; then
  put "$UNITS/honeypot-egress.service" <<UNIT
[Unit]
Description=Honeypot egress firewall (DOCKER-USER)
After=docker.service
Requires=docker.service
Before=honeypot-stack.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash $PROJ/harden_egress.sh apply

[Install]
WantedBy=multi-user.target
UNIT
  ENABLE+=("honeypot-egress.service")
fi

# ================= Existing services (if installed) =================
for s in elasticsearch kibana filebeat; do
  if systemctl list-unit-files "$s.service" | grep -q "$s.service"; then
    sudo systemctl enable "$s"
  fi
done

# ================= Enable =================
# Older installs fired the profiler from an hourly timer that killed it
# mid-cycle; it is a long-running service now.
if [ -f "$UNITS/honeypot-profiler.timer" ]; then
  sudo systemctl disable --now honeypot-profiler.timer >/dev/null 2>&1 || true
  sudo rm -f "$UNITS/honeypot-profiler.timer"
  echo "Removed the old honeypot-profiler.timer (the profiler is a service now)"
fi

sudo systemctl daemon-reload
# Start the firewall before the stack so containers never get out unrestricted.
if [ -f "$PROJ/harden_egress.sh" ]; then
  sudo systemctl enable --now honeypot-egress.service || echo "Failed to enable honeypot-egress (see: journalctl -u honeypot-egress)"
fi
for u in "${ENABLE[@]}"; do
  sudo systemctl enable --now "$u" || echo "Failed to enable $u (see: journalctl -u $u)"
done

echo
echo "== Timers =="
systemctl list-timers --all | grep honeypot || true
echo
echo "== Status =="
systemctl --no-pager --type=service list-units 'soc-proxy*' 'honeypot-*' || true
echo
echo "Done. Reboot for a final test:  sudo reboot"
