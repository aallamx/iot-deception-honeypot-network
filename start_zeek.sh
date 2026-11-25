#!/usr/bin/env bash
# start_zeek.sh — run Zeek on every Docker bridge used by the honeypot stack.
#
# `update_network.py` calls this script with no arguments whenever the Docker
# bridge IDs change, so the default action is "start" (which stops any old
# instances first, i.e. the same as restart).
#
# Usage:
#   bash start_zeek.sh [start|stop|restart|status]
#
# Overrides:
#   ZEEK_IFACES="br-aaa,br-bbb"   explicit interface list
#   ZEEK_BIN=/usr/local/bin/zeek  zeek binary
#   ZEEK_SCRIPT=/path/zeek_detect.zeek
#   ZEEK_LOG_DIR=/path/logs_and_reports/zeek
#   ZEEK_RUN_DIR=/path/logs_and_reports/zeek-run
#   ZEEK_INCLUDE_DOCKER0=1        also sniff docker0 (off by default)
#
# One Zeek process is started per bridge. Each process writes its logs to
#   <ZEEK_LOG_DIR>/<bridge>/notice.log
# which `attacker_profiler.py` and `filebeat.yml.example` both read.
#
# By default every `br-*` Docker bridge is captured. On a host that runs other
# containers too, set ZEEK_IFACES to the honeypot bridges only.
set -euo pipefail

PROJ="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
ZEEK_BIN="${ZEEK_BIN:-zeek}"
ZEEK_SCRIPT="${ZEEK_SCRIPT:-$PROJ/zeek_detect.zeek}"
ZEEK_LOG_DIR="${ZEEK_LOG_DIR:-$PROJ/logs_and_reports/zeek}"
ZEEK_RUN_DIR="${ZEEK_RUN_DIR:-$PROJ/logs_and_reports/zeek-run}"

ACTION="${1:-start}"

log() { printf '[zeek] %s\n' "$*"; }
die() { printf '[zeek] ERROR: %s\n' "$*" >&2; exit 1; }

# Zeek needs CAP_NET_RAW. Re-exec through sudo unless already root.
if [ "$(id -u)" -ne 0 ]; then
  exec sudo --preserve-env=PROJECT_ROOT,ZEEK_BIN,ZEEK_SCRIPT,ZEEK_LOG_DIR,ZEEK_RUN_DIR,ZEEK_IFACES,ZEEK_INCLUDE_DOCKER0 \
    bash "$0" "$@"
fi

[ -x "$ZEEK_BIN" ] || command -v "$ZEEK_BIN" >/dev/null 2>&1 || die "zeek not found (set ZEEK_BIN)"
[ -f "$ZEEK_SCRIPT" ] || die "Zeek script not found: $ZEEK_SCRIPT"

mkdir -p "$ZEEK_LOG_DIR" "$ZEEK_RUN_DIR"

detect_interfaces() {
  if [ -n "${ZEEK_IFACES:-}" ]; then
    printf '%s\n' ${ZEEK_IFACES//,/ }
    return
  fi

  # Docker Compose creates br-<12 hex> bridges. Ignore docker0 unless asked.
  ip -o link show type bridge 2>/dev/null \
    | awk -F': ' '{print $2}' \
    | grep -E '^br-[0-9a-f]+$' || true

  if [ "${ZEEK_INCLUDE_DOCKER0:-0}" = "1" ] && ip link show docker0 >/dev/null 2>&1; then
    echo docker0
  fi
}

stop_all() {
  local pidfile pid
  shopt -s nullglob
  for pidfile in "$ZEEK_RUN_DIR"/*.pid; do
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      log "stopping pid $pid ($(basename "$pidfile" .pid))"
      kill "$pid" 2>/dev/null || true
      for _ in 1 2 3 4 5; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
      done
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
  done
  shopt -u nullglob
}

start_all() {
  local interfaces iface safe logdir
  interfaces="$(detect_interfaces | sort -u | sed '/^$/d')"

  if [ -z "$interfaces" ]; then
    log "no Docker bridge interfaces found; nothing to capture"
    return 0
  fi

  while IFS= read -r iface; do
    [ -n "$iface" ] || continue
    if ! ip link show "$iface" >/dev/null 2>&1; then
      log "skip $iface (interface disappeared)"
      continue
    fi

    safe="$(printf '%s' "$iface" | tr -c 'A-Za-z0-9_.-' '_')"
    logdir="$ZEEK_LOG_DIR/$safe"
    mkdir -p "$logdir"

    log "starting Zeek on $iface -> $logdir"
    "$ZEEK_BIN" -i "$iface" \
      -e "redef Log::default_logdir = \"$logdir\"; redef Log::default_rotation_interval = 1hr;" \
      "$ZEEK_SCRIPT" \
      >"$ZEEK_RUN_DIR/$safe.out" 2>&1 &
    echo "$!" >"$ZEEK_RUN_DIR/$safe.pid"
  done <<< "$interfaces"

  sleep 2
  local failed=0
  for pidfile in "$ZEEK_RUN_DIR"/*.pid; do
    [ -e "$pidfile" ] || continue
    if ! kill -0 "$(cat "$pidfile")" 2>/dev/null; then
      log "Zeek failed to stay running for $(basename "$pidfile" .pid); see $ZEEK_RUN_DIR/$(basename "$pidfile" .pid).out"
      failed=1
    fi
  done
  return "$failed"
}

status_all() {
  local pidfile pid found=0
  shopt -s nullglob
  for pidfile in "$ZEEK_RUN_DIR"/*.pid; do
    found=1
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo "running  $(basename "$pidfile" .pid)  pid=$pid"
    else
      echo "stopped  $(basename "$pidfile" .pid)"
    fi
  done
  shopt -u nullglob
  [ "$found" -eq 1 ] || echo "no Zeek instances recorded"
}

case "$ACTION" in
  start)
    stop_all
    start_all
    ;;
  stop)
    stop_all
    ;;
  restart)
    stop_all
    start_all
    ;;
  status)
    status_all
    ;;
  *)
    die "unknown action '$ACTION' (use start|stop|restart|status)"
    ;;
esac
