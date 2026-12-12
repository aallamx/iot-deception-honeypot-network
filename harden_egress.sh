#!/usr/bin/env bash
# Egress firewall for the honeypot containers (Docker DOCKER-USER chain).
#
# Why: low/medium-interaction honeypots make REAL outbound connections on behalf
# of attackers (Cowrie wget/curl/nc, Dionaea tftp/ftp/cmdshell downloads, UDP
# services usable for reflection). Cowrie < 2.9.0 was assigned CVE-2025-34469
# for exactly this (DoS amplification); a firewall is the defence that does not
# depend on the honeypot code being bug-free.
#
# Usage:  sudo bash harden_egress.sh apply | remove | status
#         DRY_RUN=1 bash harden_egress.sh apply     # just print the rules
# Env:    HP_SUBNETS="172.16.0.0/12"   container address space to restrict
#         DOCKER_SUBNETS="172.17.0.0/16 172.18.0.0/16"
#                                      the real Docker bridge subnets that
#                                      container-to-container traffic may use.
#                                      Detected with docker network inspect when
#                                      unset; they are NOT the whole 172.16/12
#                                      range, so the LAN block below stays live.
#         EGRESS_NEW_PER_MIN=30        max NEW outbound connections / min / container
set -euo pipefail

HP_SUBNETS="${HP_SUBNETS:-172.16.0.0/12}"
RATE="${EGRESS_NEW_PER_MIN:-30}"
CHAIN=HP-EGRESS
run() { if [ "${DRY_RUN:-0}" = 1 ]; then echo "iptables $*"; else iptables "$@"; fi; }

# Real Docker bridge subnets, one per line. Override with DOCKER_SUBNETS.
docker_subnets() {
  if [ -n "${DOCKER_SUBNETS:-}" ]; then
    printf '%s\n' $DOCKER_SUBNETS
    return 0
  fi
  command -v docker >/dev/null 2>&1 || return 0
  { docker network ls -q 2>/dev/null | while read -r id; do
      docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$id" 2>/dev/null || true
    done; } | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' | sort -u || true
}

remove() {
  for n in $HP_SUBNETS; do
    while iptables -C DOCKER-USER -s "$n" -j "$CHAIN" 2>/dev/null; do run -D DOCKER-USER -s "$n" -j "$CHAIN"; done
  done
  if iptables -nL "$CHAIN" >/dev/null 2>&1; then run -F "$CHAIN"; run -X "$CHAIN"; fi
}

apply() {
  [ "${DRY_RUN:-0}" = 1 ] || [ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
  [ "${DRY_RUN:-0}" = 1 ] || iptables -nL DOCKER-USER >/dev/null 2>&1 || { echo "DOCKER-USER chain missing: start docker first"; exit 1; }
  local docker_nets
  docker_nets="$(docker_subnets)"
  if [ -z "$docker_nets" ]; then
    echo "[!] No Docker bridge subnets found (is Docker running?) and DOCKER_SUBNETS is unset."
    echo "[!] Start Docker first, or pass the subnets explicitly:"
    echo "[!]   DOCKER_SUBNETS=\"172.17.0.0/16 172.18.0.0/16\" $0 apply"
    exit 1
  fi
  remove
  run -N "$CHAIN"
  # 1) replies to connections that came IN through the published ports (and anything already allowed)
  run -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  # 2) container <-> container traffic stays untouched, but only inside the
  #    real Docker bridge subnets. Returning for the whole HP_SUBNETS range here
  #    used to make the 172.16.0.0/12 drop in rule 4 unreachable.
  for n in $docker_nets; do run -A "$CHAIN" -d "$n" -j RETURN; done
  # 3) DNS only, rate limited
  run -A "$CHAIN" -p udp --dport 53 -m hashlimit --hashlimit-name hp_dns --hashlimit-mode srcip \
      --hashlimit-above 60/minute --hashlimit-burst 60 -j DROP
  run -A "$CHAIN" -p udp --dport 53 -j RETURN
  run -A "$CHAIN" -p tcp --dport 53 -j RETURN
  # 4) no lateral movement into your LAN / management networks
  for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
    run -A "$CHAIN" -d "$net" -j DROP
  done
  # 5) no mail relay, no outbound UDP (reflection / amplification)
  run -A "$CHAIN" -p tcp -m multiport --dports 25,465,587 -j DROP
  run -A "$CHAIN" -p udp -j DROP
  # 6) cap NEW outbound TCP connections per container (stops wget/curl floods)
  run -A "$CHAIN" -m conntrack --ctstate NEW -m hashlimit --hashlimit-name hp_egress \
      --hashlimit-mode srcip --hashlimit-above "${RATE}/minute" --hashlimit-burst "$RATE" -j DROP
  run -A "$CHAIN" -j RETURN
  for n in $HP_SUBNETS; do run -I DOCKER-USER 1 -s "$n" -j "$CHAIN"; done
  echo "[+] egress rules applied for: $HP_SUBNETS (max $RATE new conn/min per container)"
  echo "[+] container-to-container allowed inside: $(printf '%s ' $docker_nets)"
}

case "${1:-}" in
  apply)  apply ;;
  remove) remove; echo "[+] egress rules removed" ;;
  status) iptables -nvL "$CHAIN" 2>/dev/null || echo "not applied"; iptables -nvL DOCKER-USER ;;
  *) echo "usage: $0 apply|remove|status"; exit 1 ;;
esac
