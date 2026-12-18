#!/usr/bin/env bash
# One-shot agent-trap setup for an Ubuntu VPS (tested on Oracle Cloud Always Free and a
# budget KVM VPS, Ubuntu 26.04).
#
#   sudo bash setup-ubuntu.sh                      # generates a secret if none exists
#   sudo AGENT_TRAP_SECRET=<hex> bash setup-ubuntu.sh   # share one secret across several traps
#
# Re-running is safe: it updates the image and recreates the container; data stays in the
# agent-trap-data volume. The dashboard is bound to 127.0.0.1:9090 (open it via an SSH tunnel).
#
# Cloud firewalls (Oracle security lists, AWS security groups…) must also allow $PORTS.
set -euo pipefail

PORTS="${PORTS:-80 8080 8000 8888 3000 5000}"
IMAGE="${IMAGE:-ghcr.io/iam1980/agent-trap}"
ENV_FILE=/etc/agent-trap.env

[ "$(id -u)" = 0 ] || { echo "run as root (sudo bash $0)" >&2; exit 1; }

# 0. OS updates: this host faces the internet by design. Patch now, and keep
#    unattended security upgrades on so it stays patched.
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get -y -qq -o Dpkg::Options::=--force-confold upgrade
apt-get -y -qq install unattended-upgrades >/dev/null
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
  >/etc/apt/apt.conf.d/20auto-upgrades

# 1. Secret: share it across traps so each recognises canaries handed out by the others.
umask 077
if [ -n "${AGENT_TRAP_SECRET:-}" ]; then
  printf 'AGENT_TRAP_SECRET=%s\n' "$AGENT_TRAP_SECRET" >"$ENV_FILE"
elif [ ! -s "$ENV_FILE" ]; then
  printf 'AGENT_TRAP_SECRET=%s\n' "$(openssl rand -hex 32)" >"$ENV_FILE"
fi
umask 022

# 2. Swap on small VMs (1 GB free-tier shapes).
if [ "$(free -m | awk '/^Mem:/{print $2}')" -lt 2048 ] && [ -z "$(swapon --show --noheadings)" ]; then
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >>/etc/fstab
fi

# 3. Host firewall, only where one blocks inbound traffic: Oracle's Ubuntu images reject
#    everything except SSH; ufw may be on. Most VPS images have neither (nothing to open).
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
  for p in $PORTS; do ufw allow "$p/tcp" >/dev/null; done
fi
if command -v iptables >/dev/null &&
  iptables -S INPUT 2>/dev/null | grep -qE -- '^-P INPUT DROP|-j (REJECT|DROP)'; then
  for p in $PORTS; do
    iptables -C INPUT -p tcp --dport "$p" -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null ||
      iptables -I INPUT 1 -p tcp --dport "$p" -m conntrack --ctstate NEW -j ACCEPT
  done
  if command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1 || true; fi
fi

# 4. Docker.
command -v docker >/dev/null || curl -fsSL https://get.docker.com | sh

# 5. agent-trap: decoy host on every port in $PORTS, logs rotated so a busy scanner can't fill the disk.
publish=()
for p in $PORTS; do publish+=(-p "$p:8080"); done
docker pull -q "$IMAGE" >/dev/null
docker rm -f agent-trap >/dev/null 2>&1 || true
docker run -d --name agent-trap --restart unless-stopped \
  "${publish[@]}" -p 127.0.0.1:9090:9090 \
  --env-file "$ENV_FILE" \
  --log-opt max-size=20m --log-opt max-file=3 \
  -v agent-trap-data:/data "$IMAGE" >/dev/null

sleep 3
docker ps --filter name=agent-trap --format 'agent-trap: {{.Status}}'
echo "dashboard password: $(docker exec agent-trap /nodejs/bin/node -e "process.stdout.write(require('fs').readFileSync('/data/admin-token','utf8').trim())")"
if [ -f /var/run/reboot-required ]; then
  echo "note: a reboot is needed to finish the OS updates (sudo reboot); the trap restarts by itself"
fi
