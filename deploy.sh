#!/usr/bin/env bash
# Run in this project's private directory on the VPS.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
chmod 700 .
export VPN_PORT="${VPN_PORT:-443}"
ip="${VPN_IP:-}"
if [[ -z "$ip" ]]; then
    ip=$(curl -4fsS --max-time 10 --retry 2 https://api.ipify.org ||
         curl -4fsS --max-time 10 https://checkip.amazonaws.com)
fi
compose=(docker compose -p vpn-hysteria2 -f compose.yml)
"${compose[@]}" config -q
"${compose[@]}" build xray
python3 server.py "$ip" "$VPN_PORT"
# Only this file is readable by the container UID inside the private directory.
chmod 644 server.json
"${compose[@]}" up -d --force-recreate --no-deps --no-build --pull never --wait --wait-timeout 30 xray
"${compose[@]}" exec -T xray /xray run -test -c /config.json >/dev/null
bash vpn.sh status
