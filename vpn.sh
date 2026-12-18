#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
compose=(docker compose -p vpn-hysteria2 -f compose.yml)
case "${1:-status}" in
  status)
    echo "Hysteria 2 | udp | vpn-hysteria2"
    "${compose[@]}" ps -a xray
    if [[ -f state.json ]]; then
        python3 -c 'import json; print(json.load(open("state.json"))["cert"])' | openssl x509 -noout -enddate
    fi
    ;;
  profile) cat client.uri ;;
  qr)
    command -v qrencode >/dev/null || { echo "Install qrencode or use: bash vpn.sh profile" >&2; exit 1; }
    qrencode -t ANSIUTF8 < client.uri
    ;;
  logs) "${compose[@]}" logs --tail 60 xray ;;
  *) echo "Usage: bash vpn.sh [status|profile|qr|logs]" >&2; exit 2 ;;
esac
