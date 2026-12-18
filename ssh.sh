#!/usr/bin/env bash
set -euo pipefail
: "${VPS_HOST:?Missing VPS_HOST}" "${VPS_USER:?Missing VPS_USER}"
: "${VPS_SSH_KEY:?Missing VPS_SSH_KEY}" "${VPS_KNOWN_HOSTS:?Missing VPS_KNOWN_HOSTS}"
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
printf '%s\n' "$VPS_SSH_KEY" | tr -d '\r' > "$dir/key"
python3 pins.py "$dir/known_hosts"
unset VPS_SSH_KEY VPS_KNOWN_HOSTS
ssh -i "$dir/key" -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" \
  -o ConnectTimeout=15 -- "$VPS_USER@$VPS_HOST" "$@"
