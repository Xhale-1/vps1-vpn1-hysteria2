#!/usr/bin/env bash
set -euo pipefail
case "${1:-server}" in
  server)
    version=v26.11.9
    sha=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
  v26.10.31)
    version=v26.10.31
    sha=e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214 ;;
  *) echo 'Unsupported version' >&2; exit 1 ;;
esac
curl -fsSL --retry 3 --max-time 120 -o xray.zip \
  "https://github.com/XTLS/Xray-core/releases/download/$version/Xray-linux-64.zip"
echo "$sha  xray.zip" | sha256sum -c -
unzip -o xray.zip xray
chmod 755 xray
./xray version
