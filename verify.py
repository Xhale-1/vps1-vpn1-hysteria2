"""Read the actual v2rayNG URI and test it from outside the VPS."""
from contextlib import contextmanager
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time
from urllib.parse import urlsplit, parse_qsl
import secrets


def parse(uri):
    u = urlsplit(uri)
    q = dict(parse_qsl(u.query, strict_parsing=True))
    if (u.scheme != "hysteria2" or not re.fullmatch("[0-9a-f]{48}", u.username or "")
            or not re.fullmatch("[0-9a-f]{64}", q.get("pinSHA256", ""))
            or not q.get("sni") or q.get("insecure", "0") != "0"):
        sys.exit("Invalid or unpinned Hysteria 2 profile")
    addr = str(ipaddress.IPv4Address(u.hostname))
    return {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": 11080, "protocol": "socks"}],
        "outbounds": [{
            "protocol": "hysteria",
            "settings": {"version": 2, "address": addr, "port": u.port},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "hysteriaSettings": {"version": 2, "auth": u.username},
                "tlsSettings": {"serverName": q["sni"], "alpn": ["h3"],
                                "pinnedPeerCertSha256": q["pinSHA256"]},
            },
        }],
    }


@contextmanager
def client(cfg):
    with sp.Popen(["./xray", "run", "-c", "stdin:"], stdin=sp.PIPE,
                  stdout=sp.DEVNULL, stderr=sp.DEVNULL) as proc:
        try:
            proc.stdin.write(json.dumps(cfg).encode())
            proc.stdin.close()
            for _ in range(50):
                time.sleep(0.1)
                if proc.poll() is not None:
                    sys.exit("Client start failed")
                try:
                    socket.create_connection(("127.0.0.1", 11080), 1).close()
                    break
                except OSError:
                    pass
            else:
                sys.exit("SOCKS listener did not start")
            yield
        finally:
            proc.terminate()


def fetch(url):
    return sp.run(["curl", "--silent", "--fail", "--max-time", "15", "--noproxy", "",
                   "--proxy", "socks5h://127.0.0.1:11080", url], stdout=sp.PIPE)


def verify(cfg):
    outbound = cfg["outbounds"][0]
    target = outbound["settings"]
    with client(cfg):
        for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
            response = fetch(url)
            if response.returncode == 0 and response.stdout.strip() == target["address"].encode():
                break
        else:
            sys.exit("HTTPS through proxy failed or exit IP differs from VPS")
        print("HYSTERIA2_HTTPS_EXIT_IP_OK", flush=True)
    outbound["streamSettings"]["hysteriaSettings"]["auth"] = secrets.token_hex(24)
    with client(cfg):
        if fetch(url).returncode == 0:
            sys.exit("Invalid password accepted")
    print("INVALID_PASSWORD_REJECTED")


if __name__ == "__main__":
    verify(parse(Path(sys.argv[1]).read_text().strip()))
