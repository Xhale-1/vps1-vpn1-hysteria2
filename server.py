"""Generate the server config and pinned v2rayNG profile on the VPS."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
from urllib.parse import urlencode

SNI = "vpn.test"
PRIVATE = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
]


def credentials(path):
    if path.exists():
        state = json.loads(path.read_text())
        result = subprocess.run(["openssl", "x509", "-noout", "-checkend", "0"],
                                input=state["cert"], text=True, stdout=subprocess.DEVNULL)
        if result.returncode:
            sys.exit("Certificate expired or invalid. Rotate state and re-import the profile.")
        return state
    pem = subprocess.check_output([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "730", "-subj", f"/CN={SNI}", "-addext", f"subjectAltName=DNS:{SNI}",
        "-keyout", "-", "-out", "-",
    ], text=True)
    key, header, body = pem.partition("-----BEGIN CERTIFICATE-----")
    if not header or "PRIVATE KEY" not in key:
        sys.exit("Unexpected OpenSSL output")
    state = dict(key=key, cert=header + body, auth=secrets.token_hex(24))
    with path.open("x") as f:
        json.dump(state, f)
    return state


def server(c):
    return {
        "log": {"loglevel": "error", "access": "none"},
        "inbounds": [{
            "port": 10443, "protocol": "hysteria",
            "settings": {"version": 2, "clients": [{"auth": c["auth"]}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "hysteriaSettings": {"version": 2},
                "tlsSettings": {"alpn": ["h3"], "certificates": [{
                    "certificate": c["cert"].splitlines(), "key": c["key"].splitlines(),
                }]},
            },
        }],
        "outbounds": [{"protocol": "freedom",
                       "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}},
                       "settings": {
            "finalRules": [{"action": "block", "ip": PRIVATE}, {"action": "block", "port": "25"}],
        }}],
    }


def profile(c, ip, port):
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(c["cert"])).hexdigest()
    query = urlencode(dict(sni=SNI, pinSHA256=pin))
    return f'hysteria2://{c["auth"]}@{ip}:{port}?{query}#VPN-Hysteria2'


if __name__ == "__main__":
    os.umask(0o077)
    address = ipaddress.IPv4Address(sys.argv[1])
    keys = credentials(Path("state.json"))
    port = int(sys.argv[2])
    if not 1 <= port <= 65535:
        sys.exit("Invalid VPN port")
    # Validate before replacing the bind mount source for the next container.
    config = json.dumps(server(keys), indent=2)
    uri = profile(keys, address, port)
    subprocess.run(["./xray", "run", "-test", "-c", "stdin:"], input=config,
                   text=True, check=True, stdout=subprocess.DEVNULL)
    Path("server.new").write_text(config)
    Path("client.new").write_text(uri + "\n")
    Path("server.new").replace("server.json")
    Path("client.new").replace("client.uri")
