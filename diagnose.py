"""Probe the deployed profile without printing client credentials or browsing history."""
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import verify


def dns_probe():
    # A query for www.gstatic.com sent to a loopback-only UDP forwarder.
    question = b"\x03www\x07gstatic\x03com\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.connect(("127.0.0.1", 11053))
        for _ in range(2):
            token = secrets.randbits(16)
            sock.send(struct.pack("!6H", token, 0x0100, 1, 0, 0, 0) + question)
            try:
                reply = sock.recv(4096)
            except TimeoutError:
                continue
            if len(reply) >= 12 and reply[12:].startswith(question):
                ident, flags, count, answers, _, _ = struct.unpack("!6H", reply[:12])
                if ident == token and flags & 0x820F == 0x8000 and count == 1 and answers:
                    return True
    return False


def diagnose(cfg):
    target = cfg["outbounds"][0]["settings"]
    failures = 0
    cfg["inbounds"].append({
        "listen": "127.0.0.1", "port": 11053, "protocol": "dokodemo-door",
        "settings": {"address": "1.1.1.1", "port": 53, "network": "udp"},
    })
    with verify.client(cfg):
        dns_ok = dns_probe()
        print("DNS over tunnel to 1.1.1.1 UDP/53", "OK" if dns_ok else "FAIL")
        failures += int(not dns_ok)
        for proxy, url in [
            ("socks5h", "https://api.ipify.org/"),
            ("socks5h", "https://www.gstatic.com/generate_204"),
            ("socks5h", "https://www.google.com/generate_204"),
            ("socks5", "https://www.google.com/generate_204"),
            ("socks5h", "https://www.google.com/"),
            ("socks5h", "https://example.com/"),
            ("socks5h", "https://1.1.1.1/cdn-cgi/trace"),
        ]:
            result = subprocess.run([
                "curl", "--max-time", "12", "--silent", "--noproxy", "",
                "--proxy", f"{proxy}://127.0.0.1:11080", "-w", "\n%{http_code}", url,
            ], capture_output=True)
            data, _, status = result.stdout.rpartition(b"\n")
            ok = result.returncode == 0 and status[:1] in (b"2", b"3")
            if "ipify" in url:
                ok = ok and data.strip() == target["address"].encode()
                print("Exit IP matches:", ok)
            if "generate_204" in url:
                ok = ok and status == b"204"
            resolution = "remote DNS" if proxy == "socks5h" else "local DNS"
            print(url, resolution, "HTTP", status.decode(), "curl", result.returncode,
                  "bytes", len(data), "OK" if ok else "FAIL")
            failures += int(not ok)
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(diagnose(verify.parse(Path(sys.argv[1]).read_text().strip())))
