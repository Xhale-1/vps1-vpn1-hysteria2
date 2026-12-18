"""Normalize VPS_KNOWN_HOSTS without accepting an unverified server key."""
import base64
import os
import re
import subprocess
import sys
from pathlib import Path

host = os.environ["VPS_HOST"]
pins = Path(sys.argv[1])
raw = os.environ["VPS_KNOWN_HOSTS"].strip().replace("\\n", "\n")
if re.fullmatch(r"[a-zA-Z0-9+/=]+", raw):
    raw = base64.b64decode(raw, validate=True).decode()
pins.write_text(raw + "\n")

def matches_host():
    return subprocess.run(["ssh-keygen", "-F", host, "-f", str(pins)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

if matches_host():
    sys.exit(0)

# A dedicated single-server secret can also hold a bare key or SHA256 fingerprint.
lines = [line.split() for line in raw.splitlines()
         if line.strip() and not line.lstrip().startswith("#")]
if not lines:
    sys.exit("VPS_KNOWN_HOSTS has no key records (empty or comments only)")
if all(line[0].startswith(("ssh-", "ecdsa-")) and len(line) >= 2 for line in lines):
    pins.write_text("".join(f"{host} {k} {v}\n" for k, v, *_ in lines))
elif re.fullmatch(r"SHA256:[a-zA-Z0-9+/]{43}", raw):
    keys = subprocess.run(["ssh-keyscan", "-T", "8", host], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True).stdout
    for key in keys.splitlines():
        fp = subprocess.check_output(["ssh-keygen", "-lf", "-", "-E", "sha256"],
                                     input=key+"\n", text=True).split()[1]
        if fp == raw:
            pins.write_text(key+"\n")
            break
    else:
        sys.exit("SSH host fingerprint mismatch")
elif any(len(line) >= 3 and line[1].startswith(("ssh-", "ecdsa-")) for line in lines):
    sys.exit("VPS_KNOWN_HOSTS contains keys but none indexed by VPS_HOST")
else:
    sys.exit("Invalid VPS_KNOWN_HOSTS format. Expected OpenSSH known_hosts records")
if not matches_host():
    sys.exit("Host key not found after normalization")
