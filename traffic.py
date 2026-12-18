"""Read aggregate Linux UDP counters in Xray's network namespace, without peer data."""
from pathlib import Path
import subprocess
import sys
import time


def counters(pid):
    lines = [row.split()[1:] for row in Path(f"/proc/{pid}/net/snmp").read_text().splitlines()
             if row.startswith("Udp:")]
    header, numbers = lines
    return dict(zip(header, map(int, numbers)))


def container_pid():
    pid = int(subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}",
                                       "vpn-hysteria2-xray-1"], text=True))
    if pid <= 0:
        sys.exit("Xray container is not running")
    return pid


def observe(seconds):
    pid = container_pid()
    before = counters(pid)
    print(f"Observing container UDP totals for {seconds}s, before automated tests", flush=True)
    time.sleep(seconds)
    if pid != container_pid():
        sys.exit("Container changed during test")
    after = counters(pid)
    for name in ("InDatagrams", "OutDatagrams", "InErrors", "RcvbufErrors"):
        print(name, after[name] - before[name])


if __name__ == "__main__":
    observe(60)
