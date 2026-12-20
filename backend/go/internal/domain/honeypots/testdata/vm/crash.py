"""Verify the kernel rules before and after the rollback test in the guest."""
import os
from pathlib import Path
import subprocess
import sys
import time

from fail2ban.client.csocket import CSocket

if ("aegis.vm=rollback" not in Path("/proc/cmdline").read_text().split()
        or set(os.listdir("/sys/class/net")) != {"lo", "srv"}):
    raise SystemExit("VM only")

control = CSocket(timeout=60)
prefix = "aegisadmin-honeypot-"
clients = ["192.0.2.2", "2001:db8::2"]
levels = ["critical", "low"]


def command(*args):
    status, value = control.send(args)
    if status:
        raise RuntimeError(args, value)
    return value


def verify(expected):
    for ip in clients:
        end = time.monotonic() + 55
        tool = "ip6tables-save" if ":" in ip else "iptables-save"
        while True:
            active = [l for l in levels if ip in command("get", prefix + l, "banip")]
            rules = subprocess.check_output([tool], text=True)
            drops = [line for line in rules.splitlines()
                     if "-s " + ip + "/" in line and "-user-input" in line
                     and "-j DROP" in line]
            if (active == expected and len(drops) == len(expected)
                    and all(prefix + l in " ".join(drops) for l in expected)):
                print(ip, active, len(drops), flush=True)
                break
            if time.monotonic() > end:
                raise AssertionError((expected, ip, active, drops))
            time.sleep(0.5)


if sys.argv[1] == "before":
    for ip in clients:
        for level in levels:
            command("set", prefix + level, "banip", ip)
    verify(levels)
elif sys.argv[1] == "after":
    verify(levels)
    for i, level in enumerate(levels):
        for ip in clients:
            command("set", prefix + level, "unbanip", ip)
        verify(levels[i+1:])
    print("CRASH PASS")
else:
    raise ValueError(sys.argv[1])
