"""Run once on each of two successive boots with the same virtual disk."""
import os
from pathlib import Path
import subprocess
import sys

import check as c

if ("aegis.vm=honeypots" not in Path("/proc/cmdline").read_text().split()
        or set(os.listdir("/sys/class/net")) != {"lo", "srv"}):
    raise SystemExit("VM only")

c.server = os.open("/proc/self/ns/net", os.O_RDONLY)
c.client = os.open("/run/netns/client", os.O_RDONLY)
c.control = c.CSocket(timeout=60)
clients = [("192.0.2.2", "192.0.2.1"), ("2001:db8::2", "2001:db8::1")]


def verify(levels):
    for ip, host in clients:
        c.state(ip, host, levels)
    for level in levels:
        print(level, c.call("get", c.PREFIX + level, "banip", "--with-time"))


if sys.argv[1] == "first":
    verify([])
    for ip, _ in clients:
        for level in c.LEVELS:
            c.call("set", c.PREFIX + level, "banip", ip)
    verify(c.LEVELS)
    c.control.close()
    print("RESTART FAIL2BAN")
    subprocess.run(["fail2ban-client", "stop"], check=True)
    subprocess.run(["fail2ban-client", "-x", "start"], check=True)
    c.control = c.CSocket(timeout=60)
    verify(c.LEVELS)
    for ip, _ in clients:
        c.call("set", c.PREFIX + "high", "unbanip", ip)
    verify(["critical", "low"])
    print("RESTART PASS")
elif sys.argv[1] == "second":
    verify(["critical", "low"])
    for level, remaining in [("low", ["critical"]), ("critical", [])]:
        for ip, _ in clients:
            c.call("set", c.PREFIX + level, "unbanip", ip)
        verify(remaining)
    print("BOOT PASS")
else:
    raise ValueError(sys.argv[1])
