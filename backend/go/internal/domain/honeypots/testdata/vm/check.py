"""Integration test for the disposable, offline QEMU guest only."""
import os
from pathlib import Path
import socket
import subprocess
import time

from fail2ban.client.csocket import CSocket

PREFIX = "aegisadmin-honeypot-"
LEVELS = ("critical", "high", "low")
PATHS = ("/.env", "/phpinfo.php", "/wp-login.php")


def probe(host, port):
    os.setns(client)
    try:
        with socket.create_connection((host, port), timeout=1.5) as conn:
            conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return b"200" in conn.recv(64)
    except TimeoutError:
        return False
    finally:
        os.setns(server)


def call(*args):
    status, result = control.send(args)
    if status:
        raise RuntimeError(args, result)
    return result


def state(ip, host, expected):
    # UFW actions finish asynchronously after the jail records a ban.
    end = time.monotonic() + 55
    while True:
        jails = [l for l in LEVELS if ip in call("get", PREFIX + l, "banip")]
        tool = "ip6tables-save" if ":" in ip else "iptables-save"
        rules = subprocess.check_output([tool], text=True)
        lines = [line for line in rules.splitlines()
                 if "-s " + ip + "/" in line and "-user-input" in line
                 and "-j DROP" in line]
        if (sorted(jails) == sorted(expected) and len(lines) == len(expected)
                and all(PREFIX + level in " ".join(lines) for level in expected)):
            break
        if time.monotonic() > end:
            raise AssertionError((ip, expected, jails, lines))
        time.sleep(0.5)
    results = {port: probe(host, port) for port in (80, 443)}
    print(ip, jails, len(lines), results, flush=True)
    if any(connected != (not expected) for connected in results.values()):
        raise AssertionError("Unexpected connectivity")


def test_logs(ip, host, order):
    state(ip, host, [])
    for n, (level, path) in enumerate(zip(LEVELS, PATHS), 1):
        with open("/var/log/apache2/" + PREFIX + level + ".log", "a") as out:
            for _ in range(n):
                print(time.strftime("[%d/%b/%Y:%H:%M:%S +0000]", time.gmtime()),
                      "protect-0", ip, "example.org", path, file=out)
    state(ip, host, LEVELS)
    for i, level in enumerate(order):
        if call("set", PREFIX + level, "unbanip", ip) != 1:
            raise AssertionError(level)
        state(ip, host, order[i + 1:])


def test_expiry():
    ip, host = "192.0.2.3", "192.0.2.1"
    for verb, addr in (("del", "192.0.2.2"), ("add", ip)):
        subprocess.check_call(["/bin/ip", "netns", "exec", "client", "/bin/ip",
                               "addr", verb, addr + "/24", "dev", "peer"])
    state(ip, host, [])
    call("set", PREFIX + "low", "bantime", "20")
    call("set", PREFIX + "critical", "banip", ip)
    call("set", PREFIX + "low", "banip", ip)
    state(ip, host, ["critical", "low"])
    state(ip, host, ["critical"])
    call("set", PREFIX + "critical", "unbanip", ip)
    state(ip, host, [])


if __name__ == "__main__":
    if ("aegis.vm=honeypots" not in Path("/proc/cmdline").read_text().split()
            or set(os.listdir("/sys/class/net")) != {"lo", "srv"}):
        raise SystemExit("Expected the isolated AegisAdmin VM")
    server = os.open("/proc/self/ns/net", os.O_RDONLY)
    client = os.open("/run/netns/client", os.O_RDONLY)
    control = CSocket(timeout=30)
    test_logs("192.0.2.2", "192.0.2.1", ["high", "critical", "low"])
    test_logs("2001:db8::2", "2001:db8::1", ["low", "high", "critical"])
    test_expiry()
    print("PASS", flush=True)
