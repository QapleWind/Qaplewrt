#!/usr/bin/env python3
"""Publish one IPv4 TCP policy through PVE serial consoles in the homelab fixture."""
import argparse
import ipaddress
import sys
import time
import fcntl
import json
import pathlib
import os
import re
import shlex
import socket
import struct
import select
import signal
import subprocess
import uuid

PEERS = {100: ("lab-openwrt", {0: 901, 1: 902, 2: 903}),
         101: ("lab-debian", {0: 901})}
TABLES = {"a": 12011, "b": 12012, "sdwan": 12013, "blocked": 12014}
WAN = {"a": ("198.18.2.1", "eth1"), "b": ("198.18.3.1", "eth2")}
PROBES = {"a": ("198.19.0.21", 91), "b": ("198.19.0.22", 92)}



def guard():
    for vm, (name, expected) in PEERS.items():
        cfg = subprocess.check_output(["qm", "config", str(vm)], text=True)
        actual = {int(k): int(v) for k, v in re.findall(r"^net(\d+):.*?bridge=vmbr(\d+)", cfg, re.M)}
        if f"name: {name}\n" not in cfg or actual != expected or len(re.findall(r"^net\d+:", cfg, re.M)) != len(expected):
            raise RuntimeError(f"unexpected network configuration for VM {vm}")
    for bridge in {901, 902, 903}:
        ports = pathlib.Path(f"/sys/class/net/vmbr{bridge}/brif")
        allowed = {901: {"tap100i0", "tap101i0", "lablan901"},
                   902: {"tap100i1", "labwan902"},
                   903: {"tap100i2", "labwan903"}}[bridge]
        if {p.name for p in ports.iterdir()} != allowed:
            raise RuntimeError(f"unexpected members of vmbr{bridge}")
    for bridge in (902, 903):
        routes = subprocess.check_output(
            ["ip", "-n", f"homelab-wan{bridge}", "-j", "route", "show", "table", "main"], text=True)
        if [route["dst"] for route in json.loads(routes)] != [f"198.18.{bridge - 900}.0/24"]:
            raise RuntimeError("unexpected simulated WAN routes")


def guest(vm, script, check=True):
    # Existing root serial consoles on the two dedicated test guests.
    marker = "HPC_" + uuid.uuid4().hex
    data = "".join(f"\\{byte:03o}" for byte in script.encode())
    path = "/tmp/" + marker
    lines = [f"umask 077; : >{path}"]
    lines += [f"printf {shlex.quote(data[i:i+256])} >>{path}" for i in range(0, len(data), 256)]
    lines += [f"sh -e {path}; rc=$?; rm -f {path}; printf '\\n%s:%s\\n' {marker} \"$rc\""]
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(12)
        conn.connect(f"/run/qemu-server/{vm}.serial0")
        conn.sendall(b"\r")
        prompt = b""
        while not re.search(rb"(?:login: |# )$", prompt):
            chunk = conn.recv(4096)
            if not chunk:
                raise RuntimeError(f"VM {vm} console closed")
            prompt += re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", chunk)
        if prompt.endswith(b"login: "):
            if vm != 101:
                raise RuntimeError("unexpected login prompt")
            credential = pathlib.Path("/mnt/pve/KB/lab-debian-installer/root.password")
            st = credential.stat()
            if st.st_uid != 0 or st.st_mode & 0o077:
                raise RuntimeError("unsafe lab credential permissions")
            conn.sendall(b"root\r")
            login = b""
            while b"Password:" not in login:
                chunk = conn.recv(4096)
                if not chunk:
                    raise RuntimeError("Debian login closed")
                login += chunk
            conn.sendall(credential.read_bytes().strip() + b"\r")
            login = b""
            while b"# " not in login:
                chunk = conn.recv(4096)
                if not chunk or b"Login incorrect" in chunk:
                    raise RuntimeError("Debian authentication failed")
                login += chunk
        conn.sendall(("\r".join(lines) + "\r").encode())
        output = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                raise RuntimeError(f"VM {vm} serial disconnected")
            output += chunk
            match = re.search(rb"\n" + marker.encode() + rb":(\d+)\r*\n", output)
            if match:
                if check and match[1] != b"0":
                    raise RuntimeError(f"VM {vm} rejected policy: {output[-900:]!r}")
                return match[1] == b"0"


def mark(table):
    return hex(table << 16)


def reset(vm):
    if vm == 100:
        guest(vm, "\n".join(
            f"ip rule del pref {pref} to {addr}/32 table {TABLES[key]} 2>/dev/null || true"
            for key, (addr, pref) in PROBES.items()))
    guest(vm, """if nft list table inet hpc_pve >/dev/null 2>&1; then nft delete table inet hpc_pve; fi
""" + "\n".join(
        f"while ip rule del pref {t} fwmark {mark(t)}/0xffff0000 table {t} 2>/dev/null; do :; done; ip route flush table {t} 2>/dev/null || ! ip route show table {t} >/dev/null 2>&1"
        for t in (TABLES.values() if vm == 100 else (TABLES["sdwan"],))))


def read_rules():
    p = json.load(sys.stdin)
    if p["schema"] != "hpc.pve-lab/v2" or not 1 <= len(p["rules"]) <= 32:
        raise ValueError("invalid lab policy")
    seen = set()
    for rule in p["rules"]:
        src, dst = (ipaddress.IPv4Address(rule[k]) for k in ("source", "destination"))
        port = rule["tcp_port"]
        if (src not in ipaddress.IPv4Network("192.168.1.0/24")
                or int(src) % 256 in (0, 1, 20, 255)
                or dst not in ipaddress.IPv4Network("198.19.0.0/24")
                or type(port) is not int or not 1 <= port <= 65535
                or rule["egress"] not in ("a", "b", "sdwan")):
            raise ValueError("rule outside the isolated lab")
        key = src, dst, port
        if key in seen:
            raise ValueError("duplicate client/destination/port")
        seen.add(key)
    return p


def apply(vm, routes, rows, device):
    setup = []
    for name, route in routes.items():
        t = TABLES[name]
        setup += [f"ip route replace {route} table {t}",
                  f"ip rule show | grep -q '^{t}:' || ip rule add pref {t} fwmark {mark(t)}/0xffff0000 table {t}"]
    body = "\n".join(
        f'iifname "{device}" ip saddr {r["source"]} ip daddr {r["destination"]} '
        f'tcp dport {r["tcp_port"]} meta mark set {mark(TABLES[out])} counter'
        for r, out in rows)
    guest(vm, "\n".join(setup) + f"""
if ! nft list table inet hpc_pve >/dev/null 2>&1; then nft add table inet hpc_pve; fi
nft -f - <<'NFT'
flush table inet hpc_pve
table inet hpc_pve {{
 chain prerouting {{
  type filter hook prerouting priority -155; policy accept;
  {body}
 }}
}}
NFT
""")


def router(rules, up):
    rows = []
    for r in rules:
        out = r["egress"]
        if out in WAN and not up[out]:
            out = "b" if out == "a" else "a"
            if not up[out]:
                out = "blocked"
        rows.append((r, out))
    routes = {key: f"default via {gw} dev {dev} onlink" for key, (gw, dev) in WAN.items()}
    routes.update(sdwan="default via 192.168.1.20 dev br-lan", blocked="unreachable default")
    apply(100, routes, rows, "br-lan")


def health():
    result = {}
    for key, (gw, dev) in WAN.items():
        addr, pref = PROBES[key]
        table = TABLES[key]
        guest(100, f"ip route replace default via {gw} dev {dev} onlink table {table}; "
              f"ip rule show | grep -q '^{pref}:' || ip rule add pref {pref} to {addr}/32 table {table}")
        result[key] = guest(100, f"ping -c1 -W1 -I {dev} {addr} >/dev/null 2>&1", check=False)
    return result


def reconcile_tun():
    table = TABLES["sdwan"]
    guest(101, f"""
ip route replace unreachable default metric 32760 table {table}
if ip link show dev sdwan0 >/dev/null 2>&1; then
    ip route replace default dev sdwan0 metric 10 table {table}
fi
""")


def dns_listener(cfg):
    if (cfg["client"] != "192.168.1.250" or cfg["tcp_port"] != 18083
            or not 1 <= len(cfg["names"]) <= 16
            or any(not re.fullmatch(r"[a-z0-9-]+[.]lab[.]test", n) for n in cfg["names"])):
        raise ValueError("invalid isolated DNS policy")
    # The physical guard survives publisher failure. Only the lab client is covered.
    for vm, dev in ((100, "br-lan"), (101, "ens18")):
        guest(vm, f"""
if ! nft list table inet hpc_dns_guard >/dev/null 2>&1; then
nft -f - <<'NFT'
table inet hpc_dns_guard {{
 chain prerouting {{
  type filter hook prerouting priority -154; policy accept;
  iifname "{dev}" ip saddr 192.168.1.250 ip daddr 198.19.0.0/24 tcp dport 18083 meta mark != 0x2eed0000 counter drop
 }}
}}
NFT
fi
""")
    # A socket opened inside the isolated LAN retains that network namespace.
    fd = os.open("/run/netns/homelab-lan-probe", os.O_RDONLY)
    original = os.open("/proc/self/ns/net", os.O_RDONLY)
    try:
        os.setns(fd, os.CLONE_NEWNET)
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(("192.168.1.250", 15354))
    finally:
        os.setns(original, os.CLONE_NEWNET)
        os.close(original)
        os.close(fd)
    return listener


def question(q):
    if len(q) < 17 or q[4:6] != b"\x00\x01" or q[2] & 0xf8:
        raise ValueError("unsupported DNS query")
    labels = []
    i = 12
    while q[i]:
        n = q[i]
        if n > 63 or i + n >= len(q):
            raise ValueError("invalid DNS label")
        labels.append(q[i+1:i+1+n].decode("ascii"))
        i += n + 1
    end = i + 5
    if end > len(q) or q[i+3:end] != b"\x00\x01":
        raise ValueError("invalid DNS question")
    return ".".join(labels).lower(), q[i+1:i+3], q[12:end]


def dns_query(listener, cfg, rules, learned, up):
    q, peer = listener.recvfrom(4096)
    section = b""
    answers = []
    status = 2
    try:
        name, kind, section = question(q)
        if name not in cfg["names"]:
            raise ValueError("unmanaged DNS name")
        if kind == b"\x00\x01":
            raw = subprocess.check_output(
                ["ip", "netns", "exec", "homelab-lan-probe", "dig", "@192.168.1.20",
                 name, "A", "+short", "+tries=1", "+time=2"], text=True, timeout=4)
            addresses = {ipaddress.IPv4Address(line) for line in raw.splitlines()}
            if not addresses or any(a not in ipaddress.IPv4Network("198.19.0.0/24") for a in addresses):
                raise ValueError("unexpected DNS address")
            candidate = learned | addresses
            if len(candidate) > 32:
                raise ValueError("dynamic rule capacity reached")
            rows = rules + [dict(source=cfg["client"], destination=str(a),
                                 tcp_port=cfg["tcp_port"], egress="sdwan")
                            for a in sorted(candidate)
                            if not any(r["source"] == cfg["client"] and
                                       r["destination"] == str(a) and
                                       r["tcp_port"] == cfg["tcp_port"] for r in rules)]
            if any(r["source"] == cfg["client"] and r["destination"] in map(str, candidate)
                   and r["tcp_port"] == cfg["tcp_port"] and r["egress"] != "sdwan" for r in rules):
                raise ValueError("conflicting static rule")
            # Check both guests on every answer, including repeated lookups.
            if candidate:
                apply(101, {"sdwan": "unreachable default metric 32760"},
                      [(r, "sdwan") for r in rows if r["egress"] == "sdwan"], "ens18")
                reconcile_tun()
                if os.environ.get("HPC_PVE_TEST_REJECT_IP") in set(map(str, addresses)):
                    guest(100, "nft list table inet hpc_dns_failure_fixture_missing")
                router(rows, up)
                learned.update(candidate)
                print(json.dumps({"action": "dns_rules_ack", "name": name,
                                  "addresses": sorted(map(str, addresses))}), flush=True)
            answers = [b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + a.packed
                       for a in sorted(addresses)]
        status = 0
    except (ValueError, IndexError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"action": "dns_servfail", "error": str(exc)}), flush=True)
    if len(q) >= 2:
        listener.sendto(q[:2] + struct.pack("!HHHHH", 0x8180 | status, bool(section),
                                             len(answers), 0, 0) + section + b"".join(answers), peer)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["publish", "watch", "rollback"])
    action = parser.parse_args().action
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    policy = read_rules()
    rules = policy["rules"]
    cfg = policy.get("dns")
    learned = set()
    with open("/run/lock/hpc-pve-lab.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        guard()
        if action == "rollback":
            reset(100)
            reset(101)
        else:
            try:
                apply(101, {"sdwan": "unreachable default metric 32760"},
                      [(r, "sdwan") for r in rules if r["egress"] == "sdwan"], "ens18")
                reconcile_tun()
                up = health()
                router(rules, up)
                print(json.dumps({"action": "publish", "rules": len(rules), "health": up}), flush=True)
                listener = dns_listener(cfg) if cfg and action == "watch" else None
                while action == "watch":
                    if listener:
                        until = time.monotonic() + 2
                        while time.monotonic() < until and select.select([listener], [], [], max(0, until-time.monotonic()))[0]:
                            dns_query(listener, cfg, rules, learned, up)
                    else:
                        time.sleep(2)
                    guard()
                    reconcile_tun()
                    observed = health()
                    if observed != up:
                        extra = [dict(source=cfg["client"], destination=str(a),
                                      tcp_port=cfg["tcp_port"], egress="sdwan")
                                 for a in sorted(learned)] if cfg else []
                        router(rules + extra, observed)
                        up = observed
                        print(json.dumps({"action": "health", "health": up}), flush=True)
            except Exception:
                reset(100)
                reset(101)
                raise


if __name__ == "__main__":
    main()
