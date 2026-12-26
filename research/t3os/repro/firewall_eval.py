#!/usr/bin/env python3
"""Independent firewall check for t3os v0.0.6.

Runs entirely inside new user/network/mount namespaces. No host firewall,
interface or network state is touched. Usage:
    python3 -B firewall_eval.py /path/to/t3os/checkout
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

INNER = r"""
set -euo pipefail
rules=$1
nft -f "$rules"
nft -f "$rules" # idempotent reload, as t3os-firewall.service does

declare -A pid
spawn() {
  unshare -n sleep 60 &
  pid[$1]=$!
  until [[ $(readlink /proc/$!/ns/net) != "$(readlink /proc/$$/ns/net)" ]]; do sleep 0.02; done
}
at() { local n=$1; shift; nsenter -t "${pid[$n]}" -n "$@"; }
link() {
  local name=$1 addr=$2 peer=$3
  ip link add "$name" type veth peer name eth0 netns "${pid[$name]}"
  ip link set "$name" up
  at "$name" ip link set eth0 up
  ip addr add "$addr" dev "$name"
  at "$name" ip addr add "$peer" dev eth0
}
trap 'kill ${pid[internet]} ${pid[lan]} 2>/dev/null || true' EXIT
spawn internet
spawn lan
link internet 203.0.113.1/24 203.0.113.2/24
link lan 192.168.1.1/24 192.168.1.2/24

check_tcp() {
  local who=$1 label=$2 targets=$3
  at "$who" python3 -c '
import socket, sys
label = sys.argv[1]
for t in sys.argv[2].split():
    h, p = t.split("/")
    try:
        socket.create_connection((h, int(p)), 2).close()
        print(f"  {label} reached: {t}")
    except OSError:
        print(f"  {label} blocked: {t}")
' "$label" "$targets"
}
serve='import socket, threading, time
def f(p):
    s = socket.create_server(("0.0.0.0", p))
    while True:
        s.accept()[0].close()
for p in (22, 3000, 8080):
    threading.Thread(target=f, args=(p,), daemon=True).start()
time.sleep(60)'
python3 -c "$serve" &
for _ in $(seq 50); do
  ss -Hltn | grep -q ":22 " && ss -Hltn | grep -q ":3000 " && ss -Hltn | grep -q ":8080 " && break
  sleep 0.1
done
check_tcp internet internet "203.0.113.1/22 203.0.113.1/3000 203.0.113.1/8080"
check_tcp lan lan "192.168.1.1/22 192.168.1.1/3000 192.168.1.1/8080"

# UDP public port 41641: a listener replies so receipt proves acceptance.
python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 41641))
s.settimeout(3)
data, addr = s.recvfrom(32)
s.sendto(b"ok", addr)
' &
sleep 0.2
if at internet python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(b"hi", ("203.0.113.1", 41641))
print(s.recvfrom(16)[0].decode())
' 2>/dev/null | grep -qx ok; then
  echo "  internet reached: 203.0.113.1/41641/udp"
else
  echo "  internet blocked: 203.0.113.1/41641/udp"
fi
"""


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: firewall_eval.py <t3os checkout>", file=sys.stderr)
        return 2
    rules = Path(sys.argv[1]) / "stick/root/etc/t3os/firewall.nft"
    if not rules.is_file():
        print(f"no rules at {rules}", file=sys.stderr)
        return 2
    run = subprocess.run(["unshare", "-Urnpf", "--mount-proc", "bash", "-s", str(rules)],
                         input=INNER, text=True, capture_output=True, timeout=60)
    sys.stdout.write(run.stdout)
    if run.stderr:
        sys.stderr.write(run.stderr)
    if run.returncode:
        return run.returncode
    expected = {
        "  internet reached: 203.0.113.1/22",
        "  internet blocked: 203.0.113.1/3000",
        "  internet blocked: 203.0.113.1/8080",
        "  lan reached: 192.168.1.1/22",
        "  lan reached: 192.168.1.1/3000",
        "  lan reached: 192.168.1.1/8080",
        "  internet reached: 203.0.113.1/41641/udp",
    }
    actual = {line for line in run.stdout.splitlines() if line.startswith("  ")}
    ok = actual == expected
    print(f"PASS: {len(expected)} firewall expectations matched" if ok else
          f"FAIL: missing={sorted(expected - actual)} unexpected={sorted(actual - expected)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
