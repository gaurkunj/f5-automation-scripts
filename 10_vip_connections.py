#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""10 - Live connections to one VIP, top clients (read-only).

  python 10_vip_connections.py 10.10.20.11
  python 10_vip_connections.py 10.10.20.11 --port 443 --top 30
"""
from __future__ import print_function
import re
from collections import Counter
from f5lib import base_parser, connect, stats_entries, sv, write_csv, run

IP_RE = re.compile(r"^[0-9a-fA-F:.%]+$")


def main():
    ap = base_parser(__doc__)
    ap.add_argument("vip", help="Virtual server IP address")
    ap.add_argument("--port", type=int)
    ap.add_argument("--top", type=int, default=20)
    args = ap.parse_args()
    if not IP_RE.match(args.vip):
        raise SystemExit("Give the VIP as an IP address.")
    f5 = connect(args)
    cmd = "tmsh show sys connection cs-server-addr %s" % args.vip
    if args.port:
        cmd += " cs-server-port %d" % args.port
    out = f5.bash(cmd + " 2>&1 | head -200000")
    clients = Counter()
    total = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2 or not re.match(r"^[0-9a-fA-F:.%]+[:.]\d+$", parts[0]):
            continue
        ip = parts[0].rsplit(":", 1)[0] if parts[0].count(":") == 1 else parts[0].rsplit(".", 1)[0]
        clients[ip] += 1
        total += 1
    print("%d connections to %s%s\n" % (total, args.vip, ":%d" % args.port if args.port else ""))
    rows = []
    for ip, n in clients.most_common(args.top):
        print("  %6d  %s" % (n, ip))
        rows.append({"client_ip": ip, "connections": n})
    if not total:
        print("  No connections found. Output from the F5 was:\n  " + out.strip()[:500])
    for e in stats_entries(f5.get("/mgmt/tm/ltm/virtual/stats")):
        dest = str(sv(e, "destination"))
        if dest.startswith(args.vip + ":") or ("/" + args.vip + ":") in dest:
            print("\n%s  current=%s  max=%s  total=%s" % (
                sv(e, "tmName"), sv(e, "clientside.curConns", 0),
                sv(e, "clientside.maxConns", 0), sv(e, "clientside.totConns", 0)))
    print("\nCSV: " + write_csv(args.out, "vip_connections", rows, ["client_ip", "connections"]))


if __name__ == "__main__":
    run(main)
