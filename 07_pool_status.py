#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""07 - Pool member status (read-only).

Lists every pool member that is down, disabled or forced offline, with the
monitor reason.

  python 07_pool_status.py
  python 07_pool_status.py --all      # show healthy members too

Exit code 2 if any member is down/unknown or a pool has no members
(user-disabled members are listed but do not count as a problem).
"""
from __future__ import print_function
import sys
from f5lib import base_parser, connect, enc, stats_entries, sv, write_csv, table, run, F5Error


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    f5 = connect(args)
    pools = f5.items("/mgmt/tm/ltm/pool?$select=fullPath,monitor")
    rows, total = [], 0
    for p in pools:
        try:
            ms = stats_entries(f5.get("/mgmt/tm/ltm/pool/%s/members/stats" % enc(p["fullPath"])))
        except F5Error as e:
            rows.append({"pool": p["fullPath"], "member": "-", "state": "ERROR", "reason": str(e)})
            continue
        if not ms:
            rows.append({"pool": p["fullPath"], "member": "(no members)", "state": "EMPTY",
                         "enabled": "", "reason": "pool has no members", "conns": ""})
        for m in ms:
            total += 1
            avail, en = sv(m, "status.availabilityState"), sv(m, "status.enabledState")
            if args.all or avail != "available" or en != "enabled":
                rows.append({"pool": p["fullPath"],
                             "member": "%s:%s" % (sv(m, "addr") or sv(m, "nodeName"), sv(m, "port")),
                             "state": avail, "enabled": en, "conns": sv(m, "serverside.curConns", 0),
                             "reason": sv(m, "status.statusReason"), "monitor": p.get("monitor", "")})
    rows.sort(key=lambda r: (r["state"] == "available", r["pool"]))
    cols = ["pool", "member", "state", "enabled", "conns", "reason"]
    table(rows, cols, {"pool": 40, "reason": 50})
    bad = sum(r["state"] not in ("available",) for r in rows)
    dis = sum(r["state"] == "available" and r.get("enabled") == "disabled" for r in rows)
    print("\n%d pools, %d members: %d down/unknown/empty, %d disabled by admin" % (len(pools), total, bad, dis))
    print("CSV: " + write_csv(args.out, "pool_status", rows, cols + ["monitor"]))
    problems = [r for r in rows if r["state"] not in ("available",)]
    sys.exit(2 if problems else 0)


if __name__ == "__main__":
    run(main)
