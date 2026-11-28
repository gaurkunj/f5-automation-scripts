#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""02 - Blocking readiness for transparent WAF policies (read-only).

For each transparent policy: how many logged requests would have been
blocked/alerted, distinct violations, top offending IPs and how many
signatures are still in staging. Low numbers = good candidate for blocking.

  python 02_blocking_readiness.py
  python 02_blocking_readiness.py --max 3000       # read more log entries
  python 02_blocking_readiness.py --raw            # show one raw log record

This is a guide, not a decision: review each policy's Traffic Learning
before switching it to blocking.
"""
from __future__ import print_function
from collections import Counter
from f5lib import base_parser, connect, asm_policies, write_csv, table, run, F5Error
import asm_events


def staged_count(f5, pid):
    try:
        r = f5.get("/mgmt/tm/asm/policies/%s/signatures?$filter=performStaging%%20eq%%20true"
                   "&$top=1&$select=id" % pid)
        return r.get("totalItems", len(r.get("items", [])))
    except F5Error:
        return "?"


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--max", type=int, default=1000, help="Log entries to read")
    ap.add_argument("--page", type=int, default=100, help="Records per REST request (lower if the F5 times out)")
    ap.add_argument("--all", action="store_true", help="Include blocking policies too")
    ap.add_argument("--raw", action="store_true")
    args = ap.parse_args()
    f5 = connect(args)
    items = asm_events.fetch(f5, args.max, page=args.page)
    if args.raw:
        return asm_events.show_raw(items)
    events = [asm_events.norm(i) for i in items]
    times = sorted(e["time"] for e in events if e["time"])
    by_pol = {}
    for e in events:
        by_pol.setdefault(str(e["policy"]).split("/")[-1], []).append(e)

    rows = []
    for p in asm_policies(f5):
        if p.get("enforcementMode") != "transparent" and not args.all:
            continue
        evs = by_pol.get(p.get("name"), [])
        flagged = [e for e in evs if e["status"] not in ("passed", "legal", "")
                   or e["violations"]]
        viol = Counter(v for e in flagged for v in e["violations"])
        ips = Counter(e["ip"] for e in flagged if e["ip"])
        n = len(flagged)
        verdict = ("no traffic seen - check VIP" if not evs else
                   "good candidate" if n == 0 else
                   "review (few)" if n < 50 else "NOT ready - tune first")
        rows.append({"policy": p.get("fullPath"), "mode": p.get("enforcementMode"),
                     "requests_seen": len(evs), "would_block": n,
                     "distinct_violations": len(viol),
                     "top_violations": ["%s(%d)" % kv for kv in viol.most_common(3)],
                     "top_ips": ["%s(%d)" % kv for kv in ips.most_common(3)],
                     "staged_sigs": staged_count(f5, p["id"]), "verdict": verdict})
    rows.sort(key=lambda r: (r["requests_seen"] == 0, r["would_block"]))
    cols = ["policy", "requests_seen", "would_block", "distinct_violations",
            "staged_sigs", "verdict"]
    table(rows, cols, {"policy": 50})
    if times:
        print("\nLog window read: %s -> %s (%d entries)" % (times[0], times[-1], len(events)))
    else:
        print("\n%d log entries read (no timestamps found; try --raw)" % len(events))
    print("CSV: " + write_csv(args.out, "blocking_readiness", rows,
                              cols + ["top_violations", "top_ips"]))


if __name__ == "__main__":
    run(main)
