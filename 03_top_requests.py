#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""03 - Top blocked / alerted WAF requests (read-only).

Top client IPs, URLs, violations and attack types from the ASM request log.

  python 03_top_requests.py
  python 03_top_requests.py --policy Shop-WAF-Policy --top 20
  python 03_top_requests.py --status blocked
"""
from __future__ import print_function
from collections import Counter
from f5lib import base_parser, connect, write_csv, run
import asm_events


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--policy", help="Only this policy (name, no partition needed)")
    ap.add_argument("--status", choices=["blocked", "alerted", "any"], default="any")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--max", type=int, default=1000, help="Log entries to read")
    ap.add_argument("--page", type=int, default=100, help="Records per REST request (lower if the F5 times out)")
    ap.add_argument("--raw", action="store_true")
    args = ap.parse_args()
    f5 = connect(args)
    items = asm_events.fetch(f5, args.max, page=args.page)
    if args.raw:
        return asm_events.show_raw(items)
    evs = [asm_events.norm(i) for i in items]
    evs = [e for e in evs if e["status"] not in ("passed", "legal") or e["violations"]]
    if args.policy:
        evs = [e for e in evs if str(e["policy"]).split("/")[-1] == args.policy.split("/")[-1]]
    if args.status != "any":
        evs = [e for e in evs if args.status in e["status"]]
    print("%d matching requests\n" % len(evs))
    rows = []
    for title, key in (("Client IP", "ip"), ("URL", "url"), ("Policy", "policy"),
                       ("Violation", "violations"), ("Attack type", "attack_types")):
        c = Counter()
        for e in evs:
            vals = e[key] if isinstance(e[key], list) else [e[key]]
            c.update(v for v in vals if v)
        print("Top %s:" % title)
        for val, n in c.most_common(args.top):
            print("  %6d  %s" % (n, val))
            rows.append({"category": title, "value": val, "count": n})
        if not c:
            print("  (none)")
        print("")
    print("CSV: " + write_csv(args.out, "top_requests", rows, ["category", "value", "count"]))


if __name__ == "__main__":
    run(main)
