#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""04 - Look up a WAF support ID (read-only).

Paste the support ID from a blocked page; shows the request, violations and
policy. Falls back to searching /var/log/asm.

  python 04_support_id_lookup.py 1234567890123456789
"""
from __future__ import print_function
import json
import re
from f5lib import base_parser, connect, run, F5Error
import asm_events


def main():
    ap = base_parser(__doc__)
    ap.add_argument("support_id")
    args = ap.parse_args()
    sid = args.support_id.strip()
    if not re.match(r"^\d{5,25}$", sid):
        raise SystemExit("A support ID is a long number, e.g. 1234567890123456789")
    f5 = connect(args)
    items = []
    try:
        items = asm_events.fetch(f5, 5, "supportId eq '%s'" % sid)
    except F5Error as e:
        print("REST lookup failed (%s), trying the log file..." % e)
    items = [i for i in items if sid in json.dumps(i)]
    if items:
        e = asm_events.norm(items[0])
        print("Found in the request log:")
        for k in ("time", "policy", "vs", "ip", "url", "status", "rating"):
            print("  %-11s %s" % (k, e[k] if e[k] not in (None, "") else "-"))
        print("  %-11s %s" % ("violations", ", ".join(e["violations"]) or "-"))
        print("  %-11s %s" % ("attacks", ", ".join(e["attack_types"]) or "-"))
        print("\nFull record:")
        print(json.dumps(items[0], indent=2, sort_keys=True)[:6000])
        return
    out = f5.bash("grep -h 'support_id=\"%s\"' /var/log/asm 2>/dev/null | tail -3; "
                  "zgrep -h 'support_id=\"%s\"' /var/log/asm.*.gz 2>/dev/null | tail -3" % (sid, sid))
    if out.strip():
        print("Found in /var/log/asm:\n")
        for line in out.strip().splitlines():
            for k, v in re.findall(r'(\w+)="([^"]*)"', line):
                if v and v != "N/A":
                    print("  %-22s %s" % (k, v[:200]))
            print("")
    else:
        print("Support ID %s not found. It may be older than the log retention, "
              "or from the other F5 unit (try --host <other unit>)." % sid)


if __name__ == "__main__":
    run(main)
