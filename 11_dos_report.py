#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""11 - Application DoS attack report (read-only).

Attacks seen in the AVR log (/var/log/avr/avrd.log) with start/end times,
plus the analytics reports for attacks and top client IPs.

  python 11_dos_report.py
  python 11_dos_report.py --range now-1d --top 30
"""
from __future__ import print_function
import re
from f5lib import base_parser, connect, write_csv, table, run

KV = re.compile(r'(\w+)="([^"]*)"')
RANGE_RE = re.compile(r"^now(-\d+[mhdw])?$")


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--range", default="now-1d", help="Analytics range, e.g. now-1h, now-1d, now-7d")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--logs", default="/var/log/avr/avrd.log /var/log/asm")
    args = ap.parse_args()
    if not RANGE_RE.match(args.range):
        raise SystemExit("--range must look like now-1h, now-1d or now-7d")
    if not re.match(r"^[\w./ -]+$", args.logs):
        raise SystemExit("Unsafe --logs value")
    f5 = connect(args)

    out = f5.bash('grep -hiE "attack (start|end|stop)" %s 2>/dev/null | tail -n 2000' % args.logs)
    attacks = {}
    for line in out.splitlines():
        f = dict(KV.findall(line))
        aid = f.get("dos_attack_id") or f.get("attack_id") or "?"
        ev = (f.get("dos_attack_event") or ("Attack started" if re.search("attack start", line, re.I)
                                            else "Attack ended")).lower()
        ts = " ".join(line.split()[:3])
        a = attacks.setdefault(aid, {"attack_id": aid, "started": "", "ended": "",
                                     "virtual_server": "", "detected_by": "", "mitigation": "",
                                     "source_ip": ""})
        a["started" if "start" in ev else "ended"] = ts
        a["virtual_server"] = a["virtual_server"] or f.get("context_name", f.get("vs_name", ""))
        a["detected_by"] = a["detected_by"] or f.get("detection_mode", "")
        a["mitigation"] = a["mitigation"] or f.get("mitigation", "")
        if f.get("source_ip") not in (None, "", "N/A"):
            a["source_ip"] = f["source_ip"]
    rows = sorted(attacks.values(), key=lambda r: r["started"] or r["ended"])
    print("Attacks found in logs: %d\n" % len(rows))
    cols = ["attack_id", "started", "ended", "virtual_server", "detected_by", "mitigation", "source_ip"]
    if rows:
        table(rows, cols, {"virtual_server": 35, "mitigation": 30})
        if any(not r["ended"] for r in rows):
            print("\nAttacks with no end time may still be ongoing (or ended before log rotation).")
    for view in ("attack-id", "client-ip", "virtual"):
        print("\n=== Analytics: view-by %s (%s) ===" % (view, args.range))
        print(f5.bash("tmsh show analytics dos-l7 report view-by %s range %s limit %d 2>&1"
                      % (view, args.range, args.top)).strip()[:6000])
    print("\nCSV: " + write_csv(args.out, "dos_attacks", rows, cols))
    print("High request counts alone do not prove an IP is attacking. Check whois and "
          "partner lists before blocking.")


if __name__ == "__main__":
    run(main)
