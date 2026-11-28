#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""08 - SSL certificate expiry (read-only).

Every certificate with days left, and which SSL profiles and virtual
servers use it.

  python 08_cert_expiry.py
  python 08_cert_expiry.py --days 60      # only certs expiring within 60 days
"""
from __future__ import print_function
import calendar
import sys
import time
from f5lib import base_parser, connect, vs_profiles, write_csv, table, run


def expiry_epoch(c):
    v = c.get("expirationDate")
    if isinstance(v, (int, float)):
        return int(v)
    s = c.get("expirationString") or c.get("expiration") or ""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return calendar.timegm(time.strptime(" ".join(str(s).split()), fmt))
        except ValueError:
            continue
    return None


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--days", type=int, help="Only certs expiring within this many days")
    args = ap.parse_args()
    f5 = connect(args)
    certs = f5.items("/mgmt/tm/sys/file/ssl-cert")
    prof_certs = {}
    for kind in ("client-ssl", "server-ssl"):
        for p in f5.items("/mgmt/tm/ltm/profile/%s" % kind):
            used = set([p.get("cert")] + [k.get("cert") for k in p.get("certKeyChain", []) or []])
            used.update([k.get("chain") for k in p.get("certKeyChain", []) or []] + [p.get("chain")])
            for c in used:
                if c and c != "none":
                    prof_certs.setdefault(c, []).append("%s(%s)" % (p["fullPath"], kind))
    prof_vs = {}
    for v in f5.items("/mgmt/tm/ltm/virtual?expandSubcollections=true"):
        for p in vs_profiles(v):
            prof_vs.setdefault(p.get("fullPath"), []).append(v["fullPath"])
    now = time.time()
    rows = []
    for c in certs:
        exp = expiry_epoch(c)
        days = int((exp - now) // 86400) if exp else None
        if args.days is not None and (days is None or days > args.days):
            continue
        fp = c.get("fullPath")
        profs = prof_certs.get(fp, [])
        vss = sorted(set(vs for pr in profs for vs in prof_vs.get(pr.split("(")[0], [])))
        state = ("EXPIRED" if days is not None and days < 0 else
                 "CRITICAL" if days is not None and days <= 14 else
                 "WARNING" if days is not None and days <= 30 else "ok" if days is not None else "?")
        rows.append({"certificate": fp, "days_left": days, "state": state,
                     "expires": c.get("expirationString", ""), "subject": c.get("subject", ""),
                     "profiles": profs, "virtual_servers": vss,
                     "in_use": "yes" if profs else "no"})
    rows.sort(key=lambda r: (r["days_left"] is None, r["days_left"]))
    table(rows, ["certificate", "days_left", "state", "in_use", "expires"],
          {"certificate": 50, "expires": 26})
    print("\n%d certificates; %d expired, %d within 30 days" % (
        len(rows), sum(r["state"] == "EXPIRED" for r in rows),
        sum(r["state"] in ("CRITICAL", "WARNING") for r in rows)))
    print("Expired certs that are not in use can be deleted; check the CSV for usage.")
    print("CSV: " + write_csv(args.out, "cert_expiry", rows,
                              ["certificate", "days_left", "state", "expires", "subject", "in_use",
                               "profiles", "virtual_servers"]))
    # exit 2 when an in-use cert is expired or close, so --issues-only posts it
    bad = [r for r in rows if r["in_use"] == "yes" and r["state"] in ("EXPIRED", "CRITICAL", "WARNING")]
    sys.exit(2 if bad else 0)


if __name__ == "__main__":
    run(main)
