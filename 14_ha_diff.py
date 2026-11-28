#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""14 - Compare two F5 units, e.g. LTM1 vs LTM2 (read-only).

Compares virtual servers, pools and members, iRules, data groups and WAF
policies (mode and staging) and lists every difference.

  python 14_ha_diff.py --peer 10.10.10.12
  python 14_ha_diff.py --host 10.10.10.11 --peer 10.10.10.12   # run from anywhere

The same user and password are used on both units.
"""
from __future__ import print_function
import hashlib
import sys
from f5lib import base_parser, connect, F5, asm_policies, pick, write_csv, table, run, F5Error


def snapshot(f5):
    s = {}
    for v in f5.items("/mgmt/tm/ltm/virtual?expandSubcollections=true"):
        profs = sorted(p.get("fullPath", "") for p in pick(v, "profilesReference.items") or [])
        s["virtual " + v["fullPath"]] = "dest=%s pool=%s rules=%s profiles=%s disabled=%s" % (
            str(v.get("destination", "")).split("/")[-1], v.get("pool", ""),
            ",".join(v.get("rules", [])), ",".join(profs), bool(v.get("disabled")))
    for p in f5.items("/mgmt/tm/ltm/pool?expandSubcollections=true"):
        mem = sorted("%s[%s/%s]" % (m.get("name"), m.get("session", ""), m.get("state", ""))
                     for m in pick(p, "membersReference.items") or [])
        s["pool " + p["fullPath"]] = "monitor=%s lb=%s members=%s" % (
            p.get("monitor", ""), p.get("loadBalancingMode", ""), ",".join(mem))
    for r in f5.items("/mgmt/tm/ltm/rule"):
        body = r.get("apiAnonymous", "").encode("utf-8")
        s["irule " + r["fullPath"]] = "md5=" + hashlib.md5(body).hexdigest()
    for dg in f5.items("/mgmt/tm/ltm/data-group/internal"):
        recs = sorted("%s=%s" % (x.get("name"), x.get("data", "")) for x in dg.get("records", []))
        s["datagroup " + dg["fullPath"]] = "%d records md5=%s" % (
            len(recs), hashlib.md5("|".join(recs).encode("utf-8")).hexdigest())
    for p in asm_policies(f5):
        try:
            st = f5.get("/mgmt/tm/asm/policies/%s/signature-settings" % p["id"]).get("signatureStaging")
        except F5Error:
            st = "?"
        s["waf " + p.get("fullPath", p.get("name"))] = "mode=%s staging=%s vs=%s" % (
            p.get("enforcementMode"), st, ",".join(sorted(map(str, p.get("virtualServers") or []))))
    return s


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--peer", required=True, help="The other F5's management IP")
    args = ap.parse_args()
    a = connect(args)
    b = F5(args.peer, args.scheme, a.user, a.pw)
    print("Reading %s ..." % a.host)
    sa = snapshot(a)
    print("Reading %s ..." % b.host)
    sb = snapshot(b)
    rows = []
    for k in sorted(set(sa) | set(sb)):
        if sa.get(k) != sb.get(k):
            kind, name = k.split(" ", 1)
            rows.append({"type": kind, "object": name,
                         a.host: sa.get(k, "MISSING"), b.host: sb.get(k, "MISSING")})
    if not rows:
        print("\nNo differences in %d objects. The units match." % len(sa))
        return
    table(rows, ["type", "object", a.host, b.host],
          {"object": 45, a.host: 45, b.host: 45})
    print("\n%d differences out of %d objects." % (len(rows), len(set(sa) | set(sb))))
    print("Small differences in pool member session/state are normal if one unit "
          "was changed and not yet synced.")
    print("CSV: " + write_csv(args.out, "ha_diff", rows, ["type", "object", a.host, b.host]))
    sys.exit(2)


if __name__ == "__main__":
    run(main)
