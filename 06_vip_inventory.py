#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""06 - Virtual server inventory (read-only).

Every virtual server with destination, status, pool and members, iRules,
WAF policy, DoS profile, client/server SSL profiles, logging and SNAT.

  python 06_vip_inventory.py
  python 06_vip_inventory.py --partition PGvNext-Prod
"""
from __future__ import print_function
from f5lib import (base_parser, connect, asm_vs_map, vs_profiles, names_set, stats_entries,
                   sv, pick, write_csv, table, run, F5Error)


def pool_members(f5):
    out = {}
    for p in f5.items("/mgmt/tm/ltm/pool?expandSubcollections=true"):
        mem = [m.get("name") for m in pick(p, "membersReference.items") or []]
        out[p.get("fullPath")] = {"members": mem, "monitor": p.get("monitor", ""),
                                  "lb": p.get("loadBalancingMode", "")}
    return out


def vs_status(f5):
    st = {}
    try:
        for e in stats_entries(f5.get("/mgmt/tm/ltm/virtual/stats")):
            st[sv(e, "tmName")] = (sv(e, "status.availabilityState"), sv(e, "status.enabledState"),
                                   sv(e, "clientside.curConns", 0))
    except F5Error:
        pass
    return st


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--partition", help="Only virtual servers in this partition")
    args = ap.parse_args()
    f5 = connect(args)
    vss = f5.items("/mgmt/tm/ltm/virtual?expandSubcollections=true")
    pools = pool_members(f5)
    waf = asm_vs_map(f5)
    dos = names_set(f5, "/mgmt/tm/security/dos/profile")
    cssl = names_set(f5, "/mgmt/tm/ltm/profile/client-ssl")
    sssl = names_set(f5, "/mgmt/tm/ltm/profile/server-ssl")
    http = names_set(f5, "/mgmt/tm/ltm/profile/http")
    status = vs_status(f5)
    rows = []
    for v in vss:
        fp = v.get("fullPath")
        if args.partition and v.get("partition") != args.partition:
            continue
        profs = [p.get("fullPath") or "/%s/%s" % (p.get("partition"), p.get("name"))
                 for p in vs_profiles(v)]
        pool = v.get("pool", "")
        st = status.get(fp, ("", "", ""))
        snat = pick(v, "sourceAddressTranslation.type") or ""
        if snat == "snat":
            snat = "snat:" + str(pick(v, "sourceAddressTranslation.pool") or "")
        rows.append({
            "virtual_server": fp, "destination": str(v.get("destination", "")).split("/")[-1],
            "status": st[0], "enabled": st[1] or ("disabled" if v.get("disabled") else "enabled"),
            "connections": st[2], "pool": pool,
            "members": (pools.get(pool) or {}).get("members", []),
            "monitor": (pools.get(pool) or {}).get("monitor", ""),
            "irules": v.get("rules", []), "waf_policy": waf.get(fp, []),
            "dos_profile": [p for p in profs if p in dos],
            "client_ssl": [p for p in profs if p in cssl],
            "server_ssl": [p for p in profs if p in sssl],
            "http_profile": [p for p in profs if p in http],
            "log_profiles": v.get("securityLogProfiles", []), "snat": snat,
        })
    rows.sort(key=lambda r: r["virtual_server"])
    table(rows, ["virtual_server", "destination", "status", "pool", "waf_policy", "dos_profile"],
          {"virtual_server": 40, "pool": 30, "waf_policy": 35, "dos_profile": 30}, limit=60)
    cols = ["virtual_server", "destination", "status", "enabled", "connections", "pool", "members",
            "monitor", "irules", "waf_policy", "dos_profile", "client_ssl", "server_ssl",
            "http_profile", "log_profiles", "snat"]
    print("\n%d virtual servers" % len(rows))
    print("CSV (all columns): " + write_csv(args.out, "vip_inventory", rows, cols))


if __name__ == "__main__":
    run(main)
