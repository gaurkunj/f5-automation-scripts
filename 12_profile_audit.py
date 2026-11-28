#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""12 - Security profile audit per virtual server (read-only).

Flags virtual servers with no WAF policy, WAF in transparent mode, no DoS
profile, no security logging, no HTTP profile, or HTTPS without client SSL.

  python 12_profile_audit.py
  python 12_profile_audit.py --only-issues
"""
from __future__ import print_function
from f5lib import (base_parser, connect, asm_policies, asm_vs_map, vs_profiles, names_set,
                   write_csv, table, run)


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--only-issues", action="store_true")
    args = ap.parse_args()
    f5 = connect(args)
    pols = asm_policies(f5)
    mode = dict((p.get("fullPath"), p.get("enforcementMode")) for p in pols)
    waf = asm_vs_map(f5, pols)
    dos = names_set(f5, "/mgmt/tm/security/dos/profile")
    http = names_set(f5, "/mgmt/tm/ltm/profile/http")
    cssl = names_set(f5, "/mgmt/tm/ltm/profile/client-ssl")
    rows = []
    for v in f5.items("/mgmt/tm/ltm/virtual?expandSubcollections=true"):
        fp = v["fullPath"]
        profs = set(p.get("fullPath") for p in vs_profiles(v))
        dest = str(v.get("destination", "")).split("/")[-1]
        port = dest.rsplit(":", 1)[-1] if ":" in dest else dest.rsplit(".", 1)[-1]
        has_http = bool(profs & http)
        issues = []
        w = waf.get(fp, [])
        if has_http and not w:
            issues.append("no WAF policy")
        if any(mode.get(x) == "transparent" for x in w):
            issues.append("WAF transparent (logging only)")
        if has_http and not profs & dos:
            issues.append("no DoS profile")
        if not v.get("securityLogProfiles"):
            issues.append("no security log profile")
        if port in ("443", "8443") and not profs & cssl:
            issues.append("port %s without client-ssl (passthrough?)" % port)
        if not has_http and port in ("80", "443", "8080", "8443"):
            issues.append("no HTTP profile, WAF cannot inspect")
        if args.only_issues and not issues:
            continue
        rows.append({"virtual_server": fp, "destination": dest, "waf": w,
                     "waf_mode": [mode.get(x, "") for x in w],
                     "dos": sorted(profs & dos), "log_profiles": v.get("securityLogProfiles", []),
                     "issues": "; ".join(issues) or "ok", "issue_count": len(issues)})
    rows.sort(key=lambda r: (-r["issue_count"], r["virtual_server"]))
    table(rows, ["virtual_server", "destination", "issues"], {"virtual_server": 45, "issues": 70})
    print("\n%d virtual servers, %d with issues" % (len(rows), sum(r["issue_count"] > 0 for r in rows)))
    print("CSV: " + write_csv(args.out, "profile_audit", rows,
                              ["virtual_server", "destination", "waf", "waf_mode", "dos",
                               "log_profiles", "issues"]))


if __name__ == "__main__":
    run(main)
