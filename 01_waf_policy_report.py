#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""01 - WAF policy report (read-only).

Every ASM/WAF policy with mode, staging, attached virtual servers and last
change. Policies with no virtual server are flagged as cleanup candidates.

  python 01_waf_policy_report.py
"""
from __future__ import print_function
from f5lib import base_parser, connect, asm_policies, write_csv, table, run, F5Error


def main():
    args = base_parser(__doc__).parse_args()
    f5 = connect(args)
    pols = asm_policies(f5, "name,fullPath,id,enforcementMode,virtualServers,"
                            "manualVirtualServers,active,versionDatetime,isModified")
    rows = []
    for p in pols:
        vss = (p.get("virtualServers") or []) + (p.get("manualVirtualServers") or [])
        try:
            sig = f5.get("/mgmt/tm/asm/policies/%s/signature-settings" % p["id"])
            staging = sig.get("signatureStaging")
        except F5Error:
            staging = "?"
        note = []
        if not vss:
            note.append("NO VIRTUAL SERVER - cleanup candidate?")
        if p.get("enforcementMode") == "transparent":
            note.append("logging only")
        if p.get("isModified"):
            note.append("changes not applied")
        rows.append({"policy": p.get("fullPath"), "mode": p.get("enforcementMode"),
                     "active": p.get("active"), "staging": staging,
                     "virtual_servers": vss, "vs_count": len(vss),
                     "last_change": p.get("versionDatetime", ""), "note": "; ".join(note)})
    rows.sort(key=lambda r: (r["vs_count"] > 0, r["mode"] != "transparent", r["policy"]))
    cols = ["policy", "mode", "staging", "vs_count", "last_change", "note"]
    table(rows, cols, {"policy": 55, "note": 45})
    blocking = sum(r["mode"] == "blocking" for r in rows)
    unused = sum(r["vs_count"] == 0 for r in rows)
    print("\n%d policies: %d blocking, %d transparent, %d with no virtual server"
          % (len(rows), blocking, len(rows) - blocking, unused))
    print("CSV: " + write_csv(args.out, "waf_policy_report", rows,
                              cols[:4] + ["virtual_servers", "last_change", "active", "note"]))


if __name__ == "__main__":
    run(main)
