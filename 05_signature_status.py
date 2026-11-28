#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""05 - Attack signature status (read-only).

Installed signature update file, plus per policy: total signatures, how many
are still in staging, and whether staging is on.

  python 05_signature_status.py
"""
from __future__ import print_function
import re
from f5lib import base_parser, connect, asm_policies, write_csv, table, run, F5Error


def installed_update(f5):
    for path in ("/mgmt/tm/live-update/asm-attack-signatures/installations",
                 "/mgmt/tm/asm/signature-update"):
        try:
            d = f5.get(path)
            items = d.get("items") or [d]
            for i in items:
                name = i.get("updateFileReference", {}).get("link", "") or i.get("name", "")
                if name or i.get("status"):
                    return "%s %s" % (name.split("/")[-1], i.get("status", ""))
        except F5Error:
            continue
    out = f5.bash("ls -t /var/lib/hsqldb/live-update/update-files/ 2>/dev/null | "
                  "grep -i AttackSignatures | head -3; "
                  "grep -h -i 'attack signature' /var/log/liveinstall.log 2>/dev/null | tail -3")
    return out.strip() or "unknown - check System > Software Management > Live Update"


def count(f5, pid, flt=None):
    path = "/mgmt/tm/asm/policies/%s/signatures?$top=1&$select=id" % pid
    if flt:
        path += "&$filter=" + flt.replace(" ", "%20")
    try:
        r = f5.get(path)
        return r.get("totalItems", len(r.get("items", [])))
    except F5Error:
        return "?"


def main():
    args = base_parser(__doc__).parse_args()
    f5 = connect(args)
    print("Installed signature update:\n  " + installed_update(f5).replace("\n", "\n  ") + "\n")
    rows = []
    for p in asm_policies(f5):
        try:
            st = f5.get("/mgmt/tm/asm/policies/%s/signature-settings" % p["id"]).get("signatureStaging")
        except F5Error:
            st = "?"
        total = count(f5, p["id"])
        staged = count(f5, p["id"], "performStaging eq true")
        rows.append({"policy": p.get("fullPath"), "mode": p.get("enforcementMode"),
                     "staging_on": st, "signatures": total, "in_staging": staged})
    rows.sort(key=lambda r: -(r["in_staging"] if isinstance(r["in_staging"], int) else 0))
    cols = ["policy", "mode", "staging_on", "signatures", "in_staging"]
    table(rows, cols, {"policy": 55})
    off = [r["policy"] for r in rows if r["staging_on"] is False]
    if off:
        print("\nStaging OFF on: " + ", ".join(off))
    print("CSV: " + write_csv(args.out, "signature_status", rows, cols))
    if any(re.match(r"\d", str(r["in_staging"])) and int(r["in_staging"]) > 0 for r in rows):
        print("Signatures in staging only log. Enforce them once the readiness period "
              "has passed and Traffic Learning shows no false positives.")


if __name__ == "__main__":
    run(main)
