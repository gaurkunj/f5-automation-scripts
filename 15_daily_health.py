#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""15 - Daily health check (read-only).

Version, failover, sync, memory, disk, newest UCS age, virtual servers
and pools down, certificates expiring, WAF policies with staging off.

  python 15_daily_health.py
Exit code 2 if anything is CRITICAL or WARNING (useful for cron).
"""
from __future__ import print_function
import re
import sys
import time
from f5lib import (base_parser, connect, stats_entries, sv, asm_policies, write_csv,
                   run, F5Error)


def main():
    args = base_parser(__doc__).parse_args()
    f5 = connect(args)
    rows = []

    def add(sev, area, msg):
        rows.append({"severity": sev, "area": area, "message": msg})

    try:
        v = stats_entries(f5.get("/mgmt/tm/sys/version"))[0]
        ver = sv(v, "Version")
        add("WARNING" if ver.split(".")[0] in ("11", "12", "13") else "INFO", "version",
            "TMOS %s build %s" % (ver, sv(v, "Build")))
    except (F5Error, IndexError) as e:
        add("WARNING", "version", str(e))
    for path, area in (("/mgmt/tm/cm/failover-status", "failover"), ("/mgmt/tm/cm/sync-status", "sync")):
        try:
            e = stats_entries(f5.get(path))[0]
            st = sv(e, "status")
            bad = area == "sync" and st != "In Sync"
            add("CRITICAL" if bad else "INFO", area, "%s %s" % (st, sv(e, "summary")))
        except (F5Error, IndexError) as e:
            add("WARNING", area, str(e))

    out = f5.bash("df -P / /var /shared /var/log 2>/dev/null; echo ===; "
                  "free -m | awk '/Mem/{printf \"%d %d\", $3, $2}'; echo; echo ===; "
                  "ls -t --time-style=+%s -l /var/local/ucs/*.ucs 2>/dev/null | head -1")
    parts = out.split("===")
    for line in parts[0].splitlines()[1:]:
        p = line.split()
        if len(p) >= 6 and p[4].endswith("%"):
            pct = int(p[4].rstrip("%"))
            add("CRITICAL" if pct >= 90 else "WARNING" if pct >= 80 else "INFO", "disk",
                "%s %d%% used" % (p[5], pct))
    if len(parts) > 1:
        m = re.findall(r"(\d+)\s+(\d+)", parts[1])
        if m:
            used, tot = int(m[0][0]), int(m[0][1])
            pct = used * 100 // max(tot, 1)
            add("INFO", "memory", "Linux host memory %d%% used (%d/%d MB; TMM memory is "
                "separate, see tmsh show sys memory)" % (pct, used, tot))
    if len(parts) > 2:
        m = re.search(r"\s(\d{10})\s+(\S+\.ucs)", parts[2])
        if m:
            age = int((time.time() - int(m.group(1))) // 86400)
            add("WARNING" if age > 7 else "INFO", "backup", "newest UCS %s is %d days old"
                % (m.group(2).split("/")[-1], age))
        else:
            add("WARNING", "backup", "no UCS file in /var/local/ucs")

    vdown = [sv(e, "tmName") for e in stats_entries(f5.get("/mgmt/tm/ltm/virtual/stats"))
             if sv(e, "status.enabledState") == "enabled"
             and sv(e, "status.availabilityState") not in ("available", "unknown")]
    add("CRITICAL" if vdown else "INFO", "virtual", "%d enabled virtual servers down %s"
        % (len(vdown), ", ".join(vdown[:10])))
    pdown = [sv(e, "tmName") for e in stats_entries(f5.get("/mgmt/tm/ltm/pool/stats"))
             if sv(e, "status.availabilityState") == "offline"]
    add("CRITICAL" if pdown else "INFO", "pool", "%d pools offline %s" % (len(pdown), ", ".join(pdown[:10])))

    now = time.time()
    for c in f5.items("/mgmt/tm/sys/file/ssl-cert"):
        exp = c.get("expirationDate")
        if isinstance(exp, (int, float)):
            days = int((exp - now) // 86400)
            if days <= 30:
                add("CRITICAL" if days <= 7 else "WARNING", "cert", "%s %s" % (
                    c.get("fullPath"), "EXPIRED %d days ago" % -days if days < 0 else "expires in %d days" % days))
    off = []
    for p in asm_policies(f5):
        try:
            if f5.get("/mgmt/tm/asm/policies/%s/signature-settings" % p["id"]).get("signatureStaging") is False:
                off.append(p.get("fullPath"))
        except F5Error:
            pass
    if off:
        add("WARNING", "waf", "signature staging OFF: " + ", ".join(off))

    order = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}
    rows.sort(key=lambda r: order[r["severity"]])
    for r in rows:
        print("[%-8s] %-9s %s" % (r["severity"], r["area"], r["message"]))
    crit = sum(r["severity"] == "CRITICAL" for r in rows)
    warn = sum(r["severity"] == "WARNING" for r in rows)
    print("\n%d critical, %d warnings" % (crit, warn))
    print("CSV: " + write_csv(args.out, "daily_health", rows, ["severity", "area", "message"]))
    sys.exit(2 if crit or warn else 0)


if __name__ == "__main__":
    run(main)
