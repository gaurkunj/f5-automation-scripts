#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""09 - Unused objects: cleanup candidates (read-only).

Pools, iRules, data groups, monitors, SSL profiles and nodes that nothing
appears to reference. ALWAYS verify before deleting: objects can also be used
by LTM policies, iApps, other iRules built at runtime, or GTM.

  python 09_unused_objects.py
"""
from __future__ import print_function
import re
from f5lib import base_parser, connect, vs_profiles, pick, write_csv, table, run, F5Error

BUILTIN_MON = set("http https gateway_icmp icmp tcp tcp_half_open udp none inband "
                  "http_head_f5 https_443 https_head_f5 real_server snmp_dca".split())


def short(fp):
    return fp.split("/")[-1]


def main():
    args = base_parser(__doc__).parse_args()
    f5 = connect(args)
    vss = f5.items("/mgmt/tm/ltm/virtual?expandSubcollections=true")
    pools = f5.items("/mgmt/tm/ltm/pool?expandSubcollections=true")
    rules = f5.items("/mgmt/tm/ltm/rule")
    rule_text = "\n".join(r.get("apiAnonymous", "") for r in rules)
    try:
        pol_text = str(f5.items("/mgmt/tm/ltm/policy?expandSubcollections=true"))
    except F5Error:
        pol_text = ""
    refs_text = rule_text + "\n" + pol_text

    used_pools = set(v.get("pool") for v in vss if v.get("pool"))
    used_rules = set(r for v in vss for r in v.get("rules", []))
    used_profiles = set(p.get("fullPath") for v in vss for p in vs_profiles(v))
    rows = []

    def add(kind, fp, why):
        rows.append({"type": kind, "object": fp, "why": why})

    def referenced(fp):
        return re.search(r"(?<![\w.-])%s(?![\w.-])" % re.escape(short(fp)), refs_text) is not None

    for p in pools:
        fp = p["fullPath"]
        if fp not in used_pools and not referenced(fp):
            add("pool", fp, "no virtual server, iRule or LTM policy refers to it")
    for r in rules:
        fp = r["fullPath"]
        if fp.startswith("/Common/_sys_"):
            continue
        if fp not in used_rules:
            add("irule", fp, "not attached to any virtual server")
    for dg in f5.items("/mgmt/tm/ltm/data-group/internal"):
        fp = dg["fullPath"]
        if fp.split("/")[-1].startswith(("sys_", "private_net", "images", "aol")):
            continue
        if not referenced(fp):
            add("data-group", fp, "not named in any iRule or LTM policy")
    used_mon = set()
    for p in pools:
        used_mon.update(re.findall(r"/[\w.-]+/[\w.-]+", p.get("monitor", "")))
        for m in pick(p, "membersReference.items") or []:
            used_mon.update(re.findall(r"/[\w.-]+/[\w.-]+", m.get("monitor", "") or ""))
    try:
        for n in f5.items("/mgmt/tm/ltm/node"):
            used_mon.update(re.findall(r"/[\w.-]+/[\w.-]+", n.get("monitor", "") or ""))
    except F5Error:
        pass
    for kind in ("http", "https", "tcp", "tcp-half-open", "gateway-icmp", "icmp", "udp"):
        try:
            mons = f5.items("/mgmt/tm/ltm/monitor/%s" % kind)
        except F5Error:
            continue
        for m in mons:
            fp = m["fullPath"]
            if short(fp) in BUILTIN_MON or not m.get("defaultsFrom"):
                continue
            if fp not in used_mon:
                add("monitor(%s)" % kind, fp, "not used by any pool, member or node")
    for kind in ("client-ssl", "server-ssl"):
        profs = f5.items("/mgmt/tm/ltm/profile/%s" % kind)
        parents = set(x.get("defaultsFrom") for x in profs)
        for p in profs:
            fp = p["fullPath"]
            if not p.get("defaultsFrom") or fp in used_profiles or fp in parents:
                continue
            add("profile(%s)" % kind, fp, "not on any virtual server or used as a parent")
    member_addrs = set()
    for p in pools:
        for m in pick(p, "membersReference.items") or []:
            member_addrs.add(m.get("address") or m.get("name", "").rsplit(":", 1)[0])
    for n in f5.items("/mgmt/tm/ltm/node"):
        if n.get("address") not in member_addrs and n.get("name") not in member_addrs:
            add("node", n["fullPath"], "not a member of any pool")

    rows.sort(key=lambda r: (r["type"], r["object"]))
    table(rows, ["type", "object", "why"], {"object": 55, "why": 50})
    print("\n%d cleanup candidates. Verify each one, and take a UCS before deleting." % len(rows))
    print("CSV: " + write_csv(args.out, "unused_objects", rows, ["type", "object", "why"]))


if __name__ == "__main__":
    run(main)
