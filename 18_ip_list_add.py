#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""18 - Add or remove IPs in a data group or a WAF IP exception list (CHANGES CONFIG).

Targets:
  datagroup  an address data group, e.g. dg_blocklist used by a drop iRule
  waf        a WAF policy's IP Address Exceptions, with --waf-action
             block (Always block), trust (Never block) or default

DRY RUN unless you add --apply. Private ranges are refused unless
--allow-private (so you cannot block your own network by mistake).

  python 18_ip_list_add.py datagroup dg_blocklist --ips 198.51.100.23 203.0.113.45
  python 18_ip_list_add.py datagroup dg_blocklist --file ips.txt --apply
  python 18_ip_list_add.py datagroup dg_blocklist --ips 198.51.100.23 --remove --apply
  python 18_ip_list_add.py waf Shop-WAF-Policy --ips 198.51.100.23 --waf-action block --apply
"""
from __future__ import print_function
import socket
import struct
from f5lib import base_parser, connect, asm_policies, run, F5Error

PRIVATE = [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("127.0.0.0", 8),
           ("169.254.0.0", 16), ("100.64.0.0", 10), ("0.0.0.0", 8), ("224.0.0.0", 4)]


def ip_int(ip):
    return struct.unpack("!I", socket.inet_aton(ip))[0]


def parse(entry):
    """Return (ip, prefix) for IPv4 'a.b.c.d' or 'a.b.c.d/nn'."""
    ip, _, pfx = entry.strip().partition("/")
    parts = ip.split(".")
    if len(parts) != 4 or not all(x.isdigit() and 0 <= int(x) <= 255 for x in parts):
        raise ValueError("not an IPv4 address")
    pfx = int(pfx) if pfx else 32
    if not 0 <= pfx <= 32:
        raise ValueError("bad prefix")
    mask = (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF
    return socket.inet_ntoa(struct.pack("!I", ip_int(ip) & mask)), pfx


def is_private(ip, pfx):
    for net, p in PRIVATE:
        m = (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF
        if ip_int(ip) & m == ip_int(net) or (pfx < p and ip_int(net) & ((0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF) == ip_int(ip)):
            return True
    return False


def mask_str(pfx):
    return socket.inet_ntoa(struct.pack("!I", (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF))


def main():
    ap = base_parser(__doc__, change=True)
    ap.add_argument("target", choices=["datagroup", "waf"])
    ap.add_argument("name", help="Data group name or WAF policy name")
    ap.add_argument("--ips", nargs="*", default=[])
    ap.add_argument("--file", help="One IP or CIDR per line, # comments allowed")
    ap.add_argument("--remove", action="store_true", help="Remove instead of add")
    ap.add_argument("--waf-action", choices=["block", "trust", "default"], default="block")
    ap.add_argument("--partition", default="Common")
    ap.add_argument("--allow-private", action="store_true")
    ap.add_argument("--min-prefix", type=int, default=16, help="Refuse networks wider than this")
    args = ap.parse_args()
    raw = list(args.ips)
    if args.file:
        with open(args.file) as fh:
            raw += [ln.split("#")[0].strip() for ln in fh if ln.split("#")[0].strip()]
    wanted = []
    for e in raw:
        try:
            ip, pfx = parse(e)
        except (ValueError, socket.error) as ex:
            print("SKIP  %s: %s" % (e, ex))
            continue
        if pfx < args.min_prefix:
            print("SKIP  %s: wider than /%d" % (e, args.min_prefix))
        elif is_private(ip, pfx) and not args.allow_private and not args.remove:
            print("SKIP  %s: private/reserved range" % e)
        elif (ip, pfx) not in wanted:
            wanted.append((ip, pfx))
    if not wanted:
        raise SystemExit("No usable IPs.")
    f5 = connect(args)
    verb = "remove" if args.remove else "add"

    if args.target == "datagroup":
        path = "/mgmt/tm/ltm/data-group/internal/~%s~%s" % (args.partition, args.name)
        dg = f5.get(path)
        if dg.get("type") != "ip":
            raise SystemExit("Data group %s is type '%s', not 'ip'." % (args.name, dg.get("type")))
        recs = dg.get("records", [])
        have = {}
        for r in recs:
            try:
                have[parse(r["name"])] = r
            except (ValueError, socket.error):
                have[r["name"]] = r
        if args.remove:
            change = [w for w in wanted if w in have]
            new = [r for k, r in have.items() if k not in change]
        else:
            change = [w for w in wanted if w not in have]
            new = recs + [{"name": "%s/%d" % w} for w in change]
        for w in change:
            print("  %s %s/%d" % ("-" if args.remove else "+", w[0], w[1]))
        print("%s: %d to %s; data group goes from %d to %d entries" % (
            "APPLY" if args.apply else "DRY RUN", len(change), verb, len(recs), len(new)))
        if change and args.apply:
            f5.call(path, "PATCH", {"records": new})
            print("Done. Run 'tmsh save sys config' and sync to the peer.")
        elif change:
            print("Nothing changed. Re-run with --apply.")
        return

    pols = [p for p in asm_policies(f5) if p.get("fullPath") == args.name
            or p.get("name") == args.name.split("/")[-1]]
    if len(pols) != 1:
        raise SystemExit("WAF policy %s %s." % (args.name, "not found" if not pols else
                                                 "is in several partitions; give the full path"))
    pid = pols[0]["id"]
    base = "/mgmt/tm/asm/policies/%s/whitelist-ips" % pid
    existing = dict(((x.get("ipAddress"), x.get("ipMask")), x) for x in f5.items(base))
    block = {"block": "always", "trust": "never", "default": "policy-default"}[args.waf_action]
    todo = []
    for ip, pfx in wanted:
        key = (ip, mask_str(pfx))
        if args.remove and key in existing:
            todo.append(("DELETE", key, existing[key]))
        elif not args.remove and key not in existing:
            todo.append(("POST", key, None))
        elif not args.remove:
            print("  =  %s/%s already listed (blockRequests=%s)" % (key[0], key[1],
                                                                   existing[key].get("blockRequests")))
    for op, key, _ in todo:
        print("  %s %s/%s%s" % ("-" if op == "DELETE" else "+", key[0], key[1],
                                "" if op == "DELETE" else " (%s)" % args.waf_action))
    print("%s: %d to %s in %s" % ("APPLY" if args.apply else "DRY RUN", len(todo), verb,
                                  pols[0]["fullPath"]))
    if not todo:
        return
    if not args.apply:
        print("Nothing changed. Re-run with --apply.")
        return
    for op, key, item in todo:
        try:
            if op == "POST":
                f5.call(base, "POST", {"ipAddress": key[0], "ipMask": key[1], "blockRequests": block,
                                       "description": "added by 18_ip_list_add.py"})
            else:
                f5.call("%s/%s" % (base, item["id"]), "DELETE")
            print("  OK      %s/%s" % key)
        except F5Error as e:
            print("  FAILED  %s/%s: %s" % (key[0], key[1], e))
    f5.apply_asm_policy(pid)
    print("Policy apply started. Sync to the peer when done.")


if __name__ == "__main__":
    run(main)
