#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""21 - Add a header-based content profile rule to many WAF URLs at once (CHANGES CONFIG).

Use case: mobile app sends an encrypted body with header 'enc-update: true'
but Content-Type: application/json, so the WAF raises VIOL_JSON_MALFORMED /
VIOL_JSON_SCHEMA on every request. This adds, as the FIRST rule on each
matching URL:

    header <name> = <value>  ->  <action>  (default: apply-content-signatures)

so those requests are not parsed as JSON (attack signatures still run on
the raw body). Requests without the header keep the normal JSON checks.

DRY RUN unless --apply. Applies the policy at the end.

  python 21_url_header_rule.py --policy API-GW-WAF-Policy --prefix /api/v1/app/
  python 21_url_header_rule.py --policy API-GW-WAF-Policy --prefix /api/v1/app/ --apply
  python 21_url_header_rule.py --policy API-GW-WAF-Policy --prefix /api/v1/app/ --remove --apply   (undo)
"""
from __future__ import print_function
import copy
from f5lib import base_parser, connect, asm_policies, run, F5Error

ACTIONS = ["apply-content-signatures", "apply-value-and-content-signatures", "do-nothing"]


def main():
    ap = base_parser(__doc__, change=True)
    ap.add_argument("--policy", required=True, help="WAF policy name or /Partition/name")
    ap.add_argument("--prefix", required=True, help="Only URLs starting with this, e.g. /api/v1/app/")
    ap.add_argument("--header", default="enc-update")
    ap.add_argument("--value", default="true")
    ap.add_argument("--action", default="apply-content-signatures", choices=ACTIONS)
    ap.add_argument("--remove", action="store_true", help="Remove the rule instead (undo)")
    args = ap.parse_args()
    f5 = connect(args)

    pols = [p for p in asm_policies(f5) if p.get("fullPath") == args.policy
            or p.get("name") == args.policy.split("/")[-1]]
    if len(pols) != 1:
        raise SystemExit("Policy %s %s." % (args.policy, "not found" if not pols else
                                             "is in several partitions; give /Partition/name"))
    pol = pols[0]
    base = "/mgmt/tm/asm/policies/%s/urls" % pol["id"]
    urls = [u for u in f5.items(base) if str(u.get("name", "")).startswith(args.prefix)]
    if not urls:
        raise SystemExit("No URLs starting with %s in %s." % (args.prefix, pol["fullPath"]))

    hn, hv = args.header.lower(), args.value
    plan = []
    for u in urls:
        cps = u.get("urlContentProfiles") or []
        mine = [c for c in cps if str(c.get("headerName", "")).lower() == hn and c.get("headerValue") == hv]
        if args.remove:
            if not mine:
                continue
            new = [copy.deepcopy(c) for c in cps if c not in mine]
            nums = sorted(int(c["headerOrder"]) for c in new if str(c.get("headerOrder")).isdigit())
            remap = dict((str(n), str(i + 1)) for i, n in enumerate(nums))
            for c in new:
                if str(c.get("headerOrder")) in remap:
                    c["headerOrder"] = remap[str(c["headerOrder"])]
        else:
            if mine:
                continue
            new = []
            for c in cps:
                c = copy.deepcopy(c)
                if str(c.get("headerOrder")).isdigit():
                    c["headerOrder"] = str(int(c["headerOrder"]) + 1)
                new.append(c)
            new.insert(0, {"headerName": args.header, "headerValue": hv, "headerOrder": "1",
                           "type": args.action, "decodeValueAsBase64": "disabled"})
        plan.append((u, new))

    verb = "remove rule from" if args.remove else "add rule to"
    print("Policy : %s (mode %s)" % (pol["fullPath"], pol.get("enforcementMode")))
    print("Rule   : header %s = %s -> %s" % (args.header, hv, args.action))
    print("URLs matching %s: %d, to change: %d\n" % (args.prefix, len(urls), len(plan)))
    for u, _ in plan:
        print("  %s %s" % ("-" if args.remove else "+", u.get("name")))
    if not plan:
        print("Nothing to do.")
        return
    if not args.apply:
        print("\nDRY RUN: nothing changed. Re-run with --apply to %s %d URL(s)." % (verb, len(plan)))
        return
    ok = 0
    for u, new in plan:
        try:
            f5.call("%s/%s" % (base, u["id"]), "PATCH", {"urlContentProfiles": new})
            ok += 1
        except F5Error as e:
            print("  FAILED %s: %s" % (u.get("name"), e))
    print("\nUpdated %d of %d URLs." % (ok, len(plan)))
    if ok:
        f5.apply_asm_policy(pol["id"])
        print("Policy apply started. Sync to the peer unit when done.")
    print("New URLs the policy learns later will not have the rule: re-run this script after learning.")


if __name__ == "__main__":
    run(main)
