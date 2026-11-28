#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""17 - Change WAF policies between transparent and blocking (CHANGES CONFIG).

Sets enforcement mode on the policies you name, then applies each policy.
DRY RUN unless you add --apply. Run 02_blocking_readiness.py first.

  python 17_waf_mode_change.py --mode blocking --policies Shop-WAF-Policy
  python 17_waf_mode_change.py --mode blocking --file policies.txt --apply
  python 17_waf_mode_change.py --mode transparent --policies /PGvNext-Prod/C2B-WAF-Policy --apply

Names can be with or without the partition. Rollback = same command with
--mode transparent.
"""
from __future__ import print_function
from f5lib import base_parser, connect, asm_policies, run, F5Error


def main():
    ap = base_parser(__doc__, change=True)
    ap.add_argument("--mode", required=True, choices=["blocking", "transparent"])
    ap.add_argument("--policies", nargs="*", default=[])
    ap.add_argument("--file", help="Text file with one policy name per line")
    args = ap.parse_args()
    names = list(args.policies)
    if args.file:
        with open(args.file) as fh:
            names += [ln.split("#")[0].strip() for ln in fh if ln.split("#")[0].strip()]
    if not names:
        raise SystemExit("Give --policies or --file.")
    f5 = connect(args)
    pols = asm_policies(f5)
    targets, missing = [], []
    for n in names:
        match = [p for p in pols if p.get("fullPath") == n or p.get("name") == n.split("/")[-1]]
        if len(match) == 1:
            targets.append(match[0])
        elif len(match) > 1:
            missing.append("%s (in several partitions, give the full path)" % n)
        else:
            missing.append("%s (not found)" % n)
    for m in missing:
        print("SKIP  " + m)
    todo = [p for p in targets if p.get("enforcementMode") != args.mode]
    for p in targets:
        if p not in todo:
            print("OK    %s is already %s" % (p["fullPath"], args.mode))
    if not todo:
        return
    print("\n%s %d polic%s to %s:" % ("Changing" if args.apply else "DRY RUN - would change",
                                      len(todo), "y" if len(todo) == 1 else "ies", args.mode.upper()))
    for p in todo:
        print("  %s (now %s)" % (p["fullPath"], p.get("enforcementMode")))
    if args.mode == "blocking":
        print("\nIn blocking mode, requests with blocking-enabled violations get the "
              "rejection page. Test the apps right after.")
    if not args.apply:
        print("\nNothing changed. Re-run with --apply.")
        return
    for p in todo:
        try:
            f5.call("/mgmt/tm/asm/policies/%s" % p["id"], "PATCH", {"enforcementMode": args.mode})
            f5.apply_asm_policy(p["id"])
            print("  OK      %s -> %s (apply started)" % (p["fullPath"], args.mode))
        except F5Error as e:
            print("  FAILED  %s: %s" % (p["fullPath"], e))
    print("\nCheck in the GUI that no policy shows 'Apply Policy' pending, then sync to the peer.")


if __name__ == "__main__":
    run(main)
