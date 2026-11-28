#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""16 - Enable / disable a server in every pool it belongs to (CHANGES CONFIG).

For server patching: finds every pool that contains the member and sets it
to disabled (drain: existing connections finish), offline (forced down: new
and persistent traffic stops) or enabled.

DRY RUN unless you add --apply.

  python 16_pool_member_toggle.py 10.10.30.21 disable                # dry run
  python 16_pool_member_toggle.py 10.10.30.21 disable --apply
  python 16_pool_member_toggle.py 10.10.30.21 enable --port 8080 --apply
  python 16_pool_member_toggle.py 10.10.30.21 offline --apply --save
"""
from __future__ import print_function
import re
from f5lib import base_parser, connect, enc, pick, run, F5Error

STATES = {
    "disable": {"session": "user-disabled"},
    "offline": {"session": "user-disabled", "state": "user-down"},
    "enable": {"session": "user-enabled", "state": "user-up"},
}


def main():
    ap = base_parser(__doc__, change=True)
    ap.add_argument("address", help="Server IP (as in the pool member)")
    ap.add_argument("action", choices=sorted(STATES))
    ap.add_argument("--port", type=int, help="Only this port")
    ap.add_argument("--save", action="store_true", help="tmsh save sys config afterwards")
    args = ap.parse_args()
    if not re.match(r"^[0-9a-fA-F:.%]+$", args.address):
        raise SystemExit("Give the member address as an IP.")
    f5 = connect(args)
    hits = []
    for p in f5.items("/mgmt/tm/ltm/pool?expandSubcollections=true"):
        for m in pick(p, "membersReference.items") or []:
            addr = (m.get("address") or m.get("name", "").rsplit(":", 1)[0]).split("%")[0]
            port = m.get("name", "").rsplit(":", 1)[-1].split(".")[-1]
            if addr == args.address.split("%")[0] and (not args.port or port == str(args.port)):
                hits.append((p["fullPath"], m))
    if not hits:
        raise SystemExit("No pool member with address %s%s found." % (
            args.address, ":%d" % args.port if args.port else ""))
    print("%s %s in %d pool(s):" % ("Will set" if args.apply else "DRY RUN - would set",
                                    args.action.upper(), len(hits)))
    for pool, m in hits:
        print("  %-45s %-25s now: session=%s state=%s" % (pool, m.get("name"),
                                                          m.get("session"), m.get("state")))
    if args.action != "enable":
        print("\nCheck each pool still has other healthy members before taking this one out.")
    if not args.apply:
        print("\nNothing changed. Re-run with --apply.")
        return
    errors = 0
    for pool, m in hits:
        mpath = m.get("fullPath") or "/%s/%s" % (m.get("partition", "Common"), m.get("name"))
        try:
            f5.call("/mgmt/tm/ltm/pool/%s/members/%s" % (enc(pool), enc(mpath)), "PATCH",
                    STATES[args.action])
            print("  OK      %s %s" % (pool, m.get("name")))
        except F5Error as e:
            errors += 1
            print("  FAILED  %s %s: %s" % (pool, m.get("name"), e))
    if args.save and not errors:
        print(f5.bash("tmsh save sys config 2>&1").strip() or "Config saved.")
    elif not args.save:
        print("\nNot saved to disk yet. Run 'tmsh save sys config' (and sync) when done.")


if __name__ == "__main__":
    run(main)
