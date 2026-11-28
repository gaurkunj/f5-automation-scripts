#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""13 - Pre-change snapshot (saves files only, changes no config).

Creates a UCS backup plus a dated folder with text copies of the config,
WAF policy list, pool status and sync state, so you can roll back or compare
after a change. Run on the F5 itself.

  python 13_pre_change_snapshot.py --name before_asu_update
  python 13_pre_change_snapshot.py --name x --passphrase    # encrypt the UCS
"""
from __future__ import print_function
import getpass
import json
import os
import re
from f5lib import base_parser, connect, asm_policies, mkdir, stamp, run

SNAPDIR = "/var/tmp/f5tools_snapshots"


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--name", default="snapshot", help="Short label, letters/numbers/_ only")
    ap.add_argument("--passphrase", action="store_true", help="Prompt for a UCS passphrase")
    ap.add_argument("--no-ucs", action="store_true")
    args = ap.parse_args()
    if not re.match(r"^[\w-]{1,40}$", args.name):
        raise SystemExit("--name may only contain letters, numbers, _ and -")
    f5 = connect(args)
    if not f5.is_local:
        raise SystemExit("Run this on the F5 itself (no --host), so the files land there.")
    label = "%s_%s" % (args.name, stamp())
    folder = os.path.join(SNAPDIR, label)
    mkdir(folder)

    def save(fname, text):
        with open(os.path.join(folder, fname), "w") as fh:
            fh.write(text if isinstance(text, str) else text.encode("utf-8"))
        print("  saved %s" % fname)

    print("Writing snapshot to %s" % folder)
    save("config_all_partitions.txt", f5.bash("tmsh -q -c 'cd /; list recursive one-line' 2>&1"))
    save("config_full.txt", f5.bash("tmsh -q -c 'cd /; list recursive' 2>&1"))
    save("sync_failover.txt", f5.bash("tmsh show cm sync-status; tmsh show sys failover 2>&1"))
    save("pool_members.txt", f5.bash("tmsh -q -c 'cd /; show ltm pool recursive members field-fmt' "
                                     "2>&1 | grep -E 'ltm pool|status.availability-state|addr|port'"))
    save("waf_policies.json", json.dumps(asm_policies(f5), indent=2, sort_keys=True))
    save("version_license.txt", f5.bash("tmsh show sys version; tmsh show sys license 2>&1"))
    if not args.no_ucs:
        ucs = "/var/local/ucs/%s.ucs" % label
        cmd = "tmsh save sys ucs %s" % ucs
        if args.passphrase:
            pw = getpass.getpass("UCS passphrase: ")
            if not re.match(r"^[\w@#%+=:,.!-]{8,}$", pw):
                raise SystemExit("Use 8+ characters from letters, numbers and @#%+=:,.!-")
            cmd += " passphrase %s" % pw
        print("Saving UCS (can take a few minutes)...")
        out = f5.bash(cmd + " 2>&1")
        print("  " + (out.strip().splitlines() or ["done"])[-1])
        print("  UCS: %s" % ucs)
    print("\nDone. Compare later with:  diff %s/config_all_partitions.txt <new file>" % folder)
    print("Copy off the box:  scp root@<f5>:%s/* ." % folder)


if __name__ == "__main__":
    run(main)
