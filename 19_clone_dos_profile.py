#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""19 - Clone a DoS profile once per hostname (CHANGES CONFIG).

Copies every setting of the source DoS profile (TPS-based, behavioral and
stress-based detection, record traffic, whitelist, CAPTCHA, ...) into new
profiles named <hostname>_dos_profile, in the same partition as the source.

Uses tmsh's own config text (list -> rename -> load merge), so nothing is
lost in translation. No password needed; run on the F5 as root/admin.
The new profiles are NOT attached to any virtual server.

DRY RUN unless --apply. The dry run also runs 'load ... verify', which
checks the result without loading it.

  python 19_clone_dos_profile.py --source auth_api_dos_profile --names-file hosts.txt
  python 19_clone_dos_profile.py --source auth_api_dos_profile --names-file hosts.txt --apply
  python 19_clone_dos_profile.py --source auth_api_dos_profile --names api.example.com --apply
"""
from __future__ import print_function
import argparse
import datetime
import os
import re
import subprocess
import sys

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,180}$")
OUTDIR = "/var/tmp/f5tools_out"


def tmsh(cmd):
    try:
        out = subprocess.check_output(["tmsh", "-q", "-c", cmd], stderr=subprocess.STDOUT)
        return 0, out.decode("utf-8", "replace")
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output.decode("utf-8", "replace")
    except OSError:
        sys.exit("tmsh not found. Run this on the F5 itself.")


def all_dos_profiles():
    rc, out = tmsh("cd /; list security dos profile recursive one-line")
    if rc:
        sys.exit("Could not list DoS profiles:\n" + out)
    names = []
    for line in out.splitlines():
        m = re.match(r"^security dos profile (\S+) \{", line)
        if m:
            n = m.group(1)
            names.append(n if n.startswith("/") else "/" + n)
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True, help="DoS profile to copy (name or /Partition/name)")
    ap.add_argument("--names", nargs="*", default=[], help="Hostnames / new profile base names")
    ap.add_argument("--names-file", help="File with one hostname per line")
    ap.add_argument("--suffix", default="_dos_profile")
    ap.add_argument("--partition", help="Put the new profiles here instead of the source's partition")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    bases = list(args.names)
    if args.names_file:
        with open(args.names_file) as fh:
            bases += [l.split("#")[0].strip() for l in fh if l.split("#")[0].strip()]
    bases = [b.strip().strip(",") for b in bases if b.strip()]
    bad = [b for b in bases if not NAME_RE.match(b + args.suffix)]
    if bad:
        sys.exit("Invalid name(s): %s (letters, numbers, . _ - only)" % ", ".join(bad))
    if not bases:
        sys.exit("Give --names or --names-file.")

    existing = all_dos_profiles()
    src = [p for p in existing if p == args.source or p.split("/")[-1] == args.source.split("/")[-1]]
    if len(src) != 1:
        sys.exit("Source profile %s %s. Existing: %s" % (
            args.source, "not found" if not src else "is in several partitions; give /Partition/name",
            ", ".join(existing)))
    src = src[0]
    src_part, src_name = src.split("/")[1], src.split("/")[-1]
    part = args.partition or src_part

    rc, text = tmsh("list security dos profile %s" % src)
    if rc or "security dos profile" not in text:
        sys.exit("Could not read %s:\n%s" % (src, text))
    lines = text.rstrip().splitlines()
    start = [i for i, l in enumerate(lines) if l.startswith("security dos profile ")]
    lines = lines[start[0]:]

    blocks, plan = [], []
    for b in bases:
        new = b + args.suffix
        full = "/%s/%s" % (part, new)
        if full in existing:
            plan.append((full, "SKIP - already exists"))
            continue
        out = []
        for i, l in enumerate(lines):
            if i == 0:
                out.append("security dos profile %s {" % full)
                continue
            if re.match(r"^\s+app-service\s", l):
                continue   # the copy must not belong to the source's iApp
            m = re.match(r"^(\s+)(\S+) \{\s*$", l)
            if m and m.group(2) in (src_name, src, src.lstrip("/")):
                out.append("%s%s {" % (m.group(1), new))
            else:
                out.append(l)
        blocks.append("\n".join(out))
        plan.append((full, "create"))

    print("Source: %s\n" % src)
    for full, what in plan:
        print("  %-70s %s" % (full, what))
    todo = [p for p in plan if p[1] == "create"]
    if not todo:
        print("\nNothing to create.")
        return

    if not os.path.isdir(OUTDIR):
        os.makedirs(OUTDIR)
    path = os.path.join(OUTDIR, "dos_clone_%s.txt" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    with open(path, "w") as fh:
        fh.write("\n".join(blocks) + "\n")
    print("\nMerge file: %s" % path)

    rc, out = tmsh("load sys config merge file %s verify" % path)
    print("\nVerify:\n  " + (out.strip() or "(no output)").replace("\n", "\n  "))
    if rc or re.search(r"\b(error|invalid|failed)\b", out, re.I):
        sys.exit("\nVerify FAILED - nothing was changed. Send this output for a fix.")
    if not args.apply:
        print("\nDRY RUN: verify passed, nothing changed. Re-run with --apply to create %d profile(s)."
              % len(todo))
        return

    rc, out = tmsh("load sys config merge file %s" % path)
    print("\nLoad:\n  " + (out.strip() or "(no output)").replace("\n", "\n  "))
    if rc or re.search(r"\b(error|invalid|failed)\b", out, re.I):
        sys.exit("\nLoad FAILED. Check the output above; take no further action until reviewed.")
    rc, out = tmsh("save sys config")
    print("\nSaved." if not rc else "\nSave failed:\n" + out)
    now = all_dos_profiles()
    for full, _ in todo:
        print("  %s %s" % ("OK     " if full in now else "MISSING", full))
    print("\nThe new profiles are not attached to any virtual server yet. "
          "Sync to the peer unit if auto-sync is off.")


if __name__ == "__main__":
    main()
