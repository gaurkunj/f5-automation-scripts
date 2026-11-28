#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""20 - Generate a qkview (F5 support / iHealth diagnostic file).

Runs on the F5 itself (bash, as root/admin). No password needed.
  - checks free space in /var/tmp first
  - runs qkview at low CPU/disk priority (nice/ionice)
  - names the file <hostname>_<date>.qkview
  - prints size, MD5 checksum and the scp command to copy it off

  python 20_qkview.py
  python 20_qkview.py --case C1234567              # put the F5 case number in the name
  python 20_qkview.py --full-logs                  # do not truncate large log files (bigger file)
  python 20_qkview.py --keep 3                     # also delete older toolkit qkviews, keep newest 3

qkview takes a few minutes and uses CPU; run it in a quiet period.
The file contains your configuration: treat it as sensitive and upload it
only to F5 (iHealth or a support case).
"""
from __future__ import print_function
import argparse
import datetime
import glob
import hashlib
import os
import re
import socket
import subprocess
import sys
import time

OUTDIR = "/var/tmp"
MIN_FREE_MB = 2048


def free_mb(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize // (1024 * 1024)


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def which(cmd):
    for d in os.environ.get("PATH", "/usr/bin:/bin").split(":") + ["/usr/bin", "/bin", "/usr/local/bin"]:
        p = os.path.join(d, cmd)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--case", help="F5 support case number to include in the file name")
    ap.add_argument("--full-logs", action="store_true", help="Do not truncate large log files (qkview -s0)")
    ap.add_argument("--outdir", default=OUTDIR)
    ap.add_argument("--keep", type=int, help="Delete older toolkit qkviews, keeping this many newest")
    ap.add_argument("--timeout", type=int, default=3600, help="Give up after this many seconds")
    args = ap.parse_args()

    qk = which("qkview")
    if not qk:
        sys.exit("qkview not found. Run this on the F5 itself.")
    if args.case and not re.match(r"^[A-Za-z0-9_-]{1,40}$", args.case):
        sys.exit("--case may contain only letters, numbers, _ and -")
    if not os.path.isdir(args.outdir):
        sys.exit("Folder %s does not exist." % args.outdir)

    free = free_mb(args.outdir)
    print("Free space in %s: %d MB" % (args.outdir, free))
    if free < MIN_FREE_MB:
        sys.exit("Less than %d MB free. Remove old qkviews/captures/UCS files first "
                 "(ls -lhS %s | head)." % (MIN_FREE_MB, args.outdir))

    host = socket.gethostname().split(".")[0]
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
    name = "%s_%s%s.qkview" % (host, stamp, "_" + args.case if args.case else "")
    path = os.path.join(args.outdir, name)

    cmd = ["nice", "-n", "19"]
    if which("ionice"):
        cmd += ["ionice", "-c3"]
    cmd += [qk, "-f", path]
    if args.full_logs:
        cmd += ["-s0"]
    print("Running: %s" % " ".join(cmd))
    print("This usually takes 2-10 minutes...")

    start = time.time()
    log_path = path + ".log"
    with open(log_path, "w") as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        while p.poll() is None:
            if time.time() - start > args.timeout:
                p.kill()
                sys.exit("\nqkview did not finish within %d s and was stopped. See %s" % (args.timeout, log_path))
            sys.stdout.write(".")
            sys.stdout.flush()
            time.sleep(10)
    print("")
    took = int(time.time() - start)

    if p.returncode != 0 or not os.path.isfile(path) or os.path.getsize(path) == 0:
        print("qkview failed (exit code %s). Last lines of its output:" % p.returncode)
        with open(log_path) as fh:
            print("".join(fh.readlines()[-15:]))
        sys.exit(1)
    os.remove(log_path)

    size_mb = os.path.getsize(path) / 1024.0 / 1024.0
    print("Done in %d min %d s" % (took // 60, took % 60))
    print("File : %s" % path)
    print("Size : %.1f MB" % size_mb)
    print("MD5  : %s" % md5(path))

    if args.keep:
        mine = sorted(glob.glob(os.path.join(args.outdir, "%s_*.qkview" % host)), key=os.path.getmtime, reverse=True)
        for old in mine[args.keep:]:
            os.remove(old)
            print("Deleted old qkview: %s" % old)

    print("\nCopy it to your PC (run on the PC):")
    print("  scp <user>@<f5-mgmt-ip>:%s ." % path)
    print("Then upload it to https://ihealth.f5.com or attach it to your F5 support case.")
    print("Delete it from the F5 afterwards:  rm %s" % path)


if __name__ == "__main__":
    main()
