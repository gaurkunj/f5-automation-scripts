#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Run any toolkit script and post its output to a Google Chat webhook.

  export GCHAT_WEBHOOK='https://chat.googleapis.com/v1/spaces/...'
  export F5_USER=<user> F5_PASS='...'        # scripts cannot prompt when run this way

  python gchat_send.py --title "ltm-01 daily health" -- python 15_daily_health.py
  python gchat_send.py --title "Certs" --issues-only -- python 08_cert_expiry.py --days 30
  python gchat_send.py --test

--issues-only: send only when the script exits non-zero (15_daily_health.py
exits 2 on any warning), so a quiet day sends nothing.

The webhook URL is passed to curl on stdin, so it never shows in the process
list. The F5 needs outbound HTTPS to chat.googleapis.com; if it has none, run
the scripts from a box that does, using --host <f5-ip>.
"""
from __future__ import print_function
import argparse
import json
import os
import socket
import subprocess
import sys
import time

CHUNK = 3500   # Google Chat caps a text message at about 4096 characters


def post(webhook, text):
    cfg = 'url = "%s"\n' % webhook.replace("\\", "\\\\").replace('"', '\\"')
    cmd = ["curl", "-sS", "-K", "-", "--max-time", "30", "-X", "POST",
           "-H", "Content-Type: application/json; charset=UTF-8",
           "-d", json.dumps({"text": text}), "-w", "\n%{http_code}"]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate(cfg.encode("utf-8"))
    code = out.decode("utf-8", "replace").rsplit("\n", 1)[-1].strip()
    if p.returncode != 0 or code != "200":
        raise SystemExit("Google Chat post failed (curl %s, HTTP %s): %s %s" % (
            p.returncode, code, err.decode("utf-8", "replace").strip()[:200],
            out.decode("utf-8", "replace")[:200]))


def chunks(text, size):
    lines, cur = text.splitlines(), ""
    for ln in lines:
        ln = ln[:size]
        if len(cur) + len(ln) + 1 > size:
            yield cur
            cur = ""
        cur += ln + "\n"
    if cur.strip():
        yield cur


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--title", default="F5 report")
    ap.add_argument("--issues-only", action="store_true", help="Post only if the script exits non-zero")
    ap.add_argument("--max-parts", type=int, default=5, help="Split long output into at most N messages")
    ap.add_argument("--test", action="store_true", help="Send one test message")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="-- python <script> [args]")
    args = ap.parse_args()
    webhook = os.environ.get("GCHAT_WEBHOOK", "")
    if not webhook.startswith("https://chat.googleapis.com/"):
        raise SystemExit("Set GCHAT_WEBHOOK to your Google Chat webhook URL.")
    host = socket.gethostname()
    if args.test:
        post(webhook, u"\u2705 Test from %s: toolkit can post to this space." % host)
        print("Test message sent.")
        return
    cmd = [c for c in args.command if c != "--"]
    if not cmd:
        raise SystemExit("Give the script to run after --, e.g. -- python 15_daily_health.py")
    if not ((os.environ.get("F5_USER") and os.environ.get("F5_PASS")) or
            (os.environ.get("FMC_USER") and os.environ.get("FMC_PASS"))):
        raise SystemExit("Set F5_USER/F5_PASS (F5) or FMC_USER/FMC_PASS (FMC) first; "
                         "scripts cannot prompt when run through this.")
    devnull = open(os.devnull, "rb")
    p = subprocess.Popen(cmd, stdin=devnull, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.communicate()[0].decode("utf-8", "replace")
    rc = p.returncode
    print(out)
    if args.issues_only and rc == 0:
        print("Exit code 0, nothing posted (--issues-only).")
        return
    icon = u"\u2705" if rc == 0 else (u"\u26A0\uFE0F" if rc == 2 else u"\u274C")
    head = u"%s *%s* on %s (%s)" % (icon, args.title, host, time.strftime("%Y-%m-%d %H:%M"))
    keep = [l for l in out.splitlines() if not l.startswith("CSV")]
    parts = list(chunks("\n".join(keep), CHUNK))
    if len(parts) > args.max_parts:
        parts = parts[:args.max_parts]
        parts[-1] += "... output cut, see the CSV on the F5"
    if not parts:
        parts = ["(no output)"]
    for i, part in enumerate(parts):
        label = head if i == 0 else u"%s (part %d)" % (args.title, i + 1)
        post(webhook, u"%s\n```\n%s```" % (label, part))
    print("Posted %d message(s) to Google Chat." % len(parts))
    sys.exit(rc)


if __name__ == "__main__":
    main()
