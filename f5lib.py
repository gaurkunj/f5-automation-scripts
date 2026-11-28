# -*- coding: utf-8 -*-
"""Shared helpers for the F5 toolkit. Python 2.7 and 3.x compatible.

Talks to the iControl REST API with curl. The password is passed to curl on
stdin (curl -K -), so it never shows in the process list.
Credentials: F5_USER / F5_PASS environment variables, otherwise prompted.
"""
from __future__ import print_function

import argparse
import csv
import datetime
import getpass
import json
import os
import subprocess
import sys

try:
    input_fn = raw_input  # noqa: F821  (Python 2)
except NameError:
    input_fn = input

OUTDIR = "/var/tmp/f5tools_out"
if sys.version_info[0] == 2:
    import codecs
    if getattr(sys.stdout, "encoding", None) in (None, "ANSI_X3.4-1968", "ascii"):
        sys.stdout = codecs.getwriter("utf-8")(sys.stdout)
try:
    STR = basestring  # noqa: F821  (Python 2)
except NameError:
    STR = str
PY2 = sys.version_info[0] == 2


class F5Error(Exception):
    pass


def base_parser(desc, change=False):
    ap = argparse.ArgumentParser(description=desc)
    ap.add_argument("--host", default="localhost",
                    help="F5 to query (default: this box)")
    ap.add_argument("--out", default=OUTDIR, help="Folder for CSV/report files")
    ap.add_argument("--scheme", default="https", help=argparse.SUPPRESS)
    if change:
        ap.add_argument("--apply", action="store_true",
                        help="Make the change. Without this it is a dry run.")
    return ap


def _cfg_quote(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


class F5(object):
    def __init__(self, host="localhost", scheme="https", user=None, pw=None):
        self.host = host
        self.scheme = scheme
        self.user = user or os.environ.get("F5_USER") or input_fn("User: ")
        self.pw = pw or os.environ.get("F5_PASS") or getpass.getpass("Password: ")

    @property
    def is_local(self):
        return self.host in ("localhost", "127.0.0.1") and self.scheme == "https"

    def call(self, path, method="GET", body=None, timeout=180):
        if path.startswith("http"):
            path = "/" + path.split("/", 3)[3]
        url = "%s://%s%s" % (self.scheme, self.host, path)
        cfg = 'user = "%s:%s"\n' % (_cfg_quote(self.user), _cfg_quote(self.pw))
        cmd = ["curl", "-sk", "-K", "-", "--max-time", str(timeout), "-X", method,
               "-H", "Content-Type: application/json", "-w", "\n%{http_code}", url]
        if body is not None:
            cmd += ["-d", json.dumps(body)]
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        out, err = p.communicate(cfg.encode("utf-8"))
        if p.returncode != 0:
            raise F5Error("curl error %s on %s %s %s" % (p.returncode, method, path,
                                                       err.decode("utf-8", "replace").strip()))
        text = out.decode("utf-8", "replace")
        body_txt, _, code = text.rpartition("\n")
        code = int(code) if code.strip().isdigit() else 0
        try:
            data = json.loads(body_txt) if body_txt.strip() else {}
        except ValueError:
            data = {"message": body_txt[:300]}
        if code == 401:
            raise F5Error("HTTP 401: wrong user or password")
        if code >= 400 or code == 0:
            msg = data.get("message") if isinstance(data, dict) else str(data)[:300]
            raise F5Error("HTTP %s %s %s: %s" % (code, method, path, msg))
        return data

    def get(self, path):
        return self.call(path)

    def items(self, path, max_items=100000):
        """GET a collection, following nextLink paging (ASM uses it)."""
        out, nxt, pages = [], path, 0
        while nxt and pages < 200 and len(out) < max_items:
            data = self.call(nxt)
            out += data.get("items", [])
            nxt = data.get("nextLink")
            pages += 1
        return out[:max_items]

    def bash(self, cmd):
        """Run a shell command on the F5 and return its output."""
        if self.is_local:
            try:
                out = subprocess.check_output(["bash", "-c", cmd], stderr=subprocess.STDOUT)
            except subprocess.CalledProcessError as e:
                out = e.output
            return out.decode("utf-8", "replace")
        safe = cmd.replace("'", "'\\''")
        res = self.call("/mgmt/tm/util/bash", "POST",
                        {"command": "run", "utilCmdArgs": "-c '%s'" % safe})
        return res.get("commandResult", "")

    def apply_asm_policy(self, policy_id):
        return self.call("/mgmt/tm/asm/tasks/apply-policy", "POST",
                         {"policyReference": {"link": "https://localhost/mgmt/tm/asm/policies/"
                                              + policy_id}})


def connect(args):
    try:
        return F5(args.host, args.scheme)
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled.")


def enc(full_path):
    """'/Common/pool_a' -> '~Common~pool_a' for REST URLs."""
    return full_path.replace("/", "~")


def stats_entries(resp):
    """Return the list of nestedStats.entries dicts from a stats response."""
    out = []
    for v in (resp or {}).get("entries", {}).values():
        ne = v.get("nestedStats", {}).get("entries", {})
        if ne:
            out.append(ne)
    return out


def sv(entries, key, default=""):
    """Value of a stats field (description or value)."""
    e = entries.get(key)
    if not isinstance(e, dict):
        return default
    if "description" in e:
        return e["description"]
    return e.get("value", default)


def pick(d, *paths):
    """First non-empty value among dotted key paths, e.g. pick(x, 'a.b', 'c')."""
    for p in paths:
        cur = d
        for k in p.split("."):
            if isinstance(cur, dict) and k in cur:
                cur = cur[k]
            else:
                cur = None
                break
        if cur not in (None, "", [], {}):
            return cur
    return None


def names_in(obj):
    """Collect 'name'-like strings from nested lists/dicts (for violation lists)."""
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("name", "violationName", "attackTypeName") and isinstance(v, STR):
                found.append(v)
            else:
                found += names_in(v)
    elif isinstance(obj, list):
        for v in obj:
            found += names_in(v)
    elif isinstance(obj, STR):
        found.append(obj)
    return found


def mkdir(path):
    if not os.path.isdir(path):
        os.makedirs(path)


def stamp():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def _u(v):
    if v is None:
        return ""
    if isinstance(v, (list, tuple, set)):
        return " ".join(_u(x) for x in v)
    if PY2 and isinstance(v, unicode):  # noqa: F821
        return v
    return v if isinstance(v, str) else str(v)


def write_csv(outdir, name, rows, cols):
    mkdir(outdir)
    path = os.path.join(outdir, "%s_%s.csv" % (name, stamp()))
    if PY2:
        fh = open(path, "wb")
    else:
        fh = open(path, "w", newline="")
    with fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in rows:
            vals = [_u(r.get(c)) for c in cols]
            if PY2:
                vals = [v.encode("utf-8") if isinstance(v, unicode) else v for v in vals]  # noqa: F821
            w.writerow(vals)
    return path


def table(rows, cols, widths=None, limit=None):
    widths = widths or {}
    shown = rows if limit is None else rows[:limit]
    w = {}
    for c in cols:
        w[c] = min(widths.get(c, 40), max([len(c)] + [len(_u(r.get(c))) for r in shown] or [len(c)]))
    print("  ".join(c.upper().ljust(w[c]) for c in cols).rstrip())
    for r in shown:
        cells = []
        for c in cols:
            v = _u(r.get(c))
            if len(v) > w[c]:
                v = v[:w[c] - 1] + "~"
            cells.append(v.ljust(w[c]))
        print("  ".join(cells).rstrip())
    if limit is not None and len(rows) > limit:
        print("... %d more rows in the CSV" % (len(rows) - limit))


def asm_policies(f5, select="name,fullPath,id,enforcementMode,virtualServers,manualVirtualServers,active"):
    """All WAF policies. If this version rejects a field in $select, fetch full objects."""
    try:
        return f5.items("/mgmt/tm/asm/policies?$select=" + select)
    except F5Error as e:
        if "HTTP 400" not in str(e):
            raise
        return f5.items("/mgmt/tm/asm/policies")


def asm_vs_map(f5, pols=None):
    """{virtual server full path: [WAF policy full paths]}."""
    m = {}
    for p in pols if pols is not None else asm_policies(f5):
        for vs in (p.get("virtualServers") or []) + (p.get("manualVirtualServers") or []):
            name = vs if isinstance(vs, STR) else pick(vs, "name", "fullPath")
            if name:
                m.setdefault(name, [])
                if p.get("fullPath") not in m[name]:
                    m[name].append(p.get("fullPath") or p.get("name"))
    return m


def vs_profiles(vs):
    return pick(vs, "profilesReference.items") or []


def names_set(f5, path):
    try:
        return set(i.get("fullPath") for i in f5.items(path))
    except F5Error:
        return set()


def run(main):
    try:
        main()
    except F5Error as e:
        sys.exit("ERROR: %s" % e)
    except KeyboardInterrupt:
        sys.exit("\nCancelled.")
