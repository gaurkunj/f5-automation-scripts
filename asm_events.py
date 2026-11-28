# -*- coding: utf-8 -*-
"""Reads the ASM request log (Security > Event Logs > Application > Requests)
over REST and normalises the fields. Used by scripts 02, 03 and 04.

The F5 REST service gives up after about 60 seconds ("AsyncContext timeout")
on big requests, so records are read in small pages with only the fields we
need. If a page still times out, the page size is halved automatically.
Run any of the scripts with --raw to see one record as the F5 returns it."""
from __future__ import print_function
import json
import sys
from f5lib import pick, names_in, F5Error

SELECT = ("supportId,clientIp,url,requestStatus,requestDatetime,violations,"
          "enforcementState,requestPolicyReference,virtualServerName,host,"
          "method,responseCode,geolocationCountryCode")
DEFAULT_PAGE = 100
MIN_PAGE = 10

FIELDS = {
    "policy": ("policyName", "policy.name", "policy.fullPath", "requestPolicyReference.name",
               "policyReference.name"),
    "ip": ("clientIp", "ipClient", "sourceIp", "ipAddress"),
    "url": ("url", "uri", "requestUrl"),
    "status": ("requestStatus", "enforcementAction", "status"),
    "time": ("requestDatetime", "dateTime", "time", "timeStamp"),
    "support_id": ("supportId", "id"),
    "rating": ("enforcementState.rating", "violationRating", "rating"),
    "vs": ("virtualServerName", "virtualServer", "vsName"),
}

_NAMES = {}


def _ref_id(ref):
    """'https://localhost/mgmt/tm/asm/violations/AbC123?ver=17.1' -> 'AbC123'."""
    link = (ref or {}).get("link", "") if isinstance(ref, dict) else ""
    return link.split("?")[0].rstrip("/").split("/")[-1] if link else ""


def _name_map(f5, kind, path):
    """id -> name lookup for violations, attack types and policies (read once)."""
    if kind not in _NAMES:
        try:
            _NAMES[kind] = dict((i.get("id"), i.get("fullPath") or i.get("name"))
                                for i in f5.items(path))
        except F5Error:
            _NAMES[kind] = {}
    return _NAMES[kind]


def _enrich(f5, items):
    """Fill in names when the F5 returns only reference links."""
    vmap = amap = pmap = None
    for it in items:
        for v in it.get("violations") or []:
            ref = v.get("violationReference") or {}
            if not ref.get("name") and ref.get("link"):
                vmap = vmap if vmap is not None else _name_map(
                    f5, "viol", "/mgmt/tm/asm/violations?$select=id,name")
                ref["name"] = vmap.get(_ref_id(ref), _ref_id(ref))
        es = it.get("enforcementState") or {}
        for a in es.get("attackTypeReferences") or []:
            if not a.get("name") and a.get("link"):
                amap = amap if amap is not None else _name_map(
                    f5, "att", "/mgmt/tm/asm/attack-types?$select=id,name")
                a["name"] = amap.get(_ref_id(a), _ref_id(a))
        pref = it.get("requestPolicyReference") or {}
        if isinstance(pref, dict) and not pref.get("name") and pref.get("link"):
            pmap = pmap if pmap is not None else _name_map(
                f5, "pol", "/mgmt/tm/asm/policies?$select=id,name,fullPath")
            pref["name"] = pmap.get(_ref_id(pref), _ref_id(pref))
    return items


def norm(item):
    r = {}
    for k, paths in FIELDS.items():
        v = pick(item, *paths)
        r[k] = v if not isinstance(v, (dict, list)) else (names_in(v)[:1] or [""])[0]
    viol = []
    for v in pick(item, "violations", "violationDetails") or []:
        n = pick(v, "violationReference.name", "name", "violationName") if isinstance(v, dict) else v
        if n:
            viol.append(n)
    r["violations"] = sorted(set(viol))
    att = [a.get("name") for a in (pick(item, "enforcementState.attackTypeReferences") or [])
           if isinstance(a, dict) and a.get("name")]
    att += names_in(pick(item, "attackTypes", "attackTypeNames") or [])
    r["attack_types"] = sorted(set(att))
    r["status"] = str(r["status"] or "").lower()
    return r


def _get_page(f5, top, skip, flt, use_select):
    path = "/mgmt/tm/asm/events/requests?$top=%d&$skip=%d" % (top, skip)
    if use_select:
        path += "&$select=" + SELECT
    if flt:
        path += "&$filter=" + flt.replace(" ", "%20").replace("'", "%27")
    return f5.call(path, timeout=150)


def fetch(f5, max_items=1000, flt=None, page=DEFAULT_PAGE):
    """Read up to max_items records in small pages, shrinking pages on timeouts."""
    out, skip, page, use_select = [], 0, max(MIN_PAGE, min(page, max_items)), True
    while len(out) < max_items:
        want = min(page, max_items - len(out))
        try:
            data = _get_page(f5, want, skip, flt, use_select)
        except F5Error as e:
            msg = str(e)
            if use_select and "HTTP 400" in msg:
                use_select = False          # this version rejects a field: fetch full records
                continue
            if ("HTTP 500" in msg or "timeout" in msg.lower() or "curl error 28" in msg) and page > MIN_PAGE:
                page = max(MIN_PAGE, page // 2)
                sys.stderr.write("F5 timed out; retrying with %d records per request...\n" % page)
                continue
            if out:
                sys.stderr.write("Stopped early after %d records: %s\n" % (len(out), msg[:150]))
                break
            raise F5Error(msg + "\nThe F5 REST service is overloaded or its log is very large. Try "
                          "--max 200, run it in a quieter period, or ask F5 support about raising "
                          "the restjavad / icrd timeouts.")
        items = data.get("items", [])
        out += items
        skip += len(items)
        if len(items) < want:
            break
        sys.stderr.write("  read %d records...\r" % len(out))
    sys.stderr.write("\n")
    return _enrich(f5, out[:max_items])


def show_raw(items):
    if items:
        print(json.dumps(items[0], indent=2, sort_keys=True)[:4000])
    else:
        print("No request log entries returned.")
