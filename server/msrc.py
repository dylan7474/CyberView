"""Microsoft Security Update Guide (MSRC CVRF API, public, no key): which update fixes a CVE on each Windows version (v4.53).

    https://api.msrc.microsoft.com/cvrf/v3.0/updates/<CVE>      the month(s) Microsoft published it in
    https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/<2024-Aug>    that month's document: every CVE, product and update

Only CVE numbers (and month ids) are sent. A CVE's answer is kept in the database for a day (table msrc_cve); a month's
document (about 3 MB) is kept in memory for a day, so the CVEs of one Patch Tuesday cost one download.

For each CVE: the KB number, fixed build and restart for every product; mitigations and workarounds; and, when there is
no update (CVE-2013-3900: a registry opt-in), Microsoft's own description and FAQ with "customer action required".

match(os, docs) turns a machine's operating system as Qualys reports it ("Windows Server 2019 Standard", "Windows 10
Enterprise 64 bit Edition Version 22H2") into Microsoft's product names, and gives the update to install on it: for a
cumulative Windows update the newest month's KB covers the older ones.

    MSRC_BASE_URL   default https://api.msrc.microsoft.com/cvrf/v3.0 (the tests point it at nothing)

    python3 msrc.py test        fetch one CVE and print what would be saved
"""
import html
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

BASE = os.environ.get("MSRC_BASE_URL", "https://api.msrc.microsoft.com/cvrf/v3.0").rstrip("/")
KEEP_HOURS = 24
GAP = 0.3                       # seconds between requests to Microsoft
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

SCHEMA = """CREATE TABLE IF NOT EXISTS msrc_cve (
    k VARCHAR(40) NOT NULL PRIMARY KEY,
    at DATETIME NOT NULL,
    doc LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"""

_conn_ctx = None
_lock = threading.Lock()
_months = {}                    # month id -> (fetched at, document)


def init(conn_ctx):
    global _conn_ctx
    _conn_ctx = conn_ctx


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def text(v, n):
    """Plain text from Microsoft's HTML notes."""
    if isinstance(v, dict):
        v = v.get("Value") or ""
    s = re.sub(r"<\s*(br|/p|/li|/h\d)\s*/?>", "\n", str(v or ""), flags=re.I)
    s = re.sub(r"<li[^>]*>", "\n• ", s, flags=re.I)
    s = html.unescape(re.sub(r"<[^>]+>", "", s))
    s = re.sub(r"[ \t\r\f\v]+", " ", s)
    s = re.sub(r"\n\s*\n+", "\n", s).strip()
    return s[:n]


def month_key(m):
    """'2024-Aug' -> 202408 (to find the newest)."""
    mm = re.match(r"^(\d{4})-([A-Za-z]{3})", str(m or ""))
    return int(mm.group(1)) * 100 + MONTHS.get(mm.group(2).title(), 0) if mm else 0


def month_name(m):
    k = month_key(m)
    return datetime(k // 100, k % 100, 1).strftime("%B %Y") if k else str(m or "")


def normalise(cve, vulns):
    """One CVE from one or more month documents: [(month id, vulnerability, {product id: name})]."""
    out = {"cve": cve, "at": now_iso(), "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
           "title": "", "tag": "", "months": [], "fixes": [], "mitigations": [], "workarounds": [], "action": False,
           "impact": "", "severity": "", "exploited": "", "about": ""}
    seen = set()
    for month, v, names in vulns:
        out["months"].append(month)
        out["title"] = out["title"] or text(v.get("Title"), 200)
        for n in v.get("Notes") or []:
            t = n.get("Type")
            if t == 7 and not out["tag"]:
                out["tag"] = text(n.get("Value"), 120)
            elif t == 6 and str(n.get("Title") or "").lower().startswith("customer action") and str(n.get("Value") or "").strip().lower() == "yes":
                out["action"] = True
            elif t in (2, 4) and len(out["about"]) < 2400:          # description and FAQ: the how-to when there is no update
                out["about"] = (out["about"] + "\n" + text(n.get("Value"), 1600)).strip()[:2400]
        for th in v.get("Threats") or []:
            val = text((th.get("Description") or {}).get("Value"), 200)
            if th.get("Type") == 0 and not out["impact"]:
                out["impact"] = val
            elif th.get("Type") == 3 and not out["severity"]:
                out["severity"] = val
            elif th.get("Type") == 1 and not out["exploited"]:
                m = re.search(r"Exploited:\s*(\w+)", val)
                out["exploited"] = m.group(1) if m else ""
        for r in v.get("Remediations") or []:
            t, desc = r.get("Type"), text((r.get("Description") or {}).get("Value"), 900)
            if t == 2 and re.fullmatch(r"\d{6,8}", desc or ""):
                for pid in r.get("ProductID") or []:
                    key = (desc, pid)
                    if key in seen:
                        continue
                    seen.add(key)
                    out["fixes"].append({"p": names.get(pid, pid), "kb": "KB" + desc, "build": r.get("FixedBuild") or "",
                                         "restart": text(r.get("RestartRequired"), 20), "sub": r.get("SubType") or "",
                                         "sup": r.get("Supercedence") or "", "url": r.get("URL") or "", "m": month})
            elif t == 1 and desc and desc not in out["mitigations"]:
                out["mitigations"].append(desc)
            elif t == 0 and desc and desc not in out["workarounds"]:
                out["workarounds"].append(desc)
    out["fixes"] = out["fixes"][:400]
    out["mitigations"], out["workarounds"] = out["mitigations"][:4], out["workarounds"][:4]
    return out


def _get(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "CyberView (security data)"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def _month(mid):
    """A month's document, from memory when under a day old: (vulnerabilities by CVE, product names)."""
    got = _months.get(mid)
    if got and time.time() - got[0] < KEEP_HOURS * 3600:
        return got[1]
    d = _get(f"{BASE}/cvrf/{mid}")
    time.sleep(GAP)
    names = {p.get("ProductID"): p.get("Value") or "" for p in ((d.get("ProductTree") or {}).get("FullProductName") or [])}
    doc = ({str(v.get("CVE") or "").upper(): v for v in d.get("Vulnerability") or []}, names)
    if len(_months) >= 12:          # keep memory bounded: drop the oldest fetched
        _months.pop(min(_months, key=lambda k: _months[k][0]), None)
    _months[mid] = (time.time(), doc)
    return doc


def fetch(cve):
    """One CVE from Microsoft. {"none": True} when Microsoft has not published it (not a Microsoft CVE)."""
    try:
        ups = _get(f"{BASE}/updates/{cve}").get("value") or []
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"cve": cve, "at": now_iso(), "none": True}
        raise
    time.sleep(GAP)
    vulns = []
    for u in ups:
        mid = u.get("ID")
        if not mid:
            continue
        by, names = _month(mid)
        if cve in by:
            vulns.append((mid, by[cve], names))
    return normalise(cve, vulns) if vulns else {"cve": cve, "at": now_iso(), "none": True}


def get(cves, force=False):
    """{cve: doc} for up to 20 CVEs: from the database when under a day old, else from Microsoft (a failure keeps the old copy)."""
    want = sorted({str(c).strip().upper() for c in (cves or []) if CVE_RE.match(str(c).strip().upper())})[:20]
    out, now = {}, datetime.now(timezone.utc).replace(tzinfo=None)
    for cve in want:
        doc, at = None, None
        try:
            with _conn_ctx() as c, c.cursor() as cur:
                cur.execute("SELECT doc, at FROM msrc_cve WHERE k=%s", (cve,))
                r = cur.fetchone()
                if r:
                    doc, at = json.loads(r[0]), r[1]
        except Exception:
            doc = None
        if doc is not None and at is not None and not force and (now - at).total_seconds() < KEEP_HOURS * 3600:
            out[cve] = doc
            continue
        try:
            with _lock:
                new = fetch(cve)
            with _conn_ctx() as c, c.cursor() as cur:
                cur.execute("REPLACE INTO msrc_cve (k, at, doc) VALUES (%s, UTC_TIMESTAMP(), %s)", (cve, json.dumps(new, separators=(",", ":"))))
            out[cve] = new
        except Exception as e:
            out[cve] = {**doc, "stale": True} if doc is not None else {"cve": cve, "error": f"{type(e).__name__}: {str(e)[:120]}"}
    return out


# ------------------------------------------------------------------ a machine's OS -> Microsoft's product names

def os_parts(os_name):
    """What Microsoft's product names need from Qualys's OS text. None when it is not Windows."""
    s = str(os_name or "")
    if not re.search(r"windows", s, re.I):
        return None
    if "/" in s or re.search(r"windows (10|11)\b.*windows (10|11)\b", s, re.I):        # "Windows 10 / Windows 11": no guess
        return {"kind": "other"}
    core = bool(re.search(r"server core|\bcore\b", s, re.I))
    m = re.search(r"windows (?:server )?(20\d\d)(\s*r2)?\b", s, re.I)               # "Windows 2016" is a server too
    if m:
        return {"kind": "server", "year": m.group(1), "r2": bool(m.group(2)), "core": core}
    m = re.search(r"windows (10|11)\b", s, re.I)
    if m:
        v = re.search(r"\b(\d{2}H[12]|1[5-9]\d{2}|2004)\b", s, re.I)
        arch = "ARM64" if re.search(r"arm ?64", s, re.I) else "32-bit" if re.search(r"32[ -]?bit|\bx86\b", s, re.I) else "x64"
        return {"kind": "client", "n": m.group(1), "ver": v.group(1).upper() if v else "", "arch": arch}
    return {"kind": "other"}


def product_fits(parts, name):
    """Whether Microsoft's product name is this machine's Windows."""
    n = str(name or "")
    if not parts or parts["kind"] == "other":
        return False
    if parts["kind"] == "server":
        m = re.match(r"^Windows Server (\d{4})( R2)?\b(.*)$", n)
        if not m or m.group(1) != parts["year"] or bool(m.group(2)) != parts["r2"] or re.search(r"\d{2}H\d Edition", m.group(3)):
            return False
        return ("Server Core" in m.group(3)) == parts["core"]
    m = re.match(r"^Windows (10|11)( Version (\w+))? for (x64|32-bit|ARM64)(?:-based)? Systems$", n, re.I)     # "for 32-bit Systems" has no "-based"     # "version 21H2" too
    if not m or m.group(1) != parts["n"] or m.group(4).lower() != parts["arch"].lower():
        return False
    return not parts["ver"] or (m.group(3) or "").upper() == parts["ver"]


def match(os_name, docs):
    """The update(s) to install on a machine with this OS, for these CVEs: [{kb, build, restart, url, product, month, cves}],
    newest month first. A cumulative Windows update replaces the older ones, so per product only the newest month is kept;
    when the OS text has no version (Windows 10 with no 22H2), each version Microsoft lists comes back with its product."""
    parts = os_parts(os_name)
    if not parts or parts["kind"] == "other":
        return []
    best = {}                       # product -> {month key, fixes}
    for cve, d in (docs or {}).items():
        for f in (d or {}).get("fixes") or []:
            if not product_fits(parts, f["p"]):
                continue
            k = month_key(f["m"])
            b = best.setdefault(f["p"], {"k": 0, "by": {}})
            if k > b["k"]:
                b["k"], b["by"] = k, {}
            if k == b["k"]:
                e = b["by"].setdefault(f["kb"], {"kb": f["kb"], "build": f["build"], "restart": f["restart"], "url": f["url"], "product": f["p"], "month": month_name(f["m"]), "sub": f.get("sub") or "", "cves": []})
                if cve not in e["cves"]:
                    e["cves"].append(cve)
    hot = lambda e: "hotpatch" in e["sub"].lower()
    for b in best.values():         # a Hotpatch update is only for machines enrolled in hotpatching: the normal update wins
        if any(not hot(e) for e in b["by"].values()):
            b["by"] = {k: e for k, e in b["by"].items() if not hot(e)}
    out = [dict(e, _k=b["k"]) for b in best.values() for e in b["by"].values()]
    out.sort(key=lambda e: (-e["_k"], e["product"], e["kb"]))
    for e in out:
        e.pop("_k")
    return out


def plan(cves, oses):
    """For the fix page: Microsoft's answer for each CVE, and the update for each OS the machines have."""
    docs = get(cves)
    ok = {c: d for c, d in docs.items() if not d.get("error") and not d.get("none")}
    by_os = {}
    for o in sorted({str(x or "")[:200] for x in (oses or [])})[:200]:
        m = match(o, ok)
        if m:
            by_os[o] = m
    return {"docs": docs, "byOs": by_os, "errors": sorted(c for c, d in docs.items() if d.get("error"))}


if __name__ == "__main__" and sys.argv[1:] == ["test"]:
    d = fetch("CVE-2024-38063")
    print(d.get("title"), d.get("months"), len(d.get("fixes") or []), "fixes")
    for o in ["Windows Server 2019 Standard", "Windows 10 Enterprise 64 bit Edition Version 22H2", "Windows 11 Pro"]:
        print(o, "->", [(m["kb"], m["product"]) for m in match(o, {d["cve"]: d})][:4])
