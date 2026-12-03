"""Red Hat Insights (read-only, v4.61): what Red Hat knows about each of our RHEL machines.

    Inventory API      /api/inventory/v1/hosts                          each registered host: names, IPs, last check-in
    Patch API          /api/patch/v3/export/systems[/{id}/advisories]   the advisories (RHSA/RHBA/RHEA) each system needs
    Vulnerability API  /api/vulnerability/v1/systems[/{id}/cves]        the CVEs Red Hat says affect each system

A sync once a day (INSIGHTS_SYNC_HOUR, UTC) and on "Sync now": about two calls per system, four at a time. Stored per
system in the table `insights`; the pages ask the server, never Red Hat. The token never leaves the server.

    INSIGHTS_OFFLINE_TOKEN   offline token from console.redhat.com > API tokens (expires after 30 days unused:
                             the daily sync keeps it in use)
    INSIGHTS_CLIENT_ID       or a Red Hat service account (client id + secret) instead
    INSIGHTS_CLIENT_SECRET
    INSIGHTS_SYNC_HOUR       UTC hour for the daily sync (default 5); -1 = only "Sync now"

    python3 insights.py test     sign in and count the systems (prints no token)
"""
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

BASE = os.environ.get("INSIGHTS_BASE_URL", "https://console.redhat.com").strip().rstrip("/")
SSO = os.environ.get("INSIGHTS_SSO_URL", "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token").strip()
PAGE = 100            # the most the Vulnerability API gives in one page (it answers 400 above that)
MAX_CVES = 10000      # CVEs with a fix kept per system (the largest seen: 3,284)
OFFLINE = os.environ.get("INSIGHTS_OFFLINE_TOKEN", "").strip()
CLIENT_ID = os.environ.get("INSIGHTS_CLIENT_ID", "").strip()
CLIENT_SECRET = os.environ.get("INSIGHTS_CLIENT_SECRET", "").strip()
try:
    HOUR = int(os.environ.get("INSIGHTS_SYNC_HOUR", "5").strip() or 5)
except ValueError:
    HOUR = 5
WORKERS = 4
MAX_SYSTEMS = int(os.environ.get("INSIGHTS_MAX_SYSTEMS", "2000") or 2000)

SCHEMA = """CREATE TABLE IF NOT EXISTS insights (
    kind VARCHAR(10) NOT NULL,
    k VARCHAR(80) NOT NULL,
    doc LONGTEXT NOT NULL,
    PRIMARY KEY (kind, k)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"""

_conn_ctx = None
_audit = None


def init(conn_ctx, audit):
    global _conn_ctx, _audit
    _conn_ctx, _audit = conn_ctx, audit
    if configured() and 0 <= HOUR <= 23:
        threading.Thread(target=_scheduler, name="insights-schedule", daemon=True).start()


def configured():
    return bool(OFFLINE or (CLIENT_ID and CLIENT_SECRET))


class RhError(Exception):
    """kind: setup | auth | forbidden | network | rate | http | data. The message never holds the token."""
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


# ------------------------------------------------------------------ HTTP

_tok = {"access": "", "at": 0.0}
_tok_lock = threading.Lock()
_calls = [0]


def _token(renew=False):
    """A short-lived access token (about 15 minutes) from the offline token or the service account; renewed at 10."""
    with _tok_lock:
        if _tok["access"] and not renew and time.time() - _tok["at"] < 600:
            return _tok["access"]
        if CLIENT_ID and CLIENT_SECRET:          # a service account wins over an offline token (it does not expire when unused)
            form = {"grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "scope": "api.console"}
        elif OFFLINE:
            form = {"grant_type": "refresh_token", "client_id": "rhsm-api", "refresh_token": OFFLINE}
        else:
            raise RhError("setup", "Red Hat Insights is not set up on this server (no INSIGHTS_CLIENT_ID + INSIGHTS_CLIENT_SECRET, or INSIGHTS_OFFLINE_TOKEN). Run ./deploy.sh insights token")
        req = urllib.request.Request(SSO, data=urllib.parse.urlencode(form).encode(), headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                j = json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (400, 401):
                raise RhError("auth", "Red Hat refused the token (expired, revoked or mistyped). Make a new one at console.redhat.com > "
                                      "API tokens and run ./deploy.sh insights token. An offline token expires after 30 days unused.")
            raise RhError("http", f"Red Hat sign-in answered {e.code}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise RhError("network", f"Could not reach sso.redhat.com: {getattr(e, 'reason', None) or type(e).__name__}. "
                                     "Check the server can make HTTPS connections out to it.")
        if not j.get("access_token"):
            raise RhError("auth", "Red Hat sign-in gave no access token")
        _tok.update(access=j["access_token"], at=time.time())
        return _tok["access"]


def get(path, params=None):
    """GET a console.redhat.com API path; JSON back. Retries rate limits and 5xx; a refused token is renewed once."""
    url = BASE + path + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    renewed = False
    for attempt in range(6):
        _calls[0] += 1
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + _token(), "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            if e.code == 401 and not renewed:
                renewed = True
                _token(renew=True)
                continue
            if e.code == 401:
                raise RhError("auth", "Red Hat refused the access token")
            if e.code == 403:
                raise RhError("forbidden", f"The Red Hat account may not read {path.split('/')[2] if path.count('/') > 2 else path} "
                                           "(needs the Inventory, Patch and Vulnerability viewer roles in console.redhat.com > User Access)")
            if e.code == 404:
                return None
            if e.code in (429, 502, 503, 504) and attempt < 5:
                try:
                    wait = int(e.headers.get("Retry-After") or 0)
                except ValueError:
                    wait = 0
                time.sleep(min(max(wait, 5 * (attempt + 1)), 120))
                continue
            raise RhError("http", f"Red Hat answered {e.code} for {path}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < 5:
                time.sleep(3 * (attempt + 1))
                continue
            raise RhError("network", f"Could not reach console.redhat.com: {getattr(e, 'reason', None) or type(e).__name__}")
    raise RhError("rate", "Red Hat kept asking us to wait; try later")


# ------------------------------------------------------------------ normalising

def _s(v, n=200):
    return str(v if v is not None else "")[:n]


def norm_host(h):
    """An Inventory host: id, names, IPs, last check-in, staleness, OS."""
    sp = h.get("system_profile") or {}
    os_ = sp.get("operating_system") or {}
    os_txt = (f"{os_.get('name', 'RHEL')} {os_.get('major')}.{os_.get('minor')}" if os_.get("major") is not None else _s(sp.get("os_release"), 60))
    ips = [i for i in (h.get("ip_addresses") or []) if isinstance(i, str) and ":" not in i and not i.startswith("127.")]
    return {"id": _s(h.get("id"), 60), "fqdn": _s(h.get("fqdn"), 200).lower(), "name": _s(h.get("display_name"), 200), "ips": ips[:8],
            "seen": _s(h.get("last_check_in") or h.get("updated"), 40), "stale": _s(h.get("stale_timestamp"), 40),
            "staleWarn": _s(h.get("stale_warning_timestamp"), 40), "os": os_txt.strip()}


def norm_advisory(x):
    """An advisory, flat (the export endpoints) or JSON:API style ({id, attributes})."""
    x = x if isinstance(x, dict) else {}
    a = x.get("attributes") if isinstance(x.get("attributes"), dict) else x
    return {"id": _s(x.get("id") or a.get("id") or a.get("advisory"), 40), "type": _s(a.get("advisory_type_name"), 20), "sev": _s(a.get("severity_name") or a.get("severity"), 20),
            "reboot": bool(a.get("reboot_required")), "cves": int(a.get("cve_count") or 0), "syn": _s(a.get("synopsis"), 200),
            "date": _s(a.get("public_date"), 10), "status": _s(a.get("status"), 20)}


def norm_cve(c):
    a = c.get("attributes") or {}
    return {"id": _s(c.get("id"), 30).upper(), "impact": _s(a.get("impact"), 20), "cvss": _s(a.get("cvss3_score") or a.get("cvss2_score"), 6),
            "kev": bool(a.get("known_exploit")), "adv": [_s(x, 40) for x in (a.get("advisories_list") or [])][:20],
            "rem": int(a.get("remediation") or 0), "status": _s(a.get("status") or a.get("status_text"), 40), "first": _s(a.get("first_reported"), 10)}


def _rows(j):
    """The list in an answer: {"data": [...]} (Patch, Vulnerability), {"results": [...]} (Inventory) or a bare list (exports)."""
    if isinstance(j, list):
        return j
    if isinstance(j, dict):
        for k in ("data", "results"):
            if isinstance(j.get(k), list):
                return j[k]
    return []


# ------------------------------------------------------------------ the sync

_job_lock = threading.Lock()
_job = {"running": False}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _meta(cur, kind):
    cur.execute("SELECT doc FROM insights WHERE kind='meta' AND k=%s", (kind,))
    r = cur.fetchone()
    return json.loads(r[0]) if r else None


def _put_meta(cur, kind, doc):
    cur.execute("REPLACE INTO insights (kind, k, doc) VALUES ('meta', %s, %s)", (kind, json.dumps(doc)))


def status():
    out = {"configured": configured(), "how": "offline token" if OFFLINE else "service account" if configured() else "", "hour": HOUR, "job": dict(_job)}
    try:
        with _conn_ctx() as c, c.cursor() as cur:
            out["last"] = _meta(cur, "last")
            out["error"] = _meta(cur, "err")
    except Exception as e:
        out["dbError"] = str(e)[:200]
    return out


def start(user):
    if not configured():
        raise RhError("setup", "Red Hat Insights is not set up on this server (no INSIGHTS_CLIENT_ID + INSIGHTS_CLIENT_SECRET, or INSIGHTS_OFFLINE_TOKEN). Run ./deploy.sh insights token")
    if not _job_lock.acquire(blocking=False):
        return False
    _job.clear()
    _job.update({"running": True, "by": user, "started": now_iso(), "phase": "starting", "count": 0, "total": None})
    threading.Thread(target=_run, args=(user,), name="insights-sync", daemon=True).start()
    return True


def _phase(name, count=0, total=None):
    _job.update({"phase": name, "count": count, "total": total})


def fetch_all():
    """Every registered system with its advisories and CVEs. Returns (systems, warnings)."""
    warnings = []
    _phase("Systems (Inventory)")
    hosts, page = {}, 1
    while True:
        j = get("/api/inventory/v1/hosts", {"per_page": 100, "page": page, "staleness": ["fresh", "stale", "stale_warning"],
                                            "fields[system_profile]": "operating_system,os_release"}) or {}
        for h in _rows(j):
            x = norm_host(h)
            if x["id"]:
                hosts[x["id"]] = x
        _phase("Systems (Inventory)", len(hosts), j.get("total"))
        if not _rows(j) or len(hosts) >= int(j.get("total") or 0) or page >= 100:
            break
        page += 1
    ids = list(hosts)[:MAX_SYSTEMS]
    if len(hosts) > MAX_SYSTEMS:
        warnings.append(f"Only the first {MAX_SYSTEMS} of {len(hosts)} systems were read (INSIGHTS_MAX_SYSTEMS)")
    # which systems Patch and Vulnerability know (a system may be opted out of one of them)
    _phase("Patch systems")
    patch = {}
    try:
        for s in _rows(get("/api/patch/v3/export/systems")):
            a = s.get("attributes", s)
            patch[_s(s.get("id") or a.get("id"), 60)] = {"rhsa": int(a.get("installable_rhsa_count") or a.get("rhsa_count") or 0), "upload": _s(a.get("last_upload"), 40), "stale": bool(a.get("stale"))}
    except RhError as e:
        if e.kind in ("auth", "setup", "network"):
            raise
        warnings.append("Patch: " + str(e))
    _phase("Vulnerability systems")
    vuln, off = {}, 0
    try:
        while True:
            j = get("/api/vulnerability/v1/systems", {"limit": PAGE, "offset": off}) or {}
            rows = _rows(j)
            for s in rows:
                a = s.get("attributes") or {}
                vuln[_s(s.get("id") or a.get("inventory_id"), 60)] = {"cves": int(a.get("cve_count") or 0), "eval": _s(a.get("last_evaluation"), 40), "optOut": bool(a.get("opt_out"))}
            off += len(rows)
            if not rows or off >= int((j.get("meta") or {}).get("total_items") or 0) or off > 50000:
                break
    except RhError as e:
        if e.kind in ("auth", "setup", "network"):
            raise
        warnings.append("Vulnerability: " + str(e))

    done = [0]
    lock = threading.Lock()

    def one(hid):
        x = hosts[hid]
        x["patch"] = patch.get(hid)
        x["vuln"] = vuln.get(hid)
        x["adv"], x["cves"] = [], []
        if hid in patch:
            x["adv"] = [norm_advisory(a) for a in _rows(get(f"/api/patch/v3/export/systems/{hid}/advisories"))][:3000]
        if hid in vuln and not vuln[hid]["optOut"]:
            # only the CVEs Red Hat has a fix (advisory) for: a system can list 12,000 CVEs, most with no fix at all, and
            # the API gives 100 a page. The total, fix or not, is kept in vuln.cves (from the systems list).
            rows, o = [], 0
            while True:
                j = get(f"/api/vulnerability/v1/systems/{hid}/cves", {"limit": PAGE, "offset": o, "advisory_available": "true", "show_advisories": "true"}) or {}
                got = _rows(j)
                rows += got
                o += len(got)
                if not got or o >= int((j.get("meta") or {}).get("total_items") or 0) or o >= MAX_CVES:
                    break
            x["cves"] = [norm_cve(c) for c in rows][:MAX_CVES]
        with lock:
            done[0] += 1
            _phase("Advisories and CVEs per system", done[0], len(ids))

    errors = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for hid, f in [(h, pool.submit(one, h)) for h in ids]:
            try:
                f.result()
            except RhError as e:
                if e.kind in ("auth", "setup"):
                    raise
                errors.append(f"{hosts[hid]['fqdn'] or hid}: {e}")
    if errors:
        warnings.append(f"{len(errors)} system{'s' if len(errors) != 1 else ''} could not be read, e.g. {errors[0]}")
    return [hosts[h] for h in ids], warnings


def store(cur, systems, meta):
    cur.execute("DELETE FROM insights WHERE kind='sys'")
    rows = [("sys", s["id"], json.dumps(s, separators=(",", ":"))) for s in systems]
    for i in range(0, len(rows), 200):
        cur.executemany("REPLACE INTO insights (kind, k, doc) VALUES (%s,%s,%s)", rows[i:i + 200])
    meta["gen"] = int(time.time() * 1000)          # changes on every store, even two in one second
    _put_meta(cur, "last", meta)
    cur.execute("DELETE FROM insights WHERE kind='meta' AND k='err'")
    _cache["key"] = None


def _run(user):
    t0, c0 = time.time(), _calls[0]
    try:
        systems, warnings = fetch_all()
        meta = {"at": now_iso(), "by": user, "systems": len(systems), "advisories": sum(len(s["adv"]) for s in systems),
                "cves": sum(len(s["cves"]) for s in systems), "warnings": warnings, "seconds": round(time.time() - t0), "calls": _calls[0] - c0}
        with _conn_ctx() as c, c.cursor() as cur:
            store(cur, systems, meta)
            _audit(cur, user, "insights-sync", f"{meta['systems']} systems, {meta['advisories']} advisories, {meta['cves']} CVEs")
    except Exception as e:
        kind = e.kind if isinstance(e, RhError) else "error"
        msg = str(e) if isinstance(e, RhError) else f"{type(e).__name__}: {str(e)[:300]}"
        try:
            with _conn_ctx() as c, c.cursor() as cur:
                _put_meta(cur, "err", {"at": now_iso(), "by": user, "kind": kind, "message": msg, "phase": _job.get("phase")})
                _audit(cur, user, "insights-sync-failed", msg)
        except Exception:
            pass
        _job.update({"error": msg, "errorKind": kind})
    finally:
        _job.update({"running": False, "finished": now_iso(), "calls": _calls[0] - c0})
        _job_lock.release()


def due(now=None):
    now = now or datetime.now(timezone.utc)
    if not (0 <= HOUR <= 23) or now.hour < HOUR or _job.get("running"):
        return False
    with _conn_ctx() as c, c.cursor() as cur:
        last, err = _meta(cur, "last"), _meta(cur, "err")
    today = now.strftime("%Y-%m-%d")
    return not any(x and str(x.get("at", "")).startswith(today) for x in (last, err))


def _scheduler():
    time.sleep(180)
    while True:
        try:
            if due():
                start("schedule")
        except Exception:
            pass
        time.sleep(300)


# ------------------------------------------------------------------ reading it back

_cache = {"key": None, "systems": []}


def systems():
    """The stored systems (kept in memory until the next sync)."""
    with _conn_ctx() as c, c.cursor() as cur:
        last = _meta(cur, "last")
        key = ((last or {}).get("at"), (last or {}).get("gen"))
        if _cache["key"] == key and key[0]:
            return _cache["systems"], last
        cur.execute("SELECT doc FROM insights WHERE kind='sys'")
        out = [json.loads(d) for (d,) in cur.fetchall()]
    _cache.update(key=key, systems=out)
    return out, last


def is_rhel(os_name):
    return bool(re.search(r"red\s*hat|\brhel\b", str(os_name or ""), re.I))


def match(reg, systems_, norm):
    """machine name -> system: the Insights FQDN or display name read with the site's name rule (norm), then the short
    host name when only one machine and one system have it, then an IP only one machine has."""
    names = {r.get("normalizedName") for r in reg}
    short = {}
    for r in reg:
        short.setdefault(str(r.get("normalizedName") or "").split(".")[0], []).append(r.get("normalizedName"))
    ips = {}
    for r in reg:
        if r.get("ipv4Address"):
            ips.setdefault(r["ipv4Address"], []).append(r.get("normalizedName"))
    sshort = {}
    for s in systems_:
        for n in {s.get("fqdn"), str(s.get("name") or "").lower()}:
            if n:
                sshort.setdefault(n.split(".")[0], set()).add(s["id"])
    out = {}
    for s in systems_:
        hit = None
        for n in (s.get("fqdn"), s.get("name")):
            if n and norm(n) in names:
                hit = norm(n)
                break
        if not hit:
            for n in (s.get("fqdn"), s.get("name")):
                k = str(n or "").lower().split(".")[0]
                if k and len(short.get(k, [])) == 1 and len(sshort.get(k, ())) == 1:
                    hit = short[k][0]
                    break
        if not hit:
            for ip in s.get("ips") or []:
                if len(ips.get(ip, [])) == 1:
                    hit = ips[ip][0]
                    break
        if hit and hit not in out:
            out[hit] = s
    return out


def checkin_state(s, now_ms, days=7):
    """(word, ok) for a system's last check-in: in words, never colour alone."""
    if not s:
        return "✖ Not registered in Insights", False
    try:
        t = datetime.strptime(s["seen"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp() * 1000
    except (ValueError, KeyError, TypeError):
        return "? Check-in unknown", False
    d = int((now_ms - t) // 86400000)
    return (f"✓ Checked in {'today' if d < 1 else f'{d} day' + ('s' if d != 1 else '') + ' ago'}", True) if d <= days else (f"⚠ Not checked in for {d} days", False)


def compare(qualys_cves, s):
    """Qualys's open CVEs on a machine against Insights's: both, Qualys only, Insights only (sorted)."""
    q = {c.upper() for c in qualys_cves if c}
    i = {c["id"] for c in (s or {}).get("cves") or []}
    return {"both": sorted(q & i), "qOnly": sorted(q - i), "iOnly": sorted(i - q)}


# ------------------------------------------------------------------ command line

def _cli_test():
    print("signing in to Red Hat ...", "service account" if CLIENT_ID and CLIENT_SECRET else "offline token" if OFFLINE else "NOT SET UP")
    _token()
    print("signed in; access token received (not shown)")
    j = get("/api/inventory/v1/hosts", {"per_page": 1}) or {}
    print("Inventory systems:", j.get("total"))
    print("Patch systems:", len(_rows(get("/api/patch/v3/export/systems"))))
    j = get("/api/vulnerability/v1/systems", {"limit": 1}) or {}
    print("Vulnerability systems:", (j.get("meta") or {}).get("total_items"))
    print("calls:", _calls[0])


if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        try:
            _cli_test()
        except RhError as e:
            print("FAILED:", e.kind, "-", e)
            sys.exit(1)
    else:
        print(__doc__)
