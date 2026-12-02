"""Watched (pinned) CVEs, kept by the server (v4.49).

The pins live where the classic site has always kept them (the gov_cve_watch collection: {pins: [...]}), so both sites
show the same ones. From v4.49 only the server writes them: pin, close and reopen are requests to the server, and after
every data change (a Qualys sync, an import, an edit) the server adds a point to each pin's history and notes, machine by
machine, when each one stopped having the CVE open (fixed, risk-accepted or retired) or started having it. A pin with no
machine for 7 days in a row closes itself. Before v4.49 the browser that applied a sync added the points, so a pin only
moved when someone had the classic site open.

A pin: {cve, note, target, by, at, hist: [{t, open, byTeam, src}], clearSince, closedAt, closedBy, closeWhy,
        m: {machine: {in, out, why, back}}, mFrom}
  m      machine by machine since the server first saw the pin (mFrom); `in` = first seen with it open, `out` = when it
         was no longer open (why: fixed / accepted / retired), `back` = open again after it had gone
  mFrom  when machine-by-machine tracking started (the pin's own date for pins made from v4.49)
"""
import json
from datetime import datetime, timezone

import cve
import rules

COLL = "gov_cve_watch"
KEEP, CLEAR_DAYS, SAME_HOURS = 120, 7, 20


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (ms % 1000)


def load(cur, lock=False):
    """(revision, doc). lock: hold the collection row until the caller's transaction ends."""
    cur.execute("SELECT revision FROM collections WHERE name=%s" + (" FOR UPDATE" if lock else ""), (COLL,))
    r = cur.fetchone()
    rev = r[0] if r else 0
    cur.execute("SELECT doc FROM records WHERE collection=%s ORDER BY seq LIMIT 1", (COLL,))
    d = cur.fetchone()
    doc = json.loads(d[0]) if d else {}
    if not isinstance(doc, dict) or not isinstance(doc.get("pins"), list):
        doc = {"pins": []}
    return rev, doc


def save(cur, rev, doc, user):
    """Write the doc (one record, as the browser stores it) and raise the revision. Returns the new revision."""
    raw = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
    cur.execute("DELETE FROM records WHERE collection=%s", (COLL,))
    cur.execute("INSERT INTO records (collection, seq, doc) VALUES (%s,0,%s)", (COLL, raw))
    cur.execute("INSERT INTO collections (name, kind, revision, updated_at, updated_by) VALUES (%s,'object',%s,NOW(3),%s) "
                "ON DUPLICATE KEY UPDATE kind='object', revision=VALUES(revision), updated_at=VALUES(updated_at), updated_by=VALUES(updated_by)",
                (COLL, rev + 1, user))
    return rev + 1


def is_open(p):
    return not p.get("closedAt")


def find_open(doc, cid):
    return next((p for p in doc["pins"] if p.get("cve") == cid and is_open(p)), None)


def team_of(r):
    return cve._team_of(r)


def point(p, C, now, src, live):
    """Add this lookup (all teams, risk-accepted left out) to the pin. Returns True when the pin changed."""
    t = iso(now)
    names = {x["name"]: x["team"] for x in C["list"]}
    by_team = {}
    for tm in names.values():
        by_team[tm] = by_team.get(tm, 0) + 1
    by_team = dict(sorted(by_team.items()))
    pt = {"t": t, "open": len(names), "byTeam": by_team, "src": src}
    hist = p.get("hist") or []
    last = hist[-1] if hist else None
    changed = False
    same = last and last.get("open") == pt["open"] and json.dumps(last.get("byTeam") or {}, sort_keys=True) == json.dumps(by_team, sort_keys=True) \
        and now - rules.to_ms(last.get("t")) < SAME_HOURS * 3600000
    if not same or src == "pin":
        p["hist"] = (hist + [pt])[-KEEP:]
        changed = True
    # machine by machine
    m = p.get("m")
    if not isinstance(m, dict):
        m, p["mFrom"] = {}, (p.get("at") if src == "pin" else t)
        p["m"] = m
        changed = True
    for n in names:
        e = m.get(n)
        if e is None:
            m[n] = {"in": t}
            changed = True
        elif e.get("out"):
            e.update({"out": None, "why": None, "back": t})
            changed = True
    hidden = C.get("hiddenSet") or set()
    for n, e in m.items():
        if not e.get("out") and n not in names:
            e["out"] = t
            e["why"] = "accepted" if n in hidden else ("retired" if n not in live else "fixed")
            changed = True
    for e in m.values():                     # keep the stored doc small: no empty fields
        for k in [k for k, v in e.items() if v is None]:
            del e[k]
    # 7 days with no machine: closes itself
    if not names:
        if not p.get("clearSince"):
            p["clearSince"] = t
            changed = True
        elif now - rules.to_ms(p["clearSince"]) > CLEAR_DAYS * 86400000:
            p.update({"closedAt": t, "closedBy": "automatic", "closeWhy": f"no machine had it for {CLEAR_DAYS} days"})
            changed = True
    elif p.get("clearSince"):
        p["clearSince"] = None
        changed = True
    return changed


def count(pt, team):
    if not pt:
        return None
    return pt.get("open") if team == "ALL" else (pt.get("byTeam") or {}).get(team, 0)


def trend(p, team, n=6):
    out = []
    for pt in p.get("hist") or []:
        v = count(pt, team)
        if v is not None and (not out or out[-1] != v):
            out.append(v)
    return out[-n:]


def status(p, C, now):
    """CveWatch.status: against the target date, in words (with a symbol: colour is never the only sign)."""
    L = C["list"]
    if not L:
        return {"w": "✓ Cleared: no machine has it open", "k": "ok"}
    if not p.get("target"):
        return {"w": "", "k": ""}
    end = rules.to_ms(str(p["target"]) + "T23:59:59Z")
    if now > end:
        return {"w": f"✖ Missed: {len(L)} still open", "k": "x"}
    not_ax = sum(1 for x in L if x["state"]["b"] not in ("will", "later") or not x["state"].get("when") or x["state"]["when"] > end)
    return {"w": f"⚠ At risk: {not_ax} not patched by Automox before then", "k": "a"} if not_ax else {"w": "✓ On track: Automox patches them all before then", "k": "ok"}


def progress(p, C, reg, team):
    """The sprint view for one team: machines fixed since pinned (with the day), still open, new since pinned."""
    m = p.get("m") or {}
    since = p.get("mFrom") or p.get("at") or ""
    in_team = lambda n: team == "ALL" or (reg.get(n) or {}).get("owner") == team
    gone = []
    for n, e in m.items():
        if e.get("out") and in_team(n):
            r = reg.get(n) or {}
            gone.append({"name": n, "originalName": r.get("originalName"), "team": team_of(r) if r else "", "out": e["out"], "why": e.get("why") or "fixed",
                         "in": e.get("in")})
    gone.sort(key=lambda x: (x["out"], x["name"]), reverse=True)
    new = sorted(n for n, e in m.items() if not e.get("out") and str(e.get("in") or "") > str(since) and in_team(n))
    back = sorted(n for n, e in m.items() if not e.get("out") and e.get("back") and in_team(n))
    at_start = sum(1 for n, e in m.items() if str(e.get("in") or "") <= str(since) and in_team(n))
    return {"since": since, "atStart": at_start, "gone": gone, "new": new, "back": back, "tracked": bool(m)}


def snapshot(cur, D, A, ann, now, src="sync", only=None):
    """After a data change: every open pin (or only these CVEs) gets its point and machine changes. One write, only if
    something changed. Returns the number of pins changed."""
    rev, doc = load(cur, lock=True)
    live = {r.get("normalizedName") for r in D["register"] if isinstance(r, dict) and r.get("status") != "Retired"}
    n = 0
    for p in doc["pins"]:
        if not is_open(p) or not p.get("cve") or (only and p["cve"] not in only):
            continue
        C = cve.lookup(D, A, ann, [p["cve"]], "ALL", now)
        if point(p, C, now, src, live):
            n += 1
    if n:
        save(cur, rev, doc, "server")
    return n
