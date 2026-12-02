"""CVE Lookup on the server (v4.48): which machines have a CVE open, and what Automox will do about each one.

A line-for-line port of the classic site's App.cveData (app.js), so the new site can answer without downloading every
finding. The golden test (tests/golden/golden.py server) compares the two for every team. Keep them together:

    App.cveIds                    -> cve_ids()
    App.cveData (official view)   -> lookup()
    RiskView.machine / expiring   -> _machine_acc(), _expiring()
    App.axState                   -> plan_classify(...) then the "later" rename

The new site never shows risk-accepted machines or findings here; it counts them in `hidden` (the classic site's
official view, with the Risk-accepted switch off).
"""
import math
import re
import threading

import rules
import work

DAY = rules.DAY
STATE_ORDER = {"manual": 0, "blocked": 1, "later": 1.5, "will": 2, "done": 3, "unknown": 4}
_IDX = {"D": None, "I": None}
_LOCK = threading.Lock()


def cve_ids(text):
    """App.cveIds: the CVE numbers in any text, upper case, each once, at most 20."""
    out = []
    for c in re.findall(r"CVE-\d{4}-\d{4,7}", str(text or "").upper()):
        if c not in out:
            out.append(c)
    return out[:20]


def _cid(c):
    return str(c.get("id") if isinstance(c, dict) else (c or "")).upper()


def _open(d):
    return not re.fullmatch(r"fixed", str(d.get("status") or "").strip(), re.I)


def index(D):
    """Once per data change: CVE -> QIDs (from the QID catalogue, and from the findings that name it), QID -> findings."""
    with _LOCK:
        if _IDX["D"] is D:
            return _IDX["I"]
    by_cve_q, by_cve_d, by_qid = {}, {}, {}
    for qid, q in D["qmap"].items():
        for c in q.get("cves") or []:
            L = by_cve_q.setdefault(_cid(c), [])
            if not L or L[-1] != qid:
                L.append(qid)
    for i, d in enumerate(D["dets"]):
        qid = str(d.get("qid"))
        by_qid.setdefault(qid, []).append(i)
        if _open(d):
            for c in d.get("cves") or []:
                L = by_cve_d.setdefault(_cid(c), [])
                if qid not in L:
                    L.append(qid)
    I = {"q": by_cve_q, "d": by_cve_d, "qid": by_qid}
    with _LOCK:
        _IDX.update({"D": D, "I": I})
    return I


def _expiring(a, now):
    """RiskView.expiring: an acceptance ending within 30 days."""
    if not a or not a.get("expDate"):
        return False
    t = rules.to_ms(a["expDate"])
    if not t:
        return False
    d = math.floor((t - rules.to_ms(rules.today_iso(now))) / DAY)
    return 0 <= d <= 30


def _finding_acc(acceptances, now):
    """StatusEngine.exIndex's per-finding part: (machine, QID) -> the in-date acceptance (the last one wins, as there)."""
    today, out = rules.today_iso(now), {}
    for a in acceptances or []:
        if not isinstance(a, dict) or a.get("status") != "Risk Accepted" or not a.get("asset") or a.get("scope") != "finding":
            continue
        if a.get("expDate") and a["expDate"] < today:
            continue
        for q in a.get("qids") or []:
            out[(a["asset"], str(q))] = a
    return out


def _machine_acc(r, ex):
    """RiskView.machine: the acceptance behind a risk-accepted machine (a placeholder when the record is missing), or None."""
    if not r or not rules.machine_accepted(r, ex):
        return None
    e = ex.get(r.get("normalizedName"))
    return (e and e["whole"]) or {"asset": r.get("normalizedName"), "status": "Risk Accepted"}


def _team_of(r):
    o = (r or {}).get("owner")
    return "Unassigned" if not r or r.get("unrecognised") or not o or o in ("Unknown", "Unrecognised") else o


def _pk(p):
    return f"{p.get('n')}" + (f" {p.get('v')}" if p.get("v") else "")


def _cves_of(p):
    return [str(c) for c in (p.get("cves") or [])]


def lookup(D, A, ann, ids, team, now, base=None, M=None):
    """App.cveData(ids, team, official = true). ann: rules.annotate(D, now); base/M: the new site's model priority as well."""
    ids = [c.upper() for c in ids]
    want = set(ids)
    found, reg_all, ex = ann
    I = index(D)
    S, stored = D["S"], D["statusStored"]
    plan_days = rules.num(stored.get("patchPlanDays"), 0) or 7
    end = now + plan_days * DAY
    live = [r for r in D["register"] if isinstance(r, dict) and r.get("status") != "Retired"]
    reg = {r.get("normalizedName"): r for r in live}
    in_scope = lambda r: bool(r) and (team == "ALL" or r.get("owner") == team)
    org = D["org"]
    So = {"teams": ["Infrastructure", "Corporate IT", "Network", "Security"], "mainTeam": "Infrastructure", **(org if isinstance(org.get("teams"), list) else {})}
    main = So.get("mainTeam") or (So["teams"][0] if So.get("teams") else None) or "Unknown"
    auto = {str(x).lower() for x in (stored.get("automoxTeams") or [main])}
    match = A["match"] if A else None
    go_live = rules.to_ms(S.get("goLive"))

    # The Qualys checks naming the CVE: from the QID catalogue, and from any open finding that lists it
    hits = {}
    for c in ids:
        for qid in I["q"].get(c, []):
            hits.setdefault(qid, set()).add(c)
    hits = {q: hits[q] for q in D["qmap"] if q in hits}      # catalogue order, as the browser adds them
    # a QID found only through its findings: the CVEs named by its first finding that names one (the browser skips the rest)
    late = []
    for c in ids:
        for qid in I["d"].get(c, []):
            if qid not in hits and qid not in late:
                late.append(qid)

    # The findings of those QIDs: counted ones first (as annotated), then the in-date per-finding exceptions
    by_k = _ann_by_k(found)
    facc = _finding_acc(D["acceptances"], now)
    retired = {r.get("normalizedName") for r in D["register"] if isinstance(r, dict) and r.get("status") == "Retired"}
    counted, excepted, fixed_c = [], [], []
    for qid in list(hits) + late:
        for i in I["qid"].get(qid, []):
            d = D["dets"][i]
            if not _open(d):
                fixed_c.append(d)
                continue
            if d.get("asset") in retired:
                continue
            a = facc.get((d.get("asset"), qid))
            if a is not None:
                excepted.append((i, d, None, a))
            else:
                f = by_k.get(d.get("k"))
                if f is not None:
                    counted.append((i, d, f, None))
    counted.sort(key=lambda x: x[0])
    excepted.sort(key=lambda x: x[0])
    if late:
        for i, d, f, a in counted + excepted:
            qid = str(d.get("qid"))
            if qid in late and qid not in hits:
                h = [c for c in dict.fromkeys(_cid(x) for x in d.get("cves") or []) if c in want]
                if h:
                    hits[qid] = set(h)
        counted = [x for x in counted if str(x[1].get("qid")) in hits]
        excepted = [x for x in excepted if str(x[1].get("qid")) in hits]
        fixed_c = [d for d in fixed_c if str(d.get("qid")) in hits]

    hidden = {"machines": 0, "findings": 0, "expiring": 0}
    hm, hid_by, rows = set(), {}, {}

    def hide(cves, a):
        for c in cves:
            hid_by.setdefault(c, set()).add(a)

    for i, d, f, acc_f in counted + excepted:
        qid = str(d.get("qid"))
        hit = hits[qid]
        r = reg.get(d.get("asset"))
        if not in_scope(r):
            continue
        am = _machine_acc(r, ex)
        if am or acc_f:
            hide(hit, d["asset"])
            if am:
                if d["asset"] not in hm:
                    hm.add(d["asset"])
                    if _expiring(am, now):
                        hidden["expiring"] += 1
            else:
                hidden["findings"] += 1
                if _expiring(acc_f, now):
                    hidden["expiring"] += 1
            continue
        q = D["qmap"].get(qid) or {}
        cv = list(dict.fromkeys(list(hit) + [_cid(c) for c in d.get("cves") or []]))
        if A:
            c = work.plan_classify(A, match, {**d, "cves": cv}, r, end, q, str(r.get("owner") or "").lower() in auto, now)
            if c["b"] == "blocked" and c.get("later"):
                c = {**c, "b": "later", "why": f"next run is after the next {plan_days:g} days"}
        else:
            c = {"b": "unknown", "why": "Automox is not set up or has not synced"}
        pm = 5
        if base is not None and M is not None:
            br = base["rows"].get(d.get("k"))
            if br:
                pm = work.evaluate(br[0], br[1], M, now, go_live)["p"]
        x = rows.get(d["asset"])
        if x is None:
            x = rows[d["asset"]] = {"name": d["asset"], "r": r, "team": _team_of(r), "tier": rules.tier_of(r), "exposure": r.get("exposure") or "Unknown",
                                    "p": 5, "pm": 5, "cves": set(), "qids": [], "first": "", "state": None, "pkgs": [], "inst": [], "when": 0, "dev": False}
        x["cves"].update(hit)
        if qid not in x["qids"]:
            x["qids"].append(qid)
        x["p"] = min(x["p"], f.get("p") or 5)
        x["pm"] = min(x["pm"], pm or 5)
        if d.get("first") and (not x["first"] or str(d["first"]) < str(x["first"])):
            x["first"] = d["first"]
        if x["state"] is None or STATE_ORDER[c["b"]] < STATE_ORDER[x["state"]["b"]]:
            x["state"] = c
    hidden["machines"] = len(hm)

    # Automox's waiting / installed packages that name the CVE, per machine
    for x in rows.values():
        dev = (match.get(x["name"]) or {}).get("dev") if match else None
        x["dev"] = bool(dev)
        if dev:
            x["pkgBy"] = {c: [_pk(p) for p in work._pkgs_for(A["pendCve"], dev, [c])] for c in ids}
            x["instBy"] = {c: [_pk(p) for p in work._pkgs_for(A["instCve"], dev, [c])] for c in ids}
            pend = work._pkgs_for(A["pendCve"], dev, ids)
            x["pkgs"] = [_pk(p) for p in pend]
            x["inst"] = [_pk(p) for p in work._pkgs_for(A["instCve"], dev, ids)]
            x["kev"] = any(p.get("kev") for p in pend)
        x["when"] = x["state"].get("when") or 0
        if x["state"]["b"] == "manual" and x["pkgs"]:
            x["axAvail"] = True
            if "team not patched" in str(x["state"].get("why") or ""):
                x["state"] = {**x["state"], "why": "Automox has the patch, but this team is not patched by Automox: apply it by hand or in Automox"}

    # Machines Automox says need a patch for it that Qualys has not flagged; devices not in the register
    ax_only, ax_unm = [], []
    if A:
        by_dev = {}
        for a, m in match.items():
            if m.get("dev"):
                by_dev[str(m["dev"].get("id"))] = a
        for dev in A["devices"]:
            p = work._pkgs_for(A["pendCve"], dev, ids)
            if not p:
                continue
            cv = [c for c in ids if any(c in _cves_of(x) for x in p)]
            a = by_dev.get(str(dev.get("id")))
            if not a:
                if team == "ALL":
                    ax_unm.append({"cves": cv, "name": dev.get("name") or dev.get("display") or str(dev.get("id")), "pkgs": [_pk(x) for x in p]})
                continue
            if a in rows:
                continue
            r = reg.get(a)
            if not in_scope(r):
                continue
            am = _machine_acc(r, ex)
            if am:
                hide(cv, a)
                if a not in hm:
                    hm.add(a)
                    hidden["machines"] += 1
                continue
            t, pol, why = work.next_run(A, dev, p, now)
            ax_only.append({"cves": cv, "name": a, "originalName": r.get("originalName"), "team": _team_of(r), "tier": rules.tier_of(r),
                            "pkgs": [_pk(x) for x in p], "when": t or 0, "why": "" if t else why})

    # Already fixed: Qualys saw it fixed on machines that no longer have it open
    fixed = {d.get("asset") for d in fixed_c if d.get("asset") not in rows and in_scope(reg.get(d.get("asset")))}

    # Machines in scope that could have it without it showing: not scanned for a while, or never
    stale_days = rules.num(stored.get("scanStaleDays"), 0) or 30
    scans = D["scans"] if isinstance(D["scans"], dict) else {}
    stale = never = 0
    for r in live:
        if not in_scope(r) or r.get("unrecognised") or _machine_acc(r, ex):
            continue
        ls = scans.get(r.get("normalizedName")) or r.get("lastScan")
        if not ls:
            never += 1
        elif (now - rules.to_ms(ls)) / DAY > stale_days:
            stale += 1

    # Per CVE: its checks, how many machines, and the one-line Automox answer
    per = []
    for c in ids:
        rc = [x for x in rows.values() if c in x["cves"]]
        axA = None
        if A:
            axA = {"yes": 0, "approx": 0, "inst": 0, "notListed": 0, "noAgent": 0, "pkgs": {},
                   "extra": sum(1 for a in ax_only if c in a["cves"]), "unm": sum(1 for a in ax_unm if c in a["cves"])}
            for x in rc:
                own = (x.get("pkgBy") or {}).get(c) or []
                for k in own:
                    axA["pkgs"][k] = axA["pkgs"].get(k, 0) + 1
                b = x["state"]["b"]
                if own:
                    axA["yes"] += 1
                elif b in ("will", "later", "blocked"):
                    axA["yes"] += 1
                    axA["approx"] += 1
                elif (x.get("instBy") or {}).get(c) or b == "done":
                    axA["inst"] += 1
                elif x["dev"]:
                    axA["notListed"] += 1
                else:
                    axA["noAgent"] += 1
            axA["pkgs"] = [k for k, _ in sorted(axA["pkgs"].items(), key=lambda kv: -kv[1])]
        per.append({"id": c, "qids": [q for q, s in hits.items() if c in s], "machines": len(rc), "hid": len(hid_by.get(c, ())), "axA": axA})

    qinfo = []
    for qid in hits:
        k = D["qmap"].get(qid) or {}
        qinfo.append({"qid": qid, "title": k.get("title") or "QID " + qid, "patchable": bool(k.get("patchable")), "open": sum(1 for x in rows.values() if qid in x["qids"]),
                      "exploited": rules.is_exploited(k), "kev": bool(k.get("kev")), "epss": k.get("epss") or 0, "cvss": k.get("cvss")})
    qinfo.sort(key=lambda q: -q["open"])
    lst = sorted(rows.values(), key=lambda x: (STATE_ORDER[x["state"]["b"]], x["p"], x["tier"] or 2, x["name"].lower(), x["name"]))
    kev = {c: D["kevInfo"].get(c) for c in ids if c in D["kevInfo"]}
    return {"ids": ids, "team": team, "list": lst, "per": per, "qinfo": qinfo, "axOnly": ax_only, "axUnmatched": ax_unm, "fixed": len(fixed),
            "stale": stale, "never": never, "hidden": hidden, "hiddenSet": hm.union(*hid_by.values()) if hid_by else set(hm), "ax": bool(A), "days": plan_days, "staleDays": stale_days, "qids": list(hits), "kev": kev}


_BYK = {"found": None, "m": None}


def _ann_by_k(found):
    with _LOCK:
        if _BYK["found"] is found:
            return _BYK["m"]
    m = {f.get("k"): f for f in found}
    with _LOCK:
        _BYK.update({"found": found, "m": m})
    return m


def row_out(x):
    """One machine row as the page gets it."""
    r = x["r"] or {}
    st = x["state"]
    return {"name": x["name"], "originalName": r.get("originalName"), "team": x["team"], "os": r.get("os") or r.get("qualysOs") or "", "tier": x["tier"],
            "exposure": x["exposure"], "service": r.get("service") or "", "p": x["p"], "pm": x["pm"], "cves": sorted(x["cves"]), "qids": x["qids"], "first": x["first"],
            "state": {k: st.get(k) for k in ("b", "why", "when", "policy", "approx") if st.get(k) not in (None, "")}, "pkgs": x["pkgs"], "inst": x["inst"],
            "dev": x["dev"], "axAvail": bool(x.get("axAvail")), "kev": bool(x.get("kev"))}
