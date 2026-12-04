"""v4.46: the new-look site's work worked out on the server (so the browser only receives what it shows).

Line-for-line ports of the browser code, kept together so they can be checked against each other:

    PriorityModel (new/index.html): facts, evaluate (CyberView rules, CISA SSVC, CVSS, EPSS, Qualys QDS, CISA KEV, Custom), normal
    UI.groups (new/index.html) and PriorityEngine.familyKey (app.js): one row per fix, fix families
    AutomoxService (app.js): index, match, pendingFor, pendingByName, waitingFor, installedFor, stale, nextRun
    App.planClassify (app.js): will patch / blocked / manual / installed for one finding
    RiskModel.tierOf (app.js): machine tier with crown jewels
    App.sources / missFor (app.js): which sources still see a machine

The golden tests compare the server's answers with the browser's for every model and team (tests/golden).
"""
import json
import math
import re

import rules

DAY = rules.DAY
LEVEL = {1: "Fix now", 2: "This sprint", 3: "Scheduled", 4: "Routine"}
FINDING_LABELS = {1: "Fix now", 2: "This sprint", 3: "Scheduled", 4: "Routine"}       # PriorityEngine.LABELS
WORDS = {
    "cyberview": {1: "P1", 2: "P2", 3: "P3", 4: "P4"},
    "ssvc": {1: "Act", 2: "Attend", 3: "Track*", 4: "Track"},
    "cvss": {1: "Critical", 2: "High", 3: "Medium", 4: "Low"},
    "epss": {1: "Very likely", 2: "Likely", 3: "Possible", 4: "Unlikely"},
    "qds": {1: "Critical", 2: "High", 3: "Medium", 4: "Low"},
    "kev": {1: "Known exploited", 2: "Critical, internet", 3: "High, internet", 4: "Everything else"},
    "custom": {1: "P1", 2: "P2", 3: "P3", 4: "P4"},
}
PRESETS = list(WORDS)
DAYS = {"ssvc": {1: 3, 2: 14, 3: 30, 4: 90}, "cvss": {1: 15, 2: 30, 3: 90, 4: 180}, "epss": {1: 7, 2: 30, 3: 90, 4: 180},
        "qds": {1: 15, 2: 30, 3: 90, 4: 180}, "kev": {1: 14, 2: 15, 3: 30, 4: 180}, "custom": {1: 7, 2: 30, 3: 90, 4: 180}}
FACTORS = [("exploited", "Known exploited"), ("epss", "EPSS likelihood"), ("severity", "Severity (CVSS)"), ("machine", "Machine tier"), ("exposure", "Exposure"), ("eol", "End-of-life OS")]
DEFAULT_CUSTOM = {"w": {"exploited": 30, "epss": 15, "severity": 10, "machine": 25, "exposure": 20, "eol": 0}, "cut": {1: 75, 2: 55, 3: 35}, "kevFloor": 2}
DEFAULT_EPSS_CUT = {1: 0.5, 2: 0.1, 3: 0.01}
SSVC = {}
for _r in ("none,no,partial,track,track,track|none,no,total,track,track,track*|none,yes,partial,track,track,attend|none,yes,total,track,track,attend|"
           "poc,no,partial,track,track,track*|poc,no,total,track,track*,attend|poc,yes,partial,track,track,attend|poc,yes,total,track,track*,attend|"
           "active,no,partial,track,track,attend|active,no,total,track,attend,act|active,yes,partial,attend,attend,act|active,yes,total,attend,act,act").split("|"):
    _e, _a, _t, _lo, _me, _hi = _r.split(",")
    SSVC[f"{_e},{_a},{_t},low"], SSVC[f"{_e},{_a},{_t},medium"], SSVC[f"{_e},{_a},{_t},high"] = _lo, _me, _hi
SSVC_P = {"act": 1, "attend": 2, "track*": 3, "track": 4}


# ---------------------------------------------------------------- JavaScript's number habits
def jround(x):
    """Math.round: halves go up."""
    return int(math.floor(x + 0.5))


def jnum(x):
    """How a JavaScript template prints a number: 5 not 5.0."""
    return str(int(x)) if float(x).is_integer() else repr(float(x))


def jfixed(x, n):
    """Number.prototype.toFixed for the values used here (ties go up, like V8 for these)."""
    q = 10 ** n
    v = math.floor(abs(x) * q + 0.5) / q
    return ("-" if x < 0 and v else "") + f"{v:.{n}f}"


def js_date_parse(s):
    """Date.parse for patchReleased-style strings; 0 when unreadable (the browser gives NaN, the code then uses 0)."""
    return rules.to_ms(s) if s else 0


# ---------------------------------------------------------------- settings
def model_normal(s):
    s = s if isinstance(s, dict) else {}

    def pint(v):
        try:
            return int(float(str(v).strip().split()[0])) if str(v).strip() else None
        except (ValueError, IndexError):
            return None

    days = {}
    for k, dv in DAYS.items():
        days[k] = {}
        for p in (1, 2, 3, 4):
            v = pint(((s.get("days") or {}).get(k) or {}).get(str(p), ((s.get("days") or {}).get(k) or {}).get(p)))
            days[k][p] = v if v and 0 < v <= 3650 else dv[p]
    cw = (s.get("custom") or {}).get("w") or {}
    w = {}
    for k, dv in DEFAULT_CUSTOM["w"].items():
        v = rules.num(cw.get(k), None) if cw.get(k) not in (None, "") else None
        w[k] = jround(v) if v is not None and 0 <= v <= 100 else dv
    cc = (s.get("custom") or {}).get("cut") or {}
    cut = {}
    for p in (1, 2, 3):
        raw = cc.get(str(p), cc.get(p))
        v = rules.num(raw, None) if raw not in (None, "") else None
        cut[p] = jround(v) if v is not None and 0 <= v <= 100 else DEFAULT_CUSTOM["cut"][p]
    if not (cut[1] >= cut[2] >= cut[3]):
        cut = dict(DEFAULT_CUSTOM["cut"])
    ce = s.get("epssCut") or {}
    ec = {}
    for p in (1, 2, 3):
        raw = ce.get(str(p), ce.get(p))
        v = rules.num(raw, None) if raw not in (None, "") else None
        ec[p] = v if v is not None and 0 < v <= 1 else DEFAULT_EPSS_CUT[p]
    if not (ec[1] >= ec[2] >= ec[3]):
        ec = dict(DEFAULT_EPSS_CUT)
    kf_raw = (s.get("custom") or {}).get("kevFloor")
    kf = int(rules.num(kf_raw, -1)) if kf_raw not in (None, "") and rules.num(kf_raw, -1) in (0, 1, 2, 3) else DEFAULT_CUSTOM["kevFloor"]
    return {"preset": s.get("preset") if s.get("preset") in PRESETS else "cyberview", "days": days, "custom": {"w": w, "cut": cut, "kevFloor": kf}, "epssCut": ec}


def crown_tier(r, crown):
    """RiskModel.tierOf: crown-jewel services (whole words) are Tier 0, else the register's tier, unset = 2."""
    svc = str((r or {}).get("service") or "").lower()
    if svc:
        for j in crown:
            w = str(j or "").strip().lower()
            if w and re.search(r"(^|[^a-z0-9])" + re.escape(w) + r"($|[^a-z0-9])", svc):
                return 0
    t = rules.num((r or {}).get("tier"), 0)
    return int(t) if t in (1, 2, 3) else 2


def tier_label(t):
    return "Tier 0 · Crown jewels" if t == 0 else {1: "Tier 1", 2: "Tier 2", 3: "Tier 3"}.get(t, "Tier ?")


# ---------------------------------------------------------------- facts and the models
POC = ("Public Exploit", "Exploit Kit", "Easy Exploit")
EOL_RE = re.compile(r"\b(EOL|EOS|end of (life|support)|obsolete|unsupported)\b", re.I)


def facts(d, r, q, crown, kev_added):
    rti = q.get("rti") or []
    exploitation = "active" if rules.is_exploited(q) else ("poc" if any(t in POC for t in rti) else "none")
    cvss = rules.num(d.get("cvss")) if rules.num(d.get("cvss")) > 0 else 0
    sev = d.get("sev")
    sevc = {5: 9.5, 4: 7.5, 3: 5, 2: 3, 1: 1}.get(int(sev) if isinstance(sev, (int, float)) and float(sev).is_integer() else sev, 0)
    cv = cvss or sevc
    tier = crown_tier(r, crown)
    exposure = (r or {}).get("exposure") or "Unknown"
    ka = 0
    if q.get("kev"):
        for c in q.get("cves") or []:
            t = kev_added.get(str(c.get("id") if isinstance(c, dict) else c).upper(), 0)
            if t and (not ka or t < ka):
                ka = t
    return {"exploitation": exploitation, "kev": bool(q.get("kev")), "cvss": cvss, "cv": cv, "epss": rules.num(d.get("epss")) or 0, "qds": rules.num(d.get("qvs")) or 0,
            "tier": tier, "exposure": exposure, "eol": bool(EOL_RE.search((r or {}).get("osLifecycle") or "")),
            "automatable": "Wormable" in rti or "Remote Code Execution" in rti, "total": "Remote Code Execution" in rti or cv >= 9,
            "mission": "high" if tier <= 1 else ("medium" if tier == 2 else "low"), "first": rules.to_ms(d.get("first")), "kevAdded": ka}


def _pct(e):
    v = e * 100
    return (str(jround(v)) if v >= 10 else jfixed(v, 1)) + "%"


def evaluate(d, F, M, now, go_live):
    """PriorityModel.evaluate: {p, score, why, word, due, pts} for one finding under the model."""
    pid = M["preset"]
    cv_txt = ("CVSS " + jfixed(F["cvss"], 1)) if F["cvss"] else f"CVSS ≈ {jnum(F['cv'])} (Qualys severity {jnum(d.get('sev')) if isinstance(d.get('sev'), (int, float)) else d.get('sev')})"
    start = max(F["first"] or now, go_live or 0)
    if pid == "cyberview":
        p = d.get("p") or 4
        score = [85, 65, 45, 25][p - 1] + min(14, jround(F["qds"] / 7))
        why = [w for w in ["⚑ known exploited" if F["exploitation"] == "active" else "", "finding " + FINDING_LABELS.get(d.get("tier"), "").lower(),
                           "machine " + tier_label(F["tier"]), "internet facing" if F["exposure"] == "Internet Facing" else ""] if w]
        return {"p": p, "score": score, "why": why, "word": "P%d" % p, "due": d.get("due") or 0, "pts": False}
    if pid == "ssvc":
        e = F["exploitation"]
        out = SSVC.get(f"{e},{'yes' if F['automatable'] else 'no'},{'total' if F['total'] else 'partial'},{F['mission']}", "track")
        p = SSVC_P[out]
        score = {1: 90, 2: 70, 3: 45, 4: 20}[p] + jround(F["epss"] * 9)
        why = ["exploitation: " + ("public PoC" if e == "poc" else e), "automatable: " + ("yes" if F["automatable"] else "no"),
               "technical impact: " + ("total" if F["total"] else "partial"), "mission: " + F["mission"]]
        return _finish(M, p, score, why, "Track*" if out == "track*" else out[0].upper() + out[1:], start)
    if pid == "cvss":
        cv = F["cv"]
        p = 1 if cv >= 9 else 2 if cv >= 7 else 3 if cv >= 4 else 4
        return _finish(M, p, jround(cv * 10), [cv_txt], None, start)
    if pid == "epss":
        c, e = M["epssCut"], F["epss"]
        p = 1 if e >= c[1] else 2 if e >= c[2] else 3 if e >= c[3] else 4
        return _finish(M, p, jround(e * 100), ["EPSS " + _pct(e) if e else "no EPSS score (no CVE, or not scored)"], None, start)
    if pid == "qds":
        x = F["qds"]
        p = 1 if x >= 90 else 2 if x >= 70 else 3 if x >= 40 else 4
        return _finish(M, p, jround(x), ["Qualys score %d" % jround(x)], None, start)
    if pid == "kev":
        inet = F["exposure"] == "Internet Facing"
        if F["kev"]:
            p, why = 1, ["on CISA KEV"]
            if F["kevAdded"]:
                start = max(start, F["kevAdded"])
        elif inet and F["cv"] >= 9:
            p, why = 2, ["internet facing", cv_txt]
        elif inet and F["cv"] >= 7:
            p, why = 3, ["internet facing", cv_txt]
        else:
            p, why = 4, [cv_txt if inet else "not on KEV, not internet facing"]
        score = (90 if F["kev"] else 0) + jround(F["cv"] * (1 if F["kev"] else 8))
        return _finish(M, p, score, why, None, start)
    W = M["custom"]["w"]
    comps = {"exploited": 1 if F["exploitation"] == "active" else 0.6 if F["exploitation"] == "poc" else 0,
             "epss": 1 if F["epss"] >= 0.5 else 0.75 if F["epss"] >= 0.1 else 0.5 if F["epss"] >= 0.01 else 0.25 if F["epss"] >= 0.001 else 0,
             "severity": min(1, F["cv"] / 10), "machine": {0: 1, 1: 0.75, 2: 0.5, 3: 0.25}.get(F["tier"], 0.5),
             "exposure": {"Internet Facing": 1, "DMZ": 0.75, "Unknown": 0.5}.get(F["exposure"], 0.25), "eol": 1 if F["eol"] else 0}
    tot = sum(W.values()) or 1
    parts, sc = [], 0.0
    for k, label in FACTORS:
        pts = 100 * W[k] * comps[k] / tot
        sc += pts
        if pts >= 0.5:
            parts.append((label, jround(pts)))
    score = jround(sc)
    cut = M["custom"]["cut"]
    p = 1 if score >= cut[1] else 2 if score >= cut[2] else 3 if score >= cut[3] else 4
    why = [f"{l} +{n}" for l, n in sorted(parts, key=lambda x: -x[1])]
    kf = M["custom"]["kevFloor"]
    if kf and F["exploitation"] == "active" and p > kf:
        p = kf
        why.insert(0, f"⚑ known exploited: at least P{p}")
    return _finish(M, p, score, why, None, start, True)


def _finish(M, p, score, why, word, start, pts=False):
    days = M["days"].get(M["preset"]) or DAYS["custom"]
    return {"p": p, "score": score, "why": why, "word": word or WORDS[M["preset"]][p], "due": start + days[p] * DAY, "pts": pts}


# ---------------------------------------------------------------- Automox (read-only data the server already keeps)
def norm_name(name, suffixes):
    """AssetIdentityService.normalize."""
    if not name:
        return "unknown-asset"
    n = str(name).lower().strip()
    for s in suffixes:
        s = str(s or "").lower()
        if s and n.endswith(s):
            n = n[:-len(s)]
    return re.sub(r"\s+", "-", re.sub(r"\.+$", "", n))


def ax_index(raw):
    devices = {}
    for d in raw.get("devices") or []:
        devices[str(d.get("id"))] = d
    pend_by, pend_cve, inst_cve = {}, {}, {}
    for p in raw.get("pending") or []:
        dev = devices.get(str(p.get("d")))
        if not dev or p.get("ignored"):
            continue
        did = str(dev.get("id"))
        pend_by.setdefault(did, []).append(p)
        for c in p.get("cves") or []:
            pend_cve.setdefault(did, {}).setdefault(c, []).append(p)
    for p in raw.get("installed") or []:
        did = str(p.get("d"))
        if did in devices and p.get("cves"):
            for c in p["cves"]:
                inst_cve.setdefault(did, {}).setdefault(c, []).append(p)
    pol = {str(p.get("id")): p for p in raw.get("policies") or []}
    return {"devices": list(devices.values()), "byId": devices, "pendBy": pend_by, "pendCve": pend_cve, "instCve": inst_cve, "polById": pol}


RANK = {"linked by hand": 0, "name": 1, "short name": 2, "IP only": 3}


def ax_match(A, register, links, suffixes):
    key = lambda n: norm_name(n, suffixes) if n else ""
    short = lambda n: key(n).split(".")[0] if key(n) else ""
    by_name, by_short, by_ip = {}, {}, {}

    def add(m, k, d):
        if not k:
            return
        a = m.setdefault(k, [])
        if all(x is not d for x in a):
            a.append(d)
    for d in A["devices"]:
        for n in (d.get("name"), d.get("display")):
            if n:
                add(by_name, key(n), d)
                add(by_short, short(n), d)
        for ip in d.get("ips") or []:
            add(by_ip, ip, d)

    def union(m, keys):
        out = []
        for k in keys:
            for d in m.get(k) or []:
                if all(x is not d for x in out):
                    out.append(d)
        return out
    by_asset, claims = {}, {}
    for r in register:
        n = r.get("normalizedName")
        L = links.get(n)
        if L == "none":
            by_asset[n] = {"dev": None, "how": "no agent (set by hand)"}
            continue
        if L and str(L) in A["byId"]:
            by_asset[n] = {"dev": A["byId"][str(L)], "how": "linked by hand"}
            claims.setdefault(str(L), []).append(n)
            continue
        names = [x for x in (n, r.get("originalName"), r.get("originalAssetName")) if x]
        c, how = union(by_name, [key(x) for x in names]), "name"
        if not c:
            c, how = union(by_short, [short(x) for x in names]), "short name"
        if not c:
            c, how = union(by_ip, [x for x in re.split(r"[\s,;]+", str(r.get("ipv4Address") or "")) if x]), "IP only"
        if len(c) == 1:
            by_asset[n] = {"dev": c[0], "how": how}
            claims.setdefault(str(c[0].get("id")), []).append(n)
        elif len(c) > 1:
            by_asset[n] = {"dev": None, "how": "ambiguous"}
    for did, assets in claims.items():
        if len(assets) < 2:
            continue
        ranked = sorted(((a, RANK.get(by_asset[a]["how"], 9)) for a in assets), key=lambda x: x[1])
        keep = ranked[0][0] if ranked[0][1] < ranked[1][1] else None
        for a in assets:
            if a != keep:
                by_asset[a] = {"dev": None, "how": "duplicate" if keep else "ambiguous"}
    return by_asset


def _pkgs_for(dmap, dev, cves):
    if not dev or not cves:
        return []
    m = dmap.get(str(dev.get("id"))) or {}
    seen, out = set(), []
    for c in cves:
        for p in m.get(c) or []:
            k = f"{p.get('n')} {p.get('v')}"
            if k not in seen:
                seen.add(k); out.append(p)
    return out


def waiting_for(A, dev, d, title):
    c = _pkgs_for(A["pendCve"], dev, d.get("cves"))
    if c:
        return c, "cve"
    mm = re.search(r"Update for ([\w.+-]+)", str(title or ""), re.I)
    if dev and mm:
        pk = mm.group(1).lower()
        n = [p for p in A["pendBy"].get(str(dev.get("id"))) or [] if str(p.get("n", "")).lower().split(".")[0] == pk or str(p.get("n", "")).lower().startswith(pk + "-")]
        if n:
            return n, "name"
    return [], ""


def next_run(A, dev, pkgs, now):
    P, cand = A["polById"], []
    patch_pol = auto_pol = covers = 0
    for dp in dev.get("policies") or []:
        p = P.get(str(dp.get("id")))
        if not p or p.get("type") != "patch":
            continue
        patch_pol += 1
        if not p.get("active") or p.get("auto") is False:
            continue
        auto_pol += 1
        ok = p.get("rule") == "all" or (p.get("rule") == "filter" and isinstance(p.get("sev"), list) and (not pkgs or any(k.get("sev") in p["sev"] for k in pkgs)))
        if not ok:
            continue
        covers += 1
        t = rules.to_ms(p.get("next"))
        if t > now:
            cand.append((t, p))
    own = rules.to_ms(dev.get("nextPatch"))
    if own > now:
        cand.append((own, None))
    cand.sort(key=lambda x: x[0])
    if cand:
        return cand[0][0], cand[0][1], ""
    if not P:
        return 0, None, "no patch window reported (patch policies not read yet: sync Automox)"
    return 0, None, ("no patch policy on this device" if not patch_pol else "patch policy inactive or not automatic" if not auto_pol else
                     "patch policy does not install this patch" if not covers else "patch policy has no next run")


def plan_classify(A, match, d, r, end, q, auto_team, now, stale_days=7):
    """App.planClassify: {b: will|blocked|manual|done, why, when, policy, approx, later, pkgs}."""
    if not auto_team:
        return {"b": "manual", "why": "team not patched by Automox"}
    if r and r.get("patchNA"):
        return {"b": "manual", "why": "cannot take an Automox agent"}
    x = match.get(d.get("asset")) or {}
    dev = x.get("dev")
    if not dev:
        return {"b": "manual", "why": "Automox match to check" if x.get("how") in ("ambiguous", "duplicate") else "no Automox agent"}
    if _pkgs_for(A["instCve"], dev, d.get("cves")):
        return {"b": "done", "why": "installed by Automox, waiting for Qualys to rescan"}
    pkgs, by = waiting_for(A, dev, d, q.get("title"))
    if not pkgs:
        return {"b": "manual", "why": "Automox has no waiting patch for it" if q.get("patchable") else "no patch exists (configuration or end of life)"}
    approx = by == "name"
    block = []
    seen = rules.to_ms(dev.get("lastSeen"))
    if not seen or now - seen > stale_days * DAY:
        block.append("agent not seen for %d days" % math.floor((now - seen) / DAY))
    if dev.get("needsReboot"):
        block.append("reboot pending")
    nxt, pol, nwhy = next_run(A, dev, pkgs, now)
    policy = pol.get("name") if pol else ""
    hard = len(block)
    from datetime import datetime, timezone
    if not nxt:
        block.append(nwhy)
    elif nxt > end:
        dt = datetime.fromtimestamp(nxt / 1000, timezone.utc)
        block.append(f"next patch run {dt.day} {dt.strftime('%b')}" + (f" ({policy})" if policy else ""))
    defs = [rules.to_ms(p.get("deferred")) for p in pkgs if rules.to_ms(p.get("deferred"))]
    if defs and min(defs) > end:
        block.append("patch deferred")
    later = bool(nxt) and nxt > end and not hard and len(block) == 1
    names = [f"{p.get('n')}" + (f" {p.get('v')}" if p.get("v") else "") for p in pkgs]
    if block:
        return {"b": "blocked", "why": ", ".join(block), "approx": approx, "when": nxt or 0, "policy": policy, "later": later, "pkgs": names}
    note = " (policy shows not compliant)" if dev.get("compliant") is False else ""
    return {"b": "will", "why": ("waiting patch matched by package name (≈)" if approx else "waiting patch names its CVE") + note, "when": nxt, "approx": approx, "policy": policy, "pkgs": names}


# ---------------------------------------------------------------- one row per fix (UI.groups)
def family_key(title):
    t = re.sub(r"\s*\((?=[^()]*\d)[^()]*\)\s*$", "", str(title or "")).strip()
    t = re.sub(r"^(Red Hat Update for .+?) security$", r"\1", t, flags=re.I)
    return t or str(title or "")


def _natkey(s):
    return [(0, int(x), "") if x.isdigit() else (1, 0, x.casefold()) for x in re.split(r"(\d+)", str(s)) if x != ""]


def groups(items, qmap, plan, now, fam=True):
    """items: [(d, F, e)] in the browser's order. Rows as the new site shows them."""
    m = {}
    for d, F, e in items:
        qid = str(d.get("qid"))
        g = m.get(qid)
        if g is None:
            q = qmap.get(qid) or {}
            c0 = (q.get("cves") or [None])[0]
            g = {"key": qid, "qid": qid, "qids": [qid], "title": q.get("title") or "QID " + qid,
                 "cve": (c0.get("id") if isinstance(c0, dict) else c0) or "", "cves": len(q.get("cves") or []), "kev": bool(q.get("kev")),
                 "exploited": rules.is_exploited(q), "epss": F["epss"], "patchable": bool(q.get("patchable")), "released": js_date_parse(q.get("patchReleased")),
                 "p": 5, "score": 0, "word": "", "why": [], "due": 0, "overdue": 0, "machines": set(), "findings": 0, "ax": {"will": 0, "blocked": 0, "manual": 0, "done": 0}}
            m[qid] = g
        if e["p"] < g["p"] or (e["p"] == g["p"] and e["score"] > g["score"]):
            g["p"], g["word"], g["why"] = e["p"], e["word"], e["why"]
        g["score"] = max(g["score"], e["score"])
        if e["due"] and (not g["due"] or e["due"] < g["due"]):
            g["due"] = e["due"]
        if e["due"] and e["due"] < now:
            g["overdue"] += 1
        g["machines"].add(d.get("asset"))
        g["findings"] += 1
        a = plan.get(d.get("asset") + "|" + qid) if plan else None
        if a:
            g["ax"][a["b"]] += 1
    out = list(m.values())
    if fam:
        by = {}
        for g in out:
            by.setdefault(family_key(g["title"]), []).append(g)
        out = []
        for k, lst in by.items():
            if len(lst) == 1:
                out.append(lst[0]); continue
            best = sorted(lst, key=lambda x: (x["p"], -x["score"]))[0]
            newest = lst[0]
            for x in lst[1:]:                      # released, newest first; equal: the title that sorts last (numeric)
                if x["released"] > newest["released"] or (x["released"] == newest["released"] and _natkey(x["title"]) > _natkey(newest["title"])):
                    newest = x
            machines = set().union(*[x["machines"] for x in lst])
            ax = {b: sum(x["ax"][b] for x in lst) for b in ("will", "blocked", "manual", "done")}
            dues = [x["due"] for x in lst if x["due"]]
            out.append({"key": "f:" + k, "family": True, "title": k, "members": sorted(lst, key=lambda x: (x["p"], -x["released"])), "newest": newest,
                        "qid": newest["qid"], "qids": [x["qid"] for x in lst], "cve": newest["cve"], "cves": newest["cves"], "kev": any(x["kev"] for x in lst),
                        "exploited": any(x["exploited"] for x in lst), "epss": max(x["epss"] or 0 for x in lst), "patchable": any(x["patchable"] for x in lst),
                        "p": best["p"], "word": best["word"], "why": best["why"], "score": max(x["score"] for x in lst), "due": min(dues) if dues else None,
                        "overdue": sum(x["overdue"] for x in lst), "machines": machines, "findings": sum(x["findings"] for x in lst), "ax": ax})
    out.sort(key=lambda g: (g["p"], -(1 if g["overdue"] > 0 else 0), -g["score"], -len(g["machines"])))
    return out


# ---------------------------------------------------------------- v4.56 the Work list's ▾ column filters
# Each column's values for a row, in words (the page's UI.wVals is the same): a row passes a column's filter when any of
# its values is ticked. Automox can have several (some machines will patch, some by hand).
WCOLS = ("p", "kind", "exploited", "team", "automox", "due", "track", "ticket", "assignee", "tstatus")
TRACK_WORDS = ("○ Not tracked", "◐ Partly tracked", "● Fully tracked")
TASK_OFF = ("excluded", "moved")                 # a ticket's machine in these states is not being tracked by it
CLOSED = ("Verified", "Cancelled", "Risk accepted")
NO_TICKET = "– No ticket"


def task_qids(t):
    src = t.get("source") if isinstance(t.get("source"), dict) else {}
    return [str(q) for q in src.get("qids") or []] or ([str(src["key"])] if src.get("kind") == "qid" and src.get("key") else [])


def task_index(tasks):
    """Open tickets by QID: {qid: [task]} (closed ones - Verified, Cancelled, Risk accepted - track nothing)."""
    by = {}
    for t in tasks:
        if t.get("status") in CLOSED:
            continue
        for q in set(task_qids(t)):
            by.setdefault(q, []).append(t)
    return by


def track_of(g, tix):
    """v4.65 who is fixing a Work list row: the open tickets with any of its QIDs and any of its machines (each with how
    many of the row's machines it has and how many it has done), and how many of the row's machines no ticket has."""
    seen, out, tracked = set(), [], set()
    for q in g.get("qids") or [g.get("qid")]:
        for t in tix.get(str(q), []):
            if t.get("id") in seen:
                continue
            seen.add(t.get("id"))
            mine = [a for a in t.get("assets") or [] if isinstance(a, dict) and a.get("name") in g["machines"] and a.get("state") not in TASK_OFF]
            if not mine:
                continue
            tracked |= {a["name"] for a in mine}
            out.append({"id": t.get("id"), "assignee": t.get("assignee") or "", "status": t.get("status") or "", "due": t.get("due") or "",
                        "n": len(mine), "done": sum(1 for a in mine if a.get("state") in ("fixed", "verified"))})
    out.sort(key=lambda x: (-x["n"], x["id"]))
    return {"tasks": out, "untracked": len(g["machines"] - tracked)}


def row_teams(g, owner):
    """v4.66 the teams of a row's machines (kept on the row: the groups are rebuilt when the data changes)."""
    if "teams" not in g:
        g["teams"] = sorted({owner.get(n) or "Unknown" for n in g["machines"]})
    return g["teams"]


def _due_ms(s):
    try:
        y, m, d = (int(x) for x in str(s)[:10].split("-"))
        import calendar
        return calendar.timegm((y, m, d, 0, 0, 0)) * 1000
    except (ValueError, TypeError):
        return 0


def ticket_p(t):
    """A ticket's priority as P1-P4 when it has one (P5 = the ticket has no P rank, e.g. an end-of-life one)."""
    r = t.get("priorityRank")
    if t.get("type") == "vuln" and isinstance(r, (int, float)) and 1 <= r <= 4:
        return int(r)
    m = re.match(r"^P([1-4])$", str(t.get("priority") or ""))
    return int(m.group(1)) if m else 5


def ticket_rows(tasks, used, team, owner, now):
    """v4.66 the one-page Work list: every ticket that is on no fix row becomes a row of its own (an end-of-life upgrade,
    a fix whose findings are gone, a machine ticket), and every closed ticket (shown only when the Ticket status filter
    asks for a closed status). `used` = ids of the open tickets already on a fix row."""
    out = []
    for t in tasks:
        if not isinstance(t, dict) or t.get("id") in used:
            continue
        live = [a for a in t.get("assets") or [] if isinstance(a, dict) and a.get("name") and a.get("state") not in TASK_OFF]
        names = {a["name"] for a in live}
        teams = sorted({owner.get(n) or "Unknown" for n in names} | ({t["team"]} if t.get("team") else set())) or ["Unknown"]
        if team != "ALL" and team not in teams:
            continue
        closed = t.get("status") in CLOSED
        due = _due_ms(t.get("due"))
        q = task_qids(t)
        src = t.get("source") if isinstance(t.get("source"), dict) else {}
        kind = "End of life" if t.get("type") == "eol" else "Fix" if q else "Machine ticket"
        out.append({"key": "t:" + str(t.get("id")), "ticketRow": True, "closedOnly": closed, "kind": kind, "title": t.get("title") or str(t.get("id")),
                    "label": src.get("label") or "", "qid": q[0] if q else "", "qids": q, "cve": "", "cves": 0, "kev": False, "exploited": False,
                    "epss": 0, "patchable": True, "p": ticket_p(t), "word": t.get("priority") or "", "why": [], "score": 0, "due": due,
                    "overdue": 1 if due and due < now and not closed and t.get("status") != "Fixed, awaiting scan" else 0,
                    "machines": names, "findings": 0, "ax": {"will": 0, "blocked": 0, "manual": 0, "done": 0}, "teams": teams,
                    "trk": {"tasks": [{"id": t.get("id"), "assignee": t.get("assignee") or "", "status": t.get("status") or "Open", "due": t.get("due") or "",
                                       "n": len(live), "done": sum(1 for a in live if a.get("state") in ("fixed", "verified")), "closed": closed}],
                            "untracked": 0}})
    return out


AX_WORDS = {"will": "⟳ Automox will patch", "blocked": "⚠ Automox blocked", "manual": "By hand", "done": "✓ Installed"}


def col_vals(g, now, plan):
    d = g.get("due") or 0
    due = "✖ Overdue" if g.get("overdue") else "No due date" if not d else "Within 7 days" if (d - now) / 86400000 <= 7 else "8–30 days" if (d - now) / 86400000 <= 30 else "Later"
    ax = [AX_WORDS[b] for b in ("will", "blocked", "manual", "done") if (g.get("ax") or {}).get(b)] if plan else []
    T = (g.get("trk") or {}).get("tasks") or []
    return {"p": ["P%d" % g["p"]], "kind": [g.get("kind") or "Fix"],
            "exploited": ["⚑ Known exploited (CISA KEV)" if g.get("kev") else "⚑ Exploited (threat intel)" if g.get("exploited") else "Not known exploited"],
            "team": list(g.get("teams") or ["Unknown"]), "automox": ax or ["– No Automox plan"], "due": [due],
            "track": [TRACK_WORDS[0] if not T else TRACK_WORDS[1] if g["trk"]["untracked"] else TRACK_WORDS[2]],
            "ticket": [str(t["id"]) for t in T] or [NO_TICKET], "assignee": [t["assignee"] or "– Unassigned" for t in T] or [NO_TICKET],
            "tstatus": [t["status"] or "Open" for t in T] or [NO_TICKET]}


def col_filter(rows, f, now, plan):
    """rows that pass every column filter in f ({col: [values]}), and per column the value counts with the OTHER filters
    applied (what the ▾ list shows). v4.66: a closed ticket's row passes only when the Ticket status filter ticks a closed
    status (its own ▾ list always counts them, so they can be ticked)."""
    f = {k: set(v) for k, v in (f or {}).items() if k in WCOLS and isinstance(v, list) and v}
    want_closed = bool(f.get("tstatus", set()) & set(CLOSED))
    V = [(g, col_vals(g, now, plan)) for g in rows]
    ok = lambda g, vs, skip: (not g.get("closedOnly") or want_closed or skip == "tstatus") and all(k == skip or vs[k] and set(vs[k]) & f[k] for k in f)
    facets = {}
    for k in WCOLS:
        c = {}
        for g, vs in V:
            if ok(g, vs, k):
                for v in vs[k]:
                    c[v] = c.get(v, 0) + 1
        facets[k] = c
    return [g for g, vs in V if ok(g, vs, None)], facets


def row_out(g):
    """A group as JSON (sets become counts)."""
    o = {k: v for k, v in g.items() if k not in ("machines", "members", "newest")}
    o["machines"] = len(g["machines"])
    if g.get("family"):
        o["members"] = [{"qid": x["qid"], "title": x["title"], "p": x["p"], "word": x["word"], "released": x["released"], "machines": len(x["machines"])} for x in g["members"]]
        o["newest"] = {"qid": g["newest"]["qid"], "title": g["newest"]["title"], "released": g["newest"]["released"]}
    return o


# ---------------------------------------------------------------- seen by (App.sources + missFor), for one machine
def missing_for(r, scan_dates, A, match, S, auto_teams, now):
    srcs = [("qualys", "Qualys", rules.num(S.get("scanStaleDays"), 0) or 30)]
    if A is not None:
        srcs.append(("automox", "Automox", rules.num(S.get("agentStaleDays"), 0) or 7))
    by, miss, exp = {}, [], 0
    for sid, label, days in srcs:
        if sid == "automox":
            team = "Unassigned" if (not r or r.get("unrecognised") or not r.get("owner") or r.get("owner") in ("Unknown", "Unrecognised")) else r.get("owner")
            if r.get("patchNA"):
                by[sid] = {"exp": False, "why": "cannot take an agent"}; continue
            if team.lower() not in auto_teams:
                by[sid] = {"exp": False, "why": "team not patched by Automox"}; continue
            x = match.get(r.get("normalizedName")) or {}
            dev = x.get("dev")
            t, none = (rules.to_ms(dev.get("lastSeen")), "") if dev else (0, "no agent")
        else:
            t, none = rules.to_ms(scan_dates.get(r.get("normalizedName")) or r.get("lastScan")), ""
        exp += 1
        cut = now - days * DAY
        gone = t < cut if t else rules.to_ms(r.get("lastSeen")) < cut
        by[sid] = {"exp": True, "t": t, "none": none, "miss": gone, "label": label}
        if gone:
            miss.append(sid)
    return {"miss": miss, "all": bool(miss) and len(miss) == exp, "by": by}
