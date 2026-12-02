"""v4.48 CVE Lookup (server/cve.py): the cases the golden fixture does not have (Qualys "Fixed" findings, a QID known only
from its findings, a risk-accepted machine and an accepted finding, machines not scanned lately or never, a retired
machine), on a small made-up estate. Runs without a server: python3 tests/test_cve.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import cve    # noqa: E402
import rules  # noqa: E402

NOW = 1795780800000           # 27 Nov 2026 12:00 UTC, the golden clock
fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)))
    fails += 0 if cond else 1


def reg(n, **k):
    return {"normalizedName": n, "originalName": n.upper(), "owner": "Ops", "status": "Approved", "exposure": "Internal", **k}


register = [reg("a", tier=1), reg("b", lastScan="2026-09-01T00:00:00Z"), reg("c", riskStatus="Risk Accepted"), reg("e"), reg("r", status="Retired"),
            reg("x", owner="Other")]
dets = [
    {"k": "a|1|tcp|0", "asset": "a", "qid": "1", "status": "ACTIVE", "sev": 5, "first": "2026-10-01T00:00:00Z", "cves": ["CVE-2026-0001"]},
    {"k": "a|2|tcp|0", "asset": "a", "qid": "2", "status": "ACTIVE", "sev": 3, "first": "2026-09-01T00:00:00Z", "cves": ["cve-2026-0001", "CVE-2026-0002"]},
    {"k": "b|1|tcp|0", "asset": "b", "qid": "1", "status": "Fixed", "sev": 5, "cves": ["CVE-2026-0001"]},
    {"k": "c|1|tcp|0", "asset": "c", "qid": "1", "status": "ACTIVE", "sev": 5, "cves": ["CVE-2026-0001"]},
    {"k": "e|1|tcp|0", "asset": "e", "qid": "1", "status": "ACTIVE", "sev": 5, "cves": ["CVE-2026-0001"]},
    {"k": "r|1|tcp|0", "asset": "r", "qid": "1", "status": "ACTIVE", "sev": 5, "cves": ["CVE-2026-0001"]},
    {"k": "x|1|tcp|0", "asset": "x", "qid": "1", "status": "ACTIVE", "sev": 5, "cves": ["CVE-2026-0001"]},
]
acc = [{"id": "RA-1", "asset": "c", "status": "Risk Accepted", "scope": "machine", "expDate": "2026-12-10"},
       {"id": "RA-2", "asset": "e", "status": "Risk Accepted", "scope": "finding", "qids": ["1"], "expDate": "2027-06-01"}]
D = {"register": register, "acceptances": acc, "S": rules.status_settings({}), "sla": rules.sla({}), "statusStored": {}, "org": {}, "risk": {}, "model": {},
     "links": {}, "scans": {"a": "2026-11-20T00:00:00Z"}, "kevInfo": {"CVE-2026-0001": {"added": "2026-11-01"}},
     "qmap": {"1": {"qid": "1", "title": "Check one", "patchable": True, "cves": [{"id": "CVE-2026-0001"}]}}, "dets": dets}

check("cve_ids picks CVE numbers out of any text, upper case, once each",
      cve.cve_ids("see cve-2024-6387 and CVE-2024-6387, CVE-2023-44487.") == ["CVE-2024-6387", "CVE-2023-44487"])
C = cve.lookup(D, None, rules.annotate(D, NOW), ["CVE-2026-0001"], "Ops", NOW)
names = [x["name"] for x in C["list"]]
check("only the team's open, counted machines are listed (not accepted, retired, fixed or another team's)", names == ["a"], names)
check("a QID known only from its findings is found too, and listed in catalogue-then-findings order", C["qids"] == ["1", "2"] and C["list"][0]["qids"] == ["1", "2"], C["qids"])
check("the CVEs a machine has: only the ones looked up", sorted(C["list"][0]["cves"]) == ["CVE-2026-0001"], C["list"][0]["cves"])
check("a machine fixed in Qualys with nothing still open counts as already fixed", C["fixed"] == 1, C["fixed"])
check("hidden: one risk-accepted machine, one accepted finding, the machine acceptance ends within 30 days",
      C["hidden"] == {"machines": 1, "findings": 1, "expiring": 1}, C["hidden"])
check("per CVE: two hidden machines (the accepted machine and the accepted finding's)", C["per"][0]["hid"] == 2 and C["per"][0]["machines"] == 1, C["per"])
check("could have it without showing: one not scanned for over 30 days, one never (accepted machine left out)", (C["stale"], C["never"]) == (1, 1), (C["stale"], C["never"]))
check("without Automox: the state says so", C["list"][0]["state"]["b"] == "unknown" and not C["ax"], C["list"][0]["state"])
check("the KEV entry is given for the CVE", C["kev"] == {"CVE-2026-0001": {"added": "2026-11-01"}}, C["kev"])
check("the worst priority of the machine's findings", C["list"][0]["p"] == min(f["p"] for f in rules.annotate(D, NOW)[0] if f["asset"] == "a"), C["list"][0]["p"])
A = cve.lookup(D, None, rules.annotate(D, NOW), ["CVE-2026-0001"], "ALL", NOW)
check("all teams: the other team's machine is listed too", sorted(x["name"] for x in A["list"]) == ["a", "x"], [x["name"] for x in A["list"]])
N = cve.lookup(D, None, rules.annotate(D, NOW), ["CVE-2000-0001"], "ALL", NOW)
check("a CVE nobody has: no checks, no machines", N["qids"] == [] and N["list"] == [] and N["per"][0]["machines"] == 0, N["per"])
out = cve.row_out(C["list"][0])
check("a row as the page gets it: Qualys name, team, tier", (out["originalName"], out["team"], out["tier"]) == ("A", "Ops", 1), out)

# With Automox: a machine Automox lists that Qualys has not flagged, a device not in the register, a team Automox does not patch
import work  # noqa: E402
raw = {"devices": [{"id": 1, "name": "a", "lastSeen": "2026-11-27T00:00:00Z", "policies": []},
                   {"id": 2, "name": "b", "lastSeen": "2026-11-27T00:00:00Z", "policies": [{"id": 9}]},
                   {"id": 3, "name": "zzz", "lastSeen": "2026-11-27T00:00:00Z", "policies": []},
                   {"id": 4, "name": "c", "lastSeen": "2026-11-27T00:00:00Z", "policies": []}],
       "pending": [{"d": 1, "n": "openfoo", "v": "1.2", "cves": ["CVE-2026-0001"], "sev": "critical"},
                   {"d": 2, "n": "openfoo", "v": "1.2", "cves": ["CVE-2026-0001"], "sev": "critical"},
                   {"d": 3, "n": "openfoo", "v": "1.3", "cves": ["CVE-2026-0001"], "sev": "critical"},
                   {"d": 4, "n": "openfoo", "v": "1.2", "cves": ["CVE-2026-0001"], "sev": "critical"}],
       "installed": [], "policies": [{"id": 9, "type": "patch", "active": True, "auto": True, "rule": "all", "next": "2026-11-29T22:00:00Z", "name": "Weekly"}]}
A = work.ax_index(raw)
A["match"] = work.ax_match(A, register, {}, [".local"])
X = cve.lookup(D, A, rules.annotate(D, NOW), ["CVE-2026-0001"], "ALL", NOW)
check("Automox: the waiting patch on a machine Qualys has not flagged, with its next run", [(a["name"], a["when"]) for a in X["axOnly"]] == [("b", rules.to_ms("2026-11-29T22:00:00Z"))], X["axOnly"])
check("Automox: a device not in the register is listed apart (all teams only)", [a["name"] for a in X["axUnmatched"]] == ["zzz"], X["axUnmatched"])
Y = cve.lookup(D, A, rules.annotate(D, NOW), ["CVE-2026-0001"], "Ops", NOW)
check("Automox: never listed for one team", Y["axUnmatched"] == [], Y["axUnmatched"])
a = next(x for x in X["list"] if x["name"] == "a")
check("a team Automox does not patch: fix by hand, saying Automox has the patch", a["state"]["b"] == "manual" and a.get("axAvail") and "Automox has the patch" in a["state"]["why"] and a["pkgs"] == ["openfoo 1.2"], a["state"])
check("the one-line Automox answer counts the machine's own waiting patch", X["per"][0]["axA"]["yes"] >= 1 and X["per"][0]["axA"]["extra"] == 1 and X["per"][0]["axA"]["unm"] == 1, X["per"][0]["axA"])
check("an accepted machine Automox lists is still hidden, not listed", "c" not in [x["name"] for x in X["axOnly"]] and X["hidden"]["machines"] == 1, X["hidden"])
D2 = {**D, "statusStored": {"automoxTeams": ["Ops"]}}
Z = cve.lookup(D2, A, rules.annotate(D2, NOW), ["CVE-2026-0001"], "Ops", NOW)
z = Z["list"][0]
check("a team Automox patches, no patch policy on the device: blocked, saying why", (z["state"]["b"], z["state"].get("why")) == ("blocked", "no patch policy on this device"), z["state"])
raw2 = {**raw, "devices": [{**raw["devices"][0], "policies": [{"id": 9}]}] + raw["devices"][1:]}
A2 = work.ax_index(raw2)
A2["match"] = work.ax_match(A2, register, {}, [".local"])
w = cve.lookup(D2, A2, rules.annotate(D2, NOW), ["CVE-2026-0001"], "Ops", NOW)["list"][0]
check("with the weekly policy: Automox will patch at its next run (within 7 days)", (w["state"]["b"], w["state"].get("when"), w["state"].get("policy")) == ("will", rules.to_ms("2026-11-29T22:00:00Z"), "Weekly"), w["state"])
L = cve.lookup(D2, A2, rules.annotate(D2, NOW), ["CVE-2026-0001"], "Ops", NOW - 7 * rules.DAY)["list"][0]
check("a run after the next 7 days: will patch later, not blocked", L["state"]["b"] == "later" and "after the next 7 days" in L["state"]["why"], L["state"])

# v4.49 Watched CVEs: the points, machine by machine progress, auto-close and the target date (server/cvewatch.py)
import cvewatch  # noqa: E402
live = {r["normalizedName"] for r in register if r.get("status") != "Retired"}
H = 3600000
p = {"cve": "CVE-2026-0001", "note": "sprint 12", "target": "2026-12-15", "by": "dj", "at": cvewatch.iso(NOW), "hist": []}
C0 = cve.lookup(D, None, rules.annotate(D, NOW), ["CVE-2026-0001"], "ALL", NOW)
check("pinning records the first point and every machine open then", cvewatch.point(p, C0, NOW, "pin", live) and p["hist"][-1]["open"] == 2 and sorted(p["m"]) == ["a", "x"] and p["mFrom"] == p["at"], p)
check("the same answer an hour later adds no point", not cvewatch.point(p, C0, NOW + H, "sync", live) and len(p["hist"]) == 1, p["hist"])
check("the same answer a day later adds one (the trend shows the days)", cvewatch.point(p, C0, NOW + 21 * H, "sync", live) and len(p["hist"]) == 2, p["hist"])
# a is fixed, x is risk-accepted, b picks it up
dets2 = [dict(d) for d in dets]
dets2[0]["status"] = dets2[1]["status"] = "Fixed"
dets2.append({"k": "b|1|tcp|0", "asset": "b", "qid": "1", "status": "ACTIVE", "sev": 5, "cves": ["CVE-2026-0001"]})
reg2 = [dict(r, riskStatus="Risk Accepted") if r["normalizedName"] == "x" else r for r in register]
D3 = {**D, "dets": dets2, "register": reg2}
T1 = NOW + 2 * 86400000
C1 = cve.lookup(D3, None, rules.annotate(D3, T1), ["CVE-2026-0001"], "ALL", T1)
check("after the sync: the change is recorded", cvewatch.point(p, C1, T1, "sync", live) and p["hist"][-1]["open"] == 1, p["hist"][-1])
check("machine by machine: a fixed (with the day), x risk accepted, b new", (p["m"]["a"].get("out"), p["m"]["a"].get("why"), p["m"]["x"].get("why"), p["m"]["b"].get("in")) == (cvewatch.iso(T1), "fixed", "accepted", cvewatch.iso(T1)), p["m"])
regm = {r["normalizedName"]: r for r in reg2}
P = cvewatch.progress(p, C1, regm, "ALL")
check("the sprint view: 2 at the start, a fixed, x gone otherwise, b new", (P["atStart"], [(g["name"], g["why"]) for g in P["gone"]], P["new"]) == (2, [("x", "accepted"), ("a", "fixed")], ["b"]), P)
P2 = cvewatch.progress(p, C1, regm, "Other")
check("the sprint view for one team: only its machines", (P2["atStart"], [g["name"] for g in P2["gone"]], P2["new"]) == (1, ["x"], []), P2)
check("the trend for a team, from each point's team counts", cvewatch.trend(p, "Ops") == [1] and cvewatch.trend(p, "ALL") == [2, 1], (cvewatch.trend(p, "Ops"), cvewatch.trend(p, "ALL")))
# a comes back
dets3 = [dict(d) for d in dets2]; dets3[0]["status"] = "ACTIVE"
D4 = {**D3, "dets": dets3}
T2 = T1 + 86400000
cvewatch.point(p, cve.lookup(D4, None, rules.annotate(D4, T2), ["CVE-2026-0001"], "ALL", T2), T2, "sync", live)
check("a machine open again after it was fixed: back in, marked as back", "out" not in p["m"]["a"] and p["m"]["a"].get("back") == cvewatch.iso(T2), p["m"]["a"])
st = cvewatch.status(p, C1, T1)
check("the target date: not patched by Automox before then = at risk, in words", st["k"] == "a" and st["w"].startswith("⚠ At risk: 1"), st)
check("after the target date: missed", cvewatch.status(p, C1, rules.to_ms("2026-12-16T00:00:00Z"))["w"] == "✖ Missed: 1 still open")
# nothing open for 7 days: closes itself
q = {"cve": "CVE-2000-0001", "at": cvewatch.iso(NOW), "hist": []}
CN = cve.lookup(D, None, rules.annotate(D, NOW), ["CVE-2000-0001"], "ALL", NOW)
cvewatch.point(q, CN, NOW, "pin", live)
cvewatch.point(q, CN, NOW + 6 * 86400000, "sync", live)
check("no machine for 6 days: still open", not q.get("closedAt") and q.get("clearSince") == cvewatch.iso(NOW), q)
cvewatch.point(q, CN, NOW + 7 * 86400000 + H, "sync", live)
check("no machine for over 7 days: closes itself, saying why", q.get("closedBy") == "automatic" and "7 days" in q.get("closeWhy", ""), q)
check("cleared, in words", cvewatch.status(q, CN, NOW)["w"].startswith("✓ Cleared"))
old = {"cve": "CVE-2026-0001", "at": "2026-11-01T00:00:00.000Z", "hist": [{"t": "2026-11-01T00:00:00.000Z", "open": 5, "byTeam": {"Ops": 5}}]}
cvewatch.point(old, C0, NOW, "sync", live)
P3 = cvewatch.progress(old, C0, {r["normalizedName"]: r for r in register}, "ALL")
check("a pin from before v4.49: machine by machine from the server's first look, those machines count as the start, not new", old["mFrom"] == cvewatch.iso(NOW) and P3["atStart"] == 2 and P3["new"] == [], (old.get("mFrom"), P3))
print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
