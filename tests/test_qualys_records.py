"""v4.62 a machine's Qualys records weighed against each other (server/qualys.py record_rules; the page's
App.qxRecordRules applies the same rules and golden checks it gives the same answers). No network.
Runs without a server: python3 tests/test_qualys_records.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import qualys  # noqa: E402

fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)[:400]))
    fails += 0 if cond else 1


# the same cases are in tests/golden/probe.js (App.qxRecordRules)
CASES = [
    ([("a", "Cloud Agent", "2026-11-30T10:00:00Z"), ("a", "Cloud Agent", "2026-08-04T10:00:00Z")], [(False, False), (True, True)]),
    ([("b", "Cloud Agent", "2026-11-30T10:00:00Z"), ("b", "IP", "2026-11-04T10:00:00Z")], [(False, False), (False, True)]),
    ([("c", "Cloud Agent", "2026-11-30T10:00:00Z"), ("c", "IP", "2026-11-25T10:00:00Z")], [(False, False), (False, False)]),
    ([("d", "IP", "2026-11-30T10:00:00Z"), ("d", "IP", "2026-06-01T10:00:00Z")], [(False, False), (False, True)]),
    ([("e", "Cloud Agent", "2026-11-30T10:00:00Z"), ("e", "Cloud Agent", "")], [(False, False), (False, False)]),
    ([("f", "AGENT", "2026-11-30T10:00:00Z"), ("f", "AGENT", "2026-10-20T10:00:00Z"), ("g", "Cloud Agent", "2026-08-01T10:00:00Z")], [(False, False), (True, True), (False, False)]),
]
names = ["a left-over agent record (117 days older): not counted and older",
         "an IP record 26 days older than the agent: counted, marked older",
         "an IP record 5 days older: current",
         "two IP records, one 6 months older: older, never 'left over' (only agent records are)",
         "a record with no scan date: never judged",
         "another machine's records never count against this one; AGENT is an agent too"]
for (recs, want), name in zip(CASES, names):
    got = [(r["dead"], r["old"]) for r in qualys.record_rules([{"n": n, "track": t, "scan": s} for n, t, s in recs])]
    check("rules: " + name, got == want, got)
check("rules: thresholds are 30 days (left over) and 14 days (older)", (qualys.DEAD_DAYS, qualys.OLD_DAYS) == (30, 14))

print("\n%d failed" % fails if fails else "\nall passed")
sys.exit(1 if fails else 0)
