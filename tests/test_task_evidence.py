"""v4.63 Qualys evidence kept with a task: when it is taken (assigned / re-assigned), for which machines (still to fix) and
QIDs (the task's), and what is kept. server/qualys.py, no network: Qualys is a stand-in function.
Runs without a server: python3 tests/test_task_evidence.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import qualys  # noqa: E402

fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)[:400]))
    fails += 0 if cond else 1


T = lambda **k: {"id": "TASK-0001", "status": "Open", "assignee": "", "source": {"kind": "qid", "key": "100", "qids": ["100", "200"]},
                 "assets": [{"name": "a", "state": "open"}, {"name": "b", "state": "fixed"}, {"name": "c", "state": "open"}, {"name": "d", "state": "excluded"}], **k}
et = qualys.evidence_trigger
check("trigger: made with an assignee -> assigned", et(None, T(assignee="ann")) == "assigned")
check("trigger: made without one -> none", et(None, T()) is None)
check("trigger: given one -> assigned", et(T(), T(assignee="ann")) == "assigned")
check("trigger: someone else -> reassigned", et(T(assignee="ann"), T(assignee="bob")) == "reassigned")
check("trigger: same person (any other edit) -> none", et(T(assignee="ann"), T(assignee="ann", due="2027-01-01")) is None)
check("trigger: unassigned -> none", et(T(assignee="ann"), T()) is None)
check("trigger: closed or cancelled -> none", et(None, T(assignee="ann", status="Cancelled")) is None and et(T(), T(assignee="ann", status="Verified")) is None)
check("QIDs: the source's, else its key; none for an OS task", qualys.task_qids(T()) == ["100", "200"] and qualys.task_qids(T(source={"kind": "qid", "key": "7"})) == ["7"]
      and qualys.task_qids(T(source={"kind": "os", "key": "Windows Server 2012"})) == [])
check("machines: only those still to fix", qualys.task_todo(T()) == ["a", "c"])

calls = []


def fetch(h, q):
    calls.append((sorted(h), q))
    return ({"h1": {"scan": "2026-12-01T00:00:00Z", "d": {"100": [{"port": "", "proto": "", "status": "Active", "last": "x", "text": "v 1.2", "cut": False}]}},
             "h2": {"scan": "", "d": {"200": [{"text": "should not be kept"}]}}}, 0, False, False)


doc = qualys.task_evidence(T(assignee="ann"), {"h1": "a", "h2": "b", "h3": "zz"}, fetch, "assigned", "boss")
check("asks Qualys once, for the hosts of machines still to fix and the task's QIDs", calls == [(["h1"], ["100", "200"])], calls)
check("keeps each machine's findings; a fixed machine's never", list(doc["machines"]) == ["a"] and doc["machines"]["a"]["d"]["100"][0]["text"] == "v 1.2", doc)
check("lists machines Qualys does not know", doc["missing"] == ["c"], doc)
check("records why, for whom and by whom", (doc["why"], doc["assignee"], doc["by"], doc["asked"]) == ("assigned", "ann", "boss", 2), doc)
calls.clear()
d2 = qualys.task_evidence(T(assignee="ann"), {"h9": "zz"}, fetch)
check("nothing asked when no machine is in the last sync", calls == [] and d2["machines"] == {} and "sync" in d2.get("note", ""), d2)
d3 = qualys.task_evidence(T(assignee="ann", source={"kind": "os"}), {"h1": "a"}, fetch)
check("nothing asked when the task has no QIDs", calls == [] and d3.get("note") == "no QIDs", d3)

print("\n%d failed" % fails if fails else "\nall passed")
sys.exit(1 if fails else 0)
