"""v4.60 Qualys evidence (server/qualys.py): reading the RESULTS text from a Host List Detection reply, matching Qualys
hosts to machines, the 4-hour keep, Refresh, the hourly budget and the page cap. Made-up replies; no network.
Runs without a server: python3 tests/test_qualys_evidence.py"""
import os
import sys
import xml.etree.ElementTree as ET

os.environ.setdefault("QUALYS_API_URL", "https://qualysapi.example.invalid")
os.environ.setdefault("QUALYS_USERNAME", "test")
os.environ.setdefault("QUALYS_PASSWORD_B64", "dGVzdA==")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import qualys  # noqa: E402

fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)[:400]))
    fails += 0 if cond else 1


def reply(hosts, next_id=None):
    h = "".join(f"""<HOST><ID>{hid}</ID><ASSET_ID>{a}</ASSET_ID><IP>{ip}</IP><DNS>{dns}</DNS><LAST_SCAN_DATETIME>2026-12-01T10:00:00Z</LAST_SCAN_DATETIME><DETECTION_LIST>{''.join(
        f"<DETECTION><QID>{q}</QID><TYPE>Confirmed</TYPE><PORT>{port}</PORT><PROTOCOL>TCP</PROTOCOL><STATUS>{st}</STATUS><LAST_FOUND_DATETIME>2026-12-01T10:00:00Z</LAST_FOUND_DATETIME><RESULTS><![CDATA[{res}]]></RESULTS></DETECTION>"
        for q, port, st, res in dets)}</DETECTION_LIST></HOST>""" for hid, a, ip, dns, dets in hosts)
    w = f"<WARNING><CODE>1980</CODE><URL>https://x/api/2.0/fo/asset/host/vm/detection/?action=list&amp;id_min={next_id}</URL></WARNING>" if next_id else ""
    return ET.fromstring(f"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>{h}</HOST_LIST>{w}</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>")


r = qualys.parse_evidence(reply([("11", "901", "10.0.0.1", "web1.corp.local", [("106410", "", "Active", "8.0.34\r\n%programfiles%\\dotnet\\8.0.34"),
                                                                                  ("106410", "443", "Re-Opened", "second"), ("90007", "", "New", "x" * 5000)])]))
h = r["11"]
check("read: each finding's text, line ends tidied", h["d"]["106410"][0]["text"] == "8.0.34\n%programfiles%\\dotnet\\8.0.34", h["d"]["106410"][0])
check("read: two findings of one QID (different ports) both kept, with port, protocol and status", [(x["port"], x["proto"], x["status"]) for x in h["d"]["106410"]] == [("", "tcp", "ACTIVE"), ("443", "tcp", "REOPENED")])
check("read: long text cut to EV_TEXT and marked", len(h["d"]["90007"][0]["text"]) == qualys.EV_TEXT and h["d"]["90007"][0]["cut"] is True)
check("read: host name, IP, asset id and last scan", (h["n"], h["ip"], h["a"], h["scan"]) == ("web1.corp.local", "10.0.0.1", "901", "2026-12-01T10:00:00Z"))

reg = [{"normalizedName": "web1", "assetId": 901, "ipv4Address": "10.0.0.1"}, {"normalizedName": "db1", "assetId": None, "ipv4Address": "10.0.0.2"},
       {"normalizedName": "app1", "ipv4Address": "10.0.0.3"}, {"normalizedName": "app2", "ipv4Address": "10.0.0.3"}]
hosts = [{"id": "1", "a": "901", "n": "renamed.corp.local", "ip": "10.9.9.9"}, {"id": "2", "a": "", "n": "DB1.corp.local", "ip": ""},
         {"id": "3", "a": "", "n": "", "ip": "10.0.0.3"}, {"id": "4", "a": "777", "n": "nobody", "ip": "10.0.0.9"}, {"id": "5", "a": "", "n": "", "ip": "10.0.0.2"}]
m = qualys.match_hosts(reg, hosts, lambda n: n.lower().removesuffix(".corp.local"))
check("match: asset id first, then the name, then a unique IP; a shared IP or an unknown host is not guessed", m == {"1": "web1", "2": "db1", "5": "db1"}, m)

calls = []


def fake_vm(path, params, what, count=True):
    calls.append(dict(params, count=count))
    if params.get("ids") == "1":
        return reply([("1", "901", "", "", [("106410", "", "Active", "evidence")])])
    pages = {None: ("1", "200"), "200": ("2", "300"), "300": ("3", None)}
    hid, nxt = pages[params.get("id_min")]
    return reply([(hid, "", "", "", [("106410", "", "Active", "page " + hid)])], nxt)


qualys.vm = fake_vm
res, at, cached, more = qualys.evidence(host_ids=["1"])
check("ask: one machine is one call, open findings only, with the RESULTS text, outside the sync's budget", len(calls) == 1 and calls[0]["ids"] == "1" and calls[0]["show_results"] == 1
      and calls[0]["status"] == "New,Active,Re-Opened" and calls[0]["count"] is False and res["1"]["d"]["106410"][0]["text"] == "evidence" and not cached, calls)
res2, at2, cached2, _ = qualys.evidence(host_ids=["1"])
check("keep: asked again, the kept answer, no call", cached2 and at2 == at and len(calls) == 1)
res3, _, cached3, _ = qualys.evidence(host_ids=["1"], refresh=True)
check("keep: Refresh within 10 minutes still uses the kept answer", cached3 and len(calls) == 1)
qualys._ev["cache"][(("1",), ())] = (res, at - qualys.EV_REFRESH - 1, False)
qualys.evidence(host_ids=["1"], refresh=True)
check("keep: Refresh after 10 minutes asks Qualys again", len(calls) == 2)
calls.clear()
res, _, _, more = qualys.evidence(qids=["106410"])
check("ask: one fix follows Qualys's pages and merges the hosts", len(calls) == 3 and sorted(res) == ["1", "2", "3"] and not more and calls[0]["qids"] == "106410", [c.get("id_min") for c in calls])
calls.clear()
old = qualys.EV_PAGES
qualys.EV_PAGES = 2
qualys._ev["cache"].clear()
res, _, _, more = qualys.evidence(qids=["106410"])
check("ask: stops at the page cap and says there are more", len(calls) == 2 and more is True)
qualys.EV_PAGES = old
qualys._ev["cache"].clear()
qualys._ev["calls"] = [qualys.time.time()] * qualys.EV_CALLS
try:
    qualys.evidence(host_ids=["1"])
    check("budget: the hourly evidence allowance is kept", False)
except qualys.QxError as e:
    check("budget: the hourly evidence allowance is kept, with a clear message", e.kind == "rate" and "an hour" in str(e), e)
qualys._ev["calls"] = []
try:
    qualys.evidence()
    check("ask: nothing to ask is refused", False)
except qualys.QxError as e:
    check("ask: nothing to ask is refused", e.kind == "data")

print("\n%d failed" % fails if fails else "\nall passed")
sys.exit(1 if fails else 0)
