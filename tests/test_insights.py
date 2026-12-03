"""v4.61 Red Hat Insights (server/insights.py): reading Red Hat's answers, the sync's calls and paging, matching systems
to machines, check-in words and the Qualys comparison. Made-up answers; no network.
Runs without a server: python3 tests/test_insights.py"""
import os
import sys

os.environ["INSIGHTS_OFFLINE_TOKEN"] = "test-token"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import insights  # noqa: E402

fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)[:400]))
    fails += 0 if cond else 1


H = lambda i, fqdn, ips, seen="2026-12-01T10:00:00Z": {"id": i, "fqdn": fqdn, "display_name": fqdn.split(".")[0].upper(), "ip_addresses": ips,
                                                     "last_check_in": seen, "stale_timestamp": "2026-12-02T10:00:00Z",
                                                     "system_profile": {"operating_system": {"name": "RHEL", "major": 9, "minor": 4}}}
h = insights.norm_host(H("a1", "Web1.corp.local", ["10.0.0.1", "fe80::1", "127.0.0.1"]))
check("read host: id, lower-case FQDN, display name, IPv4 only (no loopback), check-in, OS", (h["id"], h["fqdn"], h["name"], h["ips"], h["seen"], h["os"]) == ("a1", "web1.corp.local", "WEB1", ["10.0.0.1"], "2026-12-01T10:00:00Z", "RHEL 9.4"), h)
a = insights.norm_advisory({"type": "advisory", "attributes": {"id": "RHSA-2026:1234", "advisory_type_name": "security", "severity_name": "Important", "reboot_required": True, "cve_count": 3, "synopsis": "Important: kernel security update", "public_date": "2026-11-20T00:00:00Z", "status": "Installable"}})
check("read advisory: id, type, severity, reboot, CVE count, synopsis, date", (a["id"], a["type"], a["sev"], a["reboot"], a["cves"], a["syn"], a["date"]) == ("RHSA-2026:1234", "security", "Important", True, 3, "Important: kernel security update", "2026-11-20"), a)
c = insights.norm_cve({"id": "cve-2026-1111", "type": "cve", "attributes": {"impact": "Important", "cvss3_score": "7.8", "known_exploit": True, "advisories_list": ["RHSA-2026:1234"], "remediation": 1, "status": "Not reviewed", "first_reported": "2026-11-21T00:00:00Z"}})
check("read CVE: id upper-case, impact, CVSS, known exploit, advisories", (c["id"], c["impact"], c["cvss"], c["kev"], c["adv"]) == ("CVE-2026-1111", "Important", "7.8", True, ["RHSA-2026:1234"]), c)

calls = []
INV = [H("a1", "web1.corp.local", ["10.0.0.1"]), H("a2", "db1.corp.local", ["10.0.0.2"]), H("a3", "new9.corp.local", ["10.0.0.9"])]


def fake_get(path, params=None):
    calls.append((path, dict(params or {})))
    if path == "/api/inventory/v1/hosts":
        p = params["page"]
        return {"total": 3, "page": p, "results": INV[(p - 1) * 2:p * 2]}
    if path == "/api/patch/v3/export/systems":
        return [{"id": "a1", "installable_rhsa_count": 1}, {"id": "a2", "installable_rhsa_count": 0}]
    if path == "/api/vulnerability/v1/systems":
        return {"data": [{"id": "a1", "attributes": {"cve_count": 2, "opt_out": False}}, {"id": "a3", "attributes": {"cve_count": 1, "opt_out": True}}], "meta": {"total_items": 2}}
    if path.endswith("/advisories"):
        return [{"id": "RHSA-2026:1234", "attributes": {"severity_name": "Important", "reboot_required": True, "cve_count": 2}}] if "/a1/" in path else []
    if path.endswith("/cves"):
        return {"data": [{"id": "CVE-2026-1111", "attributes": {"advisories_list": ["RHSA-2026:1234"]}}, {"id": "CVE-2026-2222", "attributes": {"advisories_list": []}}]}
    raise AssertionError(path)


insights.get = fake_get
systems, warnings = insights.fetch_all()
by = {s["id"]: s for s in systems}
check("sync: Inventory read page by page until the total", [c[1].get("page") for c in calls if c[0] == "/api/inventory/v1/hosts"] == [1, 2] and len(systems) == 3, calls[:3])
check("sync: advisories only for systems Patch knows, CVEs only for systems Vulnerability knows and not opted out",
      sorted(c[0] for c in calls if c[0].endswith(("/advisories", "/cves"))) == ["/api/patch/v3/export/systems/a1/advisories", "/api/patch/v3/export/systems/a2/advisories", "/api/vulnerability/v1/systems/a1/cves"], calls)
check("sync: each system keeps its advisories and CVEs (with the advisory that fixes each)", by["a1"]["adv"][0]["id"] == "RHSA-2026:1234" and [x["id"] for x in by["a1"]["cves"]] == ["CVE-2026-1111", "CVE-2026-2222"] and by["a1"]["cves"][0]["adv"] == ["RHSA-2026:1234"] and by["a3"]["cves"] == [] and not warnings, by["a1"])


def boom(path, params=None):
    if path.endswith("/advisories") and "/a2/" in path:
        raise insights.RhError("http", "Red Hat answered 500")
    return fake_get(path, params)


insights.get = boom
systems, warnings = insights.fetch_all()
check("sync: one system that cannot be read is a warning, not a failed sync", len(systems) == 3 and warnings and "could not be read" in warnings[0], warnings)


def refused(path, params=None):
    raise insights.RhError("auth", "Red Hat refused the token")


insights.get = refused
try:
    insights.fetch_all()
    check("sync: a refused token stops the sync", False)
except insights.RhError as e:
    check("sync: a refused token stops the sync with the reason", e.kind == "auth")

reg = [{"normalizedName": "web1", "ipv4Address": "10.0.0.1"}, {"normalizedName": "db1-prod", "ipv4Address": "10.0.0.2"},
       {"normalizedName": "app1", "ipv4Address": "10.0.0.5"}, {"normalizedName": "app1.other", "ipv4Address": "10.0.0.6"}, {"normalizedName": "lone.corp.example"}]
S = [{"id": "s1", "fqdn": "web1.corp.local", "name": "WEB1", "ips": []}, {"id": "s2", "fqdn": "x.corp.local", "name": "x", "ips": ["10.0.0.2"]},
     {"id": "s3", "fqdn": "app1.dmz.example", "name": "app1.dmz.example", "ips": []}, {"id": "s4", "fqdn": "lone.corp.local", "name": "lone", "ips": []}]
m = insights.match(reg, S, lambda n: n.lower().removesuffix(".corp.local"))
check("match: by name (site's name rule), then a unique short name, then a unique IP; an ambiguous short name is not guessed",
      {k: v["id"] for k, v in m.items()} == {"web1": "s1", "db1-prod": "s2", "lone.corp.example": "s4"}, {k: v["id"] for k, v in m.items()})

now = insights.datetime(2026, 12, 3, 12, tzinfo=insights.timezone.utc).timestamp() * 1000
check("check-in words: not registered, today, days ago, not for over a week", [insights.checkin_state(x, now)[0] for x in (None, {"seen": "2026-12-03T09:00:00Z"}, {"seen": "2026-12-01T09:00:00Z"}, {"seen": "2026-11-20T09:00:00Z"})]
      == ["✖ Not registered in Insights", "✓ Checked in today", "✓ Checked in 2 days ago", "⚠ Not checked in for 13 days"])
cmp_ = insights.compare({"cve-1", "CVE-2"}, {"cves": [{"id": "CVE-2"}, {"id": "CVE-3"}]})
check("compare: both, Qualys only, Insights only", cmp_ == {"both": ["CVE-2"], "qOnly": ["CVE-1"], "iOnly": ["CVE-3"]}, cmp_)
check("is RHEL: Red Hat names, not CentOS or SUSE", [insights.is_rhel(x) for x in ("Red Hat Enterprise Linux Server 7.9", "RHEL 9", "CentOS 7", "SUSE 15")] == [True, True, False, False])

print("\n%d failed" % fails if fails else "\nall passed")
sys.exit(1 if fails else 0)
