"""v4.53 Microsoft Security Update Guide (server/msrc.py): reading Microsoft's month documents and matching a machine's
OS, as Qualys writes it, to Microsoft's product names. Made-up documents in Microsoft's format; no network.
Runs without a server: python3 tests/test_msrc.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import msrc  # noqa: E402

fails = 0


def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)[:400]))
    fails += 0 if cond else 1


NAMES = {"1": "Windows Server 2019", "2": "Windows Server 2019 (Server Core installation)", "3": "Windows Server 2022",
         "4": "Windows 10 Version 22H2 for x64-based Systems", "5": "Windows 10 Version 22H2 for 32-bit Systems",
         "6": "Windows 11 Version 23H2 for x64-based Systems", "7": "Windows 11 Version 24H2 for x64-based Systems",
         "8": "Windows 11 version 21H2 for x64-based Systems", "9": "Windows Server 2012 R2", "10": "Windows Server 2012",
         "11": "Windows Server 2022, 23H2 Edition (Server Core installation)", "12": "Microsoft Office 2019 for 64-bit editions"}


def fix(kb, pids, build="", restart="Yes", sub="Security Update"):
    return {"Type": 2, "Description": {"Value": kb}, "ProductID": pids, "FixedBuild": build, "RestartRequired": {"Value": restart}, "SubType": sub,
            "URL": f"https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB{kb}", "Supercedence": "1111111"}


def vuln(cve, rems, notes=(), exploited="No"):
    return {"CVE": cve, "Title": {"Value": f"Test {cve} Vulnerability"}, "Remediations": list(rems),
            "Notes": [{"Type": 7, "Title": "Windows TCP/IP", "Value": "Windows TCP/IP"}, *notes],
            "Threats": [{"Type": 0, "Description": {"Value": "Remote Code Execution"}}, {"Type": 3, "Description": {"Value": "Critical"}},
                        {"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{exploited};Latest Software Release:Exploitation Less Likely"}}]}


AUG = vuln("CVE-2024-0001", [fix("5043050", ["1", "2"], "10.0.17763.6293"), fix("5042881", ["3"], "10.0.20348.2700"), fix("5041580", ["4", "5"], "10.0.19045.4780"),
                             fix("5041585", ["6"], "10.0.22631.4037"), fix("5041571", ["7"], "10.0.26100.1457"), fix("5041592", ["8"]), fix("5041828", ["9"], sub="Monthly Rollup"),
                             fix("5041823", ["9"], sub="Security Only"), fix("5041851", ["10"]), fix("5041573", ["11"]), fix("5002620", ["12"], restart="Maybe"),
                             fix("5043050", ["1"]),                                  # the same KB twice for one product: listed once
                             {"Type": 1, "Description": {"Value": "<p>Disable <strong>IPv6</strong> to block it.</p>"}, "ProductID": ["1"]},
                             {"Type": 0, "Description": {"Value": "<ul><li>Block port 1</li><li>Block port 2</li></ul>"}, "ProductID": ["1"]},
                             {"Type": 3, "URL": "https://support.microsoft.com/help/5043050", "ProductID": ["1"]},
                             {"Type": 2, "Description": {"Value": "Release Notes"}, "ProductID": ["1"]}], exploited="Yes")
SEP = vuln("CVE-2024-0002", [fix("5043064", ["1"], "10.0.17763.6414"), fix("5044284", ["3"])])
OPT = vuln("CVE-2013-3900", [], notes=[{"Type": 2, "Title": "Description", "Value": "<p>Set <strong>EnableCertPaddingCheck</strong> &amp; restart.</p>"},
                                       {"Type": 4, "Title": "FAQ", "Value": "<p>How do I opt in?</p><p>Add the registry value.</p>"},
                                       {"Type": 6, "Title": "Customer Action Required", "Value": "Yes"}])

a = msrc.normalise("CVE-2024-0001", [("2024-Aug", AUG, NAMES)])
check("read: title, the product family, severity, impact, exploited", (a["title"], a["tag"], a["severity"], a["impact"], a["exploited"]) == ("Test CVE-2024-0001 Vulnerability", "Windows TCP/IP", "Critical", "Remote Code Execution", "Yes"), a)
check("read: one fix per KB and product (12 products, the repeated KB once; release notes and links are not fixes)", len(a["fixes"]) == 13 and all(f["kb"].startswith("KB5") for f in a["fixes"]), [(f["kb"], f["p"]) for f in a["fixes"]])
f19 = next(f for f in a["fixes"] if f["p"] == "Windows Server 2019")
check("read: KB, fixed build, restart, month and the catalogue link", (f19["kb"], f19["build"], f19["restart"], f19["m"], f19["url"].endswith("KB5043050")) == ("KB5043050", "10.0.17763.6293", "Yes", "2024-Aug", True), f19)
check("read: mitigations and workarounds as plain text", a["mitigations"] == ["Disable IPv6 to block it."] and a["workarounds"] == ["• Block port 1\n• Block port 2"], (a["mitigations"], a["workarounds"]))
check("read: the Microsoft page link", a["url"] == "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-0001")
o = msrc.normalise("CVE-2013-3900", [("2022-Jan", OPT, NAMES)])
check("read: no update, customer action required, Microsoft's own description and FAQ (the how-to)", o["fixes"] == [] and o["action"] is True and "EnableCertPaddingCheck & restart." in o["about"] and "Add the registry value." in o["about"], o)
check("read: customer action is not assumed", a["action"] is False)
two = msrc.normalise("CVE-2024-0001", [("2024-Aug", AUG, NAMES), ("2024-Sep", SEP | {"CVE": "CVE-2024-0001"}, NAMES)])
check("read: a CVE published in two months keeps both", two["months"] == ["2024-Aug", "2024-Sep"] and {f["m"] for f in two["fixes"]} == {"2024-Aug", "2024-Sep"})

docs = {"CVE-2024-0001": a}
M = lambda os_name, d=docs: [(x["kb"], x["product"]) for x in msrc.match(os_name, d)]
check("match: Windows Server 2019 Standard", M("Windows Server 2019 Standard 64 bit Edition Version 1809 Build 17763") == [("KB5043050", "Windows Server 2019")])
check("match: Server Core gets the Server Core product", M("Windows Server 2019 Datacenter Server Core") == [("KB5043050", "Windows Server 2019 (Server Core installation)")])
check("match: Windows Server 2022, never the 23H2 Edition", M("Windows Server 2022 Standard 64 bit Edition Version 21H2") == [("KB5042881", "Windows Server 2022")])
check("match: 2012 R2 is not 2012, and both of its updates are listed", M("Windows Server 2012 R2 Standard") == [("KB5041823", "Windows Server 2012 R2"), ("KB5041828", "Windows Server 2012 R2")] and M("Windows Server 2012 Standard") == [("KB5041851", "Windows Server 2012")])
check("match: 'Windows 2016' is the server", msrc.os_parts("Windows 2016") == {"kind": "server", "year": "2016", "r2": False, "core": False})
check("match: Windows 10 22H2 64-bit, not the 32-bit one", M("Windows 10 Enterprise 64 bit Edition Version 22H2") == [("KB5041580", "Windows 10 Version 22H2 for x64-based Systems")])
check("match: Windows 10 22H2 32-bit", M("Windows 10 Pro 32 bit Edition Version 22H2") == [("KB5041580", "Windows 10 Version 22H2 for 32-bit Systems")])
check("match: Windows 11 by its version, 'version' in lower case too", M("Windows 11 Enterprise Version 24H2") == [("KB5041571", "Windows 11 Version 24H2 for x64-based Systems")] and M("Windows 11 Enterprise 64 bit Edition Version 21H2") == [("KB5041592", "Windows 11 version 21H2 for x64-based Systems")])
check("match: Windows 11 with no version gives each version's update", sorted(M("Windows 11 Pro")) == [("KB5041571", "Windows 11 Version 24H2 for x64-based Systems"), ("KB5041585", "Windows 11 Version 23H2 for x64-based Systems"), ("KB5041592", "Windows 11 version 21H2 for x64-based Systems")])
check("match: a version Microsoft does not list gives nothing (no guess)", M("Windows 11 Enterprise Version 25H2") == [])
check("match: mixed names give nothing", M("Windows 10 / Windows 11") == [] and M("Windows 2016/2019/10") == [])
check("match: not Windows gives nothing", M("Red Hat Enterprise Linux 9.4") == [] and msrc.os_parts("Linux 2.6") is None)
check("match: Office is not an operating system", all("Office" not in p for _, p in M("Windows Server 2019")))
both = {"CVE-2024-0001": a, "CVE-2024-0002": msrc.normalise("CVE-2024-0002", [("2024-Sep", SEP, NAMES)])}
m = msrc.match("Windows Server 2019 Standard", both)
check("match: two months, a cumulative update: only the newest month's KB, with the CVEs it covers", [(x["kb"], x["month"], x["build"]) for x in m] == [("KB5043064", "September 2024", "10.0.17763.6414")] and m[0]["cves"] == ["CVE-2024-0002"], m)
m = msrc.match("Windows Server 2019 Standard", {"CVE-2024-0001": a, "CVE-2024-0003": msrc.normalise("CVE-2024-0003", [("2024-Aug", vuln("CVE-2024-0003", [fix("5043050", ["1"])]), NAMES)])})
check("match: one KB fixing two CVEs lists both", len(m) == 1 and m[0]["cves"] == ["CVE-2024-0001", "CVE-2024-0003"], m)
hp = msrc.normalise("CVE-2024-0004", [("2024-Aug", vuln("CVE-2024-0004", [fix("5040001", ["3"], sub="Security Hotpatch Update"), fix("5040002", ["3"])]), NAMES)])
check("match: a Hotpatch update gives way to the normal one", [x["kb"] for x in msrc.match("Windows Server 2022 Standard", {"CVE-2024-0004": hp})] == ["KB5040002"])
hp2 = msrc.normalise("CVE-2024-0005", [("2024-Aug", vuln("CVE-2024-0005", [fix("5040001", ["3"], sub="Security Hotpatch Update")]), NAMES)])
check("match: a Hotpatch update alone is still shown, marked as one", [(x["kb"], x["sub"]) for x in msrc.match("Windows Server 2022", {"CVE-2024-0005": hp2})] == [("KB5040001", "Security Hotpatch Update")])
check("months: newest first by date, not by name", msrc.month_key("2024-Sep") > msrc.month_key("2024-Aug") > msrc.month_key("2023-Dec") and msrc.month_name("2024-Aug") == "August 2024")

print("\n%d failed" % fails if fails else "\nall passed")
sys.exit(1 if fails else 0)
