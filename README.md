# CyberView

CyberView shows a security or infrastructure team where to focus. It joins your vulnerability findings (Qualys), patching (Automox) and end-of-life dates to an asset register that records who owns each machine and how important it is. From that it gives every finding a priority and a due date, every team a status, and two ranked lists: the machines to fix first and the fixes that clear the most.

- **One page of setup for your organisation:** teams, how machine names are matched, and the rules that suggest an owner for new machines (⚙ Organisation setup). Nothing about any one organisation is built into the code.
- **Runs on your own server:** three small containers (web app, MariaDB, HTTPS proxy), built from Debian packages, with users and roles. The Qualys and Automox connections are read-only.
- **Or with no server at all:** open `index.html` (it loads `app.js` beside it) in a browser and the data stays in that browser. That is enough to try it with CSV exports.
- **Never colour alone:** every status has a word or a symbol, so it works for colour-blind readers and in print.
- **Simple by default:** most people only need four pages (Dashboard, Patch Plan, Team Risk Report, End of Life Report); one click on **Advanced** opens the rest.

**In a hurry?** The one-page [quick guide](docs/quick-guide.md). New here? Read **How it works, in plain words** below. The examples in this README use a team called *Platform*; your own team names come from the setup page.

## Quick start

```
git clone https://github.com/dylan7474/CyberView.git && cd CyberView
./deploy.sh --install-docker      # Debian only, once
./deploy.sh                       # build and start on HTTPS port 443
```

Then open the portal, switch to **Advanced** (top of the sidebar), create the administrator (👥 Users), fill in **⚙ Organisation setup**, connect the Qualys API (`./deploy.sh qualys ...`) and Automox (`./deploy.sh automox key`, then `./deploy.sh automox hours 24` for a daily sync). Without the APIs, import a Qualys CSV from *Organisation setup → Manual imports*.

## Try the demo

**https://dylan7474.github.io/CyberView/?demo** opens CyberView in your browser with a made-up company, **ACME Cloud Ltd**, and sample data. No server, no sign-in, nothing to install.

- About 230 machines across four teams (Platform, Network, Corporate IT, Security), with services, tiers, exposure and some end-of-life operating systems; a few machines the scanner found that nobody has registered yet (in the Review Queue).
- Qualys-style findings and Automox patching, tasks, an exception that is in date and one that has expired, and 30 days of history for the trend charts.
- **⟳ Simulate next day's sync** pretends a day has passed: Automox and Qualys sync, some findings are fixed (tasks tick off), a few new ones appear.
- Everything you change stays in your browser until **↺ Reset demo** (start again) or **Leave demo** (remove it). It is kept apart from any real data in the same browser. Restoring a real backup is refused in the demo, so real data cannot end up mixed with ACME's.

**Nothing in the demo is real.** Machine names, check numbers (QIDs 9xxxxx), titles, owners and figures are invented. The CVE numbers are real public ones, so *Public fix data* can look them up. Users, roles and the History page need the real server, so they are not in the demo.

## New look (v4.39; the front page since v4.47)

On a server, **the new-look site is the front page** (v4.47) and the classic site is at **`/classic/`** (demo, no server: **https://dylan7474.github.io/CyberView/new/?demo**, classic at the top). It is a simpler front end over the **same data, users and rules**; the classic site stays exactly as it is, and a link at the top of each goes to the other. Old addresses keep working: `/new/` goes to the front page, and `/?open=qid:…` or `/?open=asset:…` links go to the classic site's page.

It is four steps, left to right, with one report at the end:

1. **Data — is it fresh?** Each source (Qualys, Automox, end-of-life dates, EPSS, Red Hat, the register) with its last run, result (✓ OK / ⚠ Check) and ⟳ Sync now. The same rows as the classic Data Health page.
2. **Machines — is it right?** The machines that make the work list wrong: **waiting for review** (the Review Queue: new from Qualys, with a team to confirm), no team, tier not set, exposure unknown, not seen lately, plus a search over every machine. Waiting machines have a **Seen by** column (v4.40): which sources still see each one (Qualys scan, Automox check-in; the suggested team decides whether Automox is expected, and a machine not yet in the register is found in Automox by name, short name, then IP), a filter (Any / All sources missing / Qualys missing / Automox missing / Seen recently), **Approve** with the chosen team or **Reject**, and, when nothing has seen them lately, **Reject all shown** for the junk (old scan targets, rebuilt or renamed machines, test hosts). **✎** opens the same machine editor as the classic site, and it is on every machine name in steps 2 and 4.
3. **Priority model — what matters?** Pick one of six recognised ways to rank findings, or your own sliders. A **pyramid** shows how many findings (and machines) land in P1–P4 as you change it, and how many move up or down compared with the classic site's priorities. **Save as the team's model** (administrators) makes it the work list's order for everyone.
4. **Work list — what to fix.** One row per fix for the chosen team, worst first: priority and its word, why (the reasons, or the slider points), machines, due date and overdue, Automox (⟳ will patch / ⚠ blocked / ✋ manual), CISA KEV and EPSS, and any open task. Open a row for its machines. Filters: P1 / P1–P2 / P1–P3, ⚑ Known exploited only, ✖ Overdue only, search. CSV and Print. Risk-accepted machines and findings are left out, as in the official numbers.
   - **How to fix (v4.41):** open a row for a side panel that says what to do, in order: install the newest update (for a family), what **Automox** will do on how many machines and when (with the waiting package), what is **blocked** and why, what must be **fixed by hand**, then how to check it closed. Below that: **the vendor's fix** (Qualys solution text, CISA's required action for KEV, Red Hat's fixed package per RHEL release), **Public fix data** (NVD, CISA KEV, EPSS, Red Hat, OSV.dev fix versions; only CVE numbers are sent), an **AI remediation plan** (the classic site's AI settings), **What it is** (threat, CVEs, severity, patch date, the family's updates) and every **machine** with its priority, due date and Automox state. **Track this fix** creates the same task as the classic site (one per owner team by default); **Machine list** downloads the names; risk acceptance opens the classic fix page.
   - **Fix families:** updates for the same product (a monthly rollup, a kernel, a browser) fold into one row, "N updates · install the newest", as in Vuln Management; untick *Group updates for the same product* for one QID per row.
   - **Machine panel:** click a machine (in a fix panel) for everything open on it in the model's order, its Automox agent (last seen, patches waiting, reboot, policy), Seen by, an AI plan for the machine, its open tasks and comments (add one there).
   - The classic site opens a fix or machine page from a link: `?open=qid:<QID>` or `?open=asset:<name>`.

**Look (v4.39.1):** the POC's design: each step has its own icon and colour (blue Data, amber Machines, purple Priority model, green Work list) in the step bar, the page header and the large home tiles, with live counts in the corner badges. The icons are Phosphor Icons (MIT), only the ones used, inside the page, so they show without the internet. Two charts on the Work list, each with hover, keyboard reading and a table view: **P1–P2 over time** (open and overdue, from the daily status snapshots, so counted with the CyberView status rules) and **Who fixes it** (Automox will patch / blocked / manual for the findings in the list, following its filters). The home Work list tile carries the same trend as a sparkline.

The models (step 3), each with its own due days (days from first found, or from go-live for older findings):

| Model | How a finding gets P1–P4 |
|---|---|
| **CyberView status rules** (default) | Exactly the classic site's priorities and due dates (Organisation setup → Status rules). |
| **CISA SSVC** | CISA's decision tree (Exploitation, Automatable, Technical impact, Mission & well-being → Act / Attend / Track* / Track), all 36 outcomes from CERT/CC's published table. The answers come from data CyberView holds: exploitation = CISA KEV or Qualys threat intel (active) / public exploit or exploit kit (PoC); automatable = Qualys wormable or remote code execution; total impact = remote code execution or CVSS 9+; mission = the machine's tier. These are approximations and the page says so. |
| **CVSS severity bands** | FIRST's bands: Critical 9.0+, High 7.0+, Medium 4.0+, Low. Qualys severity stands in (marked ≈) when there is no CVSS score. |
| **EPSS first** | The chance of exploitation in 30 days, with three cut-offs on sliders (default 50% / 10% / 1%). |
| **Qualys TruRisk (QDS)** | Qualys's detection score in its bands: 90+, 70+, 40+. |
| **CISA KEV deadlines** | BOD 22-01: on CISA's KEV list = P1 (14 days from when CISA listed it, the finding was found, or go-live, whichever is latest); BOD 19-02: critical / high on internet-facing machines = P2 / P3 (15 / 30 days); everything else P4. |
| **Custom: our weights** | Six sliders (known exploited, EPSS, severity, machine tier, exposure, end-of-life OS) that always add up to 100%, three cut-offs from score to priority, and a floor for known-exploited findings. Starts from the classic Risk Report's weights. |

The chosen model is saved in `gov_priority_model` (administrators only on the server; included in backups). The classic pages never read it, so trying models cannot change what the team sees there. How it is built: the classic site's code moved unchanged from `index.html` into **`app.js`**, which both sites load; the new site uses its data, Automox plan and machine editor directly (`new/index.html`).

## Overview

CyberView is an asset governance layer between discovery tools and operational reporting.

It treats discovery data as an input, and keeps its own Asset Register as the source of truth for ownership.

The goal is to stop repeated asset classification, simplify monthly reconciliation, improve ownership accuracy, and produce remediation plans people can act on.

---

## Running it as a server (MariaDB + containers, v3.0)

Besides the no-server mode (data kept in one browser), the portal can run as two containers on a Debian 13 host: the web app/API and a MariaDB database, so everyone shares one register and the data is backed up like any other database. Both images are built from Debian 13's own packages (`mariadb-server`, `python3-fastapi`).

```
git clone https://github.com/dylan7474/CyberView.git && cd CyberView
./deploy.sh --install-docker      # Debian only, once: installs docker.io + docker-compose from the Debian repo
./deploy.sh                       # build, start on HTTPS port 443 (port 80 redirects), wait until healthy
```

| Command | What it does |
|---|---|
| `./deploy.sh` | Rebuild and restart (a database backup is taken first if it is running). Safe to repeat for updates. |
| `./deploy.sh --listen ADDR --port N --http-port N --cert-names a,b` | Where it answers (v3.2). Default: **HTTPS on 443** of every address, plain HTTP on 80 only redirects to it. `--listen 127.0.0.1` restricts it to the machine. Saved in `.env`. An nginx container (Debian's package) does the TLS; the app itself is no longer published. |
| `./deploy.sh backup` | `mariadb-dump` to `backups/qualys-DATE.sql.gz` (newest 14 kept), plus the **API settings** (v4.46.1, see below) in `backups/qualys-DATE.keys.enc`, locked with a passphrase you type. `--no-keys` for the database only (use that in cron: a nightly job has no one to type the passphrase). |
| `./deploy.sh restore FILE` | Replace all data with a dump (takes a safety backup first). If `FILE.keys.enc` is beside it, offers to put the API settings back too (`--no-keys` data only, `--keys-only` settings only, `--no-sync` switches the Qualys and Automox schedules off: for a test copy). |
| `./deploy.sh users list \| add NAME [--role R] \| passwd NAME \| role NAME R \| disable \| enable \| unlock \| remove NAME` | Command-line user management (the Users page does the same). |
| `./deploy.sh clean` | Removes leftovers of older deployments: containers of this portal that belong to another folder or an older version (they would hold ports 80/443), and unused images. **Data is never touched.** Every `./deploy.sh` already does the container part first, and stops with a clear message if something else is using the ports. |
| `./deploy.sh clean --purge [--yes]` | Deletes this folder's portal completely, **including its database and users** (you must type `delete everything`). Databases of other copies are listed, not deleted. `.env` and `./certs` stay. Use it for a fresh start on a test server. |
| `./deploy.sh status` / `logs` / `stop` | Housekeeping. Data stays in Docker volumes when stopped. |
| `./deploy.sh automox key` | Store the Automox API key in `.env` (asked for, not shown) and restart the app (v3.12). `automox test` checks it from the server; `automox org ID` picks the organisation when the key sees several; `automox hours N` syncs on its own every N hours (0 = only by hand); `automox off` removes the key. See *Patch Coverage* below. |
| `./deploy.sh qualys url URL` | **Qualys API sync** (v3.13), read-only, replaces the capped CSV export. `qualys url https://qualysapi.YOUR-PLATFORM` (Qualys: *Help > About*), `qualys user`, `qualys pass` (asked for, not shown; stored encoded in `.env`, root only), `qualys tag "NAME"` to limit it to one Qualys tag (`qualys tag ""` = every host), `qualys hour H` for a daily sync at H:00 UTC (`qualys hour off` = only by hand), `qualys test` to check the login and reach from the server, `qualys watch` to follow a sync live, `qualys unblock` after a refused login, `qualys off` to remove the login. See *Qualys API sync* below. |

**API settings in backups (v4.46.1).** The Qualys login, the Automox key and the sync schedules live in the server's `.env`, never in the database, so a database dump alone cannot bring a server back with its connections. `./deploy.sh backup` therefore also writes `qualys-DATE.keys.enc` beside the dump: the API settings from `.env` (`AUTOMOX_*`, `QUALYS_*`, `EOL_*`, `REDHAT_*`, `EPSS_*`, `KEV_*`; never the database password, ports, listen address or certificate names, which belong to the server you restore on), encrypted with `openssl` (AES-256, PBKDF2 with 600,000 rounds) under a passphrase you type twice (12 characters or more). **Keep the passphrase in a password manager: without it the settings cannot be restored.** Both files are readable by their owner only. The automatic backup before each update, and `--no-keys`, are the database only. On restore the passphrase is asked **before anything changes**; a wrong one stops it. The settings in `.env` become the backup's, the rest of `.env` stays, the previous `.env` is kept as `backups/env-before-restore-DATE`, and the app is restarted with them at once. Restoring onto a **test copy**: add `--no-sync`, so it never runs Qualys or Automox syncs on its own beside the live server (they share API limits). The Backup & Restore page in the browser never includes any keys.

- **HTTPS certificate (v3.2):** on first start the proxy makes a **self-signed** certificate (10 years) into `./certs/` for the host name, `localhost`, and anything given with `--cert-names` (host names or IPs, comma separated). Browsers warn once per person until the certificate is trusted. To change the names, delete `./certs` and redeploy. To use a real certificate later (own CA, or Let's Encrypt via your own tooling), put `portal.crt` and `portal.key` in `./certs` and redeploy: nothing else changes. No HSTS is sent, so the browser warning can be clicked through. The sign-in cookie is Secure, and failed-login limits use the real client address.
- **Upgrading from v3.1 (port 80):** `./deploy.sh` rewrites `.env` itself; the portal moves to https://host/ and old http:// links redirect. Open port 443 in any host firewall.
- **Moving your existing data in:** open the old site, use *Export*, then open the container and use *Restore DB (JSON)*.
- **Where data lives:** register, review queue and the other small collections as one JSON row per record (`records`); vulnerability detections and the QID catalogue in their own indexed tables (`detections`, `qids`); a change log in `audit_log` (`/api/audit`). The database port is not published outside Docker.
- **Users and roles (v3.1):** until the first user exists the portal is in *setup mode*: open to everyone as administrator, with a red notice. `./deploy.sh` offers to create the first administrator; or open the site and use **Users**. After that everything needs a sign-in page.
  - **Viewer**: reads everything, changes nothing. **Editor**: imports, edits, reviews, records risk acceptances. **Administrator**: also manages users, restores a backup, resets the database, and sees the activity log.
  - Passwords: at least 10 characters, stored as PBKDF2-SHA256 hashes; an administrator can set a temporary one the user must change at first sign-in; five wrong passwords lock an account for 15 minutes; sessions end after 12 hours idle or 7 days, and at once when a user is disabled, deleted, re-roled or has their password reset.
  - **History** page: who changed which asset (field by field, old to new) and which risk acceptance, plus (administrators) an activity log of sign-ins, failed attempts, user changes, imports and restores. A very large import shows as one summary line.
  - Safeguards: you cannot change, disable or delete yourself, and the last active administrator cannot be removed. No single sign-on yet.
- **Reclassified machines leave a task; edit machines from a task (v4.29):** a task counts only the machines that are still in the team they had when they were added (older tasks: the task's own team). When someone changes a machine's team (✎ Edit, bulk edit or an import), it drops out of the task: it no longer counts in the task's progress, its team's open/overdue figures, the Team Risk Report or the import and Automox checks, and a new task for the same fix can include it. It is not deleted: the task lists it under **⇄ n machines left this task** (v4.30 wording) (was / now / who changed it and when / its state when it left), the task list shows the same note, and the machine's page says it left. Change its team back and it returns. Each machine in a task has a **✎** that opens the usual machine edit on top of the task; the task stays open (unsaved changes in it are kept) and redraws after the save. Team changes made with ✎ or bulk edit now record who and when.
- **⚑ Exploitation-aware priorities (v4.35):** a finding whose CVE is likely to be exploited gets ranked higher. **EPSS (FIRST)** scores every CVE the portal holds: on a server the server fetches them on a schedule (⚙ Data Health → *EPSS exploitation scores* → ⟳ Sync now; `EPSS_SYNC_HOURS`, default 24) and keeps them in the database; without a server each browser fetches the catalogue's CVEs from FIRST and keeps them a day. A finding whose highest CVE is at/above the **EPSS threshold** on ⚙ Organisation setup → Status rules (default **0.97**, 0 = off) moves one finding tier more urgent (Routine → Scheduled → This sprint, never above Fix now), and EPSS is the tie-break in *Machines to fix first* and *Fixes that clear the most* (a chip shows the score). **CISA KEV backfill:** a QID whose CVEs are on the public CISA known-exploited list counts as known exploited (Fix now) even when the Qualys export has no threat-intel column — useful for CSV imports. The KEV list is fetched once per session; only CVE ids leave the portal.
- **⚑ The exploited cone and "why not done" (v4.36–4.37):** a **⚑ Known exploited** switch in the sidebar (remembered per browser, like the Team and Risk-accepted controls) narrows the reports — Vuln Management, Patch Plan, Team Risk Report, Patch Coverage, a machine's page, the Dashboard's Patch Plan panel — to findings on the **CISA KEV list or flagged by Qualys threat intel**; an amber-red banner across the top says it is on. The **Status headline and targets always cover everything** (they are a measurement, not a filter), exactly like the Risk-accepted switch. So do Remediation tasks, the Patch Plan forecast check (v4.38.2: its promises are always recorded for every finding, whoever applies the sync) and **CVE Lookup**, which always lists every machine with the CVE open and says so while the switch is on. A machine's page says how many of its open findings are shown ("showing 1 of 6", with **Show all**). The findings are read from the browser store once; the known-exploited view is built from them in memory, so turning the switch on or off, or moving between pages, does not reload them (v4.38.3). Under the switch, Vuln Management has a **⚑** column on both lists (a count per machine, a marker per fix), the count in each machine's "Why it is here", and a **Why not done** column on the fixes list: one blocker per fix in priority order — **⚑ no owner** (assign a team in the Review Queue first), **✖ no patch** (mitigate or record a risk acceptance), **✋ manual fix** / **⚠ Automox blocked** (Automox will not install it: no agent, no policy, stale agent, reboot pending, or the next run is too far off — reusing the Patch Plan's own rules), or **✓ patch ready** / **✓ Automox patches it**. Nothing about P1-P4 or the team status changes.
- **⚖️ Risk Report (v4.38):** a new remediation-prioritisation page — a risk lens, kept deliberately separate from the P1–P4 action engine and the team Status. Every finding is scored as **observed exploitation (30%) + asset criticality (25%) + exposure (20%) + EPSS (15%) + CVSS (10%)**, × a **Service Tier multiplier** (Tier 0 crown jewels ×2.0, Tier 1 ×1.5, Tier 2 ×1.2, Tier 3 ×1.0), plus **known ransomware (+1.0)**, **no patch (+0.5)** and **verified mitigations (−0.5 each, capped −2.0)**, floored at 1.0 (max 11.5). That score maps to a report priority **P1 Emergency … P5 Monitor** with **mandatory CISA KEV overrides** (Tier 0/1 or Internet-facing KEV forced to P1, other KEV at least P2; a verified Service-disabled / Unreachable-path mitigation steps a KEV down one level) and **due dates** counted like the rest of CyberView: from when Qualys first found the finding (from go-live for older findings) + the priority's days (v4.38.1: CISA's KEV due dates are set for US federal agencies, so they are shown for information only). The page shows KPI cards with a 30-day delta, a **Service Tier × priority heatmap** (click a cell to filter the queue), a **Top 20 remediation queue** grouped by CVE + service + priority (expandable hosts, every score hoverable to its breakdown), a **Tier 0 crown jewels** panel (KEV / public-exploit / no-patch / SLA-breach flags), a daily **risk burn-down** chart (30/90 d / 12 mo), and a **deterministic executive narrative** (rule-based template, no AI, numbers straight from the live computation). Everything is configurable in **⚙ Organisation setup → Risk model** (weights, tier multipliers, crown jewels service list, score bands, KEV override rules, SLAs, mitigation options) with the values above as industry-standard defaults; a per-asset **Mitigations** field (Compensating control / Service disabled / Unreachable path / Microsegmented) feeds the modifiers and the KEV step-down. Crown jewels are empty by default and match whole words of the service name. A history point is recorded once a day per team when an editor opens the page (about 13 months kept); the 30-day change shows once a point 30 days old exists. The report follows the sidebar Team like the other pages and ignores the "Known exploited" lens so the measurement stays whole.
- **Retired machines (v4.30), missing data sources (v4.31, v4.33):** a machine set to **Retired** (decommissioned) in the Asset Register now leaves every count, report and list: its findings no longer count anywhere (dashboards, Vuln Management, Patch Plan, CVE Lookup, Team Risk Report, EOL, Patch Coverage, Data Health), it drops out of open tasks (listed under **⇄ machines left this task**) and cannot be added to new ones. Nothing is deleted: the register still lists it (with who retired it and when), its machine page shows its findings for reference, and a Qualys sync never brings it back. **Bring it back** (machine page) or set the status back to Approved and it counts again. **Missing data sources (v4.33, replaces v4.31's Stale / Probably gone):** each data source says plainly when it has stopped seeing a machine: **⏳ Qualys missing** (no scan for *Scan too old / Qualys missing after*, default 30 days), **⏳ Automox missing** (no check-in for *Agent stale / Automox missing after*, default 7 days, or no agent), and **🕳 Qualys + Automox missing** when every source that should see it has stopped (probably decommissioned). A source only counts where it is expected: Automox only for the teams it patches (Status rules) and never for machines marked as unable to take an agent, so switches, firewalls and appliances are never "Automox missing". The marker sits next to the machine name on every page (hover: each source's last scan / check-in, or why it is not expected, and what to do; the word is drawn by CSS so sorting and filters are unchanged). The Asset Register has a banner with a count per source (click one to filter), Status filters **⏳ Qualys missing**, **⏳ Automox missing**, **🕳 All sources missing**, each source's age in the Status column and **⊘ Retire all shown** (it warns when another source still sees some of them); the machine page has a notice with **⊘ Retire it**; right-click any machine for **⊘ Retire (decommissioned)…** (or **↺ Bring back**); Data Health → Register gaps has one row per source plus All sources missing. New machines wait until their register record is older than a source's days. Sources are one list in the code (App.sources()): a new API added there gets its own "… missing" label, filter and Data Health row. CyberView only hides retired machines: to remove them for good, purge the hosts in Qualys (or set a Qualys purge rule) and remove their Automox agents.
- **✎ Edit wherever a machine is named (v4.32):** the Asset Register rows now have the same ✎ next to the machine name as every other list (the Edit button at the end of the row is still there), the machine's own page has **✎ Edit** beside Accept Risk, and the Team Risk Report's "Start with" machine is a link with its ✎. Right-click any machine name for the same edit. The Review Queue keeps its own editing (its rows are the machine's settings).
- **Rebuild Queue fixed (v4.34):** 🔄 Rebuild Queue used to run waiting items back through the import, which dropped every machine already in the register as Unrecognised (nearly all of them), so the queue could shrink from over 1000 to a few. It now re-checks each waiting item's suggested team against the current ownership rules and keeps it, closes items whose machine has since been given a team, and puts back an item for every Unrecognised machine in the register that has none. The Review Queue page warns when such machines exist ("N Unrecognised machines … have no item in this queue") with a button to put them back.
- **Automox columns on the CVE Lookup and a fix's machines (v4.28):** the CVE Lookup's machine list now has three columns instead of one *Fix* column: **Automox** (⟳ will patch · ◷ will patch later · ⚠ patch blocked · ✋ manual fix · ✓ installed, awaiting rescan, with the reason underneath), **Next patch run** (the day and the patch policy that runs it) and **Patch** (the Automox package, or Red Hat's fix package). A machine whose only "problem" is that its next run is after the Patch Plan's window (7 days) now reads **◷ Automox will patch later** with its date, instead of *blocked*; *blocked* is kept for real blocks (no or inactive patch policy, agent not seen, reboot pending, patch deferred). It gets its own chip and count, its own line in the copied summary and the Watched CVEs (a later run before a pin's target date counts as on track). The Patch Plan is unchanged (a run after its window is still not "this week"). A fix's page (*Affected machines*) has the same Automox and Next patch run columns when Automox data is there. The columns sort (by date) and filter with ▾ (the Automox states as ticks, the run as a from/to date), and machine lists follow those filters.
- **▾ Column filters on every list (v4.27):** every list of machines, findings, fixes or tasks has a **▾** on its column headings (next to the sort). Columns with a few values (Team, OS, Tier, Priority, Service, Exposure, Environment, Status…) show a tick-list with a count per value; numbers (Age, P1, TruRisk…) and dates (Due, First detected, Expiry…) take a from/to; names and titles (Machine, Fix) take a search with wildcards (`lon1-*db*`) or `/regex/`. A filter belongs to the **column's name**, so it **carries over**: set *OS = Ubuntu 22.04* on the register and every list with an OS column, on every page, shows only those machines until you clear it. Team, OS, Tier, Machine, Priority, Fix, Service, Exposure and Environment mean the same everywhere and always apply; any other column (e.g. Status, which means different things on different pages) only applies to a list where one of the ticked values appears, so *Status = Planned* on tasks never empties the register. While any filter is on, a **🔎 Column filters on** strip at the top of every page lists them (each with ✕, plus *Clear all*), says how many rows it hides there and marks filters that have no column on that page; a heading with a filter reads **▾ on**, and each filtered list says *showing x of y rows*. The strip prints, so a printed report says it was filtered. **Downloads follow the filters:** every machine list (Ansible inventories, Patch Plan, CVE Lookup, Patch Coverage boxes, a fix's machines) keeps only machines that pass the filters on Machine, Team, Service, OS, Tier, Exposure and Environment, and a list's own download (a fix's machines, CVE Lookup, Patch Coverage, End of Life and task CSVs, Vuln Management's fix list) also follows the filters on that list's other columns; filtered files are named `…_filtered` and a message says so. *Select all* ticks only the rows shown. Lists that show their first rows only load every row while filtered. Vuln Management's two paged lists filter their data before paging. Filters are remembered per person (this browser).
- **💬 Comments on machines and findings (v4.26):** keep what people know about a machine next to it ("owner allows reboots on Sundays only", "being replaced in Q1", "vendor fix due in March"). A machine's page has a **💬 Comments** panel: its own comments and the comments on its findings (each labelled *about QID …*, linking to the fix). Comment on one finding with **＋💬** on its row, in the machine's *Vulnerabilities* list or in a fix's *Affected machines* list. Wherever a machine appears (register, reports, Vuln Management, End of Life, Patch Coverage, Data Health…) a **💬 n** marker (symbol and number) shows it has comments: click it to read them. Right-click a machine for *💬 Comments*. The register's search has a *Comments* field. Each comment is saved with the **signed-in user** and the date and time (the server stamps them, the page cannot). Editors and administrators add and edit comments, anyone's; an edited comment says *✎ edited by …* and keeps its **earlier wording** (open *earlier wording* to read it). Only the author or an administrator can delete one; deleting hides it (it stays in the database). Viewers read them. Adding, editing and deleting are in the **activity log**. Comments are saved one at a time (`/api/notes`, collection `gov_asset_notes`), so two people never overwrite each other, and they are in backups. In the browser-only mode and the demo they are kept in the browser; the demo has a few samples.
- **Faster pages and a performance log (v4.25):** pages stopped making a full copy of the stored data every time they looked at it (they read it in place now, and copy only to change it), and the Services check no longer rebuilt the list per machine. Measured on 2,340 machines: Data Health 18.3 s → 0.5 s; other pages 10–25 % quicker; register copies per page from 3–15 (2,276 on Data Health) to 0. **Organisation setup → ⏱ Performance log** (per browser, off by default): records each page change and CVE look-up (time until the page stops changing, each server request with its duration, size and the server's own time from the new `Server-Timing` header, stored-data reads and copies, the longest freeze). **▶ Run the standard check** opens the main pages one after another; **📋 Copy the log** gives the text to send. v4.25.1 adds **busy** time (how long the browser could not respond, measured in every browser), **still changing** (which part of the page was still changing at the end) and a line for each action (a sort, an edit saved, the team or Risk-accepted switch, Simple/Advanced). `?strict` (for tests) freezes data read in place so any accidental change fails loudly.
- **Services list (v4.24):** a machine's service is chosen from a list instead of typed. **Organisation setup → Services** holds it (one per line). Until it is first saved it is **built from the data**: every service already in the register, spelt exactly as stored, and every service the rules name, so nothing is lost and no machine is changed. Similar spellings (*Web hosting*, *Web Hosting*, *Webhosting*) are flagged, and **Merge into…** moves every machine from one spelling to another (recorded in History; the old spelling leaves the list). The Edit dialog, register bulk edit and a new picker on each Review Queue row are dropdowns of the list plus *Unclassified*; a machine whose current value is not on the list keeps it (marked *not in the list*). Administrators can add a service from a dropdown (*＋ New service…*). The rules that suggest a service, and *Owner from the service*, may only name services on the list (saving is refused otherwise). The register's Service filter follows the list's order, and Data Health has a *Service not in the list* gap.
- **HA sides and an OS column (v4.23):** every tier has two **HA sides, A and B**: the two halves of a high-availability pair, so side A can be patched one day and side B the next if A went well. Tiers show as *T1A, T1B, T2A…* in tables; the dropdowns in Edit, bulk edit and the Review Queue say *Tier1A … Tier3B* (v4.24.1; the tier name is on hover). The side is for **scheduling only**: priorities (P1–P4) still use the tier number. Every machine that already had a tier is side A. The register's Tier filter has *Tier N (A and B)*, *Tier NA* and *Tier NB*. When a downloaded machine list holds machines from both sides, a small box offers **⬇ Day 1: side A and machines without a side** and **⬇ Day 2: side B** as their own lists. Every table that lists machines (Asset Register, Status, Vuln Management, CVE Lookup, Team Risk Report, a fix's page, Patch Coverage, Risk Acceptances; the End of Life report already had one) has an **OS** column, short enough to group on (Windows build numbers dropped; the full value on hover), so it can be sorted and grouped like any column.
- **Patch Coverage machine lists (v4.22.2):** a *⬇ Machine lists* line under the summary boxes downloads each box's machines in one click (No agent, No patch policy, Stale agent, Not compliant, Reboot needed, Patches waiting, Managed), named after the box and the team (e.g. `patch_coverage_no-agent_Platform_2026-11-19.txt`); section 3's own *⬇ Machine list: <box> (N)* downloads the list as shown (after the search). One name per line, like every machine list; risk-accepted machines are never in one.
- **🎩 Red Hat Security Data (v4.22):** what Red Hat says about a CVE, per RHEL release, from Red Hat's public Security Data API (no key; only CVE numbers are sent). The server asks Red Hat and keeps each answer for a day (table `redhat_cve`); the watched CVEs are refreshed daily (`REDHAT_SYNC_HOURS`, default 24); the demo site asks Red Hat directly. On the **CVE Lookup** each card has a Red Hat line, e.g. *🎩 Red Hat: Important (CVSS 8.1) · RHEL 9: fixed in RHSA-2024:4312 (openssh-8.7p1-38.el9_4.1, 3 Jul 2024) · RHEL 6, 7, 8, 10: not affected*, with links to the advisories and Red Hat's statement and mitigation. Each RHEL machine (its release from the OS) says the exact **Red Hat fix package**, or *will not fix* / *fix deferred* / *out of support*; and where Qualys flags a RHEL machine on a release Red Hat says is **not affected**, the card and the row warn *check this finding* (a back-ported fix or a false positive). A fix's page shows the same for its CVEs, and the copied summary and the Watched CVEs update include the Red Hat line. Machines on update streams (EUS, SAP) get the main release's answer. Data Health lists **Red Hat Security Data** as a source (v4.22.1): when the watched CVEs were last and will next be refreshed, how many CVEs are held, failures, and **⟳ Sync now**; each card's Red Hat line ends with the age of its data. The Asset Register's rows now also take the right-click menu (v4.22).
- **Edit a machine from anywhere, sort any table (v4.21):** every machine name that links to its page, on every page (CVE Lookup, reports, End of Life, Patch Coverage, Data Health, Risk Acceptances, a fix's page…), has a **✎** beside it (editors and administrators): it opens the register's edit dialog (team, service, tier, exposure, OS) on the spot, and the page redraws after saving, so a machine with the wrong owner moves to its team at once (the change is in History). **Right-click** a machine for *Open its page / ✎ Edit / Copy name* (a shortcut: Shift+right-click in Firefox, some managed browsers and touch screens keep the normal menu, so ✎ is the way that always works). **Click any column heading to sort** (again to reverse; ▲▼ shows which). Sorting understands priorities (P1 before P2), tiers, numbers, dates and "3 d ago"; words sort as words (machine names, even IP-address names). Each table remembers its sort per person; a list that shows its first rows only (Asset Register, End of Life machines, Patch Coverage machines, Patch Plan sections) shows them all when sorted, so the sort covers the whole list. Vuln Management keeps its own sorting.
- **📌 Watched CVEs (v4.20):** pin a CVE on the CVE Lookup (*📌 Pin to watch it*), with an optional note (e.g. the cyber team's ticket) and target date. Pins are shared by everyone (saved on the server, in backups) and record who pinned them. The **Watched CVEs** table at the top of the CVE Lookup shows, for the sidebar team, each CVE's open machines now, the change since it was pinned, what Automox will do (will patch / blocked / manual), the target in words (*✓ On track*, *⚠ At risk: N not patched by Automox before then*, *✖ Missed*, *✓ Cleared*) and the trend (e.g. *42 → 37 → 31*). A point is recorded when a CVE is pinned, after every applied Qualys sync and after every Refresh; counts leave out risk-accepted machines and findings (like team status). **⟳ Refresh all pinned** asks Qualys about each one in turn (at most 20) and then Automox once; **📋 Copy update for the cyber team** gives a ready-made progress note. A CVE at 0 for 7 days closes itself; *Stop watching* closes one by hand; closed ones keep their history and can be watched again. The Dashboard (both views) and the Team Risk Report show a *📌 Watched CVEs* block for the team.
- **⟳ Refresh this CVE (v4.18, server):** on the CVE Lookup, one button asks Qualys **now** for every machine with the CVE: it searches the KnowledgeBase by CVE number (so a check we did not hold yet is found too), then fetches the findings for just those checks on every host in scope, *Fixed* included. Read-only; seconds, not the full sync (refused while a full sync runs). The findings for those checks are stored for the machines Qualys returned (nothing else changes, every page sees it), and a banner says what changed: **+N newly found** (named), **−N fixed**, still open, checks Qualys has that we did not, and hosts with it that are not in the register (the next full sync puts them in the Review Queue). Automox is then refreshed for those machines (devices, waiting patches and installed fixes). Qualys only reports what its last scan of each machine found: a machine patched since shows as fixed once its Cloud Agent reports or a scan runs; asking Qualys to scan now is a write action and is not used. Each card now says *Qualys has a check for it (QID …); no machine has it open now* when that is the case.
- **👥 Team in the sidebar (v4.17):** one control, under the Risk-accepted switch in both views, sets the team for the Dashboard's panels, Patch Plan, CVE Lookup, Vuln Management, Remediation, Status, Team Risk Report, End of Life and Patch Coverage. It is remembered per person and starts on the main team (Organisation setup); *All teams* gives the whole estate. Those pages no longer have their own team picker: they say the team instead, and the page title reads e.g. *Patch Plan · Platform*. Clicking a team on the Status page or the Dashboard's *Status by team* switches the sidebar to it (Unassigned opens on Status only, it is not a team). Since v4.19 **every page follows it**: the Asset Register and Review Queue too (their Team filter offers only the sidebar team, *? No team* and *? Unrecognised*, and goes back to the sidebar team when you change it), Risk Acceptances, Data Health (coverage and register gaps; *No team* still lists every unowned machine) and the Advanced Dashboard's Register, Risk acceptances and Remediation panels. The Dashboard's *Status by team* still shows every team, for comparison, and marks yours with ◀.
- **Accept risk where you look, shorter long pages (v4.16):** (v4.16 remembered the team picked on each page; v4.17 replaced that with the sidebar control.) **⚖️ Accept risk** from the **CVE Lookup** and from a fix's page: tick the machines, press *Accept risk: N selected*, and the dialog opens with that CVE's (or fix's) QIDs filled in, per finding (the default), for those machines only. The End of Life report's asset list and Patch Coverage's asset list start at 25 rows (*Show all* / *Show 100 more*), so the summaries come first; printing the End of Life report always includes every machine. The fix page's machine list shows Machine, Team and Tier.
- **Tidier, more consistent portal (v4.15):** the sidebar is grouped (*Daily work*, *Reports*, *Register and data*, *Admin*); Simple shows the first two. **One Dashboard for both views**: status by team, this week's Patch Plan, end of life and how fresh the data is; Advanced adds a **Register** card (Review Queue, machines with no team, tier or service) and a **Risk acceptances** card (expired, expiring within 30 days, in date), and the Remediation panel. The old figure boxes (they read an out-of-date field and could show 0 accepted) are gone. **🩺 Data Health** is now one page for "can I trust this?": every source (Qualys, Automox, end-of-life dates, the register) with its last and next sync, the result and a **⟳ Sync now** button, the coverage notes that used to sit on the Dashboard, and the register's gaps (no team, no tier, no service, exposure unknown) with the machines to click. Backup, restore and *Reset the database* moved off the sidebar onto the Backup & Restore page (reset is for administrators, with a confirmation); **AI settings** is on the Organisation setup tabs. Same words everywhere: team pickers say *All teams* and the team name; columns say Machine and Team; **P1–P4** on Patch Coverage too (it said Fix now / This sprint); the End of Life report uses **your tiers** instead of Qualys criticality (filter Tier 1 / Tier 1–2, *N Tier 1* on its boxes, a Tier column). **Risk Acceptances** says the state in words: *✖ Expired: its findings count again*, *⚠ Expires in 21 days*, *◐ Review due*, *✓ Accepted*, with dates as 13 Nov 2026. Vuln Management's *Accept risk* button appears only once machines are ticked.
- **🔎 CVE Lookup (v4.14):** for the CVE the cyber team asks you to prioritise. Paste one or more CVE numbers (any text: the CVE numbers are picked out of it) and choose a team or all teams. Each CVE card gives a one-line Automox answer (v4.14.1), e.g. *🩹 Automox patch: ✓ yes on 28 of 34 machines (openssh …) · ✗ not listed on 2 · no agent on 4 (Automox data 18 Nov, 06:00)*. You also get the Qualys checks that name it, every machine with it open (team, tier, exposure, priority, first found), and for each machine what Automox will do, by the same rules as the Patch Plan: **⟳ Automox will patch** (and when), **⚠ Automox patch blocked** (reboot pending, no patch policy, agent not seen, next run too far off), **✋ Manual fix** (no agent, no Automox patch, or a team Automox does not patch: it says when Automox has the patch anyway) or **✓ installed, awaiting rescan**. Also: machines where Automox has a waiting patch for it but Qualys has not flagged it, Automox devices not in the register, how many are already fixed, and how many machines have not been scanned recently (so could have it without showing). A CVE no finding names is never shown as "not affected": the page says Qualys may not have a check for it yet. Public context (CISA KEV, EPSS, NVD score) is fetched with only the CVE number. Buttons: machine list (all, or just the ones Automox will not fix soon), **＋ Track as a task** (checked off by the sync like any fix) and **📋 Copy summary for the cyber team**. It follows the Risk-accepted switch; hidden accepted machines are still counted on each CVE ("plus 1 risk-accepted machine (hidden)"), and machine lists never include them. The Qualys sync now keeps every CVE of a check (was the first 25), so the lookup also finds CVEs far down a long list (after the first sync on this version).
- **⚑ Risk-accepted switch (v4.13):** one switch in the sidebar (both views) decides, for the whole platform, whether **risk-accepted machines** (a whole-machine acceptance) and **accepted findings** (an exception for some QIDs) are listed. It is remembered per person. **Hidden** (the default): they are left out of every list, count and table (Vuln Management, Patch Plan, Team Risk Report, End of Life Report, Patch Coverage, the OS check, the Dashboard), and each page says how many it is hiding, with *Show them*. **Shown**: they are listed with a **⚑ Accepted until …** flag (red when it expires within 30 days or its review is due), fix rows say *⚑ N accepted*, an amber strip runs across the top of every page, and the printed Team Risk Report is stamped *Includes risk-accepted*. Whatever the switch: **team status, targets, status history and the forecast check never count accepted risk** (it has been signed off), and **machine lists for Ansible never contain risk-accepted machines or accepted findings** (they are often accepted because patching them breaks something); the download says how many it left out. A whole-machine acceptance (v4.13.1) also stops that machine's **OS support** and **Automox agent** checks counting (shown as *n/a: whole machine accepted*), so an accepted end-of-life server no longer makes its team *Behind*; its **scan coverage still counts**, because an accepted machine must still be seen. Expired acceptances count again by themselves, requests not yet approved count as open, and acceptances expiring within 30 days are always called out. The Asset Register and Risk Acceptances pages always show everything. This replaces Vuln Management's *Risk* filter and the Team Risk Report's risk-status selector.
- **End-of-life dates on a schedule (v4.11–4.12):** dates come from endoflife.date's API v1 (`/api/v1/products/<product>`, [docs](https://endoflife.date/docs/api)). On a server they are **fetched by the server every 24 hours and kept in the database** (table `eol_dates`); pages read them from `/api/eol/data`, so browsers never call endoflife.date. The first fetch runs about a minute after start-up. **↻ Dates** on the End of Life Report asks the server to fetch now (editors). Settings in `.env`: `EOL_SYNC_HOURS` (default 24; 0 = only on request) and `EOL_PRODUCTS` (extra endoflife.date products, comma separated). If v1 fails twice for a product the older `/api/<product>.json` is used, and a product that cannot be fetched keeps its last copy (`/api/eol/status` shows both). The server needs HTTPS out to endoflife.date (no key). Without a server (local mode, the demo) each browser fetches the dates and keeps them a week.
- **⊘ No patch policy (v4.10):** a tile on Patch Coverage (and a choice in the Asset Register's Automox filter) for machines that **have** an Automox agent but no active, automatic patch policy: either no patch policy at all, or only inactive or manual ones. They look managed, but Automox will never patch them by itself. Each row says which, the CSV has a *Patch policy* column, and **⬇ Machine list** downloads the names shown (after the tile and search), one per line, to send to whoever administers Automox. Needs Automox's policies read (any sync since v4.5.2).
- **⚖ Operating system: Qualys and Automox disagree (v4.9):** at the top of the Review Queue (server mode, with Automox data). For every registered machine Automox manages, Automox's OS (family, name, version, e.g. *Windows · Server 2022 Standard · 10.0.20348* or *Linux · RedHat · 9.9*) is written the way Qualys names it and both are read with the same end-of-life matching. Listed: **✖ different system** (another product or major version, e.g. Server 2019 vs 2022, RHEL 8 vs 9), **◐ different release** (same system, e.g. RHEL 9.2 vs 9.9, Windows 11 24H2 vs 25H2) and **? Qualys could not tell** (Qualys gives *Linux 2.6* or *Canonical Ubuntu*, Automox gives the real version). Machines Automox reports as Unknown are skipped. Each needs a decision: **Use Automox's** sets the register's OS as an OS edit (so the End of Life Report and everything else use it, and it is kept when Qualys reports something else); **Keep current** marks it checked (`osCheck` on the register entry) until Qualys or Automox report something new; **Edit** opens the asset editor. The Review Queue badge counts these as well as new machines.
- **Assets the inventory does not know (v3.3):** an asset in a vulnerability export that is not in the register is no longer dropped. It joins the register flagged **⚑ Unrecognised** (owner "Unrecognised", shown in the Owner filters), keeps its findings, and gets one Review Queue item ("Seen in the vulnerability report, not in the inventory") with a suggested owner from the ownership rules. Approving it with an owner makes it a normal register asset; rejecting it removes it and its findings, and later imports leave it out. The dashboard banner counts what is still unassigned, so another team can find its own machines by owner.
- **Backup & Restore page (v3.3):** in the sidebar for everyone. Anyone can download a backup; restoring (JSON, with a preview and an automatic backup first) is for administrators, and the page says so if you are not one. The server-side `./deploy.sh backup` / `restore` for the database itself is explained there too. A new user made with `deploy.sh users add NAME` is an *editor* unless you add `--role admin`.
- **Two people at once:** each collection carries a revision. If someone else saved first, your save is refused and the page asks you to reload instead of overwriting their work. Changes by others show on reload (no live refresh yet).
- **Secrets:** `.env` holds the generated database password (not in git). The Qualys data never goes in this repo.
- **Tests:** `python3 tests/test_api.py http://127.0.0.1` against a *test* stack with no users (it clears the data and creates test users; remove them afterwards, see the top of the file).
- **Relational tables (v4.42, database stage 1):** beside the old JSON storage the server now keeps proper tables: `assets`, `findings`, `vulns` + `vuln_cves`, `risk_acceptances` + `risk_acceptance_qids`, `tasks` + `task_assets` + `task_qids`, `notes`, `review_queue` (typed, indexed columns for what reports filter and count on, plus each original document). **The app does not use them yet.** They are rebuilt from the old storage when the server starts (in the background, a few seconds) and when an administrator calls `POST /api/admin/relational/rebuild`; every rebuild is verified (every document identical and in order, every column agreeing with its document, one child row per CVE / task machine) and the result is in `GET /api/admin/relational` and the server log (`[relational] … check OK`). The old tables are never changed, so going back to v4.41 is safe. Next stages: answer the existing API from these tables (stage 2), then fast queries for the new site (stage 3). Code: `server/relational.py`.
- **Database stage 2 (v4.43):** the server now **answers from the relational tables**: `/api/state` (register, risk acceptances, tasks, comments, Review Queue), `/api/tasks`, `/api/notes`, `/api/vuln/detections` and `/api/vuln/qids` give byte-for-byte the same answers as before (checked with the switch on and off). Every write still goes to the old storage first (it stays the master copy) and is **repeated on the new tables in the same transaction**, writing only the rows that changed. Safety: the reads switch over only after a verified rebuild at start-up; if keeping the tables in step ever fails, that part alone is undone, the save still succeeds, the reads go back to the old storage and the log says why (`[relational] … reads back on the old storage`), until the next restart or `POST /api/admin/relational/rebuild`. `POST /api/admin/relational/verify` checks without rebuilding. To force the old storage: `RELATIONAL_READS=0` in `.env`, then `./deploy.sh`. Measured on a test stack with ~4,700 machines and ~15,000 findings: start-up rebuild 2.5 s, check 0.8 s, a one-machine save 0.9 s.
- **Database stage 3 (v4.44): answers worked out on the server.** `server/rules.py` is a line-for-line port of the browser's CyberView status rules (finding tier with EPSS, P1–P4 matrix, internet-facing step, due dates and backlog, risk acceptances, retired machines). New read-only endpoints over the relational tables: `GET /api/q/summary?team=` (findings, machines, P1–P4, tiers, overdue, backlog, exploited, fixes), `/api/q/worklist?team=` (one row per fix, worst first), `/api/q/findings?team=&qid=&asset=`, `/api/q/rules` and `/api/q/vectors` (for the tests). **The pages do not use them yet (stage 4).** The golden tests compare, for every finding and every team, the tier, priority, due date, backlog, overdue and exploited flag the browser works out with the server's, plus the constants both use; a rule changed on one side only fails the build (tested). The server also keeps the **CISA KEV list** now (`server/kev.py`, table `kev_cve`, refreshed every `KEV_SYNC_HOURS`, default 24), and `POST /api/admin/intel` loads a KEV catalogue and EPSS scores by hand (a server without internet; the tests). Answers are cached until the data changes: on a test stack with ~4,700 machines and ~15,000 findings a summary or work list takes 0.03–0.06 s (0.7 s for the first one after a change), against 8 MB of raw data the browser downloads today. Known difference: a date without a time zone is read as UTC on the server but as local time in a browser.
- **Database stage 4 (v4.45): the new site uses the server's answers.** Signed in to the server, the new-look site asks for **only the chosen team's findings** with the server's priorities and due dates (`/api/q/findings?full=1&team=`), and **never downloads every finding**; a machine's panel asks for that machine only. The other models (SSVC, CVSS, EPSS, Qualys, KEV, Custom) and the Automox plan are worked out in the browser from those rows, exactly as before. If the server cannot answer (an older version, its relational tables are not in use, or **it does not have the CISA KEV list yet**: v4.45.1, so its priorities can never be lower than the browser's), the page quietly works the old way; the footer says which ("priorities worked out by the server" / "in this browser"). The golden tests check the new site's 939 numbers are unchanged with the server's answers and that it made no whole download. Measured on a test stack with ~4,700 machines and ~15,000 findings (same machine, local network): Work list ready in 1.3 s instead of 2.1 s, Home in 0.8 s instead of 2.2 s; the gap grows with more findings and slower links. The classic site is unchanged.
- **The new site's pages worked out on the server (v4.46).** Signed in to the server, the new-look site holds **no findings at all**: Home, the Work list (filters, search, fix families, Show more), the model page's pyramid (also for a model you are trying before saving it), the How to fix panel, the machine panel and the CSV come from `/api/q/work`, `/api/q/fix`, `/api/q/machine` and `/api/q/csv`, which send only what is on screen. `server/work.py` ports the browser's six other priority models, fix families and the Automox plan; the golden tests compare every finding and every Work list row with the browser's own, for every team and model. The server keeps its answers: the per-finding part is built once per data change (edits, syncs, new EPSS/KEV show on the next answer) and may use a clock up to 5 minutes old, refreshed in the background; a background job has the saved model's list ready for every team. The How to fix panel lists one row per machine and shows the first 300; **exports are always complete** (the Machine list has every machine of the fix, the CSV every finding). Measured with 1,872 machines and ~190,000 findings: Work list ready in 0.7 s (10.3 s the old way), filters 0.05 s, How to fix 0.3 s; the app container then uses about 1.2 GB. The AI plan button still loads every finding in the browser when pressed. If the server cannot answer, the page works the old way. Scale scripts: `tests/scale/`.
- **Never waiting for a rebuild (v4.46.2).** When the data changes (a machine edit, a risk acceptance, a sync, new EPSS or KEV scores, new Automox data), the server works out the new answers **in the background** and keeps answering from the previous ones meanwhile, marked *updating*; the new site shows *Updating with the latest changes* and redraws itself when they are ready (about 15 s on a test copy with ~190,000 findings). Only the very first page after a start-up waits. Bulk changes that arrive in pieces (an EPSS download writes its scores in ~250 batches over several minutes; applying a Qualys sync merges findings in chunks) are worked out once they have stopped changing for 20 s and the EPSS download has finished, not after every piece (v4.46.3); a person's edit is worked out at once. EPSS and KEV are compared by their content, so a scheduled refresh that changes no score no longer counts as a change. Each rebuild writes one line to the app log saying why and how long each part took: `docker compose logs app | grep "\[q\]"`, e.g. *answers ready in 15.3 s because machines or risk acceptances changed (data 0.1 s, status rules 3.6 s, facts and Automox plan 6.9 s, team lists 4.4 s; 189968 findings)*.
- **Answers ready to go (v4.47).** The front page is the new-look site, whose pages come from answers the server has already worked out (the classic site, at `/classic/`, still downloads every finding and works them out in the browser: ~10 s at ~110,000 findings). The server works out every team's Work list and Home figures in the background at start-up and after each change; the clock part (due dates, overdue, ages, Automox next runs) is refreshed once an hour and when the date changes, not every 5 minutes (each refresh takes ~10 s of the server's time at ~110,000 findings). The log says why each one ran (`[q] answers ready in … because …`).
- **Front page without the QID catalogue (v4.47.1).** Home and the Work list draw from the server's answers straight away; the QID catalogue (~9 MB, ~1.2 MB compressed) loads in the background and only the Data page, How to fix and the threat-intel lookup wait for it. It is downloaded once per page (again only after this page writes vulnerability data, or after 10 minutes), not three times as before, and new EPSS / KEV scores are attached to the copy already held. Measured on a copy with real data (~110,000 findings, 9,176 QIDs): Home drawn in 1.1 s (was 3.45 s).
- **Repeated risk-acceptance ids repaired (v4.47.2).** A bulk risk acceptance made every id in the same millisecond with only a random 0-999 apart, so two acceptances could share an id. The relational table keeps one row per id, so its check failed and the server stopped giving the new site its answers (the footer said "priorities worked out in this browser: The relational tables are not in use", and the first page took 20-30 s). The server now gives a repeated (or missing) id its own with a fixed suffix (the second `RA-1` becomes `RA-1-2`), at start-up before the tables are built, on every save and on a restore; the log and the activity log name each change, and the collection's revision goes up so a page still holding the old copy reloads before it saves. New ids have a longer random part and are never one already in the list. (Before, deleting either of two acceptances with the same id deleted both.)
- **The classic site updates at once after a risk acceptance (v4.47.3).** Saving an acceptance redraws four pages (Dashboard, Register, Vuln Management, Risk Acceptances), and each started its own download of every finding, so the page kept showing the accepted finding for ~30 s (~110,000 findings, local network; longer on a bigger estate over the internet) and looked as if nothing had happened. Pages redrawn together now share one build, and a change that touches no finding (an acceptance, a revoke, a machine edit) reuses the findings already downloaded, with the fields the last build added cleared first. The findings are downloaded again after this page writes vulnerability data (a Qualys apply, an import) or when they are 10 minutes old. Measured on a copy with real data: Vuln Management updated 0.1 s after an acceptance (was 29.5 s); revoking puts the finding back with its priority and due date.
- **CVEs page on the new site (v4.48).** A **CVEs** tab after the four steps: paste a CVE number, or any text with CVE numbers in it, and see every machine of the chosen team with it open and what Automox will do about each one (will patch and when, will patch later, blocked and why, fix by hand), with known-exploited (CISA KEV), EPSS, Red Hat, the Qualys checks, machines already fixed, machines that could have it without showing (not scanned lately or never), machines Automox lists that Qualys has not flagged, and risk-accepted machines counted but not listed. The warning "this does not mean we are not affected" shows whenever no Qualys check names the CVE. Machine list, Not by Automox, CSV, Track as a task and Copy summary for the cyber team, as on the classic CVE Lookup. The answer comes from the server (`/api/q/cve`, `server/cve.py`, a line-for-line port of the classic `cveData`): the browser still holds no findings. Real-data copy (~110,000 findings): 0.65 s for the first lookup after a data change, 0.07 s after. The golden test compares it with the classic site's answer for every team (55 lookups, every machine row with its Automox state, date, packages and reason); `tests/test_cve.py` covers what the test data does not have (Qualys "Fixed" findings, a QID known only from its findings, accepted machines and findings, not-scanned machines, machines only Automox lists, Automox devices not in the register, will patch / later / blocked). **Every list of machines on the new site** now has ✎ on each machine and exports the whole list, not only the rows shown: Machines (each tab: Machine list and CSV), Waiting for review (CSV), How to fix (Machine list) and CVEs (Machine list, Not by Automox, CSV); the golden test checks both. Watched (pinned) CVEs follow in v4.49
- **Watched CVEs, kept by the server (v4.49).** Pin a CVE on the new CVEs page (or the classic CVE Lookup), with a note (the sprint or ticket) and a target date. **Watched CVEs** at the top of the CVEs page, for the chosen team: open now, the change since pinned (▼ fewer / ▲ more, in words), fixed since pinned, what Automox will do, the target date in words (✓ on track / ⚠ at risk / ✖ missed), the trend; Copy update for the cyber team; Closed list with Watch again. A watched CVE's lookup shows **Since it was pinned**: how many machines it started with, how many are fixed (with a bar and the per cent), gone otherwise (risk accepted or retired), still open and new since (marked ＋ new in the machine list), each fixed machine with the day it was fixed, a CSV of fixed / still open / new, and a sprint update to copy. **The server now keeps the pins** (`server/cvewatch.py`): after every data change it adds a point to each pin and notes machine by machine when it stopped (fixed, risk accepted, retired) or started having the CVE open, and a pin with no machine for 7 days closes itself; before, the browser that applied a sync added the points, so pins only moved when someone had the classic site open. Pin, close and reopen are requests to the server (editors; `/api/cvewatch/pin|close|reopen`, `/api/q/cvewatch`), so two pages never overwrite each other's pins; the classic site uses the same pins and asks the server too. Pins made before v4.49 are tracked machine by machine from the server's first look. Tests: 24 more unit tests (points, machine-by-machine progress, auto-close, target date, older pins), 11 more API tests (who may pin, one CVE at a time, close and reopen keep the history, the classic copy is the same) and an end-to-end golden check (pin, a machine fixed by a sync, listed as fixed since pinned after the rebuild)
- **The Work list is the front page; Setup is for administrators (v4.50).** The new site opens on the Work list, with CVEs beside it. Home is gone: what it said that needs attention is now a strip at the top of the Work list (data sources to check, machines to put right, in words, with links for administrators). Data, Machines and Priority model moved into **Setup**, shown only to administrators, as the classic site's Organisation setup is; it has its own tabs and a link to the classic Organisation setup (`#org` opens it). Anyone else who follows a link to a Setup page gets the Work list and a note. Old links to `#home` open the Work list. Test: the golden probe checks the bar for an administrator, that a viewer cannot open Setup, and that the front page is the Work list
- **Bulk edit on the new Machines page (v4.51).** As the classic Asset Register's bulk bar: tick machines, or every machine in the tab (the whole tab or search, not only the 150 shown), and choose only the fields to change: team, status, environment, service, exposure, tier, Automox, operating system ("no change" leaves a field alone; "-" puts the OS back to what Qualys reports). Apply asks to confirm with the list of changes, then saves with the same rules as the classic site (owner change recorded, retiring stamped). Editors only. Test: the golden probe ticks all of Tier not set, sets tier and exposure, and checks exactly those machines changed and nothing else
- **How to fix is a full page (v4.52).** Clicking a fix (or a machine) opens a full page (`#fix/<key>`, `#machine/<name>`) with ← Back (and Esc, and the browser's Back) instead of a pop-out, so a fix can be linked to. At the top, **The fix** in one line: the newest update of a family, else the package Automox is waiting to install, else the vendor's first sentence that says what to do (never "refer to the advisory"; else "Apply the vendor's update for CVE-…"), then who does what in words (⟳ Automox will patch, ⚠ blocked, ✋ by hand, ✓ installed), the due date, CISA's required action, and Track this fix / Machine list / CSV / Accept risk. Below, three tabs, one shown at a time: **How to fix** (what to do, step by step; **By operating system**: machines of each kind and who acts on them; the vendor's fix; public fix data; the AI plan), **Machines** (every machine with ✎; Machine list and CSV of all of them, with Automox state, packages and due date) and **Background** (what it is, why this priority, CVEs, the updates in a family). Test: the probe checks the page (not a pop-out), the answer, the three tabs, ✎ on each machine, the CSV has every machine, and Back
- **Microsoft's update for each Windows version (v4.53).** The fix page asks Microsoft's Security Update Guide (MSRC CVRF API, public, no key; `server/msrc.py`, `/api/msrc`) which update fixes the CVEs on each Windows version the machines run: **By operating system** gets a **Microsoft update** column (KB, fixed build, restart, month; a link to the catalogue), **The fix** line names the KBs ("Install Microsoft's August 2026 security update: KB… on Windows 11 Version 25H2…"), the CSV gets the KB per machine, and **Microsoft's guidance** lists each CVE with severity, impact, exploited, mitigations, workarounds and Microsoft's description and FAQ (opened when there is no update and customer action is required, as for CVE-2013-3900's registry opt-in). Qualys's OS text is matched to Microsoft's product names on the server (server vs client, R2, Server Core, 64/32-bit/ARM64, version 22H2/24H2…; mixed names like "Windows 10 / Windows 11" are not guessed); for a cumulative update only the newest month's KB is given, and a Hotpatch update gives way to the normal one. Only CVE numbers leave the server; answers are kept a day (table `msrc_cve`), a month's document a day in memory. Tests: 26 unit tests (`tests/test_msrc.py`, Microsoft's format, no network), and API tests (viewers may ask; Microsoft unreachable gives a clear answer)
- **Waiting for review in bulk (v4.53).** Waiting for review (the tab Machines opens on) now has tick boxes too, as the classic Review Queue: tick machines, or all shown by the filter and search (not only the first 150), then **Approve ticked** with a team (or each one's own, as set in its row), a tier and an exposure, or **Reject ticked**. Every machine list says "Tick machines to change several at once" before anything is ticked, so the bulk edit can be found. Test: the probe ticks all, approves with team, tier and exposure, and rejects one (the save caught)
- **Machines: two jobs, a filter on every column (v4.54).** Setup › Machines has two tabs. **Needs a team** (every team's, as no one else will see them): Waiting for review (tick boxes, Approve ticked with team, tier and exposure, Reject ticked) and the register machines with no team. **Our machines** follows the team picker, with quick views (All, Tier not set, Exposure unknown, Not seen lately, Retired). Every column has a **▾ filter**, as on the classic site: tick the values to keep, with counts of the machines the other filters leave (OS by kind: Windows 11, RHEL 9…; Automox: agent, no agent, cannot take one; Last seen in bands), or type text for the machine name. Active filters show as chips (✕ removes one, Clear all filters), the column says "filtered" in words, and they are kept in the browser. The Machine list and CSV, the header tick box and the bulk edit all use exactly the machines that match, not only the rows shown; Show 150 more / Show all. Test: the probe filters Tier to not set through the ▾ menu and checks the menu's counts, the list, the chip, the column mark, the CSV and clearing
- **A fix opens on its machines (v4.54.1).** Since v4.52 the machines of a fix were one tab along (How to fix opened first), so clicking a fix on the Work list seemed to list no machines. The fix page now opens on **Machines** (first tab), and remembers the tab chosen for the next fix. Test: the probe checks the page opens with every machine listed
- **Machine investigation (v4.55.0).** Every machine link on the new site opens one machine's whole story as a full page (`#machine/<name>`), and **Look up a machine** (name or IP, retired ones too) on the Work list and Machines opens it directly. At the top, five checks in words with a symbol (✓ ⚠ ✖): **Seen** (which sources still see it), **Automox agent** (check-in, reboot, or *not expected* for teams Automox does not patch), **OS support** (the classic End of Life page's dates), **Risk** (fixes by priority, overdue) and **Register** (team, tier, exposure, service missing). Tabs: **Open findings** (a ▾ filter on every column, CSV of every match, each row opens its fix), **Fixed and accepted** (Qualys Fixed findings for a chosen period: 30 / 90 days, a year or all; the machine's risk acceptances with review and expiry dates; accepting is still on the classic site), **Automox** (every waiting patch, CSV), **Tasks and comments**, **History** (who changed the machine or its acceptances, from the server's change log). **Print / PDF** prints every tab as one report; **Copy summary** gives a paragraph for a ticket. Server: `/api/q/machine?fixed=N` adds the fixed findings (0 = all), acceptances and history; without it the answer is as before. Tests: the probe checks the five checks, tabs, the full CSV, the summary, ✎ and the period choice; test_api checks the history comes with it.
- **Work list filters like everywhere else (v4.56.0).** The P1 / P1–P2 / P1–P3 buttons and the *Known exploited only* and *Overdue only* boxes are gone: the priority model already decides the order, so they mostly repeated it. Instead the four count cards are the quick priority filter (click P1 to show only P1, click again for all; the card is outlined and says *✓ shown*), and **Priority**, **Exploited**, **Due** and **Automox** each have a ▾ filter with counts from the whole list (not just the rows on screen), as on Machines. A link shows the overdue fixes. Search and *Group updates* stay. Server: `/api/q/work?f={...}` filters and returns the ▾ counts (`facets`); work.py `col_vals` and the page's `UI.wVals` give the same words. Test: golden checks server = page for six filter sets (rows and counts), the P card on and off, four ▾ and no old bar.
- **Tasks on the new site (v4.57.0).** A **Tasks** page in the main bar (the classic Remediation page): **Mine** (the default), **My team's** (follows the team picker) and **All**; four tiles that filter (✖ Overdue, Due in 14 days, ◕ Fixed, awaiting scan, ✓ Verified this month; outlined with *✓ shown* when on); a ▾ filter on every column (Task, Status, Team, Assignee, Priority, Due, Progress, Closed, Ticket), opening on the open statuses; tick tasks to change status, assignee or due date together; CSV of every matching task with its machines. A task opens as a full page (`#task/<id>`): details to edit, each machine's state (open / fixed, awaiting scan / left out; ✎ and its investigation), the classic rule that all machines done moves it to *Fixed, awaiting scan*, comments, history and a machines CSV. Reopened tasks keep the classic behaviour (↺ reopened). New: **＋ Task for this machine** on the machine investigation (its open fixes, ticked off when a scan finds none of them). The Work list says *✖ N of my tasks overdue* and the Tasks tab carries the count. No server change: the same `/api/tasks` calls as the classic site. Test: golden checks the tiles and lists against the classic Remediation rules, the views, ▾ count, CSV and a task page.
- **Risk acceptance on the new site (v4.58.0).** **⚖ Accept risk** on a fix page, the CVEs page and the machine investigation opens one form on the page: a tick list of the machines (or, on a machine, its open fixes or the whole machine), Risk Accepted or Requested, who approved it, why, an optional compensating control, and the dates (accepted today, review in 6 months, expires in a year); a line says exactly what it will hide and until when. A new **Accepted risks** page in the main bar (follows the team picker): tiles that filter (✓ In force, ⚠ Expiring within 30 days, ✖ Expired, ◐ Review due, Requested), a ▾ filter on every column, CSV of every match, and ticked ones can get a new expiry or review date, be approved or be revoked; a row opens the machine on its Fixed and accepted tab, which also has Accept and Revoke. The saving rules are now one shared class in app.js (`RiskAccept`: apply / revoke / change / state) used by both sites, so the no-duplicate rule and the v4.47.2 unique ids live in one place. Test: golden accepts one fix on one machine and checks the server's Work list drops exactly its findings, the page lists it in force, accepting again replaces it, revoking restores the numbers, and a whole-machine acceptance sets and resets the machine's risk status.
- **Reports › End of life, and two Tasks fixes (v4.59.0).** A **Reports** entry in the main bar, End of life its first report (the classic End of Life page without hardware, which is not managed): 1. summary tiles that filter the machine list (✖ OS unsupported, ◐ within 6 months, ⚠ 6–12 months, ✖ EOL software, each with its Tier 1 count); 2. operating systems ending within a year or ended (dates, status, mainstream, machines, teams, Tier 1, source; a row lists its machines; ＋ Task); 3. EOL software found by scans (＋ Task, How to fix); 4. machines to act on with a ▾ filter on every column, CSV of every match, tick machines for one task. Follows the team picker; risk-accepted machines left out (said on the page); **Print / PDF** prints the whole list. The OS dates are worked out as on the classic page (register + endoflife.date + your own dates); the EOL software comes from the server (`/api/q/eol`, the classic rules on the open findings: 0.4 s instead of 8.7 s in the browser on 190k findings). **Setup › End-of-life dates** (administrators) holds your own dates, with the releases that have none. Tasks fixes: a ▾ list now always shows every value with its count (it came up empty when the other filters left no row, so nothing could be picked), on every page; a task's machines open on **Still to fix**, with Fixed, Left out and All. Tests: golden checks the server's EOL software = the classic way for every team, the same tiles, releases and machines, ▾, CSV and a tile; ▾ lists with no row left; the task machine views.
- **Qualys evidence (v4.60.0).** What Qualys found for each open finding (its RESULTS text: the installed version, file path, registry value...), asked of Qualys only when someone presses **Qualys evidence**: on a machine's page (every open finding on it, one call, a few seconds) each fix gets a **What Qualys found** box; on a fix's Machines tab (its QIDs on every machine, up to 1,000 machines) a Qualys evidence column. The CSV of either page gets a Qualys evidence column. Read-only, for everyone who can sign in (viewers too). Not in the sync (it would make it several times bigger). The server (`/api/q/evidence`) finds the machine's Qualys host from the last sync (asset id, then name, then an IP only one machine has), keeps each answer 4 hours (Refresh asks again after 10 minutes), and has its own allowance of 60 calls an hour, apart from the sync's, so it never stops the daily sync; when Qualys is not set up, busy or over the allowance the page says so. Evidence is as of each machine's last Qualys scan. Tests: tests/test_qualys_evidence.py (reading the reply, matching hosts, the keep, Refresh, paging, the allowance), the API (a viewer without a Qualys connection gets a clear answer) and golden (button, boxes, text escaped, CSV, the message).
- **Red Hat Insights (v4.61.0).** What Red Hat knows about each RHEL machine, from the Insights APIs (Inventory, Patch, Vulnerability; read-only). New `server/insights.py`: a sync once a day (`INSIGHTS_SYNC_HOUR`, UTC, default 5) and Sync now in Setup › Data: every system's names, IPs and last check-in, its advisories (RHSA/RHBA/RHEA: severity, reboot, CVEs) and its CVEs (with the advisory that fixes each, known exploits), about two calls per system, four at a time. Set up with `./deploy.sh insights token` (offline token from console.redhat.com › API tokens, asked for and never shown; kept alive by the daily sync) or a service account (`INSIGHTS_CLIENT_ID`/`INSIGHTS_CLIENT_SECRET`); `./deploy.sh insights test` checks it. Systems are matched to machines by name, then a unique short name, then a unique IP. **Machine page**: a Red Hat Insights check (registered? checked in? critical or important advisories) and tab: advisories to install with a Copy dnf command, and Qualys and Insights compared (both, Qualys only = possible false positives, Insights only = scan gaps), CSV. **Fix page**: a Red Hat advisory column per RHEL machine (and in the CSV) and a box of the advisories that fix it with their dnf command. **Reports › Red Hat Insights**: every RHEL machine of the team with tiles that filter (not in Insights, not checking in, critical or important advisories, reboot needed, Qualys reports more, Insights reports more), ▾ on every column, CSV, and the Insights systems not matched to any machine. An administrator can load systems by hand (`POST /api/insights/load`) for a server without access to Red Hat. Tests: tests/test_insights.py (reading Red Hat's answers, the sync's calls, matching, check-in words, the comparison), the API (status holds no token, viewers cannot sync) and golden (made-up systems for real RHEL machines: report, machine page, fix page).
- **Several Qualys records for one machine (v4.62.0).** Findings Qualys no longer shows but CyberView still did: Qualys can hold several host records for one machine (a Cloud Agent record plus IP-scan records, or an old agent record left after a reimage), and CyberView kept a finding open if any record said open. Now, when a sync is applied (and when a CVE is refreshed): the most recently scanned record decides each finding (scanned together, open still beats Fixed); a Cloud Agent record over 30 days older than the machine's newest agent record is left over and its findings are not counted; any other record over 14 days older than the newest is still counted (an IP scan sees network checks an agent cannot) but a finding only it holds is marked **⚠ only on an older Qualys record (IP scan, 4 Nov)** on the machine page and the fix page. **Setup › Qualys records** lists the machines with several records: each record's kind, IP, last scan, open findings and what CyberView does with it, with a CSV, so the dead ones can be purged in Qualys. On the phobos copy (30 Nov sync) this covered 217 findings where a newer record said Fixed and 1,063 open findings held only by older records on 21 machines; everything else already matched the sync. Takes effect at the next sync apply. Tests: tests/test_qualys_records.py and golden (the rules on both sides; the real sync apply on a made-up package, records in either order).
- **The task page has everything the fix page has (v4.63.0).** Opening a task now shows the task's details on top, then tabs: **Machines** (the task's machines with their state, plus the fix page's Priority, Automox, Red Hat advisory and Qualys evidence), **How to fix** (the fix, what to do, by operating system, the vendor's fix, Microsoft KBs, Red Hat advisories, public fix data, the AI plan), **Background** and **Comments and history**. It is the fix page's own code, for the task's machines still to fix, across every team; a task covering several fixes (a machine's or a CVE's) has a button per fix; when nothing is open any more it shows Qualys's catalogue text; an end-of-life OS task shows the upgrade steps. **Qualys evidence is taken automatically when a task is assigned or re-assigned** (in the background, for the machines still to fix and the task's QIDs, from the evidence allowance, never the sync's) and kept with the task: "✓ Qualys evidence taken 3 Dec 14:35 when assigned to …", a Refresh button for editors, machines Qualys does not know listed, and an evidence column in the task's CSV. `GET/POST /api/tasks/{id}/evidence`. Tests: tests/test_task_evidence.py, API and golden.
- **Red Hat Insights live (v4.63.1).** A Red Hat service account (`INSIGHTS_CLIENT_ID` + `INSIGHTS_CLIENT_SECRET` in `.env`, client-credentials sign-in) now wins over an offline token. The Vulnerability API gives at most 100 rows a page (it answers 400 above that), so the sync pages by 100 and fetches per system only the CVEs Red Hat has a fix for (a system can list 12,000 CVEs, almost all with none; the total is still kept): first live sync 179 systems, 14,054 advisories, 49,325 CVEs with a fix, 841 calls, 7 minutes. The Insights report no longer says "not set up" when opened straight from a link before the data has loaded, and "Qualys only" now reads "no Red Hat fix listed in Insights".
- **Qualys evidence is kept and shared (v4.64.0).** Every evidence answer (fix page, machine page, task assignment or Refresh) is now kept in the database per machine and QID (table `qx_evidence`, newest wins), instead of 4 hours in memory. Fix and machine pages show what is kept without a click ("✓ Qualys evidence kept, newest 3 Dec 15:22", with "Ask Qualys now"); each finding says when it was taken. A task shows the newest of its own evidence and anything anyone asked for its machines still to fix ("newer evidence from … shown"). Findings no longer open are dropped (when Qualys is asked again, and never shown once the findings say fixed). Open, assigned tasks with no evidence get it taken automatically in the background, 5 every 15 minutes, leaving most of the hourly allowance to people. The person a task is assigned to may press Refresh even with a viewer account; other viewers may not. `GET /api/q/evidence?stored=1`. Tests: unit, API, and a live check on the phobos copy (kept across a restart, shown on the task).
- **One Work list, one fix-and-ticket view (v4.65.0).** The Work list has a **Tracking** column (each open ticket on the row: id, assignee (● you), status, how many of the row's machines it has done; and how many machines are in no ticket) with its own ▾ filter (○ Not tracked / ◐ Partly tracked / ● Fully tracked), and views across the top: **All open, ○ Not tracked, ● Mine, ✖ Overdue**. In Mine a row opens your ticket. A ticket now opens as the fix page itself, with the ticket's strip on top (status, assignee, due, team, ticket ref, Save) and one machine table shared with the fix page: Priority, Automox, Found, Red Hat advisory, Qualys evidence, and State in this ticket (tick boxes, mark fixed or open) with views Still to fix / Fixed / Left out or moved / All in this ticket / Every machine with this fix. The fix page without a ticket has the same table with a Tracking column (All / Not in a ticket / In a ticket) and a fourth tab, **Activity**: the tickets for this fix (a ticket's Activity is its comments and history). A ticket covering several open fixes has a button per fix; one with no open fix (all fixed, or an end-of-life OS ticket) keeps the previous page. Server: `/api/q/work` rows carry `trk`, `mine=1`, and a `track` column filter.
- **Qualys evidence: always a button (v4.68.2).** 4.68.1 only enlarged the button shown before anyone had looked; once evidence was kept (most fixes on a live site) it was still a small "Ask Qualys now" link. Now every state is a full-size button: Show Qualys evidence, Ask Qualys now (evidence kept), Ask Qualys again (fresh), Try Qualys again (error), and "Asking Qualys…" while it runs.
- **Qualys evidence easy to find (v4.68.1).** On a fix page and a machine page the evidence is a full-size "Show Qualys evidence" button beside Machine list and CSV (it was a small grey button under the heading); a ticket's Refresh is a button, "Refresh Qualys evidence".
- **Every list filterable (v4.68.0).** The lists that had no ▾ now have one on every column, with the values in words and their counts, kept in this browser per list: the CVE page's machines (the Automox buttons set the Automox ▾) and its Automox-only machines, Watched CVEs, Gone since pinned, Waiting for review, Setup › Qualys records (one row per record) and End-of-life dates, the End of life report's operating systems and software, the Insights systems not matched to a machine, a fix's machines and tickets, a ticket's machines, and a machine's fixed findings, waiting Automox patches and history. Each also has a search (machine name where the list is of machines) and, for the new lists, a CSV of every row the search and filters leave, "n of m" and Show more; a filter or search redraws only its list, so the rest of the page (Red Hat and Microsoft boxes, evidence) stays. The End of life machines, RHEL, Accepted risks and a machine's open fixes, which had ▾ already, get a machine-name (or fix) search box. Typing in a search box keeps the cursor there when the page redraws (also on the Work list). Not filtered: the priority model's SSVC table, the trend chart's table and the short reference tables on a fix (CVE facts, advisories, operating systems).
- **Bulk ticket editing on the Work list (v4.67.0).** Editors get a tick box beside each ticket in the Ticket column (ticks stay while you change filters). With any ticked, a bar above the table changes their **status**, **assignee** or **due date** together (the Tasks page's bulk edit), or **ticks all** the tickets in the filtered list (not only the rows on screen); Untick all clears them. Viewers see no tick boxes.
- **One Work list, no Tasks page (v4.66.0).** The Work list is the one page for what to fix and who is fixing it, as the prototype agreed. On top: the status line, the P1–P4 cards (they now count the rows your other filters leave), the P1–P2 trend and Who fixes it. Below: one row per fix with every open ticket on it, and a row of its own for every ticket that is on no fix row (end of life, a machine, a fix whose findings are gone and is waiting for the scan). Columns: Priority, **Kind**, Fix (· exploited), **Team** (the teams of the row's machines), Machines, Due, Automox, Tracking, **Ticket**, **Assignee** and **Ticket status**, each with a ▾ filter (tick values with counts, Find a value…, kept in the browser) and a search for fix, CVE, QID, machine or ticket. Finished tickets (Verified, Cancelled, Risk accepted) are rows that show only when Ticket status ticks one of them. The shortcut buttons (● My tickets, the team's tickets, ○ Nobody has picked up, ✖ Overdue, Everything open) only set the filters. A row with a ticket of yours opens your ticket; a ticket row opens its ticket. The **Tasks** page is gone (an old #tasks link opens the Work list on My tickets); its export is the **Tickets CSV** button, and the Work list CSV has a Tickets column. Server: `/api/q/work?tix=1` adds the ticket rows and the new columns' counts (without it the answer is as before).
- **Prototype of the one-page Work list, for everyone (v4.65.1).** `/prototype/` (made-up data, nothing saved) shows the agreed design to every signed-in user: the report half on top (status line, P1–P4 cards, P1–P2 trend, Who fixes it), then one table, one row per fix, with an Excel-style ▾ filter on every column (sort, search the list, tick values with counts, contains, ranges; kept in the browser) and a machine-name search; the shortcut buttons (My tickets, My team's, Nobody has picked up, Overdue) only set filters. Linked from the top of the Work list and from Setup. Fixed on the way: signing in from the login page shown at `/prototype/` posted to `/prototype/api/login` and never logged in.
- **Golden numbers (v4.41.1):** `tests/run_all.sh` runs every check on a developer machine: the classic and new sites in a headless browser with a fixed data set, frozen clock and recorded outside data (1,061 numbers that must not move), a throwaway server stack (`docker compose -p cvtest`), the API tests, the API round trip and both sites signed in (924 numbers), then removes the stack. `python3 tests/golden/golden.py check` is the quick browser-only part. The safety net for the database work; see [tests/golden/README.md](tests/golden/README.md).
- Opened from a file or a static web host (no server) the page keeps using browser storage exactly as before; the sidebar shows which mode it is in.

---

## Core Principles

### Asset Register is Authoritative

Ownership decisions are maintained within the Asset Register.

Discovery data can suggest classifications but must never overwrite existing decisions automatically.

### Discovery Sources are Advisory

Discovery platforms are used for:

- Asset discovery
- Vulnerability discovery
- Metadata enrichment

Discovery data is not treated as authoritative ownership information.

### Review Once

Assets should only require manual review when:

- Newly discovered
- Missing
- Materially changed
- Ownership conflicts are detected

Previously approved decisions should be preserved.

### Exception-Based Governance

The system focuses on:

- New Assets
- Missing Assets
- Changed Assets
- Ownership Conflicts
- Expired Risk Acceptances

Rather than requiring a full estate review each reporting cycle.

---

## How it works, in plain words

Start here. The exact rules are in the next section, *How the data fits together*.

### The short version

1. **The Asset Register is our list of machines.** For each machine it records who owns it (the team), what it is for (the service), how important it is (the **Tier**) and whether it faces the Internet (the **exposure**). People decide these. No import or sync ever changes them.
2. **Qualys tells us what is wrong with each machine.** Once a day the server downloads every finding from the Qualys API. The first editor who opens the portal after that applies the download. The *Vuln Management* badge shows this, and nobody needs to do anything else.
3. **Automox tells us whether a machine is being patched.** **endoflife.date** (plus our own dates) tells us whether its operating system still gets security fixes.
4. **Rules turn every finding into a priority and a due date.** The priority (P1 to P4) comes from how dangerous the finding is and how important the machine is. The due date is the date Qualys first found the problem plus 14 days for P1, 30 for P2, 90 for P3 and 180 for P4.
5. **Every machine gets a status, and every team gets one headline:** ✓ On track, ◐ Slipping, ✖ Behind or ? Not measurable. The headline mostly answers one question: *are we fixing our new P1 and P2 findings in time?*
6. **The reports show this same data in different ways.** Nothing is re-entered for a report.

```mermaid
flowchart LR
  Q["Qualys<br/>what is wrong"] --> J
  A["Automox<br/>is it patched"] --> J
  E["End-of-life dates<br/>is the OS supported"] --> J
  R["Asset Register<br/>owner, Tier, exposure<br/>(set by people)"] --> J
  J["Joined per machine"] --> P["Each finding:<br/>priority P1-P4<br/>+ due date"]
  P --> S["Each machine:<br/>5 checks"]
  S --> T["Each team:<br/>On track / Slipping /<br/>Behind / Not measurable"]
  T --> O["Status page,<br/>Team Risk Report,<br/>other reports"]
```

### How a finding gets its priority

**Step 1: how dangerous is the finding?** Qualys's own data decides this:

| Finding tier | Meaning |
|---|---|
| **Fix now** | Known to be exploited (CISA KEV, active attacks, ransomware, wormable, zero day). |
| **This sprint** | Qualys Detection Score (QDS) of 70 or more, or remote code execution with a public exploit. |
| **Scheduled** | Severity 5, or QDS 40 or more. |
| **Routine** | Everything else. |

**Step 2: how important is the machine?** Its Tier comes from the register, where people set it by hand, like the owner. Tier 1 = Critical (it delivers a key service, or a critical service relies on it), Tier 2 = Supporting, Tier 3 = Other. You can give the tiers your own names and meanings on the Organisation setup page.

**Step 3: read the priority from the table.** An Internet-facing machine moves one step more urgent (P3 becomes P2, for example).

| | Tier 1 | Tier 2 (or not set) | Tier 3 |
|---|---|---|---|
| **Fix now** | P1 | P1 | P2 |
| **This sprint** | P2 | P2 | P3 |
| **Scheduled** | P3 | P3 | P4 |
| **Routine** | P4 | P4 | P4 |

*Example:* a severity 5 finding (Scheduled) on an internal Tier 3 server is **P4**, due 180 days after Qualys first found it. The same finding on an Internet-facing Tier 1 server is **P2** (P3 moved up one step), due in 30 days.

Administrators can change all these numbers on the **⚙ Organisation setup → Status rules**. Everyone can read them there.

### Two ready-made rule sets

The table and days above are the **Standard** rule set. The Status Rules page can switch to a second one with one button, and back again.

| | Standard | UK (NCSC + Cyber Essentials) |
|---|---|---|
| What the machine's Tier does | Changes the priority (the table above) | Decides what is worked on first; it never extends a deadline |
| Known exploited | P1 on Tier 1 and 2, P2 on Tier 3 | P1 on every machine |
| Severity 4 or 5 with a patch | Follows its Qualys score | At least P2 |
| Due, from first found | P1 14 days, P2 30, P3 90, P4 180 | P1 14 days, P2 14, P3 30, P4 90 |
| Internet-facing machines | One step more urgent | One step more urgent, and P1 and P2 due in 5 days |

**Where the UK figures come from:**
- **NCSC vulnerability management guidance:** prioritise Internet-facing services; update them within 5 days, operating systems and applications within 7, internal services within 14; go faster when a vulnerability is being exploited.
- **Cyber Essentials:** critical and high-risk fixes within 14 days of release, on every device in scope.
- **The P3 and P4 days** (30 and 90) are not set by either source; they are this portal's choice for lower-severity findings, and can be changed.

**Two limits to know about:**
- The clock starts when the scanner **first finds** the problem, not when the vendor released the patch. The Qualys API has no patch release date (checked against a live account: the KnowledgeBase reply has the date Qualys published its check, but no patch date). With a daily sync the two are usually a day or so apart, but a machine that is scanned late gets its 14 days from the scan.
- **"Critical or high" = CVSS 7 or above** (the Cyber Essentials test) whenever the finding has a CVSS score, and Qualys severity 4 or 5 when it has none. CSV exports carry CVSS. The API sync carries it only when **CVSS Scoring is switched on** for your Qualys subscription (a Qualys administrator's setting); with it off, the API sync falls back to severity. On the 29 Oct test export, 2,843 findings were severity 4 or 5 but scored under CVSS 7, so CVSS makes the rule noticeably narrower.

Switching rule set works out the priority and due date of every open finding again. Expect many more P1 and P2 findings under the UK set, because it treats every patchable severity 4 or 5 finding as urgent.

### New findings and the backlog

On the **go-live date** (the first day the rules were used), many findings were already old and overdue. Holding a team to 14 days for something found two years ago would make every team ✖ Behind from day one. The two kinds are therefore counted apart:

- **New findings** (first found on or after go-live) must meet the normal due dates. They decide whether a team is On track or Slipping.
- **Backlog** (first found before go-live) is the existing debt. It has its own deadlines: P1 cleared by go-live + 60 days, P2 by go-live + 90 days. If backlog P1/P2 are still open past those dates, the team is ✖ Behind. The team page has a burn-down chart of the backlog against its target.

### What the team headline means

| Headline | When |
|---|---|
| ✓ **On track** | At least 95% of new P1/P2 findings are within their due date, and no Tier 1 machine runs an unsupported OS. |
| ◐ **Slipping** | 80-95% within due date, **or** a team that would be On track whose figures got worse since about a day ago. |
| ✖ **Behind** | Under 80%, **or** a Tier 1 machine runs an unsupported OS, **or** backlog P1/P2 are past their target. |
| ? **Not measurable** | The figures cannot be trusted: under 80% of the team's machines were scanned recently, or more than 20% have no Tier. |

Each machine also gets five checks, and its overall state is the worst of them:
- **vulnerabilities** (✖ overdue P1/P2; ▲ P1/P2 with no task yet);
- **scan coverage** (✓ scanned in the last 14 days);
- **end of life**;
- **patching** (only for the teams patched by Automox);
- **exceptions** (✖ an accepted risk that has expired).

### What people have to do

The data cannot do these jobs itself. Until they are done, the reports are incomplete (a team shows ? Not measurable, or machines are counted at the wrong importance).

| Job | Why it matters | Where |
|---|---|---|
| **1. Approve new machines** | Gives each machine an owner and a service. New Qualys hosts arrive as *Unrecognised*, and Unassigned machines belong to no team. | Review Queue |
| **2. Set the Tier** of every machine | Without a Tier a machine counts as Tier 2. If more than 20% of a team's machines have no Tier, the team shows ? Not measurable. | Asset Register: filter *? Tier not set*, tick the machines, bulk edit *Tier* |
| **3. Set the exposure** (Internet facing or internal) | Internet-facing machines get priorities one step more urgent. Unknown exposure counts as internal. | Asset Register, Edit or bulk edit |
| **4. Mark appliances** *Cannot take an Automox agent* | Otherwise they show ✖ no agent on the patching check. | Edit, or bulk edit *Automox* |
| **5. Track the fixes** | A P1/P2 with no task shows ▲. A task records who fixes it and by when, and later syncs tick it off when Qualys no longer finds the problem. | ＋ Track on a fix row (Vuln Management), then the 🛠️ Remediation page |
| **6. Record accepted risks** | An exception takes those findings out of every count until its expiry date. After that date they count again. | ⚖ on a fix row, or *Accept risk* on a machine |

Jobs 2 and 3 are the big ones, but each is done once per machine. Jobs 1, 5 and 6 come up as new findings and machines appear.

### Turning it into a report

**Every day (automatic):** the Qualys sync runs. It is applied when an editor opens the portal. A snapshot of every team's figures is stored for the trend arrows and charts.

**Every week (each team):**
1. Open **🛡️ Vuln Management** and set *Showing: Team* to your team.
2. Machine owners work down list 1, **Machines to fix first**. Rollouts work down list 2, **Fixes that clear the most**.
3. Use **＋ Track** on list 2 to make tasks for the P1/P2 fixes that have none.
4. **🚦 Status** shows how the team is doing against the due dates.

**Every month (the management report):**
1. **Check the data is fresh.** On **🚦 Status**, *Data as of* lists every source with its date and flags any that are too old. Do not report on stale data.
2. **The one-page headline:** **🚦 Status** for the whole estate shows each team's headline, compliance, overdue and backlog figures, and ▲/▼ trend since yesterday. Press **🖨 Print** (save as PDF).
3. **One report per team:** open **📄 Team Risk Reports**, choose the team and *Actionable Only*, then press **🖨️ Print PDF**. It covers the summary, riskiest services and machines, the fix queue, governance gaps, actions for the next 30 days and remediation progress.
4. **Add as needed:** the **⏳ End of Life Report** (OS and hardware that need upgrading), **🩹 Patch Coverage** (Automox gaps) and **🛠️ Remediation** (tasks, overdue, closed on time). Each of these has *Export CSV*.

**Which page answers which question:**

| Question | Page |
|---|---|
| How is each team doing, and is it getting better? | 🚦 Status (estate view and team charts) |
| What exactly should team X fix first? | 🚦 Status team page, or 📄 Team Risk Report |
| Which machines should we fix first? | 🛡️ Vuln Management, list 1 *Machines to fix first* |
| Which fix clears the most machines? | 🛡️ Vuln Management, list 2 *Fixes that clear the most* |
| Who is fixing what, and is it late? | 🛠️ Remediation |
| Which machines run an OS that is out of support, or soon will be? | ⏳ End of Life Report |
| Which machines are not being patched? | 🩹 Patch Coverage |
| What did we accept, and when does it expire? | ✅ Risk Acceptances |
| What do the rules say? | ⚙ Organisation setup → Status rules |

### When the numbers look wrong

- **? Not measurable:** set the Tiers (job 2), or check scan coverage. Machines Qualys has not scanned in 14 days cannot be judged.
- **Lots of Unassigned:** approve the Unrecognised machines in the Review Queue.
- **A finding came back:** an exception expired, or Qualys found the problem again after a task was verified (the task shows ⚠ REOPENED).
- **Figures did not change today:** the day's sync has not been applied yet. Opening the portal as an editor applies it. Its state is on Vuln Management (badge, sync panel and history).

---

## How the data fits together

The portal combines several sources. The **Asset Register** is the hub: every other source is matched to a register asset, and every report starts from the register, so ownership, service and scope always come from it. This section describes how it works as of **v3.18**. The gaps at the end were the input to the status design (`docs/vulnerability-status-design.md`); most are now closed.

```mermaid
flowchart LR
  subgraph Sources
    AE["Qualys asset export (CSV)"]
    INV["Platform inventory list"]
    QF["Qualys findings<br/>API sync or CSV export"]
    KB["Qualys KnowledgeBase"]
    CS["Qualys CSAM<br/>TruRisk, criticality, tags"]
    AX["Automox<br/>agents, waiting patches"]
    EOL["endoflife.date +<br/>your own EOL dates"]
  end
  subgraph People
    RQ["Review Queue decisions"]
    ED["Register edits<br/>owner, service, exposure, OS"]
    RA["Risk acceptances"]
    TK["Remediation tasks"]
  end
  AE --> RQ
  INV --> RQ
  RQ --> REG[("Asset Register")]
  ED --> REG
  RA --> REG
  QF --> FS[("Findings store<br/>+ per-asset summaries")]
  KB --> FS
  CS --> FS
  REG --> FS
  REG --> OUT
  FS --> OUT
  AX --> OUT
  EOL --> OUT
  TK --> OUT
  FS -. "imports and syncs verify" .-> TK
  AX -. "patch evidence" .-> TK
  subgraph OUT["Pages and reports"]
    D["Dashboard"]
    VM["Vulnerability Management"]
    TR["Team Risk Report"]
    ER["End of Life Report"]
    PC["Patch Coverage"]
    RM["Remediation"]
  end
```

### The sources

| Source | How it arrives | How often | Matched on | What it provides |
|---|---|---|---|---|
| **Qualys asset export** (Asset Datalist CSV) | Import Data | by hand | asset id, then name | New assets for the Review Queue. On re-import, existing assets get only their lifecycle stages, hardware name and Qualys criticality refreshed. |
| **Platform inventory** (list of names) | Import Data | by hand | name | Suggests the *Platform* owner for new assets. |
| **Qualys findings** | API sync (v3.13) or Asset Vuln Datalist CSV | daily sync, or by hand | asset id, then name | Every finding (QID, port, status incl. Fixed, first and last found, QDS). The sync is complete. CSV exports are capped at 50,000 rows and 500 per asset. |
| **Qualys KnowledgeBase** | with the sync (CSV: in the rows) | each sync | QID | Title, CVEs, threat flags (exploited, ransomware, etc.), patchable, solution. |
| **Qualys CSAM** | with the sync (CSV: in the rows) | each sync | asset id | TruRisk score, Asset Criticality Score (1-5), tags. |
| **Automox** | API sync (v3.12) | by hand or every N hours | hand link, then full name, short name, IP | Agent and check-in, waiting patches (with CVEs), policies, reboots. |
| **endoflife.date** | fetched by the page | cached a week | OS product and version | The date security fixes stop for each OS release. |
| **Your EOL dates** | End of Life Report | by hand | text match on the OS | Your own dates, e.g. extended support. |
| **Review Queue** | people | as new assets appear | - | Owner and service of each new asset, or reject it. |
| **⚖ OS check** (top of the Review Queue, v4.9) | Qualys + Automox | each visit | asset match | Machines where Qualys and Automox report a different operating system. |
| **Register edits** | people | any time | - | Owner, service, environment, status, exposure, criticality, OS correction. |
| **Exceptions** (risk acceptances) | people | any time | asset + QIDs, or whole asset | Accepted, with reason, control, proposer, approver, review and expiry dates. Per finding by default (v3.17). |
| **Remediation tasks** | people (Track buttons) | any time | asset + QIDs / OS / hardware | Who fixes what by when. Imports, syncs and Automox tick assets off. |

### Matching one machine across sources
- **Register assets** are keyed by a normalised name: lower case, with the company domain suffixes removed. They also carry the Qualys asset id.
- **Qualys findings and scores** match by asset id first, then by normalised name.
  - A Qualys host that matches nothing is added to the register flagged **Unrecognised**, with a Review Queue item and suggested owner and service. Hosts with no findings are not added.
  - Qualys often has two records for one machine: an IP-scanned one and a Cloud Agent one. Both map to the same register asset; an open finding beats a Fixed copy, and the higher TruRisk is kept.
- **Automox devices** match by a hand link first, then the full name, the short name and finally the IP. Ambiguous or duplicate matches wait under *To check*.
- **New assets** get a suggested owner: the main team's inventory list first, then the name rules, then the service type (all set on the Organisation setup page). People decide in the Review Queue. Qualys tags are **never** used for ownership, because they are often wrong.

### When sources disagree
| Field | Rule today |
|---|---|
| Owner, service, environment, exposure | Register only (Review Queue decision or edit). No import overwrites them. |
| Operating system | Your register edit wins. Qualys's OS is kept beside it, and a change in Qualys's OS flags the edit for checking. |
| OS end of life | Your EOL table, then endoflife.date. A Qualys stage of *EOL/EOS* always counts as unsupported. |
| Hardware stage | Qualys asset export. |
| Asset importance | **Tier** 1-3 (v3.15), set by people in the Review Queue, Edit or bulk edit; who and when are recorded; imports never change it. An unset tier counts as Tier 2 and is listed as a gap. Qualys's Asset Criticality Score is shown as a hint only, because it follows Qualys tags. The old register *Criticality* is retired (hand-set values are listed as suggestions on the Status Rules page). |
| TruRisk used in reports | The latest findings import or sync, and nothing else. A machine that has no score there shows "-" (v4.2; earlier versions fell back to a copy kept from approval). |
| Whether a finding is open | Its Qualys status: New, Active and Re-Opened are open. **Fixed is never counted as open** (v3.12.1); it only verifies remediation. |

### From findings to priorities
- **Action priority P1-P4** (v3.15) = the finding tier (below) × the asset's Tier, from the matrix on the **⚙ Organisation setup → Status rules** (Fix now: P1 on Tier 1 and 2, P2 on Tier 3; This sprint: P2/P2/P3; Scheduled: P3/P3/P4; Routine: P4). Internet-facing assets are one step more urgent. Unknown exposure counts as Internal.
- **Due date** = first found + the SLA for its priority (P1 14 days, P2 30, P3 90, P4 180). Findings first found **before the go-live date** (the day the rules were first used, or as set) are the **Backlog**: due at go-live + their backlog target (P1 60 days, P2 90, P3 90, P4 180), and reported apart. A task never moves a finding's due date.
- **Tier of a finding:**
  - **Fix now:** the QID is known exploited (CISA KEV, active attacks, ransomware, wormable, zero day).
  - **This sprint:** QDS 70 or more, or remote code execution with a public exploit.
  - **Scheduled:** severity 5 or QDS 40 or more.
  - **Routine:** everything else.
  - QDS comes from the API sync; a CSV gives QVS, which is almost always the same number.
- **Asset order:** see *Vulnerability Management: where to focus* for how machines and fixes are ranked.
- **Fixes** are grouped by QID (one row per fix, with how many assets need it). Related updates are folded into families.
- **Risk-accepted assets** are left out of the default views (*Open (Actionable)*). Choosing *All* shows them, counted apart.

### How each page is built
| Page or report | Uses |
|---|---|
| **Dashboard** | Register counts, Review Queue, per-asset finding summaries, coverage, remediation figures. |
| **Vulnerability Management** | Register filtered by team, exposure and risk status, joined to the **open** findings with their priorities: two ranked lists, machines and fixes (v3.19). Coverage and Qualys sync in *Data & imports*. |
| **Team Risk Report** | The same join for one team, in the same terms as the rest of the portal (v4.6): the team's status headline and figures, *Machines to fix first*, *Fixes that clear the most*, the Patch Plan split (from Automox), data gaps, recommended actions, remediation progress and the AI plan. Unsupported operating systems count in the status headline; the full end-of-life detail stays on the End of Life Report. |
| **End of Life Report** | Register OS, hardware and Qualys lifecycle stages, EOL dates, EOL software QIDs from findings, remediation tasks. |
| **Patch Coverage** | Register joined to Automox devices, and to open findings by CVE. |
| **Remediation** | Tasks, verified by findings imports or syncs (complete sync: absence on a scanned host = fixed) and by Automox (patch seen waiting, then installed). |

### Freshness and what "no findings" means
- Each source has its own date: the asset export when last imported, findings at the last sync or import, Automox at its last sync, endoflife.date within a week. The coverage panel names the findings sources and the sync panel shows the last sync. **The other pages and reports do not yet say how old their inputs are.**
- An asset with no findings is **clean only if Qualys scanned it**. Never-scanned hosts are left out of a sync (unknown, not clean). Hosts the sync does not cover keep what older CSV imports gave them, which may have been capped.

### Known gaps (input to the joined-up design)
1. ~~Two criticalities~~ **Done in v3.15:** one Tier, set by people (see above).
2. ~~Two TruRisk values~~ **Done in v4.2:** the register no longer keeps its own copy (or an "effective risk"); reports and pages use the latest import or sync only. *Before:* The register keeps the value from approval and an "effective risk", while the reports use the latest sync. Since v3.15, exposure does feed the priorities (Internet facing = one step more urgent); retiring the register's frozen copy is still to do.
3. ~~No single status per team~~ **Done in v3.16:** the 🚦 Status page (see *Status page*).
4. ~~No "data as of"~~ **Done in v3.16:** on the Status page and the Team Risk Report.
5. ~~Risk acceptance is per asset~~ **Done in v3.17:** per-finding exceptions with expiry (see *Exceptions*).
6. ~~Organisation values in code~~ **Done:** teams, domain suffixes, name and service rules and the export query examples are on the ⚙ Organisation setup page (see *Organisation setup*).

---

## Features

### Asset Reconciliation

Compare current asset discovery data against the Asset Register.

Identify:

- Existing Assets
- New Assets
- Missing Assets
- Changed Assets
- Ownership Conflicts

### Asset Register

Maintain:

- Ownership
- Service Classification
- Environment
- Criticality
- Lifecycle Status

Filter the register by keyword (name, IP, OS, tag, service), owner, service, environment, status, exposure, criticality and risk status. Tick assets (the header box selects everything the filters show), then use the blue bar to set owner, status, environment, service type, exposure or criticality on all of them at once. Only the fields you choose change, and you confirm before anything is applied.

### Review Queue

Provide a workflow for:

- Approving assets
- Rejecting assets
- Reassigning ownership
- Retiring assets

#### Correcting the operating system (v3.9)

Qualys sometimes detects the wrong OS. Change it like any other field: **Edit** on the asset, or **Operating system** in the register's bulk edit (type `-` there to go back to what Qualys reports; in Edit, empty the field).

- Imports never overwrite an edited OS. What Qualys reports is kept beside it (shown in Edit and on hover). If Qualys later reports a *different* OS, the asset shows **⚠ OS edited, Qualys changed** until someone checks it and saves the asset again.
- The edited OS is used everywhere: End of Life dates and status, remediation tasks, search, exports and AI prompts. The Qualys lifecycle stage is ignored for an edited asset (it belongs to the OS Qualys detected). Searching the OS field also finds the Qualys value.
- Edits show as **✎ OS edited** in the register and the End of Life list, and appear on the History page like other register changes.

#### Searching (v3.7)

The register keyword box and the End of Life asset list share one search:

- **Search in**: All fields, or one field (register: Name, IP, OS, Tags, Service, Owner; End of Life list: Name, OS, Owner, Service, Hardware). With *All fields*, a row matched outside its name shows `matched: tags` (etc.), because Qualys tags such as *My Team* and *Cloud Agent* match a lot.
- **Plain words** match anywhere ("contains"); several words must all match.
- **Wildcards** `*` (any characters) and `?` (one character): the pattern must match a whole value, so `web01*` = names starting web01, `*db0?` = names ending db0 plus one character. Lists (tags, IP addresses) are matched item by item, and OS names also without the Qualys build number.
- **Regular expression** between slashes, case-insensitive: `/^(lon|man)1.*web/`. A mistake shows "Invalid regular expression" under the box.

### Priorities, due dates and the backlog (v3.15)

Phase A of the joined-up status design (`docs/vulnerability-status-design.md`):
- **Tier** column, filter (including "? Tier not set"), Edit and bulk edit in the Asset Register. The Review Queue's bulk *Approve* asks for Tier and exposure (both optional), and since v4.2 each row has its own Tier and Exposure choices for the single *Approve* button.
- **⚙ Organisation setup → Status rules**: the data gaps (no tier, unknown exposure, old criticality values), the priority matrix, the Internet-facing step, SLA days, go-live date and backlog targets, the status check limits, the teams patched by Automox, and the staleness limits. Only administrators can change them; everyone can read them.
- Every open finding gets a priority, a due date and a backlog flag. Tasks made with *Track* take the most urgent priority of their findings and their earliest due date. Older tasks show their tier as P1-P4. The SLA settings are now named P1-P4.
- A Qualys API sync records each asset's last scan date (for the scan coverage check in phase B).

### Status page (v3.16)

Phase B of the status design. **🚦 Status** joins every source into one status per asset and per team; the Dashboard shows the same team headline.
- **Five checks per asset**, each with a state, a reason and its source:
  - **Vulnerabilities:** ✖ a P1/P2 past its due date; ▲ P1/P2 not covered by an open task; ◐ all tracked and in time; ✓ none.
  - **Scan coverage:** ✓ scanned within 14 days; ◐ 15-30 days; ? older, never, or not in the Qualys data. A CSV import has no scan date, so it shows "?" without overriding the asset.
  - **End of life:** ✖ unsupported; ▲ ends within 6 months; ◐ within 12; ? OS not recognised.
  - **Patching**, only for the teams set as patched by Automox: ✖ no agent; ▲ policy failing or reboot pending; ◐ patches waiting; ? stale agent or match to check. Other teams show *n/a*.
  - **Exceptions:** ✖ acceptance expired; ◐ review due.
- **Overall asset status** = the worst check. ? Unknown when the asset was not scanned recently, because its findings cannot be trusted.
- **Team status** (the headline):
  - ✓ **On track:** at least 95% of **new** P1/P2 findings within their due date, and no Tier 1 asset on an unsupported OS.
  - ◐ **Slipping:** 80-95%.
  - ✖ **Behind:** under 80%, or a Tier 1 asset on an unsupported OS, or **backlog P1/P2 still open past their target date** (v3.18.2).
  - ? **Not measurable:** scan coverage under 80%, or more than 20% of the team's assets have no tier.
  - Also shown: overdue P1/P2, the **backlog** P1/P2 with their target dates, unsupported OS, scan coverage, **agent coverage** (assets with a working Automox agent, for the teams patched by Automox), and the gaps (no tier, unknown exposure).
- **Unassigned:** assets whose owner is Unknown or Unrecognised form their own group, listed first.
- **Team page:** the assets that need doing now (✖ and ▲) first, with all five checks per asset. It can be printed.
- **Data as of:** every source with its date, flagged when older than its limit (Status Rules page). It is also shown in the Team Risk Report.
- **Priorities elsewhere:** Vulnerability Management ranks machines and fixes by priority (see *Where to focus*, v3.19). The Team Risk Report ranks assets by worst priority, then Tier, then TruRisk. An asset's findings show their priority and due date.
- The limits are all on ⚙ Organisation setup → Status rules. Only administrators can change them; the server refuses changes from anyone else, except that an editor's page sets the go-live date once, when it is still empty.
- **Automox does not apply to some assets** (appliances, network devices). Tick *Cannot take an Automox agent* in Edit, or use the bulk *Automox* field: the patching check then shows n/a instead of ✖ no agent.
- **Scan dates** from the sync are kept in their own record (`gov_scan_dates`), so the daily apply does not rewrite the register under other people's edits.
- **Speed at all-hosts scale (v3.18.1):** the findings download is sent in large blocks and compressed by the web proxy (180,000 findings: 65 MB → 5 MB, and 52 s → 1.5 s on the server), so the Status page opens in a few seconds.
- **A page opened before a sync added new assets** (Unrecognised hosts) has an old copy of the register: editing it then shows *changed by someone else*, so reload first. Scan dates and everything else a daily sync changes no longer touch the register.
- **The Dashboard card** shows the latest snapshot (with its date), so landing on the Dashboard stays quick; the Status page works the status out live.

### Exceptions (v3.17)

Phase C of the status design: one mechanism for accepted risk.
- **Two scopes:**
  - **Specific findings** (the default): chosen QIDs on chosen assets. Only those findings are excepted; anything new on the assets still counts.
  - **Whole asset:** hides findings that appear later too, so it is marked ◐ and listed for conversion.
- **Ways to record one:**
  - the ⚖ button on a fix row in Vulnerability Management (the assets and QIDs come from the row),
  - *Accept risk* on an asset (type the QIDs, or choose whole asset),
  - setting a vulnerability task to *Risk accepted*, which opens the dialog with the task's assets and QIDs. Until it is recorded, the findings keep counting.
- **While in date** (status *Risk Accepted*, expiry not passed), the covered findings are left out of every count, priority and SLA figure, the way Fixed findings are. The asset's exceptions check says how many are excepted.
- **When the expiry date passes,** the findings count again automatically. A whole-asset acceptance then counts as Open again, and the asset's exceptions check shows ✖ *exception expired* until someone renews or revokes it. Past the review date: ◐.
- **The Risk Acceptances page** shows the scope of each record. Revoking a per-finding exception leaves the asset's own status alone.

### Status trend (v3.18)

Phase D of the status design.
- **Snapshots:** after each applied Qualys sync, a snapshot of every team's figures is stored (`gov_status_history`, the last 400, in backups): status, SLA compliance, overdue, backlog P1 and P2, asset states, coverage and gaps. Editors can also save one by hand from the Status page (useful with CSV imports).
- **Arrows on the estate table:** the change since about a day ago (the newest snapshot at least 20 hours old), as ▲ better / ▼ worse in words.
- **"Getting worse" means Slipping:** a team that would be On track is shown ◐ Slipping when its compliance fell or its overdue count rose since then.
- **Team page charts:**
  - **New P1/P2 within their due date (%)** over time.
  - **Backlog P1/P2 still open against the target:** the dashed line reaches zero for P1 by go-live + 60 days and for P2 by go-live + 90 days, starting from the backlog at go-live.
  - Hover a point for its value. A table view of the last 30 snapshots is underneath.

### Patch Plan (v4.5, on the demo first)

**🗓️ Patch Plan** sets every open Qualys finding against Automox and puts it in exactly one of four sections, for a team and an urgency (All, P1, P1–P2, P1–P3):

| Section | Rule |
|---|---|
| ✋ **Manual remediation: the gap** | The team is not patched by Automox, the machine cannot take an agent or has none, Automox has no waiting patch for it, or no patch exists at all (configuration findings, end of life). Automox's automation will not fix these. |
| ⚠ **Automox has a patch, but it is blocked** | A waiting patch exists, but the agent has not checked in, a reboot is pending, the patch is deferred, the device has no active automatic patch policy that installs it, or that policy's next run is after the period. |
| ⟳ **Automox will patch by** *date* | A waiting patch names the finding's CVE (or, marked ≈, matches its package name, as for Linux kernels), the agent is healthy, and an active automatic patch policy that installs it runs within the period. A policy that shows *not compliant* is a note, not a block: Automox retries at the next run. |
| ✓ **Patched in the last** *N* **days** | Qualys no longer finds it, or Automox has installed the patch and Qualys has still to rescan. |

- **After a release that changes the Automox sync**, or on a new server, press **⟳ Sync from Automox** once: until the patch policies have been read, the page says so at the top and nothing can count as "Automox will patch".
- **The period** is 7 days by default; change it on ⚙ Organisation setup → Status rules (*Patch Plan looks ahead*).
- Each section lists its fixes in the same order as *Fixes that clear the most*, with the reasons in words and counts, and a **⬇ List** of machine names (one per line, an Ansible inventory) per fix and for the whole section. The gap's list is the manual work.
- Clicking a fix opens its page with the team and urgency kept.
- **📏 Did Automox do what it said? (v4.8):** at the bottom of the Patch Plan. After each applied Qualys sync, every finding in *Automox will patch* becomes a **promise**, recorded once with the patch run Automox gave (it is never moved later). Two days after that run, to give Qualys time to rescan, the promise is settled: **✓ kept** if Qualys no longer finds it, **✗ missed** if it is still open and the machine has been scanned since the run (a machine not rescanned within a further 7 days counts as missed, *not rescanned*). Findings excepted in the meantime and machines that leave the register are dropped, not counted. The panel shows the kept percentage for the last 4 weeks by week of the patch run, what is still to be checked, and the missed fixes with the reason as far as it can be told (*Automox still has it waiting*, or why it is now blocked) and a **⬇ List** of the machines. The same one-line result appears on the Simple Dashboard and the Team Risk Report. Stored in `gov_plan_forecast` (in backups): open promises, weekly totals per team (about 4 months) and the last 300 misses.
- **When Automox will patch (v4.5.2):** Automox does not report a next patch time for devices (checked on a live account: empty for all 275). Each Automox sync therefore also reads the **patch policies** (read-only): their next run (`next_remediation`), whether they are active and automatic, and which patches they install (all, or a severity filter). A device's next patch run is the earliest of its policies that would install the waiting patch. Patch Coverage shows it on each device as *Next patch run*, with the policy's name.
- **Limits:** the match between a finding and an Automox patch is by CVE, else by package name (≈). Automox names CVEs mostly for Windows updates, so a Linux "patch everything" policy may fix more than the plan shows. Policy contents beyond "all" or a severity filter (named patches, advanced rules) are not read.

### Simple and Advanced views (v4.7)

A switch at the top of the sidebar: **● Simple / ○ Advanced**. It is remembered per person, in their browser, and **Simple is the default** for everyone.

- **Simple** shows four pages: 📊 Dashboard, 🗓️ Patch Plan, 📄 Team Risk Reports and ⏳ End of Life Report. Its Dashboard has four panels: status by team, the Patch Plan for this week (the team chosen on the Patch Plan, else the main team), end of life (no security fixes any more / ending within 6 and 12 months / not recognised), and *Data as of* in one line.
- **Advanced** shows every page and setting. Since v4.15 both views have the same Dashboard; Advanced adds the Register, Risk acceptances and Remediation panels.
- It is a layout, not access control: anyone can switch. Links from a Simple page to an Advanced one (a fix's page, Organisation setup) still work. Who may change what is still decided by the user roles.

### Team Risk Report (v4.6)

The printable report for one team (or the whole estate), rebuilt to match the pages people work from. Choose the team and risk status at the top, then **🖨️ Print PDF**.

1. **Summary:** the team's status headline from 🚦 Status (✓ On track / ◐ Slipping / ✖ Behind / ? Not measurable, with the reason), new P1/P2 within their due date, P1/P2 overdue, open P1 findings, and the backlog against its target.
2. **Machines to fix first** and 3. **Fixes that clear the most:** the top 10 of each, ranked exactly as on Vuln Management, with tiers, P1/P2 counts, *why it is here*, due dates and any task covering each fix.
4. **Patch Plan:** how the team's open findings split between manual remediation, Automox patch blocked, Automox will patch within the period, and patched recently, with the largest manual fixes. The same numbers as the 🗓️ Patch Plan page (needs Automox).
5. **Data gaps:** machines with no owner, no service, no tier, unknown exposure, or not scanned recently.
6. **Recommended actions**, in P1–P4 terms: overdue P1/P2, overdue or reopened tasks, P1 fixes with no task, the first machine to fix, the manual work, machines without an automatic patch policy, expired exceptions, tiers to set.
7. **Remediation progress** and 8. the **AI plan**, as before.

### Remembered filters (v4.3)

Filter choices are remembered **per person, in their own browser**, and come back on the next visit: Vuln Management (team, exposure, risk, urgency, more filters, grouping, rows shown), the Asset Register and Review Queue filters, the team on Status, Team Risk Reports, End of Life (and its status, reason, criticality and field filters), Patch Coverage (team and priority), and Remediation. Searches typed into boxes are not remembered. Nothing is stored on the server; a private window, another browser or cleared site data simply starts with the defaults. *Clear filters* on Vuln Management goes back to the defaults (and remembers that).

### Automox on the Dashboard (v4.2.1)

Under the Qualys data box, the Dashboard shows a matching Automox box (same layout, v4.3.1) saying when Automox data last came in: date and time, devices, waiting patches, who started it, and whether a sync is scheduled. It says ✔ when it is recent, ⚠ when it is older than the *Data is stale after* limit for Automox (Status Rules, default 7 days) or has never run, ⟳ while a sync is running, and ✗ when the last sync failed. Shown only on a server with Automox set up.

### Organisation setup

Everything specific to one organisation now lives on the **⚙ Organisation setup** page. Since v4.5.1 it is the one settings page, in two parts chosen at the top (the chosen one marked ●): **⚙ Organisation** (below) and **📐 Status rules** (priorities, due dates, backlog, status checks, the Patch Plan period). It also holds **Manual imports (rarely needed)**: the Qualys asset export (still the only source of end-of-life lifecycle stages and hardware models, which the API does not supply) and a findings CSV for when the API sync is not available. Where the Qualys API sync is in use (a server, or the demo), the separate *Import Data* page and the CSV import on Vuln Management are hidden; a copy with no server keeps them, since imports are its only way in. It is stored in the database (`gov_org_settings`) and is part of every backup and restore. Only administrators can change it; the server refuses changes from anyone else. Everyone can read it.

- **Tier names and meanings.** The three tiers start as *Critical*, *Supporting* and *Other* (after the NCSC's guidance on critical assets and the systems they rely on). Rename them to suit your organisation. People set each machine's tier by hand in the Asset Register.
- **Teams** (the asset owners) and the **main team**. The main team owns the machines on the inventory list (Import Data), is counted on the Dashboard, is shown first on Patch Coverage, and is the default team patched by Automox. Every team list in the portal (filters, bulk edit, the Review Queue buttons, reports, tasks) is built from these. A team that is still used in the register always stays in the lists, so no asset loses its owner.
- **Domain suffixes**, removed from the end of machine names before Qualys, Automox and the register are matched. **Changing them changes how machines are matched**, so take a backup first; the page asks before saving a change.
- **Rules that suggest an owner and a service for new machines.** One rule per line, the first match wins: `starts`, `contains`, `ends` or `pattern` (a regular expression), the text, `=>`, then the result. For example `contains bkp => Platform`, or `tags contains monitoring => Monitoring` for a rule on the Qualys tags. A third list turns a service into an owner when no name rule matched (`Database => Platform`). **Try a name** shows how a name is matched and what it would get. People still decide in the Review Queue.
- **Words used in the portal:** the name under the portal title, the team the AI advises, and the Qualys export tip and example queries in *Data & imports*.
- **Export JSON / Import JSON** copy the setup between portals.

**A new portal** starts with example teams and a few generic service rules; the first administrator's visit saves them, and you change them on the page.

**A database or backup from before the setup page existed** has assets but no organisation setup. The portal then shows *Set up your organisation first* and pauses imports and Qualys syncs until an administrator saves the setup (or imports one, or restores a backup that includes it). Matching machine names with the wrong domain suffixes would create duplicate assets, so it waits instead of guessing.

### Vulnerability Management: where to focus (v3.19)

The page answers two questions: **which machines to fix first** and **which fixes clear the most**. It replaced the four boxes and four tabs of earlier versions. Those mixed tab links with filters, and showed "Fix now" three times.

- **Showing:** Team, Exposure and Risk status. **Urgency:** *All*, *P1*, *P1–P2* or *P1–P3*, the same P1–P4 as the Status page, the due dates and the tasks. The chosen urgency shows **●** and the others **○**, so no colour is needed. *More filters* holds Patchable and Severity.
- **One summary line** in plain text: what is shown, machines with findings, fixes, P1 findings, overdue P1/P2, and the share fixable by patching. Nothing in it is a button.
- **1. Machines to fix first** is ranked in this order:
  1. machines with overdue P1/P2 first;
  2. then the most P1, then the most P2;
  3. then Internet facing, then Tier 1;
  4. then the most P3;
  5. TruRisk only breaks ties.

  Each row says **why it is there** (e.g. *✖ 2 P1/P2 overdue · 3 P1 · 🌐 Internet facing*). Selecting rows and *Accept risk* work as before.
- **2. Fixes that clear the most** is ranked by urgency first, P1 before P2 and so on. Within each priority:
  1. overdue fixes first;
  2. then the most machines;
  3. then the most Internet-facing or Tier 1 machines among them (the **🌐 / T1** column);
  4. then QDS.

  Related updates are one row, as before (*Group similar fixes*). ＋ Track, ⚖ and the task markers are unchanged.
- **Why this order:** it follows the published guidance instead of a home-made score.
  - CISA's SSVC sorts vulnerabilities into action categories rather than adding numbers together.
  - The UK NCSC says to prioritise Internet-facing services, then the systems where an exploit would do the most harm, and points to SSVC.
  - Tenable's "top recommended actions" are sorted *by VPR category, then by decreasing assets affected*.
  - Our P1–P4 is the category (known exploited first, the machine's Tier, one step for Internet facing), so a P1 on one machine stays above a P2 on a hundred.
- Each list shows its top 10, with *Show all*, search and paging. A column header sorts by that column; **#** returns to the ranked order.
- **Machine lists for automation (v4.3.3):** **⬇ List** on a fix row, **⬇ Machine list** on the *Affected assets* table of a fix's own page (it follows that page's team filter or *Show all teams*), and **⬇ Machine list for these fixes** above the list (every fix in it, after any search) each download a plain text file: the machine names, one per line, sorted, no duplicates, no header. That is a ready-made Ansible inventory (`ansible-playbook -i fix_378332_Platform.txt patch.yml`). The names are as Qualys reports them (usually the full hostname; an IP address when Qualys only knows the IP), so they can be reached; the register's shorter name is used only when Qualys has none. Only machines within the page's filters are included.
- **Data & imports** (a button at the top, collapsed) holds the Qualys sync, CSV import, the export query tips and the coverage panel. It opens by itself while a sync runs or when there is no data yet. The top line always says how fresh the findings are (*Data: Qualys sync 16 Nov 06:12 ✓*, or *⚠ 3 days old*).
- Team comparison is on 🚦 Status (linked under the lists), so the *Teams & services* tab has gone.

### Fix pages keep the filters (v3.18.3)

Clicking a fix opens its page (the vendor solution, the AI plan and the affected assets). The page now keeps the filters of the page you came from. Before v3.18.3 it always listed every team's assets.
- **From Vuln Management:** the team, exposure, risk status, urgency, severity and patchable filters.
- **From a Team Risk Report:** its team and risk status.
- **From Patch Coverage:** its team.
- A bar at the top says what is shown, e.g. **🔎 Showing: Platform only · risk status Open · 38 of 65 affected assets**. Its *Show all teams* link lists every asset, and *Back to …* returns to the filtered view.
- **＋ Track this fix** and the AI plan use the same assets the page shows.
- Opening an asset from the page and going back keeps the filter. A fix opened from an asset's own list inherits it too.
- **From the End of Life Report** (v4.2): its team, for the end-of-life software list.
- Fixes opened from elsewhere, such as the Dashboard, still show every asset.
- Team lists everywhere are rebuilt on every page change, so a team that has just been given its first machine appears without reloading (v4.2).

### Remediation tracking (v3.8, step 1)

A **task** is one fix on a set of assets: a Qualys QID or fix family, an OS upgrade, end-of-life software, a hardware model, one asset, or a manual task. It has an owner team, an assignee (a portal user), a priority, a due date, a status, a change/ticket reference and a comment log.

- **Create**: *＋ Track* on the *Fixes that clear the most* list (Vuln Management), *＋ Track this fix* in Inspect, and in the End of Life Report on the OS, software and hardware tables, on each asset row and for the whole filtered list. The dialog lists the assets (ticked), leaves out assets already in an open task for the same fix, and offers **one task per owner team** when the assets belong to several teams.
- **Due dates** come from the deadline rules on the Remediation page (Fix now 14 days, This sprint 30, Scheduled 90, Routine 180; end of life 30 days before the security-fix date, or 30 days when it has already passed; other 30). Changing the rules does not move existing tasks.
- **Statuses**: Open, Planned, In progress, Fixed (awaiting scan), Verified, Risk accepted, Cancelled. Each asset in a task is open, fixed, verified, excluded or moved.
- **Split**: tick assets in a task and *split into a new task*; they show as "moved to TASK-…" in the original.
- **Reclassified machines**: change a machine's team (✎ next to it in the task, or anywhere else) and it leaves the task; it is listed under *⇄ now in another team* and comes back if its team is changed back.
- **Remediation page**: tiles (open, overdue, due in 14 days, awaiting scan, verified this month), filters (status, team, assignee incl. *Me* and *Unassigned*, type, overdue, due soon, search), bulk status/assignee/due, CSV export, deadline rules.
- **Server**: tasks are saved one at a time (`GET/POST /api/tasks`, `PUT /api/tasks/{id}` with the task's revision, `POST /api/tasks/{id}/comments`), so two people editing different tasks never clash; editing the same task at once gives "changed by … meanwhile" and shows their version. The server sets ids (TASK-0001…), who/when and the comment authors, checks the assignee is an enabled user (`GET /api/people`), and refuses whole-collection saves of the tasks. Task changes appear on the History page (asset changes as counts). Tasks and deadline rules are in backups and restores. Viewers can read tasks but not change them.
- **Local mode** (no server): tasks are kept in the browser; there are no assignees.

#### Checked by imports (v3.10, step 2)

Each asset in a task records what must change: the QIDs (vulnerability and end-of-life software tasks), the OS release, or the hardware model. Every import checks the open tasks (and verified ones, to catch a return):

- **Vulnerability export**: a tracked asset is **verified** when Qualys reports the QID *Fixed* for it, or when the QID is simply not there - but only if the file can prove it: the asset is in the file, the file is not cut off (Qualys's 50,000-row cap, or its notes say detections were left out), the asset has fewer than ~500 detections in it (Qualys's per-asset cap), and the QID appears somewhere in the file (a filtered export, e.g. CISA KEV only, leaves whole QIDs out). Otherwise the asset counts as "not provable" and stays as it was. The capped full exports therefore only verify through explicit *Fixed* rows; filtered exports below the cap (e.g. Platform assets only) verify by absence too.
- **Asset export**: an OS task's asset is verified when its OS release is no longer the one in the task (an OS edited in the register counts); a hardware task's when the model changed.
- A task whose assets are all verified **closes itself** (status Verified, with a comment). A verified asset whose finding comes back is reopened and its task shows **⚠ REOPENED**. An asset marked fixed by hand but still detected in a scan newer than the mark goes back to open with a note.
- Marking every asset of a task fixed sets the task to *Fixed, awaiting scan*.
- The import shows a one-line summary (verified, closed, came back, not provable).
- **Tracked markers**: fix rows in Vuln Management and the End of Life tables show the covering task (✓ TASK-0012, ⚠ when overdue, "30/65" when only part of the row's assets are tracked); ＋ creates a task for the rest. Asset detail lists the asset's tasks.

#### Figures (v3.11, step 3)

The **Dashboard** has a Remediation section and the **Team Risk Report** a section *7. Remediation Progress* for its scope (printed with the report):

- Tiles: open tasks (and assets still to fix), ⚠ overdue (share of open), due in 14 days, ⚠ reopened, verified this month (and fixed awaiting scan), **closed on time** (verified in the last 90 days by their due date) with the median days to close. On the Dashboard the tiles open the tracker with that filter.
- Tasks per month for the last 6 months: created (solid bars) and verified (striped bars), with the numbers and the open count at each month end in a table under the chart.
- Per team (Dashboard): open, overdue, assets to fix, verified in 90 days, on time. The five most overdue tasks.
- The report's recommended actions add: chase overdue tasks, look at reopened tasks, and Fix-now fixes that have no task yet.

### Risk Register

Support risk acceptance processes including:

- Acceptance Date
- Review Date
- Approved By
- Business Justification

### Reporting

Generate:

- Governance Reports
- Asset Ownership Reports
- Risk Reports
- Executive Summaries
- Action Plans
- End of Life Report (v3.4, dates v3.5): operating systems by the date security fixes stop (already unsupported, within 6 months, 6-12 months), hardware out of sale/support, and end-of-life software found by scans, per team

#### End of Life Report

Sources:

- **OS and hardware**: the Qualys lifecycle stages in the asset export (Asset Datalist CSV, columns `Operating System Lifecycle Stage` and `Hardware Lifecycle Stage`). Re-importing that export updates assets already in the register in place; nothing is queued for review again. Registers built before v3.4 show "No lifecycle data yet" until the export is re-imported.
- **Software**: every detection in the imported vulnerability exports whose Qualys title starts `EOL/Obsolete` (for example .NET 6, ESXi 7). This only covers assets that are in those exports, and filtered exports (for example only patchable or only CISA KEV) leave these QIDs out.

Qualys stages (CSAM): OS `GA` = supported; `EOL` = the publisher's first-level (mainstream) support has ended, so plan the upgrade; `EOL/EOS` = final support has ended and no more security fixes come, so upgrade, isolate or risk-accept now. Hardware `EOS` = end of sale (still supported); `OBS` = obsolete, no support. `Not Applicable` / `Unknown` = Qualys has no lifecycle for that release; the report counts these so a blank does not read as "supported".

**Dates (v3.5).** Each OS release gets the date its security fixes stop, from (1) the team's own table on the report (section 6, stored in the database as `gov_eol_dates`, included in backups, shared by everyone) and then (2) [endoflife.date](https://endoflife.date), fetched by the viewer's browser and kept a week (the ↻ Dates button fetches again). Covered: Windows Server, Windows 10/11 (by edition and feature update), RHEL, AlmaLinux, Rocky, Oracle Linux, CentOS, Debian, Ubuntu, SLES, ESXi, vCenter, Cisco IOS XE, FreeBSD. Anything else, or an OS name without a version, shows under "Releases with no date yet" with an *Add date* button.

Status, counted from today on the security-fix date: **Unsupported** (date passed, or Qualys says `EOL/EOS`), **Within 6 months**, **6-12 months**, **Over a year**, **No date**. The Qualys stage counts as well because endoflife.date lists RHEL by major version only: RHEL 9.2 is out of support (Qualys `EOL/EOS`) although RHEL 9 runs to 2032, and the fix is a `dnf update` to the latest minor. A date in your own table overrides both (for EUS or a paid extension).

**Acting on it (v3.6).** The asset list (section 5) has its own filters; the summary, OS table and hardware/software tables always show the whole scope.

- **Status**: Unsupported, Within 6 months, 6-12 months, Over a year, No date (tick any). EOL software and obsolete hardware count as Unsupported; hardware at end of sale counts as Over a year.
- **Reason**: Operating system, EOL software, Hardware. An asset is listed when one of its problems has a ticked reason AND a ticked status; it is placed by the most urgent of those.
- **Criticality** (all, 4-5, 5) and a **search** over asset, OS, owner, service and hardware.
- Clicking a summary tile sets the filters to exactly the assets behind its number.
- **Next action** per asset: *Upgrade OS now*, *Minor update to 9.x (dnf)*, *Plan OS upgrade before [date]*, *Remove or upgrade [software]*, *Replace hardware*, *Plan hardware refresh*, plus *Risk accepted until [date]* where a risk acceptance exists.
- **Export CSV** writes the filtered list (all rows, not only the 200 shown): asset, owner, service, criticality, TruRisk, status, OS, Qualys stage, security-fix date and source, hardware, EOL software count, next action, risk acceptance. Cells that start with `= + - @` are prefixed with `'` so Excel does not run them.

Assets are listed by the most urgent matching status, then Qualys criticality, then TruRisk.

### Patch Coverage from Automox (v3.12, server only)

The server reads Automox (**read-only**: GET requests only) and the sidebar page **🩹 Patch Coverage** shows it next to the register and the Qualys findings.

- **Setting up**: on the server, `./deploy.sh automox key` (paste the key; it goes into `.env`, readable by root only), then `./deploy.sh automox test`. The key never reaches the browser, logs or the database; the page only learns *configured: yes/no*. Only `./deploy.sh backup` saves it, locked with your passphrase (v4.46.1). Make the key for an Automox user with read access. If the key sees several organisations, choose one with `./deploy.sh automox org ID`. The server needs to reach `console.automox.com` on 443.
- **Syncing**: *⟳ Sync from Automox* (editors and admins) runs in the background: devices, then the patches waiting on them, then the installed patches of the devices that have open remediation tasks. Automox allows under 30 requests a minute, so the server spaces them out: about a minute for 275 devices and 11,000 waiting patches, plus about 3 requests per task device (at most 150 devices a sync). `./deploy.sh automox hours 24` adds a daily sync. Every sync is in the activity log.
- **Matching** an asset to a device: a hand link first, then the full name, the short name (before the first dot) and last the IP address (shown as *by IP only*: check those). **? To check** lists the rest: *Ambiguous* (several possible devices) and *Duplicate?* (the device fits another register asset better, often the same machine listed by name and by IP). Pick the device or say *No Automox agent*; links are shared and are in backups. Automox devices that are not in the register are listed with a box to link them.
- **Summary** (click a box to list those assets): ✓ Managed, ✗ No agent, ⏸ Stale agent (no check-in for 7 days), ⚠ Not compliant (a policy is failing; taken from the per-policy flags, because Automox's top-level `compliant` can say true while a patch policy fails), ↻ Reboot needed, ⧗ Patches waiting, ? To check.
- **Qualys findings Automox can fix**: each finding (by priority) with how many assets have an Automox patch waiting for it, how many are managed but have no such patch, and how many have no agent. The link is by CVE; Linux *Update for &lt;package&gt;* findings also match a waiting package of that name (marked ≈). Automox names CVEs mostly for Windows updates, so "no patch" can also mean Automox does not name it, and a Linux release past its end of life gets no updates at all.
- **Elsewhere**: an Automox panel in each asset's detail (check-in, OS, waiting patches with severity and known-exploited flags, policies, reboot, next patch window, and a box to correct the link), *🩹 Automox* on the asset's vulnerabilities that have a waiting patch, and an **Automox** filter in the Asset Register. CSV export of the asset list.
- **Remediation tasks**: Automox gives no install date (an installed package's date is when Automox catalogued that version, so a 2023 kernel shows 2023). The server therefore records a fix as *newly installed* only when it saw the patch **waiting in one sync and installed in a later one** (for devices of assets with open tasks). After a sync started from the page, or *Update tasks*, an asset in an open vulnerability task is marked **fixed (awaiting scan)** only when, for **every** QID of the task, such a newly installed patch names one of its CVEs, it was seen after Qualys last detected the QID (and after any reopen by an import), and no waiting patch names any of them. When all its assets are fixed, the task moves to *Fixed, awaiting scan* with a comment saying which packages. A waiting patch is noted on the asset. Nothing moves on the first sync. A scheduled sync refreshes the data but does not change tasks until someone opens the page and presses *Update tasks*. Qualys still decides: the next vulnerability import verifies the asset, or reopens it if Qualys still finds the problem.

### Historical Analysis

Track changes over time including:

- Asset Growth
- Asset Ownership Trends
- Risk Trends
- Vulnerability Trends
- Remediation Progress

### Backup and Restore

On the **💾 Backup & Restore** page (v4.15: no longer in the sidebar footer). **Download a backup** saves everything (register, review queue, risk acceptances, imported detections) as one JSON file. **Restore** (administrators) reads such a file and replaces the portal's contents with it. It shows what the file contains first and offers to download a backup of the current data before replacing it. AI keys are never part of a backup.

### Qualys API sync (v3.13, server only)

The server reads the full data set from the Qualys APIs (**read-only**), with none of the export's limits (50,000 rows, 500 findings per asset). Set it up with the `./deploy.sh qualys ...` commands above; the login stays in the server's `.env` and never reaches the browser or the database (only `./deploy.sh backup` saves it, locked with your passphrase: v4.46.1).

- **What a sync fetches**: the hosts in scope with their last scan date (VM Host List API), every finding including **Fixed** ones (Host List Detection API, 100 hosts a call), the KnowledgeBase entry of every QID found (title, CVEs, threat flags, solution; refreshed every sync so the exploited flags stay current), and each asset's **TruRisk** score, criticality and tags (CSAM asset search on the gateway, worked out from the API address). Measured on one estate: about 900 hosts, 95,000 findings and 8,600 QIDs took about 60 calls and 6–7 minutes, most of it the KnowledgeBase. Qualys allows 300 calls an hour; the sync stops itself at 280 and waits when Qualys says it is busy. Dropped connections (about 1 call in 20) are retried.
- **Applying it**: the sync is published only when the hosts, findings and KnowledgeBase all came in. If only the asset scores fail (the gateway is a different host, so a firewall may allow one and not the other), it is published with a warning and every asset keeps the TruRisk and criticality it had. The page then applies it exactly like a CSV import: matching to the register by asset id then name, new assets as *Unrecognised* in the Review Queue (with auto-categorisation), per-asset summaries, and the remediation check. After a *⟳ Sync from Qualys* (Vulnerability Management, editors) the page applies it when done; after a scheduled sync the **first editor who opens the portal** applies it (one page claims it, so it is applied once; it counts as applied only when every change reached the server, otherwise it is applied again later). Hosts in scope that were scanned get their findings replaced; hosts outside the tag keep what earlier imports gave them. A host that was never scanned is left out (unknown, not clean).
- **Remediation**: the sync is *complete*, so a finding that is no longer reported on a scanned host counts as gone, with no row caps to allow for; an explicit Fixed finding counts as before. Two Qualys records for one machine (IP scan and Cloud Agent) are folded into its register asset, and an open finding beats a Fixed copy.
- **Fields**: QDS (per finding) takes the place of the export's QVS for the priority tiers; the threat flags are mapped to the export's wording. The KnowledgeBase reply carries **no CVSS** scores, so CVE lists from the API show none.
- **The login**: if Qualys refuses it, syncs stop at once (no retries), so a wrong password cannot lock the account; set it again with `./deploy.sh qualys pass` or, if it was right, `./deploy.sh qualys unblock`. A changed Qualys password needs `qualys pass` too. The status line on the Vulnerability Management page shows the last sync, failures and who applied it. Every sync and apply is in the activity log.
- **Watching a sync (v3.14)**: the Vulnerability Management page shows each step as it runs (✓ done, ⟳ running, · waiting, ✗ failed) with counts, a progress bar for the KnowledgeBase, time taken so far and an estimate from the last sync, the API calls used and how many more Qualys allows this hour, plus a short log of anything unusual (retried connections, waits when Qualys is busy, warnings). The apply in the browser has its own steps (download, match, save, checks). Afterwards: how long each step took and what changed since the previous sync (new open findings, findings no longer open, hosts added or gone). **Sync history** keeps the last 30 syncs, failed ones included, with who started and applied each. The sidebar shows a badge on *Vuln Management* when a sync is running, failed, is waiting to be applied, or the login was refused. On the server, `./deploy.sh qualys watch` prints the same progress in the terminal (it follows the running sync, or waits for the next one; Ctrl+C stops watching, not the sync); sync events also go to `./deploy.sh logs`. A sync cut off by a restart is marked *interrupted*.
- **Not from the API yet**: End of Life stages (the asset search returned none), so the End of Life report still uses the asset CSV export.

### Importing Vulnerability Exports

Qualys cuts an Asset Vuln Datalist export off at **50,000 rows**, and often does not say so. Filter the export in Qualys so it stays under the cap, then import it from Vulnerability Management. Imports merge per asset, so several filtered exports combine; leave "replace all" off after the first.

Example queries (put your own Qualys tag in; your own examples can be saved on the Organisation setup page):

```text
asset.tag.name:`Your Tag` AND finding.vulnerability.threatIntel.isCisaKnownExploitedVuln:TRUE
```

```text
(finding.vulnerability.threatIntel.isCisaKnownExploitedVuln:TRUE) and (finding.qds:[90 ... 100] and finding.isQualysPatchable:TRUE)
```

Qualys **Fixed** rows are used only to verify remediation tasks; they are not counted as open findings anywhere (v3.12.1; earlier versions counted them, and stored summaries are recounted once on the first editor's page load).

The portal warns when a file looks truncated: when Qualys reports missing detections, or when the file reaches about 49,000 rows. If the portal warns, narrow the filter or split the export (by severity or asset tag) and import the parts.

---

## Asset Lifecycle

```text
Discovery
    ↓
Review Queue
    ↓
Approved / Rejected
    ↓
Asset Register
    ↓
Reporting & Governance
```

## Licence

MIT. Copyright (c) 2026 Dylan Jones. See [LICENSE](LICENSE).

CyberView is not affiliated with Qualys, Automox or endoflife.date. Their names are used only to say which data it reads.
