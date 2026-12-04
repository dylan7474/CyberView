// Golden probe (tests/golden): the numbers each page shows, read through the app's own code, as plain JSON.
// Run in the page by golden.py: goldenClassic() on index.html, goldenNew() on new/index.html.
// Anything that must stay the same through the database work (stages 1-5) belongs here; nothing here changes data.
(() => {
    const T = Date.now;                                   // the frozen clock
    const count = (arr, f) => arr.reduce((m, x) => { const k = String(f(x)); m[k] = (m[k] || 0) + 1; return m; }, {});
    const sortObj = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => a.localeCompare(b)));
    const day = (t) => t ? new Date(t).toISOString().slice(0, 10) : '';

    async function teamNumbers(team) {
        const sd = await app.scopedData({ owner: team, official: true, whole: true });
        const d = sd.dets;
        const groups = PriorityEngine.fixGroups(d, sd.vd.qmap).sort(App.vulnFixCmp);
        const fams = PriorityEngine.familyGroups(PriorityEngine.fixGroups(d, sd.vd.qmap), sd.vd.qmap, App.vulnFixCmp);
        let plan = null;
        try {
            const PB = await app.planBuckets(team, 'ALL', true, true);
            if (PB) plan = Object.fromEntries(Object.entries(PB.B).map(([k, v]) => [k, v.length]));
        } catch (e) { plan = 'error: ' + e.message; }
        return {
            findings: d.length,
            machines: new Set(d.map(x => x.asset)).size,
            byP: sortObj(count(d, x => 'P' + (x.p || '-'))),
            byTier: sortObj(count(d, x => 'T' + x.tier)),
            overdue: d.filter(x => x.overdue).length,
            backlog: d.filter(x => x.backlog).length,
            exploited: d.filter(x => x.exploited).length,
            hidden: sd.hidden,
            fixes: groups.length,
            families: fams.length,
            topFixes: groups.slice(0, 15).map(g => `${g.qid}|P${g.p || '-'}|${g.assets.size}|${day(g.due)}`),
            assetOrder: sd.assets.slice(0, 15).map(a => `${a.name}|P${a.worstP}|${a.detections}`),
            plan,
        };
    }

    window.goldenClassic = async function () {
        const out = { clock: new Date(T()).toISOString() };
        const all = StorageService.peek(StorageService.KEYS.ASSET_REGISTER), live = StorageService.live();
        out.register = {
            all: all.length, live: live.length, retired: all.length - live.length,
            unrecognised: live.filter(r => r.unrecognised).length,
            byTeam: sortObj(count(live, r => r.owner || 'Unknown')),
            byTier: sortObj(count(live, r => StatusEngine.tierCode(r) || 'unset')),
            byExposure: sortObj(count(live, r => r.exposure || 'Unknown')),
            byService: sortObj(count(live, r => r.service || 'Unclassified')),
        };
        const q = ReviewQueueService.getQueue() || [];
        out.reviewQueue = sortObj(count(q, x => x.status));
        const vd = await app.getVulnData({ whole: true });
        out.findings = {
            stored: vd.all.length, open: vd.dets.length, excepted: vd.excepted.length,
            retired: [...vd.retiredBy.values()].reduce((n, l) => n + l.length, 0),
            qids: vd.qmap.size, qidsKev: [...vd.qmap.values()].filter(x => x.kev).length, qidsEpss: [...vd.qmap.values()].filter(x => x.epss > 0).length,
            byStatus: sortObj(count(vd.all, x => x.status)),
        };
        out.teams = {};
        for (const t of ['ALL', ...OrgSettings.teams()]) out.teams[t] = await teamNumbers(t);
        try {
            const st = await app.statusData();
            out.status = Object.fromEntries(st.teams.map(t => [t.team, { word: t.word, assets: t.assets, compliance: t.compliance, newP12: t.newP12, newIn: t.newIn, over12: t.over12, bl12: t.bl12, blOver: t.blOver, coverage: t.coverage, tierGap: t.tierGap, unsupported: t.unsupported }]));
        } catch (e) { out.status = 'error: ' + e.message; }
        const stl = app.stale();
        out.notSeen = { list: stl.list.size, counts: sortObj(stl.counts) };
        const tasks = RemediationService.list();
        out.tasks = { total: tasks.length, byStatus: sortObj(count(tasks, t => t.status)), assets: tasks.reduce((n, t) => n + (t.assets || []).length, 0) };
        const ra = StorageService.peek(StorageService.KEYS.RISK_ACCEPTANCES) || [];
        out.riskAcceptances = sortObj(count(ra, a => `${a.scope || 'asset'}|${a.status}`));
        out.statusHistory = (StorageService.peek(StorageService.KEYS.STATUS_HISTORY) || []).length;
        return out;
    };

    // v4.44 stage 3: what the server's rules (server/rules.py) must reproduce, finding by finding, and the constants they use
    window.goldenVectors = async function (teams) {
        const out = {};
        for (const t of teams) {
            const sd = await app.scopedData({ owner: t, official: true, whole: true });
            out[t] = sd.dets.map(d => `${d.k}|T${d.tier}|P${d.p}|${Math.round(d.due)}|${d.backlog ? 1 : 0}|${d.overdue ? 1 : 0}|${d.exploited ? 1 : 0}`).sort();
        }
        return out;
    };
    // v4.48: CVE Lookup, the classic site's answer (official: risk-accepted machines and findings counted, not listed),
    // one line per thing the server's /api/q/cve must reproduce (golden.py cveVec builds the same lines from it)
    window.goldenCve = async function (teams, lookups) {
        const out = {};
        for (const t of teams) for (const ids of lookups) {
            const C = await app.cveData(ids, t, true);
            out[t + '|' + ids.join(' ')] = {
                list: C.list.map(x => `${x.name}|${x.state.b}|${x.when || 0}|P${x.p}|T${x.tier}|${[...x.qids].sort().join(',')}|${[...x.cves].sort().join(',')}|${(x.pkgs || []).join(',')}|${(x.inst || []).join(',')}|${x.axAvail ? 1 : 0}|${x.state.why || ''}`),
                per: C.per.map(c => `${c.id}|${[...c.qids].sort().join(',')}|${c.machines}|${c.hid}|${c.axA ? [c.axA.yes, c.axA.approx, c.axA.inst, c.axA.notListed, c.axA.noAgent, c.axA.extra, c.axA.unm].join(',') + '|' + c.axA.pkgs.join(',') : 'none'}`),
                qinfo: C.qinfo.map(q => `${q.qid}|${q.open}|${q.exploited ? 1 : 0}|${q.patchable ? 1 : 0}|${q.title}`).sort(),
                axOnly: C.axOnly.map(a => `${a.name}|${a.cves.join(',')}|${a.when || 0}|${a.why || ''}|${a.pkgs.join(',')}`),
                axUnmatched: C.axUnmatched.map(a => `${a.name}|${a.cves.join(',')}|${a.pkgs.join(',')}`),
                counts: `fixed ${C.fixed} stale ${C.stale} never ${C.never} hidden ${C.hidden.machines}/${C.hidden.findings}/${C.hidden.expiring} ax ${C.ax ? 1 : 0}`
            };
        }
        return out;
    };
    window.goldenConstants = function () {
        const D = StatusEngine.DEFAULTS, sla = RemediationService.SLA_DEFAULT;
        return { exploited: PriorityEngine.EXPLOITED, qvsSprint: PriorityEngine.QVS_SPRINT, qvsScheduled: PriorityEngine.QVS_SCHEDULED,
            statusDefaults: { matrix: Object.fromEntries(Object.entries(D.matrix).map(([k, v]) => [String(k), v])), internetStep: D.internetStep, internetDays: D.internetDays,
                epssThreshold: D.epssThreshold, highSevP2: D.highSevP2, goLive: D.goLive, backlogTargets: Object.fromEntries(Object.entries(D.backlogTargets).map(([k, v]) => [String(k), v])) },
            slaDefault: { t1: sla.t1, t2: sla.t2, t3: sla.t3, t4: sla.t4 } };
    };

    // v4.46: what the server's work (server/work.py, /api/q/workvectors and /api/q/work) must reproduce, on the new site,
    // for every team and preset: per finding the model's answer and the Automox plan; per team the Work list rows
    // v4.46: the new site as it now runs on a server: every page drawn from the server's answers, no findings in the browser.
    // Returns what each page shows, and the Work list rows of the lean path next to the old (full) path for every team.
    window.goldenLean = async function () {
        const out = { lean: !!(UI.data && UI.data.lean), views: {} };
        // v4.46.2: the fixture was just loaded and edited, so the server may still be working out the newest answers: wait for them
        for (let i = 0; i < 120; i++) { const j = await fetch('api/q/work?shown=0').then(r => r.json()).catch(() => ({})); if (j && j.updating === false) break; await new Promise(r => setTimeout(r, 1000)); }
        UI.stale = true; UI._wc = null; await UI.load();
        const row = (x) => `${x.key}|P${x.p}|${x.machines.size}|${x.due && isFinite(x.due) ? Math.round(x.due) : 0}`;
        const page = () => document.getElementById('page').innerText;
        for (const v of ['work', 'data', 'machines', 'model', 'cve']) {
            UI.view = v; await UI.render(); await new Promise(r => setTimeout(r, 400));      // the model page's pyramid comes after a short pause
            const t = page();
            out.views[v] = /Could not draw/.test(t) ? 'error: ' + t.slice(0, 200) : t.length > 100 ? 'ok' : 'empty';
        }
        // v4.50: the Work list is the front page; Setup (Data, Machines, Priority model) only for administrators
        {
            const me = StorageService.me, bar = () => document.getElementById('steps').innerText;
            UI.view = 'work'; await UI.render();
            const adminSees = /Setup/.test(bar()) && /Work list/.test(bar()) && /CVEs/.test(bar()) && !/Home/.test(bar());
            StorageService.me = { ...(me || {}), role: 'viewer', open: false };
            location.hash = 'data'; UI.fromHash(); await new Promise(r => setTimeout(r, 300));
            const viewerKept = UI.view === 'work' && !/Setup/.test(bar());
            StorageService.me = me; location.hash = 'work'; UI.fromHash(); await new Promise(r => setTimeout(r, 300));
            location.hash = ''; UI.fromHash(); await new Promise(r => setTimeout(r, 300));
            out.setup = adminSees && viewerKept && UI.view === 'work' ? 'ok' : `admin bar ${adminSees ? 'ok' : JSON.stringify(bar())}, viewer ${viewerKept ? 'kept out' : 'got in: ' + UI.view}, front page ${UI.view}`;
        }
        out.pyramid = document.getElementById('m-pyr') ? 'missing' : 'n/a';
        UI.view = 'model'; await UI.render(); await new Promise(r => setTimeout(r, 600));
        out.pyramid = (document.getElementById('m-pyr') || {}).innerText || '';
        UI.view = 'work';
        window.__leanRows = {};
        for (const t of ['ALL', ...OrgSettings.teams()]) {
            UI.team = t; UI.stale = true;
            const D = await UI.load();
            if (!D.lean) { window.__leanRows[t] = null; continue; }
            window.__leanRows[t] = (await UI.qWork({ team: t, shown: 2000 })).rows.map(row);
        }
        UI.team = 'ALL'; UI.stale = true; await UI.load();
        // v4.56 the ▾ column filters: the server's filtered rows and ▾ counts = the page's own rules (UI.wFilter) on the whole list
        // v4.66 one ticket is made Verified for these checks (the fixture has no finished one) and put back after them
        const tk0 = RemediationService.list().find(t => t.type === 'vuln' && RemediationService.isOpen(t)), tk0st = tk0 && tk0.status;
        if (tk0) { await RemediationService.update({ ...tk0, status: 'Verified' }); UI._wc = null; }
        try { const st0 = await UI.qWork({ shown: 0, tix: true }), everySt = Object.keys(st0.facets.tstatus);
          const all = await UI.qWork({ shown: 5000, tix: true, f: { tstatus: everySt } }), bad = [], plan = !!all.automox;      // v4.66 every row, finished tickets too
          const T0 = Object.keys(st0.facets.team).sort()[0], A0 = Object.keys(st0.facets.assignee).find(x => !x.startsWith('–'));
          const combos = [{}, { p: ['P1'] }, { p: ['P1', 'P2'], due: ['✖ Overdue'] }, { exploited: ['⚑ Known exploited (CISA KEV)', '⚑ Exploited (threat intel)'] }, { automox: ['By hand'] }, { due: ['Later', 'No due date'], automox: ['⟳ Automox will patch'] },
                          { kind: ['End of life', 'Machine ticket'] }, { team: [T0] }, { tstatus: ['Verified', 'Cancelled'] }, { tstatus: ['Open', 'Verified'], p: ['P1', 'P2', 'P5'] }, ...(A0 ? [{ assignee: [A0] }] : []), { track: ['● Fully tracked'], team: [T0] }];
          if (!everySt.some(x => ['Verified', 'Cancelled', 'Risk accepted'].includes(x))) bad.push('no finished ticket in the fixture: the closed-ticket rule is not tested');
          for (const f of combos) {
            UI._wc = null; const w = await UI.qWork({ shown: 5000, f, tix: true });
            const mine = UI.wFilter(all.rows, Object.fromEntries(Object.entries(f).map(([k, v]) => [k, { vals: v }])), all.at, plan);
            const a = w.rows.map(x => x.key).join(), b = mine.rows.map(x => x.key).join();
            if (a !== b) bad.push(`${JSON.stringify(f)}: server ${w.rows.length} rows, page ${mine.rows.length}`);
            if (JSON.stringify(w.facets, Object.keys(w.facets).sort()) !== JSON.stringify(mine.facets, Object.keys(mine.facets).sort()) || UI.WCOLS.some(k => JSON.stringify(Object.entries(w.facets[k]).sort()) !== JSON.stringify(Object.entries(mine.facets[k]).sort()))) bad.push(`${JSON.stringify(f)}: ▾ counts differ`);
          }
          // the card filters: P1 card on, then off
          UI.view = 'work'; UI.mfClear('work'); await UI.render(); UI.wCard(1); await new Promise(r => setTimeout(r, 300)); await UI.render();
          const p1 = [...document.querySelectorAll('#page tbody tr.click td:first-child')].map(td => td.innerText.trim());
          if (p1.some(t => !/P1/.test(t))) bad.push('P1 card shows ' + [...new Set(p1)].join('/'));
          if (!document.querySelector('#page button.pcard.on')) bad.push('P1 card not marked');
          UI.wCard(1); await new Promise(r => setTimeout(r, 300)); await UI.render();
          if (Object.keys(UI.mfAll().work).length) bad.push('P1 card did not switch off');
          if (document.querySelectorAll('#page th .fbtn').length !== 10) bad.push(document.querySelectorAll('#page th .fbtn').length + ' ▾ filters');      // v4.66 + Kind, Team, Ticket, Assignee, Ticket status
          if (/Known exploited only|Overdue only/.test(document.getElementById('page').innerText)) bad.push('old filter bar still there');
          out.workFilters = bad.length ? bad.join('; ') : `ok (${combos.length} filter sets, ${all.rows.length} rows, ${all.rows.filter(r => r.closedOnly).length} finished ticket)`;
        } finally { if (tk0) { await RemediationService.update({ ...RemediationService.get(tk0.id), status: tk0st }); UI._wc = null; } }
        // v4.68 every list filterable: the shared helper on a small list (▾ values and counts, a filter, the search, chips,
        // Clear all, the CSV of every matching row, and that a change redraws only the list, not the page)
        { const bad = [], host = document.createElement('div'); document.getElementById('page').appendChild(host);
          const rows = [{ n: 'alpha1', t: 'X' }, { n: 'beta2', t: 'Y' }, { n: 'gamma3', t: 'X' }, { n: 'beta4', t: 'X' }];
          const o = { rows, noun: 'machines', find: (r) => r.n, heads: [{ k: 'm' }, { k: 't' }], label: { m: 'Machine', t: 'Team' }, text: ['m'],
                      col: (k, r) => k === 'm' ? r.n : r.t, row: (r) => `<tr class="click"><td>${r.n}</td><td>${r.t}</td></tr>` };
          const n = () => host.querySelectorAll('tbody tr.click').length, mark = document.createElement('i'); mark.id = 'gl-keep'; host.appendChild(mark);
          try {
            host.innerHTML = UI.glTable('gtest', o); host.appendChild(mark); UI.glClear('gtest');
            if (n() !== 4 || host.querySelectorAll('th .fbtn').length !== 2) bad.push(`starts with ${n()} rows, ${host.querySelectorAll('th .fbtn').length} ▾`);
            UI.mfOpen('gtest', 't', host.querySelector('th:nth-child(2) .fbtn')); const vals = [...document.querySelectorAll('#mfpop .vals label')].map(l => l.innerText.replace(/\s+/g, ' ').trim()).join('|'); UI.mfClose();
            if (vals !== 'X 3|Y 1') bad.push('Team ▾ lists ' + vals);
            UI.mfSet('gtest', 't', { vals: ['X'] });
            if (n() !== 3 || !host.querySelector('.fchips') || !document.getElementById('gl-keep')) bad.push(`Team X: ${n()} rows, chips ${!!host.querySelector('.fchips')}, page kept ${!!document.getElementById('gl-keep')}`);
            UI.glSetQ('gtest', 'beta'); await new Promise(r => setTimeout(r, 400));
            if (n() !== 1) bad.push(`search beta + Team X: ${n()} rows`);
            const got = []; const dl = UI.download; UI.download = (nm, t) => got.push(t); try { UI.glCsv('gtest'); } finally { UI.download = dl; }
            if (!got[0] || got[0].replace(/^﻿/, '').trim().split(/\r?\n/).length !== 2) bad.push('CSV: ' + JSON.stringify(got[0]));
            UI.glClear('gtest'); if (n() !== 4 || host.querySelector('.fchips')) bad.push(`Clear all: ${n()} rows`);
            UI.glShown.gtest = 0; o.limit = 2; host.innerHTML = UI.glTable('gtest', o);
            if (n() !== 2 || !/Show 2 more/.test(host.innerText)) bad.push(`limit 2: ${n()} rows`);
          } catch (e) { bad.push('error ' + e.message); } finally { UI.glClear('gtest'); host.remove(); delete UI.GL.gtest; }
          out.everyList = bad.length ? bad.join('; ') : 'ok';
        }
        // v4.59 End of life report: the server's EOL software (/api/q/eol) = the classic page's way from the findings in the
        // browser; tiles, OS releases and machines to act on the same both ways; for every team; CSV whole; tile filters
        { const bad = [], sum = (E) => ({ b: [0, 1, 2, 4].map(b => E.rows.filter(x => x.life.bucket === b).length).join('/'), sw: E.sw.map(x => x.qid + ':' + [...x.assets].sort().join(',')).sort().join('|'),
              fam: E.famList.map(f => f.os + ':' + f.n + ':' + f.life.bucket).join('|'), act: E.rows.filter(x => UI.ecol('problem', x) !== '–').map(x => x.r.normalizedName + ':' + UI.ecol('problem', x)).sort().join('|'), hid: E.hidden, swm: E.swBy.size });
          let nsw = 0;
          for (const t of ['ALL', ...OrgSettings.teams()]) {
            UI.team = t; const lean = await UI.eolData(); (window._eolLean = window._eolLean || {})[t] = sum(lean); nsw += lean.sw.length;
          }
          // the classic way downloads every finding: goldenEolCompare does it after the request checks
          window._eolSum = sum;
          UI.team = 'ALL'; try { UI.mfAll().eol = {}; } catch (e) { } UI.view = 'eol'; await UI.render();
          const E = UI._eol, act = E.rows.filter(x => UI.ecol('problem', x) !== '–');
          if (document.querySelectorAll('#eol-list th .fbtn').length !== 10 || document.querySelectorAll('#page th .fbtn').length !== 10 + 7 + (document.querySelector('#page th [aria-label="Filter Software (Qualys QID)"]') ? 2 : 0)) bad.push(document.querySelectorAll('#eol-list th .fbtn').length + ' ▾ on the machines, ' + document.querySelectorAll('#page th .fbtn').length + ' on the page');      // v4.68 + the OS (7) and software (2) tables
          { const got = []; const dl = UI.download; UI.download = (n, t) => got.push(t); try { UI.eolCsv(); } finally { UI.download = dl; }
            const n = got[0] ? got[0].replace(/^\ufeff/, '').trim().split(/\r?\n/).length - 1 : -1; if (n !== act.length) bad.push(`CSV ${n} of ${act.length}`); }
          const W = EolDates.BUCKETS; UI.eolTile('support', [W[0].word]); await new Promise(r => setTimeout(r, 300)); await UI.render();
          if (UI._elist.length !== UI._eol.rows.filter(x => x.life.bucket === 0).length) bad.push(`unsupported tile lists ${UI._elist.length}`);
          UI.mfClear('eol'); await new Promise(r => setTimeout(r, 300));
          if (/hardware/i.test([...document.querySelectorAll('#page h2')].map(h => h.innerText).join(' '))) bad.push('hardware section shown');
          UI.go('work'); await new Promise(r => setTimeout(r, 300));
          out.eol = bad.length ? bad.join('; ') : `ok (${E.rows.length} machines, ${act.length} to act on, ${nsw} EOL software rows over all teams)`;
        }
        // v4.61 Red Hat Insights: made-up systems for real RHEL machines, then the report, the machine page and the fix page
        { const bad = [], post = (systems) => fetch('api/insights/load', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'portal' }, body: JSON.stringify({ systems }) }).then(r => r.json());
          const get = (q) => fetch('api/q/insights?' + q).then(r => r.json());
          const rhel = StorageService.live().filter(r => insights.isRhel(r.os));
          if (rhel.length < 2) bad.push(`only ${rhel.length} RHEL machines in the test data`);
          else {
            const t0 = (await get('team=ALL')).at, A = rhel[0], B = rhel[1], now = new Date(t0).toISOString(), old = new Date(t0 - 20 * 864e5).toISOString();     // the server's clock
            const sys = (r, seen, cves, adv) => ({ id: 'sys-' + r.normalizedName, fqdn: r.normalizedName, name: r.normalizedName, ips: [], seen, os: 'RHEL 9.4', adv, cves });
            await post([sys(A, now, [{ id: 'CVE-2099-0001', adv: [], kev: false }], [])]);
            const q0 = await get('machine=' + encodeURIComponent(A.normalizedName)), qc = (q0.compare || {}).qOnly || [];
            if (!qc.length) bad.push('machine A has no Qualys CVEs to compare');
            const mine = qc.slice(0, 2), ADV = { id: 'RHSA-2099:0001', type: 'security', sev: 'Important', reboot: true, cves: mine.length, syn: 'Important: test update', date: '2099-01-01' };
            const r1 = await post([sys(A, now, [...mine.map(c => ({ id: c, adv: [ADV.id], kev: false, impact: 'Important' })), { id: 'CVE-2099-0001', adv: [], kev: true }], [ADV]), sys(B, old, [], []),
                                   { id: 'ghost', fqdn: 'ghost.nowhere.example', name: 'ghost', ips: [], seen: now, os: 'RHEL 8.10', adv: [], cves: [] }]);
            if (r1.systems !== 3) bad.push('load answered ' + JSON.stringify(r1));
            const m = await get('machine=' + encodeURIComponent(A.normalizedName)), C = m.compare || {};
            if (!(C.both && C.both.length === mine.length && C.qOnly.length === qc.length - mine.length && C.iOnly.join() === 'CVE-2099-0001')) bad.push('compare ' + JSON.stringify(C).slice(0, 200));
            // the report
            UI.team = 'ALL'; try { UI.mfAll().rhel = {}; } catch (e) { } UI._rhCfg = undefined; UI.view = 'rhel'; await UI.render();
            const rows = UI._hj ? UI._hj.rows : [];
            if (rows.length !== rhel.length) bad.push(`report ${rows.length} rows, ${rhel.length} RHEL machines`);
            const W = (n) => rows.find(x => x.name === n) || {};
            if (!(W(A.normalizedName).in && W(A.normalizedName).ok && W(A.normalizedName).rhsaCrit === 1 && W(A.normalizedName).reboot)) bad.push('row A ' + JSON.stringify(W(A.normalizedName)).slice(0, 160));
            if (!/Not checked in for 20 days/.test(W(B.normalizedName).checkin || '')) bad.push('row B ' + W(B.normalizedName).checkin);
            if (rows.filter(x => !x.in).length !== rhel.length - 2) bad.push('not-in count');
            if (!(UI._hj.unmatched || []).some(u => u.fqdn === 'ghost.nowhere.example')) bad.push('unmatched system not listed');
            if (document.querySelectorAll('#page th .fbtn').length - document.querySelectorAll('#gl-rhun th .fbtn').length !== 7 || (document.getElementById('gl-rhun') && document.querySelectorAll('#gl-rhun th .fbtn').length !== 3)) bad.push(document.querySelectorAll('#page th .fbtn').length + ' ▾');      // v4.68 + the unmatched systems (3)
            UI.rhTile('checkin', ['✖ Not registered in Insights']); await new Promise(r => setTimeout(r, 300)); await UI.render();
            if (UI._hlist.length !== rhel.length - 2) bad.push(`not-in tile lists ${UI._hlist.length}`);
            { const got = []; const dl = UI.download; UI.download = (n, t) => got.push(t); try { UI.rhCsv(); } finally { UI.download = dl; }
              const n = got[0] ? got[0].replace(/^\ufeff/, '').trim().split(/\r?\n/).length - 1 : -1; if (n !== UI._hlist.length) bad.push(`CSV ${n} of ${UI._hlist.length}`); }
            UI.mfClear('rhel'); await new Promise(r => setTimeout(r, 300));
            // the machine page: the check, the tab, the comparison
            UI.inv.tab = 'rh'; await UI.openMachine(A.normalizedName); await new Promise(r => setTimeout(r, 500));
            const pg = document.getElementById('page').innerText;
            if (!/RED HAT INSIGHTS|Red Hat Insights/.test(pg) || !/Checked in today/.test(pg)) bad.push('machine page check');
            if (!document.querySelector('[data-itab="rh"]') || !document.querySelector('[data-ipanel="rh"]') || document.querySelector('[data-ipanel="rh"]').hidden) bad.push('machine page tab');
            if (!/RHSA-2099:0001/.test(document.querySelector('[data-ipanel="rh"]').innerText)) bad.push('advisory not listed');
            // the fix page: the advisory per machine
            const cv = mine[0], qm = (UI.data.vd && UI.data.vd.qmap) || new Map(); let qid = null; for (const [k, q] of qm) if ((q.cves || []).some(x => String(x.id || x).toUpperCase() === cv)) { qid = k; break; }
            if (qid) {
              await UI.openFix(String(qid)); await new Promise(r => setTimeout(r, 800));
              const td = [...document.querySelectorAll('#page [data-rh]')].find(x => x.dataset.rh === A.normalizedName);
              if (!td) bad.push('fix page: no Red Hat advisory cell for A (fix ' + qid + ')'); else if (!/RHSA-2099:0001/.test(td.innerText)) bad.push('fix page cell: ' + td.innerText);
              if (document.getElementById('rh-box').hidden) bad.push('fix page: no Insights box');
            } else bad.push('no QID for ' + cv);
            await post([]); UI.inv.tab = 'open';
          }
          UI.go('work'); await new Promise(r => setTimeout(r, 300));
          out.insights = bad.length ? bad.join('; ') : `ok (${rhel.length} RHEL machines)`;
        }
        // v4.60 Qualys evidence: the button, one box per fix with the text, the CSV column; a stand-in answer (no Qualys here)
        { const bad = [], f0 = window.fetch, name = (UI._inv && UI._inv.name) || StorageService.live()[0].normalizedName;
          UI.ev = {};
          await UI.openMachine(name); await new Promise(r => setTimeout(r, 400)); UI.invTab('open');
          const V = UI._inv; const g = V && V.groups[0];
          if (!g) bad.push('no open finding on ' + name);
          else {
            const q = String((g.qids || [g.qid])[0]);
            window.fetch = async (u, o) => /api\/q\/evidence/.test(String(u)) ? new Response(JSON.stringify({ at: Date.now(), cached: false, more: false, by: { [V.name]: { host: '1', scan: '', d: { [q]: [{ port: '', proto: '', status: 'ACTIVE', last: '2026-11-26T00:00:00Z', text: 'Version is 1.2.3 <script>', cut: false }] } } } }), { status: 200 }) : f0(u, o);
            try {
              const b = document.querySelector('#inv-open button[onclick^="UI.evLoad"]'); if (!b) bad.push('no Qualys evidence button'); else b.click();
              await new Promise(r => setTimeout(r, 400));
              const box = document.querySelector('#inv-open details.ev'); if (!box) bad.push('no evidence box');
              else if (!/Version is 1\.2\.3 <script>/.test(box.querySelector('.evtxt').textContent)) bad.push('text not shown as written');
              if (document.querySelector('#inv-open details.ev script')) bad.push('evidence text not escaped');
              const got = []; const dl = UI.download; UI.download = (n, t) => got.push(t); try { UI.invCsv('open'); } finally { UI.download = dl; }
              if (!/Qualys evidence/.test(got[0] || '') || !/Version is 1\.2\.3/.test(got[0] || '')) bad.push('CSV has no evidence');
              if (got[0] && got[0].trim().split(/\r?\n/).length - 1 < V.groups.length) bad.push('CSV not every fix');
            } finally { window.fetch = f0; }
            window.fetch = async (u, o) => /api\/q\/evidence/.test(String(u)) ? new Response(JSON.stringify({ error: 'The Qualys connection is not set up on this server', kind: 'setup' }), { status: 503 }) : f0(u, o);
            try { UI.ev = {}; UI.invPaint(); document.querySelector('#inv-open button[onclick^="UI.evLoad"]').click(); await new Promise(r => setTimeout(r, 400));
              if (!/✖ The Qualys connection is not set up/.test(document.getElementById('inv-open').innerText)) bad.push('no clear message when Qualys is not set up'); } finally { window.fetch = f0; }
          }
          UI.ev = {}; UI.go('work'); await new Promise(r => setTimeout(r, 300));
          out.evidence = bad.length ? bad.join('; ') : 'ok';
        }
        // v4.58 risk acceptance on the new site: accept one fix on one machine, the server's Work list drops exactly its findings,
        // the Accepted risks page lists it in force; revoke and the numbers come back; a whole-machine one sets riskStatus and back
        { const bad = [], sleep = (ms) => new Promise(r => setTimeout(r, ms));
          const settle = async () => { for (let i = 0; i < 90; i++) { const j = await fetch('api/q/work?shown=0').then(r => r.json()).catch(() => ({})); if (j && j.updating === false) return j; await sleep(1000); } return {}; };
          const w0 = await settle(), g = (await UI.qWork({ shown: 50 })).rows.find(x => !x.family && x.machines.size >= 1);
          if (!g) bad.push('no fix to accept');
          else {
            const f = await fetch('api/q/fix?' + new URLSearchParams({ key: g.key, team: 'ALL', model: UI.modelQ() })).then(r => r.json());
            const items = f.findings || [], m = items.length ? items[0].asset : null, n = items.length ? items[0].n : 0;
            if (!m) bad.push('fix answer had no machines: ' + Object.keys(f).join(','));
            else {
              const ra0 = RiskAccept.list().length;
              RiskAccept.apply({ assets: [m], scope: 'finding', qids: [g.qid], status: 'Risk Accepted', reason: 'golden', approver: 'probe', accDate: '2026-11-27', revDate: '2027-05-27', expDate: '2027-11-27' });
              await sleep(1500); UI._wc = null; const w1 = await settle();
              if (w0.findings - w1.findings !== n) bad.push(`accept: findings ${w0.findings} -> ${w1.findings}, expected -${n}`);
              UI.team = 'ALL'; UI.view = 'accepted'; try { const A = UI.mfAll(); A.acc = {}; } catch (e) { } await UI.render();
              if (![...document.querySelectorAll('#page tbody tr.click')].some(tr => /golden/.test(tr.innerText) && /In force/.test(tr.innerText))) bad.push('not listed in force');
              if (document.querySelectorAll('#page th .fbtn').length !== 9) bad.push('▾ count');
              RiskAccept.apply({ assets: [m], scope: 'finding', qids: [g.qid], status: 'Risk Accepted', reason: 'golden again', approver: 'probe', accDate: '2026-11-27', revDate: '2027-05-27', expDate: '2027-11-27' });
              if (RiskAccept.list().length !== ra0 + 1) bad.push('accepting again made a duplicate');
              RiskAccept.revoke(RiskAccept.list().filter(a => /^golden/.test(a.reason)).map(a => a.id));
              await sleep(1500); UI._wc = null; const w2 = await settle();
              if (w2.findings !== w0.findings) bad.push(`revoke: findings ${w2.findings}, expected ${w0.findings}`);
              RiskAccept.apply({ assets: [m], scope: 'asset', status: 'Risk Accepted', reason: 'golden whole', approver: 'probe', accDate: '2026-11-27', revDate: '2027-05-27', expDate: '2027-11-27' });
              const rs1 = (StorageService.peek(StorageService.KEYS.ASSET_REGISTER).find(r => r.normalizedName === m) || {}).riskStatus;
              RiskAccept.revoke(RiskAccept.list().filter(a => a.reason === 'golden whole').map(a => a.id));
              const rs2 = (StorageService.peek(StorageService.KEYS.ASSET_REGISTER).find(r => r.normalizedName === m) || {}).riskStatus;
              if (rs1 !== 'Risk Accepted' || rs2 !== 'Open') bad.push(`whole machine riskStatus ${rs1} -> ${rs2}`);
              if (RiskAccept.list().length !== ra0) bad.push('left records behind');
              await sleep(1500); UI._wc = null; await settle();
            }
          }
          UI.go('work'); await sleep(300);
          out.riskAccept = bad.length ? bad.join('; ') : 'ok';
        }
        // v4.57 Tasks: the classic Remediation page's counts (open, overdue, due in 14 days, awaiting scan, verified this month),
        // the views, the ▾ filters, the CSV and a task page
        { const bad = [], L = RemediationService.list(), O = L.filter(t => RemediationService.isOpen(t)), month = new Date().toISOString().slice(0, 7);
          const want = { overdue: O.filter(t => RemediationService.overdue(t)).length, soon: O.filter(t => t.due && EolDates.days(t.due) >= 0 && EolDates.days(t.due) <= 14).length,
                         awaiting: L.filter(t => t.status === 'Fixed, awaiting scan').length, verified: L.filter(t => t.status === 'Verified' && String(t.closedAt || '').slice(0, 7) === month).length };
          // v4.66 no Tasks page: every ticket is on the one Work list. Open tickets are on their fix's row or a row of their own;
          // finished ones show when Ticket status ticks a closed status; #tasks opens the Work list with My tickets
          try { localStorage.removeItem('cyberview.new.mfilter'); UI.mach.f = null; } catch (e) { }
          UI.team = 'ALL'; UI._wc = null;
          { const w0 = await UI.qWork({ shown: 0, tix: true }), got = new Set(Object.keys(w0.facets.ticket));
            const miss = O.filter(t => !got.has(String(t.id))); if (miss.length) bad.push(`${miss.length} open tickets not on the Work list: ${miss.slice(0, 3).map(t => t.id).join(', ')}`);
            const C = L.filter(t => !RemediationService.isOpen(t) || ['Verified', 'Cancelled', 'Risk accepted'].includes(t.status));
            const wc = await UI.qWork({ shown: 5000, tix: true, f: { tstatus: ['Verified', 'Cancelled', 'Risk accepted'] } });
            if (wc.filtered !== C.length || wc.rows.some(r => !r.closedOnly)) bad.push(`finished tickets: ${wc.filtered} rows, ${C.length} finished tickets`);
            if (w0.rows.length || w0.filtered && (await UI.qWork({ shown: 5000, tix: true })).rows.some(r => r.closedOnly)) bad.push('a finished ticket shows without the Ticket status filter'); }
          UI.view = 'work'; await UI.render();
          if (/Tasks/.test(document.getElementById('steps').innerText)) bad.push('Tasks still in the bar');
          { const tr = [...document.querySelectorAll('#page tbody tr.click')].find(r => /^t:/.test(r.dataset.k));
            if (O.some(t => !UI.taskQids(t).length) && !tr) bad.push('no ticket row on the first page');
            if (tr && !/UI\.openTask/.test(tr.getAttribute('onclick'))) bad.push('a ticket row does not open its ticket'); }
          location.hash = 'tasks'; await new Promise(r => setTimeout(r, 1500));
          if (location.hash !== '#work') bad.push('#tasks left the address at ' + location.hash);
          if (UI.view !== 'work' || (RemediationService.me() && !(UI.mfAll().work.assignee || { vals: [] }).vals.includes(RemediationService.me()))) bad.push(`#tasks opens ${UI.view} with ${JSON.stringify(UI.mfAll().work)}`);
          UI.mfClear('work'); await new Promise(r => setTimeout(r, 1500));
          { const got = []; const dl = UI.download; UI.download = (n, t) => got.push(t); try { UI.ticketsCsv(); } finally { UI.download = dl; }
            const n = got[0] ? got[0].replace(/^\ufeff/, '').trim().split(/\r?\n/).length - 1 : -1; if (n !== L.length) bad.push(`Tickets CSV ${n} of ${L.length}`); }
          // v4.67 bulk ticket editing on the Work list: tick two tickets, change their due date together, tick all = every open ticket
          if (UI.canEdit && O.length >= 2) { const ids = O.slice(0, 2).map(t => String(t.id)), old = ids.map(id => ({ ...RemediationService.get(id) }));
            try {
              UI.work.sel.clear(); UI.view = 'work'; await UI.render();
              if (document.querySelectorAll('#page .tk-pick').length < 1) bad.push('no tick boxes in the Ticket column');
              ids.forEach(id => UI.work.sel.add(id)); await UI.render();
              const bar = document.querySelector('#page [aria-label="Change the ticked tickets"]');
              if (!bar || !/2 tickets ticked/.test(bar.innerText)) bad.push('no bulk bar for 2 ticked: ' + (bar ? bar.innerText.slice(0, 80) : 'none'));
              else { document.getElementById('tb-due').value = '2031-01-02'; await UI.tkBulk(bar.querySelector('.btn.primary'));
                const miss = ids.filter(id => (RemediationService.get(id) || {}).due !== '2031-01-02'); if (miss.length) bad.push('bulk due not saved on ' + miss.join(', '));
                if (UI.work.sel.size) bad.push('ticks not cleared after Apply'); }
              UI.tkTickAll(); await new Promise(r => setTimeout(r, 300));
              if (UI.work.sel.size !== O.length) bad.push(`tick all: ${UI.work.sel.size} of ${O.length} open tickets`);
            } finally { UI.work.sel.clear(); for (const t of old) await RemediationService.update({ ...RemediationService.get(t.id), due: t.due }); UI._wc = null; await UI.render(); } }
          if (L[0]) { await UI.openTask(L[0].id); const pt = document.getElementById('page').innerText, pr = RemediationService.progress(L[0]);
            if (!location.hash.startsWith('#task/') || !new RegExp('Machines \\(' + pr.total + '\\)').test(pt)) bad.push('task page: ' + pt.slice(0, 120));
            if (UI.canEdit && document.querySelectorAll('#page .tk-state').length + document.querySelectorAll('#page td .small').length < 1) bad.push('no machine states');
            // v4.59 the machine views: Still to fix (default) + Fixed + Left out = All
            const seg = [...document.querySelectorAll('#page .seg button')].map(b => +(b.querySelector('.mono') || { textContent: 'NaN' }).textContent.replace(/,/g, ''));
            const live = (L[0].assets || []).filter(a => !RemediationService.gone(L[0], a)), todo = live.filter(a => !['fixed', 'verified', 'excluded', 'moved'].includes(a.state)).length;
            if (seg.length < 4 || seg[0] + seg[1] + seg[2] !== seg[3] || seg[0] !== todo) bad.push('machine views ' + seg.join('/'));
            if (document.querySelectorAll('#page tbody tr.click').length !== todo) bad.push(`opens with ${document.querySelectorAll('#page tbody tr.click').length} machines, ${todo} still to fix`); }
          // v4.63 the task page: tabs (Machines first), the fix page's How to fix and Background for the machines still to fix,
          // the Qualys evidence kept with the task (a stand-in answer: no Qualys here), and its CSV column
          { const uni = !!document.querySelector('#page [data-ftab]'), tabs = [...document.querySelectorAll('#page [data-ttab], #page [data-ftab]')].map(b => b.dataset.ttab || b.dataset.ftab).join(',');
            if (tabs !== (uni ? 'mach,how,bg,act' : 'mach,how,bg,talk')) bad.push('task tabs ' + tabs);
            const Lq = L.find(t => UI.taskQids(t).length && (t.assets || []).some(a => !['fixed', 'verified', 'excluded', 'moved'].includes(a.state) && !RemediationService.gone(t, a)));
            if (!Lq) bad.push('no open task with QIDs to check');
            else {
              const todo = (Lq.assets || []).filter(a => !['fixed', 'verified', 'excluded', 'moved'].includes(a.state) && !RemediationService.gone(Lq, a)).map(a => a.name);
              const f0 = window.fetch, q = UI.taskQids(Lq)[0];
              window.fetch = async (u, o) => /api\/tasks\/[^/]+\/evidence/.test(String(u)) && !(o && o.method === 'POST') ? new Response(JSON.stringify({ configured: true, running: false,
                  evidence: { at: Date.now(), why: 'assigned', assignee: 'someone', by: 'x', qids: [q], asked: todo.length, missing: [], machines: { [todo[0]]: { host: '1', scan: '', d: { [q]: [{ port: '', proto: '', status: 'Active', last: '2026-11-01', text: 'Version is 9.9.9 <script>x</script>', cut: false }] } } } } }), { status: 200 }) : f0(u, o);
              try {
                UI.taskTab = 'mach'; UI.fixTab = 'mach'; UI.taskMv = 'todo'; await UI.openTask(Lq.id); await new Promise(r => setTimeout(r, 500));
                const U = !!document.querySelector('#page [data-ftab]'), P = (id) => document.querySelector(U ? `[data-fpanel=${id}]` : `[data-tpanel=${id}]`);
                const mp = P('mach'), hd = mp ? mp.querySelector('thead').innerText : '';
                if (!/Qualys evidence taken .* when assigned to someone/.test(mp ? mp.innerText : '')) bad.push('task evidence bar: ' + (mp ? mp.innerText.slice(0, 120) : 'no panel'));
                if (!/QUALYS EVIDENCE|Qualys evidence/i.test(hd)) bad.push('no evidence column');
                if (mp && mp.querySelector('details.ev script')) bad.push('evidence text not escaped');
                if (!mp || !/Version is 9\.9\.9/.test(mp.querySelector('details.ev') ? mp.querySelector('details.ev').textContent : '')) bad.push('evidence text missing');
                const got = []; const dl = UI.download; UI.download = (n, t) => got.push(t); try { UI.taskMachCsv(); } finally { UI.download = dl; }
                if (!/Qualys evidence \(taken/.test(got[0] || '') || !/Version is 9\.9\.9/.test(got[0] || '')) bad.push('task CSV has no evidence');
                // How to fix: the fix page's own content (the vendor's fix + public data + AI plan) when anything is open, else the catalogue
                const how = P('how'), bg = P('bg');
                if (U) {        // v4.65 the ticket is the fix page: the same How to fix, Background and machine table, its machines still to fix
                  if (!how || !/The vendor's fix/.test(how.textContent) || !how.querySelector('#intel-box') || !how.querySelector('#ai-out')) bad.push('ticket How to fix lacks the fix page parts');
                  if (!bg || !/What it is/.test(bg.textContent)) bad.push('ticket Background lacks What it is');
                  const shownM = [...mp.querySelectorAll('tbody tr.click')].map(r => r.dataset.n);
                  if (shownM.some(n => !todo.includes(n)) || shownM.length !== todo.length) bad.push(`ticket shows ${shownM.length} machines, ${todo.length} still to fix`);
                  if (!document.getElementById('tk-title') || !document.querySelector('#page [onclick^="UI.taskSave"]') === UI.canEdit) bad.push('no ticket strip');
                  if (!/STATE IN THIS TICKET/i.test(hd) || !/PRIORITY/i.test(hd) || !/AUTOMOX/i.test(hd)) bad.push('ticket table columns: ' + hd.replace(/\s+/g, ' '));
                  // the same fix's page, without the ticket: the same How to fix text and a Tracking column naming this ticket
                  const key = UI._fixCtx && UI._fixCtx.key; await UI.openFix(key); await new Promise(r => setTimeout(r, 400));
                  const fh = document.querySelector('[data-fpanel=how]'), fm = document.querySelector('[data-fpanel=mach]');
                  if (!fh || fh.querySelector('.prose') && how.querySelector('.prose') && fh.querySelector('.prose').textContent !== how.querySelector('.prose').textContent) bad.push('fix page and ticket How to fix differ');
                  if (!fm || !/TRACKING/i.test(fm.querySelector('thead').innerText)) bad.push('fix page has no Tracking column');
                  if (fm && todo.length && ![...fm.querySelectorAll('tbody td')].some(td => td.textContent.includes(Lq.id))) bad.push('fix page Tracking does not name the ticket');
                  UI.fixTabGo('act'); if (!/Tickets for this fix/.test(document.querySelector('[data-fpanel=act]').textContent) || !document.querySelector('[data-fpanel=act]').textContent.includes(Lq.id)) bad.push('fix Activity lacks the ticket');
                  UI.fixTabGo('mach'); await UI.openTask(Lq.id); await new Promise(r => setTimeout(r, 300));
                  if (!/PRIORITY/i.test(hd) || !/AUTOMOX/i.test(hd)) bad.push('no Priority/Automox columns');
                } else if (!how || !/QID/.test(how.textContent)) bad.push('task How to fix: no catalogue text');
                if (U) { UI.fixTabGo('act'); if (!P('act') || !P('mach')) bad.push(`ticket tabs missing on ${location.hash}: ${document.getElementById('page').innerText.slice(0, 200)}`); else if (P('act').hidden || !P('mach').hidden || !document.getElementById('tk-comment') === UI.canEdit) bad.push('tab switch'); UI.fixTabGo('mach'); }
                else { UI.taskTabGo('talk'); if (document.querySelector('[data-tpanel=talk]').hidden || !document.querySelector('[data-tpanel=mach]').hidden) bad.push('tab switch'); UI.taskTabGo('mach'); }
              } finally { window.fetch = f0; }
            } }
          UI.mfClear('task'); try { localStorage.removeItem('cyberview.new.mfilter'); UI.mach.f = null; } catch (e) { }
          UI.go('work'); await new Promise(r => setTimeout(r, 300));
          // v4.65 the Work list's Tracking column and views (All open / Not tracked / Mine / Overdue)
          { UI.team = 'ALL'; UI.wShort('all'); await new Promise(r => setTimeout(r, 300)); await UI.render();
            const hd = [...document.querySelectorAll('#page thead')].map(x => x.innerText).join(' ');
            if (!/TRACKING/i.test(hd)) bad.push('Work list has no Tracking column');
            if (!/^● My tickets\|Tickets \(all teams\)\|○ Nobody has picked up\|✖ Overdue\|Everything open$/.test([...document.querySelectorAll('#page [aria-label^="Shortcuts"] button')].map(b => b.textContent.trim()).join('|'))) bad.push('Work list shortcuts: ' + [...document.querySelectorAll('#page [aria-label^="Shortcuts"] button')].map(b => b.textContent.trim()).join('|'));
            for (const h of ['KIND', 'TEAM', 'TICKET', 'ASSIGNEE', 'TICKET STATUS']) if (!new RegExp(h, 'i').test(hd)) bad.push('Work list has no ' + h + ' column');
            const openT = L.filter(t => !['Verified', 'Cancelled', 'Risk accepted'].includes(t.status) && UI.taskQids(t).length);
            const trackedCells = [...document.querySelectorAll('#page tbody tr.click')].filter(r => /TASK-\d+/.test(r.textContent)).length;
            if (openT.length && !trackedCells) bad.push('no Work list row names a ticket');
            UI.wShort('free'); await new Promise(r => setTimeout(r, 300)); await UI.render();
            if ([...document.querySelectorAll('#page tbody tr.click')].some(r => /● Fully tracked/.test(r.textContent) || (/TASK-\d+/.test(r.textContent) && !/in no ticket/.test(r.textContent)))) bad.push('Not tracked view shows a fully tracked fix');
            UI.wShort('mine'); await new Promise(r => setTimeout(r, 300)); await UI.render();
            if (UI.wShortNow() !== 'mine' || !document.querySelector('#page [aria-label^="Shortcuts"] button.primary')) bad.push('My tickets button not marked');
            const mine = [...document.querySelectorAll('#page tbody tr.click')];
            if (mine.some(r => !/● you/.test(r.textContent))) bad.push('Mine shows a fix without a ticket of mine');
            if (mine.length && !mine.every(r => /UI\.openTask/.test(r.getAttribute('onclick')))) bad.push('Mine rows do not open my ticket');
            UI.wShort('all'); await UI.render(); }
          out.tasks = bad.length ? bad.join('; ') : `ok (${L.length} tasks, ${O.length} open, tiles ${Object.values(want).join('/')})`;
        }
        // the panels and the CSV, from the server
        const w = await UI.qWork({ shown: 3 });
        const key = w.rows[0] && w.rows[0].key;
        if (key) {
            try { localStorage.removeItem('cyberview.new.fixtab'); } catch (e) { } UI.fixTab = 'mach';
            await UI.openFix(key);
            // v4.54.1: the page opens on the Machines tab, every machine listed (up to 300) with ✎
            const machShown = document.querySelector('#page [data-fpanel="mach"]:not([hidden])') ? document.querySelectorAll('#page [data-fpanel="mach"] tbody tr').length : -1;
            UI.fixTabGo('how');
            const ft = document.getElementById('page').innerText;
            // v4.52: a full page (not a pop-out): the answer on top, three tabs, What to do on the first; CSV = every machine
            const fp = document.querySelector('#page .fullpage'), tabsN = document.querySelectorAll('#page [data-ftab]').length, ans = document.querySelector('#page .answer .big');
            const fixBad = [];
            if (!fp) fixBad.push('not a full page'); if (tabsN !== 4) fixBad.push(tabsN + ' tabs'); if (!ans || !ans.textContent.trim()) fixBad.push('no answer');
            if (!location.hash.startsWith('#fix/')) fixBad.push('hash ' + location.hash);
            if (!document.getElementById('drawer').classList.contains('hidden')) fixBad.push('pop-out open');
            { const got = []; const dl = UI.download; UI.download = (name, text) => got.push(text); try { UI.fixCsv(); } finally { UI.download = dl; }
              const n = got[0] ? got[0].replace(/^\ufeff/, '').trim().split(/\r?\n/).length - 1 : -1;
              if (n !== UI._fixCtx.rows.length || new Set(UI._fixCtx.rows.map(r => r.x.d.asset)).size !== w.rows[0].machines.size) fixBad.push(`CSV ${n} of ${UI._fixCtx.rows.length}`); }
            UI.fixTabGo('mach'); if (document.querySelectorAll('#page [data-fpanel="mach"] tbody .pen').length !== Math.min(UI._fixCtx.rows.length, 300) && UI.canEdit) fixBad.push('✎ missing on Machines tab'); UI.fixTabGo('how');
            if (machShown !== Math.min(UI._fixCtx.rows.length, 300)) fixBad.push(`opens with ${machShown} machines listed, not ${Math.min(UI._fixCtx.rows.length, 300)}`);
            UI.fixTabGo('mach');
            out.fix = /Could not show/.test(ft) ? 'error: ' + ft.slice(0, 200) : fixBad.length ? fixBad.join(', ') : /What to do/.test(ft) ? 'ok' : 'no steps';
            out.fixAutomox = /Automox will install|Unblock Automox|Fix by hand|Already installed/.test(ft) ? 'automox steps' : 'no automox steps';
            // exports must be the full set, never just what the panel shows: the Machine list = every machine of the fix
            out.machineList = UI._fixCtx.g.machines.size === w.rows[0].machines.size ? 'all ' + w.rows[0].machines.size : `${UI._fixCtx.g.machines.size} of ${w.rows[0].machines.size}`;
            const m = (UI._fixCtx && UI._fixCtx.g && [...UI._fixCtx.g.machines][0]) || '';
            await UI.openMachine(m);
            const mt = document.getElementById('page').innerText;
            out.machine = /Could not show/.test(mt) ? 'error: ' + mt.slice(0, 200) : !location.hash.startsWith('#machine/') ? 'not a page: ' + location.hash : /Open findings \(\d+\)/.test(mt) ? 'ok' : 'no findings';
            // v4.55 the investigation: five checks in words, five tabs, every open fix listed and in the CSV, a summary, the lookup box
            if (out.machine === 'ok') { const ib = [], V = UI._inv;
                if (document.querySelectorAll('#page .inv-checks .card').length !== 5) ib.push(document.querySelectorAll('#page .inv-checks .card').length + ' checks');
                if (![...document.querySelectorAll('#page .inv-checks .st')].every(x => /^[✓⚠✖–]/.test(x.textContent.trim()))) ib.push('a check without its symbol');
                if (document.querySelectorAll('#page [data-itab]').length !== 5) ib.push('tabs');
                if (!V || document.querySelectorAll('#inv-open tbody tr.click').length !== V.groups.length) ib.push(`open table ${document.querySelectorAll('#inv-open tbody tr.click').length} of ${V ? V.groups.length : '?'}`);
                { const got = []; const dl = UI.download; UI.download = (name, text) => got.push(text); try { UI.invCsv('open'); } finally { UI.download = dl; }
                  const n = got[0] ? got[0].replace(/^\ufeff/, '').trim().split(/\r?\n/).length - 1 : -1; if (V && n < V.groups.length) ib.push(`CSV ${n} of ${V.groups.length}`); }
                if (!V || !UI.invSummary().includes(V.r.originalName || V.name)) ib.push('summary');
                if (UI.canEdit && !document.querySelector('#page .dhead .pen')) ib.push('no ✎');
                if (!document.querySelector('#page [data-ipanel="fixed"] select')) ib.push('no period choice');
                if (ib.length) out.machine = 'investigation: ' + ib.join(', '); }
            // ← Back goes to the fix, then to the Work list
            UI.back(); await new Promise(r => setTimeout(r, 600)); await UI.render();
            if (UI.view !== 'fix') out.machine += ', Back went to ' + UI.view;
            UI.go('work'); await new Promise(r => setTimeout(r, 300));
        }
        // v4.48: the CVEs page from the server, and the rule for every list of machines: a ✎ on each row, and exports of all of them
        const got = []; const dl = UI.download; UI.download = (name, text) => got.push({ name, text });
        const lines = (t) => t.replace(/^\ufeff/, '').trim().split(/\r?\n/).length;
        try {
            const cves = {}; (await UI.qidMap()).forEach(q => (q.cves || []).forEach(c => { const id = String(c.id || c).toUpperCase(); cves[id] = (cves[id] || 0) + 1; }));
            const top = Object.entries(cves).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0];
            UI.view = 'cve'; UI.cve.q = top; UI.cve.key = ''; await UI.render();
            const C = UI.cve.C, t = page(), pens = document.querySelectorAll('#page tbody .pen').length;
            const rowsShown = document.querySelectorAll('#page tbody tr[data-n]').length;
            out.cvePage = !C ? 'no answer: ' + t.slice(0, 200) : /Could not draw/.test(t) ? 'error: ' + t.slice(0, 200) : C.list.length && /Machines \(/.test(t) ? 'ok' : 'no machines';
            out.cvePens = UI.canEdit ? (pens === rowsShown && rowsShown ? 'every row' : `${pens} of ${rowsShown}`) : 'viewer';
            got.length = 0; UI.cveCsv(); UI.cveList('all');
            const want = C ? new Set([...C.list.map(x => x.name), ...C.axOnly.map(a => a.name)]).size : -1;
            out.cveExport = got.length === 2 && lines(got[0].text) - 1 === C.list.length + C.axOnly.length && lines(got[1].text) === want ? 'all ' + want : `csv ${got[0] && lines(got[0].text) - 1}, list ${got[1] && lines(got[1].text)} of ${want}`;
            // Machines, every tab: ✎ on each row shown; Machine list and CSV = the whole tab, not the 150 shown
            const bad = [];
            for (const tab of ['noteam', 'notier', 'noexp', 'unseen', 'all']) {
                UI.view = 'machines'; UI.mach.tab = tab; UI.mach.q = ''; await UI.render();
                const M = UI._machList, n = M ? M.list.length : 0, shownN = document.querySelectorAll('#page tbody tr').length - (n ? 0 : 1);
                const pn = document.querySelectorAll('#page tbody .pen').length;
                if (UI.canEdit && pn !== Math.min(n, 150)) bad.push(`${tab} ✎ ${pn} of ${shownN}`);
                if (!n) continue;
                got.length = 0; UI.machExport('csv'); UI.machExport('list');
                if (lines(got[0].text) - 1 !== n) bad.push(`${tab} CSV ${lines(got[0].text) - 1} of ${n}`);
                const names = new Set(M.list.map(r => String(r.originalName || r.normalizedName).trim())).size;
                if (lines(got[1].text) !== names) bad.push(`${tab} list ${lines(got[1].text)} of ${names}`);
            }
            UI.mach.tab = 'queue'; await UI.render();
            const Q = UI._qList; got.length = 0; UI.queueExport();
            if (Q && Q.list.length && (got.length !== 1 || lines(got[0].text) - 1 !== Q.list.length)) bad.push(`queue CSV ${got[0] && lines(got[0].text) - 1} of ${Q.list.length}`);
            // v4.54 a filter on every column (as the classic site): the list, the counts in the ▾ menu, the exports and tick-all follow it
            {
                UI.view = 'machines'; UI.mach.tab = 'ours'; UI.mach.quick = 'all'; UI.mach.q = ''; UI.mfClear('ours'); await UI.render();
                const all = UI._machList.list.length, notSet = UI._machList.list.filter(r => !StatusEngine.tierOf(r)).length;
                const fb = [...document.querySelectorAll('#page thead .fbtn')].map(b => b.getAttribute('aria-label'));
                const tierBtn = [...document.querySelectorAll('#page thead .fbtn')].find(b => /Tier/.test(b.getAttribute('aria-label')));
                tierBtn.click(); await new Promise(r => setTimeout(r, 100));
                const menu = [...document.querySelectorAll('#mfpop .vals label')].map(l => [l.dataset.v, +l.querySelector('.n').textContent.replace(/,/g, '')]);
                const menuOk = menu.reduce((n, [, c]) => n + c, 0) === all && new Set(menu.map(m => m[0])).size === menu.length;
                document.querySelectorAll('#mfpop .vals input').forEach(c => { c.checked = c.closest('label').dataset.v === '? not set'; });
                document.getElementById('mf-apply').click(); await new Promise(r => setTimeout(r, 400));
                const L = UI._machList.list, chip = /Tier: \? not set/.test(document.getElementById('page').innerText), marked = !!document.querySelector('#page thead .fbtn.on');
                got.length = 0; UI.machExport('csv');
                const csvN = lines(got[0].text) - 1;
                UI.mfClear('ours'); await UI.render();
                const back = UI._machList.list.length;
                if (fb.length < 8 || !menuOk || L.length !== notSet || L.some(r => StatusEngine.tierOf(r)) || !chip || !marked || csvN !== notSet || back !== all)
                    bad.push(`filters: ${fb.length} columns, menu ${menuOk ? 'ok' : JSON.stringify(menu).slice(0, 120)}, tier not set ${L.length} of ${notSet}, chip ${chip}, marked ${marked}, CSV ${csvN}, cleared ${back} of ${all}`);
            }
            // v4.51 bulk edit: tick all in Tier not set (the whole tab, not only the 150 shown), set tier and exposure; exactly
            // those machines change, nothing else does (the save is caught here, so the test data stays as it was)
            if (UI.canEdit) {
                const sv = StorageService.save, cf = window.confirm; let saved = null;
                StorageService.save = (k, d) => { saved = [k, d]; }; window.confirm = () => true;
                try {
                    UI.view = 'machines'; UI.mach.tab = 'notier'; UI.mach.q = ''; UI.mach.sel.clear(); await UI.render();
                    const L = UI._machList.list.map(r => r.normalizedName), before = JSON.stringify(StorageService.load(StorageService.KEYS.ASSET_REGISTER));
                    const all = document.querySelector('#page thead input[type=checkbox]');
                    all.checked = true; all.dispatchEvent(new Event('change')); await new Promise(r => setTimeout(r, 300));
                    const ticked = UI.mach.sel.size, bar = !!document.getElementById('nb-tier');
                    document.getElementById('nb-tier').value = '1A'; document.getElementById('nb-exposure').value = 'Internal';
                    UI.bulkApply(); await new Promise(r => setTimeout(r, 300));
                    const B = new Map(JSON.parse(before).map(r => [r.normalizedName, r])), S = new Set(L);
                    const wrong = saved ? saved[1].filter(r => S.has(r.normalizedName) ? !(StatusEngine.tierCode(r) === '1A' && r.exposure === 'Internal') : JSON.stringify(r) !== JSON.stringify(B.get(r.normalizedName))).length : -1;
                    if (!L.length || !bar || ticked !== L.length || !saved || saved[0] !== StorageService.KEYS.ASSET_REGISTER || wrong || UI.mach.sel.size) bad.push(`bulk: ${L.length} in tab, bar ${bar}, ticked ${ticked}, saved ${!!saved}, wrong ${wrong}, left ticked ${UI.mach.sel.size}`);
                } finally { StorageService.save = sv; window.confirm = cf; }
            }
            // v4.53 Waiting for review in bulk: tick all (three made-up machines if the fixture has none), approve with a team,
            // tier and exposure; and reject ticked. The save is caught here, so nothing changes.
            if (UI.canEdit) {
                const g0 = UI.gaps, rb = ReviewQueueService.resolveBulk, gq = ReviewQueueService.getQueue, cf = window.confirm; let got = [];
                const fake = [1, 2, 3].map(i => ({ id: 'golden-q' + i, normalizedName: 'golden-q' + i, originalName: 'GOLDEN-Q' + i, suggestedOwner: 'Unknown', detectedService: 'Web', status: 'PENDING' }));
                const real = (g0.call(UI).queue || []).length;
                if (!real) { UI.gaps = function () { return { ...g0.call(UI), queue: fake }; }; ReviewQueueService.getQueue = () => fake; }
                ReviewQueueService.resolveBulk = (res, st) => { got.push([res, st]); }; window.confirm = () => true;
                try {
                    UI.view = 'machines'; UI.mach.tab = 'queue'; UI.mach.q = ''; UI.mach.seen = 'ALL'; UI.mach.qsel.clear(); await UI.render();
                    const hint = /Tick machines to change several at once/.test(document.getElementById('page').innerText);
                    const all = document.querySelector('#page thead input[type=checkbox]'); all.checked = true; all.dispatchEvent(new Event('change')); await new Promise(r => setTimeout(r, 300));
                    const n = UI._qShown.length, ticked = UI.mach.qsel.size, team = OrgSettings.teams()[0];
                    document.getElementById('nq-team').value = team; document.getElementById('nq-tier').value = '1A'; document.getElementById('nq-exp').value = 'Internal';
                    UI.qApproveTicked(); await new Promise(r => setTimeout(r, 300));
                    const [res, st] = got[0] || [[], ''];
                    const okA = st === 'APPROVED' && res.length === n && res.every(x => x.finalOwner === team && x.finalTier === '1A' && x.finalExposure === 'Internal') && !UI.mach.qsel.size;
                    UI.mach.qsel.add(UI._qShown[0]); await UI.render(); got = [];
                    document.querySelector('#page [onclick^="UI.qReject([...UI.mach.qsel])"]').click(); await new Promise(r => setTimeout(r, 300));
                    const okR = got[0] && got[0][1] === 'REJECTED' && got[0][0].length === 1;
                    if (!hint || !n || ticked !== n || !okA || !okR) bad.push(`review bulk: hint ${hint}, ${n} shown, ticked ${ticked}, approve ${okA}, reject ${!!okR}`);
                } finally { UI.gaps = g0; ReviewQueueService.resolveBulk = rb; ReviewQueueService.getQueue = gq; window.confirm = cf; UI.mach.qsel.clear(); }
            }
            out.machExports = bad.length ? bad.join('; ') : 'ok';
            UI.mach.tab = 'queue'; UI.view = 'work';
        } catch (e) { out.cvePage = 'error: ' + e.message; } finally { UI.download = dl; }
        const r = await fetch('api/q/csv?' + new URLSearchParams({ team: 'ALL', model: UI.modelQ() }));
        const csv = await r.text();
        out.csvLines = csv.trim().split(/\r?\n/).length - 1;
        out.findings = w.findings;
        return out;
    };
    // ...then the same Work lists worked out in this browser (the old full path), row by row
    // v4.59 the End of life report's server answer = the classic page's way from every finding in the browser, per team.
    // Run last: it downloads every finding, which the request checks must not see.
    window.goldenEolCompare = async function () {
        const bad = [], ld = UI.load;
        UI.load = async () => ({ lean: false });
        try {
            for (const [t, a] of Object.entries(window._eolLean || {})) {
                UI.team = t; const b = window._eolSum(await UI.eolData());
                for (const k of Object.keys(a)) if (a[k] !== b[k]) bad.push(`${t} ${k}: server ${String(a[k]).slice(0, 80)} / browser ${String(b[k]).slice(0, 80)}`);
            }
        } finally { UI.load = ld; UI.team = 'ALL'; }
        return bad.length ? bad.join('; ') : `ok (${Object.keys(window._eolLean || {}).length} teams)`;
    };
    window.goldenLeanCompare = async function () {
        const row = (x) => `${x.key}|P${x.p}|${x.machines.size}|${x.due && isFinite(x.due) ? Math.round(x.due) : 0}`, out = {};
        UI.forceFull = true;
        for (const [t, a] of Object.entries(window.__leanRows || {})) {
            if (!a) { out[t] = 'not lean'; continue; }
            UI.team = t; UI.stale = true;
            const F = await UI.load(), b = UI.groups(UI.scored(UI.saved, F), F, true).map(row);
            out[t] = JSON.stringify(a) === JSON.stringify(b) ? 'same ' + a.length : `differ: server ${a.length} rows, browser ${b.length}; first ${a.find((x, i) => x !== b[i])} vs ${b.find((x, i) => x !== a[i])}`;
        }
        return out;
    };

    window.goldenWork = async function (teams) {
        UI.forceFull = true;
        const vec = {}, rows = {};
        const saved = UI.saved;
        for (const t of teams) {
            UI.team = t; UI.stale = true;
            const D = await UI.load();
            for (const p of PriorityModel.PRESETS) {
                const M = { ...structuredClone(saved), preset: p.id };
                const sc = UI.scored(M, D), k = `${t}|${p.id}`;
                vec[k] = sc.map(x => { const a = D.plan && D.plan.get(x.d.asset + '|' + x.d.qid);
                    return `${x.d.k}|P${x.e.p}|${x.e.score}|${Math.round(x.e.due)}|${x.e.word}|${(x.e.why || []).join(';')}|${a ? a.b : ''}|${a ? a.why : ''}`; }).sort();
                for (const fam of [1, 0]) {
                    const g = UI.groups(sc, D, !!fam);
                    rows[`${k}|${fam}`] = { total: g.length, counts: Object.fromEntries([1, 2, 3, 4].map(n => [String(n), g.filter(x => x.p === n).length])),
                        overdueFixes: g.filter(x => x.overdue).length, findings: sc.length,
                        rows: g.map(x => `${x.key}|P${x.p}|${x.score}|${x.machines.size}|${x.items.length}|${x.overdue}|${x.due && isFinite(x.due) ? Math.round(x.due) : 0}|${x.ax.will},${x.ax.blocked},${x.ax.manual},${x.ax.done}`) };
                }
            }
        }
        return { vec, rows, automox: !!(UI.data && UI.data.plan) };
    };

    // v4.62 several Qualys records for one machine: the rules (same cases as tests/test_qualys_records.py), then the real
    // sync apply on a made-up package (nothing saved: the import's last step is caught), with the records in both orders
    window.goldenQxRecords = async function () {
        const bad = [];
        const CASES = [
            [[['a', 'Cloud Agent', '2026-11-30T10:00:00Z'], ['a', 'Cloud Agent', '2026-08-04T10:00:00Z']], [[false, false], [true, true]]],
            [[['b', 'Cloud Agent', '2026-11-30T10:00:00Z'], ['b', 'IP', '2026-11-04T10:00:00Z']], [[false, false], [false, true]]],
            [[['c', 'Cloud Agent', '2026-11-30T10:00:00Z'], ['c', 'IP', '2026-11-25T10:00:00Z']], [[false, false], [false, false]]],
            [[['d', 'IP', '2026-11-30T10:00:00Z'], ['d', 'IP', '2026-06-01T10:00:00Z']], [[false, false], [false, true]]],
            [[['e', 'Cloud Agent', '2026-11-30T10:00:00Z'], ['e', 'Cloud Agent', '']], [[false, false], [false, false]]],
            [[['f', 'AGENT', '2026-11-30T10:00:00Z'], ['f', 'AGENT', '2026-10-20T10:00:00Z'], ['g', 'Cloud Agent', '2026-08-01T10:00:00Z']], [[false, false], [true, true], [false, false]]]];
        CASES.forEach(([recs, want], i) => { const got = App.qxRecordRules(recs.map(([n, track, scan]) => ({ n, track, scan }))).map(r => [r.dead, r.old]);
            if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`rules case ${i + 1}: ${JSON.stringify(got)}`); });
        const reg = StorageService.live().filter(r => r.originalName).slice(0, 3);
        if (reg.length < 3) return 'not enough machines';
        const [X, Y, Z] = reg, H = (r, track, scan, d) => ({ id: track + scan + r.normalizedName, a: '', n: r.originalName, ip: '10.9.9.9', os: r.os || '', track, scan, d });
        const row = (qid, status) => [String(qid), 'Confirmed', 3, status, '', '', 50, '2026-06-01T00:00:00Z', '2026-11-01T00:00:00Z', 3, status === 'FIXED' ? '2026-11-29T00:00:00Z' : ''];
        const hosts = [H(X, 'Cloud Agent', '2026-11-30T10:00:00Z', [row(990001, 'FIXED')]), H(X, 'Cloud Agent', '2026-08-04T10:00:00Z', [row(990001, 'ACTIVE'), row(990002, 'ACTIVE')]),
                       H(Y, 'Cloud Agent', '2026-11-30T10:00:00Z', [row(990003, 'FIXED')]), H(Y, 'IP', '2026-11-10T10:00:00Z', [row(990003, 'ACTIVE'), row(990004, 'ACTIVE')]),
                       H(Z, 'Cloud Agent', '2026-11-30T10:00:00Z', [row(990005, 'FIXED')]), H(Z, 'IP', '2026-11-30T10:00:00Z', [row(990005, 'ACTIVE')])];
        const run = async (list) => {
            let got = null; const fin = app.finishVulnImport, sv = StorageService.save;
            app.finishVulnImport = async (ctx) => { got = ctx; return {}; }; StorageService.save = () => { };
            try { await app.applyQualysPackage({ meta: { syncId: 'golden' }, qids: [], hosts: list }); } finally { app.finishVulnImport = fin; StorageService.save = sv; }
            const st = (r, q) => { const d = [...got.dets.values()].find(x => x.asset === r.normalizedName && x.qid === String(q)); return d ? d.status + (d.rec ? ' rec:' + d.rec.t : '') : 'none'; };
            return [st(X, 990001), st(X, 990002), st(Y, 990003), st(Y, 990004), st(Z, 990005), got.qxRecords.dead].join(' | ');
        };
        const want = 'FIXED | none | FIXED | ACTIVE rec:IP | ACTIVE | 1';
        const a = await run(hosts), b = await run(hosts.slice().reverse());
        if (a !== want) bad.push('apply: ' + a);
        if (b !== want) bad.push('apply, records the other way round: ' + b);
        return bad.length ? bad.join('; ') : 'ok';
    };
    window.goldenNew = async function () {
        UI.forceFull = true;            // v4.46: the numbers worked out in this browser (the server's are checked against them separately)
        const out = { clock: new Date(T()).toISOString(), presets: {} };
        const teams = ['ALL', ...OrgSettings.teams()];
        const saved = UI.saved;
        for (const t of teams) {
            UI.team = t; UI.stale = true;
            const D = await UI.load();
            for (const p of PriorityModel.PRESETS) {
                const M = { ...structuredClone(saved), preset: p.id };
                const sc = UI.scored(M, D), g = UI.groups(sc, D, true), g1 = UI.groups(sc, D, false);
                const k = `${t}|${p.id}`;
                out.presets[k] = {
                    byP: sortObj(count(sc, x => 'P' + x.e.p)),
                    overdue: sc.filter(x => x.e.due && x.e.due < T()).length,
                    rows: g.length, rowsUngrouped: g1.length,
                    top: g.slice(0, 10).map(x => `${x.key}|P${x.p}|${x.machines.size}|${day(x.due)}`),
                    whoFixes: D.plan ? sortObj(g.reduce((m, x) => { Object.entries(x.ax).forEach(([b, n]) => { m[b] = (m[b] || 0) + n; }); return m; }, {})) : null,
                };
            }
        }
        UI.team = teams[0];
        const G = UI.gaps();
        out.machines = { queue: G.queue.length, noteam: G.noteam.length, notier: G.notier.length, noexp: G.noexp.length, unseen: G.unseen.length };
        const SB = app.queueSeen();
        out.seenBy = sortObj(count([...SB.by.values()], e => e.all ? 'all-missing' : e.miss.length ? 'missing:' + e.miss.join('+') : 'seen'));
        const H = UI.histPts('ALL');
        out.trend = { points: H.length, last: H.length ? H[H.length - 1] : null };
        return out;
    };
})();
