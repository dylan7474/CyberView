        // CyberView engine and classic pages (v4.39.0): moved out of index.html unchanged so the new-look site (new/index.html)
        // can use the very same data, rules and editing code. index.html loads this file, then starts the classic app.
        // The release, shown by both sites (classic sidebar, new-look header). Bump it with server/app.py VERSION and the ?v= on both pages.
        const APP_VERSION = '4.54.1', APP_VERSION_DATE = '2 Dec 2026';
        // ==========================================
        // SINGLE INSTANCE CLASSES
        // ==========================================

        // =================== Performance log (v4.25) ===================
        // Off unless switched on in Organisation setup (per browser). Each page change (and a CVE look-up) becomes one entry: the
        // time until the page stopped changing, the server requests in that time (duration, size, and the server's own time from its
        // Server-Timing header), how often stored data was read and how many of those were full copies, and the longest freeze.
        class PerfLog {
            static KEY = 'cyberview.perflog.v1';
            static MAX = 300;
            static cur = null;
            static on() { try { return localStorage.getItem(this.KEY + '.on') === '1'; } catch (e) { return false; } }
            static setOn(v) { try { localStorage.setItem(this.KEY + '.on', v ? '1' : '0'); } catch (e) { /* private window */ } }
            static entries() { try { return JSON.parse(localStorage.getItem(this.KEY) || '[]'); } catch (e) { return []; } }
            static clear() { try { localStorage.removeItem(this.KEY); } catch (e) { /* ignore */ } }
            static read(key, copy) { const c = this.cur; if (!c) return; c.reads++; if (copy) { c.copies++; c.copyKeys[key] = (c.copyKeys[key] || 0) + 1; } }
            static WATCH = () => [[App.prototype, 'App', ['getVulnData', 'scopedData', 'statusData', 'planBuckets', 'cveData', 'renderDashboard', 'renderDashSimple', 'renderReviewQueue', 'renderOsConflicts',
                    'renderRegister', 'renderVulnDashboard', 'renderPlan', 'renderCve', 'renderCveWatch', 'renderStatus', 'renderReports', 'renderEOL', 'renderEOLAssets', 'renderAutomox', 'renderHealth', 'renderRiskAcceptances', 'decorate', 'fillTeamSelects', 'coverageHTML']],
                [OsCheck, 'OsCheck', ['list']], [AutomoxService, 'Automox', ['match', 'ensure']], [StatusEngine, 'Status', ['assess', 'annotate', 'exIndex']], [PriorityEngine, 'Priority', ['fixGroups']], [EolDates, 'EOL', ['load']], [VulnStore, 'VulnStore', ['all']]];
            static span(c, name, ms) { const x = c.spans[name] || (c.spans[name] = { n: 0, ms: 0 }); x.n++; x.ms += ms; }
            static wrapAll() {
                if (this._wrapped) return; this._wrapped = true;
                this.WATCH().forEach(([obj, label, names]) => names.forEach(n => {
                    const orig = obj[n]; if (typeof orig !== 'function') return;
                    obj[n] = function (...a) {
                        const c = PerfLog.cur; if (!c) return orig.apply(this, a);
                        const t = performance.now(), r = orig.apply(this, a), name = label + '.' + n;
                        if (r && typeof r.then === 'function') return r.then(v => { PerfLog.span(c, name, performance.now() - t); return v; }, e => { PerfLog.span(c, name, performance.now() - t); throw e; });
                        PerfLog.span(c, name, performance.now() - t); return r;
                    };
                }));
            }
            static install() {
                this.wrapAll();
                if (this._installed) return; this._installed = true;
                try { performance.setResourceTimingBufferSize(2000); } catch (e) { /* old browser */ }
                try { new PerformanceObserver(list => { const c = this.cur; if (!c) return; list.getEntries().forEach(e => { c.longTasks++; c.blocked += e.duration; c.longest = Math.max(c.longest, e.duration); }); }).observe({ entryTypes: ['longtask'] }); } catch (e) { /* not supported */ }
            }
            // start an entry; it ends when the page has not changed for 800 ms (at most 90 s)
            static begin(what) {
                if (!this.on()) return;
                this.install();
                if (this.cur) this.finish(true);
                const c = this.cur = { what, at: new Date().toISOString(), t0: performance.now(), last: performance.now(), reads: 0, copies: 0, copyKeys: {}, longTasks: 0, blocked: 0, longest: 0, busy: 0, maxLag: 0, muts: [], spans: {} };
                const main = document.querySelector('main');
                // v4.25.1 "still changing": which part of the page each change was in (the nearest element with an id)
                const where = (n) => { const e = n && (n.nodeType === 1 ? n : n.parentElement); const h = e && e.closest('[id]'); return h ? '#' + h.id : (e ? e.tagName.toLowerCase() : '?'); };
                c.mo = new MutationObserver((list) => { const t = performance.now(); c.last = t; if (c.muts.length < 4000) list.forEach(m => c.muts.push([t, where(m.target)])); });
                if (main) c.mo.observe(main, { childList: true, subtree: true, characterData: true });
                // v4.25.1 "busy": a 50 ms timer that runs late when the browser is busy (works in every browser); v4.25.2 not while the tab is hidden (browsers slow its timers, which looked busy for ever)
                let exp = performance.now() + 50;
                c.lag = setInterval(() => { const now = performance.now(), late = now - exp; if (late > 50 && !document.hidden) { c.busy += late; c.maxLag = Math.max(c.maxLag, late); c.lastBusy = now; } exp = now + 50; }, 50);
                const tick = () => { if (this.cur !== c) return; const now = performance.now(); if (now - Math.max(c.last, c.lastBusy || 0) > 800 || now - c.t0 > 90000) this.finish(false); else c.timer = setTimeout(tick, 200); };
                c.timer = setTimeout(tick, 300);
            }
            static finish(cut) {
                const c = this.cur; if (!c) return; this.cur = null;
                clearTimeout(c.timer); c.mo && c.mo.disconnect(); clearInterval(c.lag);
                const end = cut ? performance.now() : Math.max(c.last, c.lastBusy || 0);
                // what was still changing in the last second (and after the first second at all)
                const tail = {}; c.muts.forEach(([t, w]) => { if (t >= end - 1000 && t - c.t0 > 1000) tail[w] = (tail[w] || 0) + 1; });
                const api = performance.getEntriesByType('resource').filter(r => r.startTime >= c.t0 - 5 && r.startTime <= end && /\/api\//.test(r.name));
                const srv = (r) => Math.round((r.serverTiming || []).reduce((a, x) => a + (x.duration || 0), 0));
                const reqs = api.map(r => ({ u: r.name.replace(/^.*?\/api\//, 'api/').split('?')[0], ms: Math.round(r.duration), srv: srv(r), kb: Math.round((r.encodedBodySize || r.transferSize || 0) / 1024) }));
                const reg = StorageService.peek(StorageService.KEYS.ASSET_REGISTER) || [];
                const e = { at: c.at, what: c.what, ms: Math.round(end - c.t0), cut: !!cut, api: reqs.length, apiMs: reqs.reduce((a, r) => Math.max(a, r.ms), 0), srvMs: reqs.reduce((a, r) => a + r.srv, 0),
                    kb: reqs.reduce((a, r) => a + r.kb, 0), slowest: reqs.sort((a, b) => b.ms - a.ms).slice(0, 3), reads: c.reads, copies: c.copies,
                    copyKeys: Object.entries(c.copyKeys).sort((a, b) => b[1] - a[1]).slice(0, 4), frozen: Math.round(c.blocked), longest: Math.round(Math.max(c.longest, c.maxLag)), busy: Math.round(c.busy),
                    tail: Object.entries(tail).sort((a, b) => b[1] - a[1]).slice(0, 3), work: Object.entries(c.spans).filter(([, x]) => x.ms >= 20).sort((a, b) => b[1].ms - a[1].ms).slice(0, 6).map(([k, x]) => [k, Math.round(x.ms), x.n]), machines: reg.length,
                    findings: (window.app && app._vd && app._vd.all) ? app._vd.all.length : null, mode: StorageService.mode, v: (document.getElementById('app-version')?.textContent || '').split(' ')[0] };
                const L = this.entries(); L.push(e);
                try { localStorage.setItem(this.KEY, JSON.stringify(L.slice(-this.MAX))); } catch (err) { /* full */ }
                try { performance.clearResourceTimings(); } catch (err) { /* ignore */ }
                if (window.app && app.currentView === 'org') setTimeout(() => app.renderPerfPanel && app.renderPerfPanel(), 0);
                if (this._wait) { const w = this._wait; this._wait = null; w(e); }
            }
            static waitDone() { return new Promise(res => { if (!this.cur) return res(null); this._wait = res; }); }
            static text(list = this.entries()) {
                const L = [`CyberView performance log · ${list[0]?.v || ''} · ${list[0]?.mode || ''} · ${list[list.length - 1]?.machines ?? '?'} machines · ${list[list.length - 1]?.findings ?? '?'} findings`,
                    'when | what | total ms | busy ms (longest) | where the time went (ms, calls; nested ones overlap) | still changing at the end | server requests (n, slowest ms, server ms, KB) | stored-data reads / full copies'];
                list.forEach(e => L.push(`${e.at.slice(11, 19)} | ${e.what} | ${e.ms}${e.cut ? ' (cut short)' : ''} | ${e.busy ?? '-'} (${e.longest}) | ${(e.work || []).map(([k, ms, n]) => `${k} ${ms}${n > 1 ? '×' + n : ''}`).join(', ') || '-'} | ${(e.tail || []).map(([w, n]) => w + ' ×' + n).join(', ') || '-'} | ${e.api}, ${e.apiMs}, ${e.srvMs}, ${e.kb} KB${e.slowest.length ? ' [' + e.slowest.map(r => `${r.u} ${r.ms}ms${r.srv ? '/srv ' + r.srv : ''} ${r.kb}KB`).join('; ') + ']' : ''} | ${e.reads}/${e.copies}${e.copyKeys.length ? ' (' + e.copyKeys.map(([k, n]) => k.replace('gov_', '') + ' ' + n).join(', ') + ')' : ''}`));
                return L.join('\n');
            }
        }

        class StorageService {
            static KEYS = {
                ASSET_REGISTER: 'gov_asset_register',
                REVIEW_QUEUE: 'gov_review_queue',
                OWNERSHIP_LEDGER: 'gov_ownership_ledger',
                PLATFORM_INVENTORY: 'gov_platform_inventory',
                VULN_ASSET_SUMMARY: 'gov_vuln_asset_summary',
                VULN_SERVICE_SUMMARY: 'gov_vuln_service_summary',
                VULN_CVE_SUMMARY: 'gov_vuln_cve_summary',
                VULN_DETAILS: 'gov_vuln_details',
                VULN_META: 'gov_vuln_meta',
                RISK_ACCEPTANCES: 'gov_risk_acceptances',
                EOL_DATES: 'gov_eol_dates',
                REMEDIATION: 'gov_remediation',
                REMEDIATION_SETTINGS: 'gov_remediation_settings',
                AUTOMOX_LINKS: 'gov_automox_links',
                STATUS_SETTINGS: 'gov_status_settings',
                STATUS_HISTORY: 'gov_status_history',
                SCAN_DATES: 'gov_scan_dates',
                PLAN_FORECAST: 'gov_plan_forecast',
                CVE_WATCH: 'gov_cve_watch',
                ORG_SETTINGS: 'gov_org_settings',
                ASSET_NOTES: 'gov_asset_notes',
                RISK_SETTINGS: 'gov_risk_settings',
                PRIORITY_MODEL: 'gov_priority_model',          // v4.39: the new-look site's chosen standard, sliders and due days
                RISK_HISTORY: 'gov_risk_history'
            };
            // Saved record by record through api/tasks and api/notes in server mode, never as a whole collection.
            static PER_RECORD = new Set(['gov_remediation', 'gov_asset_notes']);

            // Two modes. 'server': the page is served by the portal container, data lives in MariaDB and is
            // mirrored in memory so the rest of the code can stay synchronous. 'local': no server (GitHub Pages,
            // a file), data lives in this browser's localStorage as before.
            static mode = 'local';
            static _cache = {};
            static _rev = {};
            static _dirty = new Set();
            static _removed = new Set();
            static _timer = null;
            static _flushing = null;
            static _stopped = false;
            static me = null;   // {user, role, open, mustChange} in server mode

            static async init() {
                let health = null;
                try {
                    const r = await fetch('api/health', { cache: 'no-store' });
                    if (r.ok) health = await r.json();
                } catch (e) { /* no server: keep using the browser */ }
                if (!health || health.app !== 'qualys-portal') { this.status('Stored in this browser only'); return; }
                // From here every call to our own API carries the anti-forgery header, and an expired sign-in is noticed.
                const rawFetch = window.fetch.bind(window);
                window.fetch = (input, init = {}) => {
                    if (typeof input !== 'string' || !input.startsWith('api/')) return rawFetch(input, init);
                    return rawFetch(input, { ...init, headers: { ...(init.headers || {}), 'X-Requested-With': 'portal' } })
                        .then(res => { if (res.status === 401) StorageService.sessionExpired(); return res; });
                };
                const w = await fetch('api/whoami', { cache: 'no-store' });
                if (!w.ok) throw new Error('Could not find out who is signed in (' + w.status + ').');
                const who = await w.json();
                this.me = { user: who.user, role: who.role, open: who.open, mustChange: who.mustChange };
                document.body.classList.add('server-mode', 'role-' + who.role);
                if (who.mustChange) {
                    // The server holds back the data until a new password is chosen; start empty, show the dialog, then reload.
                    this.mode = 'server'; this._stopped = true;
                    this.status('Choose a new password first');
                    return;
                }
                const r = await fetch('api/state', { cache: 'no-store' });
                if (!r.ok) throw new Error('The server answered ' + r.status + ' when loading the data.');
                const st = await r.json();
                Object.values(this.KEYS).forEach(k => {
                    if (st[k]) { this._cache[k] = st[k].data; this._rev[k] = st[k].revision; }
                });
                this.rev++;
                this.mode = 'server';
                window.addEventListener('beforeunload', (e) => {
                    if (this._dirty.size || this._removed.size || this._flushing) { e.preventDefault(); e.returnValue = ''; }
                });
                this.status('Saved to the server');
            }

            static status(text, bad) {
                const el = document.getElementById('save-status');
                if (!el) return;
                el.textContent = text;
                el.className = 'text-[10px] mt-1 ' + (bad ? 'text-red-400 font-bold' : 'text-slate-500');
            }

            static ns = '';      // local mode: the demo keeps its data under its own names (Demo.NS), apart from anything else in this browser
            static load(key) {
                PerfLog.read(key, true);
                if (this.mode === 'server') { const v = this._cache[key]; return v === undefined ? [] : structuredClone(v); }
                const data = localStorage.getItem(this.ns + key);
                return data ? JSON.parse(data) : [];
            }
            // v4.25: read WITHOUT a copy, for code that only looks. The same object until the key is saved again, so callers must
            // never change it (load() for that). ?strict freezes it so a change throws (the tests use it).
            static rev = 0;
            static _peek = {};
            static peek(key) {
                PerfLog.read(key, false);
                const c = this._peek[key];
                if (c && c.rev === this.rev) return c.v;
                let v;
                if (this.mode === 'server') { v = this._cache[key]; if (v === undefined) v = []; }
                else { const d = localStorage.getItem(this.ns + key); v = d ? JSON.parse(d) : []; }
                if (this.STRICT) v = this.deepFreeze(structuredClone(v));
                this._peek[key] = { rev: this.rev, v };
                return v;
            }
            // v4.30: the register without Retired machines (decommissioned). Every count, report, list and new task uses this;
            // the Asset Register, the sync's name matching and editing use the whole register (peek), so a retired machine
            // stays retired after a sync and comes back when its status is changed.
            static live() {
                const all = this.peek(this.KEYS.ASSET_REGISTER);
                if (!this._live || this._live.src !== all) this._live = { src: all, v: all.filter(r => r.status !== 'Retired'), names: new Set(all.filter(r => r.status === 'Retired').map(r => r.normalizedName)) };
                return this._live.v;
            }
            static isRetired(name) { this.live(); return this._live.names.has(name); }
            static retiredKey() { this.live(); return this._live.key ??= [...this._live.names].sort().join('\n'); }
            static STRICT = /[?&]strict\b/.test(location.search);
            static deepFreeze(o) { if (o && typeof o === 'object' && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(x => this.deepFreeze(x)); } return o; }

            static save(key, data) {
                this.rev++;      // v4.25: peek() copies are stale now
                if (this.mode === 'server' && this.PER_RECORD.has(key)) { this._cache[key] = structuredClone(data); return; }
                if (this.mode === 'server') {
                    if (this.me && this.me.role === 'viewer') { this.toast('Read-only account: that change was not saved'); return; }
                    this._cache[key] = structuredClone(data);
                    this._removed.delete(key);
                    this._dirty.add(key);
                    this.status('Saving…');
                    clearTimeout(this._timer);
                    this._timer = setTimeout(() => this.flush(), 400);
                    return;
                }
                localStorage.setItem(this.ns + key, JSON.stringify(data));
            }

            static remove(key) {
                this.rev++;
                if (this.mode === 'server') {
                    delete this._cache[key];
                    this._dirty.delete(key);
                    this._removed.add(key);
                    clearTimeout(this._timer);
                    this._timer = setTimeout(() => this.flush(), 400);
                    return;
                }
                localStorage.removeItem(this.ns + key);
            }

            // Send pending changes to the server, one collection at a time. Resolves when everything is saved.
            static flush() {
                if (this.mode !== 'server' || this._stopped) return Promise.resolve();
                clearTimeout(this._timer);
                if (this._flushing) return this._flushing.then(() => this.flush());
                if (!this._dirty.size && !this._removed.size) return Promise.resolve();
                this._flushing = (async () => {
                    try {
                        while (this._removed.size) {
                            const key = this._removed.values().next().value;
                            const r = await fetch('api/collections/' + key, { method: 'DELETE' });
                            if (!r.ok) throw new Error('server answered ' + r.status);
                            this._removed.delete(key);
                            delete this._rev[key];
                        }
                        while (this._dirty.size) {
                            const key = this._dirty.values().next().value;
                            this._dirty.delete(key);
                            let r;
                            try {
                                r = await fetch('api/collections/' + key, {
                                    method: 'PUT', headers: { 'Content-Type': 'application/json' },
                                    body: JSON.stringify({ baseRevision: this._rev[key] ?? 0, data: this._cache[key] })
                                });
                            } catch (e) { this._dirty.add(key); throw e; }
                            if (r.status === 409) { this.conflict(); return; }
                            if (!r.ok) { this._dirty.add(key); throw new Error('server answered ' + r.status); }
                            this._rev[key] = (await r.json()).revision;
                        }
                        this.status('Saved to the server');
                    } catch (e) {
                        console.error('[Save]', e);
                        this.status('NOT saved: ' + e.message + ' (retrying)', true);
                        this._timer = setTimeout(() => this.flush(), 5000);
                    } finally {
                        this._flushing = null;
                    }
                })();
                return this._flushing;
            }

            static toast(msg) {
                const t = document.createElement('div');
                t.textContent = msg;
                t.style.cssText = 'position:fixed;bottom:20px;right:20px;background:#7f1d1d;color:#fff;padding:10px 16px;border-radius:6px;z-index:9999;font:14px sans-serif;box-shadow:0 4px 12px rgba(0,0,0,.3)';
                document.body.appendChild(t);
                setTimeout(() => t.remove(), 4000);
            }

            static sessionExpired() {
                if (this._stopped) return;
                this._stopped = true;
                this._dirty.clear();
                this.status('Signed out', true);
                const d = document.createElement('div');
                d.style.cssText = 'position:fixed;inset:0;background:rgba(15,23,42,.7);z-index:9999;display:flex;align-items:center;justify-content:center';
                d.innerHTML = '<div style="background:#fff;padding:24px;border-radius:8px;max-width:440px;font-family:sans-serif"><h2 style="font-weight:bold;font-size:18px;margin-bottom:8px">You have been signed out</h2><p style="font-size:14px;margin-bottom:16px">Your session ended (sign-ins last 12 hours of inactivity), or an administrator changed your account. Anything not yet saved is lost. Sign in again to carry on.</p><button onclick="location.reload()" style="background:#2563eb;color:#fff;padding:8px 16px;border-radius:4px">Sign in</button></div>';
                document.body.appendChild(d);
            }

            // Another person saved this data after this page loaded. Stop saving rather than overwrite their work.
            // Waits for queued saves. False when something could not be saved (still queued, or stopped by a conflict).
            static async saved() {
                if (this.mode !== 'server') return true;
                await this.flush();
                return !this._stopped && !this._dirty.size && !this._removed.size;
            }

            static conflict() {
                this._stopped = true;
                this._dirty.clear();
                this.status('NOT saved: changed by someone else', true);
                const d = document.createElement('div');
                d.style.cssText = 'position:fixed;inset:0;background:rgba(15,23,42,.7);z-index:9999;display:flex;align-items:center;justify-content:center';
                d.innerHTML = '<div style="background:#fff;padding:24px;border-radius:8px;max-width:440px;font-family:sans-serif"><h2 style="font-weight:bold;font-size:18px;margin-bottom:8px">Someone else changed this data</h2><p style="font-size:14px;margin-bottom:16px">Your last change was not saved, so nothing of theirs was overwritten. Reload to see the current data, then repeat your change.</p><button onclick="location.reload()" style="background:#2563eb;color:#fff;padding:8px 16px;border-radius:4px">Reload</button></div>';
                document.body.appendChild(d);
            }

            static async exportDatabase() {
                let vulnStore = { detections: [], qids: [] };
                try { vulnStore = { detections: await VulnStore.all('detections'), qids: await VulnStore.all('qids') }; } catch (e) { console.error('[Backup] vulnerability store', e); }
                const db = {
                    assetRegister: this.load(this.KEYS.ASSET_REGISTER),
                    reviewQueue: this.load(this.KEYS.REVIEW_QUEUE),
                    ownershipLedger: this.load(this.KEYS.OWNERSHIP_LEDGER),
                    platformInventory: this.load(this.KEYS.PLATFORM_INVENTORY),
                    vulnAssetSummary: this.load(this.KEYS.VULN_ASSET_SUMMARY),
                    vulnServiceSummary: this.load(this.KEYS.VULN_SERVICE_SUMMARY),
                    vulnCveSummary: this.load(this.KEYS.VULN_CVE_SUMMARY),
                    vulnDetails: this.load(this.KEYS.VULN_DETAILS),
                    vulnMeta: this.load(this.KEYS.VULN_META),
                    vulnStore,
                    riskAcceptances: this.load(this.KEYS.RISK_ACCEPTANCES),
                    eolDates: this.load(this.KEYS.EOL_DATES),
                    remediation: this.load(this.KEYS.REMEDIATION),
                    assetNotes: this.load(this.KEYS.ASSET_NOTES),
                    remediationSettings: this.load(this.KEYS.REMEDIATION_SETTINGS),
                    automoxLinks: this.load(this.KEYS.AUTOMOX_LINKS),
                    statusSettings: this.load(this.KEYS.STATUS_SETTINGS),
                    statusHistory: this.load(this.KEYS.STATUS_HISTORY),
                    scanDates: this.load(this.KEYS.SCAN_DATES),
                    exportDate: new Date().toISOString(),
                    version: '2.7'
                };
                const blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `governance_backup_${new Date().toISOString().split('T')[0]}.json`;
                a.click();
            }

            static BACKUP_KEYS = { assetRegister: 'ASSET_REGISTER', reviewQueue: 'REVIEW_QUEUE', ownershipLedger: 'OWNERSHIP_LEDGER', platformInventory: 'PLATFORM_INVENTORY', vulnAssetSummary: 'VULN_ASSET_SUMMARY', vulnServiceSummary: 'VULN_SERVICE_SUMMARY', vulnCveSummary: 'VULN_CVE_SUMMARY', vulnDetails: 'VULN_DETAILS', vulnMeta: 'VULN_META', riskAcceptances: 'RISK_ACCEPTANCES', eolDates: 'EOL_DATES', remediation: 'REMEDIATION', remediationSettings: 'REMEDIATION_SETTINGS', automoxLinks: 'AUTOMOX_LINKS', statusSettings: 'STATUS_SETTINGS', statusHistory: 'STATUS_HISTORY', scanDates: 'SCAN_DATES',                 planForecast: 'PLAN_FORECAST', cveWatch: 'CVE_WATCH', orgSettings: 'ORG_SETTINGS', assetNotes: 'ASSET_NOTES', riskSettings: 'RISK_SETTINGS', riskHistory: 'RISK_HISTORY', priorityModel: 'PRIORITY_MODEL' };

            // Replace everything with the contents of a backup made by exportDatabase. Fields the backup lacks are cleared, so the result matches the backup.
            static async importDatabase(db) {
                if (this.mode === 'server') {
                    // One transaction on the server replaces everything; the caller reloads the page afterwards.
                    this._stopped = true; this._dirty.clear(); this._removed.clear(); clearTimeout(this._timer);
                    const r = await fetch('api/restore', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(db) });
                    if (!r.ok) { this._stopped = false; let j = {}; try { j = await r.json(); } catch (e) {} throw new Error(j.detail || j.error || ('server answered ' + r.status)); }
                    return;
                }
                // The big IndexedDB store goes first: if it fails nothing else has been touched.
                await VulnStore.merge({ detections: db.vulnStore?.detections || [], qids: db.vulnStore?.qids || [], assets: [], clearAll: true });
                Object.entries(this.BACKUP_KEYS).forEach(([field, key]) => {
                    if (db[field] !== undefined && db[field] !== null) this.save(this.KEYS[key], db[field]);
                    else this.remove(this.KEYS[key]);
                });
                await this.flush();
            }

            static async clearAll() {
                Object.values(this.KEYS).forEach(key => this.remove(key));
                await this.flush();
            }
        }

        // ---- Organisation setup: everything specific to one organisation, kept in the database (gov_org_settings, in backups).
        class OrgSettings {
            // Neutral starting values for a new portal. Your own values are set on the Organisation setup page and kept in the database.
            static BUILTIN = {
                orgName: '',
                teams: ['Infrastructure', 'Corporate IT', 'Network', 'Security'],
                mainTeam: 'Infrastructure',
                domainSuffixes: ['.local'],
                ownerRules: [],
                serviceRules: [
                    ...[['dc-', 'Active Directory'], ['adds', 'Active Directory'], ['dns', 'DNS'], ['dhcp', 'DHCP'], ['smtp', 'SMTP'], ['mail', 'SMTP'],
                        ['sql', 'Database'], ['zbx', 'Monitoring'], ['graf', 'Monitoring'], ['veeam', 'Backup']].map(([v, sv]) => ({ field: 'name', type: 'contains', value: v, service: sv })),
                    { field: 'tags', type: 'contains', value: 'monitoring', service: 'Monitoring' }
                ],
                serviceOwners: [],
                aiTeam: 'an infrastructure operations team',
                queryIntro: 'Filter the export to your own assets and the findings that matter, then import each file (imports merge, so leave "replace all" off after the first).',
                queryTips: [
                    { label: 'Your assets that are on the CISA KEV list (put your own Qualys tag in)', query: 'asset.tag.name:`Your Tag` AND finding.vulnerability.threatIntel.isCisaKnownExploitedVuln:TRUE' },
                    { label: 'Known exploited, high QDS and patchable', query: '(finding.vulnerability.threatIntel.isCisaKnownExploitedVuln:TRUE) and (finding.qds:[90 ... 100] and finding.isQualysPatchable:TRUE)' }
                ]
            };
            static TYPES = { starts: 'starts with', contains: 'contains', ends: 'ends with', pattern: 'pattern' };
            static stored() { const o = StorageService.load(StorageService.KEYS.ORG_SETTINGS); return (o && !Array.isArray(o) && Array.isArray(o.teams)) ? o : null; }
            static get() {
                if (this._c && this._cAt === StorageService._orgRev && Date.now() - this._t < 5000) return this._c;
                const o = this.stored(), B = this.BUILTIN;
                const S = o ? { ...B, ...o } : { ...B };
                // a team already used in the register always stays selectable, so no asset loses its owner
                const used = new Set((StorageService.peek(StorageService.KEYS.ASSET_REGISTER) || []).map(r => r.owner).filter(t => t && t !== 'Unknown' && t !== 'Unrecognised'));
                const teams = [...S.teams]; used.forEach(t => { if (!teams.includes(t)) teams.push(t); });
                S.allTeams = teams;
                S._compiled = (S.ownerRules || []).map(r => ({ ...r, test: this.matcher(r) }));
                S._svc = (S.serviceRules || []).map(r => ({ ...r, test: this.matcher(r) }));
                this._c = S; this._cAt = StorageService._orgRev; this._t = Date.now();
                return S;
            }
            static invalidate() { StorageService._orgRev = (StorageService._orgRev || 0) + 1; }
            static matcher(r) {
                const v = String(r.value || '').toLowerCase();
                if (!v) return () => false;
                if (r.type === 'pattern') { try { const re = new RegExp(r.value, 'i'); return (n) => re.test(n); } catch (e) { return () => false; } }
                if (r.type === 'starts') return (n) => n.startsWith(v);
                if (r.type === 'ends') return (n) => n.endsWith(v);
                return (n) => n.includes(v);
            }
            static teams() { return this.get().allTeams; }
            static TIER_DEFAULTS = [
                { name: 'Critical', desc: 'Delivers a key service, or a critical service relies on it' },
                { name: 'Supporting', desc: 'Maintains or supports the critical systems' },
                { name: 'Other', desc: 'Everything else' }
            ];
            static tiers() { const t = this.get().tierLabels; return this.TIER_DEFAULTS.map((d, i) => ({ name: (t && t[i] && t[i].name) || d.name, desc: (t && t[i] && typeof t[i].desc === 'string') ? t[i].desc : d.desc })); }
            // v4.24 Services: a list in Organisation setup. Until it is saved it is built from the data: every service already in
            // the register (spelt exactly as stored) and every service the rules name. Nothing on a machine is changed by it.
            static NO_SVC = ['', 'Unclassified', 'Unknown'];
            static serviceSeed() {
                const key = StorageService.rev + '|' + (StorageService._orgRev || 0);      // v4.25: once per data change (was once per call: 2,000+ register copies on Data Health)
                if (this._seed && this._seed.key === key) return this._seed.list;
                const S = this.get(), out = new Set();
                (S.serviceRules || []).forEach(r => r.service && out.add(String(r.service).trim()));
                (S.serviceOwners || []).forEach(r => r.service && out.add(String(r.service).trim()));
                (StorageService.peek(StorageService.KEYS.ASSET_REGISTER) || []).forEach(r => { const v = String(r.service || '').trim(); if (!this.NO_SVC.includes(v)) out.add(v); });
                const list = [...out].filter(Boolean).sort((a, b) => a.localeCompare(b));
                this._seed = { key, list }; return list;
            }
            static services() { const S = this.get(); return Array.isArray(S.services) && S.services.length ? S.services : this.serviceSeed(); }
            static servicesSaved() { const S = this.stored(); return !!(S && Array.isArray(S.services) && S.services.length); }
            static inList(v) { const L = this.services(); if (this._inSetFor !== L) { this._inSetFor = L; this._inSet = new Set(L); } const t = String(v || '').trim(); return this.NO_SVC.includes(t) || this._inSet.has(t); }
            // a dropdown of the list; the machine's own value stays (marked) when it is not on the list, so nothing is lost
            static serviceOptions(cur, { blank = null, admin = false } = {}) {
                const L = this.services(), c = String(cur ?? '').trim(), o = (v, l) => `<option value="${esc(v)}">${esc(l)}</option>`;
                return (blank !== null ? o('', blank) : '') + L.map(x => o(x, x)).join('') + (c && !L.includes(c) && !this.NO_SVC.includes(c) ? o(c, c + ' (not in the list)') : '')
                    + o('Unclassified', 'Unclassified') + (admin ? o('__new__', '＋ New service…') : '');
            }
            static mainTeam() { const S = this.get(); return S.mainTeam || S.teams[0] || 'Unknown'; }
            // Data but no organisation setup (a database or backup from before v3.20): matching machine names with the wrong
            // domain suffixes would create duplicate assets, so imports and syncs wait until the setup is saved or restored.
            static needsSetup() {
                return !this.stored() && ((StorageService.peek(StorageService.KEYS.ASSET_REGISTER) || []).length > 0 || (StorageService.peek(StorageService.KEYS.REVIEW_QUEUE) || []).length > 0);
            }
            static blocked(what) {
                if (!this.needsSetup()) return false;
                const msg = `Set up your organisation first. This portal has assets but no organisation setup, so ${what} is paused: machine names could be matched wrongly and create duplicates. Open ⚙ Organisation setup, check the teams and domain suffixes and press Save setup (or import your setup, or restore a backup that includes it).`;
                if (!this._told || Date.now() - this._told > 60000) { this._told = Date.now(); alert(msg); }
                return true;
            }
            // A new, empty portal saves the starting values once. Only an administrator's page (or local mode) may write them.
            static ensureSaved() {
                if (this.stored() || this.needsSetup()) return false;
                if (StorageService.mode === 'server' && !(StorageService.me && (StorageService.me.role === 'admin' || StorageService.me.open))) return false;
                const { allTeams, _compiled, _svc, ...plain } = this.get();
                this.save({ ...plain, savedFrom: 'starting values', savedAt: new Date().toISOString(), savedBy: (StorageService.me && StorageService.me.user) || '' });
                return true;
            }
            static save(o) { StorageService.save(StorageService.KEYS.ORG_SETTINGS, o); this.invalidate(); }
        }

        // =====================================================================================================
        // Demo mode (v4.4): ACME Cloud Ltd, a made-up company with generated sample data, for a GitHub Pages demo.
        // Turned on by ?demo or the "Load the demo" button. Everything stays in this browser, apart from any
        // real data (own storage names), until "Reset demo". A small pretend server inside the page answers the
        // Qualys and Automox requests the real server would, so the real sync / apply / Patch Coverage code runs.
        // Nothing here is real: names, check numbers (QIDs 9xxxxx), titles and figures are invented. CVE numbers
        // are real public ones, so the "public fix data" look-ups work.
        // =====================================================================================================
        class Demo {
            static FLAG = 'cyberview.demo';
            static NS = 'acme.';
            static DB = 'cyberview_demo_vuln';
            static ORG = 'ACME Cloud Ltd';
            static ON = (() => { try { return localStorage.getItem('cyberview.demo') === '1'; } catch (e) { return false; } })();
            static api() { return StorageService.mode === 'server' || this.ON; }
            // The demo's clock: each "Simulate next day" moves it a day ahead of the real one (for Automox's patch runs and the forecast check).
            static now() { return Date.now() + (this.ON ? (this.state().day || 0) * 864e5 : 0); }

            // ---------- turning it on and off
            static boot() {
                let want = false;
                try { want = new URLSearchParams(location.search).has('demo'); } catch (e) { }
                if (want && !this.ON) { try { localStorage.setItem(this.FLAG, '1'); this.ON = true; } catch (e) { } }
                if (!this.ON) return;
                StorageService.ns = this.NS;
                VulnStore.DB = this.DB;
                document.body.classList.add('demo-mode');
                this.intercept();
            }
            static enter() { try { localStorage.setItem(this.FLAG, '1'); } catch (e) { } location.href = location.pathname + '?demo'; }
            static async wipe() {
                try { Object.keys(localStorage).filter(k => k.startsWith(this.NS)).forEach(k => localStorage.removeItem(k)); } catch (e) { }
                await new Promise(res => { try { const r = indexedDB.deleteDatabase(this.DB); r.onsuccess = r.onerror = r.onblocked = () => res(); } catch (e) { res(); } });
            }
            static async reset() {
                if (!confirm('Reset the demo? Everything you changed is thrown away and ACME Cloud Ltd starts again from the beginning.')) return;
                await this.wipe(); location.href = location.pathname + '?demo';
            }
            static async leave() {
                if (!confirm('Leave the demo? The sample data is removed from this browser.')) return;
                await this.wipe(); try { localStorage.removeItem(this.FLAG); } catch (e) { }
                location.href = location.pathname;
            }
            static bannerHTML() {
                const S = this.state();
                return `<div class="mb-4 rounded-xl border-2 border-indigo-300 bg-indigo-50 text-indigo-950 px-4 py-3 text-sm flex flex-wrap items-center gap-x-4 gap-y-2 print-hide">
                    <span>🎭 <strong>DEMO · ${esc(this.ORG)}</strong>: sample data, nothing here is real. Simulated day ${fmtNum(S.day || 0)}.</span>
                    <span class="flex flex-wrap gap-2 ml-auto">
                        <button onclick="Demo.nextDay()" class="bg-indigo-600 text-white px-3 py-1.5 rounded-lg text-xs font-semibold hover:bg-indigo-700" title="Pretend a day has passed: some findings are fixed, a few new ones appear, Automox and Qualys sync">⟳ Simulate next day's sync</button>
                        <button onclick="Demo.reset()" class="border border-indigo-300 bg-white px-3 py-1.5 rounded-lg text-xs font-semibold hover:bg-indigo-100">↺ Reset demo</button>
                        <button onclick="Demo.leave()" class="border border-indigo-300 bg-white px-3 py-1.5 rounded-lg text-xs hover:bg-indigo-100">Leave demo</button>
                    </span></div>`;
            }
            static paintBanner() { const el = document.getElementById('demo-banner'); if (el) { el.innerHTML = this.ON ? this.bannerHTML() : ''; el.classList.toggle('hidden', !this.ON); } }
            static welcomeHTML() {
                return `<div class="rounded-2xl border-2 border-indigo-200 bg-white p-6 space-y-3">
                    <h3 class="text-lg font-bold text-slate-900">Try CyberView with sample data</h3>
                    <p class="text-sm text-slate-600">This copy has no server and no data. Load the demo to explore a made-up hosting company, <strong>${esc(this.ORG)}</strong>: about 230 machines, Qualys-style findings, Automox patching, end-of-life operating systems, tasks and 30 days of history. Everything stays in this browser until you reset or leave the demo.</p>
                    <button onclick="Demo.enter()" class="bg-indigo-600 text-white px-4 py-2 rounded-lg text-sm font-semibold hover:bg-indigo-700">Load the ${esc(this.ORG)} demo</button>
                    <p class="text-xs text-slate-500">Or import your own Qualys CSV export from Vuln Management (Data &amp; imports); it stays in this browser.</p></div>`;
            }

            // ---------- the pretend server's own state (in this browser)
            static state() { try { return JSON.parse(localStorage.getItem(this.NS + '__server') || '{}') || {}; } catch (e) { return {}; } }
            static saveState(s) { try { localStorage.setItem(this.NS + '__server', JSON.stringify(s)); } catch (e) { } }

            static intercept() {
                const raw = window.fetch.bind(window);
                const json = (o, status = 200) => Promise.resolve(new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json' } }));
                window.fetch = (input, init = {}) => {
                    const url = typeof input === 'string' ? input : (input && input.url) || '';
                    const m = url.match(/^api\/(qualys|automox)\/([a-z]+)/);
                    if (!m) return raw(input, init);
                    const S = this.state(), [, svc, what] = m;
                    if (svc === 'qualys') {
                        if (what === 'status') return json(this.qxStatus(S));
                        if (what === 'history') return json((S.qxHist || []).slice().reverse());
                        if (what === 'sync') { this.startJob(S, 'qx'); return json({ ok: true }, 202); }
                        if (what === 'cve') return json(this.qxCve(S, JSON.parse(init.body || '{}')));
                        if (what === 'claim') return json({ ok: true });
                        if (what === 'data') return json(this.qxPackage(S.day || 0, S.qxLast));
                        if (what === 'applied') {
                            const b = JSON.parse(init.body || '{}');
                            S.qxApplied = { syncId: b.syncId, at: new Date().toISOString(), by: 'demo visitor', summary: b.summary || {} };
                            (S.qxHist || []).forEach(h => { if (h.id === b.syncId) h.applied = { by: 'demo visitor', at: S.qxApplied.at }; });
                            this.saveState(S); return json({ ok: true });
                        }
                    } else {
                        if (what === 'status') return json(this.axStatus(S));
                        if (what === 'data') return json(this.axData(S.day || 0, S.axLast));
                        if (what === 'sync') { this.startJob(S, 'ax'); return json({ ok: true }, 202); }
                    }
                    return json({ error: 'not available in the demo' }, 404);
                };
            }
            // A sync takes a couple of seconds, then finishes; the page's own polling picks it up and applies it.
            static startJob(S, kind) {
                const started = new Date().toISOString();
                S[kind + 'Job'] = { running: true, started, by: 'demo visitor', phase: kind === 'qx' ? 'detections' : 'devices' };
                this.saveState(S);
                setTimeout(() => this.finishJob(kind), 2500);
            }
            static finishJob(kind, by = 'demo visitor') {
                const S = this.state(), j = S[kind + 'Job'] || { started: new Date().toISOString(), by };
                const at = new Date().toISOString();
                if (kind === 'qx') {
                    const pkg = this.qxPackage(S.day || 0, null), open = this.openKeys(pkg), prevOpen = new Set(S.qxOpen || []);
                    const changes = S.qxLast ? { since: S.qxLast.syncId, sameScope: true, open: open.size, newOpen: [...open].filter(k => !prevOpen.has(k)).length, closed: [...prevOpen].filter(k => !open.has(k)).length, hostsAdded: 0, hostsGone: 0 } : null;
                    const id = 'demo-' + at.replace(/[-:.TZ]/g, '').slice(0, 14);
                    const steps = [['Hosts in scope', pkg.hosts.length], ['Findings', pkg.hosts.reduce((n, h) => n + h.d.length, 0)], ['KnowledgeBase', pkg.qids.length], ['Asset scores', pkg.hosts.length]]
                        .map(([label, count]) => ({ label, state: 'done', seconds: 1 + Math.round(Math.random() * 4), count, total: count }));
                    S.qxLast = { syncId: id, at, by: j.by || by, hosts: pkg.hosts.length, detections: steps[1].count, qids: pkg.qids.length, calls: 14, seconds: 9, steps, changes, warnings: [], scope: '' };
                    S.qxOpen = [...open];
                    S.qxHist = [...(S.qxHist || []), { id, ok: true, started: j.started, finished: at, by: j.by || by, scope: '', seconds: 9, calls: 14, hosts: S.qxLast.hosts, detections: S.qxLast.detections, qids: S.qxLast.qids, changes, warnings: [], steps }].slice(-30);
                    S.qxJob = { running: false };
                } else {
                    const d = this.axData(S.day || 0, null);
                    S.axLast = { at, by: j.by || by, org: '1001', orgName: this.ORG, devices: d.devices.length, pending: d.pending.length, installed: d.installed.length, installedDevices: 0, checkedIds: [], warnings: [], newlyInstalled: 0 };
                    S.axJob = { running: false };
                }
                this.saveState(S);
            }
            static qxStatus(S) {
                return { configured: true, blocked: false, scope: '', scheduleHour: 6, job: S.qxJob && S.qxJob.running ? { ...S.qxJob, steps: [{ label: 'Findings', state: 'running', count: 0 }], calls: 3 } : { running: false },
                    last: S.qxLast || null, applied: S.qxApplied || null, error: null };
            }
            static axStatus(S) { return { configured: true, scheduleHours: 24, job: S.axJob && S.axJob.running ? S.axJob : { running: false }, last: S.axLast || null, error: null }; }
            static openKeys(pkg) { const s = new Set(); pkg.hosts.forEach(h => h.d.forEach(r => { if (r[3] !== 'FIXED') s.add(h.n + '|' + r[0] + '|' + r[5]); })); return s; }

            // "Simulate next day's sync": a day passes, then Automox and Qualys both sync; the Qualys sync is applied as usual.
            static async nextDay() {
                const S = this.state(); S.day = (S.day || 0) + 1; this.saveState(S);
                this.paintBanner();
                StorageService.toast(`Day ${S.day}: Automox and Qualys are syncing…`);
                this.finishJob('ax', 'schedule');
                AutomoxService.data = null; AutomoxService._m = null;
                this.startJob(this.state(), 'qx');
                await new Promise(r => setTimeout(r, 2800));
                await window.app.qxApply(false);
                window.app.switchView(window.app.currentView || 'dashboard');
                this.paintBanner();
            }

            // ---------- the made-up estate (always the same for the same seed)
            static rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
            // Automox's own naming: [family, name, version]
            static AXOS = { w2012: ['Windows', 'Server 2012 R2 Standard', '6.3.9600'], w2016: ['Windows', 'Server 2016 Standard', '10.0.14393'], w2019: ['Windows', 'Server 2019 Standard', '10.0.17763'],
                w2022: ['Windows', 'Server 2022 Datacenter', '10.0.20348'], w10: ['Windows', 'Windows 10 Enterprise', '10.0.19045'], w11a: ['Windows', 'Windows 11 Enterprise', '10.0.22631'], w11b: ['Windows', 'Windows 11 Enterprise', '10.0.26100'],
                rhel86: ['Linux', 'RedHat', '8.6'], rhel810: ['Linux', 'RedHat', '8.10'], rhel94: ['Linux', 'RedHat', '9.4'], c7: ['Linux', 'CentOS', '7.9.2009'],
                u2004: ['Linux', 'Ubuntu', '20.04.6'], u2204: ['Linux', 'Ubuntu', '22.04.5'], u2404: ['Linux', 'Ubuntu', '24.04.1'] };
            static OS = {
                w2012: { os: 'Microsoft Windows Server 2012 R2 Standard 6.3.9600 64-bit N/A Build 9600', fam: 'win', life: 'EOL/EOS' },
                w2016: { os: 'Microsoft Windows Server 2016 Standard 10.0.14393 64-bit N/A Build 14393', fam: 'win', life: 'EOL' },
                w2019: { os: 'Microsoft Windows Server 2019 Standard 10.0.17763 64-bit N/A Build 17763', fam: 'win', life: 'GA' },
                w2022: { os: 'Microsoft Windows Server 2022 Datacenter 10.0.20348 64-bit N/A Build 20348', fam: 'win', life: 'GA' },
                w10: { os: 'Microsoft Windows 10 Enterprise 22H2 10.0.19045 64-bit N/A Build 19045', fam: 'wincl', life: 'EOL/EOS' },
                w11a: { os: 'Microsoft Windows 11 Enterprise 23H2 10.0.22631 64-bit N/A Build 22631', fam: 'wincl', life: 'GA' },
                w11b: { os: 'Microsoft Windows 11 Enterprise 24H2 10.0.26100 64-bit N/A Build 26100', fam: 'wincl', life: 'GA' },
                rhel86: { os: 'Red Hat Enterprise Linux 8 8.6', fam: 'rhel', life: 'EOL/EOS' },
                rhel810: { os: 'Red Hat Enterprise Linux 8 8.10', fam: 'rhel', life: 'GA' },
                rhel94: { os: 'Red Hat Enterprise Linux 9 9.4', fam: 'rhel', life: 'GA' },
                c7: { os: 'CentOS Linux 7.9.2009', fam: 'rhel', life: 'EOL/EOS' },
                u2004: { os: 'Ubuntu Linux 20.04.6 LTS', fam: 'ubu', life: 'EOL' },
                u2204: { os: 'Ubuntu Linux 22.04.5 LTS', fam: 'ubu', life: 'GA' },
                u2404: { os: 'Ubuntu Linux 24.04.1 LTS', fam: 'ubu', life: 'GA' },
                esx7: { os: 'VMware ESXi 7.0 U3 7.0.3 build-21424296', fam: 'esx', life: 'EOL/EOS' },
                esx8: { os: 'VMware ESXi 8.0 U3 8.0.3 build-24022510', fam: 'esx', life: 'GA' },
                vc7: { os: 'VMware vCenter Server Appliance 7.0.3', fam: 'vc', life: 'EOL/EOS' },
                forti: { os: 'Fortinet FortiOS 7.2.5', fam: 'forti', life: 'GA' },
                iosxe: { os: 'Cisco IOS XE 17.6.4', fam: 'iosxe', life: 'GA' }
            };
            // [count, name pattern, service, team, tier (0 = not set), OS choices, Internet-facing share, appliance (no Automox agent)]
            static ROLES = [
                [6, 'S-dc0N', 'Active Directory', 'Platform', 1, ['w2019', 'w2022'], 0, 0], [4, 'S-dns0N', 'DNS', 'Platform', 1, ['rhel94', 'rhel810'], 0, 0],
                [2, 'S-dhcp0N', 'DHCP', 'Platform', 1, ['w2019'], 0, 0], [24, 'S-web0N', 'Web Hosting', 'Platform', 1, ['u2204', 'u2004', 'rhel94'], 0.7, 0],
                [14, 'S-db0N', 'Database', 'Platform', 1, ['rhel86', 'rhel94', 'w2016'], 0, 0], [8, 'S-bkp0N', 'Backup', 'Platform', 1, ['w2019', 'w2022'], 0, 0],
                [4, 'S-asg0N', 'Backup', 'Platform', 1, ['rhel810'], 0, 0], [6, 'S-jump0N', 'Jumpbox', 'Platform', 1, ['w2022'], 1, 0],
                [3, 'S-syslog0N', 'Syslog', 'Platform', 1, ['u2204'], 0, 0], [6, 'S-mon0N', 'Monitoring', 'Platform', 2, ['u2004', 'u2204'], 0, 0],
                [3, 'S-relay0N', 'SMTP', 'Platform', 2, ['rhel94'], 0.5, 0], [2, 'S-av0N', 'Anti-virus', 'Platform', 2, ['w2019'], 0, 0],
                [3, 'S-vc0N', 'VM Orchestration', 'Platform', 2, ['vc7'], 0, 1], [20, 'S-esx0N', 'Hypervisor', 'Platform', 1, ['esx7', 'esx8', 'esx8'], 0, 1],
                [16, 'S-k8s0N', 'Containers', 'Platform', 2, ['u2204', 'u2404'], 0, 0], [4, 'S-app0N', 'Legacy application', 'Platform', 3, ['w2012', 'c7'], 0, 0],
                [8, 'S-test0N', 'Test', 'Platform', 3, ['u2404', 'w2022', 'rhel94'], 0, 0],
                [6, 'S-fw0N', 'Firewall', 'Network', 1, ['forti'], 1, 1], [10, 'S-sw0N', 'Switching', 'Network', 2, ['iosxe'], 0, 1], [4, 'S-lb0N', 'Load balancing', 'Network', 1, ['u2204'], 1, 1],
                [60, 'CORP-L-25-NNNN', 'Laptop', 'Corporate IT', 3, ['w11a', 'w11b', 'w11b', 'w10'], 0, 0], [4, 'S-file0N', 'File server', 'Corporate IT', 2, ['w2019'], 0, 0],
                [2, 'S-print0N', 'Print', 'Corporate IT', 3, ['w2016'], 0, 0],
                [3, 'S-siem0N', 'SIEM', 'Security', 2, ['rhel94'], 0, 0], [2, 'S-scan0N', 'Vulnerability scanning', 'Security', 2, ['u2204'], 0, 0], [2, 'S-vault0N', 'Secrets', 'Security', 1, ['rhel94'], 0, 0]
            ];
            static estate() {
                if (this._estate) return this._estate;
                const R = this.rng(7474), pick = (a) => a[Math.floor(R() * a.length)], sites = ['lon1', 'man1', 'edi1'];
                const machines = []; let id = 41000000, ipn = 10;
                this.ROLES.forEach(([n, pat, service, team, tier, oses, inet, appliance]) => {
                    for (let i = 1; i <= n; i++) {
                        const site = sites[(i - 1) % 3];
                        let short = pat.replace('S', site).replace('0N', String(i).padStart(2, '0')).replace('NNNN', String(1000 + Math.floor(R() * 8999)));
                        const corp = team === 'Corporate IT' && short.startsWith('CORP');
                        const fqdn = short + (corp ? '.corp.acme.example' : '.acme-cloud.example');
                        const osk = pick(oses), O = this.OS[osk];
                        machines.push({ id: String(id++), short, fqdn, service, team, tier: R() < 0.1 ? 0 : tier, osk, os: O.os, fam: O.fam, life: O.life,
                            exposure: R() < inet ? 'Internet Facing' : (R() < 0.06 ? 'Unknown' : 'Internal'), appliance: !!appliance,
                            ip: `10.${20 + sites.indexOf(site)}.${Math.floor(ipn / 250)}.${(ipn++ % 250) + 2}`, hygiene: 0.35 + R() * 0.6,
                            scanAgo: R() < 0.04 ? 20 + Math.floor(R() * 25) : Math.floor(R() * 3), inRegister: true });
                    }
                });
                // Qualys and Automox disagree on a few machines (the Review Queue's OS check): an upgrade Qualys has not seen yet,
                // a release behind, and machines Qualys could not identify
                machines.forEach((m, i) => {
                    m.axk = m.osk;
                    if (m.osk === 'w2016' && i % 2 === 0) m.axk = 'w2019';                       // different system
                    else if (m.osk === 'rhel86' && i % 3 === 0) m.axk = 'rhel810';                // different release
                    else if (m.osk === 'u2204' && m.service === 'Containers' && i % 4 === 0) { m.os = 'Linux 2.6'; m.life = ''; }   // Qualys could not tell
                    if (m.inRegister && !m.appliance && i % 53 === 17) { m.gone = true; m.scanAgo = 65 + (i % 50); }      // v4.30: switched off months ago, still in Qualys (Not seen)
                });
                // a handful Qualys finds that nobody has registered yet (they land in the Review Queue as Unrecognised)
                ['lon1-web25', 'man1-k8s17', 'edi1-test09', 'CORP-L-25-7731', 'lon1-tmp-build01', 'man1-db15', '10.21.9.44', 'edi1-relay04'].forEach((s, i) => {
                    const osk = pick(['u2204', 'w2022', 'rhel94', 'w11b']), O = this.OS[osk];
                    machines.push({ id: String(id++), short: s, fqdn: /^\d/.test(s) ? s : s + (s.startsWith('CORP') ? '.corp.acme.example' : '.acme-cloud.example'), service: '', team: '', tier: 0, osk, os: O.os, fam: O.fam, life: O.life,
                        exposure: 'Unknown', appliance: false, ip: `10.2${i % 3}.9.${40 + i}`, hygiene: 0.3 + R() * 0.4, scanAgo: Math.floor(R() * 3), inRegister: false });
                });
                this._estate = { machines, catalog: this.catalog(R), dets: null };
                this._estate.dets = this.findings(this._estate, R);
                return this._estate;
            }

            // The Qualys-style checks (QIDs 9xxxxx are made up; titles are our own; CVE numbers are real public ones).
            static catalog(R) {
                const C = [], today = new Date(), mon = (k) => { const d = new Date(today); d.setUTCMonth(d.getUTCMonth() - k, 12); return d; };
                const K = ['CISA Known Exploited Vulnerabilities', 'Active Attacks'], P = ['Public Exploit'], RCE = ['Remote Code Execution'];
                let q = 910000;
                const add = (o) => C.push({ qid: String(q++), cat: 'General', solution: 'Apply the vendor update. Restart if the update asks for it, then rescan to confirm.', ...o });
                const WINCVE = ['CVE-2024-49112', 'CVE-2024-38063', 'CVE-2024-38077', 'CVE-2024-21412', 'CVE-2024-30080', 'CVE-2024-30078', 'CVE-2024-43491'];   // real Windows CVEs (only index 3 is on the KEV list)
                for (let k = 6; k >= 0; k--) {
                    const d = mon(k), M = d.toLocaleDateString('en-GB', { month: 'long', year: 'numeric' });
                    add({ title: `Microsoft Windows Security Update for ${M}`, sev: k < 2 ? 4 : 5, fam: ['win', 'wincl'], patch: true, pub: d, rti: k === 3 ? [...K, ...RCE] : (k % 2 ? P : []), cves: [WINCVE[6 - k]], qds: k === 3 ? 95 : 72 - k, cat: 'Windows' });
                    add({ title: `Red Hat Update for kernel (RHSA-${d.getUTCFullYear()}:${1000 + k * 37})`, sev: 4, fam: ['rhel'], patch: true, pub: d, rti: k === 4 ? [...K, 'Privilege Escalation'] : [], cves: k === 4 ? ['CVE-2024-1086'] : [], qds: k === 4 ? 92 : 55, cat: 'RedHat' });
                    add({ title: `Ubuntu Security Update for linux-image (USN-${7100 + k * 13}-1)`, sev: 4, fam: ['ubu'], patch: true, pub: d, rti: k === 4 ? [...K] : [], cves: k === 4 ? ['CVE-2024-1086'] : [], qds: k === 4 ? 92 : 52, cat: 'Ubuntu' });
                }
                [[mon(5), 'OpenSSH Signal Handler Race Condition (regreSSHion)', ['ubu', 'rhel'], 4, ['CVE-2024-6387'], [...RCE, ...P], 78],
                 [mon(6), 'OpenSSH Terrapin Prefix Truncation Weakness', ['ubu', 'rhel', 'esx'], 3, ['CVE-2023-48795'], [], 38],
                 [mon(6), 'glibc ld.so Buffer Overflow (Looney Tunables)', ['rhel', 'ubu'], 4, ['CVE-2023-4911'], [...K, 'Privilege Escalation'], 93],
                 [mon(6), 'polkit pkexec Local Privilege Escalation (PwnKit)', ['rhel'], 4, ['CVE-2021-4034'], [...K, 'Privilege Escalation'], 94],
                 [mon(3), 'curl SOCKS5 Heap Buffer Overflow', ['ubu', 'rhel'], 4, ['CVE-2023-38545'], P, 48],
                 [mon(4), 'OpenSSL X.400 Address Type Confusion', ['ubu', 'rhel'], 4, ['CVE-2023-0286'], [], 44],
                 [mon(2), 'Apache HTTP Server Request Smuggling', ['ubu', 'rhel'], 4, ['CVE-2023-25690'], P, 61],
                 [mon(1), 'HTTP/2 Rapid Reset Denial of Service', ['ubu', 'rhel', 'win'], 4, ['CVE-2023-44487'], [...K, 'Denial Of Service'], 90],
                 [mon(6), 'Microsoft WinVerifyTrust Signature Validation Weakness', ['win', 'wincl'], 3, ['CVE-2013-3900'], K, 95],
                 [mon(1), 'Google Chrome Prior to the Current Stable Release', ['wincl'], 4, ['CVE-2023-4863'], K, 96],
                 [mon(2), 'Mozilla Firefox Prior to the Current Release', ['wincl'], 4, [], [], 45],
                 [mon(3), 'Microsoft .NET 8 Security Update', ['win', 'wincl'], 4, [], [], 42],
                 [mon(4), 'VMware ESXi Active Directory Authentication Bypass', ['esx'], 4, ['CVE-2024-37085'], [...K, 'Ransomware'], 97],
                 [mon(5), 'VMware vCenter Server Out-of-Bounds Write', ['vc'], 5, ['CVE-2023-34048'], [...K, ...RCE], 98],
                 [mon(4), 'Fortinet FortiOS SSL VPN Out-of-Bounds Write', ['forti'], 5, ['CVE-2024-21762'], [...K, ...RCE, 'Unauthenticated Exploitation'], 99],
                 [mon(6), 'Cisco IOS XE Web UI Privilege Escalation', ['iosxe'], 5, ['CVE-2023-20198'], [...K, 'Privilege Escalation'], 99]
                ].forEach(([pub, title, fam, sev, cves, rti, qds]) => add({ title, sev, fam, patch: true, pub, rti, cves, qds }));
                add({ title: 'Apache Log4j Remote Code Execution (Log4Shell)', sev: 5, fam: ['app'], patch: true, pub: mon(6), rti: [...K, ...RCE, 'Ransomware', 'Wormable'], cves: ['CVE-2021-44228'], qds: 100 });
                add({ title: 'Microsoft SMBv1 Server Remote Code Execution', sev: 5, fam: ['legacy'], patch: true, pub: mon(6), rti: [...K, ...RCE, 'Wormable', 'Ransomware'], cves: ['CVE-2017-0144'], qds: 100 });
                add({ title: 'EOL/Obsolete Operating System: Microsoft Windows Server 2012 R2 Detected', sev: 5, fam: ['w2012'], patch: false, pub: mon(6), rti: [], cves: [], qds: 70, cat: 'EOL' });
                add({ title: 'EOL/Obsolete Operating System: CentOS Linux 7 Detected', sev: 5, fam: ['c7'], patch: false, pub: mon(6), rti: [], cves: [], qds: 70, cat: 'EOL' });
                add({ title: 'EOL/Obsolete Software: Microsoft .NET Version 6 Detected', sev: 4, fam: ['win'], patch: false, pub: mon(6), rti: [], cves: [], qds: 50, cat: 'EOL' });
                add({ title: 'TLS Version 1.0 Protocol Enabled', sev: 3, fam: ['win', 'ubu', 'rhel', 'forti', 'iosxe'], patch: false, pub: mon(6), rti: [], cves: [], qds: 28, solution: 'Turn off TLS 1.0 and 1.1 in the service configuration.' });
                add({ title: 'SMB Signing Not Required', sev: 2, fam: ['win', 'wincl'], patch: false, pub: mon(6), rti: [], cves: [], qds: 18, solution: 'Require SMB signing by group policy.' });
                add({ title: 'SSL Certificate Expired', sev: 2, fam: ['ubu', 'rhel', 'win'], patch: false, pub: mon(6), rti: [], cves: [], qds: 15, solution: 'Replace the certificate.' });
                return C;
            }
            // Findings per machine: what it runs decides what it can have; its "hygiene" decides how much is still open.
            static findings(E, R) {
                const day = 864e5, now = Date.now(), dets = [];
                E.machines.forEach(m => {
                    const fams = new Set([m.fam, m.osk]);
                    if (m.service === 'Legacy application') fams.add('legacy');
                    if (['Web Hosting', 'Database'].includes(m.service) && R() < 0.15) fams.add('app');
                    E.catalog.forEach(c => {
                        if (!c.fam.some(f => fams.has(f))) return;
                        const age = (now - c.pub) / day;
                        let p = c.cat === 'EOL' ? 1 : (1 - m.hygiene) * Math.min(1, 0.25 + age / 240);
                        if (c.rti.includes('Active Attacks')) p *= 0.6;
                        if (R() > p) return;
                        const first = new Date(Math.min(now - day, c.pub.getTime() + (1 + R() * 12) * day));
                        dets.push({ host: m.id, qid: c.qid, port: c.title.includes('TLS') ? '443' : (c.title.includes('SMB') ? '445' : '0'), proto: c.title.includes('TLS') || c.title.includes('SMB') ? 'tcp' : '',
                            first: first.toISOString(), fixDay: !c.patch ? 999 : ((m.team === 'Platform' || m.team === 'Corporate IT') && !m.appliance && R() < 0.8
                                ? 1 + Math.floor(R() * 8)                                     // Automox installs it at the next weekly run (most of the time)
                                : Math.ceil(-Math.log(1 - R()) / (0.012 + m.hygiene * 0.05))), appearDay: 0 });
                    });
                });
                // a few that appear later (new this month), so "Simulate next day" also shows new findings
                const nov = E.catalog.filter(c => c.title.includes('Windows Security Update') || c.title.includes('kernel')).slice(-3);
                for (let i = 0; i < 70; i++) {
                    const m = E.machines[Math.floor(R() * E.machines.length)], c = nov[Math.floor(R() * nov.length)];
                    if (!c.fam.includes(m.fam)) continue;
                    dets.push({ host: m.id, qid: c.qid, port: '0', proto: '', first: '', fixDay: 999, appearDay: 1 + Math.floor(R() * 20) });
                }
                return dets;
            }

            // The Qualys API package for a simulated day (the shape the real server sends).
            // v4.18 Refresh this CVE in the demo: the day's findings for the CVE's QIDs, as if a scan had just run: about one in six
            // open machines now fixed, and the check newly found on two scanned machines that did not have it.
            static qxCve(S, body) {
                const pkg = this.qxPackage(S.day || 0, S.qxLast), want = new Set((body.cves || []).map(String)), idOf = (c) => String(typeof c === 'string' ? c : c?.id || '');
                const kbQ = pkg.qids.filter(q => (q.cves || []).some(c => want.has(idOf(c)))).map(q => String(q.qid));
                const Q = new Set([...(body.qids || []).map(String), ...kbQ]);
                S.cveRuns = (S.cveRuns || 0) + 1; this.saveState(S);
                const at = new Date().toISOString(), hosts = [];
                let n = 0;
                pkg.hosts.forEach(h => {
                    if (h.gone) return;                                      // switched off: no new scans
                    const rows = h.d.filter(r => Q.has(String(r[0]))).map(r => (r[3] !== 'FIXED' && (++n + S.cveRuns) % 6 === 0) ? [...r.slice(0, 3), 'FIXED', ...r.slice(4, 8), at, r[9], at] : r);
                    if (rows.length) hosts.push({ ...h, n: h.n, scan: at, d: rows });
                });
                const template = hosts.find(h => h.d.length)?.d[0];
                if (template) pkg.hosts.filter(h => !h.gone && !hosts.some(x => x.a === h.a) && /Cloud Agent/.test(h.tags || '')).slice(S.cveRuns * 2 % 7, S.cveRuns * 2 % 7 + 2)
                    .forEach(h => hosts.push({ ...h, scan: at, d: [[template[0], 'Confirmed', template[2], 'NEW', template[4], template[5], template[6], at, at, 1, '']] }));
                return { at, cves: [...want], kb: 'ok', kbQids: kbQ, qids: pkg.qids.filter(q => Q.has(String(q.qid))), hosts, seconds: 1.2 };
            }
            static qxPackage(day, meta) {
                const E = this.estate(), now = Date.now(), dayMs = 864e5, at = (meta && meta.at) || new Date().toISOString();
                const byHost = new Map(E.machines.map(m => [m.id, []]));
                E.dets.forEach(d => {
                    if (d.appearDay > day) return;
                    const first = d.first || new Date(now - (day - d.appearDay) * dayMs - 3600e3).toISOString();
                    const fixed = d.fixDay <= day;
                    const c = this._cat || (this._cat = new Map(E.catalog.map(x => [x.qid, x])));
                    const q = c.get(d.qid);
                    byHost.get(d.host).push([d.qid, 'Confirmed', q.sev, fixed ? 'FIXED' : 'ACTIVE', d.proto, d.port, q.qds, first, at, 3, fixed ? at : '']);
                });
                const hosts = E.machines.map(m => {
                    const rows = byHost.get(m.id), open = rows.filter(r => r[3] !== 'FIXED');
                    const mx = Math.max(0, ...open.map(r => r[6]));
                    const cr = m.tier === 1 ? 5 : (m.tier === 2 ? 3 : (m.tier === 3 ? 2 : 3));
                    return { a: m.id, n: m.fqdn, os: m.os, tags: m.team ? 'Cloud Agent,' + m.team : 'Cloud Agent', ip: m.ip, tr: Math.min(1000, Math.round(mx * (cr + 2) * 1.3 + open.length * 2)), cr,
                        scan: new Date(this.now() - m.scanAgo * dayMs).toISOString(), d: rows, gone: !!m.gone };
                });
                const qids = E.catalog.map(c => ({ qid: c.qid, title: c.title, sev: c.sev, solution: c.solution, threat: 'Sample data: a made-up check for the CyberView demo.', category: c.cat,
                    rti: c.rti, patchable: c.patch, published: c.pub.toISOString(), patchReleased: '', cvss: 0, cveCount: c.cves.length, cves: c.cves }));
                return { meta: meta || { syncId: 'demo-preview', at, scope: '' }, qids, hosts };
            }
            // Automox for a simulated day: agents on the main team's machines (not appliances) and the laptops.
            static axData(day, meta) {
                const E = this.estate(), R = this.rng(99), now = this.now(), dayMs = 864e5, pkg = this.qxPackage(day, null);
                const cat = this._cat, byId = new Map(pkg.hosts.map(h => [h.a, h]));
                const devices = [], pending = [], installed = [];
                const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
                const nextOf = (wd, hh) => { const d = new Date(now); d.setHours(hh, 0, 0, 0); let add = (wd - ((d.getDay() + 6) % 7) + 7) % 7; if (add === 0 && d.getTime() <= now) add = 7; d.setDate(d.getDate() + add); return d.toISOString(); };
                const policies = DAYS.map((nm, wd) => ({ id: 'pw' + wd, name: `Weekly ${nm} 21:00`, type: 'patch', active: true, auto: true, reboot: true, rule: 'all', sev: null, next: nextOf(wd, 21), days: 2 ** (wd + 1), weeks: 62, time: '21:00', devices: null }));
                policies.push({ id: 'pm', name: 'Monthly 3rd Thursday 09:00 (appliance group)', type: 'patch', active: true, auto: true, reboot: true, rule: 'all', sev: null, next: new Date(now + 26 * dayMs).toISOString(), days: 16, weeks: 8, time: '09:00', devices: null });
                policies.push({ id: 'px', name: 'Apply Critical Patches (old)', type: 'patch', active: false, auto: false, reboot: false, rule: 'filter', sev: ['high', 'critical'], next: '', days: 254, weeks: 62, time: '17:00', devices: null });
                E.machines.forEach((m, i) => {
                    if (m.appliance || !(m.team === 'Platform' || m.team === 'Corporate IT' || !m.inRegister)) { R(); R(); return; }
                    if (R() < 0.07) { R(); return; }                                  // no agent on this one
                    const stale = R() < 0.05, fail = R() < 0.12, reboot = R() < 0.08, did = String(5000 + i);
                    devices.push({ id: did, name: m.fqdn, display: m.short, os: (this.AXOS[m.axk || m.osk] || ['', m.os, ''])[1], osFamily: (this.AXOS[m.axk || m.osk] || [m.fam.startsWith('win') ? 'Windows' : 'Linux'])[0], osVersion: (this.AXOS[m.axk || m.osk] || ['', '', ''])[2], serial: '', ips: [m.ip],
                        agent: '2.4.33', lastSeen: new Date(now - (m.gone ? m.scanAgo + 2 : stale ? 12 : R()) * dayMs).toISOString(), lastDisconnect: '', connected: !stale && !m.gone, needsReboot: reboot, pending: 0, upToDate: false,
                        needsAttention: fail, lastLoggedIn: '', nextPatch: '', compliant: !fail,
                        policies: [{ id: i % 23 === 0 ? 'px' : (i % 11 === 0 ? 'pm' : 'pw' + (i % 7)), name: '', type: 'patch', compliant: !fail, lastRun: new Date(now - 2 * dayMs).toISOString(), pendingCount: null, willReboot: reboot },
                            { id: 'p2', name: 'Required agents', type: 'required_software', compliant: true, lastRun: new Date(now - 6 * dayMs).toISOString(), pendingCount: null, willReboot: false }]
                            .filter(p => !(i % 19 === 7 && p.type === 'patch')),          // a few machines in no patch policy at all (⊘ on Patch Coverage)
                        deviceStatus: stale || m.gone ? 'disconnected' : 'ready', agentStatus: stale || m.gone ? 'disconnected' : 'connected', group: '1', tags: [], created: '' });
                    (byId.get(m.id).d || []).forEach(r => {
                        const q = cat.get(r[0]); if (!q.patch) return;
                        const pk = (q.title.match(/Update for ([\w.+-]+)/i) || [])[1];
                        if (!q.cves.length && !(pk && (m.fam === 'rhel' || m.fam === 'ubu'))) return;
                        const p = { d: did, n: q.cves.length ? q.title.replace(/^(.*?)( \(|$).*/, '$1') + ' update' : `${pk.toLowerCase()}-${m.fam === 'rhel' ? '5.14.0-503.' + (10 + Number(r[0]) % 30) + '.1.el9_5' : '6.8.0-' + (40 + Number(r[0]) % 20) + '-generic'}`, v: '', sev: q.sev >= 5 ? 'critical' : (q.sev === 4 ? 'high' : 'medium'), cves: q.cves,
                            kev: q.rti.includes('CISA Known Exploited Vulnerabilities') ? q.cves : [], cveScore: null, epss: null, installed: r[3] === 'FIXED', ignored: false, deferred: '', reboot: false, managed: true };
                        (p.installed ? installed : pending).push(p);
                    });
                });
                return { meta: meta || null, policies, devices, pending, installed, done: [] };
            }

            // ---------- first load: settings, the register, the first sync, tasks, exceptions and 30 days of history
            static async firstLoad(app) {
                if ((StorageService.load(StorageService.KEYS.ASSET_REGISTER) || []).length) return;
                StorageService.toast('Building the ACME Cloud Ltd demo…');
                const E = this.estate(), now = Date.now(), day = 864e5;
                OrgSettings.save({ orgName: this.ORG, teams: ['Platform', 'Network', 'Corporate IT', 'Security'], mainTeam: 'Platform',
                    domainSuffixes: ['.acme-cloud.example', '.corp.acme.example'],
                    ownerRules: [{ type: 'starts', value: 'corp-', team: 'Corporate IT' }, { type: 'pattern', value: '-(fw|sw|lb)\\d', team: 'Network' }, { type: 'pattern', value: '-(siem|scan|vault)\\d', team: 'Security' }, { type: 'pattern', value: '^(lon|man|edi)1-', team: 'Platform' }],
                    serviceRules: [['dc', 'Active Directory'], ['dns', 'DNS'], ['dhcp', 'DHCP'], ['web', 'Web Hosting'], ['db', 'Database'], ['bkp', 'Backup'], ['asg', 'Backup'], ['jump', 'Jumpbox'], ['syslog', 'Syslog'],
                        ['mon', 'Monitoring'], ['relay', 'SMTP'], ['av', 'Anti-virus'], ['vc', 'VM Orchestration'], ['esx', 'Hypervisor'], ['k8s', 'Containers'], ['test', 'Test'], ['tmp', 'Test']]
                        .map(([v, sv]) => ({ field: 'name', type: 'pattern', value: '-' + v + '\\d', service: sv })),
                    serviceOwners: [{ service: 'Monitoring', team: 'Platform' }, { service: 'Backup', team: 'Platform' }],
                    aiTeam: 'the ACME Cloud platform operations team', queryIntro: 'Filter the export to your own assets and the findings that matter, then import each file.',
                    queryTips: [{ label: 'Known exploited and patchable', query: '(finding.vulnerability.threatIntel.isCisaKnownExploitedVuln:TRUE) and (finding.isQualysPatchable:TRUE)' }],
                    savedAt: new Date().toISOString(), savedBy: 'demo', savedFrom: 'demo data' });
                StatusEngine.saveSettings({ goLive: new Date(now - 45 * day).toISOString().slice(0, 10) });
                const reg = E.machines.filter(m => m.inRegister).map(m => {
                    const r = { assetId: m.id, hostId: null, hardwareUuid: null, normalizedName: AssetIdentityService.normalize(m.fqdn), originalName: m.fqdn, ipv4Address: m.ip, ipv6Address: '',
                        os: m.os, osCategory: '', osVersion: '', tags: 'Cloud Agent', metadata: {}, owner: m.team, ownershipSource: 'Demo data', service: m.service, status: 'Approved',
                        environment: m.service === 'Test' ? 'Test' : 'Production', exposure: m.exposure, criticality: 'Medium', lastSeen: new Date(now - day).toISOString(),
                        osLifecycle: m.life, hardwareName: m.appliance ? 'Appliance' : 'Virtual Machine', hwLifecycle: m.service === 'Switching' && m.short.endsWith('1') ? 'EOS' : 'GA', lifecycleSeen: new Date().toISOString(), qualysCriticality: 0 };
                    if (m.tier) StatusEngine.setTier(r, m.tier + (/[02468]$/.test(m.short || '') && m.tier < 3 ? 'B' : 'A'));     // v4.23: even-numbered pairs on HA side B
                    if (m.appliance) r.patchNA = true;
                    return r;
                });
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                // the first sync, applied the normal way
                const S = { day: 0 }; this.saveState(S);
                this.finishJob('ax', 'schedule'); this.finishJob('qx', 'schedule');
                await app.qxApply(false);
                // tasks: two on P1 fixes, one overdue, one fixed awaiting scan, one end-of-life upgrade
                const vd = await app.getVulnData(), byQid = new Map(); vd.dets.forEach(d => { if (!byQid.has(d.qid)) byQid.set(d.qid, []); byQid.get(d.qid).push(d); });
                const top = [...byQid].filter(([q]) => (vd.qmap.get(q) || {}).rti?.length).sort((a, b) => b[1].length - a[1].length).slice(0, 4);
                // v4.29: a task belongs to one team, like ＋ Track's "one task per team": the biggest team among the machines
                const regBy = new Map(reg.map(r => [r.normalizedName, r]));
                const ofTeam = (names) => { const c = new Map(); names.forEach(n => { const o = regBy.get(n)?.owner || 'Unknown'; c.set(o, (c.get(o) || 0) + 1); });
                    const team = [...c].filter(([o]) => o !== 'Unknown').sort((a, b) => b[1] - a[1])[0]?.[0] || 'Unknown'; return { team, names: names.filter(n => (regBy.get(n)?.owner || 'Unknown') === team) }; };
                const mk = (q, list, extra) => {
                    const t = vd.qmap.get(q) || {}, own = ofTeam([...new Set(list.map(d => d.asset))]), names = own.names.slice(0, 25);
                    const source = { kind: 'qid', key: q, label: 'QID ' + q, qids: [q] };
                    return { type: 'vuln', title: 'Fix: ' + t.title, source, priority: 'P1', priorityRank: 1, assignee: '', ticket: 'CHG-' + (4100 + Number(q) % 900), team: own.team,
                        assets: names.map(n => ({ name: n, state: 'open', chk: RemediationVerifier.reasons({ source }, {}), team: own.team })), comment: 'Sample task created for the demo.', ...extra };
                };
                const tasks = [];
                if (top[0]) tasks.push(mk(...top[0], { status: 'In progress', due: RemediationService.addDays(9) }));
                if (top[1]) tasks.push(mk(...top[1], { status: 'Planned', due: RemediationService.addDays(-4) }));
                if (top[2]) tasks.push(mk(...top[2], { status: 'Open', due: RemediationService.addDays(21) }));
                const w12own = ofTeam(reg.filter(r => /2012 R2/.test(r.os)).map(r => r.normalizedName)), w12 = reg.filter(r => w12own.names.includes(r.normalizedName));
                if (w12.length) tasks.push({ type: 'eol', title: 'Upgrade Windows Server 2012 R2 (no security fixes)', source: { kind: 'os', key: 'Windows Server 2012 R2', label: 'Windows Server 2012 R2', match: 'Windows Server 2012 R2' },
                    priority: 'Unsupported', priorityRank: 0, assignee: '', ticket: 'CHG-4021', team: w12own.team, status: 'Planned', due: RemediationService.addDays(30),
                    assets: w12.map(r => ({ name: r.normalizedName, state: 'open', chk: RemediationVerifier.reasons({ source: { kind: 'os' } }, r), team: w12own.team })), comment: 'Sample end-of-life upgrade.' });
                try { await RemediationService.create(tasks); } catch (e) { console.error('[Demo] tasks', e); }
                // exceptions: one in date (per finding), one expired (counts again, shows as a problem)
                const tls = E.catalog.find(c => c.title.startsWith('TLS')), log4 = E.catalog.find(c => c.title.startsWith('SMB Signing'));
                const tlsHost = vd.dets.find(d => d.qid === tls.qid), logHost = vd.dets.find(d => d.qid === (log4 && log4.qid) && d.asset !== (tlsHost && tlsHost.asset));
                const ra = [];
                const one = (d, q, exp, rev, reason) => ({ id: 'RA-demo-' + ra.length, asset: d.asset, owner: 'Platform', service: '', reason, control: 'Firewall rule limits access to the management network',
                    approver: 'Head of Platform', status: 'Risk Accepted', accDate: new Date(now - 60 * day).toISOString().slice(0, 10), revDate: rev, expDate: exp, scope: 'finding', qids: [q], proposer: 'demo' });
                if (tlsHost) ra.push(one(tlsHost, tls.qid, new Date(now + 120 * day).toISOString().slice(0, 10), new Date(now + 60 * day).toISOString().slice(0, 10), 'Legacy client needs TLS 1.0 until it is replaced in Q1.'));
                if (logHost) ra.push(one(logHost, log4.qid, new Date(now - 5 * day).toISOString().slice(0, 10), new Date(now - 20 * day).toISOString().slice(0, 10), 'Old file server needs unsigned SMB until it is retired; temporary acceptance.'));
                // whole machines accepted (v4.13): the 2012 R2 servers waiting for their upgrade (one expires within 30 days) and one ESXi host
                const regA = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                const whole = (r, exp, reason) => { r.riskStatus = 'Risk Accepted'; ra.push({ id: 'RA-demo-' + ra.length, asset: r.normalizedName, owner: r.owner, service: r.service || '', reason, control: 'Isolated VLAN, no Internet access, extra monitoring',
                    approver: 'Head of Platform', status: 'Risk Accepted', accDate: new Date(now - 30 * day).toISOString().slice(0, 10), revDate: new Date(now + 20 * day).toISOString().slice(0, 10), expDate: exp, scope: 'asset', qids: [], proposer: 'demo' }); };
                regA.filter(r => /2012 R2/.test(r.os)).slice(0, 2).forEach((r, i) => whole(r, new Date(now + (i ? 90 : 21) * day).toISOString().slice(0, 10), 'Line-of-business app only runs on 2012 R2; upgrade booked (CHG-4021).'));
                const esx = regA.find(r => /ESXi 7/.test(r.os || ''));
                if (esx) whole(esx, new Date(now + 150 * day).toISOString().slice(0, 10), 'Vendor-certified appliance host; replacement hardware on order.');
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, regA);
                StorageService.save(StorageService.KEYS.RISK_ACCEPTANCES, ra);
                // v4.26 sample comments: on two machines and on one finding (one of them edited, so the history shows)
                try {
                    const at = (d, h) => new Date(now - d * day + h * 3600e3).toISOString(), notes = [], N = (asset, qid, text, by, when, extra = {}) => notes.push({ id: 'N-' + String(notes.length + 1).padStart(6, '0'), asset, qid, text, at: when, by, rev: 1, ...extra });
                    const w = regA.find(r => /2012 R2/.test(r.os)), d1 = top[0] && top[0][1][0];
                    if (w) { N(w.normalizedName, '', 'Owner (Finance systems) only allows reboots on Sunday mornings. Book changes through CHG-4021.', 'j.patel', at(12, 9));
                        N(w.normalizedName, '', 'Upgrade to Server 2022 is booked for the end of next month.', 'm.okafor', at(3, 14), { rev: 2, editedAt: at(2, 10), editedBy: 'm.okafor', hist: [{ text: 'Upgrade to Server 2022 is booked for next month.', at: at(3, 14), by: 'm.okafor' }] }); }
                    if (esx) N(esx.normalizedName, '', 'Replacement hardware due on 12 Jan; do not patch this host before then (vendor support).', 'j.patel', at(6, 11));
                    if (d1) N(d1.asset, d1.qid, 'Vendor confirmed the fix needs a service restart: do it in the Tuesday window.', 'm.okafor', at(1, 16));
                    StorageService.save(StorageService.KEYS.ASSET_NOTES, notes);
                } catch (e) { console.error('[Demo] comments', e); }
                app.invalidateVulnData();
                // 30 days of history leading up to today (made from today's figures, improving towards now)
                try {
                    const hist = app.statusHistory(), last = hist[hist.length - 1];
                    if (last) {
                        const past = [];
                        for (let k = 30; k >= 1; k--) {
                            const f = k / 30;
                            past.push({ ...last, at: new Date(now - k * day + 7 * 3600e3).toISOString(), source: 'sync', syncId: 'demo-hist-' + k,
                                teams: last.teams.map(t => ({ ...t, compliance: t.compliance == null ? t.compliance : Math.max(0, Math.round(t.compliance - 18 * f + (k % 3))), over12: Math.round((t.over12 || 0) * (1 + 0.8 * f)),
                                    bl1: Math.round((t.bl1 || 0) * (1 + 0.9 * f)), bl2: Math.round((t.bl2 || 0) * (1 + 0.6 * f)), bl12: Math.round((t.bl12 || 0) * (1 + 0.7 * f)) })) });
                        }
                        StorageService.save(StorageService.KEYS.STATUS_HISTORY, [...past, ...hist]);
                    }
                } catch (e) { console.error('[Demo] history', e); }
                StorageService.toast('Demo ready: ' + this.ORG);
            }
        }

        // =====================================================================================================
        // Patch Plan forecast check (v4.8): did Automox patch what the plan said it would?
        // After each applied Qualys sync, every finding in "Automox will patch" becomes a PROMISE (machine + QID +
        // the patch run Automox gave), recorded once and never moved. GRACE days after that run (time for Qualys to
        // rescan) the promise is settled: KEPT when Qualys no longer finds it, MISSED when it is still open (and the
        // machine has been scanned since the run). Findings excepted meanwhile, or machines gone from the register,
        // are dropped, not counted. Kept in gov_plan_forecast (in backups): open promises, weekly totals per team,
        // and the last 300 misses.
        // =====================================================================================================
        // =================== Red Hat Security Data (v4.22) ===================
        // What Red Hat says about a CVE per RHEL release: fixed (advisory + package), not affected, will not fix, fix deferred,
        // out of support. From the server (cached a day there); the demo (no server) asks Red Hat directly. Only CVE numbers leave.
        class RedHat {
            static cache = new Map();
            static norm(cve, j) {
                const txt = (v, n) => String((v && v.value) || v || '').replace(/\s+/g, ' ').trim().slice(0, n);
                return { cve, at: new Date().toISOString(), severity: j.threat_severity || '', cvss: (j.cvss3 || {}).cvss3_base_score || '', public: String(j.public_date || '').slice(0, 10), statement: txt(j.statement, 900), mitigation: txt(j.mitigation, 900),
                    fixed: (j.affected_release || []).map(r => ({ p: r.product_name || '', a: r.advisory || '', pkg: r.package || '', d: String(r.release_date || '').slice(0, 10) })),
                    states: (j.package_state || []).map(r => ({ p: r.product_name || '', s: r.fix_state || '', pkg: r.package_name || '' })) };
            }
            static async get(ids) {
                ids = [...new Set((ids || []).map(String))].filter(c => /^CVE-\d{4}-\d{4,7}$/.test(c)).slice(0, 20);
                const need = ids.filter(c => !this.cache.has(c));
                if (need.length) {
                    if (StorageService.mode === 'server') {
                        try { const r = await fetch('api/redhat?ids=' + encodeURIComponent(need.join(',')), { cache: 'no-store' }); if (r.ok) { const j = await r.json(); need.forEach(c => { if (j[c]) this.cache.set(c, j[c]); }); } } catch (e) { /* not available now */ }
                    } else if (AIService.load().webResearch !== false) {
                        await Promise.all(need.map(async c => {
                            try { const r = await fetch(`https://access.redhat.com/hydra/rest/securitydata/cve/${encodeURIComponent(c)}.json`); this.cache.set(c, r.status === 404 ? { cve: c, none: true } : (r.ok ? this.norm(c, await r.json()) : { cve: c, error: 'HTTP ' + r.status })); }
                            catch (e) { this.cache.set(c, { cve: c, error: 'not reachable' }); }
                        }));
                    }
                }
                return Object.fromEntries(ids.map(c => [c, this.cache.get(c) || null]));
            }
            static major(os) { const m = String(os || '').match(/Red Hat Enterprise Linux\D{0,12}?(\d+)/i) || String(os || '').match(/\bRHEL\s*(\d+)/i); return m ? +m[1] : null; }
            static pkg(p) { return String(p || '').replace(/-\d+:/, '-'); }
            static STATE = { 'Not affected': 'not', 'Will not fix': 'wont', 'Fix deferred': 'deferred', 'Out of support scope': 'oos', 'Affected': 'affected', 'Under investigation': 'investigating', 'New': 'affected' };
            static WORD = { not: 'not affected', wont: 'will not fix', deferred: 'fix deferred', oos: 'out of support (no fix)', affected: 'affected, no fix yet', investigating: 'under investigation' };
            // One RHEL major release: { kind: fixed|eus|not|wont|deferred|oos|affected|investigating|none, adv, pkg, d, more }
            static forMajor(doc, major) {
                if (!doc || doc.none || doc.error || !major) return { kind: 'none' };
                const main = 'Red Hat Enterprise Linux ' + major;
                const all = (doc.fixed || []).filter(f => f.p === main && !/kernel-rt|-rt-/.test(f.pkg)), real = all.filter(f => !/^kpatch/.test(f.pkg));     // a live patch (kpatch) only when nothing else
                const fx = (real.length ? real : all).sort((a, b) => String(b.d).localeCompare(String(a.d)));
                if (fx.length) return { kind: 'fixed', adv: fx[0].a, pkg: this.pkg(fx[0].pkg), d: fx[0].d, more: new Set(fx.map(f => f.a)).size - 1 };
                const st = (doc.states || []).find(x => x.p === main);
                if (st && this.STATE[st.s]) return { kind: this.STATE[st.s], pkg: st.pkg };
                const eus = (doc.fixed || []).filter(f => f.p.startsWith(main + '.'));
                if (eus.length) return { kind: 'eus', adv: eus[0].a, pkg: this.pkg(eus[0].pkg), d: eus[0].d, more: eus.length - 1 };
                return { kind: 'none' };
            }
            static text(v, major) {
                const D = (d) => d ? App.dateText(d) : '';
                if (v.kind === 'fixed') return `RHEL ${major}: fixed in ${v.adv} (${v.pkg}${v.d ? ', ' + D(v.d) : ''})${v.more > 0 ? ` +${v.more} more advisor${v.more === 1 ? 'y' : 'ies'}` : ''}`;
                if (v.kind === 'eus') return `RHEL ${major}: fixed only for update streams (EUS/SAP), e.g. ${v.adv}`;
                return v.kind === 'none' ? '' : `RHEL ${major}: ${this.WORD[v.kind]}`;
            }
            // Every RHEL major Red Hat mentions, fixed first, the rest grouped: "RHEL 6, 7, 8, 10: not affected"
            static summary(doc) {
                if (!doc) return '';
                if (doc.error) return 'Red Hat: not available right now';
                if (doc.none) return 'Red Hat: no record of this CVE';
                const majors = [...new Set([...(doc.fixed || []), ...(doc.states || [])].map(x => (x.p.match(/^Red Hat Enterprise Linux (\d+)(?:$|\.)/) || [])[1]).filter(Boolean).map(Number))].sort((a, b) => a - b);
                const fixed = [], groups = new Map();
                majors.forEach(m => { const v = this.forMajor(doc, m); if (v.kind === 'fixed' || v.kind === 'eus') fixed.push(this.text(v, m)); else if (v.kind !== 'none') { const w = this.WORD[v.kind]; if (!groups.has(w)) groups.set(w, []); groups.get(w).push(m); } });
                const sev = doc.severity ? `${doc.severity}${doc.cvss ? ' (CVSS ' + doc.cvss + ')' : ''}` : '';
                return ['Red Hat' + (sev ? ': ' + sev : ''), ...fixed, ...[...groups].map(([w, ms]) => `RHEL ${ms.join(', ')}: ${w}`)].join(' · ');
            }
            static advLink(a) { return a ? `https://access.redhat.com/errata/${encodeURIComponent(a)}` : ''; }
        }

        // =================== Watched CVEs (v4.20) ===================
        // CVEs pinned on the CVE Lookup, shared by everyone (gov_cve_watch, in backups). Each keeps a history of how many machines
        // have it open, in total and per team: a point when it is pinned, after every applied Qualys sync and every Refresh.
        // Counts are official (risk-accepted machines and findings left out, like team status). A CVE at 0 for 7 days closes itself.
        class CveWatch {
            static KEEP = 120; static CLEAR_DAYS = 7;
            static load() { const o = StorageService.load(StorageService.KEYS.CVE_WATCH); return (o && !Array.isArray(o) && Array.isArray(o.pins)) ? o : { pins: [] }; }
            static save(o) { StorageService.save(StorageService.KEYS.CVE_WATCH, o); }
            static open() { return this.load().pins.filter(p => !p.closedAt); }
            static closed() { return this.load().pins.filter(p => p.closedAt).sort((a, b) => String(b.closedAt).localeCompare(String(a.closedAt))); }
            static get(cve) { return this.load().pins.find(p => p.cve === cve && !p.closedAt) || null; }
            static who(app) { return (app && app.me && app.me.user) || 'this browser'; }
            // v4.49: on the server only the server writes the pins (pin / close / reopen are requests; it adds the points
            // itself after every data change), so two pages can never overwrite each other's pins
            static server() { return StorageService.mode === 'server'; }
            static apply(j) { if (!j || !j.doc) return; StorageService._cache[StorageService.KEYS.CVE_WATCH] = j.doc; StorageService._rev[StorageService.KEYS.CVE_WATCH] = j.revision; StorageService.rev++; }
            static async ask(what, body) {
                const r = await fetch('api/cvewatch/' + what, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
                const j = await r.json().catch(() => ({}));
                if (!r.ok) throw new Error(j.detail || j.error || ('the server refused (' + r.status + ')'));
                this.apply(j); return j;
            }
            static async pull() { if (!this.server()) return; try { const r = await fetch('api/cvewatch', { cache: 'no-store' }); if (r.ok) this.apply(await r.json()); } catch (e) { } }
            static async pin(app, cve, note, target) {
                if (this.server()) { await this.ask('pin', { cve, note, target }); return; }
                const o = this.load(), p = o.pins.find(x => x.cve === cve && !x.closedAt);
                if (p) { p.note = note; p.target = target; this.save(o); return; }
                o.pins.push({ cve, note: note || '', target: target || '', by: this.who(app), at: new Date().toISOString(), hist: [] });
                this.save(o);
                await this.snapshot(app, 'pin', [cve]);
            }
            static async close(app, cve, why) {
                if (this.server()) { await this.ask('close', { cve, why }); return; }
                const o = this.load(), p = o.pins.find(x => x.cve === cve && !x.closedAt); if (!p) return;
                Object.assign(p, { closedAt: new Date().toISOString(), closedBy: this.who(app), closeWhy: why || 'closed' }); this.save(o);
            }
            static async reopen(app, cve) {
                if (this.server()) { await this.ask('reopen', { cve }); return; }
                const o = this.load(); if (o.pins.some(x => x.cve === cve && !x.closedAt)) return;
                const p = o.pins.filter(x => x.cve === cve).sort((a, b) => String(b.closedAt).localeCompare(String(a.closedAt)))[0]; if (!p) return;
                delete p.closedAt; delete p.closedBy; delete p.closeWhy; p.clearSince = null; this.save(o);
                await this.snapshot(app, 'pin', [cve]);
            }
            static count(pt, team) { return !pt ? null : team === 'ALL' ? pt.open : (pt.byTeam?.[team] || 0); }
            static async snapshot(app, src, only = null) {
                if (this.server()) return;          // v4.49: the server adds the points after every data change
                const o = this.load(), now = Date.now(); let changed = false;
                for (const p of o.pins) {
                    if (p.closedAt || (only && !only.includes(p.cve))) continue;
                    const C = await app.cveData([p.cve], 'ALL', true), byTeam = {};
                    C.list.forEach(x => { byTeam[x.team] = (byTeam[x.team] || 0) + 1; });
                    const pt = { t: new Date().toISOString(), open: C.list.length, byTeam, src }, last = (p.hist || [])[p.hist.length - 1];
                    const same = last && last.open === pt.open && JSON.stringify(last.byTeam) === JSON.stringify(byTeam) && now - Date.parse(last.t) < 20 * 3600e3;
                    if (!same || src === 'pin') { p.hist = [...(p.hist || []), pt].slice(-this.KEEP); changed = true; }
                    if (pt.open === 0) {
                        if (!p.clearSince) { p.clearSince = pt.t; changed = true; }
                        else if (now - Date.parse(p.clearSince) > this.CLEAR_DAYS * 864e5) { Object.assign(p, { closedAt: pt.t, closedBy: 'automatic', closeWhy: `no machine had it for ${this.CLEAR_DAYS} days` }); changed = true; }
                    } else if (p.clearSince) { p.clearSince = null; changed = true; }
                }
                if (changed) this.save(o);
            }
            // Against the target date, in words: Cleared / On track / At risk / Missed
            static status(p, C) {
                const n = C.list.length;
                if (!n) return { w: '✓ Cleared: no machine has it open', k: 'ok' };
                if (!p.target) return { w: '', k: '' };
                const end = Date.parse(p.target + 'T23:59:59');
                if (Date.now() > end) return { w: `✖ Missed: ${fmtNum(n)} still open`, k: 'x' };
                const notAx = C.list.filter(x => !(x.state.b === 'will' || x.state.b === 'later') || !x.when || x.when > end).length;
                return notAx ? { w: `⚠ At risk: ${fmtNum(notAx)} not patched by Automox before then`, k: 'a' } : { w: '✓ On track: Automox patches them all before then', k: 'ok' };
            }
            static trend(p, team, n = 6) {
                const v = (p.hist || []).map(pt => this.count(pt, team)).filter(x => x !== null), out = [];
                v.forEach(x => { if (out[out.length - 1] !== x) out.push(x); });
                return out.slice(-n).map(fmtNum).join(' → ');
            }
        }

        class PlanForecast {
            static GRACE = 2;            // days after the patch run before Qualys is expected to show the fix
            static WAIT = 7;             // further days to wait for a rescan before a still-open finding counts as missed
            static now() { return Demo.now(); }
            static load() { const o = StorageService.load(StorageService.KEYS.PLAN_FORECAST); return (o && !Array.isArray(o) && o.promises) ? o : { promises: {}, results: [], misses: [] }; }
            static weekOf(t) { const d = new Date(t); d.setUTCHours(0, 0, 0, 0); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7)); return d.toISOString().slice(0, 10); }
            static async update(app) {
                if (app.me && app.me.role === 'viewer') return null;
                const PB = await app.planBuckets('ALL', 'ALL', true, true);      // official: never risk-accepted; whole: every finding, never just the Known exploited ones (v4.38.2)
                if (!PB || !PB.policiesRead) return null;            // no promises without Automox's schedules
                const F = this.load(), now = this.now(), day = 864e5, vd = PB.vd;
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const open = new Set(vd.dets.map(d => d.asset + '|' + d.qid)), excepted = new Set((vd.excepted || []).map(d => d.asset + '|' + d.qid));
                const sd = StorageService.peek(StorageService.KEYS.SCAN_DATES), scans = (sd && !Array.isArray(sd)) ? sd : {};
                const why = new Map(); ['manual', 'blocked', 'will'].forEach(b => PB.B[b].forEach(d => why.set(d.asset + '|' + d.qid, b === 'will' ? 'Automox still has it waiting' : d._why)));
                const tally = (w, t, kept) => { let r = F.results.find(x => x.w === w && x.t === t); if (!r) F.results.push(r = { w, t, k: 0, m: 0 }); if (kept) r.k++; else r.m++; };
                let kept = 0, missed = 0, dropped = 0;
                for (const [key, pr] of Object.entries(F.promises)) {
                    const [a, q] = key.split('|'), due = pr.r + this.GRACE * day;
                    const r = reg.get(a);
                    if (!r || RiskView.machine(r, vd.ex) || excepted.has(key)) { delete F.promises[key]; dropped++; continue; }   // accepted since: not counted (at once)
                    if (now < due) continue;
                    if (!open.has(key)) { tally(this.weekOf(pr.r), pr.t, true); delete F.promises[key]; kept++; continue; }
                    const rescanned = StatusEngine.time(scans[a]) >= pr.r;
                    if (!rescanned && now < due + this.WAIT * day) continue;                   // wait for Qualys to look again
                    tally(this.weekOf(pr.r), pr.t, false);
                    F.misses.push({ a, q, t: pr.t, r: pr.r, at: now, why: rescanned ? (why.get(key) || 'still open') : 'not rescanned since the patch run' });
                    delete F.promises[key]; missed++;
                }
                let added = 0;
                PB.B.will.forEach(d => {
                    const key = d.asset + '|' + d.qid; if (F.promises[key] || !d._when) return;
                    F.promises[key] = { a: now, r: d._when, t: (reg.get(d.asset) || {}).owner || 'Unknown', p: d.p || 5 };
                    added++;
                });
                const cut = this.weekOf(now - 120 * day);
                F.results = F.results.filter(x => x.w >= cut);
                F.misses = F.misses.slice(-300);
                StorageService.save(StorageService.KEYS.PLAN_FORECAST, F);
                return { added, kept, missed, dropped };
            }
            // For a team ('ALL' = every team): the last `weeks` weeks of settled promises, what is still to be checked, and the misses.
            static summary(team, weeks = 4) {
                const F = this.load(), now = this.now(), day = 864e5, from = this.weekOf(now - (weeks * 7 - 1) * day);
                const mine = (t) => team === 'ALL' || t === team;
                const res = F.results.filter(x => x.w >= from && mine(x.t));
                const byWeek = new Map(); res.forEach(x => { const e = byWeek.get(x.w) || { w: x.w, k: 0, m: 0 }; e.k += x.k; e.m += x.m; byWeek.set(x.w, e); });
                const k = res.reduce((n, x) => n + x.k, 0), m = res.reduce((n, x) => n + x.m, 0);
                const pend = Object.values(F.promises).filter(p => mine(p.t));
                const next = pend.length ? Math.min(...pend.map(p => p.r + this.GRACE * day)) : 0;
                return { kept: k, missed: m, pct: k + m ? Math.round(k * 100 / (k + m)) : null, weeks: [...byWeek.values()].sort((a, b) => b.w.localeCompare(a.w)),
                    pending: pend.length, next, misses: F.misses.filter(x => mine(x.t) && x.at >= now - weeks * 7 * day) };
            }
            static line(team) {
                const s = this.summary(team);
                if (s.pct === null) return s.pending ? `📏 Forecast check: ${fmtNum(s.pending)} findings Automox said it would patch are waiting to be checked (first check ${new Date(s.next).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}).` : '';
                return `📏 Last 4 weeks: Automox patched <strong>${s.pct}%</strong> of what it said it would (${fmtNum(s.kept)} kept, ${fmtNum(s.missed)} missed)${s.pending ? `; ${fmtNum(s.pending)} more to check` : ''}.`;
            }
        }

        // =====================================================================================================
        // Operating system check (v4.9): where Qualys and Automox disagree about a machine's OS.
        // Automox names it its own way (family "Windows", name "Server 2022 Standard", version "10.0.20348";
        // or "RedHat" "9.9"), so it is first written the way Qualys does, then both are read with the same
        // end-of-life matching (EolDates.match) and compared by product, major version and release.
        // =====================================================================================================
        class OsCheck {
            static WIN_BUILD = { 19044: '21H2', 19045: '22H2', 22000: '21H2', 22621: '22H2', 22631: '23H2', 26100: '24H2', 26200: '25H2' };
            // Automox's three fields -> a Qualys-style name ('' when Automox does not know)
            static axName(dev) {
                const fam = String(dev?.osFamily || ''), name = String(dev?.os || '').trim(), ver = String(dev?.osVersion || '').trim();
                if (!name || /^unknown$/i.test(name)) return '';
                if (/windows/i.test(fam)) {
                    const n = /^windows/i.test(name) ? name : (/^server/i.test(name) ? 'Windows ' + name : 'Windows ' + name);
                    const build = +(ver.split('.')[2] || 0), feat = /Windows (10|11)/i.test(n) ? this.WIN_BUILD[build] : '';
                    return `Microsoft ${n}${feat ? ' ' + feat : ''}${ver ? ' ' + ver : ''}`.replace(/\s+/g, ' ');
                }
                const major = ver.split('.')[0];
                if (/^red ?hat/i.test(name)) return `Red Hat Enterprise Linux ${major} ${ver}`;
                if (/^ubuntu/i.test(name)) return `Ubuntu Linux ${ver}`;
                if (/^suse|^sles/i.test(name)) return `SUSE Linux Enterprise Server ${ver}`;
                if (/^rocky/i.test(name)) return `Rocky Linux ${ver}`;
                if (/^oracle/i.test(name)) return `Oracle Linux ${ver}`;
                return `${name} ${ver}`.trim();
            }
            // product, major version and release of an OS name, from the end-of-life matching; null when not recognised
            static key(os) {
                const m = EolDates.match(os); if (!m) return null;
                const c = String(m.cycles[0] || '');
                if (m.product === 'windows') { const [maj, rel] = c.split('-'); return { prod: 'windows', major: maj, rel: rel || '', label: m.label }; }
                if (m.major) return { prod: m.product, major: String(m.major), rel: m.minor !== undefined && m.minor !== null ? String(m.minor) : '', label: m.label };
                if (m.product === 'esxi' || m.product === 'vcenter') return { prod: m.product, major: c.split('.')[0], rel: c, label: m.label };
                return { prod: m.product, major: c, rel: c, label: m.label };
            }
            // One machine -> null (fine, or nothing to compare) or { kind, qualys, automox, used }
            static compare(r, dev) {
                const ax = this.axName(dev); if (!ax) return null;
                const used = r.os || '', qualys = r.osOverride ? (r.qualysOs || '') : used;
                const kA = this.key(ax), kU = this.key(used);
                if (!kA) return null;                                           // Automox's name is not one we can read
                if (r.osCheck && r.osCheck.ax === ax && r.osCheck.q === qualys && r.osCheck.used === used) return null;   // checked, nothing changed since
                let kind = null;
                if (!kU) kind = 'vague';
                else if (kU.prod !== kA.prod || kU.major !== kA.major) kind = 'differ';
                else if (kU.rel && kA.rel && kU.rel !== kA.rel) kind = 'release';
                return kind ? { kind, qualys, automox: ax, used, edited: !!r.osOverride } : null;
            }
            static KIND = { differ: ['✖', 'Different system', 'a different product or major version'], release: ['◐', 'Different release', 'the same system at another release'], vague: ['?', 'Qualys could not tell', 'Qualys has no recognisable OS; Automox does'] };
            // Every registered machine with an Automox device, compared (needs Automox data).
            static async list() {
                if (!Demo.api()) return null;
                let D = null; try { D = await AutomoxService.ensure(); } catch (e) { D = null; }
                if (!D || !(D.devices || []).length) return null;                // no Automox data: nothing to compare
                const m = AutomoxService.match(), out = [], exO = StatusEngine.exIndex(), show = RiskView.on();
                this._osHidden = { machines: 0, findings: 0, expiring: 0 };
                StorageService.live().forEach(r => {
                    if (r.unrecognised) return;
                    const acc = RiskView.machine(r, exO);
                    const x = m.byAsset.get(r.normalizedName); if (!x || !x.dev) return;
                    const c = this.compare(r, x.dev); if (!c) return;
                    if (acc && !show) { this._osHidden.machines++; if (RiskView.expiring(acc)) this._osHidden.expiring++; return; }   // v4.13 Risk-accepted switch
                    out.push({ name: r.normalizedName, team: r.owner || 'Unknown', acc, ...c });
                });
                const order = { differ: 0, release: 1, vague: 2 };
                return out.sort((a, b) => order[a.kind] - order[b.kind] || a.name.localeCompare(b.name));
            }
        }

        // =====================================================================================================
        // Risk-accepted: one switch for the whole platform (v4.13). Remembered per person (Prefs 'showAccepted').
        // Hidden (the default): risk-accepted machines and accepted findings are left out of every list and count,
        // and each page says how many it is hiding. Shown: they are listed with a ⚑ flag and a strip across the top.
        // Whatever the switch: team status, targets, status history and the forecast check never count them, and
        // machine lists for Ansible never contain them. Expired acceptances count again by themselves; requests not
        // yet approved count as open. The Asset Register and Risk Acceptances pages always show everything.
        // =====================================================================================================
        class RiskView {
            static SOON = 30;                         // days: an acceptance expiring within this is flagged
            static on() { return !!Prefs.get('showAccepted', false); }
            // v4.37: the sidebar's "Known exploited" lens — only findings on the CISA KEV list or flagged by Qualys
            // threat intel are shown on every report. Team status and the Status headline still cover everything.
            static exploitedOnly() { return !!Prefs.get('showExploitedOnly', false); }
            static today() { return new Date().toISOString().slice(0, 10); }
            // The in-date acceptance behind a risk-accepted machine (a placeholder when the record is missing), or null.
            static machine(r, ex) {
                if (!r || StatusEngine.effRisk(r, ex) !== 'Risk Accepted') return null;
                const e = ex && ex.get(r.normalizedName);
                return (e && e.whole) || { asset: r.normalizedName, status: 'Risk Accepted' };
            }
            // Machines accepted as a whole, by name.
            static machineSet(ex) {
                ex = ex || StatusEngine.exIndex();
                return new Set(StorageService.live().filter(r => this.machine(r, ex)).map(r => r.normalizedName));
            }
            static expiring(a) { if (!a || !a.expDate) return false; const d = Math.floor((Date.parse(a.expDate) - Date.parse(this.today())) / 864e5); return d >= 0 && d <= this.SOON; }
            static flag(a, small = false) {
                if (!a) return '';
                const exp = a.expDate ? new Date(a.expDate + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '';
                const soon = this.expiring(a), review = a.revDate && a.revDate < this.today();
                const tip = ['Risk accepted', a.approver ? 'by ' + a.approver : '', a.expDate ? 'until ' + a.expDate : '', a.reason ? '· ' + a.reason : '', review ? '· review overdue' : ''].filter(Boolean).join(' ');
                return `<span class="inline-flex items-center gap-1 whitespace-nowrap rounded border ${soon || review ? 'border-red-400 bg-red-50 text-red-900' : 'border-amber-400 bg-amber-50 text-amber-900'} px-1.5 py-0.5 ${small ? 'text-[10px]' : 'text-xs'} font-semibold" title="${esc(tip)}">⚑ Accepted${exp ? ' until ' + esc(exp) : ''}${soon ? ' · expires soon' : ''}${review ? ' · review due' : ''}</span>`;
            }
            // The page's line: what is hidden (switch off) or shown (switch on), and acceptances about to lapse.
            static note(h) {
                if (!h) return '';
                const n = (x, one, many) => `${fmtNum(x)} ${x === 1 ? one : many}`;
                const parts = [h.machines ? n(h.machines, 'risk-accepted machine', 'risk-accepted machines') : '', h.findings ? n(h.findings, 'accepted finding', 'accepted findings') : ''].filter(Boolean);
                const soon = h.expiring ? `<span class="font-semibold text-red-800">⚠ ${n(h.expiring, 'acceptance expires', 'acceptances expire')} within ${this.SOON} days</span>` : '';
                if (!parts.length && !soon) return '';
                return this.on()
                    ? `<div class="mb-3 text-xs text-amber-900 flex flex-wrap items-center gap-x-3 print-hide"><span>⚑ Showing ${parts.join(' · ') || 'risk-accepted items'} on this page, flagged</span>${soon}</div>`
                    : `<div class="mb-3 text-xs text-gray-600 flex flex-wrap items-center gap-x-3 print-hide"><span>⚑ Hiding ${parts.join(' · ') || 'nothing'} on this page</span>${soon}<button onclick="app.setShowAccepted(true)" class="underline text-blue-700">Show them</button></div>`;
            }
            // Count what a machine-level page leaves out, for names in scope.
            static machineHidden(names, ex) {
                ex = ex || StatusEngine.exIndex();
                const reg = new Map(StorageService.live().map(r => [r.normalizedName, r]));
                let machines = 0, expiring = 0;
                names.forEach(nm => { const a = this.machine(reg.get(nm), ex); if (a) { machines++; if (this.expiring(a)) expiring++; } });
                return { machines, findings: 0, expiring };
            }
        }

        // Filter choices remembered per person, in this browser only (v4.3). A private window or cleared site data simply starts with the defaults.
        class Prefs {
            static KEY = 'cyberview.filters.v1';
            static _all() { try { const o = JSON.parse(localStorage.getItem(this.KEY) || '{}'); return (o && typeof o === 'object') ? o : {}; } catch (e) { return {}; } }
            static get(k, dflt = null) { const v = this._all()[k]; return v === undefined ? dflt : v; }
            static set(k, v) { try { const o = this._all(); o[k] = v; localStorage.setItem(this.KEY, JSON.stringify(o)); } catch (e) { /* storage blocked: nothing remembered */ } }
            static clear() { try { localStorage.removeItem(this.KEY); } catch (e) { } }
            // Plain page controls whose value is read when the page draws: remember on change, put back when the options exist.
            static DOM = ['review-filter-state', 'review-filter-owner', 'review-filter-service', 'reg-f-field', 'reg-f-owner', 'reg-f-service', 'reg-f-env', 'reg-f-status', 'reg-f-exposure', 'reg-f-crit',
                'register-filter-risk', 'reg-f-ax', 'report-risk-status-selector', 'report-scope-selector', 'ax-scope', 'eol-scope-selector', 'eol-f-crit', 'eol-f-field', 'rem-f-team', 'rem-f-type', 'rem-f-overdue', 'rem-f-soon'];
            static apply(id) {
                const el = document.getElementById(id), d = this.get('dom', {}); if (!el || !(id in d)) return;
                if (el.type === 'checkbox') el.checked = !!d[id];
                else if ([...el.options].some(o => o.value === d[id])) el.value = d[id];
            }
            static applyAll() { this.DOM.forEach(id => this.apply(id)); }
            static listen() {
                document.addEventListener('change', (e) => {
                    const el = e.target; if (!el || !this.DOM.includes(el.id)) return;
                    const d = this.get('dom', {}); d[el.id] = el.type === 'checkbox' ? el.checked : el.value; this.set('dom', d);
                }, true);
            }
        }

        class AssetIdentityService {
            static normalize(name) {
                if (!name) return 'unknown-asset';
                let n = String(name).toLowerCase().trim();
                // domain suffixes from Organisation setup, removed in order (each one is checked once, as before)
                OrgSettings.get().domainSuffixes.forEach(d => { d = String(d || '').toLowerCase(); if (d && n.endsWith(d)) n = n.slice(0, -d.length); });
                return n.replace(/\.+$/, '').replace(/\s+/g, '-');
            }

            static getPrimaryId(asset) {
                return asset.assetId || asset.hostId || asset.hardwareUuid || asset.normalizedName;
            }
        }

        class ServiceClassificationEngine {
            // First matching rule from Organisation setup wins (on the name, or on the Qualys tags).
            static infer(name, tags = '') {
                const n = String(name).toLowerCase();
                const t = String(tags).toLowerCase();
                const r = OrgSettings.get()._svc.find(x => x.test(x.field === 'tags' ? t : n));
                return r ? r.service : 'Unclassified';
            }
        }

        class OwnershipRuleEngine {
            // First matching name rule from Organisation setup wins.
            static evaluate(name) {
                const n = String(name).toLowerCase();
                const r = OrgSettings.get()._compiled.find(x => x.test(n));
                return r ? { owner: r.team, source: 'Ownership Rule' } : null;
            }
        }

        class QualysImportDefinition {
            static FIELD_MAPPINGS = {
                assetId: /^(asset.?id|id)$/i,
                hostId: /^host.?id$/i,
                hardwareUuid: /^(hardware.?uuid|uuid)$/i,
                assetName: /^(asset.?name|hostname|dns.?hostname)$/i,
                ipv4Address: /^(ipv4|ip|ipv4.?address(es)?|ip.?address(es)?)$/i,
                ipv6Address: /^(ipv6|ipv6.?address(es)?)$/i,
                operatingSystem: /^(os|operating.?system)$/i,
                osCategory: /^(os|operating.?system).?category$/i,
                osVersion: /^(os|operating.?system).?version$/i,
                tags: /^(tags|asset.?tags)$/i,
                activity: /^activity$/i,
                criticalityScore: /^criticality(.?score)?$/i,
                truRiskScore: /^trurisk(.?score)?$/i,
                osLifecycle: /^(os|operating.?system).?lifecycle(.?stage)?$/i,
                hardwareName: /^hardware.?(name|model)$/i,
                hwLifecycle: /^hardware.?lifecycle(.?stage)?$/i
            };

            static detectMapping(headers) {
                const map = {};
                headers.forEach((h, index) => {
                    for (const [sysKey, regex] of Object.entries(this.FIELD_MAPPINGS)) {
                        if (!map[sysKey] && regex.test(h.trim())) map[sysKey] = index;
                    }
                });
                return map;
            }
        }

        // ==========================================
        // SHARED HELPERS
        // ==========================================

        const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
        // Qualys text is half HTML (&quot; entities, <P> tags): decode it to plain text. DOMParser builds an inert document, so nothing runs.
        const plain = (t) => {
            if (!t) return '';
            const doc = new DOMParser().parseFromString(String(t).replace(/<\s*(p|br)\s*\/?>/gi, '\n'), 'text/html');
            return (doc.documentElement.textContent || '').replace(/[ \t]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim();
        };
        const fmtNum = (n) => Math.round(n || 0).toLocaleString('en-GB');
        const linkify = (html) => html.replace(/(https?:\/\/(?:(?!&quot;|&#39;)[^\s<>)])+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer" class="text-blue-600 underline">$1</a>');

        // Minimal, escape-first Markdown renderer for AI output (headings, bold, code, bullet and numbered lists).
        function mdToHtml(src) {
            const inline = (t) => linkify(t.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/`([^`]+)`/g, '<code class="bg-gray-100 px-1 rounded text-xs">$1</code>'));
            const out = [];
            let list = null;
            const close = () => { if (list) { out.push(`</${list}>`); list = null; } };
            for (const raw of esc(src).split('\n')) {
                const l = raw.trimEnd();
                let m;
                if ((m = l.match(/^#{1,4}\s+(.*)/))) { close(); out.push(`<h4 class="font-bold text-gray-900 mt-4 mb-1">${inline(m[1])}</h4>`); }
                else if ((m = l.match(/^\s*[-*]\s+(.*)/))) { if (list !== 'ul') { close(); out.push('<ul class="list-disc pl-5 space-y-1">'); list = 'ul'; } out.push(`<li>${inline(m[1])}</li>`); }
                else if ((m = l.match(/^\s*\d+[.)]\s+(.*)/))) { if (list !== 'ol') { close(); out.push('<ol class="list-decimal pl-5 space-y-1">'); list = 'ol'; } out.push(`<li>${inline(m[1])}</li>`); }
                else if (!l.trim()) close();
                else { close(); out.push(`<p class="my-1">${inline(l)}</p>`); }
            }
            close();
            return out.join('');
        }

        // ==========================================
        // VULNERABILITY STORE (IndexedDB)
        // localStorage cannot hold every detection, so the full detail lives here:
        //   detections: one record per asset + QID + protocol + port (CVE rows merged)
        //   qids:       one record per QID (title, solution, threat, CVEs, exploit flags)
        // ==========================================

        class VulnStore {
            static DB = 'gov_portal_vuln';
            static _db = null;

            static open() {
                if (!this._db) {
                    this._db = new Promise((resolve, reject) => {
                        if (typeof indexedDB === 'undefined') return reject(new Error('IndexedDB is not available in this browser.'));
                        const rq = indexedDB.open(this.DB, 1);
                        rq.onupgradeneeded = () => {
                            const db = rq.result;
                            db.createObjectStore('detections', { keyPath: 'k' }).createIndex('asset', 'asset');
                            db.createObjectStore('qids', { keyPath: 'qid' });
                        };
                        rq.onsuccess = () => resolve(rq.result);
                        rq.onerror = () => reject(rq.error);
                    });
                }
                return this._db;
            }

            static done(tx) {
                return new Promise((resolve, reject) => {
                    tx.oncomplete = () => resolve();
                    tx.onerror = () => reject(tx.error);
                    tx.onabort = () => reject(tx.error);
                });
            }

            static remote() { return StorageService.mode === 'server'; }

            static async post(body) {
                const r = await fetch('api/vuln/merge', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
                if (!r.ok) throw new Error('The server refused the vulnerability data (' + r.status + ')');
            }

            static async all(store) {
                if (this.remote()) {
                    const r = await fetch('api/vuln/' + store, { cache: 'no-store' });
                    if (!r.ok) throw new Error('The server answered ' + r.status + ' when loading ' + store);
                    return r.json();
                }
                const db = await this.open();
                return new Promise((resolve, reject) => {
                    const r = db.transaction(store).objectStore(store).getAll();
                    r.onsuccess = () => resolve(r.result);
                    r.onerror = () => reject(r.error);
                });
            }

            // Replace the detections of every asset in `assets` (or everything when clearAll), upsert the QID catalogue.
            static rev = 0;        // v4.47.1: goes up on every write, so a page holding the QID catalogue knows to fetch it again
            static async merge({ detections, qids, assets, clearAll }, progress = () => {}) {
                this.rev++;
                if (this.remote()) {
                    // Sent in batches so a big import is not one huge request. The first call carries the delete.
                    const B = 4000;
                    await this.post({ assets, clearAll: !!clearAll, detections: detections.slice(0, B), qids: [] });
                    progress(Math.min(B, detections.length));
                    for (let i = B; i < detections.length; i += B) { await this.post({ detections: detections.slice(i, i + B) }); progress(Math.min(i + B, detections.length)); }
                    for (let i = 0; i < qids.length; i += B) await this.post({ qids: qids.slice(i, i + B) });
                    return;
                }
                const db = await this.open();
                let oldKeys = [];
                if (!clearAll && assets.length) {
                    oldKeys = await new Promise((resolve, reject) => {
                        const t = db.transaction('detections');
                        const idx = t.objectStore('detections').index('asset');
                        const out = [];
                        assets.forEach(a => { const r = idx.getAllKeys(a); r.onsuccess = () => out.push(...r.result); });
                        t.oncomplete = () => resolve(out);
                        t.onerror = () => reject(t.error);
                    });
                }
                const tx = db.transaction(['detections', 'qids'], 'readwrite');
                const ds = tx.objectStore('detections'), qs = tx.objectStore('qids');
                if (clearAll) { ds.clear(); qs.clear(); }
                oldKeys.forEach(k => ds.delete(k));
                detections.forEach(d => ds.put(d));
                qids.forEach(q => qs.put(q));
                await this.done(tx);
            }

            static async clear() {
                this.rev++;
                if (this.remote()) {
                    const r = await fetch('api/vuln', { method: 'DELETE' });
                    if (!r.ok) throw new Error('The server answered ' + r.status);
                    return;
                }
                const db = await this.open();
                const tx = db.transaction(['detections', 'qids'], 'readwrite');
                tx.objectStore('detections').clear();
                tx.objectStore('qids').clear();
                await this.done(tx);
            }
        }

        // ==========================================
        // PRIORITY ENGINE
        // Qualys TruRisk is a per-ASSET score, so it ranks assets but must never be summed per finding.
        // Per-detection priority comes from Qualys' own signals (QVS score, Real-Time Intelligence flags).
        // ==========================================

        class PriorityEngine {
            static EXPLOITED = ['CISA Known Exploited Vulnerabilities', 'Active Attacks', 'Ransomware', 'Wormable', 'Zero Day'];
            static QVS_SPRINT = 70;
            static QVS_SCHEDULED = 40;
            static LABELS = { 1: 'Fix now', 2: 'This sprint', 3: 'Scheduled', 4: 'Routine' };
            static CLS = { 1: 'bg-red-100 text-red-800', 2: 'bg-orange-100 text-orange-800', 3: 'bg-amber-100 text-amber-800', 4: 'bg-gray-100 text-gray-700' };
            static SHORT_FLAGS = {
                'CISA Known Exploited Vulnerabilities': 'CISA KEV', 'Active Attacks': 'Active attacks', 'Ransomware': 'Ransomware',
                'Wormable': 'Wormable', 'Zero Day': 'Zero day', 'Remote Code Execution': 'RCE', 'Public Exploit': 'Public exploit'
            };
            // v4.35: the EPSS threshold (Status rules) is cached here so tier() does not read the settings per detection.
            static _epssTh = 0.97;                       // a finding with a CVE at/above this EPSS moves one tier up; 0 = off
            static setEpssThreshold(v) { this._epssTh = (+v >= 0 && +v <= 1) ? +v : 0; }

            static isExploited(q) { return !!(q && q.kev) || (q.rti || []).some(t => this.EXPLOITED.includes(t)); }

            static tier(d, q) {
                const rti = q.rti || [];
                let t;
                if (this.isExploited(q)) t = 1;
                else if (d.qvs >= this.QVS_SPRINT || (rti.includes('Remote Code Execution') && rti.includes('Public Exploit'))) t = 2;
                else if (d.sev >= 5 || d.qvs >= this.QVS_SCHEDULED) t = 3;
                else t = 4;
                // v4.35: EPSS (FIRST, a CVE's chance of being exploited in 30 days) — very likely exploited moves one
                // finding tier more urgent (Routine -> Scheduled -> This sprint, never above Fix now).
                const e = (q && q.epss) || 0;
                if (this._epssTh > 0 && e >= this._epssTh) t = Math.max(1, t - 1);
                return t;
            }

            static tierBadge(t) {
                return `<span class="px-2 py-0.5 rounded text-[10px] uppercase font-bold whitespace-nowrap ${this.CLS[t]}">${this.LABELS[t]}</span>`;
            }

            // Qualys TruRisk bands: 0-499 Low, 500-699 Medium, 700-849 High, 850-1000 Critical
            static band(score) {
                if (score >= 850) return { label: 'Critical', cls: 'bg-red-100 text-red-800' };
                if (score >= 700) return { label: 'High', cls: 'bg-orange-100 text-orange-800' };
                if (score >= 500) return { label: 'Medium', cls: 'bg-amber-100 text-amber-800' };
                if (score > 0) return { label: 'Low', cls: 'bg-green-100 text-green-800' };
                return { label: 'n/a', cls: 'bg-gray-100 text-gray-600' };
            }

            static truRiskBadge(score) {
                const b = this.band(score);
                return `<span class="inline-flex items-center gap-1"><span class="font-mono font-semibold">${fmtNum(score)}</span><span class="px-1.5 py-0.5 rounded text-[10px] uppercase font-bold ${b.cls}">${b.label}</span></span>`;
            }

            static sevBadge(s) {
                const cls = s >= 5 ? 'bg-red-100 text-red-800' : (s === 4 ? 'bg-orange-100 text-orange-800' : 'bg-gray-100 text-gray-700');
                return `<span class="px-2 py-0.5 rounded text-[10px] font-bold ${cls}">${s}</span>`;
            }

            static flagChips(rti, onlyNotable = true) {
                const list = (rti || []).filter(t => !onlyNotable || this.SHORT_FLAGS[t]);
                return list.map(t => `<span class="inline-block px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-semibold mr-1 mb-1">${esc(this.SHORT_FLAGS[t] || t)}</span>`).join('');
            }

            static blank() { return { detections: 0, sev5: 0, sev4: 0, t1: 0, t2: 0, t3: 0, t4: 0, patchable: 0, exploited: 0, epss: 0, maxQvs: 0, oldest: 0, p1: 0, p2: 0, p3: 0, p4: 0, worstP: 5, overdue: 0 }; }

            static accumulate(s, d) {
                s.detections++;
                if (d.sev >= 5) s.sev5++; else if (d.sev === 4) s.sev4++;
                s['t' + d.tier]++;
                if (d.patchable) s.patchable++;
                if (d.exploited) s.exploited++;
                if ((d.epss || 0) > s.epss) s.epss = d.epss;
                s.maxQvs = Math.max(s.maxQvs, d.qvs);
                s.oldest = Math.max(s.oldest, d.age);
                if (d.p) { s['p' + d.p]++; s.worstP = Math.min(s.worstP, d.p); if (d.overdue && d.p <= 2) s.overdue++; }
            }

            // Assets rank by criticality first, then TruRisk (the earlier order; see vulnAssetCmp for the page).
            // v3.16: worst action priority, then Tier (unset = 2), then TruRisk, then P1 count (docs/vulnerability-status-design.md).
            // v4.35: within a priority, the machines whose findings are most likely exploited come first.
            static sortAssets(a, b) { return ((a.worstP || 5) - (b.worstP || 5)) || ((a.tierE || 2) - (b.tierE || 2)) || ((b.epss || 0) - (a.epss || 0)) || (b.truRisk - a.truRisk) || ((b.p1 || 0) - (a.p1 || 0)) || (b.t1 - a.t1); }

            // One row per QID: what to fix, how many assets it touches.
            static fixGroups(dets, qmap) {
                const m = new Map();
                for (const d of dets) {
                    const q = qmap.get(d.qid) || {};
                    let g = m.get(d.qid);
                    if (!g) {
                        g = { qid: d.qid, title: q.title || ('QID ' + d.qid), tier: 4, qvs: 0, epss: 0, assets: new Set(), detections: 0, patchable: !!q.patchable, exploited: this.isExploited(q), maxAge: 0, cve: (q.cves && q.cves[0] && q.cves[0].id) || '' };
                        m.set(d.qid, g);
                    }
                    g.tier = Math.min(g.tier, d.tier);
                    if (d.p) { g.p = Math.min(g.p || 5, d.p); if (d.due && (!g.due || d.due < g.due)) { g.due = d.due; g.dueBacklog = d.backlog; } if (d.overdue) g.overdue = (g.overdue || 0) + 1; }
                    g.qvs = Math.max(g.qvs, d.qvs);
                    if ((q.epss || 0) > g.epss) g.epss = q.epss;      // v4.35: tie-break (and chip) by highest EPSS
                    g.assets.add(d.asset);
                    if (!g.need) { g.need = new Set(); g.accN = 0; }
                    if (d.accF || d.accM) g.accN++; else g.need.add(d.asset);     // v4.13: machine lists use need
                    g.detections++;
                    g.maxAge = Math.max(g.maxAge, d.age);
                }
                return [...m.values()].sort((a, b) => (a.p || 5) - (b.p || 5) || a.tier - b.tier || (b.assets.size * b.qvs) - (a.assets.size * a.qvs) || (b.epss || 0) - (a.epss || 0) || b.assets.size - a.assets.size);
            }

            // "Red Hat Update for kernel (RHSA-2026:13565)" and its sibling advisories share one family:
            // drop a trailing parenthetical that holds an id (it has a digit; "(RCE)" does not), and treat "kernel security" as "kernel".
            static familyKey(title) {
                let t = String(title || '').replace(/\s*\((?=[^()]*\d)[^()]*\)\s*$/, '').trim();
                t = t.replace(/^(Red Hat Update for .+?) security$/i, '$1');
                return t || String(title || '');
            }

            // Fold fix groups that share a family into one row (members kept). A family of one stays a plain fix.
            static familyGroups(groups, qmap, cmp) {
                cmp = cmp || ((a, b) => a.tier - b.tier || (b.assets.size * b.qvs) - (a.assets.size * a.qvs) || b.assets.size - a.assets.size);
                const by = new Map();
                groups.forEach(g => { const k = this.familyKey(g.title); if (!by.has(k)) by.set(k, []); by.get(k).push(g); });
                const out = [];
                by.forEach((m, k) => {
                    if (m.length === 1) { out.push(m[0]); return; }
                    const assets = new Set(), need = new Set();
                    m.forEach(x => { x.assets.forEach(a => assets.add(a)); (x.need || []).forEach(a => need.add(a)); });
                    const dated = m.map(x => ({ x, t: Date.parse((qmap.get(x.qid) || {}).patchReleased) })).filter(d => !isNaN(d.t)).sort((a, b) => b.t - a.t);
                    out.push({
                        family: true, key: k, title: k, members: m.slice().sort(cmp), qid: m[0].qid, cve: m[0].cve, need, accN: m.reduce((n, x) => n + (x.accN || 0), 0),
                        tier: Math.min(...m.map(x => x.tier)), p: Math.min(...m.map(x => x.p || 5)), overdue: m.reduce((n, x) => n + (x.overdue || 0), 0),
                        due: (v => isFinite(v) ? v : 0)(Math.min(...m.map(x => x.due || Infinity))), dueBacklog: m.some(x => x.dueBacklog), qvs: Math.max(...m.map(x => x.qvs)), assets,
                        epss: Math.max(...m.map(x => x.epss || 0)),
                        detections: m.reduce((n, x) => n + x.detections, 0), patchable: m.every(x => x.patchable), patchCount: m.filter(x => x.patchable).length, exploited: m.some(x => x.exploited),
                        maxAge: Math.max(...m.map(x => x.maxAge)),
                        newest: dated[0] ? { title: dated[0].x.title, qid: dated[0].x.qid, date: String((qmap.get(dated[0].x.qid) || {}).patchReleased || '').split(' ').slice(0, 3).join(' ') } : null
                    });
                });
                return out.sort(cmp);
            }
        }

        // ==========================================
        // AI SERVICE
        // Browser-side calls only; the key lives in this browser's localStorage and is never part of a backup.
        // ==========================================

        // ==========================================
        // STATUS ENGINE (docs/vulnerability-status-design.md): asset Tier, action priority P1-P4, due dates, backlog.
        // One place for the rules, so every page gives the same answer. The values are settings (gov_status_settings).
        // ==========================================
        class StatusEngine {
            static DAY = 864e5;
            static DEFAULTS = {
                matrix: { 1: [1, 1, 2], 2: [2, 2, 3], 3: [3, 3, 4], 4: [4, 4, 4] },   // finding tier -> priority on [Tier 1, Tier 2, Tier 3]
                internetStep: true,                                                  // Internet facing: one step more urgent
                internetDays: 0,                                                     // Internet facing: P1/P2 due within this many days (0 = off). NCSC: 5
                epssThreshold: 0.97,                                                 // v4.35: a finding whose highest CVE is at/above this EPSS is one tier more urgent (0 = off)
                highSevP2: false,                                                    // severity 4-5 with a patch is at least P2 (Cyber Essentials: critical and high within 14 days)
                goLive: '',                                                          // findings first found before it are the Backlog
                backlogTargets: { 1: 60, 2: 90, 3: 90, 4: 180 },                     // backlog due: days after go-live
                scanOkDays: 14, scanStaleDays: 30,       // v4.31: scanStaleDays also marks a machine ⏳ Stale (to retire if gone)
                eolWatchMonths: 12, eolActionMonths: 6,
                automoxTeams: null, rebootDays: 7, agentStaleDays: 7, patchPlanDays: 7,      // Patch Plan: how far ahead "will be patched" looks               // null = the main team (Organisation setup)
                team: { onTrack: 95, slipping: 80, coverageMin: 80, tierGapMax: 20 },
                staleDays: { assets: 30, findings: 2, automox: 7, eol: 7 }
            };
            static get TIER_LABEL() { const T = OrgSettings.tiers(); return { 1: 'Tier 1 · ' + T[0].name, 2: 'Tier 2 · ' + T[1].name, 3: 'Tier 3 · ' + T[2].name }; }
            // Ready-made rule sets (Status Rules page). 'standard' = SSVC-style: the asset's tier changes the priority.
            // 'uk' = NCSC vulnerability management guidance + Cyber Essentials: deadlines by exposure and severity, tiers decide order only.
            static PROFILES = {
                standard: { label: 'Standard', matrix: { 1: [1, 1, 2], 2: [2, 2, 3], 3: [3, 3, 4], 4: [4, 4, 4] }, internetStep: true, internetDays: 0, highSevP2: false, sla: { t1: 14, t2: 30, t3: 90, t4: 180 } },
                uk: { label: 'UK (NCSC + Cyber Essentials)', matrix: { 1: [1, 1, 1], 2: [2, 2, 2], 3: [3, 3, 3], 4: [4, 4, 4] }, internetStep: true, internetDays: 5, highSevP2: true, sla: { t1: 14, t2: 14, t3: 30, t4: 90 } }
            };
            static profileOf(S = this.settings(), sla = this.sla()) {
                const same = (P) => JSON.stringify(P.matrix) === JSON.stringify({ 1: S.matrix[1], 2: S.matrix[2], 3: S.matrix[3], 4: S.matrix[4] }) && !!P.internetStep === !!S.internetStep
                    && (+P.internetDays || 0) === (+S.internetDays || 0) && !!P.highSevP2 === !!S.highSevP2 && ['t1', 't2', 't3', 't4'].every(k => +P.sla[k] === +sla[k]);
                return Object.keys(this.PROFILES).find(k => same(this.PROFILES[k])) || 'custom';
            }
            static settings() {
                const s = StorageService.load(StorageService.KEYS.STATUS_SETTINGS);
                const o = (s && !Array.isArray(s)) ? s : {};
                const D = this.DEFAULTS;
                return { ...D, ...o, automoxTeams: o.automoxTeams || [OrgSettings.mainTeam()], matrix: { ...D.matrix, ...(o.matrix || {}) }, backlogTargets: { ...D.backlogTargets, ...(o.backlogTargets || {}) },
                    team: { ...D.team, ...(o.team || {}) }, staleDays: { ...D.staleDays, ...(o.staleDays || {}) } };
            }
            static saveSettings(s) { StorageService.save(StorageService.KEYS.STATUS_SETTINGS, s); }
            // The backlog starts the first time the rules are used (an editor's page), unless set in the settings.
            static ensureGoLive() {
                const s = this.settings();
                if (s.goLive || (StorageService.me && StorageService.me.role === 'viewer')) return;
                const o = StorageService.load(StorageService.KEYS.STATUS_SETTINGS);
                this.saveSettings({ ...((o && !Array.isArray(o)) ? o : {}), goLive: new Date().toISOString().slice(0, 10) });
            }
            static sla() { return RemediationService.sla(); }
            static tierOf(r) { const t = +(r && r.tier); return t === 1 || t === 2 || t === 3 ? t : 0; }   // 0 = not set
            static effTier(r) { return this.tierOf(r) || 2; }                                                // not set counts as Tier 2
            static acsHint(r, sum) { return (sum && sum.criticality) || (r && r.qualysCriticality) || 0; }
            // v4.23 HA side: the two halves of a high-availability pair, patched on different days (A first, then B if A went well).
            // Scheduling only: priorities use the tier number. A tiered machine is side A unless set to B.
            static haOf(r) { return this.tierOf(r) ? (r && r.ha === 'B' ? 'B' : 'A') : ''; }
            static tierCode(r) { const t = this.tierOf(r); return t ? t + this.haOf(r) : ''; }
            static tierCell(r, sum) {
                const t = this.tierOf(r), h = this.acsHint(r, sum);
                if (t) return `<span class="font-semibold" data-sort="${t}${this.haOf(r)}" title="${esc(this.TIER_LABEL[t])} · HA side ${this.haOf(r)} (patch A first, then B)${r.tierBy ? ' · set by ' + esc(r.tierBy) : ''}${r.tierAt ? ' ' + esc(String(r.tierAt).slice(0, 10)) : ''}">T${t}${this.haOf(r)}</span>`;
                return `<span class="text-gray-500" title="Tier not set: counts as Tier 2. Qualys criticality ${h || 'none'} is only a hint (it follows Qualys tags).">? not set${h ? ` <span class="text-[10px]">(ACS ${h})</span>` : ''}</span>`;
            }
            // t: 1-3 (keeps the side, A when new) or '1A'..'3B'; anything else clears the tier and the side
            static setTier(r, t) {
                const m = String(t ?? '').trim().toUpperCase().match(/^([123])([AB])?$/);
                if (m) {
                    const tier = +m[1], ha = m[2] || (r.ha === 'B' ? 'B' : 'A');
                    if (r.tier !== tier || (r.ha || 'A') !== ha) { r.tier = tier; r.ha = ha; r.tierBy = (StorageService.me && StorageService.me.user) || ''; r.tierAt = new Date().toISOString(); }
                    else r.ha = ha;
                }
                else { delete r.tier; delete r.ha; delete r.tierBy; delete r.tierAt; }
            }
            static priority(findingTier, r, S = this.settings()) {
                const row = S.matrix[findingTier] || S.matrix[4];
                let p = row[this.effTier(r) - 1] || 4;
                if (S.internetStep && r && r.exposure === 'Internet Facing') p = Math.max(1, p - 1);
                return p;
            }
            static time(s) { if (!s) return 0; const t = Date.parse(String(s).replace(/([+-]\d\d)(\d\d)$/, '$1:$2')); return isNaN(t) ? 0 : t; }
            // Due date of an open finding: first found + SLA; a finding first found before go-live is Backlog, due at go-live + its target.
            static due(d, p, S = this.settings(), sla = this.sla(), r = null) {
                const first = this.time(d.first) || Date.now(), live = this.time(S.goLive);
                if (live && first < live) return { backlog: true, due: live + (S.backlogTargets[p] || 180) * this.DAY };
                let days = sla['t' + p] || 180;
                // Internet-facing machines: P1 and P2 are due sooner (NCSC: Internet-facing updates within 5 days)
                if (+S.internetDays > 0 && p <= 2 && r && r.exposure === 'Internet Facing') days = Math.min(days, +S.internetDays);
                return { backlog: false, due: first + days * this.DAY };
            }
            // The finding tier used for the priority: Qualys signals, raised to "This sprint" for a patchable severity 4-5 when that rule is on.
            // "Critical or high" = CVSS 7 or above when the data has a CVSS score (Cyber Essentials' own test; CSV exports carry it,
            // the API does only when CVSS Scoring is on in Qualys), otherwise Qualys severity 4 or 5.
            static isHigh(d) { return d.cvss > 0 ? d.cvss >= 7 : d.sev >= 4; }
            static findingTier(d, S = this.settings()) { return (S.highSevP2 && d.patchable && this.isHigh(d)) ? Math.min(d.tier, 2) : d.tier; }
            // Adds p (1-4), due (ms), backlog and overdue to the open findings of getVulnData().
            static annotate(vd) {
                const S = this.settings(), sla = this.sla(), now = Date.now();
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                for (const d of [...vd.dets, ...(vd.excepted || [])]) {
                    const r = reg.get(d.asset);
                    d.p = this.priority(this.findingTier(d, S), r, S);
                    const x = this.due(d, d.p, S, sla, r);
                    d.backlog = x.backlog; d.due = x.due; d.overdue = x.due < now;
                }
                vd.annotated = now;
                return vd;
            }
            static pBadge(p) {
                const cls = { 1: 'bg-red-100 text-red-800 border-red-300', 2: 'bg-orange-100 text-orange-800 border-orange-300', 3: 'bg-amber-50 text-amber-800 border-amber-300', 4: 'bg-gray-100 text-gray-700 border-gray-300' }[p] || '';
                return `<span class="px-1.5 py-0.5 rounded border text-[10px] font-bold ${cls}">P${p}</span>`;
            }
            static dueText(d) {
                if (!d.due) return '';
                const days = Math.round((d.due - Date.now()) / this.DAY);
                return `${d.backlog || d.dueBacklog ? 'backlog · ' : ''}${days < 0 ? `✖ ${-days} d overdue` : `due in ${days} d`}`;
            }
            // ---- Phase C: one exception mechanism (risk acceptance records with scope 'finding' (asset + QIDs) or 'asset').
            // In date = status Risk Accepted and expiry not passed. At expiry the findings count again by themselves.
            static exIndex() {
                const today = new Date().toISOString().slice(0, 10), by = new Map();
                for (const a of (StorageService.peek(StorageService.KEYS.RISK_ACCEPTANCES) || [])) {
                    if (a.status !== 'Risk Accepted' || !a.asset) continue;
                    let e = by.get(a.asset); if (!e) by.set(a.asset, e = { whole: null, qids: new Map(), expired: [], review: [] });
                    if (a.expDate && a.expDate < today) { e.expired.push(a); continue; }
                    if (a.revDate && a.revDate < today) e.review.push(a);
                    if (a.scope === 'finding') (a.qids || []).forEach(q => e.qids.set(String(q), a)); else e.whole = a;
                }
                return by;
            }
            // The asset's risk status, with a whole-asset acceptance that has expired counting as Open again.
            static effRisk(r, ex) {
                const rs = (r && r.riskStatus) || 'Open';
                if (rs !== 'Risk Accepted') return rs;
                const e = ex && ex.get(r.normalizedName);
                return e && !e.whole && e.expired.some(a => a.scope !== 'finding') ? 'Open' : rs;
            }

            // ---- Phase B: the five checks per asset and the team roll-up (docs/vulnerability-status-design.md, section 5).
            // State codes: x = ✖ overdue/critical, a = ▲ action, w = ◐ watch, ok = ✓, u = ? unknown, na = not applicable.
            static SYM = { x: '✖', a: '▲', w: '◐', ok: '✓', u: '?', na: '–' };
            static WORD = { x: 'Overdue', a: 'Action', w: 'Watch', ok: 'OK', u: 'Unknown', na: 'n/a' };
            static TEAM_WORD = { ok: 'On track', w: 'Slipping', x: 'Behind', u: 'Not measurable' };
            static ORDER = { x: 0, a: 1, w: 2, u: 3, ok: 4, na: 5 };
            static chip(s, word) { return `<span class="inline-flex items-center gap-1 whitespace-nowrap ${s === 'x' ? 'font-bold' : ''}"><span aria-hidden="true">${this.SYM[s]}</span>${esc(word || this.WORD[s])}</span>`; }
            static teamOf(r) { return (!r || r.unrecognised || !r.owner || r.owner === 'Unknown' || r.owner === 'Unrecognised') ? 'Unassigned' : r.owner; }
            // ctx: { reg, vd (annotated), life(r) -> EOL bucket 0-4, axCats(name) -> Set or null (no Automox), tasks, ras }
            static assess(ctx) {
                const S = this.settings(), now = Date.now(), DAY = this.DAY;
                const tracked = new Map();                          // asset -> Set(qid) covered by an open vulnerability task
                (ctx.tasks || []).forEach(t => {
                    if (t.type !== 'vuln' || !RemediationService.isOpen(t)) return;
                    const qs = (t.source && t.source.qids) || [];
                    (t.assets || []).forEach(a => { if (!RemediationVerifier.live(a, t)) return; let s = tracked.get(a.name); if (!s) tracked.set(a.name, s = new Set()); qs.forEach(q => s.add(String(q))); });
                });
                const ex = ctx.vd.ex || this.exIndex();
                const auto = new Set((S.automoxTeams || []).map(x => String(x).toLowerCase()));
                const assets = [];
                for (const r of ctx.reg) {
                    const name = r.normalizedName, team = this.teamOf(r), accepted = this.effRisk(r, ex) === 'Risk Accepted';
                    const dets = accepted ? [] : (ctx.vd.byAsset.get(name) || []);
                    const tr = tracked.get(name) || new Set();
                    const p12 = dets.filter(d => d.p <= 2), newP12 = p12.filter(d => !d.backlog), bl12 = p12.filter(d => d.backlog);
                    const over = p12.filter(d => d.overdue), untracked = p12.filter(d => !tr.has(String(d.qid)));
                    const vuln = over.length ? { s: 'x', why: `${over.length} P1/P2 past due` } : untracked.length ? { s: 'a', why: `${untracked.length} P1/P2 not tracked` }
                        : p12.length ? { s: 'w', why: `${p12.length} P1/P2 tracked, in time` } : { s: 'ok', why: dets.length ? 'no open P1/P2' : 'no open findings' };
                    let cov;
                    const lastScan = (ctx.scans && ctx.scans[name]) || r.lastScan;
                    if (lastScan) {
                        const age = Math.floor((now - this.time(lastScan)) / DAY);
                        cov = age <= S.scanOkDays ? { s: 'ok', why: `scanned ${age} d ago` } : age <= S.scanStaleDays ? { s: 'w', why: `scanned ${age} d ago` } : { s: 'u', hard: true, why: `last scan ${age} d ago` };
                    } else cov = dets.length || (ctx.vd.allBy && ctx.vd.allBy.has(name)) ? { s: 'u', hard: false, why: 'no scan date (CSV import)' } : { s: 'u', hard: true, why: 'not in the Qualys data' };
                    const b = ctx.life(r);
                    let eol = [{ s: 'x', why: 'OS unsupported' }, { s: 'a', why: `OS support ends within ${S.eolActionMonths} months` }, { s: 'w', why: `OS support ends within ${S.eolWatchMonths} months` }, { s: 'ok', why: 'OS supported' }, { s: 'u', why: 'OS not recognised' }][b ?? 4];
                    let patch = { s: 'na', why: 'not patched by Automox' };
                    if (r.patchNA) patch = { s: 'na', why: 'no Automox agent possible (set in the register)' };
                    else if (auto.has(team.toLowerCase())) {
                        const c = ctx.axCats ? ctx.axCats(name) : null;
                        patch = !c ? { s: 'na', why: 'no Automox data' } : c.has('ambiguous') ? { s: 'u', why: 'Automox match to check' } : c.has('none') ? { s: 'x', why: 'no Automox agent' }
                            : c.has('stale') ? { s: 'u', why: 'Automox agent stale' } : (c.has('noncompliant') || c.has('reboot')) ? { s: 'a', why: c.has('noncompliant') ? 'patch policy failing' : 'reboot pending' }
                            : c.has('waiting') ? { s: 'w', why: 'patches waiting' } : { s: 'ok', why: 'agent OK' };
                    }
                    if (accepted) {     // v4.13.1: a whole-machine acceptance also covers its OS support and Automox checks (scan coverage still counts: we must still see it)
                        if (['x', 'a', 'w'].includes(eol.s)) eol = { s: 'na', why: `${eol.why}: whole machine accepted` };
                        if (['x', 'a', 'w', 'u'].includes(patch.s)) patch = { s: 'na', why: `${patch.why}: whole machine accepted` };
                    }
                    const e = ex.get(name), nEx = (ctx.vd.excepted || []).filter(d => d.asset === name).length;
                    let exc = { s: 'ok', why: nEx ? `${nEx} finding${nEx === 1 ? '' : 's'} excepted` : 'none' };
                    if (e && e.expired.length) exc = { s: 'x', why: `exception expired ${e.expired.map(a => a.expDate).sort().pop()}: its findings count again` };
                    else if (e && e.review.length) exc = { s: 'w', why: `exception review due ${e.review.map(a => a.revDate).sort()[0]}` };
                    else if (accepted) exc = { s: 'ok', why: 'whole asset accepted (convert to per finding)' };
                    const soft = (c) => (c.s === 'u' || c.s === 'na') ? 'ok' : c.s;
                    let overall = [vuln.s, cov.s === 'w' ? 'w' : 'ok', soft(eol) === 'ok' && eol.s === 'u' ? 'w' : soft(eol), patch.s === 'u' ? 'w' : soft(patch), exc.s]
                        .sort((x, y) => this.ORDER[x] - this.ORDER[y])[0];
                    if (cov.s === 'u' && cov.hard) overall = 'u';
                    assets.push({ name, r, team, tier: this.tierOf(r), checks: { vuln, cov, eol, patch, exc }, overall, open: dets.length,
                        p1: dets.filter(d => d.p === 1).length, p2: dets.filter(d => d.p === 2).length, newP12: newP12.length, newIn: newP12.filter(d => !d.overdue).length,
                        bl12: bl12.length, bl1: bl12.filter(d => d.p === 1).length, blOver: bl12.filter(d => d.overdue).length, over12: over.length, unsupT1: b === 0 && !accepted && this.tierOf(r) === 1, worstP: dets.length ? Math.min(...dets.map(d => d.p)) : 5 });
                }
                const teams = new Map();
                for (const a of assets) {
                    let t = teams.get(a.team);
                    if (!t) teams.set(a.team, t = { team: a.team, assets: 0, by: { x: 0, a: 0, w: 0, ok: 0, u: 0 }, newP12: 0, newIn: 0, over12: 0, bl12: 0, bl1: 0, bl2: 0, blOver: 0, unsupported: 0, unsupT1: 0, covered: 0, noTier: 0, noExp: 0, patchIn: 0, patchOk: 0, p1: 0 });
                    t.assets++; t.by[a.overall]++; t.newP12 += a.newP12; t.newIn += a.newIn; t.over12 += a.over12; t.bl12 += a.bl12; t.bl1 += a.bl1; t.bl2 += a.bl12 - a.bl1; t.blOver += a.blOver; t.p1 += a.p1;
                    if (a.checks.eol.s === 'x') t.unsupported++;
                    if (a.unsupT1) t.unsupT1++;
                    if (a.checks.cov.s === 'ok' || a.checks.cov.s === 'w') t.covered++;
                    if (!a.tier) t.noTier++;
                    if (!a.r.exposure || a.r.exposure === 'Unknown') t.noExp++;
                    if (a.checks.patch.s !== 'na') { t.patchIn++; if (['ok', 'w', 'a'].includes(a.checks.patch.s)) t.patchOk++; }   // agent coverage: a working agent
                }
                // Trend: compare with the newest snapshot that is at least 20 hours old (about one daily sync back).
                const hist = (ctx.history || []).filter(h => this.time(h.at) <= now - 20 * 3600000);
                const prevSnap = hist[hist.length - 1];
                for (const t of teams.values()) {
                    t.compliance = t.newP12 ? Math.round(100 * t.newIn / t.newP12) : 100;
                    const pv = prevSnap && (prevSnap.teams || []).find(z => z.team === t.team);
                    if (pv) { t.prev = pv; t.prevAt = prevSnap.at; }
                    t.coverage = t.assets ? Math.round(100 * t.covered / t.assets) : 0;
                    t.tierGap = t.assets ? Math.round(100 * t.noTier / t.assets) : 0;
                    t.patchPct = t.patchIn ? Math.round(100 * t.patchOk / t.patchIn) : null;
                    const why = [];
                    if (t.team === 'Unassigned') { t.word = 'u'; why.push('nobody owns these assets: review them'); }
                    else if (t.coverage < S.team.coverageMin || t.tierGap > S.team.tierGapMax) {
                        t.word = 'u';
                        if (t.coverage < S.team.coverageMin) why.push(`scan coverage ${t.coverage}% (below ${S.team.coverageMin}%)`);
                        if (t.tierGap > S.team.tierGapMax) why.push(`${t.tierGap}% of assets have no tier (limit ${S.team.tierGapMax}%)`);
                    } else if (t.compliance < S.team.slipping || t.unsupT1 || t.blOver) {
                        t.word = 'x';
                        if (t.compliance < S.team.slipping) why.push(`P1/P2 in SLA ${t.compliance}% (below ${S.team.slipping}%)`);
                        if (t.unsupT1) why.push(`${t.unsupT1} Tier 1 asset${t.unsupT1 === 1 ? '' : 's'} on an unsupported OS`);
                        if (t.blOver) why.push(`${t.blOver} backlog P1/P2 past target`);
                    } else if (t.compliance < S.team.onTrack) { t.word = 'w'; why.push(`P1/P2 in SLA ${t.compliance}% (below ${S.team.onTrack}%)`); }
                    else if (t.prev && (t.compliance < t.prev.compliance || t.over12 > t.prev.over12)) { t.word = 'w'; why.push(`getting worse since ${new Date(t.prevAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}`); }
                    else { t.word = 'ok'; why.push(`P1/P2 in SLA ${t.compliance}%`); }
                    if (t.blOver && t.word !== 'x') why.push(`${t.blOver} backlog P1/P2 past target`);
                    t.why = why;
                }
                const list = [...teams.values()].sort((x, y) => (x.team === 'Unassigned' ? -1 : y.team === 'Unassigned' ? 1 : 0) || this.ORDER[x.word] - this.ORDER[y.word] || x.team.localeCompare(y.team));
                return { assets, teams: list, S };
            }

            // For a new task: the most urgent priority of its findings, and the earliest due date (never in the past).
            static taskSpec(dets) {
                if (!dets.length) return null;
                const p = Math.min(...dets.map(d => d.p || 4));
                const due = Math.max(Date.now(), Math.min(...dets.map(d => d.due || Infinity)));
                return { p, due: isFinite(due) ? new Date(due).toISOString().slice(0, 10) : '' };
            }
        }

        class AIService {
            static KEY = 'gov_ai_settings';
            static DEFAULT_MODELS = { anthropic: 'claude-sonnet-5-5', gemini: 'gemini-2.5-flash', openai: '' };
            static PROVIDER_LABELS = { anthropic: 'Anthropic Claude', gemini: 'Google Gemini', openai: 'OpenAI-compatible (e.g. Ollama)', chrome: "Chrome built-in AI (on-device)" };
            static CHROME_OPTS = { expectedInputs: [{ type: 'text', languages: ['en'] }], expectedOutputs: [{ type: 'text', languages: ['en'] }] };

            static load() {
                let s = {};
                try { s = JSON.parse(localStorage.getItem(this.KEY)) || {}; } catch (e) { /* ignore */ }
                return { provider: 'anthropic', model: '', baseUrl: '', apiKey: '', anonymise: true, preferChrome: true, webResearch: true, ...s };
            }

            static save(s) { localStorage.setItem(this.KEY, JSON.stringify(s)); }

            static modelFor(s = this.load()) { return s.model || this.DEFAULT_MODELS[s.provider] || ''; }

            static remoteConfigured(s = this.load()) {
                if (s.provider === 'openai') return !!(s.baseUrl && this.modelFor(s));
                return !!s.apiKey;
            }

            // Chrome's Prompt API (Gemini Nano). Only exists on https:// or localhost pages, never file://.
            static async chromeStatus() {
                if (typeof LanguageModel === 'undefined') return isSecureContext ? 'unsupported' : 'insecure';
                try { return await LanguageModel.availability(this.CHROME_OPTS); } catch (e) { return 'unavailable'; }
            }

            static chromeStatusText(st) {
                return ({
                    available: '✅ Ready: the on-device model is installed.',
                    downloadable: 'Supported. The model (a few GB) has not been downloaded yet: click Download.',
                    downloading: 'The on-device model is downloading. Keep this tab open, or click Resume to watch it.',
                    unavailable: "Chrome says this device cannot use the built-in model right now. Check chrome://flags/#optimization-guide-on-device-model and #prompt-api-for-gemini-nano are Enabled, that you have about 22 GB free disk, then look at chrome://on-device-internals. If this is a managed laptop, IT policy (GenAILocalFoundationalModelSettings) may be blocking it.",
                    unsupported: 'This Chrome does not offer the Prompt API. Update Chrome (138 or later).',
                    insecure: 'Chrome only offers the built-in model on https:// or http://localhost pages, not file://. Open the portal from its https address, or run it from localhost.'
                })[st] || st;
            }

            // Triggers (and reports) the one-off model download. Must run straight from a click: Chrome needs a user gesture.
            static async downloadChromeModel(onProgress) {
                if (typeof LanguageModel === 'undefined') throw new Error("Chrome's Prompt API is not available on this page.");
                const session = await LanguageModel.create({
                    ...this.CHROME_OPTS,
                    monitor(m) { m.addEventListener('downloadprogress', (e) => onProgress && onProgress(e.loaded, `Downloading Chrome's on-device model… ${Math.round(e.loaded * 100)}%`)); }
                });
                try { session.destroy(); } catch (e) { /* ignore */ }
            }

            // Prefer Chrome's on-device model when asked and usable; otherwise the configured provider.
            static async resolve() {
                const s = this.load();
                if (s.preferChrome) {
                    const st = await this.chromeStatus();
                    if (st === 'available' || st === 'downloadable' || st === 'downloading') return { kind: 'chrome', label: this.PROVIDER_LABELS.chrome, status: st };
                }
                if (this.remoteConfigured(s)) return { kind: s.provider, label: `${this.PROVIDER_LABELS[s.provider]} (${this.modelFor(s)})` };
                return null;
            }

            // make(level) builds the prompt at a size level (1 = compact ... 3 = minimal); the first that fits the quota is used.
            static async completeChrome(system, make, onProgress) {
                const session = await LanguageModel.create({
                    ...this.CHROME_OPTS,
                    initialPrompts: [{ role: 'system', content: system }],
                    monitor(m) { m.addEventListener('downloadprogress', (e) => onProgress && onProgress(`Downloading Chrome's on-device model… ${Math.round(e.loaded * 100)}%`)); }
                });
                try {
                    let user = null;
                    for (const level of [1, 2, 3]) {
                        const candidate = make(level);
                        const need = typeof session.measureInputUsage === 'function' ? await session.measureInputUsage(candidate) : Math.ceil(candidate.length / 3.5);
                        if ((session.inputUsage || 0) + need <= session.inputQuota - 300) { user = candidate; break; }
                    }
                    if (!user) throw new Error("Even the smallest prompt does not fit Chrome's on-device context window. Use a hosted provider for this one.");
                    onProgress && onProgress("Thinking on-device…");
                    const text = String(await session.prompt(user)).trim();
                    if (!text) throw new Error('The on-device model returned an empty answer.');
                    return { text, sources: [] };
                } finally { try { session.destroy(); } catch (e) { /* ignore */ } }
            }

            static async post(url, headers, body) {
                let res;
                try { res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body) }); }
                catch (e) { throw new Error(`Could not reach ${new URL(url).host} (${e.message}). Check the address, CORS, and that an https page is not calling an http server.`); }
                const raw = await res.text();
                let json = {};
                try { json = JSON.parse(raw); } catch (e) { /* not JSON */ }
                if (!res.ok) throw new Error(`${res.status} ${json.error?.message || json.error || raw.slice(0, 200)}`);
                return json;
            }

            // The models this connector can actually use, straight from the service (no typing model names by hand).
            // A bare host such as http://localhost:11434 means the OpenAI-compatible API at /v1
            static apiBase(s) {
                const b = s.baseUrl.trim().replace(/\/+$/, '');
                return /^https?:\/\/[^\/]+$/i.test(b) ? b + '/v1' : b;
            }

            static async listModels(s) {
                const get = async (url, headers) => {
                    let res;
                    try { res = await fetch(url, { headers }); }
                    catch (e) { throw new Error(`could not reach ${new URL(url).host} (${e.message})`); }
                    const raw = await res.text();
                    let json = {};
                    try { json = JSON.parse(raw); } catch (e) { /* not JSON */ }
                    if (!res.ok) throw new Error(`${res.status} ${json.error?.message || json.error || raw.slice(0, 120)}`);
                    return json;
                };
                let out = [];
                if (s.provider === 'anthropic') {
                    const j = await get('https://api.anthropic.com/v1/models?limit=100', { 'x-api-key': s.apiKey, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' });
                    out = (j.data || []).map(m => ({ id: m.id, label: m.display_name ? `${m.display_name} (${m.id})` : m.id }));
                } else if (s.provider === 'gemini') {
                    const j = await get('https://generativelanguage.googleapis.com/v1beta/models?pageSize=200', { 'x-goog-api-key': s.apiKey });
                    out = (j.models || []).filter(m => (m.supportedGenerationMethods || []).includes('generateContent'))
                        .map(m => { const id = String(m.name).replace(/^models\//, ''); return { id, label: m.displayName ? `${m.displayName} (${id})` : id }; });
                } else {
                    const base = this.apiBase(s);
                    const headers = s.apiKey ? { Authorization: 'Bearer ' + s.apiKey } : {};
                    try {
                        const j = await get(base + '/models', headers);
                        out = (j.data || j.models || []).map(m => ({ id: m.id || m.name, label: m.id || m.name }));
                    } catch (e) {
                        // Ollama also answers on its own endpoint, one level up from /v1
                        const j = await get(base.replace(/\/v1$/, '') + '/api/tags', headers).catch(() => { throw e; });
                        out = (j.models || []).map(m => ({ id: m.name, label: m.name }));
                    }
                }
                out = out.filter(m => m.id).sort((a, b) => a.label.localeCompare(b.label));
                if (!out.length) throw new Error('the service returned no models');
                return out;
            }

            // Remote providers. Claude and Gemini can search the web server-side when "web" is on.
            static async complete(system, user) {
                const s = this.load();
                const model = this.modelFor(s);
                const sources = [];
                const addSource = (url, label) => { if (url && !sources.some(x => x.url === url)) sources.push({ url, label: label || url }); };
                let text = '';

                if (s.provider === 'anthropic') {
                    const url = 'https://api.anthropic.com/v1/messages';
                    const headers = { 'Content-Type': 'application/json', 'x-api-key': s.apiKey, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' };
                    const toolType = /haiku|claude-3|4-5/.test(model) ? 'web_search_20250305' : 'web_search_20260209';
                    const tools = s.webResearch ? [{ type: toolType, name: 'web_search', max_uses: 4 }] : undefined;
                    let messages = [{ role: 'user', content: user }];
                    for (let turn = 0; turn < 4; turn++) {
                        const json = await this.post(url, headers, { model, max_tokens: 4000, system, messages, ...(tools ? { tools } : {}) });
                        const blocks = json.content || [];
                        blocks.forEach(b => { if (b.type === 'web_search_tool_result' && Array.isArray(b.content)) b.content.forEach(r => addSource(r.url, r.title)); });
                        text += blocks.filter(b => b.type === 'text').map(b => b.text || '').join('');
                        if (json.stop_reason !== 'pause_turn') break; // server-side tool loop hit its turn limit: send it back to continue
                        messages = [...messages, { role: 'assistant', content: blocks }];
                    }
                } else if (s.provider === 'gemini') {
                    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
                    const headers = { 'Content-Type': 'application/json', 'x-goog-api-key': s.apiKey };
                    const json = await this.post(url, headers, {
                        systemInstruction: { parts: [{ text: system }] }, contents: [{ role: 'user', parts: [{ text: user }] }],
                        generationConfig: { temperature: 0.2 }, ...(s.webResearch ? { tools: [{ google_search: {} }] } : {})
                    });
                    const cand = (json.candidates || [])[0] || {};
                    text = (cand.content?.parts || []).map(p => p.text || '').join('');
                    (cand.groundingMetadata?.groundingChunks || []).forEach(c => addSource(c.web?.uri, c.web?.title));
                } else {
                    const url = this.apiBase(s) + '/chat/completions';
                    const headers = { 'Content-Type': 'application/json' };
                    if (s.apiKey) headers['Authorization'] = 'Bearer ' + s.apiKey;
                    const json = await this.post(url, headers, { model, temperature: 0.2, messages: [{ role: 'system', content: system }, { role: 'user', content: user }] });
                    text = json.choices?.[0]?.message?.content || '';
                }
                text = text.trim();
                if (!text) throw new Error('The model returned an empty answer.');
                return { text, sources };
            }
        }

        // ==========================================
        // WEB RESEARCH (no AI needed)
        // A page cannot search the open web (CORS), but these public vulnerability sources allow it:
        // NVD, CISA KEV (GitHub mirror), FIRST EPSS, Red Hat, OSV.dev, endoflife.date.
        // Only CVE ids and OS product names leave the browser, never hostnames or addresses.
        // ==========================================

        class WebResearch {
            static cache = new Map();
            static _kev = null;
            static KEV_URL = 'https://cdn.jsdelivr.net/gh/cisagov/kev-data@develop/known_exploited_vulnerabilities.json';

            static async getJSON(url, ms = 9000) {
                const ctl = new AbortController();
                const timer = setTimeout(() => ctl.abort(), ms);
                try {
                    const r = await fetch(url, { signal: ctl.signal });
                    return r.ok ? await r.json() : null;
                } catch (e) { return null; } finally { clearTimeout(timer); }
            }

            // The whole CISA catalogue (about 2 MB) is fetched once per session; no per-CVE calls, no rate limit.
            static async kev() {
                if (!this._kev) {
                    this._kev = this.getJSON(this.KEV_URL, 20000).then(j => {
                        const m = new Map();
                        (j?.vulnerabilities || []).forEach(v => m.set(v.cveID, { added: v.dateAdded, due: v.dueDate, action: v.requiredAction, name: v.vulnerabilityName, ransomware: v.knownRansomwareCampaignUse }));
                        return m;
                    });
                }
                return this._kev;
            }

            static async nvd(id) {
                const j = await this.getJSON(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`);
                const c = j?.vulnerabilities?.[0]?.cve;
                if (!c) return null;
                const m = c.metrics?.cvssMetricV31?.[0] || c.metrics?.cvssMetricV40?.[0] || c.metrics?.cvssMetricV30?.[0];
                return {
                    desc: (c.descriptions || []).find(d => d.lang === 'en')?.value || '',
                    cvss: m?.cvssData?.baseScore, sev: m?.cvssData?.baseSeverity,
                    refs: (c.references || []).filter(r => (r.tags || []).some(t => /Patch|Vendor Advisory/.test(t))).slice(0, 3).map(r => r.url)
                };
            }

            static async epss(ids) {
                const j = await this.getJSON(`https://api.first.org/data/v1/epss?cve=${ids.map(encodeURIComponent).join(',')}`);
                const out = {};
                (j?.data || []).forEach(d => { out[d.cve] = { epss: parseFloat(d.epss), pct: parseFloat(d.percentile) }; });
                return out;
            }

            // osHint: the host's OS string, so the fix for its own RHEL major version comes first.
            static async redhat(id, osHint = '') {
                const j = await this.getJSON(`https://access.redhat.com/hydra/rest/securitydata/cve/${encodeURIComponent(id)}.json`);
                if (!j || !j.name) return null;
                const major = (String(osHint).match(/Red Hat Enterprise Linux\D*(\d+)/i) || [])[1];
                const all = j.affected_release || [];
                const own = major ? all.filter(r => new RegExp('Enterprise Linux ' + major + '\\b', 'i').test(r.product_name || '') && !/\brt\b|real time/i.test(`${r.package} ${r.product_name}`)) : [];
                const pick = (own.length ? own : all).slice(0, own.length ? 2 : 3);
                return { severity: j.threat_severity, major: own.length ? major : '', fixed: pick.map(r => `${r.advisory || ''} ${r.package || ''}`.trim()).filter(Boolean) };
            }

            // OSV: fixed versions for open-source packages and distro packages.
            static async osv(id) {
                const j = await this.getJSON(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
                if (!j) return null;
                const out = new Map();
                (j.affected || []).forEach(a => {
                    const fixed = (a.ranges || []).flatMap(r => (r.events || []).map(e => e.fixed).filter(Boolean));
                    if (a.package && fixed.length) { const k = `${a.package.name} (${a.package.ecosystem})`; if (!out.has(k)) out.set(k, fixed[0]); }
                });
                return [...out].slice(0, 3).map(([k, v]) => `${k}: fixed in ${v}`);
            }

            // OS lifecycle from endoflife.date, for the "no patch, end-of-life" detections.
            static async osLifecycle(os) {
                const map = [[/Red Hat Enterprise Linux\D*(\d+)/i, 'rhel', 'RHEL'], [/Windows Server\D*(\d{4})/i, 'windows-server', 'Windows Server'], [/Ubuntu\D*(\d+\.\d+)/i, 'ubuntu', 'Ubuntu'], [/Debian\D*(\d+)/i, 'debian', 'Debian'], [/AlmaLinux\D*(\d+)/i, 'almalinux', 'AlmaLinux'], [/CentOS\D*(\d+)/i, 'centos', 'CentOS']];
                for (const [re, product, label] of map) {
                    const m = String(os || '').match(re);
                    if (!m) continue;
                    const list = (await EolDates.load([product])).data[product];
                    const c = (list || []).find(x => String(x.cycle) === m[1]);
                    if (!c) return null;
                    const eol = c.eol;
                    const past = eol === true || (typeof eol === 'string' && new Date(eol) < new Date());
                    return { text: `${label} ${m[1]}: ${eol === false ? 'no end-of-life date yet' : (past ? 'end of life since ' + eol + ' (no more security fixes)' : 'end of life ' + eol)}${c.latest ? ', latest release ' + c.latest : ''}`, past, url: `https://endoflife.date/${product}` };
                }
                return null;
            }

            // ids: CVE ids; redhatIds: subset that are Red Hat detections. Returns structured rows plus prompt text.
            static async lookup(ids, redhatIds = [], osHint = '') {
                ids = [...new Set(ids)].slice(0, 8);
                if (!ids.length) return { rows: [], text: '', sources: [] };
                const key = ids.join(',') + '|' + redhatIds.join(',') + '|' + osHint;
                if (this.cache.has(key)) return this.cache.get(key);
                const nvdIds = ids.slice(0, 5), rhIds = redhatIds.filter(i => ids.includes(i)).slice(0, 4), osvIds = ids.slice(0, 6);
                const [kev, epss, nvdRes, rhRes, osvRes] = await Promise.all([
                    this.kev(), this.epss(ids),
                    Promise.all(nvdIds.map(i => this.nvd(i))), Promise.all(rhIds.map(i => this.redhat(i, osHint))), Promise.all(osvIds.map(i => this.osv(i)))
                ]);
                const sources = [];
                const rows = ids.map(id => {
                    const n = nvdRes[nvdIds.indexOf(id)], r = rhRes[rhIds.indexOf(id)], o = osvRes[osvIds.indexOf(id)];
                    const row = { id, nvd: n, kev: kev.get(id) || null, epss: epss[id] || null, redhat: r, osv: o && o.length ? o : null };
                    if (n) sources.push({ label: `NVD ${id}`, url: `https://nvd.nist.gov/vuln/detail/${id}` });
                    if (r) sources.push({ label: `Red Hat ${id}`, url: `https://access.redhat.com/security/cve/${id}` });
                    if (row.osv) sources.push({ label: `OSV ${id}`, url: `https://osv.dev/vulnerability/${id}` });
                    return row;
                });
                if (kev.size && rows.some(r => r.kev)) sources.push({ label: 'CISA KEV catalogue', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' });
                if (Object.keys(epss).length) sources.push({ label: 'FIRST EPSS', url: 'https://www.first.org/epss/' });
                const text = rows.map(r => {
                    const p = [];
                    if (r.nvd) { p.push(`NVD: ${r.nvd.desc.replace(/\s+/g, ' ').slice(0, 260)}`); if (r.nvd.cvss) p.push(`CVSS ${r.nvd.cvss}${r.nvd.sev ? ' ' + r.nvd.sev : ''}`); if (r.nvd.refs.length) p.push(`vendor/patch refs: ${r.nvd.refs.join(' ')}`); }
                    if (r.kev) p.push(`CISA KEV: added ${r.kev.added}, fix due ${r.kev.due}, required action: ${String(r.kev.action).slice(0, 160)}${r.kev.ransomware === 'Known' ? ', used in ransomware' : ''}`);
                    if (r.epss) p.push(`EPSS ${(r.epss.epss * 100).toFixed(1)}% chance of exploitation in 30 days`);
                    if (r.redhat) p.push(`Red Hat: ${r.redhat.severity || 'rated'}${r.redhat.fixed.length ? ', fixed in ' + r.redhat.fixed.join('; ') : ''}`);
                    if (r.osv) p.push(`OSV: ${r.osv.join('; ')}`);
                    return p.length ? `- ${r.id}: ${p.join(' | ')}` : null;
                }).filter(Boolean).join('\n');
                const result = { rows, text, sources };
                this.cache.set(key, result);
                return result;
            }
        }

        // Swaps hostnames for neutral aliases before anything leaves the browser, and swaps them back in the answer.
        class Anonymiser {
            constructor(enabled) { this.enabled = enabled; this.map = new Map(); }
            alias(name) {
                if (!this.enabled) return name;
                if (!this.map.has(name)) this.map.set(name, 'asset-' + String(this.map.size + 1).padStart(2, '0'));
                return this.map.get(name);
            }
            restore(text) {
                if (!this.enabled) return text;
                let out = text;
                [...this.map.entries()].sort((a, b) => b[1].length - a[1].length).forEach(([real, alias]) => { out = out.split(alias).join(real); });
                return out;
            }
        }

        // Qualys lifecycle stages (CSAM). OS: GA = supported; EOL = the publisher stopped first-level (mainstream) support;
        // EOL/EOS = final support has ended, so no more security fixes. Hardware: EOS = end of SALE; OBS = obsolete, no support.
        class Lifecycle {
            static FIELDS = ['osLifecycle', 'hardwareName', 'hwLifecycle', 'lifecycleSeen', 'qualysCriticality'];
            static clean(v) {
                if (v === undefined || v === null) return undefined;
                const t = String(v).trim().replace(/^'+/, '').trim();
                return t === '-' ? '' : t;
            }
            // Copy the lifecycle fields that the import actually had; returns true when something changed.
            // An OS edited in the register is never overwritten: Qualys's OS is kept beside it, and a CHANGE in
            // Qualys's OS flags the edit for checking (the device may really have been upgraded).
            static copy(target, src) {
                let changed = false;
                this.FIELDS.forEach(f => { if (src && src[f] !== undefined && target[f] !== src[f]) { target[f] = src[f]; changed = true; } });
                if (src && src.os && target.osOverride) { this.keepEdit(target, src.os); return changed; }
                if (changed && src.os && src.osLifecycle !== undefined) { target.os = src.os; if (src.osVersion) target.osVersion = src.osVersion; }
                return changed;
            }
            static keepEdit(target, qualysOs) {
                if (!qualysOs || qualysOs === target.qualysOs) { target.os = target.osOverride; return; }
                if (target.qualysOs) target.osOverrideCheck = true;
                target.qualysOs = qualysOs;
                target.os = target.osOverride;
            }
            // Set (or with an empty value clear) the OS edit on a register record.
            static setOs(r, value) {
                const v = String(value || '').trim();
                if (!v) { if (r.osOverride) { r.os = r.qualysOs || r.os; delete r.osOverride; delete r.qualysOs; delete r.osOverrideCheck; } return; }
                if (!r.osOverride) r.qualysOs = r.os || '';
                r.osOverride = v; r.os = v; delete r.osOverrideCheck;
            }
            // The Qualys stage belongs to the OS Qualys detected: ignore it when the OS was edited.
            static stageOf(r) { return r && r.osOverride ? '' : (r?.osLifecycle || ''); }
            static editedBadge(r) {
                if (!r || !r.osOverride) return '';
                return r.osOverrideCheck
                    ? `<span class="text-[10px] font-semibold text-amber-800 bg-amber-50 border border-amber-300 rounded px-1" title="Qualys now reports: ${esc(r.qualysOs)}. Check the edited OS and save the asset again.">⚠ OS edited, Qualys changed</span>`
                    : `<span class="text-[10px] text-gray-500 border border-gray-300 rounded px-1" title="Qualys reports: ${esc(r.qualysOs || '-')}">✎ OS edited</span>`;
            }
            // Rank: 0 = past final support (act now), 1 = past mainstream support (plan the upgrade), 2 = supported, 3 = not known.
            static osRank(stage) {
                const s = String(stage || '').toUpperCase();
                if (s.includes('EOS') || s === 'OBS') return 0;
                if (s === 'EOL') return 1;
                if (s === 'GA') return 2;
                return 3;
            }
            static hwRank(stage) {
                const s = String(stage || '').toUpperCase();
                if (s === 'OBS') return 0;
                if (s === 'EOS') return 1;
                if (s === 'GA') return 2;
                return 3;
            }
            static osBadge(stage) {
                const r = this.osRank(stage);
                const [cls, word] = [
                    ['bg-red-100 text-red-800 border-red-400', '⛔ ' + (stage || 'EOS') + ' · no security fixes'],
                    ['bg-amber-100 text-amber-900 border-amber-400', '⚠ EOL · mainstream support ended'],
                    ['bg-green-50 text-green-800 border-green-300', '✓ GA · supported'],
                    ['bg-gray-100 text-gray-600 border-gray-300', '? ' + (stage || 'not imported')]][r];
                return `<span class="inline-block px-1.5 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${cls}">${esc(word)}</span>`;
            }
            static hwBadge(stage) {
                const r = this.hwRank(stage);
                const [cls, word] = [
                    ['bg-red-100 text-red-800 border-red-400', '⛔ OBS · no support'],
                    ['bg-amber-100 text-amber-900 border-amber-400', '⚠ EOS · end of sale'],
                    ['bg-green-50 text-green-800 border-green-300', '✓ GA'],
                    ['bg-gray-100 text-gray-600 border-gray-300', '? ' + (stage || 'not known')]][r];
                return `<span class="inline-block px-1.5 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${cls}">${esc(word)}</span>`;
            }
            // "Microsoft Windows Server 2016 Standard 1607 Build 14393.9612" -> without the build, so versions group together.
            // v4.23: an OS short enough for a column (to group and filter on): build numbers and bitness dropped, the full value on hover
            static osShort(os) { return String(os || '').replace(/\s+Build\s.*$/i, '').replace(/\s+(10\.0|6\.[0-3])\.\d{4,}.*$/, '').replace(/\s+(64|32)-?bit.*$/i, '').replace(/\s+N\/A$/i, '').trim() || '-'; }
            static osCell(r, cls = 'px-2 py-1.5') { const o = (r && (r.os || r.qualysOs)) || ''; return `<td class="${cls} text-xs" title="${esc(o)}">${esc(Lifecycle.osShort(o))}</td>`; }
            static osFamily(os) { return String(os || 'Unknown OS').replace(/\s+Build\s+[\d.]+/i, '').replace(/\s+64-Bit$/i, '').trim() || 'Unknown OS'; }
            static isEolQid(q) { return /^EOL\/Obsolete/i.test(String(q?.title || '')); }
        }

        // End-of-life DATES for operating systems: endoflife.date (public, CORS-open), with the team's own table first.
        // Buckets run on the date SECURITY fixes stop (endoflife.date "eol"); "support" is the mainstream end.
        class EolDates {
            static CACHE_KEY = 'eol_dates_cache_v2';             // v2 (v4.11): lists from API v1, with extended support
            static TTL = 7 * 86400000;
            static BUCKETS = [
                { label: 'Unsupported', word: '⛔ Unsupported · no security fixes', cls: 'bg-red-100 text-red-800 border-red-400' },
                { label: 'Within 6 months', word: '🔶 Within 6 months', cls: 'bg-orange-100 text-orange-900 border-orange-400' },
                { label: '6–12 months', word: '⚠ 6–12 months', cls: 'bg-amber-50 text-amber-900 border-amber-400' },
                { label: 'Over a year', word: '✓ Over a year', cls: 'bg-green-50 text-green-800 border-green-300' },
                { label: 'No date', word: '? No date', cls: 'bg-gray-100 text-gray-600 border-gray-300' }];
            static badge(b) { const x = this.BUCKETS[b]; return `<span class="inline-block px-1.5 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${x.cls}">${esc(x.word)}</span>`; }

            // OS text from Qualys -> endoflife.date product + candidate cycles (first that exists wins).
            static match(os) {
                const o = String(os || ''); let m;
                if ((m = o.match(/Windows Server\D*(20\d\d)(\s*R2)?/i))) return { product: 'windows-server', cycles: [m[1] + (m[2] ? '-r2' : '')], label: 'Windows Server ' + m[1] + (m[2] ? ' R2' : '') };
                if ((m = o.match(/Windows (10|11)\b(.*?)\b(\d{2}H\d|\d{4})\b/i))) {
                    const v = m[3].toLowerCase(), ent = /Enterprise|Education|IoT/i.test(m[2] + o), lts = /LTS/i.test(o);
                    return { product: 'windows', cycles: [`${m[1]}-${v}-${ent ? 'e' : 'w'}${lts ? '-lts' : ''}`, `${m[1]}-${v}-${ent ? 'e' : 'w'}`, `${m[1]}-${v}`], label: `Windows ${m[1]} ${m[3]}` };
                }
                if ((m = o.match(/Red Hat Enterprise Linux(?: Server)?\s+(\d+)(?:\s+\1\.(\d+))?/i))) return { product: 'rhel', cycles: [m[1]], label: 'RHEL ' + m[1], major: m[1], minor: m[2] };
                if ((m = o.match(/AlmaLinux\D*(\d+)(?:\.(\d+))?/i))) return { product: 'almalinux', cycles: [m[1]], label: 'AlmaLinux ' + m[1], major: m[1], minor: m[2] };
                if ((m = o.match(/Rocky Linux\D*(\d+)/i))) return { product: 'rocky-linux', cycles: [m[1]], label: 'Rocky Linux ' + m[1] };
                if ((m = o.match(/Oracle Linux\D*(\d+)/i))) return { product: 'oracle-linux', cycles: [m[1]], label: 'Oracle Linux ' + m[1] };
                if ((m = o.match(/CentOS\D*(\d+)/i))) return { product: 'centos', cycles: [m[1]], label: 'CentOS ' + m[1] };
                if ((m = o.match(/Debian\D*(\d+)/i))) return { product: 'debian', cycles: [m[1]], label: 'Debian ' + m[1] };
                if ((m = o.match(/Ubuntu\D*(\d{2}\.\d{2})/i))) return { product: 'ubuntu', cycles: [m[1]], label: 'Ubuntu ' + m[1] };
                if ((m = o.match(/SUSE Linux Enterprise Server\s+(\d+)(?:.*?SP\s*(\d+))?/i))) return { product: 'sles', cycles: [m[2] ? `${m[1]}.${m[2]}` : m[1], m[1]], label: `SLES ${m[1]}${m[2] ? ' SP' + m[2] : ''}` };
                if ((m = o.match(/ESXi.*?(\d+)\.(\d+)/i))) return { product: 'esxi', cycles: [`${m[1]}.${m[2]}`], label: `ESXi ${m[1]}.${m[2]}` };
                if ((m = o.match(/vCenter.*?(\d+)\.(\d+)/i))) return { product: 'vcenter', cycles: [`${m[1]}.${m[2]}`], label: `vCenter ${m[1]}.${m[2]}` };
                if ((m = o.match(/IOS XE\D*(\d+)\.(\d+)/i))) return { product: 'cisco-ios-xe', cycles: [`${m[1]}.${m[2]}`], label: `Cisco IOS XE ${m[1]}.${m[2]}` };
                if ((m = o.match(/FreeBSD\s+(\d+\.\d+)/i))) return { product: 'freebsd', cycles: [m[1]], label: 'FreeBSD ' + m[1] };
                return null;
            }

            static needsFetch(products) { if (this.server()) return !this._srv; const c = this.readCache(), now = Date.now(); return products.some(p => !c[p] || now - c[p].at >= this.TTL); }
            static readCache() { try { return JSON.parse(localStorage.getItem(this.CACHE_KEY) || '{}') || {}; } catch (e) { return {}; } }
            static writeCache(c) { try { localStorage.setItem(this.CACHE_KEY, JSON.stringify(c)); } catch (e) {} }

            // endoflife.date API v1 (v4.11; https://endoflife.date/docs/api): /api/v1/products/<product> -> result.releases.
            // Each release is turned into the shape the rest of the page reads (the older API's): cycle, eol, support, latest,
            // plus extEnd = end of EXTENDED support (eoesFrom: RHEL ELS, Windows ESU, SUSE LTSS...). A date, true (ended),
            // false (not ended, no date) or undefined (the product has no such phase).
            static fromV1(r) {
                const when = (from, is) => from || !!is;
                return { cycle: String(r.name), eol: when(r.eolFrom, r.isEol), support: 'isEoas' in r ? when(r.eoasFrom, r.isEoas) : undefined,
                    extEnd: 'isEoes' in r ? when(r.eoesFrom, r.isEoes) : undefined, latest: r.latest?.name || undefined, releaseDate: r.releaseDate || undefined };
            }
            static async fetchProduct(p) {
                const j = await WebResearch.getJSON(`https://endoflife.date/api/v1/products/${encodeURIComponent(p)}`);
                if (Array.isArray(j?.result?.releases)) return j.result.releases.map(r => this.fromV1(r));
                const old = await WebResearch.getJSON(`https://endoflife.date/api/${encodeURIComponent(p)}.json`);   // the older API, if v1 cannot be reached
                return Array.isArray(old) ? old : null;
            }
            // On a server (v4.12) the dates come from the database: the server fetches them from endoflife.date every day.
            // force = Refresh dates: editors ask the server to fetch now and wait for it (up to a minute).
            static server() { return StorageService.mode === 'server'; }
            static async serverData(force = false) {
                if (force && !(app?.me && app.me.role === 'viewer')) {
                    try {
                        const r = await fetch('api/eol/sync', { method: 'POST', headers: { 'X-Requested-With': 'portal' } });
                        if (r.ok || r.status === 409) for (let i = 0; i < 30; i++) {
                            await new Promise(z => setTimeout(z, 2000));
                            const st = await (await fetch('api/eol/status', { cache: 'no-store' })).json();
                            if (!st.job?.running) break;
                        }
                    } catch (e) { console.error('[EOL] refresh', e); }
                }
                if (force || !this._srv || Date.now() - this._srv.got > 10 * 60000) {
                    try { const r = await fetch('api/eol/data', { cache: 'no-store' }); if (r.ok) this._srv = { ...(await r.json()), got: Date.now() }; } catch (e) { /* keep the copy we have */ }
                }
                return this._srv || { meta: null, products: {} };
            }
            // When the dates in use were fetched (Data Health): the server's last fetch, or this browser's oldest copy.
            static fetchedAt() {
                if (this.server() && this._srv?.meta?.at) return StatusEngine.time(this._srv.meta.at);
                const ats = Object.values(this.readCache()).map(x => x.at).filter(Boolean);
                return ats.length ? Math.min(...ats) : 0;
            }
            // Fetch every product needed. Returns { data: {product: cycles[]}, failed: [products] }.
            static async load(products, force = false) {
                if (this.server()) {
                    const S = await this.serverData(force), data = {}, missing = [];
                    [...new Set(products)].forEach(p => { const x = S.products?.[p]; if (x && Array.isArray(x.list)) data[p] = x.list; else missing.push(p); });
                    if (!missing.length) return { data, failed: (S.meta?.failed || []).filter(p => data[p]) };
                    const more = await this.loadBrowser(missing, force);            // not on the server yet (first start, or a new product)
                    return { data: { ...data, ...more.data }, failed: more.failed };
                }
                return this.loadBrowser(products, force);
            }
            // Fetch from this browser (cached a week per browser).
            static async loadBrowser(products, force = false) {
                const cache = this.readCache(), now = Date.now(), data = {}, failed = [];
                await Promise.all([...new Set(products)].map(async p => {
                    const hit = cache[p];
                    if (!force && hit && now - hit.at < this.TTL) { data[p] = hit.list; return; }
                    const list = await this.fetchProduct(p);
                    if (Array.isArray(list)) { data[p] = list; cache[p] = { at: now, list }; }
                    else if (hit) { data[p] = hit.list; failed.push(p); }       // offline: use the old copy
                    else failed.push(p);
                }));
                this.writeCache(cache);
                return { data, failed };
            }

            static days(date) { return Math.floor((new Date(date + 'T00:00:00Z') - new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00Z')) / 86400000); }
            static bucketFor(secEnd, qualysStage) {
                if (Lifecycle.osRank(qualysStage) === 0) return 0;               // Qualys: no more security fixes
                if (secEnd === true) return 0;
                if (typeof secEnd === 'string') { const d = this.days(secEnd); return d < 0 ? 0 : d <= 183 ? 1 : d <= 365 ? 2 : 3; }
                if (secEnd === false) return 3;                                    // no end date announced yet
                return 4;
            }
            static fmt(v) {
                if (v === true) return 'ended';
                if (v === false) return 'not announced';
                if (!v) return '—';
                return new Date(v + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
            }

            // One OS string -> dates, bucket, source and a note. own = the team's table (first match wins).
            static resolve(os, qualysStage, own, data) {
                const o = String(os || '').toLowerCase();
                const mine = (own || []).find(e => e.match && o.includes(String(e.match).toLowerCase()));
                // Your own date wins over the Qualys stage too (that is what the table is for, e.g. EUS or a paid extension).
                if (mine) return { secEnd: mine.secEnd || null, mainEnd: mine.mainEnd || null, source: 'Your table', note: [mine.note, Lifecycle.osRank(qualysStage) === 0 ? 'Qualys says EOL/EOS; your date is used.' : ''].filter(Boolean).join(' · '), bucket: this.bucketFor(mine.secEnd || null, ''), own: mine };
                const m = this.match(os);
                let c = null;
                if (m && data[m.product]) for (const cy of m.cycles) { c = data[m.product].find(x => String(x.cycle).toLowerCase() === cy); if (c) break; }
                if (!c) return { secEnd: null, mainEnd: null, source: Lifecycle.osRank(qualysStage) === 0 ? 'Qualys stage' : '', note: m ? `${m.label} is not listed on endoflife.date: add its date to your table.` : '', bucket: this.bucketFor(null, qualysStage), product: m?.product };
                const secEnd = c.eol, mainEnd = c.support === undefined ? null : c.support, extEnd = c.extEnd === undefined ? null : c.extEnd;
                let note = '', behind = null;
                const bucket = this.bucketFor(secEnd, qualysStage);
                if (m.minor !== undefined && c.latest) {
                    const latestMinor = String(c.latest).split('.')[1];
                    if (latestMinor !== undefined && +m.minor < +latestMinor) behind = c.latest;
                    if (behind) note = `${m.label}.${m.minor} is behind the latest minor release ${c.latest}: fixes only reach the latest minor (unless you pay for EUS), so update with dnf; no rebuild needed.`;
                }
                if (!note && bucket === 0 && typeof secEnd === 'string' && this.days(secEnd) >= 0) note = `Qualys says this release gets no more security fixes; the endoflife.date date is for the wider ${m.label} release.`;
                // Qualys says ended but the published date is later (a minor release of a longer-lived major): this release has ended.
                if (bucket === 0 && typeof secEnd === 'string' && this.days(secEnd) >= 0) return { secEnd: true, wider: `${m.label}: ${this.fmt(secEnd)}`, mainEnd, extEnd, source: 'Qualys stage + endoflife.date', link: `https://endoflife.date/${m.product}`, note, bucket, behind, product: m.product, label: m.label };
                return { secEnd, mainEnd, extEnd, source: 'endoflife.date', link: `https://endoflife.date/${m.product}`, note, bucket, behind, product: m.product, label: m.label };
            }
        }

        // EPSS + CISA KEV (v4.35): where the "how likely is this to be exploited?" signal comes from, on top of Qualys's
        // own real-time intelligence flags. EPSS (FIRST, https://www.first.org/epss/) is a daily 0-1 score per CVE
        // estimating the chance it is exploited in the wild within 30 days. On a server the scores come from
        // /api/epss/data (the server asks FIRST on a schedule, like the EOL dates); without a server each browser
        // fetches the catalogue's CVEs from FIRST and keeps them for a day. CISA KEV (real evidence of exploitation)
        // is fetched once per session to backfill QIDs whose CVEs are known-exploited even when Qualys has no
        // threat-intel flag for them. Only CVE ids leave the page. A QA id on the rating lists reads q.epss / q.kev,
        // attached once per data build (Epss.attach), so the priority engine stays cheap.
        class Epss {
            static KEY = 'cyberview.epss.v1';
            static TTL = 24 * 3600000;
            static _srv = null;             // server data {meta, cves, got}
            static _map = new Map();        // cve -> {epss, pct}
            static _kev = null;             // the resolved CISA KEV Map (same one WebResearch uses), while it loads null
            static _kevDone = false;
            static ready = false;

            static server() { return StorageService.mode === 'server'; }

            static _id(c) { return String(typeof c === 'string' ? c : (c && c.id) || '').toUpperCase(); }

            // The score of a QID: the highest EPSS across its CVEs (0 = unknown). Always read from the live map:
            // never trust a stored q.epss, because QID records are saved on import and a saved score would go stale.
            static score(q) {
                if (!q) return 0;
                let e = 0;
                for (const c of q.cves || []) { const x = this._map.get(this._id(c)); if (x && x.epss > e) e = x.epss; }
                return e;
            }

            // Attach the exploitation signals to every QID once, so tier()/isExploited() read them for free.
            // Overwrites any stored value. Runs again automatically after EPSS/KEV finish loading (see warm()).
            static attach(qmap) {
                if (!qmap || typeof qmap.forEach !== 'function') return;
                const kev = this._kev;
                qmap.forEach(q => {
                    q.epss = this.score(q);
                    q.kev = !!kev && (q.cves || []).some(c => kev.has(this._id(c)));
                });
            }

            static status() { return fetch('api/epss/status', { cache: 'no-store' }).then(r => r.json()).catch(() => ({ job: { running: false } })); }

            static async load(force = false) {
                if (this.server()) {
                    if (force && !(window.app && window.app.me && window.app.me.role === 'viewer')) {
                        try { await fetch('api/epss/sync', { method: 'POST', headers: { 'X-Requested-With': 'portal' } }); } catch (e) { /* refused; read whatever is there */ }
                        for (let i = 0; i < 40; i++) { await new Promise(z => setTimeout(z, 1500)); if (!(await this.status()).job?.running) break; }
                    }
                    try {
                        const r = await fetch('api/epss/data', { cache: 'no-store' });
                        if (r.ok) { const j = await r.json(); this._srv = { ...j, got: Date.now() }; this._map = new Map(Object.entries(j.cves || {})); }
                    } catch (e) { /* keep the copy we have */ }
                    return;
                }
                const c = this.readCache();
                if (!force && c && Date.now() - c.at < this.TTL) { this._map = new Map(Object.entries(c.cves || {})); return; }
                const need = Array.from(await this.localCves());
                const fresh = need.length ? await this.fetchLocal(need) : {};
                if (need.length) this.writeCache({ at: Date.now(), cves: fresh });
                this._map = new Map(Object.entries(fresh));
                if (!need.length && c) this._map = new Map(Object.entries(c.cves || {}));        // offline with no catalogue yet: keep the old copy
            }

            static readCache() { try { return JSON.parse(localStorage.getItem(this.KEY) || 'null') || null; } catch (e) { return null; } }
            static writeCache(c) { try { localStorage.setItem(this.KEY, JSON.stringify(c)); } catch (e) { /* private window */ } }

            // Every unique CVE in the QID catalogue (the same list the server refreshes).
            static async localCves() {
                const out = new Set();
                let qs = [];
                try { qs = await VulnStore.all('qids'); } catch (e) { return []; }
                qs.forEach(q => (q.cves || []).forEach(c => { const id = this._id(c); if (/^CVE-\d{4}-\d{4,7}$/.test(id)) out.add(id); }));
                return out;
            }

            static async fetchLocal(ids) {
                const out = {}, CH = 100;
                for (let i = 0; i < ids.length; i += CH) {
                    const j = await WebResearch.getJSON(`https://api.first.org/data/v1/epss?cve=${ids.slice(i, i + CH).map(encodeURIComponent).join(',')}`, 20000);
                    (j?.data || []).forEach(d => { const cve = String(d.cve || ''); if (cve) out[cve] = { epss: parseFloat(d.epss), pct: parseFloat(d.percentile) }; });
                    if (i + CH < ids.length) await new Promise(z => setTimeout(z, 300));
                }
                return out;
            }

            // Called once at start-up (and again after a manual refresh): fill the EPSS/KEV maps, then rebuild the
            // current page so the priorities that changed are visible.
            static async warm(force = false) {
                try {
                    await this.load(force);
                    if (!this._kevDone) { this._kev = await WebResearch.kev(); this._kevDone = true; }
                    this.ready = true;
                    const a = window.app;
                    if (a && a.invalidateVulnData) { a.invalidateVulnData(); if (a.currentView) a.switchView(a.currentView); }
                } catch (e) { console.warn('[EPSS] exploitation scores unavailable; ranking continues on Qualys QVS/RTI:', e); }
            }

            static fetchedAt() {
                if (this.server()) { const at = this._srv?.meta?.at; return at ? StatusEngine.time(at) : 0; }
                const c = this.readCache(); return c?.at || 0;
            }

            // A small chip next to a fix / QID: empty until a score is known. Fix-group rows carry their own
            // precomputed `epss` (highest across their machines); a QID record reads the attached value.
            static chip(q) {
                const e = (q && typeof q.epss === 'number') ? q.epss : this.score(q);
                if (!e) return '';
                const hot = e >= (PriorityEngine._epssTh || 0);
                const pct = (e * 100).toFixed(0);
                return hot
                    ? `<span class="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-fuchsia-100 text-fuchsia-800" title="EPSS ${(e * 100).toFixed(1)}% — at or above the ${PriorityEngine._epssTh} threshold on Status rules, so it is ranked one tier more urgent">⦿ EPSS ${pct}%</span>`
                     : `<span class="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-slate-100 text-slate-600" title="EPSS ${(e * 100).toFixed(1)}% chance of exploitation in 30 days (FIRST)">EPSS ${pct}%</span>`;
            }
        }

        // ==========================================
        // RISK MODEL (v4.38): the remediation-prioritisation report's scoring, separate from the P1-P4 action engine.
        // A weighted, component score per finding (observed exploitation 30%, asset criticality 25%, exposure 20%,
        // EPSS 15%, CVSS 10%) x a Service Tier multiplier (Tier 0 crown jewels x2.0, Tier 1 x1.5, Tier 2 x1.2,
        // Tier 3 x1.0), plus contextual modifiers (known ransomware +1.0, no patch +0.5, verified mitigations -0.5
        // each to -2.0), floored at 1.0. Scores map to a report priority P1-P5 with mandatory CISA KEV overrides and
        // SLA due dates (the earliest of the priority target and the KEV due date). Everything is configurable in
        // Organisation setup -> Risk model, with the values below as the industry-standard defaults; every score
        // keeps its breakdown (RiskModel.score returns it) so the report can show exactly how it was reached.
        // The P1-P4 action engine and the team Status are untouched: this is a risk lens, not the operational queue.
        // ==========================================
        class RiskModel {
            static KEY = 'gov_risk_settings';
            static DEFAULTS = {
                weights: { obs: 0.30, asset: 0.25, exposure: 0.20, epss: 0.15, cvss: 0.10 },
                tierMultiplier: { 0: 2.0, 1: 1.5, 2: 1.2, 3: 1.0 },
                crownJewels: [],                                  // none until an admin names them (suggestions in CROWN_SUGGEST); whole words of the service name
                bands: [                                          // Final Risk Score -> report priority
                    { min: 8, p: 1 }, { min: 6, p: 2 }, { min: 4, p: 3 }, { min: 2, p: 4 }, { min: 0, p: 5 }],
                kevOverrides: { tier01: true, internetFacing: true, baselineFloor: 2, stepDown: true },
                slaDays: { 1: 3, 2: 7, 3: 30, 4: 90, 5: 0 },      // P1 is 72 hours; P5 = next cycle (0)
                mods: { ransomware: 1.0, noPatch: 0.5, mitigation: -0.5, mitigationCap: 2.0 },
                mitigations: ['Compensating control', 'Service disabled', 'Unreachable path', 'Microsegmented'],
            };
            static CROWN_SUGGEST = ['Active Directory', 'Entra', 'PKI', 'PAM', 'Backup', 'Hypervisor', 'VM Orchestration', 'Storage'];
            static PRIORITY = { 1: 'P1 Emergency', 2: 'P2 High', 3: 'P3 Medium', 4: 'P4 Low', 5: 'P5 Monitor' };
            static PRI_CLS = { 1: 'bg-red-100 text-red-800', 2: 'bg-orange-100 text-orange-800', 3: 'bg-amber-100 text-amber-800', 4: 'bg-yellow-50 text-yellow-800', 5: 'bg-gray-100 text-gray-600' };

            static settings() {
                const o = StorageService.load(this.KEY);
                const D = this.DEFAULTS, s = (o && !Array.isArray(o)) ? o : {};
                return { ...D, ...s, weights: { ...D.weights, ...(s.weights || {}) }, tierMultiplier: { ...D.tierMultiplier, ...(s.tierMultiplier || {}) },
                    bands: Array.isArray(s.bands) ? s.bands.map(b => ({ min: +b.min || 0, p: +b.p })) : D.bands, kevOverrides: { ...D.kevOverrides, ...(s.kevOverrides || {}), baselineFloor: Math.min(5, Math.max(1, parseInt((s.kevOverrides || {}).baselineFloor ?? D.kevOverrides.baselineFloor) || 2)) },
                    slaDays: { ...D.slaDays, ...(s.slaDays || {}) }, mods: { ...D.mods, ...(s.mods || {}) },
                    crownJewels: Array.isArray(s.crownJewels) ? s.crownJewels : [], mitigations: Array.isArray(s.mitigations) ? s.mitigations : D.mitigations };
            }
            static saveSettings(s) { StorageService.save(this.KEY, s); }

            // The register's tier -> the spec's service tier. Crown-jewels services are Tier 0 whatever the register says.
            static tierOf(r, S = this.settings()) {
                const svc = String(r?.service || '').toLowerCase();
                if (svc && S.crownJewels.some(j => { const w = String(j || '').trim().toLowerCase(); return w && new RegExp('(^|[^a-z0-9])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^a-z0-9])').test(svc); })) return 0;   // whole words: PAM never matches "Spam filter"
                const t = +(r && r.tier); return (t === 1 || t === 2 || t === 3) ? t : 2;      // not set counts as Tier 2
            }
            static tierLabel(t) { return t === 0 ? 'Tier 0 · Crown jewels' : ['', 'Tier 1', 'Tier 2', 'Tier 3'][t] || 'Tier ?'; }

            // Component scores, 1-5, strictly separated (never double-count a signal).
            static obsScore(d, q, kev) {
                const rti = q.rti || [];
                if (kev || rti.includes('Active Attacks')) return 5;
                if (rti.includes('Public Exploit')) return 4;
                if (rti.some(t => ['Ransomware', 'Wormable', 'Zero Day', 'Easy Exploit', 'Exploit Kit'].includes(t))) return 2;
                return 1;
            }
            static assetScore(r, S) { return { 0: 5, 1: 4, 2: 3, 3: 2 }[this.tierOf(r, S)] ?? 3; }
            static exposureScore(r) {
                switch (String(r?.exposure || '')) {
                    case 'Internet Facing': return 5;
                    case 'DMZ': return 4;
                    default: return 3;                            // Internal / Unknown (Segmented / Isolated map here for now)
                }
            }
            static epssScore(q) {
                const e = Epss.score(q);
                if (e > 0.50) return 5;
                if (e >= 0.10) return 4;
                if (e >= 0.01) return 3;
                if (e >= 0.001) return 2;
                return 1;
            }
            static cvssScore(d) {
                const c = d.cvss || 0;
                if (c >= 9) return 5;
                if (c >= 7) return 4;
                if (c >= 4) return 3;
                if (c > 0) return 2;
                // No CVSS in the data: fall back to Qualys severity (5 ~= critical) so the model is not skewed to neutral.
                return d.sev >= 5 ? 4 : d.sev === 4 ? 3 : 1;
            }

            static mitigationCount(r) {
                const M = (r && Array.isArray(r.mitigations)) ? r.mitigations : [];
                return M.length;
            }
            static hasMitigation(r, flag) { return (r && Array.isArray(r.mitigations)) ? r.mitigations.includes(flag) : false; }

            // The full breakdown for one finding. kev = the CISA KEV record for the CVE (or null). r = register record.
            static score(d, r, q, kev, S = this.settings(), now = Demo.now()) {
                const parts = {
                    obs: this.obsScore(d, q, kev), asset: this.assetScore(r, S), exposure: this.exposureScore(r),
                    epss: this.epssScore(q), cvss: this.cvssScore(d) };
                const base = parts.obs * S.weights.obs + parts.asset * S.weights.asset + parts.exposure * S.weights.exposure
                    + parts.epss * S.weights.epss + parts.cvss * S.weights.cvss;          // 1..5
                const tier = this.tierOf(r, S);
                const multiplier = S.tierMultiplier[tier] ?? 1.0;
                let adjusted = base * multiplier;
                let mod = 0;
                if (kev?.ransomware === 'Known' || (q.rti || []).includes('Ransomware')) mod += S.mods.ransomware;
                if (!d.patchable) mod += S.mods.noPatch;
                const mc = this.mitigationCount(r);
                if (mc) mod += Math.max(-S.mods.mitigationCap, mc * S.mods.mitigation);
                adjusted = Math.max(1.0, adjusted + mod);
                let priority = 5;
                for (const b of S.bands) { if (adjusted >= b.min) { priority = b.p; break; } }
                // Mandatory CISA KEV overrides (in order), with the verified-mitigation step-down exception.
                let override = '';
                const blockedByM = S.kevOverrides.stepDown && (this.hasMitigation(r, 'Service disabled') || this.hasMitigation(r, 'Unreachable path'));
                if (kev) {
                    if (S.kevOverrides.tier01 && tier <= 1) { priority = 1; override = 'KEV · Tier 0/1'; }
                    else if (S.kevOverrides.internetFacing && r?.exposure === 'Internet Facing') { priority = 1; override = 'KEV · Internet facing'; }
                    else if (priority > S.kevOverrides.baselineFloor) { priority = S.kevOverrides.baselineFloor; override = 'KEV floor'; }
                    if (blockedByM) { priority = Math.min(5, priority + 1); override += ' · mitigated'; }   // v4.38: a neutralised vector is stepped DOWN a level (P1 -> P2)
                }
                // Due = when Qualys first found it + the priority's days, like the rest of CyberView (a finding first found before
                // go-live counts from go-live). CISA's KEV due date is set for US federal agencies: shown for information only.
                const kevDue = kev?.due || '';
                const slaDays = S.slaDays[priority] ?? 0;
                let due = 0;
                if (slaDays > 0) {
                    const first = StatusEngine.time(d.first) || now, live = StatusEngine.time(StatusEngine.settings().goLive);
                    due = Math.max(first, live || 0) + slaDays * 864e5;
                }
                return { score: Math.round(adjusted * 100) / 100, base: +base.toFixed(3), parts, tier, multiplier, mod: Math.round(mod * 100) / 100,
                    priority, override, kevDue, due: due || null, breakdown: { ...parts, base: +base.toFixed(3), adjusted: Math.round(adjusted * 100) / 100, mod: Math.round(mod * 100) / 100 } };
            }

            static priBadge(p, override = '') {
                return `<span class="inline-block px-1.5 py-0.5 rounded text-[10px] font-bold whitespace-nowrap ${this.PRI_CLS[p] || ''}" title="${esc(this.PRIORITY[p])}${override ? ' · ' + esc(override) : ''}">P${p}${override ? ' ⚑' : ''}</span>`;
            }

            // A tiny score badge whose hover shows the breakdown (auditability).
            static scoreBadge(s) {
                if (!s) return '';
                const p = s.parts;
                const tip = p ? `Obs ${p.obs} · Asset ${p.asset} · Exposure ${p.exposure} · EPSS ${p.epss} · CVSS ${p.cvss} → base ${s.base} × Tier ${s.tier} (×${s.multiplier}) ${s.mod >= 0 ? '+' : '−'} ${Math.abs(s.mod)} = ${s.score}${s.kevDue ? ` · CISA KEV date ${s.kevDue} (US federal, for information)` : ''}`
                    : `Risk ${s.score}`;
                return `<span class="inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold bg-indigo-50 text-indigo-900 border border-indigo-200" title="${esc(tip)}">Risk ${s.score}</span>`;
            }
        }

        // Search used by the register and the End of Life list. Plain words: "contains" (every word must match somewhere).
        // A word with * or ?: a wildcard pattern that must match a WHOLE value (web01* = starts with web01).
        // /.../ : one regular expression. Lists such as tags or IPs ("Cloud Agent,Corp IT") are also tried item by item.
        class TextSearch {
            static compile(input) {
                const t = String(input || '').trim();
                if (!t) return { empty: true, ok: true };
                const rx = t.match(/^\/(.+)\/([a-z]*)$/i);
                if (rx) {
                    try { const re = new RegExp(rx[1], rx[2].replace(/[^imsu]/g, '').replace('i', '') + 'i'); return { ok: true, terms: [(v) => re.test(v)], kind: 'regex' }; }
                    catch (e) { return { ok: false, error: 'Invalid regular expression: ' + e.message.replace(/^Invalid regular expression: /, '') }; }
                }
                const terms = t.split(/\s+/).map(w => {
                    const lw = w.toLowerCase();
                    if (!/[*?]/.test(w)) return (v) => v.toLowerCase().includes(lw);
                    const re = new RegExp('^' + w.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
                    return (v) => re.test(v);
                });
                return { ok: true, terms, kind: /[*?]/.test(t) ? 'wildcard' : 'text' };
            }
            // fields: { label: value | [values] }. Returns null when it does not match, else the labels that matched.
            static match(compiled, fields) {
                if (compiled.empty) return [];
                if (!compiled.ok) return null;
                const vals = Object.entries(fields).map(([label, v]) => {
                    const list = (Array.isArray(v) ? v : [v]).filter(x => x !== undefined && x !== null && x !== '').map(String);
                    const parts = new Set(list);
                    list.forEach(x => x.split(/\s*,\s*/).forEach(p => p && parts.add(p)));
                    return [label, [...parts]];
                });
                const hit = new Set();
                for (const term of compiled.terms) {
                    let any = false;
                    for (const [label, parts] of vals) if (parts.some(term)) { hit.add(label); any = true; }
                    if (!any) return null;
                }
                return [...hit];
            }
        }

        // ---- Column filters (v4.27): every list's columns can be filtered from a ▾ on the heading. A filter belongs to the column's
        // NAME (Team, OS, Tier, Machine…), so it carries over to every page and every list with that column, and machine lists and CSV
        // downloads follow it. Kept per person in Prefs ('colFilters'): { key: {kind:'set', values:[…]} | {kind:'text', q} | {kind:'num'|'date', min, max} }.
        class ColFilter {
            // Columns that mean the same thing everywhere: a filter on them applies strictly. Any other column (Status…) only applies
            // to a list where at least one of the chosen values appears, so "Status = Open" on tasks never empties the register.
            static SYN = { machine: ['machine', 'asset', 'asset details', 'host'], team: ['team', 'owner', 'owners', 'suggested team'], os: ['os', 'operating system'],
                tier: ['tier'], priority: ['p', 'priority'], fix: ['fix', 'title', 'missed fix', 'software (qualys qid)'], service: ['service'], exposure: ['exposure'], environment: ['env', 'environment'] };
            static FACTS = ['machine', 'team', 'service', 'os', 'tier', 'exposure', 'environment'];      // known for every machine: machine lists follow these
            static NAMES = { machine: 'Machine', team: 'Team', os: 'OS', tier: 'Tier', priority: 'Priority', fix: 'Fix', service: 'Service', exposure: 'Exposure', environment: 'Environment' };
            static _c = null;
            static all() { if (!this._c) { const o = Prefs.get('colFilters', {}); this._c = (o && typeof o === 'object') ? o : {}; } return this._c; }
            static active() { return Object.keys(this.all()).length > 0; }
            static set(key, f) { const o = { ...this.all() }; if (f) o[key] = f; else delete o[key]; this._c = o; Prefs.set('colFilters', o); }
            static clear() { this._c = {}; Prefs.set('colFilters', {}); }
            static labelOf(th) { return String(th.dataset?.label || th.textContent || '').replace(/[▲▼↕⏷▾]/g, '').replace(/\(\d+\)|filtered/g, '').replace(/\s+/g, ' ').trim(); }
            static canon(label) {
                const l = String(label || '').replace(/[▲▼↕⏷▾]/g, '').replace(/\s+/g, ' ').trim().toLowerCase(); if (!l) return '';
                for (const [k, v] of Object.entries(this.SYN)) if (v.includes(l)) return k;
                return l;
            }
            static strict(key) { return key in this.SYN; }
            static name(key) { return this.NAMES[key] || key.replace(/^./, c => c.toUpperCase()); }
            static clean(t) { return String(t || '').replace(/＋💬|💬\s*[\d,]*|✎|▾ on/g, ' ').replace(/\s+/g, ' ').trim().replace(/^[^\p{L}\p{N}?]+/u, '').trim(); }     // leading symbols (◔ Planned, ✖ 3) are decoration
            // The value a cell shows, for ticking from a list: machines by their name, priorities as P1-P5, tiers as T1A / Not set.
            static value(key, text, rowName) {
                if (key === 'machine' && rowName) return rowName;
                const t = this.clean(text); let m;
                if (key === 'priority') return (m = t.match(/\bP[1-5]\b/)) ? m[0] : (t || '-');
                if (key === 'tier') return (m = t.match(/\bT[1-4][AB]?\b/)) ? m[0] : (/not set/i.test(t) || !t || t === '-' ? 'Not set' : t);
                return t.length > 90 ? t.slice(0, 90) : (t || '-');
            }
            static num(n) { return n === null || n === undefined || isNaN(n) ? null : Math.abs(n); }      // "3 d ago" sorts as a negative time: use its size
            static _tpl = null;
            static htmlText(html) { const t = this._tpl || (this._tpl = document.createElement('template')); t.innerHTML = html; return [...t.content.childNodes].map(n => n.textContent).join(' '); }
            static _rx = new Map();
            static compiled(q) { if (!this._rx.has(q)) { if (this._rx.size > 50) this._rx.clear(); this._rx.set(q, TextSearch.compile(q)); } return this._rx.get(q); }
            static dayMs(iso, end) { const d = Date.parse(iso + 'T00:00:00Z'); return isNaN(d) ? null : d + (end ? 864e5 - 1 : 0); }
            // Does one value pass a filter? vals = the ways the value can be written (a machine: short and full name).
            static pass(f, key, vals, n) {
                if (f.kind === 'set') { const S = new Set(f.values); return vals.some(v => S.has(v)) || (key === 'os' && vals.some(v => f.values.some(x => v && x && (v.startsWith(x) || x.startsWith(v))))); }
                if (f.kind === 'text') return !!TextSearch.match(this.compiled(f.q), { v: vals });
                if (f.kind === 'num' || f.kind === 'date') {
                    if (n === null) return false;
                    const lo = f.kind === 'date' ? (f.min ? this.dayMs(f.min) : null) : (f.min === '' || f.min == null ? null : +f.min);
                    const hi = f.kind === 'date' ? (f.max ? this.dayMs(f.max, true) : null) : (f.max === '' || f.max == null ? null : +f.max);
                    return (lo === null || n >= lo) && (hi === null || n <= hi);
                }
                return true;
            }
            // Which filters apply to a list, given each column's values: [{col, key, f}]
            static applicable(cols, valuesOf) {
                const F = this.all(), out = [];
                cols.forEach((key, col) => {
                    const f = key && F[key]; if (!f) return;
                    if (f.kind === 'set' && !this.strict(key)) { const vs = valuesOf(col); if (!f.values.some(v => vs.has(v))) return; }
                    out.push({ col, key, f });
                });
                return out;
            }
            static summary(key, f) {
                if (f.kind === 'set') return f.values.length <= 2 ? f.values.join(', ') : `${f.values.slice(0, 2).join(', ')} +${f.values.length - 2}`;
                if (f.kind === 'text') return `“${f.q}”`;
                const fmt = (v) => f.kind === 'date' ? EolDates.fmt(v) : fmtNum(+v);
                if (f.min !== '' && f.min != null && f.max !== '' && f.max != null) return `${fmt(f.min)} to ${fmt(f.max)}`;
                return f.min !== '' && f.min != null ? `≥ ${fmt(f.min)}` : `≤ ${fmt(f.max)}`;
            }
            // Machine lists and CSVs: the machine's own facts against the filters on Machine, Team, Service, OS, Tier, Exposure, Environment.
            static facts(r, name) {
                r = r || {}; const os = r.os || r.qualysOs || '', t = StatusEngine.tierOf(r);
                return { machine: [name, r.normalizedName, r.originalName].filter(Boolean), team: [r.owner || 'Unknown'], service: [r.service || 'Unclassified'],
                    os: [Lifecycle.osShort(os), Lifecycle.osFamily(os), os].filter(Boolean), tier: [t ? 'T' + t + StatusEngine.haOf(r) : 'Not set'], exposure: [r.exposure || 'Unknown'], environment: [r.environment || 'Production'] };
            }
            static factFilters() { const F = this.all(); return this.FACTS.filter(k => F[k] && F[k].kind !== 'num' && F[k].kind !== 'date').map(k => [k, F[k]]); }
            static machineOk(name, reg) {
                const ff = this.factFilters(); if (!ff.length) return true;
                const fx = this.facts(reg ? reg.get(name) : StorageService.peek(StorageService.KEYS.ASSET_REGISTER).find(x => x.normalizedName === name), name);
                return ff.every(([k, f]) => this.pass(f, k, fx[k], null));
            }
            // A drawn list's rows that pass its filters (by machine name, task id or QID), or null when no filter applies to it.
            static passing(tb) {
                if (!tb || !tb._cf || !tb._cf.used) return null;
                const out = new Set();
                [...tb.tBodies[0].rows].forEach(r => { if (!r.hidden) { const k = r.dataset.n || r.dataset.id || r.dataset.q; if (k) out.add(k); } });
                return out;
            }
            static tableIn(viewId, test) { return [...document.querySelectorAll('#view-' + viewId + ' table')].find(test) || null; }
        }

        // Remediation tasks: one fix on a set of assets, tracked to a due date. Server mode saves each task on its own
        // (api/tasks, with a per-task revision); local mode keeps them in this browser like everything else.
        class RemediationService {
            static STATUSES = ['Open', 'Planned', 'In progress', 'Fixed, awaiting scan', 'Verified', 'Risk accepted', 'Cancelled'];
            static OPEN = new Set(['Open', 'Planned', 'In progress', 'Fixed, awaiting scan']);
            static SLA_DEFAULT = { t1: 14, t2: 30, t3: 90, t4: 180, eolBefore: 30, eolPast: 30, other: 30 };
            static server() { return StorageService.mode === 'server'; }
            static list() { const l = StorageService.load(StorageService.KEYS.REMEDIATION); return Array.isArray(l) ? l : []; }
            static get(id) { return this.list().find(t => t.id === id) || null; }
            static put(task) {
                const l = this.list(), i = l.findIndex(t => t.id === task.id);
                if (i >= 0) l[i] = task; else l.push(task);
                StorageService.save(StorageService.KEYS.REMEDIATION, l);
            }
            // Vulnerability tasks made before 3.15 carry the finding-tier names; they are the same ranks as P1-P4.
            static prioLabel(t) {
                if (t && t.type === 'vuln' && /^(Fix now|This sprint|Scheduled|Routine)$/.test(t.priority || '') && t.priorityRank >= 1 && t.priorityRank <= 4) return 'P' + t.priorityRank;
                return (t && t.priority) || '-';
            }
            static sla() { const s = StorageService.load(StorageService.KEYS.REMEDIATION_SETTINGS); return { ...this.SLA_DEFAULT, ...((s && !Array.isArray(s) && s.sla) || {}) }; }
            static saveSla(sla) { StorageService.save(StorageService.KEYS.REMEDIATION_SETTINGS, { sla }); }
            static me() { return (StorageService.me && !StorageService.me.open && StorageService.me.user) || ''; }

            static async refresh() {
                if (!this.server()) return this.list();
                const r = await fetch('api/tasks', { cache: 'no-store' });
                if (!r.ok) throw new Error('Could not load the tasks (' + r.status + ')');
                this._lastRefresh = Date.now();
                const l = await r.json();
                StorageService.save(StorageService.KEYS.REMEDIATION, l);
                return l;
            }
            // Pick up other people's task changes now and then (pages that only show "tracked" markers).
            static _lastRefresh = 0;
            static async refreshQuiet(maxAgeMs = 20000) {
                if (!this.server() || Date.now() - this._lastRefresh < maxAgeMs) return;
                this._lastRefresh = Date.now();
                try { await this.refresh(); } catch (e) { /* keep the cached list */ }
            }
            static _people = null;
            static async people() {
                if (!this.server()) return [];
                if (this._people) return this._people;
                const r = await fetch('api/people', { cache: 'no-store' });
                this._people = r.ok ? (await r.json()).map(p => p.username) : [];
                return this._people;
            }
            static async _json(r) { let j = {}; try { j = await r.json(); } catch (e) {} return j; }

            // tasks: [{...fields, comment}] -> the created tasks with their ids
            static async create(tasks) {
                if (this.server()) {
                    const r = await fetch('api/tasks', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tasks }) });
                    const j = await this._json(r);
                    if (!r.ok) throw new Error(j.detail || j.error || ('server answered ' + r.status));
                    j.tasks.forEach(t => this.put(t));
                    return j.tasks;
                }
                const l = this.list(), now = new Date().toISOString();
                let n = Math.max(0, ...l.map(t => parseInt(String(t.id).split('-')[1]) || 0));
                const out = tasks.map(raw => {
                    const { comment, ...t } = raw;
                    n++;
                    return { ...t, id: 'TASK-' + String(n).padStart(4, '0'), rev: 1, createdAt: now, createdBy: '', updatedAt: now, updatedBy: '',
                        closedAt: this.OPEN.has(t.status) ? '' : now, comments: comment && comment.trim() ? [{ at: now, by: '', text: comment.trim() }] : [] };
                });
                StorageService.save(StorageService.KEYS.REMEDIATION, [...l, ...out]);
                return out;
            }
            // Save one task. On a clash the server's copy replaces ours and an error with .conflict is thrown.
            static async update(task, comment = '') {
                if (this.server()) {
                    const r = await fetch('api/tasks/' + encodeURIComponent(task.id), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ baseRev: task.rev, task, comment }) });
                    const j = await this._json(r);
                    if (r.status === 409) { this.put(j.task); const e = new Error(`${task.id} was changed by ${j.task.updatedBy || 'someone else'} meanwhile; their version is shown now. Repeat your change.`); e.conflict = true; throw e; }
                    if (!r.ok) throw new Error(j.detail || j.error || ('server answered ' + r.status));
                    this.put(j.task);
                    return j.task;
                }
                const old = this.get(task.id) || {}, now = new Date().toISOString();
                const t = { ...task, rev: (old.rev || 0) + 1, updatedAt: now, comments: [...(old.comments || []), ...(comment.trim() ? [{ at: now, by: '', text: comment.trim() }] : [])],
                    closedAt: this.OPEN.has(task.status) ? '' : (old.closedAt || now) };
                this.put(t);
                return t;
            }
            static async comment(id, text) {
                if (this.server()) {
                    const r = await fetch('api/tasks/' + encodeURIComponent(id) + '/comments', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text }) });
                    const j = await this._json(r);
                    if (!r.ok) throw new Error(j.detail || j.error || ('server answered ' + r.status));
                    this.put(j.task);
                    return j.task;
                }
                const t = this.get(id);
                return this.update(t, text);
            }

            // Due dates from the deadline rules. vuln: tier 1-4; eol: the security-fix date (or true = already ended).
            static addDays(n) { const d = new Date(); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); }
            static dueFor({ type, tier, secEnd, due }) {
                const s = this.sla();
                if (type === 'vuln' && due) return due;                     // from the findings' own due dates (StatusEngine.taskSpec)
                if (secEnd === 'none') return this.addDays(s.t4);          // e.g. hardware at end of sale: still supported
                if (type === 'vuln') return this.addDays(s['t' + (tier || 4)] || s.t4);
                if (type === 'eol') {
                    if (typeof secEnd === 'string' && EolDates.days(secEnd) > 0) {
                        const d = new Date(secEnd + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() - s.eolBefore);
                        const iso = d.toISOString().slice(0, 10);
                        return EolDates.days(iso) >= 7 ? iso : secEnd;      // ending very soon: the end date itself
                    }
                    return this.addDays(s.eolPast);
                }
                return this.addDays(s.other);
            }
            static isOpen(t) { return this.OPEN.has(t.status); }
            static overdue(t) { return this.isOpen(t) && t.due && EolDates.days(t.due) < 0; }
            // v4.29: a machine leaves a task when its team changes (reclassified). It is not deleted: the task lists it under
            // "now in another team", and it comes back if its team is changed back. Compared with the team it had when it was
            // added (a.team, v4.29 on); older tasks did not record that, so with the task's own team.
            static _own = null;
            static regRec(name) {
                if (!this._own || this._own.rev !== StorageService.rev) this._own = { rev: StorageService.rev, m: new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r])) };
                return this._own.m.get(name);
            }
            static gone(t, a) {
                if (!a || a.state === 'moved' || a.state === 'excluded') return false;
                if (this.regRec(a.name)?.status === 'Retired') return true;           // v4.30: decommissioned
                const was = a.team || (t && t.team) || '';
                if (!was || (!a.team && was === 'Unknown')) return false;
                const r = this.regRec(a.name);
                return !!(r && r.owner && r.owner !== was);
            }
            static counts(t, a) { return a.state !== 'moved' && a.state !== 'excluded' && !this.gone(t, a); }
            static progress(t) {
                const live = (t.assets || []).filter(a => this.counts(t, a));
                const done = live.filter(a => a.state === 'fixed' || a.state === 'verified').length;
                return { done, total: live.length, verified: live.filter(a => a.state === 'verified').length, gone: (t.assets || []).filter(a => this.gone(t, a)).length };
            }
            // Open tasks already covering this fix, by asset name -> task id.
            static trackedAssets(kind, key) {
                const m = new Map();
                this.list().filter(t => this.isOpen(t) && t.source?.kind === kind && t.source?.key === key)
                    .forEach(t => (t.assets || []).forEach(a => { if (this.counts(t, a)) m.set(a.name, t.id); }));
                return m;
            }
            static statusBadge(st) {
                const map = { 'Open': ['○', 'bg-gray-100 text-gray-800 border-gray-300'], 'Planned': ['◔', 'bg-blue-50 text-blue-800 border-blue-300'], 'In progress': ['◑', 'bg-indigo-50 text-indigo-800 border-indigo-300'],
                    'Fixed, awaiting scan': ['◕', 'bg-teal-50 text-teal-800 border-teal-300'], 'Verified': ['✔', 'bg-green-100 text-green-800 border-green-400'], 'Risk accepted': ['⚖', 'bg-purple-50 text-purple-800 border-purple-300'], 'Cancelled': ['✕', 'bg-gray-50 text-gray-500 border-gray-300'] };
                const [sym, cls] = map[st] || ['?', 'bg-gray-100 text-gray-700 border-gray-300'];
                return `<span class="inline-block px-1.5 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${cls}">${sym} ${esc(st)}</span>`;
            }
            static dueCell(t) {
                if (!t.due) return '<span class="text-gray-400">-</span>';
                const d = EolDates.days(t.due), open = this.isOpen(t);
                const when = EolDates.fmt(t.due);
                if (open && d < 0) return `<span class="text-red-700 font-bold whitespace-nowrap">⚠ Overdue</span><div class="text-[10px] text-red-700">${esc(when)} · ${fmtNum(-d)} d late</div>`;
                if (open && d <= 14) return `<span class="text-amber-800 font-semibold whitespace-nowrap">${esc(when)}</span><div class="text-[10px] text-amber-800">in ${fmtNum(d)} d</div>`;
                return `<span class="whitespace-nowrap">${esc(when)}</span>`;
            }
        }

        // ---- Comments on machines and on findings (v4.26). One record per comment in gov_asset_notes:
        // {id, asset, qid ('' = the machine), text, at, by, rev, editedAt, editedBy, hist[{text, at, by}], deleted...}.
        // Server mode: saved one at a time through api/notes, stamped with the signed-in user, in the activity log.
        // Local mode (no server, the demo): kept in this browser like everything else.
        class AssetNotes {
            static KEY = 'gov_asset_notes';
            static server() { return StorageService.mode === 'server'; }
            static all() { const l = StorageService.peek(this.KEY); return Array.isArray(l) ? l : []; }
            static _ix = null;
            static index() {
                if (this._ix && this._ix.rev === StorageService.rev) return this._ix;
                const byAsset = new Map(), byFinding = new Map();
                this.all().forEach(n => {
                    if (n.deleted) return;
                    (byAsset.get(n.asset) || byAsset.set(n.asset, []).get(n.asset)).push(n);
                    if (n.qid) { const k = n.asset + '|' + n.qid; (byFinding.get(k) || byFinding.set(k, []).get(k)).push(n); }
                });
                return (this._ix = { rev: StorageService.rev, byAsset, byFinding });
            }
            static forAsset(asset) { return this.index().byAsset.get(asset) || []; }                       // the machine's own + its findings'
            static forFinding(asset, qid) { return this.index().byFinding.get(asset + '|' + qid) || []; }
            static count(asset) { return this.forAsset(asset).length; }
            static texts(asset) { const l = this.forAsset(asset); return l.length ? l.map(n => n.text) : undefined; }
            static me() { return (StorageService.me && !StorageService.me.open && StorageService.me.user) || ''; }
            static canWrite() { return !StorageService.me || StorageService.me.role !== 'viewer'; }
            static canDelete(n) { const m = StorageService.me; return !m || m.open || m.role === 'admin' || (m.role !== 'viewer' && n.by === m.user); }
            static who(by) { return by || (Demo.ON ? 'demo user' : 'you (this browser)'); }
            static put(note) {
                const l = StorageService.load(this.KEY), list = Array.isArray(l) ? l : [], i = list.findIndex(x => x.id === note.id);
                if (i >= 0) list[i] = note; else list.push(note);
                StorageService.save(this.KEY, list);
            }
            static _last = 0;
            static async refresh(maxAgeMs = 0) {
                if (!this.server() || Date.now() - this._last < maxAgeMs) return false;
                this._last = Date.now();
                // saved only when something changed: a save makes every page's cached data stale (StorageService.rev)
                try { const r = await fetch('api/notes', { cache: 'no-store' }); if (!r.ok) return false; const l = await r.json(); if (JSON.stringify(l) === JSON.stringify(this.all())) return false; StorageService.save(this.KEY, l); return true; } catch (e) { return false; }
            }
            static async _send(url, method, body) {
                const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
                let j = {}; try { j = await r.json(); } catch (e) { }
                if (r.status === 409 && j.note) { this.put(j.note); const e = new Error(`Someone else changed that comment meanwhile (${this.who(j.note.editedBy || j.note.by)}); their version is shown now. Repeat your change.`); e.conflict = true; throw e; }
                if (!r.ok) throw new Error(j.detail || j.error || ('server answered ' + r.status));
                this.put(j.note);
                return j.note;
            }
            static async add(asset, qid, text) {
                text = String(text || '').trim(); if (!text) throw new Error('Write something first');
                if (this.server()) return this._send('api/notes', 'POST', { asset, qid: qid || '', text });
                const l = this.all(), n = Math.max(0, ...l.map(x => parseInt(String(x.id).split('-')[1]) || 0)) + 1;
                const note = { id: 'N-' + String(n).padStart(6, '0'), asset, qid: qid || '', text, at: new Date().toISOString(), by: this.me(), rev: 1 };
                this.put(note); return note;
            }
            static async edit(note, text) {
                text = String(text || '').trim(); if (!text) throw new Error('Write something first');
                if (this.server()) return this._send('api/notes/' + encodeURIComponent(note.id), 'PUT', { text, baseRev: note.rev });
                if (text === note.text) return note;
                const now = new Date().toISOString();
                const n = { ...note, hist: [...(note.hist || []), { text: note.text, at: note.editedAt || note.at, by: note.editedBy || note.by }], text, editedAt: now, editedBy: this.me(), rev: (note.rev || 0) + 1 };
                this.put(n); return n;
            }
            static async remove(note) {
                if (this.server()) return this._send('api/notes/' + encodeURIComponent(note.id) + '/delete', 'POST', {});
                const n = { ...note, deleted: true, deletedAt: new Date().toISOString(), deletedBy: this.me(), rev: (note.rev || 0) + 1 };
                this.put(n); return n;
            }
            static when(iso) {
                const d = new Date(iso); if (isNaN(d)) return '';
                return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) + ' ' + d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
            }
            // The 💬 marker: a symbol AND a number (never colour alone).
            static icon(n, title, js, extraCls = '') {
                return `<button type="button" class="note-icon print-hide inline-flex items-center gap-0.5 ml-1 px-1 rounded border border-slate-300 bg-white text-[11px] font-semibold text-slate-700 hover:bg-indigo-50 hover:border-indigo-400 ${extraCls}" title="${esc(title)}" aria-label="${esc(title)}" onclick="event.stopPropagation(); event.preventDefault(); ${js}">💬 ${fmtNum(n)}</button>`;
            }
        }

        // Step 2: imports check tracked assets. A finding counts as gone only when the export could have shown it:
        // the asset is in the file, the file is not cut off (Qualys row caps), the asset's own rows are below the
        // per-asset cap, and the QID appears somewhere in the file (filtered exports leave whole QIDs out).
        // An explicit Qualys "Fixed" row always counts. Asset exports check OS and hardware tasks the same way.
        class RemediationVerifier {
            static PER_ASSET_CAP = 495;          // Qualys exports at most 500 detections per asset
            static ACTIVE = (st) => !/^fixed$/i.test(String(st || '').trim());
            // What has to change for this asset to be done. Older tasks have no per-asset targets: derive them.
            static reasons(t, a) {
                if (a.chk && Object.keys(a.chk).length) return a.chk;
                const src = t.source || {};
                if (src.kind === 'os') return { os: src.match || src.key };
                if (src.kind === 'hw') return { hw: src.match || src.key };
                if (['qid', 'family', 'eolsw', 'cve'].includes(src.kind) && (src.qids || []).length) return { qids: src.qids };
                return {};
            }
            static live(a, t) { return RemediationService.counts(t, a); }      // v4.29: a reclassified machine no longer counts

            // results: Map(assetName -> { key: 'qids'|'os'|'hw', ok: bool, note, last }) per task asset. Saves changed tasks.
            static async apply(judge, label) {
                try { await RemediationService.refresh(); } catch (e) { /* use what we have */ }
                const sum = { checked: 0, verified: 0, reopened: 0, stillFound: 0, noProof: 0, closed: [], reopenedTasks: [], errors: [] };
                const now = new Date().toISOString();
                for (const t0 of RemediationService.list()) {
                    if (!(RemediationService.isOpen(t0) || t0.status === 'Verified')) continue;      // risk accepted / cancelled: leave alone
                    const t = structuredClone(t0);
                    let changed = false, back = false;
                    const notes = [];
                    for (const a of t.assets || []) {
                        if (!this.live(a, t)) continue;
                        const why = this.reasons(t, a);
                        const verdicts = judge(t, a, why);           // [{key, ok|null, note, last}]  ok null = no proof either way
                        if (!verdicts.length) continue;
                        a.ok = { ...(a.ok || {}) };
                        let any = false;
                        for (const v of verdicts) {
                            if (v.ok === null) { sum.noProof++; continue; }
                            any = true; sum.checked++;
                            a.ok[v.key] = v.ok;
                            if (!v.ok) {
                                if (a.state === 'verified') { a.state = 'open'; a.at = now; a.by = 'import'; a.note = v.note; sum.reopened++; changed = true; notes.push(`${a.name}: ${v.note}`); }
                                else if (a.state === 'fixed' && (!v.last || !a.at || new Date(v.last) > new Date(a.at))) { a.state = 'open'; a.at = now; a.by = 'import'; a.note = v.note + ' (it was marked fixed)'; sum.stillFound++; changed = true; back = true; notes.push(`${a.name}: ${a.note}`); }
                                else if (a.note !== v.note) { a.note = v.note; changed = true; }
                            }
                        }
                        if (!any) continue;
                        const keys = Object.keys(why);
                        const done = keys.length && keys.every(k => a.ok[k] === true);
                        if (done && a.state !== 'verified') { a.state = 'verified'; a.at = now; a.by = 'import'; a.note = verdicts.map(v => v.note).filter(Boolean).join('; '); sum.verified++; changed = true; }
                    }
                    if (!changed) continue;
                    const live = t.assets.filter(a => this.live(a, t));
                    let comment = '';
                    if (live.length && live.every(a => a.state === 'verified') && t.status !== 'Verified') {
                        t.status = 'Verified'; t.reopened = false; sum.closed.push(t.id);
                        comment = `Closed automatically: all ${live.length} asset${live.length === 1 ? '' : 's'} verified by ${label}.`;
                    } else if ((t.status === 'Verified' && live.some(a => a.state !== 'verified')) || (t.status === 'Fixed, awaiting scan' && back)) {
                        t.status = 'Open'; t.reopened = true; sum.reopenedTasks.push(t.id);
                        comment = `Reopened automatically by ${label}: ${notes.slice(0, 5).join('; ')}${notes.length > 5 ? '…' : ''}`;
                    } else if (notes.length) {
                        comment = `${label}: ${notes.slice(0, 5).join('; ')}${notes.length > 5 ? '…' : ''}`;
                    }
                    t.lastCheck = `${label} · ${new Date(now).toLocaleDateString('en-GB')}`;
                    try { await RemediationService.update(t, comment); }
                    catch (e) { sum.errors.push(`${t.id}: ${e.message}`); }
                }
                return sum;
            }

            // After a vulnerability export: dets = this file's detections, matched = assets in the file, assetRows = detections per asset.
            static fromVulnImport({ label, truncated, complete = false, dets, matched, assetRows, qidsInFile }) {
                const by = new Map();
                dets.forEach(d => {
                    let m = by.get(d.asset); if (!m) by.set(d.asset, m = new Map());
                    const q = String(d.qid), cur = m.get(q) || { active: false, fixed: false, last: '' };
                    if (this.ACTIVE(d.status)) cur.active = true; else cur.fixed = true;
                    if (d.last && (!cur.last || new Date(d.last) > new Date(cur.last))) cur.last = d.last;
                    m.set(q, cur);
                });
                return this.apply((t, a, why) => {
                    if (!(why.qids || []).length || !matched.has(a.name)) return [];
                    const rows = why.qids.map(q => by.get(a.name)?.get(String(q))).filter(Boolean);
                    const act = rows.filter(r => r.active);
                    if (act.length) return [{ key: 'qids', ok: false, note: `still detected in ${label}`, last: act.map(r => r.last).sort().pop() }];
                    if (rows.some(r => r.fixed)) return [{ key: 'qids', ok: true, note: `Qualys reports it Fixed (${label})` }];
                    // A complete source (Qualys API sync of scanned hosts) has no caps or QID filters: absence is proof.
                    if (!complete && (truncated || (assetRows.get(a.name) || 0) >= this.PER_ASSET_CAP || !why.qids.some(q => qidsInFile.has(String(q))))) return [{ key: 'qids', ok: null }];
                    return [{ key: 'qids', ok: true, note: `not detected in ${label}` }];
                }, label);
            }

            // After an asset export: names = assets in the file; reg = register after the import.
            static fromAssetImport({ label, names, reg }) {
                return this.apply((t, a, why) => {
                    if (!(why.os || why.hw) || !names.has(a.name)) return [];
                    const r = reg.get(a.name); if (!r) return [];
                    const out = [];
                    if (why.os) {
                        const fam = Lifecycle.osFamily(r.os);
                        out.push(fam === why.os ? { key: 'os', ok: false, note: `still runs ${fam} (${label})` } : { key: 'os', ok: true, note: `OS now ${fam}${r.osOverride ? ' (edited in the register)' : ''}` });
                    }
                    if (why.hw) {
                        if (!r.hardwareName) out.push({ key: 'hw', ok: null });
                        else out.push(r.hardwareName === why.hw ? { key: 'hw', ok: false, note: `still ${why.hw} (${label})` } : { key: 'hw', ok: true, note: `hardware now ${r.hardwareName}` });
                    }
                    return out;
                }, label);
            }

            static summaryText(s) {
                if (!s) return '';
                const parts = [];
                if (s.verified) parts.push(`${s.verified} asset${s.verified === 1 ? '' : 's'} verified`);
                if (s.closed.length) parts.push(`closed ${s.closed.join(', ')}`);
                if (s.reopened) parts.push(`${s.reopened} came back`);
                if (s.reopenedTasks.length) parts.push(`reopened ${s.reopenedTasks.join(', ')}`);
                if (s.stillFound) parts.push(`${s.stillFound} marked fixed but still detected`);
                if (s.noProof) parts.push(`${s.noProof} not provable from this export (capped, filtered or not in it)`);
                if (s.errors.length) parts.push(`not saved: ${s.errors.join('; ')}`);
                return parts.length ? 'Remediation: ' + parts.join(' · ') : '';
            }

            // Open tasks indexed for the "tracked" markers.
            static index() {
                const byKey = new Map(), byQid = new Map(), byAsset = new Map();
                RemediationService.list().filter(t => RemediationService.isOpen(t)).forEach(t => {
                    const k = (t.source?.kind || '') + '|' + (t.source?.key || '');
                    if (!byKey.has(k)) byKey.set(k, []); byKey.get(k).push(t);
                    (t.source?.qids || []).forEach(q => { if (!byQid.has(q)) byQid.set(q, []); byQid.get(q).push(t); });
                    (t.assets || []).forEach(a => { if (!this.live(a, t)) return; if (!byAsset.has(a.name)) byAsset.set(a.name, []); byAsset.get(a.name).push(t); });
                });
                return { byKey, byQid, byAsset };
            }
            // Chip for a row: tasks covering it, how many of its assets they cover.
            static chip(tasks, assetNames) {
                const uniq = [...new Map((tasks || []).map(t => [t.id, t])).values()];
                if (!uniq.length) return '';
                const names = assetNames ? new Set(assetNames) : null;
                const covered = names ? new Set(uniq.flatMap(t => (t.assets || []).filter(a => this.live(a, t) && names.has(a.name)).map(a => a.name))).size : 0;
                const t = uniq[0], over = RemediationService.overdue(t);
                const tip = uniq.map(x => `${x.id} · ${x.status} · due ${x.due || '-'}${x.assignee ? ' · ' + x.assignee : ''}`).join('\n') + (names ? `\n${covered} of ${names.size} assets tracked` : '');
                return `<button class="text-[10px] font-semibold rounded border px-1 py-0.5 whitespace-nowrap ${over ? 'border-red-400 text-red-800 bg-red-50' : 'border-teal-400 text-teal-800 bg-teal-50'}" data-id="${esc(t.id)}" onclick="event.stopPropagation(); app.openTask(this.dataset.id)" title="${esc(tip)}">${over ? '⚠' : '✓'} ${esc(t.id)}${uniq.length > 1 ? ' +' + (uniq.length - 1) : ''}${names && covered < names.size ? ` <span class="font-normal">${covered}/${names.size}</span>` : ''}</button>`;
            }
        }

        // Step 3: remediation figures for the Dashboard and the Team Risk Report.
        class RemediationStats {
            static monthKey(d) { return String(d || '').slice(0, 7); }
            static compute(tasks, team = 'ALL') {
                const T = tasks.filter(t => team === 'ALL' || (t.team || 'Unknown') === team);
                const S = RemediationService, today = new Date().toISOString().slice(0, 10), month = today.slice(0, 7);
                const open = T.filter(t => S.isOpen(t));
                const verified = T.filter(t => t.status === 'Verified' && t.closedAt);
                const since90 = new Date(Date.now() - 90 * 86400000).toISOString();
                const recent = verified.filter(t => t.closedAt >= since90 && t.due);
                const onTime = recent.filter(t => t.closedAt.slice(0, 10) <= t.due).length;
                const days = verified.filter(t => t.createdAt).map(t => (new Date(t.closedAt) - new Date(t.createdAt)) / 86400000);
                // last 6 months: created, verified, open at the end of the month
                const months = [];
                const d0 = new Date(); d0.setUTCDate(1);
                for (let i = 5; i >= 0; i--) {
                    const d = new Date(Date.UTC(d0.getUTCFullYear(), d0.getUTCMonth() - i, 1));
                    const key = d.toISOString().slice(0, 7), end = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)).toISOString();
                    months.push({ key, label: d.toLocaleDateString('en-GB', { month: 'short', timeZone: 'UTC' }),
                        created: T.filter(t => this.monthKey(t.createdAt) === key).length,
                        verified: verified.filter(t => this.monthKey(t.closedAt) === key).length,
                        openEnd: T.filter(t => t.createdAt && t.createdAt < end && !(t.closedAt && !S.isOpen(t) && t.closedAt < end)).length });
                }
                const teams = new Map();
                T.forEach(t => {
                    const k = t.team || 'Unknown';
                    if (!teams.has(k)) teams.set(k, { team: k, open: 0, overdue: 0, verified90: 0, onTime: 0, rec: 0, assetsOpen: 0 });
                    const e = teams.get(k);
                    if (S.isOpen(t)) { e.open++; const p = S.progress(t); e.assetsOpen += p.total - p.done; }
                    if (S.overdue(t)) e.overdue++;
                    if (t.status === 'Verified' && t.closedAt >= since90) { e.verified90++; if (t.due) { e.rec++; if (t.closedAt.slice(0, 10) <= t.due) e.onTime++; } }
                });
                return {
                    team, total: T.length, open: open.length, overdue: open.filter(t => S.overdue(t)).length,
                    dueSoon: open.filter(t => t.due && EolDates.days(t.due) >= 0 && EolDates.days(t.due) <= 14).length,
                    awaiting: open.filter(t => t.status === 'Fixed, awaiting scan').length,
                    reopened: open.filter(t => t.reopened).length,
                    verifiedMonth: verified.filter(t => this.monthKey(t.closedAt) === month).length,
                    onTimePct: recent.length ? Math.round(onTime / recent.length * 100) : null, onTimeN: recent.length,
                    medianDays: days.length ? Math.round(days.sort((a, b) => a - b)[Math.floor(days.length / 2)]) : null,
                    assetsOpen: open.reduce((n, t) => { const p = S.progress(t); return n + p.total - p.done; }, 0),
                    months, teams: [...teams.values()].sort((a, b) => b.overdue - a.overdue || b.open - a.open),
                    topOverdue: open.filter(t => S.overdue(t)).sort((a, b) => String(a.due).localeCompare(String(b.due))).slice(0, 5)
                };
            }

            // Grouped bars: created (solid) vs verified (hatched), one axis (tasks), labels + legend + <title> tooltips.
            static _n = 0;
            static chart(months) {
                const pid = 'rem-hatch-' + (++this._n);      // own pattern id: two charts (dashboard + report) must not share one
                const W = 520, H = 170, pl = 28, pb = 22, pt = 14, cw = (W - pl - 6) / months.length, bw = Math.min(18, cw / 3);
                const max = Math.max(1, ...months.flatMap(m => [m.created, m.verified]));
                const y = (v) => pt + (H - pt - pb) * (1 - v / max);
                const step = max <= 5 ? 1 : Math.ceil(max / 4);
                let grid = '';
                for (let v = 0; v <= max; v += step) grid += `<line x1="${pl}" x2="${W - 4}" y1="${y(v)}" y2="${y(v)}" stroke="var(--rem-grid,#e5e7eb)" stroke-width="1"/><text x="${pl - 4}" y="${y(v) + 3}" text-anchor="end" font-size="9" fill="#6b7280">${v}</text>`;
                const bar = (x, v, kind, m) => {
                    const top = y(v), h = Math.max(0, H - pb - top), r = Math.min(4, h / 2);
                    const path = h ? `M${x},${H - pb} V${top + r} Q${x},${top} ${x + r},${top} H${x + bw - r} Q${x + bw},${top} ${x + bw},${top + r} V${H - pb} Z` : '';
                    const fill = kind === 'created' ? '#334155' : `url(#${pid})`;
                    return `<g><title>${m.label}: ${v} ${kind === 'created' ? 'created' : 'verified (closed)'}</title>${path ? `<path d="${path}" fill="${fill}" stroke="${kind === 'created' ? '#334155' : '#0f766e'}" stroke-width="${kind === 'created' ? 0 : 1.5}"/>` : ''}<rect x="${x - 2}" y="${pt}" width="${bw + 4}" height="${H - pt - pb}" fill="transparent"/>${v ? `<text x="${x + bw / 2}" y="${top - 3}" text-anchor="middle" font-size="9" fill="#374151">${v}</text>` : ''}</g>`;
                };
                const bars = months.map((m, i) => {
                    const x0 = pl + i * cw + (cw - 2 * bw - 2) / 2;
                    return bar(x0, m.created, 'created', m) + bar(x0 + bw + 2, m.verified, 'verified', m) + `<text x="${pl + i * cw + cw / 2}" y="${H - 6}" text-anchor="middle" font-size="10" fill="#6b7280">${m.label}</text>`;
                }).join('');
                return `<svg viewBox="0 0 ${W} ${H}" class="w-full max-w-xl h-auto" role="img" aria-label="Tasks created and verified per month">
                    <defs><pattern id="${pid}" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="5" height="5" fill="#ccfbf1"/><line x1="0" y1="0" x2="0" y2="5" stroke="#0f766e" stroke-width="2"/></pattern></defs>
                    ${grid}<line x1="${pl}" x2="${W - 4}" y1="${H - pb}" y2="${H - pb}" stroke="#9ca3af"/>${bars}</svg>
                    <div class="flex gap-4 text-xs text-gray-700 mt-1"><span class="flex items-center gap-1"><svg width="14" height="10"><rect width="14" height="10" rx="2" fill="#334155"/></svg> Created (solid)</span><span class="flex items-center gap-1"><svg width="14" height="10"><rect width="14" height="10" rx="2" fill="url(#${pid})" stroke="#0f766e" stroke-width="1.5"/></svg> Verified / closed (striped)</span></div>`;
            }

            static html(st, { compact = false } = {}) {
                if (!st.total) return `<p class="text-sm text-gray-500 italic">No remediation tasks${st.team !== 'ALL' ? ' for ' + esc(st.team) : ''} yet. Create them with ＋ Track in Vuln Management, Inspect or the End of Life Report.</p>`;
                const tile = (label, v, sub, cls, act) => `<${act ? 'button type="button" onclick="' + act + '"' : 'div'} class="text-left p-3 rounded border ${cls} ${act ? 'hover:ring-2 hover:ring-slate-400' : ''}"><p class="text-[10px] uppercase font-semibold text-gray-500">${label}</p><p class="text-2xl font-bold text-gray-900">${v}</p><p class="text-[11px] text-gray-500">${sub}</p></${act ? 'button' : 'div'}>`;
                const go = (k) => compact ? '' : `app.switchView('remediation'); app.remTile('${k}')`;
                const tiles = `<div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
                    ${tile('Open tasks', fmtNum(st.open), `${fmtNum(st.assetsOpen)} assets still to fix`, 'bg-white', go('open'))}
                    ${tile('⚠ Overdue', fmtNum(st.overdue), st.open ? `${Math.round(st.overdue / st.open * 100)}% of open tasks` : 'none open', st.overdue ? 'bg-red-50 border-red-300' : 'bg-white', go('overdue'))}
                    ${tile('Due in 14 days', fmtNum(st.dueSoon), 'open, due soon', st.dueSoon ? 'bg-amber-50 border-amber-300' : 'bg-white', go('soon'))}
                    ${tile('⚠ Reopened', fmtNum(st.reopened), 'finding came back after fixing', st.reopened ? 'bg-red-50 border-red-300' : 'bg-white', '')}
                    ${tile('✔ Verified this month', fmtNum(st.verifiedMonth), `${fmtNum(st.awaiting)} fixed, awaiting scan`, 'bg-green-50 border-green-300', go('closed'))}
                    ${tile('Closed on time', st.onTimePct === null ? '-' : st.onTimePct + '%', st.onTimeN ? `of ${fmtNum(st.onTimeN)} verified in 90 days${st.medianDays !== null ? ` · median ${st.medianDays} d to close` : ''}` : 'nothing verified in 90 days', 'bg-white', '')}
                </div>`;
                const tableMonths = `<table class="text-xs mt-2"><thead class="text-gray-500"><tr><th class="pr-3 text-left font-semibold">Month</th>${st.months.map(m => `<th class="px-2 font-semibold">${m.label}</th>`).join('')}</tr></thead><tbody>
                    <tr><td class="pr-3 text-gray-600">Created</td>${st.months.map(m => `<td class="px-2 text-center font-mono">${m.created}</td>`).join('')}</tr>
                    <tr><td class="pr-3 text-gray-600">Verified</td>${st.months.map(m => `<td class="px-2 text-center font-mono">${m.verified}</td>`).join('')}</tr>
                    <tr><td class="pr-3 text-gray-600">Open at month end</td>${st.months.map(m => `<td class="px-2 text-center font-mono">${m.openEnd}</td>`).join('')}</tr></tbody></table>`;
                const teams = st.team === 'ALL' ? `<table class="min-w-full text-sm"><thead class="text-xs text-gray-500 bg-gray-50"><tr><th class="px-2 py-1.5 text-left">Team</th><th class="px-2 py-1.5 text-right">Open</th><th class="px-2 py-1.5 text-right">Overdue</th><th class="px-2 py-1.5 text-right">Assets to fix</th><th class="px-2 py-1.5 text-right">Verified (90 d)</th><th class="px-2 py-1.5 text-right">On time</th></tr></thead><tbody class="divide-y">
                    ${st.teams.map(e => `<tr><td class="px-2 py-1.5 font-medium">${esc(e.team)}</td><td class="px-2 py-1.5 text-right font-mono">${fmtNum(e.open)}</td><td class="px-2 py-1.5 text-right font-mono ${e.overdue ? 'text-red-700 font-bold' : 'text-gray-400'}">${e.overdue ? '⚠ ' : ''}${fmtNum(e.overdue)}</td><td class="px-2 py-1.5 text-right font-mono">${fmtNum(e.assetsOpen)}</td><td class="px-2 py-1.5 text-right font-mono">${fmtNum(e.verified90)}</td><td class="px-2 py-1.5 text-right font-mono">${e.rec ? Math.round(e.onTime / e.rec * 100) + '%' : '-'}</td></tr>`).join('')}</tbody></table>` : '';
                const overdue = st.topOverdue.length ? `<div><h5 class="text-sm font-semibold text-gray-700 mb-1">Most overdue</h5><ul class="text-sm divide-y border rounded">${st.topOverdue.map(t => `<li class="px-3 py-1.5 flex justify-between gap-3 ${compact ? '' : 'cursor-pointer hover:bg-blue-50'}" ${compact ? '' : `data-id="${esc(t.id)}" onclick="app.openTask(this.dataset.id)"`}><span><span class="font-mono text-xs text-gray-500">${esc(t.id)}</span> ${esc(t.title)} <span class="text-xs text-gray-500">· ${esc(t.team || '-')}${t.assignee ? ' · ' + esc(t.assignee) : ''}</span></span><span class="text-xs text-red-700 font-semibold whitespace-nowrap">⚠ ${fmtNum(-EolDates.days(t.due))} d late</span></li>`).join('')}</ul></div>` : '';
                return `${tiles}
                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-4">
                        <div><h5 class="text-sm font-semibold text-gray-700 mb-1">Tasks per month <span class="font-normal text-gray-400">(last 6 months)</span></h5>${this.chart(st.months)}${tableMonths}</div>
                        <div class="space-y-4">${teams}${overdue}</div>
                    </div>`;
            }
        }

        // Automox (server mode only): read-only device + patch data that the server syncs (server/automox.py).
        // The API key never reaches the page; /api/automox/status only says whether it is set.
        class AutomoxService {
            static STALE_DAYS = 7;
            static status = null;
            static data = null;
            static _m = null;
            static _loading = null;
            static on() { return Demo.api(); }
            static time(s) { if (!s) return 0; const t = Date.parse(String(s).replace(/([+-]\d\d)(\d\d)$/, '$1:$2')); return isNaN(t) ? 0 : t; }
            static ago(s) {
                const t = this.time(s); if (!t) return 'never';
                const d = (Date.now() - t) / 864e5;
                return d < 1 / 24 ? 'just now' : d < 1 ? Math.round(d * 24) + ' h ago' : Math.round(d) + ' d ago';
            }
            static stale(dev) { const t = this.time(dev?.lastSeen); return !t || Demo.now() - t > this.STALE_DAYS * 864e5; }

            static async loadStatus() {
                if (!this.on()) return null;
                try { const r = await fetch('api/automox/status', { cache: 'no-store' }); this.status = r.ok ? await r.json() : null; }
                catch (e) { this.status = null; }
                return this.status;
            }
            // Status + data, once per page load unless forced.
            static async ensure(force = false) {
                if (!this.on()) return null;
                if (this.data && !force) return this.data;
                if (this._loading && !force) return this._loading;
                this._loading = (async () => {
                    await this.loadStatus();
                    if (!this.status?.configured) { this.data = null; return null; }
                    const r = await fetch('api/automox/data', { cache: 'no-store' });
                    if (!r.ok) throw new Error('Could not load the Automox data (' + r.status + ')');
                    this.data = this.index(await r.json());
                    this._m = null;
                    return this.data;
                })().finally(() => { this._loading = null; });
                return this._loading;
            }
            static index(raw) {
                const byId = new Map(), pendBy = new Map(), pendCve = new Map(), instCve = new Map();
                (raw.devices || []).forEach(d => { d.sev = { critical: 0, high: 0, medium: 0, low: 0, other: 0 }; d.kev = 0; d.cvePkgs = 0; byId.set(String(d.id), d); });
                const push = (m, k, v) => { let a = m.get(k); if (!a) m.set(k, a = []); a.push(v); };
                const cveMap = (m, dev, p) => { let x = m.get(dev); if (!x) m.set(dev, x = new Map()); p.cves.forEach(c => { if (!x.has(c)) x.set(c, []); x.get(c).push(p); }); };
                (raw.pending || []).forEach(p => {
                    const d = byId.get(String(p.d)); if (!d || p.ignored) return;      // an ignored patch is not going to be installed
                    push(pendBy, d.id, p);
                    if (p.cves?.length) { cveMap(pendCve, d.id, p); d.cvePkgs++; }
                    if (p.kev?.length) d.kev++;
                    d.sev[['critical', 'high', 'medium', 'low'].includes(p.sev) ? p.sev : 'other']++;
                });
                // Show the count of the waiting list itself: Automox's own per-device pending_patches can disagree with it (seen 2026-11-12).
                byId.forEach(d => { d.agentPending = d.pending; d.pending = (pendBy.get(d.id) || []).length; });
                (raw.installed || []).forEach(p => { if (byId.has(String(p.d)) && p.cves?.length) cveMap(instCve, String(p.d), p); });
                // Fixes the server SAW go from waiting to installed between two syncs, with the sync time (Automox has no install date).
                const doneCve = new Map();
                (raw.done || []).forEach(x => { const d = String(x.d); if (!doneCve.has(d)) doneCve.set(d, new Map()); doneCve.get(d).set(x.cve, x); });
                const polById = new Map((raw.policies || []).map(p => [String(p.id), p]));
                return { meta: raw.meta || null, devices: [...byId.values()], byId, pendBy, pendCve, instCve, doneCve, polById, checked: new Set((raw.meta?.checkedIds || []).map(String)) };
            }

            static key(n) { return n ? AssetIdentityService.normalize(n) : ''; }
            static short(n) { const k = this.key(n); return k ? k.split('.')[0] : ''; }
            static links() { const l = StorageService.load(StorageService.KEYS.AUTOMOX_LINKS); return l && !Array.isArray(l) ? l : {}; }
            static setLink(asset, devId) {
                const l = { ...this.links() };
                if (!devId) delete l[asset]; else l[asset] = String(devId);
                StorageService.save(StorageService.KEYS.AUTOMOX_LINKS, l);
                this._m = null;
            }

            // Register asset <-> Automox device. A hand link wins; then the full name, the short name, and last the IP.
            // Anything that fits more than one way goes to "ambiguous" for a person to settle.
            static RANK = { 'linked by hand': 0, 'name': 1, 'short name': 2, 'IP only': 3 };
            // v4.40 the Automox device for a machine that is not in the register yet (a Review Queue item): name, short name, then IP; one match only
            static findDev(rec) {
                const m = this.match(); if (!m || !rec || !m.byName) return null;
                const union = (map, keys) => [...new Set(keys.flatMap(k => map.get(k) || []))];
                const names = [rec.normalizedName, rec.originalName, rec.originalAssetName].filter(Boolean);
                let c = union(m.byName, names.map(x => this.key(x)));
                if (!c.length) c = union(m.byShort, names.map(x => this.short(x)));
                if (!c.length) c = union(m.byIp, String(rec.ipv4Address || rec.ipAddress || '').split(/[\s,;]+/).filter(Boolean));
                return c.length === 1 ? c[0] : null;
            }
            static match() {
                const D = this.data; if (!D) return null;
                const reg = StorageService.peek(StorageService.KEYS.ASSET_REGISTER);
                const sig = reg.length + '|' + JSON.stringify(this.links()) + '|' + (D.meta?.at || '');
                if (this._m && this._m.sig === sig) return this._m;
                const byName = new Map(), byShort = new Map(), byIp = new Map();
                const add = (m, k, d) => { if (!k) return; let a = m.get(k); if (!a) m.set(k, a = []); if (!a.includes(d)) a.push(d); };
                D.devices.forEach(d => {
                    [d.name, d.display].forEach(n => { if (n) { add(byName, this.key(n), d); add(byShort, this.short(n), d); } });
                    (d.ips || []).forEach(ip => add(byIp, ip, d));
                });
                const links = this.links(), byAsset = new Map(), claims = new Map();
                const union = (m, keys) => [...new Set(keys.flatMap(k => m.get(k) || []))];
                reg.forEach(r => {
                    const n = r.normalizedName, L = links[n];
                    if (L === 'none') { byAsset.set(n, { dev: null, how: 'no agent (set by hand)' }); return; }
                    if (L && D.byId.has(L)) { byAsset.set(n, { dev: D.byId.get(L), how: 'linked by hand' }); if (!claims.has(L)) claims.set(L, []); claims.get(L).push(n); return; }
                    const names = [n, r.originalName, r.originalAssetName].filter(Boolean);
                    let c = union(byName, names.map(x => this.key(x))), how = 'name';
                    if (!c.length) { c = union(byShort, names.map(x => this.short(x))); how = 'short name'; }
                    if (!c.length) { c = union(byIp, String(r.ipv4Address || '').split(/[\s,;]+/).filter(Boolean)); how = 'IP only'; }
                    if (c.length === 1) { byAsset.set(n, { dev: c[0], how }); if (!claims.has(c[0].id)) claims.set(c[0].id, []); claims.get(c[0].id).push(n); }
                    else if (c.length > 1) byAsset.set(n, { dev: null, how: 'ambiguous', cands: c });
                });
                // One device claimed by several assets: keep the single best claim, the rest become ambiguous.
                claims.forEach((assets, id) => {
                    if (assets.length < 2) return;
                    const ranked = assets.map(a => [a, this.RANK[byAsset.get(a).how]]).sort((x, y) => x[1] - y[1]);
                    const keep = ranked[0][1] < ranked[1][1] ? ranked[0][0] : null;
                    // A clear winner: the others are most likely duplicate register entries for the same machine.
                    assets.forEach(a => { if (a !== keep) byAsset.set(a, keep ? { dev: null, how: 'duplicate', of: keep, cands: [D.byId.get(id)] } : { dev: null, how: 'ambiguous', cands: [D.byId.get(id)] }); });
                });
                const byDev = new Map();
                byAsset.forEach((m, a) => { if (m.dev) byDev.set(m.dev.id, a); });
                const extra = D.devices.filter(d => !byDev.has(d.id));
                const ambiguous = [...byAsset.entries()].filter(([, m]) => m.how === 'ambiguous' || m.how === 'duplicate').map(([a]) => a);
                this._m = { sig, byAsset, byDev, extra, ambiguous, byName, byShort, byIp };
                return this._m;
            }
            static devFor(asset) { const m = this.match(); return m ? (m.byAsset.get(asset)?.dev || null) : null; }

            // For one detection on one asset: does Automox have a patch waiting for one of its CVEs?
            static pendingFor(dev, cves) {
                if (!dev || !cves?.length) return [];
                const m = this.data?.pendCve.get(dev.id); if (!m) return [];
                return [...new Map(cves.flatMap(c => m.get(c) || []).map(p => [p.n + ' ' + p.v, p])).values()];
            }
            // Weaker, for display only: a Linux "Update for <package>" QID and a waiting Automox package of that name.
            static pendingByName(dev, title) {
                const mm = String(title || '').match(/Update for ([\w.+-]+)/i); if (!dev || !mm) return [];
                const pk = mm[1].toLowerCase();
                return (this.data?.pendBy.get(dev.id) || []).filter(p => { const n = p.n.toLowerCase(); return n.split('.')[0] === pk || n.startsWith(pk + '-'); });
            }
            // CVE first; package name only when no CVE matched. Returns { pkgs, by: 'cve'|'name'|'' }.
            static waitingFor(dev, d, title) {
                const c = this.pendingFor(dev, d.cves); if (c.length) return { pkgs: c, by: 'cve' };
                const n = this.pendingByName(dev, title); return n.length ? { pkgs: n, by: 'name' } : { pkgs: [], by: '' };
            }
            // When Automox will next install patches on this device (v4.5.2). Devices do not report it; their patch policies do
            // (next_remediation). Only active, automatic patch policies count, and only if they would install these patches
            // (rule "all", or a severity filter that includes them). Returns { t, policy } or { t: 0, why }.
            static nextRun(dev, pkgs = []) {
                const P = this.data?.polById, now = Demo.now(), cand = [];
                let patchPol = 0, autoPol = 0, covers = 0;
                (dev.policies || []).forEach(dp => {
                    const p = P && P.get(String(dp.id)); if (!p || p.type !== 'patch') return;
                    patchPol++; if (!p.active || p.auto === false) return;
                    autoPol++;
                    const ok = p.rule === 'all' || (p.rule === 'filter' && Array.isArray(p.sev) && (!pkgs.length || pkgs.some(k => p.sev.includes(k.sev))));
                    if (!ok) return;
                    covers++;
                    const t = this.time(p.next); if (t > now) cand.push({ t, policy: p });
                });
                const own = this.time(dev.nextPatch); if (own > now) cand.push({ t: own, policy: null });
                cand.sort((a, b) => a.t - b.t);
                if (cand.length) return cand[0];
                if (!P || !P.size) return { t: 0, why: 'no patch window reported (patch policies not read yet: sync Automox)' };
                return { t: 0, why: !patchPol ? 'no patch policy on this device' : (!autoPol ? 'patch policy inactive or not automatic' : (!covers ? 'patch policy does not install this patch' : 'patch policy has no next run')) };
            }
            static installedFor(dev, cves) {
                if (!dev || !cves?.length) return [];
                const m = this.data?.instCve.get(dev.id); if (!m) return [];
                return [...new Map(cves.flatMap(c => m.get(c) || []).map(p => [p.n + ' ' + p.v, p])).values()];
            }

            // Words as well as colour (colour-blind users): every badge says what it means.
            // Does an active, automatic patch policy apply to this device? (v4.10) 'ok', 'off' (only inactive or manual ones),
            // 'none' (no patch policy at all), or null when the policies have not been read yet (sync Automox).
            static patchPolicy(dev) {
                const P = this.data?.polById; if (!dev || !P || !P.size) return null;
                let any = 0, auto = 0;
                (dev.policies || []).forEach(dp => { const p = P.get(String(dp.id)); if (!p || p.type !== 'patch') return; any++; if (p.active && p.auto !== false) auto++; });
                return auto ? 'ok' : (any ? 'off' : 'none');
            }
            static POLICY_WHY = { none: 'no patch policy', off: 'patch policy inactive or not automatic' };
            static badge(dev, how) {
                if (!dev) return how === 'ambiguous' || how === 'duplicate'
                    ? `<span class="text-[10px] font-bold rounded border border-amber-400 text-amber-800 bg-amber-50 px-1.5 py-0.5">? ${how === 'duplicate' ? 'Duplicate?' : 'Ambiguous'}</span>`
                    : '<span class="text-[10px] font-bold rounded border border-red-400 text-red-800 bg-red-50 px-1.5 py-0.5">✗ No agent</span>';
                if (this.stale(dev)) return `<span class="text-[10px] font-bold rounded border border-orange-400 text-orange-800 bg-orange-50 px-1.5 py-0.5" title="Last check-in ${esc(this.ago(dev.lastSeen))}">⏸ Stale</span>`;
                if (dev.compliant === false) return '<span class="text-[10px] font-bold rounded border border-amber-400 text-amber-800 bg-amber-50 px-1.5 py-0.5">⚠ Not compliant</span>';
                return '<span class="text-[10px] font-bold rounded border border-teal-400 text-teal-800 bg-teal-50 px-1.5 py-0.5">✓ Managed</span>';
            }
        }

        // Automox as evidence for remediation tasks: a fix installed by Automox moves an asset to "fixed" (awaiting scan).
        // Qualys still has the last word: the next scan import verifies it or reopens it.
        class AutomoxEvidence {
            // Automox devices of assets with open fix-a-vulnerability work, so the server checks their installed patches.
            static deviceIds() {
                if (!AutomoxService.match()) return [];
                const ids = new Set();
                RemediationService.list().filter(t => RemediationService.isOpen(t)).forEach(t => (t.assets || []).forEach(a => {
                    if (a.state !== 'open' || RemediationService.gone(t, a)) return;
                    if (!(RemediationVerifier.reasons(t, a).qids || []).length) return;
                    const d = AutomoxService.devFor(a.name); if (d) ids.add(d.id);
                }));
                return [...ids];
            }
            static cvesFor(vd, asset, qids) {
                const set = new Set(qids.map(String)), out = new Set();
                (vd?.byAsset.get(asset) || []).forEach(d => { if (set.has(String(d.qid))) (d.cves || []).forEach(c => out.add(c)); });
                if (!out.size) qids.forEach(q => (vd?.qmap.get(String(q))?.cves || []).forEach(c => out.add(c.id)));
                return [...out];
            }
            static async apply(vd) {
                const D = AutomoxService.data;
                const sum = { fixed: 0, waiting: 0, noProof: 0, moved: [], errors: [] };
                if (!D) return sum;
                try { await RemediationService.refresh(); } catch (e) { /* use what we have */ }
                const now = new Date().toISOString(), label = `Automox sync ${new Date(AutomoxService.time(D.meta?.at) || Date.now()).toLocaleDateString('en-GB')}`;
                for (const t0 of RemediationService.list()) {
                    if (!['Open', 'Planned', 'In progress'].includes(t0.status)) continue;
                    const t = structuredClone(t0); let changed = false; const notes = [];
                    for (const a of t.assets || []) {
                        if (a.state !== 'open' || RemediationService.gone(t, a)) continue;
                        const qids = RemediationVerifier.reasons(t, a).qids || [];
                        if (!qids.length) continue;
                        const dev = AutomoxService.devFor(a.name); if (!dev) continue;
                        // Every QID of the task needs its own proof: a patch naming one of its CVEs that the server saw go
                        // from waiting to installed AFTER Qualys last detected it (and after any reopen by an import),
                        // and no waiting patch naming any of its CVEs. Automox has no install date, so an old package that
                        // happens to name the CVE (a 2023 kernel) proves nothing.
                        const dets = vd?.byAsset.get(a.name) || [];
                        const reopenedAt = a.by === 'import' ? AutomoxService.time(a.at) : 0;
                        let pend = [], inst = [], unproven = 0;
                        for (const q of qids) {
                            const cves = this.cvesFor(vd, a.name, [q]);
                            const p = AutomoxService.pendingFor(dev, cves);
                            if (p.length) { pend.push(...p); continue; }
                            const seen = Math.max(reopenedAt, ...dets.filter(d => String(d.qid) === String(q)).map(d => AutomoxService.time(d.last)), 0);
                            const done = cves.map(c => D.doneCve.get(dev.id)?.get(c)).filter(x => x && AutomoxService.time(x.at) > seen);
                            if (done.length) inst.push(...done.map(x => ({ n: x.pkg, v: '' }))); else unproven++;
                        }
                        pend = [...new Map(pend.map(p => [p.n, p])).values()]; inst = [...new Map(inst.map(p => [p.n, p])).values()];
                        if (pend.length) {
                            const note = `Automox: patch waiting (${pend.slice(0, 2).map(p => p.n).join(', ')}${pend.length > 2 ? '…' : ''})`;
                            if (a.note !== note) { a.note = note; changed = true; }
                            sum.waiting++; continue;
                        }
                        if (unproven) { sum.noProof++; continue; }
                        a.state = 'fixed'; a.at = now; a.by = 'automox';
                        a.note = `Automox: installed ${inst.slice(0, 2).map(p => `${p.n} ${p.v}`.trim()).join(', ')}${inst.length > 2 ? '…' : ''}; waiting for a Qualys scan to verify`;
                        notes.push(`${a.name}: ${a.note}`); sum.fixed++; changed = true;
                    }
                    if (!changed) continue;
                    const live = t.assets.filter(a => RemediationVerifier.live(a, t));
                    const detail = notes.slice(0, 5).join('; ') + (notes.length > 5 ? '…' : '');
                    let comment = detail ? `${label}: ${detail}` : '';
                    if (live.length && live.every(a => a.state === 'fixed' || a.state === 'verified')) {
                        t.status = 'Fixed, awaiting scan'; sum.moved.push(t.id);
                        comment = `${label}: Automox shows the fix installed on all ${live.length} asset${live.length === 1 ? '' : 's'}; waiting for a Qualys scan to verify.${detail ? ' ' + detail : ''}`;
                    }
                    t.lastCheck = `${label}`;
                    try { await RemediationService.update(t, comment); } catch (e) { sum.errors.push(`${t.id}: ${e.message}`); }
                }
                return sum;
            }
            static summaryText(s) {
                if (!s) return '';
                const p = [];
                if (s.fixed) p.push(`${s.fixed} asset${s.fixed === 1 ? '' : 's'} marked fixed (awaiting scan)`);
                if (s.moved.length) p.push(`moved ${s.moved.join(', ')} to Fixed, awaiting scan`);
                if (s.waiting) p.push(`${s.waiting} with an Automox patch still waiting`);
                if (s.noProof) p.push(`${s.noProof} with no Automox proof either way`);
                if (s.errors.length) p.push(`not saved: ${s.errors.join('; ')}`);
                return p.length ? 'Tasks: ' + p.join(' · ') : 'Tasks: nothing to change.';
            }
        }

        class ReviewQueueService {
            static STATES = { PENDING: 'PENDING', IN_REVIEW: 'IN_REVIEW', APPROVED: 'APPROVED', REJECTED: 'REJECTED', ESCALATED: 'ESCALATED' };

            static getQueue() {
                return StorageService.load(StorageService.KEYS.REVIEW_QUEUE);
            }

            static enqueue(asset, reason) {
                const queue = this.getQueue();
                const existing = queue.find(q => q.normalizedName === asset.normalizedName || (asset.assetId && q.qualysData?.assetId === asset.assetId));
                if (!existing) {
                    queue.push({
                        id: 'REQ-' + Date.now() + '-' + Math.floor(Math.random() * 1000),
                        normalizedName: asset.normalizedName,
                        originalName: asset.originalAssetName,
                        ipAddress: asset.ipv4Address,
                        detectedService: asset.inferredService,
                        suggestedOwner: asset.suggestedOwner || 'Unknown',
                        ownershipSource: asset.ownershipSource || 'Unknown',
                        status: this.STATES.PENDING,
                        reason: reason,
                        qualysData: asset
                    });
                    StorageService.save(StorageService.KEYS.REVIEW_QUEUE, queue);
                    return true;
                }
                return false;
            }

            static resolve(id, finalOwner, finalService, decisionStatus) {
                this.resolveBulk([{id, finalOwner, finalService}], decisionStatus);
            }

            static resolveBulk(resolutions, decisionStatus) {
                let queue = this.getQueue();
                const register = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                const droppedNames = [];
                
                resolutions.forEach(({id, finalOwner, finalService, finalTier, finalExposure}) => {
                    const itemIdx = queue.findIndex(q => q.id === id);
                    if (itemIdx === -1) return;

                    const item = queue[itemIdx];
                    queue.splice(itemIdx, 1);

                    if (decisionStatus === this.STATES.REJECTED) {
                        // An asset first seen in a vulnerability report is dropped again, and remembered so later imports do not queue it again.
                        const ri = register.findIndex(r => r.normalizedName === item.normalizedName && r.unrecognised);
                        if (ri >= 0) {
                            register.splice(ri, 1);
                            const meta = StorageService.load(StorageService.KEYS.VULN_META) || {};
                            meta.rejected = [...new Set([...(meta.rejected || []), item.normalizedName])];
                            if (!meta.imports) meta.imports = [];
                            StorageService.save(StorageService.KEYS.VULN_META, meta);
                            droppedNames.push(item.normalizedName);
                        }
                    }
                    if (decisionStatus === this.STATES.APPROVED) {
                        const qData = item.qualysData || {};
                        let existingIdx = register.findIndex(r => r.normalizedName === item.normalizedName);
                        if (existingIdx === -1 && qData.assetId) existingIdx = register.findIndex(r => r.assetId === qData.assetId);

                        const newRecord = {
                            assetId: qData.assetId || null,
                            hostId: qData.hostId || null,
                            hardwareUuid: qData.hardwareUuid || null,
                            normalizedName: item.normalizedName,
                            originalName: item.originalName,
                            ipv4Address: qData.ipv4Address || item.ipAddress || '',
                            ipv6Address: qData.ipv6Address || '',
                            os: qData.os || '',
                            osCategory: qData.osCategory || '',
                            osVersion: qData.osVersion || '',
                            tags: qData.tags || '',
                            metadata: qData.metadata || {},
                            owner: finalOwner,
                            ownershipSource: item.ownershipSource,
                            service: finalService,
                            status: 'Approved',
                            environment: 'Production',
                            exposure: 'Unknown',
                            criticality: 'Medium',
                            lastSeen: new Date().toISOString()
                        };
                        Lifecycle.copy(newRecord, qData);

                        if (finalExposure && finalExposure !== 'Unknown') newRecord.exposure = finalExposure;
                        if (finalTier) StatusEngine.setTier(newRecord, finalTier);
                        if (existingIdx >= 0) {
                            const current = register[existingIdx];
                            register[existingIdx] = { 
                                ...current, ...newRecord, 
                                owner: finalOwner, service: finalService,
                                exposure: (finalExposure && finalExposure !== 'Unknown') ? finalExposure : (current.exposure || 'Unknown'), status: current.unrecognised ? 'Approved' : (current.status || 'Approved'),
                                unrecognised: false
                            };
                            if (current.osOverride) Lifecycle.keepEdit(register[existingIdx], newRecord.os);
                        }
                        else register.push(newRecord);
                    }
                });
                StorageService.save(StorageService.KEYS.REVIEW_QUEUE, queue);
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, register);
                if (droppedNames.length && window.app) window.app.dropRejectedAssets(droppedNames);
            }
        }

        class ReconciliationEngine {
            // Who probably owns this asset: the Platform inventory first, then the ownership rules, then its service type.
            static suggestOwner(asset, platformKeys) {
                let suggestedOwner = 'Unknown', ownershipSource = 'Unknown';
                if (platformKeys.has(asset.normalizedName) || (asset.assetId && platformKeys.has(asset.assetId))) {
                    suggestedOwner = OrgSettings.mainTeam(); ownershipSource = 'Platform Inventory';   // source key kept for old records
                } else {
                    const ruleMatch = OwnershipRuleEngine.evaluate(asset.normalizedName);
                    const svc = (OrgSettings.get().serviceOwners || []).find(x => x.service === asset.inferredService);
                    if (ruleMatch) {
                        suggestedOwner = ruleMatch.owner;
                        ownershipSource = ruleMatch.source;
                    } else if (svc) {
                        suggestedOwner = svc.team; ownershipSource = 'Service Inference';
                    }
                }
                return { suggestedOwner, ownershipSource };
            }

            static run(importedAssets) {
                const register = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                const platformInventory = StorageService.load(StorageService.KEYS.PLATFORM_INVENTORY);
                const platformKeys = new Set(platformInventory);
                
                const getReg = (a) => register.find(r => (r.assetId && r.assetId === a.assetId) || r.normalizedName === a.normalizedName);
                let newCount = 0, dedupeCount = 0, totalProcessed = 0;
                const uniqueAssets = new Map();

                importedAssets.forEach(a => {
                    const pid = AssetIdentityService.getPrimaryId(a);
                    if (uniqueAssets.has(pid)) dedupeCount++;
                    else uniqueAssets.set(pid, a);
                });

                uniqueAssets.forEach(asset => {
                    totalProcessed++;
                    const regItem = getReg(asset);
                    if (!regItem) {
                        const { suggestedOwner, ownershipSource } = ReconciliationEngine.suggestOwner(asset, platformKeys);
                        asset.suggestedOwner = suggestedOwner;
                        asset.ownershipSource = ownershipSource;
                        if (ReviewQueueService.enqueue(asset, "New Discovery")) newCount++;
                    } else {
                        regItem.lastSeen = new Date().toISOString();
                        // Several export rows can share a name; only the row with this asset's own Qualys id may update it.
                        if (!regItem.assetId || !asset.assetId || String(regItem.assetId) === String(asset.assetId)) Lifecycle.copy(regItem, asset);
                    }
                });
                // Items still waiting in the Review Queue take the newer lifecycle too, so approving them later keeps it.
                const queue = ReviewQueueService.getQueue();
                let queueChanged = false;
                queue.forEach(q => {
                    if (q.status === 'APPROVED' || q.status === 'REJECTED' || !q.qualysData) return;
                    const fresh = [...uniqueAssets.values()].find(a => a.normalizedName === q.normalizedName && (!a.assetId || !q.qualysData.assetId || String(a.assetId) === String(q.qualysData.assetId)));
                    if (fresh && Lifecycle.copy(q.qualysData, fresh)) queueChanged = true;
                });
                if (queueChanged) StorageService.save(StorageService.KEYS.REVIEW_QUEUE, queue);
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, register);
                return { totalProcessed, dedupeCount, newCount, missingCount: 0 };
            }
        }

        class ImportController {
            constructor(appRef) {
                this.app = appRef;
                this.parsedData = [];
                this.mappedHeaders = {};
            }

            handleFileSelection(event) {
                const file = event.target.files[0];
                if (!file) return;
                if (OrgSettings.blocked('importing assets')) { event.target.value = ''; return; }

                Papa.parse(file, {
                    header: false, skipEmptyLines: true,
                    complete: (results) => {
                        const rawData = results.data;
                        let headerRowIndex = -1, headers = [];

                        for (let i = 0; i < Math.min(20, rawData.length); i++) {
                            if (rawData[i].some(c => /^(asset.?name|hostname|dns.?hostname)$/i.test(String(c).trim()))) {
                                headerRowIndex = i;
                                const seen = {};
                                headers = rawData[i].map(h => {
                                    let cl = String(h).trim();
                                    if (seen[cl]) cl = cl + '_dup';
                                    seen[cl] = true; return cl;
                                });
                                break;
                            }
                        }

                        if (headerRowIndex === -1) return alert("CRITICAL: Header row with 'Asset Name' not found.");

                        this.parsedData = [];
                        for (let i = headerRowIndex + 1; i < rawData.length; i++) {
                            const rowObj = {};
                            headers.forEach((h, idx) => rowObj[h] = rawData[i][idx]);
                            this.parsedData.push(rowObj);
                        }

                        this.mappedHeaders = QualysImportDefinition.detectMapping(headers);
                        
                        document.getElementById('import-step-1').classList.add('hidden');
                        document.getElementById('import-step-2').classList.remove('hidden');
                        document.getElementById('import-rows-detected').textContent = this.parsedData.length;
                        document.getElementById('import-header-row').textContent = headerRowIndex + 1;
                        
                        const tbody = document.getElementById('import-mapping-table');
                        tbody.innerHTML = '';
                        Object.keys(QualysImportDefinition.FIELD_MAPPINGS).forEach(sysKey => {
                            const mIdx = this.mappedHeaders[sysKey];
                            tbody.innerHTML += `<tr><td class="py-2 px-4 border-b text-xs font-mono">${sysKey}</td><td class="py-2 px-4 border-b text-xs">${mIdx !== undefined ? headers[mIdx] : '<span class="text-red-500">Not Found</span>'}</td></tr>`;
                        });
                    }
                });
            }

            executeImport() {
                if (this.mappedHeaders.assetName === undefined) return alert("Asset Name mapping required.");
                
                const transformed = this.parsedData.map(row => {
                    const keys = Object.keys(row);
                    const safeGet = (sysKey) => this.mappedHeaders[sysKey] !== undefined ? row[keys[this.mappedHeaders[sysKey]]] : undefined;
                    const rawName = safeGet('assetName') || '';
                    const rawTags = safeGet('tags') || '';
                    
                    return {
                        assetId: safeGet('assetId') || null,
                        originalAssetName: rawName,
                        normalizedName: AssetIdentityService.normalize(rawName),
                        ipv4Address: safeGet('ipv4Address') || '',
                        os: safeGet('operatingSystem') || '',
                        osCategory: safeGet('osCategory') || '',
                        osVersion: safeGet('osVersion') || '',
                        tags: rawTags,
                        inferredService: ServiceClassificationEngine.infer(rawName, rawTags),
                        truRiskScore: parseFloat(safeGet('truRiskScore')) || 0,
                        // Lifecycle (End of Life report): left undefined when the file has no such column, so a re-import never blanks it.
                        osLifecycle: Lifecycle.clean(safeGet('osLifecycle')),
                        hardwareName: Lifecycle.clean(safeGet('hardwareName')),
                        hwLifecycle: Lifecycle.clean(safeGet('hwLifecycle')),
                        qualysCriticality: this.mappedHeaders.criticalityScore !== undefined ? (parseInt(safeGet('criticalityScore')) || 0) : undefined,
                        lifecycleSeen: this.mappedHeaders.osLifecycle !== undefined || this.mappedHeaders.hwLifecycle !== undefined ? new Date().toISOString() : undefined,
                    };
                }).filter(a => a.normalizedName !== 'unknown-asset');

                const results = ReconciliationEngine.run(transformed);
                // Remediation: OS / hardware tasks for assets in this export.
                const names = new Set(transformed.map(a => a.normalizedName));
                const regMap = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                RemediationVerifier.fromAssetImport({ label: 'asset export ' + new Date().toLocaleDateString('en-GB'), names, reg: regMap })
                    .then(rs => { const txt = RemediationVerifier.summaryText(rs); this.app.lastRemediationCheck = rs; if (txt) StorageService.toast(txt); const el = document.getElementById('import-rem-result'); if (el) el.textContent = txt; })
                    .catch(e => console.error('[Remediation] check after asset import failed', e));
                document.getElementById('import-step-2').classList.add('hidden');
                document.getElementById('import-step-3').classList.remove('hidden');
                document.getElementById('res-imported').textContent = results.totalProcessed;
                document.getElementById('res-dupes').textContent = results.dedupeCount;
                document.getElementById('res-new').textContent = results.newCount;
                this.app.updateGlobalBadges();
            }

            handleInventoryFile(event) {
                const file = event.target.files[0];
                if (!file) return;
                if (OrgSettings.blocked('importing the inventory list')) { event.target.value = ''; return; }
                const reader = new FileReader();
                reader.onload = (e) => {
                    const content = e.target.result;
                    let names = [];
                    if (file.name.endsWith('.json')) {
                        try { names = JSON.parse(content).map(i => typeof i === 'string' ? i : (i.name || i.assetName)); } catch(err) { return alert("Invalid JSON"); }
                    } else {
                        const res = Papa.parse(content, { header: true, skipEmptyLines: true });
                        if (res.data.length > 0) {
                            const nameKey = Object.keys(res.data[0]).find(k => /name|host/i.test(k)) || Object.keys(res.data[0])[0];
                            names = res.data.map(r => r[nameKey]);
                        }
                    }
                    const norm = names.map(n => AssetIdentityService.normalize(n)).filter(n => n !== 'unknown-asset');
                    StorageService.save(StorageService.KEYS.PLATFORM_INVENTORY, norm);
                    document.getElementById('inventory-import-result').innerHTML = `✅ Synced ${norm.length} platform assets.`;
                    document.getElementById('inventory-import-result').classList.remove('hidden');
                };
                reader.readAsText(file);
            }
        }

        class App {
            get me() { return StorageService.me; }      // signed-in user in server mode, null otherwise
            constructor() {
                this.importController = new ImportController(this);
                this.reviewState = { filters: { state: 'PENDING', owner: 'ALL', service: 'ALL', search: '' }, selectedIds: new Set(), visibleIds: [], pendingAction: null };
                this.registerState = { editingAsset: null, deletingAsset: null, selectedAssets: new Set(), shown: 200, sig: '' };
                const pv = Prefs.get('vuln', {});
                this.vulnState = {
                    filters: { ...App.VULN_DEFAULT_FILTERS, ...(pv.filters || {}) }, selectedAssets: new Set(), coverageOpen: false, dataOpen: false, group: pv.group !== false, expanded: new Set(),
                    tables: { assets: { key: null, dir: 1, q: '', size: pv.sizeAssets || '10', page: 0 }, fixes: { key: null, dir: 1, q: '', size: pv.sizeFixes || '10', page: 0 } }
                };
                this.stScope = Prefs.get('statusScope', 'ALL');
                this.vulnData = null;
                this.vulnVisible = [];
                this.raState = { selectedAssets: [], filteredAssets: [] };
                this.inspectState = { stack: [], filters: { tier: 'ALL', patchable: 'ALL', q: '' } };
                this.inspectCtx = null;
                this.inspectReturn = 'dashboard';
                this.currentView = null;
                this.reportCtx = null;
                this.aiCache = new Map();
                this.intelCache = new Map();
                this._vd = null;
            }

            init() {
                Prefs.listen();
                this.applyViewMode();
                this.applyAccepted();
                this.applyExploited();
                this.applyTeamSwitch();
                this.initDecorate();
                window.addEventListener('beforeprint', () => { if (this.currentView === 'eol' && this.eolCtx && !this._eolAll) { this.renderEOLAssets(true); this._eolPrintShort = true; } });
                window.addEventListener('afterprint', () => { if (this._eolPrintShort) { this._eolPrintShort = false; this.renderEOLAssets(false); } });
                OrgSettings.ensureSaved();          // v3.20: copy the built-in organisation values into the database once (administrators)
                this.fillTeamSelects();
                this.reviewState.filters = { state: document.getElementById('review-filter-state').value, owner: document.getElementById('review-filter-owner').value, service: document.getElementById('review-filter-service').value, search: '' };
                const rf = this.remF; this.remSyncDom();
                this.updateGlobalBadges();
                setTimeout(() => this.renderOsConflicts().catch(e => console.error('[OS check]', e)), 4000);   // count the OS disagreements for the badge
                // Recount old summaries first, then apply a Qualys API sync nobody has applied yet (editors, server mode).
                StatusEngine.ensureGoLive();
                (async () => { await this.recountVulnSummaries(); if (StorageService.mode === 'server') { /* the demo applies its syncs itself */ await this.qxApply(true); this.qxWatch(); if (this.qx?.job?.running) this.qxPoll(); } })();
                this.switchView(location.hash === '#org' ? 'org' : 'dashboard');      // v4.50: the new site's Setup links here
                document.getElementById('report-date-main').textContent = new Date().toLocaleDateString('en-GB', { month: 'long', year: 'numeric', day: 'numeric' });
            }

            switchView(viewId) {
                { const c = PerfLog.cur; if (!(c && (c.t0 === 0 || (/^action:/.test(c.what) && performance.now() - c.t0 < 2000)))) PerfLog.begin('page: ' + viewId); }     // v4.25 performance log (an action's own redraw stays in its line)
                document.querySelectorAll('.view-section').forEach(el => el.classList.remove('active'));
                
                const target = document.getElementById('view-' + viewId);
                if (!target) {
                    console.error('Missing view:', viewId);
                    return;
                }
                
                target.classList.add('active');
                this.currentView = viewId;
                AssetNotes.refresh(120000).then(ch => { if (ch) this.afterNoteChange(true); });     // v4.26 other people's comments, now and then
                this.accNote(null);
                OrgSettings.invalidate(); this.fillTeamSelects();     // team lists follow the register (a new owner appears without a reload)
                this.applyTeamSwitch(); this.applyTeam(viewId);
                const TITLES = { import: Demo.api() ? 'Manual import' : 'Import Data', plan: 'Patch Plan', cve: 'CVE Lookup', dashboard: 'Dashboard', review: 'Review Queue', register: 'Asset Register', vuln: 'Vulnerability Management', remediation: 'Remediation', 'risk-accept': 'Risk Acceptances', status: 'Status', health: 'Data Health', 'status-rules': 'Organisation setup · Status rules', 'risk-model': 'Organisation setup · Risk model', 'risk-report': 'Risk Report', org: 'Organisation setup', reports: 'Team Risk Reports', eol: 'End of Life Report', automox: 'Patch Coverage', history: 'History', backup: 'Backup & Restore', users: 'Users', inspect: 'Details' };
                const pt = document.getElementById('page-title'); if (pt) pt.textContent = (TITLES[viewId] || 'CyberView') + (App.TEAM_VIEWS.includes(viewId) ? ' · ' + App.teamLabel() : '');
                const navView = viewId === 'inspect' ? (this.inspectReturn || '') : ((viewId === 'import' && Demo.api()) || viewId === 'status-rules' || viewId === 'risk-model' ? 'org' : viewId);
                document.querySelectorAll('aside .nav-btn').forEach(b => { const on = (b.getAttribute('onclick') || '').includes(`'${navView}'`); b.classList.toggle('active', on); if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
                
                if (viewId === 'dashboard') this.renderDashboard();
                if (viewId === 'review') this.renderReviewQueue();
                if (viewId === 'register') this.renderRegister();
                if (viewId === 'health') this.renderHealth();
                if (viewId === 'status-rules' || viewId === 'risk-model' || viewId === 'org') document.querySelectorAll('.settings-parts').forEach(el => { el.innerHTML = App.settingsPartsHTML(viewId); });
                if (viewId === 'status-rules') this.renderStatusRules();
                if (viewId === 'risk-model') this.renderRiskModel();
                if (viewId === 'org') this.renderOrgSetup();
                if (viewId === 'status') this.renderStatus();
                if (viewId === 'reports') this.renderReports();
                if (viewId === 'risk-report') this.renderRiskReport();
                if (viewId === 'eol') this.renderEOL();
                if (viewId === 'automox') this.renderAutomox();
                if (viewId === 'plan') this.renderPlan();
                if (viewId === 'cve') this.renderCve();
                if (viewId === 'remediation') this.renderRemediation(true);
                if (viewId === 'vuln') this.renderVulnDashboard();
                if (viewId === 'risk-accept') this.renderRiskAcceptances();
                if (viewId === 'users') this.renderUsers();
                if (viewId === 'backup') this.renderBackupPage();
                if (viewId === 'history') this.renderHistory();
            }

            // ---------- Edit a machine from anywhere, sort any table (v4.21). One pass after every redraw (MutationObserver):
            // every machine link gets a ✎ (editors), a right-click menu, and every table with headings sorts by a click.
            static ICON_RE = /^[\s✖▲◐✓?⚠⟳✋⛔🔶⊘⏸↻⧗⚑●○−+±▾·⏳🕳]+/u;
            static sortVal(td) {
                if (!td) return { n: null, s: '' };
                const raw = (td.dataset.sort ?? App.cellText(td)).replace(/\s+/g, ' ').trim(), t = raw.replace(App.ICON_RE, '').trim();
                let m;
                if (!t || t === '-' || t === '–') return { n: null, s: '' };
                if ((m = t.match(/^P([1-5])\b/))) return { n: +m[1], s: t };
                if ((m = t.match(/^T([1-4])\b/)) || (m = t.match(/^Tier ([1-4])\b/))) return { n: +m[1], s: t };
                if (/^just now/i.test(t)) return { n: -Date.now(), s: t };
                if ((m = t.match(/^(\d+)\s*(min|h|d)\s*ago/i))) return { n: -(Date.now() - (+m[1]) * { min: 6e4, h: 36e5, d: 864e5 }[m[2].toLowerCase()]), s: t };
                if (/^\d{4}-\d{2}-\d{2}/.test(t) || /^\d{1,2} [A-Z][a-z]{2}/.test(t) || /^[A-Z][a-z]{2},? \d{1,2} [A-Z][a-z]{2}/.test(t)) {
                    let d = Date.parse(t.replace(/^[A-Z][a-z]{2},? /, '').replace(/,? (\d\d:\d\d)/, ' $1'));
                    if (!/\d{4}/.test(t)) d = Date.parse(t.replace(/^[A-Z][a-z]{2},? /, '').replace(/^(\d{1,2} [A-Z][a-z]{2})/, '$1 ' + new Date().getFullYear()).replace(/,? (\d\d:\d\d)/, ' $1'));
                    if (!isNaN(d)) return { n: d, s: t };
                }
                if ((m = t.replace(/,/g, '').match(/^[−-]?\d+(\.\d+)?/))) return { n: parseFloat(m[0].replace('−', '-')), s: t };
                return { n: null, s: t.toLowerCase() };
            }
            // v4.25.2 a cell's text without a page layout (innerText forced one): its parts joined with a space, so stacked lines ("18 Nov 2026" over "3 d ago") do not run together
            // v4.32: the ✎ that edits a machine (team, service, tier, exposure, OS) wherever its name is shown
            static penHTML(n) { return `<button type="button" class="m-edit write-only ml-1 px-1 rounded text-gray-400 hover:text-indigo-800 hover:bg-indigo-50 print-hide" data-asset="${esc(n)}" title="Edit this machine: team, service, tier, exposure, OS" aria-label="Edit ${esc(n)}" onclick="event.stopPropagation(); event.preventDefault(); app.editAsset(this.dataset.asset)">✎</button>`; }
            static cellText(el) { return el ? [...el.childNodes].map(n => n.textContent).join(' ') : ''; }
            static tableKey(tb) {
                const v = tb.closest('.view-section')?.id || 'x', all = [...document.querySelectorAll('#' + v + ' table')].filter(App.sortable);
                const heads = [...tb.querySelectorAll('thead th')].map(h => (h.dataset.label || h.textContent).replace(/[▲▼]/g, '').replace(/\s+/g, ' ').trim()).join('|');
                return v + '|' + all.indexOf(tb) + '|' + heads.slice(0, 120);
            }
            static sortable(tb) { return !!tb.tHead && tb.tHead.rows.length && !tb.querySelector('thead th[onclick]') && !tb.closest('[data-nosort]') && tb.tBodies.length; }
            sortTable(tb, col, dir) {
                const body = tb.tBodies[0], n = tb.tHead.rows[0].cells.length;
                const rows = [...body.rows], data = rows.filter(r => r.cells.length >= n - 1 && !r.querySelector('td[colspan]')), rest = rows.filter(r => !data.includes(r));
                data.forEach((r, i) => { if (r.dataset.ord === undefined) r.dataset.ord = i; });
                const val = new Map(data.map(r => [r, App.sortVal(r.cells[col])]));
                // a column of mostly words (machine names, some of them IP addresses) sorts as text throughout
                const vs = [...val.values()].filter(v => v.n !== null || v.s), numeric = vs.length && vs.filter(v => v.n !== null).length / vs.length >= 0.8;
                if (!numeric) val.forEach((v, r) => { if (v.n !== null) val.set(r, { n: null, s: App.cellText(r.cells[col]).replace(/\s+/g, ' ').trim().toLowerCase() }); });
                const sorted = data.slice().sort((a, b) => { const x = val.get(a), y = val.get(b);
                    if (x.n !== null && y.n !== null) return (x.n - y.n) * dir || (a.dataset.ord - b.dataset.ord);
                    if (x.n !== null) return -1; if (y.n !== null) return 1;           // numbers first, empty last
                    if (!x.s && y.s) return 1; if (x.s && !y.s) return -1;
                    return x.s.localeCompare(y.s) * dir || (a.dataset.ord - b.dataset.ord); });
                if (sorted.every((r, i) => body.rows[i] === r)) return;
                this._sorting = true; sorted.concat(rest).forEach(r => body.appendChild(r)); this._sorting = false;
            }
            sortClick(th) {
                PerfLog.begin(`action: sort ${(th.closest('.view-section')?.id || '').replace('view-', '')} by ${(th.dataset.label || th.innerText).trim()}`);
                const tb = th.closest('table'), col = [...th.parentNode.cells].indexOf(th), key = App.tableKey(tb), S = Prefs.get('sorts', {});
                const cur = S[key], dir = cur && cur[0] === col ? -cur[1] : 1;
                S[key] = [col, dir]; Prefs.set('sorts', S);
                if (tb.dataset.partial === '1' && tb.dataset.showall) { try { new Function('app', tb.dataset.showall)(this); } catch (e) { console.error('[sort] show all', e); } }
                this.decorate();
            }
            // After every redraw: sortable headings (with ▲▼ on the sorted one), the remembered sort, ✎ on machine links
            decorate() {
                const view = document.querySelector('.view-section.active'); if (!view) return;
                const S = Prefs.get('sorts', {});
                view.querySelectorAll('table').forEach(tb => {
                    if (!App.sortable(tb)) return;
                    const key = App.tableKey(tb), cur = S[key];
                    [...tb.tHead.rows[0].cells].forEach((th, i) => {
                        if (th.querySelector('input,select,button:not(.cf-btn)') || !th.textContent.trim()) return;      // v4.25.2: textContent (innerText forced a page layout per heading)
                        if (!th.dataset.label) { th.dataset.label = th.textContent.replace(/\s+/g, ' ').trim(); th.classList.add('cursor-pointer', 'select-none'); th.title = th.title || 'Click to sort'; th.addEventListener('click', () => this.sortClick(th));
                            if (!App.cfSkip(tb) && th.dataset.label !== '#') th.insertAdjacentHTML('beforeend', `<button type="button" class="cf-btn print-hide ml-1 px-1 rounded text-gray-400 hover:text-indigo-800 hover:bg-indigo-50 font-normal normal-case" title="Filter by ${esc(th.dataset.label)}" aria-label="Filter by ${esc(th.dataset.label)}" onclick="event.stopPropagation(); app.cfOpen(this)">▾</button>`); }
                        const on = cur && cur[0] === i, mark = on ? (cur[1] > 0 ? ' ▲' : ' ▼') : '';
                        let sp = th.querySelector('.sort-mark'); if (!sp) { sp = document.createElement('span'); sp.className = 'sort-mark text-indigo-700'; th.appendChild(sp); }
                        if (sp.textContent !== mark) sp.textContent = mark;
                        th.setAttribute('aria-sort', on ? (cur[1] > 0 ? 'ascending' : 'descending') : 'none');
                    });
                    if (cur && cur[0] < tb.tHead.rows[0].cells.length) {
                        if (tb.dataset.partial === '1' && tb.dataset.showall && !tb.dataset.expanding) { tb.dataset.expanding = '1'; try { new Function('app', tb.dataset.showall)(this); } catch (e) { /* keep the shown rows */ } return; }
                        this.sortTable(tb, cur[0], cur[1]);
                    }
                    this.cfApply(tb);
                });
                this.cfStrip(view);
                // ✎ next to every machine that links to its page (not in the register, which has its own Edit)
                if (view.id === 'view-register') return;
                const reg = this._regNames && this._regNamesAt === StorageService.peek(StorageService.KEYS.ASSET_REGISTER).length ? this._regNames
                    : (this._regNames = new Set(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => r.normalizedName)), this._regNamesAt = this._regNames.size, this._regNames);
                view.querySelectorAll('[data-n][onclick*="openAssetDetail"]:not([data-pen]), [data-n][onclick*="inspectAsset"]:not([data-pen]), [data-n][data-machine]:not([data-pen])').forEach(el => {
                    el.dataset.pen = '1'; const n = el.dataset.n; if (!reg.has(n)) return;
                    const pen = App.penHTML(n);
                    if (el.tagName === 'TR') { const short = n.split('.')[0].toLowerCase(), cells = [...el.cells].filter(c => !c.querySelector('input'));
                        const c = cells.find(td => App.cellText(td).toLowerCase().includes(short)) || cells[0]; if (!c) return;
                        const first = c.firstElementChild && c.firstElementChild.tagName === 'DIV' ? c.firstElementChild : c; first.insertAdjacentHTML(first === c ? 'afterbegin' : 'beforeend', ''); (first === c ? c : first).insertAdjacentHTML('beforeend', pen); }
                    else el.insertAdjacentHTML('afterend', pen);
                });
                // v4.26 💬 n next to every machine that has comments (the machine's own and its findings'); not in tables that show finding comments themselves
                view.querySelectorAll('[data-n][onclick*="openAssetDetail"]:not([data-notes]), [data-n][onclick*="inspectAsset"]:not([data-notes]), [data-n][data-machine]:not([data-notes])').forEach(el => {
                    el.dataset.notes = '1'; if (el.closest('[data-own-notes]')) return;
                    const n = el.dataset.n, c = AssetNotes.count(n); if (!c) return;
                    const ic = AssetNotes.icon(c, `${c} comment${c === 1 ? '' : 's'} on ${n}: click to read`, `app.openNotes(${JSON.stringify(n).replace(/"/g, '&quot;')})`, 'note-m');
                    if (el.tagName === 'TR') { const pen = el.querySelector('.m-edit'); if (pen) pen.insertAdjacentHTML('afterend', ic); else { const short = n.split('.')[0].toLowerCase(), c2 = [...el.cells].find(td => !td.querySelector('input') && App.cellText(td).toLowerCase().includes(short)); if (c2) c2.insertAdjacentHTML('beforeend', ic); } }
                    else { const nx = el.nextElementSibling; (nx && nx.classList.contains('m-edit') ? nx : el).insertAdjacentHTML('afterend', ic); }
                });
                // v4.31 ⏳ stale / 🕳 gone? next to every machine with no recent Qualys scan (hover: the scan and Automox; right-click: Retire)
                const st = this.stale(); if (st.axPending) this.staleLoadAx();
                if (st.list.size) view.querySelectorAll('[data-n][onclick*="openAssetDetail"]:not([data-stale]), [data-n][onclick*="inspectAsset"]:not([data-stale]), [data-n][data-machine]:not([data-stale])').forEach(el => {
                    el.dataset.stale = '1';
                    const n = el.dataset.n, b = this.staleBadge(n, st.list.get(n)); if (!b) return;
                    if (el.tagName === 'TR') { const after = el.querySelector('.note-m') || el.querySelector('.m-edit'); if (after) after.insertAdjacentHTML('afterend', b); else { const short = n.split('.')[0].toLowerCase(), c2 = [...el.cells].find(td => !td.querySelector('input') && App.cellText(td).toLowerCase().includes(short)); if (c2) c2.insertAdjacentHTML('beforeend', b); } }
                    else { let at = el; while (at.nextElementSibling && (at.nextElementSibling.classList.contains('m-edit') || at.nextElementSibling.classList.contains('note-m'))) at = at.nextElementSibling; at.insertAdjacentHTML('afterend', b); }
                });
            }

            // ---------- Column filters (v4.27): see class ColFilter. Drawn lists are filtered here, after every redraw; Vuln Management's
            // two paged lists are filtered on their data (cfVulnRows).
            static cfSkip(tb) {
                if (!tb.tHead || tb.closest('[data-nofilter]')) return true;
                const first = ColFilter.labelOf([...tb.tHead.rows[0].cells].find(h => h.textContent.trim()) || {});
                return /^(Month|Started|When|Source|System Field)$/.test(first);      // trends, sync history, data sources, the import wizard: not lists
            }
            cfRows(tb) { const n = tb.tHead.rows[0].cells.length; return [...tb.tBodies[0].rows].filter(r => r.cells.length >= n - 1 && !r.querySelector('td[colspan]')); }
            cfCell(key, td, row) {
                const text = App.cellText(td), v = td && td.dataset.fv ? td.dataset.fv : ColFilter.value(key, text, row.dataset.n);     // data-fv: the cell's plain value (v4.28)
                return { v, vals: key === 'machine' ? [v, ColFilter.clean(text)] : [v], n: ColFilter.num(App.sortVal(td).n) };
            }
            cfApply(tb) {
                if (App.cfSkip(tb) || !tb.tBodies.length) return;
                const heads = [...tb.tHead.rows[0].cells], keys = heads.map(h => h.dataset.label && h.dataset.label !== '#' ? ColFilter.canon(h.dataset.label) : '');
                const rows = this.cfRows(tb), vcache = {};
                const valuesOf = (col) => vcache[col] || (vcache[col] = new Set(rows.map(r => this.cfCell(keys[col], r.cells[col], r).v)));
                const use = ColFilter.active() ? ColFilter.applicable(keys, valuesOf) : [];
                heads.forEach((h, i) => { const b = h.querySelector('.cf-btn'); if (!b) return; const on = use.some(u => u.col === i), t = on ? '▾ on' : '▾';
                    if (b.textContent !== t) { b.textContent = t; b.classList.toggle('text-indigo-800', on); b.classList.toggle('font-bold', on); b.classList.toggle('text-gray-400', !on); b.setAttribute('aria-pressed', on ? 'true' : 'false'); } });
                const prev = tb._cf;
                if (!use.length) {
                    if (prev && prev.used) rows.forEach(r => { r.hidden = false; });
                    tb._cf = { used: false, shown: rows.length, total: rows.length }; this.cfNote(tb); return;
                }
                if (tb.dataset.partial === '1' && tb.dataset.showall && !tb.dataset.expanding) { tb.dataset.expanding = '1'; try { new Function('app', tb.dataset.showall)(this); } catch (e) { /* keep the shown rows */ } return; }
                let shown = 0;
                rows.forEach(r => { const ok = use.every(u => { const c = this.cfCell(u.key, r.cells[u.col], r); return ColFilter.pass(u.f, u.key, c.vals, c.n); }); if (r.hidden === ok) r.hidden = !ok; if (ok) shown++; });
                tb._cf = { used: true, shown, total: rows.length, keys: use.map(u => u.key) };
                this.cfNote(tb);
            }
            cfNote(tb) {
                let el = tb.nextElementSibling; if (!(el && el.classList.contains('cf-note'))) el = null;
                const c = tb._cf, html = c && c.used ? `🔎 Column filters: showing <strong>${fmtNum(c.shown)}</strong> of ${fmtNum(c.total)} rows · <button class="underline text-blue-700 print-hide" onclick="app.cfClearKeys('${(c.keys || []).map(k => encodeURIComponent(k)).join(',')}')">clear these filters</button>` : '';
                if (!html) { if (el) el.remove(); return; }
                if (!el) { el = document.createElement('div'); el.className = 'cf-note px-3 py-1.5 text-xs text-indigo-900 bg-indigo-50 border-t border-indigo-200'; tb.insertAdjacentElement('afterend', el); }
                if (el.innerHTML !== html) el.innerHTML = html;
            }
            // The strip at the top of every page while any column filter is on: what is on, what it hides here, ✕ to remove one.
            cfStrip(view) {
                let el = view.querySelector(':scope > .cf-strip');
                if (!ColFilter.active()) { document.querySelectorAll('.cf-strip').forEach(x => x.remove()); return; }
                const F = ColFilter.all(), used = new Set(), tbls = [...view.querySelectorAll('table')].filter(t => t._cf && t._cf.used);
                tbls.forEach(t => t._cf.keys.forEach(k => used.add(k)));
                Object.values(this._cfVuln || {}).forEach(v => { if (this.currentView === 'vuln' && v.used) v.keys.forEach(k => used.add(k)); });
                const hidden = tbls.reduce((n, t) => n + t._cf.total - t._cf.shown, 0) + (this.currentView === 'vuln' ? Object.values(this._cfVuln || {}).reduce((n, v) => n + (v.hidden || 0), 0) : 0);
                const chips = Object.entries(F).map(([k, f]) => `<span class="inline-flex items-center gap-1 rounded-full border ${used.has(k) ? 'border-indigo-400 bg-white' : 'border-dashed border-gray-400 bg-gray-50 text-gray-600'} px-2 py-0.5"><strong>${esc(ColFilter.name(k))}</strong>: ${esc(ColFilter.summary(k, f))}${used.has(k) ? '' : ' <em class="text-[10px]">(not on this page)</em>'}<button class="print-hide text-gray-500 hover:text-red-700 ml-0.5" data-k="${esc(k)}" onclick="app.cfClearKeys(encodeURIComponent(this.dataset.k))" aria-label="Remove the ${esc(ColFilter.name(k))} filter" title="Remove this filter">✕</button></span>`).join(' ');
                const html = `<div class="flex flex-wrap items-center gap-2"><span class="font-semibold">🔎 Column filters on</span>${chips}<span class="text-xs text-indigo-900">${hidden ? `· ${fmtNum(hidden)} row${hidden === 1 ? '' : 's'} hidden on this page` : '· nothing hidden on this page'} · machine lists and downloads follow them</span><button class="print-hide underline text-blue-700 text-xs" onclick="app.cfClearKeys()">Clear all</button></div>`;
                if (!el) { el = document.createElement('div'); el.className = 'cf-strip mb-3 rounded-lg border-2 border-indigo-300 bg-indigo-50 px-4 py-2 text-sm text-indigo-950'; el.setAttribute('role', 'status'); view.prepend(el); }
                if (el.innerHTML !== html) el.innerHTML = html;
            }
            cfClearKeys(list) {
                if (list === undefined) ColFilter.clear(); else String(list).split(',').filter(Boolean).forEach(k => ColFilter.set(decodeURIComponent(k), null));
                this.cfRefresh();
            }
            cfRefresh() {
                PerfLog.begin('action: column filter');
                if (this.currentView === 'vuln' && this.vulnData) { ['assets', 'fixes'].forEach(t => { if (this.vulnState?.tables?.[t]) { this.vulnState.tables[t].page = 0; this.renderVulnTable(t); } }); }
                this.decorate();
                const p = document.getElementById('cf-pop'); if (p && p._src) this.cfFill(p);
            }
            // ▾ on a heading: a small panel. Few values: tick the ones to keep. Numbers and dates: from / to. Names and titles: a search.
            cfOpen(btn, vtab, vkey) {
                let src;
                if (vtab) {
                    const cfg = this.vulnTabConfig(vtab), c = cfg.cols.find(x => x.key === vkey); if (!c) return;
                    const key = ColFilter.canon(c.label);
                    src = { key, label: c.label, cells: cfg.rows.map(r => this.cfVulnCell(vtab, c, r, key)) };
                } else {
                    const th = btn.closest('th'), tb = th.closest('table'), col = [...th.parentNode.cells].indexOf(th), key = ColFilter.canon(th.dataset.label);
                    src = { key, label: th.dataset.label, cells: this.cfRows(tb).map(r => this.cfCell(key, r.cells[col], r)) };
                }
                const vals = src.cells.filter(c => c.v && c.v !== '-'), nums = vals.filter(c => c.n !== null);
                const SETKEYS = ['team', 'os', 'tier', 'priority', 'service', 'exposure', 'environment'];
                let kind = SETKEYS.includes(src.key) ? 'set' : (vals.length && nums.length / vals.length >= 0.8) ? (Math.max(...nums.map(c => c.n)) > 1e11 ? 'date' : 'num')
                    : (src.key === 'machine' || src.key === 'fix' || new Set(vals.map(c => c.v)).size > 40) ? 'text' : 'set';
                const cur = ColFilter.all()[src.key]; if (cur && (cur.kind === kind || (cur.kind === 'text' && kind === 'set'))) kind = cur.kind;
                src.kind = kind;
                let p = document.getElementById('cf-pop'); if (p) p.remove();
                p = document.createElement('div'); p.id = 'cf-pop'; p.setAttribute('role', 'dialog'); p.setAttribute('aria-label', 'Filter by ' + src.label);
                p.className = 'fixed z-50 bg-white border border-slate-300 rounded-lg shadow-xl p-3 text-sm w-80 max-h-[70vh] flex flex-col print-hide';
                p._src = src; document.body.appendChild(p);
                const r = btn.getBoundingClientRect();
                p.style.left = Math.max(8, Math.min(r.left - 120, window.innerWidth - 336)) + 'px'; p.style.top = Math.min(r.bottom + 4, window.innerHeight - 320) + 'px';
                this.cfFill(p);
                p.querySelector('input')?.focus();
                if (!this._cfDoc) { this._cfDoc = true;
                    document.addEventListener('mousedown', (e) => { const q = document.getElementById('cf-pop'); if (q && !q.contains(e.target) && !e.target.closest('.cf-btn')) q.remove(); });
                    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') document.getElementById('cf-pop')?.remove(); }); }
            }
            cfFill(p) {
                const src = p._src, key = src.key, f = ColFilter.all()[key], kind = src.kind;
                const head = `<div class="flex items-center justify-between mb-2"><strong>Filter: ${esc(src.label)}</strong><button class="text-gray-500 hover:text-gray-800" onclick="document.getElementById('cf-pop').remove()" aria-label="Close">✕</button></div>`;
                const foot = `<div class="flex items-center justify-between gap-2 mt-2 pt-2 border-t text-xs"><span class="text-gray-500">Applies to every list with a column called ${esc(ColFilter.name(key))}, and to machine lists and downloads.</span><button class="shrink-0 px-2 py-1 border rounded hover:bg-gray-50" onclick="app.cfClearKeys(encodeURIComponent(document.getElementById('cf-pop')._src.key))">Clear</button></div>`;
                let body = '';
                if (kind === 'set') {
                    const cnt = new Map(); src.cells.forEach(c => cnt.set(c.v, (cnt.get(c.v) || 0) + 1));
                    (f && f.kind === 'set' ? f.values : []).forEach(v => { if (!cnt.has(v)) cnt.set(v, 0); });
                    const on = new Set(f && f.kind === 'set' ? f.values : []), q = (p._q || '').toLowerCase();
                    const list = [...cnt].sort((a, b) => String(a[0]).localeCompare(String(b[0]), undefined, { numeric: true })).filter(([v]) => !q || String(v).toLowerCase().includes(q));
                    body = `${cnt.size > 10 ? `<input type="search" class="cf-q border border-gray-300 rounded px-2 py-1 text-sm mb-2 w-full" placeholder="Find a value" value="${esc(p._q || '')}" oninput="const p = document.getElementById('cf-pop'); p._q = this.value; app.cfFill(p); const i = p.querySelector('.cf-q'); i.focus(); i.setSelectionRange(i.value.length, i.value.length);">` : ''}
                        <div class="flex gap-3 text-xs mb-1"><span class="text-gray-500">Tick the values to show:</span></div>
                        <div class="overflow-y-auto max-h-64 border rounded divide-y">${list.map(([v, n]) => `<label class="flex items-center gap-2 px-2 py-1 hover:bg-indigo-50 cursor-pointer"><input type="checkbox" class="rounded border-gray-300" data-v="${esc(v)}" ${on.has(v) ? 'checked' : ''} onchange="app.cfTick(this.dataset.v, this.checked)"><span class="flex-1 truncate" title="${esc(v)}">${esc(v)}</span><span class="text-xs text-gray-500">${fmtNum(n)}</span></label>`).join('') || '<p class="p-2 text-xs text-gray-500">No values match.</p>'}</div>`;
                } else if (kind === 'text') {
                    body = `<label class="block text-xs text-gray-600 mb-1">Show rows containing (wildcards * ? or /regex/):</label><input type="search" class="cf-text border border-gray-300 rounded px-2 py-1 text-sm w-full" value="${esc(f && f.kind === 'text' ? f.q : '')}" placeholder="e.g. web or lon1-*db*" oninput="app.cfTextSoon(this.value)"><p class="cf-err text-xs text-red-700 mt-1"></p>`;
                } else {
                    const isD = kind === 'date', t = isD ? 'date' : 'number', mn = f && f.kind === kind ? f.min ?? '' : '', mx = f && f.kind === kind ? f.max ?? '' : '';
                    const ns = src.cells.map(c => c.n).filter(n => n !== null), lo = ns.length ? Math.min(...ns) : null, hi = ns.length ? Math.max(...ns) : null;
                    body = `<div class="grid grid-cols-2 gap-2"><label class="text-xs text-gray-600">${isD ? 'From' : 'At least'}<input type="${t}" class="cf-min border border-gray-300 rounded px-2 py-1 text-sm w-full" value="${esc(mn)}" onchange="app.cfRange()"></label><label class="text-xs text-gray-600">${isD ? 'To' : 'At most'}<input type="${t}" class="cf-max border border-gray-300 rounded px-2 py-1 text-sm w-full" value="${esc(mx)}" onchange="app.cfRange()"></label></div>
                        ${lo !== null ? `<p class="text-xs text-gray-500 mt-1">In this list: ${isD ? `${esc(EolDates.fmt(new Date(lo).toISOString().slice(0, 10)))} to ${esc(EolDates.fmt(new Date(hi).toISOString().slice(0, 10)))}` : `${fmtNum(lo)} to ${fmtNum(hi)}`}. Rows with no value are hidden while this filter is on.</p>` : ''}`;
                }
                p.innerHTML = head + body + foot;
            }
            cfTick(v, on) {
                const p = document.getElementById('cf-pop'); if (!p) return; const key = p._src.key, f = ColFilter.all()[key];
                const S = new Set(f && f.kind === 'set' ? f.values : []); if (on) S.add(v); else S.delete(v);
                ColFilter.set(key, S.size ? { kind: 'set', values: [...S] } : null); this.cfRefresh();
            }
            cfTextSoon(q) {
                clearTimeout(this._cfT); this._cfT = setTimeout(() => {
                    const p = document.getElementById('cf-pop'); if (!p) return; const c = TextSearch.compile(q), err = p.querySelector('.cf-err');
                    if (err) err.textContent = c.ok ? '' : c.error; if (!c.ok) return;
                    ColFilter.set(p._src.key, q.trim() ? { kind: 'text', q: q.trim() } : null);
                    PerfLog.begin('action: column filter');
                    if (this.currentView === 'vuln' && this.vulnData) ['assets', 'fixes'].forEach(t => { if (this.vulnState?.tables?.[t]) { this.vulnState.tables[t].page = 0; this.renderVulnTable(t); } });
                    this.decorate();      // not cfRefresh: the panel keeps the text box being typed in
                }, 300);
            }
            cfRange() {
                const p = document.getElementById('cf-pop'); if (!p) return; const mn = p.querySelector('.cf-min').value, mx = p.querySelector('.cf-max').value;
                ColFilter.set(p._src.key, mn === '' && mx === '' ? null : { kind: p._src.kind, min: mn, max: mx }); this.cfRefresh();
            }
            // Vuln Management's paged lists: the same filters, on the data before paging.
            cfVulnCell(tab, c, r, key) {
                const text = ColFilter.htmlText(c.cell(r)), v = ColFilter.value(key, text, tab === 'assets' ? r.name : '');
                let n = c.num ? ColFilter.num(c.sort(r)) : ColFilter.num(App.sortVal({ dataset: {}, childNodes: [{ textContent: text }] }).n);
                return { v, vals: key === 'machine' ? [v, ColFilter.clean(text)] : [v], n };
            }
            cfVulnRows(tab, cfg, rows) {
                this._cfVuln = this._cfVuln || {};
                if (!ColFilter.active()) { this._cfVuln[tab] = { used: false }; return rows; }
                const cols = cfg.cols, keys = cols.map(c => c.label && c.key !== 'rank' && c.key !== 'sel' ? ColFilter.canon(c.label) : ''), vcache = {};
                const valuesOf = (i) => vcache[i] || (vcache[i] = new Set(cfg.rows.map(r => this.cfVulnCell(tab, cols[i], r, keys[i]).v)));
                const use = ColFilter.applicable(keys, valuesOf);
                if (!use.length) { this._cfVuln[tab] = { used: false }; return rows; }
                const out = rows.filter(r => use.every(u => { const c = this.cfVulnCell(tab, cols[u.col], r, u.key); return ColFilter.pass(u.f, u.key, c.vals, c.n); }));
                this._cfVuln[tab] = { used: true, hidden: rows.length - out.length, keys: use.map(u => u.key) };
                return out;
            }
            cfVulnBtn(tab, c) {
                if (!c.label || c.key === 'rank') return '';
                const on = !!(this._cfVuln?.[tab]?.used && this._cfVuln[tab].keys.includes(ColFilter.canon(c.label)));
                return `<button type="button" class="cf-btn print-hide ml-1 px-1 rounded ${on ? 'text-indigo-800 font-bold' : 'text-gray-400'} hover:text-indigo-800 hover:bg-indigo-50 normal-case" aria-pressed="${on}" title="Filter by ${esc(c.label)}" aria-label="Filter by ${esc(c.label)}" onclick="event.stopPropagation(); app.cfOpen(this, '${tab}', '${c.key}')">${on ? '▾ on' : '▾'}</button>`;
            }
            // Downloads: keep only the rows a drawn list shows (when a filter applies to it); machine facts are checked in hostNames.
            static cfKeep(names, tb) {
                const P = ColFilter.passing(tb); if (!P) return names;
                App._cfUsed = true; return new Set([...names].filter(n => P.has(n)));
            }
            static cfCsvName(name) { if (App._cfUsed || ColFilter.factFilters().length) { App._cfUsed = false; setTimeout(() => StorageService.toast('Filtered download: it follows the column filters'), 2600); return name.replace(/(\.csv)$/, '_filtered$1'); } return name; }
            initDecorate() {
                const main = document.querySelector('main'); if (!main || this._mo) return;
                let queued = false;
                this._mo = new MutationObserver(() => { if (this._sorting || queued) return; queued = true; requestAnimationFrame(() => { queued = false; try { this.decorate(); } catch (e) { console.error('[decorate]', e); } }); });
                this._mo.observe(main, { childList: true, subtree: true });
                // Right-click on a machine: Open / Edit / Copy name
                document.addEventListener('contextmenu', (e) => {
                    const el = e.target.closest('main [data-n], main [data-asset]'); if (!el) return;
                    const n = el.dataset.n || el.dataset.asset, r = StorageService.peek(StorageService.KEYS.ASSET_REGISTER).find(x => x.normalizedName === n); if (!r) return;
                    e.preventDefault(); this.machineMenu(r, e.clientX, e.clientY);
                });
                document.addEventListener('click', (e) => { if (!e.target.closest('#m-menu')) this.machineMenu(null); });
                document.addEventListener('keydown', (e) => { if (e.key === 'Escape') this.machineMenu(null); });
                window.addEventListener('scroll', () => this.machineMenu(null), true);
            }
            machineMenu(r, x, y) {
                let m = document.getElementById('m-menu');
                if (!r) { if (m) m.remove(); return; }
                if (!m) { m = document.createElement('div'); m.id = 'm-menu'; m.setAttribute('role', 'menu'); document.body.appendChild(m); }
                const canWrite = !this.me || this.me.role !== 'viewer', n = esc(r.normalizedName);
                const item = (label, js, extra = '') => `<button role="menuitem" class="block w-full text-left px-3 py-1.5 hover:bg-indigo-50 ${extra}" data-n="${n}" onclick="app.machineMenu(null); ${js}">${label}</button>`;
                m.className = 'fixed z-50 bg-white border border-slate-300 rounded-lg shadow-lg py-1 text-sm min-w-[220px]';
                m.innerHTML = `<div class="px-3 py-1 text-xs text-gray-500 border-b">${esc(r.originalName || r.normalizedName)} · ${esc(r.owner || 'no team')}</div>`
                    + item('Open its page', 'app.openAssetDetail(this.dataset.n)') + (canWrite ? item('✎ Edit team, service, tier…', 'app.editAsset(this.dataset.n)') : '')
                    + item('💬 Comments' + (AssetNotes.count(r.normalizedName) ? ` (${fmtNum(AssetNotes.count(r.normalizedName))})` : (canWrite ? ': add one' : '')), 'app.openNotes(this.dataset.n)')
                    + (() => { const x = r.status !== 'Retired' && this.stale().list.get(r.normalizedName);
                        return (x ? `<div class="px-3 py-1 text-[11px] ${x.all ? 'text-gray-800' : 'text-amber-900'} border-y bg-amber-50/50"><strong>${x.all ? '🕳' : '⏳'} ${esc(this.missLabel(x))}</strong>${this.missLines(x, true).map(l => '<br>' + esc(l)).join('')}</div>` : '')
                            + (!canWrite ? '' : r.status === 'Retired' ? item('↺ Bring back (un-retire)', 'app.unretire(this.dataset.n)') : item('⊘ Retire (decommissioned)…', 'app.retireOne(this.dataset.n)', x ? 'font-semibold' : '')); })()
                    + item('📋 Copy name', `navigator.clipboard && navigator.clipboard.writeText(${JSON.stringify(r.originalName || r.normalizedName).replace(/"/g, '&quot;')}).then(() => StorageService.toast('Copied'))`);
                m.style.left = Math.min(x, window.innerWidth - 240) + 'px'; m.style.top = Math.min(y, window.innerHeight - 230) + 'px';
                m.querySelector('button')?.focus();
            }

            // ---------- One team choice (v4.17): the 👥 Team control in the sidebar. Every report and plan page follows it, and
            // their own team pickers become a label saying the team. The register and Review Queue keep their own filters (they
            // need Unknown and Unrecognised, which are not teams). Starts on the main team from Organisation setup.
            static TEAM_PICKERS = { 'vuln-filter-owner': 'vuln', 'plan-team': 'plan', 'cve-scope': 'cve', 'report-scope-selector': 'reports', 'eol-scope-selector': 'eol', 'ax-scope': 'automox', 'st-scope': 'status', 'rem-f-team': 'remediation' };
            static TEAM_VIEWS = ['dashboard', 'plan', 'cve', 'vuln', 'remediation', 'status', 'reports', 'eol', 'automox', 'register', 'review', 'risk-accept', 'health', 'risk-report'];
            static team() { const T = OrgSettings.teams(), v = Prefs.get('team', null); return v === 'ALL' || T.includes(v) ? v : (OrgSettings.mainTeam() || 'ALL'); }
            static teamLabel(t = App.team()) { return t === 'ALL' ? 'All teams' : t; }
            applyTeamSwitch() {
                const el = document.getElementById('team-switch'); if (!el) return;
                const t = App.team(), opts = ['ALL', ...OrgSettings.teams()];
                el.innerHTML = `<label class="w-full flex items-center justify-between gap-2 px-2.5 py-1 rounded-lg text-xs border border-slate-400 bg-white text-gray-700" title="The team every report and plan page shows (remembered for you)"><span>👥 Team</span>
                    <select id="team-select" onchange="app.setTeam(this.value)" class="border-0 bg-transparent text-xs font-semibold py-0.5 pl-1 pr-6 text-right focus:ring-0" aria-label="Team">${opts.map(v => `<option value="${esc(v)}" ${v === t ? 'selected' : ''}>${esc(App.teamLabel(v))}</option>`).join('')}</select></label>`;
            }
            setTeam(v) {
                PerfLog.begin('action: team → ' + v);
                Prefs.set('team', v); this._cve = null;
                ['reg-f-owner', 'review-filter-owner'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });     // back to the sidebar team
                this.applyTeamSwitch();
                this.switchView(this.currentView || 'dashboard');
            }
            applyTeam(viewId) {
                const t = App.team();
                // every page's own picker: set to the team, hidden, with a label in its place
                Object.keys(App.TEAM_PICKERS).forEach(id => {
                    const sel = document.getElementById(id); if (!sel) return;
                    if ([...sel.options].some(o => o.value === t)) sel.value = t;
                    sel.classList.add('hidden');
                    let chip = sel.nextElementSibling; if (!chip || !chip.classList.contains('team-chip')) { chip = document.createElement('span'); chip.className = 'team-chip text-sm font-semibold text-slate-800'; sel.after(chip); }
                    chip.textContent = App.teamLabel(t); chip.title = 'Change the team with 👥 Team in the sidebar';
                });
                if (viewId === 'vuln' && this.vulnState) this.vulnState.filters = { ...this.vulnState.filters, owner: t };
                else if (viewId === 'cve') { const c = Prefs.get('cve', {}); if (c.team !== t) { Prefs.set('cve', { ...c, team: t }); this._cve = null; } }
                else if (viewId === 'status') { if (!this._stOther) this.stScope = t; this._stOther = false; }
                else if (viewId === 'remediation') { this.remF.team = t; }
                else if (viewId === 'review' && this.reviewState?.filters) { const el = document.getElementById('review-filter-owner'); this.reviewState.filters.owner = el ? el.value : t; }
            }

            // ---------- Status (phase B): every source joined into one status per asset and per team.
            async statusData() {
                const reg = StorageService.live();
                const own = StorageService.peek(StorageService.KEYS.EOL_DATES) || [];
                const products = reg.map(r => EolDates.match(r.os)?.product).filter(Boolean);
                const [vd, dates] = await Promise.all([this.getVulnData({ whole: true }), EolDates.load(products).catch(() => ({ data: {}, failed: products })), RemediationService.refreshQuiet()]);
                let axOk = false;
                if (Demo.api()) { try { axOk = !!(await AutomoxService.ensure()); } catch (e) { axOk = false; } }
                const m = axOk ? AutomoxService.match() : null;
                const cache = new Map();
                const life = (r) => {
                    const st = Lifecycle.stageOf(r), k = (r.os || '') + '|' + st;
                    if (!cache.has(k)) { const l = EolDates.resolve(r.os, st, own, dates.data); cache.set(k, l.bucket ?? EolDates.bucketFor(l.secEnd, st)); }
                    return cache.get(k);
                };
                const allBy = new Set(vd.all.map(d => d.asset));
                const sd = StorageService.peek(StorageService.KEYS.SCAN_DATES);
                const res = StatusEngine.assess({ reg, vd: { ...vd, allBy }, life, scans: (sd && !Array.isArray(sd)) ? sd : {}, axCats: m ? (n) => this.axCats(n, m) : null,
                    tasks: RemediationService.list(), history: this.statusHistory() });
                res.asOf = this.dataAsOf(reg, dates);
                res.eolFailed = dates.failed || [];
                this._status = res;
                return res;
            }
            // When each source was last refreshed, flagged when older than the limits in Organisation setup → Status rules.
            dataAsOf(reg, dates) {
                const S = StatusEngine.settings(), now = Date.now(), out = [];
                const age = (t) => t ? Math.floor((now - t) / StatusEngine.DAY) : null;
                const row = (label, t, limit, note = '') => out.push({ label, t, days: age(t), stale: !t || age(t) > limit, limit, note });
                const seen = reg.filter(r => !r.unrecognised).map(r => StatusEngine.time(r.lastSeen)).filter(Boolean);
                row('Asset export (register)', seen.length ? Math.max(...seen) : 0, S.staleDays.assets);
                const meta = this.loadVulnMeta(), lastImp = [...(meta.imports || [])].reverse()[0];
                row('Qualys findings', lastImp ? StatusEngine.time(lastImp.at) : 0, S.staleDays.findings, lastImp ? (lastImp.source === 'api' ? `API sync (${lastImp.scope || 'every host'})` : 'CSV import: ' + lastImp.file) : '');
                if (Demo.api() && AutomoxService.status?.configured) row('Automox', StatusEngine.time(AutomoxService.status?.last?.at), S.staleDays.automox);
                row('End-of-life dates', EolDates.fetchedAt(), S.staleDays.eol, (dates?.failed || []).length ? `could not refresh: ${dates.failed.join(', ')}` : (EolDates.server() ? 'endoflife.date daily, by the server + your table' : 'endoflife.date + your table'));
                out.push({ label: 'Tasks and exceptions', t: now, days: 0, stale: false, note: 'live' });
                return out;
            }
            asOfHTML(rows) {
                return `<div class="bg-slate-50 border rounded p-3 text-xs"><p class="font-semibold text-sm mb-1">Data as of</p><table class="w-full"><tbody>${rows.map(x => `<tr><td class="pr-3 py-0.5">${x.stale ? '⚠' : '✓'} ${esc(x.label)}</td><td class="pr-3 whitespace-nowrap">${x.t ? esc(new Date(x.t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })) : 'never'}${x.days ? ` (${x.days} d ago)` : ''}</td><td class="text-gray-600">${x.stale ? `<strong>stale</strong> (limit ${x.limit} d)${x.note ? ' · ' : ''}` : ''}${esc(x.note || '')}</td></tr>`).join('')}</tbody></table></div>`;
            }
            teamWordHTML(t) { return StatusEngine.chip(t.word, StatusEngine.TEAM_WORD[t.word]); }
            async renderStatus() {
                const $ = (id) => document.getElementById(id);
                $('st-body').innerHTML = '<p class="text-gray-500">Working out the status…</p>';
                const st = await this.statusData();
                if (this.currentView !== 'status') return;
                const sel = $('st-scope'), cur = this.stScope || 'ALL';
                sel.innerHTML = `<option value="ALL">All teams</option>${st.teams.map(t => `<option value="${esc(t.team)}" ${t.team === cur ? 'selected' : ''}>${esc(t.team)}</option>`).join('')}`;
                if (cur !== 'ALL' && !st.teams.some(t => t.team === cur)) this.stScope = 'ALL';
                sel.value = this.stScope || 'ALL';
                $('st-date').textContent = new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
                const S = st.S, live = S.goLive, tgt = (p) => live ? new Date(StatusEngine.time(live) + S.backlogTargets[p] * StatusEngine.DAY).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '?';
                const head = `<p class="text-xs text-gray-600">Headline: the share of <strong>new</strong> P1/P2 findings (first found since go-live ${esc(live || '?')}) still within their due date. Backlog P1/P2 (found before go-live) have targets ${esc(tgt(1))} (P1) and ${esc(tgt(2))} (P2). Rules: ⚙ Organisation setup → Status rules.</p>`;
                // Change since about a day ago (the previous daily snapshot): ▲ better / ▼ worse, in words for screen readers.
                const delta = (t, k, unit, upIsGood) => {
                    if (!t.prev || t.prev[k] === undefined) return '';
                    const d = t[k] - t.prev[k]; if (!d) return ' · no change';
                    const good = upIsGood ? d > 0 : d < 0;
                    return ` · ${good ? '▲ better' : '▼ worse'} ${d > 0 ? '+' : ''}${fmtNum(d)}${unit}`;
                };
                if ((this.stScope || 'ALL') === 'ALL') {
                    const rows = st.teams.map(t => `<tr class="cursor-pointer hover:bg-blue-50 align-top" data-t="${esc(t.team)}" onclick="app.stOpen(this.dataset.t)">
                        <td class="px-2 py-2 font-semibold">${esc(t.team)}</td><td class="px-2 py-2">${this.teamWordHTML(t)}<div class="text-[11px] text-gray-500">${esc(t.why.join(' · '))}</div></td>
                        <td class="px-2 py-2 text-right font-mono">${t.newP12 ? t.compliance + '%' : '-'}<div class="text-[10px] text-gray-500">${fmtNum(t.newIn)} of ${fmtNum(t.newP12)}${delta(t, 'compliance', '%', true)}</div></td>
                        <td class="px-2 py-2 text-right font-mono">${t.over12 ? '✖ ' + fmtNum(t.over12) : '0'}<div class="text-[10px] text-gray-500">${delta(t, 'over12', '', false)}</div></td>
                        <td class="px-2 py-2 text-right font-mono">${fmtNum(t.bl12)}${t.blOver ? `<div class="text-[10px]">✖ ${fmtNum(t.blOver)} past target</div>` : ''}<div class="text-[10px] text-gray-500">${delta(t, 'bl12', '', false)}</div></td>
                        <td class="px-2 py-2 text-right font-mono text-xs whitespace-nowrap">✖ ${t.by.x} ▲ ${t.by.a} ◐ ${t.by.w} ✓ ${t.by.ok} ? ${t.by.u}</td>
                        <td class="px-2 py-2 text-right font-mono">${t.unsupported ? '✖ ' + t.unsupported : '0'}</td>
                        <td class="px-2 py-2 text-right font-mono">${t.coverage}%</td>
                        <td class="px-2 py-2 text-right font-mono">${t.patchPct === null ? '–' : t.patchPct + '%'}</td>
                        <td class="px-2 py-2 text-right font-mono text-xs">${t.tierGap}% · ${t.assets ? Math.round(100 * t.noExp / t.assets) : 0}%</td></tr>`).join('');
                    $('st-body').innerHTML = `${this.asOfHTML(st.asOf)}${head}
                        <div class="bg-white border rounded overflow-x-auto"><table class="min-w-full text-sm"><thead class="bg-gray-50 text-gray-600 text-xs"><tr>
                        <th class="px-2 py-2 text-left">Team</th><th class="px-2 py-2 text-left">Status</th><th class="px-2 py-2 text-right" title="New P1/P2 findings within their due date">P1/P2 in SLA</th><th class="px-2 py-2 text-right">P1/P2 overdue</th><th class="px-2 py-2 text-right">Backlog P1/P2</th>
                        <th class="px-2 py-2 text-right">Assets ✖ ▲ ◐ ✓ ?</th><th class="px-2 py-2 text-right">Unsupported OS</th><th class="px-2 py-2 text-right">Scan coverage</th><th class="px-2 py-2 text-right" title="Assets with a working Automox agent (teams patched by Automox)">Agent coverage</th><th class="px-2 py-2 text-right" title="no tier · exposure unknown">Gaps: tier · exposure</th>
                        </tr></thead><tbody class="divide-y">${rows}</tbody></table></div>
                        <p class="text-[11px] text-gray-500">Asset states: ✖ Overdue (a P1/P2 past its due date, an unsupported OS, no Automox agent, an expired acceptance) · ▲ Action (P1/P2 not tracked by a task, OS ends within ${S.eolActionMonths} months, patch policy failing) · ◐ Watch · ✓ OK · ? Unknown (not scanned in ${S.scanStaleDays} days or not in the Qualys data). Click a team for its list.</p>`;
                    return;
                }
                const t = st.teams.find(x => x.team === this.stScope);
                const mine = st.assets.filter(a => a.team === this.stScope).sort((x, y) => StatusEngine.ORDER[x.overall] - StatusEngine.ORDER[y.overall] || (x.worstP - y.worstP) || ((x.tier || 2) - (y.tier || 2)) || x.name.localeCompare(y.name));
                const f = this.stFilter || 'act';
                const shown = mine.filter(a => f === 'all' || (f === 'act' ? (a.overall === 'x' || a.overall === 'a') : a.overall === f));
                const tile = (label, v, sub) => `<div class="p-3 rounded border bg-white"><p class="text-[10px] uppercase text-gray-500 font-semibold">${label}</p><p class="text-xl font-bold">${v}</p><p class="text-[11px] text-gray-600">${sub}</p></div>`;
                const cell = (c) => `<td class="px-2 py-1.5 text-xs" title="${esc(c.why)}">${StatusEngine.chip(c.s)}<div class="text-[10px] text-gray-500">${esc(c.why)}</div></td>`;
                const chipBtn = (k, label, n) => `<button onclick="app.stFilt('${k}')" class="px-2 py-1 rounded border text-xs ${f === k ? 'bg-slate-800 text-white' : 'bg-white'}">${label} (${fmtNum(n)})</button>`;
                $('st-body').innerHTML = `${this.asOfHTML(st.asOf)}
                    <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
                        ${tile('Status', this.teamWordHTML(t), esc(t.why.join(' · ')))}
                        ${tile('P1/P2 in SLA (new)', t.newP12 ? t.compliance + '%' : '-', `${fmtNum(t.newIn)} of ${fmtNum(t.newP12)} new P1/P2 within due date`)}
                        ${tile('P1/P2 overdue', fmtNum(t.over12), 'new and backlog')}
                        ${tile('Backlog P1/P2', fmtNum(t.bl12), `targets ${esc(tgt(1))} / ${esc(tgt(2))}${t.blOver ? ` · ✖ ${fmtNum(t.blOver)} past target` : ''}`)}
                        ${tile('Coverage', t.coverage + '%', `scanned in ${S.scanStaleDays} d · agent ${t.patchPct === null ? 'n/a' : t.patchPct + '%'} · no tier ${t.tierGap}%`)}
                    </div>${head}
                    <div class="flex flex-wrap gap-2 items-center"><span class="text-sm font-semibold">Assets:</span>${chipBtn('act', '✖ ▲ needs doing now', t.by.x + t.by.a)}${chipBtn('x', '✖ Overdue', t.by.x)}${chipBtn('a', '▲ Action', t.by.a)}${chipBtn('w', '◐ Watch', t.by.w)}${chipBtn('u', '? Unknown', t.by.u)}${chipBtn('ok', '✓ OK', t.by.ok)}${chipBtn('all', 'All', mine.length)}</div>
                    <div class="bg-white border rounded overflow-x-auto"><table class="min-w-full text-sm"><thead class="bg-gray-50 text-gray-600 text-xs"><tr>
                        <th class="px-2 py-2 text-left">Asset</th><th class="px-2 py-2 text-left">OS</th><th class="px-2 py-2">Tier</th><th class="px-2 py-2 text-left">Overall</th><th class="px-2 py-2 text-left">Vulnerabilities</th><th class="px-2 py-2 text-left">Scan</th><th class="px-2 py-2 text-left">End of life</th><th class="px-2 py-2 text-left">Patching</th><th class="px-2 py-2 text-left">Exceptions</th>
                    </tr></thead><tbody class="divide-y">${shown.slice(0, 400).map(a => `<tr class="align-top cursor-pointer hover:bg-blue-50" data-n="${esc(a.name)}" onclick="app.openAssetDetail(this.dataset.n)">
                        <td class="px-2 py-1.5 font-mono text-xs">${esc(a.name)}<div class="text-[10px] font-sans text-gray-500">${a.p1 ? `${a.p1} P1 · ` : ''}${a.p2 ? `${a.p2} P2 · ` : ''}${fmtNum(a.open)} open</div></td>
                        ${Lifecycle.osCell(a.r)}<td class="px-2 py-1.5 text-center text-xs">${StatusEngine.tierCell(a.r)}</td><td class="px-2 py-1.5">${StatusEngine.chip(a.overall)}</td>
                        ${cell(a.checks.vuln)}${cell(a.checks.cov)}${cell(a.checks.eol)}${cell(a.checks.patch)}${cell(a.checks.exc)}</tr>`).join('') || '<tr><td colspan="9" class="px-2 py-6 text-center text-gray-500 italic">None.</td></tr>'}</tbody></table></div>
                    ${shown.length > 400 ? `<p class="text-xs text-gray-500">Showing 400 of ${fmtNum(shown.length)}.</p>` : ''}
                    <h4 class="font-bold pt-2">Trend</h4>${this.statusTrendHTML(this.stScope, S)}`;
            }
            stOpen(team) {
                this.stFilter = 'act';
                if (team === 'ALL' || OrgSettings.teams().includes(team)) { if (team !== App.team()) { this.setTeam(team); return; } this.stScope = team; }
                else { this.stScope = team; this._stOther = true; if (this.currentView !== 'status') { this.switchView('status'); return; } }
                this.renderStatus();
            }
            stFilt(k) { this.stFilter = k; this.renderStatus(); }
            // Dashboard: the estate headline from the same engine.
            // Reads the latest snapshot (saved after each applied sync), so landing on the Dashboard does not load every finding.
            async renderDashStatus() {
                const el = document.getElementById('dash-status'); if (!el) return;
                try {
                    const hist = this.statusHistory(), snap = hist[hist.length - 1];
                    if (!snap) { el.innerHTML = `<div class="bg-white border rounded p-4 text-sm"><strong>🚦 Status by team:</strong> no snapshot yet. <button class="underline text-blue-800" onclick="app.switchView('status')">Open the Status page</button> to work it out; a snapshot is saved after each applied Qualys sync.</div>`; return; }
                    const st = { teams: snap.teams || [] };
                    el.innerHTML = `<div class="bg-white border rounded p-4"><div class="flex justify-between items-baseline mb-2"><h4 class="font-bold">🚦 Status by team <span class="text-xs font-normal text-gray-500">as of ${esc(new Date(snap.at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }))}</span></h4><button class="text-xs underline text-blue-800" onclick="app.switchView('status')">open the Status page (live)</button></div>
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-sm">${st.teams.map(t => `<button class="flex justify-between gap-3 text-left hover:bg-blue-50 rounded px-1" data-t="${esc(t.team)}" onclick="app.switchView('status'); app.stOpen(this.dataset.t)"><span class="font-semibold">${esc(t.team)}${t.team === App.team() ? ' <span class="text-xs font-normal text-indigo-700" title="Your team (👥 Team in the sidebar)">◀ your team</span>' : ''}</span><span>${this.teamWordHTML(t)} <span class="text-xs text-gray-600">${t.newP12 ? t.compliance + '% in SLA' : ''}${t.over12 ? ` · ✖ ${fmtNum(t.over12)} overdue` : ''}</span></span></button>`).join('')}</div></div>`;
                } catch (e) { console.error('[Status] dashboard', e); }
            }

            // ---------- Status trend (phase D): one snapshot per applied sync, charts on the team page.
            async saveStatusSnapshot(source = 'sync', syncId = '') {
                if (this.me && this.me.role === 'viewer') return null;
                const st = await this.statusData();
                const hist = StorageService.load(StorageService.KEYS.STATUS_HISTORY);
                const list = Array.isArray(hist) ? hist : [];
                if (syncId && list.some(x => x.syncId === syncId)) return null;
                const snap = { at: new Date().toISOString(), source, syncId, goLive: st.S.goLive,
                    teams: st.teams.map(t => ({ team: t.team, word: t.word, assets: t.assets, compliance: t.compliance, newP12: t.newP12, newIn: t.newIn, over12: t.over12,
                        bl1: t.bl1, bl2: t.bl2, bl12: t.bl12, blOver: t.blOver, by: t.by, coverage: t.coverage, tierGap: t.tierGap, unsupported: t.unsupported })) };
                StorageService.save(StorageService.KEYS.STATUS_HISTORY, [...list, snap].slice(-400));
                return snap;
            }
            statusHistory() { const h = StorageService.peek(StorageService.KEYS.STATUS_HISTORY); return Array.isArray(h) ? h : []; }
            // Small single-axis line chart (inline SVG). series: [{ name, pts: [{t, v}], dash, color }]; hover titles on the points.
            lineChartSVG({ series, yMax, fmt = (v) => fmtNum(v), title }) {
                const W = 620, H = 200, L = 48, R = 110, T = 12, B = 28;
                const all = series.flatMap(s => s.pts);
                if (!all.length) return '';
                const t0 = Math.min(...all.map(p => p.t)), t1 = Math.max(...all.map(p => p.t), t0 + StatusEngine.DAY);
                const ym = yMax || Math.max(1, ...all.map(p => p.v));
                const x = (t) => L + (W - L - R) * (t - t0) / (t1 - t0), y = (v) => T + (H - T - B) * (1 - v / ym);
                const day = (t) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
                const grid = [0, 0.5, 1].map(f => `<line x1="${L}" x2="${W - R}" y1="${y(ym * f)}" y2="${y(ym * f)}" stroke="#e5e7eb" stroke-width="1"/><text x="${L - 6}" y="${y(ym * f) + 4}" text-anchor="end" font-size="10" fill="#6b7280">${esc(fmt(ym * f))}</text>`).join('');
                const xl = `<text x="${L}" y="${H - 8}" font-size="10" fill="#6b7280">${esc(day(t0))}</text><text x="${W - R}" y="${H - 8}" font-size="10" fill="#6b7280" text-anchor="end">${esc(day(t1))}</text>`;
                const lines = series.map(s => {
                    const pts = s.pts.slice().sort((a, b) => a.t - b.t);
                    const d = pts.map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join('');
                    const last = pts[pts.length - 1];
                    const marks = s.dash ? '' : pts.map(p => `<circle cx="${x(p.t).toFixed(1)}" cy="${y(p.v).toFixed(1)}" r="4" fill="${s.color}" stroke="#fff" stroke-width="2"><title>${esc(s.name)} · ${esc(day(p.t))}: ${esc(fmt(p.v))}</title></circle>`).join('');
                    return `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" ${s.dash ? 'stroke-dasharray="5 4"' : ''} stroke-linejoin="round"/>${marks}
                        <text x="${(x(last.t) + 6).toFixed(1)}" y="${(y(last.v) + 4).toFixed(1)}" font-size="11" fill="#374151">${esc(s.name)}: ${esc(fmt(last.v))}</text>`;
                }).join('');
                const legend = series.length > 1 ? `<div class="flex gap-4 text-xs text-gray-700 mt-1">${series.map(s => `<span class="inline-flex items-center gap-1"><svg width="22" height="8"><line x1="0" x2="22" y1="4" y2="4" stroke="${s.color}" stroke-width="2" ${s.dash ? 'stroke-dasharray="5 4"' : ''}/></svg>${esc(s.name)}</span>`).join('')}</div>` : '';
                return `<figure class="bg-white border rounded p-3"><figcaption class="text-sm font-semibold mb-1">${esc(title)}</figcaption><svg viewBox="0 0 ${W} ${H}" class="w-full max-w-3xl" role="img" aria-label="${esc(title)}">${grid}${xl}${lines}</svg>${legend}</figure>`;
            }
            statusTrendHTML(team, S) {
                const hist = this.statusHistory().map(h => ({ t: StatusEngine.time(h.at), x: (h.teams || []).find(z => z.team === team), goLive: h.goLive })).filter(h => h.x && h.t);
                if (!hist.length) return `<div class="bg-white border rounded p-3 text-sm text-gray-600">No trend yet: a snapshot is saved after each applied Qualys sync${this.me && this.me.role === 'viewer' ? '' : ' (or press <button class="underline text-blue-800" onclick="app.stSnapNow()">save a snapshot now</button>)'}.</div>`;
                const comp = this.lineChartSVG({ title: 'New P1/P2 findings within their due date', yMax: 100, fmt: (v) => Math.round(v) + '%',
                    series: [{ name: 'in SLA', color: '#2563eb', pts: hist.map(h => ({ t: h.t, v: h.x.compliance })) }] });
                // Burn-down target: P1 backlog to 0 by go-live + P1 target, P2 by go-live + P2 target, from the first snapshot's counts.
                const live = StatusEngine.time(S.goLive), first = hist.find(h => h.t >= live) || hist[0];
                const b1 = first.x.bl1 ?? 0, b2 = first.x.bl2 ?? 0, D = StatusEngine.DAY, T1 = live + S.backlogTargets[1] * D, T2 = live + S.backlogTargets[2] * D;
                const ideal = (t) => b1 * Math.max(0, 1 - (t - live) / (T1 - live)) + b2 * Math.max(0, 1 - (t - live) / (T2 - live));
                const tEnd = Math.max(T2, hist[hist.length - 1].t);
                const tgt = [live, T1, T2, tEnd].filter((v, i, a) => a.indexOf(v) === i).sort((a, b) => a - b).map(t => ({ t, v: Math.round(ideal(t)) }));
                const burn = live ? this.lineChartSVG({ title: 'Backlog P1/P2 still open, against the target', fmt: (v) => fmtNum(v),
                    series: [{ name: 'open', color: '#2563eb', pts: hist.map(h => ({ t: h.t, v: h.x.bl12 })) }, { name: 'target', color: '#6b7280', dash: true, pts: tgt }] }) : '';
                const rows = hist.slice(-30).reverse().map(h => `<tr><td class="pr-3">${esc(new Date(h.t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }))}</td><td class="pr-3">${StatusEngine.chip(h.x.word, StatusEngine.TEAM_WORD[h.x.word])}</td><td class="pr-3 text-right">${h.x.newP12 ? h.x.compliance + '%' : '-'}</td><td class="pr-3 text-right">${fmtNum(h.x.over12)}</td><td class="pr-3 text-right">${fmtNum(h.x.bl12)}</td><td class="text-right">${fmtNum(Math.round(ideal(h.t)))}</td></tr>`).join('');
                return `<div class="grid grid-cols-1 xl:grid-cols-2 gap-3">${comp}${burn}</div>
                    <details class="text-xs"><summary class="cursor-pointer font-semibold text-sm">Trend as a table (${hist.length} snapshots)</summary><table class="mt-1"><thead class="text-gray-500"><tr><th class="pr-3 text-left">When</th><th class="pr-3 text-left">Status</th><th class="pr-3 text-right">P1/P2 in SLA</th><th class="pr-3 text-right">Overdue</th><th class="pr-3 text-right">Backlog open</th><th class="text-right">Target</th></tr></thead><tbody>${rows}</tbody></table></details>`;
            }
            async stSnapNow() { await this.saveStatusSnapshot('manual'); StorageService.toast('Snapshot saved'); this.renderStatus(); }

            // ---------- Status rules (settings for StatusEngine) + data gaps
            // ---- Organisation setup (v3.20): team lists everywhere come from the settings
            fillTeamSelects() {
                const T = OrgSettings.teams(), main = OrgSettings.mainTeam();
                const opt = (v, l) => `<option value="${esc(v)}">${esc(l)}</option>`;
                const team = (fmt = (t) => t) => T.map(t => opt(t, fmt(t))).join('');
                const TL = OrgSettings.tiers(), tierOpts = TL.map((t, i) => ['A', 'B'].map(h => `<option value="${i + 1}${h}" title="Tier ${i + 1} · ${esc(t.name)}: ${esc(t.desc)} · HA side ${h}">Tier${i + 1}${h}</option>`).join('')).join('');
                const tierFilt = TL.map((t, i) => `<option value="${i + 1}" title="Tier ${i + 1} · ${esc(t.name)}: both HA sides">Tier${i + 1} (A and B)</option><option value="${i + 1}A">Tier${i + 1}A</option><option value="${i + 1}B">Tier${i + 1}B</option>`).join('');
                const th = document.getElementById('reg-tier-th'); if (th) th.title = TL.map((t, i) => `Tier ${i + 1} ${t.name}: ${t.desc}`).join('. ') + '. Set by people.';
                const spec = {
                    'reg-f-crit': opt('ALL', 'All tiers') + tierFilt + opt('0', '? Tier not set'),
                    'bulk-crit': opt('', 'no change') + tierOpts + opt('clear', 'Not set'),
                    'bulk-confirm-tier': opt('0', 'Not set yet') + tierOpts,
                    'edit-asset-criticality': opt('0', 'Not set (counts as Tier 2)') + tierOpts,
                    'review-filter-owner': opt(App.team(), App.teamLabel()) + opt('Unknown', '? No suggested team'),     // v4.19: follows the sidebar team
                    'reg-f-owner': opt(App.team(), App.teamLabel()) + opt('Unknown', '? No team') + opt('Unrecognised', '? Unrecognised'),     // v4.19: follows the sidebar team
                    'bulk-owner': opt('', 'no change') + team() + opt('Unknown', 'Unknown'),
                    'vuln-filter-owner': opt('ALL', 'All teams') + team() + opt('Unrecognised', 'Unrecognised'),
                    'report-scope-selector': opt('ALL', 'All teams') + team(),
                    'ax-scope': opt(main, main) + opt('ALL', 'All teams') + T.filter(t => t !== main).map(t => opt(t, t)).join(''),
                    'eol-scope-selector': opt('ALL', 'All teams') + team(),
                    'cve-scope': opt('ALL', 'All teams') + team(),
                    'rem-f-team': opt('ALL', 'All teams') + team() + opt('Unknown', 'Unknown'),
                    'edit-asset-owner': team() + opt('Unknown', 'Unknown') + opt('Unrecognised', 'Unrecognised')
                };
                Object.entries(spec).forEach(([id, html]) => {
                    const el = document.getElementById(id); if (!el) return;
                    const was = el.value; el.innerHTML = html;
                    if (was !== '' && [...el.options].some(o => o.value === was)) el.value = was;
                });
                if (!this._prefsApplied) { this._prefsApplied = true; Prefs.applyAll(); }      // remembered choices, once per page load
                if (this.vulnState) this.syncVulnFilterControls();
                const bulk = document.getElementById('review-bulk-teams');
                if (bulk) bulk.innerHTML = T.map(t => `<button data-t="${esc(t)}" onclick="app.promptBulkAction('APPROVE', this.dataset.t)" title="Approve the selected machines with this team" class="bg-white border text-blue-700 px-3 py-1 rounded shadow-sm font-medium">✓ Approve as ${esc(t)}</button>`).join('');
                const S = OrgSettings.get();
                const on = document.getElementById('org-name'); if (on) on.textContent = S.orgName || '';
                document.title = 'CyberView' + (S.orgName ? ' · ' + S.orgName : '');
                const hero = document.getElementById('hero-org'); if (hero) hero.textContent = S.orgName || '';
                const ob = document.getElementById('org-banner'); if (ob) ob.classList.toggle('hidden', !OrgSettings.needsSetup());
                const qt = document.getElementById('vuln-query-tips');
                if (qt) qt.innerHTML = `<p class="text-xs text-slate-600 mt-2">Qualys cuts an export off at 50,000 rows, often without saying so. ${esc(S.queryIntro || '')}</p>` + (S.queryTips || []).map(q => `<div class="mt-2"><div class="text-xs font-semibold text-slate-700">${esc(q.label)}</div><div class="flex gap-2 items-start"><code class="vq flex-1 block bg-white border border-slate-300 rounded px-2 py-1 text-xs break-all select-all">${esc(q.query)}</code><button type="button" onclick="app.copyQuery(this)" class="shrink-0 text-xs bg-slate-800 text-white px-2 py-1 rounded hover:bg-slate-700">Copy</button></div></div>`).join('');
            }

            // Text form of the rules on the setup page: one rule per line, "contains web => Platform".
            static orgRulesText(rules, target, withField) {
                return (rules || []).map(r => `${withField && r.field === 'tags' ? 'tags ' : ''}${r.type} ${r.value} => ${r[target]}`).join('\n');
            }
            static orgParseRules(text, target, withField) {
                const out = [], bad = [];
                String(text || '').split('\n').forEach((line, i) => {
                    const l = line.trim(); if (!l || l.startsWith('#')) return;
                    const m = l.match(/^(?:(tags|name)\s+)?(starts|contains|ends|pattern)\s+(.+?)\s+=>\s+(.+)$/i);
                    if (!m || (!withField && m[1])) { bad.push(`line ${i + 1}: "${l}"`); return; }
                    const r = { type: m[2].toLowerCase(), value: m[3], [target]: m[4].trim() };
                    if (withField) r.field = (m[1] || 'name').toLowerCase();
                    if (r.type === 'pattern') { try { new RegExp(r.value, 'i'); } catch (e) { bad.push(`line ${i + 1}: bad pattern ${r.value}`); return; } }
                    out.push(r);
                });
                return { out, bad };
            }

            // ---------- Performance log panel (v4.25), in Organisation setup. Kept in this browser only.
            renderPerfPanel() {
                const el = document.getElementById('perf-panel'); if (!el) return;
                const on = PerfLog.on(), L = PerfLog.entries().slice(-40).reverse(), run = !!this._perfRun;
                const ms = (n) => n >= 1000 ? (n / 1000).toFixed(1) + ' s' : n + ' ms';
                el.innerHTML = `<div class="flex flex-wrap justify-between items-center gap-2"><h4 class="font-bold">⏱ Performance log</h4>
                    <span class="flex flex-wrap gap-2"><button onclick="app.perfToggle()" role="switch" aria-checked="${on}" class="px-3 py-1 rounded border text-sm ${on ? 'bg-indigo-700 text-white border-indigo-700' : 'bg-white'}">${on ? '● Recording' : '○ Not recording'}</button>
                    <button onclick="app.perfRunAll()" ${run ? 'disabled' : ''} class="px-3 py-1 rounded border text-sm bg-white hover:bg-gray-50 disabled:opacity-50">${run ? '⟳ ' + esc(this._perfRun) : '▶ Run the standard check'}</button>
                    <button onclick="app.perfCopy()" class="px-3 py-1 rounded border text-sm bg-slate-800 text-white">📋 Copy the log</button>
                    <button onclick="if (confirm('Clear the performance log in this browser?')) { PerfLog.clear(); app.renderPerfPanel(); }" class="px-3 py-1 rounded border text-sm bg-white">Clear</button></span></div>
                    <p class="text-xs text-gray-600">Times how long pages take in <strong>this browser</strong>: until the page stops changing, the server requests (and how long the server itself took), reads of stored data, and the longest freeze. Turn it on and use the portal as usual, or press <em>Run the standard check</em> (opens the main pages one after another, about a minute), then <em>Copy the log</em> and paste it to whoever is looking at the speed. Nothing is sent anywhere; it is kept in this browser.</p>
                    ${L.length ? `<div class="overflow-x-auto max-h-96 overflow-y-auto"><table class="min-w-full text-xs" data-nosort><thead class="bg-gray-50 text-gray-600 sticky top-0"><tr><th class="px-2 py-1 text-left">When</th><th class="px-2 py-1 text-left">What</th><th class="px-2 py-1 text-right">Total</th><th class="px-2 py-1 text-right">Server requests</th><th class="px-2 py-1 text-right">Slowest request</th><th class="px-2 py-1 text-right">Server time</th><th class="px-2 py-1 text-right">Data</th><th class="px-2 py-1 text-right">Reads / copies</th><th class="px-2 py-1 text-right">Busy (longest)</th><th class="px-2 py-1 text-left">Where the time went</th><th class="px-2 py-1 text-left">Still changing</th></tr></thead>
                        <tbody class="divide-y">${L.map(e => `<tr class="${e.ms > 3000 ? 'bg-amber-50' : ''}"><td class="px-2 py-1 whitespace-nowrap">${esc(App.whenText(Date.parse(e.at)))}</td><td class="px-2 py-1">${esc(e.what)}</td><td class="px-2 py-1 text-right font-semibold">${e.ms > 3000 ? '⚠ ' : ''}${ms(e.ms)}${e.cut ? ' (cut short)' : ''}</td><td class="px-2 py-1 text-right">${e.api}</td><td class="px-2 py-1 text-right" title="${esc(e.slowest.map(r => r.u + ' ' + r.ms + ' ms').join('\n'))}">${e.apiMs ? ms(e.apiMs) + (e.slowest[0] ? ' · ' + esc(e.slowest[0].u) : '') : '-'}</td><td class="px-2 py-1 text-right">${e.srvMs ? ms(e.srvMs) : '-'}</td><td class="px-2 py-1 text-right">${e.kb ? fmtNum(e.kb) + ' KB' : '-'}</td><td class="px-2 py-1 text-right">${e.reads} / ${e.copies}</td><td class="px-2 py-1 text-right">${e.busy ? ms(e.busy) : '-'}${e.longest ? ' (' + ms(e.longest) + ')' : ''}</td><td class="px-2 py-1 font-mono text-[10px]">${esc((e.work || []).slice(0, 3).map(([k, ms, n]) => k + ' ' + ms + (n > 1 ? '×' + n : '')).join(', ') || '-')}</td><td class="px-2 py-1 font-mono text-[10px]">${esc((e.tail || []).map(([w, n]) => w + ' ×' + n).join(', ') || '-')}</td></tr>`).join('')}</tbody></table></div>`
                        : `<p class="text-sm text-gray-500">${on ? 'Recording: open a few pages and they appear here.' : 'Nothing recorded yet.'}</p>`}`;
            }
            perfToggle() { PerfLog.setOn(!PerfLog.on()); this.renderPerfPanel(); StorageService.toast(PerfLog.on() ? 'Recording page timings in this browser' : 'Performance log stopped'); }
            perfCopy() {
                const t = PerfLog.text(); if (!PerfLog.entries().length) { StorageService.toast('The log is empty'); return; }
                const done = () => StorageService.toast('Log copied: paste it into your message');
                if (navigator.clipboard) navigator.clipboard.writeText(t).then(done, () => prompt('Copy the log:', t)); else prompt('Copy the log:', t);
            }
            // ▶ Run the standard check: the main pages one after another (each measured), plus a CVE look-up, then back here
            async perfRunAll() {
                if (this._perfRun) return;
                if (!PerfLog.on()) PerfLog.setOn(true);
                const pages = ['dashboard', 'vuln', 'plan', 'cve', 'status', 'reports', 'eol', 'automox', 'register', 'review', 'risk-accept', 'health'];
                for (const [i, v] of pages.entries()) {
                    this._perfRun = `${i + 1} of ${pages.length + 1}: ${v}`;
                    this.switchView(v); await PerfLog.waitDone();
                }
                const cves = CveWatch.open().map(p => p.cve)[0] || 'CVE-2024-6387';
                this._perfRun = `${pages.length + 1} of ${pages.length + 1}: CVE look-up`;
                Prefs.set('cve', { ...Prefs.get('cve', {}), q: cves }); this.cveSel = new Set(); this._cve = null;
                const inp = document.getElementById('cve-input'); if (inp) inp.value = cves;
                this.cveGo(); await PerfLog.waitDone();
                this._perfRun = null;
                this.switchView('org'); await PerfLog.waitDone();
                document.getElementById('perf-panel')?.scrollIntoView({ block: 'start' });
                StorageService.toast('Standard check done: press Copy the log');
            }
            orgServicesHTML(reg, dis, ta) {
                const L = OrgSettings.services(), saved = OrgSettings.servicesSaved(), cnt = new Map();
                reg.forEach(r => { const v = String(r.service || '').trim() || 'Unclassified'; cnt.set(v, (cnt.get(v) || 0) + 1); });
                const norm = (x) => x.toLowerCase().replace(/[\s_-]+/g, '');
                const off = [...cnt.keys()].filter(v => !L.includes(v) && !OrgSettings.NO_SVC.includes(v)).sort((a, b) => a.localeCompare(b));
                const dup = L.filter(v => L.some(w => w !== v && norm(w) === norm(v)));
                const opts = L.map(x => `<option value="${esc(x)}">${esc(x)}</option>`).join('');
                const id = (v) => 'svc-merge-' + encodeURIComponent(v).replace(/[^A-Za-z0-9]/g, '_');
                const mergeRow = (v, why) => `<tr><td class="py-1 pr-3 font-mono">${esc(v)}</td><td class="pr-3 text-right">${fmtNum(cnt.get(v) || 0)}</td><td class="pr-3 text-gray-600">${why}</td><td>${dis ? '' : `<select id="${id(v)}" class="border rounded text-xs py-0.5"><option value="">Merge into…</option>${opts.replace(`<option value="${esc(v)}">${esc(v)}</option>`, '')}</select> <button data-v="${esc(v)}" onclick="app.svcMerge(this.dataset.v)" class="border rounded px-2 py-0.5 text-xs hover:bg-gray-50">Merge</button>`}</td></tr>`;
                return `<div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Services</h4>
                    <p class="text-xs text-gray-600">The services a machine can have: the Edit, bulk edit and Review Queue dropdowns offer this list (plus <em>Unclassified</em>), and the rules that suggest a service must use it. ${saved ? '' : '<strong>Not saved yet:</strong> this list was built from the data (every service already in the register, spelt exactly as stored, and every service the rules name), so nothing is lost; check it and press <em>Save setup</em>.'} Changing the list never changes a machine: use <em>Merge</em> below to move machines from one spelling to another (recorded in History). Administrators can also add a service from a dropdown (＋ New service…).</p>
                    <div class="grid md:grid-cols-2 gap-4"><label class="block text-xs">Services, one per line${ta('org-services', L.join('\n'), 10)}</label>
                        <div class="text-xs"><p class="font-semibold mb-1">In use</p><div class="max-h-56 overflow-y-auto"><table class="min-w-full"><tbody class="divide-y">${[...L, 'Unclassified'].map(v => `<tr><td class="py-0.5 pr-3">${esc(v)}${dup.includes(v) ? ' <span class="text-amber-800 font-semibold">⚠ similar to another</span>' : ''}</td><td class="text-right">${fmtNum(cnt.get(v) || 0)}</td></tr>`).join('')}</tbody></table></div></div></div>
                    ${off.length || dup.length ? `<div class="text-xs border-t pt-2"><p class="font-semibold mb-1">To tidy</p><table class="min-w-full"><tbody class="divide-y">${off.map(v => mergeRow(v, 'not in the list')).join('')}${dup.map(v => mergeRow(v, 'similar to another on the list')).join('')}</tbody></table></div>` : '<p class="text-xs text-green-900">✓ Every machine\'s service is on the list.</p>'}
                </div>`;
            }
            renderOrgSetup() {
                setTimeout(() => this.renderPerfPanel(), 0);
                const S = OrgSettings.get(), stored = OrgSettings.stored();
                const admin = !this.me || this.me.role === 'admin';
                const dis = admin ? '' : 'disabled';
                const ta = (id, v, rows = 6) => `<textarea id="${id}" rows="${rows}" class="w-full border rounded px-2 py-1 font-mono text-xs" ${dis}>${esc(v)}</textarea>`;
                const reg = StorageService.peek(StorageService.KEYS.ASSET_REGISTER) || [];
                const count = (t) => reg.filter(r => r.owner === t).length;
                document.getElementById('org-body').innerHTML = `
                    <div class="${stored ? 'bg-white' : 'bg-amber-50 border-amber-300'} border rounded p-3 text-sm">${stored
                        ? `✓ Saved in the database${stored.savedAt ? ' ' + esc(String(stored.savedAt).slice(0, 16).replace('T', ' ')) : ''}${stored.savedBy ? ' by ' + esc(stored.savedBy) : ''}${stored.savedFrom ? ' (' + esc(stored.savedFrom) + ')' : ''}. Included in backups.`
                        : (OrgSettings.needsSetup() ? '⚠ <strong>Not saved yet, and this portal already has assets.</strong> Imports and Qualys syncs are paused. Check every box below against your organisation (above all the teams and domain suffixes), then press Save setup. If you have a backup or an exported setup with your values, restore or import that instead.' : '⚠ <strong>Not saved in the database yet.</strong> The starting values are saved the first time an administrator opens the portal.')}</div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Organisation and teams</h4>
                        <label class="block text-xs">Name shown under the portal title<br><input id="org-name-in" value="${esc(S.orgName || '')}" class="border rounded px-2 py-1 w-80" ${dis}></label>
                        <div class="grid md:grid-cols-2 gap-4">
                            <label class="block text-xs">Teams, one per line (asset owners)${ta('org-teams', S.teams.join('\n'), 6)}</label>
                            <div class="text-xs space-y-2"><label class="block">Main team<br><select id="org-main" class="border-gray-300 rounded text-sm" ${dis}>${S.teams.map(t => `<option ${t === S.mainTeam ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>
                                <p class="text-gray-600">The main team owns the machines on the inventory list (Import Data), is counted on the Dashboard and shown first on Patch Coverage, and is the default team patched by Automox.</p>
                                <p class="text-gray-600">Assets per team now: ${S.allTeams.map(t => `${esc(t)} ${fmtNum(count(t))}`).join(' · ')}${S.allTeams.length > S.teams.length ? ' (teams found in the register are always kept in the lists)' : ''}.</p></div>
                        </div>
                    </div>
                    ${this.orgServicesHTML(reg, dis, ta)}
                    <div id="perf-panel" class="bg-white border rounded p-4 space-y-3"></div>
                    <div class="bg-white border rounded p-4 space-y-2"><h4 class="font-bold">Tiers (how important a machine is)</h4>
                        <p class="text-xs text-gray-600"><strong>HA side A / B</strong> (v4.23): every tier has two sides, the two halves of a high-availability pair, so you can patch side A one day and side B the next if A went well. The side is for scheduling only: priorities use the tier. Set it with the tier (Tier 1A, 1B…); machine lists can be downloaded per side.</p>
                        <p class="text-xs text-gray-600">Your own names and meanings for the three tiers. People set the tier of each machine in the Asset Register (Edit or bulk edit), like its owner. Tier 1 is the most important; a machine with no tier counts as Tier 2. The starting words follow the NCSC's guidance on critical assets and the systems they rely on.</p>
                        ${OrgSettings.tiers().map((t, i) => `<div class="flex flex-wrap gap-2 items-center text-xs"><span class="font-semibold w-12">Tier ${i + 1}</span><input id="org-tier-n${i}" value="${esc(t.name)}" class="border rounded px-2 py-1 w-40" ${dis}><input id="org-tier-d${i}" value="${esc(t.desc)}" class="border rounded px-2 py-1 flex-1 min-w-[16rem]" ${dis}></div>`).join('')}
                    </div>
                    <div class="bg-white border rounded p-4 space-y-2"><h4 class="font-bold">Matching names</h4>
                        <p class="text-xs text-gray-600">Domain suffixes are removed from the end of every machine name before Qualys, Automox and the register are matched, in this order (one per line). <strong>Changing them changes how machines are matched</strong>: take a backup first.</p>
                        ${ta('org-domains', S.domainSuffixes.join('\n'), 4)}
                    </div>
                    <div class="bg-white border rounded p-4 space-y-2"><h4 class="font-bold">Suggesting an owner and a service for new machines</h4>
                        <p class="text-xs text-gray-600">One rule per line, the first match wins: <code>starts</code>, <code>contains</code>, <code>ends</code> or <code>pattern</code> (a regular expression), the text, <code>=&gt;</code>, then the result. Service rules can test the Qualys tags with <code>tags</code> in front. Lines starting # are notes. People still decide in the Review Queue; Qualys tags are never used for owners.</p>
                        <div class="grid md:grid-cols-2 gap-4">
                            <label class="block text-xs">Owner from the name${ta('org-owner-rules', App.orgRulesText(S.ownerRules, 'team'), 12)}</label>
                            <label class="block text-xs">Service from the name or tags${ta('org-svc-rules', App.orgRulesText(S.serviceRules, 'service', true), 12)}</label>
                        </div>
                        <label class="block text-xs">Owner from the service, when no name rule matched (<code>Monitoring =&gt; Platform</code>)${ta('org-svc-owners', (S.serviceOwners || []).map(x => `${x.service} => ${x.team}`).join('\n'), 4)}</label>
                        <div class="flex flex-wrap items-center gap-2 text-sm border-t pt-2"><span class="font-semibold">Try a name:</span><input id="org-try" placeholder="e.g. web01.example.net" class="border rounded px-2 py-1 w-72" oninput="app.orgTry()"><span id="org-try-out" class="text-xs text-gray-700"></span></div>
                        <p class="text-[11px] text-gray-500">The test uses the rules as saved; save first to try new ones.</p>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-2"><h4 class="font-bold">Words used in the portal</h4>
                        <label class="block text-xs">The team the AI advises (completes "advising … on remediating vulnerabilities")<br><input id="org-ai" value="${esc(S.aiTeam || '')}" class="border rounded px-2 py-1 w-96" ${dis}></label>
                        <label class="block text-xs">Qualys export tip (Data &amp; imports)<br><input id="org-qintro" value="${esc(S.queryIntro || '')}" class="border rounded px-2 py-1 w-full" ${dis}></label>
                        <label class="block text-xs">Example export queries, one per line: <code>label =&gt; query</code>${ta('org-queries', (S.queryTips || []).map(q => `${q.label} => ${q.query}`).join('\n'), 3)}</label>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-2"><h4 class="font-bold">Manual imports (rarely needed)</h4>
                        <p class="text-xs text-gray-600">${Demo.api() ? 'Findings and Automox data arrive by their API syncs, so these imports are not needed day to day.' : 'This copy has no server, so imports are how data gets in.'} The Qualys <strong>asset export</strong> is still the only source of the <strong>end-of-life lifecycle stages and hardware models</strong> (the Qualys API does not supply them), so import it now and then for the End of Life Report. A findings CSV is only for when the API sync is not available.</p>
                        <div class="flex flex-wrap gap-2">
                            <button onclick="app.switchView('import')" class="write-only border px-3 py-1.5 rounded text-sm bg-white hover:bg-gray-50">📥 Import a Qualys asset export or inventory list</button>
                            <button onclick="app.orgImportFindings()" class="write-only border px-3 py-1.5 rounded text-sm bg-white hover:bg-gray-50">📥 Import a Qualys findings CSV</button>
                        </div>
                    </div>
                    <div class="flex flex-wrap gap-3">${admin ? `<button onclick="app.saveOrgSetup()" class="bg-blue-600 text-white px-4 py-2 rounded text-sm font-medium hover:bg-blue-700">Save setup</button>
                        <label class="border px-4 py-2 rounded text-sm cursor-pointer bg-white hover:bg-gray-50">Import JSON<input type="file" accept=".json,application/json" class="hidden" onchange="app.importOrgSetup(event)"></label>` : '<p class="text-sm text-gray-600">Only an administrator can change the setup.</p>'}
                        <button onclick="app.exportOrgSetup()" class="border px-4 py-2 rounded text-sm bg-white hover:bg-gray-50">Export JSON</button></div>`;
            }
            // Organisation setup is the one settings page (v4.5.1): its two parts, the chosen one marked with ● and a heavy outline.
            static settingsPartsHTML(active) {
                const b = (v, label, help) => { const on = v === active; return `<button role="tab" aria-selected="${on}" onclick="app.switchView('${v}')" title="${esc(help)}" class="px-4 py-2 rounded-lg text-sm ${on ? 'border-2 border-slate-800 bg-slate-800 text-white font-semibold' : 'border border-gray-300 bg-white text-gray-700 hover:bg-gray-50'}">${on ? '●' : '○'} ${label}</button>`; };
                return `<div role="tablist" class="flex flex-wrap gap-2 print-hide">${b('org', '⚙ Organisation', 'Teams, tiers, name matching, rules, manual imports')}${b('status-rules', '📐 Status rules', 'Priorities, due dates, backlog, status checks, Patch Plan period')}${b('risk-model', '📊 Risk model', 'The Risk Report scoring: weights, tier multipliers, crown jewels, bands, KEV overrides, SLAs')}<button onclick="app.openAISettings()" class="ml-auto px-4 py-2 rounded-lg text-sm border border-slate-300 bg-white hover:bg-slate-50" title="Which AI writes the remediation plan (kept in this browser)">🤖 AI settings</button></div>`;
            }

            // The findings CSV import lives on Vuln Management (its progress shows there): go there, open the panel, pick the file.
            orgImportFindings() {
                this.switchView('vuln'); this.vulnToggleData(true);
                document.querySelectorAll('#vuln-data-panel .local-only').forEach(el => el.classList.remove('local-only'));   // show the import options for this one import
                document.getElementById('vuln-file-input').click();
            }
            orgTry() {
                const v = document.getElementById('org-try').value, out = document.getElementById('org-try-out');
                if (!v.trim()) { out.textContent = ''; return; }
                const n = AssetIdentityService.normalize(v), svc = ServiceClassificationEngine.infer(v, '');
                const s = ReconciliationEngine.suggestOwner({ normalizedName: n, inferredService: svc }, new Set());
                out.textContent = `matched as "${n}" · service ${svc} · owner ${s.suggestedOwner} (${s.ownershipSource === 'Unknown' ? 'no rule' : s.ownershipSource})`;
            }
            isAdmin() { return !this.me || this.me.role === 'admin'; }
            // "＋ New service…" (administrators): adds it to the list (saved in Organisation setup) and picks it
            svcNew(sel) {
                if (sel.value !== '__new__') { sel.dataset.cur = sel.value; return; }
                const name = (prompt('New service name (it is added to the Services list in Organisation setup):') || '').trim().slice(0, 80);
                const back = () => { sel.value = sel.dataset.cur || (sel.id === 'bulk-service' ? '' : 'Unclassified'); };
                if (!name) { back(); return; }
                if (!OrgSettings.stored()) { alert('Save Organisation setup once first (it holds the Services list); then new services can be added here.'); back(); return; }
                const L = OrgSettings.services(), same = L.find(x => x.toLowerCase() === name.toLowerCase());
                if (same) { StorageService.toast(`"${same}" is already in the list`); }
                else { OrgSettings.save({ ...OrgSettings.stored(), services: [...L, name], savedAt: new Date().toISOString(), savedBy: (this.me && this.me.user) || '', savedFrom: 'new service from a dropdown' }); StorageService.toast(`Added "${name}" to the Services list`); }
                const v = same || name;
                document.querySelectorAll('#edit-asset-service, #bulk-service').forEach(el => { const was = el === sel ? v : el.value; el.innerHTML = OrgSettings.serviceOptions(el.id === 'edit-asset-service' ? was : '', { blank: el.id === 'bulk-service' ? 'no change' : null, admin: this.isAdmin() }); el.value = was; });
                sel.value = v; sel.dataset.cur = v;
                document.getElementById('reg-f-service').dataset.key = '';
            }
            // Organisation setup: merge a spelling into a service on the list (every machine with it), recorded in History
            svcMerge(from) {
                const to = document.getElementById('svc-merge-' + encodeURIComponent(from).replace(/[^A-Za-z0-9]/g, '_'))?.value; if (!to) return;
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER), n = reg.filter(r => String(r.service || '').trim() === from).length;
                if (!n || !confirm(`Change the service of ${n} machine${n === 1 ? '' : 's'} from "${from}" to "${to}"?`)) return;
                reg.forEach(r => { if (String(r.service || '').trim() === from) r.service = to; });
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                const q = ReviewQueueService.getQueue(); let qn = 0; q.forEach(x => { if (x.detectedService === from) { x.detectedService = to; qn++; } }); if (qn) StorageService.save(StorageService.KEYS.REVIEW_QUEUE, q);
                if (OrgSettings.servicesSaved() && OrgSettings.services().includes(from)) OrgSettings.save({ ...OrgSettings.stored(), services: OrgSettings.services().filter(x => x !== from), savedAt: new Date().toISOString(), savedBy: (this.me && this.me.user) || '', savedFrom: 'service merged' });     // the old spelling leaves the list
                this.invalidateVulnData(); StorageService.toast(`${n} machine${n === 1 ? '' : 's'} now "${to}"`); this.renderOrgSetup();
            }
            saveOrgSetup() {
                const v = (id) => document.getElementById(id).value;
                const lines = (id) => v(id).split('\n').map(x => x.trim()).filter(Boolean);
                const cur = OrgSettings.get(), bad = [];
                const teams = [...new Set(lines('org-teams'))];
                if (!teams.length) bad.push('at least one team is needed');
                const own = App.orgParseRules(v('org-owner-rules'), 'team'), svc = App.orgParseRules(v('org-svc-rules'), 'service', true);
                own.bad.forEach(b => bad.push('owner rule ' + b)); svc.bad.forEach(b => bad.push('service rule ' + b));
                own.out.filter(r => !teams.includes(r.team)).forEach(r => bad.push(`owner rule "${r.value}" names team "${r.team}", which is not in the team list`));
                const services = [...new Set(lines('org-services'))].filter(x => !OrgSettings.NO_SVC.includes(x));     // v4.24
                if (services.length) { svc.out.filter(r => !services.includes(r.service)).forEach(r => bad.push(`service rule "${r.value}" names service "${r.service}", which is not in the Services list`)); }
                const svcOwners = [];
                lines('org-svc-owners').forEach(l => { const m = l.match(/^(.+?)\s+=>\s+(.+)$/); if (!m) bad.push('service owner line "' + l + '"'); else if (services.length && !services.includes(m[1].trim())) bad.push(`"${l}": service not in the Services list`); else if (!teams.includes(m[2].trim())) bad.push(`"${l}": team not in the list`); else svcOwners.push({ service: m[1].trim(), team: m[2].trim() }); });
                const queries = [];
                lines('org-queries').forEach(l => { const i = l.indexOf(' => '); if (i < 0) bad.push('query line "' + l + '"'); else queries.push({ label: l.slice(0, i).trim(), query: l.slice(i + 4).trim() }); });
                if (bad.length) { alert('Not saved:\n' + bad.join('\n')); return; }
                const domains = lines('org-domains');
                if (domains.join('\n') !== cur.domainSuffixes.join('\n') && !confirm('The domain suffixes changed. Machines will be matched differently from the next import or sync, which can create duplicate assets. Take a backup first. Save anyway?')) return;
                const main = v('org-main');
                const removed = cur.teams.filter(t => !teams.includes(t));
                if (removed.length && !confirm(`Removed from the team list: ${removed.join(', ')}. Assets that already belong to them keep their owner (the team stays selectable while it is used). Save?`)) return;
                const tierLabels = [0, 1, 2].map(i => ({ name: v('org-tier-n' + i).trim() || OrgSettings.TIER_DEFAULTS[i].name, desc: v('org-tier-d' + i).trim() }));
                OrgSettings.save({ orgName: v('org-name-in').trim(), tierLabels, teams, mainTeam: teams.includes(main) ? main : teams[0], domainSuffixes: domains, ownerRules: own.out, serviceRules: svc.out, serviceOwners: svcOwners, services,
                    aiTeam: v('org-ai').trim(), queryIntro: v('org-qintro').trim(), queryTips: queries, savedAt: new Date().toISOString(), savedBy: (this.me && this.me.user) || '', savedFrom: 'Organisation setup page' });
                this.fillTeamSelects(); this.renderOrgSetup(); StorageService.toast('Organisation setup saved');
                if (StorageService.mode === 'server') this.qxApply(true);     // (the demo applies its syncs itself)
            }
            exportOrgSetup() {
                const { allTeams, _compiled, _svc, ...plain } = OrgSettings.get();
                const a = document.createElement('a');
                a.href = URL.createObjectURL(new Blob([JSON.stringify(plain, null, 2)], { type: 'application/json' }));
                a.download = 'org-settings.json'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
            }
            importOrgSetup(ev) {
                const f = ev.target.files[0]; if (!f) return;
                f.text().then(t => {
                    let o; try { o = JSON.parse(t); } catch (e) { alert('Not a JSON file'); return; }
                    if (!o || !Array.isArray(o.teams) || !Array.isArray(o.domainSuffixes)) { alert('This file is not an organisation setup (no teams or domain suffixes).'); return; }
                    if (!confirm(`Replace the organisation setup with this file (teams: ${o.teams.join(', ')})? Take a backup first if the domain suffixes differ.`)) return;
                    OrgSettings.save({ ...o, savedAt: new Date().toISOString(), savedBy: (this.me && this.me.user) || '', savedFrom: 'imported ' + f.name });
                    this.fillTeamSelects(); this.renderOrgSetup(); StorageService.toast('Organisation setup imported');
                });
                ev.target.value = '';
            }

            // =================== CVE Lookup (v4.14) ===================
            // A CVE from the cyber team -> the Qualys checks that name it -> the machines with it open, and for each machine
            // what Automox will do (the Patch Plan's own rules, App.planClassify). Follows the Risk-accepted switch like every
            // page; machine lists never contain risk-accepted machines. "Nothing found" is never shown as "not affected".
            static cveIds(text) { return [...new Set(String(text || '').toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || [])].slice(0, 20); }
            static CVE_STATE = {
                manual: { w: '✋ Manual fix', order: 0, cls: 'bg-red-50 text-red-900 border-red-300' },
                blocked: { w: '⚠ Automox patch blocked', order: 1, cls: 'bg-amber-50 text-amber-900 border-amber-300' },
                later: { w: '◷ Automox will patch later', order: 1.5, cls: 'bg-sky-50 text-sky-900 border-sky-300 border-dashed' },
                will: { w: '⟳ Automox will patch', order: 2, cls: 'bg-blue-50 text-blue-900 border-blue-300' },
                done: { w: '✓ Installed, awaiting rescan', order: 3, cls: 'bg-green-50 text-green-900 border-green-300' },
                unknown: { w: '? No Automox data', order: 4, cls: 'bg-gray-50 text-gray-700 border-gray-300' }
            };
            // v4.28: a run after the plan's window is "will patch later", not "blocked" (CVE Lookup and a fix's machines)
            static axState(c) { return c && c.b === 'blocked' && c.later ? { ...c, b: 'later', why: `next run is after the next ${+StatusEngine.settings().patchPlanDays || 7} days` } : c; }
            static axDay(t) { return t ? new Date(t).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' }) : ''; }
            // Automox | Next patch run cells: words and a symbol on each (colour-blind users); data-fv = the value the ▾ filter ticks, data-sort = the date
            static axStateTd(c) {
                const s = App.CVE_STATE[c.b] || App.CVE_STATE.unknown, w = s.w.replace(/^\S+\s/, '');
                return `<td class="px-2 py-1.5 text-xs" data-fv="${esc(w)}"><span class="inline-block px-1.5 py-0.5 rounded border font-semibold whitespace-nowrap ${s.cls}">${s.w}</span><div class="text-[10px] text-gray-600 mt-0.5">${esc(c.why || '')}${c.approx ? ' ≈' : ''}</div></td>`;
            }
            static axRunTd(c) {
                const t = c.when || 0, soon = t && (c.b === 'will');
                return `<td class="px-2 py-1.5 text-xs whitespace-nowrap" data-sort="${t || ''}">${t ? `<span class="${soon ? 'font-semibold' : ''}">${esc(App.axDay(t))}</span>${c.policy ? `<div class="text-[10px] text-gray-500 whitespace-normal max-w-[180px]">${esc(c.policy)}</div>` : ''}` : '<span class="text-gray-400">-</span>'}</td>`;
            }
            // "🩹 Automox patch: ✓ yes on 25 of 42 machines (openssh 9.8p1) · ✓ installed on 2 · ✗ not listed on 10 · no agent on 7"
            static cveAxText(c, C) {
                const A = c.axA;
                if (!A) return C.ax ? '' : 'Automox: no Automox data here, so it cannot say whether Automox has the patch';
                const n = (v, w) => `${fmtNum(v)} ${w}${v === 1 ? '' : 's'}`;
                if (!c.machines && !A.extra && !A.unm) return c.hid ? `Automox: nothing to show here: the only machine${c.hid === 1 ? '' : 's'} with it ${c.hid === 1 ? 'is' : 'are'} risk-accepted (hidden)` : 'Automox: no waiting patch for it on any of our machines';
                const bits = [];
                if (c.machines) {
                    bits.push(A.yes ? `✓ yes on ${fmtNum(A.yes)} of ${n(c.machines, 'machine')}${A.pkgs.length ? ` (${A.pkgs.slice(0, 2).join(', ')}${A.pkgs.length > 2 ? `, +${A.pkgs.length - 2} more` : ''})` : ''}${A.approx ? `, ${fmtNum(A.approx)} matched by package name ≈` : ''}` : `✗ not on any of the ${n(c.machines, 'machine')}`);
                    if (A.inst) bits.push(`✓ installed on ${fmtNum(A.inst)}, awaiting rescan`);
                    if (A.yes && A.notListed) bits.push(`✗ not listed on ${fmtNum(A.notListed)}`);
                    if (!A.yes && A.notListed && A.noAgent) bits.push(`${fmtNum(A.notListed)} have an agent`);
                    if (A.noAgent) bits.push(`no agent on ${fmtNum(A.noAgent)}`);
                }
                if (A.extra) bits.push(`also waiting on ${n(A.extra, 'machine')} Qualys has not flagged`);
                if (A.unm) bits.push(`and ${n(A.unm, 'Automox device')} not in the register`);
                return 'Automox patch: ' + bits.join(' · ');
            }
            // 🎩 Red Hat on a CVE card (v4.22), and the RHEL machines Qualys flags where Red Hat says that release is not affected
            static cveRhHTML(doc, id, C) {
                const rhel = C.list.filter(x => x.cves.has(id) && RedHat.major(x.r.os || x.r.qualysOs));
                if (!doc || (doc.none && !rhel.length) || (doc.error && !rhel.length)) return '';
                const notAff = rhel.filter(x => RedHat.forMajor(doc, RedHat.major(x.r.os || x.r.qualysOs)).kind === 'not');
                const links = [...new Set((doc.fixed || []).filter(f => /^Red Hat Enterprise Linux \d+$/.test(f.p)).map(f => f.a))].slice(0, 3);
                const age = doc.at ? ` <span class="text-gray-400 font-normal text-xs">(Red Hat data ${esc(App.whenText(StatusEngine.time(doc.at)))}${doc.stale ? ' · could not refresh, older copy' : ''})</span>` : '';
                return `<div class="mt-1 text-sm"><span class="font-semibold text-slate-800">🎩 ${esc(RedHat.summary(doc))}</span>${age}
                    ${links.length ? ` <span class="text-xs">${links.map(a => `<a class="underline text-blue-800" target="_blank" rel="noopener noreferrer" href="${esc(RedHat.advLink(a))}">${esc(a)}</a>`).join(' ')}</span>` : ''}
                    ${notAff.length ? `<div class="text-xs text-amber-900 bg-amber-50 border border-amber-300 rounded px-2 py-1 mt-1">⚠ Qualys flags ${fmtNum(notAff.length)} RHEL machine${notAff.length === 1 ? '' : 's'} on a release Red Hat says is <strong>not affected</strong>: check those findings (a back-ported fix or a false positive).</div>` : ''}
                    ${doc.statement || doc.mitigation ? `<details class="text-xs text-gray-700 mt-1"><summary class="cursor-pointer text-blue-800">Red Hat's statement${doc.mitigation ? ' and mitigation' : ''}</summary>${doc.statement ? `<p class="mt-1">${esc(doc.statement)}</p>` : ''}${doc.mitigation ? `<p class="mt-1"><strong>Mitigation:</strong> ${esc(doc.mitigation)}</p>` : ''}<p class="mt-1"><a class="underline" target="_blank" rel="noopener noreferrer" href="https://access.redhat.com/security/cve/${esc(id)}">Red Hat's page for ${esc(id)}</a></p></details>` : ''}</div>`;
            }
            // On a RHEL machine's row: what Red Hat says for its release
            static cveRhRow(x, RH) {
                const m = RedHat.major(x.r.os || x.r.qualysOs); if (!m || !RH) return '';
                for (const c of x.cves) {
                    const v = RedHat.forMajor(RH[c], m); if (v.kind === 'none') continue;
                    if (v.kind === 'not') return `<div class="text-[10px] font-semibold text-amber-900 mb-0.5">⚠ Red Hat: RHEL ${m} not affected by ${esc(c)}: check this finding</div>`;
                    if (v.kind === 'fixed' || v.kind === 'eus') return `<div class="text-[10px] text-gray-700 mb-0.5">🎩 Red Hat fix: <span class="font-mono">${esc(v.pkg)}</span> (${esc(v.adv)})</div>`;
                    return `<div class="text-[10px] text-gray-700 mb-0.5">🎩 Red Hat: RHEL ${m} ${esc(RedHat.WORD[v.kind])}</div>`;
                }
                return '';
            }
            static cveAxLine(c, C) {
                const t = App.cveAxText(c, C); if (!t) return '';
                const at = C.axAt ? ` <span class="text-gray-400 font-normal">(Automox data ${esc(new Date(C.axAt).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }))})</span>` : '';
                return `<p class="text-sm font-semibold text-slate-800 mt-1">🩹 ${esc(t)}${at}</p>`;
            }
            cveGo() {
                PerfLog.begin('CVE look-up');
                const $ = (id) => document.getElementById(id);
                this.cveSel = new Set();
                const ids = App.cveIds($('cve-input').value);
                if (!ids.length && $('cve-input').value.trim()) { StorageService.toast('Enter a CVE number such as CVE-2024-6387'); return; }
                Prefs.set('cve', { q: ids.join(' '), team: $('cve-scope').value || 'ALL' });
                this.cveFilter = 'all';
                this.renderCve();
            }
            cveFilt(k) { this.cveFilter = k; this.renderCve(true); }

            // ---------- Watched CVEs (v4.20)
            cvePinHTML(id) {
                const p = CveWatch.get(id), D = App.dateText;
                const form = `<div id="cve-pinform-${esc(id)}" class="hidden mt-2 flex flex-wrap items-end gap-2 text-xs print-hide">
                    <label class="flex flex-col">Note (e.g. the cyber team's ticket)<input id="cve-pin-note-${esc(id)}" value="${esc(p?.note || '')}" class="border rounded px-2 py-1 text-sm w-64"></label>
                    <label class="flex flex-col">Target date (optional)<input type="date" id="cve-pin-target-${esc(id)}" value="${esc(p?.target || '')}" class="border rounded px-2 py-1 text-sm"></label>
                    <button data-c="${esc(id)}" onclick="app.cvePinSave(this.dataset.c)" class="bg-indigo-700 text-white px-3 py-1.5 rounded text-sm">📌 ${p ? 'Save' : 'Pin'}</button></div>`;
                if (!p) return `<div class="mt-2 print-hide"><button data-c="${esc(id)}" onclick="app.cvePinForm(this.dataset.c)" class="write-only border border-indigo-300 text-indigo-800 bg-indigo-50 hover:bg-indigo-100 px-3 py-1 rounded text-xs font-semibold" title="Add it to the Watched CVEs list: its count is tracked after every sync">📌 Pin to watch it</button></div>${form}`;
                return `<div class="mt-2 text-xs bg-indigo-50 border border-indigo-200 rounded px-2 py-1 flex flex-wrap gap-x-2 items-center">📌 <strong>Watched</strong> since ${esc(D(p.at))} by ${esc(p.by)}${p.note ? ' · ' + esc(p.note) : ''}${p.target ? ' · target ' + esc(D(p.target)) : ''}
                    <span class="print-hide"><button data-c="${esc(id)}" onclick="app.cvePinForm(this.dataset.c)" class="write-only underline">Edit</button> · <button data-c="${esc(id)}" onclick="app.cveUnpin(this.dataset.c)" class="write-only underline">Stop watching</button></span></div>${form}`;
            }
            cvePinForm(id) { document.getElementById('cve-pinform-' + id)?.classList.toggle('hidden'); }
            async cvePinSave(id) {
                const note = (document.getElementById('cve-pin-note-' + id)?.value || '').trim().slice(0, 200), target = document.getElementById('cve-pin-target-' + id)?.value || '';
                const was = !!CveWatch.get(id);
                try { await CveWatch.pin(this, id, note, target); } catch (e) { StorageService.toast(e.message); return; }
                StorageService.toast(was ? `${id}: saved` : `${id} pinned: its count is tracked after every sync`);
                this.renderCve(true);
            }
            cveUnpin(id) {
                if (!confirm(`Stop watching ${id}? It moves to the closed list, with its history, and can be watched again.`)) return;
                CveWatch.close(this, id, 'stopped by hand').then(() => this.renderCve(true), e => StorageService.toast(e.message));
            }
            async cveWatchAgain(id) { try { await CveWatch.reopen(this, id); } catch (e) { StorageService.toast(e.message); } this.renderCve(true); }
            cveOpen(id) {
                const cur = Prefs.get('cve', {}), again = this.currentView === 'cve' && App.cveIds(cur.q).join(' ') === id;     // v4.21: a second click closes it
                Prefs.set('cve', { ...cur, q: again ? '' : id }); this.cveSel = new Set(); this._cve = null; this._cveDelta = null;
                const inp = document.getElementById('cve-input'); if (inp) inp.value = again ? '' : id;
                this.switchView('cve');
                if (!again) document.getElementById('cve-out')?.scrollIntoView({ block: 'start' });
            }
            // The table of watched CVEs, for the sidebar team. Counts are official (accepted risk left out, like team status).
            async renderCveWatch() {
                const el = document.getElementById('cve-watch'); if (!el) return;
                await CveWatch.pull();             // v4.49: the server's newest points
                const pins = CveWatch.open(), closed = CveWatch.closed();
                if (!pins.length && !closed.length) { el.innerHTML = ''; return; }
                const seq = this._cwSeq = (this._cwSeq || 0) + 1, tm = App.team(), D = App.dateText;
                const rows = [];
                for (const p of pins) { const C = await this.cveData([p.cve], tm, true); rows.push({ p, C, st: CveWatch.status(p, C) }); }
                if (seq !== this._cwSeq || this.currentView !== 'cve') return;
                let kev = null; if (AIService.load().webResearch !== false) { try { kev = await WebResearch.kev(); } catch (e) { kev = null; } }
                RedHat.get(pins.map(p => p.cve)).catch(() => {});     // v4.22: ready for the copied update
                if (seq !== this._cwSeq || this.currentView !== 'cve') return;
                this._cwRows = rows;
                const n = (C, k) => C.list.filter(x => x.state.b === k).length;
                const cls = { ok: 'text-green-900', a: 'text-amber-900 font-semibold', x: 'text-red-900 font-semibold' };
                const openNow = App.cveIds(Prefs.get('cve', {}).q).join(' ');
                const body = rows.map(({ p, C, st }) => {
                    const first = CveWatch.count((p.hist || [])[0], tm), now = C.list.length, d = first === null ? null : now - first;
                    const title = C.qinfo[0]?.title || '', sel = openNow === p.cve;
                    return `<tr class="align-top cursor-pointer ${sel ? 'bg-indigo-100 outline outline-2 outline-indigo-500' : 'hover:bg-indigo-50'}" data-c="${esc(p.cve)}" onclick="app.cveOpen(this.dataset.c)" title="${sel ? 'Shown below: click again to close it' : 'Click to show it below'}" aria-selected="${sel}">
                        <td class="px-3 py-2"><div class="font-mono font-semibold text-indigo-900">${sel ? '▾ ' : ''}${esc(p.cve)}${kev && kev.get(p.cve) ? ' <span class="text-red-800 text-xs">⚑ KEV</span>' : ''}</div><div class="text-[11px] text-gray-600 max-w-xs truncate" title="${esc(title)}">${esc(title || 'no Qualys check in our data yet')}</div>${p.note ? `<div class="text-[11px] text-gray-500">${esc(p.note)}</div>` : ''}</td>
                        <td class="px-3 py-2 text-right"><span class="text-lg font-bold">${fmtNum(now)}</span><div class="text-[11px] text-gray-500">machines</div></td>
                        <td class="px-3 py-2 text-right whitespace-nowrap">${d === null ? '' : d < 0 ? `<strong class="text-green-900">−${fmtNum(-d)}</strong>` : d > 0 ? `<strong class="text-red-900">+${fmtNum(d)}</strong>` : '±0'}<div class="text-[11px] text-gray-500">since ${esc(D(p.at))}</div></td>
                        <td class="px-3 py-2 text-xs whitespace-nowrap">${C.ax ? `⟳ ${fmtNum(n(C, 'will'))} will patch${n(C, 'later') ? ` · ◷ ${fmtNum(n(C, 'later'))} later` : ''}<br>⚠ ${fmtNum(n(C, 'blocked'))} blocked · ✋ ${fmtNum(n(C, 'manual'))} manual` : '<span class="text-gray-500">no Automox data</span>'}</td>
                        <td class="px-3 py-2 text-xs">${p.target ? `<div class="whitespace-nowrap">${esc(D(p.target))}</div>` : ''}<div class="${cls[st.k] || ''}">${esc(st.w || (p.target ? '' : 'no target'))}</div></td>
                        <td class="px-3 py-2 text-xs font-mono whitespace-nowrap">${esc(CveWatch.trend(p, tm))}</td></tr>`;
                }).join('');
                el.innerHTML = `<div class="border-2 border-indigo-200 rounded-lg overflow-hidden">
                    <div class="bg-indigo-50 px-4 py-2 flex flex-wrap justify-between items-center gap-2"><h3 class="font-bold text-indigo-950">📌 Watched CVEs <span class="font-normal text-sm">· ${esc(App.teamLabel(tm))} · ${fmtNum(pins.length)}</span></h3>
                        <span class="flex gap-2 print-hide">${Demo.api() && pins.length ? `<button id="cve-refresh-all" onclick="app.cveRefreshAll()" class="write-only bg-blue-700 hover:bg-blue-600 text-white px-3 py-1 rounded text-xs disabled:opacity-50" title="Ask Qualys about every watched CVE now (at most 20), then Automox for their machines">⟳ Refresh all pinned</button>` : ''}${pins.length ? `<button onclick="app.cveWatchCopy()" class="bg-slate-800 text-white px-3 py-1 rounded text-xs">📋 Copy update for the cyber team</button>` : ''}</span></div>
                    ${pins.length ? `<div class="overflow-x-auto"><table class="min-w-full text-sm bg-white"><thead class="bg-gray-50 text-gray-600 text-xs"><tr><th class="px-3 py-2 text-left">CVE</th><th class="px-3 py-2 text-right">Open now</th><th class="px-3 py-2 text-right">Change</th><th class="px-3 py-2 text-left">Automox</th><th class="px-3 py-2 text-left">Target</th><th class="px-3 py-2 text-left">Trend</th></tr></thead><tbody class="divide-y">${body}</tbody></table></div>
                        <p class="px-4 py-1.5 text-[11px] text-gray-500 bg-white border-t">Counts leave out risk-accepted machines and findings (like team status). A point is added after every Qualys sync and every Refresh; a CVE at 0 for ${CveWatch.CLEAR_DAYS} days closes itself. Click a row for the full lookup below; click it again to close it.</p>` : '<p class="px-4 py-3 text-sm text-gray-600 bg-white">Nothing watched right now.</p>'}
                    ${closed.length ? `<details class="bg-white border-t px-4 py-2 text-xs"><summary class="cursor-pointer font-semibold">Closed (${fmtNum(closed.length)})</summary><table class="mt-1 min-w-full"><tbody class="divide-y">${closed.slice(0, 50).map(p => `<tr><td class="py-1 pr-3 font-mono">${esc(p.cve)}</td><td class="pr-3">${esc(D(p.at))} → ${esc(D(p.closedAt))}</td><td class="pr-3">${esc(p.closeWhy || '')}${p.closedBy && p.closedBy !== 'automatic' ? ' (' + esc(p.closedBy) + ')' : ''}</td><td class="pr-3 font-mono">${esc(CveWatch.trend(p, 'ALL', 4))}</td><td class="text-right"><button data-c="${esc(p.cve)}" onclick="app.cveWatchAgain(this.dataset.c)" class="write-only underline text-indigo-800">Watch again</button></td></tr>`).join('')}</tbody></table></details>` : ''}</div>`;
            }
            cveWatchText(rows, tm) {
                const D = App.dateText, n = (C, k) => C.list.filter(x => x.state.b === k).length, L = [`Watched CVEs: CyberView ${new Date().toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })}${tm !== 'ALL' ? ' (' + tm + ' team)' : ''}`];
                rows.forEach(({ p, C, st }) => {
                    const first = CveWatch.count((p.hist || [])[0], tm), when = C.list.filter(x => x.state.b === 'will' && x.when).map(x => x.when);
                    L.push('', `${p.cve}${C.qinfo[0] ? ' (' + C.qinfo[0].title + ')' : ''}${p.note ? ' [' + p.note + ']' : ''}`,
                        `  ${C.list.length} machine${C.list.length === 1 ? '' : 's'} open${first !== null ? ` (was ${first} when pinned ${D(p.at)})` : ''}`);
                    if (C.list.length && C.ax) L.push(`  Automox will patch ${n(C, 'will')}${when.length ? ' by ' + new Date(Math.max(...when)).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' }) : ''}${n(C, 'later') ? `; later ${n(C, 'later')}` : ''}; blocked ${n(C, 'blocked')}; manual ${n(C, 'manual')}`);
                    if (p.target || st.w) L.push(`  ${p.target ? 'Target ' + D(p.target) + ': ' : ''}${st.w}`);
                    { const rh = RedHat.cache.get(p.cve); if (rh && !rh.none && !rh.error) L.push('  ' + RedHat.summary(rh)); }
                });
                L.push('', 'Counts leave out risk-accepted machines and findings.');
                return L.join('\n');
            }
            cveWatchCopy() {
                const t = this.cveWatchText(this._cwRows || [], App.team()); if (!t) return;
                const done = () => StorageService.toast('Update copied: paste it into your reply');
                if (navigator.clipboard) navigator.clipboard.writeText(t).then(done, () => prompt('Copy the update:', t)); else prompt('Copy the update:', t);
            }
            // A compact block (Dashboard, Team Risk Report)
            async cveWatchBlockHTML(team, linkable = true) {
                const pins = CveWatch.open(); if (!pins.length) return '';
                const rows = [];
                for (const p of pins) { const C = await this.cveData([p.cve], team, true); rows.push({ p, C, st: CveWatch.status(p, C) }); }
                const cls = { ok: 'text-green-900', a: 'text-amber-900 font-semibold', x: 'text-red-900 font-semibold' };
                return rows.map(({ p, C, st }) => { const first = CveWatch.count((p.hist || [])[0], team), d = first === null ? null : C.list.length - first;
                    return `<${linkable ? `a href="#" data-c="${esc(p.cve)}" onclick="app.cveOpen(this.dataset.c); return false;"` : 'div'} class="flex flex-wrap justify-between items-baseline gap-x-3 border rounded-lg px-3 py-2 ${linkable ? 'hover:bg-indigo-50' : ''}">
                        <span><span class="font-mono font-semibold">${esc(p.cve)}</span> <span class="text-xs text-gray-600">${esc(C.qinfo[0]?.title || '')}</span></span>
                        <span class="text-sm"><strong>${fmtNum(C.list.length)}</strong> open${d ? ` <span class="text-xs">(${d < 0 ? '−' + fmtNum(-d) : '+' + fmtNum(d)} since pinned)</span>` : ''}${st.w ? ` · <span class="text-xs ${cls[st.k] || ''}">${esc(st.w)}</span>` : ''}</span></${linkable ? 'a' : 'div'}>`; }).join('');
            }

            // v4.18 ⟳ Refresh this CVE: Qualys's findings for the CVE's QIDs on every host right now (KnowledgeBase searched by CVE
            // too), stored for those QIDs on the machines Qualys returned (nothing else changes), then Automox for those machines.
            static DET_KEYS = ['k', 'asset', 'qid', 'proto', 'port', 'sev', 'qvs', 'cvss', 'status', 'type', 'first', 'last', 'age', 'times', 'patchable', 'cves'];
            // The refresh itself (v4.20: shared by Refresh this CVE and Refresh all pinned). Returns { delta, devs }; throws on failure.
            async cveRefreshCore(ids, qidsKnown) {
                const C = { ids, qids: qidsKnown };
                const r = await fetch('api/qualys/cve', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ cves: ids, qids: qidsKnown }) });
                const res = await r.json().catch(() => ({}));
                if (!r.ok) throw new Error(res.error || ('Qualys refresh refused (' + r.status + ')'));
                const vd = await this.getVulnData(), idOf = (c) => String(typeof c === 'string' ? c : c?.id || '');
                const kb = new Map((res.qids || []).map(q => [String(q.qid), q])), Q = new Set([...kb.keys(), ...C.qids.map(String)]);
                const openOf = (list) => new Set(list.filter(d => Q.has(String(d.qid)) && RemediationVerifier.ACTIVE(d.status)).map(d => d.asset));
                const before = openOf(vd.all || []);
                // QID records: new checks (found in the KnowledgeBase by CVE) and fuller CVE lists for known ones
                const qRecs = [...kb.values()].map(q => { const old = vd.qmap.get(String(q.qid)) || {};
                    return { ...old, qid: String(q.qid), title: q.title || old.title || '', sev: q.sev || old.sev, solution: q.solution || old.solution || '', threat: q.threat || old.threat || '', category: q.category || old.category || '',
                        rti: q.rti || old.rti || [], patchable: !!q.patchable, published: q.published || old.published || '', patchReleased: old.patchReleased || '', cvss: +q.cvss || old.cvss || 0,
                        cveCount: q.cveCount || (q.cves || []).length, cves: (q.cves || []).map(c => ({ id: idOf(c), cvss: 0 })) }; });
                const newQids = qRecs.filter(q => !vd.qmap.has(q.qid)).map(q => q.qid);
                // Hosts -> register machines (never creates one: unknown hosts are listed instead)
                const ctx = this.newVulnCtx(), now = Date.now(), day = 864e5, fresh = new Map(), notInReg = [];
                const sd0 = StorageService.load(StorageService.KEYS.SCAN_DATES), scans = (sd0 && !Array.isArray(sd0)) ? { ...sd0 } : {};
                (res.hosts || []).forEach(h => {
                    const a = this.resolveVulnAsset(ctx, { assetId: h.a, rawName: h.n, os: h.os, ipv4: h.ip, create: false });
                    if (!a) { notInReg.push(h.n || h.ip || h.id); return; }
                    const name = a.normalizedName; if (!fresh.has(name)) fresh.set(name, new Map());
                    if (h.scan && h.scan > (scans[name] || '')) scans[name] = h.scan;
                    for (const [qid, type, sev, status, proto, port, qds, first, last, times, lastFixed] of h.d || []) {
                        const q = kb.get(String(qid)) || vd.qmap.get(String(qid)) || {}, k = `${name}|${qid}|${proto}|${port}`, prev = fresh.get(name).get(k);
                        if (prev && RemediationVerifier.ACTIVE(prev.status) && !RemediationVerifier.ACTIVE(status)) continue;     // open beats Fixed (two Qualys records, one machine)
                        const t0 = AutomoxService.time(first), t1 = status === 'FIXED' ? (AutomoxService.time(lastFixed) || now) : now;
                        fresh.get(name).set(k, { k, asset: name, qid: String(qid), proto, port, sev, qvs: qds || 0, cvss: +q.cvss || 0, status, type, first, last,
                            age: t0 ? Math.max(0, Math.floor((t1 - t0) / day)) : 0, times, patchable: !!q.patchable, cves: (q.cves || []).map(idOf).slice(0, 40) });
                    }
                });
                // Per machine Qualys returned: its findings for other QIDs as they were, these QIDs as Qualys says now
                const pick = (d) => Object.fromEntries(App.DET_KEYS.map(x => [x, d[x]]));
                const assets = [...fresh.keys()], dets = [];
                assets.forEach(n => { (vd.all || []).forEach(d => { if (d.asset === n && !Q.has(String(d.qid))) dets.push(pick(d)); }); fresh.get(n).forEach(d => dets.push(d)); });
                try {
                    await VulnStore.merge({ detections: dets, qids: qRecs, assets });
                    StorageService.save(StorageService.KEYS.SCAN_DATES, scans);
                } catch (e) { throw new Error('Could not save the refreshed findings: ' + e.message); }
                this.invalidateVulnData();
                const vd2 = await this.getVulnData(), after = openOf(vd2.all || []);
                const delta = { ids: C.ids.join(','), at: res.at, seconds: res.seconds, found: [...after].filter(a => !before.has(a)), fixed: [...before].filter(a => !after.has(a) && fresh.has(a)),
                    still: [...after].filter(a => before.has(a)).length, notInReg, kb: res.kb, kbQids: res.kbQids || [], newQids, ax: 'running' };
                let devs = [];
                try { await AutomoxService.ensure(); const m = AutomoxService.match(); devs = m ? [...new Set([...after, ...before])].map(a => m.byAsset.get(a)?.dev?.id).filter(Boolean) : []; } catch (e) { devs = []; }
                return { delta, devs };
            }
            // Automox: refresh with these machines' devices (their installed fixes are read too). Returns what the banner says.
            cveAxFollow(devs) {
                if (AutomoxService.status?.configured && !(AutomoxService.status?.job?.running)) { this.axSync(false, devs); return 'running'; }
                return AutomoxService.status?.configured ? 'a sync is already running' : 'not connected';
            }
            async cveRefresh() {
                const C = this._cve; if (!C || !C.ids.length) return;
                PerfLog.begin('CVE refresh from Qualys');
                if (!Demo.api()) { StorageService.toast('Refreshing needs the CyberView server'); return; }
                if (OrgSettings.needsSetup && OrgSettings.needsSetup()) { OrgSettings.blocked('refreshing the CVE'); return; }
                const btn = document.getElementById('cve-refresh-btn'); if (btn) { btn.disabled = true; btn.textContent = '⟳ Asking Qualys…'; }
                let r;
                try { r = await this.cveRefreshCore(C.ids, C.qids); }
                catch (e) { StorageService.toast(e.message); if (btn) { btn.disabled = false; btn.textContent = '⟳ Refresh this CVE'; } return; }
                r.delta.ax = this.cveAxFollow(r.devs);
                this._cveDelta = r.delta;
                try { await CveWatch.snapshot(this, 'refresh', C.ids); } catch (e) { console.error('[Watched CVEs]', e); }
                this._cve = null; this.renderCve();
            }
            // ⟳ Refresh all pinned: one CVE after another (at most 20), then one Automox refresh for all their machines.
            async cveRefreshAll() {
                if (!Demo.api()) { StorageService.toast('Refreshing needs the CyberView server'); return; }
                const pins = CveWatch.open().slice(0, 20); if (!pins.length) return;
                const btn = document.getElementById('cve-refresh-all'); const devs = new Set(); let found = 0, fixed = 0, done = 0;
                for (const p of pins) {
                    if (btn) { btn.disabled = true; btn.textContent = `⟳ ${p.cve} (${done + 1} of ${pins.length})…`; }
                    try { const Cp = await this.cveData([p.cve], 'ALL', true); const r = await this.cveRefreshCore([p.cve], Cp.qids); r.devs.forEach(d => devs.add(d)); found += r.delta.found.length; fixed += r.delta.fixed.length; done++; }
                    catch (e) { StorageService.toast(`${p.cve}: ${e.message}`); break; }
                }
                const ax = this.cveAxFollow([...devs]);
                try { await CveWatch.snapshot(this, 'refresh'); } catch (e) { console.error('[Watched CVEs]', e); }
                StorageService.toast(`Refreshed ${done} watched CVE${done === 1 ? '' : 's'} from Qualys: +${found} newly found, −${fixed} fixed${ax === 'running' ? '; Automox refreshing' : ''}`);
                this._cve = null; this.renderCve();
            }

            cveDeltaHTML(C) {
                const D = this._cveDelta; if (!D || D.ids !== C.ids.join(',')) return '';
                const W = App.whenText, reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const nm = (a) => esc(reg.get(a)?.originalName || a), list = (a) => a.slice(0, 12).map(nm).join(', ') + (a.length > 12 ? ` +${a.length - 12} more` : '');
                const ax = D.ax === 'done' ? '✓ Automox refreshed too' : D.ax === 'running' ? '⟳ Automox is refreshing these machines…' : `Automox: ${esc(D.ax)}`;
                return `<div class="border-2 border-blue-300 bg-blue-50 text-blue-950 rounded-lg p-3 text-sm space-y-1">
                    <p><strong>⟳ Refreshed from Qualys ${esc(W(StatusEngine.time(D.at)))}</strong> <span class="text-xs">(${esc(String(D.seconds))} s) · ${ax}</span></p>
                    <p>${D.found.length ? `<strong>+${fmtNum(D.found.length)} newly found:</strong> ${list(D.found)}` : '+0 newly found'} · ${D.fixed.length ? `<strong>−${fmtNum(D.fixed.length)} fixed:</strong> ${list(D.fixed)}` : '−0 fixed'} · ${fmtNum(D.still)} still open</p>
                    ${D.newQids.length ? `<p>Qualys has ${D.newQids.length === 1 ? 'a check' : 'checks'} for it we did not have: QID ${esc(D.newQids.join(', '))}.</p>` : ''}
                    ${D.kb && D.kb !== 'ok' ? `<p class="text-xs">The KnowledgeBase could not be searched by CVE (${esc(D.kb)}), so only the checks we already knew were asked for.</p>` : ''}
                    ${D.notInReg.length ? `<p>${fmtNum(D.notInReg.length)} host${D.notInReg.length === 1 ? '' : 's'} with it ${D.notInReg.length === 1 ? 'is' : 'are'} not in the register: ${esc(D.notInReg.slice(0, 8).join(', '))}${D.notInReg.length > 8 ? '…' : ''} (the next full sync adds ${D.notInReg.length === 1 ? 'it' : 'them'} to the Review Queue).</p>` : ''}
                    <p class="text-xs text-blue-900">Qualys only knows what its last scan of each machine found: a machine fixed since then shows as fixed after its Cloud Agent next reports or a scan runs.</p></div>`;
            }
            cveTick(n, on) { const S = this.cveSel = this.cveSel || new Set(); if (on) S.add(n); else S.delete(n); this.cveSelPaint(); }
            cveTickAll(on) { document.querySelectorAll('#cve-out .cve-tick').forEach(b => { if (b.closest('tr')?.hidden) return; b.checked = on; this.cveTick(b.dataset.n, on); }); }
            cveSelPaint() { const b = document.getElementById('cve-accept-btn'), n = (this.cveSel || new Set()).size; if (!b) return; b.textContent = `⚖️ Accept risk: ${fmtNum(n)} selected`; b.classList.toggle('hidden', !n); }
            // The ticked machines, with only the QIDs of this CVE that each one has (a per-finding acceptance, the default)
            cveAccept() {
                const C = this._cve, S = this.cveSel; if (!C || !S || !S.size) return;
                const rows = C.list.filter(x => S.has(x.name)), qids = [...new Set(rows.flatMap(x => [...x.qids]))];
                this.openRiskModal(rows.map(x => x.name), 'cve', [], qids);
                const r = document.getElementById('ra-reason'); if (r && !r.value) r.value = `${C.ids.join(', ')}: `;
            }

            async cveData(ids, team, official = false) {
                const vd = await this.getVulnData();
                const S = StatusEngine.settings(), end = Demo.now() + (+S.patchPlanDays || 7) * 864e5;
                const reg = StorageService.live(), regMap = new Map(reg.map(r => [r.normalizedName, r]));
                const want = new Set(ids), idOf = (c) => String(typeof c === 'string' ? c : (c && c.id) || '').toUpperCase();
                // The Qualys checks naming the CVE: from the KnowledgeBase entry, and from any finding that lists it
                const qidHits = new Map();
                const addHit = (qid, list) => { qid = String(qid); let s = qidHits.get(qid); if (!s) qidHits.set(qid, s = new Set()); list.forEach(c => s.add(c)); };
                for (const q of vd.qmap.values()) { const h = (q.cves || []).map(idOf).filter(c => want.has(c)); if (h.length) addHit(q.qid, h); }
                for (const d of [...vd.dets, ...(vd.excepted || [])]) { if (qidHits.has(String(d.qid))) continue; const h = (d.cves || []).map(idOf).filter(c => want.has(c)); if (h.length) addHit(d.qid, h); }
                let D = null; if (Demo.api()) { try { D = await AutomoxService.ensure(); } catch (e) { D = null; } }
                const m = D ? AutomoxService.match() : null, auto = new Set((S.automoxTeams || []).map(x => String(x).toLowerCase()));
                const show = !official && RiskView.on(), hidden = { machines: 0, findings: 0, expiring: 0 }, hm = new Set(), hidBy = new Map();     // hidBy: CVE -> hidden machines
                const hide = (cves, a) => cves.forEach(c => { if (!hidBy.has(c)) hidBy.set(c, new Set()); hidBy.get(c).add(a); });
                const inScope = (r) => r && (team === 'ALL' || r.owner === team);
                const rows = new Map();
                for (const d of [...vd.dets, ...(vd.excepted || [])]) {
                    const hit = qidHits.get(String(d.qid)); if (!hit) continue;
                    const r = regMap.get(d.asset); if (!inScope(r)) continue;
                    const am = RiskView.machine(r, vd.ex);
                    if (!show && (am || d.accF)) {
                        hide(hit, d.asset);
                        if (am) { if (!hm.has(d.asset)) { hm.add(d.asset); if (RiskView.expiring(am)) hidden.expiring++; } }
                        else { hidden.findings++; if (RiskView.expiring(d.accF)) hidden.expiring++; }
                        continue;
                    }
                    const q = vd.qmap.get(d.qid) || {};
                    const c = App.axState(m ? App.planClassify({ ...d, cves: [...new Set([...hit, ...(d.cves || []).map(idOf)])] }, r, m, end, S, q, auto.has(String(r.owner || '').toLowerCase()))
                        : { b: 'unknown', why: Demo.api() ? 'Automox is not set up or has not synced' : 'Automox needs the server version' });
                    let x = rows.get(d.asset);
                    if (!x) rows.set(d.asset, x = { name: d.asset, r, team: StatusEngine.teamOf(r), tier: StatusEngine.tierOf(r), exposure: r.exposure || 'Unknown', p: 5, cves: new Set(), qids: new Set(), first: '', state: null, acc: am, accF: [], pkgs: [], when: 0 });
                    hit.forEach(c => x.cves.add(c)); x.qids.add(String(d.qid));
                    x.p = Math.min(x.p, d.p || 5);
                    if (d.first && (!x.first || d.first < x.first)) x.first = d.first;
                    if (d.accF) x.accF.push(d.accF);
                    if (!x.state || App.CVE_STATE[c.b].order < App.CVE_STATE[x.state.b].order) x.state = c;
                }
                hidden.machines = hm.size;
                // Automox's waiting / installed packages that name the CVE, per machine
                const pk = (p) => `${p.n}${p.v ? ' ' + p.v : ''}`;
                rows.forEach(x => {
                    const dev = m && m.byAsset.get(x.name)?.dev;
                    x.dev = !!dev;
                    if (dev) { x.pkgBy = new Map(ids.map(c => [c, AutomoxService.pendingFor(dev, [c]).map(pk)])); x.instBy = new Map(ids.map(c => [c, AutomoxService.installedFor(dev, [c]).map(pk)])); }
                    if (dev) { x.pkgs = AutomoxService.pendingFor(dev, ids).map(pk); x.inst = AutomoxService.installedFor(dev, ids).map(pk); x.kev = AutomoxService.pendingFor(dev, ids).some(p => p.kev?.length); }
                    x.when = x.state.when || 0;
                    // A team Automox does not patch: still say when Automox has the patch, so it can be applied by hand there
                    if (x.state.b === 'manual' && x.pkgs.length) { x.axAvail = true; if (/team not patched/.test(x.state.why)) x.state = { ...x.state, why: 'Automox has the patch, but this team is not patched by Automox: apply it by hand or in Automox' }; }
                });
                // Machines Automox says need a patch for it, but Qualys has not flagged (or not scanned yet); devices not in the register
                const axOnly = [], axUnmatched = [];
                if (D && m) D.devices.forEach(dev => {
                    const p = AutomoxService.pendingFor(dev, ids); if (!p.length) return;
                    const a = m.byDev.get(dev.id);
                    if (!a) { if (team === 'ALL') axUnmatched.push({ cves: ids.filter(c => p.some(x => (x.cves || []).includes(c))), name: dev.name || dev.display || String(dev.id), pkgs: p.map(pk) }); return; }
                    if (rows.has(a)) return;
                    const r = regMap.get(a); if (!inScope(r)) return;
                    const am = RiskView.machine(r, vd.ex);
                    if (am && !show) { hide(ids.filter(c => p.some(x => (x.cves || []).includes(c))), a); if (!hm.has(a)) { hm.add(a); hidden.machines++; } return; }
                    const nr = AutomoxService.nextRun(dev, p);
                    axOnly.push({ cves: ids.filter(c => p.some(x => (x.cves || []).includes(c))), name: a, team: StatusEngine.teamOf(r), tier: StatusEngine.tierOf(r), pkgs: p.map(pk), when: nr.t || 0, why: nr.t ? '' : nr.why, acc: am });
                });
                // Already fixed: Qualys saw it fixed on machines that no longer have it open
                const fixed = new Set();
                (vd.all || []).forEach(d => { if (!RemediationVerifier.ACTIVE(d.status) && qidHits.has(String(d.qid)) && !rows.has(d.asset) && inScope(regMap.get(d.asset))) fixed.add(d.asset); });
                // Machines in scope that could have it without it showing: not scanned for a while, or never
                const sd = StorageService.peek(StorageService.KEYS.SCAN_DATES), scans = (sd && !Array.isArray(sd)) ? sd : {};
                let stale = 0, never = 0;
                reg.filter(r => inScope(r) && !r.unrecognised).forEach(r => {
                    if (!show && RiskView.machine(r, vd.ex)) return;
                    const ls = scans[r.normalizedName] || r.lastScan;
                    if (!ls) never++; else if ((Date.now() - StatusEngine.time(ls)) / 864e5 > (+S.scanStaleDays || 30)) stale++;
                });
                // Per CVE: its checks and how many machines
                const per = ids.map(id => {
                    const qs = [...qidHits].filter(([, s]) => s.has(id)).map(([q]) => q);
                    const rc = [...rows.values()].filter(x => x.cves.has(id));
                    // v4.14.1 one-line Automox answer: does Automox have the patch for this CVE, machine by machine?
                    let axA = null;
                    if (m) {
                        axA = { yes: 0, approx: 0, inst: 0, notListed: 0, noAgent: 0, pkgs: new Map(), extra: axOnly.filter(a => a.cves.includes(id)).length, unm: axUnmatched.filter(a => a.cves.includes(id)).length };
                        rc.forEach(x => {
                            const own = x.pkgBy?.get(id) || [];
                            own.forEach(k => axA.pkgs.set(k, (axA.pkgs.get(k) || 0) + 1));
                            if (own.length) axA.yes++;
                            else if (x.state.b === 'will' || x.state.b === 'later' || x.state.b === 'blocked') { axA.yes++; axA.approx++; }      // matched by package name
                            else if ((x.instBy?.get(id) || []).length || x.state.b === 'done') axA.inst++;
                            else if (x.dev) axA.notListed++;
                            else axA.noAgent++;
                        });
                        axA.pkgs = [...axA.pkgs].sort((a, b) => b[1] - a[1]).map(([k]) => k);
                    }
                    return { id, qids: qs, machines: rc.length, hid: (hidBy.get(id) || new Set()).size, axA };
                });
                const qinfo = [...qidHits.keys()].map(q => { const k = vd.qmap.get(q) || {}; return { qid: q, title: k.title || 'QID ' + q, patchable: !!k.patchable, open: [...rows.values()].filter(x => x.qids.has(q)).length, exploited: PriorityEngine.isExploited(k), epss: k.epss }; })
                    .sort((a, b) => b.open - a.open);
                const list = [...rows.values()].sort((a, b) => App.CVE_STATE[a.state.b].order - App.CVE_STATE[b.state.b].order || a.p - b.p || (a.tier || 2) - (b.tier || 2) || a.name.localeCompare(b.name));
                return { ids, team, list, per, qinfo, axOnly, axUnmatched, fixed: fixed.size, stale, never, hidden, show, ax: !!m, S, days: +S.patchPlanDays || 7, qids: [...qidHits.keys()], asOf: this.loadVulnMeta(), axAt: D?.meta?.at || '' };
            }

            async renderCve(keep = false) {
                const $ = (id) => document.getElementById(id);
                const pref = Prefs.get('cve', {}), team = pref.team || 'ALL';
                if ($('cve-scope') && [...$('cve-scope').options].some(o => o.value === team)) $('cve-scope').value = team;
                if (document.activeElement !== $('cve-input')) $('cve-input').value = pref.q || '';
                const ids = App.cveIds(pref.q), out = $('cve-out');
                $('cve-expl-note')?.classList.toggle('hidden', !RiskView.exploitedOnly());   // v4.38.2: this page ignores the switch, and says so
                this.renderCveWatch();
                const asOf = (this.loadVulnMeta().imports || []).slice(-1)[0];
                $('cve-asof').textContent = asOf ? `Qualys data as of ${new Date(asOf.at || asOf.date || Date.now()).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}` : '';
                if (!ids.length && CveWatch.open().length) { this.accNote(null); this._cve = null; out.innerHTML = '<p class="text-sm text-gray-500">Click a watched CVE above, or type CVE numbers and press <strong>Look up</strong>.</p>'; return; }
                if (!ids.length) {
                    this.accNote(null); this._cve = null;
                    out.innerHTML = `<div class="text-sm text-gray-600 space-y-2"><p>Type or paste CVE numbers (any text works: the CVE numbers are picked out of it) and press <strong>Look up</strong>.</p>
                        <p>You get every machine with it open, by team, and for each one whether <strong>Automox will patch it</strong> (and when), whether the Automox patch is <strong>blocked</strong> (reboot pending, no patch policy, agent not seen), or whether it needs a <strong>manual fix</strong>. Then a machine list for Ansible, a task, or a summary to send back to the cyber team.</p></div>`;
                    return;
                }
                const seq = this._cveSeq = (this._cveSeq || 0) + 1;
                if (!keep || !this._cve) { out.innerHTML = '<p class="text-sm text-gray-500">Looking…</p>'; this._cve = await this.cveData(ids, team); }
                const RH = await Promise.race([RedHat.get(ids).catch(() => ({})), new Promise(r => setTimeout(() => r({}), 6000))]);     // v4.22
                if (seq !== this._cveSeq || this.currentView !== 'cve') return;
                const C = this._cve, f = this.cveFilter || 'all', ST = App.CVE_STATE;
                this.accNote(C.hidden);
                const n = (k) => C.list.filter(x => x.state.b === k).length;
                const day = (t) => t ? new Date(t).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' }) : '';
                const chip = (k, label, v) => `<button onclick="app.cveFilt('${k}')" class="px-2 py-1 rounded border text-xs ${f === k ? 'bg-slate-800 text-white' : 'bg-white'}">${label} (${fmtNum(v)})</button>`;
                const shown = f === 'all' ? C.list : C.list.filter(x => x.state.b === f);
                const teams = [...C.list.reduce((m, x) => m.set(x.team, (m.get(x.team) || 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
                const internet = C.list.filter(x => /internet/i.test(x.exposure)).length, t1 = C.list.filter(x => x.tier === 1).length;
                const perHTML = C.per.map(c => `<div class="border rounded-lg p-3 ${c.machines ? 'bg-white' : 'bg-gray-50'}">
                    <div class="flex flex-wrap items-baseline gap-2"><a class="font-mono font-bold text-blue-800 underline" target="_blank" rel="noopener noreferrer" href="https://nvd.nist.gov/vuln/detail/${esc(c.id)}">${esc(c.id)}</a>
                    <span class="text-sm">${c.machines ? `<strong>${fmtNum(c.machines)}</strong> machine${c.machines === 1 ? '' : 's'} with it open` : (c.qids.length ? `Qualys has a check for it (QID ${esc(c.qids.slice(0, 3).join(', '))}${c.qids.length > 3 ? '…' : ''}); <strong>no machine has it open now</strong>` : '<strong>not in our Qualys data</strong>')}${c.hid ? ` · <strong class="text-amber-800">⚑ plus ${fmtNum(c.hid)} risk-accepted machine${c.hid === 1 ? '' : 's'} (hidden)</strong> <button class="underline print-hide" onclick="app.setShowAccepted(true)">Show</button>` : ''}</span></div>
                    ${!c.qids.length ? `<p class="text-xs text-amber-900 bg-amber-50 border border-amber-300 rounded p-2 mt-2">⚠ <strong>This does not mean you are not affected.</strong> No Qualys finding in our data names ${esc(c.id)}: either no scanned machine has it, or Qualys has no check for it yet (new CVEs can take a few days). Search the Qualys KnowledgeBase for ${esc(c.id)} to be sure.${C.axOnly.length ? ' Automox does list a waiting patch for it: see below.' : ''}</p>` : ''}
                    ${App.cveAxLine(c, C)}
                    ${App.cveRhHTML(RH[c.id], c.id, C)}
                    ${this.cvePinHTML(c.id)}
                    <div class="text-xs text-gray-600 mt-1" id="cve-intel-${esc(c.id)}"></div></div>`).join('');
                const qHTML = C.qinfo.length ? `<div><p class="text-[10px] uppercase font-semibold text-gray-500 mb-1">Qualys checks for ${C.ids.length === 1 ? 'it' : 'them'}</p><div class="bg-white border rounded overflow-x-auto"><table class="min-w-full text-sm"><tbody class="divide-y">${C.qinfo.map(q => `<tr class="cursor-pointer hover:bg-blue-50" data-q="${esc(q.qid)}" onclick="app.inspectQid(this.dataset.q, 'cve')"><td class="px-2 py-1.5 font-mono text-xs text-gray-500">${esc(q.qid)}</td><td class="px-2 py-1.5">${esc(q.title)}${q.exploited ? ' <strong class="text-red-800 text-xs">⚑ exploited</strong>' : ''}${Epss.chip(q)}</td><td class="px-2 py-1.5 text-xs text-gray-600">${q.patchable ? 'patch exists' : 'no patch (configuration or end of life)'}</td><td class="px-2 py-1.5 text-right font-mono text-xs">${fmtNum(q.open)} open</td></tr>`).join('')}</tbody></table></div></div>` : '';
                const sel = this.cveSel = this.cveSel || new Set();
                const rowHTML = (x) => { const s = ST[x.state.b];
                    return `<tr class="align-top cursor-pointer hover:bg-blue-50" data-n="${esc(x.name)}" onclick="app.openAssetDetail(this.dataset.n)">
                        <td class="px-2 py-1.5 print-hide" onclick="event.stopPropagation()"><input type="checkbox" class="cve-tick rounded border-gray-300" data-n="${esc(x.name)}" ${sel.has(x.name) ? 'checked' : ''} onchange="app.cveTick(this.dataset.n, this.checked)" aria-label="Select ${esc(x.name)}"></td>
                        <td class="px-2 py-1.5 font-mono text-xs">${esc(x.r.originalName || x.name)}${x.acc ? '<div class="font-sans">' + RiskView.flag(x.acc, true) + '</div>' : (x.accF.length ? '<div class="font-sans">' + RiskView.flag(x.accF[0], true) + '</div>' : '')}</td>
                        <td class="px-2 py-1.5 text-xs">${esc(x.team)}</td>${Lifecycle.osCell(x.r)}<td class="px-2 py-1.5 text-center text-xs">${StatusEngine.tierCell(x.r)}</td><td class="px-2 py-1.5 text-xs">${esc(x.exposure)}</td>
                        <td class="px-2 py-1.5">${x.p <= 4 ? StatusEngine.pBadge(x.p) : ''}</td>
                        ${App.axStateTd(x.state)}${App.axRunTd(x.state)}
                        <td class="px-2 py-1.5 text-xs">${App.cveRhRow(x, RH)}${x.pkgs.length ? `<div class="text-[10px] text-gray-700 font-mono">${esc(x.pkgs.slice(0, 3).join(', '))}${x.pkgs.length > 3 ? ' +' + (x.pkgs.length - 3) : ''}</div>` : (x.inst && x.inst.length ? `<div class="text-[10px] text-gray-500 font-mono">installed: ${esc(x.inst.slice(0, 2).join(', '))}</div>` : '<span class="text-gray-400">-</span>')}</td>
                        <td class="px-2 py-1.5 text-xs text-gray-600 whitespace-nowrap">${x.first ? esc(new Date(x.first).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })) : ''}</td></tr>`; };
                const notes = [];
                if (C.fixed) notes.push(`✓ ${fmtNum(C.fixed)} machine${C.fixed === 1 ? '' : 's'} already fixed (Qualys saw it fixed).`);
                if (C.stale || C.never) notes.push(`⚠ Could have it without showing here: ${C.stale ? `${fmtNum(C.stale)} machine${C.stale === 1 ? '' : 's'} not scanned for over ${fmtNum(+C.S.scanStaleDays || 30)} days` : ''}${C.stale && C.never ? ', ' : ''}${C.never ? `${fmtNum(C.never)} with no scan date` : ''}.`);
                if (!C.ax) notes.push('Automox data is not available here, so the Automox column cannot say what Automox will do.');
                out.innerHTML = `<div class="space-y-4">${this.cveDeltaHTML(C)}
                    <div class="grid grid-cols-1 ${C.per.length > 1 ? 'md:grid-cols-2' : ''} gap-3">${perHTML}</div>
                    ${C.list.length ? `<div class="grid grid-cols-2 md:grid-cols-5 gap-3">
                        ${[['Machines', C.list.length, teams.map(([t, v]) => `${t} ${v}`).join(' · ')], ['⟳ Automox will patch', n('will'), `within ${C.days} days${n('later') ? ` · ◷ ${fmtNum(n('later'))} more later` : ''}`], ['⚠ Automox blocked', n('blocked'), 'patch waiting, not going on'], ['✋ Manual fix', n('manual'), C.list.some(x => x.state.b === 'manual' && x.axAvail) ? `${C.list.filter(x => x.state.b === 'manual' && x.axAvail).length} have an Automox patch to apply` : 'no Automox patch or agent'], ['Exposure', internet, `internet facing · ${t1} Tier 1`]]
                            .map(([l, v, sub]) => `<div class="p-3 rounded border bg-white"><p class="text-[10px] uppercase text-gray-500 font-semibold">${l}</p><p class="text-xl font-bold">${fmtNum(v)}</p><p class="text-[11px] text-gray-600">${esc(sub)}</p></div>`).join('')}</div>` : ''}
                    ${notes.length ? `<div class="text-xs text-gray-700 space-y-1">${notes.map(t => `<p>${esc(t)}</p>`).join('')}</div>` : ''}
                    <div class="flex flex-wrap gap-2 print-hide">
                        <button onclick="app.cveList('all')" class="disabled:opacity-40 disabled:cursor-not-allowed bg-white border border-gray-300 hover:bg-gray-50 px-3 py-1.5 rounded shadow-sm text-sm" ${C.list.length ? '' : 'disabled'} title="Every machine with it open, one name per line (risk-accepted machines are never in a list)">⬇ Machine list</button>
                        <button onclick="app.cveList('manual')" class="disabled:opacity-40 disabled:cursor-not-allowed bg-white border border-gray-300 hover:bg-gray-50 px-3 py-1.5 rounded shadow-sm text-sm" ${n('manual') + n('blocked') ? '' : 'disabled'} title="The machines Automox will not fix soon: manual fix plus Automox blocked">⬇ Not by Automox</button>
                        <button onclick="app.cveTrack()" class="disabled:opacity-40 disabled:cursor-not-allowed write-only bg-white border border-blue-300 text-blue-700 hover:bg-blue-50 px-3 py-1.5 rounded shadow-sm text-sm" ${C.list.length ? '' : 'disabled'}>＋ Track as a task</button>
                        <button id="cve-accept-btn" onclick="app.cveAccept()" class="write-only ${sel.size ? '' : 'hidden'} bg-amber-50 border border-amber-300 text-amber-900 hover:bg-amber-100 px-3 py-1.5 rounded shadow-sm text-sm" title="Accept the risk of this CVE on the ticked machines only (its Qualys checks are filled in)">⚖️ Accept risk: ${fmtNum(sel.size)} selected</button>
                        ${Demo.api() ? `<button id="cve-refresh-btn" onclick="app.cveRefresh()" class="write-only bg-blue-700 hover:bg-blue-600 text-white px-3 py-1.5 rounded shadow-sm text-sm disabled:opacity-50" title="Ask Qualys now for every machine with this CVE (newly found and fixed since the last sync), and Automox for those machines. Read-only; seconds.">⟳ Refresh this CVE</button>` : ''}
                        <button onclick="app.cveCopy()" class="bg-slate-800 hover:bg-slate-700 text-white px-3 py-1.5 rounded shadow-sm text-sm">📋 Copy summary for the cyber team</button>
                    </div>
                    ${qHTML}
                    ${C.list.length ? `<div class="flex flex-wrap gap-2 items-center print-hide"><span class="text-sm font-semibold">Machines:</span>${chip('all', 'All', C.list.length)}${chip('manual', ST.manual.w, n('manual'))}${chip('blocked', ST.blocked.w, n('blocked'))}${chip('will', ST.will.w, n('will'))}${n('later') ? chip('later', ST.later.w, n('later')) : ''}${n('done') ? chip('done', ST.done.w, n('done')) : ''}${n('unknown') ? chip('unknown', ST.unknown.w, n('unknown')) : ''}</div>
                    <div class="bg-white border rounded overflow-x-auto"><table class="min-w-full text-sm"><thead class="bg-gray-50 text-gray-600 text-xs"><tr><th class="px-2 py-2 print-hide"><input type="checkbox" class="rounded border-gray-300" onchange="app.cveTickAll(this.checked)" title="Select every machine shown" aria-label="Select every machine shown"></th><th class="px-2 py-2 text-left">Machine</th><th class="px-2 py-2 text-left">Team</th><th class="px-2 py-2 text-left">OS</th><th class="px-2 py-2">Tier</th><th class="px-2 py-2 text-left">Exposure</th><th class="px-2 py-2 text-left">Priority</th><th class="px-2 py-2 text-left">Automox</th><th class="px-2 py-2 text-left">Next patch run</th><th class="px-2 py-2 text-left">Patch</th><th class="px-2 py-2 text-left">First found</th></tr></thead>
                        <tbody class="divide-y">${shown.slice(0, 500).map(rowHTML).join('') || '<tr><td colspan="11" class="px-2 py-6 text-center text-gray-500 italic">None.</td></tr>'}</tbody></table></div>
                    ${shown.length > 500 ? `<p class="text-xs text-gray-500">Showing 500 of ${fmtNum(shown.length)}: the machine list has them all.</p>` : ''}` : ''}
                    ${C.axOnly.length ? `<div><p class="text-sm font-semibold">Automox has a waiting patch for it, but Qualys has not flagged it (${fmtNum(C.axOnly.length)})</p><p class="text-xs text-gray-500 mb-1">Not scanned since, or Qualys checks it differently. Worth including.</p>
                        <div class="bg-white border rounded overflow-x-auto"><table class="min-w-full text-sm"><tbody class="divide-y">${C.axOnly.slice(0, 200).map(a => `<tr><td class="px-2 py-1.5 font-mono text-xs">${esc(a.name)}${a.acc ? ' ' + RiskView.flag(a.acc, true) : ''}</td><td class="px-2 py-1.5 text-xs">${esc(a.team)}</td><td class="px-2 py-1.5 text-xs">${a.when ? '⟳ next patch run ' + esc(day(a.when)) : '⚠ ' + esc(a.why)}</td><td class="px-2 py-1.5 text-[10px] font-mono text-gray-500">${esc(a.pkgs.slice(0, 3).join(', '))}</td></tr>`).join('')}</tbody></table></div></div>` : ''}
                    ${C.axUnmatched.length ? `<p class="text-xs text-gray-600">Also ${fmtNum(C.axUnmatched.length)} Automox device${C.axUnmatched.length === 1 ? '' : 's'} not in the register with a waiting patch for it: ${esc(C.axUnmatched.slice(0, 8).map(a => a.name).join(', '))}${C.axUnmatched.length > 8 ? '…' : ''}.</p>` : ''}
                </div>`;
                this.cveIntel(C.ids, seq);
            }

            // Public context, only the CVE number leaves the browser: CISA KEV, FIRST EPSS, NVD (score + one line).
            async cveIntel(ids, seq) {
                if (AIService.load().webResearch === false) return;
                const ok = () => seq === this._cveSeq && this.currentView === 'cve';
                this._cveIntel = this._cveIntel || new Map();
                const need = ids.filter(id => !this._cveIntel.has(id));
                if (need.length) {
                    const [kev, epss] = await Promise.all([WebResearch.kev().catch(() => null), WebResearch.epss(need).catch(() => ({}))]);
                    const nvd = await Promise.all(need.slice(0, 5).map(id => WebResearch.nvd(id).catch(() => null)));
                    need.forEach((id, i) => this._cveIntel.set(id, { kev: kev ? (kev.get(id) || false) : null, epss: epss?.[id] || null, nvd: nvd[i] || null }));
                }
                if (!ok()) return;
                ids.forEach(id => {
                    const el = document.getElementById('cve-intel-' + id), x = this._cveIntel.get(id); if (!el || !x) return;
                    const bits = [];
                    if (x.kev) bits.push(`<strong class="text-red-800">⚑ On the CISA known-exploited list</strong> (added ${esc(x.kev.added)}${x.kev.ransomware === 'Known' ? ', used by ransomware' : ''})`);
                    else if (x.kev === false) bits.push('Not on the CISA known-exploited list');
                    if (x.epss) bits.push(`EPSS ${(x.epss.epss * 100).toFixed(1)}% chance of exploitation in 30 days`);
                    if (x.nvd?.cvss) bits.push(`CVSS ${esc(x.nvd.cvss)} ${esc(x.nvd.sev || '')}`);
                    el.innerHTML = bits.join(' · ') + (x.nvd?.desc ? `<div class="text-gray-500 mt-0.5">${esc(x.nvd.desc.slice(0, 260))}${x.nvd.desc.length > 260 ? '…' : ''}</div>` : '');
                });
            }

            cveList(which) {
                const C = this._cve; if (!C) return;
                const rows = which === 'manual' ? C.list.filter(x => x.state.b === 'manual' || x.state.b === 'blocked') : C.list;
                const names = App.hostNames(App.cfKeep(new Set([...rows.filter(x => !x.accF.length || x.accF.length < x.qids.size).map(x => x.name), ...(which === 'all' ? C.axOnly.map(a => a.name) : [])]), ColFilter.tableIn('cve', t => !!t.querySelector('tbody tr[data-n]'))));
                if (!names.length) { const k = App._leftOut; App._leftOut = 0; StorageService.toast(k ? `Only risk-accepted machine${k === 1 ? '' : 's'} here: machine lists never include them` : 'No machines to export'); return; }
                App.downloadList(`cve_${C.ids.join('-').slice(0, 60)}_${which === 'manual' ? 'not-by-automox_' : ''}${C.team === 'ALL' ? 'all-teams' : C.team.replace(/[^A-Za-z0-9_-]+/g, '')}`, names);
                StorageService.toast(`Exported ${fmtNum(names.length)} machine names`);
            }

            async cveTrack() {
                const C = this._cve; if (!C || !C.list.length) return;
                const acc = RiskView.machineSet(), assets = C.list.filter(x => !acc.has(x.name) && !(x.accF.length && x.accF.length >= x.qids.size)).map(x => x.name);
                if (!assets.length) { StorageService.toast('Every machine here is risk-accepted'); return; }
                this.openTaskCreate({ type: 'vuln', title: `Fix ${C.ids.join(', ')}`, source: { kind: 'cve', key: C.ids.join(','), label: `${C.ids.join(', ')} · QIDs ${C.qids.slice(0, 6).join(', ')}${C.qids.length > 6 ? '…' : ''}`, qids: C.qids },
                    assets, ...(await this.vulnTaskPriority(C.qids, new Set(assets), Math.min(...C.list.map(x => x.p)))) });
            }

            cveSummary() {
                const C = this._cve; if (!C) return '';
                const ST = App.CVE_STATE, n = (k) => C.list.filter(x => x.state.b === k).length, L = [];
                const when = C.list.filter(x => x.state.b === 'will' && x.when).map(x => x.when);
                L.push(`${C.ids.join(', ')}: CyberView lookup ${new Date().toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })}${C.team !== 'ALL' ? ' (' + C.team + ' team)' : ''}`);
                C.per.forEach(c => { const x = this._cveIntel?.get(c.id), ax = App.cveAxText(c, C), rh = RedHat.cache.get(c.id);
                    L.push(`${c.id}: ${c.machines ? c.machines + ' machine' + (c.machines === 1 ? '' : 's') + ' affected' : (c.qids.length ? 'no machine has it open' : 'not in our Qualys data yet (not proof we are unaffected)')}${c.hid ? `, plus ${c.hid} risk-accepted machine${c.hid === 1 ? '' : 's'}` : ''}${x?.kev ? '; on the CISA KEV list' : ''}${x?.nvd?.cvss ? '; CVSS ' + x.nvd.cvss : ''}`); if (ax) L.push('  ' + ax); if (rh && !rh.none && !rh.error) L.push('  ' + RedHat.summary(rh)); });
                if (C.qinfo.length) L.push(`Qualys checks: ${C.qinfo.map(q => 'QID ' + q.qid + ' ' + q.title).join('; ')}`);
                if (C.list.length) {
                    const teams = [...C.list.reduce((m, x) => m.set(x.team, (m.get(x.team) || 0) + 1), new Map())].map(([t, v]) => `${t} ${v}`).join(', ');
                    L.push('', `Affected: ${C.list.length} machine${C.list.length === 1 ? '' : 's'} (${teams}); ${C.list.filter(x => /internet/i.test(x.exposure)).length} internet facing; ${C.list.filter(x => x.tier === 1).length} Tier 1`);
                    L.push(`- Automox will patch: ${n('will')}${when.length ? ' (by ' + new Date(Math.max(...when)).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' }) + ')' : ''}`);
                    if (n('later')) { const lt = C.list.filter(x => x.state.b === 'later' && x.when).map(x => x.when); L.push(`- Automox will patch later (after the next ${C.days} days): ${n('later')}${lt.length ? ' (by ' + App.axDay(Math.max(...lt)) + ')' : ''}`); }
                    L.push(`- Automox patch waiting but blocked: ${n('blocked')}`);
                    const av = C.list.filter(x => x.state.b === 'manual' && x.axAvail).length;
                    L.push(`- Manual fix needed: ${n('manual')}${av ? ` (Automox has the patch for ${av} of them)` : ''}`);
                    if (n('done')) L.push(`- Installed by Automox, waiting for a Qualys rescan: ${n('done')}`);
                    if (n('unknown')) L.push(`- Automox state unknown: ${n('unknown')}`);
                }
                if (C.axOnly.length) L.push(`- Automox lists a waiting patch on ${C.axOnly.length} more machine${C.axOnly.length === 1 ? '' : 's'} Qualys has not flagged`);
                if (C.fixed) L.push(`Already fixed: ${C.fixed}`);
                if (C.hidden.machines || C.hidden.findings) L.push(`Not included: ${[C.hidden.machines ? C.hidden.machines + ' risk-accepted machine' + (C.hidden.machines === 1 ? '' : 's') : '', C.hidden.findings ? C.hidden.findings + ' accepted finding' + (C.hidden.findings === 1 ? '' : 's') : ''].filter(Boolean).join(', ')}`);
                if (C.show && C.list.some(x => x.acc || x.accF.length)) L.push(`Includes ${C.list.filter(x => x.acc || x.accF.length).length} risk-accepted (flagged in CyberView)`);
                if (C.stale || C.never) L.push(`Caveat: ${C.stale ? C.stale + ' machines not scanned for over ' + (+C.S.scanStaleDays || 30) + ' days' : ''}${C.stale && C.never ? ', ' : ''}${C.never ? C.never + ' with no scan date' : ''}`);
                return L.join('\n');
            }
            cveCopy() {
                const t = this.cveSummary(); if (!t) return;
                const done = () => StorageService.toast('Summary copied: paste it into your reply');
                if (navigator.clipboard) navigator.clipboard.writeText(t).then(done, () => prompt('Copy the summary:', t)); else prompt('Copy the summary:', t);
            }

            // =================== Patch Plan (v4.5) ===================
            // The team is the one chosen on the Patch Plan, else the main team as it is NOW (not cached: the setup can change).
            get planF() {
                if (!this._planF) { const p = Prefs.get('plan', {}); this._planF = { team: p.team || null, p: p.p || 'ALL', open: p.open || { manual: true } }; }
                return { ...this._planF, team: App.team() };     // v4.17: the sidebar team
            }
            planSet(k, v) { this.planF; this._planF[k] = v; const f = this._planF; Prefs.set('plan', { team: f.team, p: f.p, open: f.open }); this.renderPlan(); }
            planToggle(b) { const o = this.planF.open; o[b] = !o[b]; this.planSet('open', o); }

            // One open finding (or one fixed recently) -> its bucket and the reason, from the same matching Patch Coverage uses.
            static planClassify(d, r, m, end, S, q, autoTeam) {
                if (!autoTeam) return { b: 'manual', why: 'team not patched by Automox' };
                if (r && r.patchNA) return { b: 'manual', why: 'cannot take an Automox agent' };
                const x = m.byAsset.get(d.asset) || {}, dev = x.dev;
                if (!dev) return { b: 'manual', why: x.how === 'ambiguous' || x.how === 'duplicate' ? 'Automox match to check' : 'no Automox agent' };
                if (AutomoxService.installedFor(dev, d.cves).length) return { b: 'done', why: 'installed by Automox, waiting for Qualys to rescan' };
                const w = AutomoxService.waitingFor(dev, d, q.title);
                if (!w.pkgs.length) return { b: 'manual', why: q.patchable ? 'Automox has no waiting patch for it' : 'no patch exists (configuration or end of life)' };
                const approx = w.by === 'name';
                const block = [];
                if (AutomoxService.stale(dev)) block.push(`agent not seen for ${Math.floor((Date.now() - AutomoxService.time(dev.lastSeen)) / 864e5)} days`);
                if (dev.needsReboot) block.push('reboot pending');
                const nr = AutomoxService.nextRun(dev, w.pkgs), next = nr.t, policy = nr.policy ? nr.policy.name : '';
                const hard = block.length;      // stale agent or reboot pending: Automox will not install it as things stand
                if (!next) block.push(nr.why);
                else if (next > end) block.push('next patch run ' + new Date(next).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) + (policy ? ` (${policy})` : ''));
                const def = w.pkgs.map(p => AutomoxService.time(p.deferred)).filter(Boolean);
                if (def.length && Math.min(...def) > end) block.push('patch deferred');
                // v4.28: the only reason is that the next run is after the plan's window: Automox WILL patch it, later (the Patch Plan still counts it as not this week)
                const later = !!next && next > end && !hard && block.length === 1;
                if (block.length) return { b: 'blocked', why: block.join(', '), approx, when: next || 0, policy, later };
                // A policy that shows "not compliant" has patches still to install; Automox retries them at the next run, so it is a note, not a block.
                const note = dev.compliant === false ? ' (policy shows not compliant)' : '';
                return { b: 'will', why: (approx ? 'waiting patch matched by package name (≈)' : 'waiting patch names its CVE') + note, when: next, approx, policy };
            }

            // The four Patch Plan sections for a team and urgency (shared by the Patch Plan page and the Team Risk Report). null = no Automox data.
            async planBuckets(team, pmax, official = false, whole = false) {
                const S = StatusEngine.settings(), days = +S.patchPlanDays || 7, end = Demo.now() + days * 864e5;     // Demo.now() = the real clock outside the demo
                let D = null; if (Demo.api()) { try { D = await AutomoxService.ensure(); } catch (e) { D = null; } }
                const { dets, vd, regMap, hidden } = await this.scopedData({ owner: team, p: pmax, official, whole });
                if (!D) return null;
                const m = AutomoxService.match(), auto = new Set((S.automoxTeams || []).map(x => String(x).toLowerCase()));
                const B = { manual: [], blocked: [], will: [], done: [] };
                dets.forEach(d => {
                    const r = regMap.get(d.asset) || {}, q = vd.qmap.get(d.qid) || {};
                    const c = App.planClassify(d, r, m, end, S, q, auto.has(String(r.owner || '').toLowerCase()));
                    B[c.b].push({ ...d, _why: c.why, _when: c.when, _approx: c.approx });
                });
                // fixed according to Qualys in the last N days, in the same scope (the "done" half that Qualys has already confirmed)
                const since = Date.now() - days * 864e5, scope = new Set([...regMap.values()].filter(r => (team === 'ALL' || r.owner === team)).map(r => r.normalizedName));
                (vd.all || []).filter(d => !RemediationVerifier.ACTIVE(d.status) && scope.has(d.asset) && AutomoxService.time(d.last) >= since).forEach(d => {
                    const q = vd.qmap.get(d.qid) || {}, t = PriorityEngine.tier(d, q), p = StatusEngine.priority(StatusEngine.findingTier({ ...d, tier: t }, S), regMap.get(d.asset), S);
                    if (pmax === 'ALL' || p <= +pmax) B.done.push({ ...d, tier: t, p, _why: 'fixed: Qualys no longer finds it' });
                });
                return { B, dets, vd, regMap, days, end, hidden, policiesRead: !!(D.polById && D.polById.size) };
            }
            // Shown wherever the plan appears, until an Automox sync on v4.5.2 or later has read the patch policies.
            static planPolicyNote(PB) {
                if (!PB || PB.policiesRead) return '';
                return `<div class="bg-amber-50 border-2 border-amber-400 text-amber-900 rounded-lg p-3 text-sm">⚠ <strong>Press Sync from Automox once.</strong> Automox's patch policies have not been read yet, so the portal cannot tell when patches will be installed and nothing can count as "Automox will patch". <a href="#" onclick="app.switchView('automox'); return false;" class="underline font-semibold">Open Patch Coverage</a>, press ⟳ Sync from Automox, then come back.</div>`;
            }

            async renderPlan() {
                const $ = (id) => document.getElementById(id), body = $('plan-body'); if (!body) return;
                const f = this.planF, S = StatusEngine.settings(), days = +S.patchPlanDays || 7;
                const T = OrgSettings.teams();
                $('plan-team').innerHTML = ['ALL', ...T].map(t => `<option value="${esc(t)}" ${t === f.team ? 'selected' : ''}>${t === 'ALL' ? 'All teams' : esc(t)}</option>`).join('');
                const end = Demo.now() + days * 864e5, endTxt = new Date(end).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' });
                $('plan-window').innerHTML = `Looking ahead <strong>${days} days</strong> (to ${esc(endTxt)}) <span class="text-xs text-gray-500">· change in Organisation setup → Status rules</span>`;
                const U = [['ALL', 'All'], ['1', 'P1'], ['2', 'P1–P2'], ['3', 'P1–P3']];
                $('plan-urgency').innerHTML = U.map(([v, l]) => { const on = f.p === v; return `<button role="radio" aria-checked="${on}" onclick="app.planSet('p', '${v}')" class="px-3 py-1 rounded-full text-sm whitespace-nowrap ${on ? 'border-2 border-slate-800 bg-slate-800 text-white font-semibold' : 'border border-gray-300 bg-white text-gray-700 hover:bg-gray-50'}">${on ? '●' : '○'} ${l}</button>`; }).join('');
                if (!Demo.api()) { body.innerHTML = '<div class="bg-white border rounded-lg p-4 text-sm text-gray-700">The Patch Plan needs Automox, which runs on the CyberView server. Here you can still see every finding in Vuln Management.</div>'; $('plan-summary').textContent = ''; return; }
                body.innerHTML = '<p class="text-gray-500 italic p-4">Working it out…</p>';
                const pseq = this._planSeq = (this._planSeq || 0) + 1;
                const PB = await this.planBuckets(f.team, f.p);
                if (this.currentView !== 'plan' || pseq !== this._planSeq) return;
                if (!PB) { body.innerHTML = '<div class="bg-amber-50 border border-amber-300 rounded-lg p-4 text-sm text-amber-900">⚠ No Automox data yet. Open Patch Coverage and press Sync from Automox.</div>'; $('plan-summary').textContent = ''; return; }
                const { B, dets, vd, regMap } = PB;
                this._plan = B;
                this.accNote(PB.hidden);
                const note = App.planPolicyNote(PB);
                const n = (a) => fmtNum(a.length), mach = (a) => fmtNum(new Set(a.map(x => x.asset)).size), p12 = (a) => a.filter(x => x.p && x.p <= 2).length;
                const scopeTxt = [f.team === 'ALL' ? 'All teams' : f.team, f.p !== 'ALL' ? { 1: 'P1', 2: 'P1–P2', 3: 'P1–P3' }[f.p] : ''].filter(Boolean).join(' · ');
                const open = dets.length, covered = B.will.length;
                $('plan-summary').innerHTML = `<strong>${esc(scopeTxt)}:</strong> ${fmtNum(open)} open findings · <strong>✋ ${n(B.manual)} need manual remediation</strong> · ⚠ ${n(B.blocked)} blocked · ⟳ ${n(B.will)} Automox will patch by ${esc(endTxt)}${open ? ` (${Math.round(covered * 100 / open)}% of open)` : ''} · ✓ ${n(B.done)} patched in the last ${days} days`;
                const SECS = [
                    ['manual', '✋', 'Manual remediation: the gap', 'No Automox agent, or no Automox patch for it. These will not be fixed by Automox\'s automation.', 'border-red-300'],
                    ['blocked', '⚠', 'Automox has a patch, but it is blocked', 'A waiting patch exists, but a stale agent, a pending reboot, no automatic patch policy, or a next run after the period stops it being installed in time.', 'border-amber-300'],
                    ['will', '⟳', `Automox will patch by ${endTxt}`, `A waiting patch names the finding's CVE (or, marked ≈, matches its package name), the agent is healthy, and an active automatic patch policy that installs it runs within ${days} days (its next run, from Automox). Qualys confirms the fix at its next scan.`, 'border-sky-300'],
                    ['done', '✓', `Patched in the last ${days} days`, 'Qualys no longer finds it, or Automox has installed the patch and Qualys has still to rescan.', 'border-emerald-300']
                ];
                const fc = this.planForecastHTML(f.team, vd);
                body.innerHTML = note + SECS.map(([k, sym, title, help, border]) => {
                    const a = B[k], isOpen = !!f.open[k];
                    return `<div class="bg-white rounded-lg shadow border-2 ${border}">
                        <button onclick="app.planToggle('${k}')" aria-expanded="${isOpen}" class="w-full text-left px-4 py-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                            <span class="font-semibold text-gray-900">${sym} ${esc(title)}</span>
                            <span class="text-sm text-gray-700">${n(a)} findings · ${mach(a)} machines${p12(a) ? ` · <strong>${fmtNum(p12(a))} P1/P2</strong>` : ''}</span>
                            <span class="ml-auto text-xs text-blue-700 underline">${isOpen ? 'Hide ▾' : 'Show ▸'}</span></button>
                        ${isOpen ? `<div class="border-t"><p class="px-4 py-2 text-xs text-gray-600">${esc(help)}</p>${this.planTable(k, a, regMap, vd)}</div>` : ''}</div>`;
                }).join('') + fc;
            }

            // One row per fix: how many machines, the reasons, when; the machine list for automation.
            planTable(k, a, regMap, vd) {
                if (!a.length) return '<p class="px-4 pb-4 text-sm text-gray-500 italic">None.</p>';
                const by = new Map();
                a.forEach(d => {
                    let g = by.get(d.qid);
                    if (!g) by.set(d.qid, g = { qid: d.qid, title: (vd.qmap.get(d.qid) || {}).title || 'QID ' + d.qid, p: 5, assets: new Set(), why: new Map(), when: [], overdue: 0, qvs: 0, key1: 0, acc: 0 });
                    if (d.accF || d.accM) g.acc++;
                    g.p = Math.min(g.p, d.p || 5); g.assets.add(d.asset); g.why.set(d._why, (g.why.get(d._why) || 0) + 1); if (d._when) g.when.push(d._when); if (d.overdue) g.overdue++; g.qvs = Math.max(g.qvs, d.qvs || 0);
                });
                by.forEach(g => { g.assets.forEach(x => { const r = regMap.get(x); if (r && (r.exposure === 'Internet Facing' || StatusEngine.tierOf(r) === 1)) g.key1++; }); });
                const rows = [...by.values()].sort(App.vulnFixCmp);
                const shown = this._planShow?.[k] ? rows : rows.slice(0, 15);
                const day = (t) => new Date(t).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' });
                const tr = (g, i) => {
                    const why = [...g.why].sort((x, y) => y[1] - x[1]).map(([w, c]) => `${esc(w)}${g.why.size > 1 || c > 1 ? ` (${fmtNum(c)})` : ''}`).join(' · ');
                    const when = k === 'will' && g.when.length ? (Math.min(...g.when) === Math.max(...g.when) ? day(Math.min(...g.when)) : `${day(Math.min(...g.when))} – ${day(Math.max(...g.when))}`) : '';
                    return `<tr class="cursor-pointer hover:bg-blue-50 align-top" data-q="${esc(g.qid)}" onclick="app.inspectQid(this.dataset.q, 'plan')">
                        <td class="px-3 py-2 text-right text-gray-500">${i + 1}</td>
                        <td class="px-3 py-2 text-gray-800"><span class="block truncate max-w-md" title="${esc(g.title)}">${esc(g.title)}</span></td>
                        <td class="px-3 py-2 text-center">${g.p < 5 ? StatusEngine.pBadge(g.p) : '-'}</td>
                        <td class="px-3 py-2 text-right font-semibold">${fmtNum(g.assets.size)}${g.acc ? `<div class="text-[10px] text-amber-900 whitespace-nowrap" title="Risk-accepted: shown, never in the machine list">⚑ ${fmtNum(g.acc)} accepted</div>` : ''}</td>
                        <td class="px-3 py-2 text-xs text-gray-700">${why}</td>
                        <td class="px-3 py-2 text-xs whitespace-nowrap">${when}${g.overdue && k !== 'done' ? ` <strong>✖ ${fmtNum(g.overdue)} overdue</strong>` : ''}</td>
                        <td class="px-3 py-2 text-right"><button class="text-[10px] text-gray-700 border border-gray-300 rounded px-1.5 py-0.5 hover:bg-gray-100 whitespace-nowrap" title="Download the names of these machines, one per line (an Ansible inventory)" data-k="${k}" data-q="${esc(g.qid)}" onclick="event.stopPropagation(); app.planList(this.dataset.k, this.dataset.q)">⬇ List</button></td></tr>`;
                };
                return `<table data-showall="app._planShow = { ...(app._planShow || {}), ${k}: true }; app.renderPlan()" data-partial="${shown.length < rows.length ? 1 : ''}" class="w-full text-sm"><thead class="bg-gray-100 text-gray-600 text-xs uppercase"><tr><th class="px-3 py-2 text-right">#</th><th class="px-3 py-2 text-left">Fix</th><th class="px-3 py-2">P</th><th class="px-3 py-2 text-right">Machines</th><th class="px-3 py-2 text-left">Why</th><th class="px-3 py-2 text-left">${k === 'will' ? 'Next patch run' : 'Due'}</th><th class="px-3 py-2"></th></tr></thead>
                    <tbody class="divide-y">${shown.map(tr).join('')}</tbody></table>
                    <div class="flex items-center justify-between px-4 py-2 border-t bg-gray-50 text-xs text-gray-600 rounded-b-lg"><span>${fmtNum(shown.length)} of ${fmtNum(rows.length)} fixes${rows.length > shown.length ? ` <button onclick="app._planShow = { ...(app._planShow || {}), ${k}: true }; app.renderPlan()" class="ml-2 text-blue-700 underline">Show all</button>` : ''}</span>
                    <button onclick="app.planList('${k}')" class="border border-gray-300 bg-white px-3 py-1 rounded hover:bg-gray-100" title="Every machine in this section, one name per line">⬇ Machine list for this section</button></div>`;
            }
            // 📏 Did Automox do what it said? (the forecast check)
            planForecastHTML(team, vd) {
                const s = PlanForecast.summary(team), sev = (n) => fmtNum(n), day = (t) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
                const head = `<h4 class="font-semibold text-gray-900">📏 Did Automox do what it said?</h4><p class="text-xs text-gray-600">Every finding in "Automox will patch" is a promise, with the patch run Automox gave. ${PlanForecast.GRACE} days after that run (time for Qualys to rescan) it is checked: ✓ kept if Qualys no longer finds it, ✗ missed if it is still there. Promises are never moved; exceptions and machines that leave the register are not counted.</p>`;
                let body;
                if (s.pct === null) body = `<p class="text-sm text-gray-700">${s.pending ? `Nothing settled yet. ${sev(s.pending)} promises are waiting; the first is checked on ${esc(day(s.next))}.` : 'No promises yet: they are recorded with the next applied Qualys sync.'}</p>`;
                else {
                    const weeks = s.weeks.map(w => `<tr><td class="px-2 py-1">${esc(day(Date.parse(w.w)))}</td><td class="px-2 py-1 text-right font-mono">${sev(w.k)}</td><td class="px-2 py-1 text-right font-mono">${sev(w.m)}</td><td class="px-2 py-1 text-right font-mono font-semibold">${w.k + w.m ? Math.round(w.k * 100 / (w.k + w.m)) + '%' : '-'}</td></tr>`).join('');
                    const byQ = new Map(); s.misses.forEach(x => { const g = byQ.get(x.q) || { q: x.q, a: new Set(), why: new Map() }; g.a.add(x.a); g.why.set(x.why, (g.why.get(x.why) || 0) + 1); byQ.set(x.q, g); });
                    const miss = [...byQ.values()].sort((a, b) => b.a.size - a.a.size).slice(0, 10).map(g => `<tr class="align-top"><td class="px-2 py-1">${esc((vd.qmap.get(g.q) || {}).title || 'QID ' + g.q)}</td><td class="px-2 py-1 text-right font-mono">${sev(g.a.size)}</td><td class="px-2 py-1 text-xs text-gray-700">${[...g.why].sort((x, y) => y[1] - x[1]).map(([w, c]) => `${esc(w)} (${sev(c)})`).join(' · ')}</td><td class="px-2 py-1 text-right"><button class="text-[10px] border border-gray-300 rounded px-1.5 py-0.5 hover:bg-gray-100 whitespace-nowrap" data-q="${esc(g.q)}" onclick="app.planMissList(this.dataset.q)" title="The machines where Automox missed this fix, one name per line">⬇ List</button></td></tr>`).join('');
                    body = `<p class="text-sm">Last 4 weeks: Automox patched <strong>${s.pct}%</strong> of what it said it would: ✓ ${sev(s.kept)} kept · ✗ ${sev(s.missed)} missed${s.pending ? ` · ${sev(s.pending)} still to check` : ''}.</p>
                        <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
                            <div class="self-start"><table class="text-sm"><thead class="text-xs uppercase text-gray-500"><tr><th class="px-2 py-1 text-left">Patch runs in the week of</th><th class="px-2 py-1 text-right">✓ Kept</th><th class="px-2 py-1 text-right">✗ Missed</th><th class="px-2 py-1 text-right">Kept</th></tr></thead><tbody class="divide-y">${weeks}</tbody></table></div>
                            <div class="lg:col-span-2">${miss ? `<table class="w-full text-sm"><thead class="text-xs uppercase text-gray-500"><tr><th class="px-2 py-1 text-left">Missed fix</th><th class="px-2 py-1 text-right">Machines</th><th class="px-2 py-1 text-left">Why, as far as we can tell</th><th></th></tr></thead><tbody class="divide-y">${miss}</tbody></table>` : '<p class="text-sm text-gray-600">No misses in the last 4 weeks.</p>'}</div>
                        </div>`;
                }
                return `<div class="bg-white rounded-lg shadow border-2 border-slate-300 p-4 space-y-3">${head}${body}</div>`;
            }
            planMissList(qid) {
                const s = PlanForecast.summary(this.planF.team);
                const names = App.hostNames(new Set(s.misses.filter(x => String(x.q) === String(qid)).map(x => x.a)));
                if (!names.length) { StorageService.toast('No machines to export'); return; }
                App.downloadList(`automox_missed_${qid}`, names);
                StorageService.toast(`Exported ${fmtNum(names.length)} machine names`);
            }
            planList(k, qid) {
                const a = (this._plan?.[k] || []).filter(d => (!qid || String(d.qid) === String(qid)) && !d.accF);
                const names = App.hostNames(new Set(a.map(d => d.asset)));
                if (!names.length) { StorageService.toast('No machines to export'); return; }
                const f = this.planF, label = { manual: 'manual', blocked: 'blocked', will: 'automox-will-patch', done: 'patched' }[k];
                App.downloadList(`plan_${label}${qid ? '_' + qid : ''}_${(f.team === 'ALL' ? 'all-teams' : f.team).replace(/[^A-Za-z0-9_-]+/g, '')}`, names);
                StorageService.toast(`Exported ${fmtNum(names.length)} machine names`);
            }

            renderStatusRules() {
                const S = StatusEngine.settings(), sla = RemediationService.sla();
                const admin = !this.me || this.me.role === 'admin';
                const dis = admin ? '' : 'disabled';
                const num = (k, v, w = 'w-20', min = 0, max = 3650, step = 1) => `<input type="number" min="${min}" max="${max}" step="${step}" data-k="${k}" value="${v}" class="sr-in border rounded px-2 py-1 ${w}" ${dis}>`;
                const FT = { 1: 'Fix now (known exploited)', 2: 'This sprint', 3: 'Scheduled', 4: 'Routine' };
                const prof = StatusEngine.profileOf(S, sla);
                const sel = (k, v) => `<select data-k="${k}" class="sr-in border-gray-300 rounded text-sm" ${dis}>${[1, 2, 3, 4].map(p => `<option value="${p}" ${+v === p ? 'selected' : ''}>P${p}</option>`).join('')}</select>`;
                const matrix = `<table class="text-sm border"><thead class="bg-gray-50"><tr><th class="px-3 py-1 text-left">Finding tier \\ Asset tier</th><th class="px-3 py-1">Tier 1</th><th class="px-3 py-1">Tier 2 / not set</th><th class="px-3 py-1">Tier 3</th></tr></thead>
                    <tbody>${[1, 2, 3, 4].map(f => `<tr class="border-t"><td class="px-3 py-1">${FT[f]}</td>${[0, 1, 2].map(i => `<td class="px-3 py-1 text-center">${sel(`m.${f}.${i}`, S.matrix[f][i])}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
                const reg = StorageService.live().filter(r => !r.unrecognised);
                const noTier = reg.filter(r => !StatusEngine.tierOf(r)), noExp = reg.filter(r => !r.exposure || r.exposure === 'Unknown');
                const oldCrit = reg.filter(r => r.criticality && r.criticality !== 'Medium' && !StatusEngine.tierOf(r));
                const pct = (n) => reg.length ? Math.round(n * 100 / reg.length) + '%' : '-';
                const list = (a) => a.length ? `<details class="text-xs mt-1"><summary class="cursor-pointer">show ${fmtNum(a.length)}</summary><div class="font-mono max-h-40 overflow-auto leading-5 mt-1">${a.slice(0, 600).map(r => esc(r.normalizedName) + (r.criticality && r.criticality !== 'Medium' ? ` (old: ${esc(r.criticality)})` : '')).join(', ')}</div></details>` : '';
                document.getElementById('sr-body').innerHTML = `
                    <div class="bg-white border rounded p-4 space-y-2"><h4 class="font-bold">Data gaps</h4>
                        <p>? <strong>${fmtNum(noTier.length)}</strong> registered assets have no tier (${pct(noTier.length)}): they count as Tier 2. Set tiers in the Asset Register (Edit or bulk edit; filter "? Tier not set").${list(noTier)}</p>
                        <p>? <strong>${fmtNum(noExp.length)}</strong> have exposure Unknown (${pct(noExp.length)}): they count as Internal, so an Internet-facing one is not raised.${list(noExp)}</p>
                        ${oldCrit.length ? `<p>◐ <strong>${fmtNum(oldCrit.length)}</strong> still have an old hand-set criticality (High, Mission Critical, Low) and no tier: use it as a suggestion when setting their tier.${list(oldCrit)}</p>` : ''}
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Rule set</h4>
                        <p>In use: <strong>${prof === 'custom' ? '✎ Custom (changed by hand)' : '● ' + esc(StatusEngine.PROFILES[prof].label)}</strong></p>
                        <ul class="text-xs text-gray-700 list-disc pl-5 space-y-1">
                            <li><strong>Standard:</strong> the machine's tier changes the priority (a known-exploited finding is P1 on Tier 1 and 2, P2 on Tier 3). Due in 14 / 30 / 90 / 180 days for P1 to P4. Internet facing is one step more urgent.</li>
                            <li><strong>UK (NCSC + Cyber Essentials):</strong> deadlines follow exposure and severity, and the tier only decides what is worked on first. Known exploited = P1. A critical or high finding with a patch (CVSS 7+, or Qualys severity 4-5 when there is no CVSS) is at least P2. P1 and P2 are due in 14 days (Cyber Essentials: critical and high fixes within 14 days), and in 5 days on Internet-facing machines (NCSC). P3 30 days, P4 90 days.</li>
                        </ul>
                        ${admin ? `<div class="flex flex-wrap gap-2"><button onclick="app.applyStatusProfile('uk')" class="border-2 px-3 py-1.5 rounded text-sm ${prof === 'uk' ? 'border-slate-800 font-semibold' : ''}">${prof === 'uk' ? '● ' : '○ '}Use the UK rule set</button><button onclick="app.applyStatusProfile('standard')" class="border-2 px-3 py-1.5 rounded text-sm ${prof === 'standard' ? 'border-slate-800 font-semibold' : ''}">${prof === 'standard' ? '● ' : '○ '}Use the Standard rule set</button></div>
                        <p class="text-[11px] text-gray-500">Choosing a rule set changes the priority table, the Internet-facing rules and the SLA days below, and nothing else. Due dates of open findings are worked out again at once; tasks already created keep their dates.</p>` : ''}
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Action priority</h4>
                        <p class="text-xs text-gray-600">Each open finding gets P1-P4 from its finding tier and its asset's tier.</p>${matrix}
                        <label class="flex items-center gap-2"><input type="checkbox" data-k="highSevP2" class="sr-in" ${S.highSevP2 ? 'checked' : ''} ${dis}> A critical or high finding that has a patch counts as <em>This sprint</em> at least (Cyber Essentials). Critical or high = CVSS 7 or above when the data has a CVSS score, otherwise Qualys severity 4 or 5.</label>
                        <label class="flex items-center gap-2"><input type="checkbox" data-k="internetStep" class="sr-in" ${S.internetStep ? 'checked' : ''} ${dis}> Internet-facing assets: one step more urgent (e.g. P2 → P1)</label>
                        <label class="flex items-center gap-2 text-sm">EPSS (FIRST): a finding whose highest CVE is at/above ${num('epssThreshold', S.epssThreshold ?? 0.97, 'w-24', 0, 1, 0.01)} is one tier more urgent <span class="text-xs text-gray-500">(0 = off; 0.97 ≈ the CVEs most likely to be exploited next)</span></label>
                        <label class="flex items-center gap-2 text-sm">Internet-facing assets: P1 and P2 due within ${num('internetDays', S.internetDays || 0, 'w-16', 0, 365)} days <span class="text-xs text-gray-500">(0 = no special rule; NCSC says 5)</span></label>
                        <div class="flex flex-wrap gap-4 items-end"><span class="text-sm font-semibold">SLA from first found (days):</span>${[1, 2, 3, 4].map(p => `<label class="text-xs">P${p}<br>${num('sla.t' + p, sla['t' + p], 'w-20', 1)}</label>`).join('')}</div>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Backlog</h4>
                        <p class="text-xs text-gray-600">Findings first found before the go-live date are the Backlog: they get their own targets, counted from go-live, and are reported apart. New findings follow the SLA above.</p>
                        <div class="flex flex-wrap gap-4 items-end"><label class="text-xs">Go-live date<br><input type="date" data-k="goLive" value="${esc(S.goLive)}" class="sr-in border rounded px-2 py-1" ${dis}></label>
                        ${[1, 2, 3, 4].map(p => `<label class="text-xs">P${p} backlog cleared within (days)<br>${num('bt.' + p, S.backlogTargets[p], 'w-24', 1)}</label>`).join('')}</div>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Status checks</h4>
                        <div class="flex flex-wrap gap-4 items-end text-xs">
                            <label>Scan OK within (days)<br>${num('scanOkDays', S.scanOkDays)}</label><label title="Also marks the machine ⏳ Qualys missing everywhere, with an option to retire it">Scan too old / Qualys missing after (days)<br>${num('scanStaleDays', S.scanStaleDays)}</label>
                            <label>EOL watch (months)<br>${num('eolWatchMonths', S.eolWatchMonths)}</label><label>EOL action (months)<br>${num('eolActionMonths', S.eolActionMonths)}</label>
                            <label>Patch Plan looks ahead (days)<br>${num('patchPlanDays', S.patchPlanDays || 7, 'w-20', 1, 90)}</label>
                            <label>Reboot pending too long (days)<br>${num('rebootDays', S.rebootDays)}</label><label title="Also marks the machine ⏳ Automox missing (teams patched by Automox)">Agent stale / Automox missing after (days)<br>${num('agentStaleDays', S.agentStaleDays)}</label>
                            <label>Teams patched by Automox (comma separated)<br><input type="text" data-k="automoxTeams" value="${esc((S.automoxTeams || []).join(', '))}" class="sr-in border rounded px-2 py-1 w-64" ${dis}></label>
                        </div>
                        <div class="flex flex-wrap gap-4 items-end text-xs"><span class="text-sm font-semibold">Team status:</span>
                            <label>On track: P1/P2 in SLA ≥ (%)<br>${num('team.onTrack', S.team.onTrack, 'w-20', 0, 100)}</label><label>Behind below (%)<br>${num('team.slipping', S.team.slipping, 'w-20', 0, 100)}</label>
                            <label>Not measurable: scan coverage below (%)<br>${num('team.coverageMin', S.team.coverageMin, 'w-20', 0, 100)}</label><label>… or tier not set above (%)<br>${num('team.tierGapMax', S.team.tierGapMax, 'w-20', 0, 100)}</label>
                        </div>
                        <div class="flex flex-wrap gap-4 items-end text-xs"><span class="text-sm font-semibold">Data is stale after (days):</span>
                            ${[['assets', 'asset export'], ['findings', 'findings'], ['automox', 'Automox'], ['eol', 'EOL dates']].map(([k, l]) => `<label>${l}<br>${num('stale.' + k, S.staleDays[k])}</label>`).join('')}
                        </div>
                    </div>
                    ${admin ? `<div class="flex gap-3"><button onclick="app.saveStatusRules()" class="bg-blue-600 text-white px-4 py-2 rounded text-sm font-medium hover:bg-blue-700">Save rules</button><button onclick="app.saveStatusRules(true)" class="border px-4 py-2 rounded text-sm">Back to the defaults (keeps the go-live date)</button></div>` : '<p class="text-xs text-gray-500">Only an administrator can change the rules.</p>'}`;
            }
            applyStatusProfile(name) {
                const P = StatusEngine.PROFILES[name]; if (!P) return;
                if (!confirm(`Use the ${P.label} rule set? Priorities and due dates of every open finding are worked out again. Tasks already created keep their dates.`)) return;
                const cur = StatusEngine.settings();
                const o = StorageService.load(StorageService.KEYS.STATUS_SETTINGS);
                StatusEngine.saveSettings({ ...((o && !Array.isArray(o)) ? o : {}), goLive: cur.goLive, matrix: JSON.parse(JSON.stringify(P.matrix)), internetStep: P.internetStep, internetDays: P.internetDays, highSevP2: P.highSevP2 });
                RemediationService.saveSla({ ...RemediationService.sla(), ...P.sla });
                PriorityEngine.setEpssThreshold(StatusEngine.settings().epssThreshold);
                this.invalidateVulnData();
                StorageService.toast('Rule set: ' + P.label);
                this.renderStatusRules();
            }
            saveStatusRules(reset = false) {
                const cur = StatusEngine.settings(), sla = { ...RemediationService.sla() };
                let S;
                if (reset) { S = { ...StatusEngine.DEFAULTS, goLive: cur.goLive }; Object.assign(sla, { t1: 14, t2: 30, t3: 90, t4: 180 }); }
                else {
                    S = JSON.parse(JSON.stringify(cur));
                    const bad = [];
                    document.querySelectorAll('#sr-body .sr-in').forEach(el => {
                        const k = el.dataset.k, v = el.type === 'checkbox' ? el.checked : el.value;
                        const n = parseInt(v);
                        if (k === 'internetStep') S.internetStep = v;
                        else if (k === 'highSevP2') S.highSevP2 = v;
                        else if (k === 'goLive') S.goLive = v;
                        else if (k === 'automoxTeams') S.automoxTeams = String(v).split(',').map(x => x.trim()).filter(Boolean);
                        else if (k === 'epssThreshold') S.epssThreshold = Math.min(1, Math.max(0, parseFloat(v) || 0));       // v4.35 decimal
                        else if (k.startsWith('m.')) { const [, f, i] = k.split('.'); S.matrix[f][+i] = n; }
                        else if (isNaN(n) || n < 0) bad.push(k);
                        else if (k.startsWith('sla.')) sla[k.slice(4)] = Math.max(1, n);
                        else if (k.startsWith('bt.')) S.backlogTargets[k.slice(3)] = Math.max(1, n);
                        else if (k.startsWith('team.')) S.team[k.slice(5)] = Math.min(100, n);
                        else if (k.startsWith('stale.')) S.staleDays[k.slice(6)] = n;
                        else S[k] = n;
                    });
                    if (bad.length) { StorageService.toast('Not saved: some numbers are missing or below 0'); return; }
                }
                StatusEngine.saveSettings(S);
                RemediationService.saveSla(sla);
                PriorityEngine.setEpssThreshold(S.epssThreshold ?? StatusEngine.DEFAULTS.epssThreshold);
                this.invalidateVulnData();
                StorageService.toast(reset ? 'Rules back to the defaults' : 'Rules saved');
                this.renderStatusRules();
            }

            // ---------- Risk model (v4.38): the Risk Report scoring, configurable with industry-standard defaults.
            renderRiskModel() {
                const S = RiskModel.settings(), admin = !this.me || this.me.role === 'admin', dis = admin ? '' : 'disabled';
                const num = (k, v, step = 0.01, min = 0, max = 20, w = 'w-20') => `<input type="number" step="${step}" min="${min}" max="${max}" data-k="${k}" value="${v}" class="rm-in border rounded px-2 py-1 ${w}" ${dis}>`;
                const wg = (k) => num('weights.' + k, S.weights[k]);
                const el = document.getElementById('risk-model-body');
                el.innerHTML = `
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Component weights <span class="text-xs font-normal text-gray-500">(must add to 1.0; they set the 1–5 base score)</span></h4>
                        <div class="flex flex-wrap gap-4 items-end text-xs">
                            <label>Observed exploitation<br>${wg('obs')}</label>
                            <label>Asset criticality (tier)<br>${wg('asset')}</label>
                            <label>Exposure<br>${wg('exposure')}</label>
                            <label>EPSS<br>${wg('epss')}</label>
                            <label>CVSS<br>${wg('cvss')}</label>
                        </div>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Service tiers & crown jewels</h4>
                        <div class="flex flex-wrap gap-4 items-end text-xs">
                            <label>Multiplier Tier 0 (crown jewels)<br>${num('tierMultiplier.0', S.tierMultiplier[0], 0.1, 0, 20)}</label>
                            <label>Multiplier Tier 1<br>${num('tierMultiplier.1', S.tierMultiplier[1], 0.1, 0, 20)}</label>
                            <label>Multiplier Tier 2<br>${num('tierMultiplier.2', S.tierMultiplier[2], 0.1, 0, 20)}</label>
                            <label>Multiplier Tier 3<br>${num('tierMultiplier.3', S.tierMultiplier[3], 0.1, 0, 20)}</label>
                        </div>
                        <label class="block text-xs">Crown-jewels services (comma separated) — an asset whose service is here is Tier 0 (identity, recovery, hypervisor/storage management etc.), whatever its register tier:<br>
                            <input type="text" data-k="crownJewels" value="${esc((S.crownJewels || []).join(', '))}" class="rm-in border rounded px-2 py-1 w-full" ${dis}></label>
                        <p class="text-[11px] text-gray-500">Empty by default, so nothing is Tier 0 until you name your services (whole words of the service name; suggestions: ${esc(RiskModel.CROWN_SUGGEST.join(', '))}). The report's Tier 0 panel flags AD, PKI, PAM, backup, hypervisor and storage management systems.</p>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Final score → priority bands</h4>
                        <div class="flex flex-wrap gap-4 items-end text-xs">
                            <label>P1 Emergency ≥<br>${num('bands.0', S.bands[0].min, 0.1, 0, 20, 'w-16')}</label>
                            <label>P2 High ≥<br>${num('bands.1', S.bands[1].min, 0.1, 0, 20, 'w-16')}</label>
                            <label>P3 Medium ≥<br>${num('bands.2', S.bands[2].min, 0.1, 0, 20, 'w-16')}</label>
                            <label>P4 Low ≥<br>${num('bands.3', S.bands[3].min, 0.1, 0, 20, 'w-16')}</label>
                            <label>P5 Monitor below<br>${num('bands.4', S.bands[4].min, 0.1, 0, 20, 'w-16')}</label>
                        </div>
                        <div class="flex flex-wrap gap-4 text-xs">
                            <label class="flex items-center gap-2"><input type="checkbox" data-k="kevOverrides.tier01" class="rm-in" ${S.kevOverrides.tier01 ? 'checked' : ''} ${dis}> KEV on Tier 0/1 is forced to P1</label>
                            <label class="flex items-center gap-2"><input type="checkbox" data-k="kevOverrides.internetFacing" class="rm-in" ${S.kevOverrides.internetFacing ? 'checked' : ''} ${dis}> KEV Internet-facing is forced to P1</label>
                            <label class="flex items-center gap-2"><input type="checkbox" data-k="kevOverrides.stepDown" class="rm-in" ${S.kevOverrides.stepDown ? 'checked' : ''} ${dis}> A verified Service-disabled / Unreachable-path mitigation steps a KEV down one priority</label>
                            <label class="flex items-center gap-2">Other KEV findings are at least P<input type="number" min="1" max="5" data-k="kevOverrides.baselineFloor" value="${S.kevOverrides.baselineFloor}" class="rm-in border rounded px-2 py-1 w-16" ${dis}></label>
                        </div>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">Contextual modifiers</h4>
                        <div class="flex flex-wrap gap-4 items-end text-xs">
                            <label>Known ransomware +<br>${num('mods.ransomware', S.mods.ransomware, 0.1, 0, 20)}</label>
                            <label>No patch available +<br>${num('mods.noPatch', S.mods.noPatch, 0.1, 0, 20)}</label>
                            <label>Each verified mitigation −<br>${num('mods.mitigation', Math.abs(S.mods.mitigation), 0.1, 0, 20)}</label>
                            <label>… up to a maximum reduction of<br>${num('mods.mitigationCap', S.mods.mitigationCap, 0.1, 0, 20)}</label>
                        </div>
                        <label class="block text-xs">Mitigation options available on the asset edit form (comma separated):<br>
                            <input type="text" data-k="mitigations" value="${esc((S.mitigations || []).join(', '))}" class="rm-in border rounded px-2 py-1 w-full" ${dis}></label>
                    </div>
                    <div class="bg-white border rounded p-4 space-y-3"><h4 class="font-bold">SLA targets (days from when Qualys first found it, or from go-live for older findings; CISA KEV dates are US federal and shown for information only)</h4>
                        <div class="flex flex-wrap gap-4 items-end text-xs">
                            <label>P1 (72 hours)<br>${num('slaDays.1', S.slaDays[1], 1, 0, 3650, 'w-16')}</label>
                            <label>P2<br>${num('slaDays.2', S.slaDays[2], 1, 0, 3650, 'w-16')}</label>
                            <label>P3<br>${num('slaDays.3', S.slaDays[3], 1, 0, 3650, 'w-16')}</label>
                            <label>P4<br>${num('slaDays.4', S.slaDays[4], 1, 0, 3650, 'w-16')}</label>
                            <label>P5 (0 = next cycle)<br>${num('slaDays.5', S.slaDays[5] || 0, 1, 0, 3650, 'w-16')}</label>
                        </div>
                    </div>
                    ${admin ? `<div class="flex gap-3"><button onclick="app.saveRiskModel()" class="bg-blue-600 text-white px-4 py-2 rounded text-sm font-medium hover:bg-blue-700">Save risk model</button><button onclick="app.saveRiskModel(true)" class="border px-4 py-2 rounded text-sm">Back to the defaults</button></div>` : '<p class="text-xs text-gray-500">Only an administrator can change the risk model.</p>'}`;
            }
            saveRiskModel(reset = false) {
                let S;
                if (reset) { S = JSON.parse(JSON.stringify(RiskModel.DEFAULTS)); }
                else {
                    S = RiskModel.settings();
                    document.querySelectorAll('#risk-model-body .rm-in').forEach(el => {
                        const k = el.dataset.k, v = el.type === 'checkbox' ? el.checked : el.value;
                        if (k === 'crownJewels') S.crownJewels = String(v).split(',').map(x => x.trim()).filter(Boolean);
                        else if (k === 'mitigations') S.mitigations = String(v).split(',').map(x => x.trim()).filter(Boolean);
                        else if (k.startsWith('weights.')) S.weights[k.slice(8)] = Math.min(1, Math.max(0, parseFloat(v) || 0));
                        else if (k.startsWith('tierMultiplier.')) S.tierMultiplier[k.slice(15)] = Math.min(20, Math.max(0, parseFloat(v) || 0));
                        else if (k.startsWith('bands.')) { const i = +k.slice(6); S.bands[i] = { min: Math.min(20, Math.max(0, parseFloat(v) || 0)), p: i + 1 }; }
                        else if (k === 'kevOverrides.baselineFloor') S.kevOverrides.baselineFloor = Math.min(5, Math.max(1, parseInt(v) || 2));
                        else if (k.startsWith('kevOverrides.')) S.kevOverrides[k.slice(13)] = v;
                        else if (k.startsWith('mods.')) S.mods[k.slice(5)] = k === 'mods.mitigation' ? -Math.abs(parseFloat(v) || 0) : Math.min(20, Math.max(0, parseFloat(v) || 0));
                        else if (k.startsWith('slaDays.')) S.slaDays[k.slice(8)] = Math.max(0, parseInt(v) || 0);
                    });
                }
                RiskModel.saveSettings(S);
                this.invalidateVulnData(); this.vulnData = null; this._status = null;
                StorageService.toast(reset ? 'Risk model back to the defaults' : 'Risk model saved');
                this.renderRiskModel();
            }

            // ---------- ⚖️ Risk Report (v4.38): the remediation-prioritisation lens, from the RiskModel scores.
            // Whole-estate measurement (getVulnData whole:true) so the sidebar "Known exploited" lens does not distort it;
            // it follows the sidebar Team like the other pages. P1-P4 and the team Status are untouched.
            async renderRiskReport() {
                const $ = (id) => document.getElementById(id);
                const body = $('risk-report-body'); if (!body) return;
                const seq = this._rrSeq = (this._rrSeq || 0) + 1, stale = () => seq !== this._rrSeq || this.currentView !== 'risk-report';
                const tm = App.team();
                const vd = await this.getVulnData({ whole: true });
                if (stale()) return;
                const reg = StorageService.live(), regMap = new Map(reg.map(r => [r.normalizedName, r]));
                const inScope = reg.filter(r => tm === 'ALL' || r.owner === tm), names = new Set(inScope.map(r => r.normalizedName));
                const kev = await WebResearch.kev().catch(() => new Map());
                if (stale()) return;
                const S = RiskModel.settings();
                const cveOf = (q) => { const c = (q.cves || [])[0]; return c ? String(typeof c === 'string' ? c : c.id || '').toUpperCase() : ''; };
                const kevFor = (q) => { for (const c of (q.cves || [])) { const id = String(typeof c === 'string' ? c : c.id || '').toUpperCase(); const k = id && kev.get(id); if (k) return k; } return null; };
                const now = Demo.now(), today = new Date(now).toISOString().slice(0, 10);
                const rows = [];
                for (const d of vd.dets) {
                    if (!names.has(d.asset)) continue;
                    const r = regMap.get(d.asset) || {}, q = vd.qmap.get(d.qid) || {}, k = kevFor(q);
                    const s = RiskModel.score(d, r, q, k, S, now);
                    s.d = d; s.r = r; s.q = q; s.cve = cveOf(q); s.kev = k; s.overdue = s.due ? s.due < now : false;
                    rows.push(s);
                }
                const totalRisk = rows.reduce((a, r) => a + r.score, 0);
                const assets = new Set(rows.map(r => r.d.asset));
                const byTier = { 0: [], 1: [], 2: [], 3: [] }; rows.forEach(r => (byTier[r.tier] || (byTier[r.tier] = [])).push(r));

                // Executive KPIs with a 30-day delta where history exists
                const hist = StorageService.load(StorageService.KEYS.RISK_HISTORY) || [];
                const myHist = hist.filter(h => h.team === tm);
                const then = [...myHist].reverse().find(h => (now - Date.parse(h.date)) >= 29 * 864e5) || null;   // no 30-day-old point yet: no change shown
                const delta = (cur, k) => { if (!then || then[k] === undefined) return ''; const d = cur - then[k]; return d === 0 ? '' : ` <span class="text-[10px] ${d < 0 ? 'text-emerald-700' : 'text-red-700'}">${d < 0 ? '▼' : '▲'} ${Math.abs(d)}</span>`; };
                const kpis = [
                    ['Open vulnerabilities', rows.length, delta(rows.length, 'open')],
                    ['P1 + P2', rows.filter(r => r.priority <= 2).length, delta(rows.filter(r => r.priority <= 2).length, 'p1p2')],
                    ['Active KEV', rows.filter(r => r.kev).length, delta(rows.filter(r => r.kev).length, 'kev')],
                    ['KEV past due', rows.filter(r => r.kev && r.overdue).length, delta(rows.filter(r => r.kev && r.overdue).length, 'kevOverdue')],
                    ['Internet-facing P1/P2', rows.filter(r => r.priority <= 2 && r.r?.exposure === 'Internet Facing').length, ''],
                    ['SLA breaches', rows.filter(r => r.overdue).length, ''],
                    ['Tier 0 open', (byTier[0] || []).length, delta((byTier[0] || []).length, 't0')],
                    ['Aggregate risk', Math.round(totalRisk), delta(Math.round(totalRisk), 'total')],
                ];
                $('risk-report-kpis').innerHTML = kpis.map(([l, v, d]) => `<div class="rounded-lg border bg-white px-4 py-3"><p class="text-[10px] uppercase font-semibold text-gray-500">${l}</p><p class="text-xl font-bold text-gray-900">${fmtNum(v)}</p>${d ? `<p class="text-[11px] text-gray-600">30d${d}</p>` : ''}</div>`).join('');

                // Service tier × priority heatmap (count · aggregate risk · % of total)
                const heat = this._rrFilter || null;
                const cells = [];
                for (const t of [0, 1, 2, 3]) for (const p of [1, 2, 3, 4, 5]) {
                    const r = rows.filter(x => x.tier === t && x.priority === p), agg = r.reduce((a, x) => a + x.score, 0);
                    const on = heat && heat.tier === t && heat.p === p;
                    cells.push(`<button onclick="app.riskHeat(${t}, ${p})" title="${fmtNum(r.length)} findings · aggregate risk ${fmtNum(Math.round(agg))} · ${totalRisk ? Math.round(agg * 100 / totalRisk) : 0}% of total risk" class="rounded border px-2 py-1.5 text-left ${on ? 'border-slate-800 bg-slate-800 text-white' : r.length ? 'border-slate-200 bg-white hover:bg-slate-50' : 'border-gray-100 bg-gray-50 text-gray-400'}">
                        <div class="text-xs font-bold">${r.length ? fmtNum(r.length) : '—'}</div><div class="text-[10px] ${on ? 'text-slate-300' : 'text-gray-500'}">${r.length ? fmtNum(Math.round(agg)) + ' · ' + (totalRisk ? Math.round(agg * 100 / totalRisk) : 0) + '%' : '&nbsp;'}</div></button>`);
                }
                const rowsP = [1, 2, 3, 4, 5], head = '<div></div>' + rowsP.map(p => `<div class="text-[10px] uppercase font-semibold text-gray-500">${RiskModel.PRIORITY[p]}</div>`).join('');
                const grid = [0, 1, 2, 3].map(t => `<div class="text-[10px] uppercase font-semibold text-gray-500">${RiskModel.tierLabel(t)}</div>` + rowsP.map(p => cells[(t) * 5 + (p - 1)]).join('')).join('');
                $('risk-heatmap').innerHTML = `<div class="grid gap-1" style="grid-template-columns: 9rem repeat(5, 1fr)">${head}${grid}</div>`;

                // Top 20 grouped remediation queue (CVE + service + priority), expandable hosts
                const group = new Map();
                rows.forEach(s => {
                    const k = [s.cve, s.r?.service || 'Unclassified', s.priority].join('\u0001');
                    if (!group.has(k)) group.set(k, { key: k, cve: s.cve, service: s.r?.service || 'Unclassified', tier: s.tier, priority: s.priority,
                        max: 0, hosts: new Map(), due: 9e15, owner: '', patch: true, kev: !!s.kev, override: s.override });
                    const g = group.get(k);
                    if (s.score > g.max) { g.max = s.score; g.top = s; }
                    g.hosts.set(s.d.asset, s);
                    if (s.due && s.due < g.due) g.due = s.due;
                    if (s.r?.owner) g.owner = s.r.owner;
                    if (!s.d.patchable) g.patch = false;
                });
                let queue = [...group.values()].filter(g => !heat || (g.tier === heat.tier && g.priority === heat.p))
                    .sort((a, b) => b.max - a.max || (a.due || 9e15) - (b.due || 9e15)).slice(0, 20);
                const open = this._rrOpen || new Set();
                const fmtDue = (ms) => new Date(ms).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
                $('risk-queue-filter').textContent = heat ? `${RiskModel.tierLabel(heat.tier)} · ${RiskModel.PRIORITY[heat.p]} — click the cell again to clear` : '';
                $('risk-queue').innerHTML = queue.length ? `<table class="min-w-full text-sm"><thead class="bg-gray-50 text-gray-600 text-xs uppercase"><tr>
                        <th class="px-3 py-2 text-left">#</th><th class="px-3 py-2 text-left">CVE</th><th class="px-3 py-2 text-left">Service</th><th class="px-3 py-2">Tier</th><th class="px-3 py-2 text-right">Hosts</th>
                        <th class="px-3 py-2 text-right">Max risk</th><th class="px-3 py-2">Priority</th><th class="px-3 py-2">Patch</th><th class="px-3 py-2 text-left">Due</th><th class="px-3 py-2 text-left">Owner</th></tr></thead>
                    <tbody class="divide-y">${queue.map((g, i) => {
                        const dueTxt = g.due < 9e15 ? (g.due < now ? `<span class="text-red-700 font-bold">✖ ${fmtDue(g.due)}</span>` : fmtDue(g.due)) : '—';
                        const expanded = open.has(g.key);
                        const hosts = [...g.hosts.entries()].sort((a, b) => b[1].score - a[1].score);
                        return `<tr class="align-top cursor-pointer ${expanded ? 'bg-indigo-50' : 'hover:bg-blue-50'}" onclick="app.riskToggleEl(this)" title="${expanded ? 'Click to hide the machines' : 'Click to show the machines'}" data-rr="${esc(g.key)}">
                            <td class="px-3 py-2 text-gray-500">${i + 1}</td><td class="px-3 py-2 font-mono text-xs text-blue-700">${esc(g.cve || '—')}${g.kev ? ' <span class="text-red-800 font-bold" title="On the CISA KEV list">⚑</span>' : ''}</td>
                            <td class="px-3 py-2">${esc(g.service)}</td><td class="px-3 py-2 text-center">${g.tier === 0 ? '<span class="font-bold text-red-800">T0</span>' : 'T' + g.tier}</td>
                            <td class="px-3 py-2 text-right font-mono">${fmtNum(g.hosts.size)}</td><td class="px-3 py-2 text-right">${RiskModel.scoreBadge(g.top)}</td>
                            <td class="px-3 py-2 text-center">${RiskModel.priBadge(g.priority, g.override)}</td>
                            <td class="px-3 py-2 text-center">${g.patch ? '<span class="text-emerald-700">✅</span>' : '<span class="text-red-700 font-semibold" title="No vendor patch: mitigation required">✖</span>'}</td>
                            <td class="px-3 py-2 text-xs whitespace-nowrap">${dueTxt}</td><td class="px-3 py-2 text-xs">${esc(g.owner || '—')}</td></tr>
                            ${expanded ? hosts.map(([name, s]) => `<tr class="bg-indigo-50/50 text-xs"><td></td><td colspan="4" class="px-3 py-1.5 font-mono">${esc(name)}${s.overdue ? ' <span class="text-red-700 font-bold">overdue</span>' : ''}</td><td class="px-3 py-1.5 text-right">${RiskModel.scoreBadge(s)}</td><td class="px-3 py-1.5 text-center">${RiskModel.priBadge(s.priority, s.override)}</td><td colspan="4" class="px-3 py-1.5 text-xs text-gray-600">${esc([s.r?.exposure || '', s.q?.title ? String(s.q.title).slice(0, 60) : 'QID ' + s.d.qid].filter(Boolean).join(' · '))}</td></tr>`).join('') : ''}`; }).join('')}</tbody></table>`
                    : '<p class="px-5 py-8 text-center text-gray-500 italic">No findings in this scope' + (heat ? ' for the selected tier × priority' : '') + '.</p>';

                // Tier 0 crown jewels panel
                const t0 = rows.filter(r => r.tier === 0);
                const t0badge = (cond, txt, cls) => cond ? `<span class="inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold ${cls}">${txt}</span>` : '';
                const t0BySvc = new Map();
                t0.forEach(s => { if (!t0BySvc.has(s.r?.service || 'Unclassified')) t0BySvc.set(s.r?.service || 'Unclassified', []); t0BySvc.get(s.r?.service || 'Unclassified').push(s); });
                $('risk-crown').innerHTML = t0.length ? `<table class="w-full text-sm"><thead class="bg-gray-50 text-gray-600 text-xs uppercase"><tr><th class="px-3 py-2 text-left">Service</th><th class="px-3 py-2 text-right">Hosts</th><th class="px-3 py-2 text-right">Aggregate risk</th><th class="px-3 py-2 text-left">Status</th></tr></thead>
                    <tbody class="divide-y">${[...t0BySvc.entries()].sort((a, b) => b[1].reduce((n, x) => n + x.score, 0) - a[1].reduce((n, x) => n + x.score, 0)).map(([svc, list]) => {
                        const agg = list.reduce((n, x) => n + x.score, 0), hosts = new Set(list.map(s => s.d.asset)).size;
                        const flag = { kev: list.some(s => s.kev), expl: list.some(s => s.q?.rti?.includes('Public Exploit')), unpatched: list.some(s => !s.d.patchable), breach: list.some(s => s.overdue) };
                        return `<tr><td class="px-3 py-2 font-semibold">${esc(svc)}</td><td class="px-3 py-2 text-right font-mono">${fmtNum(hosts)}</td><td class="px-3 py-2 text-right font-mono">${fmtNum(Math.round(agg))}</td>
                            <td class="px-3 py-2">${t0badge(flag.kev, '⚑ KEV', 'bg-red-100 text-red-800')}${t0badge(flag.expl, '⚔ public exploit', 'bg-orange-100 text-orange-800')}${t0badge(flag.unpatched, '✖ no patch', 'bg-amber-100 text-amber-900')}${t0badge(flag.breach, '✖ SLA breach', 'bg-red-100 text-red-800')}${!flag.kev && !flag.expl && !flag.unpatched && !flag.breach ? '<span class="text-emerald-700 text-xs">✓ no flags</span>' : ''}</td></tr>`; }).join('')}</tbody></table>`
                    : '<p class="px-5 py-6 text-center text-gray-500 italic">Name your crown-jewels services in ⚙ Organisation setup → Risk model to see Tier 0 here.</p>';

                // Deterministic narrative (rule-based, numbers straight from this computation)
                const t01 = rows.filter(r => r.tier <= 1), t01Pct = totalRisk ? Math.round(t01.reduce((n, x) => n + x.score, 0) * 100 / totalRisk) : 0;
                const rawCrit = rows.filter(r => (r.d.cvss || 0) >= 9 || r.d.sev >= 5).length;
                const p1 = rows.filter(r => r.priority === 1).length;
                const topT0 = [...t0BySvc.entries()].sort((a, b) => b[1].reduce((n, x) => n + x.score, 0) - a[1].reduce((n, x) => n + x.score, 0)).slice(0, 3).map(([s]) => s);
                const kevOver = rows.filter(r => r.kev && r.overdue).length;
                const n1 = `Current vulnerability exposure is concentrated within Tier 0 and Tier 1 infrastructure services, which account for ${t01Pct}% of aggregate organisational risk.`;
                const n2 = rawCrit ? ` Whilst ${rawCrit} vulnerabilities carry a Critical CVSS score, risk prioritisation identifies ${p1} P1 Emergency findings requiring remediation within the P1 target—driven primarily by ${topT0.length ? topT0.join(', ') : 'the top services'}.` : ` Risk prioritisation identifies ${p1} P1 Emergency findings requiring remediation within the P1 target.`;
                const n3 = kevOver ? ` Currently, ${kevOver} CISA KEV-listed vulnerabilities are past their remediation target and require immediate operational intervention.` : '';
                $('risk-report-narrative').innerHTML = `<span class="font-semibold">⚖️ Executive summary.</span> ${n1}${n2}${n3} ${totalRisk ? `Aggregate open risk is <strong>${fmtNum(Math.round(totalRisk))}</strong> across ${fmtNum(rows.length)} findings on ${fmtNum(assets.size)} machines.` : 'No open findings in this scope.'}`;

                // Risk burn-down snapshot + chart
                const hist2 = this.riskSnapshot(rows, tm, { total: totalRisk, open: rows.length, p1: p1, kev: rows.filter(r => r.kev).length, kevOverdue: kevOver, t0: (byTier[0] || []).length });
                this.riskTrend(hist2.filter(h => h.team === tm));
            }
            riskHeat(tier, p) {
                const cur = this._rrFilter;
                this._rrFilter = (cur && cur.tier === tier && cur.p === p) ? null : { tier, p };
                this.renderRiskReport();
            }
            riskToggle(key) {
                this._rrOpen = this._rrOpen || new Set();
                if (this._rrOpen.has(key)) this._rrOpen.delete(key); else this._rrOpen.add(key);
                this.renderRiskReport();
            }
            riskToggleEl(el) { if (el && el.dataset.rr) this.riskToggle(el.dataset.rr); }
            riskTrendDays(n) {
                this._rrTrendDays = n;
                document.querySelectorAll('.risk-trend-btn').forEach(b => {
                    const on = String(b.textContent.trim()) === (n === 365 ? '12 mo' : n + ' d');
                    b.className = 'risk-trend-btn px-2 py-1 rounded border ' + (on ? 'border-slate-800 bg-slate-800 text-white' : 'border-gray-300 bg-white text-gray-700');
                });
                const hist = (StorageService.load(StorageService.KEYS.RISK_HISTORY) || []).filter(h => h.team === App.team());
                this.riskTrend(hist);
            }
            riskSnapshot(rows, team, agg) {
                const hist = StorageService.load(StorageService.KEYS.RISK_HISTORY) || [];
                const now = Demo.now(), today = new Date(now).toISOString().slice(0, 10);
                if (hist.some(h => h.team === team && h.date === today)) return hist;      // one point per team per day
                if (StorageService.me && StorageService.me.role === 'viewer') return hist;   // read-only: the next editor records it
                hist.push({ date: today, team, open: agg.open, total: Math.round(agg.total), mean: agg.open ? Math.round(agg.total / Math.max(1, new Set(rows.map(r => r.d.asset)).size) * 10) / 10 : 0,
                    p1: agg.p1, p1p2: rows.filter(r => r.priority <= 2).length, kev: agg.kev, kevOverdue: agg.kevOverdue, t0: agg.t0 });
                StorageService.save(StorageService.KEYS.RISK_HISTORY, hist.filter(h => now - Date.parse(h.date) <= 400 * 864e5));   // about 13 months for every team
                return hist;
            }
            riskTrend(hist) {
                const c = document.getElementById('risk-trend'); if (!c) return;
                const n = this._rrTrendDays || 30, ctx = c.getContext('2d'), W = c.width = c.offsetWidth || 900, H = c.height = 220;
                ctx.clearRect(0, 0, W, H);
                const pts = hist.filter(h => Demo.now() - Date.parse(h.date) <= n * 864e5).sort((a, b) => a.date < b.date ? -1 : 1);
                if (pts.length < 2) { ctx.fillStyle = '#64748b'; ctx.font = '12px sans-serif'; ctx.fillText('Collecting history: the report records one point a day; revisit over the coming days.', 16, H / 2); return; }
                const xs = (i) => 8 + i * (W - 16) / (pts.length - 1), max = Math.max(1, ...pts.map(p => p.total)), min = Math.min(0, ...pts.map(p => p.total));
                const y = (v) => H - 24 - (v - min) / (max - min || 1) * (H - 40);
                ctx.strokeStyle = '#6366f1'; ctx.lineWidth = 2; ctx.beginPath();
                pts.forEach((p, i) => i ? ctx.lineTo(xs(i), y(p.total)) : ctx.moveTo(xs(i), y(p.total)));
                ctx.stroke();
                ctx.lineTo(xs(pts.length - 1), H - 24); ctx.lineTo(xs(0), H - 24); ctx.closePath();
                ctx.fillStyle = 'rgba(99,102,241,0.08)'; ctx.fill();
                ctx.fillStyle = '#475569'; ctx.font = '11px sans-serif';
                [0, pts.length - 1].forEach(i => { ctx.fillText(pts[i].date.slice(5), xs(i), H - 8); });
                ctx.fillText('Aggregate risk', 8, 14);
                pts.forEach((p, i) => { if (i % Math.ceil(pts.length / 10) === 0) { ctx.fillStyle = '#94a3b8'; ctx.beginPath(); ctx.arc(xs(i), y(p.total), 2, 0, 2 * Math.PI); ctx.fill(); } });
            }

            // ---------- Qualys API sync (server mode, server/qualys.py). The login never reaches the page.
            async qxStatus() {
                if (!Demo.api()) return (this.qx = null);
                try { const r = await fetch('api/qualys/status', { cache: 'no-store' }); this.qx = r.ok ? await r.json() : null; }
                catch (e) { this.qx = null; }
                this.qxBadge();
                return this.qx;
            }
            async qxHistory() {
                try { const r = await fetch('api/qualys/history', { cache: 'no-store' }); this.qxHist = r.ok ? await r.json() : []; }
                catch (e) { this.qxHist = []; }
                return this.qxHist;
            }
            qxWhen(s) { const t = AutomoxService.time(s); return t ? new Date(t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : '?'; }
            qxDur(s) { s = Math.round(+s || 0); return s >= 60 ? `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s` : `${s} s`; }
            // What the sidebar badge says (words + symbols, never colour alone).
            qxState(st = this.qx) {
                if (!st || !st.configured) return null;
                const L = st.last, E = st.error, j = st.job || {};
                if (st.blocked) return { sym: '⛔', word: 'login', long: 'Qualys login refused', title: 'Qualys refused the login: syncs are stopped' };
                if (j.running) return { sym: '⟳', word: 'sync', long: 'syncing from Qualys', title: `Qualys sync running: ${j.phase || ''}` };
                if (this._qxApplying) return { sym: '⟳', word: 'apply', long: 'applying sync', title: 'Applying the Qualys sync in this page' };
                if (E && (!L || AutomoxService.time(E.at) > AutomoxService.time(L.at))) return { sym: '⚠', word: 'failed', long: 'last sync failed', title: E.message || '' };
                if (L && !(st.applied && st.applied.syncId === L.syncId)) return { sym: '●', word: 'new', long: 'new data to apply', title: 'A Qualys sync is waiting to be applied (an editor opening the portal applies it)' };
                return null;
            }
            qxBadge() {
                const b = document.getElementById('nav-vuln-badge'); if (!b) return;
                const s = this.qxState();
                b.classList.toggle('hidden', !s);
                b.style.display = s ? 'block' : '';
                if (s) { b.textContent = `${s.sym} ${s.long || s.word}`; b.title = s.title; }
            }
            // Background check every minute (all pages): keeps the badge current and notices a scheduled sync starting.
            qxWatch() {
                if (StorageService.mode !== 'server' || this._qxWatch) return;
                this._qxWatch = setInterval(async () => {
                    if (this._qxTimer) return;
                    const st = await this.qxStatus();
                    if (st?.job?.running) this.qxPoll();
                    else if (this.currentView === 'vuln') this.qxPaint();
                }, 60000);
            }
            qxStepsHTML(steps, extra = []) {
                const sym = { done: '✓', running: '⟳', waiting: '·', failed: '✗' };
                const word = { done: 'done', running: 'running', waiting: 'waiting', failed: 'failed' };
                return `<div class="divide-y border rounded">${[...(steps || []), ...extra].map(x => {
                    const pct = x.state === 'running' && x.total ? Math.min(100, Math.round(100 * (x.count || 0) / x.total)) : null;
                    const n = x.count ? fmtNum(x.count) + (x.total ? ' of ' + fmtNum(x.total) : '') : (x.total ? '0 of ' + fmtNum(x.total) : '');
                    return `<div class="flex items-center gap-3 px-3 py-1.5 ${x.state === 'running' ? 'bg-blue-50' : ''}">
                        <span class="w-5 text-center font-bold ${x.state === 'failed' ? 'text-red-700' : ''}" aria-hidden="true">${sym[x.state] || '·'}</span>
                        <span class="w-40 ${x.state === 'running' ? 'font-semibold' : ''}">${esc(x.label)}</span>
                        <span class="w-28 text-xs text-gray-500">${word[x.state] || ''}</span>
                        <span class="flex-1 font-mono text-xs">${n}${pct !== null ? ` <span class="inline-block align-middle w-40 h-2 bg-gray-200 rounded ml-2"><span class="block h-2 bg-blue-600 rounded" style="width:${pct}%"></span></span> ${pct}%` : ''}${x.note ? ` <span class="font-sans text-gray-500">${esc(x.note)}</span>` : ''}</span>
                        <span class="w-24 text-right text-xs text-gray-600">${x.seconds != null && x.state !== 'running' ? esc(this.qxDur(x.seconds)) : ''}</span></div>`;
                }).join('')}</div>`;
            }
            qxApplySteps() {
                const A = this._qxA; if (!A) return [];
                const order = [['download', 'Download to this page'], ['match', 'Match to the register'], ['save', 'Save findings'], ['check', 'Summaries + remediation check']];
                const at = order.findIndex(o => o[0] === A.phase);
                return order.map(([k, label], i) => ({
                    label, state: A.failed && i === at ? 'failed' : (A.done || i < at ? 'done' : (i === at ? 'running' : 'waiting')),
                    count: i === at ? A.count : (A.counts?.[k] || 0), total: i === at ? A.total : null, seconds: A.secs?.[k], note: i === at ? A.note : (A.notes?.[k] || '')
                }));
            }
            qxChangesText(c) {
                if (!c) return '';
                const parts = [`${fmtNum(c.newOpen)} new open finding${c.newOpen === 1 ? '' : 's'}`, `${fmtNum(c.closed)} no longer open`];
                if (c.hostsAdded) parts.push(`${fmtNum(c.hostsAdded)} host${c.hostsAdded === 1 ? '' : 's'} added`);
                if (c.hostsGone) parts.push(`${fmtNum(c.hostsGone)} host${c.hostsGone === 1 ? '' : 's'} gone`);
                return parts.join(', ') + (c.sameScope === false ? ' (the scope changed since then)' : '');
            }
            qxPanelHTML(st) {
                if (!st || !st.configured) return '';
                const j = st.job || {}, L = st.last, E = st.error, A = st.applied, out = [];
                const sched = st.scheduleHour === null || st.scheduleHour === undefined ? 'sync on demand only' : `daily sync at ${String(st.scheduleHour).padStart(2, '0')}:00 UTC`;
                const canWrite = !this.me || this.me.role !== 'viewer';
                const s0 = this.qxState(st);
                const s = s0 && { ...s0, word: s0.long || s0.word };
                out.push(`<div class="flex flex-wrap items-baseline gap-x-3"><strong>Qualys API sync</strong><span class="text-gray-600">${esc(st.scope || 'every host')} · ${esc(sched)}</span>${s ? `<span class="ml-auto font-semibold">${s.sym} ${esc(s.word)}</span>` : (L ? '<span class="ml-auto font-semibold">✓ up to date</span>' : '')}</div>`);
                if (st.blocked) out.push(`<p class="text-red-800">⛔ <strong>Qualys refused the login, so syncs are stopped</strong> (this protects the account from being locked). An administrator runs <code>./deploy.sh qualys pass</code> on the server.</p>`);
                if (j.running) {
                    const el = (Date.now() - AutomoxService.time(j.started)) / 1000;
                    const left = j.etaSeconds ? Math.max(0, j.etaSeconds - el) : null;
                    const r = j.rate || {};
                    out.push(this.qxStepsHTML((j.steps || []).map(x => ({ ...x, seconds: x.seconds })), [{ label: 'Apply in a browser', state: 'waiting', count: 0 }]));
                    out.push(`<p class="text-xs text-gray-700">Started by ${esc(j.by || '?')} ${esc(this.qxWhen(j.started))} · running ${esc(this.qxDur(el))}${left !== null ? ` · ${left > 30 ? 'about ' + esc(this.qxDur(left)) + ' left' : 'nearly done'} (the last sync took ${esc(this.qxDur(j.etaSeconds))})` : ''} · ${fmtNum(j.calls || 0)} API calls${r.remaining != null ? ` · Qualys allows ${fmtNum(r.remaining)} more this hour` : ''}</p>`);
                } else if (this._qxA) {
                    out.push(`<p class="text-xs text-gray-700">Applying the sync of ${esc(this.qxWhen(L?.at))} in this page (${esc(this.qxDur((Date.now() - this._qxA.t0) / 1000))}):</p>` + this.qxStepsHTML(this.qxApplySteps()));
                } else if (L) {
                    const done = A && A.syncId === L.syncId;
                    out.push(`<p>✓ <strong>Last sync</strong> ${esc(this.qxWhen(L.at))} (${L.by === 'schedule' ? 'scheduled' : 'started by ' + esc(L.by || '?')}${L.seconds ? ', ' + esc(this.qxDur(L.seconds)) : ''}): ${fmtNum(L.hosts)} hosts, ${fmtNum(L.detections)} findings incl. fixed, ${fmtNum(L.qids)} QIDs, ${fmtNum(L.calls || 0)} API calls</p>`);
                    if (L.steps?.length) out.push(`<p class="text-xs text-gray-600">${L.steps.map(x => `${esc(x.label)} ${esc(this.qxDur(x.seconds))}`).join(' · ')}</p>`);
                    if (L.changes) out.push(`<p>Since the previous sync: ${esc(this.qxChangesText(L.changes))}</p>`);
                    out.push(done ? `<p>✓ Applied by ${esc(A.by)} at ${esc(this.qxWhen(A.at))}${A.summary?.seconds ? ' in ' + esc(this.qxDur(A.summary.seconds)) : ''}${A.summary?.unrecognised ? ` · ${fmtNum(A.summary.unrecognised)} new Unrecognised assets went to the Review Queue` : ''}</p>`
                        : `<p>● <strong>Not applied yet.</strong> ${canWrite ? `<button class="underline text-blue-800" onclick="app.qxApply(false)">Apply it now</button>` : 'An editor opening the portal applies it.'}</p>`);
                    (L.warnings || []).forEach(w => out.push(`<p class="text-xs text-amber-900">⚠ ${esc(w)}</p>`));
                } else out.push('<p>No sync yet.</p>');
                if (!j.running && E && (!L || AutomoxService.time(E.at) > AutomoxService.time(L.at))) out.push(`<p class="text-amber-900">⚠ <strong>The last sync failed</strong> (${esc(this.qxWhen(E.at))}, during ${esc(E.phase || '?')}): ${esc(E.message || '')}</p>`);
                const log = (j.log || []).filter(e => e.level !== 'info' || !/…$/.test(e.msg)).slice(-8);
                if (j.running && log.length) out.push(`<div class="bg-slate-900 text-slate-100 rounded p-2 font-mono text-[11px] leading-5 max-h-40 overflow-auto">${log.map(e => `<div>${esc(e.at.slice(11, 19))} ${e.level === 'info' ? '' : `<strong>${esc(e.level.toUpperCase())}</strong> `}${esc(e.msg)}</div>`).join('')}</div>`);
                out.push(this.qxHistoryHTML());
                return `<div class="bg-white border border-slate-300 rounded p-3 text-sm space-y-2">${out.join('')}</div>`;
            }
            qxHistoryHTML() {
                const H = this.qxHist || [];
                if (!H.length) return '';
                return `<details class="text-xs" ${this._qxHistOpen ? 'open' : ''} ontoggle="app._qxHistOpen = this.open"><summary class="cursor-pointer font-semibold text-sm">Sync history (${H.length})</summary>
                    <div class="overflow-x-auto mt-1"><table class="min-w-full text-left"><thead class="text-gray-500 border-b"><tr><th class="py-1 pr-3">Started</th><th class="pr-3">Started by</th><th class="pr-3">Result</th><th class="pr-3">Took</th><th class="pr-3 text-right">Hosts</th><th class="pr-3 text-right">Findings</th><th class="pr-3">Changes since the one before</th><th class="pr-3 text-right">Calls</th><th>Applied</th></tr></thead>
                    <tbody class="divide-y">${H.map(h => `<tr class="align-top"><td class="py-1 pr-3 whitespace-nowrap">${esc(this.qxWhen(h.started))}</td><td class="pr-3">${esc(h.by === 'schedule' ? 'schedule' : (h.by || '?'))}</td>
                        <td class="pr-3">${h.ok ? '✓ ok' + (h.warnings?.length ? ` <span title="${esc(h.warnings.join('\n'))}">⚠ ${h.warnings.length}</span>` : '') : `<span title="${esc(h.error || '')}">✗ failed: ${esc((h.error || '').slice(0, 80))}</span>`}</td>
                        <td class="pr-3 whitespace-nowrap">${h.seconds ? esc(this.qxDur(h.seconds)) : (h.steps || []).some(x => x.state === 'failed') ? 'stopped at ' + esc((h.steps.find(x => x.state === 'failed') || {}).label || '') : '-'}</td>
                        <td class="pr-3 text-right font-mono">${h.hosts != null ? fmtNum(h.hosts) : '-'}</td><td class="pr-3 text-right font-mono">${h.detections != null ? fmtNum(h.detections) : '-'}</td>
                        <td class="pr-3">${h.changes ? esc(this.qxChangesText(h.changes)) : (h.ok ? 'first sync' : '-')}</td><td class="pr-3 text-right font-mono">${fmtNum(h.calls || 0)}</td>
                        <td class="whitespace-nowrap">${h.applied ? `✓ ${esc(h.applied.by)} ${esc(this.qxWhen(h.applied.at))}` : (h.ok ? '● not yet' : '-')}</td></tr>`).join('')}</tbody></table></div></details>`;
            }
            // Repaint the panel from what we have (no fetch): used while applying and by the timers.
            qxPaint() {
                this.qxBadge();
                const box = document.getElementById('qx-status'), btn = document.getElementById('qx-sync-btn');
                if (!box || !btn || this.currentView !== 'vuln') return;
                const st = this.qx;
                box.innerHTML = this.qxPanelHTML(st);
                box.classList.toggle('hidden', !st?.configured);
                btn.classList.toggle('hidden', !st?.configured);
                btn.disabled = !!(st?.job?.running || st?.blocked || this._qxApplying);
                if (Demo.ON) { btn.textContent = "⟳ Simulate next day's sync"; btn.onclick = () => Demo.nextDay(); }
            }
            async qxRender() {
                const st = await this.qxStatus();
                if (st?.configured && !st.job?.running) await this.qxHistory();
                this.qxPaint();
                if (st?.job?.running) this.qxPoll();
                return st;
            }
            async qxSync() {
                const r = await fetch('api/qualys/sync', { method: 'POST' });
                const j = await r.json().catch(() => ({}));
                if (r.status === 202) this._qxMine = true;
                else StorageService.toast(j.error || ('Sync not started (' + r.status + ')'));
                await this.qxStatus();
                this.qxPaint();
                this.qxPoll();
            }
            qxPoll() {
                if (this._qxTimer) return;
                this._qxTimer = setInterval(async () => {
                    const st = await this.qxStatus();
                    this.qxPaint();
                    if (st?.job?.running) return;
                    clearInterval(this._qxTimer); this._qxTimer = null;
                    const mine = this._qxMine; this._qxMine = false;
                    await this.qxHistory(); this.qxPaint();
                    if (st?.job?.error) { if (mine) StorageService.toast('Qualys sync failed: ' + st.job.error); return; }
                    await this.qxApply(!mine);
                }, 3000);
            }
            // Apply the latest sync if nobody has: one editor's page claims it, so it is applied once.
            async qxApply(auto = true) {
                if (this._qxApplying || (this.me && this.me.role === 'viewer')) return;
                if (OrgSettings.needsSetup()) { if (!auto) OrgSettings.blocked('applying the Qualys sync'); return; }
                const st = await this.qxStatus();
                const L = st?.last;
                if (!L || (st.applied && st.applied.syncId === L.syncId)) return;
                if (st.job?.running) { this.qxPoll(); return; }
                this._qxApplying = true;
                const $ = (id) => document.getElementById(id);
                const A = this._qxA = { t0: Date.now(), phase: 'download', count: 0, total: null, counts: {}, secs: {}, notes: {}, ts: Date.now() };
                const step = (phase, count = 0, total = null, note = '') => {
                    if (phase !== A.phase) { A.secs[A.phase] = (Date.now() - A.ts) / 1000; A.counts[A.phase] = A.count; A.notes[A.phase] = A.note; A.ts = Date.now(); }
                    Object.assign(A, { phase, count, total, note });
                    const now = Date.now(); if (now - (A.painted || 0) > 250) { A.painted = now; this.qxPaint(); }
                };
                try {
                    this._qxPage = this._qxPage || (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2));
                    const c = await fetch('api/qualys/claim', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ syncId: L.syncId, page: this._qxPage }) });
                    if (!c.ok) { if (!auto) StorageService.toast((await c.json().catch(() => ({}))).error || 'Could not apply the sync'); return; }
                    StorageService.toast(`Applying the Qualys sync of ${this.qxWhen(L.at)}…`);
                    this.qxPaint();
                    const r = await fetch('api/qualys/data', { cache: 'no-store' });
                    if (!r.ok) throw new Error('Could not load the sync (' + r.status + ')');
                    // Read it in pieces to show how much has arrived (the server streams it, so there is no total).
                    const reader = r.body.getReader(), parts = []; let got = 0;
                    for (;;) { const { done, value } = await reader.read(); if (done) break; parts.push(value); got += value.length; step('download', 0, null, `${(got / 1048576).toFixed(1)} MB`); }
                    const buf = new Uint8Array(got); let o = 0; parts.forEach(p => { buf.set(p, o); o += p.length; });
                    const pkg = JSON.parse(new TextDecoder().decode(buf));
                    if (pkg.meta?.syncId !== L.syncId) throw new Error('A newer sync arrived while loading; try again');
                    const res = await this.applyQualysPackage(pkg, step);
                    step('check', 0, null, 'waiting for every save to reach the server');
                    // Only a fully saved apply counts: otherwise the sync stays unapplied and is applied again later.
                    if (!(await StorageService.saved())) throw new Error('some changes could not be saved to the server, so the sync is not marked applied (it will be applied again)');
                    res.seconds = Math.round((Date.now() - A.t0) / 1000);
                    A.secs.check = (Date.now() - A.ts) / 1000; A.done = true;
                    await fetch('api/qualys/applied', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ syncId: L.syncId, summary: res }) });
                    try { await this.saveStatusSnapshot('sync', L.syncId); } catch (e) { console.error('[Status] snapshot', e); }
                    try { await PlanForecast.update(this); } catch (e) { console.error('[Patch Plan] forecast check', e); }
                    try { await CveWatch.snapshot(this, 'sync'); } catch (e) { console.error('[Watched CVEs]', e); }
                    StorageService.toast(`Qualys sync applied: ${fmtNum(res.detections)} findings on ${fmtNum(res.assets)} assets${res.unrecognised ? `, ${fmtNum(res.unrecognised)} new Unrecognised assets in the Review Queue` : ''}`);
                    this.updateGlobalBadges();
                } catch (e) {
                    console.error('[Qualys] apply failed', e);
                    A.failed = true;
                    StorageService.toast('Applying the Qualys sync failed: ' + e.message);
                } finally {
                    this._qxApplying = false;
                    setTimeout(() => { if (this._qxA === A) { this._qxA = null; this.qxPaint(); } }, A.failed ? 60000 : 4000);
                    await this.qxStatus(); await this.qxHistory(); this.qxPaint();
                }
            }
            // A sync package -> the same detections / QID catalogue / asset info a CSV import builds, then the shared finish.
            async applyQualysPackage(pkg, step = () => {}) {
                const ctx = this.newVulnCtx();
                const kb = new Map((pkg.qids || []).map(q => [String(q.qid), q]));
                // If Qualys gave no scores this time (the asset search failed), keep the ones we had rather than zeroing them.
                const prevSum = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(x => [x.name, x]));
                const now = Date.now(), day = 864e5;
                let hosts = 0, hi = 0;
                const scans = new Map();                                // asset -> last Qualys VM scan (for the scan coverage check)
                const all = pkg.hosts || [];
                for (const h of all) {
                    if (++hi % 50 === 0) { step('match', hi, all.length); await new Promise(r => setTimeout(r, 0)); }
                    const rows = h.d || [];
                    if (!h.scan && !rows.length) continue;              // never scanned: unknown, not clean
                    const a = this.resolveVulnAsset(ctx, { assetId: h.a, rawName: h.n, os: h.os, tags: h.tags || '', ipv4: h.ip, tru: h.tr || 0, create: rows.length > 0 });
                    if (!a) continue;
                    hosts++;
                    ctx.matched.add(a.normalizedName);                  // in scope and scanned: its findings are replaced
                    if (h.scan && h.scan > (scans.get(a.normalizedName) || '')) scans.set(a.normalizedName, h.scan);
                    // Qualys often has two records for one machine (IP scan + Cloud Agent) that map to the same register asset:
                    // keep the higher scores, and for the same finding an open status beats Fixed.
                    const inf = ctx.assetInfo.get(a.normalizedName), old = prevSum.get(a.normalizedName) || {};
                    const tr = h.tr ?? old.truRisk ?? 0, cr = h.cr ?? old.criticality ?? 0;
                    if (!inf) ctx.assetInfo.set(a.normalizedName, { assetId: h.a || a.assetId, truRisk: tr, criticality: cr });
                    else { inf.truRisk = Math.max(inf.truRisk || 0, tr || 0); inf.criticality = Math.max(inf.criticality || 0, cr || 0); }
                    for (const [qid, type, sev, status, proto, port, qds, first, last, times, lastFixed] of rows) {
                        const q = kb.get(String(qid)) || {};
                        const k = `${a.normalizedName}|${qid}|${proto}|${port}`;
                        const prev = ctx.dets.get(k);
                        if (prev && RemediationVerifier.ACTIVE(prev.status) && !RemediationVerifier.ACTIVE(status)) continue;
                        const t0 = AutomoxService.time(first), t1 = status === 'FIXED' ? (AutomoxService.time(lastFixed) || now) : now;
                        ctx.dets.set(k, {
                            k, asset: a.normalizedName, qid: String(qid), proto, port, sev, qvs: qds || 0, cvss: +q.cvss || 0, status, type, first, last,
                            age: t0 ? Math.max(0, Math.floor((t1 - t0) / day)) : 0, times, patchable: !!q.patchable, cves: (q.cves || []).slice(0, 40)
                        });
                        if (!ctx.qids.has(String(qid))) ctx.qids.set(String(qid), {
                            qid: String(qid), title: q.title || '', sev: q.sev || sev, solution: q.solution || '', threat: q.threat || '', category: q.category || '',
                            rti: q.rti || [], patchable: !!q.patchable, published: q.published || '', patchReleased: '', cvss: +q.cvss || 0,
                            cveCount: q.cveCount || 0, cves: (q.cves || []).map(id => ({ id, cvss: 0 }))      // all of them (v4.14: CVE Lookup); the server keeps up to 1000
                        });
                    }
                }
                const m = pkg.meta || {};
                const rec = {
                    file: 'Qualys API sync', source: 'api', syncId: m.syncId, scope: m.scope || '', at: m.at || new Date().toISOString(), hosts,
                    rows: ctx.dets.size, correlated: ctx.dets.size, assets: ctx.matched.size, detections: ctx.dets.size, notes: [],
                    skippedCount: ctx.skipped.size, skippedSample: [...ctx.skipped].slice(0, 30), unrecognised: ctx.unrec.size, rejectedRows: ctx.rejectedRows,
                    replaced: false, truncated: false
                };
                step('match', all.length, all.length);
                const res = await this.finishVulnImport(ctx, { label: 'Qualys API sync ' + this.qxWhen(rec.at), rec, complete: true, onProgress: step });
                // Scan dates live in their own record, so the daily apply does not rewrite the register under other people's edits.
                const old = StorageService.load(StorageService.KEYS.SCAN_DATES), sd = (old && !Array.isArray(old)) ? { ...old } : {};
                let changed = 0;
                scans.forEach((t, n) => { if (t !== sd[n]) { sd[n] = t; changed++; } });
                if (changed) StorageService.save(StorageService.KEYS.SCAN_DATES, sd);
                return res;
            }

            // ---------- Patch Coverage (Automox)
            axCats(name, m) {
                const x = m.byAsset.get(name) || { dev: null, how: 'none' }, d = x.dev, c = new Set();
                if (x.how === 'ambiguous' || x.how === 'duplicate') c.add('ambiguous');
                else if (!d) c.add('none');
                else {
                    c.add('managed');
                    if (AutomoxService.stale(d)) c.add('stale');
                    if (d.compliant === false) c.add('noncompliant');
                    if (d.needsReboot) c.add('reboot');
                    if (d.pending > 0) c.add('waiting');
                    const pp = AutomoxService.patchPolicy(d); if (pp === 'none' || pp === 'off') c.add('nopolicy');
                }
                return c;
            }
            axStatusHTML(st) {
                if (!st) return '<p class="text-red-700">Could not ask the server about Automox.</p>';
                if (!st.configured) return `<div class="bg-gray-50 border rounded p-4 text-gray-700"><p class="font-semibold">Automox is not set up on this server.</p><p class="text-xs mt-1">An administrator runs <code class="bg-white border px-1 rounded">./deploy.sh automox key</code> on the server (the key is kept there, never in this page), then <code class="bg-white border px-1 rounded">./deploy.sh automox test</code>.</p></div>`;
                const j = st.job || {}, L = st.last, E = st.error, out = [];
                if (j.running) {
                    const prog = j.total ? `${fmtNum(j.count)} of ${fmtNum(j.total)}` : (j.count ? fmtNum(j.count) : '');
                    out.push(`<div class="bg-blue-50 border border-blue-200 text-blue-900 rounded p-3">⟳ <strong>Syncing</strong> (started by ${esc(j.by || '?')} ${esc(AutomoxService.ago(j.started))}): ${esc(j.phase || '')} ${prog}. Automox allows under 30 requests a minute, so this takes a while; you can leave this page.</div>`);
                }
                if (L) {
                    out.push(`<p class="text-gray-600">Last sync <strong>${esc(App.whenText(AutomoxService.time(L.at)))}</strong> by ${esc(L.by)} · organisation ${esc(L.orgName || L.org)} · ${fmtNum(L.devices)} devices · ${fmtNum(L.pending)} waiting patches · ${fmtNum(L.installedDevices || 0)} device${L.installedDevices === 1 ? '' : 's'} checked for installed fixes${L.newlyInstalled ? ` · ${fmtNum(L.newlyInstalled)} fixes seen installed since the sync before` : ''} · ${fmtNum(L.seconds || 0)} s${st.scheduleHours ? ` · syncs every ${esc(st.scheduleHours)} h` : ''}</p>`);
                    (L.warnings || []).forEach(w => out.push(`<p class="text-xs text-amber-800">⚠ ${esc(w)}</p>`));
                } else if (!j.running) out.push('<p class="text-gray-600">Not synced yet. Press <strong>Sync from Automox</strong>.</p>');
                if (E && (!L || AutomoxService.time(E.at) > AutomoxService.time(L.at))) out.push(`<div class="mt-2 bg-red-50 border border-red-300 text-red-900 rounded p-3">✗ <strong>The last sync failed</strong> (${esc(new Date(AutomoxService.time(E.at)).toLocaleString('en-GB'))}, ${esc(E.kind)}): ${esc(E.message)}</div>`);
                if (this._axNote) out.push(`<p class="mt-2 text-xs bg-teal-50 border border-teal-200 text-teal-900 rounded p-2">${esc(this._axNote)}</p>`);
                return out.join('');
            }

            async renderAutomox(force = false) {
                if (!this.axState) this.axState = { filter: 'ALL', q: '', tier: Prefs.get('axTier', '2'), shown: 25 };     // v4.16: 25 rows first
                const S = this.axState, statusEl = document.getElementById('ax-status'), body = document.getElementById('ax-body');
                if (!AutomoxService.on()) { body.innerHTML = '<p class="text-gray-600">Automox data needs the portal server; it is not available in the browser-only version.</p>'; return; }
                if (!AutomoxService.data && !force) body.innerHTML = '<p class="text-gray-500 italic">Loading…</p>';
                let D = null, loadErr = '';
                try { D = await AutomoxService.ensure(force); } catch (e) { loadErr = e.message; }
                const st = AutomoxService.status;
                statusEl.innerHTML = this.axStatusHTML(st);
                document.getElementById('ax-sync-btn').disabled = !!st?.job?.running || !st?.configured;
                if (st?.job?.running) this.axPoll();
                if (loadErr) { body.innerHTML = `<p class="text-red-700">✗ ${esc(loadErr)}</p>`; return; }
                if (!D) { body.innerHTML = ''; return; }                       // not set up: the status box says what to do
                if (!D.devices.length) { body.innerHTML = '<p class="text-gray-600">No Automox devices yet. Press <strong>Sync from Automox</strong>.</p>'; return; }

                const qEl = document.getElementById('ax-q'), hadFocus = !!qEl && document.activeElement === qEl, caret = qEl ? qEl.selectionStart : 0;
                const m = AutomoxService.match(), scope = document.getElementById('ax-scope').value;
                let reg = StorageService.live().filter(r => scope === 'ALL' || (r.owner || 'Unknown') === scope);
                { const exA = StatusEngine.exIndex(); this.accNote(RiskView.machineHidden(reg.map(r => r.normalizedName), exA));      // v4.13 Risk-accepted switch
                  if (!RiskView.on()) { const acc = RiskView.machineSet(exA); reg = reg.filter(r => !acc.has(r.normalizedName)); } }
                S.scope = scope;   // a fix opened from here shows this team's assets (v3.18.3)
                const RIX = RemediationVerifier.index();
                const cats = new Map(reg.map(r => [r.normalizedName, this.axCats(r.normalizedName, m)]));
                const count = (k) => reg.filter(r => k === 'ALL' || cats.get(r.normalizedName).has(k)).length;
                const tiles = [
                    ['ALL', 'Assets', count('ALL'), 'border-slate-400', 'in the register' + (scope === 'ALL' ? '' : ' for ' + scope)],
                    ['managed', '✓ Managed', count('managed'), 'border-teal-500', 'Automox agent found'],
                    ['none', '✗ No agent', count('none'), 'border-red-500', 'no Automox device found'],
                    ['nopolicy', '⊘ No patch policy', count('nopolicy'), 'border-rose-500', AutomoxService.data?.polById?.size ? 'agent, but nothing patches it automatically' : 'policies not read yet: sync Automox'],
                    ['stale', '⏸ Stale agent', count('stale'), 'border-orange-500', `no check-in for ${AutomoxService.STALE_DAYS}+ days`],
                    ['noncompliant', '⚠ Not compliant', count('noncompliant'), 'border-amber-500', 'a policy is failing'],
                    ['reboot', '↻ Reboot needed', count('reboot'), 'border-purple-500', 'patches wait for a restart'],
                    ['waiting', '⧗ Patches waiting', count('waiting'), 'border-blue-500', 'Automox has updates to install'],
                    ['ambiguous', '? To check', count('ambiguous'), 'border-gray-500', 'ambiguous or duplicate']
                ];
                const tile = ([k, label, n, border, sub]) => `<button onclick="app.axFilter('${k}')" class="text-left bg-white border-2 ${S.filter === k ? 'ring-2 ring-blue-500 ' : ''}${border} rounded-lg p-3 hover:shadow" title="Show these in the list"><p class="text-[11px] uppercase font-semibold text-gray-600">${label}${S.filter === k ? ' · shown' : ''}</p><p class="text-2xl font-bold">${fmtNum(n)}</p><p class="text-[10px] text-gray-500">${sub}</p></button>`;

                // Qualys detections on these assets, checked against Automox's waiting patches by CVE.
                const vd = await this.getVulnData();
                const maxTier = +S.tier;
                const byQid = new Map();
                const assetFix = new Map();               // asset -> detections with a waiting Automox patch
                reg.forEach(r => {
                    const n = r.normalizedName, mx = m.byAsset.get(n), dev = mx?.dev || null, unsure = mx?.how === 'ambiguous' || mx?.how === 'duplicate';
                    (vd.byAsset.get(n) || []).forEach(d => {
                        if ((d.p || 4) > maxTier) return;      // v4.15: P1-P4 (priority incl. the machine's tier), like every other page
                        const w = dev ? AutomoxService.waitingFor(dev, d, vd.qmap.get(d.qid)?.title) : { pkgs: [], by: '' }, pend = w.pkgs;
                        let g = byQid.get(d.qid);
                        if (!g) byQid.set(d.qid, g = { qid: d.qid, tier: d.p || 4, assets: new Set(), waiting: new Set(), agentNoPatch: new Set(), noAgent: new Set(), unsure: new Set(), pkgs: new Map(), kev: false, cves: d.cves.length, byName: false });
                        if (w.by === 'name') g.byName = true;
                        g.tier = Math.min(g.tier, d.p || 4);
                        g.assets.add(n);
                        if (pend.length) { g.waiting.add(n); pend.forEach(p => { g.pkgs.set(p.n, (g.pkgs.get(p.n) || 0) + 1); if (p.kev?.length) g.kev = true; }); assetFix.set(n, (assetFix.get(n) || 0) + 1); }
                        else if (dev) g.agentNoPatch.add(n);
                        else if (unsure) g.unsure.add(n);
                        else g.noAgent.add(n);
                    });
                });
                const groups = [...byQid.values()].sort((a, b) => a.tier - b.tier || b.assets.size - a.assets.size);
                const tot = groups.reduce((s, g) => (s.a += g.assets.size, s.w += g.waiting.size, s.p += g.agentNoPatch.size, s.n += g.noAgent.size, s.u += g.unsure.size, s), { a: 0, w: 0, p: 0, n: 0, u: 0 });

                // asset list
                const q = S.q.trim().toLowerCase();
                const list = reg.filter(r => (S.filter === 'ALL' || cats.get(r.normalizedName).has(S.filter)) && (!q || `${r.normalizedName} ${m.byAsset.get(r.normalizedName)?.dev?.name || ''} ${r.owner} ${r.os}`.toLowerCase().includes(q)))
                    .sort((a, b) => (assetFix.get(b.normalizedName) || 0) - (assetFix.get(a.normalizedName) || 0) || (m.byAsset.get(b.normalizedName)?.dev?.pending || 0) - (m.byAsset.get(a.normalizedName)?.dev?.pending || 0) || a.normalizedName.localeCompare(b.normalizedName));
                this._axList = list;
                this._axCatList = (k) => reg.filter(r => k === 'ALL' || cats.get(r.normalizedName).has(k));     // v4.22.2: a list per box, for its machine list
                this._axTiles = tiles;
                const shown = list.slice(0, S.shown);
                const row = (r) => {
                    const n = r.normalizedName, x = m.byAsset.get(n) || {}, d = x.dev;
                    const fails = d ? d.policies.filter(p => p.compliant === false) : [];
                    const sevTxt = d ? [['critical', 'crit'], ['high', 'high']].filter(([k]) => d.sev[k]).map(([k, l]) => `${d.sev[k]} ${l}`).join(' · ') : '';
                    return `<tr class="cursor-pointer hover:bg-blue-50 align-top" data-n="${esc(n)}" onclick="app.openAssetDetail(this.dataset.n)">
                        <td class="px-2 py-2 font-medium text-gray-800 max-w-[220px]"><div class="truncate" title="${esc(n)}">${esc(n)}</div>${(() => { const a = RiskView.machine(r, StatusEngine.exIndex()); return a ? RiskView.flag(a, true) : ''; })()}</td>
                        <td class="px-2 py-2 text-xs">${esc(r.owner || 'Unknown')}</td>${Lifecycle.osCell(r, 'px-2 py-2')}<td class="px-2 py-2 text-xs text-center">${StatusEngine.tierCell(r)}</td>
                        <td class="px-2 py-2">${AutomoxService.badge(d, x.how)}${(() => { const pp = AutomoxService.patchPolicy(d); return pp === 'none' || pp === 'off' ? `<div class="text-[10px] font-semibold text-rose-800 mt-0.5" title="Automox will not patch this machine by itself">⊘ ${esc(AutomoxService.POLICY_WHY[pp])}</div>` : ''; })()}${d ? `<div class="text-[10px] text-gray-500 mt-0.5" title="${esc(d.name)}">${esc(d.name)}${x.how && x.how !== 'name' ? ` · <span class="${x.how === 'IP only' ? 'text-amber-700 font-semibold' : ''}">by ${esc(x.how)}</span>` : ''}</div>` : (x.how === 'ambiguous' ? `<div class="text-[10px] text-gray-500">${(x.cands || []).length} candidates · see below</div>` : x.how === 'duplicate' ? `<div class="text-[10px] text-gray-500">device belongs to ${esc(x.of)}</div>` : '')}</td>
                        <td class="px-2 py-2 text-xs whitespace-nowrap">${d ? esc(AutomoxService.ago(d.lastSeen)) : '-'}</td>
                        <td class="px-2 py-2 text-xs">${d ? `<strong>${fmtNum(d.pending)}</strong>${sevTxt ? `<div class="text-[10px] text-red-800">${sevTxt}</div>` : ''}${d.kev ? `<div class="text-[10px] font-bold text-red-800">⚑ ${d.kev} known exploited</div>` : ''}` : '-'}</td>
                        <td class="px-2 py-2 text-xs max-w-[220px]">${d ? (fails.length ? `<span class="text-amber-800 font-semibold">⚠ ${fails.length} failing</span><div class="text-[10px] text-gray-500 truncate" title="${esc(fails.map(p => p.name || ('policy ' + p.id)).join('\n'))}">${esc(fails.map(p => p.name || ('policy ' + p.id)).join(', '))}</div>` : (d.compliant === true ? '✓ compliant' : '-')) : '-'}</td>
                        <td class="px-2 py-2 text-xs text-center">${d?.needsReboot ? '↻ yes' : (d ? 'no' : '-')}</td>
                        <td class="px-2 py-2 text-xs text-right">${assetFix.get(n) ? `<span class="font-semibold text-blue-800" title="Qualys detections (up to the chosen priority) whose CVE has an Automox patch waiting">🩹 ${fmtNum(assetFix.get(n))}</span>` : '-'}</td>
                        <td class="px-2 py-2 text-right print-hide whitespace-nowrap">${RemediationVerifier.chip(RIX.byAsset.get(n) || [])}</td></tr>`;
                };

                const amb = m.ambiguous.filter(a => cats.has(a));
                const regNames = StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => r.normalizedName).sort();
                const extra = m.extra.slice().sort((a, b) => a.name.localeCompare(b.name));
                const canWrite = !this.me || this.me.role !== 'viewer';
                const tierOpts = [['1', 'P1'], ['2', 'P1–P2'], ['3', 'P1–P3'], ['4', 'All priorities']].map(([v, l]) => `<option value="${v}" ${S.tier === v ? 'selected' : ''}>${l}</option>`).join('');

                body.innerHTML = `
                    <div class="mb-8"><h3 class="text-xl font-bold text-slate-800 border-b pb-2 mb-4">1. Summary <span class="text-xs font-normal text-gray-400">click a box to list those assets</span></h3>
                        <div class="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-3">${tiles.map(tile).join('')}</div>
                        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 text-xs print-hide"><span class="font-semibold text-gray-600">⬇ Machine lists:</span>${tiles.filter(t => t[0] !== 'ALL' && t[2] > 0).map(t => `<button onclick="app.axExportList('${t[0]}')" class="text-blue-700 underline hover:text-blue-900" title="Download these machines' names, one per line (risk-accepted machines are never in a list)">${esc(t[1])} (${fmtNum(t[2])})</button>`).join('<span class="text-gray-300">·</span>') || '<span class="text-gray-500">none</span>'}</div>
                        <p class="text-xs text-gray-500 mt-2">${fmtNum(m.extra.length)} Automox device${m.extra.length === 1 ? ' is' : 's are'} not in the register (section 4). Matching: hand links first, then the full name, the short name, and last the IP address (marked "by IP only": check those).</p></div>

                    <div class="mb-8"><h3 class="text-xl font-bold text-slate-800 border-b pb-2 mb-3">2. Qualys findings Automox can fix</h3>
                        <div class="flex flex-wrap items-center gap-3 mb-3 text-sm print-hide"><label class="text-xs font-semibold text-gray-500 uppercase">Priority</label><select onchange="app.axState.tier = this.value; Prefs.set('axTier', this.value); app.renderAutomox()" class="border-gray-300 rounded text-sm">${tierOpts}</select>
                            <span class="text-xs text-gray-600">Of ${fmtNum(tot.a)} detections: <strong class="text-blue-800">🩹 ${fmtNum(tot.w)} have an Automox patch waiting</strong> · ${fmtNum(tot.p)} on managed assets with no matching patch · <span class="text-red-800">✗ ${fmtNum(tot.n)} on assets with no agent</span>${tot.u ? ` · ? ${fmtNum(tot.u)} on assets still to check (section 4)` : ''}</span></div>
                        <p class="text-xs text-gray-500 mb-2">Linked by CVE; for Linux "Update for &lt;package&gt;" findings also by package name (marked ≈). Automox names CVEs mostly for Windows updates, so "no patch" can also mean Automox does not name it. Only CVE links count as proof for tasks. A Linux release past its end of life gets no updates at all: see the End of Life Report.</p>
                        <div class="overflow-x-auto max-h-[28rem]"><table class="min-w-full text-sm text-left"><thead class="text-gray-500 bg-gray-50 border-b sticky top-0"><tr><th class="py-2 px-2">Priority</th><th class="py-2 px-2">QID</th><th class="py-2 px-2 w-full">Title</th><th class="py-2 px-2 text-right">Assets</th><th class="py-2 px-2 text-right" title="Automox has a patch waiting for one of its CVEs">🩹 Waiting</th><th class="py-2 px-2 text-right" title="Managed, but Automox has no waiting patch naming its CVEs">No patch</th><th class="py-2 px-2 text-right" title="No Automox agent">✗ No agent</th><th class="py-2 px-2">Automox patches</th><th class="py-2 px-2 print-hide"></th></tr></thead>
                        <tbody class="divide-y">${groups.slice(0, 300).map(g => { const qr = vd.qmap.get(g.qid) || {}; return `<tr class="cursor-pointer hover:bg-blue-50 align-top" data-q="${esc(g.qid)}" onclick="app.inspectQid(this.dataset.q, 'ax')"><td class="px-2 py-2">${StatusEngine.pBadge(g.tier)}</td><td class="px-2 py-2 font-mono text-xs text-gray-500">${esc(g.qid)}</td><td class="px-2 py-2 text-gray-800 max-w-xl"><div class="truncate" title="${esc(qr.title || '')}">${esc(qr.title || 'QID ' + g.qid)}</div></td><td class="px-2 py-2 text-right font-mono">${fmtNum(g.assets.size)}</td><td class="px-2 py-2 text-right font-mono ${g.waiting.size ? 'font-bold text-blue-800' : 'text-gray-400'}">${fmtNum(g.waiting.size)}</td><td class="px-2 py-2 text-right font-mono text-gray-600">${fmtNum(g.agentNoPatch.size)}</td><td class="px-2 py-2 text-right font-mono ${g.noAgent.size ? 'text-red-800' : 'text-gray-400'}">${fmtNum(g.noAgent.size)}</td><td class="px-2 py-2 text-xs max-w-[260px]"><div class="truncate" title="${esc([...g.pkgs.keys()].join('\n'))}">${g.kev ? '<strong class="text-red-800">⚑ KEV</strong> ' : ''}${esc([...g.pkgs.keys()].slice(0, 3).join(', '))}${g.pkgs.size > 3 ? ' +' + (g.pkgs.size - 3) : ''}</div>${g.byName ? '<div class="text-[10px] text-gray-500">≈ matched by package name</div>' : ''}</td><td class="px-2 py-2 text-right print-hide whitespace-nowrap">${RemediationVerifier.chip(RIX.byQid.get(g.qid) || [], [...g.assets])}</td></tr>`; }).join('') || '<tr><td colspan="9" class="px-2 py-6 text-center text-gray-500 italic">No Qualys detections at this priority for these assets (or no vulnerability export imported yet).</td></tr>'}
                        ${groups.length > 300 ? `<tr><td colspan="9" class="px-2 py-2 text-xs text-gray-500 text-center">First 300 of ${fmtNum(groups.length)} findings.</td></tr>` : ''}</tbody></table></div></div>

                    <div class="mb-8"><h3 class="text-xl font-bold text-slate-800 border-b pb-2 mb-3">3. Assets <span class="text-sm font-normal text-gray-500">${S.filter === 'ALL' ? 'all' : esc(tiles.find(t => t[0] === S.filter)?.[1] || S.filter)} · ${fmtNum(list.length)}</span></h3>
                        <div class="flex flex-wrap items-center gap-3 mb-3 print-hide"><input type="search" id="ax-q" value="${esc(S.q)}" placeholder="Search asset, device, owner, OS" oninput="app.axState.q = this.value; app.axState.shown = 200; clearTimeout(app._axT); app._axT = setTimeout(() => app.renderAutomox(), 250)" class="border border-gray-300 rounded px-2 py-1 text-sm w-72">${S.filter !== 'ALL' ? '<button onclick="app.axFilter(\'ALL\')" class="text-xs text-blue-700 underline">Show all</button>' : ''}<button onclick="app.axExportList()" class="ml-auto bg-white border border-gray-300 hover:bg-gray-50 px-3 py-1 rounded shadow-sm text-sm" title="Download the names of the machines in this list (after the search), one per line">⬇ Machine list: ${S.filter === 'ALL' ? 'all' : esc(tiles.find(t => t[0] === S.filter)?.[1] || S.filter)} (${fmtNum(list.length)})</button></div>
                        <div class="overflow-x-auto"><table data-showall="app.axState.shown = 1e9; app.renderAutomox()" data-partial="${list.length > shown.length ? 1 : ''}" class="min-w-full text-sm text-left"><thead class="text-gray-500 bg-gray-50 border-b"><tr><th class="py-2 px-2">Asset</th><th class="py-2 px-2">Owner</th><th class="py-2 px-2">OS</th><th class="py-2 px-2">Tier</th><th class="py-2 px-2">Automox</th><th class="py-2 px-2">Check-in</th><th class="py-2 px-2">Waiting patches</th><th class="py-2 px-2">Policies</th><th class="py-2 px-2 text-center">Reboot</th><th class="py-2 px-2 text-right" title="Qualys detections with an Automox patch waiting">Fixable</th><th class="py-2 px-2 print-hide">Tasks</th></tr></thead>
                        <tbody class="divide-y">${shown.map(row).join('') || '<tr><td colspan="11" class="px-2 py-6 text-center text-gray-500 italic">No assets.</td></tr>'}
                        ${list.length > shown.length ? `<tr><td colspan="11" class="px-2 py-3 text-center bg-gray-50"><button onclick="app.axState.shown += 100; app.renderAutomox()" class="text-blue-600 font-semibold hover:underline">Show 100 more</button> · <button onclick="app.axState.shown = 1e9; app.renderAutomox()" class="text-blue-600 font-semibold hover:underline">Show all ${fmtNum(list.length)}</button> <span class="text-xs text-gray-500">(${fmtNum(list.length - shown.length)} more; show them all before printing)</span></td></tr>` : ''}</tbody></table></div></div>

                    <div class="mb-8"><h3 class="text-xl font-bold text-slate-800 border-b pb-2 mb-3">4. Matches to check</h3>
                        <h4 class="font-semibold text-gray-700 mb-1">? To check: ${fmtNum(amb.length)}</h4>
                        <p class="text-xs text-gray-500 mb-2"><strong>Ambiguous</strong>: could be more than one Automox device. <strong>Duplicate?</strong>: the device fits another register asset better (often the same machine listed by name and by IP). Pick the right device, or say there is no agent. Your choice is kept and shared.</p>
                        ${amb.length ? `<table class="min-w-full text-sm text-left mb-6"><tbody class="divide-y">${amb.slice(0, 200).map(a => { const x = m.byAsset.get(a), c = x.cands || []; return `<tr><td class="px-2 py-1 font-mono text-xs">${esc(a)}<div class="text-[10px] font-sans">${x.how === 'duplicate' ? `? Duplicate? the device matches <strong>${esc(x.of)}</strong> by ${esc(m.byAsset.get(x.of)?.how || '')}` : '? Ambiguous'}</div></td><td class="px-2 py-1">${canWrite ? `<select class="border-gray-300 rounded text-xs" data-a="${esc(a)}" onchange="app.axLink(this.dataset.a, this.value)"><option value="">choose…</option>${c.map(d => `<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.os)} ${esc(d.osVersion)} · ${esc((d.ips || []).slice(0, 2).join(', '))} · seen ${esc(AutomoxService.ago(d.lastSeen))}</option>`).join('')}<option value="none">No Automox agent</option></select>` : esc(c.map(d => d.name).join(', '))}</td></tr>`; }).join('')}</tbody></table>` : '<p class="text-sm text-gray-500 mb-6">None.</p>'}
                        <h4 class="font-semibold text-gray-700 mb-1">Automox devices not in the register: ${fmtNum(extra.length)}</h4>
                        <p class="text-xs text-gray-500 mb-2">Either the register is missing them (add them through an asset import) or they are named differently: link them to the right asset.</p>
                        <datalist id="ax-reg-names">${regNames.map(n => `<option value="${esc(n)}">`).join('')}</datalist>
                        ${extra.length ? `<div class="overflow-x-auto"><table class="min-w-full text-sm text-left"><thead class="text-gray-500 bg-gray-50 border-b"><tr><th class="py-2 px-2">Device</th><th class="py-2 px-2">OS</th><th class="py-2 px-2">IP</th><th class="py-2 px-2">Check-in</th><th class="py-2 px-2 text-right">Waiting</th><th class="py-2 px-2">Policies</th><th class="py-2 px-2 print-hide">Link to asset</th></tr></thead><tbody class="divide-y">${extra.slice(0, 500).map(d => `<tr><td class="px-2 py-1 font-mono text-xs">${esc(d.name)}${d.display && d.display !== d.name ? `<div class="text-[10px] text-gray-500">${esc(d.display)}</div>` : ''}</td><td class="px-2 py-1 text-xs">${esc(d.os)} ${esc(d.osVersion)}</td><td class="px-2 py-1 text-xs">${esc((d.ips || []).slice(0, 2).join(', '))}</td><td class="px-2 py-1 text-xs">${esc(AutomoxService.ago(d.lastSeen))}${AutomoxService.stale(d) ? ' ⏸' : ''}</td><td class="px-2 py-1 text-xs text-right">${fmtNum(d.pending)}</td><td class="px-2 py-1 text-xs">${d.compliant === false ? '⚠ not compliant' : (d.compliant ? '✓' : '-')}</td><td class="px-2 py-1 print-hide">${canWrite ? `<input list="ax-reg-names" placeholder="asset name" class="border border-gray-300 rounded px-1 py-0.5 text-xs w-48" data-d="${esc(d.id)}" onchange="app.axLinkDevice(this.dataset.d, this.value)">` : ''}</td></tr>`).join('')}</tbody></table></div>` : '<p class="text-sm text-gray-500">None.</p>'}
                    </div>`;
                // The search box is drawn again with the page: keep typing in it.
                if (hadFocus) { const q2 = document.getElementById('ax-q'); if (q2) { q2.focus(); q2.setSelectionRange(caret, caret); } }
            }
            axFilter(k) { this.axState.filter = k; this.axState.shown = 25; this.renderAutomox(); }
            axLink(asset, devId) {
                if (!devId) return;
                AutomoxService.setLink(asset, devId);
                StorageService.toast(devId === 'none' ? `${asset}: no Automox agent` : `${asset} linked`);
                this.renderAutomox();
            }
            axLinkDevice(devId, asset) {
                asset = String(asset || '').trim(); if (!asset) return;
                if (!StorageService.peek(StorageService.KEYS.ASSET_REGISTER).some(r => r.normalizedName === asset)) { StorageService.toast(`No asset called ${asset} in the register`); return; }
                this.axLink(asset, devId);
            }
            async axSync(followUp = false, extraIds = []) {
                try { await AutomoxService.ensure(); } catch (e) { /* first sync: nothing yet */ }
                const ids = [...new Set([...AutomoxEvidence.deviceIds(), ...extraIds.map(String)])];      // v4.18: + the CVE's machines
                const r = await fetch('api/automox/sync', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ deviceIds: ids }) });
                const j = await r.json().catch(() => ({}));
                if (r.status === 202) { this._axMine = { followUp, asked: ids.length }; this._axNote = ''; }
                else StorageService.toast(j.error || ('Sync not started (' + r.status + ')'));
                await AutomoxService.loadStatus();
                if (this.currentView === 'automox') document.getElementById('ax-status').innerHTML = this.axStatusHTML(AutomoxService.status);
                this.axPoll();
            }
            axPoll() {
                if (this._axTimer) return;
                this._axTimer = setInterval(async () => {
                    const st = await AutomoxService.loadStatus();
                    if (this.currentView === 'automox') { document.getElementById('ax-status').innerHTML = this.axStatusHTML(st); document.getElementById('ax-sync-btn').disabled = !!st?.job?.running; }
                    if (st?.job?.running) return;
                    clearInterval(this._axTimer); this._axTimer = null;
                    const mine = this._axMine; this._axMine = null;
                    try { await AutomoxService.ensure(true); } catch (e) { StorageService.toast(e.message); return; }
                    if (mine && !st?.job?.error) {
                        // The first sync could not know which devices have open tasks: ask once more for those.
                        const need = AutomoxEvidence.deviceIds().filter(id => !AutomoxService.data.checked.has(id));
                        if (need.length && !mine.followUp) { this._axNote = `Devices loaded. Checking ${need.length} device${need.length === 1 ? '' : 's'} with open tasks for installed fixes…`; this.axSync(true); }
                        else { const s = await AutomoxEvidence.apply(await this.getVulnData()); this._axNote = 'Sync done. ' + AutomoxEvidence.summaryText(s); }
                    }
                    if (this.currentView === 'automox') this.renderAutomox();
                    if (this._cveDelta && this._cveDelta.ax === 'running') this._cveDelta.ax = 'done';
                    if (this.currentView === 'cve') { this._cve = null; this.renderCve(); }
                }, 3000);
            }
            async axApplyTasks() {
                try { await AutomoxService.ensure(); } catch (e) { StorageService.toast(e.message); return; }
                if (!AutomoxService.data) { StorageService.toast('No Automox data yet: sync first'); return; }
                const s = await AutomoxEvidence.apply(await this.getVulnData());
                const missing = AutomoxEvidence.deviceIds().filter(id => !AutomoxService.data.checked.has(id)).length;
                this._axNote = AutomoxEvidence.summaryText(s) + (missing ? ` · ${missing} device${missing === 1 ? '' : 's'} with open tasks not checked yet: press Sync.` : '');
                this.renderAutomox();
            }
            axExportList(cat = null) {
                const rows = cat && this._axCatList ? this._axCatList(cat) : (this._axList || []), k = cat || (this.axState?.filter && this.axState.filter !== 'ALL' ? this.axState.filter : 'all');
                const set0 = new Set(rows.map(r => r.normalizedName)), names = App.hostNames(cat ? set0 : App.cfKeep(set0, ColFilter.tableIn('automox', t => !!t.querySelector('tbody tr[data-n]'))));
                if (!names.length) { const n = App._leftOut; App._leftOut = 0; StorageService.toast(n ? 'Only risk-accepted machines here: machine lists never include them' : 'No machines to export'); return; }
                const slug = { none: 'no-agent', nopolicy: 'no-patch-policy', stale: 'stale-agent', noncompliant: 'not-compliant', reboot: 'reboot-needed', waiting: 'patches-waiting', managed: 'managed', ambiguous: 'to-check' }[k] || k;
                const team = (document.getElementById('ax-scope')?.value || 'ALL');
                App.downloadList(`patch_coverage_${slug}_${team === 'ALL' ? 'all-teams' : team.replace(/[^A-Za-z0-9_-]+/g, '')}`, names);
                StorageService.toast(`Exported ${fmtNum(names.length)} machine names`);
            }
            axExportCSV() {
                const m = AutomoxService.match(); if (!m) { StorageService.toast('No Automox data yet'); return; }
                const safe = (v) => { const t = String(v ?? ''); return /^[=+\-@\t\r]/.test(t) ? "'" + t : t; };
                const head = ['Asset', 'Owner', 'OS', 'Automox', 'Device', 'Matched by', 'Last check-in', 'Waiting patches', 'Critical', 'High', 'Known exploited', 'Compliant', 'Failing policies', 'Reboot needed', 'Agent version', 'Patch policy'];
                const ppTxt = (d) => { const pp = AutomoxService.patchPolicy(d); return pp === 'ok' ? 'automatic' : pp ? AutomoxService.POLICY_WHY[pp] : ''; };
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const keepN = App.cfKeep(new Set((this._axList || []).map(r => r.normalizedName)), ColFilter.tableIn('automox', t => !!t.querySelector('tbody tr[data-n]')));
                const rows = (this._axList || []).filter(r => keepN.has(r.normalizedName) && ColFilter.machineOk(r.normalizedName, reg)).map(r => { const x = m.byAsset.get(r.normalizedName) || {}, d = x.dev;
                    const state = !d ? (x.how === 'ambiguous' ? 'Ambiguous' : 'No agent') : AutomoxService.stale(d) ? 'Stale' : d.compliant === false ? 'Not compliant' : 'Managed';
                    return [r.normalizedName, r.owner, r.os, state, d?.name, d ? x.how : '', d?.lastSeen, d?.pending, d?.sev.critical, d?.sev.high, d?.kev, d ? (d.compliant === false ? 'no' : d.compliant ? 'yes' : '') : '', d ? d.policies.filter(p => p.compliant === false).map(p => p.name || p.id).join('; ') : '', d ? (d.needsReboot ? 'yes' : 'no') : '', d?.agent, ppTxt(d)].map(safe); });
                const blob = new Blob(['﻿' + Papa.unparse([head, ...rows])], { type: 'text/csv;charset=utf-8' });
                const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = App.cfCsvName(`patch_coverage_${new Date().toISOString().slice(0, 10)}.csv`); a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 5000);
            }

            // Automox block in the asset detail (filled after the data loads).
            async fillAutomoxAsset(name) {
                const el = document.getElementById('insp-ax'); if (!el || !AutomoxService.on()) return;
                let D; try { D = await AutomoxService.ensure(); } catch (e) { el.innerHTML = ''; return; }
                if (!D || document.getElementById('insp-ax') !== el) { el.innerHTML = ''; return; }
                const m = AutomoxService.match(), x = m.byAsset.get(name) || { how: 'none' }, d = x.dev;
                const canWrite = !this.me || this.me.role !== 'viewer';
                const linkCtl = canWrite ? `<span class="print-hide text-xs ml-2">${d && x.how === 'linked by hand' || x.how === 'no agent (set by hand)' ? `<button class="text-blue-700 underline" data-n="${esc(name)}" onclick="app.axUnlink(this.dataset.n)">undo hand link</button>` : ''} <input list="ax-dev-names" placeholder="${d ? 'wrong device? type the right one' : 'link a device'}" class="border border-gray-300 rounded px-1 py-0.5 text-xs w-56" data-n="${esc(name)}" onchange="app.axLinkByName(this.dataset.n, this.value)"><datalist id="ax-dev-names">${D.devices.map(v => `<option value="${esc(v.name)}">`).join('')}</datalist></span>` : '';
                if (!d) { el.innerHTML = `<div class="bg-white rounded-lg shadow border p-4 text-sm"><h4 class="font-semibold text-gray-800 inline">Automox</h4> ${AutomoxService.badge(null, x.how)} <span class="text-xs text-gray-500">${x.how === 'ambiguous' ? `${(x.cands || []).length} possible devices: settle it on the Patch Coverage page` : x.how === 'duplicate' ? `its device matches ${esc(x.of)} better: check it on the Patch Coverage page` : x.how === 'no agent (set by hand)' ? 'marked by hand' : 'no device with this name or IP'}</span>${linkCtl}</div>`; return; }
                const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
                const pend = (D.pendBy.get(d.id) || []).slice().sort((a, b) => (b.kev?.length ? 1 : 0) - (a.kev?.length ? 1 : 0) || (sevOrder[a.sev] ?? 9) - (sevOrder[b.sev] ?? 9) || (b.cveScore || 0) - (a.cveScore || 0));
                const pol = d.policies.map(p => `<li>${p.compliant === false ? '<span class="text-amber-800 font-semibold">⚠ failing</span>' : p.compliant ? '✓' : '·'} ${esc(p.name || 'policy ' + p.id)}${p.lastRun ? ` <span class="text-gray-400">· ran ${esc(AutomoxService.ago(p.lastRun))}</span>` : ''}</li>`).join('');
                el.innerHTML = `<div class="bg-white rounded-lg shadow border p-5 text-sm">
                    <div class="flex flex-wrap items-center gap-2 mb-2"><h4 class="font-semibold text-gray-800">Automox</h4> ${AutomoxService.badge(d, x.how)} <span class="text-xs text-gray-500">${esc(d.name)} · matched by ${esc(x.how)}${x.how === 'IP only' ? ' <strong class="text-amber-700">(check it)</strong>' : ''}</span>${linkCtl}</div>
                    <div class="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs mb-3">
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold">Last check-in</p>${esc(AutomoxService.ago(d.lastSeen))}${d.agentStatus ? ' · ' + esc(d.agentStatus) : ''}</div>
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold">OS (Automox)</p>${esc(d.os)} ${esc(d.osVersion)}</div>
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold">Waiting patches</p><strong>${fmtNum(d.pending)}</strong>${d.sev.critical || d.sev.high ? ` (${d.sev.critical} crit, ${d.sev.high} high)` : ''}${d.kev ? ` · <strong class="text-red-800">⚑ ${d.kev} KEV</strong>` : ''}</div>
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold">Reboot needed</p>${d.needsReboot ? '↻ yes' : 'no'}</div>
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold">Next patch run</p>${(() => { const nr = AutomoxService.nextRun(d); return nr.t ? esc(new Date(nr.t).toLocaleString('en-GB')) + (nr.policy ? `<div class="text-[10px] text-gray-500">${esc(nr.policy.name)}</div>` : '') : `<span class="text-xs text-gray-600">${esc(nr.why)}</span>`; })()}</div>
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold">Agent</p>${esc(d.agent || '-')}</div>
                    </div>
                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold mb-1">Policies</p><ul class="text-xs space-y-0.5">${pol || '<li class="text-gray-500">none</li>'}</ul></div>
                        <div><p class="text-[10px] uppercase text-gray-500 font-semibold mb-1">Waiting patches, most urgent first</p><div class="max-h-48 overflow-auto"><table class="min-w-full text-xs"><tbody class="divide-y">${pend.slice(0, 40).map(p => `<tr><td class="py-0.5 pr-2">${esc(p.n)} <span class="text-gray-400">${esc(p.v)}</span></td><td class="py-0.5 pr-2 whitespace-nowrap">${p.kev?.length ? '<strong class="text-red-800">⚑ KEV</strong> ' : ''}${esc(p.sev && p.sev !== 'no_known_cves' ? p.sev : '')}</td><td class="py-0.5 font-mono text-[10px] text-gray-500">${esc((p.cves || []).slice(0, 3).join(' '))}${(p.cves || []).length > 3 ? ' +' + (p.cves.length - 3) : ''}</td></tr>`).join('') || '<tr><td class="text-gray-500">None.</td></tr>'}${pend.length > 40 ? `<tr><td colspan="3" class="text-gray-400">+${pend.length - 40} more</td></tr>` : ''}</tbody></table></div></div>
                    </div></div>`;
                if (this.inspectCtx?.name === name) this.renderAssetRows();
            }
            axUnlink(name) { AutomoxService.setLink(name, ''); this.fillAutomoxAsset(name); }
            axLinkByName(name, devName) {
                const d = AutomoxService.data?.devices.find(v => v.name === String(devName || '').trim());
                if (!d) { StorageService.toast('No Automox device with that name'); return; }
                AutomoxService.setLink(name, d.id); this.fillAutomoxAsset(name);
            }

            renderBackupPage() {
                const admin = !this.me || this.me.role === 'admin';     // no sign-in at all (GitHub Pages) = you own the data
                document.getElementById('backup-restore-admin').classList.toggle('hidden', !admin);
                document.getElementById('backup-restore-denied').classList.toggle('hidden', admin);
                const r = document.getElementById('backup-role'); if (r && this.me) r.textContent = this.me.role;
            }

            updateGlobalBadges() {
                const q = ReviewQueueService.getQueue().filter(x => x.status === 'PENDING' || x.status === 'IN_REVIEW');
                const b = document.getElementById('nav-review-badge');
                const n = q.length + (this._osConf || []).length;          // new machines + OS disagreements (v4.9)
                b.title = `${q.length} to review${(this._osConf || []).length ? ` · ${(this._osConf || []).length} OS disagreements` : ''}`;
                if (n > 0) { b.textContent = n; b.classList.remove('hidden'); }
                else b.classList.add('hidden');
            }

            // When Automox data last came in (server mode, Automox set up): the same kind of line as the Qualys sync above it.
            async renderDashAutomox() {
                const el = document.getElementById('dash-automox'); if (!el) return;
                const st = await AutomoxService.loadStatus();
                if (this.currentView !== 'health') return;      // shown on Data Health since v4.15
                if (StorageService.mode !== 'server' && !Demo.ON) { el.classList.add('hidden'); return; }    // no server: Automox does not apply
                if (!st || !st.configured) {
                    el.className = 'rounded-lg border p-4 text-sm bg-amber-50 border-amber-300 text-amber-900';
                    el.innerHTML = `<div class="flex items-start gap-3"><div class="text-xl leading-none">⚠️</div><div class="flex-1 space-y-1.5">${!st
                        ? '<p><strong>Could not ask the server about Automox.</strong> The server did not answer; reload the page, and if it keeps happening check the server (<code>./deploy.sh logs</code>).</p>'
                        : '<p><strong>Automox is not set up on this server</strong>, so there is no patch data: Patch Coverage, the Patch Plan and the patching check stay empty.</p><p class="text-xs opacity-80">An administrator runs <code>./deploy.sh automox key</code> on the server (the key stays there), then <code>./deploy.sh automox test</code>.</p>'}</div></div>`;
                    return;
                }
                const L = st.last, E = st.error, j = st.job || {};
                const limit = (StatusEngine.settings().staleDays || {}).automox || 7;
                const days = L ? (Date.now() - AutomoxService.time(L.at)) / 864e5 : Infinity;
                const failed = E && (!L || AutomoxService.time(E.at) > AutomoxService.time(L.at));
                const when = (s) => new Date(AutomoxService.time(s)).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });
                const sched = st.scheduleHours > 0 ? `scheduled every ${fmtNum(st.scheduleHours)} h` : 'sync by hand only';
                const ok = L && !failed && days <= limit;
                // Same box as the Qualys data panel above it: icon on the left, a bold headline, detail lines, a small source line.
                const lines = [];
                lines.push(L ? `<p><strong>Patch data covers ${fmtNum(L.devices || 0)} Automox devices, with ${fmtNum(L.pending || 0)} waiting patches.</strong></p>`
                    : `<p><strong>No Automox data yet.</strong> Open Patch Coverage and press Sync from Automox.</p>`);
                if (j.running) lines.push(`<p>⟳ <strong>Automox sync running</strong> (started by ${esc(j.by || '?')} ${esc(AutomoxService.ago(j.started))}).</p>`);
                if (L) lines.push(`<p>${days > limit ? '⚠' : '✔'} <strong>Automox sync</strong> ${esc(when(L.at))}${days > limit ? ` <strong>(${Math.floor(days)} days old)</strong>` : ''} (${L.by === 'schedule' ? 'scheduled' : 'started by ' + esc(L.by || '?')}; ${esc(sched)}).</p>`);
                if (failed) lines.push(`<p>✗ <strong>The last Automox sync failed</strong> ${esc(when(E.at))}: ${esc(E.message || '')}</p>`);
                lines.push(`<p class="text-xs opacity-80">Source: Automox API${L && (L.orgName || L.org) ? ` (organisation ${esc(L.orgName || L.org)})` : ''} · <a href="#" onclick="app.switchView('automox'); return false;" class="underline">Open Patch Coverage</a></p>`);
                el.className = `rounded-lg border p-4 text-sm ${ok ? 'bg-emerald-50 border-emerald-300 text-emerald-900' : 'bg-amber-50 border-amber-300 text-amber-900'}`;
                el.innerHTML = `<div class="flex items-start gap-3"><div class="text-xl leading-none">${ok ? '✅' : '⚠️'}</div><div class="flex-1 space-y-1.5">${lines.join('')}</div></div>`;
            }

            // ---- Simple / Advanced view (v4.7): Simple is the default, remembered per person in this browser.
            static viewMode() { return Prefs.get('view', 'simple') === 'advanced' ? 'advanced' : 'simple'; }
            applyViewMode() {
                const m = App.viewMode();
                document.body.classList.toggle('simple-view', m === 'simple');
                const el = document.getElementById('view-mode'); if (!el) return;
                const b = (v, label, help) => { const on = v === m; return `<button role="radio" aria-checked="${on}" onclick="app.setViewMode('${v}')" title="${esc(help)}" class="flex-1 px-2 py-1.5 rounded-lg text-xs ${on ? 'border-2 border-slate-800 bg-slate-800 text-white font-semibold' : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-100'}">${on ? '●' : '○'} ${label}</button>`; };
                el.innerHTML = `<div role="radiogroup" aria-label="View" class="flex gap-1.5">${b('simple', 'Simple', 'Dashboard, Patch Plan, Team Risk Reports and End of Life')}${b('advanced', 'Advanced', 'Every page and setting')}</div>`;
            }
            // ⚑ Risk-accepted switch (v4.13)
            applyAccepted() {
                const on = RiskView.on(), el = document.getElementById('acc-switch'), strip = document.getElementById('acc-strip');
                if (el) el.innerHTML = `<button role="switch" aria-checked="${on}" onclick="app.setShowAccepted(${!on})" title="Risk-accepted machines and accepted findings: ${on ? 'shown, flagged ⚑' : 'hidden'} on every page. Team status, targets and the forecast never count them; machine lists never contain them." class="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs border ${on ? 'border-amber-500 bg-amber-50 text-amber-900 font-semibold' : 'border-gray-300 bg-white text-gray-700'}"><span>⚑ Risk-accepted</span><span>${on ? '● Shown' : '○ Hidden'}</span></button>`;
                if (strip) { strip.classList.toggle('hidden', !on);
                    strip.innerHTML = on ? `<span>⚑ <strong>Showing risk-accepted machines and findings</strong> (flagged ⚑). Team status, targets and the forecast still leave them out; machine lists never include them.</span><button onclick="app.setShowAccepted(false)" class="ml-auto underline print-hide">Hide them</button>` : ''; }
            }
            setShowAccepted(v) {
                PerfLog.begin('action: risk-accepted ' + (v ? 'shown' : 'hidden'));
                Prefs.set('showAccepted', !!v);
                this.applyAccepted();
                this.invalidateVulnData(); this.vulnData = null;
                this.switchView(this.currentView || 'dashboard');
            }
            // ⚑ Known exploited switch (v4.37): a global lens, like the risk-accepted switch — every report and list
            // shows only findings on the CISA KEV list or flagged by Qualys threat intel. The Status headline and
            // targets still cover everything (they are a measurement, not a filter).
            applyExploited() {
                const on = RiskView.exploitedOnly(), el = document.getElementById('exploited-switch'), strip = document.getElementById('exploited-strip');
                if (el) el.innerHTML = `<button role="switch" aria-checked="${on}" onclick="app.setShowExploited(${!on})" title="Known exploited only: ${on ? 'every report shows only findings on the CISA KEV list or flagged by Qualys threat intel' : 'every report shows all findings'}. Team status and targets always cover everything." class="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs border ${on ? 'border-red-500 bg-red-50 text-red-900 font-semibold' : 'border-gray-300 bg-white text-gray-700'}"><span>⚑ Known exploited</span><span>${on ? '● Only' : '○ All'}</span></button>`;
                if (strip) { strip.classList.toggle('hidden', !on);
                    strip.innerHTML = on ? `<span>⚑ <strong>Showing only known-exploited vulnerabilities</strong> (CISA KEV list or Qualys threat intel). Team status and targets still cover everything, and CVE Lookup always lists every machine with the CVE open.</span><button onclick="app.setShowExploited(false)" class="ml-auto underline print-hide">Show everything</button>` : ''; }
            }
            setShowExploited(v) {
                PerfLog.begin('action: exploited ' + (v ? 'only' : 'all'));
                Prefs.set('showExploitedOnly', !!v);
                this.applyExploited();
                this.vulnData = null;                               // v4.38.3: the whole build stays; the narrow one is made from it
                this.switchView(this.currentView || 'dashboard');
            }
            // Each page puts its hidden/shown counts here (cleared on every page change).
            accNote(h) { const el = document.getElementById('acc-note'); if (el) el.innerHTML = RiskView.note(h); }

            setViewMode(m) {
                PerfLog.begin('action: ' + m + ' view');
                Prefs.set('view', m === 'advanced' ? 'advanced' : 'simple');
                this.applyViewMode();
                const keep = ['dashboard', 'plan', 'cve', 'reports', 'eol', 'inspect'];
                this.switchView(m === 'simple' && !keep.includes(this.currentView) ? 'dashboard' : (this.currentView || 'dashboard'));
            }

            // The Simple view's Dashboard panels (team status is the existing panel above them).
            async renderDashSimple() {
                const el = document.getElementById('dash-simple'); if (!el) return;      // both views since v4.15
                const reg = StorageService.live() || [];
                if (StorageService.mode !== 'server' && !Demo.ON && !reg.length) { el.innerHTML = Demo.welcomeHTML(); return; }
                const card = (title, body, link, linkText) => `<div class="bg-white rounded-lg shadow p-5 space-y-3"><div class="flex justify-between items-baseline gap-3"><h3 class="text-lg font-semibold">${title}</h3>${link ? `<a href="#" onclick="app.switchView('${link}'); return false;" class="text-sm text-blue-700 underline whitespace-nowrap">${linkText} →</a>` : ''}</div>${body}</div>`;
                const row = (sym, label, value, sub = '') => `<div class="flex justify-between items-baseline gap-3 border rounded-lg px-3 py-2"><span>${sym} ${label}${sub ? ` <span class="text-xs text-gray-500">${sub}</span>` : ''}</span><span class="font-semibold text-right text-sm">${value}</span></div>`;
                el.innerHTML = `<div class="grid grid-cols-1 lg:grid-cols-2 gap-6"><div id="ds-plan">${card('🗓️ Patch Plan', '<p class="text-sm text-gray-500 italic">Working it out…</p>')}</div><div id="ds-eol">${card('⏳ End of life', '<p class="text-sm text-gray-500 italic">Working it out…</p>')}</div></div><div id="ds-watch"></div><div id="ds-fresh"></div>`;
                this.cveWatchBlockHTML(App.team()).then(h => { const w = document.getElementById('ds-watch'); if (w && this.currentView === 'dashboard') w.innerHTML = h ? card('📌 Watched CVEs', `<p class="text-sm text-gray-600">${esc(App.teamLabel())} · open machines, accepted risk left out</p>` + h, 'cve', 'Open the CVE Lookup') : ''; }).catch(e => console.error('[Watched CVEs]', e));
                // Patch Plan: the team chosen on the Patch Plan page (the main team at first)
                const f = this.planF, sev = (n) => fmtNum(n);
                const dseq = this._dsSeq = (this._dsSeq || 0) + 1;
                let PB = null; try { PB = await this.planBuckets(f.team, 'ALL'); } catch (e) { PB = null; }
                if (this.currentView === 'dashboard') { const hm = RiskView.machineHidden(reg.filter(r => !r.unrecognised).map(r => r.normalizedName)); this.accNote({ machines: hm.machines, findings: PB?.hidden?.findings || 0, expiring: hm.expiring }); }
                if (this.currentView !== 'dashboard' || dseq !== this._dsSeq) return;
                const mach = (a) => sev(new Set(a.map(x => x.asset)).size), p12 = (a) => a.filter(x => x.p && x.p <= 2).length;
                let plan;
                if (PB) {
                    const { B } = PB, endTxt = new Date(PB.end).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' });
                    const v = (a) => `${sev(a.length)} findings · ${mach(a)} machines${p12(a) ? ` · ${sev(p12(a))} P1/P2` : ''}`;
                    plan = App.planPolicyNote(PB) + `<p class="text-sm text-gray-600">${esc(f.team === 'ALL' ? 'All teams' : f.team)}, the next ${PB.days} days</p>` + row('✋', '<strong>Manual remediation</strong>', v(B.manual)) + row('⚠', 'Automox patch blocked', v(B.blocked)) + row('⟳', `Automox will patch by ${esc(endTxt)}`, v(B.will)) + row('✓', `Patched in the last ${PB.days} days`, v(B.done)) + (PlanForecast.line(f.team) ? `<p class="text-sm text-gray-700">${PlanForecast.line(f.team)}</p>` : '');
                } else plan = '<p class="text-sm text-gray-600">Needs Automox data: the CyberView server, after a Sync from Automox.</p>';
                document.getElementById('ds-plan').innerHTML = card('🗓️ Patch Plan', plan, Demo.api() ? 'plan' : '', 'Open the Patch Plan');
                // End of life and data freshness, from the Status engine (every source joined)
                let st = null; try { st = await this.statusData(); } catch (e) { st = null; }
                if (this.currentView !== 'dashboard' || dseq !== this._dsSeq) return;
                if (st) {
                    const exD = StatusEngine.exIndex(), tm = App.team(), a = (st.assets || []).filter(x => !x.r?.unrecognised && (tm === 'ALL' || x.team === tm) && (RiskView.on() || !RiskView.machine(x.r, exD))), by = (k) => a.filter(x => x.checks?.eol?.s === k);   // v4.13 switch
                    const S = StatusEngine.settings(), t1 = by('x').filter(x => x.tier === 1).length;
                    const eol = row('⛔', '<strong>No security fixes any more</strong>', `${sev(by('x').length)} machines`, t1 ? `${sev(t1)} of them Tier 1` : '')
                        + row('🔶', `Fixes end within ${S.eolActionMonths || 6} months`, `${sev(by('a').length)} machines`)
                        + row('⚠', `Fixes end within ${S.eolWatchMonths || 12} months`, `${sev(by('w').length)} machines`)
                        + row('?', 'Operating system not recognised', `${sev(by('u').length)} machines`);
                    document.getElementById('ds-eol').innerHTML = card('⏳ End of life', `<p class="text-sm text-gray-600">${esc(App.teamLabel(tm))}</p>` + eol, 'eol', 'Open the report');
                    const rows = st.asOf || [];
                    document.getElementById('ds-fresh').innerHTML = `<div class="bg-white rounded-lg shadow px-5 py-3 text-sm flex flex-wrap gap-x-6 gap-y-1"><span class="font-semibold">Data as of</span>${rows.map(x => `<span>${x.stale ? '⚠' : '✓'} ${esc(x.label)}: ${x.t ? esc(new Date(x.t).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })) : 'never'}${x.stale ? ' <strong>(old)</strong>' : ''}</span>`).join('')}<a href="#" onclick="app.switchView('health'); return false;" class="ml-auto text-blue-700 underline">Data Health →</a></div>`;
                } else document.getElementById('ds-eol').innerHTML = card('⏳ End of life', '<p class="text-sm text-gray-600">Not available.</p>', 'eol', 'Open the report');
            }

            renderDashboard() {
                const register = StorageService.live();
                this.renderDashSimple();
                this.renderDashStatus();
                const drawRem = () => { const el = document.getElementById('dash-remediation'); if (el) el.innerHTML = RemediationStats.html(RemediationStats.compute(RemediationService.list(), App.team())); };
                drawRem();
                RemediationService.refreshQuiet().then(() => { if (this.currentView === 'dashboard') drawRem(); });
                this.renderDashRegister(register);
            }

            // Advanced dashboard (v4.15): the register's gaps and the acceptances, each linking to the page that fixes it.
            renderDashRegister(reg) {
                const el = document.getElementById('dash-register'); if (!el) return;
                const tm = App.team(), mine = (r) => tm === 'ALL' || r.owner === tm;      // v4.19: the sidebar team
                const known = reg.filter(r => !r.unrecognised && mine(r)), queue = ReviewQueueService.getQueue().filter(x => (x.status === 'PENDING' || x.status === 'IN_REVIEW') && (tm === 'ALL' || x.suggestedOwner === tm)).length;
                const noTeam = reg.filter(r => StatusEngine.teamOf(r) === 'Unassigned').length, noTier = known.filter(r => !StatusEngine.tierOf(r)).length, noSvc = known.filter(r => !r.service || r.service === 'Unclassified').length;
                const ownerOf = new Map(reg.map(r => [r.normalizedName, r.owner]));
                const ras = (StorageService.peek(StorageService.KEYS.RISK_ACCEPTANCES) || []).filter(a => (a.status === 'Risk Accepted' || a.status === 'Open') && (tm === 'ALL' || (ownerOf.get(a.asset) || a.owner) === tm));
                const now = Date.now(), exp = (a) => StatusEngine.time(a.expDate);
                const expired = ras.filter(a => exp(a) && exp(a) < now).length, soon = ras.filter(a => exp(a) >= now && exp(a) - now <= 30 * 864e5).length;
                const row = (sym, label, n, view, ok) => `<a href="#" onclick="app.switchView('${view}'); return false;" class="flex justify-between items-baseline gap-3 border rounded-lg px-3 py-2 hover:bg-blue-50"><span>${n ? sym : '✓'} ${label}</span><span class="font-semibold ${n && !ok ? '' : 'text-gray-500'}">${fmtNum(n)}</span></a>`;
                el.innerHTML = `<div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div class="bg-white rounded-lg shadow p-5 space-y-3"><div class="flex justify-between items-baseline gap-3"><h3 class="text-lg font-semibold">🗄️ Register</h3><span class="text-sm text-gray-500">${esc(App.teamLabel(tm))} · ${fmtNum(known.length)} machines</span></div>
                        ${row('📋', tm === 'ALL' ? 'Waiting in the Review Queue' : 'Waiting in the Review Queue (suggested for ' + esc(tm) + ')', queue, 'review')}${row('?', 'No team (any team could own them)', noTeam, 'health')}${row('?', 'No tier (counts as Tier 2)', noTier, 'health')}${row('?', 'No service', noSvc, 'health')}</div>
                    <div class="bg-white rounded-lg shadow p-5 space-y-3"><div class="flex justify-between items-baseline gap-3"><h3 class="text-lg font-semibold">✅ Risk acceptances</h3><span class="text-sm text-gray-500">${esc(App.teamLabel(tm))} · ${fmtNum(ras.length)}</span></div>
                        ${row('✖', '<strong>Expired</strong>: their findings count again', expired, 'risk-accept')}${row('⚠', 'Expire within 30 days', soon, 'risk-accept')}${row('✓', 'In date', ras.length - expired - soon, 'risk-accept', true)}</div></div>`;
            }

            // v4.34 Rebuild Queue: re-check every waiting item against the current ownership rules and KEEP it (before v4.34 the
            // items were re-run through the import, which dropped every machine already in the register as Unrecognised, i.e.
            // nearly all of them). Also puts back an item for every Unrecognised machine in the register that has none.
            // Items whose machine has since been given a team in the register are closed (they need no review). One save.
            static queueOrphans(queue = ReviewQueueService.getQueue()) {
                const open = new Set(queue.filter(q => q.status !== 'APPROVED' && q.status !== 'REJECTED').map(q => q.normalizedName));
                return StorageService.peek(StorageService.KEYS.ASSET_REGISTER).filter(r => r.unrecognised && !open.has(r.normalizedName));
            }
            rebuildQueue() {
                if (this.me && this.me.role === 'viewer') return;
                const queue = ReviewQueueService.getQueue(), platformKeys = new Set(StorageService.load(StorageService.KEYS.PLATFORM_INVENTORY));
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                let rechecked = 0, changed = 0, closed = 0;
                const keep = [];
                queue.forEach(q => {
                    if (q.status === 'APPROVED' || q.status === 'REJECTED') { keep.push(q); return; }
                    const r = reg.get(q.normalizedName);
                    if (r && !r.unrecognised) { closed++; return; }              // given a team in the register meanwhile
                    const a = { ...(q.qualysData || {}), normalizedName: q.normalizedName, inferredService: q.detectedService || q.qualysData?.inferredService };
                    const { suggestedOwner, ownershipSource } = ReconciliationEngine.suggestOwner(a, platformKeys);
                    if (suggestedOwner !== q.suggestedOwner || ownershipSource !== q.ownershipSource) { q.suggestedOwner = suggestedOwner; q.ownershipSource = ownershipSource; changed++; }
                    rechecked++; keep.push(q);
                });
                const orphans = App.queueOrphans(keep);
                orphans.forEach((r, i) => {
                    const a = { ...r, originalAssetName: r.originalName, inferredService: r.inferredService || (r.service !== 'Unclassified' ? r.service : '') };
                    const { suggestedOwner, ownershipSource } = ReconciliationEngine.suggestOwner(a, platformKeys);
                    keep.push({ id: `REQ-${Date.now()}-${i}`, normalizedName: r.normalizedName, originalName: r.originalName, ipAddress: r.ipv4Address, detectedService: a.inferredService || r.service,
                        suggestedOwner, ownershipSource, status: ReviewQueueService.STATES.PENDING, reason: 'Seen in the vulnerability report, not in the inventory (put back by Rebuild Queue)', qualysData: { ...a, suggestedOwner, ownershipSource } });
                });
                StorageService.save(StorageService.KEYS.REVIEW_QUEUE, keep);
                StorageService.toast(`Queue rebuilt: ${fmtNum(rechecked)} waiting item${rechecked === 1 ? '' : 's'} re-checked (${fmtNum(changed)} new suggestion${changed === 1 ? '' : 's'})${orphans.length ? `, ${fmtNum(orphans.length)} Unrecognised machine${orphans.length === 1 ? '' : 's'} put back` : ''}${closed ? `, ${fmtNum(closed)} closed (their machine now has a team)` : ''}`);
                this.renderReviewQueue();
                this.updateGlobalBadges();
            }

            renderReviewQueueAnalytics(queue) {
                const active = queue.filter(q => q.status === 'PENDING' || q.status === 'IN_REVIEW');
                const sources = { 'Platform Inventory': 0, 'Ownership Rule': 0, 'Service Inference': 0, 'Unknown': 0 };
                
                active.forEach(q => { 
                    const src = q.ownershipSource || 'Unknown';
                    if (sources[src] !== undefined) sources[src]++;
                    else sources['Unknown']++;
                });
                
                document.getElementById('review-analytics').innerHTML = `
                    <div class="bg-blue-50 border border-blue-200 p-3 rounded shadow-sm"><p class="text-[10px] uppercase font-semibold text-blue-700">Platform Inv Matches</p><p class="text-xl font-bold">${sources['Platform Inventory']}</p></div>
                    <div class="bg-indigo-50 border border-indigo-200 p-3 rounded shadow-sm"><p class="text-[10px] uppercase font-semibold text-indigo-700">Rule Matches</p><p class="text-xl font-bold">${sources['Ownership Rule']}</p></div>
                    <div class="bg-emerald-50 border border-emerald-200 p-3 rounded shadow-sm"><p class="text-[10px] uppercase font-semibold text-emerald-700">Service Inference</p><p class="text-xl font-bold">${sources['Service Inference']}</p></div>
                    <div class="bg-gray-50 border border-gray-200 p-3 rounded shadow-sm"><p class="text-[10px] uppercase font-semibold text-gray-700">Unknown</p><p class="text-xl font-bold">${sources['Unknown']}</p></div>
                `;
            }

            updateReviewFilters() {
                this.reviewState.filters = {
                    state: document.getElementById('review-filter-state').value,
                    owner: document.getElementById('review-filter-owner').value,
                    service: document.getElementById('review-filter-service').value,
                    search: document.getElementById('review-filter-search').value.toLowerCase()
                };
                this.renderReviewQueue();
            }

            toggleReviewSelection(id, isSelected) {
                if (isSelected) this.reviewState.selectedIds.add(id); else this.reviewState.selectedIds.delete(id);
                document.getElementById('review-selected-count').textContent = this.reviewState.selectedIds.size;
            }

            toggleSelectVisibleReviews() {
                const checked = document.getElementById('review-select-all-visible').checked;
                this.reviewState.visibleIds.forEach(id => checked ? this.reviewState.selectedIds.add(id) : this.reviewState.selectedIds.delete(id));
                this.renderReviewQueue();
            }

            clearReviewSelection() { this.reviewState.selectedIds.clear(); this.renderReviewQueue(); }

            // ⚖ Operating system: Qualys and Automox disagree (v4.9), at the top of the Review Queue.
            async renderOsConflicts() {
                const el = document.getElementById('os-conflicts'); if (!el) return;
                if (!Demo.api()) { el.innerHTML = ''; return; }
                const list = await OsCheck.list(); this._osConf = list || [];
                this.updateGlobalBadges();
                if (this.currentView !== 'review') return;
                if (!list) { el.innerHTML = ''; return; }
                this.accNote(OsCheck._osHidden);
                if (!list.length) { el.innerHTML = '<div class="bg-white border rounded-lg px-4 py-2 text-sm text-gray-700">✓ <strong>Operating systems:</strong> Qualys and Automox agree on every machine Automox manages (or the differences have been checked).</div>'; return; }
                const open = this._osOpen !== false, sev = (n) => fmtNum(n);
                const count = (k) => list.filter(x => x.kind === k).length;
                const rows = list.slice(0, this._osAll ? list.length : 25).map(x => { const [sym, word, help] = OsCheck.KIND[x.kind];
                    return `<tr class="align-top"><td class="px-3 py-2 font-medium whitespace-nowrap"><a href="#" class="text-blue-700 hover:underline" data-n="${esc(x.name)}" onclick="app.openAssetDetail(this.dataset.n); return false;">${esc(x.name)}</a><div class="text-[11px] text-gray-500">${esc(x.team)}</div>${x.acc ? RiskView.flag(x.acc, true) : ''}</td>
                        <td class="px-3 py-2 whitespace-nowrap" title="${esc(help)}">${sym} ${word}</td>
                        <td class="px-3 py-2 text-xs">${esc(x.qualys || '-')}</td><td class="px-3 py-2 text-xs">${esc(x.automox)}</td>
                        <td class="px-3 py-2 text-xs">${esc(x.used || '-')}${x.edited ? ' <span class="text-[10px] text-gray-500">✎ edited</span>' : ''}</td>
                        <td class="px-3 py-2 text-right whitespace-nowrap"><span class="write-only inline-flex gap-1">
                            <button data-n="${esc(x.name)}" onclick="app.osUseAutomox(this.dataset.n)" class="text-xs border border-blue-300 text-blue-800 rounded px-2 py-1 hover:bg-blue-50" title="Set the register's OS to Automox's (an OS edit: the End of Life Report and everything else use it)">Use Automox's</button>
                            <button data-n="${esc(x.name)}" onclick="app.osKeep(this.dataset.n)" class="text-xs border border-gray-300 rounded px-2 py-1 hover:bg-gray-50" title="Mark as checked; it comes back only if Qualys or Automox report something different">Keep current</button>
                            <button data-n="${esc(x.name)}" onclick="app.editAsset(this.dataset.n)" class="text-xs border border-gray-300 rounded px-2 py-1 hover:bg-gray-50">Edit</button></span></td></tr>`; }).join('');
                el.innerHTML = `<div class="bg-white rounded-lg shadow border-2 border-amber-300">
                    <button onclick="app._osOpen = !(app._osOpen !== false); app.renderOsConflicts()" aria-expanded="${open}" class="w-full text-left px-4 py-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                        <span class="font-semibold text-gray-900">⚖ Operating system: Qualys and Automox disagree</span>
                        <span class="text-sm text-gray-700">${sev(list.length)} machines · ✖ ${sev(count('differ'))} different system · ◐ ${sev(count('release'))} different release · ? ${sev(count('vague'))} Qualys could not tell</span>
                        <span class="ml-auto text-xs text-blue-700 underline">${open ? 'Hide ▾' : 'Show ▸'}</span></button>
                    ${open ? `<div class="border-t"><p class="px-4 py-2 text-xs text-gray-600">The OS decides end-of-life dates and which fixes apply, so each of these needs a decision. <strong>Use Automox's</strong> sets the register's OS (an OS edit, kept when Qualys later reports something else); <strong>Keep current</strong> marks it checked until either side changes. Machines Automox reports as Unknown are not listed.</p>
                    <div class="overflow-x-auto"><table class="w-full text-sm"><thead class="bg-gray-100 text-gray-600 text-xs uppercase"><tr><th class="px-3 py-2 text-left">Machine</th><th class="px-3 py-2 text-left">What differs</th><th class="px-3 py-2 text-left">Qualys says</th><th class="px-3 py-2 text-left">Automox says</th><th class="px-3 py-2 text-left">Register uses</th><th></th></tr></thead><tbody class="divide-y">${rows}</tbody></table></div>
                    ${list.length > 25 && !this._osAll ? `<div class="px-4 py-2 border-t text-xs"><button onclick="app._osAll = true; app.renderOsConflicts()" class="text-blue-700 underline">Show all ${sev(list.length)}</button></div>` : ''}</div>` : ''}</div>`;
            }
            osUseAutomox(name) {
                const x = (this._osConf || []).find(c => c.name === name); if (!x) return;
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER), r = reg.find(a => a.normalizedName === name); if (!r) return;
                Lifecycle.setOs(r, x.automox); delete r.osCheck;
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg); this.invalidateVulnData();
                StorageService.toast(`${name}: OS set to ${x.automox}`); this.renderOsConflicts();
            }
            osKeep(name) {
                const x = (this._osConf || []).find(c => c.name === name); if (!x) return;
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER), r = reg.find(a => a.normalizedName === name); if (!r) return;
                r.osCheck = { ax: x.automox, q: x.qualys, used: x.used, at: new Date().toISOString(), by: (this.me && this.me.user) || '' };
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                StorageService.toast(`${name}: marked as checked`); this.renderOsConflicts();
            }

            renderReviewQueue() {
                this.renderOsConflicts();
                const queue = ReviewQueueService.getQueue();
                { const el = document.getElementById('review-orphans'), o = App.queueOrphans(queue);       // v4.34
                  el.classList.toggle('hidden', !o.length);
                  el.innerHTML = o.length ? `<div class="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-950 flex flex-wrap items-center gap-3"><span>⚠ <strong>${fmtNum(o.length)} Unrecognised machine${o.length === 1 ? '' : 's'}</strong> in the register ${o.length === 1 ? 'has' : 'have'} no item in this queue, so nobody is asked to give ${o.length === 1 ? 'it' : 'them'} a team (an older Rebuild Queue dropped them).</span><button class="write-only underline font-semibold" onclick="app.rebuildQueue()">🔄 Rebuild Queue to put ${o.length === 1 ? 'it' : 'them'} back</button></div>` : ''; }
                this.renderReviewQueueAnalytics(queue);
                const filtered = queue.filter(q => {
                    const { state, owner, service, search } = this.reviewState.filters;
                    const o = q.suggestedOwner || 'Unknown';
                    return (state === 'ALL' || q.status === state) && (owner === 'ALL' || o === owner) && (service === 'ALL' || q.detectedService === service) && (!search || q.normalizedName.includes(search) || (q.ipAddress||'').includes(search));
                });
                this.reviewState.visibleIds = filtered.map(q => q.id);
                document.getElementById('review-selected-count').textContent = this.reviewState.selectedIds.size;
                const tbody = document.getElementById('review-queue-tbody');
                tbody.innerHTML = '';
                if(filtered.length === 0) return tbody.innerHTML = `<tr><td colspan="8" class="px-6 py-12 text-center text-gray-500">No assets match.</td></tr>`;
                const TL = OrgSettings.tiers();
                const tierSel = (id) => `<select id="tier-${id}" class="border text-sm px-2 py-1" title="Tier and HA side (optional)"><option value="0">not set</option>${TL.map((t, i) => ['A', 'B'].map(h => `<option value="${i + 1}${h}" title="Tier ${i + 1} · ${esc(t.name)}: ${esc(t.desc)} · HA side ${h}">Tier${i + 1}${h}</option>`).join('')).join('')}</select>`;
                const expSel = (id) => `<select id="exp-${id}" class="border text-sm px-2 py-1" title="Exposure (optional)">${['Unknown', 'Internal', 'DMZ', 'Internet Facing'].map(x => `<option>${x}</option>`).join('')}</select>`;
                
                // Using DocumentFragment to prevent browser thrashing on 1000+ rows
                const frag = document.createDocumentFragment();
                filtered.forEach(item => {
                    const isChecked = this.reviewState.selectedIds.has(item.id);
                    const tr = document.createElement('tr');
                    tr.className = `cursor-pointer ${isChecked ? 'bg-blue-50/60' : 'hover:bg-gray-50'}`;
                    tr.innerHTML = `
                        <td class="px-4 py-2 text-center"><input type="checkbox" value="${item.id}" ${isChecked ? 'checked' : ''} onchange="app.toggleReviewSelection('${item.id}', this.checked); this.closest('tr').classList.toggle('bg-blue-50/60', this.checked)"></td>
                        <td class="px-4 py-2"><div class="font-medium">${item.normalizedName}</div><div class="text-xs text-gray-500">${item.ipAddress || 'No IP'}</div></td>
                        <td class="px-4 py-2" onclick="event.stopPropagation()"><select id="own-${item.id}" class="border text-sm px-2 py-1">${[...OrgSettings.teams(), 'Unknown'].map(t => `<option value="${esc(t)}" ${item.suggestedOwner === t ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select><div class="text-[10px] text-gray-400">Src: ${item.ownershipSource||'Unknown'}</div></td>
                        <td class="px-4 py-2"><select id="svc-${item.id}" class="border text-sm px-2 py-1 max-w-[11rem]" title="Service (from the list in Organisation setup)">${OrgSettings.serviceOptions(item.detectedService)}</select></td>
                        <td class="px-4 py-2" onclick="event.stopPropagation()">${tierSel(item.id)}</td>
                        <td class="px-4 py-2" onclick="event.stopPropagation()">${expSel(item.id)}</td>
                        <td class="px-4 py-2 text-xs">${item.status}</td>
                        <td class="px-4 py-2 text-right"><button onclick="event.stopPropagation(); app.approveQueueItem('${item.id}')" class="text-blue-700 bg-blue-100 px-3 py-1 rounded text-xs">Approve</button></td>
                    `;
                    tr.onclick = () => { const cb = tr.querySelector('input'); cb.checked = !cb.checked; this.toggleReviewSelection(item.id, cb.checked); tr.classList.toggle('bg-blue-50/60', cb.checked); };
                    frag.appendChild(tr);
                });
                tbody.appendChild(frag);
            }

            promptBulkAction(action, owner) {
                if (this.reviewState.selectedIds.size === 0) return alert("Select an asset.");
                this.reviewState.pendingAction = { action, owner };
                document.getElementById('bulk-confirm-count').textContent = this.reviewState.selectedIds.size;
                document.getElementById('bulk-confirm-action').textContent = action;
                document.getElementById('bulk-confirm-owner').textContent = owner || 'N/A';
                document.getElementById('bulk-confirm-classify').classList.toggle('hidden', action !== 'APPROVE');
                document.getElementById('bulk-confirm-tier').value = '0'; document.getElementById('bulk-confirm-exposure').value = 'Unknown';
                document.getElementById('modal-bulk-confirm').classList.remove('hidden');
            }

            executeBulkAction() {
                const { action, owner } = this.reviewState.pendingAction;
                const queue = ReviewQueueService.getQueue();
                const items = queue.filter(q => this.reviewState.selectedIds.has(q.id));
                const tv = document.getElementById('bulk-confirm-tier').value, tier = tv === '0' ? 0 : tv, exposure = document.getElementById('bulk-confirm-exposure').value;
                const res = items.map(i => ({ id: i.id, finalOwner: owner || 'Unknown', finalService: i.detectedService, finalTier: action === 'APPROVE' ? tier : 0, finalExposure: action === 'APPROVE' ? exposure : '' }));
                ReviewQueueService.resolveBulk(res, action === 'APPROVE' ? 'APPROVED' : 'REJECTED');
                this.reviewState.selectedIds.clear();
                this.closeModals();
                this.updateGlobalBadges();
                this.renderReviewQueue();
                document.getElementById('bulk-rep-processed').textContent = items.length;
                document.getElementById('bulk-rep-remaining').textContent = ReviewQueueService.getQueue().filter(q => q.status === 'PENDING').length;
                document.getElementById('modal-bulk-report').classList.remove('hidden');
            }

            closeModals() { document.querySelectorAll('[id^="modal-"]').forEach(m => m.classList.add('hidden')); }

            // ------------------------------------------
            // Accounts (server mode): sign-out, password, users, history
            // ------------------------------------------

            async api(path, method = 'GET', body) {
                const r = await fetch('api/' + path, { method, headers: body !== undefined ? { 'Content-Type': 'application/json' } : {}, body: body !== undefined ? JSON.stringify(body) : undefined });
                let j = null; try { j = await r.json(); } catch (e) { /* no body */ }
                if (!r.ok) throw new Error((j && (j.detail || j.error)) || ('The server answered ' + r.status));
                return j;
            }

            initAccount() {
                const me = StorageService.me;
                if (!me) return;
                document.getElementById('last-sync-label').textContent = 'Shared database';
                if (me.open) document.getElementById('setup-banner').classList.remove('hidden');
                else {
                    document.getElementById('account-name').textContent = me.user;
                    document.getElementById('account-role').textContent = me.role;
                    document.getElementById('account-box').classList.remove('hidden');
                }
                if (me.mustChange) this.openPasswordDialog(true);
            }

            async signOut() { try { await this.api('logout', 'POST'); } catch (e) { /* fine */ } location.reload(); }

            openPasswordDialog(forced) {
                this.closeModals();
                ['pw-current', 'pw-new', 'pw-new2'].forEach(id => { document.getElementById(id).value = ''; });
                document.getElementById('pw-err').classList.add('hidden');
                document.getElementById('pw-note').classList.toggle('hidden', !forced);
                document.getElementById('pw-cancel').classList.toggle('hidden', !!forced);
                document.getElementById('modal-password').classList.remove('hidden');
            }

            async submitPassword() {
                const err = document.getElementById('pw-err'), v = (id) => document.getElementById(id).value;
                const fail = (m) => { err.textContent = m; err.classList.remove('hidden'); };
                if (v('pw-new') !== v('pw-new2')) return fail('The two new passwords differ');
                try {
                    await this.api('me/password', 'POST', { current: v('pw-current'), new: v('pw-new') });
                    const wasForced = StorageService.me.mustChange;
                    StorageService.me.mustChange = false;
                    this.closeModals();
                    if (wasForced) { location.reload(); return; }
                    StorageService.toast('Password changed');
                } catch (e) { fail(e.message); }
            }

            async renderUsers() {
                const body = document.getElementById('users-body'), me = StorageService.me || {};
                if (me.open) { document.getElementById('nu-role').value = 'admin'; document.getElementById('nu-must').checked = false; }
                try {
                    const users = await this.api('users');
                    const fmt = (t) => t ? new Date(t + 'Z').toLocaleString('en-GB') : 'never';
                    body.innerHTML = users.length ? users.map(u => {
                        const self = u.username === me.user, n = esc(u.username);
                        const status = u.disabled ? '<span class="text-gray-500">Disabled</span>' : u.locked ? '<span class="text-red-600 font-semibold">Locked</span>' : '<span class="text-emerald-700">Active</span>' + (u.mustChange ? ' <span class="text-xs text-amber-700">(must change password)</span>' : '');
                        const sel = `<select ${self ? 'disabled title="You cannot change your own role"' : ''} onchange="app.setUserRole('${n}', this.value)" class="border rounded px-1 py-1">` + ['viewer', 'editor', 'admin'].map(r => `<option value="${r}" ${u.role === r ? 'selected' : ''}>${r}</option>`).join('') + '</select>';
                        const btn = (label, fn, cls = '') => `<button onclick="${fn}" class="px-2 py-1 border rounded text-xs hover:bg-gray-50 ${cls}">${label}</button>`;
                        return `<tr class="border-t"><td class="px-4 py-2 font-medium">${n}${self ? ' <span class="text-xs text-gray-400">(you)</span>' : ''}</td><td class="px-4 py-2">${sel}</td><td class="px-4 py-2">${status}</td><td class="px-4 py-2 text-gray-600">${fmt(u.lastLogin)}</td>`
                            + `<td class="px-4 py-2 space-x-1">${btn('Reset password', `app.openUserPw('${n}')`)}${u.locked ? btn('Unlock', `app.userPatch('${n}', {unlock:true})`) : ''}${self ? '' : btn(u.disabled ? 'Enable' : 'Disable', `app.userPatch('${n}', {disabled:${!u.disabled}})`) + btn('Delete', `app.deleteUser('${n}')`, 'text-red-700')}</td></tr>`;
                    }).join('') : '<tr><td colspan="5" class="px-4 py-6 text-center text-gray-500">No users yet. Create the first one above: it becomes the administrator and you are signed in as them.</td></tr>';
                } catch (e) { body.innerHTML = `<tr><td colspan="5" class="px-4 py-6 text-red-600">${esc(e.message)}</td></tr>`; }
            }

            async addUser() {
                const err = document.getElementById('nu-err'), v = (id) => document.getElementById(id).value;
                err.classList.add('hidden');
                try {
                    const r = await this.api('users', 'POST', { username: v('nu-name').trim(), password: v('nu-pass'), role: v('nu-role'), mustChange: document.getElementById('nu-must').checked });
                    if (r.firstUser) { location.reload(); return; }
                    document.getElementById('nu-name').value = ''; document.getElementById('nu-pass').value = '';
                    this.renderUsers();
                } catch (e) { err.textContent = e.message; err.classList.remove('hidden'); }
            }

            async userPatch(name, patch) {
                try { await this.api('users/' + encodeURIComponent(name), 'PATCH', patch); } catch (e) { alert(e.message); }
                this.renderUsers();
            }
            setUserRole(name, role) { this.userPatch(name, { role }); }

            async deleteUser(name) {
                if (!confirm('Delete the user ' + name + '? They are signed out at once. Their past changes stay in the history.')) return;
                try { await this.api('users/' + encodeURIComponent(name), 'DELETE'); } catch (e) { alert(e.message); }
                this.renderUsers();
            }

            openUserPw(name) {
                this.closeModals();
                this._pwUser = name;
                document.getElementById('up-name').textContent = name;
                document.getElementById('up-pass').value = '';
                document.getElementById('up-must').checked = true;
                document.getElementById('up-err').classList.add('hidden');
                document.getElementById('modal-userpw').classList.remove('hidden');
            }

            async submitUserPw() {
                const err = document.getElementById('up-err');
                try {
                    await this.api('users/' + encodeURIComponent(this._pwUser), 'PATCH', { password: document.getElementById('up-pass').value, mustChange: document.getElementById('up-must').checked });
                    this.closeModals(); StorageService.toast('Password reset for ' + this._pwUser); this.renderUsers();
                } catch (e) { err.textContent = e.message; err.classList.remove('hidden'); }
            }

            setHistoryTab(tab) { this.histTab = tab; this.renderHistory(); }

            async renderHistory() {
                const tab = this.histTab === 'activity' && (StorageService.me || {}).role === 'admin' ? 'activity' : 'data';
                const on = 'px-3 py-1.5 rounded border bg-slate-800 text-white', off = 'px-3 py-1.5 rounded border bg-white';
                document.getElementById('hist-tab-data').className = tab === 'data' ? on : off;
                document.getElementById('hist-tab-activity').className = 'admin-only ' + (tab === 'activity' ? on : off);
                document.getElementById('hist-filters').classList.toggle('hidden', tab === 'activity');
                const head = document.getElementById('hist-head'), body = document.getElementById('hist-body');
                const when = (t) => new Date(t + 'Z').toLocaleString('en-GB');
                const COLL = { gov_asset_register: 'Register', gov_risk_acceptances: 'Risk acceptance', gov_remediation: 'Remediation task' };
                try {
                    if (tab === 'activity') {
                        const rows = await this.api('audit?limit=300');
                        head.innerHTML = '<tr><th class="px-4 py-2">When</th><th class="px-4 py-2">Who</th><th class="px-4 py-2">What</th><th class="px-4 py-2">Detail</th></tr>';
                        body.innerHTML = rows.map(r => `<tr class="border-t"><td class="px-4 py-2 whitespace-nowrap">${when(r.at)}</td><td class="px-4 py-2">${esc(r.user)}</td><td class="px-4 py-2">${esc(r.action)}</td><td class="px-4 py-2 text-gray-600">${esc(r.detail)}</td></tr>`).join('') || '<tr><td colspan="4" class="px-4 py-6 text-center text-gray-500">Nothing yet</td></tr>';
                        return;
                    }
                    const q = new URLSearchParams({ record: document.getElementById('hist-record').value.trim(), user: document.getElementById('hist-user').value.trim(), collection: document.getElementById('hist-coll').value, limit: 300 });
                    const rows = await this.api('history?' + q);
                    head.innerHTML = '<tr><th class="px-4 py-2">When</th><th class="px-4 py-2">Who</th><th class="px-4 py-2">Kind</th><th class="px-4 py-2">Record</th><th class="px-4 py-2">What changed</th></tr>';
                    body.innerHTML = rows.map(r => {
                        let what = '';
                        if (r.action === 'add') what = 'Added';
                        else if (r.action === 'remove') what = 'Removed';
                        else if (r.action === 'bulk') what = `Bulk change: ${r.changes.add} added, ${r.changes.change} changed, ${r.changes.remove} removed`;
                        else what = Object.entries(r.changes || {}).map(([f, c]) => `<div><span class="font-mono text-xs">${esc(f)}</span>: <span class="text-gray-500">${esc(c.from ?? '')}</span> → <b>${esc(c.to ?? '')}</b></div>`).join('');
                        return `<tr class="border-t align-top"><td class="px-4 py-2 whitespace-nowrap">${when(r.at)}</td><td class="px-4 py-2">${esc(r.user)}</td><td class="px-4 py-2">${esc(COLL[r.collection] || r.collection)}</td><td class="px-4 py-2 font-medium">${esc(r.record)}</td><td class="px-4 py-2">${what}</td></tr>`;
                    }).join('') || '<tr><td colspan="5" class="px-4 py-6 text-center text-gray-500">No recorded changes match</td></tr>';
                } catch (e) { body.innerHTML = `<tr><td class="px-4 py-6 text-red-600">${esc(e.message)}</td></tr>`; }
            }

            editAsset(name) {
                const all = StorageService.peek(StorageService.KEYS.ASSET_REGISTER), low = String(name || '').toLowerCase();
                const r = all.find(x => x.normalizedName === name) || all.find(x => String(x.originalName || '').toLowerCase() === low);
                if(!r) return;
                name = r.normalizedName; this._editOwner = r.owner;
                this.registerState.editingAsset = name;
                document.getElementById('edit-asset-name').textContent = name;
                const set = (id, val, fallback) => { const el = document.getElementById(id); el.value = val || fallback; if (el.tagName === 'SELECT' && el.value !== (val || fallback)) el.value = fallback; };
                set('edit-asset-owner', r.owner, 'Unknown');
                set('edit-asset-status', r.status, 'Approved');
                set('edit-asset-env', r.environment, 'Production');
                { const el = document.getElementById('edit-asset-service'); el.innerHTML = OrgSettings.serviceOptions(r.service, { admin: this.isAdmin() }); el.value = (r.service && String(r.service).trim()) || 'Unclassified'; el.dataset.cur = el.value; }
                set('edit-asset-exposure', r.exposure, 'Unknown');
                document.getElementById('edit-asset-criticality').value = StatusEngine.tierCode(r) || '0';
                document.getElementById('edit-asset-patchna').checked = !!r.patchNA;
                { const h = StatusEngine.acsHint(r, (StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).find(x => x.name === r.normalizedName));
                  document.getElementById('edit-asset-tier-note').innerHTML = (r.tierBy || r.tierAt ? `Set${r.tierBy ? ' by ' + esc(r.tierBy) : ''}${r.tierAt ? ' on ' + esc(String(r.tierAt).slice(0, 10)) : ''}. ` : '')
                      + `Qualys criticality: ${h || 'none'} (a hint only: it follows Qualys tags).${r.criticality && r.criticality !== 'Medium' ? ` Old criticality: <strong>${esc(r.criticality)}</strong>.` : ''}`; }
                document.getElementById('edit-asset-os').value = r.os || '';
                document.getElementById('edit-asset-os').dataset.orig = r.os || '';
                { const el = document.getElementById('edit-asset-mitigations'), cur = r.mitigations || [];
                  el.innerHTML = RiskModel.settings().mitigations.map(m => `<label class="inline-flex items-center gap-1.5 text-xs"><input type="checkbox" value="${esc(m)}" ${cur.includes(m) ? 'checked' : ''}> ${esc(m)}</label>`).join(''); }
                document.getElementById('edit-asset-os-note').innerHTML = r.osOverride
                    ? `Edited here; Qualys reports <strong>${esc(r.qualysOs || '-')}</strong>.${r.osOverrideCheck ? ' <span class="text-amber-800 font-semibold">⚠ Qualys changed its value since the edit: check it.</span>' : ''} Imports keep your value. Empty the field to use Qualys again.`
                    : 'From Qualys. Change it if Qualys detected the wrong OS: imports will then keep your value.';
                document.getElementById('modal-edit-asset').classList.remove('hidden');
            }

            saveAssetEdit() {
                PerfLog.begin('action: machine edit saved');
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                const idx = reg.findIndex(r => r.normalizedName === this.registerState.editingAsset);
                if (idx > -1) {
                    const ownNew = document.getElementById('edit-asset-owner').value;
                    if (ownNew !== reg[idx].owner) { reg[idx].ownerAt = new Date().toISOString(); reg[idx].ownerBy = RemediationService.me(); }      // v4.29: shown in tasks it left
                    reg[idx].owner = ownNew;
                    reg[idx].service = document.getElementById('edit-asset-service').value;
                    App.setStatus(reg[idx], document.getElementById('edit-asset-status').value);
                    reg[idx].environment = document.getElementById('edit-asset-env').value;
                    reg[idx].exposure = document.getElementById('edit-asset-exposure').value;
                    StatusEngine.setTier(reg[idx], document.getElementById('edit-asset-criticality').value);
                    if (document.getElementById('edit-asset-patchna').checked) reg[idx].patchNA = true; else delete reg[idx].patchNA;
                    const mits = [...document.querySelectorAll('#edit-asset-mitigations input:checked')].map(el => el.value);
                    if (mits.length) reg[idx].mitigations = mits; else delete reg[idx].mitigations;
                    const osEl = document.getElementById('edit-asset-os'), osNew = osEl.value.trim();
                    if (osNew !== (osEl.dataset.orig || '').trim() || (!osNew && reg[idx].osOverride)) Lifecycle.setOs(reg[idx], osNew);
                    else if (reg[idx].osOverrideCheck) delete reg[idx].osOverrideCheck;      // saved again = checked
                    this.invalidateVulnData();
                    StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                    this.closeModals();
                    const r = reg[idx]; StorageService.toast(`Saved ${r.originalName || r.normalizedName}${r.owner !== this._editOwner ? ': team now ' + r.owner : ''}`);
                    // v4.21: the page you edited from shows the change at once (the machine moves to its new team)
                    this._status = null; this._cve = null; this.vulnData = null; this._staleC = null;
                    if (this.currentView === 'register') this.renderRegister();
                    else if (this.currentView === 'inspect') this.renderInspect();
                    else this.switchView(this.currentView || 'dashboard');
                    if (this._tkReturn) { const d = this._tkReturn; this._tkReturn = null; this.openTask(d.t.id, d); }
                }
            }

            promptDeleteAsset(name) {
                this.registerState.deletingAsset = name;
                document.getElementById('delete-confirm-name').textContent = name;
                document.getElementById('modal-delete-confirm').classList.remove('hidden');
            }

            executeDeleteAsset() {
                let reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER).filter(r => r.normalizedName !== this.registerState.deletingAsset);
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                this.renderRegister(); this.closeModals();
            }

            approveQueueItem(id) {
                const o = document.getElementById(`own-${id}`).value;
                const tv = (document.getElementById(`tier-${id}`) || {}).value || '0', t = tv === '0' ? 0 : tv, x = (document.getElementById(`exp-${id}`) || {}).value || 'Unknown';
                const q = ReviewQueueService.getQueue().find(x => x.id === id);
                const sv = (document.getElementById(`svc-${id}`) || {}).value || q.detectedService;
                ReviewQueueService.resolveBulk([{ id, finalOwner: o, finalService: sv, finalTier: t, finalExposure: x }], 'APPROVED');
                this.updateGlobalBadges(); this.renderReviewQueue();
            }

            renderRegister() {
                this.populateRegisterServices();
                this._regSums = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(x => [x.name, x]));
                const filtered = this.getRegisterFilteredAssets();
                const all = StorageService.peek(StorageService.KEYS.ASSET_REGISTER);
                const tbody = document.getElementById('register-tbody');
                // A new search or filter starts again at the first page; "show more" raises the limit.
                const sig = ['register-search', 'reg-f-field', 'reg-f-owner', 'reg-f-service', 'reg-f-env', 'reg-f-status', 'reg-f-exposure', 'reg-f-crit', 'register-filter-risk', 'reg-f-ax'].map(id => document.getElementById(id).value).join('\u0001');
                if (sig !== this.registerState.sig) { this.registerState.sig = sig; this.registerState.shown = 200; }
                const shown = Math.min(filtered.length, this.registerState.shown);
                { const t = document.getElementById('register-table'); if (t) t.dataset.partial = shown < filtered.length ? '1' : ''; }     // v4.21 sorting
                document.getElementById('reg-count').textContent = shown < filtered.length
                    ? `Showing the first ${fmtNum(shown)} of ${fmtNum(filtered.length)} matching (${fmtNum(all.length)} assets in total)`
                    : `Showing ${fmtNum(filtered.length)} of ${fmtNum(all.length)} assets`;
                this.updateBulkBar(filtered);
                this.regMissOptions(); this.renderStaleBanner(filtered);

                // One string, one DOM update: building the table with "innerHTML +=" re-parsed everything already drawn on every row.
                const rows = [];
                for (let i = 0; i < shown; i++) {
                    const r = filtered[i];
                    const isSelected = this.registerState.selectedAssets.has(r.normalizedName);
                    const rs = r.riskStatus || 'Open';
                    let rsBadge = rs === 'Open' ? 'bg-red-100 text-red-800' : (rs === 'Risk Accepted' ? 'bg-amber-100 text-amber-800' : (rs === 'Resolved' ? 'bg-green-100 text-green-800' : 'bg-blue-100 text-blue-800'));
                    rows.push(`
                        <tr class="cursor-pointer ${isSelected ? 'bg-blue-50/60' : 'hover:bg-gray-50'}" data-n="${esc(r.normalizedName)}" onclick="app.openAssetDetail(this.dataset.n)">
                            <td class="px-6 py-2 text-center" onclick="event.stopPropagation()"><input type="checkbox" value="${r.normalizedName}" ${isSelected ? 'checked' : ''} onchange="app.toggleRegisterAsset(this.value, this.checked)" class="rounded border-gray-300"></td>
                            <td class="px-6 py-2 font-medium text-gray-800">${esc(r.normalizedName)}${App.penHTML(r.normalizedName)}${AssetNotes.count(r.normalizedName) ? AssetNotes.icon(AssetNotes.count(r.normalizedName), AssetNotes.count(r.normalizedName) + ' comment(s) on this machine: click to read', `app.openNotes(${JSON.stringify(r.normalizedName).replace(/"/g, '&quot;')})`) : ''}${r.osOverride ? ' ' + Lifecycle.editedBadge(r) : ''}${this.registerMatched?.has(r.normalizedName) ? ` <span class="text-[10px] font-normal text-gray-400" title="The search matched this field, not the name">matched: ${esc(this.registerMatched.get(r.normalizedName).join(', ').toLowerCase())}</span>` : ''}${r.unrecognised ? ' <span class="bg-purple-100 text-purple-800 text-[10px] uppercase font-bold px-1.5 py-0.5 rounded" title="Seen in the vulnerability report, not in the inventory. Waiting for an owner in the Review Queue">⚑ Unrecognised</span>' : ''}</td>
                            <td class="px-6 py-2">${esc(r.owner)}</td>
                            <td class="px-6 py-2">${esc(r.service)}</td>
                            ${Lifecycle.osCell(r, 'px-6 py-2')}
                            <td class="px-6 py-2">${esc(r.environment)}</td>
                            <td class="px-6 py-2">${this.regStatusCell(r)}</td>
                            <td class="px-6 py-2">${esc(r.exposure || 'Unknown')}</td>
                            <td class="px-6 py-2">${StatusEngine.tierCell(r, this._regSums?.get(r.normalizedName))}</td>
                            <td class="px-6 py-2"><span class="${rsBadge} text-[10px] uppercase font-bold px-2 py-0.5 rounded shadow-sm">${rs}</span></td>
                            <td class="px-6 py-2 text-right" onclick="event.stopPropagation()">
                                <button onclick="app.openRiskModal(['${r.normalizedName}'], 'register')" class="text-amber-600 px-2 text-xs font-semibold hover:underline">Accept risk</button>
                                <button onclick="app.editAsset('${r.normalizedName}')" class="text-blue-600 px-2 text-xs hover:underline">Edit</button>
                                <button onclick="app.promptDeleteAsset('${r.normalizedName}')" class="text-red-600 px-2 text-xs hover:underline">Del</button>
                            </td>
                        </tr>`);
                }
                if (shown < filtered.length) {
                    const rest = filtered.length - shown;
                    rows.push(`<tr><td colspan="11" class="px-6 py-3 text-center text-sm bg-gray-50"><button onclick="app.registerShowMore(200)" class="text-blue-600 font-semibold hover:underline mr-4">Show 200 more</button><button onclick="app.registerShowMore(1e9)" class="text-blue-600 hover:underline">Show all ${fmtNum(rest)} remaining</button></td></tr>`);
                }
                tbody.innerHTML = rows.join('');
            }

            // v4.33 Data sources that should see a machine, each saying plainly when it has stopped: "Qualys missing",
            // "Automox missing", "Qualys + Automox missing". A source counts only where it is expected (Automox: teams it
            // patches, not machines marked as unable to take an agent). To add a source (another API), add an entry here: its
            // label, filter, marker text, Data Health row and retire warning follow. expect(r) = true, or why it is not expected;
            // seen(r) = { t: last time it saw the machine (ms, 0 = never), none: why it cannot (e.g. no agent) }.
            sources() {
                const S = StatusEngine.settings();
                const sd = StorageService.peek(StorageService.KEYS.SCAN_DATES), scans = (sd && !Array.isArray(sd)) ? sd : {};
                const axOn = AutomoxService.on() && (AutomoxService.status ? !!AutomoxService.status.configured : !this._nsAxTried);    // status not known yet: load it once
                const m = axOn && AutomoxService.data ? AutomoxService.match() : null;
                const auto = new Set((S.automoxTeams || []).map(x => String(x).toLowerCase()));
                return [
                    { id: 'qualys', label: 'Qualys', noun: 'scan', days: +S.scanStaleDays || 30, setting: 'Scan too old after', ready: true,
                      fix: 'fix its Qualys agent or why the scan misses it',
                      expect: () => true,
                      seen: (r) => ({ t: StatusEngine.time(scans[r.normalizedName] || r.lastScan) }) },
                    { id: 'automox', label: 'Automox', noun: 'check-in', days: +S.agentStaleDays || 7, setting: 'Agent stale after', ready: !!m, pending: axOn && !m && !this._nsAxTried,
                      fix: 'fix or install its Automox agent',
                      expect: (r) => r.patchNA ? 'cannot take an agent' : auto.has(StatusEngine.teamOf(r).toLowerCase()) ? true : 'team not patched by Automox',
                      seen: (r) => { const x = m.byAsset.get(r.normalizedName), dev = x ? x.dev : AutomoxService.findDev(r); return dev ? { t: AutomoxService.time(dev.lastSeen) } : { t: 0, none: 'no agent' }; } }
                ];
            }
            // Machines some expected source has not seen within its days. Entry: { miss: [source ids], all: every expected source
            // missing, by: { id: { exp, why, t, none, miss } } }. A source that has never seen a machine counts only once the
            // register record is that old (new machines wait). Retired and Unrecognised machines are left out. Cached per data change.
            stale() {
                const now = Demo.now(), all = this.sources(), srcs = all.filter(x => x.ready);
                const key = [StorageService.rev, Math.floor(now / 36e5), ...all.map(x => `${x.id}:${x.ready ? 1 : 0}:${x.days}`), JSON.stringify(StatusEngine.settings().automoxTeams || [])].join('|');
                if (this._staleC && this._staleC.key === key) return this._staleC.v;
                const list = new Map(), counts = { ALL: 0 };
                srcs.forEach(x => { counts[x.id] = 0; });
                StorageService.live().forEach(r => {
                    if (r.unrecognised) return;
                    const e = this.missFor(r, srcs, now);
                    if (!e.miss.length) return;
                    e.miss.forEach(id => counts[id]++);
                    if (e.all) counts.ALL++;
                    list.set(r.normalizedName, e);
                });
                const v = { list, srcs, counts, axPending: all.some(x => x.pending) };
                this._staleC = { key, v };
                return v;
            }
            // One machine against each ready source: { miss: [ids], all, by: { id: { exp, why, t, none, miss } } } (miss may be empty)
            missFor(r, srcs = this.sources().filter(x => x.ready), now = Demo.now()) {
                const by = {}, miss = []; let exp = 0;
                for (const x of srcs) {
                    const e = x.expect(r);
                    if (e !== true) { by[x.id] = { exp: false, why: e }; continue; }
                    exp++;
                    const v = x.seen(r), cut = now - x.days * 864e5;
                    const gone = v.t ? v.t < cut : StatusEngine.time(r.lastSeen) < cut;
                    by[x.id] = { exp: true, t: v.t, none: v.none || '', miss: gone };
                    if (gone) miss.push(x.id);
                }
                return { miss, all: !!miss.length && miss.length === exp, by };
            }
            // v4.40 Seen by, for Review Queue items (the new-look site's step 2): the same data sources as everywhere else. The machine
            // has no team yet, so the suggested team decides whether Automox should see it. Built from the register record (Unrecognised
            // machines are in it) or the item's own data. by: item id -> missFor entry; open items only.
            queueSeen(queue = ReviewQueueService.getQueue()) {
                const all = this.sources(), srcs = all.filter(x => x.ready), now = Demo.now(), pending = all.some(x => x.pending);
                if (pending) this.staleLoadAx();
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const by = new Map();
                queue.forEach(q => {
                    if (q.status === 'APPROVED' || q.status === 'REJECTED') return;
                    const base = reg.get(q.normalizedName) || { ...(q.qualysData || {}), normalizedName: q.normalizedName, ipv4Address: q.ipAddress || q.qualysData?.ipv4Address, originalName: q.originalName };
                    by.set(q.id, this.missFor({ ...base, owner: q.suggestedOwner || 'Unknown', unrecognised: false }, srcs, now));
                });
                return { by, srcs, pending };
            }
            staleLoadAx() {
                if (this._regAxLoading) return;
                this._regAxLoading = true; this._nsAxTried = true;
                AutomoxService.ensure().catch(e => StorageService.toast(e.message)).finally(() => { this._regAxLoading = false; this._staleC = null;
                    if (this.currentView === 'register') this.renderRegister(); else if (this.currentView === 'health') this.renderHealthGaps(StorageService.live()); else this.restale(); });
            }
            // Redraw the markers (Automox arrived, or a machine was retired): drop them and decorate again.
            restale() { document.querySelectorAll('main .stale-m').forEach(b => b.remove()); document.querySelectorAll('main [data-stale]').forEach(e => delete e.dataset.stale); this.decorate(); }
            srcOf(id) { return this.sources().find(x => x.id === id) || { id, label: id, noun: 'check', days: 0 }; }
            // "Qualys + Automox missing"
            missLabel(x) { return x.miss.map(id => this.srcOf(id).label).join(' + ') + ' missing'; }
            // One line per source: "Qualys last scan 84 d ago", "Automox: no agent", "Automox: not expected (team not patched by Automox)"
            srcLine(id, v, short = false) {
                const x = this.srcOf(id), d = (t) => { const n = Math.floor((Demo.now() - t) / 864e5); return n < 1 ? 'today' : fmtNum(n) + (short ? ' d' : ' days') + ' ago'; };
                if (!v.exp) return `${x.label}: not expected (${v.why})`;
                if (v.none) return `${x.label}: ${v.none}`;
                if (!v.t) return `${x.label}: never seen`;
                return short ? `${x.label}: ${d(v.t)}${v.miss ? '' : ' ✓'}` : `${x.label} last ${x.noun} ${d(v.t)}${v.miss ? '' : ' ✓'}`;
            }
            missLines(x, short = false) { return Object.entries(x.by).map(([id, v]) => this.srcLine(id, v, short)); }
            missText(x) { return `${this.missLabel(x)}: ${this.missLines(x).join(' · ')}`; }
            // What to do: nothing that should see it has = probably decommissioned; otherwise fix the missing source(s).
            missAdvice(x) {
                if (x.all) return 'Nothing that should see it has: probably decommissioned. Retire it if it has gone.';
                const seen = Object.entries(x.by).filter(([, v]) => v.exp && !v.miss).map(([id]) => this.srcOf(id).label);
                return `${seen.join(' and ')} still ${seen.length === 1 ? 'sees' : 'see'} it, so it is probably running: ${x.miss.map(id => this.srcOf(id).fix).join('; ')}. If it really has gone, retire it.`;
            }
            // The small marker next to a machine name (word drawn by CSS: see .stale-m)
            staleBadge(name, x = this.stale().list.get(name)) {
                if (!x) return '';
                return `<span class="stale-m ml-1 inline-block whitespace-nowrap rounded border ${x.all ? 'border-gray-500 bg-gray-100 text-gray-800' : 'border-amber-400 bg-amber-50 text-amber-900'} px-1 text-[10px] font-semibold print-hide" data-l="${esc(this.missLabel(x))}" title="${esc(this.missText(x) + '. ' + this.missAdvice(x))}">${x.all ? '🕳' : '⏳'}</span>`;
            }
            regStatusCell(r) {
                if (r.status === 'Retired') {
                    const when = r.retiredAt ? new Date(r.retiredAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '';
                    return `<span class="font-semibold text-gray-600">⊘ Retired</span>${when || r.retiredBy ? `<div class="text-[10px] text-gray-500">${esc(when)}${r.retiredBy ? ' by ' + esc(r.retiredBy) : ''}</div>` : ''}`;
                }
                const x = this._stale?.list.get(r.normalizedName);
                if (!x) return esc(r.status || 'Approved');
                return esc(r.status || 'Approved') + `<div class="text-[10px] font-semibold leading-tight min-w-[7rem] ${x.all ? 'text-gray-800' : 'text-amber-800'}" title="${esc(this.missText(x) + '. ' + this.missAdvice(x))}">${x.all ? '🕳' : '⏳'} ${esc(this.missLabel(x))}</div>`
                    + this.missLines(x, true).map(l => `<div class="text-[10px] text-gray-500 leading-tight">${esc(l.replace(/: not expected \(.*\)$/, ': not expected'))}</div>`).join('');
            }
            // Register Status filter: one "… missing" choice per source, plus every expected source missing (follows sources())
            regMissOptions() {
                const sel = document.getElementById('reg-f-status'); if (!sel) return;
                const st = this.stale(), want = [...st.srcs.map(x => ['MISS:' + x.id, `⏳ ${x.label} missing`]), ['MISS:ALL', '🕳 All sources missing']];
                const sig = want.map(w => w[0]).join(); if (sel.dataset.miss === sig) return;
                const cur = sel.value; sel.querySelectorAll('option[value^="MISS:"]').forEach(o => o.remove());
                want.forEach(([v, l]) => sel.insertAdjacentHTML('beforeend', `<option value="${v}">${esc(l)}</option>`));
                sel.dataset.miss = sig; if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
            }
            renderStaleBanner(filtered) {
                const el = document.getElementById('reg-stale'), st = this._stale; if (!el || !st) return;
                const f = document.getElementById('reg-f-status').value, on = f.startsWith('MISS:'), ow = document.getElementById('reg-f-owner').value;
                if (st.axPending) this.staleLoadAx();          // Automox still loading: it draws again when loaded
                const mine = ow === 'ALL' ? [...st.list.values()] : StorageService.live().filter(r => st.list.has(r.normalizedName) && (r.owner || 'Unknown') === ow).map(r => st.list.get(r.normalizedName));
                if ((!mine.length || st.axPending) && !on) { el.classList.add('hidden'); el.innerHTML = ''; return; }
                el.classList.remove('hidden');
                const cnt = (id) => id === 'ALL' ? mine.filter(x => x.all).length : mine.filter(x => x.miss.includes(id)).length;
                const pick = (v, label, n) => `<button class="${f === v ? 'font-bold no-underline bg-white border border-amber-400 rounded px-1.5' : 'underline font-semibold'}" onclick="document.getElementById('reg-f-status').value='${v}'; app.renderRegister()">${label}: ${fmtNum(n)}</button>`;
                const shown = filtered.filter(r => st.list.has(r.normalizedName)).length;
                const sel = f.slice(5), src = st.srcs.find(x => x.id === sel);
                const help = !on ? '' : sel === 'ALL' ? 'Nothing that should see these machines has seen them: probably decommissioned.'
                    : src ? `No ${src.label} ${src.noun} for ${fmtNum(src.days)}+ days${src.id === 'automox' ? ' (or no agent, in a team Automox patches)' : ''}. If another source still sees a machine, it is probably running: ${src.fix}.` : '';
                el.innerHTML = `<div class="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-950 space-y-2">
                    <div class="flex flex-wrap items-center gap-x-4 gap-y-1"><span>⏳ <strong>${fmtNum(mine.length)} machine${mine.length === 1 ? '' : 's'}</strong>${ow === 'ALL' ? '' : ' in ' + esc(ow)} not seen lately by a source that should see them:</span>
                        ${st.srcs.map(x => pick('MISS:' + x.id, `${esc(x.label)} missing`, cnt(x.id))).join('')}${pick('MISS:ALL', '🕳 All sources missing', cnt('ALL'))}</div>
                    ${on ? `<p class="text-xs">${esc(help)} Retire the ones that are decommissioned: tick them and set Status → Retired in the bulk bar${shown ? `, or <button class="write-only underline font-semibold" onclick="app.retireStale()">⊘ Retire all ${fmtNum(shown)} shown</button>` : ''}. Retired machines leave every count, report, list and task; change the status back to bring one back.</p>` : ''}
                    <p class="text-[11px] text-gray-600">Days per source in Organisation setup → Status rules (${st.srcs.map(x => `${esc(x.label)}: ${esc(x.setting)} ${fmtNum(x.days)}`).join(' · ')})</p></div>`;
            }
            // Retire from anywhere (machine page, right-click menu), or bring back (val = 'Approved').
            retireOne(name, val = 'Retired') {
                const x = val === 'Retired' && this.stale().list.get(name);
                const warn = x && !x.all ? `\n\nNote: ${this.missAdvice(x)}` : '';
                if (val === 'Retired' && !confirm(`Retire ${name} (decommissioned)?\n\nIt leaves every count, report, list and task. Its findings are kept, and Bring it back undoes this.${warn}`)) return;
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER), r = reg.find(a => a.normalizedName === name); if (!r) return;
                if (!App.setStatus(r, val, x ? this.missText(x) : '')) return;
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                this.afterRetire();
                StorageService.toast(val === 'Retired' ? `${name} retired` : `${name} is back (${val})`);
                if (this.currentView === 'inspect') this.renderInspect(); else this.switchView(this.currentView);
            }
            unretire(name) { this.retireOne(name, 'Approved'); }
            afterRetire() { this.invalidateVulnData(); this._status = null; this._cve = null; this.vulnData = null; this._staleC = null; }
            retireStale() {
                const st = this._stale; if (!st) return;
                const names = new Set(this.getRegisterFilteredAssets().filter(r => st.list.has(r.normalizedName)).map(r => r.normalizedName));
                const alive = [...names].filter(n => !st.list.get(n).all).length;
                if (!names.size || !confirm(`Retire ${names.size} machine${names.size === 1 ? '' : 's'}?${alive ? `\n\n⚠ ${alive} of them are still seen by another source (e.g. Automox checked in recently): they may still be running.` : ''}\n\nThey leave every count, report, list and task. Their findings are kept, and changing a machine's status back brings it back.`)) return;
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                let n = 0;
                reg.forEach(r => { if (names.has(r.normalizedName) && App.setStatus(r, 'Retired', this.missText(st.list.get(r.normalizedName)))) n++; });
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                this.afterRetire();
                this.registerState.selectedAssets.clear();
                StorageService.toast(`${fmtNum(n)} machine${n === 1 ? '' : 's'} retired`);
                this.renderRegister();
            }

            // Typing in the search box waits for a short pause before redrawing.
            renderRegisterSoon() {
                clearTimeout(this._regTimer);
                this._regTimer = setTimeout(() => this.renderRegister(), 250);
            }

            registerShowMore(n) {
                this.registerState.shown += n;
                this.renderRegister();
            }

            getRegisterFilteredAssets() {
                const v = (id) => document.getElementById(id).value;
                const search = TextSearch.compile(v('register-search')), field = v('reg-f-field');
                const err = document.getElementById('register-search-err');
                err.textContent = search.ok ? '' : search.error; err.classList.toggle('hidden', search.ok);
                if (!search.ok) return [];
                this.registerMatched = new Map();
                const f = { owner: v('reg-f-owner'), service: v('reg-f-service'), env: v('reg-f-env'), status: v('reg-f-status'), exposure: v('reg-f-exposure'), crit: v('reg-f-crit'), risk: v('register-filter-risk'), ax: v('reg-f-ax') };
                let axm = null;
                if (f.ax !== 'ALL') {
                    axm = AutomoxService.data ? AutomoxService.match() : null;
                    if (!axm) {           // load once, then draw again; until then the filter shows nothing
                        if (!this._regAxLoading) { this._regAxLoading = true; AutomoxService.ensure().then(d => { if (!d) StorageService.toast('No Automox data on this server yet'); }).catch(e => StorageService.toast(e.message)).finally(() => { this._regAxLoading = false; if (AutomoxService.data) this.renderRegister(); }); }
                        return [];
                    }
                }
                const ns = this._stale = this.stale();          // v4.31
                if (f.status.startsWith('MISS:') && ns.axPending) { this.staleLoadAx(); return []; }
                return StorageService.peek(StorageService.KEYS.ASSET_REGISTER).filter(r => {
                    if (axm && !this.axCats(r.normalizedName, axm).has(f.ax)) return false;
                    if (f.owner !== 'ALL' && (r.owner || 'Unknown') !== f.owner) return false;
                    if (f.service !== 'ALL' && (r.service || 'Unclassified') !== f.service) return false;
                    if (f.env !== 'ALL' && (r.environment || 'Production') !== f.env) return false;
                    if (f.status.startsWith('MISS:')) { const x = ns.list.get(r.normalizedName), id = f.status.slice(5); if (!x || (id === 'ALL' ? !x.all : !x.miss.includes(id))) return false; }
                    else if (f.status !== 'ALL' && (r.status || 'Approved') !== f.status) return false;
                    if (f.exposure !== 'ALL' && (r.exposure || 'Unknown') !== f.exposure) return false;
                    if (f.crit !== 'ALL' && (f.crit.length === 2 ? StatusEngine.tierCode(r) : String(StatusEngine.tierOf(r))) !== f.crit) return false;
                    if (f.risk !== 'ALL' && (r.riskStatus || 'Open') !== f.risk) return false;
                    if (!search.empty) {
                        const all = { Name: [r.normalizedName, r.originalName, r.originalAssetName], IP: [r.ipv4Address, r.ipv6Address], OS: [r.os, Lifecycle.osFamily(r.os), r.osVersion, r.qualysOs], Tags: r.tags, Service: r.service, Owner: r.owner, Comments: AssetNotes.texts(r.normalizedName) };
                        const hit = TextSearch.match(search, field === 'ALL' ? all : { [field]: all[field] });
                        if (!hit) return false;
                        if (field === 'ALL' && !hit.includes('Name')) this.registerMatched.set(r.normalizedName, hit);
                    }
                    return true;
                });
            }

            // The service filter lists whatever services the register really contains.
            populateRegisterServices() {
                const sel = document.getElementById('reg-f-service');
                const used = [...new Set(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => r.service || 'Unclassified'))];
                const L = OrgSettings.services(), extra = used.filter(x => !L.includes(x) && x !== 'Unclassified').sort((a, b) => a.localeCompare(b));
                const services = [...L, 'Unclassified', ...extra];     // v4.24: the list's order, then values not in the list
                const key = services.join('|') + '#' + this.isAdmin();
                if (sel.dataset.key === key) return;
                const cur = sel.value;
                sel.innerHTML = '<option value="ALL">All services</option>' + services.map(x => `<option value="${esc(x)}">${esc(x)}${extra.includes(x) ? ' (not in the list)' : ''}</option>`).join('');
                { const b = document.getElementById('bulk-service'); if (b) { const was = b.value; b.innerHTML = OrgSettings.serviceOptions('', { blank: 'no change', admin: this.isAdmin() }); b.value = [...b.options].some(o => o.value === was) ? was : ''; } }
                sel.value = services.includes(cur) ? cur : 'ALL';
                if (!this._regSvcApplied) { this._regSvcApplied = true; Prefs.apply('reg-f-service'); }
                sel.dataset.key = key;
                document.getElementById('reg-service-list').innerHTML = services.map(x => `<option value="${esc(x)}">`).join('');
            }

            clearRegisterFilters() {
                ['reg-f-field', 'reg-f-owner', 'reg-f-service', 'reg-f-env', 'reg-f-status', 'reg-f-exposure', 'reg-f-crit', 'register-filter-risk', 'reg-f-ax'].forEach(id => { document.getElementById(id).value = 'ALL'; });
                document.getElementById('register-search').value = '';
                this.renderRegister();
            }

            clearRegisterSelection() { this.registerState.selectedAssets.clear(); this.renderRegister(); }

            updateBulkBar(filtered) {
                const sel = this.registerState.selectedAssets, bar = document.getElementById('reg-bulk');
                const exists = new Set(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => r.normalizedName));
                [...sel].forEach(n => { if (!exists.has(n)) sel.delete(n); });
                bar.classList.toggle('hidden', sel.size === 0);
                const shown = new Set(filtered.map(r => r.normalizedName));
                const hidden = [...sel].filter(n => !shown.has(n)).length;
                document.getElementById('reg-bulk-count').textContent = `${fmtNum(sel.size)} selected` + (hidden ? ` (${fmtNum(hidden)} hidden by the current filters)` : '');
            }

            bulkChanges() {
                const v = (id) => document.getElementById(id).value.trim();
                const c = [['owner', 'Owner', v('bulk-owner')], ['status', 'Status', v('bulk-status')], ['environment', 'Environment', v('bulk-env')], ['service', 'Service Type', v('bulk-service')], ['exposure', 'Exposure', v('bulk-exposure')], ['tier', 'Tier', v('bulk-crit') ? document.getElementById('bulk-crit').selectedOptions[0].text : ''], ['patchNA', 'Automox', v('bulk-patchna') ? document.getElementById('bulk-patchna').selectedOptions[0].text : ''], ['os', 'Operating system', v('bulk-os').trim() === '-' ? '(back to what Qualys reports)' : v('bulk-os').trim()]];
                return c.filter(x => x[2]);
            }

            openBulkEdit() {
                const msg = document.getElementById('reg-bulk-msg'); msg.classList.add('hidden');
                const n = this.registerState.selectedAssets.size, ch = this.bulkChanges();
                if (!n) return;
                if (!ch.length) { msg.textContent = 'Choose at least one field to change.'; msg.className = 'mt-2 text-xs text-red-700 font-medium'; return; }
                document.getElementById('reg-bulk-confirm-text').innerHTML = `<p class="font-semibold">${fmtNum(n)} asset${n === 1 ? '' : 's'} will be changed:</p><ul class="list-disc pl-5">${ch.map(x => `<li>${esc(x[1])} &rarr; <strong>${esc(x[2])}</strong></li>`).join('')}</ul>`;
                document.getElementById('modal-reg-bulk').classList.remove('hidden');
            }

            executeBulkEdit() {
                PerfLog.begin('action: bulk edit');
                const ch = this.bulkChanges(), sel = this.registerState.selectedAssets;
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                let n = 0;
                reg.forEach(r => {
                    if (!sel.has(r.normalizedName)) return;
                    ch.forEach(([k, , val]) => {
                        if (k === 'os') Lifecycle.setOs(r, val.startsWith('(back to') ? '' : val);
                        else if (k === 'tier') StatusEngine.setTier(r, (val.match(/^Tier ?(\d[AB]?)/) || [])[1] || 0);
                        else if (k === 'patchNA') { if (/^Cannot/.test(val)) r.patchNA = true; else delete r.patchNA; }
                        else if (k === 'status') App.setStatus(r, val);
                        else { if (k === 'owner' && r.owner !== val) { r.ownerAt = new Date().toISOString(); r.ownerBy = RemediationService.me(); } r[k] = val; }
                    });
                    n++;
                });
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                this.invalidateVulnData();
                this.closeModals();
                ['bulk-owner', 'bulk-status', 'bulk-env', 'bulk-service', 'bulk-exposure', 'bulk-crit', 'bulk-patchna', 'bulk-os'].forEach(id => { document.getElementById(id).value = ''; });
                this.renderRegister();
                const msg = document.getElementById('reg-bulk-msg');
                msg.textContent = `Updated ${fmtNum(n)} asset${n === 1 ? '' : 's'}: ${ch.map(x => x[1]).join(', ')}.`;
                msg.className = 'mt-2 text-xs text-emerald-700 font-medium';
            }

            toggleRegisterAsset(name, isChecked) {
                if (isChecked) this.registerState.selectedAssets.add(name);
                else this.registerState.selectedAssets.delete(name);
                this.renderRegister();
            }

            toggleAllRegister(isChecked) {
                const P = ColFilter.passing(document.getElementById('register-table'));      // v4.27: never rows hidden by a column filter
                const filtered = this.getRegisterFilteredAssets().filter(r => !P || P.has(r.normalizedName));
                filtered.forEach(r => isChecked ? this.registerState.selectedAssets.add(r.normalizedName) : this.registerState.selectedAssets.delete(r.normalizedName));
                this.renderRegister();
            }

            // Data Health (v4.15): one page for "can I trust the data?": every source with its last and next sync and a Sync now
            // button, the coverage banners (moved from the dashboard), and the register's gaps.
            async renderHealth() {
                const $ = (id) => document.getElementById(id);
                const reg = StorageService.live();
                $('dash-coverage').innerHTML = (StorageService.mode !== 'server' && !Demo.ON && !reg.length) ? Demo.welcomeHTML() : this.coverageHTML(App.team());
                this.renderDashAutomox();
                this.renderHealthGaps(reg);
                await this.renderHealthSources();
            }
            static dateText(d) { const t = StatusEngine.time(d); return t ? new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : (d || ''); }
            static whenText(t) { return t ? new Date(t).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : ''; }
            // v4.39: the data sources as rows (name, how, last, next, sched, result, warn, run, btn), shared with the new-look site
            async healthRows() {
                const canWrite = !this.me || this.me.role !== 'viewer', W = App.whenText, now = Date.now(), H = 3600000;
                const rows = [];
                const api = Demo.api();
                // Qualys
                let qx = null; if (api) qx = await this.qxStatus();
                if (qx?.configured) {
                    const last = StatusEngine.time(qx.last?.at), err = StatusEngine.time(qx.error?.at), run = !!qx.job?.running;
                    let next = 0; if (qx.scheduleHour !== null && qx.scheduleHour !== undefined) { const d = new Date(); d.setUTCHours(qx.scheduleHour, 0, 0, 0); if (d.getTime() <= now) d.setUTCDate(d.getUTCDate() + 1); next = d.getTime(); }
                    const applied = qx.applied && qx.last && qx.applied.syncId === qx.last.syncId;
                    rows.push({ name: 'Qualys findings', how: 'Qualys API, by the server', last, run, next, sched: next ? `daily at ${String(qx.scheduleHour).padStart(2, '0')}:00 UTC` : 'on demand only',
                        result: run ? '⟳ syncing now' : err > last ? '✗ last attempt failed ' + W(err) : last ? (applied ? '✓ synced and applied' : '● synced, waiting to be applied (open Vuln Management)') : 'no sync yet',
                        warn: !run && (err > last || !last), btn: canWrite && !qx.blocked ? (Demo.ON ? "Demo.nextDay()" : "app.healthSync('qx')") : '' });
                } else {
                    const lastImp = [...(this.loadVulnMeta().imports || [])].reverse()[0];
                    rows.push({ name: 'Qualys findings', how: api ? 'Qualys API not set up: CSV imports' : 'CSV imports (this browser)', last: lastImp ? StatusEngine.time(lastImp.at) : 0, next: 0, sched: 'when you import',
                        result: lastImp ? '✓ ' + (lastImp.file || 'imported') : 'nothing imported yet', warn: !lastImp, link: ['vuln', 'Import findings'] });
                }
                // Automox
                let ax = null; if (api) ax = await AutomoxService.loadStatus();
                if (ax?.configured) {
                    const last = StatusEngine.time(ax.last?.at), err = StatusEngine.time(ax.error?.at), run = !!ax.job?.running, hrs = +ax.scheduleHours || 0;
                    rows.push({ name: 'Automox devices and patches', how: 'Automox API, by the server (read only)', last, run, next: hrs && last ? last + hrs * H : 0, sched: hrs ? `every ${hrs} h` : 'on demand only',
                        result: run ? '⟳ syncing now' : err > last ? '✗ last attempt failed ' + W(err) : last ? `✓ ${fmtNum(ax.last.devices || 0)} devices, ${fmtNum(ax.last.pending || 0)} waiting patches` : 'no sync yet',
                        warn: !run && (err > last || !last), btn: canWrite ? "app.healthSync('ax')" : '' });
                } else rows.push({ name: 'Automox devices and patches', how: api ? 'Automox API key not set on the server' : 'needs the CyberView server', last: 0, next: 0, sched: '', result: 'not connected', warn: false });
                // End-of-life dates
                let eolSt = null; if (EolDates.server()) { try { const r = await fetch('api/eol/status', { cache: 'no-store' }); if (r.ok) eolSt = await r.json(); } catch (e) { eolSt = null; } }
                const eLast = EolDates.fetchedAt(), eHrs = +(eolSt?.scheduleHours || 0), eRun = !!eolSt?.job?.running, failed = eolSt?.last?.failed || [];
                rows.push({ name: 'End-of-life dates', how: EolDates.server() ? 'endoflife.date, by the server, plus your own dates' : 'endoflife.date, by this browser, plus your own dates', last: eLast, run: eRun,
                    next: eHrs && eLast ? eLast + eHrs * H : 0, sched: EolDates.server() ? (eHrs ? `every ${eHrs} h` : 'on demand only') : 'kept for a week',
                    result: eRun ? '⟳ fetching now' : eLast ? (failed.length ? `⚠ ${failed.length} product${failed.length === 1 ? '' : 's'} could not be fetched: ${failed.join(', ')}` : '✓ fetched') : 'not fetched yet', warn: !eLast || failed.length, btn: canWrite ? "app.healthSync('eol')" : '' });
                // Red Hat Security Data (v4.22.1): asked per CVE when looked up (kept a day), the watched CVEs refreshed on a schedule
                if (EolDates.server()) {
                    let rh = null; try { const r = await fetch('api/redhat/status', { cache: 'no-store' }); if (r.ok) rh = await r.json(); } catch (e) { rh = null; }
                    if (rh) {
                        const last = StatusEngine.time(rh.last?.at), hrs = +rh.scheduleHours || 0, run = !!rh.job?.running, failed = rh.last?.failed || [];
                        rows.push({ name: 'Red Hat Security Data', how: `Red Hat's public API, by the server: each CVE when looked up (kept ${rh.keepHours || 24} h); the ${fmtNum(rh.watched || 0)} watched CVE${rh.watched === 1 ? '' : 's'} on a schedule`,
                            last, run, next: hrs && last ? last + hrs * H : 0, sched: hrs ? `watched CVEs every ${hrs} h` : 'when looked up only',
                            result: run ? '⟳ refreshing now' : rh.job?.error ? '✗ ' + rh.job.error : failed.length ? `⚠ ${failed.length} CVE${failed.length === 1 ? '' : 's'} could not be refreshed (older copies kept): ${failed.slice(0, 4).join(', ')}` : last ? `✓ ${fmtNum(rh.last.ok || 0)} watched CVE${rh.last.ok === 1 ? '' : 's'} refreshed · ${fmtNum(rh.cves || 0)} CVE${rh.cves === 1 ? '' : 's'} held` : `${fmtNum(rh.cves || 0)} CVEs held · no scheduled refresh yet`,
                            warn: !run && (!!rh.job?.error || failed.length > 0), btn: canWrite ? "app.healthSync('rh')" : '' });
                    }
                } else rows.push({ name: 'Red Hat Security Data', how: "Red Hat's public API, asked by this browser when a CVE is looked up", last: 0, next: 0, sched: 'when looked up', result: `${fmtNum(RedHat.cache.size)} CVEs asked this session`, warn: false });
                // EPSS exploitation scores (v4.35): the whole CVE catalogue from FIRST, on the server by default
                if (Epss.server()) {
                    let es = null; try { const r = await fetch('api/epss/status', { cache: 'no-store' }); if (r.ok) es = await r.json(); } catch (e) { es = null; }
                    if (es) {
                        const last = StatusEngine.time(es.last?.at), hrs = +es.scheduleHours || 0, run = !!es.job?.running;
                        rows.push({ name: 'EPSS exploitation scores', how: `FIRST EPSS, by the server: every CVE in the QID catalogue (kept in the database)`,
                            last, run, next: hrs && last ? last + hrs * H : 0, sched: hrs ? `every ${hrs} h` : 'on demand only',
                            result: run ? '⟳ refreshing now' : es.job?.error ? '✗ ' + es.job.error : (es.last?.failed || []).length ? `⚠ ${es.last.failed.length} CVE${es.last.failed.length === 1 ? '' : 's'} could not be refreshed (older copies kept): ${es.last.failed.slice(0, 4).join(', ')}` : `${fmtNum(es.cves || 0)} CVE${es.cves === 1 ? '' : 's'} scored` + (last ? ' · ' + (es.last?.ok || 0) + ' in the last run' : ''),
                            warn: !run && !!es.job?.error, btn: canWrite ? "app.healthSync('ep')" : '' });
                    }
                } else rows.push({ name: 'EPSS exploitation scores', how: 'FIRST EPSS, asked by this browser for the QID catalogue, kept a day', last: Epss.fetchedAt(), next: 0, sched: Epss.fetchedAt() ? 'every 24 h' : 'when data is imported',
                    result: Epss.ready ? `${fmtNum(Epss._map.size)} CVE${Epss._map.size === 1 ? '' : 's'} scored` : 'scores not loaded yet', warn: false, btn: canWrite ? "app.healthSync('ep')" : '' });
                // Register (asset export) and the live records
                const seen = reg0 => reg0.filter(r => !r.unrecognised).map(r => StatusEngine.time(r.lastSeen)).filter(Boolean);
                const sr = seen(StorageService.live());
                rows.push({ name: 'Asset register', how: 'Qualys asset export, plus the Review Queue and your edits', last: sr.length ? Math.max(...sr) : 0, next: 0, sched: 'with each Qualys sync or asset import', result: sr.length ? '✓ machines last seen ' + W(Math.max(...sr)) : 'no machines yet', warn: !sr.length, link: ['review', 'Review Queue'] });
                return rows;
            }
            async renderHealthSources() {
                const el = document.getElementById('health-sources'); if (!el) return;
                const W = App.whenText, now = Date.now(), rows = await this.healthRows();
                const S = StatusEngine.settings();
                const ageTxt = (t) => { if (!t) return 'never'; const d = (now - t) / 864e5; return d < 1 / 24 ? 'just now' : d < 1 ? Math.round(d * 24) + ' h ago' : Math.round(d) + ' d ago'; };
                el.innerHTML = `<div class="bg-white rounded-lg shadow border overflow-x-auto"><div class="px-5 py-3 border-b flex flex-wrap justify-between items-baseline gap-2"><h3 class="text-lg font-semibold">Data sources</h3><span class="text-xs text-gray-500">Stale limits are set in Organisation setup → Status rules (findings ${S.staleDays.findings} d, Automox ${S.staleDays.automox} d)</span></div>
                    <table class="min-w-full text-sm"><thead class="bg-gray-50 text-gray-600 text-xs"><tr><th class="px-4 py-2 text-left">Source</th><th class="px-4 py-2 text-left">Last</th><th class="px-4 py-2 text-left">Next</th><th class="px-4 py-2 text-left">Result</th><th class="px-4 py-2"></th></tr></thead>
                    <tbody class="divide-y">${rows.map(r => `<tr class="align-top"><td class="px-4 py-2"><div class="font-semibold">${esc(r.name)}</div><div class="text-xs text-gray-500">${esc(r.how)}</div></td>
                        <td class="px-4 py-2 whitespace-nowrap">${r.last ? esc(W(r.last)) + `<div class="text-xs text-gray-500">${esc(ageTxt(r.last))}</div>` : '<span class="text-gray-500">never</span>'}</td>
                        <td class="px-4 py-2 whitespace-nowrap">${r.next ? esc(W(r.next)) : ''}<div class="text-xs text-gray-500">${esc(r.sched)}</div></td>
                        <td class="px-4 py-2 ${r.warn ? 'text-amber-900 font-semibold' : ''}">${esc(r.result)}</td>
                        <td class="px-4 py-2 text-right whitespace-nowrap">${r.btn ? `<button onclick="${r.btn}" ${r.run ? 'disabled' : ''} class="bg-blue-700 hover:bg-blue-600 text-white px-3 py-1.5 rounded text-xs font-medium disabled:opacity-40">${r.run ? '⟳ Running…' : '⟳ Sync now'}</button>` : r.link ? `<a href="#" onclick="app.switchView('${r.link[0]}'); return false;" class="text-blue-700 underline text-xs">${esc(r.link[1])} →</a>` : ''}</td></tr>`).join('')}</tbody></table></div>`;
                // Keep it current while anything runs
                if (rows.some(r => r.run) && !this._healthTimer) this._healthTimer = setInterval(() => { if (this.currentView !== 'health') { clearInterval(this._healthTimer); this._healthTimer = null; return; } this.renderHealthSources().then(() => { if (!document.querySelector('#health-sources button[disabled]')) { clearInterval(this._healthTimer); this._healthTimer = null; this.renderHealth(); } }); }, 4000);
            }
            async healthSync(k) {
                if (k === 'qx') { await this.qxSync(); }
                else if (k === 'ax') { await this.axSync(); }
                else if (k === 'rh') {
                    try { const r = await fetch('api/redhat/sync', { method: 'POST' }); if (!r.ok && r.status !== 409) throw new Error('refused (' + r.status + ')'); RedHat.cache.clear(); StorageService.toast('Refreshing the watched CVEs from Red Hat…'); }
                    catch (e) { StorageService.toast('Could not start the Red Hat refresh: ' + e.message); }
                }
                else if (k === 'eol') {
                    StorageService.toast('Fetching end-of-life dates…');
                    const reg = StorageService.peek(StorageService.KEYS.ASSET_REGISTER), products = [...new Set(reg.map(r => EolDates.match(r.os)?.product).filter(Boolean))];
                    try { await EolDates.load(products, true); StorageService.toast('End-of-life dates fetched'); } catch (e) { StorageService.toast('Could not fetch the dates: ' + e.message); }
                    this._eolLoaded = false;
                }
                else if (k === 'ep') {
                    StorageService.toast(Epss.server() ? 'Refreshing exploitation scores (FIRST, by the server)…' : 'Refreshing exploitation scores from FIRST…');
                    try { await Epss.warm(true); StorageService.toast('Exploitation scores refreshed'); }
                    catch (e) { StorageService.toast('Could not refresh the scores: ' + e.message); }
                }
                if (this.currentView === 'health') setTimeout(() => this.renderHealthSources(), 800);
            }
            // The register's gaps, each with the machines (click one to open it)
            renderHealthGaps(reg) {
                const el = document.getElementById('health-gaps'); if (!el) return;
                const tm = App.team(), known = reg.filter(r => !r.unrecognised && (tm === 'ALL' || r.owner === tm));      // v4.19: the sidebar team
                const gaps = [
                    ['No team', reg.filter(r => StatusEngine.teamOf(r) === 'Unassigned'), 'Nobody owns these: set a team in the Asset Register or the Review Queue.'],
                    ['No tier', known.filter(r => !StatusEngine.tierOf(r)), 'Their priorities assume Tier 2 until a tier is set.'],
                    ['No service', known.filter(r => !r.service || r.service === 'Unclassified'), 'The service helps suggest owners for new machines.'],
                    ['Service not in the list', known.filter(r => !OrgSettings.inList(r.service)), 'A spelling that is not in Organisation setup → Services: merge it there.'],
                    ['Exposure unknown', known.filter(r => !r.exposure || r.exposure === 'Unknown'), 'Internet-facing machines are fixed first: set the exposure.']
                ];
                { const ns = this.stale(); if (ns.axPending) this.staleLoadAx();       // v4.33: one row per data source, plus all missing
                  ns.srcs.forEach(x => gaps.push([`${x.label} missing`, known.filter(r => ns.list.get(r.normalizedName)?.miss.includes(x.id)), `No ${x.label} ${x.noun} for ${x.days}+ days${x.id === 'automox' ? ' (or no agent, in a team Automox patches)' : ''}. Still running (another source sees it)? ${x.fix[0].toUpperCase() + x.fix.slice(1)}. Gone? Retire it.`]));
                  gaps.push(['All sources missing', known.filter(r => ns.list.get(r.normalizedName)?.all), 'Nothing that should see these machines has seen them: probably decommissioned. Retire them: Asset Register → Status → 🕳 All sources missing.']); }
                el.innerHTML = `<div class="bg-white rounded-lg shadow border"><div class="px-5 py-3 border-b"><h3 class="text-lg font-semibold">Register gaps · ${esc(App.teamLabel(tm))}</h3><p class="text-xs text-gray-500">Click a machine to open it. <em>No team</em> lists every machine nobody owns.</p></div>
                    <div class="divide-y">${gaps.map(([label, list, help]) => `<details class="px-5 py-3" ${list.length && list.length <= 10 ? 'open' : ''}><summary class="cursor-pointer flex justify-between gap-3"><span><span class="font-semibold">${list.length ? '?' : '✓'} ${esc(label)}</span> <span class="text-xs text-gray-500">${esc(help)}</span></span><span class="font-semibold">${fmtNum(list.length)}</span></summary>
                        ${list.length ? `<div class="mt-2 flex flex-wrap gap-1">${list.slice(0, 200).map(r => `<button data-n="${esc(r.normalizedName)}" onclick="app.openAssetDetail(this.dataset.n)" class="px-2 py-0.5 rounded border text-xs font-mono hover:bg-blue-50">${esc(r.originalName || r.normalizedName)}</button>`).join('')}${list.length > 200 ? `<span class="text-xs text-gray-500">+${fmtNum(list.length - 200)} more</span>` : ''}</div>` : ''}</details>`).join('')}</div></div>`;
            }

            exportDatabase() { StorageService.exportDatabase(); }

            async handleRestoreFile(event) {
                const file = event.target.files[0];
                event.target.value = '';
                if (!file) return;
                if (Demo.ON) {     // v4.7.2: real data must not be mixed with the made-up company
                    alert('This is the demo (ACME Cloud Ltd, sample data), so a backup cannot be restored here: its pretend Qualys and Automox would mix made-up data into yours. Restore it on your own CyberView server instead. To use this browser without the demo, press Leave demo first.');
                    return;
                }
                const err = document.getElementById('restore-error'); err.classList.add('hidden');
                document.getElementById('restore-go').disabled = false;
                let db;
                try { db = JSON.parse(await file.text()); } catch (e) { db = null; }
                const sum = document.getElementById('restore-summary');
                if (!db || typeof db !== 'object' || !Array.isArray(db.assetRegister)) {
                    this._restore = null;
                    sum.innerHTML = `<p><strong>${esc(file.name)}</strong></p>`;
                    err.textContent = 'This is not a backup made by this portal (no asset register found), so nothing can be restored from it.';
                    err.classList.remove('hidden');
                    document.getElementById('restore-go').disabled = true;
                } else {
                    this._restore = db;
                    const n = (x) => fmtNum(Array.isArray(x) ? x.length : 0);
                    sum.innerHTML = `<p><strong>${esc(file.name)}</strong></p>
                        <p>Made: ${db.exportDate ? esc(new Date(db.exportDate).toLocaleString('en-GB')) : 'unknown'} &middot; format ${esc(db.version || 'unknown')}</p>
                        <p>${n(db.assetRegister)} register assets &middot; ${n(db.reviewQueue)} review queue items &middot; ${n(db.riskAcceptances)} risk acceptances</p>
                        <p>${n(db.vulnStore?.detections)} stored detections &middot; ${n(db.vulnStore?.qids)} QIDs${db.vulnStore ? '' : ' (this backup has no detection store, so any detections now in the portal will be removed)'}</p>`;
                }
                document.getElementById('modal-restore').classList.remove('hidden');
            }

            async executeRestore() {
                const db = this._restore; if (!db) return;
                const err = document.getElementById('restore-error'), go = document.getElementById('restore-go');
                err.classList.add('hidden'); go.disabled = true; go.textContent = 'Restoring...';
                try {
                    if (document.getElementById('restore-backup-first').checked) { await StorageService.exportDatabase(); await new Promise(r => setTimeout(r, 800)); }
                    await StorageService.importDatabase(db);
                    window.location.reload();
                } catch (e) {
                    console.error('[Restore] failed', e);
                    err.textContent = 'Restore failed: ' + (e && e.message ? e.message : e) + '. Your current data was not changed unless the browser storage was full; export a backup before trying again.';
                    err.classList.remove('hidden'); go.disabled = false; go.textContent = 'Replace with this backup';
                }
            }
            promptReset() { document.getElementById('modal-reset-confirm').classList.remove('hidden'); }
            executeReset() { StorageService.clearAll().then(() => VulnStore.clear()).catch(() => {}).finally(() => window.location.reload()); }

            updateVulnFilters() {
                const v = (id) => document.getElementById(id).value;
                this.vulnState.filters = { ...this.vulnState.filters, patchable: v('vuln-filter-patchable'), severity: v('vuln-filter-severity'), owner: v('vuln-filter-owner'), exposure: v('vuln-filter-exposure') };
                this.vulnResetPages();
                this.renderVulnDashboard();
            }

            // ------------------------------------------
            // Vulnerability data access
            // ------------------------------------------

            // v4.30: change a register record's status; Retired stamps when and by whom (shown on the machine page and the register)
            static setStatus(r, val, why = '') {
                if (!val || r.status === val) return false;
                if (val === 'Retired') { r.retiredAt = new Date().toISOString(); r.retiredBy = RemediationService.me(); if (why) r.retiredWhy = why; else delete r.retiredWhy; }
                else if (r.status === 'Retired') { delete r.retiredAt; delete r.retiredBy; delete r.retiredWhy; }
                r.status = val;
                return true;
            }
            invalidateVulnData() { this._vd = null; this._vdP = null; this._vdGen = (this._vdGen || 0) + 1; }

            // Before 3.12.1 the stored per-asset summaries counted Qualys "Fixed" rows as open findings. Recount them once
            // from the stored detections, keeping each asset's TruRisk / criticality (those came from the export).
            async recountVulnSummaries() {
                const meta = this.loadVulnMeta();
                if (meta.openOnly || (this.me && this.me.role === 'viewer')) return;
                const old = StorageService.load(StorageService.KEYS.VULN_ASSET_SUMMARY) || [];
                if (!old.length) { StorageService.save(StorageService.KEYS.VULN_META, { ...meta, openOnly: true }); return; }
                try {
                    this.invalidateVulnData();
                    const vd = await this.getVulnData();
                    const info = new Map(old.map(s => [s.name, { assetId: s.assetId, truRisk: s.truRisk, criticality: s.criticality }]));
                    const regBy = {}; StorageService.peek(StorageService.KEYS.ASSET_REGISTER).forEach(r => { regBy[r.normalizedName] = r; });
                    const fresh = new Map(this.buildAssetSummaries(vd.all, vd.qmap, info, regBy).map(s => [s.name, s]));
                    StorageService.save(StorageService.KEYS.VULN_ASSET_SUMMARY, old.map(s => fresh.get(s.name) || s));
                    StorageService.save(StorageService.KEYS.VULN_META, { ...this.loadVulnMeta(), openOnly: true });
                    const fixedRows = vd.all.length - vd.dets.length;
                    console.log(`[Vuln] summaries recounted without ${fixedRows} Fixed rows`);
                    if (fixedRows) { StorageService.toast(`Vulnerability counts corrected: ${fmtNum(fixedRows)} findings Qualys reports as Fixed are no longer counted as open`); if (this.currentView === 'dashboard') this.renderDashboard(); }
                } catch (e) { console.error('[Vuln] recount failed', e); }
            }

            // Rejected in the Review Queue: forget the detections kept for an asset that was only seen in a vulnerability report.
            async dropRejectedAssets(names) {
                try {
                    await VulnStore.merge({ detections: [], qids: [], assets: names, clearAll: false });
                    const gone = new Set(names);
                    StorageService.save(StorageService.KEYS.VULN_ASSET_SUMMARY, (StorageService.load(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).filter(x => !gone.has(x.name)));
                    this.invalidateVulnData();
                } catch (e) { console.error('[Review] could not drop the detections of rejected assets', e); }
            }

            async getVulnData({ whole = false } = {}) {
                // whole: true = the Status measurement (headline and targets) always covers everything, whatever the
                // sidebar "Known exploited" lens is set to. Everything else follows the lens. When the lens is off
                // both builds are the same, so they share one cache entry (no reload when moving Status <-> reports).
                // v4.38.3: the findings are read from the browser store ONCE (the whole build, this._vd); the known-exploited
                // build is made from it in memory (this._vdL, same finding objects, narrower byAsset / byQid / exBy), so
                // pages that need both (Dashboard, Team Risk Report) no longer reload everything twice.
                const lens = !whole && RiskView.exploitedOnly();
                const W = await this.getVulnWhole();
                if (!lens) return W;
                if (this._vdL && this._vdL._base === W) return this._vdL;
                const narrow = (m) => { const o = new Map(); (m || new Map()).forEach((list, k) => { const f = list.filter(d => d.exploited); if (f.length) o.set(k, f); }); return o; };
                this._vdL = { ...W, byAsset: narrow(W.byAsset), byQid: narrow(W.byQid), exBy: narrow(W.exBy), lens: true, _base: W };
                return this._vdL;
            }
            // v4.47.3: pages redrawn together (a risk acceptance redraws four) share one build instead of each starting its own
            // download of every finding (~30 s on ~110,000 findings, so the page looked as if the acceptance had done nothing)
            async getVulnWhole() {
                const retKey = StorageService.retiredKey();
                if (this._vd && this._vdRet === retKey) return this._vd;
                if (this._vdP && this._vdPRet === retKey) return this._vdP;
                const p = this._vdP = this._buildVulnWhole(retKey); this._vdPRet = retKey;
                try { return await p; } finally { if (this._vdP === p) this._vdP = null; }
            }
            // v4.47.3: the findings as downloaded, kept for a rebuild that changes no finding (a risk acceptance, a machine edit):
            // downloaded again only after this page writes vulnerability data (VulnStore.rev) or when 10 minutes old. Each
            // rebuild first removes the fields the last one added (accF, tier, p, due, ...), so nothing stale is left behind.
            async vulnRaw() {
                const R = this._vraw;
                if (R && R.rev === VulnStore.rev && Date.now() - R.at < 600000) {
                    for (const d of R.dets) for (const k in d) if (!R.keys.has(k)) delete d[k];
                    return R;
                }
                const rev = VulnStore.rev;
                let dets = [], qs = [];
                try { [dets, qs] = await Promise.all([VulnStore.all('detections'), VulnStore.all('qids')]); }
                catch (e) { console.error('[Vuln Store]', e); this._vraw = null; return { dets, qs }; }
                const keys = new Set(); for (const d of dets) for (const k in d) keys.add(k);
                this._vraw = { rev, at: Date.now(), dets, qs, keys };
                return this._vraw;
            }
            async _buildVulnWhole(retKey) {
                const gen = this._vdGen = (this._vdGen || 0) + 1;
                const raw = await this.vulnRaw();
                let dets = raw.dets.slice(), qs = raw.qs;
                const qmap = new Map(qs.map(q => [q.qid, q]));
                // v4.35: the EPSS threshold from Status rules, cached once (not per detection), and the exploitation
                // signals (EPSS score + CISA KEV flag) attached to every QID.
                PriorityEngine.setEpssThreshold(StatusEngine.settings().epssThreshold);
                Epss.attach(qmap);
                const byAsset = new Map(), byQid = new Map();
                // Qualys "Fixed" rows are proof for remediation checks only: every count, list and tier uses open findings.
                const all = dets;
                const ex = StatusEngine.exIndex(), isEx = (d) => { const e = ex.get(d.asset); return !!(e && e.qids.has(String(d.qid))); };
                dets = all.filter(d => RemediationVerifier.ACTIVE(d.status));
                // v4.30: a Retired machine's open findings are kept (its machine page lists them) but never counted
                const retiredBy = new Map();
                dets = dets.filter(d => { if (!StorageService.isRetired(d.asset)) return true; if (!retiredBy.has(d.asset)) retiredBy.set(d.asset, []); retiredBy.get(d.asset).push(d); const q = qmap.get(d.qid) || {}; d.tier = PriorityEngine.tier(d, q); d.exploited = PriorityEngine.isExploited(q); d.epss = q.epss || 0; return false; });
                const excepted = dets.filter(isEx);                 // in-date per-finding exceptions: shown apart, never counted
                dets = dets.filter(d => !isEx(d));
                const exBy = new Map();                             // v4.13: listed (flagged ⚑) when the Risk-accepted switch is on
                excepted.forEach(d => { const q = qmap.get(d.qid) || {}; d.tier = PriorityEngine.tier(d, q); d.exploited = PriorityEngine.isExploited(q); d.epss = q.epss || 0; d.accF = ex.get(d.asset).qids.get(String(d.qid)); if (!exBy.has(d.asset)) exBy.set(d.asset, []); exBy.get(d.asset).push(d); });
                dets.forEach(d => {
                    const q = qmap.get(d.qid) || {};
                    d.tier = PriorityEngine.tier(d, q);
                    d.exploited = PriorityEngine.isExploited(q);
                    d.epss = q.epss || 0;
                    if (!byAsset.has(d.asset)) byAsset.set(d.asset, []);
                    byAsset.get(d.asset).push(d);
                    if (!byQid.has(d.qid)) byQid.set(d.qid, []);
                    byQid.get(d.qid).push(d);
                });
                const vd = StatusEngine.annotate({ dets, all, excepted, exBy, ex, qmap, byAsset, byQid, retiredBy });
                if (gen === this._vdGen) { this._vd = vd; this._vdRet = retKey; }       // not one overtaken by a newer build
                return vd;
            }

            loadVulnMeta() {
                const m = StorageService.load(StorageService.KEYS.VULN_META);
                return (m && !Array.isArray(m)) ? m : { imports: [], truncated: false };
            }

            // Registered assets in scope joined to their detections, with the filters applied at detection level.
            // v4.13: risk-accepted machines and accepted findings follow the Risk-accepted switch (official: true = never included).
            // The old riskStatus filter is gone; hidden = what the switch leaves out within the other filters.
            async scopedData({ owner = 'ALL', exposure = 'ALL', patchable = 'ALL', severity = 'ALL', tier = 'ALL', p = 'ALL', official = false, whole = false } = {}) {
                const vd = await this.getVulnData({ whole });      // whole: true = every finding, whatever the Known exploited switch says (v4.38.2)
                const reg = StorageService.live();
                const regMap = new Map(reg.map(r => [r.normalizedName, r]));
                const sums = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(s => [s.name, s]));
                const show = !official && RiskView.on();
                const teamScope = reg.filter(r => (owner === 'ALL' || r.owner === owner) && (exposure === 'ALL' || (r.exposure || 'Unknown') === exposure));
                const accM = new Map(teamScope.map(r => [r.normalizedName, RiskView.machine(r, vd.ex)]).filter(x => x[1]));
                const inScope = show ? teamScope : teamScope.filter(r => !accM.has(r.normalizedName));
                const names = new Set(inScope.map(r => r.normalizedName));
                const keep = (d) => !(patchable === 'YES' && !d.patchable) && !(severity === '5' && d.sev < 5) && !(severity === '4+' && d.sev < 4) && !(tier !== 'ALL' && d.tier > +tier) && !(p !== 'ALL' && (d.p || 5) > +p);
                const hidden = { machines: 0, findings: 0, expiring: 0 };
                const hm = new Set();
                for (const r of teamScope) {
                    const name = r.normalizedName, a = accM.get(name);
                    if (a) { const n = (vd.byAsset.get(name) || []).filter(keep).length + (vd.exBy?.get(name) || []).filter(keep).length; if (n) { hm.add(name); if (RiskView.expiring(a)) hidden.expiring++; } }
                    const f = (vd.exBy?.get(name) || []).filter(keep);
                    if (!a) { hidden.findings += f.length; f.forEach(d => { if (RiskView.expiring(d.accF)) hidden.expiring++; }); }
                }
                hidden.machines = hm.size;
                const dets = [];
                const stats = new Map();
                for (const name of names) {
                    const list = show ? [...(vd.byAsset.get(name) || []), ...(vd.exBy?.get(name) || [])] : (vd.byAsset.get(name) || []);
                    const am = accM.get(name) || null;
                    for (const d of list) {
                        d.accM = am;
                        if (!keep(d)) continue;
                        dets.push(d);
                        if (!stats.has(name)) stats.set(name, PriorityEngine.blank());
                        PriorityEngine.accumulate(stats.get(name), d);
                    }
                }
                const assets = [...stats].map(([name, s]) => {
                    const r = regMap.get(name) || {}, sum = sums.get(name) || {};
                    return { name, ...s, owner: r.owner || 'Unknown', service: r.service || 'Unclassified', exposure: r.exposure || 'Unknown', riskStatus: r.riskStatus || 'Open', criticality: sum.criticality || 0, truRisk: sum.truRisk || 0,
                        tier: StatusEngine.tierOf(r), tierE: StatusEngine.effTier(r), r, acc: accM.get(name) || null };
                }).sort(PriorityEngine.sortAssets);
                return { vd, inScope, dets, assets, regMap, hidden, show };
            }

            // Per-asset rollup kept in localStorage so the dashboard and risk register can read it synchronously.
            buildAssetSummaries(detArr, qmap, assetInfo, regByNorm) {
                const by = new Map();
                detArr.forEach(d => {
                    const q = qmap.get(d.qid) || {};
                    d.tier = PriorityEngine.tier(d, q);
                    d.exploited = PriorityEngine.isExploited(q);
                    d.epss = q.epss || 0;
                    let s = by.get(d.asset);
                    if (!s) {
                        const info = assetInfo.get(d.asset) || {}, r = regByNorm[d.asset] || {};
                        s = { ...PriorityEngine.blank(), assetId: info.assetId, name: d.asset, owner: r.owner, service: r.service || 'Unclassified', exposure: r.exposure, riskStatus: r.riskStatus || 'Open', truRisk: info.truRisk || 0, criticality: info.criticality || 0 };
                        by.set(d.asset, s);
                    }
                    if (RemediationVerifier.ACTIVE(d.status)) PriorityEngine.accumulate(s, d);
                });
                return [...by.values()];
            }

            // ------------------------------------------
            // Coverage banner: says how much of the estate the vulnerability data actually describes
            // ------------------------------------------

            // End of Life report: OS dates (your table, then endoflife.date, plus the Qualys stage), hardware stage, EOL software from scans.
            async renderEOL(showAll = false, refetch = false) {
                const $ = (id) => document.getElementById(id);
                const scope = $('eol-scope-selector').value;
                $('eol-title').textContent = scope === 'ALL' ? 'Estate End of Life Report' : `${scope} Team End of Life Report`;
                $('eol-date').textContent = new Date().toLocaleDateString('en-GB', { month: 'long', year: 'numeric', day: 'numeric' });

                const reg = StorageService.live().filter(r => scope === 'ALL' || r.owner === scope);
                const own = StorageService.peek(StorageService.KEYS.EOL_DATES) || [];
                const products = reg.map(r => EolDates.match(r.os)?.product).filter(Boolean);
                if (refetch || !this._eolLoaded || EolDates.needsFetch(products)) $('eol-notice').innerHTML = '<div class="rounded-lg border p-4 text-sm bg-gray-50 text-gray-600">Looking up end-of-life dates on endoflife.date…</div>';
                const seq = this._eolSeq = (this._eolSeq || 0) + 1;      // a slower earlier render must not paint over this one
                const [vd, dates] = await Promise.all([this.getVulnData(), EolDates.load(products, refetch), RemediationService.refreshQuiet()]);
                this._eolLoaded = true;
                if (this.currentView !== 'eol' || seq !== this._eolSeq) return;
                // v4.13 Risk-accepted switch: hidden = risk-accepted machines left out of the whole report (counted in the note)
                { const hid = RiskView.machineHidden(reg.map(r => r.normalizedName), vd.ex); this.accNote(hid);
                  if (!RiskView.on()) { const acc = RiskView.machineSet(vd.ex); for (let i = reg.length - 1; i >= 0; i--) if (acc.has(reg[i].normalizedName)) reg.splice(i, 1); } }

                const known = reg.filter(r => !r.unrecognised);
                const sums = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(x => [x.name, x]));
                const names = new Set(reg.map(r => r.normalizedName));
                const empty = (c, m) => `<tr><td colspan="${c}" class="px-2 py-4 text-center text-gray-500 italic">${m}</td></tr>`;
                const crit = (r) => (sums.get(r.normalizedName)?.criticality) || r.qualysCriticality || 0;
                const tru = (r) => (sums.get(r.normalizedName)?.truRisk) || 0;
                const daysTxt = (v) => { if (typeof v !== 'string') return ''; const d = EolDates.days(v); return d < 0 ? `${fmtNum(-d)} days ago` : `in ${fmtNum(d)} days`; };

                // EOL software: QIDs titled "EOL/Obsolete ...", distinct assets in scope.
                const swByAsset = new Map(), sw = [];
                const swAcc = RiskView.on() ? (vd.excepted || []) : [];          // accepted findings too, when the switch shows them
                const swQids = new Map(vd.byQid); swAcc.forEach(d => { swQids.set(d.qid, [...(swQids.get(d.qid) || []), d]); });
                for (const [qid, list] of swQids) {
                    const q = vd.qmap.get(qid);
                    if (!Lifecycle.isEolQid(q)) continue;
                    const assets = new Set(list.map(d => d.asset).filter(n => names.has(n)));
                    if (!assets.size) continue;
                    sw.push({ qid, title: plain(q.title).replace(/^EOL\/Obsolete (Software|Operating System):\s*/i, '').replace(/\s+Detected$/i, ''), os: /Operating System/i.test(q.title), assets });
                    assets.forEach(n => { if (!swByAsset.has(n)) swByAsset.set(n, []); swByAsset.get(n).push(qid); });
                }
                sw.sort((a, b) => b.assets.size - a.assets.size || a.title.localeCompare(b.title));

                // Notice
                const seen = known.filter(r => r.lifecycleSeen);
                const last = seen.reduce((m, r) => r.lifecycleSeen > m ? r.lifecycleSeen : m, '');
                const meta = this.loadVulnMeta();
                const withScan = known.filter(r => sums.has(r.normalizedName)).length;
                const box = (cls, inner) => `<div class="rounded-lg border p-4 text-sm ${cls}">${inner}</div>`;
                let notice = '';
                if (!seen.length) notice = box('bg-amber-50 border-amber-300 text-amber-900', `<strong>⚠️ No lifecycle data from Qualys yet.</strong> Re-import the Qualys asset export (Asset Datalist CSV with the <em>Operating System Lifecycle Stage</em> and <em>Hardware Lifecycle Stage</em> columns) on <button class="underline" onclick="app.switchView('import')">Import Data</button>. Assets already in the register are updated in place; nothing is queued for review again. Until then the hardware section is empty and RHEL minor releases are not caught, which does <strong>not</strong> mean nothing is end of life.`);
                else notice = box(seen.length === known.length ? 'bg-gray-50 border-gray-200 text-gray-700' : 'bg-amber-50 border-amber-300 text-amber-900', `${seen.length === known.length ? '✅' : '⚠️'} Qualys lifecycle stages known for <strong>${fmtNum(seen.length)} of ${fmtNum(known.length)}</strong> ${scope === 'ALL' ? 'registered' : esc(scope)} assets (asset export imported ${esc(new Date(last).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }))}).${seen.length < known.length ? ' The rest were not in that export: re-import a full asset export to cover them.' : ''}`);
                if (dates.failed.length) notice += box('bg-amber-50 border-amber-300 text-amber-900 mt-2', `⚠️ Could not reach endoflife.date for: ${esc(dates.failed.join(', '))}. ${Object.keys(dates.data).length ? 'The last saved dates are used where there are some; ' : ''}releases without a date fall back to your table and the Qualys stage. Try <strong>↻ Dates</strong> later.`);
                notice += `<p class="text-xs text-gray-500 mt-2">End-of-life software comes from the vulnerability exports, which cover ${fmtNum(withScan)} of ${fmtNum(known.length)} assets${meta.imports.length ? '' : ' (none imported yet)'}; export with the EOL/Obsolete QIDs included to see all of it.</p>`;
                $('eol-notice').innerHTML = notice;

                // Per asset: dates resolved once per OS string.
                const resCache = new Map();
                const resolve = (r) => { const st = Lifecycle.stageOf(r), k = (r.os || '') + '|' + st; if (!resCache.has(k)) resCache.set(k, EolDates.resolve(r.os, st, own, dates.data)); return resCache.get(k); };
                const rows = reg.map(r => {
                    const life = resolve(r), hwR = Lifecycle.hwRank(r.hwLifecycle), swList = swByAsset.get(r.normalizedName) || [];
                    return { r, life, hwR, sw: swList, crit: crit(r), tier: StatusEngine.tierOf(r) || 0, tru: tru(r) };
                });
                const cnt = (b) => rows.filter(x => x.life.bucket === b);
                const b0 = cnt(0), b1 = cnt(1), b2 = cnt(2), b4 = cnt(4);
                const hwObs = rows.filter(x => x.hwR === 0), hwEos = rows.filter(x => x.hwR === 1);
                const critHi = (l) => l.filter(x => x.tier === 1).length;     // v4.15: Tier 1 (your tiers), not Qualys criticality

                const tile = (label, value, sub, cls, onclick) => `<button type="button" onclick="${onclick}" title="Show these assets in the list below" class="text-left p-4 rounded hover:ring-2 hover:ring-slate-400 ${cls}"><p class="text-[10px] text-gray-500 uppercase font-semibold">${label}</p><p class="text-xl font-bold text-gray-900">${value}</p>${sub ? `<p class="text-[11px] text-gray-500 mt-0.5">${sub}</p>` : ''}<p class="text-[10px] text-blue-700 mt-1 print-hide">Show these ↓</p></button>`;
                $('eol-summary').innerHTML =
                    tile('⛔ OS unsupported', fmtNum(b0.length), `no security fixes · ${fmtNum(critHi(b0))} Tier 1`, 'bg-red-50 border border-red-300', "app.eolTile([0], ['os'])") +
                    tile('🔶 Ends within 6 months', fmtNum(b1.length), `${fmtNum(critHi(b1))} Tier 1`, 'bg-orange-50 border border-orange-300', "app.eolTile([1], ['os'])") +
                    tile('⚠ Ends in 6–12 months', fmtNum(b2.length), `${fmtNum(critHi(b2))} Tier 1`, 'bg-amber-50 border border-amber-300', "app.eolTile([2], ['os'])") +
                    tile('⛔ EOL software', fmtNum(swByAsset.size), `assets · ${fmtNum(sw.length)} products found by scans`, 'bg-red-50 border border-red-300', "app.eolTile([0, 1, 2, 3, 4], ['sw'])") +
                    tile('Hardware', `${fmtNum(hwObs.length)} <span class="text-sm font-medium text-gray-500">obsolete</span>`, `${fmtNum(hwEos.length)} end of sale (still supported)`, 'bg-slate-50 border', "app.eolTile([0, 1, 2, 3, 4], ['hw'])");
                $('eol-summary-note').innerHTML = `<p class="text-[11px] text-gray-500">No end-of-life date known for ${fmtNum(b4.length)} of ${fmtNum(rows.length)} assets (mostly unidentified or network devices, or an OS name without a version): see section 6 to add dates.</p>`;

                const RIX = RemediationVerifier.index();
                const trackBtn = (kind, i, tasks, names) => { const c = RemediationVerifier.chip(tasks, names); return `<span class="inline-flex gap-1 items-center print-hide">${c}<button class="write-only text-[11px] text-blue-700 border border-blue-300 rounded px-1.5 py-0.5 hover:bg-blue-50 whitespace-nowrap" onclick="event.stopPropagation(); app.trackEol('${kind}', ${i})" title="Create a remediation task for ${c ? 'the assets not tracked yet' : 'these assets'}">＋${c ? '' : ' Track'}</button></span>`; };
                // OS releases
                const fam = new Map();
                rows.forEach(x => {
                    const k = Lifecycle.osFamily(x.r.os) + '|' + x.life.bucket + '|' + x.life.secEnd;
                    if (!fam.has(k)) fam.set(k, { os: Lifecycle.osFamily(x.r.os), life: x.life, stage: Lifecycle.stageOf(x.r) || (x.r.osOverride ? 'edited in the register' : ''), n: 0, owners: new Map(), crit: 0, assets: [] });
                    const f = fam.get(k); f.n++; f.crit = Math.max(f.crit, x.crit); f.assets.push(x.r.normalizedName);
                    const o = x.r.owner || 'Unknown'; f.owners.set(o, (f.owners.get(o) || 0) + 1);
                });
                const famAll = [...fam.values()];
                const dateKey = (l) => typeof l.secEnd === 'string' ? l.secEnd : (l.secEnd === true ? '0000' : '9999');
                const famList = famAll.filter(f => f.life.bucket <= 2).sort((a, b) => a.life.bucket - b.life.bucket || dateKey(a.life).localeCompare(dateKey(b.life)) || b.n - a.n);
                const srcCell = (l) => l.link ? `<a class="underline text-blue-700" href="${esc(l.link)}" target="_blank" rel="noopener noreferrer">${esc(l.source)}</a>` : esc(l.source || '-');
                $('eol-os').innerHTML = famList.length ? famList.map(f => `<tr><td class="px-2 py-2 text-gray-700">${esc(f.os)}${f.life.note ? `<div class="text-[11px] text-gray-500 mt-0.5">ℹ ${esc(f.life.note)}</div>` : ''}</td><td class="px-2 py-2 whitespace-nowrap">${esc(EolDates.fmt(f.life.secEnd))}<div class="text-[10px] text-gray-500">${esc(f.life.wider ? 'this release; ' + f.life.wider : daysTxt(f.life.secEnd))}</div></td><td class="px-2 py-2">${EolDates.badge(f.life.bucket)}${f.stage ? `<div class="text-[10px] text-gray-500 mt-0.5">Qualys: ${esc(f.stage)}</div>` : ''}</td><td class="px-2 py-2 text-xs text-gray-600 whitespace-nowrap">${esc(EolDates.fmt(f.life.mainEnd))}</td><td class="px-2 py-2 text-right font-mono">${fmtNum(f.n)}</td><td class="px-2 py-2 text-xs text-gray-600">${[...f.owners].sort((a, b) => b[1] - a[1]).map(([o, n]) => `${esc(o)} ${n}`).join(', ')}</td><td class="px-2 py-2 text-center font-mono">${f.crit || '-'}</td><td class="px-2 py-2 text-xs">${srcCell(f.life)}</td><td class="px-2 py-2 text-right">${trackBtn('os', famList.indexOf(f), RIX.byKey.get('os|' + f.os), f.assets)}</td></tr>`).join('')
                    : empty(9, 'No operating system in this scope ends within a year.');
                const later = famAll.filter(f => f.life.bucket === 3), nod = famAll.filter(f => f.life.bucket === 4);
                $('eol-os-more').textContent = `Not listed: ${fmtNum(later.reduce((n, f) => n + f.n, 0))} assets on ${fmtNum(later.length)} releases supported for over a year, ${fmtNum(nod.reduce((n, f) => n + f.n, 0))} assets with no date (section 6).`;

                $('eol-sw').innerHTML = sw.length ? sw.slice(0, 25).map(x => `<tr class="cursor-pointer hover:bg-blue-50" data-q="${esc(x.qid)}" onclick="app.inspectQid(this.dataset.q, 'eol')"><td class="px-2 py-2 text-gray-700">${esc(x.title)}${x.os ? ' <span class="text-[10px] text-gray-500">(OS)</span>' : ''} <span class="text-[10px] text-gray-400 font-mono">QID ${esc(x.qid)}</span></td><td class="px-2 py-2 text-right font-mono">${fmtNum(x.assets.size)}</td><td class="px-2 py-2 text-right">${trackBtn('sw', sw.indexOf(x), [...(RIX.byKey.get('eolsw|' + x.qid) || []), ...(RIX.byQid.get(String(x.qid)) || [])], [...x.assets])}</td></tr>`).join('') + (sw.length > 25 ? `<tr><td colspan="3" class="px-2 py-2 text-xs text-gray-500">+${sw.length - 25} more products</td></tr>` : '')
                    : empty(3, meta.imports.length ? 'None in the imported vulnerability exports.' : 'No vulnerability export imported yet.');

                const hw = new Map();
                rows.filter(x => x.hwR <= 1).forEach(x => {
                    const k = (x.r.hardwareName || 'Unknown model') + '|' + x.r.hwLifecycle;
                    if (!hw.has(k)) hw.set(k, { name: x.r.hardwareName || 'Unknown model', stage: x.r.hwLifecycle, rank: x.hwR, n: 0, assets: [] });
                    hw.get(k).n++; hw.get(k).assets.push(x.r.normalizedName);
                });
                const hwList = [...hw.values()].sort((a, b) => a.rank - b.rank || b.n - a.n);
                this.eolLists = { fam: famList, sw, hw: hwList };
                $('eol-hw').innerHTML = hwList.length ? hwList.slice(0, 25).map(h => `<tr><td class="px-2 py-2 text-gray-700">${esc(h.name)}</td><td class="px-2 py-2">${Lifecycle.hwBadge(h.stage)}</td><td class="px-2 py-2 text-right font-mono">${fmtNum(h.n)}</td><td class="px-2 py-2 text-right">${trackBtn('hw', hwList.indexOf(h), RIX.byKey.get('hw|' + h.name), h.assets)}</td></tr>`).join('')
                    : empty(4, seen.length ? 'No hardware out of sale or support in this scope.' : 'No lifecycle data imported yet.');

                // Assets: kept so the filters can redraw the list without fetching again.
                const ras = new Map((StorageService.peek(StorageService.KEYS.RISK_ACCEPTANCES) || []).filter(a => a.status === 'Risk Accepted').map(a => [a.asset, a]));
                rows.forEach(x => { x.issues = this.eolIssues(x, vd); x.ra = ras.get(x.r.normalizedName) || null; });
                this.eolCtx = { rows, scope, vd };
                this.renderEOLAssets(showAll);

                // Section 6: own table + releases with no date
                const allReg = StorageService.live();
                const used = (e) => allReg.filter(r => String(r.os || '').toLowerCase().includes(String(e.match).toLowerCase())).length;
                $('eol-own').innerHTML = own.length ? own.map((e, i) => `<tr><td class="px-2 py-2 font-mono text-xs">${esc(e.match)}</td><td class="px-2 py-2">${esc(EolDates.fmt(e.secEnd))} ${EolDates.badge(EolDates.bucketFor(e.secEnd || null, ''))}</td><td class="px-2 py-2 text-xs">${esc(EolDates.fmt(e.mainEnd))}</td><td class="px-2 py-2 text-xs text-gray-600">${esc(e.note || '')}${e.by ? `<div class="text-[10px] text-gray-400">${esc(e.by)}, ${esc(new Date(e.at).toLocaleDateString('en-GB'))}</div>` : ''}</td><td class="px-2 py-2 text-right font-mono">${fmtNum(used(e))}</td><td class="px-2 py-2 text-right"><button class="write-only text-xs text-blue-700 underline mr-2" data-i="${i}" onclick="app.eolEditOwn(+this.dataset.i)">Edit</button><button class="write-only text-xs text-red-700 underline" data-i="${i}" onclick="app.eolDeleteOwn(+this.dataset.i)">Delete</button></td></tr>`).join('')
                    : empty(6, 'No dates of your own yet.');
                const nodList = nod.sort((a, b) => b.n - a.n).filter(f => f.os !== 'Unknown OS');
                $('eol-nodate').innerHTML = nodList.length ? `<ul class="divide-y border rounded">${nodList.slice(0, 40).map(f => `<li class="flex justify-between items-center px-3 py-1.5"><span class="text-gray-700">${esc(f.os)} <span class="text-[10px] text-gray-500">${f.stage ? 'Qualys: ' + esc(f.stage) : ''}</span></span><span class="flex items-center gap-3"><span class="font-mono text-xs">${fmtNum(f.n)} assets</span><button class="write-only text-xs text-blue-700 underline" data-m="${esc(f.os)}" onclick="app.eolPrefill(this.dataset.m)">Add date</button></span></li>`).join('')}</ul>${nodList.length > 40 ? `<p class="text-xs text-gray-500 mt-1">+${nodList.length - 40} more</p>` : ''}`
                    : '<p class="text-gray-500 italic">Every release in this scope has a date.</p>';
            }

            // Each asset's problems: { type: os|sw|hw, status: bucket 0-4, action: text }. Status filters run on these.
            eolIssues(x, vd) {
                const r = x.r, l = x.life, out = [];
                const when = typeof l.secEnd === 'string' ? EolDates.fmt(l.secEnd) : '';
                if (l.behind && l.bucket <= 3) out.push({ type: 'os', status: l.bucket, action: `Minor update to ${l.behind} (dnf update; no rebuild)` });
                else if (l.bucket === 0) out.push({ type: 'os', status: 0, action: `Upgrade OS now (${l.label || Lifecycle.osFamily(r.os)} has no security fixes)` });
                else if (l.bucket <= 2) out.push({ type: 'os', status: l.bucket, action: `Plan OS upgrade before ${when}` });
                else out.push({ type: 'os', status: l.bucket, action: '' });
                if (x.sw.length) {
                    const t = x.sw.map(q => plain(vd.qmap.get(q)?.title || q).replace(/^EOL\/Obsolete (Software|Operating System):\s*/i, '').replace(/\s+Detected$/i, ''));
                    out.push({ type: 'sw', status: 0, action: `Remove or upgrade: ${[...new Set(t)].join('; ')}` });
                }
                if (x.hwR === 0) out.push({ type: 'hw', status: 0, action: `Replace hardware (${r.hardwareName || 'model unknown'}: obsolete, no support)` });
                else if (x.hwR === 1) out.push({ type: 'hw', status: 3, action: `Plan hardware refresh (${r.hardwareName || 'model'}: end of sale)` });
                return out;
            }

            static EOL_DEFAULT_FILTERS() { return { status: new Set([0, 1, 2]), reason: new Set(['os', 'sw', 'hw']), crit: 0, q: '', field: 'ALL' }; }
            get eolF() {
                if (!this._eolF) { const d = App.EOL_DEFAULT_FILTERS(), p = Prefs.get('eol'); this._eolF = p ? { ...d, status: new Set(p.status || [...d.status]), reason: new Set(p.reason || [...d.reason]), crit: +p.crit || 0, field: p.field || 'ALL' } : d; }
                return this._eolF;
            }
            eolRemember() { const f = this.eolF; Prefs.set('eol', { status: [...f.status], reason: [...f.reason], crit: f.crit, field: f.field }); }
            eolToggle(kind, v) { const set = this.eolF[kind]; if (set.has(v)) set.delete(v); else set.add(v); this.eolRemember(); this.renderEOLAssets(); }
            eolSetFilter(kind, v) { this.eolF[kind] = kind === 'crit' ? +v : v; this.eolRemember(); this.renderEOLAssets(); }
            eolSearch(v) { clearTimeout(this._eolQ); this._eolQ = setTimeout(() => { this.eolF.q = v; this.renderEOLAssets(); }, 200); }
            eolResetFilters() { this._eolF = App.EOL_DEFAULT_FILTERS(); this.eolRemember(); document.getElementById('eol-f-crit').value = '0'; document.getElementById('eol-f-q').value = ''; document.getElementById('eol-f-field').value = 'ALL'; this.renderEOLAssets(); }
            // Summary tiles: jump to exactly the assets behind the number.
            eolTile(status, reason) {
                this._eolF = { ...App.EOL_DEFAULT_FILTERS(), status: new Set(status), reason: new Set(reason) }; this.eolRemember();
                document.getElementById('eol-f-crit').value = '0'; document.getElementById('eol-f-q').value = ''; document.getElementById('eol-f-field').value = 'ALL';
                this.renderEOLAssets();
                document.getElementById('eol-f-summary').scrollIntoView({ behavior: 'smooth', block: 'start' });
            }

            // The rows that pass the filters, most urgent matching problem first.
            eolFiltered() {
                const f = this.eolF, search = TextSearch.compile(f.q);
                const out = [];
                if (!search.ok) return out;
                for (const x of this.eolCtx?.rows || []) {
                    if (f.crit > 0 && f.crit <= 2 && !(x.tier && x.tier <= f.crit)) continue;      // Tier 1, or Tier 1-2
                    const hit = x.issues.filter(i => f.reason.has(i.type) && f.status.has(i.status));
                    if (!hit.length) continue;
                    let found = [];
                    if (!search.empty) {
                        const all = { Name: [x.r.originalName, x.r.normalizedName], OS: [x.r.os, Lifecycle.osFamily(x.r.os), x.r.qualysOs], Owner: x.r.owner, Service: x.r.service, Hardware: x.r.hardwareName };
                        found = TextSearch.match(search, f.field === 'ALL' ? all : { [f.field]: all[f.field] });
                        if (!found) continue;
                    }
                    out.push({ ...x, worst: Math.min(...hit.map(i => i.status)), hit, found: f.field === 'ALL' && !found.includes('Name') ? found : [] });
                }
                return out.sort((a, b) => a.worst - b.worst || (a.tier || 2) - (b.tier || 2) || b.tru - a.tru || a.r.normalizedName.localeCompare(b.r.normalizedName));
            }

            eolFilterText() {
                const f = this.eolF, B = EolDates.BUCKETS, R = { os: 'OS', sw: 'EOL software', hw: 'Hardware' };
                return `Status: ${[...f.status].sort().map(i => B[i].label).join(', ') || 'none'} · Reason: ${['os', 'sw', 'hw'].filter(k => f.reason.has(k)).map(k => R[k]).join(', ') || 'none'}${f.crit ? ` · Criticality ${f.crit === 5 ? '5' : '4-5'}` : ''}${f.q.trim() ? ` · Search${f.field !== 'ALL' ? ' in ' + f.field.toLowerCase() : ''} “${f.q.trim()}”` : ''}`;
            }

            renderEOLAssets(showAll = false) {
                const $ = (id) => document.getElementById(id);
                if (!this.eolCtx) return;
                const f = this.eolF, B = EolDates.BUCKETS;
                const chip = (on, label, onclick) => `<button onclick="${onclick}" aria-pressed="${on}" class="px-2 py-0.5 rounded-full border text-xs ${on ? 'bg-slate-800 text-white border-slate-800 font-semibold' : 'bg-white text-gray-600 border-gray-300'}">${on ? '☑' : '☐'} ${esc(label)}</button>`;
                const all = this.eolCtx.rows;
                const countFor = (pred) => all.filter(x => x.issues.some(pred) && (!(f.crit > 0 && f.crit <= 2) || (x.tier && x.tier <= f.crit))).length;
                $('eol-f-status').innerHTML = B.map((b, i) => chip(f.status.has(i), `${b.label} (${fmtNum(countFor(it => it.status === i && f.reason.has(it.type)))})`, `app.eolToggle('status', ${i})`)).join('');
                $('eol-f-reason').innerHTML = [['os', 'Operating system'], ['sw', 'EOL software'], ['hw', 'Hardware']].map(([k, label]) => chip(f.reason.has(k), `${label} (${fmtNum(countFor(it => it.type === k && f.status.has(it.status)))})`, `app.eolToggle('reason', '${k}')`)).join('');

                const sc = TextSearch.compile(f.q);
                $('eol-f-err').textContent = sc.ok ? '' : sc.error;
                const list = this.eolFiltered();
                const RIX = RemediationVerifier.index();
                this._eolAll = showAll;
                { const t = document.getElementById('eol-assets-table'); if (t) t.dataset.partial = !showAll && list.length > 25 ? '1' : ''; }
                const shown = showAll ? list : list.slice(0, 25);      // v4.16: summary first; Show all for the rest (and always when printing)
                $('eol-f-summary').innerHTML = `<strong>${fmtNum(list.length)} assets</strong> · ${esc(this.eolFilterText())}`;
                const empty = `<tr><td colspan="8" class="px-2 py-4 text-center text-gray-500 italic">No assets match these filters.</td></tr>`;
                $('eol-assets').innerHTML = shown.length ? shown.map(x => {
                    const r = x.r, l = x.life;
                    const acts = x.issues.filter(i => i.action).sort((a, b) => a.status - b.status);
                    const actHtml = acts.map(i => `<div class="${x.hit.includes(i) ? 'text-gray-800' : 'text-gray-400'}">${i.status === 0 ? '⛔ ' : i.status <= 2 ? '▸ ' : '· '}${esc(i.action)}</div>`).join('')
                        + (x.ra ? `<div class="mt-0.5">${RiskView.flag(x.ra, true)}</div>` : '');
                    return `<tr class="cursor-pointer hover:bg-blue-50 align-top" data-n="${esc(r.normalizedName)}" onclick="app.openAssetDetail(this.dataset.n)"><td class="px-2 py-2 font-medium text-gray-700 max-w-[200px]"><div class="truncate" title="${esc(r.originalName || r.normalizedName)}">${esc(r.originalName || r.normalizedName)}</div><div class="text-[10px] text-gray-500">${esc(r.service || 'Unclassified')}${x.found.length ? ` · <span class="text-gray-400">matched: ${esc(x.found.join(', ').toLowerCase())}</span>` : ''}</div></td><td class="px-2 py-2 text-xs">${esc(r.owner || 'Unknown')}</td><td class="px-2 py-2 text-center text-xs">${StatusEngine.tierCell(r)}</td><td class="px-2 py-2">${x.tru ? PriorityEngine.truRiskBadge(x.tru) : '<span class="text-gray-400">-</span>'}</td><td class="px-2 py-2">${EolDates.badge(x.worst)}</td><td class="px-2 py-2 text-xs text-gray-600 max-w-[200px]">${esc(Lifecycle.osFamily(r.os))} ${Lifecycle.editedBadge(r)}<div class="text-[10px] text-gray-500">${l.bucket === 4 ? 'no date' : 'security fixes ' + esc(EolDates.fmt(l.secEnd))}${Lifecycle.stageOf(r) ? ' · Qualys ' + esc(Lifecycle.stageOf(r)) : ''}</div></td><td class="px-2 py-2 text-xs max-w-[320px]">${actHtml || '<span class="text-gray-400">-</span>'}</td><td class="px-2 py-2 text-right print-hide whitespace-nowrap">${RemediationVerifier.chip((RIX.byAsset.get(r.normalizedName) || []).filter(t => t.type === 'eol'))} <button class="write-only text-[11px] text-blue-700 border border-blue-300 rounded px-1.5 py-0.5 hover:bg-blue-50" data-n="${esc(r.normalizedName)}" onclick="event.stopPropagation(); app.trackEolAsset(this.dataset.n)" title="Create a remediation task for this asset">＋</button></td></tr>`;
                }).join('') : empty;
                $('eol-more').innerHTML = list.length > shown.length ? `<button onclick="app.renderEOLAssets(true)" class="text-sm text-blue-700 underline">Show all ${fmtNum(list.length)} assets (${fmtNum(list.length - shown.length)} more)</button> <span class="text-xs text-gray-500">Printing always includes them all.</span>` : '';
            }

            eolExportCSV() {
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const all0 = this.eolFiltered(), keepN = App.cfKeep(new Set(all0.map(x => x.r.normalizedName)), ColFilter.tableIn('eol', t => !!t.querySelector('tbody tr[data-n]')));
                const list = all0.filter(x => keepN.has(x.r.normalizedName) && ColFilter.machineOk(x.r.normalizedName, reg));
                if (!list.length) { this.toast ? this.toast('No assets match these filters') : null; return; }
                // Cells starting = + - @ would run as formulas in Excel: prefix them.
                const safe = (v) => { const t = String(v ?? ''); return /^[=+\-@\t\r]/.test(t) ? "'" + t : t; };
                const B = EolDates.BUCKETS;
                const data = list.map(x => {
                    const r = x.r, l = x.life;
                    return [r.originalName || r.normalizedName, r.owner || 'Unknown', r.service || 'Unclassified', x.crit || '', Math.round(x.tru) || '', B[x.worst].label,
                        Lifecycle.osFamily(r.os) + (r.osOverride ? ` (edited; Qualys: ${r.qualysOs || '-'})` : ''), Lifecycle.stageOf(r), typeof l.secEnd === 'string' ? l.secEnd : EolDates.fmt(l.secEnd), l.source || '',
                        r.hardwareName || '', r.hwLifecycle || '', x.sw.length,
                        x.issues.filter(i => i.action).sort((a, b) => a.status - b.status).map(i => i.action).join(' | '),
                        x.ra ? `Risk accepted${x.ra.expDate ? ' until ' + x.ra.expDate : ''}` : ''].map(safe);
                });
                const head = ['Asset', 'Owner', 'Service', 'Criticality', 'TruRisk', 'Status', 'Operating system', 'Qualys OS stage', 'Security fixes end', 'Date source', 'Hardware', 'Hardware stage', 'EOL software count', 'Next action', 'Risk acceptance'];
                const csv = Papa.unparse([head, ...data]);
                const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' });
                const a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = App.cfCsvName(`eol_actions_${String(this.eolCtx.scope).replace(/[^A-Za-z0-9]+/g, '') || 'ALL'}_${new Date().toISOString().slice(0, 10)}.csv`);
                a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 5000);
            }

            // ==========================================
            // Remediation tracker
            // ==========================================
            static REM_DEFAULT() { return { status: new Set(RemediationService.OPEN), team: 'ALL', assignee: 'ALL', type: 'ALL', overdue: false, soon: false, q: '' }; }
            get remF() {
                if (!this._remF) { const d = App.REM_DEFAULT(), p = Prefs.get('rem'); this._remF = p ? { ...d, ...p, status: new Set(Array.isArray(p.status) ? p.status : [...d.status]), q: '' } : d; }
                return this._remF;
            }
            remRemember() { const f = this.remF; Prefs.set('rem', { status: [...f.status], team: f.team, assignee: f.assignee, type: f.type, overdue: f.overdue, soon: f.soon }); }
            get remSel() { if (!this._remSel) this._remSel = new Set(); return this._remSel; }
            remMsg(html, cls = 'bg-amber-50 border-amber-300 text-amber-900') { document.getElementById('rem-msg').innerHTML = html ? `<div class="rounded-lg border p-3 text-sm ${cls}">${html}</div>` : ''; }

            async renderRemediation(fetchFirst = false) {
                const $ = (id) => document.getElementById(id);
                if (fetchFirst) {
                    try { await RemediationService.refresh(); this.remMsg(''); }
                    catch (e) { this.remMsg('⚠️ ' + esc(e.message) + ' Showing the tasks loaded earlier.'); }
                    if (this.currentView !== 'remediation') return;
                }
                const people = await RemediationService.people();
                const f = this.remF, all = RemediationService.list();
                const me = RemediationService.me();
                // assignee filter + bulk lists
                const asel = $('rem-f-assignee');
                asel.innerHTML = `<option value="ALL">Anyone</option>${me ? `<option value="__me">Me (${esc(me)})</option>` : ''}<option value="__none">Unassigned</option>` + people.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
                asel.value = [...asel.options].some(o => o.value === f.assignee) ? f.assignee : 'ALL';
                $('rem-bulk-status').innerHTML = '<option value="">Status…</option>' + RemediationService.STATUSES.map(x => `<option>${esc(x)}</option>`).join('');
                $('rem-bulk-assignee').innerHTML = '<option value="">Assignee…</option><option value="__none">Unassigned</option>' + people.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
                $('rem-bulk-assignee').classList.toggle('hidden', !RemediationService.server());

                // tiles
                const open = all.filter(t => RemediationService.isOpen(t));
                const overdue = open.filter(t => RemediationService.overdue(t));
                const soon = open.filter(t => t.due && EolDates.days(t.due) >= 0 && EolDates.days(t.due) <= 14);
                const awaiting = all.filter(t => t.status === 'Fixed, awaiting scan');
                const month = new Date().toISOString().slice(0, 7);
                const closed = all.filter(t => t.status === 'Verified' && String(t.closedAt || '').slice(0, 7) === month);
                const tile = (label, n, sub, cls, act) => `<button type="button" onclick="${act}" class="text-left p-3 rounded border hover:ring-2 hover:ring-slate-400 ${cls}"><p class="text-[10px] uppercase font-semibold text-gray-500">${label}</p><p class="text-2xl font-bold text-gray-900">${fmtNum(n)}</p><p class="text-[11px] text-gray-500">${sub}</p></button>`;
                $('rem-tiles').innerHTML =
                    tile('Open tasks', open.length, `${fmtNum(open.reduce((n, t) => n + RemediationService.progress(t).total - RemediationService.progress(t).done, 0))} assets still to fix`, 'bg-white', "app.remTile('open')") +
                    tile('⚠ Overdue', overdue.length, 'past their due date', 'bg-red-50 border-red-300', "app.remTile('overdue')") +
                    tile('Due in 14 days', soon.length, 'open, due soon', 'bg-amber-50 border-amber-300', "app.remTile('soon')") +
                    tile('◕ Awaiting scan', awaiting.length, 'fixed, waiting for Qualys', 'bg-teal-50 border-teal-300', "app.remTile('awaiting')") +
                    tile('✔ Verified this month', closed.length, new Date().toLocaleDateString('en-GB', { month: 'long', year: 'numeric' }), 'bg-green-50 border-green-300', "app.remTile('closed')");

                // status chips
                $('rem-f-status').innerHTML = RemediationService.STATUSES.map(st => {
                    const on = f.status.has(st), n = all.filter(t => t.status === st).length;
                    return `<button data-s="${esc(st)}" onclick="app.remToggleStatus(this.dataset.s)" aria-pressed="${on}" class="px-2 py-0.5 rounded-full border text-xs ${on ? 'bg-slate-800 text-white border-slate-800 font-semibold' : 'bg-white text-gray-600 border-gray-300'}">${on ? '☑' : '☐'} ${esc(st)} (${fmtNum(n)})</button>`;
                }).join('');
                $('rem-f-team').value = f.team; $('rem-f-type').value = f.type; $('rem-f-overdue').checked = f.overdue; $('rem-f-soon').checked = f.soon;

                const list = this.remFiltered();
                const ids = new Set(list.map(t => t.id));
                [...this.remSel].forEach(id => { if (!ids.has(id)) this.remSel.delete(id); });
                const typeLabel = { vuln: 'Vulnerability', eol: 'End of life', other: 'Other' };
                $('rem-body').innerHTML = list.length ? list.map(t => {
                    const p = RemediationService.progress(t), pct = p.total ? Math.round(p.done / p.total * 100) : 0;
                    return `<tr class="cursor-pointer hover:bg-blue-50 align-top ${RemediationService.overdue(t) ? 'bg-red-50/40' : ''}" data-id="${esc(t.id)}" onclick="app.openTask(this.dataset.id)">
                        <td class="px-3 py-2" onclick="event.stopPropagation()"><input type="checkbox" class="write-only" data-id="${esc(t.id)}" ${this.remSel.has(t.id) ? 'checked' : ''} onchange="app.remToggleSel(this.dataset.id, this.checked)"></td>
                        <td class="px-3 py-2 max-w-[380px]"><span class="font-mono text-xs text-gray-500">${esc(t.id)}</span> ${t.reopened ? '<span class="text-[10px] font-bold text-red-800 border border-red-400 bg-red-50 rounded px-1">⚠ REOPENED</span> ' : ''}<span class="font-medium text-gray-800">${esc(t.title)}</span><div class="text-[11px] text-gray-500">${esc(typeLabel[t.type] || t.type)}${t.source?.label ? ' · ' + esc(t.source.label) : ''}${t.splitFrom ? ' · split from ' + esc(t.splitFrom) : ''}${(t.comments || []).length ? ` · 💬 ${t.comments.length}` : ''}${p.gone ? ` · <span class="text-gray-700" title="Their team was changed or they were retired, so they no longer count in this task">⇄ ${p.gone} machine${p.gone === 1 ? '' : 's'} left this task</span>` : ''}</div></td>
                        <td class="px-3 py-2 text-xs">${esc(t.team || '-')}</td>
                        <td class="px-3 py-2 text-xs">${t.assignee ? esc(t.assignee) : '<span class="text-gray-400">Unassigned</span>'}</td>
                        <td class="px-3 py-2 text-xs">${esc(RemediationService.prioLabel(t))}</td>
                        <td class="px-3 py-2 text-xs">${RemediationService.dueCell(t)}</td>
                        <td class="px-3 py-2">${RemediationService.statusBadge(t.status)}</td>
                        <td class="px-3 py-2 text-xs whitespace-nowrap">${fmtNum(p.done)} / ${fmtNum(p.total)} fixed<div class="h-1.5 bg-gray-200 rounded mt-1 w-24"><div class="h-1.5 bg-teal-600 rounded" style="width:${pct}%"></div></div></td>
                        <td class="px-3 py-2 text-xs font-mono">${esc(t.ticket || '')}</td></tr>`;
                }).join('') : `<tr><td colspan="9" class="px-3 py-10 text-center text-gray-500 italic">${all.length ? 'No tasks match these filters.' : 'No tasks yet. Use ＋ Track in Vuln Management, Inspect or the End of Life Report.'}</td></tr>`;
                $('rem-count').textContent = `${fmtNum(list.length)} of ${fmtNum(all.length)} tasks`;
                $('rem-sel-all').checked = list.length > 0 && list.every(t => this.remSel.has(t.id));
                this.remBulkBar();

                const sla = RemediationService.sla(), num = (k, label) => `<label class="text-xs text-gray-600">${label}<br><input type="number" min="1" max="3650" data-k="${k}" value="${sla[k]}" class="rem-sla border rounded px-2 py-1 w-24 text-sm"></label>`;
                $('rem-sla').innerHTML = num('t1', 'P1 (days)') + num('t2', 'P2 (days)') + num('t3', 'P3 (days)') + num('t4', 'P4 (days)') + num('eolBefore', 'EOL: days before the security-fix date') + num('eolPast', 'EOL already ended (days)') + num('other', 'Other (days)')
                    + `<button onclick="app.remSaveSla()" class="write-only bg-slate-700 hover:bg-slate-600 text-white px-3 py-1.5 rounded text-sm">Save rules</button><button onclick="app.remSaveSla(true)" class="write-only text-xs text-blue-700 underline">Back to defaults</button>`;
            }

            remFiltered() {
                const f = this.remF, me = RemediationService.me(), search = TextSearch.compile(f.q);
                document.getElementById('rem-f-err').textContent = search.ok ? '' : search.error;
                if (!search.ok) return [];
                return RemediationService.list().filter(t => {
                    if (!f.status.has(t.status)) return false;
                    if (f.team !== 'ALL' && (t.team || 'Unknown') !== f.team) return false;
                    if (f.type !== 'ALL' && t.type !== f.type) return false;
                    if (f.assignee === '__me' && t.assignee !== me) return false;
                    if (f.assignee === '__none' && t.assignee) return false;
                    if (!['ALL', '__me', '__none'].includes(f.assignee) && t.assignee !== f.assignee) return false;
                    if (f.overdue && !RemediationService.overdue(t)) return false;
                    if (f.soon && !(t.due && EolDates.days(t.due) >= 0 && EolDates.days(t.due) <= 14)) return false;
                    if (!search.empty && !TextSearch.match(search, { ID: t.id, Title: t.title, Source: t.source?.label, Assets: (t.assets || []).map(a => a.name), Ticket: t.ticket })) return false;
                    return true;
                }).sort((a, b) => (RemediationService.isOpen(b) - RemediationService.isOpen(a)) || String(a.due || '9999').localeCompare(String(b.due || '9999')) || (a.priorityRank || 9) - (b.priorityRank || 9) || a.id.localeCompare(b.id));
            }
            remSet(k, v) { this.remF[k] = v; this.remRemember(); this.renderRemediation(); }
            remSearch(v) { clearTimeout(this._remQ); this._remQ = setTimeout(() => { this.remF.q = v; this.renderRemediation(); }, 200); }
            remToggleStatus(st) { const s = this.remF.status; if (s.has(st)) s.delete(st); else s.add(st); this.remRemember(); this.renderRemediation(); }
            remReset() { this._remF = App.REM_DEFAULT(); this.remRemember(); this.remSyncDom(); document.getElementById('rem-f-q').value = ''; this.renderRemediation(); }
            remSyncDom() { const f = this.remF, $ = (id) => document.getElementById(id); if ($('rem-f-team')) $('rem-f-team').value = f.team; if ($('rem-f-type')) $('rem-f-type').value = f.type; if ($('rem-f-overdue')) $('rem-f-overdue').checked = !!f.overdue; if ($('rem-f-soon')) $('rem-f-soon').checked = !!f.soon; }
            remTile(kind) {
                const f = this._remF = App.REM_DEFAULT();
                document.getElementById('rem-f-q').value = '';
                if (kind === 'overdue') f.overdue = true;
                if (kind === 'awaiting') f.status = new Set(['Fixed, awaiting scan']);
                if (kind === 'closed') f.status = new Set(['Verified']);
                if (kind === 'soon') f.soon = true;
                this.remRemember(); this.remSyncDom();
                this.renderRemediation();
            }
            remToggleSel(id, on) { if (on) this.remSel.add(id); else this.remSel.delete(id); this.remBulkBar(); }
            remSelectAll(on) { this.remFiltered().forEach(t => on ? this.remSel.add(t.id) : this.remSel.delete(t.id)); this.renderRemediation(); }
            remClearSel() { this.remSel.clear(); this.renderRemediation(); }
            remBulkBar() { const n = this.remSel.size; document.getElementById('rem-bulk').classList.toggle('hidden', !n); document.getElementById('rem-bulk-n').textContent = `${n} selected`; }

            async remBulkApply() {
                const $ = (id) => document.getElementById(id);
                const st = $('rem-bulk-status').value, as = $('rem-bulk-assignee').value, due = $('rem-bulk-due').value;
                if (!st && !as && !due) { this.remMsg('Pick a status, an assignee or a due date first.'); return; }
                const errs = []; let ok = 0;
                for (const id of [...this.remSel]) {
                    const t = RemediationService.get(id); if (!t) continue;
                    const n = { ...t };
                    if (st) n.status = st;
                    if (as) n.assignee = as === '__none' ? '' : as;
                    if (due) n.due = due;
                    try { await RemediationService.update(n); ok++; } catch (e) { errs.push(`${id}: ${e.message}`); }
                }
                ['rem-bulk-status', 'rem-bulk-assignee', 'rem-bulk-due'].forEach(i => { $(i).value = ''; });
                this.remSel.clear();
                await this.renderRemediation();
                this.remMsg(`${fmtNum(ok)} task${ok === 1 ? '' : 's'} updated.${errs.length ? '<br>⚠️ Not saved: ' + errs.map(esc).join('<br>') : ''}`, errs.length ? 'bg-amber-50 border-amber-300 text-amber-900' : 'bg-green-50 border-green-300 text-green-900');
            }

            remSaveSla(reset = false) {
                const sla = reset ? { ...RemediationService.SLA_DEFAULT } : RemediationService.sla();
                if (!reset) document.querySelectorAll('.rem-sla').forEach(i => { const v = parseInt(i.value); if (v > 0 && v <= 3650) sla[i.dataset.k] = v; });
                RemediationService.saveSla(sla);
                this.renderRemediation();
                this.remMsg('Deadline rules saved. They apply to tasks created from now on.', 'bg-green-50 border-green-300 text-green-900');
            }

            remExportCSV() {
                const all0 = this.remFiltered(), keep = App.cfKeep(new Set(all0.map(t => t.id)), ColFilter.tableIn('remediation', t => !!t.querySelector('tbody tr[data-id]')));
                const list = all0.filter(t => keep.has(t.id));
                const safe = (v) => { const t = String(v ?? ''); return /^[=+\-@\t\r]/.test(t) ? "'" + t : t; };
                const head = ['ID', 'Title', 'Type', 'Source', 'Team', 'Assignee', 'Priority', 'Due', 'Overdue', 'Status', 'Assets', 'Fixed', 'Asset names', 'Ticket', 'Created', 'Created by', 'Updated', 'Updated by', 'Last comment'];
                const rows = list.map(t => { const p = RemediationService.progress(t), c = (t.comments || []).slice(-1)[0];
                    return [t.id, t.title, t.type, t.source?.label || '', t.team, t.assignee, RemediationService.prioLabel(t), t.due, RemediationService.overdue(t) ? 'yes' : '', t.status, p.total, p.done,
                        (t.assets || []).filter(a => a.state !== 'moved').map(a => RemediationService.gone(t, a) ? `${a.name} (left: ${RemediationService.regRec(a.name).status === 'Retired' ? 'retired' : 'now ' + RemediationService.regRec(a.name).owner})` : `${a.name} (${a.state})`).join('; '), t.ticket, t.createdAt, t.createdBy, t.updatedAt, t.updatedBy, c ? `${c.by || ''} ${c.at}: ${c.text}` : ''].map(safe); });
                const blob = new Blob(['﻿' + Papa.unparse([head, ...rows])], { type: 'text/csv;charset=utf-8' });
                const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = App.cfCsvName(`remediation_tasks_${new Date().toISOString().slice(0, 10)}.csv`); a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 5000);
            }

            // ---------- task dialog (create + detail)
            closeTask() { document.getElementById('modal-task').classList.add('hidden'); this.taskCtx = null; }
            taskErr(m) { document.getElementById('task-err').textContent = m || ''; }

            // spec: { type, title, source:{kind,key,label,qids,match}, assets:[names], priority, priorityRank, tier, secEnd }
            async openTaskCreate(spec) {
                const $ = (id) => document.getElementById(id);
                try { await RemediationService.refresh(); } catch (e) { /* use what we have */ }
                const people = await RemediationService.people();
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const sums = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(x => [x.name, x]));
                const tracked = spec.source?.key ? RemediationService.trackedAssets(spec.source.kind, spec.source.key) : new Map();
                const assets = [...new Set(spec.assets || [])].filter(n => !StorageService.isRetired(n)).map(n => { const r = reg.get(n) || {}; return { name: n, owner: r.owner || 'Unknown', crit: sums.get(n)?.criticality || r.qualysCriticality || 0, tracked: tracked.get(n) || '' }; })
                    .sort((a, b) => (a.tracked ? 1 : 0) - (b.tracked ? 1 : 0) || a.owner.localeCompare(b.owner) || b.crit - a.crit || a.name.localeCompare(b.name));
                this.taskCtx = { mode: 'create', spec, assets };
                const typeLabel = { vuln: 'Vulnerability', eol: 'End of life', other: 'Other' }[spec.type];
                $('task-sub').textContent = `New task · ${typeLabel}${spec.source?.label ? ' · ' + spec.source.label : ''}`;
                $('task-head').textContent = 'Track this fix';
                const nTracked = assets.filter(a => a.tracked).length;
                const assetBlock = spec.source?.kind === 'manual'
                    ? `<label class="block"><span class="text-xs font-semibold text-gray-600">Assets (names as in the register, one per line; optional)</span><textarea id="tk-manual-assets" rows="4" class="w-full border rounded p-2 font-mono text-xs"></textarea></label>`
                    : `<div><div class="flex justify-between items-center mb-1"><span class="text-xs font-semibold text-gray-600">Assets (${fmtNum(assets.length)})${nTracked ? ` · <span class="text-amber-800">${fmtNum(nTracked)} already in an open task for this fix: left out unless you tick them</span>` : ''}</span><span class="text-xs"><button class="text-blue-700 underline" onclick="app.tkTickAll(true)">all</button> · <button class="text-blue-700 underline" onclick="app.tkTickAll(false)">none</button></span></div>
                        <div class="max-h-56 overflow-y-auto border rounded"><table class="min-w-full text-xs"><thead class="bg-gray-50 text-gray-500 sticky top-0"><tr><th class="px-2 py-1 w-6"></th><th class="px-2 py-1 text-left">Asset</th><th class="px-2 py-1 text-left">Owner</th><th class="px-2 py-1">Crit</th><th class="px-2 py-1 text-left"></th></tr></thead><tbody class="divide-y">
                        ${assets.map((a, i) => `<tr><td class="px-2 py-1"><input type="checkbox" class="tk-asset" data-i="${i}" ${a.tracked ? '' : 'checked'} onchange="app.tkTeams()"></td><td class="px-2 py-1 font-mono">${esc(a.name)}</td><td class="px-2 py-1">${esc(a.owner)}</td><td class="px-2 py-1 text-center">${a.crit || '-'}</td><td class="px-2 py-1 text-amber-800">${a.tracked ? 'in ' + esc(a.tracked) : ''}</td></tr>`).join('')}
                        </tbody></table></div></div>`;
                $('task-body').innerHTML = `
                    <label class="block"><span class="text-xs font-semibold text-gray-600">Title</span><input id="tk-title" maxlength="300" class="w-full border rounded px-2 py-1.5" value="${esc(spec.title || '')}"></label>
                    ${assetBlock}
                    <div id="tk-teams"></div>
                    <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Assignee</span>${RemediationService.server() ? `<select id="tk-assignee" class="w-full border-gray-300 rounded text-sm"><option value="">Unassigned</option>${people.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('')}</select>` : '<p class="text-[11px] text-gray-500">Needs the server version (portal users).</p>'}</label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Due</span><input id="tk-due" type="date" class="w-full border rounded px-2 py-1" value="${esc(RemediationService.dueFor(spec))}"></label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Status</span><select id="tk-status" class="w-full border-gray-300 rounded text-sm">${['Open', 'Planned', 'In progress'].map(x => `<option>${x}</option>`).join('')}</select></label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Change / ticket ref</span><input id="tk-ticket" maxlength="120" class="w-full border rounded px-2 py-1"></label>
                    </div>
                    <p class="text-xs text-gray-600">Priority: <strong>${esc(spec.priority || '-')}</strong> · due date from the deadline rules, change it if needed.</p>
                    <label class="block"><span class="text-xs font-semibold text-gray-600">First comment (optional)</span><textarea id="tk-comment" rows="2" maxlength="4000" class="w-full border rounded p-2"></textarea></label>`;
                $('task-save').textContent = 'Create task';
                $('task-save').classList.remove('hidden');
                this.taskErr('');
                this.tkTeams();
                $('modal-task').classList.remove('hidden');
            }
            tkTickAll(on) { document.querySelectorAll('.tk-asset').forEach(c => { c.checked = on; }); this.tkTeams(); }
            tkPicked() { const ctx = this.taskCtx; return [...document.querySelectorAll('.tk-asset')].filter(c => c.checked).map(c => ctx.assets[+c.dataset.i]); }
            // Several owner teams: offer one task per team (default), else pick the team.
            tkTeams() {
                const ctx = this.taskCtx; if (!ctx || ctx.mode !== 'create') return;
                const picked = this.tkPicked(), teams = new Map();
                picked.forEach(a => teams.set(a.owner, (teams.get(a.owner) || 0) + 1));
                const list = [...teams].sort((a, b) => b[1] - a[1]);
                const opts = [...OrgSettings.teams(), 'Unknown'];
                const prev = document.getElementById('tk-perteam');
                const per = prev ? prev.checked : true;
                document.getElementById('tk-teams').innerHTML = list.length > 1
                    ? `<label class="flex items-center gap-2 text-sm"><input type="checkbox" id="tk-perteam" ${per ? 'checked' : ''} onchange="app.tkTeams()"> One task per owner team (${list.length} tasks: ${list.map(([t, n]) => `${esc(t)} ${n}`).join(', ')})</label>
                       ${per ? '' : `<label class="block mt-1"><span class="text-xs font-semibold text-gray-600">Team</span> <select id="tk-team" class="border-gray-300 rounded text-sm">${opts.map(o => `<option ${o === list[0][0] ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`}`
                    : `<label class="block"><span class="text-xs font-semibold text-gray-600">Team</span> <select id="tk-team" class="border-gray-300 rounded text-sm">${opts.map(o => `<option ${o === (list[0]?.[0] || 'Unknown') ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
            }

            async openTask(id, draft = null) {
                const $ = (i) => document.getElementById(i);
                const t = draft?.t || RemediationService.get(id);
                if (!t) return;
                const people = await RemediationService.people();
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                this.taskCtx = { mode: 'edit', id, rev: t.rev };
                const typeLabel = { vuln: 'Vulnerability', eol: 'End of life', other: 'Other' }[t.type] || t.type;
                $('task-sub').textContent = `${t.id} · ${typeLabel}${t.source?.label ? ' · ' + t.source.label : ''}`;
                $('task-head').textContent = t.title;
                const when = (iso) => iso ? new Date(iso).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '';
                const sel = (idv, opts, cur) => `<select id="${idv}" class="w-full border-gray-300 rounded text-sm">${opts.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
                const assigneeOpts = [['', 'Unassigned'], ...people.map(p => [p, p])];
                if (t.assignee && !people.includes(t.assignee)) assigneeOpts.push([t.assignee, t.assignee + ' (no longer a user)']);
                const p = RemediationService.progress(t);
                // v4.29: ✎ edits the machine without leaving the task; a machine moved to another team drops out (listed below).
                const pen = (n) => reg.has(n) ? `<button type="button" class="write-only ml-1 px-1 rounded text-gray-400 hover:text-indigo-800 hover:bg-indigo-50" data-n="${esc(n)}" title="Edit this machine: team, service, tier, exposure, OS" aria-label="Edit ${esc(n)}" onclick="app.tkEditAsset(this.dataset.n)">✎</button>` : '';
                const goneL = (t.assets || []).filter(a => RemediationService.gone(t, a));
                const goneBy = new Map(); goneL.forEach(a => { const o = reg.get(a.name)?.status === 'Retired' ? '⊘ Retired' : (reg.get(a.name)?.owner || '?'); goneBy.set(o, (goneBy.get(o) || 0) + 1); });
                const whenD = (iso) => iso ? new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '';
                const goneHTML = goneL.length ? `<details class="mt-2 border rounded bg-gray-50"><summary class="cursor-pointer px-2 py-1.5 text-xs font-semibold text-gray-700">⇄ ${fmtNum(goneL.length)} machine${goneL.length === 1 ? '' : 's'} left this task (${[...goneBy].map(([o, n]) => esc(o) + ' ' + n).join(', ')})</summary>
                    <p class="px-2 text-[11px] text-gray-500">Their team was changed, or they were retired (decommissioned), after they were added, so they do not count here or in ${esc(t.team || 'this team')}'s figures. Change a machine's team (or Retired status) back and it returns to the task.</p>
                    <table class="min-w-full text-xs mt-1"><thead class="text-gray-500"><tr><th class="px-2 py-1 text-left">Asset</th><th class="px-2 py-1 text-left">Was</th><th class="px-2 py-1 text-left">Now</th><th class="px-2 py-1 text-left">Changed</th><th class="px-2 py-1 text-left">State when it left</th></tr></thead><tbody class="divide-y">
                    ${goneL.map(a => { const r = reg.get(a.name) || {}; return `<tr><td class="px-2 py-1 font-mono whitespace-nowrap"><button class="underline decoration-dotted" data-n="${esc(a.name)}" onclick="app.closeTask(); app.openAssetDetail(this.dataset.n)">${esc(a.name)}</button>${pen(a.name)}</td><td class="px-2 py-1">${esc(a.team || t.team || '-')}</td><td class="px-2 py-1 font-semibold">${r.status === 'Retired' ? '⊘ Retired' : esc(r.owner || '-')}</td><td class="px-2 py-1 text-gray-600">${r.status === 'Retired' ? esc(whenD(r.retiredAt)) + (r.retiredBy ? ' by ' + esc(r.retiredBy) : '') : r.ownerAt ? esc(whenD(r.ownerAt)) + (r.ownerBy ? ' by ' + esc(r.ownerBy) : '') : '<span class="text-gray-400" title="Changed by an import, or before v4.29 recorded who changed a team">-</span>'}</td><td class="px-2 py-1 text-gray-600">${esc(a.state === 'fixed' ? 'fixed (awaiting scan)' : a.state)}</td></tr>`; }).join('')}
                    </tbody></table></details>` : '';
                const stateSel = (a, i) => (a.state === 'moved' || a.state === 'verified')
                    ? `<span class="text-xs ${a.state === 'verified' ? 'text-green-800 font-semibold' : 'text-gray-500'}">${a.state === 'verified' ? '✔ verified' : '→ moved to ' + esc(a.movedTo || '')}</span>`
                    : `<select class="tk-state border-gray-300 rounded text-xs py-0.5" data-i="${i}">${['open', 'fixed', 'excluded'].map(s => `<option value="${s}" ${a.state === s ? 'selected' : ''}>${s === 'fixed' ? 'fixed (awaiting scan)' : s}</option>`).join('')}</select>`;
                $('task-body').innerHTML = `
                    <label class="block"><span class="text-xs font-semibold text-gray-600">Title</span><input id="tk-title" maxlength="300" class="w-full border rounded px-2 py-1.5" value="${esc(t.title)}"></label>
                    <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Status</span>${sel('tk-status', RemediationService.STATUSES.map(x => [x, x]), t.status)}</label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Assignee</span>${RemediationService.server() ? sel('tk-assignee', assigneeOpts, t.assignee || '') : '<p class="text-[11px] text-gray-500">Server version only.</p>'}</label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Team</span>${sel('tk-team', [...OrgSettings.teams(), 'Unknown'].map(x => [x, x]), t.team || 'Unknown')}</label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Due</span><input id="tk-due" type="date" class="w-full border rounded px-2 py-1" value="${esc(t.due || '')}"></label>
                        <label class="block"><span class="text-xs font-semibold text-gray-600">Change / ticket ref</span><input id="tk-ticket" maxlength="120" class="w-full border rounded px-2 py-1" value="${esc(t.ticket || '')}"></label>
                    </div>
                    ${t.reopened ? '<p class="text-sm font-semibold text-red-800 bg-red-50 border border-red-300 rounded p-2">⚠ Reopened: a finding came back after the task was verified. See the asset notes below.</p>' : ''}
                    ${t.lastCheck ? `<p class="text-xs text-teal-800">Last checked by import: ${esc(t.lastCheck)}</p>` : ''}
                    <p class="text-xs text-gray-600">Priority <strong>${esc(RemediationService.prioLabel(t))}</strong> · ${RemediationService.dueCell(t).replace(/<div[^>]*>/g, ' (').replace(/<\/div>/g, ')')} · created ${esc(when(t.createdAt))}${t.createdBy ? ' by ' + esc(t.createdBy) : ''} · last change ${esc(when(t.updatedAt))}${t.updatedBy ? ' by ' + esc(t.updatedBy) : ''}${t.splitFrom ? ` · split from <button class="underline text-blue-700" data-id="${esc(t.splitFrom)}" onclick="app.openTask(this.dataset.id)">${esc(t.splitFrom)}</button>` : ''}${RemediationService.server() ? ` · <button class="underline text-blue-700" data-id="${esc(t.id)}" onclick="app.remHistory(this.dataset.id)">history</button>` : ''}</p>
                    <div><div class="flex justify-between items-center mb-1"><span class="text-xs font-semibold text-gray-600">Assets: ${fmtNum(p.done)} of ${fmtNum(p.total)} fixed${p.verified ? `, ${fmtNum(p.verified)} verified by scan` : ''}</span>
                        <span class="write-only text-xs flex gap-2 items-center">Selected: <button class="text-blue-700 underline" onclick="app.tkSetSelected('fixed')">mark fixed</button><button class="text-blue-700 underline" onclick="app.tkSetSelected('open')">reopen</button><button class="text-blue-700 underline" onclick="app.tkSplit()">split into a new task</button></span></div>
                        <div class="max-h-64 overflow-y-auto border rounded"><table class="min-w-full text-xs"><thead class="bg-gray-50 text-gray-500 sticky top-0"><tr><th class="px-2 py-1 w-6"><input type="checkbox" onchange="document.querySelectorAll('.tk-pick').forEach(c=>c.checked=this.checked)"></th><th class="px-2 py-1 text-left">Asset</th><th class="px-2 py-1 text-left">Owner</th><th class="px-2 py-1 text-left">State</th></tr></thead><tbody class="divide-y">
                        ${(t.assets || []).map((a, i) => [a, i]).filter(([a]) => !RemediationService.gone(t, a)).map(([a, i]) => `<tr class="${a.state === 'moved' ? 'opacity-60' : ''}"><td class="px-2 py-1">${a.state === 'moved' ? '' : `<input type="checkbox" class="tk-pick" data-i="${i}">`}</td><td class="px-2 py-1 font-mono whitespace-nowrap"><button class="underline decoration-dotted" data-n="${esc(a.name)}" onclick="app.closeTask(); app.openAssetDetail(this.dataset.n)">${esc(a.name)}</button>${pen(a.name)}</td><td class="px-2 py-1">${esc(reg.get(a.name)?.owner || '-')}</td><td class="px-2 py-1">${stateSel(a, i)}${a.note ? `<div class="text-[10px] text-gray-500">${esc(a.note)}</div>` : ''}</td></tr>`).join('') || '<tr><td colspan="4" class="px-2 py-3 text-gray-500 italic">No assets.</td></tr>'}
                        </tbody></table></div>${goneHTML}</div>
                    <div><span class="text-xs font-semibold text-gray-600">Comments</span>
                        <div class="space-y-2 mt-1">${(t.comments || []).map(c => `<div class="bg-gray-50 border rounded p-2"><p class="text-[11px] text-gray-500">${esc(c.by || (RemediationService.server() ? 'someone' : 'you'))} · ${esc(when(c.at))}</p><p class="whitespace-pre-wrap break-words">${esc(c.text)}</p></div>`).join('') || '<p class="text-gray-500 italic text-xs">No comments yet.</p>'}</div>
                        <textarea id="tk-comment" rows="2" maxlength="4000" placeholder="Add a comment (saved with Save)" class="write-only w-full border rounded p-2 mt-2"></textarea></div>`;
                $('task-save').textContent = 'Save';
                if (draft?.comment) $('tk-comment').value = draft.comment;
                this.taskErr('');
                $('modal-task').classList.remove('hidden');
            }
            // v4.29: edit a machine from the task. The task stays open; unsaved changes in it are kept, and it redraws after
            // the save (a machine moved to another team drops out at once).
            tkEditAsset(name) {
                if (!this.taskCtx || this.taskCtx.mode !== 'edit') return;
                this._tkReturn = { t: this.tkDraft(), comment: document.getElementById('tk-comment')?.value || '' };
                this.editAsset(name);
            }
            cancelAssetEdit() {
                document.getElementById('modal-edit-asset').classList.add('hidden');
                this._tkReturn = null;
            }
            tkSetSelected(state) { document.querySelectorAll('.tk-pick').forEach(c => { if (!c.checked) return; const s = document.querySelector(`.tk-state[data-i="${c.dataset.i}"]`); if (s) s.value = state; }); }

            // The edited copy of the open task, from the dialog fields.
            // The task as the form shows it now (not saved).
            tkDraft() {
                const $ = (i) => document.getElementById(i);
                const t = structuredClone(RemediationService.get(this.taskCtx.id));
                const by = RemediationService.me(), now = new Date().toISOString();
                t.title = $('tk-title').value.trim(); t.status = $('tk-status').value; t.team = $('tk-team').value; t.due = $('tk-due').value; t.ticket = $('tk-ticket').value.trim();
                if ($('tk-assignee')) t.assignee = $('tk-assignee').value;
                document.querySelectorAll('.tk-state').forEach(s => { const a = t.assets[+s.dataset.i]; if (a && a.state !== s.value) { a.state = s.value; a.at = now; a.by = by; } });
                return t;
            }
            tkEdited() {
                const t = this.tkDraft();
                // Every asset done by hand: the task waits for the next scan (unless someone chose another status just now).
                const live = t.assets.filter(a => RemediationVerifier.live(a, t)), orig = RemediationService.get(t.id);
                if (live.length && live.every(a => a.state === 'fixed' || a.state === 'verified') && ['Open', 'Planned', 'In progress'].includes(t.status) && t.status === orig.status)
                    t.status = live.every(a => a.state === 'verified') ? 'Verified' : 'Fixed, awaiting scan';
                return t;
            }

            async saveTask() {
                const $ = (i) => document.getElementById(i), ctx = this.taskCtx;
                if (!ctx) return;
                this.taskErr('');
                $('task-save').disabled = true;
                try {
                    if (ctx.mode === 'create') {
                        const title = $('tk-title').value.trim();
                        if (!title) throw new Error('Give the task a title.');
                        let picked;
                        if (ctx.spec.source?.kind === 'manual') {
                            const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                            const names = $('tk-manual-assets').value.split(/[\n,]+/).map(x => AssetIdentityService.normalize(x.trim())).filter(x => x && x !== 'unknown-asset');
                            const unknown = names.filter(n => !reg.has(n));
                            if (unknown.length) throw new Error('Not in the register: ' + unknown.slice(0, 5).join(', ') + (unknown.length > 5 ? '…' : ''));
                            picked = [...new Set(names)].map(n => ({ name: n, owner: reg.get(n).owner || 'Unknown' }));
                        } else {
                            picked = this.tkPicked();
                            if (!picked.length) throw new Error('Tick at least one asset.');
                        }
                        const base = { type: ctx.spec.type, title, source: ctx.spec.source, priority: ctx.spec.priority || '', priorityRank: ctx.spec.priorityRank ?? 9,
                            assignee: $('tk-assignee') ? $('tk-assignee').value : '', due: $('tk-due').value, status: $('tk-status').value, ticket: $('tk-ticket').value.trim(), comment: $('tk-comment').value };
                        const chkOf = (n) => ctx.spec.chkFor ? ctx.spec.chkFor(n) : (ctx.spec.chk || RemediationVerifier.reasons({ source: ctx.spec.source }, {}));
                        const asA = (list) => list.map(a => ({ name: a.name, state: 'open', chk: chkOf(a.name), team: a.owner || 'Unknown' }));
                        const perTeam = $('tk-perteam') && $('tk-perteam').checked;
                        let tasks;
                        if (perTeam) {
                            const by = new Map(); picked.forEach(a => { if (!by.has(a.owner)) by.set(a.owner, []); by.get(a.owner).push(a); });
                            tasks = [...by].map(([team, list]) => ({ ...base, team, assets: asA(list) }));
                        } else tasks = [{ ...base, team: $('tk-team') ? $('tk-team').value : (picked[0]?.owner || 'Unknown'), assets: asA(picked) }];
                        const made = await RemediationService.create(tasks);
                        this.closeTask();
                        if (this.currentView === 'remediation') this.renderRemediation();
                        StorageService.toast(`Created ${made.map(t => t.id).join(', ')}`);
                        if (this.currentView === 'eol') this.renderEOLAssets();
                    } else {
                        const t = this.tkEdited();
                        if (!t.title) throw new Error('Give the task a title.');
                        await RemediationService.update(t, $('tk-comment')?.value || '');
                        this.closeTask();
                        if (this.currentView === 'remediation') this.renderRemediation();
                        // A task closed as "Risk accepted" needs an exception record (approver, expiry), or its findings keep counting.
                        if (t.status === 'Risk accepted' && t.type === 'vuln') {
                            StorageService.toast('Record the exception (approver, review and expiry dates): until then the findings still count.');
                            this.openRiskModal((t.assets || []).filter(a => RemediationVerifier.live(a, t)).map(a => a.name), 'task', [], (t.source && t.source.qids) || []);
                        }
                    }
                } catch (e) {
                    this.taskErr(e.message);
                    if (e.conflict && ctx.mode === 'edit') { const msg = e.message; await this.openTask(ctx.id); this.taskErr(msg); if (this.currentView === 'remediation') this.renderRemediation(); }
                } finally { $('task-save').disabled = false; }
            }

            // Split the ticked assets into a new task (same settings); they stay listed here as "moved".
            async tkSplit() {
                const ctx = this.taskCtx;
                const idx = [...document.querySelectorAll('.tk-pick')].filter(c => c.checked).map(c => +c.dataset.i);
                if (!idx.length) { this.taskErr('Tick the assets to split out first.'); return; }
                const t = this.tkEdited();
                if (idx.length >= t.assets.filter(a => a.state !== 'moved' && !RemediationService.gone(t, a)).length) { this.taskErr('Leave at least one asset in this task.'); return; }
                try {
                    const [nt] = await RemediationService.create([{ type: t.type, title: t.title + ' (split)', source: t.source, priority: t.priority, priorityRank: t.priorityRank, team: t.team, assignee: t.assignee,
                        due: t.due, status: t.status === 'Verified' ? 'Open' : t.status, ticket: t.ticket, splitFrom: t.id, assets: idx.map(i => ({ name: t.assets[i].name, state: t.assets[i].state === 'verified' ? 'verified' : 'open', chk: t.assets[i].chk, ok: t.assets[i].ok, team: t.assets[i].team || t.team })),
                        comment: `Split from ${t.id}.` }]);
                    const now = new Date().toISOString(), by = RemediationService.me();
                    idx.forEach(i => { Object.assign(t.assets[i], { state: 'moved', movedTo: nt.id, at: now, by }); });
                    await RemediationService.update(t, `${idx.length} asset${idx.length === 1 ? '' : 's'} split out to ${nt.id}.`);
                    await this.openTask(nt.id);
                    if (this.currentView === 'remediation') this.renderRemediation();
                } catch (e) { this.taskErr(e.message); if (e.conflict) { const m = e.message; await this.openTask(ctx.id); this.taskErr(m); } }
            }

            // Asset detail: the remediation tasks this asset is in.
            // ---------- Comments on machines and findings (v4.26)
            assetNotesPanelHTML(name) {
                return `<div class="bg-white rounded-lg shadow border p-5"><h4 class="font-semibold text-gray-800 mb-2">💬 Comments <span class="font-normal text-gray-400 text-sm">on this machine and its findings</span></h4><div class="notes-box" data-asset="${esc(name)}" data-qid="">${this.notesBoxHTML(name, '')}</div></div>`;
            }
            noteFindingTd(asset, qid) { return `<td class="px-3 py-2 text-center print-hide" data-note-f="${esc(asset + '|' + qid)}" onclick="event.stopPropagation()">${this.noteFindingBtn(asset, qid)}</td>`; }
            noteFindingBtn(asset, qid) {
                const c = AssetNotes.forFinding(asset, String(qid)).length, js = `app.openNotes(${JSON.stringify(asset).replace(/"/g, '&quot;')}, '${esc(qid)}')`;
                if (c) return AssetNotes.icon(c, `${c} comment${c === 1 ? '' : 's'} on QID ${qid} on ${asset}: click to read`, js);
                return AssetNotes.canWrite() ? `<button type="button" class="write-only text-[11px] text-gray-400 hover:text-indigo-800 px-1 rounded hover:bg-indigo-50" title="Add a comment on this finding on ${esc(asset)}" aria-label="Add a comment on QID ${esc(qid)} on ${esc(asset)}" onclick="event.stopPropagation(); ${js}">＋💬</button>` : '';
            }
            notesBoxHTML(asset, qid) {
                const list = (qid ? AssetNotes.forFinding(asset, qid) : AssetNotes.forAsset(asset)).slice().sort((a, b) => String(a.at).localeCompare(String(b.at)));
                const qmap = this.vulnData?.qmap || this.inspectCtx?.vd?.qmap, title = (q) => (qmap && qmap.get(String(q))?.title) || '';
                const item = (n) => {
                    const mine = AssetNotes.canDelete(n), editing = this._noteEditing === n.id, idA = esc(n.id);
                    const about = !qid && n.qid ? `<a href="#" class="ml-2 text-[11px] px-1.5 py-0.5 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:underline" data-q="${esc(n.qid)}" onclick="app.closeModals(); app.inspectQid(this.dataset.q); return false;" title="${esc(title(n.qid))}">about QID ${esc(n.qid)}${title(n.qid) ? ': ' + esc(plain(title(n.qid)).slice(0, 60)) : ''}</a>` : (!qid ? '<span class="ml-2 text-[11px] text-gray-500">about the machine</span>' : '');
                    const edited = n.editedAt ? `<details class="mt-1 text-[11px] text-gray-500"><summary class="cursor-pointer">✎ edited by ${esc(AssetNotes.who(n.editedBy))}, ${esc(AssetNotes.when(n.editedAt))} · earlier wording (${(n.hist || []).length})</summary>${(n.hist || []).slice().reverse().map(h => `<div class="mt-1 pl-2 border-l-2 border-gray-300"><div class="whitespace-pre-wrap break-words text-gray-600">${esc(h.text)}</div><div>${esc(AssetNotes.who(h.by))}, ${esc(AssetNotes.when(h.at))}</div></div>`).join('')}</details>` : '';
                    const body = editing
                        ? `<textarea class="note-edit-text w-full border border-gray-300 rounded p-2 text-sm mt-1" rows="3" aria-label="Edit the comment">${esc(n.text)}</textarea><div class="flex gap-2 mt-1"><button class="px-3 py-1 text-xs rounded bg-blue-600 text-white hover:bg-blue-700" data-id="${idA}" onclick="app.noteEditSave(this.dataset.id, this)">Save</button><button class="px-3 py-1 text-xs rounded border" onclick="app.noteEdit(null)">Cancel</button></div>`
                        : `<div class="whitespace-pre-wrap break-words text-sm text-gray-800 mt-1">${esc(n.text)}</div>`;
                    const btns = editing ? '' : `<span class="write-only ml-auto flex gap-2 text-[11px] print-hide">${AssetNotes.canWrite() ? `<button class="text-blue-700 hover:underline" data-id="${idA}" onclick="app.noteEdit(this.dataset.id)">✎ Edit</button>` : ''}${mine ? `<button class="text-red-700 hover:underline" data-id="${idA}" onclick="app.noteDelete(this.dataset.id)">✕ Delete</button>` : ''}</span>`;
                    return `<li class="py-2"><div class="flex flex-wrap items-center gap-1 text-xs text-gray-600"><strong class="text-gray-800">${esc(AssetNotes.who(n.by))}</strong><span>· ${esc(AssetNotes.when(n.at))}</span>${about}${btns}</div>${body}${edited}</li>`;
                };
                const form = AssetNotes.canWrite()
                    ? `<div class="write-only mt-2 print-hide"><textarea class="note-new-text w-full border border-gray-300 rounded p-2 text-sm" rows="2" maxlength="4000" placeholder="${qid ? 'A comment on this finding on this machine, e.g. vendor fix due in March' : 'A comment on this machine, e.g. owner only allows reboots on Sundays'}" aria-label="New comment"></textarea>
                        <div class="flex flex-wrap items-center gap-3 mt-1"><button class="px-3 py-1.5 text-xs rounded bg-blue-600 text-white hover:bg-blue-700 font-medium" onclick="app.noteAdd(this)">💬 Add comment</button><span class="text-[11px] text-gray-500">${StorageService.me && !StorageService.me.open ? 'Saved as ' + esc(StorageService.me.user) + ', with the date and time.' : 'Saved in this browser.'}${qid ? '' : ' To comment on one finding, use ＋💬 on its row.'}</span></div></div>`
                    : '<p class="text-[11px] text-gray-500 mt-2">Read-only account: you can read comments but not add them.</p>';
                return (list.length ? `<ul class="divide-y">${list.map(item).join('')}</ul>` : `<p class="text-sm text-gray-500 italic">No comments yet.</p>`) + form;
            }
            async openNotes(asset, qid = '') {
                qid = qid ? String(qid) : '';
                let m = document.getElementById('modal-notes');
                if (!m) {
                    m = document.createElement('div'); m.id = 'modal-notes';
                    m.className = 'hidden fixed inset-0 bg-gray-900 bg-opacity-50 z-50 flex items-center justify-center p-4';
                    m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true'); m.setAttribute('aria-labelledby', 'notes-title');
                    m.innerHTML = `<div class="bg-white rounded-lg shadow-xl w-full max-w-2xl max-h-[90vh] flex flex-col overflow-hidden"><div class="px-5 py-3 border-b flex items-start justify-between gap-3"><div><h3 id="notes-title" class="text-lg font-bold text-gray-800"></h3><p id="notes-sub" class="text-xs text-gray-500"></p></div><button onclick="app.closeModals()" class="text-gray-500 hover:text-gray-800 text-xl leading-none" aria-label="Close">✕</button></div><div id="notes-modal-box" class="notes-box px-5 py-3 overflow-y-auto"></div></div>`;
                    m.addEventListener('click', (e) => { if (e.target === m) this.closeModals(); });
                    document.body.appendChild(m);
                }
                this._noteEditing = null;
                const box = document.getElementById('notes-modal-box'); box.dataset.asset = asset; box.dataset.qid = qid;
                const qmap = this.vulnData?.qmap || this.inspectCtx?.vd?.qmap, t = qid && qmap ? (qmap.get(qid)?.title || '') : '';
                document.getElementById('notes-title').textContent = '💬 ' + asset;
                document.getElementById('notes-sub').textContent = qid ? `Comments on QID ${qid}${t ? ': ' + plain(t) : ''}, on this machine` : 'Comments on this machine and on its findings';
                box.innerHTML = this.notesBoxHTML(asset, qid);
                m.classList.remove('hidden');
                box.querySelector('.note-new-text')?.focus();
                if (await AssetNotes.refresh(5000)) this.afterNoteChange(true);
            }
            _noteBox(el) { const b = el.closest('.notes-box'); return b ? { asset: b.dataset.asset, qid: b.dataset.qid || '', box: b } : null; }
            async noteAdd(btn) {
                const c = this._noteBox(btn); if (!c) return;
                const ta = c.box.querySelector('.note-new-text'), text = ta.value.trim();
                if (!text) { ta.focus(); StorageService.toast('Write the comment first'); return; }
                btn.disabled = true;
                try { await AssetNotes.add(c.asset, c.qid, text); ta.value = ''; StorageService.toast('Comment added'); this.afterNoteChange(); }
                catch (e) { StorageService.toast('Not saved: ' + e.message); }
                finally { btn.disabled = false; }
            }
            noteEdit(id) { this._noteEditing = id; this.renderNoteBoxes(); const t = document.querySelector('.notes-box .note-edit-text'); if (t) { t.focus(); t.setSelectionRange(t.value.length, t.value.length); } }
            async noteEditSave(id, btn) {
                const n = AssetNotes.all().find(x => x.id === id), ta = btn.closest('li').querySelector('.note-edit-text'); if (!n || !ta) return;
                btn.disabled = true;
                try { await AssetNotes.edit(n, ta.value); this._noteEditing = null; StorageService.toast('Comment saved'); }
                catch (e) { if (e.conflict) this._noteEditing = null; StorageService.toast(e.conflict ? e.message : 'Not saved: ' + e.message); }
                finally { btn.disabled = false; this.afterNoteChange(); }
            }
            async noteDelete(id) {
                const n = AssetNotes.all().find(x => x.id === id); if (!n) return;
                if (!confirm(`Delete this comment by ${AssetNotes.who(n.by)}?\n\n"${n.text.slice(0, 200)}"`)) return;
                try { await AssetNotes.remove(n); StorageService.toast('Comment deleted'); }
                catch (e) { StorageService.toast('Not deleted: ' + e.message); }
                this.afterNoteChange();
            }
            renderNoteBoxes(keepTyping) {
                document.querySelectorAll('.notes-box').forEach(b => {
                    if (!b.dataset.asset) return;
                    const typed = b.querySelector('.note-new-text')?.value || '', edit = b.querySelector('.note-edit-text')?.value;
                    if (keepTyping && edit != null) return;      // a background refresh never throws away an edit in progress
                    b.innerHTML = this.notesBoxHTML(b.dataset.asset, b.dataset.qid || '');
                    if (keepTyping && typed) { const t = b.querySelector('.note-new-text'); if (t) t.value = typed; }
                });
            }
            // After a comment changes (or a refresh): the comment lists, the finding 💬 cells, the machine 💬 markers and the register.
            afterNoteChange(quiet) {
                this.renderNoteBoxes(quiet);
                document.querySelectorAll('[data-note-f]').forEach(td => { const v = td.dataset.noteF, i = v.lastIndexOf('|'); td.innerHTML = this.noteFindingBtn(v.slice(0, i), v.slice(i + 1)); });
                document.querySelectorAll('.note-m').forEach(b => b.remove());
                document.querySelectorAll('[data-notes]').forEach(el => delete el.dataset.notes);
                try { this.decorate(); } catch (e) { console.error('[notes] decorate', e); }
                if (this.currentView === 'register' && !quiet) this.renderRegister();
            }

            assetTasksHTML(name) {
                const tasks = RemediationService.list().filter(t => (t.assets || []).some(a => a.name === name && a.state !== 'moved'));
                const rows = tasks.sort((a, b) => (RemediationService.isOpen(b) - RemediationService.isOpen(a)) || String(a.due).localeCompare(String(b.due))).map(t => {
                    const a = t.assets.find(x => x.name === name);
                    return `<tr class="cursor-pointer hover:bg-blue-50" data-id="${esc(t.id)}" onclick="app.openTask(this.dataset.id)"><td class="px-3 py-1.5 font-mono text-xs">${esc(t.id)}</td><td class="px-3 py-1.5">${esc(t.title)}</td><td class="px-3 py-1.5">${RemediationService.statusBadge(t.status)}</td><td class="px-3 py-1.5 text-xs">${RemediationService.dueCell(t)}</td><td class="px-3 py-1.5 text-xs">${RemediationService.gone(t, a) ? `<span class="text-gray-600">⇄ left this task: ${RemediationService.regRec(name).status === 'Retired' ? 'retired' : 'now ' + esc(RemediationService.regRec(name).owner)}</span>` : esc(a.state)}${a.note ? `<div class="text-[10px] text-gray-500">${esc(a.note)}</div>` : ''}</td></tr>`;
                }).join('');
                return `<div class="bg-white rounded-lg shadow border p-5"><h4 class="font-semibold text-gray-800 mb-2">Remediation tasks <span class="font-normal text-gray-400 text-sm">(${fmtNum(tasks.length)})</span></h4>${rows
                    ? `<table class="min-w-full text-sm"><thead class="text-xs text-gray-500 bg-gray-50"><tr><th class="px-3 py-1.5 text-left">Task</th><th class="px-3 py-1.5 text-left">Title</th><th class="px-3 py-1.5 text-left">Status</th><th class="px-3 py-1.5 text-left">Due</th><th class="px-3 py-1.5 text-left">This asset</th></tr></thead><tbody class="divide-y">${rows}</tbody></table>`
                    : '<p class="text-sm text-gray-500 italic">Not in any task. Use ＋ Track on a fix, in Inspect or in the End of Life Report.</p>'}</div>`;
            }

            remHistory(id) {
                this.closeTask();
                this.switchView('history');
                document.getElementById('hist-record').value = id;
                document.getElementById('hist-coll').value = 'gov_remediation';
                this.renderHistory();
            }

            // ---------- "＋ Track" entry points
            async trackVulnRow(token) {
                const d = this.vulnData; if (!d) return;
                const [k, id] = [token.slice(0, 2), token.slice(2)];
                const pool = [...(d.famFix || []), ...(d.groups || []), ...(d.famExp || []), ...(d.exploited || [])];
                const r = k === 'f:' ? pool.find(x => x.family && x.key === id) : pool.find(x => !x.family && String(x.qid) === id);
                if (!r) return;
                const qids = r.family ? r.members.map(m => String(m.qid)) : [String(r.qid)];
                this.openTaskCreate({ type: 'vuln', title: r.family ? `Patch ${r.title} (${r.members.length} updates)` : `Fix: ${plain(r.title)}`,
                    source: { kind: r.family ? 'family' : 'qid', key: r.family ? r.key : String(r.qid), label: r.family ? `${r.title} · QIDs ${qids.slice(0, 6).join(', ')}${qids.length > 6 ? '…' : ''}` : `QID ${r.qid}`, qids },
                    assets: [...r.assets], ...(await this.vulnTaskPriority(qids, r.assets, r.tier)) });
            }
            exceptVulnRow(token) {
                const d = this.vulnData; if (!d) return;
                const [k, id] = [token.slice(0, 2), token.slice(2)];
                const pool = [...(d.famFix || []), ...(d.groups || []), ...(d.famExp || []), ...(d.exploited || [])];
                const r = k === 'f:' ? pool.find(x => x.family && x.key === id) : pool.find(x => !x.family && String(x.qid) === id);
                if (!r) return;
                const qids = r.family ? r.members.map(m => String(m.qid)) : [String(r.qid)];
                this.openRiskModal([...r.assets], 'vuln', [], qids);
            }
            // Task priority P1-P4 = the most urgent of its findings; due = their earliest due date (StatusEngine).
            async vulnTaskPriority(qids, assets, fallbackTier) {
                const vd = await this.getVulnData(), want = new Set([...assets]), qs = new Set(qids.map(String));
                const dets = vd.dets.filter(d => qs.has(String(d.qid)) && want.has(d.asset));
                const t = StatusEngine.taskSpec(dets);
                const p = t ? t.p : (fallbackTier || 4);
                return { tier: p, priority: 'P' + p, priorityRank: p, due: t ? t.due : '' };
            }
            async trackQid(qid) {
                const vd = await this.getVulnData(), q = vd.qmap.get(qid);
                // From the fix page: only the assets it shows (its scope, v3.18.3)
                const list = (this.currentView === 'inspect' && this.inspectCtx?.qid === qid && this.inspectCtx.list) || vd.byQid.get(qid) || [];
                if (!q) return;
                const tier = list.length ? Math.min(...list.map(d => d.tier)) : 4;
                this.openTaskCreate({ type: 'vuln', title: `Fix: ${plain(q.title)}`, source: { kind: 'qid', key: String(qid), label: `QID ${qid}`, qids: [String(qid)] },
                    assets: [...new Set(list.map(d => d.asset))], ...(await this.vulnTaskPriority([qid], new Set(list.map(d => d.asset)), tier)) });
            }
            trackEol(kind, i) {
                const L = this.eolLists || {}, B = EolDates.BUCKETS;
                if (kind === 'os') {
                    const f = L.fam[i]; if (!f) return;
                    const end = typeof f.life.secEnd === 'string' ? EolDates.fmt(f.life.secEnd) : '';
                    this.openTaskCreate({ type: 'eol', title: f.life.behind ? `Minor update ${f.os} to ${f.life.behind}` : (f.life.bucket === 0 ? `Upgrade ${f.os} (no security fixes)` : `Upgrade ${f.os} before ${end}`),
                        source: { kind: 'os', key: f.os, label: `${f.os}${f.stage ? ' · Qualys ' + f.stage : ''}`, match: f.os }, assets: f.assets, priority: B[f.life.bucket].label, priorityRank: f.life.bucket, secEnd: f.life.secEnd });
                } else if (kind === 'sw') {
                    const x = L.sw[i]; if (!x) return;
                    this.openTaskCreate({ type: 'eol', title: `Remove or upgrade ${x.title}`, source: { kind: 'eolsw', key: String(x.qid), label: `QID ${x.qid}`, qids: [String(x.qid)] },
                        assets: [...x.assets], priority: B[0].label, priorityRank: 0, secEnd: true });
                } else if (kind === 'hw') {
                    const h = L.hw[i]; if (!h) return;
                    this.openTaskCreate({ type: 'eol', title: h.rank === 0 ? `Replace ${h.name} (obsolete, no support)` : `Plan refresh of ${h.name} (end of sale)`, source: { kind: 'hw', key: h.name, label: `${h.name} · ${h.stage}`, match: h.name },
                        assets: h.assets, priority: h.rank === 0 ? B[0].label : B[3].label, priorityRank: h.rank === 0 ? 0 : 3, secEnd: h.rank === 0 ? true : 'none' });
                }
            }
            // What must change for an asset in an end-of-life task: its OS release, its hardware model, its EOL software QIDs.
            eolChk(name) {
                const x = (this.eolCtx?.rows || []).find(r => r.r.normalizedName === name); if (!x) return {};
                const c = {};
                if (x.life.bucket <= 2 || x.life.behind) c.os = Lifecycle.osFamily(x.r.os);
                if (x.hwR <= 1 && x.r.hardwareName) c.hw = x.r.hardwareName;
                if (x.sw.length) c.qids = x.sw.map(String);
                return c;
            }
            trackEolAsset(name) {
                const x = (this.eolCtx?.rows || []).find(r => r.r.normalizedName === name); if (!x) return;
                const acts = x.issues.filter(i => i.action).sort((a, b) => a.status - b.status);
                const worst = acts.length ? acts[0].status : 4;
                this.openTaskCreate({ type: 'eol', title: `${x.r.originalName || name}: ${acts[0]?.action || 'end-of-life action'}`, source: { kind: 'eolasset', key: name, label: name }, chkFor: (n) => this.eolChk(n),
                    assets: [name], priority: EolDates.BUCKETS[worst].label, priorityRank: worst, secEnd: worst === 0 ? true : x.life.secEnd });
            }
            trackEolFiltered() {
                const list = this.eolFiltered(); if (!list.length) return;
                const worst = Math.min(...list.map(x => x.worst)), first = list.find(x => x.worst === worst);
                this.openTaskCreate({ type: 'eol', title: `End-of-life actions: ${this.eolFilterText()}`.slice(0, 290), source: { kind: 'eolset', key: '', label: this.eolFilterText().slice(0, 290) }, chkFor: (n) => this.eolChk(n),
                    assets: list.map(x => x.r.normalizedName), priority: EolDates.BUCKETS[worst].label, priorityRank: worst, secEnd: worst === 0 ? true : first?.life.secEnd });
            }

            eolPrefill(match) {
                const $ = (id) => document.getElementById(id);
                $('eol-own-match').value = match; $('eol-own-sec').value = ''; $('eol-own-main').value = ''; $('eol-own-note').value = ''; $('eol-own-msg').textContent = '';
                $('eol-own-match').scrollIntoView({ block: 'center' }); $('eol-own-sec').focus();
            }
            eolEditOwn(i) {
                const e = (StorageService.peek(StorageService.KEYS.EOL_DATES) || [])[i]; if (!e) return;
                const $ = (id) => document.getElementById(id);
                $('eol-own-match').value = e.match; $('eol-own-sec').value = e.secEnd || ''; $('eol-own-main').value = e.mainEnd || ''; $('eol-own-note').value = e.note || '';
                $('eol-own-match').scrollIntoView({ block: 'center' }); $('eol-own-sec').focus();
            }
            eolSaveOwn() {
                const $ = (id) => document.getElementById(id);
                const match = $('eol-own-match').value.trim(), secEnd = $('eol-own-sec').value, mainEnd = $('eol-own-main').value, note = $('eol-own-note').value.trim();
                if (match.length < 3) { $('eol-own-msg').textContent = 'Match needs at least 3 characters of the OS name.'; return; }
                if (!/^\d{4}-\d{2}-\d{2}$/.test(secEnd)) { $('eol-own-msg').textContent = 'Pick the date security fixes end.'; return; }
                const list = StorageService.load(StorageService.KEYS.EOL_DATES) || [];
                const entry = { match, secEnd, mainEnd: mainEnd || null, note, by: (this.me && !this.me.open && this.me.user) || '', at: new Date().toISOString() };
                const i = list.findIndex(e => String(e.match).toLowerCase() === match.toLowerCase());
                if (i >= 0) list[i] = entry; else list.push(entry);
                StorageService.save(StorageService.KEYS.EOL_DATES, list);
                ['eol-own-match', 'eol-own-sec', 'eol-own-main', 'eol-own-note'].forEach(id => $(id).value = '');
                $('eol-own-msg').textContent = '';
                this.renderEOL();
            }
            eolDeleteOwn(i) {
                const list = StorageService.load(StorageService.KEYS.EOL_DATES) || [];
                if (!list[i]) return;
                list.splice(i, 1);
                StorageService.save(StorageService.KEYS.EOL_DATES, list);
                this.renderEOL();
            }

            coverageHTML(scope = 'ALL') {
                const exC = StatusEngine.exIndex();
                const reg = StorageService.live()
                    .filter(r => !r.unrecognised && (scope === 'ALL' || r.owner === scope) && (RiskView.on() || !RiskView.machine(r, exC)));
                const unrecCount = StorageService.peek(StorageService.KEYS.ASSET_REGISTER).filter(r => r.unrecognised).length;
                const sums = StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || [];
                const have = new Set(sums.map(s => s.name));
                const meta = this.loadVulnMeta();
                const box = (cls, inner) => `<div class="rounded-lg border p-4 text-sm ${cls}">${inner}</div>`;
                const scopeLabel = scope === 'ALL' ? 'registered' : scope;

                if (!meta.imports.length) {
                    return sums.length
                        ? box('bg-amber-50 border-amber-300 text-amber-900', '<strong>Vulnerability data was imported by an older version of this portal.</strong> Re-import the vulnerability export to enable per-asset drill-down and the new scoring.')
                        : box('bg-gray-50 border-gray-200 text-gray-700', '<strong>No vulnerability export imported yet.</strong> Import one from Vuln Management to see risk figures.');
                }

                const withData = reg.filter(r => have.has(r.normalizedName));
                const without = reg.filter(r => !have.has(r.normalizedName));
                const pct = reg.length ? Math.round(withData.length / reg.length * 100) : 0;
                const truncated = meta.imports.filter(i => i.truncated && !i.superseded);
                const ok = !truncated.length && pct === 100 && !unrecCount;
                const api = [...meta.imports].reverse().find(i => i.source === 'api');
                const skipped = meta.imports.reduce((n, i) => n + (i.skippedCount || 0), 0);

                let html = `<div class="flex items-start gap-3"><div class="text-xl leading-none">${ok ? '✅' : '⚠️'}</div><div class="flex-1 space-y-1.5">`;
                html += `<p><strong>Vulnerability data covers ${fmtNum(withData.length)} of ${fmtNum(reg.length)} ${esc(scopeLabel)} assets (${pct}%).</strong></p>`;
                if (api) html += `<p>✔ <strong>Qualys API sync</strong> ${esc(new Date(api.at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }))}: every finding on ${fmtNum(api.hosts || 0)} scanned hosts (${esc(api.scope || 'every host')}), no row caps.${meta.imports.some(i => i.superseded) ? ' Earlier capped export files are superseded for the hosts it covers; findings for other hosts still come from those files.' : ''}</p>`;
                truncated.forEach(i => {
                    const parts = [];
                    if (i.detTotal) parts.push(`${fmtNum(i.detDown)} of ${fmtNum(i.detTotal)} detections`);
                    if (i.cveTotal) parts.push(`${fmtNum(i.cveDown)} of ${fmtNum(i.cveTotal)} CVEs`);
                    html += `<p><strong>Qualys ${i.nearCap && !i.detTotal ? 'probably truncated (' + fmtNum(i.rows) + ' rows, at the 50,000-row cap)' : 'truncated'} ${esc(i.file)}</strong>${parts.length ? ': only ' + parts.join(' and ') + ' were downloaded' : ''}. An asset with no findings here may simply be missing from the file, so its risk is <em>unknown</em>, not zero. Export in smaller batches (by tag or asset group) and import each one; imports merge.</p>`;
                });
                if (!truncated.length && meta.imports.length && !meta.imports.some(i => i.cveShort && !i.superseded)) html += `<p class="text-xs">✔ Complete: Qualys reported no missing detections in ${meta.imports.length === 1 ? 'this import' : 'these imports'}.</p>`;
                const cveShort = meta.imports.filter(i => i.cveShort && !i.superseded);
                if (cveShort.length) html += `<p class="text-xs opacity-80">Note: ${cveShort.map(i => `${esc(i.file)} lists ${fmtNum(i.cveDown)} of ${fmtNum(i.cveTotal)} CVEs`).join('; ')}. Qualys capped the CVE rows, so CVE lists are partial and, if the cap cut off the last assets, some detections could be missing. Check the assets listed as having no data.</p>`;
                if (without.length && !truncated.length) html += `<p>${fmtNum(without.length)} ${esc(scopeLabel)} assets have no findings in the imported data.</p>`;
                if (unrecCount) html += `<p><strong>⚑ ${fmtNum(unrecCount)} asset${unrecCount === 1 ? '' : 's'} in the vulnerability report ${unrecCount === 1 ? 'is' : 'are'} not in the inventory and not yet assigned to anyone.</strong> They are listed as <em>Unrecognised</em> (Owner filter) and waiting in the Review Queue; choose an owner for each.</p>`;
                if (skipped) html += `<p class="text-xs opacity-80">${fmtNum(skipped)} row${skipped === 1 ? '' : 's'} in the export had no asset name or id and were left out.</p>`;
                html += `<p class="text-xs opacity-80">Sources: ${meta.imports.map(i => `${esc(i.file)} (${new Date(i.at).toLocaleDateString('en-GB')})`).join('; ')}</p>`;
                if (without.length) {
                    html += `<details class="print-hide text-xs"><summary class="cursor-pointer font-semibold">Assets with no vulnerability data (${fmtNum(without.length)})</summary><div class="mt-1 max-h-40 overflow-auto font-mono leading-5">${without.slice(0, 400).map(r => esc(r.normalizedName)).join(', ')}${without.length > 400 ? ` … and ${without.length - 400} more` : ''}</div></details>`;
                }
                html += '</div></div>';
                return box(ok ? 'bg-emerald-50 border-emerald-300 text-emerald-900' : 'bg-amber-50 border-amber-300 text-amber-900', html);
            }

            // ------------------------------------------
            // Vulnerability import
            // ------------------------------------------

            // Shared by the CSV import and the Qualys API sync: the register lookups and what the import collects.
            newVulnCtx() {
                const ctx = {
                    regByAssetId: {}, regByNormName: {}, dets: new Map(), qids: new Map(), qidCves: new Map(), assetInfo: new Map(),
                    matched: new Set(), skipped: new Set(), unrec: new Map(), rejectedRows: 0,
                    rejectedNames: new Set(this.loadVulnMeta().rejected || [])
                };
                StorageService.peek(StorageService.KEYS.ASSET_REGISTER).forEach(r => { if (r.assetId) ctx.regByAssetId[r.assetId] = r; ctx.regByNormName[r.normalizedName] = r; });
                return ctx;
            }

            // The register asset for a Qualys asset (by asset id, then name). Unknown assets are added flagged Unrecognised
            // (sent to the Review Queue when the import finishes) unless create is false. null = nothing to identify it by,
            // or rejected in an earlier review.
            resolveVulnAsset(ctx, { assetId, rawName, os = '', tags = '', ipv4 = '', ipv6 = '', tru = 0, create = true }) {
                const norm = AssetIdentityService.normalize(rawName);
                let a = assetId ? ctx.regByAssetId[assetId] : null;
                if (!a && norm !== 'unknown-asset') a = ctx.regByNormName[norm];
                if (a || !create) return a || null;
                const nn = norm !== 'unknown-asset' ? norm : (assetId ? 'asset-' + assetId : '');
                if (!nn) { ctx.skipped.add(rawName || assetId); return null; }       // nothing to identify it by
                if (ctx.rejectedNames.has(nn)) { ctx.rejectedRows++; return null; }  // reviewed and rejected earlier
                const inferred = ServiceClassificationEngine.infer(rawName, tags);
                a = {
                    assetId: assetId || null, hostId: null, hardwareUuid: null, normalizedName: nn, originalName: rawName || nn,
                    ipv4Address: ipv4, ipv6Address: ipv6, os, osCategory: '', osVersion: '', tags, metadata: {},
                    owner: 'Unrecognised', ownershipSource: 'Vulnerability report', service: inferred || 'Unclassified',
                    status: 'Unrecognised', unrecognised: true, environment: 'Production', exposure: 'Unknown', criticality: 'Medium',
                    lastSeen: new Date().toISOString(), inferredService: inferred
                };
                ctx.unrec.set(nn, a);
                ctx.regByNormName[nn] = a;
                if (assetId) ctx.regByAssetId[assetId] = a;
                return a;
            }

            importVulnData(event) {
                const file = event.target.files[0];
                if (!file) return;
                if (OrgSettings.blocked('importing findings')) { event.target.value = ''; return; }
                const $ = (id) => document.getElementById(id);
                const replace = !!$('vuln-import-replace')?.checked;

                $('vuln-import-progress').classList.remove('hidden');
                $('vuln-header-info').textContent = 'Scanning for header...';
                ['vuln-prog-rows', 'vuln-prog-agg', 'vuln-prog-matched', 'vuln-prog-skipped'].forEach(i => { $(i).textContent = '0'; });

                const ctx = this.newVulnCtx();
                const { dets, qids, qidCves, assetInfo, matched } = ctx;
                const notes = [];
                let ci = null, scanIndex = 0, rowsProcessed = 0, rowsCorrelated = 0;
                const clean = (v) => { v = String(v ?? '').trim(); return v === "'-" ? '' : v; };

                Papa.parse(file, {
                    header: false,
                    skipEmptyLines: true,
                    step: (results) => {
                        scanIndex++;
                        const row = results.data;

                        if (!ci) {
                            if (scanIndex > 60) return;
                            const lc = row.map(c => String(c).toLowerCase().trim());
                            if (lc.includes('qid') && lc.some(c => c.includes('severity')) && lc.some(c => c.includes('asset'))) {
                                ci = {};
                                lc.forEach((h, i) => { if (!(h in ci)) ci[h] = i; });
                                $('vuln-header-info').textContent = `Detected Vulnerability Header Row: ${scanIndex}`;
                            } else if (row[0] && String(row[0]).trim()) {
                                notes.push(String(row[0]).trim());
                            }
                            return;
                        }

                        rowsProcessed++;
                        if (rowsProcessed % 2000 === 0) $('vuln-prog-rows').textContent = rowsProcessed;

                        const g = (name) => { const i = ci[name]; return i === undefined ? '' : clean(row[i]); };
                        if (g('ignored').toLowerCase() === 'yes' || g('disabled').toLowerCase() === 'yes') return;
                        const a = this.resolveVulnAsset(ctx, {
                            assetId: g('asset id'), rawName: g('asset name'), os: g('operating system'), tags: g('asset tags'),
                            ipv4: g('asset ipv4'), ipv6: g('asset ipv6'), tru: parseFloat(g('trurisk score')) || 0
                        });
                        if (!a) return;

                        const qid = g('qid');
                        if (!qid) return;
                        rowsCorrelated++;
                        matched.add(a.normalizedName);

                        const proto = g('protocol'), port = g('port');
                        const key = `${a.normalizedName}|${qid}|${proto}|${port}`;
                        const sev = parseInt(g('severity')) || 0;
                        const qvs = parseFloat(g('qvs score')) || 0;
                        const cve = g('cve');
                        const cvss = parseFloat(g('cvssv3.1 base')) || parseFloat(g('cvssv2 base')) || 0;

                        // Qualys writes one row per CVE for the same detection: merge them.
                        let d = dets.get(key);
                        if (!d) {
                            d = {
                                k: key, asset: a.normalizedName, qid, proto, port, sev, qvs: 0, cvss: 0,
                                status: g('status'), type: g('type detected'), first: g('first detected'), last: g('last detected'),
                                age: parseInt(g('detection age')) || 0, times: parseInt(g('times detected')) || 0,
                                patchable: g('vuln patchable').toLowerCase() === 'yes', cves: []
                            };
                            dets.set(key, d);
                        }
                        if (qvs > d.qvs) d.qvs = qvs;
                        if (cvss > d.cvss) d.cvss = cvss;
                        if (cve && d.cves.length < 40 && !d.cves.includes(cve)) d.cves.push(cve);

                        if (!assetInfo.has(a.normalizedName)) {
                            assetInfo.set(a.normalizedName, { assetId: a.assetId, truRisk: parseFloat(g('trurisk score')) || 0, criticality: parseInt(g('asset critical score')) || 0 });
                        }

                        // QID catalogue: the same text is repeated on every row, keep it once.
                        let q = qids.get(qid);
                        if (!q) {
                            q = {
                                qid, title: g('title'), sev, solution: g('solution').slice(0, 2000), threat: g('threat').slice(0, 600),
                                category: g('category'), rti: g('rti').split(',').map(s => s.trim()).filter(Boolean),
                                patchable: d.patchable, published: g('published date'), patchReleased: g('patch released')
                            };
                            qids.set(qid, q);
                            qidCves.set(qid, new Map());
                        }
                        if (cve) { const m = qidCves.get(qid); if (!m.has(cve) && m.size < 200) m.set(cve, cvss); }
                    },
                    complete: async () => {
                        try {
                            qids.forEach(q => {
                                const m = qidCves.get(q.qid);
                                q.cveCount = m.size;
                                q.cves = [...m].sort((x, y) => y[1] - x[1]).slice(0, 25).map(([id, cvss]) => ({ id, cvss }));
                            });
                            // What Qualys itself says about truncation, from the notes above the header row.
                            const toInt = (s) => parseInt(String(s).replace(/,/g, ''), 10);
                            const rec = { file: file.name, at: new Date().toISOString(), rows: rowsProcessed, correlated: rowsCorrelated, assets: matched.size, detections: dets.size, notes: notes.slice(0, 6), skippedCount: ctx.skipped.size, skippedSample: [...ctx.skipped].slice(0, 30), unrecognised: ctx.unrec.size, rejectedRows: ctx.rejectedRows, replaced: replace };
                            notes.forEach(n => {
                                let m;
                                if ((m = n.match(/Total detections.*?are\s+([\d,]+).*?only\s+([\d,]+)/i))) { rec.detTotal = toInt(m[1]); rec.detDown = toInt(m[2]); }
                                if ((m = n.match(/Total cves.*?are\s+([\d,]+).*?only\s+([\d,]+)/i))) { rec.cveTotal = toInt(m[1]); rec.cveDown = toInt(m[2]); }
                            });
                            // Truncated = DETECTIONS missing (these drive every ranking). A CVE-only shortfall just means CVE lists may be partial.
                            rec.truncated = (rec.detTotal > rec.detDown) || notes.some(n => /only the first\s+[\d,]*\s*detections|more than \d+ detections/i.test(n));
                            rec.cveShort = (rec.cveTotal > rec.cveDown);
                            // Row count at or near Qualys's 50,000-row cap: the file was almost certainly cut off, whatever its notes say.
                            rec.nearCap = rowsProcessed >= 49000;
                            if (rec.nearCap) rec.truncated = true;
                            await this.finishVulnImport(ctx, { label: file.name, rec, replace });
                        } catch (e) {
                            console.error('[Vuln Import] failed', e);
                            $('vuln-header-info').textContent = 'Import failed: ' + e.message;
                        }
                        setTimeout(() => { $('vuln-import-progress').classList.add('hidden'); }, 8000);
                        event.target.value = '';
                    }
                });
            }

            // The second half of every vulnerability import (CSV or Qualys API): Unrecognised assets to the register and
            // Review Queue, store the findings (replacing those of the assets in this import), per-asset summaries, the
            // import record, and the remediation check. complete = the source is the full data set (API): a finding that
            // is absent from an asset in it is gone, with no row caps to allow for.
            async finishVulnImport(ctx, { label, rec, replace = false, complete = false, onProgress = () => {} }) {
                const $ = (id) => document.getElementById(id);
                const { dets, qids, assetInfo, matched, unrec } = ctx;
                const detArr = [...dets.values()];
                const summary = this.buildAssetSummaries(detArr, qids, assetInfo, ctx.regByNormName);

                // Unmatched assets join the register flagged Unrecognised and each gets one Review Queue item to assign an owner.
                if (unrec.size) {
                    const platformKeys = new Set(StorageService.load(StorageService.KEYS.PLATFORM_INVENTORY));
                    const reg2 = StorageService.load(StorageService.KEYS.ASSET_REGISTER);
                    unrec.forEach(a => {
                        const { suggestedOwner, ownershipSource } = ReconciliationEngine.suggestOwner(a, platformKeys);
                        a.suggestedOwner = suggestedOwner;
                        const { inferredService, ...rec2 } = a;
                        reg2.push(rec2);
                        ReviewQueueService.enqueue({ ...a, originalAssetName: a.originalName, truRiskScore: a.baseRiskScore, suggestedOwner, ownershipSource }, 'Seen in the vulnerability report, not in the inventory');
                    });
                    StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg2);
                }
                onProgress('save', 0, detArr.length);
                await VulnStore.merge({ detections: detArr, qids: [...qids.values()], assets: [...matched], clearAll: replace }, (n) => onProgress('save', n, detArr.length));
                onProgress('check', 0, null);

                const prevSummary = replace ? [] : (StorageService.load(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).filter(s => !matched.has(s.name));
                StorageService.save(StorageService.KEYS.VULN_ASSET_SUMMARY, prevSummary.concat(summary));
                const prevMeta = replace ? { imports: [] } : this.loadVulnMeta();
                // A complete API sync supersedes earlier capped files: their warning no longer applies to the assets it covers.
                const older = (prevMeta.imports || []).map(i => (complete && i.truncated && !i.superseded) ? { ...i, superseded: rec.at } : i);
                const imports = older.concat(rec).slice(-20);
                StorageService.save(StorageService.KEYS.VULN_META, { imports, truncated: imports.some(i => i.truncated && !i.superseded), rejected: [...ctx.rejectedNames], openOnly: true });

                console.log(`[Vuln Import] rows=${rec.rows} correlated=${rec.correlated} detections=${detArr.length} qids=${qids.size} assets=${matched.size} skipped=${ctx.skipped.size} truncated=${!!rec.truncated}${complete ? ' complete=true' : ''}`);
                { const put = (id, v) => { const el = $(id); if (el) el.textContent = v; };      // v4.39: the new-look site has no progress panel
                  put('vuln-prog-rows', rec.rows); put('vuln-prog-matched', matched.size); put('vuln-prog-skipped', unrec.size + ctx.skipped.size); put('vuln-prog-agg', detArr.length); }

                this.invalidateVulnData();
                Epss.warm();                                // v4.35: score the newly imported CVEs (server schedule also picks them up)
                // Remediation: tick off (or reopen) tracked assets from what this import shows.
                let rs = null;
                try {
                    const assetRows = new Map();
                    detArr.forEach(d => assetRows.set(d.asset, (assetRows.get(d.asset) || 0) + 1));     // detections per asset (exports cap at 500)
                    rs = await RemediationVerifier.fromVulnImport({ label, truncated: !!rec.truncated, complete, dets: detArr, matched, assetRows, qidsInFile: new Set([...qids.keys()].map(String)) });
                    const txt = RemediationVerifier.summaryText(rs);
                    if (txt) { const h = $('vuln-header-info'); if (h) h.textContent = txt; StorageService.toast(txt); }
                    this.lastRemediationCheck = rs;
                } catch (e) { console.error('[Remediation] check after import failed', e); }
                await this.renderVulnDashboard();
                this.renderDashboard();
                return { detections: detArr.length, qids: qids.size, assets: matched.size, unrecognised: unrec.size, remediation: rs ? RemediationVerifier.summaryText(rs) : '' };
            }
            // ------------------------------------------
            // Vulnerability Management page: KPI tiles, filters, tabs, sortable tables
            // ------------------------------------------

            syncVulnFilterControls() {
                const f = this.vulnState.filters;
                const map = { patchable: 'vuln-filter-patchable', severity: 'vuln-filter-severity', owner: 'vuln-filter-owner', exposure: 'vuln-filter-exposure' };
                Object.entries(map).forEach(([k, id]) => { const el = document.getElementById(id); if (el) el.value = f[k]; });
            }

            vulnResetPages() { Object.values(this.vulnState.tables).forEach(t => { t.page = 0; }); this.vulnRemember(); }
            vulnRemember() { const st = this.vulnState; Prefs.set('vuln', { filters: st.filters, group: st.group, sizeAssets: st.tables.assets.size, sizeFixes: st.tables.fixes.size }); }

            vulnSetFilter(key, val) {
                this.vulnState.filters[key] = val;
                this.syncVulnFilterControls();
                this.vulnResetPages();
                this.renderVulnDashboard();
            }

            vulnToggleFilter(key, val) {
                this.vulnSetFilter(key, this.vulnState.filters[key] === val ? App.VULN_DEFAULT_FILTERS[key] : val);
            }

            // Urgency (v3.19): All, P1, P1-P2, P1-P3 (the action priority, the same P as the Status page and the due dates).
            vulnSetUrgency(p) { this.vulnSetFilter('p', p); }

            vulnClearFilters() {
                this.vulnState.filters = { ...App.VULN_DEFAULT_FILTERS };
                this.syncVulnFilterControls();
                this.vulnResetPages();
                this.renderVulnDashboard();
            }

            // Data & imports panel: collapsed unless asked for, or while a sync or an import runs.
            vulnToggleData(open) {
                const st = this.vulnState;
                st.dataOpen = typeof open === 'boolean' ? open : !st.dataOpen;
                const panel = document.getElementById('vuln-data-panel'), btn = document.getElementById('vuln-data-toggle');
                if (panel) panel.classList.toggle('hidden', !st.dataOpen);
                if (btn) { btn.textContent = st.dataOpen ? 'Data & imports ▾' : 'Data & imports ▸'; btn.setAttribute('aria-expanded', String(st.dataOpen)); }
            }

            copyQuery(btn) {
                const t = btn.parentElement.querySelector('code.vq').textContent;
                const done = () => { const o = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = o; }, 1500); };
                if (navigator.clipboard) navigator.clipboard.writeText(t).then(done, () => {});
            }

            toggleVulnCoverage() {
                this.vulnState.coverageOpen = !this.vulnState.coverageOpen;
                const f = this.vulnState.filters;
                document.getElementById('vuln-coverage').innerHTML = this.coverageChipHTML(f.owner);
            }

            // One line while collapsed; the full explanation (truncation, unmatched assets, asset list) on click.
            coverageChipHTML(scope = 'ALL') {
                const exC = StatusEngine.exIndex();
                const meta = this.loadVulnMeta();
                if (!meta.imports.length) return this.coverageHTML(scope);
                const reg = StorageService.live()
                    .filter(r => (scope === 'ALL' || r.owner === scope) && (RiskView.on() || !RiskView.machine(r, exC)));
                const have = new Set((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(s => s.name));
                const n = reg.filter(r => have.has(r.normalizedName)).length;
                const pct = reg.length ? Math.round(n / reg.length * 100) : 0;
                const truncated = meta.imports.some(i => i.truncated && !i.superseded);
                const ok = !truncated && pct === 100;
                const open = this.vulnState.coverageOpen;
                return `<button onclick="app.toggleVulnCoverage()" aria-expanded="${open}" class="w-full flex items-center gap-2 text-left px-3 py-2 rounded-lg border text-sm ${ok ? 'bg-emerald-50 border-emerald-300 text-emerald-900' : 'bg-amber-50 border-amber-300 text-amber-900'}">
                        <span>${ok ? '✅' : '⚠️'}</span><span class="font-semibold">Data covers ${fmtNum(n)} of ${fmtNum(reg.length)} assets (${pct}%)</span>${truncated ? '<span class="text-xs">· Qualys export truncated</span>' : ''}
                        <span class="ml-auto text-xs underline">${open ? 'Hide details' : 'Details'}</span></button>${open ? `<div class="mt-2">${this.coverageHTML(scope)}</div>` : ''}`;
            }

            // How fresh the findings are, in words and a symbol (never colour alone).
            vulnFreshHTML() {
                const meta = this.loadVulnMeta(), last = [...(meta.imports || [])].reverse()[0];
                const q = this.qxState();
                if (!last) return '<span>⚠ <strong>No findings yet</strong>: open Data &amp; imports</span>';
                const at = StatusEngine.time(last.at), days = at ? (Date.now() - at) / 86400000 : 99;
                const limit = (StatusEngine.settings().staleDays || {}).findings || 2;
                const src = last.source === 'api' ? 'Qualys sync' : 'CSV import';
                const when = at ? new Date(at).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '?';
                const ok = days <= limit;
                return `<span title="${esc(last.source === 'api' ? 'Qualys API sync' : 'CSV import: ' + (last.file || ''))}">Data: ${esc(src)} ${esc(when)} ${ok ? '✓' : `⚠ <strong>${Math.floor(days)} days old</strong>`}</span>${q ? ` <span class="font-semibold" title="${esc(q.title || '')}">· ${q.sym} ${esc(q.long || q.word)}</span>` : ''}`;
            }

            // Ranking (v3.19). Machines: overdue P1/P2 first, then most P1, most P2, Internet facing, Tier 1, most P3, TruRisk.
            // v4.35: within a priority, machines whose findings are most likely exploited come first.
            static vulnAssetCmp(a, b) {
                return ((b.overdue > 0) - (a.overdue > 0)) || (b.p1 - a.p1) || (b.p2 - a.p2) || ((b.exposure === 'Internet Facing') - (a.exposure === 'Internet Facing'))
                    || ((a.tierE || 2) - (b.tierE || 2)) || ((b.epss || 0) - (a.epss || 0)) || (b.p3 - a.p3) || (b.truRisk - a.truRisk) || a.name.localeCompare(b.name);
            }
            // Fixes: urgency category first (CISA SSVC / NCSC / Tenable's "VPR category, then assets affected"), overdue first,
            // then the most machines, then the most Internet-facing or Tier 1 machines among them, then QDS.
            // v4.35: within the same priority, the fixes most likely exploited come first.
            static vulnFixCmp(a, b) {
                return ((a.p || 5) - (b.p || 5)) || (((b.overdue || 0) > 0) - ((a.overdue || 0) > 0)) || (b.assets.size - a.assets.size)
                    || ((b.key1 || 0) - (a.key1 || 0)) || ((b.epss || 0) - (a.epss || 0)) || (b.qvs - a.qvs) || String(a.title).localeCompare(String(b.title));
            }
            // v4.36: the one thing that stops a fix being done, for the "Why not done" column.
            // Owner gaps and "no patch" are pure governance (no Automox data needed); the Automox states reuse the
            // Patch Plan's own classifier (App.planClassify) per machine, highest blocker wins.
            static vulnBlocker(g, regMap, m, S) {
                let noOwner = 0, manual = 0, blocked = 0, will = 0;
                const auto = new Set((S.automoxTeams || []).map(x => String(x).toLowerCase()));
                const end = Demo.now() + (+S.patchPlanDays || 7) * 864e5;
                const cves = g.cve ? [g.cve] : [];
                for (const name of g.assets) {
                    const r = regMap.get(name);
                    if (!r || r.owner === 'Unassigned' || r.owner === 'Unrecognised') { noOwner++; continue; }
                    if (!m) continue;
                    const c = App.axState(App.planClassify({ asset: name, cves }, r, m, end, S, { title: g.title }, auto.has(String(r.owner || '').toLowerCase())));
                    if (c.b === 'manual') manual++;
                    else if (c.b === 'blocked') blocked++;
                    else will++;
                }
                if (noOwner) return { kind: 'owner', label: `⚑ no owner · ${noOwner}`, hint: `machine${noOwner === 1 ? '' : 's'} nobody owns: assign a team in the Review Queue before they can be fixed` };
                if (!g.patchable) return { kind: 'patch', label: '✖ no patch', hint: 'no vendor fix exists (configuration or end of life): mitigate or record a risk acceptance' };
                if (manual) return { kind: 'manual', label: `✋ manual fix · ${manual}`, hint: 'Automox will not patch these (no agent, no patch policy, or a team Automox does not patch)' };
                if (blocked) return { kind: 'blocked', label: `⚠ Automox blocked · ${blocked}`, hint: 'stale agent, reboot pending, or the next patch run is too far off' };
                return { kind: 'ok', label: will ? '✓ Automox patches it' : '✓ patch ready', hint: will ? 'Automox will install the waiting patch; nothing to do unless a run slips' : '' };
            }
            static vulnWhy(a) {
                const w = [];
                if (a.overdue) w.push(`✖ ${fmtNum(a.overdue)} P1/P2 overdue`);
                if (a.p1) w.push(`${fmtNum(a.p1)} P1`);
                if (a.p2) w.push(`${fmtNum(a.p2)} P2`);
                if (!a.p1 && !a.p2) { const p = [3, 4].find(n => a['p' + n]); if (p) w.push(`${fmtNum(a['p' + p])} P${p}`); }
                if (a.exploited) w.push(`⚑ ${fmtNum(a.exploited)} exploited`);
                if (a.exposure === 'Internet Facing') w.push('🌐 Internet facing');
                if (StatusEngine.tierOf(a.r) === 1) w.push('Tier 1');
                return w.join(' · ');
            }

            async renderVulnDashboard() {
                this.qxRender();
                const f = this.vulnState.filters;
                await RemediationService.refreshQuiet();
                const { dets, assets, vd, regMap, hidden } = await this.scopedData(f);
                if (this.currentView !== 'vuln') return;
                const $ = (id) => document.getElementById(id);
                this.accNote(hidden);

                $('vuln-coverage').innerHTML = this.coverageChipHTML(f.owner);
                $('vuln-clear-filters').classList.toggle('hidden', Object.keys(App.VULN_DEFAULT_FILTERS).every(k => f[k] === App.VULN_DEFAULT_FILTERS[k]));
                $('vuln-fresh').innerHTML = this.vulnFreshHTML();
                if (this.qx?.job?.running || !this.loadVulnMeta().imports.length) this.vulnToggleData(true); else this.vulnToggleData(!!this.vulnState.dataOpen);

                // urgency buttons: the chosen one shows ● and a heavy outline, the others ○
                const U = [['ALL', 'All'], ['1', 'P1'], ['2', 'P1–P2'], ['3', 'P1–P3']];
                $('vuln-urgency').innerHTML = U.map(([v, l]) => { const on = (f.p || 'ALL') === v;
                    return `<button role="radio" aria-checked="${on}" onclick="app.vulnSetUrgency('${v}')" class="px-3 py-1 rounded-full text-sm whitespace-nowrap ${on ? 'border-2 border-slate-800 bg-slate-800 text-white font-semibold' : 'border border-gray-300 bg-white text-gray-700 hover:bg-gray-50'}">${on ? '●' : '○'} ${l}</button>`; }).join('');
                const more = $('vuln-more'); if (more && (f.patchable !== 'ALL' || f.severity !== 'ALL')) more.open = true;

                // the importance of a fix's machines: how many are Internet facing or Tier 1
                const key1 = (g) => { let n = 0; g.assets.forEach(a => { const r = regMap.get(a); if (r && (r.exposure === 'Internet Facing' || StatusEngine.tierOf(r) === 1)) n++; }); return n; };
                const groups = PriorityEngine.fixGroups(dets, vd.qmap);
                groups.forEach(g => { g.key1 = key1(g); });
                groups.sort(App.vulnFixCmp);
                const famFix = PriorityEngine.familyGroups(groups, vd.qmap, App.vulnFixCmp);
                famFix.forEach(g => { if (g.family) g.key1 = key1(g); });
                famFix.sort(App.vulnFixCmp);
                // v4.36: each fix's primary blocker for the "Why not done" column. Automox states reuse the Patch Plan's own
                // classifier (App.planClassify); without Automox data only the owner and no-patch blockers show.
                let axm = AutomoxService.match();
                if (Demo.api() && !axm) { try { await AutomoxService.ensure(); } catch (e) { /* no Automox data */ } axm = AutomoxService.match(); }
                { const S = StatusEngine.settings();
                  groups.forEach(g => g.blocker = App.vulnBlocker(g, regMap, axm, S));
                  famFix.forEach(g => { if (g.family) g.blocker = App.vulnBlocker(g, regMap, axm, S); }); }
                const ranked = [...assets].sort(App.vulnAssetCmp);
                ranked.forEach((a, i) => { a.rank = i + 1; a.why = App.vulnWhy(a); });
                this.vulnData = { assets: ranked, groups, famFix };

                // one plain summary line (not buttons)
                const p1 = dets.filter(d => d.p === 1), over = dets.filter(d => d.overdue && d.p <= 2);
                const patchPct = dets.length ? Math.round(dets.filter(d => d.patchable).length / dets.length * 100) : 0;
                const scope = [f.owner === 'ALL' ? 'All teams' : f.owner, f.exposure !== 'ALL' ? f.exposure : '', f.p !== 'ALL' ? { 1: 'P1', 2: 'P1–P2', 3: 'P1–P3' }[f.p] : '', f.patchable === 'YES' ? 'patchable' : '', f.severity !== 'ALL' ? 'severity ' + f.severity : ''].filter(Boolean).join(' · ');
                $('vuln-summary').innerHTML = `<strong>${esc(scope)}:</strong> ${fmtNum(ranked.length)} machines with findings · ${fmtNum(groups.length)} fixes · <strong>${fmtNum(p1.length)} P1</strong> findings on ${fmtNum(new Set(p1.map(d => d.asset)).size)} machines · ${over.length ? `<strong>✖ ${fmtNum(over.length)} P1/P2 overdue</strong>` : '0 P1/P2 overdue'} · ${patchPct}% fixable by patching`;
                this.renderVulnSection('assets');
                this.renderVulnSection('fixes');
            }

            renderVulnSection(tab) {
                const st = this.vulnState, T = st.tables[tab], box = document.getElementById('vuln-sec-' + tab);
                if (!box || !this.vulnData) return;
                const sizes = [['10', 'Top 10'], ['25', '25'], ['50', '50'], ['all', 'All']];
                box.innerHTML = `<div class="flex flex-wrap items-center gap-3 px-4 py-2 border-b">
                        <input type="search" value="${esc(T.q)}" placeholder="${tab === 'assets' ? 'Search machine, team or service' : 'Search fix, CVE or QID'}" oninput="app.vulnSearch('${tab}', this.value)" class="border border-gray-300 rounded px-3 py-1 text-sm w-64">
                        <label class="text-xs text-gray-500">Show <select onchange="app.vulnPageSize('${tab}', this.value)" class="border-gray-300 rounded text-sm ml-1">${sizes.map(([v, l]) => `<option value="${v}"${String(T.size) === v ? ' selected' : ''}>${l}</option>`).join('')}</select></label>
                        ${tab === 'fixes' ? `<label class="text-xs text-gray-600 flex items-center gap-1.5 cursor-pointer" title="Fold repeated updates for the same product into one row"><input type="checkbox" ${st.group ? 'checked' : ''} onchange="app.vulnSetGrouping(this.checked)" class="rounded border-gray-300"> Group similar fixes</label>
                        <button onclick="app.vulnFixCsv()" class="ml-auto text-xs border border-gray-300 bg-white px-3 py-1 rounded hover:bg-gray-50" title="The names of every machine these fixes need (after search), one per line: an Ansible inventory">⬇ Machine list for these fixes</button>` : ''}
                        ${tab === 'assets' ? '<button id="vuln-bulk-btn" onclick="app.openBulkRiskModal(\'vuln\')" class="ml-auto text-xs bg-amber-100 text-amber-800 border border-amber-300 px-3 py-1 rounded shadow-sm hover:bg-amber-200"></button>' : ''}
                    </div><div id="vuln-table-${tab}"></div>`;
                this.renderVulnTable(tab);
            }

            vulnToggleFamily(key) {
                const ex = this.vulnState.expanded;
                if (ex.has(key)) ex.delete(key); else ex.add(key);
                this.renderVulnTable('fixes');
            }

            vulnSetGrouping(on) {
                this.vulnState.group = on; this.vulnRemember();
                Object.values(this.vulnState.tables).forEach(t => { t.page = 0; });
                this.renderVulnTable('fixes');
            }

            // From the report: jump to the Fixes tab with this family expanded.
            vulnOpenFamily(key) {
                const st = this.vulnState;
                st.group = true; st.expanded.add(key);
                st.tables.fixes.q = key; st.tables.fixes.page = 0; st.tables.fixes.key = null;
                this.switchView('vuln');
            }

            // CSV of the machines a fix needs, for automation (v4.3): one row per fix and machine, within the page's filters.
            // token = one row ('q:QID' or 'f:family'); none = every fix in the list (after search), in the ranked order.
            // Machine names for automation (v4.3.3): the name as Qualys reports it (usually the full hostname, which Ansible can reach),
            // else the register name; one per line, no header, sorted, no duplicates.
            // Machine lists for Ansible never contain risk-accepted machines (v4.13): they are often accepted because patching breaks them.
            static hostNames(assets) {
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const acc = RiskView.machineSet(), all = [...new Set(assets)], keep0 = all.filter(a => !acc.has(a));
                App._leftOut = all.length - keep0.length;
                const keep = keep0.filter(a => ColFilter.machineOk(a, reg));       // v4.27: the column filters on Machine, Team, Service, OS, Tier, Exposure, Environment
                if (keep.length < keep0.length) { App._cfUsed = true; App._cfOut = keep0.length - keep.length; }
                const nm = (a) => { const r = reg.get(a) || {}; return String(r.originalName || a).trim(); }, sort = (l) => [...new Set(l.filter(Boolean))].sort((x, y) => x.localeCompare(y));
                // v4.23: the HA sides, for patching side A one day and side B the next
                App._sides = { A: sort(keep.filter(a => StatusEngine.haOf(reg.get(a)) !== 'B').map(nm)), B: sort(keep.filter(a => StatusEngine.haOf(reg.get(a)) === 'B').map(nm)) };
                return sort(keep.map(nm));
            }
            static downloadList(name, lines, split = true) {
                const S = App._sides; App._sides = null;
                if (App._cfUsed || ColFilter.factFilters().length) { name += '_filtered'; const n = App._cfOut; setTimeout(() => StorageService.toast(`Filtered list: it follows the column filters${n ? ` (${fmtNum(n)} machine${n === 1 ? '' : 's'} left out)` : ''}`), 1200); }
                App._cfUsed = false; App._cfOut = 0;
                if (split && S && S.A.length && S.B.length) setTimeout(() => App.sidePanel(name, S), 300);
                if (App._leftOut) { const n = App._leftOut; App._leftOut = 0; setTimeout(() => StorageService.toast(`${fmtNum(n)} risk-accepted machine${n === 1 ? '' : 's'} left out of the list`), 2500); }
                const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
                const link = document.createElement('a');
                link.href = URL.createObjectURL(blob); link.download = `${name}_${new Date().toISOString().slice(0, 10)}.txt`; link.click();
                setTimeout(() => URL.revokeObjectURL(link.href), 1000);
            }

            // v4.23: the list has machines on both HA sides: offer each side as its own list (A first, B the next day)
            static sidePanel(name, S) {
                let el = document.getElementById('side-panel'); if (el) el.remove();
                el = document.createElement('div'); el.id = 'side-panel'; el.setAttribute('role', 'dialog'); el.setAttribute('aria-label', 'Machine list by HA side');
                el.className = 'fixed bottom-4 right-4 z-50 bg-white border-2 border-indigo-300 rounded-lg shadow-lg p-3 text-sm max-w-sm print-hide';
                el.innerHTML = `<div class="flex justify-between gap-3"><strong>This list has both HA sides</strong><button onclick="this.closest('#side-panel').remove()" aria-label="Close" class="text-gray-500">✕</button></div>
                    <p class="text-xs text-gray-600 mt-1">Patch side A first, then side B once A is fine.</p>
                    <div class="flex flex-col gap-1 mt-2"><button id="side-a" class="text-left border rounded px-2 py-1 hover:bg-indigo-50">⬇ Day 1: side A and machines without a side (${fmtNum(S.A.length)})</button>
                    <button id="side-b" class="text-left border rounded px-2 py-1 hover:bg-indigo-50">⬇ Day 2: side B (${fmtNum(S.B.length)})</button></div>`;
                document.body.appendChild(el);
                el.querySelector('#side-a').onclick = () => App.downloadList(name.replace(/_filtered$/, '') + '_sideA', S.A, false);
                el.querySelector('#side-b').onclick = () => App.downloadList(name.replace(/_filtered$/, '') + '_sideB', S.B, false);
                setTimeout(() => { if (document.body.contains(el)) el.remove(); }, 60000);
            }

            // The machines a fix needs, as a plain list of names for automation (v4.3.3), within the page's filters.
            // token = one row ('q:QID' or 'f:family'); none = every fix in the list (after search), in the ranked order.
            async vulnFixCsv(token) {
                const d = this.vulnData; if (!d) return;
                const st = this.vulnState, rows0 = st.group ? d.famFix : d.groups;
                let rows;
                if (token) {
                    const [k, id] = [token.slice(0, 2), token.slice(2)];
                    const pool = [...(d.famFix || []), ...(d.groups || [])];
                    const r = k === 'f:' ? pool.find(x => x.family && x.key === id) : pool.find(x => !x.family && String(x.qid) === id);
                    rows = r ? [r] : [];
                } else {
                    const q = (st.tables.fixes.q || '').toLowerCase(), cfg = this.vulnTabConfig('fixes');
                    rows = q ? rows0.filter(r => cfg.search(r).toLowerCase().includes(q)) : rows0;
                    const n0 = rows.length; rows = this.cfVulnRows('fixes', cfg, rows); if (rows.length < n0) App._cfUsed = true;     // v4.27 column filters
                }
                if (!rows.length) { StorageService.toast('No fixes to export'); return; }
                const assets = new Set(); rows.forEach(r => (r.need || r.assets).forEach(a => assets.add(a)));     // the rows' machines (not accepted findings), within the page's filters
                const names = App.hostNames(assets);
                if (!names.length) { StorageService.toast('No machines to export'); return; }
                const scope = [st.filters.owner === 'ALL' ? 'all-teams' : st.filters.owner, st.filters.p !== 'ALL' ? 'P1-P' + st.filters.p : ''].filter(Boolean).join('_').replace(/[^A-Za-z0-9_-]+/g, '');
                App.downloadList(token ? `fix_${String(rows[0].family ? rows[0].key : rows[0].qid).replace(/[^A-Za-z0-9]+/g, '-').slice(0, 40)}_${scope}` : `fixes_machines_${scope}`, names);
                StorageService.toast(`Exported ${fmtNum(names.length)} machine names (${fmtNum(rows.length)} fix${rows.length === 1 ? '' : 'es'})`);
            }

            // The fix page's "Affected assets" table as a list of names: the machines it shows (its team filter, or every team after "Show all teams").
            // A fix's page (v4.22): what Red Hat says about its CVEs, when it is a Red Hat check or affects RHEL machines
            async inspRedHat(q, list) {
                const el = document.getElementById('insp-rh'); if (!el || !q) return;
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const rhel = (list || []).map(d => reg.get(d.asset)).filter(r => r && RedHat.major(r.os || r.qualysOs));
                if (!/Red Hat|RHSA|RHEL/i.test(q.title || '') && !rhel.length) return;
                const ids = (q.cves || []).map(c => typeof c === 'string' ? c : c.id).filter(Boolean).slice(0, 8); if (!ids.length) return;
                const RH = await RedHat.get(ids); if (!document.body.contains(el)) return;
                const majors = [...new Set(rhel.map(r => RedHat.major(r.os || r.qualysOs)))].sort((a, b) => a - b);
                const rows = ids.map(id => { const d = RH[id]; if (!d) return '';
                    const mine = majors.map(m => RedHat.text(RedHat.forMajor(d, m), m)).filter(Boolean);
                    return `<li><span class="font-mono">${esc(id)}</span>: ${esc(RedHat.summary(d))}${mine.length && majors.length ? `<div class="text-gray-600">Your machines (RHEL ${majors.join(', ')}): ${esc(mine.join(' · '))}</div>` : ''}</li>`; }).filter(Boolean);
                el.innerHTML = rows.length ? `<div class="mt-4"><p class="text-[10px] uppercase font-semibold text-gray-500 mb-1">🎩 Red Hat Security Data</p><ul class="text-xs space-y-1">${rows.join('')}</ul>${ids.length < (q.cves || []).length ? `<p class="text-[11px] text-gray-500">First ${ids.length} CVEs of ${fmtNum((q.cves || []).length)}.</p>` : ''}</div>` : '';
            }
            inspTick(n, on) {
                const S = this.inspSel = this.inspSel || new Set(); if (on) S.add(n); else S.delete(n);
                document.querySelectorAll('#view-inspect .insp-tick').forEach(b => { if (b.dataset.n === n) b.checked = on; });     // one machine, several ports
                const b = document.getElementById('insp-accept-btn'); if (b) { b.textContent = `⚖️ Accept risk: ${fmtNum(S.size)} selected`; b.classList.toggle('hidden', !S.size); }
            }
            inspTickAll(on) { [...new Set([...document.querySelectorAll('#view-inspect .insp-tick')].filter(b => !b.closest('tr')?.hidden).map(b => b.dataset.n))].forEach(n => this.inspTick(n, on)); }
            inspAccept() { const c = this.inspectCtx, S = this.inspSel; if (!c?.qid || !S?.size) return; this.openRiskModal([...S], 'inspect', [], [String(c.qid)]); }
            async inspectQidCsv() {
                const c = this.inspectCtx; if (!c || !c.qid) return;
                const vd = c.vd || await this.getVulnData(), q = vd.qmap.get(c.qid) || {}, list = c.list || [];
                if (!list.length) { StorageService.toast('No machines to export'); return; }
                const names = App.hostNames(App.cfKeep(new Set(list.filter(x => !x.accF).map(x => x.asset)), ColFilter.tableIn('inspect', t => t.dataset.ownNotes === '1' && !!t.querySelector('.insp-tick'))));
                const scope = (c.scope && c.scope.owner) ? c.scope.owner : 'all-teams';
                App.downloadList(`fix_${c.qid}_${scope.replace(/[^A-Za-z0-9_-]+/g, '')}`, names);
                StorageService.toast(`Exported ${fmtNum(names.length)} machine names`);
            }

            vulnSearch(tab, v) { const T = this.vulnState.tables[tab]; T.q = v; T.page = 0; this.renderVulnTable(tab); }
            vulnPageSize(tab, v) { const T = this.vulnState.tables[tab]; T.size = v; T.page = 0; this.vulnRemember(); this.renderVulnTable(tab); }
            vulnPage(tab, delta) { this.vulnState.tables[tab].page += delta; this.renderVulnTable(tab); }
            vulnSort(tab, key, firstDir) {
                const T = this.vulnState.tables[tab];
                if (key === 'rank') { T.key = null; T.dir = 1; }
                else { T.dir = T.key === key ? -T.dir : firstDir; T.key = key; }
                T.page = 0;
                this.renderVulnTable(tab);
            }

            // Column sets: w = width in %, num = numeric, dir = first sort direction, sort = sort value
            vulnTabConfig(tab) {
                const d = this.vulnData;
                const trunc = (s) => `<span class="block truncate" title="${esc(s)}">${esc(s)}</span>`;
                if (tab === 'assets') {
                    return {
                        rows: d.assets, search: (r) => `${r.name} ${r.owner} ${r.service}`, attr: (r) => `data-n="${esc(r.name)}" onclick="app.openAssetDetail(this.dataset.n)"`,
                        rowClass: (r) => this.vulnState.selectedAssets.has(r.name) ? 'bg-blue-50' : '',
                        cols: [
                            { key: 'sel', w: 4, head: '<input type="checkbox" title="Select the rows shown" onclick="event.stopPropagation()" onchange="app.toggleAllVuln(this.checked)" class="rounded border-gray-300">', cell: (r) => `<input type="checkbox" ${this.vulnState.selectedAssets.has(r.name) ? 'checked' : ''} data-n="${esc(r.name)}" onclick="event.stopPropagation()" onchange="app.toggleVulnAsset(this.dataset.n, this.checked)" class="rounded border-gray-300">` },
                            { key: 'rank', w: 4, label: '#', num: true, dir: 1, align: 'right', sort: (r) => r.rank, cell: (r) => `<span class="text-gray-500">${r.rank}</span>` },
                            { key: 'name', w: 16, label: 'Machine', dir: 1, sort: (r) => r.name.toLowerCase(), cell: (r) => `<span class="font-medium text-gray-800">${trunc(r.name)}</span>${r.acc ? ' ' + RiskView.flag(r.acc, true) : ''}` },
                            { key: 'owner', w: 8, label: 'Team', dir: 1, sort: (r) => r.owner, cell: (r) => esc(r.owner) },
                            { key: 'os', w: 9, label: 'OS', dir: 1, sort: (r) => Lifecycle.osShort(r.r?.os).toLowerCase(), cell: (r) => `<span class="text-xs" title="${esc(r.r?.os || '')}">${esc(Lifecycle.osShort(r.r?.os))}</span>` },
                            { key: 'tierE', w: 8, label: 'Tier', num: true, dir: 1, align: 'center', sort: (r) => r.tierE, cell: (r) => StatusEngine.tierOf(r.r) ? StatusEngine.tierCell(r.r, r) : `<span class="text-xs text-gray-500 whitespace-nowrap" title="Tier not set: counts as Tier 2. Qualys criticality ${StatusEngine.acsHint(r.r, r) || 'none'} is only a hint.">? not set</span>` },
                            { key: 'p1', w: 5, label: 'P1', num: true, dir: -1, align: 'right', sort: (r) => r.p1, cell: (r) => `<span class="${r.p1 ? 'font-bold' : 'text-gray-400'}">${fmtNum(r.p1)}</span>` },
                            { key: 'p2', w: 5, label: 'P2', num: true, dir: -1, align: 'right', sort: (r) => r.p2, cell: (r) => `<span class="${r.p2 ? 'font-semibold' : 'text-gray-400'}">${fmtNum(r.p2)}</span>` },
                            { key: 'overdue', w: 8, label: 'Overdue', num: true, dir: -1, align: 'right', sort: (r) => r.overdue, cell: (r) => r.overdue ? `<span class="font-bold">✖ ${fmtNum(r.overdue)}</span>` : '<span class="text-gray-400">0</span>' },
                            { key: 'exploited', w: 5, label: '⚑', num: true, dir: -1, align: 'right', sort: (r) => r.exploited, cell: (r) => r.exploited ? `<span class="font-bold text-red-800" title="${fmtNum(r.exploited)} known-exploited finding${r.exploited === 1 ? '' : 's'}">⚑ ${fmtNum(r.exploited)}</span>` : '<span class="text-gray-300">—</span>' },
                            { key: 'why', w: 14, label: 'Why it is here', cell: (r) => `<span class="text-xs text-gray-700">${trunc(r.why)}</span>` },
                            { key: 'truRisk', w: 9, label: 'TruRisk', num: true, dir: -1, sort: (r) => r.truRisk, cell: (r) => PriorityEngine.truRiskBadge(r.truRisk) },
                            { key: 'act', w: 5, align: 'right', cell: (r) => `<button data-n="${esc(r.name)}" onclick="event.stopPropagation(); app.openRiskModal([this.dataset.n], 'vuln')" class="text-amber-700 font-semibold hover:underline text-[10px] uppercase" title="Record an accepted risk for this machine">Accept</button>` }
                        ]
                    };
                }
                const RIX = RemediationVerifier.index();
                const cols = [
                    { key: 'track', w: 14, head: '<span class="sr-only">Track</span>', cell: (r) => {
                        const tasks = r.family ? [...(RIX.byKey.get('family|' + r.key) || []), ...r.members.flatMap(m => RIX.byQid.get(String(m.qid)) || [])] : (RIX.byQid.get(String(r.qid)) || []);
                        const c = RemediationVerifier.chip(tasks, [...r.assets]);
                        const exBtn = `<button class="write-only text-[10px] text-purple-800 border border-purple-300 rounded px-1.5 py-0.5 hover:bg-purple-50 whitespace-nowrap" title="Record an exception (accepted risk) for this fix on its machines" data-t="${esc(r.family ? 'f:' + r.key : 'q:' + r.qid)}" onclick="event.stopPropagation(); app.exceptVulnRow(this.dataset.t)">⚖</button>`;
                        const csvBtn = `<button class="text-[10px] text-gray-700 border border-gray-300 rounded px-1.5 py-0.5 hover:bg-gray-100" title="Download the names of the machines this fix needs, one per line (an Ansible inventory)" aria-label="Download machine list" data-t="${esc(r.family ? 'f:' + r.key : 'q:' + r.qid)}" onclick="event.stopPropagation(); app.vulnFixCsv(this.dataset.t)">⬇ List</button>`;
                        return `<span class="inline-flex gap-1 items-center">${c}${exBtn}${csvBtn}<button class="write-only text-[10px] text-blue-700 border border-blue-300 rounded px-1.5 py-0.5 hover:bg-blue-100 whitespace-nowrap" data-t="${esc(r.family ? 'f:' + r.key : 'q:' + r.qid)}" onclick="event.stopPropagation(); app.trackVulnRow(this.dataset.t)" title="Create a remediation task for ${c ? 'the machines not tracked yet' : 'this fix'}">＋${c ? '' : ' Track'}</button></span>`; } },
                    { key: 'rank', w: 4, label: '#', num: true, dir: 1, align: 'right', sort: (r) => r.rank || 0, cell: (r) => r.rank ? `<span class="text-gray-500">${r.rank}</span>` : '' },
                    { key: 'title', w: 18, label: 'Fix', dir: 1, sort: (r) => r.title.toLowerCase(), cell: (r) => r.family
                        ? `<span class="flex items-center gap-2 text-gray-900"><span class="text-gray-400 w-3">${this.vulnState.expanded.has(r.key) ? '▾' : '▸'}</span><span class="truncate" title="${esc(r.title)}">${esc(r.title)}</span><span class="shrink-0 px-1.5 py-0.5 rounded-full bg-slate-200 text-slate-700 text-[10px] font-semibold">${r.members.length} updates</span>${Epss.chip(r)}</span>`
                        : `<span class="text-gray-800">${trunc(r.title)}</span>${Epss.chip(r)}` },
                    { key: 'p', w: 5, label: 'P', dir: 1, align: 'center', sort: (r) => r.p || 5, cell: (r) => r.p && r.p < 5 ? `<span title="${esc(PriorityEngine.LABELS[r.tier])} on the most important machine">${StatusEngine.pBadge(r.p)}</span>` : '-' },
                    { key: 'assets', w: 8, label: 'Machines', num: true, dir: -1, align: 'right', sort: (r) => r.assets.size, cell: (r) => `<span class="font-semibold">${fmtNum(r.assets.size)}</span>${r.accN ? `<div class="text-[10px] font-semibold text-amber-900 whitespace-nowrap" title="Findings on risk-accepted machines or accepted findings: shown, never in the machine list">⚑ ${fmtNum(r.accN)} accepted</div>` : ''}` },
                    { key: 'key1', w: 7, label: '🌐 / T1', num: true, dir: -1, align: 'right', sort: (r) => r.key1 || 0, cell: (r) => r.key1 ? `<span title="${fmtNum(r.key1)} of these machines are Internet facing or Tier 1">${fmtNum(r.key1)}</span>` : '<span class="text-gray-400">0</span>' },
                    { key: 'due', w: 10, label: 'Due', dir: 1, sort: (r) => r.due || 9e15, cell: (r) => r.due ? `<span class="text-xs whitespace-nowrap ${r.overdue ? 'font-bold' : ''}">${esc(StatusEngine.dueText(r))}</span>` : '-' },
                    { key: 'patchable', w: 6, label: 'Patch', dir: -1, align: 'center', sort: (r) => r.patchable ? 1 : 0, cell: (r) => r.family && !r.patchable && r.patchCount ? `<span class="text-xs text-gray-600" title="${r.patchCount} of ${r.members.length} updates have a patch">${r.patchCount}/${r.members.length}</span>` : (r.patchable ? '✅' : '—') },
                    { key: 'exploited', w: 5, label: '⚑', dir: -1, align: 'center', sort: (r) => r.exploited ? 1 : 0, cell: (r) => r.exploited ? '<span class="text-red-800 font-bold" title="Known exploited (CISA KEV list or Qualys threat intel): fix before anything else">⚑</span>' : '<span class="text-gray-300">—</span>' },
                    { key: 'blocker', w: 14, label: 'Why not done', cell: (r) => { const b = r.blocker || { kind: 'ok', label: '✓ patch ready', hint: '' }; const CLS = { owner: 'bg-amber-100 text-amber-900 border-amber-300', patch: 'bg-red-100 text-red-800 border-red-300', manual: 'bg-orange-100 text-orange-800 border-orange-300', blocked: 'bg-amber-100 text-amber-900 border-amber-300', ok: 'bg-emerald-100 text-emerald-900 border-emerald-300' }; return `<span class="inline-block px-1.5 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${CLS[b.kind] || CLS.ok}" title="${esc(b.hint)}">${b.label}</span>`; } },
                    { key: 'cve', w: 9, label: 'CVE', dir: 1, sort: (r) => r.cve, cell: (r) => r.family ? `<span class="text-xs text-gray-400">various</span>` : `<span class="font-mono text-xs text-blue-700">${esc(r.cve || '-')}</span>` }
                ];
                const rows = this.vulnState.group ? d.famFix : d.groups;
                rows.forEach((r, i) => { r.rank = i + 1; });
                const isRH = (r) => /^Red Hat/i.test(r.title);
                return {
                    rows, cols, rowClass: (r) => r.family ? 'bg-slate-50 font-medium' : '',
                    search: (r) => r.family ? `${r.title} ${r.members.map(m => `${m.title} ${m.cve} ${m.qid}`).join(' ')}` : `${r.title} ${r.cve} ${r.qid}`,
                    attr: (r) => r.family ? `data-k="${esc(r.key)}" onclick="app.vulnToggleFamily(this.dataset.k)"` : `data-q="${esc(r.qid)}" onclick="app.inspectQid(this.dataset.q, 'vuln')"`,
                    // member rows under an expanded family, plus a one-line note on which patch to start with
                    expand: (r, align) => {
                        if (!r.family || !this.vulnState.expanded.has(r.key)) return '';
                        const note = `<tr class="bg-blue-50"><td colspan="${cols.length}" class="px-8 py-2 text-xs text-blue-900">${fmtNum(r.members.length)} updates, ${fmtNum(r.assets.size)} machines, ${fmtNum(r.detections)} detections.${r.newest ? ` Newest patch: <strong>${esc(r.newest.title)}</strong>${r.newest.date ? ', released ' + esc(r.newest.date) : ''}.` : ''}${isRH(r) ? ' Red Hat package updates are cumulative, so installing the newest build normally covers the earlier advisories for the same package; confirm with a rescan.' : ''}</td></tr>`;
                        return note + r.members.map(m => `<tr class="cursor-pointer hover:bg-blue-50 bg-gray-50" data-q="${esc(m.qid)}" onclick="app.inspectQid(this.dataset.q, 'vuln')">${cols.map(c => `<td class="px-3 py-2 ${align(c)} overflow-hidden ${c.key === 'title' ? 'pl-8' : ''}">${c.key === 'rank' ? '' : c.cell(m)}</td>`).join('')}</tr>`).join('');
                    }
                };
            }

            renderVulnTable(tab) {
                const el = document.getElementById('vuln-table-' + tab);
                if (!el || !this.vulnData) return;
                const T = this.vulnState.tables[tab], cfg = this.vulnTabConfig(tab);
                const q = (T.q || '').toLowerCase();
                let rows = q ? cfg.rows.filter(r => cfg.search(r).toLowerCase().includes(q)) : cfg.rows;
                const pre = rows.length; rows = this.cfVulnRows(tab, cfg, rows);       // v4.27 column filters
                const cfHid = pre - rows.length;
                if (T.key) {
                    const c = cfg.cols.find(x => x.key === T.key && x.sort);
                    if (c) rows = [...rows].sort((a, b) => { const x = c.sort(a), y = c.sort(b); return (x < y ? -1 : x > y ? 1 : 0) * T.dir; });
                }
                const total = rows.length;
                const size = T.size === 'all' ? Math.max(total, 1) : +T.size;
                const pages = Math.max(1, Math.ceil(total / size));
                T.page = Math.max(0, Math.min(T.page, pages - 1));
                const page = rows.slice(T.page * size, T.page * size + size);
                if (tab === 'assets') this.vulnVisible = page;

                const align = (c) => c.align === 'right' ? 'text-right' : c.align === 'center' ? 'text-center' : 'text-left';
                const head = cfg.cols.map(c => {
                    if (c.head) return `<th class="px-3 py-2 ${align(c)}">${c.head}</th>`;
                    if (!c.sort) return `<th class="px-3 py-2 ${align(c)}">${c.label || ''}${this.cfVulnBtn(tab, c)}</th>`;
                    const on = c.key === 'rank' ? !T.key : T.key === c.key;
                    return `<th class="px-3 py-2 ${align(c)} whitespace-nowrap cursor-pointer select-none hover:text-gray-900" aria-sort="${on ? (T.dir > 0 ? 'ascending' : 'descending') : 'none'}" onclick="app.vulnSort('${tab}', '${c.key}', ${c.dir})" title="${c.key === 'rank' ? 'Back to the ranked order' : 'Sort by ' + esc(c.label)}">${c.label}<span class="ml-1 text-[9px] ${on ? 'text-blue-700' : 'text-gray-300'}">${on ? (T.dir > 0 ? '▲' : '▼') : '↕'}</span>${this.cfVulnBtn(tab, c)}</th>`;
                }).join('');
                const body = page.length ? page.map(r => `<tr class="cursor-pointer hover:bg-blue-50 ${cfg.rowClass(r)}" ${cfg.attr(r)}>${cfg.cols.map(c => `<td class="px-3 py-2 ${align(c)} overflow-hidden">${c.cell(r)}</td>`).join('')}</tr>${cfg.expand ? cfg.expand(r, align) : ''}`).join('')
                    : `<tr><td colspan="${cfg.cols.length}" class="px-3 py-10 text-center text-gray-500 italic">${cfHid ? 'Nothing matches the column filters.' : q ? 'Nothing matches your search.' : 'Nothing at this urgency for the machines shown.'}</td></tr>`;
                const from = total ? T.page * size + 1 : 0, to = Math.min(total, T.page * size + size);
                const more = T.size !== 'all' && total > size && T.page === 0 ? ` <button onclick="app.vulnPageSize('${tab}', 'all')" class="ml-2 text-blue-700 underline">Show all ${fmtNum(total)}</button>` : '';
                el.innerHTML = `
                    <table class="w-full table-fixed text-sm"><colgroup>${cfg.cols.map(c => `<col style="width:${c.w}%">`).join('')}</colgroup>
                        <thead class="bg-gray-100 text-gray-600 text-xs uppercase"><tr>${head}</tr></thead><tbody class="divide-y">${body}</tbody></table>
                    <div class="flex items-center justify-between px-4 py-2 border-t bg-gray-50 text-xs text-gray-600 rounded-b-lg">
                        <span>${total ? `${fmtNum(from)}–${fmtNum(to)} of ${fmtNum(total)}` : 'None'}${q ? ` (searched from ${fmtNum(cfg.rows.length)})` : ''}${cfHid ? ` · <strong>🔎 ${fmtNum(cfHid)} hidden by column filters</strong> <button class="underline text-blue-700 print-hide" onclick="app.cfClearKeys('${(this._cfVuln[tab].keys || []).map(k => encodeURIComponent(k)).join(',')}')">clear</button>` : ''}${T.key ? ' · sorted by a column (click # for the ranked order)' : ''}${cfg.rows.some(r => r.family) ? ` · ${fmtNum(cfg.rows.reduce((n, r) => n + (r.family ? r.members.length : 1), 0))} fixes folded into ${fmtNum(cfg.rows.length)} rows` : ''}${more}</span>
                        ${pages > 1 ? `<span class="flex items-center gap-2"><button ${T.page <= 0 ? 'disabled' : ''} onclick="app.vulnPage('${tab}', -1)" class="px-2 py-1 border rounded bg-white ${T.page <= 0 ? 'opacity-40' : 'hover:bg-gray-100'}">← Prev</button>Page ${T.page + 1} of ${pages}<button ${T.page >= pages - 1 ? 'disabled' : ''} onclick="app.vulnPage('${tab}', 1)" class="px-2 py-1 border rounded bg-white ${T.page >= pages - 1 ? 'opacity-40' : 'hover:bg-gray-100'}">Next →</button></span>` : ''}</div>`;
                if (tab === 'assets') this.updateVulnBulkLabel();
            }

            updateVulnBulkLabel() {
                const b = document.getElementById('vuln-bulk-btn');
                if (!b) return;
                const n = this.vulnState.selectedAssets.size;
                // v4.15: only for machines ticked in the list (accepting everything shown was one click away)
                b.textContent = `⚖️ Accept risk: ${n} selected`;
                b.classList.toggle('hidden', !n);
            }

            toggleVulnAsset(name, isChecked) {
                if (isChecked) this.vulnState.selectedAssets.add(name);
                else this.vulnState.selectedAssets.delete(name);
                this.renderVulnTable('assets');
            }

            // Header checkbox: select or clear every row being shown
            toggleAllVuln(isChecked) {
                (this.vulnVisible || []).forEach(a => isChecked ? this.vulnState.selectedAssets.add(a.name) : this.vulnState.selectedAssets.delete(a.name));
                this.renderVulnTable('assets');
            }

            async getVulnFilteredAssets() {
                return (await this.scopedData(this.vulnState.filters)).assets;
            }

            async renderReports() {
                const $ = (id) => document.getElementById(id);
                // Only the latest render may write: a slower earlier one (another team) must not paint over it.
                const seq = this._rptSeq = (this._rptSeq || 0) + 1, stale = () => seq !== this._rptSeq || this.currentView !== 'reports';
                const scope = $('report-scope-selector').value;
                const riskStatusFilter = RiskView.on() ? 'shown' : 'hidden';      // v4.13: the Risk-accepted switch

                $('report-title').textContent = scope === 'ALL' ? 'Estate Risk Report' : `${scope} Team Risk Report`;
                $('report-date-main').textContent = new Date().toLocaleDateString('en-GB', { month: 'long', year: 'numeric', day: 'numeric' });

                const sd = await this.scopedData({ owner: scope });
                if (stale()) return;
                const { dets, assets, vd, inScope } = sd;
                const groups = PriorityEngine.fixGroups(dets, vd.qmap);
                this.reportCtx = { scope, riskStatusFilter, groups, assets, dets, inScope };

                $('rpt-coverage').innerHTML = this.coverageHTML(scope);
                this.cveWatchBlockHTML(scope, false).then(h => { if (stale()) return; $('rpt-watch').innerHTML = h; $('rpt-watch-wrap').classList.toggle('hidden', !h); }).catch(e => console.error('[Watched CVEs]', e));
                $('rpt-asof').innerHTML = this.asOfHTML(this.dataAsOf(StorageService.peek(StorageService.KEYS.ASSET_REGISTER), null));
                await RemediationService.refreshQuiet();
                if (stale()) return;
                const remSt = RemediationStats.compute(RemediationService.list(), scope);
                $('rpt-remediation').innerHTML = RemediationStats.html(remSt, { compact: true });

                // 1. Summary: the team's status headline (the Status engine) and the figures behind it
                const S = StatusEngine.settings(), sev = (n) => fmtNum(n);
                let st = null; try { st = await this.statusData(); } catch (e) { st = null; }
                if (stale()) return;
                const teams = st ? (scope === 'ALL' ? st.teams : st.teams.filter(t => t.team === scope)) : [];
                $('rpt-status-line').innerHTML = teams.length ? `<div class="flex flex-wrap gap-x-6 gap-y-2">${teams.map(t => `<div><span class="font-semibold">${esc(t.team)}</span> ${this.teamWordHTML(t)} <span class="text-xs text-gray-600">${esc((t.why || []).join(' · '))}</span></div>`).join('')}</div>` : '';
                const T = teams.reduce((a, t) => ({ newP12: a.newP12 + (t.newP12 || 0), newIn: a.newIn + (t.newIn || 0), over12: a.over12 + (t.over12 || 0), bl12: a.bl12 + (t.bl12 || 0), blOver: a.blOver + (t.blOver || 0) }), { newP12: 0, newIn: 0, over12: 0, bl12: 0, blOver: 0 });
                const p1 = dets.filter(d => d.p === 1), accepted = p1.filter(d => d.accM || d.accF).length;
                this.accNote(sd.hidden);
                { const st = document.getElementById('rpt-acc-stamp'); if (st) st.innerHTML = sd.show ? '<span class="inline-block mt-1 rounded border-2 border-amber-500 bg-amber-50 text-amber-900 px-2 py-0.5 text-xs font-semibold">⚑ Includes risk-accepted machines and findings (flagged). Status and targets leave them out.</span>' : (sd.hidden.machines || sd.hidden.findings ? `<span class="inline-block mt-1 text-xs text-gray-600">Excludes ${[sd.hidden.machines ? fmtNum(sd.hidden.machines) + ' risk-accepted machine' + (sd.hidden.machines === 1 ? '' : 's') : '', sd.hidden.findings ? fmtNum(sd.hidden.findings) + ' accepted finding' + (sd.hidden.findings === 1 ? '' : 's') : ''].filter(Boolean).join(' and ')}.</span>` : ''); }
                const tile = (label, value, sub) => `<div class="p-4 rounded bg-slate-50 border"><p class="text-[10px] text-gray-500 uppercase font-semibold">${label}</p><p class="text-xl font-bold text-gray-900">${value}</p>${sub ? `<p class="text-[11px] text-gray-500 mt-1">${sub}</p>` : ''}</div>`;
                $('rpt-exec-summary').innerHTML =
                    tile('New P1/P2 within due date', T.newP12 ? Math.round(T.newIn * 100 / T.newP12) + '%' : '-', T.newP12 ? `${sev(T.newIn)} of ${sev(T.newP12)} since go-live` : 'none since go-live') +
                    tile('P1/P2 overdue', T.over12 ? '✖ ' + sev(T.over12) : '0', 'new and backlog') +
                    tile('Open P1 findings', sev(p1.length), `on ${sev(new Set(p1.map(d => d.asset)).size)} of ${sev(assets.length)} machines with findings${accepted ? ` · ⚑ ${sev(accepted)} risk-accepted` : ''}`) +
                    tile('Backlog P1/P2', sev(T.bl12), T.blOver ? `✖ ${sev(T.blOver)} past target` : 'within target');

                const empty = (c, m) => `<tr><td colspan="${c}" class="px-2 py-4 text-center text-gray-500 italic">${m}</td></tr>`;

                // 2. Machines to fix first (same ranking as Vuln Management)
                const ranked = [...assets].sort(App.vulnAssetCmp);
                const topAssets = ranked.slice(0, 10);
                $('rpt-top-assets').innerHTML = topAssets.length ? topAssets.map((t, i) => `<tr class="cursor-pointer hover:bg-blue-50 align-top" data-n="${esc(t.name)}" onclick="app.openAssetDetail(this.dataset.n)">
                    <td class="px-2 py-2 text-right text-gray-500">${i + 1}</td><td class="px-2 py-2 font-medium text-gray-800">${esc(t.name)}${t.acc ? ' ' + RiskView.flag(t.acc, true) : ''}</td>
                    ${Lifecycle.osCell(t.r, 'px-2 py-2')}<td class="px-2 py-2 text-center">${StatusEngine.tierOf(t.r) ? 'T' + StatusEngine.tierCode(t.r) : '<span class="text-xs text-gray-500">? not set</span>'}</td>
                    <td class="px-2 py-2 text-right font-mono ${t.p1 ? 'font-bold' : 'text-gray-400'}">${sev(t.p1)}</td><td class="px-2 py-2 text-right font-mono ${t.p2 ? 'font-semibold' : 'text-gray-400'}">${sev(t.p2)}</td>
                    <td class="px-2 py-2 text-right font-mono">${t.overdue ? '<strong>✖ ' + sev(t.overdue) + '</strong>' : '<span class="text-gray-400">0</span>'}</td>
                    <td class="px-2 py-2 text-xs text-gray-700">${esc(App.vulnWhy(t))}</td></tr>`).join('') : empty(7, 'No machines with findings in this scope.');

                // 3. Fixes that clear the most (same ranking as Vuln Management)
                const key1 = (g) => { let n = 0; g.assets.forEach(a => { const r = sd.regMap.get(a); if (r && (r.exposure === 'Internet Facing' || StatusEngine.tierOf(r) === 1)) n++; }); return n; };
                groups.forEach(g => { g.key1 = key1(g); });
                const fam = PriorityEngine.familyGroups([...groups].sort(App.vulnFixCmp), vd.qmap, App.vulnFixCmp);
                fam.forEach(g => { if (g.family) g.key1 = key1(g); });
                fam.sort(App.vulnFixCmp);
                const RIX = RemediationVerifier.index();
                const topFix = fam.slice(0, 10);
                $('rpt-patch-priority').innerHTML = topFix.length ? topFix.map((g, i) => {
                    const tasks = g.family ? g.members.flatMap(m => RIX.byQid.get(String(m.qid)) || []) : (RIX.byQid.get(String(g.qid)) || []);
                    const tk = [...new Map(tasks.map(t => [t.id, t])).values()];
                    return `<tr class="cursor-pointer hover:bg-blue-50 align-top" ${g.family ? `data-k="${esc(g.key)}" onclick="app.vulnOpenFamily(this.dataset.k)"` : `data-q="${esc(g.qid)}" onclick="app.inspectQid(this.dataset.q, 'report')"`}>
                    <td class="px-2 py-2 text-right text-gray-500">${i + 1}</td>
                    <td class="px-2 py-2 text-gray-800">${esc(g.title)}${g.family ? ` <span class="px-1.5 py-0.5 rounded-full bg-slate-200 text-slate-700 text-[10px] font-semibold whitespace-nowrap">${g.members.length} updates</span>` : ''}</td>
                    <td class="px-2 py-2 text-center">${g.p && g.p < 5 ? StatusEngine.pBadge(g.p) : '-'}</td><td class="px-2 py-2 text-right font-mono font-semibold">${sev(g.assets.size)}${g.accN ? `<div class="text-[10px] font-sans text-amber-900">⚑ ${sev(g.accN)} accepted</div>` : ''}</td>
                    <td class="px-2 py-2 text-xs whitespace-nowrap ${g.overdue ? 'font-bold' : ''}">${g.due ? esc(StatusEngine.dueText(g)) : '-'}</td>
                    <td class="px-2 py-2 text-xs">${tk.length ? tk.map(t => `${esc(t.id)} · ${esc(t.status)}`).join('<br>') : '<span class="text-gray-500">no task</span>'}</td></tr>`; }).join('') : empty(6, 'No open findings in this scope.');

                // 4. Patch Plan (needs Automox)
                let PB = null; try { PB = await this.planBuckets(scope, 'ALL'); } catch (e) { PB = null; }
                if (stale()) return;
                if (PB) {
                    const { B } = PB, n = (a) => sev(a.length), mach = (a) => sev(new Set(a.map(x => x.asset)).size), p12 = (a) => a.filter(x => x.p && x.p <= 2).length;
                    const endTxt = new Date(PB.end).toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short' });
                    $('rpt-plan-window').textContent = `next ${PB.days} days, to ${endTxt}`;
                    const row = (sym, label, a) => `<div class="flex justify-between gap-3 border rounded p-2 bg-white"><span>${sym} ${label}</span><span class="font-mono text-right">${n(a)} findings · ${mach(a)} machines${p12(a) ? ` · <strong>${sev(p12(a))} P1/P2</strong>` : ''}</span></div>`;
                    const gap = new Map(); B.manual.forEach(d => { const k = d.qid; if (!gap.has(k)) gap.set(k, { qid: k, title: (vd.qmap.get(k) || {}).title || 'QID ' + k, p: 5, a: new Set() }); const g = gap.get(k); g.p = Math.min(g.p, d.p || 5); g.a.add(d.asset); });
                    const topGap = [...gap.values()].sort((x, y) => x.p - y.p || y.a.size - x.a.size).slice(0, 5);
                    $('rpt-plan').innerHTML = App.planPolicyNote(PB) + row('✋', '<strong>Manual remediation (the gap)</strong>', B.manual) + row('⚠', 'Automox patch blocked', B.blocked) + row('⟳', `Automox will patch by ${esc(endTxt)}`, B.will) + row('✓', `Patched in the last ${PB.days} days`, B.done)
                        + (topGap.length ? `<p class="text-xs font-semibold text-gray-700 pt-2">Largest manual fixes</p><ul class="text-xs text-gray-700 list-disc pl-5">${topGap.map(g => `<li>${g.p < 5 ? 'P' + g.p + ' · ' : ''}${esc(g.title)}: ${sev(g.a.size)} machine${g.a.size === 1 ? '' : 's'}</li>`).join('')}</ul>` : '')
                        + (PlanForecast.line(scope) ? `<p class="text-sm pt-1">${PlanForecast.line(scope)}</p>` : '')
                        + '<p class="text-[11px] text-gray-500">Full lists and machine lists for Ansible: 🗓️ Patch Plan.</p>';
                } else {
                    $('rpt-plan-window').textContent = '';
                    $('rpt-plan').innerHTML = '<p class="text-sm text-gray-600">Needs Automox data (the CyberView server, after a Sync from Automox).</p>';
                }

                // 5. Data gaps
                const reg = inScope.filter(r => !r.unrecognised);
                const scans = StorageService.peek(StorageService.KEYS.SCAN_DATES), scanOk = Date.now() - (S.scanOkDays || 14) * 864e5;
                const gaps = [
                    ['No owner', scope === 'ALL' ? reg.filter(r => !r.owner || r.owner === 'Unknown').length : null, 'assign in the Review Queue or Asset Register'],
                    ['No service', reg.filter(r => !r.service || r.service === 'Unclassified').length, 'set in the Asset Register'],
                    ['No tier', reg.filter(r => !StatusEngine.tierOf(r)).length, 'counts as Tier 2 until set'],
                    ['Exposure unknown', reg.filter(r => !r.exposure || r.exposure === 'Unknown').length, 'counts as internal'],
                    [`Not scanned in ${S.scanOkDays || 14} days`, (scans && !Array.isArray(scans)) ? reg.filter(r => !(StatusEngine.time(scans[r.normalizedName]) >= scanOk)).length : null, 'findings may be out of date'],
                ].filter(g => g[1] !== null);
                $('rpt-gov-health').innerHTML = gaps.map(([label, n, help]) => `<div class="flex justify-between items-center bg-white p-2 rounded border"><span class="text-gray-700">${n ? '?' : '✓'} ${label} <span class="text-[11px] text-gray-500">${help}</span></span><span class="font-mono font-bold">${sev(n)} of ${sev(reg.length)}</span></div>`).join('');
                const missingOwnerCount = scope === 'ALL' ? reg.filter(r => !r.owner || r.owner === 'Unknown').length : 0;
                const unclassifiedCount = reg.filter(r => !r.service || r.service === 'Unclassified').length;

                // 6. Recommended actions, in the same terms as the rest of the portal
                const actions = [];
                const overdueFix = fam.filter(g => g.overdue && g.p <= 2);
                if (T.over12) actions.push(`<strong>Clear the overdue P1/P2 findings:</strong> ${sev(T.over12)} are past their due date${overdueFix[0] ? `; start with <em>${esc(overdueFix[0].title)}</em> (${sev(overdueFix[0].assets.size)} machines)` : ''}.`);
                if (remSt.overdue) actions.push(`<strong>Chase overdue tasks:</strong> ${sev(remSt.overdue)} of ${sev(remSt.open)} open tasks are past their due date${remSt.topOverdue[0] ? `, the oldest ${esc(remSt.topOverdue[0].id)}` : ''}.`);
                if (remSt.reopened) actions.push(`<strong>Look at reopened tasks:</strong> ${sev(remSt.reopened)} task${remSt.reopened === 1 ? '' : 's'} had a finding come back after it was verified.`);
                const untracked = fam.filter(g => g.p === 1 && !(g.family ? g.members.some(m => (RIX.byQid.get(String(m.qid)) || []).length) : (RIX.byQid.get(String(g.qid)) || []).length));
                if (untracked.length) actions.push(`<strong>Track the P1 fixes:</strong> ${sev(untracked.length)} P1 fix${untracked.length === 1 ? ' has' : 'es have'} no task yet (＋ Track in Vuln Management), e.g. <em>${esc(untracked[0].title)}</em>.`);
                if (topAssets[0]) actions.push(`<strong>Start with <em><button type="button" class="underline decoration-dotted" data-n="${esc(topAssets[0].name)}" onclick="app.openAssetDetail(this.dataset.n)">${esc(topAssets[0].name)}</button></em>:</strong> ${esc(App.vulnWhy(topAssets[0]))}.`);
                if (PB && PB.B.manual.length) actions.push(`<strong>Plan the manual work:</strong> ${sev(PB.B.manual.length)} findings on ${sev(new Set(PB.B.manual.map(d => d.asset)).size)} machines will not be fixed by Automox (no agent, no patch, configuration or end of life). Machine lists are on the Patch Plan.`);
                if (PB) { const noPol = PB.B.blocked.filter(d => /no patch policy|not automatic/.test(d._why)); if (noPol.length) actions.push(`<strong>Give machines an automatic patch policy:</strong> ${sev(new Set(noPol.map(d => d.asset)).size)} machines have a waiting Automox patch but no active automatic patch policy.`); }
                if (st) { const exp = (st.assets || []).filter(a => (scope === 'ALL' || a.team === scope) && a.checks?.exc?.s === 'x').length; if (exp) actions.push(`<strong>Renew or close expired exceptions:</strong> ${sev(exp)} machine${exp === 1 ? ' has' : 's have'} an accepted risk past its expiry, so those findings count again.`); }
                const noTier = reg.filter(r => !StatusEngine.tierOf(r)).length;
                if (noTier) actions.push(`<strong>Set the tiers:</strong> ${sev(noTier)} of ${sev(reg.length)} machines have no tier, so their priorities assume Tier 2.`);
                if (scope === 'ALL' && missingOwnerCount > 0) actions.push(`<strong>Give every machine an owner:</strong> ${sev(missingOwnerCount)} have none. Triage the Review Queue.`);
                if (!actions.length) actions.push('<strong>Nothing urgent for this scope.</strong> Keep the daily syncs running and work the fix list in order.');
                $('rpt-actions').innerHTML = actions.map(a => `<li>${a}</li>`).join('');

                // 7. AI plan: show a cached answer if one exists
                const aiKey = 'report:' + scope + ':' + riskStatusFilter;
                const out = $('rpt-ai-out');
                out.dataset.key = aiKey;
                out.innerHTML = this.aiCache.get(aiKey) || '<p class="text-gray-500 italic print-hide">Generate a 30-day plan from the fixes and assets above. Uses Chrome&#39;s built-in AI by default (the first use downloads the model); an API key is optional.</p>';
            }


            // Everything recorded for one acceptance: reason, compensating control, approver and dates.
            openRiskDetail(id) {
                const a = (StorageService.peek(StorageService.KEYS.RISK_ACCEPTANCES) || []).find(x => x.id === id);
                if (!a) return;
                const sum = (StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).find(v => v.name === a.asset);
                const day = (d) => d ? esc(d) : '<span class="text-gray-400">not recorded</span>';
                const block = (label, text) => `<div><div class="text-xs font-semibold text-gray-500 uppercase mb-1">${label}</div><div class="bg-gray-50 border rounded p-3 whitespace-pre-wrap break-words">${text ? esc(text) : '<span class="text-gray-400">not recorded</span>'}</div></div>`;
                const cell = (label, val) => `<div><div class="text-xs font-semibold text-gray-500 uppercase mb-1">${label}</div><div>${val}</div></div>`;
                const overdue = (a.status === 'Risk Accepted' || a.status === 'Open') && a.expDate && new Date(a.expDate) < new Date();
                document.getElementById('ra-detail-body').innerHTML = `
                    <div class="bg-gray-100 p-2 rounded font-mono font-semibold">${esc(a.asset)}</div>
                    <div class="grid grid-cols-3 gap-3">${cell('Owner', esc(a.owner))}${cell('Service', esc(a.service))}${cell('Status', esc(a.status))}</div>
                    ${block('Reason for acceptance', a.reason)}
                    ${block('Compensating control', a.control)}
                    <div class="grid grid-cols-2 gap-3">${cell('Approver', a.approver ? esc(a.approver) : '<span class="text-gray-400">not recorded</span>')}${cell('Active detections', sum ? fmtNum(sum.detections) : '<span class="text-gray-400">no vulnerability data</span>')}</div>
                    <div class="grid grid-cols-3 gap-3">${cell('Accepted', day(a.accDate))}${cell('Review', day(a.revDate))}${cell('Expires', day(a.expDate) + (overdue ? ' <span class="text-red-600 font-bold">(overdue)</span>' : ''))}</div>`;
                document.getElementById('ra-detail-asset').onclick = () => { this.closeModals(); this.openAssetDetail(a.asset); };
                document.getElementById('modal-ra-detail').classList.remove('hidden');
            }

            renderRiskAcceptances() {
                const tmRA = App.team(), regRA = new Map((StorageService.peek(StorageService.KEYS.ASSET_REGISTER) || []).map(r => [r.normalizedName, r])), ownerRA = new Map([...regRA].map(([k, r]) => [k, r.owner]));
                const acceptances = (StorageService.peek(StorageService.KEYS.RISK_ACCEPTANCES) || []).filter(a => tmRA === 'ALL' || (ownerRA.get(a.asset) || a.owner) === tmRA);     // v4.19: the sidebar team
                const formatNum = (n) => Math.round(n).toLocaleString(undefined, { maximumFractionDigits: 0 });
                
                let acceptedRisk = 0;
                let acceptedAssets = new Set();
                let expiringCount = 0;
                let overdueCount = 0;
                const now = new Date();
                const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
                
                const vulnSum = StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || [];

                acceptances.forEach(a => {
                    if (a.status === 'Risk Accepted' || a.status === 'Open') {
                         acceptedAssets.add(a.asset);
                         const expiry = new Date(a.expDate);
                         const diff = expiry - now;
                         if (diff < 0) overdueCount++;
                         else if (diff <= thirtyDaysMs) expiringCount++;
                         
                         // Pull true active risk from Vuln Summary instead of manual input
                         if (a.scope === 'finding') acceptedRisk += (a.qids || []).length;
                         else { const as = vulnSum.find(v => v.name === a.asset); if (as) acceptedRisk += (as.detections || 0); }
                    }
                });
                
                document.getElementById('risk-accept-kpis').innerHTML = `
                    <div class="p-4 bg-white rounded border shadow-sm"><p class="text-[10px] text-gray-500 uppercase font-semibold">Accepted findings</p><p class="text-2xl font-bold text-amber-600">${formatNum(acceptedRisk)}</p></div>
                    <div class="p-4 bg-white rounded border shadow-sm"><p class="text-[10px] text-gray-500 uppercase font-semibold">Machines</p><p class="text-2xl font-bold text-gray-900">${acceptedAssets.size}</p></div>
                    <div class="p-4 bg-white rounded border shadow-sm"><p class="text-[10px] text-gray-500 uppercase font-semibold">⚠ Expire within 30 days</p><p class="text-2xl font-bold ${expiringCount > 0 ? 'text-amber-600' : 'text-gray-900'}">${expiringCount}</p></div>
                    <div class="p-4 bg-white rounded border shadow-sm"><p class="text-[10px] text-gray-500 uppercase font-semibold">✖ Expired</p><p class="text-2xl font-bold ${overdueCount > 0 ? 'text-red-600' : 'text-gray-900'}">${overdueCount}</p></div>
                `;

                const tbody = document.getElementById('risk-accept-tbody');
                if(acceptances.length === 0) {
                    tbody.innerHTML = `<tr><td colspan="8" class="px-6 py-12 text-center text-gray-500">No risk acceptances${tmRA === 'ALL' ? '' : ' for ' + esc(tmRA)} recorded.</td></tr>`;
                    return;
                }
                
                tbody.innerHTML = acceptances.map(a => {
                    const expiryDiff = new Date(a.expDate) - now;
                    let expStyle = "text-gray-600";
                    if (a.status === 'Risk Accepted' || a.status === 'Open') {
                        if (expiryDiff < 0) expStyle = "text-red-600 font-bold";
                        else if (expiryDiff <= thirtyDaysMs) expStyle = "text-amber-600 font-bold";
                    }
                    
                    // v4.15: the state in words (not only the colour of the date): Expired / Expires in N days / Review due
                    let stWord = a.status, stCls = 'bg-gray-100';
                    if (a.status === 'Risk Accepted' || a.status === 'Open') {
                        const days = Math.ceil(expiryDiff / 864e5), rev = a.revDate && new Date(a.revDate) < now;
                        if (a.expDate && expiryDiff < 0) { stWord = '✖ Expired: its findings count again'; stCls = 'bg-red-50 text-red-900 border border-red-300 font-semibold'; }
                        else if (a.expDate && expiryDiff <= thirtyDaysMs) { stWord = `⚠ Expires in ${days} day${days === 1 ? '' : 's'}`; stCls = 'bg-amber-50 text-amber-900 border border-amber-300 font-semibold'; }
                        else if (rev) { stWord = '◐ Review due'; stCls = 'bg-amber-50 text-amber-900 border border-amber-300'; }
                        else if (a.status === 'Open') stWord = 'Requested (not approved yet)';
                        else stWord = '✓ Accepted';
                    }
                    const as = vulnSum.find(v => v.name === a.asset);
                    const trueRisk = a.scope === 'finding' ? (a.qids || []).length : (as ? (as.detections || 0) : 0);

                    return `<tr class="cursor-pointer hover:bg-gray-50" onclick="app.openRiskDetail(this.dataset.id)" data-id="${esc(a.id)}" data-n="${esc(a.asset)}" data-machine="1">
                        <td class="px-6 py-3">
                            <div class="font-medium text-gray-800">${esc(a.asset)}</div>
                            <div class="text-[10px] text-gray-500 uppercase">${esc(a.service || '')}</div>
                        </td>
                        ${Lifecycle.osCell(regRA.get(a.asset), 'px-6 py-3')}
                        <td class="px-6 py-3 text-xs">${a.scope === 'finding' ? `QID ${esc((a.qids || []).slice(0, 4).join(', '))}${(a.qids || []).length > 4 ? '…' : ''}` : '<span title="Hides new findings too: convert to specific findings">◐ whole machine</span>'}</td>
                        <td class="px-6 py-3 text-gray-600">${a.owner}</td>
                        <td class="px-6 py-3"><span class="${stCls} text-xs px-2 py-1 rounded">${esc(stWord)}</span></td>
                        <td class="px-6 py-3 text-right font-mono font-semibold">${formatNum(trueRisk)}</td>
                        <td class="px-6 py-3 text-center ${expStyle}">${esc(App.dateText(a.expDate))}</td>
                        <td class="px-6 py-3 text-right" onclick="event.stopPropagation()">
                            <button onclick="app.deleteRiskAcceptance('${a.id}', '${a.asset}')" class="text-red-600 px-2 text-sm hover:underline">Revoke</button>
                        </td>
                    </tr>`;
                }).join('');
            }

            // ------------------------------------------
            // Inspect: report -> asset -> vulnerability -> affected assets
            // ------------------------------------------

            openAssetDetail(name) { this.inspectNav({ type: 'asset', id: name }); }
            inspectAsset(name) { this.inspectNav({ type: 'asset', id: name }); }
            // A fix opened from a filtered page keeps that page's filters (v3.18.3): 'vuln' = Vuln Management's filters,
            // 'report' = the Team Risk Report's team and risk status, 'ax' = the Patch Coverage team, 'eol' = the End of Life Report team. With no source,
            // a fix opened inside Inspect (from an asset) keeps the scope of the fix it came from; anywhere else = every asset.
            inspectQid(qid, from) {
                let scope = null;
                if (from === 'vuln') scope = { ...this.vulnState.filters };
                else if (from === 'report' && this.reportCtx) scope = { owner: this.reportCtx.scope };
                else if (from === 'ax' && this.axState) scope = { owner: this.axState.scope || 'ALL' };
                else if (from === 'plan') { const f = this.planF; scope = { owner: f.team, p: f.p }; }
                else if (from === 'eol') scope = { owner: (document.getElementById('eol-scope-selector') || {}).value || 'ALL' };
                else if (from === 'cve') scope = { owner: (document.getElementById('cve-scope') || {}).value || 'ALL' };
                else if (!from && this.currentView === 'inspect') scope = [...this.inspectState.stack].reverse().find(x => x.type === 'qid')?.scope || null;
                this.inspectNav({ type: 'qid', id: String(qid), scope: App.inspectScope(scope) });
            }
            static inspectScope(f) {
                if (!f) return null;
                const keys = ['owner', 'exposure', 'riskStatus', 'patchable', 'severity', 'tier', 'p'];
                const o = Object.fromEntries(keys.filter(k => f[k] && f[k] !== 'ALL').map(k => [k, f[k]]));
                return Object.keys(o).length ? o : null;
            }
            static inspectScopeLabel(sc) {
                const L = { tier: { 1: 'Fix now', 2: 'This sprint or higher', 3: 'Scheduled or higher' }, severity: { 5: 'severity 5', '4+': 'severity 4+' } };
                const parts = [];
                if (sc.owner) parts.push(sc.owner + ' only');
                if (sc.exposure) parts.push(sc.exposure);
                if (sc.riskStatus) parts.push('risk status ' + sc.riskStatus);
                if (sc.tier) parts.push(L.tier[sc.tier] || 'priority ' + sc.tier);
                if (sc.p) parts.push({ 1: 'P1', 2: 'P1–P2', 3: 'P1–P3' }[sc.p] || 'P1–P' + sc.p);
                if (sc.severity) parts.push(L.severity[sc.severity] || 'severity ' + sc.severity);
                if (sc.patchable === 'YES') parts.push('patchable');
                return parts.join(' · ');
            }
            inspectScopeAll() {
                const e = this.inspectState.stack[this.inspectState.stack.length - 1];
                if (!e || e.type !== 'qid') return;
                e.saved = e.scope; e.scope = null; this.renderInspect();
            }
            inspectScopeBack() {
                const e = this.inspectState.stack[this.inspectState.stack.length - 1];
                if (!e || e.type !== 'qid' || !e.saved) return;
                e.scope = e.saved; e.saved = null; this.renderInspect();
            }

            inspectNav(entry) {
                const st = this.inspectState;
                if (this.currentView !== 'inspect') { this.inspectReturn = this.currentView || 'dashboard'; st.stack = []; }
                st.stack.push(entry);
                st.filters = { tier: 'ALL', patchable: 'ALL', q: '' };
                this.switchView('inspect');
                this.renderInspect();
            }

            inspectBack(toIndex) {
                const st = this.inspectState;
                if (typeof toIndex === 'number') st.stack = st.stack.slice(0, toIndex + 1);
                else st.stack.pop();
                if (st.stack.length) { st.filters = { tier: 'ALL', patchable: 'ALL', q: '' }; this.renderInspect(); }
                else this.switchView(this.inspectReturn || 'dashboard');
            }

            inspectFilter(key, val) {
                this.inspectState.filters[key] = val;
                this.renderAssetRows();
            }

            async renderInspect() {
                const e = this.inspectState.stack[this.inspectState.stack.length - 1];
                if (!e) return;
                document.getElementById('view-container').scrollTop = 0;
                const retLabel = { cve: 'CVE Lookup', plan: 'Patch Plan', automox: 'Patch Coverage', reports: 'Report', eol: 'End of Life Report', vuln: 'Vuln Management', dashboard: 'Dashboard', 'risk-accept': 'Risk Acceptances', register: 'Register' }[this.inspectReturn] || 'Back';
                const crumbs = this.inspectState.stack.map((s, i) => {
                    const label = s.type === 'asset' ? s.id : 'QID ' + s.id;
                    const last = i === this.inspectState.stack.length - 1;
                    return last ? `<span class="font-semibold text-gray-800">${esc(label)}</span>` : `<a href="#" class="text-blue-600 hover:underline" onclick="app.inspectBack(${i}); return false;">${esc(label)}</a>`;
                });
                document.getElementById('inspect-crumbs').innerHTML = `<a href="#" class="text-blue-600 hover:underline" onclick="app.inspectBack(-1); return false;">${retLabel}</a> <span class="text-gray-400 mx-1">›</span> ` + crumbs.join(' <span class="text-gray-400 mx-1">›</span> ');
                document.getElementById('inspect-body').innerHTML = '<p class="text-gray-500 italic p-6">Loading…</p>';
                if (e.type === 'asset') await this.renderInspectAsset(e.id); else await this.renderInspectQid(e.id, e);
            }

            // Plain-language fix order from the data alone; works with no AI configured.
            localRemediation(list, vd) {
                if (!list.length) return '<p class="text-gray-600">No detections on record for this asset.</p>';
                const groups = PriorityEngine.fixGroups(list, vd.qmap);
                const patchGroups = groups.filter(g => g.patchable);
                const patchDets = list.filter(d => d.patchable).length;
                const t1 = groups.filter(g => g.tier === 1), t2 = groups.filter(g => g.tier === 2);
                const solutionOf = (qid) => plain(vd.qmap.get(qid)?.solution || '').replace(/\s+/g, ' ').slice(0, 220);
                const item = (g) => `<li><a href="#" class="text-blue-700 hover:underline font-medium" data-q="${esc(g.qid)}" onclick="app.inspectQid(this.dataset.q); return false;">${esc(g.title)}</a>${solutionOf(g.qid) ? `<div class="text-xs text-gray-600">${linkify(esc(solutionOf(g.qid)))}</div>` : ''}</li>`;
                let html = '<ul class="list-disc pl-5 space-y-2 text-sm text-gray-800">';
                html += `<li><strong>${fmtNum(patchGroups.length)} patchable fix${patchGroups.length === 1 ? '' : 'es'}</strong> would remove ${fmtNum(patchDets)} of ${fmtNum(list.length)} detections (${Math.round(patchDets / list.length * 100)}%).</li>`;
                if (t1.length) html += `<li><strong>Fix now (${t1.length}):</strong> known-exploited.<ul class="list-circle pl-5 mt-1 space-y-1.5">${t1.slice(0, 5).map(item).join('')}</ul>${t1.length > 5 ? `<div class="text-xs text-gray-500 mt-1">…and ${t1.length - 5} more, see the table below.</div>` : ''}</li>`;
                if (t2.length) html += `<li><strong>This sprint (${t2.length}):</strong> high QVS or remote code execution with a public exploit.<ul class="list-circle pl-5 mt-1 space-y-1.5">${t2.slice(0, 3).map(item).join('')}</ul></li>`;
                const unpatch = list.filter(d => !d.patchable).length;
                if (unpatch) html += `<li><strong>${fmtNum(unpatch)} detections have no patch:</strong> plan an upgrade, a compensating control or a risk acceptance.</li>`;
                html += '</ul>';
                return html;
            }

            async renderInspectAsset(name) {
                const vd = await this.getVulnData();
                const reg = StorageService.peek(StorageService.KEYS.ASSET_REGISTER).find(r => r.normalizedName === name);
                const body = document.getElementById('inspect-body');
                if (!reg) { body.innerHTML = '<p class="p-6 text-gray-600">This asset is not in the register.</p>'; return; }
                const sum = (StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).find(s => s.name === name) || {};
                const retired = reg.status === 'Retired';
                const all = (retired ? vd.retiredBy?.get(name) : vd.byAsset.get(name)) || [];
                const st = PriorityEngine.blank();
                all.forEach(d => PriorityEngine.accumulate(st, d));
                this.inspectCtx = { name, all, vd };
                const meta = this.loadVulnMeta();
                // v4.38.3: with the Known exploited switch on, say plainly that this is not every finding on the machine
                const fullN = (!retired && vd.lens) ? (vd._base.byAsset.get(name) || []).length : all.length;
                const lensHTML = fullN !== all.length ? `<div class="rounded-lg border-2 border-red-400 bg-red-50 text-red-900 p-3 text-sm flex flex-wrap items-center gap-3"><span>⚑ <strong>Known exploited only:</strong> showing ${fmtNum(all.length)} of this machine's ${fmtNum(fullN)} open findings.</span><button onclick="app.setShowExploited(false)" class="underline font-semibold">Show all ${fmtNum(fullN)}</button></div>` : '';
                const kpi = (label, v, cls = 'bg-gray-50 border') => `<div class="${cls} p-3 rounded"><p class="text-[10px] uppercase font-semibold opacity-70">${label}</p><p class="text-xl font-bold">${v}</p></div>`;

                const ns = !retired && this.stale().list.get(name);
                const retiredHTML = retired ? `<div class="rounded-lg border border-gray-400 bg-gray-100 p-3 text-sm text-gray-800 flex flex-wrap items-center gap-3">
                        <span>⊘ <strong>Retired</strong>${reg.retiredAt ? ' ' + esc(new Date(reg.retiredAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })) : ''}${reg.retiredBy ? ' by ' + esc(reg.retiredBy) : ''}${reg.retiredWhy ? ' (' + esc(reg.retiredWhy) + ')' : ''}: this machine is left out of every count, report, list and task. Its findings below are kept for reference only.</span>
                        <button class="write-only underline font-semibold" data-n="${esc(name)}" onclick="app.unretire(this.dataset.n)">Bring it back</button></div>`
                    : ns ? `<div class="rounded-lg border ${ns.all ? 'border-gray-500 bg-gray-100 text-gray-900' : 'border-amber-300 bg-amber-50 text-amber-950'} p-3 text-sm flex flex-wrap items-center gap-3"><span>${ns.all ? '🕳' : '⏳'} <strong>${esc(this.missLabel(ns))}</strong>: ${esc(this.missLines(ns).join(' · '))}. ${esc(this.missAdvice(ns))}</span>
                        <button class="write-only underline font-semibold" data-n="${esc(name)}" onclick="app.retireOne(this.dataset.n)">⊘ Retire it</button></div>` : '';
                body.innerHTML = `${retiredHTML}${lensHTML}
                    <div id="insp-head" class="bg-white rounded-lg shadow border p-5">
                        <div class="flex flex-wrap justify-between gap-4">
                            <div>
                                <h3 class="text-2xl font-bold text-gray-800">${esc(name)}${retired ? ' <span class="text-sm font-semibold text-gray-500 align-middle">⊘ Retired</span>' : ''}</h3>
                                <p class="text-sm text-gray-500">${esc(reg.environment || 'Production')} • ${esc(reg.service || 'Unclassified')} • ${esc(reg.exposure || 'Unknown exposure')}</p>
                                <p class="text-xs mt-1 text-gray-700"><span class="font-semibold">Owner:</span> <span class="text-blue-600 font-bold">${esc(reg.owner || 'Unknown')}</span> <span class="mx-2 text-gray-300">|</span> <span class="font-semibold">Risk status:</span> <span class="uppercase font-bold">${esc(reg.riskStatus || 'Open')}</span></p>
                                <p class="text-xs mt-1 text-gray-500">${esc(reg.os || '')}${reg.ipv4Address ? ' • ' + esc(reg.ipv4Address) : ''}</p>
                            </div>
                            <div class="flex items-start gap-6">
                                <div class="text-right"><p class="text-[10px] uppercase font-semibold text-gray-500">TruRisk</p><div class="text-lg">${sum.truRisk ? PriorityEngine.truRiskBadge(sum.truRisk) : '<span class="text-sm text-gray-400" title="No TruRisk in the latest findings import or sync for this machine">-</span>'}</div></div>
                                <div class="text-right"><p class="text-[10px] uppercase font-semibold text-gray-500">Criticality</p><p class="text-lg font-bold font-mono">${sum.criticality || '-'}<span class="text-xs text-gray-400">/5</span></p></div>
                                <button data-asset="${esc(name)}" onclick="app.editAsset(this.dataset.asset)" class="write-only bg-white text-indigo-800 border border-indigo-300 px-4 py-2 rounded text-sm font-bold hover:bg-indigo-50" title="Edit this machine: team, service, tier, exposure, OS, status">✎ Edit</button>
                                <button data-n="${esc(name)}" onclick="app.openRiskModal([this.dataset.n])" class="bg-amber-100 text-amber-800 border border-amber-300 px-4 py-2 rounded text-sm font-bold hover:bg-amber-200">⚖️ Accept Risk</button>
                            </div>
                        </div>
                        <div class="grid grid-cols-2 md:grid-cols-6 gap-3 mt-4">
                            ${kpi(fullN !== all.length ? 'Detections ⚑ exploited' : 'Detections', fmtNum(st.detections) + (fullN !== all.length ? `<span class="text-xs font-normal text-gray-500"> of ${fmtNum(fullN)}</span>` : ''))}
                            ${kpi('Fix now', fmtNum(st.t1), 'bg-red-50 border border-red-200 text-red-800')}
                            ${kpi('This sprint', fmtNum(st.t2), 'bg-orange-50 border border-orange-200 text-orange-800')}
                            ${kpi('Severity 5', fmtNum(st.sev5))}
                            ${kpi('Patchable', fmtNum(st.patchable), 'bg-blue-50 border border-blue-200 text-blue-800')}
                            ${kpi('Oldest', fmtNum(st.oldest) + ' d')}
                        </div>
                        ${meta.truncated ? '<p class="mt-3 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded p-2">⚠️ The Qualys export was truncated, so this list may be incomplete.</p>' : ''}
                    </div>

                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
                        <div class="bg-white rounded-lg shadow border p-5">
                            <h4 class="font-semibold text-gray-800 mb-2">Recommended fix order</h4>
                            ${this.localRemediation(all, vd)}
                        </div>
                        <div class="bg-blue-50 rounded-lg border border-blue-200 p-5">
                            <h4 class="font-semibold text-blue-900 mb-2 flex justify-between items-center">AI remediation plan
                                <span class="flex gap-2 print-hide">
                                    <button onclick="app.runAI('asset', app.inspectCtx.name)" class="bg-blue-600 text-white px-3 py-1 text-xs rounded hover:bg-blue-700 shadow-sm font-medium">Generate</button>
                                    <button onclick="app.runAI('asset', app.inspectCtx.name, true)" title="Ask again" class="bg-white text-blue-700 border border-blue-300 px-2 py-1 text-xs rounded hover:bg-blue-100">↻</button>
                                </span>
                            </h4>
                            <div id="ai-out" class="text-sm text-gray-800"><p class="text-gray-600 italic">Click Generate for an AI plan covering fix order, per-OS steps, change risk and how to verify closure. Uses Chrome&#39;s built-in AI by default; the first use downloads the model.</p></div>
                        </div>
                    </div>

                    <div class="bg-white rounded-lg shadow border p-5">
                        <div class="flex justify-between items-center mb-3"><h4 class="font-semibold text-gray-800">Public fix data <span class="font-normal text-gray-400 text-sm">(no AI needed)</span></h4>
                            <span class="flex gap-2 print-hide"><button onclick="app.runIntel('asset', app.inspectCtx.name)" class="bg-slate-700 text-white px-3 py-1 text-xs rounded hover:bg-slate-600 shadow-sm font-medium">🌐 Look up</button><button onclick="app.runIntel('asset', app.inspectCtx.name, true)" title="Refresh" class="bg-white text-slate-700 border border-slate-300 px-2 py-1 text-xs rounded hover:bg-slate-100">↻</button></span></div>
                        <div id="intel-out" class="text-sm"><p class="text-xs text-gray-500 italic">Pulls patch references, CISA KEV status and due date, exploit probability, and distro or package fix versions from NVD, CISA, FIRST, Red Hat and OSV.dev. Only CVE ids are sent.</p></div>
                    </div>

                    <div class="bg-white rounded-lg shadow border overflow-hidden">
                        <div class="bg-gray-50 px-4 py-3 border-b flex flex-wrap gap-3 items-center justify-between">
                            <span class="font-semibold text-sm text-gray-700">Vulnerabilities <span id="insp-count" class="text-gray-500 font-normal"></span></span>
                            <div class="flex flex-wrap gap-2 text-sm print-hide">
                                <select onchange="app.inspectFilter('tier', this.value)" class="border-gray-300 rounded text-sm"><option value="ALL">All priorities</option><option value="1">Fix now</option><option value="2">This sprint</option><option value="3">Scheduled</option><option value="4">Routine</option></select>
                                <select onchange="app.inspectFilter('patchable', this.value)" class="border-gray-300 rounded text-sm"><option value="ALL">Patchable or not</option><option value="YES">Patchable</option><option value="NO">No patch</option></select>
                                <input type="search" placeholder="Search title, QID, CVE" oninput="app.inspectFilter('q', this.value)" class="border border-gray-300 rounded px-2 py-1 text-sm w-56">
                            </div>
                        </div>
                        <div class="overflow-auto max-h-[28rem]">
                            <table class="min-w-full text-left text-sm whitespace-nowrap">
                                <thead class="bg-gray-100 text-gray-600 border-b sticky top-0"><tr>
                                    <th class="px-3 py-2 text-center" title="Comments on this finding on this machine">💬</th><th class="px-3 py-2">Priority</th><th class="px-3 py-2 text-center">Sev</th><th class="px-3 py-2 text-right">QVS</th><th class="px-3 py-2">QID</th><th class="px-3 py-2 w-full">Title</th><th class="px-3 py-2">CVE</th><th class="px-3 py-2">Port</th><th class="px-3 py-2">Status</th><th class="px-3 py-2 text-right">Age</th><th class="px-3 py-2 text-center">Patch</th>
                                </tr></thead>
                                <tbody id="insp-rows" class="divide-y"></tbody>
                            </table>
                        </div>
                    </div>`;
                (body.querySelector('#insp-head') || body.firstElementChild).insertAdjacentHTML('afterend', this.assetNotesPanelHTML(name) + '<div id="insp-ax" class="print-hide"></div>' + this.assetTasksHTML(name));
                AssetNotes.refresh(30000).then(ch => { if (ch) this.afterNoteChange(true); });
                this.fillAutomoxAsset(name);
                const cached = this.aiCache.get('asset:' + name);
                const out = document.getElementById('ai-out');
                out.dataset.key = 'asset:' + name;
                if (cached) out.innerHTML = cached;
                const cachedIntel = this.intelCache.get('intel:asset:' + name);
                if (cachedIntel) document.getElementById('intel-out').innerHTML = cachedIntel;
                this.renderAssetRows();
            }

            renderAssetRows() {
                const ctx = this.inspectCtx, f = this.inspectState.filters;
                if (!ctx) return;
                const q = (f.q || '').toLowerCase();
                const rows = ctx.all.filter(d => {
                    if (f.tier !== 'ALL' && d.tier !== +f.tier) return false;
                    if (f.patchable === 'YES' && !d.patchable) return false;
                    if (f.patchable === 'NO' && d.patchable) return false;
                    if (q) {
                        const title = (ctx.vd.qmap.get(d.qid)?.title || '').toLowerCase();
                        if (!title.includes(q) && !d.qid.includes(q) && !d.cves.some(c => c.toLowerCase().includes(q))) return false;
                    }
                    return true;
                }).sort((a, b) => a.tier - b.tier || b.qvs - a.qvs || b.age - a.age);
                const LIMIT = 500;
                document.getElementById('insp-count').textContent = `(${fmtNum(rows.length)} of ${fmtNum(ctx.all.length)})`;
                const axDev = AutomoxService.data ? AutomoxService.devFor(ctx.name) : null;
                const axCell = (d) => { if (!axDev) return ''; const w = AutomoxService.waitingFor(axDev, d, ctx.vd.qmap.get(d.qid)?.title); return w.pkgs.length ? ` <span class="text-[10px] font-semibold text-blue-800 border border-blue-300 bg-blue-50 rounded px-1" title="Automox has a patch waiting${w.by === 'name' ? ' (matched by package name)' : ''}: ${esc(w.pkgs.slice(0, 6).map(x => x.n + ' ' + x.v).join(', '))}">🩹 Automox${w.by === 'name' ? ' ≈' : ''}</span>` : ''; };
                document.getElementById('insp-rows').innerHTML = rows.length ? rows.slice(0, LIMIT).map(d => {
                    const qr = ctx.vd.qmap.get(d.qid) || {};
                    const more = d.cves.length > 1 ? ` <span class="text-gray-400">+${d.cves.length - 1}</span>` : '';
                    return `<tr class="cursor-pointer hover:bg-blue-50" data-q="${esc(d.qid)}" onclick="app.inspectQid(this.dataset.q)">
                        ${this.noteFindingTd(ctx.name, d.qid)}
                        <td class="px-3 py-2 whitespace-nowrap">${d.p ? StatusEngine.pBadge(d.p) + ' ' : ''}${PriorityEngine.tierBadge(d.tier)}${d.due ? `<div class="text-[10px] text-gray-600 mt-0.5 ${d.overdue ? 'font-bold' : ''}">${esc(StatusEngine.dueText(d))}</div>` : ''}</td>
                        <td class="px-3 py-2 text-center">${PriorityEngine.sevBadge(d.sev)}</td>
                        <td class="px-3 py-2 text-right font-mono">${d.qvs || '-'}</td>
                        <td class="px-3 py-2 font-mono text-xs text-gray-500">${esc(d.qid)}</td>
                        <td class="px-3 py-2 max-w-xl truncate text-gray-800" title="${esc(qr.title)}">${esc(qr.title || '')}</td>
                        <td class="px-3 py-2 font-mono text-xs text-blue-700">${esc(d.cves[0] || '-')}${more}</td>
                        <td class="px-3 py-2 text-xs">${esc(d.port || '-')}</td>
                        <td class="px-3 py-2 text-xs">${esc(d.status)}</td>
                        <td class="px-3 py-2 text-right text-xs font-mono">${d.age}d</td>
                        <td class="px-3 py-2 text-center whitespace-nowrap">${d.patchable ? '✅' : '—'}${axCell(d)}</td>
                    </tr>`;
                }).join('') + (rows.length > LIMIT ? `<tr><td colspan="11" class="px-3 py-2 text-xs text-gray-500 text-center">Showing the first ${LIMIT}. Use the filters to narrow down.</td></tr>` : '')
                    : '<tr><td colspan="11" class="px-3 py-8 text-center text-gray-500 italic">No detections match.</td></tr>';
            }

            async renderInspectQid(qid, entry = {}) {
                const vd = await this.getVulnData();
                const body = document.getElementById('inspect-body');
                const q = vd.qmap.get(qid);
                const scope = entry.scope || null;
                const list = scope ? (await this.scopedData(scope)).dets.filter(d => String(d.qid) === qid) : (vd.byQid.get(qid) || []);
                const allN = new Set((vd.byQid.get(qid) || []).map(d => d.asset)).size;
                if (!q) { body.innerHTML = '<p class="p-6 text-gray-600">This vulnerability is not in the imported data.</p>'; return; }
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const sums = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(s => [s.name, s]));
                const tier = list.length ? Math.min(...list.map(d => d.tier)) : 4;
                const maxQvs = Math.max(0, ...list.map(d => d.qvs));
                const oldest = Math.max(0, ...list.map(d => d.age));
                const assets = [...new Set(list.map(d => d.asset))];
                this.inspectCtx = { qid, vd, list, scope };
                this.inspSel = new Set();
                // v4.28 what Automox will do for this finding on each machine, and when (same rules as the CVE Lookup)
                let axm = null; if (Demo.api()) { try { if (await AutomoxService.ensure()) axm = AutomoxService.match(); } catch (e) { axm = null; } }
                const S = StatusEngine.settings(), end = Demo.now() + (+S.patchPlanDays || 7) * 864e5, auto = new Set((S.automoxTeams || []).map(x => String(x).toLowerCase()));
                const axOf = (d) => { const r = reg.get(d.asset) || {}; return App.axState(App.planClassify(d, r, axm, end, S, q, auto.has(String(r.owner || '').toLowerCase()))); };
                const scopeBar = scope
                    ? `<div class="flex flex-wrap items-center gap-2 bg-blue-50 border border-blue-200 rounded-lg px-4 py-2 text-sm text-blue-900"><span>🔎 <strong>Showing: ${esc(App.inspectScopeLabel(scope))}</strong> · ${fmtNum(assets.length)} of ${fmtNum(allN)} affected assets</span><button class="print-hide underline text-blue-700 hover:text-blue-900" onclick="app.inspectScopeAll()">Show all teams</button></div>`
                    : (entry.saved ? `<div class="flex flex-wrap items-center gap-2 bg-gray-50 border rounded-lg px-4 py-2 text-sm text-gray-700"><span>🌐 <strong>Showing: every asset</strong> · ${fmtNum(assets.length)} affected</span><button class="print-hide underline text-blue-700 hover:text-blue-900" onclick="app.inspectScopeBack()">Back to ${esc(App.inspectScopeLabel(entry.saved))}</button></div>` : '');
                setTimeout(() => { const c = this.intelCache.get('intel:qid:' + qid), el = document.getElementById('intel-out'); if (c && el) el.innerHTML = c; }, 0);
                setTimeout(() => this.inspRedHat(q, list), 0);     // v4.22
                const kpi = (label, v) => `<div class="bg-gray-50 border p-3 rounded"><p class="text-[10px] uppercase font-semibold opacity-70">${label}</p><p class="text-xl font-bold">${v}</p></div>`;
                const cves = (q.cves || []).slice(0, 30).map(c => `<a class="inline-block mr-1 mb-1 px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 text-[11px] font-mono hover:bg-blue-100" target="_blank" rel="noopener noreferrer" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}">${esc(c.id)}${c.cvss ? ' · ' + c.cvss : ''}</a>`).join('');

                body.innerHTML = `${scopeBar}
                    <div class="bg-white rounded-lg shadow border p-5">
                        <div class="flex flex-wrap justify-between gap-3">
                            <div class="max-w-3xl">
                                <p class="text-xs font-mono text-gray-500">QID ${esc(qid)} • ${esc(q.category || '')}</p>
                                <h3 class="text-xl font-bold text-gray-800">${esc(plain(q.title))}</h3>
                                <div class="mt-2">${PriorityEngine.tierBadge(tier)} ${PriorityEngine.sevBadge(q.sev)} ${Epss.chip(q)} <span class="ml-2">${PriorityEngine.flagChips(q.rti, false)}</span></div>
                            </div>
                            <div class="print-hide"><button class="write-only bg-blue-600 hover:bg-blue-700 text-white px-3 py-1.5 rounded text-sm font-medium shadow-sm" data-q="${esc(qid)}" onclick="app.trackQid(this.dataset.q)">＋ Track this fix</button></div>
                        </div>
                        <div class="grid grid-cols-2 md:grid-cols-5 gap-3 mt-4">
                            ${kpi('Affected assets', fmtNum(assets.length))}
                            ${kpi('Max QVS', maxQvs || '-')}
                            ${kpi('Oldest detection', fmtNum(oldest) + ' d')}
                            ${kpi('Patch released', esc((q.patchReleased || '-').split(' ').slice(0, 3).join(' ')))}
                            ${kpi('Fix available', q.patchable ? '✅ Patchable' : 'No patch')}
                        </div>
                        ${cves ? `<div class="mt-4"><p class="text-[10px] uppercase font-semibold text-gray-500 mb-1">CVEs (${fmtNum(q.cveCount || q.cves.length)}${(q.cveCount || q.cves.length) > 30 ? ', first 30 shown' : ''})</p>${cves}</div>` : ''}
                        <div id="insp-rh"></div>
                    </div>

                    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
                        <div class="bg-white rounded-lg shadow border p-5 space-y-3 text-sm">
                            <div><h4 class="font-semibold text-gray-800 mb-1">Vendor solution</h4><p class="text-gray-700 whitespace-pre-wrap break-words">${q.solution ? linkify(esc(plain(q.solution))) : '<span class="italic text-gray-500">None provided.</span>'}</p></div>
                            ${q.threat ? `<div><h4 class="font-semibold text-gray-800 mb-1">Threat</h4><p class="text-gray-700">${esc(plain(q.threat))}</p></div>` : ''}
                        </div>
                        <div class="bg-blue-50 rounded-lg border border-blue-200 p-5">
                            <h4 class="font-semibold text-blue-900 mb-2 flex justify-between items-center">AI remediation plan
                                <span class="flex gap-2 print-hide">
                                    <button onclick="app.runAI('qid', app.inspectCtx.qid)" class="bg-blue-600 text-white px-3 py-1 text-xs rounded hover:bg-blue-700 shadow-sm font-medium">Generate</button>
                                    <button onclick="app.runAI('qid', app.inspectCtx.qid, true)" title="Ask again" class="bg-white text-blue-700 border border-blue-300 px-2 py-1 text-xs rounded hover:bg-blue-100">↻</button>
                                </span>
                            </h4>
                            <div id="ai-out" data-key="qid:${esc(qid)}" class="text-sm text-gray-800">${this.aiCache.get('qid:' + qid) || '<p class="text-gray-600 italic">Click Generate for a rollout plan across the affected assets. Uses Chrome&#39;s built-in AI by default; the first use downloads the model.</p>'}</div>
                        </div>
                    </div>

                    <div class="bg-white rounded-lg shadow border p-5">
                        <div class="flex justify-between items-center mb-3"><h4 class="font-semibold text-gray-800">Public fix data <span class="font-normal text-gray-400 text-sm">(no AI needed)</span></h4>
                            <span class="flex gap-2 print-hide"><button onclick="app.runIntel('qid', app.inspectCtx.qid)" class="bg-slate-700 text-white px-3 py-1 text-xs rounded hover:bg-slate-600 shadow-sm font-medium">🌐 Look up</button><button onclick="app.runIntel('qid', app.inspectCtx.qid, true)" title="Refresh" class="bg-white text-slate-700 border border-slate-300 px-2 py-1 text-xs rounded hover:bg-slate-100">↻</button></span></div>
                        <div id="intel-out" class="text-sm"><p class="text-xs text-gray-500 italic">Pulls patch references, CISA KEV status and due date, exploit probability, and distro or package fix versions from NVD, CISA, FIRST, Red Hat and OSV.dev. Only CVE ids are sent.</p></div>
                    </div>

                    <div class="bg-white rounded-lg shadow border overflow-hidden">
                        <div class="bg-gray-50 px-4 py-3 border-b font-semibold text-sm text-gray-700 flex items-center justify-between gap-3"><span>Affected machines (${fmtNum(assets.length)})</span><span class="flex gap-2"><button id="insp-accept-btn" onclick="app.inspAccept()" class="write-only hidden print-hide font-normal text-xs border border-amber-300 bg-amber-50 text-amber-900 px-3 py-1 rounded hover:bg-amber-100" title="Accept the risk of this finding on the ticked machines only">⚖️ Accept risk: 0 selected</button><button onclick="app.inspectQidCsv()" class="print-hide font-normal text-xs border border-gray-300 bg-white px-3 py-1 rounded hover:bg-gray-100" title="Download these machines' names, one per line (an Ansible inventory)">⬇ Machine list</button></span></div>
                        <div class="overflow-auto max-h-[28rem]">
                            <table class="min-w-full text-left text-sm whitespace-nowrap" data-own-notes="1">
                                <thead class="bg-gray-100 text-gray-600 border-b sticky top-0"><tr><th class="px-3 py-2 print-hide"><input type="checkbox" class="rounded border-gray-300" onchange="app.inspTickAll(this.checked)" aria-label="Select every machine"></th><th class="px-3 py-2">Machine</th><th class="px-3 py-2 text-center" title="Comments on this finding on that machine">💬</th><th class="px-3 py-2">Team</th><th class="px-3 py-2">Service</th><th class="px-3 py-2">OS</th><th class="px-3 py-2 text-center">Tier</th>${axm ? '<th class="px-2 py-2">Automox</th><th class="px-2 py-2">Next patch run</th>' : ''}<th class="px-3 py-2">TruRisk</th><th class="px-3 py-2">Port</th><th class="px-3 py-2">Status</th><th class="px-3 py-2">First detected</th><th class="px-3 py-2 text-right">Age</th></tr></thead>
                                <tbody class="divide-y">${list.slice().sort((a, b) => ((StatusEngine.tierOf(reg.get(a.asset)) || 2) - (StatusEngine.tierOf(reg.get(b.asset)) || 2)) || ((sums.get(b.asset)?.truRisk || 0) - (sums.get(a.asset)?.truRisk || 0))).map(d => {
                                    const r = reg.get(d.asset) || {}, s = sums.get(d.asset) || {};
                                    return `<tr class="cursor-pointer hover:bg-blue-50" data-n="${esc(d.asset)}" onclick="app.inspectAsset(this.dataset.n)">
                                        <td class="px-3 py-2 print-hide" onclick="event.stopPropagation()"><input type="checkbox" class="insp-tick rounded border-gray-300" data-n="${esc(d.asset)}" onchange="app.inspTick(this.dataset.n, this.checked)" aria-label="Select ${esc(d.asset)}"></td>
                                        <td class="px-3 py-2 font-medium text-gray-800">${esc(d.asset)}${d.accF ? ' ' + RiskView.flag(d.accF, true) : ''}</td>${this.noteFindingTd(d.asset, d.qid)}<td class="px-3 py-2">${esc(r.owner || 'Unknown')}</td><td class="px-3 py-2">${esc(r.service || 'Unclassified')}</td>${Lifecycle.osCell(r, 'px-3 py-2')}
                                        <td class="px-3 py-2 text-center text-xs">${StatusEngine.tierCell(r)}</td>${axm ? (c => App.axStateTd(c) + App.axRunTd(c))(axOf(d)) : ''}<td class="px-3 py-2">${PriorityEngine.truRiskBadge(s.truRisk || 0)}</td>
                                        <td class="px-3 py-2 text-xs">${esc(d.port || '-')}</td><td class="px-3 py-2 text-xs">${esc(d.status)}</td><td class="px-3 py-2 text-xs">${esc(d.first)}</td><td class="px-3 py-2 text-right text-xs font-mono">${d.age}d</td></tr>`;
                                }).join('')}</tbody>
                            </table>
                        </div>
                    </div>`;
            }

            // ------------------------------------------
            // AI remediation
            // ------------------------------------------

            static VULN_DEFAULT_FILTERS = { patchable: 'ALL', severity: 'ALL', owner: 'ALL', exposure: 'ALL', tier: 'ALL', p: 'ALL' };

            static aiSystem() { return App.AI_SYSTEM_T.replace('{TEAM}', OrgSettings.get().aiTeam || 'an infrastructure operations team'); }
            static AI_SYSTEM_T = `You are a senior infrastructure security engineer advising {TEAM} on remediating vulnerabilities reported by Qualys.
Use ONLY the data supplied. Never invent CVE numbers, patch versions, KB numbers or advisories; if the vendor solution is missing or unclear, say so.
Be practical and specific to the operating systems and service roles shown (take extra care with domain controllers, databases and backup servers: snapshot first, stagger the rollout, use a maintenance window).
Prefer fixes that clear many detections at once. A line starting FAMILY folds several advisories for one product into one row: treat it as one rollout (install the newest build, then rescan to confirm the older advisories closed) rather than many separate jobs, and do not claim the older ones are covered unless the vendor solution or supplied data says so. When a "Public intelligence" block is supplied (NVD, CISA KEV, EPSS, Red Hat, OSV), use it and name the CVE it comes from; if web search results are available, cite the source. Never state a fixed version that is not in the supplied data or search results. Priority labels: "Fix now" = known exploited (CISA KEV, active attacks, ransomware, wormable, zero-day); "This sprint" = high QVS or remote code execution with a public exploit.
Write in British English. Use Markdown headings, short bullet lists and numbered steps. Do not use tables. Keep it under about 450 words.
Finish with a "Verify" section saying how to confirm in Qualys (agent check-in or rescan) that the detections have closed.`;

            // Which CVEs are worth looking up for an asset / vulnerability / report.
            pickResearch(vd, kind, id, n) {
                const items = [];
                let os = '';
                if (kind === 'qid') {
                    const q = vd.qmap.get(id) || {};
                    (q.cves || []).slice(0, n).forEach(c => items.push({ cve: c.id, q }));
                } else {
                    const plain = kind === 'asset' ? PriorityEngine.fixGroups(vd.byAsset.get(id) || [], vd.qmap) : (this.reportCtx?.groups || []);
                    PriorityEngine.familyGroups(plain, vd.qmap).slice(0, n).forEach(g => {
                        const qid = g.family ? (g.newest ? g.newest.qid : g.members[0].qid) : g.qid; // a family is represented by its newest update
                        const q = vd.qmap.get(qid) || {};
                        if (q.cves && q.cves[0]) items.push({ cve: q.cves[0].id, q });
                    });
                    if (kind === 'asset') os = (StorageService.peek(StorageService.KEYS.ASSET_REGISTER).find(r => r.normalizedName === id) || {}).os || '';
                }
                return { items, os };
            }

            // "Public fix data": patch references, CISA KEV, exploit probability, distro and package fix versions. No AI involved.
            async intelHTML(kind, id) {
                const vd = await this.getVulnData();
                const { items, os } = this.pickResearch(vd, kind, id, kind === 'qid' ? 8 : 6);
                if (!items.length) return '<p class="text-xs text-gray-500">No CVEs on record to look up here.</p>';
                const [r, life] = await Promise.all([
                    WebResearch.lookup(items.map(i => i.cve), items.filter(i => i.q.category === 'RedHat').map(i => i.cve), os),
                    os ? WebResearch.osLifecycle(os) : Promise.resolve(null)
                ]);
                if (!r.rows.some(x => x.nvd || x.kev || x.epss || x.redhat || x.osv)) return '<p class="text-xs text-amber-800">The public sources could not be reached (offline, or blocked by a proxy). The vendor solution above still applies.</p>';
                const link = (u) => `<a class="text-blue-600 underline break-all" target="_blank" rel="noopener noreferrer" href="${esc(u)}">${esc(u.replace(/^https?:\/\//, '').slice(0, 52))}</a>`;
                const rows = r.rows.map(x => {
                    const fix = [];
                    if (x.redhat) fix.push(`<div><strong>Red Hat${x.redhat.major ? ' (RHEL ' + esc(x.redhat.major) + ')' : ''}:</strong> ${esc(x.redhat.severity || '')}${x.redhat.fixed.length ? ' fixed in ' + esc(x.redhat.fixed.join('; ')) : ''}</div>`);
                    if (x.osv) fix.push(...x.osv.map(o => `<div><strong>OSV:</strong> ${esc(o)}</div>`));
                    if (x.nvd && x.nvd.refs.length) fix.push(...x.nvd.refs.slice(0, 2).map(u => `<div>${link(u)}</div>`));
                    return `<tr class="align-top">
                        <td class="px-2 py-2 font-mono text-xs whitespace-nowrap"><a class="text-blue-700 underline" target="_blank" rel="noopener noreferrer" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(x.id)}">${esc(x.id)}</a></td>
                        <td class="px-2 py-2 text-center font-mono">${x.nvd && x.nvd.cvss ? esc(x.nvd.cvss) : '-'}</td>
                        <td class="px-2 py-2 text-xs">${x.kev ? `<span class="px-1.5 py-0.5 rounded bg-red-100 text-red-800 font-bold text-[10px]">KEV</span> due ${esc(x.kev.due)}<div class="text-gray-600">${esc(String(x.kev.action).slice(0, 140))}</div>` : '<span class="text-gray-400">not listed</span>'}</td>
                        <td class="px-2 py-2 text-xs text-right font-mono">${x.epss ? (x.epss.epss * 100).toFixed(1) + '%' : '-'}</td>
                        <td class="px-2 py-2 text-xs">${fix.join('') || '<span class="text-gray-400">no fix data found</span>'}</td></tr>`;
                }).join('');
                return `${life ? `<p class="text-xs mb-2 ${life.past ? 'text-red-700 font-semibold' : 'text-gray-700'}">OS lifecycle: ${esc(life.text)} (<a class="underline" target="_blank" rel="noopener noreferrer" href="${esc(life.url)}">endoflife.date</a>)</p>` : ''}
                    <div class="overflow-auto"><table class="min-w-full text-left"><thead class="text-[10px] uppercase text-gray-500 border-b"><tr><th class="px-2 py-1">CVE</th><th class="px-2 py-1 text-center">CVSS</th><th class="px-2 py-1">CISA KEV</th><th class="px-2 py-1 text-right">EPSS</th><th class="px-2 py-1">Fix data</th></tr></thead><tbody class="divide-y">${rows}</tbody></table></div>
                    <p class="text-[11px] text-gray-500 mt-2">Live from NVD, the CISA KEV catalogue, FIRST EPSS, Red Hat and OSV.dev; only CVE ids and the OS name were sent. The vendor solution above is still the authoritative fix.</p>`;
            }

            async runIntel(kind, id, force = false) {
                const key = `intel:${kind}:${id}`;
                const el = document.getElementById('intel-out');
                if (!force && this.intelCache.has(key)) { el.innerHTML = this.intelCache.get(key); return; }
                el.dataset.key = key;
                el.innerHTML = '<p class="text-xs text-gray-500 italic">Looking up NVD, CISA KEV, EPSS, Red Hat and OSV…</p>';
                const html = await this.intelHTML(kind, id).catch(e => `<p class="text-xs text-red-700">Lookup failed: ${esc(e.message)}</p>`);
                this.intelCache.set(key, html);
                const now = document.getElementById('intel-out');
                if (now && now.dataset.key === key) now.innerHTML = html;
            }

            // Builds the prompt in size levels (0 = full, 1-3 = progressively smaller for Chrome's small on-device window).
            async prepareAI(kind, id, onDevice) {
                const vd = await this.getVulnData();
                const s = AIService.load();
                const anon = new Anonymiser(s.anonymise && !onDevice); // nothing leaves the browser on-device, so real names are fine
                const reg = new Map(StorageService.peek(StorageService.KEYS.ASSET_REGISTER).map(r => [r.normalizedName, r]));
                const sums = new Map((StorageService.peek(StorageService.KEYS.VULN_ASSET_SUMMARY) || []).map(x => [x.name, x]));
                const meta = this.loadVulnMeta();
                const caveat = meta.truncated ? 'Data caveat: the Qualys export was truncated, so the list may be incomplete.\n' : '';
                const LIM = [
                    { groups: 30, sol: 280, cves: 4, assets: 40, res: 420 },
                    { groups: 8, sol: 120, cves: 2, assets: 12, res: 170 },
                    { groups: 4, sol: 60, cves: 1, assets: 6, res: 100 },
                    { groups: 2, sol: 0, cves: 1, assets: 3, res: 0 }
                ];
                const short = (t, n) => plain(t).replace(/\s+/g, ' ').slice(0, n);
                const flags = (q) => (q.rti || []).filter(t => PriorityEngine.SHORT_FLAGS[t]).map(t => PriorityEngine.SHORT_FLAGS[t]).join(', ') || 'none';
                const assetLine = (name) => {
                    const r = reg.get(name) || {}, x = sums.get(name) || {};
                    return `${anon.alias(name)} | OS: ${short(r.os, 70) || 'unknown'} | service: ${r.service || 'Unclassified'} | owner: ${r.owner || 'Unknown'} | criticality ${x.criticality || '?'}/5 | TruRisk ${x.truRisk || '?'}`;
                };
                const adv = (t) => (String(t).match(/\(([^()]*\d[^()]*)\)\s*$/) || [])[1] || ''; // advisory id in the trailing parentheses
                const groupLine = (g, L) => {
                    const rep = g.family ? (g.members.find(m => g.newest && m.qid === g.newest.qid) || g.members[0]) : g;
                    const q = vd.qmap.get(rep.qid) || {};
                    const cves = (q.cves || []).slice(0, L.cves).map(c => c.id).join(', ');
                    const sol = L.sol ? ` | vendor solution${g.family ? ' (newest update)' : ''}: ${short(q.solution, g.family ? Math.max(60, Math.floor(L.sol / 2)) : L.sol) || 'none'}` : ''; // a family's solutions read alike, so keep less of it
                    const more = (q.cveCount || 0) > L.cves ? ` (+${q.cveCount - L.cves})` : '';
                    if (g.family) {
                        const rti = [...new Set(g.members.flatMap(m => (vd.qmap.get(m.qid) || {}).rti || []))];
                        const patch = g.members.filter(m => m.patchable).length;
                        return `- [${PriorityEngine.LABELS[g.tier]}] FAMILY "${short(g.title, 90)}" | ${g.members.length} updates folded together${g.newest ? ` | newest: ${adv(g.newest.title) || 'QID ' + g.newest.qid}${g.newest.date ? ' released ' + g.newest.date : ''}` : ''} | CVEs (newest update): ${cves || 'none'}${more} | QVS up to ${g.qvs || '?'} | flags: ${flags({ rti })} | patchable: ${patch} of ${g.members.length} | assets: ${g.assets.size} | oldest ${g.maxAge}d${sol}`;
                    }
                    return `- [${PriorityEngine.LABELS[g.tier]}] QID ${g.qid} | ${short(q.title, 110)} | CVEs: ${cves || 'none'}${more} | QVS ${g.qvs || '?'} | flags: ${flags(q)} | patchable: ${g.patchable ? 'yes' : 'no'} | assets: ${g.assets.size} | oldest ${g.maxAge}d${sol}`;
                };

                // Public intelligence for the CVEs that matter most here (CVE ids only leave the browser).
                const plainFor = kind === 'asset' ? PriorityEngine.fixGroups(vd.byAsset.get(id) || [], vd.qmap) : (kind === 'report' ? (this.reportCtx?.groups || []) : []);
                const groupsFor = PriorityEngine.familyGroups(plainFor, vd.qmap);
                // for a single vulnerability: tell the model about its siblings
                let famNote = '';
                if (kind === 'qid') {
                    const fam = PriorityEngine.familyGroups(PriorityEngine.fixGroups(vd.dets, vd.qmap), vd.qmap).find(x => x.family && x.members.some(m => m.qid === id));
                    if (fam) famNote = `Family context: this is one of ${fam.members.length} similar updates for "${short(fam.title, 90)}" across ${fam.assets.size} assets in total${fam.newest ? `; the newest is ${adv(fam.newest.title) || 'QID ' + fam.newest.qid}${fam.newest.date ? ' (released ' + fam.newest.date + ')' : ''}` : ''}.\n`;
                }
                const { items, os } = this.pickResearch(vd, kind, id, kind === 'report' ? 5 : 4);
                const research = s.webResearch && items.length
                    ? await WebResearch.lookup(items.map(i => i.cve), items.filter(i => i.q.category === 'RedHat').map(i => i.cve), os)
                    : { text: '', sources: [] };

                const make = (level) => {
                    const L = LIM[level];
                    const intel = research.text && L.res
                        ? `\nPublic intelligence retrieved just now (NVD, FIRST EPSS, Red Hat). Use it, and name the CVE when you rely on it:\n${research.text.split('\n').map(l => l.slice(0, L.res)).join('\n')}\n`
                        : '';
                    if (kind === 'asset') {
                        const list = vd.byAsset.get(id) || [];
                        const groups = groupsFor;
                        return `Asset (one host):\n${assetLine(id)}\n${caveat}\nThe host has ${list.length} detections in ${plainFor.length} distinct fixes (${groups.length} rows after folding repeated updates for the same product). The ${Math.min(L.groups, groups.length)} highest-priority rows:\n${groups.slice(0, L.groups).map(g => groupLine(g, L)).join('\n')}\n${intel}\nTask: give a remediation plan for this host. Cover the fix order and why, what to do for the operating system shown, change risk for its service role, what cannot be patched and the compensating control, and how to verify.`;
                    }
                    if (kind === 'qid') {
                        const q = vd.qmap.get(id) || {};
                        const list = (this.inspectCtx?.qid === id && this.inspectCtx.list) || vd.byQid.get(id) || [];
                        const assets = [...new Set(list.map(d => d.asset))].sort((a, b) => (sums.get(b)?.criticality || 0) - (sums.get(a)?.criticality || 0));
                        return `Vulnerability: QID ${id} | ${short(q.title, 160)}\nCVEs: ${(q.cves || []).slice(0, L.cves + 4).map(c => `${c.id} (CVSS ${c.cvss || '?'})`).join(', ') || 'none'}${(q.cveCount || 0) > L.cves + 4 ? ` (+${q.cveCount - L.cves - 4} more)` : ''}\nQualys real-time intelligence: ${(q.rti || []).join(', ') || 'none'}\nThreat: ${short(q.threat, L.sol ? 400 : 0)}\nVendor solution: ${short(q.solution, L.sol ? Math.max(L.sol * 3, 200) : 0) || 'none provided'}\nPatchable: ${q.patchable ? 'yes' : 'no'} | patch released: ${q.patchReleased || 'unknown'}\n${famNote}${caveat}${intel}\nAffected assets (${assets.length}${assets.length > L.assets ? `, first ${L.assets} by criticality shown` : ''}):\n${assets.slice(0, L.assets).map(assetLine).join('\n')}\n\nTask: explain the risk in plain terms, then give a rollout plan across these assets: which to do first and why, batching by service role and OS, change risk, concrete steps per operating system family seen, what to do where no patch exists, and how to verify.`;
                    }
                    const ctx = this.reportCtx || { groups: [], assets: [], dets: [], inScope: [], scope: 'ALL' };
                    const t1 = ctx.dets.filter(d => d.tier === 1).length;
                    return `Team report scope: ${ctx.scope === 'ALL' ? 'whole estate' : ctx.scope + ' team'}.\n${caveat}Assets with findings: ${ctx.assets.length} of ${ctx.inScope.length} in scope. Open detections: ${ctx.dets.length}. Fix-now (known exploited) detections: ${t1}. Distinct fixes: ${ctx.groups.length} (${groupsFor.length} rows after folding repeated updates for the same product).\n\nTop fixes (ranked by priority, then assets affected x QVS):\n${groupsFor.slice(0, Math.min(L.groups, 15)).map(g => groupLine(g, L)).join('\n')}\n\nHighest-risk assets (criticality, then TruRisk):\n${ctx.assets.slice(0, Math.max(3, Math.min(10, L.assets))).map(a => `${assetLine(a.name)} | detections ${a.detections} | fix-now ${a.t1}`).join('\n')}\n${intel}\nTask: write a 30-day remediation plan for this team, week by week. Say what to patch first and why, how to batch the work by service role to limit outage risk, what needs a risk acceptance or compensating control, and which data gaps to close.`;
                };
                return { make, anon, research };
            }

            async runAI(kind, id, force = false) {
                const key = kind === 'report' ? (document.getElementById('rpt-ai-out').dataset.key) : `${kind}:${id}`;
                const outId = kind === 'report' ? 'rpt-ai-out' : 'ai-out';
                const out = document.getElementById(outId);
                const status = (t) => { const el = document.getElementById(outId); if (el && el.dataset.key === key) el.innerHTML = `<p class="text-gray-600 italic">${esc(t)}</p>`; };

                const eng = await AIService.resolve();
                if (!eng) {
                    const st = await AIService.chromeStatus();
                    out.innerHTML = `<div class="rounded border border-amber-300 bg-amber-50 p-3 text-amber-900">No AI engine is available yet. ${esc(AIService.chromeStatusText(st))} You can also add an API key or local model. <button onclick="app.openAISettings()" class="underline font-semibold">Open AI Settings</button></div>`;
                    if (kind !== 'report') {
                        out.insertAdjacentHTML('beforeend', '<p class="text-xs text-gray-500 italic mt-3">Showing public fix data instead (no AI needed)…</p>');
                        const intel = await this.intelHTML(kind, id).catch(() => '');
                        const now = document.getElementById(outId);
                        if (now) now.innerHTML = now.innerHTML.replace(/<p class="text-xs text-gray-500 italic mt-3">.*?<\/p>/, '') + `<div class="mt-3 bg-white border rounded p-3"><h5 class="font-semibold text-sm mb-2">Public fix data</h5>${intel}</div>`;
                    }
                    return;
                }
                if (!force && this.aiCache.has(key)) { out.innerHTML = this.aiCache.get(key); return; }

                const s = AIService.load();
                let html;
                try {
                    status(s.webResearch ? 'Looking up public vulnerability intelligence…' : `Asking ${eng.label}…`);
                    let used = eng, res, prep;
                    if (eng.kind === 'chrome') {
                        try {
                            if (eng.status !== 'available') {
                                status("Downloading Chrome's on-device model (first use only, a few GB)…");
                                await AIService.downloadChromeModel((f, t) => status(t));
                            }
                            status(s.webResearch ? 'Looking up public vulnerability intelligence…' : 'Preparing…');
                            prep = await this.prepareAI(kind, id, true);
                            res = await AIService.completeChrome(App.aiSystem(), prep.make, status);
                        } catch (e) {
                            if (!AIService.remoteConfigured(s)) throw e;
                            console.warn('[AI] on-device failed, falling back', e);
                            used = { kind: s.provider, label: `${AIService.PROVIDER_LABELS[s.provider]} (${AIService.modelFor(s)})`, note: `On-device model failed (${e.message}).` };
                            status(`${used.note} Trying ${used.label}…`);
                            prep = null;
                        }
                    }
                    if (!res) {
                        prep = await this.prepareAI(kind, id, false);
                        status(`Asking ${used.label}… this can take up to a minute.`);
                        res = await AIService.complete(App.aiSystem(), prep.make(used.kind === 'openai' ? 1 : 0)); // local models (Ollama) default to a ~4k-token window: use the compact prompt
                    }
                    const text = prep.anon.restore(res.text);
                    const sources = [...prep.research.sources, ...res.sources];
                    const where = used.kind === 'chrome' ? 'on-device (nothing but public CVE ids left the browser)' : (s.anonymise ? 'hostnames pseudonymised before sending' : 'real hostnames sent');
                    html = `<div>${mdToHtml(text)}</div>
                        ${sources.length ? `<p class="text-[11px] text-gray-600 mt-3"><strong>Sources:</strong> ${sources.slice(0, 12).map(x => `<a class="text-blue-600 underline mr-2" target="_blank" rel="noopener noreferrer" href="${esc(x.url)}">${esc(String(x.label).slice(0, 48))}</a>`).join('')}</p>` : ''}
                        <p class="text-[11px] text-gray-500 mt-2 border-t pt-2">Generated by ${esc(used.label)}; ${where}. ${used.note ? esc(used.note) + ' ' : ''}Check against the vendor advisory before applying.</p>`;
                    this.aiCache.set(key, html);
                } catch (e) {
                    console.error('[AI]', e);
                    html = `<div class="rounded border border-red-300 bg-red-50 p-3 text-red-800">AI request failed: ${esc(e.message)}</div>`;
                }
                const el = document.getElementById(outId);
                if (el && el.dataset.key === key) el.innerHTML = html;
            }

            async refreshChromeStatus() {
                const $ = (id) => document.getElementById(id);
                $('ai-chrome-status').textContent = 'Checking…';
                const st = await AIService.chromeStatus();
                $('ai-chrome-status').textContent = AIService.chromeStatusText(st);
                $('ai-chrome-status').className = 'text-xs ' + (st === 'available' ? 'text-green-700 font-semibold' : (st === 'downloadable' || st === 'downloading') ? 'text-blue-800' : 'text-amber-800');
                const btn = $('ai-chrome-dl');
                btn.classList.toggle('hidden', !(st === 'downloadable' || st === 'downloading'));
                btn.textContent = st === 'downloading' ? '⏳ Resume / wait for download' : '⬇ Download Chrome AI model';
                return st;
            }

            async downloadChromeModel() {
                const $ = (id) => document.getElementById(id);
                const btn = $('ai-chrome-dl');
                btn.disabled = true;
                $('ai-chrome-progress').classList.remove('hidden');
                $('ai-chrome-bar').style.width = '0%';
                $('ai-chrome-progress-text').textContent = 'Starting…';
                try {
                    await AIService.downloadChromeModel((frac, text) => { $('ai-chrome-bar').style.width = Math.round(frac * 100) + '%'; $('ai-chrome-progress-text').textContent = text; });
                    $('ai-chrome-bar').style.width = '100%';
                    $('ai-chrome-progress-text').textContent = 'Model ready.';
                } catch (e) {
                    $('ai-chrome-progress-text').textContent = `Download failed: ${e.message}. Details: chrome://on-device-internals`;
                } finally { btn.disabled = false; await this.refreshChromeStatus(); }
            }

            async openAISettings() {
                const s = AIService.load();
                const $ = (id) => document.getElementById(id);
                $('ai-provider').value = s.provider;
                $('ai-model').innerHTML = s.model ? `<option value="${esc(s.model)}">${esc(s.model)}</option>` : '<option value="">Loading…</option>';
                $('ai-baseurl').value = s.baseUrl;
                $('ai-key').value = s.apiKey;
                $('ai-anon').checked = s.anonymise;
                $('ai-prefer-chrome').checked = s.preferChrome;
                $('ai-web').checked = s.webResearch;
                $('ai-test-result').textContent = '';
                $('ai-chrome-progress').classList.add('hidden');
                $('ai-keys').open = !!(s.apiKey || s.baseUrl);
                this.aiProviderChanged(true);
                $('modal-ai-settings').classList.remove('hidden');
                this.refreshChromeStatus();
            }

            aiProviderChanged(keepModel = false) {
                const p = document.getElementById('ai-provider').value;
                document.getElementById('ai-baseurl-row').classList.toggle('hidden', p !== 'openai');
                document.getElementById('ai-key-label').textContent = p === 'openai' ? 'API key (optional)' : 'API key';
                // models belong to a provider: a switch starts a fresh list
                if (keepModel !== true) document.getElementById('ai-model').innerHTML = '<option value="">Loading…</option>';
                this.loadAIModels();
            }

            // Called as the key or address is typed: reload the list once typing stops.
            aiCredsChanged() {
                clearTimeout(this._aiModelTimer);
                this._aiModelTimer = setTimeout(() => this.loadAIModels(), 700);
            }

            async loadAIModels(manual = false) {
                const $ = (id) => document.getElementById(id);
                const s = this.readAISettings();
                const sel = $('ai-model'), st = $('ai-model-status');
                const saved = AIService.load();
                const want = sel.value || (saved.provider === s.provider ? saved.model : '');
                const ready = s.provider === 'openai' ? !!s.baseUrl : !!s.apiKey;
                const say = (cls, t) => { st.className = 'text-xs mt-1 ' + cls; st.textContent = t; };
                const token = this._aiModelToken = (this._aiModelToken || 0) + 1; // ignore answers from superseded requests
                if (!ready) {
                    sel.innerHTML = `<option value="">Enter ${s.provider === 'openai' ? 'the server address' : 'the API key'} first</option>`;
                    sel.disabled = true; say('text-gray-500', '');
                    return;
                }
                sel.disabled = true;
                say('text-gray-500', 'Loading models…');
                try {
                    const list = await AIService.listModels(s);
                    if (token !== this._aiModelToken) return;
                    const pref = [want, AIService.DEFAULT_MODELS[s.provider]].find(id => id && list.some(m => m.id === id)) || list[0].id;
                    sel.innerHTML = list.map(m => `<option value="${esc(m.id)}"${m.id === pref ? ' selected' : ''}>${esc(m.label)}</option>`).join('');
                    sel.disabled = false;
                    say('text-green-700', `${list.length} model${list.length === 1 ? '' : 's'} available.`);
                } catch (e) {
                    if (token !== this._aiModelToken) return;
                    sel.innerHTML = want ? `<option value="${esc(want)}">${esc(want)} (saved; list unavailable)</option>` : '<option value="">No models loaded</option>';
                    sel.disabled = !want;
                    say('text-red-700', `Could not load models: ${e.message}`);
                }
            }

            readAISettings() {
                const $ = (id) => document.getElementById(id);
                return { provider: $('ai-provider').value, model: $('ai-model').value.trim(), baseUrl: $('ai-baseurl').value.trim(), apiKey: $('ai-key').value.trim(), anonymise: $('ai-anon').checked, preferChrome: $('ai-prefer-chrome').checked, webResearch: $('ai-web').checked };
            }

            saveAISettings() {
                AIService.save(this.readAISettings());
                this.aiCache.clear();
                this.closeModals();
            }

            async testAISettings() {
                const $ = (id) => document.getElementById(id);
                const prev = AIService.load();
                AIService.save(this.readAISettings());
                const say = (cls, t) => { $('ai-test-result').className = 'text-xs mt-2 ' + cls; $('ai-test-result').textContent = t; };
                say('text-gray-600', 'Testing…');
                try {
                    const cur = this.readAISettings();
                    if (!cur.preferChrome && !cur.model) throw new Error('Pick a model first (enter the key or address, then choose from the list).');
                    const eng = await AIService.resolve();
                    if (!eng) throw new Error("No engine available: Chrome's built-in model is not usable here and no hosted provider is complete.");
                    const r = eng.kind === 'chrome'
                        ? await AIService.completeChrome('Reply with the single word OK.', () => 'ping', (t) => say('text-gray-600', t))
                        : await AIService.complete('Reply with the single word OK.', 'ping');
                    say('text-green-700', `Connected via ${eng.label}. Reply: ${r.text.slice(0, 40)}`);
                } catch (e) { say('text-red-700', e.message); }
                finally { AIService.save(prev); }
            }

            async openBulkRiskModal(source) {
                let selected = [];
                let filtered = [];
                
                if (source === 'register') {
                    selected = Array.from(this.registerState.selectedAssets);
                    filtered = this.getRegisterFilteredAssets().map(r => r.normalizedName);
                } else if (source === 'vuln') {
                    selected = Array.from(this.vulnState.selectedAssets);
                    filtered = (await this.getVulnFilteredAssets()).map(a => a.name);
                }
                
                if (selected.length === 0 && filtered.length === 0) return alert("No assets available to apply risk governance.");
                this.openRiskModal(selected, source, filtered);
            }

            raScope() {
                const whole = document.getElementById('ra-scope').value === 'asset';
                document.getElementById('ra-qids-wrap').classList.toggle('hidden', whole);
                document.getElementById('ra-whole-warn').classList.toggle('hidden', !whole);
            }
            openRiskModal(selectedAssets = [], source = null, filteredAssets = [], qids = []) {
                this.raState.selectedAssets = selectedAssets;
                this.raState.filteredAssets = filteredAssets.length > 0 ? filteredAssets : selectedAssets; // fallback if directly opened

                const form = document.getElementById('ra-form');
                form.reset();
                
                document.getElementById('ra-modal-title').textContent = 'Accept risk';
                
                document.getElementById('ra-opt-selected').textContent = `Selected Assets (${this.raState.selectedAssets.length})`;
                document.getElementById('ra-opt-filtered').textContent = `All Filtered Assets (${this.raState.filteredAssets.length})`;
                
                // Default to filtered if no selection, otherwise default to selected
                document.getElementById('ra-apply-scope').value = this.raState.selectedAssets.length > 0 ? 'SELECTED' : 'FILTERED';
                
                document.getElementById('ra-asset-list').innerHTML = this.raState.selectedAssets.length > 0 
                    ? this.raState.selectedAssets.map(n => `<div>• ${n}</div>`).join('') 
                    : `<div class="text-gray-500 italic">Scope is set to all ${this.raState.filteredAssets.length} filtered assets.</div>`;
                
                const today = new Date().toISOString().split('T')[0];
                document.getElementById('ra-acc-date').value = today;
                
                const nextYear = new Date();
                nextYear.setFullYear(nextYear.getFullYear() + 1);
                document.getElementById('ra-exp-date').value = nextYear.toISOString().split('T')[0];
                
                document.getElementById('ra-scope').value = 'finding';           // per finding by default (status design, section 6)
                document.getElementById('ra-qids').value = (qids || []).join(', ');
                document.getElementById('ra-status').value = 'Risk Accepted';
                this.raScope();
                // Hide any previous modals so it sits cleanly on top
                document.getElementById('modal-risk-accept').classList.remove('hidden');
            }

            saveRiskAcceptance() {
                const acceptances = StorageService.load(StorageService.KEYS.RISK_ACCEPTANCES) || [];
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER) || [];
                const vulnSum = StorageService.load(StorageService.KEYS.VULN_ASSET_SUMMARY) || [];
                
                const scope = document.getElementById('ra-apply-scope').value;
                const targetAssets = scope === 'FILTERED' ? this.raState.filteredAssets : this.raState.selectedAssets;
                
                if (targetAssets.length === 0) {
                    alert("No assets selected in the specified scope.");
                    return;
                }

                const exScope = document.getElementById('ra-scope').value;
                const qids = [...new Set(document.getElementById('ra-qids').value.split(/[\s,;]+/).map(x => x.trim()).filter(x => /^\d+$/.test(x)))];
                if (exScope === 'finding' && !qids.length) { alert('Give at least one QID, or choose Whole asset.'); return; }
                const newStatus = document.getElementById('ra-status').value;
                const reason = document.getElementById('ra-reason').value;
                const control = document.getElementById('ra-control').value;
                const approver = document.getElementById('ra-approver').value;
                const accDate = document.getElementById('ra-acc-date').value;
                const revDate = document.getElementById('ra-rev-date').value;
                const expDate = document.getElementById('ra-exp-date').value;

                targetAssets.forEach(assetName => {
                    // Update Asset Register
                    const rIdx = reg.findIndex(r => r.normalizedName === assetName);
                    if (exScope === 'asset') {
                        if (rIdx > -1) reg[rIdx].riskStatus = newStatus;
                        // Update Vuln Summary Bucket
                        const vIdx = vulnSum.findIndex(v => v.name === assetName);
                        if (vIdx > -1) vulnSum[vIdx].riskStatus = newStatus;
                    }

                    // Append to Risk Acceptance Ledger
                    // v4.47.2: a bulk acceptance made every id in the same millisecond, only a random 0-999 apart (two machines
                    // once got the same id); now a longer random part, and never an id already in the list
                    let id; do { id = 'RA-' + Date.now() + '-' + Math.random().toString(36).slice(2, 10); } while (acceptances.some(x => x.id === id));
                    const record = {
                        id,
                        asset: assetName,
                        owner: rIdx > -1 ? reg[rIdx].owner : 'Unknown',
                        service: rIdx > -1 ? reg[rIdx].service : 'Unclassified',
                        reason, control, approver, status: newStatus, accDate, revDate, expDate,
                        scope: exScope, qids: exScope === 'finding' ? qids : [], proposer: (StorageService.me && StorageService.me.user) || ''
                    };
                    
                    // Replace an existing open record of the same kind (whole asset, or the same QIDs) to avoid duplicates
                    const same = (x) => (x.scope || 'asset') === exScope && (exScope === 'asset' || (x.qids || []).slice().sort().join(',') === qids.slice().sort().join(','));
                    const existingIdx = acceptances.findIndex(x => x.asset === assetName && (x.status === 'Risk Accepted' || x.status === 'Open') && same(x));
                    if (existingIdx > -1) acceptances[existingIdx] = record;
                    else acceptances.push(record);
                });
                
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                StorageService.save(StorageService.KEYS.VULN_ASSET_SUMMARY, vulnSum);
                StorageService.save(StorageService.KEYS.RISK_ACCEPTANCES, acceptances);
                this.invalidateVulnData();
                
                // Clear selections
                this.registerState.selectedAssets.clear();
                this.vulnState.selectedAssets.clear();
                
                this.closeModals();
                
                // Refresh active view
                this.renderDashboard();
                this.renderRegister();
                this.renderVulnDashboard();
                this.renderRiskAcceptances();
                if (this.currentView === 'inspect') this.renderInspect();
                this.cveSel = new Set(); this.inspSel = new Set();
                if (this.currentView === 'cve') { this._cve = null; this.renderCve(); }
            }

            deleteRiskAcceptance(id, assetName) {
                if (!confirm('Are you sure you want to revoke this risk acceptance?')) return;
                
                let acceptances = StorageService.load(StorageService.KEYS.RISK_ACCEPTANCES) || [];
                const gone = acceptances.find(x => x.id === id);
                acceptances = acceptances.filter(x => x.id !== id);
                StorageService.save(StorageService.KEYS.RISK_ACCEPTANCES, acceptances);
                this.invalidateVulnData();
                if (gone && gone.scope === 'finding') { this.renderRiskAcceptances(); return; }   // the asset's own status is untouched
                
                // Reset asset status back to Open
                const reg = StorageService.load(StorageService.KEYS.ASSET_REGISTER) || [];
                const rIdx = reg.findIndex(r => r.normalizedName === assetName);
                if (rIdx > -1) reg[rIdx].riskStatus = 'Open';
                StorageService.save(StorageService.KEYS.ASSET_REGISTER, reg);
                
                const vulnSum = StorageService.load(StorageService.KEYS.VULN_ASSET_SUMMARY) || [];
                const vIdx = vulnSum.findIndex(v => v.name === assetName);
                if (vIdx > -1) vulnSum[vIdx].riskStatus = 'Open';
                StorageService.save(StorageService.KEYS.VULN_ASSET_SUMMARY, vulnSum);
                
                this.renderDashboard();
                this.renderRiskAcceptances();
            }
        }

