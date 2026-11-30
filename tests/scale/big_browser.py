# Time the new site in a headless browser at scale: lean (server pages) vs the old full path
import asyncio, sys, time, json; sys.path.insert(0, 'tests/golden'); from browser import Browser; from golden import load, here
URL = 'https://127.0.0.1:18943'
async def main():
    async with Browser(net=load(here('fixture', 'net.json'))) as b:
        await b.goto(URL + '/api/health', 0.5)
        await b.js("fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json','X-Requested-With':'portal'}, body: JSON.stringify({username:'golden', password:'golden-test-password'})}).then(r => r.status)")
        for view in ('work', 'home'):
            b.local.clear(); t = time.time()
            await b.goto(f'{URL}/new/#{view}', 0.2)
            await b.wait_for("typeof UI !== 'undefined' && UI.data && document.querySelector('#page .tbl tr.click, #page .tile')", 300)
            print(f"lean {view}: ready {time.time()-t:.1f}s after navigation; source {await b.js('UI.q.state')}; findings requests {sum('/api/q/findings' in u or '/api/vuln/detections' in u for u in b.local)}")
        r = await b.js("""(async () => { const T = {}; let t = performance.now();
            UI.view = 'work'; UI.stale = true; UI._wc = null; await UI.render(); T.workLean = performance.now() - t;
            t = performance.now(); UI.work.p = '1'; await UI.render(); T.filterP1 = performance.now() - t; UI.work.p = 'ALL';
            t = performance.now(); UI.work.q = 'openssl'; await UI.render(); T.search = performance.now() - t; UI.work.q = '';
            const k = UI._wc.v.rows[0].key; t = performance.now(); await UI.openFix(k); T.fixPanel = performance.now() - t;
            const m = [...UI._fixCtx.g.machines][0]; t = performance.now(); await UI.openMachine(m); T.machinePanel = performance.now() - t; UI.closeDrawer();
            t = performance.now(); await UI.qWork({ model: { ...UI.saved, preset: 'ssvc' }, shown: 8 }); T.modelSwitch = performance.now() - t;
            for (const team of OrgSettings.teams().slice(0, 1)) { t = performance.now(); UI.team = team; UI.stale = true; await UI.render(); T['team ' + team] = performance.now() - t; }
            UI.team = 'ALL'; UI.forceFull = true; UI.stale = true; t = performance.now(); await UI.render(); T.workOldWay = performance.now() - t;
            return Object.fromEntries(Object.entries(T).map(([k, v]) => [k, Math.round(v) / 1000])); })()""", 900)
        print('in the page (seconds):', json.dumps(r))
        if b.errors: print('page errors:', b.errors[:5])
asyncio.run(main())
