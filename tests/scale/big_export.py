# Exports at scale: the Machine list of the biggest fix (more machines than the panel shows) and the CSV, both complete?
import asyncio, sys, json; sys.path.insert(0, 'tests/golden'); from browser import Browser; from golden import load, here
URL = 'https://127.0.0.1:18943'
async def main():
    async with Browser(net=load(here('fixture', 'net.json'))) as b:
        await b.goto(URL + '/api/health', 0.5)
        await b.js("fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json','X-Requested-With':'portal'}, body: JSON.stringify({username:'golden', password:'golden-test-password'})}).then(r => r.status)")
        await b.goto(URL + '/new/#work', 0.2)
        await b.wait_for("typeof UI !== 'undefined' && UI.data && document.querySelector('#page .tbl tr.click')", 300)
        r = await b.js("""(async () => { const w = await UI.qWork({ shown: 2000 }); const g = w.rows.slice().sort((a, b) => b.machines.size - a.machines.size)[0];
            await UI.openFix(g.key); const shownRows = document.querySelectorAll('#drawer-panel .tbl tr[data-n]').length;
            let blob = null; const orig = URL.createObjectURL; URL.createObjectURL = (b) => { blob = b; return orig.call(URL, b); };
            UI.machineList(); await new Promise(r => setTimeout(r, 200)); URL.createObjectURL = orig;
            const names = (await blob.text()).trim().split('\\n');
            const csv = await (await fetch('api/q/csv?' + new URLSearchParams({ team: 'ALL', model: UI.modelQ() }))).text();
            return { fix: g.title, machinesInFix: g.machines.size, rowsShownInPanel: shownRows, machineListLines: names.length, uniqueNames: new Set(names).size,
                     findingsAll: w.findings, csvLines: csv.trim().split(/\\r?\\n/).length - 1 }; })()""", 300)
        print(json.dumps(r, indent=0))
asyncio.run(main())
