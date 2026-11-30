import asyncio, sys, json; sys.path.insert(0, 'tests/golden'); from browser import Browser; from golden import load, here
URL = 'https://127.0.0.1:18943'
async def main():
    async with Browser(net=load(here('fixture', 'net.json'))) as b:
        await b.goto(URL + '/api/health', 0.5)
        await b.js("fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json','X-Requested-With':'portal'}, body: JSON.stringify({username:'golden', password:'golden-test-password'})}).then(r => r.status)")
        await b.goto(URL + '/new/#work', 0.2)
        await b.wait_for("typeof UI !== 'undefined' && UI.data && document.querySelector('#page .tbl tr.click')", 300)
        r = await b.js("""(async () => { const T = {}; const w = await UI.qWork({ shown: 3 }); const k = w.rows[0].key; T.key = k; T.machines = w.rows[0].machines.size; T.findings = w.rows[0].findings;
            let t = performance.now(); const r = await fetch('api/q/fix?' + new URLSearchParams({ key: k, team: 'ALL', model: UI.modelQ() })); const txt = await r.text(); T.fetch = performance.now() - t; T.mb = txt.length / 1048576;
            t = performance.now(); JSON.parse(txt); T.parse = performance.now() - t;
            t = performance.now(); const g = await UI.fixGroup(k); T.fixGroup = performance.now() - t;
            t = performance.now(); const h = await UI.fixHTML(k); T.fixHTML = performance.now() - t; T.html = h.length / 1048576;
            return T; })()""", 300)
        print(json.dumps(r, indent=0))
asyncio.run(main())
