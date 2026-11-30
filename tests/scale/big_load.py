# ~1,870 machines, ~190,000 findings: the demo estate x8 machines, each finding x31 (different ports)
import sys, json, time, copy; sys.path.insert(0, 'tests/golden'); from golden import Api, load, here, client_keys
F = load(here('fixture', 'estate.json'))
api = Api('https://127.0.0.1:18943')
st, me = api.call('GET', '/api/whoami')
if me.get('open'): api.call('POST', '/api/users', {'username': 'golden', 'password': 'golden-test-password', 'role': 'admin'})
api.call('POST', '/api/login', {'username': 'golden', 'password': 'golden-test-password'})
field_of = {v: k for k, v in client_keys().items()}; body = {}
for k, v in F['localStorage'].items():
    if k[5:] in field_of: body[field_of[k[5:]]] = json.loads(v)
reg = body['assetRegister']; regs, dets = [], []
for c in range(8):
    for r in reg:
        x = copy.deepcopy(r); x['normalizedName'] = f"c{c}-{r['normalizedName']}"; x['originalName'] = f"c{c}-{r['originalName']}"; regs.append(x)
    for d in F['detections']:
        for p in range(31):
            x = dict(d); x['asset'] = f"c{c}-{d['asset']}"; x['port'] = str(1000 + p); x['k'] = f"c{c}-{d['k']}|{p}"; dets.append(x)
body['assetRegister'] = regs; body['vulnStore'] = {'detections': dets, 'qids': F['qids']}
t = time.time(); st, r = api.call('POST', '/api/restore', body); print(f'restore {len(regs)} machines, {len(dets)} findings: {st} in {time.time()-t:.1f}s')
net = load(here('fixture', 'net.json')); kevcat = next((json.loads(v['body']) for u, v in net.items() if 'kev' in u.lower()), None)
ep = {d['cve']: {'epss': float(d['epss']), 'pct': float(d.get('percentile') or 0)} for u, v in net.items() if 'api.first.org' in u for d in json.loads(v['body']).get('data') or []}
print('intel', api.call('POST', '/api/admin/intel', {'kev': kevcat, 'epss': ep})[1])
# v4.46: the demo's Automox devices x8 with the same c{n}- names, so the Automox plan is part of the timing
A = load(here('fixture', 'automox.json')); devs, pend, inst = [], [], []
for c in range(8):
    for d in A.get('devices') or []:
        x = dict(d); x['id'] = f"{c}{d['id']}"; x['name'] = f"c{c}-{d.get('name')}" if d.get('name') else d.get('name'); x['display'] = f"c{c}-{d.get('display')}" if d.get('display') else d.get('display'); x['ips'] = []; devs.append(x)
    for p in A.get('pending') or []:
        x = dict(p); x['d'] = f"{c}{p['d']}"; pend.append(x)
    for p in A.get('installed') or []:
        x = dict(p); x['d'] = f"{c}{p['d']}"; inst.append(x)
print('automox', api.call('POST', '/api/admin/automox', {**A, 'devices': devs, 'pending': pend, 'installed': inst})[1])
