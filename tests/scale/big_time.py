import sys, time, urllib.request as U; sys.path.insert(0, 'tests/golden'); from golden import Api
a = Api('https://127.0.0.1:18943'); a.call('POST', '/api/login', {'username': 'golden', 'password': 'golden-test-password'})
def get(path):
    t = time.time(); r = a.op.open(U.Request(a.base + path, headers={'X-Requested-With': 'portal'})); body = r.read()
    print(f"  {path}: {len(body)/1048576:.1f} MB in {time.time()-t:.2f}s (server {r.headers.get('Server-Timing')})")
for p in sys.argv[1:]: get(p)
