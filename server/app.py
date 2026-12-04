"""CyberView API: serves the single-page app and stores its data in MariaDB.

Small collections (register, review queue, ...) are stored one JSON document per row in `records`.
Vulnerability detections and the QID catalogue have their own indexed tables.
Users, roles (viewer / editor / admin) and sessions live in the database. While there are NO users the portal is
open ("setup mode", everyone is an administrator) so the first administrator can be created from the Users page.
"""
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

import pymysql
from fastapi import Body, FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse

import automox
import cve
import cvewatch
import eol
import epss
import redhat
import msrc
import insights
import qualys
import kev
import relational
import rules
import work

VERSION = "4.68.2"
STATIC_DIR = Path(os.environ.get("STATIC_DIR", "/app/static"))
COOKIE = "portal_session"
SESSION_IDLE = timedelta(hours=12)
SESSION_MAX = timedelta(days=7)
LOCK_AFTER, LOCK_FOR = 5, timedelta(minutes=15)
MIN_PASSWORD = 10
RANK = {"viewer": 1, "editor": 2, "admin": 3}
# backup-file field -> collection
FIELD_MAP = {
    "assetRegister": "gov_asset_register", "reviewQueue": "gov_review_queue", "ownershipLedger": "gov_ownership_ledger",
    "platformInventory": "gov_platform_inventory", "vulnAssetSummary": "gov_vuln_asset_summary",
    "vulnServiceSummary": "gov_vuln_service_summary", "vulnCveSummary": "gov_vuln_cve_summary",
    "vulnDetails": "gov_vuln_details", "vulnMeta": "gov_vuln_meta", "riskAcceptances": "gov_risk_acceptances",
    "eolDates": "gov_eol_dates", "remediation": "gov_remediation", "remediationSettings": "gov_remediation_settings",
    "automoxLinks": "gov_automox_links", "statusSettings": "gov_status_settings", "statusHistory": "gov_status_history", "scanDates": "gov_scan_dates",
    "orgSettings": "gov_org_settings", "planForecast": "gov_plan_forecast", "cveWatch": "gov_cve_watch",
    "riskSettings": "gov_risk_settings", "riskHistory": "gov_risk_history",
    "assetNotes": "gov_asset_notes", "priorityModel": "gov_priority_model",
}
# collections whose edits are written to the change history, and the field that identifies a record
TRACKED = {"gov_asset_register": ("normalizedName", "normalizedName"), "gov_risk_acceptances": ("id", "asset"),
           "gov_remediation": ("id", "id")}

# The keys the front end uses; anything else is refused.
COLLECTIONS = {
    "gov_asset_register", "gov_review_queue", "gov_ownership_ledger", "gov_platform_inventory",
    "gov_vuln_asset_summary", "gov_vuln_service_summary", "gov_vuln_cve_summary", "gov_vuln_details",
    "gov_vuln_meta", "gov_risk_acceptances", "gov_eol_dates", "gov_remediation", "gov_remediation_settings",
    "gov_automox_links", "gov_status_settings", "gov_status_history", "gov_scan_dates", "gov_org_settings", "gov_plan_forecast",
    "gov_cve_watch", "gov_risk_settings", "gov_risk_history", "gov_asset_notes", "gov_priority_model",
}
# Saved one record at a time (/api/tasks, /api/notes), never as a whole collection (a stale page would wipe other people's work).
PER_RECORD = {"gov_remediation", "gov_asset_notes"}

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS collections (
        name VARCHAR(40) NOT NULL PRIMARY KEY,
        kind ENUM('array','object') NOT NULL,
        revision INT NOT NULL DEFAULT 0,
        updated_at DATETIME(3) NOT NULL,
        updated_by VARCHAR(100) NOT NULL DEFAULT ''
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS records (
        collection VARCHAR(40) NOT NULL,
        seq INT NOT NULL,
        doc LONGTEXT NOT NULL,
        PRIMARY KEY (collection, seq),
        CONSTRAINT records_json CHECK (JSON_VALID(doc))
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS detections (
        k VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
        asset VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
        qid VARCHAR(20) NOT NULL,
        sev TINYINT NOT NULL DEFAULT 0,
        qvs FLOAT NOT NULL DEFAULT 0,
        doc LONGTEXT NOT NULL,
        KEY idx_asset (asset),
        KEY idx_qid (qid)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS qids (
        qid VARCHAR(20) NOT NULL PRIMARY KEY,
        doc LONGTEXT NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS users (
        id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(60) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL UNIQUE,
        pw_hash VARCHAR(250) NOT NULL,
        role ENUM('viewer','editor','admin') NOT NULL DEFAULT 'editor',
        disabled TINYINT(1) NOT NULL DEFAULT 0,
        must_change TINYINT(1) NOT NULL DEFAULT 0,
        failed_attempts INT NOT NULL DEFAULT 0,
        locked_until DATETIME NULL,
        created_at DATETIME NOT NULL,
        last_login DATETIME NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token_hash CHAR(64) NOT NULL PRIMARY KEY,
        user_id INT NOT NULL,
        created_at DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        KEY idx_user (user_id),
        CONSTRAINT fk_session_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS change_log (
        id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
        at DATETIME(3) NOT NULL,
        user VARCHAR(100) NOT NULL,
        collection VARCHAR(40) NOT NULL,
        record_key VARCHAR(255) NOT NULL,
        action ENUM('add','change','remove','bulk') NOT NULL,
        changes LONGTEXT NULL,
        KEY idx_at (at),
        KEY idx_record (record_key)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
        at DATETIME(3) NOT NULL,
        user VARCHAR(100) NOT NULL,
        action VARCHAR(60) NOT NULL,
        detail VARCHAR(500) NOT NULL DEFAULT '',
        KEY idx_at (at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
]


def db_settings():
    return dict(
        host=os.environ.get("DB_HOST", "db"), port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "qualys"), password=os.environ.get("DB_PASSWORD", ""),
        database=os.environ.get("DB_NAME", "qualys"), charset="utf8mb4", autocommit=False,
    )


def connect(**extra):
    return pymysql.connect(**{**db_settings(), **extra})


@contextmanager
def conn_ctx(**extra):
    c = connect(**extra)
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()


def migrate(wait_seconds=90):
    deadline = time.time() + wait_seconds
    while True:
        try:
            with conn_ctx() as c, c.cursor() as cur:
                for stmt in SCHEMA + [automox.SCHEMA, qualys.SCHEMA, qualys.EV_SCHEMA, eol.SCHEMA, redhat.SCHEMA, msrc.SCHEMA, epss.SCHEMA, kev.SCHEMA, insights.SCHEMA]:
                    cur.execute(stmt)
            return
        except pymysql.err.OperationalError:
            if time.time() > deadline:
                raise
            time.sleep(2)


app = FastAPI(title="CyberView", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)


def rebuild_relational(why="start-up"):
    """Fill the relational tables from the old storage and check them (database stages 1-2). Only a verified rebuild
    lets the reads use them (v4.43); a failure is logged, the reads stay on the old storage, the portal carries on."""
    try:
        with conn_ctx() as c, c.cursor() as cur:
            fixed = relational.repair_ids(cur)          # v4.47.2: repeated risk-acceptance ids
            for coll, ch in fixed.items():
                print(f"[relational] {coll}: {len(ch)} repeated id(s) given their own: " + ", ".join(f"{o or '(none)'} -> {n}" for o, n in ch), flush=True)
                audit(cur, "server", "repair", f"{coll}: " + ", ".join(f"{o or '(none)'} -> {n}" for o, n in ch))
            meta = relational.rebuild(cur)
            res = relational.verify(cur)
        relational.READY = bool(res["ok"])
        relational.GEN += 1
        relational.LAST_ERROR = "" if res["ok"] else "check failed: " + "; ".join(x["name"] for x in res["checks"] if not x["ok"])
        print(f"[relational] rebuilt ({why}) in {meta['seconds']} s: {meta['counts']}; check {'OK' if res['ok'] else 'FAILED: ' + relational.LAST_ERROR}; reads from {'the relational tables' if relational.reads_on() else 'the old storage'}", flush=True)
        return meta, res
    except Exception as e:      # noqa: BLE001 - must never break the portal
        relational.READY = False
        relational.LAST_ERROR = f"rebuild failed: {e}"[:300]
        print(f"[relational] rebuild failed ({why}): {e}; reads stay on the old storage", flush=True)
        return None, {"ok": False, "checks": [{"name": "rebuild", "ok": False, "detail": str(e)[:300]}]}


def rel_sync(cur, fn, *args):
    """v4.43 (stage 2): repeat a write on the relational tables inside the same transaction. The old storage stays the
    master copy: if this ever fails, only these statements are undone (savepoint), the reads go back to the old storage
    until the next verified rebuild (restart, or an administrator's rebuild), and the save itself still succeeds."""
    if not relational.READY:
        return
    cur.execute("SAVEPOINT rel_sync")
    try:
        fn(cur, *args)
        cur.execute("RELEASE SAVEPOINT rel_sync")
        relational.GEN += 1
    except Exception as e:      # noqa: BLE001
        cur.execute("ROLLBACK TO SAVEPOINT rel_sync")
        relational.READY = False
        relational.LAST_ERROR = f"keeping in step failed ({getattr(fn, '__name__', fn)}): {e}"[:300]
        print(f"[relational] {relational.LAST_ERROR}; reads back on the old storage", flush=True)


@app.on_event("startup")
def _startup():
    migrate()
    try:
        with conn_ctx() as c, c.cursor() as cur:
            relational.create(cur)          # DDL on its own (it commits)
    except Exception as e:      # noqa: BLE001
        print(f"[relational] could not create the tables: {e}", flush=True)
    rebuild_relational()                    # before the first request, so reads start from verified tables
    automox.init(conn_ctx, audit)
    qualys.init(conn_ctx, audit)
    eol.init(conn_ctx, audit)
    redhat.init(conn_ctx, audit)
    msrc.init(conn_ctx)
    insights.init(conn_ctx, audit)
    epss.init(conn_ctx, audit)
    kev.init(conn_ctx, audit)
    threading.Thread(target=q_warm_loop, daemon=True).start()
    threading.Thread(target=_tev_backfill_loop, daemon=True, name="tev-backfill").start()     # v4.64     # v4.46: the saved model's lists ready before anyone asks


# ------------------------------------------------------------------ users, sessions, roles

_ip_fails = {}  # ip -> [timestamps]: a coarse brake on password guessing across many usernames


def hash_password(password, salt=None, iterations=600_000):
    salt = salt or os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"{iterations}:{salt.hex()}:{h.hex()}"


def check_password(stored, password):
    try:
        iterations, salt, want = stored.split(":")
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(got.hex(), want)
    except ValueError:
        return False


_DUMMY_HASH = hash_password("not-a-real-password")


def validate_new_password(username, password):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise HTTPException(400, f"Use a password of at least {MIN_PASSWORD} characters")
    if password.lower() == (username or "").lower():
        raise HTTPException(400, "The password must not be the user name")


def validate_username(name):
    import re
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._@-]{1,60}", name):
        raise HTTPException(400, "User names use letters, digits and . _ @ - (up to 60)")


def create_user(cur, username, password, role="editor", must_change=False):
    validate_username(username)
    validate_new_password(username, password)
    if role not in RANK:
        raise HTTPException(400, "Role must be viewer, editor or admin")
    cur.execute("SELECT 1 FROM users WHERE username=%s", (username,))
    if cur.fetchone():
        raise HTTPException(409, "That user name is already taken")
    cur.execute("INSERT INTO users (username, pw_hash, role, must_change, created_at) VALUES (%s,%s,%s,%s,NOW())",
                (username, hash_password(password), role, 1 if must_change else 0))
    return cur.lastrowid


def active_admins(cur, excluding=None):
    cur.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0" + (" AND username<>%s" if excluding else ""),
                (excluding,) if excluding else ())
    return cur.fetchone()[0]


def sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


def resolve_user(token):
    """Return the signed-in user for a session cookie, the setup-mode admin when there are no users, or None."""
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM users")
        if cur.fetchone()[0] == 0:
            return {"name": "anonymous", "role": "admin", "open": True, "mustChange": False}
        if not token:
            return None
        h = sha(token)
        cur.execute(
            "SELECT u.id, u.username, u.role, u.disabled, u.must_change, s.last_seen < NOW() - INTERVAL 1 MINUTE "
            "FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash=%s AND s.last_seen > NOW() - INTERVAL 12 HOUR AND s.created_at > NOW() - INTERVAL 7 DAY", (h,))
        row = cur.fetchone()
        if not row or row[3]:
            return None
        if row[5]:
            cur.execute("UPDATE sessions SET last_seen=NOW() WHERE token_hash=%s", (h,))
        return {"name": row[1], "role": row[2], "open": False, "mustChange": bool(row[4]), "id": row[0], "token": h}


def required_role(method, path):
    if path.startswith("/api/users") or path in ("/api/restore", "/api/audit"):
        return "admin"
    if method == "DELETE":
        return "admin"
    if method == "POST" and re.fullmatch(r"/api/tasks/[^/]+/evidence", path):
        return "viewer"           # v4.64 the assignee refreshes their own task's evidence (the handler checks who)
    if path in ("/api/whoami", "/api/logout", "/api/me/password") or method in ("GET", "HEAD"):
        return "viewer"
    return "editor"


OPEN_PATHS = {"/api/health", "/api/login"}
MUST_CHANGE_OK = {"/api/whoami", "/api/logout", "/api/me/password"}


def current_user(request: Request):
    u = getattr(request.state, "user", None)
    return u["name"] if u else "anonymous"


def login_page():
    return FileResponse(STATIC_DIR / "login.html", headers={"Cache-Control": "no-store"})


@app.middleware("http")
async def server_timing(request: Request, call_next):
    """v4.25: every API answer says how long the server took (Server-Timing), for the page's performance log."""
    t0 = time.perf_counter()
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Server-Timing"] = f"app;dur={(time.perf_counter() - t0) * 1000:.1f}"
    return response


@app.middleware("http")
async def authenticate(request: Request, call_next):
    path, method = request.url.path, request.method
    request.state.user = None
    if path in OPEN_PATHS:
        return await call_next(request)
    user = await run_in_threadpool(resolve_user, request.cookies.get(COOKIE))
    if user is None:
        if path.startswith("/api/"):
            return JSONResponse({"error": "login"}, status_code=401)
        return login_page()
    request.state.user = user
    if path.startswith("/api/"):
        if method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "portal":
            return JSONResponse({"error": "Missing X-Requested-With header"}, status_code=403)
        if user["mustChange"] and path not in MUST_CHANGE_OK:
            return JSONResponse({"error": "You must choose a new password first"}, status_code=403)
        if RANK[user["role"]] < RANK[required_role(method, path)]:
            return JSONResponse({"error": "Your role does not allow this"}, status_code=403)
    return await call_next(request)


def audit(cur, user, action, detail=""):
    cur.execute("INSERT INTO audit_log (at, user, action, detail) VALUES (NOW(3), %s, %s, %s)", (user, action, detail[:500]))


def set_session(response, request, user_id, cur):
    token = secrets.token_urlsafe(32)
    cur.execute("DELETE FROM sessions WHERE last_seen < NOW() - INTERVAL 7 DAY")
    cur.execute("INSERT INTO sessions (token_hash, user_id, created_at, last_seen) VALUES (%s,%s,NOW(),NOW())", (sha(token), user_id))
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=secure, path="/", max_age=int(SESSION_MAX.total_seconds()))


# ------------------------------------------------------------------ pages and sign-in

# v4.47: the new-look site is the front page; the classic site moves to /classic/. Old links keep working: /new/ goes to
# the front page and /?open=... (the classic site's fix and machine pages) goes to /classic/?open=...
def _with_query(path, request):
    q = request.url.query
    return path + ("?" + q if q else "")


@app.get("/")
def index(request: Request):
    if "open" in request.query_params:
        return RedirectResponse(_with_query("/classic/", request), status_code=307)
    return FileResponse(STATIC_DIR / "new" / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/app.js")
def app_js():
    """v4.39: the engine and classic pages, shared by both sites (classic/ and the front page)."""
    return FileResponse(STATIC_DIR / "app.js", media_type="text/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/new")
@app.get("/new/")
def new_redirect(request: Request):
    return RedirectResponse(_with_query("/", request), status_code=307)


@app.get("/prototype")
@app.get("/prototype/")
def prototype(request: Request):
    """v4.65.1: every signed-in user (was administrators only): the clickable prototype of the one-page Work list (made-up data, nothing saved)."""
    return FileResponse(STATIC_DIR / "prototype" / "worklist.html", headers={"Cache-Control": "no-cache"})


@app.get("/classic")
def classic_redirect(request: Request):
    return RedirectResponse(_with_query("/classic/", request), status_code=307)


@app.get("/classic/")
def classic_index():
    """v4.47: the classic site, one folder down; <base href="../"> keeps its addresses (app.js, api/...) at the site root."""
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8").replace("<head>", '<head>\n<base href="../">', 1)
    return Response(html, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})


@app.get("/api/admin/relational")
def relational_status(request: Request):
    """v4.42: what the last rebuild of the relational tables found (administrators)."""
    u = getattr(request.state, "user", None) or {}
    if u.get("role") != "admin" and not u.get("open"):
        return JSONResponse({"error": "Administrators only"}, status_code=403)
    with conn_ctx() as c, c.cursor() as cur:
        return relational.status(cur)


@app.post("/api/admin/relational/verify")
def relational_verify(request: Request):
    """v4.43: check, without rebuilding, that the relational tables still match the old storage after all the writes
    since the last rebuild (administrators). A failure switches the reads back to the old storage."""
    u = getattr(request.state, "user", None) or {}
    if u.get("role") != "admin" and not u.get("open"):
        return JSONResponse({"error": "Administrators only"}, status_code=403)
    with conn_ctx() as c, c.cursor() as cur:
        res = relational.verify(cur)
    if not res["ok"] and relational.READY:
        relational.READY = False
        relational.LAST_ERROR = "check failed: " + "; ".join(x["name"] for x in res["checks"] if not x["ok"])
    return {**res, "reads": "relational" if relational.reads_on() else "old storage"}


@app.post("/api/admin/relational/rebuild")
def relational_rebuild(request: Request):
    """v4.42: rebuild the relational tables from the current data now and check them (administrators)."""
    u = getattr(request.state, "user", None) or {}
    if u.get("role") != "admin" and not u.get("open"):
        return JSONResponse({"error": "Administrators only"}, status_code=403)
    meta, res = rebuild_relational("asked by " + current_user(request))
    with conn_ctx() as c, c.cursor() as cur:
        audit(cur, current_user(request), "relational-rebuild", "ok" if res.get("ok") else "FAILED")
    return {"build": meta, "verify": res}


# ------------------------------------------------------------------ v4.44 database stage 3: answers worked out on the server
# The CyberView status rules (rules.py, a port of the browser's) over the relational tables, so a page can ask for one
# team's numbers or work list instead of downloading every finding. Not used by the pages yet (stage 4).
# `at` (epoch ms) fixes the clock for the golden tests; normal callers leave it out.

_QCACHE = {"fkey": None, "F": None, "lkey": None, "L": None, "D": None, "akey": None, "A": None, "ann": {}, "base": {}, "plan": {}, "eval": {}}
_QLOCK = threading.Lock()
SETTINGS_COLLS = ("gov_status_settings", "gov_remediation_settings", "gov_org_settings", "gov_risk_settings", "gov_priority_model", "gov_automox_links", "gov_scan_dates")


def _q_keys(cur):
    """v4.46.2: what the answers depend on, read cheaply (no findings): a different value means the data changed.
    EPSS and KEV are compared by their content, not by when they were fetched, so a refresh that changes nothing changes
    nothing. Raises 503 when the server cannot answer."""
    if not relational.reads_on():
        raise HTTPException(503, "The relational tables are not in use (see /api/admin/relational): no server-side answers until a check passes")
    cur.execute("SELECT doc FROM kev_cve WHERE cve='meta:last'")
    k = cur.fetchone()
    if not k or not (json.loads(k[0]).get("count") or 0):
        # v4.45.1: without the CISA KEV list the server cannot tell which findings are known exploited, so its priorities
        # would be lower than the browser's. Say so; the new site then works the old way until the list arrives.
        raise HTTPException(503, "The server does not have the CISA KEV list yet (see /api/kev/status): no server-side answers until it does")
    cur.execute("SELECT COUNT(*), COALESCE(SUM(CRC32(doc)), 0) FROM epss_cve WHERE k LIKE 'CVE-%%'")
    e = tuple(int(x) for x in cur.fetchone())
    cur.execute("SELECT COUNT(*), COALESCE(SUM(CRC32(doc)), 0) FROM kev_cve WHERE cve LIKE 'CVE-%%'")
    kv = tuple(int(x) for x in cur.fetchone())
    cur.execute("SELECT name, revision FROM collections WHERE name IN (%s)" % ",".join(["%s"] * len(SETTINGS_COLLS)), SETTINGS_COLLS)
    revs = tuple(sorted(cur.fetchall()))
    ax = None
    if automox.configured():
        cur.execute("SELECT doc FROM automox WHERE kind='meta' AND k='last'")
        m = cur.fetchone()
        ax = m[0] if m else None
    return {"findings": relational.GEN_FINDINGS, "epss": e, "kev": kv, "light": relational.GEN_LIGHT, "settings": revs, "automox": ax}


KEY_WORDS = {"findings": "findings changed (a Qualys sync, import or clear)", "epss": "EPSS scores changed", "kev": "the CISA KEV list changed",
             "light": "machines or risk acceptances changed", "settings": "settings changed", "automox": "new Automox data"}


def _q_dataset(cur, keys):
    """The data for these keys (findings part re-read only when findings, EPSS or KEV changed). Never holds _QLOCK while reading."""
    fk, lk = (keys["findings"], keys["epss"], keys["kev"]), (keys["light"], keys["settings"])
    with _QLOCK:
        hit = _QCACHE.get("cur")
        if hit and hit[0] == keys:
            return hit[1]
    with _QBUILD:
        with _QLOCK:
            hit = _QCACHE.get("cur")
            if hit and hit[0] == keys:
                return hit[1]
            F = _QCACHE["F"] if _QCACHE["fkey"] == fk else None
            L = _QCACHE["L"] if _QCACHE["lkey"] == lk else None
        if F is None:
            cur.execute("SELECT cve, doc FROM kev_cve WHERE cve LIKE 'CVE-%%'")
            kvd = {c: json.loads(d) for c, d in cur.fetchall()}
            cur.execute("SELECT k, doc FROM epss_cve WHERE k LIKE 'CVE-%%'")
            ep = {kk: rules.num(json.loads(d).get("epss")) for kk, d in cur.fetchall()}
            F = rules.load_findings(cur, kev=set(kvd), epss=ep)
            F["kevAdded"] = {c: rules.to_ms(v.get("added")) for c, v in kvd.items()}
            F["kevInfo"] = kvd
            F["epssCve"] = ep                   # v4.48: per CVE, for CVE Lookup
        if L is None:
            L = rules.load_light(cur)
        D = {**L, **F}
        with _QLOCK:
            _QCACHE.update({"fkey": fk, "F": F, "lkey": lk, "L": L, "cur": (keys, D)})
        return D


def _q_data(cur):
    """The data for the current keys, read now if it changed (the stage 3 endpoints and the tests' exact clock)."""
    return _q_dataset(cur, _q_keys(cur))


def _q_ann(D, now):
    """annotate() for this clock minute (or the exact `at` a test asks for), cached with the data."""
    slot = now // 60000
    with _QLOCK:
        hit = _QCACHE["ann"].get(slot)
        if hit is None or hit[0] is not D:
            if len(_QCACHE["ann"]) > 4:
                _QCACHE["ann"].clear()
            hit = (D, rules.annotate(D, now))
            _QCACHE["ann"][slot] = hit
        return hit[1]


def _q_automox(cur, D, akey=None):
    """The Automox data (devices, waiting patches, policies) indexed, and each machine's device, or None without Automox."""
    if not automox.configured():
        return None
    if akey is None:
        cur.execute("SELECT doc FROM automox WHERE kind='meta' AND k='last'")
        m = cur.fetchone()
        akey = m[0] if m else None
    if not akey:
        return None
    with _QLOCK:
        hit = _QCACHE.get("A")
        if _QCACHE.get("akey") == (akey, id(D)) and hit is not None:
            return hit
    A = work.ax_index(json.loads(automox.data_json()))
    sfx = (D["org"].get("domainSuffixes") if isinstance(D["org"].get("domainSuffixes"), list) else [".local"])
    A["match"] = work.ax_match(A, [r for r in D["register"] if isinstance(r, dict)], D["links"], sfx)
    with _QLOCK:
        _QCACHE.update({"akey": (akey, id(D)), "A": A})
    return A


def _q_base(D, now, A):
    """Per finding, once per data change and clock minute: the stored finding with the server's answers, its facts for the
    models, and its Automox plan. In the browser's order (register order, then each machine's findings as stored)."""
    slot = now // 60000
    with _QLOCK:
        hit = _QCACHE["base"].get(slot)
        if hit is not None and hit[0] is D and hit[2] is A:        # v4.46: a new Automox sync makes a new plan too
            return hit[1]
    found, reg, ex = _q_ann(D, now)
    at = {r.get("normalizedName"): i for i, r in enumerate(D["register"]) if isinstance(r, dict)}
    crown = D["risk"].get("crownJewels") if isinstance(D["risk"].get("crownJewels"), list) else []
    rows = {}
    S = D["S"]
    end = now + (rules.num(D["statusStored"].get("patchPlanDays"), 0) or 7) * rules.DAY
    org = D["org"]
    So = {"teams": ["Infrastructure", "Corporate IT", "Network", "Security"], "mainTeam": "Infrastructure", **(org if isinstance(org.get("teams"), list) else {})}   # OrgSettings.BUILTIN + stored
    main = So.get("mainTeam") or (So["teams"][0] if So.get("teams") else None) or "Unknown"
    auto = {str(x).lower() for x in (D["statusStored"].get("automoxTeams") or [main])}
    for f in found:
        d = {**f["_doc"], **rules.public(f)}
        r = reg.get(d.get("asset"))
        q = D["qmap"].get(d["qid"]) or {}
        F = work.facts(d, r, q, crown, D["kevAdded"])
        plan = work.plan_classify(A, A["match"], d, r, end, q, str((r or {}).get("owner") or "").lower() in auto, now) if A else None
        rows[f["k"]] = (d, F, plan)
    base = {"rows": rows, "order": at, "reg": reg, "now": now}
    with _QLOCK:
        if len(_QCACHE["base"]) > 2:
            _QCACHE["base"].clear()
        _QCACHE["base"][slot] = (D, base, A)
    return base


def _q_model(D, model_json):
    if model_json:
        try:
            m = json.loads(model_json)
        except ValueError:
            raise HTTPException(400, "model must be JSON")
        return work.model_normal(m)
    return work.model_normal(D["model"])


def _q_items(D, base, team, now, M, official=True, asset=""):
    """(d, F, e, plan) for a team's counted findings under model M, in the browser's order."""
    found, _, _ = _q_ann(D, now)
    dets, _ = rules.scope(D, team, now, _q_ann(D, now), official=official)
    if asset:
        dets = [x for x in dets if x["asset"] == asset]
    order = base["order"]
    dets = sorted(dets, key=lambda x: order.get(x["asset"], 10 ** 9))
    go_live = rules.to_ms(D["S"].get("goLive"))
    out = []
    for x in dets:
        d, F, plan = base["rows"][x["k"]]
        out.append((d, F, work.evaluate(d, F, M, now, go_live), plan))
    return out


# v4.46 speed at ~190,000 findings. The live answers (the data, Automox, the per-finding facts and plan, the saved model's
# list for every team) are worked out together in the background and then swapped in. v4.46.2: when the data changes
# (an edit, a sync, new EPSS/KEV scores) pages are answered from the previous answers, marked `updating`, while the new
# ones are worked out; the page redraws itself when they are ready. Nobody waits for a rebuild except the very first one
# after start-up. A test's exact clock (`at`) is always worked out there and then.
# v4.47: the clock part (due dates, overdue, ages, Automox next runs) is worked out again once an hour and when the date
# changes (UTC, as the status rules count days), not every 5 minutes: at ~110,000 findings a rebuild takes ~10 s of the
# server's time, and pages opened during one are slower. Data changes are still worked out as soon as they settle.
CLOCK_MS = 60 * 60000


def _q_clock_due(then):
    now = rules.now_ms()
    return now - then > CLOCK_MS or rules.today_iso(now) != rules.today_iso(then)


_QBUILD = threading.Lock()            # one read of the data at a time
_QLIVE = threading.Lock()             # one rebuild of the live answers at a time
_QRES = {}                            # (base id, team, model, official, asset) -> result, newest last
_QREFRESH = {"busy": False, "last": 0.0, "secs": 0.0, "why": "", "at": ""}


# v4.46.3: bulk changes arrive in pieces (an EPSS download writes ~250 batches over minutes; applying a Qualys sync merges
# its findings in chunks). Rebuilding after each piece is wasted work, so for findings, EPSS, KEV and Automox the server
# waits until the data has stopped changing for SETTLE_S (and until a running EPSS download has finished). A person's
# edit (machines, risk acceptances, settings) is worked out at once. Pages are answered meanwhile, marked updating.
SETTLE_S = 20
_QSEEN = {"keys": None, "at": 0.0}
BULK_KEYS = ("findings", "epss", "kev", "automox")


def _q_due(old, new):
    """Whether to rebuild now for this change (else wait for the bulk change to settle)."""
    now = time.time()
    with _QLOCK:
        if _QSEEN["keys"] != new:
            _QSEEN.update({"keys": new, "at": now})
        settled = now - _QSEEN["at"] >= SETTLE_S
    if any(old.get(k) != new.get(k) for k in new if k not in BULK_KEYS):
        return True                                   # someone changed something: show it as soon as possible
    if epss._job.get("running"):
        return False                                  # the EPSS download is still writing scores
    return settled


def _q_why(old, new):
    return ", ".join(KEY_WORDS[k] for k in KEY_WORDS if old.get(k) != new.get(k)) or "the clock moved on"


def _q_clock_why(then):
    return "the date changed" if rules.today_iso(rules.now_ms()) != rules.today_iso(then) else "the hourly refresh of due dates"


def _q_build_live(reason):
    """Work out the answers for the data as it is now, ready for every team, then make them the live ones."""
    with _QLIVE:
        t0 = time.time()
        with conn_ctx() as c, c.cursor() as cur:
            keys = _q_keys(cur)
            with _QLOCK:
                live = _QCACHE.get("live")
            if live and live["keys"] == keys and not _q_clock_due(live["base"]["now"]):
                return live                                       # someone else just did it
            t = time.time(); D = _q_dataset(cur, keys); td = time.time() - t
            A = _q_automox(cur, D, keys["automox"])
        now = rules.now_ms()
        t = time.time(); _q_ann(D, now); tr = time.time() - t
        t = time.time(); base = _q_base(D, now, A); tb = time.time() - t
        t = time.time(); _q_warm(D, A, base); tw = time.time() - t     # the lists first, so the switch-over costs a page nothing
        live = {"keys": keys, "D": D, "A": A, "base": base}
        with _QLOCK:
            _QCACHE["live"] = live
            # keep only what the new answers use (memory at ~190k findings)
            _QCACHE["base"] = {k: v for k, v in _QCACHE["base"].items() if v[1] is base}
            _QCACHE["ann"] = {k: v for k, v in _QCACHE["ann"].items() if v[0] is D}
            for k in [k for k, v in _QRES.items() if v[0] is not base]:
                del _QRES[k]
        _cvewatch_after(D, A, now)
        secs = time.time() - t0
        _QREFRESH.update({"secs": round(secs, 1), "why": reason, "at": now_iso()})
        print(f"[q] answers ready in {secs:.1f} s because {reason} (data {td:.1f} s, status rules {tr:.1f} s, facts and Automox plan {tb:.1f} s, "
              f"team lists {tw:.1f} s; {len(base['rows'])} findings)", flush=True)
        return live


def _q_later(reason):
    """Rebuild in the background (once at a time); pages keep the previous answers meanwhile."""
    with _QLOCK:
        if _QREFRESH["busy"]:
            return
        _QREFRESH["busy"] = True

    def run():
        try:
            _q_build_live(reason)
        except HTTPException:
            pass
        except Exception as e:  # never fatal: the next request or the warm-up loop tries again
            print("[q] background rebuild failed:", e, flush=True)
        finally:
            _QREFRESH["busy"] = False
            _QREFRESH["last"] = time.time()
    threading.Thread(target=run, daemon=True).start()


def _q_ctx(cur, at):
    """now, D, A, base, updating. `updating` = these are the previous answers; newer ones are being worked out."""
    keys = _q_keys(cur)                       # 503 when the server cannot answer
    if at:
        D = _q_dataset(cur, keys)
        A = _q_automox(cur, D, keys["automox"])
        now = _q_now(at)
        return now, D, A, _q_base(D, now, A), False
    with _QLOCK:
        live = _QCACHE.get("live")
    if live is None:
        live = _q_build_live("the first request since start-up")       # nothing to show yet: this one waits, once
        return live["base"]["now"], live["D"], live["A"], live["base"], False
    if live["keys"] != keys:
        if _q_due(live["keys"], keys):
            _q_later(_q_why(live["keys"], keys))
        return live["base"]["now"], live["D"], live["A"], live["base"], True
    if _q_clock_due(live["base"]["now"]):
        _q_later(_q_clock_why(live["base"]["now"]))
    return live["base"]["now"], live["D"], live["A"], live["base"], False


def _q_result(D, A, base, team, now, M, official=True, asset=""):
    """A team's findings under model M, with the plan, worked out once and kept while the data and clock part stay the same."""
    key = (id(base), team, json.dumps(M, sort_keys=True), bool(official), asset)
    with _QLOCK:
        hit = _QRES.get(key)
        if hit is not None and hit[0] is base:
            _QRES[key] = _QRES.pop(key)
            return hit[1]
    items = _q_items(D, base, team, now, M, official=official, asset=asset)
    R = {"items": items, "trip": [(d, F, e) for d, F, e, pl in items], "plan": ({d["asset"] + "|" + d["qid"]: pl for d, F, e, pl in items if pl} if A else None), "groups": {}}
    with _QLOCK:
        _QRES[key] = (base, R)
        while len(_QRES) > 24:
            _QRES.pop(next(iter(_QRES)))
    return R


def _q_groups(D, R, now, fam):
    g = R["groups"].get(bool(fam))
    if g is None:
        g = work.groups(R["trip"], D["qmap"], R["plan"], now, fam=bool(fam))
        R["groups"][bool(fam)] = g
    return g


def _q_owner(D):
    """machine -> team, kept with the data set (it is rebuilt when the data changes)."""
    o = D.get("_owner")
    if o is None:
        o = D["_owner"] = {r.get("normalizedName"): r.get("owner") or "Unknown" for r in D["register"] if isinstance(r, dict)}
    return o


def _q_teams(D):
    org = D["org"]
    t = org.get("teams") if isinstance(org.get("teams"), list) else ["Infrastructure", "Corporate IT", "Network", "Security"]
    return ["ALL"] + [str(x) for x in t]


def _q_stats(R, now):
    """Home's pyramid, the change against the stored priorities, overdue findings and machines, once per result."""
    st = R.get("stats")
    if st is None:
        pyr = {str(n): [0, set()] for n in (1, 2, 3, 4)}
        up = down = od = 0
        for d, F, e in R["trip"]:
            pyr[str(e["p"])][0] += 1
            pyr[str(e["p"])][1].add(d["asset"])
            if d.get("p"):
                if e["p"] < d["p"]:
                    up += 1
                elif e["p"] > d["p"]:
                    down += 1
            if e["due"] and e["due"] < now:
                od += 1
        st = R["stats"] = {"pyramid": {k: [v[0], len(v[1])] for k, v in pyr.items()}, "compare": {"up": up, "down": down, "same": len(R["trip"]) - up - down},
                           "overdueFindings": od, "machines": len({d["asset"] for d, F, e in R["trip"]})}
    return st


def _q_warm(D, A, base):
    """The saved model's list for every team, with Home's figures, ready before anyone asks (v4.47: the figures too)."""
    M = work.model_normal(D["model"])
    for team in _q_teams(D):
        R = _q_result(D, A, base, team, base["now"], M)
        _q_groups(D, R, base["now"], True)
        _q_stats(R, base["now"])


def q_warm_loop():
    """Every 5 s: if the data changed (or the clock part is old), work out the new answers before a page asks."""
    time.sleep(3)
    while True:
        try:
            if relational.reads_on():
                with conn_ctx() as c, c.cursor() as cur:
                    keys = _q_keys(cur)
                with _QLOCK:
                    live = _QCACHE.get("live")
                if live is None:
                    _q_build_live("start-up")
                elif live["keys"] != keys:
                    if _q_due(live["keys"], keys):
                        _q_build_live(_q_why(live["keys"], keys))
                elif _q_clock_due(live["base"]["now"]):
                    _q_build_live(_q_clock_why(live["base"]["now"]))
        except HTTPException:
            pass                                # no KEV list yet, or the tables are not in use: nothing to answer
        except Exception as e:
            print("[q] warm-up failed:", e, flush=True)
        time.sleep(5)


def _q_now(at):
    try:
        return int(at) if at else rules.now_ms()
    except ValueError:
        raise HTTPException(400, "at must be epoch milliseconds")


# ---- v4.46: the new-look site's pages, worked out here (any model, fix families, the Automox plan); the browser only shows them
def _q_filter(rows, p, kev_only, overdue_only, q):
    if p not in ("", "ALL"):
        rows = [g for g in rows if g["p"] <= int(p)]
    if kev_only:
        rows = [g for g in rows if g["exploited"]]
    if overdue_only:
        rows = [g for g in rows if g["overdue"]]
    q = (q or "").strip().lower()
    if q:
        rows = [g for g in rows if q in g["title"].lower() or any(q in x for x in g["qids"]) or q in str(g["cve"]).lower()
                or any(q in str(n).lower() for n in g["machines"]) or any(q in m["title"].lower() for m in g.get("members") or [])
                or any(q in str(t["id"]).lower() for t in (g.get("trk") or {}).get("tasks") or [])]
    return rows


@app.get("/api/q/work")
def q_work(request: Request, team: str = "ALL", model: str = "", fam: int = 1, p: str = "ALL", kev: int = 0, overdue: int = 0, q: str = "", shown: int = 40, at: str = "", ungrouped: int = 0, f: str = "", mine: int = 0, tix: int = 0):
    """The Work list (and Home, the model page's pyramid): one row per fix for a team under a model, worst first.
    v4.56 f = the ▾ column filters as JSON {"p": ["P1"], "exploited": [...], "automox": [...], "due": [...]}; the answer
    carries each column's value counts (facets) for the ▾ lists."""
    try:
        fj = json.loads(f) if f else {}
        fj = fj if isinstance(fj, dict) else {}
    except ValueError:
        raise HTTPException(400, "f must be JSON, e.g. {\"p\": [\"P1\"]}")
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    M = _q_model(D, model)
    R = _q_result(D, A, base, team, now, M)
    trip = R["trip"]
    G = _q_groups(D, R, now, fam)
    tasks = _tasks_all()
    ti = work.task_index(tasks)                     # v4.65 who is fixing each row
    owner = _q_owner(D)
    for g in G:
        g["trk"] = work.track_of(g, ti)
        work.row_teams(g, owner)                    # v4.66 the Team column
    rows = G
    if tix:                                         # v4.66 the one-page Work list: tickets on no fix row, and closed ones, as rows
        used = {t["id"] for g in G for t in g["trk"]["tasks"]}
        rows = sorted(G + work.ticket_rows(tasks, used, team, owner, now), key=lambda g: (g["p"], -(1 if g["overdue"] > 0 else 0), -g["score"], -len(g["machines"])))
    rows = _q_filter(rows, p, kev, overdue, q)
    if mine:                                        # v4.65 Mine: rows with a ticket of mine on them
        me = current_user(request)
        rows = [g for g in rows if any(t["assignee"] == me for t in g["trk"]["tasks"])]
    rows, facets = work.col_filter(rows, fj, now, A is not None)
    who = None
    if A:
        who = {b: sum(g["ax"][b] for g in rows) for b in ("will", "blocked", "manual", "done")}
    st = _q_stats(R, now)
    out = {"team": team, "at": now, "preset": M["preset"], "automox": A is not None, "updating": upd,
           "counts": {str(n): sum(1 for g in G if g["p"] == n) for n in (1, 2, 3, 4)}, "overdueFixes": sum(1 for g in G if g["overdue"]),
           "totalFixes": len(G), "filtered": len(rows), "rows": [work.row_out(g) for g in rows[:max(0, min(shown, 2000))]],
           "whoFixes": who, "findings": len(trip), "facets": facets, **st}
    if ungrouped:
        out["rowsUngrouped"] = len(_q_groups(D, R, now, False))
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


def _q_find_group(cur, at, team, key, model, fam=1):
    now, D, A, base, upd = _q_ctx(cur, at)
    _QREFRESH["upd"] = upd
    M = _q_model(D, model)
    for t in ([team, "ALL"] if team != "ALL" else ["ALL"]):
        R = _q_result(D, A, base, t, now, M)
        for f in ((1, 0) if fam else (0,)):
            for g in _q_groups(D, R, now, f):
                if g["key"] == key or (not g.get("family") and key in g["qids"]):
                    qs = set(g["qids"])
                    return now, D, A, M, g, [x for x in R["items"] if x[0]["qid"] in qs]
    return now, D, A, M, None, []


@app.get("/api/q/fix")
def q_fix(key: str, team: str = "ALL", model: str = "", at: str = ""):
    """How to fix one row of the Work list: the fix (or family), its QID text, and each finding with its machine,
    priority under the model and what Automox will do."""
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, M, g, items = _q_find_group(cur, at, team, key, model)
    if not g:
        return {"found": False}
    rep = g["newest"]["qid"] if g.get("family") else g["qid"]
    q = D["qmap"].get(rep) or {}
    kv = None
    for cve in q.get("cves") or []:
        cid = str(cve.get("id") if isinstance(cve, dict) else cve).upper()
        if cid in D["kevInfo"]:
            kv = D["kevInfo"][cid]; break
    reg = {r.get("normalizedName"): r for r in D["register"] if isinstance(r, dict)}
    # v4.46: one row per machine (its most urgent finding, how many it has, every different Automox state), not per finding:
    # a common update can sit on thousands of findings, and the panel only needs the machines
    per = {}
    for d, F, e, pl in items:
        m = per.get(d["asset"])
        if m is None:
            r = reg.get(d["asset"]) or {}
            m = per[d["asset"]] = {"asset": d["asset"], "n": 0, "qids": set(), "age": 0, "first": d.get("first"), "best": None, "ax": {},
                                   "tier": F["tier"], "exposure": F["exposure"], "eol": F["eol"],
                                   "machine": {"originalName": r.get("originalName"), "owner": r.get("owner"), "service": r.get("service"), "os": r.get("os")}}
        m["n"] += 1
        m["qids"].add(d["qid"])
        rc = (d.get("_doc") or d).get("rec")
        if rc and not m.get("rec"):
            m["rec"] = rc                              # v4.62 only on an older Qualys record
        m["age"] = max(m["age"], d.get("age") or 0)
        if str(d.get("first") or "") < str(m["first"] or "~"):
            m["first"] = d.get("first")
        b = m["best"]
        if b is None or (e["p"], e["due"] or 0) < (b[1]["p"], b[1]["due"] or 0):
            m["best"] = (d, e, pl)
        if pl:
            m["ax"].setdefault(json.dumps([pl.get("b"), pl.get("why"), pl.get("when"), pl.get("pkgs")], sort_keys=True), pl)
    rows = []
    for m in per.values():
        d, e, pl = m.pop("best")
        rows.append({**m, "qid": d["qid"], "qids": sorted(m["qids"]), "p": e["p"], "word": e["word"], "score": e["score"], "why": e["why"], "pts": e["pts"], "due": e["due"],
                     "ax": pl, "axAll": list(m["ax"].values())})
    rows.sort(key=lambda x: (x["p"], x["due"] or 0, x["asset"]))
    out = {"found": True, "at": now, "updating": _QREFRESH.get("upd", False), "preset": M["preset"], "group": work.row_out(g), "qid": rep, "q": {k: q.get(k) for k in ("qid", "title", "sev", "cvss", "solution", "threat", "cves", "patchReleased", "published", "category", "patchable", "rti")},
           "kev": kv, "automox": A is not None, "findings": rows}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/q/machine")
def q_machine(name: str, model: str = "", at: str = "", fixed: int = -1):
    """Everything open on one machine (risk-accepted machines included), its Automox device and which sources see it.
    v4.55 (the machine investigation): fixed=N adds the findings Qualys marked Fixed in the last N days (0 = all), and the
    machine's risk acceptances and change history."""
    extra = {}
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
        if fixed >= 0:
            q, args = "SELECT doc FROM findings WHERE asset=%s AND UPPER(status)='FIXED'", [name]
            cur.execute(q, args)
            cut = now - fixed * 86400000 if fixed > 0 else None
            fx = []
            for (doc,) in cur.fetchall():
                d = json.loads(doc)
                t = rules.to_ms(d.get("last") or d.get("first"))
                if cut is not None and (t is None or t < cut):
                    continue
                qq = D["qmap"].get(str(d.get("qid"))) or {}
                fx.append({"qid": str(d.get("qid")), "title": qq.get("title") or "", "sev": d.get("sev"), "port": d.get("port") or "", "first": d.get("first") or "", "last": d.get("last") or "",
                           "cves": (d.get("cves") or [])[:5]})
            fx.sort(key=lambda x: x["last"], reverse=True)
            cur.execute("SELECT at, user, collection, action, changes FROM change_log WHERE record_key=%s ORDER BY id DESC LIMIT 300", (name,))
            hist = [{"at": a_.isoformat(), "user": u, "collection": co, "action": ac, "changes": json.loads(ch) if ch else None} for a_, u, co, ac, ch in cur.fetchall()]
            extra = {"fixed": fx[:2000], "fixedTotal": len(fx), "fixedDays": fixed, "history": hist,
                     "acceptances": [x for x in (D.get("acceptances") or []) if isinstance(x, dict) and x.get("asset") == name]}
    M = _q_model(D, model)
    items = _q_items(D, base, "ALL", now, M, official=False, asset=name)
    plan = {d["asset"] + "|" + d["qid"]: pl for d, F, e, pl in items if pl} if A else None
    G = work.groups([(d, F, e) for d, F, e, pl in items], D["qmap"], plan, now, fam=True)
    # v4.62 findings held only by an older Qualys record of this machine: {qid: {t, scan, ip}}
    extra["oldRecs"] = {d["qid"]: (d.get("_doc") or d)["rec"] for d, F, e, pl in items if (d.get("_doc") or d).get("rec")}
    r = next((x for x in D["register"] if isinstance(x, dict) and x.get("normalizedName") == name), {"normalizedName": name})
    dev = None
    if A:
        x = A["match"].get(name) or {}
        dv = x.get("dev")
        if dv:
            pend = A["pendBy"].get(str(dv.get("id"))) or []
            dev = {"lastSeen": dv.get("lastSeen"), "pending": len(pend), "names": [p.get("n", "") + (" " + p.get("v") if p.get("v") else "") for p in pend[:10]],
                   "needsReboot": bool(dv.get("needsReboot")), "compliant": dv.get("compliant"),
                   "all": [{"n": p.get("n", ""), "v": p.get("v") or "", "sev": p.get("sev") or "", "cves": len(p.get("cves") or []), "kev": bool(p.get("kev")), "reboot": bool(p.get("reboot")),
                            "ignored": bool(p.get("ignored")), "deferred": p.get("deferred") or ""} for p in pend[:500]] if fixed >= 0 else None,
                   "os": dv.get("os") or "", "name": dv.get("name") or "", "how": x.get("how") or ""}
        dev = dev or {"none": x.get("how") or "no agent"}
    org = D["org"]
    So = {"teams": ["Infrastructure", "Corporate IT", "Network", "Security"], "mainTeam": "Infrastructure", **(org if isinstance(org.get("teams"), list) else {})}
    auto = {str(t).lower() for t in (D["statusStored"].get("automoxTeams") or [So.get("mainTeam") or (So["teams"][0] if So.get("teams") else "Unknown")])}
    seen = work.missing_for(r, D["scans"], A, A["match"] if A else {}, D["statusStored"], auto, now)
    out = {"at": now, "updating": upd, "preset": M["preset"], "machine": r, "findings": len(items), "rows": [work.row_out(g) for g in G], "automox": A is not None, "device": dev, "seen": seen, **extra}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


_EOL_TITLE = re.compile(r"^EOL/Obsolete", re.I)


def _plain(t):
    """The page's plain(): HTML tags out, entities read, spaces tidied."""
    t = re.sub(r"<\s*(p|br)\s*/?>", "\n", str(t or ""), flags=re.I)
    t = html.unescape(re.sub(r"<[^>]+>", "", t))
    return re.sub(r"\n\s*\n+", "\n", re.sub(r"[ \t]+", " ", t)).strip()


@app.get("/api/q/eol")
def q_eol(team: str = "ALL", at: str = ""):
    """v4.59 the End of Life report's software part (the classic End of Life page, section 3): open findings of QIDs titled
    "EOL/Obsolete ..." on the team's live machines, risk-accepted machines left out (counted in `hidden`), as the classic page
    works it out from the findings. The OS part needs no findings: the page works it out from the register and the dates."""
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    found, reg, ex = _q_ann(D, now)
    live = [r for r in D["register"] if isinstance(r, dict) and r.get("status") != "Retired" and (team == "ALL" or r.get("owner") == team)]
    acc = {r.get("normalizedName") for r in live if rules.machine_accepted(r, ex)}
    names = {r.get("normalizedName") for r in live} - acc
    by = {}
    for d in found:
        q = D["qmap"].get(d["qid"]) or {}
        if d["asset"] in names and _EOL_TITLE.match(str(q.get("title") or "")):
            by.setdefault(d["qid"], set()).add(d["asset"])
    sw = []
    for qid, assets in by.items():
        t = str((D["qmap"].get(qid) or {}).get("title") or "")
        sw.append({"qid": qid, "title": re.sub(r"\s+Detected$", "", re.sub(r"^EOL/Obsolete (Software|Operating System):\s*", "", _plain(t), flags=re.I), flags=re.I),
                   "os": bool(re.search("Operating System", t, re.I)), "assets": sorted(assets)})
    sw.sort(key=lambda x: (-len(x["assets"]), x["title"].lower()))
    out = {"at": now, "updating": upd, "team": team, "sw": sw, "hidden": len(acc), "accepted": sorted(acc)}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


def _evd_save(by, at_ms, purge=()):
    """v4.64 keep evidence: by = {machine: {host, scan, d}}. purge = [(machine or None, qids or None)] that were asked in
    full: kept rows for them that this answer no longer has are dropped (no longer open in Qualys)."""
    docs = qualys.ev_docs(by, at_ms)
    with conn_ctx() as c, c.cursor() as cur:
        for x in docs:
            cur.execute("REPLACE INTO qx_evidence (machine, qid, at, doc) VALUES (%s,%s,%s,%s)", (x["m"][:255], x["q"][:20], x["at"], json.dumps(x, separators=(",", ":"), ensure_ascii=False)))
        keep = {(x["m"], x["q"]) for x in docs}
        for m, qs in purge:
            if m and qs:
                cur.execute("SELECT machine, qid FROM qx_evidence WHERE machine=%s AND qid IN (" + ",".join(["%s"] * len(qs)) + ")", (m, *qs))
            elif m:
                cur.execute("SELECT machine, qid FROM qx_evidence WHERE machine=%s", (m,))
            elif qs:
                cur.execute("SELECT machine, qid FROM qx_evidence WHERE qid IN (" + ",".join(["%s"] * len(qs)) + ")", tuple(qs))
            else:
                continue
            for mm, qq in cur.fetchall():
                if (mm, qq) not in keep:
                    cur.execute("DELETE FROM qx_evidence WHERE machine=%s AND qid=%s", (mm, qq))
    return docs


def _evd_load(machines=None, qids=None):
    """Kept evidence docs for these machines and/or QIDs."""
    w, a = [], []
    if machines is not None:
        machines = list(machines)[:5000]
        if not machines:
            return []
        w.append("machine IN (" + ",".join(["%s"] * len(machines)) + ")"); a += machines
    if qids is not None:
        qids = [str(q) for q in qids][:200]
        if not qids:
            return []
        w.append("qid IN (" + ",".join(["%s"] * len(qids)) + ")"); a += qids
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT doc FROM qx_evidence" + (" WHERE " + " AND ".join(w) if w else ""), tuple(a))
        return [json.loads(d) for (d,) in cur.fetchall()]


def _open_pairs(D, now):
    """(machine, qid) of every open finding now: kept evidence for anything else is not shown."""
    found, reg, ex = _q_ann(D, now)
    return {(d["asset"], str(d["qid"])) for d in found}


def _ev_ctx():
    """(D, open pairs) for kept evidence; (None, None) while the server cannot work the findings out yet (no KEV list,
    say): then everything kept is shown unfiltered rather than nothing."""
    try:
        with conn_ctx() as c, c.cursor() as cur:
            now, D, A, base, upd = _q_ctx(cur, "")
        return D, _open_pairs(D, now)
    except HTTPException:
        return None, None


def _ev_match(D, hosts):
    sfx = (D["org"].get("domainSuffixes") if isinstance(D["org"].get("domainSuffixes"), list) else [".local"])
    return qualys.match_hosts([r for r in D["register"] if isinstance(r, dict)], hosts, lambda n: work.norm_name(n, sfx))


@app.get("/api/q/evidence")
def q_evidence(request: Request, machine: str = "", qids: str = "", team: str = "ALL", refresh: int = 0, stored: int = 0):
    """v4.60 What Qualys found for each open finding (its RESULTS text), asked of Qualys when someone looks: for one machine
    (every open finding on it) or one fix (its QIDs on every machine of the team). Read-only. v4.64: every answer is kept
    (qx_evidence) and stored=1 gives what is kept, without asking Qualys."""
    if stored:
        want_q = [q for q in re.split(r"[\s,]+", qids) if q.isdigit()][:200]
        D, opn = _ev_ctx()
        if machine:
            docs = _evd_load(machines=[machine], qids=want_q or None)
        elif want_q:
            docs = _evd_load(qids=want_q)
            if team != "ALL" and D:
                ok = {r.get("normalizedName") for r in D["register"] if isinstance(r, dict) and r.get("owner") == team}
                docs = [x for x in docs if x["m"] in ok]
        else:
            return JSONResponse({"error": "Say which machine or which QIDs", "kind": "data"}, status_code=400)
        by = qualys.ev_by(docs, opn)
        out = {"at": max([x["at"] for x in by.values()] or [0]), "stored": True, "cached": True, "more": False, "machine": machine, "qids": want_q,
               "by": by, "unmatched": 0, "configured": qualys.configured()}
        return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})
    if not qualys.configured():
        return JSONResponse({"error": "The Qualys connection is not set up on this server, so evidence cannot be asked for.", "kind": "setup"}, status_code=503)
    try:
        idx = qualys.host_index()
    except Exception:
        idx = []
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, "")
    m = _ev_match(D, idx)
    want_q = [q for q in re.split(r"[\s,]+", qids) if q.isdigit()][:50]
    if machine:
        hids = [h for h, n in m.items() if n == machine]
        if not hids:
            return JSONResponse({"error": "This machine is not in the last Qualys sync, so there is no evidence to ask for.", "kind": "nohost"}, status_code=404)
        args = {"host_ids": hids, "qids": want_q or None}
    elif want_q:
        args = {"qids": want_q}
    else:
        return JSONResponse({"error": "Say which machine or which QIDs", "kind": "data"}, status_code=400)
    try:
        res, at, cached, more = qualys.evidence(refresh=bool(refresh), **args)
    except qualys.QxError as e:
        return JSONResponse({"error": str(e), "kind": e.kind}, status_code=503 if e.kind == "setup" else 429 if e.kind == "rate" else 502)
    if not cached:                 # v4.64 keep it for everyone (and drop what Qualys no longer lists, when the answer is whole)
        allby = {}
        for hid, x in res.items():
            n = m.get(hid)
            if n:
                e = allby.setdefault(n, {"host": hid, "scan": x["scan"], "d": {}})
                for q, rows in x["d"].items():
                    e["d"].setdefault(q, []).extend(rows)
        try:
            _evd_save(allby, at * 1000, [] if more else [(machine, want_q or None)] if machine else [(None, want_q)])
        except Exception as e:
            print(f"[evidence] could not keep it: {e}", flush=True)
    team_ok = None if team == "ALL" else {r.get("normalizedName") for r in D["register"] if isinstance(r, dict) and r.get("owner") == team}
    by = {}
    for hid, x in res.items():
        n = m.get(hid)
        if not n or (team_ok is not None and not machine and n not in team_ok):
            continue
        e = by.setdefault(n, {"host": hid, "scan": x["scan"], "d": {}})
        for q, rows in x["d"].items():
            e["d"].setdefault(q, []).extend(rows)
    if not cached:
        try:
            with conn_ctx() as c, c.cursor() as cur:
                audit(cur, current_user(request), "qualys-evidence", machine or ("QID " + ",".join(want_q)))
        except Exception:
            pass
    out = {"at": int(at * 1000), "cached": cached, "more": more, "machine": machine, "qids": want_q, "by": by,
           "unmatched": sum(1 for h in res if h not in m)}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ v4.61 Red Hat Insights (read-only)

@app.get("/api/insights/status")
def insights_status():
    """Whether Insights is set up, the running sync and the last result. Never the token."""
    return insights.status()


@app.post("/api/insights/sync")
def insights_sync(request: Request):
    try:
        started = insights.start(current_user(request))
    except insights.RhError as e:
        return JSONResponse({"error": str(e), "kind": e.kind}, status_code=400)
    if not started:
        return JSONResponse({"error": "A sync is already running", "job": insights.status()["job"]}, status_code=409)
    return JSONResponse({"started": True}, status_code=202)


@app.post("/api/insights/load")
def insights_load(request: Request, body: dict = Body(...)):
    """v4.61 Load Insights systems by hand (administrators; Insights must be set up): the golden tests, or a server that
    cannot reach Red Hat. {"systems": [...]} in the stored shape (insights.norm_host + adv + cves)."""
    u = getattr(request.state, "user", None) or {}
    if u.get("role") != "admin" and not u.get("open"):
        return JSONResponse({"error": "Administrators only"}, status_code=403)
    if not insights.configured():
        return JSONResponse({"error": "Red Hat Insights is not set up on this server"}, status_code=400)
    systems = [x for x in body.get("systems") or [] if isinstance(x, dict) and x.get("id")]
    for x in systems:
        x.setdefault("adv", []); x.setdefault("cves", []); x.setdefault("ips", [])
    meta = {"at": insights.now_iso(), "by": current_user(request), "systems": len(systems), "advisories": sum(len(x["adv"]) for x in systems),
            "cves": sum(len(x["cves"]) for x in systems), "warnings": [], "loadedByHand": True}
    with conn_ctx() as c, c.cursor() as cur:
        insights.store(cur, systems, meta)
        audit(cur, current_user(request), "insights-load", f"{len(systems)} systems")
    return meta


_RH = {"key": None}


def _rh_ctx(D, found, qmap):
    """The stored systems, machine -> system, and each machine's open Qualys CVEs; kept until the data or a sync changes."""
    systems, last = insights.systems()
    key = ((last or {}).get("at"), (last or {}).get("gen"), id(D), id(found))
    if _RH["key"] == key:
        return _RH
    sfx = (D["org"].get("domainSuffixes") if isinstance(D["org"].get("domainSuffixes"), list) else [".local"])
    reg = [r for r in D["register"] if isinstance(r, dict) and r.get("status") != "Retired"]
    qc = {}
    for d in found:
        for c in (qmap.get(d["qid"]) or {}).get("cves") or []:
            qc.setdefault(d["asset"], set()).add(str(c.get("id") if isinstance(c, dict) else c).upper())
    _RH.update(key=key, last=last, reg=reg, m=insights.match(reg, systems, lambda n: work.norm_name(n, sfx)), qc=qc, n=len(systems))
    return _RH


def _rh_row(r, s, qc, now):
    word, ok = insights.checkin_state(s, now)
    cmp_ = insights.compare(qc, s) if s else {"both": [], "qOnly": sorted(qc), "iOnly": []}
    adv = (s or {}).get("adv") or []
    return {"name": r.get("normalizedName"), "label": r.get("originalName") or r.get("normalizedName"), "team": r.get("owner") or "Unknown",
            "os": r.get("os") or "",
            "service": r.get("service") or "Unclassified", "in": bool(s), "checkin": word, "ok": ok, "seen": (s or {}).get("seen", ""),
            "insightsOs": (s or {}).get("os", ""), "rhsa": sum(1 for a in adv if a["id"].startswith("RHSA")),
            "rhsaCrit": sum(1 for a in adv if a["id"].startswith("RHSA") and a["sev"] in ("Critical", "Important")),
            "reboot": any(a["reboot"] for a in adv), "iCves": len((s or {}).get("cves") or []), "iKev": sum(1 for c in (s or {}).get("cves") or [] if c["kev"]),
            "qCves": len(qc), "both": len(cmp_["both"]), "qOnly": len(cmp_["qOnly"]), "iOnly": len(cmp_["iOnly"])}


@app.get("/api/q/insights")
def q_insights(machine: str = "", team: str = "ALL", at: str = ""):
    """v4.61 One machine (machine=) with its advisories, CVEs and the comparison with Qualys; or every RHEL machine of the
    team (the report: registered in Insights?, checked in?, advisories, Qualys vs Insights counts)."""
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    found, reg, ex = _q_ann(D, now)
    R = _rh_ctx(D, found, D["qmap"])
    head = {"at": now, "configured": insights.configured(), "last": R["last"], "systems": R["n"]}
    if machine:
        r = next((x for x in R["reg"] if x.get("normalizedName") == machine), {"normalizedName": machine})
        s = R["m"].get(machine)
        qc = R["qc"].get(machine, set())
        out = {**head, "machine": machine, "rhel": insights.is_rhel(r.get("os")) or bool(s), "row": _rh_row(r, s, qc, now),
               "system": {k: s[k] for k in ("id", "fqdn", "name", "ips", "seen", "stale", "staleWarn", "os", "patch", "vuln") if k in s} if s else None,
               "adv": (s or {}).get("adv") or [], "cves": (s or {}).get("cves") or [], "compare": insights.compare(qc, s) if s else None}
    else:
        rows = []
        for r in R["reg"]:
            if team != "ALL" and r.get("owner") != team:
                continue
            s = R["m"].get(r.get("normalizedName"))
            if not (insights.is_rhel(r.get("os")) or s):
                continue
            rows.append(_rh_row(r, s, R["qc"].get(r.get("normalizedName"), set()), now))
        matched = set(R["m"])
        out = {**head, "team": team, "rows": rows, "unmatched": [{"fqdn": s["fqdn"], "name": s["name"], "seen": s["seen"], "os": s["os"]}
                                                                 for s in insights.systems()[0] if not any(R["m"].get(n) is s for n in matched)][:500]}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/q/insights/fix")
def q_insights_fix(cves: str = "", at: str = ""):
    """v4.61 For a fix's CVEs: on each RHEL machine Insights knows, the Red Hat advisories that fix them (with severity,
    reboot and the CVEs each covers), so the page can say dnf update --advisory=..."""
    want = {c.upper() for c in re.split(r"[\s,]+", cves) if re.fullmatch(r"CVE-\d{4}-\d{4,}", c, re.I)}
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    found, reg, ex = _q_ann(D, now)
    R = _rh_ctx(D, found, D["qmap"])
    by = {}
    for name, s in R["m"].items():
        hits = [c for c in s.get("cves") or [] if c["id"] in want]
        if not hits:
            continue
        adv = {a["id"]: a for a in s.get("adv") or []}
        advs = {}
        for c in hits:
            for a in c["adv"]:
                x = advs.setdefault(a, {"id": a, "cves": [], **{k: adv.get(a, {}).get(k) for k in ("sev", "reboot", "syn", "type")}})
                x["cves"].append(c["id"])
        by[name] = {"advs": sorted(advs.values(), key=lambda x: x["id"]), "cves": [c["id"] for c in hits], "noAdv": [c["id"] for c in hits if not c["adv"]],
                    "seen": s.get("seen", "")}
    out = {"at": now, "configured": insights.configured(), "last": R["last"], "cves": sorted(want), "by": by}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/q/qxrecords")
def q_qxrecords():
    """v4.62 Machines with several Qualys host records in the last sync, each record with its kind, IP, last scan, open
    findings and what CyberView does with it (current; older: still counted, findings marked; left-over agent: not
    counted). Matched by Qualys asset id, then name, then a unique IP (as the evidence look-up)."""
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, "")
        last = qualys._meta(cur, "last")
        if not last:
            return {"at": now, "last": None, "machines": [], "deadDays": qualys.DEAD_DAYS, "oldDays": qualys.OLD_DAYS}
        cur.execute("SELECT doc FROM qualys WHERE kind='pkg' AND k LIKE %s ORDER BY k", (last["syncId"] + ":%",))
        hosts = [h for (doc,) in cur.fetchall() for h in json.loads(doc)]
    m = _ev_match(D, [{"id": str(h.get("id")), "a": str(h.get("a") or ""), "n": h.get("n") or h.get("dns") or h.get("nb") or "", "ip": h.get("ip") or ""} for h in hosts])
    by = {}
    for h in hosts:
        n = m.get(str(h.get("id")))
        if n:
            by.setdefault(n, []).append(h)
    reg = {r.get("normalizedName"): r for r in D["register"] if isinstance(r, dict)}
    out = []
    for n, hs in by.items():
        if len(hs) < 2:
            continue
        rr = qualys.record_rules([{"n": n, "track": h.get("track"), "scan": h.get("scan")} for h in hs])
        recs = [{"id": str(h.get("id")), "track": h.get("track") or "?", "ip": h.get("ip") or "", "name": h.get("n") or "", "scan": h.get("scan") or "",
                 "open": sum(1 for x in h.get("d") or [] if x[3] != "FIXED"), "state": "dead" if R["dead"] else "old" if R["old"] else "current"} for h, R in zip(hs, rr)]
        recs.sort(key=lambda x: x["scan"], reverse=True)
        r = reg.get(n) or {}
        out.append({"name": n, "label": r.get("originalName") or n, "team": r.get("owner") or "Unknown", "records": recs})
    out.sort(key=lambda x: (-sum(1 for y in x["records"] if y["state"] != "current"), x["name"]))
    return Response(json.dumps({"at": now, "last": {"syncId": last["syncId"], "at": last.get("at")}, "deadDays": qualys.DEAD_DAYS, "oldDays": qualys.OLD_DAYS, "machines": out},
                               separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/q/cve")
def q_cve(ids: str, team: str = "ALL", model: str = "", at: str = "", rows: int = 1):
    """v4.48 CVE Lookup: every machine with these CVEs open (risk-accepted ones counted, not listed) and what Automox will do,
    worked out as the classic site's CVE page does (cve.lookup). rows=0: the counts only."""
    want = cve.cve_ids(ids)
    if not want:
        raise HTTPException(400, "no CVE number in ids (e.g. CVE-2024-6387)")
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    M = _q_model(D, model)
    C = cve.lookup(D, A, _q_ann(D, now), want, team, now, base, M)
    ep = D.get("epssCve") or {}
    out = {**{k: v for k, v in C.items() if k not in ("list", "hiddenSet")}, "at": now, "updating": upd, "preset": M["preset"], "machines": len(C["list"]),
           "states": {b: sum(1 for x in C["list"] if x["state"]["b"] == b) for b in cve.STATE_ORDER},
           "epss": {c: ep[c] for c in want if c in ep}, "list": [cve.row_out(x) for x in C["list"]] if rows else []}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


# ---- v4.49 Watched CVEs: the server keeps the pins (server/cvewatch.py); pages read them here and ask it to pin, close or reopen
def _cvewatch_after(D, A, now):
    """After new answers: every watched CVE gets its point and the machines that changed. Never stops the answers."""
    try:
        with conn_ctx() as c, c.cursor() as cur:
            n = cvewatch.snapshot(cur, D, A, _q_ann(D, now), now)
        if n:
            print(f"[cvewatch] {n} watched CVE(s) updated", flush=True)
    except Exception as e:
        print("[cvewatch] could not update the watched CVEs:", e, flush=True)


def _cvewatch_ctx(cur):
    """(now, D, A, ann) for a pin's first point, or None when the server cannot answer yet (the next data change adds it)."""
    try:
        now, D, A, base, upd = _q_ctx(cur, "")
        return now, D, A, _q_ann(D, now)
    except HTTPException:
        return None


@app.get("/api/cvewatch")
def cvewatch_get():
    """The pins as stored (the classic site refreshes its copy with this; only the server writes them from v4.49)."""
    with conn_ctx() as c, c.cursor() as cur:
        rev, doc = cvewatch.load(cur)
    return {"revision": rev, "doc": doc}


@app.get("/api/q/cvewatch")
def q_cvewatch(team: str = "ALL", at: str = ""):
    """The watched CVEs for a team: each open pin with its count now, the change since pinned, what Automox will do, the
    target date in words, the trend, and machine by machine what was fixed (and when) or is new since it was pinned."""
    with conn_ctx() as c, c.cursor() as cur:
        rev, doc = cvewatch.load(cur)
        now, D, A, base, upd = _q_ctx(cur, at)
    ann = _q_ann(D, now)
    reg = {r.get("normalizedName"): r for r in D["register"] if isinstance(r, dict)}
    pins, closed = [], []
    for p in doc["pins"]:
        if not p.get("cve"):
            continue
        if cvewatch.is_open(p):
            C = cve.lookup(D, A, ann, [p["cve"]], team, now)
            pins.append({**{k: p.get(k) for k in ("cve", "note", "target", "by", "at", "clearSince")}, "title": C["qinfo"][0]["title"] if C["qinfo"] else "",
                         "kev": C["kev"].get(p["cve"]), "n": len(C["list"]), "states": {b: sum(1 for x in C["list"] if x["state"]["b"] == b) for b in cve.STATE_ORDER},
                         "ax": C["ax"], "first": cvewatch.count((p.get("hist") or [None])[0], team), "trend": cvewatch.trend(p, team),
                         "status": cvewatch.status(p, C, now), "progress": cvewatch.progress(p, C, reg, team), "points": len(p.get("hist") or []),
                         "lastWhen": max([x["state"].get("when") or 0 for x in C["list"] if x["state"]["b"] == "will"] or [0])})
        else:
            closed.append({**{k: p.get(k) for k in ("cve", "note", "at", "closedAt", "closedBy", "closeWhy")}, "trend": cvewatch.trend(p, "ALL", 4)})
    closed.sort(key=lambda x: str(x.get("closedAt") or ""), reverse=True)
    out = {"at": now, "updating": upd, "team": team, "revision": rev, "pins": pins, "closed": closed[:50], "closedCount": len(closed), "clearDays": cvewatch.CLEAR_DAYS}
    return Response(json.dumps(out, separators=(",", ":"), ensure_ascii=False), media_type="application/json", headers={"Cache-Control": "no-store"})


def _cvewatch_write(request, change):
    """Lock the pins, apply change(doc, user, ctx) -> what to say, save. Returns {ok, revision, doc, said}."""
    user = current_user(request)
    with conn_ctx() as c, c.cursor() as cur:
        ctx = _cvewatch_ctx(cur)
        rev, doc = cvewatch.load(cur, lock=True)
        said = change(doc, user, ctx)
        rev = cvewatch.save(cur, rev, doc, user)
        audit(cur, user, "cve watch", said)
    return {"ok": True, "revision": rev, "doc": doc, "said": said}


def _cve_one(body):
    ids = cve.cve_ids((body or {}).get("cve"))
    if len(ids) != 1:
        raise HTTPException(400, "give one CVE number, e.g. CVE-2024-6387")
    return ids[0]


@app.post("/api/cvewatch/pin")
def cvewatch_pin(request: Request, body: dict = Body(...)):
    """Watch a CVE (or change a watched one's note and target date). Its first point and machines are recorded now."""
    cid = _cve_one(body)
    note, target = str(body.get("note") or "").strip()[:200], str(body.get("target") or "").strip()[:10]
    if target and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", target):
        raise HTTPException(400, "target must be a date (YYYY-MM-DD)")

    def change(doc, user, ctx):
        p = cvewatch.find_open(doc, cid)
        if p:
            p.update({"note": note, "target": target})
            return f"{cid}: note and target saved"
        now = ctx[0] if ctx else rules.now_ms()
        p = {"cve": cid, "note": note, "target": target, "by": user, "at": cvewatch.iso(now), "hist": []}
        doc["pins"].append(p)
        if ctx:
            now, D, A, ann = ctx
            live = {r.get("normalizedName") for r in D["register"] if isinstance(r, dict) and r.get("status") != "Retired"}
            cvewatch.point(p, cve.lookup(D, A, ann, [cid], "ALL", now), now, "pin", live)
        return f"{cid} pinned" + (f" ({note})" if note else "")
    return _cvewatch_write(request, change)


@app.post("/api/cvewatch/close")
def cvewatch_close(request: Request, body: dict = Body(...)):
    cid = _cve_one(body)
    why = str(body.get("why") or "").strip()[:200] or "stopped by hand"

    def change(doc, user, ctx):
        p = cvewatch.find_open(doc, cid)
        if not p:
            raise HTTPException(404, f"{cid} is not being watched")
        p.update({"closedAt": cvewatch.iso(rules.now_ms()), "closedBy": user, "closeWhy": why})
        return f"{cid} closed: {why}"
    return _cvewatch_write(request, change)


@app.post("/api/cvewatch/reopen")
def cvewatch_reopen(request: Request, body: dict = Body(...)):
    cid = _cve_one(body)

    def change(doc, user, ctx):
        if cvewatch.find_open(doc, cid):
            return f"{cid} already watched"
        old = sorted([p for p in doc["pins"] if p.get("cve") == cid], key=lambda p: str(p.get("closedAt") or ""), reverse=True)
        if not old:
            raise HTTPException(404, f"{cid} was never watched")
        p = old[0]
        for k in ("closedAt", "closedBy", "closeWhy"):
            p.pop(k, None)
        p["clearSince"] = None
        if ctx:
            now, D, A, ann = ctx
            live = {r.get("normalizedName") for r in D["register"] if isinstance(r, dict) and r.get("status") != "Retired"}
            cvewatch.point(p, cve.lookup(D, A, ann, [cid], "ALL", now), now, "pin", live)
        return f"{cid} watched again"
    return _cvewatch_write(request, change)


@app.get("/api/q/csv")
def q_csv(team: str = "ALL", model: str = "", at: str = ""):
    """The Work list as CSV, one line per finding, in the list's order."""
    import csv, io
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    M = _q_model(D, model)
    items = _q_items(D, base, team, now, M)
    plan = {d["asset"] + "|" + d["qid"]: pl for d, F, e, pl in items if pl} if A else None
    G = work.groups([(d, F, e) for d, F, e, pl in items], D["qmap"], plan, now, fam=True)
    reg = {r.get("normalizedName"): r for r in D["register"] if isinstance(r, dict)}
    ti = work.task_index(_tasks_all())             # v4.66 each finding's open tickets
    tick = lambda qid, name: ", ".join(sorted({str(t.get("id")) for t in ti.get(str(qid), []) if any(isinstance(a, dict) and a.get("name") == name and a.get("state") not in work.TASK_OFF for a in t.get("assets") or [])}))
    by = {}
    for d, F, e, pl in items:
        by.setdefault(d["qid"], []).append((d, F, e, pl))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Priority", "Level", "Fix", "QID", "CVE", "Machine", "Team", "Service", "Tier", "Exposure", "Score", "Why", "Due", "Overdue", "Automox", "Tickets"])
    safe = lambda v: ("'" + v) if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v
    from datetime import datetime, timezone
    for g in G:
        for qid in g["qids"]:
            for d, F, e, pl in by.get(qid, []):
                r = reg.get(d["asset"]) or {}
                w.writerow([safe(x) for x in ["P%d" % e["p"], e["word"], g["title"], qid, g["cve"], r.get("originalName") or d["asset"], r.get("owner") or "", r.get("service") or "",
                            work.tier_label(F["tier"]), F["exposure"], e["score"], "; ".join(e["why"]),
                            datetime.fromtimestamp(e["due"] / 1000, timezone.utc).strftime("%Y-%m-%d") if e["due"] else "", "yes" if e["due"] and e["due"] < now else "", pl["b"] if pl else "", tick(qid, d["asset"])]])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="cyberview-work-list-{re.sub("[^a-z0-9]+", "-", team.lower())}-{M["preset"]}.csv"'})


@app.get("/api/q/workvectors")
def q_workvectors(team: str = "ALL", preset: str = "cyberview", at: str = ""):
    """For the golden tests: per finding, the model's answer and the Automox plan, one line each."""
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, at)
    M = work.model_normal({**(D["model"] or {}), "preset": preset})
    items = _q_items(D, base, team, now, M)
    return sorted(f"{d['k']}|P{e['p']}|{e['score']}|{int(round(e['due']))}|{e['word']}|{';'.join(e['why'])}|{(pl or {}).get('b', '')}|{(pl or {}).get('why', '')}" for d, F, e, pl in items)


@app.get("/api/q/rules")
def q_rules():
    """The constants the server's rules use (the golden test compares them with the browser's)."""
    return rules.constants()


@app.get("/api/q/summary")
def q_summary(team: str = "ALL", at: str = ""):
    """One team's official numbers: findings, machines, P1-P4, finding tiers, overdue, backlog, exploited, fixes."""
    now = _q_now(at)
    with conn_ctx() as c, c.cursor() as cur:
        D = _q_data(cur)
    dets, hidden = rules.scope(D, team, now, _q_ann(D, now))
    return {**rules.summary(dets), "team": team, "at": now, "riskAcceptedMachines": hidden["machines"]}


@app.get("/api/q/worklist")
def q_worklist(team: str = "ALL", at: str = "", limit: int = 500):
    """One row per fix (QID) for a team, worst first, with the CyberView status rules."""
    now = _q_now(at)
    with conn_ctx() as c, c.cursor() as cur:
        D = _q_data(cur)
    dets, _ = rules.scope(D, team, now, _q_ann(D, now))
    rows = rules.worklist(dets, D["qmap"])
    return {"team": team, "at": now, "fixes": len(rows), "rows": rows[:max(1, min(limit, 5000))]}


@app.get("/api/q/findings")
def q_findings(team: str = "ALL", qid: str = "", asset: str = "", at: str = "", full: int = 0, official: int = 1):
    """A team's counted findings with their priority and due date, optionally for one QID or one machine.
    full=1: each finding as stored plus the server's answers (what the new-look site works from, v4.45).
    official=0: include risk-accepted machines (a machine's own page)."""
    now = _q_now(at)
    with conn_ctx() as c, c.cursor() as cur:
        D = _q_data(cur)
    dets, _ = rules.scope(D, team, now, _q_ann(D, now), official=bool(official))
    if qid:
        dets = [d for d in dets if d["qid"] == qid]
    if asset:
        dets = [d for d in dets if d["asset"] == asset]
    rows = [rules.full_row(d) if full else rules.public(d) for d in dets]
    return Response(json.dumps({"team": team, "at": now, "count": len(rows), "findings": rows}, separators=(",", ":")), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/q/vectors")
def q_vectors(team: str = "ALL", at: str = ""):
    """One line per counted finding: key, tier, priority, due, backlog, overdue, exploited (for the golden test)."""
    now = _q_now(at)
    with conn_ctx() as c, c.cursor() as cur:
        D = _q_data(cur)
    dets, _ = rules.scope(D, team, now, _q_ann(D, now))
    return rules.vectors(dets)


@app.get("/api/kev/status")
def kev_status():
    return kev.status()


@app.post("/api/kev/sync")
def kev_sync(request: Request):
    if not kev.start(current_user(request)):
        return JSONResponse({"error": "A refresh is already running"}, status_code=409)
    return {"started": True}


@app.post("/api/admin/automox")
def admin_automox(request: Request, body: dict = Body(...)):
    """v4.46: load an Automox data package by hand (administrators; Automox must be set up): the golden tests, or a
    server that cannot reach Automox. Same shape as /api/automox/data."""
    u = getattr(request.state, "user", None) or {}
    if u.get("role") != "admin" and not u.get("open"):
        return JSONResponse({"error": "Administrators only"}, status_code=403)
    if not automox.configured():
        return JSONResponse({"error": "Automox is not set up on this server"}, status_code=400)
    with conn_ctx() as c, c.cursor() as cur:
        out = automox.store_package(cur, body, current_user(request))
        audit(cur, current_user(request), "automox-load", json.dumps(out))
    return out


@app.post("/api/admin/intel")
def admin_intel(request: Request, body: dict = Body(...)):
    """Load the CISA KEV catalogue and/or EPSS scores given in the request (administrators): for a server with no
    internet access, and for the golden tests. {kev: <CISA catalogue>, epss: {cve: {epss, pct}}}"""
    u = getattr(request.state, "user", None) or {}
    if u.get("role") != "admin" and not u.get("open"):
        return JSONResponse({"error": "Administrators only"}, status_code=403)
    out = {}
    with conn_ctx() as c, c.cursor() as cur:
        if isinstance(body.get("kev"), dict):
            out["kev"] = kev.store(cur, body["kev"], current_user(request))
        if isinstance(body.get("epss"), dict):
            n = 0
            for cve, v in body["epss"].items():
                if str(cve).upper().startswith("CVE-") and isinstance(v, dict):
                    cur.execute("REPLACE INTO epss_cve (k, at, doc) VALUES (%s, UTC_TIMESTAMP(), %s)", (str(cve).upper(), json.dumps({"epss": rules.num(v.get("epss")), "pct": rules.num(v.get("pct"))}, separators=(",", ":"))))
                    n += 1
            out["epss"] = n
        audit(cur, current_user(request), "intel-load", json.dumps(out))
    return out


@app.get("/api/health")
def health():
    try:
        with conn_ctx() as c, c.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM users")
            n = cur.fetchone()[0]
    except Exception as e:
        return JSONResponse({"app": "qualys-portal", "ok": False, "error": str(e)[:200]}, status_code=503)
    return {"app": "qualys-portal", "ok": True, "version": VERSION, "users": n}


@app.get("/api/whoami")
def whoami(request: Request):
    u = request.state.user
    return {"user": u["name"], "role": u["role"], "open": u["open"], "mustChange": u["mustChange"]}


@app.post("/api/login")
def login(request: Request, response: Response, body: dict = Body(...)):
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "?")  # set by the proxy; the app is not published
    now = time.time()
    recent = [t for t in _ip_fails.get(ip, []) if now - t < 600]
    if len(recent) >= 50:
        return JSONResponse({"error": "Too many failed sign-ins from this address. Wait ten minutes."}, status_code=429)
    name, password = str(body.get("username", "")), str(body.get("password", ""))
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT id, username, pw_hash, role, disabled, must_change, failed_attempts, locked_until, locked_until > NOW() FROM users WHERE username=%s FOR UPDATE", (name,))
        row = cur.fetchone()
        if row and row[8]:
            cur.execute("SELECT CEIL(TIMESTAMPDIFF(SECOND, NOW(), locked_until)/60) FROM users WHERE id=%s", (row[0],))
            mins = int(cur.fetchone()[0] or 1)
            return JSONResponse({"error": f"Too many wrong passwords. Try again in {mins} minute{'s' if mins != 1 else ''}."}, status_code=429)
        ok = check_password(row[2] if row else _DUMMY_HASH, password) and row is not None and not row[4]
        if not ok:
            _ip_fails[ip] = recent + [now]
            if row:
                fails = row[6] + 1
                if fails >= LOCK_AFTER:
                    cur.execute("UPDATE users SET failed_attempts=0, locked_until=NOW() + INTERVAL %s MINUTE WHERE id=%s", (int(LOCK_FOR.total_seconds() // 60), row[0]))
                    audit(cur, row[1], "locked", f"{LOCK_AFTER} wrong passwords from {ip}")
                else:
                    cur.execute("UPDATE users SET failed_attempts=%s WHERE id=%s", (fails, row[0]))
                    audit(cur, row[1], "login-failed", ip)
            c.commit()
            return JSONResponse({"error": "Wrong user name or password"}, status_code=401)
        cur.execute("UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=NOW() WHERE id=%s", (row[0],))
        set_session(response, request, row[0], cur)
        audit(cur, row[1], "login", ip)
    return {"user": row[1], "role": row[3], "mustChange": bool(row[5])}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    u = request.state.user
    with conn_ctx() as c, c.cursor() as cur:
        if u.get("token"):
            cur.execute("DELETE FROM sessions WHERE token_hash=%s", (u["token"],))
            audit(cur, u["name"], "logout")
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@app.post("/api/me/password")
def change_my_password(request: Request, body: dict = Body(...)):
    u = request.state.user
    if u["open"]:
        raise HTTPException(400, "Create a user first")
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT pw_hash FROM users WHERE id=%s", (u["id"],))
        if not check_password(cur.fetchone()[0], str(body.get("current", ""))):
            raise HTTPException(400, "The current password is wrong")
        new = str(body.get("new", ""))
        if new == str(body.get("current", "")):
            raise HTTPException(400, "Choose a password different from the current one")
        validate_new_password(u["name"], new)
        cur.execute("UPDATE users SET pw_hash=%s, must_change=0 WHERE id=%s", (hash_password(new), u["id"]))
        cur.execute("DELETE FROM sessions WHERE user_id=%s AND token_hash<>%s", (u["id"], u["token"]))
        audit(cur, u["name"], "password-changed")
    return {"ok": True}


# ------------------------------------------------------------------ user management (admin)

@app.get("/api/users")
def list_users():
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT username, role, disabled, must_change, locked_until IS NOT NULL AND locked_until > NOW(), created_at, last_login FROM users ORDER BY username")
        return [{"username": a, "role": b, "disabled": bool(d), "mustChange": bool(m), "locked": bool(l),
                 "createdAt": ca.isoformat() if ca else None, "lastLogin": ll.isoformat() if ll else None} for a, b, d, m, l, ca, ll in cur.fetchall()]


@app.post("/api/users")
def add_user(request: Request, response: Response, body: dict = Body(...)):
    u = request.state.user
    name, role = str(body.get("username", "")).strip(), body.get("role", "editor")
    with conn_ctx() as c, c.cursor() as cur:
        first = u["open"]
        uid = create_user(cur, name, str(body.get("password", "")), "admin" if first else role, bool(body.get("mustChange")) and not first)
        audit(cur, u["name"], "user-added", f"{name} as {'admin' if first else role}")
        if first:  # the person who set up the first administrator is signed straight in as them
            set_session(response, request, uid, cur)
    return {"ok": True, "firstUser": first}


@app.patch("/api/users/{username}")
def edit_user(username: str, request: Request, body: dict = Body(...)):
    u = request.state.user
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT id, role, disabled FROM users WHERE username=%s FOR UPDATE", (username,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "No such user")
        uid, role, disabled = row
        me = u.get("id") == uid
        notes = []
        if "role" in body and body["role"] != role:
            if body["role"] not in RANK:
                raise HTTPException(400, "Role must be viewer, editor or admin")
            if me:
                raise HTTPException(400, "You cannot change your own role")
            if role == "admin" and active_admins(cur, username) == 0:
                raise HTTPException(400, "That would leave no administrator")
            cur.execute("UPDATE users SET role=%s WHERE id=%s", (body["role"], uid)); notes.append(f"role {role} -> {body['role']}")
            cur.execute("DELETE FROM sessions WHERE user_id=%s", (uid,))
        if "disabled" in body and bool(body["disabled"]) != bool(disabled):
            if body["disabled"]:
                if me:
                    raise HTTPException(400, "You cannot disable yourself")
                if role == "admin" and active_admins(cur, username) == 0:
                    raise HTTPException(400, "That would leave no administrator")
                cur.execute("DELETE FROM sessions WHERE user_id=%s", (uid,))
            cur.execute("UPDATE users SET disabled=%s WHERE id=%s", (1 if body["disabled"] else 0, uid)); notes.append("disabled" if body["disabled"] else "enabled")
        if body.get("password"):
            validate_new_password(username, str(body["password"]))
            cur.execute("UPDATE users SET pw_hash=%s, must_change=%s, failed_attempts=0, locked_until=NULL WHERE id=%s",
                        (hash_password(str(body["password"])), 0 if body.get("mustChange") is False else 1, uid))
            if not me:
                cur.execute("DELETE FROM sessions WHERE user_id=%s", (uid,))
            notes.append("password reset")
        if body.get("unlock"):
            cur.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=%s", (uid,)); notes.append("unlocked")
        if notes:
            audit(cur, u["name"], "user-edited", f"{username}: {', '.join(notes)}")
    return {"ok": True}


@app.delete("/api/users/{username}")
def delete_user(username: str, request: Request):
    u = request.state.user
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT id, role FROM users WHERE username=%s FOR UPDATE", (username,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "No such user")
        if u.get("id") == row[0]:
            raise HTTPException(400, "You cannot delete yourself")
        if row[1] == "admin" and active_admins(cur, username) == 0:
            raise HTTPException(400, "That would leave no administrator")
        cur.execute("DELETE FROM users WHERE id=%s", (row[0],))
        audit(cur, u["name"], "user-deleted", username)
    return {"ok": True}


# ------------------------------------------------------------------ collections

def check_name(name):
    if name not in COLLECTIONS:
        raise HTTPException(404, "Unknown collection")


@app.get("/api/state")
def state():
    """Every collection in one call, so the page can start with its data in memory."""
    out = {}
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT name, kind, revision FROM collections")
        meta = {n: (k, r) for n, k, r in cur.fetchall()}
        docs = {}
        if relational.reads_on():
            # v4.43: the register, risk acceptances, tasks, comments and Review Queue come from their own tables
            moved = list(relational.TABLE_OF)
            cur.execute("SELECT collection, doc FROM records WHERE collection NOT IN (%s) ORDER BY collection, seq" % ",".join(["%s"] * len(moved)), moved)
            for coll, doc in cur.fetchall():
                docs.setdefault(coll, []).append(doc)
            for coll, table in relational.TABLE_OF.items():
                if coll in meta:
                    cur.execute(f"SELECT doc FROM {table} ORDER BY seq")
                    docs[coll] = [r[0] for r in cur.fetchall()]
        else:
            cur.execute("SELECT collection, doc FROM records ORDER BY collection, seq")
            for coll, doc in cur.fetchall():
                docs.setdefault(coll, []).append(doc)
    parts = []
    for name, (kind, rev) in meta.items():
        d = docs.get(name, [])
        body = d[0] if kind == "object" and d else ("{}" if kind == "object" else "[" + ",".join(d) + "]")
        parts.append(f'{json.dumps(name)}:{{"revision":{rev},"data":{body}}}')
    return Response("{" + ",".join(parts) + "}", media_type="application/json", headers={"Cache-Control": "no-store"})


def short(v, n=160):
    t = v if isinstance(v, str) else json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    return t if len(t) <= n else t[:n] + "…"


def log_changes(cur, user, name, old_docs, new_data):
    """Write who changed which record (register and risk acceptances only) to the change history."""
    keyf, labelf = TRACKED[name]
    old = {}
    for d in old_docs:
        o = json.loads(d)
        old[str(o.get(keyf))] = o
    new = {str(o.get(keyf)): o for o in new_data if isinstance(o, dict)}
    rows = []
    for k, n in new.items():
        o = old.get(k)
        if o is None:
            rows.append((str(n.get(labelf, k)), "add", None))
        elif o != n:
            ch = {f: {"from": short(o.get(f)), "to": short(n.get(f))} for f in sorted(set(o) | set(n)) if o.get(f) != n.get(f)}
            rows.append((str(n.get(labelf, k)), "change", json.dumps(ch, ensure_ascii=False)[:8000]))
    for k, o in old.items():
        if k not in new:
            rows.append((str(o.get(labelf, k)), "remove", None))
    if not rows:
        return
    if len(rows) > 500:  # an import or restore: one summary line instead of hundreds
        counts = {a: sum(1 for r in rows if r[1] == a) for a in ("add", "change", "remove")}
        cur.execute("INSERT INTO change_log (at, user, collection, record_key, action, changes) VALUES (NOW(3),%s,%s,%s,'bulk',%s)",
                    (user, name, f"{len(rows)} records", json.dumps(counts)))
        return
    cur.executemany("INSERT INTO change_log (at, user, collection, record_key, action, changes) VALUES (NOW(3),%s,%s,%s,%s,%s)",
                    [(user, name, key[:255], act, ch) for key, act, ch in rows])


@app.put("/api/collections/{name}")
def put_collection(name: str, request: Request, body: dict = Body(...)):
    check_name(name)
    if name in PER_RECORD:
        raise HTTPException(400, "Tasks and comments are saved one at a time (api/tasks, api/notes)")
    data = body.get("data")
    base = body.get("baseRevision")  # None = overwrite whatever is there
    if isinstance(data, list) and name in relational.UNIQUE_ID_COLLECTIONS:
        relational.unique_ids(data)                 # v4.47.2: a repeated id is given its own (the same way every time)
    if isinstance(data, list):
        kind, docs = "array", [json.dumps(x, separators=(",", ":")) for x in data]
    elif isinstance(data, dict):
        kind, docs = "object", [json.dumps(data, separators=(",", ":"))]
    else:
        raise HTTPException(400, "data must be an array or an object")
    user = current_user(request)
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT revision FROM collections WHERE name=%s FOR UPDATE", (name,))
        row = cur.fetchone()
        rev = row[0] if row else 0
        if base is not None and base != rev:
            c.rollback()
            return JSONResponse({"conflict": True, "revision": rev}, status_code=409)
        if name == "gov_status_settings":
            # The status rules are an administrator's job. An editor's page may only set the go-live date once, while it is empty.
            u = getattr(request.state, "user", None) or {}
            if u.get("role") != "admin" and not u.get("open"):
                cur.execute("SELECT doc FROM records WHERE collection=%s LIMIT 1", (name,))
                r = cur.fetchone()
                old = json.loads(r[0]) if r else {}
                if old.get("goLive") or not isinstance(data, dict) or any(k != "goLive" and data.get(k) != old.get(k) for k in set(data) | set(old)):
                    c.rollback()
                    return JSONResponse({"error": "Only an administrator can change the status rules"}, status_code=403)
        if name == "gov_org_settings":
            # The organisation setup (teams, name matching, rules) is an administrator's job (v3.20).
            u = getattr(request.state, "user", None) or {}
            if u.get("role") != "admin" and not u.get("open"):
                c.rollback()
                return JSONResponse({"error": "Only an administrator can change the organisation setup"}, status_code=403)
        if name == "gov_priority_model":
            # The new-look site's priority model (preset, sliders, due days) is an administrator's job, like the risk model (v4.39).
            u = getattr(request.state, "user", None) or {}
            if u.get("role") != "admin" and not u.get("open"):
                c.rollback()
                return JSONResponse({"error": "Only an administrator can change the priority model"}, status_code=403)
        if name == "gov_risk_settings":
            # The Risk Report model (weights, tier multipliers, crown jewels, KEV overrides) is an administrator's job (v4.38).
            u = getattr(request.state, "user", None) or {}
            if u.get("role") != "admin" and not u.get("open"):
                c.rollback()
                return JSONResponse({"error": "Only an administrator can change the risk model"}, status_code=403)
        if name in TRACKED and kind == "array":
            cur.execute("SELECT doc FROM records WHERE collection=%s", (name,))
            log_changes(cur, user, name, [r[0] for r in cur.fetchall()], data)
        cur.execute("DELETE FROM records WHERE collection=%s", (name,))
        for i in range(0, len(docs), 500):
            chunk = docs[i:i + 500]
            cur.executemany("INSERT INTO records (collection, seq, doc) VALUES (%s,%s,%s)", [(name, i + j, d) for j, d in enumerate(chunk)])
        rev += 1
        cur.execute(
            "INSERT INTO collections (name, kind, revision, updated_at, updated_by) VALUES (%s,%s,%s,NOW(3),%s) "
            "ON DUPLICATE KEY UPDATE kind=VALUES(kind), revision=VALUES(revision), updated_at=VALUES(updated_at), updated_by=VALUES(updated_by)",
            (name, kind, rev, user))
        rel_sync(cur, relational.sync_collection, name)
        audit(cur, user, "save", f"{name} ({len(docs)} records, rev {rev})")
    return {"revision": rev}


@app.delete("/api/collections/{name}")
def delete_collection(name: str, request: Request):
    check_name(name)
    user = current_user(request)
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("DELETE FROM records WHERE collection=%s", (name,))
        cur.execute("DELETE FROM collections WHERE name=%s", (name,))
        rel_sync(cur, relational.sync_collection, name)
        audit(cur, user, "delete", name)
    return {"ok": True}


# ------------------------------------------------------------------ remediation tasks

TASKS = "gov_remediation"
TASK_STATUSES = {"Open", "Planned", "In progress", "Fixed, awaiting scan", "Verified", "Risk accepted", "Cancelled"}
CLOSED_STATUSES = {"Verified", "Cancelled", "Risk accepted"}
ASSET_STATES = {"open", "fixed", "verified", "excluded", "moved"}
TASK_TYPES = {"vuln", "eol", "other"}


def _txt(v, n):
    return str(v if v is not None else "")[:n]


def _date(v):
    v = _txt(v, 10)
    try:
        datetime.strptime(v, "%Y-%m-%d")
        return v
    except ValueError:
        return ""


def enabled_users(cur):
    cur.execute("SELECT username FROM users WHERE disabled=0")
    return {r[0] for r in cur.fetchall()}


def clean_task(t, cur):
    """Only known fields, sane sizes and values. The server owns id, rev, who/when and the comment log."""
    if not isinstance(t, dict):
        raise HTTPException(400, "task must be an object")
    title = _txt(t.get("title"), 300).strip()
    if not title:
        raise HTTPException(400, "A task needs a title")
    status = t.get("status") or "Open"
    if status not in TASK_STATUSES:
        raise HTTPException(400, "Unknown status")
    typ = t.get("type") or "other"
    if typ not in TASK_TYPES:
        raise HTTPException(400, "Unknown task type")
    assignee = _txt(t.get("assignee"), 60)
    if assignee and assignee not in enabled_users(cur):
        raise HTTPException(400, f"No enabled portal user called {assignee}")
    assets = []
    for a in (t.get("assets") or [])[:5000]:
        if not isinstance(a, dict) or not a.get("name"):
            continue
        st = a.get("state") or "open"
        if st not in ASSET_STATES:
            raise HTTPException(400, "Unknown asset state")
        chk = a.get("chk") if isinstance(a.get("chk"), dict) else {}
        ok = a.get("ok") if isinstance(a.get("ok"), dict) else {}
        assets.append({"name": _txt(a["name"], 255), "state": st, "at": _txt(a.get("at"), 40), "by": _txt(a.get("by"), 60),
                       "note": _txt(a.get("note"), 300), "movedTo": _txt(a.get("movedTo"), 20),
                       # v4.29: the machine's team when it was added; it leaves the task when its team changes
                       "team": _txt(a.get("team"), 40),
                       # what a scan or asset import must show for this asset to count as fixed, and the last results
                       "chk": {k: v for k, v in {"os": _txt(chk.get("os"), 200), "hw": _txt(chk.get("hw"), 200),
                                                  "qids": [_txt(q, 20) for q in (chk.get("qids") or [])[:200]]}.items() if v},
                       "ok": {k: bool(v) for k, v in ok.items() if k in ("os", "hw", "qids")}})
    src = t.get("source") if isinstance(t.get("source"), dict) else {}
    source = {"kind": _txt(src.get("kind"), 20), "key": _txt(src.get("key"), 300), "label": _txt(src.get("label"), 300),
              "qids": [_txt(q, 20) for q in (src.get("qids") or [])[:500]], "match": _txt(src.get("match"), 300)}
    return {"type": typ, "title": title, "source": source, "assets": assets, "team": _txt(t.get("team"), 40),
            "assignee": assignee, "priority": _txt(t.get("priority"), 40), "priorityRank": int(t.get("priorityRank") or 9),
            "due": _date(t.get("due")), "status": status, "ticket": _txt(t.get("ticket"), 120), "splitFrom": _txt(t.get("splitFrom"), 20),
            "reopened": bool(t.get("reopened")), "lastCheck": _txt(t.get("lastCheck"), 300)}


def lock_tasks(cur, user, name=TASKS):
    """Lock a per-record collection (creating its row on first use, or /api/state would not return it).
    Lock first and insert only when missing: an INSERT IGNORE on every call deadlocks under parallel saves."""
    cur.execute("SELECT revision FROM collections WHERE name=%s FOR UPDATE", (name,))
    if cur.fetchone() is None:
        try:
            cur.execute("INSERT INTO collections (name, kind, revision, updated_at, updated_by) VALUES (%s,'array',0,NOW(3),%s)", (name, user))
        except pymysql.err.IntegrityError:
            pass                                    # someone else created it a moment ago
        cur.execute("SELECT revision FROM collections WHERE name=%s FOR UPDATE", (name,))
    cur.execute("SELECT seq, doc FROM records WHERE collection=%s ORDER BY seq", (name,))
    return [(seq, json.loads(doc)) for seq, doc in cur.fetchall()]


def retry_deadlock(fn, tries=4):
    """Run a write transaction again if MariaDB picked it as a deadlock victim (rare, under parallel saves)."""
    for i in range(tries):
        try:
            return fn()
        except pymysql.err.OperationalError as e:
            if e.args and e.args[0] in (1213, 1205) and i < tries - 1:
                time.sleep(0.05 * (i + 1))
                continue
            raise


def bump_tasks(cur, user, name=TASKS):
    cur.execute("UPDATE collections SET revision=revision+1, updated_at=NOW(3), updated_by=%s WHERE name=%s", (user, name))
    rel_sync(cur, relational.sync_collection, name)       # v4.43: every task and comment write ends here


def for_log(t):
    """A task without the fields that change on every save, so the history shows only real changes;
    assets as a short count by state instead of the whole list."""
    out = {k: v for k, v in t.items() if k not in ("rev", "updatedAt", "updatedBy", "comments", "assets")}
    counts = {}
    for a in t.get("assets") or []:
        counts[a.get("state", "open")] = counts.get(a.get("state", "open"), 0) + 1
    out["assets"] = " · ".join(f"{k} {counts[k]}" for k in ("open", "fixed", "verified", "excluded", "moved") if counts.get(k)) or "none"
    return out


def now_iso():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@app.get("/api/people")
def people():
    """Enabled user names, for choosing who a task is assigned to (any signed-in role may read this)."""
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT username, role FROM users WHERE disabled=0 ORDER BY username")
        return [{"username": a, "role": b} for a, b in cur.fetchall()]


@app.get("/api/tasks")
def list_tasks():
    with conn_ctx() as c, c.cursor() as cur:
        if relational.reads_on():
            cur.execute("SELECT doc FROM tasks ORDER BY seq")
        else:
            cur.execute("SELECT doc FROM records WHERE collection=%s ORDER BY seq", (TASKS,))
        body = "[" + ",".join(r[0] for r in cur.fetchall()) + "]"
    return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})


@app.post("/api/tasks")
def create_tasks(request: Request, body: dict = Body(...)):
    """Create one or more tasks in one go (one per team, or a split). Returns them with their new ids."""
    user = current_user(request)
    items = body.get("tasks") if isinstance(body.get("tasks"), list) else [body.get("task")]
    if not items or len(items) > 50:
        raise HTTPException(400, "Send 1 to 50 tasks")
    return retry_deadlock(lambda: _create_tasks(user, items))


def _create_tasks(user, items):
    out = []
    with conn_ctx() as c, c.cursor() as cur:
        rows = lock_tasks(cur, user)
        nums = [int(d["id"].split("-")[1]) for _, d in rows if str(d.get("id", "")).startswith("TASK-") and str(d["id"].split("-")[1]).isdigit()]
        n = max(nums, default=0)
        seq = max((s for s, _ in rows), default=-1)
        when = now_iso()
        for raw in items:
            t = clean_task(raw, cur)
            n += 1
            seq += 1
            first = _txt((raw or {}).get("comment"), 4000).strip()
            t.update({"id": f"TASK-{n:04d}", "rev": 1, "createdAt": when, "createdBy": user, "updatedAt": when, "updatedBy": user,
                      "closedAt": when if t["status"] in CLOSED_STATUSES else "",
                      "comments": [{"at": when, "by": user, "text": first}] if first else []})
            cur.execute("INSERT INTO records (collection, seq, doc) VALUES (%s,%s,%s)", (TASKS, seq, json.dumps(t, separators=(",", ":"))))
            log_changes(cur, user, TASKS, [], [for_log(t)])
            out.append(t)
        bump_tasks(cur, user)
        audit(cur, user, "task-created", ", ".join(t["id"] for t in out))
    for t in out:
        why = qualys.evidence_trigger(None, t)
        if why:
            _tev_start(t, why, user)
    return {"tasks": out}


@app.put("/api/tasks/{task_id}")
def update_task(task_id: str, request: Request, body: dict = Body(...)):
    """Save one task. baseRev must be the revision the page last saw, otherwise 409 with the current copy."""
    user = current_user(request)
    return retry_deadlock(lambda: _update_task(user, task_id, body))


def _update_task(user, task_id, body):
    with conn_ctx() as c, c.cursor() as cur:
        rows = lock_tasks(cur, user)
        hit = next(((s, d) for s, d in rows if d.get("id") == task_id), None)
        if not hit:
            raise HTTPException(404, "No such task")
        seq, old = hit
        if body.get("baseRev") != old.get("rev"):
            c.rollback()
            return JSONResponse({"conflict": True, "task": old}, status_code=409)
        t = clean_task(body.get("task"), cur)
        when = now_iso()
        t.update({"id": task_id, "rev": old.get("rev", 0) + 1, "createdAt": old.get("createdAt"), "createdBy": old.get("createdBy"),
                  "updatedAt": when, "updatedBy": user, "comments": old.get("comments", []),
                  "closedAt": (old.get("closedAt") or when) if t["status"] in CLOSED_STATUSES else ""})
        text = _txt(body.get("comment"), 4000).strip()
        if text:
            t["comments"] = t["comments"] + [{"at": when, "by": user, "text": text}]
        cur.execute("UPDATE records SET doc=%s WHERE collection=%s AND seq=%s", (json.dumps(t, separators=(",", ":")), TASKS, seq))
        log_changes(cur, user, TASKS, [json.dumps(for_log(old))], [for_log(t)])
        bump_tasks(cur, user)
    why = qualys.evidence_trigger(old, t)
    if why:
        _tev_start(t, why, user)
    return {"task": t}


# ------------------------------------------------------------------ v4.63 Qualys evidence kept with a task
# Taken in the background when a task is assigned or re-assigned (and on Refresh): what Qualys found on each machine still to
# fix, for the task's QIDs. From the evidence allowance (qualys.EV_CALLS an hour), never the sync's. Kept in the qualys
# table (kind 'tev', k = task id), apart from the task itself, so taking it never makes someone's open task page out of date.
_tev_running = set()
_tev_lock = threading.Lock()


def _tev_get(task_id):
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT doc FROM qualys WHERE kind='tev' AND k=%s", (task_id[:80],))
        r = cur.fetchone()
    return json.loads(r[0]) if r else None


def _tev_take(t, why, user):
    """Take and keep the evidence for task t. Returns the stored record (with error when Qualys refused)."""
    try:
        idx = qualys.host_index()
    except Exception:
        idx = []
    with conn_ctx() as c, c.cursor() as cur:
        now, D, A, base, upd = _q_ctx(cur, "")
    m = _ev_match(D, idx)
    try:
        doc = qualys.task_evidence(t, m, lambda h, q: qualys.evidence(host_ids=h, qids=q, refresh=True), why, user)
    except qualys.QxError as e:
        if why == "backfill":
            raise                  # not kept: the next round tries again
        doc = {"at": int(time.time() * 1000), "why": why, "assignee": t.get("assignee") or "", "by": user, "error": str(e), "kind": e.kind}
        old = _tev_get(t["id"])
        if old and old.get("machines"):
            doc = {**old, "error": str(e), "kind": e.kind, "failedAt": doc["at"]}       # keep what was taken before
    if doc.get("machines") and not doc.get("error"):
        try:                       # v4.64 shared with the fix and machine pages
            _evd_save(doc["machines"], doc["at"], [(n, doc.get("qids") or None) for n in qualys.task_todo(t) if n not in (doc.get("missing") or [])])
        except Exception as e:
            print(f"[task-evidence] could not keep it: {e}", flush=True)
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("REPLACE INTO qualys (kind, k, doc) VALUES ('tev', %s, %s)", (t["id"][:80], json.dumps(doc, separators=(",", ":"))))
        audit(cur, user, "task-evidence", f"{t['id']} ({why})" + (" failed: " + doc["error"] if doc.get("error") else ""))
    return doc


def _tev_run(t, why, user):
    try:
        _tev_take(t, why, user)
    except Exception as e:
        print(f"[task-evidence] {t.get('id')} failed: {e}", flush=True)
    finally:
        with _tev_lock:
            _tev_running.discard(t["id"])


def _tev_start(t, why, user):
    """Start taking a task's evidence in the background (once at a time per task). Not when Qualys is not set up."""
    if not qualys.configured() or not qualys.task_qids(t):
        return False
    with _tev_lock:
        if t["id"] in _tev_running:
            return False
        _tev_running.add(t["id"])
    threading.Thread(target=_tev_run, args=(t, why, user), daemon=True, name="tev-" + t["id"]).start()
    return True


def _tasks_all():
    """Every ticket (v4.65 the Work list's Tracking column)."""
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT doc FROM records WHERE collection=%s", (TASKS,))
        return [json.loads(d) for (d,) in cur.fetchall()]


def _task_doc(task_id):
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT doc FROM records WHERE collection=%s", (TASKS,))
        for (doc,) in cur.fetchall():
            d = json.loads(doc)
            if d.get("id") == task_id:
                return d
    return None


@app.get("/api/tasks/{task_id}/evidence")
def task_evidence_get(task_id: str):
    """The Qualys evidence for a task's machines still to fix and its QIDs: the newest of what was taken for the task
    (when assigned, or Refresh) and what anyone asked for on the fix or machine pages (v4.64), open findings only."""
    with _tev_lock:
        running = task_id in _tev_running
    own, t = _tev_get(task_id), _task_doc(task_id)
    ev = own
    if t:
        todo, qids = qualys.task_todo(t), qualys.task_qids(t)
        docs = _evd_load(machines=todo, qids=qids) if todo and qids else []
        if own and own.get("machines"):
            docs += qualys.ev_docs(own["machines"], own["at"])
        if docs:
            by = qualys.ev_by(docs, _ev_ctx()[1])
            newest = max([x["at"] for x in by.values()] or [0])
            ev = {**(own or {"why": "stored", "assignee": t.get("assignee") or "", "by": "", "qids": qids, "asked": len(todo)}),
                  "machines": by, "at": max(newest, (own or {}).get("at") or 0), "ownAt": (own or {}).get("at"),
                  "missing": (own or {}).get("missing") or []}
            if own and newest > (own.get("at") or 0):
                ev["newer"] = newest           # someone asked Qualys since: their answer is shown
    return {"evidence": ev, "running": running, "configured": qualys.configured()}


@app.post("/api/tasks/{task_id}/evidence")
def task_evidence_refresh(task_id: str, request: Request):
    """Take the task's evidence again now (editors, and a viewer the task is assigned to). Waits for Qualys (a few seconds)."""
    user = current_user(request)
    t = _task_doc(task_id)
    if not t:
        raise HTTPException(404, "No such task")
    u = getattr(request.state, "user", None) or {}
    if u.get("role") == "viewer" and not u.get("open") and (t.get("assignee") or "") != user:
        return JSONResponse({"error": "Only editors, or the person the task is assigned to, can refresh its evidence", "kind": "role"}, status_code=403)
    if not qualys.configured():
        return JSONResponse({"error": "The Qualys connection is not set up on this server, so evidence cannot be asked for.", "kind": "setup"}, status_code=503)
    if not qualys.task_qids(t):
        return JSONResponse({"error": "This task has no QIDs, so there is no Qualys evidence to take.", "kind": "data"}, status_code=400)
    with _tev_lock:
        if task_id in _tev_running:
            return JSONResponse({"error": "Already being taken: try again in a moment.", "kind": "busy"}, status_code=409)
        _tev_running.add(task_id)
    try:
        doc = _tev_take(t, "refresh", user)
    finally:
        with _tev_lock:
            _tev_running.discard(task_id)
    return task_evidence_get(task_id)


# v4.64 open, assigned tasks with no evidence yet (assigned before v4.63, say) get it taken once, a few at a time, leaving
# most of the evidence allowance to people
TEV_BACKFILL_PER_ROUND, TEV_BACKFILL_EVERY = 5, 900


def _tev_backfill_once():
    if not qualys.configured():
        return 0
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT doc FROM records WHERE collection=%s", (TASKS,))
        tasks = [json.loads(d) for (d,) in cur.fetchall()]
        cur.execute("SELECT k FROM qualys WHERE kind='tev'")
        have = {k for (k,) in cur.fetchall()}
    n = 0
    for t in tasks:
        if n >= TEV_BACKFILL_PER_ROUND:
            break
        if t.get("id") in have or not t.get("assignee") or t.get("status") in CLOSED_STATUSES or not qualys.task_qids(t) or not qualys.task_todo(t):
            continue
        with _tev_lock:
            if t["id"] in _tev_running:
                continue
            _tev_running.add(t["id"])
        try:
            _tev_take(t, "backfill", "system")
            n += 1
        except Exception as e:
            print(f"[task-evidence] backfill {t.get('id')}: {e}", flush=True)
            break
        finally:
            with _tev_lock:
                _tev_running.discard(t["id"])
        time.sleep(20)
    return n


def _tev_backfill_loop():
    time.sleep(180)
    while True:
        try:
            _tev_backfill_once()
        except Exception as e:
            print(f"[task-evidence] backfill: {e}", flush=True)
        time.sleep(TEV_BACKFILL_EVERY)


@app.post("/api/tasks/{task_id}/comments")
def add_comment(task_id: str, request: Request, body: dict = Body(...)):
    """Add a comment without needing the latest revision (two people commenting never clash)."""
    user = current_user(request)
    text = _txt(body.get("text"), 4000).strip()
    if not text:
        raise HTTPException(400, "Empty comment")
    return retry_deadlock(lambda: _add_comment(user, task_id, text))


def _add_comment(user, task_id, text):
    with conn_ctx() as c, c.cursor() as cur:
        rows = lock_tasks(cur, user)
        hit = next(((s, d) for s, d in rows if d.get("id") == task_id), None)
        if not hit:
            raise HTTPException(404, "No such task")
        seq, t = hit
        when = now_iso()
        t["comments"] = (t.get("comments") or []) + [{"at": when, "by": user, "text": text}]
        t.update({"rev": t.get("rev", 0) + 1, "updatedAt": when, "updatedBy": user})
        cur.execute("UPDATE records SET doc=%s WHERE collection=%s AND seq=%s", (json.dumps(t, separators=(",", ":")), TASKS, seq))
        bump_tasks(cur, user)
    return {"task": t}


# ------------------------------------------------------------------ comments on machines and findings (v4.26)
# One record per comment: {id, asset, qid ('' = the machine itself), text, at, by, rev, editedAt, editedBy,
# hist [{text, at, by}] (earlier wordings), deleted, deletedAt, deletedBy}. The server stamps who and when from the sign-in.
# Deleting only hides a comment (kept in the database and the activity log); its author or an administrator may delete it.

NOTES = "gov_asset_notes"
NOTE_MAX = 4000


def _note_text(body):
    text = _txt((body or {}).get("text"), NOTE_MAX).strip()
    if not text:
        raise HTTPException(400, "Write something first")
    return text


def _note_at(rows, note_id):
    hit = next(((s, d) for s, d in rows if d.get("id") == note_id), None)
    if not hit or hit[1].get("deleted"):
        raise HTTPException(404, "No such comment (it may have been deleted)")
    return hit


def _note_label(n):
    return n["asset"] + (" QID " + n["qid"] if n.get("qid") else "")


@app.get("/api/notes")
def list_notes():
    with conn_ctx() as c, c.cursor() as cur:
        if relational.reads_on():
            cur.execute("SELECT doc FROM notes ORDER BY seq")
        else:
            cur.execute("SELECT doc FROM records WHERE collection=%s ORDER BY seq", (NOTES,))
        body = "[" + ",".join(r[0] for r in cur.fetchall()) + "]"
    return Response(body, media_type="application/json", headers={"Cache-Control": "no-store"})


@app.post("/api/notes")
def add_note(request: Request, body: dict = Body(...)):
    """A new comment on a machine (qid empty) or on one finding on it (machine + QID)."""
    user = current_user(request)
    asset = _txt(body.get("asset"), 255).strip()
    qid = _txt(body.get("qid"), 20).strip()
    if not asset:
        raise HTTPException(400, "Which machine?")
    if qid and not qid.isdigit():
        raise HTTPException(400, "A QID is a number")
    text = _note_text(body)
    return retry_deadlock(lambda: _add_note(user, asset, qid, text))


def _add_note(user, asset, qid, text):
    with conn_ctx() as c, c.cursor() as cur:
        rows = lock_tasks(cur, user, NOTES)
        n = max([int(str(d.get("id", "N-0")).split("-")[1]) for _, d in rows if str(d.get("id", "")).split("-")[-1].isdigit()], default=0) + 1
        seq = max((s for s, _ in rows), default=-1) + 1
        note = {"id": f"N-{n:06d}", "asset": asset, "qid": qid, "text": text, "at": now_iso(), "by": user, "rev": 1}
        cur.execute("INSERT INTO records (collection, seq, doc) VALUES (%s,%s,%s)", (NOTES, seq, json.dumps(note, separators=(",", ":"))))
        bump_tasks(cur, user, NOTES)
        audit(cur, user, "comment-added", f"{note['id']} on {_note_label(note)}: {short(text, 200)}")
    return {"note": note}


@app.put("/api/notes/{note_id}")
def edit_note(note_id: str, request: Request, body: dict = Body(...)):
    """Change a comment's wording (any editor). The earlier wording is kept in hist. baseRev must match, otherwise 409."""
    user = current_user(request)
    text = _note_text(body)
    return retry_deadlock(lambda: _edit_note(user, note_id, text, body.get("baseRev")))


def _edit_note(user, note_id, text, base):
    with conn_ctx() as c, c.cursor() as cur:
        seq, note = _note_at(lock_tasks(cur, user, NOTES), note_id)
        if base != note.get("rev"):
            c.rollback()
            return JSONResponse({"conflict": True, "note": note}, status_code=409)
        if text == note.get("text"):
            return {"note": note}
        when = now_iso()
        note["hist"] = (note.get("hist") or []) + [{"text": note.get("text", ""), "at": note.get("editedAt") or note.get("at"), "by": note.get("editedBy") or note.get("by")}]
        note.update({"text": text, "editedAt": when, "editedBy": user, "rev": note.get("rev", 0) + 1})
        cur.execute("UPDATE records SET doc=%s WHERE collection=%s AND seq=%s", (json.dumps(note, separators=(",", ":")), NOTES, seq))
        bump_tasks(cur, user, NOTES)
        audit(cur, user, "comment-edited", f"{note_id} on {_note_label(note)}: {short(text, 200)}")
    return {"note": note}


@app.post("/api/notes/{note_id}/delete")
def delete_note(note_id: str, request: Request):
    u = getattr(request.state, "user", None) or {}
    user = current_user(request)
    return retry_deadlock(lambda: _delete_note(user, u.get("role") == "admin" or bool(u.get("open")), note_id))


def _delete_note(user, admin, note_id):
    with conn_ctx() as c, c.cursor() as cur:
        seq, note = _note_at(lock_tasks(cur, user, NOTES), note_id)
        if not admin and note.get("by") != user:
            c.rollback()
            return JSONResponse({"error": "Only the person who wrote a comment, or an administrator, can delete it"}, status_code=403)
        note.update({"deleted": True, "deletedAt": now_iso(), "deletedBy": user, "rev": note.get("rev", 0) + 1})
        cur.execute("UPDATE records SET doc=%s WHERE collection=%s AND seq=%s", (json.dumps(note, separators=(",", ":")), NOTES, seq))
        bump_tasks(cur, user, NOTES)
        audit(cur, user, "comment-deleted", f"{note_id} on {_note_label(note)} (by {note.get('by')}): {short(note.get('text', ''), 200)}")
    return {"note": note}


# ------------------------------------------------------------------ End-of-life dates (endoflife.date, fetched by the server, v4.12)

@app.get("/api/eol/status")
def eol_status():
    return eol.status()


@app.post("/api/eol/sync")
def eol_sync(request: Request):
    """Fetch the dates again now (editors)."""
    if not eol.start(current_user(request)):
        return JSONResponse({"error": "Already fetching", "job": eol.status()["job"]}, status_code=409)
    return JSONResponse({"started": True}, status_code=202)


@app.get("/api/redhat/status")
def redhat_status():
    """Data Health: when the watched CVEs were last refreshed from Red Hat, how many CVEs are kept."""
    return redhat.status()


@app.post("/api/redhat/sync")
def redhat_sync(request: Request):
    if not redhat.start(current_user(request)):
        return JSONResponse({"error": "A refresh is already running"}, status_code=409)
    return JSONResponse({"started": True}, status_code=202)


@app.get("/api/redhat")
async def redhat_cves(ids: str = ""):
    """v4.22 Red Hat Security Data for up to 20 CVEs (cached a day on the server; only CVE numbers leave it)."""
    return await run_in_threadpool(redhat.get, ids.split(","))


@app.get("/api/msrc")
async def msrc_plan(request: Request, ids: str = ""):
    """v4.53 Microsoft Security Update Guide for up to 20 CVEs, and the update for each OS given (repeat os=): KB, build,
    restart. Cached a day on the server; only CVE numbers leave it (the OS names stay here, they are only matched)."""
    oses = request.query_params.getlist("os")[:200]
    return await run_in_threadpool(msrc.plan, ids.split(","), oses)


@app.get("/api/eol/data")
def eol_data():
    return Response(eol.data_json(), media_type="application/json", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ EPSS exploitation scores (FIRST, public; v4.35)
# Read-only: the server keeps FIRST's score for every CVE in the QID catalogue and serves it from /api/epss/data.

@app.get("/api/epss/status")
def epss_status():
    """Whether EPSS is set to refresh, the running job and the last result."""
    return epss.status()


@app.post("/api/epss/sync")
def epss_sync(request: Request):
    """Fetch the scores for every CVE the portal holds now (editors)."""
    if not epss.start(current_user(request)):
        return JSONResponse({"error": "A refresh is already running"}, status_code=409)
    return JSONResponse({"started": True}, status_code=202)


@app.get("/api/epss/data")
def epss_data():
    return Response(epss.data_json(), media_type="application/json", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ Automox (read-only patch data)

@app.get("/api/automox/status")
def automox_status():
    """Whether Automox is set up, the running sync and the last result. Never the key."""
    return automox.status()


@app.post("/api/automox/sync")
def automox_sync(request: Request, body: dict = Body(default={})):
    """Start a sync (editors). deviceIds: Automox devices to check for installed fixes (assets with open tasks)."""
    ids = body.get("deviceIds") if isinstance(body.get("deviceIds"), list) else []
    try:
        started = automox.start(current_user(request), ids[:5000])
    except automox.AxError as e:
        return JSONResponse({"error": str(e), "kind": e.kind}, status_code=400)
    if not started:
        return JSONResponse({"error": "A sync is already running", "job": automox.status()["job"]}, status_code=409)
    return JSONResponse({"started": True}, status_code=202)


@app.get("/api/automox/data")
def automox_data():
    return Response(automox.data_json(), media_type="application/json", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ Qualys API (read-only sync of findings)

@app.get("/api/qualys/status")
def qualys_status():
    """Whether the Qualys sync is set up, the running sync, the last result and who applied it. Never the login."""
    return qualys.status()


@app.post("/api/qualys/sync")
def qualys_sync(request: Request):
    try:
        started = qualys.start(current_user(request))
    except qualys.QxError as e:
        return JSONResponse({"error": str(e), "kind": e.kind}, status_code=400)
    if not started:
        return JSONResponse({"error": "A sync is already running", "job": qualys.status()["job"]}, status_code=409)
    return JSONResponse({"started": True}, status_code=202)


@app.post("/api/qualys/cve")
async def qualys_cve(request: Request):
    """v4.18 Refresh this CVE: the findings for one CVE's QIDs on every host, straight from Qualys (read-only)."""
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = await run_in_threadpool(qualys.cve_refresh, body.get("cves") or [], body.get("qids") or [])
    except qualys.QxError as e:
        return JSONResponse({"error": str(e), "kind": e.kind}, status_code=409 if e.kind == "busy" else 400)
    try:
        with conn_ctx() as c, c.cursor() as cur:
            audit(cur, current_user(request), "qualys-cve-refresh", f"{', '.join(res['cves'])}: {len(res['hosts'])} hosts")
    except Exception:
        pass
    return res


@app.get("/api/qualys/history")
def qualys_history():
    """The last syncs (successes and failures): steps, counts, changes, who applied them."""
    return qualys.history()


@app.get("/api/qualys/data")
def qualys_data():
    return StreamingResponse(qualys.data_stream(), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.post("/api/qualys/claim")
def qualys_claim(request: Request, body: dict = Body(...)):
    """An editor's page asks to apply the latest sync; only one page gets it."""
    ok, why = qualys.claim(current_user(request), str(body.get("syncId") or ""), str(body.get("page") or "")[:64])
    return {"ok": True} if ok else JSONResponse({"error": why}, status_code=409)


@app.post("/api/qualys/applied")
def qualys_applied(request: Request, body: dict = Body(...)):
    s = body.get("summary") if isinstance(body.get("summary"), dict) else {}
    ok = qualys.applied(current_user(request), str(body.get("syncId") or ""), {k: s[k] for k in list(s)[:20]})
    return {"ok": True} if ok else JSONResponse({"error": "No claim for that sync"}, status_code=409)


# ------------------------------------------------------------------ vulnerabilities

def stream_table(sql):
    def gen():
        c = connect(cursorclass=pymysql.cursors.SSCursor)
        try:
            with c.cursor() as cur:
                cur.execute(sql)
                # Send in blocks of about 1 MB: one yield per row made 180,000 tiny chunks and took ~50 s.
                buf, size, first = ["["], 1, True
                for (doc,) in cur:
                    piece = doc if first else "," + doc
                    first = False
                    buf.append(piece)
                    size += len(piece)
                    if size >= 1_000_000:
                        yield "".join(buf)
                        buf, size = [], 0
                buf.append("]")
                yield "".join(buf)
        finally:
            c.close()
    return StreamingResponse(gen(), media_type="application/json", headers={"Cache-Control": "no-store"})


@app.get("/api/vuln/detections")
def get_detections():
    return stream_table("SELECT doc FROM findings" if relational.reads_on() else "SELECT doc FROM detections")


@app.get("/api/vuln/qids")
def get_qids():
    return stream_table("SELECT doc FROM vulns" if relational.reads_on() else "SELECT doc FROM qids")


@app.post("/api/vuln/merge")
def vuln_merge(request: Request, body: dict = Body(...)):
    """Replace the detections of `assets` (or everything with clearAll), then upsert the given rows.
    The page sends big imports as several calls: the first carries assets/clearAll, the rest only rows."""
    dets = body.get("detections") or []
    qids = body.get("qids") or []
    assets = body.get("assets") or []
    clear = bool(body.get("clearAll"))
    user = current_user(request)
    with conn_ctx() as c, c.cursor() as cur:
        if clear:
            cur.execute("DELETE FROM detections")
            cur.execute("DELETE FROM qids")
        else:
            for i in range(0, len(assets), 500):
                chunk = assets[i:i + 500]
                cur.execute("DELETE FROM detections WHERE asset IN (%s)" % ",".join(["%s"] * len(chunk)), chunk)
        draw = [(d, json.dumps(d, separators=(",", ":"))) for d in dets]
        qraw = [(q, json.dumps(q, separators=(",", ":"))) for q in qids]
        if dets:
            cur.executemany(
                "INSERT INTO detections (k, asset, qid, sev, qvs, doc) VALUES (%s,%s,%s,%s,%s,%s) "
                "ON DUPLICATE KEY UPDATE asset=VALUES(asset), qid=VALUES(qid), sev=VALUES(sev), qvs=VALUES(qvs), doc=VALUES(doc)",
                [(d["k"], d["asset"], str(d["qid"]), int(d.get("sev") or 0), float(d.get("qvs") or 0), raw) for d, raw in draw])
        if qids:
            cur.executemany(
                "INSERT INTO qids (qid, doc) VALUES (%s,%s) ON DUPLICATE KEY UPDATE doc=VALUES(doc)",
                [(str(q["qid"]), raw) for q, raw in qraw])
        rel_sync(cur, relational.mirror_vuln_merge, clear, assets, draw, qraw)
        if clear or assets or dets:
            audit(cur, user, "vuln-merge", f"{'clear all, ' if clear else ''}{len(assets)} assets replaced, {len(dets)} detections, {len(qids)} qids")
    return {"ok": True}


@app.delete("/api/vuln")
def vuln_clear(request: Request):
    user = current_user(request)
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("DELETE FROM detections")
        cur.execute("DELETE FROM qids")
        rel_sync(cur, relational.mirror_vuln_clear)
        audit(cur, user, "vuln-clear")
    return {"ok": True}


@app.post("/api/restore")
def restore(request: Request, body: dict = Body(...)):
    """Replace ALL data with the contents of a backup file made by the page, in one transaction."""
    user = current_user(request)
    vs = body.get("vulnStore") or {}
    dets, qids = vs.get("detections") or [], vs.get("qids") or []
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT name, revision FROM collections FOR UPDATE")
        revs = dict(cur.fetchall())
        cur.execute("DELETE FROM records")
        cur.execute("DELETE FROM collections")
        cur.execute("DELETE FROM detections")
        cur.execute("DELETE FROM qids")
        kept = 0
        for field, name in FIELD_MAP.items():
            data = body.get(field)
            if data is None:
                continue
            if isinstance(data, list) and name in relational.UNIQUE_ID_COLLECTIONS:
                relational.unique_ids(data)             # v4.47.2: a backup taken with a repeated id
            kind, docs = ("array", [json.dumps(x, separators=(",", ":")) for x in data]) if isinstance(data, list) else ("object", [json.dumps(data, separators=(",", ":"))])
            for i in range(0, len(docs), 500):
                cur.executemany("INSERT INTO records (collection, seq, doc) VALUES (%s,%s,%s)", [(name, i + j, d) for j, d in enumerate(docs[i:i + 500])])
            # revisions only go up, so any page still open with the old data is told to reload on its next save
            cur.execute("INSERT INTO collections (name, kind, revision, updated_at, updated_by) VALUES (%s,%s,%s,NOW(3),%s)", (name, kind, revs.get(name, 0) + 1, user))
            kept += 1
        for i in range(0, len(dets), 2000):
            cur.executemany("INSERT INTO detections (k, asset, qid, sev, qvs, doc) VALUES (%s,%s,%s,%s,%s,%s)",
                            [(d["k"], d["asset"], str(d["qid"]), int(d.get("sev") or 0), float(d.get("qvs") or 0), json.dumps(d, separators=(",", ":"))) for d in dets[i:i + 2000]])
        if qids:
            cur.executemany("INSERT INTO qids (qid, doc) VALUES (%s,%s)", [(str(q["qid"]), json.dumps(q, separators=(",", ":"))) for q in qids])
        rel_sync(cur, relational.rebuild)          # v4.43: everything replaced, so the tables are filled afresh
        audit(cur, user, "restore", f"{kept} collections, {len(dets)} detections, {len(qids)} qids")
    return {"ok": True}


@app.get("/api/history")
def history(record: str = "", user: str = "", collection: str = "", limit: int = 200):
    """Who changed which register / risk-acceptance record, newest first."""
    q, args = "SELECT at, user, collection, record_key, action, changes FROM change_log WHERE 1=1", []
    if record:
        q += " AND record_key LIKE %s"; args.append("%" + record.replace("%", "") + "%")
    if user:
        q += " AND user=%s"; args.append(user)
    if collection:
        q += " AND collection=%s"; args.append(collection)
    q += " ORDER BY id DESC LIMIT %s"; args.append(min(max(limit, 1), 1000))
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute(q, args)
        return [{"at": a.isoformat(), "user": u, "collection": co, "record": r, "action": ac, "changes": json.loads(ch) if ch else None}
                for a, u, co, r, ac, ch in cur.fetchall()]


@app.get("/api/audit")
def get_audit(limit: int = 200):
    """Activity: sign-ins, user changes, imports, restores (administrators only)."""
    with conn_ctx() as c, c.cursor() as cur:
        cur.execute("SELECT at, user, action, detail FROM audit_log ORDER BY id DESC LIMIT %s", (min(max(limit, 1), 1000),))
        return [{"at": a.isoformat(), "user": u, "action": ac, "detail": d} for a, u, ac, d in cur.fetchall()]
