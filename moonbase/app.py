"""Moonbase Flask wrapper for hongguo-gate. Top-level `app` for Moonbase/gunicorn.

Admin auth: login page + server-side session. Username HG_ADMIN_USER + password verified against HG_ADMIN_PASSWORD_HASH (PBKDF2)
(env only, never in URL). Session cookie is random; server stores only its
SHA-256 hash, stored in Postgres admin_sessions (SQLite locally) so
sessions survive restarts and are shared between workers -- in-memory
sessions caused 'refresh logs me out'. Cookie: HttpOnly, Secure,
SameSite=Lax (Strict drops the cookie on top-level navigation from
other sites), Path=/admin, max_age + expires.
Login attempts rate-limited per IP. State-changing admin POSTs need CSRF token.
Env: HG_ADMIN_USER (default admin), HG_ADMIN_PASSWORD_HASH (pbkdf2_sha256$iter$salt$hash; empty = admin closed unless HG_ADMIN_PASSWORD/HG_ADMIN_TOKEN fallback), HG_DB,
HG_RATE_LIMIT/HG_RATE_WINDOW (activate), HG_LOGIN_LIMIT/HG_LOGIN_WINDOW,
HG_SESSION_HOURS (default 8), HG_TRUST_PROXY=1.
Persistence: Moonbase managed PostgreSQL when DATABASE_URL is set
(durable across deploys/restarts); SQLite fallback for local runs only.
"""
import base64, datetime, hashlib, hmac, html, os, secrets, sqlite3, threading, time
from flask import Flask, jsonify, redirect, request, make_response
import gate

BASE = os.path.dirname(os.path.abspath(__file__))

def _load_dotenv():
    try:
        with open(os.path.join(BASE, ".env"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("'\""))
    except OSError:
        pass

_load_dotenv()

def _resolve_db():
    candidates = []
    if os.environ.get("HG_DB"):
        candidates.append(os.environ["HG_DB"])
    candidates.append(os.path.join(BASE, "data", "codes.db"))
    candidates.append(os.path.join("/tmp", "hongguo-gate", "codes.db"))
    last_err = None
    for path in candidates:
        try:
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            probe = os.path.join(parent, ".write-test")
            with open(probe, "w") as f:
                f.write("ok")
            os.remove(probe)
            gate.init_db(path)
            return path
        except Exception as e:
            last_err = e
            continue
    raise RuntimeError("no writable DB path: %r" % (last_err,))

app = Flask(__name__)
USE_TURSO = bool(os.environ.get("TURSO_AUTH_TOKEN") and os.environ.get("TURSO_DATABASE_URL"))
USE_PG = bool(os.environ.get("DATABASE_URL")) and not USE_TURSO
if USE_TURSO:
    # Turso (libSQL) preferred when configured: data survives even if the
    # hosting platform disappears. DDL is allowed, so init at startup;
    # failure is non-fatal (routes answer 503 via DB_ERRORS).
    import tursostore
    DB = None
    DB_ERRORS = (tursostore.DatabaseUnavailable,)
    try:
        tursostore.init_db()
    except Exception as e:
        app.logger.warning("turso init_db failed: %r", e)
elif USE_PG:
    # Runtime user has no CREATE privilege: never run DDL at startup.
    # Tables are created only by migrate.py (moonbase.json migrate hook).
    # If the table is missing, pgstore raises TableMissing and routes
    # below answer 503 instead of crashing.
    import pgstore
    DB = None
    DB_ERRORS = (pgstore.DatabaseUnavailable,)
else:
    DB = _resolve_db()  # local SQLite dev fallback only
    DB_ERRORS = ()

STORE = tursostore if USE_TURSO else (pgstore if USE_PG else None)
def _stats():
    return STORE.stats() if STORE else gate.stats(DB)
def _list_codes(limit):
    return STORE.list_codes(limit) if STORE else gate.list_codes(DB, limit)
def _add_codes(count, note):
    return STORE.add_codes(count, note) if STORE else gate.add_codes(DB, count, note)
def _redeem(code, device):
    return STORE.redeem(code, device) if STORE else gate.redeem(DB, code, device)
ADMIN_USER = os.environ.get("HG_ADMIN_USER", "admin")
ADMIN_HASH = os.environ.get("HG_ADMIN_PASSWORD_HASH", "")
if ADMIN_HASH == "CHANGE_ME_PBKDF2_HASH":
    ADMIN_HASH = ""
ADMIN = os.environ.get("HG_ADMIN_PASSWORD", "") or os.environ.get("HG_ADMIN_TOKEN", "")
if ADMIN == "CHANGE_ME_LONG_RANDOM_TOKEN":
    ADMIN = ""
ADMIN_ENABLED = bool(ADMIN_HASH or ADMIN)
_CSRF_KEY = (ADMIN_HASH or ADMIN).encode()
limiter = gate.RateLimiter(int(os.environ.get("HG_RATE_LIMIT", "30")),
                           int(os.environ.get("HG_RATE_WINDOW", "60")))
login_limiter = gate.RateLimiter(int(os.environ.get("HG_LOGIN_LIMIT", "5")),
                                 int(os.environ.get("HG_LOGIN_WINDOW", "300")))
SESSION_TTL = int(os.environ.get("HG_SESSION_TTL", str(int(float(os.environ.get("HG_SESSION_HOURS", "8")) * 3600))))
COOKIE = "hg_session"
COOKIE_SECURE = os.environ.get("HG_COOKIE_SECURE", "1") != "0"
# Fallback cache only (DB unreachable / sessions table not migrated yet).
# Authoritative store is Postgres admin_sessions (SQLite locally), so a
# refresh handled by another worker, or after a restart, stays logged in.
_sessions = {}  # sha256(cookie) -> expiry epoch
_lock = threading.Lock()

if not STORE:
    # Local SQLite dev: sessions in the same DB file (DDL ok locally).
    with sqlite3.connect(DB) as _c:
        _c.execute("CREATE TABLE IF NOT EXISTS admin_sessions ("
                   "session_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL, "
                   "expires_at INTEGER NOT NULL)")

def _session_create(h, expires_at):
    with _lock:
        now = time.time()
        for k in [k for k, v in _sessions.items() if v < now]:
            del _sessions[k]
        _sessions[h] = expires_at
    try:
        if STORE:
            STORE.create_session(h, expires_at)
        else:
            with sqlite3.connect(DB) as c:
                c.execute("DELETE FROM admin_sessions WHERE expires_at < ?",
                          (int(now),))
                c.execute("INSERT OR REPLACE INTO admin_sessions VALUES (?,?,?)",
                          (h, int(now), int(expires_at)))
    except Exception as e:  # memory fallback keeps this worker working
        app.logger.warning("session store write failed: %r", e)

def _session_lookup(h):
    """Expiry epoch or None. DB authoritative; memory only if DB errors."""
    now = time.time()
    try:
        if STORE:
            exp = STORE.session_expiry(h)
        else:
            with sqlite3.connect(DB) as c:
                row = c.execute("SELECT expires_at FROM admin_sessions "
                                "WHERE session_hash = ?", (h,)).fetchone()
            exp = row[0] if row else None
            if exp is not None and exp < now:
                _session_delete(h)
                return None
    except Exception as e:
        app.logger.warning("session store read failed: %r", e)
        exp = None
        with _lock:
            mem = _sessions.get(h)
        return mem if (mem is not None and mem >= now) else None
    if exp is not None:
        with _lock:
            _sessions[h] = exp
        return exp
    # DB answered and has no live row: authoritative (logout on another
    # worker sticks). Memory is only a fallback when the DB errors.
    with _lock:
        _sessions.pop(h, None)
    return None

def _session_delete(h):
    with _lock:
        _sessions.pop(h, None)
    try:
        if STORE:
            STORE.delete_session(h)
        else:
            with sqlite3.connect(DB) as c:
                c.execute("DELETE FROM admin_sessions WHERE session_hash = ?", (h,))
    except Exception as e:
        app.logger.warning("session store delete failed: %r", e)

def _hash(v):
    return hashlib.sha256(v.encode()).hexdigest()

def _ip():
    if os.environ.get("HG_TRUST_PROXY") == "1":
        xff = request.headers.get("X-Forwarded-For", "")
        if xff: return xff.split(",")[0].strip()
    return request.remote_addr or ""

def _session_hash():
    raw = request.cookies.get(COOKIE, "")
    if not raw:
        return None
    h = _hash(raw)
    return h if _session_lookup(h) is not None else None

def _authed():
    return ADMIN_ENABLED and _session_hash() is not None

def _csrf(h):
    return hmac.new(_CSRF_KEY, ("csrf:" + h).encode(), hashlib.sha256).hexdigest()

def _verify_password(pw):
    if ADMIN_HASH:
        try:
            algo, iter_s, salt_b64, hash_b64 = ADMIN_HASH.split("$", 3)
            if algo != "pbkdf2_sha256": return False
            salt = base64.b64decode(salt_b64, validate=True)
            expected = base64.b64decode(hash_b64, validate=True)
            dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, int(iter_s))
            return hmac.compare_digest(dk, expected)
        except Exception:
            return False
    return bool(ADMIN) and hmac.compare_digest(str(pw), ADMIN)

def _page(title, body):
    h = object.__new__(gate.Handler)
    return h._page(title, body)

def _login_page(error=""):
    err = '<p style="color:#c62828">%s</p>' % html.escape(error) if error else ""
    return _page("管理员登录",
        err + '<form method="post" action="/admin/login">'
        '<input type="text" name="username" placeholder="用户名" autocomplete="username" required>'
        '<input type="password" name="password" placeholder="管理密码" '
        'autocomplete="current-password" autofocus required>'
        '<button type="submit">登录</button></form>')

def _admin_page():
    total, used, unused = _stats()
    rows = _list_codes(300)
    trs = []
    for code, note, created_at, used_at, device_id, _t in rows:
        state = '<b style="color:#c62828">已使用</b>' if used_at else '<b style="color:#2e7d32">未使用</b>'
        trs.append("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            html.escape(code), state, html.escape(note or ""),
            html.escape(gate.fmt_time(used_at)), html.escape(device_id or ""),
            html.escape(gate.fmt_time(created_at))))
    csrf = _csrf(_session_hash())
    body = (
        '<p>总数 <b>%d</b> ｜ 已使用 <b>%d</b> ｜ 未使用 <b>%d</b></p>'
        '<form method="post" action="/admin/add">'
        '<input type="hidden" name="csrf" value="%s">'
        '数量 <input type="number" name="count" value="5" min="1" max="500" style="width:90px">'
        '备注 <input type="text" name="note" placeholder="批次说明" maxlength="120">'
        '<button type="submit">生成激活码</button></form>'
        '<form method="post" action="/admin/logout" style="margin-top:8px">'
        '<input type="hidden" name="csrf" value="%s">'
        '<button type="submit" style="background:#666">退出登录</button></form>'
        '<h3>最近 300 个激活码</h3>'
        '<table><tr><th>激活码</th><th>状态</th><th>备注</th><th>使用时间</th><th>设备 ID</th><th>创建时间</th></tr>%s</table>'
    ) % (total, used, unused, csrf, csrf, "".join(trs))
    return _page("激活码管理", body)

@app.after_request
def _headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

@app.route("/healthz")
def healthz():
    return jsonify(ok=True, service="hongguo-gate", storage="turso" if USE_TURSO else ("postgres" if USE_PG else "sqlite"), time=int(time.time()))

@app.route("/api/activate", methods=["POST"])
def activate():
    if not limiter.allow(_ip()):
        return jsonify(ok=False, message="请求过于频繁，请稍后再试"), 429
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(ok=False, message="请求格式不正确"), 400
    code = gate.normalize_code(payload.get("code"))
    device = payload.get("device_id") if isinstance(payload.get("device_id"), str) else ""
    if not gate.CODE_RE.match(code):
        return jsonify(ok=False, message="激活码格式不正确")
    try:
        ok, msg, token = _redeem(code, device.strip()[:128])
    except DB_ERRORS:
        return jsonify(ok=False, message="服务初始化中，请稍后重试"), 503
    return jsonify(ok=True, message=msg, token=token) if ok else jsonify(ok=False, message=msg)

@app.route("/admin")
def admin():
    if not ADMIN_ENABLED: return "<h3>404</h3>", 404
    if not _authed():
        return redirect("/admin/login", code=302)
    try:
        return _admin_page()
    except DB_ERRORS:
        return _page("服务初始化中", "<p>数据库尚未就绪（迁移未完成），请稍后刷新。</p>"), 503

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if not ADMIN_ENABLED: return "<h3>404</h3>", 404
    if request.method == "GET":
        if _authed():
            return redirect("/admin", code=302)
        return _login_page()
    if not login_limiter.allow(_ip()):
        return _login_page("尝试次数过多，请稍后再试。"), 429
    pw = request.form.get("password", "")
    user = request.form.get("username", "admin")
    if not (hmac.compare_digest(str(user), ADMIN_USER) and _verify_password(str(pw))):
        time.sleep(0.5)
        return _login_page("用户名或密码不正确。"), 403
    raw = secrets.token_urlsafe(32)
    expires_at = time.time() + SESSION_TTL
    _session_create(_hash(raw), expires_at)
    resp = make_response(redirect("/admin", code=302))
    resp.set_cookie(COOKIE, raw, max_age=SESSION_TTL,
                    expires=datetime.datetime.fromtimestamp(
                        expires_at, datetime.timezone.utc),
                    path="/admin", httponly=True, secure=COOKIE_SECURE,
                    samesite="Lax")
    return resp

@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    h = _session_hash()
    if h:
        if not hmac.compare_digest(request.form.get("csrf", ""), _csrf(h)):
            return _page("访问被拒绝", "<p>CSRF 校验失败。</p>"), 403
        _session_delete(h)
    resp = make_response(redirect("/admin/login", code=302))
    resp.delete_cookie(COOKIE, path="/admin", httponly=True,
                       secure=COOKIE_SECURE, samesite="Lax")
    return resp

@app.route("/admin/add", methods=["POST"])
def admin_add():
    h = _session_hash()
    if not ADMIN_ENABLED or not h:
        return redirect("/admin/login", code=302)
    data = request.get_json(silent=True) if request.is_json else None
    if data is not None:
        csrf, count, note = data.get("csrf", ""), data.get("count", 1), str(data.get("note", ""))
    else:
        csrf = request.form.get("csrf", ""); note = request.form.get("note", "")
        count = request.form.get("count", 1)
    csrf = csrf or request.headers.get("X-CSRF-Token", "")
    if not hmac.compare_digest(str(csrf), _csrf(h)):
        return _page("访问被拒绝", "<p>CSRF 校验失败。</p>"), 403
    try: count = int(count)
    except (TypeError, ValueError): count = 1
    if count < 1 or count > 500:
        return _page("参数错误", "<p>单次数量限制 1~500。</p>"), 400
    try:
        codes = _add_codes(count, note.strip()[:120])
    except DB_ERRORS:
        return _page("服务初始化中", "<p>数据库尚未就绪（迁移未完成），请稍后重试。</p>"), 503
    body = ("<h3>已生成 %d 个激活码</h3><pre style=\"background:#f4f4f4;padding:12px;"
            "border-radius:6px;font-size:16px\">%s</pre><p>每个激活码只能成功使用一次。</p>"
            "<p><a href=\"/admin\">返回管理页</a></p>"
            % (len(codes), html.escape("\n".join(codes))))
    return _page("生成成功", body)

@app.errorhandler(404)
def not_found(e):
    return jsonify(ok=False, message="not found"), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8787")))
