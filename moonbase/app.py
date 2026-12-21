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
DEFAULT_PROJECT = gate.DEFAULT_PROJECT
def _stats(project=None):
    return STORE.stats(project) if STORE else gate.stats(DB, project)
def _list_codes(limit, project=None):
    return STORE.list_codes(project, limit) if STORE else gate.list_codes(DB, limit, project)
def _add_codes(project, count, note, devices=None):
    return (STORE.add_codes(project, count, note, devices) if STORE
            else gate.add_codes(DB, count, note, project, devices))
def _redeem(project, code, device):
    return STORE.redeem(project, code, device) if STORE else gate.redeem(DB, code, device, project)
def _verify_code(project, code, device, token):
    return STORE.verify_code(project, code, device, token) if STORE else gate.verify_code(DB, code, device, token, project)
def _reset_code(project, code):
    return STORE.reset_code(project, code) if STORE else gate.reset_code(DB, code, project)
def _delete_code(project, code):
    return STORE.delete_code(project, code) if STORE else gate.delete_code(DB, code, project)
def _list_projects():
    return STORE.list_projects() if STORE else gate.list_projects(DB)
def _get_project(slug):
    return STORE.get_project(slug) if STORE else gate.get_project(DB, slug)
def _create_project(slug, name, prefix, salt=None):
    return STORE.create_project(slug, name, prefix, salt) if STORE else gate.create_project(DB, slug, name, prefix, salt)
def _set_project_enabled(slug, enabled):
    return STORE.set_project_enabled(slug, enabled) if STORE else gate.set_project_enabled(DB, slug, enabled)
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

def _admin_page(project=""):
    projects = _list_projects()
    if project and not any(p[0] == project for p in projects):
        project = ""
    if project:
        total, used, unused = _stats(project)
    else:
        total, used, unused = _stats()
    rows = _list_codes(300, project or None)
    trs = []
    csrf = _csrf(_session_hash())
    for code, proj, note, created_at, used_at, device_id, _t in rows:
        state = '<b style="color:#c62828">已使用</b>' if used_at else '<b style="color:#2e7d32">未使用</b>'
        dev = html.escape(device_id or "")
        if dev and not used_at:
            dev += ' <span style="color:#888">（已绑定）</span>'
        c_attr = html.escape(code, quote=True)
        p_attr = html.escape(proj or "", quote=True)
        act = (
            '<form method="post" action="/admin/reset" style="display:inline">'
            '<input type="hidden" name="csrf" value="%s">'
            '<input type="hidden" name="code" value="%s">'
            '<input type="hidden" name="project" value="%s">'
            '<button type="submit" style="padding:2px 6px;font-size:12px" title="清空绑定设备与使用状态，允许重新激活（换电脑用）">解绑</button></form> '
            '<form method="post" action="/admin/delete" style="display:inline" '
            'onsubmit="return confirm(\'确定作废这个激活码？\')">'
            '<input type="hidden" name="csrf" value="%s">'
            '<input type="hidden" name="code" value="%s">'
            '<input type="hidden" name="project" value="%s">'
            '<button type="submit" style="padding:2px 6px;font-size:12px;background:#666">作废</button></form>'
            % (csrf, c_attr, p_attr, csrf, c_attr, p_attr))
        trs.append("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            html.escape(code), html.escape(proj or ""), state, html.escape(note or ""),
            html.escape(gate.fmt_time(used_at)), dev,
            html.escape(gate.fmt_time(created_at)), act))
    bold = ' style="font-weight:bold"'
    tabs = ['<a href="/admin"%s>全部</a>' % (bold if not project else "")]
    opts = []
    proj_rows = []
    for slug, name, prefix, _salt, enabled, _created in projects:
        tabs.append('<a href="/admin?p=%s"%s>%s</a>' % (slug, bold if slug == project else "", html.escape(name)))
        sel = " selected" if slug == (project or DEFAULT_PROJECT) else ""
        opts.append('<option value="%s"%s>%s（%s）%s</option>' % (
            slug, sel, html.escape(name), slug, "" if enabled else " - 已停用"))
        toggle = (
            '<form method="post" action="/admin/project/toggle" style="display:inline">'
            '<input type="hidden" name="csrf" value="%s"><input type="hidden" name="slug" value="%s">'
            '<input type="hidden" name="enabled" value="%s">'
            '<button type="submit" style="background:#666;padding:3px 8px;font-size:12px">%s</button></form>'
            % (csrf, slug, "0" if enabled else "1", "停用" if enabled else "启用"))
        proj_rows.append(
            '<li><b>%s</b>（%s）前缀 <code>%s</code> · %s · <a href="/admin?p=%s">查看</a> %s</li>' % (
                html.escape(name), html.escape(slug), html.escape(prefix),
                "启用中" if enabled else '<b style="color:#c62828">已停用</b>', slug, toggle))
    body = (
        "<p>项目：" + " ｜ ".join(tabs) + "</p>"
        '<p>总数 <b>%d</b> ｜ 已使用 <b>%d</b> ｜ 未使用 <b>%d</b></p>'
        '<form method="post" action="/admin/add">'
        '<input type="hidden" name="csrf" value="%s">'
        '项目 <select name="project">%s</select> '
        '数量 <input type="number" name="count" value="5" min="1" max="500" style="width:90px">'
        '备注 <input type="text" name="note" placeholder="批次说明" maxlength="120">'
        '<div>绑定设备号（选填；留空则首次激活的设备自动绑定，一码一机）<br>'
        '<textarea name="devices" rows="2" style="width:100%%;max-width:640px;padding:6px;border:1px solid #bbb;border-radius:4px" '
        'placeholder="每行一个设备号（也可留空）"></textarea></div>'
        '<button type="submit">生成激活码</button></form>'
        '<form method="post" action="/admin/logout" style="margin-top:8px">'
        '<input type="hidden" name="csrf" value="%s">'
        '<button type="submit" style="background:#666">退出登录</button></form>'
        '<h3>最近 300 个激活码</h3>'
        '<table><tr><th>激活码</th><th>项目</th><th>状态</th><th>备注</th><th>使用时间</th><th>绑定/使用设备</th><th>创建时间</th><th>操作</th></tr>%s</table>'
        '<h3>项目</h3><ul style="padding-left:18px">%s</ul>'
        '<h3>新建项目</h3>'
        '<form method="post" action="/admin/project/add">'
        '<input type="hidden" name="csrf" value="%s">'
        '名称 <input type="text" name="name" placeholder="如：美柚" maxlength="40" style="width:140px" required>'
        'slug <input type="text" name="slug" placeholder="meiyou" maxlength="24" style="width:110px" required>'
        '码前缀 <input type="text" name="prefix" placeholder="MY" maxlength="4" style="width:70px" required>'
        '<button type="submit">新建项目</button></form>'
        '<p style="color:#888;font-size:12px">提示：新项目的激活接口为 /api/&lt;slug&gt;/activate，校验接口为 /api/&lt;slug&gt;/verify；'
        '解绑=清空设备绑定和使用状态（允许重新激活，换电脑用）；作废=删除该码，客户端联网校验立即失效。</p>'
    ) % (total, used, unused, csrf, "".join(opts), csrf, "".join(trs),
         "".join(proj_rows), csrf)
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
    return _activate_for(DEFAULT_PROJECT)

@app.route("/api/<slug>/activate", methods=["POST"])
def activate_project(slug):
    if not gate.SLUG_RE.match(slug):
        return jsonify(ok=False, message="项目不存在"), 404
    return _activate_for(slug)

def _activate_for(slug):
    try:
        project = _get_project(slug)
    except DB_ERRORS:
        return jsonify(ok=False, message="服务初始化中，请稍后重试"), 503
    if project is None:
        return jsonify(ok=False, message="项目不存在"), 404
    if not project[4]:
        return jsonify(ok=False, message="该项目已停用"), 403
    if not limiter.allow(slug + "|" + _ip()):
        return jsonify(ok=False, message="请求过于频繁，请稍后再试"), 429
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(ok=False, message="请求格式不正确"), 400
    code = gate.normalize_code(payload.get("code"))
    device = payload.get("device_id") if isinstance(payload.get("device_id"), str) else ""
    if not gate.code_re(project[2]).match(code):
        return jsonify(ok=False, message="激活码格式不正确")
    try:
        ok, msg, token = _redeem(slug, code, device.strip()[:128])
    except DB_ERRORS:
        return jsonify(ok=False, message="服务初始化中，请稍后重试"), 503
    return jsonify(ok=True, message=msg, token=token) if ok else jsonify(ok=False, message=msg)

@app.route("/api/verify", methods=["POST"])
def verify():
    return _verify_for(DEFAULT_PROJECT)

@app.route("/api/<slug>/verify", methods=["POST"])
def verify_project(slug):
    if not gate.SLUG_RE.match(slug):
        return jsonify(ok=False, message="项目不存在"), 404
    return _verify_for(slug)

def _verify_for(slug):
    try:
        project = _get_project(slug)
    except DB_ERRORS:
        return jsonify(ok=False, message="服务初始化中，请稍后重试"), 503
    if project is None:
        return jsonify(ok=False, message="项目不存在"), 404
    if not project[4]:
        return jsonify(ok=False, message="该项目已停用"), 403
    if not limiter.allow(slug + "|verify|" + _ip()):
        return jsonify(ok=False, message="请求过于频繁，请稍后再试"), 429
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(ok=False, message="请求格式不正确"), 400
    code = gate.normalize_code(payload.get("code"))
    device = payload.get("device_id") if isinstance(payload.get("device_id"), str) else ""
    token = payload.get("token") if isinstance(payload.get("token"), str) else ""
    if not gate.code_re(project[2]).match(code):
        return jsonify(ok=False, message="激活码格式不正确")
    try:
        ok, msg = _verify_code(slug, code, device.strip()[:128], token)
    except DB_ERRORS:
        return jsonify(ok=False, message="服务初始化中，请稍后重试"), 503
    return jsonify(ok=True, message=msg) if ok else jsonify(ok=False, message=msg)

@app.route("/admin")
def admin():
    if not ADMIN_ENABLED: return "<h3>404</h3>", 404
    if not _authed():
        return redirect("/admin/login", code=302)
    try:
        return _admin_page(request.args.get("p", "").strip().lower())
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
        csrf, note = data.get("csrf", ""), str(data.get("note", ""))
        count = data.get("count", 1)
        project = str(data.get("project") or "").strip().lower()
        devices = gate.parse_devices(data.get("devices") or data.get("device"))
    else:
        csrf = request.form.get("csrf", ""); note = request.form.get("note", "")
        count = request.form.get("count", 1)
        project = request.form.get("project", "").strip().lower()
        devices = gate.parse_devices(request.form.get("devices"))
    project = project or DEFAULT_PROJECT
    csrf = csrf or request.headers.get("X-CSRF-Token", "")
    if not hmac.compare_digest(str(csrf), _csrf(h)):
        return _page("访问被拒绝", "<p>CSRF 校验失败。</p>"), 403
    if devices:
        count = len(devices)
    else:
        try: count = int(count)
        except (TypeError, ValueError): count = 1
    if count < 1 or count > 500:
        return _page("参数错误", "<p>单次数量限制 1~500。</p>"), 400
    try:
        prow = _get_project(project)
        if prow is None:
            return _page("参数错误", "<p>项目不存在。</p>"), 400
        codes = _add_codes(project, count, note.strip()[:120], devices or None)
    except DB_ERRORS:
        return _page("服务初始化中", "<p>数据库尚未就绪（迁移未完成），请稍后重试。</p>"), 503
    if devices:
        listing = html.escape("\n".join("%s  ->  %s" % (c, d) for c, d in zip(codes, devices)))
        tail = "<p>一机一码：每个激活码只绑定上面那台设备，其它设备激活会提示「该激活码与当前设备不匹配」；用过一次即失效。</p>"
    else:
        listing = html.escape("\n".join(codes))
        tail = "<p>每个激活码只能成功使用一次。</p>"
    body = ("<h3>已为「%s」生成 %d 个激活码</h3><pre style=\"background:#f4f4f4;padding:12px;"
            "border-radius:6px;font-size:16px\">%s</pre>%s"
            "<p><a href=\"/admin?p=%s\">返回管理页</a></p>"
            % (html.escape(prow[1]), len(codes), listing, tail, html.escape(project)))
    return _page("生成成功", body)

def _project_form():
    """校验管理员登录 + CSRF，返回 (csrf, data) 或 None（已生成响应）。"""
    h = _session_hash()
    if not ADMIN_ENABLED or not h:
        return None, (redirect("/admin/login", code=302))
    data = request.get_json(silent=True) if request.is_json else None
    if data is None:
        data = request.form.to_dict()
    csrf = data.get("csrf", "") or request.headers.get("X-CSRF-Token", "")
    if not hmac.compare_digest(str(csrf), _csrf(h)):
        return None, (_page("访问被拒绝", "<p>CSRF 校验失败。</p>"), 403)
    return data, None

@app.route("/admin/project/add", methods=["POST"])
def admin_project_add():
    data, err = _project_form()
    if err is not None:
        return err
    name = str(data.get("name") or "").strip()[:40]
    slug = str(data.get("slug") or "").strip().lower()
    prefix = str(data.get("prefix") or "").strip().upper()
    if not name or not gate.SLUG_RE.match(slug):
        return _page("参数错误", "<p>项目名称必填，slug 只能用小写字母、数字、- 和 _（1~24 位）。</p>"), 400
    if not gate.PREFIX_RE.match(prefix):
        return _page("参数错误", "<p>码前缀只能是 2~4 位大写字母或数字。</p>"), 400
    try:
        projects = _list_projects()
        if any(p[0] == slug for p in projects):
            return _page("参数错误", "<p>slug 已存在。</p>"), 400
        if any(p[2] == prefix for p in projects):
            return _page("参数错误", "<p>码前缀已被其它项目使用。</p>"), 400
        _create_project(slug, name, prefix)
    except ValueError:
        return _page("参数错误", "<p>项目已存在。</p>"), 400
    except DB_ERRORS:
        return _page("服务初始化中", "<p>数据库尚未就绪（迁移未完成），请稍后重试。</p>"), 503
    return redirect("/admin?p=" + slug, code=303)

@app.route("/admin/project/toggle", methods=["POST"])
def admin_project_toggle():
    data, err = _project_form()
    if err is not None:
        return err
    slug = str(data.get("slug") or "").strip().lower()
    enabled = str(data.get("enabled") or "0") == "1"
    try:
        if not _set_project_enabled(slug, enabled):
            return _page("参数错误", "<p>项目不存在。</p>"), 400
    except DB_ERRORS:
        return _page("服务初始化中", "<p>数据库尚未就绪（迁移未完成），请稍后重试。</p>"), 503
    return redirect("/admin?p=" + slug, code=303)

def _admin_code_action(data, action):
    code = gate.normalize_code(data.get("code"))
    project = str(data.get("project") or "").strip().lower() or DEFAULT_PROJECT
    if not code:
        return _page("参数错误", "<p>激活码不能为空。</p>"), 400
    try:
        ok = action(project, code)
    except DB_ERRORS:
        return _page("服务初始化中", "<p>数据库尚未就绪（迁移未完成），请稍后重试。</p>"), 503
    if not ok:
        return _page("参数错误", "<p>激活码不存在。</p>"), 404
    return redirect("/admin?p=" + project, code=303)

@app.route("/admin/reset", methods=["POST"])
def admin_reset():
    data, err = _project_form()
    if err is not None:
        return err
    return _admin_code_action(data, _reset_code)

@app.route("/admin/delete", methods=["POST"])
def admin_delete():
    data, err = _project_form()
    if err is not None:
        return err
    return _admin_code_action(data, _delete_code)

@app.errorhandler(404)
def not_found(e):
    return jsonify(ok=False, message="not found"), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8787")))
